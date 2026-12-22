//! Hot install and immediate uninstall for KernelSU modules.
//!
//! - Modules that explicitly opt in via `MODULE_HOT_INSTALL_REQUEST=true` are hot-applied
//!   using their requested script.
//! - Pure userspace modules (no partition mounts, no Zygisk, no early-boot hooks, no
//!   system.prop, not a metamodule) are automatically applied live without reboot, with
//!   background scripts launched non-blocking (`ScriptWait::NoWait`).
//! - Uninstalling any regular (non-metamodule) module runs its cleanup hooks and removes
//!   its directory immediately using same-mount `.hot_trash` staging (avoiding `EXDEV`).

use crate::{
    assets, defs, metamodule,
    module::{ScriptWait, exec_script_with, read_module_prop},
    restorecon::restore_syscon,
    sepolicy,
    utils::{ensure_dir_exists, ensure_file_exists, is_safe_mode, switch_mnt_ns},
};

use anyhow::{Context, Result, bail};
use log::{info, warn};

use std::{
    fs::{canonicalize, remove_dir_all, remove_file, rename},
    os::unix::process::CommandExt,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const MOUNT_PARTITIONS: &[&str] = &["system", "vendor", "product", "system_ext", "odm"];
const LIVE_START_SCRIPTS: &[&str] = &["service.sh", "boot-completed.sh"];

pub struct Request {
    run_script: Option<String>,
}

/// Consume the hot install marker left in the staged module dir, if any.
pub fn take_request(staged_dir: &Path) -> Option<Request> {
    let marker = staged_dir.join(defs::HOT_INSTALL_MARKER);
    let content = std::fs::read_to_string(&marker).ok()?;
    if let Err(e) = remove_file(&marker) {
        warn!("Failed to remove {}: {e}", marker.display());
    }
    let script = content.trim();
    Some(Request {
        run_script: (!script.is_empty()).then(|| script.to_owned()),
    })
}

fn has_partition_mounts(dir: &Path) -> bool {
    if dir.join("skip_mount").exists() {
        return false;
    }
    MOUNT_PARTITIONS.iter().any(|p| dir.join(p).is_dir())
}

/// Returns true if activating this module requires a reboot (or soft reboot) for mounts,
/// Zygisk injection, system.prop, preinit, or early-boot scripts.
pub fn needs_reboot(dir: &Path, is_metamodule: bool) -> bool {
    if is_metamodule {
        return true;
    }
    if has_partition_mounts(dir) {
        return true;
    }
    if dir.join("zygisk").is_dir() {
        return true;
    }
    if dir.join(defs::MODULE_INIT_RC_DIR).is_dir() {
        return true;
    }
    if dir.join(defs::MODULE_PREINIT_DIR).is_dir() {
        return true;
    }
    if dir.join("post-fs-data.sh").is_file() {
        return true;
    }
    if dir.join("system.prop").is_file() {
        return true;
    }
    false
}

/// Resolve the run script to a path relative to the module dir. A missing script is skipped,
/// like the metamodule implementations do.
fn check_run_script(staged_dir: &Path, script: &str) -> Result<Option<PathBuf>> {
    let mut components = Path::new(script).components().peekable();
    while components.next_if_eq(&Component::CurDir).is_some() {}
    let relative: PathBuf = components.collect();
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        bail!("invalid MODULE_HOT_RUN_SCRIPT '{script}'");
    }

    let path = staged_dir.join(&relative);
    if path.symlink_metadata().is_err() {
        println!("! MODULE_HOT_RUN_SCRIPT '{script}' not found, skipping it");
        return Ok(None);
    }
    // Symlinks may only point to files inside the module
    let resolved = canonicalize(&path)?;
    if !resolved.is_file() || !resolved.starts_with(canonicalize(staged_dir)?) {
        bail!("MODULE_HOT_RUN_SCRIPT '{script}' is not a file inside the module");
    }
    Ok(Some(relative))
}

fn check(module_id: &str, is_metamodule: bool, request: &Request) -> Result<Option<PathBuf>> {
    if is_metamodule {
        bail!("metamodules are always applied at boot");
    }
    if is_safe_mode() {
        bail!("modules are disabled in safe mode");
    }
    let Some(script) = &request.run_script else {
        return Ok(None);
    };
    check_run_script(&Path::new(defs::MODULE_UPDATE_DIR).join(module_id), script)
}

/// Move a directory, falling back to `busybox cp -af` + remove when crossing mounts (EXDEV).
fn move_dir(src: &Path, dst: &Path) -> Result<()> {
    match rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            ensure_dir_exists(dst)?;
            let src_dot = format!("{}/.", src.display());
            let status = Command::new(assets::BUSYBOX_PATH)
                .args(["cp", "-af"])
                .arg(&src_dot)
                .arg(dst)
                .status()
                .with_context(|| format!("Failed to copy {} to {}", src.display(), dst.display()))?;
            if !status.success() {
                let _ = remove_dir_all(dst);
                bail!(
                    "busybox cp -af {} -> {} exited with {status}",
                    src.display(),
                    dst.display()
                );
            }
            remove_dir_best_effort(src);
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("Failed to move {} to {}", src.display(), dst.display())),
    }
}

fn remove_dir_best_effort(path: &Path) {
    if remove_dir_all(path).is_ok() {
        return;
    }
    // Best-effort lazy unmount of any mountpoints inside `path`, then remove asynchronously.
    let script = r#"
target="$1"
if [ -r /proc/self/mounts ]; then
    awk -v p="$target" '$2 == p || index($2, p "/") == 1 { print $2 }' /proc/self/mounts | sort -r | while IFS= read -r mp; do
        umount -l "$mp" 2>/dev/null || true
    done
fi
rm -rf "$target" 2>/dev/null || true
"#;
    let _ = Command::new(assets::BUSYBOX_PATH)
        .args(["sh", "-c", script, "hot_cleanup"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Move the live module dir out of the way inside the same mount (`MODULE_DIR/.hot_trash`)
/// so `rename` never hits `EXDEV`.
fn stash(live_dir: &Path, module_id: &str) -> Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    if ensure_dir_exists(defs::MODULE_HOT_TRASH_DIR).is_ok() {
        let target = Path::new(defs::MODULE_HOT_TRASH_DIR).join(format!("{module_id}.{nanos}"));
        if rename(live_dir, &target).is_ok() {
            return Ok(target);
        }
    }

    ensure_dir_exists(defs::HOT_INSTALL_TRASH_DIR)?;
    let target = Path::new(defs::HOT_INSTALL_TRASH_DIR).join(format!("{module_id}.{nanos}"));
    move_dir(live_dir, &target)?;
    Ok(target)
}

fn swap(module_id: &str) -> Result<Option<PathBuf>> {
    let staged_dir = Path::new(defs::MODULE_UPDATE_DIR).join(module_id);
    let live_dir = Path::new(defs::MODULE_DIR).join(module_id);

    let stashed = if live_dir.exists() {
        Some(stash(&live_dir, module_id)?)
    } else {
        None
    };

    if let Err(e) = move_dir(&staged_dir, &live_dir) {
        // Put the old dir back so the regular update-on-reboot path still works
        if let Some(old) = stashed
            && let Err(restore_err) = move_dir(&old, &live_dir)
        {
            warn!("Failed to restore {}: {restore_err}", live_dir.display());
        }
        return Err(e).with_context(|| format!("Failed to move {}", staged_dir.display()));
    }
    Ok(stashed)
}

fn run_detached_script(script_path: &Path, wait: ScriptWait, extra_env: Option<(&str, &str)>) {
    if !script_path.is_file() {
        return;
    }
    let result = exec_script_with(script_path, wait, |command| {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env("KSU_LIVE_INSTALL", "1");
        if let Some((k, v)) = extra_env {
            command.env(k, v);
        }
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                Ok(())
            });
        }
    });
    if let Err(e) = result {
        warn!("Live script {} failed: {e:#}", script_path.display());
        println!("! Warning: {} failed: {e:#}", script_path.display());
    }
}

/// Try to apply an opt-in hot-install request right away. Returns false if the caller should
/// fall back to the regular update-on-reboot path.
pub fn apply(module_id: &str, is_metamodule: bool, request: &Request) -> bool {
    println!("- Hot install requested");

    let run_script = match check(module_id, is_metamodule, request)
        .and_then(|script| swap(module_id).map(|_| script))
    {
        Ok(script) => script,
        Err(e) => {
            println!("- Hot install skipped: {e:#}");
            println!("- Reboot to apply the module");
            return false;
        }
    };
    info!("Module {module_id} hot installed");

    let live_dir = Path::new(defs::MODULE_DIR).join(module_id);

    // Rules are additive, so loading the new ones now is safe; stale ones go away on reboot
    let rule_file = live_dir.join("sepolicy.rule");
    if rule_file.exists() && sepolicy::apply_file(&rule_file).is_err() {
        println!("! Failed to apply sepolicy.rule");
    }

    if !live_dir.join("skip_mount").exists()
        && MOUNT_PARTITIONS
            .iter()
            .any(|partition| live_dir.join(partition).is_dir())
    {
        println!("- Note: partition files are mounted on the next boot");
    }

    if live_dir.join(defs::MODULE_PREINIT_DIR).is_dir() {
        println!("- Note: preinit actions run from the next boot");
    }

    if let Some(script) = run_script {
        // The installer usually runs in the manager's mount namespace; boot scripts run in
        // init's, so mounts made by the script must land there too
        if let Err(e) = switch_mnt_ns(1) {
            warn!("Failed to switch to init mount namespace: {e}");
        }
        println!("- Running {}", script.display());
        let deadline = Instant::now() + defs::HOT_INSTALL_SCRIPT_TIMEOUT;
        let result = exec_script_with(
            live_dir.join(script),
            ScriptWait::Until(deadline),
            |command| {
                // Output goes to the installer's pipe, which the manager closes once the install
                // ends; ignore SIGPIPE so background processes started here keep running
                command.stdin(Stdio::null());
                unsafe {
                    command.pre_exec(|| {
                        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                        Ok(())
                    });
                }
            },
        );
        if let Err(e) = result {
            println!("! {e:#}");
        }
    }

    true
}

/// Automatically apply pure userspace modules immediately without reboot.
/// Modules with mounts, Zygisk, system.prop, preinit, or post-fs-data.sh fall back to the
/// standard staged flow (ready for one-tap soft reboot).
pub fn try_auto_live_install(module_id: &str, is_metamodule: bool) -> bool {
    if is_safe_mode() {
        return false;
    }

    let staged_dir = Path::new(defs::MODULE_UPDATE_DIR).join(module_id);
    let live_dir = Path::new(defs::MODULE_DIR).join(module_id);

    if needs_reboot(&staged_dir, is_metamodule) {
        return false;
    }

    let is_overwrite = live_dir.exists();
    let mut was_disabled = false;

    if is_overwrite {
        let old_is_meta =
            read_module_prop(&live_dir).is_ok_and(|props| metamodule::is_metamodule(&props));
        if needs_reboot(&live_dir, old_is_meta) {
            return false;
        }
        was_disabled = live_dir.join(defs::DISABLE_FILE_NAME).exists();
        println!("- Live update: stopping previous version");

        let old_uninstaller = live_dir.join("uninstall.sh");
        if old_uninstaller.is_file() {
            let _ = switch_mnt_ns(1);
            let deadline = Instant::now() + defs::HOT_INSTALL_SCRIPT_TIMEOUT;
            run_detached_script(
                &old_uninstaller,
                ScriptWait::Until(deadline),
                Some(("KSU_LIVE_UPDATE", "1")),
            );
        }
    } else {
        println!("- Live install: activating userspace module immediately");
    }

    let stashed = match swap(module_id) {
        Ok(s) => s,
        Err(e) => {
            warn!("Auto live install swap failed for {module_id}: {e:#}");
            return false;
        }
    };

    if let Some(old) = stashed {
        remove_dir_best_effort(&old);
    }

    for marker in [defs::UPDATE_FILE_NAME, defs::REMOVE_FILE_NAME] {
        let p = live_dir.join(marker);
        if p.exists() {
            let _ = remove_file(&p);
        }
    }

    if was_disabled {
        let _ = ensure_file_exists(live_dir.join(defs::DISABLE_FILE_NAME));
    }

    let rule_file = live_dir.join("sepolicy.rule");
    if rule_file.exists() && sepolicy::apply_file(&rule_file).is_err() {
        println!("! Failed to apply sepolicy.rule");
    }

    let _ = restore_syscon(&live_dir);

    if !was_disabled {
        if let Err(e) = switch_mnt_ns(1) {
            warn!("Failed to switch to init mount namespace: {e}");
        }
        for script_name in LIVE_START_SCRIPTS {
            let script_path = live_dir.join(script_name);
            if script_path.is_file() {
                println!("- Starting {script_name} in background");
                run_detached_script(&script_path, ScriptWait::NoWait, None);
            }
        }
    }

    info!("Module {module_id} auto live-applied (overwrite={is_overwrite})");
    true
}

/// Immediately uninstall any regular (non-metamodule) module without leaving a `remove` marker.
/// Returns `Ok(true)` if removed immediately, or `Ok(false)` to defer to reboot (safe mode / metamodule).
pub fn try_live_uninstall(module_id: &str) -> Result<bool> {
    if is_safe_mode() {
        return Ok(false);
    }

    let live_dir = Path::new(defs::MODULE_DIR).join(module_id);
    let is_metamodule =
        read_module_prop(&live_dir).is_ok_and(|props| metamodule::is_metamodule(&props));
    if is_metamodule {
        return Ok(false);
    }

    info!("Live-uninstalling module: {module_id}");

    if let Err(e) = metamodule::exec_metauninstall_script(module_id) {
        warn!("Failed to exec metauninstall for {module_id}: {e}");
    }

    let uninstaller = live_dir.join("uninstall.sh");
    if uninstaller.is_file() {
        let _ = switch_mnt_ns(1);
        let deadline = Instant::now() + defs::HOT_INSTALL_SCRIPT_TIMEOUT;
        run_detached_script(&uninstaller, ScriptWait::Until(deadline), None);
    }

    if let Err(e) = crate::module_config::clear_module_configs(module_id) {
        warn!("Failed to clear configs for {module_id}: {e}");
    }

    let staged_dir = Path::new(defs::MODULE_UPDATE_DIR).join(module_id);
    if staged_dir.exists() {
        remove_dir_best_effort(&staged_dir);
    }

    let stashed = stash(&live_dir, module_id)?;
    remove_dir_best_effort(&stashed);

    info!("Module {module_id} uninstalled immediately");
    Ok(true)
}

fn clean_trash_dir(trash: &Path, old: &Path) {
    if !trash.exists() {
        return;
    }
    if old.exists()
        && let Err(e) = remove_dir_all(old)
    {
        warn!("Failed to clean {}: {e}", old.display());
    }
    if let Err(e) = rename(trash, old) {
        warn!("Failed to move {}: {e}", trash.display());
        remove_dir_best_effort(trash);
        return;
    }
    remove_dir_best_effort(old);
}

/// Drop module dirs parked in hot-install trash during the previous boot.
pub fn clean_trash() {
    clean_trash_dir(
        Path::new(defs::HOT_INSTALL_TRASH_DIR),
        &Path::new(defs::WORKING_DIR).join("hot_install_trash.old"),
    );
    clean_trash_dir(
        Path::new(defs::MODULE_HOT_TRASH_DIR),
        &Path::new(defs::MODULE_DIR).join(".hot_trash.old"),
    );
}
