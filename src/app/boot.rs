//! Restores apps that were running before the last reboot.
//!
//! Invoked by `selynt-panel.service`. An app carries a `.enabled` marker while
//! it is meant to be running; one the user stopped has none.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use crate::sys::output::success;
use crate::sys::proc::is_process_alive;
use crate::sys::state::{PLUGIN_PATH, STATE_BASE, list_app_names};

use super::with_debug;

/// Pauses before each new attempt at the apps that did not come up.
///
/// At boot a dependency may still be starting, and an app that exits for lack
/// of it would otherwise stay down until someone noticed.
const RETRY_WAITS: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

/// Appends a line to the boot-recovery log, best effort.
///
/// A boot that cannot write its log should still restore the apps, so failures
/// here are ignored deliberately.
fn log(line: &str) {
    use std::io::Write;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    if let Ok(mut f) = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(format!("{PLUGIN_PATH}/etc/boot-recover.log"))
    {
        let _ = writeln!(f, "[{now}] {line}");
    }
}

/// Whether an app is still alive, judged from its recorded pid.
///
/// Runs as root, so the pid cannot be checked against the caller's uid the way
/// `get_status` does; after a reboot the recorded pid is stale anyway, which is
/// exactly what this has to detect.
fn already_running(run_dir: &Path, name: &str) -> bool {
    let pid_file = run_dir.join(format!("{name}.pid"));
    let alive = std::fs::read_to_string(&pid_file)
        .ok()
        .and_then(|p| p.trim().parse::<u32>().ok())
        .is_some_and(is_process_alive);

    if !alive {
        // A pid file pointing at nothing would otherwise keep the panel
        // reporting a process that died with the reboot.
        let _ = std::fs::remove_file(&pid_file);
    }
    alive
}

/// Restarts every enabled app of every account.
///
/// Returns the apps it started, as `user/name`.
pub fn recover_all() -> Vec<String> {
    log(&format!("boot-recover: scanning {STATE_BASE}"));
    // The BPF program does not survive a reboot; it comes back before the
    // first app. With `refresh`, it also replaces one from an older binary.
    if let Err(e) = crate::limits::bindguard::ensure(true) {
        log(&format!("bindguard: {e:#}"));
    }
    let mut started = Vec::new();
    let mut failed: Vec<(PathBuf, String, String)> = Vec::new();

    for (user_dir, username) in crate::sys::state::list_accounts() {
        let run_dir = user_dir.join(".run");

        for name in list_app_names(&user_dir) {
            if !run_dir.join(format!("{name}.enabled")).is_file() {
                continue;
            }
            if already_running(&run_dir, &name) {
                log(&format!("skip: {username}/{name} already running"));
                continue;
            }

            log(&format!("start: {username}/{name}"));
            if super::start_app_detached(&username, &name) {
                log(&format!("ok: {username}/{name}"));
                started.push(format!("{username}/{name}"));
            } else {
                log(&format!("fail: {username}/{name}"));
                failed.push((user_dir.clone(), username.clone(), name));
            }
        }
    }

    for wait in RETRY_WAITS {
        if failed.is_empty() {
            break;
        }
        log(&format!(
            "retry: {} app(s) in {}s",
            failed.len(),
            wait.as_secs()
        ));
        std::thread::sleep(wait);
        failed.retain(|(user_dir, username, name)| {
            let run_dir = user_dir.join(".run");
            // Meanwhile the user may have stopped, removed or started it.
            if !run_dir.join(format!("{name}.enabled")).is_file() || already_running(&run_dir, name)
            {
                return false;
            }
            let up = super::start_app_detached(username, name);
            log(&format!(
                "{}: {username}/{name}",
                if up { "ok" } else { "fail" }
            ));
            if up {
                started.push(format!("{username}/{name}"));
            }
            !up
        });
    }

    log("boot-recover: done");
    started
}

/// CLI entry point.
pub fn cmd_boot_recover(started: &[String], dbg: Option<&Value>) -> ! {
    success(with_debug(
        json!({ "started": started.len(), "apps": started }),
        dbg,
    ))
}
