//! Stops apps that bind a port reachable from off the host.
//!
//! `cmd_start` checks this once, but the `node-loader` hook it relies on covers
//! only the app's own process — a child spawned without it, or any non-Node
//! app, can bind a port later. This sweep walks every process in the app's
//! cgroup instead.
//!
//! Loopback is allowed: an app talking to itself bypasses nothing.

use std::path::Path;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use serde_json::{Value, json};

use crate::sys::output::debug;
use crate::sys::proc::{has_external_listen, is_process_alive};
use crate::sys::state::{AppMeta, list_app_names, load_app_meta};

use crate::app::to_nix_pid;

/// Grace period for the app to shut down before it is killed.
const STOP_TIMEOUT_SECS: u64 = 5;

/// Checks every app of an account and stops those bound to an external port.
///
/// Returns the names that were stopped. Runs as root, so it can act on the
/// account's processes.
pub fn sweep_account(state_dir: &Path, username: &str) -> Vec<String> {
    let mut stopped = Vec::new();
    // With the bind hook in the kernel, a fixed external UDP port never comes
    // to exist; counting UDP here would only take down legitimate UDP clients.
    let udp_counts = !super::bindguard::active();

    for name in list_app_names(state_dir) {
        let Ok(meta) = load_app_meta(state_dir, &name) else {
            continue;
        };

        // The app's npm job has its own cgroup and answers to the same rule:
        // nothing it runs opens an external port. Stops the whole service.
        let job = crate::app::job::job_pids(username, &name);
        if !job.is_empty()
            && has_external_listen(&job, udp_counts)
            && let Some((uid, gid)) = crate::sys::auth::lookup_user_ids(username)
        {
            debug(format!(
                "netguard: job of '{name}' bound an externally reachable port — stopping"
            ));
            let _ = crate::app::job::stop(
                state_dir,
                username,
                &name,
                uid,
                gid,
                Some("network_port_forbidden"),
            );
            stopped.push(format!("{name} (job)"));
        }

        let pids = super::usage::scope_pids(username, &name);
        if pids.is_empty() {
            continue;
        }
        if !has_external_listen(&pids, udp_counts) {
            continue;
        }

        debug(format!(
            "netguard: '{name}' bound an externally reachable port — stopping"
        ));
        stop_offending_app(state_dir, &name, &meta, &pids, true);
        // The page has to say why the app stopped: without this it only shows
        // as stopped, and the reason sits in a log nobody reads.
        crate::sys::state::record_failure(
            state_dir,
            &name,
            "network_port_forbidden",
            "the application opened a network port reachable from outside and was stopped",
            "netguard",
        );
        stopped.push(name);
    }

    stopped
}

/// Stops an app and its whole process tree, as root.
///
/// Used when the panel itself has to bring an app down from the prelude —
/// `stop_internal` cannot, because it resolves the process through
/// `get_status`, which requires the caller's uid to match the app's.
pub fn stop_app_tree(state_dir: &Path, name: &str, meta: &AppMeta) {
    let pids: Vec<u32> =
        std::fs::read_to_string(state_dir.join(".run").join(format!("{name}.pid")))
            .ok()
            .and_then(|p| p.trim().parse::<u32>().ok())
            .map_or_default(|pid| {
                let mut all = vec![pid];
                all.extend(crate::sys::proc::descendants_of(pid));
                all
            });

    if !pids.is_empty() {
        // Keeps `.enabled`: the app is coming straight back up.
        stop_offending_app(state_dir, name, meta, &pids, false);
    }
}

/// Stops an offending app and everything it spawned.
///
/// `stop_internal` is not usable here: it resolves the app through
/// `get_status`, which requires the PID's uid to match the caller's — as root
/// the app reads as STOPPED and nothing is killed. Signalling the cgroup's PIDs
/// also catches the child that opened the port.
fn stop_offending_app(
    state_dir: &Path,
    name: &str,
    meta: &AppMeta,
    pids: &[u32],
    drop_enabled: bool,
) {
    // Stop routing before killing, so no request lands on a dying process.
    let _ = std::fs::remove_file(state_dir.join(".proxy").join(&meta.host));

    for &pid in pids {
        let _ = kill(to_nix_pid(pid), Signal::SIGTERM);
    }

    let deadline = Instant::now() + Duration::from_secs(STOP_TIMEOUT_SECS);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        if pids.iter().all(|&p| !is_process_alive(p)) {
            break;
        }
    }
    for &pid in pids {
        if is_process_alive(pid) {
            let _ = kill(to_nix_pid(pid), Signal::SIGKILL);
        }
    }

    let run = state_dir.join(".run");

    crate::sys::state::remove_socket(state_dir, meta);

    // Clear the run state so the panel reports STOPPED instead of a stale PID.
    for suffix in ["pid", "meta"] {
        let _ = std::fs::remove_file(run.join(format!("{name}.{suffix}")));
    }
    if drop_enabled {
        // Only when the app is being taken down for good: `.enabled` is what
        // brings it back after a reboot, and a restart must not clear it.
        let _ = std::fs::remove_file(run.join(format!("{name}.enabled")));
    }

    crate::app::signal_sync();
}

/// Sweeps every account on the server.
///
/// Runs as root from the timer. Returns each stopped app as `user/name`.
pub fn sweep_all_accounts() -> Vec<String> {
    let mut stopped = Vec::new();
    for (state_dir, username) in crate::sys::state::list_accounts() {
        for name in sweep_account(&state_dir, &username) {
            stopped.push(format!("{username}/{name}"));
        }
    }
    stopped
}

/// Reports what the root-prelude sweep stopped.
///
/// The sweep itself must run as root, so it happens in the prelude and only its
/// outcome reaches here.
pub fn report(stopped: Option<Vec<String>>, dbg: Option<&Value>) -> ! {
    let stopped = stopped.unwrap_or_default();
    crate::sys::output::success(crate::app::with_debug(
        json!({
            "stopped": stopped.len(),
            "apps": stopped,
        }),
        dbg,
    ))
}
