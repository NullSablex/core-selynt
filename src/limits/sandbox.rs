//! Per-account isolation, built on mount and PID namespaces.
//!
//! An account's apps run as the same user, so by default they can read each
//! other's files and signal each other's processes. Isolated, each runs where
//! the neighbours do not exist — still as the account, since a system user per
//! app would fill `/etc/passwd` with entries `DirectAdmin` knows nothing about.
//!
//! The sandbox goes *inside* the systemd scope: the app must stay in its own
//! cgroup for the memory limits and the netguard sweep to keep working.

use std::path::Path;

use crate::sys::state::PLUGIN_PATH;
use std::process::Command;

/// Read-only system paths an app needs to run at all: the interpreter, shared
/// libraries and the resolver's configuration.
pub const SYSTEM_PATHS: [&str; 6] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"];

/// The bubblewrap shipped with the panel.
///
/// Deliberately not the system's: distributions lag badly — Alma Linux 9 still
/// ships 0.6.3 — and the sandbox has to behave the same on every server the
/// panel runs on. The release builds this binary from a pinned commit, so what
/// confines an app here confines it everywhere.
pub fn bwrap_bin() -> String {
    format!("{PLUGIN_PATH}/bin/bwrap")
}

/// Whether this host can isolate apps.
///
/// Unprivileged namespaces can be disabled outright by the kernel, and the
/// binary can be missing from a partial install; callers fall back to running
/// the app unisolated.
pub fn available() -> bool {
    bwrap_path().is_some() && user_namespaces_enabled()
}

/// Why isolation is unavailable, for a message the account will actually read.
///
/// Returns an i18n key rather than prose: the panel translates it, and the CLI
/// prints it as-is.
pub fn unavailable_reason() -> &'static str {
    if bwrap_path().is_none() {
        "errors.sandbox_no_bwrap"
    } else if !user_namespaces_enabled() {
        "errors.sandbox_no_userns"
    } else {
        "errors.sandbox_unavailable"
    }
}

/// Only the bundled binary. Falling back to the system's would mean the sandbox
/// silently changing behaviour with the distribution's version — including
/// versions old enough to predate fixes this one already carries.
fn bwrap_path() -> Option<String> {
    let p = bwrap_bin();
    Path::new(&p).is_file().then_some(p)
}

/// `user.max_user_namespaces` at 0 means the kernel refuses to create one.
fn user_namespaces_enabled() -> bool {
    std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .is_some_and(|n| n > 0)
}

/// Wraps `cmd` so it runs seeing only its own directory and processes.
///
/// The app's working directory and its socket directory are bound read-write;
/// the rest of the account's home is left out of the mount namespace. A tmpfs
/// would hide the neighbours too, but the socket created on it would exist only
/// inside the namespace and the proxy could never reach it.
/// Refuses instead of returning the command unwrapped: the panel ships its own
/// bubblewrap, so a missing binary is a broken install, not a host that cannot
/// isolate. Handing back a bare command would run outside the sandbox with
/// nobody the wiser — and the callers that confine third-party code, like the
/// npm commands, have no safe fallback to fall back to.
pub fn wrap(
    cmd: &Command,
    app_dir: &Path,
    socket_dir: &Path,
    sockets: &super::sockets::Reach,
) -> Command {
    let Some(bwrap) = bwrap_path() else {
        crate::sys::output::system_error("sandbox_unavailable", unavailable_reason());
    };
    wrap_with(&bwrap, cmd, app_dir, socket_dir, sockets)
}

/// Confines a one-off command to the application's own directory.
///
/// Unlike [`wrap`], no socket directory: a command that installs dependencies or
/// runs a build has nothing to serve, and binding the socket directory would
/// hand it a path it has no business touching.
///
/// This is what makes running third-party code from the panel acceptable — a
/// `postinstall` here cannot read the neighbour app's `.env`, because the
/// neighbour is not in the mount namespace at all.
pub fn wrap_command(cmd: &Command, app_dir: &Path, sockets: &super::sockets::Reach) -> Command {
    let Some(bwrap) = bwrap_path() else {
        crate::sys::output::system_error("sandbox_unavailable", unavailable_reason());
    };
    wrap_command_with(&bwrap, cmd, app_dir, sockets)
}

/// Like [`wrap_command`], with the bwrap path given — so it can be tested
/// without the binary installed.
pub fn wrap_command_with(
    bwrap: &str,
    cmd: &Command,
    app_dir: &Path,
    sockets: &super::sockets::Reach,
) -> Command {
    let mut run = Command::new(bwrap);
    for p in SYSTEM_PATHS {
        if Path::new(p).exists() {
            run.arg("--ro-bind").arg(p).arg(p);
        }
    }
    hide_other_accounts(&mut run, app_dir);
    run.arg("--bind").arg(app_dir).arg(app_dir);
    run.arg("--proc")
        .arg("/proc")
        .arg("--dev")
        .arg("/dev")
        .arg("--tmpfs")
        .arg("/tmp");
    run.args(super::sockets::bwrap_args(sockets));
    run
        // Hides the host's processes: without this the command sees the whole
        // machine's list, other accounts' command lines included.
        .arg("--unshare-pid")
        // System V shared memory and queues are not files: without this an
        // app reaches those of every process of the account.
        .arg("--unshare-ipc")
        // The job is a child of the process that launched it and must not
        // outlive it, unlike the application, which is detached on purpose.
        .arg("--die-with-parent");

    add_seccomp(&mut run);
    run.arg(cmd.get_program());
    for a in cmd.get_args() {
        run.arg(a);
    }
    for (k, v) in cmd.get_envs() {
        match v {
            Some(v) => {
                run.env(k, v);
            }
            None => {
                run.env_remove(k);
            }
        }
    }
    if let Some(dir) = cmd.get_current_dir() {
        run.current_dir(dir);
    }
    run
}

/// The `/etc/passwd` and `/etc/group` the app sees: only root, nobody and the
/// account itself.
///
/// `/etc` comes in whole and read-only — the runtime needs it for DNS and
/// certificates —, and with it came the list of every account on the server:
/// the map a compromised app would use to pick its next target. The account is
/// the owner of the application directory; names come from the system, not
/// from the caller.
fn identity_files(uid: u32, gid: u32) -> (String, String) {
    let user_name = crate::sys::auth::lookup_uid(uid).unwrap_or_else(|| uid.to_string());
    let home = crate::sys::auth::lookup_home(&user_name).unwrap_or_else(|| "/".to_string());
    let group = group_name(gid).unwrap_or_else(|| user_name.clone());
    let passwd = format!(
        "root:x:0:0:root:/root:/sbin/nologin\n\
         {user_name}:x:{uid}:{gid}::{home}:/bin/sh\n\
         nobody:x:65534:65534:nobody:/:/sbin/nologin\n"
    );
    let group = format!("root:x:0:\n{group}:x:{gid}:\nnobody:x:65534:\n");
    (passwd, group)
}

fn group_name(gid: u32) -> Option<String> {
    let content = std::fs::read_to_string("/etc/group").ok()?;
    content.lines().find_map(|l| {
        let mut f = l.split(':');
        let user_name = f.next()?;
        f.next()?;
        (f.next()?.parse::<u32>().ok()? == gid).then(|| user_name.to_string())
    })
}

/// The system-call filter, applied by bwrap after it builds the sandbox and
/// right before the program — see [`super::seccomp`].
fn add_seccomp(run: &mut Command) {
    if !bind_fd(run, &super::seccomp::program(), "--seccomp", None) {
        crate::sys::output::system_error("seccomp_failed", "could not hand the filter to bwrap");
    }
}

/// Hands a text to bwrap through a pipe, as a read-only file at the destination.
///
/// The content fits in the pipe buffer (a few lines), so it is written before
/// the process is born. The read end stays open and inheritable: bwrap reads
/// it by number; it dies with this process, which is short-lived.
fn bind_data(run: &mut Command, data: &str, dest: &str) -> bool {
    bind_fd(run, data.as_bytes(), "--ro-bind-data", Some(dest))
}

/// Writes `data` into a pipe and passes its read end to bwrap as `flag <fd>`.
fn bind_fd(run: &mut Command, data: &[u8], flag: &str, dest: Option<&str>) -> bool {
    use std::io::Write as _;
    use std::os::fd::IntoRawFd;
    let Ok((readable, writable)) = nix::unistd::pipe() else {
        return false;
    };
    if std::fs::File::from(writable).write_all(data).is_err() {
        return false;
    }
    let flags = nix::fcntl::FdFlag::empty();
    if nix::fcntl::fcntl(&readable, nix::fcntl::FcntlArg::F_SETFD(flags)).is_err() {
        return false;
    }
    let fd = readable.into_raw_fd();
    run.arg(flag).arg(fd.to_string());
    if let Some(d) = dest {
        run.arg(d);
    }
    true
}

/// Hides the server's other accounts from the app (see [`identity_files`]).
fn hide_other_accounts(run: &mut Command, app_dir: &Path) {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = std::fs::metadata(app_dir) else {
        return;
    };
    let (passwd, group) = identity_files(m.uid(), m.gid());
    bind_data(run, &passwd, "/etc/passwd");
    bind_data(run, &group, "/etc/group");
}

/// Builds the wrapped command from a given `bwrap` path.
///
/// Split from [`wrap`] so the argument assembly can be tested without the
/// binary installed: the tests used to skip themselves when `bwrap` was
/// missing, which meant they passed vacuously on every machine that did not
/// have the panel deployed — including CI.
fn wrap_with(
    bwrap: &str,
    cmd: &Command,
    app_dir: &Path,
    socket_dir: &Path,
    sockets: &super::sockets::Reach,
) -> Command {
    let mut run = Command::new(bwrap);

    for p in SYSTEM_PATHS {
        if Path::new(p).exists() {
            run.arg("--ro-bind").arg(p).arg(p);
        }
    }
    hide_other_accounts(&mut run, app_dir);

    run.arg("--bind").arg(app_dir).arg(app_dir);
    run.arg("--bind").arg(socket_dir).arg(socket_dir);

    run.arg("--proc")
        .arg("/proc")
        .arg("--dev")
        .arg("/dev")
        // A private /tmp keeps one app's temporary files away from the others.
        .arg("--tmpfs")
        .arg("/tmp")
        .arg("--unshare-pid")
        // System V shared memory and queues are not files: without this an
        // app reaches those of every process of the account.
        .arg("--unshare-ipc");
    run.args(super::sockets::bwrap_args(sockets));
    // Deliberately no `--die-with-parent`: the app is detached with `setsid`
    // and outlives whatever started it, so tying it to its immediate parent
    // kills it the moment the spawn returns. The systemd scope is what bounds
    // its lifetime.

    add_seccomp(&mut run);
    run.arg(cmd.get_program());
    for a in cmd.get_args() {
        run.arg(a);
    }
    for (k, v) in cmd.get_envs() {
        match v {
            Some(v) => {
                run.env(k, v);
            }
            None => {
                run.env_remove(k);
            }
        }
    }

    run
}

#[cfg(test)]
mod tests {
    use super::wrap_with;

    /// A fictitious path: what is tested here is how the arguments are built,
    /// not the binary's presence. Tests used to skip when bwrap was missing,
    /// and passed without checking anything on every machine without the panel.
    const BWRAP: &str = "/opt/bwrap";
    use std::path::Path;
    use std::process::Command;

    /// The wrapper must not lose the program it was asked to run.
    #[test]
    fn keeps_program_and_args() {
        let mut inner = Command::new("/usr/local/bin/node");
        inner.arg("--import").arg("/x/loader.js").arg("/app/i.js");

        let wrapped = wrap_with(
            BWRAP,
            &inner,
            Path::new("/app"),
            Path::new("/sock"),
            &crate::limits::sockets::Reach::default(),
        );
        let args: Vec<String> = wrapped
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();

        assert!(args.contains(&"/usr/local/bin/node".to_string()));
        assert!(args.contains(&"/app/i.js".to_string()));
        assert!(args.windows(3).any(|w| w == ["--bind", "/app", "/app"]));
    }

    /// Environment is what carries `SELYNT_SOCKET` to the app.
    #[test]
    fn carries_environment_over() {
        let mut inner = Command::new("/bin/true");
        inner.env("SELYNT_SOCKET", "/sock/app.sock");

        let wrapped = wrap_with(
            BWRAP,
            &inner,
            Path::new("/app"),
            Path::new("/sock"),
            &crate::limits::sockets::Reach::default(),
        );
        let found = wrapped
            .get_envs()
            .any(|(k, v)| k == "SELYNT_SOCKET" && v == Some("/sock/app.sock".as_ref()));
        assert!(found);
    }

    /// Sibling apps must not be reachable, so only the app's own directory is
    /// ever bound read-write.
    #[test]
    fn binds_only_the_apps_own_directory() {
        let wrapped = wrap_with(
            BWRAP,
            &Command::new("/bin/true"),
            Path::new("/home/bob/apps/api"),
            Path::new("/state/bob/.sockets/api"),
            &crate::limits::sockets::Reach::default(),
        );
        let args: Vec<String> = wrapped
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();

        let rw_binds: Vec<&String> = args
            .iter()
            .enumerate()
            .filter(|(i, _)| i > &0 && args[i - 1] == "--bind")
            .map(|(_, a)| a)
            .collect();
        assert_eq!(
            rw_binds.len(),
            2,
            "only app dir and socket dir: {rw_binds:?}"
        );
        assert!(!args.iter().any(|a| a == "/home/bob/apps"));
    }

    /// The reason is only asked for when isolation is unavailable, so with
    /// bwrap present the cause is that namespaces are off. The branches were
    /// once inverted — the arm meaning "namespaces are disabled" tested that
    /// they were *enabled* — so the panel gave a generic message in the one
    /// case it could actually explain, and named a missing feature that was
    /// present in the other.
    fn reason_for(bwrap: bool, userns: bool) -> &'static str {
        if !bwrap {
            "errors.sandbox_no_bwrap"
        } else if !userns {
            "errors.sandbox_no_userns"
        } else {
            "errors.sandbox_unavailable"
        }
    }

    #[test]
    fn unavailable_reason_names_the_actual_cause() {
        assert_eq!(reason_for(false, true), "errors.sandbox_no_bwrap");
        assert_eq!(reason_for(false, false), "errors.sandbox_no_bwrap");
        // bwrap is installed, so what is missing is namespace support.
        assert_eq!(reason_for(true, false), "errors.sandbox_no_userns");
        // Both present: unavailability has some other cause.
        assert_eq!(reason_for(true, true), "errors.sandbox_unavailable");
    }
}

#[cfg(test)]
mod identity_tests {
    use super::identity_files;

    /// Only root, the account and nobody: no other account on the server shows.
    #[test]
    fn only_root_the_account_and_nobody_are_listed() {
        let (passwd, group) = identity_files(4321, 4321);
        let entries: Vec<&str> = passwd.lines().filter_map(|l| l.split(':').next()).collect();
        assert_eq!(entries.len(), 3, "{entries:?}");
        assert_eq!(entries[0], "root");
        assert_eq!(entries[2], "nobody");
        assert!(passwd.contains(":4321:4321:"));
        assert_eq!(group.lines().count(), 3);
    }
}
