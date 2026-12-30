//! The app's console: lines written to its standard input while it runs.
//!
//! The app gets a FIFO in `.run/` as stdin. Opened read-write by the app's own
//! descriptor, it never reaches end-of-file when a writer goes away — many
//! programs quit on EOF — and it disappears as a reader the moment the app
//! dies, which is how `console` tells a stopped app apart.
//!
//! What a line means is the app's business: the panel only refuses what cannot
//! be one line (a newline, a NUL, more than [`MAX_LINE`] bytes).

use std::fs::File;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::sys::output::{success, system_error, user_error};

/// Longest line accepted, well under `PIPE_BUF`: a write that size is atomic,
/// so two lines sent at once never interleave.
pub const MAX_LINE: usize = 1024;

fn fifo_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join(".run").join(format!("{name}.console"))
}

/// Whether `line` can go to the app as one line.
pub fn line_ok(line: &str) -> bool {
    line.len() <= MAX_LINE && !line.contains(['\n', '\r', '\0'])
}

/// Creates the app's FIFO, owned by the account, and opens it as the app's stdin.
///
/// May run as root in `.run/`, a directory the account can write to (sticky):
/// whatever is there is removed first, `mkfifo` never follows a link, and the
/// descriptor is checked to be the FIFO just made. On any failure the app still
/// starts, with no console.
pub fn open_for_app(state_dir: &Path, name: &str, uid: u32, gid: u32) -> Option<File> {
    use std::os::fd::AsRawFd;

    let path = fifo_path(state_dir, name);
    let _ = std::fs::remove_file(&path);
    if let Err(e) = nix::unistd::mkfifo(
        &path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    ) {
        crate::sys::output::debug(format!("console fifo for '{name}': {e}"));
        return None;
    }
    // Non-blocking only for the open itself; read-write never waits anyway.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.file_type().is_fifo() || meta.nlink() != 1 {
        return None;
    }
    let fd = f.as_raw_fd();
    unsafe {
        if libc::fchown(fd, uid, gid) != 0 {
            return None;
        }
        // The app reads it as a normal, blocking stdin.
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) != 0 {
            return None;
        }
    }
    Some(f)
}

/// Removes the app's FIFO, once it has stopped or is gone.
pub fn remove(state_dir: &Path, name: &str) {
    let _ = std::fs::remove_file(fifo_path(state_dir, name));
}

/// Sends one line to the app's stdin. Runs as the account.
pub fn cmd_console(state_dir: &Path, name: &str, line: &str, dbg: Option<&Value>) -> ! {
    use std::io::Write;

    if !super::validate_safe_component(name) {
        user_error("invalid_name", "invalid app name");
    }
    if !line_ok(line) {
        user_error(
            "invalid_line",
            &format!("a console line is one line of at most {MAX_LINE} bytes"),
        );
    }
    if crate::sys::state::load_app_meta(state_dir, name).is_err() {
        user_error("app_not_found", &format!("app '{name}' not found"));
    }
    // A stopped app has no FIFO at all: say it is stopped, not that it lacks one.
    if super::get_status(state_dir, name).0 != "RUNNING" {
        user_error("app_not_running", &format!("app '{name}' is not running"));
    }

    let path = fifo_path(state_dir, name);
    // Non-blocking: with no reader the open fails at once (ENXIO) instead of
    // waiting for an app that is not there.
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
            user_error("app_not_running", &format!("app '{name}' is not running"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => user_error(
            "console_unavailable",
            &format!("app '{name}' has no console: restart it to get one"),
        ),
        Err(e) => system_error("console_open_failed", &e.to_string()),
    };
    let own = nix::unistd::getuid().as_raw();
    match f.metadata() {
        Ok(m) if m.file_type().is_fifo() && m.uid() == own => {}
        _ => user_error(
            "console_unavailable",
            &format!("app '{name}' has no console: restart it to get one"),
        ),
    }

    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    match f.write(&buf) {
        Ok(n) if n == buf.len() => success(super::with_debug(json!({ "sent": true }), dbg)),
        Ok(_) => system_error("console_write_failed", "short write"),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => user_error(
            "console_busy",
            "the app is not reading its console: try again later",
        ),
        Err(e) => system_error("console_write_failed", &e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_rules() {
        assert!(line_ok(""));
        assert!(line_ok("say hello world"));
        assert!(line_ok(&"a".repeat(MAX_LINE)));
        assert!(!line_ok(&"a".repeat(MAX_LINE + 1)));
        assert!(!line_ok("stop\nrm"));
        assert!(!line_ok("a\rb"));
        assert!(!line_ok("a\0b"));
    }

    #[test]
    fn fifo_carries_lines_and_never_ends() {
        use std::io::{BufRead, BufReader, Write};
        let dir = std::env::temp_dir().join(format!("selynt-console-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".run")).unwrap();
        // A stale regular file in the way is replaced.
        std::fs::write(fifo_path(&dir, "x"), b"old").unwrap();
        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();
        let stdin = open_for_app(&dir, "x", uid, gid).expect("fifo");

        for l in ["one", "two"] {
            let mut w = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(fifo_path(&dir, "x"))
                .unwrap();
            w.write_all(format!("{l}\n").as_bytes()).unwrap();
        } // every writer gone: the reader still sees no EOF
        let mut r = BufReader::new(stdin);
        let mut s = String::new();
        r.read_line(&mut s).unwrap();
        r.read_line(&mut s).unwrap();
        assert_eq!(s, "one\ntwo\n");

        drop(r);
        let e = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(fifo_path(&dir, "x"))
            .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENXIO));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
