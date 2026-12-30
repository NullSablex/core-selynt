//! Reading and trimming an application's log files.
//!
//! Each start begins a fresh log; the previous run's is kept beside it under
//! its date (`<app>.out.<YYYYmmdd-HHMMSS>.log`), the last [`LOG_ARCHIVES`] of
//! each stream. Read from the end — a log can be far larger than the few lines the interface
//! asks for. Escape sequences are stripped: the output lands in HTML and the
//! log is written by the customer's own process.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::sys::fs::atomic_write;

const LOG_TAIL_CHUNK: u64 = 8192;
const LOG_ROTATE_MAX_BYTES: u64 = 50 * 1024 * 1024;
const LOG_ROTATE_KEEP_LINES: usize = 5000;
/// Size at which a running app's log is cut and archived by the sweep.
pub const LOG_LIVE_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Past runs kept per stream.
pub(super) const LOG_ARCHIVES: usize = 7;

/// Removes ANSI escape sequences (CSI/OSC and the shorter two-byte forms) from
/// `s`, leaving the plain text.
pub(super) fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();

    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.next() {
            // CSI: params/intermediates, then a final byte in @..~
            Some('[') => {
                for c in chars.by_ref() {
                    if ('\x40'..='\x7e').contains(&c) {
                        break;
                    }
                }
            }
            // OSC: runs until BEL or the ST sequence (ESC \).
            Some(']') => {
                let mut prev_esc = false;
                for c in chars.by_ref() {
                    if c == '\x07' || (prev_esc && c == '\\') {
                        break;
                    }
                    prev_esc = c == '\x1b';
                }
            }
            // Two-byte escapes (ESC c, ESC =, …): drop both.
            Some(_) => {}
            None => break,
        }
    }
    out
}

/// Efficient tail: reads back from EOF in `LOG_TAIL_CHUNK`-sized blocks until
/// at least `n` newlines have been seen, then returns the last `n` lines.
pub(super) fn read_tail(path: &Path, n: usize) -> Vec<String> {
    if n == 0 {
        return Vec::new();
    }

    let Ok(mut file) = std::fs::File::open(path) else {
        return Vec::new();
    };

    let Ok(size) = file.seek(SeekFrom::End(0)) else {
        return Vec::new();
    };

    if size == 0 {
        return Vec::new();
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut newlines: usize = 0;
    let mut cursor = size;

    while cursor > 0 && newlines <= n {
        let to_read = LOG_TAIL_CHUNK.min(cursor);
        cursor -= to_read;

        if file.seek(SeekFrom::Start(cursor)).is_err() {
            break;
        }
        let Ok(to_read_usize) = usize::try_from(to_read) else {
            break;
        };
        let mut chunk = vec![0u8; to_read_usize];
        if file.read_exact(&mut chunk).is_err() {
            break;
        }

        #[allow(clippy::naive_bytecount)]
        let chunk_newlines = chunk.iter().filter(|&&b| b == b'\n').count();
        newlines += chunk_newlines;

        chunk.extend_from_slice(&buf);
        buf = chunk;
    }

    let s = String::from_utf8_lossy(&buf);
    let lines: Vec<String> = s.lines().map(str::to_owned).collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].to_vec()
}

/// Moves the previous run's log aside under its date, and prunes the oldest.
///
/// Runs as root in the account's folder: only a regular file is moved (a link
/// is left alone, never followed), and pruning unlinks names, never targets.
/// One past the size cap is cut to its last lines first, so a runaway log does
/// not get kept seven times.
pub(super) fn archive_previous(path: &Path) {
    let Some(meta) = std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.file_type().is_file() && m.len() > 0)
    else {
        return;
    };
    if meta.len() > LOG_ROTATE_MAX_BYTES {
        let content = read_tail(path, LOG_ROTATE_KEEP_LINES).join("\n") + "\n";
        let _ = atomic_write(path, content.as_bytes());
    }
    let (Some(dir), Some(stem)) = (path.parent(), archive_stem(path)) else {
        return;
    };
    let when = meta.modified().map_or_else(|_| stamp(now()), stamp);
    let mut target = dir.join(format!("{stem}.{when}.log"));
    let mut n = 1;
    while target.exists() {
        target = dir.join(format!("{stem}.{when}-{n}.log"));
        n += 1;
    }
    if std::fs::rename(path, &target).is_err() {
        return;
    }
    prune(dir, &stem);
}

/// Cuts every running app's log past [`LOG_LIVE_MAX_BYTES`], keeping the cut
/// part as a dated archive. Called by the periodic sweep, as root.
///
/// The app writes with `O_APPEND`, so the file is copied and then truncated in
/// place: the app's descriptor keeps pointing at it and carries on from the
/// start. A line written between the copy and the truncation is lost — the
/// price of not touching the app.
///
/// The work itself runs in a child that is the account (its uid, its gid, no
/// supplementary groups): the folder is the account's, and a link in it must
/// never lead root to create or truncate a file elsewhere. Root only looks at
/// sizes first, so an account with nothing to cut costs no process.
pub fn rotate_oversized() -> usize {
    let mut cut = 0;
    for (state_dir, username) in crate::sys::state::list_accounts() {
        let Some((uid, gid)) = crate::sys::auth::lookup_user_ids(&username) else {
            continue;
        };
        let logs: Vec<PathBuf> = crate::sys::state::list_app_names(&state_dir)
            .iter()
            .filter_map(|n| {
                let meta = crate::sys::state::load_app_meta(&state_dir, n).ok()?;
                Some([
                    ("out", meta.cwd.clone(), n.clone()),
                    ("err", meta.cwd, n.clone()),
                ])
            })
            .flatten()
            .map(|(k, cwd, n)| Path::new(&cwd).join("logs").join(format!("{n}.{k}.log")))
            .filter(|p| oversized(p))
            .collect();
        if !logs.is_empty() {
            // The child reports how many it actually cut: one it could not
            // open as the account counts for nothing.
            let done = || {
                let n = logs.iter().filter(|p| cut_live(p)).count();
                u8::try_from(n).unwrap_or(u8::MAX)
            };
            cut += usize::from(as_account(uid, gid, done).unwrap_or(0));
        }
    }
    cut
}

fn oversized(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_type().is_file() && m.len() > LOG_LIVE_MAX_BYTES)
}

/// Copies the live log to a dated archive and empties it, as the account.
/// True if it did.
fn cut_live(path: &PathBuf) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    let open = |w: bool| {
        std::fs::OpenOptions::new()
            .read(!w)
            .write(w)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
    };
    let (Ok(mut src), Some(dir), Some(stem)) = (open(false), path.parent(), archive_stem(path))
    else {
        return false;
    };
    if !src.metadata().is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    let when = stamp(now());
    let mut target = dir.join(format!("{stem}.{when}.log"));
    let mut n = 1;
    while std::fs::symlink_metadata(&target).is_ok() {
        target = dir.join(format!("{stem}.{when}-{n}.log"));
        n += 1;
    }
    let Ok(mut dst) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&target)
    else {
        return false;
    };
    if std::io::copy(&mut src, &mut dst).is_err() {
        let _ = std::fs::remove_file(&target);
        return false;
    }
    let emptied = open(true).is_ok_and(|w| w.set_len(0).is_ok());
    prune(dir, &stem);
    emptied
}

/// Keeps the newest [`LOG_ARCHIVES`] archives of `stem`.
fn prune(dir: &Path, stem: &str) {
    let mut old = archives(dir, stem);
    if old.len() > LOG_ARCHIVES {
        old.sort();
        for f in &old[..old.len() - LOG_ARCHIVES] {
            let _ = std::fs::remove_file(dir.join(f));
        }
    }
}

/// Runs `work` in a forked child that has become the account, and returns
/// what it reported through its exit code; `None` if it never got there.
fn as_account(uid: u32, gid: u32, work: impl FnOnce() -> u8) -> Option<u8> {
    use nix::sys::wait::{WaitStatus, waitpid};
    use nix::unistd::{ForkResult, Gid, Uid, fork, setgid, setgroups, setuid};
    // SAFETY: the sweep is single-threaded, and the child only does plain file
    // work before `_exit`.
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            let ok = setgroups(&[]).is_ok()
                && setgid(Gid::from_raw(gid)).is_ok()
                && setuid(Uid::from_raw(uid)).is_ok()
                && nix::unistd::getuid().as_raw() == uid;
            // 255 is reserved for "could not become the account".
            let code = if ok { i32::from(work().min(254)) } else { 255 };
            unsafe { libc::_exit(code) }
        }
        Ok(ForkResult::Parent { child }) => match waitpid(child, None) {
            Ok(WaitStatus::Exited(_, c)) if (0..255).contains(&c) => u8::try_from(c).ok(),
            _ => None,
        },
        Err(_) => None,
    }
}

/// `logs/app.out.log` → `app.out`.
fn archive_stem(path: &Path) -> Option<String> {
    path.file_name()?
        .to_str()?
        .strip_suffix(".log")
        .map(str::to_string)
}

/// Names of the dated archives of `stem` in `dir`, unsorted.
pub(super) fn archives(dir: &Path, stem: &str) -> Vec<String> {
    let prefix = format!("{stem}.");
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            n.strip_prefix(&prefix)
                .and_then(|r| r.strip_suffix(".log"))
                .is_some_and(|d| {
                    d.len() >= 15
                        && d.as_bytes()[..8].iter().all(u8::is_ascii_digit)
                        && d.as_bytes()[8] == b'-'
                })
        })
        .collect()
}

fn now() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

/// `YYYYmmdd-HHMMSS` in local time, so it matches the clock the user sees.
fn stamp(t: std::time::SystemTime) -> String {
    let secs = t
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .try_into()
        .unwrap_or_default();
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the call.
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return format!("{secs}");
    }
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

#[cfg(test)]
mod archive_tests {
    use super::*;

    #[test]
    fn live_cut_keeps_the_writer_appending() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("selynt-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("b.out.log");
        let mut app = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        app.write_all(b"before\n").unwrap();
        assert!(cut_live(&log));
        app.write_all(b"after\n").unwrap();
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "after\n");
        let kept = archives(&dir, "b.out");
        assert_eq!(kept.len(), 1);
        assert_eq!(
            std::fs::read_to_string(dir.join(&kept[0])).unwrap(),
            "before\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keeps_dated_archives_and_prunes() {
        let dir = std::env::temp_dir().join(format!("selynt-logs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("a.out.log");
        // Old archives, plus names that must never be touched.
        for i in 0..LOG_ARCHIVES {
            std::fs::write(dir.join(format!("a.out.2020010{}-000000.log", i + 1)), "x").unwrap();
        }
        std::fs::write(dir.join("a.err.log"), "keep").unwrap();
        std::fs::write(dir.join("a.out.notes.log"), "keep").unwrap();

        archive_previous(&log); // missing: nothing happens
        std::fs::write(&log, "").unwrap();
        archive_previous(&log); // empty: not archived
        assert!(log.exists());

        std::fs::write(&log, "last run\n").unwrap();
        archive_previous(&log);
        assert!(!log.exists());
        let mut kept = archives(&dir, "a.out");
        kept.sort();
        assert_eq!(kept.len(), LOG_ARCHIVES);
        assert!(!kept.contains(&"a.out.20200101-000000.log".to_string()));
        let newest = kept.last().unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(newest)).unwrap(),
            "last run\n"
        );
        assert!(dir.join("a.err.log").exists() && dir.join("a.out.notes.log").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
