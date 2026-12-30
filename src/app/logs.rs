//! Reading and trimming an application's log files.
//!
//! Each start begins a fresh log; the previous run's is kept beside it under
//! its date (`<app>.out.<YYYYmmdd-HHMMSS>.log`), the last [`LOG_ARCHIVES`] of
//! each stream. Read from the end — a log can be far larger than the few lines the interface
//! asks for. Escape sequences are stripped: the output lands in HTML and the
//! log is written by the customer's own process.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::sys::fs::atomic_write;

const LOG_TAIL_CHUNK: u64 = 8192;
const LOG_ROTATE_MAX_BYTES: u64 = 50 * 1024 * 1024;
const LOG_ROTATE_KEEP_LINES: usize = 5000;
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
    let mut old = archives(dir, &stem);
    if old.len() > LOG_ARCHIVES {
        old.sort();
        for f in &old[..old.len() - LOG_ARCHIVES] {
            let _ = std::fs::remove_file(dir.join(f));
        }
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
