//! Filesystem primitives shared across the panel.
//!
//! [`atomic_write`] is why this exists: the panel writes files other processes
//! read concurrently, and a half-written one there is worse than none. Writing
//! to a temporary and renaming makes the swap atomic.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Context, Result};

/// Hands the state tree to the account, leaving `.run` alone.
///
/// `.run` is deliberately root-owned — see `init_state_dir` — so sweeping it
/// into the recursive chown would undo that on every single invocation.
///
/// Runs as root over a tree the account writes to, so each entry's type is
/// read without following symlinks: it only descends into real directories,
/// and only changes the owner of regular files and directories. Sockets,
/// links and FIFOs stay as they are — the sockets are already the account's,
/// created by the app itself.
pub(super) fn chown_recursive(path: &Path, uid: u32, gid: u32) -> Result<()> {
    if path.file_name().is_some_and(|n| n == ".run") {
        return Ok(());
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    let ty = meta.file_type();
    if !(ty.is_dir() || ty.is_file()) {
        return Ok(());
    }
    chown_path(path, uid, gid)?;
    if ty.is_dir() {
        for entry in std::fs::read_dir(path)
            .with_context(|| format!("read_dir {}", path.display()))?
            .flatten()
        {
            chown_recursive(&entry.path(), uid, gid)?;
        }
    }
    Ok(())
}

/// Parses `KEY=VALUE` per line. Lines without `=` are silently skipped.
pub fn parse_kv(content: &str) -> HashMap<String, String> {
    content
        .lines()
        .filter_map(|line| {
            let (k, v) = line.split_once('=')?;
            Some((k.trim().to_string(), v.to_string()))
        })
        .collect()
}

/// Opens an existing path without following symlinks, to change the object itself.
///
/// The binary runs as root and writes into folders the account also writes
/// to; following a link there would let the account choose what root
/// changes. With the descriptor in hand, `fchmod`/`fchown` act on what was
/// opened — there is no window between checking and changing. `O_NONBLOCK`
/// avoids hanging on a FIFO planted in place of the file.
fn open_nofollow(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open {} (no symlinks)", path.display()))?;
    let ty = f.metadata()?.file_type();
    if !(ty.is_file() || ty.is_dir()) {
        anyhow::bail!("{} is neither a file nor a directory", path.display());
    }
    Ok(f)
}

/// Whether the path is a regular file, without following symlinks.
pub fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

/// Whether the path is a real directory, without following symlinks.
pub fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

/// Opens for appending, creating it if missing and truncating first, without
/// following symlinks. For the logs the root side opens on the app's behalf.
pub fn open_log_nofollow(path: &Path, truncate: bool) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    if truncate {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("truncate {}", path.display()))?;
    }
    let f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    if !f.metadata()?.file_type().is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    Ok(f)
}

/// Changes owner and group of the file or directory, refusing symlinks.
pub fn chown_path(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::os::fd::AsRawFd;
    let f = open_nofollow(path)?;
    // SAFETY: the descriptor is valid while `f` lives.
    if unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } != 0 {
        anyhow::bail!(
            "chown {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Changes the mode of the file or directory, refusing symlinks.
pub fn set_perm(path: &Path, mode: u32) -> Result<()> {
    open_nofollow(path)?
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {mode:o} {}", path.display()))
}

/// Writes the whole file at once: a temporary next to it and `rename` over it.
///
/// The temporary has an unpredictable name and is created with
/// `O_EXCL | O_NOFOLLOW`: if anything already holds the name, opening fails
/// instead of following a link. The old fixed name (`.<file>.tmp`) let the
/// account, which writes in the same folders, point it at a system file and
/// make root write there. `rename` replaces the final path itself, even if it
/// is a link, without following it.
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;

    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = path.with_file_name(format!(".{base}.{}.{nonce:x}.tmp", std::process::id()));

    let result = (|| -> Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(content)
            .with_context(|| format!("write {}", tmp.display()))?;
        f.sync_all().ok();
        std::fs::rename(&tmp, path)
            .with_context(|| format!("rename {} → {}", tmp.display(), path.display()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod safe_write_tests {
    use super::{atomic_write, chown_path, set_perm};
    use std::os::unix::fs::PermissionsExt;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("selynt-fs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A link in place of the final file is replaced, not followed: the target
    /// stays intact.
    #[test]
    fn writing_over_a_symlink_replaces_the_link() {
        let d = dir("link");
        let target = d.join("alvo");
        std::fs::write(&target, "INTACTO").unwrap();
        let final_ = d.join("estado");
        std::os::unix::fs::symlink(&target, &final_).unwrap();

        atomic_write(&final_, b"novo").unwrap();

        assert_eq!(std::fs::read_to_string(&target).unwrap(), "INTACTO");
        assert!(
            !std::fs::symlink_metadata(&final_)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&final_).unwrap(), "novo");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// No temporary is left behind, on success or on failure.
    #[test]
    fn no_temporary_file_is_left_behind() {
        let d = dir("tmp");
        atomic_write(&d.join("a"), b"x").unwrap();
        assert!(atomic_write(&d.join("sem-pasta").join("b"), b"x").is_err());
        let leftovers: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The recursive chown of the state directory crosses sockets and links
    /// without aborting and without following links out of the tree. Missed in
    /// the first test: the real directory has the apps' sockets, and the whole
    /// command failed.
    #[test]
    fn recursive_chown_skips_sockets_and_links() {
        let d = dir("rec");
        let fora = dir("rec-fora");
        std::fs::create_dir_all(d.join(".sockets").join("abc")).unwrap();
        let _sock =
            std::os::unix::net::UnixListener::bind(d.join(".sockets/abc/app.sock")).unwrap();
        std::fs::write(fora.join("alheio"), "x").unwrap();
        std::os::unix::fs::symlink(&fora, d.join("link-dir")).unwrap();
        std::fs::write(d.join("locale"), "pt-br").unwrap();

        // For its own owner, chown is allowed even without root.
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        super::chown_recursive(&d, uid, gid).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&fora);
    }

    /// Mode and owner refuse a link instead of changing what it points to.
    #[test]
    fn mode_and_owner_refuse_symlinks() {
        let d = dir("perm");
        let target = d.join("alvo");
        std::fs::write(&target, "x").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = d.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(set_perm(&link, 0o777).is_err());
        assert!(chown_path(&link, 0, 0).is_err());
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "o alvo do link foi alterado");

        // On the file itself, it works.
        set_perm(&target, 0o640).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        let _ = std::fs::remove_dir_all(&d);
    }
}
