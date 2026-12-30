//! Keeps the sockets of isolated apps current while the apps run.
//!
//! Binding a socket file into a sandbox pins its inode. A service that restarts
//! creates another socket, and the app would keep the dead one until its own
//! restart; a service that was down when the app started would never show up.
//!
//! So the sandbox gets a directory instead, one per account, and links from the
//! advertised paths into it. Each entry (a *slot*) is a mount point where root
//! binds the socket that is live right now. The directory sits on a shared
//! mount: replacing a slot's mount here reaches the sandboxes already running.
//!
//! A slot is only ever filled with what [`super::sockets::resolve`] grants at
//! that moment, so whoever serves the socket is checked again at every change —
//! and a socket the admin turns off leaves the running apps too.

use std::ffi::CString;
use std::hash::{Hash, Hasher};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::sockets::{Granted, Inventory, Origin};
use crate::sys::output::debug;

/// Root of the per-account directories: a tmpfs of its own, gone on reboot.
pub const BASE: &str = "/run/selynt-sockets";

/// Signature of the last complete refresh, so an idle sweep costs little.
const SIGNATURE: &str = ".signature";

/// The directory of an account.
pub fn account_dir(uid: u32) -> PathBuf {
    Path::new(BASE).join(uid.to_string())
}

/// The slot of a socket, named after the path it is advertised under.
pub fn slot_name(announced: &Path) -> String {
    crate::sys::state::socket_id(&announced.to_string_lossy())
}

fn c_path(p: &Path) -> Result<CString> {
    CString::new(p.as_os_str().as_bytes()).context("path with NUL")
}

fn mount(
    source: Option<&Path>,
    target: &Path,
    fs: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<()> {
    let source = source.map(c_path).transpose()?;
    let target_c = c_path(target)?;
    let fs = fs.map(CString::new).transpose()?;
    let data = data.map(CString::new).transpose()?;
    let ptr = |c: &Option<CString>| c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
    // SAFETY: every pointer is null or a NUL-terminated string outliving the call.
    let rc = unsafe {
        libc::mount(
            ptr(&source),
            target_c.as_ptr(),
            ptr(&fs),
            flags,
            ptr(&data).cast(),
        )
    };
    if rc != 0 {
        bail!(
            "mount {}: {}",
            target.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Removes every mount stacked on `target`. Not being a mount point is fine.
fn unmount(target: &Path) {
    let Ok(c) = c_path(target) else { return };
    // Bounded: a slot never holds more than one mount, except after a crash.
    for _ in 0..16 {
        // SAFETY: a valid NUL-terminated string.
        if unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } != 0 {
            return;
        }
    }
}

/// Whether the base is mounted: a tmpfs of its own has another device number.
fn base_mounted() -> bool {
    let dev = |p: &str| std::fs::symlink_metadata(p).map(|m| m.dev()).ok();
    matches!((dev(BASE), dev("/run")), (Some(a), Some(b)) if a != b)
}

fn ensure_base() -> Result<()> {
    if base_mounted() {
        return Ok(());
    }
    // Mounted in a private namespace, the slots would never reach the timer
    // that refreshes them, nor the apps started from elsewhere.
    let ns = |p: &str| std::fs::read_link(p).ok();
    if ns("/proc/self/ns/mnt") != ns("/proc/1/ns/mnt") {
        bail!("not in the host's mount namespace");
    }
    match std::fs::DirBuilder::new().mode(0o711).create(BASE) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(e).context(format!("mkdir {BASE}"));
        }
        _ => {}
    }
    let base = Path::new(BASE);
    mount(
        Some(Path::new("selynt-sockets")),
        base,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        Some("mode=0711,size=4m"),
    )?;
    if let Err(e) = mount(None, base, None, libc::MS_SHARED, None) {
        unmount(base);
        return Err(e);
    }
    Ok(())
}

/// Serializes changes to the slots; released when dropped.
struct Lock(#[allow(dead_code)] std::fs::File);

impl Lock {
    fn acquire() -> Result<Self> {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(Path::new(BASE).join(".lock"))?;
        // SAFETY: a valid descriptor, owned by `f`.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error()).context("flock");
        }
        Ok(Self(f))
    }
}

/// Opens the granted socket itself, refusing anything that changed since it was
/// resolved.
///
/// An account's socket sits in a folder the account writes to: between the
/// check and the mount it could swap in a link to a socket of root's, and root
/// would hand it over. The descriptor is what gets checked and mounted.
fn open_checked(g: &Granted, uid: u32) -> Result<std::fs::File> {
    // Not `OpenOptions`: it drops the bits of `O_ACCMODE` from custom flags, and
    // musl counts `O_PATH` among them — a plain open of a socket always fails.
    let path = c_path(&g.real)?;
    // SAFETY: a valid NUL-terminated string.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("open {}", g.real.display()));
    }
    // SAFETY: just opened, and owned by nobody else.
    let f = unsafe { std::fs::File::from_raw_fd(fd) };
    let m = f.metadata()?;
    if !m.file_type().is_socket() {
        bail!("{} is no longer a socket", g.real.display());
    }
    if g.origin == Origin::Account && m.uid() != uid {
        bail!("{} changed owner", g.real.display());
    }
    if std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))? != g.real {
        bail!("{} now resolves elsewhere", g.real.display());
    }
    Ok(f)
}

/// Puts the socket in its slot. Does nothing when it is already the one there.
fn fill(slot: &Path, g: &Granted, uid: u32) -> Result<bool> {
    let f = open_checked(g, uid)?;
    let live = f.metadata()?;
    // The mount keeps the old inode alive, so its number cannot be reused: the
    // same device and inode means the same socket.
    if std::fs::symlink_metadata(slot).is_ok_and(|m| (m.dev(), m.ino()) == (live.dev(), live.ino()))
    {
        return Ok(false);
    }
    unmount(slot);
    if std::fs::symlink_metadata(slot).is_err() {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .open(slot)
            .with_context(|| format!("create {}", slot.display()))?;
    }
    let source = PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
    mount(Some(&source), slot, None, libc::MS_BIND, None)?;
    Ok(true)
}

/// Brings an account's slots in line with what it is granted. Returns how many
/// changed; an error in one slot does not stop the others.
fn apply(dir: &Path, uid: u32, granted: &[Granted]) -> (usize, bool) {
    let mut changed = 0;
    let mut complete = true;
    let mut filled: Vec<String> = Vec::new();
    for g in granted {
        let name = slot_name(&g.announced);
        match fill(&dir.join(&name), g, uid) {
            Ok(c) => changed += usize::from(c),
            Err(e) => {
                debug(format!("sockhub: {e:#}"));
                complete = false;
                continue;
            }
        }
        filled.push(name);
    }
    // Whatever is no longer granted leaves the running apps as well.
    let dev = std::fs::symlink_metadata(dir).map(|m| m.dev()).ok();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if filled.iter().any(|n| e.file_name() == n.as_str()) {
            continue;
        }
        let mounted = std::fs::symlink_metadata(e.path())
            .is_ok_and(|m| Some(m.dev()) != dev || m.file_type().is_socket());
        if mounted {
            unmount(&e.path());
            changed += 1;
        }
    }
    (changed, complete)
}

/// Creates the account's directory and fills it. Root side only.
///
/// `root:<group>` `0750`: the slot is a second path to the socket, and through
/// it another account would skip the permissions of the folders above the
/// original.
pub fn prepare(uid: u32, gid: u32, granted: &[Granted]) -> Result<PathBuf> {
    ensure_base()?;
    let _lock = Lock::acquire()?;
    let dir = account_dir(uid);
    if !crate::sys::fs::is_real_dir(&dir) {
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        crate::sys::fs::chown_path(&dir, 0, gid)?;
        crate::sys::fs::set_perm(&dir, 0o750)?;
    }
    apply(&dir, uid, granted);
    Ok(dir)
}

/// What a refresh depends on: who listens where, and the admin's choices.
///
/// Only what could be granted counts. Services on the refused list open and
/// close sockets all day, and none of that changes the outcome.
fn signature() -> String {
    let mut h = std::hash::DefaultHasher::new();
    for (ino, path) in super::sockets::candidates_listening() {
        ino.hash(&mut h);
        std::fs::symlink_metadata(&path)
            .map(|m| (m.dev(), m.ino()))
            .ok()
            .hash(&mut h);
        path.hash(&mut h);
    }
    super::sockets::config_text().hash(&mut h);
    format!("{:016x}", h.finish())
}

/// Refreshes every account that has a directory. Returns how many slots changed.
///
/// Runs from the timer. Without a change in who listens, it reads one file from
/// `/proc` and stops.
pub fn refresh_all() -> usize {
    if !base_mounted() {
        return 0;
    }
    let Ok(_lock) = Lock::acquire() else { return 0 };
    let file = Path::new(BASE).join(SIGNATURE);
    // Taken before the scan: a change during it is caught by the next sweep.
    let sig = signature();
    if std::fs::read_to_string(&file).is_ok_and(|s| s == sig) {
        return 0;
    }

    let inv = Inventory::scan();
    let mut changed = 0;
    let mut complete = true;
    for (state_dir, username) in crate::sys::state::list_accounts() {
        let Some((uid, _)) = crate::sys::auth::lookup_user_ids(&username) else {
            continue;
        };
        let dir = account_dir(uid);
        if !crate::sys::fs::is_real_dir(&dir) {
            continue;
        }
        let granted = super::sockets::granted_with(&state_dir, &username, uid, &inv);
        let (c, ok) = apply(&dir, uid, &granted);
        changed += c;
        complete &= ok;
    }
    // Something failed: no signature, so the next sweep tries again.
    if complete {
        let _ = crate::sys::fs::atomic_write(&file, sig.as_bytes());
    } else {
        let _ = std::fs::remove_file(&file);
    }
    changed
}

/// Undoes everything, on uninstall.
pub fn remove() {
    if base_mounted() {
        unmount(Path::new(BASE));
    }
    let _ = std::fs::remove_dir(BASE);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn granted(p: &Path, origin: Origin) -> Granted {
        Granted {
            real: p.to_path_buf(),
            announced: p.to_path_buf(),
            origin,
        }
    }

    /// Between the check and the mount, the account may swap its socket for a
    /// link to somebody else's: the link is refused, not followed.
    #[test]
    fn refuses_a_socket_swapped_for_a_link_or_of_another_owner() {
        let d = std::env::temp_dir().join(format!("selynt-hub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let d = std::fs::canonicalize(&d).unwrap();
        let real = d.join("a.sock");
        let _l = std::os::unix::net::UnixListener::bind(&real).unwrap();
        let link = d.join("b.sock");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let plain = d.join("c.sock");
        std::fs::write(&plain, "").unwrap();
        let me = nix::unistd::getuid().as_raw();

        assert!(open_checked(&granted(&real, Origin::Account), me).is_ok());
        assert!(open_checked(&granted(&link, Origin::Account), me).is_err());
        assert!(open_checked(&granted(&plain, Origin::Account), me).is_err());
        assert!(open_checked(&granted(&real, Origin::Account), me + 1).is_err());

        // A link in a folder on the way is noticed as well.
        let via = d.join("via");
        std::os::unix::fs::symlink(&d, &via).unwrap();
        assert!(open_checked(&granted(&via.join("a.sock"), Origin::Account), me).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn slots_are_stable_and_distinct() {
        let a = slot_name(Path::new("/run/mysql/mysql.sock"));
        assert_eq!(a, slot_name(Path::new("/run/mysql/mysql.sock")));
        assert_ne!(a, slot_name(Path::new("/tmp/mysql.sock")));
    }
}
