//! Writes to an app's `.app` metadata, performed while still root.
//!
//! The `.app` is the only state that says *what to execute*; everything else
//! under `.run` is observable state the account may write. So it is written
//! here and left owned by root: an app shares its account's uid and could
//! otherwise forge one and have the panel launch it — not an escalation, but a
//! way to sabotage a neighbour.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::sys::fs::{atomic_write, chown_path, set_perm};

/// Owner and mode for `.app` files: readable by the account, writable only by
/// root. The panel reads this after the privilege drop, so it cannot be 0600.
const APP_FILE_MODE: u32 = 0o640;

/// Path of an app's metadata file.
pub fn app_file_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join(".run").join(format!("{name}.app"))
}

/// Writes an app's metadata as root, leaving it unwritable by the account.
///
/// `gid` is the account's group, so the panel can still read the file after
/// dropping privileges.
pub fn write_as_root(path: &Path, content: &str, gid: u32) -> Result<(), String> {
    atomic_write(path, content.as_bytes()).map_err(|e| format!("{e:#}"))?;
    // Root owns it; the account's group only reads.
    chown_path(path, 0, gid).map_err(|e| format!("{e:#}"))?;
    set_perm(path, APP_FILE_MODE).map_err(|e| format!("{e:#}"))?;
    Ok(())
}

/// Refuses a value that does not fit on one line of the `.app`.
///
/// The format is one `key=value` per line: a line break in a caller-supplied
/// value would add a key — `cwd=`, `node_version=` — to the file that says
/// what to execute. Checked here, by the writer, not only after the privilege
/// drop, when the file has already been written.
fn check_line(field: &str, value: &str) -> Result<(), (String, String)> {
    if value.contains(['\n', '\r', '\0']) {
        return Err((
            "invalid_value".into(),
            format!("{field} must not contain line breaks or null bytes"),
        ));
    }
    Ok(())
}

/// Rewrites one `key=value` in an existing `.app`, appending it when absent.
///
/// Returns the new contents, or `None` when the file cannot be read.
pub fn rewrite_key(path: &Path, key: &str, value: &str) -> Option<String> {
    let current = std::fs::read_to_string(path).ok()?;
    let mut found = false;
    let mut out = String::with_capacity(current.len() + value.len());
    for line in current.lines() {
        if let Some((k, _)) = line.split_once('=')
            && k.trim() == key
        {
            let _ = writeln!(out, "{key}={value}");
            found = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !found {
        let _ = writeln!(out, "{key}={value}");
    }
    Some(out)
}

/// Creates an app's `.app` from the arguments of `add`, as root.
///
/// Fails if the app already exists — the exclusive create is what makes two
/// concurrent `add` calls for the same name safe.
pub fn create_for_add(
    state_dir: &Path,
    args: &super::commands::AddArgs<'_>,
    username: &str,
    gid: u32,
) -> Result<(), (String, String)> {
    let path = app_file_path(state_dir, args.name);

    if path.exists() {
        return Err((
            "app_exists".into(),
            format!("app '{}' already exists", args.name),
        ));
    }

    // The socket directory comes from a hash of the name: two apps of the
    // account must not land on the same one, or one would delete the other's
    // socket. Unlikely with 64 bits, but checked, not assumed.
    let id = crate::sys::state::socket_id(args.name);
    if let Some(other) = crate::sys::state::list_app_names(state_dir)
        .into_iter()
        .find(|n| n != args.name && crate::sys::state::socket_id(n) == id)
    {
        return Err((
            "socket_id_collision".into(),
            format!(
                "app '{}' maps to the same socket directory as '{other}'",
                args.name
            ),
        ));
    }

    // Check the working directory *before* writing anything.
    //
    // `cmd_add` validates too, but only after the drop — by then this has
    // already created the file. A rejected `cwd` used to leave a root-owned
    // `.app` behind: the command answered `cwd_outside_home`, and the app still
    // listed and still started, running code from wherever the caller pointed.
    let home = super::super::sys::auth::lookup_home(username).ok_or_else(|| {
        (
            "invalid_cwd".to_string(),
            format!("could not resolve home directory for '{username}'"),
        )
    })?;
    let cwd = args.cwd.map_or_else(
        || super::validate::default_cwd(&home, args.name),
        str::to_string,
    );

    if let Some(err) = super::validate::cwd_refusal(&cwd, Path::new(&home)) {
        return Err(err);
    }

    // One app inside another's directory is refused: deleting the outer one
    // with its directory would take the inner one along, and each would see
    // the other's files. Sharing the very same directory stays allowed —
    // `remove --delete-dir` asks for confirmation in that case.
    if let Some((other, _)) = super::validate::overlapping_apps(state_dir, args.name, &cwd)
        .into_iter()
        .find(|(_, o)| *o == super::validate::Overlap::Nested)
    {
        return Err((
            "cwd_nested".into(),
            format!("the directory is inside, or contains, the directory of app '{other}'"),
        ));
    }

    for (field, value) in [
        ("type", args.app_type),
        ("cwd", cwd.as_str()),
        ("entry", args.entry),
        ("host", args.host),
        ("domain", args.domain.unwrap_or("")),
        ("subdomain", args.subdomain.unwrap_or("")),
        ("node_version", args.node_version.unwrap_or("")),
    ] {
        check_line(field, value)?;
    }
    super::args::validate(args.app_args)?;

    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let content = format!(
        "type={t}\ncwd={cwd}\nentry={entry}\nhost={host}\ndomain={d}\nsubdomain={s}\nnode_version={nv}\nargs={a}\ncreated_at={created_at}\n",
        t = args.app_type,
        entry = args.entry,
        host = args.host,
        d = args.domain.unwrap_or(""),
        s = args.subdomain.unwrap_or(""),
        nv = args.node_version.unwrap_or(""),
        a = super::args::encode(args.app_args),
    );

    write_as_root(&path, &content, gid).map_err(|e| ("write_failed".into(), e))
}

/// Updates one key of an existing `.app`, as root.
pub fn update_key(
    state_dir: &Path,
    name: &str,
    key: &str,
    value: &str,
    gid: u32,
) -> Result<(), (String, String)> {
    check_line(key, key)?;
    check_line(key, value)?;
    let path = app_file_path(state_dir, name);
    let Some(content) = rewrite_key(&path, key, value) else {
        return Err(("app_not_found".into(), format!("app '{name}' not found")));
    };
    write_as_root(&path, &content, gid).map_err(|e| ("write_failed".into(), e))
}

/// Deletes an app's `.app`, as root. Only root can, now that it owns the file.
///
/// Called from the prelude *before* the account's own cleanup: removal is the
/// one operation where losing the metadata early is harmless, since `cmd_remove`
/// has already loaded it. Anything that reads it afterwards is looking at an app
/// that is being deleted.
pub fn remove(state_dir: &Path, name: &str) {
    let _ = std::fs::remove_file(app_file_path(state_dir, name));
}

#[cfg(test)]
mod tests {
    use super::rewrite_key;
    use std::io::Write;

    /// Tagged per test: they run in parallel and would otherwise share a path.
    fn tmp_with(tag: &str, content: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("selynt-appfile-{tag}-{}", std::process::id()));
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        p
    }

    #[test]
    fn replaces_an_existing_key_in_place() {
        let p = tmp_with("replace", "type=node\nnode_version=/old\nentry=i.js\n");
        let out = rewrite_key(&p, "node_version", "/new").unwrap();
        assert_eq!(out, "type=node\nnode_version=/new\nentry=i.js\n");
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn appends_a_key_that_is_not_there() {
        let p = tmp_with("append", "type=node\nentry=i.js\n");
        let out = rewrite_key(&p, "node_version", "/n").unwrap();
        assert!(out.ends_with("node_version=/n\n"));
        assert!(out.starts_with("type=node\n"));
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn missing_file_yields_none() {
        assert!(rewrite_key(std::path::Path::new("/nonexistent-selynt"), "k", "v").is_none());
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::{check_line, update_key};
    /// Every `.app` write has to go through `write_as_root`.
    ///
    /// `apply_memory_max` once had its own copy, writing the file as the
    /// account to keep it readable after the privilege drop. But
    /// `load_app_meta` refuses a `.app` that is not root-owned, so changing an
    /// app's memory cap made it disappear from the panel while its process kept
    /// running — visible only as "the app vanished".
    #[test]
    fn no_other_code_writes_the_app_file() {
        let src = include_str!("commands.rs");
        for line in src.lines() {
            let l = line.trim();
            if l.starts_with("//") {
                continue;
            }
            assert!(
                !(l.contains("atomic_write") && l.contains("app_file")),
                "writes to `.app` must use appfile::write_as_root: {l}"
            );
        }
    }

    /// A line break in any value would add a key to the file that says what to
    /// execute. Refused before anything is read or written.
    #[test]
    fn refuses_values_that_would_add_a_line() {
        assert!(check_line("entry", "app.js").is_ok());
        for bad in ["i.js\nnode_version=/tmp/x", "i.js\rcwd=/", "i\0"] {
            assert!(check_line("entry", bad).is_err(), "{bad:?}");
        }
        let dir = std::env::temp_dir().join(format!("selynt-appfile-inj-{}", std::process::id()));
        let err = update_key(&dir, "x", "entry", "a\nnode_version=/tmp/x", 0).unwrap_err();
        assert_eq!(err.0, "invalid_value");
        let err = update_key(&dir, "x", "entry\nnode_version", "a", 0).unwrap_err();
        assert_eq!(err.0, "invalid_value");
    }
}
