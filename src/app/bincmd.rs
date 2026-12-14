//! Commands a binary app declares for the panel, in `selynt.json`.
//!
//! A Node app has `package.json` scripts; a compiled binary has nothing the
//! panel could list. This file is the equivalent: named argument lists the
//! customer wants one click away (`migrate`, `--version`, a cache purge).
//!
//! ```json
//! { "commands": { "migrate": ["migrate", "--yes"], "version": ["--version"] } }
//! ```
//!
//! Each command is the app's own entry file run with those arguments — never
//! another program, and never through a shell. The file is the account's, so
//! it is read as the account, like `.env`.

use std::path::Path;

use serde_json::Value;

/// The file, in the app's directory.
pub const FILE: &str = "selynt.json";

/// Maximum number of declared commands.
pub const MAX_COMMANDS: usize = 64;

/// A declared command: its name and the arguments it runs the entry with.
pub type Declared = (String, Vec<String>);

/// Why the declared commands could not be used.
#[derive(Debug, PartialEq, Eq)]
pub enum Problem {
    /// No `selynt.json`, or the account cannot read it.
    Missing,
    /// The file exists but breaks the format; the message says where.
    Invalid(String),
}

/// Reads `<cwd>/selynt.json` as account `uid`/`gid`.
pub fn load(cwd: &Path, uid: u32, gid: u32) -> Result<Vec<Declared>, Problem> {
    let raw = super::dotenv::read_as(&cwd.join(FILE), uid, gid).ok_or(Problem::Missing)?;
    parse(&raw).map_err(Problem::Invalid)
}

/// Parses the file. Strict: one bad entry invalidates the file, so a typo is
/// reported instead of making a command silently disappear from the list.
pub fn parse(raw: &str) -> Result<Vec<Declared>, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("not valid JSON: {e}"))?;
    let Some(map) = v.get("commands") else {
        return Ok(Vec::new());
    };
    let map = map
        .as_object()
        .ok_or_else(|| "\"commands\" must be an object".to_string())?;
    if map.len() > MAX_COMMANDS {
        return Err(format!("at most {MAX_COMMANDS} commands"));
    }
    let mut out = Vec::with_capacity(map.len());
    for (name, argv) in map {
        if !super::commands::is_safe_script_name(name) {
            return Err(format!("command name {name:?} is not acceptable"));
        }
        let argv: Vec<String> = argv
            .as_array()
            .and_then(|a| a.iter().map(|x| x.as_str().map(String::from)).collect())
            .ok_or_else(|| format!("command {name:?} must be a list of strings"))?;
        super::args::validate(&argv).map_err(|(_, m)| format!("command {name:?}: {m}"))?;
        out.push((name.clone(), argv));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn reads_declared_commands_sorted() {
        let c = parse(r#"{"commands":{"version":["--version"],"migrate":["migrate","--yes"]}}"#)
            .unwrap();
        assert_eq!(c[0].0, "migrate");
        assert_eq!(c[0].1, ["migrate", "--yes"]);
        assert_eq!(c[1].0, "version");
    }

    #[test]
    fn no_commands_key_means_none() {
        assert_eq!(parse(r#"{"other":1}"#).unwrap(), Vec::new());
    }

    #[test]
    fn refuses_malformed_entries() {
        for bad in [
            "not json",
            r#"{"commands":[]}"#,
            r#"{"commands":{"-x":["a"]}}"#,
            r#"{"commands":{"a b":["a"]}}"#,
            r#"{"commands":{"m":"migrate"}}"#,
            r#"{"commands":{"m":["a",1]}}"#,
            "{\"commands\":{\"m\":[\"a\\nb\"]}}",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
