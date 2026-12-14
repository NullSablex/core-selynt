//! The app's `.env`: read with the account's permissions, in the format the
//! `dotenv` libraries accept.
//!
//! The app is launched from the root side, and `.env` is the account's file.
//! Read as root, a `.env` replaced by a link to a root-only file in `key=value`
//! form (a `.my.cnf`, say) would hand its contents to the app. It is read by a
//! process that *is* the account, so it yields only what the account could
//! already read on its own.
//!
//! References (`${VAR}`, `$VAR`, `${VAR:-default}`) see only what came earlier
//! in the file and the panel's own variables — never the environment of
//! whoever invoked the panel, which is not the account's.

use std::path::Path;

/// Reads `<cwd>/.env` as account `uid`/`gid`. Missing or unreadable: empty.
pub fn load(cwd: &Path, uid: u32, gid: u32, panel: &[(&str, &str)]) -> Vec<(String, String)> {
    read_as(&cwd.join(".env"), uid, gid).map_or_else(Vec::new, |s| parse(&s, panel))
}

/// Reads the file in a child process that *is* the account: its uid, its gid
/// and no supplementary groups.
///
/// Switching only fsuid/fsgid is not enough: the root process keeps its
/// caller's supplementary groups — group `root`, coming from sudo — and that
/// is how a `.env` pointing into `/root` (550 root:root) was still read. With
/// `uid` set and a root parent, `Command` calls `setgroups(0)` before switching
/// identity.
pub fn read_as(path: &Path, uid: u32, gid: u32) -> Option<String> {
    use std::os::unix::process::CommandExt;
    let out = std::process::Command::new("/bin/cat")
        .arg("--")
        .arg(path)
        .uid(uid)
        .gid(gid)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Parses the contents of a `.env`.
///
/// - blank lines and `#` comments are skipped; so is a leading `export `;
/// - key: `[A-Za-z_][A-Za-z0-9_]*`, otherwise the line is skipped;
/// - `'…'`: literal, no escapes nor references;
/// - `"…"`: `\n`, `\t`, `\"`, `\\` and references;
/// - unquoted: up to a ` #`, trimmed, with references.
///
/// A reference to something undefined expands to nothing, as in
/// `dotenv-expand`.
pub fn parse(content: &str, panel: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if !valid_key(k) {
            continue;
        }
        let val = value(v.trim(), &out, panel);
        out.retain(|(key, _)| key != k);
        out.push((k.to_string(), val));
    }
    out
}

/// A line's value, already trimmed, according to its quoting.
fn value(v: &str, earlier: &[(String, String)], panel: &[(&str, &str)]) -> String {
    match v.chars().next() {
        Some('\'') => {
            let rest = &v[1..];
            rest.split_once('\'')
                .map_or(rest, |(inner, _)| inner)
                .to_string()
        }
        Some('"') => {
            let rest = &v[1..];
            let inner = closing_quote(rest).map_or(rest, |end| &rest[..end]);
            expand(&unescape(inner), earlier, panel)
        }
        _ => {
            let uncommented = v.find(" #").map_or(v, |i| &v[..i]).trim_end();
            expand(uncommented, earlier, panel)
        }
    }
}

fn valid_key(k: &str) -> bool {
    let mut c = k.chars();
    c.next()
        .is_some_and(|p| p.is_ascii_alphabetic() || p == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// Position of the closing `"`, skipping escaped ones.
fn closing_quote(s: &str) -> Option<usize> {
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        match ch {
            '\\' if !escaped => escaped = true,
            '"' if !escaped => return Some(i),
            _ => escaped = false,
        }
    }
    None
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(ch) = it.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            // `\$` stays `\$` so expansion treats it as a literal.
            Some('$') => out.push_str("\\$"),
            Some(o) => out.push(o),
            None => out.push('\\'),
        }
    }
    out
}

fn lookup<'a>(
    name: &str,
    earlier: &'a [(String, String)],
    panel: &[(&'a str, &'a str)],
) -> Option<&'a str> {
    panel
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| *v)
        .or_else(|| {
            earlier
                .iter()
                .rev()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        })
}

/// Expands an application argument by the same rules as `.env`: it sees the
/// `.env` already read and the panel's variables, nothing from the caller's
/// environment.
pub fn expand_arg(s: &str, env: &[(String, String)], panel: &[(&str, &str)]) -> String {
    expand(s, env, panel)
}

/// Replaces `${VAR}`, `${VAR:-default}` and `$VAR`; `\$` becomes a literal `$`.
fn expand(s: &str, earlier: &[(String, String)], panel: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < s.len() {
        if b[i] == b'\\' && b.get(i + 1) == Some(&b'$') {
            out.push('$');
            i += 2;
            continue;
        }
        if b[i] != b'$' {
            let ch = s[i..].chars().next().unwrap_or_default();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b.get(i + 1) == Some(&b'{')
            && let Some(end) = s[i + 2..].find('}')
        {
            let inner = &s[i + 2..i + 2 + end];
            let (name, default) = inner
                .split_once(":-")
                .map_or((inner, None), |(n, d)| (n, Some(d)));
            match lookup(name, earlier, panel) {
                Some(v) if !v.is_empty() => out.push_str(v),
                _ => out.push_str(default.unwrap_or("")),
            }
            i += 3 + end;
            continue;
        }
        let name: String = s[i + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() || !valid_key(&name) {
            out.push('$');
            i += 1;
            continue;
        }
        out.push_str(lookup(&name, earlier, panel).unwrap_or(""));
        i += 1 + name.len();
    }
    out
}

#[cfg(test)]
// The `${…}` in these tests are `.env` syntax, not Rust formatting.
#[allow(clippy::literal_string_with_formatting_args)]
mod tests {
    use super::parse;

    const PANEL: [(&str, &str); 2] = [
        ("SELYNT_SOCKET", "/state/u/.sockets/x/app.sock"),
        ("SELYNT_HOST", "api.example.test"),
    ];

    fn get<'a>(v: &'a [(String, String)], k: &str) -> Option<&'a str> {
        v.iter().find(|(a, _)| a == k).map(|(_, b)| b.as_str())
    }

    /// The case that created a socket named `${SELYNT_SOCKET}` in the app's directory.
    #[test]
    fn expands_panel_variables() {
        let v = parse(
            "API_SOCKET=${SELYNT_SOCKET}\nURL=http://$SELYNT_HOST/x\n",
            &PANEL,
        );
        assert_eq!(get(&v, "API_SOCKET"), Some("/state/u/.sockets/x/app.sock"));
        assert_eq!(get(&v, "URL"), Some("http://api.example.test/x"));
    }

    #[test]
    fn expands_earlier_entries_and_defaults() {
        let v = parse(
            "BASE=/srv\nDIR=${BASE}/data\nPORTA=${NAO_HA:-3000}\nVAZIO=${NAO_HA}\n",
            &PANEL,
        );
        assert_eq!(get(&v, "DIR"), Some("/srv/data"));
        assert_eq!(get(&v, "PORTA"), Some("3000"));
        assert_eq!(get(&v, "VAZIO"), Some(""));
    }

    #[test]
    fn quotes_comments_and_export() {
        let v = parse(
            "# comentário\n\nexport A=1\nB='${SELYNT_HOST} literal'\nC=\"linha\\num $SELYNT_HOST\"\nD=valor # nota\nE=\"com # dentro\"\nF=a\\$b\n",
            &PANEL,
        );
        assert_eq!(get(&v, "A"), Some("1"));
        assert_eq!(get(&v, "B"), Some("${SELYNT_HOST} literal"));
        assert_eq!(get(&v, "C"), Some("linha\num api.example.test"));
        assert_eq!(get(&v, "D"), Some("valor"));
        assert_eq!(get(&v, "E"), Some("com # dentro"));
        assert_eq!(get(&v, "F"), Some("a$b"));
    }

    /// No access to the environment of whoever invoked the panel.
    #[test]
    fn never_reads_the_callers_environment() {
        let v = parse("X=${PATH}${HOME}\n", &PANEL);
        assert_eq!(get(&v, "X"), Some(""));
    }

    #[test]
    fn ignores_invalid_keys_and_keeps_last_definition() {
        let v = parse("1A=x\nMEU-VAR=y\nsem igual\nK=1\nK=2\n", &PANEL);
        assert_eq!(v, vec![("K".to_string(), "2".to_string())]);
    }
}
