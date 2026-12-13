//! Arguments the application receives after its entry file.
//!
//! They go as a list, one item per argument, straight to `execve`: no shell
//! interprets them, so `;`, `$(…)`, `>` and `&&` are plain text. The program
//! runs as the account, inside its scope and sandbox; an argument changes what
//! it does with the account's permissions, just as editing its code would.
//!
//! The care is on the writing side: the `.app` is root's and says what to
//! execute, as one `key=value` per line. The list goes in as JSON on a single
//! line, and an argument with a line break, `\r` or NUL is refused before
//! anything is written.
//!
//! Only *application* arguments. Runtime flags (`--inspect`, `--require`,
//! `--import`) would change how Node loads — and the panel's loader comes in
//! through `--import` —, so there is no way to pass them: everything here
//! goes after the entry file.

/// Maximum number of arguments.
pub const MAX_ARGS: usize = 64;
/// Maximum length of one argument, in bytes.
pub const MAX_ARG_LEN: usize = 1024;
/// Maximum length of the whole list, in bytes.
pub const MAX_TOTAL_LEN: usize = 8192;

/// Refuses a list that can be neither stored nor executed.
pub fn validate(args: &[String]) -> Result<(), (String, String)> {
    if args.len() > MAX_ARGS {
        return Err((
            "invalid_args".into(),
            format!("at most {MAX_ARGS} arguments"),
        ));
    }
    let mut total = 0;
    for (i, a) in args.iter().enumerate() {
        if a.contains(['\n', '\r', '\0']) {
            return Err((
                "invalid_args".into(),
                format!("argument {} contains a line break or a null byte", i + 1),
            ));
        }
        if a.len() > MAX_ARG_LEN {
            return Err((
                "invalid_args".into(),
                format!("argument {} is longer than {MAX_ARG_LEN} bytes", i + 1),
            ));
        }
        total += a.len();
    }
    if total > MAX_TOTAL_LEN {
        return Err((
            "invalid_args".into(),
            format!("arguments add up to more than {MAX_TOTAL_LEN} bytes"),
        ));
    }
    Ok(())
}

/// The list as stored in the `.app`: JSON on a single line.
pub fn encode(args: &[String]) -> String {
    serde_json::to_string(args).unwrap_or_else(|_| "[]".into())
}

/// The list read back from the `.app`. Malformed or over the limits: none —
/// the `.app` is root's, so that only happens if it was edited by hand.
pub fn decode(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw)
        .ok()
        .filter(|a| validate(a).is_ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn roundtrip_keeps_every_byte_of_each_argument() {
        let a = s(&[
            "--listen",
            "${SELYNT_SOCKET}",
            "a b \"c\" ; rm -rf / $(id)",
            "",
        ]);
        assert!(validate(&a).is_ok());
        let enc = encode(&a);
        assert!(!enc.contains('\n'));
        assert_eq!(decode(&enc), a);
    }

    /// The hole that matters: a line break would add a key to the `.app` —
    /// `cwd=`, `node_version=` — which says what to execute.
    #[test]
    fn refuses_line_breaks_and_nul() {
        for bad in ["x\nnode_version=/tmp/evil", "x\rcwd=/", "x\0y"] {
            assert!(validate(&s(&[bad])).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn enforces_limits() {
        assert!(validate(&vec!["a".into(); MAX_ARGS]).is_ok());
        assert!(validate(&vec!["a".into(); MAX_ARGS + 1]).is_err());
        assert!(validate(&["a".repeat(MAX_ARG_LEN)]).is_ok());
        assert!(validate(&["a".repeat(MAX_ARG_LEN + 1)]).is_err());
        assert!(validate(&vec!["a".repeat(MAX_ARG_LEN); 9]).is_err());
    }

    #[test]
    fn decode_rejects_garbage_and_oversized() {
        let none: Vec<String> = Vec::new();
        assert_eq!(decode(""), none);
        assert_eq!(decode("not json"), none);
        assert_eq!(decode("[1,2]"), none);
        assert_eq!(decode(&encode(&vec!["a".into(); MAX_ARGS + 1])), none);
    }
}
