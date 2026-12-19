//! Reversible escaping of paths and names for the manifest and for
//! terminal output.
//!
//! The manifest is tab-separated text, one record per line, so a path
//! must never contain a raw tab or newline. Unix paths may hold any byte
//! but NUL and need not be UTF-8. Every byte that is `%`, a control
//! character, or part of an invalid UTF-8 sequence is written as `%XX`;
//! everything else is written as is. The same form is used when paths
//! are printed, so a hostile file name cannot send escape sequences to
//! the terminal.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

/// Escape arbitrary bytes into printable, tab-free UTF-8.
pub fn escape_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        let (valid, invalid) = match std::str::from_utf8(rest) {
            Ok(s) => (s, &[][..]),
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                let bad_len = e.error_len().unwrap_or(bad.len());
                // `good` was just validated as UTF-8.
                (std::str::from_utf8(good).unwrap(), &bad[..bad_len])
            }
        };
        for c in valid.chars() {
            if c == '%' || c.is_control() {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            } else {
                out.push(c);
            }
        }
        for b in invalid {
            out.push_str(&format!("%{b:02X}"));
        }
        rest = &rest[valid.len() + invalid.len()..];
    }
    out
}

/// Escape an OS string (a path or a file name).
pub fn escape(s: &OsStr) -> String {
    escape_bytes(s.as_bytes())
}

/// Reverse `escape`. Returns `None` for a malformed `%` sequence.
pub fn unescape(s: &str) -> Option<OsString> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(OsString::from_vec(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(bytes: &[u8]) {
        let escaped = escape_bytes(bytes);
        assert!(!escaped.contains('\t') && !escaped.contains('\n'));
        assert!(!escaped.chars().any(|c| c.is_control()));
        assert_eq!(unescape(&escaped).unwrap().as_bytes(), bytes);
    }

    #[test]
    fn plain_paths_are_unchanged() {
        assert_eq!(escape_bytes(b"/home/a b/.zshrc"), "/home/a b/.zshrc");
        assert_eq!(escape_bytes("/tmp/caf\u{e9}".as_bytes()), "/tmp/caf\u{e9}");
    }

    #[test]
    fn awkward_bytes_round_trip() {
        round_trip(b"/tmp/tab\there");
        round_trip(b"/tmp/new\nline");
        round_trip(b"/tmp/100%");
        round_trip(b"/tmp/esc\x1b[31m");
        round_trip(b"/tmp/bad\xff\xfeutf8");
        round_trip(b"/tmp/del\x7f");
        round_trip("/tmp/c1\u{85}".as_bytes());
    }

    #[test]
    fn malformed_escapes_are_rejected() {
        assert!(unescape("%").is_none());
        assert!(unescape("%4").is_none());
        assert!(unescape("%zz").is_none());
    }
}
