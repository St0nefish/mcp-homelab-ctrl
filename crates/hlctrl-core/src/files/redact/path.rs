//! Concrete document paths: `identity_providers.oidc.clients[3].client_secret`.
//!
//! Syntax: keys separated by `.`, `[N]` for a sequence index, and
//! `["…"]` (a JSON string) for a key that is empty or contains `.`, `[`,
//! `]`, `"` or whitespace — `auths["ghcr.io"].auth`. A path may start with
//! an index (a JSON document whose root is an array). The empty string is
//! the document root. Nothing is a wildcard: `*` is an ordinary key
//! character here.
//!
//! [`format_path`] and [`parse_path`] round-trip.

use super::PathPart;
use crate::error::HlError;

fn needs_quoting(key: &str) -> bool {
    key.is_empty()
        || key
            .chars()
            .any(|c| matches!(c, '.' | '[' | ']' | '"') || c.is_whitespace() || c.is_control())
}

/// Render a path in the syntax [`parse_path`] reads.
pub fn format_path(path: &[PathPart]) -> String {
    let mut out = String::new();
    for part in path {
        match part {
            PathPart::Index(i) => out.push_str(&format!("[{i}]")),
            PathPart::Key(k) if needs_quoting(k) => {
                out.push('[');
                // A `String` always serializes.
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(']');
            }
            PathPart::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(k);
            }
        }
    }
    out
}

/// Parse a concrete path.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for an empty segment, a stray bracket or quote,
/// or an index that is not a number.
pub fn parse_path(text: &str) -> Result<Vec<PathPart>, HlError> {
    let bad = |reason: &str| HlError::InvalidInput {
        message: format!("invalid document path {text:?}: {reason}"),
    };
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    // Whether the previous token closed with `]`, so a `.` is optional.
    let mut after_bracket = false;
    while i < b.len() {
        match b[i] {
            b'[' => {
                let close = text[i..]
                    .find(']')
                    .map(|p| i + p)
                    .ok_or_else(|| bad("unclosed '['"))?;
                if b.get(i + 1) == Some(&b'"') {
                    // JSON string: find the closing quote honouring escapes.
                    let mut j = i + 2;
                    loop {
                        match b.get(j) {
                            Some(b'\\') => j += 2,
                            Some(b'"') => break,
                            Some(_) => j += 1,
                            None => return Err(bad("unterminated quoted key")),
                        }
                    }
                    if b.get(j + 1) != Some(&b']') {
                        return Err(bad("expected ']' after a quoted key"));
                    }
                    let key: String = serde_json::from_str(&text[i + 1..=j])
                        .map_err(|_| bad("malformed quoted key"))?;
                    out.push(PathPart::Key(key));
                    i = j + 2;
                } else {
                    let inner = &text[i + 1..close];
                    if inner.is_empty() || !inner.bytes().all(|c| c.is_ascii_digit()) {
                        return Err(bad("index must be a number"));
                    }
                    out.push(PathPart::Index(
                        inner.parse().map_err(|_| bad("index out of range"))?,
                    ));
                    i = close + 1;
                }
                after_bracket = true;
            }
            b']' => return Err(bad("unmatched ']'")),
            b'.' if out.is_empty() => return Err(bad("leading '.'")),
            _ => {
                if b[i] == b'.' {
                    i += 1;
                } else if after_bracket {
                    return Err(bad("expected '.' or '[' after ']'"));
                }
                let end = text[i..]
                    .find(['.', '[', ']'])
                    .map_or(text.len(), |p| i + p);
                let key = &text[i..end];
                if key.is_empty() {
                    return Err(bad("empty segment"));
                }
                if key.contains('"') {
                    return Err(bad("quote outside a [\"…\"] key"));
                }
                out.push(PathPart::Key(key.to_string()));
                i = end;
                after_bracket = false;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(s: &str) -> PathPart {
        PathPart::Key(s.into())
    }
    fn i(n: usize) -> PathPart {
        PathPart::Index(n)
    }

    #[test]
    fn parses_and_round_trips() {
        let cases: Vec<(&str, Vec<PathPart>)> = vec![
            ("", vec![]),
            ("a", vec![k("a")]),
            (
                "identity_providers.oidc.clients[3].client_secret",
                vec![
                    k("identity_providers"),
                    k("oidc"),
                    k("clients"),
                    i(3),
                    k("client_secret"),
                ],
            ),
            ("[0].apiKey", vec![i(0), k("apiKey")]),
            ("m[0][1]", vec![k("m"), i(0), i(1)]),
            (
                "auths[\"ghcr.io\"].auth",
                vec![k("auths"), k("ghcr.io"), k("auth")],
            ),
            ("[\"\"]", vec![k("")]),
            ("[\"a\\\"b\"]", vec![k("a\"b")]),
            ("x.*", vec![k("x"), k("*")]),
        ];
        for (text, want) in cases {
            let got = parse_path(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(got, want, "{text}");
            assert_eq!(format_path(&got), text, "format {text}");
        }
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            ".", "a.", ".a", "a..b", "a[x]", "a[", "a]", "a[0]b", "a[]", "a[\"x\"", "a[\"x]",
            "a\"b", "a.[0]",
        ] {
            assert!(parse_path(bad).is_err(), "{bad:?} should fail");
        }
    }
}
