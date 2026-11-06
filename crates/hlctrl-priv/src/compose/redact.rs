//! Compose's stderr, before it leaves the helper (§11.10).
//!
//! compose reads every `env_file` itself, and its dotenv parser quotes the
//! offending line when it fails (`failed to read …/secrets/db.env: line 3:
//! unexpected character ":" in variable name "PASSWORD: hunter2"`). That
//! stderr is returned in `compose.config`'s `error`, in
//! `validation_failed.data.stderr`, in `command_failed.data.stderr` and as
//! stream 2 of every verb, so it would carry a secret value to the caller.
//!
//! [`line`] rewrites one line, the same way on every channel:
//!
//! 1. A **parse error naming a file inside a `secrets` directory** (a dotenv
//!    or YAML parse error: see [`is_parse_error`]) becomes `<secret file
//!    parse error in <path>: line N>`, and nothing else of it is kept. Any
//!    other line that mentions a `secrets` path (BuildKit's `cat:
//!    /run/secrets/npmrc: No such file`, `COPY secrets/`) is kept.
//! 2. **An assignment echoed by a dotenv parse error** has its value masked:
//!    the quoted (or bare) text after `variable name`, `variable name near`
//!    or `unterminated quoted value`, when it reads `KEY: value`,
//!    `KEY=value` or `KEY value` with `KEY` matching `[A-Za-z_][A-Za-z0-9_]*`,
//!    keeps `KEY` and its separator and masks the rest. Paths and errno text
//!    are never touched.
//!
//! [`captured`] applies [`line`] to an excerpt and drops a truncated
//! excerpt's first, partial line (whatever named its file was cut off).
//! Lines are split with `str::lines()` only (the `line` rule).

use std::borrow::Cow;

use crate::floor::SECRETS_DIR;

/// The mask a value is replaced by.
const MASK: &str = "***";

/// The dotenv parser's phrases that precede an echoed line, longest first.
const ECHO_PHRASES: &[&str] = &[
    "in variable name near ",
    "in variable name ",
    "unterminated quoted value ",
];

/// Characters that end a path token in an error message.
fn path_end(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']')
}

/// The first path in `l` with a `secrets` component (any case).
fn secrets_path(l: &str) -> Option<&str> {
    l.split(path_end).find_map(|tok| {
        let tok = tok.trim_end_matches(':');
        let is_secret =
            tok.contains('/') && tok.split('/').any(|c| c.eq_ignore_ascii_case(SECRETS_DIR));
        is_secret.then_some(tok)
    })
}

/// The `N` of the first `line N` in `l`.
fn line_number(l: &str) -> Option<&str> {
    let i = l.find("line ")?;
    let rest = &l[i + 5..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// Whether `l` reads as a dotenv or YAML parse error: one of the dotenv
/// parser's phrases, a `yaml:` error, or compose's `failed to read <file>:
/// line N` / `… line N: …` position.
fn is_parse_error(l: &str) -> bool {
    let lower = l.to_ascii_lowercase();
    ECHO_PHRASES.iter().any(|p| lower.contains(p))
        || lower.contains("unexpected character")
        || lower.contains("yaml:")
        || lower.contains("cannot unmarshal")
        || (lower.contains("failed to read") && line_number(l).is_some())
}

fn is_key(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && cs.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `KEY` and its separator kept, the value masked; `None` unless `text`
/// is an assignment.
fn mask_assignment(text: &str) -> Option<String> {
    let i = text.find([':', '=', ' '])?;
    let (key, rest) = text.split_at(i);
    if !is_key(key) {
        return None;
    }
    let sep_len = rest.len() - rest[1..].trim_start_matches(' ').len();
    let (sep, value) = rest.split_at(sep_len);
    Some(if value.is_empty() {
        format!("{key}{sep}")
    } else {
        format!("{key}{sep}{MASK}")
    })
}

/// Mask the echoed assignment after each dotenv phrase in `l`.
fn mask_echoes(l: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut rest = l;
    let mut changed = false;
    loop {
        let lower = rest.to_ascii_lowercase();
        let Some((at, phrase)) = ECHO_PHRASES
            .iter()
            .filter_map(|p| lower.find(p).map(|i| (i, *p)))
            .min_by_key(|(i, p)| (*i, std::cmp::Reverse(p.len())))
        else {
            break;
        };
        let after = at + phrase.len();
        out.push_str(&rest[..after]);
        let tail = &rest[after..];
        // An unterminated value runs to the end of the line: its own quotes
        // do not close the echo.
        let unterminated = phrase.starts_with("unterminated");
        let (open, body, close, next) = match tail.strip_prefix('"') {
            Some(q) if unterminated => ("\"", q, "", ""),
            Some(q) => match q.find('"') {
                Some(e) => ("\"", &q[..e], "\"", &q[e + 1..]),
                None => ("\"", q, "", ""),
            },
            None => ("", tail, "", ""),
        };
        match mask_assignment(body) {
            Some(masked) => {
                changed = true;
                out.push_str(open);
                out.push_str(&masked);
                out.push_str(close);
            }
            None => {
                out.push_str(open);
                out.push_str(body);
                out.push_str(close);
            }
        }
        rest = next;
    }
    if !changed {
        return Cow::Borrowed(l);
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// One stderr line, for every channel.
pub fn line(l: &str) -> Cow<'_, str> {
    if let Some(p) = secrets_path(l)
        && is_parse_error(l)
    {
        return Cow::Owned(match line_number(l) {
            Some(n) => format!("<secret file parse error in {p}: line {n}>"),
            None => format!("<secret file parse error in {p}>"),
        });
    }
    mask_echoes(l)
}

/// A captured stderr excerpt, for the non-streamed channels.
pub fn captured(text: &str, truncated: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, l) in text.lines().enumerate() {
        if i == 0 && truncated {
            out.push_str("<truncated>\n");
            continue;
        }
        out.push_str(&line(l));
        out.push('\n');
    }
    if !text.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

/// [`line`] as the streaming filter of `exec::RunOptions::stderr_lines`.
pub fn stream_line(l: &str) -> String {
    line(l).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOTENV: &str = r#"failed to read /pool1/docker/web/secrets/db.env: line 3: unexpected character ":" in variable name "PASSWORD: hunter2""#;

    #[test]
    fn a_secret_file_parse_error_keeps_only_path_and_line() {
        assert_eq!(
            line(DOTENV),
            "<secret file parse error in /pool1/docker/web/secrets/db.env: line 3>"
        );
        assert_eq!(
            line("yaml: line 2: mapping values are not allowed in /p/web/Secrets/x.yml"),
            "<secret file parse error in /p/web/Secrets/x.yml: line 2>"
        );
    }

    /// A line that merely mentions a `secrets` path is not a parse error of
    /// it, and passes through.
    #[test]
    fn other_secrets_mentions_pass_through() {
        for l in [
            "cat: /run/secrets/npmrc: No such file or directory",
            "#5 [2/3] COPY secrets/ /app/secrets/",
            "open /x/SECRETS/k: permission denied",
            "pulling nginx",
            "secrets are fine as a word",
        ] {
            assert_eq!(line(l), l);
        }
    }

    #[test]
    fn only_echoed_assignments_are_masked() {
        let other = r#"failed to read /pool1/docker/web/app.env: line 2: unexpected character "x" in variable name "TOKEN: abc def""#;
        let got = captured(&format!("{DOTENV}\n{other}\nA=1 is fine here\n"), false);
        assert!(!got.contains("hunter2"), "{got}");
        assert!(!got.contains("abc def"), "{got}");
        assert!(
            got.contains(
                r#"app.env: line 2: unexpected character "x" in variable name "TOKEN: ***""#
            ),
            "{got}"
        );
        assert!(got.ends_with("A=1 is fine here\n"), "{got}");
        assert_eq!(
            line(r#"line 1: unexpected character "=" in variable name near "DB_PASS=s3cret x""#),
            r#"line 1: unexpected character "=" in variable name near "DB_PASS=***""#
        );
        assert_eq!(
            line(r#"line 4: unterminated quoted value "API_KEY="abc"#),
            r#"line 4: unterminated quoted value "API_KEY=***"#
        );
        assert_eq!(
            line(r#"unexpected character in variable name "PASSWORD hunter2""#),
            r#"unexpected character in variable name "PASSWORD ***""#
        );
        // Not a KEY: left alone.
        let odd = r#"in variable name "1BAD: x""#;
        assert_eq!(line(odd), odd);
    }

    /// Paths and errno text stay readable.
    #[test]
    fn the_reason_stays_readable() {
        for l in [
            "env file /p/app.env not found: stat /p/app.env: no such file or directory",
            "Error response from daemon: open /p/x: permission denied",
            "failed to read /p/app.env: open /p/app.env: permission denied",
        ] {
            assert_eq!(captured(l, false), l);
            assert_eq!(stream_line(l), l);
        }
    }

    /// Stream 2 gets the same treatment as the captured channels.
    #[test]
    fn stream_lines_match_captured_lines() {
        let other = r#"failed to read /p/app.env: line 2: unexpected character " " in variable name "TOKEN abc""#;
        for l in [DOTENV, other] {
            assert_eq!(stream_line(l), captured(l, false));
            assert!(!stream_line(l).contains("hunter2") && !stream_line(l).contains("abc"));
        }
    }

    #[test]
    fn a_truncated_excerpt_drops_its_partial_first_line() {
        let got = captured("ORD: hunter2\"\nnext\n", true);
        assert_eq!(got, "<truncated>\nnext\n");
    }
}
