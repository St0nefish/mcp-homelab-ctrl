//! Masking secrets in free text.
//!
//! [`mask_text`] is for output no schema describes: a container's health-probe
//! output, which is whatever the probe command printed. It applies the tests a
//! redacted file's values and an env variable get ([`super::classify`]),
//! looking for the shapes a secret takes in prose:
//!
//! - **a secret-named key and its value**: `apikey=…`, `"password": "…"`,
//!   `?token=…&`, `X-Api-Key: …`, an `Authorization` header (the key test of
//!   [`RedactSpec`], so `mask_keys` and `unmask_keys` apply);
//! - **a credential after `Bearer` or `Basic`**;
//! - **a URL's password** (`scheme://user:pass@host`);
//! - **PEM material**;
//! - **a token with a credential's shape**: a password hash, or a long
//!   random-looking run (the value test of [`super::classify`]).
//!
//! Every detector leans toward masking, as the file and env tests do: an
//! over-masked word costs a look at the container; an under-masked one is a
//! leaked secret. Everything outside a masked span is returned as it was.
//! The text is a heuristic's input, not a schema: a secret with an ordinary
//! shape under no secret name is not found.
//!
//! No function here reports or logs a matched value.

use std::ops::Range;

use super::classify::value_is_secret;
use super::{PathPart, REDACTION_TOKEN, RedactSpec, path_is_secret};

/// The shortest credential after `Bearer` or `Basic` that is masked. Shorter
/// words (`Basic auth`, `Bearer x`) are prose, not credentials.
const MIN_SCHEME_CREDENTIAL_LEN: usize = 6;

/// `text` with every secret [`mask_text`] finds replaced by
/// [`REDACTION_TOKEN`], and how many replacements that made (overlapping
/// finds count once). A span that is already the token is left alone and not
/// counted.
pub fn mask_text(text: &str, spec: &RedactSpec) -> (String, u32) {
    let mut spans = Vec::new();
    pem_spans(text, &mut spans);
    url_password_spans(text, &mut spans);
    scheme_credential_spans(text, &mut spans);
    key_value_spans(text, spec, &mut spans);
    token_spans(text, &mut spans);
    splice(text, spans)
}

/// Record `range` of `text` unless it is empty or already the token.
fn push(text: &str, spans: &mut Vec<Range<usize>>, range: Range<usize>) {
    if range.start < range.end && &text[range.clone()] != REDACTION_TOKEN {
        spans.push(range);
    }
}

/// `text` with the union of `spans` replaced, and how many disjoint spans
/// that was.
fn splice(text: &str, mut spans: Vec<Range<usize>>) -> (String, u32) {
    spans.sort_by_key(|s| (s.start, s.end));
    let mut merged: Vec<Range<usize>> = Vec::new();
    for s in spans {
        match merged.last_mut() {
            Some(last) if s.start <= last.end => last.end = last.end.max(s.end),
            _ => merged.push(s),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for s in &merged {
        out.push_str(&text[pos..s.start]);
        out.push_str(REDACTION_TOKEN);
        pos = s.end;
    }
    out.push_str(&text[pos..]);
    (out, u32::try_from(merged.len()).unwrap_or(u32::MAX))
}

/// A PEM block, from `-----BEGIN` through its closing `-----`, or to the end
/// of the text when it is cut.
fn pem_spans(text: &str, spans: &mut Vec<Range<usize>>) {
    const BEGIN: &str = "-----BEGIN";
    const END: &str = "-----END";
    const DASHES: &str = "-----";
    let mut from = 0;
    while let Some(rel) = text[from..].find(BEGIN) {
        let start = from + rel;
        let end = match text[start..].find(END) {
            Some(e) => {
                let after = start + e + END.len();
                text[after..]
                    .find(DASHES)
                    .map_or(text.len(), |c| after + c + DASHES.len())
            }
            None => text.len(),
        };
        push(text, spans, start..end);
        from = end;
    }
}

/// The password of `scheme://user:password@host`: what lies between the
/// first `:` and the last `@` of the run after `://`, which ends at
/// whitespace, a quote, `<`, `>`, `?` or `#`: an `@` in a query (`?mail=a@b`)
/// is not userinfo. A password holding `/` or `@` is covered.
fn url_password_spans(text: &str, spans: &mut Vec<Range<usize>>) {
    for (at, _) in text.match_indices("://") {
        let start = at + 3;
        let rest = &text[start..];
        let run = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '?' | '#'))
            .unwrap_or(rest.len());
        let run = &rest[..run];
        if let Some(a) = run.rfind('@')
            && let Some(colon) = run[..a].find(':')
        {
            push(text, spans, start + colon + 1..start + a);
        }
    }
}

/// The credential after `Bearer` or `Basic` (any case, a whole word), when it
/// is long enough and not a lowercase word.
fn scheme_credential_spans(text: &str, spans: &mut Vec<Range<usize>>) {
    let lower = text.to_ascii_lowercase();
    for scheme in ["bearer", "basic"] {
        for (at, _) in lower.match_indices(scheme) {
            if at > 0 && lower.as_bytes()[at - 1].is_ascii_alphanumeric() {
                continue;
            }
            let after = at + scheme.len();
            let gap = text[after..].len() - text[after..].trim_start_matches([' ', '\t']).len();
            if gap == 0 {
                continue;
            }
            let start = after + gap;
            let len = text[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                .unwrap_or(text.len() - start);
            let credential = &text[start..start + len];
            // A lowercase word (`Basic authentication failed`) is prose; a
            // credential has digits, capitals or punctuation. An
            // `Authorization` header is masked whole by the key test anyway.
            let prose = credential.bytes().all(|c| c.is_ascii_lowercase());
            if len >= MIN_SCHEME_CREDENTIAL_LEN && !prose {
                push(text, spans, start..start + len);
            }
        }
    }
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// Whether `key` names a secret: the env key test, or an authorization
/// header.
fn key_is_secret(key: &str, spec: &RedactSpec) -> bool {
    key.eq_ignore_ascii_case("authorization")
        || key.eq_ignore_ascii_case("proxy-authorization")
        || path_is_secret(&[PathPart::Key(key.to_string())], spec)
}

/// The value after each `key=` or `key:` whose key names a secret. The key
/// may be quoted (`"key": "value"`), the value may be quoted (to its closing
/// unescaped quote or the end of the line) or bare (to whitespace, a quote or
/// a query's `&`; a secret may hold any other punctuation). An authorization
/// header's value runs to the end of its quote or line, so the scheme and the
/// credential go together.
fn key_value_spans(text: &str, spec: &RedactSpec, spans: &mut Vec<Range<usize>>) {
    let b = text.as_bytes();
    for i in 0..b.len() {
        if !matches!(b[i], b'=' | b':') {
            continue;
        }
        // `scheme://` is not a key.
        if b[i] == b':' && b.get(i + 1) == Some(&b'/') {
            continue;
        }
        let mut key_end = i;
        while key_end > 0 && matches!(b[key_end - 1], b' ' | b'\t') {
            key_end -= 1;
        }
        if key_end > 0 && matches!(b[key_end - 1], b'"' | b'\'') {
            key_end -= 1;
        }
        let mut key_start = key_end;
        while key_start > 0 && is_key_byte(b[key_start - 1]) {
            key_start -= 1;
        }
        if key_start == key_end {
            continue;
        }
        let key = &text[key_start..key_end];
        if !key_is_secret(key, spec) {
            continue;
        }
        let mut start = i + 1;
        while start < b.len() && matches!(b[start], b' ' | b'\t') {
            start += 1;
        }
        let quote = b.get(start).copied().filter(|q| matches!(q, b'"' | b'\''));
        if quote.is_some() {
            start += 1;
        }
        let header = key.to_ascii_lowercase().ends_with("authorization");
        // Already masked, by the helper or by an earlier pass.
        if text[start..].starts_with(REDACTION_TOKEN) {
            continue;
        }
        let end = (start..b.len())
            .find(|&j| match quote {
                // A quote after a backslash is part of the value.
                Some(q) => (b[j] == q && b[j - 1] != b'\\') || b[j] == b'\n',
                None if header => matches!(b[j], b'"' | b'\'' | b'\n' | b'\r'),
                // A secret may hold any punctuation but a query's `&`: the
                // value runs to whitespace or a quote.
                None => b[j].is_ascii_whitespace() || matches!(b[j], b'"' | b'\'' | b'&'),
            })
            .unwrap_or(b.len());
        push(text, spans, start..end);
    }
}

/// Bytes that end a token: whitespace, quotes, and the punctuation that
/// separates fields, path segments and key from value.
fn is_token_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\''
                | b'`'
                | b','
                | b';'
                | b'&'
                | b'?'
                | b'='
                | b':'
                | b'/'
                | b'\\'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'|'
        )
}

/// Each token that has a credential's shape on its own.
fn token_spans(text: &str, spans: &mut Vec<Range<usize>>) {
    let b = text.as_bytes();
    let mut start = None;
    for i in 0..=b.len() {
        let delimiter = i == b.len() || is_token_delimiter(b[i]);
        match (start, delimiter) {
            (None, false) => start = Some(i),
            (Some(s), true) => {
                if value_is_secret(&text[s..i]) {
                    push(text, spans, s..i);
                }
                start = None;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::RedactRule;

    /// 32 distinct characters: clears the entropy bar.
    const RANDOM: &str = "kP9xQ2vL7mZ4tR8wB3nD6hJ1cF5sY0aG";

    fn mask(text: &str) -> (String, u32) {
        mask_text(text, &RedactSpec::default())
    }

    fn masked(text: &str) -> String {
        mask(text).0
    }

    #[test]
    fn a_secret_named_key_masks_its_value_in_every_form() {
        assert_eq!(
            masked(&format!(
                "curl http://localhost:6767/api?apikey={RANDOM}&x=1"
            )),
            "curl http://localhost:6767/api?apikey=<redacted>&x=1"
        );
        assert_eq!(
            masked(&format!(r#"{{"status":"ok","apikey":"{RANDOM}"}}"#)),
            r#"{"status":"ok","apikey":"<redacted>"}"#
        );
        assert_eq!(
            masked("password: hunter2 done"),
            "password: <redacted> done"
        );
        assert_eq!(
            masked("X-Api-Key: abc123 trailing"),
            "X-Api-Key: <redacted> trailing"
        );
        assert_eq!(masked("DB_PASSWORD='a b c'"), "DB_PASSWORD='<redacted>'");
    }

    #[test]
    fn authorization_headers_mask_scheme_and_credential_together() {
        assert_eq!(
            masked("Authorization: Bearer abcdefghijkl\nnext"),
            "Authorization: <redacted>\nnext"
        );
        assert_eq!(
            masked(r#"curl -H "Authorization: Basic dXNlcjpwdw==" http://x"#),
            r#"curl -H "Authorization: <redacted>" http://x"#
        );
    }

    #[test]
    fn a_scheme_credential_is_masked_without_a_header_name() {
        assert_eq!(
            masked("sent Bearer aB3dEfGh1jKl ok"),
            "sent Bearer <redacted> ok"
        );
        assert_eq!(masked("Basic auth failed"), "Basic auth failed");
        assert_eq!(masked("Bearer x"), "Bearer x");
        // A lowercase word is prose, not a credential.
        assert_eq!(
            masked("Basic authentication failed, Bearer missing"),
            "Basic authentication failed, Bearer missing"
        );
    }

    #[test]
    fn a_secrets_punctuation_does_not_end_its_value() {
        assert_eq!(
            masked("password=ab,cd1234 next"),
            "password=<redacted> next"
        );
        assert_eq!(masked("token=a;b)c]d} x"), "token=<redacted> x");
        // A quote after a backslash is part of the value.
        assert_eq!(
            masked(r#"{"password":"ab\"cd" ,"x":1}"#),
            r#"{"password":"<redacted>" ,"x":1}"#
        );
        // A query's `&` still ends it.
        assert_eq!(masked("?password=abc&x=1"), "?password=<redacted>&x=1");
    }

    #[test]
    fn a_urls_password_is_masked_and_the_rest_kept() {
        assert_eq!(
            masked("GET https://user:s3cr3t/pw@db.example.test:5432/app ok"),
            "GET https://user:<redacted>@db.example.test:5432/app ok"
        );
        assert_eq!(
            masked("redis://:hunter2@cache:6379"),
            "redis://:<redacted>@cache:6379"
        );
        assert_eq!(
            masked("https://example.test/a@b"),
            "https://example.test/a@b"
        );
        // An `@` in the query is not userinfo.
        assert_eq!(
            masked("GET http://localhost:8080/search?email=a@b.com"),
            "GET http://localhost:8080/search?email=a@b.com"
        );
    }

    #[test]
    fn pem_material_is_masked_to_its_end_or_the_cut() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----";
        assert_eq!(masked(&format!("key {pem} after")), "key <redacted> after");
        assert_eq!(
            masked("x -----BEGIN PRIVATE KEY-----\nMIIEvQ"),
            "x <redacted>"
        );
    }

    #[test]
    fn a_token_with_a_credentials_shape_is_masked_wherever_it_stands() {
        assert_eq!(
            masked(&format!("GET /api/{RANDOM}/status 200")),
            "GET /api/<redacted>/status 200"
        );
        // Punctuation that is not a delimiter is part of the token.
        assert_eq!(masked(&format!("got {RANDOM}.")), "got <redacted>");
        assert_eq!(
            masked("hash $2b$12$abcdefghijklmnop ok"),
            "hash <redacted> ok"
        );
    }

    #[test]
    fn ordinary_output_is_returned_as_it_was() {
        for text in [
            "",
            "HTTP/1.1 200 OK",
            "healthy",
            "curl: (7) Failed to connect to localhost port 6767 after 0 ms",
            "2026-11-25T16:29:11.123456789Z connection to db.example.test refused",
            "pid 1234 uptime 3 days, 5 sessions",
            "oauth2:client:app-manager",
            "Basic auth failed\r\nnext line\ttabbed",
            "ünïcödé — ok ✓",
        ] {
            let (out, n) = mask(text);
            assert_eq!((out.as_str(), n), (text, 0), "{text:?}");
        }
    }

    #[test]
    fn overlapping_finds_count_once_and_an_existing_token_is_not_counted() {
        // The key test and the value test find the same span.
        let (out, n) = mask(&format!("apikey={RANDOM}"));
        assert_eq!((out.as_str(), n), ("apikey=<redacted>", 1));
        let (out, n) = mask("apikey=<redacted> and password=<redacted>");
        assert_eq!(
            (out.as_str(), n),
            ("apikey=<redacted> and password=<redacted>", 0)
        );
        let (_, n) = mask(&format!("password=a {RANDOM} token=b"));
        assert_eq!(n, 3);
    }

    #[test]
    fn the_rules_mask_keys_and_unmask_keys_apply_to_the_key_test() {
        let spec = RedactSpec::from_rule(&RedactRule {
            mask_keys: vec!["session_blob".into()],
            unmask_keys: vec!["token".into()],
            ..Default::default()
        })
        .expect("rule");
        let (out, n) = mask_text("session_blob=abc token=xyz password=pw", &spec);
        assert_eq!(out, "session_blob=<redacted> token=xyz password=<redacted>");
        assert_eq!(n, 2);
    }

    #[test]
    fn multibyte_text_around_a_secret_never_splits_a_character() {
        for text in [
            format!("é€ apikey={RANDOM}€é"),
            format!("日本語\"password\":\"日本語\" {RANDOM}日本語"),
            "ü=ü:ü ü:/ü".to_string(),
            format!("😀Bearer {RANDOM}😀"),
            "https://ü:ü@ü".to_string(),
            "-----BEGIN é".to_string(),
        ] {
            // Panics on a slice off a character boundary.
            let _ = mask(&text);
        }
    }
}
