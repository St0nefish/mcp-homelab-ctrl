//! Which value nodes of a redacted file are secrets.
//!
//! A node is masked when a key test or a value test says so. Both lean toward
//! masking: an over-masked value costs the agent a look at configuration it
//! can ask the operator about; an under-masked one is a leaked secret.
//!
//! The key test is a suffix test on a key's last word, applied to the leaf
//! key **and every ancestor key**, so `token_endpoint_auth_method` is visible
//! but `access_token`, `password: {value: x}` and `secrets: {jwt: x}` are not.
//!
//! Consequences worth knowing: public material is masked too — a
//! `public_key` (the `key` suffix) and a certificate (`-----BEGIN`) are not
//! told apart from private ones — and so is Authelia's
//! `lifespans.access_token: 1h`, a duration, and the hashing parameters under
//! its `authentication_backend.file.password` block. `unmask_keys` and
//! `unmask_paths` opt such keys and subtrees out of the key test; nothing
//! opts a value out of the value test.

use super::scan::{NodeKind, ScalarNode, ScalarStyle};
use super::{PathPart, RedactSpec};
use crate::files::secrets::value_looks_random;

/// How a node is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A secret: its text is replaced by the redaction token.
    Masked,
    /// A template reference to a secret held elsewhere; shown as written.
    Reference,
    /// Ordinary configuration.
    Visible,
}

/// Trailing words that mark a secret only as a whole word (`db_pw` yes,
/// `rsvp` no; `key` so `monkey` stays visible; `pass` so `passive_mode`, whose
/// last word is `mode`, stays visible).
const SECRET_WORDS: &[&str] = &["key", "pw", "pass", "pwd", "private"];

/// Endings of the trailing word that mark a secret, so run-together names
/// (`clientsecret`, `accesstoken`, `apikey`) still match.
const SECRET_WORD_ENDINGS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "passphrase",
    "token",
    "credential",
    "credentials",
    "apikey",
];

/// Split a key into lowercase words at `_`, `-`, `.`, space and camelCase
/// boundaries (`apiKey`, `APIKey` -> `api`, `key`).
fn key_words(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let mut words = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = chars.get(i + 1).copied();
        let boundary = c.is_uppercase()
            && prev.is_some_and(|p| {
                p.is_lowercase()
                    || p.is_ascii_digit()
                    || (p.is_uppercase() && next.is_some_and(char::is_lowercase))
            });
        if boundary && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        cur.extend(c.to_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Whether a leaf key ends in a secret-naming word. A suffix test, not a
/// substring test: `token_endpoint_auth_method` and `*_signed_response_alg`
/// are configuration, `access_token` and `apiKey` are credentials.
fn key_has_secret_suffix(key: &str) -> bool {
    // `PWD` is the shell's working directory, not a password: exempt as a
    // whole, case-sensitive name. `MYSQL_PWD` and `DB_PWD` stay secret.
    if key == "PWD" {
        return false;
    }
    let words = key_words(key);
    words.last().is_some_and(|w| {
        // A plural names the same thing (`tokens: [..]`, `ssh_keys`).
        let singular = w.strip_suffix('s').unwrap_or(w);
        [w.as_str(), singular].into_iter().any(|w| {
            SECRET_WORDS.contains(&w) || SECRET_WORD_ENDINGS.iter().any(|s| w.ends_with(s))
        })
    })
}

/// Value prefixes of password hashes and crypt(3) digests.
const HASH_PREFIXES: &[&str] = &[
    "$argon2", "$pbkdf2", "$scrypt", "$2a$", "$2b$", "$2y$", "$6$", "$5$",
];

/// The longest plain number the key test leaves visible. Longer numbers under
/// a secret-named key (a numeric PIN or password) are masked.
const MAX_VISIBLE_NUMBER_LEN: usize = 6;

/// Which test marked a node as a secret. Carries the measurements a refusal
/// reports, never the value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Why {
    /// The key (or an ancestor key) names a secret.
    KeyName,
    /// The value starts with a password-hash prefix.
    HashPrefix,
    /// The value holds PEM material.
    Pem,
    /// The value is a URL with a password in its userinfo.
    UrlPassword,
    /// The value is an `Authorization` header (`Bearer …`).
    AuthHeader,
    /// The value looks random: a long enough run at or above the entropy
    /// bar. The measurement is never reported: the node a refusal names may be
    /// a secret the edit only moved, and its length or entropy is not the
    /// caller's to learn.
    HighEntropy,
}

impl Why {
    /// A short stable token (`data.detail` of a refusal).
    pub fn token(&self) -> &'static str {
        match self {
            Why::KeyName => "key_name",
            Why::HashPrefix => "hash_prefix",
            Why::Pem => "pem",
            Why::UrlPassword => "url_password",
            Why::AuthHeader => "auth_header",
            Why::HighEntropy => "high_entropy",
        }
    }

    /// The reason in words, for a refusal. Says what was measured, never the
    /// value itself.
    pub fn describe(&self) -> String {
        let value_test = |what: &str| format!("{what}; the key name is not involved");
        match self {
            Why::KeyName => "the key name marks a secret".to_string(),
            Why::HashPrefix => value_test("value starts with a password-hash prefix"),
            Why::Pem => value_test("value holds PEM key material"),
            Why::UrlPassword => value_test("value is a URL with a password in it"),
            Why::AuthHeader => value_test("value is an authorization header"),
            Why::HighEntropy => value_test("value looks random"),
        }
    }
}

/// Which value test marks `value` as a secret, if any.
pub(crate) fn value_why(value: &str) -> Option<Why> {
    if HASH_PREFIXES.iter().any(|p| value.starts_with(p)) {
        Some(Why::HashPrefix)
    } else if value.contains("-----BEGIN") {
        Some(Why::Pem)
    } else if url_has_password(value) {
        Some(Why::UrlPassword)
    } else if is_auth_header(value) {
        Some(Why::AuthHeader)
    } else if value_looks_random(value) && !is_structural_value(value) {
        Some(Why::HighEntropy)
    } else {
        None
    }
}

/// Whether the value itself has a credential's shape.
pub(crate) fn value_is_secret(value: &str) -> bool {
    value_why(value).is_some()
}

/// Values whose shape is structure, not entropy: a DNS hostname or wildcard
/// (at least one dot, alphabetic TLD), a `^`-anchored regex that uses regex
/// syntax and ends with a regex terminator, or a subject identifier
/// (`user:alice`, `group:admins`, `oauth2:client:app`; the identifier must
/// not itself look random). Exempt only from the entropy test; hash, PEM,
/// URL-credential and header tests and every key test still apply.
fn is_structural_value(value: &str) -> bool {
    is_anchored_regex(value) || is_subject_identifier(value) || is_dns_name(value)
}

/// Regex syntax whose presence marks a `^…` value as a pattern. A bare `^`
/// in front of random text has none of it and stays under the entropy test.
const REGEX_SYNTAX: &[&str] = &[".*", "(?", "\\", "[", "$"];

/// The last character of a regex written as a pattern: an end anchor, a
/// group close, a quantifier or a class close. Random text ends in a letter
/// or digit, so a secret with a stray regex character in its middle
/// (`^Zx9$pQ…`) does not qualify.
const REGEX_TERMINATORS: &[char] = &['$', ')', '*', '+', '?', ']'];

/// A value that starts with `^`, uses regex syntax and ends with a regex
/// terminator (a path or host pattern such as `^/books/x/.*(?i)` or
/// `^app\.example\.test$`).
fn is_anchored_regex(value: &str) -> bool {
    value.len() > 1
        && value.starts_with('^')
        && REGEX_SYNTAX.iter().any(|s| value.contains(s))
        && value.ends_with(REGEX_TERMINATORS)
}

/// Prefixes of subject identifiers (`user:alice`). A closed list, not a
/// general `word:word` shape: a `user:pass` credential under any other prefix
/// stays under the entropy test.
const SUBJECT_PREFIXES: &[&str] = &["user:", "group:", "oauth2:client:"];

/// A known subject prefix followed by exactly one identifier segment that
/// does not itself look random (`oauth2:client:dbm-manager` is an
/// identifier; `user:<24 random characters>` is a credential).
fn is_subject_identifier(value: &str) -> bool {
    SUBJECT_PREFIXES.iter().any(|p| {
        value.strip_prefix(p).is_some_and(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'@' | b'-'))
                && !value_looks_random(id)
        })
    })
}

fn is_dns_name(value: &str) -> bool {
    let host = value.strip_prefix("*.").unwrap_or(value);
    let labels: Vec<&str> = host.split('.').collect();
    let Some((tld, rest)) = labels.split_last() else {
        return false;
    };
    !rest.is_empty()
        && (2..=63).contains(&tld.len())
        && tld.bytes().all(|c| c.is_ascii_alphabetic())
        && rest.iter().all(|l| {
            let b = l.as_bytes();
            (1..=63).contains(&b.len())
                && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
        })
}

/// Whether `value` holds a URL with a password in its userinfo
/// (`scheme://user:pass@host`, `scheme://:pass@host`). Leans toward masking:
/// any `:` before the last `@` of the run after `://` counts, so a password
/// holding `/` or `@` is still caught.
fn url_has_password(value: &str) -> bool {
    value.match_indices("://").any(|(at, _)| {
        let rest = &value[at + 3..];
        let run = &rest[..rest.find(char::is_whitespace).unwrap_or(rest.len())];
        run.rfind('@').is_some_and(|a| run[..a].contains(':'))
    })
}

/// HTTP authorization schemes whose credential follows the scheme word.
const AUTH_SCHEMES: &[&str] = &["bearer", "basic", "token", "bot"];

/// `Bearer …`, `Basic …`, `Token …`, `Bot …` (any case): an Authorization
/// header value.
fn is_auth_header(value: &str) -> bool {
    let t = value.trim_start();
    let Some(ws) = t.find(char::is_whitespace) else {
        return false;
    };
    let (scheme, rest) = t.split_at(ws);
    AUTH_SCHEMES.iter().any(|s| s.eq_ignore_ascii_case(scheme)) && !rest.trim().is_empty()
}

/// Whether the keys along `path` (and `spec`'s explicit rules) name a secret
/// slot: a `mask_paths` match, a `mask_keys` match on any key of the path, or
/// the built-in suffix test on the leaf key or any ancestor key — the last
/// lifted for keys matching `unmask_keys` and for paths at or under an
/// `unmask_paths` match.
pub(crate) fn path_is_secret(path: &[PathPart], spec: &RedactSpec) -> bool {
    if spec.mask_paths.iter().any(|g| g.matches(path)) {
        return true;
    }
    let keys = || {
        path.iter().filter_map(|p| match p {
            PathPart::Key(k) => Some(k.as_str()),
            PathPart::Index(_) => None,
        })
    };
    if keys().any(|k| spec.mask_keys.iter().any(|g| g.matches(k))) {
        return true;
    }
    if spec.unmask_paths.iter().any(|g| g.matches_prefix(path)) {
        return false;
    }
    keys().any(|k| key_has_secret_suffix(k) && !spec.unmask_keys.iter().any(|g| g.matches(k)))
}

/// A plain scalar YAML reads as a (short) number, a boolean or null.
fn is_non_string_plain(node: &ScalarNode) -> bool {
    if node.kind != NodeKind::Scalar(ScalarStyle::Plain) {
        return false;
    }
    let v = node.value.as_str();
    v.is_empty()
        || v == "~"
        || v.eq_ignore_ascii_case("null")
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("false")
        || (v.len() <= MAX_VISIBLE_NUMBER_LEN && is_decimal_number(v))
}

/// `[-+]?(digits[.digits?]|.digits)([eE][-+]?digits)?`
fn is_decimal_number(v: &str) -> bool {
    let v = v.strip_prefix(['-', '+']).unwrap_or(v);
    let (mantissa, exp) = match v.find(['e', 'E']) {
        Some(p) => (&v[..p], Some(&v[p + 1..])),
        None => (v, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    let mantissa_ok = match mantissa.split_once('.') {
        None => digits(mantissa),
        Some((a, b)) => (digits(a) && (b.is_empty() || digits(b))) || (a.is_empty() && digits(b)),
    };
    let exp_ok = exp.is_none_or(|e| digits(e.strip_prefix(['-', '+']).unwrap_or(e)));
    mantissa_ok && exp_ok
}

// ---- reference grammar ------------------------------------------------------

/// One token inside a template action.
#[derive(Debug, PartialEq, Eq)]
enum Tok<'a> {
    Ident(&'a str),
    Str(&'a str),
    Int,
    Pipe,
}

/// Tokenize the inside of a template action; `None` for anything outside
/// the tiny language a reference may use (no escapes, no parentheses, no
/// variables, no other punctuation).
fn tokenize(inner: &str) -> Option<Vec<Tok<'_>>> {
    let b = inner.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'|' {
            out.push(Tok::Pipe);
            i += 1;
            continue;
        }
        if c == b'"' {
            let close = inner[i + 1..].find('"')? + i + 1;
            let s = &inner[i + 1..close];
            if s.contains('\\') || s.chars().any(char::is_control) {
                return None;
            }
            out.push(Tok::Str(s));
            i = close + 1;
        } else if c.is_ascii_digit() {
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Tok::Int);
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Tok::Ident(&inner[start..i]));
        } else {
            return None;
        }
        // A word must end at whitespace, a pipe or the end: `"a"b` and
        // `10"|"` are not this language.
        if i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'|' {
            return None;
        }
    }
    Some(out)
}

/// Functions that name where a secret lives.
const SOURCE_FUNCS: &[&str] = &["secret", "fileContent", "env", "mustEnv"];

/// Whether one pipeline stage after the source is an allowed formatter.
fn is_formatter(stage: &[Tok<'_>]) -> bool {
    match stage {
        [Tok::Ident("msquote" | "mquote" | "squote" | "quote" | "trim")] => true,
        [Tok::Ident("nindent" | "indent"), Tok::Int] => true,
        [Tok::Ident("mindent"), Tok::Int, Tok::Str(s)] => {
            let s = s.as_bytes();
            matches!(s.first(), Some(b'|' | b'>'))
                && (s.len() == 1 || (s.len() == 2 && matches!(s[1], b'+' | b'-')))
        }
        _ => false,
    }
}

/// Whether `text` is exactly one template action of the reference form:
/// `{{ secret "<path>" }}`, `{{ fileContent "<path>" }}`, `{{ env "NAME" }}`
/// or `{{ mustEnv "NAME" }}`, optionally piped through formatters
/// (`mindent N "|"`, `msquote`, `mquote`, `squote`, `quote`, `trim`,
/// `nindent N`, `indent N`), with `{{-`/`-}}` trim markers allowed. Anything
/// else — a literal, `default`, any other function — is not a reference.
pub(crate) fn is_reference_text(text: &str) -> bool {
    let t = text.trim();
    let Some(inner) = t.strip_prefix("{{").and_then(|s| s.strip_suffix("}}")) else {
        return false;
    };
    let inner = match inner.strip_prefix('-') {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_whitespace()) => rest,
        Some(_) => return false,
        None => inner,
    };
    let inner = match inner.strip_suffix('-') {
        Some(rest) if rest.ends_with(|c: char| c.is_ascii_whitespace()) => rest,
        Some(_) => return false,
        None => inner,
    };
    let Some(tokens) = tokenize(inner) else {
        return false;
    };
    let mut stages = tokens.split(|t| *t == Tok::Pipe);
    let source_ok = match stages.next() {
        Some([Tok::Ident(f), Tok::Str(arg)]) => {
            SOURCE_FUNCS.contains(f) && !arg.is_empty() && !value_is_secret(arg)
        }
        _ => false,
    };
    source_ok && stages.all(is_formatter)
}

/// Whether a node is a reference to a secret rather than a secret: a bare
/// template, or a quoted/block scalar, whose whole value is one action of the
/// reference form ([`is_reference_text`]) — and carries no hash or key
/// material itself.
fn is_reference(node: &ScalarNode) -> bool {
    let templated = match node.kind {
        NodeKind::BareTemplate => true,
        NodeKind::Scalar(ScalarStyle::Plain) => false,
        NodeKind::Scalar(_) => true,
    };
    templated
        && is_reference_text(&node.value)
        && !node.value.contains("-----BEGIN")
        && !HASH_PREFIXES.iter().any(|p| node.value.contains(p))
}

/// Classify one value node under `spec`.
///
/// `unmask_keys`/`unmask_paths` only lift the key test: a value that looks
/// like a credential is masked under any key.
pub fn classify(node: &ScalarNode, spec: &RedactSpec) -> Class {
    classify_why(node, spec).0
}

/// [`classify`], and the test that masked the node (`Some` exactly when the
/// class is [`Class::Masked`]). The key test is reported first when both
/// fire.
pub fn classify_why(node: &ScalarNode, spec: &RedactSpec) -> (Class, Option<Why>) {
    if is_reference(node) {
        return (Class::Reference, None);
    }
    if node.region.is_none() {
        // A block scalar with no content: nothing to hide.
        return (Class::Visible, None);
    }
    let key_hit = path_is_secret(&node.path, spec);
    let why = if key_hit && !is_non_string_plain(node) {
        Some(Why::KeyName)
    } else {
        value_why(&node.value)
    };
    match why {
        Some(_) => (Class::Masked, why),
        None => (Class::Visible, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_key_suffix_matches() {
        for yes in [
            "apiKey",
            "api-key",
            "API_KEY",
            "APIKEY",
            "APIKey",
            "accessToken",
            "access_token",
            "authSecretKey",
            "db_pw",
            "sentinel_password",
            "private_key",
            "vapidPrivate",
            "hmac_secret",
            "jwt_secret",
            "encryption_key",
            "client_secret",
            "seededApiKey",
            "userToken",
            "passphrase",
            "db_passwd",
            "credentials",
            "clientsecret",
            "tokens",
            "ssh_keys",
            "public_key",
            "key",
            "pw",
            "pwd",
            "MYSQL_PWD",
            "DB_PWD",
            "Pwd",
        ] {
            assert!(key_has_secret_suffix(yes), "{yes}");
        }
        for no in [
            "token_endpoint_auth_method",
            "access_token_signed_response_alg",
            "id_token_signed_response_alg",
            "userinfo_signed_response_alg",
            "key_id",
            "secret_size",
            "password_reset",
            "client_id",
            "rsvp",
            "monkey",
            "auth",
            "certificate_chain",
            "PWD",
            "",
        ] {
            assert!(!key_has_secret_suffix(no), "{no}");
        }
    }

    #[test]
    fn value_why_names_the_test_that_fired() {
        assert_eq!(value_why("$argon2id$v=19$x"), Some(Why::HashPrefix));
        assert_eq!(value_why("-----BEGIN PRIVATE KEY-----"), Some(Why::Pem));
        assert_eq!(
            value_why("postgres://u:p@db.example.test/x"),
            Some(Why::UrlPassword)
        );
        assert_eq!(value_why("Bearer abc"), Some(Why::AuthHeader));
        assert_eq!(
            value_why("Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd"),
            Some(Why::HighEntropy)
        );
        assert_eq!(value_why("postgres"), None);
    }

    #[test]
    fn why_text_never_holds_the_value() {
        let v = "Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd";
        let why = value_why(v).unwrap();
        let text = format!("{} {} {why:?}", why.describe(), why.token());
        assert!(!text.contains(v), "{text}");
        assert_eq!(why.token(), "high_entropy");
        assert_eq!(
            why.describe(),
            "value looks random; the key name is not involved"
        );
        assert_eq!(Why::KeyName.describe(), "the key name marks a secret");
    }

    #[test]
    fn anchored_regexes_need_regex_syntax() {
        for yes in [
            "^/books/some-long-slug-name/.*(?i)",
            "^/api/v1/things/[a-z0-9]+/.*",
            "^app\\.example\\.test\\.more\\.*",
            "^app-with-a-long-name-here$",
        ] {
            assert!(is_anchored_regex(yes), "{yes}");
        }
        for no in [
            "^",
            "^Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "/books/.*",
            // Regex syntax mid-string, alphanumeric end: random text.
            "^Zx9$pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "^Zx9[pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "^Zx9\\pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "^Zx9.*pQ2rT7vLm4Ks8Wn3Yb6Hd",
        ] {
            assert!(!is_anchored_regex(no), "{no}");
        }
        for random in [
            "^Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "^Zx9$pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "^Zx9[pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "^Zx9\\pQ2rT7vLm4Ks8Wn3Yb6Hd",
        ] {
            assert!(value_why(random).is_some(), "{random}");
        }
    }

    #[test]
    fn subject_identifiers_are_a_closed_prefix_list() {
        for yes in [
            "oauth2:client:dbm-manager",
            "user:alice@example.test",
            "group:admins",
        ] {
            assert!(is_subject_identifier(yes), "{yes}");
            assert_eq!(value_why(yes), None, "{yes}");
        }
        for no in [
            "oauth2:client:",
            "user:a:b",
            "foo:Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "user:pass word",
            "user:ab/cd",
            // The identifier itself looks random: a credential.
            "user:Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "group:Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd",
            "oauth2:client:Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd",
        ] {
            assert!(!is_subject_identifier(no), "{no}");
        }
        assert!(matches!(
            value_why("foo:Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd"),
            Some(Why::HighEntropy)
        ));
    }

    #[test]
    fn decimal_numbers() {
        for yes in ["0", "32", "-1", "+4", "1.5", ".5", "1.", "1e3", "2.5E-4"] {
            assert!(is_decimal_number(yes), "{yes}");
        }
        for no in ["", "-", ".", "1e", "0x1f", "1.2.3", "e5", "12a", "1_000"] {
            assert!(!is_decimal_number(no), "{no}");
        }
    }
}
