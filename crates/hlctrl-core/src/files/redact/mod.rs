//! Redacted files: the compiled form of a node's `fs.redact` rules in the node policy.
//!
//! A file matching a redact rule is served with secret values masked instead
//! of being refused. This module holds the *configuration* side —
//! [`RedactSpec`], the validated and compiled rule the guard hands to the file
//! operations, and the matchers it is built from — and the masking engine:
//!
//! - [`analyze`] scans a YAML/JSON document for its value nodes with exact
//!   source spans ([`scan`]) and classifies each ([`classify`]);
//! - [`mask`] renders the document with every secret replaced by
//!   [`REDACTION_TOKEN`].
//!
//! Every stage fails closed: a document that does not parse, uses a construct
//! the scanner cannot place exactly, or whose masking does not verify, is an
//! error — never served raw. Error messages name document paths, never values.
//!
//! The serde-facing types ([`RedactRule`], [`InlineSecrets`]) live in
//! [`crate::inventory`] with the rest of the `nodes.yaml` schema; this module
//! owns what they compile into.
//!
//! Every matcher here fails toward masking: matching is ASCII
//! case-insensitive, so a case variant of a configured key cannot evade it.

use std::collections::HashSet;
use std::ops::Range;

use crate::error::HlError;
use crate::inventory::{InlineSecrets, RedactRule};

pub mod classify;
pub mod path;
pub mod scan;
mod splice;
mod text;
pub mod token;

pub(crate) use classify::path_is_secret;
pub use classify::{Class, Why, classify, classify_why};
pub use path::{format_path, parse_path};
pub use scan::{
    AliasNode, AnchorDef, Format, NodeKind, Region, ScalarNode, ScalarStyle, Scanned, SpanScanner,
};
pub use splice::mask;
pub use text::mask_text;

/// What a masked value is replaced with.
pub const REDACTION_TOKEN: &str = "<redacted>";

/// The `rule` of a `denied` a write to a redacted file is refused with.
pub const REDACTED_RULE: &str = "redacted";

/// A redact rule that cannot be compiled.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedactSpecError {
    /// A key glob was empty.
    #[error("{field} contains an empty key glob")]
    EmptyKeyGlob { field: &'static str },
    /// A dotted-path glob did not parse.
    #[error("{field} entry {pattern:?}: {reason}")]
    BadPathGlob {
        field: &'static str,
        pattern: String,
        reason: &'static str,
    },
}

/// A compiled rule: which keys/paths to mask and how to treat inline secrets.
/// The default is the built-in tests alone: nothing extra masked, nothing
/// lifted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedactSpec {
    /// Key globs (leaf or ancestor), additive to the built-in set.
    pub mask_keys: Vec<KeyGlob>,
    /// Dotted-path globs.
    pub mask_paths: Vec<PathGlob>,
    /// Key globs whose built-in secret-name match is ignored.
    pub unmask_keys: Vec<KeyGlob>,
    /// Dotted-path globs whose subtrees the built-in key test skips.
    pub unmask_paths: Vec<PathGlob>,
    pub inline_secrets: InlineSecrets,
}

impl RedactSpecError {
    /// Re-attribute a path-glob error to the rule field it came from.
    fn for_field(self, field: &'static str) -> Self {
        match self {
            RedactSpecError::BadPathGlob {
                pattern, reason, ..
            } => RedactSpecError::BadPathGlob {
                field,
                pattern,
                reason,
            },
            other => other,
        }
    }
}

impl RedactSpec {
    /// Compile `rule`'s masking options.
    ///
    /// # Errors
    ///
    /// [`RedactSpecError`] for an empty key glob or a malformed path glob.
    pub fn from_rule(rule: &RedactRule) -> Result<Self, RedactSpecError> {
        let keys = |field: &'static str, globs: &[String]| {
            globs
                .iter()
                .map(|g| KeyGlob::new(g).ok_or(RedactSpecError::EmptyKeyGlob { field }))
                .collect::<Result<Vec<_>, _>>()
        };
        let paths = |field: &'static str, globs: &[String]| {
            globs
                .iter()
                .map(|p| PathGlob::parse(p).map_err(|e| e.for_field(field)))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            mask_keys: keys("mask_keys", &rule.mask_keys)?,
            mask_paths: paths("mask_paths", &rule.mask_paths)?,
            unmask_keys: keys("unmask_keys", &rule.unmask_keys)?,
            unmask_paths: paths("unmask_paths", &rule.unmask_paths)?,
            inline_secrets: rule.inline_secrets,
        })
    }
}

/// An environment variable's value as it may be shown: `value`, or
/// [`REDACTION_TOKEN`] when `name` names a secret under `spec` (the key test
/// a mapping key of that name gets, `mask_keys` and `unmask_keys` included)
/// or the value has a credential's shape (the value test). Fails closed where
/// a file's value node would not: an env value is always a string, so no
/// short number or boolean is spared under a secret name. Only an empty value
/// is shown as it is, having nothing to hide.
pub fn mask_env(name: &str, value: &str, spec: &RedactSpec) -> String {
    if value.is_empty() {
        return String::new();
    }
    if path_is_secret(&[PathPart::Key(name.to_string())], spec) || classify::value_is_secret(value)
    {
        REDACTION_TOKEN.to_string()
    } else {
        value.to_string()
    }
}

/// A value node and how it is served.
#[derive(Debug, Clone, PartialEq)]
pub struct AnalyzedNode {
    pub node: ScalarNode,
    pub class: Class,
    /// The test that masked the node: `Some` exactly when `class` is
    /// [`Class::Masked`].
    pub why: Option<Why>,
}

/// An alias and whether what it stands for holds a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzedAlias {
    pub alias: AliasNode,
    /// The alias refers to a masked node or a reference, or to a collection
    /// holding one: it is a reference to a masked value, and its effective
    /// value is secret.
    /// Its own text (`*name`) is still served; the name is not the value.
    pub masked: bool,
    /// The path of the node its anchor is on (`None` if the anchor was not
    /// found, which a document that parses does not produce).
    pub target_path: Option<Vec<PathPart>>,
}

/// A document's value nodes, classified, tied to the exact text they were
/// found in.
#[derive(Clone)]
pub struct Analysis {
    format: Format,
    source: String,
    nodes: Vec<AnalyzedNode>,
    aliases: Vec<AnalyzedAlias>,
}

impl std::fmt::Debug for Analysis {
    // The source holds the secrets; never print it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Analysis")
            .field("format", &self.format)
            .field("source_len", &self.source.len())
            .field("nodes", &self.nodes)
            .field("aliases", &self.aliases)
            .finish_non_exhaustive()
    }
}

impl Analysis {
    /// Every value node, in document order.
    pub fn nodes(&self) -> &[AnalyzedNode] {
        &self.nodes
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// Every alias in value position, in document order.
    pub fn aliases(&self) -> &[AnalyzedAlias] {
        &self.aliases
    }

    /// The source spans of the masked nodes, in document order.
    pub fn masked_ranges(&self) -> Vec<Range<usize>> {
        self.nodes
            .iter()
            .filter(|n| n.class == Class::Masked)
            .map(|n| n.node.span.clone())
            .collect()
    }

    fn check_source(&self, content: &str) -> Result<(), HlError> {
        if self.source == content {
            Ok(())
        } else {
            Err(HlError::InvalidInput {
                message: "redaction analysis does not belong to this content".into(),
            })
        }
    }
}

/// Scan and classify `content`, whose format is taken from the extension of
/// `path_for_ext` (`.yml`, `.yaml`, `.json`).
///
/// # Errors
///
/// [`HlError::Denied`] for an unsupported format, a document that does not
/// parse (a `.json` file must also be strict JSON), more than one YAML document, a duplicated key path, or a construct
/// whose text cannot be placed exactly. Callers must refuse the file.
pub fn analyze(path_for_ext: &str, content: &str, spec: &RedactSpec) -> Result<Analysis, HlError> {
    let format = Format::from_path(path_for_ext)?;
    if format == Format::Json
        && let Err(e) = serde_json::from_str::<serde_json::Value>(content)
    {
        // Line and column only: serde_json's messages can quote input.
        return Err(HlError::Denied {
            data: Default::default(),
            message: format!(
                "redacted file does not parse as JSON (line {}, column {})",
                e.line(),
                e.column()
            ),
        });
    }
    let Scanned {
        nodes: scanned,
        anchors,
        aliases,
    } = format.scanner().scan(content)?;
    let mut seen = HashSet::new();
    for n in &scanned {
        if !seen.insert(n.path.as_slice()) {
            return Err(HlError::Denied {
                data: Default::default(),
                message: format!(
                    "redacted file has a duplicate key at {}",
                    format_path(&n.path)
                ),
            });
        }
    }
    let nodes: Vec<AnalyzedNode> = scanned
        .into_iter()
        .map(|node| {
            let (class, why) = classify_why(&node, spec);
            AnalyzedNode { node, class, why }
        })
        .collect();

    // An anchor is masked when it sits on a masked node or a reference, or on
    // a collection holding one; an alias to it stands for that secret.
    let masked_anchors: HashSet<usize> = anchors
        .iter()
        .filter(|a| {
            nodes.iter().any(|n| {
                matches!(n.class, Class::Masked | Class::Reference)
                    && n.node.path.len() >= a.path.len()
                    && n.node.path[..a.path.len()] == a.path[..]
            })
        })
        .map(|a| a.id)
        .collect();
    let aliases = aliases
        .into_iter()
        .map(|alias| AnalyzedAlias {
            masked: masked_anchors.contains(&alias.target),
            target_path: anchors
                .iter()
                .find(|a| a.id == alias.target)
                .map(|a| a.path.clone()),
            alias,
        })
        .collect();
    Ok(Analysis {
        format,
        source: content.to_string(),
        nodes,
        aliases,
    })
}

/// [`analyze`] then [`mask`]: `content` as it may be shown.
///
/// The helper lets a redacted file's bytes out unsniffed, because the masker
/// is to hide an inline key; the masker judges value nodes only, so a key in
/// a comment or a key-shaped string it was not told to mask would pass. The
/// masked text is therefore sniffed again with the helper's own test
/// (`hlctrl_priv::floor::holds_private_key`) and refused whole while it still
/// holds a private key.
///
/// # Errors
///
/// As [`analyze`] and [`mask`]; [`HlError::Denied`] (rule `secret_content`)
/// when the masked text still holds a private key. The caller must then show
/// nothing.
pub fn masked(path_for_ext: &str, content: &str, spec: &RedactSpec) -> Result<String, HlError> {
    let out = mask(content, &analyze(path_for_ext, content, spec)?)?;
    if hlctrl_priv::floor::holds_private_key(out.as_bytes()) {
        return Err(HlError::denied_by(
            hlctrl_priv::floor::FloorRule::SecretContent.id(),
            format!(
                "{path_for_ext} still holds a private key once masked (in a comment or an \
                 unmasked value), so it is not served"
            ),
        ));
    }
    Ok(out)
}

/// The node at exactly `path`.
pub fn find<'a>(analysis: &'a Analysis, path: &[PathPart]) -> Option<&'a AnalyzedNode> {
    analysis.nodes.iter().find(|n| n.node.path == path)
}

/// Glob over a leaf key: `*` matches any run of characters (including none),
/// `?` exactly one; everything else is literal. ASCII case-insensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyGlob {
    /// Lowercased pattern.
    pattern: Vec<char>,
}

impl KeyGlob {
    /// `None` for an empty pattern.
    pub fn new(pattern: &str) -> Option<Self> {
        (!pattern.is_empty()).then(|| Self {
            pattern: pattern.chars().map(|c| c.to_ascii_lowercase()).collect(),
        })
    }

    pub fn matches(&self, key: &str) -> bool {
        let text: Vec<char> = key.chars().map(|c| c.to_ascii_lowercase()).collect();
        glob_match(&self.pattern, &text)
    }
}

/// Iterative `*`/`?` matcher with single-star backtracking.
fn glob_match(pat: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pat.len() && pat[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else if p < pat.len() && (pat[p] == '?' || pat[p] == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((sp, st)) = star {
            p = sp + 1;
            t = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}

/// One step of a concrete path through a document.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PathPart {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobSeg {
    /// `*` alone: any one whole segment, key or index.
    Any,
    /// A key glob (may contain `*`/`?` inside the segment).
    Key(KeyGlob),
    /// `[*]`: any index.
    AnyIndex,
    /// `[N]`: one index.
    Index(usize),
}

/// A dotted-path glob such as `radarr[*].apiKey` or `auths.*.auth`.
///
/// Segments are separated by `.`; `[*]` matches any sequence index, `[N]` one
/// specific index, a bare `*` one whole segment, and any other segment is a
/// [`KeyGlob`]. The path must match in full and in length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathGlob {
    segments: Vec<GlobSeg>,
}

impl PathGlob {
    /// Parse a dotted-path glob.
    ///
    /// # Errors
    ///
    /// [`RedactSpecError::BadPathGlob`] for an empty segment, a stray
    /// bracket, or an index that is neither `*` nor a number.
    pub fn parse(pattern: &str) -> Result<Self, RedactSpecError> {
        let bad = |reason| RedactSpecError::BadPathGlob {
            field: "mask_paths",
            pattern: pattern.to_string(),
            reason,
        };
        let mut segments = Vec::new();
        let mut key = String::new();
        // The previous token was `[..]`, so the next must be `.`, `[` or end.
        let mut after_index = false;
        let mut chars = pattern.chars().peekable();

        let flush = |key: &mut String, segments: &mut Vec<GlobSeg>| {
            let glob = KeyGlob::new(key).ok_or_else(|| bad("empty segment"))?;
            segments.push(if key == "*" {
                GlobSeg::Any
            } else {
                GlobSeg::Key(glob)
            });
            key.clear();
            Ok::<(), RedactSpecError>(())
        };

        while let Some(c) = chars.next() {
            match c {
                '.' => {
                    if after_index {
                        after_index = false;
                    } else {
                        flush(&mut key, &mut segments)?;
                    }
                    if chars.peek().is_none() {
                        return Err(bad("trailing '.'"));
                    }
                }
                '[' => {
                    if !key.is_empty() {
                        flush(&mut key, &mut segments)?;
                    } else if segments.is_empty() {
                        return Err(bad("path cannot start with an index"));
                    }
                    let mut inner = String::new();
                    loop {
                        match chars.next() {
                            Some(']') => break,
                            Some(ch) => inner.push(ch),
                            None => return Err(bad("unclosed '['")),
                        }
                    }
                    segments.push(if inner == "*" {
                        GlobSeg::AnyIndex
                    } else if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
                        GlobSeg::Index(inner.parse().map_err(|_| bad("index out of range"))?)
                    } else {
                        return Err(bad("index must be `*` or a number"));
                    });
                    after_index = true;
                }
                ']' => return Err(bad("unmatched ']'")),
                _ => {
                    if after_index {
                        return Err(bad("expected '.' after an index"));
                    }
                    key.push(c);
                }
            }
        }
        if !key.is_empty() {
            flush(&mut key, &mut segments)?;
        } else if !after_index {
            return Err(bad("empty pattern"));
        }
        Ok(Self { segments })
    }

    /// Whether `path` (root first) matches this glob in full.
    pub fn matches(&self, path: &[PathPart]) -> bool {
        self.segments.len() == path.len() && self.matches_prefix(path)
    }

    /// Whether this glob matches `path` or an ancestor of it: `path` lies in
    /// the subtree the glob names.
    pub fn matches_prefix(&self, path: &[PathPart]) -> bool {
        self.segments.len() <= path.len()
            && self.segments.iter().zip(path).all(|(g, p)| match (g, p) {
                (GlobSeg::Any, _) => true,
                (GlobSeg::Key(k), PathPart::Key(s)) => k.matches(s),
                (GlobSeg::AnyIndex, PathPart::Index(_)) => true,
                (GlobSeg::Index(n), PathPart::Index(i)) => n == i,
                _ => false,
            })
    }
}

#[cfg(test)]
mod fixture_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn k(s: &str) -> PathPart {
        PathPart::Key(s.to_string())
    }
    fn i(n: usize) -> PathPart {
        PathPart::Index(n)
    }
    fn pg(s: &str) -> PathGlob {
        PathGlob::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn key_glob_is_case_insensitive_and_globs() {
        let g = KeyGlob::new("*Secret*").unwrap();
        assert!(g.matches("client_secret"));
        assert!(g.matches("SECRET"));
        assert!(g.matches("mySecretKey"));
        assert!(!g.matches("client_id"));
        let exact = KeyGlob::new("key").unwrap();
        assert!(exact.matches("KEY"));
        assert!(!exact.matches("keys"));
        assert!(KeyGlob::new("a?c").unwrap().matches("abc"));
        assert!(!KeyGlob::new("a?c").unwrap().matches("ac"));
        assert!(KeyGlob::new("").is_none());
    }

    #[test]
    fn path_glob_index_and_star() {
        let g = pg("radarr[*].apiKey");
        assert!(g.matches(&[k("radarr"), i(0), k("apiKey")]));
        assert!(g.matches(&[k("Radarr"), i(7), k("APIKEY")]));
        assert!(!g.matches(&[k("radarr"), k("x"), k("apiKey")]));
        assert!(!g.matches(&[k("radarr"), i(0), k("apiKey"), k("x")]));

        let g = pg("auths.*.auth");
        assert!(g.matches(&[k("auths"), k("ghcr.io"), k("auth")]));
        assert!(g.matches(&[k("auths"), i(1), k("auth")]));
        assert!(!g.matches(&[k("auths"), k("auth")]));

        let g = pg("a[2].b");
        assert!(g.matches(&[k("a"), i(2), k("b")]));
        assert!(!g.matches(&[k("a"), i(3), k("b")]));
        assert!(pg("m[0][1]").matches(&[k("m"), i(0), i(1)]));
        assert!(pg("k.api*").matches(&[k("k"), k("apiToken")]));
    }

    #[test]
    fn path_glob_prefix_names_a_subtree() {
        let g = pg("authentication_backend.file.password");
        assert!(g.matches_prefix(&[k("authentication_backend"), k("file"), k("password")]));
        assert!(g.matches_prefix(&[
            k("authentication_backend"),
            k("file"),
            k("password"),
            k("argon2"),
            k("variant")
        ]));
        assert!(!g.matches_prefix(&[k("authentication_backend"), k("file")]));
        assert!(!g.matches_prefix(&[k("authentication_backend"), k("ldap"), k("password")]));
    }

    #[test]
    fn path_glob_rejects_malformed() {
        for bad in [
            "", ".", "a.", ".a", "a..b", "[0].a", "a[x]", "a[", "a]", "a[0]b", "a[]",
        ] {
            assert!(PathGlob::parse(bad).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn env_values_are_masked_by_name_or_shape() {
        let spec = RedactSpec::default();
        let m = |n: &str, v: &str| mask_env(n, v, &spec);
        for (name, value) in [
            ("DB_PASSWORD", "hunter2"),
            ("GITEA__security__SECRET_KEY", "x"),
            ("API_TOKEN", "1234"),
            ("ENABLE_SECRET", "true"),
            ("DB_PASS", "x"),
            ("MYSQL_PWD", "x"),
            ("DB_PWD", "x"),
            ("smtpPass", "x"),
            ("DATABASE_URL", "postgres://app:pw@db/app"),
            ("AUTH_HEADER", "Bearer abc"),
            ("SEED", "q8Zr4LmW2xT9vKp7Yb3NcF6s"),
        ] {
            assert_eq!(m(name, value), REDACTION_TOKEN, "{name}");
        }
        for (name, value) in [
            ("TZ", "Europe/Berlin"),
            ("PUID", "1000"),
            ("DB_PASSWORD", ""),
            ("TOKEN_ENDPOINT_AUTH_METHOD", "basic"),
            ("PASSIVE_MODE", "true"),
            ("PWDX", "1"),
            // The shell's working directory, not a password.
            ("PWD", "/app/data"),
            ("PASS_THROUGH", "on"),
            ("HOST", "auth.example.com"),
            ("NOTE", " spaced "),
        ] {
            assert_eq!(m(name, value), value, "{name}");
        }
        let custom = RedactSpec {
            mask_keys: vec![KeyGlob::new("site_*").unwrap()],
            unmask_keys: vec![KeyGlob::new("public_key").unwrap()],
            ..RedactSpec::default()
        };
        assert_eq!(mask_env("SITE_NAME", "home", &custom), REDACTION_TOKEN);
        assert_eq!(
            mask_env("PUBLIC_KEY", "ssh-ed25519", &custom),
            "ssh-ed25519"
        );
        assert_eq!(
            mask_env("PUBLIC_KEY", "-----BEGIN KEY-----", &custom),
            REDACTION_TOKEN,
            "unmask_keys never lifts the value test"
        );
    }

    /// A key the masker does not reach (a comment, an unmasked value) keeps
    /// the whole file from being served; a masked one does not.
    #[test]
    fn a_private_key_left_after_masking_refuses_the_file() {
        let pem =
            "-----BEGIN EC PRIVATE KEY-----\n#  MHcCAQEEIA==\n#  -----END EC PRIVATE KEY-----";
        let commented = format!("site: home\n# old key:\n# {pem}\npassword: hunter2\n");
        let e = masked("/x/config.yml", &commented, &RedactSpec::default()).unwrap_err();
        match &e {
            HlError::Denied { data, .. } => {
                assert_eq!(
                    data.get("rule").and_then(|r| r.as_str()),
                    Some("secret_content")
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(!e.to_string().contains("MHcCAQEEIA"), "{e}");
        // The same key as a masked value is hidden, and the file is served.
        let inline = "site: home\ntls_key: |\n  -----BEGIN EC PRIVATE KEY-----\n  MHcCAQEEIA==\n  -----END EC PRIVATE KEY-----\n";
        let out = masked("/x/config.yml", inline, &RedactSpec::default()).unwrap();
        assert!(!out.contains("MHcCAQEEIA"), "{out}");
    }

    #[test]
    fn spec_validates_globs() {
        let rule = |mask_keys: &[&str]| RedactRule {
            path: "/x".into(),
            mask_keys: mask_keys.iter().map(|s| s.to_string()).collect(),
            mask_paths: vec![],
            unmask_keys: vec![],
            unmask_paths: vec![],
            inline_secrets: InlineSecrets::Allow,
        };
        assert!(RedactSpec::from_rule(&rule(&["key"])).is_ok());
        assert!(RedactSpec::from_rule(&rule(&[])).is_ok());
        assert!(matches!(
            RedactSpec::from_rule(&rule(&[""])),
            Err(RedactSpecError::EmptyKeyGlob { .. })
        ));
    }
}
