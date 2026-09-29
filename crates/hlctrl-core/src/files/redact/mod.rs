//! Redacted files: the compiled form of a node's `fs_rules.redact` rules.
//!
//! A file matching a redact rule is served with secret values masked instead
//! of being refused. This module holds the *configuration* side —
//! [`RedactSpec`], the validated and compiled rule the guard hands to the file
//! operations, and the matchers it is built from — and the masking engine:
//!
//! - [`analyze`] scans a YAML/JSON document for its value nodes with exact
//!   source spans ([`scan`]) and classifies each ([`classify`]);
//! - [`mask`] renders the document with every secret replaced by
//!   [`REDACTION_TOKEN`];
//! - [`splice`] and [`replace_with_reference`] rewrite one secret in place.
//!
//! Every stage fails closed: a document that does not parse, uses a construct
//! the scanner cannot place exactly, or whose rewrite does not verify, is an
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
pub mod token;

pub(crate) use classify::path_is_secret;
pub use classify::{Class, classify};
pub use path::{format_path, parse_path};
pub use scan::{
    AliasNode, AnchorDef, Format, NodeKind, Region, ScalarNode, ScalarStyle, Scanned, SpanScanner,
};
pub use splice::{mask, replace_with_reference, splice};

/// What a masked value is replaced with.
pub const REDACTION_TOKEN: &str = "<redacted>";

/// The placeholder a `reference` template must contain exactly once.
pub const REFERENCE_PLACEHOLDER: &str = "{name}";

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
    /// The reference template lacks `{name}` or has more than one.
    #[error("reference {reference:?} must contain {{name}} exactly once (found {count})")]
    BadReference { reference: String, count: usize },
    /// The reference template, filled in, is not one the classifier reads
    /// back as a reference (see [`classify`]'s reference grammar).
    #[error(
        "reference {reference:?} is not a recognized reference form \
         ({{{{ secret \"<path>\" }}}}, {{{{ fileContent \"<path>\" }}}}, optionally piped \
         through formatters)"
    )]
    UnrecognizedReference { reference: String },
}

/// A compiled rule: which keys/paths to mask and how to treat inline secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Template with exactly one `{name}`, validated.
    pub reference: Option<String>,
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
    /// [`RedactSpecError`] for an empty key glob, a malformed path glob, or a
    /// `reference` without exactly one `{name}`.
    pub fn from_rule(rule: &RedactRule) -> Result<Self, RedactSpecError> {
        let keys = |field: &'static str, globs: &[String]| {
            globs
                .iter()
                .map(|g| KeyGlob::new(g).ok_or(RedactSpecError::EmptyKeyGlob { field }))
                .collect::<Result<Vec<_>, _>>()
        };
        if let Some(reference) = &rule.reference {
            let count = reference.matches(REFERENCE_PLACEHOLDER).count();
            if count != 1 {
                return Err(RedactSpecError::BadReference {
                    reference: reference.clone(),
                    count,
                });
            }
            if !classify::is_reference_text(&reference.replace(REFERENCE_PLACEHOLDER, "name")) {
                return Err(RedactSpecError::UnrecognizedReference {
                    reference: reference.clone(),
                });
            }
        }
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
            reference: rule.reference.clone(),
        })
    }
}

/// A value node and how it is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzedNode {
    pub node: ScalarNode,
    pub class: Class,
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
    spec: RedactSpec,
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
    analyze_format(Format::from_path(path_for_ext)?, content, spec)
}

pub(crate) fn analyze_format(
    format: Format,
    content: &str,
    spec: &RedactSpec,
) -> Result<Analysis, HlError> {
    if format == Format::Json
        && let Err(e) = serde_json::from_str::<serde_json::Value>(content)
    {
        // Line and column only: serde_json's messages can quote input.
        return Err(HlError::Denied {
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
            let class = classify(&node, spec);
            AnalyzedNode { node, class }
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
        spec: spec.clone(),
        source: content.to_string(),
        nodes,
        aliases,
    })
}

/// [`analyze`] then [`mask`]: `content` as it may be shown.
///
/// # Errors
///
/// As [`analyze`] and [`mask`]; the caller must then show nothing.
pub fn masked(path_for_ext: &str, content: &str, spec: &RedactSpec) -> Result<String, HlError> {
    mask(content, &analyze(path_for_ext, content, spec)?)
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
    fn spec_validates_reference_and_globs() {
        let rule = |reference: Option<&str>, mask_keys: &[&str]| RedactRule {
            path: "/x".into(),
            mask_keys: mask_keys.iter().map(|s| s.to_string()).collect(),
            mask_paths: vec![],
            unmask_keys: vec![],
            unmask_paths: vec![],
            inline_secrets: InlineSecrets::Allow,
            reference: reference.map(str::to_string),
        };
        assert!(
            RedactSpec::from_rule(&rule(Some("{{ secret \"/run/{name}\" }}"), &["key"])).is_ok()
        );
        assert!(RedactSpec::from_rule(&rule(None, &[])).is_ok());
        assert!(matches!(
            RedactSpec::from_rule(&rule(Some("nope"), &[])),
            Err(RedactSpecError::BadReference { count: 0, .. })
        ));
        assert!(matches!(
            RedactSpec::from_rule(&rule(Some("{name}{name}"), &[])),
            Err(RedactSpecError::BadReference { count: 2, .. })
        ));
        assert!(matches!(
            RedactSpec::from_rule(&rule(None, &[""])),
            Err(RedactSpecError::EmptyKeyGlob { .. })
        ));
        for ok in [
            "{{ fileContent \"/run/secrets/{name}\" }}",
            "{{- secret \"/run/secrets/{name}\" | mindent 10 \"|\" | msquote -}}",
        ] {
            assert!(RedactSpec::from_rule(&rule(Some(ok), &[])).is_ok(), "{ok}");
        }
        for bad in [
            "{{ secret \"/run/{name}\" | default \"x\" }}",
            "{{ \"{name}\" }}",
            "prefix {{ secret \"/run/{name}\" }}",
        ] {
            assert!(
                matches!(
                    RedactSpec::from_rule(&rule(Some(bad), &[])),
                    Err(RedactSpecError::UnrecognizedReference { .. })
                ),
                "{bad}"
            );
        }
    }
}
