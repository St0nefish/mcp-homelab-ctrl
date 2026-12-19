//! Exact search/replace editing, and the read-hash staleness check.
//!
//! Each `old` string must occur exactly once: zero matches and several matches
//! are both errors, and there is no whitespace-tolerant or fuzzy fallback. A
//! caller must present the hash from its last read, so an edit to a file the
//! caller has not read — or that changed since — cannot be expressed.
//!
//! This module is pure: no I/O, no `SshRunner`. Callers read the file, apply
//! edits in memory, validate the result, then hand the new content to
//! [`crate::files::write`].

use std::ops::Range;

use crate::error::{HlError, Result};
use crate::files::model::content_hash;
use crate::files::redact::{
    self, Class, PathPart, REDACTED_RULE, REDACTION_TOKEN, RedactSpec, Region,
};
use crate::inventory::InlineSecrets;

/// One exact search/replace pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    /// The text to find. Must occur exactly once in the content at the point
    /// this edit is applied (edits are applied in order, each against the
    /// result of the previous one), or at least once with `replace_all`.
    /// Must not be empty.
    pub old: String,
    /// The replacement text.
    pub new: String,
    /// Replace every occurrence of `old` instead of requiring exactly one.
    pub replace_all: bool,
}

impl Edit {
    /// An edit that must match exactly once.
    pub fn unique(old: impl Into<String>, new: impl Into<String>) -> Self {
        Self {
            old: old.into(),
            new: new.into(),
            replace_all: false,
        }
    }
}

/// Apply `edits` to `content` in order, each against the result of the one
/// before it.
///
/// Every `old` must match exactly once in the content as it stands when that
/// edit is reached — zero matches and multiple matches are both errors —
/// unless the edit sets `replace_all`, which replaces every match and fails
/// only on zero. This is deliberately not fuzzy: no whitespace normalization,
/// no "first match wins". A caller that cannot express a unique match must
/// supply more surrounding context in `old`.
///
/// An edit whose `old == new` is accepted as a no-op rather than rejected: it
/// still proves the caller's supplied context uniquely identifies a location
/// in the file (useful as a precondition check on the surrounding text), and
/// rejecting it would force a caller to special-case a genuinely harmless
/// input.
///
/// All-or-nothing: if any edit in the sequence fails, `Err` is returned and
/// `content` is not touched — edits are applied to an owned working copy that
/// is discarded on failure, so a caller never observes a partially-edited
/// result.
pub fn apply_edits(content: &str, edits: &[Edit]) -> Result<String> {
    apply_edits_counted(content, edits).map(|(c, _)| c)
}

/// [`apply_edits`], also returning how many replacements were made in all.
pub fn apply_edits_counted(content: &str, edits: &[Edit]) -> Result<(String, usize)> {
    let mut current = content.to_string();
    let mut replacements = 0;

    for (i, edit) in edits.iter().enumerate() {
        if edit.old.is_empty() {
            return Err(HlError::InvalidInput {
                message: format!("edit {i}: `old` must not be empty"),
            });
        }
        if edit.old == edit.new {
            // No-op: see the doc comment above for why this is not an error.
            continue;
        }

        let count = current.matches(edit.old.as_str()).count();
        match count {
            0 => {
                return Err(HlError::InvalidInput {
                    message: format!("edit {i}: text not found in the file: {:?}", edit.old),
                });
            }
            n if edit.replace_all => {
                current = current.replace(edit.old.as_str(), &edit.new);
                replacements += n;
            }
            1 => {
                current = current.replacen(edit.old.as_str(), &edit.new, 1);
                replacements += 1;
            }
            n => {
                return Err(HlError::InvalidInput {
                    message: format!(
                        "edit {i}: text matched {n} times; needs more surrounding context to be \
                         unique, or set replace_all: {:?}",
                        edit.old
                    ),
                });
            }
        }
    }

    Ok((current, replacements))
}

/// The text an agent sees of a redacted file ([`redact::mask`]'s output), with
/// the map back to the real text.
///
/// `gaps` are the verbatim stretches between masked regions, as
/// `(masked_start, masked_end, real_start)`; `protected` are the masked-side
/// spans an edit may not overlap or touch, each with its node's formatted
/// path: every masked node (a block scalar's span runs from its header's
/// token to the end of its (deleted) body, so the text between — a comment on
/// the header line — is protected with it) and every alias token (`*a`) that
/// stands for a masked value.
struct MaskedView {
    text: String,
    gaps: Vec<(usize, usize, usize)>,
    protected: Vec<(Range<usize>, String)>,
}

fn internal_error() -> HlError {
    HlError::Denied {
        data: Default::default(),
        message: "redacted file: internal error mapping masked text; refusing".into(),
    }
}

/// The whole real-text range of a region: a block scalar's from its header
/// token to the end of its body.
fn region_range(r: &Region) -> Range<usize> {
    match r {
        Region::Inline(r) => r.clone(),
        Region::Block { header, body } => header.start..body.end,
    }
}

impl MaskedView {
    fn build(content: &str, analysis: &redact::Analysis) -> Result<Self> {
        let mut regions: Vec<(&Region, String)> = Vec::new();
        for n in analysis.nodes().iter().filter(|n| n.class == Class::Masked) {
            let region = n.node.region.as_ref().ok_or_else(internal_error)?;
            regions.push((region, redact::format_path(&n.node.path)));
        }
        regions.sort_by_key(|(r, _)| region_range(r).start);

        let mut text = String::with_capacity(content.len());
        let mut gaps = Vec::new();
        let mut protected = Vec::new();
        let mut pos = 0;
        for (region, path) in regions {
            let whole = region_range(region);
            let sound = whole.start >= pos
                && whole.end <= content.len()
                && content.is_char_boundary(whole.start)
                && content.is_char_boundary(whole.end);
            if !sound {
                return Err(internal_error());
            }
            gaps.push((text.len(), text.len() + whole.start - pos, pos));
            text.push_str(&content[pos..whole.start]);
            let start = text.len();
            text.push_str(REDACTION_TOKEN);
            if let Region::Block { header, body } = region {
                if header.end > body.start || !content.is_char_boundary(header.end) {
                    return Err(internal_error());
                }
                text.push_str(&content[header.end..body.start]);
            }
            protected.push((start..text.len(), path));
            pos = whole.end;
        }
        gaps.push((text.len(), text.len() + content.len() - pos, pos));
        text.push_str(&content[pos..]);

        // The agent matched `old` against what `mask` served; this must be
        // that text exactly, or the offsets here mean something else.
        if text != redact::mask(content, analysis)? {
            return Err(internal_error());
        }

        // Alias tokens are served as written, so they sit inside a gap.
        for a in analysis.aliases().iter().filter(|a| a.masked) {
            let span = &a.alias.span;
            let (ms, _, rs) = gaps
                .iter()
                .find(|(ms, me, rs)| *rs <= span.start && span.end <= rs + (me - ms))
                .ok_or_else(internal_error)?;
            protected.push((
                (span.start - rs + ms)..(span.end - rs + ms),
                redact::format_path(&a.alias.path),
            ));
        }
        Ok(Self {
            text,
            gaps,
            protected,
        })
    }

    /// The protected node a masked-side range overlaps or touches. Touching
    /// counts: text inserted directly against a value becomes part of it.
    fn conflict(&self, r: &Range<usize>) -> Option<&str> {
        self.protected
            .iter()
            .find(|(p, _)| r.start <= p.end && r.end >= p.start)
            .map(|(_, path)| path.as_str())
    }

    /// The real-text range of a masked-side range lying within one gap.
    fn to_real(&self, r: &Range<usize>) -> Option<Range<usize>> {
        self.gaps
            .iter()
            .find(|(ms, me, _)| *ms <= r.start && r.end <= *me)
            .map(|(ms, _, rs)| (r.start - ms + rs)..(r.end - ms + rs))
    }
}

/// A document path with its sequence indices blanked. An item's index
/// shifts when a sibling is inserted or removed before it; its keys do not.
type Shape = Vec<Option<String>>;

fn shape(path: &[PathPart]) -> Shape {
    path.iter()
        .map(|p| match p {
            PathPart::Key(k) => Some(k.clone()),
            PathPart::Index(_) => None,
        })
        .collect()
}

/// Start of the line holding byte `at`.
fn line_start(text: &str, at: usize) -> usize {
    text[..at].rfind('\n').map_or(0, |p| p + 1)
}

/// A node of the original document an edit may not change, tracked through
/// the edits at its shifted offset.
struct Protected {
    /// The original path, formatted, for messages.
    at: String,
    shape: Shape,
    what: ProtectedKind,
}

enum ProtectedKind {
    /// A masked scalar: its region, how it is dressed, whether its keys name
    /// a secret slot, and — for a block scalar with an explicit indentation
    /// indicator — the text of its header line before the header token,
    /// which decides how the body is read.
    Scalar {
        region: Region,
        anchored: bool,
        tag: Option<String>,
        secret_slot: bool,
        line_prefix: Option<String>,
    },
    /// An alias standing for a masked value: its token and what its anchor
    /// is on.
    Alias {
        span: Range<usize>,
        target: Option<Shape>,
    },
}

impl Protected {
    fn collect(content: &str, analysis: &redact::Analysis, spec: &RedactSpec) -> Result<Vec<Self>> {
        let mut out = Vec::new();
        for n in analysis.nodes().iter().filter(|n| n.class == Class::Masked) {
            let region = n.node.region.clone().ok_or_else(internal_error)?;
            // An explicit indentation indicator (`|2`) counts from the
            // parent's indentation, which this line fixes; an auto-detected
            // one is read off the body, which is protected already.
            let line_prefix = match &region {
                Region::Block { header, .. }
                    if content
                        .get(header.clone())
                        .is_some_and(|h| h.bytes().any(|b| b.is_ascii_digit())) =>
                {
                    Some(
                        content
                            .get(line_start(content, header.start)..header.start)
                            .ok_or_else(internal_error)?
                            .to_string(),
                    )
                }
                _ => None,
            };
            out.push(Protected {
                at: redact::format_path(&n.node.path),
                shape: shape(&n.node.path),
                what: ProtectedKind::Scalar {
                    region,
                    anchored: n.node.anchor != 0,
                    tag: n.node.tag.clone(),
                    secret_slot: redact::path_is_secret(&n.node.path, spec),
                    line_prefix,
                },
            });
        }
        for a in analysis.aliases().iter().filter(|a| a.masked) {
            out.push(Protected {
                at: redact::format_path(&a.alias.path),
                shape: shape(&a.alias.path),
                what: ProtectedKind::Alias {
                    span: a.alias.span.clone(),
                    target: a.target_path.as_deref().map(shape),
                },
            });
        }
        Ok(out)
    }

    /// Move this node's offsets past the edit that replaced `replaced` (real
    /// text) with `new_len` bytes. The edit cannot overlap it: overlap and
    /// touch are refused before an edit is applied.
    fn shift(&mut self, replaced: &Range<usize>, new_len: usize) -> Result<()> {
        let mv = |r: &mut Range<usize>| {
            if r.start >= replaced.end {
                let d = |x: usize| x - replaced.end + replaced.start + new_len;
                *r = d(r.start)..d(r.end);
                Ok(())
            } else if r.end <= replaced.start {
                Ok(())
            } else {
                Err(internal_error())
            }
        };
        match &mut self.what {
            ProtectedKind::Scalar { region, .. } => match region {
                Region::Inline(r) => mv(r),
                Region::Block { header, body } => {
                    mv(header)?;
                    mv(body)
                }
            },
            ProtectedKind::Alias { span, .. } => mv(span),
        }
    }

    /// Whether `analysis` of `content` still holds this node exactly where
    /// the edits moved it, unchanged: same region, same keys on its path
    /// (indices aside), still masked (or still an alias to a masked value),
    /// same anchor and tag, same secret-slot verdict, same alias target.
    ///
    /// Nothing here reads the value: every input is structure, so the answer
    /// cannot depend on what the secret is.
    fn kept(&self, content: &str, analysis: &redact::Analysis, spec: &RedactSpec) -> bool {
        match &self.what {
            ProtectedKind::Scalar {
                region,
                anchored,
                tag,
                secret_slot,
                line_prefix,
            } => {
                let Some(n) = analysis
                    .nodes()
                    .iter()
                    .find(|n| n.node.region.as_ref() == Some(region))
                else {
                    return false;
                };
                let prefix_kept = match (region, line_prefix) {
                    (Region::Block { header, .. }, Some(p)) => {
                        content.get(line_start(content, header.start)..header.start)
                            == Some(p.as_str())
                    }
                    _ => true,
                };
                n.class == Class::Masked
                    && shape(&n.node.path) == self.shape
                    && redact::path_is_secret(&n.node.path, spec) == *secret_slot
                    && (n.node.anchor != 0) == *anchored
                    && n.node.tag == *tag
                    && prefix_kept
            }
            ProtectedKind::Alias { span, target } => analysis
                .aliases()
                .iter()
                .find(|a| a.alias.span == *span)
                .is_some_and(|a| {
                    a.masked
                        && shape(&a.alias.path) == self.shape
                        && a.target_path.as_deref().map(shape) == *target
                }),
        }
    }

    fn is_at(&self, region: Option<&Region>, alias_span: Option<&Range<usize>>) -> bool {
        match &self.what {
            ProtectedKind::Scalar { region: r, .. } => region == Some(r),
            ProtectedKind::Alias { span, .. } => alias_span == Some(span),
        }
    }
}

/// Template functions that pull data from outside the file (Authelia's
/// template filter and the sprig/Go functions it exposes). Matched
/// generously — as substrings, case-sensitive like the Go names.
const TEMPLATE_SOURCES: &[&str] = &[
    "secret",
    "fileContent",
    "env",
    "mustEnv",
    "expandenv",
    "readFile",
    "glob",
    "walk",
];

/// Whether `text` holds a template that can pull in external data.
fn template_bearing(text: &str) -> bool {
    text.contains("{{") && TEMPLATE_SOURCES.iter().any(|f| text.contains(f))
}

/// Whether a node's value, or its source text, is template-bearing.
fn node_template<'a>(content: &'a str, n: &redact::AnalyzedNode) -> Option<&'a str> {
    let src = content.get(n.node.span.clone())?;
    (template_bearing(src) || template_bearing(&n.node.value)).then_some(src)
}

/// The template-bearing actions (`{{` to the next `}}`) of `content` that do
/// not lie wholly inside one value node: in a comment, a key, or straddling
/// nodes. The template filter renders the raw file, so these render too.
fn loose_templates(content: &str, analysis: &redact::Analysis) -> Vec<String> {
    let mut out: Vec<String> = content
        .match_indices("{{")
        .filter_map(|(at, _)| {
            let rest = &content[at..];
            let end = at + rest.find("}}").map_or(rest.len(), |e| e + 2);
            let inside = analysis
                .nodes()
                .iter()
                .any(|n| n.node.span.start <= at && end <= n.node.span.end);
            let text = &content[at..end];
            (!inside && template_bearing(text)).then(|| text.to_string())
        })
        .collect();
    out.sort();
    out
}

/// [`apply_edits`] for a file served masked; `spec` is its redaction and
/// `path` decides its format.
///
/// Each `old` is matched against the **masked** text — what a read served —
/// never against the real one: matching the real text would let an agent
/// confirm a guessed secret by whether `old` was found. The match is then
/// mapped back onto the real text. Uniqueness and the no-op rule are as
/// [`apply_edits`], and so is all-or-nothing.
///
/// The accept/refuse decision is **structural**: it never depends on a
/// secret's value, since any decision that did would be an oracle for it.
/// Every masked value and every alias to one (`*a`, `<<: *a`) of the original
/// is *protected*: an edit may not overlap or touch it, so it survives
/// verbatim at an offset computed through the edits. After each edit, each
/// protected node must still be there — same region, same keys on its path
/// (sequence indices may shift), still masked, same anchor and tag, same
/// secret-slot verdict, an alias still to the same anchor path.
///
/// Refused:
///
/// - an edit whose match overlaps, or touches, a protected node —
///   [`HlError::Denied`] naming its document path. So an entry holding an
///   inline masked secret cannot be deleted by an edit;
/// - a `new` containing [`REDACTION_TOKEN`] — [`HlError::InvalidInput`];
/// - an edit after which the document does not analyze, or after which a
///   protected node moved (renamed key, other parent), was reclassified, or
///   changed anchor, tag or alias target — [`HlError::Denied`];
/// - with [`InlineSecrets::Deny`], a result holding any masked value that is
///   not a protected one — [`HlError::Denied`]; under any setting, a new
///   alias to a masked value or reference;
/// - a result holding a template-bearing value (`{{` plus a data source such
///   as `secret`, `fileContent`, `env`) at a path whose keys do not name a
///   secret slot, unless the original held that exact text at that path
///   (indices aside); and any template-bearing action outside a value node
///   (a comment, a key) the original did not hold — [`HlError::Denied`];
/// - a result whose real text contains [`REDACTION_TOKEN`] anywhere (an edit
///   can assemble it from pieces around a gap) — [`HlError::Denied`].
///
/// Error messages carry document paths and edit indices, never values; a
/// failed re-analysis does not carry parser positions either, since an edit
/// can make a secret's own text decide where a parse fails.
pub fn apply_edits_redacted(
    path: &str,
    content: &str,
    edits: &[Edit],
    spec: &RedactSpec,
) -> Result<String> {
    let original = redact::analyze(path, content, spec)?;
    let mut protected = Protected::collect(content, &original, spec)?;
    let mut current = content.to_string();
    let mut analysis = original.clone();

    for (i, edit) in edits.iter().enumerate() {
        if edit.old.is_empty() {
            return Err(HlError::InvalidInput {
                message: format!("edit {i}: `old` must not be empty"),
            });
        }
        // Each edit is checked against the protected nodes at one location;
        // a replace-everywhere has no single location to check.
        if edit.replace_all {
            return Err(HlError::InvalidInput {
                message: format!(
                    "edit {i}: replace_all is not available for a redacted file; give each \
                     occurrence its own edit"
                ),
            });
        }
        if edit.new.contains(REDACTION_TOKEN) {
            return Err(HlError::InvalidInput {
                message: format!(
                    "edit {i}: `new` contains {REDACTION_TOKEN}; masked values cannot be written \
                     back — change a secret with homelab_secret_set"
                ),
            });
        }
        if edit.old == edit.new {
            continue;
        }

        let view = MaskedView::build(&current, &analysis)?;
        let matches: Vec<usize> = view
            .text
            .match_indices(edit.old.as_str())
            .map(|(at, _)| at)
            .collect();
        let at = match matches.as_slice() {
            [] => {
                return Err(HlError::InvalidInput {
                    message: format!("edit {i}: text not found in the file: {:?}", edit.old),
                });
            }
            [at] => *at,
            many => {
                return Err(HlError::InvalidInput {
                    message: format!(
                        "edit {i}: text matched {} times; needs more surrounding context to be unique: {:?}",
                        many.len(),
                        edit.old
                    ),
                });
            }
        };
        let masked_range = at..at + edit.old.len();
        if let Some(protected) = view.conflict(&masked_range) {
            return Err(HlError::denied_by(
                REDACTED_RULE,
                format!(
                    "edit {i}: the text overlaps or touches the protected value at {protected}; \
                     leave it out of `old`; a secret held in the file \
                     changes only by an out-of-band edit on the node"
                ),
            ));
        }
        let real = view.to_real(&masked_range).ok_or_else(internal_error)?;
        current.replace_range(real.clone(), &edit.new);
        for p in &mut protected {
            p.shift(&real, edit.new.len())?;
        }

        analysis = redact::analyze(path, &current, spec).map_err(|_| {
            HlError::denied_by(
                REDACTED_RULE,
                format!(
                    "edit {i}: the edited file no longer parses as a redacted document; every \
                     edit must leave it valid"
                ),
            )
        })?;
        // Checked after every edit, not only at the end: the next edit is
        // matched against this state's masked view, which must still mask
        // every protected value.
        if let Some(p) = protected
            .iter()
            .find(|p| !p.kept(&current, &analysis, spec))
        {
            return Err(HlError::denied_by(
                REDACTED_RULE,
                format!(
                    "edit {i}: the edit would move or reclassify the protected value at {}; \
                     leave masked values, their keys, anchors, tags and aliases as they are; a \
                     secret held in the file changes only by an out-of-band edit on the node",
                    p.at
                ),
            ));
        }
    }

    // New masked values and new aliases to them.
    if spec.inline_secrets == InlineSecrets::Deny
        && let Some(n) = analysis.nodes().iter().find(|n| {
            n.class == Class::Masked
                && !protected
                    .iter()
                    .any(|p| p.is_at(n.node.region.as_ref(), None))
        })
    {
        // Which test fired, in words and as `data.detail`; never the value.
        let matched = n
            .why
            .map(|w| format!(" (matched: {})", w.describe()))
            .unwrap_or_default();
        let mut err = HlError::denied_by(
            REDACTED_RULE,
            format!(
                "the edits would add an inline secret at {}{matched}; this file does not accept \
                 inline secrets — store the value with homelab_secret_set and reference it here \
                 with a {{{{ … }}}} template",
                redact::format_path(&n.node.path)
            ),
        );
        if let (Some(why), HlError::Denied { data, .. }) = (n.why, &mut err) {
            data.insert("detail".into(), why.token().into());
        }
        return Err(err);
    }
    if let Some(a) = analysis
        .aliases()
        .iter()
        .find(|a| a.masked && !protected.iter().any(|p| p.is_at(None, Some(&a.alias.span))))
    {
        return Err(HlError::denied_by(
            REDACTED_RULE,
            format!(
                "the edits would add an alias to a protected value at {}; an alias copies the \
                 secret to wherever it is placed",
                redact::format_path(&a.alias.path)
            ),
        ));
    }

    // Templates that pull external data belong in secret slots only, unless
    // they were already there, verbatim, at the same path.
    let before_templates: Vec<(Shape, &str)> = original
        .nodes()
        .iter()
        .filter_map(|n| node_template(content, n).map(|t| (shape(&n.node.path), t)))
        .collect();
    for n in analysis.nodes() {
        let Some(text) = node_template(&current, n) else {
            continue;
        };
        if redact::path_is_secret(&n.node.path, spec) {
            continue;
        }
        let s = shape(&n.node.path);
        if !before_templates
            .iter()
            .any(|(bs, bt)| *bs == s && *bt == text)
        {
            return Err(HlError::denied_by(
                REDACTED_RULE,
                format!(
                    "the edits would place a template at {}, whose key does not name a secret; a \
                     template that reads a secret, file or environment variable renders it \
                     wherever it is placed — put it under a secret-named key (or one listed in \
                     the redact rule's mask_keys or mask_paths)",
                    redact::format_path(&n.node.path)
                ),
            ));
        }
    }
    let mut before_loose = loose_templates(content, &original);
    for t in loose_templates(&current, &analysis) {
        match before_loose.iter().position(|b| *b == t) {
            Some(k) => {
                before_loose.swap_remove(k);
            }
            None => {
                return Err(HlError::denied_by(
                    REDACTED_RULE,
                    "the edits would add a template outside a value (in a comment, a key, or \
                     across values); the file's template filter renders it there too",
                ));
            }
        }
    }

    // The token can be assembled around a gap (`<redac` + `ted>`); a file
    // holding it would make the masked view ambiguous.
    if current.contains(REDACTION_TOKEN) {
        return Err(HlError::denied_by(
            REDACTED_RULE,
            format!(
                "the edits would leave the text {REDACTION_TOKEN} in the file; it is reserved \
                 for masked values"
            ),
        ));
    }

    Ok(current)
}

/// Check that `current_content` still hashes to `expected_sha256` — the hash
/// a prior read handed the caller.
///
/// A mismatch means the file changed underneath the caller (or the caller
/// never actually read it), and carries both hashes so the caller can tell
/// the operator what it expected versus what is there now.
pub fn ensure_fresh(expected_sha256: &str, current_content: &str) -> Result<()> {
    let actual = content_hash(current_content);
    if actual != expected_sha256 {
        return Err(HlError::StaleRead {
            message: "content has changed since it was last read".to_string(),
            expected: expected_sha256.to_string(),
            actual,
        });
    }
    Ok(())
}

/// Render a standard unified diff of `before` -> `after`, with `path` in both
/// the `---`/`+++` headers (the file that changed, not "a" vs "b").
pub fn unified_diff(path: &str, before: &str, after: &str) -> String {
    let diff = similar::TextDiff::from_lines(before, after);
    diff.unified_diff().header(path, path).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit(old: &str, new: &str) -> Edit {
        Edit::unique(old, new)
    }

    fn edit_all(old: &str, new: &str) -> Edit {
        Edit {
            replace_all: true,
            ..Edit::unique(old, new)
        }
    }

    // ---- replace_all ----------------------------------------------------------

    #[test]
    fn replace_all_replaces_every_match_and_counts_them() {
        let (out, n) = apply_edits_counted("a=1\nb=1\nc=1\n", &[edit_all("=1", "=2")]).unwrap();
        assert_eq!(out, "a=2\nb=2\nc=2\n");
        assert_eq!(n, 3);
        // A single match is fine too.
        let (out, n) = apply_edits_counted("x y\n", &[edit_all("y", "z")]).unwrap();
        assert_eq!((out.as_str(), n), ("x z\n", 1));
    }

    #[test]
    fn replace_all_still_requires_a_match() {
        let err = apply_edits("abc\n", &[edit_all("zz", "y")]).unwrap_err();
        assert!(
            matches!(&err, HlError::InvalidInput { message } if message.contains("not found")),
            "{err:?}"
        );
    }

    #[test]
    fn ambiguous_match_names_replace_all() {
        let err = apply_edits("a a", &[edit("a", "b")]).unwrap_err();
        assert!(err.to_string().contains("replace_all"), "{err}");
    }

    #[test]
    fn counted_unique_edits_sum_across_the_sequence() {
        let (_, n) = apply_edits_counted("one two", &[edit("one", "1"), edit("two", "2")]).unwrap();
        assert_eq!(n, 2);
        let (_, n) = apply_edits_counted("same", &[edit("same", "same")]).unwrap();
        assert_eq!(n, 0, "a no-op replaces nothing");
    }

    #[test]
    fn replace_all_is_refused_for_a_redacted_file() {
        let err = redacted(
            &[edit_all("level: info", "level: debug")],
            InlineSecrets::Allow,
        )
        .unwrap_err();
        assert!(
            matches!(&err, HlError::InvalidInput { message } if message.contains("replace_all")),
            "{err:?}"
        );
    }

    // ---- apply_edits: exact-once behaviour ---------------------------------

    #[test]
    fn single_edit_replaces_the_one_match() {
        let content = "hello world\ngoodbye world\n";
        let result = apply_edits(content, &[edit("hello world", "hi world")]).unwrap();
        assert_eq!(result, "hi world\ngoodbye world\n");
    }

    #[test]
    fn zero_matches_is_an_error() {
        let err = apply_edits("hello world\n", &[edit("nope", "x")]).unwrap_err();
        match err {
            HlError::InvalidInput { message } => {
                assert!(message.contains("not found"), "got: {message}");
            }
            other => panic!("expected InvalidInput; got: {other:?}"),
        }
    }

    #[test]
    fn multiple_matches_is_an_error_naming_the_count() {
        let err = apply_edits("a\na\na\n", &[edit("a\n", "b\n")]).unwrap_err();
        match err {
            HlError::InvalidInput { message } => {
                assert!(
                    message.contains('3'),
                    "should name the match count: {message}"
                );
                assert!(
                    message.contains("more") || message.contains("context"),
                    "should ask for more context: {message}"
                );
            }
            other => panic!("expected InvalidInput; got: {other:?}"),
        }
    }

    #[test]
    fn no_fuzzy_matching_whitespace_must_match_exactly() {
        // "hello  world" (two spaces) must not match "hello world" (one space).
        let err = apply_edits("hello  world\n", &[edit("hello world", "x")]).unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }));
    }

    // ---- sequential application ---------------------------------------------

    #[test]
    fn sequential_edits_apply_to_the_evolving_content() {
        let content = "one\ntwo\nthree\n";
        let edits = vec![edit("one", "1"), edit("two", "2"), edit("three", "3")];
        let result = apply_edits(content, &edits).unwrap();
        assert_eq!(result, "1\n2\n3\n");
    }

    #[test]
    fn a_later_edit_can_match_text_a_prior_edit_introduced() {
        let content = "placeholder\n";
        let edits = vec![
            edit("placeholder", "X marks the spot"),
            edit("X marks the spot", "here"),
        ];
        let result = apply_edits(content, &edits).unwrap();
        assert_eq!(result, "here\n");
    }

    // ---- all-or-nothing -------------------------------------------------------

    #[test]
    fn all_or_nothing_on_failure_content_is_unaffected() {
        let content = "alpha\nbeta\n";
        let edits = vec![edit("alpha", "ALPHA"), edit("does-not-exist", "x")];
        let err = apply_edits(content, &edits).unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }));
        // The caller's original string was never mutated — apply_edits only
        // ever operates on its own owned copy, so this is really asserting
        // that the input binding is untouched.
        assert_eq!(content, "alpha\nbeta\n");
    }

    // ---- empty `old` ------------------------------------------------------

    #[test]
    fn empty_old_is_rejected() {
        let err = apply_edits("anything\n", &[edit("", "x")]).unwrap_err();
        match err {
            HlError::InvalidInput { message } => {
                assert!(message.contains("empty"), "got: {message}");
            }
            other => panic!("expected InvalidInput; got: {other:?}"),
        }
    }

    // ---- no-op edit ---------------------------------------------------------

    #[test]
    fn old_equal_to_new_is_a_no_op_not_an_error() {
        let content = "unchanged\n";
        let result = apply_edits(content, &[edit("unchanged", "unchanged")]).unwrap();
        assert_eq!(result, content);
    }

    #[test]
    fn no_op_edit_does_not_require_uniqueness() {
        // A no-op edit is never applied via replacen, so it must not fail even
        // when `old` appears many times.
        let content = "a\na\na\n";
        let result = apply_edits(content, &[edit("a\n", "a\n")]).unwrap();
        assert_eq!(result, content);
    }

    // ---- ensure_fresh -----------------------------------------------------

    #[test]
    fn ensure_fresh_accepts_a_matching_hash() {
        let content = "a: 1\n";
        let hash = content_hash(content);
        ensure_fresh(&hash, content).expect("matching hash must be accepted");
    }

    #[test]
    fn ensure_fresh_mismatch_carries_both_hashes() {
        let content = "a: 1\n";
        let stale_hash = content_hash("a: 0\n");
        let err = ensure_fresh(&stale_hash, content).unwrap_err();
        match err {
            HlError::StaleRead {
                expected, actual, ..
            } => {
                assert_eq!(expected, stale_hash);
                assert_eq!(actual, content_hash(content));
                assert_ne!(expected, actual);
            }
            other => panic!("expected StaleRead; got: {other:?}"),
        }
    }

    // ---- unified_diff -------------------------------------------------------

    #[test]
    fn unified_diff_shape_has_headers_and_hunk() {
        let before = "line1\nline2\nline3\n";
        let after = "line1\nCHANGED\nline3\n";
        let diff = unified_diff("compose.yaml", before, after);
        assert!(
            diff.contains("--- compose.yaml"),
            "missing old header: {diff}"
        );
        assert!(
            diff.contains("+++ compose.yaml"),
            "missing new header: {diff}"
        );
        assert!(diff.contains("-line2"), "missing removed line: {diff}");
        assert!(diff.contains("+CHANGED"), "missing added line: {diff}");
        assert!(diff.contains("@@"), "missing hunk header: {diff}");
    }

    // ---- apply_edits_redacted ------------------------------------------------

    const AUTHELIA: &str = include_str!("../../tests/fixtures/redact/authelia.yml");

    fn spec(inline: InlineSecrets) -> RedactSpec {
        RedactSpec {
            mask_keys: vec![],
            mask_paths: vec![],
            unmask_keys: vec![],
            unmask_paths: vec![],
            inline_secrets: inline,
        }
    }

    fn redacted(edits: &[Edit], inline: InlineSecrets) -> Result<String> {
        apply_edits_redacted("configuration.yml", AUTHELIA, edits, &spec(inline))
    }

    fn assert_no_canary(err: &HlError) {
        let text = format!("{err} {err:?}");
        assert!(!text.contains("CANARY"), "error leaks a value: {text}");
    }

    #[test]
    fn redacted_edit_elsewhere_applies_to_the_real_text() {
        let out = redacted(&[edit("level: info", "level: debug")], InlineSecrets::Deny).unwrap();
        assert_eq!(out, AUTHELIA.replacen("level: info", "level: debug", 1));
    }

    #[test]
    fn redacted_edit_matches_against_the_masked_text() {
        // `old` copied from a read, token included, around a secret it leaves
        // alone: matched in masked coordinates, spliced in real ones.
        let out = redacted(
            &[edit(
                "password_reset:\n  disable: false",
                "password_reset:\n  disable: true",
            )],
            InlineSecrets::Allow,
        )
        .unwrap();
        assert!(out.contains("disable: true"));
        assert!(out.contains("CANARY-01-sq-Jw7q"), "secret must survive");
    }

    #[test]
    fn redacted_edit_that_guesses_a_secret_is_not_found_not_an_oracle() {
        let err = redacted(
            &[edit("secret: CANARY-03-pl-Ss4k", "secret: x")],
            InlineSecrets::Allow,
        )
        .unwrap_err();
        assert!(
            matches!(&err, HlError::InvalidInput { message } if message.contains("not found")),
            "{err:?}"
        );
    }

    #[test]
    fn redacted_edit_overlapping_a_secret_is_denied_naming_the_path() {
        for old in [
            "\n  secret: <redacted>",
            "  secret: ",
            "<redacted>\n  cookies:",
            "encryption_key: <redacted>",
        ] {
            let err = redacted(&[edit(old, "x")], InlineSecrets::Allow).unwrap_err();
            assert_no_canary(&err);
            let HlError::Denied { message, .. } = &err else {
                panic!("{old:?}: expected Denied, got {err:?}");
            };
            assert!(message.contains("out-of-band edit"), "{message}");
        }
        let err = redacted(&[edit("  secret: ", "  secret: x")], InlineSecrets::Allow).unwrap_err();
        assert!(err.to_string().contains("session.secret"), "{err}");
    }

    #[test]
    fn redacted_edit_writing_the_token_is_refused() {
        let err = redacted(
            &[edit("level: info", "level: <redacted>")],
            InlineSecrets::Allow,
        )
        .unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
    }

    #[test]
    fn redacted_edit_that_would_expose_a_secret_by_renaming_its_key_is_refused() {
        // `session.secret`'s value is short and plain: under a harmless key it
        // would be served in the clear.
        let err = redacted(&[edit("  secret:", "  motd:")], InlineSecrets::Allow).unwrap_err();
        assert_no_canary(&err);
        assert!(
            matches!(&err, HlError::Denied { message, .. } if message.contains("session.secret")),
            "{err:?}"
        );
    }

    #[test]
    fn redacted_edit_that_breaks_the_document_is_refused_without_positions() {
        let err =
            redacted(&[edit("theme: auto", "theme: 'auto")], InlineSecrets::Allow).unwrap_err();
        assert_no_canary(&err);
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
    }

    #[test]
    fn redacted_deny_refuses_a_new_inline_secret_without_echoing_it() {
        let err = redacted(
            &[edit(
                "log:\n  level: info",
                "log:\n  level: info\n  api_token: CANARY-new-token-value",
            )],
            InlineSecrets::Deny,
        )
        .unwrap_err();
        assert_no_canary(&err);
        let HlError::Denied { message, .. } = &err else {
            panic!("expected Denied, got {err:?}");
        };
        assert!(message.contains("homelab_secret_set"), "{message}");
        assert!(message.contains("log.api_token"), "{message}");

        // The same edit is accepted where inline secrets are allowed.
        redacted(
            &[edit(
                "log:\n  level: info",
                "log:\n  level: info\n  api_token: CANARY-new-token-value",
            )],
            InlineSecrets::Allow,
        )
        .expect("allowed under Allow");
    }

    fn denied_message_and_detail(err: HlError) -> (String, Option<String>) {
        let HlError::Denied { message, data } = err else {
            panic!("expected Denied, got {err:?}");
        };
        assert_eq!(data.get("rule").and_then(|v| v.as_str()), Some("redacted"));
        let detail = data
            .get("detail")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        (message, detail)
    }

    #[test]
    fn redacted_refusal_names_the_entropy_test_and_never_the_value() {
        let value = "Zx9pQ2rT7vLm4Ks8Wn3Yb6HdCANARY";
        let err = redacted(
            &[edit(
                "log:\n  level: info",
                &format!("log:\n  level: info\n  note: {value}"),
            )],
            InlineSecrets::Deny,
        )
        .unwrap_err();
        let (message, detail) = denied_message_and_detail(err);
        assert!(message.contains("log.note"), "{message}");
        assert!(
            message.contains("(matched: value looks random; the key name is not involved)"),
            "{message}"
        );
        assert!(!message.contains("chars") && !message.contains("bits"));
        assert!(!message.contains(value) && !message.contains("Zx9pQ2rT7"));
        assert_eq!(detail.as_deref(), Some("high_entropy"));
    }

    #[test]
    fn redacted_refusal_names_the_key_name_test() {
        let err = redacted(
            &[edit(
                "log:\n  level: info",
                "log:\n  level: info\n  api_token: CANARY-new-token-value",
            )],
            InlineSecrets::Deny,
        )
        .unwrap_err();
        let (message, detail) = denied_message_and_detail(err);
        assert!(
            message.contains("(matched: the key name marks a secret)"),
            "{message}"
        );
        assert_eq!(detail.as_deref(), Some("key_name"));
    }

    #[test]
    fn redacted_deny_accepts_a_subject_and_an_anchored_regex() {
        // The two false positives of the entropy test: neither is a secret.
        let out = redacted(
            &[edit(
                "log:\n  level: info",
                "log:\n  level: info\n  subject: oauth2:client:app-manager\n  \
                 path: '^/books/some-long-library-slug/.*(?i)'",
            )],
            InlineSecrets::Deny,
        )
        .unwrap();
        assert!(out.contains("oauth2:client:app-manager"));
        assert!(out.contains("^/books/some-long-library-slug/.*(?i)"));
    }

    #[test]
    fn redacted_deny_accepts_a_new_reference() {
        let out = redacted(
            &[edit(
                "log:\n  level: info",
                "log:\n  level: info\n  api_token: '{{ secret \"/run/secrets/tok\" }}'",
            )],
            InlineSecrets::Deny,
        )
        .unwrap();
        assert!(out.contains("/run/secrets/tok"));
    }

    #[test]
    fn redacted_deny_refuses_duplicating_an_existing_value() {
        // Counted, not set-compared: otherwise success would confirm a guess.
        let err = redacted(
            &[edit(
                "log:\n  level: info",
                "log:\n  level: info\n  api_token: 1h",
            )],
            InlineSecrets::Deny,
        )
        .unwrap_err();
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
    }

    fn redacted_on(src: &str, edits: &[(&str, &str)], inline: InlineSecrets) -> Result<String> {
        let edits: Vec<Edit> = edits.iter().map(|(o, n)| edit(o, n)).collect();
        apply_edits_redacted("c.yml", src, &edits, &spec(inline))
    }

    /// Refused as `Denied`, without echoing a value.
    fn assert_denied(r: Result<String>, what: &str) {
        let err = r.expect_err(what);
        assert_no_canary(&err);
        assert!(matches!(err, HlError::Denied { .. }), "{what}: {err:?}");
    }

    const REVIEW_BASE: &str =
        "server:\n  address: tcp://0.0.0.0:9091\njwt_secret: CANARYsecretvalue\ntheme: auto\n";

    #[test]
    fn redacted_edit_cannot_alias_a_secret_into_a_visible_key() {
        for inline in [InlineSecrets::Deny, InlineSecrets::Allow] {
            assert_denied(
                redacted_on(
                    REVIEW_BASE,
                    &[
                        ("jwt_secret:", "jwt_secret: &a"),
                        ("theme: auto", "theme: *a"),
                    ],
                    inline,
                ),
                "alias copy",
            );
            // The anchor alone is already a change to the protected node.
            assert_denied(
                redacted_on(REVIEW_BASE, &[("jwt_secret:", "jwt_secret: &a")], inline),
                "anchor added",
            );
        }
        // An anchor on a collection holding a secret, aliased elsewhere.
        let src = "creds:\n  password: CANARYpw\ntheme: auto\n";
        assert_denied(
            redacted_on(
                src,
                &[("creds:", "creds: &c"), ("theme: auto", "theme: *c")],
                InlineSecrets::Allow,
            ),
            "collection alias",
        );
        // An alias to a reference places the reference at a visible key.
        let src = "jwt_secret: &r '{{ secret \"/run/secrets/jwt\" }}'\ntheme: auto\n";
        assert_denied(
            redacted_on(src, &[("theme: auto", "theme: *r")], InlineSecrets::Allow),
            "reference alias",
        );
    }

    #[test]
    fn existing_aliases_to_secrets_are_protected() {
        let src = "password: &p CANARYpw\nother: *p\nlevel: info\n";
        let out = redacted_on(src, &[("level: info", "level: debug")], InlineSecrets::Deny)
            .expect("an unrelated edit is fine");
        assert!(out.contains("other: *p"));
        // An alias to a secret is protected like the secret: it cannot be
        // removed by an edit, and no second one can be added.
        assert_denied(
            redacted_on(src, &[("other: *p\n", "")], InlineSecrets::Deny),
            "removal",
        );
        assert_denied(
            redacted_on(src, &[("level: info", "level: *p")], InlineSecrets::Allow),
            "second alias",
        );
        // Neither may the existing anchor be dropped or retagged.
        assert_denied(
            redacted_on(
                src,
                &[("password: &p", "password:"), ("other: *p\n", "")],
                InlineSecrets::Allow,
            ),
            "anchor removed",
        );
    }

    #[test]
    fn redacted_edit_cannot_retag_a_secret() {
        for (src, from, to) in [
            ("password: CANARYq\n", "password:", "password: !!binary"),
            ("password: 1234567\n", "password:", "password: !!int"),
            (
                "password: !!str CANARYq\n",
                "password: !!str",
                "password: !custom",
            ),
            ("password: !!str CANARYq\n", "password: !!str", "password:"),
        ] {
            assert_denied(
                redacted_on(src, &[(from, to)], InlineSecrets::Allow),
                &format!("{src:?}: {from:?} -> {to:?}"),
            );
        }
    }

    #[test]
    fn redacted_edit_cannot_assemble_the_token() {
        assert_denied(
            redacted_on(
                "motd: <redac\nx: 1\n",
                &[("c\nx", "cted>\nx")],
                InlineSecrets::Allow,
            ),
            "split token",
        );
    }

    #[test]
    fn a_new_reference_must_sit_under_a_secret_key() {
        let reference = "'{{ secret \"/run/secrets/jwt\" }}'";
        for inline in [InlineSecrets::Deny, InlineSecrets::Allow] {
            assert_denied(
                redacted_on(
                    REVIEW_BASE,
                    &[("theme: auto", &format!("theme: {reference}"))],
                    inline,
                ),
                "reference under theme",
            );
            // Moving one out of its secret slot by renaming the key.
            let src = format!("jwt_secret: {reference}\ntheme: auto\n");
            assert_denied(
                redacted_on(&src, &[("jwt_secret:", "motd:")], inline),
                "reference renamed out",
            );
            // Under a secret-named key, leaf or ancestor, it is the point.
            redacted_on(
                REVIEW_BASE,
                &[(
                    "theme: auto",
                    &format!("theme: auto\nsmtp_password: {reference}"),
                )],
                inline,
            )
            .expect("leaf secret key");
            redacted_on(
                REVIEW_BASE,
                &[(
                    "theme: auto",
                    &format!("theme: auto\nsecrets:\n  jwt: {reference}"),
                )],
                inline,
            )
            .expect("ancestor secret key");
        }
        // mask_keys/mask_paths make a slot secret too.
        let mut s = spec(InlineSecrets::Deny);
        s.mask_keys = vec![redact::KeyGlob::new("slot").unwrap()];
        apply_edits_redacted(
            "c.yml",
            REVIEW_BASE,
            &[edit(
                "theme: auto",
                &format!("theme: auto\nslot: {reference}"),
            )],
            &s,
        )
        .expect("mask_keys slot");
        // A pre-existing reference at a visible key does not block other edits.
        let src = format!("theme: {reference}\nlevel: info\n");
        redacted_on(
            &src,
            &[("level: info", "level: debug")],
            InlineSecrets::Deny,
        )
        .expect("unrelated edit");
    }

    #[test]
    fn a_template_that_is_not_a_reference_is_an_inline_secret() {
        // `default` carries a literal: not a reference, so under a secret key
        // it is masked, and under Deny it is a new inline secret.
        assert_denied(
            redacted_on(
                REVIEW_BASE,
                &[(
                    "theme: auto",
                    "theme: auto\nsmtp_password: '{{ env \"X\" | default \"CANARYdef\" }}'",
                )],
                InlineSecrets::Deny,
            ),
            "default literal",
        );
    }

    #[test]
    fn redacted_edits_are_sequential_and_all_or_nothing() {
        let out = redacted(
            &[
                edit("level: info", "level: warn"),
                edit("level: warn", "level: error"),
            ],
            InlineSecrets::Allow,
        )
        .unwrap();
        assert!(out.contains("level: error"));
        assert!(
            redacted(
                &[edit("level: info", "level: warn"), edit("nope", "x")],
                InlineSecrets::Allow
            )
            .is_err()
        );
    }

    // ---- structural invariant (second review) --------------------------------

    /// Error kind and message of a refusal, for comparing two of them.
    fn refusal(r: Result<String>) -> (std::mem::Discriminant<HlError>, String) {
        let err = r.expect_err("expected a refusal");
        assert_no_canary(&err);
        (std::mem::discriminant(&err), err.to_string())
    }

    #[test]
    fn review2_templates_outside_the_reference_grammar_cannot_reach_a_visible_key() {
        let base = "jwt_secret: '{{ secret \"/run/secrets/jwt\" }}'\ntheme: auto\n";
        for (label, to) in [
            (
                "A1 template+suffix",
                "theme: '{{ secret \"/run/secrets/jwt\" | trim }}x'",
            ),
            (
                "A2 prefix text",
                "theme: 'x{{ fileContent \"/run/secrets/jwt\" }}'",
            ),
            (
                "A3 bare b64enc",
                "theme: {{ secret \"/run/secrets/jwt\" | b64enc }}",
            ),
            (
                "A4 grammar reference",
                "theme: '{{ secret \"/run/secrets/jwt\" }}'",
            ),
            ("env", "theme: '{{ env \"JWT\" }}'"),
            ("expandenv", "theme: \"{{ expandenv \\\"$JWT\\\" }}\""),
        ] {
            for inline in [InlineSecrets::Deny, InlineSecrets::Allow] {
                assert_denied(redacted_on(base, &[("theme: auto", to)], inline), label);
            }
        }
        // Outside any value: in a comment or a key, the template filter
        // renders it all the same.
        for (label, to) in [
            (
                "comment",
                "theme: auto # {{ secret \"/run/secrets/jwt\" | nindent 2 }}",
            ),
            (
                "key",
                "theme: auto\n\"{{ secret \\\"/run/secrets/jwt\\\" }}\": 1",
            ),
        ] {
            assert_denied(
                redacted_on(base, &[("theme: auto", to)], InlineSecrets::Allow),
                label,
            );
        }
        // A non-reference template under a secret key is allowed where inline
        // secrets are (it is masked there).
        redacted_on(
            base,
            &[(
                "theme: auto",
                "theme: auto\nsmtp_password: '{{ secret \"/run/secrets/x\" | trim }}x'",
            )],
            InlineSecrets::Allow,
        )
        .expect("template under a secret key");
    }

    #[test]
    fn review2_aliases_to_secrets_cannot_be_moved() {
        let al = "jwt_secret: &a CANARYsecretvalue\nsession_secret: *a\ntheme: auto\n";
        let mk = "base: &b\n  password: CANARYm\nsvc1:\n  <<: *b\nsvc2:\n  name: x\n";
        for inline in [InlineSecrets::Deny, InlineSecrets::Allow] {
            for (label, src, edits) in [
                (
                    "B1 rename alias key",
                    al,
                    vec![("session_secret: *a", "theme2: *a")],
                ),
                (
                    "B1' rename the key only",
                    al,
                    vec![("session_secret:", "theme2:")],
                ),
                (
                    "B2 delete + re-add",
                    al,
                    vec![("session_secret: *a\n", ""), ("theme: auto", "theme: *a")],
                ),
                (
                    "B3 move merge key",
                    mk,
                    vec![
                        ("svc1:\n  <<: *b\n", "svc1: {}\n"),
                        ("  name: x", "  name: x\n  <<: *b"),
                    ],
                ),
                (
                    "B3' rename the merge key's parent",
                    mk,
                    vec![("svc1:", "svc3:")],
                ),
                (
                    "D1 add merge key",
                    mk,
                    vec![("  name: x", "  name: x\n  <<: *b")],
                ),
            ] {
                assert_denied(redacted_on(src, &edits, inline), label);
            }
        }
        assert_denied(
            redacted_on(
                "password: &p CANARYp\nlist: [a, b]\n",
                &[("[a, b]", "[a, *p]")],
                InlineSecrets::Allow,
            ),
            "E1 alias in a flow sequence",
        );
    }

    #[test]
    fn review2_equality_oracle_is_closed() {
        let o = "password: CANARYhunter2\nmotd: hi\n";
        let attempt = |guess: &str, rename_first: bool| {
            let add = format!("motd: hi\npassword: {guess}");
            let mut edits = vec![("password:", "motd2:"), ("motd: hi", add.as_str())];
            if !rename_first {
                edits.reverse();
            }
            refusal(redacted_on(o, &edits, InlineSecrets::Deny))
        };
        for rename_first in [true, false] {
            let right = attempt("CANARYhunter2", rename_first);
            let wrong = attempt("letmein", rename_first);
            assert_eq!(right, wrong, "the outcome must not depend on the guess");
            if rename_first {
                assert!(
                    right.1.contains("protected value at password"),
                    "{}",
                    right.1
                );
            }
        }
        // Matching a guess against the intermediate state is closed too: the
        // rename is refused at the edit that makes it, before the next edit
        // could be matched against an unmasked value.
        let probe = |guess: &str| {
            let old = format!("motd2: {guess}");
            refusal(redacted_on(
                o,
                &[("password:", "motd2:"), (old.as_str(), "x: 1")],
                InlineSecrets::Allow,
            ))
        };
        let right = probe("CANARYhunter2");
        assert_eq!(right, probe("letmein"));
        assert!(right.1.contains("edit 0"), "{}", right.1);
    }

    #[test]
    fn review2_secrets_cannot_be_swapped_between_secret_keys() {
        for inline in [InlineSecrets::Deny, InlineSecrets::Allow] {
            assert_denied(
                redacted_on(
                    "a_password: CANARYX1\nb_password: CANARYY1\n",
                    &[
                        ("a_password:", "tmp_password:"),
                        ("b_password:", "a_password:"),
                        ("tmp_password:", "b_password:"),
                    ],
                    inline,
                ),
                "J swap",
            );
        }
    }

    const CLIENTS: &str = "\
identity_providers:
  oidc:
    clients:
      - client_id: grafana
        client_secret: 'CANARY-gr-Zx81'
        redirect_uris:
          - https://grafana.example.test/cb
      - client_id: kb
        client_secret: '{{ secret \"/run/secrets/kb\" }}'
      - client_id: inline
        client_secret: CANARY-in-Qw2
        public: false
log:
  level: info
";

    fn clients(edits: &[(&str, &str)]) -> Result<String> {
        redacted_on(CLIENTS, edits, InlineSecrets::Deny)
    }

    #[test]
    fn legit_edits_around_protected_values_still_work() {
        // A new client at the end, with a reference.
        let out = clients(&[(
            "        public: false\nlog:",
            "        public: false\n      - client_id: x\n        client_secret: '{{ secret \
             \"/run/secrets/x\" }}'\nlog:",
        )])
        .expect("append a client");
        assert!(out.contains("/run/secrets/x"));

        // A new client at the beginning: every later index shifts.
        let out = clients(&[(
            "    clients:\n      - client_id: grafana",
            "    clients:\n      - client_id: new\n        client_secret: '{{ secret \
             \"/run/secrets/new\" }}'\n      - client_id: grafana",
        )])
        .expect("prepend a client");
        assert!(out.contains("CANARY-gr-Zx81") && out.contains("CANARY-in-Qw2"));

        // A visible value right next to a secret.
        clients(&[("- client_id: grafana", "- client_id: grafana2")]).expect("adjacent line");
        redacted_on(
            "creds: {user: bob, password: CANARYpw}\n",
            &[("user: bob", "user: alice")],
            InlineSecrets::Deny,
        )
        .expect("adjacent in a flow mapping");

        // Re-indenting the parent mapping: the secret's region shifts, its
        // path does not.
        let out = redacted_on(
            "a:\n  level: info\n  password: CANARYxx\n",
            &[(
                "a:\n  level: info\n  password:",
                "a:\n    level: info\n    password:",
            )],
            InlineSecrets::Deny,
        )
        .expect("re-indent");
        assert_eq!(out, "a:\n    level: info\n    password: CANARYxx\n");

        // Re-indenting a block secret's own key line: the body is untouched.
        redacted_on(
            "a:\n  password: |\n    CANARYb\n",
            &[("a:\n  pass", "a:\n   pass")],
            InlineSecrets::Deny,
        )
        .expect("re-indent a block secret's key");
        // With an explicit indentation indicator the key line decides how the
        // body is read, so it is held fixed.
        assert_denied(
            redacted_on(
                "a:\n  password: |2\n      CANARYb\n",
                &[("a:\n  pass", "a:\n   pass")],
                InlineSecrets::Deny,
            ),
            "explicit indentation indicator",
        );

        // Deleting a client whose secret is a reference.
        let out = clients(&[(
            "      - client_id: kb\n        client_secret: '{{ secret \"/run/secrets/kb\" }}'\n",
            "",
        )])
        .expect("delete a referencing client");
        assert!(!out.contains("client_id: kb"));
    }

    #[test]
    fn a_client_with_an_inline_secret_cannot_be_deleted_by_an_edit() {
        let err = clients(&[(
            "      - client_id: inline\n        client_secret: <redacted>\n        public: false\n",
            "",
        )])
        .unwrap_err();
        assert_no_canary(&err);
        let HlError::Denied { message, .. } = &err else {
            panic!("expected Denied, got {err:?}");
        };
        assert!(message.contains("out-of-band edit"), "{message}");
        assert!(
            message.contains("identity_providers.oidc.clients[2].client_secret"),
            "{message}"
        );
    }

    #[test]
    fn deny_refuses_any_new_masked_value_regardless_of_value() {
        // A value that is only masked because of its key, and one masked by
        // its shape: both new, both refused, without looking at existing ones.
        for v in ["x", "CANARYhunter2", "CANARY-gr-Zx81"] {
            assert_denied(
                clients(&[("  level: info", &format!("  level: info\n  api_token: {v}"))]),
                v,
            );
        }
    }

    #[test]
    fn unified_diff_of_identical_content_is_empty() {
        let same = "no changes here\n";
        assert_eq!(unified_diff("f.yaml", same, same), "");
    }
}
