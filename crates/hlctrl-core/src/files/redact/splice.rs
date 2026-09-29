//! Rewriting a redacted file's text: masking every secret for display, and
//! replacing one secret's value in place.
//!
//! Every rewrite goes through [`Region::edits`](super::scan::Region::edits)
//! and is then re-parsed and compared node by node with the original: the
//! output is returned only when exactly the intended nodes changed, and
//! changed to exactly what was intended. A span computed wrongly therefore
//! surfaces as a refusal, never as a half-masked secret or a corrupted file.

use std::ops::Range;

use super::classify::Class;
use super::classify::is_reference_text;
use super::path::format_path;
use super::scan::{Format, NodeKind, ScalarStyle};
use super::{Analysis, AnalyzedNode, PathPart, REDACTION_TOKEN, analyze_format};
use crate::error::HlError;

/// Apply non-overlapping edits to `src`.
fn apply_edits(src: &str, mut edits: Vec<(Range<usize>, String)>) -> Result<String, HlError> {
    edits.sort_by_key(|(r, _)| (r.start, r.end));
    let mut out = String::with_capacity(src.len());
    let mut pos = 0;
    for (r, repl) in &edits {
        let sound = r.start >= pos
            && r.start <= r.end
            && r.end <= src.len()
            && src.is_char_boundary(r.start)
            && src.is_char_boundary(r.end);
        if !sound {
            return Err(HlError::Denied {
                message: "redacted file: internal error placing values (overlapping or \
                          misaligned edit); refusing"
                    .into(),
            });
        }
        out.push_str(&src[pos..r.start]);
        out.push_str(repl);
        pos = r.end;
    }
    out.push_str(&src[pos..]);
    Ok(out)
}

/// Serve `content` with every masked node's text replaced by
/// [`REDACTION_TOKEN`]. A block scalar collapses to `key: <redacted>`; a
/// quoted scalar loses its quotes. Everything else is byte-identical.
///
/// # Errors
///
/// [`HlError::InvalidInput`] when `analysis` is not of `content`;
/// [`HlError::Denied`] when the masked text does not re-parse to the same
/// document with exactly the masked values replaced (the file is then not
/// served at all).
pub fn mask(content: &str, analysis: &Analysis) -> Result<String, HlError> {
    analysis.check_source(content)?;
    let mut edits = Vec::new();
    for n in analysis.nodes.iter().filter(|n| n.class == Class::Masked) {
        let region = n.node.region.as_ref().ok_or_else(|| HlError::Denied {
            message: format!(
                "redacted file: cannot place masked value at {}",
                format_path(&n.node.path)
            ),
        })?;
        edits.extend(region.edits(REDACTION_TOKEN));
    }
    if edits.is_empty() {
        return Ok(content.to_string());
    }
    let out = apply_edits(content, edits)?;

    let refused = || HlError::Denied {
        message: "redacted file: masking could not be verified; refusing to serve it".into(),
    };
    let after = analysis
        .format
        .scanner()
        .scan(&out)
        .map_err(|_| refused())?
        .nodes;
    if after.len() != analysis.nodes.len() {
        return Err(refused());
    }
    for (before, now) in analysis.nodes.iter().zip(&after) {
        let ok = before.node.path == now.path
            && before.node.tag == now.tag
            && (before.node.anchor == 0) == (now.anchor == 0)
            && if before.class == Class::Masked {
                now.value == REDACTION_TOKEN && now.kind == NodeKind::Scalar(ScalarStyle::Plain)
            } else {
                now.value == before.node.value && now.kind == before.node.kind
            };
        if !ok {
            return Err(refused());
        }
    }
    Ok(out)
}

/// The index and node at `target`.
fn target<'a>(
    analysis: &'a Analysis,
    path: &[PathPart],
) -> Result<(usize, &'a AnalyzedNode), HlError> {
    analysis
        .nodes
        .iter()
        .enumerate()
        .find(|(_, n)| n.node.path == path)
        .ok_or_else(|| HlError::NotFound {
            message: format!("no value at document path {}", format_path(path)),
        })
}

/// Rewrite `target`'s region with `replacement`, then prove the result is the
/// original document with only that node changed, and changed as `expect`
/// says. Re-analysis also re-applies the strict-JSON check to a `.json` file.
fn rewrite(
    content: &str,
    analysis: &Analysis,
    index: usize,
    replacement: &str,
    expect: impl Fn(&AnalyzedNode) -> bool,
) -> Result<String, HlError> {
    let node = &analysis.nodes[index].node;
    let at = format_path(&node.path);
    let region = node.region.as_ref().ok_or_else(|| HlError::InvalidInput {
        message: format!("value at {at} is an empty block scalar and cannot be replaced"),
    })?;
    let out = apply_edits(content, region.edits(replacement))?;

    let failed = || HlError::ValidationFailed {
        message: format!("replacing the value at {at} did not produce an equivalent document"),
    };
    let after = analyze_format(analysis.format, &out, &analysis.spec).map_err(|_| failed())?;
    if after.nodes.len() != analysis.nodes.len() {
        return Err(failed());
    }
    for (i, (before, now)) in analysis.nodes.iter().zip(&after.nodes).enumerate() {
        if before.node.path != now.node.path {
            return Err(failed());
        }
        let ok = if i == index {
            expect(now)
        } else {
            now.node.value == before.node.value && now.node.kind == before.node.kind
        };
        if !ok {
            return Err(failed());
        }
    }
    Ok(out)
}

/// Replace the masked value at `target_path` with `new_value`, written as a
/// double-quoted string (valid in both YAML and JSON). Comments, layout and
/// every other value are untouched.
///
/// # Errors
///
/// [`HlError::NotFound`] when no value is at the path;
/// [`HlError::InvalidInput`] when the value there is not masked, or when
/// `analysis` is not of `content`; [`HlError::ValidationFailed`] when the
/// result does not re-parse to the same document with only that value
/// changed.
pub fn splice(
    content: &str,
    analysis: &Analysis,
    target_path: &[PathPart],
    new_value: &str,
) -> Result<String, HlError> {
    analysis.check_source(content)?;
    let (index, t) = target(analysis, target_path)?;
    if t.class != Class::Masked {
        return Err(HlError::InvalidInput {
            message: format!(
                "value at {} is not a masked secret; only masked values can be replaced",
                format_path(target_path)
            ),
        });
    }
    let quoted = serde_json::to_string(new_value).map_err(|_| HlError::InvalidInput {
        message: "new value cannot be encoded".into(),
    })?;
    rewrite(content, analysis, index, &quoted, |n| {
        n.node.value == new_value && n.node.kind == NodeKind::Scalar(ScalarStyle::DoubleQuoted)
    })
}

/// Replace the masked value (or existing reference) at `target_path` with a
/// template reference, written single-quoted in YAML
/// (`'{{ secret "/run/secrets/x" }}'`) and as a JSON string in JSON.
///
/// `reference_text` must be one `{{ … }}` template action with no single
/// quote and no control character.
///
/// # Errors
///
/// As [`splice`], plus [`HlError::InvalidInput`] for a malformed
/// `reference_text`; [`HlError::ValidationFailed`] also when the result is
/// not read back as a reference.
pub fn replace_with_reference(
    content: &str,
    analysis: &Analysis,
    target_path: &[PathPart],
    reference_text: &str,
) -> Result<String, HlError> {
    analysis.check_source(content)?;
    let well_formed = reference_text.starts_with("{{")
        && is_reference_text(reference_text)
        && !reference_text.contains('\'')
        && !reference_text.chars().any(char::is_control);
    if !well_formed {
        return Err(HlError::InvalidInput {
            message: "reference must be a single {{ … }} template action with no single \
                      quote or control character"
                .into(),
        });
    }
    let (index, t) = target(analysis, target_path)?;
    if !matches!(t.class, Class::Masked | Class::Reference) {
        return Err(HlError::InvalidInput {
            message: format!(
                "value at {} is neither a masked secret nor a reference",
                format_path(target_path)
            ),
        });
    }
    // Single-quoted in YAML (no escapes to get wrong); a JSON string in JSON.
    let (quoted, style) = match analysis.format {
        Format::Yaml => (format!("'{reference_text}'"), ScalarStyle::SingleQuoted),
        Format::Json => (
            serde_json::to_string(reference_text).map_err(|_| HlError::InvalidInput {
                message: "reference cannot be encoded".into(),
            })?,
            ScalarStyle::DoubleQuoted,
        ),
    };
    rewrite(content, analysis, index, &quoted, |n| {
        n.class == Class::Reference
            && n.node.value == reference_text
            && n.node.kind == NodeKind::Scalar(style)
    })
}
