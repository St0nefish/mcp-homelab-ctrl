//! Rendering a redacted file's text with every secret masked for display.
//!
//! The rewrite goes through [`Region::edits`](super::scan::Region::edits)
//! and is then re-scanned and compared node by node with the original: the
//! output is returned only when exactly the masked nodes changed. A span
//! computed wrongly therefore surfaces as a refusal, never as a half-masked
//! secret.

use std::ops::Range;

use super::classify::Class;
use super::path::format_path;
use super::scan::{NodeKind, ScalarStyle};
use super::{Analysis, REDACTION_TOKEN};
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
                data: Default::default(),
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
            data: Default::default(),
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
        data: Default::default(),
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
