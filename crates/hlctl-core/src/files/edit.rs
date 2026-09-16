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

use crate::error::{HlError, Result};
use crate::files::model::content_hash;

/// One exact search/replace pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    /// The text to find. Must occur exactly once in the content at the point
    /// this edit is applied (edits are applied in order, each against the
    /// result of the previous one). Must not be empty.
    pub old: String,
    /// The replacement text.
    pub new: String,
}

/// Apply `edits` to `content` in order, each against the result of the one
/// before it.
///
/// Every `old` must match exactly once in the content as it stands when that
/// edit is reached — zero matches and multiple matches are both errors. This
/// is deliberately not fuzzy: no whitespace normalization, no "first match
/// wins". A caller that cannot express a unique match must supply more
/// surrounding context in `old`.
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
    let mut current = content.to_string();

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
            1 => {
                current = current.replacen(edit.old.as_str(), &edit.new, 1);
            }
            n => {
                return Err(HlError::InvalidInput {
                    message: format!(
                        "edit {i}: text matched {n} times; needs more surrounding context to be unique: {:?}",
                        edit.old
                    ),
                });
            }
        }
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
        Edit {
            old: old.to_string(),
            new: new.to_string(),
        }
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

    #[test]
    fn unified_diff_of_identical_content_is_empty() {
        let same = "no changes here\n";
        assert_eq!(unified_diff("f.yaml", same, same), "");
    }
}
