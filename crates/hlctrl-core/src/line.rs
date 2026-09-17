//! One definition of what a line ending is, used by the transport and by every
//! parser above it.
//!
//! # The contract
//!
//! A line ending is **exactly one** `\n`, optionally preceded by **exactly
//! one** `\r`. Nothing else is a line ending — not a trailing space, not a
//! tab, not a second `\r`, not a blank line. [`strip_line_ending`] and
//! [`strip_line_ending_bytes`] are the same rule in the two representations
//! the codebase needs, and a test asserts they agree over a shared table of
//! raw inputs.
//!
//! This is the same rule [`str::lines`] applies, which is what makes
//! `str::lines()` the canonical splitter here (see *Ownership*, below).
//!
//! # Why the minimum, and only the minimum
//!
//! Every remote command terminates its output with a newline that is an
//! artifact of the line protocol rather than data, so removing it is correct.
//! Removing *arbitrary* trailing whitespace along with it is not, and the
//! difference is not cosmetic: in the row formats this codebase parses, the
//! **last field runs to end-of-line**, so whitespace before the line ending
//! belongs to that field's value.
//!
//! - `zfs list -H -o name` prints one name per row, and the name *is* the
//!   whole row. A space is legal in a ZFS name — OpenZFS `valid_char()`
//!   permits it, and this crate's [`DatasetName`] and snapshot-name
//!   validators accept it — so `pool/app@deploy-x ` and `pool/app@deploy-x`
//!   are two names that may both exist on the node. Trimming the row turns
//!   one into the other: a rollback pre-check then reports "present" for a
//!   snapshot the node never listed, and retention hands the trimmed name to
//!   `zfs destroy`, destroying the wrong snapshot irreversibly while the one
//!   it meant to reap survives.
//! - `zfs list -H -o name,mountpoint` has the same property per column. A row
//!   `"tank/data \t/tank/data "` trimmed to `"tank/data \t/tank/data"`
//!   describes a dataset claiming the mountpoint of a *different* dataset, and
//!   path resolution then answers with a dataset that holds none of the
//!   queried path's data — so a caller snapshotting it holds a rollback point
//!   covering nothing it cared about. Trailing whitespace inside a *numeric*
//!   column is likewise not papered over: it reaches the integer parse and
//!   fails loudly, which is the intent.
//! - `btrfs subvolume list` prints `ID %llu gen %llu top level %llu path %s`,
//!   with the path last and unquoted, running to end-of-line. btrfs-progs
//!   `test_issubvolname()` refuses only an empty name, `.`, `..` and anything
//!   containing `/`, and [`NormPath`] admits spaces too, so
//!   `deploy-x-20240101T000000 ` is a legal subvolume name. Those names are
//!   delete targets: the nested sweep in recursive delete mis-trims a child to
//!   a sibling's name, deletes that sibling twice, never deletes the real
//!   child, and leaves the root delete failing with `ENOTEMPTY`. In read-only
//!   listing the consequence is narrower but still wrong — the reconstructed
//!   absolute path is what the enumeration guard evaluates, so a mis-trimmed
//!   row can admit an entry whose real path is blocked, or hide one that is
//!   permitted.
//!
//! Those character sets are what make an over-trim dangerous rather than
//! merely sloppy. Because whitespace is legal in the names, the trimmed row
//! still passes every validator it meets: it does not fail loudly as a parse
//! error, it names a different real object. The failure mode is a silent wrong
//! answer, not a visible error.
//!
//! The same argument applies to a *second* `\r`. In `"a\r\r\n"` the line
//! ending is the final `\r\n` and the data is `"a\r"`; a strip that removes
//! every trailing `\r` returns `"a"` and has eaten a byte of the last field.
//! Hence "exactly one", not "all".
//!
//! Because the transport applies this rule before any parser sees the output,
//! an over-trim there is unrecoverable by every parser in the workspace.
//! Callers that genuinely want aggressive trimming can still call `.trim()` on
//! the value they get back; nothing below them can undo one.
//!
//! # Ownership: the splitter strips, the parser trusts
//!
//! There are exactly two places a line ending is removed, and a given byte
//! passes through at most one of them:
//!
//! 1. **The transport**, for whole-output text: [`crate::ssh::classify_output`]
//!    and the streaming pump strip one trailing line ending from each captured
//!    stream, and the pump strips one from each emitted display line.
//! 2. **The splitter**, for rows within an output: `str::lines()`, whose
//!    contract is precisely the rule above.
//!
//! **A per-line parse function does not strip anything.** It receives a row
//! that already has no line ending, and every byte it sees is data. Layering a
//! defensive trim on top of `str::lines()` is not harmless belt-and-braces: it
//! is a second, subtly different rule applied to bytes the splitter already
//! ruled on, and the difference is the `"a\r\r\n"` case above.
//!
//! Consequently: **do not wrap `str::lines()`, and do not re-trim its
//! output.** If a parse function needs a line ending removed, its caller split
//! the output wrongly.
//!
//! [`DatasetName`]: crate::fs::path::DatasetName
//! [`NormPath`]: crate::fs::path::NormPath

/// Strip **exactly one** trailing line ending — a single `\n`, or a `\r\n`
/// pair — from `s`, and nothing else.
///
/// See the [module docs](self) for the contract and why it is the minimum.
/// [`strip_line_ending_bytes`] is the same rule over `&[u8]`.
pub fn strip_line_ending(s: &str) -> &str {
    match s.strip_suffix('\n') {
        Some(rest) => rest.strip_suffix('\r').unwrap_or(rest),
        None => s,
    }
}

/// Strip **exactly one** trailing line ending — a single `\n`, or a `\r\n`
/// pair — from `bytes`, and nothing else.
///
/// The `&[u8]` twin of [`strip_line_ending`], for the streaming read path,
/// which splits on `b'\n'` before the chunk has been checked for UTF-8
/// validity. A `\n` and a `\r` can never fall inside a multi-byte UTF-8
/// sequence, so stripping before the lossy decode gives the same answer as
/// stripping after it.
pub fn strip_line_ending_bytes(bytes: &[u8]) -> &[u8] {
    match bytes.strip_suffix(b"\n") {
        Some(rest) => rest.strip_suffix(b"\r").unwrap_or(rest),
        None => bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Raw inputs and the single expected result, shared by every test below.
    ///
    /// Covers the three escapes the contract has to close: the ending itself
    /// (`\n` vs `\r\n`), whitespace that is data (`a \n`, `a\t\r\n`, `  \n`),
    /// and the second `\r` that a "strip all trailing `\r`" rule would eat
    /// (`a\r\r\n`).
    const CASES: &[(&str, &str)] = &[
        ("", ""),
        ("\n", ""),
        ("\r\n", ""),
        ("\r", "\r"),
        ("\r\r\n", "\r"),
        ("a", "a"),
        ("a\n", "a"),
        ("a\r\n", "a"),
        ("a\r", "a\r"),
        ("a\r\r\n", "a\r"),
        ("a \n", "a "),
        ("a \r\n", "a "),
        ("a\t\r\n", "a\t"),
        ("a\n\n", "a\n"),
        ("a\r\n\r\n", "a\r\n"),
        ("  \n", "  "),
        ("a\nb", "a\nb"),
        ("pool/app@deploy-x \n", "pool/app@deploy-x "),
        (
            "ID 258 gen 42 top level 256 path .snapshots/x \r\n",
            "ID 258 gen 42 top level 256 path .snapshots/x ",
        ),
    ];

    #[test]
    fn strip_line_ending_table() {
        for (input, expected) in CASES {
            assert_eq!(
                strip_line_ending(input),
                *expected,
                "strip_line_ending({input:?})"
            );
        }
    }

    /// The point of having one definition: the two representations must be
    /// provably the same rule, not two implementations that happen to agree
    /// on the cases someone thought to write down twice.
    #[test]
    fn str_and_bytes_strippers_agree() {
        for (input, expected) in CASES {
            let via_bytes = strip_line_ending_bytes(input.as_bytes());
            assert_eq!(
                via_bytes,
                expected.as_bytes(),
                "strip_line_ending_bytes({input:?})"
            );
            assert_eq!(
                via_bytes,
                strip_line_ending(input).as_bytes(),
                "the two strippers disagree on {input:?}"
            );
        }
    }

    /// The byte twin runs before UTF-8 validation, so it must behave on input
    /// the `&str` twin cannot represent.
    #[test]
    fn bytes_stripper_handles_invalid_utf8() {
        assert_eq!(strip_line_ending_bytes(b"\xff\xfe\r\n"), b"\xff\xfe");
        assert_eq!(strip_line_ending_bytes(b"\xff\xfe"), b"\xff\xfe");
        // A lone continuation byte is not a `\r` and must survive.
        assert_eq!(strip_line_ending_bytes(b"a\x80\n"), b"a\x80");
    }

    /// `str::lines()` is the splitter, and it applies exactly this contract —
    /// which is what makes a defensive re-trim on a line it produced wrong
    /// rather than redundant. The `"a\r\r\n"` row is the case that separates
    /// the two rules.
    #[test]
    fn str_lines_already_applies_this_contract() {
        let out = "a\r\nb \r\nc\r\r\n";
        let rows: Vec<&str> = out.lines().collect();
        assert_eq!(rows, vec!["a", "b ", "c\r"]);
        for row in &rows {
            assert_eq!(
                strip_line_ending(row),
                *row,
                "a row from str::lines() has nothing left to strip"
            );
        }
    }
}
