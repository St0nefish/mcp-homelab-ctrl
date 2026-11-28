//! YAML frontmatter rendering and parsing for changelog entry files.
//!
//! Each changelog entry is a Markdown file whose first block is a YAML
//! frontmatter section delimited by `---` fences, exactly matching the format
//! produced by `hl-changelog.sh`.

use serde::Deserialize;

use crate::error::{HlError, Result};

// ---------------------------------------------------------------------------
// Public data type
// ---------------------------------------------------------------------------

/// A single changelog entry (parsed from or ready to render to a `.md` file).
#[derive(Debug, Clone, PartialEq)]
pub struct ChangelogEntry {
    /// ISO date string (`YYYY-MM-DD`).
    pub date: String,
    /// One-line summary of the change.
    pub summary: String,
    /// Inventory node keys affected by this change.
    pub nodes: Vec<String>,
    /// Free-form classification tags.
    pub tags: Vec<String>,
    /// Gitea/GitHub issue numbers referenced by this change.
    pub issues: Vec<u64>,
    /// Optional rich body (appears after the YAML fence as `\n# <summary>\n\n<body>\n`).
    pub body: Option<String>,
}

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------

/// Render a [`ChangelogEntry`] to the exact file format produced by
/// `hl-changelog.sh`.
///
/// Format:
/// ```text
/// ---
/// date: "<date>"
/// summary: "<summary>"
/// nodes: ["a","b"]      ← only when non-empty
/// tags: ["x","y"]       ← only when non-empty
/// issues: [1,2]         ← only when non-empty (bare ints)
/// ---
///
/// # <summary>
///
/// <body>
/// ```
pub fn render(entry: &ChangelogEntry) -> String {
    let mut out = String::new();

    out.push_str("---\n");

    // date — always double-quoted.
    out.push_str(&format!("date: \"{}\"\n", entry.date));

    // summary — double-quoted, fully escaped (see `escape_yaml_scalar`).
    let sum_esc = escape_yaml_scalar(&entry.summary);
    out.push_str(&format!("summary: \"{sum_esc}\"\n"));

    // nodes — inline array of double-quoted strings, no spaces after commas.
    if !entry.nodes.is_empty() {
        out.push_str(&format!("nodes: {}\n", yaml_str_list(&entry.nodes)));
    }

    // tags — same format.
    if !entry.tags.is_empty() {
        out.push_str(&format!("tags: {}\n", yaml_str_list(&entry.tags)));
    }

    // issues — bare integers, no spaces after commas.
    if !entry.issues.is_empty() {
        let joined = entry
            .issues
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&format!("issues: [{joined}]\n"));
    }

    out.push_str("---\n");

    // Detailed body section: blank line, H1, blank line, body.
    if let Some(body) = &entry.body {
        // The H1 title defaults to summary (per the shell).
        out.push('\n');
        out.push_str(&format!("# {}\n", entry.summary));
        // Trim any trailing newline from `body` before appending our own `\n`
        // so that a body ending in `\n` does not produce a double-newline.
        // `parse()` calls `.trim()` on the recovered body, so the canonical
        // stored form is: no trailing whitespace.  Normalizing here makes
        // render→parse a stable round-trip.
        let body_trimmed = body.trim_end_matches('\n');
        if !body_trimmed.is_empty() {
            out.push('\n');
            out.push_str(body_trimmed);
            out.push('\n');
        }
    }

    out
}

/// Build a YAML inline array of double-quoted, comma-separated strings.
/// Format: `["a","b"]` — no space after comma, matching `_cl_yaml_list`.
pub(crate) fn yaml_str_list(items: &[String]) -> String {
    let inner = items
        .iter()
        .map(|s| format!("\"{}\"", escape_yaml_scalar(s)))
        .collect::<Vec<_>>()
        .join(",");
    format!("[{inner}]")
}

/// Escape a string for embedding inside a double-quoted YAML scalar so that
/// *any* input survives a `render()` → `parse()` round trip.
///
/// Besides `\` and `"`, three classes of character are never written raw:
///
/// 1. **Characters outside YAML's printable set.** Every control character
///    (`char::is_control`: C0, DEL and C1) and the noncharacters U+FFFE and
///    U+FFFF. A raw one is refused by a YAML reader, so the whole
///    frontmatter block would fail to parse. Tab is printable but is
///    written `\t` all the same.
/// 2. **Unicode line breaks.** A YAML 1.1 reader takes NEL (U+0085, also a
///    C1 control), LINE SEPARATOR (U+2028) and PARAGRAPH SEPARATOR (U+2029)
///    for line breaks even inside a double-quoted scalar, and line folding
///    then drops the whitespace around them (a raw `" \u{2028}"` reads as
///    `"\u{2028}"`, a raw `"\u{85}"` as a space). This crate's frontmatter
///    reader keeps them, but the changelog corpus is read by other tools
///    too.
///
/// Each is written as a YAML escape: the named one where YAML has it
/// (`\0`, `\a`, `\b`, `\t`, `\n`, `\v`, `\f`, `\r`, `\e`), `\uXXXX`
/// otherwise. Everything else (non-breaking space, printable Unicode
/// generally) is written raw.
pub(crate) fn escape_yaml_scalar(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\0' => out.push_str("\\0"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\x0B' => out.push_str("\\v"),
            '\x0C' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\x1B' => out.push_str("\\e"),
            // Every other control character (C0, DEL, C1 with NEL), the
            // Unicode line breaks and the noncharacters U+FFFE/U+FFFF.
            c if c.is_control()
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{FFFE}' | '\u{FFFF}') =>
            {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Parse
// ---------------------------------------------------------------------------

/// Helper for the YAML deserialization of the frontmatter block. A bare
/// `tags:` (or `nodes:`, `issues:`) is an empty list, as an absent key is,
/// and a null `date` or `summary` (`summary:`) the empty string. Both are
/// still required.
#[derive(Deserialize)]
struct RawFrontmatter {
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    date: String,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    summary: String,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    nodes: Vec<String>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    tags: Vec<String>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    issues: Vec<u64>,
}

/// Parse a changelog `.md` file into a [`ChangelogEntry`].
///
/// Splits the content on the first two `---` fences, parses the YAML block
/// with [`hlctrl_priv::yaml`], and captures any text after the second fence as the
/// optional body.
///
/// Returns `HlError::Schema { field: "frontmatter", .. }` on YAML parse errors.
pub fn parse(content: &str) -> Result<ChangelogEntry> {
    // Find the two `---` fence lines.  We accept the fence with optional
    // trailing whitespace, consistent with the shell's `^---[[:space:]]*$`.
    let mut fence_positions: Vec<usize> = Vec::new();
    let mut search_from = 0;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "---" {
            fence_positions.push(search_from);
            if fence_positions.len() == 2 {
                break;
            }
        }
        // Advance by the actual byte length of the line in `content`, not
        // `line.len() + 1`.  `str::lines()` strips both `\n` and `\r\n`
        // terminators, so for CRLF input `line.len() + 1` would only account
        // for the `\n` and miss the leading `\r`, causing the byte offset to
        // drift by 1 per line.  Reading the terminator directly from `content`
        // handles both LF and CRLF transparently.
        let line_with_terminator = &content[search_from..];
        let advance = if let Some(after_line) = line_with_terminator.strip_prefix(line) {
            if after_line.starts_with("\r\n") {
                line.len() + 2
            } else if after_line.starts_with('\n') {
                line.len() + 1
            } else {
                // Last line with no trailing newline.
                line.len()
            }
        } else {
            line.len() + 1 // fallback (should not happen)
        };
        search_from += advance;
    }

    if fence_positions.len() < 2 {
        return Err(HlError::Schema {
            field: "frontmatter".to_string(),
            message: "missing closing --- fence".to_string(),
        });
    }

    // Extract the YAML between the two fences (excluding the fence lines).
    // Compute how many bytes the opening "---" fence line occupies (including
    // its line terminator) so CRLF files are handled correctly.
    let first_fence_line_len = {
        let rest = &content[fence_positions[0]..];
        // rest starts with "---"; find the terminator that follows.
        let after_dashes = &rest[3..]; // skip "---"
        if after_dashes.starts_with("\r\n") {
            5 // "---\r\n"
        } else if after_dashes.starts_with('\n') {
            4 // "---\n"
        } else {
            3 // "---" with no trailing newline (edge case)
        }
    };
    let after_first_fence = &content[fence_positions[0] + first_fence_line_len..];
    let second_fence_rel = after_first_fence
        .find("\n---")
        .ok_or_else(|| HlError::Schema {
            field: "frontmatter".to_string(),
            message: "could not locate closing --- fence".to_string(),
        })?;

    let yaml_block = &after_first_fence[..second_fence_rel];

    // Everything after the closing "---[\r]\n" is the optional body section.
    // The shell writes: `\n# <title>\n\n<body>\n`
    // We store only `<body>` in the struct field (the H1 is reconstructed from
    // `summary` on render), so we strip the leading blank line + H1 line.
    //
    // The closing fence was found as "\n---"; skip that, then skip any \r
    // before the trailing \n, then skip the \n itself.
    let after_closing_fence = &after_first_fence[second_fence_rel + 4..]; // skip "\n---"
    // Consume optional \r then \n (handles both LF and CRLF closing fences).
    let after_closing = after_closing_fence
        .strip_prefix('\r')
        .unwrap_or(after_closing_fence);
    // Skip the newline that follows the closing fence, if present.
    let body_raw = after_closing.strip_prefix('\n').unwrap_or(after_closing);
    let body = {
        let trimmed = body_raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            // Strip a leading `# <anything>` line (the H1 title) and the
            // blank line that follows it, if present.
            let after_h1 = if let Some(rest) = trimmed.strip_prefix("# ") {
                // Find end of this H1 line.
                match rest.find('\n') {
                    Some(nl) => {
                        // `nl` points to `\n`; back up over any `\r` before it.
                        let after_line = &rest[nl + 1..];
                        // Skip a blank line after the H1 (LF or CRLF).
                        let after_line = after_line.strip_prefix("\r\n").unwrap_or(after_line);
                        let after_line = after_line.strip_prefix('\n').unwrap_or(after_line);
                        after_line.trim()
                    }
                    None => {
                        // H1 is the only line — body is empty.
                        ""
                    }
                }
            } else {
                trimmed
            };
            if after_h1.is_empty() {
                None
            } else {
                Some(after_h1.to_string())
            }
        }
    };

    // Parse YAML.
    let raw: RawFrontmatter =
        hlctrl_priv::yaml::from_str(yaml_block, hlctrl_priv::yaml::Profile::Config).map_err(
            |e| HlError::Schema {
                field: "frontmatter".to_string(),
                message: e.to_string(),
            },
        )?;

    Ok(ChangelogEntry {
        date: raw.date,
        summary: raw.summary,
        nodes: raw.nodes,
        tags: raw.tags,
        issues: raw.issues,
        body,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_full_entry() -> ChangelogEntry {
        ChangelogEntry {
            date: "2026-06-06".to_string(),
            summary: "Add Jellyfin node".to_string(),
            nodes: vec!["box4".to_string(), "bravo".to_string()],
            tags: vec!["media".to_string(), "docker".to_string()],
            issues: vec![42, 99],
            body: Some("Detailed description here.".to_string()),
        }
    }

    fn make_minimal_entry() -> ChangelogEntry {
        ChangelogEntry {
            date: "2026-01-01".to_string(),
            summary: "Initial setup".to_string(),
            nodes: vec![],
            tags: vec![],
            issues: vec![],
            body: None,
        }
    }

    // ── render byte-match tests ───────────────────────────────────────────────

    #[test]
    fn render_full_entry_exact_format() {
        let entry = make_full_entry();
        let rendered = render(&entry);
        let expected = concat!(
            "---\n",
            "date: \"2026-06-06\"\n",
            "summary: \"Add Jellyfin node\"\n",
            "nodes: [\"box4\",\"bravo\"]\n",
            "tags: [\"media\",\"docker\"]\n",
            "issues: [42,99]\n",
            "---\n",
            "\n",
            "# Add Jellyfin node\n",
            "\n",
            "Detailed description here.\n",
        );
        assert_eq!(
            rendered, expected,
            "rendered:\n{rendered}\nexpected:\n{expected}"
        );
    }

    #[test]
    fn render_minimal_entry_exact_format() {
        let entry = make_minimal_entry();
        let rendered = render(&entry);
        let expected = concat!(
            "---\n",
            "date: \"2026-01-01\"\n",
            "summary: \"Initial setup\"\n",
            "---\n",
        );
        assert_eq!(
            rendered, expected,
            "rendered:\n{rendered}\nexpected:\n{expected}"
        );
    }

    #[test]
    fn render_escapes_embedded_quote_in_summary() {
        let entry = ChangelogEntry {
            date: "2026-06-06".to_string(),
            summary: "Say \"hello\" to world".to_string(),
            nodes: vec![],
            tags: vec![],
            issues: vec![],
            body: None,
        };
        let rendered = render(&entry);
        assert!(
            rendered.contains(r#"summary: "Say \"hello\" to world""#),
            "escaped quote not found: {rendered}"
        );
    }

    // ── parse tests ───────────────────────────────────────────────────────────

    #[test]
    fn parse_full_entry_round_trip() {
        let entry = make_full_entry();
        let rendered = render(&entry);
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(parsed, entry);
    }

    #[test]
    fn parse_minimal_entry_round_trip() {
        let entry = make_minimal_entry();
        let rendered = render(&entry);
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(parsed, entry);
    }

    #[test]
    fn parse_embedded_quote_round_trip() {
        let entry = ChangelogEntry {
            date: "2026-06-06".to_string(),
            summary: "Say \"hello\" to world".to_string(),
            nodes: vec![],
            tags: vec![],
            issues: vec![],
            body: None,
        };
        let rendered = render(&entry);
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(parsed.summary, entry.summary);
    }

    #[test]
    fn render_escapes_backslash_in_summary() {
        let entry = ChangelogEntry {
            date: "2026-06-06".to_string(),
            summary: r#"path\to\thing"#.to_string(),
            nodes: vec![],
            tags: vec![],
            issues: vec![],
            body: None,
        };
        let rendered = render(&entry);
        // The YAML line must contain double-escaped backslashes.
        assert!(
            rendered.contains(r#"summary: "path\\to\\thing""#),
            "escaped backslash not found in: {rendered}"
        );
    }

    #[test]
    fn backslash_in_summary_round_trips() {
        let entry = ChangelogEntry {
            date: "2026-06-06".to_string(),
            summary: r#"deploy via C:\scripts\run.sh"#.to_string(),
            nodes: vec![],
            tags: vec![],
            issues: vec![],
            body: None,
        };
        let rendered = render(&entry);
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(
            parsed.summary, entry.summary,
            "summary did not survive render→parse round-trip"
        );
    }

    // ── CD-? regression: Unicode line-break-equivalent chars in tags/summary ──
    //
    // U+2028 (LINE SEPARATOR), U+2029 (PARAGRAPH SEPARATOR), and U+0085 (NEL)
    // are treated by YAML as line breaks even inside a double-quoted flow
    // scalar. Writing them raw let YAML's line-folding silently eat adjacent
    // whitespace on parse. This is the exact case proptest found:
    // tags = [" \u{2028}"] rendered raw and parsed back as ["\u{2028}"] —
    // the leading space vanished.

    #[test]
    fn tag_with_leading_space_and_line_separator_round_trips() {
        let entry = ChangelogEntry {
            date: "2026-01-01".to_string(),
            summary: "normal".to_string(),
            nodes: vec![],
            tags: vec![" \u{2028}".to_string()],
            issues: vec![],
            body: None,
        };
        let rendered = render(&entry);
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(
            parsed.tags, entry.tags,
            "leading space before U+2028 was lost; rendered=\n{rendered}"
        );
    }

    #[test]
    fn summary_with_line_separator_and_nel_round_trips() {
        let entry = ChangelogEntry {
            date: "2026-01-01".to_string(),
            summary: " \u{2028}\u{2029}\u{85} ".to_string(),
            nodes: vec![],
            tags: vec![],
            issues: vec![],
            body: None,
        };
        let rendered = render(&entry);
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(parsed.summary, entry.summary, "rendered=\n{rendered}");
    }

    #[test]
    fn tag_with_raw_control_char_does_not_break_parsing() {
        // A raw (unescaped) C0 control character other than tab makes
        // the YAML reader refuse the whole frontmatter block with
        // "unexpected character" — not just a lossy round
        // trip, an outright parse failure.
        let entry = ChangelogEntry {
            date: "2026-01-01".to_string(),
            summary: "normal".to_string(),
            nodes: vec![],
            tags: vec!["a\u{1}b".to_string()],
            issues: vec![],
            body: None,
        };
        let rendered = render(&entry);
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(parsed.tags, entry.tags, "rendered=\n{rendered}");
    }

    #[test]
    fn c1_controls_and_noncharacters_are_escaped_and_round_trip() {
        let hazards = "a\u{80}\u{85}\u{9f}\u{7f}\u{1}\u{2028}\u{2029}\u{fffe}\u{ffff}\u{a0}z";
        let escaped = escape_yaml_scalar(hazards);
        assert_eq!(
            escaped,
            "a\\u0080\\u0085\\u009F\\u007F\\u0001\\u2028\\u2029\\uFFFE\\uFFFF\u{a0}z"
        );
        let entry = ChangelogEntry {
            date: "2026-01-01".to_string(),
            summary: hazards.to_string(),
            nodes: vec![],
            tags: vec![hazards.to_string()],
            issues: vec![],
            body: None,
        };
        let rendered = render(&entry);
        assert!(
            !rendered.contains(['\u{80}', '\u{85}', '\u{fffe}', '\u{2028}']),
            "{rendered:?}"
        );
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(parsed.summary, entry.summary);
        assert_eq!(parsed.tags, entry.tags);
    }

    #[test]
    fn backslash_in_tag_round_trips() {
        let entry = ChangelogEntry {
            date: "2026-06-06".to_string(),
            summary: "normal".to_string(),
            nodes: vec![],
            tags: vec![r#"tag\one"#.to_string(), r#"tag\two"#.to_string()],
            issues: vec![],
            body: None,
        };
        let rendered = render(&entry);
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(
            parsed.tags, entry.tags,
            "tags did not survive render→parse round-trip"
        );
    }

    // ── YAML characterization of the frontmatter reader ──────────────────────

    fn fm(block: &str) -> String {
        format!("---\n{block}---\n")
    }

    fn summary_of(block: &str) -> String {
        parse(&fm(&format!("date: d\nsummary: {block}\n")))
            .unwrap_or_else(|e| panic!("{block:?}: {e:?}"))
            .summary
    }

    fn refused(block: &str) -> String {
        match parse(&fm(block)).expect_err(block) {
            HlError::Schema { field, message } => {
                assert_eq!(field, "frontmatter");
                message
            }
            other => panic!("{block:?}: expected Schema, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_summary_is_the_empty_string() {
        assert_eq!(summary_of(""), "");
        assert_eq!(summary_of("\"\""), "");
        assert_eq!(summary_of("''"), "");
    }

    #[test]
    fn a_null_or_scalar_summary_reads_as_its_spelling() {
        // characterized: a `String` field takes the plain scalar's own text, so
        // numbers and booleans are strings, never errors.
        // characterized: a null (`null`, `~`) is the empty string, as an empty
        // node is; a quoted `"null"` is the text.
        assert_eq!(summary_of("null"), "");
        assert_eq!(summary_of("~"), "");
        assert_eq!(summary_of("\"null\""), "null");
        assert_eq!(summary_of("42"), "42");
        assert_eq!(summary_of("true"), "true");
        assert_eq!(summary_of("1.50"), "1.50");
    }

    #[test]
    fn a_collection_summary_is_refused() {
        // characterized: the message names the position, not
        // the field.
        assert!(refused("date: d\nsummary: [a]\n").contains("line 2"));
        assert!(refused("date: d\nsummary: {a: b}\n").contains("line 2"));
    }

    #[test]
    fn an_unquoted_date_stays_text() {
        // characterized: a bare date or timestamp is not a typed date; it is the
        // text as written.
        for (written, want) in [
            ("2026-06-06", "2026-06-06"),
            ("2026-06-06T01:02:03Z", "2026-06-06T01:02:03Z"),
            ("20260606", "20260606"),
        ] {
            let e = parse(&fm(&format!("date: {written}\nsummary: s\n"))).unwrap();
            assert_eq!(e.date, want);
        }
        // An empty date is the empty string.
        let e = parse(&fm("date:\nsummary: s\n")).unwrap();
        assert_eq!(e.date, "");
    }

    #[test]
    fn missing_required_fields_are_named() {
        assert!(refused("summary: s\n").contains("missing field `date`"));
        assert!(refused("date: d\n").contains("missing field `summary`"));
    }

    #[test]
    fn issues_are_unsigned_integers() {
        let issues = |v: &str| {
            parse(&fm(&format!("date: d\nsummary: s\nissues: {v}\n")))
                .unwrap()
                .issues
        };
        assert_eq!(issues("[1]"), [1]);
        assert_eq!(issues("[1, 2]"), [1, 2]);
        assert_eq!(issues("[18446744073709551615]"), [u64::MAX]);
        // characterized: hex integers are read.
        assert_eq!(issues("[0x10]"), [16]);
        assert_eq!(issues("\n  - 1\n  - 2"), [1, 2]);
        assert_eq!(issues(""), Vec::<u64>::new());
        assert_eq!(issues("[]"), Vec::<u64>::new());
        // characterized: a typed integer ignores quoting.
        assert_eq!(issues("[\"1\"]"), [1]);
        for bad in [
            "[-1]",
            "[1.5]",
            "[1.0]",
            "[true]",
            "[~]",
            "[18446744073709551616]",
            "7",
            "x",
        ] {
            let m = refused(&format!("date: d\nsummary: s\nissues: {bad}\n"));
            // characterized: the message names the position
            // and what was expected, not the field.
            assert!(m.contains("line 3"), "{bad}: {m}");
        }
    }

    #[test]
    fn a_null_list_is_empty_and_a_scalar_one_refused() {
        // characterized: `tags:` (empty) is an empty list.
        let e = parse(&fm("date: d\nsummary: s\ntags:\nnodes:\n")).unwrap();
        assert!(e.tags.is_empty() && e.nodes.is_empty());
        // characterized: `tags: ~` is an empty list too (a null list is its default).
        for key in ["tags", "nodes", "issues"] {
            let e = parse(&fm(&format!("date: d\nsummary: s\n{key}: ~\n"))).unwrap();
            assert!(e.tags.is_empty() && e.nodes.is_empty() && e.issues.is_empty());
        }
        for key in ["tags", "nodes"] {
            let m = refused(&format!("date: d\nsummary: s\n{key}: x\n"));
            assert!(m.contains("line 3"), "{key}: {m}");
        }
    }

    #[test]
    fn list_items_of_any_scalar_type_read_as_their_spelling() {
        let e = parse(&fm(
            "date: d\nsummary: s\ntags: [1, true, 1.5, on]\nnodes: [a, \"b\", 'c']\n",
        ))
        .unwrap();
        assert_eq!(e.tags, ["1", "true", "1.5", "on"]);
        assert_eq!(e.nodes, ["a", "b", "c"]);
        // characterized: a null item is refused.
        let m = refused("date: d\nsummary: s\ntags: [a, null]\n");
        assert!(m.contains("null"), "{m}");
    }

    #[test]
    fn an_unknown_key_is_ignored_and_a_repeated_one_is_refused() {
        let e = parse(&fm("date: d\nsummary: s\nbogus: 1\n")).unwrap();
        assert_eq!(e.summary, "s");
        let m = refused("date: d\nsummary: s\nsummary: t\n");
        assert!(m.contains("duplicate"), "{m}");
    }

    #[test]
    fn a_tag_on_a_value_is_dropped() {
        assert_eq!(summary_of("!custom s"), "s");
    }

    #[test]
    fn an_alias_is_expanded_and_a_merge_key_is_not_applied() {
        let e = parse(&fm("date: &a d\nsummary: *a\n")).unwrap();
        assert_eq!(e.summary, "d");
        // characterized: a merge key is refused as such (the configuration profile).
        let m = refused("x: &a {date: d, summary: s}\n<<: *a\n");
        assert!(m.contains("merge key"), "{m}");
    }

    #[test]
    fn a_frontmatter_that_is_not_a_mapping_is_refused() {
        // characterized: the library's wording.
        let m = refused("- a\n- b\n");
        assert!(m.contains("expected mapping"), "{m}");
        let m = refused("just text\n");
        assert!(m.contains("expected mapping"), "{m}");
        // characterized: a comment-only block is an empty document, refused as such.
        assert!(refused("# just a comment\n").contains("empty YAML document"));
        // No lines at all between the fences has no closing fence to find.
        let err = parse("---\n---\n").unwrap_err();
        assert!(matches!(err, HlError::Schema { .. }), "{err:?}");
    }

    #[test]
    fn bad_yaml_is_a_schema_error_naming_the_field() {
        for block in [
            ": bad: yaml: [\n",
            "date: d\nsummary: a: b\n",
            "date: d\nsummary: s\nnodes:\n\t- a\n",
            "date: d\nsummary: \"\\q\"\n",
        ] {
            let m = refused(block);
            assert!(!m.is_empty(), "{block:?}");
        }
    }

    #[test]
    fn a_comment_after_a_plain_scalar_is_not_part_of_it() {
        assert_eq!(summary_of("a #b"), "a");
        assert_eq!(summary_of("\"a #b\""), "a #b");
    }

    #[test]
    fn a_leading_byte_order_mark_is_not_part_of_the_first_key() {
        // characterized: a BOM at the start of the block is a byte order mark,
        // accepted, and not part of the first key.
        let e = parse(&fm("\u{feff}date: d\nsummary: s\n")).unwrap();
        assert_eq!((e.date.as_str(), e.summary.as_str()), ("d", "s"));
    }

    #[test]
    fn raw_c0_controls_and_del_in_any_scalar_style_are_refused() {
        for ch in ["\u{1}", "\u{1b}", "\u{7f}"] {
            for style in ["\"a{}b\"", "'a{}b'", "a{}b"] {
                let block = format!("date: d\nsummary: {}\n", style.replace("{}", ch));
                let m = refused(&block);
                // characterized: worded "unexpected character".
                assert!(m.contains("unexpected character"), "{block:?}: {m}");
            }
        }
    }

    #[test]
    fn tab_and_nbsp_pass_through_raw_in_a_quoted_scalar() {
        assert_eq!(summary_of("\"a\tb\""), "a\tb");
        assert_eq!(summary_of("\"a\u{a0}b\""), "a\u{a0}b");
    }

    #[test]
    fn a_raw_nel_in_a_quoted_scalar_is_kept() {
        // characterized: NEL (U+0085) is a character (YAML 1.2), kept with the
        // whitespace around it. `render` escapes it.
        assert_eq!(summary_of("\"a\u{85}b\""), "a\u{85}b");
        assert_eq!(summary_of("\"a \u{85} b\""), "a \u{85} b");
        assert_eq!(summary_of("'a\u{85}b'"), "a\u{85}b");
    }

    #[test]
    fn a_raw_line_or_paragraph_separator_in_a_quoted_scalar_is_kept() {
        // characterized: U+2028 and U+2029 are kept as characters.
        assert_eq!(summary_of("\"a\u{2028}b\""), "a\u{2028}b");
        assert_eq!(summary_of("\"a\u{2029}b\""), "a\u{2029}b");
        // characterized: a space before one is kept (the hazard the escaper exists for).
        assert_eq!(summary_of("\" \u{2028}\""), " \u{2028}");
    }

    #[test]
    fn a_raw_nel_in_a_plain_scalar_is_kept() {
        // characterized: a character of the plain scalar.
        assert_eq!(summary_of("a\u{85}b"), "a\u{85}b");
    }

    #[test]
    fn yaml_escape_sequences_decode() {
        assert_eq!(summary_of("\"a\\x85b\""), "a\u{85}b");
        assert_eq!(summary_of("\"a\\u2028b\""), "a\u{2028}b");
        assert_eq!(
            summary_of("\"\\N\\L\\P\\_\""),
            "\u{85}\u{2028}\u{2029}\u{a0}"
        );
        assert_eq!(summary_of("\"\\e\\a\\v\\f\\0\""), "\u{1b}\u{7}\u{b}\u{c}\0");
        assert_eq!(summary_of("\"\\U0001F600\""), "\u{1F600}");
        assert_eq!(summary_of("\"\\/\""), "/");
        assert_eq!(summary_of("\"\\ x\""), " x");
        assert_eq!(summary_of("\"\\t\\n\\r\\\\\\\"\""), "\t\n\r\\\"");
    }

    #[test]
    fn multi_line_scalars_fold_or_keep_their_breaks() {
        assert_eq!(summary_of("\"a\n  b\""), "a b");
        // characterized: the closing fence takes the last line break, and a `|`
        // block that ends the text gains one, so the literal block keeps its
        // trailing break.
        assert_eq!(summary_of("|\n  a\n  b"), "a\nb\n");
        assert_eq!(summary_of(">-\n  a\n  b"), "a b");
    }

    #[test]
    fn a_second_yaml_document_marker_in_the_block_ends_the_frontmatter() {
        // characterized: the closing fence is the first `\n---`, so a line that
        // starts `---` anywhere ends the block and the rest is the body.
        let e = parse(&fm("date: d\nsummary: s\n--- \nx: 1\n")).unwrap();
        assert_eq!(e.summary, "s");
        assert!(e.body.is_some());
    }

    #[test]
    fn parse_missing_fence_returns_schema_error() {
        let content = "date: \"2026-06-06\"\nsummary: \"oops\"\n";
        let err = parse(content).expect_err("should fail");
        match err {
            HlError::Schema { field, .. } => assert_eq!(field, "frontmatter"),
            other => panic!("expected Schema error, got {other:?}"),
        }
    }

    #[test]
    fn parse_bad_yaml_returns_schema_error() {
        let content = "---\n: bad: yaml: [\n---\n";
        let err = parse(content).expect_err("should fail");
        match err {
            HlError::Schema { field, .. } => assert_eq!(field, "frontmatter"),
            other => panic!("expected Schema error, got {other:?}"),
        }
    }

    #[test]
    fn parse_defaults_empty_optional_fields() {
        let content = "---\ndate: \"2026-06-06\"\nsummary: \"no extras\"\n---\n";
        let entry = parse(content).expect("parse should succeed");
        assert!(entry.nodes.is_empty());
        assert!(entry.tags.is_empty());
        assert!(entry.issues.is_empty());
        assert!(entry.body.is_none());
    }

    // ── CD-1 regression: CRLF line endings ───────────────────────────────────

    /// Build a CRLF-terminated version of any LF string.
    fn to_crlf(s: &str) -> String {
        s.replace('\n', "\r\n")
    }

    #[test]
    fn parse_crlf_minimal_entry_round_trip() {
        // CD-1: CRLF line endings must not shift byte offsets and corrupt the
        // yaml_block or after_closing slices.
        let lf_content = concat!(
            "---\n",
            "date: \"2026-06-06\"\n",
            "summary: \"CRLF test\"\n",
            "tags: [\"a\",\"b\"]\n",
            "---\n",
        );
        let crlf_content = to_crlf(lf_content);
        let parsed = parse(&crlf_content).expect("parse of CRLF input should succeed");
        assert_eq!(parsed.date, "2026-06-06");
        assert_eq!(parsed.summary, "CRLF test");
        assert_eq!(parsed.tags, vec!["a".to_string(), "b".to_string()]);
        assert!(parsed.body.is_none());
    }

    #[test]
    fn parse_crlf_full_entry_round_trip() {
        // CD-1: CRLF input with a body section must parse all fields and the
        // body without corruption.
        let lf_content = concat!(
            "---\n",
            "date: \"2026-06-06\"\n",
            "summary: \"Add Jellyfin node\"\n",
            "nodes: [\"box4\",\"bravo\"]\n",
            "tags: [\"media\",\"docker\"]\n",
            "issues: [42,99]\n",
            "---\n",
            "\n",
            "# Add Jellyfin node\n",
            "\n",
            "Detailed description here.\n",
        );
        let crlf_content = to_crlf(lf_content);
        let parsed = parse(&crlf_content).expect("parse of CRLF input with body should succeed");
        assert_eq!(parsed.date, "2026-06-06");
        assert_eq!(parsed.summary, "Add Jellyfin node");
        assert_eq!(parsed.nodes, vec!["box4".to_string(), "bravo".to_string()]);
        assert_eq!(parsed.tags, vec!["media".to_string(), "docker".to_string()]);
        assert_eq!(parsed.issues, vec![42u64, 99u64]);
        assert_eq!(
            parsed.body.as_deref(),
            Some("Detailed description here."),
            "body mismatch; CRLF offset bug would produce garbled body"
        );
    }

    // ── CD-3 regression: body trailing-newline round-trip ────────────────────

    #[test]
    fn body_trailing_newline_round_trips_stably() {
        // CD-3: render() must not double-append \n when body already ends with
        // \n, and parse() must recover the same logical content on re-parse.
        let entry_with_trailing_newline = ChangelogEntry {
            date: "2026-06-06".to_string(),
            summary: "Trailing newline test".to_string(),
            nodes: vec![],
            tags: vec![],
            issues: vec![],
            body: Some("Body content.\n".to_string()),
        };
        let rendered = render(&entry_with_trailing_newline);
        // Must not contain three consecutive newlines at the end (double-\n
        // after body would give "Body content.\n\n\n" before EOF).
        assert!(
            !rendered.contains("\n\n\n"),
            "double trailing newline detected in rendered output:\n{rendered:?}"
        );
        // Round-trip must be stable: a second render of the parsed entry must
        // equal the first render.
        let parsed = parse(&rendered).expect("parse should succeed");
        let re_rendered = render(&parsed);
        assert_eq!(
            rendered, re_rendered,
            "render→parse→render is not stable (trailing newline lost)"
        );
        // The body content (sans trailing newline) must survive.
        assert_eq!(
            parsed.body.as_deref(),
            Some("Body content."),
            "body text should survive round-trip even when original ends with \\n"
        );
    }

    #[test]
    fn body_without_trailing_newline_round_trips() {
        // CD-3: bodies without trailing newlines must also be stable.
        let entry = ChangelogEntry {
            date: "2026-06-06".to_string(),
            summary: "No trailing newline".to_string(),
            nodes: vec![],
            tags: vec![],
            issues: vec![],
            body: Some("Body content.".to_string()),
        };
        let rendered = render(&entry);
        let parsed = parse(&rendered).expect("parse should succeed");
        assert_eq!(parsed.body.as_deref(), Some("Body content."));
        assert_eq!(render(&parsed), rendered, "second render must be identical");
    }

    // ── §5.3 YAML render/parse round-trip (proptest) ─────────────────────────
    //
    // For arbitrary summary strings and tag lists — any `String` a caller can
    // construct, no exclusions — render(entry) must produce output that
    // parse() can read back to an identical ChangelogEntry.
    //
    // This test FAILS if the render function introduces a quoting bug — for
    // example, failing to escape a backslash or a double quote in summary/tags
    // would cause the YAML reader to parse a different value back, breaking the
    // round-trip assertion. It also caught (see
    // `proptest-regressions/changelog/frontmatter.txt`) a subtler bug: raw
    // Unicode line-break-equivalent characters (NEL, U+2028, U+2029) written
    // unescaped into a double-quoted scalar are folded/eaten by YAML's flow
    // scalar line-folding, silently dropping adjacent whitespace. Fixed by
    // `escape_yaml_scalar` in the parent module.

    #[cfg(test)]
    mod prop_roundtrip {
        use proptest::prelude::*;

        use super::super::{ChangelogEntry, parse, render};

        // A character `escape_yaml_scalar` escapes (a control character: C0,
        // DEL, C1 with NEL; U+2028, U+2029; the noncharacters U+FFFE and
        // U+FFFF), or any character at all.
        fn escaped_or_any_char() -> impl Strategy<Value = char> {
            let ctl = |r: std::ops::Range<u32>| r.prop_map(|c| char::from_u32(c).unwrap());
            prop_oneof![
                ctl(0..0x20),
                Just('\u{7f}'),
                ctl(0x80..0xA0),
                Just('\u{2028}'),
                Just('\u{2029}'),
                Just('\u{FFFE}'),
                Just('\u{FFFF}'),
                Just(' '),
                any::<char>(),
            ]
        }

        // Strategy for a summary/tag string: arbitrary Unicode text, either
        // `any::<String>()` (which holds no control character) or a mix of
        // any characters and those `escape_yaml_scalar` escapes, so the
        // alphabet covers every Unicode scalar value.
        //
        // `escape_yaml_scalar` (see `frontmatter.rs`) escapes every character
        // that could otherwise break parsing (a control character, U+FFFE,
        // U+FFFF) or be reinterpreted by a YAML 1.1 reader's line folding
        // (NEL, U+2028, U+2029: the `tags = [" \u{2028}"]` case this test
        // found), so there is nothing to exclude at this layer: any `String`
        // a caller can construct must round-trip.
        //
        // Business-level rules (e.g. `validate_entry` rejecting a summary
        // containing `\n`/`\r` because a changelog summary must be a single
        // line) are enforced upstream of `render`/`parse` and are exercised
        // separately in `changelog::validate`; they are not a reason to
        // narrow this generator, which tests the frontmatter codec itself.
        fn summary_strategy() -> impl Strategy<Value = String> {
            prop_oneof![
                any::<String>(),
                proptest::collection::vec(escaped_or_any_char(), 0..24)
                    .prop_map(|v| v.into_iter().collect::<String>()),
            ]
        }

        // Strategy for a tag: same reasoning as `summary_strategy`.
        fn tag_strategy() -> impl Strategy<Value = String> {
            summary_strategy()
        }

        // Strategy for body text: allow newlines and `#` headers (the
        // interesting CD-3/CD-8 territory), but exclude:
        //   null bytes     — invalid in YAML scalars
        //   carriage ret.  — handled separately in CD-1 CRLF tests
        //   "# " prefix    — parse() strips a leading H1 header line
        //   Unicode-whitespace-padded — parse() calls .trim() (which strips
        //     Unicode whitespace), so only bodies already in canonical form
        //     (trim-stable) round-trip identically
        fn body_strategy() -> impl Strategy<Value = Option<String>> {
            proptest::option::of(
                any::<String>()
                    .prop_filter("no null or carriage-return bytes", |s| {
                        !s.chars().any(|c| c == '\0' || c == '\r')
                    })
                    .prop_filter("must not start with '# ' (would be parsed as H1)", |s| {
                        !s.starts_with("# ")
                    })
                    .prop_filter(
                        "must be trim-stable (parse trims Unicode whitespace from both ends)",
                        |s| {
                            // Only test bodies already in canonical form (no leading/
                            // trailing Unicode whitespace).  parse() calls .trim()
                            // on the recovered body, so leading/trailing Unicode
                            // whitespace is silently stripped.  This is documented
                            // behavior; the strategy only exercises bodies that
                            // are stable under that trim.
                            s.trim() == s.as_str() && !s.trim().is_empty()
                        },
                    ),
            )
        }

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                cases: 256,
                ..Default::default()
            })]

            #[test]
            fn render_parse_roundtrip(
                summary in summary_strategy(),
                tags in proptest::collection::vec(tag_strategy(), 0..4),
            ) {
                let entry = ChangelogEntry {
                    date: "2026-01-01".to_string(),
                    summary: summary.clone(),
                    nodes: vec![],
                    tags: tags.clone(),
                    issues: vec![],
                    body: None,
                };

                let rendered = render(&entry);
                let parsed = match parse(&rendered) {
                    Ok(e) => e,
                    Err(e) => {
                        return Err(proptest::test_runner::TestCaseError::fail(format!(
                            "parse failed for summary={summary:?} tags={tags:?}: {e}\nrendered:\n{rendered}"
                        )));
                    }
                };

                prop_assert!(
                    parsed.summary == entry.summary,
                    "summary mismatch: got {:?}, want {:?}, rendered=\n{}",
                    parsed.summary,
                    entry.summary,
                    rendered
                );
                prop_assert!(
                    parsed.tags == entry.tags,
                    "tags mismatch: got {:?}, want {:?}, rendered=\n{}",
                    parsed.tags,
                    entry.tags,
                    rendered
                );
            }

            /// CD-8: extend the round-trip proptest to exercise non-empty body
            /// content, including bodies with embedded `#` headers and trailing
            /// newlines.  The canonical form after a round-trip is the body
            /// trimmed of leading/trailing whitespace.
            // The summary is also the body's `# ` heading line, which a line
            // break in it would split, so it is `any::<String>()` here (no
            // control character); `validate_entry` refuses a multi-line
            // summary upstream.
            #[test]
            fn render_parse_roundtrip_with_body(
                summary in any::<String>(),
                body_opt in body_strategy(),
            ) {
                let entry = ChangelogEntry {
                    date: "2026-01-01".to_string(),
                    summary: summary.clone(),
                    nodes: vec![],
                    tags: vec![],
                    issues: vec![],
                    body: body_opt.clone(),
                };

                let rendered = render(&entry);
                let parsed = match parse(&rendered) {
                    Ok(e) => e,
                    Err(e) => {
                        return Err(proptest::test_runner::TestCaseError::fail(format!(
                            "parse failed for summary={summary:?} body={body_opt:?}: {e}\nrendered:\n{rendered}"
                        )));
                    }
                };

                prop_assert!(
                    parsed.summary == entry.summary,
                    "summary mismatch: got {:?}, want {:?}",
                    parsed.summary,
                    entry.summary,
                );

                // The canonical stored body is trimmed; a body that was only
                // whitespace becomes None, which the body_strategy filters out.
                // For a non-None body, the trimmed content must survive.
                match (&entry.body, &parsed.body) {
                    (None, None) => {}
                    (Some(orig), Some(got)) => {
                        let orig_trimmed = orig.trim();
                        prop_assert!(
                            got.as_str() == orig_trimmed,
                            "body mismatch: got {:?}, want (trimmed) {:?}, rendered=\n{}",
                            got,
                            orig_trimmed,
                            rendered
                        );
                    }
                    (None, Some(got)) => prop_assert!(
                        false,
                        "body was None but parsed as Some({got:?})"
                    ),
                    (Some(orig), None) => {
                        // Only acceptable if body was all-whitespace (filtered out above).
                        prop_assert!(
                            orig.trim().is_empty(),
                            "body Some({orig:?}) parsed as None unexpectedly; rendered=\n{}",
                            rendered
                        );
                    }
                }

                // Render must be idempotent (stable second render).
                let re_rendered = render(&parsed);
                prop_assert!(
                    rendered == re_rendered,
                    "render→parse→render not stable;\nfirst:\n{}\nsecond:\n{}",
                    rendered,
                    re_rendered
                );
            }
        }
    }
}
