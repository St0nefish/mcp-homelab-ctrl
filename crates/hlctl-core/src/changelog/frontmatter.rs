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
/// `hl-changelog.sh` (lines ~410-427).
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

    // summary — double-quoted; escape backslash first, then '"'.
    let sum_esc = entry.summary.replace('\\', "\\\\").replace('"', "\\\"");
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
        if !body.is_empty() {
            out.push('\n');
            out.push_str(body);
            out.push('\n');
        }
    }

    out
}

/// Build a YAML inline array of double-quoted, comma-separated strings.
/// Format: `["a","b"]` — no space after comma, matching `_cl_yaml_list`.
fn yaml_str_list(items: &[String]) -> String {
    let inner = items
        .iter()
        .map(|s| {
            let esc = s.replace('\\', "\\\\").replace('"', "\\\"");
            format!("\"{esc}\"")
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("[{inner}]")
}

// ---------------------------------------------------------------------------
// Parse
// ---------------------------------------------------------------------------

/// Helper for `serde_yaml_ng` deserialization of the frontmatter block.
#[derive(Deserialize)]
struct RawFrontmatter {
    date: String,
    summary: String,
    #[serde(default)]
    nodes: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    issues: Vec<u64>,
}

/// Parse a changelog `.md` file into a [`ChangelogEntry`].
///
/// Splits the content on the first two `---` fences, parses the YAML block
/// with `serde_yaml_ng`, and captures any text after the second fence as the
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
        search_from += line.len() + 1; // +1 for '\n'
    }

    if fence_positions.len() < 2 {
        return Err(HlError::Schema {
            field: "frontmatter".to_string(),
            message: "missing closing --- fence".to_string(),
        });
    }

    // Extract the YAML between the two fences (excluding the fence lines).
    let after_first_fence = &content[fence_positions[0] + 4..]; // skip "---\n"
    let second_fence_rel = after_first_fence
        .find("\n---")
        .ok_or_else(|| HlError::Schema {
            field: "frontmatter".to_string(),
            message: "could not locate closing --- fence".to_string(),
        })?;

    let yaml_block = &after_first_fence[..second_fence_rel];

    // Everything after the closing "---\n" is the optional body section.
    // The shell writes: `\n# <title>\n\n<body>\n`
    // We store only `<body>` in the struct field (the H1 is reconstructed from
    // `summary` on render), so we strip the leading blank line + H1 line.
    let after_closing = &after_first_fence[second_fence_rel + 4..]; // skip "\n---"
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
                        let after_line = &rest[nl + 1..];
                        // Skip a blank line after the H1.
                        after_line.strip_prefix('\n').unwrap_or(after_line).trim()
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
    let raw: RawFrontmatter = serde_yaml_ng::from_str(yaml_block).map_err(|e| HlError::Schema {
        field: "frontmatter".to_string(),
        message: e.to_string(),
    })?;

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
            nodes: vec!["charlie".to_string(), "bravo".to_string()],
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
            "nodes: [\"charlie\",\"bravo\"]\n",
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

    // ── §5.3 YAML render/parse round-trip (proptest) ─────────────────────────
    //
    // For arbitrary summary strings and tag lists (including backslashes, quotes,
    // Unicode, and most control characters), render(entry) must produce output
    // that parse() can read back to an identical ChangelogEntry.
    //
    // This test FAILS if the render function introduces a quoting bug — for
    // example, failing to escape a backslash or a double quote in summary/tags
    // would cause serde_yaml_ng to parse a different value back, breaking the
    // round-trip assertion.

    #[cfg(test)]
    mod prop_roundtrip {
        use proptest::prelude::*;

        use super::super::{ChangelogEntry, parse, render};

        // Strategy for a summary/tag string:
        // Include backslashes, double quotes, Unicode, and most control chars,
        // but exclude:
        //   \x00 (null — YAML does not permit null bytes in scalar values)
        //   \n, \r (newlines — would break the single-line YAML value format)
        fn summary_strategy() -> impl Strategy<Value = String> {
            any::<String>().prop_filter("no null/newline/carriage-return bytes", |s| {
                !s.chars().any(|c| c == '\0' || c == '\n' || c == '\r')
            })
        }

        // Strategy for a tag: same restrictions.
        fn tag_strategy() -> impl Strategy<Value = String> {
            any::<String>().prop_filter("no null/newline/carriage-return bytes", |s| {
                !s.chars().any(|c| c == '\0' || c == '\n' || c == '\r')
            })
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
        }
    }
}
