//! The service-usage rules: how to lay out and operate a compose service
//! through the homelab tools (`docs/service-usage.md` in this crate, embedded at build
//! time). The MCP tool `homelab_usage` and `hlctrl usage` both serve
//! [`usage`].
//!
//! The document is a preamble (its title and introduction) followed by
//! sections, each opened by a `## <slug>` heading. A heading inside a fenced
//! code block opens nothing.

use serde::Serialize;

use crate::HlError;

/// The embedded document, verbatim.
pub const SERVICE_USAGE: &str = include_str!("../docs/service-usage.md");

/// What [`usage`] returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageDoc {
    /// The section returned (its slug as the document spells it), or `None`
    /// for the whole document.
    pub section: Option<String>,
    /// The whole document, or the named section's body without its heading.
    pub content: String,
    /// Every section slug, in document order.
    pub sections: Vec<String>,
    /// The live part of section `standards`: per node, every network and
    /// the `gw_priority` attachments to it must carry, with its source
    /// ([`with_gw_tables`]). Empty for the compiled-in text alone.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub gw_priority: std::collections::BTreeMap<String, Vec<crate::standards::gw::GwRow>>,
}

/// The section the live `gw_priority` table belongs to.
pub const GW_SECTION: &str = "standards";

/// Whether `doc` shows section [`GW_SECTION`] (the whole document, or that
/// section).
pub fn shows_gw_section(doc: &UsageDoc) -> bool {
    doc.section
        .as_deref()
        .is_none_or(|s| s.eq_ignore_ascii_case(GW_SECTION))
}

/// `doc` with the live per-node `gw_priority` table appended to its text
/// (and in [`UsageDoc::gw_priority`]), when it shows section
/// [`GW_SECTION`]. `tables` holds each node's rows, or why they could not
/// be read; the compiled-in rules stay as they are.
pub fn with_gw_tables(
    mut doc: UsageDoc,
    tables: std::collections::BTreeMap<String, Result<Vec<crate::standards::gw::GwRow>, String>>,
) -> UsageDoc {
    if !shows_gw_section(&doc) || tables.is_empty() {
        return doc;
    }
    let mut text = String::from(
        "\n### gw_priority per network (live)\n\nWhat an attachment to each network must \
         carry, read from the node now: `label` is the network's own label, `derived` the -1 \
         an unlabelled non-internal bridge network expects.\n\n",
    );
    for (node, rows) in tables {
        match rows {
            Ok(rows) => {
                text.push_str(&crate::standards::gw::table_markdown(&node, &rows));
                doc.gw_priority.insert(node, rows);
            }
            Err(why) => text.push_str(&format!("#### {node}\n\nnot read: {why}\n")),
        }
        text.push('\n');
    }
    doc.content.push_str(&text);
    doc
}

/// One `## <slug>` section of a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section<'a> {
    /// The heading's text after `## `.
    pub slug: &'a str,
    /// Everything after the heading line up to the next section's heading
    /// (or the end), with its leading and trailing blank lines removed.
    pub body: &'a str,
}

/// A document split into its preamble and sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sections<'a> {
    /// Everything before the first section heading.
    pub preamble: &'a str,
    pub sections: Vec<Section<'a>>,
}

/// The fence a line opens or closes: its character (`` ` `` or `~`) and
/// length, when the line, past up to three spaces of indentation, starts
/// with three or more of one of them.
fn fence(line: &str) -> Option<(u8, usize)> {
    let indent = line.bytes().take_while(|&b| b == b' ').count();
    if indent > 3 {
        return None;
    }
    let rest = &line.as_bytes()[indent..];
    let ch = *rest.first().filter(|&&b| b == b'`' || b == b'~')?;
    let len = rest.iter().take_while(|&&b| b == ch).count();
    (len >= 3).then_some((ch, len))
}

/// The slug of a section heading line (`## <slug>`), outside a fence.
fn heading(line: &str) -> Option<&str> {
    // A heading's surrounding whitespace is markup, not part of its text.
    line.strip_prefix("## ").map(str::trim)
}

/// Remove the blank lines around a section body: the separation between
/// sections is the document's layout, not the section's content.
fn trim_blank_lines(body: &str) -> &str {
    body.trim_matches(|c| c == '\n' || c == '\r')
}

/// Split `doc` into its preamble and `## ` sections. A line inside a fenced
/// code block is never a heading; a fence closes on a line of the same
/// character at least as long as the one that opened it.
pub fn split_sections(doc: &str) -> Sections<'_> {
    let mut preamble_end = doc.len();
    // (slug, start of the heading line, start of the body)
    let mut starts: Vec<(&str, usize, usize)> = Vec::new();
    let mut open: Option<(u8, usize)> = None;
    let mut at = 0;
    for line in doc.split_inclusive('\n') {
        let start = at;
        at += line.len();
        let text = crate::line::strip_line_ending(line);
        match (open, fence(text)) {
            (Some((ch, len)), Some((c, l))) if c == ch && l >= len => open = None,
            (Some(_), _) => {}
            (None, Some(f)) => open = Some(f),
            (None, None) => {
                if let Some(slug) = heading(text) {
                    if starts.is_empty() {
                        preamble_end = start;
                    }
                    starts.push((slug, start, at));
                }
            }
        }
    }
    let sections = starts
        .iter()
        .enumerate()
        .map(|(i, &(slug, _, body_start))| {
            let end = starts.get(i + 1).map_or(doc.len(), |&(_, s, _)| s);
            Section {
                slug,
                body: trim_blank_lines(&doc[body_start..end]),
            }
        })
        .collect();
    Sections {
        preamble: &doc[..preamble_end],
        sections,
    }
}

/// The service-usage rules: the whole document when `section` is `None`,
/// else the body of the section whose slug equals `section` ignoring ASCII
/// case. Either way the result lists every section slug. An unknown section
/// is `invalid_input`, naming the valid slugs.
pub fn usage(section: Option<&str>) -> Result<UsageDoc, HlError> {
    usage_of(SERVICE_USAGE, section)
}

fn usage_of(doc: &str, section: Option<&str>) -> Result<UsageDoc, HlError> {
    let split = split_sections(doc);
    let sections: Vec<String> = split.sections.iter().map(|s| s.slug.to_string()).collect();
    let Some(wanted) = section else {
        return Ok(UsageDoc {
            section: None,
            content: doc.to_string(),
            sections,
            gw_priority: Default::default(),
        });
    };
    match split
        .sections
        .iter()
        .find(|s| s.slug.eq_ignore_ascii_case(wanted))
    {
        Some(s) => Ok(UsageDoc {
            section: Some(s.slug.to_string()),
            content: format!("{}\n", s.body),
            sections,
            gw_priority: Default::default(),
        }),
        None => Err(HlError::InvalidInput {
            message: format!(
                "section: unknown section {wanted:?}; valid sections: {}",
                sections.join(", ")
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `standards` section teaches every rule, by its id.
    #[test]
    fn the_standards_section_names_every_rule() {
        let doc = usage(Some(GW_SECTION)).unwrap();
        for r in crate::standards::Rule::ALL {
            assert!(doc.content.contains(r.id()), "{} is not taught", r.id());
        }
    }

    #[test]
    fn the_gw_table_joins_the_standards_section_only() {
        use crate::standards::gw::{GwRow, GwSource};
        let row = GwRow {
            network: "net-internet".into(),
            driver: "bridge".into(),
            internal: false,
            expected: Some(-1),
            source: Some(GwSource::Label),
            note: None,
        };
        let tables = || {
            [
                ("charlie".to_string(), Ok(vec![row.clone()])),
                ("delta".to_string(), Err("helper too old".to_string())),
            ]
            .into()
        };
        let doc = with_gw_tables(usage(Some("STANDARDS")).unwrap(), tables());
        assert!(
            doc.content
                .contains("| `net-internet` | bridge | false | -1 | label |"),
            "{}",
            doc.content
        );
        assert!(
            doc.content
                .contains("#### delta\n\nnot read: helper too old")
        );
        assert_eq!(doc.gw_priority["charlie"], std::slice::from_ref(&row));
        let whole = with_gw_tables(usage(None).unwrap(), tables());
        assert!(whole.content.contains("### gw_priority per network (live)"));
        let other = with_gw_tables(usage(Some("secrets")).unwrap(), tables());
        assert!(!other.content.contains("gw_priority per network"));
        assert!(other.gw_priority.is_empty());
    }

    /// The `## ` heading lines of `doc` outside fences, found independently
    /// of [`split_sections`]'s bookkeeping.
    fn headings_outside_fences(doc: &str) -> Vec<&str> {
        let mut in_fence = false;
        let mut out = Vec::new();
        for line in doc.lines() {
            if line.starts_with("```") || line.starts_with("~~~") {
                in_fence = !in_fence;
            } else if !in_fence && let Some(slug) = line.strip_prefix("## ") {
                out.push(slug);
            }
        }
        out
    }

    #[test]
    fn every_heading_of_the_embedded_doc_round_trips() {
        let split = split_sections(SERVICE_USAGE);
        let slugs: Vec<&str> = split.sections.iter().map(|s| s.slug).collect();
        assert_eq!(slugs, headings_outside_fences(SERVICE_USAGE));
        for s in &split.sections {
            let got = usage(Some(s.slug)).expect(s.slug);
            assert_eq!(got.section.as_deref(), Some(s.slug));
            assert_eq!(got.content, format!("{}\n", s.body));
            assert!(SERVICE_USAGE.contains(s.body), "{}", s.slug);
            assert!(!s.body.is_empty(), "{} is empty", s.slug);
            assert!(!s.body.contains("\n## "), "{} runs into the next", s.slug);
        }
    }

    #[test]
    fn the_embedded_doc_has_unique_slugs_and_a_preamble() {
        let split = split_sections(SERVICE_USAGE);
        assert!(!split.sections.is_empty());
        let mut slugs: Vec<&str> = split.sections.iter().map(|s| s.slug).collect();
        assert!(slugs.contains(&"bind-mounts") && slugs.contains(&"refusals"));
        slugs.sort_unstable();
        let n = slugs.len();
        slugs.dedup();
        assert_eq!(slugs.len(), n, "duplicate section slug");
        assert!(split.preamble.starts_with("# Homelab service usage\n"));
        assert!(!split.preamble.contains("\n## "));
    }

    #[test]
    fn the_whole_doc_is_returned_verbatim_with_the_slugs() {
        let got = usage(None).unwrap();
        assert_eq!(got.section, None);
        assert_eq!(got.content, SERVICE_USAGE);
        let slugs: Vec<&str> = split_sections(SERVICE_USAGE)
            .sections
            .iter()
            .map(|s| s.slug)
            .collect();
        assert_eq!(got.sections, slugs);
    }

    #[test]
    fn a_section_matches_its_slug_ignoring_case_only() {
        let got = usage(Some("Bind-Mounts")).unwrap();
        assert_eq!(got.section.as_deref(), Some("bind-mounts"));
        assert!(got.content.starts_with("Bind mounts, "), "{}", got.content);
        assert!(!got.content.contains("## "));
        assert_eq!(got.sections, usage(None).unwrap().sections);
        for near in ["bind", "bind-mounts ", " bind-mounts", "bind_mounts", ""] {
            assert!(usage(Some(near)).is_err(), "{near:?} matched");
        }
    }

    #[test]
    fn an_unknown_section_is_invalid_input_naming_the_valid_ones() {
        let err = usage(Some("nope")).unwrap_err();
        let HlError::InvalidInput { message } = &err else {
            panic!("{err:?}");
        };
        assert!(message.contains("\"nope\""), "{message}");
        for slug in usage(None).unwrap().sections {
            assert!(message.contains(&slug), "{message} lacks {slug}");
        }
        assert_eq!(crate::error::envelope(&err)["error"], "invalid_input");
    }

    #[test]
    fn headings_inside_fences_do_not_split() {
        let doc = "# T\n\nintro\n\n## one\n\n```md\n## not-a-section\n```\n\n\
                   ~~~~\n## nor-this\n~~~\n## still-fenced\n~~~~\n\n## two\nbody\n";
        let split = split_sections(doc);
        assert_eq!(split.preamble, "# T\n\nintro\n\n");
        let slugs: Vec<&str> = split.sections.iter().map(|s| s.slug).collect();
        assert_eq!(slugs, ["one", "two"]);
        assert!(split.sections[0].body.contains("## not-a-section"));
        assert!(split.sections[0].body.contains("## still-fenced"));
        assert_eq!(split.sections[1].body, "body");
    }

    #[test]
    fn deeper_headings_and_text_without_sections() {
        let split = split_sections("# T\n### sub\n#### x\n##no-space\n");
        assert!(split.sections.is_empty());
        assert_eq!(split.preamble, "# T\n### sub\n#### x\n##no-space\n");
        let got = usage_of("# T\n", None).unwrap();
        assert!(got.sections.is_empty());
        assert!(usage_of("# T\n", Some("x")).is_err());
    }

    #[test]
    fn crlf_lines_split_like_lf_lines() {
        let split = split_sections("# T\r\n## a\r\nx\r\n\r\n## b\r\ny\r\n");
        let got: Vec<(&str, &str)> = split.sections.iter().map(|s| (s.slug, s.body)).collect();
        assert_eq!(got, [("a", "x"), ("b", "y")]);
    }
}
