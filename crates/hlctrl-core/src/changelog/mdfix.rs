//! Markdown auto-fix for changelog entries, applied inline on the write path.
//!
//! # Why this exists
//!
//! Changelog entries are linted by `rumdl` in the state repo (see
//! `homelab-state/.rumdl.toml` and its lint wrapper). Historically that check
//! ran only in a pre-commit hook, which meant an entry written through hlctrl
//! could land unformatted whenever the hook was not wired up. Rather than
//! reject such a write, [`fix`] normalises it in place so a malformed *body*
//! can never be written in the first place.
//!
//! # Scope: formatting only, never schema
//!
//! rumdl has **no** concept of a frontmatter schema — it will happily accept
//! `date: "not-a-date"`, an unknown node, or a missing `summary`. Verified
//! directly against the CLI. Frontmatter *values* are therefore validated, not
//! fixed, by [`super::validate::validate_entry`], which stays a hard error.
//! This module handles the other axis: markdown body formatting, which is the
//! only thing rumdl can actually repair.
//!
//! Of rumdl's rules, exactly two touch frontmatter at all, and both are
//! structural rather than semantic: MD071 (blank line after frontmatter) and
//! MD072 (alphabetical key order). MD071 is satisfied by
//! [`super::frontmatter::render`] by construction; MD072 is **off by default**
//! and must stay off — enabling it would reorder our fixed
//! `date, summary, nodes, tags, issues` key order and break byte-compatibility
//! with `hl-changelog.sh`. The caller guards against that regardless; see
//! `changelog_add`.
//!
//! # Policy
//!
//! The rule set mirrors `homelab-state/.rumdl.toml` exactly: standard flavor,
//! `MD013` (line length) disabled, everything else at rumdl's defaults. It is
//! encoded here in Rust rather than read from a file, because that config lives
//! in a *different repository* and hlctrl must not depend on its presence.

use rumdl_lib::config::{Config, MarkdownFlavor};
use rumdl_lib::fix_coordinator::FixCoordinator;
use rumdl_lib::rule::Rule;
use rumdl_lib::rules::{all_rules, filter_rules};

use crate::error::{HlError, Result};

/// Rules disabled for changelog entries, mirroring `homelab-state/.rumdl.toml`.
///
/// `MD013` (line length) is "too noisy for changelog entries and detail files
/// with URLs" per that config's own comment.
const DISABLED_RULES: &[&str] = &["MD013"];

/// Upper bound on fix passes. rumdl re-lints between iterations and stops when
/// content stabilises; this only bounds a pathological oscillation between two
/// rules that undo each other.
const MAX_FIX_ITERATIONS: usize = 10;

/// Outcome of a successful [`fix`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixed {
    /// The normalised document.
    pub content: String,
    /// Names of the rules that changed something, sorted. Empty when the input
    /// was already clean.
    pub rules_applied: Vec<String>,
}

/// Build the rumdl config used for changelog entries.
fn config() -> Config {
    let mut cfg = Config::default();
    cfg.global.disable = DISABLED_RULES.iter().map(|s| (*s).to_string()).collect();
    cfg
}

/// Build the active rule set for changelog entries.
fn rules(cfg: &Config) -> Vec<Box<dyn Rule>> {
    filter_rules(&all_rules(cfg), &cfg.global)
}

/// Apply rumdl's auto-fixes to a rendered changelog entry.
///
/// Deterministic and idempotent: `fix(fix(x)) == fix(x)`. Operates purely in
/// memory — no file is read or written, and no path is passed to rumdl, so
/// filesystem-dependent rules (relative-link and nav validation) stay inert and
/// this is safe to call offline.
///
/// # Errors
///
/// Returns [`HlError::Schema`] if rumdl's linter errors, or if the fix loop
/// fails to converge within [`MAX_FIX_ITERATIONS`]. Non-convergence means two
/// rules are fighting, and the resulting bytes would depend on where the loop
/// happened to stop — never write that.
pub fn fix(content: &str) -> Result<Fixed> {
    let cfg = config();
    let rules = rules(&cfg);

    let warnings = rumdl_lib::lint(
        content,
        &rules,
        false,
        MarkdownFlavor::Standard,
        None,
        Some(&cfg),
    )
    .map_err(|e| HlError::Schema {
        field: "body".to_string(),
        message: format!("markdown lint failed: {e}"),
    })?;

    let mut out = content.to_string();
    let result = FixCoordinator::new()
        .apply_fixes_iterative(&rules, &warnings, &mut out, &cfg, MAX_FIX_ITERATIONS, None)
        .map_err(|e| HlError::Schema {
            field: "body".to_string(),
            message: format!("markdown auto-fix failed: {e}"),
        })?;

    if !result.converged {
        let cycle = if result.conflict_cycle.is_empty() {
            format!("hit the {MAX_FIX_ITERATIONS}-iteration cap without stabilising")
        } else {
            format!("rules oscillate: {}", result.conflict_cycle.join(" -> "))
        };
        return Err(HlError::Schema {
            field: "body".to_string(),
            message: format!("markdown auto-fix did not converge ({cycle})"),
        });
    }

    let mut rules_applied: Vec<String> = result.fixed_rule_names.into_iter().collect();
    rules_applied.sort();

    Ok(Fixed {
        content: out,
        rules_applied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Render-shaped input: frontmatter, blank line, H1, then an arbitrary body.
    fn entry(body: &str) -> String {
        format!(
            "---\ndate: \"2026-09-09\"\nsummary: \"test entry\"\nnodes: [\"box4\"]\n---\n\n# test entry\n\n{body}"
        )
    }

    #[test]
    fn clean_entry_is_untouched() {
        let input = entry("A perfectly ordinary paragraph.\n");
        let got = fix(&input).expect("fix");
        assert_eq!(got.content, input);
        assert!(
            got.rules_applied.is_empty(),
            "expected no rules to fire, got {:?}",
            got.rules_applied
        );
    }

    #[test]
    fn strips_trailing_whitespace_md009() {
        let input = entry("Trailing spaces here.   \n");
        let got = fix(&input).expect("fix");
        assert!(got.content.contains("Trailing spaces here.\n"));
        assert!(got.rules_applied.contains(&"MD009".to_string()));
    }

    #[test]
    fn collapses_consecutive_blank_lines_md012() {
        let input = entry("First.\n\n\n\n\nSecond.\n");
        let got = fix(&input).expect("fix");
        assert!(
            !got.content.contains("\n\n\n"),
            "blank runs should collapse: {:?}",
            got.content
        );
        assert!(got.rules_applied.contains(&"MD012".to_string()));
    }

    #[test]
    fn surrounds_lists_with_blank_lines_md032() {
        let input = entry("Some text.\n- tight list\n- items\n");
        let got = fix(&input).expect("fix");
        assert!(got.content.contains("Some text.\n\n- tight list"));
        assert!(got.rules_applied.contains(&"MD032".to_string()));
    }

    /// MD013 must stay disabled: long lines are normal in changelog entries.
    #[test]
    fn long_lines_are_not_flagged_md013_disabled() {
        let long = "x".repeat(300);
        let input = entry(&format!("{long}\n"));
        let got = fix(&input).expect("fix");
        assert_eq!(got.content, input, "MD013 should be disabled");
    }

    /// Only the closing fence's own indentation moves, never the code.
    #[test]
    fn aligns_a_closing_fence_with_its_opening_md101() {
        let input = entry("```sh\n   ls -l\n   ```\n");
        let got = fix(&input).expect("fix");
        assert_eq!(got.content, entry("```sh\n   ls -l\n```\n"));
        assert_eq!(got.rules_applied, vec!["MD101".to_string()]);
    }

    /// A line inside a paragraph that starts with a hash is text, not a
    /// heading missing its space.
    #[test]
    fn a_hash_inside_a_paragraph_stays_text() {
        let input = entry("Closes the two issues\n#15 and\n#nospace here.\n");
        let got = fix(&input).expect("fix");
        assert_eq!(got.content, input, "rules fired: {:?}", got.rules_applied);
    }

    /// The property the write path depends on: fixing is a fixed point.
    #[test]
    fn is_idempotent() {
        let input = entry("Messy.   \n\n\n\n- a\n- b\n");
        let once = fix(&input).expect("fix");
        let twice = fix(&once.content).expect("fix");
        assert_eq!(once.content, twice.content);
        assert!(
            twice.rules_applied.is_empty(),
            "second pass should be a no-op, got {:?}",
            twice.rules_applied
        );
    }

    /// rumdl must never rewrite frontmatter. MD072 (alphabetical key order) is
    /// off by default; if a future bump turns it on, this fails loudly here
    /// rather than silently reordering 167 live entries.
    #[test]
    fn frontmatter_is_not_reordered() {
        let input = entry("Body.   \n");
        let got = fix(&input).expect("fix");
        let fm = |s: &str| s.split("---").nth(1).unwrap_or_default().to_string();
        assert_eq!(
            fm(&got.content),
            fm(&input),
            "frontmatter must be untouched"
        );
    }

    /// rumdl has no schema awareness — garbage frontmatter values pass through
    /// untouched. This documents *why* `validate_entry` remains the hard gate.
    #[test]
    fn does_not_validate_frontmatter_schema() {
        let input =
            "---\ndate: \"not-a-date\"\nnodes: [\"nonexistent-node\"]\n---\n\n# x\n\nBody.\n";
        let got = fix(input).expect("fix");
        assert!(got.content.contains("not-a-date"));
        assert!(got.content.contains("nonexistent-node"));
    }

    /// A body containing a bare `---` line is the awkward case: it looks like a
    /// frontmatter fence, and the write path now re-parses fixed content to
    /// guard frontmatter.  Assert the entry still round-trips, so bodies like
    /// this keep writing as they did before auto-fix existed.
    #[test]
    fn body_containing_horizontal_rule_still_round_trips() {
        let input = entry("Before.\n\n---\n\nAfter.\n");
        let got = fix(&input).expect("fix");
        let parsed = crate::changelog::frontmatter::parse(&got.content).expect("parse fixed");
        assert_eq!(parsed.date, "2026-09-09");
        assert_eq!(parsed.summary, "test entry");
        assert_eq!(parsed.nodes, vec!["box4".to_string()]);
    }

    /// Frontmatter-only entry — `render` emits no H1 and no body.  MD047
    /// (single trailing newline) must not fight that shape.
    #[test]
    fn frontmatter_only_entry_is_stable() {
        let input = "---\ndate: \"2026-09-09\"\nsummary: \"no body\"\n---\n";
        let got = fix(input).expect("fix");
        assert_eq!(got.content, input, "rules fired: {:?}", got.rules_applied);
    }

    mod prop {
        use proptest::prelude::*;

        use super::fix;
        use crate::changelog::frontmatter::{ChangelogEntry, parse, render};

        // Arbitrary body text, excluding only what `render`/`parse` already
        // exclude (mirroring the strategy in `frontmatter.rs`): null and CR
        // bytes, a leading `# ` (parsed back as the H1), and bodies that are
        // not stable under `.trim()`.
        fn body_strategy() -> impl Strategy<Value = String> {
            any::<String>()
                .prop_filter("no null or carriage-return bytes", |s: &String| {
                    !s.chars().any(|c| c == '\0' || c == '\r')
                })
                .prop_filter("must not start with '# '", |s: &String| {
                    !s.starts_with("# ")
                })
                .prop_filter("must be trim-stable and non-empty", |s: &String| {
                    s.trim() == s.as_str() && !s.trim().is_empty()
                })
        }

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                cases: 256,
                ..Default::default()
            })]

            /// The two properties the write path relies on, over arbitrary
            /// bodies: auto-fix never disturbs frontmatter, and it is a fixed
            /// point (so the filename hash, computed from fixed content, is
            /// stable).
            #[test]
            fn fix_preserves_frontmatter_and_is_idempotent(body in body_strategy()) {
                let entry = ChangelogEntry {
                    date: "2026-01-01".to_string(),
                    summary: "prop entry".to_string(),
                    nodes: vec!["box4".to_string()],
                    tags: vec!["t".to_string()],
                    issues: vec![7],
                    body: Some(body),
                };

                let rendered = render(&entry);
                let once = fix(&rendered).map_err(|e| {
                    proptest::test_runner::TestCaseError::fail(format!("fix failed: {e}"))
                })?;

                let twice = fix(&once.content).map_err(|e| {
                    proptest::test_runner::TestCaseError::fail(format!("refix failed: {e}"))
                })?;
                prop_assert_eq!(&once.content, &twice.content, "fix is not idempotent");

                let parsed = parse(&once.content).map_err(|e| {
                    proptest::test_runner::TestCaseError::fail(format!(
                        "parse of fixed content failed: {e}\n---\n{}", once.content
                    ))
                })?;
                prop_assert_eq!(parsed.date, entry.date);
                prop_assert_eq!(parsed.summary, entry.summary);
                prop_assert_eq!(parsed.nodes, entry.nodes);
                prop_assert_eq!(parsed.tags, entry.tags);
                prop_assert_eq!(parsed.issues, entry.issues);
            }
        }
    }
}
