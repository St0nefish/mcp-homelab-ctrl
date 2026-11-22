//! `hlctrl changelog prune`: the terminal edge of
//! `hlctrl_core::changelog::prune`.
//!
//! CLI-only by design, for the owner (admin): there is no MCP tool, so no
//! agent session and no grant can delete changelog history. The selection,
//! the eligibility rule (auto entries only; a manual entry is never touched)
//! and the landing are all in core; this module checks the flags, writes the
//! `--list` file and renders the report.
//!
//! Output: the table (default) is per-op selected / kept counts, the totals
//! and a sample of selected summaries, escaped for the terminal (entry
//! summaries are text an agent or a tool call wrote). `-o json` is the
//! [`PruneReport`] as it serializes: every field but the path list, which
//! `--list <file>` writes instead (one `changes/<file>` per line).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::Context;
use hlctrl_core::changelog::prune::{self, PruneReport, SelectorArgs, Selectors};
use hlctrl_core::config::Config;
use hlctrl_core::display_escape::escape_line;
use hlctrl_core::git::GitRepo;

/// Run the prune: plan from the clone's `changes/`, write `list` if given,
/// and land the removal when `apply`.
///
/// # Errors
///
/// A refused selector ([`prune::PruneError`], kept as the error's source), an
/// unwritable `--list` file, and the landing's [`hlctrl_core::HlError`].
pub async fn run(
    cfg: &Config,
    args: &SelectorArgs,
    list: Option<&Path>,
    apply: bool,
) -> anyhow::Result<PruneReport> {
    let selectors = Selectors::new(args)?;
    let mut report = prune::plan(cfg, &selectors)?;
    if let Some(path) = list {
        let mut text = String::new();
        for p in &report.selected_paths {
            text.push_str(p);
            text.push('\n');
        }
        std::fs::write(path, text)
            .with_context(|| format!("failed to write --list {}", path.display()))?;
    }
    if apply {
        let git = GitRepo::new(&cfg.state_root);
        prune::land(&git, &cfg.changelog_branch, &mut report).await?;
    }
    Ok(report)
}

/// The table: one row per `<area>.<op>` with its selected and kept counts,
/// the totals, the sample, and what landed (or that it was a dry run).
pub fn render(report: &PruneReport) -> String {
    let mut out = String::new();
    let ops: BTreeSet<&String> = report
        .selected_by_op
        .keys()
        .chain(report.kept_by_op.keys())
        .collect();
    let width = ops.iter().map(|o| o.len()).max().unwrap_or(0).max(2);
    let _ = writeln!(out, "{:<width$}  {:>8}  {:>8}", "op", "selected", "kept");
    for op in ops {
        let _ = writeln!(
            out,
            "{:<width$}  {:>8}  {:>8}",
            op,
            report.selected_by_op.get(op).copied().unwrap_or(0),
            report.kept_by_op.get(op).copied().unwrap_or(0)
        );
    }
    let _ = writeln!(
        out,
        "\n{} entries scanned: {} auto entries selected, {} kept ({} rescued by --keep-*), \
         {} manual or unparseable never touched ({} unparseable).",
        report.scanned,
        report.selected,
        report.kept,
        report.rescued,
        report.ineligible,
        report.unparseable
    );
    if !report.sample.is_empty() {
        let _ = writeln!(
            out,
            "\nSample of selected entries ({} of {}):",
            report.sample.len(),
            report.selected
        );
        for s in &report.sample {
            let _ = writeln!(
                out,
                "  {} {} {}",
                escape_line(&s.date),
                escape_line(&s.op),
                escape_line(&s.summary)
            );
        }
    }
    out.push('\n');
    match (&report.applied, report.dry_run) {
        (_, true) => out.push_str(
            "Dry run: nothing was removed. Pass --apply to remove the selected entries.\n",
        ),
        (None, false) => out.push_str("Nothing selected: no commit was made.\n"),
        (Some(a), false) => {
            let commit = a.commit.as_deref().unwrap_or("(not read back)");
            if a.removed == 0 {
                let _ = writeln!(
                    out,
                    "Every selected entry was already gone from the remote ({} skipped): no commit was made.",
                    a.skipped
                );
            } else {
                let _ = writeln!(
                    out,
                    "Removed {} entries in commit {commit} ({} already gone, skipped). \
                     `git revert` of that commit restores them.",
                    a.removed, a.skipped
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::changelog::prune::{PruneApplied, PruneSample};
    use std::collections::BTreeMap;

    fn report() -> PruneReport {
        PruneReport {
            dry_run: true,
            scanned: 7,
            ineligible: 3,
            unparseable: 1,
            selected: 2,
            kept: 2,
            rescued: 1,
            selected_by_op: BTreeMap::from([("docker.exec".into(), 2)]),
            kept_by_op: BTreeMap::from([("docker.exec".into(), 1), ("docker.up".into(), 1)]),
            sample: vec![PruneSample {
                file: "changes/a.md".into(),
                date: "2026-11-01".into(),
                op: "docker.exec".into(),
                summary: "poll \u{1b}]0;x\u{7}".into(),
            }],
            applied: None,
            selected_paths: vec!["changes/a.md".into(), "changes/b.md".into()],
        }
    }

    #[test]
    fn the_table_counts_per_op_and_escapes_the_sample() {
        let t = render(&report());
        assert!(t.starts_with("op           selected      kept\n"), "{t}");
        assert!(t.contains("docker.exec         2         1\n"), "{t}");
        assert!(t.contains("docker.up           0         1\n"), "{t}");
        assert!(t.contains("7 entries scanned: 2 auto entries selected, 2 kept (1 rescued"));
        assert!(
            !t.contains('\u{1b}'),
            "a control character reached the terminal: {t:?}"
        );
        assert!(t.contains("Dry run: nothing was removed."), "{t}");
    }

    #[test]
    fn the_table_says_what_landed() {
        let mut r = report();
        r.dry_run = false;
        assert!(render(&r).contains("Nothing selected: no commit was made."));
        r.applied = Some(PruneApplied {
            removed: 2,
            skipped: 0,
            commit: Some("abc123".into()),
        });
        assert!(render(&r).contains("Removed 2 entries in commit abc123"));
        r.applied = Some(PruneApplied {
            removed: 0,
            skipped: 2,
            commit: None,
        });
        assert!(render(&r).contains("already gone from the remote (2 skipped)"));
    }
}
