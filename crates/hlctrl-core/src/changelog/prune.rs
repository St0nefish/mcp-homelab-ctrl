//! `hlctrl changelog prune`: the bulk removal of auto-written changelog
//! entries, for the owner (admin) only.
//!
//! The command is CLI-only by design. No MCP tool reaches it, so no agent
//! session and no grant can delete changelog history, and the server never
//! deletes an entry itself. It runs on the CLI's own state clone, like the
//! other changelog commands.
//!
//! **What may be removed.** Only an *auto entry*: one whose tags are exactly
//! `[area, op]` for a pair an automatic writer produces
//! ([`AUTO_OPS`](super::AUTO_OPS)) and which names no issue. Every other
//! entry is treated as manual and is never selected, whatever the selectors
//! say. A hand-written entry tagged exactly like an auto entry cannot be told
//! from one, so the dry run's list is what the admin reviews.
//!
//! **What is removed.** An auto entry is selected when any selector matches
//! it ([`Selectors`]), unless a keep pattern rescues it. [`plan`] reads the
//! clone's `changes/` once and decides every entry ([`PruneReport`]); [`land`]
//! removes the selected files in one commit through
//! [`GitRepo::land_tool_commit`] (area [`ToolArea::Changelog`] only, built on
//! the fetched tip, never forced). Git history keeps every removed file, so a
//! `git revert` of the commit restores them; the objects stay in `.git`.

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use jiff::civil::Date;
use regex::Regex;
use serde::Serialize;

use super::{CHANGES_DIR, ChangelogEntry, MAX_PUSH_RETRIES, frontmatter, is_auto_op, is_routine};
use crate::config::Config;
use crate::error::{HlError, Result};
use crate::git::{GitRepo, StagedChange, ToolArea};

/// How many selected entries a [`PruneReport`] carries as its sample.
pub const SAMPLE_LEN: usize = 15;

/// A selector the command refused, naming the flag it came from.
#[derive(Debug, thiserror::Error)]
pub enum PruneError {
    /// No selector was given: the command removes nothing by default.
    #[error(
        "name at least one selector (--op, --routine-ops, --title-matches, --body-matches, \
         --before)"
    )]
    NoSelector,
    /// A pattern that is not a valid regular expression.
    #[error("{flag}: invalid regular expression")]
    BadPattern {
        /// The flag, as `--title-matches`.
        flag: &'static str,
        #[source]
        source: regex::Error,
    },
    /// An `--op` that names no automatic writer's op.
    #[error(
        "--op {value}: not an op the automatic writers record (expected <area>.<op>, as \
         docker.exec or zfs.snapshot.create)"
    )]
    UnknownOp {
        /// The value given.
        value: String,
    },
    /// A `--before` that is not a `YYYY-MM-DD` date.
    #[error("--before {value}: not a YYYY-MM-DD date")]
    BadDate {
        /// The value given.
        value: String,
        #[source]
        source: jiff::Error,
    },
}

/// The selectors as the command line gives them, before they are checked.
#[derive(Debug, Clone, Default)]
pub struct SelectorArgs {
    /// `--op <area>.<op>` (repeatable): entries of these ops.
    pub ops: Vec<String>,
    /// `--routine-ops`: entries of the routine ops
    /// ([`ROUTINE_OPS`](super::ROUTINE_OPS)).
    pub routine_ops: bool,
    /// `--title-matches <regex>`: entries whose summary matches.
    pub title_matches: Option<String>,
    /// `--body-matches <regex>`: entries whose body matches.
    pub body_matches: Option<String>,
    /// `--before <YYYY-MM-DD>`: entries dated strictly before.
    pub before: Option<String>,
    /// `--keep-title <regex>`: rescue a selected entry whose summary matches.
    pub keep_title: Option<String>,
    /// `--keep-body <regex>`: rescue a selected entry whose body matches.
    pub keep_body: Option<String>,
}

/// Checked selectors: an auto entry is selected when any of them matches,
/// and kept anyway when a keep pattern matches.
///
/// Patterns match the summary and the body as the entry has them, nothing
/// trimmed; an entry with no body matches no body pattern.
#[derive(Debug)]
pub struct Selectors {
    ops: HashSet<(String, String)>,
    routine_ops: bool,
    title: Option<Regex>,
    body: Option<Regex>,
    before: Option<Date>,
    keep_title: Option<Regex>,
    keep_body: Option<Regex>,
}

fn pattern(
    flag: &'static str,
    value: Option<&str>,
) -> std::result::Result<Option<Regex>, PruneError> {
    value
        .map(|v| Regex::new(v).map_err(|source| PruneError::BadPattern { flag, source }))
        .transpose()
}

impl Selectors {
    /// Check `args`.
    ///
    /// # Errors
    ///
    /// [`PruneError::NoSelector`] when no selector is given (a keep pattern
    /// alone selects nothing), and the flag's own error for a bad value.
    pub fn new(args: &SelectorArgs) -> std::result::Result<Self, PruneError> {
        let mut ops = HashSet::new();
        for value in &args.ops {
            match value.split_once('.') {
                Some((area, op)) if is_auto_op(area, op) => {
                    ops.insert((area.to_string(), op.to_string()));
                }
                _ => {
                    return Err(PruneError::UnknownOp {
                        value: value.clone(),
                    });
                }
            }
        }
        let before = args
            .before
            .as_deref()
            .map(|v| {
                v.parse::<Date>().map_err(|source| PruneError::BadDate {
                    value: v.to_string(),
                    source,
                })
            })
            .transpose()?;
        let s = Self {
            ops,
            routine_ops: args.routine_ops,
            title: pattern("--title-matches", args.title_matches.as_deref())?,
            body: pattern("--body-matches", args.body_matches.as_deref())?,
            before,
            keep_title: pattern("--keep-title", args.keep_title.as_deref())?,
            keep_body: pattern("--keep-body", args.keep_body.as_deref())?,
        };
        if s.ops.is_empty()
            && !s.routine_ops
            && s.title.is_none()
            && s.body.is_none()
            && s.before.is_none()
        {
            return Err(PruneError::NoSelector);
        }
        Ok(s)
    }

    /// What becomes of `entry`.
    pub fn decide(&self, entry: &ChangelogEntry) -> Verdict {
        let Some((area, op)) = auto_tags(entry) else {
            return Verdict::Ineligible;
        };
        let body = entry.body.as_deref();
        let matches_body = |re: &Option<Regex>| {
            re.as_ref()
                .is_some_and(|r| body.is_some_and(|b| r.is_match(b)))
        };
        let matches_title =
            |re: &Option<Regex>| re.as_ref().is_some_and(|r| r.is_match(&entry.summary));
        let selected = self.ops.contains(&(area.to_string(), op.to_string()))
            || (self.routine_ops && is_routine(area, op))
            || matches_title(&self.title)
            || matches_body(&self.body)
            || self
                .before
                .is_some_and(|before| entry.date.parse::<Date>().is_ok_and(|date| date < before));
        if !selected {
            Verdict::Kept
        } else if matches_title(&self.keep_title) || matches_body(&self.keep_body) {
            Verdict::Rescued
        } else {
            Verdict::Selected
        }
    }
}

/// The `(area, op)` of an auto entry: exactly two tags naming an op an
/// automatic writer produces ([`is_auto_op`]), and no issue. `None` for every
/// other entry, which is a manual one.
pub fn auto_tags(entry: &ChangelogEntry) -> Option<(&str, &str)> {
    match entry.tags.as_slice() {
        [area, op] if entry.issues.is_empty() && is_auto_op(area, op) => Some((area, op)),
        _ => None,
    }
}

/// What [`Selectors::decide`] makes of one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Not an auto entry: never removed.
    Ineligible,
    /// An auto entry no selector matched.
    Kept,
    /// An auto entry a selector matched and a keep pattern rescued.
    Rescued,
    /// An auto entry to remove.
    Selected,
}

/// One selected entry, for the sample a dry run shows.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PruneSample {
    /// `changes/<file>`.
    pub file: String,
    pub date: String,
    /// `<area>.<op>`.
    pub op: String,
    /// The entry's summary, as written (untrusted text: escape it to print).
    pub summary: String,
}

/// What the prune decided, and with `--apply` what it landed.
///
/// The JSON form (`hlctrl changelog prune -o json`) carries every field but
/// the path list ([`selected_paths`](Self::selected_paths)), which can run to
/// thousands of lines: `--list <file>` writes it instead.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PruneReport {
    /// True unless `--apply` was given.
    pub dry_run: bool,
    /// Files read from `changes/` (`README.md` aside).
    pub scanned: usize,
    /// Manual entries, never removed (unreadable or unparseable files
    /// included).
    pub ineligible: usize,
    /// Files that could not be read or parsed (counted in `ineligible` too).
    pub unparseable: usize,
    /// Auto entries selected for removal.
    pub selected: usize,
    /// Auto entries left in place: no selector matched, or a keep pattern
    /// rescued them.
    pub kept: usize,
    /// The part of `kept` a keep pattern rescued.
    pub rescued: usize,
    /// Selected auto entries per `<area>.<op>`.
    pub selected_by_op: BTreeMap<String, usize>,
    /// Kept auto entries per `<area>.<op>` (rescued ones included).
    pub kept_by_op: BTreeMap<String, usize>,
    /// At most [`SAMPLE_LEN`] selected entries, oldest file first.
    pub sample: Vec<PruneSample>,
    /// With `--apply`: what landed. `None` on a dry run, and when nothing was
    /// selected (no commit is made).
    pub applied: Option<PruneApplied>,
    /// Every selected entry as `changes/<file>`, in filename order.
    #[serde(skip)]
    pub selected_paths: Vec<String>,
}

/// The commit `--apply` landed.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PruneApplied {
    /// Files the commit removed.
    pub removed: usize,
    /// Selected files the fetched tip no longer had: skipped, not an error.
    pub skipped: usize,
    /// The commit, when it could be read back after the push; `None` when
    /// every selected file was already gone and nothing landed.
    pub commit: Option<String>,
}

/// Read every entry in the clone's `changes/` once and decide each with
/// `selectors`. Writes nothing.
///
/// # Errors
///
/// An I/O error listing `changes/`. A file that cannot be read or parsed is
/// counted as unparseable (and ineligible), not an error.
pub fn plan(cfg: &Config, selectors: &Selectors) -> Result<PruneReport> {
    let dir = cfg.changes_dir();
    let mut names: Vec<String> = if dir.is_dir() {
        dir.read_dir()?
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".md") && n != "README.md")
            .collect()
    } else {
        Vec::new()
    };
    names.sort();

    let mut report = PruneReport {
        dry_run: true,
        scanned: names.len(),
        ineligible: 0,
        unparseable: 0,
        selected: 0,
        kept: 0,
        rescued: 0,
        selected_by_op: BTreeMap::new(),
        kept_by_op: BTreeMap::new(),
        sample: Vec::new(),
        applied: None,
        selected_paths: Vec::new(),
    };
    for name in names {
        let Some(entry) = read_entry(&dir.join(&name)) else {
            report.unparseable += 1;
            report.ineligible += 1;
            continue;
        };
        let verdict = selectors.decide(&entry);
        let op = auto_tags(&entry).map(|(area, op)| format!("{area}.{op}"));
        match (verdict, op) {
            (Verdict::Selected, Some(op)) => {
                report.selected += 1;
                *report.selected_by_op.entry(op.clone()).or_default() += 1;
                let file = format!("{CHANGES_DIR}/{name}");
                if report.sample.len() < SAMPLE_LEN {
                    report.sample.push(PruneSample {
                        file: file.clone(),
                        date: entry.date.clone(),
                        op,
                        summary: entry.summary.clone(),
                    });
                }
                report.selected_paths.push(file);
            }
            (Verdict::Kept | Verdict::Rescued, Some(op)) => {
                report.kept += 1;
                if verdict == Verdict::Rescued {
                    report.rescued += 1;
                }
                *report.kept_by_op.entry(op).or_default() += 1;
            }
            _ => report.ineligible += 1,
        }
    }
    Ok(report)
}

fn read_entry(path: &Path) -> Option<ChangelogEntry> {
    let content = std::fs::read_to_string(path).ok()?;
    frontmatter::parse(&content).ok()
}

/// The removals one landing attempt stages: each selected file the tip still
/// has (`listing` holds the tip's `changes/` names). Entries are written once
/// under a unique name and never edited, so the name is the re-check: one
/// that landed since the plan was read is not in `selected` and survives,
/// and one already gone is skipped.
pub fn plan_removals(selected: &HashSet<&str>, listing: &[String]) -> Vec<StagedChange> {
    listing
        .iter()
        .filter(|name| selected.contains(name.as_str()))
        .map(|name| StagedChange::Remove {
            path: format!("{CHANGES_DIR}/{name}"),
        })
        .collect()
}

/// Remove `report`'s selected entries from the changelog branch of the
/// remote in one commit, `changelog: prune N auto entries`, and record the
/// outcome in `report.applied`. Nothing selected lands nothing.
///
/// # Errors
///
/// The landing's: [`HlError::Git`] for a failed fetch or push (retries
/// exhausted), [`HlError::WriteRefused`] should the write guard refuse the
/// diff, [`HlError::Schema`] for a pre-receive rejection.
pub async fn land(git: &GitRepo, branch: &str, report: &mut PruneReport) -> Result<()> {
    land_with(git, branch, report, MAX_PUSH_RETRIES, || {}).await
}

/// [`land`], calling `before_attempt` at the start of each attempt's plan
/// (a test pushes a concurrent entry from it).
async fn land_with(
    git: &GitRepo,
    branch: &str,
    report: &mut PruneReport,
    max_attempts: u32,
    mut before_attempt: impl FnMut(),
) -> Result<()> {
    report.dry_run = false;
    if report.selected_paths.is_empty() {
        return Ok(());
    }
    let selected: HashSet<&str> = report
        .selected_paths
        .iter()
        .filter_map(|p| p.strip_prefix(CHANGES_DIR)?.strip_prefix('/'))
        .collect();
    let message = format!("changelog: prune {} auto entries", selected.len());
    // Set by the plan when no selected file is left on the tip: the landing
    // stops there, and nothing is committed.
    let nothing_left = Cell::new(false);
    let landed = git
        .land_tool_commit(
            branch,
            &[ToolArea::Changelog],
            &message,
            max_attempts,
            Some(CHANGES_DIR),
            |tip| {
                before_attempt();
                let removals = plan_removals(&selected, tip.listing);
                if removals.is_empty() {
                    nothing_left.set(true);
                    return Err(HlError::NotFound {
                        data: Default::default(),
                        message: "no selected entry is left on the tip".to_string(),
                    });
                }
                nothing_left.set(false);
                let removed = removals.len();
                Ok((removals, (removed, tip.tip.to_string())))
            },
        )
        .await;
    let (removed, parent) = match landed {
        Ok(v) => v,
        Err(_) if nothing_left.get() => {
            report.applied = Some(PruneApplied {
                removed: 0,
                skipped: selected.len(),
                commit: None,
            });
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    // The push moved `origin/<branch>` to the new commit; read it back, and
    // report it only when its parent is the tip this commit was built on.
    let commit = match (
        git.rev_parse(&format!("origin/{branch}")).await,
        git.rev_parse(&format!("origin/{branch}^")).await,
    ) {
        (Ok(c), Ok(p)) if p == parent => Some(c),
        _ => None,
    };
    report.applied = Some(PruneApplied {
        removed,
        skipped: selected.len() - removed,
        commit,
    });
    Ok(())
}

#[cfg(test)]
mod tests;
