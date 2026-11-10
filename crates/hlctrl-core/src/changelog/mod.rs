//! Changelog module — file-per-entry change log for homelab-ctrl.
//!
//! Entries live in `<state_root>/changes/` as Markdown files with YAML
//! frontmatter, in the format defined by `frontmatter`.
//!
//! Landing is an **out-of-tree direct push** to the base branch (default:
//! `master`).  [`changelog_add`] composes the commit from git objects and a
//! scratch index — `hash-object` → `read-tree`/`update-index`/`write-tree` →
//! `commit-tree` → `push <commit>:refs/heads/<base>` — against a freshly
//! fetched `origin/<base>`.
//!
//! **The local checkout is never touched**: not HEAD, not `.git/index`, not a
//! working-tree file.  `state_root` is routinely the operator's own clone with
//! work in progress in it, so this path treats it as read-only and keeps its
//! scratch space — the rendered entry and the index it is staged through —
//! in a temp directory outside the repository.
//!
//! The consequence for a caller: when this returns, the entry is on the
//! **remote**.  It appears in the local checkout only once that clone next
//! pulls, so [`changelog_list`] and [`changelog_show`], which read the working
//! tree, will not report a just-added entry before then.
//!
//! A server-side pre-receive hook validates the Markdown; if it rejects the
//! push, `changelog_add` returns `HlError::Schema` without retry — there is
//! nothing local to clean up.  A non-fast-forward rejection means a concurrent
//! entry landed first: the commit is rebuilt against the new tip and re-pushed,
//! bounded to [`MAX_PUSH_RETRIES`] total attempts.

mod frontmatter;
pub mod mdfix;
mod slug;
pub mod validate;

pub use frontmatter::ChangelogEntry;

use std::collections::HashSet;

use chrono::Local;

use crate::config::Config;
use crate::error::{HlError, Result};
use crate::git::{GitRepo, PushFailureKind, classify_push_stderr};
use crate::inventory::Inventory;
use crate::types::{ChangelogAddResult, ChangelogEntrySummary, ChangelogListResult};

/// Maximum number of push attempts for the direct-push landing path.
/// Attempt 1: initial push.  Attempts 2-N: rebuilt-against-new-tip retries on
/// a non-fast-forward rejection.
const MAX_PUSH_RETRIES: u32 = 3;

/// Directory, relative to the repository root, that holds changelog entries.
const CHANGES_DIR: &str = "changes";

// ---------------------------------------------------------------------------
// Public filter / report types (defined here, not in types.rs)
// ---------------------------------------------------------------------------

/// Filter parameters for [`changelog_list`].
#[derive(Debug, Default, Clone)]
pub struct ChangelogFilter {
    /// Only entries whose `nodes` list contains this value.
    pub node: Option<String>,
    /// Only entries whose `tags` list contains this value.
    pub tag: Option<String>,
    /// Only entries whose `issues` list contains this number.
    pub issue: Option<u64>,
    /// Only entries with `date >= since` (lexicographic ISO-8601 compare).
    pub since: Option<String>,
    /// Only entries whose summary contains this substring (case-insensitive).
    pub match_text: Option<String>,
    /// Cap the result list to at most this many entries.
    pub limit: Option<usize>,
}

/// Result of [`changelog_validate`].
#[derive(Debug)]
pub struct ValidateReport {
    /// Number of entries checked.
    pub checked: usize,
    /// Human-readable error strings (with filename) for failing entries.
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------------------
// changelog_add
// ---------------------------------------------------------------------------

/// Parameters for [`changelog_add`].
pub struct ChangelogAddParams {
    pub summary: String,
    pub nodes: Vec<String>,
    pub tags: Vec<String>,
    pub issues: Vec<u64>,
    pub body: Option<String>,
    /// Override the entry date (`YYYY-MM-DD`).  Defaults to today.
    pub date: Option<String>,
}

/// Write a new changelog entry and land it via an out-of-tree direct push to
/// the base branch.
///
/// # Flow
///
/// 1. Resolve date and timestamp; build and validate the entry.
/// 2. Render it, auto-fix the Markdown body, and confirm the fix left the
///    frontmatter alone.
/// 3. Write the rendered entry to scratch space **outside** the repository.
/// 4. Land it (see [`land_entry`]): fetch `origin/<base>`, derive the filename
///    from that tip's `changes/` listing, build the commit from objects and a
///    scratch index, and push it.
///
/// Returns `{ file, landed: true, via: "push" }`.  `file` is the path the entry
/// occupies **in the remote**, which is where it now is — see the module doc:
/// nothing was written into the local checkout, so the entry will not be on
/// disk here until this clone pulls.
///
/// # Errors
///
/// - **Pre-receive hook rejection** (markdown validation failure) →
///   `HlError::Schema` carrying the hook's message.  **No retry.**
/// - **Non-fast-forward, retries exhausted / any other push failure** →
///   `HlError::Git`.
///
/// In every failure case the local checkout is exactly as it was: the objects
/// written along the way are unreferenced and `git gc` reaps them.
///
/// # Locking
///
/// This function does not mutate the working tree, the index, or HEAD, so it
/// needs no exclusive guard to protect a concurrent *reader* of `state_root`.
/// It does run `git fetch`, which takes the repository's ref locks, so callers
/// that also run `git pull` on the same clone (the MCP's state webhook) should
/// keep serialising the two against each other.
pub async fn changelog_add(
    cfg: &Config,
    inv: &Inventory,
    git: &GitRepo,
    params: ChangelogAddParams,
) -> Result<ChangelogAddResult> {
    let ChangelogAddParams {
        summary,
        nodes,
        tags,
        issues,
        body,
        date,
    } = params;
    let summary = summary.as_str();

    // Step 1: resolve date and timestamp.
    let now = Local::now();
    let date_str = date.unwrap_or_else(|| now.format("%Y-%m-%d").to_string());
    let hms = now.format("%H%M%S").to_string();

    // Step 2: build and validate the entry.
    let entry = ChangelogEntry {
        date: date_str.clone(),
        summary: summary.to_string(),
        nodes,
        tags,
        issues,
        body,
    };
    validate::validate_entry(&entry, inv)?;

    // Step 3: normalise the rendered entry before anything derives from it.
    //
    // `validate_entry` above is the hard gate on frontmatter *values*; this is
    // the other axis — markdown body formatting, which is auto-fixable and so
    // gets fixed rather than rejected.  It must run before `entropy_suffix`,
    // which hashes the content into the filename: fixing afterwards would leave
    // the name deriving from bytes that were never written.
    let rendered = frontmatter::render(&entry);
    let fixed = mdfix::fix(&rendered)?;
    let content = fixed.content;

    // Guard: auto-fix is allowed to reformat the body, never to touch
    // frontmatter.  Re-parse and compare field-by-field.  Today rumdl cannot
    // rewrite frontmatter (MD072, the only rule that would, is off by default),
    // so this should be unreachable — which is exactly why it is cheap
    // insurance against a future rumdl bump silently rewriting the corpus.
    let reparsed = frontmatter::parse(&content)?;
    if reparsed.date != entry.date
        || reparsed.summary != entry.summary
        || reparsed.nodes != entry.nodes
        || reparsed.tags != entry.tags
        || reparsed.issues != entry.issues
    {
        return Err(HlError::Schema {
            field: "frontmatter".to_string(),
            message: format!(
                "markdown auto-fix altered frontmatter (rules: {}); refusing to write",
                if fixed.rules_applied.is_empty() {
                    "none".to_string()
                } else {
                    fixed.rules_applied.join(", ")
                }
            ),
        });
    }

    // Step 4: stage the entry in scratch space OUTSIDE the repository.
    //
    // The rendered entry is never written into the working tree, and the index
    // it is staged through is never `.git/index`.  Both live under `scratch`,
    // which is removed when it drops — on the error paths as much as on
    // success.
    let scratch = tempfile::Builder::new()
        .prefix("hlctrl-changelog-")
        .tempdir()?;
    let entry_path = scratch.path().join("entry.md");
    let index_path = scratch.path().join("index");
    std::fs::write(&entry_path, &content)?;

    // Step 5: build the commit against origin/<base> and push it.
    let slug = slug::derive_slug(summary);
    let entropy = slug::entropy_suffix(&content);
    let pending = PendingEntry {
        body: &entry_path,
        index: &index_path,
        date: &date_str,
        hms: &hms,
        slug: &slug,
        entropy: &entropy,
        summary,
    };
    let filename = land_entry(git, &cfg.changelog_branch, &pending, MAX_PUSH_RETRIES).await?;

    Ok(ChangelogAddResult {
        file: format!("{CHANGES_DIR}/{filename}"),
        landed: true,
        via: "push".to_string(),
        pr_number: None,
        url: None,
        rules_applied: fixed.rules_applied,
    })
}

/// An entry that has been rendered and is waiting to be committed.
///
/// `body` and `index` are both paths into scratch space outside the
/// repository; the landing path opens no other files.
struct PendingEntry<'a> {
    /// The rendered entry's bytes, on disk outside the repository.
    body: &'a std::path::Path,
    /// Scratch index to stage through, so `.git/index` is never opened.
    index: &'a std::path::Path,
    date: &'a str,
    hms: &'a str,
    slug: &'a str,
    entropy: &'a str,
    summary: &'a str,
}

/// Build the entry's commit out of tree and push it to `branch`, rebuilding
/// against the new tip on each non-fast-forward rejection.
///
/// Returns the filename the entry landed under.
///
/// Nothing here reads or writes HEAD, the index, or a working-tree file.  The
/// only local state that changes is the object database (gaining unreferenced
/// objects, which `git gc` reaps) and the remote-tracking refs that `git fetch`
/// updates.
async fn land_entry(
    git: &GitRepo,
    branch: &str,
    entry: &PendingEntry<'_>,
    max_attempts: u32,
) -> Result<String> {
    // The blob's bytes do not depend on the branch tip, so it is written once
    // and reused across retries.
    let blob = git.hash_object(entry.body).await?;

    let mut last_err: Option<HlError> = None;

    for attempt in 0..max_attempts {
        // Re-read the remote tip on every attempt.  On a retry that is the
        // entire point: the commit gets rebuilt against the tip that rejected
        // it, so the entry lands *beside* the concurrent writer's entry.
        git.fetch(branch).await?;
        let tip = git.rev_parse(&format!("origin/{branch}")).await?;

        // Derive the filename from the tip's `changes/` listing rather than
        // from the working tree, so it reflects what the remote actually has.
        // Re-deriving on each attempt is a correctness requirement, not
        // housekeeping: `update-index --add` *replaces* a path already in the
        // tree, so reusing a name that appeared on the remote since the last
        // attempt would silently drop the other writer's entry.
        let existing: HashSet<String> = git
            .ls_tree_names(&tip, CHANGES_DIR)
            .await?
            .into_iter()
            .collect();
        let filename =
            slug::unique_filename(entry.date, entry.hms, entry.slug, entry.entropy, &existing);

        let path = format!("{CHANGES_DIR}/{filename}");
        git.read_tree_into(entry.index, &tip).await?;
        git.update_index_cacheinfo(entry.index, &blob, &path)
            .await?;
        let tree = git.write_tree_from(entry.index).await?;
        let message = format!("changelog: {}", entry.summary);
        let commit = git.commit_tree(&tree, &tip, &message).await?;

        match git.push_commit_to_branch(&commit, branch).await {
            Ok(()) => return Ok(filename),

            Err(HlError::Git(ref msg)) => match classify_push_stderr(msg) {
                PushFailureKind::HookRejected => {
                    // A permanent server-side decision.  Nothing local was
                    // modified, so there is nothing to roll back.
                    return Err(HlError::Schema {
                        field: "pre-receive".to_string(),
                        message: format!("server pre-receive hook rejected the push: {msg}"),
                    });
                }

                PushFailureKind::NonFastForward if attempt + 1 < max_attempts => {
                    // A concurrent push landed first — loop and rebuild.
                    last_err = Some(HlError::Git(msg.clone()));
                }

                _ => {
                    // Either an `Other` error, or NFF with retries exhausted.
                    last_err = Some(HlError::Git(msg.clone()));
                    break;
                }
            },

            Err(other) => {
                last_err = Some(other);
                break;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| HlError::Git("push failed (unknown reason)".to_string())))
}

// ---------------------------------------------------------------------------
// log_change
// ---------------------------------------------------------------------------

/// Whether a tool's change is written to the changelog: a tool's
/// `changelog: false` (`--no-changelog` on the CLI) suppresses the entry for
/// one call, for a change too small to record (a comment, a doc line) or one
/// the caller records itself in a single summary entry. The `reason` is still
/// required where the policy requires it, and still names the lock holder and
/// the audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryMode {
    /// Write an entry when a reason was given.
    #[default]
    Write,
    /// Write no entry; the outcome is `{"logged": false, "reason": "suppressed"}`.
    Suppress,
}

impl EntryMode {
    /// The mode a tool's `changelog` flag asks for.
    pub fn from_flag(changelog: bool) -> Self {
        if changelog {
            Self::Write
        } else {
            Self::Suppress
        }
    }
}

/// What [`log_change`] records: named fields, because four adjacent string
/// arguments are easy to swap without the compiler noticing.
#[derive(Debug, Clone, Copy)]
pub struct ChangeRecord<'a> {
    /// The area tag (`files`, `zfs`, `docker`).
    pub area: &'a str,
    /// The operation tag (`file.edit`, `snapshot.create`).
    pub op: &'a str,
    /// The inventory node the change was made on.
    pub node: &'a str,
    /// What changed: a file path, a dataset or snapshot name, or for an exec
    /// the container and the program it ran (argv[0] only,
    /// `node_ops::exec_changelog_subject`).
    pub subject: &'a str,
}

/// Record a change to `subject` (a file path, a dataset) on `node` in the
/// changelog under the `area` and `op` tags, when a reason was given: the
/// entry both ingress paths write for a tool's `reason`.
///
/// Returns `{"logged": true, "file"}`; `{"logged": false, "reason":
/// "suppressed"}` when `mode` is [`EntryMode::Suppress`]; `{"logged": false,
/// "reason": "no reason"}` for a missing or blank reason; `{"logged": false,
/// "error"}` when the entry could not be written. **Never fails the change it records**: the
/// change already happened, and reporting a failure would invite a retry that
/// changes twice.
///
/// `guard` is the lock serialising this clone's `git pull` against the
/// changelog push (see [`changelog_add`]); a caller with no concurrent pull
/// passes a fresh one. The inventory is loaded under it, so an entry is
/// validated against the nodes the clone currently lists.
pub async fn log_change(
    cfg: &Config,
    git: &GitRepo,
    guard: &tokio::sync::RwLock<()>,
    change: ChangeRecord<'_>,
    reason: Option<&str>,
    mode: EntryMode,
) -> serde_json::Value {
    let ChangeRecord {
        area,
        op,
        node,
        subject,
    } = change;
    record_reason(
        cfg,
        git,
        guard,
        reason,
        mode,
        node,
        [area, op],
        Some(format!("`{subject}`")),
    )
    .await
}

/// Record a `docker compose` operation `op` (`up`, `pull`, `rm`) on `node` in
/// the changelog under the tags `docker` and `op`, when a reason was given:
/// the entry both ingress paths write for a compose call's `reason`. The
/// summary is the reason; there is no body.
///
/// Same return shape and guarantee as [`log_change`]: **never fails the
/// operation it records**. The caller invokes it only after the operation
/// succeeded.
pub async fn log_compose(
    cfg: &Config,
    git: &GitRepo,
    guard: &tokio::sync::RwLock<()>,
    node: &str,
    op: &str,
    reason: Option<&str>,
    mode: EntryMode,
) -> serde_json::Value {
    record_reason(cfg, git, guard, reason, mode, node, ["docker", op], None).await
}

/// The entry both [`log_change`] and [`log_compose`] write: `reason` as the
/// summary, one node, the given tags. Nothing under [`EntryMode::Suppress`].
#[allow(
    clippy::too_many_arguments,
    reason = "the two entry points pass their parts through unchanged"
)]
async fn record_reason(
    cfg: &Config,
    git: &GitRepo,
    guard: &tokio::sync::RwLock<()>,
    reason: Option<&str>,
    mode: EntryMode,
    node: &str,
    tags: [&str; 2],
    body: Option<String>,
) -> serde_json::Value {
    use serde_json::json;

    if mode == EntryMode::Suppress {
        return json!({"logged": false, "reason": "suppressed"});
    }
    let Some(reason) = reason.filter(|r| !r.trim().is_empty()) else {
        return json!({"logged": false, "reason": "no reason"});
    };
    let _guard = guard.write().await;
    let inv = match Inventory::load(&cfg.inventory_path()) {
        Ok(i) => i,
        Err(e) => return json!({"logged": false, "error": e.to_string()}),
    };
    let params = ChangelogAddParams {
        summary: reason.to_string(),
        nodes: vec![node.to_string()],
        tags: tags.map(str::to_string).to_vec(),
        issues: vec![],
        body,
        date: None,
    };
    match changelog_add(cfg, &inv, git, params).await {
        Ok(r) => json!({"logged": true, "file": r.file}),
        Err(e) => {
            tracing::warn!("changelog: add failed: {e}");
            json!({"logged": false, "error": e.to_string()})
        }
    }
}

/// The one entry of a project lifecycle call (`homelab_project_*`,
/// `hlctrl project-*`): written whatever the outcome and even without a
/// `reason` (a teardown is always recorded), tags `[project, <op>]`, summary
/// `<op> <project> on <node>: <outcome>` (with the reason when given), and
/// a body holding the run id, the steps as a table and what is left for the
/// owner. The sub-steps write none of their own. `EntryMode::Suppress`
/// writes nothing. Same guarantee as [`log_change`]: never fails the call.
pub async fn log_lifecycle(
    cfg: &Config,
    git: &GitRepo,
    guard: &tokio::sync::RwLock<()>,
    journal: &crate::lifecycle::Journal,
    reason: Option<&str>,
    mode: EntryMode,
) -> serde_json::Value {
    use serde_json::json;
    if mode == EntryMode::Suppress {
        return json!({"logged": false, "reason": "suppressed"});
    }
    let _guard = guard.write().await;
    let inv = match Inventory::load(&cfg.inventory_path()) {
        Ok(i) => i,
        Err(e) => return json!({"logged": false, "error": e.to_string()}),
    };
    let params = lifecycle_entry(journal, reason);
    match changelog_add(cfg, &inv, git, params).await {
        Ok(r) => json!({"logged": true, "file": r.file}),
        Err(e) => {
            tracing::warn!("changelog: add failed: {e}");
            json!({"logged": false, "error": e.to_string()})
        }
    }
}

/// The entry [`log_lifecycle`] writes for `journal`.
pub fn lifecycle_entry(
    journal: &crate::lifecycle::Journal,
    reason: Option<&str>,
) -> ChangelogAddParams {
    let op = journal.lifecycle.op();
    let outcome = serde_json::to_value(journal.outcome)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let mut summary = format!("{op} {} on {}: {outcome}", journal.project, journal.node);
    if let Some(r) = reason.filter(|r| !r.trim().is_empty()) {
        summary = format!("{summary} ({})", r.trim());
    }
    let mut body = format!(
        "Run `{}`.\n\n| # | step | status |\n|---|---|---|\n",
        journal.run_id
    );
    for (i, st) in journal.steps.iter().enumerate() {
        let status = serde_json::to_value(st.status)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        body.push_str(&format!(
            "| {} | {} | {status} |\n",
            i + 1,
            st.action.replace('|', "\\|")
        ));
    }
    if !journal.left_for_you.is_empty() {
        body.push_str("\nLeft for you:\n\n");
        for l in &journal.left_for_you {
            body.push_str(&format!("- {} ({}): {}\n", l.kind, l.where_, l.what));
        }
    }
    ChangelogAddParams {
        summary,
        nodes: vec![journal.node.clone()],
        tags: vec!["project".to_string(), op.to_string()],
        issues: vec![],
        body: Some(body),
        date: None,
    }
}

// ---------------------------------------------------------------------------
// changelog_list
// ---------------------------------------------------------------------------

/// List changelog entries with optional filtering, sorted newest-first.
///
/// Sort key: `(date, filename)` descending — matches the shell's `sort -t$TAB
/// -k1,1r -k2,2r` on `(date, filepath)`.
pub fn changelog_list(cfg: &Config, filter: &ChangelogFilter) -> Result<ChangelogListResult> {
    let changes_dir = cfg.changes_dir();

    // Enumerate all *.md files excluding README.md.
    let mut files: Vec<std::path::PathBuf> = if changes_dir.is_dir() {
        changes_dir
            .read_dir()?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|e| e.to_str()) == Some("md")
                    && p.file_name().and_then(|n| n.to_str()) != Some("README.md")
            })
            .collect()
    } else {
        vec![]
    };

    // Sort files by filename for stable ordering before we apply the final sort.
    files.sort();

    let mut summaries: Vec<(String, String, ChangelogEntrySummary)> = Vec::new();

    for path in &files {
        let filename = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };

        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        let entry = match frontmatter::parse(&content) {
            Ok(e) => e,
            Err(_) => continue,
        };

        // Apply filters.
        if let Some(ref node) = filter.node
            && !entry.nodes.contains(node)
        {
            continue;
        }
        if let Some(ref tag) = filter.tag
            && !entry.tags.contains(tag)
        {
            continue;
        }
        if let Some(issue) = filter.issue
            && !entry.issues.contains(&issue)
        {
            continue;
        }
        if let Some(ref since) = filter.since
            && entry.date.as_str() < since.as_str()
        {
            // Lexicographic ISO-8601 compare is correct for YYYY-MM-DD strings.
            continue;
        }
        if let Some(ref match_text) = filter.match_text
            && !entry
                .summary
                .to_lowercase()
                .contains(&match_text.to_lowercase())
        {
            continue;
        }

        let file_key = format!("changes/{filename}");
        let sort_date = entry.date.clone();
        let sort_file = filename.clone();

        summaries.push((
            sort_date,
            sort_file,
            ChangelogEntrySummary {
                file: file_key,
                date: entry.date,
                summary: entry.summary,
                nodes: entry.nodes,
                tags: entry.tags,
                issues: entry.issues,
            },
        ));
    }

    // Sort newest-first by (date desc, filename desc).
    summaries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    // Apply limit.
    if let Some(limit) = filter.limit {
        summaries.truncate(limit);
    }

    let entries: Vec<ChangelogEntrySummary> = summaries.into_iter().map(|(_, _, s)| s).collect();
    let count = entries.len();

    Ok(ChangelogListResult { count, entries })
}

// ---------------------------------------------------------------------------
// changelog_show
// ---------------------------------------------------------------------------

/// Print the raw content of a single changelog entry.
///
/// Lookup logic:
/// 1. If `<changes_dir>/<arg>.md` exists (with or without `.md` suffix) → read it.
/// 2. Else: collect entries whose filename (sans `.md`) contains `<arg>` as a
///    substring.
///    - Exactly 1 match → read it.
///    - 0 matches → `HlError::NotFound`.
///    - >1 matches → `HlError::Ambiguous` with candidate filenames.
pub fn changelog_show(cfg: &Config, slug_or_substr: &str) -> Result<String> {
    let changes_dir = cfg.changes_dir();

    if !changes_dir.is_dir() {
        return Err(HlError::NotFound {
            data: Default::default(),
            message: format!("changes/ directory not found at {:?}", changes_dir),
        });
    }

    // Normalise: strip a trailing ".md" from the argument for comparison.
    let query = slug_or_substr.strip_suffix(".md").unwrap_or(slug_or_substr);

    // Security: reject queries containing path separators or ".." components
    // to prevent traversal outside changes_dir (finding 2.12).
    if query.contains('/') || query.contains('\\') || query.split('/').any(|c| c == "..") {
        return Err(HlError::InvalidInput {
            message: format!(
                "changelog query contains disallowed path characters: '{slug_or_substr}'"
            ),
        });
    }

    // Direct lookup first.
    let direct = changes_dir.join(format!("{query}.md"));
    if direct.is_file() {
        return Ok(std::fs::read_to_string(direct)?);
    }

    // Substring search.
    let mut matches: Vec<std::path::PathBuf> = changes_dir
        .read_dir()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("md")
                && p.file_name().and_then(|n| n.to_str()) != Some("README.md")
        })
        .filter(|p| {
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            stem.contains(query)
        })
        .collect();

    matches.sort();

    match matches.len() {
        0 => Err(HlError::NotFound {
            data: Default::default(),
            message: format!("no entry matching '{slug_or_substr}' in changes/"),
        }),
        1 => Ok(std::fs::read_to_string(&matches[0])?),
        _ => {
            let candidates: Vec<serde_json::Value> = matches
                .iter()
                .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(|s| s.into()))
                .collect();
            Err(HlError::Ambiguous {
                message: format!("'{slug_or_substr}' matches multiple entries"),
                candidates,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// changelog_validate
// ---------------------------------------------------------------------------

/// Parse and validate every entry in `changes/`.
///
/// Collects validation failures as human-readable strings (never returns `Err`
/// for individual entry validation failures — only for I/O errors).
pub fn changelog_validate(cfg: &Config, inv: &Inventory) -> Result<ValidateReport> {
    let changes_dir = cfg.changes_dir();

    let mut files: Vec<std::path::PathBuf> = if changes_dir.is_dir() {
        changes_dir
            .read_dir()?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|e| e.to_str()) == Some("md")
                    && p.file_name().and_then(|n| n.to_str()) != Some("README.md")
            })
            .collect()
    } else {
        vec![]
    };

    files.sort();

    let mut errors: Vec<String> = Vec::new();
    let mut checked = 0usize;

    for path in &files {
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<unknown>")
            .to_string();

        checked += 1;

        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{filename}: I/O error: {e}"));
                continue;
            }
        };

        let entry = match frontmatter::parse(&content) {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("{filename}: parse error: {e}"));
                continue;
            }
        };

        if let Err(e) = validate::validate_entry(&entry, inv) {
            errors.push(format!("{filename}: {e}"));
        }
    }

    Ok(ValidateReport { checked, errors })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::slug;
    use super::*;
    use tempfile::TempDir;

    // ── log_change ───────────────────────────────────────────────────────────

    const EDIT_RECORD: ChangeRecord<'static> = ChangeRecord {
        area: "files",
        op: "file.edit",
        node: "box4",
        subject: "/p",
    };

    #[tokio::test]
    async fn log_change_without_a_reason_logs_nothing_and_a_failure_does_not_raise() {
        let cfg = Config::with_state_root("/nonexistent");
        let git = GitRepo::new(&cfg.state_root);
        let guard = tokio::sync::RwLock::new(());
        for reason in [None, Some(""), Some("  \n")] {
            let v = log_change(&cfg, &git, &guard, EDIT_RECORD, reason, EntryMode::Write).await;
            assert_eq!(
                v,
                serde_json::json!({"logged": false, "reason": "no reason"})
            );
        }
        // A reason with nowhere to record it is reported, never an error.
        let v = log_change(
            &cfg,
            &git,
            &guard,
            EDIT_RECORD,
            Some("why"),
            EntryMode::Write,
        )
        .await;
        assert_eq!(v["logged"], false);
        assert!(v.get("error").is_some(), "{v}");
    }

    #[tokio::test]
    async fn log_compose_without_a_reason_logs_nothing_and_a_failure_does_not_raise() {
        let cfg = Config::with_state_root("/nonexistent");
        let git = GitRepo::new(&cfg.state_root);
        let guard = tokio::sync::RwLock::new(());
        for reason in [None, Some(""), Some("  \n")] {
            let v = log_compose(&cfg, &git, &guard, "box4", "pull", reason, EntryMode::Write).await;
            assert_eq!(
                v,
                serde_json::json!({"logged": false, "reason": "no reason"})
            );
        }
        let v = log_compose(
            &cfg,
            &git,
            &guard,
            "box4",
            "pull",
            Some("why"),
            EntryMode::Write,
        )
        .await;
        assert_eq!(v["logged"], false);
        assert!(v.get("error").is_some(), "{v}");
    }

    /// A suppressed entry is never attempted, with or without a reason, and
    /// says so; nothing lands in the repository.
    #[tokio::test]
    async fn a_suppressed_entry_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let cfg = Config::with_state_root(&work);
        std::fs::create_dir_all(cfg.inventory_path().parent().unwrap()).unwrap();
        std::fs::write(cfg.inventory_path(), INV_YAML).unwrap();
        let git = GitRepo::new(&work);
        let guard = tokio::sync::RwLock::new(());
        let head = || {
            std::process::Command::new("git")
                .args(["--git-dir", bare.to_str().unwrap(), "rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout
        };
        let before = head();
        let want = serde_json::json!({"logged": false, "reason": "suppressed"});
        for reason in [None, Some("comment typo")] {
            let v = log_change(&cfg, &git, &guard, EDIT_RECORD, reason, EntryMode::Suppress).await;
            assert_eq!(v, want);
            let v = log_compose(
                &cfg,
                &git,
                &guard,
                "box4",
                "up",
                reason,
                EntryMode::Suppress,
            )
            .await;
            assert_eq!(v, want);
        }
        assert_eq!(head(), before, "nothing pushed");
        assert_eq!(EntryMode::from_flag(false), EntryMode::Suppress);
        assert_eq!(EntryMode::from_flag(true), EntryMode::Write);
    }

    // ── Inventory fixture ────────────────────────────────────────────────────

    const INV_YAML: &str = r#"
nodes:
    box4:
        ssh_host: box4.local
        ssh_user: deploy
    bravo:
        ssh_host: bravo.local
        ssh_user: deploy
        filesystem: zfs
"#;

    fn make_inv() -> Inventory {
        Inventory::from_str(INV_YAML).expect("fixture must parse")
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// Write a rendered entry to `<changes_dir>/<filename>`.
    fn write_entry(changes_dir: &std::path::Path, filename: &str, entry: &ChangelogEntry) {
        std::fs::create_dir_all(changes_dir).unwrap();
        let content = frontmatter::render(entry);
        std::fs::write(changes_dir.join(filename), content).unwrap();
    }

    fn entry(date: &str, summary: &str, nodes: Vec<&str>, tags: Vec<&str>) -> ChangelogEntry {
        ChangelogEntry {
            date: date.to_string(),
            summary: summary.to_string(),
            nodes: nodes.into_iter().map(|s| s.to_string()).collect(),
            tags: tags.into_iter().map(|s| s.to_string()).collect(),
            issues: vec![],
            body: None,
        }
    }

    // ── Git test repo helpers ─────────────────────────────────────────────────

    fn git_sync(dir: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git command failed to spawn");
        assert!(status.success(), "git {args:?} exited non-zero in {dir:?}");
    }

    /// Set up a bare remote + working clone with an initial commit on master.
    /// Returns `(bare_path, work_path)`.
    fn setup_git_repo(tmp: &TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
        let bare = tmp.path().join("bare.git");
        let work = tmp.path().join("work");

        std::fs::create_dir_all(&bare).unwrap();
        git_sync(&bare, &["init", "--bare"]);

        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "work"]);
        git_sync(&work, &["config", "user.email", "test@example.com"]);
        git_sync(&work, &["config", "user.name", "Test User"]);

        // Initial commit so master exists in the remote.
        std::fs::create_dir_all(work.join("changes")).unwrap();
        std::fs::write(work.join("README.md"), "hello").unwrap();
        git_sync(&work, &["add", "README.md"]);
        git_sync(&work, &["commit", "-m", "init"]);
        git_sync(&work, &["push", "-u", "origin", "master"]);

        (bare, work)
    }

    /// Run a git command in `dir` and return its stdout verbatim.
    fn git_stdout(dir: &std::path::Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git command failed to spawn");
        assert!(
            out.status.success(),
            "git {args:?} exited non-zero in {dir:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("git output must be utf-8")
    }

    /// Read a landed entry's bytes out of the remote.
    ///
    /// Nothing the landing path writes reaches the local working tree, so the
    /// remote is the only place a just-added entry exists.
    fn read_landed(remote: &std::path::Path, file: &str) -> String {
        git_stdout(remote, &["show", &format!("master:{file}")])
    }

    /// Entry filenames (basenames, `README.md` excluded) in the remote's
    /// `changes/`, sorted.
    fn remote_entries(remote: &std::path::Path) -> Vec<String> {
        let listing = git_stdout(
            remote,
            &["ls-tree", "--name-only", "master", "--", "changes/"],
        );
        let mut names: Vec<String> = listing
            .lines()
            .map(|p| p.strip_prefix("changes/").unwrap_or(p).to_string())
            .filter(|n| !n.is_empty() && n != "README.md")
            .collect();
        names.sort();
        names
    }

    /// Everything about the local checkout that `changelog_add` must leave
    /// exactly as it found it: HEAD, the branch, and the index/working-tree
    /// status (which covers staged changes, unstaged edits and untracked
    /// files alike).
    fn local_state(work: &std::path::Path) -> (String, String, String) {
        (
            git_stdout(work, &["rev-parse", "HEAD"]),
            git_stdout(work, &["rev-parse", "--abbrev-ref", "HEAD"]),
            git_stdout(work, &["status", "--porcelain"]),
        )
    }

    // ── changelog_list tests ──────────────────────────────────────────────────

    #[test]
    fn list_empty_dir_returns_empty() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();
        let cfg = Config::with_state_root(tmp.path());
        let result = changelog_list(&cfg, &ChangelogFilter::default()).unwrap();
        assert_eq!(result.count, 0);
        assert!(result.entries.is_empty());
    }

    #[test]
    fn list_sorted_newest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-01-01-100000-old.md",
            &entry("2026-01-01", "Old entry", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-06-100000-new.md",
            &entry("2026-06-06", "New entry", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-03-15-100000-mid.md",
            &entry("2026-03-15", "Mid entry", vec![], vec![]),
        );

        let cfg = Config::with_state_root(tmp.path());
        let result = changelog_list(&cfg, &ChangelogFilter::default()).unwrap();

        assert_eq!(result.count, 3);
        assert_eq!(result.entries[0].date, "2026-06-06");
        assert_eq!(result.entries[1].date, "2026-03-15");
        assert_eq!(result.entries[2].date, "2026-01-01");
    }

    #[test]
    fn list_filter_by_node() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-06-01-100000-a.md",
            &entry("2026-06-01", "Box4 entry", vec!["box4"], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-b.md",
            &entry("2026-06-02", "Bravo entry", vec!["bravo"], vec![]),
        );

        let cfg = Config::with_state_root(tmp.path());
        let filter = ChangelogFilter {
            node: Some("box4".to_string()),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "Box4 entry");
    }

    #[test]
    fn list_filter_by_tag() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-06-01-100000-a.md",
            &entry("2026-06-01", "Media entry", vec![], vec!["media"]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-b.md",
            &entry("2026-06-02", "Auth entry", vec![], vec!["auth"]),
        );

        let cfg = Config::with_state_root(tmp.path());
        let filter = ChangelogFilter {
            tag: Some("media".to_string()),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "Media entry");
    }

    #[test]
    fn list_filter_by_issue() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        let mut e1 = entry("2026-06-01", "Issue 42 entry", vec![], vec![]);
        e1.issues = vec![42];
        let mut e2 = entry("2026-06-02", "Issue 99 entry", vec![], vec![]);
        e2.issues = vec![99];

        write_entry(&changes, "2026-06-01-100000-a.md", &e1);
        write_entry(&changes, "2026-06-02-100000-b.md", &e2);

        let cfg = Config::with_state_root(tmp.path());
        let filter = ChangelogFilter {
            issue: Some(42),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "Issue 42 entry");
    }

    #[test]
    fn list_filter_by_since() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-01-01-100000-a.md",
            &entry("2026-01-01", "Old", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-06-100000-b.md",
            &entry("2026-06-06", "New", vec![], vec![]),
        );

        let cfg = Config::with_state_root(tmp.path());
        let filter = ChangelogFilter {
            since: Some("2026-06-01".to_string()),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "New");
    }

    #[test]
    fn list_filter_match_text_case_insensitive() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-06-01-100000-a.md",
            &entry("2026-06-01", "Add Jellyfin Service", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-b.md",
            &entry("2026-06-02", "Update Plex", vec![], vec![]),
        );

        let cfg = Config::with_state_root(tmp.path());
        let filter = ChangelogFilter {
            match_text: Some("jellyfin".to_string()),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "Add Jellyfin Service");
    }

    #[test]
    fn list_limit_caps_results() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        for i in 1..=5u32 {
            let filename = format!("2026-06-{:02}-100000-entry.md", i);
            let e = entry(
                &format!("2026-06-{i:02}"),
                &format!("Entry {i}"),
                vec![],
                vec![],
            );
            write_entry(&changes, &filename, &e);
        }

        let cfg = Config::with_state_root(tmp.path());
        let filter = ChangelogFilter {
            limit: Some(2),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 2);
    }

    // ── changelog_show tests ──────────────────────────────────────────────────

    #[test]
    fn show_direct_lookup_by_stem() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let e = entry("2026-06-06", "Direct lookup", vec![], vec![]);
        write_entry(&changes, "2026-06-06-120000-direct-lookup.md", &e);

        let cfg = Config::with_state_root(tmp.path());
        let content = changelog_show(&cfg, "2026-06-06-120000-direct-lookup").unwrap();
        assert!(content.contains("Direct lookup"));
    }

    #[test]
    fn show_direct_lookup_with_md_suffix() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let e = entry("2026-06-06", "With suffix", vec![], vec![]);
        write_entry(&changes, "2026-06-06-120000-with-suffix.md", &e);

        let cfg = Config::with_state_root(tmp.path());
        let content = changelog_show(&cfg, "2026-06-06-120000-with-suffix.md").unwrap();
        assert!(content.contains("With suffix"));
    }

    #[test]
    fn show_substring_match_single() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let e = entry("2026-06-06", "Substring found", vec![], vec![]);
        write_entry(&changes, "2026-06-06-120000-substring-found.md", &e);

        let cfg = Config::with_state_root(tmp.path());
        let content = changelog_show(&cfg, "substring").unwrap();
        assert!(content.contains("Substring found"));
    }

    #[test]
    fn show_not_found_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();
        let cfg = Config::with_state_root(tmp.path());
        let err = changelog_show(&cfg, "nonexistent").expect_err("should fail");
        assert!(
            matches!(err, HlError::NotFound { .. }),
            "expected NotFound, got: {err:?}"
        );
    }

    // ── changelog_show path-traversal security tests (finding 2.12) ──────────

    #[test]
    fn show_rejects_dotdot_slash_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let secrets_dir = tmp.path().join("secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        std::fs::write(secrets_dir.join("token.md"), "supersecret").unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_state_root(tmp.path());
        let err =
            changelog_show(&cfg, "../secrets/token").expect_err("traversal query must return Err");
        assert!(
            matches!(err, HlError::InvalidInput { .. }),
            "expected InvalidInput, got: {err}"
        );
        assert!(
            err.to_string().contains("disallowed path characters"),
            "error message should mention disallowed path characters: {err}"
        );
    }

    #[test]
    fn show_rejects_bare_dotdot() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_state_root(tmp.path());
        let err = changelog_show(&cfg, "..").expect_err("bare '..' query must return Err");
        assert!(
            matches!(err, HlError::InvalidInput { .. }),
            "expected InvalidInput, got: {err}"
        );
    }

    #[test]
    fn show_rejects_backslash_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_state_root(tmp.path());
        let err = changelog_show(&cfg, "..\\secrets\\token")
            .expect_err("backslash traversal must return Err");
        assert!(
            matches!(err, HlError::InvalidInput { .. }),
            "expected InvalidInput, got: {err}"
        );
    }

    #[test]
    fn show_rejects_slash_in_query() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_state_root(tmp.path());
        let err = changelog_show(&cfg, "subdir/entry").expect_err("query with '/' must return Err");
        assert!(
            matches!(err, HlError::InvalidInput { .. }),
            "expected InvalidInput, got: {err}"
        );
    }

    #[test]
    fn show_traversal_does_not_read_secrets_file() {
        let tmp = tempfile::tempdir().unwrap();
        let secrets_dir = tmp.path().join("secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        std::fs::write(secrets_dir.join("token.md"), "supersecret").unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_state_root(tmp.path());
        match changelog_show(&cfg, "../secrets/token") {
            Err(_) => {} // expected
            Ok(content) => panic!("must not succeed; got content: {content}"),
        }
    }

    #[test]
    fn show_ambiguous_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        write_entry(
            &changes,
            "2026-06-01-100000-jellyfin-add.md",
            &entry("2026-06-01", "Add Jellyfin", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-jellyfin-update.md",
            &entry("2026-06-02", "Update Jellyfin", vec![], vec![]),
        );

        let cfg = Config::with_state_root(tmp.path());
        let err = changelog_show(&cfg, "jellyfin").expect_err("should fail");
        assert!(
            matches!(err, HlError::Ambiguous { .. }),
            "expected Ambiguous, got: {err:?}"
        );
    }

    // ── changelog_validate tests ──────────────────────────────────────────────

    #[test]
    fn validate_clean_entries_no_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let inv = make_inv();

        write_entry(
            &changes,
            "2026-06-01-100000-a.md",
            &entry("2026-06-01", "Good entry", vec!["box4"], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-b.md",
            &entry("2026-06-02", "Another entry", vec![], vec![]),
        );

        let cfg = Config::with_state_root(tmp.path());
        let report = changelog_validate(&cfg, &inv).unwrap();
        assert_eq!(report.checked, 2);
        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );
    }

    #[test]
    fn validate_bad_entry_collected_not_returned_as_err() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let inv = make_inv();

        std::fs::create_dir_all(&changes).unwrap();
        let bad_content = "---\ndate: \"2026-06-06\"\nsummary: \"Bad\"\nnodes: [\"bogus\"]\n---\n";
        std::fs::write(changes.join("2026-06-06-120000-bad.md"), bad_content).unwrap();

        let cfg = Config::with_state_root(tmp.path());
        let report = changelog_validate(&cfg, &inv).unwrap(); // note: Ok, not Err
        assert_eq!(report.checked, 1);
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].contains("bogus"));
    }

    #[test]
    fn validate_empty_dir_reports_zero() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();
        let inv = make_inv();
        let cfg = Config::with_state_root(tmp.path());
        let report = changelog_validate(&cfg, &inv).unwrap();
        assert_eq!(report.checked, 0);
        assert!(report.errors.is_empty());
    }

    // ── changelog_add end-to-end tests ────────────────────────────────────────
    //
    // These tests use real git repos (temp bare + work clones) and exercise
    // the direct-push landing path end-to-end.

    /// Happy path: the entry lands on the remote and the local checkout is
    /// untouched — including not gaining the entry file.
    #[tokio::test]
    async fn changelog_add_direct_push_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        let cfg = Config::with_state_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);
        let before = local_state(&work);

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Add Jellyfin to box4".to_string(),
                nodes: vec!["box4".to_string()],
                tags: vec!["media".to_string()],
                issues: vec![42],
                body: Some("Detailed body.".to_string()),
                date: None,
            },
        )
        .await
        .expect("changelog_add should succeed");

        // Result fields.
        assert!(result.landed, "should be landed");
        assert_eq!(result.via, "push", "should land via push");
        assert!(result.pr_number.is_none(), "no pr_number for direct push");
        assert!(result.url.is_none(), "no url for direct push");
        assert!(result.file.starts_with("changes/"), "file: {}", result.file);

        // The entry is in the REMOTE, and its content round-trips.
        let content = read_landed(&bare, &result.file);
        let parsed = frontmatter::parse(&content).expect("should parse");
        assert_eq!(parsed.summary, "Add Jellyfin to box4");
        assert_eq!(parsed.nodes, vec!["box4"]);
        assert_eq!(parsed.tags, vec!["media"]);
        assert_eq!(parsed.issues, vec![42]);

        // The remote's tip commit is ours.
        let log = git_stdout(&bare, &["log", "--oneline", "-1", "master"]);
        assert!(
            log.contains("changelog:"),
            "remote tip should be the changelog commit, got: {log}"
        );

        // It is NOT in the local working tree, and nothing local moved.
        assert!(
            !work.join(&result.file).exists(),
            "the entry must not be written into the local checkout"
        );
        assert_eq!(
            before,
            local_state(&work),
            "HEAD, branch and working-tree status must be unchanged"
        );
    }

    /// `log_compose` lands an entry whose summary is the reason, tagged
    /// `docker` and the operation, for the node, with no body.
    #[tokio::test]
    async fn log_compose_lands_an_entry_tagged_docker_and_the_op() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let cfg = Config::with_state_root(&work);
        std::fs::create_dir_all(cfg.inventory_path().parent().unwrap()).unwrap();
        std::fs::write(cfg.inventory_path(), INV_YAML).unwrap();
        let git = GitRepo::new(&work);
        let guard = tokio::sync::RwLock::new(());

        let v = log_compose(
            &cfg,
            &git,
            &guard,
            "box4",
            "rmi",
            Some("drop old images"),
            EntryMode::Write,
        )
        .await;
        assert_eq!(v["logged"], true, "{v}");
        let file = v["file"].as_str().expect("file");
        let parsed = frontmatter::parse(&read_landed(&bare, file)).expect("should parse");
        assert_eq!(parsed.summary, "drop old images");
        assert_eq!(parsed.nodes, vec!["box4"]);
        assert_eq!(parsed.tags, vec!["docker", "rmi"]);
        assert!(parsed.issues.is_empty());
        assert!(parsed.body.as_deref().is_none_or(|b| b.trim().is_empty()));
    }

    /// The regression test for the data-loss bug: uncommitted work in the
    /// checkout that `state_root` points at must survive `changelog_add`
    /// untouched.
    ///
    /// The landing path used to run `git reset --hard origin/<base>` against
    /// this directory, which destroyed exactly these three things — and a
    /// modification that was never committed is not recoverable from the
    /// reflog.
    #[tokio::test]
    async fn changelog_add_preserves_uncommitted_work_in_the_checkout() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        // A tracked file with an unstaged edit.
        std::fs::write(work.join("README.md"), "PRECIOUS UNCOMMITTED EDIT\n").unwrap();
        // A tracked file with a staged-but-uncommitted edit.
        std::fs::write(work.join("tracked.txt"), "committed\n").unwrap();
        git_sync(&work, &["add", "tracked.txt"]);
        git_sync(&work, &["commit", "-m", "add tracked.txt"]);
        git_sync(&work, &["push", "origin", "master"]);
        std::fs::write(work.join("tracked.txt"), "PRECIOUS STAGED EDIT\n").unwrap();
        git_sync(&work, &["add", "tracked.txt"]);
        // An untracked file.
        std::fs::write(work.join("notes.txt"), "PRECIOUS UNTRACKED FILE\n").unwrap();

        let before = local_state(&work);

        let result = changelog_add(
            &Config::with_state_root(&work),
            &make_inv(),
            &GitRepo::new(&work),
            ChangelogAddParams {
                summary: "Entry written beside uncommitted work".to_string(),
                nodes: vec!["box4".to_string()],
                tags: vec![],
                issues: vec![],
                body: None,
                date: None,
            },
        )
        .await
        .expect("changelog_add should succeed");

        // The entry landed on the remote.
        assert!(
            remote_entries(&bare)
                .iter()
                .any(|n| format!("changes/{n}") == result.file),
            "entry must be present in the remote"
        );

        // Every piece of uncommitted work survived, byte for byte.
        assert_eq!(
            std::fs::read_to_string(work.join("README.md")).unwrap(),
            "PRECIOUS UNCOMMITTED EDIT\n",
            "an unstaged edit to a tracked file must survive"
        );
        assert_eq!(
            std::fs::read_to_string(work.join("tracked.txt")).unwrap(),
            "PRECIOUS STAGED EDIT\n",
            "a staged edit must survive"
        );
        assert_eq!(
            std::fs::read_to_string(work.join("notes.txt")).unwrap(),
            "PRECIOUS UNTRACKED FILE\n",
            "an untracked file must survive"
        );

        // HEAD did not move, and the index/working-tree status is identical.
        assert_eq!(
            before,
            local_state(&work),
            "HEAD, branch and working-tree status must be unchanged"
        );
    }

    /// The landing path must work from any branch, and must not switch away
    /// from it — the entry goes to the base branch on the remote regardless of
    /// what is checked out locally.
    #[tokio::test]
    async fn changelog_add_works_from_a_non_base_branch_without_switching() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        git_sync(&work, &["checkout", "-b", "feature/wip"]);
        std::fs::write(work.join("feature.txt"), "work in progress\n").unwrap();
        git_sync(&work, &["add", "feature.txt"]);
        git_sync(&work, &["commit", "-m", "feature: wip"]);

        let before = local_state(&work);
        assert_eq!(
            before.1, "feature/wip\n",
            "precondition: on the feature branch"
        );

        let result = changelog_add(
            &Config::with_state_root(&work),
            &make_inv(),
            &GitRepo::new(&work),
            ChangelogAddParams {
                summary: "Landed from a feature branch".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("changelog_add must work from a non-base branch");

        // It landed on the remote's base branch.
        assert!(
            remote_entries(&bare)
                .iter()
                .any(|n| format!("changes/{n}") == result.file),
            "entry must be on the remote's master"
        );

        // We are still on the feature branch, at the same commit, and the
        // feature's own file is untouched.
        assert_eq!(
            before,
            local_state(&work),
            "must stay on feature/wip at the same commit"
        );
        assert!(
            work.join("feature.txt").exists(),
            "the feature branch's file must survive"
        );
        assert!(
            !work.join(&result.file).exists(),
            "the entry must not appear in the feature branch's working tree"
        );
    }

    /// A checkout with no `changes/` directory must not grow one: the landing
    /// path derives the directory listing from the remote tip and writes
    /// nothing locally.
    #[tokio::test]
    async fn changelog_add_does_not_create_changes_dir_locally() {
        let tmp = tempfile::tempdir().unwrap();
        let (_bare, work) = setup_git_repo(&tmp);

        // `setup_git_repo` creates changes/ but never commits it; remove it so
        // the local checkout genuinely has no such directory.
        let changes = work.join("changes");
        if changes.exists() {
            std::fs::remove_dir_all(&changes).unwrap();
        }

        changelog_add(
            &Config::with_state_root(&work),
            &make_inv(),
            &GitRepo::new(&work),
            ChangelogAddParams {
                summary: "No local changes dir".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("changelog_add should succeed without a local changes/ dir");

        assert!(
            !changes.exists(),
            "changelog_add must not create changes/ in the working tree"
        );
    }

    /// The local schema gate must reject before any git work happens.
    ///
    /// Previously untested: every `changelog_add` test used a valid entry, so
    /// nothing proved the write path blocks a bad entry locally rather than
    /// relying on the server-side pre-receive hook.
    #[tokio::test]
    async fn changelog_add_rejects_unknown_node_before_touching_git() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, work) = setup_git_repo(&tmp);

        let cfg = Config::with_state_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let head_before = std::process::Command::new("git")
            .args(["-C", work.to_str().unwrap(), "rev-parse", "HEAD"])
            .output()
            .unwrap();

        let err = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Touch a machine that does not exist".to_string(),
                nodes: vec!["nonexistent-node".to_string()],
                tags: vec![],
                issues: vec![],
                body: None,
                date: None,
            },
        )
        .await
        .expect_err("unknown node must be rejected");

        assert!(
            matches!(&err, HlError::UnknownNode { node } if node == "nonexistent-node"),
            "expected UnknownNode, got: {err:?}"
        );

        // Nothing was written and no commit was made.
        let changes = work.join("changes");
        let written = std::fs::read_dir(&changes)
            .map(|d| d.filter_map(std::result::Result::ok).count())
            .unwrap_or(0);
        assert_eq!(written, 0, "no entry file should have been written");

        let head_after = std::process::Command::new("git")
            .args(["-C", work.to_str().unwrap(), "rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert_eq!(
            head_before.stdout, head_after.stdout,
            "HEAD must not move when validation fails"
        );
    }

    /// End-to-end: a messy body is normalised on the way to disk, the applied
    /// rules are reported, and the frontmatter is untouched.
    #[tokio::test]
    async fn changelog_add_normalises_body_and_reports_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        let cfg = Config::with_state_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Messy body gets tidied".to_string(),
                nodes: vec!["box4".to_string()],
                tags: vec![],
                issues: vec![],
                // Trailing whitespace (MD009), a blank-line run (MD012), and a
                // list not surrounded by blank lines (MD032).
                body: Some("Intro line.   \n\n\n\nSome text.\n- one\n- two".to_string()),
                date: None,
            },
        )
        .await
        .expect("changelog_add should succeed");

        let content = read_landed(&bare, &result.file);

        assert!(
            !content.contains("   \n"),
            "trailing spaces remain:\n{content}"
        );
        assert!(
            !content.contains("\n\n\n"),
            "blank-line run remains:\n{content}"
        );
        assert!(
            content.contains("Some text.\n\n- one"),
            "list should be surrounded by a blank line:\n{content}"
        );

        for rule in ["MD009", "MD012", "MD032"] {
            assert!(
                result.rules_applied.contains(&rule.to_string()),
                "{rule} should be reported, got {:?}",
                result.rules_applied
            );
        }

        // Frontmatter survived intact.
        let parsed = frontmatter::parse(&content).expect("should parse");
        assert_eq!(parsed.summary, "Messy body gets tidied");
        assert_eq!(parsed.nodes, vec!["box4"]);

        // The stored bytes are a fixed point: re-fixing changes nothing.
        let refixed = mdfix::fix(&content).expect("refix");
        assert_eq!(refixed.content, content, "stored content must be stable");
    }

    /// A clean body reports no rules, so `rules_applied` stays absent on the
    /// wire for the common case.
    #[tokio::test]
    async fn changelog_add_clean_body_reports_no_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, work) = setup_git_repo(&tmp);

        let result = changelog_add(
            &Config::with_state_root(&work),
            &make_inv(),
            &GitRepo::new(&work),
            ChangelogAddParams {
                summary: "Already tidy".to_string(),
                nodes: vec!["box4".to_string()],
                tags: vec![],
                issues: vec![],
                body: Some("A single clean paragraph.".to_string()),
                date: None,
            },
        )
        .await
        .expect("changelog_add should succeed");

        assert!(
            result.rules_applied.is_empty(),
            "clean body should need no fixes, got {:?}",
            result.rules_applied
        );
    }

    /// A work clone that starts behind the remote still lands: the tip is
    /// fetched and the commit is built on it, so being stale is not a failure
    /// mode and nothing needs fast-forwarding locally.
    #[tokio::test]
    async fn changelog_add_lands_from_a_stale_clone_without_moving_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        // A concurrent writer advances the remote; `work` never learns of it.
        let concurrent = tmp.path().join("concurrent");
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "concurrent"]);
        git_sync(&concurrent, &["config", "user.email", "other@example.com"]);
        git_sync(&concurrent, &["config", "user.name", "Other User"]);
        std::fs::write(concurrent.join("concurrent.txt"), "concurrent change").unwrap();
        git_sync(&concurrent, &["add", "concurrent.txt"]);
        git_sync(&concurrent, &["commit", "-m", "concurrent: add file"]);
        git_sync(&concurrent, &["push", "origin", "master"]);

        let before = local_state(&work);

        let result = changelog_add(
            &Config::with_state_root(&work),
            &make_inv(),
            &GitRepo::new(&work),
            ChangelogAddParams {
                summary: "Landed from a stale clone".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("a stale clone must still be able to land an entry");

        assert!(result.landed);
        assert_eq!(result.via, "push");

        // Our commit sits on top of the concurrent one in the remote.
        let log = git_stdout(&bare, &["log", "--oneline", "master"]);
        assert!(
            log.contains("concurrent:") && log.contains("changelog:"),
            "remote history should hold both commits: {log}"
        );

        // The stale clone was not fast-forwarded, reset, or otherwise moved.
        assert_eq!(
            before,
            local_state(&work),
            "the local checkout must be left exactly as stale as it was"
        );
    }

    /// Non-fast-forward: a concurrent entry lands *between* our fetch and our
    /// push.  The commit must be REBUILT against the new tip and re-pushed —
    /// and, critically, the concurrent writer's entry must survive, because the
    /// rebuilt tree is derived from the tip that already carries it.
    ///
    /// The race is made deterministic with a `pre-push` hook that fires exactly
    /// once: on our first push attempt it lands a competing entry from a side
    /// clone, so our push is rejected as non-fast-forward.
    #[cfg(unix)]
    #[tokio::test]
    async fn changelog_add_rebuilds_on_non_fast_forward_and_keeps_concurrent_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        // A side clone holding a committed-but-unpushed competing entry.
        let other = tmp.path().join("other");
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "other"]);
        git_sync(&other, &["config", "user.email", "other@example.com"]);
        git_sync(&other, &["config", "user.name", "Other"]);
        std::fs::create_dir_all(other.join("changes")).unwrap();
        let rival = "2026-07-06-110000-concurrent-abcdef.md";
        std::fs::write(
            other.join("changes").join(rival),
            "---\ndate: \"2026-07-06\"\nsummary: \"Concurrent\"\nnodes: []\ntags: []\nissues: []\n---\n",
        )
        .unwrap();
        git_sync(&other, &["add", "-A"]);
        git_sync(&other, &["commit", "-m", "changelog: Concurrent"]);

        // pre-push hook: on the FIRST invocation only, land the rival entry so
        // our push is rejected as non-fast-forward.  git exports GIT_DIR and
        // friends to hooks, so they are cleared before driving the side clone.
        let marker = tmp.path().join("hook-fired");
        // `core.hooksPath` may be set globally on a developer machine (and in
        // CI), which makes `.git/hooks` invisible and would silently skip this
        // hook — turning the test into a no-op that still passed.  Point the
        // clone at a hooks directory of our own instead of depending on
        // ambient git config.
        let hooks_dir = tmp.path().join("hooks");
        std::fs::create_dir_all(&hooks_dir).unwrap();
        git_sync(
            &work,
            &["config", "core.hooksPath", hooks_dir.to_str().unwrap()],
        );
        let hook = hooks_dir.join("pre-push");
        // Not `std::fs::write`: see `test_stub` (ETXTBSY under parallel tests).
        crate::resolver::test_stub::write_executable(
            &hook,
            &format!(
                "#!/bin/sh\n\
                 marker='{marker}'\n\
                 [ -e \"$marker\" ] && exit 0\n\
                 : > \"$marker\"\n\
                 unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
                 GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_PREFIX\n\
                 git -C '{other}' push origin master >/dev/null 2>&1\n\
                 exit 0\n",
                marker = marker.display(),
                other = other.display(),
            ),
        );

        let before = local_state(&work);

        let result = changelog_add(
            &Config::with_state_root(&work),
            &make_inv(),
            &GitRepo::new(&work),
            ChangelogAddParams {
                summary: "Ours".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("must land after rebuilding against the new tip");

        assert!(
            marker.exists(),
            "the pre-push hook never fired, so the non-fast-forward path was not exercised"
        );

        // Both entries are in the remote: the rebuild carried the rival forward
        // rather than replacing it.
        let entries = remote_entries(&bare);
        assert_eq!(
            entries.len(),
            2,
            "both the concurrent entry and ours must survive: {entries:?}"
        );
        assert!(
            entries.contains(&rival.to_string()),
            "the concurrent writer's entry must not be dropped: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|n| format!("changes/{n}") == result.file),
            "our entry must be present: {entries:?}"
        );

        assert_eq!(
            before,
            local_state(&work),
            "the local checkout must be unchanged across the retry"
        );
    }

    /// Server-side rejection: the remote rejects the push with `[remote rejected]`
    /// (here: non-bare remote with `receive.denyCurrentBranch = refuse`).
    ///
    /// This simulates a permanent server-side rejection (same git error form as a
    /// pre-receive hook declining a push).  `classify_push_stderr` maps
    /// `[remote rejected]` without NFF indicators to `HookRejected`, so
    /// `changelog_add` must return `HlError::Schema` without retrying — and
    /// leave the local checkout, including uncommitted work, exactly as it was.
    /// There is nothing to roll back, so nothing may be rolled back *over*.
    ///
    /// Why not a real pre-receive hook: git's local-transport optimisation
    /// (used even for `file://` URLs) bypasses `git-receive-pack` on many
    /// platforms and therefore never invokes the hook.  Using a non-bare remote
    /// with `receive.denyCurrentBranch = refuse` is the most portable way to
    /// trigger a `[remote rejected]` response.
    #[tokio::test]
    async fn changelog_add_remote_rejection_returns_schema_error_and_preserves_checkout() {
        let tmp = tempfile::tempdir().unwrap();

        // ── Set up a NON-bare remote that refuses pushes to its current branch ─
        // A non-bare repo rejects pushes to its checked-out branch by default
        // (receive.denyCurrentBranch = refuse).  This produces:
        //   ! [remote rejected] master -> master (branch is currently checked out)
        // which classify_push_stderr maps to HookRejected.
        let remote = tmp.path().join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        git_sync(&remote, &["init"]);
        git_sync(&remote, &["config", "user.email", "remote@example.com"]);
        git_sync(&remote, &["config", "user.name", "Remote"]);
        git_sync(&remote, &["config", "receive.denyCurrentBranch", "refuse"]);

        // Seed the remote with an initial commit so master exists.
        std::fs::create_dir_all(remote.join("changes")).unwrap();
        std::fs::write(remote.join("README.md"), "hello").unwrap();
        git_sync(&remote, &["add", "README.md"]);
        git_sync(&remote, &["commit", "-m", "init"]);

        // Clone remote into work.
        let work = tmp.path().join("work");
        git_sync(tmp.path(), &["clone", remote.to_str().unwrap(), "work"]);
        git_sync(&work, &["config", "user.email", "test@example.com"]);
        git_sync(&work, &["config", "user.name", "Test User"]);
        std::fs::create_dir_all(work.join("changes")).unwrap();

        // Uncommitted work that the failure path must not touch.
        std::fs::write(work.join("README.md"), "PRECIOUS UNCOMMITTED EDIT\n").unwrap();
        std::fs::write(work.join("notes.txt"), "PRECIOUS UNTRACKED FILE\n").unwrap();
        let before = local_state(&work);

        // ── Call changelog_add — expect server-side rejection ─────────────────
        let cfg = Config::with_state_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let err = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Should be rejected".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect_err("server-side rejection should return Err");

        // Must be a Schema error (permanent rejection, no retry).
        match &err {
            HlError::Schema { field, message } => {
                assert_eq!(field, "pre-receive", "field should be 'pre-receive'");
                assert!(
                    message.contains("rejected"),
                    "message should mention rejected: {message}"
                );
            }
            other => panic!("expected HlError::Schema, got: {other:?}"),
        }

        // No commit was created locally, so nothing is ahead of origin/master.
        let ahead = git_stdout(&work, &["rev-list", "origin/master..HEAD"]);
        assert!(
            ahead.trim().is_empty(),
            "nothing should be ahead of origin/master after rejection: {ahead}"
        );

        // The entry was never written into the working tree.
        let changes_dir = work.join("changes");
        let stray: Vec<_> = std::fs::read_dir(&changes_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                s.ends_with(".md") && s != "README.md"
            })
            .collect();
        assert!(
            stray.is_empty(),
            "no entry file should have been written to the working tree: {stray:?}"
        );

        // The uncommitted work is intact — the failure path resets nothing.
        assert_eq!(
            std::fs::read_to_string(work.join("README.md")).unwrap(),
            "PRECIOUS UNCOMMITTED EDIT\n",
            "an unstaged edit must survive a rejected push"
        );
        assert_eq!(
            std::fs::read_to_string(work.join("notes.txt")).unwrap(),
            "PRECIOUS UNTRACKED FILE\n",
            "an untracked file must survive a rejected push"
        );
        assert_eq!(
            before,
            local_state(&work),
            "HEAD, branch and working-tree status must be unchanged"
        );
    }

    // ── Concurrency / crash-recovery tests ───────────────────────────────────

    /// Collision avoidance: a remote entry whose filename WOULD collide with
    /// ours (same date+hms+slug) is NOT overwritten.  Both survive.
    ///
    /// Setup: a concurrent clone pushes an entry with the same summary to the
    /// bare remote.  Then our `changelog_add` runs.  Listing `changes/` in the
    /// fetched tip puts the remote entry in the `existing` set.  Even if the
    /// entropy happened to match (astronomically unlikely), the `-2` counter
    /// would kick in.  In the normal case the entropy differs and we get a
    /// distinct base filename.  Either way both entries must be present in the
    /// bare remote after our push.
    #[tokio::test]
    async fn changelog_add_remote_collision_both_entries_survive() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        // Concurrent clone pushes an entry with the SAME summary (and therefore
        // the same slug) to the bare remote, simulating a concurrent writer.
        let concurrent = tmp.path().join("concurrent");
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "concurrent"]);
        git_sync(&concurrent, &["config", "user.email", "other@example.com"]);
        git_sync(&concurrent, &["config", "user.name", "Other"]);
        std::fs::create_dir_all(concurrent.join("changes")).unwrap();

        // Write a manually-named entry in the concurrent clone so we control its
        // filename and can later assert ours is different.
        let concurrent_filename = "2026-07-06-120000-add-jellyfin-000000.md";
        std::fs::write(
            concurrent.join("changes").join(concurrent_filename),
            "---\ndate: \"2026-07-06\"\nsummary: \"Add Jellyfin\"\nnodes: []\ntags: []\nissues: []\n---\n",
        )
        .unwrap();
        let add_path = format!("changes/{concurrent_filename}");
        git_sync(&concurrent, &["add", &add_path]);
        git_sync(&concurrent, &["commit", "-m", "changelog: Add Jellyfin"]);
        git_sync(&concurrent, &["push", "origin", "master"]);

        // Now our changelog_add: same summary, so same slug.
        let cfg = Config::with_state_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Add Jellyfin".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("changelog_add must succeed despite remote collision");

        // Our filename must NOT be the same as the concurrent one.
        assert_ne!(
            result.file,
            format!("changes/{concurrent_filename}"),
            "our entry must not overwrite the concurrent entry"
        );

        // Verify both entries are in the bare remote by cloning a fresh checkout.
        let verify = tmp.path().join("verify");
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "verify"]);
        let entries: Vec<_> = std::fs::read_dir(verify.join("changes"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name();
                let s = n.to_string_lossy();
                s.ends_with(".md") && s != "README.md"
            })
            .collect();
        assert_eq!(
            entries.len(),
            2,
            "both the concurrent and our entry must survive in the remote"
        );
    }

    /// A local commit that is ahead of origin is left strictly alone: it is
    /// neither used as the entry's parent nor discarded.  The entry is built on
    /// `origin/<base>` and pushed, and the unpushed commit is still there
    /// afterwards, with its file still in the working tree.
    #[tokio::test]
    async fn changelog_add_leaves_a_local_commit_ahead_of_origin_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        // A commit that exists only locally — the shape a crashed run used to
        // leave behind, and which the old code discarded with `reset --hard`.
        std::fs::write(work.join("changes").join("local-only.md"), "local content").unwrap();
        git_sync(&work, &["add", "changes/local-only.md"]);
        git_sync(&work, &["commit", "-m", "local: never pushed"]);

        let ahead_before = git_stdout(&work, &["rev-list", "--count", "origin/master..HEAD"]);
        assert_eq!(
            ahead_before.trim(),
            "1",
            "precondition: exactly one local commit ahead of origin"
        );
        let before = local_state(&work);

        let result = changelog_add(
            &Config::with_state_root(&work),
            &make_inv(),
            &GitRepo::new(&work),
            ChangelogAddParams {
                summary: "Entry beside an unpushed commit".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("changelog_add must succeed alongside an unpushed local commit");

        assert!(result.landed, "entry must land");

        // The local commit survives: HEAD is where it was and its file is still
        // on disk.
        assert_eq!(
            before,
            local_state(&work),
            "the unpushed commit must not be discarded"
        );
        assert!(
            work.join("changes").join("local-only.md").exists(),
            "the unpushed commit's file must still be in the working tree"
        );

        // The remote got our entry, and did NOT get the unpushed local commit's
        // file — we built on origin/master, not on HEAD.
        let entries = remote_entries(&bare);
        assert!(
            entries
                .iter()
                .any(|n| format!("changes/{n}") == result.file),
            "our entry must be in the remote: {entries:?}"
        );
        assert!(
            !entries.contains(&"local-only.md".to_string()),
            "the unpushed local commit must not be dragged into the remote: {entries:?}"
        );
    }

    /// The filename is derived from the remote tip's `changes/` listing, not
    /// from the working tree — so an entry the local checkout has never seen
    /// still cannot be collided with, and syncing the tree is not required to
    /// discover it.
    #[tokio::test]
    async fn changelog_add_filename_derived_from_remote_tip() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        // Push a sentinel entry from a concurrent clone.
        let concurrent = tmp.path().join("concurrent2");
        git_sync(
            tmp.path(),
            &["clone", bare.to_str().unwrap(), "concurrent2"],
        );
        git_sync(&concurrent, &["config", "user.email", "other@example.com"]);
        git_sync(&concurrent, &["config", "user.name", "Other"]);
        std::fs::create_dir_all(concurrent.join("changes")).unwrap();
        let sentinel = "2026-07-06-120000-sentinel-aabbcc.md";
        std::fs::write(
            concurrent.join("changes").join(sentinel),
            "---\ndate: \"2026-07-06\"\nsummary: \"Sentinel\"\nnodes: []\ntags: []\nissues: []\n---\n",
        )
        .unwrap();
        let add_sentinel = format!("changes/{sentinel}");
        git_sync(&concurrent, &["add", &add_sentinel]);
        git_sync(&concurrent, &["commit", "-m", "changelog: Sentinel"]);
        git_sync(&concurrent, &["push", "origin", "master"]);

        // The work clone has never seen the sentinel.
        assert!(
            !work.join("changes").join(sentinel).exists(),
            "precondition: sentinel is not in the local working tree"
        );
        let before = local_state(&work);

        let result = changelog_add(
            &Config::with_state_root(&work),
            &make_inv(),
            &GitRepo::new(&work),
            ChangelogAddParams {
                summary: "Post-fetch entry".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("should succeed");

        // Our entry is distinct from the sentinel, and both are in the remote.
        assert_ne!(
            result.file,
            format!("changes/{sentinel}"),
            "our entry must not overwrite the sentinel"
        );
        let entries = remote_entries(&bare);
        assert!(
            entries.contains(&sentinel.to_string()),
            "the sentinel must survive: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|n| format!("changes/{n}") == result.file),
            "our entry must be present: {entries:?}"
        );

        // The sentinel was seen without being checked out: the working tree
        // still does not contain it, and nothing local moved.
        assert!(
            !work.join("changes").join(sentinel).exists(),
            "the sentinel must NOT have been synced into the working tree"
        );
        assert_eq!(
            before,
            local_state(&work),
            "the local checkout must be unchanged"
        );
    }

    /// Collision-proof suffix: calling entropy_suffix twice with the same input
    /// should (with overwhelming probability) return distinct values, so two
    /// concurrent writers get distinct base filenames even when they can't see
    /// each other's files.
    #[test]
    fn collision_proof_suffix_distinct_across_calls() {
        // Run 20 pairs; at least one must differ (the probability of all 20 being
        // identical is negligible — (1/2^48)^20).
        let mut seen_distinct = false;
        for _ in 0..20 {
            let a = slug::entropy_suffix("Add Jellyfin");
            let b = slug::entropy_suffix("Add Jellyfin");
            if a != b {
                seen_distinct = true;
                break;
            }
        }
        assert!(
            seen_distinct,
            "entropy_suffix must produce distinct values across calls (probabilistic)"
        );
    }
}

#[cfg(test)]
mod lifecycle_entry_tests {
    use crate::lifecycle::{Journal, Lifecycle, PlannedStep};

    #[test]
    fn the_entry_holds_the_run_id_the_steps_and_what_is_left() {
        let mut j = Journal::planned(
            Lifecycle::Teardown,
            "charlie",
            "foo",
            &[PlannedStep::new("compose_down", "compose down foo")],
        );
        j.left_for_you.push(crate::lifecycle::LeftItem::new(
            "named_volume",
            "charlie",
            "foo_db",
            "compose down keeps volumes",
        ));
        let e = super::lifecycle_entry(&j, Some("retire it"));
        assert_eq!(
            e.summary,
            "project.teardown foo on charlie: planned (retire it)"
        );
        assert_eq!(e.tags, ["project", "project.teardown"]);
        let body = e.body.unwrap();
        assert!(body.contains(&j.run_id));
        assert!(body.contains("| 1 | compose down foo | not_run |"));
        assert!(body.contains("- named_volume (charlie): foo_db"));
    }
}
