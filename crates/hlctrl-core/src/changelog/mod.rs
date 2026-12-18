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
//! The consequence for a caller: when this returns `landed`, the entry is on
//! the **remote**.  It appears in the local checkout only once that clone next
//! pulls, so [`changelog_list`] and [`changelog_show`], which read the working
//! tree, will not report a just-added entry before then.
//!
//! When the remote cannot be reached the entry is not dropped: it is spooled
//! to the clone's [`outbox`] and the result says `queued` (`landed` false).
//! The outbox is pushed by the next successful [`changelog_add`] on that
//! clone, or by the server's retry loop; [`changelog_list`] shows what is
//! still queued.
//!
//! A server-side pre-receive hook validates the Markdown; if it rejects the
//! push, `changelog_add` returns `HlError::Schema` without retry — there is
//! nothing local to clean up.  A non-fast-forward rejection means a concurrent
//! entry landed first: the commit is rebuilt against the new tip and re-pushed,
//! bounded to [`MAX_PUSH_RETRIES`] total attempts.

pub(crate) mod frontmatter;
pub mod mdfix;
pub mod outbox;
pub mod prune;
pub mod search;
mod slug;
pub mod validate;

pub use frontmatter::ChangelogEntry;

use std::collections::HashSet;

use jiff::ZonedDateTime;

use crate::config::Config;
use crate::error::{HlError, Result};
use crate::git::{GitRepo, StagedChange, ToolArea};
use crate::inventory::Inventory;
use crate::types::{ChangelogAddResult, ChangelogEntrySummary, ChangelogListResult};

/// Maximum number of push attempts for the direct-push landing path.
/// Attempt 1: initial push.  Attempts 2-N: rebuilt-against-new-tip retries on
/// a non-fast-forward rejection.
const MAX_PUSH_RETRIES: u32 = 3;

/// The most queued entries a successful [`changelog_add`] pushes before it
/// returns.
const INLINE_FLUSH_LIMIT: usize = 2;

/// Directory, relative to the repository root, that holds changelog entries.
const CHANGES_DIR: &str = ToolArea::Changelog.dir();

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
    /// Only entries whose summary contains this substring (case-insensitive);
    /// a lifecycle run id (`lc-YYYYMMDD-HHMMSS-xxxx`, exactly) instead
    /// selects the entry of that run.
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
/// When landing fails with a git failure (the remote unreachable, or the push
/// lost the race on every attempt), the entry is queued in the [`outbox`]
/// instead and the result is `{ file, landed: false, via: "queued", queued:
/// true, queue_id, queue_error }`, `file` being the path it will take unless a
/// file of that name appears on the remote first.  A pre-receive rejection
/// stays an error.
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
    let now = ZonedDateTime::now();
    let date_str = date.unwrap_or_else(|| now.strftime("%Y-%m-%d").to_string());
    let hms = now.strftime("%H%M%S").to_string();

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
    // The rendered entry is never written into the working tree. It lives
    // under `scratch`, which is removed when it drops — on the error paths as
    // much as on success.
    let scratch = tempfile::Builder::new()
        .prefix("hlctrl-changelog-")
        .tempdir()?;
    let entry_path = scratch.path().join("entry.md");
    std::fs::write(&entry_path, &content)?;

    // Step 5: land it under `changes/`, the one area this commit may write.
    let slug = slug::derive_slug(summary);
    let entropy = slug::entropy_suffix(&content);
    let pending = PendingEntry {
        body: &entry_path,
        date: &date_str,
        hms: &hms,
        slug: &slug,
        entropy: &entropy,
        summary,
    };
    let landed = land_entry(git, &cfg.changelog_branch, &pending, MAX_PUSH_RETRIES).await;
    let filename = match landed {
        Ok(filename) => filename,
        // The remote could not be reached or refused the push for a reason
        // that is not the entry's: the change this records already happened,
        // so spool the entry and push it later (see [`outbox`]).
        Err(HlError::Git(why)) => {
            let queued = outbox::Outbox::for_clone(git.dir())
                .ok_or_else(|| HlError::Git(why.clone()))?
                .enqueue(
                    &outbox::NewEntry {
                        content: &content,
                        date: &date_str,
                        hms: &hms,
                        slug: &slug,
                        entropy: &entropy,
                        summary,
                    },
                    &why,
                )
                // The entry could not even be spooled: report the push failure.
                .map_err(|_| HlError::Git(why.clone()))?;
            tracing::warn!(id = %queued, "changelog: state repo not reachable, entry queued: {why}");
            let provisional =
                slug::unique_filename(&date_str, &hms, &slug, &entropy, &HashSet::new());
            return Ok(ChangelogAddResult {
                file: format!("{CHANGES_DIR}/{provisional}"),
                landed: false,
                via: "queued".to_string(),
                pr_number: None,
                url: None,
                rules_applied: fixed.rules_applied,
                queued: true,
                queue_id: Some(queued),
                queue_error: Some(why),
            });
        }
        Err(e) => return Err(e),
    };

    // The remote answered: push what an earlier outage left queued, a few
    // entries at most (this call is answering a tool, often under the state
    // guard; the server's retry loop and the next call take the rest). A
    // failure here leaves it queued and never fails this call.
    if let Some(ob) = outbox::Outbox::for_clone(git.dir())
        && !ob.is_empty()
    {
        let report = ob
            .flush_up_to(git, &cfg.changelog_branch, INLINE_FLUSH_LIMIT)
            .await;
        if !report.landed.is_empty() {
            tracing::info!(
                landed = report.landed.len(),
                "changelog: queued entries pushed"
            );
        }
    }

    Ok(ChangelogAddResult {
        file: format!("{CHANGES_DIR}/{filename}"),
        landed: true,
        via: "push".to_string(),
        pr_number: None,
        url: None,
        rules_applied: fixed.rules_applied,
        queued: false,
        queue_id: None,
        queue_error: None,
    })
}

/// The `changelog` field a tool's result carries for an entry
/// [`changelog_add`] wrote: `{"logged": true, "pushed": true, "file"}` when it
/// is on the remote, `{"logged": true, "pushed": false, "queued": true, "file",
/// "queue_id", "error"}` when it was spooled to the outbox for a later push
/// (`error` is why it could not be pushed now; `file` is where it will land,
/// unless a file of that name appears on the remote first).
pub fn changelog_outcome(r: &ChangelogAddResult) -> serde_json::Value {
    use serde_json::json;
    if r.queued {
        json!({
            "logged": true,
            "pushed": false,
            "queued": true,
            "file": r.file,
            "queue_id": r.queue_id,
            "error": r.queue_error,
        })
    } else {
        json!({"logged": true, "pushed": true, "file": r.file})
    }
}

/// An entry that has been rendered and is waiting to be committed.
///
/// `body` is a path into scratch space outside the repository; the landing
/// path opens no other file.
struct PendingEntry<'a> {
    /// The rendered entry's bytes, on disk outside the repository.
    body: &'a std::path::Path,
    date: &'a str,
    hms: &'a str,
    slug: &'a str,
    entropy: &'a str,
    summary: &'a str,
}

/// Land the entry on `branch` through [`GitRepo::land_tool_commit`], allowed
/// to write [`ToolArea::Changelog`] only: built out of tree on the fetched
/// tip, judged by the write guard, pushed, and rebuilt against the new tip on
/// each non-fast-forward rejection.
///
/// Returns the filename the entry landed under.
async fn land_entry(
    git: &GitRepo,
    branch: &str,
    entry: &PendingEntry<'_>,
    max_attempts: u32,
) -> Result<String> {
    // The blob's bytes do not depend on the branch tip, so it is written once
    // and reused across retries.
    let blob = git.hash_object(entry.body).await?;
    let message = format!("changelog: {}", entry.summary);

    git.land_tool_commit(
        branch,
        &[ToolArea::Changelog],
        &message,
        max_attempts,
        Some(CHANGES_DIR),
        |tip| {
            // Derive the filename from the tip's `changes/` listing rather
            // than from the working tree, so it reflects what the remote
            // actually has. Re-deriving on each attempt is a correctness
            // requirement, not housekeeping: staging a path *replaces* one
            // already in the tree, so reusing a name that appeared on the
            // remote since the last attempt would silently drop the other
            // writer's entry.
            let existing: HashSet<String> = tip.listing.iter().cloned().collect();
            let filename =
                slug::unique_filename(entry.date, entry.hms, entry.slug, entry.entropy, &existing);
            let put = StagedChange::Put {
                path: format!("{CHANGES_DIR}/{filename}"),
                blob: blob.clone(),
            };
            Ok((vec![put], filename))
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// log_change
// ---------------------------------------------------------------------------

/// The changelog operations that are **routine**: recorded only on request.
///
/// Each is an `(area, op)` tag pair as the writers tag the entry ([`log_change`],
/// [`log_compose`]): `docker exec`, and the compose verbs that start, stop or
/// fetch what a project already defines (`stop`, `restart`, `start`, `pull`,
/// `rm`, `rmi`). A call to one of them writes an entry only when it asks for
/// one ([`ChangelogRequest::Record`]: a tool's `changelog: true`, the CLI's
/// `--changelog`) or the owner's policy says `record` ([`ChangelogPolicy`]).
/// Every other operation is recorded by default.
///
/// This is the one definition: both ingress paths and the changelog prune read
/// it through [`is_routine`].
pub const ROUTINE_OPS: &[(&str, &str)] = &[
    ("docker", "exec"),
    ("docker", "stop"),
    ("docker", "restart"),
    ("docker", "start"),
    ("docker", "pull"),
    ("docker", "rm"),
    ("docker", "rmi"),
];

/// Whether the entry tagged `[area, op]` is a routine one ([`ROUTINE_OPS`]),
/// recorded only on request.
pub fn is_routine(area: &str, op: &str) -> bool {
    ROUTINE_OPS.iter().any(|&(a, o)| a == area && o == op)
}

/// Every `(area, op)` tag pair an automatic writer gives an entry: the
/// entries [`log_change`] and [`log_compose`] write for a tool's `reason`,
/// on either ingress path. Each writer tags its entry with exactly these two
/// tags and no issue; an entry that looks like that is an **auto entry**, the
/// only kind `hlctrl changelog prune` ([`prune`]) may remove. Every other entry
/// (one written with `homelab_changelog_add` / `hlctrl changelog add`) is a
/// manual one and never pruned.
///
/// A writer that adds an op adds its pair here; the writers' tests check
/// theirs against [`is_auto_op`] (the compose verbs, the exec sites, the
/// snapshot requests).
///
/// Left out on purpose: the project lifecycle entries ([`log_lifecycle`],
/// tags `["project", <op>]`). There is one per create, route, rename or
/// teardown, and its body (the run id and the step table) is the record of
/// what the run did, so it is meaningful history, not noise.
pub const AUTO_OPS: &[(&str, &str)] = &[
    // `log_compose`: the compose verbs that write an entry (not `check` or
    // `standards`).
    ("docker", "up"),
    ("docker", "down"),
    ("docker", "pull"),
    ("docker", "start"),
    ("docker", "restart"),
    ("docker", "stop"),
    ("docker", "rebuild"),
    ("docker", "rm"),
    ("docker", "rmi"),
    ("docker", "kill"),
    // `node_ops`: exec, the compose one-shot, jobs, copy-in.
    ("docker", "exec"),
    ("docker", "compose_run"),
    ("docker", "job"),
    ("docker", "job_remove"),
    ("docker", "copy_in"),
    ("docker", "image.prune"),
    ("docker", "volume.remove"),
    // The file and secret tools.
    ("files", "file.edit"),
    ("files", "file.write"),
    ("files", "file.attrs"),
    ("files", "file.remove"),
    ("files", "file.rename"),
    ("files", "dir.create"),
    ("files", "dir.remove"),
    ("files", "dir.remove_tree"),
    ("files", "secret.set"),
    ("files", "secret.generate"),
    ("files", "secret.copy"),
    ("files", "secret.wire"),
    ("files", "secret.delete"),
    // A retired op: no writer emits it now, but earlier releases' redacted
    // file tools did, and their entries are auto entries like the rest.
    ("files", "file.externalize_secret"),
    // ZFS datasets, snapshots and sanoid.
    ("zfs", "dataset.create"),
    ("zfs", "dataset.destroy"),
    ("zfs", "dataset.set"),
    ("zfs", "dataset.inherit"),
    ("zfs", "dataset.share"),
    ("zfs", "dataset.rollback"),
    ("zfs", "snapshot.create"),
    ("zfs", "snapshot.hold"),
    ("zfs", "snapshot.release"),
    ("zfs", "snapshot.destroy"),
    ("zfs", "sanoid.set"),
    ("zfs", "sanoid.remove"),
    // btrfs subvolumes and snapshots.
    ("btrfs", "dataset.create"),
    ("btrfs", "dataset.destroy"),
    ("btrfs", "snapshot.create"),
    ("btrfs", "snapshot.destroy"),
    // The helper's self-update and the compose baseline.
    ("helper", "update"),
    ("baseline", "set"),
    ("baseline", "add"),
    ("baseline", "remove"),
    ("baseline", "forget"),
];

/// Whether `[area, op]` is a tag pair an automatic writer produces
/// ([`AUTO_OPS`]).
pub fn is_auto_op(area: &str, op: &str) -> bool {
    AUTO_OPS.iter().any(|&(a, o)| a == area && o == op)
}

/// What one call asked of the changelog: a tool's tri-state `changelog`
/// argument, the CLI's `--changelog` / `--no-changelog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChangelogRequest {
    /// Nothing asked (the argument omitted, neither flag given): the
    /// operation's default decides. That is to record, unless the operation is
    /// [routine](ROUTINE_OPS) or the owner's [`ChangelogPolicy`] says otherwise.
    #[default]
    Default,
    /// `changelog: true` / `--changelog`: record the entry even for a routine
    /// operation. A reason is still needed, and a `never` policy still wins.
    Record,
    /// `changelog: false` / `--no-changelog`: write no entry, for a change too
    /// small to record (a comment, a doc line) or one the caller records itself
    /// in a single summary entry. The `reason` is still required where the
    /// policy requires it, and still names the lock holder and the audit
    /// record. A grant may not ask for it (the MCP server refuses the call).
    Suppress,
}

impl ChangelogRequest {
    /// The request of a tool's tri-state `changelog` argument: omitted is
    /// [`Default`](Self::Default), `true` [`Record`](Self::Record), `false`
    /// [`Suppress`](Self::Suppress).
    pub fn from_arg(changelog: Option<bool>) -> Self {
        match changelog {
            None => Self::Default,
            Some(true) => Self::Record,
            Some(false) => Self::Suppress,
        }
    }

    /// The request of the CLI's two flags, `--changelog` (`record`) and
    /// `--no-changelog` (`suppress`), which clap declares in conflict; were
    /// both set anyway, the suppression wins.
    pub fn from_flags(record: bool, suppress: bool) -> Self {
        match (record, suppress) {
            (_, true) => Self::Suppress,
            (true, false) => Self::Record,
            (false, false) => Self::Default,
        }
    }
}

/// The owner's changelog setting for an operation: `server.yaml`'s
/// `changelog:` key (`hlctrl-mcp`'s `policy`), resolved per operation and
/// project. It replaces the built-in default ([`ROUTINE_OPS`]) and applies to
/// every caller of the MCP server; the CLI reads no `server.yaml` and keeps the
/// built-in defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangelogPolicy {
    /// Record by default, a routine operation included.
    Record,
    /// Record only when the call asks ([`ChangelogRequest::Record`]).
    OnRequest,
    /// Record nothing, even when the call asks: the outcome is
    /// `{"logged": false, "reason": "policy"}`.
    Never,
}

/// Whether a call's change is written to the changelog: what the call asked
/// ([`ChangelogRequest`]) and the owner's setting for the operation, if any
/// ([`ChangelogPolicy`]; `None` is the built-in default). The writers
/// ([`log_change`], [`log_compose`], [`log_lifecycle`]) decide from it and the
/// entry's tags; see [`log_change`] for the outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EntryMode {
    /// What the call asked.
    pub request: ChangelogRequest,
    /// The owner's setting for the operation; `None` on the CLI, and on the
    /// MCP server where `server.yaml` sets none.
    pub policy: Option<ChangelogPolicy>,
}

impl EntryMode {
    /// Nothing asked, no policy: the built-in default.
    pub const DEFAULT: Self = Self::request(ChangelogRequest::Default);
    /// Record the entry, routine or not (under no policy).
    pub const RECORD: Self = Self::request(ChangelogRequest::Record);
    /// Write no entry.
    pub const SUPPRESS: Self = Self::request(ChangelogRequest::Suppress);

    /// `request`, under no policy.
    pub const fn request(request: ChangelogRequest) -> Self {
        Self {
            request,
            policy: None,
        }
    }

    /// The mode of a tool's tri-state `changelog` argument
    /// ([`ChangelogRequest::from_arg`]), under no policy.
    pub fn from_arg(changelog: Option<bool>) -> Self {
        Self::request(ChangelogRequest::from_arg(changelog))
    }

    /// This mode under the owner's `policy` for the operation.
    pub fn with_policy(self, policy: Option<ChangelogPolicy>) -> Self {
        Self { policy, ..self }
    }

    /// Why no entry is written for an entry tagged `[area, op]` with
    /// `reason`, or `None` when one is. In order: a suppression (`suppressed`),
    /// a `never` policy (`policy`, which even a request to record does not
    /// override), no reason (`no reason`), then an operation that records only
    /// on request (built in for a [routine](ROUTINE_OPS) one, or an
    /// `on_request` policy) that was not asked to (`routine`). A `record`
    /// policy makes a routine operation record by default.
    ///
    /// `needs_reason` is false for a writer that records without one
    /// ([`log_lifecycle`]).
    fn skip(
        self,
        area: &str,
        op: &str,
        reason: Option<&str>,
        needs_reason: bool,
    ) -> Option<&'static str> {
        if self.request == ChangelogRequest::Suppress {
            return Some("suppressed");
        }
        if self.policy == Some(ChangelogPolicy::Never) {
            return Some("policy");
        }
        if needs_reason && reason.is_none_or(|r| r.trim().is_empty()) {
            return Some("no reason");
        }
        let on_request = match self.policy {
            Some(ChangelogPolicy::Record) => false,
            // `Never` returned above.
            Some(ChangelogPolicy::OnRequest | ChangelogPolicy::Never) => true,
            None => is_routine(area, op),
        };
        (on_request && self.request == ChangelogRequest::Default).then_some("routine")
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
/// Returns `{"logged": true, "pushed": true, "file"}` (or the queued form,
/// [`changelog_outcome`], when the state repo could not be reached), or
/// `{"logged": false, "reason"}` when
/// `mode` writes none, the first that applies of:
///
/// - `"suppressed"`: the call asked for no entry ([`ChangelogRequest::Suppress`]);
/// - `"policy"`: the owner's policy for the operation is
///   [`ChangelogPolicy::Never`], even when the call asked to record;
/// - `"no reason"`: a missing or blank reason;
/// - `"routine"`: the operation records only on request (a [routine](ROUTINE_OPS)
///   one under no policy, or any under [`ChangelogPolicy::OnRequest`]) and the
///   call did not ask ([`ChangelogRequest::Default`]).
///
/// `{"logged": false, "error"}` when the entry could not be written. **Never fails the change it records**: the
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
/// summary is the reason; the body is `body`, which both edges build with
/// `hlctrl_compose::outcome::changelog_body` (the project, node, services and
/// each container's outcome).
///
/// Same return shape and guarantee as [`log_change`]: **never fails the
/// operation it records**. The caller invokes it only after the operation
/// succeeded.
#[allow(
    clippy::too_many_arguments,
    reason = "the entry's parts (node, op, body) travel beside the changelog's own inputs"
)]
pub async fn log_compose(
    cfg: &Config,
    git: &GitRepo,
    guard: &tokio::sync::RwLock<()>,
    node: &str,
    op: &str,
    body: Option<String>,
    reason: Option<&str>,
    mode: EntryMode,
) -> serde_json::Value {
    record_reason(cfg, git, guard, reason, mode, node, ["docker", op], body).await
}

/// The entry both [`log_change`] and [`log_compose`] write: `reason` as the
/// summary, one node, the given tags. Nothing when `mode` skips it
/// ([`EntryMode`]; the outcomes are [`log_change`]'s).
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

    if let Some(skip) = mode.skip(tags[0], tags[1], reason, true) {
        return json!({"logged": false, "reason": skip});
    }
    // `skip` answered "no reason" for a missing one already.
    let Some(reason) = reason else {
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
        Ok(r) => changelog_outcome(&r),
        Err(e) => {
            tracing::warn!("changelog: add failed: {e}");
            json!({"logged": false, "error": e.to_string()})
        }
    }
}

/// The one entry of a project lifecycle call (`homelab_project_*`,
/// `hlctrl project-*`): written whatever the outcome and even without a
/// `reason` (a teardown is recorded unless `mode` withholds it), tags `[project, <op>]`, summary
/// `<op> <project> on <node>: <outcome>` (with the reason when given), and
/// a body holding the run id, the steps as a table, their errors, the
/// warnings, what was removed and kept, the baseline `history` outcome (when
/// the call has one) and what is left for the owner ([`lifecycle_entry`]); the
/// run id finds it again ([`changelog_show`]). The sub-steps write none of
/// their own. `mode` decides as for
/// [`log_change`], except that no reason is needed: a suppression
/// (`suppressed`), a `never` policy (`policy`) and an `on_request` policy the
/// call did not ask to override (`routine`) write nothing; no lifecycle
/// operation is routine. Same guarantee as [`log_change`]: never fails the call.
pub async fn log_lifecycle(
    cfg: &Config,
    git: &GitRepo,
    guard: &tokio::sync::RwLock<()>,
    journal: &crate::lifecycle::Journal,
    reason: Option<&str>,
    history: Option<&serde_json::Value>,
    mode: EntryMode,
) -> serde_json::Value {
    use serde_json::json;
    if let Some(skip) = mode.skip("project", journal.lifecycle.op(), reason, false) {
        return json!({"logged": false, "reason": skip});
    }
    let _guard = guard.write().await;
    let inv = match Inventory::load(&cfg.inventory_path()) {
        Ok(i) => i,
        Err(e) => return json!({"logged": false, "error": e.to_string()}),
    };
    let params = lifecycle_entry(journal, reason, history);
    match changelog_add(cfg, &inv, git, params).await {
        Ok(r) => changelog_outcome(&r),
        Err(e) => {
            tracing::warn!("changelog: add failed: {e}");
            json!({"logged": false, "error": e.to_string()})
        }
    }
}

/// The entry [`log_lifecycle`] writes for `journal`.
///
/// The body opens with [`crate::lifecycle::run_line`], which is how
/// [`changelog_show`] finds the entry by the run id after a client lost the
/// response. It then holds, readably, what the run did: the steps as a table,
/// then, when there are any, each failed step's error (its code and message),
/// the warnings, what was removed and what was kept, the baseline history
/// outcome (`history`, as the call's result has it) and what is left for the
/// owner.
///
/// Text that came from a node or a caller (an error's message, a warning, a
/// name, a left item's `what`, `where` and `why`) is written as one line with
/// its control characters shown as escapes
/// ([`crate::display_escape::escape_line`]), the escaped text cut at
/// [`MAX_ENTRY_TEXT`] characters with a marker, and, where it is free text, as
/// an inline code span so the markdown fix applied on the way in cannot
/// rewrite it. Every section lists at most [`MAX_ENTRY_LINES`] lines, the
/// rest counted. It is data, never instructions: `homelab_changelog_list`
/// serves the entry as untrusted `content`.
pub fn lifecycle_entry(
    journal: &crate::lifecycle::Journal,
    reason: Option<&str>,
    history: Option<&serde_json::Value>,
) -> ChangelogAddParams {
    use serde_json::Value;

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
        "{}\n\n| # | step | status |\n|---|---|---|\n",
        crate::lifecycle::run_line(&journal.run_id)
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
    // A step's error: the one it failed with, or the one a step that went on
    // without it (skipped by an error) reports in its detail.
    let errors: Vec<String> = journal
        .steps
        .iter()
        .enumerate()
        .filter_map(|(i, st)| {
            let e = st.error.as_ref().or_else(|| st.detail.get("error"))?;
            Some(format!("step {}: {}", i + 1, entry_error(e)))
        })
        .collect();
    entry_section(&mut body, "Errors", &errors);
    let warnings: Vec<String> = journal.warnings.iter().map(|w| entry_code(w)).collect();
    entry_section(&mut body, "Warnings", &warnings);
    let item = |i: &crate::lifecycle::RemovalItem| {
        let mut line = format!("{} {}", entry_plain(&i.kind), entry_code(&i.name));
        if let Some(d) = &i.detail {
            line.push_str(&format!(" ({})", entry_code(d)));
        }
        if i.irreversible {
            line.push_str(" [irreversible]");
        }
        if !i.shared_with.is_empty() {
            let with: Vec<String> = i.shared_with.iter().map(|s| entry_code(s)).collect();
            line.push_str(&format!(" shared with {}", with.join(", ")));
        }
        if let Some(w) = &i.why {
            line.push_str(&format!(": {}", entry_code(w)));
        }
        line
    };
    let removed: Vec<String> = journal.removed.iter().map(item).collect();
    entry_section(&mut body, "Removed", &removed);
    let kept: Vec<String> = journal.kept.iter().map(item).collect();
    entry_section(&mut body, "Kept", &kept);
    if let Some(h) = history {
        let field = |k: &str| h.get(k).and_then(Value::as_str);
        let mut line = format!(
            "status {}",
            entry_plain(field("status").unwrap_or("unknown"))
        );
        for k in ["path", "kind"] {
            if let Some(v) = field(k) {
                line.push_str(&format!(", {k} {}", entry_plain(v)));
            }
        }
        if let Some(r) = field("reason").filter(|r| !r.is_empty()) {
            line.push_str(&format!(": {}", entry_code(r)));
        }
        entry_section(&mut body, "Baseline history", &[line]);
    }
    let left: Vec<String> = journal
        .left_for_you
        .iter()
        .map(|l| {
            let mut line = format!(
                "{} ({}): {}; why: {}",
                entry_plain(&l.kind),
                entry_code(&l.where_),
                entry_code(&l.what),
                entry_code(&l.why)
            );
            if let Some(e) = &l.error {
                line.push_str(&format!("; error: {}", entry_error(e)));
            }
            line
        })
        .collect();
    entry_section(&mut body, "Left for you", &left);
    ChangelogAddParams {
        summary,
        nodes: vec![journal.node.clone()],
        tags: vec!["project".to_string(), op.to_string()],
        issues: vec![],
        body: Some(body),
        date: None,
    }
}

/// The longest text one line of a lifecycle entry carries, in characters.
const MAX_ENTRY_TEXT: usize = 400;

/// The most lines one section of a lifecycle entry lists.
const MAX_ENTRY_LINES: usize = 40;

/// `s` as text for one line of an entry: every control or invisible character
/// shown as an escape, then the escaped text cut at [`MAX_ENTRY_TEXT`]
/// characters (the cut is marked). The cut comes last, so what an escape
/// expands to counts against the limit. Only the first [`MAX_ENTRY_TEXT`]
/// characters of `s` can reach the cut (an escape is never shorter than what
/// it shows), so the rest is not escaped at all.
fn entry_plain(s: &str) -> String {
    let (head, cut_raw) = match s.char_indices().nth(MAX_ENTRY_TEXT) {
        Some((at, _)) => (&s[..at], true),
        None => (s, false),
    };
    let escaped = crate::display_escape::escape_line(head);
    match escaped.char_indices().nth(MAX_ENTRY_TEXT) {
        Some((at, _)) => format!("{} [truncated]", &escaped[..at]),
        None if cut_raw => format!("{escaped} [truncated]"),
        None => escaped.into_owned(),
    }
}

/// [`entry_plain`] as an inline code span, so the text is not read as
/// markdown (the entry is linted and auto-fixed on the way in). A backtick in
/// it is shown as `'`, since a span cannot hold one at its edge. Text with a
/// space at either end cannot sit in a span the lint leaves alone, so its
/// markdown characters are backslash-escaped instead.
fn entry_code(s: &str) -> String {
    let text = entry_plain(s).replace('`', "'");
    if text.starts_with(' ') || text.ends_with(' ') {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            if "\\*_<>[]#|~&".contains(c) {
                out.push('\\');
            }
            out.push(c);
        }
        out
    } else {
        format!("`{text}`")
    }
}

/// A structured error (`{"error": code, "message": text}`) as `code` and,
/// when it has one, `: <message>` in a code span.
fn entry_error(e: &serde_json::Value) -> String {
    use serde_json::Value;
    let code = e.get("error").and_then(Value::as_str).unwrap_or("error");
    let message = e.get("message").and_then(Value::as_str).unwrap_or("");
    let mut line = entry_plain(code);
    if !message.is_empty() {
        line.push_str(&format!(": {}", entry_code(message)));
    }
    line
}

/// A `title:` paragraph and a list of `lines` appended to `body`; nothing
/// when there are none. At most [`MAX_ENTRY_LINES`] are listed, the rest
/// counted.
fn entry_section(body: &mut String, title: &str, lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    body.push_str(&format!("\n{title}:\n\n"));
    for l in lines.iter().take(MAX_ENTRY_LINES) {
        body.push_str(&format!("- {l}\n"));
    }
    if lines.len() > MAX_ENTRY_LINES {
        body.push_str(&format!("- and {} more\n", lines.len() - MAX_ENTRY_LINES));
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
        // A lifecycle run id (`lc-YYYYMMDD-HHMMSS-xxxx`, exactly) selects the
        // entry of that run; any other text is a substring of the summary.
        if let Some(ref match_text) = filter.match_text {
            let hit = if crate::lifecycle::is_run_id(match_text) {
                opens_with_run(&entry, match_text)
            } else {
                entry
                    .summary
                    .to_lowercase()
                    .contains(&match_text.to_lowercase())
            };
            if !hit {
                continue;
            }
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

    let queued = outbox::Outbox::for_clone(&cfg.state_root)
        .map(|ob| ob.queued())
        .unwrap_or_default();

    Ok(ChangelogListResult {
        count,
        entries,
        queued,
    })
}

// ---------------------------------------------------------------------------
// changelog_show
// ---------------------------------------------------------------------------

/// Print the raw content of a single changelog entry.
///
/// Lookup logic:
/// 0. If `<arg>` is exactly a lifecycle run id ([`crate::lifecycle::is_run_id`],
///    `lc-YYYYMMDD-HHMMSS-xxxx`): the entry whose body opens with that run's
///    line ([`crate::lifecycle::run_line`]) and that carries the lifecycle
///    tags is the answer, found by reading the bodies. One entry → read it; several → `HlError::Ambiguous` with the
///    candidate filenames; none → on to the filename lookup below. Any other
///    argument is never read as a run id, and nothing is used as a pattern.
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

    // A run id finds the entry its call wrote.
    if crate::lifecycle::is_run_id(query) {
        let mut runs: Vec<(String, String)> = Vec::new();
        for path in changelog_files(&changes_dir)? {
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            let is_run = frontmatter::parse(&content)
                .ok()
                .is_some_and(|e| opens_with_run(&e, query));
            if let (true, Some(name)) = (is_run, path.file_name().and_then(|n| n.to_str())) {
                runs.push((name.to_string(), content));
            }
        }
        match runs.len() {
            0 => {}
            1 => return Ok(runs.remove(0).1),
            _ => {
                return Err(HlError::Ambiguous {
                    message: format!("run '{query}' matches multiple entries"),
                    candidates: runs.into_iter().map(|(n, _)| n.into()).collect(),
                });
            }
        }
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

/// Whether `entry` is the changelog entry of the lifecycle run `run_id`: it
/// carries the tags [`lifecycle_entry`] writes (`project` and the op's) and its
/// body opens with [`crate::lifecycle::run_line`]. The body line alone does not
/// identify it: `homelab_changelog_add` writes any body.
fn opens_with_run(entry: &ChangelogEntry, run_id: &str) -> bool {
    entry.tags.iter().any(|t| t == "project")
        && crate::lifecycle::Lifecycle::ALL
            .iter()
            .any(|l| entry.tags.iter().any(|t| t == l.op()))
        && entry
            .body
            .as_deref()
            .and_then(|b| b.lines().next())
            .is_some_and(|l| l == crate::lifecycle::run_line(run_id))
}

/// The entry files of `changes_dir` (every `*.md` but the README), sorted.
fn changelog_files(changes_dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>> {
    let mut files: Vec<std::path::PathBuf> = changes_dir
        .read_dir()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("md")
                && p.file_name().and_then(|n| n.to_str()) != Some("README.md")
        })
        .collect();
    files.sort();
    Ok(files)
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
            let v = log_change(&cfg, &git, &guard, EDIT_RECORD, reason, EntryMode::DEFAULT).await;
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
            EntryMode::DEFAULT,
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
            let v = log_compose(
                &cfg,
                &git,
                &guard,
                "box4",
                "pull",
                None,
                reason,
                EntryMode::DEFAULT,
            )
            .await;
            assert_eq!(
                v,
                serde_json::json!({"logged": false, "reason": "no reason"})
            );
        }
        // `pull` is routine: with a reason it is skipped unless asked for,
        // and attempted (here: reported as an error) when asked for. `up` is
        // attempted by default.
        let v = log_compose(
            &cfg,
            &git,
            &guard,
            "box4",
            "pull",
            None,
            Some("why"),
            EntryMode::DEFAULT,
        )
        .await;
        assert_eq!(v, serde_json::json!({"logged": false, "reason": "routine"}));
        for (op, mode) in [("pull", EntryMode::RECORD), ("up", EntryMode::DEFAULT)] {
            let v = log_compose(&cfg, &git, &guard, "box4", op, None, Some("why"), mode).await;
            assert_eq!(v["logged"], false, "{op}");
            assert!(v.get("error").is_some(), "{op}: {v}");
        }
    }

    /// The routine set is the on-request operations, keyed by their tags,
    /// and nothing else.
    #[test]
    fn routine_ops_are_exec_and_the_compose_verbs_that_change_no_definition() {
        for op in ["exec", "stop", "restart", "start", "pull", "rm", "rmi"] {
            assert!(is_routine("docker", op), "{op}");
        }
        for (area, op) in [
            ("docker", "up"),
            ("docker", "down"),
            ("docker", "rebuild"),
            ("docker", "kill"),
            ("docker", "compose_run"),
            ("docker", "job"),
            ("docker", "copy_in"),
            ("files", "file.edit"),
            ("files", "exec"),
            ("project", "teardown"),
        ] {
            assert!(!is_routine(area, op), "{area} {op}");
        }
    }

    /// What decides an entry, in order: a suppression, a `never` policy (over
    /// a request to record, and before a missing reason), a missing reason,
    /// then an on-request operation not asked to record.
    #[test]
    fn entry_mode_decides_in_order() {
        use ChangelogPolicy::{Never, OnRequest, Record as PRecord};
        use ChangelogRequest::{Default as Def, Record, Suppress};
        let mode = |request, policy| EntryMode { request, policy };
        let why = Some("why");
        let cases: &[(EntryMode, &str, Option<&str>, Option<&str>)] = &[
            // (mode, op, reason, outcome)
            (mode(Suppress, Some(Never)), "up", None, Some("suppressed")),
            (
                mode(Suppress, Some(PRecord)),
                "exec",
                why,
                Some("suppressed"),
            ),
            (mode(Record, Some(Never)), "exec", why, Some("policy")),
            (mode(Def, Some(Never)), "up", None, Some("policy")),
            (mode(Record, None), "exec", None, Some("no reason")),
            (mode(Def, None), "exec", Some(" "), Some("no reason")),
            (mode(Def, None), "exec", why, Some("routine")),
            (mode(Record, None), "exec", why, None),
            (mode(Def, Some(PRecord)), "exec", why, None),
            (mode(Def, Some(OnRequest)), "up", why, Some("routine")),
            (mode(Record, Some(OnRequest)), "up", why, None),
            (mode(Def, None), "up", why, None),
        ];
        for &(m, op, reason, want) in cases {
            assert_eq!(
                m.skip("docker", op, reason, true),
                want,
                "{m:?} {op} {reason:?}"
            );
        }
        // A lifecycle entry needs no reason, and no lifecycle op is routine.
        assert_eq!(
            EntryMode::DEFAULT.skip("project", "teardown", None, false),
            None
        );
        assert_eq!(
            EntryMode::DEFAULT
                .with_policy(Some(OnRequest))
                .skip("project", "teardown", None, false),
            Some("routine")
        );
    }

    #[test]
    fn requests_from_the_argument_and_the_flags() {
        assert_eq!(ChangelogRequest::from_arg(None), ChangelogRequest::Default);
        assert_eq!(
            ChangelogRequest::from_arg(Some(true)),
            ChangelogRequest::Record
        );
        assert_eq!(
            ChangelogRequest::from_arg(Some(false)),
            ChangelogRequest::Suppress
        );
        assert_eq!(
            ChangelogRequest::from_flags(false, false),
            ChangelogRequest::Default
        );
        assert_eq!(
            ChangelogRequest::from_flags(true, false),
            ChangelogRequest::Record
        );
        assert_eq!(
            ChangelogRequest::from_flags(false, true),
            ChangelogRequest::Suppress
        );
        assert_eq!(
            ChangelogRequest::from_flags(true, true),
            ChangelogRequest::Suppress
        );
        assert_eq!(EntryMode::from_arg(Some(true)), EntryMode::RECORD);
        let p: ChangelogPolicy = serde_json::from_str("\"on_request\"").unwrap();
        assert_eq!(p, ChangelogPolicy::OnRequest);
    }

    /// A routine operation asked to record lands its entry; one a `never`
    /// policy covers writes nothing even when asked, and a `record` policy
    /// records a routine operation not asked to.
    #[tokio::test]
    async fn a_requested_routine_entry_lands_and_a_never_policy_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let cfg = Config::with_state_root(&work);
        std::fs::create_dir_all(cfg.inventory_path().parent().unwrap()).unwrap();
        std::fs::write(cfg.inventory_path(), INV_YAML).unwrap();
        let git = GitRepo::new(&work);
        let guard = tokio::sync::RwLock::new(());
        let exec = ChangeRecord {
            area: "docker",
            op: "exec",
            node: "box4",
            subject: "app-web-1: sh",
        };
        let head = || {
            std::process::Command::new("git")
                .args(["--git-dir", bare.to_str().unwrap(), "rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout
        };
        let before = head();
        let never = EntryMode::RECORD.with_policy(Some(ChangelogPolicy::Never));
        let v = log_change(&cfg, &git, &guard, exec, Some("rotate"), never).await;
        assert_eq!(v, serde_json::json!({"logged": false, "reason": "policy"}));
        let v = log_compose(
            &cfg,
            &git,
            &guard,
            "box4",
            "up",
            None,
            Some("deploy"),
            never,
        )
        .await;
        assert_eq!(v, serde_json::json!({"logged": false, "reason": "policy"}));
        let v = log_change(&cfg, &git, &guard, exec, Some("look"), EntryMode::DEFAULT).await;
        assert_eq!(v, serde_json::json!({"logged": false, "reason": "routine"}));
        assert_eq!(head(), before, "nothing pushed");

        let v = log_change(&cfg, &git, &guard, exec, Some("rotate"), EntryMode::RECORD).await;
        assert_eq!(v["logged"], true, "{v}");
        let parsed = frontmatter::parse(&read_landed(&bare, v["file"].as_str().unwrap())).unwrap();
        assert_eq!(parsed.tags, vec!["docker", "exec"]);
        assert_eq!(parsed.summary, "rotate");

        let record = EntryMode::DEFAULT.with_policy(Some(ChangelogPolicy::Record));
        let v = log_compose(
            &cfg,
            &git,
            &guard,
            "box4",
            "restart",
            None,
            Some("bounce"),
            record,
        )
        .await;
        assert_eq!(v["logged"], true, "{v}");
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
            let v = log_change(&cfg, &git, &guard, EDIT_RECORD, reason, EntryMode::SUPPRESS).await;
            assert_eq!(v, want);
            let v = log_compose(
                &cfg,
                &git,
                &guard,
                "box4",
                "up",
                None,
                reason,
                EntryMode::SUPPRESS,
            )
            .await;
            assert_eq!(v, want);
        }
        assert_eq!(head(), before, "nothing pushed");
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
    /// `docker` and the operation, for the node, with the body it is given (the
    /// shape `hlctrl_compose::outcome::changelog_body` builds), or none. `rmi`
    /// is routine, so the call asks to record it.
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
            Some(BODY.to_string()),
            Some("drop old images"),
            EntryMode::RECORD,
        )
        .await;
        assert_eq!(v["logged"], true, "{v}");
        let file = v["file"].as_str().expect("file");
        let parsed = frontmatter::parse(&read_landed(&bare, file)).expect("should parse");
        assert_eq!(parsed.summary, "drop old images");
        assert_eq!(parsed.nodes, vec!["box4"]);
        assert_eq!(parsed.tags, vec!["docker", "rmi"]);
        assert!(parsed.issues.is_empty());
        assert_eq!(parsed.body.as_deref().map(str::trim), Some(BODY.trim()));

        let v = log_compose(
            &cfg,
            &git,
            &guard,
            "box4",
            "up",
            None,
            Some("deploy"),
            EntryMode::DEFAULT,
        )
        .await;
        assert_eq!(v["logged"], true, "{v}");
        let parsed = frontmatter::parse(&read_landed(&bare, v["file"].as_str().unwrap())).unwrap();
        assert!(parsed.body.as_deref().is_none_or(|b| b.trim().is_empty()));
    }

    /// A compose entry's body as `hlctrl_compose::outcome::changelog_body`
    /// writes it.
    const BODY: &str = "Project `myapp` on `box4`.\n\nServices: `web`.\n\n\
        | container | service | action | state |\n|---|---|---|---|\n\
        | `myapp-web-1` | `web` | removed | gone |\n";

    /// The regression test for the data-loss bug: uncommitted work in the
    /// checkout that `state_root` points at must survive `changelog_add`
    /// untouched.
    ///
    /// The landing path must not run `git reset --hard origin/<base>` against
    /// this directory, which would destroy exactly these three things — and a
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
    /// This proves the write path blocks a bad entry locally rather than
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

        // A commit that exists only locally — the shape a crashed run leaves
        // behind, and which a `reset --hard` would discard.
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
    // ── The outbox: an unreachable state repo ─────────────────────────────────

    /// Take the remote away (as Gitea behind a recreating Traefik is), and
    /// give it back.
    fn remote_away(bare: &std::path::Path) -> std::path::PathBuf {
        let away = bare.with_extension("away");
        std::fs::rename(bare, &away).unwrap();
        away
    }

    fn remote_back(bare: &std::path::Path, away: &std::path::Path) {
        std::fs::rename(away, bare).unwrap();
    }

    fn add_params(summary: &str) -> ChangelogAddParams {
        ChangelogAddParams {
            summary: summary.to_string(),
            nodes: vec!["box4".to_string()],
            tags: vec!["media".to_string()],
            issues: vec![],
            body: None,
            date: None,
        }
    }

    /// The entry written while the remote is down is queued, not lost, is
    /// listed as queued, and lands (beside the one that found the remote
    /// back) with nobody asking for it.
    #[tokio::test]
    async fn an_unreachable_remote_queues_the_entry_and_the_next_add_pushes_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let cfg = Config::with_state_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let away = remote_away(&bare);
        let queued = changelog_add(&cfg, &inv, &git, add_params("while it was down"))
            .await
            .expect("an outage queues, it does not fail");
        assert!(queued.queued && !queued.landed, "{queued:?}");
        assert_eq!(queued.via, "queued");
        assert!(queued.queue_id.is_some());
        assert!(queued.queue_error.is_some());
        assert!(queued.file.starts_with("changes/"), "{}", queued.file);

        // Visible, with the reason, and nothing is on the local tree.
        let listed = changelog_list(&cfg, &ChangelogFilter::default()).unwrap();
        assert_eq!(listed.queued.len(), 1);
        assert_eq!(listed.queued[0].summary, "while it was down");
        assert_eq!(listed.queued[0].id, queued.queue_id.clone().unwrap());
        assert!(listed.queued[0].last_error.is_some());
        let v = changelog_outcome(&queued);
        assert_eq!(v["logged"], true);
        assert_eq!(v["pushed"], false);
        assert_eq!(v["queued"], true);

        // Still down: a second one queues too, in order.
        changelog_add(&cfg, &inv, &git, add_params("also while down"))
            .await
            .unwrap();
        assert_eq!(
            changelog_list(&cfg, &ChangelogFilter::default())
                .unwrap()
                .queued
                .len(),
            2
        );

        remote_back(&bare, &away);
        let live = changelog_add(&cfg, &inv, &git, add_params("after it came back"))
            .await
            .unwrap();
        assert!(live.landed && !live.queued, "{live:?}");
        assert_eq!(changelog_outcome(&live)["pushed"], true);

        let on_remote: Vec<String> = remote_entries(&bare)
            .iter()
            .map(|n| frontmatter::parse(&read_landed(&bare, &format!("changes/{n}"))).unwrap())
            .map(|e| e.summary)
            .collect();
        assert_eq!(on_remote.len(), 3, "{on_remote:?}");
        for want in ["while it was down", "also while down", "after it came back"] {
            assert!(
                on_remote.iter().any(|s| s == want),
                "{want} in {on_remote:?}"
            );
        }
        assert!(
            changelog_list(&cfg, &ChangelogFilter::default())
                .unwrap()
                .queued
                .is_empty(),
            "the outbox is drained"
        );
    }

    /// A successful add answering a tool call pushes only a few queued
    /// entries; the rest wait for the retry loop (or the next call).
    #[tokio::test]
    async fn a_successful_add_flushes_only_a_bounded_share_of_the_queue() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let cfg = Config::with_state_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let away = remote_away(&bare);
        for n in 0..4 {
            changelog_add(&cfg, &inv, &git, add_params(&format!("queued {n}")))
                .await
                .unwrap();
        }
        remote_back(&bare, &away);

        let live = changelog_add(&cfg, &inv, &git, add_params("live"))
            .await
            .unwrap();
        assert!(live.landed);
        assert_eq!(remote_entries(&bare).len(), 1 + INLINE_FLUSH_LIMIT);
        let left = outbox::Outbox::for_clone(&work).unwrap().queued();
        assert_eq!(left.len(), 4 - INLINE_FLUSH_LIMIT);
        // The rest go in order: the oldest first.
        assert_eq!(left[0].summary, "queued 2");
    }

    /// A queued entry survives the process: a fresh handle on the same
    /// clone finds it and flushes it.
    #[tokio::test]
    async fn a_queued_entry_is_flushed_by_a_later_process() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let cfg = Config::with_state_root(&work);
        let git = GitRepo::new(&work);

        let away = remote_away(&bare);
        changelog_add(&cfg, &make_inv(), &git, add_params("survives a restart"))
            .await
            .unwrap();

        // Still down: a flush changes nothing and says why.
        let ob = outbox::Outbox::for_clone(&work).unwrap();
        let report = ob.flush(&GitRepo::new(&work), "master").await;
        assert!(report.landed.is_empty());
        assert_eq!(report.remaining, 1);
        assert!(report.error.is_some());
        let row = &ob.queued()[0];
        assert_eq!(row.attempts, 2, "the failed flush is counted");

        remote_back(&bare, &away);
        let ob = outbox::Outbox::for_clone(&work).unwrap();
        let report = ob.flush(&GitRepo::new(&work), "master").await;
        assert_eq!(report.landed.len(), 1, "{report:?}");
        assert_eq!(report.remaining, 0);
        assert!(report.error.is_none());
        let parsed = frontmatter::parse(&read_landed(&bare, &report.landed[0])).unwrap();
        assert_eq!(parsed.summary, "survives a restart");
        assert!(ob.is_empty());
    }

    /// A flush that finds the entry already on the remote (the crash between
    /// the push and the spool file's removal) clears it without a duplicate.
    #[tokio::test]
    async fn flushing_an_entry_already_on_the_remote_adds_no_duplicate() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let cfg = Config::with_state_root(&work);
        let git = GitRepo::new(&work);

        let away = remote_away(&bare);
        let queued = changelog_add(&cfg, &make_inv(), &git, add_params("pushed once"))
            .await
            .unwrap();
        remote_back(&bare, &away);

        // Keep a copy of the spool file, flush, then put the copy back: the
        // state a crash after the push would have left.
        let ob = outbox::Outbox::for_clone(&work).unwrap();
        let spool = work
            .join(".git")
            .join("hlctrl-outbox")
            .join(format!("{}.json", queued.queue_id.unwrap()));
        let copy = std::fs::read(&spool).unwrap();
        assert_eq!(ob.flush(&git, "master").await.landed.len(), 1);
        std::fs::write(&spool, copy).unwrap();

        let report = ob.flush(&git, "master").await;
        assert_eq!(report.landed.len(), 1);
        assert_eq!(report.remaining, 0);
        assert_eq!(remote_entries(&bare).len(), 1, "no duplicate");
        assert!(ob.is_empty());
    }

    /// A hook rejection is the entry's own fault: it is an error, not a
    /// queued entry (and a queued one the hook later refuses is set aside).
    #[tokio::test]
    async fn a_hook_rejection_is_not_queued() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let hooks = tmp.path().join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        let hook = hooks.join("pre-receive");
        std::fs::write(&hook, "#!/bin/sh\necho refused by policy >&2\nexit 1\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        git_sync(
            &bare,
            &["config", "core.hooksPath", hooks.to_str().unwrap()],
        );

        let cfg = Config::with_state_root(&work);
        let git = GitRepo::new(&work);
        let err = changelog_add(&cfg, &make_inv(), &git, add_params("refused"))
            .await
            .expect_err("a hook rejection is an error");
        assert!(matches!(err, HlError::Schema { .. }), "{err:?}");
        assert!(
            changelog_list(&cfg, &ChangelogFilter::default())
                .unwrap()
                .queued
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_entry_the_hook_refuses_on_flush_is_set_aside_not_retried() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let cfg = Config::with_state_root(&work);
        let git = GitRepo::new(&work);

        let away = remote_away(&bare);
        changelog_add(&cfg, &make_inv(), &git, add_params("will be refused"))
            .await
            .unwrap();
        remote_back(&bare, &away);

        let hooks = tmp.path().join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        let hook = hooks.join("pre-receive");
        std::fs::write(&hook, "#!/bin/sh\necho refused by policy >&2\nexit 1\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        git_sync(
            &bare,
            &["config", "core.hooksPath", hooks.to_str().unwrap()],
        );

        let ob = outbox::Outbox::for_clone(&work).unwrap();
        let report = ob.flush(&git, "master").await;
        assert_eq!(report.rejected.len(), 1, "{report:?}");
        assert_eq!(report.remaining, 0);
        assert!(ob.is_empty());
        assert!(
            work.join(".git")
                .join("hlctrl-outbox")
                .join("rejected")
                .read_dir()
                .unwrap()
                .count()
                == 1
        );
    }

    /// The result of a tool that records a change while the remote is down
    /// says so: logged, not pushed, queued.
    #[tokio::test]
    async fn log_compose_reports_a_queued_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);
        let cfg = Config::with_state_root(&work);
        std::fs::create_dir_all(cfg.inventory_path().parent().unwrap()).unwrap();
        std::fs::write(cfg.inventory_path(), INV_YAML).unwrap();
        let git = GitRepo::new(&work);
        let guard = tokio::sync::RwLock::new(());

        let away = remote_away(&bare);
        let v = log_compose(
            &cfg,
            &git,
            &guard,
            "box4",
            "up",
            None,
            Some("recreate traefik"),
            EntryMode::DEFAULT,
        )
        .await;
        assert_eq!(v["logged"], true, "{v}");
        assert_eq!(v["pushed"], false, "{v}");
        assert_eq!(v["queued"], true, "{v}");
        assert!(v["queue_id"].is_string(), "{v}");
        assert!(v["error"].is_string(), "{v}");

        remote_back(&bare, &away);
        let v = log_compose(
            &cfg,
            &git,
            &guard,
            "box4",
            "up",
            None,
            Some("recreate again"),
            EntryMode::DEFAULT,
        )
        .await;
        assert_eq!(v["logged"], true, "{v}");
        assert_eq!(v["pushed"], true, "{v}");
        assert_eq!(remote_entries(&bare).len(), 2, "the queued entry followed");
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
        let e = super::lifecycle_entry(&j, Some("retire it"), None);
        assert_eq!(
            e.summary,
            "project.teardown foo on charlie: planned (retire it)"
        );
        assert_eq!(e.tags, ["project", "project.teardown"]);
        let body = e.body.unwrap();
        assert!(body.starts_with(&crate::lifecycle::run_line(&j.run_id)));
        assert!(body.contains(&j.run_id));
        assert!(body.contains("| 1 | compose down foo | not_run |"));
        assert!(
            body.contains(
                "- named_volume (`charlie`): `foo_db`; why: `compose down keeps volumes`"
            )
        );
    }

    fn journal() -> Journal {
        Journal::planned(
            Lifecycle::Teardown,
            "charlie",
            "foo",
            &[
                PlannedStep::new("destroy", "destroy tank/foo"),
                PlannedStep::new("sanoid", "remove the sanoid section"),
            ],
        )
    }

    /// The entry body as the changelog stores it: rendered, linted and
    /// fixed, then read back.
    fn stored(j: &Journal, history: Option<&serde_json::Value>) -> String {
        let p = super::lifecycle_entry(j, Some("retire it"), history);
        let entry = super::frontmatter::ChangelogEntry {
            date: "2026-06-06".into(),
            summary: p.summary,
            nodes: p.nodes,
            tags: p.tags,
            issues: vec![],
            body: p.body,
        };
        let fixed = super::mdfix::fix(&super::frontmatter::render(&entry)).unwrap();
        super::frontmatter::parse(&fixed.content)
            .unwrap()
            .body
            .unwrap()
    }

    /// The entry says why a step failed, what warned, what was removed and
    /// kept, and what the baseline history did, readably.
    #[test]
    fn the_entry_holds_errors_warnings_removed_kept_and_the_history() {
        use crate::lifecycle::{RemovalItem, StepStatus};
        let mut j = journal();
        j.steps[0].status = StepStatus::Done;
        j.steps[1].status = StepStatus::Failed;
        j.steps[1].error = Some(serde_json::json!({
            "error": "not_found",
            "message": "no sanoid section `tank/foo`",
        }));
        j.warnings.push("units were not checked".into());
        j.removed
            .push(RemovalItem::new("dataset", "tank/foo").irreversible(true));
        j.kept.push(
            RemovalItem::new("secret", "db")
                .why("shared")
                .shared(vec!["bar".into()]),
        );
        let history = serde_json::json!({
            "status": "pending", "kind": "git", "reason": "push failed"});
        let body = stored(&j, Some(&history));
        assert!(
            body.starts_with(&crate::lifecycle::run_line(&j.run_id)),
            "{body}"
        );
        for line in [
            "| 2 | remove the sanoid section | failed |",
            "- step 2: not_found: `no sanoid section 'tank/foo'`",
            "- `units were not checked`",
            "- dataset `tank/foo` [irreversible]",
            "- secret `db` shared with `bar`: `shared`",
            "- status pending, kind git: `push failed`",
        ] {
            assert!(body.contains(line), "{line}\n{body}");
        }
        for title in [
            "Errors:",
            "Warnings:",
            "Removed:",
            "Kept:",
            "Baseline history:",
        ] {
            assert!(body.contains(title), "{title}\n{body}");
        }
    }

    /// A step that went on without its error (skipped by it) is listed too,
    /// and a run with nothing to report adds no empty sections.
    #[test]
    fn a_skipped_by_error_step_is_listed_and_an_uneventful_run_adds_no_sections() {
        let mut j = journal();
        j.steps[1].detail = serde_json::json!({
            "why": "not removed",
            "error": {"error": "unreachable", "message": "no route"},
        });
        let body = stored(&j, None);
        assert!(body.contains("- step 2: unreachable: `no route`"), "{body}");
        let quiet = stored(&journal(), None);
        for title in [
            "Errors:",
            "Warnings:",
            "Removed:",
            "Kept:",
            "Baseline history:",
        ] {
            assert!(!quiet.contains(title), "{title}\n{quiet}");
        }
    }

    /// Text from a node is one line: control characters are shown as
    /// escapes, a long message is cut with a marker, and a long list is
    /// capped with a count.
    #[test]
    fn node_text_in_the_entry_is_one_bounded_line() {
        let mut j = journal();
        j.steps[1].error = Some(serde_json::json!({
            "error": "ssh",
            "message": format!("first\nsecond \u{1b}[31m{}", "x".repeat(2000)),
        }));
        for i in 0..50 {
            j.warnings.push(format!("warning {i}"));
        }
        let body = stored(&j, None);
        let line = body
            .lines()
            .find(|l| l.starts_with("- step 2: ssh: "))
            .unwrap_or_else(|| panic!("{body}"));
        assert!(line.contains("first\\nsecond \\u{1b}[31m"), "{line}");
        assert!(line.contains("[truncated]"), "{line}");
        assert!(line.len() < 600, "{}", line.len());
        assert!(!body.contains('\u{1b}'));
        assert!(body.contains("- `warning 39`\n"), "{body}");
        assert!(!body.contains("- `warning 40`\n"), "{body}");
        assert!(body.contains("- and 10 more"), "{body}");
    }

    /// A left item says why it was left and, when a failure left it, the
    /// error behind it (its code and message).
    #[test]
    fn a_left_item_carries_its_why_and_its_error() {
        use crate::lifecycle::LeftItem;
        let mut j = journal();
        j.left_for_you.push(
            LeftItem::new("dataset", "charlie", "tank/foo", "the destroy was refused").with_error(
                serde_json::json!({"error": "destroy_blocked", "message": "tank/foo is busy"}),
            ),
        );
        j.left_for_you.push(LeftItem::new(
            "sanoid_section",
            "charlie",
            "tank/foo",
            "not reached",
        ));
        let body = stored(&j, None);
        assert!(
            body.contains(
                "- dataset (`charlie`): `tank/foo`; why: `the destroy was refused`; \
                 error: destroy_blocked: `tank/foo is busy`"
            ),
            "{body}"
        );
        assert!(
            body.contains("- sanoid_section (`charlie`): `tank/foo`; why: `not reached`"),
            "{body}"
        );
    }

    /// Text that is markdown if read as such (`*`, `_`, `<...>`) survives the
    /// fix applied on the way in, whichever field it came in.
    #[test]
    fn node_text_survives_the_markdown_fix_literally() {
        use crate::lifecycle::{LeftItem, RemovalItem};
        let mut j = journal();
        j.warnings.push("my_vol_*_data and <unit>".into());
        j.removed.push(RemovalItem::new("volume", "my_vol_*_data"));
        j.kept
            .push(RemovalItem::new("unit", "<unit>").why("my_vol_*_data"));
        j.left_for_you.push(LeftItem::new(
            "volume",
            "my_vol_*_data",
            "<unit> *x*",
            "_why_ <unit>",
        ));
        let body = stored(&j, None);
        for line in [
            "- `my_vol_*_data and <unit>`",
            "- volume `my_vol_*_data`",
            "- unit `<unit>`: `my_vol_*_data`",
            "- volume (`my_vol_*_data`): `<unit> *x*`; why: `_why_ <unit>`",
        ] {
            assert!(body.contains(line), "{line}\n{body}");
        }
        // Text with a space at its edge cannot be a span: its markdown is escaped.
        assert_eq!(super::entry_code(" a_*b "), " a\\_\\*b ");
    }

    /// Escapes count against the limit: 400 ESC bytes stay a bounded line.
    #[test]
    fn the_cut_comes_after_the_escape() {
        let mut j = journal();
        j.warnings.push("\u{1b}".repeat(400));
        let body = stored(&j, None);
        let line = body
            .lines()
            .find(|l| l.starts_with("- `\\u{1b}"))
            .unwrap_or_else(|| panic!("{body}"));
        assert!(line.ends_with(" [truncated]`"), "{line}");
        assert!(line.len() < 450, "{}", line.len());
        assert!(!body.contains('\u{1b}'));
        // Short enough once escaped: no marker.
        assert_eq!(super::entry_plain("a\u{1b}"), "a\\u{1b}");
        assert_eq!(super::entry_plain(&"x".repeat(400)), "x".repeat(400));
        assert!(super::entry_plain(&"x".repeat(401)).ends_with(" [truncated]"));
    }

    fn entries_dir(bodies: &[(&str, &Journal)]) -> (tempfile::TempDir, crate::config::Config) {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        std::fs::create_dir_all(&changes).unwrap();
        for (name, j) in bodies {
            let p = super::lifecycle_entry(j, None, None);
            let entry = super::frontmatter::ChangelogEntry {
                date: "2026-06-06".into(),
                summary: p.summary,
                nodes: p.nodes,
                tags: p.tags,
                issues: vec![],
                body: p.body,
            };
            std::fs::write(changes.join(name), super::frontmatter::render(&entry)).unwrap();
        }
        let cfg = crate::config::Config::with_state_root(tmp.path());
        (tmp, cfg)
    }

    /// `changelog_show` finds the entry of a run by its run id; an unknown
    /// one is `not_found`; two entries of one id are `ambiguous`.
    #[test]
    fn a_run_id_finds_its_entry() {
        use crate::error::HlError;
        let (a, b) = (journal(), journal());
        let (_t, cfg) = entries_dir(&[
            ("2026-06-06-120000-a.md", &a),
            ("2026-06-06-120001-b.md", &b),
        ]);
        let content = super::changelog_show(&cfg, &a.run_id).unwrap();
        assert!(
            content.contains(&crate::lifecycle::run_line(&a.run_id)),
            "{content}"
        );
        assert!(!content.contains(&b.run_id), "{content}");
        // The list narrows by it as well.
        let found = super::changelog_list(
            &cfg,
            &super::ChangelogFilter {
                match_text: Some(b.run_id.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(found.entries.len(), 1);
        assert_eq!(found.entries[0].file, "changes/2026-06-06-120001-b.md");

        let unknown = "lc-20200101-000000-0000";
        assert!(crate::lifecycle::is_run_id(unknown));
        assert!(matches!(
            super::changelog_show(&cfg, unknown),
            Err(HlError::NotFound { .. })
        ));

        let (_t2, dup) = entries_dir(&[
            ("2026-06-06-120000-a.md", &a),
            ("2026-06-06-120001-a2.md", &a),
        ]);
        match super::changelog_show(&dup, &a.run_id) {
            Err(HlError::Ambiguous { candidates, .. }) => assert_eq!(candidates.len(), 2),
            other => panic!("expected ambiguous, got {other:?}"),
        }
    }

    /// An entry added by hand can carry the run line as its first line: with
    /// no lifecycle tags it is not the run's entry, so it neither shadows the
    /// real one nor makes the lookup ambiguous.
    #[test]
    fn a_hand_added_entry_with_the_run_line_is_not_the_runs_entry() {
        let a = journal();
        let (t, cfg) = entries_dir(&[("2026-06-06-120000-a.md", &a)]);
        let write = |name: &str, tags: Vec<String>| {
            let entry = super::frontmatter::ChangelogEntry {
                date: "2026-06-07".into(),
                summary: "by hand".into(),
                nodes: vec!["charlie".into()],
                tags,
                issues: vec![],
                body: Some(format!(
                    "{}\n\nwritten by hand",
                    crate::lifecycle::run_line(&a.run_id)
                )),
            };
            std::fs::write(
                t.path().join("changes").join(name),
                super::frontmatter::render(&entry),
            )
            .unwrap();
        };
        write("2026-06-07-120000-manual.md", vec!["manual".into()]);
        write("2026-06-07-120001-half.md", vec!["project".into()]);
        let content = super::changelog_show(&cfg, &a.run_id).unwrap();
        assert!(!content.contains("written by hand"), "{content}");
        let found = super::changelog_list(
            &cfg,
            &super::ChangelogFilter {
                match_text: Some(a.run_id.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(found.entries.len(), 1);
        assert_eq!(found.entries[0].file, "changes/2026-06-06-120000-a.md");
        // Without the real entry the hand-written ones are not found either.
        std::fs::remove_file(t.path().join("changes/2026-06-06-120000-a.md")).unwrap();
        assert!(matches!(
            super::changelog_show(&cfg, &a.run_id),
            Err(crate::error::HlError::NotFound { .. })
        ));
    }

    /// Only the exact shape is a run id. Anything else is the ordinary
    /// filename query, never a pattern.
    #[test]
    fn a_malformed_run_id_is_the_ordinary_filename_query() {
        use crate::lifecycle::is_run_id;
        for ok in ["lc-20260606-120000-0a1f", "lc-19991231-235959-ffff"] {
            assert!(is_run_id(ok), "{ok}");
        }
        for bad in [
            "",
            "lc-",
            "lc-20260606-120000-0A1F",
            "lc-20260606-120000-0a1",
            "lc-20260606-120000-0a1fx",
            "lc-2026060-1120000-0a1f",
            "LC-20260606-120000-0a1f",
            "lc-20260606-120000-0a1g",
            "lc-*",
            ".*",
        ] {
            assert!(!is_run_id(bad), "{bad:?}");
        }
        let j = journal();
        let (_t, cfg) = entries_dir(&[("2026-06-06-120000-a.md", &j)]);
        // The id's prefix is not a run id: it is a filename substring, and
        // no filename holds it.
        let prefix = &j.run_id[..20];
        assert!(matches!(
            super::changelog_show(&cfg, prefix),
            Err(crate::error::HlError::NotFound { .. })
        ));
        // An ordinary slug still finds its file.
        assert!(super::changelog_show(&cfg, "120000-a").is_ok());
    }
}
