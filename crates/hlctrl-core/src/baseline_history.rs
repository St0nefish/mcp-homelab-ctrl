//! The history of every compose project's baseline, kept in git.
//!
//! A node keeps each project's baseline record
//! (`/var/lib/hlctrl-priv/baseline/<project>.json`) and stays authoritative:
//! the helper enforces what the record says. This module keeps a *copy* of
//! each record in the `homelab-state` repo, at
//! `baseline/<node>/<project>.json`, one commit per change, so the owner can
//! read how a ceiling came to be (`git log -p baseline/box4/myapp.json`).
//! Only the server and the CLI write it; a node never pushes.
//!
//! - [`record`]: one project, after a change. Reads the node's current record
//!   (`compose.baseline`, the one op that returns the whole record), renders
//!   it ([`render`]: stable, sorted JSON with a trailing newline), and commits
//!   it only when it differs from what git holds. The commit message is
//!   `baseline(<node>/<project>): <summary>`, then the call's reason and the
//!   tool or origin.
//! - [`reconcile`]: every project of the chosen nodes, the same way, and the
//!   one place a file is *removed* (a project whose node reports no record).
//!   It catches up whatever [`record`] could not push, and the projects that
//!   changed without a tool (a tenant's first run seeds a record).
//!
//! **Best effort.** The baseline change already happened on the node, so a
//! failure here is never the operation's: [`record`] answers
//! [`History::Pending`] (and logs at `warn`), and the next [`reconcile`]
//! commits it.
//!
//! **One lock.** Every git write of this module (and the fetch it reads from)
//! runs behind one process-wide mutex, so a reconcile and a tool's commit
//! never race inside the process; [`GitRepo::land_tool_commit`] rebases onto
//! the remote tip, so another process (the CLI beside the server) is handled
//! by the push's non-fast-forward retry. A commit also holds the write side
//! of the clone's guard, which stalls every tool that reads the clone, so a
//! [`reconcile`] takes it only for a project that differs from git: it
//! fetches once, compares every project with that tip, and commits the rest.
//!
//! **No secret in git.** The record is read through `compose.baseline`, which
//! the helper scrubs with the project's exact-match secret set. The rendered
//! text then passes `secret.scrub` once more (the same scrub that covers a
//! tool's output), and the items that carry a free-form value (an unjudged
//! key's value, a network definition's options) are masked by the controller's
//! name and shape rules ([`crate::files::redact`]). A scrub that cannot run,
//! or an incomplete one, commits nothing ([`HistoryError::Scrub`],
//! [`HistoryError::ScrubIncomplete`]).
//!
//! **The write guard.** The only write is
//! [`GitRepo::land_tool_commit`] under [`ToolArea::Baseline`]: a path outside
//! `baseline/` cannot be written (`write_refused`), whatever a node or
//! project is called. The node and project names are checked as plain path
//! components before a path is built from them.

use std::collections::{BTreeMap, BTreeSet};

use futures::future::join_all;
use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::BaselineView;
use hlctrl_priv::proto::fs_ops::{
    SECRET_SCRUB_BYTES_MAX, SECRET_SCRUB_LINES_MAX, SecretScrub, SecretScrubParams,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::ProjectName;
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::sync::{MutexGuard, RwLock, RwLockWriteGuard};

use crate::compose_baseline;
use crate::config::Config;
use crate::discovery;
use crate::error::{HlError, Result, envelope, error_chain};
use crate::files::redact::{self, REDACTION_TOKEN, RedactSpec};
use crate::git::{GitRepo, StagedChange, ToolArea};
use crate::inventory::Inventory;
use crate::ssh::SshRunner;

/// The directory of the history in the state repo.
const AREA: &str = ToolArea::Baseline.dir();

/// Push attempts for one commit (a non-fast-forward rejection rebuilds the
/// commit on the new tip).
const MAX_PUSH_ATTEMPTS: u32 = 3;

/// The most characters of a call's reason a commit message carries.
const REASON_MAX_CHARS: usize = 1000;

/// The most characters of a failure a [`History::Pending`] carries.
const PENDING_REASON_MAX_CHARS: usize = 240;

/// The most item lines in a commit message's body.
const BODY_ITEM_LINES_MAX: usize = 40;

// The one lock of every history git write in this process: the lock every
// tool commit outside the changelog shares (`crate::git::TOOL_COMMIT_LOCK`),
// so the proposal index never fetches or pushes beside it.
use crate::git::TOOL_COMMIT_LOCK as HISTORY_LOCK;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// The state clone history is committed through: the clone, the branch the
/// tools commit to, and the lock serialising the clone's `git fetch` and push
/// against its `git pull` (the server's `state_guard`; the CLI passes a fresh
/// one).
#[derive(Clone, Copy)]
pub struct HistoryStore<'a> {
    pub git: &'a GitRepo,
    pub branch: &'a str,
    pub guard: &'a RwLock<()>,
}

/// A node, and how to reach its helper.
#[derive(Clone, Copy)]
pub struct HistoryNode<'a> {
    pub runner: &'a dyn SshRunner,
    pub node: &'a str,
    pub host: &'a str,
    pub user: &'a str,
}

/// Why a commit is made: written into its message.
#[derive(Debug, Clone, Copy)]
pub enum Cause<'a> {
    /// A tool or CLI command changed the baseline (`tool` names it, as
    /// `homelab_compose_baseline_set` or `hlctrl compose up`), with the
    /// call's `reason`.
    Tool {
        tool: &'a str,
        reason: Option<&'a str>,
    },
    /// An automatic [`reconcile`] (`origin` says who ran it: `startup`,
    /// `hlctrl state sync-baselines`).
    Reconcile { origin: &'a str },
}

impl Cause<'_> {
    fn reason(&self) -> String {
        match self {
            Cause::Tool { reason, .. } => reason
                .map(|r| clean_message_text(r, REASON_MAX_CHARS))
                .filter(|r| !r.trim().is_empty())
                .unwrap_or_else(|| "(none given)".to_string()),
            Cause::Reconcile { .. } => "reconcile".to_string(),
        }
    }

    fn origin_line(&self) -> String {
        match self {
            Cause::Tool { tool, .. } => format!("tool: {tool}"),
            Cause::Reconcile { origin } => format!("origin: {origin}"),
        }
    }
}

/// What a call to the history writer did, as a tool's `history` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum History {
    /// The record differed from git and is committed and pushed. `redacted`
    /// counts the values the controller masked on the way (omitted when 0).
    Committed {
        path: String,
        #[serde(skip_serializing_if = "is_zero")]
        redacted: usize,
    },
    /// Git already holds exactly this record; nothing was committed.
    Unchanged,
    /// The file was removed: the node reports no record ([`reconcile`]), or
    /// its record was forgotten with the project ([`remove`]).
    Removed { path: String },
    /// A [`reconcile`] left the file alone: the node does not define the
    /// project, so there is no record to read, and git keeps its history.
    Kept { reason: String },
    /// Not committed. The baseline change stands on the node; the next
    /// reconcile (the server's start, `hlctrl state sync-baselines`) commits
    /// it. `kind` is the failure's error code (`unreachable`, `write_refused`,
    /// `schema` for the remote's pre-receive hook, `git`, ...).
    Pending { reason: String, kind: String },
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl History {
    /// The `history` value of a tool result.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    fn pending(e: &HistoryError) -> Self {
        History::Pending {
            reason: truncate(&error_chain(e), PENDING_REASON_MAX_CHARS),
            kind: e.kind(),
        }
    }
}

/// Why the history of a record was not written. Each keeps its cause.
#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    /// A node or project name that is not a plain path component, so no
    /// path is built from it.
    #[error("{what} {name:?} is not usable as a path component of the history")]
    BadName { what: &'static str, name: String },
    /// The node's record could not be read (`compose.baseline`).
    #[error("reading the node's baseline failed")]
    Read(#[source] HlError),
    /// The node holds no record, and this call may not remove the file.
    #[error("the node reports no baseline record for the project")]
    NoRecord,
    /// The record could not be rendered.
    #[error("the record could not be rendered: {0}")]
    Render(String),
    /// `secret.scrub` of the rendered record failed.
    #[error("the secret scrub of the record failed")]
    Scrub(#[source] HlError),
    /// `secret.scrub` could not establish the whole secret set.
    #[error("the secret scrub of the record was incomplete, so nothing was committed")]
    ScrubIncomplete,
    /// The rendered record is more than one `secret.scrub` takes.
    #[error("the record is too large to scrub ({lines} lines, {bytes} bytes)")]
    TooLarge { lines: usize, bytes: usize },
    /// The scrub changed the text into something that is not the record.
    #[error("the scrubbed record is not valid JSON")]
    ScrubbedNotJson,
    /// Reading from or pushing to the state repo failed (a refused write,
    /// the remote's hook, a push race lost, the remote unreachable).
    #[error("the state repo: {0}")]
    Git(#[source] HlError),
}

impl HistoryError {
    /// The code of the error that stopped it: the cause's own (`unreachable`,
    /// `write_refused`, ...), else the kind of failure here.
    pub fn kind(&self) -> String {
        let cause = match self {
            HistoryError::Read(e) | HistoryError::Scrub(e) | HistoryError::Git(e) => Some(e),
            _ => None,
        };
        if let Some(e) = cause
            && let Some(code) = envelope(e).get("error").and_then(Value::as_str)
        {
            return code.to_string();
        }
        match self {
            HistoryError::BadName { .. } => "invalid_input",
            HistoryError::NoRecord => "no_record",
            HistoryError::Render(_) | HistoryError::ScrubbedNotJson => "render",
            HistoryError::Scrub(_)
            | HistoryError::ScrubIncomplete
            | HistoryError::TooLarge { .. } => "scrub",
            HistoryError::Read(_) => "read",
            HistoryError::Git(_) => "git",
        }
        .to_string()
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// A node name or project name used as a path component of
/// `baseline/<node>/<project>.json`: non-empty, ASCII letters, digits, `.`,
/// `_` and `-`, not starting with `.`. Refused, never altered.
fn path_component(what: &'static str, name: &str) -> std::result::Result<(), HistoryError> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(HistoryError::BadName {
            what,
            name: name.to_string(),
        })
    }
}

/// `baseline/<node>/<project>.json`.
fn file_path(node: &str, project: &str) -> std::result::Result<String, HistoryError> {
    path_component("node", node)?;
    path_component("project", project)?;
    Ok(format!("{AREA}/{node}/{project}.json"))
}

/// `baseline/<node>`.
fn node_dir(node: &str) -> std::result::Result<String, HistoryError> {
    path_component("node", node)?;
    Ok(format!("{AREA}/{node}"))
}

/// A rendered record: its text (what git holds), the values the controller
/// masked, and the record as JSON (for the commit's summary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    pub text: String,
    pub redacted: usize,
    pub value: Value,
}

/// `value` with every object's keys in sorted order (arrays keep theirs).
fn sorted(value: Value) -> Value {
    match value {
        Value::Object(m) => {
            let mut keys: Vec<String> = m.keys().cloned().collect();
            keys.sort();
            let mut m = m;
            let mut out = Map::new();
            for k in keys {
                if let Some(v) = m.remove(&k) {
                    out.insert(k, sorted(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(sorted).collect()),
        other => other,
    }
}

/// Mask the free-form value an item carries when the controller's name or
/// shape rules call it a secret. Returns whether it did.
///
/// Only the items whose value is arbitrary text are judged: an unjudged
/// key's or top-level key's JSON value (by the key's name and the value's
/// own keys and shapes) and a network definition's options. A path, a name or
/// a digest is never run through the shape test, which would take a hash for
/// a credential.
fn mask_item(item: &mut Item, spec: &RedactSpec) -> bool {
    match item {
        Item::UnknownKey { path, value } | Item::TopLevel { path, value } => {
            let parsed = serde_json::from_str::<Value>(value)
                .unwrap_or_else(|_| Value::String(value.clone()));
            let mut doc = Map::new();
            doc.insert(path.clone(), parsed);
            let text = Value::Object(doc).to_string();
            let clean = matches!(redact::masked("record.json", &text, spec), Ok(m) if m == text);
            if clean {
                false
            } else {
                *value = REDACTION_TOKEN.to_string();
                true
            }
        }
        Item::NetworkDef { opts, .. } => {
            let mut any = false;
            for (k, v) in opts.iter_mut() {
                let shown = redact::mask_env(k, v, spec);
                if shown != *v {
                    *v = shown;
                    any = true;
                }
            }
            any
        }
        _ => false,
    }
}

/// Render `view`, the record `project` has on `node`, as the history keeps it.
///
/// Stable by construction: keys sorted at every level, items in the order the
/// helper reports them (a sorted set), two-space indent, one trailing line
/// ending. The text omits what changes without the record changing: whether
/// it `exists` (a record, here) and when it was `updated` (git's commit date
/// says when). The node and project it belongs to are written into it.
///
/// # Errors
///
/// [`HistoryError::Render`] for a view that does not serialize.
pub fn render(
    node: &str,
    project: &str,
    view: &BaselineView,
) -> std::result::Result<Rendered, HistoryError> {
    let spec = RedactSpec::default();
    let mut view = view.clone();
    let mut redacted = 0;
    for item in &mut view.project_items {
        redacted += usize::from(mask_item(item, &spec));
    }
    for svc in view.services.values_mut() {
        for i in &mut svc.items {
            redacted += usize::from(mask_item(&mut i.item, &spec));
        }
    }
    let mut value = serde_json::to_value(&view).map_err(|e| HistoryError::Render(e.to_string()))?;
    let Value::Object(m) = &mut value else {
        return Err(HistoryError::Render("the view is not an object".into()));
    };
    m.remove("exists");
    m.remove("updated");
    m.insert("node".into(), Value::String(node.to_string()));
    m.insert("project".into(), Value::String(project.to_string()));
    let value = sorted(value);
    let mut text =
        serde_json::to_string_pretty(&value).map_err(|e| HistoryError::Render(e.to_string()))?;
    text.push('\n');
    Ok(Rendered {
        text,
        redacted,
        value,
    })
}

/// `text` through the helper's `secret.scrub` for `project` (the exact-match
/// scrub every tool output passes): the text with each known secret value
/// replaced, and how many were.
async fn scrub(
    node: &HistoryNode<'_>,
    project: &ProjectName,
    text: &str,
) -> std::result::Result<(String, usize), HistoryError> {
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    if lines.len() > SECRET_SCRUB_LINES_MAX || text.len() > SECRET_SCRUB_BYTES_MAX {
        return Err(HistoryError::TooLarge {
            lines: lines.len(),
            bytes: text.len(),
        });
    }
    let count = lines.len();
    let result = node
        .runner
        .priv_client(node.host, node.user)
        .call::<SecretScrub>(&SecretScrubParams {
            project: Some(project.clone()),
            container: None,
            lines,
            role: Role::Admin,
        })
        .await
        .map_err(HistoryError::Scrub)?;
    if result.scrub_incomplete {
        return Err(HistoryError::ScrubIncomplete);
    }
    if result.lines.len() != count {
        return Err(HistoryError::Render(
            "the scrub answered a different number of lines".into(),
        ));
    }
    let mut out = result.lines.join("\n");
    out.push('\n');
    Ok((out, result.redactions as usize))
}

// ---------------------------------------------------------------------------
// The commit message
// ---------------------------------------------------------------------------

/// `text` for a commit message: control characters other than newline and
/// tab are dropped (a NUL cannot be an argument), cut at `max` characters.
fn clean_message_text(text: &str, max: usize) -> String {
    let kept: String = text
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    truncate(kept.trim(), max)
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Every item of a rendered record as `<scope>: <item JSON>`, the scope
/// being `project` or the compose service.
fn item_lines(record: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(items) = record.get("project_items").and_then(Value::as_array) {
        for i in items {
            out.insert(format!("project: {i}"));
        }
    }
    if let Some(services) = record.get("services").and_then(Value::as_object) {
        for (name, svc) in services {
            for i in svc
                .get("items")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(item) = i.get("item") {
                    out.insert(format!("{name}: {item}"));
                }
            }
        }
    }
    out
}

/// The commit message for `new` replacing `old` (`None`: a new file):
/// `baseline(<node>/<project>): <summary>`, the items that joined and left,
/// then the cause.
fn message(
    node: &str,
    project: &str,
    old: Option<&Value>,
    new: Option<&Value>,
    cause: &Cause<'_>,
) -> String {
    let before = old.map(item_lines).unwrap_or_default();
    let after = new.map(item_lines).unwrap_or_default();
    let added: Vec<&String> = after.difference(&before).collect();
    let removed: Vec<&String> = before.difference(&after).collect();
    let summary = match (old, new) {
        (None, Some(_)) => format!("record created ({} items)", after.len()),
        (Some(_), None) => "record removed".to_string(),
        (Some(_), Some(_)) if added.is_empty() && removed.is_empty() => {
            "record rewritten (no item changed)".to_string()
        }
        _ => format!("+{} -{} items", added.len(), removed.len()),
    };
    let mut out = format!("baseline({node}/{project}): {summary}\n\n");
    let mut lines = 0;
    for (mark, set) in [('+', &added), ('-', &removed)] {
        for line in set.iter() {
            if lines == BODY_ITEM_LINES_MAX {
                break;
            }
            out.push_str(&format!("{mark} {line}\n"));
            lines += 1;
        }
    }
    let more = added.len() + removed.len();
    if more > lines {
        out.push_str(&format!("({} more not listed)\n", more - lines));
    }
    if lines > 0 {
        out.push('\n');
    }
    out.push_str(&format!(
        "reason: {}\n{}\n",
        cause.reason(),
        cause.origin_line()
    ));
    out
}

// ---------------------------------------------------------------------------
// Landing
// ---------------------------------------------------------------------------

/// The history's locks, held across a fetch-and-push: this process's one
/// history mutex, then the clone's guard against a concurrent pull.
struct Held<'a> {
    _history: MutexGuard<'static, ()>,
    _clone: RwLockWriteGuard<'a, ()>,
}

impl<'a> HistoryStore<'a> {
    async fn lock(&self) -> Held<'a> {
        let history = HISTORY_LOCK.lock().await;
        let clone = self.guard.write().await;
        Held {
            _history: history,
            _clone: clone,
        }
    }

    /// The tip of the remote branch, freshly fetched.
    async fn tip(&self) -> Result<String> {
        self.git.fetch(self.branch).await?;
        self.git.rev_parse(&format!("origin/{}", self.branch)).await
    }

    /// The remote tip, freshly fetched, for a [`reconcile`] to read every
    /// node's files from: **one fetch for the whole run**. The fetch writes
    /// no working-tree file, so it holds only the history mutex and the
    /// clone's *read* side (a pull and a commit, which hold the write side,
    /// still exclude it) and stalls no tool that reads the clone.
    async fn snapshot(&self) -> std::result::Result<String, HistoryError> {
        let _history = HISTORY_LOCK.lock().await;
        let _clone = self.guard.read().await;
        self.tip().await.map_err(HistoryError::Git)
    }

    /// The project files git holds for `node` at `tip` (a commit
    /// [`snapshot`](Self::snapshot) returned), each with its blob id. A read
    /// of immutable objects: no lock.
    async fn held_files(
        &self,
        tip: &str,
        node: &str,
    ) -> std::result::Result<BTreeMap<String, String>, HistoryError> {
        let dir = node_dir(node)?;
        let files = self
            .git
            .ls_tree_blobs(tip, &dir)
            .await
            .map_err(HistoryError::Git)?;
        Ok(files
            .into_iter()
            .filter_map(|(n, oid)| n.strip_suffix(".json").map(|p| (p.to_string(), oid)))
            .collect())
    }

    /// The blob id git gives `text` (written to the clone's object store,
    /// which commits it anyway). No lock: it reads and writes no ref.
    async fn blob_of(&self, text: &str) -> std::result::Result<String, HistoryError> {
        let scratch = tempfile::Builder::new()
            .prefix("hlctrl-baseline-")
            .tempdir()
            .map_err(|e| HistoryError::Git(e.into()))?;
        let file = scratch.path().join("record.json");
        std::fs::write(&file, text).map_err(|e| HistoryError::Git(e.into()))?;
        self.git.hash_object(&file).await.map_err(HistoryError::Git)
    }

    /// Commit `text` at `path` when git does not already hold exactly it
    /// (`None`: remove the file when git holds it). Under the history locks.
    async fn land(
        &self,
        node: &str,
        project: &str,
        path: &str,
        new: Option<&Rendered>,
        cause: &Cause<'_>,
    ) -> std::result::Result<Landed, HistoryError> {
        let scratch = tempfile::Builder::new()
            .prefix("hlctrl-baseline-")
            .tempdir()
            .map_err(|e| HistoryError::Git(e.into()))?;
        let _held = self.lock().await;
        let tip = self.tip().await.map_err(HistoryError::Git)?;
        let held = self
            .git
            .blob_id_at(&tip, path)
            .await
            .map_err(HistoryError::Git)?;
        let staged = match new {
            Some(r) => {
                let file = scratch.path().join("record.json");
                std::fs::write(&file, &r.text).map_err(|e| HistoryError::Git(e.into()))?;
                let blob = self
                    .git
                    .hash_object(&file)
                    .await
                    .map_err(HistoryError::Git)?;
                if held.as_deref() == Some(blob.as_str()) {
                    return Ok(Landed::Unchanged);
                }
                StagedChange::Put {
                    path: path.to_string(),
                    blob,
                }
            }
            None => {
                if held.is_none() {
                    return Ok(Landed::Unchanged);
                }
                StagedChange::Remove {
                    path: path.to_string(),
                }
            }
        };
        let old: Option<Value> = match &held {
            Some(oid) => self
                .git
                .read_blob(oid)
                .await
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok()),
            None => None,
        };
        let msg = message(node, project, old.as_ref(), new.map(|r| &r.value), cause);
        self.git
            .land_tool_commit(
                self.branch,
                &[ToolArea::Baseline],
                &msg,
                MAX_PUSH_ATTEMPTS,
                None,
                |_| Ok((vec![staged.clone()], ())),
            )
            .await
            .map_err(HistoryError::Git)?;
        Ok(match new {
            Some(_) => Landed::Committed,
            None => Landed::Removed,
        })
    }
}

enum Landed {
    Committed,
    Unchanged,
    Removed,
}

// ---------------------------------------------------------------------------
// The writer
// ---------------------------------------------------------------------------

/// Bring git's copy of `project`'s record on `node` up to date. With
/// `allow_remove`, a node that reports no record removes the file.
///
/// `held` is the files git held for the node at a snapshot a [`reconcile`]
/// fetched (project to blob id): a record equal to it, or a missing one git
/// does not hold, is `unchanged` without a lock or a fetch, and only a
/// project that differs goes on to [`HistoryStore::land`], which fetches and
/// compares again under the locks. `None` (a tool's single project) always
/// lands.
async fn sync_project(
    store: &HistoryStore<'_>,
    node: &HistoryNode<'_>,
    project: &ProjectName,
    cause: &Cause<'_>,
    allow_remove: bool,
    held: Option<&BTreeMap<String, String>>,
) -> std::result::Result<History, HistoryError> {
    let path = file_path(node.node, project.as_str())?;
    let view = compose_baseline::baseline(node.runner, node.host, node.user, project, Role::Admin)
        .await
        .map_err(HistoryError::Read)?;
    if !view.exists {
        if !allow_remove {
            return Err(HistoryError::NoRecord);
        }
        if held.is_some_and(|h| !h.contains_key(project.as_str())) {
            return Ok(History::Unchanged);
        }
        return Ok(
            match store
                .land(node.node, project.as_str(), &path, None, cause)
                .await?
            {
                Landed::Removed => History::Removed { path },
                _ => History::Unchanged,
            },
        );
    }
    let mut rendered = render(node.node, project.as_str(), &view)?;
    let (text, scrubbed) = scrub(node, project, &rendered.text).await?;
    if text != rendered.text {
        rendered.value = serde_json::from_str(&text).map_err(|_| HistoryError::ScrubbedNotJson)?;
        rendered.text = text;
    }
    rendered.redacted += scrubbed;
    if rendered.redacted > 0 {
        tracing::warn!(
            node = node.node,
            project = project.as_str(),
            redacted = rendered.redacted,
            "baseline history: values that look secret were masked before the commit"
        );
    }
    if let Some(held) = held
        && held.get(project.as_str()) == Some(&store.blob_of(&rendered.text).await?)
    {
        return Ok(History::Unchanged);
    }
    Ok(
        match store
            .land(node.node, project.as_str(), &path, Some(&rendered), cause)
            .await?
        {
            Landed::Committed => History::Committed {
                path,
                redacted: rendered.redacted,
            },
            _ => History::Unchanged,
        },
    )
}

/// The history of `project`'s baseline on `node` after a change: reads the
/// node's current record and commits it when it differs from git (the commit
/// message carries `cause`). **Best effort**: it never fails the change it
/// follows. A failure is [`History::Pending`] and a `warn` log; the next
/// [`reconcile`] commits it.
pub async fn record(
    store: &HistoryStore<'_>,
    node: &HistoryNode<'_>,
    project: &ProjectName,
    cause: &Cause<'_>,
) -> History {
    match sync_project(store, node, project, cause, false, None).await {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(
                node = node.node,
                project = project.as_str(),
                error = %error_chain(&e),
                kind = %e.kind(),
                "baseline history: the change is not in git yet (a reconcile commits it)"
            );
            History::pending(&e)
        }
    }
}

/// The history of `project`'s baseline on `node` after the node's record was
/// forgotten (`compose.baseline_forget`: the project is gone): removes git's
/// copy of the file (the commit message carries `cause`). It reads nothing
/// from the node, which no longer holds the record; call it only once the
/// node's record is gone. A file git does not hold is [`History::Unchanged`].
/// **Best effort**, as [`record`]: a failure is [`History::Pending`] and a
/// `warn` log. A [`reconcile`] keeps the file of a project the node does not
/// define, so a pending removal is finished by `homelab_compose_baseline_remove`
/// of the gone project (no `item`), which forgets the node's record, finds none
/// and removes the file again.
pub async fn remove(
    store: &HistoryStore<'_>,
    node: &str,
    project: &ProjectName,
    cause: &Cause<'_>,
) -> History {
    let landed = async {
        let path = file_path(node, project.as_str())?;
        let landed = store
            .land(node, project.as_str(), &path, None, cause)
            .await?;
        Ok::<_, HistoryError>(match landed {
            Landed::Removed => History::Removed { path },
            _ => History::Unchanged,
        })
    }
    .await;
    match landed {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(
                node,
                project = project.as_str(),
                error = %error_chain(&e),
                kind = %e.kind(),
                "baseline history: the removed record is still in git"
            );
            History::pending(&e)
        }
    }
}

// ---------------------------------------------------------------------------
// Reconcile
// ---------------------------------------------------------------------------

/// A project's part of a [`NodeReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectReport {
    pub project: String,
    pub history: History,
}

/// What a [`reconcile`] did on one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeReport {
    pub node: String,
    #[serde(flatten)]
    pub outcome: NodeOutcome,
}

/// A node's part of a [`Reconciled`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NodeOutcome {
    /// Every project was handled; each has its own outcome.
    Done { projects: Vec<ProjectReport> },
    /// The node was not read (unreachable, disabled, no helper) or its
    /// projects could not be listed; the other nodes went on.
    Skipped { reason: String, kind: String },
}

/// The result of a [`reconcile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reconciled {
    pub nodes: Vec<NodeReport>,
}

impl Reconciled {
    /// `(committed, removed, unchanged, pending, nodes skipped)`.
    pub fn counts(&self) -> (usize, usize, usize, usize, usize) {
        let mut c = (0, 0, 0, 0, 0);
        for n in &self.nodes {
            match &n.outcome {
                NodeOutcome::Skipped { .. } => c.4 += 1,
                NodeOutcome::Done { projects } => {
                    for p in projects {
                        match p.history {
                            History::Committed { .. } => c.0 += 1,
                            History::Removed { .. } => c.1 += 1,
                            History::Unchanged | History::Kept { .. } => c.2 += 1,
                            History::Pending { .. } => c.3 += 1,
                        }
                    }
                }
            }
        }
        c
    }
}

/// Where a [`reconcile`] reads from and writes to.
#[derive(Clone, Copy)]
pub struct ReconcileEnv<'a> {
    pub runner: &'a dyn SshRunner,
    pub inv: &'a Inventory,
    pub cfg: &'a Config,
    pub store: HistoryStore<'a>,
}

fn skipped(e: &HistoryError) -> NodeOutcome {
    NodeOutcome::Skipped {
        reason: truncate(&error_chain(e), PENDING_REASON_MAX_CHARS),
        kind: e.kind(),
    }
}

/// One node: its projects (the ones its helper discovers, and the ones git
/// already holds), each synced with removal allowed.
async fn reconcile_node(
    env: &ReconcileEnv<'_>,
    name: &str,
    origin: &str,
    tip: &str,
) -> NodeOutcome {
    let Some(entry) = env.inv.get(name) else {
        return skipped(&HistoryError::Read(HlError::UnknownNode {
            node: name.to_string(),
        }));
    };
    if !(entry.enabled && entry.has_helper()) {
        return NodeOutcome::Skipped {
            reason: "the node is disabled or has no helper".to_string(),
            kind: "disabled".to_string(),
        };
    }
    let node = HistoryNode {
        runner: env.runner,
        node: name,
        host: &entry.ssh_host,
        user: &env.cfg.deploy_user,
    };
    let discovered = match discovery::project_roots(env.runner, env.inv, env.cfg, name).await {
        Ok(roots) => roots,
        Err(e) => {
            let e = HistoryError::Read(e);
            tracing::warn!(node = name, error = %error_chain(&e), "baseline history: node skipped");
            return skipped(&e);
        }
    };
    let held = match env.store.held_files(tip, name).await {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(node = name, error = %error_chain(&e), "baseline history: node skipped");
            return skipped(&e);
        }
    };
    let discovered_names: BTreeSet<String> = discovered.into_keys().collect();
    let mut projects: BTreeMap<String, bool> = BTreeMap::new();
    for p in &discovered_names {
        projects.insert(p.clone(), true);
    }
    for p in held.keys() {
        projects.entry(p.clone()).or_insert(false);
    }
    let cause = Cause::Reconcile { origin };
    let mut reports = Vec::new();
    for (project, discovered) in projects {
        let history = match ProjectName::parse(&project) {
            Err(e) => History::Pending {
                reason: format!("project {project:?}: {e}"),
                kind: "invalid_input".to_string(),
            },
            Ok(p) => match sync_project(&env.store, &node, &p, &cause, true, Some(&held)).await {
                Ok(h) => h,
                // A project git holds that the node does not define: nothing
                // to read, so nothing to say about its record.
                Err(HistoryError::Read(HlError::NotFound { message, .. })) if !discovered => {
                    History::Kept {
                        reason: truncate(&message, PENDING_REASON_MAX_CHARS),
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        node = name,
                        project = %project,
                        error = %error_chain(&e),
                        "baseline history: project not committed"
                    );
                    History::pending(&e)
                }
            },
        };
        reports.push(ProjectReport { project, history });
    }
    NodeOutcome::Done { projects: reports }
}

/// Bring the history up to date for every project of `nodes` (every enabled
/// node with a helper when empty): the projects each helper discovers and the
/// ones git already holds, each read from the node and committed when it
/// differs. The remote is fetched **once** and every project is compared with
/// that tip; only the projects that differ take the write lock of the clone
/// (a fleet at rest takes it not at all). The one writer that **removes** a file: a project whose node
/// reports no record. A node that cannot be reached or listed is skipped (a
/// `warn` log, [`NodeOutcome::Skipped`]) and the others go on. Commits are
/// serialised behind the module's lock; the commit message says
/// `reconcile` and `origin`.
///
/// # Errors
///
/// [`HlError::UnknownNode`] for a named node the inventory lacks; nothing is
/// done then.
pub async fn reconcile(
    env: &ReconcileEnv<'_>,
    nodes: &[String],
    origin: &str,
) -> Result<Reconciled> {
    let names: Vec<String> = if nodes.is_empty() {
        env.inv.helper_nodes().map(|(n, _)| n.to_string()).collect()
    } else {
        for n in nodes {
            if !env.inv.contains(n) {
                return Err(HlError::UnknownNode { node: n.clone() });
            }
        }
        nodes.to_vec()
    };
    // One fetch for the run; every node reads its files from that tip, and
    // only a project that differs from it takes the locks to commit.
    let tip = match names.is_empty() {
        true => Ok(String::new()),
        false => env.store.snapshot().await,
    };
    let reports = join_all(names.iter().map(|name| {
        let tip = &tip;
        async move {
            NodeReport {
                node: name.clone(),
                outcome: match tip {
                    Ok(tip) => reconcile_node(env, name, origin, tip).await,
                    Err(e) => {
                        tracing::warn!(node = %name, error = %error_chain(e), "baseline history: node skipped");
                        skipped(e)
                    }
                },
            }
        }
    }))
    .await;
    Ok(Reconciled { nodes: reports })
}

#[cfg(test)]
mod tests;
