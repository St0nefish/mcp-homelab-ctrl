//! The proposal index in git: one Markdown document per finished proposal,
//! `proposals/<id>.md` in the `homelab-state` repo, which the wiki indexes so
//! `homelab_proposal_search` can rank proposals by meaning.
//!
//! The server's state database stays authoritative: a document is a copy of
//! what a proposal was when it last ended (or, once reopened, of the pending
//! proposal it is again, until it ends anew), and a search resolves
//! each wiki hit against the database by the id in its path ([`parse_id`]),
//! never against the document's text. This module renders a [`ProposalDoc`]
//! ([`render`]: deterministic frontmatter in the changelog's style, then a
//! body whose every line starts with a fixed label) and lands it
//! ([`record`]).
//!
//! **Free text is cleaned, not scrubbed.** Every agent-written value
//! (rationale, evidence, step arguments, result, deny reason) passes
//! [`clean_text`]: control and invisible formatting characters count as
//! spaces, whitespace is collapsed and the value is cut to a size. There is
//! no secret scrubber for this text: the nodes scrub what they return before
//! a proposal stores it, and the controller holds no secret values of its
//! own to scrub. What a proposal says lands in the state repo's git history.
//!
//! **Best effort.** The proposal already reached its final state, so a
//! failure here is never the transition's: [`record`] answers
//! [`Indexed::Pending`] and the caller (the server's index queue) tries
//! again later.
//!
//! **The write guard.** The only write is [`GitRepo::land_tool_commit`]
//! under [`ToolArea::Proposals`]: a path outside `proposals/` cannot be
//! written (`write_refused`). The path is built from the proposal's integer
//! id only. The commit message carries the id and the state, no agent text.

use serde::Serialize;
use tokio::sync::RwLock;

use crate::changelog::frontmatter::{escape_yaml_scalar, yaml_str_list};
use crate::error::{HlError, envelope, error_chain};
use crate::git::{
    GitRepo, PullFailureKind, StagedChange, TOOL_COMMIT_LOCK, ToolArea, classify_pull_stderr,
};

/// The directory of the index in the state repo.
pub const AREA: &str = ToolArea::Proposals.dir();

/// The wiki path every proposal document lives under.
pub const PATH_PREFIX: &str = "proposals/";

/// Push attempts for one commit (a non-fast-forward rejection rebuilds the
/// commit on the new tip).
const MAX_PUSH_ATTEMPTS: u32 = 3;

/// The longest free-text field of a document, in characters.
pub const FIELD_CHARS: usize = 2000;
/// The longest summary (the rationale's head), in characters.
pub const SUMMARY_CHARS: usize = 160;
/// The longest arguments of one step, in characters.
pub const STEP_ARGS_CHARS: usize = 400;
/// The longest short value (a source, a key, a name), in characters.
pub const NAME_CHARS: usize = 200;
/// The most names of each kind (nodes, projects, services) a document lists.
pub const MAX_NAMES: usize = 32;
/// The most characters of a failure an [`Indexed::Pending`] carries.
const PENDING_REASON_MAX_CHARS: usize = 240;

// ---------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------

/// One step of a [`ProposalDoc`]: the tool and its arguments as compact
/// JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocStep {
    pub tool: String,
    pub args: String,
}

/// Who decided a proposal, when, and why it was denied.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DocDecision {
    pub by: Option<String>,
    pub at: Option<jiff::Timestamp>,
    pub deny_reason: Option<String>,
}

/// A finished proposal as the index holds it. Plain data: the server builds
/// it from its stored proposal. The grant is named by its id, never by its
/// token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalDoc {
    pub id: i64,
    pub source: String,
    pub dedupe_key: Option<String>,
    /// The grant's id (`grt_...`).
    pub grant: String,
    /// Who the audit log names for the proposer.
    pub proposer: String,
    pub nodes: Vec<String>,
    pub projects: Vec<String>,
    pub services: Vec<String>,
    /// The final state (`done`, `denied`, ...).
    pub state: String,
    pub rationale: String,
    /// The evidence, as compact JSON.
    pub evidence: Option<String>,
    pub steps: Vec<DocStep>,
    pub decision: DocDecision,
    /// The result, as compact JSON.
    pub result: Option<String>,
    pub created: jiff::Timestamp,
    pub updated: jiff::Timestamp,
}

/// Invisible formatting characters agent-written text must not carry:
/// zero-width and directional marks and overrides, the byte-order mark.
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}' | '\u{feff}'
    )
}

/// Agent-written `text` as a document holds it: control and invisible
/// formatting characters count as spaces, whitespace is collapsed (so the
/// value is one line), and the result is cut to `max` characters, a `…`
/// marking the cut. Not a secret scrub (see the module docs).
pub fn clean_text(text: &str, max: usize) -> String {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || c.is_control() || is_invisible(c))
        .filter(|w| !w.is_empty())
        .collect();
    cut(&words.join(" "), max)
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// `proposals/<id>.md`.
pub fn file_path(id: i64) -> String {
    format!("{AREA}/{id}.md")
}

/// The proposal id a wiki path names: exactly `proposals/<id>.md` (a
/// leading `/` allowed, as the wiki may write one), `<id>` a positive
/// decimal with no leading zero. Anything else is `None`, so a hit for any
/// other file is dropped rather than guessed at.
pub fn parse_id(wiki_path: &str) -> Option<i64> {
    let p = wiki_path.strip_prefix('/').unwrap_or(wiki_path);
    let digits = p.strip_prefix(PATH_PREFIX)?.strip_suffix(".md")?;
    if digits.is_empty()
        || digits.starts_with('0')
        || digits.len() > 18
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    digits.parse().ok().filter(|n| *n > 0)
}

/// Each of `names` cleaned, sorted, without duplicates or empties, at most
/// [`MAX_NAMES`].
fn name_list(names: &[String]) -> Vec<String> {
    let mut out: Vec<String> = names
        .iter()
        .map(|n| clean_text(n, NAME_CHARS))
        .filter(|n| !n.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_NAMES);
    out
}

fn quoted(s: &str) -> String {
    format!("\"{}\"", escape_yaml_scalar(s))
}

/// Seconds-precision RFC 3339, UTC.
fn stamp(t: jiff::Timestamp) -> String {
    let t = jiff::Timestamp::from_second(t.as_second()).unwrap_or(t);
    t.to_string()
}

/// The document of `doc`: YAML frontmatter in the changelog's style (`date`,
/// `summary`, `nodes`, `tags`, then the proposal's own keys), then a body
/// whose every line starts with a fixed label, so no agent text can open a
/// fence, a heading or a second frontmatter block. Deterministic: the same
/// proposal renders the same bytes, so an unchanged proposal commits nothing.
pub fn render(doc: &ProposalDoc) -> String {
    let field = |s: &str| clean_text(s, FIELD_CHARS);
    let state = clean_text(&doc.state, NAME_CHARS);
    let source = clean_text(&doc.source, NAME_CHARS);
    let rationale = field(&doc.rationale);
    let nodes = name_list(&doc.nodes);
    let projects = name_list(&doc.projects);
    let services = name_list(&doc.services);
    let mut out = String::from("---\n");
    out.push_str(&format!(
        "date: {}\n",
        quoted(&doc.updated.strftime("%Y-%m-%d").to_string())
    ));
    out.push_str(&format!(
        "summary: {}\n",
        quoted(&clean_text(&doc.rationale, SUMMARY_CHARS))
    ));
    if !nodes.is_empty() {
        out.push_str(&format!("nodes: {}\n", yaml_str_list(&nodes)));
    }
    out.push_str(&format!(
        "tags: {}\n",
        yaml_str_list(&["proposal".to_string(), state.clone()])
    ));
    out.push_str(&format!("id: {}\n", doc.id));
    out.push_str(&format!("source: {}\n", quoted(&source)));
    out.push_str(&format!("state: {}\n", quoted(&state)));
    if let Some(k) = &doc.dedupe_key {
        out.push_str(&format!(
            "dedupe_key: {}\n",
            quoted(&clean_text(k, NAME_CHARS))
        ));
    }
    out.push_str(&format!(
        "grant: {}\n",
        quoted(&clean_text(&doc.grant, NAME_CHARS))
    ));
    out.push_str(&format!(
        "proposer: {}\n",
        quoted(&clean_text(&doc.proposer, NAME_CHARS))
    ));
    if !projects.is_empty() {
        out.push_str(&format!("projects: {}\n", yaml_str_list(&projects)));
    }
    if !services.is_empty() {
        out.push_str(&format!("services: {}\n", yaml_str_list(&services)));
    }
    if let Some(by) = &doc.decision.by {
        out.push_str(&format!(
            "decided_by: {}\n",
            quoted(&clean_text(by, NAME_CHARS))
        ));
    }
    if let Some(at) = doc.decision.at {
        out.push_str(&format!("decided_at: {}\n", quoted(&stamp(at))));
    }
    out.push_str(&format!("created_at: {}\n", quoted(&stamp(doc.created))));
    out.push_str(&format!("updated_at: {}\n", quoted(&stamp(doc.updated))));
    out.push_str("---\n\n");

    out.push_str(&format!("# Proposal {}\n\n", doc.id));
    out.push_str(&format!("Outcome: {state}, from source {source}.\n\n"));
    out.push_str(&format!("Rationale: {rationale}\n\n"));
    out.push_str("Steps:\n\n");
    for (i, s) in doc.steps.iter().enumerate() {
        out.push_str(&format!(
            "- Step {}: {} {}\n",
            i + 1,
            clean_text(&s.tool, NAME_CHARS),
            clean_text(&s.args, STEP_ARGS_CHARS)
        ));
    }
    if doc.steps.is_empty() {
        out.push_str("- Step: none\n");
    }
    out.push('\n');
    if let Some(e) = &doc.evidence {
        out.push_str(&format!("Evidence: {}\n\n", field(e)));
    }
    let decision = match (&doc.decision.by, doc.decision.at) {
        (Some(by), Some(at)) => {
            format!("decided by {} at {}", clean_text(by, NAME_CHARS), stamp(at))
        }
        (Some(by), None) => format!("decided by {}", clean_text(by, NAME_CHARS)),
        _ => "nobody decided it".to_string(),
    };
    out.push_str(&format!("Decision: {decision}.\n\n"));
    if let Some(why) = &doc.decision.deny_reason {
        out.push_str(&format!("Deny reason: {}\n\n", field(why)));
    }
    if let Some(r) = &doc.result {
        out.push_str(&format!("Result: {}\n\n", field(r)));
    }
    // One trailing newline.
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------------------
// Landing
// ---------------------------------------------------------------------------

/// The state clone the index is committed through: the clone, the branch the
/// tools commit to, and the lock serialising the clone's fetch and push
/// against its `git pull` (the server's `state_guard`).
#[derive(Clone, Copy)]
pub struct IndexStore<'a> {
    pub git: &'a GitRepo,
    pub branch: &'a str,
    pub guard: &'a RwLock<()>,
}

/// What [`record`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Indexed {
    /// The document differed from git and is committed and pushed.
    Committed { path: String },
    /// Git already holds exactly this document; nothing was committed.
    Unchanged { path: String },
    /// Not committed; the caller tries again later. `kind` is the failure's
    /// error code (`git`, `unreachable`, `write_refused`, `schema` for the
    /// remote's pre-receive hook, ...). `outage` says the remote could not
    /// be reached or read (every document would fail the same way), as
    /// opposed to this one write being refused.
    Pending {
        reason: String,
        kind: String,
        #[serde(skip)]
        outage: bool,
    },
}

impl Indexed {
    /// Whether git holds the document now (committed or unchanged).
    pub fn is_landed(&self) -> bool {
        matches!(self, Indexed::Committed { .. } | Indexed::Unchanged { .. })
    }

    fn pending(e: &HlError, outage: bool) -> Self {
        Indexed::Pending {
            reason: cut(&error_chain(e), PENDING_REASON_MAX_CHARS),
            kind: envelope(e)
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("git")
                .to_string(),
            outage,
        }
    }
}

/// Commit `doc`'s rendering at `proposals/<id>.md` when git does not hold
/// exactly it. **Best effort**: a failure is [`Indexed::Pending`] and a
/// `warn` log, never an error. Holds the process's tool-commit lock and the
/// write side of the clone's guard for one document's fetch and push.
pub async fn record(store: &IndexStore<'_>, doc: &ProposalDoc) -> Indexed {
    let path = file_path(doc.id);
    let out = land(store, doc, &path).await;
    if let Indexed::Pending { reason, kind, .. } = &out {
        tracing::warn!(
            id = doc.id,
            %reason,
            %kind,
            "proposal index: the document is not in git yet (the queue tries again)"
        );
    }
    out
}

async fn land(store: &IndexStore<'_>, doc: &ProposalDoc, path: &str) -> Indexed {
    let text = render(doc);
    let scratch = match tempfile::Builder::new()
        .prefix("hlctrl-proposal-")
        .tempdir()
    {
        Ok(s) => s,
        Err(e) => return Indexed::pending(&e.into(), false),
    };
    let file = scratch.path().join("proposal.md");
    if let Err(e) = std::fs::write(&file, &text) {
        return Indexed::pending(&e.into(), false);
    }
    let _commit = TOOL_COMMIT_LOCK.lock().await;
    let _clone = store.guard.write().await;
    // The remote's tip, freshly fetched: a failure here is the remote's.
    let tip = match store.git.fetch(store.branch).await {
        Ok(()) => match store
            .git
            .rev_parse(&format!("origin/{}", store.branch))
            .await
        {
            Ok(t) => t,
            Err(e) => return Indexed::pending(&e, true),
        },
        Err(e) => return Indexed::pending(&e, true),
    };
    let held = match store.git.blob_id_at(&tip, path).await {
        Ok(h) => h,
        Err(e) => return Indexed::pending(&e, false),
    };
    let blob = match store.git.hash_object(&file).await {
        Ok(b) => b,
        Err(e) => return Indexed::pending(&e, false),
    };
    if held.as_deref() == Some(blob.as_str()) {
        return Indexed::Unchanged {
            path: path.to_string(),
        };
    }
    let staged = StagedChange::Put {
        path: path.to_string(),
        blob,
    };
    let message = format!(
        "proposal({}): {}\n\nproposal index document\n",
        doc.id,
        clean_text(&doc.state, NAME_CHARS)
    );
    match store
        .git
        .land_tool_commit(
            store.branch,
            &[ToolArea::Proposals],
            &message,
            MAX_PUSH_ATTEMPTS,
            None,
            |_| Ok((vec![staged.clone()], ())),
        )
        .await
    {
        Ok(()) => Indexed::Committed {
            path: path.to_string(),
        },
        Err(e) => Indexed::pending(&e, commit_failure_is_outage(&e)),
    }
}

/// Whether a failed [`GitRepo::land_tool_commit`] of one document is an
/// outage of the remote (every document would fail the same way, so the
/// round stops) rather than this document's own failure (the row is
/// deferred and the round goes on). Only a transport failure, git's own
/// stderr classified as [`PullFailureKind::Unreachable`] by
/// [`classify_pull_stderr`], is an outage. A refused write, the remote's
/// hook, a local plumbing failure, a push rejection of any other kind and
/// a lost race past the retries are the document's: treating one of them
/// as an outage would stop every later row behind it for good.
pub fn commit_failure_is_outage(e: &HlError) -> bool {
    match e {
        HlError::Git(msg) => classify_pull_stderr(msg) == PullFailureKind::Unreachable,
        _ => false,
    }
}

#[cfg(test)]
mod tests;
