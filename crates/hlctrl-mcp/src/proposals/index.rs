//! The wiki index queue: each finished proposal becomes one document in the
//! state repo, `proposals/<id>.md` ([`hlctrl_core::proposal_index`]), which
//! the wiki indexes for `homelab_proposal_search`.
//!
//! # The queue
//!
//! The queue is the `proposals` table itself. Every change into a final
//! state sets `index_state = 'pending'` and bumps `index_gen` in the same
//! transaction as the change ([`super::ProposalStore`]'s state hook), so no
//! path to a final state misses it. A proposal reopened from `resolved`
//! after its document was queued is queued again at a new `index_gen`, so
//! the document in git is rewritten as the pending proposal it is (a search
//! keeps final proposals only, so it drops that hit) until it ends again.
//! Without a state clone the server builds its store without the index,
//! and nothing is queued (`index_state` stays `none`). The index pushes as
//! the changelog and the baseline history do (with `HL_STATE_TOKEN`, or
//! what the remote URL and the container provide), so it is on whenever
//! they can be.
//!
//! # The drain
//!
//! [`ProposalIndexer::drain_once`] takes up to [`BATCH`] queued proposals
//! that are due, oldest change first. It writes each one's document and
//! marks it `done` once git holds it (committed or unchanged). The mark is
//! made only if the proposal is still queued at the `index_gen` read, so a
//! proposal that ended again while its document was being written stays
//! queued for the newer one.
//!
//! - **An outage** (the remote cannot be fetched, or a commit failed for
//!   want of the transport: [`proposal_index::commit_failure_is_outage`])
//!   stops the round. Every row stays queued and the drain backs off,
//!   doubling from [`TICK`] up to [`MAX_BACKOFF`]. A wake-up cuts a backoff
//!   short once the last failure is at least [`TICK`] old
//!   ([`backoff_after_nudge`]). While a fetch hangs it holds the clone's
//!   write guard, which stalls the tools that read the clone; the backoff
//!   keeps that rare.
//! - **Any other failure of one document** (a refused write, a local git
//!   failure, a push rejection) is logged at `error` and defers that row,
//!   and the round goes on, so one bad row never holds up the rest. The
//!   delay doubles with each failure of that row in a row, from
//!   [`ROW_RETRY`] up to [`ROW_RETRY_MAX`]; the remote's pre-receive hook
//!   refusing the push defers it by [`HOOK_RETRY`].
//!
//! [`ProposalIndexer::spawn`] runs a round at start, then on every wake-up
//! (a change that queues a document notifies it) and every [`TICK`]. It runs
//! beside the decisions, never in their way: a transition only writes its
//! row, and the drain's git work happens outside any store call.

use std::sync::Arc;
use std::time::Duration;

use hlctrl_core::git::GitRepo;
use hlctrl_core::proposal_index::{self, DocDecision, DocStep, IndexStore, Indexed, ProposalDoc};
use serde_json::Value;
use tokio::sync::{Notify, RwLock};

use super::{Proposal, ProposalError, ProposalStore};
use crate::HomelabServer;

/// The most documents one round writes.
pub const BATCH: u32 = 20;
/// The time between rounds when nothing wakes the drain.
pub const TICK: Duration = Duration::from_secs(60);
/// The longest wait after an outage.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30 * 60);
/// When a document whose write failed is first tried again.
pub const ROW_RETRY: Duration = Duration::from_secs(10 * 60);
/// The longest delay of a document whose writes keep failing.
pub const ROW_RETRY_MAX: Duration = Duration::from_secs(6 * 3600);
/// When a document the remote's pre-receive hook refused is tried again.
pub const HOOK_RETRY: Duration = Duration::from_secs(6 * 3600);

/// What one round did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Drained {
    /// Documents committed.
    pub committed: usize,
    /// Documents git already held as they are.
    pub unchanged: usize,
    /// Rows deferred after a refusal of their document.
    pub deferred: usize,
    /// The round stopped at an outage of the remote.
    pub outage: bool,
    /// The round was full: more may be due.
    pub more: bool,
}

/// The drain of the wiki index queue, over the server's state clone.
#[derive(Clone)]
pub struct ProposalIndexer {
    store: ProposalStore,
    git: GitRepo,
    branch: String,
    guard: Arc<RwLock<()>>,
    nudge: Arc<Notify>,
}

impl std::fmt::Debug for ProposalIndexer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProposalIndexer").finish_non_exhaustive()
    }
}

impl HomelabServer {
    /// The index drain of this server, when the index is on (a state clone
    /// exists and the state database is configured).
    pub(crate) fn proposal_indexer(&self) -> Option<ProposalIndexer> {
        let nudge = self.proposal_index.clone()?;
        Some(ProposalIndexer {
            store: self.proposal_store()?,
            git: self.state_git(),
            branch: self.cfg.changelog_branch.clone(),
            guard: Arc::clone(&self.state_guard),
            nudge,
        })
    }
}

/// The names a resolved target holds under `key`, at its top and in each of
/// several targets it holds.
fn names_of(target: &Value, key: &str, out: &mut Vec<String>) {
    match target.get(key) {
        Some(Value::String(s)) => out.push(s.clone()),
        Some(Value::Array(a)) => out.extend(a.iter().filter_map(Value::as_str).map(String::from)),
        _ => {}
    }
    if let Some(ts) = target.get("targets").and_then(Value::as_array) {
        for t in ts {
            names_of(t, key, out);
        }
    }
}

/// The document of the stored proposal `p`.
pub fn doc_of(p: &Proposal) -> ProposalDoc {
    let (mut nodes, mut projects, mut services) = (Vec::new(), Vec::new(), Vec::new());
    for s in &p.steps {
        names_of(&s.resolved_target, "node", &mut nodes);
        names_of(&s.resolved_target, "project", &mut projects);
        names_of(&s.resolved_target, "service", &mut services);
        if let Some(svc) = s.args.get("service").and_then(Value::as_str) {
            services.push(svc.to_string());
        }
    }
    let mut result = p.result.clone();
    if let Some(c) = &p.condition_cleared
        && result.is_none()
    {
        result = Some(serde_json::json!({"condition_cleared": c.reason}));
    }
    ProposalDoc {
        id: p.id,
        source: p.source.clone(),
        dedupe_key: p.dedupe_key.clone(),
        grant: p.grant_id.clone(),
        proposer: p.proposer.clone(),
        nodes,
        projects,
        services,
        state: p.state.as_str().to_string(),
        rationale: p.rationale.clone(),
        evidence: p.evidence.as_ref().map(Value::to_string),
        steps: p
            .steps
            .iter()
            .map(|s| DocStep {
                tool: s.tool.clone(),
                args: s.args.to_string(),
            })
            .collect(),
        decision: DocDecision {
            by: p.decided_by.clone(),
            at: p.decided_at,
            deny_reason: p.deny_reason.clone(),
        },
        result: result.as_ref().map(Value::to_string),
        created: p.created_at,
        updated: p.updated_at,
    }
}

#[cfg(test)]
fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

/// What is left of a backoff when a wake-up comes `since_failure` after the
/// outage, with `remaining` of it still to wait: nothing (run now) once the
/// failure is at least [`TICK`] old, else the rest of that [`TICK`] (never
/// more than `remaining`), so a remote that came back is written to soon
/// after it does, and a burst of wake-ups never hammers one that is down.
pub fn backoff_after_nudge(since_failure: Duration, remaining: Duration) -> Duration {
    TICK.saturating_sub(since_failure).min(remaining)
}

impl ProposalIndexer {
    /// An indexer over `store`, writing through `git` to `branch` under
    /// `guard` (tests build one around a local remote).
    #[cfg(test)]
    pub fn new(
        store: ProposalStore,
        git: GitRepo,
        branch: &str,
        guard: Arc<RwLock<()>>,
        nudge: Arc<Notify>,
    ) -> Self {
        Self {
            store,
            git,
            branch: branch.to_string(),
            guard,
            nudge,
        }
    }

    /// One round of the drain (see the module docs). A store failure is the
    /// error; a git failure never is.
    pub async fn drain_once(&self) -> Result<Drained, ProposalError> {
        let now = self.store.now().as_second();
        let due = self.store.index_due(now, BATCH).await?;
        let mut out = Drained {
            more: due.len() == BATCH as usize,
            ..Drained::default()
        };
        let target = IndexStore {
            git: &self.git,
            branch: &self.branch,
            guard: &self.guard,
        };
        for (id, generation) in due {
            let Some(p) = self.store.get(id).await? else {
                continue;
            };
            match proposal_index::record(&target, &doc_of(&p)).await {
                Indexed::Committed { .. } => {
                    out.committed += 1;
                    self.store.mark_indexed(id, generation).await?;
                }
                Indexed::Unchanged { .. } => {
                    out.unchanged += 1;
                    self.store.mark_indexed(id, generation).await?;
                }
                Indexed::Pending { outage: true, .. } => {
                    out.outage = true;
                    out.more = false;
                    break;
                }
                Indexed::Pending { kind, reason, .. } => {
                    let (base, cap) = if kind == "schema" {
                        (HOOK_RETRY, HOOK_RETRY)
                    } else {
                        (ROW_RETRY, ROW_RETRY_MAX)
                    };
                    let retry_in_secs = self
                        .store
                        .defer_index(id, generation, now, base, cap)
                        .await?;
                    tracing::error!(
                        id,
                        %kind,
                        %reason,
                        retry_in_secs,
                        "proposal index: the document could not be written; it is tried again \
                         later and the other documents go on"
                    );
                    out.deferred += 1;
                }
            }
        }
        Ok(out)
    }

    /// Drain the queue for as long as the process lives: a round now, then
    /// on every wake-up and every [`TICK`], backing off after an outage (a
    /// wake-up cuts a backoff short only as [`backoff_after_nudge`] says).
    /// Aborting the handle stops it between rounds.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut backoff = TICK;
            let mut wait = Duration::ZERO;
            let mut backing_off = false;
            loop {
                if !wait.is_zero() {
                    let failed_at = tokio::time::Instant::now();
                    let mut deadline = failed_at + wait;
                    loop {
                        tokio::select! {
                            () = tokio::time::sleep_until(deadline) => break,
                            () = self.nudge.notified() => {
                                if !backing_off {
                                    break;
                                }
                                let now = tokio::time::Instant::now();
                                let rest = backoff_after_nudge(
                                    now.saturating_duration_since(failed_at),
                                    deadline.saturating_duration_since(now),
                                );
                                if rest.is_zero() {
                                    break;
                                }
                                deadline = now + rest;
                            }
                        }
                    }
                }
                match self.drain_once().await {
                    Ok(d) if d.outage => {
                        tracing::warn!(
                            retry_in_secs = backoff.as_secs(),
                            "proposal index: the state repo is unreachable; the queue waits"
                        );
                        wait = backoff;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        backing_off = true;
                    }
                    Ok(d) => {
                        if d.committed > 0 || d.deferred > 0 {
                            tracing::info!(
                                committed = d.committed,
                                unchanged = d.unchanged,
                                deferred = d.deferred,
                                "proposal index round"
                            );
                        }
                        backoff = TICK;
                        backing_off = false;
                        wait = if d.more { Duration::ZERO } else { TICK };
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "proposal index: the queue could not be read");
                        backing_off = false;
                        wait = TICK;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests;
