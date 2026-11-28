//! The executor of approved proposals: the owner's decision on a pending
//! proposal, and the replay of an approved one.
//!
//! # Deciding
//!
//! [`ProposalExecutor::approve`] and [`ProposalExecutor::deny`] move a
//! pending proposal to `approved` or `denied` with a compare-and-swap on its
//! state ([`super::ProposalStore::transition`]): of two decisions racing for
//! one proposal exactly one wins, and the other is told the state it found.
//! Each decision writes one `approval` audit row naming the approver. Only
//! the owner decides; no MCP tool calls these (the owner's dashboard does,
//! [`super::dashboard`]). A decision may carry the [`super::revision`] the
//! owner saw ([`ProposalExecutor::approve_seen`], [`ProposalExecutor::deny_seen`]):
//! it is checked in the same store call as the state swap, so a dedupe update
//! landing in between refuses the decision ([`DecideError::Changed`]).
//!
//! # Replaying
//!
//! An approval spawns the replay and returns at once. The replay:
//!
//! 1. reloads the proposal's grant: a grant that is gone, revoked or expired
//!    fails the proposal before any step runs, every step `skipped`;
//! 2. moves the proposal to `executing` and runs its steps in order, each
//!    through the server's own MCP service as the grant
//!    ([`super::dispatch`]) in [`ProposalMode::Replay`]: the call resolves
//!    its target now and, at the settle point where it was captured, the
//!    digest of what it would do must equal the one the owner approved, or
//!    it stops before it acts (step `stale`). The grant is reloaded before
//!    each step, so a revocation during a run stops what remains;
//! 3. stops at the first step that does not succeed (`stale` or `failed`;
//!    a command that exited non-zero or timed out is `failed`),
//!    marks the rest `skipped` and the proposal `failed` with its
//!    `failed_step`; nothing is rolled back. When every step succeeded the
//!    proposal is `done`.
//!
//! A step's stored result is the tool's own answer, as the grant would read
//! it from a direct call (a tenant's output is scrubbed of known secrets by
//! the node), cut to [`MAX_RESULT_BYTES`].
//!
//! A replay never leaves a proposal `executing` on its own: a panic or a
//! store failure fails it. When the grant store itself cannot be read (after
//! one retry) the proposal is `interrupted`, with steps already run as they
//! are and a step that was `running` left so, and the finish is reported; a
//! server stopped mid-run marks it `interrupted` at the next start
//! ([`ProposalExecutor::sweep_startup`]).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::dispatch::{self, Outcome};
use super::{Proposal, ProposalError, ProposalState, ProposalStore, Settle, Step, StepState};
use crate::HomelabServer;
use crate::approval::{ProposalMode, ReplaySink, ReplayVerdict};
use crate::audit::{AuditRecord, PrincipalKind};
use crate::grants::{GrantError, GrantId, GrantStatus, GrantStore};
use crate::principal::Principal;

/// The largest result stored for one step, as compact JSON, in bytes.
pub const MAX_RESULT_BYTES: usize = 64 * 1024;
/// The longest deny reason, in characters.
pub const MAX_DENY_REASON_CHARS: usize = 2000;
/// The longest approver name, in characters.
pub const MAX_APPROVER_CHARS: usize = 128;
/// How long a replay waits before it reads a grant once more after the grant
/// store failed.
pub const GRANT_READ_RETRY: Duration = Duration::from_millis(250);
/// How often the expiry sweep runs.
pub const EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// A change of a proposal the outside world may want to hear of
/// ([`ProposalEvents`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalEvent {
    /// A new proposal was stored (not a dedupe update of a pending one).
    Created,
    /// A proposal resolved within the flap window was reopened: pending
    /// again, with the new rationale, evidence and priority.
    Reopened,
    /// The source reported the condition gone and the pending proposal was
    /// resolved (`homelab_proposal_resolve`). Matrix only: the source that
    /// made the call is not called back.
    Resolved,
    /// The owner approved it; its replay has started.
    Approved,
    /// The owner denied it.
    Denied,
    /// It waited past `pending_ttl`.
    Expired,
    /// Its replay ended, or was found interrupted at startup: its state is
    /// `done`, `failed` or `interrupted`.
    Finished,
}

/// Where the proposal events go. Called after the change is stored, with
/// the proposal as it now is; an implementation must not block (it spawns
/// what it sends). The default hears nothing.
pub trait ProposalEvents: Send + Sync {
    fn notify(&self, event: ProposalEvent, proposal: &Proposal) {
        let _ = (event, proposal);
    }
}

/// The events of a server that sends none.
#[derive(Debug, Default)]
pub struct NoEvents;

impl ProposalEvents for NoEvents {}

/// Why a decision was refused.
#[derive(Debug, thiserror::Error)]
pub enum DecideError {
    #[error("proposals are not enabled on this server (server.yaml `proposals`)")]
    Disabled,
    #[error("no proposal {id}")]
    NotFound { id: i64 },
    #[error("proposal {id} is {state}, not pending: it was decided already")]
    NotPending { id: i64, state: ProposalState },
    #[error("proposal {id} waited past its pending_ttl and has expired")]
    Expired { id: i64 },
    #[error("proposal {id} changed since it was shown; reload it and decide again")]
    Changed { id: i64 },
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Store(#[from] ProposalError),
}

/// Who decided: 1 to [`MAX_APPROVER_CHARS`] characters, no control
/// character, no surrounding whitespace.
pub(crate) fn approver(value: &str) -> Result<String, DecideError> {
    let n = value.chars().count();
    if n == 0 || n > MAX_APPROVER_CHARS {
        return Err(DecideError::Invalid(format!(
            "the approver must be 1 to {MAX_APPROVER_CHARS} characters, got {n}"
        )));
    }
    if value.chars().any(char::is_control) || value.trim() != value {
        return Err(DecideError::Invalid(
            "the approver must have no control character and no surrounding whitespace".to_string(),
        ));
    }
    Ok(value.to_string())
}

/// A deny reason: 1 to [`MAX_DENY_REASON_CHARS`] characters, no control
/// character other than a newline or a tab. Refused, never cut.
fn deny_reason(value: &str) -> Result<String, DecideError> {
    let n = value.chars().count();
    if n == 0 || n > MAX_DENY_REASON_CHARS {
        return Err(DecideError::Invalid(format!(
            "a deny reason must be 1 to {MAX_DENY_REASON_CHARS} characters, got {n}"
        )));
    }
    if value
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(DecideError::Invalid(
            "a deny reason must contain no control character other than a newline or a tab"
                .to_string(),
        ));
    }
    Ok(value.to_string())
}

/// `body` as a step stores it: itself, or a note of its size past
/// [`MAX_RESULT_BYTES`].
fn bounded(body: Value) -> Value {
    let n = body.to_string().len();
    if n <= MAX_RESULT_BYTES {
        body
    } else {
        json!({"truncated": true, "bytes": n})
    }
}

/// How one step ended.
enum StepEnd {
    Done(Value),
    Stale(Value),
    Failed(Value),
}

/// The owner's decisions and the replays of approved proposals. Cheap to
/// clone; built by [`HomelabServer::proposal_executor`].
#[derive(Clone)]
pub struct ProposalExecutor {
    server: HomelabServer,
    store: ProposalStore,
    grants: GrantStore,
    events: Arc<dyn ProposalEvents>,
}

impl HomelabServer {
    /// The executor over this server's state database; `None` without one.
    pub(crate) fn proposal_executor(&self) -> Option<ProposalExecutor> {
        let db = self.store.as_ref()?;
        Some(ProposalExecutor {
            server: self.clone(),
            store: self.proposal_store()?,
            grants: GrantStore::new(Arc::clone(db)),
            events: Arc::clone(&self.proposal_events),
        })
    }
}

impl ProposalExecutor {
    /// This executor over `store` (tests inject a clock through it).
    #[cfg(test)]
    pub(crate) fn with_store(mut self, store: ProposalStore) -> Self {
        self.store = store;
        self
    }

    fn emit(&self, event: ProposalEvent, p: &Proposal) {
        self.events.notify(event, p);
    }

    async fn emit_id(&self, event: ProposalEvent, id: i64) {
        match self.store.get(id).await {
            Ok(Some(p)) => self.emit(event, &p),
            Ok(None) => {}
            Err(e) => tracing::warn!(id, error = %e, "cannot read a proposal to report it"),
        }
    }

    /// The one `approval` audit row of a decision on `p`: under the grant
    /// that proposed it, naming `approver`.
    async fn audit_decision(&self, p: &Proposal, approver: &str, approved: bool, reason: String) {
        let Some(audit) = self.server.audit_log() else {
            return;
        };
        let steps: Vec<Value> = p
            .steps
            .iter()
            .map(|s| json!({"idx": s.idx, "tool": s.tool, "digest": s.digest}))
            .collect();
        let mut row = AuditRecord::system(
            "homelab_propose",
            "approval",
            json!({"proposal_id": p.id, "source": p.source, "steps": steps}),
            approved,
            Some(reason),
        );
        row.principal_kind = PrincipalKind::Grant;
        row.principal = p.proposer.clone();
        row.grant_id = Some(p.grant_id.clone());
        row.approver = Some(approver.to_string());
        audit.record(row).await;
    }

    /// The pending proposal `id`, or why it cannot be decided. One past its
    /// `pending_ttl` is expired here (the sweep may not have run yet).
    async fn pending(&self, id: i64, ttl: Option<Duration>) -> Result<Proposal, DecideError> {
        let p = self
            .store
            .get(id)
            .await?
            .ok_or(DecideError::NotFound { id })?;
        if p.state != ProposalState::Pending {
            return Err(DecideError::NotPending { id, state: p.state });
        }
        if let Some(ttl) = ttl {
            let age = self.store.now().as_second() - p.created_at.as_second();
            if age >= i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX) {
                match self
                    .store
                    .transition(
                        id,
                        ProposalState::Pending,
                        ProposalState::Expired,
                        Settle::default(),
                    )
                    .await
                {
                    Ok(()) => self.emit_id(ProposalEvent::Expired, id).await,
                    Err(ProposalError::StateChanged { actual, .. }) => {
                        return Err(DecideError::NotPending { id, state: actual });
                    }
                    Err(e) => return Err(e.into()),
                }
                return Err(DecideError::Expired { id });
            }
        }
        Ok(p)
    }

    /// The owner `approver` approves pending proposal `id`: it becomes
    /// `approved` (exactly one of racing decisions wins) and its replay is
    /// spawned. Returns the replay's handle, which the caller may drop.
    #[cfg(test)]
    pub async fn approve(
        &self,
        id: i64,
        approver_name: &str,
    ) -> Result<tokio::task::JoinHandle<()>, DecideError> {
        self.approve_seen(id, approver_name, None).await
    }

    /// [`Self::approve`], and only while the proposal's [`super::revision`]
    /// is still `seen` (when given): otherwise [`DecideError::Changed`] and
    /// nothing is approved.
    pub async fn approve_seen(
        &self,
        id: i64,
        approver_name: &str,
        seen: Option<String>,
    ) -> Result<tokio::task::JoinHandle<()>, DecideError> {
        let approver = approver(approver_name)?;
        let ttl = {
            let policy = self.server.policy.current();
            let cfg = policy
                .proposals()
                .filter(|c| c.enabled)
                .ok_or(DecideError::Disabled)?;
            cfg.pending_ttl.duration()
        };
        let p = self.pending(id, Some(ttl)).await?;
        self.store
            .transition(
                id,
                ProposalState::Pending,
                ProposalState::Approved,
                Settle {
                    decided_by: Some(approver.clone()),
                    expect_revision: seen,
                    ..Settle::default()
                },
            )
            .await
            .map_err(|e| decide_err(id, e))?;
        self.audit_decision(&p, &approver, true, "proposal approved".to_string())
            .await;
        self.emit_id(ProposalEvent::Approved, id).await;
        Ok(self.spawn_run(id, approver))
    }

    /// The owner `approver` denies pending proposal `id`, with an optional
    /// `reason` the proposer reads. Exactly one of racing decisions wins.
    #[cfg(test)]
    pub async fn deny(
        &self,
        id: i64,
        approver_name: &str,
        reason: Option<&str>,
    ) -> Result<(), DecideError> {
        self.deny_seen(id, approver_name, reason, None).await
    }

    /// [`Self::deny`], and only while the proposal's [`super::revision`] is
    /// still `seen` (when given): otherwise [`DecideError::Changed`].
    pub async fn deny_seen(
        &self,
        id: i64,
        approver_name: &str,
        reason: Option<&str>,
        seen: Option<String>,
    ) -> Result<(), DecideError> {
        let approver = approver(approver_name)?;
        let reason = reason.map(deny_reason).transpose()?;
        let p = self.pending(id, None).await?;
        self.store
            .transition(
                id,
                ProposalState::Pending,
                ProposalState::Denied,
                Settle {
                    decided_by: Some(approver.clone()),
                    deny_reason: reason,
                    expect_revision: seen,
                    ..Settle::default()
                },
            )
            .await
            .map_err(|e| decide_err(id, e))?;
        self.audit_decision(&p, &approver, false, "proposal denied".to_string())
            .await;
        self.emit_id(ProposalEvent::Denied, id).await;
        Ok(())
    }

    /// Spawn the replay of approved proposal `id`, watched: a replay that
    /// panics or cannot record its end leaves no proposal `executing`.
    fn spawn_run(&self, id: i64, approver: String) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let inner = tokio::spawn({
                let this = this.clone();
                async move { this.run(id, &approver).await }
            });
            let end = match inner.await {
                Ok(Ok(())) => return this.emit_id(ProposalEvent::Finished, id).await,
                // The grant store could not be read (after a retry): nothing
                // is known of the grant, so the proposal is not failed. It
                // is settled `interrupted`, as a restart would, and reported.
                Ok(Err(e @ ProposalError::Grant(_))) => {
                    tracing::error!(id, error = %crate::admin::chain(&e),
                        "a proposal replay could not read its grant; interrupted");
                    match this.interrupt(id, &crate::admin::chain(&e)).await {
                        Ok(()) => return this.emit_id(ProposalEvent::Finished, id).await,
                        Err(e) => format!("the replay could not record its interruption: {e}"),
                    }
                }
                Ok(Err(e)) => format!("the replay could not record its progress: {e}"),
                Err(e) => format!("the replay stopped: {e}"),
            };
            tracing::error!(id, error = %end, "a proposal replay failed");
            this.fail_stranded(id, &end).await;
            this.emit_id(ProposalEvent::Finished, id).await;
        })
    }

    /// Mark proposal `id` `interrupted` if its replay was left `approved` or
    /// `executing` by a failure that says nothing of what the grant allows
    /// (the grant store could not be read). The same transition as the
    /// startup sweep's, for this one proposal: steps already run stay as
    /// they are, and a step left `running` keeps that state, its outcome
    /// being unknown. `why` is stored in the result.
    async fn interrupt(&self, id: i64, why: &str) -> Result<(), ProposalError> {
        let Some(p) = self.store.get(id).await? else {
            return Ok(());
        };
        if !matches!(p.state, ProposalState::Approved | ProposalState::Executing) {
            return Ok(());
        }
        let mut result = summary(&p.steps, "interrupted", None);
        result["reason"] = json!({
            "error": "grant_store_unavailable",
            "message": format!(
                "the grant store could not be read, so the proposal stopped; the steps shown \
                 as running have an unknown outcome: {why}"
            ),
        });
        match self
            .store
            .transition(
                id,
                p.state,
                ProposalState::Interrupted,
                Settle {
                    result: Some(result),
                    ..Settle::default()
                },
            )
            .await
        {
            // Another hand settled it first.
            Err(ProposalError::StateChanged { .. }) => Ok(()),
            other => other,
        }
    }

    /// Fail proposal `id` if a replay left it `approved` or `executing`: the
    /// step it was on (whose outcome is unknown) `failed`, every step not
    /// reached `skipped`.
    async fn fail_stranded(&self, id: i64, why: &str) {
        let Ok(Some(p)) = self.store.get(id).await else {
            return;
        };
        if !matches!(p.state, ProposalState::Approved | ProposalState::Executing) {
            return;
        }
        let mut failed_step = None;
        for s in &p.steps {
            let to = match s.state {
                StepState::Running => {
                    failed_step = Some(s.idx);
                    StepState::Failed
                }
                StepState::Pending => StepState::Skipped,
                _ => continue,
            };
            let note = (to == StepState::Failed)
                .then(|| json!({"error": "replay_failed", "message": why}));
            let _ = self.store.set_step_state(id, s.idx, to, note).await;
        }
        let result = json!({"outcome": "failed", "reason": "replay_failed", "message": why});
        let _ = self
            .store
            .transition(
                id,
                p.state,
                ProposalState::Failed,
                Settle {
                    failed_step,
                    result: Some(result),
                    ..Settle::default()
                },
            )
            .await;
    }

    /// Read grant `id`, once more after [`GRANT_READ_RETRY`] when the store
    /// itself could not answer.
    async fn read_grant(&self, id: &GrantId) -> Result<crate::grants::Grant, GrantError> {
        match self.grants.show(id).await {
            Err(GrantError::Store(e)) => {
                tracing::warn!(error = %crate::admin::chain(&e), "the grant store could not be read; retrying");
                tokio::time::sleep(GRANT_READ_RETRY).await;
                self.grants.show(id).await
            }
            other => other,
        }
    }

    /// The grant of `p` as it is now, or why it may not replay anything: a
    /// grant that is gone, revoked, expired or unreadable for good is the
    /// proposal's failure ([`PrincipalError::Unavailable`]); a store that
    /// cannot answer is an outage, not the grant's doing
    /// ([`PrincipalError::Store`]).
    async fn principal_of(&self, p: &Proposal) -> Result<Principal, PrincipalError> {
        let unavailable = |message: String| {
            PrincipalError::Unavailable(json!({"error": "grant_unavailable", "message": message}))
        };
        let id = GrantId::parse(&p.grant_id).map_err(|e| unavailable(e.to_string()))?;
        let grant = match self.read_grant(&id).await {
            Ok(g) => g,
            // Only a store that cannot answer is an outage; every other
            // refusal (no such grant, a stored spec that cannot be read) is
            // permanent and the proposal's own failure.
            Err(e @ GrantError::Store(_)) => return Err(PrincipalError::Store(e)),
            Err(e) => return Err(unavailable(crate::admin::chain(&e))),
        };
        match grant.status(jiff::Timestamp::now()) {
            GrantStatus::Active => Ok(Principal::Grant(Arc::new(grant))),
            GrantStatus::Revoked => Err(PrincipalError::Unavailable(json!({
                "error": "grant_revoked",
                "message": "the grant that proposed this was revoked; nothing more ran",
            }))),
            GrantStatus::Expired => Err(PrincipalError::Unavailable(json!({
                "error": "grant_expired",
                "message": "the grant that proposed this has expired; nothing more ran",
            }))),
        }
    }

    /// Replay approved proposal `id` ([the module doc](self#replaying)).
    async fn run(&self, id: i64, approver: &str) -> Result<(), ProposalError> {
        let Some(p) = self.store.get(id).await? else {
            return Ok(());
        };
        if p.state != ProposalState::Approved {
            return Ok(());
        }
        // A grant gone, revoked, expired or unreadable for good since the
        // proposal: nothing runs. A store that cannot answer is not that:
        // the error goes up and the proposal is settled `interrupted`.
        let gone = match self.principal_of(&p).await {
            Ok(_) => None,
            Err(PrincipalError::Unavailable(why)) => Some(why),
            Err(PrincipalError::Store(e)) => return Err(ProposalError::Grant(e)),
        };
        if let Some(why) = gone {
            for s in &p.steps {
                self.store
                    .set_step_state(id, s.idx, StepState::Skipped, None)
                    .await?;
            }
            let mut result = summary(&p.steps, "failed", None);
            result["reason"] = why;
            return self
                .store
                .transition(
                    id,
                    ProposalState::Approved,
                    ProposalState::Failed,
                    Settle {
                        result: Some(result),
                        ..Settle::default()
                    },
                )
                .await;
        }
        match self
            .store
            .transition(
                id,
                ProposalState::Approved,
                ProposalState::Executing,
                Settle::default(),
            )
            .await
        {
            Ok(()) => {}
            // Another hand moved it (a startup sweep of another server on
            // the same store): it is not this replay's.
            Err(ProposalError::StateChanged { .. }) => return Ok(()),
            Err(e) => return Err(e),
        }
        let mut failed: Option<(i64, Value)> = None;
        for s in &p.steps {
            if failed.is_some() {
                self.store
                    .set_step_state(id, s.idx, StepState::Skipped, None)
                    .await?;
                continue;
            }
            // Reloaded before every step: a revocation mid-run stops here.
            let principal = match self.principal_of(&p).await {
                Ok(pr) => pr,
                Err(PrincipalError::Store(e)) => return Err(ProposalError::Grant(e)),
                Err(PrincipalError::Unavailable(why)) => {
                    self.store
                        .set_step_state(id, s.idx, StepState::Skipped, None)
                        .await?;
                    failed = Some((s.idx, why));
                    continue;
                }
            };
            self.store
                .set_step_state(id, s.idx, StepState::Running, None)
                .await?;
            match self.replay_step(&p, s, principal, approver).await {
                StepEnd::Done(body) => {
                    self.store
                        .set_step_state(id, s.idx, StepState::Done, Some(body))
                        .await?;
                }
                StepEnd::Stale(body) => {
                    self.store
                        .set_step_state(id, s.idx, StepState::Stale, Some(body.clone()))
                        .await?;
                    failed = Some((s.idx, body));
                }
                StepEnd::Failed(body) => {
                    self.store
                        .set_step_state(id, s.idx, StepState::Failed, Some(body.clone()))
                        .await?;
                    failed = Some((s.idx, body));
                }
            }
        }
        let steps = self
            .store
            .get(id)
            .await?
            .map(|p| p.steps)
            .unwrap_or_default();
        let (to, settle) = match failed {
            None => (
                ProposalState::Done,
                Settle {
                    result: Some(summary(&steps, "done", None)),
                    ..Settle::default()
                },
            ),
            Some((idx, why)) => {
                let mut result = summary(&steps, "failed", Some(idx));
                result["reason"] = why
                    .get("error")
                    .cloned()
                    .unwrap_or_else(|| json!("step_failed"));
                (
                    ProposalState::Failed,
                    Settle {
                        failed_step: Some(idx),
                        result: Some(result),
                        ..Settle::default()
                    },
                )
            }
        };
        self.store
            .transition(id, ProposalState::Executing, to, settle)
            .await
    }

    /// Run step `s` of `p` as `principal`, checked against its digest.
    async fn replay_step(
        &self,
        p: &Proposal,
        s: &Step,
        principal: Principal,
        approver: &str,
    ) -> StepEnd {
        let Value::Object(args) = &s.args else {
            return StepEnd::Failed(json!({
                "error": "invalid_step",
                "message": "the stored arguments are not an object",
            }));
        };
        let sink = Arc::new(ReplaySink::new(
            p.id,
            s.idx,
            s.digest.clone(),
            approver.to_string(),
        ));
        let out = dispatch::dispatch(
            &self.server,
            principal,
            &s.tool,
            Map::clone(args),
            ProposalMode::Replay(Arc::clone(&sink)),
        )
        .await;
        let verdict = sink.verdict();
        if let Some(ReplayVerdict::Stale { current }) = &verdict {
            return StepEnd::Stale(json!({
                "error": "approval_stale",
                "message": "what the step would do changed since the owner approved it; it did \
                            not run",
                "approved_digest": s.digest,
                "current_digest": current,
            }));
        }
        match out {
            Err(e) => StepEnd::Failed(json!({
                "error": "dispatch_failed",
                "message": e.to_string(),
            })),
            // Refused before the tool ran: the tool is no longer the grant's
            // to call, or its arguments no longer parse.
            Ok(Outcome::Rejected { error }) => StepEnd::Failed(json!({
                "error": "rejected",
                "message": "the call was refused before its tool ran",
                "cause": bounded(error),
            })),
            Ok(Outcome::Answered { body, is_error }) => {
                judge_answer(p.id, s.idx, &s.tool, verdict.as_ref(), body, is_error)
            }
        }
    }

    /// At startup: every proposal a stopped server held (`approved` or
    /// `executing`) becomes `interrupted`, and nothing runs again. Returns
    /// their ids.
    pub async fn sweep_startup(&self) -> Result<Vec<i64>, ProposalError> {
        let ids = self.store.mark_interrupted_on_startup().await?;
        for id in &ids {
            tracing::warn!(
                id,
                "proposal interrupted: the server stopped while holding it"
            );
            self.emit_id(ProposalEvent::Finished, *id).await;
        }
        Ok(ids)
    }

    /// One expiry round: with proposals enabled, every pending proposal
    /// older than `pending_ttl` (read from the policy in force) expires.
    /// Returns their ids.
    pub async fn sweep_expired(&self) -> Result<Vec<i64>, ProposalError> {
        let ttl = {
            let policy = self.server.policy.current();
            match policy.proposals().filter(|c| c.enabled) {
                Some(cfg) => cfg.pending_ttl.duration(),
                None => return Ok(Vec::new()),
            }
        };
        let ids = self.store.expire_due(ttl).await?;
        for id in &ids {
            self.emit_id(ProposalEvent::Expired, *id).await;
        }
        Ok(ids)
    }

    /// Run [`Self::sweep_expired`] every [`EXPIRY_SWEEP_INTERVAL`] for as long
    /// as the process lives; a failed round is logged and the next one
    /// tried. Aborting the handle stops it between rounds.
    pub fn spawn_expiry_sweep(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut every = tokio::time::interval(EXPIRY_SWEEP_INTERVAL);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                every.tick().await;
                if let Err(e) = self.sweep_expired().await {
                    tracing::warn!(error = %e, "the proposal expiry sweep failed");
                }
            }
        })
    }
}

/// A store refusal of a decision's state swap, as the decider reads it.
fn decide_err(id: i64, e: ProposalError) -> DecideError {
    match e {
        ProposalError::StateChanged { actual, .. } => DecideError::NotPending { id, state: actual },
        ProposalError::Changed { .. } => DecideError::Changed { id },
        e => e.into(),
    }
}

/// How a step ended, given the tool's answer `body` and the digest check's
/// `verdict`. The verdict is judged before the command's own result: a
/// proposable tool settles before it acts, so one that answered without
/// reaching its check is a defect whatever its body says (a non-zero exit
/// must not hide it), and what it did is not what the owner approved.
fn judge_answer(
    proposal_id: i64,
    idx: i64,
    tool: &str,
    verdict: Option<&ReplayVerdict>,
    body: Value,
    is_error: bool,
) -> StepEnd {
    if is_error || body.get("error").is_some() {
        return StepEnd::Failed(bounded(body));
    }
    if verdict != Some(&ReplayVerdict::Matched) {
        tracing::error!(
            proposal_id,
            step = idx,
            tool,
            "a replayed proposal step answered without reaching its approval point"
        );
        return StepEnd::Failed(json!({
            "error": "replay_unchecked",
            "message": "the step answered without its digest check; the proposal stops here",
            "body": bounded(body),
        }));
    }
    // A command that ran and did not succeed: the tool answered, but the
    // step did not do what the owner approved.
    let exit_code = body.get("exit_code").and_then(Value::as_i64);
    let timed_out = body.get("timed_out").and_then(Value::as_bool) == Some(true);
    if timed_out || exit_code.is_some_and(|c| c != 0) {
        return StepEnd::Failed(json!({
            "error": "command_failed",
            "message": "the command exited non-zero or timed out",
            "exit_code": exit_code,
            "timed_out": timed_out,
            "body": bounded(body),
        }));
    }
    StepEnd::Done(bounded(body))
}

/// Why [`ProposalExecutor::principal_of`] has no principal.
enum PrincipalError {
    /// The grant is gone, revoked, expired or unreadable for good: the
    /// proposal fails with this.
    Unavailable(Value),
    /// The grants store could not answer (an I/O or lock error): the
    /// proposal is settled `interrupted`.
    Store(GrantError),
}

/// A replay's `result`: its outcome, each step's state and, when one
/// failed, which.
fn summary(steps: &[Step], outcome: &str, failed_step: Option<i64>) -> Value {
    let steps: Vec<Value> = steps
        .iter()
        .map(|s| json!({"idx": s.idx, "tool": s.tool, "state": s.state}))
        .collect();
    let mut v = json!({"outcome": outcome, "steps": steps});
    if let Some(idx) = failed_step {
        v["failed_step"] = json!(idx);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_values_are_refused_not_cleaned() {
        assert_eq!(approver("owner").unwrap(), "owner");
        for bad in ["", " owner", "owner\n", &"o".repeat(MAX_APPROVER_CHARS + 1)] {
            assert!(approver(bad).is_err(), "{bad:?}");
        }
        assert!(deny_reason("not now:\n\tlater").is_ok());
        for bad in [
            String::new(),
            "esc\u{1b}[1m".to_string(),
            "x".repeat(MAX_DENY_REASON_CHARS + 1),
        ] {
            assert!(deny_reason(&bad).is_err(), "{bad:?}");
        }
    }

    /// An answer without its digest check is `replay_unchecked` even when its
    /// body also says the command failed: the verdict is judged first.
    #[test]
    fn an_unchecked_answer_is_reported_before_a_non_zero_exit() {
        let body = json!({"exit_code": 3, "stdout": "x"});
        for verdict in [
            None,
            Some(ReplayVerdict::Stale {
                current: "d".into(),
            }),
        ] {
            let StepEnd::Failed(v) = judge_answer(
                1,
                0,
                "homelab_docker_exec",
                verdict.as_ref(),
                body.clone(),
                false,
            ) else {
                panic!("not failed");
            };
            assert_eq!(v["error"], "replay_unchecked", "{v}");
        }
        // Checked, the exit code is what fails it.
        let StepEnd::Failed(v) = judge_answer(
            1,
            0,
            "homelab_docker_exec",
            Some(&ReplayVerdict::Matched),
            body,
            false,
        ) else {
            panic!("not failed");
        };
        assert_eq!(v["error"], "command_failed", "{v}");
        assert!(matches!(
            judge_answer(
                1,
                0,
                "homelab_docker_exec",
                Some(&ReplayVerdict::Matched),
                json!({"exit_code": 0}),
                false
            ),
            StepEnd::Done(_)
        ));
    }

    #[test]
    fn a_large_result_is_stored_as_its_size() {
        let small = json!({"ok": true});
        assert_eq!(bounded(small.clone()), small);
        let big = json!({"stdout": "x".repeat(MAX_RESULT_BYTES)});
        let b = bounded(big);
        assert_eq!(b["truncated"], true);
        assert!(b["bytes"].as_u64().unwrap() > MAX_RESULT_BYTES as u64);
    }
}
