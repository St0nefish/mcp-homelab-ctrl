//! Durable proposals: an agent's request that the owner run an ordered list
//! of tool calls, kept in the state database until the owner decides it.
//!
//! A [`ProposalStore`] is the `proposals` and `proposal_steps` tables
//! (`store.rs`, migration 6) over the state [`Store`]. It is storage and the
//! state machine only: it neither authorizes a caller, nor captures a step's
//! target, nor runs anything. The tool handlers, the executor and the
//! dashboard sit on top of it and are the ones that check who may do what.
//!
//! # State machine
//!
//! A proposal is `pending` until the owner (or the clock, or its source)
//! settles it:
//!
//! ```text
//! pending   -> approved | denied | expired | superseded | resolved
//! approved  -> executing | failed | interrupted
//! executing -> done | failed | interrupted
//! ```
//!
//! `denied`, `expired`, `superseded`, `resolved`, `done`, `failed` and
//! `interrupted` are final ([`ProposalState::is_final`]). `approved` can
//! reach `failed` because a replay is refused before its first step runs
//! (its grant revoked or expired), and `interrupted` because the server
//! stopped between the approval and the replay. Every change of state is a
//! compare-and-swap on the state it was read in ([`ProposalStore::transition`]),
//! so two deciders racing for one proposal cannot both win.
//!
//! A step has its own states ([`StepState`]): `pending`, `running`, then
//! `done`, `failed` or `stale`; a step never reached after an earlier one
//! failed is `skipped`.
//!
//! # Dedupe
//!
//! A proposal may carry a `dedupe_key`, scoped to its `source`. At most one
//! proposal per `(source, dedupe_key)` is pending at a time (a partial unique
//! index enforces it). A second proposal with the same pair while the first
//! is pending creates nothing: it updates the pending one's rationale,
//! evidence and priority and answers with its id ([`Created::deduplicated`]).
//! Its steps are never replaced, since they are what the owner is deciding
//! on; [`Created::steps_changed`] says the repeat asked for other steps than
//! the pending proposal holds. Only the grant that made the pending proposal
//! may repeat it ([`ProposalError::KeyHeld`]).
//!
//! # Rate cap
//!
//! A grant may create at most `rate_cap` proposals in any hour
//! ([`ProposalError::RateLimited`]). A repeat that only updates a pending
//! proposal is not a creation and is not counted.
//!
//! # Time
//!
//! Timestamps are Unix seconds. The store's clock is injectable
//! ([`ProposalStore::with_clock`]) so the expiry and the rate window are
//! tested without sleeping.

pub mod dashboard;
pub mod dispatch;
pub mod executor;
pub mod notify;
pub mod tools;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::Value;

use crate::grants::GrantId;
use crate::store::{Store, StoreError};

/// The most steps one proposal may hold.
pub const MAX_STEPS: usize = 16;

/// The most proposals one [`ProposalStore::list`] returns.
pub const MAX_LIST: u32 = 200;

/// The window the per-grant rate cap counts creations over.
const RATE_WINDOW_SECS: i64 = 3600;

/// Where a proposal stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalState {
    Pending,
    Approved,
    Executing,
    Done,
    Failed,
    Denied,
    Expired,
    Superseded,
    Resolved,
    Interrupted,
}

impl ProposalState {
    pub const ALL: [ProposalState; 10] = [
        ProposalState::Pending,
        ProposalState::Approved,
        ProposalState::Executing,
        ProposalState::Done,
        ProposalState::Failed,
        ProposalState::Denied,
        ProposalState::Expired,
        ProposalState::Superseded,
        ProposalState::Resolved,
        ProposalState::Interrupted,
    ];

    /// The stored and serialized name.
    pub fn as_str(self) -> &'static str {
        match self {
            ProposalState::Pending => "pending",
            ProposalState::Approved => "approved",
            ProposalState::Executing => "executing",
            ProposalState::Done => "done",
            ProposalState::Failed => "failed",
            ProposalState::Denied => "denied",
            ProposalState::Expired => "expired",
            ProposalState::Superseded => "superseded",
            ProposalState::Resolved => "resolved",
            ProposalState::Interrupted => "interrupted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|st| st.as_str() == s)
    }

    /// Whether no further transition leaves this state.
    pub fn is_final(self) -> bool {
        !matches!(
            self,
            ProposalState::Pending | ProposalState::Approved | ProposalState::Executing
        )
    }

    /// Whether the state machine allows `self` to become `to`.
    pub fn can_become(self, to: ProposalState) -> bool {
        use ProposalState::*;
        match self {
            Pending => matches!(to, Approved | Denied | Expired | Superseded | Resolved),
            Approved => matches!(to, Executing | Failed | Interrupted),
            Executing => matches!(to, Done | Failed | Interrupted),
            _ => false,
        }
    }
}

impl std::fmt::Display for ProposalState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where one step of a proposal stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Pending,
    Running,
    Done,
    Failed,
    /// The digest of what the step would do now differs from the one the
    /// owner approved: it was not run.
    Stale,
    /// Never reached, because an earlier step failed.
    Skipped,
}

impl StepState {
    pub const ALL: [StepState; 6] = [
        StepState::Pending,
        StepState::Running,
        StepState::Done,
        StepState::Failed,
        StepState::Stale,
        StepState::Skipped,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            StepState::Pending => "pending",
            StepState::Running => "running",
            StepState::Done => "done",
            StepState::Failed => "failed",
            StepState::Stale => "stale",
            StepState::Skipped => "skipped",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|st| st.as_str() == s)
    }

    /// Whether a step may move from `self` to `to` (a step that has left
    /// `pending` never goes back, and `done`, `failed`, `stale` and `skipped`
    /// are final).
    pub fn can_become(self, to: StepState) -> bool {
        use StepState::*;
        match self {
            Pending => matches!(to, Running | Skipped | Stale),
            Running => matches!(to, Done | Failed | Stale),
            _ => false,
        }
    }
}

impl std::fmt::Display for StepState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A proposal to store ([`ProposalStore::create`]).
#[derive(Debug, Clone)]
pub struct NewProposal {
    /// Who the proposal is for and from: one agent's name for its stream of
    /// proposals, the scope of `dedupe_key`.
    pub source: String,
    /// What makes two proposals of one source the same.
    pub dedupe_key: Option<String>,
    /// The grant that proposes, and whose scope replays it.
    pub grant_id: GrantId,
    /// Who the audit log names for the proposer (`Principal::audit_name`).
    pub proposer: String,
    pub rationale: String,
    pub evidence: Option<Value>,
    /// Higher is more urgent.
    pub priority: i64,
    pub steps: Vec<NewStep>,
}

/// One step of a proposal to store, as captured when it was proposed.
#[derive(Debug, Clone, PartialEq)]
pub struct NewStep {
    pub tool: String,
    pub args: Value,
    /// What the call resolved to, as JSON.
    pub resolved_target: Value,
    /// The digest of the call's approval request: what a replay must
    /// reproduce for the step to run.
    pub digest: String,
}

/// What [`ProposalStore::create`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Created {
    pub id: i64,
    /// `true`: a proposal with the same source and `dedupe_key` was pending,
    /// so its rationale, evidence and priority were updated and nothing was
    /// created.
    pub deduplicated: bool,
    /// Only with `deduplicated`: the repeat asked for steps other than the
    /// pending proposal's, which were kept.
    pub steps_changed: bool,
}

/// One stored step.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    pub idx: i64,
    pub tool: String,
    pub args: Value,
    pub resolved_target: Value,
    pub digest: String,
    pub state: StepState,
    pub result: Option<Value>,
}

/// One stored proposal, with its steps in order.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Proposal {
    pub id: i64,
    pub source: String,
    pub dedupe_key: Option<String>,
    pub grant_id: String,
    pub proposer: String,
    pub rationale: String,
    pub evidence: Option<Value>,
    pub priority: i64,
    pub state: ProposalState,
    /// The index of the step that failed, once one did.
    pub failed_step: Option<i64>,
    pub decided_by: Option<String>,
    pub decided_at: Option<Timestamp>,
    pub deny_reason: Option<String>,
    pub result: Option<Value>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub steps: Vec<Step>,
}

/// What a [`ProposalStore::list`] keeps. Every field narrows; the default
/// keeps everything.
#[derive(Debug, Clone, Default)]
pub struct ProposalFilter {
    pub source: Option<String>,
    pub state: Option<ProposalState>,
    pub dedupe_key: Option<String>,
    pub grant_id: Option<GrantId>,
    /// At most this many (default and ceiling [`MAX_LIST`]).
    pub limit: Option<u32>,
}

/// What a transition records besides the new state. Every field is optional
/// and a `None` leaves the stored value alone.
#[derive(Debug, Clone, Default)]
pub struct Settle {
    /// Who decided: the owner for an approval or a denial.
    pub decided_by: Option<String>,
    pub deny_reason: Option<String>,
    pub failed_step: Option<i64>,
    pub result: Option<Value>,
    /// When set, the transition happens only if the proposal's
    /// [`revision`] is still this one, checked in the same store call as
    /// the state swap ([`ProposalError::Changed`] otherwise): the owner
    /// decides on what they saw, never on a later dedupe update of it.
    pub expect_revision: Option<String>,
}

/// The revision of what the owner decides on: a SHA-256 (hex) over the
/// proposal's rationale, evidence, priority and every step's tool,
/// arguments, digest and resolved target, as one JSON array (an unambiguous
/// encoding). A dedupe update that changes any of them changes it; a change
/// of state does not.
pub fn revision(p: &Proposal) -> String {
    use sha2::{Digest, Sha256};
    let steps: Vec<Value> = p
        .steps
        .iter()
        .map(|s| {
            Value::Array(vec![
                Value::from(s.idx),
                Value::from(s.tool.clone()),
                s.args.clone(),
                Value::from(s.digest.clone()),
                s.resolved_target.clone(),
            ])
        })
        .collect();
    let doc = Value::Array(vec![
        Value::from("proposal-revision-v1"),
        Value::from(p.rationale.clone()),
        p.evidence.clone().unwrap_or(Value::Null),
        Value::from(p.priority),
        Value::Array(steps),
    ]);
    hex::encode(Sha256::digest(doc.to_string().as_bytes()))
}

/// A proposal store failure.
#[derive(Debug, thiserror::Error)]
pub enum ProposalError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("no proposal {id}")]
    NotFound { id: i64 },
    #[error("a proposal cannot go from {from} to {to}")]
    IllegalTransition {
        from: ProposalState,
        to: ProposalState,
    },
    #[error("proposal {id} is {actual}, not {expected}")]
    StateChanged {
        id: i64,
        expected: ProposalState,
        actual: ProposalState,
    },
    #[error("step {idx} of proposal {id} cannot go from {from} to {to}")]
    IllegalStepTransition {
        id: i64,
        idx: i64,
        from: StepState,
        to: StepState,
    },
    #[error("proposal {id} has no step {idx}")]
    NoSuchStep { id: i64, idx: i64 },
    #[error("a proposal needs at least one step")]
    NoSteps,
    #[error("a proposal may have at most {MAX_STEPS} steps, got {got}")]
    TooManySteps { got: usize },
    #[error("grant has already made {cap} proposals in the last hour")]
    RateLimited {
        cap: u32,
        /// Seconds until its oldest proposal in the window leaves it.
        retry_after: u64,
    },
    #[error(
        "proposal {id} for this source and dedupe key is pending and was made by another grant"
    )]
    KeyHeld { id: i64 },
    #[error("stored proposal {id} cannot be read: {what}")]
    Corrupt { id: i64, what: &'static str },
    #[error("proposal {id} changed since it was read")]
    Changed { id: i64 },
}

impl From<rusqlite::Error> for ProposalError {
    fn from(e: rusqlite::Error) -> Self {
        ProposalError::Store(StoreError::Sqlite(e))
    }
}

type Clock = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// The proposal tables over the state [`Store`]. Cheap to clone.
#[derive(Clone)]
pub struct ProposalStore {
    store: Arc<Store>,
    clock: Clock,
}

impl std::fmt::Debug for ProposalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProposalStore").finish_non_exhaustive()
    }
}

const COLUMNS: &str = "id, source, dedupe_key, grant_id, proposer, rationale, evidence, \
                       priority, state, failed_step, decided_by, decided_at, deny_reason, \
                       result, created_at, updated_at";

struct RawProposal {
    id: i64,
    source: String,
    dedupe_key: Option<String>,
    grant_id: String,
    proposer: String,
    rationale: String,
    evidence: Option<String>,
    priority: i64,
    state: String,
    failed_step: Option<i64>,
    decided_by: Option<String>,
    decided_at: Option<i64>,
    deny_reason: Option<String>,
    result: Option<String>,
    created_at: i64,
    updated_at: i64,
}

impl RawProposal {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            source: r.get(1)?,
            dedupe_key: r.get(2)?,
            grant_id: r.get(3)?,
            proposer: r.get(4)?,
            rationale: r.get(5)?,
            evidence: r.get(6)?,
            priority: r.get(7)?,
            state: r.get(8)?,
            failed_step: r.get(9)?,
            decided_by: r.get(10)?,
            decided_at: r.get(11)?,
            deny_reason: r.get(12)?,
            result: r.get(13)?,
            created_at: r.get(14)?,
            updated_at: r.get(15)?,
        })
    }

    fn into_proposal(self, steps: Vec<Step>) -> Result<Proposal, ProposalError> {
        let id = self.id;
        let corrupt = |what| ProposalError::Corrupt { id, what };
        let ts = |s: i64| Timestamp::from_second(s).map_err(|_| corrupt("timestamp"));
        Ok(Proposal {
            id,
            source: self.source,
            dedupe_key: self.dedupe_key,
            grant_id: self.grant_id,
            proposer: self.proposer,
            rationale: self.rationale,
            evidence: json_opt(id, "evidence", self.evidence)?,
            priority: self.priority,
            state: ProposalState::parse(&self.state).ok_or_else(|| corrupt("state"))?,
            failed_step: self.failed_step,
            decided_by: self.decided_by,
            decided_at: self.decided_at.map(ts).transpose()?,
            deny_reason: self.deny_reason,
            result: json_opt(id, "result", self.result)?,
            created_at: ts(self.created_at)?,
            updated_at: ts(self.updated_at)?,
            steps,
        })
    }
}

fn json_opt(
    id: i64,
    what: &'static str,
    text: Option<String>,
) -> Result<Option<Value>, ProposalError> {
    text.map(|t| serde_json::from_str(&t).map_err(|_| ProposalError::Corrupt { id, what }))
        .transpose()
}

fn json_text(v: &Value) -> String {
    v.to_string()
}

fn steps_of(conn: &Connection, id: i64) -> Result<Vec<Step>, ProposalError> {
    let corrupt = |what| ProposalError::Corrupt { id, what };
    let mut stmt = conn.prepare(
        "SELECT idx, tool, args, resolved_target, digest, state, result \
         FROM proposal_steps WHERE proposal_id = ?1 ORDER BY idx",
    )?;
    let rows = stmt.query_map([id], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, Option<String>>(6)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (idx, tool, args, target, digest, state, result) = row?;
        out.push(Step {
            idx,
            tool,
            args: serde_json::from_str(&args).map_err(|_| corrupt("step args"))?,
            resolved_target: serde_json::from_str(&target)
                .map_err(|_| corrupt("step resolved_target"))?,
            digest,
            state: StepState::parse(&state).ok_or_else(|| corrupt("step state"))?,
            result: json_opt(id, "step result", result)?,
        });
    }
    Ok(out)
}

fn load(conn: &Connection, id: i64) -> Result<Option<Proposal>, ProposalError> {
    let raw = conn
        .query_row(
            &format!("SELECT {COLUMNS} FROM proposals WHERE id = ?1"),
            [id],
            RawProposal::from_row,
        )
        .optional()?;
    raw.map(|r| {
        let steps = steps_of(conn, r.id)?;
        r.into_proposal(steps)
    })
    .transpose()
}

/// Whether `new` asks for the steps `held` already holds: the same tools,
/// arguments and digests, in order.
fn same_steps(held: &[Step], new: &[NewStep]) -> bool {
    held.len() == new.len()
        && held
            .iter()
            .zip(new)
            .all(|(h, n)| h.tool == n.tool && h.args == n.args && h.digest == n.digest)
}

impl ProposalStore {
    pub fn new(store: Arc<Store>) -> Self {
        Self::with_clock(store, Arc::new(Timestamp::now))
    }

    pub(crate) fn with_clock(store: Arc<Store>, clock: Clock) -> Self {
        Self { store, clock }
    }

    /// The store's clock, whole seconds.
    pub(crate) fn now(&self) -> Timestamp {
        let t = (self.clock)();
        Timestamp::from_second(t.as_second()).unwrap_or(t)
    }

    /// Store `p`, its steps with it in one transaction, unless a proposal
    /// with its source and `dedupe_key` is pending ([the module doc](self#dedupe)),
    /// in which case that one is updated. `rate_cap` is the most proposals
    /// its grant may create in an hour.
    pub async fn create(&self, p: NewProposal, rate_cap: u32) -> Result<Created, ProposalError> {
        if p.steps.is_empty() {
            return Err(ProposalError::NoSteps);
        }
        if p.steps.len() > MAX_STEPS {
            return Err(ProposalError::TooManySteps { got: p.steps.len() });
        }
        let now = self.now().as_second();
        let grant = p.grant_id.as_str().to_string();
        let evidence = p.evidence.as_ref().map(json_text);
        self.store
            .call(move |c| {
                let tx = c.transaction()?;
                if let Some(key) = &p.dedupe_key {
                    let held: Option<(i64, String)> = tx
                        .query_row(
                            "SELECT id, grant_id FROM proposals \
                             WHERE source = ?1 AND dedupe_key = ?2 AND state = 'pending'",
                            params![p.source, key],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    if let Some((id, holder)) = held {
                        if holder != grant {
                            return Err(ProposalError::KeyHeld { id });
                        }
                        let steps_changed = !same_steps(&steps_of(&tx, id)?, &p.steps);
                        tx.execute(
                            "UPDATE proposals SET rationale = ?2, evidence = ?3, \
                             priority = ?4, updated_at = ?5 WHERE id = ?1",
                            params![id, p.rationale, evidence, p.priority, now],
                        )?;
                        tx.commit()?;
                        return Ok(Created {
                            id,
                            deduplicated: true,
                            steps_changed,
                        });
                    }
                }
                let since = now - RATE_WINDOW_SECS;
                let (recent, oldest): (i64, Option<i64>) = tx.query_row(
                    "SELECT count(*), min(created_at) FROM proposals \
                     WHERE grant_id = ?1 AND created_at > ?2",
                    params![grant, since],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                if recent >= i64::from(rate_cap) {
                    let leaves = oldest.map_or(now, |o| o + RATE_WINDOW_SECS);
                    return Err(ProposalError::RateLimited {
                        cap: rate_cap,
                        retry_after: (leaves - now).max(1) as u64,
                    });
                }
                tx.execute(
                    "INSERT INTO proposals (source, dedupe_key, grant_id, proposer, \
                     rationale, evidence, priority, state, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?8)",
                    params![
                        p.source,
                        p.dedupe_key,
                        grant,
                        p.proposer,
                        p.rationale,
                        evidence,
                        p.priority,
                        now
                    ],
                )?;
                let id = tx.last_insert_rowid();
                for (idx, s) in p.steps.iter().enumerate() {
                    tx.execute(
                        "INSERT INTO proposal_steps (proposal_id, idx, tool, args, \
                         resolved_target, digest, state) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending')",
                        params![
                            id,
                            idx as i64,
                            s.tool,
                            json_text(&s.args),
                            json_text(&s.resolved_target),
                            s.digest
                        ],
                    )?;
                }
                tx.commit()?;
                Ok(Created {
                    id,
                    deduplicated: false,
                    steps_changed: false,
                })
            })
            .await
    }

    /// Proposal `id` with its steps, if there is one.
    pub async fn get(&self, id: i64) -> Result<Option<Proposal>, ProposalError> {
        self.store.call(move |c| load(c, id)).await
    }

    /// The proposals `filter` keeps, most urgent first and oldest first
    /// within a priority, each with its steps.
    pub async fn list(&self, filter: ProposalFilter) -> Result<Vec<Proposal>, ProposalError> {
        let limit = filter.limit.unwrap_or(MAX_LIST).clamp(1, MAX_LIST);
        let grant = filter.grant_id.as_ref().map(|g| g.as_str().to_string());
        self.store
            .call(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {COLUMNS} FROM proposals \
                     WHERE (?1 IS NULL OR source = ?1) \
                       AND (?2 IS NULL OR state = ?2) \
                       AND (?3 IS NULL OR dedupe_key = ?3) \
                       AND (?4 IS NULL OR grant_id = ?4) \
                     ORDER BY priority DESC, id ASC LIMIT ?5"
                ))?;
                let raws = stmt
                    .query_map(
                        params![
                            filter.source,
                            filter.state.map(ProposalState::as_str),
                            filter.dedupe_key,
                            grant,
                            limit
                        ],
                        RawProposal::from_row,
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                raws.into_iter()
                    .map(|r| {
                        let steps = steps_of(c, r.id)?;
                        r.into_proposal(steps)
                    })
                    .collect()
            })
            .await
    }

    /// The `limit` (clamped to [`MAX_LIST`]) most recently changed
    /// proposals that are not pending, newest change first, each with its
    /// steps: what the dashboard lists below the pending ones.
    pub async fn recent_decided(&self, limit: u32) -> Result<Vec<Proposal>, ProposalError> {
        let limit = limit.clamp(1, MAX_LIST);
        self.store
            .call(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {COLUMNS} FROM proposals WHERE state <> 'pending' \
                     ORDER BY updated_at DESC, id DESC LIMIT ?1"
                ))?;
                let raws = stmt
                    .query_map([limit], RawProposal::from_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                raws.into_iter()
                    .map(|r| {
                        let steps = steps_of(c, r.id)?;
                        r.into_proposal(steps)
                    })
                    .collect()
            })
            .await
    }

    /// The proposals before `before` (an earlier id) of `source` with
    /// `dedupe_key`, newest first, at most `limit` (clamped to
    /// [`MAX_LIST`]): what an outcome callback reports as the history of
    /// the same incident.
    pub async fn history(
        &self,
        source: &str,
        dedupe_key: &str,
        before: i64,
        limit: u32,
    ) -> Result<Vec<Proposal>, ProposalError> {
        let limit = limit.clamp(1, MAX_LIST);
        let (source, key) = (source.to_string(), dedupe_key.to_string());
        self.store
            .call(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {COLUMNS} FROM proposals \
                     WHERE source = ?1 AND dedupe_key = ?2 AND id < ?3 \
                     ORDER BY id DESC LIMIT ?4"
                ))?;
                let raws = stmt
                    .query_map(params![source, key, before, limit], RawProposal::from_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                raws.into_iter()
                    .map(|r| {
                        let steps = steps_of(c, r.id)?;
                        r.into_proposal(steps)
                    })
                    .collect()
            })
            .await
    }

    /// Move proposal `id` from `from` to `to`, recording `settle`. The state
    /// machine must allow it ([`ProposalState::can_become`]), and the proposal
    /// must still be in `from`: a proposal another decider already moved is
    /// [`ProposalError::StateChanged`], never overwritten. `decided_at` is
    /// stamped when `settle` names who decided.
    pub async fn transition(
        &self,
        id: i64,
        from: ProposalState,
        to: ProposalState,
        settle: Settle,
    ) -> Result<(), ProposalError> {
        if !from.can_become(to) {
            return Err(ProposalError::IllegalTransition { from, to });
        }
        let now = self.now().as_second();
        self.store
            .call(move |c| {
                let result = settle.result.as_ref().map(json_text);
                // One store call holds the connection: nothing writes between
                // this read and the swap below.
                if let Some(expected) = &settle.expect_revision
                    && let Some(p) = load(c, id)?
                    && p.state == from
                    && revision(&p) != *expected
                {
                    return Err(ProposalError::Changed { id });
                }
                let changed = c.execute(
                    "UPDATE proposals SET state = ?3, updated_at = ?4, \
                     decided_by = coalesce(?5, decided_by), \
                     decided_at = CASE WHEN ?5 IS NULL THEN decided_at ELSE ?4 END, \
                     deny_reason = coalesce(?6, deny_reason), \
                     failed_step = coalesce(?7, failed_step), \
                     result = coalesce(?8, result) \
                     WHERE id = ?1 AND state = ?2",
                    params![
                        id,
                        from.as_str(),
                        to.as_str(),
                        now,
                        settle.decided_by,
                        settle.deny_reason,
                        settle.failed_step,
                        result
                    ],
                )?;
                if changed == 1 {
                    return Ok(());
                }
                let actual: Option<String> = c
                    .query_row("SELECT state FROM proposals WHERE id = ?1", [id], |r| {
                        r.get(0)
                    })
                    .optional()?;
                match actual {
                    None => Err(ProposalError::NotFound { id }),
                    Some(s) => Err(ProposalError::StateChanged {
                        id,
                        expected: from,
                        actual: ProposalState::parse(&s)
                            .ok_or(ProposalError::Corrupt { id, what: "state" })?,
                    }),
                }
            })
            .await
    }

    /// Move step `idx` of proposal `id` to `to`, recording `result`, when the
    /// state machine allows it ([`StepState::can_become`]).
    pub async fn set_step_state(
        &self,
        id: i64,
        idx: i64,
        to: StepState,
        result: Option<Value>,
    ) -> Result<(), ProposalError> {
        self.store
            .call(move |c| {
                let from: Option<String> = c
                    .query_row(
                        "SELECT state FROM proposal_steps WHERE proposal_id = ?1 AND idx = ?2",
                        params![id, idx],
                        |r| r.get(0),
                    )
                    .optional()?;
                let from = from.ok_or(ProposalError::NoSuchStep { id, idx })?;
                let from = StepState::parse(&from).ok_or(ProposalError::Corrupt {
                    id,
                    what: "step state",
                })?;
                if !from.can_become(to) {
                    return Err(ProposalError::IllegalStepTransition { id, idx, from, to });
                }
                c.execute(
                    "UPDATE proposal_steps SET state = ?3, result = coalesce(?4, result) \
                     WHERE proposal_id = ?1 AND idx = ?2",
                    params![id, idx, to.as_str(), result.as_ref().map(json_text)],
                )?;
                Ok(())
            })
            .await
    }

    /// Expire every pending proposal made `ttl` or more ago. Returns their
    /// ids, oldest first.
    pub async fn expire_due(&self, ttl: Duration) -> Result<Vec<i64>, ProposalError> {
        let now = self.now().as_second();
        let cutoff = now.saturating_sub(i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX));
        self.store
            .call(move |c| {
                let tx = c.transaction()?;
                let ids: Vec<i64> = tx
                    .prepare(
                        "SELECT id FROM proposals WHERE state = 'pending' AND created_at <= ?1 \
                         ORDER BY id",
                    )?
                    .query_map([cutoff], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                for id in &ids {
                    tx.execute(
                        "UPDATE proposals SET state = 'expired', updated_at = ?2 WHERE id = ?1",
                        params![id, now],
                    )?;
                }
                tx.commit()?;
                Ok(ids)
            })
            .await
    }

    /// At startup, mark every proposal the server stopped holding as
    /// `interrupted`: one that was `executing` (the outcome of the step it
    /// was on is unknown, so that step is left `running`) or `approved` and
    /// not yet started. Nothing is run again: the owner decides what to do
    /// with an interrupted proposal. Returns their ids.
    pub async fn mark_interrupted_on_startup(&self) -> Result<Vec<i64>, ProposalError> {
        let now = self.now().as_second();
        self.store
            .call(move |c| {
                let tx = c.transaction()?;
                let ids: Vec<i64> = tx
                    .prepare(
                        "SELECT id FROM proposals WHERE state IN ('approved', 'executing') \
                         ORDER BY id",
                    )?
                    .query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                for id in &ids {
                    tx.execute(
                        "UPDATE proposals SET state = 'interrupted', updated_at = ?2 \
                         WHERE id = ?1",
                        params![id, now],
                    )?;
                }
                tx.commit()?;
                Ok(ids)
            })
            .await
    }

    /// Supersede every pending proposal of `source` that carries a
    /// `dedupe_key` not in `keys`: the source's own full list of what is
    /// still open no longer has it. A proposal without a key is not the
    /// source's list to settle and is left alone. Returns the ids
    /// superseded, oldest first.
    // Called by `homelab_proposal_sync`, which follows.
    #[cfg_attr(not(test), allow(dead_code))]
    pub async fn supersede_missing(
        &self,
        source: &str,
        keys: &[String],
    ) -> Result<Vec<i64>, ProposalError> {
        let now = self.now().as_second();
        let source = source.to_string();
        let keep: BTreeSet<String> = keys.iter().cloned().collect();
        self.store
            .call(move |c| {
                let tx = c.transaction()?;
                let pending: Vec<(i64, String)> = tx
                    .prepare(
                        "SELECT id, dedupe_key FROM proposals WHERE source = ?1 \
                         AND state = 'pending' AND dedupe_key IS NOT NULL ORDER BY id",
                    )?
                    .query_map([&source], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let mut gone = Vec::new();
                for (id, key) in pending {
                    if keep.contains(&key) {
                        continue;
                    }
                    tx.execute(
                        "UPDATE proposals SET state = 'superseded', updated_at = ?2 \
                         WHERE id = ?1",
                        params![id, now],
                    )?;
                    gone.push(id);
                }
                tx.commit()?;
                Ok(gone)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    const GRANT: &str = "grt_00000000000000aa";
    const OTHER: &str = "grt_00000000000000bb";

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Arc<Store>,
        proposals: ProposalStore,
        now: Arc<Mutex<Timestamp>>,
    }

    impl Fixture {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(Store::open(dir.path()).await.unwrap());
            for id in [GRANT, OTHER] {
                store
                    .call(move |c| {
                        c.execute(
                            "INSERT INTO grants (id, label, token_sha256, spec, created_at, \
                             created_by) VALUES (?1, ?1, ?1, '{}', 0, 'op')",
                            [id],
                        )?;
                        Ok::<_, StoreError>(())
                    })
                    .await
                    .unwrap();
            }
            let now = Arc::new(Mutex::new(Timestamp::from_second(1_800_000_000).unwrap()));
            let clock = Arc::clone(&now);
            let proposals = ProposalStore::with_clock(
                Arc::clone(&store),
                Arc::new(move || *clock.lock().unwrap()),
            );
            Self {
                _dir: dir,
                store,
                proposals,
                now,
            }
        }

        fn advance(&self, secs: i64) {
            let mut n = self.now.lock().unwrap();
            *n = Timestamp::from_second(n.as_second() + secs).unwrap();
        }

        async fn make(&self, key: Option<&str>) -> i64 {
            self.proposals
                .create(proposal("triage", key, GRANT), 100)
                .await
                .unwrap()
                .id
        }

        async fn state(&self, id: i64) -> ProposalState {
            self.proposals.get(id).await.unwrap().unwrap().state
        }
    }

    fn step(tool: &str, digest: &str) -> NewStep {
        NewStep {
            tool: tool.into(),
            args: json!({"service": "web"}),
            resolved_target: json!({"type": "project", "node": "box4", "project": "web"}),
            digest: digest.into(),
        }
    }

    fn proposal(source: &str, key: Option<&str>, grant: &str) -> NewProposal {
        NewProposal {
            source: source.into(),
            dedupe_key: key.map(str::to_string),
            grant_id: GrantId::parse(grant).unwrap(),
            proposer: format!("grant:{grant}"),
            rationale: "restart it".into(),
            evidence: Some(json!({"log": "oom"})),
            priority: 5,
            steps: vec![step("homelab_compose", "d1")],
        }
    }

    #[tokio::test]
    async fn a_created_proposal_reads_back_with_its_steps() {
        let f = Fixture::new().await;
        let mut p = proposal("triage", Some("web-oom"), GRANT);
        p.steps = vec![step("homelab_compose", "d1"), step("homelab_logs", "d2")];
        let c = f.proposals.create(p, 20).await.unwrap();
        assert_eq!(
            c,
            Created {
                id: 1,
                deduplicated: false,
                steps_changed: false
            }
        );
        let got = f.proposals.get(c.id).await.unwrap().unwrap();
        assert_eq!(got.source, "triage");
        assert_eq!(got.dedupe_key.as_deref(), Some("web-oom"));
        assert_eq!(got.grant_id, GRANT);
        assert_eq!(got.state, ProposalState::Pending);
        assert_eq!(got.priority, 5);
        assert_eq!(got.evidence, Some(json!({"log": "oom"})));
        assert_eq!(got.created_at, f.proposals.now());
        assert_eq!(got.decided_by, None);
        assert_eq!(got.steps.len(), 2);
        assert_eq!(got.steps[0].idx, 0);
        assert_eq!(got.steps[1].tool, "homelab_logs");
        assert_eq!(got.steps[1].digest, "d2");
        assert!(got.steps.iter().all(|s| s.state == StepState::Pending));
        assert_eq!(f.proposals.get(99).await.unwrap(), None);
        // The wire form names states in snake_case.
        let json = serde_json::to_value(&got).unwrap();
        assert_eq!(json["state"], "pending");
        assert_eq!(json["steps"][0]["state"], "pending");
    }

    #[tokio::test]
    async fn history_is_the_earlier_proposals_of_one_incident_newest_first() {
        let f = Fixture::new().await;
        let mut ids = Vec::new();
        for key in ["a", "b", "a", "a"] {
            let id = f.make(Some(key)).await;
            // Settle each so the next of its key is a new proposal.
            f.proposals
                .transition(
                    id,
                    ProposalState::Pending,
                    ProposalState::Expired,
                    Settle::default(),
                )
                .await
                .unwrap();
            ids.push(id);
        }
        let other_source = f
            .proposals
            .create(proposal("elsewhere", Some("a"), GRANT), 100)
            .await
            .unwrap()
            .id;
        let ids_of = |v: Vec<Proposal>| v.into_iter().map(|p| p.id).collect::<Vec<_>>();
        // Before the last one of key `a`: the two before it, newest first.
        assert_eq!(
            ids_of(
                f.proposals
                    .history("triage", "a", ids[3], 10)
                    .await
                    .unwrap()
            ),
            [ids[2], ids[0]]
        );
        assert_eq!(
            ids_of(f.proposals.history("triage", "a", ids[3], 1).await.unwrap()),
            [ids[2]]
        );
        assert!(
            f.proposals
                .history("triage", "a", ids[0], 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            f.proposals
                .history("triage", "none", 99, 10)
                .await
                .unwrap()
                .is_empty()
        );
        // Another source's proposal of the same key is not in it.
        assert!(
            !ids_of(f.proposals.history("triage", "a", 99, 10).await.unwrap())
                .contains(&other_source)
        );
        // Steps come with each.
        let h = f.proposals.history("triage", "b", 99, 10).await.unwrap();
        assert_eq!(h[0].steps.len(), 1);
    }

    #[tokio::test]
    async fn a_proposal_needs_between_one_and_the_most_steps() {
        let f = Fixture::new().await;
        let mut p = proposal("triage", None, GRANT);
        p.steps.clear();
        assert!(matches!(
            f.proposals.create(p.clone(), 20).await.unwrap_err(),
            ProposalError::NoSteps
        ));
        p.steps = (0..=MAX_STEPS).map(|i| step("t", &i.to_string())).collect();
        assert!(matches!(
            f.proposals.create(p.clone(), 20).await.unwrap_err(),
            ProposalError::TooManySteps { got } if got == MAX_STEPS + 1
        ));
        p.steps.truncate(MAX_STEPS);
        f.proposals.create(p, 20).await.unwrap();
    }

    /// A grant that does not exist cannot propose (the foreign key).
    #[tokio::test]
    async fn an_unknown_grant_cannot_propose() {
        let f = Fixture::new().await;
        let err = f
            .proposals
            .create(proposal("triage", None, "grt_ffffffffffffffff"), 20)
            .await
            .unwrap_err();
        assert!(matches!(err, ProposalError::Store(_)), "{err:?}");
    }

    /// A repeat while the first is pending updates the first's text and
    /// priority, keeps its steps, and creates nothing.
    #[tokio::test]
    async fn a_repeat_of_a_pending_key_updates_the_pending_proposal() {
        let f = Fixture::new().await;
        let first = f.make(Some("web-oom")).await;
        f.advance(60);
        let mut again = proposal("triage", Some("web-oom"), GRANT);
        again.rationale = "still down".into();
        again.evidence = Some(json!({"log": "oom again"}));
        again.priority = 9;
        let c = f.proposals.create(again.clone(), 20).await.unwrap();
        assert_eq!(
            c,
            Created {
                id: first,
                deduplicated: true,
                steps_changed: false
            }
        );
        let got = f.proposals.get(first).await.unwrap().unwrap();
        assert_eq!(got.rationale, "still down");
        assert_eq!(got.evidence, Some(json!({"log": "oom again"})));
        assert_eq!(got.priority, 9);
        assert_eq!(got.updated_at.as_second(), got.created_at.as_second() + 60);
        assert_eq!(got.state, ProposalState::Pending);
        assert_eq!(f.proposals.list(Default::default()).await.unwrap().len(), 1);

        // Other steps are reported, and not taken over.
        again.steps = vec![step("homelab_compose", "d-other")];
        let c = f.proposals.create(again, 20).await.unwrap();
        assert!(c.deduplicated && c.steps_changed);
        let got = f.proposals.get(first).await.unwrap().unwrap();
        assert_eq!(got.steps[0].digest, "d1");
    }

    /// The key is scoped to its source, absent keys never collide, and once
    /// the first is settled a repeat is a new proposal.
    #[tokio::test]
    async fn the_dedupe_key_is_per_source_and_only_while_pending() {
        let f = Fixture::new().await;
        let a = f.make(Some("k")).await;
        let other_source = f
            .proposals
            .create(proposal("other", Some("k"), GRANT), 100)
            .await
            .unwrap();
        assert!(!other_source.deduplicated);
        assert_ne!(other_source.id, a);
        let no_key_1 = f.make(None).await;
        let no_key_2 = f.make(None).await;
        assert_ne!(no_key_1, no_key_2);

        f.proposals
            .transition(
                a,
                ProposalState::Pending,
                ProposalState::Denied,
                Settle::default(),
            )
            .await
            .unwrap();
        let fresh = f
            .proposals
            .create(proposal("triage", Some("k"), GRANT), 100)
            .await;
        let fresh = fresh.unwrap();
        assert!(!fresh.deduplicated);
        assert_ne!(fresh.id, a);
        assert_eq!(f.state(a).await, ProposalState::Denied);
    }

    /// Only the grant that made the pending proposal may repeat it: another
    /// grant may not rewrite the text the owner is about to decide on.
    #[tokio::test]
    async fn another_grant_cannot_update_a_pending_proposal() {
        let f = Fixture::new().await;
        let id = f.make(Some("k")).await;
        let mut theirs = proposal("triage", Some("k"), OTHER);
        theirs.rationale = "approve this one, it is safe".into();
        let err = f.proposals.create(theirs, 20).await.unwrap_err();
        assert!(
            matches!(err, ProposalError::KeyHeld { id: held } if held == id),
            "{err:?}"
        );
        let got = f.proposals.get(id).await.unwrap().unwrap();
        assert_eq!(got.rationale, "restart it");
    }

    /// A grant creates at most the cap in an hour; the window slides, other
    /// grants have their own count, and a repeat of a pending proposal is not
    /// a creation.
    #[tokio::test]
    async fn the_rate_cap_counts_creations_per_grant_per_hour() {
        let f = Fixture::new().await;
        let make = |key: &str, grant: &str| proposal("triage", Some(key), grant);
        f.proposals.create(make("a", GRANT), 2).await.unwrap();
        f.advance(600);
        f.proposals.create(make("b", GRANT), 2).await.unwrap();
        let err = f.proposals.create(make("c", GRANT), 2).await.unwrap_err();
        // The oldest was made 600s ago, so the window frees a slot in 3000s.
        assert!(
            matches!(
                err,
                ProposalError::RateLimited {
                    cap: 2,
                    retry_after: 3000
                }
            ),
            "{err:?}"
        );
        // A repeat of a pending proposal still goes through.
        assert!(
            f.proposals
                .create(make("a", GRANT), 2)
                .await
                .unwrap()
                .deduplicated
        );
        // Another grant has its own budget.
        f.proposals.create(make("other", OTHER), 2).await.unwrap();
        // The window slides: 3000s later the first has left it.
        f.advance(3000);
        f.proposals.create(make("c", GRANT), 2).await.unwrap();
        let err = f.proposals.create(make("d", GRANT), 2).await.unwrap_err();
        assert!(matches!(err, ProposalError::RateLimited { .. }), "{err:?}");
        // A cap of zero refuses everything.
        let err = f.proposals.create(make("z", OTHER), 0).await.unwrap_err();
        assert!(
            matches!(err, ProposalError::RateLimited { cap: 0, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn the_state_machine_is_the_documented_one() {
        use ProposalState::*;
        let legal: &[(ProposalState, ProposalState)] = &[
            (Pending, Approved),
            (Pending, Denied),
            (Pending, Expired),
            (Pending, Superseded),
            (Pending, Resolved),
            (Approved, Executing),
            (Approved, Failed),
            (Approved, Interrupted),
            (Executing, Done),
            (Executing, Failed),
            (Executing, Interrupted),
        ];
        for from in ProposalState::ALL {
            for to in ProposalState::ALL {
                assert_eq!(
                    from.can_become(to),
                    legal.contains(&(from, to)),
                    "{from} -> {to}"
                );
            }
            assert_eq!(
                from.is_final(),
                !matches!(from, Pending | Approved | Executing),
                "{from}"
            );
        }
        for s in ProposalState::ALL {
            assert_eq!(ProposalState::parse(s.as_str()), Some(s));
        }
        assert_eq!(ProposalState::parse("nope"), None);
        for s in StepState::ALL {
            assert_eq!(StepState::parse(s.as_str()), Some(s));
        }
        // Each stored name is one the schema's CHECK accepts: covered by
        // `every_state_is_accepted_by_the_schema`.
    }

    /// Every state and step state the code names is one the schema accepts.
    #[tokio::test]
    async fn every_state_is_accepted_by_the_schema() {
        let f = Fixture::new().await;
        let id = f.make(None).await;
        for s in ProposalState::ALL {
            f.store
                .call(move |c| {
                    c.execute(
                        "UPDATE proposals SET state = ?2 WHERE id = ?1",
                        params![id, s.as_str()],
                    )?;
                    Ok::<_, StoreError>(())
                })
                .await
                .unwrap_or_else(|e| panic!("{s}: {e}"));
        }
        for s in StepState::ALL {
            f.store
                .call(move |c| {
                    c.execute(
                        "UPDATE proposal_steps SET state = ?2 WHERE proposal_id = ?1",
                        params![id, s.as_str()],
                    )?;
                    Ok::<_, StoreError>(())
                })
                .await
                .unwrap_or_else(|e| panic!("{s:?}: {e}"));
        }
    }

    #[tokio::test]
    async fn a_transition_records_who_decided_and_why() {
        let f = Fixture::new().await;
        let id = f.make(None).await;
        f.advance(30);
        f.proposals
            .transition(
                id,
                ProposalState::Pending,
                ProposalState::Approved,
                Settle {
                    decided_by: Some("owner".into()),
                    ..Settle::default()
                },
            )
            .await
            .unwrap();
        let got = f.proposals.get(id).await.unwrap().unwrap();
        assert_eq!(got.state, ProposalState::Approved);
        assert_eq!(got.decided_by.as_deref(), Some("owner"));
        assert_eq!(got.decided_at, Some(f.proposals.now()));
        assert_eq!(got.updated_at, f.proposals.now());

        f.proposals
            .transition(
                id,
                ProposalState::Approved,
                ProposalState::Executing,
                Settle::default(),
            )
            .await
            .unwrap();
        f.proposals
            .transition(
                id,
                ProposalState::Executing,
                ProposalState::Failed,
                Settle {
                    failed_step: Some(0),
                    result: Some(json!({"error": "stale"})),
                    ..Settle::default()
                },
            )
            .await
            .unwrap();
        let got = f.proposals.get(id).await.unwrap().unwrap();
        assert_eq!(got.state, ProposalState::Failed);
        assert_eq!(got.failed_step, Some(0));
        assert_eq!(got.result, Some(json!({"error": "stale"})));
        // Who approved is kept through later transitions.
        assert_eq!(got.decided_by.as_deref(), Some("owner"));

        let denied = f.make(None).await;
        f.proposals
            .transition(
                denied,
                ProposalState::Pending,
                ProposalState::Denied,
                Settle {
                    decided_by: Some("owner".into()),
                    deny_reason: Some("not now".into()),
                    ..Settle::default()
                },
            )
            .await
            .unwrap();
        let got = f.proposals.get(denied).await.unwrap().unwrap();
        assert_eq!(got.deny_reason.as_deref(), Some("not now"));
    }

    #[tokio::test]
    async fn an_illegal_or_raced_transition_is_refused_and_changes_nothing() {
        let f = Fixture::new().await;
        let id = f.make(None).await;
        for to in [
            ProposalState::Executing,
            ProposalState::Done,
            ProposalState::Pending,
            ProposalState::Failed,
        ] {
            let err = f
                .proposals
                .transition(id, ProposalState::Pending, to, Settle::default())
                .await
                .unwrap_err();
            assert!(
                matches!(err, ProposalError::IllegalTransition { from: ProposalState::Pending, to: t } if t == to),
                "{to}: {err:?}"
            );
        }
        // A final state leads nowhere.
        f.proposals
            .transition(
                id,
                ProposalState::Pending,
                ProposalState::Denied,
                Settle::default(),
            )
            .await
            .unwrap();
        let err = f
            .proposals
            .transition(
                id,
                ProposalState::Denied,
                ProposalState::Approved,
                Settle::default(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProposalError::IllegalTransition { .. }),
            "{err:?}"
        );

        // A second decider that read `pending` loses: the first one's
        // state stands.
        let err = f
            .proposals
            .transition(
                id,
                ProposalState::Pending,
                ProposalState::Approved,
                Settle::default(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ProposalError::StateChanged {
                    expected: ProposalState::Pending,
                    actual: ProposalState::Denied,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(f.state(id).await, ProposalState::Denied);
        let err = f
            .proposals
            .transition(
                99,
                ProposalState::Pending,
                ProposalState::Approved,
                Settle::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ProposalError::NotFound { id: 99 }), "{err:?}");
    }

    #[test]
    fn the_step_state_machine() {
        use StepState::*;
        let legal = [
            (Pending, Running),
            (Pending, Skipped),
            (Pending, Stale),
            (Running, Done),
            (Running, Failed),
            (Running, Stale),
        ];
        for from in StepState::ALL {
            for to in StepState::ALL {
                assert_eq!(
                    from.can_become(to),
                    legal.contains(&(from, to)),
                    "{from:?} -> {to:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn step_states_move_one_way_and_keep_their_result() {
        let f = Fixture::new().await;
        let id = f.make(None).await;
        f.proposals
            .set_step_state(id, 0, StepState::Running, None)
            .await
            .unwrap();
        f.proposals
            .set_step_state(id, 0, StepState::Done, Some(json!({"ok": true})))
            .await
            .unwrap();
        let got = f.proposals.get(id).await.unwrap().unwrap();
        assert_eq!(got.steps[0].state, StepState::Done);
        assert_eq!(got.steps[0].result, Some(json!({"ok": true})));
        let err = f
            .proposals
            .set_step_state(id, 0, StepState::Running, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProposalError::IllegalStepTransition { .. }),
            "{err:?}"
        );
        let err = f
            .proposals
            .set_step_state(id, 7, StepState::Running, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProposalError::NoSuchStep { idx: 7, .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn list_filters_and_orders_most_urgent_first() {
        let f = Fixture::new().await;
        let mut low = proposal("triage", Some("low"), GRANT);
        low.priority = 1;
        let mut high = proposal("triage", Some("high"), GRANT);
        high.priority = 9;
        let mut theirs = proposal("backup", Some("low"), OTHER);
        theirs.priority = 9;
        let low = f.proposals.create(low, 20).await.unwrap().id;
        let high = f.proposals.create(high, 20).await.unwrap().id;
        let theirs = f.proposals.create(theirs, 20).await.unwrap().id;
        let ids = |ps: Vec<Proposal>| ps.into_iter().map(|p| p.id).collect::<Vec<_>>();

        // Priority first, then oldest.
        assert_eq!(
            ids(f.proposals.list(Default::default()).await.unwrap()),
            [high, theirs, low]
        );
        let by = |filter: ProposalFilter| {
            let p = f.proposals.clone();
            async move { ids(p.list(filter).await.unwrap()) }
        };
        assert_eq!(
            by(ProposalFilter {
                source: Some("triage".into()),
                ..Default::default()
            })
            .await,
            [high, low]
        );
        assert_eq!(
            by(ProposalFilter {
                dedupe_key: Some("low".into()),
                ..Default::default()
            })
            .await,
            [theirs, low]
        );
        assert_eq!(
            by(ProposalFilter {
                grant_id: Some(GrantId::parse(OTHER).unwrap()),
                ..Default::default()
            })
            .await,
            [theirs]
        );
        f.proposals
            .transition(
                low,
                ProposalState::Pending,
                ProposalState::Denied,
                Settle::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            by(ProposalFilter {
                state: Some(ProposalState::Denied),
                ..Default::default()
            })
            .await,
            [low]
        );
        assert_eq!(
            by(ProposalFilter {
                state: Some(ProposalState::Pending),
                limit: Some(1),
                ..Default::default()
            })
            .await,
            [high]
        );
        assert!(
            by(ProposalFilter {
                source: Some("nobody".into()),
                ..Default::default()
            })
            .await
            .is_empty()
        );
        // A listed proposal carries its steps.
        let all = f.proposals.list(Default::default()).await.unwrap();
        assert!(all.iter().all(|p| p.steps.len() == 1));
    }

    #[tokio::test]
    async fn expire_due_expires_only_old_pending_proposals() {
        let f = Fixture::new().await;
        let old = f.make(None).await;
        let decided = f.make(None).await;
        f.proposals
            .transition(
                decided,
                ProposalState::Pending,
                ProposalState::Approved,
                Settle::default(),
            )
            .await
            .unwrap();
        f.advance(3600);
        let young = f.make(None).await;
        let ttl = Duration::from_secs(3600);
        // The old one is exactly `ttl` old; the decided one is not pending.
        assert_eq!(f.proposals.expire_due(ttl).await.unwrap(), [old]);
        assert_eq!(f.state(old).await, ProposalState::Expired);
        assert_eq!(f.state(decided).await, ProposalState::Approved);
        assert_eq!(f.state(young).await, ProposalState::Pending);
        // Nothing left to expire until time passes.
        assert!(f.proposals.expire_due(ttl).await.unwrap().is_empty());
        f.advance(3600);
        assert_eq!(f.proposals.expire_due(ttl).await.unwrap(), [young]);
        // An expired proposal frees its key.
        let keyed = f.make(Some("k")).await;
        f.advance(7200);
        f.proposals.expire_due(ttl).await.unwrap();
        assert_eq!(f.state(keyed).await, ProposalState::Expired);
        assert!(
            !f.proposals
                .create(proposal("triage", Some("k"), GRANT), 100)
                .await
                .unwrap()
                .deduplicated
        );
    }

    #[tokio::test]
    async fn startup_marks_held_proposals_interrupted_and_nothing_else() {
        let f = Fixture::new().await;
        let pending = f.make(None).await;
        let approved = f.make(None).await;
        let executing = f.make(None).await;
        let done = f.make(None).await;
        for (id, path) in [
            (approved, &[ProposalState::Approved][..]),
            (
                executing,
                &[ProposalState::Approved, ProposalState::Executing][..],
            ),
            (
                done,
                &[
                    ProposalState::Approved,
                    ProposalState::Executing,
                    ProposalState::Done,
                ][..],
            ),
        ] {
            let mut from = ProposalState::Pending;
            for &to in path {
                f.proposals
                    .transition(id, from, to, Settle::default())
                    .await
                    .unwrap();
                from = to;
            }
        }
        f.proposals
            .set_step_state(executing, 0, StepState::Running, None)
            .await
            .unwrap();
        assert_eq!(
            f.proposals.mark_interrupted_on_startup().await.unwrap(),
            [approved, executing]
        );
        assert_eq!(f.state(pending).await, ProposalState::Pending);
        assert_eq!(f.state(approved).await, ProposalState::Interrupted);
        assert_eq!(f.state(executing).await, ProposalState::Interrupted);
        assert_eq!(f.state(done).await, ProposalState::Done);
        // The step it was on is left as it was: its outcome is unknown.
        let got = f.proposals.get(executing).await.unwrap().unwrap();
        assert_eq!(got.steps[0].state, StepState::Running);
        // A second sweep finds nothing.
        assert!(
            f.proposals
                .mark_interrupted_on_startup()
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// A source's full list of open keys supersedes the pending proposals it
    /// no longer lists, and leaves every other source's, the keyless ones
    /// and the already decided ones alone.
    #[tokio::test]
    async fn sync_supersedes_what_the_source_no_longer_lists() {
        let f = Fixture::new().await;
        let keep = f.make(Some("keep")).await;
        let gone = f.make(Some("gone")).await;
        let gone_too = f.make(Some("gone-too")).await;
        let keyless = f.make(None).await;
        let approved = f.make(Some("approved")).await;
        f.proposals
            .transition(
                approved,
                ProposalState::Pending,
                ProposalState::Approved,
                Settle::default(),
            )
            .await
            .unwrap();
        let other_source = f
            .proposals
            .create(proposal("backup", Some("gone"), OTHER), 100)
            .await
            .unwrap()
            .id;

        let superseded = f
            .proposals
            .supersede_missing("triage", &["keep".to_string(), "unknown".to_string()])
            .await
            .unwrap();
        assert_eq!(superseded, [gone, gone_too]);
        assert_eq!(f.state(keep).await, ProposalState::Pending);
        assert_eq!(f.state(gone).await, ProposalState::Superseded);
        assert_eq!(f.state(gone_too).await, ProposalState::Superseded);
        assert_eq!(f.state(keyless).await, ProposalState::Pending);
        assert_eq!(f.state(approved).await, ProposalState::Approved);
        assert_eq!(f.state(other_source).await, ProposalState::Pending);
        // Idempotent.
        assert!(
            f.proposals
                .supersede_missing("triage", &["keep".to_string()])
                .await
                .unwrap()
                .is_empty()
        );
        // An empty list supersedes every keyed pending proposal of the source.
        assert_eq!(
            f.proposals.supersede_missing("triage", &[]).await.unwrap(),
            [keep]
        );
        assert_eq!(f.state(keyless).await, ProposalState::Pending);
    }

    /// A stored value this build cannot read is a typed error, not a panic
    /// and not a silent default.
    #[tokio::test]
    async fn a_corrupt_row_is_reported() {
        let f = Fixture::new().await;
        let id = f.make(None).await;
        f.store
            .call(move |c| {
                c.execute(
                    "UPDATE proposals SET evidence = '{not json' WHERE id = ?1",
                    [id],
                )?;
                Ok::<_, StoreError>(())
            })
            .await
            .unwrap();
        let err = f.proposals.get(id).await.unwrap_err();
        assert!(
            matches!(
                err,
                ProposalError::Corrupt {
                    what: "evidence",
                    ..
                }
            ),
            "{err:?}"
        );
    }
}
