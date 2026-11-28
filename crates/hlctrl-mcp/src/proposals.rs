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
//! on; [`Created::steps_changed`] says the repeat asked for another op than
//! the pending proposal holds (judged as the cool-off is: a step's `reason`
//! and `changelog` do not count). Only the grant that made the pending proposal
//! may repeat it ([`ProposalError::KeyHeld`]).
//!
//! # Cool-off after a denial
//!
//! A proposal whose `(source, dedupe_key)` has a `denied` proposal of the
//! same grant, decided within `deny_cooloff`, **for the same op** (the same
//! tools, digests and arguments, in order, but for each step's `reason` and
//! `changelog` arguments: an agent words its own reason afresh on every
//! run, see [`same_op`]) is refused
//! ([`ProposalError::DeniedRecently`]) and names the denied one, so the
//! proposer sees the owner's reason and proposes something else. Other steps
//! are proposed as usual, and so is the same op once the cool-off is over.
//!
//! # Resolving, and the flap guard
//!
//! A source whose condition cleared on its own settles its pending proposal
//! `resolved` ([`ProposalStore::resolve`]), distinct from `superseded` (a
//! newer snapshot replaced it, [`ProposalStore::supersede_missing`]) and
//! `expired` (the TTL ran out). An `approved` or `executing` proposal is not
//! touched: it runs to completion, and the note that its condition had
//! cleared is kept with it ([`ConditionCleared`]) and added to its result
//! when the run ends. When the same grant proposes the same steps for the
//! same key within `flap_window` of such a resolution, the resolved proposal
//! is **reopened** (back to `pending`, its rationale, evidence and priority
//! replaced, its age restarted, [`Created::reopened`]) instead of a new one
//! being created; its [`LogEntry`] history is kept. Other steps are a new
//! proposal.
//!
//! # Log
//!
//! Every proposal has an append-only log (`proposal_log`): its creation,
//! each change of state and each reopening, written in the transaction of
//! the change ([`Proposal::log`]).
//!
//! # Search
//!
//! Every change into a final state writes the proposal's local index
//! document (`proposal_search`, an FTS5 table) in the same transaction, so
//! no path to a final state misses it: [`ProposalStore::search`] ranks them.
//! With the wiki index on ([`ProposalStore::with_index`]: the server has a
//! state clone) the same transaction queues the proposal's wiki document
//! ([`index`]), and `homelab_proposal_search` asks the wiki first: its
//! hits are resolved by id against the stored rows
//! ([`ProposalStore::hits_by_ids`]), and the FTS5 table answers when the
//! wiki is not configured or fails. Free text in either document is
//! stripped of control and invisible characters and cut to a size (there is
//! no secret scrubber for controller-side text; the nodes scrub what they
//! return before a proposal stores it). The query is untrusted: only its
//! words ([`query_words`]) reach either backend, as quoted tokens for FTS5
//! and plain words for the wiki, never as search syntax.
//!
//! # Rate cap
//!
//! A grant may create at most `rate_cap` proposals in any hour
//! ([`ProposalError::RateLimited`]); a reopening counts as one. A repeat that
//! only updates a pending proposal is not a creation and is not counted.
//!
//! # Time
//!
//! Timestamps are Unix seconds. The store's clock is injectable
//! ([`ProposalStore::with_clock`]) so the expiry and the rate window are
//! tested without sleeping.

pub mod dashboard;
pub mod dispatch;
pub mod executor;
pub mod index;
pub mod notify;
pub mod tools;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::grants::GrantId;
use crate::store::{Store, StoreError};

/// The most steps one proposal may hold.
pub const MAX_STEPS: usize = 16;

/// The most proposals one [`ProposalStore::list`] returns.
pub const MAX_LIST: u32 = 200;

/// The window the per-grant rate cap counts creations over.
const RATE_WINDOW_SECS: i64 = 3600;

/// The longest search query, in characters.
pub const MAX_QUERY_CHARS: usize = 500;
/// The most words of a search query that are searched.
pub const MAX_QUERY_TOKENS: usize = 16;
/// The longest word of a search query that is searched, in characters.
pub const MAX_QUERY_TOKEN_CHARS: usize = 64;
/// The most hits one [`ProposalStore::search`] returns.
pub const MAX_SEARCH: u32 = 50;
/// The characters of a rationale a search hit carries.
const HIT_RATIONALE_CHARS: usize = 300;
/// The characters of a result a search hit carries.
const HIT_RESULT_CHARS: usize = 500;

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
    /// `true`: the proposal named by `id` was `resolved` within the flap
    /// window and asked for the same steps, so it is pending again
    /// ([the module doc](self#resolving-and-the-flap-guard)).
    pub reopened: bool,
}

/// What a creation is judged by besides the proposal itself.
#[derive(Debug, Clone, Copy)]
pub struct CreateRules {
    /// The most proposals the grant may create in an hour.
    pub rate_cap: u32,
    /// How long after a denial the same op is refused (zero: not at all).
    pub deny_cooloff: Duration,
    /// How long after a resolution the same op reopens it (zero: never).
    pub flap_window: Duration,
}

/// The rate cap alone: no cool-off and no reopening.
impl From<u32> for CreateRules {
    fn from(rate_cap: u32) -> Self {
        Self {
            rate_cap,
            deny_cooloff: Duration::ZERO,
            flap_window: Duration::ZERO,
        }
    }
}

/// What [`ProposalStore::resolve`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resolution {
    /// Pending proposals that are now `resolved`.
    pub resolved: Vec<i64>,
    /// `approved` or `executing` proposals of the key: left to finish, with
    /// the note that their condition cleared.
    pub running: Vec<i64>,
}

/// One entry of a proposal's log.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LogEntry {
    pub at: Timestamp,
    /// `created`, `reopened`, `condition_cleared`, or the state the proposal
    /// moved to.
    pub kind: String,
    pub detail: Option<Value>,
}

/// A source's report, made while the proposal was being acted on, that its
/// condition had cleared.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConditionCleared {
    pub reason: String,
    pub at: Timestamp,
}

/// One hit of [`ProposalStore::search`]: a finished proposal and its
/// outcome.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SearchHit {
    pub id: i64,
    pub state: ProposalState,
    pub source: String,
    pub dedupe_key: Option<String>,
    /// The rationale, cut to a few hundred characters.
    pub rationale: String,
    /// `approved`, `denied`, or `none` (it expired, was superseded or
    /// resolved: nobody decided it).
    pub decision: &'static str,
    pub approver: Option<String>,
    pub deny_reason: Option<String>,
    /// The proposal's result, as compact JSON cut to a few hundred
    /// characters.
    pub result: Option<String>,
    pub created_at: Timestamp,
    pub decided_at: Option<Timestamp>,
    pub updated_at: Timestamp,
    /// 1 for the best match.
    pub rank: u32,
    /// Higher is a better match.
    pub score: f64,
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
    /// Set when the source reported the condition gone while the proposal
    /// was `approved` or `executing`.
    pub condition_cleared: Option<ConditionCleared>,
    pub steps: Vec<Step>,
    /// Its creation and every change since, oldest first.
    pub log: Vec<LogEntry>,
}

/// What a [`ProposalStore::list`] keeps. Every field narrows; the default
/// keeps everything.
#[derive(Debug, Clone, Default)]
pub struct ProposalFilter {
    pub source: Option<String>,
    pub state: Option<ProposalState>,
    pub dedupe_key: Option<String>,
    pub grant_id: Option<GrantId>,
    /// Only proposals with a step whose resolved target names this node
    /// ([`names`]).
    pub node: Option<String>,
    /// Only proposals with a step whose resolved target names this project;
    /// with `node`, one step must name both.
    pub project: Option<String>,
    /// At most this many (default and ceiling [`MAX_LIST`]).
    pub limit: Option<u32>,
}

/// Whether a stored step's resolved target names `key` = `value`, at its top
/// or in one of several targets it holds.
pub(crate) fn names(target: &Value, key: &str, value: &str) -> bool {
    let at = |v: &Value| match v.get(key) {
        Some(Value::String(s)) => s == value,
        Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(value)),
        _ => false,
    };
    at(target)
        || target
            .get("targets")
            .and_then(Value::as_array)
            .is_some_and(|ts| ts.iter().any(at))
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
    #[error("proposal {id} for the same steps was denied; its cool-off is not over")]
    DeniedRecently {
        id: i64,
        deny_reason: Option<String>,
        decided_at: Timestamp,
    },
    #[error("{0}")]
    BadQuery(String),
    #[error("stored proposal {id} cannot be read: {what}")]
    Corrupt { id: i64, what: &'static str },
    #[error("proposal {id} changed since it was read")]
    Changed { id: i64 },
    /// The grants store could not answer (not "the grant is gone": that is
    /// the proposal's own failure). The replay settles the proposal
    /// `interrupted`.
    #[error("the grant store could not be read")]
    Grant(#[source] crate::grants::GrantError),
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
    /// The wiki index queue's wake-up, when the index is on (a state clone
    /// to write it to): every change into a final state queues the proposal
    /// (`index_state = 'pending'`) and wakes the indexer. `None`: nothing is
    /// queued (`index_state` stays `none`).
    index: Option<Arc<tokio::sync::Notify>>,
}

impl std::fmt::Debug for ProposalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProposalStore").finish_non_exhaustive()
    }
}

const COLUMNS: &str = "id, source, dedupe_key, grant_id, proposer, rationale, evidence, \
                       priority, state, failed_step, decided_by, decided_at, deny_reason, \
                       result, created_at, updated_at, cleared_reason, cleared_at";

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
    cleared_reason: Option<String>,
    cleared_at: Option<i64>,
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
            cleared_reason: r.get(16)?,
            cleared_at: r.get(17)?,
        })
    }

    fn into_proposal(
        self,
        steps: Vec<Step>,
        log: Vec<LogEntry>,
    ) -> Result<Proposal, ProposalError> {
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
            condition_cleared: match (self.cleared_reason, self.cleared_at) {
                (Some(reason), Some(at)) => Some(ConditionCleared {
                    reason,
                    at: ts(at)?,
                }),
                _ => None,
            },
            steps,
            log,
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
    raw.map(|r| hydrate(conn, r)).transpose()
}

/// `raw` with its steps and log.
fn hydrate(conn: &Connection, raw: RawProposal) -> Result<Proposal, ProposalError> {
    let steps = steps_of(conn, raw.id)?;
    let log = log_of(conn, raw.id)?;
    raw.into_proposal(steps, log)
}

fn log_of(conn: &Connection, id: i64) -> Result<Vec<LogEntry>, ProposalError> {
    let corrupt = |what| ProposalError::Corrupt { id, what };
    let mut stmt = conn
        .prepare("SELECT at, kind, detail FROM proposal_log WHERE proposal_id = ?1 ORDER BY id")?;
    let rows = stmt
        .query_map([id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(|(at, kind, detail)| {
            Ok(LogEntry {
                at: Timestamp::from_second(at).map_err(|_| corrupt("log timestamp"))?,
                kind,
                detail: json_opt(id, "log detail", detail)?,
            })
        })
        .collect()
}

/// Append one entry to proposal `id`'s log.
fn log_event(
    conn: &Connection,
    id: i64,
    at: i64,
    kind: &str,
    detail: Option<&Value>,
) -> Result<(), ProposalError> {
    conn.execute(
        "INSERT INTO proposal_log (proposal_id, at, kind, detail) VALUES (?1, ?2, ?3, ?4)",
        params![id, at, kind, detail.map(json_text)],
    )?;
    Ok(())
}

/// `args` without the keys that word a call rather than decide what it does:
/// the agent's own `reason` and `changelog`.
fn op_args(args: &Value) -> Value {
    match args {
        Value::Object(m) => Value::Object(
            m.iter()
                .filter(|(k, _)| !matches!(k.as_str(), "reason" | "changelog"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Whether `new` asks for the same op as the steps `held` hold: the same
/// tools, digests (what each call resolved to and would do) and arguments,
/// in order, **ignoring the `reason` and `changelog` arguments**. Every step
/// carries a free-text `reason` an agent words afresh on each run, so
/// comparing it would let a rewording slip past the denial cool-off and the
/// flap guard.
fn same_op(held: &[Step], new: &[NewStep]) -> bool {
    held.len() == new.len()
        && held.iter().zip(new).all(|(h, n)| {
            h.tool == n.tool && h.digest == n.digest && op_args(&h.args) == op_args(&n.args)
        })
}

impl ProposalStore {
    pub fn new(store: Arc<Store>) -> Self {
        Self::with_clock(store, Arc::new(Timestamp::now))
    }

    pub(crate) fn with_clock(store: Arc<Store>, clock: Clock) -> Self {
        Self {
            store,
            clock,
            index: None,
        }
    }

    /// This store queuing every proposal that reaches a final state for the
    /// wiki index, and waking `nudge` after each change that queued one.
    pub fn with_index(mut self, nudge: Option<Arc<tokio::sync::Notify>>) -> Self {
        self.index = nudge;
        self
    }

    /// Whether proposals are queued for the wiki index.
    pub fn indexing(&self) -> bool {
        self.index.is_some()
    }

    /// Wake the indexer, if there is one, after a change into a final state.
    fn nudge(&self) {
        if let Some(n) = &self.index {
            n.notify_one();
        }
    }

    /// The store's clock, whole seconds.
    pub(crate) fn now(&self) -> Timestamp {
        let t = (self.clock)();
        Timestamp::from_second(t.as_second()).unwrap_or(t)
    }

    /// Store `p`, its steps with it in one transaction, unless a proposal
    /// with its source and `dedupe_key` is pending ([the module doc](self#dedupe)),
    /// in which case that one is updated; refuse it while a denial of the
    /// same steps is in its cool-off; or reopen the proposal resolved
    /// within the flap window ([the module doc](self#resolving-and-the-flap-guard)).
    /// `rules` is the rate cap, the cool-off and the flap window (a bare
    /// `u32` is a rate cap alone).
    pub async fn create(
        &self,
        p: NewProposal,
        rules: impl Into<CreateRules>,
    ) -> Result<Created, ProposalError> {
        let rules = rules.into();
        if p.steps.is_empty() {
            return Err(ProposalError::NoSteps);
        }
        if p.steps.len() > MAX_STEPS {
            return Err(ProposalError::TooManySteps { got: p.steps.len() });
        }
        let now = self.now().as_second();
        let secs = |d: Duration| i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
        let grant = p.grant_id.as_str().to_string();
        let evidence = p.evidence.as_ref().map(json_text);
        let index = self.indexing();
        let created = self
            .store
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
                        let steps_changed = !same_op(&steps_of(&tx, id)?, &p.steps);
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
                            reopened: false,
                        });
                    }
                }
                if let Some(key) = &p.dedupe_key
                    && !rules.deny_cooloff.is_zero()
                {
                    let since = now.saturating_sub(secs(rules.deny_cooloff));
                    let denied: Vec<(i64, Option<String>, i64)> = tx
                        .prepare(
                            "SELECT id, deny_reason, coalesce(decided_at, updated_at) \
                             FROM proposals WHERE source = ?1 AND dedupe_key = ?2 \
                             AND grant_id = ?3 AND state = 'denied' \
                             AND coalesce(decided_at, updated_at) >= ?4 ORDER BY id DESC",
                        )?
                        .query_map(params![p.source, key, grant, since], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                        })?
                        .collect::<rusqlite::Result<_>>()?;
                    for (id, deny_reason, decided_at) in denied {
                        if same_op(&steps_of(&tx, id)?, &p.steps) {
                            return Err(ProposalError::DeniedRecently {
                                id,
                                deny_reason,
                                decided_at: Timestamp::from_second(decided_at).map_err(|_| {
                                    ProposalError::Corrupt {
                                        id,
                                        what: "timestamp",
                                    }
                                })?,
                            });
                        }
                    }
                }
                let since = now - RATE_WINDOW_SECS;
                let (recent, oldest): (i64, Option<i64>) = tx.query_row(
                    "SELECT count(*), min(created_at) FROM proposals \
                     WHERE grant_id = ?1 AND created_at > ?2",
                    params![grant, since],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                if recent >= i64::from(rules.rate_cap) {
                    let leaves = oldest.map_or(now, |o| o + RATE_WINDOW_SECS);
                    return Err(ProposalError::RateLimited {
                        cap: rules.rate_cap,
                        retry_after: (leaves - now).max(1) as u64,
                    });
                }
                if let Some(key) = &p.dedupe_key
                    && !rules.flap_window.is_zero()
                {
                    // The grant's latest proposal of this key.
                    let latest: Option<(i64, String, i64, i64)> = tx
                        .query_row(
                            "SELECT id, state, updated_at, created_at FROM proposals \
                             WHERE source = ?1 AND dedupe_key = ?2 AND grant_id = ?3 \
                             ORDER BY id DESC LIMIT 1",
                            params![p.source, key, grant],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .optional()?;
                    if let Some((id, state, resolved_at, created_at)) = latest
                        && state == ProposalState::Resolved.as_str()
                        && resolved_at >= now.saturating_sub(secs(rules.flap_window))
                        && same_op(&steps_of(&tx, id)?, &p.steps)
                    {
                        // Back to pending as a fresh wait: its age (and so
                        // its expiry and the rate window) starts now; what
                        // the owner decides on is the new text.
                        // A document already queued or written for its
                        // ending is queued again (the index on), so the one
                        // in git stops saying the proposal ended; one never
                        // queued stays out of the queue.
                        tx.execute(
                            "UPDATE proposals SET state = 'pending', rationale = ?2, \
                             evidence = ?3, priority = ?4, created_at = ?5, updated_at = ?5, \
                             decided_by = NULL, decided_at = NULL, deny_reason = NULL, \
                             failed_step = NULL, result = NULL, cleared_reason = NULL, \
                             cleared_at = NULL, \
                             index_state = CASE WHEN ?6 AND index_state <> 'none' \
                                 THEN 'pending' ELSE 'none' END, \
                             index_gen = index_gen + 1, index_next_at = 0, index_attempts = 0 \
                             WHERE id = ?1 AND state = 'resolved'",
                            params![id, p.rationale, evidence, p.priority, now, index],
                        )?;
                        tx.execute("DELETE FROM proposal_search WHERE rowid = ?1", [id])?;
                        log_event(
                            &tx,
                            id,
                            now,
                            "reopened",
                            Some(&json!({
                                "from": "resolved",
                                "resolved_at": resolved_at,
                                "created_at": created_at,
                            })),
                        )?;
                        tx.commit()?;
                        return Ok(Created {
                            id,
                            deduplicated: false,
                            steps_changed: false,
                            reopened: true,
                        });
                    }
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
                log_event(&tx, id, now, "created", None)?;
                tx.commit()?;
                Ok(Created {
                    id,
                    deduplicated: false,
                    steps_changed: false,
                    reopened: false,
                })
            })
            .await?;
        if created.reopened {
            self.nudge();
        }
        Ok(created)
    }

    /// Proposal `id` with its steps, if there is one.
    pub async fn get(&self, id: i64) -> Result<Option<Proposal>, ProposalError> {
        self.store.call(move |c| load(c, id)).await
    }

    /// The proposals `filter` keeps, each with its steps: the open ones
    /// (`pending`, `approved`, `executing`) first, then the finished; by
    /// priority within each; then the open ones oldest first and the
    /// finished newest first. The `node` and `project` filters are applied
    /// before the `limit`, so a match is never past a cut.
    pub async fn list(&self, filter: ProposalFilter) -> Result<Vec<Proposal>, ProposalError> {
        let limit = filter.limit.unwrap_or(MAX_LIST).clamp(1, MAX_LIST) as usize;
        let grant = filter.grant_id.as_ref().map(|g| g.as_str().to_string());
        let (node, project) = (filter.node.clone(), filter.project.clone());
        self.store
            .call(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {COLUMNS} FROM proposals \
                     WHERE (?1 IS NULL OR source = ?1) \
                       AND (?2 IS NULL OR state = ?2) \
                       AND (?3 IS NULL OR dedupe_key = ?3) \
                       AND (?4 IS NULL OR grant_id = ?4) \
                     ORDER BY CASE WHEN state IN ('pending', 'approved', 'executing') \
                                   THEN 0 ELSE 1 END, \
                              priority DESC, \
                              CASE WHEN state IN ('pending', 'approved', 'executing') \
                                   THEN id ELSE -id END"
                ))?;
                let mut rows = stmt.query(params![
                    filter.source,
                    filter.state.map(ProposalState::as_str),
                    filter.dedupe_key,
                    grant
                ])?;
                // The node and project filters read the steps, so they are
                // applied here, row by row in listing order, until `limit`
                // proposals are kept: a filter never sees only the first
                // rows of the listing.
                let narrowing = node.is_some() || project.is_some();
                let mut out = Vec::new();
                while let Some(row) = rows.next()? {
                    let raw = RawProposal::from_row(row)?;
                    if narrowing
                        && !steps_of(c, raw.id)?.iter().any(|s| {
                            node.as_deref()
                                .is_none_or(|n| names(&s.resolved_target, "node", n))
                                && project
                                    .as_deref()
                                    .is_none_or(|n| names(&s.resolved_target, "project", n))
                        })
                    {
                        continue;
                    }
                    out.push(hydrate(c, raw)?);
                    if out.len() >= limit {
                        break;
                    }
                }
                Ok(out)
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
                raws.into_iter().map(|r| hydrate(c, r)).collect()
            })
            .await
    }

    /// The proposals before `before` (an earlier id) of `source` with
    /// `dedupe_key` made by grant `grant_id`, newest first, at most `limit`
    /// (clamped to [`MAX_LIST`]): what an outcome callback reports as the
    /// history of the same incident. Another grant's proposals under the
    /// same source and key are never in it: a callback carries what its own
    /// grant proposed.
    pub async fn history(
        &self,
        source: &str,
        dedupe_key: &str,
        grant_id: &str,
        before: i64,
        limit: u32,
    ) -> Result<Vec<Proposal>, ProposalError> {
        let limit = limit.clamp(1, MAX_LIST);
        let (source, key, grant) = (
            source.to_string(),
            dedupe_key.to_string(),
            grant_id.to_string(),
        );
        self.store
            .call(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {COLUMNS} FROM proposals \
                     WHERE source = ?1 AND dedupe_key = ?2 AND grant_id = ?3 AND id < ?4 \
                     ORDER BY id DESC LIMIT ?5"
                ))?;
                let raws = stmt
                    .query_map(
                        params![source, key, grant, before, limit],
                        RawProposal::from_row,
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                raws.into_iter().map(|r| hydrate(c, r)).collect()
            })
            .await
    }

    /// Move proposal `id` from `from` to `to`, recording `settle`. The state
    /// machine must allow it ([`ProposalState::can_become`]), and the proposal
    /// must still be in `from`: a proposal another decider already moved is
    /// [`ProposalError::StateChanged`], never overwritten. `decided_at` is
    /// stamped when `settle` names who decided. The log entry and, for a
    /// final state, the search document are written in the same transaction.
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
        let index = self.indexing();
        let moved = self
            .store
            .call(move |c| {
                let tx = c.transaction()?;
                // One store call holds the connection: nothing writes between
                // this read and the swap below.
                if let Some(expected) = &settle.expect_revision
                    && let Some(p) = load(&tx, id)?
                    && p.state == from
                    && revision(&p) != *expected
                {
                    return Err(ProposalError::Changed { id });
                }
                if move_state(&tx, id, from, to, now, &settle, None, index)? {
                    tx.commit()?;
                    return Ok(());
                }
                let actual: Option<String> = tx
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
            .await;
        if moved.is_ok() && to.is_final() {
            self.nudge();
        }
        moved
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
        let index = self.indexing();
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
                    move_state(
                        &tx,
                        *id,
                        ProposalState::Pending,
                        ProposalState::Expired,
                        now,
                        &Settle::default(),
                        None,
                        index,
                    )?;
                }
                tx.commit()?;
                Ok(ids)
            })
            .await
            .inspect(|done| {
                if !done.is_empty() {
                    self.nudge();
                }
            })
    }

    /// At startup, mark every proposal the server stopped holding as
    /// `interrupted`: one that was `executing` (the outcome of the step it
    /// was on is unknown, so that step is left `running`) or `approved` and
    /// not yet started. Nothing is run again: the owner decides what to do
    /// with an interrupted proposal. Returns their ids.
    pub async fn mark_interrupted_on_startup(&self) -> Result<Vec<i64>, ProposalError> {
        let now = self.now().as_second();
        let index = self.indexing();
        self.store
            .call(move |c| {
                let tx = c.transaction()?;
                let held: Vec<(i64, String)> = tx
                    .prepare(
                        "SELECT id, state FROM proposals \
                         WHERE state IN ('approved', 'executing') ORDER BY id",
                    )?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let mut ids = Vec::with_capacity(held.len());
                for (id, state) in held {
                    let from = ProposalState::parse(&state)
                        .ok_or(ProposalError::Corrupt { id, what: "state" })?;
                    move_state(
                        &tx,
                        id,
                        from,
                        ProposalState::Interrupted,
                        now,
                        &Settle::default(),
                        None,
                        index,
                    )?;
                    ids.push(id);
                }
                tx.commit()?;
                Ok(ids)
            })
            .await
            .inspect(|done| {
                if !done.is_empty() {
                    self.nudge();
                }
            })
    }

    /// Supersede every pending proposal of `grant` and `source` that carries
    /// a `dedupe_key` not in `keys`: the source's own full list of what is
    /// still open no longer has it. A proposal without a key is not the
    /// source's list to settle and is left alone, and so is every proposal
    /// of another grant, whatever its source: a grant settles only what it
    /// proposed. Returns the ids superseded, oldest first.
    pub async fn supersede_missing(
        &self,
        grant: &GrantId,
        source: &str,
        keys: &[String],
    ) -> Result<Vec<i64>, ProposalError> {
        let now = self.now().as_second();
        let source = source.to_string();
        let grant = grant.as_str().to_string();
        let keep: BTreeSet<String> = keys.iter().cloned().collect();
        let index = self.indexing();
        self.store
            .call(move |c| {
                let tx = c.transaction()?;
                let pending: Vec<(i64, String)> = tx
                    .prepare(
                        "SELECT id, dedupe_key FROM proposals WHERE source = ?1 \
                         AND grant_id = ?2 AND state = 'pending' AND dedupe_key IS NOT NULL \
                         ORDER BY id",
                    )?
                    .query_map(params![source, grant], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let mut gone = Vec::new();
                for (id, key) in pending {
                    if keep.contains(&key) {
                        continue;
                    }
                    move_state(
                        &tx,
                        id,
                        ProposalState::Pending,
                        ProposalState::Superseded,
                        now,
                        &Settle::default(),
                        None,
                        index,
                    )?;
                    gone.push(id);
                }
                tx.commit()?;
                Ok(gone)
            })
            .await
            .inspect(|done| {
                if !done.is_empty() {
                    self.nudge();
                }
            })
    }

    /// `grant`'s proposals of `source` with `dedupe_key`: the pending one
    /// becomes `resolved` (its `reason` and `evidence` are its result), and
    /// one `approved` or `executing` is left to finish with the note that
    /// its condition cleared ([`ConditionCleared`]). A proposal of another
    /// grant is never touched, whatever its source and key. Nothing found is
    /// an empty [`Resolution`], so a source may report every clearing.
    pub async fn resolve(
        &self,
        grant: &GrantId,
        source: &str,
        dedupe_key: &str,
        reason: &str,
        evidence: Option<Value>,
    ) -> Result<Resolution, ProposalError> {
        let now = self.now().as_second();
        let (grant, source, key) = (
            grant.as_str().to_string(),
            source.to_string(),
            dedupe_key.to_string(),
        );
        let reason = reason.to_string();
        let index = self.indexing();
        self.store
            .call(move |c| {
                let tx = c.transaction()?;
                let live: Vec<(i64, String)> = tx
                    .prepare(
                        "SELECT id, state FROM proposals WHERE grant_id = ?1 AND source = ?2 \
                         AND dedupe_key = ?3 AND state IN ('pending', 'approved', 'executing') \
                         ORDER BY id",
                    )?
                    .query_map(params![grant, source, key], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let mut out = Resolution {
                    resolved: Vec::new(),
                    running: Vec::new(),
                };
                for (id, state) in live {
                    let from = ProposalState::parse(&state)
                        .ok_or(ProposalError::Corrupt { id, what: "state" })?;
                    if from == ProposalState::Pending {
                        let settle = Settle {
                            result: Some(json!({"reason": reason, "evidence": evidence})),
                            ..Settle::default()
                        };
                        let note = json!({"reason": reason});
                        if move_state(
                            &tx,
                            id,
                            from,
                            ProposalState::Resolved,
                            now,
                            &settle,
                            Some(note),
                            index,
                        )? {
                            out.resolved.push(id);
                        }
                    } else {
                        // It runs to completion; its end carries the note.
                        let changed = tx.execute(
                            "UPDATE proposals SET cleared_reason = ?2, cleared_at = ?3 \
                             WHERE id = ?1 AND cleared_reason IS NULL",
                            params![id, reason, now],
                        )?;
                        if changed == 1 {
                            log_event(
                                &tx,
                                id,
                                now,
                                "condition_cleared",
                                Some(&json!({"reason": reason, "state": state})),
                            )?;
                        }
                        out.running.push(id);
                    }
                }
                tx.commit()?;
                Ok(out)
            })
            .await
            .inspect(|out| {
                if !out.resolved.is_empty() {
                    self.nudge();
                }
            })
    }

    /// The finished proposals that best match `query`, best first, at most
    /// `limit` (clamped to [`MAX_SEARCH`]). With `grant` only that grant's
    /// proposals are searched; without, every one. `query` is untrusted
    /// text: its words (letters and digits, at most [`MAX_QUERY_TOKENS`] of
    /// [`MAX_QUERY_TOKEN_CHARS`] characters each) are searched as quoted
    /// terms, any of which may match, and nothing in it is read as search
    /// syntax.
    ///
    /// # Errors
    ///
    /// [`ProposalError::BadQuery`] for a query over [`MAX_QUERY_CHARS`]
    /// characters or with no word in it.
    pub async fn search(
        &self,
        query: &str,
        grant: Option<&GrantId>,
        limit: u32,
    ) -> Result<Vec<SearchHit>, ProposalError> {
        let expr = match_expression(query)?;
        let limit = limit.clamp(1, MAX_SEARCH);
        let grant = grant.map(|g| g.as_str().to_string());
        self.store
            .call(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {HIT_COLUMNS}, \
                            bm25(proposal_search, 3.0, 5.0, 4.0, 3.0, 1.0, 1.0, 1.0, 1.0, 2.0, \
                                 1.0) AS score \
                     FROM proposal_search JOIN proposals p ON p.id = proposal_search.rowid \
                     WHERE proposal_search MATCH ?1 AND p.state IN ({FINAL_STATES}) \
                       AND (?2 IS NULL OR p.grant_id = ?2) \
                     ORDER BY score, p.id DESC LIMIT ?3"
                ))?;
                let rows = stmt
                    .query_map(params![expr, grant, limit], |r| {
                        Ok((HitRow::from_row(r)?, r.get::<_, f64>(HIT_ROW_LEN)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows.into_iter()
                    .enumerate()
                    // bm25() is lower for a better match.
                    .map(|(i, (row, score))| row.into_hit(i as u32 + 1, -score))
                    .collect()
            })
            .await
    }

    /// The finished proposals among `ranked` (proposal ids, best first, each
    /// with its score), in that order: what the wiki's hits resolve to. An
    /// id with no row, a proposal that is not final and, with `grant`,
    /// another grant's proposal are dropped; at most `limit` (clamped to
    /// [`MAX_SEARCH`]) are kept, ranked from 1. A repeated id counts once.
    pub async fn hits_by_ids(
        &self,
        ranked: Vec<(i64, f64)>,
        grant: Option<&GrantId>,
        limit: u32,
    ) -> Result<Vec<SearchHit>, ProposalError> {
        let limit = limit.clamp(1, MAX_SEARCH) as usize;
        let grant = grant.map(|g| g.as_str().to_string());
        self.store
            .call(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {HIT_COLUMNS} FROM proposals p \
                     WHERE p.id = ?1 AND p.state IN ({FINAL_STATES}) \
                       AND (?2 IS NULL OR p.grant_id = ?2)"
                ))?;
                let mut seen = BTreeSet::new();
                let mut hits = Vec::new();
                for (id, score) in ranked {
                    if hits.len() == limit {
                        break;
                    }
                    if !seen.insert(id) {
                        continue;
                    }
                    let row = stmt
                        .query_row(params![id, grant], HitRow::from_row)
                        .optional()?;
                    if let Some(row) = row {
                        let rank = hits.len() as u32 + 1;
                        hits.push(row.into_hit(rank, score)?);
                    }
                }
                Ok(hits)
            })
            .await
    }

    // -----------------------------------------------------------------------
    // The wiki index queue
    // -----------------------------------------------------------------------

    /// The queued proposals whose document is due at `now`, oldest change
    /// first, at most `limit`: each id with the `index_gen` it was queued
    /// at. A queued proposal is final, or one reopened after its document
    /// was queued (its document is rewritten as the open proposal it is).
    pub async fn index_due(&self, now: i64, limit: u32) -> Result<Vec<(i64, i64)>, ProposalError> {
        self.store
            .call(move |c| {
                let mut stmt = c.prepare(
                    "SELECT id, index_gen FROM proposals \
                     WHERE index_state = 'pending' AND index_next_at <= ?1 \
                     ORDER BY updated_at, id LIMIT ?2",
                )?;
                let rows = stmt
                    .query_map(params![now, limit], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    /// Mark proposal `id`'s document written, if it is still queued at
    /// `index_gen` `generation`: a proposal queued again since (it reopened
    /// and ended again) stays queued for its new document. Whether it was
    /// marked.
    pub async fn mark_indexed(&self, id: i64, generation: i64) -> Result<bool, ProposalError> {
        self.store
            .call(move |c| {
                Ok(c.execute(
                    "UPDATE proposals SET index_state = 'done', index_attempts = 0 \
                     WHERE id = ?1 AND index_gen = ?2 AND index_state = 'pending'",
                    params![id, generation],
                )? == 1)
            })
            .await
    }

    /// Try proposal `id`'s document again later; it stays queued. The delay
    /// is `base` after its first failed write and doubles with each failure
    /// in a row ([`retry_delay`]), up to `cap`. The delay set, in seconds.
    /// Only a proposal still queued at `index_gen` `generation` (the one the
    /// failed write rendered) is deferred: one queued again since keeps the
    /// fresh schedule its requeue gave it.
    pub async fn defer_index(
        &self,
        id: i64,
        generation: i64,
        now: i64,
        base: Duration,
        cap: Duration,
    ) -> Result<i64, ProposalError> {
        self.store
            .call(move |c| {
                let tx = c.transaction()?;
                let attempts: i64 = tx
                    .query_row(
                        "SELECT index_attempts FROM proposals \
                         WHERE id = ?1 AND index_gen = ?2",
                        params![id, generation],
                        |r| r.get(0),
                    )
                    .optional()?
                    .unwrap_or(0);
                let wait = retry_delay(base, cap, attempts);
                tx.execute(
                    "UPDATE proposals SET index_next_at = ?3, \
                     index_attempts = index_attempts + 1 \
                     WHERE id = ?1 AND index_gen = ?2 AND index_state = 'pending'",
                    params![id, generation, now.saturating_add(wait)],
                )?;
                tx.commit()?;
                Ok(wait)
            })
            .await
    }

    /// Proposal `id`'s place in the index queue (`none`, `pending` or
    /// `done`) and its `index_gen`.
    #[cfg(test)]
    pub async fn index_state(&self, id: i64) -> Result<Option<(String, i64)>, ProposalError> {
        self.store
            .call(move |c| {
                Ok(c.query_row(
                    "SELECT index_state, index_gen FROM proposals WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?)
            })
            .await
    }
}

/// The delay, in seconds, before the next write of a document whose last
/// `attempts` writes in a row failed: `base` doubled `attempts` times, at
/// most `cap`.
pub fn retry_delay(base: Duration, cap: Duration, attempts: i64) -> i64 {
    let shift = u32::try_from(attempts.clamp(0, 32)).unwrap_or(32);
    let wait = base
        .checked_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX))
        .unwrap_or(cap)
        .min(cap);
    i64::try_from(wait.as_secs()).unwrap_or(i64::MAX)
}

/// The columns a [`SearchHit`] is read from ([`HitRow`]), on `proposals p`.
const HIT_COLUMNS: &str = "p.id, p.state, p.source, p.dedupe_key, p.rationale, p.decided_by, \
                           p.deny_reason, p.result, p.created_at, p.decided_at, p.updated_at";
/// How many columns [`HIT_COLUMNS`] names.
const HIT_ROW_LEN: usize = 11;

/// One proposal as a search reads it ([`HIT_COLUMNS`]).
struct HitRow {
    id: i64,
    state: String,
    source: String,
    dedupe_key: Option<String>,
    rationale: String,
    decided_by: Option<String>,
    deny_reason: Option<String>,
    result: Option<String>,
    created_at: i64,
    decided_at: Option<i64>,
    updated_at: i64,
}

impl HitRow {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            state: r.get(1)?,
            source: r.get(2)?,
            dedupe_key: r.get(3)?,
            rationale: r.get(4)?,
            decided_by: r.get(5)?,
            deny_reason: r.get(6)?,
            result: r.get(7)?,
            created_at: r.get(8)?,
            decided_at: r.get(9)?,
            updated_at: r.get(10)?,
        })
    }

    fn into_hit(self, rank: u32, score: f64) -> Result<SearchHit, ProposalError> {
        let id = self.id;
        let corrupt = |what| ProposalError::Corrupt { id, what };
        let ts = |s: i64| Timestamp::from_second(s).map_err(|_| corrupt("timestamp"));
        let state = ProposalState::parse(&self.state).ok_or_else(|| corrupt("state"))?;
        Ok(SearchHit {
            id,
            state,
            source: self.source,
            dedupe_key: self.dedupe_key,
            rationale: cut_chars(&self.rationale, HIT_RATIONALE_CHARS),
            decision: decision_of(state),
            approver: self.decided_by,
            deny_reason: self.deny_reason,
            result: self.result.map(|r| cut_chars(&r, HIT_RESULT_CHARS)),
            created_at: ts(self.created_at)?,
            decided_at: self.decided_at.map(ts).transpose()?,
            updated_at: ts(self.updated_at)?,
            rank,
            score,
        })
    }
}

/// The states [`ProposalState::is_final`] holds, as an SQL list (a static
/// string: nothing from a caller reaches it).
const FINAL_STATES: &str =
    "'done', 'failed', 'denied', 'expired', 'superseded', 'resolved', 'interrupted'";

/// What the owner decided, by where a final proposal ended.
fn decision_of(state: ProposalState) -> &'static str {
    match state {
        ProposalState::Denied => "denied",
        ProposalState::Done | ProposalState::Failed | ProposalState::Interrupted => "approved",
        _ => "none",
    }
}

/// `s` cut to `max` characters, a `…` marking the cut.
fn cut_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// The FTS5 `MATCH` expression for an untrusted `query`: each word of it
/// (a run of letters and digits) as a double-quoted term, joined with `OR`.
/// A quoted term holds no character that is syntax, and `OR`, `NEAR`, `*`,
/// `^`, `:` or a column name in the query are words or separators like any
/// other, so nothing in a query changes what is searched but which words.
fn match_expression(query: &str) -> Result<String, ProposalError> {
    Ok(query_words(query)?
        .iter()
        .map(|w| format!("\"{w}\""))
        .collect::<Vec<_>>()
        .join(" OR "))
}

/// The words of an untrusted search `query`: its runs of letters and digits,
/// each cut to [`MAX_QUERY_TOKEN_CHARS`], without repeats, the first
/// [`MAX_QUERY_TOKENS`] of them. What both search backends are given, so
/// nothing of the query but its words reaches either: the local FTS5 table
/// (as quoted terms, [`match_expression`]) and the wiki (as plain words).
///
/// # Errors
///
/// [`ProposalError::BadQuery`] for a query over [`MAX_QUERY_CHARS`]
/// characters or with no word in it.
pub fn query_words(query: &str) -> Result<Vec<String>, ProposalError> {
    let n = query.chars().count();
    if n > MAX_QUERY_CHARS {
        return Err(ProposalError::BadQuery(format!(
            "a query is at most {MAX_QUERY_CHARS} characters, got {n}"
        )));
    }
    let mut terms: Vec<String> = Vec::new();
    for word in query.split(|c: char| !c.is_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        let word: String = word.chars().take(MAX_QUERY_TOKEN_CHARS).collect();
        if !terms.contains(&word) {
            terms.push(word);
        }
        if terms.len() == MAX_QUERY_TOKENS {
            break;
        }
    }
    if terms.is_empty() {
        return Err(ProposalError::BadQuery(
            "a query needs at least one word (letters or digits)".to_string(),
        ));
    }
    Ok(terms)
}

/// Move proposal `id` from `from` to `to` inside the caller's transaction:
/// the state swap (a compare-and-swap on `from`), its [`LogEntry`] and, when
/// `to` is final, the search document. Every path into any state but the
/// first goes through here, so none misses the log or the index. `note` is
/// merged into the log entry's detail. A proposal whose source reported its
/// condition cleared during its run ([`ConditionCleared`]) has that added to
/// its result when the run ends. `false`: the proposal was not in `from`,
/// and nothing was written.
///
/// With `index` (the wiki index is on), a change into a final state also
/// queues the proposal's wiki document (`index_state = 'pending'`, a new
/// `index_gen`), in the same transaction, so no path to a final state misses
/// the queue either.
#[allow(clippy::too_many_arguments)] // One call site per path into a state; a struct would only rename them.
fn move_state(
    c: &Connection,
    id: i64,
    from: ProposalState,
    to: ProposalState,
    now: i64,
    settle: &Settle,
    note: Option<Value>,
    index: bool,
) -> Result<bool, ProposalError> {
    let mut result = settle.result.clone();
    if to.is_final() && matches!(from, ProposalState::Approved | ProposalState::Executing) {
        let held: Option<(Option<String>, Option<i64>, Option<String>)> = c
            .query_row(
                "SELECT cleared_reason, cleared_at, result FROM proposals WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((Some(reason), Some(at), stored)) = held {
            let mut body = match result.take() {
                Some(v) => v,
                None => json_opt(id, "result", stored)?.unwrap_or_else(|| json!({})),
            };
            if let Value::Object(m) = &mut body {
                let at = Timestamp::from_second(at)
                    .map_err(|_| ProposalError::Corrupt {
                        id,
                        what: "timestamp",
                    })?
                    .to_string();
                m.insert(
                    "condition_cleared".to_string(),
                    json!({"reason": reason, "at": at}),
                );
            }
            result = Some(body);
        }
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
            result.as_ref().map(json_text)
        ],
    )?;
    if changed != 1 {
        return Ok(false);
    }
    let mut detail = Map::new();
    detail.insert("from".to_string(), json!(from.as_str()));
    if let Some(by) = &settle.decided_by {
        detail.insert("decided_by".to_string(), json!(by));
    }
    if let Some(why) = &settle.deny_reason {
        detail.insert("deny_reason".to_string(), json!(why));
    }
    if let Some(step) = settle.failed_step {
        detail.insert("failed_step".to_string(), json!(step));
    }
    if let Some(Value::Object(extra)) = note {
        detail.extend(extra);
    }
    log_event(c, id, now, to.as_str(), Some(&Value::Object(detail)))?;
    if to.is_final() {
        index_proposal(c, id)?;
        if index {
            c.execute(
                "UPDATE proposals SET index_state = 'pending', index_gen = index_gen + 1, \
                 index_next_at = 0, index_attempts = 0 WHERE id = ?1",
                [id],
            )?;
        }
    }
    Ok(true)
}

/// Write proposal `id`'s search document, replacing an earlier one.
fn index_proposal(c: &Connection, id: i64) -> Result<(), ProposalError> {
    let Some(p) = load(c, id)? else {
        return Ok(());
    };
    let doc = IndexDoc::of(&p);
    c.execute("DELETE FROM proposal_search WHERE rowid = ?1", [id])?;
    c.execute(
        "INSERT INTO proposal_search (rowid, source, dedupe_key, target, rationale, \
         evidence, steps, outcome, approver, deny_reason, result) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            id,
            doc.source,
            doc.dedupe_key,
            doc.target,
            doc.rationale,
            doc.evidence,
            doc.steps,
            doc.outcome,
            doc.approver,
            doc.deny_reason,
            doc.result
        ],
    )?;
    Ok(())
}

/// The longest field of a search document, in characters.
const DOC_FIELD_CHARS: usize = 2000;
/// The longest arguments of one step in a search document, in characters.
const DOC_ARGS_CHARS: usize = 400;

/// Free text as it goes into a search document: control and invisible
/// formatting characters count as spaces, whitespace is collapsed, and the
/// result is cut to `max` characters. (The nodes scrub secret values from
/// what they answer before a proposal stores it; the controller holds no
/// secret values to scrub in text of its own.)
fn index_text(text: &str, max: usize) -> String {
    let words: Vec<&str> = text
        .split(|c: char| {
            c.is_whitespace() || c.is_control() || hlctrl_core::proposal_index::is_invisible(c)
        })
        .filter(|w| !w.is_empty())
        .collect();
    cut_chars(&words.join(" "), max)
}

/// The node, project and service names a resolved target holds.
fn target_names(target: &Value, out: &mut Vec<String>) {
    for key in ["node", "project", "service"] {
        match target.get(key) {
            Some(Value::String(s)) => out.push(s.clone()),
            Some(Value::Array(a)) => {
                out.extend(a.iter().filter_map(Value::as_str).map(String::from))
            }
            _ => {}
        }
    }
    if let Some(ts) = target.get("targets").and_then(Value::as_array) {
        for t in ts {
            target_names(t, out);
        }
    }
}

/// One proposal as the search index holds it.
struct IndexDoc {
    source: String,
    dedupe_key: String,
    target: String,
    rationale: String,
    evidence: String,
    steps: String,
    outcome: String,
    approver: String,
    deny_reason: String,
    result: String,
}

impl IndexDoc {
    fn of(p: &Proposal) -> Self {
        let mut names = Vec::new();
        for s in &p.steps {
            target_names(&s.resolved_target, &mut names);
            if let Some(svc) = s.args.get("service").and_then(Value::as_str) {
                names.push(svc.to_string());
            }
        }
        names.sort();
        names.dedup();
        let steps: Vec<String> = p
            .steps
            .iter()
            .map(|s| {
                format!(
                    "{} {}",
                    s.tool,
                    index_text(&s.args.to_string(), DOC_ARGS_CHARS)
                )
            })
            .collect();
        let mut outcome = p.state.as_str().to_string();
        if let Some(c) = &p.condition_cleared {
            outcome.push_str(" condition cleared: ");
            outcome.push_str(&c.reason);
        }
        let json_field = |v: &Option<Value>| {
            v.as_ref()
                .map(|v| index_text(&v.to_string(), DOC_FIELD_CHARS))
                .unwrap_or_default()
        };
        Self {
            source: index_text(&p.source, DOC_FIELD_CHARS),
            dedupe_key: index_text(p.dedupe_key.as_deref().unwrap_or_default(), DOC_FIELD_CHARS),
            target: index_text(&names.join(" "), DOC_FIELD_CHARS),
            rationale: index_text(&p.rationale, DOC_FIELD_CHARS),
            evidence: json_field(&p.evidence),
            steps: index_text(&steps.join(" ; "), 2 * DOC_FIELD_CHARS),
            outcome: index_text(&outcome, DOC_FIELD_CHARS),
            approver: index_text(p.decided_by.as_deref().unwrap_or_default(), DOC_FIELD_CHARS),
            deny_reason: index_text(
                p.deny_reason.as_deref().unwrap_or_default(),
                DOC_FIELD_CHARS,
            ),
            result: json_field(&p.result),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    pub(super) const GRANT: &str = "grt_00000000000000aa";
    pub(super) const OTHER: &str = "grt_00000000000000bb";

    pub(super) struct Fixture {
        pub(super) _dir: tempfile::TempDir,
        pub(super) store: Arc<Store>,
        pub(super) proposals: ProposalStore,
        pub(super) now: Arc<Mutex<Timestamp>>,
    }

    impl Fixture {
        pub(super) async fn new() -> Self {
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
            )
            // Queued for the wiki index, as a server with a state clone does.
            .with_index(Some(Arc::new(tokio::sync::Notify::new())));
            Self {
                _dir: dir,
                store,
                proposals,
                now,
            }
        }

        pub(super) fn advance(&self, secs: i64) {
            let mut n = self.now.lock().unwrap();
            *n = Timestamp::from_second(n.as_second() + secs).unwrap();
        }

        pub(super) async fn make(&self, key: Option<&str>) -> i64 {
            self.proposals
                .create(proposal("triage", key, GRANT), 100)
                .await
                .unwrap()
                .id
        }

        pub(super) async fn state(&self, id: i64) -> ProposalState {
            self.proposals.get(id).await.unwrap().unwrap().state
        }
    }

    pub(super) fn step(tool: &str, digest: &str) -> NewStep {
        NewStep {
            tool: tool.into(),
            args: json!({"service": "web"}),
            resolved_target: json!({"type": "project", "node": "box4", "project": "web"}),
            digest: digest.into(),
        }
    }

    pub(super) fn proposal(source: &str, key: Option<&str>, grant: &str) -> NewProposal {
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
                steps_changed: false,
                reopened: false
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
                    .history("triage", "a", GRANT, ids[3], 10)
                    .await
                    .unwrap()
            ),
            [ids[2], ids[0]]
        );
        assert_eq!(
            ids_of(
                f.proposals
                    .history("triage", "a", GRANT, ids[3], 1)
                    .await
                    .unwrap()
            ),
            [ids[2]]
        );
        assert!(
            f.proposals
                .history("triage", "a", GRANT, ids[0], 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            f.proposals
                .history("triage", "none", GRANT, 99, 10)
                .await
                .unwrap()
                .is_empty()
        );
        // Another source's proposal of the same key is not in it.
        assert!(
            !ids_of(
                f.proposals
                    .history("triage", "a", GRANT, 99, 10)
                    .await
                    .unwrap()
            )
            .contains(&other_source)
        );
        // Steps come with each.
        let h = f
            .proposals
            .history("triage", "b", GRANT, 99, 10)
            .await
            .unwrap();
        assert_eq!(h[0].steps.len(), 1);
    }

    /// Another grant's proposals under the same source and key are not in a
    /// grant's history: a callback never carries them.
    #[tokio::test]
    async fn history_holds_only_the_asking_grants_proposals() {
        let f = Fixture::new().await;
        let settle = |id: i64| {
            let proposals = f.proposals.clone();
            async move {
                proposals
                    .transition(
                        id,
                        ProposalState::Pending,
                        ProposalState::Expired,
                        Settle::default(),
                    )
                    .await
                    .unwrap();
            }
        };
        let mine = f.make(Some("k")).await;
        settle(mine).await;
        let theirs = f
            .proposals
            .create(proposal("triage", Some("k"), OTHER), 100)
            .await
            .unwrap()
            .id;
        settle(theirs).await;
        let ids = |v: Vec<Proposal>| v.into_iter().map(|p| p.id).collect::<Vec<_>>();
        assert_eq!(
            ids(f
                .proposals
                .history("triage", "k", GRANT, 99, 10)
                .await
                .unwrap()),
            [mine]
        );
        assert_eq!(
            ids(f
                .proposals
                .history("triage", "k", OTHER, 99, 10)
                .await
                .unwrap()),
            [theirs]
        );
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
                steps_changed: false,
                reopened: false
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

    /// Finished proposals do not crowd the open ones out of a short list, and
    /// the node and project filters look at every proposal, not only the
    /// first ones listed.
    #[tokio::test]
    async fn list_puts_open_proposals_first_and_filters_before_its_limit() {
        let f = Fixture::new().await;
        let on = |node: &str| {
            let mut p = proposal("triage", None, GRANT);
            p.steps[0].resolved_target = json!({"type": "project", "node": node, "project": "web"});
            p
        };
        let finish = |id: i64| {
            let proposals = f.proposals.clone();
            async move {
                proposals
                    .transition(
                        id,
                        ProposalState::Pending,
                        ProposalState::Expired,
                        Settle::default(),
                    )
                    .await
                    .unwrap();
            }
        };
        // The oldest finished proposal is the only one on `box9`.
        let old = f.proposals.create(on("box9"), 1000).await.unwrap().id;
        finish(old).await;
        let mut last = old;
        for _ in 0..210 {
            last = f.proposals.create(on("box4"), 1000).await.unwrap().id;
            finish(last).await;
        }
        let first_open = f.proposals.create(on("box4"), 1000).await.unwrap().id;
        let second_open = f.proposals.create(on("box4"), 1000).await.unwrap().id;
        let ids = |v: Vec<Proposal>| v.into_iter().map(|p| p.id).collect::<Vec<_>>();
        let first = ids(f
            .proposals
            .list(ProposalFilter {
                limit: Some(50),
                ..Default::default()
            })
            .await
            .unwrap());
        assert_eq!(first.len(), 50);
        // Open ones lead, oldest first; then the finished, newest first.
        assert_eq!(first[..3], [first_open, second_open, last]);
        // A node filter finds the proposal that is past the 200 cap.
        let found = ids(f
            .proposals
            .list(ProposalFilter {
                node: Some("box9".into()),
                limit: Some(5),
                ..Default::default()
            })
            .await
            .unwrap());
        assert_eq!(found, [old]);
        let none = f
            .proposals
            .list(ProposalFilter {
                node: Some("box9".into()),
                project: Some("nope".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(none.is_empty());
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
            .create(proposal("backup", Some("gone"), GRANT), 100)
            .await
            .unwrap()
            .id;
        // Another grant's proposal of the same source and a key the list
        // does not hold is not this grant's to settle.
        let other_grant = f
            .proposals
            .create(proposal("triage", Some("theirs"), OTHER), 100)
            .await
            .unwrap()
            .id;
        let grant = GrantId::parse(GRANT).unwrap();

        let superseded = f
            .proposals
            .supersede_missing(
                &grant,
                "triage",
                &["keep".to_string(), "unknown".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(superseded, [gone, gone_too]);
        assert_eq!(f.state(keep).await, ProposalState::Pending);
        assert_eq!(f.state(gone).await, ProposalState::Superseded);
        assert_eq!(f.state(gone_too).await, ProposalState::Superseded);
        assert_eq!(f.state(keyless).await, ProposalState::Pending);
        assert_eq!(f.state(approved).await, ProposalState::Approved);
        assert_eq!(f.state(other_source).await, ProposalState::Pending);
        assert_eq!(f.state(other_grant).await, ProposalState::Pending);
        // Idempotent.
        assert!(
            f.proposals
                .supersede_missing(&grant, "triage", &["keep".to_string()])
                .await
                .unwrap()
                .is_empty()
        );
        // An empty list supersedes every keyed pending proposal of the source.
        assert_eq!(
            f.proposals
                .supersede_missing(&grant, "triage", &[])
                .await
                .unwrap(),
            [keep]
        );
        assert_eq!(f.state(other_grant).await, ProposalState::Pending);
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

#[cfg(test)]
mod settling_tests;
