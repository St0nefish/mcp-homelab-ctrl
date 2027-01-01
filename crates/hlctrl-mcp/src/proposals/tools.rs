//! The proposal tools a grant calls: `homelab_propose`, which captures each
//! step and stores the proposal, `homelab_proposal_sync` and
//! `homelab_proposal_resolve`, with which a source settles its own pending
//! proposals, and `homelab_proposal_list`, `homelab_proposal_get` and
//! `homelab_proposal_search`, which read the store.
//!
//! # Capture
//!
//! Each step is the call the grant would make, run by the dispatcher
//! ([`super::dispatch`]) as the grant itself in [`ProposalMode::Capture`]:
//! `call_tool` and the tool's handler resolve and authorize its target as
//! for a direct call, and the call stops at its first settle point, before
//! it acts (`crate::approval`'s `capture_settle`), leaving the approval
//! request it would have asked in the sink: its tool, ops, the target it
//! resolved to (what each authorization admitted) and its digest. Only the
//! tools of [`crate::approval::PROPOSABLE`] can be steps.
//!
//! A step is stored only when its call was captured and one of the ops it
//! authorized is one the grant may only propose (`approval: propose`): an op
//! the grant may call directly is called, not proposed. Any step that is
//! refused (out of scope, invalid, not proposable, not propose-only, not
//! captured) refuses the whole proposal, and nothing is stored.
//!
//! # Who reads what
//!
//! A grant reads and searches the proposals its own grant made; an operator
//! reads every proposal. `homelab_propose`, `homelab_proposal_sync` and
//! `homelab_proposal_resolve` act on the calling grant's own proposals only:
//! a grant never settles another grant's, whatever source label it shares. The tools are listed only when `server.yaml` has an enabled
//! `proposals` section and the state directory is configured.

use std::sync::Arc;

use rmcp::schemars;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::dispatch::{self, Outcome};
use super::executor::ProposalEvent;
use super::{
    CreateRules, MAX_LIST, MAX_QUERY_CHARS, MAX_SEARCH, MAX_STEPS, NewProposal, NewStep, Proposal,
    ProposalError, ProposalFilter, ProposalState, ProposalStore,
};
use crate::admin::{chain, invalid_input, state_unavailable};
use crate::approval::{CaptureSink, ProposalMode};
use crate::principal::Principal;
use crate::{HomelabServer, err_json};

/// The op key of `homelab_propose`.
pub const PROPOSE_OP: &str = "proposal.create";
/// The op key of `homelab_proposal_list`.
pub const LIST_OP: &str = "proposal.list";
/// The op key of `homelab_proposal_get`.
pub const READ_OP: &str = "proposal.read";
/// The op key of `homelab_proposal_sync`.
pub const SYNC_OP: &str = "proposal.sync";
/// The op key of `homelab_proposal_resolve`.
pub const RESOLVE_OP: &str = "proposal.resolve";
/// The op key of `homelab_proposal_search`.
pub const SEARCH_OP: &str = "proposal.search";

/// The proposal tools, listed only when proposals are configured.
pub const TOOLS: &[&str] = &[
    "homelab_propose",
    "homelab_proposal_list",
    "homelab_proposal_get",
    "homelab_proposal_sync",
    "homelab_proposal_resolve",
    "homelab_proposal_search",
];

/// Longest rationale, in characters.
pub const MAX_RATIONALE_CHARS: usize = 4000;
/// Largest evidence, as compact JSON, in bytes.
pub const MAX_EVIDENCE_BYTES: usize = 64 * 1024;
/// Largest arguments of one step, as compact JSON, in bytes.
pub const MAX_STEP_ARGS_BYTES: usize = 64 * 1024;
/// Longest dedupe key, in bytes.
pub const MAX_DEDUPE_KEY_LEN: usize = 200;
/// Longest source, in characters (a grant label's limit, so a label is one).
pub const MAX_SOURCE_CHARS: usize = 128;
/// Longest reason a source gives for a resolution, in characters.
pub const MAX_REASON_CHARS: usize = 1000;
/// The most dedupe keys of one `homelab_proposal_sync`.
pub const MAX_SYNC_KEYS: usize = 500;
/// The hits `homelab_proposal_search` returns by default.
pub const DEFAULT_SEARCH: u32 = 10;
/// The highest priority.
pub const MAX_PRIORITY: i64 = 100;
/// The proposals `homelab_proposal_list` returns by default.
pub const DEFAULT_LIST: u32 = 50;

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/// Why the owner should approve: 1 to [`MAX_RATIONALE_CHARS`] characters, no
/// control character other than a newline or a tab. Kept as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rationale(String);

impl Rationale {
    pub fn parse(value: &str) -> Result<Self, String> {
        let n = value.chars().count();
        if n == 0 || n > MAX_RATIONALE_CHARS {
            return Err(format!(
                "rationale must be 1 to {MAX_RATIONALE_CHARS} characters, got {n}"
            ));
        }
        if value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(
                "rationale must contain no control character other than a newline or a tab"
                    .to_string(),
            );
        }
        Ok(Self(value.to_string()))
    }
}

/// What makes two proposals of one source the same: 1 to
/// [`MAX_DEDUPE_KEY_LEN`] bytes of `[A-Za-z0-9._:/@=+-]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupeKey(String);

impl DedupeKey {
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.is_empty() || value.len() > MAX_DEDUPE_KEY_LEN {
            return Err(format!(
                "dedupe_key must be 1 to {MAX_DEDUPE_KEY_LEN} bytes, got {}",
                value.len()
            ));
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/@=+-".contains(&b))
        {
            return Err(format!(
                "dedupe_key {value:?} may hold only letters, digits and . _ : / @ = + -"
            ));
        }
        Ok(Self(value.to_string()))
    }
}

/// Why a condition cleared: 1 to [`MAX_REASON_CHARS`] characters, no control
/// character other than a newline or a tab. Kept as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason(String);

impl Reason {
    pub fn parse(value: &str) -> Result<Self, String> {
        let n = value.chars().count();
        if n == 0 || n > MAX_REASON_CHARS {
            return Err(format!(
                "reason must be 1 to {MAX_REASON_CHARS} characters, got {n}"
            ));
        }
        if value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(
                "reason must contain no control character other than a newline or a tab"
                    .to_string(),
            );
        }
        Ok(Self(value.to_string()))
    }
}

/// The stream of proposals one is part of: 1 to [`MAX_SOURCE_CHARS`]
/// characters, no control character, no leading or trailing whitespace (a
/// grant label's rules, so the default, the grant's label, is one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source(String);

impl Source {
    pub fn parse(value: &str) -> Result<Self, String> {
        let n = value.chars().count();
        if n == 0 || n > MAX_SOURCE_CHARS {
            return Err(format!(
                "source must be 1 to {MAX_SOURCE_CHARS} characters, got {n}"
            ));
        }
        if value.chars().any(char::is_control) {
            return Err("source must contain no control character".to_string());
        }
        if value.trim() != value {
            return Err("source must have no leading or trailing whitespace".to_string());
        }
        Ok(Self(value.to_string()))
    }
}

/// `v` as compact JSON, refused past `max` bytes.
fn bounded_json(what: &str, v: &Value, max: usize) -> Result<(), String> {
    let n = v.to_string().len();
    if n > max {
        return Err(format!(
            "{what} must be at most {max} bytes of JSON, got {n}"
        ));
    }
    Ok(())
}

/// A priority: 0 to [`MAX_PRIORITY`], higher more urgent.
fn priority(p: i64) -> Result<i64, String> {
    if (0..=MAX_PRIORITY).contains(&p) {
        Ok(p)
    } else {
        Err(format!("priority must be 0 to {MAX_PRIORITY}, got {p}"))
    }
}

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

/// One step: the call the grant would make.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposeStepParams {
    /// The tool to call: one of homelab_compose, homelab_compose_remove,
    /// homelab_compose_run, homelab_job_start, homelab_job_remove,
    /// homelab_docker_exec, homelab_docker_copy_in, homelab_k3s_apply,
    /// homelab_k3s_scale, homelab_k3s_remove, homelab_k3s_exec, homelab_k3s_copy_in, homelab_k3s_pull, homelab_k3s_create, homelab_k3s_build,
    /// homelab_k3s_job_start, homelab_k3s_job_remove.
    pub tool: String,
    /// The tool's arguments, exactly as for a direct call (with its
    /// `reason`), at most 65536 bytes of JSON.
    #[serde(default)]
    pub args: Map<String, Value>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposeParams {
    /// The calls to run, in order, once the owner approves: 1 to 16.
    pub steps: Vec<ProposeStepParams>,
    /// Why the owner should approve: 1-4000 characters.
    pub rationale: String,
    /// 0 (lowest) to 100 (most urgent).
    pub priority: i64,
    /// What the rationale rests on (alert payloads, log excerpts), any JSON
    /// of at most 65536 bytes.
    #[serde(default)]
    pub evidence: Option<Value>,
    /// What makes this the same proposal as an earlier pending one of the
    /// same source (e.g. host/project/service/rule): 1-200 characters of
    /// letters, digits and . _ : / @ = + -.
    #[serde(default)]
    pub dedupe_key: Option<String>,
    /// The stream of proposals this one is part of; the grant's label when
    /// omitted.
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposalListParams {
    /// Only this source's proposals.
    #[serde(default)]
    pub source: Option<String>,
    /// Only proposals in this state: pending, approved, executing, done,
    /// failed, denied, expired, superseded, resolved or interrupted.
    #[serde(default)]
    pub state: Option<String>,
    /// Only proposals with this dedupe key.
    #[serde(default)]
    pub dedupe_key: Option<String>,
    /// Only proposals a step of which resolved to this node.
    #[serde(default)]
    pub node: Option<String>,
    /// Only proposals a step of which resolved to this compose project.
    #[serde(default)]
    pub project: Option<String>,
    /// At most this many, 1-200 (default 50).
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposalGetParams {
    /// The proposal's id, as homelab_propose returned it.
    pub id: i64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposalSyncParams {
    /// The stream of proposals the list is of; the grant's label when
    /// omitted.
    #[serde(default)]
    pub source: Option<String>,
    /// The dedupe keys still open at the source, 0 to 500 (each as for
    /// homelab_propose). This grant's pending proposals of the source whose
    /// key is not listed are superseded.
    pub keys: Vec<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposalResolveParams {
    /// The stream of proposals the condition belonged to; the grant's label
    /// when omitted.
    #[serde(default)]
    pub source: Option<String>,
    /// The dedupe key of the proposal whose condition cleared.
    pub dedupe_key: String,
    /// Why the condition is gone: 1-1000 characters.
    pub reason: String,
    /// What shows it (a resolved alert payload), any JSON of at most 65536
    /// bytes.
    #[serde(default)]
    pub evidence: Option<Value>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposalSearchParams {
    /// What to look for, as words: at most 500 characters, the first 16
    /// words (letters and digits) are searched, any of which may match.
    /// Search syntax has no meaning in it.
    pub query: String,
    /// At most this many hits, 1-50 (default 10).
    #[serde(default)]
    pub limit: Option<u32>,
}

// ---------------------------------------------------------------------------
// Errors, as the tools answer them
// ---------------------------------------------------------------------------

fn not_a_grant(tool: &str) -> Value {
    json!({
        "error": "not_a_grant",
        "message": format!(
            "{tool} proposes on the caller's own grant; only a grant token on /mcp/grant can \
             call it"
        ),
    })
}

fn proposals_unavailable() -> Value {
    json!({
        "error": "proposals_unavailable",
        "message": "proposals are not enabled on this server (server.yaml `proposals`)",
    })
}

/// The envelope of a proposal store failure; the edge where a
/// [`ProposalError`] becomes text.
pub(crate) fn proposal_err_json(e: &ProposalError) -> Value {
    match e {
        ProposalError::RateLimited { cap, retry_after } => json!({
            "error": "proposal_rate_limited",
            "message": format!(
                "this grant has made {cap} proposals in the last hour, its cap; retry in \
                 {retry_after}s or add to a pending proposal with its dedupe_key"
            ),
            "cap": cap,
            "retry_after": retry_after,
        }),
        ProposalError::DeniedRecently {
            id,
            deny_reason,
            decided_at,
        } => json!({
            "error": "denied_recently",
            "message": format!(
                "the owner denied proposal {id}, for the same steps with this source and \
                 dedupe_key, at {decided_at}, and its cool-off (proposals.deny_cooloff) is not \
                 over; propose something different, or nothing"
            ),
            "proposal_id": id,
            "deny_reason": deny_reason,
            "decided_at": decided_at.to_string(),
        }),
        ProposalError::BadQuery(_) => json!({
            "error": "invalid_input",
            "message": e.to_string(),
        }),
        ProposalError::KeyHeld { .. } => json!({
            "error": "proposal_key_held",
            "message": "a pending proposal with this source and dedupe_key was made by another \
                        grant; use another source or dedupe_key",
        }),
        ProposalError::NoSteps | ProposalError::TooManySteps { .. } => json!({
            "error": "invalid_input",
            "message": e.to_string(),
        }),
        _ => json!({
            "error": "state_store_failed",
            "message": chain(e),
        }),
    }
}

/// Step `idx` (`tool`) refused the whole proposal: `reason` is a code, and
/// `cause` the step's own answer when it had one. Nothing was stored.
fn step_refused(
    idx: usize,
    tool: &str,
    reason: &'static str,
    message: impl std::fmt::Display,
    cause: Option<Value>,
) -> Value {
    json!({
        "error": "proposal_step_refused",
        "message": format!("step {idx} ({tool}): {message}; nothing was stored"),
        "data": {"step": idx, "tool": tool, "reason": reason, "cause": cause},
    })
}

// ---------------------------------------------------------------------------
// The tools
// ---------------------------------------------------------------------------

impl HomelabServer {
    /// The proposal store; `None` without a state directory.
    pub(crate) fn proposal_store(&self) -> Option<ProposalStore> {
        self.store
            .as_ref()
            .map(|s| ProposalStore::new(Arc::clone(s)).with_index(self.proposal_index.clone()))
    }

    /// Whether proposals are on: an enabled `proposals` section and a state
    /// directory to keep them in.
    pub(crate) fn proposals_enabled(&self) -> bool {
        self.store.is_some() && self.policy.current().proposals().is_some_and(|p| p.enabled)
    }

    /// `proposals_unavailable` unless `server.yaml` enables proposals.
    fn require_proposals(&self) -> Result<(), Value> {
        self.policy
            .current()
            .proposals()
            .is_some_and(|c| c.enabled)
            .then_some(())
            .ok_or_else(proposals_unavailable)
    }

    /// `homelab_propose`.
    pub(crate) async fn propose(&self, p: ProposeParams) -> Result<Value, Value> {
        let caller = Self::caller().map_err(|e| err_json(&e))?;
        let Principal::Grant(grant) = &caller else {
            return Err(not_a_grant("homelab_propose"));
        };
        self.global(&caller, PROPOSE_OP).map_err(|e| err_json(&e))?;
        let policy = self.policy.current();
        let cfg = policy
            .proposals()
            .filter(|c| c.enabled)
            .ok_or_else(proposals_unavailable)?;
        let store = self.proposal_store().ok_or_else(state_unavailable)?;
        // Every value first: a bad one costs no capture.
        let rationale = Rationale::parse(&p.rationale).map_err(invalid_input)?;
        let priority = priority(p.priority).map_err(invalid_input)?;
        if let Some(ev) = &p.evidence {
            bounded_json("evidence", ev, MAX_EVIDENCE_BYTES).map_err(invalid_input)?;
        }
        let dedupe_key = p
            .dedupe_key
            .as_deref()
            .map(DedupeKey::parse)
            .transpose()
            .map_err(invalid_input)?;
        let source = Source::parse(p.source.as_deref().unwrap_or(grant.label.as_str()))
            .map_err(invalid_input)?;
        if p.steps.is_empty() || p.steps.len() > MAX_STEPS {
            return Err(invalid_input(format!(
                "a proposal holds 1 to {MAX_STEPS} steps, got {}",
                p.steps.len()
            )));
        }
        for (idx, s) in p.steps.iter().enumerate() {
            if !crate::approval::proposable(&s.tool) {
                return Err(step_refused(
                    idx,
                    &s.tool,
                    "not_proposable",
                    format!(
                        "this tool cannot be proposed (a proposal step is one of: {}); call it \
                         directly",
                        crate::approval::PROPOSABLE.join(", ")
                    ),
                    None,
                ));
            }
            // A preflight changes nothing and settles nowhere: there is no
            // call to propose.
            if s.args.get("preflight") == Some(&Value::Bool(true)) {
                return Err(step_refused(
                    idx,
                    &s.tool,
                    "not_proposable",
                    "a preflight changes nothing; call it directly",
                    None,
                ));
            }
            bounded_json(
                "a step's args",
                &Value::Object(s.args.clone()),
                MAX_STEP_ARGS_BYTES,
            )
            .map_err(|m| step_refused(idx, &s.tool, "invalid_args", m, None))?;
        }
        let mut steps = Vec::with_capacity(p.steps.len());
        for (idx, s) in p.steps.iter().enumerate() {
            steps.push(self.capture_step(&caller, idx, s).await?);
        }
        let created = store
            .create(
                NewProposal {
                    source: source.0,
                    dedupe_key: dedupe_key.map(|k| k.0),
                    grant_id: grant.id.clone(),
                    proposer: caller.audit_name(),
                    rationale: rationale.0,
                    evidence: p.evidence,
                    priority,
                    steps,
                },
                CreateRules {
                    rate_cap: cfg.rate_cap,
                    deny_cooloff: cfg.deny_cooloff.duration(),
                    flap_window: cfg.flap_window.duration(),
                },
            )
            .await
            .map_err(|e| proposal_err_json(&e))?;
        if !created.deduplicated {
            let event = if created.reopened {
                ProposalEvent::Reopened
            } else {
                ProposalEvent::Created
            };
            match store.get(created.id).await {
                Ok(Some(p)) => self.proposal_events.notify(event, &p),
                Ok(None) => {}
                Err(e) => tracing::warn!(id = created.id, error = %e,
                    "cannot read a new proposal to report it"),
            }
        }
        Ok(json!({
            "proposal_id": created.id,
            "state": ProposalState::Pending,
            "deduped": created.deduplicated,
            "steps_changed": created.steps_changed,
            "reopened": created.reopened,
        }))
    }

    /// Capture step `idx` as `caller` ([the module doc](self#capture)).
    async fn capture_step(
        &self,
        caller: &Principal,
        idx: usize,
        s: &ProposeStepParams,
    ) -> Result<NewStep, Value> {
        let sink = Arc::new(CaptureSink::default());
        let out = dispatch::dispatch(
            self,
            caller.clone(),
            &s.tool,
            s.args.clone(),
            ProposalMode::Capture(Arc::clone(&sink)),
        )
        .await
        .map_err(|e| step_refused(idx, &s.tool, "dispatch_failed", e, None))?;
        let Some(req) = sink.request() else {
            return Err(match out {
                Outcome::Rejected { error } => step_refused(
                    idx,
                    &s.tool,
                    "rejected",
                    "the call was refused before its tool ran",
                    Some(error),
                ),
                Outcome::Answered { body, is_error } => {
                    if !is_error && body.get("error").is_none() {
                        // A proposable tool settles before it acts: one that
                        // answered without reaching that point is a defect.
                        tracing::error!(
                            tool = %s.tool,
                            "a captured proposal step answered without reaching its approval \
                             point"
                        );
                    }
                    step_refused(idx, &s.tool, "refused", "the call was refused", Some(body))
                }
            });
        };
        let stopped = matches!(&out, Outcome::Answered { body, .. }
            if body.get("error").and_then(Value::as_str) == Some("proposal_captured"));
        if !stopped {
            tracing::error!(
                tool = %s.tool,
                answer = ?out,
                "a captured proposal step did not stop at its approval point"
            );
            return Err(step_refused(
                idx,
                &s.tool,
                "capture_failed",
                "the call did not stop where it was captured",
                None,
            ));
        }
        if !sink.proposed() {
            return Err(step_refused(
                idx,
                &s.tool,
                "not_propose_only",
                "the grant may make this call itself: a proposal is for an op the grant may \
                 only propose (approval: propose); call the tool directly",
                None,
            ));
        }
        Ok(NewStep {
            tool: s.tool.clone(),
            args: Value::Object(s.args.clone()),
            digest: req.digest(),
            resolved_target: Value::Object(req.target),
        })
    }

    /// The proposals `caller` may read, by `filter`: a grant's own, an
    /// operator's every one.
    async fn readable(
        &self,
        caller: &Principal,
        mut filter: ProposalFilter,
    ) -> Result<Vec<Proposal>, Value> {
        if let Principal::Grant(g) = caller {
            filter.grant_id = Some(g.id.clone());
        }
        let store = self.proposal_store().ok_or_else(state_unavailable)?;
        store.list(filter).await.map_err(|e| proposal_err_json(&e))
    }

    /// `homelab_proposal_list`.
    pub(crate) async fn proposal_list(&self, p: ProposalListParams) -> Result<Value, Value> {
        let caller = Self::caller().map_err(|e| err_json(&e))?;
        self.global(&caller, LIST_OP).map_err(|e| err_json(&e))?;
        self.require_proposals()?;
        let state = p
            .state
            .as_deref()
            .map(|s| {
                ProposalState::parse(s).ok_or_else(|| {
                    invalid_input(format!(
                        "state {s:?} is not one of {}",
                        ProposalState::ALL.map(ProposalState::as_str).join(", ")
                    ))
                })
            })
            .transpose()?;
        let limit = p.limit.unwrap_or(DEFAULT_LIST);
        if !(1..=MAX_LIST).contains(&limit) {
            return Err(invalid_input(format!(
                "limit must be 1 to {MAX_LIST}, got {limit}"
            )));
        }
        let found = self
            .readable(
                &caller,
                ProposalFilter {
                    source: p.source,
                    state,
                    dedupe_key: p.dedupe_key,
                    grant_id: None,
                    node: p.node,
                    project: p.project,
                    limit: Some(limit),
                },
            )
            .await?;
        Ok(json!({"count": found.len(), "proposals": found}))
    }

    /// `homelab_proposal_get`.
    pub(crate) async fn proposal_get(&self, p: ProposalGetParams) -> Result<Value, Value> {
        let caller = Self::caller().map_err(|e| err_json(&e))?;
        self.global(&caller, READ_OP).map_err(|e| err_json(&e))?;
        self.require_proposals()?;
        let store = self.proposal_store().ok_or_else(state_unavailable)?;
        let found = store
            .get(p.id)
            .await
            .map_err(|e| proposal_err_json(&e))?
            .filter(|prop| match &caller {
                Principal::Grant(g) => prop.grant_id == g.id.as_str(),
                Principal::Operator { .. } => true,
            });
        // Another grant's proposal is not this grant's to know of.
        let prop = found.ok_or_else(|| {
            err_json(&hlctrl_core::HlError::not_found(format!(
                "no proposal {} of this caller",
                p.id
            )))
        })?;
        Ok(json!({"proposal": prop}))
    }

    /// The calling grant, the proposal store and the source named (the
    /// grant's label by default) of a tool that settles the grant's own
    /// proposals.
    fn own_proposals(
        &self,
        tool: &str,
        op: &'static str,
        source: Option<&str>,
    ) -> Result<(Arc<crate::grants::Grant>, ProposalStore, Source), Value> {
        let caller = Self::caller().map_err(|e| err_json(&e))?;
        let Principal::Grant(grant) = &caller else {
            return Err(not_a_grant(tool));
        };
        self.global(&caller, op).map_err(|e| err_json(&e))?;
        self.require_proposals()?;
        let store = self.proposal_store().ok_or_else(state_unavailable)?;
        let source =
            Source::parse(source.unwrap_or(grant.label.as_str())).map_err(invalid_input)?;
        Ok((Arc::clone(grant), store, source))
    }

    /// `homelab_proposal_sync`.
    pub(crate) async fn proposal_sync(&self, p: ProposalSyncParams) -> Result<Value, Value> {
        let (grant, store, source) =
            self.own_proposals("homelab_proposal_sync", SYNC_OP, p.source.as_deref())?;
        if p.keys.len() > MAX_SYNC_KEYS {
            return Err(invalid_input(format!(
                "keys lists at most {MAX_SYNC_KEYS} dedupe keys, got {}",
                p.keys.len()
            )));
        }
        let keys = p
            .keys
            .iter()
            .map(|k| DedupeKey::parse(k).map(|k| k.0))
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid_input)?;
        let superseded = store
            .supersede_missing(&grant.id, &source.0, &keys)
            .await
            .map_err(|e| proposal_err_json(&e))?;
        Ok(json!({"superseded": superseded}))
    }

    /// `homelab_proposal_resolve`.
    pub(crate) async fn proposal_resolve(&self, p: ProposalResolveParams) -> Result<Value, Value> {
        let (grant, store, source) =
            self.own_proposals("homelab_proposal_resolve", RESOLVE_OP, p.source.as_deref())?;
        let key = DedupeKey::parse(&p.dedupe_key).map_err(invalid_input)?;
        let reason = Reason::parse(&p.reason).map_err(invalid_input)?;
        if let Some(ev) = &p.evidence {
            bounded_json("evidence", ev, MAX_EVIDENCE_BYTES).map_err(invalid_input)?;
        }
        let out = store
            .resolve(&grant.id, &source.0, &key.0, &reason.0, p.evidence)
            .await
            .map_err(|e| proposal_err_json(&e))?;
        for id in &out.resolved {
            match store.get(*id).await {
                Ok(Some(p)) => self.proposal_events.notify(ProposalEvent::Resolved, &p),
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(id, error = %e, "cannot read a resolved proposal to report it")
                }
            }
        }
        Ok(json!({"resolved": out.resolved, "running": out.running}))
    }

    /// `homelab_proposal_search`.
    pub(crate) async fn proposal_search(&self, p: ProposalSearchParams) -> Result<Value, Value> {
        let caller = Self::caller().map_err(|e| err_json(&e))?;
        let auth = self.global(&caller, SEARCH_OP).map_err(|e| err_json(&e))?;
        self.require_proposals()?;
        let limit = p.limit.unwrap_or(DEFAULT_SEARCH);
        if !(1..=MAX_SEARCH).contains(&limit) {
            return Err(invalid_input(format!(
                "limit must be 1 to {MAX_SEARCH}, got {limit}"
            )));
        }
        let n = p.query.chars().count();
        if n > MAX_QUERY_CHARS {
            return Err(invalid_input(format!(
                "query must be at most {MAX_QUERY_CHARS} characters, got {n}"
            )));
        }
        // Only the query's words reach either backend, never its syntax.
        let words = super::query_words(&p.query).map_err(|e| proposal_err_json(&e))?;
        let store = self.proposal_store().ok_or_else(state_unavailable)?;
        // A grant searches the proposals of its own grant, as it lists them.
        let scope = match &caller {
            Principal::Grant(g) => Some(g.id.clone()),
            Principal::Operator { .. } => None,
        };
        // Without the index this server writes no documents to `proposals/`,
        // so the wiki has none of this server's to rank: the local index
        // answers, and the wiki is not asked.
        let ranked = if self.proposal_index.is_none() && self.wiki_configured() {
            Err(index_off())
        } else {
            Ok(self
                .proposal_wiki_rank(&auth, &words.join(" "), WIKI_CHUNKS)
                .await)
        };
        let degraded = match ranked {
            Err(notice) => notice,
            Ok(ranked) => match ranked {
                Some(Ok(ranked)) => {
                    // The wiki ranks; the store answers. A hit is resolved by
                    // the id in its path against the local rows (scoped to the
                    // caller, final proposals only), so nothing of the document
                    // is returned and a document with no row is dropped.
                    let ids: Vec<(i64, f64)> = ranked
                        .iter()
                        .filter_map(|h| {
                            hlctrl_core::proposal_index::parse_id(&h.path).map(|id| (id, h.score))
                        })
                        .collect();
                    let mut hits = store
                        .hits_by_ids(ids, scope.as_ref(), limit)
                        .await
                        .map_err(|e| proposal_err_json(&e))?;
                    let wiki_hits = hits.len();
                    // Short of `limit`, the wiki may have missed some of the
                    // caller's proposals: other grants' documents filled the
                    // chunks it ranks, or a document is not written yet. The
                    // local index fills the rest, behind the wiki's hits. The
                    // wiki has answered, so a failure of the fill-in does not
                    // cost its hits: they are returned alone.
                    if wiki_hits < limit as usize {
                        match store.search(&p.query, scope.as_ref(), limit).await {
                            Ok(local) => merge_hits(&mut hits, local, limit as usize),
                            Err(e) => tracing::warn!(
                                error = %e,
                                "proposal search: the local fill-in failed, answering with the \
                                 wiki's hits alone"
                            ),
                        }
                    }
                    let source = if hits.len() > wiki_hits {
                        "wiki+local"
                    } else {
                        "wiki"
                    };
                    return Ok(json!({
                        "count": hits.len(),
                        "hits": hits,
                        "source": source,
                        "wiki_hits": wiki_hits,
                    }));
                }
                Some(Err(e)) => {
                    tracing::warn!(
                        error = %e,
                        "proposal search: wiki failed, answering from the local index"
                    );
                    wiki_degraded(Some(&e))
                }
                None => wiki_degraded(None),
            },
        };
        let hits = store
            .search(&p.query, scope.as_ref(), limit)
            .await
            .map_err(|e| proposal_err_json(&e))?;
        Ok(json!({
            "count": hits.len(),
            "hits": hits,
            "source": "local",
            "degraded": degraded,
        }))
    }
}

/// Append to `hits` (the wiki's, best first) the hits of `local` (the local
/// index's, best first) whose proposal is not among them, up to `limit` in
/// all, and number the appended ones' `rank` after the wiki's. A local hit
/// keeps its own `score`, which is not on the wiki's scale.
fn merge_hits(hits: &mut Vec<super::SearchHit>, local: Vec<super::SearchHit>, limit: usize) {
    let seen: std::collections::BTreeSet<i64> = hits.iter().map(|h| h.id).collect();
    for mut h in local {
        if hits.len() >= limit {
            break;
        }
        if seen.contains(&h.id) {
            continue;
        }
        h.rank = u32::try_from(hits.len() + 1).unwrap_or(u32::MAX);
        hits.push(h);
    }
}

/// The chunks the wiki is asked for: its maximum, since a grant's own
/// proposals may be a small share of every grant's documents, and several
/// chunks of one document collapse into one hit.
const WIKI_CHUNKS: usize = 100;

/// The `degraded` notice of a search the local index answered: why the wiki
/// did not (`None`: no wiki is configured). The reason is a fixed code and
/// the message fixed text, never the wiki's own: `not_configured`,
/// `unreachable`, `embedding_unavailable`, `server` as the changelog search
/// names them, and `wiki_error` for any other failure; [`index_off`] is the
/// notice of a wiki this server writes no documents for (a refused token or
/// query, an unreadable answer: the configuration's to fix).
fn wiki_degraded(e: Option<&hlctrl_core::HlError>) -> Value {
    let (reason, why) = degraded_reason(e);
    degraded_notice(reason, why)
}

/// The `degraded` notice of a search with a wiki configured but the index
/// off (the server started without a state clone, so it writes no
/// documents for the wiki to rank).
fn index_off() -> Value {
    degraded_notice(
        "index_off",
        "the proposal index is off (the server started without a state clone), so the wiki \
         holds no proposals of this server",
    )
}

fn degraded_notice(reason: &str, why: &str) -> Value {
    json!({
        "mode": "local",
        "reason": reason,
        "message": format!(
            "{why}; these hits are the controller's own keyword index of finished proposals, \
             not ranked by meaning"
        ),
    })
}

fn degraded_reason(e: Option<&hlctrl_core::HlError>) -> (&'static str, &'static str) {
    use hlctrl_core::types::DegradedReason;
    match e {
        None => (
            "not_configured",
            "no wiki is configured (HOMELAB_MCP_WIKI_URL and HOMELAB_MCP_WIKI_TOKEN)",
        ),
        Some(e) => match hlctrl_core::changelog::search::degrade_reason(e) {
            Some(DegradedReason::Unreachable) => ("unreachable", "the wiki did not answer"),
            Some(DegradedReason::EmbeddingUnavailable) => (
                "embedding_unavailable",
                "the wiki could not embed the query",
            ),
            Some(DegradedReason::Server) => ("server", "the wiki failed"),
            Some(DegradedReason::NotConfigured) => ("not_configured", "no wiki is configured"),
            None => (
                "wiki_error",
                "the wiki refused the search or answered something unreadable",
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proposals::names;

    #[test]
    fn values_are_bounded_and_refused_not_cleaned() {
        Rationale::parse("restart plex:\n\tit stopped answering").unwrap();
        Rationale::parse(&"é".repeat(MAX_RATIONALE_CHARS)).unwrap();
        for bad in [
            String::new(),
            "x".repeat(MAX_RATIONALE_CHARS + 1),
            "cr\r".into(),
            "esc\u{1b}[31m".into(),
            "nul\0".into(),
        ] {
            assert!(Rationale::parse(&bad).is_err(), "{bad:?}");
        }
        for ok in ["box4/plex/plex/unhealthy", "a", "k=v+1@x:y-z.w_"] {
            DedupeKey::parse(ok).unwrap();
        }
        for bad in [
            "",
            "has space",
            "star*",
            "q?",
            "nl\n",
            "ü",
            &"a".repeat(MAX_DEDUPE_KEY_LEN + 1),
        ] {
            assert!(DedupeKey::parse(bad).is_err(), "{bad:?}");
        }
        Source::parse("courier alerts").unwrap();
        for bad in [
            "",
            " lead",
            "trail ",
            "tab\tin",
            &"s".repeat(MAX_SOURCE_CHARS + 1),
        ] {
            assert!(Source::parse(bad).is_err(), "{bad:?}");
        }
        assert!(priority(0).is_ok() && priority(MAX_PRIORITY).is_ok());
        assert!(priority(-1).is_err() && priority(MAX_PRIORITY + 1).is_err());
        assert!(
            bounded_json(
                "e",
                &json!("x".repeat(MAX_EVIDENCE_BYTES)),
                MAX_EVIDENCE_BYTES
            )
            .is_err()
        );
        assert!(bounded_json("e", &json!({"a": 1}), MAX_EVIDENCE_BYTES).is_ok());
    }

    #[test]
    fn a_target_names_a_node_at_its_top_or_in_its_targets() {
        let one = json!({"type": "project", "node": "box4", "project": "plex"});
        assert!(names(&one, "node", "box4"));
        assert!(names(&one, "project", "plex"));
        assert!(!names(&one, "node", "box5"));
        let merged = json!({"node": "box4", "project": ["a", "b"]});
        assert!(names(&merged, "project", "b"));
        let many = json!({"targets": [{"node": "x"}, {"node": "y"}]});
        assert!(names(&many, "node", "y"));
        assert!(!names(&many, "node", "z"));
    }

    #[test]
    fn store_errors_answer_with_their_own_codes() {
        let rl = proposal_err_json(&ProposalError::RateLimited {
            cap: 3,
            retry_after: 10,
        });
        assert_eq!(rl["error"], "proposal_rate_limited");
        assert_eq!(rl["retry_after"], 10);
        let held = proposal_err_json(&ProposalError::KeyHeld { id: 7 });
        assert_eq!(held["error"], "proposal_key_held");
        // The other grant's proposal id is not told.
        assert!(!held.to_string().contains('7'), "{held}");
    }
}
