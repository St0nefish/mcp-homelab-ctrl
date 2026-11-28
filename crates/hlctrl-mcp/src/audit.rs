//! The audit log: one row per tool call, for every principal, and one per
//! forge request a sandbox's sidecar reports.
//!
//! A tool call is recorded by the server's `call_tool`, the one place a call
//! reaches a tool, after the tool has run (or was refused before running).
//! What the call acted on is learnt from the tool itself: every
//! authorization decision (`HomelabServer::authorize`) is [noted](note)
//! against the call being served, and [`collect`] hands the notes back to
//! `call_tool`, which turns them into the row ([`AuditRecord::for_call`]).
//!
//! A row that cannot be written does not fail the call it records: the call
//! has already happened. The failure is logged at `error` (message `audit log
//! write failed`) with `failures_total`, the running count of rows lost since
//! startup, so a log alert on that message is the way to notice a broken
//! audit log.
//!
//! `POST /mcp/grant/sandbox-agent/log` ([`ingest_forge_log`]), beneath the
//! grant route, takes a sidecar's forge-request log lines and stores one row
//! per line under the presenting grant.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use rusqlite::{Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::error;

use crate::principal::Principal;
use crate::store::{Store, StoreError};

/// Path of the sidecar's forge-request log endpoint: `sandbox-agent/log`
/// beneath the grant route ([`crate::principal::GRANT_PATH`]), where the
/// agent-sandbox sidecar joins it onto its controller URL.
pub const FORGE_LOG_PATH: &str = "/mcp/grant/sandbox-agent/log";
/// Largest forge-log request body accepted, in bytes.
pub const FORGE_LOG_MAX_BODY: usize = 64 * 1024;
/// Most lines one forge-log request may carry.
pub const FORGE_LOG_MAX_LINES: usize = 200;
/// The `tool` column of a forge-request row.
pub const FORGE_LOG_TOOL: &str = "sandbox-agent/log";

/// Page size of [`AuditLog::list`] when the caller names none.
pub const DEFAULT_PAGE: u32 = 100;
/// Largest page [`AuditLog::list`] returns.
pub const MAX_PAGE: u32 = 500;

/// Audit rows that could not be written since the process started.
static WRITE_FAILURES: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Decisions noted during a call
// ---------------------------------------------------------------------------

/// One authorization decision taken while serving a call: the op, what it
/// was decided on, and the answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Noted {
    pub op: String,
    pub target: Value,
    pub outcome: Outcome,
}

/// The answer of one [`Noted`] decision.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Let through.
    Allowed,
    /// Refused; `reason` is the real one (the grant saw only the uniform
    /// refusal).
    Denied { reason: String },
    /// A list decided per item: `shown` items let through, `filtered`
    /// dropped.
    Listed { shown: usize, filtered: usize },
    /// The call was let through and its tool then refused the content it
    /// would deploy (`bind_denied`, or `denied` rule `standards`): `reason`
    /// names the refusal and its rules. Not an authorization decision: it
    /// concerns no op or target of its own ([`note_answer`]).
    ContentRefused { reason: String },
}

/// Add to `notes` what the call's `answer` (its tool output) says beyond
/// the authorization decisions: a content refusal
/// ([`hlctrl_core::consulted::refusal_reason`]: `bind_denied: <rule>, ...`
/// or `denied: standards:<rule>, ...`) becomes an [`Outcome::ContentRefused`]
/// note. `call_tool` calls it once the tool has answered.
pub fn note_answer(notes: &mut Vec<Noted>, answer: &Value) {
    if let Some(reason) = hlctrl_core::consulted::refusal_reason(answer) {
        notes.push(Noted {
            op: String::new(),
            target: Value::Null,
            outcome: Outcome::ContentRefused { reason },
        });
    }
}

tokio::task_local! {
    static NOTES: Mutex<Vec<Noted>>;
}

fn push(op: &str, target: Value, outcome: Outcome) {
    let _ = NOTES.try_with(|notes| {
        notes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(Noted {
                op: op.to_string(),
                target,
                outcome,
            });
    });
}

/// Note an allowed decision against the call being served; nothing outside
/// [`collect`].
pub fn note_allowed(op: &str, target: Value) {
    push(op, target, Outcome::Allowed);
}

/// Note a refusal, with its real reason and what it concerned.
pub fn note_denied(op: &str, target: Value, reason: impl Into<String>) {
    push(
        op,
        target,
        Outcome::Denied {
            reason: reason.into(),
        },
    );
}

/// Note a per-item list decision: how many items were shown and how many
/// filtered, `target` describing what was listed.
pub fn note_listed(op: &str, target: Value, shown: usize, filtered: usize) {
    push(op, target, Outcome::Listed { shown, filtered });
}

/// Run `fut`, returning its output and every decision [noted](note) inside.
pub async fn collect<F: std::future::Future>(fut: F) -> (F::Output, Vec<Noted>) {
    NOTES
        .scope(Mutex::new(Vec::new()), async {
            let out = fut.await;
            let notes = NOTES.with(|notes| {
                std::mem::take(&mut *notes.lock().unwrap_or_else(|p| p.into_inner()))
            });
            (out, notes)
        })
        .await
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

/// Whether the recorded call was let through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
}

impl AuditDecision {
    fn as_str(self) -> &'static str {
        match self {
            AuditDecision::Allow => "allow",
            AuditDecision::Deny => "deny",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(AuditDecision::Allow),
            "deny" => Some(AuditDecision::Deny),
            _ => None,
        }
    }
}

/// Which kind of principal a row is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Operator,
    Grant,
    /// The server itself, acting on a state-repo push or on its own
    /// reconcile ([`AuditRecord::system`]); no caller is behind the row.
    System,
}

impl PrincipalKind {
    fn as_str(self) -> &'static str {
        match self {
            PrincipalKind::Operator => "operator",
            PrincipalKind::Grant => "grant",
            PrincipalKind::System => "system",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "operator" => Some(PrincipalKind::Operator),
            "grant" => Some(PrincipalKind::Grant),
            "system" => Some(PrincipalKind::System),
            _ => None,
        }
    }
}

/// The `principal` of a [`PrincipalKind::System`] row.
pub const SYSTEM_PRINCIPAL: &str = "system";

/// The `tool` of a system row recording a config-repo push applied by the
/// webhook.
pub const CONFIG_APPLY_TOOL: &str = "config/apply";
/// The `tool` of a system row recording a node policy reconcile.
pub const CONFIG_RECONCILE_TOOL: &str = "config/reconcile";
/// The `tool` of a system row recording a pull of the state clone (a
/// state-repo push, or startup); it applies nothing.
pub const STATE_PULL_TOOL: &str = "state/pull";
/// The `tool` of a system row recording the startup update of a node's
/// helper to this server's version.
pub const HELPER_UPDATE_TOOL: &str = "helper/update";

/// One audit row, as written.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditRecord {
    pub at: Timestamp,
    pub principal_kind: PrincipalKind,
    /// [`Principal::audit_name`].
    pub principal: String,
    /// The OAuth client the caller's access token was issued to
    /// ([`Principal::client_id`]); `None` for any other principal.
    pub client_id: Option<String>,
    /// The grant's id, for a grant principal.
    pub grant_id: Option<String>,
    pub tool: String,
    /// The op keys concerned, comma-separated.
    pub op: Option<String>,
    /// What the call resolved to (an `OpTarget`, or an administration
    /// tool's subject), as JSON.
    pub target: Option<Value>,
    pub decision: AuditDecision,
    /// Why the call was refused; for an allowed list that dropped items,
    /// `allow (<n> filtered)`; for an allowed call whose tool then refused
    /// its content or could not scrub its Loki lines, `allow, then refused:
    /// <refusal>`; for a call captured as a proposal step, `allow, captured
    /// for a proposal: not run` ([`Self::captured`]); for a replayed proposal
    /// step whose digest drifted, `allow, then stale: ...`
    /// ([`Self::replay_stale`]); otherwise `None`.
    pub reason: Option<String>,
    /// Who approved the call, for a call that ran because someone other
    /// than its principal approved it (an approved proposal's replay: the
    /// owner who approved it; the principal is the grant that proposed it).
    /// `None` for every other row.
    pub approver: Option<String>,
}

impl AuditRecord {
    fn base(principal: &Principal, tool: &str) -> Self {
        let (principal_kind, grant_id) = match principal {
            Principal::Operator { .. } => (PrincipalKind::Operator, None),
            Principal::Grant(g) => (PrincipalKind::Grant, Some(g.id.to_string())),
        };
        Self {
            at: Timestamp::now(),
            principal_kind,
            principal: principal.audit_name(),
            client_id: principal.client_id().map(str::to_owned),
            grant_id,
            tool: tool.to_string(),
            op: crate::ops::for_tool(tool).map(|e| e.ops.join(",")),
            target: None,
            decision: AuditDecision::Allow,
            reason: None,
            approver: None,
        }
    }

    /// Something the server did on its own: `tool` is [`CONFIG_APPLY_TOOL`],
    /// [`CONFIG_RECONCILE_TOOL`], [`STATE_PULL_TOOL`] or [`HELPER_UPDATE_TOOL`], `op` the
    /// action (`server_config`, `policy_sync`, `inventory`, `helper_update`), `target` what it
    /// concerned. `applied`
    /// false makes the row a `deny`: the change did not take effect, and
    /// `reason` says why.
    pub fn system(
        tool: &str,
        op: &str,
        target: Value,
        applied: bool,
        reason: Option<String>,
    ) -> Self {
        Self {
            at: Timestamp::now(),
            principal_kind: PrincipalKind::System,
            principal: SYSTEM_PRINCIPAL.to_string(),
            client_id: None,
            grant_id: None,
            tool: tool.to_string(),
            op: Some(op.to_string()),
            target: Some(target),
            decision: if applied {
                AuditDecision::Allow
            } else {
                AuditDecision::Deny
            },
            reason,
            approver: None,
        }
    }

    /// One approval outcome for `principal`'s call of `tool`: op `approval`,
    /// `target` the approval (`{approval_id?, gate, tool, op, digest,
    /// reasons}`), `approved` false a `deny`, `reason` what happened
    /// (`approved by elicitation`, `declined by elicitation`, `approval
    /// asked (approval_required)`, `approved by homelab_approve`, `expired`,
    /// `stale`, `mismatch: ...`, `unavailable (...)`).
    pub fn approval(
        principal: &Principal,
        tool: &str,
        target: Value,
        approved: bool,
        reason: String,
    ) -> Self {
        Self {
            op: Some("approval".to_string()),
            target: Some(target),
            decision: if approved {
                AuditDecision::Allow
            } else {
                AuditDecision::Deny
            },
            reason: Some(reason),
            ..Self::base(principal, tool)
        }
    }

    /// A call refused before its tool ran, for `reason`.
    pub fn refused(principal: &Principal, tool: &str, reason: &str) -> Self {
        Self {
            decision: AuditDecision::Deny,
            reason: Some(reason.to_string()),
            ..Self::base(principal, tool)
        }
    }

    /// A call whose tool ran, from the decisions noted while it ran. A
    /// refused decision makes the row a denial, of that op on that target,
    /// with its real reason. Otherwise the row allows the ops noted, on the
    /// last target noted; when a list dropped items the reason says how
    /// many (`allow (3 filtered)`), and when the tool then refused the
    /// content the call would deploy ([`Outcome::ContentRefused`]) it says
    /// so (`allow, then refused: bind_denied: not_allowed`): the grant's
    /// decision stays `allow`. A call that noted nothing (one that failed
    /// before anything was decided) carries the tool's ops and no target.
    pub fn for_call(principal: &Principal, tool: &str, notes: &[Noted]) -> Self {
        let base = Self::base(principal, tool);
        if let Some((denied, reason)) = notes.iter().find_map(|n| match &n.outcome {
            Outcome::Denied { reason } => Some((n, reason)),
            _ => None,
        }) {
            return Self {
                op: Some(denied.op.clone()),
                target: Some(denied.target.clone()),
                decision: AuditDecision::Deny,
                reason: Some(reason.clone()),
                ..base
            };
        }
        let refused = notes.iter().find_map(|n| match &n.outcome {
            Outcome::ContentRefused { reason } => Some(reason.as_str()),
            _ => None,
        });
        let decided: Vec<&Noted> = notes
            .iter()
            .filter(|n| !matches!(n.outcome, Outcome::ContentRefused { .. }))
            .collect();
        let refused_reason = |prefix: &str| refused.map(|r| format!("{prefix}, then refused: {r}"));
        let Some(last) = decided.last() else {
            return Self {
                reason: refused_reason("allow"),
                ..base
            };
        };
        let mut ops: Vec<&str> = Vec::new();
        for n in &decided {
            if !ops.contains(&n.op.as_str()) {
                ops.push(&n.op);
            }
        }
        let filtered: usize = decided
            .iter()
            .map(|n| match n.outcome {
                Outcome::Listed { filtered, .. } => filtered,
                _ => 0,
            })
            .sum();
        let allow = if filtered > 0 {
            format!("allow ({filtered} filtered)")
        } else {
            "allow".to_string()
        };
        Self {
            op: Some(ops.join(",")),
            target: Some(last.target.clone()),
            reason: refused_reason(&allow).or((filtered > 0).then_some(allow)),
            ..base
        }
    }

    /// This row with `approver` (a replayed proposal step's: the owner who
    /// approved it); `None` leaves it as it is.
    pub fn approved_by(self, approver: Option<&str>) -> Self {
        match approver {
            Some(a) => Self {
                approver: Some(a.to_string()),
                ..self
            },
            None => self,
        }
    }

    /// This row of a replayed proposal step whose digest drifted: what it
    /// authorized stays as decided, and the reason says it did not run
    /// (`allow, then stale: the approved proposal step did not run`).
    pub fn replay_stale(self) -> Self {
        const NOTE: &str = "then stale: the approved proposal step did not run";
        let reason = match self.reason {
            Some(r) => format!("{r}; {NOTE}"),
            None if self.decision == AuditDecision::Allow => format!("allow, {NOTE}"),
            None => NOTE.to_string(),
        };
        Self {
            reason: Some(reason),
            ..self
        }
    }

    /// This row of a call captured as a proposal step: what it authorized
    /// stays as decided, and the reason says it did not run
    /// (`allow, captured for a proposal: not run`), so the row never reads
    /// as an operation that happened.
    pub fn captured(self) -> Self {
        const NOTE: &str = "captured for a proposal: not run";
        let reason = match self.reason {
            Some(r) => format!("{r}; {NOTE}"),
            None if self.decision == AuditDecision::Allow => format!("allow, {NOTE}"),
            None => NOTE.to_string(),
        };
        Self {
            reason: Some(reason),
            ..self
        }
    }
}

/// One stored audit row.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    #[serde(flatten)]
    pub record: AuditRecord,
}

/// The filters of [`AuditLog::list`]. Every filter is exact.
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    /// A principal name ([`Principal::audit_name`]) or a grant id.
    pub principal: Option<String>,
    pub tool: Option<String>,
    /// Rows at or after this instant.
    pub since: Option<Timestamp>,
    /// Rows older than this row id: the previous page's `next_before_id`.
    pub before_id: Option<i64>,
    /// Page size, at most [`MAX_PAGE`].
    pub limit: u32,
}

/// A page of rows, newest first.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditPage {
    pub entries: Vec<AuditEntry>,
    /// Pass as `before_id` for the next page; `None` on the last page.
    pub next_before_id: Option<i64>,
}

/// Why a stored audit row could not be read back.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("stored audit row {id} cannot be read: {what}")]
    Corrupt { id: i64, what: &'static str },
}

impl From<rusqlite::Error> for AuditError {
    fn from(e: rusqlite::Error) -> Self {
        AuditError::Store(StoreError::Sqlite(e))
    }
}

// ---------------------------------------------------------------------------
// Retention and rate limits
// ---------------------------------------------------------------------------

/// Days an audit row is kept.
pub const RETENTION_DAYS_VAR: &str = "HOMELAB_MCP_AUDIT_RETENTION_DAYS";
/// Most audit rows kept per principal; its oldest beyond it are removed.
pub const MAX_ROWS_VAR: &str = "HOMELAB_MCP_AUDIT_MAX_ROWS";
/// Most forge-log lines one grant may send per minute.
pub const FORGE_LINES_PER_MINUTE_VAR: &str = "HOMELAB_MCP_FORGE_LOG_MAX_LINES_PER_MINUTE";
/// Most refused tool calls of one grant stored individually per minute.
pub const DENIALS_PER_MINUTE_VAR: &str = "HOMELAB_MCP_AUDIT_MAX_DENIALS_PER_MINUTE";

pub const DEFAULT_RETENTION_DAYS: u32 = 90;
pub const DEFAULT_MAX_ROWS: u64 = 1_000_000;
pub const DEFAULT_FORGE_LINES_PER_MINUTE: u32 = 600;
pub const DEFAULT_DENIALS_PER_MINUTE: u32 = 60;

/// How often the background task prunes the log.
pub const PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);
/// A write also prunes each time the row ids cross a multiple of this.
pub const PRUNE_EVERY_ROWS: i64 = 1000;

/// The `tool` of a row standing for refused calls not stored one by one.
pub const SUPPRESSED_TOOL: &str = "audit/suppressed";

/// The audit log's bounds. Every value is at least 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLimits {
    pub retention_days: u32,
    pub max_rows: u64,
    pub forge_lines_per_minute: u32,
    pub denials_per_minute: u32,
}

impl Default for AuditLimits {
    fn default() -> Self {
        Self {
            retention_days: DEFAULT_RETENTION_DAYS,
            max_rows: DEFAULT_MAX_ROWS,
            forge_lines_per_minute: DEFAULT_FORGE_LINES_PER_MINUTE,
            denials_per_minute: DEFAULT_DENIALS_PER_MINUTE,
        }
    }
}

/// A limit variable set to something other than a positive integer.
#[derive(Debug, thiserror::Error)]
#[error("{var}={value:?} is not a positive integer")]
pub struct LimitError {
    pub var: &'static str,
    pub value: String,
}

impl AuditLimits {
    /// The limits from `get` (the environment), each defaulted when unset
    /// or blank. A configured value must be a positive integer; anything
    /// else is refused rather than defaulted.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, LimitError> {
        fn read<T: std::str::FromStr + PartialOrd + From<u8>>(
            get: &impl Fn(&str) -> Option<String>,
            var: &'static str,
            default: T,
        ) -> Result<T, LimitError> {
            match get(var)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
            {
                None => Ok(default),
                Some(v) => match v.parse::<T>() {
                    Ok(n) if n >= T::from(1) => Ok(n),
                    _ => Err(LimitError { var, value: v }),
                },
            }
        }
        Ok(Self {
            retention_days: read(&get, RETENTION_DAYS_VAR, DEFAULT_RETENTION_DAYS)?,
            max_rows: read(&get, MAX_ROWS_VAR, DEFAULT_MAX_ROWS)?,
            forge_lines_per_minute: read(
                &get,
                FORGE_LINES_PER_MINUTE_VAR,
                DEFAULT_FORGE_LINES_PER_MINUTE,
            )?,
            denials_per_minute: read(&get, DENIALS_PER_MINUTE_VAR, DEFAULT_DENIALS_PER_MINUTE)?,
        })
    }
}

type Clock = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// One grant's counts within the current minute.
#[derive(Debug, Default)]
struct Window {
    /// The minute (Unix seconds / 60) the counts are for.
    minute: i64,
    forge_lines: u32,
    denials: u32,
    /// Refused calls dropped this minute, past `denials_per_minute`.
    suppressed: u32,
    /// The grant's principal name, for the summary row.
    principal: String,
}

/// The per-grant minute windows, and the summary rows of closed minutes not
/// yet written.
#[derive(Debug, Default)]
struct Windows {
    by_grant: std::collections::HashMap<String, Window>,
    owed: Vec<AuditRecord>,
}

impl Windows {
    /// `grant`'s window for `minute`, opened afresh when the minute changed;
    /// a closed minute that suppressed anything leaves its summary row owed.
    fn current(&mut self, grant: &str, principal: &str, minute: i64) -> &mut Window {
        let w = self.by_grant.entry(grant.to_string()).or_default();
        if w.minute != minute {
            if w.suppressed > 0 {
                self.owed
                    .push(suppressed_row(grant, &w.principal, w.minute, w.suppressed));
            }
            *w = Window {
                minute,
                principal: principal.to_string(),
                ..Window::default()
            };
        }
        w
    }

    /// Close every window older than `minute` and take the owed rows.
    fn close_before(&mut self, minute: i64) -> Vec<AuditRecord> {
        let owed = &mut self.owed;
        self.by_grant.retain(|grant, w| {
            if w.minute == minute {
                return true;
            }
            if w.suppressed > 0 {
                owed.push(suppressed_row(grant, &w.principal, w.minute, w.suppressed));
            }
            false
        });
        std::mem::take(owed)
    }
}

/// The limits and the per-grant minute windows shared by every clone of an
/// [`AuditLog`].
struct Shared {
    limits: AuditLimits,
    clock: Clock,
    windows: Mutex<Windows>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("limits", &self.limits)
            .finish()
    }
}

/// The audit log over the state [`Store`]. Cheap to clone; clones share the
/// limits and the rate windows.
///
/// The log is bounded three ways: rows older than
/// [`AuditLimits::retention_days`] and, per principal (a grant, or an
/// operator credential), its rows beyond its newest
/// [`AuditLimits::max_rows`] are pruned ([`Self::prune`]) by a background
/// task every [`PRUNE_INTERVAL`] ([`Self::spawn_maintenance`]) and by any
/// write whose row ids cross a multiple of [`PRUNE_EVERY_ROWS`]; at most
/// [`AuditLimits::denials_per_minute`] refused calls of one grant are stored
/// one by one in a minute, the rest counted into one `audit/suppressed`
/// row; and a grant's sidecar may send at most
/// [`AuditLimits::forge_lines_per_minute`] forge-log lines a minute (429
/// beyond).
#[derive(Clone, Debug)]
pub struct AuditLog {
    store: Arc<Store>,
    shared: Arc<Shared>,
}

/// A forge-log batch over its grant's per-minute allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimited {
    /// Seconds until the next minute begins.
    pub retry_after: u64,
}

const INSERT: &str = "INSERT INTO audit (at, principal_kind, principal, grant_id, tool, op, \
                      target, decision, reason, client_id, approver) \
                      VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)";

/// Most characters of a caller-supplied text (a tool name, a refusal's reason)
/// one row keeps.
const MAX_TEXT_CHARS: usize = 1024;
/// Most bytes of a row's `target` JSON; a longer one is stored as a
/// `truncated` stub carrying its first [`MAX_TEXT_CHARS`] characters.
const MAX_TARGET_BYTES: usize = 8 * 1024;

/// `s` cut to [`MAX_TEXT_CHARS`] characters. A refused call records what the
/// caller named before any validation, so a row's size is otherwise the
/// caller's to choose; the count of rows is capped, the size of each is not.
fn clipped(s: &str) -> std::borrow::Cow<'_, str> {
    match s.char_indices().nth(MAX_TEXT_CHARS) {
        Some((end, _)) => std::borrow::Cow::Owned(format!("{}…", &s[..end])),
        None => std::borrow::Cow::Borrowed(s),
    }
}

/// The `target` column: the JSON text, or when it is over
/// [`MAX_TARGET_BYTES`] a valid stub holding its beginning.
fn target_text(target: &Value) -> String {
    let text = target.to_string();
    if text.len() <= MAX_TARGET_BYTES {
        return text;
    }
    json!({"truncated": true, "prefix": clipped(&text)}).to_string()
}

/// One info-level event per audited tool call, so the log carries who called
/// what even where the audit database is not read. Rows that are not a caller's
/// tool call (the server's own, the sidecar's forge lines, rate-cap
/// summaries) are not logged here.
fn log_call(r: &AuditRecord) {
    if r.principal_kind == PrincipalKind::System
        || r.tool == FORGE_LOG_TOOL
        || r.tool == SUPPRESSED_TOOL
    {
        return;
    }
    let client_id = clipped(r.client_id.as_deref().unwrap_or("-"));
    let tool = clipped(&r.tool);
    let principal = clipped(&r.principal);
    tracing::info!(
        principal = %principal,
        client_id = &*client_id,
        tool = %tool,
        outcome = r.decision.as_str(),
        "audited tool call"
    );
}

fn insert(tx: &rusqlite::Connection, r: &AuditRecord) -> rusqlite::Result<()> {
    let tool = clipped(&r.tool);
    let principal = clipped(&r.principal);
    let reason = r.reason.as_deref().map(clipped);
    let client_id = r.client_id.as_deref().map(clipped);
    let approver = r.approver.as_deref().map(clipped);
    tx.execute(
        INSERT,
        params![
            r.at.as_second(),
            r.principal_kind.as_str(),
            &*principal,
            r.grant_id,
            &*tool,
            r.op,
            r.target.as_ref().map(target_text),
            r.decision.as_str(),
            reason.as_deref(),
            client_id.as_deref(),
            approver.as_deref(),
        ],
    )?;
    Ok(())
}

/// Whose a row is, for the row cap: a grant's rows are its grant id's, any
/// other row its principal kind's and name's. The `audit_owner` index
/// (`store.rs`, `MIGRATIONS`) is on exactly this expression.
const OWNER: &str = "coalesce(grant_id, principal_kind || ':' || principal)";

/// Delete the rows written before `cutoff` (Unix seconds), then, for each
/// principal ([`OWNER`]), every row of it older than its newest `keep`: one
/// principal's rows never push out another's. Returns how many went.
fn prune_rows(c: &rusqlite::Connection, cutoff: i64, keep: i64) -> rusqlite::Result<u64> {
    let by_age = c.execute("DELETE FROM audit WHERE at < ?1", [cutoff])?;
    let over: Vec<String> = c
        .prepare(&format!(
            "SELECT {OWNER} FROM audit GROUP BY {OWNER} HAVING count(*) > ?1"
        ))?
        .query_map([keep], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut by_count = 0;
    for owner in over {
        // The id of the principal's newest row past `keep`.
        by_count += c.execute(
            &format!(
                "DELETE FROM audit WHERE {OWNER} = ?1 AND id <= \
                 (SELECT id FROM audit WHERE {OWNER} = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)"
            ),
            rusqlite::params![owner, keep],
        )?;
    }
    Ok((by_age + by_count) as u64)
}

/// The minute an instant falls in (Unix seconds / 60).
fn minute_of(t: Timestamp) -> i64 {
    t.as_second().div_euclid(60)
}

/// The row standing for `count` refused calls of `grant_id` in `minute` that
/// were not stored one by one.
fn suppressed_row(grant_id: &str, principal: &str, minute: i64, count: u32) -> AuditRecord {
    AuditRecord {
        at: Timestamp::from_second(minute * 60 + 59).unwrap_or_else(|_| Timestamp::now()),
        principal_kind: PrincipalKind::Grant,
        principal: principal.to_string(),
        client_id: None,
        grant_id: Some(grant_id.to_string()),
        tool: SUPPRESSED_TOOL.to_string(),
        op: None,
        target: Some(json!({"type": "suppressed", "minute": minute * 60, "count": count})),
        decision: AuditDecision::Deny,
        reason: Some(format!(
            "{count} further refused call(s) in this minute not recorded one by one (rate cap)"
        )),
        approver: None,
    }
}

impl AuditLog {
    /// The log with the default [`AuditLimits`].
    pub fn new(store: Arc<Store>) -> Self {
        Self::with_limits(store, AuditLimits::default())
    }

    pub fn with_limits(store: Arc<Store>, limits: AuditLimits) -> Self {
        Self::with_clock(store, limits, Arc::new(Timestamp::now))
    }

    pub(crate) fn with_clock(store: Arc<Store>, limits: AuditLimits, clock: Clock) -> Self {
        Self {
            store,
            shared: Arc::new(Shared {
                limits,
                clock,
                windows: Mutex::new(Windows::default()),
            }),
        }
    }

    pub fn limits(&self) -> AuditLimits {
        self.shared.limits
    }

    /// Whether this log writes to `store`.
    pub fn uses(&self, store: &Arc<Store>) -> bool {
        Arc::ptr_eq(&self.store, store)
    }

    fn now(&self) -> Timestamp {
        (self.shared.clock)()
    }

    fn windows(&self) -> std::sync::MutexGuard<'_, Windows> {
        // Counters only: a panic while holding the lock leaves them coherent
        // enough to keep serving.
        self.shared
            .windows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Admit `lines` forge-log lines of `grant` against its allowance for
    /// the current minute. A batch that does not fit is refused whole and
    /// counts nothing.
    pub fn admit_forge_lines(
        &self,
        grant: &str,
        principal: &str,
        lines: usize,
    ) -> Result<(), RateLimited> {
        let now = self.now();
        let cap = self.shared.limits.forge_lines_per_minute;
        let mut windows = self.windows();
        let w = windows.current(grant, principal, minute_of(now));
        let lines = u32::try_from(lines).unwrap_or(u32::MAX);
        if w.forge_lines.saturating_add(lines) > cap {
            return Err(RateLimited {
                retry_after: u64::try_from(60 - now.as_second().rem_euclid(60)).unwrap_or(60),
            });
        }
        w.forge_lines += lines;
        Ok(())
    }

    /// Apply the per-grant denial cap to `records`: a grant's refused tool
    /// calls past [`AuditLimits::denials_per_minute`] in a minute are
    /// dropped and counted, and the count is written as one
    /// [`SUPPRESSED_TOOL`] row once the minute is over (with the next write,
    /// or by the maintenance task). Forge-log rows have their own limit and
    /// pass through. The summary rows owed by closed minutes come first.
    fn cap_denials(&self, records: Vec<AuditRecord>) -> Vec<AuditRecord> {
        let minute = minute_of(self.now());
        let cap = self.shared.limits.denials_per_minute;
        let mut windows = self.windows();
        let mut kept = Vec::with_capacity(records.len());
        for r in records {
            let capped = r.decision == AuditDecision::Deny
                && r.principal_kind == PrincipalKind::Grant
                && r.tool != FORGE_LOG_TOOL
                && r.tool != SUPPRESSED_TOOL;
            let Some(grant) = r.grant_id.clone().filter(|_| capped) else {
                kept.push(r);
                continue;
            };
            let w = windows.current(&grant, &r.principal, minute);
            if w.denials < cap {
                w.denials += 1;
                kept.push(r);
            } else {
                w.suppressed += 1;
            }
        }
        let mut out = std::mem::take(&mut windows.owed);
        out.extend(kept);
        out
    }

    /// Remove rows older than [`AuditLimits::retention_days`], then each
    /// principal's oldest rows beyond [`AuditLimits::max_rows`]. Returns how
    /// many were removed.
    pub async fn prune(&self) -> Result<u64, StoreError> {
        let limits = self.shared.limits;
        let cutoff = self.now().as_second() - i64::from(limits.retention_days) * 86_400;
        let keep = i64::try_from(limits.max_rows).unwrap_or(i64::MAX);
        let removed = self
            .store
            .call(move |c| Ok::<_, StoreError>(prune_rows(c, cutoff, keep)?))
            .await?;
        if removed > 0 {
            tracing::info!(removed, "audit log pruned");
        }
        Ok(removed)
    }

    /// Prune every [`PRUNE_INTERVAL`], writing the summary rows of minutes
    /// that suppressed refusals first. Runs until the process ends.
    pub fn spawn_maintenance(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut every = tokio::time::interval(PRUNE_INTERVAL);
            loop {
                every.tick().await;
                self.maintain().await;
            }
        })
    }

    /// One maintenance round: flush the closed minutes' summaries, prune.
    pub async fn maintain(&self) {
        let summaries = self.windows().close_before(minute_of(self.now()));
        if !summaries.is_empty() {
            let _ = self.write(summaries).await;
        }
        if let Err(e) = self.prune().await {
            error!(
                error = &e as &(dyn std::error::Error + 'static),
                "audit log prune failed"
            );
        }
    }

    /// Write `records` in one transaction: all of them or none, after the
    /// denial cap ([`Self::cap_denials`]).
    pub async fn record_all(&self, records: Vec<AuditRecord>) -> Result<(), StoreError> {
        let records = self.cap_denials(records);
        self.write(records).await
    }

    /// Write `records` as they are, in one transaction; prune when the row
    /// ids crossed a multiple of [`PRUNE_EVERY_ROWS`].
    async fn write(&self, records: Vec<AuditRecord>) -> Result<(), StoreError> {
        let n = records.len();
        if n == 0 {
            return Ok(());
        }
        for r in &records {
            log_call(r);
        }
        let limits = self.shared.limits;
        let cutoff = self.now().as_second() - i64::from(limits.retention_days) * 86_400;
        let keep = i64::try_from(limits.max_rows).unwrap_or(i64::MAX);
        let result = self
            .store
            .call(move |c| {
                let tx = c.transaction()?;
                let before: i64 =
                    tx.query_row("SELECT coalesce(max(id), 0) FROM audit", [], |r| r.get(0))?;
                for r in &records {
                    insert(&tx, r)?;
                }
                let after = tx.last_insert_rowid();
                tx.commit()?;
                // The rows are written; a failed prune is the next one's to
                // retry, never this write's failure.
                if before / PRUNE_EVERY_ROWS != after / PRUNE_EVERY_ROWS
                    && let Err(e) = prune_rows(c, cutoff, keep)
                {
                    error!(
                        error = &e as &(dyn std::error::Error + 'static),
                        "audit log prune failed"
                    );
                }
                Ok::<_, StoreError>(())
            })
            .await;
        if let Err(e) = &result {
            let failures = WRITE_FAILURES.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
            error!(
                error = e as &(dyn std::error::Error + 'static),
                rows = n,
                failures_total = failures,
                "audit log write failed"
            );
        }
        result
    }

    /// Write one row. A failure is logged and counted, never returned: the
    /// call it records has been served already.
    pub async fn record(&self, record: AuditRecord) {
        let _ = self.record_all(vec![record]).await;
    }

    /// The rows matching `q`, newest first.
    pub async fn list(&self, q: AuditQuery) -> Result<AuditPage, AuditError> {
        let limit = q.limit.clamp(1, MAX_PAGE);
        // Stored values are clipped on write, so the exact-match filters
        // are clipped the same way to still find them.
        let principal = q.principal.as_deref().map(|p| clipped(p).into_owned());
        let tool = q.tool.as_deref().map(|t| clipped(t).into_owned());
        let mut rows = self
            .store
            .call(move |c| {
                let mut stmt = c.prepare(
                    "SELECT id, at, principal_kind, principal, grant_id, tool, op, target, \
                     decision, reason, client_id, approver FROM audit \
                     WHERE (?1 IS NULL OR principal = ?1 OR grant_id = ?1) \
                       AND (?2 IS NULL OR tool = ?2) \
                       AND (?3 IS NULL OR at >= ?3) \
                       AND (?4 IS NULL OR id < ?4) \
                     ORDER BY id DESC LIMIT ?5",
                )?;
                let raw = stmt.query_map(
                    params![
                        principal,
                        tool,
                        q.since.map(|t| t.as_second()),
                        q.before_id,
                        i64::from(limit) + 1,
                    ],
                    RawEntry::from_row,
                )?;
                let mut out = Vec::new();
                for r in raw {
                    out.push(r?.into_entry()?);
                }
                Ok::<_, AuditError>(out)
            })
            .await?;
        let next_before_id = if rows.len() > limit as usize {
            rows.truncate(limit as usize);
            rows.last().map(|e| e.id)
        } else {
            None
        };
        Ok(AuditPage {
            entries: rows,
            next_before_id,
        })
    }
}

struct RawEntry {
    id: i64,
    at: i64,
    principal_kind: String,
    principal: String,
    grant_id: Option<String>,
    tool: String,
    op: Option<String>,
    target: Option<String>,
    decision: String,
    reason: Option<String>,
    client_id: Option<String>,
    approver: Option<String>,
}

impl RawEntry {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            at: r.get(1)?,
            principal_kind: r.get(2)?,
            principal: r.get(3)?,
            grant_id: r.get(4)?,
            tool: r.get(5)?,
            op: r.get(6)?,
            target: r.get(7)?,
            decision: r.get(8)?,
            reason: r.get(9)?,
            client_id: r.get(10)?,
            approver: r.get(11)?,
        })
    }

    fn into_entry(self) -> Result<AuditEntry, AuditError> {
        let corrupt = |what| AuditError::Corrupt { id: self.id, what };
        let at = Timestamp::from_second(self.at).map_err(|_| corrupt("timestamp"))?;
        let principal_kind =
            PrincipalKind::parse(&self.principal_kind).ok_or_else(|| corrupt("principal_kind"))?;
        let decision = AuditDecision::parse(&self.decision).ok_or_else(|| corrupt("decision"))?;
        let target = match &self.target {
            Some(t) => Some(serde_json::from_str(t).map_err(|_| corrupt("target"))?),
            None => None,
        };
        Ok(AuditEntry {
            id: self.id,
            record: AuditRecord {
                at,
                principal_kind,
                principal: self.principal,
                client_id: self.client_id,
                grant_id: self.grant_id,
                tool: self.tool,
                op: self.op,
                target,
                decision,
                reason: self.reason,
                approver: self.approver,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// POST /mcp/grant/sandbox-agent/log
// ---------------------------------------------------------------------------

/// The body of `POST /mcp/grant/sandbox-agent/log`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForgeLogBatch {
    lines: Vec<ForgeLogLine>,
}

/// The sidecar's decision on one forge request.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ForgeDecision {
    Allow,
    Deny,
}

/// One forge request the sidecar handled.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForgeLogLine {
    method: String,
    host: String,
    path: String,
    decision: ForgeDecision,
    #[serde(default)]
    reason: Option<String>,
}

const MAX_METHOD_LEN: usize = 16;
const MAX_HOST_LEN: usize = 253 + 6;
const MAX_PATH_LEN: usize = 2048;
const MAX_REASON_LEN: usize = 512;

impl ForgeLogLine {
    /// Fail closed on anything outside the shape of an HTTP request line:
    /// an uppercase method, a host (with an optional port), an absolute
    /// path with no whitespace or control character, and a bounded reason.
    fn validate(&self, index: usize) -> Result<(), String> {
        let bad = |field: &str, why: &str| format!("line {index}: {field} {why}");
        if self.method.is_empty()
            || self.method.len() > MAX_METHOD_LEN
            || !self.method.bytes().all(|b| b.is_ascii_uppercase())
        {
            return Err(bad("method", "must be 1-16 uppercase ASCII letters"));
        }
        if self.host.is_empty()
            || self.host.len() > MAX_HOST_LEN
            || !self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        {
            return Err(bad("host", "must be a host name with an optional port"));
        }
        if !self.path.starts_with('/')
            || self.path.len() > MAX_PATH_LEN
            || self
                .path
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(bad(
                "path",
                "must be absolute, at most 2048 bytes, with no whitespace or control character",
            ));
        }
        if let Some(r) = &self.reason
            && (r.chars().count() > MAX_REASON_LEN || r.chars().any(char::is_control))
        {
            return Err(bad(
                "reason",
                "must be at most 512 characters with no control character",
            ));
        }
        Ok(())
    }

    fn into_record(self, principal: &Principal) -> AuditRecord {
        let (decision, reason) = match self.decision {
            ForgeDecision::Allow => (AuditDecision::Allow, None),
            ForgeDecision::Deny => (AuditDecision::Deny, self.reason),
        };
        AuditRecord {
            op: None,
            target: Some(json!({
                "type": "forge_request",
                "method": self.method,
                "host": self.host,
                "path": self.path,
            })),
            decision,
            reason,
            ..AuditRecord::base(principal, FORGE_LOG_TOOL)
        }
    }
}

fn invalid(message: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(json!({"error": "invalid_input", "message": message})),
    )
        .into_response()
}

/// `POST /mcp/grant/sandbox-agent/log`: store a sidecar's forge-request log lines,
/// one audit row each, under the grant that presented the request. The
/// grant middleware has admitted the request and inserted its principal.
/// The whole batch is validated before anything is written, and written in
/// one transaction: a 400 or a 500 stores nothing, so the sidecar may resend.
/// A batch that would take the grant past
/// [`AuditLimits::forge_lines_per_minute`] is refused whole with 429 and
/// `Retry-After` (the seconds left in the minute), and stores nothing.
pub async fn ingest_forge_log(
    State(audit): State<AuditLog>,
    Extension(principal): Extension<Principal>,
    body: Bytes,
) -> Response {
    let Principal::Grant(grant) = &principal else {
        error!("forge log reached the handler without a grant principal; refused");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let batch: ForgeLogBatch = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => return invalid(format!("body is not a forge log batch: {e}")),
    };
    if batch.lines.len() > FORGE_LOG_MAX_LINES {
        return invalid(format!(
            "{} lines; at most {FORGE_LOG_MAX_LINES} per request",
            batch.lines.len()
        ));
    }
    for (i, line) in batch.lines.iter().enumerate() {
        if let Err(message) = line.validate(i) {
            return invalid(message);
        }
    }
    // Only a valid batch counts against the grant's allowance; one over it
    // is refused whole, so the sidecar may resend it after `Retry-After`.
    if let Err(limited) =
        audit.admit_forge_lines(grant.id.as_str(), grant.label.as_str(), batch.lines.len())
    {
        tracing::warn!(grant = %grant.id, lines = batch.lines.len(),
            "forge log over the grant's per-minute allowance; refused");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(
                axum::http::header::RETRY_AFTER,
                limited.retry_after.to_string(),
            )],
            axum::Json(json!({
                "error": "rate_limited",
                "message": format!(
                    "at most {} forge-log lines per minute per grant",
                    audit.limits().forge_lines_per_minute
                ),
                "retry_after": limited.retry_after,
            })),
        )
            .into_response();
    }
    let records: Vec<AuditRecord> = batch
        .lines
        .into_iter()
        .map(|l| l.into_record(&principal))
        .collect();
    let accepted = records.len();
    match audit.record_all(records).await {
        Ok(()) => axum::Json(json!({ "accepted": accepted })).into_response(),
        // Logged and counted by `record_all`.
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::{Grant, GrantId, GrantLabel};
    use crate::principal::OperatorCredential;

    /// What a refused call named is cut before it is stored: the text to
    /// 1024 characters, an oversized target to a stub that is still JSON.
    #[test]
    fn a_rows_caller_supplied_text_is_bounded() {
        assert_eq!(clipped("short"), "short");
        let long = "é".repeat(MAX_TEXT_CHARS + 50);
        let cut = clipped(&long);
        assert_eq!(cut.chars().count(), MAX_TEXT_CHARS + 1);
        assert!(cut.ends_with('…'));

        let small = json!({"type": "service", "service": "jellyfin"});
        assert_eq!(target_text(&small), small.to_string());
        let big = json!({"type": "service", "service": "x".repeat(MAX_TARGET_BYTES)});
        let stub: Value = serde_json::from_str(&target_text(&big)).expect("still JSON");
        assert_eq!(stub["truncated"], true);
        assert!(stub["prefix"].as_str().unwrap().chars().count() <= MAX_TEXT_CHARS + 1);
    }

    /// An oversized principal (an OAuth `sub` is the token's to choose) is
    /// clipped when stored, and the same filter value still finds the row.
    #[tokio::test]
    async fn an_oversized_principal_is_clipped_and_still_filterable() {
        let (_dir, log) = log().await;
        let sub = "s".repeat(MAX_TEXT_CHARS * 3);
        let p = Principal::Operator {
            credential: OperatorCredential::OAuth,
            sub: Some(sub),
            client_id: None,
        };
        let full = p.audit_name();
        assert!(full.chars().count() > MAX_TEXT_CHARS + 1);
        log.record(AuditRecord::for_call(&p, "homelab_status", &[]))
            .await;
        for filter in [full.clone(), clipped(&full).into_owned()] {
            let page = log
                .list(AuditQuery {
                    principal: Some(filter),
                    limit: 10,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(page.entries.len(), 1);
            let stored = &page.entries[0].record.principal;
            assert_eq!(stored.chars().count(), MAX_TEXT_CHARS + 1);
            assert!(stored.ends_with('…'));
        }
    }

    fn grant() -> Principal {
        let now = Timestamp::now();
        Principal::Grant(Arc::new(Grant {
            id: GrantId::parse("grt_00000000000000aa").unwrap(),
            label: GrantLabel::parse("sandbox one").unwrap(),
            spec: serde_json::from_value(json!({"allow": [{"ops": ["logs.read"],
                "target": {"type": "node", "node": "box4"}}]}))
            .unwrap(),
            spec_hash: String::new(),
            created_at: now,
            created_by: "oauth:op".into(),
            expires_at: Some(now + jiff::SignedDuration::from_hours(1)),
            revoked: None,
        }))
    }

    fn operator() -> Principal {
        Principal::Operator {
            credential: OperatorCredential::OAuth,
            sub: Some("op".into()),
            client_id: None,
        }
    }

    async fn log() -> (tempfile::TempDir, AuditLog) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).await.unwrap());
        (dir, AuditLog::new(store))
    }

    /// The OAuth client behind an operator call is stored and listed back;
    /// every other principal's row has none.
    #[tokio::test]
    async fn the_oauth_client_id_is_recorded_and_listed() {
        let (_dir, log) = log().await;
        let courier = Principal::Operator {
            credential: OperatorCredential::OAuth,
            sub: Some("agent".into()),
            client_id: Some("courier".into()),
        };
        assert_eq!(courier.client_id(), Some("courier"));
        assert_eq!(grant().client_id(), None);
        log.record(AuditRecord::for_call(&courier, "homelab_status", &[]))
            .await;
        log.record(AuditRecord::refused(
            &courier,
            "homelab_nodes",
            "tool not visible",
        ))
        .await;
        log.record(AuditRecord::for_call(&operator(), "homelab_status", &[]))
            .await;
        let page = log
            .list(AuditQuery {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        let ids: Vec<Option<&str>> = page
            .entries
            .iter()
            .rev()
            .map(|e| e.record.client_id.as_deref())
            .collect();
        assert_eq!(ids, [Some("courier"), Some("courier"), None]);
        let json = serde_json::to_value(&page.entries[0]).unwrap();
        assert!(json.get("client_id").is_some_and(Value::is_null));
    }

    /// A client id is the OAuth provider's string, not ours: it is cut like
    /// the tool and reason.
    #[tokio::test]
    async fn an_over_long_client_id_is_clipped() {
        let (_dir, log) = log().await;
        let p = Principal::Operator {
            credential: OperatorCredential::OAuth,
            sub: Some("agent".into()),
            client_id: Some("c".repeat(MAX_TEXT_CHARS * 4)),
        };
        log.record(AuditRecord::for_call(&p, "homelab_status", &[]))
            .await;
        let page = log
            .list(AuditQuery {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        let id = page.entries[0].record.client_id.as_deref().unwrap();
        assert_eq!(id.chars().count(), MAX_TEXT_CHARS + 1);
        assert!(id.ends_with('…'));
    }

    /// The approver of a row is stored, cut like the other caller-supplied
    /// texts, and listed back; a row without one lists `null`.
    #[tokio::test]
    async fn the_approver_is_recorded_and_listed() {
        let (_dir, log) = log().await;
        log.record(AuditRecord::for_call(&operator(), "homelab_status", &[]))
            .await;
        log.record(AuditRecord {
            approver: Some("owner".into()),
            ..AuditRecord::for_call(&operator(), "homelab_status", &[])
        })
        .await;
        log.record(AuditRecord {
            approver: Some("a".repeat(MAX_TEXT_CHARS * 2)),
            ..AuditRecord::for_call(&operator(), "homelab_status", &[])
        })
        .await;
        let page = log
            .list(AuditQuery {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        let approvers: Vec<Option<&str>> = page
            .entries
            .iter()
            .rev()
            .map(|e| e.record.approver.as_deref())
            .collect();
        assert_eq!(approvers[0], None);
        assert_eq!(approvers[1], Some("owner"));
        assert_eq!(approvers[2].unwrap().chars().count(), MAX_TEXT_CHARS + 1);
        let json = serde_json::to_value(&page.entries[2]).unwrap();
        assert!(json.get("approver").is_some_and(Value::is_null));
        let json = serde_json::to_value(&page.entries[1]).unwrap();
        assert_eq!(json["approver"], "owner");
    }

    #[tokio::test]
    async fn notes_are_collected_per_call_only() {
        note_allowed("compose.up", json!({})); // outside any call: dropped
        let ((), notes) = collect(async {
            note_allowed("logs.read", json!({"type": "global"}));
            note_denied("logs.read", json!({"type": "global"}), "out of scope");
            note_listed("service.which", json!({"type": "list"}), 1, 2);
        })
        .await;
        assert_eq!(notes.len(), 3);
        assert_eq!(
            notes[1].outcome,
            Outcome::Denied {
                reason: "out of scope".into()
            }
        );
        assert_eq!(
            notes[2].outcome,
            Outcome::Listed {
                shown: 1,
                filtered: 2
            }
        );
    }

    /// A system row is stored and listed back as written, filterable by its
    /// principal and tool alongside the rows of callers.
    #[tokio::test]
    async fn a_system_row_round_trips_and_is_listed_by_principal() {
        let (_dir, log) = log().await;
        log.record(AuditRecord::for_call(&operator(), "homelab_status", &[]))
            .await;
        let ok = AuditRecord::system(
            CONFIG_APPLY_TOOL,
            "policy_sync",
            json!({"type": "node", "node": "box4", "delivery": "d-1"}),
            true,
            None,
        );
        let failed = AuditRecord::system(
            CONFIG_APPLY_TOOL,
            "server_config",
            json!({"type": "server_config", "delivery": "d-1"}),
            false,
            Some("invalid server.yaml: did not find expected key".into()),
        );
        log.record_all(vec![ok.clone(), failed.clone()])
            .await
            .unwrap();

        let page = log
            .list(AuditQuery {
                principal: Some(SYSTEM_PRINCIPAL.into()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.entries.len(), 2);
        let newest = &page.entries[0].record;
        assert_eq!(newest.principal_kind, PrincipalKind::System);
        assert_eq!(newest.decision, AuditDecision::Deny);
        assert_eq!(newest.op.as_deref(), Some("server_config"));
        assert_eq!(newest.reason, failed.reason);
        assert_eq!(page.entries[1].record.decision, AuditDecision::Allow);
        assert_eq!(
            serde_json::to_value(newest).unwrap()["principal_kind"],
            "system"
        );

        let all = log
            .list(AuditQuery {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(all.entries.len(), 3, "callers' rows are listed as before");
    }

    /// A list call's row says how many items were filtered; one that
    /// filtered nothing has no reason.
    #[test]
    fn a_list_row_says_how_many_were_filtered() {
        let g = grant();
        let listed = |shown, filtered| Noted {
            op: "service.which".into(),
            target: json!({"type": "list"}),
            outcome: Outcome::Listed { shown, filtered },
        };
        let r = AuditRecord::for_call(&g, "homelab_which", &[listed(1, 3)]);
        assert_eq!(r.decision, AuditDecision::Allow);
        assert_eq!(r.reason.as_deref(), Some("allow (3 filtered)"));
        assert_eq!(r.target, Some(json!({"type": "list"})));
        let r = AuditRecord::for_call(&g, "homelab_which", &[listed(2, 0)]);
        assert_eq!(r.reason, None);
    }

    /// A call let through whose tool then refused its content keeps the
    /// grant's `allow`, its op and target, and says what refused it; any
    /// other answer adds no note.
    #[test]
    fn a_content_refusal_after_an_allow_is_its_rows_reason() {
        let g = grant();
        let t = json!({"type": "path", "node": "box4", "path": "/srv/app/compose.yaml"});
        let mut notes = vec![Noted {
            op: "file.edit".into(),
            target: t.clone(),
            outcome: Outcome::Allowed,
        }];
        note_answer(&mut notes, &json!({"ok": true}));
        assert_eq!(notes.len(), 1);
        let refusal = json!({
            "error": "helper",
            "kind": "bind_denied",
            "data": {"violations": [
                {"kind": "bind", "path": "/x", "rule": "not_allowed"},
                {"kind": "bind", "path": "/y", "rule": "floor:foreign_secret"},
            ]},
        });
        note_answer(&mut notes, &refusal);
        let r = AuditRecord::for_call(&g, "homelab_file_edit", &notes);
        assert_eq!(r.decision, AuditDecision::Allow);
        assert_eq!(r.op.as_deref(), Some("file.edit"));
        assert_eq!(r.target, Some(t));
        assert_eq!(
            r.reason.as_deref(),
            Some("allow, then refused: bind_denied: not_allowed, floor:foreign_secret")
        );
        // A grant denial still wins.
        notes.insert(
            0,
            Noted {
                op: "file.edit".into(),
                target: json!({}),
                outcome: Outcome::Denied {
                    reason: "forbidden_by_grant".into(),
                },
            },
        );
        let r = AuditRecord::for_call(&g, "homelab_file_edit", &notes);
        assert_eq!(r.decision, AuditDecision::Deny);
        assert_eq!(r.reason.as_deref(), Some("forbidden_by_grant"));
    }

    /// A host-journal read let through whose lines the node could not scrub
    /// keeps its `allow`, op and target, and the reason says the answer was
    /// refused (#410: it used to read as a plain `allow`).
    #[test]
    fn an_unavailable_scrub_after_an_allow_is_its_rows_reason() {
        let g = grant();
        let t = json!({"type": "node", "node": "box1"});
        let mut notes = vec![Noted {
            op: "logs.host_read".into(),
            target: t.clone(),
            outcome: Outcome::Allowed,
        }];
        note_answer(
            &mut notes,
            &json!({
                "error": "scrub_unavailable",
                "node": "box1",
                "cause": {"error": "denied", "rule": "tenant_scope"},
            }),
        );
        let r = AuditRecord::for_call(&g, "homelab_logs", &notes);
        assert_eq!(r.decision, AuditDecision::Allow);
        assert_eq!(r.op.as_deref(), Some("logs.host_read"));
        assert_eq!(r.target, Some(t));
        assert_eq!(
            r.reason.as_deref(),
            Some("allow, then refused: scrub_unavailable: tenant_scope")
        );
    }

    #[test]
    fn a_call_row_follows_its_decisions() {
        let p = operator();
        // Nothing noted: the tool's ops, no target.
        let r = AuditRecord::for_call(&p, "homelab_compose", &[]);
        assert_eq!(r.decision, AuditDecision::Allow);
        assert_eq!(
            r.op.as_deref(),
            Some(
                "compose.up,compose.start,compose.stop,compose.restart,compose.pull,compose.rebuild,\
                 compose.kill"
            )
        );
        assert_eq!(r.target, None);
        assert_eq!(r.principal, "oauth:op");
        assert_eq!(r.grant_id, None);

        let t = json!({"type": "project", "node": "box4", "project": "jellyfin"});
        let allowed = Noted {
            op: "compose.restart".into(),
            target: t.clone(),
            outcome: Outcome::Allowed,
        };
        let r = AuditRecord::for_call(&p, "homelab_compose", std::slice::from_ref(&allowed));
        assert_eq!(r.op.as_deref(), Some("compose.restart"));
        assert_eq!(r.target, Some(t.clone()));
        assert_eq!(r.reason, None);

        let denied = Noted {
            outcome: Outcome::Denied {
                reason: "forbidden_by_grant: not_found: no such project".into(),
            },
            ..allowed.clone()
        };
        let g = grant();
        let r = AuditRecord::for_call(&g, "homelab_compose", &[allowed, denied]);
        assert_eq!(r.decision, AuditDecision::Deny);
        assert_eq!(
            r.reason.as_deref(),
            Some("forbidden_by_grant: not_found: no such project")
        );
        assert_eq!(r.principal_kind, PrincipalKind::Grant);
        assert_eq!(r.principal, "sandbox one");
        assert_eq!(r.grant_id.as_deref(), Some("grt_00000000000000aa"));

        let r = AuditRecord::refused(&g, "homelab_secret_set", "tool not visible");
        assert_eq!(r.decision, AuditDecision::Deny);
        assert_eq!(r.op.as_deref(), Some("secret.set"));
    }

    #[tokio::test]
    async fn rows_round_trip_and_page_newest_first() {
        let (_d, log) = log().await;
        let g = grant();
        // The grant row must exist for the foreign key.
        log.store
            .call(|c| {
                c.execute(
                    "INSERT INTO grants (id, label, token_sha256, spec, created_at, \
                     created_by, expires_at) VALUES ('grt_00000000000000aa', 'sandbox one', \
                     'h', '{}', 0, 'op', 1)",
                    [],
                )?;
                Ok::<_, StoreError>(())
            })
            .await
            .unwrap();
        for i in 0..5 {
            let p = if i % 2 == 0 { operator() } else { g.clone() };
            log.record(AuditRecord::for_call(&p, "homelab_logs", &[]))
                .await;
        }
        let page = log
            .list(AuditQuery {
                limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.entries.len(), 2);
        assert!(page.entries[0].id > page.entries[1].id);
        let next = page.next_before_id.expect("more rows");
        let rest = log
            .list(AuditQuery {
                limit: 10,
                before_id: Some(next),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(rest.entries.len(), 3);
        assert_eq!(rest.next_before_id, None);

        // By grant id and by name, both exact.
        for who in ["grt_00000000000000aa", "sandbox one"] {
            let page = log
                .list(AuditQuery {
                    principal: Some(who.into()),
                    limit: 10,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(page.entries.len(), 2, "{who}");
        }
        let none = log
            .list(AuditQuery {
                principal: Some("sandbox".into()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(none.entries.is_empty());
        let future = log
            .list(AuditQuery {
                since: Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(future.entries.is_empty());
        let wire = serde_json::to_value(&page.entries[0]).unwrap();
        assert_eq!(wire["tool"], "homelab_logs");
        assert_eq!(wire["decision"], "allow");
        assert!(wire["id"].is_i64());
    }

    #[tokio::test]
    async fn a_failed_write_is_counted_not_raised() {
        let (_d, log) = log().await;
        let before = WRITE_FAILURES.load(Ordering::Relaxed);
        // The grant row does not exist: the foreign key refuses the insert.
        log.record(AuditRecord::for_call(&grant(), "homelab_logs", &[]))
            .await;
        assert!(WRITE_FAILURES.load(Ordering::Relaxed) > before);
    }

    #[test]
    fn forge_lines_are_validated() {
        let line = |v: Value| serde_json::from_value::<ForgeLogLine>(v);
        let ok = line(json!({"method": "GET", "host": "git.example.org:443",
            "path": "/api/v1/repos/o/r", "decision": "allow"}))
        .unwrap();
        ok.validate(0).unwrap();
        for v in [
            json!({"method": "get", "host": "h", "path": "/", "decision": "allow"}),
            json!({"method": "GET", "host": "h h", "path": "/", "decision": "allow"}),
            json!({"method": "GET", "host": "h", "path": "rel", "decision": "allow"}),
            json!({"method": "GET", "host": "h", "path": "/a b", "decision": "allow"}),
            json!({"method": "GET", "host": "h", "path": "/", "decision": "deny",
                   "reason": "x\ny"}),
        ] {
            assert!(line(v.clone()).unwrap().validate(0).is_err(), "{v}");
        }
        for v in [
            json!({"method": "GET", "host": "h", "path": "/", "decision": "maybe"}),
            json!({"method": "GET", "host": "h", "path": "/", "decision": "allow", "x": 1}),
            json!({"method": "GET", "host": "h", "decision": "allow"}),
        ] {
            assert!(line(v.clone()).is_err(), "{v}");
        }
        let r = line(json!({"method": "POST", "host": "h", "path": "/x",
            "decision": "deny", "reason": "repo not in spec"}))
        .unwrap()
        .into_record(&grant());
        assert_eq!(r.tool, FORGE_LOG_TOOL);
        assert_eq!(r.decision, AuditDecision::Deny);
        assert_eq!(r.reason.as_deref(), Some("repo not in spec"));
        assert_eq!(r.target.as_ref().unwrap()["type"], "forge_request");
    }

    // ---- retention and rate limits, on an injected clock ----

    struct Clocked {
        _dir: tempfile::TempDir,
        log: AuditLog,
        now: Arc<Mutex<Timestamp>>,
    }

    impl Clocked {
        async fn new(limits: AuditLimits) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(Store::open(dir.path()).await.unwrap());
            store
                .call(|c| {
                    c.execute(
                        "INSERT INTO grants (id, label, token_sha256, spec, created_at, \
                         created_by) VALUES ('grt_00000000000000aa', 'sandbox one', 'h', '{}', \
                         0, 'op')",
                        [],
                    )?;
                    Ok::<_, StoreError>(())
                })
                .await
                .unwrap();
            // The start of a minute (1_800_000_000 is a multiple of 60), so a
            // test stays inside it.
            let now = Arc::new(Mutex::new(Timestamp::from_second(1_800_000_000).unwrap()));
            let clock = Arc::clone(&now);
            let log = AuditLog::with_clock(store, limits, Arc::new(move || *clock.lock().unwrap()));
            Self {
                _dir: dir,
                log,
                now,
            }
        }

        fn advance(&self, by: jiff::SignedDuration) {
            *self.now.lock().unwrap() += by;
        }

        fn row_at(&self, at: Timestamp) -> AuditRecord {
            AuditRecord {
                at,
                ..AuditRecord::for_call(&operator(), "homelab_logs", &[])
            }
        }

        async fn rows(&self) -> Vec<AuditEntry> {
            self.log
                .list(AuditQuery {
                    limit: MAX_PAGE,
                    ..Default::default()
                })
                .await
                .unwrap()
                .entries
        }
    }

    /// Rows past the retention age go first, then the oldest past the row
    /// cap; newer rows stay.
    #[tokio::test]
    async fn prune_removes_old_rows_then_rows_past_the_cap() {
        let f = Clocked::new(AuditLimits {
            retention_days: 2,
            max_rows: 3,
            ..AuditLimits::default()
        })
        .await;
        let now = *f.now.lock().unwrap();
        let days = |d: i64| now - jiff::SignedDuration::from_hours(24 * d);
        let rows = vec![
            f.row_at(days(10)),
            f.row_at(days(3)),
            f.row_at(days(1)),
            f.row_at(now),
            f.row_at(now),
            f.row_at(now),
        ];
        f.log.write(rows).await.unwrap();
        assert_eq!(f.rows().await.len(), 6);
        assert_eq!(f.log.prune().await.unwrap(), 3);
        let kept = f.rows().await;
        assert_eq!(kept.len(), 3);
        assert!(kept.iter().all(|e| e.record.at == now));
        // Nothing more to remove.
        assert_eq!(f.log.prune().await.unwrap(), 0);
        // Time passing ages the rest out.
        f.advance(jiff::SignedDuration::from_hours(24 * 3));
        assert_eq!(f.log.prune().await.unwrap(), 3);
        assert!(f.rows().await.is_empty());
    }

    /// The row cap is per principal: a grant writing past it removes only
    /// its own oldest rows, never an operator's or another grant's.
    #[tokio::test]
    async fn a_grant_past_the_row_cap_prunes_only_its_own_rows() {
        let f = Clocked::new(AuditLimits {
            max_rows: 3,
            ..AuditLimits::default()
        })
        .await;
        let now = *f.now.lock().unwrap();
        let earlier = now - jiff::SignedDuration::from_hours(1);
        let op_row = |at| AuditRecord {
            at,
            ..AuditRecord::for_call(&operator(), "homelab_logs", &[])
        };
        let grant_row = |at| AuditRecord {
            at,
            ..AuditRecord::for_call(&grant(), "homelab_usage", &[])
        };
        f.log
            .write(vec![op_row(earlier), op_row(earlier)])
            .await
            .unwrap();
        f.log
            .write((0..10).map(|_| grant_row(now)).collect())
            .await
            .unwrap();
        assert_eq!(f.log.prune().await.unwrap(), 7);
        let kept = f.rows().await;
        let of = |kind| {
            kept.iter()
                .filter(|e| e.record.principal_kind == kind)
                .count()
        };
        assert_eq!(of(PrincipalKind::Operator), 2, "{kept:?}");
        assert_eq!(of(PrincipalKind::Grant), 3, "{kept:?}");
        // The grant's newest rows are the ones kept.
        let ids: Vec<i64> = kept
            .iter()
            .filter(|e| e.record.principal_kind == PrincipalKind::Grant)
            .map(|e| e.id)
            .collect();
        assert!(ids.iter().all(|&id| id > 9), "{ids:?}");
        // An operator past the cap is pruned to it in the same way.
        f.log
            .write((0..4).map(|_| op_row(now)).collect())
            .await
            .unwrap();
        assert_eq!(f.log.prune().await.unwrap(), 3);
        let kept = f.rows().await;
        assert_eq!(kept.len(), 6, "{kept:?}");
    }

    /// A write whose ids cross a multiple of the prune stride prunes too.
    #[tokio::test]
    async fn a_write_crossing_the_stride_prunes() {
        let f = Clocked::new(AuditLimits {
            max_rows: 10,
            ..AuditLimits::default()
        })
        .await;
        let now = *f.now.lock().unwrap();
        let n = usize::try_from(PRUNE_EVERY_ROWS).unwrap();
        f.log
            .write((0..n - 1).map(|_| f.row_at(now)).collect())
            .await
            .unwrap();
        let count = || async {
            f.log
                .store
                .call(|c| {
                    Ok::<i64, StoreError>(
                        c.query_row("SELECT count(*) FROM audit", [], |r| r.get(0))?,
                    )
                })
                .await
                .unwrap()
        };
        assert_eq!(count().await, i64::try_from(n - 1).unwrap());
        f.log.write(vec![f.row_at(now)]).await.unwrap();
        assert_eq!(count().await, 10);
    }

    /// Past the per-minute cap a grant's refusals are counted, not stored,
    /// and the count lands as one row once the minute is over; operator
    /// refusals and allowed calls are never capped.
    #[tokio::test]
    async fn refusals_past_the_cap_are_coalesced_into_one_row() {
        let f = Clocked::new(AuditLimits {
            denials_per_minute: 2,
            ..AuditLimits::default()
        })
        .await;
        let g = grant();
        for _ in 0..5 {
            f.log
                .record(AuditRecord::refused(&g, "homelab_compose", "out of scope"))
                .await;
        }
        f.log
            .record(AuditRecord::refused(&operator(), "homelab_compose", "x"))
            .await;
        f.log
            .record(AuditRecord::for_call(&g, "homelab_logs", &[]))
            .await;
        let rows = f.rows().await;
        let grant_denials = |rows: &[AuditEntry]| {
            rows.iter()
                .filter(|e| {
                    e.record.grant_id.is_some()
                        && e.record.decision == AuditDecision::Deny
                        && e.record.tool == "homelab_compose"
                })
                .count()
        };
        assert_eq!(grant_denials(&rows), 2);
        assert_eq!(rows.len(), 4, "2 grant refusals, the operator's, the allow");
        assert!(!rows.iter().any(|e| e.record.tool == SUPPRESSED_TOOL));

        // The next minute: the next write carries the summary first.
        f.advance(jiff::SignedDuration::from_secs(60));
        f.log
            .record(AuditRecord::refused(&g, "homelab_compose", "out of scope"))
            .await;
        let rows = f.rows().await;
        let summary: Vec<&AuditEntry> = rows
            .iter()
            .filter(|e| e.record.tool == SUPPRESSED_TOOL)
            .collect();
        assert_eq!(summary.len(), 1);
        let s = &summary[0].record;
        assert_eq!(s.grant_id.as_deref(), Some("grt_00000000000000aa"));
        assert_eq!(s.decision, AuditDecision::Deny);
        assert_eq!(s.target.as_ref().unwrap()["count"], 3);
        assert_eq!(
            grant_denials(&rows),
            3,
            "the new minute's refusal is stored"
        );
    }

    /// With no further write, the maintenance round writes the summary.
    #[tokio::test]
    async fn maintenance_flushes_a_closed_minutes_summary() {
        let f = Clocked::new(AuditLimits {
            denials_per_minute: 1,
            ..AuditLimits::default()
        })
        .await;
        let g = grant();
        for _ in 0..3 {
            f.log
                .record(AuditRecord::refused(&g, "homelab_compose", "x"))
                .await;
        }
        f.log.maintain().await;
        assert!(
            !f.rows()
                .await
                .iter()
                .any(|e| e.record.tool == SUPPRESSED_TOOL),
            "the minute is still open"
        );
        f.advance(jiff::SignedDuration::from_secs(61));
        f.log.maintain().await;
        let rows = f.rows().await;
        let s = rows
            .iter()
            .find(|e| e.record.tool == SUPPRESSED_TOOL)
            .expect("summary row");
        assert_eq!(s.record.target.as_ref().unwrap()["count"], 2);
    }

    /// The forge-log allowance is per grant and per minute; a batch that
    /// does not fit is refused whole.
    #[tokio::test]
    async fn forge_lines_are_limited_per_grant_and_minute() {
        let f = Clocked::new(AuditLimits {
            forge_lines_per_minute: 5,
            ..AuditLimits::default()
        })
        .await;
        f.log.admit_forge_lines("grt_a", "a", 3).unwrap();
        f.advance(jiff::SignedDuration::from_secs(20));
        let limited = f.log.admit_forge_lines("grt_a", "a", 3).unwrap_err();
        assert_eq!(limited.retry_after, 40);
        // The refused batch counted nothing.
        f.log.admit_forge_lines("grt_a", "a", 2).unwrap();
        f.log.admit_forge_lines("grt_b", "b", 5).unwrap();
        f.advance(jiff::SignedDuration::from_secs(40));
        f.log.admit_forge_lines("grt_a", "a", 5).unwrap();
    }

    #[test]
    fn limits_come_from_the_environment_or_default() {
        let none = |_: &str| None;
        assert_eq!(
            AuditLimits::from_lookup(none).unwrap(),
            AuditLimits::default()
        );
        let set = |var: &str| match var {
            RETENTION_DAYS_VAR => Some("7".to_string()),
            MAX_ROWS_VAR => Some(" 5000 ".to_string()),
            DENIALS_PER_MINUTE_VAR => Some(String::new()),
            _ => None,
        };
        let l = AuditLimits::from_lookup(set).unwrap();
        assert_eq!((l.retention_days, l.max_rows), (7, 5000));
        assert_eq!(l.denials_per_minute, DEFAULT_DENIALS_PER_MINUTE);
        for bad in ["0", "-1", "ten", "1.5"] {
            let err = AuditLimits::from_lookup(|var: &str| {
                (var == FORGE_LINES_PER_MINUTE_VAR).then(|| bad.to_string())
            })
            .unwrap_err();
            assert_eq!(err.var, FORGE_LINES_PER_MINUTE_VAR, "{bad}");
        }
    }
}
