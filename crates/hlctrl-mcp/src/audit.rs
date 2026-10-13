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
use chrono::{DateTime, Utc};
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
    pub allowed: bool,
}

tokio::task_local! {
    static NOTES: Mutex<Vec<Noted>>;
}

/// Note a decision against the call being served; nothing outside
/// [`collect`].
pub fn note(op: &str, target: Value, allowed: bool) {
    let _ = NOTES.try_with(|notes| {
        notes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(Noted {
                op: op.to_string(),
                target,
                allowed,
            });
    });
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
}

impl PrincipalKind {
    fn as_str(self) -> &'static str {
        match self {
            PrincipalKind::Operator => "operator",
            PrincipalKind::Grant => "grant",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "operator" => Some(PrincipalKind::Operator),
            "grant" => Some(PrincipalKind::Grant),
            _ => None,
        }
    }
}

/// One audit row, as written.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditRecord {
    pub at: DateTime<Utc>,
    pub principal_kind: PrincipalKind,
    /// [`Principal::audit_name`].
    pub principal: String,
    /// The grant's id, for a grant principal.
    pub grant_id: Option<String>,
    pub tool: String,
    /// The op keys concerned, comma-separated.
    pub op: Option<String>,
    /// What the call resolved to (an `OpTarget`, or an administration
    /// tool's subject), as JSON.
    pub target: Option<Value>,
    pub decision: AuditDecision,
    /// Why the call was refused; `None` for an allowed call.
    pub reason: Option<String>,
}

impl AuditRecord {
    fn base(principal: &Principal, tool: &str) -> Self {
        let (principal_kind, grant_id) = match principal {
            Principal::Operator { .. } => (PrincipalKind::Operator, None),
            Principal::Grant(g) => (PrincipalKind::Grant, Some(g.id.to_string())),
        };
        Self {
            at: Utc::now(),
            principal_kind,
            principal: principal.audit_name(),
            grant_id,
            tool: tool.to_string(),
            op: crate::ops::for_tool(tool).map(|e| e.ops.join(",")),
            target: None,
            decision: AuditDecision::Allow,
            reason: None,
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
    /// refused decision makes the row a denial, of that op on that target.
    /// Otherwise the row allows the ops noted, on the last target noted;
    /// a call that noted nothing (a list, or one that failed before its
    /// target resolved) carries the tool's ops and no target.
    pub fn for_call(principal: &Principal, tool: &str, notes: &[Noted]) -> Self {
        let base = Self::base(principal, tool);
        if let Some(denied) = notes.iter().find(|n| !n.allowed) {
            return Self {
                op: Some(denied.op.clone()),
                target: Some(denied.target.clone()),
                decision: AuditDecision::Deny,
                reason: Some("forbidden_by_grant".to_string()),
                ..base
            };
        }
        let Some(last) = notes.last() else {
            return base;
        };
        let mut ops: Vec<&str> = Vec::new();
        for n in notes {
            if !ops.contains(&n.op.as_str()) {
                ops.push(&n.op);
            }
        }
        Self {
            op: Some(ops.join(",")),
            target: Some(last.target.clone()),
            ..base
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
    pub since: Option<DateTime<Utc>>,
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

/// The audit log over the state [`Store`]. Cheap to clone.
#[derive(Clone, Debug)]
pub struct AuditLog {
    store: Arc<Store>,
}

const INSERT: &str = "INSERT INTO audit (at, principal_kind, principal, grant_id, tool, op, \
                      target, decision, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";

fn insert(tx: &rusqlite::Connection, r: &AuditRecord) -> rusqlite::Result<()> {
    tx.execute(
        INSERT,
        params![
            r.at.timestamp(),
            r.principal_kind.as_str(),
            r.principal,
            r.grant_id,
            r.tool,
            r.op,
            r.target.as_ref().map(Value::to_string),
            r.decision.as_str(),
            r.reason,
        ],
    )?;
    Ok(())
}

impl AuditLog {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    /// Write `records` in one transaction: all of them or none.
    pub async fn record_all(&self, records: Vec<AuditRecord>) -> Result<(), StoreError> {
        let n = records.len();
        let result = self
            .store
            .call(move |c| {
                let tx = c.transaction()?;
                for r in &records {
                    insert(&tx, r)?;
                }
                tx.commit()?;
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
        let mut rows = self
            .store
            .call(move |c| {
                let mut stmt = c.prepare(
                    "SELECT id, at, principal_kind, principal, grant_id, tool, op, target, \
                     decision, reason FROM audit \
                     WHERE (?1 IS NULL OR principal = ?1 OR grant_id = ?1) \
                       AND (?2 IS NULL OR tool = ?2) \
                       AND (?3 IS NULL OR at >= ?3) \
                       AND (?4 IS NULL OR id < ?4) \
                     ORDER BY id DESC LIMIT ?5",
                )?;
                let raw = stmt.query_map(
                    params![
                        q.principal,
                        q.tool,
                        q.since.map(|t| t.timestamp()),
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
        })
    }

    fn into_entry(self) -> Result<AuditEntry, AuditError> {
        let corrupt = |what| AuditError::Corrupt { id: self.id, what };
        let at = DateTime::from_timestamp(self.at, 0).ok_or_else(|| corrupt("timestamp"))?;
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
                grant_id: self.grant_id,
                tool: self.tool,
                op: self.op,
                target,
                decision,
                reason: self.reason,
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
                "kind": "forge_request",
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
pub async fn ingest_forge_log(
    State(audit): State<AuditLog>,
    Extension(principal): Extension<Principal>,
    body: Bytes,
) -> Response {
    if !matches!(principal, Principal::Grant(_)) {
        error!("forge log reached the handler without a grant principal; refused");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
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

    fn grant() -> Principal {
        let now = Utc::now();
        Principal::Grant(Arc::new(Grant {
            id: GrantId::parse("grt_00000000000000aa").unwrap(),
            label: GrantLabel::parse("sandbox one").unwrap(),
            spec: serde_json::from_value(json!({"allow": [{"ops": ["logs.read"],
                "target": {"kind": "node", "node": "charlie"}}]}))
            .unwrap(),
            spec_hash: String::new(),
            created_at: now,
            created_by: "oauth:op".into(),
            expires_at: Some(now + chrono::Duration::hours(1)),
            revoked: None,
        }))
    }

    fn operator() -> Principal {
        Principal::Operator {
            credential: OperatorCredential::OAuth,
            sub: Some("op".into()),
            scopes: vec![],
        }
    }

    async fn log() -> (tempfile::TempDir, AuditLog) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).await.unwrap());
        (dir, AuditLog::new(store))
    }

    #[tokio::test]
    async fn notes_are_collected_per_call_only() {
        note("compose.up", json!({}), true); // outside any call: dropped
        let ((), notes) = collect(async {
            note("logs.read", json!({"kind": "global"}), true);
            note("logs.read", json!({"kind": "global"}), false);
        })
        .await;
        assert_eq!(notes.len(), 2);
        assert!(!notes[1].allowed);
    }

    #[test]
    fn a_call_row_follows_its_decisions() {
        let p = operator();
        // Nothing noted: the tool's ops, no target.
        let r = AuditRecord::for_call(&p, "homelab_compose", &[]);
        assert_eq!(r.decision, AuditDecision::Allow);
        assert_eq!(
            r.op.as_deref(),
            Some("compose.up,compose.start,compose.stop,compose.restart")
        );
        assert_eq!(r.target, None);
        assert_eq!(r.principal, "oauth:op");
        assert_eq!(r.grant_id, None);

        let t = json!({"kind": "project", "node": "charlie", "project": "jellyfin"});
        let allowed = Noted {
            op: "compose.restart".into(),
            target: t.clone(),
            allowed: true,
        };
        let r = AuditRecord::for_call(&p, "homelab_compose", std::slice::from_ref(&allowed));
        assert_eq!(r.op.as_deref(), Some("compose.restart"));
        assert_eq!(r.target, Some(t.clone()));
        assert_eq!(r.reason, None);

        let denied = Noted {
            allowed: false,
            ..allowed.clone()
        };
        let g = grant();
        let r = AuditRecord::for_call(&g, "homelab_compose", &[allowed, denied]);
        assert_eq!(r.decision, AuditDecision::Deny);
        assert_eq!(r.reason.as_deref(), Some("forbidden_by_grant"));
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
                since: Some(Utc::now() + chrono::Duration::hours(1)),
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
        assert_eq!(r.target.as_ref().unwrap()["kind"], "forge_request");
    }
}
