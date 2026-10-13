//! Grant status reports: `homelab_report_status`, with which an agent holding
//! a grant tells the operator it is done, blocked or has a question, and the
//! `grant_reports` table the administration tools read them from.
//!
//! The tool takes no grant name: a report is always about the caller's own
//! grant, the one its token belongs to. It is served only to a grant
//! principal whose spec lists [`REPORT_OP`] (target `global`), and only with
//! a state directory; an operator is refused (`not_a_grant`). Every argument is
//! a validated value before anything is stored. At most
//! [`REPORTS_KEPT_PER_GRANT`] reports are kept per grant; a new one past that
//! removes the oldest in the same transaction.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use hlctrl_core::HlError;
use hlctrl_core::op_target::OpTarget;
use rmcp::schemars;
use rusqlite::{Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::admin::{chain, state_unavailable};
use crate::grants::GrantId;
use crate::principal::Principal;
use crate::store::{Store, StoreError};
use crate::{HomelabServer, err_json};

/// The op key of `homelab_report_status`.
pub const REPORT_OP: &str = "report.status";
/// Longest report message, in characters.
pub const MAX_MESSAGE_CHARS: usize = 2000;
/// Longest report link, in bytes.
pub const MAX_LINK_LEN: usize = 2048;
/// Reports kept per grant; older ones are removed when a new one is stored.
pub const REPORTS_KEPT_PER_GRANT: u32 = 200;
/// Reports `homelab_grant_show` returns, newest first.
pub const REPORTS_SHOWN: u32 = 20;

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/// What the agent reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    /// The task is finished.
    Done,
    /// The agent cannot continue without the operator.
    Blocked,
    /// The agent has a question for the operator.
    Question,
}

impl ReportStatus {
    fn as_str(self) -> &'static str {
        match self {
            ReportStatus::Done => "done",
            ReportStatus::Blocked => "blocked",
            ReportStatus::Question => "question",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "done" => Some(ReportStatus::Done),
            "blocked" => Some(ReportStatus::Blocked),
            "question" => Some(ReportStatus::Question),
            _ => None,
        }
    }
}

/// A report message: 1 to [`MAX_MESSAGE_CHARS`] characters, no control
/// character other than a newline. Kept exactly as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportMessage(String);

impl ReportMessage {
    pub fn parse(value: &str) -> Result<Self, String> {
        let n = value.chars().count();
        if n == 0 || n > MAX_MESSAGE_CHARS {
            return Err(format!(
                "message must be 1 to {MAX_MESSAGE_CHARS} characters, got {n}"
            ));
        }
        if value.chars().any(|c| c.is_control() && c != '\n') {
            return Err(
                "message must contain no control character other than a newline".to_string(),
            );
        }
        Ok(Self(value.to_string()))
    }
}

/// A link the report points at: an absolute `http` or `https` URL with a
/// host and no user name or password, at most [`MAX_LINK_LEN`] bytes, with
/// no whitespace or control character (the URL parser would otherwise drop
/// some silently). Kept exactly as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportLink(String);

impl ReportLink {
    pub fn parse(value: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("link {value:?} is invalid: {why}");
        if value.is_empty() || value.len() > MAX_LINK_LEN {
            return Err(bad(&format!("must be 1 to {MAX_LINK_LEN} bytes")));
        }
        if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(bad("contains whitespace or a control character"));
        }
        let url = reqwest::Url::parse(value).map_err(|e| bad(&e.to_string()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(bad("the scheme must be http or https"));
        }
        if url.host_str().is_none_or(str::is_empty) {
            return Err(bad("no host"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(bad("must not carry a user name or password"));
        }
        Ok(Self(value.to_string()))
    }
}

/// One stored report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantReport {
    pub id: i64,
    pub at: DateTime<Utc>,
    pub status: ReportStatus,
    pub message: String,
    /// `null` when the report has no link.
    pub link: Option<String>,
}

/// A report store failure.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("stored report {id} cannot be read: {what}")]
    Corrupt { id: i64, what: &'static str },
}

impl From<rusqlite::Error> for ReportError {
    fn from(e: rusqlite::Error) -> Self {
        ReportError::Store(StoreError::Sqlite(e))
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// The `grant_reports` table over the state [`Store`]. Cheap to clone.
#[derive(Clone, Debug)]
pub struct ReportLog {
    store: Arc<Store>,
}

const REPORT_COLUMNS: &str = "id, grant_id, at, status, message, link";

struct RawReport {
    id: i64,
    grant_id: String,
    at: i64,
    status: String,
    message: String,
    link: Option<String>,
}

impl RawReport {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            grant_id: r.get(1)?,
            at: r.get(2)?,
            status: r.get(3)?,
            message: r.get(4)?,
            link: r.get(5)?,
        })
    }

    fn into_report(self) -> Result<(String, GrantReport), ReportError> {
        let corrupt = |what| ReportError::Corrupt { id: self.id, what };
        let at = DateTime::from_timestamp(self.at, 0).ok_or_else(|| corrupt("timestamp"))?;
        let status = ReportStatus::parse(&self.status).ok_or_else(|| corrupt("status"))?;
        Ok((
            self.grant_id,
            GrantReport {
                id: self.id,
                at,
                status,
                message: self.message,
                link: self.link,
            },
        ))
    }
}

impl ReportLog {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    /// Store a report on `grant`, keeping only its newest
    /// [`REPORTS_KEPT_PER_GRANT`], in one transaction.
    pub async fn add(
        &self,
        grant: &GrantId,
        status: ReportStatus,
        message: ReportMessage,
        link: Option<ReportLink>,
    ) -> Result<GrantReport, ReportError> {
        let at = Utc::now();
        let at = DateTime::from_timestamp(at.timestamp(), 0).unwrap_or(at);
        let key = grant.as_str().to_string();
        let (message, link) = (message.0, link.map(|l| l.0));
        self.store
            .call(move |c| {
                let tx = c.transaction()?;
                tx.execute(
                    "INSERT INTO grant_reports (grant_id, at, status, message, link) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![key, at.timestamp(), status.as_str(), message, link],
                )?;
                let id = tx.last_insert_rowid();
                tx.execute(
                    "DELETE FROM grant_reports WHERE grant_id = ?1 AND id NOT IN \
                     (SELECT id FROM grant_reports WHERE grant_id = ?1 \
                      ORDER BY id DESC LIMIT ?2)",
                    params![key, REPORTS_KEPT_PER_GRANT],
                )?;
                tx.commit()?;
                Ok::<_, ReportError>(GrantReport {
                    id,
                    at,
                    status,
                    message,
                    link,
                })
            })
            .await
    }

    /// The newest report of every grant that has one, by grant id.
    pub async fn latest(&self) -> Result<HashMap<String, GrantReport>, ReportError> {
        self.store
            .call(|c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {REPORT_COLUMNS} FROM grant_reports \
                     WHERE id IN (SELECT max(id) FROM grant_reports GROUP BY grant_id)"
                ))?;
                let rows = stmt.query_map([], RawReport::from_row)?;
                let mut out = HashMap::new();
                for r in rows {
                    let (grant, report) = r?.into_report()?;
                    out.insert(grant, report);
                }
                Ok::<_, ReportError>(out)
            })
            .await
    }

    /// `grant`'s newest `limit` reports, newest first.
    pub async fn recent(
        &self,
        grant: &GrantId,
        limit: u32,
    ) -> Result<Vec<GrantReport>, ReportError> {
        let key = grant.as_str().to_string();
        self.store
            .call(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {REPORT_COLUMNS} FROM grant_reports WHERE grant_id = ?1 \
                     ORDER BY id DESC LIMIT ?2"
                ))?;
                let rows = stmt.query_map(params![key, limit], RawReport::from_row)?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?.into_report()?.1);
                }
                Ok::<_, ReportError>(out)
            })
            .await
    }
}

// ---------------------------------------------------------------------------
// The tool
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportStatusParams {
    /// `done`, `blocked` or `question`.
    pub status: ReportStatus,
    /// What the operator should know: 1-2000 characters, no control
    /// character other than a newline.
    pub message: String,
    /// Optional `http`/`https` URL the report points at (a pull request, an
    /// issue), at most 2048 bytes, no user name or password.
    #[serde(default)]
    pub link: Option<String>,
}

fn invalid_input(message: String) -> Value {
    err_json(&HlError::InvalidInput { message })
}

/// The envelope of a report store failure; the edge where a
/// [`ReportError`] becomes text.
pub(crate) fn report_err_json(e: &ReportError) -> Value {
    json!({
        "error": "state_store_failed",
        "message": chain(e),
    })
}

impl HomelabServer {
    /// The report log; `None` without a state directory.
    pub(crate) fn report_log(&self) -> Option<ReportLog> {
        self.store.as_ref().map(|s| ReportLog::new(Arc::clone(s)))
    }

    pub(crate) async fn report_status(&self, p: ReportStatusParams) -> Value {
        let result: Result<Value, Value> = async {
            let caller = Self::caller().map_err(|e| err_json(&e))?;
            let Principal::Grant(grant) = &caller else {
                return Err(json!({
                    "error": "not_a_grant",
                    "message": "homelab_report_status reports on the caller's own grant; \
                                only a grant token on /mcp/grant can call it",
                }));
            };
            let log = self.report_log().ok_or_else(state_unavailable)?;
            let message = ReportMessage::parse(&p.message).map_err(invalid_input)?;
            let link = p
                .link
                .as_deref()
                .map(ReportLink::parse)
                .transpose()
                .map_err(invalid_input)?;
            self.authorize(&caller, REPORT_OP, &OpTarget::Global)
                .map_err(|e| err_json(&e))?;
            let report = log
                .add(&grant.id, p.status, message, link)
                .await
                .map_err(|e| report_err_json(&e))?;
            Ok(json!({
                "reported": true,
                "grant_id": grant.id,
                "report": report,
            }))
        }
        .await;
        result.unwrap_or_else(|e| e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_bounded_and_single_purpose() {
        ReportMessage::parse("done: PR opened\nsee link").unwrap();
        ReportMessage::parse(&"é".repeat(MAX_MESSAGE_CHARS)).unwrap();
        for bad in [
            String::new(),
            "x".repeat(MAX_MESSAGE_CHARS + 1),
            "tab\there".into(),
            "cr\r\n".into(),
            "nul\0".into(),
            "esc\u{1b}[31m".into(),
        ] {
            assert!(ReportMessage::parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn links_are_http_urls_kept_as_given() {
        for ok in [
            "https://git.example.org/o/r/pulls/12",
            "http://host:3000/x?y=1#z",
        ] {
            assert_eq!(ReportLink::parse(ok).unwrap().0, ok);
        }
        for bad in [
            "",
            "ftp://host/x",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "/relative/path",
            "https://user:pw@host/x",
            "https://user@host/x",
            " https://host/x",
            "https://host/x\n",
            "https://host/a b",
            "https://host/a\tb",
            "https://",
            &format!("https://host/{}", "a".repeat(MAX_LINK_LEN)),
        ] {
            assert!(ReportLink::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn statuses_round_trip() {
        for s in [
            ReportStatus::Done,
            ReportStatus::Blocked,
            ReportStatus::Question,
        ] {
            assert_eq!(ReportStatus::parse(s.as_str()), Some(s));
            assert_eq!(serde_json::to_value(s).unwrap(), json!(s.as_str()));
        }
        assert!(serde_json::from_value::<ReportStatus>(json!("finished")).is_err());
    }
}
