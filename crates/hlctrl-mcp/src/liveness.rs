//! `GET /mcp/grant/sandbox-agent/liveness`: whether the grant a sandbox
//! sidecar holds is still live.
//!
//! The agent-sandbox sidecar polls this with its grant token and stops
//! injecting forge credentials once the answer is `live: false`; on any other
//! answer (a 5xx, no answer) it keeps its last one. So the endpoint answers
//! for an inactive grant too, which the grant route's own middleware
//! (`principal::grant_principal`, 401 for anything not active) would not: it
//! is mounted beside that middleware, never behind it.
//!
//! The presented token is taken by the grant route's rule
//! (`principal::presented_grant_token`: at least one grant token, every one
//! the same). It is looked up whatever the grant's status
//! ([`GrantStore::lookup`]):
//!
//! | outcome | answer |
//! |---|---|
//! | active grant | 200 `{"live": true, "expires_at"}` |
//! | revoked or expired grant | 200 `{"live": false, "expires_at", "reason": "revoked" \| "expired"}` |
//! | no grant token, two different ones, a malformed or unknown one | 401 |
//! | the state database failed | 503 |
//!
//! `expires_at` is RFC 3339, or `null` for a grant without an expiry. Every
//! answer carries `Cache-Control: no-store`. A poll is not audited (it acts
//! on nothing); it is logged at `debug`.

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tracing::{debug, error};

use crate::grants::{GrantError, GrantStatus, GrantStore};
use crate::principal;

/// Path of the sidecar's liveness poll: `sandbox-agent/liveness` beneath the
/// grant route ([`principal::GRANT_PATH`]), where the agent-sandbox sidecar
/// joins it onto its controller URL.
pub const LIVENESS_PATH: &str = "/mcp/grant/sandbox-agent/liveness";

/// `response` with `Cache-Control: no-store`: a liveness answer is true only
/// when it is given.
fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET` [`LIVENESS_PATH`]; see the module doc.
pub async fn liveness(State(grants): State<GrantStore>, headers: HeaderMap) -> Response {
    let token = match principal::presented_grant_token(&headers) {
        Ok(token) => token,
        Err(why) => {
            debug!(?why, "liveness poll without a single grant token; refused");
            return no_store(principal::unauthorized());
        }
    };
    let grant = match grants.lookup(token).await {
        Ok(grant) => grant,
        Err(e @ (GrantError::TokenMalformed | GrantError::TokenUnknown)) => {
            debug!(error = %e, "liveness poll with an unusable grant token; refused");
            return no_store(principal::unauthorized());
        }
        Err(e) => {
            error!(
                error = &e as &(dyn std::error::Error + 'static),
                "liveness poll: the grant could not be read"
            );
            return no_store(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    };
    let status = grant.status(grants.now_utc());
    debug!(grant = %grant.id, ?status, "liveness poll");
    let body = match status {
        GrantStatus::Active => json!({"live": true, "expires_at": grant.expires_at}),
        GrantStatus::Revoked | GrantStatus::Expired => json!({
            "live": false,
            "expires_at": grant.expires_at,
            "reason": status,
        }),
    };
    no_store(axum::Json(body).into_response())
}
