//! Gitea push-webhook receiver for `hlctl-mcp`.
//!
//! Gitea POSTs `HMAC-SHA256(secret, raw_body)` in the `X-Gitea-Signature`
//! header (lowercase hex, no prefix).  On a valid push to the configured
//! branch the handler takes the write side of the data-guard `RwLock` and
//! runs `git pull --ff-only` on `data_root`, keeping the MCP server's local
//! clone fresh.
//!
//! When `HL_DATA_WEBHOOK_SECRET` is **unset** at startup the route is still
//! mounted but every request gets `503 Service Unavailable` — this prevents
//! a silently unauthenticated endpoint when the operator forgets the secret.

use std::{path::PathBuf, sync::Arc};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tracing::{error, info, warn};

use hlctl_core::git::GitRepo;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// State injected into the webhook route via `axum::extract::State`.
#[derive(Clone)]
pub struct WebhookState {
    /// Raw HMAC secret bytes.  `None` means the webhook is disabled.
    pub secret: Option<Vec<u8>>,
    /// Absolute path to the data-repo clone (`Config::data_root`).
    pub data_root: PathBuf,
    /// Branch we act on, e.g. `"master"`.
    pub target_branch: String,
    /// Shared RwLock — write-guard taken during `git pull`.
    pub data_guard: Arc<tokio::sync::RwLock<()>>,
}

// ---------------------------------------------------------------------------
// Pure decision logic (testable without a server or git repo)
// ---------------------------------------------------------------------------

/// Outcome of [`verify_and_decide`].
#[derive(Debug, PartialEq, Eq)]
pub enum WebhookDecision {
    /// Run `git pull` on the data repo.
    Pull,
    /// Valid request but nothing to do; carries a human-readable reason.
    Ignore(&'static str),
    /// Signature missing, invalid, or does not match.
    Unauthorized,
}

/// Pure function: verify the HMAC over `body`, inspect event + ref headers,
/// and decide what to do — with no I/O.
///
/// * `secret` — raw bytes of `HL_DATA_WEBHOOK_SECRET`
/// * `signature_header` — value of `X-Gitea-Signature` (lowercase hex)
/// * `event_header` — value of `X-Gitea-Event` (e.g. `"push"`, `"ping"`)
/// * `target_branch` — branch name without `refs/heads/` prefix (e.g. `"master"`)
/// * `body` — raw request body bytes (HMAC is computed over these)
pub fn verify_and_decide(
    secret: &[u8],
    signature_header: Option<&str>,
    event_header: Option<&str>,
    target_branch: &str,
    body: &[u8],
) -> WebhookDecision {
    // 1. Signature must be present and hex-decodable.
    let sig_hex = match signature_header {
        Some(h) => h,
        None => return WebhookDecision::Unauthorized,
    };
    let sig_bytes = match hex::decode(sig_hex) {
        Ok(b) => b,
        Err(_) => return WebhookDecision::Unauthorized,
    };

    // 2. Verify HMAC-SHA256 (constant-time via `Mac::verify_slice`).
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(body);
    if mac.verify_slice(&sig_bytes).is_err() {
        return WebhookDecision::Unauthorized;
    }

    // 3. Only act on push events.
    if event_header != Some("push") {
        return WebhookDecision::Ignore("non-push event");
    }

    // 4. Parse the `ref` field from JSON and check branch.
    let target_ref = format!("refs/heads/{target_branch}");
    let pushed_ref: Option<String> = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("ref").and_then(|r| r.as_str()).map(str::to_owned));

    match pushed_ref {
        None => WebhookDecision::Ignore("unparseable payload"),
        Some(r) if r != target_ref => WebhookDecision::Ignore("other branch"),
        _ => WebhookDecision::Pull,
    }
}

// ---------------------------------------------------------------------------
// Axum handler
// ---------------------------------------------------------------------------

/// Axum handler for `POST /webhook/gitea`.
///
/// Extracts raw body bytes, delegates to [`verify_and_decide`], then
/// optionally pulls the data repo behind the write side of `data_guard`.
pub async fn handle(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // If the secret was not configured, return 503 immediately.
    let secret = match &state.secret {
        Some(s) => s.clone(),
        None => {
            warn!("gitea webhook received but HL_DATA_WEBHOOK_SECRET is not set — returning 503");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "webhook disabled: HL_DATA_WEBHOOK_SECRET not configured",
            )
                .into_response();
        }
    };

    let sig = headers
        .get("x-gitea-signature")
        .and_then(|v| v.to_str().ok());
    let event = headers.get("x-gitea-event").and_then(|v| v.to_str().ok());

    match verify_and_decide(&secret, sig, event, &state.target_branch, &body) {
        WebhookDecision::Unauthorized => {
            warn!("gitea webhook: unauthorized (bad/missing signature)");
            (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
        }

        WebhookDecision::Ignore(reason) => {
            info!(reason, "gitea webhook: ignoring event");
            (StatusCode::OK, reason).into_response()
        }

        WebhookDecision::Pull => {
            info!("gitea webhook: valid push — acquiring write guard and pulling");
            // Take write guard for the duration of the pull.
            let _guard = state.data_guard.write().await;
            let repo = GitRepo::new(&state.data_root);
            match repo.pull().await {
                Ok(()) => {
                    info!("gitea webhook: git pull succeeded");
                    (StatusCode::OK, "pulled").into_response()
                }
                Err(e) => {
                    error!(error = %e, "gitea webhook: git pull failed");
                    (StatusCode::INTERNAL_SERVER_ERROR, "git pull failed").into_response()
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    const SECRET: &[u8] = b"test-secret";
    const BRANCH: &str = "master";

    /// Compute HMAC-SHA256(secret, body) and return lowercase hex.
    fn make_sig(secret: &[u8], body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }

    fn push_body(branch: &str) -> Vec<u8> {
        format!(r#"{{"ref":"refs/heads/{branch}","commits":[]}}"#).into_bytes()
    }

    // 1. Valid signature + push to target branch → Pull.
    #[test]
    fn valid_push_to_target_branch_returns_pull() {
        let body = push_body(BRANCH);
        let sig = make_sig(SECRET, &body);
        assert_eq!(
            verify_and_decide(SECRET, Some(&sig), Some("push"), BRANCH, &body),
            WebhookDecision::Pull,
        );
    }

    // 2. Valid signature + push to a different branch → Ignore.
    #[test]
    fn valid_push_to_other_branch_returns_ignore() {
        let body = push_body("develop");
        let sig = make_sig(SECRET, &body);
        let result = verify_and_decide(SECRET, Some(&sig), Some("push"), BRANCH, &body);
        assert!(matches!(result, WebhookDecision::Ignore(_)));
    }

    // 3. Valid signature + non-push event ("ping") → Ignore.
    #[test]
    fn non_push_event_returns_ignore() {
        let body = b"{}";
        let sig = make_sig(SECRET, body);
        let result = verify_and_decide(SECRET, Some(&sig), Some("ping"), BRANCH, body);
        assert!(matches!(result, WebhookDecision::Ignore(_)));
    }

    // 4. Tampered body → Unauthorized.
    #[test]
    fn tampered_body_returns_unauthorized() {
        let body = push_body(BRANCH);
        // Signature computed over different bytes.
        let sig = make_sig(SECRET, b"different body");
        assert_eq!(
            verify_and_decide(SECRET, Some(&sig), Some("push"), BRANCH, &body),
            WebhookDecision::Unauthorized,
        );
    }

    // 5. Garbage signature hex → Unauthorized.
    #[test]
    fn garbage_signature_returns_unauthorized() {
        let body = push_body(BRANCH);
        assert_eq!(
            verify_and_decide(SECRET, Some("notvalidhex!!!"), Some("push"), BRANCH, &body),
            WebhookDecision::Unauthorized,
        );
    }

    // 6. Missing X-Gitea-Signature header → Unauthorized.
    #[test]
    fn missing_signature_returns_unauthorized() {
        let body = push_body(BRANCH);
        assert_eq!(
            verify_and_decide(SECRET, None, Some("push"), BRANCH, &body),
            WebhookDecision::Unauthorized,
        );
    }

    // 7. Malformed JSON body but valid signature on a push → Ignore("unparseable payload").
    #[test]
    fn malformed_json_body_returns_ignore() {
        let body = b"not json at all {{{";
        let sig = make_sig(SECRET, body);
        let result = verify_and_decide(SECRET, Some(&sig), Some("push"), BRANCH, body);
        // Must not panic; body is valid-sig push but unparseable.
        assert!(matches!(
            result,
            WebhookDecision::Ignore("unparseable payload")
        ));
    }
}
