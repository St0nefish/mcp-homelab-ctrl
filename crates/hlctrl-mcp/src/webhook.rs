//! Gitea push-webhook receiver for `hlctrl-mcp`.
//!
//! Gitea POSTs `HMAC-SHA256(secret, raw_body)` in the `X-Gitea-Signature`
//! header (lowercase hex, no prefix).  On a valid push to the configured
//! branch the handler takes the write side of the data-guard `RwLock` and
//! runs `git pull --ff-only` on `state_root`, keeping the MCP server's local
//! clone fresh.
//!
//! When `HL_STATE_WEBHOOK_SECRET` is **unset** at startup the route is still
//! mounted but every request gets `503 Service Unavailable` — this prevents
//! a silently unauthenticated endpoint when the operator forgets the secret.
//!
//! # Replay protection
//! Each webhook delivery carries a unique `X-Gitea-Delivery` UUID assigned
//! by Gitea.  The handler tracks recently-seen UUIDs in a bounded in-memory
//! set (5-minute retention window).  A repeated delivery is acknowledged with
//! 200 (idempotent) without running a second `git pull`.
//!
//! # Pull timeout
//! `git pull` is wrapped in a 30-second `tokio::time::timeout`.  If the pull
//! stalls the write lock is released immediately and the handler returns 503
//! so Gitea retries later, preventing the MCP read side from blocking.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tracing::{error, info, warn};

use hlctrl_core::git::GitRepo;

// ---------------------------------------------------------------------------
// Git-pull error classification
// ---------------------------------------------------------------------------

/// Classification of a `git pull --ff-only` failure for HTTP response mapping.
#[derive(Debug, PartialEq, Eq)]
pub enum PullError {
    /// A transient network / connectivity problem (DNS, TCP, SSH transport).
    /// The operation is retryable — return 503 so Gitea will retry later.
    NetworkTransient,
    /// The local branch has diverged from the remote (non-fast-forward).
    /// Retrying will never fix this — manual `git reset` or force-push is
    /// required.  Return a client-error response (409 Conflict) so Gitea
    /// stops retrying.
    DivergentHistory,
    /// Any other git failure (unexpected exit code, corrupt objects, …).
    /// Return 500 with the original error message.
    Other,
}

/// Inspect the stderr message embedded in an `HlError::Git` string to classify
/// a `git pull --ff-only` failure.
///
/// `msg` should be the `Display` representation of the `HlError::Git` value
/// (or just the raw stderr).  The patterns are matched **case-insensitively**
/// against known git output strings.
///
/// # Pattern rationale
/// - **Non-ff / diverged**: git prints "Not possible to fast-forward, aborting"
///   or "fatal: Not possible to fast-forward" when `--ff-only` is set and the
///   local branch has diverged.  It also prints "rejected … (non-fast-forward)"
///   from the fetch negotiation.  These are checked first as unambiguous.
/// - **Network/transient**: git prints messages containing substrings like
///   "Could not resolve host", "connection timed out", "Connection refused",
///   "unable to access", "ssh: connect", "Network is unreachable",
///   "The remote end hung up unexpectedly" (mid-stream).
pub fn classify_pull_error(msg: &str) -> PullError {
    let lower = msg.to_ascii_lowercase();

    // Non-ff / diverged history — check first (unambiguous git message).
    //
    // "rejected" alone is deliberately NOT included here.  A bare
    // `.contains("rejected")` also matches "remote rejected" (pre-receive hook
    // decline, push policy, etc.) which is a TRANSIENT server-side error — not a
    // permanent divergence that requires manual `git reset`.  Misclassifying it
    // as DivergentHistory makes Gitea stop retrying, so the deploy clone silently
    // falls behind.  The genuine non-fast-forward rejection from git fetch already
    // contains "non-fast-forward", which is an unambiguous match for divergence.
    if lower.contains("not possible to fast-forward")
        || lower.contains("non-fast-forward")
        || lower.contains("diverged")
    {
        return PullError::DivergentHistory;
    }

    // Network / transient errors.
    if lower.contains("could not resolve host")
        || lower.contains("connection timed out")
        || lower.contains("connection refused")
        || lower.contains("unable to connect")
        || lower.contains("unable to access")
        || lower.contains("network is unreachable")
        || lower.contains("ssh: connect")
        || lower.contains("the remote end hung up unexpectedly")
        || lower.contains("timed out")
        || lower.contains("no route to host")
        || lower.contains("operation timed out")
    {
        return PullError::NetworkTransient;
    }

    PullError::Other
}

/// How long a delivery UUID is retained in the seen-set before being pruned.
const DELIVERY_WINDOW: Duration = Duration::from_secs(300);

/// Maximum number of delivery UUIDs retained in memory at once.
const MAX_DELIVERY_CACHE: usize = 512;

/// Timeout for the `git pull` subprocess before the write lock is released.
const PULL_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// State injected into the webhook route via `axum::extract::State`.
#[derive(Clone)]
pub struct WebhookState {
    /// Raw HMAC secret bytes.  `None` means the webhook is disabled.
    pub secret: Option<Vec<u8>>,
    /// Absolute path to the state-repo clone (`Config::state_root`).
    pub state_root: PathBuf,
    /// Branch we act on, e.g. `"master"`.
    pub target_branch: String,
    /// Shared RwLock — write-guard taken during `git pull`.
    pub state_guard: Arc<tokio::sync::RwLock<()>>,
    /// Replay-protection set: maps delivery UUID → arrival Instant.
    /// Protected by a `std::sync::Mutex` (microsecond hold only; never across
    /// an `.await` point).
    pub seen_deliveries: Arc<Mutex<HashMap<String, Instant>>>,
}

impl WebhookState {
    /// Create a new `WebhookState`, constructing the shared seen-deliveries set.
    pub fn new(
        secret: Option<Vec<u8>>,
        state_root: PathBuf,
        target_branch: String,
        state_guard: Arc<tokio::sync::RwLock<()>>,
    ) -> Self {
        Self {
            secret,
            state_root,
            target_branch,
            state_guard,
            seen_deliveries: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

// ---------------------------------------------------------------------------
// Pure decision logic (testable without a server or git repo)
// ---------------------------------------------------------------------------

/// Outcome of [`verify_and_decide`].
#[derive(Debug, PartialEq, Eq)]
pub enum WebhookDecision {
    /// Run `git pull` on the state repo.
    Pull,
    /// Valid request but nothing to do; carries a human-readable reason.
    Ignore(&'static str),
    /// Signature missing, invalid, or does not match.
    Unauthorized,
    /// Valid delivery UUID already seen — idempotent success, skip pull.
    AlreadySeen,
}

/// Pure function: verify the HMAC over `body`, inspect event + ref headers,
/// and decide what to do — with no I/O.
///
/// * `secret` — raw bytes of `HL_STATE_WEBHOOK_SECRET`
/// * `signature_header` — value of `X-Gitea-Signature` (lowercase hex)
/// * `event_header` — value of `X-Gitea-Event` (e.g. `"push"`, `"ping"`)
/// * `delivery_header` — value of `X-Gitea-Delivery` UUID (for replay protection)
/// * `target_branch` — branch name without `refs/heads/` prefix (e.g. `"master"`)
/// * `body` — raw request body bytes (HMAC is computed over these)
/// * `seen_deliveries` — mutable map of UUID → arrival time; pruned here
/// * `now` — current instant (injectable for testing)
#[allow(clippy::too_many_arguments)]
pub fn verify_and_decide(
    secret: &[u8],
    signature_header: Option<&str>,
    event_header: Option<&str>,
    delivery_header: Option<&str>,
    target_branch: &str,
    body: &[u8],
    seen_deliveries: &mut HashMap<String, Instant>,
    now: Instant,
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

    // 3. Replay check using X-Gitea-Delivery UUID.
    //
    // MC-1 fix: a missing or empty X-Gitea-Delivery header is a hard rejection.
    // Previously the `if let Some(...)` guard silently skipped replay protection
    // when the header was absent, allowing unlimited replays of any valid signed
    // webhook body.  Gitea always sets this header on real deliveries; an absent
    // header is a crafted or malformed request and must be rejected outright.
    let delivery_id = match delivery_header.filter(|d| !d.is_empty()) {
        Some(id) => id,
        None => return WebhookDecision::Unauthorized,
    };

    //    Prune stale entries first (entries older than DELIVERY_WINDOW).
    seen_deliveries.retain(|_, arrived| now.saturating_duration_since(*arrived) < DELIVERY_WINDOW);

    if seen_deliveries.contains_key(delivery_id) {
        // Already processed this delivery — return idempotent success.
        return WebhookDecision::AlreadySeen;
    }
    // Record the delivery.  Evict oldest if at cap.
    if seen_deliveries.len() >= MAX_DELIVERY_CACHE
        && let Some(oldest_key) = seen_deliveries
            .iter()
            .min_by_key(|(_, t)| *t)
            .map(|(k, _)| k.clone())
    {
        seen_deliveries.remove(&oldest_key);
    }
    seen_deliveries.insert(delivery_id.to_string(), now);

    // 4. Only act on push events.
    if event_header != Some("push") {
        return WebhookDecision::Ignore("non-push event");
    }

    // 5. Parse the `ref` field from JSON and check branch.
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
/// optionally pulls the state repo behind the write side of `state_guard`.
pub async fn handle(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // If the secret was not configured, return 503 immediately.
    let secret = match &state.secret {
        Some(s) => s.clone(),
        None => {
            warn!("gitea webhook received but HL_STATE_WEBHOOK_SECRET is not set — returning 503");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "webhook disabled: HL_STATE_WEBHOOK_SECRET not configured",
            )
                .into_response();
        }
    };

    let sig = headers
        .get("x-gitea-signature")
        .and_then(|v| v.to_str().ok());
    let event = headers.get("x-gitea-event").and_then(|v| v.to_str().ok());
    let delivery = headers
        .get("x-gitea-delivery")
        .and_then(|v| v.to_str().ok());

    let now = Instant::now();

    // Acquire the delivery-cache lock briefly to call verify_and_decide.
    let decision = {
        // MC-11: log at error level when recovering from a poisoned mutex so
        // the operator is alerted that a panic occurred inside a critical section.
        let mut seen = state.seen_deliveries.lock().unwrap_or_else(|e| {
            error!(
                "webhook seen_deliveries mutex poisoned (a previous panic occurred \
                 inside a critical section); recovering — delivery cache may be inconsistent"
            );
            e.into_inner()
        });
        verify_and_decide(
            &secret,
            sig,
            event,
            delivery,
            &state.target_branch,
            &body,
            &mut seen,
            now,
        )
        // Lock released here.
    };

    match decision {
        WebhookDecision::Unauthorized => {
            warn!("gitea webhook: unauthorized (bad/missing signature)");
            (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
        }

        WebhookDecision::AlreadySeen => {
            info!(delivery = ?delivery, "gitea webhook: duplicate delivery ignored (idempotent 200)");
            (StatusCode::OK, "already processed").into_response()
        }

        WebhookDecision::Ignore(reason) => {
            info!(reason, "gitea webhook: ignoring event");
            (StatusCode::OK, reason).into_response()
        }

        WebhookDecision::Pull => {
            info!("gitea webhook: valid push — acquiring write guard and pulling");
            // Take write guard for the duration of the pull.
            let _guard = state.state_guard.write().await;
            let repo = GitRepo::new(&state.state_root);

            // Wrap the pull in a timeout so a stalled git process does not
            // hold the write lock indefinitely (which would block all MCP reads).
            match tokio::time::timeout(PULL_TIMEOUT, repo.pull()).await {
                Ok(Ok(())) => {
                    info!("gitea webhook: git pull succeeded");
                    (StatusCode::OK, "pulled").into_response()
                }
                Ok(Err(e)) => {
                    // Classify the git pull failure to distinguish between
                    // transient (network) failures that Gitea should retry and
                    // diverged-history failures that require manual intervention.
                    match classify_pull_error(&e.to_string()) {
                        PullError::NetworkTransient => {
                            warn!(
                                error = %e,
                                "gitea webhook: git pull failed (transient network error) — returning 503 for retry"
                            );
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                "git pull failed: transient network error, will retry",
                            )
                                .into_response()
                        }
                        PullError::DivergentHistory => {
                            error!(
                                error = %e,
                                "gitea webhook: git pull failed (non-fast-forward / diverged history) — MANUAL INTERVENTION REQUIRED"
                            );
                            // 409 Conflict: retrying will not help.  The operator
                            // must run `git reset --hard origin/<branch>` on the
                            // state-repo clone to repair the divergence.
                            (
                                StatusCode::CONFLICT,
                                "git pull failed: diverged history — manual git reset required, not retrying",
                            ).into_response()
                        }
                        PullError::Other => {
                            error!(error = %e, "gitea webhook: git pull failed");
                            (StatusCode::INTERNAL_SERVER_ERROR, "git pull failed").into_response()
                        }
                    }
                }
                Err(_elapsed) => {
                    error!(
                        timeout_secs = PULL_TIMEOUT.as_secs(),
                        "gitea webhook: git pull timed out — releasing write lock; Gitea will retry"
                    );
                    // Write lock released here (_guard dropped) so MCP reads resume.
                    (StatusCode::SERVICE_UNAVAILABLE, "git pull timed out").into_response()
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

    /// Helper: call verify_and_decide with an empty seen-set and arbitrary now.
    fn decide(
        sig: Option<&str>,
        event: Option<&str>,
        delivery: Option<&str>,
        body: &[u8],
    ) -> WebhookDecision {
        let mut seen = HashMap::new();
        verify_and_decide(
            SECRET,
            sig,
            event,
            delivery,
            BRANCH,
            body,
            &mut seen,
            Instant::now(),
        )
    }

    // ---------------------------------------------------------------------------
    // classify_pull_error tests
    // ---------------------------------------------------------------------------

    // C1. Non-ff message → DivergentHistory
    #[test]
    fn classify_non_ff_returns_divergent() {
        let msg =
            "git [\"pull\", \"--ff-only\"] failed: fatal: Not possible to fast-forward, aborting.";
        assert_eq!(
            classify_pull_error(msg),
            PullError::DivergentHistory,
            "non-ff message must classify as DivergentHistory"
        );
    }

    // C2. Fetch-side "rejected (non-fast-forward)" → DivergentHistory
    #[test]
    fn classify_non_fast_forward_rejected_returns_divergent() {
        let msg = "git [\"pull\", \"--ff-only\"] failed: ! [rejected] master -> master (non-fast-forward)";
        assert_eq!(classify_pull_error(msg), PullError::DivergentHistory);
    }

    // C3. Diverged keyword → DivergentHistory
    #[test]
    fn classify_diverged_keyword_returns_divergent() {
        let msg = "git [\"pull\", \"--ff-only\"] failed: error: Your branch and 'origin/master' have diverged";
        assert_eq!(classify_pull_error(msg), PullError::DivergentHistory);
    }

    // C4. DNS failure → NetworkTransient
    #[test]
    fn classify_dns_failure_returns_network_transient() {
        let msg = "git [\"pull\", \"--ff-only\"] failed: fatal: unable to access 'https://gitea.example.com/': Could not resolve host: gitea.example.com";
        assert_eq!(
            classify_pull_error(msg),
            PullError::NetworkTransient,
            "DNS resolution failure must classify as NetworkTransient"
        );
    }

    // C5. SSH connection refused → NetworkTransient
    #[test]
    fn classify_connection_refused_returns_network_transient() {
        let msg = "git [\"pull\", \"--ff-only\"] failed: ssh: connect to host gitea.example.com port 22: Connection refused";
        assert_eq!(classify_pull_error(msg), PullError::NetworkTransient);
    }

    // C6. Connection timed out → NetworkTransient
    #[test]
    fn classify_timed_out_returns_network_transient() {
        let msg = "git [\"pull\", \"--ff-only\"] failed: fatal: unable to access 'https://gitea.example.com/': Connection timed out";
        assert_eq!(classify_pull_error(msg), PullError::NetworkTransient);
    }

    // C7. Unrecognised error → Other
    #[test]
    fn classify_unknown_error_returns_other() {
        let msg = "git [\"pull\", \"--ff-only\"] failed: error: Your local changes would be overwritten by merge.";
        assert_eq!(
            classify_pull_error(msg),
            PullError::Other,
            "unrecognised git error must classify as Other"
        );
    }

    // C8. Pre-receive hook rejection ("remote rejected") → NOT DivergentHistory.
    //
    // A Gitea/GitHub pre-receive hook decline is a transient server-side policy
    // error, not a local-branch divergence.  Classifying it as DivergentHistory
    // would return 409 Conflict and stop Gitea from redelivering the webhook,
    // silently leaving the deploy clone behind.
    //
    // Before the fix the bare `lower.contains("rejected")` arm matched this
    // message and returned DivergentHistory.  After the fix the arm is removed,
    // so the message falls through to PullError::Other (retryable via 500).
    #[test]
    fn classify_pre_receive_hook_rejection_is_not_divergent() {
        let msg = "git [\"pull\", \"--ff-only\"] failed: ! [remote rejected] main -> main (pre-receive hook declined)";
        assert_ne!(
            classify_pull_error(msg),
            PullError::DivergentHistory,
            "pre-receive hook rejection must NOT be treated as permanent divergence"
        );
        assert_eq!(
            classify_pull_error(msg),
            PullError::Other,
            "pre-receive hook rejection falls through to Other (retryable)"
        );
    }

    // C9. Genuine non-fast-forward divergence spelled out in error text → DivergentHistory.
    //
    // git outputs a message that includes both "rejected" AND "non-fast-forward"
    // (or a standalone message mentioning "non-fast-forward") for a true divergence.
    // The fix retains this classification via the `"non-fast-forward"` arm.
    #[test]
    fn classify_updates_rejected_non_fast_forward_returns_divergent() {
        let msg = "git [\"pull\", \"--ff-only\"] failed: Updates were rejected because the tip \
                   of your current branch is behind its remote counterpart. \
                   Integrate the remote changes (e.g. 'git pull ...') before pushing again. \
                   See the 'Note about fast-forwards' (non-fast-forward) for details.";
        assert_eq!(
            classify_pull_error(msg),
            PullError::DivergentHistory,
            "a non-fast-forward divergence description must still be classified as DivergentHistory"
        );
    }

    // ---------------------------------------------------------------------------
    // 1. Valid signature + push to target branch → Pull.
    #[test]
    fn valid_push_to_target_branch_returns_pull() {
        let body = push_body(BRANCH);
        let sig = make_sig(SECRET, &body);
        assert_eq!(
            decide(Some(&sig), Some("push"), Some("uuid-001"), &body),
            WebhookDecision::Pull,
        );
    }

    // 2. Valid signature + push to a different branch → Ignore.
    #[test]
    fn valid_push_to_other_branch_returns_ignore() {
        let body = push_body("develop");
        let sig = make_sig(SECRET, &body);
        let result = decide(Some(&sig), Some("push"), Some("uuid-002"), &body);
        assert!(matches!(result, WebhookDecision::Ignore(_)));
    }

    // 3. Valid signature + non-push event ("ping") → Ignore.
    #[test]
    fn non_push_event_returns_ignore() {
        let body = b"{}";
        let sig = make_sig(SECRET, body);
        let result = decide(Some(&sig), Some("ping"), Some("uuid-003"), body);
        assert!(matches!(result, WebhookDecision::Ignore(_)));
    }

    // 4. Tampered body → Unauthorized.
    #[test]
    fn tampered_body_returns_unauthorized() {
        let body = push_body(BRANCH);
        // Signature computed over different bytes.
        let sig = make_sig(SECRET, b"different body");
        assert_eq!(
            decide(Some(&sig), Some("push"), Some("uuid-004"), &body),
            WebhookDecision::Unauthorized,
        );
    }

    // 5. Garbage signature hex → Unauthorized.
    #[test]
    fn garbage_signature_returns_unauthorized() {
        let body = push_body(BRANCH);
        assert_eq!(
            decide(
                Some("notvalidhex!!!"),
                Some("push"),
                Some("uuid-005"),
                &body
            ),
            WebhookDecision::Unauthorized,
        );
    }

    // 6. Missing X-Gitea-Signature header → Unauthorized.
    #[test]
    fn missing_signature_returns_unauthorized() {
        let body = push_body(BRANCH);
        assert_eq!(
            decide(None, Some("push"), Some("uuid-006"), &body),
            WebhookDecision::Unauthorized,
        );
    }

    // 7. Malformed JSON body but valid signature on a push → Ignore("unparseable payload").
    #[test]
    fn malformed_json_body_returns_ignore() {
        let body = b"not json at all {{{";
        let sig = make_sig(SECRET, body);
        let result = decide(Some(&sig), Some("push"), Some("uuid-007"), body);
        // Must not panic; body is valid-sig push but unparseable.
        assert!(matches!(
            result,
            WebhookDecision::Ignore("unparseable payload")
        ));
    }

    // 8. Replaying the same delivery UUID → AlreadySeen (idempotent 200).
    #[test]
    fn replay_same_delivery_returns_already_seen() {
        let body = push_body(BRANCH);
        let sig = make_sig(SECRET, &body);
        let delivery = "uuid-replay-test";
        let now = Instant::now();

        let mut seen = HashMap::new();

        // First delivery → Pull.
        let first = verify_and_decide(
            SECRET,
            Some(&sig),
            Some("push"),
            Some(delivery),
            BRANCH,
            &body,
            &mut seen,
            now,
        );
        assert_eq!(
            first,
            WebhookDecision::Pull,
            "first delivery should be Pull"
        );

        // Replay of same delivery UUID → AlreadySeen.
        let replay = verify_and_decide(
            SECRET,
            Some(&sig),
            Some("push"),
            Some(delivery),
            BRANCH,
            &body,
            &mut seen,
            now + Duration::from_secs(1),
        );
        assert_eq!(
            replay,
            WebhookDecision::AlreadySeen,
            "replayed delivery UUID must be rejected idempotently"
        );
    }

    // 9. A different delivery UUID is accepted even if another was just processed.
    #[test]
    fn different_delivery_uuid_accepted() {
        let body = push_body(BRANCH);
        let sig = make_sig(SECRET, &body);
        let now = Instant::now();
        let mut seen = HashMap::new();

        let first = verify_and_decide(
            SECRET,
            Some(&sig),
            Some("push"),
            Some("uuid-first"),
            BRANCH,
            &body,
            &mut seen,
            now,
        );
        assert_eq!(first, WebhookDecision::Pull);

        // Re-sign the same body (valid) with a NEW delivery UUID.
        let second = verify_and_decide(
            SECRET,
            Some(&sig),
            Some("push"),
            Some("uuid-second"),
            BRANCH,
            &body,
            &mut seen,
            now + Duration::from_secs(1),
        );
        assert_eq!(
            second,
            WebhookDecision::Pull,
            "a different delivery UUID must not be blocked by replay protection"
        );
    }

    // MC-1 regression: missing X-Gitea-Delivery header is a hard rejection, not a
    // silent replay-protection bypass.
    //
    // Non-vacuous: before the fix, `decide(…, None, &body)` with a valid
    // signature and a push to the target branch would return `Pull` (replay
    // protection silently skipped).  After the fix it must return `Unauthorized`.
    // If the fix were reverted the assertion would fire because the result would
    // be `Pull` instead of `Unauthorized`.
    #[test]
    fn missing_delivery_id_is_rejected() {
        let body = push_body(BRANCH);
        let sig = make_sig(SECRET, &body);

        // No delivery header at all → must be rejected, not processed.
        let result = decide(Some(&sig), Some("push"), None, &body);
        assert_eq!(
            result,
            WebhookDecision::Unauthorized,
            "missing X-Gitea-Delivery must be rejected (Unauthorized), not silently processed"
        );
    }

    // MC-1 companion: empty delivery ID is also rejected.
    #[test]
    fn empty_delivery_id_is_rejected() {
        let body = push_body(BRANCH);
        let sig = make_sig(SECRET, &body);

        // Empty delivery header value → must be rejected.
        let result = decide(Some(&sig), Some("push"), Some(""), &body);
        assert_eq!(
            result,
            WebhookDecision::Unauthorized,
            "empty X-Gitea-Delivery must be rejected (Unauthorized), not bypass replay protection"
        );
    }

    // 10. Delivery UUID expires after DELIVERY_WINDOW — re-delivery is accepted.
    #[test]
    fn delivery_uuid_expires_after_window() {
        let body = push_body(BRANCH);
        let sig = make_sig(SECRET, &body);
        let delivery = "uuid-expiry-test";
        let now = Instant::now();
        let mut seen = HashMap::new();

        // First delivery recorded at `now`.
        verify_and_decide(
            SECRET,
            Some(&sig),
            Some("push"),
            Some(delivery),
            BRANCH,
            &body,
            &mut seen,
            now,
        );

        // Re-deliver after the retention window has elapsed.
        let after_expiry = now + DELIVERY_WINDOW + Duration::from_secs(1);
        let result = verify_and_decide(
            SECRET,
            Some(&sig),
            Some("push"),
            Some(delivery),
            BRANCH,
            &body,
            &mut seen,
            after_expiry,
        );
        assert_eq!(
            result,
            WebhookDecision::Pull,
            "delivery UUID should be accepted again after retention window expires"
        );
    }
}
