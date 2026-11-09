//! Gitea push-webhook receiver for `hlctrl-mcp`.
//!
//! One route serves two repositories, each with a webhook of its own in
//! Gitea:
//!
//! - the **config repo** (`homelab-ctrl-config`): a push to its branch is
//!   applied ([`Propagator::apply`]): the config clone is pulled and the
//!   changed paths routed (a server policy reload, a node's `policy.sync`,
//!   an inventory check);
//! - the **state repo** (`homelab-state`, the changelog): a push to its
//!   branch only pulls the state clone ([`Propagator::refresh_state`]);
//!   nothing is applied.
//!
//! Each repo is a [`RepoHook`]: its kind, its `owner/name` as Gitea reports
//! it in the payload's `repository.full_name`, its branch, and its own HMAC
//! secret. Gitea POSTs `HMAC-SHA256(secret, raw_body)` in the
//! `X-Gitea-Signature` header (lowercase hex, no prefix). A delivery is acted
//! on only when its signature verifies under the secret **of the repository
//! the payload names**: a body signed with the state repo's secret that names
//! the config repo is refused (`401`), as is a payload naming a repository
//! that is not configured at all (`403`). Configuring both secrets with the
//! same value is accepted; the repository name then decides alone.
//!
//! On a valid push the handler answers 200 at once and spawns the work.
//! Its outcome is not in the HTTP response — Gitea does not retry a
//! delivery that was answered 200 — but in the log, the audit log and
//! `/healthz` (`propagate.rs`); a failed node is retried by the next apply,
//! or caught up by the startup reconcile.
//!
//! When neither secret is configured the route is still mounted but every
//! request gets `503 Service Unavailable` — this prevents a silently
//! unauthenticated endpoint when the operator forgets the secret.
//!
//! # Delivery de-duplication (not replay protection)
//! Each webhook delivery carries an `X-Gitea-Delivery` UUID assigned by
//! Gitea. The handler tracks recently-seen UUIDs in a bounded in-memory set
//! (5-minute retention window), and a repeated UUID is acknowledged with 200
//! without running a second `git pull`: a redelivery Gitea makes of the same
//! delivery is applied once. The header is not covered by the signature (the
//! HMAC is over the body only), so this does not stop a captured signed body
//! from being sent again under a fresh UUID. What bounds such a resend is
//! that the body chooses nothing: the handler pulls the configured branch
//! from the clone's own `origin` and applies what is there, whatever commit
//! the payload names, so a resend repeats a pull and apply of the current
//! head and nothing else.
//!
//! # Pull timeout
//! `git pull` is wrapped in a 30-second `tokio::time::timeout`
//! ([`crate::propagate::PULL_TIMEOUT`]): a stalled pull releases the write
//! lock and is reported as a failed apply, so the MCP read side never
//! blocks on it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tracing::{error, info, warn};

use crate::propagate::Propagator;

/// How long a delivery UUID is retained in the seen-set before being pruned.
const DELIVERY_WINDOW: Duration = Duration::from_secs(300);

/// Maximum number of delivery UUIDs retained in memory at once.
const MAX_DELIVERY_CACHE: usize = 512;

// ---------------------------------------------------------------------------
// Repositories
// ---------------------------------------------------------------------------

/// Which of the two repositories a delivery concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoKind {
    /// `homelab-ctrl-config`: a push is applied.
    Config,
    /// `homelab-state`: a push only refreshes the state clone.
    State,
}

impl RepoKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RepoKind::Config => "config",
            RepoKind::State => "state",
        }
    }
}

/// One repository the webhook acts on.
#[derive(Clone)]
pub struct RepoHook {
    pub kind: RepoKind,
    /// `owner/name`, compared ASCII-case-insensitively with the payload's
    /// `repository.full_name` (Gitea's names are case-insensitive).
    pub full_name: String,
    /// The branch acted on, without `refs/heads/`.
    pub branch: String,
    /// The HMAC secret of this repository's webhook.
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for RepoHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoHook")
            .field("kind", &self.kind)
            .field("full_name", &self.full_name)
            .field("branch", &self.branch)
            .finish_non_exhaustive()
    }
}

/// `owner/name` of the repository a clone URL names: the last two path
/// segments, without a trailing `.git`. Accepts `scheme://[user@]host[:port]/…`,
/// scp-like `user@host:owner/name.git` and a local path. `None` when the URL
/// has fewer than two segments. Configured values: surrounding whitespace is
/// noise.
pub fn repo_full_name(url: &str) -> Option<String> {
    let url = url.trim();
    let path = if let Some(i) = url.find("://") {
        let rest = &url[i + 3..];
        &rest[rest.find('/')?..]
    } else if let Some(colon) = url.find(':')
        && !url[..colon].contains('/')
    {
        &url[colon + 1..]
    } else {
        url
    };
    let mut segments = path
        .split('/')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    let name = segments.pop()?;
    let name = name.strip_suffix(".git").unwrap_or(name);
    let owner = segments.pop()?;
    if name.is_empty() {
        return None;
    }
    Some(format!("{owner}/{name}"))
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// State injected into the webhook route via `axum::extract::State`.
#[derive(Clone)]
pub struct WebhookState {
    /// The repositories acted on; empty means the webhook is disabled.
    pub repos: Arc<Vec<RepoHook>>,
    /// Applies a verified config push; pulls the state clone on a verified
    /// state push.
    pub propagator: Propagator,
    /// De-duplication set: maps delivery UUID → arrival Instant.
    /// Protected by a `std::sync::Mutex` (microsecond hold only; never across
    /// an `.await` point).
    pub seen_deliveries: Arc<Mutex<HashMap<String, Instant>>>,
    /// The tasks spawned so far, so a test can wait for them; never read
    /// in production.
    #[cfg(test)]
    pub spawned: Arc<Mutex<Vec<tokio::task::JoinHandle<crate::propagate::ApplyReport>>>>,
}

impl WebhookState {
    /// Create a new `WebhookState`, constructing the shared seen-deliveries set.
    pub fn new(repos: Vec<RepoHook>, propagator: Propagator) -> Self {
        Self {
            repos: Arc::new(repos),
            propagator,
            seen_deliveries: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            spawned: Arc::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Pure decision logic (testable without a server or git repo)
// ---------------------------------------------------------------------------

/// Outcome of [`verify_and_decide`].
#[derive(Debug, PartialEq, Eq)]
pub enum WebhookDecision {
    /// A push to the branch of this repository: act on it.
    Pull(RepoKind),
    /// Valid request but nothing to do; carries a human-readable reason.
    Ignore(&'static str),
    /// Signature missing or invalid, or not valid under the secret of the
    /// repository the payload names.
    Unauthorized,
    /// Signed, but the payload names no configured repository.
    Forbidden(&'static str),
    /// Valid delivery UUID already seen — idempotent success, skip pull.
    AlreadySeen,
}

/// Pure function: verify the HMAC over `body`, inspect event + ref +
/// repository, and decide what to do — with no I/O.
///
/// * `repos` — the configured repositories, each with its secret and branch
/// * `signature_header` — value of `X-Gitea-Signature` (lowercase hex)
/// * `event_header` — value of `X-Gitea-Event` (e.g. `"push"`, `"ping"`)
/// * `delivery_header` — value of `X-Gitea-Delivery` UUID (de-duplication of
///   redeliveries; the header is unsigned)
/// * `body` — raw request body bytes (HMAC is computed over these)
/// * `seen_deliveries` — mutable map of UUID → arrival time; pruned here
/// * `now` — current instant (injectable for testing)
pub fn verify_and_decide(
    repos: &[RepoHook],
    signature_header: Option<&str>,
    event_header: Option<&str>,
    delivery_header: Option<&str>,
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

    // 2. Verify HMAC-SHA256 (constant-time via `Mac::verify_slice`) under
    //    each repository's secret; the ones it verifies under are the only
    //    repositories this delivery may concern.
    let signed_by: Vec<&RepoHook> = repos
        .iter()
        .filter(|r| {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&r.secret).expect("HMAC accepts any key length");
            mac.update(body);
            mac.verify_slice(&sig_bytes).is_ok()
        })
        .collect();
    if signed_by.is_empty() {
        return WebhookDecision::Unauthorized;
    }

    // 3. De-duplicate on the X-Gitea-Delivery UUID. The header is not
    //    signed, so this collapses Gitea's redeliveries of one delivery; it
    //    is not replay protection (module doc). Gitea always sets the
    //    header on a real delivery, so a missing or empty one is refused.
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

    // 5. Parse `ref` and `repository.full_name` from the JSON.
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) else {
        return WebhookDecision::Ignore("unparseable payload");
    };
    let Some(pushed_ref) = payload.get("ref").and_then(|r| r.as_str()) else {
        return WebhookDecision::Ignore("unparseable payload");
    };
    let Some(full_name) = payload
        .get("repository")
        .and_then(|r| r.get("full_name"))
        .and_then(|n| n.as_str())
    else {
        return WebhookDecision::Forbidden("payload names no repository");
    };

    // 6. The repository must be one this delivery is signed for; one that is
    //    configured but signed with another repository's secret is refused
    //    as unauthenticated, one that is not configured at all as forbidden.
    let names = |r: &RepoHook| r.full_name.eq_ignore_ascii_case(full_name);
    let Some(repo) = signed_by.iter().find(|r| names(r)) else {
        if repos.iter().any(names) {
            return WebhookDecision::Unauthorized;
        }
        return WebhookDecision::Forbidden("unknown repository");
    };

    // 7. Branch.
    if pushed_ref != format!("refs/heads/{}", repo.branch) {
        return WebhookDecision::Ignore("other branch");
    }
    WebhookDecision::Pull(repo.kind)
}

// ---------------------------------------------------------------------------
// Axum handler
// ---------------------------------------------------------------------------

/// Axum handler for `POST /webhook/gitea`.
///
/// Extracts raw body bytes, delegates to [`verify_and_decide`], then for a
/// push answers 200 and spawns [`Propagator::apply`] (config) or
/// [`Propagator::refresh_state`] (state). Gitea's delivery timeout is short
/// and a node sync can take minutes, so nothing of the work is awaited here.
pub async fn handle(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // With no repository configured, return 503 immediately.
    if state.repos.is_empty() {
        warn!(
            "gitea webhook received but neither HL_CONFIG_WEBHOOK_SECRET nor \
             HL_STATE_WEBHOOK_SECRET is set — returning 503"
        );
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook disabled: no webhook secret configured",
        )
            .into_response();
    }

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
        verify_and_decide(&state.repos, sig, event, delivery, &body, &mut seen, now)
        // Lock released here.
    };

    match decision {
        WebhookDecision::Unauthorized => {
            warn!(
                "gitea webhook: unauthorized (bad/missing signature, or not the named repository's)"
            );
            (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
        }

        WebhookDecision::Forbidden(reason) => {
            warn!(reason, "gitea webhook: refused");
            (StatusCode::FORBIDDEN, reason).into_response()
        }

        WebhookDecision::AlreadySeen => {
            info!(delivery = ?delivery, "gitea webhook: duplicate delivery ignored (idempotent 200)");
            (StatusCode::OK, "already processed").into_response()
        }

        WebhookDecision::Ignore(reason) => {
            info!(reason, "gitea webhook: ignoring event");
            (StatusCode::OK, reason).into_response()
        }

        WebhookDecision::Pull(kind) => {
            // `verify_and_decide` refused a missing delivery id already.
            let delivery = delivery.unwrap_or_default().to_string();
            info!(
                delivery = %delivery,
                repo = kind.as_str(),
                "gitea webhook: valid push, handling it in the background"
            );
            let propagator = state.propagator.clone();
            let task = tokio::spawn(async move {
                match kind {
                    RepoKind::Config => propagator.apply(&delivery).await,
                    RepoKind::State => propagator.refresh_state(&delivery).await,
                }
            });
            #[cfg(test)]
            state
                .spawned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(task);
            #[cfg(not(test))]
            drop(task);
            (StatusCode::OK, "accepted").into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    const SECRET: &[u8] = b"config-secret";
    const STATE_SECRET: &[u8] = b"state-secret";
    const BRANCH: &str = "master";
    const CONFIG_REPO: &str = "example-org/homelab-ctrl-config";
    const STATE_REPO: &str = "example-org/homelab-state";

    fn hooks() -> Vec<RepoHook> {
        vec![
            RepoHook {
                kind: RepoKind::Config,
                full_name: CONFIG_REPO.into(),
                branch: BRANCH.into(),
                secret: SECRET.to_vec(),
            },
            RepoHook {
                kind: RepoKind::State,
                full_name: STATE_REPO.into(),
                branch: BRANCH.into(),
                secret: STATE_SECRET.to_vec(),
            },
        ]
    }

    /// Compute HMAC-SHA256(secret, body) and return lowercase hex.
    fn make_sig(secret: &[u8], body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }

    /// A push of `branch` to the config repo.
    fn push_body(branch: &str) -> Vec<u8> {
        repo_push(CONFIG_REPO, branch)
    }

    fn repo_push(full_name: &str, branch: &str) -> Vec<u8> {
        format!(
            r#"{{"ref":"refs/heads/{branch}","commits":[],"repository":{{"full_name":"{full_name}"}}}}"#
        )
        .into_bytes()
    }

    /// Helper: call verify_and_decide with an empty seen-set and arbitrary now.
    fn decide(
        sig: Option<&str>,
        event: Option<&str>,
        delivery: Option<&str>,
        body: &[u8],
    ) -> WebhookDecision {
        decide_with(&hooks(), sig, event, delivery, body)
    }

    fn decide_with(
        repos: &[RepoHook],
        sig: Option<&str>,
        event: Option<&str>,
        delivery: Option<&str>,
        body: &[u8],
    ) -> WebhookDecision {
        let mut seen = HashMap::new();
        verify_and_decide(repos, sig, event, delivery, body, &mut seen, Instant::now())
    }

    // ---------------------------------------------------------------------------
    // 1. Valid signature + push to target branch → Pull.
    #[test]
    fn valid_push_to_target_branch_returns_pull() {
        let body = push_body(BRANCH);
        let sig = make_sig(SECRET, &body);
        assert_eq!(
            decide(Some(&sig), Some("push"), Some("uuid-001"), &body),
            WebhookDecision::Pull(RepoKind::Config),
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
            &hooks(),
            Some(&sig),
            Some("push"),
            Some(delivery),
            &body,
            &mut seen,
            now,
        );
        assert_eq!(
            first,
            WebhookDecision::Pull(RepoKind::Config),
            "first delivery should be Pull"
        );

        // Replay of same delivery UUID → AlreadySeen.
        let replay = verify_and_decide(
            &hooks(),
            Some(&sig),
            Some("push"),
            Some(delivery),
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
            &hooks(),
            Some(&sig),
            Some("push"),
            Some("uuid-first"),
            &body,
            &mut seen,
            now,
        );
        assert_eq!(first, WebhookDecision::Pull(RepoKind::Config));

        // Re-sign the same body (valid) with a NEW delivery UUID.
        let second = verify_and_decide(
            &hooks(),
            Some(&sig),
            Some("push"),
            Some("uuid-second"),
            &body,
            &mut seen,
            now + Duration::from_secs(1),
        );
        assert_eq!(
            second,
            WebhookDecision::Pull(RepoKind::Config),
            "a different delivery UUID must not be blocked by replay protection"
        );
    }

    // MC-1 regression: missing X-Gitea-Delivery header is a hard rejection, not a
    // silent replay-protection bypass.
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
            &hooks(),
            Some(&sig),
            Some("push"),
            Some(delivery),
            &body,
            &mut seen,
            now,
        );

        // Re-deliver after the retention window has elapsed.
        let after_expiry = now + DELIVERY_WINDOW + Duration::from_secs(1);
        let result = verify_and_decide(
            &hooks(),
            Some(&sig),
            Some("push"),
            Some(delivery),
            &body,
            &mut seen,
            after_expiry,
        );
        assert_eq!(
            result,
            WebhookDecision::Pull(RepoKind::Config),
            "delivery UUID should be accepted again after retention window expires"
        );
    }

    // ---------------------------------------------------------------------------
    // Repository discrimination
    // ---------------------------------------------------------------------------

    #[test]
    fn a_state_push_signed_with_the_state_secret_pulls_the_state_clone() {
        let body = repo_push(STATE_REPO, BRANCH);
        let sig = make_sig(STATE_SECRET, &body);
        assert_eq!(
            decide(Some(&sig), Some("push"), Some("uuid-s1"), &body),
            WebhookDecision::Pull(RepoKind::State),
        );
    }

    /// The state repo's secret cannot trigger a config apply: a payload that
    /// names the config repo must verify under the config repo's secret.
    #[test]
    fn a_config_payload_signed_with_the_state_secret_is_unauthorized() {
        let body = push_body(BRANCH);
        let sig = make_sig(STATE_SECRET, &body);
        assert_eq!(
            decide(Some(&sig), Some("push"), Some("uuid-x1"), &body),
            WebhookDecision::Unauthorized,
        );
    }

    #[test]
    fn a_state_payload_signed_with_the_config_secret_is_unauthorized() {
        let body = repo_push(STATE_REPO, BRANCH);
        let sig = make_sig(SECRET, &body);
        assert_eq!(
            decide(Some(&sig), Some("push"), Some("uuid-x2"), &body),
            WebhookDecision::Unauthorized,
        );
    }

    #[test]
    fn an_unknown_repository_is_forbidden() {
        let body = repo_push("example-org/something-else", BRANCH);
        let sig = make_sig(SECRET, &body);
        assert_eq!(
            decide(Some(&sig), Some("push"), Some("uuid-u1"), &body),
            WebhookDecision::Forbidden("unknown repository"),
        );
    }

    #[test]
    fn a_push_naming_no_repository_is_forbidden() {
        let body = br#"{"ref":"refs/heads/master","commits":[]}"#;
        let sig = make_sig(SECRET, body);
        assert!(matches!(
            decide(Some(&sig), Some("push"), Some("uuid-u2"), body),
            WebhookDecision::Forbidden(_)
        ));
    }

    /// A repository whose webhook is not configured (no secret) is unknown:
    /// with only the config repo configured, a state push is refused even
    /// when signed with the config secret.
    #[test]
    fn a_repository_without_a_configured_hook_is_forbidden() {
        let only_config: Vec<RepoHook> = hooks()
            .into_iter()
            .filter(|h| h.kind == RepoKind::Config)
            .collect();
        let body = repo_push(STATE_REPO, BRANCH);
        let sig = make_sig(SECRET, &body);
        assert_eq!(
            decide_with(&only_config, Some(&sig), Some("push"), Some("u3"), &body),
            WebhookDecision::Forbidden("unknown repository"),
        );
    }

    #[test]
    fn the_repository_name_matches_without_regard_to_ascii_case() {
        let body = repo_push("Example-Org/Homelab-Ctrl-Config", BRANCH);
        let sig = make_sig(SECRET, &body);
        assert_eq!(
            decide(Some(&sig), Some("push"), Some("uuid-c1"), &body),
            WebhookDecision::Pull(RepoKind::Config),
        );
    }

    /// One secret shared by both hooks verifies under both; the payload's
    /// repository then decides.
    #[test]
    fn with_one_shared_secret_the_repository_name_decides() {
        let mut shared = hooks();
        for h in &mut shared {
            h.secret = b"shared".to_vec();
        }
        for (name, kind) in [
            (CONFIG_REPO, RepoKind::Config),
            (STATE_REPO, RepoKind::State),
        ] {
            let body = repo_push(name, BRANCH);
            let sig = make_sig(b"shared", &body);
            assert_eq!(
                decide_with(&shared, Some(&sig), Some("push"), Some(name), &body),
                WebhookDecision::Pull(kind),
            );
        }
    }

    #[test]
    fn each_repository_is_acted_on_at_its_own_branch() {
        let mut repos = hooks();
        repos[1].branch = "main".into();
        let body = repo_push(STATE_REPO, "master");
        let sig = make_sig(STATE_SECRET, &body);
        assert_eq!(
            decide_with(&repos, Some(&sig), Some("push"), Some("b1"), &body),
            WebhookDecision::Ignore("other branch"),
        );
        let body = repo_push(STATE_REPO, "main");
        let sig = make_sig(STATE_SECRET, &body);
        assert_eq!(
            decide_with(&repos, Some(&sig), Some("push"), Some("b2"), &body),
            WebhookDecision::Pull(RepoKind::State),
        );
    }

    #[test]
    fn repo_full_name_table() {
        let cases: &[(&str, Option<&str>)] = &[
            (
                "ssh://git@git.example.org:222/example-org/homelab-ctrl-config.git",
                Some("example-org/homelab-ctrl-config"),
            ),
            (
                "https://git.example.org/example-org/homelab-state.git",
                Some("example-org/homelab-state"),
            ),
            ("https://git.example.com/sub/path/o/r/", Some("o/r")),
            ("git@git.example.com:o/r.git", Some("o/r")),
            ("/srv/git/o/r.git", Some("o/r")),
            ("  https://h/o/r  ", Some("o/r")),
            ("https://h/r.git", None),
            ("https://h", None),
            ("", None),
        ];
        for (url, want) in cases {
            assert_eq!(repo_full_name(url).as_deref(), *want, "{url:?}");
        }
    }
}
