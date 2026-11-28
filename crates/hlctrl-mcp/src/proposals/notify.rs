//! Outbound notices of proposal events: a Matrix ping and a signed callback.
//!
//! [`ProposalNotifier`] is the server's [`ProposalEvents`]. Both channels
//! are optional and independent; a channel whose secret is not configured is
//! off, and with both off no notifier is built at all.
//!
//! # Delivery
//!
//! [`ProposalEvents::notify`] is synchronous and never blocks or fails its
//! caller: it spawns one task per channel and returns. A task sends with up
//! to [`ATTEMPTS`] tries, doubling the wait ([`BACKOFF`]) between them, and
//! retries only a failure that may pass (the network, a timeout, `429`, a
//! `5xx`). Past that it logs one `warn` and gives up. **Delivery is best
//! effort and not durable**: a notice not yet sent when the server stops is
//! lost, and nothing replays one at the next start.
//!
//! The client is hardened like the wiki search client
//! (`hlctrl_core::changelog::search`): a connect timeout of
//! [`CONNECT_TIMEOUT`], a request timeout of [`REQUEST_TIMEOUT`], rustls,
//! and **redirects off** (a `3xx` is a failure, never followed, so an
//! allowed host cannot bounce a request, and its signature, elsewhere). The
//! response body is never read: only the status matters. At most
//! [`MAX_IN_FLIGHT`] sends run at once.
//!
//! Errors and logs name a coarse kind (`timeout`, `connect`, `request`,
//! `status 502`, `redirect 302`) and the proposal id, never a URL, a
//! secret or a response. The Matrix URL is itself the secret (hookshot's
//! generic webhook has no other credential).
//!
//! # Matrix
//!
//! With `HL_PROPOSALS_MATRIX_WEBHOOK_URL` set (a hookshot generic-webhook
//! URL; `_FILE` and `_OP_REF` accepted), the notifier POSTs `{"text": ...}`
//! on a new proposal, on a reopened one (its condition came back within the
//! flap window), on each end of one (denied, expired, done, failed,
//! interrupted) and when its source reports the condition gone (resolved on
//! its own, with the reason the source gave). An approval is not an end and
//! posts nothing. A reopening and a resolution are Matrix only: the callback
//! carries a denial, an expiry and the outcome of a run. The text holds
//! the id, source, priority, step count, the state and, when
//! `proposals.public_base_url` is set, the link `<public_base_url>/proposals/<id>`.
//! Text an agent wrote (the rationale, the source) is untrusted: control and
//! invisible formatting characters are removed, whitespace collapsed,
//! `<`, `>`, `[`, `]` and `*` dropped (no link or markup survives), `@` is
//! followed by a zero-width space (no `@room`), and it is cut to
//! [`MAX_TEXT_CHARS`] characters. Arguments, evidence and results never
//! reach Matrix.
//!
//! # Callback
//!
//! With `proposals.callbacks.<source>` configured (`server.yaml`, under
//! `callback_allowlist`; the URL is judged again by
//! [`ProposalsSection::callback_url`] before every attempt) and
//! `HL_PROPOSALS_CALLBACK_SECRET` set (at least [`MIN_SECRET_BYTES`] bytes),
//! the notifier POSTs the outcome of a proposal of that source on denial,
//! expiry and the end of a run. The body is JSON ([`callback_payload`]); the
//! headers are:
//!
//! - `Content-Type: application/json`
//! - `X-Hlctrl-Timestamp`: the unix time in seconds of this attempt.
//! - `X-Hlctrl-Delivery`: 32 hex characters, one per event, the same on
//!   every retry of it (a receiver deduplicates on it).
//! - `X-Hlctrl-Signature: sha256=<hex>`: the lowercase hex HMAC-SHA256,
//!   keyed with the secret's bytes, of the ASCII timestamp, a `.` and the raw
//!   request body bytes (see [`signature`]). A receiver recomputes it over
//!   the body as received, compares in constant time and refuses a
//!   timestamp too far from its clock.
//!
//! A body over [`MAX_CALLBACK_BODY`] bytes is cut down: step `args` and
//! `result` values over a bound become `{"truncated": true, "bytes": n}`
//! (the bound tightens until it fits), `truncated` is `true`, and as a last
//! step the history is dropped.

use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::Semaphore;

use super::executor::{ProposalEvent, ProposalEvents};
use super::{Proposal, ProposalState, ProposalStore};
use crate::policy::SharedPolicy;

/// The environment variable of the hookshot generic-webhook URL.
pub const MATRIX_URL_VAR: &str = "HL_PROPOSALS_MATRIX_WEBHOOK_URL";
/// The environment variable of the callback HMAC key.
pub const CALLBACK_SECRET_VAR: &str = "HL_PROPOSALS_CALLBACK_SECRET";
/// The shortest callback key accepted, in bytes.
pub const MIN_SECRET_BYTES: usize = 32;
/// The most characters of agent-written text in a Matrix message.
pub const MAX_TEXT_CHARS: usize = 500;
/// The most characters of the rationale in an outcome message.
const OUTCOME_TEXT_CHARS: usize = 120;
/// The largest callback body, in bytes.
pub const MAX_CALLBACK_BODY: usize = 256 * 1024;
/// The most earlier proposals of the same incident in a callback.
pub const HISTORY_LIMIT: u32 = 10;
/// Total tries per notice, the first included.
pub const ATTEMPTS: u32 = 3;
/// The wait before the second try; doubled for each one after.
pub const BACKOFF: Duration = Duration::from_secs(1);
/// How long a connection may take to open.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a whole request may take.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// The most sends in flight at once; the rest wait for a slot.
pub const MAX_IN_FLIGHT: usize = 8;

/// The header names of a callback.
pub const TIMESTAMP_HEADER: &str = "x-hlctrl-timestamp";
pub const DELIVERY_HEADER: &str = "x-hlctrl-delivery";
pub const SIGNATURE_HEADER: &str = "x-hlctrl-signature";

/// A notifier that cannot be built; the message names the variable, never
/// its value.
#[derive(Debug, thiserror::Error)]
pub enum NotifyConfigError {
    #[error("{MATRIX_URL_VAR} is not an http or https URL with a host")]
    MatrixUrl,
    #[error("{CALLBACK_SECRET_VAR} must be at least {MIN_SECRET_BYTES} bytes")]
    SecretTooShort,
    #[error("the notification HTTP client cannot be built: {0}")]
    Client(#[source] reqwest::Error),
}

/// Why one try failed: a coarse kind, never the URL or a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    Timeout,
    Connect,
    Request,
    /// A `4xx`, `5xx` or other non-success status.
    Status(u16),
    /// A `3xx`, not followed.
    Redirect(u16),
    /// The policy in force no longer has proposals on.
    Disabled,
    /// The policy in force no longer allows the callback URL.
    NotAllowed,
}

impl Failure {
    fn retryable(self) -> bool {
        match self {
            Failure::Timeout | Failure::Connect | Failure::Request => true,
            Failure::Status(s) => s == 429 || s >= 500,
            Failure::Redirect(_) | Failure::Disabled | Failure::NotAllowed => false,
        }
    }

    fn of(e: &reqwest::Error) -> Self {
        if e.is_timeout() {
            Failure::Timeout
        } else if e.is_connect() {
            Failure::Connect
        } else {
            Failure::Request
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Timeout => f.write_str("timeout"),
            Failure::Connect => f.write_str("connect"),
            Failure::Request => f.write_str("request"),
            Failure::Status(s) => write!(f, "status {s}"),
            Failure::Redirect(s) => write!(f, "redirect {s}"),
            Failure::Disabled => f.write_str("proposals are off"),
            Failure::NotAllowed => f.write_str("callback not allowed by the policy"),
        }
    }
}

/// How often and how patiently a notice is retried.
#[derive(Debug, Clone, Copy)]
struct Retry {
    attempts: u32,
    backoff: Duration,
}

struct Inner {
    http: reqwest::Client,
    policy: SharedPolicy,
    store: ProposalStore,
    /// The hookshot URL: a secret.
    matrix_url: Option<reqwest::Url>,
    /// The callback HMAC key: a secret.
    callback_key: Option<Vec<u8>>,
    retry: Retry,
    slots: Semaphore,
}

/// The server's [`ProposalEvents`]: Matrix pings and signed callbacks
/// ([the module doc](self)). Cheap to clone.
#[derive(Clone)]
pub struct ProposalNotifier {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ProposalNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProposalNotifier")
            .field("matrix", &self.inner.matrix_url.is_some())
            .field("callback", &self.inner.callback_key.is_some())
            .finish_non_exhaustive()
    }
}

fn build_http() -> Result<reqwest::Client, NotifyConfigError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .user_agent(concat!("hlctrl/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(NotifyConfigError::Client)
}

impl ProposalNotifier {
    /// A notifier with the channels whose secret is given: `matrix_url` (the
    /// hookshot URL) and `callback_secret` (the HMAC key). A blank value is
    /// absent.
    ///
    /// # Errors
    ///
    /// [`NotifyConfigError`] for a URL that is not `http` or `https` with a
    /// host, a key under [`MIN_SECRET_BYTES`] bytes, or a client that cannot
    /// be built; none names a value.
    pub fn new(
        policy: SharedPolicy,
        store: ProposalStore,
        matrix_url: Option<String>,
        callback_secret: Option<String>,
    ) -> Result<Self, NotifyConfigError> {
        let matrix_url = matrix_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .map(|u| {
                reqwest::Url::parse(&u)
                    .ok()
                    .filter(|u| {
                        matches!(u.scheme(), "http" | "https")
                            && u.host_str().is_some_and(|h| !h.is_empty())
                    })
                    .ok_or(NotifyConfigError::MatrixUrl)
            })
            .transpose()?;
        let callback_key = callback_secret
            .map(|s| s.trim().as_bytes().to_vec())
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s.len() < MIN_SECRET_BYTES {
                    Err(NotifyConfigError::SecretTooShort)
                } else {
                    Ok(s)
                }
            })
            .transpose()?;
        Ok(Self {
            inner: Arc::new(Inner {
                http: build_http()?,
                policy,
                store,
                matrix_url,
                callback_key,
                retry: Retry {
                    attempts: ATTEMPTS,
                    backoff: BACKOFF,
                },
                slots: Semaphore::new(MAX_IN_FLIGHT),
            }),
        })
    }

    /// Whether the Matrix channel is on.
    pub fn matrix_enabled(&self) -> bool {
        self.inner.matrix_url.is_some()
    }

    /// Whether the callback channel is on (it still needs a configured URL
    /// per source).
    pub fn callback_enabled(&self) -> bool {
        self.inner.callback_key.is_some()
    }

    /// This notifier with another retry schedule (tests).
    #[cfg(test)]
    fn with_retry(mut self, attempts: u32, backoff: Duration) -> Self {
        Arc::get_mut(&mut self.inner).expect("no clone yet").retry = Retry { attempts, backoff };
        self
    }
}

impl ProposalEvents for ProposalNotifier {
    fn notify(&self, event: ProposalEvent, proposal: &Proposal) {
        let matrix = self.inner.matrix_url.is_some()
            && matches!(
                event,
                ProposalEvent::Created
                    | ProposalEvent::Reopened
                    | ProposalEvent::Resolved
                    | ProposalEvent::Denied
                    | ProposalEvent::Expired
                    | ProposalEvent::Finished
            );
        let callback = self.inner.callback_key.is_some()
            && matches!(
                event,
                ProposalEvent::Denied | ProposalEvent::Expired | ProposalEvent::Finished
            );
        if !matrix && !callback {
            return;
        }
        // Called outside a runtime (a test of a caller): nothing to send on.
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if matrix {
            let (inner, p) = (Arc::clone(&self.inner), proposal.clone());
            rt.spawn(async move { inner.send_matrix(event, &p).await });
        }
        if callback {
            let (inner, p) = (Arc::clone(&self.inner), proposal.clone());
            rt.spawn(async move { inner.send_callback(&p).await });
        }
    }
}

impl Inner {
    /// Run `attempt` until it succeeds or fails for good; the number of
    /// tries made either way.
    async fn tries<F, Fut>(&self, mut attempt: F) -> Result<u32, (Failure, u32)>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(), Failure>>,
    {
        let mut delay = self.retry.backoff;
        let mut n = 0;
        loop {
            n += 1;
            match attempt().await {
                Ok(()) => return Ok(n),
                Err(f) if f.retryable() && n < self.retry.attempts => {
                    tokio::time::sleep(delay).await;
                    delay = delay.saturating_mul(2);
                }
                Err(f) => return Err((f, n)),
            }
        }
    }

    /// POST `body` to `url` with `headers`; success is a `2xx`.
    async fn post(
        &self,
        url: reqwest::Url,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    ) -> Result<(), Failure> {
        let mut req = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            req = req.header(name, value);
        }
        let resp = req.body(body).send().await.map_err(|e| Failure::of(&e))?;
        let status = resp.status();
        // The body is not read: the status is the answer, and dropping the
        // response closes the connection.
        if status.is_success() {
            Ok(())
        } else if status.is_redirection() {
            Err(Failure::Redirect(status.as_u16()))
        } else {
            Err(Failure::Status(status.as_u16()))
        }
    }

    /// The `public_base_url` link of proposal `id` under the policy in force.
    fn link(&self, id: i64) -> Option<String> {
        let policy = self.policy.current();
        let base = policy.proposals()?.public_base_url.as_deref()?;
        Some(format!("{}/proposals/{id}", base.trim_end_matches('/')))
    }

    async fn send_matrix(&self, event: ProposalEvent, p: &Proposal) {
        let Some(url) = self.matrix_url.clone() else {
            return;
        };
        let Some(text) = matrix_text(event, p, self.link(p.id).as_deref()) else {
            return;
        };
        let Ok(_slot) = self.slots.acquire().await else {
            return;
        };
        let body = json!({ "text": text }).to_string().into_bytes();
        let result = self
            .tries(|| {
                let (url, body) = (url.clone(), body.clone());
                async move {
                    // A policy that turned proposals off stops the notice.
                    if !self.enabled() {
                        return Err(Failure::Disabled);
                    }
                    self.post(url, Vec::new(), body).await
                }
            })
            .await;
        self.report("matrix", p.id, result);
    }

    async fn send_callback(&self, p: &Proposal) {
        let Some(key) = self.callback_key.clone() else {
            return;
        };
        // No callback for this source (or none the policy allows now): no
        // history is read and nothing is sent.
        match self.callback_target(&p.source) {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(f) => return self.report("callback", p.id, Err((f, 0))),
        }
        let Ok(_slot) = self.slots.acquire().await else {
            return;
        };
        let history = match &p.dedupe_key {
            Some(k) => self
                .store
                .history(&p.source, k, &p.grant_id, p.id, HISTORY_LIMIT)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(id = p.id, error = %e, "cannot read the history of a proposal for its callback");
                    Vec::new()
                }),
            None => Vec::new(),
        };
        let body = encode(callback_payload(p, &history));
        let delivery = delivery_id();
        let result = self
            .tries(|| {
                // The policy is read again for every try: a reload may have
                // narrowed the allowlist.
                let target = self.callback_target(&p.source);
                let ts = jiff::Timestamp::now().as_second();
                let headers = vec![
                    (TIMESTAMP_HEADER, ts.to_string()),
                    (DELIVERY_HEADER, delivery.clone()),
                    (SIGNATURE_HEADER, signature(&key, ts, &body)),
                ];
                let body = body.clone();
                async move {
                    match target {
                        Ok(Some(url)) => self.post(url, headers, body).await,
                        Ok(None) => Err(Failure::NotAllowed),
                        Err(f) => Err(f),
                    }
                }
            })
            .await;
        self.report("callback", p.id, result);
    }

    /// Whether the policy in force has proposals on.
    fn enabled(&self) -> bool {
        self.policy.current().proposals().is_some_and(|c| c.enabled)
    }

    /// The callback URL for `source` under the policy in force.
    fn callback_target(&self, source: &str) -> Result<Option<reqwest::Url>, Failure> {
        let policy = self.policy.current();
        let Some(cfg) = policy.proposals().filter(|c| c.enabled) else {
            return Err(Failure::Disabled);
        };
        // The refusal names the URL; it is logged as a kind only.
        cfg.callback_url(source).map_err(|_| Failure::NotAllowed)
    }

    fn report(&self, channel: &'static str, id: i64, result: Result<u32, (Failure, u32)>) {
        match result {
            Ok(tries) => tracing::debug!(id, channel, tries, "proposal notice delivered"),
            Err((failure, tries)) => tracing::warn!(
                id,
                channel,
                tries,
                error = %failure,
                "proposal notice not delivered (best effort, not retried later)"
            ),
        }
    }
}

/// A fresh 32-hex delivery id.
fn delivery_id() -> String {
    let mut b = [0u8; 16];
    // A failing system RNG leaves the zero id: still a valid, if repeating,
    // delivery id; the signature is what authenticates.
    let _ = getrandom::fill(&mut b);
    hex::encode(b)
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// The `X-Hlctrl-Signature` value: `sha256=` and the lowercase hex
/// HMAC-SHA256, keyed with `key`, of `"<timestamp>.<body>"` (the timestamp in
/// decimal ASCII, a dot, the raw body bytes).
pub fn signature(key: &[u8], timestamp: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

// ---------------------------------------------------------------------------
// Matrix text
// ---------------------------------------------------------------------------

/// Invisible formatting characters a message must not carry: zero-width and
/// directional marks and overrides, the byte-order mark.
pub(super) fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}' | '\u{feff}'
    )
}

/// Agent-written `text` as it may appear in a Matrix message: control and
/// invisible characters count as spaces, whitespace is collapsed, markup
/// characters are dropped, `@` is followed by a zero-width space, and the
/// result is cut to `max` characters with a trailing `…`.
pub fn clean(text: &str, max: usize) -> String {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || c.is_control() || is_invisible(c))
        .filter(|w| !w.is_empty())
        .collect();
    let joined: String = words
        .join(" ")
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | '[' | ']' | '*'))
        .collect();
    let cut: String = if joined.chars().count() > max {
        let mut s: String = joined.chars().take(max.saturating_sub(1)).collect();
        s.push('…');
        s
    } else {
        joined
    };
    cut.replace('@', "@\u{200b}")
}

/// The Matrix message for `event` on `p`, or `None` for an event that is
/// not announced. `link` is the dashboard link, when there is one.
pub fn matrix_text(event: ProposalEvent, p: &Proposal, link: Option<&str>) -> Option<String> {
    let source = clean(&p.source, 64);
    let head = match event {
        ProposalEvent::Created => format!(
            "New proposal #{} from {source} (priority {}, {} step{}): {}",
            p.id,
            p.priority,
            p.steps.len(),
            if p.steps.len() == 1 { "" } else { "s" },
            clean(&p.rationale, MAX_TEXT_CHARS),
        ),
        ProposalEvent::Reopened => format!(
            "Reopened proposal #{} from {source}, the condition is back (priority {}, {} step{}): {}",
            p.id,
            p.priority,
            p.steps.len(),
            if p.steps.len() == 1 { "" } else { "s" },
            clean(&p.rationale, MAX_TEXT_CHARS),
        ),
        ProposalEvent::Resolved => {
            let why = p
                .result
                .as_ref()
                .and_then(|r| r.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or("the condition cleared");
            format!(
                "Proposal #{} from {source} resolved on its own: {}",
                p.id,
                clean(why, MAX_TEXT_CHARS),
            )
        }
        ProposalEvent::Approved => return None,
        ProposalEvent::Denied | ProposalEvent::Expired | ProposalEvent::Finished => {
            let what = match (event, p.state) {
                (ProposalEvent::Denied, _) | (_, ProposalState::Denied) => "was denied".to_string(),
                (ProposalEvent::Expired, _) | (_, ProposalState::Expired) => {
                    "expired without a decision".to_string()
                }
                (_, ProposalState::Done) => "ran and succeeded".to_string(),
                (_, ProposalState::Failed) => match p.failed_step {
                    Some(i) => format!("failed at step {i}"),
                    None => "failed".to_string(),
                },
                (_, ProposalState::Interrupted) => {
                    "was interrupted by a server restart".to_string()
                }
                (_, other) => format!("ended {other}"),
            };
            format!(
                "Proposal #{} from {source} {what}: {}",
                p.id,
                clean(&p.rationale, OUTCOME_TEXT_CHARS),
            )
        }
    };
    Some(match link {
        Some(l) => format!("{head} {l}"),
        None => head,
    })
}

// ---------------------------------------------------------------------------
// Callback body
// ---------------------------------------------------------------------------

/// The callback body for proposal `p` and its `history` (earlier proposals
/// of the same source and `dedupe_key`, newest first):
///
/// ```json
/// { "id": 12, "source": "...", "dedupe_key": "..." | null, "grant_id": "...",
///   "rationale": "...",
///   "steps": [ { "idx": 0, "tool": "...", "args": {}, "state": "done",
///                "result": {} | null } ],
///   "outcome": "done" | "failed" | "denied" | "expired" | "interrupted",
///   "failed_step": 1 | null, "result": {} | null,
///   "deny_reason": "..." | null, "decided_by": "..." | null,
///   "history": [ { "id": 7, "state": "denied", "rationale": "...",
///                  "deny_reason": "..." | null, "decided_at": "RFC 3339" | null } ],
///   "truncated": false }
/// ```
pub fn callback_payload(p: &Proposal, history: &[Proposal]) -> Value {
    let steps: Vec<Value> = p
        .steps
        .iter()
        .map(|s| {
            json!({
                "idx": s.idx,
                "tool": s.tool,
                "args": s.args,
                "state": s.state.as_str(),
                "result": s.result,
            })
        })
        .collect();
    let history: Vec<Value> = history
        .iter()
        .map(|h| {
            json!({
                "id": h.id,
                "state": h.state.as_str(),
                "rationale": h.rationale,
                "deny_reason": h.deny_reason,
                "decided_at": h.decided_at.map(|t| t.to_string()),
            })
        })
        .collect();
    json!({
        "id": p.id,
        "source": p.source,
        "dedupe_key": p.dedupe_key,
        "grant_id": p.grant_id,
        "rationale": p.rationale,
        "steps": steps,
        "outcome": p.state.as_str(),
        "failed_step": p.failed_step,
        "result": p.result,
        "deny_reason": p.deny_reason,
        "decided_by": p.decided_by,
        "history": history,
        "truncated": false,
    })
}

/// Every step `args` or `result` over `limit` bytes of JSON replaced by a
/// marker of its size.
fn shrink(payload: &mut Value, limit: usize) {
    payload["truncated"] = json!(true);
    let Some(steps) = payload["steps"].as_array_mut() else {
        return;
    };
    for step in steps {
        for key in ["args", "result"] {
            if let Some(v) = step.get_mut(key) {
                let n = v.to_string().len();
                if n > limit {
                    *v = json!({"truncated": true, "bytes": n});
                }
            }
        }
    }
}

/// `payload` as the bytes to send: at most [`MAX_CALLBACK_BODY`] unless the
/// steps' markers alone exceed it, which sixteen steps cannot.
fn encode(mut payload: Value) -> Vec<u8> {
    let bytes = |v: &Value| v.to_string().into_bytes();
    for limit in [16 * 1024, 2 * 1024, 0] {
        let b = bytes(&payload);
        if b.len() <= MAX_CALLBACK_BODY {
            return b;
        }
        shrink(&mut payload, limit);
    }
    let b = bytes(&payload);
    if b.len() <= MAX_CALLBACK_BODY {
        return b;
    }
    payload["history"] = json!([]);
    bytes(&payload)
}

#[cfg(test)]
mod tests;
