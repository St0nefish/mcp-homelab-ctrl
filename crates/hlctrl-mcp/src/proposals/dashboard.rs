//! The owner's proposals dashboard: a second HTTP listener on
//! `proposals.dashboard_bind`, where the owner reads pending proposals and
//! approves or denies them. Approving here makes a grant's operation run, so
//! everything below fails closed.
//!
//! Caller: the **admin** (the owner), reached only through the reverse proxy
//! (Traefik with Authelia forward-auth). No grant and no MCP client reaches
//! it: the listener serves only [`router`], which mounts no MCP, health,
//! webhook or OAuth route, and the main listener mounts none of these routes.
//!
//! # Who is asking
//!
//! Every request is judged before it is routed (the gate wraps the routed
//! app, so an unknown path or method is refused the same way a known one is):
//!
//! 1. `X-Hlctrl-Proxy-Secret` must be present once and equal the startup
//!    secret `HL_PROPOSALS_PROXY_SECRET` (compared in constant time over
//!    SHA-256 digests). The proxy injects it; a client that reaches the
//!    listener directly cannot. Otherwise 401.
//! 2. `Remote-User` (set by Authelia) must be present once, 1 to 128
//!    characters, no control character, no surrounding whitespace (the
//!    approver rule of [`super::executor`]). Otherwise 401. It is trusted
//!    only together with the secret. `Remote-Groups` and every other
//!    forwarded header are ignored.
//! 3. Proposals must be on in the policy in force; otherwise 503.
//! 4. With `public_base_url` set, `Host` must equal its `host[:port]`
//!    (case-insensitive); otherwise 421.
//! 5. With `dashboard_users` non-empty, `Remote-User` must be one of them
//!    exactly; otherwise 403.
//!
//! Every 401 has the same body, whatever its cause.
//!
//! # Deciding
//!
//! `POST /proposals/{id}/approve` and `/deny` (form-urlencoded, at most
//! [`MAX_FORM_BYTES`]) also need, in this order:
//!
//! - `Origin`, present once and equal to the origin of `public_base_url`, or
//!   `http://<Host>` without one (no `Referer` fallback; 403);
//! - a form token: HMAC-SHA256 under a key derived from the proxy secret
//!   (domain-separated), over the user, the proposal id, the action and the
//!   proposal's [`super::revision`] shown on the page (403);
//! - the proposal still pending (409) and its revision still the one shown
//!   (409, "this proposal changed, reload"). The revision is checked again in
//!   the same store call as the state swap, so a dedupe update cannot slip in
//!   between.
//!
//! Then [`ProposalExecutor::approve_seen`] or [`ProposalExecutor::deny_seen`]
//! decides (the executor writes the audit row naming the approver), and the
//! answer is a 303 to the proposal's page. A deny reason's CRLF line endings
//! (how a browser submits a textarea) become LF; an empty reason is none.
//!
//! # What is shown
//!
//! Every value an agent wrote (source, dedupe key, rationale, evidence, step
//! tools and arguments, results, deny reasons, the proposer's label) is
//! untrusted. It reaches the page only through maud's escaping, with every
//! control, bidirectional or invisible formatting character shown as
//! `\u{…}` ([`visible`]). A value larger than [`MAX_VALUE_BYTES`] is cut with
//! an explicit "N bytes omitted" marker, never silently. Links, form actions
//! and redirects are built from the integer id only. The page has no script;
//! every response carries [`CSP`] and the other headers of
//! [`security_headers`].
//!
//! While a proposal is pending, a step that takes a compose project `down` (or
//! `rmi`) also shows which stopped containers of other projects need a network
//! it removes ([`lost_networks`]), read from the node for the page. It is the
//! owner's to see: it is not stored, so no proposal tool gives it to a grant,
//! and it is no part of the revision a decision is made on.
//!
//! Nothing here logs the proxy secret, a form token or a request body.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{DefaultBodyLimit, Form, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use hlctrl_core::caller::CallerRole;
use hlctrl_core::lifecycle::network_users::{NetworkNeeds, removal_needs};
use hmac::{Hmac, KeyInit, Mac};
use maud::{DOCTYPE, html};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::executor::{DecideError, ProposalExecutor};
use super::{Proposal, ProposalFilter, ProposalState, ProposalStore, Step, revision};
use crate::HomelabServer;
use crate::policy::{PolicyConfig, ProposalsSection, SharedPolicy};

/// The variable (also `_FILE`, `_OP_REF`) holding the proxy's shared secret.
pub const PROXY_SECRET_VAR: &str = "HL_PROPOSALS_PROXY_SECRET";
/// The header the reverse proxy sets to the shared secret.
pub const PROXY_SECRET_HEADER: &str = "x-hlctrl-proxy-secret";
/// The header Authelia's forward-auth sets to the signed-in user.
pub const REMOTE_USER_HEADER: &str = "remote-user";
/// The shortest proxy secret accepted, in bytes.
pub const MIN_PROXY_SECRET_BYTES: usize = 32;
/// The largest decision form accepted, in bytes.
pub const MAX_FORM_BYTES: usize = 32 * 1024;
/// The most pending proposals the list shows.
pub const PENDING_PAGE: u32 = 100;
/// The most decided proposals the list shows below the pending ones.
pub const RECENT_PAGE: u32 = 50;
/// The most earlier proposals of the same incident a detail page shows.
pub const HISTORY_PAGE: u32 = 20;
/// The largest single value shown before it is cut with a marker, in bytes.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

/// The `Content-Security-Policy` of every response: no script, styles only
/// from the dashboard's own stylesheet, forms only to itself, no framing.
pub const CSP: &str = "default-src 'none'; style-src 'self'; form-action 'self'; \
                       frame-ancestors 'none'; base-uri 'none'";

/// The longest a page waits for the inventory before it reads the nodes.
const INVENTORY_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

const STYLESHEET: &str = include_str!("dashboard.css");

/// The proxy's shared secret. Its `Debug` shows nothing of it.
#[derive(Clone)]
pub struct ProxySecret(Arc<[u8]>);

impl std::fmt::Debug for ProxySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxySecret(..)")
    }
}

impl ProxySecret {
    /// `value` as a secret, or why it is refused (naming only the variable).
    pub fn new(value: &str) -> Result<Self, String> {
        if value.len() < MIN_PROXY_SECRET_BYTES {
            return Err(format!(
                "{PROXY_SECRET_VAR} must be at least {MIN_PROXY_SECRET_BYTES} bytes"
            ));
        }
        Ok(Self(Arc::from(value.as_bytes())))
    }

    /// Whether `given` is the secret, in time independent of where they
    /// differ (both are hashed to a fixed length first).
    fn matches(&self, given: &[u8]) -> bool {
        let want = Sha256::digest(&self.0);
        let got = Sha256::digest(given);
        bool::from(want.ct_eq(&got))
    }
}

/// The dashboard's secret at startup: `None` when `proposals.dashboard_bind`
/// is not set (no listener), else the secret, or why the server must not
/// start. There is no default and no "open without a secret".
pub fn startup_secret(
    section: Option<&ProposalsSection>,
    value: Option<String>,
) -> Result<Option<ProxySecret>, String> {
    if section.and_then(|s| s.dashboard_bind).is_none() {
        return Ok(None);
    }
    let Some(value) = value else {
        return Err(format!(
            "proposals.dashboard_bind is set but {PROXY_SECRET_VAR} is not: the dashboard \
             trusts Remote-User only with the reverse proxy's shared secret"
        ));
    };
    ProxySecret::new(&value).map(Some)
}

/// The signed-in owner, as the gate admitted them.
#[derive(Debug, Clone)]
struct Owner(String);

/// The dashboard's state. Cheap to clone.
#[derive(Clone)]
pub struct Dashboard {
    inner: Arc<Inner>,
}

struct Inner {
    server: HomelabServer,
    executor: ProposalExecutor,
    store: ProposalStore,
    policy: SharedPolicy,
    secret: ProxySecret,
    /// HMAC key of the form tokens, derived from the secret.
    csrf_key: [u8; 32],
}

type HmacSha256 = Hmac<Sha256>;

impl Dashboard {
    /// The dashboard over `server`'s proposals; `None` without a state
    /// database.
    pub fn new(server: &HomelabServer, secret: ProxySecret) -> Option<Self> {
        let executor = server.proposal_executor()?;
        let store = server.proposal_store()?;
        let mut mac = HmacSha256::new_from_slice(&secret.0).expect("HMAC takes any key length");
        mac.update(b"hlctrl-proposals-dashboard-csrf-v1");
        let csrf_key: [u8; 32] = mac.finalize().into_bytes().into();
        Some(Self {
            inner: Arc::new(Inner {
                server: server.clone(),
                executor,
                store,
                policy: server.policy.clone(),
                secret,
                csrf_key,
            }),
        })
    }

    fn token_mac(&self, user: &str, id: i64, action: Action, revision: &str) -> HmacSha256 {
        let mut mac =
            HmacSha256::new_from_slice(&self.inner.csrf_key).expect("HMAC takes any key length");
        let msg = serde_json::json!(["csrf", user, id, action.as_str(), revision]).to_string();
        mac.update(msg.as_bytes());
        mac
    }

    /// The form token of `user` deciding `action` on revision `revision` of
    /// proposal `id`.
    fn token(&self, user: &str, id: i64, action: Action, revision: &str) -> String {
        hex::encode(
            self.token_mac(user, id, action, revision)
                .finalize()
                .into_bytes(),
        )
    }

    /// Whether `token` is that form token (constant-time).
    fn token_ok(&self, token: &str, user: &str, id: i64, action: Action, revision: &str) -> bool {
        let Ok(bytes) = hex::decode(token) else {
            return false;
        };
        self.token_mac(user, id, action, revision)
            .verify_slice(&bytes)
            .is_ok()
    }
}

/// What a decision form does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Approve,
    Deny,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Action::Approve => "approve",
            Action::Deny => "deny",
        }
    }
}

/// The dashboard app: its routes behind the gate, every response with the
/// security headers. It mounts nothing else.
pub fn router(d: Dashboard) -> Router {
    let routes = Router::new()
        .route("/", get(root))
        .route("/proposals", get(list))
        .route("/proposals/{id}", get(detail))
        .route("/proposals/{id}/approve", post(approve))
        .route("/proposals/{id}/deny", post(deny))
        .route("/assets/dashboard.css", get(stylesheet))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_FORM_BYTES))
        .with_state(d.clone());
    // The gate wraps the routed app from outside: it runs before routing,
    // for every path and method.
    Router::new()
        .fallback_service(routes)
        .layer(axum::middleware::from_fn_with_state(d, gate))
        .layer(axum::middleware::map_response(security_headers))
}

/// The headers every response carries, refusals included.
async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // Not `no-referrer`: under it a browser sends `Origin: null` on a form
    // POST (the Fetch standard's "append a request Origin header"), and the
    // Origin check of a decision would refuse every real one. The pages link
    // nowhere off-site, so `same-origin` leaks nothing.
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// The one value of header `name`, as bytes; `None` when it is absent or
/// repeated.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a [u8]> {
    let mut all = headers.get_all(name).iter();
    let first = all.next()?;
    if all.next().is_some() {
        return None;
    }
    Some(first.as_bytes())
}

/// The request's `Host` (or the HTTP/2 authority).
fn request_host(req: &Request) -> Option<String> {
    match single(req.headers(), header::HOST.as_str()) {
        Some(h) => std::str::from_utf8(h).ok().map(str::to_string),
        None if req.headers().get(header::HOST).is_none() => {
            req.uri().authority().map(|a| a.as_str().to_string())
        }
        None => None,
    }
}

/// `host[:port]` of `public_base_url` as a client sends it in `Host`.
fn base_authority(url: &reqwest::Url) -> Option<String> {
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response()
}

/// The enabled `proposals` section of `policy`, if any.
fn section(policy: &PolicyConfig) -> Option<&ProposalsSection> {
    policy.proposals().filter(|c| c.enabled)
}

/// `public_base_url`, parsed.
fn base_url(cfg: &ProposalsSection) -> Option<reqwest::Url> {
    cfg.public_base_url
        .as_deref()
        .and_then(|u| reqwest::Url::parse(u).ok())
}

/// The path the dashboard is served under (`public_base_url`'s path without
/// its trailing `/`; empty at the root).
fn prefix(cfg: &ProposalsSection) -> String {
    base_url(cfg)
        .map(|u| u.path().trim_end_matches('/').to_string())
        .unwrap_or_default()
}

/// The gate ([the module doc](self#who-is-asking)).
async fn gate(State(d): State<Dashboard>, mut req: Request, next: Next) -> Response {
    let secret_ok = single(req.headers(), PROXY_SECRET_HEADER)
        .is_some_and(|given| d.inner.secret.matches(given));
    if !secret_ok {
        return unauthorized();
    }
    let user = single(req.headers(), REMOTE_USER_HEADER)
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| super::executor::approver(v).ok());
    let Some(user) = user else {
        return unauthorized();
    };
    let policy = d.inner.policy.current();
    let Some(cfg) = section(&policy) else {
        return page(
            StatusCode::SERVICE_UNAVAILABLE,
            "",
            "Proposals are off",
            html! { p.notice { "Proposals are not enabled on this server (server.yaml proposals)." } },
        );
    };
    if let Some(base) = base_url(cfg) {
        let expected = base_authority(&base);
        let host = request_host(&req);
        let matches = matches!((&expected, &host), (Some(e), Some(h)) if e.eq_ignore_ascii_case(h));
        if !matches {
            return (StatusCode::MISDIRECTED_REQUEST, "misdirected request\n").into_response();
        }
    }
    if !cfg.dashboard_users.is_empty() && !cfg.dashboard_users.contains(&user) {
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }
    drop(policy);
    req.extensions_mut().insert(Owner(user));
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// Whether `c` is shown as an escape rather than as itself: a control
/// character other than a newline or a tab, or a bidirectional or invisible
/// formatting character.
fn hidden_char(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(c,
            '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}')
}

/// `s` with every [`hidden_char`] written as `\u{…}`, for multi-line text.
fn visible(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if hidden_char(c) {
            let _ = write!(out, "\\u{{{:04x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// [`visible`] for a one-line value: a newline or a tab is escaped too.
fn visible_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if hidden_char(c) || c == '\n' || c == '\t' {
            let _ = write!(out, "\\u{{{:04x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// `s` cut to at most `max` bytes on a character boundary, and how many
/// bytes were cut.
fn cut(s: &str, max: usize) -> (&str, usize) {
    if s.len() <= max {
        return (s, 0);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], s.len() - end)
}

/// Untrusted multi-line text in a `<pre>`, cut with a marker past
/// [`MAX_VALUE_BYTES`].
fn pre_text(text: &str, class: &str) -> maud::Html {
    let (head, omitted) = cut(text, MAX_VALUE_BYTES);
    html! {
        pre class=(class) {
            (visible(head))
            @if omitted > 0 {
                span.omitted { "[" (omitted) " bytes omitted]" }
            }
        }
    }
}

/// A JSON value in a `<pre>` ([`pre_text`]): pretty-printed when that
/// fits [`MAX_VALUE_BYTES`], else compact, so a value propose bounded at
/// that size (compact) is always shown whole; only a larger one is cut.
fn pre_json(value: &Value, class: &str) -> maud::Html {
    let pretty = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    if pretty.len() <= MAX_VALUE_BYTES {
        return pre_text(&pretty, class);
    }
    pre_text(&value.to_string(), class)
}

/// A one-line untrusted value, cut at `max` bytes with a marker.
fn line(text: &str, max: usize) -> maud::Html {
    let (head, omitted) = cut(text, max);
    html! {
        (visible_line(head))
        @if omitted > 0 {
            span.omitted { "[" (omitted) " bytes omitted]" }
        }
    }
}

/// A duration in seconds, as `2d 3h`, `5m 10s` or `40s`.
fn age(secs: i64) -> String {
    let s = secs.max(0);
    let (d, h, m, s) = (s / 86_400, s % 86_400 / 3600, s % 3600 / 60, s % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, m) => format!("{m}m {s}s"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

/// The row class of a proposal in `state`: decided ones dimmer, and those
/// nobody acted on dimmest.
fn state_class(state: ProposalState) -> &'static str {
    match state {
        ProposalState::Resolved | ProposalState::Superseded | ProposalState::Expired => "dimmer",
        s if s.is_final() => "dim",
        _ => "",
    }
}

/// A whole HTML page.
fn page(status: StatusCode, prefix: &str, title: &str, body: maud::Html) -> Response {
    let markup = html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " - proposals" }
                link rel="stylesheet" href=(format!("{prefix}/assets/dashboard.css"));
            }
            body {
                main {
                    header.top {
                        h1 { a href=(format!("{prefix}/proposals")) { "Proposals" } }
                    }
                    (body)
                }
            }
        }
    };
    (status, Html(markup.into_string())).into_response()
}

/// A plain page for a refusal or a failure.
fn message(status: StatusCode, prefix: &str, title: &str, text: &str) -> Response {
    page(
        status,
        prefix,
        title,
        html! { h2 { (title) } p.notice { (text) } },
    )
}

/// The current policy's path prefix.
fn current_prefix(d: &Dashboard) -> String {
    section(&d.inner.policy.current())
        .map(prefix)
        .unwrap_or_default()
}

fn store_failed(prefix: &str, e: &dyn std::fmt::Display) -> Response {
    tracing::error!(error = %e, "the proposals dashboard could not read the proposal store");
    message(
        StatusCode::INTERNAL_SERVER_ERROR,
        prefix,
        "Store failure",
        "The proposal store could not be read. See the server log.",
    )
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

async fn root(State(d): State<Dashboard>) -> Response {
    Redirect::to(&format!("{}/proposals", current_prefix(&d))).into_response()
}

async fn not_found(State(d): State<Dashboard>) -> Response {
    message(
        StatusCode::NOT_FOUND,
        &current_prefix(&d),
        "Not found",
        "There is no such page.",
    )
}

async fn stylesheet() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLESHEET,
    )
        .into_response()
}

/// One row of the list.
fn row(prefix: &str, now: i64, p: &Proposal) -> maud::Html {
    let tools: Vec<&str> = p.steps.iter().map(|s| s.tool.as_str()).collect();
    let first_line = p.rationale.lines().next().unwrap_or("");
    let more = first_line.len() < p.rationale.len();
    html! {
        tr class=(state_class(p.state)) {
            td { a href=(format!("{prefix}/proposals/{}", p.id)) { "#" (p.id) } }
            td.state { (p.state.as_str()) }
            td { (p.priority) }
            td { (age(now - p.created_at.as_second())) }
            td { (line(&p.source, 200)) }
            td { (line(&p.proposer, 200)) }
            td { (tools.len()) ": " (line(&tools.join(", "), 400)) }
            td {
                (line(first_line, 240))
                @if more { " (more on the proposal's page)" }
            }
        }
    }
}

fn table(prefix: &str, now: i64, rows: &[Proposal]) -> maud::Html {
    html! {
        div.wrap {
            table {
                thead { tr {
                    th { "Id" } th { "State" } th { "Priority" } th { "Age" }
                    th { "Source" } th { "Proposer" } th { "Steps" } th { "Rationale" }
                } }
                tbody { @for p in rows { (row(prefix, now, p)) } }
            }
        }
    }
}

async fn list(
    State(d): State<Dashboard>,
    axum::Extension(owner): axum::Extension<Owner>,
) -> Response {
    let prefix = current_prefix(&d);
    let pending = d
        .inner
        .store
        .list(ProposalFilter {
            state: Some(ProposalState::Pending),
            limit: Some(PENDING_PAGE),
            ..ProposalFilter::default()
        })
        .await;
    let recent = d.inner.store.recent_decided(RECENT_PAGE).await;
    let (pending, recent) = match (pending, recent) {
        (Ok(p), Ok(r)) => (p, r),
        (Err(e), _) | (_, Err(e)) => return store_failed(&prefix, &e),
    };
    let now = d.inner.store.now().as_second();
    page(
        StatusCode::OK,
        &prefix,
        "Proposals",
        html! {
            p.who { "Signed in as " (visible_line(&owner.0)) }
            h2 { "Pending (" (pending.len()) ")" }
            @if pending.is_empty() {
                p.notice { "Nothing is waiting for a decision." }
            } @else {
                (table(&prefix, now, &pending))
                @if pending.len() as u32 >= PENDING_PAGE {
                    p.label { "Showing the first " (PENDING_PAGE) " pending proposals." }
                }
            }
            h2 { "Recently decided" }
            @if recent.is_empty() {
                p.notice { "None yet." }
            } @else {
                (table(&prefix, now, &recent))
            }
        },
    )
}

/// The id in a path, when it is a proposal id.
fn parse_id(raw: &str) -> Option<i64> {
    raw.parse::<i64>().ok().filter(|id| *id > 0)
}

async fn detail(
    State(d): State<Dashboard>,
    axum::Extension(owner): axum::Extension<Owner>,
    Path(raw): Path<String>,
) -> Response {
    let prefix = current_prefix(&d);
    let Some(id) = parse_id(&raw) else {
        return message(
            StatusCode::NOT_FOUND,
            &prefix,
            "Not found",
            "No such proposal.",
        );
    };
    let p = match d.inner.store.get(id).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return message(
                StatusCode::NOT_FOUND,
                &prefix,
                "Not found",
                "No such proposal.",
            );
        }
        Err(e) => return store_failed(&prefix, &e),
    };
    let history = match &p.dedupe_key {
        Some(key) => match d
            .inner
            .store
            .history(&p.source, key, &p.grant_id, p.id, HISTORY_PAGE)
            .await
        {
            Ok(h) => h,
            Err(e) => return store_failed(&prefix, &e),
        },
        None => Vec::new(),
    };
    let lost = match p.state {
        ProposalState::Pending => lost_networks(&d.inner.server, &p).await,
        _ => BTreeMap::new(),
    };
    let now = d.inner.store.now().as_second();
    let body = detail_body(&d, &owner.0, &prefix, now, &p, &history, &lost);
    page(StatusCode::OK, &prefix, &format!("Proposal #{id}"), body)
}

/// The node and project a step takes down with its networks: a
/// `homelab_compose_remove` `down` or `rmi`.
fn taken_down(s: &Step) -> Option<(&str, &str)> {
    let op = s.args.get("operation").and_then(Value::as_str);
    if s.tool != "homelab_compose_remove" || !matches!(op, Some("down" | "rmi")) {
        return None;
    }
    let at = |key: &str| s.resolved_target.get(key).and_then(Value::as_str);
    Some((at("node")?, at("project")?))
}

/// For each step of `p`, by its index, that takes a project down: the stopped
/// containers that need a network it removes, as the nodes are now. Read as
/// the owner, the steps beside each other. A step is judged as the run
/// reaches it: the projects of the earlier steps on its node are gone, those
/// of the later ones are not (a run stops at the first step that fails). It
/// never fails and is bounded in time ([`INVENTORY_WAIT`], then
/// [`removal_needs`]'s own bound).
async fn lost_networks(server: &HomelabServer, p: &Proposal) -> BTreeMap<i64, NetworkNeeds> {
    let mut gone: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut steps = Vec::new();
    for s in &p.steps {
        if let Some((node, project)) = taken_down(s) {
            let gone = gone.entry(node).or_default();
            gone.insert(project.to_string());
            steps.push((s.idx, node.to_string(), project.to_string(), gone.clone()));
        }
    }
    if steps.is_empty() {
        return BTreeMap::new();
    }
    // A writer of the state clone can hold its guard for a whole git push.
    let inv = match tokio::time::timeout(INVENTORY_WAIT, server.load_inventory()).await {
        Ok(Ok(inv)) => Ok(Arc::new(inv)),
        Ok(Err(e)) => Err(format!("the inventory could not be read ({e})")),
        Err(_) => Err("the inventory could not be read (no answer in time)".to_string()),
    };
    let mut out = BTreeMap::new();
    let mut reads = tokio::task::JoinSet::new();
    for (idx, node, project, gone) in steps {
        // What stands if the read does not come back.
        let why = match &inv {
            Ok(_) => "the node could not be read".to_string(),
            Err(why) => why.clone(),
        };
        let unknown = NetworkNeeds {
            not_checked: vec![why],
            ..NetworkNeeds::default()
        };
        out.insert(idx, unknown);
        if let Ok(inv) = &inv {
            let (server, inv) = (server.clone(), Arc::clone(inv));
            reads.spawn(async move {
                let (runner, cfg) = (server.runner.as_ref(), &server.cfg);
                let mut found =
                    removal_needs(runner, &inv, cfg, &CallerRole::Admin, &node, &gone).await;
                (idx, found.remove(&project))
            });
        }
    }
    while let Some(read) = reads.join_next().await {
        if let Ok((idx, Some(needs))) = read {
            out.insert(idx, needs);
        }
    }
    out
}

/// What a step's removal does to stopped containers of other projects.
fn lost_networks_of(needs: &NetworkNeeds) -> maud::Html {
    let lines = needs.lines();
    html! {
        p.label { "Networks it removes (read from the node for this page; not part of the approval)" }
        @if lines.is_empty() {
            p { "No stopped container that is there when this step runs needs one." }
        } @else {
            ul {
                @for l in &lines { li { (line(l, MAX_VALUE_BYTES)) } }
            }
        }
    }
}

fn detail_body(
    d: &Dashboard,
    user: &str,
    prefix: &str,
    now: i64,
    p: &Proposal,
    history: &[Proposal],
    lost: &BTreeMap<i64, NetworkNeeds>,
) -> maud::Html {
    let rev = revision(p);
    let pending = p.state == ProposalState::Pending;
    html! {
        p.who { "Signed in as " (visible_line(user)) }
        h2 { "Proposal #" (p.id) " " span.state { (p.state.as_str()) } }
        dl.fields {
            dt { "Source" } dd { (line(&p.source, 400)) }
            dt { "Dedupe key" } dd {
                @match &p.dedupe_key { Some(k) => { (line(k, 400)) } None => { "none" } }
            }
            dt { "Proposer (grant label)" } dd { (line(&p.proposer, 400)) }
            dt { "Grant" } dd { code { (line(&p.grant_id, 200)) } }
            dt { "Priority" } dd { (p.priority) }
            dt { "Age" } dd { (age(now - p.created_at.as_second())) " (created " (p.created_at.to_string()) ", updated " (p.updated_at.to_string()) ")" }
            @if let Some(by) = &p.decided_by {
                dt { "Decided by" } dd { (line(by, 400)) }
            }
            @if let Some(at) = &p.decided_at {
                dt { "Decided at" } dd { (at.to_string()) }
            }
            @if let Some(idx) = p.failed_step {
                dt { "Failed at step" } dd { (idx) }
            }
        }
        p.label { "Rationale (written by the proposing agent)" }
        (pre_text(&p.rationale, "agent"))
        p.label { "Evidence (written by the proposing agent)" }
        @match &p.evidence {
            Some(e) => { (pre_json(e, "agent")) }
            None => { p { "none" } }
        }
        @if let Some(reason) = &p.deny_reason {
            p.label { "Deny reason" }
            (pre_text(reason, ""))
        }
        @if let Some(c) = &p.condition_cleared {
            p.notice {
                "Its source reported the condition cleared at " (c.at.to_string()) ": "
                (line(&c.reason, 400)) ". The run was not stopped."
            }
        }
        @if let Some(result) = &p.result {
            p.label { "Result" }
            (pre_json(result, ""))
        }
        h2 { "Steps (" (p.steps.len()) "), run in this order" }
        @for s in &p.steps {
            section.step {
                h3 {
                    "Step " (s.idx) ": " code { (line(&s.tool, 400)) }
                    " " span.state { (s.state.as_str()) }
                }
                p.label { "Arguments, exactly as they will be sent" }
                (pre_json(&s.args, ""))
                p.label { "Resolved target" }
                (pre_json(&s.resolved_target, ""))
                @if let Some(needs) = lost.get(&s.idx) {
                    (lost_networks_of(needs))
                }
                p.label {
                    "Digest " code title=(visible_line(&s.digest)) {
                        (visible_line(s.digest.get(..12).unwrap_or(&s.digest)))
                    }
                }
                @if let Some(r) = &s.result {
                    p.label { "Result" }
                    (pre_json(r, ""))
                }
            }
        }
        @if pending {
            div.decide {
                form method="post" action=(format!("{prefix}/proposals/{}/approve", p.id)) {
                    input type="hidden" name="token" value=(d.token(user, p.id, Action::Approve, &rev));
                    input type="hidden" name="revision" value=(rev);
                    button.approve type="submit" {
                        "Approve and run " (p.steps.len()) " step(s)"
                    }
                }
                form method="post" action=(format!("{prefix}/proposals/{}/deny", p.id)) {
                    input type="hidden" name="token" value=(d.token(user, p.id, Action::Deny, &rev));
                    input type="hidden" name="revision" value=(rev);
                    label for="reason" { "Reason (optional, the proposer reads it)" }
                    textarea id="reason" name="reason" maxlength="2000" {}
                    button.deny type="submit" { "Deny" }
                }
            }
        } @else {
            p.notice { "This proposal is " (p.state.as_str()) "; it can no longer be decided." }
        }
        h2 { "Log" }
        ul.log {
            @for e in &p.log {
                li {
                    (e.at.to_string()) " " strong { (visible_line(&e.kind)) }
                    @if let Some(d) = &e.detail {
                        " " (line(&d.to_string(), 600))
                    }
                }
            }
        }
        @if !history.is_empty() {
            h2 { "Earlier proposals for the same incident" }
            (table(prefix, now, history))
        }
    }
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

/// A decision form as posted.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideForm {
    token: String,
    revision: String,
    #[serde(default)]
    reason: Option<String>,
}

async fn approve(
    State(d): State<Dashboard>,
    axum::Extension(owner): axum::Extension<Owner>,
    Path(raw): Path<String>,
    headers: HeaderMap,
    form: Result<Form<DecideForm>, FormRejection>,
) -> Response {
    decide(&d, &owner.0, &raw, &headers, Action::Approve, form).await
}

async fn deny(
    State(d): State<Dashboard>,
    axum::Extension(owner): axum::Extension<Owner>,
    Path(raw): Path<String>,
    headers: HeaderMap,
    form: Result<Form<DecideForm>, FormRejection>,
) -> Response {
    decide(&d, &owner.0, &raw, &headers, Action::Deny, form).await
}

/// The origin a decision form must come from: `public_base_url`'s, else
/// `http://<Host>` (the listener's own scheme).
fn expected_origin(cfg: &ProposalsSection, headers: &HeaderMap) -> Option<String> {
    match base_url(cfg) {
        Some(url) => Some(url.origin().ascii_serialization()),
        None => {
            let host = single(headers, header::HOST.as_str())?;
            Some(format!("http://{}", std::str::from_utf8(host).ok()?))
        }
    }
}

/// A deny reason as the owner meant it: CRLF line endings (a browser's
/// textarea) as LF, and an empty one as none.
fn deny_reason(raw: Option<String>) -> Option<String> {
    let r = raw?.replace("\r\n", "\n");
    (!r.trim().is_empty()).then_some(r)
}

/// The decision flow ([the module doc](self#deciding)).
async fn decide(
    d: &Dashboard,
    user: &str,
    raw_id: &str,
    headers: &HeaderMap,
    action: Action,
    form: Result<Form<DecideForm>, FormRejection>,
) -> Response {
    let (prefix, origin) = {
        let policy = d.inner.policy.current();
        let Some(cfg) = section(&policy) else {
            return message(
                StatusCode::SERVICE_UNAVAILABLE,
                "",
                "Proposals are off",
                "Proposals are not enabled on this server.",
            );
        };
        (prefix(cfg), expected_origin(cfg, headers))
    };
    let origin_ok = match (origin, single(headers, header::ORIGIN.as_str())) {
        (Some(want), Some(got)) => want.as_bytes() == got,
        _ => false,
    };
    if !origin_ok {
        return message(
            StatusCode::FORBIDDEN,
            &prefix,
            "Refused",
            "This form did not come from the dashboard (its Origin is missing or foreign).",
        );
    }
    let form = match form {
        Ok(Form(f)) => f,
        Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return message(
                StatusCode::PAYLOAD_TOO_LARGE,
                &prefix,
                "Too large",
                "The form is too large (at most 32 KiB); a deny reason is at most 2000 characters.",
            );
        }
        Err(_) => {
            return message(
                StatusCode::BAD_REQUEST,
                &prefix,
                "Bad form",
                "The form could not be read.",
            );
        }
    };
    let Some(id) = parse_id(raw_id) else {
        return message(
            StatusCode::NOT_FOUND,
            &prefix,
            "Not found",
            "No such proposal.",
        );
    };
    if !d.token_ok(&form.token, user, id, action, &form.revision) {
        return message(
            StatusCode::FORBIDDEN,
            &prefix,
            "Refused",
            "The form's token is not valid for you, this proposal and this action. Reload the \
             proposal and decide again.",
        );
    }
    let p = match d.inner.store.get(id).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return message(
                StatusCode::NOT_FOUND,
                &prefix,
                "Not found",
                "No such proposal.",
            );
        }
        Err(e) => return store_failed(&prefix, &e),
    };
    if p.state != ProposalState::Pending {
        return decide_failed(&prefix, DecideError::NotPending { id, state: p.state });
    }
    if revision(&p) != form.revision {
        return decide_failed(&prefix, DecideError::Changed { id });
    }
    let seen = Some(form.revision);
    let outcome = match action {
        Action::Approve => d
            .inner
            .executor
            .approve_seen(id, user, seen)
            .await
            // The replay runs on its own; its handle is not needed here.
            .map(drop),
        Action::Deny => {
            let reason = deny_reason(form.reason);
            d.inner
                .executor
                .deny_seen(id, user, reason.as_deref(), seen)
                .await
        }
    };
    match outcome {
        Ok(()) => {
            tracing::info!(
                id,
                action = action.as_str(),
                "proposal decided on the dashboard"
            );
            Redirect::to(&format!("{prefix}/proposals/{id}")).into_response()
        }
        Err(e) => decide_failed(&prefix, e),
    }
}

/// The page of a refused decision.
fn decide_failed(prefix: &str, e: DecideError) -> Response {
    let (status, title) = match &e {
        DecideError::Disabled => (StatusCode::SERVICE_UNAVAILABLE, "Proposals are off"),
        DecideError::NotFound { .. } => (StatusCode::NOT_FOUND, "Not found"),
        DecideError::NotPending { .. } => (StatusCode::CONFLICT, "Already decided"),
        DecideError::Changed { .. } => (StatusCode::CONFLICT, "This proposal changed, reload"),
        DecideError::Expired { .. } => (StatusCode::GONE, "Expired"),
        DecideError::Invalid(_) => (StatusCode::BAD_REQUEST, "Refused"),
        DecideError::Store(e) => return store_failed(prefix, e),
    };
    message(status, prefix, title, &e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_is_required_whenever_the_dashboard_is_bound() {
        let bound = ProposalsSection {
            dashboard_bind: Some("127.0.0.1:8081".parse().unwrap()),
            ..ProposalsSection::default()
        };
        let long = "s".repeat(MIN_PROXY_SECRET_BYTES);
        // No listener: no secret needed.
        assert!(startup_secret(None, None).unwrap().is_none());
        assert!(
            startup_secret(Some(&ProposalsSection::default()), None)
                .unwrap()
                .is_none()
        );
        // A listener: the secret, at least 32 bytes.
        let missing = startup_secret(Some(&bound), None).unwrap_err();
        assert!(missing.contains(PROXY_SECRET_VAR), "{missing}");
        let short = "x".repeat(MIN_PROXY_SECRET_BYTES - 1);
        let err = startup_secret(Some(&bound), Some(short.clone())).unwrap_err();
        assert!(err.contains(PROXY_SECRET_VAR), "{err}");
        assert!(!err.contains(&short), "the error never carries the value");
        assert!(startup_secret(Some(&bound), Some(long)).unwrap().is_some());
        // The secret's Debug shows nothing of it.
        let s = ProxySecret::new(&"k".repeat(40)).unwrap();
        assert_eq!(format!("{s:?}"), "ProxySecret(..)");
        assert!(s.matches("k".repeat(40).as_bytes()));
        assert!(!s.matches("k".repeat(39).as_bytes()));
        assert!(!s.matches(b""));
    }

    /// Markup in an untrusted value is text on the page, in an element and in
    /// a quoted attribute.
    #[test]
    fn markup_in_a_value_is_escaped() {
        let evil = r#"</pre><script>x('&')</script>" onload="y"#;
        let text = "&lt;/pre&gt;&lt;script&gt;x('&amp;')&lt;/script&gt;&quot; onload=&quot;y";
        assert_eq!(line(evil, 1000).into_string(), text);
        assert_eq!(
            pre_text(evil, evil).into_string(),
            format!("<pre class=\"{text}\">{text}</pre>")
        );
        assert!(
            !pre_json(&Value::from(evil), "c")
                .into_string()
                .contains("<script")
        );
    }

    #[test]
    fn hidden_characters_are_shown_escaped() {
        assert_eq!(visible("a\u{202e}b"), "a\\u{202e}b");
        assert_eq!(visible("x\u{1b}[1m"), "x\\u{001b}[1m");
        assert_eq!(
            visible("keep\nnewlines\tand tabs"),
            "keep\nnewlines\tand tabs"
        );
        assert_eq!(visible_line("one\nline"), "one\\u{000a}line");
        for c in [
            '\u{200b}',
            '\u{2066}',
            '\u{feff}',
            '\u{061c}',
            '\u{0085}',
            '\u{e0041}',
        ] {
            assert!(hidden_char(c), "{c:?}");
        }
        assert!(!hidden_char('é'));
    }

    #[test]
    fn a_cut_is_on_a_character_boundary_and_counted() {
        assert_eq!(cut("abc", 5), ("abc", 0));
        assert_eq!(cut("abcdef", 4), ("abcd", 2));
        // "é" is two bytes: a cut inside it backs off.
        assert_eq!(cut("aé", 2), ("a", 2));
    }

    #[test]
    fn a_deny_reason_is_normalized_not_cleaned() {
        assert_eq!(deny_reason(None), None);
        assert_eq!(deny_reason(Some(String::new())), None);
        assert_eq!(deny_reason(Some(" \r\n ".into())), None);
        assert_eq!(
            deny_reason(Some("not now\r\nlater".into())).as_deref(),
            Some("not now\nlater")
        );
    }

    #[test]
    fn ages_read_at_a_glance() {
        assert_eq!(age(-5), "0s");
        assert_eq!(age(40), "40s");
        assert_eq!(age(310), "5m 10s");
        assert_eq!(age(3 * 3600 + 120), "3h 2m");
        assert_eq!(age(2 * 86_400 + 3 * 3600), "2d 3h");
    }

    #[test]
    fn the_host_of_a_base_url_is_what_a_client_sends() {
        let u = |s| reqwest::Url::parse(s).unwrap();
        assert_eq!(
            base_authority(&u("https://triage.example.org")).as_deref(),
            Some("triage.example.org")
        );
        assert_eq!(
            base_authority(&u("https://triage.example.org:8443/x")).as_deref(),
            Some("triage.example.org:8443")
        );
        assert_eq!(
            base_authority(&u("https://triage.example.org:443")).as_deref(),
            Some("triage.example.org")
        );
    }
}
