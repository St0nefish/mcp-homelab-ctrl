//! Who is calling: the [`Principal`] each MCP request carries, and the HTTP
//! middleware that establishes it on the two MCP routes.
//!
//! * **`/mcp`** (and every other path the MCP fallback serves) sits behind the
//!   operator auth layer. [`reject_grant_tokens`] runs first and refuses any
//!   request presenting a grant token, whatever else it carries; the auth layer
//!   then admits the static token or an OAuth access token; and
//!   [`operator_principal`] turns what it admitted into
//!   [`Principal::Operator`].
//! * **`/mcp/grant`** sits outside that layer. [`grant_principal`] admits only a
//!   grant token, verified against the grant store on every request, and
//!   inserts [`Principal::Grant`]. A static token or an OAuth access token is
//!   refused there. The sidecar's forge log beneath it
//!   (`audit::FORGE_LOG_PATH`) is admitted the same way; its liveness poll
//!   (`liveness::LIVENESS_PATH`) applies the same token rule
//!   ([`presented_grant_token`]) but answers for an inactive grant too.
//!
//! The principal travels in the HTTP request's extensions. rmcp hands a tool
//! the request's [`Parts`] through its `RequestContext`, and
//! [`from_context`] reads the principal back out of them. The server's
//! `call_tool` then runs the tool inside [`scope`], so the handler, which
//! resolves the call's target, reads the same principal through [`current`]
//! when it authorizes that target.

use std::sync::Arc;

use hlctrl_core::caller::{CallerRole, TenantAllowance};
use hlctrl_core::discovery::NameMatch;

use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use oauth_resource_server::Credential;
use rmcp::RoleServer;
use rmcp::service::RequestContext;
use tracing::{error, warn};

use crate::HOMELAB_TOKEN_HEADER;
use crate::grants::{Grant, GrantError, GrantSpec, GrantStore, TOKEN_PREFIX};

/// Path of the grant-token MCP endpoint.
pub const GRANT_PATH: &str = "/mcp/grant";

/// The reason `tools/list` and `tools/call` give, and the audit row records,
/// when a caller that is not an OAuth operator reaches an administration tool
/// (`ops::ToolOps::admin`).
pub const ADMIN_REFUSAL: &str = "needs an operator signed in with OAuth";

/// How an operator principal authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorCredential {
    /// An OAuth access token.
    OAuth,
    /// The static `HOMELAB_MCP_TOKEN`.
    StaticToken,
    /// No credential: the server runs with no auth configured (loopback only).
    Unauthenticated,
}

/// The caller of one MCP request.
#[derive(Debug, Clone)]
pub enum Principal {
    /// The operator, on `/mcp`. `sub` and `client_id` come from an OAuth
    /// access token; the static token and the unauthenticated mode carry no
    /// subject and no client.
    Operator {
        credential: OperatorCredential,
        sub: Option<String>,
        /// The OAuth client the access token was issued to.
        client_id: Option<String>,
    },
    /// A grant, on `/mcp/grant`: active (neither expired nor revoked) when the
    /// request arrived.
    Grant(Arc<Grant>),
}

impl Principal {
    /// How this caller's service names are matched: a grant gets exact
    /// names only, so a name it was not granted can never fuzzily resolve to
    /// one it was.
    pub fn name_match(&self) -> NameMatch {
        match self {
            Principal::Operator { .. } => NameMatch::Fuzzy,
            Principal::Grant(_) => NameMatch::Exact,
        }
    }

    /// The role this caller's helper requests carry before any witness
    /// resolves an allowance: an operator is the owner (`admin`); a grant is
    /// a tenant with nothing allowed outside the call's projects, never
    /// admin. An authorized action carries the role its witness resolved
    /// instead (`crate::role`), which adds the grant's allowance; so does a
    /// list tool that reads one project at a time (`homelab_drift`, the
    /// listing of `homelab_compose_standards`), through `role::caller_for`.
    /// Never use this role to judge a grant's project: its allowance is
    /// empty.
    pub fn caller_role(&self) -> CallerRole {
        match self {
            Principal::Operator { .. } => CallerRole::Admin,
            Principal::Grant(_) => CallerRole::Tenant(TenantAllowance::none()),
        }
    }

    /// Whether this caller is an operator signed in with an OAuth access
    /// token (whatever its scopes): who the administration tools (grants,
    /// the audit log) serve. The static token and the unauthenticated mode
    /// name no one, and a grant is a tenant.
    pub fn is_oauth_operator(&self) -> bool {
        matches!(
            self,
            Principal::Operator {
                credential: OperatorCredential::OAuth,
                ..
            }
        )
    }

    /// The OAuth client this caller's access token was issued to; `None` for
    /// every other kind of principal.
    pub fn client_id(&self) -> Option<&str> {
        match self {
            Principal::Operator { client_id, .. } => client_id.as_deref(),
            Principal::Grant(_) => None,
        }
    }

    /// The name the audit log and grant records carry for this caller: an
    /// operator's OAuth subject (`oauth:<sub>`, or `oauth` with none),
    /// `static-token`, `unauthenticated`; a grant's label.
    pub fn audit_name(&self) -> String {
        match self {
            Principal::Operator {
                credential: OperatorCredential::OAuth,
                sub,
                ..
            } => match sub {
                Some(sub) => format!("oauth:{sub}"),
                None => "oauth".to_string(),
            },
            Principal::Operator {
                credential: OperatorCredential::StaticToken,
                ..
            } => "static-token".to_string(),
            Principal::Operator {
                credential: OperatorCredential::Unauthenticated,
                ..
            } => "unauthenticated".to_string(),
            Principal::Grant(g) => g.label.as_str().to_string(),
        }
    }
}

/// The principal of the HTTP request a tool call arrived on. `None` only when
/// the call did not come through either MCP route (no route inserts nothing).
pub fn from_context(ctx: &RequestContext<RoleServer>) -> Option<&Principal> {
    ctx.extensions.get::<Parts>()?.extensions.get::<Principal>()
}

tokio::task_local! {
    /// The principal of the tool call being served, set by
    /// `HomelabServer::call_tool` around the tool's own future.
    static CURRENT: Principal;
}

/// Run `fut` as `principal`'s call: [`current`] returns it inside.
pub async fn scope<F: std::future::Future>(principal: Principal, fut: F) -> F::Output {
    CURRENT.scope(principal, fut).await
}

/// The principal of the tool call being served; `None` outside [`scope`].
pub fn current() -> Option<Principal> {
    CURRENT.try_with(Principal::clone).ok()
}

/// What an OAuth operator's call is limited to by the `principals` section
/// (`crate::principals`), fixed when the call starts.
#[derive(Debug, Clone)]
pub enum ClientLimit {
    /// The rules of a restricted client.
    Rules(Arc<GrantSpec>),
    /// The client was not listed when the call started (or was removed by a
    /// reload since the check that admitted it): nothing is permitted.
    Nothing,
}

tokio::task_local! {
    /// The limit of the tool call being served, set by
    /// `HomelabServer::call_tool` around the tool's own future. Unset for
    /// every call that has none.
    static CLIENT_LIMIT: ClientLimit;
}

/// Run `fut` limited to `limit` when there is one ([`client_limit`] returns
/// it inside); with `None` it runs unlimited.
pub async fn scope_client_limit<F: std::future::Future>(
    limit: Option<ClientLimit>,
    fut: F,
) -> F::Output {
    match limit {
        Some(limit) => CLIENT_LIMIT.scope(limit, fut).await,
        None => fut.await,
    }
}

/// The limit of the tool call being served; `None` outside
/// [`scope_client_limit`] and for a call that has none.
pub fn client_limit() -> Option<ClientLimit> {
    CLIENT_LIMIT.try_with(ClientLimit::clone).ok()
}

/// The role of the tool call being served ([`Principal::caller_role`]).
/// Outside [`scope`] no principal is known, and the answer fails closed: a
/// tenant, never admin.
pub fn current_caller_role() -> CallerRole {
    current().map_or(CallerRole::Tenant(TenantAllowance::none()), |p| {
        p.caller_role()
    })
}

/// Every credential candidate a request presents: the token of each
/// `Authorization: Bearer` value and each `X-Homelab-Token` value. Values that
/// are not visible ASCII, and `Authorization` values under another scheme, are
/// no candidate. A candidate is taken exactly as sent; nothing is trimmed.
pub(crate) fn candidates(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    let bearer = headers
        .get_all(header::AUTHORIZATION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| {
            let (scheme, token) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then_some(token)
        });
    let raw = headers
        .get_all(HOMELAB_TOKEN_HEADER)
        .iter()
        .filter_map(|v| v.to_str().ok());
    bearer.chain(raw)
}

pub(crate) fn is_grant_token(candidate: &str) -> bool {
    candidate.starts_with(TOKEN_PREFIX)
}

/// Why a request presents no single grant token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoGrantToken {
    /// No candidate is a grant token.
    Missing,
    /// Two candidates are different grant tokens.
    Conflicting,
}

/// The one grant token a request presents: at least one candidate is a grant
/// token, and every grant token among them is the same one. Other candidates
/// are ignored. Both grant-token endpoints apply this rule
/// ([`grant_principal`], `liveness::liveness`).
pub(crate) fn presented_grant_token(headers: &HeaderMap) -> Result<&str, NoGrantToken> {
    let mut tokens = candidates(headers).filter(|c| is_grant_token(c));
    let token = tokens.next().ok_or(NoGrantToken::Missing)?;
    if tokens.any(|other| other != token) {
        return Err(NoGrantToken::Conflicting);
    }
    Ok(token)
}

/// A 401 for the grant-token checks. The challenge names no resource
/// metadata: no OAuth flow can produce a grant token.
pub(crate) fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"invalid_token\""),
        )],
    )
        .into_response()
}

/// Refuse, with 401, any request presenting a grant token. Applied outside the
/// operator auth layer, so a grant token is refused on the operator route even
/// alongside a valid operator credential and in the unauthenticated mode.
pub async fn reject_grant_tokens(req: Request, next: Next) -> Response {
    if candidates(req.headers()).any(is_grant_token) {
        warn!("grant token presented on the operator MCP route; refused");
        return unauthorized();
    }
    next.run(req).await
}

/// Insert [`Principal::Operator`] from what the operator auth layer admitted.
/// Applied inside that layer. `unauthenticated` is whether the layer is the
/// no-auth pass-through; only then may a request arrive with no credential.
/// Anything else that arrives without one is a wiring fault and is refused
/// with 500 rather than served as anonymous.
pub async fn operator_principal(
    State(unauthenticated): State<bool>,
    mut req: Request,
    next: Next,
) -> Response {
    let principal = match req.extensions().get::<Credential>() {
        Some(Credential::OAuth(token)) => Principal::Operator {
            credential: OperatorCredential::OAuth,
            sub: token.subject.clone(),
            client_id: token.client_id.clone(),
        },
        Some(Credential::StaticToken) => Principal::Operator {
            credential: OperatorCredential::StaticToken,
            sub: None,
            client_id: None,
        },
        None if unauthenticated => Principal::Operator {
            credential: OperatorCredential::Unauthenticated,
            sub: None,
            client_id: None,
        },
        other => {
            error!(
                credential = ?other,
                "operator MCP request reached the service with no credential this server \
                 understands; refused"
            );
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    req.extensions_mut().insert(principal);
    next.run(req).await
}

/// Admit a request on [`GRANT_PATH`] only with an active grant token, and
/// insert its [`Principal::Grant`].
///
/// The request must present at least one grant token, and every grant token
/// it presents must be the same one. Other candidates (a static token, an
/// OAuth access token, a proxy's own credential) are not credentials on this
/// route and are ignored, so they neither admit nor refuse. A malformed,
/// unknown, expired or revoked token is 401; the reason goes to the log only.
/// A store failure is 500: it says nothing about the token.
pub async fn grant_principal(
    State(grants): State<GrantStore>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = match presented_grant_token(req.headers()) {
        Ok(token) => token.to_string(),
        Err(NoGrantToken::Missing) => return unauthorized(),
        Err(NoGrantToken::Conflicting) => {
            warn!("two different grant tokens presented on the grant MCP route; refused");
            return unauthorized();
        }
    };
    match grants.verify(&token).await {
        Ok(grant) => {
            req.extensions_mut()
                .insert(Principal::Grant(Arc::new(grant)));
            next.run(req).await
        }
        Err(
            e @ (GrantError::TokenMalformed
            | GrantError::TokenUnknown
            | GrantError::Revoked { .. }
            | GrantError::Expired { .. }),
        ) => {
            warn!(error = %e, "grant token refused");
            unauthorized()
        }
        Err(e) => {
            error!(
                error = &e as &(dyn std::error::Error + 'static),
                "grant token could not be verified"
            );
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
