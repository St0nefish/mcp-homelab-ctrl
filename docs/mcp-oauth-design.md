# MCP Authentication — OAuth Resource Server — Design

**Status:** Contract. The server validates OAuth access tokens and serves RFC
9728 metadata using the `oauth-resource-server` crate. OAuth is the primary
mechanism and is on when the `HOMELAB_MCP_OAUTH_*` variables are set; the
static bearer token of `DESIGN.md` §6.1 is accepted alongside it unless
`HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false`. The examples use Authelia as the
authorization server and a pre-registered public client named `mcp-hl-ctrl`
(§3); any provider that issues JWT access tokens fits. Configuration reference:
`TOOLS.md`, Configuration section.
**Related:** [`file-management-design.md`](file-management-design.md).

---

## 1. Model

hlctrl-mcp is an **OAuth 2.1 resource server**; the identity provider is the
authorization server. The provider owns login, MFA, consent, and token issuance
and refresh; hlctrl-mcp only validates the tokens it receives, through the
`oauth-resource-server` crate (also used by `mcp-md-wiki`). Any provider that
issues JWT access tokens and publishes discovery metadata fits; provider
differences are confined to configuration (§2, Audience).

Approval of risky calls is decided by the server per call and, for an operator
(the **admin** role), asked through the client's gate (`DESIGN.md` §6.2,
`file-management-design.md` §7). The gate is chosen by the OAuth `client_id` of
the request's token (`approval.gate.clients`; the provider issues it, so it is
the only client identity the server can trust), by `approval.gate.static_token`
for a static-token request, then by `approval.gate.default`, then from what the
client declared in the request's `_meta` (the server holds no MCP session, and an elicitation
is answered by retrying the call). A **trusted-automation** client (an
unattended operator such as [agent-sandbox](https://github.com/St0nefish/agent-sandbox)'s `dbm`, a devbox manager that mints grants) is
named gate `none` under `clients`: it is asked nothing, and every call that
would have asked is an audit row `approved_upstream`. A grant token (the
**tenant** role, `/mcp/grant`) never meets a gate; OAuth plays no part on that
route. The server has no approval page (it would need an OIDC login of its own),
so a `link` gate asks no one.
Break-glass and the accepted residual risk are in `DESIGN.md` §6.1.

## 2. Server

- **Token validation:** offline against the provider's JWKS, loaded in the
  background and re-read hourly, so the server starts when the provider is down
  and refuses OAuth tokens (401) until the keys have loaded; refetch on an
  unknown `kid` is throttled; `iss` compared byte-for-byte (copy it from the
  provider's discovery document; Authelia's has no trailing slash); `aud` must
  contain `HOMELAB_MCP_OAUTH_AUDIENCE`; `exp` required; small clock-skew leeway
  (crate default 60 s). A required scope is always enforced. (The JWKS refresh
  interval and the clock-skew leeway are the crate's; unverified here.)
- **Audience.** `AUDIENCE` is whatever the provider actually puts in `aud`,
  which differs by provider:
  - *Resource-URL audience (the Authelia example).* Authelia never puts the
    `client_id` in `aud`; it holds only the client's configured `audience`
    values and ignores the RFC 8707 `resource` parameter. The `mcp-hl-ctrl`
    client sets `audience: [https://hl-ctrl.example.org/mcp]` with
    `requested_audience_mode: implicit`, and the server sets `AUDIENCE` to that
    same URL (equal to `RESOURCE`).
  - *Client-ID audience.* Providers that stamp the `client_id` into `aud` and
    ignore `resource` (e.g. Authentik, Keycloak) need `AUDIENCE=<client_id>`,
    and therefore a dedicated client per server so one server's tokens are not
    valid at another.
- **Authelia requirements.** The client must set
  `access_token_signed_response_alg: RS256`; without it access tokens are opaque
  and refused. Scopes arrive in the `scp` claim, which the crate's default
  `SCOPE_CLAIMS` reads. Set `HOMELAB_MCP_OAUTH_REQUIRE_AT_JWT=true` so only
  `at+jwt` access tokens are accepted. The client must grant the required scope
  (`mcp:read` by default) and `offline_access` for refresh tokens.
- **Discovery:** RFC 9728 protected-resource metadata at
  `/.well-known/oauth-protected-resource` and a second path derived from the
  path of `HOMELAB_MCP_OAUTH_RESOURCE` (`/.well-known/oauth-protected-resource/mcp`
  for a resource ending in `/mcp`). Every `401` and `403` from the auth layer
  carries `WWW-Authenticate` with a `resource_metadata` parameter; a grant
  token refused on `/mcp` gets `Bearer error="invalid_token"` without one.
- **Principal.** An accepted OAuth token becomes an operator principal (the
  admin role) carrying its `sub` and OAuth client in the request's extensions,
  where an MCP tool call can read them; the client is read by the
  `oauth-resource-server` crate (the token's `client_id`, else `azp`; unverified
  here beyond `HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS`, which `DESIGN.md` §6.1
  describes in those terms). A token issued to a client rather than a user (a
  client-credentials token) is an operator principal all the same: the
  administration tools require an OAuth credential, whatever its `sub`. A static-token
  caller is an operator principal with no subject and no client; it never
  reaches the administration tools (§6).
  OAuth applies to `/mcp` only: `/mcp/grant` and the sandbox-sidecar
  endpoints beneath it (`/mcp/grant/sandbox-agent/liveness`,
  `/mcp/grant/sandbox-agent/log`)
  admit grant tokens and nothing else, refuse an OAuth token with a 401 that
  names no `resource_metadata`, and are not described by the RFC 9728 metadata
  (`DESIGN.md` §6.1, TOOLS.md *Routes and principals*).
- **Configuration:** `issuer`, `jwks_uri`, `audience`, `resource`, and scopes,
  from `HOMELAB_MCP_OAUTH_*` (each also accepting `_FILE`), read at startup;
  changes need a restart.

## 3. Clients

- **Claude Code** uses a client pre-registered at the provider — a public client
  with PKCE (S256), no secret — and a fixed callback port. Registering a new
  client means copying its client ID; clients are added rarely. Claude Code
  stores tokens in the system keychain and refreshes them before expiry and on
  `401`. Client configuration:

  ```json
  "oauth": {
    "clientId": "<client id>",
    "callbackPort": <fixed port>,
    "authServerMetadataUrl": "https://<provider>/.well-known/openid-configuration",
    "scopes": "openid offline_access mcp:read mcp:write"
  }
  ```

  - `authServerMetadataUrl` may be set explicitly to skip automatic discovery;
    it is needed for providers whose issuer carries a per-application path.
  - `offline_access` is requested explicitly; the provider issues refresh
    tokens only when the client asks for it and is allowed the scope.
  - The example client `mcp-hl-ctrl` (`public: true`,
    `token_endpoint_auth_method: none`, `require_pkce: true`, grant types
    `authorization_code` and `refresh_token`) registers
    `http://127.0.0.1/callback` (Authelia matches any port on `127.0.0.1`) and
    `http://localhost:41234/callback` (exact port). The path is fixed at
    `/callback`; the host depends on the Claude Code version.
  - Claude Code sends an RFC 8707 `resource` parameter. Authelia ignores it, so
    the audience comes from the client's configured `audience`.
  - Nothing deployment-specific belongs in a shared plugin or repository: the
    client ID, MCP URL, metadata URL and callback port are per-deployment
    values, and a client registers the server at user scope with
    `claude mcp add --transport http --client-id … --callback-port …`.

- **Trusted automation** (an unattended operator, for example agent-sandbox's `dbm`, the devbox manager that mints grants for headless agents) authenticates as its own OAuth
  client with the client-credentials grant (a provider-side setting, unverified
  for Authelia here), mints, updates, revokes, shows and validates grants,
  and has no human to ask. Its
  `client_id` is a key of `approval.gate.clients` with the value `none`, a key
  of `principals.clients` (restricted, with `admin_tools: true`) once that
  section is configured, and, when
  `HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS` is set, one of its entries. An
  interactive Claude Code session (the `mcp-hl-ctrl` client) is not named
  there, so it keeps the gate its declaration selects (elicitation, or
  `homelab_approve`). A headless Claude Code operator
  cannot answer either gate (an elicitation is cancelled and a flagged call
  denied), so an unattended client is `none` or its asking calls fail. The
  static bearer token can take the same gate (`approval.gate.static_token:
  none`) but never reaches the administration tools.

- **claude.ai / Desktop / mobile** use a custom connector with the
  `https://claude.ai/api/mcp/auth_callback` redirect. The `mcp-hl-ctrl` client
  registers no such callback: the server is meant to be internal-only
  (`DESIGN.md` §3), which a hosted client cannot reach.

## 4. Client registration

**Dynamic client registration.** Authelia has no dynamic client registration,
so clients are pre-registered in its configuration. Setting `clientId` in the
Claude Code `oauth` block skips registration entirely. Providers that do
support registration create a new client per registration, and Claude Code has
been reported to re-register on every authentication, orphaning the previous
client (unverified here); a pre-registered client avoids this.

**Client behaviours not verified here** (re-check against the installed Claude
Code and provider before relying on them):

- The redirect host Claude Code actually sends (`localhost` or `127.0.0.1`);
  both are registered in the example, so this only confirms the setup.
- That `callbackPort` is honoured on re-authentication, not only first sign-in.
- That `authServerMetadataUrl` is honoured on token refresh after a restart.
- Whether a plugin-bundled MCP server can declare the `oauth` block; the
  Claude Code documentation is contradictory on it. Registering the server at
  user scope with `claude mcp add` works regardless.

## 5. Static bearer token and forward-auth

- **Static bearer token:** an alternative to OAuth for clients that cannot do
  it; `HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false` turns it off once every
  client authenticates by OAuth. It is an admin session whose approval gate is
  `approval.gate.static_token`, else the default; it cannot use a `link` gate
  (no OAuth subject to check an approval against).
- **Reverse-proxy forward-auth:** the server validates tokens itself, so a
  forward-auth layer in front of `/mcp` is not required; whether to keep one is
  the deployment's choice. (The proposals dashboard, by contrast, relies on a
  forward-auth proxy: `DESIGN.md` §6.1.)

## 6. Per-tool restriction

Per-tool restriction is by principal; no tool needs a scope of its own. An
operator token (an OAuth access token whose client is `owner` in the
`principals` section of `server.yaml`, or any valid OAuth access token while
that section is not configured, or the static token; the admin role) is full
access to every tool on `/mcp` except `homelab_report_status`,
`homelab_propose`, `homelab_proposal_sync` and `homelab_proposal_resolve`,
which only a grant can call, and the administration tools
(`homelab_grant_create`, `_list`, `_show`, `_revoke`, `_extend`, `_update`,
`_schema`, `_validate`, `homelab_audit_list`), which need an OAuth sign-in. What
an operator may do is limited by the floor and, for risky calls, by the
approval of `DESIGN.md` §6.2, not by a scope. An OAuth client the owner
registers as restricted in `principals` is limited, by its `client_id`, to a
grant-shaped `allow` rule list (and, with `admin_tools: true`, the
administration tools); a client that section does not list is refused once it
lists any. This is the per-principal policy: the client is the key (groups in
an access token are unverified for Authelia and not used), and it binds OAuth
operators only (TOOLS.md, Configuration, `principals`). A grant token on `/mcp/grant`
(the tenant role) is restricted to the tools whose operations its spec lists
and, per call, to the resolved targets its rules cover (`DESIGN.md` §6.1,
TOOLS.md *Routes and principals*).

**Administration tools.** Listed and callable by every operator signed in
with OAuth, whatever its token's scopes: the owner's own interactive session
mints, adjusts, revokes and reads grants and the audit log. The mutating ones
(`homelab_grant_create`, `_revoke`, `_extend`, `_update`) are `always` tools,
so each call asks the owner through the client's gate (TOOLS.md
*Conventions*, *Approval*). The static token and the unauthenticated mode
name no one, so they never see them. No identity-provider configuration is
needed for them: no client has to request, and no client has to be allowed,
any extra scope.
