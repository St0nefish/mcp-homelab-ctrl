# MCP Authentication — OAuth Resource Server — Design

**Status:** The server validates OAuth access tokens and serves RFC 9728
metadata using the `oauth-resource-server` crate. OAuth is the primary
mechanism and is on when the `HOMELAB_MCP_OAUTH_*` variables are set; the
static bearer token of `DESIGN.md` §6.1 is accepted alongside it as a
transitional mechanism. The deployment's authorization server is Authelia, with
the pre-registered public client `mcp-hl-ctrl` (§3). Configuration reference:
`TOOLS.md`, Configuration section. Everything below is decided except §4
(checks to run on the deployed versions) and §5 (open decisions).
**Related:** [`file-management-design.md`](file-management-design.md).

---

## 1. Model

hlctrl-mcp is an **OAuth 2.1 resource server**; the identity provider is the
authorization server. The provider owns login, MFA, consent, and token issuance
and refresh; hlctrl-mcp only validates the tokens it receives, through the
`oauth-resource-server` crate (also used by `mcp-md-wiki`). Any provider that
issues JWT access tokens and publishes discovery metadata fits; provider
differences are confined to configuration (§2, Audience).

Approval of dangerous tools is decided by the server and asked through the
session's gate (`DESIGN.md` §6.2, `file-management-design.md` §7). The OAuth
`client_id` of a session's token selects its gate (`approval.gate.clients`);
the approval page that would need an OIDC login of the server's own is not
built.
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
  - *Resource-URL audience (deployed).* Authelia never puts the `client_id` in
    `aud`; it holds only the client's configured `audience` values and ignores
    the RFC 8707 `resource` parameter. The `mcp-hl-ctrl` client sets
    `audience: [https://hl-ctrl.example.org/mcp]` with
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
- **Principal.** An accepted OAuth token becomes an operator principal carrying
  its `sub` and its scopes (the union of the `SCOPE_CLAIMS` claims) in the
  request's extensions, where an MCP tool call can read them. A static-token
  caller is an operator principal with no subject and no scope, so it satisfies
  no per-tool scope requirement (the one there is, `hlctrl:grants`, is §6).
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
  - The deployed client `mcp-hl-ctrl` (`public: true`,
    `token_endpoint_auth_method: none`, `require_pkce: true`, grant types
    `authorization_code` and `refresh_token`) registers
    `http://127.0.0.1/callback` (Authelia matches any port on `127.0.0.1`) and
    `http://localhost:41234/callback` (exact port). The path is fixed at
    `/callback`; the host has changed between Claude Code versions.
  - Claude Code sends an RFC 8707 `resource` parameter. Authelia ignores it, so
    the audience comes from the client's configured `audience`.
  - **Nothing deployment-specific is hardcoded in the `homelab` plugin** — the
    agent-toolkit repository is public. The client ID, MCP URL, metadata URL,
    and callback port live in a 1Password item. The plugin's setup skill reads
    them through `secrets-agent` and registers the server at user scope with
    `claude mcp add --transport http --client-id … --callback-port …`.
- **claude.ai / Desktop / mobile** use a custom connector with the
  `https://claude.ai/api/mcp/auth_callback` redirect. The `mcp-hl-ctrl` client
  registers no such callback: the server is LAN-only and Anthropic's cloud
  cannot reach it.

## 4. Client registration and remaining checks

**Dynamic client registration.** Authelia has no dynamic client registration,
so clients are pre-registered in its configuration. Setting `clientId` in the
Claude Code `oauth` block skips registration entirely. Providers that do
support registration create a new client per registration, and Claude Code has
been reported to re-register on every authentication
(anthropics/claude-code#59460), orphaning the previous client; a
pre-registered client avoids this.

**To verify on the deployed versions before relying on it:**

- The redirect host Claude Code actually sends (`localhost` or `127.0.0.1`) —
  both are registered, so this only confirms the setup.
- That `callbackPort` is honoured on re-authentication, not only first sign-in
  (anthropics/claude-code#55067): test sign-in → token expiry → re-auth.
- That `authServerMetadataUrl` is honoured on token refresh after a restart
  (fixed in a recent Claude Code release; confirm on the installed version).
- Whether a **plugin-bundled** MCP server can declare the `oauth` block. The
  Claude Code docs are contradictory. If it cannot, the `homelab` plugin's setup
  skill registers the server at user scope with
  `claude mcp add --transport http --client-id … --callback-port …` instead of
  bundling it.

## 5. Open decisions

- **Static bearer token:** transitional; it is removed once every client
  authenticates by OAuth (`HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false` turns
  it off today).
- **Traefik forward-auth** (#52): whether any forward-auth layer remains in front
  of the server once it validates tokens itself.

## 6. Per-tool restriction and `hlctrl:grants`

Per-tool restriction is by principal, with one OAuth scope. An operator token
(any valid OAuth access token, or the static token) is full access to every
tool on `/mcp` except the administration tools (`homelab_grant_create`,
`_list`, `_show`, `_revoke`, `_extend`, `_update`, `_schema`, `_validate`,
`homelab_audit_list`) and
`homelab_report_status`, which only a grant can call: every client
is issued a write-capable token, so tool scopes on the other tools would gate
nothing. A grant token on `/mcp/grant` is restricted to the tools whose
operations its spec lists and, per call, to the resolved targets its rules
cover (`DESIGN.md` §6.1, TOOLS.md *Routes and principals*).

The administration tools are listed and callable only by an operator whose
OAuth access token carries the scope **`hlctrl:grants`** (in a `SCOPE_CLAIMS`
claim, `scp` for Authelia). The static token carries no scope, so it can never
mint, revoke or read grants or the audit log. The scope is checked by the
server per tool, on top of the required scope; it is not itself a required
scope, so a token without it is an ordinary operator token.

The scope is meant for the client that mints grants, not for a personal
operator session: a session whose token lacks it keeps every other tool. No
other scope (`hlctrl:admin` included) unlocks the administration tools.

**Required configuration** for the client that administers grants:

- The Authelia client (`mcp-hl-ctrl`) must list `hlctrl:grants` in its
  `scopes`, so Authelia will issue it.
- The administering client, and only it, must request it: add `hlctrl:grants` to the
  `scopes` of its `oauth` block (§3), e.g. `"openid offline_access mcp:read
  mcp:write hlctrl:grants"`. A client that does not request it never sees the
  administration tools.
- Add it to `HOMELAB_MCP_OAUTH_SCOPES_SUPPORTED` so the RFC 9728 metadata
  advertises it.

Whether the deployed Authelia client already lists the scope is not recorded
here; until it does, no token can carry it and the administration tools are
unreachable.
