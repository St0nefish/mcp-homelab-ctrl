# MCP Authentication — OAuth via Authentik — Design

**Status:** The server validates Authentik tokens and serves RFC 9728
metadata using the `oauth-resource-server` crate. OAuth is the primary
mechanism and is on when the `HOMELAB_MCP_OAUTH_*` variables are set; the
static bearer token of `DESIGN.md` §6.1 is accepted alongside it as a
transitional mechanism. The Authentik provider `mcp-hlctrl` (pk 14) registers
Claude Code's redirect (§4). Configuration reference: `TOOLS.md`,
Configuration section. Everything below is decided unless marked **Open**.
**Related:** KB `sysadmin/nodes/charlie/services/authentik/authentik-mcp-oauth-provider.md`,
[`file-management-design.md`](file-management-design.md).

---

## 1. Model

hlctrl-mcp is an **OAuth 2.1 resource server** and Authentik is the authorization
server. Authentik owns login, MFA, consent, and token issuance and refresh;
hlctrl-mcp only validates the tokens it receives, through the
`oauth-resource-server` crate (also used by `mcp-md-wiki`).

Approval of dangerous tools is client-enforced (`DESIGN.md` §6.2,
`file-management-design.md` §7); the server mints and checks no one-time codes.
Break-glass and the accepted residual risk are in `DESIGN.md` §6.1.

## 2. Server

- **Token validation:** offline against Authentik's JWKS (Authentik signs
  RS256), loaded in the background and re-read hourly, so the server starts
  when Authentik is down and refuses OAuth tokens (401) until the keys have
  loaded; refetch on an unknown `kid` is throttled; `iss` compared
  byte-for-byte, trailing slash included; `aud` equal to the Authentik client ID
  (Authentik does not implement RFC 8707 resource indicators, so each server
  has a dedicated provider); `exp` required; small clock-skew leeway (crate
  default 60 s). A required scope is always enforced.
- **Discovery:** RFC 9728 protected-resource metadata at
  `/.well-known/oauth-protected-resource` and a second path derived from the
  path of `HOMELAB_MCP_OAUTH_RESOURCE` (`/.well-known/oauth-protected-resource/mcp`
  for a resource ending in `/mcp`). Every `401` and `403` carries
  `WWW-Authenticate` with a `resource_metadata` parameter.
- **Configuration:** `issuer`, `jwks_uri`, `audience`, `resource`, and scopes,
  from `HOMELAB_MCP_OAUTH_*` (each also accepting `_FILE`), read at startup;
  changes need a restart.

## 3. Clients

- **Claude Code** uses a client pre-registered in Authentik — a public client
  with PKCE, no secret — and a fixed callback port. Registering a new client means
  copying its client ID; clients are added rarely. Claude Code stores tokens in
  the system keychain and refreshes them before expiry and on `401`. Client
  configuration:

  ```json
  "oauth": {
    "clientId": "<authentik client id>",
    "callbackPort": <fixed port>,
    "authServerMetadataUrl": "https://<authentik>/application/o/<slug>/.well-known/openid-configuration",
    "scopes": "openid profile offline_access mcp:read mcp:write"
  }
  ```

  - `authServerMetadataUrl` is set explicitly: automatic discovery is not
    confirmed to handle Authentik's per-provider issuer path.
  - `offline_access` is requested explicitly; Authentik issues refresh tokens only
    when the client asks for it and the provider maps the scope.
  - The Authentik provider registers **both** `http://localhost:<port>/callback`
    and `http://127.0.0.1:<port>/callback`, strict matching. The path is fixed at
    `/callback`; the host has changed between Claude Code versions.
  - Claude Code sends an RFC 8707 `resource` parameter; Authentik ignores it,
    which is why `aud` is the client ID.
  - **Nothing deployment-specific is hardcoded in the `homelab` plugin** — the
    agent-toolkit repository is public. The client ID, MCP URL, Authentik metadata
    URL, and callback port live in a 1Password item. The plugin's setup skill reads
    them through `secrets-agent` and registers the server at user scope with
    `claude mcp add --transport http --client-id … --callback-port …`.
    Provisioning writes the client ID to that item when it creates the provider.
- **claude.ai / Desktop / mobile** use a custom connector with the
  `https://claude.ai/api/mcp/auth_callback` redirect.
- **Provisioning** uses the Authentik tooling currently in
  `homelab-admin/bin/` (`ak-mcp-provider.sh`, `ak-mcp-auth-flow.sh`,
  `ak-mcp-verify.sh`), which moves into this repository.

## 4. Claude Code against Authentik — known behaviour and remaining checks

**Dynamic client registration.** Authentik supports RFC 7591 from 2026.8.0
(registration endpoint `/application/o/<slug>/register/`); a fix for Claude
Code's registration requests specifically landed in goauthentik/authentik#24969.
Each registration creates a new Authentik application and provider, there is no
RFC 7592 update or delete, and Claude Code has been reported to re-register on
every authentication (anthropics/claude-code#59460), orphaning the previous
client. A pre-registered client avoids all of this — setting `clientId` skips
registration entirely. Authentik does not advertise client ID metadata
documents.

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
- The Authentik version running on alpha (DCR needs 2026.8.0 or later; only
  relevant if registration is ever used).

## 5. Open decisions

- **Static bearer token:** transitional; it is removed once every client
  authenticates by OAuth.
- **Traefik forward-auth** (#52): whether any forward-auth layer remains in front
  of the server once it validates tokens itself.

Decided: hlctrl-mcp does not enforce per-tool scopes. Every client is issued a
write-capable token, and any valid token is full access (`DESIGN.md` §6.1).
