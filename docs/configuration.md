# Configuration reference

Where a setting lives, and where its full semantics are written. This page is an index: the
authoritative text is the header of [`docker/mcp/Dockerfile`](../docker/mcp/Dockerfile) (the
server's environment), the module docs of `hlctrl_core::config` (the CLI's), and the
Configuration section of [`TOOLS.md`](TOOLS.md). Nothing here is a second source of truth.

## Three places configuration lives

| Place | Written by | Holds |
|---|---|---|
| **Environment** of `hlctrl` / `hlctrl-mcp` | you, per deployment | where the state repo is, credentials, bind address, OAuth |
| **State repo** (`homelab-state`, one git repo) | the human admin | `inventory/nodes.yaml`, `server.yaml`, `nodes/<host>/policy.yaml` |
| **Node policy** (`nodes/<host>/policy.yaml`, read by the helper) | the human admin | the node's own facts only: filesystem layout, roots, update settings |

`packaging/policy.example.yaml` is the example node policy. The state repo's layout and a
worked example of each file are in [`setup.md`](setup.md), Stage 1. The tools only commit under
`changes/`, `baseline/` and `proposals/` of that repo; the configuration is never written by
them.

Per-caller scope and approval (grants, `shared`, `approval`, `trusted_projects`, `principals`)
are `server.yaml` and the grant definitions, never node policy
([`DESIGN.md`](DESIGN.md), [`TOOLS.md`](TOOLS.md)).

## Environment: CLI and server

| Variable | Used by | Meaning |
|---|---|---|
| `HL_STATE_URL` | both | git remote of the state repo; cloned when the clone path is missing. No default. Use `https://` for the server (the token is sent as an HTTP header). |
| `HL_STATE_REPO` | both | filesystem path of the clone (default `$XDG_DATA_HOME/hlctrl/homelab-state`, else `$HOME/.local/share/hlctrl/homelab-state`). A path, not a URL. |
| `HL_STATE_SYNC` | CLI | `auto` or `off`; unset means sync only when `HL_STATE_REPO` is unset. |
| `HL_CHANGELOG_BRANCH` | both | branch cloned and committed to (default `master`). |
| `HL_STATE_TOKEN` (`_FILE`, `_OP_REF`) | server | access token with push rights to the state repo. |
| `HL_SSH_USER` | both | SSH login on the nodes (default `hlctrl`). |
| `SSH_IDENTITY_FILE` / `SSH_IDENTITY_OP_REF` | server | the controller's private key. |
| `SSH_KNOWN_HOSTS_FILE`, `SSH_PORT` | server | pinned host keys (mount a persistent path), SSH port (default 22). |

The former `HL_CONFIG_*` and `HL_STATE_WEBHOOK_BRANCH` variables are retired: setting one stops
the CLI and the server and names its replacement.

## Environment: server only

| Variable | Meaning |
|---|---|
| `HOMELAB_MCP_TOKEN` (`_FILE`) | static bearer token. With neither this nor OAuth set, auth is off and the server binds loopback only. |
| `MCP_BIND` | bind address; default `0.0.0.0:8080` when auth is set, else `127.0.0.1:8080`. A non-loopback bind without auth refuses to start. |
| `HOMELAB_MCP_ALLOWED_HOSTS` | optional list of `Host` values the MCP routes accept. |
| `HOMELAB_MCP_STATE_DIR` | writable persistent directory for grants, audit log and sandboxes (the image uses `/var/lib/hlctrl-mcp`). Unset disables them. |
| `HOMELAB_MCP_OAUTH_ISSUER`, `_AUDIENCE`, `_RESOURCE`, `_JWKS_URI`, `_REQUIRED_SCOPE`, `_SCOPES_SUPPORTED`, `_ENABLED`, `_REQUIRE_AT_JWT`, `_ACCEPT_STATIC_BEARER` | OAuth 2.1 resource-server settings; OAuth is on when any is set. [`mcp-oauth-design.md`](mcp-oauth-design.md). |
| `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` | optional 1Password service-account token; only `homelab_secret_set` and `*_OP_REF` settings need it. |
| `HL_STATE_WEBHOOK_SECRET`, `HL_STATE_WEBHOOK_REPO` | optional Gitea push-webhook live reload. |
| `HOMELAB_MCP_GITEA_URL`, `_GITEA_TOKEN`, `_INFRA_ISSUE_REPO` | optional infra-issue tools (all three or none). |
| `HOMELAB_MCP_AUDIT_*`, `HOMELAB_MCP_FORGE_LOG_MAX_LINES_PER_MINUTE`, `HOMELAB_MCP_OP_TIMEOUT_SECS` | limits; positive integers. |
| `PUID`, `PGID` | uid/gid the container runs as (default 10001). `0` is refused. |
| `HOMELAB_MCP_SECRET_DIR`, `SSH_*` tuning, `HOMELAB_MCP_DESCRIPTIONS_FILE`, `HOMELAB_MCP_WIKI_*`, `HL_PROPOSALS_*` | tmpfs directory for a fetched SSH key; SSH timeouts and channel limits; tool-description overrides; changelog search; proposals. Semantics in the `Dockerfile` header and [`TOOLS.md`](TOOLS.md) (Configuration), [`setup.md`](setup.md). |

Every secret-bearing variable also accepts a `_FILE` form naming a file to read it from, which
is what a compose `secrets:` deployment uses. Setting both forms of one variable stops the
server. The complete list, defaults and failure behaviour: the `Dockerfile` header and
[`TOOLS.md`](TOOLS.md) (Configuration).

## Secrets handling

- Secrets never go in the repository. A service's own secrets live in its `secrets/` directory on
  the node, written through the secret tools, and tool output is scrubbed of known values.
- The server reads credentials from files (`_FILE`) or 1Password references (`_OP_REF`), not
  from command lines.
- Reporting a vulnerability: [`SECURITY.md`](../SECURITY.md).
