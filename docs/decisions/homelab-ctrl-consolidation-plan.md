# homelab-ctrl Consolidation Plan

**Status:** Plan — not started. Point-in-time record; the living specs are
`DESIGN.md`, `TOOLS.md`, [`../file-management-design.md`](../file-management-design.md),
and [`../mcp-oauth-design.md`](../mcp-oauth-design.md).

**Goal:** every piece of tooling in `homelab-admin` moves into this repository
(renamed **homelab-ctrl**), into `secrets-agent`, or into the `homelab` Claude
Code plugin in `agent-toolkit`. `homelab-admin` is left holding its changelog.

---

## 1. Repositories and responsibilities

| Repository | Responsibility |
|---|---|
| **homelab-ctrl** (this repo) | Control plane, MCP server, file management, secret writes by reference, OTP gate, OAuth resource server, Authentik provisioning tooling. |
| **secrets-agent** (stays separate) | 1Password broker: daemon, helper, `secret` client. |
| **agent-toolkit** — new `homelab` plugin | Everything a Claude Code client needs: a setup skill that registers the MCP server (OAuth), and the resolver connect skill. Claude Code only. Requires `secrets-agent` on the client; does not require the `hlctl` CLI. The repository is public: no client IDs, hostnames, or URLs are committed — the setup skill reads them from a 1Password item through `secrets-agent`. |
| **infrastructure** | The `resolver` account, its `sshd` `Match` block, and the resolvers socket directory on the MCP host (alpha). |

### `secrets-agent` enhancements

- **Per-item and per-field cache configuration** — TTL, or no caching.
- **OTP retrieval** — `op read "op://vault/item/<field>?attribute=otp"`; OTP
  fields are never cached.
- **`secret expose`** — starts the helper if it is not running, opens the reverse
  tunnel to the MCP host (`file-management-design.md` §6), reports status, and
  closes the tunnel.
- **Protocol version handshake.**

---

## 2. Rename: homelab-ctl → homelab-ctrl

Done as part of this rework. Everything that carries the current name:

- the Gitea repository and every remote pointing at it
- crates `hlctl-core`, `hlctl-cli`, `hlctl-mcp`, `hlctl-compose`, `hlctl-tui`,
  `hlctl-deploy`, `hlctl-test-harness`, published to the `gitea` registry
- binaries `hlctl`, `hlctl-mcp`, `hlctl-deploy`
- images `git.example.org/stonefish/hlctl-mcp`, `…/hlctl-deploy`,
  `…/homelab-ctl/ci-test`
- environment variables `HL_*`, `HLCTL_*`, `HOMELAB_MCP_*`
- the MCP server name `hlctl` in client configuration, and the `homelab_` tool
  prefix
- the Traefik host `homelab-ctl.alpha.example.org` and the `hlctl-lan`
  middleware
- the Authentik provider and application `homelab-ctl`, and the service account
  `svc-hlctl-mcp`
- the 1Password item `hlctl-mcp`
- the dataset `store/docker/data/homelab-ctl-mcp`
- KB documents; historical `homelab-admin` changelog entries stay as written

---

## 3. `homelab-admin` retirement map

| Item | Destination | Notes |
|---|---|---|
| `hl which`, `hl status`, `bin/hl-discovery.sh` | homelab-ctrl — done | `homelab_which`, `homelab_status`, `homelab_nodes` |
| `hl changelog`, `bin/hl-changelog.sh`, `.tools/mdlint.sh`, `.hooks/pre-commit` | homelab-ctrl — done | `homelab_changelog_*`; the `changes/` directory stays |
| `hl dataset-destroy`, `bin/hl-dataset.sh` | homelab-ctrl | Irreversible operation under the approval gate; holder scan per `filesystem-privileges.md` §3 |
| `bin/hl-secret.sh`, `~/.config/homelab-admin/<svc>.env` caches | secrets-agent | Service bundles in `registry.toml`; the daemon's cache replaces the on-disk files |
| `bin/hlctl-mcp-headers.sh` | replaced by OAuth | `mcp-oauth-design.md` |
| `bin/ak-mcp-provider.sh`, `ak-mcp-verify.sh`, `ak-mcp-auth-flow.sh` | homelab-ctrl | Authentik provisioning |
| `.mcp.json`, `.claude/settings.json` | homelab plugin | |
| `inventory/nodes.yaml` | homelab-ctrl (`hlctl-core`) | `DESIGN.md` §11 |
| `.tools/shellcheck.sh` | dropped | |
| `.tools/pfsense`, `.tools/pfsense-lib.sh`, `pfsense-remote-edit` skill, `assets/pfsense/` | **Open** | homelab-ctrl capability or plugin skill |
| `n8n-api`, `matrix-add-user`, `matrix-alerts` skills | **Open** | homelab plugin is the likely home |

What remains in `homelab-admin`: `changes/`, `runbooks/` (durable content moves
to the KB), and `docs/explorations/` (archival).

---

## 4. Sequencing

Items at the same level are independent.

1. `secrets-agent` enhancements; infrastructure `resolver` account. Both
   independent of everything below.
2. The filesystem-backend-abstraction rework lands (in progress), together with
   the rename.
3. File-management read tools; secrets storage pattern, drift lint, and
   migration.
4. OAuth resource server; Authentik client for Claude Code.
5. Write tools, resolver, `homelab_secret_set`, server-fetched OTP, gating
   configuration.
6. `homelab` plugin: MCP registration and setup ship as soon as the server's
   authentication is settled; the connect skill follows steps 1 and 5.
7. `homelab-admin` tooling retires item by item as each replacement ships.

---

## 5. Open decisions

- **Rename scope:** which of the §2 names take the new name and which keep the
  short `hlctl` form.
- **Infrastructure repository** for the `resolver` account (nix-config or
  Ansible).
- **pfSense tooling** and the **n8n / Matrix skills** — destinations above.
- **Rename timing** relative to the rework: in the same change set, or
  immediately after it.
