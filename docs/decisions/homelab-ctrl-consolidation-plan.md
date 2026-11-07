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
| **homelab-ctrl** (this repo) | Control plane, MCP server, file management, secret writes by reference resolved through its own 1Password service account, client-enforced approval, OAuth resource server, identity-provider provisioning tooling. |
| **secrets-agent** (stays separate) | 1Password broker: daemon, helper, `secret` client. No longer a dependency of homelab-ctrl — hlctrl-mcp resolves `op://` references itself, through a 1Password service account, rather than tunnelling to `secrets-agent` on the operator's workstation. `secrets-agent` is not retired as a project: the `homelab` plugin's setup skill still reads client IDs and hostnames from 1Password on the workstation, and the operator's own `secret` client is unaffected. |
| **agent-toolkit** — new `homelab` plugin | Everything a Claude Code client needs: a setup skill that registers the MCP server (OAuth). Claude Code only; does not require the `hlctl` CLI. The repository is public: no client IDs, hostnames, or URLs are committed — the setup skill reads them from a 1Password item through `secrets-agent`. |

---

## 2. Rename: homelab-ctl → homelab-ctrl

Done as part of this rework. Everything that carries the current name:

- the Gitea repository and every remote pointing at it
- crates `hlctl-core`, `hlctl-cli`, `hlctl-mcp`, `hlctl-compose`, `hlctl-tui`,
  `hlctl-deploy`, `hlctl-test-harness`, published to the `gitea` registry
- binaries `hlctl`, `hlctl-mcp`, `hlctl-deploy`
- images `git.example.org/example-org/hlctl-mcp`, `…/hlctl-deploy`,
  `…/homelab-ctl/ci-test`
- environment variables `HL_*`, `HLCTL_*`, `HOMELAB_MCP_*`
- the MCP server name `hlctl` in client configuration, and the `homelab_` tool
  prefix
- the Traefik host `ctl.example.org` and the LAN-only (`hlctl-lan`)
  middleware
- the identity-provider application and provider `homelab-ctl`, and the service account
  `svc-hlctl-mcp`
- the 1Password item `hlctl-mcp`
- the dataset `pool2/docker/data/homelab-ctl-mcp`
- KB documents; historical `homelab-admin` changelog entries stay as written

---

## 3. `homelab-admin` retirement map

| Item | Destination | Notes |
|---|---|---|
| `hl which`, `hl status`, `bin/hl-discovery.sh` | homelab-ctrl — done | `homelab_which`, `homelab_status`, `homelab_nodes` |
| `hl changelog`, `bin/hl-changelog.sh`, `.tools/mdlint.sh`, `.hooks/pre-commit` | homelab-ctrl — done | `homelab_changelog_*`; the `changes/` directory stays |
| `hl dataset-destroy`, `bin/hl-dataset.sh` | homelab-ctrl — done | `homelab_dataset_destroy_preflight` / `homelab_dataset_destroy` and `hlctrl dataset-destroy`; irreversible operation under the approval gate; holder scan per `filesystem-privileges.md` §3 |
| `bin/hl-secret.sh`, `~/.config/homelab-admin/<svc>.env` caches | secrets-agent | Service bundles in `registry.toml`; the daemon's cache replaces the on-disk files |
| `bin/hlctl-mcp-headers.sh` | replaced by OAuth | `mcp-oauth-design.md` |
| `bin/ak-mcp-provider.sh`, `ak-mcp-verify.sh`, `ak-mcp-auth-flow.sh` | homelab-ctrl | Identity-provider provisioning |
| `.mcp.json`, `.claude/settings.json` | homelab plugin | |
| `inventory/nodes.yaml` | homelab-ctrl (`hlctl-core`) | `DESIGN.md` §11 |
| `.tools/shellcheck.sh` | dropped | |
| the firewall-management tools, library and remote-edit skill and their assets | **Open** | homelab-ctrl capability or plugin skill |
| `n8n-api`, `matrix-add-user`, `matrix-alerts` skills | **Open** | homelab plugin is the likely home |

What remains in `homelab-admin`: `changes/`, `runbooks/` (durable content moves
to the KB), and `docs/explorations/` (archival).

---

## 4. Sequencing

Items at the same level are independent.

1. The filesystem-backend-abstraction rework lands (in progress), together with
   the rename.
2. File-management read tools; secrets storage pattern, drift lint, and
   migration.
3. OAuth resource server; identity-provider client for Claude Code.
4. Write tools, `homelab_secret_set` on the 1Password service-account backend,
   the `homelab_compose_down` tool split, and the client-enforced approval
   flags.
5. `homelab` plugin: MCP registration and setup ship as soon as the server's
   authentication is settled.
6. `homelab-admin` tooling retires item by item as each replacement ships.

---

## 5. Open decisions

- **Rename scope:** which of the §2 names take the new name and which keep the
  short `hlctl` form.
- **Firewall tooling** and the **n8n / Matrix skills** — destinations above.
- **Rename timing** relative to the rework: in the same change set, or
  immediately after it.
