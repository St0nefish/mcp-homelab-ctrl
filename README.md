# homelab-ctl

A Rust control plane for the homelab: a shared core library (`hl-core`) with two
thin entrypoints that call it directly —

- **`hl`** — a CLI for humans and scripts.
- **`homelab-ctl-mcp`** — an MCP server binary that lets agents in any project,
  on any machine, drive homelab ops: inventory, discovery, deploys, and the
  changelog.

Both are thin wrappers over `hl-core`; neither shells out to the other. It
supersedes the shell-based `homelab-admin` repo.

**Status:** v1 implemented — CLI + MCP read tools + changelog tools, 102 tests.
Containerization and CI are the next phase. See
[`docs/DESIGN.md`](docs/DESIGN.md) for the full architecture, auth model, and
build phasing.

---

## Build & usage

```sh
cargo build --release --workspace
```

### `hl` CLI

```sh
hl nodes [--enabled-only]
hl which <service>
hl status [--node N] [--match M] [--all]
hl logs <service> [--tail N] [--since 10m]
hl compose-read <service> [--service-block X | --block X | --lines A-B]
hl changelog add --summary "..." [--node N]... [--tag T]... [--issue I]... [--body "..."] [--date YYYY-MM-DD]
hl changelog list
hl changelog show <file>
```

**CLI env vars:**

| Variable | Purpose |
| --- | --- |
| `HL_INVENTORY` | Path to `nodes.yaml` |
| `HL_CHANGELOG_REPO` | Path to the changelog repo root |
| `HL_SSH_USER` | Override per-node `ssh_user` for all nodes |

### MCP server

```sh
HOMELAB_MCP_TOKEN=<token> HOMELAB_MCP_PORT=8080 cargo run -p homelab-ctl-mcp
```

- `HOMELAB_MCP_TOKEN` — required for network binding; omit to bind loopback only (local dev).
- `HOMELAB_MCP_PORT` — default `8080`.
- Transport: Streamable HTTP (rmcp 1.7).
