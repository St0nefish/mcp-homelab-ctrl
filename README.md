# homelab-ctl

A Rust control plane for the homelab: a shared core library (`hlctl-core`) with two
thin entrypoints that call it directly —

- **`hlctl`** — a CLI for humans and scripts.
- **`hlctl-mcp`** — an MCP server binary that lets agents in any project,
  on any machine, drive homelab ops: inventory, discovery, deploys, and the
  changelog.

Both are thin wrappers over `hlctl-core`; neither shells out to the other. It
supersedes the shell-based `homelab-admin` repo.

**Status:** design phase — no implementation yet. See
[`docs/DESIGN.md`](docs/DESIGN.md) for the full architecture, auth model, and
build phasing.
