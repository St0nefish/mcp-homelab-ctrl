# homelab-ctrl

A Rust control plane for the homelab. Crate layout:

- **`hlctrl-core`** (library) — all shared logic: inventory, SSH dispatch, service
  discovery, compose-file reads, changelog, and the client for the node-side
  `hlctrl-priv` helper through which every node operation goes.
- **`hlctrl-compose`** (library) — parallel compose engine built on `hlctrl-core`:
  SSH-first dispatch (`docker compose --progress json -f <remote> <op>` over
  `SshRunner`), `RunEvent` streaming, two-level concurrency (global + per-node
  semaphores, acquired global-then-node), dependency-ordered scheduling, and an
  image-staleness checker. Modules: `event`, `model`, `dispatch`, `deps`,
  `discovery`, `filter`, `scheduler`, `checker`.
- **`hlctrl-tui`** (library) — ratatui TUI driven by the `RunEvent` stream from
  `hlctrl-compose`.
- **`hlctrl`** / **`hlctrl-cli`** (binary) — thin CLI: arg parsing → `hlctrl-core` /
  `hlctrl-compose` / `hlctrl-tui` calls. Compose surface:
  `hlctrl compose <up|down|pull|restart|stop|rebuild|rm|rmi|check>`
  with single-service / `--node` / `--all-nodes` target selection and
  TUI (default on a terminal) / `--json` (NDJSON) / `--no-tui` (headless) rendering.
- **`hlctrl-mcp`** (binary) — MCP server that lets agents in any project, on any
  machine, drive homelab ops: inventory, discovery, deploys, and the changelog.

`hlctrl` and `hlctrl-mcp` are thin wrappers over the shared libraries; neither
shells out to the other. It supersedes the shell-based `homelab-admin` repo.

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full architecture, auth model, and
build phasing.
