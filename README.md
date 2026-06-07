# homelab-ctl

A Rust control plane for the homelab. Crate layout:

- **`hlctl-core`** (library) — all shared logic: inventory, SSH dispatch, service
  discovery, compose-file reads, changelog, deploy-lock primitives.
- **`hlctl-compose`** (library) — parallel compose engine built on `hlctl-core`:
  SSH-first dispatch (`docker compose --progress json -f <remote> <op>` over
  `SshRunner`), `RunEvent` streaming, two-level concurrency (global + per-node
  semaphores, acquired global-then-node), dependency-ordered scheduling, and an
  image-staleness checker. Modules: `event`, `model`, `dispatch`, `deps`,
  `discovery`, `filter`, `scheduler`, `checker`.
- **`hlctl-tui`** (library) — ratatui TUI driven by the `RunEvent` stream from
  `hlctl-compose`.
- **`hlctl`** / **`hlctl-cli`** (binary) — thin CLI: arg parsing → `hlctl-core` /
  `hlctl-compose` / `hlctl-tui` calls. Compose surface:
  `hlctl compose <up|down|pull|restart|stop|rebuild|rm|rmi|check>`
  with single-service / `--node` / `--all-nodes` target selection and
  TUI (default on a terminal) / `--json` (NDJSON) / `--no-tui` (headless) rendering.
- **`hlctl-mcp`** (binary) — MCP server that lets agents in any project, on any
  machine, drive homelab ops: inventory, discovery, deploys, and the changelog.

`hlctl` and `hlctl-mcp` are thin wrappers over the shared libraries; neither
shells out to the other. It supersedes the shell-based `homelab-admin` repo.

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full architecture, auth model, and
build phasing.
