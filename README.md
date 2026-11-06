# homelab-ctrl

A Rust control plane for the homelab. Crate layout:

- **`hlctrl-priv`** (library + binary `hlctrl-priv`) — the node-side privileged helper:
  runs as root on each node and serves a closed set of typed JSON-RPC ops. Every node
  operation goes through it.
- **`hlctrl-validate`** (library) — syntax checks (YAML, JSON, `.env`, `.toml`) for files
  written through the file tools.
- **`hlctrl-core`** (library) — all shared logic: inventory, SSH dispatch, service
  discovery, compose-file reads, changelog, and the client for the node-side
  `hlctrl-priv` helper.
- **`hlctrl-compose`** (library) — parallel compose engine built on `hlctrl-core`:
  dispatch through the node helper (`compose.run`, `compose.build` over
  `SshRunner::priv_client`), `RunEvent` streaming, two-level concurrency (global +
  per-node semaphores, acquired global-then-node), dependency-ordered scheduling, and an
  image-staleness checker. Modules: `event`, `model`, `dispatch`, `outcome`, `deps`,
  `discovery`, `filter`, `scheduler`, `checker`, `registry`.
- **`hlctrl-tui`** (library) — ratatui TUI driven by the `RunEvent` stream from
  `hlctrl-compose`.
- **`hlctrl`** / **`hlctrl-cli`** (binary) — thin CLI: arg parsing → `hlctrl-core` /
  `hlctrl-compose` / `hlctrl-tui` calls. Compose surface:
  `hlctrl compose <up|down|pull|start|restart|stop|kill|rebuild|rm|rmi|check>`
  with single-service / `--node` / `--all-nodes` target selection and
  TUI (default on a terminal) / `--json` (NDJSON) / `--no-tui` (headless) rendering.
- **`hlctrl-mcp`** (binary) — MCP server that lets agents in any project, on any
  machine, drive homelab ops: inventory, discovery, compose operations, file and
  storage tools, and the changelog.
- **`hlctrl-test-harness`** (library) — shared harness for the VM integration tests.

`hlctrl` and `hlctrl-mcp` are thin wrappers over the shared libraries; neither
shells out to the other.

## Getting started

To stand up your own controller and node, follow [`docs/setup.md`](docs/setup.md): a
runbook written for a coding agent to execute, with a human doing the steps that need one.
The sibling project `agent-sandbox` (sandboxed agent containers) is an optional consumer of
this server's grant routes; `docs/setup.md` Stage 5 covers it.

## Documentation

- [`docs/setup.md`](docs/setup.md) — runbook: deploying a controller and its nodes.
- [`docs/DESIGN.md`](docs/DESIGN.md) — architecture, auth model, build phasing.
- [`docs/TOOLS.md`](docs/TOOLS.md) — the MCP tool contract and server configuration.
- [`docs/mcp-oauth-design.md`](docs/mcp-oauth-design.md) — OAuth resource-server authentication.
- [`docs/operation-safety-architecture.md`](docs/operation-safety-architecture.md) — the safety contract: layering, operation catalogue, reversibility, approval, path guard.
- [`docs/filesystem-privileges.md`](docs/filesystem-privileges.md) — what a node must grant the helper.
- [`docs/file-management-design.md`](docs/file-management-design.md) — the file and secret tools.
- [`packaging/README.md`](packaging/README.md) — installing the node helper (NixOS, Ansible, units).
- [`integration/README.md`](integration/README.md) — the VM integration-test harness.
- [`crates/hlctrl-core/docs/service-usage.md`](crates/hlctrl-core/docs/service-usage.md) — the rules agents read through `homelab_usage` / `hlctrl usage`.
- [`docs/decisions/`](docs/decisions/) — point-in-time records (migration plans, review write-ups), not specifications.

## Configuration

The CLI and the server read their settings from the environment. Two git repos hold
the data: a config repo (inventory, `server.yaml`, `nodes/<host>/policy.yaml`) and a
state repo (the changelog). Point the CLI at them with `HL_CONFIG_URL` and
`HL_STATE_URL` (it clones them under `$XDG_DATA_HOME/hlctrl/` when missing), or at
existing clones with `HL_CONFIG_REPO` and `HL_STATE_REPO`. There is no default remote.
The full list is the module documentation of `hlctrl_core::config` and
[`docs/DESIGN.md`](docs/DESIGN.md) §11; the server's is in
[`docs/TOOLS.md`](docs/TOOLS.md) (Configuration).

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full architecture, auth model, and
build phasing.

## CI and releases

`pr-manual-release`: a PR runs `ci-fast`, then `ci-slow` (the PR merged onto master:
workspace tests, the VM suite, the `hlctrl-mcp` image as `:tree-<tree>`), then the CI bot
merge-commits it. Every merge retags the tested image `:sha-<commit>`, `:x.y.z-dev.N` and
`:dev` and ships nothing else. A release is the owner's act:

```bash
tea releases create --repo <owner>/homelab-ctrl --tag vX.Y.Z --target <full sha> --title vX.Y.Z
```

where `X.Y.Z` is `[workspace.package] version` at that commit; it promotes the tested image to
`:vX.Y.Z`/`:latest`, publishes the crates and the tested `hlctrl-priv`, deploys, and opens the
PR that rolls master to the next patch. The pipeline runs on Gitea Actions and reads its
deployment values (registry, owner and bot logins, VM host, deploy endpoints) from
repository variables and secrets. Details, including that list: `CLAUDE.md` → Workflow.

## License

AGPL-3.0-or-later. See [`LICENSE`](LICENSE).
