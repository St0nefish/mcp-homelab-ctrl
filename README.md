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
  `hlctrl compose <up|down|pull|start|restart|stop|rebuild|rm|rmi|check>`
  with single-service / `--node` / `--all-nodes` target selection and
  TUI (default on a terminal) / `--json` (NDJSON) / `--no-tui` (headless) rendering.
- **`hlctrl-mcp`** (binary) — MCP server that lets agents in any project, on any
  machine, drive homelab ops: inventory, discovery, deploys, and the changelog.

`hlctrl` and `hlctrl-mcp` are thin wrappers over the shared libraries; neither
shells out to the other.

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
