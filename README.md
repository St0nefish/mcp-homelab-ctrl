# mcp-homelab-ctrl

[![CI fast](https://github.com/St0nefish/mcp-homelab-ctrl/actions/workflows/ci-fast.yml/badge.svg)](https://github.com/St0nefish/mcp-homelab-ctrl/actions/workflows/ci-fast.yml)

Repository: `mcp-homelab-ctrl`. The crates and binaries keep their `hlctrl-*` names; the
image is `ghcr.io/st0nefish/mcp-homelab-ctrl`.

A Rust control plane for the homelab: the owner's sysadmin tool, and a contained way to
hand one project to a headless agent. Every node operation is a typed op served by a
privileged helper on the node; the controller decides who may ask for what.

**Why.** Handing an agent ssh as root is unsafe; handing it a locked-down toolbox gets
bypassed. This project gives the owner better sysadmin control than ssh (every change
checked, logged and snapshotted, risky ones asked about once) and gives a headless agent
full freedom inside one project and nothing outside it. Architecture in one page:
[`docs/architecture.md`](docs/architecture.md).

## Requirements

- **Controller:** Docker to run the server image; Rust (the version pinned in
  `rust-toolchain.toml`, installed automatically by rustup) to build the CLI or the image.
- **Nodes:** x86_64 Linux, systemd, sshd, the distribution's Docker with the compose plugin,
  kernel 5.11 or newer. ZFS and btrfs are optional (storage tools only).
- **A git repo** for the state (inventory, `server.yaml`, node policies, changelog).
- **Optional:** an OAuth provider, 1Password, Loki, Gitea (webhook live reload, infra issues).

Build-time and runtime dependencies are in `Cargo.lock` (crates.io only); the image adds
`openssh-client`, `git`, `curl` and the 1Password CLI.

## Quick start

```bash
git clone https://github.com/St0nefish/mcp-homelab-ctrl && cd mcp-homelab-ctrl
cargo build --release -p hlctrl-cli -p hlctrl-mcp   # target/release/{hlctrl,hlctrl-mcp}
target/release/hlctrl --help
docker pull ghcr.io/st0nefish/mcp-homelab-ctrl:latest   # the server image (login needed while private)
```

Standing up a controller and nodes end to end: [`docs/setup.md`](docs/setup.md). Artifacts
and image pulling: [`docs/deployment.md`](docs/deployment.md).

## Who uses it

Three kinds of caller, in this order of priority. Each behaviour in the docs says which
one it applies to.

- **Admin (first-class).** The owner, through interactive Claude Code sessions over OAuth
  (the operator tier of `hlctrl-mcp`) and through the `hlctrl` CLI, which is always admin.
  The baseline it is measured against is ssh as root, so the admin may do everything
  except the host-safety floor (writes escaping through links, `/proc`/`/sys`/`/dev`,
  writes under `.zfs`/`.snapshots`, dockerd's own storage, pool roots, the helper's own
  integrity). A risky change asks once: the server decides from the content what the
  change adds (a new network, bind, capability, privileged service, a write outside the
  policy roots), asks the owner by elicitation, a flagged `homelab_approve` or an approval
  link, and records what was approved in the project's baseline so it is not asked again.
  A change that adds nothing risky just runs.
- **Tenant.** A grant token (`hlg_`, route `/mcp/grant`) handed to a headless agent,
  usually on a devbox. Inside the grant's projects it may do everything (edit, deploy,
  update, restart, rebuild, read logs) without asking. Outside them it is confined to the
  grant's allowances (networks, binds, capabilities and the like, per rule) plus the
  server's `shared` set in `server.yaml`. What the admin set up in the project stays
  usable (the baseline is the ceiling the admin set): the tenant may run with less and
  put an item back later, up to the ceiling, and it can add nothing new beyond the grant. A tenant never
  prompts; what is not allowed is refused.
- **Trusted automation.** An authenticated OAuth client approved upstream, such as
  agent-sandbox's `dbm`, which mints and manages devbox grants with a client-credentials
  token. Its gate is `none` (`approval.gate.clients.<client_id>: none` in `server.yaml`):
  it is never asked, and every call that would have asked is audited `approved_upstream`.
  Only an authenticated identity selects `none`; it is never a default.

The node policy (`nodes/<host>/policy.yaml`) holds only the node's own facts (filesystem
layout, roots, update settings); per-caller scope and approval live in the server
(`server.yaml` and the grant definitions). The model is stated in `AGENTS.md`, "Who This
Tool Serves", and recorded in
[`docs/decisions/two-caller-roles.md`](docs/decisions/two-caller-roles.md).

## Crates

- **`hlctrl-priv`** (library + binary `hlctrl-priv`) — the node-side privileged helper:
  runs as root on each node and serves a closed set of typed JSON-RPC ops. Every node
  operation goes through it. Its library also hosts the YAML layer (`yaml`) that every
  crate reads and writes YAML through.
- **`hlctrl-validate`** (library) — syntax checks (YAML, JSON, `.env`, `.toml`) for files
  written through the file tools; it takes `hlctrl-priv`'s library (default features off)
  for the YAML check.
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
- [`docs/deployment.md`](docs/deployment.md) — artifacts: server image, node helper, CLI.
- [`docs/configuration.md`](docs/configuration.md) — every setting and where it lives.
- [`docs/architecture.md`](docs/architecture.md) — one-page orientation.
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

The CLI and the server read their settings from the environment. One git repo,
`homelab-state`, holds the data: the configuration (inventory, `server.yaml`,
`nodes/<host>/policy.yaml`, written by the human admin) and the tool-written changelog
(`changes/`). Point the CLI at it with `HL_STATE_URL` (it clones it under
`$XDG_DATA_HOME/hlctrl/` when missing), or at an existing clone with `HL_STATE_REPO`.
There is no default remote.
The full list is the module documentation of `hlctrl_core::config` and
[`docs/DESIGN.md`](docs/DESIGN.md) §11; the server's is in
[`docs/TOOLS.md`](docs/TOOLS.md) (Configuration).

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full architecture, auth model, and
build phasing.

## Development and tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
.github/scripts/cargo-test.sh            # unit tests as CI runs them
cargo test --workspace --all-targets --no-run   # compile the integration suites, no VM
rumdl check .                            # markdown lint (config: .rumdl.toml)
```

`hlctrl-priv` builds on Linux only; on macOS use `docker/dev/run.sh`. The VM integration
suites need a KVM host (`integration/README.md`). Conventions for people and coding agents
are in [`AGENTS.md`](AGENTS.md) (`CLAUDE.md` just imports it).

## Security

Secrets are never stored in the repo: the server reads them from `_FILE` paths or 1Password
references ([`docs/configuration.md`](docs/configuration.md)). The server speaks plain HTTP
and must sit behind a TLS proxy, never on the internet. Report vulnerabilities privately as
described in [`SECURITY.md`](SECURITY.md).

## Contributing

One PR per task, merge commits only, Conventional Commits, docs updated with the code
([`AGENTS.md`](AGENTS.md), Workflow and Conventions). CI must be green (`ci-fast`, `ci-slow`).

## CI and releases

GitHub Actions, the `pr-manual-release` pattern: a PR runs `ci-fast` (fmt, clippy, workspace
tests, advisories, actionlint, shellcheck), then, once armed for auto-merge, `ci-slow` (the PR
merged onto master: every test target compiles, the `hlctrl-mcp` image is built, smoke-tested
and tagged `:tree-<tree>` on GHCR). Every merge retags the tested image `:sha-<commit>`,
`:x.y.z-dev.N` and `:dev` and ships nothing else. The VM suites need a KVM host and run
locally (`integration/vm-local-test.sh`). A release is the owner's act:

```bash
gh release create vX.Y.Z --target <full master sha> --title vX.Y.Z --generate-notes
```

where `X.Y.Z` is `[workspace.package] version` at that commit; it promotes the tested image to
`:vX.Y.Z`/`:latest`, signs and uploads the node helper `hlctrl-priv`, and opens the PR that
rolls master to the next patch. Details: `AGENTS.md` → Workflow.

## License

AGPL-3.0-or-later. See [`LICENSE`](LICENSE).
