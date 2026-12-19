# mcp-homelab-ctrl

[![CI fast](https://github.com/St0nefish/mcp-homelab-ctrl/actions/workflows/ci-fast.yml/badge.svg)](https://github.com/St0nefish/mcp-homelab-ctrl/actions/workflows/ci-fast.yml)

**A control plane for a homelab of Docker hosts, built so that you can hand an AI agent
real sysadmin power without handing it ssh as root.** It is an MCP server (`hlctrl-mcp`), a
CLI (`hlctrl`) and a small root helper on each node (`hlctrl-priv`), written in Rust.

## What it does

You run one controller and install the helper on each node. From then on you (and the agents
you allow) manage the nodes' Docker Compose projects, files, secrets and storage through typed
operations, instead of ssh:

- **You** get better control than ssh: every change is checked, logged in a changelog and
  snapshotted first, and a risky one (a new network, bind mount, capability, a write outside
  the policy roots) asks you once and is remembered. Everything short of a small
  host-safety floor can be approved.
- **A headless agent** gets a scoped token for one project: full freedom to edit, deploy,
  update and read logs inside it, and nothing outside it. It is never prompted; what is not
  allowed is refused.

This works because the controller never builds a shell command for a node and holds no
`sudo`. Each node runs `hlctrl-priv`, a root helper that serves a closed set of typed
operations and applies a per-node policy file. One page on how the pieces fit:
[`docs/architecture.md`](docs/architecture.md).

## Features

- **Compose lifecycle**, parallel across nodes and dependency-ordered: up, down, pull, start,
  stop, restart, rebuild, kill, rm, rmi, plus an image-staleness check and a homelab
  compose-standards check. In the CLI, a terminal UI, NDJSON or plain output.
- **Service discovery**: find where a service runs, its containers, status, logs (docker or
  Loki) and a read-only container inspect.
- **File and secret tools** that edit a service's directory in place with a path guard and a
  `pre-` snapshot before each write; docker secrets written from a 1Password reference,
  generated on the node, or copied between services, and scrubbed from tool output.
- **Storage** on ZFS, btrfs or plain directories: datasets and subvolumes, snapshots, diffs,
  rollback, NFS sharing, sanoid retention. Destructive operations are separate tools with
  preflights.
- **Project and service lifecycles**: create, route, rename, tear down and drift-check a
  project, each as a planned, journaled sequence.
- **Approval that follows the change**: the server decides from what a change adds, then asks
  by MCP elicitation, a flagged `homelab_approve` call, or an approval link. A tenant can
  instead *propose* a change for the owner to approve on a dashboard.
- **Scoped grants** for agents: a whitelist of operations by target, with per-rule allowances,
  expiry, revocation and an audit log.
- **A changelog** of every change, written to the state git repo, searchable by agents.
- **OAuth 2.1 resource server** for the admin (or a static bearer token for a first run), and
  signed helper releases with a checksum and an Ed25519 signature.

The complete tool list, with arguments and errors, is [`docs/TOOLS.md`](docs/TOOLS.md).

## Who uses it

Each doc says which caller a behaviour applies to.

- **Admin** (first-class): the owner, through interactive Claude Code sessions over OAuth and
  through the `hlctrl` CLI, which is always admin. Measured against ssh as root, so the admin
  may do everything except the host-safety floor (writes escaping through links,
  `/proc`/`/sys`/`/dev`, writes under `.zfs`/`.snapshots`, dockerd's own storage, pool roots,
  the helper's own integrity). Approved changes are recorded in the project's baseline so
  they are not asked again.
- **Tenant**: a grant token (`hlg_`, route `/mcp/grant`) handed to a headless agent, usually
  on a devbox (a sandboxed agent container, such as those run by
  [agent-sandbox](https://github.com/St0nefish/agent-sandbox)). Confined to the grant's projects, its allowances and the server's `shared`
  set. What the admin set up in the project stays usable; the tenant can add nothing new
  beyond the grant.
- **Trusted automation**: an authenticated OAuth client approved upstream, for example a
  devbox manager that mints grant tokens (agent-sandbox's `dbm` is one). Never asked; every call that would have asked is
  audited `approved_upstream`.

The full model: [`docs/decisions/two-caller-roles.md`](docs/decisions/two-caller-roles.md).

## Status

Built for and run on the author's own homelab by a single maintainer. It is not a turnkey
product: setting it up means following a runbook ([`docs/setup.md`](docs/setup.md)), not
running an installer.

- Nodes are x86_64 Linux only (the helper is built for `x86_64-unknown-linux-musl`).
- Some of the design is implemented but not yet exercised against live systems; the
  *Implementation status* table (section 12) in
  [`docs/operation-safety-architecture.md`](docs/operation-safety-architecture.md) marks
  them *Unverified*. Read it before relying on a feature for something that matters.

## Deployment

### Requirements

- **Controller:** Docker to run the server image.
- **Nodes:** x86_64 Linux, systemd, sshd, the distribution's Docker with the compose plugin,
  kernel 5.11 or newer. ZFS and btrfs are optional (the dataset and snapshot tools).
- **A git repo** for the state: inventory, `server.yaml`, node policies, the changelog. Any
  git remote works; live reload on push needs a Gitea webhook.
- **Optional:** an OAuth provider, 1Password, Loki, Gitea (infra issues, webhook).

### Pieces

| Piece | Runs | Artifact |
|---|---|---|
| `hlctrl-mcp` (server) | one controller host, in Docker | `ghcr.io/st0nefish/mcp-homelab-ctrl` |
| `hlctrl-priv` (node helper) | every node, as root, socket-activated | static binary, signed, on each GitHub release; NixOS module and Ansible role in [`packaging/`](packaging/README.md) |
| `hlctrl` (CLI) | your workstation or the controller | built from source |

```bash
docker pull ghcr.io/st0nefish/mcp-homelab-ctrl:latest      # the server
git clone https://github.com/St0nefish/mcp-homelab-ctrl && cd mcp-homelab-ctrl
cargo build --release -p hlctrl-cli                         # target/release/hlctrl
```

Building needs Rust at the version pinned in `rust-toolchain.toml` (rustup installs it). The
server image adds `openssh-client`, `git`, `curl` and the 1Password CLI.

### Stand it up

Follow [`docs/setup.md`](docs/setup.md): a runbook for a coding agent to
execute with a human doing the steps that need one (it reads top to bottom for a person too).
A first run needs one git repo for the state, one Linux node and one SSH key, and can use a
static bearer token and plain-directory storage (no OAuth provider, no ZFS). Artifacts, image
tags and the helper's install paths: [`docs/deployment.md`](docs/deployment.md). Every setting
and where it lives: [`docs/configuration.md`](docs/configuration.md).

The server speaks plain HTTP: put a TLS reverse proxy in front of it, never expose it
directly to the internet.

## Use

### From Claude Code or another MCP client

Any client that speaks streamable HTTP and MCP 2026-07-28 or later works:

```bash
claude mcp add --transport http controller https://hlctrl.example.org/mcp \
  --header "Authorization: Bearer $HOMELAB_MCP_TOKEN"
```

Then ask for what you want: the agent reads the layout and bind rules with `homelab_usage`,
finds a service with `homelab_which`, edits its compose file with `homelab_file_edit` and
brings it up with `homelab_compose`. A risky step asks you first. OAuth sign-in for the admin,
and minting a grant token for a headless agent: [`docs/setup.md`](docs/setup.md), Stages 4
and 5.

### From a terminal

```bash
hlctrl nodes                       # nodes in the inventory
hlctrl status                      # containers across nodes
hlctrl which grafana               # where a service runs
hlctrl logs grafana
hlctrl compose pull grafana        # then: hlctrl compose up grafana
hlctrl compose check --all-nodes   # which images are stale
hlctrl --help                      # file, secret, storage, snapshot and docker commands
```

Every CLI command mirrors an MCP tool and names it in [`docs/TOOLS.md`](docs/TOOLS.md).

## Documentation

- [`docs/setup.md`](docs/setup.md): runbook for deploying a controller and its nodes.
- [`docs/deployment.md`](docs/deployment.md): the server image, node helper and CLI.
- [`docs/configuration.md`](docs/configuration.md): where each setting lives.
- [`docs/TOOLS.md`](docs/TOOLS.md): the MCP tool contract and server configuration.
- [`docs/architecture.md`](docs/architecture.md) and [`docs/DESIGN.md`](docs/DESIGN.md): how it fits together, and the auth model.
- [`docs/operation-safety-architecture.md`](docs/operation-safety-architecture.md): the safety contract (layering, operations, reversibility, approval, path guard).
- [`docs/mcp-oauth-design.md`](docs/mcp-oauth-design.md): OAuth resource-server authentication.
- [`docs/node-privileged-helper.md`](docs/node-privileged-helper.md): the `hlctrl-priv` helper spec: protocol, node policy, path safety, ops.
- [`docs/filesystem-privileges.md`](docs/filesystem-privileges.md): what a node must grant the helper.
- [`docs/filesystem-capabilities.md`](docs/filesystem-capabilities.md): what a node's storage can do and how the controller knows.
- [`docs/file-management-design.md`](docs/file-management-design.md): the file and secret tools.
- [`packaging/README.md`](packaging/README.md): installing the node helper (NixOS, Ansible, units).
- [`crates/hlctrl-core/docs/service-usage.md`](crates/hlctrl-core/docs/service-usage.md): the rules agents read through `homelab_usage` / `hlctrl usage`.
- [`docs/decisions/`](docs/decisions/): point-in-time design records, not specifications.

## Security

Secrets are never stored in the repo: the server reads them from `_FILE` paths or 1Password
references ([`docs/configuration.md`](docs/configuration.md)). This software runs root-level
operations on your hosts: read
[`docs/operation-safety-architecture.md`](docs/operation-safety-architecture.md) before
deploying it. Report vulnerabilities privately, as described in [`SECURITY.md`](SECURITY.md).

## Contributing

Development setup, the crate map, conventions, CI and the release process are in
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

AGPL-3.0-or-later. See [`LICENSE`](LICENSE).
