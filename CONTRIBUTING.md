# Contributing

Thanks for looking. This file is for working on the code; for running the tool see the
[README](README.md) and [`docs/setup.md`](docs/setup.md). The full conventions, written for
people and coding agents alike, are in [`AGENTS.md`](AGENTS.md) (`CLAUDE.md` only imports it).
Read its *Who This Tool Serves* and *Node Operations* sections before changing behaviour: they
are the project's non-negotiable rules.

## Setup

Rust at the version pinned in `rust-toolchain.toml` (rustup installs it). `hlctrl-priv` builds
on Linux only; on macOS use `docker/dev/run.sh`, which runs the same commands in a Linux
container.

```bash
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
.github/scripts/cargo-test.sh                   # unit tests as CI runs them
cargo test --workspace --all-targets --no-run   # compile the integration suites, no VM
rumdl check .                                   # markdown lint (config: .rumdl.toml)
```

The VM integration suites need a KVM host. CI runs them in its slow tier on the maintainer's
host; to run them yourself, see [`integration/README.md`](integration/README.md). Some helper tests need preconditions (root,
`/dev/shm`, `git`) and skip when they are missing; `AGENTS.md`, *Commands*, explains how CI
makes a skip a failure and how to check locally that nothing skips.

## Crates

- **`hlctrl-priv`** (library + binary): the node-side privileged helper. Runs as root on each
  node and serves a closed set of typed JSON-RPC ops. Its library also hosts the YAML layer
  every crate reads and writes YAML through.
- **`hlctrl-validate`** (library): syntax checks (YAML, JSON, `.env`, `.toml`) for files written
  through the file tools.
- **`hlctrl-core`** (library): shared logic: inventory, SSH dispatch, service discovery,
  compose-file reads, the changelog, project lifecycles, and the client for the node helper.
- **`hlctrl-compose`** (library): parallel compose engine on `hlctrl-core`: dispatch through
  the node helper, `RunEvent` streaming, global and per-node concurrency limits,
  dependency-ordered scheduling, image-staleness checks.
- **`hlctrl-tui`** (library): the ratatui TUI driven by the `RunEvent` stream.
- **`hlctrl-cli`** (binary `hlctrl`): a thin CLI over the libraries above.
- **`hlctrl-mcp`** (binary): the MCP server.
- **`hlctrl-test-harness`** (library): shared harness for the VM integration tests.

`hlctrl` and `hlctrl-mcp` are two thin edges over the same libraries; neither shells out to the
other. A capability exists on both, built in the same change (`AGENTS.md`, *CLI And MCP Share
The Capability, Not The Output*).

## Making a change

- **One PR per task.** CI is long; related changes go in as separate commits of one PR.
- **Merge commits only**, Conventional Commits (`type(scope): summary`, for example
  `fix(ci): give each test VM a unique bridge MAC`). Never push to `master`.
- **Docs change with the code**, in the same PR: `docs/TOOLS.md` for a tool's arguments,
  response or errors; `docs/setup.md` for environment variables, install steps or the policy
  schema; `crates/hlctrl-core/docs/service-usage.md` for refusal rules. `AGENTS.md`, *Docs Stay
  In Sync With The Code*, lists which doc owns what, and the rules for writing them (describe
  what the system is, never its history; no version numbers or counts; say which caller a
  behaviour applies to; no source line numbers).
- **Dependencies stay current.** `cargo deny check advisories` and
  `.github/scripts/check-outdated.sh` are the checks; a deliberate exception is recorded with a
  reason and an issue.
- **Images run `:latest`**, with a commented major-version tag only for a key service such as a
  database. Nothing in the project pins an image by digest.
- A change that adds a refusal says in the PR which caller it applies to (admin, tenant, or the
  floor for both) and why the owner can get past it without editing config or using ssh.

## CI and releases

GitHub Actions, the `pr-manual-release` pattern, on the maintainer's self-hosted runners.

- A PR runs `ci-fast`: fmt, clippy, workspace unit tests, RustSec advisories, actionlint,
  shellcheck, the script tests, the Rust-version pin and the workspace version rules. It is a
  required check. A PR that changes no code path (docs only) skips the Rust checks.
- Once a PR is armed for auto-merge, `ci-slow` merges it onto `master`, runs the workspace
  tests on that merge, compiles every integration test target, **runs the VM integration
  suites** against a fresh guest on a KVM host (with the exact node helper binary a release
  would publish), and builds and smoke-tests the `hlctrl-mcp` image, tagged `:tree-<tree>` on
  GHCR. It is the second required check. A fork's PR gets it when the maintainer arms it.
- A merge to `master` attaches the tested image to the commit (`:sha-<commit>`,
  `:x.y.z-dev.N`, and `:dev` while it is the tip) and records that the tree was tested.
  It ships nothing else.
- **A release is the maintainer's manual act:**
  `gh release create vX.Y.Z --target <full master sha> --generate-notes`, where `X.Y.Z` is the
  workspace version at that commit. It promotes the tested image to `:vX.Y.Z` and `:latest`,
  signs (Ed25519) the node helper binary the VM suites tested and uploads it to the release
  (it never rebuilds it), redeploys the maintainer's server through Watchtower, optionally
  opens a version-bump PR on the maintainer's NixOS configuration repo, and opens a PR rolling
  `master` to the next patch.

The jobs, the runner and VM host requirements, and the repository secrets and variables the
workflows read are listed in `AGENTS.md`, *Workflow*, along with recovery steps. You do not need
any of it to build, test or contribute: a fork runs the unit tests and the lint locally with
the commands above.

## Security

Do not open a public issue for a vulnerability; follow [`SECURITY.md`](SECURITY.md).
