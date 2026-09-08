# CLAUDE.md

Rust workspace implementing the control plane for the homelab: SSH-driven
Docker Compose operations, service discovery, a changelog subsystem, and an
MCP server that lets agents drive homelab ops. It supersedes the older
shell-based `homelab-admin` repo.

## Structure

- `crates/hlctl-core` (lib) — shared logic: inventory, SSH dispatch, service
  discovery, compose-file reads, changelog, deploy-lock primitives.
- `crates/hlctl-compose` (lib) — parallel compose engine on top of
  `hlctl-core`: SSH-first dispatch (`docker compose --progress json -f
  <remote> <op>`), `RunEvent` streaming, two-level concurrency (global +
  per-node semaphores), dependency-ordered scheduling, image-staleness
  checking. Modules: `event`, `model`, `dispatch`, `deps`, `discovery`,
  `filter`, `scheduler`, `checker`.
- `crates/hlctl-tui` (lib) — ratatui TUI driven by `hlctl-compose`'s
  `RunEvent` stream.
- `crates/hlctl-cli` (bin `hlctl`) — thin CLI over the libraries above.
  Compose surface: `hlctl compose <up|down|pull|restart|stop|rebuild|rm|rmi|check>`,
  with single-service / `--node` / `--all-nodes` targeting and
  TUI (default) / `--json` (NDJSON) / `--no-tui` rendering.
- `crates/hlctl-mcp` (bin `hlctl-mcp`) — MCP server exposing homelab ops
  (inventory, discovery, deploys, changelog) to agents. See `docs/TOOLS.md`
  for the tool inventory (naming, auth tiers, error model).
- `crates/hlctl-deploy` (bin `hlctl-deploy`) — deploy/lifecycle tooling; has
  a `build.rs`.
- `crates/hlctl-test-harness` — shared integration-test harness used by the
  other crates' test suites.
- `docker/deploy/`, `docker/mcp/` — Dockerfiles for the `hlctl-deploy` and
  `hlctl-mcp` release images (built `FROM rust:<pinned>-alpine3.21`, explicit
  `COPY` list rather than full build context).
- `integration/` — canonical KVM/QEMU VM integration-test harness (2-disk
  Ubuntu guest with Docker, ZFS, btrfs), shared by `hlctl-deploy` and
  (eventually) `hlctl-mcp`. See `integration/README.md` for the full
  boot/test/teardown sequence and config reference.
- `docs/DESIGN.md` — architecture, auth model, build phasing (source of
  truth for how the pieces fit together). `docs/TOOLS.md` — MCP tool
  inventory/spec. Other `docs/*.md` files are point-in-time design/review
  docs (migration plans, code-review writeups).

## Commands

```bash
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                        # unit tests
cargo test --workspace --all-targets --no-run # compile-check integration suites, no VM
```

VM-backed integration tests are `#[ignore]`d and require a live QEMU VM (see
`integration/README.md`); they don't run in PR CI, only in the release
pipeline. To run them:

```bash
cargo test -p hlctl-deploy --test integration -- --ignored --test-threads=1 --nocapture
# or, wrapping VM boot/teardown automatically:
./integration/vm-local-test.sh
```

## Conventions

- Rust edition 2024; toolchain pinned in `rust-toolchain.toml` (currently
  1.98.0). Bumping it requires editing three places in lockstep: that file,
  the `dtolnay/rust-toolchain@<version>` refs in `.gitea/workflows/ci.yaml`
  and `release.yaml`, and the `FROM rust:<version>-alpine3.21` lines in both
  Dockerfiles — see the comment block at the top of `rust-toolchain.toml`.
- `rustfmt.toml` only pins `edition = "2024"`; otherwise default rustfmt
  style.
- Commit messages follow Conventional Commits style: `type(scope): summary`
  (e.g. `fix(ci): give each test VM a unique bridge MAC`,
  `feat(mcp): read secrets from *_FILE so docker secrets work`,
  `chore(docker): build release images on the same Rust CI validates`).
  Scope is usually a crate area (`mcp`, `deploy`, `ssh`, `tui`, `ci`,
  `docker`) or omitted for cross-cutting changes.
- Workspace crates publish to a private Gitea cargo registry
  (`.cargo/config.toml`, registry `gitea`); every member crate sets
  `publish = ["gitea"]` so `cargo publish` can never reach crates.io.

## Workflow

This is a **Gitea** repository — use the `tea` CLI for remote operations
(issues, PRs, CI). `gh` talks only to GitHub and will not work against this
host.

Changes land via PRs into `master` (commit history is entirely merge
commits from numbered PRs, no direct pushes to `master` for code changes).
Gitea Actions CI (`.gitea/workflows/ci.yaml`) gates each PR with a `gate` job
(workflow YAML lint, `cargo fmt --check`, clippy, `cargo test --workspace`,
and an integration-test compile-check — all skipped for docs/workflow-only
diffs); on green, an `auto-merge` job rebases and merges the PR via the
Gitea API automatically. `auto-rebase.yaml` keeps open PRs current as
`master` moves. `release.yaml` runs on push to `master`, executes the full
VM-backed integration suite, and publishes crates + Docker images on
success.
