# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

`dcc` (Docker Compose Controller) is a Rust CLI + TUI tool for managing multiple Docker Compose projects. It discovers compose files under a base path, runs compose commands (pull, up, stop, down, restart, logs) across projects in parallel, and presents real-time progress in a ratatui terminal UI.

## Build & Development Commands

```bash
cargo install --path .        # build and install to ~/.cargo/bin
cargo build                   # debug build
cargo build --release         # release build
cargo run -- <subcommand>     # e.g. cargo run -- list, cargo run -- pull
cargo test                    # run all unit tests
cargo test <module>::         # run tests for one module, e.g. cargo test config::
cargo clippy                  # lint
cargo check                   # fast compile check
```

Prefer `cargo install --path .` for building — it compiles a release build and installs the `dcc` binary to `~/.cargo/bin` in one step.

Use `--locked` in CI contexts to catch Cargo.lock drift. After changing dependencies, run `cargo check` locally to update Cargo.lock before committing.

## CI/CD Pipeline

Defined in `.gitea/workflows/ci.yaml`. Runs on Gitea Actions (runner on Charlie).

**Jobs:**

| Job | Trigger | Purpose |
|-----|---------|---------|
| `test` | Every push and PR | `cargo check --locked`, `cargo clippy --locked`, `cargo test --locked` |
| `version-check` | PRs only | Fails if functional code changed (src/, Cargo.toml) without a version bump |
| `auto-merge` | PRs (after test + version-check) | Merges PR via API and deletes branch |
| `auto-tag` | Push to master | Creates `v{version}` tag from Cargo.toml if it doesn't exist |
| `publish` | Tag push (`v*`) | Publishes to Gitea Cargo registry at `git.example.org` |

**Release workflow:** bump version in `Cargo.toml` (and run `cargo check` to update `Cargo.lock`) → PR → auto-merge → auto-tag → auto-publish. No manual tagging or publishing needed.

**Branch protection on master:** no direct pushes, required status checks (`test` and `version-check`), block on outdated branches.

**Version bump rules:** any change to files outside `*.md`, `.gitea/`, `LICENSE`, `Cargo.lock`, and `.gitignore` requires a version bump. The `version-check` job enforces this on PRs.

**Toolchain:** CI pins the Rust toolchain (`dtolnay/rust-toolchain@1.95.0`) rather than tracking `@stable`, so clippy/compiler upgrades can't retroactively turn a green `master` red. Bump the pinned version deliberately in `.gitea/workflows/ci.yaml`.

**Secrets:** uses a single user-level secret `CI_TOKEN` (personal access token with repo write + package write scopes) for merge, tag, and publish operations.

## Architecture

**Binary:** `dcc`. Entry point is `main.rs` which parses CLI (clap derive), resolves base path (`--base-path` > `DOCKER_DATA_PATH` env > CWD), loads config, applies filters, then either runs sequentially (non-TTY / `--sequential`) or launches the interactive TUI.

**Source modules:**

- `cli.rs` — Clap derive structs. `ProjectFilter` is a shared `Args` struct reused across action subcommands.
- `config.rs` — `.dcc-config.json` (falls back to legacy `.dctl-config.json`). Projects stored in `BTreeMap<String, Project>` for deterministic ordering.
- `discovery.rs` — Walks directories for compose files. Priority: `docker-compose.yml` > `docker-compose.yaml` > `compose.yml` > `compose.yaml`. Ignores `.git`, `repositories`, `archive`, hidden dirs.
- `docker.rs` — `ComposeCmd` enum, `run_compose()` and `run_compose_streaming()` via `tokio::process::Command`.
- `filter.rs` — Glob-based include/exclude project filtering.
- `runner.rs` — Parallel execution with `tokio::sync::Semaphore` (max 4 concurrent). Sends `RunEvent` (Started/Output/Completed) over `mpsc::channel(256)` to the TUI.
- `checker.rs` — Detects stale containers by comparing running container image digest vs current local image digest.
- `deps.rs` — Parses compose YAML to extract service `depends_on`, shared external networks/volumes across projects.
- `completions.rs` — Shell completion generation via `clap_complete`.
- `tui/mod.rs` — App state machine (`AppMode`, `ProjectState`, `ProjectStatus`).
- `tui/ui.rs` — Two-panel ratatui layout: project table (top) + scrollable log viewer (bottom).
- `tui/event.rs` — Event loop using `tokio::select!` with biased priority for docker events over keyboard ticks.
- `tui/widgets.rs` — Status icons, duration formatting helpers.

**Key patterns:**

- `anyhow::Result` everywhere; context via `.with_context()`
- Tokio async runtime; all docker commands are async
- Event-driven runner↔TUI communication via `mpsc` channel
- All tests are inline `#[cfg(test)] mod tests` blocks using `tempfile::TempDir` for filesystem tests
- Project keys derived from directory paths with `/` → `-` (e.g., `web/app` → `web-app`)

## Config File Format

`.dcc-config.json` in the base path:

```json
{
  "base_path": "/path/to/projects",
  "last_scan": "2024-01-15T10:30:00Z",
  "version": "2.0.0",
  "projects": {
    "project-key": {
      "path": "relative/subdir",
      "compose_name": "docker-compose.yml",
      "exclude": false
    }
  }
}
```
