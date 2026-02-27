# docker-compose-controller (dcc)

A Rust CLI + TUI tool for managing multiple Docker Compose projects. Successor to the
`dctl` Zsh plugin (~1400 lines of shell + tmux hackery).

## Why Rewrite

The current `dctl` is:
- Shell-specific (deeply Zsh, uses associative arrays, glob expansion flags, `(f)` splitting)
- Hardcoded to 2 tmux worker panes with a text-mode progress bar
- No per-project log visibility during execution
- Session cleanup is fragile (trap-based, files in `/tmp`)
- Can't be used from Fish, Bash, or any non-Zsh shell

The rewrite gives us:
- A standalone binary with shell completions for all shells (via `clap_complete`)
- A proper ratatui TUI with real-time per-project status, scrollable logs, dynamic workers
- Cross-platform (Linux, macOS, WSL)
- Testable business logic separated from UI

## Architecture

```
docker-compose-controller/
├── Cargo.toml
├── src/
│   ├── main.rs              # CLI entry point (clap)
│   ├── cli.rs               # Clap argument definitions
│   ├── config.rs            # JSON config management
│   ├── discovery.rs         # Compose file discovery / scanning
│   ├── docker.rs            # Docker compose command execution
│   ├── project.rs           # Project model (name, path, compose file, status)
│   ├── runner.rs            # Parallel execution engine (tokio tasks)
│   ├── checker.rs           # Image update checking (digest comparison)
│   ├── tui/
│   │   ├── mod.rs           # TUI app state and event loop
│   │   ├── ui.rs            # ratatui layout and rendering
│   │   ├── event.rs         # Input event handling
│   │   └── widgets.rs       # Custom widgets (project table, log viewer)
│   └── completions.rs       # Shell completion generation
├── tests/
│   ├── config_test.rs
│   ├── discovery_test.rs
│   └── runner_test.rs
└── docs/
    └── todo/
        ├── 01_cli_foundation.md
        ├── 02_config_and_discovery.md
        ├── 03_execution_engine.md
        ├── 04_tui.md
        └── 05_image_checker.md
```

## Core Dependencies

- `clap` + `clap_complete` — CLI parsing + shell completion generation
- `tokio` — async runtime for parallel compose operations
- `ratatui` + `crossterm` — TUI framework
- `serde` + `serde_json` — config file serialization
- `bollard` (optional) — Docker Engine API client (alternative to shelling out)

## Status Key

- [ ] Not started
- [x] Complete

## Phase 1 — CLI Foundation

- [ ] Project scaffolding, Cargo.toml, clap CLI definition
- [ ] Config file format (JSON, backward-compatible with dctl's `.dctl-config.json`)
- [ ] Shell completion generation (`dcc completions bash/zsh/fish`)

See: [docs/todo/01_cli_foundation.md](docs/todo/01_cli_foundation.md)

## Phase 2 — Config & Discovery

- [ ] Compose file discovery (walk directories, find `docker-compose.yml`/`.yaml`/`compose.yml`)
- [ ] Config init / rescan / show
- [ ] Project include/exclude management
- [ ] Glob-based filtering (`--include 'ai-*'`, `--exclude 'archive-*'`)

See: [docs/todo/02_config_and_discovery.md](docs/todo/02_config_and_discovery.md)

## Phase 3 — Execution Engine

- [ ] Sequential compose command execution (pull, up, stop, down, restart, rm, rmi)
- [ ] Parallel execution via tokio tasks (replace tmux workers)
- [ ] Structured output capture (per-project stdout/stderr)
- [ ] Dry-run mode
- [ ] Summary statistics (containers started/pulled/etc.)

See: [docs/todo/03_execution_engine.md](docs/todo/03_execution_engine.md)

## Phase 4 — TUI

- [ ] ratatui app skeleton with event loop
- [ ] Project table view (name, status, progress)
- [ ] Live log viewer panel (scrollable, per-project)
- [ ] Keyboard navigation (j/k, tab between panels, q to quit)
- [ ] Progress indicators per project
- [ ] Summary view on completion

See: [docs/todo/04_tui.md](docs/todo/04_tui.md)

## Phase 5 — Image Update Checker

- [ ] Compare running container image digest to local image digest
- [ ] Compare local image digest to registry digest (detect available updates)
- [ ] Version label diffing
- [ ] `dcc check` output (tabular, colored)

See: [docs/todo/05_image_checker.md](docs/todo/05_image_checker.md)

## Future / Nice-to-Have

- [ ] `bollard` crate for native Docker API (instead of shelling out to `docker compose`)
- [ ] Dependency ordering between projects
- [ ] Notification on completion (desktop notification)
- [ ] Config migration tool (`dctl` → `dcc` config format)
- [ ] Homebrew formula / cargo install publishing
