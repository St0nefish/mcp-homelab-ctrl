# dcc — Docker Compose Controller

A Rust CLI + TUI tool for managing multiple Docker Compose projects. Discovers compose files under a base path, runs compose commands across projects in parallel, and shows real-time progress in an interactive terminal UI.

Built as a successor to `dctl`, a Zsh plugin that used tmux panes for parallelism.

## Features

- **Auto-discovery** — scans a directory tree for `docker-compose.yml` / `compose.yml` files
- **Parallel execution** — runs compose commands across projects concurrently (configurable, default 4)
- **Interactive TUI** — real-time project status table + scrollable per-project log viewer (ratatui)
- **Stale container detection** — `dcc check` compares running container image digests against local images
- **Dependency analysis** — `dcc deps` shows intra-project service dependencies and cross-project shared networks/volumes
- **Glob filtering** — `--include 'web-*' --exclude 'web-admin'` on any command
- **Shell completions** — bash, zsh, fish, elvish, powershell via `clap_complete`
- **Graceful fallback** — sequential text output when piped or `--sequential`

## Installation

### From Gitea Cargo Registry

One-time setup — add the registry to `~/.cargo/config.toml`:

```toml
[registries.gitea]
index = "sparse+https://git.example.org/api/packages/stonefish/cargo/"
```

Then install:

```bash
cargo install --registry gitea dcc
```

To update to the latest version:

```bash
cargo install --registry gitea dcc --force
```

### From Source

```bash
cargo install --path .
```

Or build manually:

```bash
cargo build --release
# binary at target/release/dcc
```

## Quick Start

```bash
# Point dcc at your compose projects directory
export DOCKER_DATA_PATH=/path/to/projects

# Scan and create config
dcc config init

# List discovered projects
dcc list

# Pull images for all projects (launches TUI)
dcc pull

# Pull only matching projects
dcc pull --include 'ai-*'

# Start everything
dcc up

# Check for stale containers (running on old images)
dcc check

# Show project dependencies
dcc deps
```

## Commands

| Command | Description |
|---------|-------------|
| `dcc config init` | Scan for compose files and create config |
| `dcc config update` | Rescan, add new projects, remove missing ones |
| `dcc config show` | Print current config as JSON |
| `dcc list` (alias: `ls`) | List all projects with status |
| `dcc pull` | Pull images |
| `dcc up` (alias: `start`) | Start/update projects (`up -d`) |
| `dcc rebuild` | Rebuild and start (`up -d --build`) |
| `dcc stop` | Stop projects |
| `dcc down` | Stop and remove projects |
| `dcc restart` | Restart projects |
| `dcc rm` | Remove stopped containers |
| `dcc rmi` | Remove images (`down --rmi local`) |
| `dcc check` | Detect stale containers |
| `dcc deps` | Show service and cross-project dependencies |
| `dcc completions <shell>` | Generate shell completions |

## Common Flags

All action commands (`pull`, `up`, `stop`, etc.) accept:

| Flag | Description |
|------|-------------|
| `-i, --include <glob>` | Include only matching projects (repeatable) |
| `-e, --exclude <glob>` | Exclude matching projects (repeatable) |
| `--dry-run` | Show what would run without executing |
| `--sequential` | Run sequentially, no TUI |
| `-q, --quiet` | Suppress non-essential output |

Global flags:

| Flag | Description |
|------|-------------|
| `-b, --base-path <path>` | Base path for projects (overrides `$DOCKER_DATA_PATH`) |
| `-c, --config <path>` | Path to config file |
| `--context <name>` | Docker context to target (overrides `$DOCKER_CONTEXT`) |
| `--json` | Emit machine-readable JSON instead of human-readable output |

## TUI Keybindings

| Key | Action |
|-----|--------|
| `j` / `↓` | Move selection down |
| `k` / `↑` | Move selection up |
| `g` / `Home` | Jump to first project |
| `G` / `End` | Jump to last project |
| `Tab` | Jump to next running project |
| `Enter` | Toggle log viewer focus |
| `q` / `Ctrl-C` | Quit |

## Base Path Resolution

`dcc` resolves the project root in this order:

1. `--base-path` CLI flag
2. `DOCKER_DATA_PATH` environment variable
3. Current working directory

## Config File

`dcc config init` creates `.dcc-config.json` in the base path. It also reads legacy `.dctl-config.json` files for backward compatibility.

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

Project keys are derived from directory paths with `/` replaced by `-` (e.g., `ai/ollama` becomes `ai-ollama`).

## Shell Completions

```bash
# Bash
dcc completions bash > ~/.local/share/bash-completion/completions/dcc

# Zsh
dcc completions zsh > ~/.zfunc/_dcc

# Fish
dcc completions fish > ~/.config/fish/completions/dcc.fish
```

## Development

```bash
cargo build          # debug build
cargo test           # run all tests
cargo clippy         # lint
cargo check          # fast compile check
```

## CI/CD

CI runs on every push and PR to `master`. PRs are auto-merged after tests pass and the source branch is deleted.

To close issues automatically, include a keyword in the PR description or commit message:

```text
Closes #42
Fixes #17
```

To publish a release, bump the version in `Cargo.toml`, commit, tag, and push:

```bash
git tag v0.2.0
git push --tags
```

The tag triggers the test suite followed by `cargo publish` to the Gitea registry.

## License

MIT
