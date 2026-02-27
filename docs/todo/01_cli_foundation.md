# Phase 1 — CLI Foundation

## Goal

Scaffold the Rust project with clap CLI, basic subcommand structure, and shell completion
generation. No Docker interaction yet — just the skeleton.

## Task 1: Project Scaffolding

```bash
cargo init docker-compose-controller
```

### Cargo.toml dependencies:

```toml
[package]
name = "dcc"
version = "0.1.0"
edition = "2024"

[dependencies]
clap = { version = "4", features = ["derive"] }
clap_complete = "4"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1", features = ["full"] }
anyhow = "1"
```

ratatui, crossterm, bollard added in later phases.

## Task 2: CLI Definition

Using clap derive macros:

```rust
// src/cli.rs
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "dcc", about = "Docker Compose Controller")]
pub struct Cli {
    /// Path to config file (default: .dcc-config.json in base path)
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Base path for compose projects
    #[arg(short, long)]
    pub base_path: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Initialize or manage configuration
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// List all projects
    #[command(alias = "ls")]
    List,

    /// Pull images for projects
    Pull(ProjectFilter),

    /// Check for image updates
    Check(ProjectFilter),

    /// Start/update projects (docker compose up -d)
    #[command(alias = "start")]
    Up(ProjectFilter),

    /// Rebuild and start projects (docker compose up -d --build)
    Rebuild(ProjectFilter),

    /// Stop projects
    Stop(ProjectFilter),

    /// Stop and remove projects
    Down(ProjectFilter),

    /// Restart projects
    Restart(ProjectFilter),

    /// Remove stopped containers
    Rm(ProjectFilter),

    /// Remove images
    Rmi(ProjectFilter),

    /// Show dependency status
    Deps,

    /// Generate shell completions
    Completions {
        /// Shell to generate for
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Scan for compose files and create config
    Init,
    /// Rescan and add new projects (preserving excludes)
    Update,
    /// Show current config
    Show,
}

#[derive(clap::Args, Clone)]
pub struct ProjectFilter {
    /// Include only projects matching these glob patterns
    #[arg(short, long)]
    pub include: Vec<String>,

    /// Exclude projects matching these glob patterns
    #[arg(short, long)]
    pub exclude: Vec<String>,

    /// Show what would be done without executing
    #[arg(long)]
    pub dry_run: bool,

    /// Suppress non-essential output
    #[arg(short, long)]
    pub quiet: bool,

    /// Run sequentially (no parallel execution / no TUI)
    #[arg(long)]
    pub sequential: bool,
}
```

## Task 3: Shell Completion Generation

```rust
// src/completions.rs
use clap::CommandFactory;
use clap_complete::generate;
use std::io;

pub fn generate_completions(shell: clap_complete::Shell) {
    let mut cmd = crate::cli::Cli::command();
    generate(shell, &mut cmd, "dcc", &mut io::stdout());
}
```

Usage: `dcc completions fish > ~/.config/fish/completions/dcc.fish`

This gives us completions for bash, zsh, fish, elvish, and powershell from a single
source of truth. No more maintaining separate completion scripts per shell.

## Task 4: Main Entry Point

```rust
// src/main.rs
mod cli;
mod completions;

use clap::Parser;
use cli::{Cli, Command};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Completions { shell } => {
            completions::generate_completions(shell);
        }
        Command::Config { action } => {
            todo!("Phase 2")
        }
        Command::List => {
            todo!("Phase 2")
        }
        _ => {
            todo!("Phase 3+")
        }
    }

    Ok(())
}
```

## Task 5: Backward Compatibility Note

The existing `dctl` uses `.dctl-config.json` with this structure:

```json
{
  "base_path": "/mnt/sata/docker/ai",
  "last_scan": "2024-01-15T10:30:00Z",
  "version": "2.0.0",
  "projects": {
    "project-name": {
      "path": "relative/path",
      "compose_name": "docker-compose.yml",
      "exclude": false
    }
  }
}
```

The new `dcc` should be able to read this format. The new config can extend it
(add fields) but should not break reading existing configs. Consider naming the new
config `.dcc-config.json` but supporting `--config .dctl-config.json` for migration.

## Estimated Scope

- 4 source files (~200 lines total)
- Standard Rust project scaffolding
- No external service interaction
- Should be completable in one agent context window
