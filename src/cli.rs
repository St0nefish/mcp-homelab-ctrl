use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "dcc", about = "Docker Compose Controller", version)]
pub struct Cli {
    /// Path to config file
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Base path for docker compose projects
    #[arg(short, long)]
    pub base_path: Option<PathBuf>,

    /// Docker context to target (equivalent to $DOCKER_CONTEXT)
    #[arg(long, global = true, value_name = "NAME")]
    pub context: Option<String>,

    /// Emit machine-readable JSON instead of human-readable output
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Manage configuration
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// List discovered projects
    #[command(alias = "ls")]
    List(ProjectFilter),
    /// Pull images for projects
    Pull(ProjectFilter),
    /// Check for stale containers
    Check(CheckFilter),
    /// Start projects (docker compose up -d)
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
    /// Remove images for projects
    Rmi(ProjectFilter),
    /// Show project dependencies
    Deps(ProjectFilter),
    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Initialize configuration by scanning for compose files
    Init,
    /// Update configuration (add new, remove missing)
    Update,
    /// Show current configuration
    Show,
}

#[derive(clap::Args, Clone, Default)]
pub struct CheckFilter {
    #[command(flatten)]
    pub filter: ProjectFilter,

    /// Also check the registry for newer images (without pulling)
    #[arg(long)]
    pub registry: bool,
}

#[derive(clap::Args, Clone, Default)]
pub struct ProjectFilter {
    /// Include only projects matching these glob patterns
    #[arg(short, long)]
    pub include: Vec<String>,

    /// Exclude projects matching these glob patterns
    #[arg(short, long)]
    pub exclude: Vec<String>,

    /// Show what would run without executing
    #[arg(long)]
    pub dry_run: bool,

    /// Suppress output
    #[arg(short, long)]
    pub quiet: bool,

    /// Run sequentially, one project at a time (no parallelism, no TUI)
    #[arg(long)]
    pub sequential: bool,

    /// Run in parallel without the TUI (plain-text output)
    #[arg(long, alias = "headless")]
    pub no_tui: bool,

    /// Max concurrent projects in headless/parallel mode (default: 4)
    #[arg(long, value_name = "N")]
    pub concurrency: Option<usize>,

    /// Ignore cross-project dependency ordering
    #[arg(long)]
    pub no_deps: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(args)
    }

    #[test]
    fn test_pull_subcommand() {
        let cli = parse(&["dcc", "pull"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Pull(_))));
    }

    #[test]
    fn test_list_alias_ls() {
        let cli = parse(&["dcc", "ls"]).unwrap();
        assert!(matches!(cli.command, Some(Command::List(_))));
    }

    #[test]
    fn test_up_alias_start() {
        let cli = parse(&["dcc", "start"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Up(_))));
    }

    #[test]
    fn test_json_flag_global_and_defaults_false() {
        // Defaults to false when absent.
        assert!(!parse(&["dcc", "list"]).unwrap().json);
        // Valid after the subcommand (global flag).
        assert!(parse(&["dcc", "up", "--json"]).unwrap().json);
        // Valid before the subcommand too.
        assert!(parse(&["dcc", "--json", "list"]).unwrap().json);
    }

    #[test]
    fn test_config_init() {
        let cli = parse(&["dcc", "config", "init"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Config {
                action: ConfigAction::Init
            })
        ));
    }

    #[test]
    fn test_config_update() {
        let cli = parse(&["dcc", "config", "update"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Config {
                action: ConfigAction::Update
            })
        ));
    }

    #[test]
    fn test_config_show() {
        let cli = parse(&["dcc", "config", "show"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Config {
                action: ConfigAction::Show
            })
        ));
    }

    #[test]
    fn test_completions_subcommand() {
        let cli = parse(&["dcc", "completions", "zsh"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Completions { .. })));
    }

    #[test]
    fn test_global_context_flag() {
        // Defaults to None when absent.
        assert!(parse(&["dcc", "list"]).unwrap().context.is_none());
        // Valid before the subcommand.
        assert_eq!(
            parse(&["dcc", "--context", "node1", "pull"])
                .unwrap()
                .context
                .as_deref(),
            Some("node1")
        );
        // Valid after the subcommand (global flag).
        assert_eq!(
            parse(&["dcc", "up", "--context", "node2"])
                .unwrap()
                .context
                .as_deref(),
            Some("node2")
        );
    }

    #[test]
    fn test_global_base_path_flag() {
        let cli = parse(&["dcc", "--base-path", "/data/docker", "pull"]).unwrap();
        assert_eq!(cli.base_path, Some(PathBuf::from("/data/docker")));
    }

    #[test]
    fn test_global_config_flag() {
        let cli = parse(&["dcc", "--config", "/path/to/config.json", "list"]).unwrap();
        assert_eq!(cli.config, Some(PathBuf::from("/path/to/config.json")));
    }

    #[test]
    fn test_filter_defaults() {
        let cli = parse(&["dcc", "pull"]).unwrap();
        if let Some(Command::Pull(f)) = cli.command {
            assert!(f.include.is_empty());
            assert!(f.exclude.is_empty());
            assert!(!f.dry_run);
            assert!(!f.quiet);
            assert!(!f.sequential);
            assert!(!f.no_tui);
            assert_eq!(f.concurrency, None);
            assert!(!f.no_deps);
        } else {
            panic!("expected Pull");
        }
    }

    #[test]
    fn test_no_tui_flag() {
        let cli = parse(&["dcc", "up", "--no-tui"]).unwrap();
        if let Some(Command::Up(f)) = cli.command {
            assert!(f.no_tui);
        } else {
            panic!("expected Up");
        }
    }

    #[test]
    fn test_headless_alias() {
        let cli = parse(&["dcc", "up", "--headless"]).unwrap();
        if let Some(Command::Up(f)) = cli.command {
            assert!(f.no_tui);
        } else {
            panic!("expected Up");
        }
    }

    #[test]
    fn test_concurrency_flag() {
        let cli = parse(&["dcc", "up", "--concurrency", "8"]).unwrap();
        if let Some(Command::Up(f)) = cli.command {
            assert_eq!(f.concurrency, Some(8));
        } else {
            panic!("expected Up");
        }
    }

    #[test]
    fn test_filter_flags() {
        let cli = parse(&[
            "dcc",
            "pull",
            "--include",
            "web-*",
            "--exclude",
            "web-admin",
            "--dry-run",
            "--quiet",
            "--sequential",
        ])
        .unwrap();
        if let Some(Command::Pull(f)) = cli.command {
            assert_eq!(f.include, vec!["web-*"]);
            assert_eq!(f.exclude, vec!["web-admin"]);
            assert!(f.dry_run);
            assert!(f.quiet);
            assert!(f.sequential);
        } else {
            panic!("expected Pull");
        }
    }

    #[test]
    fn test_multiple_include_exclude() {
        let cli = parse(&["dcc", "stop", "-i", "web-*", "-i", "db-*", "-e", "db-cache"]).unwrap();
        if let Some(Command::Stop(f)) = cli.command {
            assert_eq!(f.include, vec!["web-*", "db-*"]);
            assert_eq!(f.exclude, vec!["db-cache"]);
        } else {
            panic!("expected Stop");
        }
    }

    #[test]
    fn test_all_execution_subcommands_parse() {
        for cmd in &[
            "pull", "check", "up", "rebuild", "stop", "down", "restart", "rm", "rmi",
        ] {
            assert!(parse(&["dcc", cmd]).is_ok(), "failed to parse: {}", cmd);
        }
    }

    #[test]
    fn test_deps_subcommand() {
        let cli = parse(&["dcc", "deps"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Deps(_))));
    }

    #[test]
    fn test_no_deps_flag() {
        let cli = parse(&["dcc", "up", "--no-deps"]).unwrap();
        if let Some(Command::Up(f)) = cli.command {
            assert!(f.no_deps);
        } else {
            panic!("expected Up");
        }
    }

    #[test]
    fn test_no_deps_default_false() {
        let cli = parse(&["dcc", "up"]).unwrap();
        if let Some(Command::Up(f)) = cli.command {
            assert!(!f.no_deps);
        } else {
            panic!("expected Up");
        }
    }

    #[test]
    fn test_no_deps_with_other_flags() {
        let cli = parse(&["dcc", "up", "--no-deps", "--sequential", "--quiet"]).unwrap();
        if let Some(Command::Up(f)) = cli.command {
            assert!(f.no_deps);
            assert!(f.sequential);
            assert!(f.quiet);
        } else {
            panic!("expected Up");
        }
    }

    #[test]
    fn test_no_deps_on_all_action_subcommands() {
        // --no-deps should be accepted on all action subcommands
        for cmd in &[
            "pull", "up", "rebuild", "stop", "down", "restart", "rm", "rmi",
        ] {
            let result = parse(&["dcc", cmd, "--no-deps"]);
            assert!(result.is_ok(), "--no-deps should be valid for {}", cmd);
        }
    }

    #[test]
    fn test_check_registry_flag() {
        let cli = parse(&["dcc", "check", "--registry"]).unwrap();
        if let Some(Command::Check(f)) = cli.command {
            assert!(f.registry);
        } else {
            panic!("expected Check");
        }
    }

    #[test]
    fn test_check_registry_default_false() {
        let cli = parse(&["dcc", "check"]).unwrap();
        if let Some(Command::Check(f)) = cli.command {
            assert!(!f.registry);
        } else {
            panic!("expected Check");
        }
    }

    #[test]
    fn test_check_registry_with_filters() {
        let cli = parse(&[
            "dcc",
            "check",
            "--registry",
            "--include",
            "web-*",
            "--quiet",
        ])
        .unwrap();
        if let Some(Command::Check(f)) = cli.command {
            assert!(f.registry);
            assert_eq!(f.filter.include, vec!["web-*"]);
            assert!(f.filter.quiet);
        } else {
            panic!("expected Check");
        }
    }

    #[test]
    fn test_unknown_subcommand_errors() {
        assert!(parse(&["dcc", "nonexistent"]).is_err());
    }

    #[test]
    fn test_no_subcommand_returns_none() {
        let cli = parse(&["dcc"]).unwrap();
        assert!(cli.command.is_none());
    }
}
