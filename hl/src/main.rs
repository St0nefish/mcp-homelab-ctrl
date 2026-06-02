use anyhow::Context;
use clap::{Parser, Subcommand};
use hl_core::{
    Config, CoreError,
    changelog::{self, AddEntry, ListFilters},
    exec::SshExecutor,
    model::ComposeReadResponse,
    ops,
    ops::compose_read::ComposeTarget,
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "hl", about = "homelab-ctl CLI", version)]
struct Cli {
    /// Override the inventory file path (default: $HL_INVENTORY or ~/Workspace/homelab-admin/inventory/nodes.yaml)
    #[arg(long, global = true, env = "HL_INVENTORY")]
    inventory: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List nodes from inventory (no SSH required)
    Nodes {
        /// Filter to a single node by name
        #[arg(long)]
        node: Option<String>,
        /// Show only enabled nodes
        #[arg(long)]
        enabled_only: bool,
    },

    /// Locate a service across nodes
    Which {
        /// Service name or substring
        service: String,
        /// Restrict to a specific node
        #[arg(long)]
        node: Option<String>,
    },

    /// Multi-node container listing
    Status {
        /// Restrict to a specific node
        #[arg(long)]
        node: Option<String>,
        /// Filter containers by name substring
        #[arg(long)]
        r#match: Option<String>,
        /// Include stopped containers
        #[arg(long)]
        all: bool,
    },

    /// Tail container logs for a service
    Logs {
        /// Service name
        service: String,
        /// Restrict to a specific node
        #[arg(long)]
        node: Option<String>,
        /// Number of tail lines (default 200, hard-capped)
        #[arg(long)]
        tail: Option<u32>,
        /// Show logs since duration (e.g. 10m, 2h)
        #[arg(long)]
        since: Option<String>,
    },

    /// Read a compose file from a node
    ComposeRead {
        /// Service name (used to derive compose path)
        service: String,
        /// Restrict to a specific node
        #[arg(long)]
        node: Option<String>,
        /// Explicit compose file path (overrides service-derived path)
        #[arg(long)]
        path: Option<String>,
        /// Extract a named service block under `services:`
        #[arg(long = "service-block")]
        service_block: Option<String>,
        /// Extract a named network block under `networks:`
        #[arg(long)]
        network: Option<String>,
        /// Extract a named volume block under `volumes:`
        #[arg(long)]
        volume: Option<String>,
        /// Extract any top-level key block (e.g. `services`, `networks`, `x-*`)
        #[arg(long)]
        block: Option<String>,
        /// Extract a raw line range, e.g. `"40-60"` (1-indexed, inclusive)
        #[arg(long)]
        lines: Option<String>,
    },

    /// Changelog operations
    Changelog {
        #[command(subcommand)]
        action: ChangelogAction,
    },
}

#[derive(Subcommand)]
enum ChangelogAction {
    /// List changelog entries
    List {
        #[arg(long)]
        node: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        issue: Option<u64>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        r#match: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Show a changelog entry
    Show {
        /// File path or entry id
        file: String,
    },
    /// Add a changelog entry
    Add {
        /// One-line entry summary (required)
        #[arg(long)]
        summary: String,
        /// Affected node (repeatable; validated against inventory)
        #[arg(long = "node")]
        nodes: Vec<String>,
        /// Tag (repeatable)
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Issue number (repeatable)
        #[arg(long = "issue")]
        issues: Vec<u64>,
        /// Markdown body — makes it a detailed entry (H1 defaults to the summary)
        #[arg(long)]
        body: Option<String>,
        /// Entry date YYYY-MM-DD (default: today)
        #[arg(long)]
        date: Option<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("hl=info".parse().unwrap()),
        )
        .init();

    let cli = Cli::parse();

    let mut cfg = Config::from_env();
    if let Some(inv) = cli.inventory {
        cfg.inventory_path = inv;
    }

    match cli.command {
        Commands::Nodes { node, enabled_only } => {
            let resp = hl_core::nodes(&cfg, node.as_deref(), enabled_only)
                .await
                .context("nodes failed")?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }

        Commands::Which { service, node } => {
            let exec = SshExecutor;
            let result = ops::which::which(&exec, &cfg, &service, node.as_deref()).await;
            handle_result(result)?;
        }

        Commands::Status { node, r#match, all } => {
            let exec = SshExecutor;
            let result =
                ops::status::status(&exec, &cfg, node.as_deref(), r#match.as_deref(), all).await;
            handle_result(result)?;
        }

        Commands::Logs {
            service,
            node,
            tail,
            since,
        } => {
            let exec = SshExecutor;
            let result = ops::logs::logs(
                &exec,
                &cfg,
                &service,
                node.as_deref(),
                tail,
                since.as_deref(),
            )
            .await;
            handle_result(result)?;
        }

        Commands::ComposeRead {
            service,
            node,
            path,
            service_block,
            network,
            volume,
            block,
            lines,
        } => {
            // At most one target selector may be specified.
            let selector_count = [
                service_block.is_some(),
                network.is_some(),
                volume.is_some(),
                block.is_some(),
                lines.is_some(),
            ]
            .iter()
            .filter(|&&x| x)
            .count();
            if selector_count > 1 {
                let result: hl_core::Result<ComposeReadResponse> = Err(CoreError::Schema(
                    "at most one of --service-block/--network/--volume/--block/--lines".into(),
                ));
                handle_result(result)?;
                return Ok(());
            }
            let target: Option<ComposeTarget<'_>> = service_block
                .as_deref()
                .map(ComposeTarget::ServiceBlock)
                .or_else(|| network.as_deref().map(ComposeTarget::Network))
                .or_else(|| volume.as_deref().map(ComposeTarget::Volume))
                .or_else(|| block.as_deref().map(ComposeTarget::Block))
                .or_else(|| lines.as_deref().map(ComposeTarget::Lines));
            let exec = SshExecutor;
            let result = ops::compose_read::compose_read(
                &exec,
                &cfg,
                &service,
                node.as_deref(),
                path.as_deref(),
                target,
            )
            .await;
            handle_result(result)?;
        }

        Commands::Changelog { action } => match action {
            ChangelogAction::List {
                node,
                tag,
                issue,
                since,
                r#match,
                limit,
            } => {
                let filters = ListFilters {
                    node: node.as_deref(),
                    tag: tag.as_deref(),
                    issue,
                    since: since.as_deref(),
                    match_text: r#match.as_deref(),
                    limit,
                };
                let result = changelog::list(&cfg, filters).await;
                handle_result(result)?;
            }
            ChangelogAction::Show { file } => {
                let result = changelog::show(&cfg, &file).await;
                handle_result(result)?;
            }
            ChangelogAction::Add {
                summary,
                nodes,
                tags,
                issues,
                body,
                date,
            } => {
                let entry = AddEntry {
                    summary: &summary,
                    nodes: &nodes,
                    tags: &tags,
                    issues: &issues,
                    body: body.as_deref(),
                    date: date.as_deref(),
                };
                let result = changelog::add(&cfg, entry).await;
                handle_result(result)?;
            }
        },
    }

    Ok(())
}

/// Print a `Result<T>` as pretty JSON on success, or emit a structured error
/// to stderr and exit non-zero.
fn handle_result<T: serde::Serialize>(result: hl_core::Result<T>) -> anyhow::Result<()> {
    match result {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Err(CoreError::NotImplemented(name)) => {
            let msg = serde_json::json!({
                "error": "not_implemented",
                "message": format!("'{name}' is not yet implemented (Phase 2)")
            });
            eprintln!("{}", serde_json::to_string_pretty(&msg)?);
            std::process::exit(1);
        }
        Err(CoreError::NotFound(s)) => {
            let msg = serde_json::json!({ "error": "not_found", "message": s });
            eprintln!("{}", serde_json::to_string_pretty(&msg)?);
            std::process::exit(1);
        }
        Err(CoreError::Ambiguous { candidates }) => {
            let msg = serde_json::json!({
                "error": "ambiguous",
                "message": format!("ambiguous match — candidates: {}", candidates.join(", ")),
                "candidates": candidates
            });
            eprintln!("{}", serde_json::to_string_pretty(&msg)?);
            std::process::exit(1);
        }
        Err(CoreError::Unreachable { node }) => {
            let msg = serde_json::json!({ "error": "unreachable", "message": format!("node unreachable: {node}") });
            eprintln!("{}", serde_json::to_string_pretty(&msg)?);
            std::process::exit(1);
        }
        Err(CoreError::Schema(s)) => {
            let msg = serde_json::json!({ "error": "schema", "message": s });
            eprintln!("{}", serde_json::to_string_pretty(&msg)?);
            std::process::exit(1);
        }
        Err(CoreError::UnknownNode(s)) => {
            let msg = serde_json::json!({ "error": "unknown_node", "message": s });
            eprintln!("{}", serde_json::to_string_pretty(&msg)?);
            std::process::exit(1);
        }
        Err(e) => {
            // Io, Yaml, Json, Ssh, SshConnect → internal_error
            let msg = serde_json::json!({
                "error": "internal_error",
                "message": e.to_string()
            });
            eprintln!("{}", serde_json::to_string_pretty(&msg)?);
            std::process::exit(1);
        }
    }
}
