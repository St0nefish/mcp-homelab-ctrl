//! `hlctl` — thin CLI entrypoint over the `hlctl-core` library.
//!
//! Usage:
//!   hlctl [--output <json|table>] <subcommand> [args…]
//!
//! All operations load `Config::from_env()`, the inventory, and an SSH runner
//! once at startup then dispatch to the appropriate `hlctl-core` function.

use anyhow::{Context, Result, anyhow};
use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use serde::Serialize;

use hlctl_core::changelog::{
    ChangelogAddParams, ChangelogFilter, changelog_add, changelog_list, changelog_show,
    changelog_validate,
};
use hlctl_core::compose_read::{ComposeTarget, compose_read};
use hlctl_core::config::Config;
use hlctl_core::discovery;
use hlctl_core::git::GitRepo;
use hlctl_core::gitea::HttpGiteaClient;
use hlctl_core::inventory::Inventory;
use hlctl_core::logs::logs;
use hlctl_core::ssh::SystemSshRunner;

// ---------------------------------------------------------------------------
// Output format
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum OutputFormat {
    #[default]
    Table,
    Json,
}

// ---------------------------------------------------------------------------
// Top-level CLI
// ---------------------------------------------------------------------------

#[derive(Debug, Parser)]
#[command(name = "hlctl", about = "Homelab control-plane CLI", version)]
struct Cli {
    /// Output format: table (default) or json.
    #[arg(long, short = 'o', global = true, value_enum, default_value = "table")]
    output: OutputFormat,

    #[command(subcommand)]
    command: Cmd,
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
enum Cmd {
    /// List nodes from inventory.
    Nodes {
        /// Filter to a single node by name.
        #[arg(long)]
        node: Option<String>,
        /// Exclude disabled nodes.
        #[arg(long)]
        enabled_only: bool,
    },

    /// Discover where a service runs.
    Which {
        /// Service name to look up.
        service: String,
        /// Limit search to a single node.
        #[arg(long)]
        node: Option<String>,
    },

    /// Query container status across nodes.
    Status {
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Filter containers whose name contains this substring.
        #[arg(long = "match")]
        match_name: Option<String>,
        /// Include stopped containers (passes -a to docker ps).
        #[arg(long)]
        all: bool,
    },

    /// Tail a service's container logs.
    Logs {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Number of log lines to fetch (default 200, capped at LOG_TAIL_MAX).
        #[arg(long, default_value = "200")]
        tail: u32,
        /// Only show logs since this duration/timestamp (passed to docker logs --since).
        #[arg(long)]
        since: Option<String>,
    },

    /// Read a service's compose file (or a portion of it).
    #[command(name = "compose-read")]
    ComposeRead {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,

        // ── target flags (at most one may be given) ──────────────────────────
        /// Extract `services.<name>` block.
        #[arg(long = "service-block", group = "target")]
        service_block: Option<String>,
        /// Extract `networks.<name>` block.
        #[arg(long, group = "target")]
        network: Option<String>,
        /// Extract `volumes.<name>` block.
        #[arg(long, group = "target")]
        volume: Option<String>,
        /// Extract any top-level YAML key block.
        #[arg(long, group = "target")]
        block: Option<String>,
        /// Extract line range A-B (inclusive, 1-indexed). Format: "A-B".
        #[arg(long, group = "target")]
        lines: Option<String>,
    },

    /// Changelog operations.
    Changelog {
        #[command(subcommand)]
        subcommand: ChangelogCmd,
    },
}

#[derive(Debug, Subcommand)]
enum ChangelogCmd {
    /// List changelog entries (newest first).
    List {
        /// Only entries for this node.
        #[arg(long)]
        node: Option<String>,
        /// Only entries with this tag.
        #[arg(long)]
        tag: Option<String>,
        /// Only entries referencing this issue number.
        #[arg(long)]
        issue: Option<u64>,
        /// Only entries with date >= YYYY-MM-DD.
        #[arg(long)]
        since: Option<String>,
        /// Only entries whose summary contains this substring.
        #[arg(long = "match")]
        match_text: Option<String>,
        /// Cap results to at most N entries.
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Show the raw content of a single changelog entry.
    Show {
        /// Slug (stem) or substring to look up.
        slug_or_substr: String,
    },

    /// Validate all entries in changes/.
    Validate,

    /// Write and land a new changelog entry via Gitea PR.
    #[command(group = ArgGroup::new("body_src").multiple(false))]
    Add {
        /// One-line summary.
        #[arg(long)]
        summary: String,
        /// Node(s) affected (repeatable).
        #[arg(long)]
        node: Vec<String>,
        /// Tag(s) (repeatable).
        #[arg(long)]
        tag: Vec<String>,
        /// Issue number(s) (repeatable).
        #[arg(long)]
        issue: Vec<u64>,
        /// Markdown body text (mutually exclusive with --body-file).
        #[arg(long, group = "body_src")]
        body: Option<String>,
        /// Path to a markdown body file (mutually exclusive with --body).
        #[arg(long, group = "body_src")]
        body_file: Option<String>,
        /// Override entry date (YYYY-MM-DD; defaults to today).
        #[arg(long)]
        date: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let out = cli.output;

    let cfg = Config::from_env().context("failed to load configuration from environment")?;
    let inv = Inventory::load(&cfg.inventory_path()).context("failed to load node inventory")?;
    let runner = SystemSshRunner::new(cfg.ssh_opts());

    match cli.command {
        Cmd::Nodes { node, enabled_only } => {
            let mut result = inv.as_nodes_result(enabled_only);
            if let Some(ref name) = node {
                result.nodes.retain(|n| &n.name == name);
            }
            emit(out, &result);
        }

        Cmd::Which { service, node } => {
            let result = discovery::which(&runner, &inv, &cfg, &service, node.as_deref()).await?;
            emit(out, &result);
        }

        Cmd::Status {
            node,
            match_name,
            all,
        } => {
            let result = discovery::status(
                &runner,
                &inv,
                &cfg,
                node.as_deref(),
                match_name.as_deref(),
                all,
            )
            .await;
            emit(out, &result);
        }

        Cmd::Logs {
            service,
            node,
            tail,
            since,
        } => {
            let result = logs(
                &runner,
                &inv,
                &cfg,
                &service,
                node.as_deref(),
                tail,
                since.as_deref(),
            )
            .await?;
            // Print log lines raw regardless of output format.
            for line in &result.lines {
                println!("{line}");
            }
        }

        Cmd::ComposeRead {
            service,
            node,
            service_block,
            network,
            volume,
            block,
            lines,
        } => {
            let target = build_compose_target(service_block, network, volume, block, lines)?;
            let result =
                compose_read(&runner, &inv, &cfg, &service, node.as_deref(), target).await?;
            emit(out, &result);
        }

        Cmd::Changelog { subcommand } => match subcommand {
            ChangelogCmd::List {
                node,
                tag,
                issue,
                since,
                match_text,
                limit,
            } => {
                let filter = ChangelogFilter {
                    node,
                    tag,
                    issue,
                    since,
                    match_text,
                    limit,
                };
                let result = changelog_list(&cfg, &filter)?;
                emit(out, &result);
            }

            ChangelogCmd::Show { slug_or_substr } => {
                let content = changelog_show(&cfg, &slug_or_substr)?;
                match out {
                    OutputFormat::Json => {
                        let wrapped = serde_json::json!({ "content": content });
                        println!("{}", serde_json::to_string_pretty(&wrapped)?);
                    }
                    OutputFormat::Table => {
                        print!("{content}");
                    }
                }
            }

            ChangelogCmd::Validate => {
                let report = changelog_validate(&cfg, &inv)?;
                eprintln!("Checked {} entries.", report.checked);
                if report.errors.is_empty() {
                    println!("OK — all entries valid.");
                } else {
                    eprintln!("{} error(s):", report.errors.len());
                    for e in &report.errors {
                        eprintln!("  {e}");
                    }
                    std::process::exit(1);
                }
            }

            ChangelogCmd::Add {
                summary,
                node,
                tag,
                issue,
                body,
                body_file,
                date,
            } => {
                // Require Gitea config before doing any work.
                let gitea_cfg = cfg.require_gitea().map_err(|e| {
                    anyhow!(
                        "{e}\n\nChangelog `add` requires GITEA_URL, GITEA_OWNER, GITEA_REPO, \
                         and GITEA_TOKEN to be set in the environment."
                    )
                })?;

                let body_text = match (body, body_file) {
                    (Some(b), _) => Some(b),
                    (_, Some(path)) => {
                        let text = std::fs::read_to_string(&path)
                            .with_context(|| format!("failed to read body file: {path}"))?;
                        Some(text)
                    }
                    _ => None,
                };

                let git = GitRepo::new(&cfg.data_root);
                let gitea_client = HttpGiteaClient::new(gitea_cfg.clone())
                    .map_err(|e| anyhow!("failed to build Gitea client: {e}"))?;

                let params = ChangelogAddParams {
                    summary,
                    nodes: node,
                    tags: tag,
                    issues: issue,
                    body: body_text,
                    date,
                };

                let result = changelog_add(&cfg, &inv, &git, &gitea_client, params).await?;
                emit(out, &result);
            }
        },
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Compose target parsing
// ---------------------------------------------------------------------------

fn build_compose_target(
    service_block: Option<String>,
    network: Option<String>,
    volume: Option<String>,
    block: Option<String>,
    lines: Option<String>,
) -> Result<ComposeTarget> {
    if let Some(name) = service_block {
        return Ok(ComposeTarget::ServiceBlock(name));
    }
    if let Some(name) = network {
        return Ok(ComposeTarget::Network(name));
    }
    if let Some(name) = volume {
        return Ok(ComposeTarget::Volume(name));
    }
    if let Some(name) = block {
        return Ok(ComposeTarget::Block(name));
    }
    if let Some(range) = lines {
        let (a, b) = parse_line_range(&range)?;
        return Ok(ComposeTarget::Lines(a, b));
    }
    Ok(ComposeTarget::Whole)
}

fn parse_line_range(s: &str) -> Result<(u32, u32)> {
    let parts: Vec<&str> = s.splitn(2, '-').collect();
    if parts.len() != 2 {
        return Err(anyhow!(
            "--lines must be in the format A-B (e.g. 1-20); got: {s:?}"
        ));
    }
    let a: u32 = parts[0]
        .parse()
        .with_context(|| format!("invalid line number {}: {s:?}", parts[0]))?;
    let b: u32 = parts[1]
        .parse()
        .with_context(|| format!("invalid line number {}: {s:?}", parts[1]))?;
    Ok((a, b))
}

// ---------------------------------------------------------------------------
// Output helper
// ---------------------------------------------------------------------------

fn emit<T: Serialize>(out: OutputFormat, value: &T) {
    match out {
        OutputFormat::Json => match serde_json::to_string_pretty(value) {
            Ok(s) => println!("{s}"),
            Err(e) => eprintln!("JSON serialization error: {e}"),
        },
        OutputFormat::Table => print_table(value),
    }
}

/// Dispatch to a per-type table renderer using the erased JSON representation.
///
/// We downcast via JSON so we don't need trait objects or generics across
/// incompatible concrete types.
fn print_table<T: Serialize>(value: &T) {
    // Render to JSON value first, then dispatch on shape.
    let v = match serde_json::to_value(value) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("render error: {e}");
            return;
        }
    };
    print_table_value(&v);
}

fn print_table_value(v: &serde_json::Value) {
    // nodes result
    if let Some(nodes) = v.get("nodes").and_then(|n| n.as_array()) {
        // Could be NodesResult or StatusResult — distinguish by first element shape.
        if let Some(first) = nodes.first() {
            if first.get("ssh_host").is_some() {
                // NodesResult
                for n in nodes {
                    let name = str_field(n, "name");
                    let host = str_field(n, "ssh_host");
                    let enabled = n.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                    let roles: Vec<&str> = n
                        .get("roles")
                        .and_then(|r| r.as_array())
                        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                        .unwrap_or_default();
                    let roles_str = if roles.is_empty() {
                        "—".to_string()
                    } else {
                        roles.join(", ")
                    };
                    let flag = if enabled { "" } else { " [disabled]" };
                    println!("{name:<20} {host:<30} {roles_str}{flag}");
                }
                return;
            }
            if first.get("reachable").is_some() {
                // StatusResult
                for ns in nodes {
                    let node = str_field(ns, "node");
                    let reachable = ns
                        .get("reachable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if reachable {
                        let containers = ns
                            .get("containers")
                            .and_then(|c| c.as_array())
                            .map(|a| a.as_slice())
                            .unwrap_or(&[]);
                        if containers.is_empty() {
                            println!("{node}: (no containers)");
                        }
                        for c in containers {
                            let name = str_field(c, "name");
                            let state = str_field(c, "state");
                            let status = str_field(c, "status");
                            println!("{node}  {name:<30} {state:<12} {status}");
                        }
                    } else {
                        let err = str_field(ns, "error");
                        println!("{node}: UNREACHABLE — {err}");
                    }
                }
                return;
            }
        }
    }

    // WhichResult
    if let (Some(query), Some(matches)) = (
        v.get("query").and_then(|q| q.as_str()),
        v.get("matches").and_then(|m| m.as_array()),
    ) {
        println!("query: {query}");
        for m in matches {
            let service = str_field(m, "service");
            let node = str_field(m, "node");
            let container = str_field(m, "container");
            let state = str_field(m, "state");
            let status = str_field(m, "status");
            println!("  {node}/{service}  container={container}  {state}  {status}");
        }
        return;
    }

    // ChangelogListResult
    if let Some(entries) = v.get("entries").and_then(|e| e.as_array()) {
        for e in entries {
            let date = str_field(e, "date");
            let summary = str_field(e, "summary");
            let nodes: Vec<&str> = e
                .get("nodes")
                .and_then(|n| n.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            let tags: Vec<&str> = e
                .get("tags")
                .and_then(|t| t.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            let meta = [nodes.join(", "), tags.join(", ")]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("  ");
            if meta.is_empty() {
                println!("{date} — {summary}");
            } else {
                println!("{date} — {summary}  [{meta}]");
            }
        }
        return;
    }

    // ChangelogAddResult
    if let Some(file) = v.get("file").and_then(|f| f.as_str()) {
        let landed = v.get("landed").and_then(|l| l.as_bool()).unwrap_or(false);
        let pr = v.get("pr_number").and_then(|p| p.as_u64());
        let url = v.get("url").and_then(|u| u.as_str()).unwrap_or("");
        if landed {
            println!("Landed: {file}");
            if let Some(n) = pr {
                println!("PR #{n}: {url}");
            }
        } else {
            println!("Written: {file} (not landed)");
        }
        return;
    }

    // ComposeReadResult
    if let Some(content) = v.get("content").and_then(|c| c.as_str()) {
        let service = str_field(v, "service");
        let node = str_field(v, "node");
        let target = v.get("target").and_then(|t| t.as_str()).unwrap_or("whole");
        println!("# {service} @ {node} [{target}]");
        print!("{content}");
        return;
    }

    // Fallback: pretty-print JSON
    if let Ok(s) = serde_json::to_string_pretty(v) {
        println!("{s}");
    }
}

fn str_field<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v.get(key).and_then(|f| f.as_str()).unwrap_or("")
}
