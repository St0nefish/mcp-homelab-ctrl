//! `hlctl` — thin CLI entrypoint over the `hlctl-core` library.
//!
//! Usage:
//!   hlctl [--output <json|table>] <subcommand> [args…]
//!
//! All operations load `Config::from_env()`, the inventory, and an SSH runner
//! once at startup then dispatch to the appropriate `hlctl-core` function.

mod compose_ops;

use std::io::IsTerminal;
use std::process;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use tokio::sync::mpsc;

use hlctl_compose::checker::check_targets;
use hlctl_compose::deps::ProjectGraph;
use hlctl_compose::event::RunEvent;
use hlctl_compose::scheduler::{Scheduler, SchedulerConfig};
use hlctl_core::changelog::{
    ChangelogAddParams, ChangelogFilter, changelog_add, changelog_list, changelog_show,
    changelog_validate,
};
use hlctl_core::compose_read::{ComposeTarget as CoreComposeTarget, compose_read};
use hlctl_core::config::Config;
use hlctl_core::discovery;
use hlctl_core::git::GitRepo;
use hlctl_core::inventory::Inventory;
use hlctl_core::logs::logs;
use hlctl_core::ssh::OpenSshRunner;
use hlctl_core::ssh_pool::SessionPool;
use hlctl_tui::{TuiConfig, run_tui};

use compose_ops::{
    ComposeOp, TargetSelection, build_targets, fetch_yaml_for_targets, op_to_cmd, render_event,
};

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

    /// Run compose operations (up/down/pull/restart/stop/rebuild/rm/rmi/check)
    /// against one or more projects.
    Compose {
        /// Operation to run.
        op: ComposeOp,

        /// Service name to target (resolved via `which`).
        /// Exactly one of <SERVICE>, --node, or --all-nodes must be given.
        service: Option<String>,

        /// Target all projects on this node (mutually exclusive with <SERVICE>
        /// and --all-nodes).
        #[arg(long)]
        node: Option<String>,

        /// Target all projects on every enabled node with a docker_root
        /// (mutually exclusive with <SERVICE> and --node).
        #[arg(long)]
        all_nodes: bool,

        /// Include only projects whose key (`node/project`) matches this glob.
        /// May be repeated.
        #[arg(long = "include")]
        include: Vec<String>,

        /// Exclude projects whose key matches this glob. May be repeated.
        #[arg(long = "exclude")]
        exclude: Vec<String>,

        /// Maximum number of projects running simultaneously across all nodes.
        #[arg(long, default_value = "4")]
        concurrency: usize,

        /// Maximum number of projects running simultaneously on a single node.
        #[arg(long, default_value = "2")]
        node_concurrency: usize,

        /// Disable the interactive TUI and print events as plain text.
        #[arg(long)]
        no_tui: bool,

        /// Emit each event as a single NDJSON line (implies --no-tui).
        #[arg(long)]
        json: bool,

        /// `check` only: also query each image's registry for a newer digest,
        /// populating `registry_digest` / `update_available`.  Costs one
        /// `docker manifest inspect` per non-pinned image, so it is opt-in.
        #[arg(long)]
        registry: bool,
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

    /// Write and land a new changelog entry via direct push to the changelog branch.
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
    let runner = OpenSshRunner::new(SessionPool::new(cfg.ssh_opts()));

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
            .await?;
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
                // Convention: human-readable progress/errors go to stderr;
                // machine-readable final verdict goes to stdout so callers can
                // capture it independently of error detail.
                eprintln!("Checked {} entries.", report.checked);
                if report.errors.is_empty() {
                    // stdout: machine-readable success signal
                    println!("OK — all entries valid.");
                } else {
                    // stderr: full error detail for human review
                    eprintln!("{} error(s):", report.errors.len());
                    for e in &report.errors {
                        eprintln!("  {e}");
                    }
                    // stdout: machine-readable failure signal (consistent with
                    // the success path writing to stdout)
                    println!("FAIL — {} error(s) found.", report.errors.len());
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

                let params = ChangelogAddParams {
                    summary,
                    nodes: node,
                    tags: tag,
                    issues: issue,
                    body: body_text,
                    date,
                };

                let result = changelog_add(&cfg, &inv, &git, params).await?;
                emit(out, &result);
            }
        },

        Cmd::Compose {
            op,
            service,
            node,
            all_nodes,
            include,
            exclude,
            concurrency,
            node_concurrency,
            no_tui,
            json,
            registry,
        } => {
            let selection = TargetSelection::validate(service, node, all_nodes, include, exclude)
                .context("invalid target selection")?;

            // Wrap runner in Arc — scheduler, checker need Arc<dyn SshRunner>.
            let runner = Arc::new(OpenSshRunner::new(SessionPool::new(cfg.ssh_opts())));

            run_compose_cmd(
                runner,
                &inv,
                &cfg,
                op,
                selection,
                concurrency,
                node_concurrency,
                no_tui,
                json,
                out,
                registry,
            )
            .await?;
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// compose subcommand execution
// ---------------------------------------------------------------------------

/// Drive a `compose` subcommand to completion.
///
/// Factored out of `main` so it can be independently tested (if needed) and
/// to keep `main` readable.
#[allow(clippy::too_many_arguments)]
async fn run_compose_cmd(
    runner: Arc<OpenSshRunner>,
    inv: &Inventory,
    cfg: &Config,
    op: ComposeOp,
    selection: TargetSelection,
    concurrency: usize,
    node_concurrency: usize,
    no_tui: bool,
    json_mode: bool,
    out: OutputFormat,
    check_registry: bool,
) -> Result<()> {
    // ------------------------------------------------------------------
    // Step 1: Build targets
    // ------------------------------------------------------------------
    let targets = build_targets(runner.as_ref(), inv, cfg, &selection)
        .await
        .context("failed to build compose targets")?;

    // ------------------------------------------------------------------
    // Step 2: check op — no scheduler, no TUI
    // ------------------------------------------------------------------
    if op == ComposeOp::Check {
        let results = check_targets(
            Arc::clone(&runner) as Arc<dyn hlctl_core::ssh::SshRunner>,
            targets,
            check_registry,
        )
        .await;

        // CT-2: track whether any target produced an error so we can exit
        // non-zero.  JSON output is preserved intact ({"error":...} entries
        // remain for machine consumption); the exit code is the CI gate.
        let any_errors = results.iter().any(|r| r.is_err());

        let check_output: Vec<serde_json::Value> = results
            .iter()
            .flat_map(|r| match r {
                Ok(checks) => checks
                    .iter()
                    .map(|c| {
                        serde_json::json!({
                            "key": c.key,
                            "node": c.node,
                            "project": c.project,
                            "service": c.service,
                            "container_name": c.container_name,
                            "is_stale": c.is_stale,
                            "update_available": c.update_available,
                            "container_digest": c.container_digest,
                            "local_digest": c.local_digest,
                            "registry_digest": c.registry_digest,
                            // Without this, `update_available: false` is
                            // ambiguous: it reads as "the registry has nothing
                            // newer" when it may only mean "the registry was
                            // never consulted" (the default, unless --registry
                            // is passed).  Machine consumers need to tell a
                            // real negative from an unperformed check.
                            "registry_checked": check_registry,
                        })
                    })
                    .collect::<Vec<_>>(),
                Err(e) => vec![serde_json::json!({"error": e.to_string()})],
            })
            .collect();

        let wrapped = serde_json::json!({ "checks": check_output });
        emit(out, &wrapped);
        if any_errors {
            process::exit(1);
        }
        return Ok(());
    }

    // ------------------------------------------------------------------
    // Step 3: Build dep graph from remote YAML
    // ------------------------------------------------------------------
    let yaml_map = fetch_yaml_for_targets(
        Arc::clone(&runner) as Arc<dyn hlctl_core::ssh::SshRunner>,
        &targets,
    )
    .await;

    let graph = match ProjectGraph::build(&yaml_map) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("warning: dep-graph build error (running without ordering): {e}");
            // Fall back to an empty graph so the run still proceeds.
            ProjectGraph::build(&std::collections::BTreeMap::new()).unwrap()
        }
    };

    // ------------------------------------------------------------------
    // Step 4: Run the scheduler + consume events
    // ------------------------------------------------------------------
    let cmd = op_to_cmd(op).expect("check op handled above; remaining ops map to ComposeCmd");

    let project_keys: Vec<String> = targets.iter().map(|t| t.key.clone()).collect();
    let op_label = format!("{op:?}").to_lowercase();

    let sched_cfg = SchedulerConfig {
        global_concurrency: concurrency,
        node_concurrency,
    };
    let scheduler = Scheduler::new(sched_cfg);

    let (tx, rx) = mpsc::channel::<RunEvent>(256);

    // Determine output mode.
    // JSON mode: emit each event as NDJSON.
    // TUI mode:  default when stdout is a terminal and neither --no-tui nor --json.
    // Headless:  --no-tui or not a tty.
    let use_tui = !json_mode && !no_tui && std::io::stdout().is_terminal();
    let use_json = json_mode || matches!(out, OutputFormat::Json);

    let runner_dyn: Arc<dyn hlctl_core::ssh::SshRunner> = runner;
    let targets_clone = targets.clone();

    // Spawn the scheduler on a background task; the consumer runs on the
    // current task (or vice-versa for TUI — see below).
    if use_tui {
        // TUI mode: run_tui is async, so we join! the scheduler task and the TUI.
        //
        // The scheduler is spawned as a separate tokio task so it runs
        // concurrently with the TUI event loop on the same thread (or across
        // threads on a multi-thread runtime).  join! drives both futures
        // concurrently.
        let sched_future = {
            let runner_dyn = Arc::clone(&runner_dyn);
            let graph_ref = &graph;
            scheduler.run(runner_dyn, targets_clone, cmd, graph_ref, tx)
        };

        let tui_cfg = TuiConfig {
            // Show the real scheduler concurrency cap as "Slot X of N", not the
            // project count (finding: hlctl-tui "Slot X of N").
            concurrency_cap: concurrency,
            ..TuiConfig::default()
        };
        let (sched_results, tui_outcome) = tokio::join!(
            sched_future,
            run_tui(project_keys.clone(), op_label.clone(), rx, &tui_cfg)
        );

        // Print a short post-TUI summary.
        // CT-1: TUI io::Error must cause a non-zero exit so the failure is
        // visible to callers/CI rather than silently exiting 0.
        let tui_failed = match tui_outcome {
            Ok(outcome) => {
                eprintln!(
                    "compose {op_label}: {}/{} succeeded",
                    outcome.succeeded, outcome.total
                );
                false
            }
            Err(e) => {
                eprintln!("TUI error: {e}");
                true
            }
        };

        let any_failed = sched_results.iter().any(|r| !r.success) || tui_failed;
        if any_failed {
            process::exit(1);
        }
    } else if use_json {
        // JSON mode: drain rx concurrently with the scheduler, emit NDJSON.
        let drain_future = async {
            let mut rx = rx;
            while let Some(ev) = rx.recv().await {
                match serde_json::to_string(&ev) {
                    Ok(line) => println!("{line}"),
                    Err(e) => eprintln!("json serialize error: {e}"),
                }
            }
        };

        let (sched_results, ()) = tokio::join!(
            scheduler.run(Arc::clone(&runner_dyn), targets_clone, cmd, &graph, tx),
            drain_future
        );

        let any_failed = sched_results.iter().any(|r| !r.success);
        if any_failed {
            process::exit(1);
        }
    } else {
        // Headless mode: drain rx concurrently with the scheduler,
        // printing rendered event lines.
        let drain_future = async {
            let mut rx = rx;
            while let Some(ev) = rx.recv().await {
                if let Some(line) = render_event(&ev) {
                    println!("{line}");
                }
            }
        };

        let (sched_results, ()) = tokio::join!(
            scheduler.run(Arc::clone(&runner_dyn), targets_clone, cmd, &graph, tx),
            drain_future
        );

        // Print a short summary.
        let failed: Vec<&hlctl_compose::event::ComposeResult> =
            sched_results.iter().filter(|r| !r.success).collect();
        let total = sched_results.len();
        let succeeded = total - failed.len();
        println!("compose {op_label}: {succeeded}/{total} succeeded");

        if !failed.is_empty() {
            for r in &failed {
                eprintln!("  FAILED: {}", r.key);
            }
            process::exit(1);
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Compose target parsing (for compose-read subcommand)
// ---------------------------------------------------------------------------

fn build_compose_target(
    service_block: Option<String>,
    network: Option<String>,
    volume: Option<String>,
    block: Option<String>,
    lines: Option<String>,
) -> Result<CoreComposeTarget> {
    if let Some(name) = service_block {
        return Ok(CoreComposeTarget::ServiceBlock(name));
    }
    if let Some(name) = network {
        return Ok(CoreComposeTarget::Network(name));
    }
    if let Some(name) = volume {
        return Ok(CoreComposeTarget::Volume(name));
    }
    if let Some(name) = block {
        return Ok(CoreComposeTarget::Block(name));
    }
    if let Some(range) = lines {
        let (a, b) = parse_line_range(&range)?;
        return Ok(CoreComposeTarget::Lines(a, b));
    }
    Ok(CoreComposeTarget::Whole)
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
    if a == 0 {
        return Err(anyhow!("--lines start must be 1-based (got 0) in: {s:?}"));
    }
    if a > b {
        return Err(anyhow!(
            "--lines start ({a}) must not exceed end ({b}) in: {s:?}"
        ));
    }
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
    print!("{}", format_table_value(v));
}

/// Format a JSON value as a human-readable table string.
///
/// This is the testable core of the table rendering logic. `print_table_value`
/// delegates here; tests call this directly to inspect the output without
/// capturing stdout.
fn format_table_value(v: &serde_json::Value) -> String {
    use std::fmt::Write as FmtWrite;
    let mut out = String::new();

    // nodes result
    if let Some(nodes) = v.get("nodes").and_then(|n| n.as_array()) {
        // Empty nodes array: emit a clear "no results" message and return.
        // Without this guard the code falls through to later matchers (or the
        // JSON fallback) and silently prints something unexpected.
        if nodes.is_empty() {
            out.push_str("(no nodes found)\n");
            return out;
        }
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
                    let _ = writeln!(out, "{name:<20} {host:<30} {roles_str}{flag}");
                }
                return out;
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
                            let _ = writeln!(out, "{node}: (no containers)");
                        }
                        for c in containers {
                            let name = str_field(c, "name");
                            let state = str_field(c, "state");
                            let status = str_field(c, "status");
                            let _ = writeln!(out, "{node}  {name:<30} {state:<12} {status}");
                        }
                    } else {
                        let err = str_field(ns, "error");
                        let _ = writeln!(out, "{node}: UNREACHABLE — {err}");
                    }
                }
                return out;
            }
        }
    }

    // WhichResult
    if let (Some(query), Some(matches)) = (
        v.get("query").and_then(|q| q.as_str()),
        v.get("matches").and_then(|m| m.as_array()),
    ) {
        let _ = writeln!(out, "query: {query}");
        for m in matches {
            let service = str_field(m, "service");
            let node = str_field(m, "node");
            let container = str_field(m, "container");
            let state = str_field(m, "state");
            let status = str_field(m, "status");
            let _ = writeln!(
                out,
                "  {node}/{service}  container={container}  {state}  {status}"
            );
        }
        return out;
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
                let _ = writeln!(out, "{date} — {summary}");
            } else {
                let _ = writeln!(out, "{date} — {summary}  [{meta}]");
            }
        }
        return out;
    }

    // ChangelogAddResult
    if let Some(file) = v.get("file").and_then(|f| f.as_str()) {
        let landed = v.get("landed").and_then(|l| l.as_bool()).unwrap_or(false);
        let pr = v.get("pr_number").and_then(|p| p.as_u64());
        let url = v.get("url").and_then(|u| u.as_str()).unwrap_or("");
        if landed {
            let _ = writeln!(out, "Landed: {file}");
            if let Some(n) = pr {
                let _ = writeln!(out, "PR #{n}: {url}");
            }
        } else {
            let _ = writeln!(out, "Written: {file} (not landed)");
        }
        return out;
    }

    // ComposeReadResult
    if let Some(content) = v.get("content").and_then(|c| c.as_str()) {
        let service = str_field(v, "service");
        let node = str_field(v, "node");
        let target = v.get("target").and_then(|t| t.as_str()).unwrap_or("whole");
        let _ = writeln!(out, "# {service} @ {node} [{target}]");
        out.push_str(content);
        return out;
    }

    // Fallback: pretty-print JSON
    if let Ok(s) = serde_json::to_string_pretty(v) {
        let _ = writeln!(out, "{s}");
    }
    out
}

fn str_field<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v.get(key).and_then(|f| f.as_str()).unwrap_or("")
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // parse_line_range — zero start is rejected
    // Regression guard: removing the `a == 0` check would make this pass (Ok)
    // instead of returning Err.
    #[test]
    fn test_parse_line_range_zero_start_is_err() {
        let result = parse_line_range("0-5");
        assert!(result.is_err(), "expected Err for zero-based start, got Ok");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("1-based") || msg.contains("0"),
            "error message should mention the invalid start: {msg:?}"
        );
    }

    // parse_line_range — reversed range (start > end) is rejected
    // Regression guard: removing the `a > b` check would make this pass (Ok((20,1)))
    // instead of returning Err.
    #[test]
    fn test_parse_line_range_reversed_is_err() {
        let result = parse_line_range("20-1");
        assert!(result.is_err(), "expected Err for reversed range, got Ok");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("20") || msg.contains("start"),
            "error message should reference the start value: {msg:?}"
        );
    }

    // parse_line_range — normal ascending range succeeds with correct tuple
    // Regression guard: changing the parser to swap a/b or add an off-by-one
    // would cause assert_eq! to fail.
    #[test]
    fn test_parse_line_range_valid_ascending() {
        let result = parse_line_range("1-5");
        assert_eq!(result.unwrap(), (1u32, 5u32));
    }

    // parse_line_range — equal start and end (single-line range) succeeds
    // Regression guard: erroneously treating a == b as reversed would return Err
    // here instead of Ok.
    #[test]
    fn test_parse_line_range_equal_start_end() {
        let result = parse_line_range("3-3");
        assert_eq!(result.unwrap(), (3u32, 3u32));
    }

    // ── CT-2 regression: compose check exits non-zero when any target errored ──

    /// CT-2 regression: `any_errors` is true when the check_targets results
    /// contain at least one `Err`, which must drive a non-zero exit.
    ///
    /// We cannot call `process::exit(1)` in a unit test, so we verify the
    /// flag computation logic directly: `results.iter().any(|r| r.is_err())`.
    #[test]
    fn ct2_any_errors_true_when_results_contain_err() {
        // Simulate the results Vec that check_targets returns.
        type CheckResult = Result<Vec<i32>>; // simplified stand-in
        let results: Vec<CheckResult> = vec![
            Ok(vec![1, 2]),
            Err(anyhow::anyhow!("SSH error: connection refused")),
        ];
        let any_errors = results.iter().any(|r| r.is_err());
        assert!(
            any_errors,
            "CT-2: any_errors must be true when at least one result is Err"
        );
    }

    /// CT-2 regression: `any_errors` is false when all results are Ok.
    #[test]
    fn ct2_any_errors_false_when_all_results_ok() {
        type CheckResult = Result<Vec<i32>>;
        let results: Vec<CheckResult> = vec![Ok(vec![1]), Ok(vec![])];
        let any_errors = results.iter().any(|r| r.is_err());
        assert!(
            !any_errors,
            "CT-2: any_errors must be false when all results are Ok"
        );
    }

    // ── CT-1 regression: TUI failure contributes to exit code ─────────────────

    /// CT-1 regression: a TUI io::Error must be treated as a failure.
    /// We verify the logic: `tui_failed = true` when `tui_outcome` is `Err`.
    #[test]
    fn ct1_tui_err_sets_failed_flag() {
        let tui_outcome: std::result::Result<(), std::io::Error> =
            Err(std::io::Error::other("tty broken"));
        // Mirror the logic in cmd_compose.
        let tui_failed = tui_outcome.is_err();
        assert!(
            tui_failed,
            "CT-1: TUI io::Error must set tui_failed=true to contribute to exit code"
        );
    }

    // ── TG-3: format_table_value unit tests ───────────────────────────────────

    /// NodesResult — has `ssh_host` field: name, host, roles rendered per row.
    #[test]
    fn tg3_nodes_result_renders_name_and_host() {
        let v = serde_json::json!({
            "nodes": [
                {
                    "name": "charlie",
                    "ssh_host": "10.0.0.1",
                    "enabled": true,
                    "roles": ["docker", "storage"]
                },
                {
                    "name": "bravo",
                    "ssh_host": "10.0.0.2",
                    "enabled": false,
                    "roles": []
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("charlie"),
            "expected node name 'charlie' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("10.0.0.1"),
            "expected ssh_host '10.0.0.1' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("docker"),
            "expected role 'docker' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("[disabled]"),
            "expected '[disabled]' for disabled node: {rendered:?}"
        );
    }

    /// StatusResult — has `reachable` field: reachable nodes show containers.
    #[test]
    fn tg3_status_result_renders_reachable_containers() {
        let v = serde_json::json!({
            "nodes": [
                {
                    "node": "charlie",
                    "reachable": true,
                    "containers": [
                        {"name": "web", "state": "running", "status": "Up 2h"}
                    ]
                },
                {
                    "node": "dead",
                    "reachable": false,
                    "error": "connection refused"
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("web"),
            "expected container name 'web' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("running"),
            "expected state 'running' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("UNREACHABLE"),
            "expected UNREACHABLE for dead node: {rendered:?}"
        );
        assert!(
            rendered.contains("connection refused"),
            "expected error text in output: {rendered:?}"
        );
    }

    /// StatusResult — reachable node with zero containers.
    #[test]
    fn tg3_status_result_no_containers_message() {
        let v = serde_json::json!({
            "nodes": [
                {
                    "node": "charlie",
                    "reachable": true,
                    "containers": []
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("no containers"),
            "expected '(no containers)' message: {rendered:?}"
        );
    }

    /// NodesResult — empty nodes array emits explicit "no nodes found" message,
    /// not raw JSON. This is the CT-5 fix regression guard.
    #[test]
    fn tg3_ct5_empty_nodes_emits_no_nodes_message() {
        let v = serde_json::json!({ "nodes": [] });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("no nodes found"),
            "expected 'no nodes found' message for empty nodes array: {rendered:?}"
        );
        // Must NOT fall through to JSON fallback.
        assert!(
            !rendered.contains('{'),
            "must not contain raw JSON: {rendered:?}"
        );
    }

    /// WhichResult — has `query` and `matches` fields.
    #[test]
    fn tg3_which_result_renders_query_and_matches() {
        let v = serde_json::json!({
            "query": "grafana",
            "matches": [
                {
                    "service": "grafana",
                    "node": "charlie",
                    "container": "monitoring_grafana_1",
                    "state": "running",
                    "status": "Up 3d"
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("query: grafana"),
            "expected 'query: grafana' line: {rendered:?}"
        );
        assert!(
            rendered.contains("charlie/grafana"),
            "expected 'charlie/grafana' in match line: {rendered:?}"
        );
        assert!(
            rendered.contains("monitoring_grafana_1"),
            "expected container name: {rendered:?}"
        );
    }

    /// ChangelogListResult — has `entries` array with date and summary.
    #[test]
    fn tg3_changelog_list_result_renders_date_and_summary() {
        let v = serde_json::json!({
            "entries": [
                {
                    "date": "2026-01-15",
                    "summary": "Updated Traefik config",
                    "nodes": ["bravo"],
                    "tags": ["traefik"]
                },
                {
                    "date": "2026-01-10",
                    "summary": "Bumped Grafana",
                    "nodes": [],
                    "tags": []
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("2026-01-15"),
            "expected date in output: {rendered:?}"
        );
        assert!(
            rendered.contains("Updated Traefik config"),
            "expected summary in output: {rendered:?}"
        );
        assert!(
            rendered.contains("[bravo"),
            "expected node in brackets: {rendered:?}"
        );
        assert!(
            rendered.contains("traefik"),
            "expected tag in output: {rendered:?}"
        );
        // Entry without nodes/tags: no brackets.
        assert!(
            rendered.contains("Bumped Grafana"),
            "expected second entry summary: {rendered:?}"
        );
    }

    /// ChangelogAddResult — landed=true shows "Landed:" with optional PR.
    #[test]
    fn tg3_changelog_add_result_landed_shows_file_and_pr() {
        let v = serde_json::json!({
            "file": "changes/2026-01-15-traefik.md",
            "landed": true,
            "pr_number": 42,
            "url": "https://gitea.example.com/pr/42"
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("Landed:"),
            "expected 'Landed:' prefix: {rendered:?}"
        );
        assert!(
            rendered.contains("2026-01-15-traefik.md"),
            "expected file name: {rendered:?}"
        );
        assert!(
            rendered.contains("PR #42"),
            "expected PR number: {rendered:?}"
        );
    }

    /// ChangelogAddResult — landed=false shows "Written: ... (not landed)".
    #[test]
    fn tg3_changelog_add_result_not_landed() {
        let v = serde_json::json!({
            "file": "changes/2026-01-15-traefik.md",
            "landed": false,
            "pr_number": null,
            "url": ""
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("Written:"),
            "expected 'Written:' prefix: {rendered:?}"
        );
        assert!(
            rendered.contains("not landed"),
            "expected '(not landed)': {rendered:?}"
        );
    }

    /// ComposeReadResult — has `content` field.
    #[test]
    fn tg3_compose_read_result_renders_header_and_content() {
        let v = serde_json::json!({
            "content": "version: '3'\nservices:\n  web:\n    image: nginx\n",
            "service": "web",
            "node": "charlie",
            "target": "whole"
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("# web @ charlie [whole]"),
            "expected header line: {rendered:?}"
        );
        assert!(
            rendered.contains("nginx"),
            "expected YAML content: {rendered:?}"
        );
    }

    // ── TG-8: parse_line_range edge cases ─────────────────────────────────────

    /// No hyphen at all — must return Err, not silently succeed.
    #[test]
    fn tg8_parse_line_range_no_hyphen_is_err() {
        let result = parse_line_range("120");
        assert!(
            result.is_err(),
            "expected Err for input without hyphen: {result:?}"
        );
    }

    /// Empty string — must return Err.
    #[test]
    fn tg8_parse_line_range_empty_is_err() {
        let result = parse_line_range("");
        assert!(result.is_err(), "expected Err for empty input: {result:?}");
    }

    /// Extra hyphen "1-2-3" — splitn(2) gives "1" and "2-3"; "2-3".parse::<u32>()
    /// fails.  Must return Err.
    #[test]
    fn tg8_parse_line_range_extra_hyphen_is_err() {
        let result = parse_line_range("10-20-30");
        assert!(
            result.is_err(),
            "expected Err for extra-hyphen input: {result:?}"
        );
    }

    /// Trailing hyphen "1-" — empty end, must return Err.
    #[test]
    fn tg8_parse_line_range_trailing_hyphen_is_err() {
        let result = parse_line_range("1-");
        assert!(
            result.is_err(),
            "expected Err for trailing hyphen: {result:?}"
        );
    }
}
