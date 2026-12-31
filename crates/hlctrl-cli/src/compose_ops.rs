//! Factored compose-operations logic for the `hlctrl compose` subcommand.
//!
//! This module is separated from `main.rs` so that it can be unit-tested
//! without having to drive the full CLI binary.  The public surface is:
//!
//! - [`ComposeOp`] — the value-enum for the user-visible operation names.
//! - [`TargetSelection`] — the parsed primary selector (single service / node /
//!   all-nodes) plus glob filters.
//! - [`build_targets`] — build `Vec<ComposeTarget>` from a selection.
//! - [`fetch_yaml_for_targets`] — fetch compose YAML through each node's helper
//!   (one `compose.locate` + `file.read` per target), used to build the dep
//!   graph.
//! - [`render_event`] — convert a single `RunEvent` to a human-readable string.
//! - [`op_to_cmd`] — map a `ComposeOp` to a `ComposeCmd`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use futures::future::join_all;
use hlctrl_compose::discovery::{discover_on_node, fetch_compose_yaml};
use hlctrl_compose::event::RunEvent;
use hlctrl_compose::filter::{filter_targets, validate_patterns};
use hlctrl_compose::model::{BuildOpts, ComposeCmd, ComposeTarget, DEFAULT_KILL_SIGNAL};
use hlctrl_core::config::Config;
use hlctrl_core::discovery::{self, MatchedAs, TargetMatch};
use hlctrl_core::display_escape::{escape_line, escape_text};
use hlctrl_core::inventory::Inventory;
use hlctrl_core::lifecycle::network_users::{self, NetworkNeeds};
use hlctrl_core::priv_client::proto::docker_ops::Signal;
use hlctrl_core::priv_client::proto::types::ProjectName;
use hlctrl_core::ssh::SshRunner;
use hlctrl_core::standards::{StandardsConfig, StandardsReport};

// ---------------------------------------------------------------------------
// ComposeOp value-enum
// ---------------------------------------------------------------------------

/// User-visible operation names for `hlctrl compose <OP>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ComposeOp {
    Up,
    Down,
    Pull,
    Start,
    Restart,
    Stop,
    Rebuild,
    Rm,
    /// `down` that also removes the images of every service, those behind a
    /// profile included.
    Rmi,
    /// Send `--signal` (default KILL) to the `--services` named; nothing is
    /// removed.
    Kill,
    /// Staleness / image freshness check (does NOT use the scheduler).
    Check,
    /// The homelab compose standards findings of each project (a read; does
    /// NOT use the scheduler).
    Standards,
}

/// `--signal`: one of the helper's closed set, by its plain name (`KILL`).
///
/// # Errors
///
/// Any other spelling (`SIGKILL`, `kill`, `9`).
pub fn parse_signal(s: &str) -> std::result::Result<Signal, String> {
    Signal::parse(s).ok_or_else(|| {
        let names: Vec<&str> = Signal::ALL.iter().map(|g| g.as_str()).collect();
        format!("not a signal kill can send; one of {}", names.join(", "))
    })
}

/// Map a `ComposeOp` to the engine's `ComposeCmd`; `signal` is a kill's,
/// already resolved by [`hlctrl_compose::model::signal_for`] (absent: the
/// default); `build` is a rebuild's, resolved by
/// [`hlctrl_compose::model::build_opts_for`].
/// Returns `None` for `Check` (it has its own path).
pub fn op_to_cmd(op: ComposeOp, signal: Option<Signal>, build: BuildOpts) -> Option<ComposeCmd> {
    match op {
        ComposeOp::Kill => Some(ComposeCmd::Kill(signal.unwrap_or(DEFAULT_KILL_SIGNAL))),
        ComposeOp::Up => Some(ComposeCmd::Up),
        ComposeOp::Down => Some(ComposeCmd::Down),
        ComposeOp::Pull => Some(ComposeCmd::Pull),
        ComposeOp::Start => Some(ComposeCmd::Start),
        ComposeOp::Restart => Some(ComposeCmd::Restart),
        ComposeOp::Stop => Some(ComposeCmd::Stop),
        ComposeOp::Rebuild => Some(ComposeCmd::Rebuild(build)),
        ComposeOp::Rm => Some(ComposeCmd::Rm),
        ComposeOp::Rmi => Some(ComposeCmd::Rmi),
        ComposeOp::Check | ComposeOp::Standards => None,
    }
}

/// The operation's name as the changelog records it (the MCP tool's
/// `operation` spelling). Spelled out, not derived from `Debug`, so a renamed
/// variant cannot change what is written.
pub fn op_name(op: ComposeOp) -> &'static str {
    match op {
        ComposeOp::Up => "up",
        ComposeOp::Down => "down",
        ComposeOp::Pull => "pull",
        ComposeOp::Start => "start",
        ComposeOp::Restart => "restart",
        ComposeOp::Stop => "stop",
        ComposeOp::Rebuild => "rebuild",
        ComposeOp::Rm => "rm",
        ComposeOp::Rmi => "rmi",
        ComposeOp::Kill => "kill",
        ComposeOp::Check => "check",
        ComposeOp::Standards => "standards",
    }
}

// ---------------------------------------------------------------------------
// The removal preflight
// ---------------------------------------------------------------------------

/// The removal verb `--preflight` can report on, or `None` for an op that
/// removes nothing (`up`, `start`, `check`, ...). The same three verbs
/// `homelab_compose_remove` takes.
pub fn remove_op(op: ComposeOp) -> Option<discovery::RemoveOp> {
    match op {
        ComposeOp::Down => Some(discovery::RemoveOp::Down),
        ComposeOp::Rm => Some(discovery::RemoveOp::Rm),
        ComposeOp::Rmi => Some(discovery::RemoveOp::Rmi),
        _ => None,
    }
}

/// What a removal would do to one container, as one word: the tool's own
/// `would` value, so the CLI and the tool name the outcome alike.
fn would_word(would: discovery::Would) -> &'static str {
    use discovery::Would as W;
    match would {
        W::Remove => "remove",
        W::KeepRunning => "keep_running",
        W::StopAndRemove => "stop_and_remove",
    }
}

/// The human rendering of one target's removal preflight: what the name
/// matched, then one line per container, then the images, networks and
/// volumes, then the refusal if the real call would have raised one. Every
/// name came off the node, so every one is escaped.
pub fn preflight_lines(key: &str, pre: &discovery::RemovePreflight) -> Vec<String> {
    let mut out = Vec::new();
    let esc = |s: &str| escape_line(s).into_owned();
    match &pre.target {
        Some(m) => out.push(target_line(&pre.operation, m)),
        None => out.push(format!(
            "{key}: {} would {}",
            esc(&pre.project),
            pre.operation
        )),
    }
    if let Some(body) = &pre.would_refuse {
        let message = body
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("refused");
        out.push(format!(
            "  would refuse: {} ({})",
            esc(message),
            esc(body
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("error"))
        ));
    }
    if pre.containers.is_empty() && pre.would_refuse.is_none() {
        out.push("  no containers".to_string());
    }
    for c in &pre.containers {
        out.push(format!(
            "  {} ({} {}) -> {}",
            esc(&c.name),
            esc(&c.service),
            esc(&c.state),
            would_word(c.would)
        ));
    }
    if let Some(images) = &pre.images {
        if images.is_empty() {
            out.push("  images: none".to_string());
        } else {
            out.push(format!(
                "  images: {}",
                images.iter().map(|i| esc(i)).collect::<Vec<_>>().join(", ")
            ));
        }
    }
    if let Some(networks) = &pre.networks {
        if networks.is_empty() {
            out.push("  networks: none".to_string());
        } else {
            out.push(format!(
                "  networks: {}",
                networks
                    .iter()
                    .map(|n| esc(n))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    } else if let Some(why) = &pre.networks_omitted {
        out.push(format!("  networks: {why}"));
    }
    if let Some(needs) = &pre.stopped_users {
        out.extend(needs.lines().iter().map(|l| format!("  {}", esc(l))));
    }
    out.push(format!("  volumes: {}", pre.volumes));
    out
}

/// The projects a run over `targets` takes on `node`.
pub fn projects_on(targets: &[ComposeTarget], node: &str) -> BTreeSet<String> {
    let on = targets.iter().filter(|t| t.node == node);
    on.map(|t| t.project.clone()).collect()
}

/// For a `down` or `rmi` over `targets`, each target with the stopped
/// containers that need a network it takes away, read before the run (the
/// tool's `stopped_users`). Empty for any other op. A container the same run
/// removes with another project does not count, and each node is read once,
/// beside the others.
pub async fn stopped_users_of<'t>(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    op: ComposeOp,
    targets: &'t [ComposeTarget],
) -> Vec<(&'t ComposeTarget, NetworkNeeds)> {
    if !matches!(op, ComposeOp::Down | ComposeOp::Rmi) {
        return Vec::new();
    }
    let nodes: BTreeSet<&str> = targets.iter().map(|t| t.node.as_str()).collect();
    let mut by_node: BTreeMap<&str, BTreeMap<String, NetworkNeeds>> =
        join_all(nodes.into_iter().map(|node| async move {
            let projects = projects_on(targets, node);
            let found =
                network_users::removal_needs(runner, inv, cfg, &crate::CLI_CALLER, node, &projects)
                    .await;
            (node, found)
        }))
        .await
        .into_iter()
        .collect();
    targets
        .iter()
        .filter_map(|t| {
            let needs = by_node.get_mut(t.node.as_str())?.remove(&t.project)?;
            Some((t, needs))
        })
        .collect()
}

/// What a run says of one target's [`stopped_users_of`], for the terminal:
/// nothing when every stopped container was checked and none needs a network.
pub fn stopped_users_lines(target: &ComposeTarget, needs: &NetworkNeeds) -> Vec<String> {
    let lines = needs.lines();
    lines
        .iter()
        .map(|l| escape_line(&format!("warning: {}: {l}", target.key)).into_owned())
        .collect()
}

/// The same as one NDJSON object.
pub fn stopped_users_json(target: &ComposeTarget, needs: &NetworkNeeds) -> serde_json::Value {
    serde_json::json!({"key": target.key, "node": target.node, "project": target.project,
                       "stopped_users": needs})
}

// ---------------------------------------------------------------------------
// Compose standards
// ---------------------------------------------------------------------------

/// One target's compose standards report: the project's dry run judged for
/// the admin, then [`hlctrl_core::standards::report`] (the CLI is always
/// the admin and is never refused). `None` when the checks are off.
///
/// # Errors
///
/// The dry run's, with its `HlError` kept.
pub async fn standards_of(
    runner: &dyn SshRunner,
    cfg: Option<&StandardsConfig>,
    target: &ComposeTarget,
    lan_ip: Option<std::net::IpAddr>,
) -> hlctrl_core::Result<Option<StandardsReport>> {
    let project =
        ProjectName::parse(&target.project).map_err(|e| hlctrl_core::HlError::InvalidInput {
            message: format!("project {:?}: {e}", target.project),
        })?;
    hlctrl_core::standards::project_report(
        runner,
        cfg,
        &target.node,
        lan_ip,
        &target.ssh_host,
        &target.ssh_user,
        &project,
        target.caller.role_for([&project]),
    )
    .await
}

/// `compose standards`'s body: `{"enabled", "projects": [{node, project,
/// checked, findings, summary}], "errors": [{node, project, error}]}` (the
/// tool's shape), and whether a project could not be checked.
pub fn standards_body(
    enabled: bool,
    results: &[(&ComposeTarget, hlctrl_core::Result<Option<StandardsReport>>)],
) -> (serde_json::Value, bool) {
    let mut projects = Vec::new();
    let mut errors = Vec::new();
    for (t, r) in results {
        match r {
            Ok(r) => {
                let mut v = serde_json::json!({"node": t.node, "project": t.project});
                if let Some(r) = r {
                    v["checked"] = serde_json::json!(r.checked);
                    v["findings"] = serde_json::json!(r.findings);
                    v["summary"] = serde_json::json!(r.summary);
                    if let Some(e) = &r.drift_error {
                        v["drift_error"] = serde_json::json!(e);
                    }
                }
                projects.push(v);
            }
            Err(e) => errors.push(serde_json::json!({
                "node": t.node, "project": t.project,
                "error": hlctrl_core::error::envelope(e),
            })),
        }
    }
    let failed = !errors.is_empty();
    (
        serde_json::json!({"enabled": enabled, "projects": projects, "errors": errors}),
        failed,
    )
}

/// The terminal lines of `report` for project `key`: its summary, then one
/// `warning:` line per finding, escaped (they quote node files).
pub fn standards_lines(key: &str, report: &StandardsReport) -> Vec<String> {
    let mut out = vec![escape_line(&format!("{key}: {}", report.summary)).into_owned()];
    for f in &report.findings {
        let tag = if f.kind == hlctrl_core::standards::FindingKind::Drift {
            "drift"
        } else if f.excepted.is_some() {
            "excepted"
        } else {
            "warning"
        };
        out.push(escape_line(&format!("  {tag}: {}", f.line_text())).into_owned());
        if let Some(y) = f.gw.as_ref().and_then(|g| g.yaml.as_deref()) {
            for l in y.lines() {
                out.push(escape_line(&format!("      + {l}")).into_owned());
            }
        }
        if let Some(q) = &f.quote {
            out.push(escape_line(&format!("      | {q}")).into_owned());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Target selection
// ---------------------------------------------------------------------------

/// The three mutually-exclusive primary selectors for target resolution.
#[derive(Debug, Clone)]
pub enum PrimarySelector {
    /// `hlctrl compose <OP> <SERVICE> [--node <NODE>]`
    Service {
        service: String,
        node: Option<String>,
    },
    /// `hlctrl compose <OP> --node <NODE>`
    Node(String),
    /// `hlctrl compose <OP> --all-nodes`
    AllNodes,
}

/// Parsed target selection: primary selector + optional glob filters.
#[derive(Debug, Clone)]
pub struct TargetSelection {
    pub primary: PrimarySelector,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    /// Limit the op to these services of the single target project; empty is
    /// every service. Only a `<SERVICE>` selector carries any.
    pub services: Vec<String>,
}

impl TargetSelection {
    /// Validate that exactly one primary selector has been provided.
    ///
    /// Returns an error if zero or more than one primary selector is active.
    pub fn validate(
        service: Option<String>,
        node: Option<String>,
        all_nodes: bool,
        include: Vec<String>,
        exclude: Vec<String>,
    ) -> Result<Self> {
        let selector_count = service.is_some() as u8 + node.is_some() as u8 + all_nodes as u8;

        if selector_count == 0 {
            return Err(anyhow!(
                "one of <SERVICE>, --node <NODE>, or --all-nodes is required"
            ));
        }
        if selector_count > 1 {
            // If service + node are both set that's the disambiguation case,
            // which is allowed.  Only flag when two truly independent selectors
            // conflict.
            if all_nodes && (service.is_some() || node.is_some()) {
                return Err(anyhow!(
                    "--all-nodes cannot be combined with <SERVICE> or --node"
                ));
            }
            // service + node is the intended disambiguation path — that's OK.
        }

        let primary = if all_nodes {
            PrimarySelector::AllNodes
        } else if let Some(svc) = service {
            PrimarySelector::Service { service: svc, node }
        } else {
            // node is Some here (because selector_count >= 1 and service/all_nodes are false)
            PrimarySelector::Node(node.unwrap())
        };

        Ok(Self {
            primary,
            include,
            exclude,
            services: Vec::new(),
        })
    }
}

impl TargetSelection {
    /// Limit the op to the named services of the one project `<SERVICE>`
    /// resolves to.
    ///
    /// # Errors
    ///
    /// For services without a `<SERVICE>` selector (a node or all nodes is a
    /// set of projects, not one), or for an op that acts on a whole project
    /// (`down`, `rmi`) or on images (`check`); and for a `kill` naming none.
    pub fn with_services(mut self, op: ComposeOp, services: Vec<String>) -> Result<Self> {
        if let Some(cmd) = op_to_cmd(op, None, BuildOpts::default()) {
            hlctrl_compose::model::require_services(cmd, &services)?;
        }
        if services.is_empty() {
            return Ok(self);
        }
        if !matches!(self.primary, PrimarySelector::Service { .. }) {
            return Err(anyhow!(
                "--services needs a <SERVICE> target: --node and --all-nodes select whole projects"
            ));
        }
        if matches!(
            op,
            ComposeOp::Down | ComposeOp::Rmi | ComposeOp::Check | ComposeOp::Standards
        ) {
            return Err(anyhow!(
                "--services cannot be combined with down, rmi or check: they act on the whole project"
            ));
        }
        hlctrl_compose::model::check_services(&services)?;
        self.services = services;
        Ok(self)
    }
}

// ---------------------------------------------------------------------------
// build_targets
// ---------------------------------------------------------------------------

/// What a target selection resolved to: the compose targets to run, and, for
/// the single-service path, how the name matched the project it resolved to
/// and what `rm` narrowed to. `matched` is `None` when the selection named
/// whole projects (`--node`, `--all-nodes`), where there is no name to match.
#[derive(Debug)]
pub struct Resolved {
    pub targets: Vec<ComposeTarget>,
    pub matched: Option<TargetMatch>,
}

/// The one line the human render shows for a resolved target: what the name
/// matched, and what the verb therefore acts on.
pub fn target_line(op: &str, m: &TargetMatch) -> String {
    let project = escape_line(&m.project);
    let services: Vec<String> = m
        .narrowed_to
        .clone()
        .unwrap_or_default()
        .iter()
        .map(|s| escape_line(s).into_owned())
        .collect();
    let joined = services.join(", ");
    match (m.matched_as, services.first()) {
        (MatchedAs::Project, _) => {
            format!("matched project {project}: {op} acts on the whole project")
        }
        (MatchedAs::Service, Some(svc)) => {
            format!("matched service {svc} of project {project}: {op} narrowed to {joined}")
        }
        (MatchedAs::Container, Some(svc)) => format!(
            "matched container of service {svc} in project {project}: {op} narrowed to {joined}"
        ),
        (MatchedAs::Service, None) => format!(
            "matched a service of project {project}: {op} acts on the whole project, \
             not only what the name matched"
        ),
        (MatchedAs::Container, None) => format!(
            "matched a container of project {project}: {op} acts on the whole project, \
             not only what the name matched"
        ),
    }
}

/// Resolve a `TargetSelection` into a `Vec<ComposeTarget>`.
///
/// - **Service path**: runs `discovery::which` + `resolve_target` to find the
///   unique matching compose file.  The `compose_path` comes from
///   `ServiceMatch::compose_path`. For `rm`, a name that denoted one service
///   or one container narrows the run to that service (#356).
/// - **Node path**: runs `discover_projects_on_node` for the named node.
///   `compose_path` comes from `DiscoveredProject::compose_path`.
/// - **All-nodes path**: runs `discover_projects_on_node` concurrently for every
///   enabled node that has a `docker_root`, unions results.
///
/// After building the raw list, `filter_targets` is applied with the selection's
/// include/exclude globs.  An invalid include or exclude glob is refused before
/// any node is asked.  Returns an error if the final set is empty.
pub async fn build_targets(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    selection: &TargetSelection,
    op: ComposeOp,
) -> Result<Resolved> {
    validate_patterns(&selection.include, &selection.exclude)?;
    let (raw, matched) = build_targets_raw(
        runner,
        inv,
        cfg,
        &selection.primary,
        op,
        &selection.services,
    )
    .await?;
    // The narrowing exists only when the caller named no services of its own,
    // so this is the narrowed list, the caller's list, or empty.
    let effective: Vec<String> = match &matched {
        Some(m) => m
            .narrowed_to
            .clone()
            .unwrap_or_else(|| selection.services.clone()),
        None => selection.services.clone(),
    };
    let raw = raw
        .into_iter()
        .map(|t| t.with_services(effective.clone()))
        .collect::<Vec<_>>();

    let filtered = filter_targets(raw, &selection.include, &selection.exclude)?;

    if filtered.is_empty() {
        return Err(anyhow!(
            "no compose targets remain after applying include/exclude filters"
        ));
    }

    Ok(Resolved {
        targets: filtered,
        matched,
    })
}

/// Build the unfiltered `Vec<ComposeTarget>` for the given primary selector,
/// and the single-service path's target match.
async fn build_targets_raw(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    primary: &PrimarySelector,
    op: ComposeOp,
    services: &[String],
) -> Result<(Vec<ComposeTarget>, Option<TargetMatch>)> {
    match primary {
        PrimarySelector::Service { service, node } => {
            build_targets_single_service(runner, inv, cfg, service, node.as_deref(), op, services)
                .await
        }
        PrimarySelector::Node(node_name) => Ok((
            build_targets_for_node(runner, inv, cfg, node_name).await?,
            None,
        )),
        PrimarySelector::AllNodes => Ok((build_targets_all_nodes(runner, inv, cfg).await?, None)),
    }
}

/// Single-service path: resolve via `which` + `resolve_target`.
///
/// For `rm` with no `--services`, a name that denoted one service or one
/// container narrows the run to that service, so `hlctrl compose rm web`
/// removes `web`'s stopped containers and not the whole project's (#356).
/// The match is returned either way, so the answer says how it matched.
async fn build_targets_single_service(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    op: ComposeOp,
    caller_services: &[String],
) -> Result<(Vec<ComposeTarget>, Option<TargetMatch>)> {
    let which_result = discovery::which(runner, inv, cfg, service, node)
        .await
        .context("service discovery (which) failed")?;

    let matched = discovery::resolve_target(which_result.matches, node)
        .map_err(|e| anyhow!("could not resolve service '{}': {}", service, e))?;

    let narrowed = (op == ComposeOp::Rm)
        .then(|| discovery::narrow_rm_services(service, &matched, caller_services))
        .flatten();
    if let Some(n) = &narrowed {
        hlctrl_compose::model::check_services(n)
            .map_err(|e| anyhow!("could not resolve service '{service}': {e}"))?;
    }
    // Only the removal verbs report a match: they are the ones whose scope the
    // name can narrow, and the ones `homelab_compose_remove` answers with.
    let echo = matches!(op, ComposeOp::Rm | ComposeOp::Down | ComposeOp::Rmi)
        .then(|| TargetMatch::new(service, &matched, narrowed));

    // Resolve the actual SSH host from the inventory entry.
    let ssh_host = inv
        .get(&matched.node)
        .map(|e| e.ssh_host.as_str())
        .unwrap_or(&matched.node);

    // The second slot is the compose *project*, which keys the target as
    // `<node>/<project>` and is what the TUI renders.  It must come from the
    // project label, not from `service` — that names one container within the
    // project.
    let target = ComposeTarget::new(
        &matched.node,
        if !matched.project.is_empty() {
            &matched.project
        } else {
            service
        },
        ssh_host,
        &cfg.deploy_user,
        &matched.compose_path,
        crate::CLI_CALLER,
    );

    Ok((vec![target], echo))
}

/// Node path: discover all projects on a single named node.
async fn build_targets_for_node(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node_name: &str,
) -> Result<Vec<ComposeTarget>> {
    let entry = inv
        .get(node_name)
        .ok_or_else(|| anyhow!("node '{}' not found in inventory", node_name))?;

    if !entry.enabled {
        return Err(anyhow!("node '{}' is disabled", node_name));
    }

    // `docker_root` marks a docker node; the helper's project roots say where
    // its projects are.
    if entry.docker_root.is_none() {
        return Err(anyhow!(
            "node '{}' has no docker_root configured; cannot enumerate projects",
            node_name
        ));
    }

    let found = discover_on_node(runner, &entry.ssh_host, &cfg.deploy_user)
        .await
        .with_context(|| format!("failed to discover projects on node '{}'", node_name))?;
    warn_skipped(node_name, &found.skipped);
    let projects = found.projects;

    if projects.is_empty() {
        return Err(anyhow!("no compose projects found on node '{}'", node_name));
    }

    let targets: Vec<ComposeTarget> = projects
        .into_iter()
        .map(|p| {
            ComposeTarget::new(
                node_name,
                &p.project,
                &entry.ssh_host,
                &cfg.deploy_user,
                &p.compose_path,
                crate::CLI_CALLER,
            )
        })
        .collect();

    Ok(targets)
}

/// One line for a directory under a projects root that discovery skipped.
fn skipped_line(node: &str, s: &hlctrl_core::priv_client::proto::docker_ops::SkippedDir) -> String {
    let reason = serde_json::to_value(s.reason)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{:?}", s.reason));
    // The directory name came from the node: shown escaped.
    format!(
        "warning: node '{}': {}/{} is not a compose project target ({})",
        escape_line(node),
        escape_line(s.root.as_str()),
        escape_line(&s.name),
        escape_line(&reason)
    )
}

/// Report every skipped directory on stderr: never dropped silently.
fn warn_skipped(node: &str, skipped: &[hlctrl_core::priv_client::proto::docker_ops::SkippedDir]) {
    for s in skipped {
        eprintln!("{}", skipped_line(node, s));
    }
}

/// All-nodes path: discover projects concurrently across every enabled node
/// that has a `docker_root`, union results.
async fn build_targets_all_nodes(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
) -> Result<Vec<ComposeTarget>> {
    let docker_nodes: Vec<(&str, &str)> = inv
        .enabled_nodes()
        .filter(|(_, entry)| entry.docker_root.is_some())
        .map(|(name, entry)| (name, entry.ssh_host.as_str()))
        .collect();

    if docker_nodes.is_empty() {
        return Err(anyhow!(
            "no enabled nodes with docker_root found in inventory"
        ));
    }

    let deploy_user = cfg.deploy_user.clone();

    let futures: Vec<_> = docker_nodes
        .iter()
        .map(|(node_name, ssh_host)| {
            let node_name = *node_name;
            let ssh_host = *ssh_host;
            let deploy_user = deploy_user.as_str();
            async move {
                let result = discover_on_node(runner, ssh_host, deploy_user).await;
                (node_name, ssh_host, result)
            }
        })
        .collect();

    let results = join_all(futures).await;

    let mut all_targets: Vec<ComposeTarget> = Vec::new();
    for (node_name, ssh_host, result) in results {
        match result {
            Ok(found) => {
                warn_skipped(node_name, &found.skipped);
                for p in found.projects {
                    all_targets.push(ComposeTarget::new(
                        node_name,
                        &p.project,
                        ssh_host,
                        &deploy_user,
                        &p.compose_path,
                        crate::CLI_CALLER,
                    ));
                }
            }
            Err(e) => {
                eprintln!(
                    "warning: failed to discover projects on '{}': {}",
                    node_name, e
                );
            }
        }
    }

    if all_targets.is_empty() {
        return Err(anyhow!("no compose projects found on any enabled node"));
    }

    Ok(all_targets)
}

// ---------------------------------------------------------------------------
// Dep-graph YAML fetching
// ---------------------------------------------------------------------------

/// Fetch each target's primary compose file through its node's helper
/// (`compose.locate`, then `file.read`), returning a `BTreeMap<key, yaml>`
/// suitable for `ProjectGraph::build`.
///
/// A failure for an individual target is tolerated: the target's YAML is
/// set to an empty string so it still appears in the graph (with no deps) and
/// a warning is printed to stderr.
pub async fn fetch_yaml_for_targets(
    runner: Arc<dyn SshRunner>,
    targets: &[ComposeTarget],
) -> BTreeMap<String, String> {
    let futures: Vec<_> = targets
        .iter()
        .map(|t| {
            let runner = Arc::clone(&runner);
            async move {
                match fetch_compose_yaml(
                    runner.as_ref(),
                    &t.ssh_host,
                    &t.ssh_user,
                    crate::CLI_CALLER,
                    &t.project,
                )
                .await
                {
                    Ok(yaml) => (t.key.clone(), yaml),
                    Err(e) => {
                        eprintln!(
                            "warning: could not fetch compose YAML for '{}' ({}): {}",
                            t.key,
                            t.compose_path,
                            hlctrl_core::error::error_chain(&e)
                        );
                        (t.key.clone(), String::new())
                    }
                }
            }
        })
        .collect();

    let pairs = join_all(futures).await;
    pairs.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Headless event printer
// ---------------------------------------------------------------------------

/// Render a single `RunEvent` to a human-readable string.
///
/// This function is pure (no I/O) so it can be tested directly.
pub fn render_event(ev: &RunEvent) -> Option<String> {
    // Every piece of node- or container-derived text is escaped for the
    // terminal (`display_escape`); the event itself is left as it is.
    let one = |s: &str| escape_line(s).into_owned();
    match ev {
        RunEvent::Started { key, .. } => Some(format!("[{}] started", one(key))),
        RunEvent::Waiting { key } => Some(format!("[{}] waiting for dependencies", one(key))),
        RunEvent::Skipped { key, reason } => {
            Some(format!("[{}] skipped: {}", one(key), one(reason)))
        }
        RunEvent::Output {
            key,
            line,
            is_stderr,
        } => {
            let prefix = if *is_stderr { "!" } else { " " };
            Some(format!("[{}]{prefix} {}", one(key), one(line)))
        }
        RunEvent::Progress {
            key,
            id,
            status,
            text,
            percent,
            ..
        } => {
            // Condense progress lines: id, compose's own word for the step
            // (Restarting, Recreated, ...), status and optional percent.
            let pct_str = percent.map(|p| format!(" {p}%")).unwrap_or_default();
            Some(format!(
                "[{}] {}: {} ({}){pct_str}",
                one(key),
                one(id),
                one(text),
                one(status)
            ))
        }
        RunEvent::Completed { result } => {
            let key = one(&result.key);
            if result.success {
                Some(format!("[{key}] completed OK ({} ms)", result.duration_ms))
            } else {
                // A rebuild with build options is two steps: say which one
                // failed.
                let stage = result
                    .stage
                    .map(|s| format!(" in the {} step", s.as_str()))
                    .unwrap_or_default();
                let mut line = format!(
                    "[{key}] FAILED{stage} (exit {}): {}",
                    result.exit_code,
                    escape_text(&result.stderr)
                );
                // A policy refusal's hints, one per line under the failure.
                if let Some(body) = &result.error {
                    for hint in crate::node_cmds::render_hints(body).lines() {
                        line.push_str(&format!("\n[{key}] {}", escape_line(hint)));
                    }
                }
                Some(line)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub mod tests {
    use super::*;
    use hlctrl_core::priv_client::testing::{FakeHelper, RuntimeFixture, policy};
    use hlctrl_core::test_nodes::Nodes;
    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::docker_ops::{
        ComposeDiscover, ComposeLocate, ComposeNetworks, ComposeRun, ContainerRow,
        DiscoveredProject as Found, DockerPs, LocateResult, NetworkSpec, NetworksReport,
        ProjectNetwork, ProjectSource, PsFilter,
    };
    use hlctrl_priv::proto::error::{ErrorKind, HelperError};
    use hlctrl_priv::proto::types::{PathRef, ProjectName, RelPath, RootName};

    // -----------------------------------------------------------------------
    // op_to_cmd mapping
    // -----------------------------------------------------------------------

    #[test]
    fn test_op_to_cmd_up() {
        assert_eq!(
            op_to_cmd(ComposeOp::Up, None, BuildOpts::default()),
            Some(ComposeCmd::Up)
        );
    }

    #[test]
    fn test_op_to_cmd_down() {
        assert_eq!(
            op_to_cmd(ComposeOp::Down, None, BuildOpts::default()),
            Some(ComposeCmd::Down)
        );
    }

    #[test]
    fn test_op_to_cmd_pull() {
        assert_eq!(
            op_to_cmd(ComposeOp::Pull, None, BuildOpts::default()),
            Some(ComposeCmd::Pull)
        );
    }

    #[test]
    fn test_op_to_cmd_start() {
        assert_eq!(
            op_to_cmd(ComposeOp::Start, None, BuildOpts::default()),
            Some(ComposeCmd::Start)
        );
    }

    #[test]
    fn test_op_to_cmd_restart() {
        assert_eq!(
            op_to_cmd(ComposeOp::Restart, None, BuildOpts::default()),
            Some(ComposeCmd::Restart)
        );
    }

    #[test]
    fn test_op_to_cmd_stop() {
        assert_eq!(
            op_to_cmd(ComposeOp::Stop, None, BuildOpts::default()),
            Some(ComposeCmd::Stop)
        );
    }

    #[test]
    fn test_op_to_cmd_rebuild() {
        assert_eq!(
            op_to_cmd(ComposeOp::Rebuild, None, BuildOpts::default()),
            Some(ComposeCmd::Rebuild(BuildOpts::default()))
        );
        let b = BuildOpts {
            no_cache: true,
            pull: true,
        };
        assert_eq!(
            op_to_cmd(ComposeOp::Rebuild, None, b),
            Some(ComposeCmd::Rebuild(b))
        );
    }

    #[test]
    fn test_op_to_cmd_rm() {
        assert_eq!(
            op_to_cmd(ComposeOp::Rm, None, BuildOpts::default()),
            Some(ComposeCmd::Rm)
        );
    }

    #[test]
    fn test_op_to_cmd_rmi() {
        assert_eq!(
            op_to_cmd(ComposeOp::Rmi, None, BuildOpts::default()),
            Some(ComposeCmd::Rmi)
        );
    }

    #[test]
    fn test_op_to_cmd_check_is_none() {
        assert_eq!(
            op_to_cmd(ComposeOp::Check, None, BuildOpts::default()),
            None
        );
    }

    #[test]
    fn test_op_to_cmd_kill_carries_its_signal_or_the_default() {
        assert_eq!(
            op_to_cmd(ComposeOp::Kill, Some(Signal::Hup), BuildOpts::default()),
            Some(ComposeCmd::Kill(Signal::Hup))
        );
        assert_eq!(
            op_to_cmd(ComposeOp::Kill, None, BuildOpts::default()),
            Some(ComposeCmd::Kill(Signal::Kill))
        );
        assert_eq!(op_name(ComposeOp::Kill), "kill");
        assert_eq!(parse_signal("USR2"), Ok(Signal::Usr2));
        for bad in ["SIGUSR2", "usr2", "12", ""] {
            assert!(parse_signal(bad).is_err(), "{bad:?}");
        }
    }

    /// Every compose verb that writes a changelog entry tags it with an op the
    /// changelog prune counts as automatic (`changelog::AUTO_OPS`); `check`
    /// and `standards` write none.
    #[test]
    fn compose_verbs_are_auto_changelog_ops() {
        use clap::ValueEnum;
        for &op in ComposeOp::value_variants() {
            if matches!(op, ComposeOp::Check | ComposeOp::Standards) {
                continue;
            }
            assert!(
                hlctrl_core::changelog::is_auto_op("docker", op_name(op)),
                "{}",
                op_name(op)
            );
        }
    }

    // -----------------------------------------------------------------------
    // TargetSelection::validate — selector validation
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_no_selector_errors() {
        let result = TargetSelection::validate(None, None, false, vec![], vec![]);
        assert!(result.is_err(), "expected error with no selectors");
        assert!(result.unwrap_err().to_string().contains("required"));
    }

    #[test]
    fn test_validate_all_nodes_with_service_errors() {
        let result =
            TargetSelection::validate(Some("myapp".to_string()), None, true, vec![], vec![]);
        assert!(
            result.is_err(),
            "expected error combining --all-nodes with service"
        );
    }

    #[test]
    fn test_validate_all_nodes_with_node_errors() {
        let result =
            TargetSelection::validate(None, Some("box4".to_string()), true, vec![], vec![]);
        assert!(
            result.is_err(),
            "expected error combining --all-nodes with --node"
        );
    }

    #[test]
    fn services_need_a_service_target_and_an_op_that_takes_them() {
        let svc = || {
            TargetSelection::validate(Some("myapp".to_string()), None, false, vec![], vec![])
                .unwrap()
        };
        let names = || vec!["web".to_string(), "db".to_string()];
        for op in [ComposeOp::Start, ComposeOp::Restart, ComposeOp::Stop] {
            let sel = svc().with_services(op, names()).unwrap();
            assert_eq!(sel.services, names(), "{op:?}");
        }
        assert!(
            svc()
                .with_services(ComposeOp::Up, vec![])
                .unwrap()
                .services
                .is_empty()
        );

        for op in [ComposeOp::Down, ComposeOp::Rmi, ComposeOp::Check] {
            assert!(svc().with_services(op, names()).is_err(), "{op:?}");
        }
        let node =
            TargetSelection::validate(None, Some("box4".into()), false, vec![], vec![]).unwrap();
        assert!(node.with_services(ComposeOp::Up, names()).is_err());
        let all = TargetSelection::validate(None, None, true, vec![], vec![]).unwrap();
        assert!(all.with_services(ComposeOp::Up, names()).is_err());

        for bad in ["w*", "-x", "a b", "", "web;rm"] {
            assert!(
                svc()
                    .with_services(ComposeOp::Up, vec![bad.to_string()])
                    .is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn services_are_capped_at_the_run_maximum() {
        let svc = || {
            TargetSelection::validate(Some("myapp".to_string()), None, false, vec![], vec![])
                .unwrap()
        };
        let names = |n: usize| (0..n).map(|i| format!("svc{i}")).collect::<Vec<_>>();
        let max = 64;

        let sel = svc().with_services(ComposeOp::Up, names(max)).unwrap();
        assert_eq!(sel.services.len(), max);

        let err = svc()
            .with_services(ComposeOp::Up, names(max + 1))
            .expect_err("65 services is over the cap");
        assert!(
            matches!(
                err.downcast_ref::<hlctrl_core::error::HlError>(),
                Some(hlctrl_core::error::HlError::InvalidInput { .. })
            ),
            "{err:?}"
        );
    }

    #[test]
    fn test_validate_service_only() {
        let sel = TargetSelection::validate(Some("myapp".to_string()), None, false, vec![], vec![])
            .unwrap();
        assert!(matches!(
            sel.primary,
            PrimarySelector::Service { service, .. } if service == "myapp"
        ));
    }

    #[test]
    fn test_validate_service_with_node_disambiguation() {
        // service + --node is the disambiguation case — should succeed
        let sel = TargetSelection::validate(
            Some("myapp".to_string()),
            Some("box4".to_string()),
            false,
            vec![],
            vec![],
        )
        .unwrap();
        assert!(matches!(
            &sel.primary,
            PrimarySelector::Service { service, node: Some(n) }
            if service == "myapp" && n == "box4"
        ));
    }

    #[test]
    fn test_validate_node_only() {
        let sel = TargetSelection::validate(None, Some("box4".to_string()), false, vec![], vec![])
            .unwrap();
        assert!(matches!(&sel.primary, PrimarySelector::Node(n) if n == "box4"));
    }

    #[test]
    fn test_validate_all_nodes() {
        let sel = TargetSelection::validate(None, None, true, vec![], vec![]).unwrap();
        assert!(matches!(sel.primary, PrimarySelector::AllNodes));
    }

    #[test]
    fn test_validate_stores_globs() {
        let sel = TargetSelection::validate(
            None,
            None,
            true,
            vec!["box4/*".to_string()],
            vec!["*/test".to_string()],
        )
        .unwrap();
        assert_eq!(sel.include, vec!["box4/*"]);
        assert_eq!(sel.exclude, vec!["*/test"]);
    }

    // -----------------------------------------------------------------------
    // build_targets — node path (via mock discover_projects_on_node)
    // -----------------------------------------------------------------------

    // Note: testing the node path requires an inventory with a docker_root.
    // We test it by providing a scripted runner that returns canned find output.

    const INV_YAML: &str = r#"
nodes:
  box4:
    ssh_host: box4.lan
    ssh_user: alice
    docker_root: /docker
    enabled: true
  nodeB:
    ssh_host: nodeb.lan
    ssh_user: bob
    docker_root: /srv/docker
    enabled: true
  nodisroot:
    ssh_host: nodisroot.lan
    ssh_user: carol
    docker_root: null
    enabled: true
  disabled:
    ssh_host: disabled.lan
    ssh_user: dave
    docker_root: /docker
    enabled: false
"#;

    fn test_inv() -> Inventory {
        Inventory::from_str(INV_YAML).expect("fixture must parse")
    }

    fn test_cfg() -> Config {
        Config::with_state_root("/data/homelab-state")
    }

    fn row(name: &str, project: &str, service: &str, compose_path: &str) -> ContainerRow {
        ContainerRow {
            id: "0".repeat(64),
            name: name.into(),
            state: "running".into(),
            status: "Up 1 day".into(),
            image: format!("{name}:latest"),
            project: Some(project.into()),
            service: Some(service.into()),
            working_dir: Some(format!("/docker/{project}")),
            config_files: Some(vec![compose_path.into()]),
            ports: vec![],
        }
    }

    /// A helper whose project root `docker` is at `root`, holding
    /// `projects` (each `<root>/<project>/docker-compose.yml`).
    fn discover_helper(root: &'static str, projects: &[&'static str]) -> FakeHelper {
        let found: Vec<Found> = projects
            .iter()
            .map(|p| Found {
                project: ProjectName::parse(p).unwrap(),
                root: RootName::parse("docker").unwrap(),
                dir: PathRef {
                    root: RootName::parse("docker").unwrap(),
                    rel: RelPath::parse(p).unwrap(),
                },
                files: vec![RelPath::parse("docker-compose.yml").unwrap()],
                from: ProjectSource::Probe,
            })
            .collect();
        let h = FakeHelper::new();
        h.with_policy(policy(&[("docker", root, true)], FsSection::default()));
        h.on::<ComposeDiscover, _>(move |_| {
            Ok(hlctrl_priv::proto::docker_ops::DiscoverResult {
                projects: found.clone(),
                skipped: Vec::new(),
            })
        });
        h
    }

    fn box4() -> FakeHelper {
        discover_helper("/docker", &["myapp", "web"])
    }

    fn nodeb() -> FakeHelper {
        discover_helper("/srv/docker", &["api"])
    }

    // -----------------------------------------------------------------------
    // build_targets_single_service (Gap 5): the single-service path must
    // label the resolved `ComposeTarget` by the compose PROJECT, not by the
    // representative container's service name or the originally queried
    // service.
    // -----------------------------------------------------------------------

    /// A directory discovery skipped is reported, with its root, name and
    /// reason, never dropped.
    #[test]
    fn a_skipped_directory_is_reported_with_its_reason() {
        let s = hlctrl_priv::proto::docker_ops::SkippedDir {
            root: RootName::parse("docker").unwrap(),
            name: ".trash".into(),
            reason: hlctrl_priv::proto::docker_ops::SkipReason::Hidden,
        };
        assert_eq!(
            skipped_line("box4", &s),
            "warning: node 'box4': docker/.trash is not a compose project target (hidden)"
        );
    }

    /// Issue #54, CLI side: querying a multi-service project by one of its
    /// non-project-named services ("web", not "myapp") must still produce a
    /// `ComposeTarget` keyed by the project ("myapp"), matching the labelling
    /// contract `build_targets_single_service` documents (`project`, not
    /// `service`, in `ComposeTarget::new`'s second slot).
    #[tokio::test]
    async fn build_targets_single_service_labels_target_by_project_not_service() {
        let compose_path = "/docker/myapp/docker-compose.yml";
        let rows = vec![
            row("myapp-web", "myapp", "web", compose_path),
            row("myapp-db", "myapp", "db", compose_path),
        ];
        // Only the service-label filter matches; the project-label filter
        // (queried as "web", which is not the project) finds nothing.
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(move |p| {
            Ok(match &p.filter {
                PsFilter::Service(s) if s.as_str() == "web" => rows.clone(),
                _ => vec![],
            })
        });
        // Every other enabled node runs nothing.
        let empty = || {
            let h = FakeHelper::new();
            h.on::<DockerPs, _>(|_| Ok(vec![]));
            h
        };
        let runner = Nodes::new()
            .up("box4.lan", h)
            .up("nodeb.lan", empty())
            .up("nodisroot.lan", empty());

        let targets = build_targets_single_service(
            &runner,
            &test_inv(),
            &test_cfg(),
            "web",
            None,
            ComposeOp::Start,
            &[],
        )
        .await
        .expect("must resolve the multi-service project to one location")
        .0;

        assert_eq!(
            targets.len(),
            1,
            "one shared compose_path must collapse to one target; got: {targets:?}"
        );
        let t = &targets[0];
        assert_eq!(
            t.project, "myapp",
            "ComposeTarget.project must be the compose project, not the queried \
             service or the representative container's service; got: {t:?}"
        );
        assert_eq!(
            t.key, "box4/myapp",
            "ComposeTarget.key must be keyed by <node>/<project>; got: {t:?}"
        );
    }

    /// #356, the CLI path: `hlctrl compose rm <service>` narrows to that
    /// service, `rm <project>` stays the whole project, and `--services` wins
    /// over the narrowing. Proven by the `compose.run` the helper records and
    /// by the match the command reports.
    #[tokio::test]
    async fn compose_rm_narrows_to_the_service_and_a_project_name_does_not() {
        use hlctrl_priv::proto::docker_ops::{ComposeRun, ExitResult};
        use hlctrl_priv::proto::method::Method;
        let compose_path = "/docker/myapp/docker-compose.yml";
        let rows = vec![
            row("myapp-web", "myapp", "web", compose_path),
            row("myapp-db", "myapp", "db", compose_path),
        ];
        let helper = || {
            let rows = rows.clone();
            let h = FakeHelper::new();
            h.on::<DockerPs, _>(move |p| {
                Ok(match &p.filter {
                    PsFilter::Service(s) => rows
                        .iter()
                        .filter(|r| r.service.as_deref() == Some(s.as_str()))
                        .cloned()
                        .collect(),
                    PsFilter::Project(pr) if pr.as_str() == "myapp" => rows.clone(),
                    _ => vec![],
                })
            });
            h.on::<ComposeRun, _>(|_| {
                Ok(ExitResult {
                    exit_code: 0,
                    redactions: 0,
                })
            });
            h
        };
        let empty = || {
            let h = FakeHelper::new();
            h.on::<DockerPs, _>(|_| Ok(vec![]));
            h
        };
        let cmd = op_to_cmd(ComposeOp::Rm, None, BuildOpts::default()).unwrap();

        // (a) `hlctrl compose rm web`: narrowed to `web`.
        let h = helper();
        let runner = Nodes::new()
            .up("box4.lan", h.clone())
            .up("nodeb.lan", empty())
            .up("nodisroot.lan", empty());
        let sel = TargetSelection {
            primary: PrimarySelector::Service {
                service: "web".to_string(),
                node: None,
            },
            include: vec![],
            exclude: vec![],
            services: vec![],
        };
        let resolved = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Rm)
            .await
            .expect("rm of a service resolves");
        assert_eq!(
            resolved.matched,
            Some(TargetMatch {
                project: "myapp".into(),
                matched_as: MatchedAs::Service,
                narrowed_to: Some(vec!["web".into()]),
            }),
            "{:?}",
            resolved.matched
        );
        assert_eq!(resolved.targets[0].services, ["web".to_string()]);
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        hlctrl_compose::dispatch::run_compose_streaming(&h, &resolved.targets[0], cmd, tx)
            .await
            .expect("the run completes");
        assert_eq!(
            h.calls_of(Method::ComposeRun)[0].params,
            serde_json::json!({"role": "admin", "project": "myapp", "verb": "rm",
                               "services": ["web"]}),
            "rm of a service must reach the helper narrowed to that service"
        );

        // (b) `hlctrl compose rm myapp`: the whole project, matched as the project.
        let h = helper();
        let runner = Nodes::new()
            .up("box4.lan", h.clone())
            .up("nodeb.lan", empty())
            .up("nodisroot.lan", empty());
        let sel = TargetSelection {
            primary: PrimarySelector::Service {
                service: "myapp".to_string(),
                node: None,
            },
            include: vec![],
            exclude: vec![],
            services: vec![],
        };
        let resolved = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Rm)
            .await
            .expect("rm of a project resolves");
        assert_eq!(
            resolved.matched,
            Some(TargetMatch {
                project: "myapp".into(),
                matched_as: MatchedAs::Project,
                narrowed_to: None,
            }),
            "{:?}",
            resolved.matched
        );
        assert!(resolved.targets[0].services.is_empty());
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        hlctrl_compose::dispatch::run_compose_streaming(&h, &resolved.targets[0], cmd, tx)
            .await
            .expect("the run completes");
        assert_eq!(
            h.calls_of(Method::ComposeRun)[0].params,
            serde_json::json!({"role": "admin", "project": "myapp", "verb": "rm"})
        );

        // (g) `--services db` wins: the run names `db`, not the queried `web`.
        let h = helper();
        let runner = Nodes::new()
            .up("box4.lan", h.clone())
            .up("nodeb.lan", empty())
            .up("nodisroot.lan", empty());
        let sel = TargetSelection {
            primary: PrimarySelector::Service {
                service: "web".to_string(),
                node: None,
            },
            include: vec![],
            exclude: vec![],
            services: vec!["db".to_string()],
        };
        let resolved = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Rm)
            .await
            .expect("rm with --services resolves");
        assert_eq!(
            resolved.matched,
            Some(TargetMatch {
                project: "myapp".into(),
                matched_as: MatchedAs::Service,
                narrowed_to: None,
            }),
            "{:?}",
            resolved.matched
        );
        assert_eq!(resolved.targets[0].services, ["db".to_string()]);
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        hlctrl_compose::dispatch::run_compose_streaming(&h, &resolved.targets[0], cmd, tx)
            .await
            .expect("the run completes");
        assert_eq!(
            h.calls_of(Method::ComposeRun)[0].params,
            serde_json::json!({"role": "admin", "project": "myapp", "verb": "rm",
                               "services": ["db"]})
        );
    }

    /// The one line the human render shows for each way a name can match.
    #[test]
    fn the_target_line_says_what_the_name_matched_and_what_the_verb_narrows_to() {
        let narrowed = TargetMatch {
            project: "myapp".into(),
            matched_as: MatchedAs::Service,
            narrowed_to: Some(vec!["web".into()]),
        };
        assert_eq!(
            target_line("rm", &narrowed),
            "matched service web of project myapp: rm narrowed to web"
        );
        let whole = TargetMatch {
            project: "myapp".into(),
            matched_as: MatchedAs::Project,
            narrowed_to: None,
        };
        assert_eq!(
            target_line("down", &whole),
            "matched project myapp: down acts on the whole project"
        );
        let unmatched = TargetMatch {
            project: "myapp".into(),
            matched_as: MatchedAs::Container,
            narrowed_to: None,
        };
        assert_eq!(
            target_line("rmi", &unmatched),
            "matched a container of project myapp: rmi acts on the whole project, \
             not only what the name matched"
        );
        // A name the node reported is shown escaped, never obeyed.
        let forged = TargetMatch {
            project: "my\u{1b}app".into(),
            matched_as: MatchedAs::Project,
            narrowed_to: None,
        };
        assert!(
            !target_line("rm", &forged).contains('\u{1b}'),
            "the line escapes the node's name"
        );
    }

    #[tokio::test]
    async fn build_targets_node_path_returns_discovered_projects() {
        let runner = Nodes::new().up("box4.lan", box4());

        let sel = TargetSelection {
            primary: PrimarySelector::Node("box4".to_string()),
            include: vec![],
            exclude: vec![],
            services: vec![],
        };

        let targets = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Up)
            .await
            .unwrap()
            .targets;

        assert_eq!(targets.len(), 2, "expected 2 targets; got: {targets:?}");
        let keys: Vec<&str> = targets.iter().map(|t| t.key.as_str()).collect();
        assert!(keys.contains(&"box4/myapp"), "expected box4/myapp");
        assert!(keys.contains(&"box4/web"), "expected box4/web");
    }

    #[tokio::test]
    async fn build_targets_node_path_correct_fields() {
        let runner = Nodes::new().up("box4.lan", box4());

        let sel = TargetSelection {
            primary: PrimarySelector::Node("box4".to_string()),
            include: vec![],
            exclude: vec![],
            services: vec![],
        };

        let targets = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Up)
            .await
            .unwrap()
            .targets;

        let myapp = targets.iter().find(|t| t.project == "myapp").unwrap();
        assert_eq!(myapp.ssh_host, "box4.lan");
        // The connection user comes from `Config::deploy_user` (HL_SSH_USER),
        // NOT from the node's inventory `ssh_user` — the fixture deliberately
        // sets box4's inventory ssh_user to "alice" so this assertion fails if
        // the two sources are ever transposed.  Inventory's `ssh_user` is the
        // *human* login (inventory.rs) and must never reach an ssh invocation.
        assert_eq!(myapp.ssh_user, "hlctrl");
        assert_eq!(myapp.compose_path, "/docker/myapp/docker-compose.yml");
    }

    #[tokio::test]
    async fn build_targets_node_path_with_include_filter() {
        let runner = Nodes::new().up("box4.lan", box4());

        let sel = TargetSelection {
            primary: PrimarySelector::Node("box4".to_string()),
            include: vec!["box4/web".to_string()],
            exclude: vec![],
            services: vec![],
        };

        let targets = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Up)
            .await
            .unwrap()
            .targets;

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].key, "box4/web");
    }

    /// An invalid glob, include or exclude, is refused before any node is
    /// asked (the runner has no node up, so a discovery would fail otherwise).
    #[tokio::test]
    async fn build_targets_refuses_an_invalid_glob_before_discovery() {
        for (include, exclude) in [
            (vec![], vec!["[bad".to_string()]),
            (vec!["[bad".to_string()], vec![]),
        ] {
            let sel = TargetSelection {
                primary: PrimarySelector::Node("box4".to_string()),
                include,
                exclude,
                services: vec![],
            };
            let err = build_targets(&Nodes::new(), &test_inv(), &test_cfg(), &sel, ComposeOp::Up)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("[bad"), "{err}");
        }
    }

    #[tokio::test]
    async fn build_targets_node_path_with_exclude_filter() {
        let runner = Nodes::new().up("box4.lan", box4());

        let sel = TargetSelection {
            primary: PrimarySelector::Node("box4".to_string()),
            include: vec![],
            exclude: vec!["box4/web".to_string()],
            services: vec![],
        };

        let targets = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Up)
            .await
            .unwrap()
            .targets;

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].key, "box4/myapp");
    }

    #[tokio::test]
    async fn build_targets_all_nodes_path() {
        // Both box4 and nodeB have docker_root; nodisroot has no docker_root
        // and should be skipped (it has no helper here: asking it would fail
        // and print a warning, not add targets); disabled node should be
        // skipped.
        let runner = Nodes::new().up("box4.lan", box4()).up("nodeb.lan", nodeb());

        let sel = TargetSelection {
            primary: PrimarySelector::AllNodes,
            include: vec![],
            exclude: vec![],
            services: vec![],
        };

        let targets = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Up)
            .await
            .unwrap()
            .targets;

        // box4: 2 projects, nodeB: 1 project
        assert_eq!(targets.len(), 3, "expected 3 targets; got: {targets:?}");
        let keys: Vec<&str> = targets.iter().map(|t| t.key.as_str()).collect();
        assert!(keys.contains(&"box4/myapp"));
        assert!(keys.contains(&"box4/web"));
        assert!(keys.contains(&"nodeB/api"));
        let api = targets.iter().find(|t| t.key == "nodeB/api").unwrap();
        assert_eq!(api.compose_path, "/srv/docker/api/docker-compose.yml");
    }

    #[tokio::test]
    async fn build_targets_unknown_node_errors() {
        let runner = Nodes::new();
        let sel = TargetSelection {
            primary: PrimarySelector::Node("nonexistent".to_string()),
            include: vec![],
            exclude: vec![],
            services: vec![],
        };
        let result = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Up).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("nonexistent"));
    }

    #[tokio::test]
    async fn build_targets_disabled_node_errors() {
        let runner = Nodes::new();
        let sel = TargetSelection {
            primary: PrimarySelector::Node("disabled".to_string()),
            include: vec![],
            exclude: vec![],
            services: vec![],
        };
        let result = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Up).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("disabled"));
    }

    #[tokio::test]
    async fn build_targets_node_with_no_docker_root_errors() {
        let runner = Nodes::new();
        let sel = TargetSelection {
            primary: PrimarySelector::Node("nodisroot".to_string()),
            include: vec![],
            exclude: vec![],
            services: vec![],
        };
        let result = build_targets(&runner, &test_inv(), &test_cfg(), &sel, ComposeOp::Up).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("docker_root"));
    }

    // -----------------------------------------------------------------------
    // fetch_yaml_for_targets
    // -----------------------------------------------------------------------

    /// Each target's project is located and its primary file read through
    /// the helper — a real `file.read` over a tempdir root.
    #[tokio::test]
    async fn fetch_yaml_returns_content_for_each_target() {
        let Some(fx) = RuntimeFixture::new(
            |t| {
                for (p, y) in [
                    ("myapp", "services:\n  app:\n    image: myapp:latest\n"),
                    ("web", "services:\n  web:\n    image: nginx:latest\n"),
                ] {
                    std::fs::create_dir_all(t.join("apps").join(p)).unwrap();
                    std::fs::write(t.join("apps").join(p).join("docker-compose.yml"), y).unwrap();
                }
            },
            "roots:\n  apps:\n    path: \"{root}/apps\"\n    projects: true\nfs:\n  allow_paths:\n    - \"{root}/apps/**\"\n",
        ) else {
            return;
        };
        let h = fx.helper();
        h.on::<ComposeLocate, _>(|p| {
            Ok(LocateResult {
                dir: PathRef {
                    root: RootName::parse("apps").unwrap(),
                    rel: RelPath::parse(p.project.as_str()).unwrap(),
                },
                files: vec![RelPath::parse("docker-compose.yml").unwrap()],
                from: ProjectSource::Probe,
            })
        });
        let t1 = ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "deploy",
            "/docker/myapp/docker-compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );
        let t2 = ComposeTarget::new(
            "box4",
            "web",
            "box4.lan",
            "deploy",
            "/docker/web/docker-compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );

        let map = fetch_yaml_for_targets(Arc::new(h), &[t1, t2]).await;

        assert_eq!(map.len(), 2);
        assert!(map["box4/myapp"].contains("myapp:latest"));
        assert!(map["box4/web"].contains("nginx:latest"));
    }

    #[tokio::test]
    async fn fetch_yaml_tolerates_a_failed_read() {
        let t = ComposeTarget::new(
            "box4",
            "broken",
            "box4.lan",
            "deploy",
            "/docker/broken/docker-compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );

        // The helper cannot locate the project — should produce an empty entry.
        let h = FakeHelper::new();
        h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no project")));

        let map = fetch_yaml_for_targets(Arc::new(h), &[t]).await;
        // Should produce an entry with empty YAML — does not panic or error.
        assert!(map.contains_key("box4/broken"));
        assert!(map["box4/broken"].is_empty());
    }

    // -----------------------------------------------------------------------
    // render_event
    // -----------------------------------------------------------------------

    /// Terminal control sequences in node-derived text are shown, never sent:
    /// no arm of `render_event` lets one through.
    #[test]
    fn render_event_escapes_terminal_control_sequences() {
        use hlctrl_compose::event::ComposeResult;
        let osc = "\u{1b}]52;c;aGk=\u{7}";
        let shown = |ev: &RunEvent| render_event(ev).unwrap();
        let clean = |s: &str| {
            assert!(
                !s.chars().any(|c| c.is_control() && c != '\n'),
                "control character in {s:?}"
            );
            assert!(s.contains("\\u{1b}]52;c;aGk="), "{s:?}");
        };
        clean(&shown(&RunEvent::Output {
            key: "a/b".into(),
            line: format!("x{osc}"),
            is_stderr: false,
        }));
        clean(&shown(&RunEvent::Progress {
            key: "a/b".into(),
            id: format!("i{osc}"),
            parent_id: None,
            status: "s".into(),
            text: "t".into(),
            current: None,
            total: None,
            percent: None,
        }));
        clean(&shown(&RunEvent::Progress {
            key: "a/b".into(),
            id: "i".into(),
            parent_id: None,
            status: "s".into(),
            text: format!("t{osc}"),
            current: None,
            total: None,
            percent: None,
        }));
        clean(&shown(&RunEvent::Skipped {
            key: "a/b".into(),
            reason: osc.into(),
        }));
        let failed = RunEvent::Completed {
            result: ComposeResult {
                key: "a/b".into(),
                node: "a".into(),
                project: "b".into(),
                success: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("first\n{osc}\nlast"),
                duration_ms: 1,
                containers: Vec::new(),
                image_status: None,
                lock_busy: false,
                lock_failed: false,
                stage: None,
                dropped_lines: 0,
                without_profiles: false,
                error: None,
            },
        };
        let s = shown(&failed);
        clean(&s);
        // Multi-line stderr keeps its own line breaks.
        assert!(s.contains("first\n") && s.contains("\nlast"), "{s:?}");
    }

    #[test]
    fn a_skipped_directory_name_with_a_control_character_is_escaped() {
        let s = hlctrl_priv::proto::docker_ops::SkippedDir {
            root: RootName::parse("docker").unwrap(),
            name: "x\u{1b}[2Jy".into(),
            reason: hlctrl_priv::proto::docker_ops::SkipReason::Hidden,
        };
        let line = skipped_line("box4", &s);
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(line.contains("x\\u{1b}[2Jy"), "{line}");
    }

    #[test]
    fn render_started_event() {
        let ev = RunEvent::Started {
            key: "box4/myapp".to_string(),
            node: "box4".to_string(),
            project: "myapp".to_string(),
            slot: 0,
        };
        let s = render_event(&ev).unwrap();
        assert!(s.contains("box4/myapp"), "key must appear; got: {s}");
        assert!(s.contains("started"), "must say started; got: {s}");
    }

    #[test]
    fn render_waiting_event() {
        let ev = RunEvent::Waiting {
            key: "box4/myapp".to_string(),
        };
        let s = render_event(&ev).unwrap();
        assert!(s.contains("box4/myapp"));
        assert!(s.contains("waiting"));
    }

    #[test]
    fn render_skipped_event() {
        let ev = RunEvent::Skipped {
            key: "box4/myapp".to_string(),
            reason: "dep failed".to_string(),
        };
        let s = render_event(&ev).unwrap();
        assert!(s.contains("box4/myapp"));
        assert!(s.contains("skipped"));
        assert!(s.contains("dep failed"));
    }

    #[test]
    fn render_output_stdout_event() {
        let ev = RunEvent::Output {
            key: "box4/myapp".to_string(),
            line: "pulling image...".to_string(),
            is_stderr: false,
        };
        let s = render_event(&ev).unwrap();
        assert!(s.contains("box4/myapp"));
        assert!(s.contains("pulling image..."));
    }

    #[test]
    fn render_output_stderr_event() {
        let ev = RunEvent::Output {
            key: "box4/myapp".to_string(),
            line: "warning: deprecated option".to_string(),
            is_stderr: true,
        };
        let s = render_event(&ev).unwrap();
        assert!(s.contains("!"), "stderr events get ! prefix; got: {s}");
        assert!(s.contains("warning: deprecated option"));
    }

    #[test]
    fn render_progress_event() {
        let ev = RunEvent::Progress {
            key: "box4/myapp".to_string(),
            id: "sha256:abc".to_string(),
            parent_id: None,
            status: "Pulling".to_string(),
            text: "layer".to_string(),
            current: Some(512),
            total: Some(1024),
            percent: Some(50),
        };
        let s = render_event(&ev).unwrap();
        assert!(s.contains("box4/myapp"));
        assert!(s.contains("Pulling"));
        assert!(s.contains("layer"), "compose's own word for the step");
        assert!(s.contains("50%"));
    }

    #[test]
    fn render_completed_success_event() {
        use hlctrl_compose::event::ComposeResult;
        let ev = RunEvent::Completed {
            result: ComposeResult {
                key: "box4/myapp".to_string(),
                node: "box4".to_string(),
                project: "myapp".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration_ms: 1234,
                containers: Vec::new(),
                image_status: None,
                lock_busy: false,
                lock_failed: false,
                stage: None,
                dropped_lines: 0,
                without_profiles: false,
                error: None,
            },
        };
        let s = render_event(&ev).unwrap();
        assert!(s.contains("box4/myapp"));
        assert!(s.contains("OK") || s.contains("completed"));
        assert!(s.contains("1234"));
    }

    /// #176: the CLI's `rebuild --no-cache --pull` reaches the helper as a
    /// `compose.build` and then the ordinary `compose.run` rebuild; a failed
    /// build stops before the `up`, and the failure line names the step.
    #[tokio::test]
    async fn rebuild_with_options_builds_then_runs_and_a_failed_build_names_its_step() {
        use hlctrl_compose::event::{ComposeResult, ComposeStage};
        use hlctrl_priv::proto::docker_ops::{
            ComposeBuild, ComposeLocate, ComposeRun, ExitResult, LocateResult, ProjectSource,
        };
        use hlctrl_priv::proto::method::Method;
        let locate = |h: &FakeHelper| {
            h.on::<ComposeLocate, _>(|_| {
                Ok(LocateResult {
                    dir: PathRef {
                        root: RootName::parse("apps").unwrap(),
                        rel: RelPath::parse("myapp").unwrap(),
                    },
                    files: vec![RelPath::parse("compose.yaml").unwrap()],
                    from: ProjectSource::Probe,
                })
            });
        };

        let target = ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "deploy",
            "/opt/myapp/docker-compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );
        let opts = BuildOpts {
            no_cache: true,
            pull: true,
        };
        let cmd = op_to_cmd(ComposeOp::Rebuild, None, opts).unwrap();

        let h = FakeHelper::new();
        locate(&h);
        h.on::<ComposeBuild, _>(|_| {
            Ok(ExitResult {
                exit_code: 0,
                redactions: 0,
            })
        });
        h.on::<ComposeRun, _>(|_| {
            Ok(ExitResult {
                exit_code: 0,
                redactions: 0,
            })
        });
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let r: ComposeResult =
            hlctrl_compose::dispatch::run_compose_streaming(&h, &target, cmd, tx)
                .await
                .unwrap();
        assert!(r.success);
        assert_eq!(
            h.methods(),
            [
                Method::ComposeLocate,
                Method::ComposeBuild,
                Method::ComposeRun
            ]
        );
        assert_eq!(
            h.calls_of(Method::ComposeBuild)[0].params,
            serde_json::json!({"project": "myapp", "no_cache": true, "pull": true, "role": "admin"})
        );

        let h = FakeHelper::new();
        locate(&h);
        h.on::<ComposeBuild, _>(|_| {
            Ok(ExitResult {
                exit_code: 2,
                redactions: 0,
            })
        });
        h.on::<ComposeRun, _>(|_| {
            Ok(ExitResult {
                exit_code: 0,
                redactions: 0,
            })
        });
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let r = hlctrl_compose::dispatch::run_compose_streaming(&h, &target, cmd, tx)
            .await
            .unwrap();
        assert!(!r.success);
        assert_eq!(r.stage, Some(ComposeStage::Build));
        assert_eq!(
            h.methods(),
            [Method::ComposeLocate, Method::ComposeBuild],
            "no up after a failed build"
        );
        let line = render_event(&RunEvent::Completed { result: r }).unwrap();
        assert!(line.contains("FAILED in the build step (exit 2)"), "{line}");
    }

    /// `compose rm --services ghost` where no container of `ghost` exists is
    /// a failed result carrying the `no_matching_containers` reason, and the
    /// failure line shows it; `rm` of the whole project stays a success.
    #[tokio::test]
    async fn rm_of_a_service_with_no_container_fails_with_its_reason() {
        use hlctrl_priv::proto::docker_ops::{ComposeRun, DockerPs, ExitResult};
        let target = ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "deploy",
            "/opt/myapp/docker-compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );
        let helper = || {
            let h = FakeHelper::new();
            h.on::<ComposeRun, _>(|_| {
                Ok(ExitResult {
                    exit_code: 0,
                    redactions: 0,
                })
            });
            h.on::<DockerPs, _>(|_| Ok(vec![]));
            h
        };
        let cmd = op_to_cmd(ComposeOp::Rm, None, BuildOpts::default()).unwrap();

        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let named = target.clone().with_services(vec!["ghost".into()]);
        let r = hlctrl_compose::dispatch::run_compose_streaming(&helper(), &named, cmd, tx)
            .await
            .unwrap();
        assert!(!r.success);
        let e = r.error.as_deref().expect("error");
        assert_eq!(e["error"], "no_matching_containers", "{e}");
        let line = render_event(&RunEvent::Completed { result: r }).unwrap();
        assert!(line.contains("no_matching_containers"), "{line}");

        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let r = hlctrl_compose::dispatch::run_compose_streaming(&helper(), &target, cmd, tx)
            .await
            .unwrap();
        assert!(r.success && r.error.is_none());
    }

    // -----------------------------------------------------------------------
    // The removal preflight (`--preflight`)
    // -----------------------------------------------------------------------

    /// A `docker.ps` row of the fixture's `myapp` on box4.
    fn pre_row(service: &str, state: &str, image: &str) -> ContainerRow {
        ContainerRow {
            id: format!("{:0>64}", service.len()),
            name: format!("myapp-{service}"),
            state: state.to_string(),
            status: state.to_string(),
            image: image.to_string(),
            project: Some("myapp".to_string()),
            service: Some(service.to_string()),
            working_dir: None,
            config_files: None,
            ports: vec![],
        }
    }

    /// A helper that lists `rows` and renders two of the project's networks:
    /// one compose owns, one external. It answers no `compose.run`: a
    /// preflight that ran one would have changed the node.
    fn pre_helper(rows: Vec<ContainerRow>) -> FakeHelper {
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(move |_| Ok(rows.clone()));
        h.on::<ComposeRun, _>(|_| panic!("a preflight runs no compose command"));
        h.on::<ComposeNetworks, _>(|_| {
            Ok(NetworksReport {
                ok: true,
                error: None,
                networks: vec![
                    ProjectNetwork {
                        key: "default".into(),
                        name: "myapp_default".into(),
                        external: false,
                        rendered: NetworkSpec::default(),
                        live: None,
                    },
                    ProjectNetwork {
                        key: "ext".into(),
                        name: "net-shared".into(),
                        external: true,
                        rendered: NetworkSpec::default(),
                        live: None,
                    },
                ],
                redactions: 0,
            })
        });
        h
    }

    /// `--preflight` is the three removal verbs and nothing else: an op that
    /// removes nothing has no plan to report, and the CLI refuses the flag
    /// for it.
    #[test]
    fn preflight_names_the_removal_verbs_only() {
        assert_eq!(remove_op(ComposeOp::Down), Some(discovery::RemoveOp::Down));
        assert_eq!(remove_op(ComposeOp::Rm), Some(discovery::RemoveOp::Rm));
        assert_eq!(remove_op(ComposeOp::Rmi), Some(discovery::RemoveOp::Rmi));
        for op in [
            ComposeOp::Up,
            ComposeOp::Pull,
            ComposeOp::Start,
            ComposeOp::Restart,
            ComposeOp::Stop,
            ComposeOp::Rebuild,
            ComposeOp::Kill,
            ComposeOp::Check,
            ComposeOp::Standards,
        ] {
            assert_eq!(remove_op(op), None, "{} removes nothing", op_name(op));
        }
    }

    /// The same core read for all three verbs, on the canned helper: `rm`
    /// keeps the running container and takes the stopped one, `down` stops
    /// everything and names the network compose owns (never the external
    /// one), `rmi` adds the images. Nothing reaches `compose.run`, and each
    /// report renders its lines.
    #[tokio::test]
    async fn preflight_reports_each_verb_and_runs_no_compose_command() {
        use hlctrl_core::caller::CallerRole;
        use hlctrl_core::discovery::RemoveOp;
        use hlctrl_priv::proto::method::Method;
        let rows = || {
            vec![
                pre_row("web", "running", "web:latest"),
                pre_row("web", "exited", "web:latest"),
                pre_row("db", "exited", "postgres:16"),
            ]
        };
        let pre = |verb: RemoveOp, services: &[&str]| {
            let h = pre_helper(rows());
            let runner = Nodes::new().up("box4.lan", h.clone());
            let services: Vec<String> = services.iter().map(|s| s.to_string()).collect();
            async move {
                let pre = discovery::remove_preflight(
                    &runner,
                    &test_inv(),
                    &test_cfg(),
                    "box4",
                    "myapp",
                    &CallerRole::Admin,
                    verb,
                    &services,
                    None,
                    &BTreeSet::new(),
                )
                .await
                .unwrap();
                let methods = h.methods();
                assert!(methods.contains(&Method::DockerPs), "{methods:?}");
                assert!(
                    !methods.contains(&Method::ComposeRun),
                    "a preflight removes nothing: {methods:?}"
                );
                assert!(h.sessions().is_empty(), "a preflight takes no lock");
                pre
            }
        };

        let rm = pre(RemoveOp::Rm, &["web"]).await;
        assert_eq!(rm.operation, "rm");
        assert_eq!(
            rm.containers
                .iter()
                .map(|c| (c.name.as_str(), c.state.as_str(), c.would))
                .collect::<Vec<_>>(),
            [
                ("myapp-web", "running", discovery::Would::KeepRunning),
                ("myapp-web", "exited", discovery::Would::Remove),
            ]
        );
        assert!(rm.images.is_none() && rm.networks.is_none(), "{rm:?}");
        let lines = preflight_lines("box4/myapp", &rm);
        assert_eq!(lines[0], "box4/myapp: myapp would rm");
        assert!(
            lines.contains(&"  myapp-web (web running) -> keep_running".to_string()),
            "{lines:?}"
        );
        assert!(lines.contains(&"  volumes: kept".to_string()), "{lines:?}");

        let down = pre(RemoveOp::Down, &[]).await;
        assert_eq!(down.operation, "down");
        assert_eq!(
            down.containers
                .iter()
                .filter(|c| c.would == discovery::Would::StopAndRemove)
                .count(),
            1,
            "{down:?}"
        );
        assert_eq!(
            down.networks.as_deref(),
            Some(&["myapp_default".to_string()][..])
        );
        assert!(down.networks_omitted.is_none(), "{down:?}");
        assert!(down.images.is_none(), "{down:?}");
        let lines = preflight_lines("box4/myapp", &down);
        assert!(
            lines.contains(&"  networks: myapp_default".to_string()),
            "{lines:?}"
        );

        let rmi = pre(RemoveOp::Rmi, &[]).await;
        assert_eq!(rmi.operation, "rmi");
        assert_eq!(
            rmi.images.as_deref(),
            Some(&["web:latest".to_string(), "postgres:16".to_string()][..])
        );
        assert_eq!(
            rmi.networks.as_deref(),
            Some(&["myapp_default".to_string()][..])
        );
        let lines = preflight_lines("box4/myapp", &rmi);
        assert!(
            lines.contains(&"  images: web:latest, postgres:16".to_string()),
            "{lines:?}"
        );
    }

    /// `down` over several projects names, per project and before the run, the
    /// stopped containers that need a network it takes, escaped; one the same
    /// run removes is not named. The preflight shows the same line, and `rm`
    /// reads nothing.
    #[tokio::test]
    async fn a_down_names_the_stopped_containers_that_lose_a_network() {
        use hlctrl_priv::proto::docker_ops::NetworkRow;
        let row = |project: &str, name: &str| ContainerRow {
            name: name.into(),
            project: Some(project.into()),
            ..pre_row("x", "exited", "x:latest")
        };
        let h = pre_helper(vec![
            row("myapp", "myapp-old"),
            row("second", "second-idle"),
            row("other", "other-idle"),
            row("other", "other\u{1b}[2J"),
        ]);
        h.with_networks(vec![NetworkRow {
            name: "myapp_default".into(),
            labels: [("com.docker.compose.project".into(), "myapp".into())].into(),
            ..Default::default()
        }]);
        h.with_stopped_containers(&[
            ("second-idle", &["myapp_default"], false),
            ("other-idle", &["myapp_default"], false),
        ]);
        let runner = Nodes::new().up("box4.lan", h.clone());
        let target = |project: &str| {
            ComposeTarget::new(
                "box4",
                project,
                "box4.lan",
                "hlctrl",
                "/p/compose.yaml",
                crate::CLI_CALLER,
            )
        };
        let targets = [target("myapp"), target("second")];
        let (inv, cfg) = (test_inv(), test_cfg());

        for op in [ComposeOp::Rm, ComposeOp::Stop] {
            let none = stopped_users_of(&runner, &inv, &cfg, op, &targets).await;
            assert!(none.is_empty() && h.methods().is_empty(), "{op:?}");
        }

        let found = stopped_users_of(&runner, &inv, &cfg, ComposeOp::Down, &targets).await;
        assert_eq!(found.len(), 2);
        let (t, needs) = &found[0];
        let lines = stopped_users_lines(t, needs);
        assert_eq!(
            lines[0],
            format!(
                "warning: {}: stopped containers need network myapp_default and cannot start \
                 without it: other-idle",
                t.key
            )
        );
        assert!(lines[1].contains("not checked: other\\u{1b}"), "{lines:?}");
        assert!(!lines.concat().contains('\u{1b}'), "{lines:?}");
        let v = stopped_users_json(t, needs);
        assert_eq!(v["project"], "myapp");
        assert_eq!(
            v["stopped_users"]["needs"],
            serde_json::json!([{"network": "myapp_default", "containers": ["other-idle"]}])
        );

        let pre = discovery::remove_preflight(
            &runner,
            &inv,
            &cfg,
            "box4",
            "myapp",
            &crate::CLI_CALLER,
            discovery::RemoveOp::Down,
            &[],
            None,
            &projects_on(&targets, "box4"),
        )
        .await
        .unwrap();
        let lines = preflight_lines("box4/myapp", &pre);
        assert!(
            lines.contains(
                &"  stopped containers need network myapp_default and cannot start without it: \
                  other-idle"
                    .to_string()
            ),
            "{lines:?}"
        );
        assert!(!lines.concat().contains('\u{1b}'), "{lines:?}");
    }

    /// What the rendering says when the call would be refused, when the
    /// networks are not the caller's to see, and when a name came off a node
    /// with an escape in it.
    #[test]
    fn preflight_lines_render_a_refusal_an_omission_and_an_escape() {
        use hlctrl_core::discovery::{RemoveOp, Would};
        let refused = discovery::RemovePreflight::refused(
            Some("box4"),
            "myapp",
            RemoveOp::Down,
            &hlctrl_core::HlError::SelfNetwork {
                message: "it would remove net-hlctrl, a network this server is attached to"
                    .to_string(),
                data: serde_json::Map::new(),
            },
        );
        let lines = preflight_lines("box4/myapp", &refused);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("  would refuse:") && l.contains("self_network")),
            "{lines:?}"
        );

        let mut omitted = discovery::RemovePreflight {
            node: Some("box4".into()),
            project: "myapp".into(),
            operation: "down".into(),
            target: None,
            containers: vec![discovery::ContainerWould {
                name: "myapp-we\u{1b}[2Jb".into(),
                service: "web".into(),
                state: "running".into(),
                would: Would::StopAndRemove,
            }],
            images: None,
            networks: None,
            networks_omitted: Some("admin only".into()),
            stopped_users: None,
            volumes: discovery::VOLUMES_KEPT,
            would_refuse: None,
        };
        let lines = preflight_lines("box4/myapp", &omitted);
        assert!(
            lines.contains(&"  networks: admin only".to_string()),
            "{lines:?}"
        );
        let shown = lines.join("\n");
        assert!(!shown.contains('\u{1b}'), "{shown:?}");
        assert!(shown.contains("\\u{1b}"), "{shown:?}");
        // An empty project says so rather than printing nothing.
        omitted.containers.clear();
        assert!(preflight_lines("box4/myapp", &omitted).contains(&"  no containers".to_string()));
    }

    #[test]
    fn render_completed_failure_event() {
        use hlctrl_compose::event::ComposeResult;
        let ev = RunEvent::Completed {
            result: ComposeResult {
                key: "box4/myapp".to_string(),
                node: "box4".to_string(),
                project: "myapp".to_string(),
                success: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "container crashed".to_string(),
                duration_ms: 500,
                containers: Vec::new(),
                image_status: None,
                lock_busy: false,
                lock_failed: false,
                stage: None,
                dropped_lines: 0,
                without_profiles: false,
                error: None,
            },
        };
        let s = render_event(&ev).unwrap();
        assert!(s.contains("box4/myapp"));
        assert!(s.contains("FAILED") || s.contains("failed") || s.contains("fail"));
        assert!(s.contains("container crashed"));
    }

    /// A `bind_denied` failure prints its hints under the failure line.
    #[test]
    fn render_completed_bind_denied_event_prints_its_hints() {
        use hlctrl_compose::event::ComposeResult;
        let refusal = hlctrl_core::HlError::Helper {
            node: "box4".into(),
            error: Box::new(
                HelperError::new(ErrorKind::BindDenied, "the bind policy refuses: ...").with(
                    "violations",
                    serde_json::json!([
                        {"service": "app", "kind": "bind", "path": "/etc", "rule": "not_allowed"},
                        {"service": "app", "kind": "bind", "path": "/srv", "rule": "not_allowed"},
                    ]),
                ),
            ),
        };
        let ev = RunEvent::Completed {
            result: ComposeResult {
                key: "box4/myapp".to_string(),
                node: "box4".to_string(),
                project: "myapp".to_string(),
                success: false,
                exit_code: -1,
                stdout: String::new(),
                stderr: refusal.to_string(),
                duration_ms: 5,
                containers: Vec::new(),
                image_status: None,
                lock_busy: false,
                lock_failed: false,
                stage: None,
                dropped_lines: 0,
                without_profiles: false,
                error: Some(Box::new(hlctrl_core::error::envelope(&refusal))),
            },
        };
        let s = render_event(&ev).unwrap();
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 3, "{s}");
        assert!(lines[0].starts_with("[box4/myapp] FAILED"), "{s}");
        assert_eq!(
            lines[1],
            format!("[box4/myapp] {}", hlctrl_core::hints::POLICY_NOTE)
        );
        assert!(
            lines[2].starts_with("[box4/myapp] hint (not_allowed): ")
                && lines[2].ends_with("(hlctrl usage --section bind-mounts)"),
            "{s}"
        );
    }

    // -----------------------------------------------------------------------
    // compose standards
    // -----------------------------------------------------------------------

    /// `compose standards` (and the warnings `up` prints) dry-run each
    /// target for the admin and report its findings as the tool does,
    /// escaped for the terminal; a finding never fails the command.
    #[tokio::test]
    async fn standards_reports_each_target_for_the_admin() {
        use hlctrl_priv::proto::docker_ops::{
            ComposeConfig, ConfigReport, StandardsFile, StandardsSources,
        };
        let h = FakeHelper::new();
        h.on::<ComposeConfig, _>(|_| {
            Ok(ConfigReport {
                ok: true,
                standards: Some(StandardsSources {
                    project_dir: "/p/myapp".into(),
                    files: vec![StandardsFile {
                        path: "/p/myapp/compose.yaml".into(),
                        text: "services:\n  web:\n    image: nginx@sha256:abc\u{1b}\n".into(),
                        included: false,
                        base_path: Some("/p/myapp".into()),
                        base_path_unresolved: None,
                    }],
                    render: serde_json::json!({"services": {"web": {
                        "image": "nginx@sha256:abc", "network_mode": "host",
                        "security_opt": ["no-new-privileges:true"],
                        "healthcheck": {"test": ["CMD", "true"]}}}}),
                    omitted: Vec::new(),
                    networks: Vec::new(),
                    image_healthchecks: Default::default(),
                    image_tools: Default::default(),
                }),
                ..ConfigReport::default()
            })
        });
        let cfg = StandardsConfig::from_server_yaml(
            "standards: {enabled: true, traefik_project: traefik}\n",
        )
        .unwrap();
        let t = ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "hlctrl",
            "/p/myapp/compose.yaml",
            crate::CLI_CALLER,
        );
        let r = standards_of(&h, cfg.as_ref(), &t, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].rule.id(), "standards:image_digest");
        assert_eq!(
            h.calls_of(hlctrl_priv::proto::Method::ComposeConfig)[0].params["role"],
            "admin"
        );
        let lines = standards_lines(&t.key, &r);
        assert!(
            lines[1].starts_with("  warning: standards:image_digest"),
            "{lines:?}"
        );
        assert!(lines[2].contains("\\u{1b}"), "escaped: {lines:?}");
        let results = vec![(&t, Ok(Some(r)))];
        let (body, failed) = standards_body(true, &results);
        assert!(!failed);
        assert_eq!(body["projects"][0]["findings"][0]["line"], 3);
        // Off: nothing is asked.
        let off = StandardsConfig::from_server_yaml(
            "standards: {enabled: false, traefik_project: traefik}\n",
        )
        .unwrap();
        assert_eq!(
            standards_of(&h, off.as_ref(), &t, None).await.unwrap(),
            None
        );
        assert_eq!(
            h.calls_of(hlctrl_priv::proto::Method::ComposeConfig).len(),
            1
        );
    }

    /// The node's `lan_ip` reaches the check: a port on another address is
    /// a warning line, printed for the admin.
    #[tokio::test]
    async fn standards_compares_ports_with_the_nodes_lan_ip() {
        use hlctrl_priv::proto::docker_ops::{
            ComposeConfig, ConfigReport, StandardsFile, StandardsSources,
        };
        let h = FakeHelper::new();
        h.on::<ComposeConfig, _>(|_| {
            Ok(ConfigReport {
                ok: true,
                standards: Some(StandardsSources {
                    project_dir: "/p/myapp".into(),
                    files: vec![StandardsFile {
                        path: "/p/myapp/compose.yaml".into(),
                        text: "services:\n  web:\n    image: nginx\n    ports:\n      - 10.0.0.5:80:80\n".into(),
                        included: false,
                        base_path: Some("/p/myapp".into()),
                        base_path_unresolved: None,
                    }],
                    render: serde_json::json!({"services": {"web": {
                        "image": "nginx", "network_mode": "bridge",
                        "security_opt": ["no-new-privileges:true"],
                        "healthcheck": {"test": ["CMD", "true"]}}}}),
                    omitted: Vec::new(),
                    networks: Vec::new(),
                    image_healthchecks: Default::default(),
                    image_tools: Default::default(),
                }),
                ..ConfigReport::default()
            })
        });
        let cfg = StandardsConfig::from_server_yaml(
            "standards: {enabled: true, traefik_project: traefik}\n",
        )
        .unwrap();
        let t = ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "hlctrl",
            "/p/myapp/compose.yaml",
            crate::CLI_CALLER,
        );
        let r = standards_of(&h, cfg.as_ref(), &t, Some("198.18.1.20".parse().unwrap()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.findings.len(), 1, "{r:#?}");
        assert_eq!(r.findings[0].rule.id(), "standards:port_bind_address");
        let lines = standards_lines(&t.key, &r);
        assert!(
            lines[1].starts_with("  warning: standards:port_bind_address")
                && lines[1].contains("198.18.1.20"),
            "{lines:?}"
        );
        // Without a lan_ip, the address is not compared.
        let r = standards_of(&h, cfg.as_ref(), &t, None)
            .await
            .unwrap()
            .unwrap();
        assert!(r.findings.is_empty(), "{r:#?}");
    }

    /// The report adds running containers whose live `GwPriority` differs
    /// from what their network expects, as `drift`, printed as such.
    #[tokio::test]
    async fn standards_reports_gw_priority_drift() {
        use hlctrl_priv::proto::docker_ops::{
            ComposeConfig, ConfigReport, ContainerDetail, DetailNetwork, DetailState,
            DockerContainerDetail, NamedNetwork, NetworkSpec, StandardsFile, StandardsSources,
        };
        let text = "services:\n  web:\n    image: nginx\n    networks:\n      net-internet:\n        gw_priority: -1\nnetworks:\n  net-internet: {external: true}\n";
        let h = FakeHelper::new();
        h.on::<ComposeConfig, _>(move |_| {
            Ok(ConfigReport {
                ok: true,
                standards: Some(StandardsSources {
                    project_dir: "/p/myapp".into(),
                    files: vec![StandardsFile {
                        path: "/p/myapp/compose.yaml".into(),
                        text: text.into(),
                        included: false,
                        base_path: Some("/p/myapp".into()),
                        base_path_unresolved: None,
                    }],
                    render: serde_json::json!({
                        "services": {"web": {"image": "nginx",
                            "networks": {"net-internet": {"gw_priority": -1}},
                            "security_opt": ["no-new-privileges:true"],
                            "healthcheck": {"test": ["CMD", "true"]}}},
                        "networks": {"net-internet": {"name": "net-internet", "external": true}},
                    }),
                    omitted: Vec::new(),
                    networks: vec![NamedNetwork {
                        name: "net-internet".into(),
                        spec: NetworkSpec {
                            driver: Some("bridge".into()),
                            internal: Some(false),
                            ..NetworkSpec::default()
                        },
                        live: true,
                    }],
                    image_healthchecks: Default::default(),
                    image_tools: Default::default(),
                }),
                ..ConfigReport::default()
            })
        });
        h.on::<DockerPs, _>(|_| {
            Ok(vec![ContainerRow {
                id: "0".repeat(64),
                name: "myapp-web-1".into(),
                state: "running".into(),
                status: "Up".into(),
                image: "nginx".into(),
                project: Some("myapp".into()),
                service: Some("web".into()),
                working_dir: None,
                config_files: None,
                ports: vec![],
            }])
        });
        h.on::<DockerContainerDetail, _>(|_| {
            Ok(ContainerDetail {
                id: "0".repeat(64),
                name: "myapp-web-1".into(),
                image_ref: "nginx".into(),
                state: DetailState {
                    status: "running".into(),
                    exit_code: 0,
                    restart_count: 0,
                    started_at: String::new(),
                    finished_at: String::new(),
                    oom_killed: false,
                    error: String::new(),
                },
                health: Some(hlctrl_priv::proto::docker_ops::DetailHealth {
                    status: "healthy".into(),
                    failing_streak: 0,
                    log: vec![],
                }),
                env: vec![],
                env_withheld: 0,
                mounts: vec![],
                networks: vec![DetailNetwork {
                    name: "net-internet".into(),
                    ip: String::new(),
                    aliases: vec![],
                    gw_priority: Some(0),
                }],
                labels: Default::default(),
                restart_policy: String::new(),
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
        let cfg = StandardsConfig::from_server_yaml(
            "standards: {enabled: true, traefik_project: traefik}\n",
        )
        .unwrap();
        let t = ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "hlctrl",
            "/p/myapp/compose.yaml",
            crate::CLI_CALLER,
        );
        let r = standards_of(&h, cfg.as_ref(), &t, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.findings.len(), 1, "{r:#?}");
        assert_eq!(
            r.findings[0].kind,
            hlctrl_core::standards::FindingKind::Drift
        );
        let lines = standards_lines(&t.key, &r);
        assert!(
            lines[1].starts_with("  drift: standards:gw_priority"),
            "{lines:?}"
        );
        assert!(r.summary.ends_with(", 1 drift"), "{}", r.summary);
        let results = vec![(&t, Ok(Some(r)))];
        let (body, _) = standards_body(true, &results);
        let f = &body["projects"][0]["findings"][0];
        assert_eq!(
            (f["kind"].as_str(), f["actual"].as_i64()),
            (Some("drift"), Some(0))
        );
        assert_eq!(f["container"], "myapp-web-1");
    }
}
