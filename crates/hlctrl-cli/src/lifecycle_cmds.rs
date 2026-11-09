//! `hlctrl project-*` and `hlctrl drift`: the CLI twins of the project
//! lifecycle tools, over the same `hlctrl_core::lifecycle` functions. The
//! CLI is the owner at a terminal: it asks nothing (teardown's typed
//! confirmation aside), prints the journal, and exits non-zero when a step
//! failed.

use std::sync::Arc;

use anyhow::Result;
use clap::{Subcommand, ValueEnum};
use hlctrl_compose::lifecycle::DispatchCompose;
use hlctrl_core::caller::CallerRole;
use hlctrl_core::config::Config;
use hlctrl_core::error::HlError;
use hlctrl_core::git::GitRepo;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::lifecycle::Journal;
use hlctrl_core::lifecycle::ctx::LifecycleCtx;
use hlctrl_core::lifecycle::judge::AdminCli;
use hlctrl_core::ssh::SshRunner;
use hlctrl_core::standards::StandardsConfig;
use hlctrl_priv::proto::ops::HolderTool;
use hlctrl_priv::proto::types::ProjectName;

/// A drift check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DriftCheckArg {
    PolicyPaths,
    OrphanNetworks,
    RpNetworks,
    RoutedLabels,
    ContainerConfig,
    Standards,
}

/// The drift report on lines.
fn render_drift(v: &serde_json::Value) -> String {
    let mut out = String::new();
    for n in v["nodes"].as_array().into_iter().flatten() {
        out.push_str(&format!("{}:\n", n["node"].as_str().unwrap_or("?")));
        for (check, found) in n["checks"].as_object().into_iter().flatten() {
            let items = found.as_array().map_or(0, Vec::len);
            out.push_str(&format!("  {check}: {items}\n"));
            for i in found.as_array().into_iter().flatten() {
                out.push_str(&format!("    - {i}\n"));
            }
        }
        for s in n["skipped"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "  {} skipped: {}\n",
                s["check"].as_str().unwrap_or("?"),
                s["why"].as_str().unwrap_or("?")
            ));
        }
    }
    out
}

/// Add or remove a reverse-proxy network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RouteActionArg {
    Add,
    Remove,
}

/// The lifecycle commands.
#[derive(Debug, Subcommand)]
pub enum LifecycleCmd {
    /// What on a node no longer matches what it should be: missing policy
    /// paths, orphan networks, idle reverse-proxy networks, bad traefik
    /// labels, stale containers, compose standards findings. Read-only.
    Drift {
        /// One node (default: every enabled node).
        #[arg(long)]
        node: Option<String>,
        /// Limit to these checks (repeatable).
        #[arg(long = "check", value_enum)]
        checks: Vec<DriftCheckArg>,
    },
    /// Rename a dataset-backed compose project (directory, dataset and
    /// replica): stop, release NFS, zfs rename, rename the replica, rewrite
    /// PROJECT_BASE_PATH, move the sanoid sections, start again, and list
    /// what still names the old path. `--preflight` prints the plan only.
    #[command(name = "project-rename")]
    Rename {
        project: String,
        #[arg(long)]
        node: String,
        /// The new directory and dataset leaf.
        #[arg(long)]
        to: String,
        #[arg(long)]
        preflight: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        no_changelog: bool,
    },
    /// Take a compose project off a node whole: compose down, its networks,
    /// its reverse-proxy network on traefik, its dataset (IRREVERSIBLE),
    /// its sanoid sections, its replica. Prints the preflight (dependents,
    /// blockers, steps) first; `--preflight` stops there. Otherwise
    /// `<node>/<project>` must be retyped, unless `--yes`.
    #[command(name = "project-teardown")]
    Teardown {
        project: String,
        #[arg(long)]
        node: String,
        /// Release every user hold the destroy preflight lists.
        #[arg(long)]
        release_holds: bool,
        /// Keep the syncoid replica.
        #[arg(long)]
        keep_replica: bool,
        #[arg(long)]
        preflight: bool,
        #[arg(long, short = 'y')]
        yes: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        no_changelog: bool,
    },
    /// Create a compose project on a ZFS node: its dataset (with the node's
    /// standards `datasets.props`), a sanoid section (`sanoid_template`),
    /// `.env` with PROJECT_BASE_PATH, `secrets/`, optionally its own
    /// reverse-proxy network (`--route`) and a first compose file
    /// (`--scaffold`).
    #[command(name = "project-create")]
    Create {
        /// `[a-z0-9][a-z0-9_-]*`.
        project: String,
        #[arg(long)]
        node: String,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        mode: Option<String>,
        /// A property beyond the node's configured ones, `name=value`
        /// (repeatable).
        #[arg(long = "prop", value_name = "NAME=VALUE")]
        props: Vec<String>,
        /// Route through `net-rp-<slug>` (`--route` alone: the project's
        /// name).
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        route: Option<String>,
        /// A scaffold service
        /// `name=image[,routed][,egress][,port=N][,publish=HOST:CONTAINER]...`
        /// (repeatable). A published port goes on the node's `lan_ip`.
        #[arg(long = "service", value_name = "SPEC")]
        services: Vec<String>,
        /// Why a scaffold service's image tag is not `latest`, `service=reason`
        /// (repeatable; required for every such tag).
        #[arg(long = "pin", value_name = "SERVICE=REASON")]
        pins: Vec<String>,
        /// A scaffold service's healthcheck command (`CMD-SHELL`),
        /// `service=command` (repeatable; without one the healthcheck is
        /// disabled with a comment).
        #[arg(long = "health", value_name = "SERVICE=COMMAND")]
        health: Vec<String>,
        /// Print the plan; change nothing.
        #[arg(long)]
        preflight: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        no_changelog: bool,
    },
    /// Give a project its own reverse-proxy network (`net-rp-<slug>`) on a
    /// node's traefik, or take one away: the traefik compose file is
    /// edited (declaration and attachment), traefik's service brought up
    /// (about 2 s without any route), and the network checked or removed.
    /// The traefik project and service are server.yaml `standards`'.
    #[command(name = "project-route")]
    Route {
        /// `add` or `remove`.
        #[arg(value_enum)]
        action: RouteActionArg,
        /// The node whose traefik changes.
        #[arg(long)]
        node: String,
        /// The network is `net-rp-<slug>` (at most 16 characters).
        #[arg(long)]
        slug: String,
        /// The project the network is for (its own compose joining the
        /// network does not make the slug taken).
        #[arg(long)]
        project: Option<String>,
        /// Why; recorded in the changelog entry the call always writes.
        #[arg(long)]
        reason: Option<String>,
        /// Write no changelog entry.
        #[arg(long)]
        no_changelog: bool,
    },
}

/// What every lifecycle command needs.
pub struct Env<'a> {
    pub inv: &'a Inventory,
    pub cfg: &'a Config,
    pub runner: Arc<dyn SshRunner>,
    pub standards: Option<&'a StandardsConfig>,
    pub json: bool,
}

fn invalid(e: impl std::fmt::Display) -> HlError {
    HlError::InvalidInput {
        message: e.to_string(),
    }
}

/// The journal printed, the changelog written, and whether the call
/// completed.
async fn finish(
    env: &Env<'_>,
    result: std::result::Result<Journal, HlError>,
    reason: Option<&str>,
    changelog: bool,
) -> Result<bool> {
    let mode = hlctrl_core::changelog::EntryMode::from_flag(changelog);
    let log = |j: &Journal| {
        let j = j.clone();
        async move {
            hlctrl_core::changelog::log_lifecycle(
                env.cfg,
                &GitRepo::new(&env.cfg.state_root),
                &tokio::sync::RwLock::new(()),
                &j,
                reason,
                mode,
            )
            .await
        }
    };
    let (mut journal, ok, cause) = match result {
        Ok(j) => (j, true, None),
        Err(HlError::Lifecycle(l)) => {
            let l = *l;
            (l.journal, false, Some(l.source))
        }
        Err(e) => return Err(e.into()),
    };
    if journal.outcome != hlctrl_core::lifecycle::Outcome::Planned {
        journal.changelog = log(&journal).await;
    }
    if env.json {
        let mut v = journal.to_value();
        if let Some(c) = &cause {
            v["error"] = hlctrl_core::error::envelope(c);
        }
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        print!(
            "{}",
            hlctrl_core::display_escape::escape_text(&journal.render())
        );
        if let Some(c) = &cause {
            eprintln!(
                "error: {}",
                hlctrl_core::display_escape::escape_line(&c.to_string())
            );
        }
    }
    Ok(ok)
}

/// Run `cmd`; `false` when a step failed (the journal was printed).
///
/// # Errors
///
/// A refusal before anything ran, as the error it is.
pub async fn run(env: &Env<'_>, cmd: LifecycleCmd) -> Result<bool> {
    let compose = DispatchCompose {
        runner: Arc::clone(&env.runner),
        hosts: DispatchCompose::hosts_of(env.inv),
        user: env.cfg.deploy_user.clone(),
        tool: HolderTool::Cli,
        caller: CallerRole::Admin,
    };
    let ctx = |reason: &Option<String>| LifecycleCtx {
        runner: Arc::clone(&env.runner),
        inv: env.inv,
        cfg: env.cfg,
        caller: CallerRole::Admin,
        standards: env.standards,
        tool: HolderTool::Cli,
        reason: reason.clone(),
        compose: &compose,
        judge: &AdminCli,
    };
    match cmd {
        LifecycleCmd::Drift { node, checks } => {
            use hlctrl_core::lifecycle::drift::{DriftCheck, DriftReq, drift};
            let checks = checks
                .into_iter()
                .map(|c| match c {
                    DriftCheckArg::PolicyPaths => DriftCheck::PolicyPaths,
                    DriftCheckArg::OrphanNetworks => DriftCheck::OrphanNetworks,
                    DriftCheckArg::RpNetworks => DriftCheck::RpNetworks,
                    DriftCheckArg::RoutedLabels => DriftCheck::RoutedLabels,
                    DriftCheckArg::ContainerConfig => DriftCheck::ContainerConfig,
                    DriftCheckArg::Standards => DriftCheck::Standards,
                })
                .collect();
            let v = drift(
                &ctx(&None),
                DriftReq {
                    nodes: node.into_iter().collect(),
                    checks,
                    projects: None,
                },
            )
            .await?;
            if env.json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print!(
                    "{}",
                    hlctrl_core::display_escape::escape_text(&render_drift(&v))
                );
            }
            Ok(true)
        }
        LifecycleCmd::Rename {
            project,
            node,
            to,
            preflight,
            reason,
            no_changelog,
        } => {
            use hlctrl_core::lifecycle::rename::{self as lc, RenameReq};
            let req = RenameReq { node, project, to };
            let r = if preflight {
                lc::preflight(&ctx(&reason), req).await
            } else {
                lc::rename(&ctx(&reason), req).await
            };
            finish(env, r, reason.as_deref(), !no_changelog && !preflight).await
        }
        LifecycleCmd::Teardown {
            project,
            node,
            release_holds,
            keep_replica,
            preflight,
            yes,
            reason,
            no_changelog,
        } => {
            use hlctrl_core::lifecycle::teardown::{self as lc, TeardownReq};
            let c = ctx(&reason);
            let mut req = TeardownReq {
                node: node.clone(),
                project: project.clone(),
                release_holds: Vec::new(),
                keep_replica,
            };
            if release_holds {
                let at = lc::locate(&c, &node, &project).await?;
                if let Some(ds) = &at.dataset {
                    let zfs = c.zfs(&node, "project.teardown").await?;
                    let pre = zfs
                        .dataset_destroy_preflight(ds)
                        .await
                        .map_err(HlError::from)?;
                    req.release_holds = pre
                        .holds
                        .iter()
                        .map(|h| hlctrl_core::fs::destroy::HoldRef {
                            snapshot: h.snapshot.clone(),
                            tag: h.tag.clone(),
                        })
                        .collect();
                }
            }
            let plan = lc::preflight(&c, req.clone()).await?;
            if preflight {
                return finish(env, Ok(plan), reason.as_deref(), false).await;
            }
            eprint!(
                "{}",
                hlctrl_core::display_escape::escape_text(&plan.render())
            );
            if !yes {
                use std::io::{BufRead, IsTerminal, Write};
                if !std::io::stdin().is_terminal() {
                    return Err(anyhow::anyhow!(
                        "refusing to tear down {node}/{project} without --yes: stdin is not a terminal"
                    ));
                }
                eprint!("type {node}/{project} to tear it down: ");
                std::io::stderr().flush()?;
                let mut line = String::new();
                std::io::stdin().lock().read_line(&mut line)?;
                if hlctrl_core::line::strip_line_ending(&line) != format!("{node}/{project}") {
                    return Err(anyhow::anyhow!("not confirmed; nothing was changed"));
                }
            }
            let r = lc::teardown(&c, req).await;
            finish(env, r, reason.as_deref(), !no_changelog).await
        }
        LifecycleCmd::Create {
            project,
            node,
            owner,
            group,
            mode,
            props,
            route,
            services,
            pins,
            health,
            preflight,
            reason,
            no_changelog,
        } => {
            use hlctrl_core::lifecycle::create::{self as lc, CreateReq};
            let props = props
                .iter()
                .map(|p| {
                    p.split_once('=')
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .ok_or_else(|| invalid(format!("--prop {p:?} is not name=value")))
                })
                .collect::<std::result::Result<_, _>>()?;
            let scaffold = if services.is_empty() {
                None
            } else {
                let mut svcs = services
                    .iter()
                    .map(|s| parse_service(s))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                for (flag, list) in [("--pin", &pins), ("--health", &health)] {
                    for spec in list {
                        let (name, text) = spec.split_once('=').ok_or_else(|| {
                            invalid(format!("{flag} {spec:?} is not service=text"))
                        })?;
                        let svc = svcs.iter_mut().find(|s| s.name == name).ok_or_else(|| {
                            invalid(format!("{flag} {spec:?}: no --service named {name}"))
                        })?;
                        let slot = if flag == "--pin" {
                            &mut svc.pin_reason
                        } else {
                            &mut svc.healthcheck
                        };
                        *slot = Some(text.to_string());
                    }
                }
                Some(svcs)
            };
            if scaffold.is_none() && !(pins.is_empty() && health.is_empty()) {
                return Err(invalid("--pin and --health need a --service").into());
            }
            let req = CreateReq {
                node,
                project,
                owner,
                group,
                mode,
                props,
                route,
                scaffold,
            };
            let r = if preflight {
                lc::preflight(&ctx(&reason), req).await
            } else {
                lc::create(&ctx(&reason), req).await
            };
            finish(env, r, reason.as_deref(), !no_changelog).await
        }
        LifecycleCmd::Route {
            action,
            node,
            slug,
            project,
            reason,
            no_changelog,
        } => {
            use hlctrl_core::lifecycle::route::{RouteAction, RouteRequest, route};
            let project = project
                .as_deref()
                .map(ProjectName::parse)
                .transpose()
                .map_err(invalid)?;
            let r = route(
                &ctx(&reason),
                RouteRequest {
                    node,
                    slug,
                    action: match action {
                        RouteActionArg::Add => RouteAction::Add,
                        RouteActionArg::Remove => RouteAction::Remove,
                    },
                    project,
                },
            )
            .await;
            finish(env, r, reason.as_deref(), !no_changelog).await
        }
    }
}

/// `name=image[,routed][,egress][,port=N]`.
fn parse_service(
    spec: &str,
) -> std::result::Result<hlctrl_core::lifecycle::scaffold::ScaffoldService, HlError> {
    let mut parts = spec.split(',');
    let head = parts.next().unwrap_or_default();
    let (name, image) = head
        .split_once('=')
        .ok_or_else(|| invalid(format!("--service {spec:?}: give name=image")))?;
    let mut s = hlctrl_core::lifecycle::scaffold::ScaffoldService {
        name: name.to_string(),
        image: image.to_string(),
        pin_reason: None,
        healthcheck: None,
        publish: Vec::new(),
        routed: false,
        egress: false,
        port: None,
    };
    for p in parts {
        match p.split_once('=') {
            None if p == "routed" => s.routed = true,
            None if p == "egress" => s.egress = true,
            Some(("port", n)) => {
                s.port = Some(n.parse().map_err(|_| invalid(format!("port {n:?}")))?);
            }
            Some(("publish", hc)) => {
                let bad = || invalid(format!("publish {hc:?} is not HOST:CONTAINER"));
                let (h, c) = hc.split_once(':').ok_or_else(bad)?;
                s.publish
                    .push(hlctrl_core::lifecycle::scaffold::PublishPort {
                        host: h.parse().map_err(|_| bad())?,
                        container: c.parse().map_err(|_| bad())?,
                    });
            }
            _ => return Err(invalid(format!("--service {spec:?}: unknown part {p:?}"))),
        }
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_spec_parses() {
        let s = parse_service("web=nginx:1,routed,port=8080").unwrap();
        assert_eq!(
            (
                s.name.as_str(),
                s.image.as_str(),
                s.routed,
                s.egress,
                s.port
            ),
            ("web", "nginx:1", true, false, Some(8080))
        );
        let s = parse_service("web=nginx,publish=8080:80,publish=8443:443").unwrap();
        assert_eq!(
            s.publish
                .iter()
                .map(|p| (p.host, p.container))
                .collect::<Vec<_>>(),
            vec![(8080, 80), (8443, 443)]
        );
        assert!(parse_service("web=x,publish=80").is_err());
        assert!(parse_service("web").is_err());
        assert!(parse_service("web=x,bogus").is_err());
    }
}
