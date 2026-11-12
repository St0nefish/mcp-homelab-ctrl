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
    OrphanContainers,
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
            // A check is a list of findings, or an object of such lists
            // (`orphan_containers`: `orphans` and `unverifiable`).
            if let Some(groups) = found.as_object() {
                out.push_str(&format!("  {check}:\n"));
                for (group, list) in groups {
                    let list = list.as_array().map_or(&[][..], Vec::as_slice);
                    out.push_str(&format!("    {group}: {}\n", list.len()));
                    for i in list {
                        out.push_str(&format!("      - {i}\n"));
                    }
                }
                continue;
            }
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
// Parsed once per process and moved into `run`: the size of the create's
// variant costs nothing worth boxing it for.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum LifecycleCmd {
    /// What on a node no longer matches what it should be: missing policy
    /// paths, orphan networks, orphan containers (a compose service removed
    /// from the file whose container is still there), idle reverse-proxy
    /// networks, bad traefik
    /// labels, stale containers, compose standards findings. Read-only.
    Drift {
        /// One node (default: every enabled node).
        #[arg(long)]
        node: Option<String>,
        /// Limit to these checks (repeatable).
        #[arg(long = "check", value_enum)]
        checks: Vec<DriftCheckArg>,
    },
    /// Rename a compose project on any node filesystem: stop, rename its
    /// storage (ZFS: release NFS, zfs rename, rename the replica; btrfs or
    /// directory: one same-filesystem directory rename), rewrite
    /// PROJECT_BASE_PATH, move the sanoid sections (ZFS), rewrite the
    /// compose and `.env` files that name the old path (`--fix-references`),
    /// start again, and list what still names the old path. `--preflight`
    /// prints the plan only.
    #[command(name = "project-rename")]
    Rename {
        project: String,
        #[arg(long)]
        node: String,
        /// The new directory and dataset leaf.
        #[arg(long)]
        to: String,
        /// Which references to the old path are rewritten in compose and
        /// `.env` files: `all` (the default), `none`, or dependent ids from
        /// the preflight (`ref-3,ref-5`).
        #[arg(long, value_delimiter = ',', default_value = "all")]
        fix_references: Vec<String>,
        #[arg(long)]
        preflight: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        no_changelog: bool,
    },
    /// Take a compose project off a node whole: compose down, its networks,
    /// its reverse-proxy networks on traefik, its storage (IRREVERSIBLE: a
    /// ZFS dataset with its sanoid sections and replica, a btrfs subvolume
    /// with its snapshots, or a plain directory tree). Prints the preflight (dependents,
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
    /// Create a compose project on any node filesystem: its storage (ZFS: a
    /// dataset with the node's standards `datasets.props` and a sanoid
    /// section from `sanoid_template`; btrfs: a subvolume; directory: a
    /// directory), `.env` with PROJECT_BASE_PATH, `secrets/`, optionally its own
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
        /// `name=image[,routed][,egress][,probe][,port=N][,publish=HOST:CONTAINER]...`
        /// (repeatable). A published port goes on the node's `lan_ip`.
        #[arg(long = "service", value_name = "SPEC")]
        services: Vec<String>,
        /// Why a scaffold service's image tag is not `latest`, `service=reason`
        /// (repeatable; required for every such tag).
        #[arg(long = "pin", value_name = "SERVICE=REASON")]
        pins: Vec<String>,
        /// A scaffold service's healthcheck command, run by its shell
        /// (`CMD-SHELL`), `service=command` (repeatable). Every service needs
        /// this, `--health-exec` or `--no-health`.
        #[arg(long = "health", value_name = "SERVICE=COMMAND")]
        health: Vec<String>,
        /// A scaffold service's healthcheck exec'd without a shell (`CMD`),
        /// `service=<JSON array>`, e.g. `web=["/probe/busybox","true"]`
        /// (repeatable).
        #[arg(long = "health-exec", value_name = "SERVICE=ARGV")]
        health_exec: Vec<String>,
        /// Why a scaffold service has no healthcheck, `service=reason`
        /// (repeatable): the comment on its `healthcheck: {disable: true}`.
        #[arg(long = "no-health", value_name = "SERVICE=REASON")]
        no_health: Vec<String>,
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
    /// Where the tests read what was printed: each journal (its `-o json`
    /// body) or drift report. `None` outside them.
    pub capture: Option<&'a std::sync::Mutex<Vec<serde_json::Value>>>,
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
    let mut v = journal.to_value();
    if let Some(c) = &cause {
        v["error"] = hlctrl_core::error::envelope(c);
    }
    if let Some(cap) = env.capture {
        cap.lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(v.clone());
    }
    if env.json {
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
                    DriftCheckArg::OrphanContainers => DriftCheck::OrphanContainers,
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
            if let Some(cap) = env.capture {
                cap.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(v.clone());
            }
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
            fix_references,
            preflight,
            reason,
            no_changelog,
        } => {
            use hlctrl_core::lifecycle::rename::{self as lc, RenameReq};
            let req = RenameReq {
                node,
                project,
                to,
                fix_references: lc::FixReferences::parse(&fix_references)?,
            };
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
            health_exec,
            no_health,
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
                use hlctrl_core::lifecycle::scaffold::HealthcheckTest;
                for (flag, list) in [
                    ("--pin", &pins),
                    ("--health", &health),
                    ("--health-exec", &health_exec),
                    ("--no-health", &no_health),
                ] {
                    for spec in list {
                        let (name, text) = spec.split_once('=').ok_or_else(|| {
                            invalid(format!("{flag} {spec:?} is not service=text"))
                        })?;
                        let svc = svcs.iter_mut().find(|s| s.name == name).ok_or_else(|| {
                            invalid(format!("{flag} {spec:?}: no --service named {name}"))
                        })?;
                        match flag {
                            "--pin" => svc.pin_reason = Some(text.to_string()),
                            "--health" => {
                                svc.healthcheck = Some(HealthcheckTest::Shell(text.to_string()));
                            }
                            "--health-exec" => {
                                let argv: Vec<String> =
                                    serde_json::from_str(text).map_err(|e| {
                                        invalid(format!(
                                            "{flag} {spec:?}: not a JSON array of strings ({e})"
                                        ))
                                    })?;
                                svc.healthcheck = Some(HealthcheckTest::Exec(argv));
                            }
                            _ => svc.no_healthcheck = Some(text.to_string()),
                        }
                    }
                }
                Some(svcs)
            };
            let flags_given = !(pins.is_empty()
                && health.is_empty()
                && health_exec.is_empty()
                && no_health.is_empty());
            if scaffold.is_none() && flags_given {
                return Err(invalid(
                    "--pin, --health, --health-exec and --no-health need a --service",
                )
                .into());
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
        no_healthcheck: None,
        probe: false,
        publish: Vec::new(),
        routed: false,
        egress: false,
        port: None,
    };
    for p in parts {
        match p.split_once('=') {
            None if p == "routed" => s.routed = true,
            None if p == "egress" => s.egress = true,
            None if p == "probe" => s.probe = true,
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

    /// The lifecycle commands end to end over a lab node: parsed from
    /// their command lines, run against the shared functions' canned
    /// helper, each journal as `-o json` prints it.
    mod lab {
        use clap::Parser;
        use hlctrl_core::lifecycle::lab::{Filesystem, Lab};
        use hlctrl_priv::proto::docker_ops::ComposeVerb;
        use serde_json::Value;

        use super::super::*;

        #[derive(Parser)]
        struct Cli {
            #[command(subcommand)]
            cmd: LifecycleCmd,
        }

        struct Run {
            lab: Lab,
            tmp: tempfile::TempDir,
            inv: Inventory,
            cfg: Config,
            standards: StandardsConfig,
        }

        impl Run {
            fn new() -> Option<Self> {
                Self::on(Filesystem::Zfs)
            }

            fn on(fs: Filesystem) -> Option<Self> {
                let lab = Lab::with(fs)?;
                let tmp = tempfile::tempdir().unwrap();
                let state = lab.state_repo(tmp.path());
                Some(Self {
                    inv: lab.inventory(),
                    cfg: Config::with_state_root(state),
                    standards: Lab::standards(),
                    lab,
                    tmp,
                })
            }

            /// `hlctrl <argv>`: whether it completed, what it printed,
            /// or the error it ended with.
            async fn run(&self, argv: &[&str]) -> (anyhow::Result<bool>, Vec<Value>) {
                let cmd =
                    Cli::try_parse_from(std::iter::once("hlctrl").chain(argv.iter().copied()))
                        .expect("the command line parses")
                        .cmd;
                let capture = std::sync::Mutex::new(Vec::new());
                let env = Env {
                    inv: &self.inv,
                    cfg: &self.cfg,
                    runner: Arc::new(self.lab.h.clone()),
                    standards: Some(&self.standards),
                    json: true,
                    capture: Some(&capture),
                };
                let r = run(&env, cmd).await;
                (r, capture.into_inner().unwrap())
            }

            fn datasets(&self) -> Vec<String> {
                self.lab.st().datasets.keys().cloned().collect()
            }
        }

        fn statuses(v: &Value) -> Vec<(String, String)> {
            v["steps"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| {
                    (
                        s["id"].as_str().unwrap_or_default().to_string(),
                        s["status"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect()
        }

        #[tokio::test]
        async fn teardown_with_yes_runs_every_step_and_logs_it() {
            let Some(t) = Run::new() else { return };
            let (r, out) = t
                .run(&[
                    "project-teardown",
                    "media",
                    "--node",
                    "box4",
                    "--yes",
                    "--reason",
                    "gone",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let j = out.last().unwrap();
            let ids: Vec<String> = statuses(j).into_iter().map(|(i, _)| i).collect();
            assert_eq!(
                ids,
                [
                    "compose_down",
                    "own_networks",
                    "edit",
                    "self_network",
                    "up",
                    "network_remove",
                    "destroy",
                    "sanoid",
                    "destroy_replica"
                ]
            );
            assert!(
                statuses(j)
                    .iter()
                    .all(|(_, s)| s == "done" || s == "skipped"),
                "{j}"
            );
            assert_eq!(j["changelog"]["logged"], true, "{j}");
            assert_eq!(Lab::landed(t.tmp.path()).len(), 1);
            assert!(!t.datasets().contains(&"tank/apps/media".to_string()));
            assert!(t.lab.st().sanoid.is_empty(), "removed through sanoid.get");
            assert_eq!(
                t.lab.st().compose.iter().map(|c| c.1).collect::<Vec<_>>(),
                vec![ComposeVerb::Down, ComposeVerb::Up]
            );
        }

        #[tokio::test]
        async fn teardown_without_yes_off_a_terminal_changes_nothing() {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() {
                // The typed confirmation would wait for this terminal.
                return;
            }
            let Some(t) = Run::new() else { return };
            let before = t.datasets();
            let (r, _) = t
                .run(&["project-teardown", "media", "--node", "box4"])
                .await;
            let e = r.unwrap_err().to_string();
            assert!(e.contains("without --yes"), "{e}");
            assert_eq!(t.datasets(), before);
            assert!(t.lab.st().compose.is_empty());
        }

        #[tokio::test]
        async fn a_hold_refuses_the_teardown_and_release_holds_clears_it() {
            let Some(t) = Run::new() else { return };
            t.lab.hold("tank/apps/media@daily", "keep");
            let (r, _) = t
                .run(&["project-teardown", "media", "--node", "box4", "--yes"])
                .await;
            let e = r.unwrap_err();
            let e = e.downcast_ref::<HlError>().expect("the typed refusal");
            assert_eq!(
                hlctrl_core::error::envelope(e)["rule"],
                "lifecycle:destroy_blocked"
            );
            assert!(t.lab.st().compose.is_empty());
            let (r, _) = t
                .run(&[
                    "project-teardown",
                    "media",
                    "--node",
                    "box4",
                    "--release-holds",
                    "--preflight",
                ])
                .await;
            assert!(r.unwrap());
        }

        #[tokio::test]
        async fn a_failed_destroy_exits_non_zero_with_the_journal() {
            let Some(t) = Run::new() else { return };
            t.lab.fail_destroys();
            let (r, out) = t
                .run(&["project-teardown", "media", "--node", "box4", "--yes"])
                .await;
            assert!(!r.unwrap(), "a failed step is not a completed run");
            let j = out.last().unwrap();
            assert_eq!(j["error"]["error"], "helper", "{j}");
            let st = statuses(j);
            let at = st.iter().position(|(i, _)| i == "destroy").unwrap();
            assert_eq!(st[at].1, "failed");
            assert!(st[at + 1..].iter().all(|(_, s)| s == "not_run"), "{j}");
            assert_eq!(t.lab.st().sanoid.len(), 1);
        }

        #[tokio::test]
        async fn rename_lists_what_still_names_the_old_path() {
            let Some(t) = Run::new() else { return };
            let old = t.lab.apps().join("media").display().to_string();
            t.lab.unit_naming("media-sync.service", &old);
            let (r, out) = t
                .run(&["project-rename", "media", "--node", "box4", "--to", "films"])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let j = out.last().unwrap();
            assert!(statuses(j).iter().all(|(_, s)| s == "done"), "{j}");
            assert!(
                j["left_for_you"].to_string().contains("media-sync.service"),
                "{j}"
            );
            assert!(t.datasets().contains(&"tank/apps/films".to_string()));
        }

        #[tokio::test]
        async fn create_writes_each_healthcheck_form_and_route_adds_the_network() {
            let Some(t) = Run::new() else { return };
            let (r, out) = t
                .run(&[
                    "project-create",
                    "photos",
                    "--node",
                    "box4",
                    "--route",
                    "--service",
                    "web=nginx:latest,routed,port=80,publish=8080:80",
                    "--service",
                    "probe=scratchy:2,probe",
                    "--service",
                    "job=busybox",
                    "--health",
                    "web=wget -qO- http://127.0.0.1/ || exit 1",
                    "--health-exec",
                    r#"probe=["/probe/busybox","true"]"#,
                    "--pin",
                    "probe=major pin: 3 breaks the config",
                    "--no-health",
                    "job=a one-shot: nothing listens",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let j = out.last().unwrap();
            assert!(statuses(j).iter().all(|(_, s)| s == "done"), "{j}");
            let compose =
                std::fs::read_to_string(t.lab.apps().join("photos/compose.yaml")).unwrap();
            assert!(
                compose.contains(r#"test: ["CMD-SHELL","wget -qO- http://127.0.0.1/ || exit 1"]"#),
                "{compose}"
            );
            assert!(
                compose.contains(r#"test: ["CMD","/probe/busybox","true"]"#),
                "{compose}"
            );
            assert!(
                compose.contains("healthcheck: {disable: true}  # a one-shot: nothing listens"),
                "{compose}"
            );
            assert!(compose.contains("source: busybox:musl  #"), "{compose}");
            assert!(compose.contains(r#"- "192.168.1.10:8080:80""#), "{compose}");
            assert!(
                compose.contains("image: scratchy:2  # major pin: 3 breaks the config"),
                "{compose}"
            );
            assert!(
                t.lab
                    .st()
                    .networks
                    .iter()
                    .any(|n| n.name == "net-rp-photos")
            );

            // A service with neither is refused, nothing made.
            let (r, _) = t
                .run(&[
                    "project-create",
                    "books",
                    "--node",
                    "box4",
                    "--service",
                    "web=nginx",
                ])
                .await;
            let e = r.unwrap_err();
            let e = e.downcast_ref::<HlError>().expect("typed");
            assert_eq!(
                hlctrl_core::error::envelope(e)["rule"],
                "lifecycle:healthcheck_required"
            );
            assert!(!t.lab.apps().join("books").exists());

            // Route remove takes it out again.
            let (r, out) = t
                .run(&[
                    "project-route",
                    "remove",
                    "--node",
                    "box4",
                    "--slug",
                    "books",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
        }

        const NON_ZFS: [Filesystem; 2] = [Filesystem::Btrfs, Filesystem::Directory];

        /// Create, rename and teardown on btrfs and directory nodes, the
        /// same commands as on ZFS: each storage step done, the journal
        /// printed, the changelog written.
        #[tokio::test]
        async fn create_rename_and_teardown_on_btrfs_and_directory() {
            for fs in NON_ZFS {
                let Some(t) = Run::on(fs) else { return };
                let step = if fs == Filesystem::Btrfs {
                    "subvolume"
                } else {
                    "directory"
                };
                let (r, out) = t
                    .run(&[
                        "project-create",
                        "photos",
                        "--node",
                        "box4",
                        "--mode",
                        "0750",
                    ])
                    .await;
                assert!(r.unwrap(), "{fs:?}: {out:?}");
                let j = out.last().unwrap();
                assert_eq!(
                    statuses(j)[0],
                    (step.to_string(), "done".to_string()),
                    "{j}"
                );
                assert!(t.lab.apps().join("photos/.env").is_file());

                let old = t.lab.apps().join("media").display().to_string();
                std::fs::write(
                    t.lab.apps().join("photos/.env"),
                    format!(
                        "PROJECT_BASE_PATH={}\nMEDIA={old}/data\n",
                        t.lab.apps().join("photos").display()
                    ),
                )
                .unwrap();
                std::fs::write(
                    t.lab.apps().join("photos/compose.yaml"),
                    "name: photos\nservices: {}\n",
                )
                .unwrap();
                let (r, out) = t
                    .run(&["project-rename", "media", "--node", "box4", "--to", "films"])
                    .await;
                assert!(r.unwrap(), "{fs:?}: {out:?}");
                let j = out.last().unwrap();
                assert!(statuses(j).iter().all(|(_, s)| s == "done"), "{fs:?}: {j}");
                assert!(
                    statuses(j).iter().any(|(i, _)| i == "fix_references"),
                    "{j}"
                );
                let env = std::fs::read_to_string(t.lab.apps().join("photos/.env")).unwrap();
                assert!(
                    env.contains(&format!(
                        "MEDIA={}/data",
                        t.lab.apps().join("films").display()
                    )),
                    "{env}"
                );

                // `media` sets `name: media`: the compose project keeps its name.
                let (r, out) = t
                    .run(&["project-teardown", "media", "--node", "box4", "--yes"])
                    .await;
                assert!(r.unwrap(), "{fs:?}: {out:?}");
                let j = out.last().unwrap();
                let ids: Vec<String> = statuses(j).into_iter().map(|(i, _)| i).collect();
                assert_eq!(ids.last().map(String::as_str), Some("destroy"), "{j}");
                assert!(!ids.iter().any(|i| i == "sanoid" || i == "destroy_replica"));
                assert!(!t.lab.apps().join("films").exists(), "{fs:?}");
                assert_eq!(Lab::landed(t.tmp.path()).len(), 3, "one entry per call");
            }
        }

        /// `--fix-references none` rewrites nothing; a preflight lists the
        /// reference as fixable with its id.
        #[tokio::test]
        async fn rename_fix_references_none_leaves_the_files() {
            let Some(t) = Run::on(Filesystem::Directory) else {
                return;
            };
            let old = t.lab.apps().join("media").display().to_string();
            let photos = t.lab.apps().join("photos");
            std::fs::create_dir_all(&photos).unwrap();
            std::fs::write(photos.join(".env"), format!("MEDIA={old}\n")).unwrap();
            std::fs::write(photos.join("compose.yaml"), "name: photos\nservices: {}\n").unwrap();
            let (r, out) = t
                .run(&[
                    "project-rename",
                    "media",
                    "--node",
                    "box4",
                    "--to",
                    "films",
                    "--preflight",
                ])
                .await;
            assert!(r.unwrap());
            let deps = out.last().unwrap()["dependents"].to_string();
            assert!(
                deps.contains("env_reference") && deps.contains("\"fixable\":true"),
                "{deps}"
            );
            let (r, out) = t
                .run(&[
                    "project-rename",
                    "media",
                    "--node",
                    "box4",
                    "--to",
                    "films",
                    "--fix-references",
                    "none",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            assert_eq!(
                std::fs::read_to_string(photos.join(".env")).unwrap(),
                format!("MEDIA={old}\n")
            );
            assert!(
                out.last().unwrap()["left_for_you"]
                    .to_string()
                    .contains("env_reference")
            );
        }

        /// A directory teardown that would meet a symlink is refused before
        /// anything runs; a failed down on btrfs exits non-zero with the
        /// journal.
        #[tokio::test]
        async fn teardown_refusal_and_partial_run_off_zfs() {
            let Some(t) = Run::on(Filesystem::Directory) else {
                return;
            };
            std::os::unix::fs::symlink("/etc", t.lab.apps().join("media/etc")).unwrap();
            let (r, _) = t
                .run(&["project-teardown", "media", "--node", "box4", "--yes"])
                .await;
            let e = r.unwrap_err();
            let env = hlctrl_core::error::envelope(e.downcast_ref::<HlError>().expect("typed"));
            assert_eq!(env["rule"], "lifecycle:destroy_blocked", "{env}");
            assert!(t.lab.apps().join("media/compose.yaml").is_file());

            let Some(t) = Run::on(Filesystem::Btrfs) else {
                return;
            };
            t.lab.st().fail_compose.push(ComposeVerb::Down);
            let (r, out) = t
                .run(&["project-teardown", "media", "--node", "box4", "--yes"])
                .await;
            assert!(!r.unwrap(), "a partial run is not a success");
            let j = out.last().unwrap();
            assert_eq!(j["outcome"], "partial", "{j}");
            assert_eq!(statuses(j)[0].1, "failed", "{j}");
            assert!(t.lab.apps().join("media").is_dir());
        }

        #[tokio::test]
        async fn drift_reads_every_project_for_the_owner() {
            let Some(t) = Run::new() else { return };
            t.lab.st().stale = ["media-web".to_string(), "traefik-proxy".to_string()].into();
            let (r, out) = t
                .run(&["drift", "--node", "box4", "--check", "container-config"])
                .await;
            assert!(r.unwrap());
            let v = out.last().unwrap().to_string();
            assert!(
                v.contains("media-web") && v.contains("traefik-proxy"),
                "{v}"
            );
        }

        #[tokio::test]
        async fn drift_orphan_containers_lists_a_removed_services_container() {
            let Some(t) = Run::new() else { return };
            t.lab
                .st()
                .containers
                .push(hlctrl_core::lifecycle::lab::Ctr {
                    name: "media-old-1".into(),
                    project: "media".into(),
                    service: "old".into(),
                    running: false,
                    labels: Default::default(),
                });
            let (r, out) = t
                .run(&["drift", "--node", "box4", "--check", "orphan-containers"])
                .await;
            assert!(r.unwrap());
            let v = out.last().unwrap();
            let orphans = &v["nodes"][0]["checks"]["orphan_containers"]["orphans"];
            assert_eq!(orphans[0]["container"], "media-old-1", "{v}");
            assert_eq!(orphans[0]["state"], "exited", "{v}");
            assert_eq!(orphans.as_array().unwrap().len(), 1, "{v}");
        }
    }
}
