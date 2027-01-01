//! `hlctrl project-*` and `hlctrl drift`: the CLI twins of the project
//! lifecycle tools, over the same `hlctrl_core::lifecycle` functions. The
//! CLI is the owner at a terminal: it asks nothing (teardown's typed
//! confirmation aside), prints the journal, and exits non-zero when a step
//! failed.

use std::sync::Arc;

use anyhow::Result;
use clap::{Subcommand, ValueEnum};
use hlctrl_compose::lifecycle::DispatchCompose;
use hlctrl_core::approval_gate::WriteGate;
use hlctrl_core::caller::CallerRole;
use hlctrl_core::changelog::{ChangelogRequest, EntryMode};
use hlctrl_core::config::Config;
use hlctrl_core::error::HlError;
use hlctrl_core::git::GitRepo;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::lifecycle::Journal;
use hlctrl_core::lifecycle::ctx::LifecycleCtx;
use hlctrl_core::lifecycle::judge::{ApprovalAsk, LifecycleJudge};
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
    FileRules,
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
    /// labels, stale containers, compose standards findings, files that
    /// break a `file_rules` rule. Read-only.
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
        /// Record this change in the changelog. It is the default and needs no
        /// `--reason`; for this command the flag only mirrors the MCP tool's
        /// `changelog: true`.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        #[arg(long)]
        no_changelog: bool,
    },
    /// Take a compose project off a node whole: compose down, its images
    /// (one a container of another project uses is kept), its networks,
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
        /// Go on although the kernel refuses the node helper to inspect a
        /// process, which may then hold the storage. The preflight names each.
        /// On ZFS a dataset one does hold is still refused as busy, but its
        /// snapshots may already be gone by then; on btrfs the node refuses
        /// the delete while such a process runs, so
        /// one still there once the project is down stops the teardown.
        #[arg(long)]
        accept_uninspected: bool,
        /// Keep the syncoid replica.
        #[arg(long)]
        keep_replica: bool,
        #[arg(long)]
        preflight: bool,
        #[arg(long, short = 'y')]
        yes: bool,
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog. It is the default and needs no
        /// `--reason`; for this command the flag only mirrors the MCP tool's
        /// `changelog: true`.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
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
        /// The projects root to create in, by its name in the node's policy.
        /// Optional on a node with one projects root, and on a node with
        /// several when its inventory `docker_root` lies in exactly one.
        #[arg(long)]
        root: Option<String>,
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
        /// (repeatable). A published port goes on the node's `lan_ip`. `probe`
        /// mounts a `busybox:musl` image probe, which breaks after a dockerd
        /// restart on a node using the zfs graph driver (overlayfs nodes only).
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
        /// `service=<JSON array>`, e.g. `web=["/app","healthcheck"]`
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
        /// Record this change in the changelog. It is the default and needs no
        /// `--reason`; for this command the flag only mirrors the MCP tool's
        /// `changelog: true`.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        #[arg(long)]
        no_changelog: bool,
    },
    /// Add one service to an existing compose project, with its data
    /// directories, in one journaled call: each `--data` entry made (a plain
    /// directory, or `dataset`: a child dataset on ZFS, a subvolume on
    /// btrfs), the service appended to the project's compose file (its
    /// comments and other services kept), and with `--start` brought up and
    /// read back. Give the service with `--service` and the flags below, or
    /// whole with `--file` (YAML or JSON: `service`, `networks`, `volumes`,
    /// `data`, `start`, as `homelab_service_create` takes them).
    #[command(name = "service-create")]
    ServiceCreate {
        /// The compose project.
        project: String,
        /// Needed only when the project exists on more than one node.
        #[arg(long)]
        node: Option<String>,
        /// `name=image[,routed][,egress][,probe][,port=N][,publish=HOST:CONTAINER]...`.
        #[arg(long = "service", value_name = "SPEC", conflicts_with = "file")]
        service: Option<String>,
        /// The whole definition, YAML or JSON.
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// Why the image tag is not `latest`.
        #[arg(long)]
        pin: Option<String>,
        /// The healthcheck command, run by the container's shell
        /// (`CMD-SHELL`). The service needs this, `--health-exec` or
        /// `--no-health`.
        #[arg(long)]
        health: Option<String>,
        /// The healthcheck exec'd without a shell (`CMD`), a JSON array.
        #[arg(long = "health-exec", value_name = "ARGV")]
        health_exec: Option<String>,
        /// Why the service has no healthcheck.
        #[arg(long = "no-health", value_name = "REASON")]
        no_health: Option<String>,
        /// An environment variable, `NAME=VALUE` (repeatable).
        #[arg(long = "env", value_name = "NAME=VALUE")]
        env: Vec<String>,
        /// A network of the project to join (repeatable).
        #[arg(long = "network", value_name = "NAME")]
        networks: Vec<String>,
        /// A bind or named volume, `SOURCE:TARGET[:ro]` (repeatable).
        #[arg(long = "mount", value_name = "SOURCE:TARGET[:ro]")]
        mounts: Vec<String>,
        /// A data directory `<project dir>/<name>` bound at `mount`,
        /// `NAME=MOUNT[,dataset][,ro][,owner=U][,group=G][,mode=M]` (repeatable).
        #[arg(
            long = "data",
            value_name = "NAME=MOUNT[,dataset][,ro][,owner=U][,group=G][,mode=M]"
        )]
        data: Vec<String>,
        /// Label the service `hlctrl.temporary: "true"`.
        #[arg(long)]
        temporary: bool,
        /// `compose up` the service once written.
        #[arg(long)]
        start: bool,
        /// Write the service into its own include fragment
        /// `<project dir>/<service>.compose.yaml` and add the `include:`
        /// entry to the project's compose file, instead of writing the
        /// service into the compose file itself.
        #[arg(long)]
        fragment: bool,
        /// Print the plan and its digest; change nothing.
        #[arg(long)]
        preflight: bool,
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog. It is the default and needs no
        /// `--reason`; for this command the flag only mirrors the MCP tool's
        /// `changelog: true`.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        #[arg(long)]
        no_changelog: bool,
    },
    /// Change one service of a compose project in place, in one journaled
    /// call: the keys given are edited in the compose file that defines the
    /// service (its comments, key order and indentation kept, nothing else in
    /// the file moves), and by default the service is brought up to the file
    /// and read back; `--no-apply` changes the file and leaves the node's
    /// containers alone. Give the change with the flags
    /// below, or whole with `--file` (YAML or JSON, as `homelab_service_update`
    /// takes it). `--preflight` prints the plan and its digest;
    /// `--plan-digest` applies only that plan.
    #[command(name = "service-update")]
    ServiceUpdate {
        /// The compose project.
        project: String,
        /// The service, as the compose file names it.
        service: String,
        /// Needed only when the project exists on more than one node.
        #[arg(long)]
        node: Option<String>,
        /// The new image: `:latest`, or another tag with `--pin`.
        #[arg(long)]
        image: Option<String>,
        /// Why the image tag is not `latest`.
        #[arg(long, requires = "image")]
        pin: Option<String>,
        /// An environment variable to set, `NAME=VALUE` (repeatable).
        #[arg(long = "env", value_name = "NAME=VALUE")]
        env: Vec<String>,
        /// An environment variable to remove (repeatable).
        #[arg(long = "unset-env", value_name = "NAME")]
        unset_env: Vec<String>,
        /// A label to set, `key=value` (repeatable).
        #[arg(long = "label", value_name = "key=value")]
        label: Vec<String>,
        /// A label to remove (repeatable).
        #[arg(long = "unset-label", value_name = "key")]
        unset_label: Vec<String>,
        /// The command, run by the container's shell.
        #[arg(long, conflicts_with_all = ["command_exec", "clear_command"])]
        command: Option<String>,
        /// The command as a JSON argv array.
        #[arg(
            long = "command-exec",
            value_name = "ARGV",
            conflicts_with = "clear_command"
        )]
        command_exec: Option<String>,
        /// Take the command out, leaving the image's own.
        #[arg(long)]
        clear_command: bool,
        /// The healthcheck command, run by the container's shell
        /// (`CMD-SHELL`).
        #[arg(long, conflicts_with_all = ["health_exec", "no_health"])]
        health: Option<String>,
        /// The healthcheck exec'd without a shell (`CMD`), a JSON array.
        #[arg(
            long = "health-exec",
            value_name = "ARGV",
            conflicts_with = "no_health"
        )]
        health_exec: Option<String>,
        /// Why the service has no healthcheck.
        #[arg(long = "no-health", value_name = "REASON")]
        no_health: Option<String>,
        /// The restart policy: `no`, `always`, `on-failure`, `unless-stopped`.
        #[arg(long)]
        restart: Option<String>,
        /// Label the service `hlctrl.temporary: "true"`.
        #[arg(long, conflicts_with = "no_temporary")]
        temporary: bool,
        /// Take the `hlctrl.temporary` label off.
        #[arg(long = "no-temporary")]
        no_temporary: bool,
        /// The CPU limit, as a decimal (`1.5`).
        #[arg(long)]
        cpus: Option<String>,
        /// The memory limit with its unit (`512m`).
        #[arg(long = "mem-limit")]
        mem_limit: Option<String>,
        /// The whole change, YAML or JSON.
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// Change the file only: no `compose up` afterwards.
        #[arg(long)]
        no_apply: bool,
        /// Print the plan and its digest; change nothing.
        #[arg(long)]
        preflight: bool,
        /// The digest of the preflight to apply: refused when the plan
        /// changed since.
        #[arg(long)]
        plan_digest: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog. It is the default and needs no
        /// `--reason`; for this command the flag only mirrors the MCP tool's
        /// `changelog: true`.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        #[arg(long)]
        no_changelog: bool,
    },
    /// Take one service out of a compose project with everything only it
    /// used: its containers (stop, rm), its bind directories and files,
    /// env_file and config files beneath the project directory, child
    /// datasets or subvolumes (IRREVERSIBLE), the project networks and named
    /// volumes (IRREVERSIBLE) only it used, its block and the declarations
    /// only it used in the compose files (an included fragment it empties is
    /// deleted with its `include` entry), and the `.env` keys only it
    /// interpolates. What other services share is kept; what lies outside
    /// the project is left for you. `--preflight` prints the plan and its
    /// digest; `--plan-digest` applies only that plan.
    #[command(name = "service-remove")]
    ServiceRemove {
        /// The compose project.
        project: String,
        /// The service, as the compose file names it.
        service: String,
        /// Needed only when the project exists on more than one node.
        #[arg(long)]
        node: Option<String>,
        /// Keep the service's data: its bind directories, datasets and
        /// named volumes.
        #[arg(long)]
        keep_data: bool,
        /// Print the plan and its digest; change nothing.
        #[arg(long)]
        preflight: bool,
        /// The digest of the preflight to apply: refused when the plan
        /// changed since.
        #[arg(long)]
        plan_digest: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog. It is the default and needs no
        /// `--reason`; for this command the flag only mirrors the MCP tool's
        /// `changelog: true`.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        #[arg(long)]
        no_changelog: bool,
    },
    /// The services of one compose project: state, containers, image,
    /// drift, whether temporary, and the data beneath the project directory
    /// with its storage. Read-only.
    #[command(name = "service-list")]
    ServiceList {
        /// The compose project.
        project: String,
        /// Needed only when the project exists on more than one node.
        #[arg(long)]
        node: Option<String>,
    },
    /// Give a project its own reverse-proxy network (`net-rp-<slug>`) on a
    /// node's traefik, or take one away: the traefik compose file is
    /// edited (declaration and attachment), traefik's service brought up
    /// (about 2 s without any route), and the network checked, or removed
    /// (refused while a running container is attached; a stopped one that
    /// needs it is named and does not stop the removal).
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
        /// Why; recorded in the changelog entry the call writes.
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog. It is the default and needs no
        /// `--reason`; for this command the flag only mirrors the MCP tool's
        /// `changelog: true`.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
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
    /// `--beside-k3s`.
    pub beside_k3s: bool,
}

/// The CLI: the owner at a terminal, asked nothing (teardown's typed
/// confirmation is the command's own), writing as the admin. What k3s runs
/// already is not started in compose too unless `--beside-k3s` says so.
#[async_trait::async_trait]
impl LifecycleJudge for Env<'_> {
    async fn approve(&self, ask: &ApprovalAsk) -> hlctrl_core::error::Result<()> {
        if self.beside_k3s || !ask.starts {
            return Ok(());
        }
        let of = [(ask.node.clone(), ask.project.clone())];
        let runner = self.runner.as_ref();
        for w in crate::k3s_cmds::refuse_beside_k3s(runner, self.inv, self.cfg, &of).await? {
            eprintln!("warning: {}", hlctrl_core::display_escape::escape_line(&w));
        }
        Ok(())
    }

    fn write_gate(&self) -> WriteGate<'_> {
        hlctrl_core::approval_gate::ADMIN
    }
}

fn invalid(e: impl std::fmt::Display) -> HlError {
    HlError::InvalidInput {
        message: e.to_string(),
    }
}

/// The entry mode of a lifecycle command's `--changelog` / `--no-changelog`;
/// a preflight writes none.
fn entry_mode(changelog: bool, no_changelog: bool, preflight: bool) -> EntryMode {
    if preflight {
        EntryMode::SUPPRESS
    } else {
        EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog))
    }
}

/// The journal printed, the changelog written under `mode`
/// ([`entry_mode`]), and whether the call completed.
async fn finish(
    env: &Env<'_>,
    result: std::result::Result<Journal, HlError>,
    reason: Option<&str>,
    mode: EntryMode,
) -> Result<bool> {
    finish_with(env, result, reason, mode, None).await
}

/// [`finish`], with a `history` value (the baseline history copy a teardown
/// removed) added to the journal's JSON and printed as a line after the
/// journal.
async fn finish_with(
    env: &Env<'_>,
    result: std::result::Result<Journal, HlError>,
    reason: Option<&str>,
    mode: EntryMode,
    history: Option<serde_json::Value>,
) -> Result<bool> {
    let log = |j: &Journal| {
        let j = j.clone();
        let history = history.clone();
        async move {
            hlctrl_core::changelog::log_lifecycle(
                env.cfg,
                &GitRepo::new(&env.cfg.state_root),
                &tokio::sync::RwLock::new(()),
                &j,
                reason,
                history.as_ref(),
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
    if let Some(h) = &history {
        v["history"] = h.clone();
    }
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
        if let Some(h) = &history {
            println!(
                "{}",
                hlctrl_core::display_escape::escape_line(
                    &crate::baseline_history::removal_history_line(
                        h,
                        &journal.project,
                        &journal.node
                    )
                )
            );
        }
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
    let file_rules = crate::load_file_rules(env.cfg)?;
    let ctx = |reason: &Option<String>| LifecycleCtx {
        runner: Arc::clone(&env.runner),
        inv: env.inv,
        cfg: env.cfg,
        caller: CallerRole::Admin,
        standards: env.standards,
        file_rules: file_rules.as_ref(),
        tool: HolderTool::Cli,
        reason: reason.clone(),
        compose: &compose,
        judge: env,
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
                    DriftCheckArg::FileRules => DriftCheck::FileRules,
                })
                .collect();
            let v = drift(
                &ctx(&None),
                DriftReq {
                    nodes: node.into_iter().collect(),
                    checks,
                    projects: None,
                    callers: Default::default(),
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
            changelog,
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
            finish(
                env,
                r,
                reason.as_deref(),
                entry_mode(changelog, no_changelog, preflight),
            )
            .await
        }
        LifecycleCmd::Teardown {
            project,
            node,
            release_holds,
            accept_uninspected,
            keep_replica,
            preflight,
            yes,
            reason,
            changelog,
            no_changelog,
        } => {
            use hlctrl_core::lifecycle::teardown::{self as lc, TeardownReq};
            let c = ctx(&reason);
            let mut req = TeardownReq {
                node: node.clone(),
                project: project.clone(),
                release_holds: Vec::new(),
                accept_uninspected,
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
                return finish(env, Ok(plan), reason.as_deref(), EntryMode::SUPPRESS).await;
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
            // The teardown forgot the node's baseline record: git's copy
            // goes too, best effort.
            let history = match &r {
                Ok(j) if lc::baseline_forgotten(j) => {
                    match hlctrl_priv::proto::types::ProjectName::parse(&j.project) {
                        Ok(p) => Some(
                            crate::baseline_history::removed_of(
                                env.cfg,
                                &j.node,
                                &p,
                                "hlctrl project-teardown",
                                reason.as_deref(),
                            )
                            .await,
                        ),
                        Err(_) => None,
                    }
                }
                _ => None,
            };
            finish_with(
                env,
                r,
                reason.as_deref(),
                entry_mode(changelog, no_changelog, false),
                history,
            )
            .await
        }
        LifecycleCmd::Create {
            project,
            node,
            root,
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
            changelog,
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
                root,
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
            finish(
                env,
                r,
                reason.as_deref(),
                entry_mode(changelog, no_changelog, false),
            )
            .await
        }
        LifecycleCmd::ServiceCreate {
            project,
            node,
            service,
            file,
            pin,
            health,
            health_exec,
            no_health,
            env: vars,
            networks,
            mounts,
            data,
            temporary,
            start,
            fragment,
            preflight,
            reason,
            changelog,
            no_changelog,
        } => {
            use hlctrl_core::lifecycle::service as lc;
            let c = ctx(&reason);
            let node = lc::locate_node(&c, &project, node.as_deref()).await?;
            let simple = ServiceFlags {
                pin,
                health,
                health_exec,
                no_health,
                env: vars,
                networks,
                mounts,
                data,
                temporary,
            };
            let mut req = match (file, service) {
                (Some(path), _) => {
                    if !simple.is_empty() {
                        return Err(invalid(
                            "--file holds the whole definition: give the service's flags \
                             in it, not beside it",
                        )
                        .into());
                    }
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| invalid(format!("--file {}: {e}", path.display())))?;
                    lc::ServiceDef::parse(&text)?.into_req(node, project)
                }
                (None, Some(spec)) => {
                    let (svc, data) = simple.apply(parse_service(&spec)?)?;
                    lc::ServiceCreateReq {
                        node,
                        project,
                        service: svc,
                        data,
                        ..Default::default()
                    }
                }
                (None, None) => {
                    return Err(invalid("give the service: --service or --file").into());
                }
            };
            req.start |= start;
            req.fragment |= fragment;
            let r = if preflight {
                lc::preflight(&c, req).await
            } else {
                lc::create(&c, req).await
            };
            finish(
                env,
                r,
                reason.as_deref(),
                entry_mode(changelog, no_changelog, preflight),
            )
            .await
        }
        LifecycleCmd::ServiceUpdate {
            project,
            service,
            node,
            image,
            pin,
            env: vars,
            unset_env,
            label,
            unset_label,
            command,
            command_exec,
            clear_command,
            health,
            health_exec,
            no_health,
            restart,
            temporary,
            no_temporary,
            cpus,
            mem_limit,
            file,
            no_apply,
            preflight,
            plan_digest,
            reason,
            changelog,
            no_changelog,
        } => {
            use hlctrl_core::lifecycle::service as lc;
            use hlctrl_core::lifecycle::service_update as lc_update;
            let c = ctx(&reason);
            let node = lc::locate_node(&c, &project, node.as_deref()).await?;
            let flags = UpdateFlags {
                image,
                pin,
                env: vars,
                unset_env,
                label,
                unset_label,
                command,
                command_exec,
                clear_command,
                health,
                health_exec,
                no_health,
                restart,
                temporary,
                no_temporary,
                cpus,
                mem_limit,
            };
            let changes = match (file, flags.is_empty()) {
                (Some(_), false) => {
                    return Err(invalid(
                        "--file holds the whole change: give the keys in it, not beside it",
                    )
                    .into());
                }
                (Some(path), true) => {
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| invalid(format!("--file {}: {e}", path.display())))?;
                    lc_update::ServiceChanges::parse(&text)?
                }
                (None, _) => flags.into_changes()?,
            };
            let req = lc_update::ServiceUpdateReq {
                node,
                project,
                service,
                changes,
                apply: !no_apply,
                plan_digest,
            };
            let r = if preflight {
                lc_update::update_preflight(&c, req).await
            } else {
                lc_update::update(&c, req).await
            };
            finish(
                env,
                r,
                reason.as_deref(),
                entry_mode(changelog, no_changelog, preflight),
            )
            .await
        }
        LifecycleCmd::ServiceRemove {
            project,
            service,
            node,
            keep_data,
            preflight,
            plan_digest,
            reason,
            changelog,
            no_changelog,
        } => {
            use hlctrl_core::lifecycle::service as lc;
            let c = ctx(&reason);
            let node = lc::locate_node(&c, &project, node.as_deref()).await?;
            let req = lc::ServiceRemoveReq {
                node,
                project,
                service,
                remove_data: !keep_data,
                plan_digest,
            };
            let r = if preflight {
                lc::remove_preflight(&c, req).await
            } else {
                lc::remove(&c, req).await
            };
            finish(
                env,
                r,
                reason.as_deref(),
                entry_mode(changelog, no_changelog, preflight),
            )
            .await
        }
        LifecycleCmd::ServiceList { project, node } => {
            let c = ctx(&None);
            let node =
                hlctrl_core::lifecycle::service::locate_node(&c, &project, node.as_deref()).await?;
            let ex = hlctrl_core::explore::Explore {
                runner: Arc::clone(&env.runner),
                inv: env.inv,
                cfg: env.cfg,
                caller: CallerRole::Admin,
                kubernetes: hlctrl_core::kube::Scope::Admin,
            };
            let list = ex.service_list(&node, &project).await?;
            let v = serde_json::to_value(&list)?;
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
                    hlctrl_core::display_escape::escape_text(&render_service_list(&v))
                );
            }
            Ok(true)
        }
        LifecycleCmd::Route {
            action,
            node,
            slug,
            project,
            reason,
            changelog,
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
            finish(
                env,
                r,
                reason.as_deref(),
                entry_mode(changelog, no_changelog, false),
            )
            .await
        }
    }
}

/// `hlctrl service-list` on lines: a row per service, its data beneath.
fn render_service_list(v: &serde_json::Value) -> String {
    let s = |x: &serde_json::Value| x.as_str().unwrap_or("-").to_string();
    // A failed storage lookup reads `unknown`, never a bare `-`.
    let storage = match (v["storage"].as_str(), v["storage_error"].as_str()) {
        (Some(k), _) => k.to_string(),
        (None, Some(_)) => "unknown".to_string(),
        (None, None) => "-".to_string(),
    };
    let mut out = format!(
        "{}/{} ({}, {storage})\n",
        s(&v["node"]),
        s(&v["project"]),
        s(&v["project_dir"]),
    );
    if let Some(e) = v["project_dir_error"].as_str() {
        out.push_str(&format!("dir error: {e}\n"));
    }
    if let Some(e) = v["storage_error"].as_str() {
        out.push_str(&format!("storage error: {e}\n"));
    }
    if let Some(e) = v["render_error"].as_str() {
        out.push_str(&format!("render error: {e}\n"));
    }
    for svc in v["services"].as_array().into_iter().flatten() {
        let temporary = if svc["temporary"] == true {
            "  temporary"
        } else {
            ""
        };
        out.push_str(&format!(
            "  {}  {}  {}  drift={}{temporary}\n",
            s(&svc["name"]),
            s(&svc["state"]),
            s(&svc["image"]),
            s(&svc["drift"]),
        ));
        for d in svc["data"].as_array().into_iter().flatten() {
            let ds = d["dataset"]
                .as_str()
                .map(|ds| format!(" {ds}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "    {} -> {}  {}{ds}\n",
                s(&d["relative_path"]),
                s(&d["target"]),
                s(&d["storage"]),
            ));
        }
    }
    out
}

/// `service-create`'s flags for the one service `--service` names.
struct ServiceFlags {
    pin: Option<String>,
    health: Option<String>,
    health_exec: Option<String>,
    no_health: Option<String>,
    env: Vec<String>,
    networks: Vec<String>,
    mounts: Vec<String>,
    data: Vec<String>,
    temporary: bool,
}

type ServiceAndData = (
    hlctrl_core::lifecycle::scaffold::ScaffoldService,
    Vec<hlctrl_core::lifecycle::service::DataSpec>,
);

impl ServiceFlags {
    fn is_empty(&self) -> bool {
        self.pin.is_none()
            && self.health.is_none()
            && self.health_exec.is_none()
            && self.no_health.is_none()
            && self.env.is_empty()
            && self.networks.is_empty()
            && self.mounts.is_empty()
            && self.data.is_empty()
            && !self.temporary
    }

    /// `svc` with the flags applied, and the data entries.
    fn apply(
        self,
        mut svc: hlctrl_core::lifecycle::scaffold::ScaffoldService,
    ) -> std::result::Result<ServiceAndData, HlError> {
        use hlctrl_core::lifecycle::scaffold::{HealthcheckTest, MountSpec};
        use hlctrl_core::lifecycle::service::{DataSpec, DataStorage};
        svc.pin_reason = self.pin;
        if let Some(h) = self.health {
            svc.healthcheck = Some(HealthcheckTest::Shell(h));
        }
        if let Some(text) = self.health_exec {
            let argv: Vec<String> = serde_json::from_str(&text).map_err(|e| {
                invalid(format!(
                    "--health-exec {text:?}: not a JSON array of strings ({e})"
                ))
            })?;
            svc.healthcheck = Some(HealthcheckTest::Exec(argv));
        }
        svc.no_healthcheck = self.no_health;
        for e in &self.env {
            let (k, v) = e
                .split_once('=')
                .ok_or_else(|| invalid(format!("--env {e:?} is not NAME=VALUE")))?;
            svc.environment.insert(k.to_string(), v.to_string());
        }
        svc.networks = self.networks;
        for m in &self.mounts {
            let (rest, read_only) = match m.strip_suffix(":ro") {
                Some(r) => (r, true),
                None => (m.as_str(), false),
            };
            let (source, target) = rest
                .split_once(':')
                .ok_or_else(|| invalid(format!("--mount {m:?} is not SOURCE:TARGET[:ro]")))?;
            svc.mounts.push(MountSpec {
                source: source.to_string(),
                target: target.to_string(),
                read_only,
            });
        }
        svc.temporary = self.temporary;
        let mut data = Vec::new();
        for d in &self.data {
            let mut parts = d.split(',');
            let head = parts.next().unwrap_or_default();
            let (name, mount) = head.split_once('=').ok_or_else(|| {
                invalid(format!(
                    "--data {d:?} is not NAME=MOUNT[,dataset][,ro][,owner=U][,group=G][,mode=M]"
                ))
            })?;
            let mut spec = DataSpec {
                name: name.to_string(),
                storage: DataStorage::Dir,
                mount: mount.to_string(),
                read_only: false,
                props: Default::default(),
                owner: None,
                group: None,
                mode: None,
                files: Vec::new(),
            };
            for p in parts {
                match p.split_once('=') {
                    Some(("owner", v)) => spec.owner = Some(v.to_string()),
                    Some(("group", v)) => spec.group = Some(v.to_string()),
                    Some(("mode", v)) => spec.mode = Some(v.to_string()),
                    None if p == "dataset" => spec.storage = DataStorage::Dataset,
                    None if p == "ro" => spec.read_only = true,
                    _ => return Err(invalid(format!("--data {d:?}: unknown part {p:?}"))),
                }
            }
            data.push(spec);
        }
        Ok((svc, data))
    }
}

/// `service-update`'s flags for the one change to make.
struct UpdateFlags {
    image: Option<String>,
    pin: Option<String>,
    env: Vec<String>,
    unset_env: Vec<String>,
    label: Vec<String>,
    unset_label: Vec<String>,
    command: Option<String>,
    command_exec: Option<String>,
    clear_command: bool,
    health: Option<String>,
    health_exec: Option<String>,
    no_health: Option<String>,
    restart: Option<String>,
    temporary: bool,
    no_temporary: bool,
    cpus: Option<String>,
    mem_limit: Option<String>,
}

/// One `NAME=VALUE` or `key=value` flag.
fn pair<'a>(flag: &str, spec: &'a str) -> std::result::Result<(&'a str, &'a str), HlError> {
    spec.split_once('=')
        .ok_or_else(|| invalid(format!("{flag} {spec:?} is not NAME=VALUE")))
}

/// A `--*-exec` flag: a JSON array of strings.
fn argv(flag: &str, text: &str) -> std::result::Result<Vec<String>, HlError> {
    serde_json::from_str(text).map_err(|e| {
        invalid(format!(
            "{flag} {text:?}: not a JSON array of strings ({e})"
        ))
    })
}

impl UpdateFlags {
    fn is_empty(&self) -> bool {
        self.image.is_none()
            && self.pin.is_none()
            && self.env.is_empty()
            && self.unset_env.is_empty()
            && self.label.is_empty()
            && self.unset_label.is_empty()
            && self.command.is_none()
            && self.command_exec.is_none()
            && !self.clear_command
            && self.health.is_none()
            && self.health_exec.is_none()
            && self.no_health.is_none()
            && self.restart.is_none()
            && !self.temporary
            && !self.no_temporary
            && self.cpus.is_none()
            && self.mem_limit.is_none()
    }

    /// The flags as the core's changes.
    fn into_changes(
        self,
    ) -> std::result::Result<hlctrl_core::lifecycle::service_update::ServiceChanges, HlError> {
        use hlctrl_core::lifecycle::scaffold::{CommandSpec, HealthcheckTest, Restart};
        use hlctrl_core::lifecycle::service_update::ServiceChanges;
        use std::collections::BTreeMap;
        let mut environment: BTreeMap<String, Option<String>> = BTreeMap::new();
        for e in &self.env {
            let (k, v) = pair("--env", e)?;
            environment.insert(k.to_string(), Some(v.to_string()));
        }
        for k in &self.unset_env {
            environment.insert(k.clone(), None);
        }
        let mut labels: BTreeMap<String, Option<String>> = BTreeMap::new();
        for l in &self.label {
            let (k, v) = pair("--label", l)?;
            labels.insert(k.to_string(), Some(v.to_string()));
        }
        for k in &self.unset_label {
            labels.insert(k.clone(), None);
        }
        let command = match (self.command, self.command_exec) {
            (Some(s), None) => Some(CommandSpec::Shell(s)),
            (None, Some(text)) => Some(CommandSpec::Exec(argv("--command-exec", &text)?)),
            (None, None) => None,
            (Some(_), Some(_)) => {
                return Err(invalid("give one of --command and --command-exec"));
            }
        };
        let healthcheck = match (self.health, self.health_exec) {
            (Some(s), None) => Some(HealthcheckTest::Shell(s)),
            (None, Some(text)) => Some(HealthcheckTest::Exec(argv("--health-exec", &text)?)),
            (None, None) => None,
            (Some(_), Some(_)) => {
                return Err(invalid("give one of --health and --health-exec"));
            }
        };
        let restart = self
            .restart
            .as_deref()
            .map(|r| {
                Ok(match r {
                    "no" => Restart::No,
                    "always" => Restart::Always,
                    "on-failure" => Restart::OnFailure,
                    "unless-stopped" => Restart::UnlessStopped,
                    other => {
                        return Err(invalid(format!(
                            "--restart {other:?}: no, always, on-failure or unless-stopped"
                        )));
                    }
                })
            })
            .transpose()?;
        let temporary = if self.temporary {
            Some(true)
        } else if self.no_temporary {
            Some(false)
        } else {
            None
        };
        Ok(ServiceChanges {
            image: self.image,
            pin_reason: self.pin,
            command,
            clear_command: self.clear_command,
            restart,
            healthcheck,
            no_healthcheck: self.no_health,
            temporary,
            cpus: self.cpus,
            mem_limit: self.mem_limit,
            environment: Some(environment),
            labels: Some(labels),
        })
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
        ..Default::default()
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

    /// A failed storage lookup is shown as unknown with its reason, never
    /// as a bare `-` or a storage kind.
    #[test]
    fn a_service_list_shows_a_failed_storage_lookup() {
        let v = serde_json::json!({
            "node": "box1", "project": "media", "project_dir": "/apps/media",
            "storage": null, "storage_error": "denied: block entry",
            "services": [], "next": [],
        });
        let text = render_service_list(&v);
        assert!(
            text.starts_with("box1/media (/apps/media, unknown)\n"),
            "{text}"
        );
        assert!(
            text.contains("storage error: denied: block entry"),
            "{text}"
        );
        assert!(!text.contains("directory"), "{text}");
        let v = serde_json::json!({
            "node": "box1", "project": "media", "project_dir": "/apps/media",
            "storage": "dataset", "services": [], "next": [],
        });
        let text = render_service_list(&v);
        assert!(text.starts_with("box1/media (/apps/media, dataset)\n"));
        assert!(!text.contains("storage error"), "{text}");
    }

    /// A directory the helper located but that could not be named is shown
    /// with its reason.
    #[test]
    fn a_service_list_shows_why_the_directory_is_not_named() {
        let v = serde_json::json!({
            "node": "box1", "project": "media", "project_dir": null,
            "project_dir_error": "the node policy names no root apps",
            "storage": null, "services": [], "next": [],
        });
        let text = render_service_list(&v);
        assert!(text.starts_with("box1/media (-, -)\n"), "{text}");
        assert!(
            text.contains("dir error: the node policy names no root apps"),
            "{text}"
        );
    }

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

    /// The flags map to the tool's tri-state argument; a preflight writes
    /// no entry whatever was asked.
    #[test]
    fn the_changelog_flags_are_the_tools_argument() {
        assert_eq!(entry_mode(false, false, false), EntryMode::DEFAULT);
        assert_eq!(entry_mode(true, false, false), EntryMode::RECORD);
        assert_eq!(entry_mode(false, true, false), EntryMode::SUPPRESS);
        assert_eq!(entry_mode(true, false, true), EntryMode::SUPPRESS);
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
                    beside_k3s: false,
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
                    "destroy_replica",
                    "baseline"
                ]
            );
            // The node's record is forgotten under the directory's lock unit,
            // and git's copy (none here) is reported with the journal.
            assert_eq!(
                t.lab.st().baseline_forgotten,
                vec![("media".to_string(), Some("media".to_string()))]
            );
            assert_eq!(j["history"]["status"], "unchanged", "{j}");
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
                vec![ComposeVerb::Rmi, ComposeVerb::Up]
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
        async fn an_uninspected_process_refuses_the_teardown_until_its_flag() {
            let Some(t) = Run::new() else { return };
            t.lab.uninspected(4242, "fuse-overlayfs");
            let base = ["project-teardown", "media", "--node", "box4", "--yes"];
            let (r, _) = t.run(&base).await;
            let e = r.unwrap_err();
            let e = e.downcast_ref::<HlError>().expect("the typed refusal");
            let env = hlctrl_core::error::envelope(e);
            assert_eq!(env["rule"], "lifecycle:destroy_blocked");
            assert_eq!(env["data"]["blockers"][0]["pid"], 4242, "{env}");
            assert!(t.lab.st().compose.is_empty());
            let mut with = base.to_vec();
            with.push("--accept-uninspected");
            let (r, out) = t.run(&with).await;
            assert!(r.unwrap(), "{out:?}");
            assert!(!t.datasets().contains(&"tank/apps/media".to_string()));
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

        /// `project-route remove` finishes whatever stopped container needs
        /// the network, naming it in the step and its detail.
        #[tokio::test]
        async fn route_remove_names_the_stopped_container_that_needs_the_network() {
            let Some(t) = Run::new() else { return };
            t.lab
                .st()
                .networks
                .push(hlctrl_core::lifecycle::lab::network(
                    "net-rp-books",
                    "traefik",
                    true,
                    &[],
                ));
            t.lab.stopped_user("other-idle", "other", "net-rp-books");
            let remove = [
                "project-route",
                "remove",
                "--node",
                "box4",
                "--slug",
                "books",
            ];
            let (r, out) = t.run(&remove).await;
            assert!(r.unwrap(), "{out:?}");
            let j = out.last().unwrap();
            assert_eq!(j["outcome"], "complete", "{j}");
            let step = j["steps"].as_array().unwrap().last().unwrap();
            for said in [&step["action"], &step["detail"]["note"]] {
                assert!(said.as_str().unwrap().contains("other-idle"), "{j}");
            }
            assert!(!t.lab.st().networks.iter().any(|n| n.name == "net-rp-books"));
        }

        /// `--root` names the projects root a create lands in: the node's
        /// own root is accepted, one it does not have is refused before
        /// anything is made.
        #[tokio::test]
        async fn create_takes_a_root_and_refuses_one_the_node_does_not_have() {
            let Some(t) = Run::new() else { return };
            let (r, out) = t
                .run(&[
                    "project-create",
                    "photos",
                    "--node",
                    "box4",
                    "--root",
                    "apps",
                    "--preflight",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let (r, _) = t
                .run(&[
                    "project-create",
                    "photos",
                    "--node",
                    "box4",
                    "--root",
                    "nowhere",
                ])
                .await;
            let e = r.unwrap_err();
            let e = e.downcast_ref::<HlError>().expect("typed");
            assert!(
                matches!(e, HlError::InvalidInput { message } if message.contains("no root nowhere")),
                "{e:?}"
            );
            assert!(!t.lab.apps().join("photos").exists());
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
                assert_eq!(ids.last().map(String::as_str), Some("baseline"), "{j}");
                assert!(!ids.iter().any(|i| i == "sanoid" || i == "destroy_replica"));
                // The project is `media` in a directory renamed to `films`:
                // the record is the project's, the lock the directory's.
                assert_eq!(
                    t.lab.st().baseline_forgotten,
                    vec![("media".to_string(), Some("films".to_string()))],
                    "{fs:?}"
                );
                assert_eq!(j["history"]["status"], "unchanged", "{j}");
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
            t.lab.st().fail_compose.push(ComposeVerb::Rmi);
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

        /// The flags of one service: data made, the service written and
        /// started, the node found from the project, the run logged; then
        /// listed with its data.
        #[tokio::test]
        async fn service_create_from_flags_writes_starts_and_lists() {
            let Some(t) = Run::new() else { return };
            let (r, out) = t
                .run(&[
                    "service-create",
                    "media",
                    "--service",
                    "api=nginx:latest",
                    "--health",
                    "true",
                    "--env",
                    "TZ=UTC",
                    "--data",
                    "config=/config,mode=0750",
                    "--data",
                    "db=/var/lib/db,dataset",
                    "--temporary",
                    "--start",
                    "--reason",
                    "add the api",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let j = out.last().unwrap();
            assert!(statuses(j).iter().all(|(_, s)| s == "done"), "{j}");
            let text = std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap();
            assert!(text.contains("  api:\n"), "{text}");
            assert!(text.contains("TZ: \"UTC\""), "{text}");
            assert!(t.lab.apps().join("media/config").is_dir());
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(t.lab.apps().join("media/config"))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o7777, 0o750, "{mode:o}");
            }
            assert!(t.datasets().contains(&"tank/apps/media/db".to_string()));
            assert!(
                t.lab
                    .st()
                    .compose
                    .iter()
                    .any(|(p, v, _)| p == "media" && *v == ComposeVerb::Up)
            );
            assert_eq!(Lab::landed(t.tmp.path()).len(), 1);
            let (r, out) = t.run(&["service-list", "media"]).await;
            assert!(r.unwrap());
            let v = out.last().unwrap();
            let api = v["services"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["name"] == "api")
                .unwrap_or_else(|| panic!("{v}"));
            assert_eq!(api["temporary"], true, "{v}");
            assert_eq!(api["data"].as_array().unwrap().len(), 2, "{v}");
        }

        /// `--file` takes the whole definition; `--preflight` changes
        /// nothing and logs nothing; a flag beside `--file` is refused.
        #[tokio::test]
        async fn service_create_from_a_file_and_its_preflight() {
            let Some(t) = Run::new() else { return };
            let def = t.tmp.path().join("api.yaml");
            std::fs::write(
                &def,
                "service:\n  name: api\n  image: nginx:latest\n  healthcheck: \"true\"\n\
                 data:\n  - name: config\n    mount: /config\n    files:\n      \
                 - path: app.yaml\n        content: \"a: 1\\n\"\n",
            )
            .unwrap();
            let before = std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap();
            let file = def.to_str().unwrap();
            let (r, out) = t
                .run(&["service-create", "media", "--file", file, "--preflight"])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let j = out.last().unwrap();
            assert_eq!(j["outcome"], "planned", "{j}");
            assert!(
                j["plan_digest"]
                    .as_str()
                    .is_some_and(|d| d.starts_with("sha256:"))
            );
            assert_eq!(
                std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap(),
                before
            );
            assert!(Lab::landed(t.tmp.path()).is_empty());
            let (r, _) = t
                .run(&["service-create", "media", "--file", file, "--temporary"])
                .await;
            assert!(r.is_err());
            let (r, out) = t.run(&["service-create", "media", "--file", file]).await;
            assert!(r.unwrap(), "{out:?}");
            assert_eq!(
                std::fs::read_to_string(t.lab.apps().join("media/config/app.yaml")).unwrap(),
                "a: 1\n"
            );
            // The same call again finishes with nothing left to do; the
            // same name with another definition is refused.
            let (r, out) = t.run(&["service-create", "media", "--file", file]).await;
            assert!(r.unwrap(), "{out:?}");
            let (r, _) = t
                .run(&[
                    "service-create",
                    "media",
                    "--service",
                    "api=httpd:latest",
                    "--health",
                    "true",
                ])
                .await;
            let e = r.unwrap_err();
            let e = e.downcast_ref::<HlError>().expect("an HlError");
            assert_eq!(
                hlctrl_core::error::envelope(e)["rule"],
                "lifecycle:service_exists"
            );
        }

        /// `--fragment` writes the service into `<service>.compose.yaml` and
        /// adds the `include:` entry; the compose file holds no service of
        /// its own for it. The removal takes both away again.
        #[tokio::test]
        async fn service_create_into_a_fragment_and_its_removal() {
            let Some(t) = Run::new() else { return };
            let (r, out) = t
                .run(&[
                    "service-create",
                    "media",
                    "--service",
                    "api=nginx:latest",
                    "--health",
                    "true",
                    "--fragment",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let dir = t.lab.apps().join("media");
            let fragment = std::fs::read_to_string(dir.join("api.compose.yaml")).unwrap();
            assert!(fragment.contains("api:"), "{fragment}");
            let main = std::fs::read_to_string(dir.join("compose.yaml")).unwrap();
            let abs = dir.join("api.compose.yaml");
            assert!(
                main.contains(&format!("include:\n  - {}", abs.display())),
                "{main}"
            );
            let (r, out) = t.run(&["service-remove", "media", "api"]).await;
            assert!(r.unwrap(), "{out:?}");
            assert!(!dir.join("api.compose.yaml").exists());
            let main = std::fs::read_to_string(dir.join("compose.yaml")).unwrap();
            assert!(!main.contains("api.compose.yaml"), "{main}");
        }

        /// `service-remove`: the preflight prints the plan and its digest
        /// and changes nothing; `--plan-digest` with a stale digest is
        /// refused; the apply removes the service and its data and is
        /// logged; `--keep-data` keeps the data.
        #[tokio::test]
        async fn service_remove_preflights_applies_and_keeps_data() {
            let Some(t) = Run::new() else { return };
            let create = |name: &'static str| {
                [
                    "service-create",
                    "media",
                    "--service",
                    if name == "api" {
                        "api=nginx:latest"
                    } else {
                        "worker=nginx:latest"
                    },
                    "--health",
                    "true",
                    "--data",
                    if name == "api" {
                        "config=/config"
                    } else {
                        "cache=/cache"
                    },
                    "--start",
                ]
            };
            for name in ["api", "worker"] {
                let (r, out) = t.run(&create(name)).await;
                assert!(r.unwrap(), "{out:?}");
            }
            let compose =
                || std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap();
            let before = compose();
            let landed = Lab::landed(t.tmp.path()).len();
            let (r, out) = t
                .run(&["service-remove", "media", "api", "--preflight"])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let pre = out.last().unwrap();
            assert_eq!(pre["outcome"], "planned", "{pre}");
            let digest = pre["plan_digest"].as_str().unwrap().to_string();
            assert_eq!(compose(), before);
            assert_eq!(Lab::landed(t.tmp.path()).len(), landed);
            let stale = format!("sha256:{}", "0".repeat(64));
            let (r, _) = t
                .run(&["service-remove", "media", "api", "--plan-digest", &stale])
                .await;
            let e = r.unwrap_err();
            let e = e.downcast_ref::<HlError>().expect("an HlError");
            assert_eq!(
                hlctrl_core::error::envelope(e)["rule"],
                "lifecycle:plan_changed"
            );
            let (r, out) = t
                .run(&[
                    "service-remove",
                    "media",
                    "api",
                    "--plan-digest",
                    &digest,
                    "--reason",
                    "drop the api",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let j = out.last().unwrap();
            assert_eq!(j["outcome"], "complete", "{j}");
            assert_eq!(j["post_state"]["ok"], true, "{j}");
            assert!(!compose().contains("  api:"));
            assert!(!t.lab.apps().join("media/config").exists());
            assert_eq!(Lab::landed(t.tmp.path()).len(), landed + 1);
            let (r, out) = t
                .run(&["service-remove", "media", "worker", "--keep-data"])
                .await;
            assert!(r.unwrap(), "{out:?}");
            assert!(!compose().contains("  worker:"));
            assert!(t.lab.apps().join("media/cache").is_dir());
            // The last service is refused: that is a teardown.
            let (r, _) = t.run(&["service-remove", "media", "web"]).await;
            let e = r.unwrap_err();
            let e = e.downcast_ref::<HlError>().expect("an HlError");
            assert_eq!(
                hlctrl_core::error::envelope(e)["rule"],
                "lifecycle:last_service"
            );
        }

        /// `service-remove` of a service the compose file no longer defines
        /// (an orphan): the plan names the containers that still carry its
        /// labels, and the apply removes them and leaves the file alone.
        #[tokio::test]
        async fn service_remove_takes_an_orphan_containers() {
            let Some(t) = Run::new() else { return };
            {
                let mut st = t.lab.st();
                st.containers.push(hlctrl_core::lifecycle::lab::Ctr {
                    name: "media-old".into(),
                    project: "media".into(),
                    service: "old".into(),
                    running: true,
                    labels: Default::default(),
                });
                // What only the orphan used.
                st.volumes.push(hlctrl_core::lifecycle::lab::LabVolume {
                    name: "media_old".into(),
                    project: "media".into(),
                    users: vec!["media-old".into()],
                });
                st.networks.push(hlctrl_core::lifecycle::lab::network(
                    "media_old",
                    "media",
                    false,
                    &["media-old"],
                ));
            }
            let compose =
                || std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap();
            let before = compose();
            let landed = Lab::landed(t.tmp.path()).len();
            let (r, out) = t
                .run(&["service-remove", "media", "old", "--preflight"])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let pre = out.last().unwrap();
            assert_eq!(pre["outcome"], "planned", "{pre}");
            assert_eq!(
                pre["steps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s["id"].as_str().unwrap_or_default().to_string())
                    .collect::<Vec<_>>(),
                [
                    "orphan_rm:media-old",
                    "volume:media_old",
                    "network:media_old",
                    "verify"
                ]
            );
            assert!(
                pre["steps"][0]["action"]
                    .as_str()
                    .is_some_and(|a| a.starts_with("stop and remove orphan container")),
                "{pre}"
            );
            assert!(
                pre["removed"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|i| i["kind"] == "orphan_container" && i["name"] == "media-old"),
                "{pre}"
            );
            assert_eq!(compose(), before);
            assert_eq!(Lab::landed(t.tmp.path()).len(), landed);
            let (r, out) = t
                .run(&[
                    "service-remove",
                    "media",
                    "old",
                    "--reason",
                    "the old service is gone",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let j = out.last().unwrap();
            assert_eq!(j["outcome"], "complete", "{j}");
            assert_eq!(j["post_state"]["ok"], true, "{j}");
            assert!(!t.lab.st().containers.iter().any(|c| c.name == "media-old"));
            assert!(t.lab.st().containers.iter().any(|c| c.name == "media-web"));
            assert!(t.lab.st().volumes.is_empty());
            assert!(!t.lab.st().networks.iter().any(|n| n.name == "media_old"));
            assert_eq!(compose(), before, "the file never named it");
            assert_eq!(Lab::landed(t.tmp.path()).len(), landed + 1);
            // Nothing carries the label now: the same call is a not-found.
            let (r, _) = t.run(&["service-remove", "media", "old"]).await;
            let e = r.unwrap_err();
            let e = e.downcast_ref::<HlError>().expect("an HlError");
            assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        }

        /// `service-update`: the preflight prints the plan and its digest and
        /// changes nothing and logs nothing; a stale `--plan-digest` is
        /// refused; the apply edits the one service in place, brings it up
        /// and is logged.
        #[tokio::test]
        async fn service_update_preflights_applies_and_is_logged() {
            let Some(t) = Run::new() else { return };
            let compose =
                || std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap();
            let before = compose();
            let (r, out) = t
                .run(&[
                    "service-update",
                    "media",
                    "web",
                    "--restart",
                    "always",
                    "--env",
                    "TZ=UTC",
                    "--preflight",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let pre = out.last().unwrap();
            assert_eq!(pre["outcome"], "planned", "{pre}");
            assert_eq!(pre["lifecycle"], "service_update", "{pre}");
            let digest = pre["plan_digest"].as_str().unwrap().to_string();
            assert_eq!(compose(), before);
            assert!(Lab::landed(t.tmp.path()).is_empty());
            let stale = format!("sha256:{}", "0".repeat(64));
            let (r, _) = t
                .run(&[
                    "service-update",
                    "media",
                    "web",
                    "--restart",
                    "always",
                    "--plan-digest",
                    &stale,
                ])
                .await;
            let e = r.unwrap_err();
            let e = e.downcast_ref::<HlError>().expect("an HlError");
            assert_eq!(
                hlctrl_core::error::envelope(e)["rule"],
                "lifecycle:plan_changed"
            );
            assert_eq!(compose(), before);
            let (r, out) = t
                .run(&[
                    "service-update",
                    "media",
                    "web",
                    "--restart",
                    "always",
                    "--env",
                    "TZ=UTC",
                    "--plan-digest",
                    &digest,
                    "--reason",
                    "retune the web",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let j = out.last().unwrap();
            assert!(statuses(j).iter().all(|(_, s)| s == "done"), "{j}");
            let text = compose();
            assert!(text.contains("    restart: always\n"), "{text}");
            assert!(text.contains("TZ: \"UTC\""), "{text}");
            assert!(text.contains("  web:\n    image: nginx:latest\n"), "{text}");
            assert_eq!(Lab::landed(t.tmp.path()).len(), 1);
            assert!(
                t.lab
                    .st()
                    .compose
                    .iter()
                    .any(|(p, v, _)| p == "media" && *v == ComposeVerb::Up)
            );
        }

        /// `--file` holds the whole change and a flag beside it is refused;
        /// `--no-apply` writes the file and runs no compose verb; the unset
        /// flags take keys out.
        #[tokio::test]
        async fn service_update_from_a_file_and_no_apply() {
            let Some(t) = Run::new() else { return };
            let def = t.tmp.path().join("change.yaml");
            std::fs::write(
                &def,
                "image: nginx:alpine\npin_reason: the alpine build\nenvironment:\n  \
                 TZ: UTC\nlabels:\n  tier: front\n",
            )
            .unwrap();
            let file = def.to_str().unwrap();
            let (r, _) = t
                .run(&[
                    "service-update",
                    "media",
                    "web",
                    "--file",
                    file,
                    "--restart",
                    "always",
                ])
                .await;
            assert!(r.is_err(), "a flag beside --file is refused");
            assert!(
                std::fs::read_to_string(t.lab.apps().join("media/compose.yaml"))
                    .unwrap()
                    .contains("    image: nginx:latest\n"),
                "the refusal wrote nothing"
            );
            let (r, out) = t
                .run(&[
                    "service-update",
                    "media",
                    "web",
                    "--file",
                    file,
                    "--no-apply",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let text = std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap();
            assert!(
                text.contains("    image: nginx:alpine  # the alpine build\n"),
                "{text}"
            );
            assert!(text.contains("TZ: \"UTC\""), "{text}");
            assert!(text.contains("tier: \"front\""), "{text}");
            assert!(t.lab.st().compose.is_empty(), "--no-apply runs no verb");
            // The keys come back out again.
            let (r, out) = t
                .run(&[
                    "service-update",
                    "media",
                    "web",
                    "--unset-env",
                    "TZ",
                    "--unset-label",
                    "tier",
                    "--no-temporary",
                    "--no-apply",
                ])
                .await;
            assert!(r.unwrap(), "{out:?}");
            let text = std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap();
            assert!(!text.contains("TZ:"), "{text}");
            assert!(!text.contains("tier:"), "{text}");
        }

        /// The update's flags that cannot stand together, and one that can.
        #[test]
        fn service_update_refuses_flags_that_conflict() {
            let parse = |argv: &[&str]| {
                Cli::try_parse_from(std::iter::once("hlctrl").chain(argv.iter().copied()))
            };
            for argv in [
                &["service-update", "media", "web", "--pin", "reason"][..],
                &[
                    "service-update",
                    "media",
                    "web",
                    "--command",
                    "x",
                    "--command-exec",
                    "[\"x\"]",
                ][..],
                &[
                    "service-update",
                    "media",
                    "web",
                    "--command",
                    "x",
                    "--clear-command",
                ][..],
                &[
                    "service-update",
                    "media",
                    "web",
                    "--health",
                    "x",
                    "--no-health",
                    "r",
                ][..],
                &[
                    "service-update",
                    "media",
                    "web",
                    "--health-exec",
                    "[\"x\"]",
                    "--no-health",
                    "r",
                ][..],
                &[
                    "service-update",
                    "media",
                    "web",
                    "--temporary",
                    "--no-temporary",
                ][..],
            ] {
                assert!(parse(argv).is_err(), "refused: {argv:?}");
            }
            assert!(
                parse(&[
                    "service-update",
                    "media",
                    "web",
                    "--image",
                    "nginx:alpine",
                    "--pin",
                    "the alpine build",
                    "--label",
                    "tier=front",
                    "--no-apply",
                ])
                .is_ok()
            );
        }
    }
}
