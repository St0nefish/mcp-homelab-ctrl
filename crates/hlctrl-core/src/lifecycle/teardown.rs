//! `homelab_project_teardown` / `hlctrl project-teardown`: take a compose
//! project off a node whole, on any node filesystem
//! ([`super::storage::Storage`]).
//!
//! The preflight (also the plan) reports what depends on the project
//! ([`super::scan::dependents`]) and what would block removing its storage,
//! each blocker classified: on ZFS `dataset_destroy_preflight` (a holder
//! that is one of the project's own containers is resolved by the
//! `compose_down` step; a hold is resolved when `release_holds` names it);
//! on btrfs `btrfs.destroy_preflight` less what the teardown resolves (its
//! `pre-` snapshots, its compose files, its own containers); on a directory
//! node the tree walked ([`super::storage::walk`]: a mount, symlink or
//! hard-linked file in it) and another project binding into it. A process
//! the node cannot inspect may hold the dataset or subvolume: the admin's
//! `accept_uninspected` clears it on ZFS for the whole call, the replica
//! included, and on btrfs for the plan only, since the node refuses the
//! delete while it still runs after `compose_down`. Anything
//! else refuses the call for every caller, nothing done. The traefik project
//! and the server's own project are refused too.
//!
//! Steps: `compose_down` (`docker compose down --rmi all`: the containers,
//! the networks and the images of the services. Compose removes an image
//! without force, so docker keeps one any other container uses, running or
//! stopped, and compose counts neither that nor an image already gone as a
//! failure: the step can run again, and does while compose renders the
//! project, so images an earlier run left are still removed. A stopped
//! container of another project that needs one of the networks does not keep
//! it: the step's text, which the owner approves, and its detail name it);
//! `own_networks` (each network labelled with the project still present,
//! removed); the route remove steps for every
//! `net-rp-*` network of the project no other project joins, in one edit of
//! traefik's compose file ([`super::route::plan_remove_all`]; found in its
//! compose files, read as written when compose does not render the project
//! ([`ComposeText`]), with a warning, or a `left_for_you` item when they
//! cannot be read); `destroy` (ZFS: the dataset, which re-runs its preflight
//! in its own lock session and releases NFS itself; btrfs: the subvolume;
//! directory: the tree); and on ZFS `sanoid` (every section at or under the
//! dataset, removed after the destroy so a failed destroy leaves the data
//! snapshotted) and `destroy_replica` (`<replica prefix>/<dataset>` on the
//! replica node, unless kept); last, for the admin, `baseline` (the project's
//! compose baseline record on the node, which `compose.baseline_forget`
//! deletes under the directory's lock unit now that no lookup can find the
//! project). A tenant's teardown leaves the record and says so in `left`:
//! an admin-set baseline is the owner's to drop. A `baseline` that cannot
//! be forgotten does not fail the teardown (nothing else is left undone, and
//! a re-run finds no project): the step is skipped and `left` names it.

use std::collections::BTreeSet;
use std::sync::Arc;

use hlctrl_priv::proto::docker_ops::{
    ComposeLocate, ComposeVerb, LabelKeys, ProjectParams, WellKnownLabel,
};
use hlctrl_priv::proto::role::{CallerKind, Role};
use hlctrl_priv::proto::types::{LockName, PathRef, ProjectName};
use hlctrl_priv::proto::zfs_ops::{Dataset, ZfsResolvePath, ZfsResolvePathParams};
use serde_json::json;

use super::ctx::LifecycleCtx;
use super::judge::ApprovalAsk;
use super::network_users::{add_note, stopped_note};
use super::route::RoutePlan;
use super::scan::{self, Subject};
use super::storage::Storage;
use super::{Journal, LeftItem, Lifecycle, PlannedStep, Run, StepEnd};
use crate::error::{HlError, Result};
use crate::fs::destroy::{Blocker, DestroyOptions, HoldRef};
use crate::fs::path::DatasetName;
use crate::standards::RP_PREFIX;

/// The id of the step that forgets the project's compose baseline record
/// (the admin's teardown only).
pub const BASELINE_STEP: &str = "baseline";

/// Whether the journal of a teardown shows the baseline record forgotten on
/// the node: its step ran and was done (an admin's teardown; a record the
/// node did not hold counts).
pub fn baseline_forgotten(j: &Journal) -> bool {
    j.step(BASELINE_STEP)
        .is_some_and(|s| s.status == super::StepStatus::Done)
}

/// Whether the node has no container and no network of the project.
fn nothing_running(at: &Located) -> bool {
    at.containers.is_empty() && at.networks.is_empty()
}

/// A teardown call.
#[derive(Debug, Clone, Default)]
pub struct TeardownReq {
    pub node: String,
    pub project: String,
    pub release_holds: Vec<HoldRef>,
    /// Go on although a process could not be inspected (admin only).
    pub accept_uninspected: bool,
    pub keep_replica: bool,
}

/// What the project is on the node.
#[derive(Debug, Clone)]
pub struct Located {
    pub project: ProjectName,
    /// How the node keeps the project's storage.
    pub storage: Storage,
    pub dir: String,
    /// The directory beneath its root.
    pub dir_ref: PathRef,
    /// Its compose files, relative to the directory (`compose.locate`).
    pub files: Vec<hlctrl_priv::proto::types::RelPath>,
    /// The dataset mounted exactly at the project directory, when there is one.
    pub dataset: Option<DatasetName>,
    /// The project's own networks now (labelled with it).
    pub networks: Vec<String>,
    /// The `net-rp-*` networks its compose files join, and, when compose
    /// does not render the project, those one of its containers is
    /// attached to now.
    pub rp_networks: Vec<String>,
    /// Its containers' names.
    pub containers: BTreeSet<String>,
    /// Its compose files as written.
    pub compose: ComposeText,
}

/// A project's compose files as written: the render's sources when compose
/// renders the project, else each file `compose.locate` lists, read raw.
#[derive(Debug, Clone, Default)]
pub struct ComposeText {
    /// In `-f` order, each followed by what it includes when rendered.
    pub files: Vec<ComposeFile>,
    /// Why compose did not render the project; `None` when it did.
    pub render_error: Option<Arc<HlError>>,
    /// Why the files could not be read raw either (a read that failed, a
    /// file that is not YAML): `files` is then empty and says nothing.
    pub read_error: Option<Arc<HlError>>,
}

/// One compose file of a [`ComposeText`].
#[derive(Debug, Clone)]
pub struct ComposeFile {
    /// Absolute.
    pub path: String,
    pub text: String,
    /// Reached through an `include` (only a render reports these).
    pub included: bool,
}

impl ComposeText {
    /// Whether a compose file the project names with `-f` sets a top-level
    /// `name:`; `None` when the files could not be read.
    pub fn sets_name(&self) -> Option<bool> {
        if self.read_error.is_some() {
            return None;
        }
        Some(self.files.iter().filter(|f| !f.included).any(|f| {
            hlctrl_priv::yaml::value(&f.text)
                .ok()
                .and_then(|v| v.get("name").and_then(|n| n.as_str().map(str::to_string)))
                .is_some()
        }))
    }

    /// The warning a lifecycle call gives when compose did not render the
    /// project, saying what `what` was then read from; `None` when it
    /// rendered.
    pub fn warning(&self, project: &ProjectName, what: &str) -> Option<String> {
        let render = self.render_error.as_ref()?;
        Some(match &self.read_error {
            None => format!(
                "compose could not render {project} ({render}): {what} was read from its compose \
                 files as written, without their includes or interpolation"
            ),
            Some(read) => format!(
                "compose could not render {project} ({render}) and its compose files could not \
                 be read ({read}): {what} could not be checked"
            ),
        })
    }
}

/// `project`'s compose files on `node` as written ([`ComposeText`]).
async fn compose_text(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    project: &ProjectName,
    dir: &str,
    files: &[hlctrl_priv::proto::types::RelPath],
    policy: &crate::node_policy::NodePolicy,
) -> Result<ComposeText> {
    let entry = ctx.entry(node)?;
    let render = crate::files::validate::dry_run(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        project,
        Role::Admin,
        None,
    )
    .await;
    let render_error = match render {
        Ok(c) => {
            return Ok(ComposeText {
                files: c
                    .standards
                    .iter()
                    .flat_map(|s| s.files.iter())
                    .map(|f| ComposeFile {
                        path: f.path.clone(),
                        text: f.text.clone(),
                        included: f.included,
                    })
                    .collect(),
                render_error: None,
                read_error: None,
            });
        }
        // A project compose does not render: its files are read raw.
        Err(e @ HlError::ValidationFailed { .. }) => Arc::new(e),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for f in files {
        match read_raw(ctx, node, policy, &format!("{dir}/{f}")).await {
            Ok(file) => out.push(file),
            Err(e) => {
                return Ok(ComposeText {
                    files: Vec::new(),
                    render_error: Some(render_error),
                    read_error: Some(Arc::new(e)),
                });
            }
        }
    }
    Ok(ComposeText {
        files: out,
        render_error: Some(render_error),
        read_error: None,
    })
}

/// The compose file at `path` (absolute) read as the caller, refused when
/// it is not YAML.
async fn read_raw(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    policy: &crate::node_policy::NodePolicy,
    path: &str,
) -> Result<ComposeFile> {
    let pref = policy.path_ref_str(path)?;
    let resolved = crate::files::target::resolve_root_file(
        ctx.runner.as_ref(),
        ctx.inv,
        ctx.cfg,
        ctx.caller.clone(),
        node,
        &pref.root,
        &crate::files::target::FileSelector::Relative(pref.rel.to_string()),
        crate::fs::guard::Operation::Read,
    )
    .await?;
    let read = crate::files::read::read_file(ctx.runner.as_ref(), &resolved).await?;
    if let Err(e) = hlctrl_priv::yaml::value(&read.content) {
        return Err(HlError::ValidationFailed {
            message: format!("{path} is not YAML: {e}"),
        });
    }
    Ok(ComposeFile {
        path: read.path,
        text: read.content,
        included: false,
    })
}

fn invalid(m: impl Into<String>) -> HlError {
    HlError::InvalidInput { message: m.into() }
}

/// `project` on `node`: its directory, dataset, networks and containers.
///
/// # Errors
///
/// `not_found` for a project the node does not know; any failure of the
/// dataset lookup on a ZFS node but `not_found` (a refusal, an internal
/// error, a reply without the dataset's mount point).
pub async fn locate(ctx: &LifecycleCtx<'_>, node: &str, project: &str) -> Result<Located> {
    let project = ProjectName::parse(project).map_err(|e| invalid(e.to_string()))?;
    let client = ctx.client(node)?;
    let policy = client.policy().await?;
    let loc = client
        .call::<ComposeLocate>(&ProjectParams {
            project: project.clone(),
        })
        .await?;
    let dir = policy
        .abs_path(&loc.dir)
        .ok_or_else(|| invalid("the project directory is outside every root"))?;
    let storage = Storage::of(ctx.entry(node)?);
    // A failed lookup is the error, never "not the mountpoint of its own
    // dataset": a teardown or rename planned on that guess would treat a
    // dataset as a plain directory.
    let dataset = if storage == Storage::Zfs {
        match client
            .call::<ZfsResolvePath>(&ZfsResolvePathParams {
                path: loc.dir.clone(),
                role: ctx.caller.role_outside_projects(),
            })
            .await
        {
            Ok(r) => super::storage::own_dataset(node, r, &dir)?,
            Err(HlError::NotFound { .. }) => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    let nets = client.docker_networks(&Role::Admin).await?.networks;
    let networks = nets
        .iter()
        .filter(|n| n.compose_project() == Some(project.as_str()))
        .map(|n| n.name.clone())
        .collect();
    let keys =
        LabelKeys::new(vec![WellKnownLabel::ComposeProject]).map_err(|e| invalid(e.to_string()))?;
    let containers: BTreeSet<String> = client
        .docker_container_labels(keys, Some(&project), true, &Role::Admin)
        .await?
        .containers
        .into_iter()
        .map(|c| c.container)
        .collect();
    let compose = compose_text(ctx, node, &project, &dir, &loc.files, &policy).await?;
    let mut rp_networks: Vec<String> = compose
        .files
        .iter()
        .flat_map(|f| scan::external_joins(&f.text))
        .map(|(_, n)| n)
        .filter(|n| n.starts_with(RP_PREFIX))
        .collect();
    if compose.render_error.is_some() {
        // The files as written can miss a network (an include, an
        // interpolated name): a reverse-proxy network one of the project's
        // containers is attached to now is its too.
        rp_networks.extend(
            nets.iter()
                .filter(|n| n.name.starts_with(RP_PREFIX))
                .filter(|n| n.members.iter().any(|m| containers.contains(&m.container)))
                .map(|n| n.name.clone()),
        );
    }
    rp_networks.sort();
    rp_networks.dedup();
    Ok(Located {
        project,
        storage,
        dir,
        dir_ref: loc.dir.clone(),
        files: loc.files.clone(),
        dataset,
        networks,
        rp_networks,
        containers,
        compose,
    })
}

/// A planned teardown.
pub struct TeardownPlan {
    pub req: TeardownReq,
    pub at: Located,
    pub dependents: Vec<super::Dependent>,
    pub route: Option<RoutePlan>,
    pub replica: Option<(String, DatasetName)>,
    pub opts: DestroyOptions,
    pub steps: Vec<PlannedStep>,
    pub left: Vec<LeftItem>,
    pub warnings: Vec<String>,
    pub ask: ApprovalAsk,
}

/// `denied` (`lifecycle:destroy_blocked`): what keeps `dir` from being torn
/// down, in `data.blockers`; nothing was changed.
pub(super) fn blocked(dir: &str, blockers: serde_json::Value) -> HlError {
    let n = blockers.as_array().map_or(0, Vec::len);
    let mut data = crate::error::ErrorData::new();
    data.insert("rule".into(), "lifecycle:destroy_blocked".into());
    data.insert("blockers".into(), blockers);
    HlError::Denied {
        message: format!(
            "{dir} cannot be torn down ({n} blocker(s)); nothing was changed. data.blockers \
             lists them"
        ),
        data,
    }
}

/// Refuse what binds every caller.
fn refuse(reason: &str, message: String) -> HlError {
    let mut data = crate::error::ErrorData::new();
    data.insert("rule".into(), format!("lifecycle:{reason}").into());
    data.insert("reason".into(), reason.into());
    HlError::Denied { message, data }
}

/// Plan (and preflight) a teardown.
///
/// # Errors
///
/// `denied` (`lifecycle:traefik_project`, `lifecycle:destroy_blocked`,
/// `admin_only` for a tenant's `accept_uninspected`,
/// `self_target` through the judge), `not_found`, and the reads'.
pub async fn plan(ctx: &LifecycleCtx<'_>, req: TeardownReq) -> Result<TeardownPlan> {
    crate::fs::holders::require_admin_to_accept(req.accept_uninspected, ctx.caller.kind())?;
    let node = req.node.clone();
    let at = locate(ctx, &node, &req.project).await?;
    if let Ok((tp, _)) = ctx.traefik(&node)
        && tp == at.project.as_str()
    {
        return Err(refuse(
            "traefik_project",
            format!(
                "{} is the traefik project of {node}; it is not torn down by this tool",
                tp
            ),
        ));
    }
    ctx.judge.refuse_self(&node, at.project.as_str())?;
    let dependents = scan::dependents(
        ctx,
        &Subject {
            node: &node,
            project: &at.project,
            dir: &at.dir,
            dataset: at.dataset.as_ref().map(ToString::to_string).as_deref(),
            networks: &at.networks,
        },
    )
    .await?;
    let opts = DestroyOptions {
        release_holds: req.release_holds.clone(),
        accept_uninspected: req.accept_uninspected,
    };
    // The processes the caller accepts, for the step the owner approves.
    let mut accepted: Vec<String> = Vec::new();
    let mut left = Vec::new();
    if let Some(ds) = &at.dataset {
        let zfs = ctx.zfs(&node, Lifecycle::Teardown.op()).await?;
        let pre = zfs
            .dataset_destroy_preflight(ds)
            .await
            .map_err(HlError::from)?;
        if opts.accept_uninspected {
            accepted.extend(pre.holders.uninspected.iter().map(ToString::to_string));
        }
        let binding: Vec<Blocker> = pre
            .unresolved(&opts)
            .into_iter()
            .filter(|b| !matches!(b, Blocker::ContainerHolder { container, .. } if at.containers.contains(container)))
            .collect();
        if !binding.is_empty() {
            let mut data = crate::error::ErrorData::new();
            data.insert("rule".into(), "lifecycle:destroy_blocked".into());
            data.insert(
                "blockers".into(),
                serde_json::to_value(&binding).unwrap_or_default(),
            );
            return Err(HlError::Denied {
                message: format!(
                    "{ds} cannot be destroyed ({} blocker(s): holds, clones, mounts or holders \
                     outside the project, or processes that could not be inspected); nothing was \
                     changed. data.blockers lists them; release_holds covers a hold, \
                     accept_uninspected (operator) an uninspected process",
                    binding.len()
                ),
                data,
            });
        }
    }
    match at.storage {
        Storage::Zfs => {}
        Storage::Btrfs => {
            let binding = super::storage::btrfs_blockers(
                ctx,
                &node,
                &at.dir,
                &at.containers,
                req.accept_uninspected,
            )
            .await?;
            if !binding.is_empty() {
                return Err(blocked(
                    &at.dir,
                    serde_json::to_value(&binding).unwrap_or_default(),
                ));
            }
        }
        Storage::Directory => {
            let tree = super::storage::walk(ctx, &node, &at.dir_ref, &at.dir).await?;
            let mut binding = tree.blockers;
            // A container of another project binding a path in it would
            // keep using a tree that is gone.
            binding.extend(
                dependents
                    .iter()
                    .filter(|d| d.kind == "bind_into_project")
                    .map(|d| format!("{}: {} (stop it, or drop the bind)", d.where_, d.text)),
            );
            if !binding.is_empty() {
                return Err(blocked(&at.dir, serde_json::json!(binding)));
            }
        }
    }
    let mut warnings = Vec::new();
    if let Some(w) = at.compose.warning(&at.project, "its reverse-proxy network") {
        warnings.push(w);
    }
    if at.compose.read_error.is_some() {
        left.push(LeftItem::new(
            "rp_network",
            &node,
            format!(
                "a {RP_PREFIX}* network (and its traefik route) the compose files of {} join \
                 that none of its containers is attached to: remove it with \
                 homelab_project_route, action remove",
                at.project
            ),
            "compose could not render the project and its files could not be read, so its \
             reverse-proxy network is not known",
        ));
    }
    // Every net-rp-* network of the project that nobody else joins, taken
    // out of traefik in one edit.
    let mut own_rp = Vec::new();
    for rp_net in &at.rp_networks {
        let others = scan::external_consumers(
            ctx,
            &node,
            std::slice::from_ref(&at.project),
            std::slice::from_ref(rp_net),
        )
        .await?;
        if others.is_empty() {
            own_rp.push(rp_net.clone());
        } else {
            left.push(LeftItem::new(
                "rp_network",
                &node,
                rp_net.clone(),
                "another project joins it",
            ));
        }
    }
    let route =
        super::route::plan_remove_all(ctx, &node, &at.project, &own_rp, &at.containers).await?;
    let replica = match (&at.dataset, ctx.node_standards(&node).replica) {
        (Some(ds), Some(r)) if !req.keep_replica => Some((
            r.node.clone(),
            DatasetName::parse(&format!("{}/{ds}", r.prefix))
                .map_err(|e| invalid(e.to_string()))?,
        )),
        _ => None,
    };
    let own_nets = at.networks.iter().cloned().collect();
    let needed = stopped_note(ctx, &node, &at.project, &own_nets, &at.containers)
        .await
        .map_or_else(String::new, |n| format!("; {n}"));
    let mut steps = vec![
        PlannedStep::new(
            "compose_down",
            format!(
                "compose down --rmi all {} on {node} (its containers and networks, and its \
                 services' images; an image a container of another project uses is kept{needed})",
                at.project
            ),
        ),
        PlannedStep::new(
            "own_networks",
            format!("remove the project's networks ({})", at.networks.join(", ")),
        ),
    ];
    if let Some(r) = &route {
        steps.extend(r.steps.iter().cloned());
    }
    let gone = at.storage.after_teardown();
    let accepting = match (req.accept_uninspected, at.storage) {
        (false, _) | (true, Storage::Directory) => String::new(),
        (true, Storage::Zfs) if accepted.is_empty() => {
            "; accepting any process that cannot be inspected".to_string()
        }
        (true, Storage::Zfs) => format!(
            "; accepting any process that cannot be inspected, now: {}",
            accepted.join("; ")
        ),
        (true, Storage::Btrfs) => "; a process that still cannot be inspected then stops this \
                                   step, nothing removed"
            .to_string(),
    };
    match (&at.dataset, at.storage) {
        (Some(ds), _) => {
            steps.push(PlannedStep::new(
                "destroy",
                format!("destroy dataset {ds} (zfs destroy -r; {gone}){accepting}"),
            ));
            steps.push(PlannedStep::new(
                "sanoid",
                format!("remove sanoid sections at or under {ds}"),
            ));
        }
        (None, Storage::Btrfs) => steps.push(PlannedStep::new(
            "destroy",
            format!(
                "delete btrfs subvolume {} with its compose files and pre- snapshots ({gone}){accepting}",
                at.dir
            ),
        )),
        (None, Storage::Directory) => steps.push(PlannedStep::new(
            "destroy",
            format!("remove directory {} and everything in it ({gone})", at.dir),
        )),
        (None, Storage::Zfs) => warnings.push(format!(
            "{} is not the mountpoint of its own dataset: its files are kept",
            at.dir
        )),
    }
    if let Some((rn, rd)) = &replica {
        steps.push(PlannedStep::new(
            "destroy_replica",
            format!(
                "destroy replica {rd} on {rn}{}",
                if req.accept_uninspected {
                    "; accepting any process that cannot be inspected"
                } else {
                    ""
                }
            ),
        ));
    }
    // The compose baseline record outlives the directory unless the teardown
    // removes it: the admin's own call does, a tenant's leaves it (an
    // admin-set ceiling is the owner's to drop).
    if steps.iter().any(|s| s.id == "destroy") {
        match ctx.caller.kind() {
            CallerKind::Admin => steps.push(PlannedStep::new(
                BASELINE_STEP,
                format!(
                    "forget the compose baseline record of {} on {node}",
                    at.project
                ),
            )),
            CallerKind::Tenant => left.push(LeftItem::new(
                "baseline",
                &node,
                format!(
                    "the compose baseline record of {} stays on the node: remove it with \
                     homelab_compose_baseline_remove (operator, no item) or hlctrl \
                     compose-baseline-remove",
                    at.project
                ),
                "only the owner removes a baseline record; a tenant's teardown never drops an \
                 admin-set baseline",
            )),
        }
    }
    let ask = ApprovalAsk {
        starts: false,
        op: Lifecycle::Teardown.op().to_string(),
        node: node.clone(),
        project: at.project.to_string(),
        steps: steps.iter().map(|s| s.action.clone()).collect(),
        destructive: true,
        rp_change: route
            .as_ref()
            .and_then(|r| r.after.as_ref().map(|_| (r.networks().join(", "), false))),
        unlisted_datasets: Vec::new(),
        props: Vec::new(),
        self_target: None,
        new_items: Vec::new(),
        project_dir: None,
        service: None,
    };
    for d in &dependents {
        left.push(LeftItem::new(
            &d.kind,
            d.where_.clone(),
            d.text.clone(),
            "it refers to the project; the teardown changes nothing outside it",
        ));
    }
    Ok(TeardownPlan {
        req,
        at,
        dependents,
        route,
        replica,
        opts,
        steps,
        left,
        warnings,
        ask,
    })
}

/// The preflight alone: the plan as a journal, nothing run.
///
/// # Errors
///
/// As [`plan`].
pub async fn preflight(ctx: &LifecycleCtx<'_>, req: TeardownReq) -> Result<Journal> {
    let p = plan(ctx, req).await?;
    let mut j = Journal::planned(
        Lifecycle::Teardown,
        &p.req.node,
        p.at.project.as_str(),
        &p.steps,
    );
    j.dependents = p.dependents;
    j.left_for_you = p.left;
    j.warnings.extend(p.warnings);
    j.warnings.push(scan::NOT_CHECKED.to_string());
    Ok(j)
}

/// Plan, ask, run.
///
/// # Errors
///
/// [`plan`]'s and the approval's (nothing ran); [`HlError::Lifecycle`].
pub async fn teardown(ctx: &LifecycleCtx<'_>, req: TeardownReq) -> Result<Journal> {
    let p = plan(ctx, req).await?;
    ctx.judge.approve(&p.ask).await?;
    let node = p.req.node.as_str();
    let mut j = Journal::planned(Lifecycle::Teardown, node, p.at.project.as_str(), &p.steps);
    j.dependents = p.dependents.clone();
    let mut run = Run::new(j);
    // Who needed a network, kept outside the step: one that fails has no
    // detail to say it in.
    let mut needed = None;
    run.step("compose_down", async {
        // With nothing running there may still be images to remove, which
        // only a project compose renders can name.
        if nothing_running(&p.at) && p.at.compose.render_error.is_some() {
            return Ok(StepEnd::Skipped(
                "no container or network of the project, and compose cannot render it to \
                 name its images"
                    .into(),
            ));
        }
        ctx.judge
            .self_network(node, p.at.project.as_str(), "compose.down")
            .await?;
        // The down removes the project's networks itself. Docker keeps one
        // with a running container of another project on it (`own_networks`
        // then fails), but not one only a stopped container needs: the detail
        // names that one.
        let networks = p.at.networks.iter().cloned().collect();
        needed = stopped_note(ctx, node, &p.at.project, &networks, &p.at.containers).await;
        let mut d = ctx
            .compose
            .run(node, &p.at.project, ComposeVerb::Rmi, &[])
            .await?;
        add_note(&mut d, needed.take());
        Ok(StepEnd::Done(d))
    })
    .await;
    if let Some(n) = needed.take() {
        run.warn(n);
    }
    let mut notes: Vec<String> = Vec::new();
    run.step("own_networks", async {
        let mut removed = Vec::new();
        for n in &p.at.networks {
            if let StepEnd::Done(d) =
                super::route::remove_network(ctx, node, n, &p.at.project).await?
            {
                removed.push(n.clone());
                notes.extend(d["note"].as_str().map(str::to_string));
            }
        }
        Ok(if removed.is_empty() {
            StepEnd::Skipped("none left after the down".into())
        } else {
            let mut d = json!({"removed": removed});
            for n in notes.drain(..) {
                add_note(&mut d, Some(n));
            }
            StepEnd::Done(d)
        })
    })
    .await;
    for n in notes {
        run.warn(n);
    }
    if let Some(r) = &p.route {
        super::route::run_steps(ctx, r, &mut run).await;
    }
    if let Some(ds) = &p.at.dataset {
        run.step("destroy", async {
            let zfs = ctx.zfs(node, Lifecycle::Teardown.op()).await?;
            match zfs.destroy_dataset(ds, &p.opts).await {
                Ok(o) => Ok(StepEnd::Done(json!({"destroyed": o.destroyed}))),
                Err(e) => {
                    let e = HlError::from(e);
                    if matches!(e, HlError::NotFound { .. }) {
                        Ok(StepEnd::Skipped(format!("{ds} does not exist")))
                    } else {
                        Err(e)
                    }
                }
            }
        })
        .await;
        run.step("sanoid", async {
            let names = scan::sanoid_sections(ctx, node, &ds.to_string()).await?;
            if names.is_empty() {
                return Ok(StepEnd::Skipped("no section".into()));
            }
            let zfs = ctx.zfs(node, Lifecycle::Teardown.op()).await?;
            let mut removed = Vec::new();
            for name in names {
                let d = Dataset::parse(&name).map_err(|e| invalid(e.to_string()))?;
                let sha = zfs.sanoid_get(&d).await?.sha256.to_string();
                zfs.sanoid_remove(&d, &sha).await?;
                removed.push(name);
            }
            Ok(StepEnd::Done(json!({"removed": removed})))
        })
        .await;
    }
    if p.at.dataset.is_none() && p.at.storage != Storage::Zfs {
        let mut progress = super::storage::Progress::default();
        run.step("destroy", async {
            super::storage::destroy(
                ctx,
                node,
                p.at.storage,
                &p.at.dir_ref,
                &p.at.dir,
                Lifecycle::Teardown.op(),
                &mut progress,
            )
            .await
        })
        .await;
        // What a step that stopped part-way already removed is not
        // restorable: the journal says so beside the step's error.
        if run.failed()
            && let Some(w) = progress.describe(&p.at.dir)
        {
            run.warn(w);
        }
    }
    if let Some((rn, rd)) = &p.replica {
        run.step("destroy_replica", async {
            let zfs = ctx.zfs(rn, Lifecycle::Teardown.op()).await?;
            let opts = DestroyOptions {
                accept_uninspected: p.opts.accept_uninspected,
                ..DestroyOptions::default()
            };
            match zfs.destroy_dataset(rd, &opts).await {
                Ok(o) => Ok(StepEnd::Done(json!({"node": rn, "destroyed": o.destroyed}))),
                Err(e) => {
                    let e = HlError::from(e);
                    if matches!(e, HlError::NotFound { .. }) {
                        Ok(StepEnd::Skipped(format!("{rd} does not exist on {rn}")))
                    } else {
                        Err(e)
                    }
                }
            }
        })
        .await;
    }
    if p.steps.iter().any(|s| s.id == BASELINE_STEP) {
        let mut not_removed = None;
        run.step(BASELINE_STEP, async {
            // The baseline outlives the directory; its lock unit is the
            // top-level directory the project lived in, which a lookup can no
            // longer supply. A failure here leaves a record and nothing
            // else undone, and a re-run of the call would find no project,
            // so it is reported, not raised: `left` names the way out.
            let forgotten = async {
                let dir = LockName::parse(p.at.dir_ref.rel.first())
                    .map_err(|e| invalid(e.to_string()))?;
                let target = crate::compose_baseline::ChangeTarget {
                    runner: ctx.runner.as_ref(),
                    node,
                    host: &ctx.entry(node)?.ssh_host,
                    user: &ctx.cfg.deploy_user,
                    project: &p.at.project,
                    role: &Role::Admin,
                    reason: None,
                };
                crate::compose_baseline::forget(&target, Some(&dir)).await
            }
            .await;
            Ok(match forgotten {
                Ok(f) => StepEnd::Done(json!({"removed": f.removed})),
                Err(e) => {
                    let why = format!("the baseline record was not removed: {e}");
                    let error = crate::error::envelope(&e);
                    not_removed = Some((why.clone(), Some(error.clone())));
                    StepEnd::SkippedByError { why, error }
                }
            })
        })
        .await;
        // A step before this one failed after the storage was destroyed: the
        // call cannot be repeated (the project can no longer be found), so
        // the record is left for the owner here too.
        let stopped_after_destroy = not_removed.is_none()
            && run
                .journal()
                .step(BASELINE_STEP)
                .is_some_and(|s| s.status == super::StepStatus::NotRun)
            && run
                .journal()
                .step("destroy")
                .is_some_and(|s| s.status == super::StepStatus::Done);
        if stopped_after_destroy {
            // The step that stopped the run: its structured error is the
            // item's, so a caller reading `left_for_you` need not match the
            // failed step by hand.
            let stopped_by = run
                .journal()
                .steps
                .iter()
                .find(|s| s.status == super::StepStatus::Failed)
                .and_then(|s| s.error.clone());
            not_removed = Some((
                "the teardown stopped after the storage was destroyed".to_string(),
                stopped_by,
            ));
        }
        if let Some((why, error)) = not_removed {
            let left = LeftItem::new(
                "baseline",
                node,
                format!(
                    "the compose baseline record of {} stays on the node: remove it with \
                     homelab_compose_baseline_remove (no item) or hlctrl compose-baseline-remove",
                    p.at.project
                ),
                &why,
            );
            run.left(match error {
                Some(error) => left.with_error(error),
                None => left,
            });
        }
    }
    for l in p.left.clone() {
        run.left(l);
    }
    for (kind, what) in [
        (
            "named_volume",
            "docker volume rm of the project's volumes, when unneeded (compose down keeps them)",
        ),
        (
            "units",
            "systemctl disable --now any unit that refers to the project, then daemon-reload",
        ),
        (
            "policy",
            "drop policy entries naming the project from the config repo",
        ),
        ("kopia", "drop backup policies on the project's path"),
    ] {
        run.left(LeftItem::new(
            kind,
            node,
            what,
            "not changed by the teardown",
        ));
    }
    for w in &p.warnings {
        run.warn(w.clone());
    }
    run.warn(scan::NOT_CHECKED);
    run.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(text: &str, included: bool) -> ComposeFile {
        ComposeFile {
            path: "/srv/app/compose.yaml".into(),
            text: text.into(),
            included,
        }
    }

    fn text(files: Vec<ComposeFile>) -> ComposeText {
        ComposeText {
            files,
            render_error: None,
            read_error: None,
        }
    }

    fn sets(yaml: &str) -> Option<bool> {
        text(vec![file(yaml, false)]).sets_name()
    }

    #[test]
    fn a_string_name_is_set_and_everything_else_is_not() {
        assert_eq!(sets("name: app\nservices: {}\n"), Some(true));
        assert_eq!(sets("name: 'app'\n"), Some(true));
        assert_eq!(sets("name: \"\"\n"), Some(true));
        // characterized: a quoted number is a string; a bare one is not read as
        // one, nor is null, a list or a boolean.
        assert_eq!(sets("name: '5'\n"), Some(true));
        assert_eq!(sets("name: 5\n"), Some(false));
        assert_eq!(sets("name: true\n"), Some(false));
        assert_eq!(sets("name: ~\n"), Some(false));
        assert_eq!(sets("name:\n"), Some(false));
        assert_eq!(sets("name: [a]\n"), Some(false));
        assert_eq!(sets("name: {a: b}\n"), Some(false));
    }

    #[test]
    fn a_file_without_name_or_that_is_not_a_mapping_sets_none() {
        for yaml in [
            "",
            "---\n",
            "# c\n",
            "services: {}\n",
            "- name: a\n",
            "just text\n",
        ] {
            assert_eq!(sets(yaml), Some(false), "{yaml:?}");
        }
    }

    #[test]
    fn an_unparsable_file_sets_none() {
        for yaml in [
            "name: [\n",
            "name: a\nname: b\n",
            "name: a\n---\nname: b\n",
            "a:\n\tb: 1\n",
        ] {
            assert_eq!(sets(yaml), Some(false), "{yaml:?}");
        }
    }

    #[test]
    fn an_included_file_does_not_count_and_any_named_file_does() {
        let t = text(vec![
            file("services: {}\n", false),
            file("name: inc\n", true),
        ]);
        assert_eq!(t.sets_name(), Some(false));
        let t = text(vec![
            file("services: {}\n", false),
            file("name: a\n", false),
        ]);
        assert_eq!(t.sets_name(), Some(true));
        assert_eq!(text(Vec::new()).sets_name(), Some(false));
    }

    #[test]
    fn a_name_through_an_alias_or_a_tag() {
        // An alias is expanded, so it is a string.
        assert_eq!(sets("x: &n app\nname: *n\n"), Some(true));
        // characterized: the string accessor looks through a custom tag.
        assert_eq!(sets("name: !custom app\n"), Some(true));
        // A merge key is not applied: a name that only a merge supplies is unseen.
        assert_eq!(sets("x: &d {name: app}\n<<: *d\n"), Some(false));
    }

    #[test]
    fn a_read_error_means_unknown() {
        let mut t = text(vec![file("name: a\n", false)]);
        t.read_error = Some(Arc::new(HlError::Config("x".into())));
        assert_eq!(t.sets_name(), None);
    }
}
