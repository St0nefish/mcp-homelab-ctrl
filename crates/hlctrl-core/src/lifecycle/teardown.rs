//! `homelab_project_teardown` / `hlctrl project-teardown`: take a compose
//! project off a node whole.
//!
//! The preflight (also the plan) reports what depends on the project
//! ([`super::scan::dependents`]) and what would block destroying its dataset
//! (`dataset_destroy_preflight`), each blocker classified: a holder that is
//! one of the project's own containers is resolved by the `compose_down`
//! step; a hold is resolved when `release_holds` names it; anything else
//! refuses the call for every caller, nothing done. The traefik project and
//! the server's own project are refused too.
//!
//! Steps: `compose_down`; `own_networks` (each network labelled with the
//! project still present, removed); `route_remove` (the project's
//! `net-rp-*` network on traefik, when no other project joins it);
//! `destroy` (the dataset, which re-runs its preflight in its own lock
//! session and releases NFS itself); `sanoid` (every section at or under
//! the dataset, removed after the destroy so a failed destroy leaves the
//! data snapshotted); `destroy_replica` (`<replica prefix>/<dataset>` on
//! the replica node, unless kept).

use std::collections::BTreeSet;

use hlctrl_priv::proto::docker_ops::{
    ComposeLocate, ComposeVerb, LabelKeys, ProjectParams, WellKnownLabel,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::ProjectName;
use hlctrl_priv::proto::zfs_ops::{Dataset, ZfsResolvePath, ZfsResolvePathParams};
use serde_json::json;

use super::ctx::LifecycleCtx;
use super::judge::ApprovalAsk;
use super::route::{RouteAction, RoutePlan, RouteRequest};
use super::scan::{self, Subject};
use super::{Journal, LeftItem, Lifecycle, PlannedStep, Run, StepEnd};
use crate::error::{HlError, Result};
use crate::fs::destroy::{Blocker, DestroyOptions, HoldRef};
use crate::fs::path::DatasetName;
use crate::standards::RP_PREFIX;

/// A teardown call.
#[derive(Debug, Clone, Default)]
pub struct TeardownReq {
    pub node: String,
    pub project: String,
    pub release_holds: Vec<HoldRef>,
    pub keep_replica: bool,
}

/// What the project is on the node.
#[derive(Debug, Clone)]
pub struct Located {
    pub project: ProjectName,
    pub dir: String,
    /// The dataset mounted exactly at the project directory, when there is one.
    pub dataset: Option<DatasetName>,
    /// The project's own networks now (labelled with it).
    pub networks: Vec<String>,
    /// The `net-rp-*` networks its compose files join.
    pub rp_networks: Vec<String>,
    /// Its containers' names.
    pub containers: BTreeSet<String>,
}

fn invalid(m: impl Into<String>) -> HlError {
    HlError::InvalidInput { message: m.into() }
}

/// `project` on `node`: its directory, dataset, networks and containers.
///
/// # Errors
///
/// `not_found` for a project the node does not know.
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
    let at = client
        .call::<ZfsResolvePath>(&ZfsResolvePathParams {
            path: loc.dir.clone(),
        })
        .await;
    let dataset = match at {
        Ok(r) if r.mountpoint.as_deref() == Some(dir.as_str()) => r
            .dataset
            .and_then(|d| DatasetName::parse(&d.to_string()).ok()),
        _ => None,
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
    let entry = ctx.entry(node)?;
    let rp_networks = match crate::files::validate::dry_run(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        &project,
        Role::Admin,
        None,
    )
    .await
    {
        Ok(c) => {
            let mut rp: Vec<String> = c
                .standards
                .iter()
                .flat_map(|s| s.files.iter())
                .flat_map(|f| scan::external_joins(&f.text))
                .map(|(_, n)| n)
                .filter(|n| n.starts_with(RP_PREFIX))
                .collect();
            rp.sort();
            rp.dedup();
            rp
        }
        Err(_) => Vec::new(),
    };
    Ok(Located {
        project,
        dir,
        dataset,
        networks,
        rp_networks,
        containers,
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
    pub ask: ApprovalAsk,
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
/// `self_target` through the judge), `not_found`, and the reads'.
pub async fn plan(ctx: &LifecycleCtx<'_>, req: TeardownReq) -> Result<TeardownPlan> {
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
    };
    let mut left = Vec::new();
    if let Some(ds) = &at.dataset {
        let zfs = ctx.zfs(&node, Lifecycle::Teardown.op()).await?;
        let pre = zfs
            .dataset_destroy_preflight(ds)
            .await
            .map_err(HlError::from)?;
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
                     outside the project); nothing was changed. data.blockers lists them; \
                     release_holds covers a hold",
                    binding.len()
                ),
                data,
            });
        }
    }
    // The project's own net-rp-* network, when nobody else joins it.
    let mut route = None;
    for rp_net in &at.rp_networks {
        let others = scan::external_consumers(
            ctx,
            &node,
            std::slice::from_ref(&at.project),
            std::slice::from_ref(rp_net),
        )
        .await?;
        let slug = rp_net.trim_start_matches(RP_PREFIX).to_string();
        if !others.is_empty() || route.is_some() {
            left.push(LeftItem::new(
                "rp_network",
                &node,
                rp_net.clone(),
                if others.is_empty() {
                    "only one reverse-proxy network is removed per teardown"
                } else {
                    "another project joins it"
                },
            ));
            continue;
        }
        route = Some(
            super::route::plan(
                ctx,
                RouteRequest {
                    node: node.clone(),
                    slug,
                    action: RouteAction::Remove,
                    project: Some(at.project.clone()),
                },
            )
            .await?,
        );
    }
    let replica = match (&at.dataset, ctx.node_standards(&node).replica) {
        (Some(ds), Some(r)) if !req.keep_replica => Some((
            r.node.clone(),
            DatasetName::parse(&format!("{}/{ds}", r.prefix))
                .map_err(|e| invalid(e.to_string()))?,
        )),
        _ => None,
    };
    let mut steps = vec![
        PlannedStep::new(
            "compose_down",
            format!("compose down {} on {node}", at.project),
        ),
        PlannedStep::new(
            "own_networks",
            format!("remove the project's networks ({})", at.networks.join(", ")),
        ),
    ];
    if let Some(r) = &route {
        steps.extend(r.steps.iter().cloned());
    }
    if let Some(ds) = &at.dataset {
        steps.push(PlannedStep::new(
            "destroy",
            format!("destroy dataset {ds} (zfs destroy -r)"),
        ));
        steps.push(PlannedStep::new(
            "sanoid",
            format!("remove sanoid sections at or under {ds}"),
        ));
    }
    if let Some((rn, rd)) = &replica {
        steps.push(PlannedStep::new(
            "destroy_replica",
            format!("destroy replica {rd} on {rn}"),
        ));
    }
    let ask = ApprovalAsk {
        op: Lifecycle::Teardown.op().to_string(),
        node: node.clone(),
        project: at.project.to_string(),
        steps: steps.iter().map(|s| s.action.clone()).collect(),
        destructive: true,
        rp_change: route
            .as_ref()
            .and_then(|r| r.after.as_ref().map(|_| (r.network.clone(), false))),
        unlisted_datasets: Vec::new(),
        props: Vec::new(),
        self_target: None,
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
    run.step("compose_down", async {
        if p.at.containers.is_empty() && p.at.networks.is_empty() {
            return Ok(StepEnd::Skipped(
                "no container or network of the project".into(),
            ));
        }
        ctx.judge
            .self_network(node, p.at.project.as_str(), "compose.down")
            .await?;
        let d = ctx
            .compose
            .run(node, &p.at.project, ComposeVerb::Down, &[])
            .await?;
        Ok(StepEnd::Done(d))
    })
    .await;
    run.step("own_networks", async {
        let mut removed = Vec::new();
        for n in &p.at.networks {
            if let StepEnd::Done(_) =
                super::route::remove_network(ctx, node, n, Some(&p.at.project)).await?
            {
                removed.push(n.clone());
            }
        }
        Ok(if removed.is_empty() {
            StepEnd::Skipped("none left after the down".into())
        } else {
            StepEnd::Done(json!({"removed": removed}))
        })
    })
    .await;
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
    if let Some((rn, rd)) = &p.replica {
        run.step("destroy_replica", async {
            let zfs = ctx.zfs(rn, Lifecycle::Teardown.op()).await?;
            match zfs.destroy_dataset(rd, &DestroyOptions::default()).await {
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
    run.warn(scan::NOT_CHECKED);
    run.finish()
}
