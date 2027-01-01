//! `homelab_project_route` / `hlctrl project-route`: give a project its own
//! reverse-proxy network (`net-rp-<slug>`) on the node's traefik, or take
//! one away.
//!
//! The traefik project and service are the `standards` section's
//! (`traefik_project`, `traefik_service`, per node over global). The plan
//! reads traefik's compose file, checks the slug is free (not a docker
//! network traefik does not declare, not joined by another project), plans
//! the edit ([`super::rp`]) and runs the compose standards on the file
//! before and after: a finding of error severity the edit would add stops
//! the call, the admin's too (it is the tool's own consistency check).
//!
//! Steps for `add`: the edit (through the compose write path: traefik's
//! lock, the `pre-` snapshot, compare-and-swap), the self-network guard,
//! `up` of the traefik service (which creates the network), and a check
//! that the network exists, internal, labelled with the traefik project.
//! For `remove`: the edit, the guard, the `up`, then `docker.network_remove`,
//! which docker refuses while a running container is attached. A stopped
//! container that needs the network does not keep it: the step's text, which
//! the owner approves, and its detail name it.

use std::collections::BTreeSet;

use hlctrl_priv::proto::docker_ops::ComposeVerb;
use hlctrl_priv::proto::role::{NetworkName, Role};
use hlctrl_priv::proto::types::{ProjectName, ServiceName};
use serde_json::json;

use super::ctx::LifecycleCtx;
use super::judge::ApprovalAsk;
use super::network_users::{StoppedUsers, add_note, stopped_note};
use super::{Journal, Lifecycle, PlannedStep, Run, StepEnd, rp};
use crate::error::{HlError, Result};
use crate::files::attrs::AttrRequest;
use crate::files::read::read_write_base;
use crate::files::target::{FileSelector, ResolvedFile, resolve_file};
use crate::fs::guard::Operation;
use crate::standards::{Finding, RP_PREFIX, Target};

/// Add or remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    Add,
    Remove,
}

/// A route call.
#[derive(Debug, Clone)]
pub struct RouteRequest {
    pub node: String,
    pub slug: String,
    pub action: RouteAction,
    /// The project the network is for: its own compose joining the network
    /// does not make the slug taken.
    pub project: Option<ProjectName>,
}

/// A planned route: what the steps act on.
pub struct RoutePlan {
    pub req: RouteRequest,
    pub network: String,
    pub traefik: ProjectName,
    pub service: ServiceName,
    pub resolved: ResolvedFile,
    pub before: String,
    /// `None`: the file already says what was asked.
    pub after: Option<String>,
    /// More networks taken out in the same edit ([`plan_remove_all`]):
    /// each is removed after `network`, in its own step.
    pub extra_networks: Vec<String>,
    /// A step names a stopped container (needing its network, or not read):
    /// the removal is asked about though traefik's file is not edited.
    pub names_stopped: bool,
    pub steps: Vec<PlannedStep>,
    pub warnings: Vec<String>,
}

fn conflict(reason: &str, message: String) -> HlError {
    let mut data = crate::error::ErrorData::new();
    data.insert("reason".into(), reason.into());
    HlError::Denied {
        message,
        data: {
            data.insert("rule".into(), format!("lifecycle:{reason}").into());
            data
        },
    }
}

/// The traefik project's compose file on `node`, resolved for a write.
async fn traefik_file(
    ctx: &LifecycleCtx<'_>,
    node: &str,
) -> Result<(ProjectName, ServiceName, ResolvedFile)> {
    let (tp, ts) = ctx.traefik(node)?;
    let traefik = ProjectName::parse(&tp).map_err(|e| HlError::InvalidInput {
        message: format!("standards traefik_project {tp:?}: {e}"),
    })?;
    let service = ServiceName::parse(&ts).map_err(|e| HlError::InvalidInput {
        message: format!("standards traefik_service {ts:?}: {e}"),
    })?;
    let resolved = resolve_file(
        ctx.runner.as_ref(),
        ctx.inv,
        ctx.cfg,
        ctx.caller.clone(),
        &tp,
        Some(node),
        &FileSelector::Compose,
        Operation::Mutate,
    )
    .await
    .map_err(|e| match e {
        HlError::NotFound { .. } => HlError::NotFound {
            message: format!(
                "the traefik project {tp} (standards.nodes.{node}.traefik_project, else \
                 standards.traefik_project) is not running on {node}"
            ),
            data: Default::default(),
        },
        e => e,
    })?;
    if resolved.project.as_ref().map(ProjectName::as_str) != Some(tp.as_str()) {
        return Err(HlError::NotFound {
            message: format!(
                "{tp} on {node} resolved to project {:?}, not the traefik project named by \
                 standards.traefik_project",
                resolved.project
            ),
            data: Default::default(),
        });
    }
    Ok((traefik, service, resolved))
}

/// The error findings `after` adds over `before`, on traefik's file.
async fn added_findings(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    resolved: &ResolvedFile,
    before: &str,
    after: &str,
) -> Result<Vec<Finding>> {
    let Some(cfg) = ctx.standards.filter(|c| c.enabled) else {
        return Ok(Vec::new());
    };
    let target = Target {
        node,
        project: resolved.project.as_ref().map_or("", ProjectName::as_str),
        lan_ip: ctx.inv.get(node).and_then(|e| e.lan_ip),
    };
    let report = |text: String| async move {
        let check = crate::files::validate::validate_compose_shared(
            ctx.runner.as_ref(),
            resolved,
            &text,
            None,
        )
        .await?;
        Ok::<_, HlError>(
            check
                .and_then(|c| crate::standards::report(Some(cfg), target, &c))
                .map(|r| r.findings)
                .unwrap_or_default(),
        )
    };
    let had = report(before.to_string()).await?;
    let has = report(after.to_string()).await?;
    let key = |f: &Finding| (f.rule, f.service.clone(), f.message.clone());
    let had: Vec<_> = had.iter().map(key).collect();
    Ok(has
        .into_iter()
        .filter(|f| f.refuses_tenant() && !had.contains(&key(f)))
        .collect())
}

/// Plan a route call: every read and check, nothing changed.
///
/// # Errors
///
/// `invalid_input` (a bad slug, an edit the tool cannot make), `denied`
/// with rule `lifecycle:slug_taken`, `not_found` (no traefik project), and
/// the reads'.
pub async fn plan(ctx: &LifecycleCtx<'_>, req: RouteRequest) -> Result<RoutePlan> {
    let mut p = plan_edit(ctx, req).await?;
    p.name_stopped(ctx, &BTreeSet::new()).await;
    Ok(p)
}

/// [`plan`], without the stopped containers in the removal's text.
async fn plan_edit(ctx: &LifecycleCtx<'_>, req: RouteRequest) -> Result<RoutePlan> {
    let slug = rp::parse_slug(&req.slug)?;
    let network = rp::network(&slug);
    let (traefik, service, resolved) = traefik_file(ctx, &req.node).await?;
    let before = read_write_base(ctx.runner.as_ref(), &resolved)
        .await?
        .content;
    let client = ctx.client(&req.node)?;
    let live = client
        .docker_networks(&Role::Admin)
        .await?
        .networks
        .into_iter()
        .find(|n| n.name == network);
    let after = match req.action {
        RouteAction::Add => {
            let edit = rp::plan_add(&before, service.as_str(), &slug)?;
            let declared = edit.is_none() || before.contains(&format!("{network}:"));
            if let Some(n) = &live
                && n.compose_project() != Some(traefik.as_str())
                && !declared
            {
                return Err(conflict(
                    "slug_taken",
                    format!(
                        "network {network} exists on {} and traefik does not declare it \
                         (project {:?}); pick another slug",
                        req.node,
                        n.compose_project()
                    ),
                ));
            }
            let consumers = super::scan::external_consumers(
                ctx,
                &req.node,
                std::slice::from_ref(&traefik),
                std::slice::from_ref(&network),
            )
            .await?;
            if let Some((p, file, _)) = consumers
                .iter()
                .find(|(p, _, _)| req.project.as_ref().is_none_or(|own| own != p))
            {
                return Err(conflict(
                    "slug_taken",
                    format!("project {p} already joins {network} ({file}); pick another slug"),
                ));
            }
            edit.map(|e| e.after)
        }
        RouteAction::Remove => rp::plan_remove(&before, service.as_str(), &slug)?.map(|e| e.after),
    };
    if let Some(after) = &after {
        let added = added_findings(ctx, &req.node, &resolved, &before, after).await?;
        if !added.is_empty() {
            let lines: Vec<String> = added.iter().map(Finding::line_text).collect();
            return Err(HlError::InvalidInput {
                message: format!(
                    "the edit of traefik's compose file would add compose standards findings \
                     ({}); nothing was changed",
                    lines.join("; ")
                ),
            });
        }
    }
    let file = resolved.path.clone();
    let words = match req.action {
        RouteAction::Add => "declare and attach",
        RouteAction::Remove => "take out",
    };
    let mut steps = vec![
        PlannedStep::new("edit", format!("{words} {network} in {file}")),
        PlannedStep::new(
            "self_network",
            format!("check this server keeps its networks across up of {traefik}/{service}"),
        ),
        PlannedStep::new(
            "up",
            format!("compose up {traefik} {service} on {}", req.node),
        ),
    ];
    steps.push(match req.action {
        RouteAction::Add => {
            PlannedStep::new("confirm", format!("check {network} exists, internal"))
        }
        RouteAction::Remove => PlannedStep::new(
            "network_remove",
            format!("remove network {network} on {}", req.node),
        ),
    });
    Ok(RoutePlan {
        req,
        network,
        traefik,
        service,
        resolved,
        before,
        after,
        extra_networks: Vec::new(),
        names_stopped: false,
        steps,
        warnings: Vec::new(),
    })
}

impl RoutePlan {
    /// Every network the plan adds or removes.
    pub fn networks(&self) -> Vec<String> {
        std::iter::once(self.network.clone())
            .chain(self.extra_networks.iter().cloned())
            .collect()
    }

    /// Say in each `network_remove` step which stopped containers need its
    /// network, less those in `leaving` and the traefik service's own, which
    /// the `up` before it recreates off the network.
    async fn name_stopped(&mut self, ctx: &LifecycleCtx<'_>, leaving: &BTreeSet<String>) {
        if self.req.action != RouteAction::Remove {
            return;
        }
        let node = self.req.node.as_str();
        let mut leaving = leaving.clone();
        // Not listed: at worst traefik's container is named too.
        if let Ok(own) =
            super::service::service_containers(ctx, node, &self.traefik, self.service.as_str())
                .await
        {
            leaving.extend(own.into_iter().map(|(name, _)| name));
        }
        let networks = self.networks();
        let all = networks.iter().cloned().collect();
        let users = StoppedUsers::read(ctx, node, &self.traefik, &all, &leaving).await;
        for (i, n) in networks.iter().enumerate() {
            let id = network_remove_id(i, n);
            if let Some(note) = users.note([n])
                && let Some(step) = self.steps.iter_mut().find(|s| s.id == id)
            {
                step.action = format!("{} ({note})", step.action);
                self.names_stopped = true;
            }
        }
    }
}

/// The step id of removing `network`, the `n`th of a plan's networks.
fn network_remove_id(n: usize, network: &str) -> String {
    if n == 0 {
        "network_remove".to_string()
    } else {
        format!("network_remove:{network}")
    }
}

/// One route removal for every network of `networks` (a teardown's
/// `net-rp-*` networks): one edit of traefik's compose file that takes them
/// all out, one `up` of traefik, then each network removed. `None` for no
/// network. `leaving` are containers that go before the networks do: none is
/// named as needing one.
///
/// # Errors
///
/// As [`plan`]'s, for the first network; the standards check on the edit
/// that takes them all out.
pub async fn plan_remove_all(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    project: &ProjectName,
    networks: &[String],
    leaving: &BTreeSet<String>,
) -> Result<Option<RoutePlan>> {
    let Some((first, rest)) = networks.split_first() else {
        return Ok(None);
    };
    let slug = |n: &str| n.trim_start_matches(RP_PREFIX).to_string();
    let mut p = plan_edit(
        ctx,
        RouteRequest {
            node: node.to_string(),
            slug: slug(first),
            action: RouteAction::Remove,
            project: Some(project.clone()),
        },
    )
    .await?;
    if rest.is_empty() {
        p.name_stopped(ctx, leaving).await;
        return Ok(Some(p));
    }
    let mut text = p.after.clone().unwrap_or_else(|| p.before.clone());
    for n in rest {
        if let Some(e) = rp::plan_remove(&text, p.service.as_str(), &slug(n))? {
            text = e.after;
        }
    }
    p.after = (text != p.before).then_some(text);
    if let Some(after) = &p.after {
        let added = added_findings(ctx, node, &p.resolved, &p.before, after).await?;
        if !added.is_empty() {
            let lines: Vec<String> = added.iter().map(Finding::line_text).collect();
            return Err(HlError::InvalidInput {
                message: format!(
                    "the edit of traefik's compose file would add compose standards findings \
                     ({}); nothing was changed",
                    lines.join("; ")
                ),
            });
        }
    }
    p.extra_networks = rest.to_vec();
    let all = p.networks().join(", ");
    if let Some(edit) = p.steps.iter_mut().find(|s| s.id == "edit") {
        edit.action = format!("take out {all} in {}", p.resolved.path);
    }
    for (i, n) in rest.iter().enumerate() {
        p.steps.push(PlannedStep::new(
            &network_remove_id(i + 1, n),
            format!("remove network {n} on {node}"),
        ));
    }
    p.name_stopped(ctx, leaving).await;
    Ok(Some(p))
}

/// What the approval prompt is asked for a route plan.
pub fn ask(plan: &RoutePlan) -> ApprovalAsk {
    ApprovalAsk {
        starts: false,
        op: Lifecycle::Route.op().to_string(),
        node: plan.req.node.clone(),
        project: plan.traefik.to_string(),
        steps: plan.steps.iter().map(|s| s.action.clone()).collect(),
        destructive: false,
        rp_change: (plan.after.is_some() || plan.names_stopped)
            .then(|| (plan.network.clone(), plan.req.action == RouteAction::Add)),
        unlisted_datasets: Vec::new(),
        props: Vec::new(),
        self_target: None,
        new_items: Vec::new(),
        project_dir: None,
        service: None,
    }
}

/// Plan, ask, run: the whole call.
///
/// # Errors
///
/// [`plan`]'s and the approval's (nothing ran); [`HlError::Lifecycle`] for a
/// step that failed.
pub async fn route(ctx: &LifecycleCtx<'_>, req: RouteRequest) -> Result<Journal> {
    let plan = plan(ctx, req).await?;
    ctx.judge.approve(&ask(&plan)).await?;
    let mut run = Run::new(Journal::planned(
        Lifecycle::Route,
        &plan.req.node,
        plan.traefik.as_str(),
        &plan.steps,
    ));
    run_steps(ctx, &plan, &mut run).await;
    run.finish()
}

/// The route's steps, into `run` (shared with create and teardown, whose
/// plans hold these steps under the same ids).
pub async fn run_steps(ctx: &LifecycleCtx<'_>, plan: &RoutePlan, run: &mut Run) {
    let node = plan.req.node.as_str();
    run.step("edit", async {
        let Some(after) = &plan.after else {
            return Ok(StepEnd::Skipped("traefik's compose file already says so".into()));
        };
        let entry = ctx.entry(node)?.clone();
        let change = crate::files::change::write_validated(
            ctx.runner.as_ref(),
            &entry,
            &plan.resolved,
            &plan.before,
            after,
            &AttrRequest::default(),
            ctx.holder(Lifecycle::Route.op()),
            None,
            ctx.judge.write_gate().with_standards(ctx.standards).with_file_rules(ctx.file_rules),
            crate::files::apply::MissingParents::Refuse,
        )
        .await?;
        Ok(StepEnd::Done(json!({"path": plan.resolved.path, "diff": change.to_value(serde_json::Value::Null)["diff"]})))
    })
    .await;
    run.step("self_network", async {
        ctx.judge
            .self_network(node, plan.traefik.as_str(), "compose.up")
            .await?;
        Ok(StepEnd::done())
    })
    .await;
    run.step("up", async {
        if plan.after.is_none() && plan.req.action == RouteAction::Add {
            let exists = ctx
                .client(node)?
                .docker_networks(&Role::Admin)
                .await?
                .networks
                .iter()
                .any(|n| n.name == plan.network);
            if exists {
                return Ok(StepEnd::Skipped(format!("{} exists", plan.network)));
            }
        }
        let d = ctx
            .compose
            .run(
                node,
                &plan.traefik,
                ComposeVerb::Up,
                std::slice::from_ref(&plan.service),
            )
            .await?;
        Ok(StepEnd::Done(d))
    })
    .await;
    match plan.req.action {
        RouteAction::Add => {
            run.step("confirm", async {
                let n = ctx
                    .client(node)?
                    .docker_networks(&Role::Admin)
                    .await?
                    .networks
                    .into_iter()
                    .find(|n| n.name == plan.network)
                    .ok_or_else(|| {
                        HlError::Compose(format!(
                            "{} was not created by the up of {}",
                            plan.network, plan.traefik
                        ))
                    })?;
                if !n.internal || n.compose_project() != Some(plan.traefik.as_str()) {
                    return Err(HlError::Compose(format!(
                        "{} exists but is not internal and labelled with {} (internal {}, \
                         project {:?})",
                        plan.network,
                        plan.traefik,
                        n.internal,
                        n.compose_project()
                    )));
                }
                Ok(StepEnd::Done(json!({"network": n.name, "id": n.id})))
            })
            .await;
        }
        RouteAction::Remove => {
            for (i, n) in plan.networks().iter().enumerate() {
                run.step(&network_remove_id(i, n), async {
                    remove_network(ctx, node, n, &plan.traefik).await
                })
                .await;
            }
        }
    }
}

/// `docker.network_remove` of `network`, which project `expect` made; skipped
/// when it is gone. Every network a lifecycle removes goes through here.
///
/// The helper refuses one with running containers attached. Containers that
/// are not running and need it do not keep it: the detail's `note` names
/// them, and any that could not be read, as they are just before the removal.
///
/// # Errors
///
/// The helper's: `conflict` (`in_use`), with the running containers.
pub async fn remove_network(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    network: &str,
    expect: &ProjectName,
) -> Result<StepEnd> {
    let name = NetworkName::parse(network).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    ctx.judge
        .self_network(node, network, "network.remove")
        .await?;
    let client = ctx.client(node)?;
    let listed = client.docker_networks(&Role::Admin).await?;
    // Asked only of a network that is there and that the helper would remove.
    let mut note = None;
    if listed
        .networks
        .iter()
        .find(|n| n.name == network)
        .map_or(listed.truncated, |n| n.members.is_empty())
    {
        let one = BTreeSet::from([network.to_string()]);
        note = stopped_note(ctx, node, expect, &one, &BTreeSet::new()).await;
    }
    match client
        .docker_network_remove(&name, Some(expect), &Role::Admin)
        .await
    {
        Ok(r) => {
            let mut detail = json!({"network": r.name, "id": r.id});
            add_note(&mut detail, note);
            Ok(StepEnd::Done(detail))
        }
        Err(HlError::NotFound { .. }) => Ok(StepEnd::Skipped(format!("{network} does not exist"))),
        Err(e) => Err(e),
    }
}
