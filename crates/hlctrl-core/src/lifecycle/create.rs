//! `homelab_project_create` / `hlctrl project-create`: a new compose project
//! on a ZFS node, in the homelab's layout.
//!
//! Steps: `dataset` (`<docker-data dataset>/<project>`, mounted by
//! inheritance at `<projects root>/<project>`, with the node's
//! `standards.nodes.<node>.datasets.props` and the caller's `props`);
//! `sanoid` (a section with `use_template` of the node's
//! `datasets.sanoid_template`); `env` (`.env` holding `PROJECT_BASE_PATH`);
//! `secrets_dir`; the route steps when a route is asked (§route); and
//! `scaffold` (the compose file, [`super::scaffold`]). Every step checks its
//! end state first, so a re-run finishes a partial create.

use std::collections::BTreeMap;

use hlctrl_priv::proto::types::{PathRef, ProjectName, RelPath, RootName};
use hlctrl_priv::proto::zfs_ops::{Dataset, ZfsResolvePath, ZfsResolvePathParams};
use serde_json::json;

use super::ctx::LifecycleCtx;
use super::judge::ApprovalAsk;
use super::route::{RouteAction, RoutePlan, RouteRequest};
use super::scaffold::ScaffoldService;
use super::{Journal, LeftItem, Lifecycle, PlannedStep, Run, StepEnd};
use crate::error::{HlError, Result};
use crate::files::attrs::AttrRequest;
use crate::files::target::{FileSelector, ResolvedFile, resolve_root_file};
use crate::fs::guard::Operation;
use crate::fs::path::DatasetName;
use crate::fs::zfs_mutate::CreateRequest;
use hlctrl_priv::proto::role::CallerKind;

/// A create call.
#[derive(Debug, Clone, Default)]
pub struct CreateReq {
    pub node: String,
    pub project: String,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub mode: Option<String>,
    /// Properties beyond the node's configured ones.
    pub props: BTreeMap<String, String>,
    /// Route the project through `net-rp-<slug>` (the project's name when
    /// the slug is empty).
    pub route: Option<String>,
    pub scaffold: Option<Vec<ScaffoldService>>,
}

/// A planned create.
pub struct CreatePlan {
    pub req: CreateReq,
    pub project: ProjectName,
    pub root: RootName,
    pub dir: String,
    pub dataset: DatasetName,
    pub create: CreateRequest,
    pub exists: bool,
    pub template: Option<String>,
    pub route: Option<RoutePlan>,
    pub compose: Option<String>,
    pub steps: Vec<PlannedStep>,
    pub ask: ApprovalAsk,
}

fn invalid(m: impl Into<String>) -> HlError {
    HlError::InvalidInput { message: m.into() }
}

fn conflict(reason: &str, message: String) -> HlError {
    let mut data = crate::error::ErrorData::new();
    data.insert("rule".into(), format!("lifecycle:{reason}").into());
    data.insert("reason".into(), reason.into());
    HlError::Denied { message, data }
}

/// The project name: `[a-z0-9][a-z0-9_-]*`, the name compose derives from
/// the directory.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn parse_project(p: &str) -> Result<ProjectName> {
    let ok = p.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && p.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !ok {
        return Err(invalid(format!(
            "project {p:?} must be [a-z0-9][a-z0-9_-]*: the name compose derives from its \
             directory"
        )));
    }
    ProjectName::parse(p).map_err(|e| invalid(e.to_string()))
}

/// Plan a create.
///
/// # Errors
///
/// `invalid_input` (names, properties, the scaffold), `forbidden_by_grant`
/// (a tenant's route), `unsupported` (a node without ZFS or a projects
/// root), `denied` (`lifecycle:project_exists`, `lifecycle:dataset_not_empty`),
/// and the route plan's.
pub async fn plan(ctx: &LifecycleCtx<'_>, req: CreateReq) -> Result<CreatePlan> {
    let project = parse_project(&req.project)?;
    if req.route.is_some() && ctx.caller.kind() == CallerKind::Tenant {
        return Err(HlError::ForbiddenByGrant {
            op: "project.route".to_string(),
        });
    }
    let entry = ctx.entry(&req.node)?;
    if entry.filesystem.backend() != Some(crate::fs::model::Backend::Zfs) {
        return Err(HlError::unsupported(
            req.node.clone(),
            entry.filesystem,
            crate::fs::capability::Capability::Datasets,
        ));
    }
    let client = ctx.client(&req.node)?;
    let policy = client.policy().await?;
    let roots: Vec<(RootName, String)> = policy
        .roots()
        .iter()
        .filter(|(_, r)| r.projects)
        .map(|(n, r)| (n.clone(), r.path.to_string()))
        .collect();
    let [(root, root_path)] = roots.as_slice() else {
        return Err(invalid(format!(
            "{} has {} projects roots in its policy; a create needs exactly one",
            req.node,
            roots.len()
        )));
    };
    let dir = format!("{root_path}/{project}");
    let at = |rel: &str| -> Result<PathRef> {
        Ok(PathRef {
            root: root.clone(),
            rel: RelPath::parse(rel).map_err(|e| invalid(e.to_string()))?,
        })
    };
    let parent = client
        .call::<ZfsResolvePath>(&ZfsResolvePathParams { path: at(".")? })
        .await?;
    let Some(parent_ds) = parent
        .dataset
        .filter(|_| parent.mountpoint.as_deref() == Some(root_path))
    else {
        return Err(invalid(format!(
            "{root_path} is not the mountpoint of a ZFS dataset"
        )));
    };
    let dataset = DatasetName::parse(&format!("{parent_ds}/{project}"))
        .map_err(|e| invalid(e.to_string()))?;
    // What is there now: the dataset, or a directory of another kind.
    let here = client
        .call::<ZfsResolvePath>(&ZfsResolvePathParams {
            path: at(project.as_str())?,
        })
        .await;
    let exists = match here {
        Ok(r) if r.dataset.as_ref().map(ToString::to_string) == Some(dataset.to_string()) => {
            let listed = client
                .call::<hlctrl_priv::proto::fs_ops::DirList>(
                    &hlctrl_priv::proto::fs_ops::DirListParams {
                        path: at(project.as_str())?.into(),
                        role: ctx.caller.role_outside_projects(),
                        depth: Default::default(),
                        only: Default::default(),
                    },
                )
                .await?;
            let foreign = listed.entries.iter().any(|e| {
                let name = e.rel.rsplit('/').next().unwrap_or_default();
                !matches!(name, ".env" | "secrets" | "compose.yaml")
            });
            if foreign {
                return Err(conflict(
                    "dataset_not_empty",
                    format!("{dataset} exists and {dir} holds files this tool did not write"),
                ));
            }
            true
        }
        Ok(_) => {
            return Err(conflict(
                "project_exists",
                format!("{dir} exists and is not the dataset {dataset}"),
            ));
        }
        Err(HlError::NotFound { .. }) => false,
        Err(e) => return Err(e),
    };
    let ns = ctx.node_standards(&req.node);
    let configured = ns.datasets.clone().unwrap_or_default();
    let mut props = configured.props.clone();
    props.extend(req.props.clone());
    let create = CreateRequest::parse(
        &dataset.to_string(),
        None,
        req.owner.as_deref(),
        req.group.as_deref(),
        req.mode.as_deref(),
        &props,
        ctx.caller.clone(),
    )?;
    // The caller's own beyond what a tenant may set (configured ones are
    // the owner's, never asked about).
    let caller_props: Vec<String> = create
        .relaxed_props()
        .into_iter()
        .filter(|p| {
            let name = p.split('=').next().unwrap_or_default();
            req.props.contains_key(name)
        })
        .collect();
    let zfs = ctx.zfs(&req.node, Lifecycle::Create.op()).await?;
    let unlisted = (!zfs.lists_dataset(&dataset)).then(|| dataset.to_string());
    let slug = req
        .route
        .clone()
        .map(|s| if s.is_empty() { project.to_string() } else { s });
    let route = match &slug {
        Some(slug) => Some(
            super::route::plan(
                ctx,
                RouteRequest {
                    node: req.node.clone(),
                    slug: slug.clone(),
                    action: RouteAction::Add,
                    project: Some(project.clone()),
                },
            )
            .await?,
        ),
        None => None,
    };
    let compose = match &req.scaffold {
        Some(svcs) => Some(super::scaffold::compose(
            project.as_str(),
            slug.as_deref(),
            ctx.inv.get(&req.node).and_then(|e| e.lan_ip),
            svcs,
        )?),
        None => None,
    };
    let mut steps = vec![
        PlannedStep::new("dataset", format!("create dataset {dataset} at {dir}")),
        PlannedStep::new(
            "sanoid",
            match &configured.sanoid_template {
                Some(t) => format!("sanoid section {dataset} use_template {t}"),
                None => "sanoid: no template configured".to_string(),
            },
        ),
        PlannedStep::new("env", format!("write {dir}/.env (PROJECT_BASE_PATH)")),
        PlannedStep::new("secrets_dir", format!("create {dir}/secrets (0700)")),
    ];
    if let Some(r) = &route {
        steps.extend(r.steps.iter().cloned());
    }
    if compose.is_some() {
        steps.push(PlannedStep::new(
            "scaffold",
            format!("write {dir}/compose.yaml"),
        ));
    }
    let ask = ApprovalAsk {
        op: Lifecycle::Create.op().to_string(),
        node: req.node.clone(),
        project: project.to_string(),
        steps: steps.iter().map(|s| s.action.clone()).collect(),
        destructive: false,
        rp_change: route
            .as_ref()
            .and_then(|r| r.after.as_ref().map(|_| (r.network.clone(), true))),
        unlisted_datasets: unlisted.into_iter().collect(),
        props: caller_props,
        self_target: None,
    };
    Ok(CreatePlan {
        req,
        project,
        root: root.clone(),
        dir,
        dataset,
        create,
        exists,
        template: configured.sanoid_template,
        route,
        compose,
        steps,
        ask,
    })
}

/// `<project>/<name>` of the plan's root, resolved for a write as `project`.
async fn project_file(ctx: &LifecycleCtx<'_>, p: &CreatePlan, name: &str) -> Result<ResolvedFile> {
    let mut r = resolve_root_file(
        ctx.runner.as_ref(),
        ctx.inv,
        ctx.cfg,
        ctx.caller.clone(),
        &p.req.node,
        &p.root,
        &FileSelector::Relative(format!("{}/.env", p.project)),
        Operation::Mutate,
    )
    .await?;
    if name != ".env" {
        r.path = format!("{}/{name}", p.dir);
        let rel =
            RelPath::parse(&format!("{}/{name}", p.project)).map_err(|e| invalid(e.to_string()))?;
        r.path_ref = PathRef {
            root: p.root.clone(),
            rel,
        }
        .into();
        // What is there now: a re-run finds the file an earlier run wrote.
        r.exists = ctx
            .client(&p.req.node)?
            .call::<hlctrl_priv::proto::fs_ops::PathResolve>(
                &hlctrl_priv::proto::fs_ops::PathResolveParams {
                    path: r.path_ref.clone(),
                    role: ctx.role_for(&p.project),
                },
            )
            .await?
            .exists;
    }
    r.project = Some(p.project.clone());
    Ok(r)
}

/// Write `content` to `name` in the project unless it already holds it.
async fn write_once(
    ctx: &LifecycleCtx<'_>,
    p: &CreatePlan,
    name: &str,
    content: &str,
) -> Result<StepEnd> {
    let resolved = project_file(ctx, p, name).await?;
    if resolved.exists {
        let got = crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved)
            .await?
            .content;
        if got == content {
            return Ok(StepEnd::Skipped(format!("{name} already holds it")));
        }
        return Err(conflict(
            "file_differs",
            format!(
                "{} exists with other content; edit it by hand",
                resolved.path
            ),
        ));
    }
    let entry = ctx.entry(&p.req.node)?.clone();
    crate::files::change::write_whole(
        ctx.runner.as_ref(),
        &entry,
        &resolved,
        None,
        content,
        &AttrRequest::default(),
        ctx.holder(Lifecycle::Create.op()),
        ctx.judge.write_gate().with_standards(ctx.standards),
    )
    .await?;
    Ok(StepEnd::Done(json!({"path": resolved.path})))
}

/// Plan, ask, run.
///
/// # Errors
///
/// [`plan`]'s and the approval's (nothing ran); [`HlError::Lifecycle`].
pub async fn create(ctx: &LifecycleCtx<'_>, req: CreateReq) -> Result<Journal> {
    let p = plan(ctx, req).await?;
    ctx.judge.approve(&p.ask).await?;
    let mut run = Run::new(Journal::planned(
        Lifecycle::Create,
        &p.req.node,
        p.project.as_str(),
        &p.steps,
    ));
    let node = p.req.node.as_str();
    run.step("dataset", async {
        if p.exists {
            return Ok(StepEnd::Skipped(format!("{} exists, empty", p.dataset)));
        }
        let zfs = ctx.zfs(node, Lifecycle::Create.op()).await?;
        let r = zfs.create_dataset(&p.create).await?;
        Ok(StepEnd::Done(serde_json::to_value(r).unwrap_or_default()))
    })
    .await;
    let mut nix = false;
    run.step("sanoid", async {
        let Some(t) = &p.template else {
            return Ok(StepEnd::Skipped("no sanoid_template for this node".into()));
        };
        let ds = Dataset::parse(&p.dataset.to_string()).map_err(|e| invalid(e.to_string()))?;
        let zfs = ctx.zfs(node, Lifecycle::Create.op()).await?;
        let got = match zfs.sanoid_get(&ds).await {
            Ok(g) => g,
            Err(HlError::Denied { .. }) => {
                return Ok(StepEnd::Skipped(
                    "the node's policy has no sanoid section".into(),
                ));
            }
            Err(HlError::Helper { error, .. })
                if error.kind == hlctrl_priv::proto::ErrorKind::Unavailable =>
            {
                nix = true;
                return Ok(StepEnd::Skipped(
                    "sanoid.conf is the node's configuration".into(),
                ));
            }
            Err(e) => return Err(e),
        };
        if got.sections.iter().any(|s| s.name == ds.to_string()) {
            return Ok(StepEnd::Skipped("the section exists".into()));
        }
        if got
            .effective
            .as_ref()
            .and_then(|e| e.source.as_ref())
            .is_some_and(|s| s.inherited)
        {
            return Ok(StepEnd::Skipped(
                "a recursive ancestor section covers it".into(),
            ));
        }
        let set = crate::fs::sanoid::SetRequest::parse(
            &ds,
            &got.sha256.to_string(),
            Some(std::slice::from_ref(t)),
            None,
            None,
            None,
            None,
        )?;
        let r = zfs.sanoid_set(&set).await?;
        Ok(StepEnd::Done(serde_json::to_value(r).unwrap_or_default()))
    })
    .await;
    if nix {
        run.left(LeftItem::new(
            "sanoid",
            node,
            format!(
                "add [{}] use_template = {} to the node's nix configuration",
                p.dataset,
                p.template.clone().unwrap_or_default()
            ),
            "NixOS generates sanoid.conf",
        ));
    }
    let env = format!("{}={}\n", crate::standards::BASE_PATH_VAR, p.dir);
    run.step("env", write_once(ctx, &p, ".env", &env)).await;
    run.step("secrets_dir", async {
        let r = ctx
            .client(node)?
            .secret_dir_ensure(&p.project, &ctx.role_for(&p.project))
            .await?;
        Ok(if r.created {
            StepEnd::Done(json!({"path": r.path}))
        } else {
            StepEnd::Skipped(format!("{} exists", r.path))
        })
    })
    .await;
    if let Some(r) = &p.route {
        super::route::run_steps(ctx, r, &mut run).await;
    }
    if let Some(c) = &p.compose {
        run.step("scaffold", async {
            let end = write_once(ctx, &p, "compose.yaml", c).await?;
            // Now a project: rendered for the caller, as its first `up`
            // would be. A tenant's refused render takes the file away again.
            let entry = ctx.entry(node)?;
            let check = crate::files::validate::dry_run(
                ctx.runner.as_ref(),
                &entry.ssh_host,
                &ctx.cfg.deploy_user,
                &p.project,
                ctx.role_for(&p.project),
                None,
            )
            .await?;
            if ctx.caller.kind() == CallerKind::Tenant && !check.refusals.is_empty() {
                return Err(crate::approval_gate::bind_denied(node, check.refusals));
            }
            Ok(end)
        })
        .await;
    }
    if !run.failed() {
        for what in [
            "the router rule and host labels of each routed service (no domain is known)",
            "fill in each service, then homelab_compose up",
            "DNS and the authentication rules of any new host",
        ] {
            run.left(LeftItem::new(
                "follow_up",
                node,
                what,
                "the tool cannot know it",
            ));
        }
    }
    run.finish()
}

/// The preflight alone: the plan as a journal, nothing run.
///
/// # Errors
///
/// As [`plan`].
pub async fn preflight(ctx: &LifecycleCtx<'_>, req: CreateReq) -> Result<Journal> {
    let p = plan(ctx, req).await?;
    Ok(Journal::planned(
        Lifecycle::Create,
        &p.req.node,
        p.project.as_str(),
        &p.steps,
    ))
}

/// The projects root a create on `node` lands in, by name: what a grant's
/// root rule is checked against before anything else.
///
/// # Errors
///
/// As [`plan`]'s root lookup.
pub async fn projects_root(ctx: &LifecycleCtx<'_>, node: &str) -> Result<String> {
    let policy = ctx.client(node)?.policy().await?;
    let roots: Vec<String> = policy
        .roots()
        .iter()
        .filter(|(_, r)| r.projects)
        .map(|(n, _)| n.to_string())
        .collect();
    match roots.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(invalid(format!(
            "{node} has {} projects roots in its policy; a create needs exactly one",
            roots.len()
        ))),
    }
}
