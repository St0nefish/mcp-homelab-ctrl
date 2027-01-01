//! `homelab_project_create` / `hlctrl project-create`: a new compose project
//! in the node's projects root, in the homelab's layout, on any of the
//! inventory's filesystems ([`super::storage::Storage`]).
//!
//! Steps: the storage, by the node's `filesystem`: `dataset` on ZFS
//! (`<docker-data dataset>/<project>`, mounted by inheritance at
//! `<projects root>/<project>`, with the node's
//! `standards.nodes.<node>.datasets.props` and the caller's `props`, then
//! `sanoid`, a section with `use_template` of the node's
//! `datasets.sanoid_template`), `subvolume` on btrfs, `directory` on a plain
//! directory node (each with the owner, group and mode asked for; no
//! retention is configured there); `env` (`.env` holding `PROJECT_BASE_PATH`);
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
use super::storage::Storage;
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
    /// The projects root to create in (its policy name). Optional on a node
    /// with one projects root; see [`select_projects_root`].
    pub root: Option<String>,
}

/// A planned create.
pub struct CreatePlan {
    pub req: CreateReq,
    pub project: ProjectName,
    /// How the node keeps the project's storage.
    pub storage: Storage,
    pub root: RootName,
    /// The project directory beneath the root.
    pub at: PathRef,
    pub dir: String,
    /// The dataset (ZFS only).
    pub dataset: Option<DatasetName>,
    pub create: Option<CreateRequest>,
    /// The owner, group and mode of a subvolume or directory.
    pub attrs: AttrRequest,
    pub exists: bool,
    pub template: Option<String>,
    pub route: Option<RoutePlan>,
    pub compose: Option<String>,
    pub steps: Vec<PlannedStep>,
    pub warnings: Vec<String>,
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

/// The files a create writes, and the `.snapshots` directory a btrfs
/// subvolume is made with: what an existing directory may hold for a create
/// to finish into it.
fn ours(name: &str) -> bool {
    matches!(name, ".env" | "secrets" | "compose.yaml" | ".snapshots")
}

/// What is at `dir` on a btrfs or directory node: nothing (`false`), the
/// project's storage holding only what a create writes (`true`), or
/// something else (refused).
async fn existing_dir(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    storage: Storage,
    at: &PathRef,
    dir: &str,
) -> Result<bool> {
    let client = ctx.client(node)?;
    let here = client
        .call::<hlctrl_priv::proto::fs_ops::PathResolve>(
            &hlctrl_priv::proto::fs_ops::PathResolveParams {
                path: at.clone().into(),
                role: ctx.caller.role_outside_projects(),
            },
        )
        .await?;
    if !here.exists {
        return Ok(false);
    }
    let what = match storage {
        Storage::Btrfs => "btrfs subvolume",
        _ => "directory",
    };
    let is_it = match storage {
        Storage::Btrfs => {
            super::storage::is_subvolume(ctx, node, at, ctx.caller.role_outside_projects()).await?
        }
        _ => here.kind == Some(hlctrl_priv::proto::types::Kind::Dir),
    };
    if !is_it {
        return Err(conflict(
            "project_exists",
            format!("{dir} exists and is not a {what}"),
        ));
    }
    let listed = client
        .call::<hlctrl_priv::proto::fs_ops::DirList>(&hlctrl_priv::proto::fs_ops::DirListParams {
            path: at.clone().into(),
            role: ctx.caller.role_outside_projects(),
            depth: Default::default(),
            only: Default::default(),
        })
        .await?;
    if listed
        .entries
        .iter()
        .any(|e| !ours(e.rel.rsplit('/').next().unwrap_or_default()))
    {
        return Err(conflict(
            "dataset_not_empty",
            format!("{dir} exists and holds files this tool did not write"),
        ));
    }
    Ok(true)
}

/// Plan a create.
///
/// # Errors
///
/// `invalid_input` (names, properties, the scaffold; ZFS properties on a
/// btrfs or directory node), `forbidden_by_grant` (a tenant's route),
/// `denied` (`lifecycle:project_exists`, `lifecycle:dataset_not_empty`),
/// and the route plan's.
pub async fn plan(ctx: &LifecycleCtx<'_>, req: CreateReq) -> Result<CreatePlan> {
    let project = parse_project(&req.project)?;
    if req.route.is_some() && ctx.caller.kind() == CallerKind::Tenant {
        return Err(HlError::ForbiddenByGrant {
            op: "project.route".to_string(),
        });
    }
    let entry = ctx.entry(&req.node)?;
    let storage = Storage::of(entry);
    let client = ctx.client(&req.node)?;
    let policy = client.policy().await?;
    let all_roots = policy_roots(&policy);
    let (root, root_path) = select_projects_root(
        &req.node,
        &all_roots,
        entry.docker_root.as_deref(),
        req.root.as_deref(),
    )?;
    let (root, root_path) = (&root, root_path.as_str());
    // A name held by two directories is `ambiguous` to every later lookup, so
    // a project of this name in another projects root stops the create.
    let mut cross_root_unchecked = false;
    if all_roots
        .iter()
        .filter(|(_, _, projects)| *projects)
        .count()
        > 1
    {
        use hlctrl_priv::proto::ErrorKind;
        use hlctrl_priv::proto::docker_ops::{ComposeDiscover, DiscoverParams};
        let found = match client
            .call::<ComposeDiscover>(&DiscoverParams { root: None })
            .await
        {
            Ok(found) => found.projects,
            Err(HlError::Helper { error, .. }) if error.kind == ErrorKind::Unavailable => {
                cross_root_unchecked = true;
                Vec::new()
            }
            Err(e) => return Err(e),
        };
        if let Some(other) = found
            .iter()
            .find(|p| p.project == project && p.root != *root)
            .map(|p| p.root.to_string())
        {
            return Err(conflict(
                "project_exists",
                format!(
                    "{project} already exists on {} in root {other}; a project name may be held by one directory only",
                    req.node
                ),
            ));
        }
    }
    let dir = format!("{root_path}/{project}");
    let at = |rel: &str| -> Result<PathRef> {
        Ok(PathRef {
            root: root.clone(),
            rel: RelPath::parse(rel).map_err(|e| invalid(e.to_string()))?,
        })
    };
    let at_project = at(project.as_str())?;
    let ns = ctx.node_standards(&req.node);
    let configured = ns.datasets.clone().unwrap_or_default();
    let attrs = AttrRequest::parse(
        req.owner.as_deref(),
        req.group.as_deref(),
        req.mode.as_deref(),
    )?;
    let (zfs_plan, exists, caller_props, unlisted) = match storage {
        Storage::Zfs => {
            let z = plan_zfs(ctx, &req, &project, root, root_path, &dir, &configured).await?;
            (Some((z.0, z.1)), z.2, z.3, z.4)
        }
        Storage::Btrfs | Storage::Directory => {
            if !req.props.is_empty() {
                return Err(invalid(format!(
                    "props are ZFS dataset properties; {} keeps its projects on {}",
                    req.node,
                    storage.as_str()
                )));
            }
            let exists = existing_dir(ctx, &req.node, storage, &at_project, &dir).await?;
            (None, exists, Vec::new(), None)
        }
    };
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
    let mut steps = vec![PlannedStep::new(
        storage.step_id(),
        match (&zfs_plan, storage) {
            (Some((dataset, _)), _) => format!("create dataset {dataset} at {dir}"),
            (None, Storage::Btrfs) => format!("create btrfs subvolume {dir}"),
            (None, _) => format!("create directory {dir}"),
        },
    )];
    let mut warnings = Vec::new();
    if cross_root_unchecked {
        warnings.push(format!(
            "{} has several projects roots and its helper could not list the projects in them: \
             a project named {project} in another root was not looked for",
            req.node
        ));
    }
    match (&zfs_plan, storage) {
        (Some((dataset, _)), _) => steps.push(PlannedStep::new(
            "sanoid",
            match &configured.sanoid_template {
                Some(t) => format!("sanoid section {dataset} use_template {t}"),
                None => "sanoid: no template configured".to_string(),
            },
        )),
        (None, Storage::Btrfs) => warnings.push(format!(
            "{dir} is a btrfs subvolume: this tool configures no snapshot retention for it \
             (sanoid is ZFS's; snapper or btrbk, if used, are configured by hand)"
        )),
        (None, _) => warnings.push(format!(
            "{dir} is a plain directory: no snapshot is taken before a write, and nothing \
             configures retention for it"
        )),
    }
    steps.push(PlannedStep::new(
        "env",
        format!("write {dir}/.env (PROJECT_BASE_PATH)"),
    ));
    steps.push(PlannedStep::new(
        "secrets_dir",
        format!("create {dir}/secrets (0700)"),
    ));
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
        starts: false,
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
        new_items: Vec::new(),
        project_dir: None,
        service: None,
    };
    let (dataset, create) = match zfs_plan {
        Some((d, c)) => (Some(d), Some(c)),
        None => (None, None),
    };
    Ok(CreatePlan {
        req,
        project,
        storage,
        root: root.clone(),
        at: at_project,
        dir,
        dataset,
        create,
        attrs,
        exists,
        template: configured.sanoid_template,
        route,
        compose,
        steps,
        warnings,
        ask,
    })
}

/// The ZFS half of a create's plan: the dataset under the root's own, what
/// is there now, the create request, the caller's properties beyond a
/// tenant's, and the dataset when no `allow_datasets` entry lists it.
async fn plan_zfs(
    ctx: &LifecycleCtx<'_>,
    req: &CreateReq,
    project: &ProjectName,
    root: &RootName,
    root_path: &str,
    dir: &str,
    configured: &crate::standards::NodeDatasets,
) -> Result<(
    DatasetName,
    CreateRequest,
    bool,
    Vec<String>,
    Option<String>,
)> {
    let at = |rel: &str| -> Result<PathRef> {
        Ok(PathRef {
            root: root.clone(),
            rel: RelPath::parse(rel).map_err(|e| invalid(e.to_string()))?,
        })
    };
    let client = ctx.client(&req.node)?;
    let parent = client
        .call::<ZfsResolvePath>(&ZfsResolvePathParams {
            path: at(".")?,
            role: ctx.caller.role_outside_projects(),
        })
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
            role: ctx.caller.role_outside_projects(),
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
            let foreign = listed
                .entries
                .iter()
                .any(|e| !ours(e.rel.rsplit('/').next().unwrap_or_default()));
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
    let zfs = ctx.zfs(&req.node, Lifecycle::Create.op()).await?;
    // The caller's own beyond what a tenant may set (configured ones are
    // the owner's, never asked about).
    let caller_props: Vec<String> = create
        .relaxed_props(&zfs.ttl_property().await?)
        .into_iter()
        .filter(|p| {
            let name = p.split('=').next().unwrap_or_default();
            req.props.contains_key(name)
        })
        .collect();
    let unlisted = (!zfs.lists_dataset(&dataset)).then(|| dataset.to_string());
    Ok((dataset, create, exists, caller_props, unlisted))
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
        ctx.judge
            .write_gate()
            .with_standards(ctx.standards)
            .with_file_rules(ctx.file_rules),
        crate::files::apply::MissingParents::Refuse,
    )
    .await?;
    Ok(StepEnd::Done(json!({"path": resolved.path})))
}

/// The sanoid section of `dataset` with `use_template` `template` (the
/// node's `datasets.sanoid_template`), as `op`: skipped with why when no
/// template is configured, the policy has no sanoid section, the section
/// exists or a recursive ancestor section covers it. The `bool` is `true`
/// when the node generates `sanoid.conf` itself (NixOS): the step is
/// skipped and the caller leaves the section for the owner.
///
/// # Errors
///
/// The helper's.
pub(crate) async fn ensure_sanoid(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    op: &str,
    dataset: &DatasetName,
    template: Option<&str>,
) -> Result<(StepEnd, bool)> {
    let Some(t) = template else {
        return Ok((
            StepEnd::Skipped("no sanoid_template for this node".into()),
            false,
        ));
    };
    let ds = Dataset::parse(&dataset.to_string()).map_err(|e| invalid(e.to_string()))?;
    let zfs = ctx.zfs(node, op).await?;
    let got = match zfs.sanoid_get(&ds).await {
        Ok(g) => g,
        Err(HlError::Denied { .. }) => {
            return Ok((
                StepEnd::Skipped("the node's policy has no sanoid section".into()),
                false,
            ));
        }
        Err(HlError::Helper { error, .. })
            if error.kind == hlctrl_priv::proto::ErrorKind::Unavailable =>
        {
            return Ok((
                StepEnd::Skipped("sanoid.conf is the node's configuration".into()),
                true,
            ));
        }
        Err(e) => return Err(e),
    };
    if got.sections.iter().any(|s| s.name == ds.to_string()) {
        return Ok((StepEnd::Skipped("the section exists".into()), false));
    }
    if got
        .effective
        .as_ref()
        .and_then(|e| e.source.as_ref())
        .is_some_and(|s| s.inherited)
    {
        return Ok((
            StepEnd::Skipped("a recursive ancestor section covers it".into()),
            false,
        ));
    }
    let set = crate::fs::sanoid::SetRequest::parse(
        &ds,
        &got.sha256.to_string(),
        Some(&[t.to_string()]),
        None,
        None,
        None,
        None,
    )?;
    let r = zfs.sanoid_set(&set).await?;
    Ok((
        StepEnd::Done(serde_json::to_value(r).unwrap_or_default()),
        false,
    ))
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
    run.step(p.storage.step_id(), async {
        if p.exists {
            return Ok(StepEnd::Skipped(format!("{} exists, empty", p.dir)));
        }
        match (&p.create, p.storage) {
            (Some(create), _) => {
                let zfs = ctx.zfs(node, Lifecycle::Create.op()).await?;
                let r = zfs.create_dataset(create).await?;
                Ok(StepEnd::Done(serde_json::to_value(r).unwrap_or_default()))
            }
            (None, storage) => {
                super::storage::create(ctx, node, storage, &p.at, &p.dir, &p.attrs).await
            }
        }
    })
    .await;
    let mut nix = false;
    if let Some(dataset) = &p.dataset {
        run.step("sanoid", async {
            let (end, generated) = ensure_sanoid(
                ctx,
                node,
                Lifecycle::Create.op(),
                dataset,
                p.template.as_deref(),
            )
            .await?;
            nix = generated;
            Ok(end)
        })
        .await;
        if nix {
            run.left(LeftItem::new(
                "sanoid",
                node,
                format!(
                    "add [{}] use_template = {} to the node's nix configuration",
                    dataset,
                    p.template.clone().unwrap_or_default()
                ),
                "NixOS generates sanoid.conf",
            ));
        }
    }
    for w in &p.warnings {
        run.warn(w.clone());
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
                return Err(crate::approval_gate::bind_denied_for(
                    &ctx.caller,
                    node,
                    p.project.as_str(),
                    check.refusals,
                ));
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
    let mut j = Journal::planned(Lifecycle::Create, &p.req.node, p.project.as_str(), &p.steps);
    j.warnings = p.warnings;
    Ok(j)
}

/// Every root of a node's policy: its name, its path, and whether projects
/// live in it.
fn policy_roots(policy: &crate::node_policy::NodePolicy) -> Vec<(RootName, String, bool)> {
    policy
        .roots()
        .iter()
        .map(|(n, r)| (n.clone(), r.path.to_string(), r.projects))
        .collect()
}

/// The projects root a create lands in.
///
/// A node may have several roots with `projects: true`. `requested` names
/// one (it must be a projects root). Without it, a node with one projects
/// root uses it, and a node with several uses the one its inventory
/// `docker_root` lies in when exactly one of them holds it. Otherwise the
/// caller is told which roots there are and to name one: nothing is guessed.
///
/// # Errors
///
/// `invalid_input`: no projects root, a `requested` root that is not a
/// projects root of the node, or several candidates and no way to choose.
fn select_projects_root(
    node: &str,
    roots: &[(RootName, String, bool)],
    docker_root: Option<&str>,
    requested: Option<&str>,
) -> Result<(RootName, String)> {
    let candidates: Vec<(&RootName, &String)> = roots
        .iter()
        .filter(|(_, _, projects)| *projects)
        .map(|(n, p, _)| (n, p))
        .collect();
    let list = || {
        candidates
            .iter()
            .map(|(n, p)| format!("{n} ({p})"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if let Some(want) = requested {
        return match roots.iter().find(|(n, _, _)| n.to_string() == want) {
            Some((n, p, true)) => Ok((n.clone(), p.clone())),
            Some(_) => Err(invalid(format!(
                "root {want} of {node} does not hold projects (`projects: true`); its projects roots: {}",
                list()
            ))),
            None => Err(invalid(format!(
                "{node}'s policy has no root {want}; its projects roots: {}",
                list()
            ))),
        };
    }
    match candidates.as_slice() {
        [] => Err(invalid(format!(
            "{node} has no projects root in its policy (a root with `projects: true`)"
        ))),
        [(n, p)] => Ok(((*n).clone(), (*p).clone())),
        many => {
            let primary: Vec<&(&RootName, &String)> = docker_root
                .map(|d| {
                    many.iter()
                        .filter(|(_, p)| std::path::Path::new(d).starts_with(p.as_str()))
                        .collect()
                })
                .unwrap_or_default();
            match primary.as_slice() {
                [(n, p)] => Ok(((*n).clone(), (*p).clone())),
                _ => Err(invalid(format!(
                    "{node} has {} projects roots: {}; name one with `root`",
                    many.len(),
                    list()
                ))),
            }
        }
    }
}

/// The projects root a create on `node` lands in, by name: what a grant's
/// root rule is checked against before anything else.
///
/// # Errors
///
/// As [`plan`]'s root lookup.
pub async fn projects_root(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    requested: Option<&str>,
) -> Result<String> {
    let entry = ctx.entry(node)?;
    let policy = ctx.client(node)?.policy().await?;
    select_projects_root(
        node,
        &policy_roots(&policy),
        entry.docker_root.as_deref(),
        requested,
    )
    .map(|(n, _)| n.to_string())
}

#[cfg(test)]
mod root_tests {
    use super::*;

    fn roots(spec: &[(&str, &str, bool)]) -> Vec<(RootName, String, bool)> {
        spec.iter()
            .map(|(n, p, projects)| (RootName::parse(n).unwrap(), (*p).to_string(), *projects))
            .collect()
    }

    fn pick(
        roots: &[(RootName, String, bool)],
        docker_root: Option<&str>,
        requested: Option<&str>,
    ) -> Result<(String, String)> {
        select_projects_root("charlie", roots, docker_root, requested)
            .map(|(n, p)| (n.to_string(), p))
    }

    fn message(e: HlError) -> String {
        match e {
            HlError::InvalidInput { message } => message,
            other => panic!("expected invalid_input, got {other:?}"),
        }
    }

    #[test]
    fn one_projects_root_is_used_without_a_request() {
        let r = roots(&[("apps", "/srv/apps", true), ("media", "/srv/media", false)]);
        assert_eq!(
            pick(&r, None, None).unwrap(),
            ("apps".into(), "/srv/apps".into())
        );
    }

    #[test]
    fn several_projects_roots_take_the_one_holding_the_inventory_docker_root() {
        let r = roots(&[("a", "/pool1/docker", true), ("b", "/pool2/apps", true)]);
        assert_eq!(
            pick(&r, Some("/pool2/apps/x"), None).unwrap().0,
            "b",
            "docker_root beneath a root"
        );
        assert_eq!(pick(&r, Some("/pool1/docker"), None).unwrap().0, "a");
        assert_eq!(
            pick(&r, Some("/pool1/docker/"), None).unwrap().0,
            "a",
            "a trailing slash is no difference"
        );
    }

    #[test]
    fn several_projects_roots_without_a_primary_name_every_candidate() {
        let r = roots(&[("a", "/pool1/docker", true), ("b", "/pool2/apps", true)]);
        for docker_root in [None, Some("/elsewhere"), Some("/pool1/dockerish")] {
            let m = message(pick(&r, docker_root, None).unwrap_err());
            assert!(m.contains("a (/pool1/docker)"), "{m}");
            assert!(m.contains("b (/pool2/apps)"), "{m}");
            assert!(m.contains("name one with `root`"), "{m}");
        }
    }

    #[test]
    fn a_requested_root_wins_over_the_docker_root() {
        let r = roots(&[("a", "/pool1/docker", true), ("b", "/pool2/apps", true)]);
        assert_eq!(
            pick(&r, Some("/pool1/docker"), Some("b")).unwrap(),
            ("b".into(), "/pool2/apps".into())
        );
    }

    #[test]
    fn a_requested_root_must_exist_and_hold_projects() {
        let r = roots(&[("a", "/pool1/docker", true), ("data", "/tank/data", false)]);
        let m = message(pick(&r, None, Some("data")).unwrap_err());
        assert!(m.contains("does not hold projects"), "{m}");
        assert!(m.contains("a (/pool1/docker)"), "{m}");
        let m = message(pick(&r, None, Some("nowhere")).unwrap_err());
        assert!(m.contains("has no root nowhere"), "{m}");
    }

    #[test]
    fn a_node_without_a_projects_root_is_refused() {
        let r = roots(&[("data", "/tank/data", false)]);
        let m = message(pick(&r, None, None).unwrap_err());
        assert!(m.contains("no projects root"), "{m}");
    }
}
