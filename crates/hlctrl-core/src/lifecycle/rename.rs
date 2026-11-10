//! `homelab_project_rename` / `hlctrl project-rename`: move a dataset-backed
//! project to a new directory and dataset name, with its replica.
//!
//! The plan refuses (nothing done): a project whose directory is not the
//! mountpoint of its own dataset (rename it by hand), the traefik project,
//! the server's own, a source and replica with no common snapshot (same
//! `guid`; syncoid would send everything again, `conflict`, reason
//! `no_common_snapshot`). It records the running services, the dataset's
//! `sharenfs` and every dependent of the old path.
//!
//! Steps: `stop` (compose `stop`, then `rm`); `rename_source` (one lock
//! session over `zfs.rename_keys`: `zfs.unshare`, `nfsd.unlock_filesystem`,
//! `zfs.rename`; when it fails, the share and the services are put back and
//! `stop` reads `compensated`); `rename_replica`; `verify_common`;
//! `env` (`PROJECT_BASE_PATH` in the new `.env`, in any form the shared
//! env parser reads, appended when missing); `sanoid` (each section
//! at or under the old name moved, keys kept: set under the new name, then
//! removed under the old); `start` (`up` of the services
//! that ran); `rescan` (what still names the old path, for the owner).
//! Every other dependent is left for the owner too: nothing outside the
//! dataset, its replica, `.env` and the sanoid sections is rewritten.
//!
//! The compose `name:` and the project's own network names are not
//! rewritten: with `name:` set nothing changes; without it the project name
//! follows the directory, and the journal says which labels and networks
//! change.

use std::collections::BTreeSet;

use hlctrl_priv::proto::docker_ops::{ComposeVerb, LabelKeys, WellKnownLabel};
use hlctrl_priv::proto::host_ops::{Needle, NeedlePath, Needles, RefScope, Scopes};
use hlctrl_priv::proto::ops::LockKey;
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::{ProjectName, ServiceName};
use hlctrl_priv::proto::zfs_ops::{
    Dataset, DatasetParams, NfsdUnlockFilesystem, ZfsShare, ZfsSnapshots, ZfsSnapshotsParams,
    ZfsUnshare,
};
use serde_json::json;

use super::ctx::LifecycleCtx;
use super::judge::ApprovalAsk;
use super::teardown::{Located, locate};
use super::{Journal, LeftItem, Lifecycle, PlannedStep, Run, StepEnd, scan};
use crate::error::{HlError, Result};
use crate::fs::path::DatasetName;

/// A rename call.
#[derive(Debug, Clone, Default)]
pub struct RenameReq {
    pub node: String,
    pub project: String,
    /// The new directory and dataset leaf.
    pub to: String,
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

fn ds(d: &DatasetName) -> Result<Dataset> {
    Dataset::parse(&d.to_string()).map_err(|e| invalid(e.to_string()))
}

/// The newest snapshot guid both sides hold.
async fn common_guid(
    ctx: &LifecycleCtx<'_>,
    src: (&str, &DatasetName),
    rep: (&str, &DatasetName),
) -> Result<Option<u64>> {
    let snaps = |node: &str, d: &DatasetName| {
        let d = d.clone();
        let client = ctx.client(node);
        async move {
            let r = client?
                .call::<ZfsSnapshots>(&ZfsSnapshotsParams {
                    root: ds(&d)?,
                    recursive: false,
                    prefix: None,
                })
                .await?;
            Ok::<Vec<u64>, HlError>(r.snapshots.iter().filter_map(|s| s.guid).collect())
        }
    };
    let source: BTreeSet<u64> = snaps(src.0, src.1).await?.into_iter().collect();
    let replica = snaps(rep.0, rep.1).await?;
    Ok(replica.into_iter().rev().find(|g| source.contains(g)))
}

/// A planned rename.
pub struct RenamePlan {
    pub req: RenameReq,
    pub at: Located,
    pub from: DatasetName,
    pub to: DatasetName,
    pub new_dir: String,
    /// The compose project name after the rename.
    pub new_project: ProjectName,
    pub replica: Option<(String, DatasetName, DatasetName)>,
    pub sharenfs: String,
    pub running: Vec<ServiceName>,
    pub keys: Vec<LockKey>,
    pub dependents: Vec<super::Dependent>,
    pub steps: Vec<PlannedStep>,
    pub ask: ApprovalAsk,
    /// Whether the compose files set `name:`; `None` when they could not
    /// be read.
    pub named: Option<bool>,
    pub warnings: Vec<String>,
}

/// Plan (and preflight) a rename.
///
/// # Errors
///
/// `unsupported`, `denied` (`lifecycle:traefik_project`,
/// `lifecycle:no_common_snapshot`, `self_target`), `invalid_input`, and the
/// helper's refusals of the rename (`zfs.rename_keys`).
pub async fn plan(ctx: &LifecycleCtx<'_>, req: RenameReq) -> Result<RenamePlan> {
    let node = req.node.clone();
    let to_leaf = super::create::parse_project(&req.to)?;
    let at = locate(ctx, &node, &req.project).await?;
    let Some(from) = at.dataset.clone() else {
        return Err(invalid(format!(
            "{} is not the mountpoint of its own dataset: a plain-directory project is \
             renamed by hand",
            at.dir
        )));
    };
    if let Ok((tp, _)) = ctx.traefik(&node)
        && tp == at.project.as_str()
    {
        return Err(conflict(
            "traefik_project",
            format!("{tp} is the traefik project of {node}"),
        ));
    }
    ctx.judge.refuse_self(&node, at.project.as_str())?;
    let parent = from
        .parent()
        .ok_or_else(|| invalid("a pool root is not a project dataset"))?;
    let to =
        DatasetName::parse(&format!("{parent}/{to_leaf}")).map_err(|e| invalid(e.to_string()))?;
    let new_dir = match at.dir.rsplit_once('/') {
        Some((base, _)) => format!("{base}/{to_leaf}"),
        None => return Err(invalid("the project directory has no parent")),
    };
    let client = ctx.client(&node)?;
    let keys = client
        .zfs_rename_keys(&ds(&from)?, &ds(&to)?, &Role::Admin)
        .await?;
    let replica = match ctx.node_standards(&node).replica {
        Some(r) => {
            let old = DatasetName::parse(&format!("{}/{from}", r.prefix))
                .map_err(|e| invalid(e.to_string()))?;
            let new = DatasetName::parse(&format!("{}/{to}", r.prefix))
                .map_err(|e| invalid(e.to_string()))?;
            match common_guid(ctx, (&node, &from), (&r.node, &old)).await {
                Ok(Some(_)) => Some((r.node.clone(), old, new)),
                Ok(None) => {
                    return Err(conflict(
                        "no_common_snapshot",
                        format!(
                            "{from} and its replica {old} on {} share no snapshot: syncoid would \
                             send everything again. Let it catch up first",
                            r.node
                        ),
                    ));
                }
                // No replica yet: nothing to rename there.
                Err(HlError::NotFound { .. }) => None,
                Err(e) => return Err(e),
            }
        }
        None => None,
    };
    let sharenfs = zfs_prop(ctx, &node, &from, "sharenfs")
        .await
        .unwrap_or_else(|_| "off".to_string());
    let keys_svc =
        LabelKeys::new(vec![WellKnownLabel::ComposeService]).map_err(|e| invalid(e.to_string()))?;
    let mut running: Vec<ServiceName> = client
        .docker_container_labels(keys_svc, Some(&at.project), false, &Role::Admin)
        .await?
        .containers
        .iter()
        .filter_map(|c| c.values.get(WellKnownLabel::ComposeService.as_str()))
        .filter_map(|s| ServiceName::parse(s).ok())
        .collect();
    running.sort();
    running.dedup();
    // Unknown (the files could not be read): compose's own default, the
    // directory's name, and the owner is told.
    let named = at.compose.sets_name();
    let new_project = if named == Some(true) {
        at.project.clone()
    } else {
        to_leaf.clone()
    };
    let mut warnings = Vec::new();
    if let Some(w) = at.compose.warning(&at.project, "whether it sets `name:`") {
        warnings.push(w);
    }
    let dependents = scan::dependents(
        ctx,
        &scan::Subject {
            node: &node,
            project: &at.project,
            dir: &at.dir,
            dataset: Some(&from.to_string()),
            networks: &at.networks,
        },
    )
    .await?;
    let mut steps = vec![
        PlannedStep::new(
            "stop",
            format!("compose stop and rm {} on {node}", at.project),
        ),
        PlannedStep::new(
            "rename_source",
            format!("zfs rename {from} {to} (unshare and release NFS state first)"),
        ),
    ];
    if let Some((rn, old, new)) = &replica {
        steps.push(PlannedStep::new(
            "rename_replica",
            format!("zfs rename {old} {new} on {rn}"),
        ));
        steps.push(PlannedStep::new(
            "verify_common",
            "check source and replica still share a snapshot",
        ));
    }
    steps.push(PlannedStep::new(
        "env",
        format!("set PROJECT_BASE_PATH={new_dir} in {new_dir}/.env"),
    ));
    steps.push(PlannedStep::new(
        "sanoid",
        format!("move the sanoid sections of {from} to {to}"),
    ));
    steps.push(PlannedStep::new(
        "start",
        format!(
            "compose up {new_project} ({})",
            running
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ));
    steps.push(PlannedStep::new(
        "rescan",
        format!("look again for references to {}", at.dir),
    ));
    let ask = ApprovalAsk {
        op: Lifecycle::Rename.op().to_string(),
        node: node.clone(),
        project: at.project.to_string(),
        steps: steps.iter().map(|s| s.action.clone()).collect(),
        destructive: true,
        rp_change: None,
        unlisted_datasets: Vec::new(),
        props: Vec::new(),
        self_target: None,
    };
    Ok(RenamePlan {
        req,
        at,
        from,
        to,
        new_dir,
        new_project,
        replica,
        sharenfs,
        running,
        keys,
        dependents,
        steps,
        ask,
        named,
        warnings,
    })
}

/// The preflight alone.
///
/// # Errors
///
/// As [`plan`].
pub async fn preflight(ctx: &LifecycleCtx<'_>, req: RenameReq) -> Result<Journal> {
    let p = plan(ctx, req).await?;
    let mut j = Journal::planned(
        Lifecycle::Rename,
        &p.req.node,
        p.at.project.as_str(),
        &p.steps,
    );
    j.dependents = p.dependents;
    j.warnings.extend(p.warnings);
    j.warnings.push(scan::NOT_CHECKED.to_string());
    Ok(j)
}

/// The rename of `from` to `to` on `node` in one session over `keys`,
/// releasing the share and NFS state first.
async fn rename_in_session(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    keys: Vec<LockKey>,
    from: &DatasetName,
    to: &DatasetName,
    nfs: bool,
) -> Result<serde_json::Value> {
    let client = ctx.client(node)?;
    let mut s = client
        .session(keys, 5000, ctx.holder(Lifecycle::Rename.op()))
        .await?;
    let params = DatasetParams {
        dataset: ds(from)?,
        role: Role::Admin,
    };
    if nfs {
        s.call::<ZfsUnshare>(&params).await?;
        s.call::<NfsdUnlockFilesystem>(&params).await?;
    }
    let r = s.zfs_rename(&ds(from)?, &ds(to)?, &Role::Admin).await?;
    Ok(serde_json::to_value(r).unwrap_or_default())
}

/// Plan, ask, run.
///
/// # Errors
///
/// [`plan`]'s and the approval's (nothing ran); [`HlError::Lifecycle`].
pub async fn rename(ctx: &LifecycleCtx<'_>, req: RenameReq) -> Result<Journal> {
    let p = plan(ctx, req).await?;
    ctx.judge.approve(&p.ask).await?;
    let node = p.req.node.as_str();
    let mut j = Journal::planned(Lifecycle::Rename, node, p.at.project.as_str(), &p.steps);
    j.dependents = p.dependents.clone();
    let mut run = Run::new(j);
    run.step("stop", async {
        if p.at.containers.is_empty() {
            return Ok(StepEnd::Skipped("no container".into()));
        }
        ctx.compose
            .run(node, &p.at.project, ComposeVerb::Stop, &[])
            .await?;
        ctx.compose
            .run(node, &p.at.project, ComposeVerb::Rm, &[])
            .await?;
        Ok(StepEnd::Done(
            json!({"stopped": p.running.iter().map(ToString::to_string).collect::<Vec<_>>()}),
        ))
    })
    .await;
    let shared = p.sharenfs != "off" && p.sharenfs != "-";
    run.step("rename_source", async {
        let exists = zfs_prop(ctx, node, &p.to, "type").await.is_ok();
        if exists {
            return Ok(StepEnd::Skipped(format!("{} exists", p.to)));
        }
        Ok(StepEnd::Done(
            rename_in_session(ctx, node, p.keys.clone(), &p.from, &p.to, shared).await?,
        ))
    })
    .await;
    if run.failed()
        && run
            .journal()
            .step("rename_source")
            .is_some_and(|s| s.status == super::StepStatus::Failed)
    {
        // Put back what the rename took away.
        if shared && let (Ok(dataset), Ok(c)) = (ds(&p.from), ctx.client(node)) {
            let params = DatasetParams {
                dataset,
                role: Role::Admin,
            };
            let _ = c.call::<ZfsShare>(&params).await;
        }
        if !p.running.is_empty() {
            let _ = ctx
                .compose
                .run(node, &p.at.project, ComposeVerb::Up, &p.running)
                .await;
        }
        run.compensated(
            "stop",
            json!({"why": "the source was not renamed: shares and services put back"}),
        );
        run.left(LeftItem::new(
            "nfs",
            node,
            format!(
                "on each NFS client: findmnt -rn -t nfs4 -o TARGET | grep {} | sort -r, unmount \
                 deepest first; then re-run",
                p.at.dir
            ),
            "NFS state may still hold the dataset",
        ));
    }
    if let Some((rn, old, new)) = &p.replica {
        run.step("rename_replica", async {
            let rc = ctx.client(rn)?;
            let keys = rc
                .zfs_rename_keys(&ds(old)?, &ds(new)?, &Role::Admin)
                .await?;
            Ok(StepEnd::Done(
                rename_in_session(ctx, rn, keys, old, new, false).await?,
            ))
        })
        .await;
        if run
            .journal()
            .step("rename_replica")
            .is_some_and(|s| s.status == super::StepStatus::Failed)
        {
            run.left(LeftItem::new(
                "replica",
                rn.clone(),
                format!("zfs rename {old} {new} on {rn}"),
                "until it is renamed, the next syncoid run sends everything again",
            ));
        }
        run.step("verify_common", async {
            match common_guid(ctx, (node, &p.to), (rn, new)).await? {
                Some(g) => Ok(StepEnd::Done(json!({"guid": g}))),
                None => Ok(StepEnd::Skipped(
                    "no common snapshot after the rename".into(),
                )),
            }
        })
        .await;
    }
    run.step("env", async { rewrite_env(ctx, &p).await }).await;
    let mut sanoid_left = Vec::new();
    run.step("sanoid", async {
        move_sanoid(ctx, &p, &mut sanoid_left).await
    })
    .await;
    for l in sanoid_left {
        run.left(l);
    }
    run.step("start", async {
        if p.running.is_empty() {
            return Ok(StepEnd::Skipped("nothing was running".into()));
        }
        Ok(StepEnd::Done(
            ctx.compose
                .run(node, &p.new_project, ComposeVerb::Up, &p.running)
                .await?,
        ))
    })
    .await;
    let mut still = Vec::new();
    run.step("rescan", async {
        let needles = Needles::new(vec![Needle::Path(
            NeedlePath::parse(&p.at.dir).map_err(|e| invalid(e.to_string()))?,
        )])
        .map_err(|e| invalid(e.to_string()))?;
        let scopes = Scopes::new(vec![
            RefScope::SystemdUnits,
            RefScope::UnitExecTargets,
            RefScope::Cron,
            RefScope::LocalBin,
        ])
        .map_err(|e| invalid(e.to_string()))?;
        let r = ctx
            .client(node)?
            .host_ref_scan(needles, scopes, &Role::Admin)
            .await?;
        still = r
            .matches
            .iter()
            .map(|m| (m.path.clone(), m.line, m.text.clone()))
            .collect();
        Ok(StepEnd::Done(json!({"left": still.len()})))
    })
    .await;
    // Every dependent the rename does not change itself (it moves the
    // sanoid sections; the rescan re-reads the host references).
    for d in &p.dependents {
        if matches!(d.kind.as_str(), "sanoid_section" | "host_reference") {
            continue;
        }
        run.left(LeftItem::new(
            &d.kind,
            d.where_.clone(),
            d.text.clone(),
            "it names the old project or path; the rename does not rewrite it",
        ));
    }
    for (path, line, text) in still {
        run.left(LeftItem::new(
            "host_reference",
            format!("{path}:{line}"),
            text,
            "still names the old path: replace it, then systemctl daemon-reload and restart the unit",
        ));
    }
    if p.new_project != p.at.project {
        run.left(LeftItem::new(
            "compose_name",
            node,
            format!(
                "the compose project is now {} (from the directory): its container labels and \
                 its net-{} networks change; set `name: {}` to keep the old name",
                p.new_project, p.at.project, p.at.project
            ),
            if p.named.is_none() {
                "the compose files could not be read, so whether they set a name is not known"
            } else {
                "the compose file sets no name"
            },
        ));
    }
    for w in &p.warnings {
        run.warn(w.clone());
    }
    for (kind, what) in [
        (
            "policy",
            "update policy entries naming the old path or dataset in the config repo",
        ),
        ("grants", "update grants naming the old project or path"),
        ("kopia", "move backup policies to the new path"),
    ] {
        run.left(LeftItem::new(kind, node, what, "not changed by the rename"));
    }
    run.finish()
}

/// One property of `d` on `node` (`zfs.get`).
async fn zfs_prop(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    d: &DatasetName,
    prop: &str,
) -> Result<String> {
    let name =
        hlctrl_priv::proto::zfs_ops::PropName::parse(prop).map_err(|e| invalid(e.to_string()))?;
    let got = ctx
        .client(node)?
        .call::<hlctrl_priv::proto::zfs_ops::ZfsGet>(&hlctrl_priv::proto::zfs_ops::ZfsGetParams {
            dataset: ds(d)?,
            props: vec![name],
        })
        .await?;
    got.get(prop)
        .map(|v| v.value.clone())
        .ok_or_else(|| invalid(format!("zfs get gave no {prop}")))
}

/// `PROJECT_BASE_PATH` in the new `.env`, a line edit compare-and-swapped
/// on the content read.
async fn rewrite_env(ctx: &LifecycleCtx<'_>, p: &RenamePlan) -> Result<StepEnd> {
    let node = p.req.node.as_str();
    let client = ctx.client(node)?;
    let policy = client.policy().await?;
    let path = format!("{}/.env", p.new_dir);
    let pref = policy.path_ref_str(&path)?;
    let resolved = crate::files::target::resolve_root_file(
        ctx.runner.as_ref(),
        ctx.inv,
        ctx.cfg,
        ctx.caller.clone(),
        node,
        &pref.root,
        &crate::files::target::FileSelector::Relative(pref.rel.to_string()),
        crate::fs::guard::Operation::Mutate,
    )
    .await?;
    if !resolved.exists {
        return Ok(StepEnd::Skipped("no .env".into()));
    }
    let read = crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved).await?;
    let Some((after, appended)) = set_base_path(&read.content, &p.new_dir)? else {
        return Ok(StepEnd::Skipped("already set".into()));
    };
    let entry = ctx.entry(node)?.clone();
    crate::files::change::write_validated(
        ctx.runner.as_ref(),
        &entry,
        &resolved,
        &read.content,
        &after,
        &crate::files::attrs::AttrRequest::default(),
        ctx.holder(Lifecycle::Rename.op()),
        None,
        ctx.judge.write_gate().with_standards(ctx.standards),
    )
    .await?;
    Ok(StepEnd::Done(
        json!({"path": resolved.path, "appended": appended}),
    ))
}

/// `.env` `content` with `PROJECT_BASE_PATH` set to `dir`, and whether the
/// line was appended; `None` when it already reads `dir`. The assignment is
/// found by the env parser compose's forms share ([`hlctrl_priv::env`]:
/// `[export ]KEY=`, whitespace around the key and before the `=`) and its
/// value replaced; a file that does not assign it gets the line appended.
/// Written bare as create writes it (`PROJECT_BASE_PATH=<dir>`), quoted
/// when the path needs it.
///
/// # Errors
///
/// `invalid_input` when the parser refuses the file (a key assigned twice,
/// the value spanning lines, a line that is no assignment) or the path
/// cannot be written as a value.
fn set_base_path(content: &str, dir: &str) -> Result<Option<(String, bool)>> {
    use hlctrl_priv::env::{
        EnvKey, EnvSlot, check_env_value, env_value, locate_env_key, splice_env_plain,
        splice_env_value,
    };
    let key = EnvKey::parse(crate::standards::BASE_PATH_VAR).map_err(|e| invalid(e.to_string()))?;
    let refuse = |e: hlctrl_priv::env::EnvEditError| {
        invalid(format!(
            "cannot set {key} in .env: {e}; set {key}={dir} by hand, then re-run"
        ))
    };
    let slot = locate_env_key(content, &key).map_err(refuse)?;
    if matches!(env_value(content, &key), Ok(Some(v)) if v == dir) {
        return Ok(None);
    }
    check_env_value(&key, dir).map_err(refuse)?;
    let after = splice_env_plain(content, &slot, &key, dir)
        .unwrap_or_else(|| splice_env_value(content, &slot, &key, dir));
    Ok(Some((after, slot == EnvSlot::Append)))
}

/// Each sanoid section at or under the old name, moved with its keys: the
/// new section built (and so validated) first, set, and only then the old
/// one removed, so a failure never leaves the dataset without one. Sections
/// of the two names coexist for a moment; they name different datasets.
///
/// A set that fails fails the step with the old section intact, and `left`
/// says the new name has no snapshots configured. A remove that fails after
/// its set does not: the new section holds, and `left` names the old one
/// to remove.
async fn move_sanoid(
    ctx: &LifecycleCtx<'_>,
    p: &RenamePlan,
    left: &mut Vec<LeftItem>,
) -> Result<StepEnd> {
    let node = p.req.node.as_str();
    let names = scan::sanoid_sections(ctx, node, &p.from.to_string()).await?;
    if names.is_empty() {
        return Ok(StepEnd::Skipped("no section".into()));
    }
    let zfs = ctx.zfs(node, Lifecycle::Rename.op()).await?;
    let from = p.from.to_string();
    let mut moved = Vec::new();
    let mut stale = Vec::new();
    for name in names {
        let new_name = format!("{}{}", p.to, &name[from.len()..]);
        let old = Dataset::parse(&name).map_err(|e| invalid(e.to_string()))?;
        let new = Dataset::parse(&new_name).map_err(|e| invalid(e.to_string()))?;
        let got = zfs.sanoid_get(&old).await?;
        let Some(sec) = got.sections.iter().find(|s| s.name == name) else {
            continue;
        };
        let val = |k: &str| {
            sec.keys
                .iter()
                .find(|c| c.key == k)
                .map(|c| c.value.clone())
        };
        let flag = |k: &str| val(k).map(|v| matches!(v.as_str(), "yes" | "1" | "true"));
        let templates: Option<Vec<String>> =
            val("use_template").map(|v| v.split(',').map(|t| t.trim().to_string()).collect());
        let not_set = |left: &mut Vec<LeftItem>| {
            left.push(LeftItem::new(
                "sanoid_section",
                node,
                format!(
                    "snapshots are not configured for {new_name}: set its section \
                     (homelab_sanoid_set, the keys of [{name}]), then remove [{name}]"
                ),
                "the rename could not set the new sanoid section; the old one is kept",
            ));
        };
        let set = match crate::fs::sanoid::SetRequest::parse(
            &new,
            &got.sha256.to_string(),
            templates.as_deref(),
            flag("autosnap"),
            flag("autoprune"),
            val("recursive").as_deref(),
            flag("process_children_only"),
        ) {
            Ok(set) => set,
            Err(e) => {
                not_set(left);
                return Err(e);
            }
        };
        let after = match zfs.sanoid_set(&set).await {
            Ok(r) => r.sha256_after,
            Err(e) => {
                not_set(left);
                return Err(e);
            }
        };
        if let Err(e) = zfs.sanoid_remove(&old, &after.to_string()).await {
            left.push(LeftItem::new(
                "sanoid_section",
                node,
                format!("remove [{name}] from sanoid.conf (homelab_sanoid_remove): {e}"),
                "the rename set the new section but could not remove the old one, which names \
                 a dataset that no longer exists",
            ));
            stale.push(name.clone());
        }
        moved.push(json!({"from": name, "to": new_name}));
    }
    let mut detail = json!({"moved": moved});
    if !stale.is_empty() {
        detail["not_removed"] = json!(stale);
    }
    Ok(StepEnd::Done(detail))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::set_base_path;

    fn set(content: &str) -> Option<String> {
        set_base_path(content, "/srv/apps/films")
            .unwrap()
            .map(|(s, _)| s)
    }

    /// Every form compose reads the key in is rewritten, the rest of the
    /// line's bytes kept.
    #[test]
    fn every_assignment_form_is_rewritten() {
        for (before, after) in [
            (
                "PROJECT_BASE_PATH=/srv/apps/media\n",
                "PROJECT_BASE_PATH=/srv/apps/films\n",
            ),
            (
                "export PROJECT_BASE_PATH=/srv/apps/media\n",
                "export PROJECT_BASE_PATH=/srv/apps/films\n",
            ),
            (
                "PROJECT_BASE_PATH = /srv/apps/media\n",
                "PROJECT_BASE_PATH =/srv/apps/films\n",
            ),
            (
                "  PROJECT_BASE_PATH='/srv/apps/media'\r\n",
                "  PROJECT_BASE_PATH=/srv/apps/films\r\n",
            ),
            (
                "PROJECT_BASE_PATH=\nTZ=UTC\n",
                "PROJECT_BASE_PATH=/srv/apps/films\nTZ=UTC\n",
            ),
        ] {
            assert_eq!(set(before).as_deref(), Some(after), "{before:?}");
        }
    }

    /// A file that does not assign the key gets it appended, as create
    /// writes it; one already set changes nothing.
    #[test]
    fn a_missing_line_is_appended_and_a_set_one_is_kept() {
        assert_eq!(
            set_base_path("TZ=UTC\n", "/srv/apps/films").unwrap(),
            Some((
                "TZ=UTC\nPROJECT_BASE_PATH=/srv/apps/films\n".to_string(),
                true
            ))
        );
        assert_eq!(
            set("").as_deref(),
            Some("PROJECT_BASE_PATH=/srv/apps/films\n")
        );
        assert_eq!(set("PROJECT_BASE_PATH=/srv/apps/films\n"), None);
        assert_eq!(set("export PROJECT_BASE_PATH='/srv/apps/films'\n"), None);
        // A path a bare value cannot hold is quoted.
        assert_eq!(
            set_base_path("", "/srv/my apps/films").unwrap().unwrap().0,
            "PROJECT_BASE_PATH='/srv/my apps/films'\n"
        );
    }

    /// What the parser cannot say which line compose uses is refused.
    #[test]
    fn an_ambiguous_file_is_refused() {
        for bad in [
            "PROJECT_BASE_PATH=/a\nPROJECT_BASE_PATH=/b\n",
            "PROJECT_BASE_PATH=\"/a\n/b\"\n",
        ] {
            assert!(set_base_path(bad, "/srv/apps/films").is_err(), "{bad:?}");
        }
    }
}
