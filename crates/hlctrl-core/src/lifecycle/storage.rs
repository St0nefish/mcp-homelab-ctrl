//! A project's storage, by the node's inventory `filesystem`: the one place
//! a lifecycle tells the backends apart ([`Storage::of`]). Everything else a
//! lifecycle does (compose, networks, files, routes, dependents) is the same
//! on every node.
//!
//! Each verb is an existing helper op:
//!
//! | | create | teardown | rename |
//! | --- | --- | --- | --- |
//! | `zfs` | `zfs.create` | `zfs.destroy` (its preflight, NFS release) | `zfs.rename` |
//! | `btrfs` | `btrfs.subvolume_create`, `file.attrs` | `btrfs.destroy_preflight`, `file.remove` of the compose files, `btrfs.snapshot_delete` of each `pre-` snapshot, `btrfs.subvolume_delete` | `dir.rename` |
//! | `directory` | `dir.create` | `file.remove` and `dir.remove`, deepest first | `dir.rename` |
//!
//! The ZFS steps live in the lifecycle modules (they also handle sanoid, the
//! replica and NFS, which only ZFS has); this module holds the btrfs and
//! directory ones.

use hlctrl_priv::proto::btrfs_ops::{BtrfsBlocker, BtrfsSubvolumeShow, BtrfsSubvolumeShowParams};
use hlctrl_priv::proto::fs_ops::{
    DirList, DirListParams, DirRemove, DirRemoveParams, DirRename, DirRenameParams, FileRemove,
    FileRemoveParams,
};
use hlctrl_priv::proto::ops::{LockKey, LockKind, LockMode};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::{Kind, PathRef, RelPath, RemoveExpect};
use hlctrl_priv::proto::zfs_ops::{ProcMounts, ProcMountsParams, ZfsResolvePathResult};
use serde_json::{Value, json};

use super::StepEnd;
use super::ctx::LifecycleCtx;
use crate::error::{HlError, Result};
use crate::fs::btrfs::BtrfsManager;
use crate::fs::btrfs_mutate::{SubvolumeBlocker, UNINSPECTED_RULE};
use crate::fs::btrfs_target::{BtrfsSnapshotPath, SubvolumePath};
use crate::fs::capability::Filesystem;
use crate::inventory::NodeEntry;

/// How a node keeps a project's storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    /// A dataset mounted at the project directory.
    Zfs,
    /// A subvolume at the project directory.
    Btrfs,
    /// A plain directory.
    Directory,
}

/// The most entries a directory teardown walks: past it, the tree is left
/// for the owner to remove by hand.
pub const TREE_MAX: usize = 100_000;

/// The compose file names that make a directory a project's (the helper's
/// `COMPOSE_FILENAMES`): removed first, so the storage stops being one.
const COMPOSE_NAMES: &[&str] = &[
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

fn invalid(m: impl Into<String>) -> HlError {
    HlError::InvalidInput { message: m.into() }
}

impl Storage {
    /// The node's, from its inventory `filesystem`.
    pub fn of(entry: &NodeEntry) -> Self {
        match entry.filesystem {
            Filesystem::Zfs => Storage::Zfs,
            Filesystem::Btrfs => Storage::Btrfs,
            Filesystem::Directory => Storage::Directory,
        }
    }

    /// The inventory spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Storage::Zfs => "zfs",
            Storage::Btrfs => "btrfs",
            Storage::Directory => "directory",
        }
    }

    /// The step that creates, destroys or renames the storage.
    pub const fn step_id(self) -> &'static str {
        match self {
            Storage::Zfs => "dataset",
            Storage::Btrfs => "subvolume",
            Storage::Directory => "directory",
        }
    }

    /// What a teardown leaves to restore from, for the approval summary.
    pub const fn after_teardown(self) -> &'static str {
        match self {
            Storage::Zfs => {
                "irreversible: the dataset and its snapshots are destroyed (the replica too, \
                 unless kept)"
            }
            Storage::Btrfs => {
                "irreversible: the subvolume and its .snapshots go together, so nothing can be \
                 restored"
            }
            Storage::Directory => {
                "irreversible: a plain directory has no snapshot, so nothing can be restored"
            }
        }
    }
}

/// The project key of the first-level directory `dir` of a projects root.
fn project_key(dir: &PathRef) -> LockKey {
    LockKey {
        kind: LockKind::Project,
        name: dir.rel.first().to_ascii_lowercase(),
        mode: LockMode::Ex,
    }
}

async fn btrfs(ctx: &LifecycleCtx<'_>, node: &str) -> Result<BtrfsManager> {
    let e = ctx.entry(node)?;
    crate::fs::btrfs_target::btrfs_manager_for(
        e,
        &ctx.runner,
        &ctx.cfg.deploy_user,
        ctx.caller.clone(),
    )
    .await
}

fn subvolume(dir: &str) -> Result<SubvolumePath> {
    SubvolumePath::parse(dir)
}

/// The UUID of the subvolume at `dir` (a rename keeps it: btrfs's
/// counterpart of a snapshot guid), `None` when it is not one.
///
/// # Errors
///
/// The helper's.
pub async fn subvolume_uuid(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    dir: &PathRef,
) -> Result<Option<String>> {
    subvolume_uuid_as(ctx, node, dir, ctx.caller.role_outside_projects()).await
}

/// [`subvolume_uuid`], asked as `role`.
async fn subvolume_uuid_as(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    dir: &PathRef,
    role: Role,
) -> Result<Option<String>> {
    Ok(ctx
        .client(node)?
        .call::<BtrfsSubvolumeShow>(&BtrfsSubvolumeShowParams {
            path: dir.clone(),
            role,
        })
        .await?
        .map(|i| i.uuid))
}

/// Whether `dir` is a subvolume, asked as `role` (the caller's role for the
/// project `dir` is in, or [`CallerRole::role_outside_projects`] for a path
/// in none): `false` only when the helper says it is not one, or that
/// nothing is there (`not_found`). Any other failure (a refusal, an internal
/// error, a node that cannot be reached) is the error, so a plan is never
/// made on a guess that a subvolume is a plain directory.
///
/// [`CallerRole::role_outside_projects`]: crate::caller::CallerRole::role_outside_projects
///
/// # Errors
///
/// The helper's, other than `not_found`.
pub async fn is_subvolume(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    dir: &PathRef,
    role: Role,
) -> Result<bool> {
    match subvolume_uuid_as(ctx, node, dir, role).await {
        Ok(u) => Ok(u.is_some()),
        Err(HlError::NotFound { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The dataset mounted exactly at `abs`, from a `zfs.resolve_path` reply
/// `r` about it: `None` when the path is on no dataset, or inside one whose
/// mountpoint is elsewhere.
///
/// # Errors
///
/// A reply that names the dataset but no mount point (whether `abs` is its
/// mountpoint cannot be told: [`crate::explore::mountpoint_unknown`]); a
/// dataset name that does not parse (`invalid_input`). Neither is read as
/// "not its own dataset".
pub fn own_dataset(
    node: &str,
    r: ZfsResolvePathResult,
    abs: &str,
) -> Result<Option<crate::fs::path::DatasetName>> {
    match (r.dataset, r.mountpoint) {
        (None, _) => Ok(None),
        (Some(d), None) => Err(crate::explore::mountpoint_unknown(
            node,
            &d.to_string(),
            abs,
        )),
        (Some(d), Some(m)) if m == abs => crate::fs::path::DatasetName::parse(&d.to_string())
            .map(Some)
            .map_err(|e| HlError::InvalidInput {
                message: e.to_string(),
            }),
        (Some(_), Some(_)) => Ok(None),
    }
}

/// Create the project's subvolume or directory at `dir` (`at` beneath the
/// root), with the owner, group and mode asked for.
///
/// # Errors
///
/// The helper's refusals (the policy, `btrfs.subvolumes`, an existing name).
pub async fn create(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    storage: Storage,
    at: &PathRef,
    dir: &str,
    attrs: &crate::files::attrs::AttrRequest,
) -> Result<StepEnd> {
    let attrs = attrs.to_proto()?;
    let client = ctx.client(node)?;
    let role = ctx.caller.role_outside_projects();
    match storage {
        Storage::Zfs => Err(invalid("a ZFS project is created with its dataset")),
        Storage::Btrfs => {
            let made = btrfs(ctx, node)
                .await?
                .create_subvolume(&subvolume(dir)?)
                .await?;
            if attrs.owner.is_some() || attrs.group.is_some() || attrs.mode.is_some() {
                client
                    .call::<hlctrl_priv::proto::fs_ops::FileAttrs>(
                        &hlctrl_priv::proto::fs_ops::FileAttrsParams {
                            path: at.clone().into(),
                            owner: attrs.owner,
                            group: attrs.group,
                            mode: attrs.mode,
                            role,
                        },
                    )
                    .await?;
            }
            Ok(StepEnd::Done(json!({
                "backend": "btrfs", "subvolume": dir, "uuid": made.uuid,
            })))
        }
        Storage::Directory => {
            client
                .call::<hlctrl_priv::proto::fs_ops::DirCreate>(
                    &hlctrl_priv::proto::fs_ops::DirCreateParams {
                        path: at.clone().into(),
                        owner: attrs.owner,
                        group: attrs.group,
                        mode: attrs.mode,
                        parents: false,
                        role,
                    },
                )
                .await?;
            Ok(StepEnd::Done(json!({"backend": "directory", "path": dir})))
        }
    }
}

/// One directory of a tree walk: its files and subdirectories, every rel
/// beneath the root.
#[derive(Debug, Default)]
pub struct Tree {
    pub files: Vec<RelPath>,
    /// Deepest first: the order they are removed in.
    pub dirs: Vec<RelPath>,
    /// What the file tools cannot remove: a symlink, a hard-linked file, a
    /// device or socket, a hidden entry, a mount, a tree past [`TREE_MAX`].
    pub blockers: Vec<String>,
}

/// The tree at `dir` (`at` beneath its root), walked one level at a time
/// with `dir.list`, and every mount at or beneath it (`proc.mounts`).
///
/// # Errors
///
/// The helper's.
pub async fn walk(ctx: &LifecycleCtx<'_>, node: &str, at: &PathRef, dir: &str) -> Result<Tree> {
    let client = ctx.client(node)?;
    let mut tree = Tree::default();
    let mounts = client
        .call::<ProcMounts>(&ProcMountsParams::default())
        .await?;
    for m in &mounts.mounts {
        if m.mount_point == dir || m.mount_point.starts_with(&format!("{dir}/")) {
            tree.blockers.push(format!(
                "{} is a {} mount: unmount it first",
                m.mount_point, m.fs_type
            ));
        }
    }
    let mut pending = vec![at.rel.clone()];
    let mut seen = 0usize;
    let mut dirs = Vec::new();
    while let Some(rel) = pending.pop() {
        let listed = client
            .call::<DirList>(&DirListParams {
                path: PathRef {
                    root: at.root.clone(),
                    rel: rel.clone(),
                }
                .into(),
                depth: Default::default(),
                only: Default::default(),
                role: Role::Admin,
            })
            .await?;
        if listed.hidden > 0 {
            tree.blockers.push(format!(
                "{dir}/{}: {} entries the policy does not show",
                rel_below(&rel, &at.rel),
                listed.hidden
            ));
        }
        if listed.truncated {
            tree.blockers.push(format!(
                "{dir}/{}: more entries than one listing reads",
                rel_below(&rel, &at.rel)
            ));
        }
        for e in listed.entries {
            seen += 1;
            let child = rel.join_rel(&e.rel).map_err(|e| invalid(e.to_string()))?;
            let shown = format!("{dir}/{}", rel_below(&child, &at.rel));
            match e.kind {
                Kind::Dir => pending.push(child),
                Kind::File if e.nlink.is_some_and(|n| n > 1) => tree
                    .blockers
                    .push(format!("{shown} is hard-linked (remove it by hand)")),
                Kind::File => tree.files.push(child),
                Kind::Symlink => tree
                    .blockers
                    .push(format!("{shown} is a symlink (remove it by hand)")),
                Kind::Other => tree
                    .blockers
                    .push(format!("{shown} is a device, FIFO or socket")),
            }
        }
        if rel != at.rel {
            dirs.push(rel);
        }
        if seen > TREE_MAX {
            tree.blockers.push(format!(
                "{dir} holds more than {TREE_MAX} entries: remove it by hand"
            ));
            break;
        }
    }
    dirs.sort_by_key(|d| std::cmp::Reverse(d.depth()));
    tree.dirs = dirs;
    Ok(tree)
}

fn rel_below(rel: &RelPath, base: &RelPath) -> String {
    rel.as_str()
        .strip_prefix(base.as_str())
        .map(|r| r.trim_start_matches('/').to_string())
        .unwrap_or_else(|| rel.to_string())
}

/// Why a btrfs subvolume cannot be torn down now: the preflight's
/// blockers, less what the teardown itself resolves (its `pre-` snapshots,
/// which it deletes first; its compose files, which it removes; its own
/// containers, which `compose_down` stops) and, with `accept_uninspected`,
/// the processes that could not be inspected.
///
/// # Errors
///
/// The helper's.
pub async fn btrfs_blockers(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    dir: &str,
    own: &std::collections::BTreeSet<String>,
    accept_uninspected: bool,
) -> Result<Vec<SubvolumeBlocker>> {
    let pre = btrfs(ctx, node)
        .await?
        .destroy_preflight(&subvolume(dir)?)
        .await?;
    Ok(pre
        .blockers
        .into_iter()
        .filter(|b| {
            let b = match b {
                SubvolumeBlocker::Node(b) => b,
                SubvolumeBlocker::Uninspected(_) => return !accept_uninspected,
            };
            match b {
                BtrfsBlocker::ProjectDirectory { .. } => false,
                BtrfsBlocker::NestedSubvolume { path, .. } => !path
                    .strip_prefix(".snapshots/")
                    .is_some_and(|l| l.starts_with("pre-") && !l.contains('/')),
                BtrfsBlocker::NamespaceMount {
                    container: Some(c), ..
                }
                | BtrfsBlocker::OpenReference {
                    container: Some(c), ..
                } => !own.contains(c),
                _ => true,
            }
        })
        .collect())
}

/// What a storage teardown has done so far, kept when it stops part-way so
/// the journal can say what is gone.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Progress {
    /// The compose files removed from a btrfs project directory.
    pub compose_files: Vec<String>,
    /// The `pre-` snapshots deleted, oldest first.
    pub snapshots: Vec<String>,
}

impl Progress {
    /// A sentence for the journal when something was removed, else `None`.
    pub fn describe(&self, dir: &str) -> Option<String> {
        if self.compose_files.is_empty() && self.snapshots.is_empty() {
            return None;
        }
        let list = |v: &[String]| {
            if v.is_empty() {
                "none".to_string()
            } else {
                v.join(", ")
            }
        };
        Some(format!(
            "the storage teardown of {dir} stopped part-way; already removed (not restorable): \
             compose files [{}], `pre-` snapshots [{}]; the subvolume still exists. Once the \
             cause is fixed, delete it with `homelab_dataset_destroy` (`hlctrl dataset-destroy`) \
             on {dir}: this call cannot be repeated, the compose files it plans from are gone",
            list(&self.compose_files),
            list(&self.snapshots)
        ))
    }
}

/// The leaf of a snapshot path, when it is one of the `pre-` snapshots a
/// teardown owns.
fn pre_snapshot(path: &str) -> Option<&str> {
    path.rsplit('/').next().filter(|l| l.starts_with("pre-"))
}

/// `denied`: `binding` keeps the subvolume `dir` from being deleted, at a
/// `destroy` step that has removed nothing; the steps before it did run. The
/// rule is [`UNINSPECTED_RULE`] when a process that could not be inspected is
/// among them, since accepting it is no way past the node's delete, else
/// `lifecycle:destroy_blocked`.
fn destroy_blocked(dir: &str, binding: &[SubvolumeBlocker]) -> HlError {
    let uninspected = binding
        .iter()
        .any(|b| matches!(b, SubvolumeBlocker::Uninspected(_)));
    let mut data = crate::error::ErrorData::new();
    data.insert(
        "rule".into(),
        if uninspected {
            UNINSPECTED_RULE
        } else {
            "lifecycle:destroy_blocked"
        }
        .into(),
    );
    data.insert("blockers".into(), json!(binding));
    HlError::Denied {
        message: format!(
            "{dir} cannot be deleted ({} blocker(s)); nothing of its storage was removed, and \
             the steps before this one stand. data.blockers lists them",
            binding.len()
        ),
        data,
    }
}

/// Tear the storage down: a subvolume's compose files, its `pre-`
/// snapshots, then the subvolume; a directory's files, then its directories,
/// deepest first, then itself. Skipped when it is gone.
///
/// A subvolume is first checked as `btrfs.subvolume_delete` will check it
/// (the preflight, less the compose files and `pre-` snapshots this removes
/// itself), so a holder, a mount, a snapshot that is not a `pre-` one or any
/// other blocker refuses the step **before anything is removed**. What then
/// goes, goes in the order that keeps the most restorable for the longest:
/// the compose files (the directory stops being a project), the `pre-`
/// snapshots oldest first (only those: they are the ones the teardown owns),
/// and last the subvolume. A failure after the preflight (a race, an I/O
/// error) leaves the subvolume with whatever was removed so far recorded in
/// `progress`. The compose files are removed before the delete because the
/// helper refuses a subvolume that is still a project, so a call that fails
/// after them cannot be repeated (it plans from those files): the journal
/// says what is gone and points at the dataset-destroy tool for the rest.
///
/// # Errors
///
/// The helper's, the first that refuses; `denied` (`lifecycle:destroy_blocked`,
/// or [`UNINSPECTED_RULE`]) for a subvolume with a blocker and `conflict`
/// (`blocked`) for a tree that holds what the file tools cannot remove.
pub async fn destroy(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    storage: Storage,
    at: &PathRef,
    dir: &str,
    op: &str,
    progress: &mut Progress,
) -> Result<StepEnd> {
    let client = ctx.client(node)?;
    let exists = client
        .call::<hlctrl_priv::proto::fs_ops::PathResolve>(
            &hlctrl_priv::proto::fs_ops::PathResolveParams {
                path: at.clone().into(),
                role: Role::Admin,
            },
        )
        .await?
        .exists;
    if !exists {
        return Ok(StepEnd::Skipped(format!("{dir} does not exist")));
    }
    // The project's lock, for the file removals only: a btrfs snapshot
    // delete takes the same key itself, so the session opens after those.
    let session = || client.session(vec![project_key(at)], 5000, ctx.holder(op));
    let remove_file = |rel: RelPath| FileRemoveParams {
        path: PathRef {
            root: at.root.clone(),
            rel,
        }
        .into(),
        expect: RemoveExpect::Any,
        role: Role::Admin,
    };
    match storage {
        Storage::Zfs => Err(invalid("a ZFS project is destroyed with its dataset")),
        Storage::Btrfs => {
            let m = btrfs(ctx, node).await?;
            let sub = subvolume(dir)?;
            // Everything that would refuse the delete, found while nothing
            // is removed. The project's containers are down by now (the
            // lifecycle stopped them), so none is excused, and neither is a
            // process that cannot be inspected, accepted or not: the
            // helper's delete refuses while one runs, which would leave the
            // subvolume without its compose files and snapshots.
            let binding =
                btrfs_blockers(ctx, node, dir, &std::collections::BTreeSet::new(), false).await?;
            if !binding.is_empty() {
                return Err(destroy_blocked(dir, &binding));
            }
            let mut s = session().await?;
            for name in COMPOSE_NAMES {
                let rel = at.rel.join(name).map_err(|e| invalid(e.to_string()))?;
                match s.call::<FileRemove>(&remove_file(rel)).await {
                    Ok(_) => progress.compose_files.push((*name).to_string()),
                    Err(HlError::NotFound { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
            // A snapshot delete takes the project's key itself.
            drop(s);
            for snap in m.list_snapshots(&sub).await?.snapshots {
                // Only the `pre-` snapshots are the teardown's to delete; the
                // preflight above refused any other nested subvolume.
                let Some(leaf) = pre_snapshot(&snap.name) else {
                    continue;
                };
                m.destroy_snapshot(&BtrfsSnapshotPath::parse(&snap.name)?)
                    .await?;
                progress.snapshots.push(leaf.to_string());
            }
            let gone = m.destroy_subvolume(&sub, false).await?;
            Ok(StepEnd::Done(json!({
                "backend": "btrfs", "subvolume": dir,
                "subvolume_id": gone.subvolume_id,
                "compose_files_removed": progress.compose_files,
                "snapshots_deleted": progress.snapshots,
            })))
        }
        Storage::Directory => {
            let tree = walk(ctx, node, at, dir).await?;
            let mut s = session().await?;
            if !tree.blockers.is_empty() {
                let mut data = crate::error::ErrorData::new();
                data.insert("rule".into(), "lifecycle:tree_blocked".into());
                data.insert("reason".into(), "tree_blocked".into());
                data.insert("blockers".into(), json!(tree.blockers));
                return Err(HlError::Denied {
                    message: format!(
                        "{dir} holds what the file tools do not remove ({}); nothing was \
                         removed",
                        tree.blockers.join("; ")
                    ),
                    data,
                });
            }
            for f in &tree.files {
                s.call::<FileRemove>(&remove_file(f.clone())).await?;
            }
            for d in tree.dirs.iter().chain(std::iter::once(&at.rel)) {
                s.call::<DirRemove>(&DirRemoveParams {
                    path: PathRef {
                        root: at.root.clone(),
                        rel: d.clone(),
                    }
                    .into(),
                    role: Role::Admin,
                })
                .await?;
            }
            Ok(StepEnd::Done(json!({
                "backend": "directory", "path": dir,
                "files_removed": tree.files.len(), "dirs_removed": tree.dirs.len() + 1,
            })))
        }
    }
}

/// Rename the project directory `from` to `to` in its projects root
/// (`dir.rename`): a subvolume or a plain directory.
///
/// # Errors
///
/// The helper's: `conflict` (`held`, `exists`, `cross_device`), `denied`.
pub async fn rename(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    from: &PathRef,
    to: &PathRef,
) -> Result<Value> {
    let r = ctx
        .client(node)?
        .call::<DirRename>(&DirRenameParams {
            from: from.clone(),
            to: to.clone(),
            role: Role::Admin,
        })
        .await?;
    Ok(serde_json::to_value(r).unwrap_or_default())
}
