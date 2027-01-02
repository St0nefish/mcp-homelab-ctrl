//! Read-only storage reporting: `hlctrl storage`'s per-node fan-out.
//!
//! [`build_storage_report`] mirrors `discovery::status`'s shape (a
//! `futures::future::join_all` fan-out over inventory nodes, tolerating a
//! per-node failure without failing the whole call) but for live
//! pool/dataset (ZFS) or filesystem/subvolume (btrfs) usage instead of
//! `docker ps`.
//!
//! ## Capability filtering
//!
//! A node is a candidate only when its [`NodeEntry::filesystem`] serves
//! [`Capability::StorageReport`] (`zfs` or `btrfs`). A `directory` node is
//! filtered out *before* any manager is constructed or any SSH call is
//! made: a non-capable node costs nothing. A `--node` target that fails this
//! filter, or an inventory where every enabled node does, is
//! [`HlError::Unsupported`] rather than a silently-empty report. A usage
//! report for a `directory` node (free space under its policy roots) would
//! need a new helper op and is not built.
//!
//! ## btrfs's mount limitation
//!
//! [`crate::fs::traits::BtrfsExtras`] has no whole-node "list every
//! mountpoint" primitive — `filesystem_show` enumerates filesystems by
//! device/UUID, not by mount. The only mount this module knows about is
//! [`NodeEntry::docker_root`], so a btrfs node without one gets only the
//! device-level [`BtrfsFilesystemReport`] list; a node with one additionally
//! gets a [`BtrfsMountReport`] for that single mount. On a node with more
//! than one btrfs filesystem this cannot disambiguate which filesystem the
//! configured mount belongs to — an accepted gap given the trait surface,
//! not a bug to work around here.
//!
//! ## JSON shape, deliberately not `nodes`
//!
//! `hlctrl-cli`'s `format_table_value` dispatches StatusResult rendering off
//! a top-level `nodes` array whose first element has a `reachable` field.
//! [`StorageReport`] is keyed `volumes` instead, specifically so it can
//! never match that branch even if a future refactor of this module ever
//! grows a per-node `reachable`-shaped field by accident — the key itself
//! is the guard, not just the field set.

use crate::caller::CallerRole;
use std::sync::Arc;

use futures::future::join_all;
use futures::stream::{self, StreamExt};
use hlctrl_priv::proto::zfs_ops::PropValue;
use serde::Serialize;

use crate::config::Config;
use crate::error::{HlError, Result};
use crate::fs::btrfs::BtrfsManager;
use crate::fs::capability::Capability;
use crate::fs::model::Backend;
use crate::fs::path::DatasetName;
use crate::fs::resolve::{backend_for_node, reject_wildcard};
use crate::fs::traits::{BtrfsExtras, ZfsExtras};
use crate::fs::zfs::ZfsManager;
use crate::fs::zfs_extras::Mountpoint;
use crate::inventory::{Inventory, NodeEntry};
use crate::ssh::SshRunner;

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// Top-level result of `hlctrl storage`.
#[derive(Debug, Clone, Serialize)]
pub struct StorageReport {
    pub volumes: Vec<NodeVolumes>,
}

/// One node's storage report.
#[derive(Debug, Clone, Serialize)]
pub struct NodeVolumes {
    pub node: String,
    pub backend: Backend,
    #[serde(flatten)]
    pub result: NodeVolumesResult,
}

/// A node's report body: exactly one backend's data, or a per-node failure.
///
/// A failure here (SSH unreachable, a command exiting non-zero, a parse
/// error) is carried per-node rather than propagated — one bad node must
/// not blank out every other node's report.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum NodeVolumesResult {
    Zfs {
        pools: Vec<ZfsPoolReport>,
        /// How many pools the path guard hid from this node's listing.
        ///
        /// The ZFS counterpart of [`BtrfsMountReport::hidden_subvolumes`]:
        /// `Operation::Enumerate` hides a denied entry and *counts* it, so a
        /// listing that omits something still says so. A count only — naming
        /// what was hidden would leak the thing the rule hides.
        hidden_pools: usize,
    },
    Btrfs {
        filesystems: Vec<BtrfsFilesystemReport>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mount: Option<BtrfsMountReport>,
    },
    Error {
        message: String,
    },
}

/// One `zpool list` pool, with its datasets nested under it.
#[derive(Debug, Clone, Serialize)]
pub struct ZfsPoolReport {
    pub name: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    /// Percentage, 0-100; `None` renders as `-`, never `0`.
    pub capacity: Option<u64>,
    pub health: String,
    pub datasets: Vec<ZfsDatasetReport>,
    /// How many datasets in the listed subtree the node's policy masked: a
    /// count, never names. It is not a measure of nesting: 0 does not mean
    /// nothing lies below the listed depth (read each row's `child_count`).
    /// See [`NodeVolumesResult::Zfs::hidden_pools`].
    pub masked_by_policy: usize,
    /// More datasets matched than the listing's row cap: `datasets` is the
    /// first rows only. Narrow with `parent` or `depth`.
    pub truncated: bool,
}

/// One `zfs list -t filesystem` row under a pool.
#[derive(Debug, Clone, Serialize)]
pub struct ZfsDatasetReport {
    pub name: String,
    /// Datasets below this one that the listing can see (policy-masked ones
    /// are not counted). When above 0, children exist below this row
    /// whether or not the listed depth reached them.
    pub child_count: usize,
    pub used: u64,
    /// `None` renders as `-`, never `0`.
    pub avail: Option<u64>,
    /// Humanised mountpoint: the path, or the literal `none`/`legacy`.
    pub mountpoint: String,
    /// The `sharenfs` property, or why it could not be read. Serialised as
    /// two keys, `sharenfs` and `sharenfs_error` ([`Sharenfs`]).
    #[serde(flatten)]
    pub sharenfs: Sharenfs,
}

/// A dataset's `sharenfs` read, as [`ZfsDatasetReport::sharenfs`] carries it.
///
/// Serialised as two keys: `sharenfs` (`{value, source}`, or `null`) and
/// `sharenfs_error` (the error envelope of [`crate::error::envelope`]: the
/// `error` code, the `message` and the helper's data, or `null`).
#[derive(Debug, Clone)]
pub enum Sharenfs {
    /// Value and source as `zfs get` reports them (`off`/`default`, or the
    /// options and `local` / `inherited from …`).
    Value(PropValue),
    /// `zfs get` answered without a `sharenfs` entry (a dataset kind the
    /// property does not apply to): nothing to report, and nothing failed.
    Absent,
    /// The read failed: `not_found` for a dataset gone since the listing,
    /// `denied`, `internal`, ... One dataset's failed read never fails the
    /// listing; a node that cannot be reached fails the node's report.
    Unreadable(Arc<HlError>),
}

impl Sharenfs {
    /// The value read, if any.
    pub fn value(&self) -> Option<&PropValue> {
        match self {
            Sharenfs::Value(v) => Some(v),
            _ => None,
        }
    }

    /// Why the read failed, if it did.
    pub fn error(&self) -> Option<&HlError> {
        match self {
            Sharenfs::Unreadable(e) => Some(e),
            _ => None,
        }
    }
}

impl Serialize for Sharenfs {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut m = s.serialize_map(Some(2))?;
        m.serialize_entry("sharenfs", &self.value())?;
        m.serialize_entry("sharenfs_error", &self.error().map(crate::error::envelope))?;
        m.end()
    }
}

/// One `btrfs filesystem show --raw` entry: a device-level filesystem,
/// identified by UUID/label rather than by mount.
#[derive(Debug, Clone, Serialize)]
pub struct BtrfsFilesystemReport {
    pub label: Option<String>,
    pub uuid: String,
    /// `None` (rendered `-`/`null`, never `0`) when `btrfs filesystem show`'s
    /// `Total devices` line could not be read — see
    /// [`crate::fs::btrfs_extras::BtrfsFilesystemEntry::total_devices`].
    pub total_devices: Option<u64>,
    /// `None` (rendered `-`/`null`, never `0`) when the `FS bytes used` value
    /// could not be read.
    pub fs_bytes_used: Option<u64>,
    /// Sum of every device's `size` field — the closest thing to a pool
    /// "size" this command surface offers without a mount.
    ///
    /// `None` (rendered `-`/`null`, never `0`) when that sum is provably
    /// incomplete: a `devid` row `btrfs filesystem show` printed in a shape
    /// the parser does not model is dropped, and summing what survives would
    /// publish a total nothing measured. See
    /// [`BtrfsFilesystemEntry::device_size_total`] for the exact rule and for
    /// why a genuinely empty device list still reports `Some(0)`.
    ///
    /// [`BtrfsFilesystemEntry::device_size_total`]:
    ///     crate::fs::btrfs_extras::BtrfsFilesystemEntry::device_size_total
    pub device_size_total: Option<u64>,
}

/// Whole-filesystem usage plus every subvolume below the one mount this
/// module knows about (`NodeEntry::docker_root`), at any depth.
#[derive(Debug, Clone, Serialize)]
pub struct BtrfsMountReport {
    pub mount: String,
    pub device_size: Option<u64>,
    pub used: Option<u64>,
    pub free_estimated: Option<u64>,
    pub subvolumes: Vec<BtrfsSubvolumeReport>,
    /// How many subvolumes the node policy hid from this list.
    pub hidden_subvolumes: usize,
}

/// One subvolume below the mount, its `path` relative to the mount.
///
/// `used`/`avail` are always `None` — btrfs cannot report per-subvolume
/// space without qgroups, which this project never auto-enables (see
/// `crate::fs::btrfs_extras` module docs). Render as `-`, never `0`.
#[derive(Debug, Clone, Serialize)]
pub struct BtrfsSubvolumeReport {
    pub id: u64,
    pub path: String,
    pub used: Option<u64>,
    pub avail: Option<u64>,
}

// ---------------------------------------------------------------------------
// Capability filtering
// ---------------------------------------------------------------------------

/// Which backend `hlctrl storage` should query for this node: the node's
/// [`backend_for_node`], when its filesystem serves
/// [`Capability::StorageReport`]. A `directory` node has neither — this
/// command reports capability, it does not guess at it.
fn node_backend(entry: &NodeEntry) -> Option<Backend> {
    if entry.filesystem.supports(Capability::StorageReport) {
        backend_for_node(entry)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Rendering helpers
// ---------------------------------------------------------------------------

fn mountpoint_to_string(m: &Mountpoint) -> String {
    match m {
        Mountpoint::Path(p) => p.clone(),
        Mountpoint::None => "none".to_string(),
        Mountpoint::Legacy => "legacy".to_string(),
        // Rendered exactly as ZFS renders it, so a zvol row reads the same
        // here as it does in `zfs list`.
        Mountpoint::NotApplicable => "-".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Per-backend report builders
// ---------------------------------------------------------------------------

/// How many `sharenfs` reads one node's report runs at once.
const SHARENFS_READS: usize = 8;

/// The `sharenfs` of `dataset`, or why it could not be read. A `sharenfs`
/// read is a detail of the listing, so a failure for that dataset (gone since
/// it was listed, denied, a failed `zfs get`) is carried as that dataset's
/// [`Sharenfs::Unreadable`]; only a node that cannot be reached fails the
/// node's report, as the listing itself would.
async fn sharenfs_of(mgr: &ZfsManager, dataset: &str) -> std::result::Result<Sharenfs, HlError> {
    match mgr.get_properties(dataset, &["sharenfs"]).await {
        Ok(mut props) => Ok(props
            .remove("sharenfs")
            .map_or(Sharenfs::Absent, Sharenfs::Value)),
        Err(e) => match HlError::from(e) {
            e @ HlError::Unreachable { .. } => Err(e),
            e => Ok(Sharenfs::Unreadable(Arc::new(e))),
        },
    }
}

// ---------------------------------------------------------------------------
// Listing scope
// ---------------------------------------------------------------------------

/// Rows one pool's listing returns at most. Past it the pool reports
/// `truncated: true`; narrow with `parent` or `depth` to see the rest.
pub const MAX_LIST_ROWS: usize = 1000;

/// Rows a listing reads before a grant's prefix filter and cap apply.
pub const FILTER_SCAN_ROWS: usize = 20_000;

/// What a ZFS dataset listing covers: how deep, below which dataset, and how
/// many rows. One parser for `homelab_dataset_list` and `hlctrl storage`, so
/// both refuse the same input for the same reason. ZFS only: a btrfs node
/// lists every subvolume, and refuses a `parent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListScope {
    depth: u32,
    recursive: bool,
    parent: Option<DatasetName>,
    max_rows: usize,
}

impl ListScope {
    /// The depth a listing has when neither `depth` nor `recursive` is given:
    /// the immediate children of the root.
    pub const DEFAULT_DEPTH: u32 = 1;

    /// A listing `depth` levels below the pool, no parent.
    pub fn from_depth(depth: u32) -> Self {
        Self {
            depth,
            recursive: false,
            parent: None,
            max_rows: MAX_LIST_ROWS,
        }
    }

    /// Parse the listing arguments.
    ///
    /// - `recursive` lists the whole subtree and cannot be combined with an
    ///   explicit `depth` (it would be ambiguous which one wins).
    /// - `parent` is a dataset name (wildcards refused); the listing is that
    ///   dataset and its descendants, and `depth` counts from it. With `pool`
    ///   the parent must be inside that pool.
    ///
    /// # Errors
    /// [`HlError::InvalidInput`].
    pub fn new(
        depth: Option<u32>,
        recursive: bool,
        parent: Option<&str>,
        pool: Option<&str>,
    ) -> Result<Self> {
        if recursive && depth.is_some() {
            return Err(HlError::InvalidInput {
                message: "recursive and depth cannot be combined: recursive lists the whole \
                          subtree, depth limits it; give one"
                    .to_string(),
            });
        }
        let parent = match parent {
            None => None,
            Some(p) => {
                reject_wildcard("parent", p)?;
                let name = DatasetName::parse(p).map_err(|e| HlError::InvalidInput {
                    message: format!("parent: {e}"),
                })?;
                if let Some(pool) = pool
                    && name.pool() != pool
                {
                    return Err(HlError::InvalidInput {
                        message: format!(
                            "parent {p:?} is not inside pool {pool:?}; give a parent in that \
                             pool or drop `pool`"
                        ),
                    });
                }
                Some(name)
            }
        };
        Ok(Self {
            depth: depth.unwrap_or(Self::DEFAULT_DEPTH),
            recursive,
            parent,
            max_rows: MAX_LIST_ROWS,
        })
    }

    /// Levels below the root a non-recursive listing reaches.
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// Whether the whole subtree is listed.
    pub fn recursive(&self) -> bool {
        self.recursive
    }

    /// The dataset the listing is rooted at, when one was given.
    pub fn parent(&self) -> Option<&DatasetName> {
        self.parent.as_ref()
    }

    /// The row cap per pool.
    pub fn max_rows(&self) -> usize {
        self.max_rows
    }

    /// The same scope with another depth (a grant's prefix-relative depth,
    /// converted to one counted from the pool).
    #[must_use]
    pub fn with_depth(mut self, depth: u32) -> Self {
        self.depth = depth;
        self
    }

    /// The same scope with another row cap.
    #[must_use]
    pub fn with_max_rows(mut self, max_rows: usize) -> Self {
        self.max_rows = max_rows;
        self
    }
}

/// Number of `/`-separated components of a dataset name.
fn components(name: &str) -> usize {
    name.split('/').count()
}

/// For each dataset name in `names` that has a listed descendant, how many.
fn descendant_counts<'a>(
    names: impl Iterator<Item = &'a str>,
) -> std::collections::HashMap<&'a str, usize> {
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for name in names {
        let mut end = 0;
        while let Some(i) = name[end..].find('/') {
            end += i;
            *counts.entry(&name[..end]).or_insert(0) += 1;
            end += 1;
        }
    }
    counts
}

/// Which rows of a ZFS listing a caller keeps, applied before any per-row
/// read: a grant's prefix filter. `keep` is asked once per row the scan
/// reached (at most [`ListScope::max_rows`]), in listing order; at most `cap`
/// kept rows per pool are returned, and the pool is `truncated` when the scan
/// or the cap cut it short. `keep` is given the dataset's name and, when it
/// is mounted at a path, that path (so a rule on a path can refuse a dataset
/// that is mounted there).
#[derive(Clone, Copy)]
pub struct RowFilter<'a> {
    pub keep: &'a (dyn Fn(&str, Option<&str>) -> bool + Send + Sync),
    pub cap: usize,
}

async fn zfs_report(
    mgr: &ZfsManager,
    scope: &ListScope,
    filter: Option<RowFilter<'_>>,
) -> std::result::Result<NodeVolumesResult, HlError> {
    let pools = mgr.list_pools().await?;
    let mut pool_reports = Vec::with_capacity(pools.entries.len());
    for pool in pools.entries {
        // With a `parent`, only its pool is listed.
        if scope.parent().is_some_and(|p| p.pool() != pool.name) {
            continue;
        }
        let root = scope
            .parent()
            .map_or_else(|| pool.name.clone(), ToString::to_string);
        // Always the whole subtree under the root, so `child_count` counts
        // what is below a row whatever `depth` shows. Policy-masked datasets
        // are already out of the list, so they are neither counted nor named.
        let mut datasets = mgr.list_datasets(&root, u32::MAX).await?;
        let masked_by_policy = datasets.hidden;
        // The listing is of `root`; a row outside it is never counted or shown.
        let below = format!("{root}/");
        datasets
            .entries
            .retain(|d| d.name == root || d.name.starts_with(&below));
        if scope.parent().is_some() && datasets.entries.is_empty() && masked_by_policy == 0 {
            return Err(HlError::NotFound {
                data: Default::default(),
                message: format!("no dataset named {root:?}"),
            });
        }
        let root_components = components(&root);
        let counts = descendant_counts(datasets.entries.iter().map(|d| d.name.as_str()));
        let child_counts: std::collections::HashMap<String, usize> = datasets
            .entries
            .iter()
            .map(|d| {
                (
                    d.name.clone(),
                    counts.get(d.name.as_str()).copied().unwrap_or(0),
                )
            })
            .collect();
        // The pool's own root dataset duplicates the pool row above it
        // (same name, no additional information a `hlctrl storage`
        // reader needs); a `parent` is listed with its descendants.
        let mut children: Vec<_> = datasets
            .entries
            .into_iter()
            .filter(|d| scope.parent().is_some() || d.name != pool.name)
            .filter(|d| {
                scope.recursive()
                    || u32::try_from(components(&d.name) - root_components)
                        .is_ok_and(|level| level <= scope.depth())
            })
            .collect();
        let mut truncated = children.len() > scope.max_rows();
        children.truncate(scope.max_rows());
        // The caller's filter and cap come before the per-row reads, so a
        // row it does not keep costs no `zfs get`.
        if let Some(f) = filter {
            children.retain(|d| {
                let path = match &d.mountpoint {
                    Mountpoint::Path(p) => Some(p.as_str()),
                    _ => None,
                };
                (f.keep)(&d.name, path)
            });
            truncated |= children.len() > f.cap;
            children.truncate(f.cap);
        }
        // `zfs list` prints no property source, so `sharenfs` is one
        // `zfs.get` per dataset, a few at a time, in listing order.
        let reads: Vec<_> = children.iter().map(|d| sharenfs_of(mgr, &d.name)).collect();
        let shares: Vec<_> = stream::iter(reads).buffered(SHARENFS_READS).collect().await;
        let mut dataset_reports = Vec::with_capacity(children.len());
        for (d, share) in children.into_iter().zip(shares) {
            dataset_reports.push(ZfsDatasetReport {
                child_count: child_counts.get(&d.name).copied().unwrap_or(0),
                name: d.name,
                used: d.used,
                avail: d.avail,
                mountpoint: mountpoint_to_string(&d.mountpoint),
                sharenfs: share?,
            });
        }
        pool_reports.push(ZfsPoolReport {
            name: pool.name,
            size: pool.size,
            alloc: pool.alloc,
            free: pool.free,
            capacity: pool.capacity,
            health: pool.health,
            datasets: dataset_reports,
            masked_by_policy,
            truncated,
        });
    }
    Ok(NodeVolumesResult::Zfs {
        pools: pool_reports,
        hidden_pools: pools.hidden,
    })
}

async fn btrfs_report(
    mgr: &BtrfsManager,
    docker_root: Option<&str>,
) -> std::result::Result<NodeVolumesResult, HlError> {
    let show = mgr.filesystem_show().await?;
    let filesystems = show
        .filesystems
        .into_iter()
        .map(|fs| BtrfsFilesystemReport {
            // Computed before the field moves out of `fs`, and by the entry's
            // own method rather than a sum here: the "is this total knowable"
            // rule lives next to the parser that drops the rows.
            device_size_total: fs.device_size_total(),
            label: fs.label,
            uuid: fs.uuid,
            total_devices: fs.total_devices,
            fs_bytes_used: fs.fs_bytes_used,
        })
        .collect();

    let mount = match docker_root {
        Some(root) => {
            let usage = mgr.filesystem_usage(root).await?;
            let subvols = mgr.list_subvolumes(root).await?;
            Some(BtrfsMountReport {
                mount: root.to_string(),
                device_size: usage.as_ref().and_then(|u| u.device_size),
                used: usage.as_ref().and_then(|u| u.used),
                free_estimated: usage.as_ref().and_then(|u| u.free_estimated),
                subvolumes: subvols
                    .entries
                    .into_iter()
                    .map(|e| BtrfsSubvolumeReport {
                        id: e.id,
                        path: e.path,
                        used: e.used,
                        avail: e.avail,
                    })
                    .collect(),
                hidden_subvolumes: subvols.hidden,
            })
        }
        None => None,
    };

    Ok(NodeVolumesResult::Btrfs { filesystems, mount })
}

// ---------------------------------------------------------------------------
// build_storage_report
// ---------------------------------------------------------------------------

/// Fan out a live storage report across inventory nodes.
///
/// - `node`: limit to a single node by name; an unknown or disabled name is
///   [`HlError::UnknownNode`], matching `discovery::status`/`which`.
/// - `depth`: how many levels below each pool are listed (`zfs list -d`
///   semantics; past the helper's 16 the whole tree is listed); btrfs has
///   no depth-limited enumeration (`list_subvolumes` lists every subvolume
///   below the mount), so it is unused on that path. Every listed row
///   carries `child_count`, the datasets below it the depth did not
///   necessarily reach.
///
/// Per-node failures — a node that cannot be reached, a policy that cannot be
/// read, a helper op that fails — are captured as [`NodeVolumesResult::Error`]
/// entries and do not fail the overall call; only an empty *candidate* set
/// (no enabled node — or the single `--node` target — has a filesystem
/// that serves the report) is an `Err`, [`HlError::Unsupported`].
pub async fn build_storage_report(
    runner: Arc<dyn SshRunner>,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    node: Option<&str>,
    depth: u32,
) -> Result<StorageReport> {
    build_storage_report_scoped(
        runner,
        inv,
        cfg,
        caller,
        node,
        &ListScope::from_depth(depth),
    )
    .await
}

/// [`build_storage_report`] with a full [`ListScope`] (`recursive`, `parent`,
/// row cap). A btrfs node lists every subvolume whatever the scope, and
/// refuses a `parent`.
pub async fn build_storage_report_scoped(
    runner: Arc<dyn SshRunner>,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    node: Option<&str>,
    scope: &ListScope,
) -> Result<StorageReport> {
    build_storage_report_filtered(runner, inv, cfg, caller, node, scope, None).await
}

/// [`build_storage_report_scoped`] with a [`RowFilter`] applied to each ZFS
/// pool's rows before their `sharenfs` reads (a btrfs listing ignores it).
pub async fn build_storage_report_filtered(
    runner: Arc<dyn SshRunner>,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    node: Option<&str>,
    scope: &ListScope,
    filter: Option<RowFilter<'_>>,
) -> Result<StorageReport> {
    let candidates: Vec<(&str, &NodeEntry)> = match node {
        Some(name) => match inv.get(name) {
            Some(entry) if entry.enabled => vec![(name, entry)],
            _ => {
                return Err(HlError::UnknownNode {
                    node: name.to_string(),
                });
            }
        },
        None => inv.enabled_nodes().collect(),
    };

    if let (Some(name), [(_, entry)]) = (node, candidates.as_slice()) {
        crate::fs::resolve::require_capability(name, entry, Capability::StorageReport)?;
    }
    let targets: Vec<(&str, &NodeEntry, Backend)> = candidates
        .into_iter()
        .filter_map(|(name, entry)| node_backend(entry).map(|backend| (name, entry, backend)))
        .collect();

    if targets.is_empty() {
        return Err(HlError::unsupported_anywhere(Capability::StorageReport));
    }

    let user = cfg.deploy_user.clone();

    let futs: Vec<_> = targets
        .into_iter()
        .map(|(name, entry, backend)| {
            let runner = Arc::clone(&runner);
            let host = entry.ssh_host.clone();
            let user = user.clone();
            let docker_root = entry.docker_root.clone();
            let name = name.to_string();
            let caller = caller.clone();
            let scope = scope.clone();
            // The guard of the node's own policy, as its helper reports it.
            // Reads are broad by default, so what this carries into the
            // report is the node's block list — a blocked subtree is hidden
            // from the listing and counted, not errored. A policy that cannot
            // be read or does not validate is surfaced as the node's error
            // rather than read as "nothing blocked", which would fail open for
            // exactly the entries whose whole purpose is to hide something.
            async move {
                let guard = runner
                    .priv_client(&host, &user)
                    .policy()
                    .await
                    .map(|p| p.guard().clone());
                let result = match (guard, backend) {
                    (Err(e), _) => Err(e),
                    (Ok(guard), Backend::Zfs) => {
                        let mgr = ZfsManager::new(runner, host, user, caller).with_guard(guard);
                        zfs_report(&mgr, &scope, filter).await
                    }
                    (Ok(_), Backend::Btrfs) if scope.parent().is_some() => {
                        Err(HlError::InvalidInput {
                            message: "parent names a ZFS dataset; a btrfs node lists every \
                                      subvolume and takes no parent"
                                .to_string(),
                        })
                    }
                    (Ok(guard), Backend::Btrfs) => {
                        let mgr = BtrfsManager::new(runner, host, user, caller).with_guard(guard);
                        btrfs_report(&mgr, docker_root.as_deref()).await
                    }
                };
                match result {
                    Ok(result) => NodeVolumes {
                        node: name,
                        backend,
                        result,
                    },
                    Err(e) => NodeVolumes {
                        node: name,
                        backend,
                        result: NodeVolumesResult::Error {
                            message: e.to_string(),
                        },
                    },
                }
            }
        })
        .collect();

    let volumes = join_all(futs).await;
    Ok(StorageReport { volumes })
}

/// Narrow one node's report to the pool named `pool`: the `pool` rule of
/// `homelab_dataset_list` and `hlctrl storage --pool`.
///
/// `pool` is a lookup key matched against the pool names the report
/// listed, never a pattern. On a ZFS node every other pool is dropped;
/// `hidden_pools` is left exactly as the report computed it, since narrowing
/// to one pool must not rewrite the count of what the guard hid from the
/// node's full listing. A per-node failure ([`NodeVolumesResult::Error`]) is
/// left untouched: there is nothing to narrow, and the caller reports it.
///
/// # Errors
/// - [`HlError::InvalidInput`] when `pool` contains a wildcard, or the node
///   is btrfs-backed (btrfs has no pool).
/// - [`HlError::NotFound`] when the node lists no pool named `pool`.
pub fn narrow_to_pool(volume: &mut NodeVolumes, pool: &str) -> Result<()> {
    reject_wildcard("pool", pool)?;
    match &mut volume.result {
        NodeVolumesResult::Zfs { pools, .. } => {
            let Some(idx) = pools.iter().position(|pr| pr.name == pool) else {
                return Err(HlError::NotFound {
                    data: Default::default(),
                    message: format!("node {:?} has no pool named {pool:?}", volume.node),
                });
            };
            let matched = pools.swap_remove(idx);
            *pools = vec![matched];
            Ok(())
        }
        NodeVolumesResult::Btrfs { .. } => Err(HlError::InvalidInput {
            message: format!(
                "node {:?} is btrfs-backed; pool has no meaning there \
                 (btrfs has no pool concept) — omit pool",
                volume.node
            ),
        }),
        NodeVolumesResult::Error { .. } => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::btrfs_ops::{
        BtrfsDevice, BtrfsFilesystem, BtrfsFilesystems, BtrfsSubvolume, BtrfsSubvolumes,
        BtrfsSubvolumesResult, BtrfsUsage, BtrfsUsageResult,
    };
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::zfs_ops::{
        DatasetRow, Pool, PoolsResult, ZfsGet, ZfsList, ZfsListResult, ZfsPools,
    };

    use super::*;
    use crate::fs::capability::Filesystem;
    use crate::fs::testing::Hosts;
    use crate::priv_client::testing::{FakeHelper, policy};

    /// A helper whose node policy blocks `blocked` datasets, serving `pools`
    /// (all named) and `datasets` (each `(name, mountpoint)`) for every pool.
    fn helper(blocked: &[&str], pools: &[&str], datasets: &[(&str, &str)]) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("docker", "/tank/docker", true)],
            FsSection {
                block_datasets: blocked.iter().map(ToString::to_string).collect(),
                ..Default::default()
            },
        ));
        let pools: Vec<Pool> = pools
            .iter()
            .map(|name| Pool {
                name: name.to_string(),
                size: 4000787030016,
                alloc: 1000196757504,
                free: 3000590272512,
                capacity: 25,
                health: "ONLINE".into(),
                fragmentation: Some(3),
            })
            .collect();
        h.on::<ZfsPools, _>(move |_| {
            Ok(PoolsResult {
                pools: pools.clone(),
                hidden: 0,
            })
        });
        let rows: Vec<DatasetRow> = datasets
            .iter()
            .map(|(name, mp)| DatasetRow {
                name: name.to_string(),
                used: Some(1073741824),
                avail: Some(500000000),
                refer: Some(900000000),
                usedsnap: Some(50000),
                mountpoint: Some(mp.to_string()),
                mounted: Some(true),
                ..DatasetRow::default()
            })
            .collect();
        h.on::<ZfsList, _>(move |_| {
            Ok(ZfsListResult {
                rows: rows.clone(),
                hidden: 0,
            })
        });
        h.on::<ZfsGet, _>(|p| {
            let shared = p.dataset.to_string().ends_with("/shared");
            Ok(p.props
                .iter()
                .map(|k| {
                    let (value, source) = if shared {
                        ("rw=@10.0.0.0/8", "local")
                    } else {
                        ("off", "default")
                    };
                    (
                        k.to_string(),
                        PropValue {
                            value: value.into(),
                            source: source.into(),
                        },
                    )
                })
                .collect())
        });
        h
    }

    /// A filesystem `mypool` with `FS bytes used 5368709120`, declaring
    /// `total_devices` and listing a 10 GiB device per entry of `devids`.
    fn filesystem(total_devices: Option<u64>, devids: &[u64]) -> BtrfsFilesystem {
        BtrfsFilesystem {
            label: Some("mypool".into()),
            uuid: "1a2b3c4d-5678-90ab-cdef-1234567890ab".into(),
            total_devices,
            bytes_used: Some(5368709120),
            devices: devids
                .iter()
                .map(|&devid| BtrfsDevice {
                    devid,
                    size: 10737418240,
                    used: 6442450944,
                    path: format!("/dev/sd{devid}"),
                    missing: false,
                })
                .collect(),
        }
    }

    /// A btrfs node's helper: its node policy roots `/mnt` (so a
    /// `docker_root` of `/mnt/data` lies beneath a root), `btrfs.filesystems`
    /// answers `filesystems`, and the mount holds `subvolumes` (paths
    /// relative to it).
    fn btrfs_helper(filesystems: Vec<BtrfsFilesystem>, subvolumes: &[&str]) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(&[("mnt", "/mnt", false)], FsSection::default()));
        h.on::<BtrfsFilesystems, _>(move |_| Ok(filesystems.clone()));
        h.on::<BtrfsUsage, _>(|_| {
            Ok(BtrfsUsageResult {
                device_size: Some(10737418240),
                used: Some(5368709120),
                free_estimated: Some(4294967296),
            })
        });
        let subvolumes: Vec<BtrfsSubvolume> = subvolumes
            .iter()
            .zip(258..)
            .map(|(path, id)| BtrfsSubvolume {
                id,
                generation: 42,
                top_level: 5,
                rel_path: path.to_string(),
            })
            .collect();
        h.on::<BtrfsSubvolumes, _>(move |_| {
            Ok(BtrfsSubvolumesResult {
                subvolumes: subvolumes.clone(),
                hidden: 0,
                unreadable: 0,
            })
        });
        h
    }

    fn test_cfg() -> Config {
        Config::with_state_root("/data/homelab-state")
    }

    fn zfs_node(host: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: Some("/tank/docker".to_string()),
            filesystem: Filesystem::Zfs,
            roles: vec![],
            enabled: true,
            helper: true,
            lan_ip: None,
            kubernetes: false,
        }
    }

    fn btrfs_node(host: &str, docker_root: Option<&str>) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: docker_root.map(|s| s.to_string()),
            filesystem: Filesystem::Btrfs,
            roles: vec![],
            enabled: true,
            helper: true,
            lan_ip: None,
            kubernetes: false,
        }
    }

    fn unsupported_node(host: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: None,
            filesystem: Filesystem::Directory,
            roles: vec![],
            enabled: true,
            helper: true,
            lan_ip: None,
            kubernetes: false,
        }
    }

    fn inv_with(nodes: Vec<(&str, NodeEntry)>) -> Inventory {
        let mut yaml = String::from("nodes:\n");
        // Build via the public YAML loader so we exercise the same parse
        // path `hlctrl` does, rather than a private constructor.
        for (name, entry) in &nodes {
            yaml.push_str(&format!("  {name}:\n"));
            yaml.push_str(&format!("    ssh_host: {}\n", entry.ssh_host));
            yaml.push_str(&format!("    ssh_user: {}\n", entry.ssh_user));
            if let Some(root) = &entry.docker_root {
                yaml.push_str(&format!("    docker_root: {root}\n"));
            }
            yaml.push_str(&format!("    filesystem: {}\n", entry.filesystem));
            yaml.push_str(&format!("    enabled: {}\n", entry.enabled));
        }
        Inventory::from_str(&yaml).expect("test inventory must parse")
    }

    // ---- node_backend ----

    #[test]
    fn node_backend_follows_the_filesystem() {
        assert_eq!(node_backend(&zfs_node("a")), Some(Backend::Zfs));
        assert_eq!(node_backend(&btrfs_node("b", None)), Some(Backend::Btrfs));
        assert_eq!(node_backend(&unsupported_node("a")), None);
    }

    /// The report's resolver and the pre-write snapshot's resolver agree
    /// for every filesystem that serves the report: there is one answer to
    /// "which backend is this node".
    #[test]
    fn node_backend_agrees_with_backend_for_node() {
        for fs in Filesystem::ALL {
            let mut entry = unsupported_node("a");
            entry.filesystem = fs;
            if fs.supports(Capability::StorageReport) {
                assert_eq!(node_backend(&entry), backend_for_node(&entry), "{fs}");
            } else {
                assert_eq!(node_backend(&entry), None, "{fs}");
            }
        }
    }

    /// A directory node named alone is `unsupported`, naming it.
    #[tokio::test]
    async fn a_named_directory_node_is_unsupported() {
        let inv = inv_with(vec![
            ("nodeA", zfs_node("hosta")),
            ("nodeB", unsupported_node("hostb")),
        ]);
        let h = helper(&[], &[], &[]);
        let err = build_storage_report(
            Arc::new(h.clone()),
            &inv,
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some("nodeB"),
            1,
        )
        .await
        .expect_err("directory");
        assert!(
            matches!(
                &err,
                HlError::Unsupported {
                    node: Some(n),
                    capability: Capability::StorageReport,
                    ..
                } if n == "nodeB"
            ),
            "{err:?}"
        );
        assert!(h.logged().is_empty());
    }

    // ---- capability filtering: zero SSH calls, empty-set error ----

    #[tokio::test]
    async fn non_capable_node_makes_zero_ssh_calls() {
        let inv = inv_with(vec![("nodeA", unsupported_node("hosta"))]);
        let cfg = test_cfg();
        let h = helper(&[], &[], &[]);

        let result = build_storage_report(
            Arc::new(h.clone()),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await;
        assert!(result.is_err(), "all-non-capable inventory must error");
        assert!(h.logged().is_empty(), "the helper was never asked");
    }

    #[tokio::test]
    async fn all_non_capable_inventory_is_unsupported() {
        let inv = inv_with(vec![
            ("nodeA", unsupported_node("hosta")),
            ("nodeB", unsupported_node("hostb")),
        ]);
        let cfg = test_cfg();
        let runner = Arc::new(FakeHelper::new());

        let err = build_storage_report(
            runner,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect_err("must error on empty capable-node set");
        assert!(
            matches!(err, HlError::Unsupported { node: None, .. }),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn mixed_inventory_skips_non_capable_and_makes_calls_only_for_capable() {
        // One capable (zfs) node with no pools, one non-capable node.
        let inv = inv_with(vec![
            ("nodeA", zfs_node("hosta")),
            ("nodeB", unsupported_node("hostb")),
        ]);
        let cfg = test_cfg();
        let h = helper(&[], &[], &[]);

        let report = build_storage_report(
            Arc::new(h.clone()),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("must succeed: one capable node");
        assert_eq!(report.volumes.len(), 1);
        assert_eq!(report.volumes[0].node, "nodeA");
        // Exactly one op: `zfs.pools` on nodeA. nodeB never touched.
        assert_eq!(h.methods(), vec![Method::ZfsPools]);
        assert!(h.logged().iter().all(|c| c.host == "hosta"));
    }

    /// A node policy's block list reaches the report: reads are broad by
    /// default, so a block entry is the only thing that narrows an
    /// enumeration, and the report must honour it — and count it — rather
    /// than listing a dataset the operator has put out of reach.
    #[tokio::test]
    async fn a_node_block_entry_hides_a_dataset_from_the_report() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let cfg = test_cfg();
        let h = helper(
            &["tank/secret"],
            &["tank"],
            &[
                ("tank/docker", "/tank/docker"),
                ("tank/secret", "/tank/secret"),
            ],
        );

        let report = build_storage_report(
            Arc::new(h),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("must succeed");
        let rendered = serde_json::to_string(&report).expect("must serialise");
        assert!(rendered.contains("tank/docker"), "{rendered}");
        assert!(
            !rendered.contains("tank/secret"),
            "a blocked dataset must not appear: {rendered}"
        );
        match &report.volumes[0].result {
            NodeVolumesResult::Zfs { pools, .. } => assert_eq!(pools[0].masked_by_policy, 1),
            other => panic!("expected Zfs result, got {other:?}"),
        }
    }

    /// Each dataset carries its `sharenfs` value and source, read with
    /// `zfs.get`; a dataset gone between the listing and the read has none.
    #[tokio::test]
    async fn each_dataset_reports_its_sharenfs_with_its_source() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let cfg = test_cfg();
        let h = helper(
            &[],
            &["tank"],
            &[
                ("tank/docker", "/tank/docker"),
                ("tank/shared", "/tank/shared"),
            ],
        );
        let report = build_storage_report(
            Arc::new(h.clone()),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("must succeed");
        let NodeVolumesResult::Zfs { pools, .. } = &report.volumes[0].result else {
            panic!("expected Zfs result, got {:?}", report.volumes[0].result);
        };
        let share = |i: usize| {
            pools[0].datasets[i]
                .sharenfs
                .value()
                .cloned()
                .expect("sharenfs read")
        };
        assert_eq!(
            (share(0).value.as_str(), share(0).source.as_str()),
            ("off", "default")
        );
        assert_eq!(
            (share(1).value.as_str(), share(1).source.as_str()),
            ("rw=@10.0.0.0/8", "local")
        );
        assert_eq!(h.calls_of(Method::ZfsGet).len(), 2);

        h.on::<ZfsGet, _>(|_| {
            Err(hlctrl_priv::proto::HelperError::new(
                hlctrl_priv::proto::ErrorKind::NotFound,
                "gone",
            ))
        });
        let report = build_storage_report(
            Arc::new(h),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("must succeed");
        let NodeVolumesResult::Zfs { pools, .. } = &report.volumes[0].result else {
            panic!("a dataset gone since the listing must not fail the report");
        };
        // The typed error is kept; the edge renders it as the envelope.
        assert!(
            pools[0]
                .datasets
                .iter()
                .all(|d| d.sharenfs.value().is_none()
                    && matches!(d.sharenfs.error(), Some(HlError::NotFound { .. })))
        );
        let json = serde_json::to_value(&pools[0].datasets[0]).unwrap();
        assert_eq!(json["sharenfs"], serde_json::Value::Null, "{json}");
        assert_eq!(json["sharenfs_error"]["error"], "not_found", "{json}");
        assert!(
            json["sharenfs_error"]["message"]
                .as_str()
                .is_some_and(|m| m.ends_with(": gone")),
            "{json}"
        );
    }

    /// A `zfs get` that answers without a `sharenfs` entry is no failure:
    /// `sharenfs` is null and so is `sharenfs_error`.
    #[tokio::test]
    async fn an_absent_sharenfs_is_null_without_an_error() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let cfg = test_cfg();
        let h = helper(&[], &["tank"], &[("tank/docker", "/tank/docker")]);
        h.on::<ZfsGet, _>(|_| Ok(Default::default()));
        let report = build_storage_report(
            Arc::new(h),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("must succeed");
        let NodeVolumesResult::Zfs { pools, .. } = &report.volumes[0].result else {
            panic!("expected Zfs result, got {:?}", report.volumes[0].result);
        };
        let d = &pools[0].datasets[0];
        assert!(matches!(d.sharenfs, Sharenfs::Absent), "{:?}", d.sharenfs);
        let json = serde_json::to_value(d).unwrap();
        assert_eq!(json["sharenfs"], serde_json::Value::Null, "{json}");
        assert_eq!(json["sharenfs_error"], serde_json::Value::Null, "{json}");
    }

    /// A node that becomes unreachable during the `sharenfs` reads fails
    /// that node's report as `unreachable`, as a failed listing would, rather
    /// than reporting every dataset's `sharenfs` as unreadable.
    #[tokio::test]
    async fn an_unreachable_node_during_sharenfs_reads_fails_the_node_report() {
        struct DownAfterList(FakeHelper);
        #[async_trait::async_trait]
        impl crate::ssh::SshRunner for DownAfterList {
            async fn run_remote(
                &self,
                host: &str,
                user: &str,
                command: &crate::remote_cmd::RemoteCmd,
            ) -> std::result::Result<crate::ssh::SshOutput, crate::error::SshError> {
                self.0.run_remote(host, user, command).await
            }
            fn priv_client(&self, host: &str, user: &str) -> crate::priv_client::PrivClient {
                if self.0.calls_of(Method::ZfsList).is_empty() {
                    self.0.priv_client(host, user)
                } else {
                    crate::priv_client::PrivClient::new(
                        host,
                        Arc::new(crate::fs::testing::Down(host.to_string())),
                    )
                }
            }
        }
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let cfg = test_cfg();
        let h = helper(&[], &["tank"], &[("tank/docker", "/tank/docker")]);
        let report = build_storage_report(
            Arc::new(DownAfterList(h)),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("a per-node failure does not fail the run");
        match &report.volumes[0].result {
            NodeVolumesResult::Error { message } => {
                assert!(message.contains("unreachable"), "{message}");
            }
            other => panic!("expected the node's report to fail, got {other:?}"),
        }
    }

    /// A `sharenfs` read that fails for another reason than the dataset being
    /// gone leaves that dataset's `sharenfs` unavailable, with the structured
    /// reason in `sharenfs_error`; the listing stands.
    #[tokio::test]
    async fn a_failed_sharenfs_read_does_not_fail_the_listing() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let cfg = test_cfg();
        let h = helper(
            &[],
            &["tank"],
            &[
                ("tank/docker", "/tank/docker"),
                ("tank/shared", "/tank/shared"),
            ],
        );
        h.on::<ZfsGet, _>(|p| {
            if p.dataset.to_string().ends_with("/shared") {
                return Err(hlctrl_priv::proto::HelperError::new(
                    hlctrl_priv::proto::ErrorKind::Internal,
                    "zfs get failed",
                ));
            }
            Ok(p.props
                .iter()
                .map(|k| {
                    (
                        k.to_string(),
                        PropValue {
                            value: "off".into(),
                            source: "default".into(),
                        },
                    )
                })
                .collect())
        });
        let report = build_storage_report(
            Arc::new(h),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("must succeed");
        let NodeVolumesResult::Zfs { pools, .. } = &report.volumes[0].result else {
            panic!("a failed sharenfs read must not fail the report");
        };
        assert_eq!(pools[0].datasets.len(), 2);
        assert_eq!(
            pools[0].datasets[0]
                .sharenfs
                .value()
                .map(|s| s.value.as_str()),
            Some("off")
        );
        assert!(pools[0].datasets[0].sharenfs.error().is_none());
        assert!(pools[0].datasets[1].sharenfs.value().is_none());
        assert!(pools[0].datasets[1].sharenfs.error().is_some());
        let json = serde_json::to_value(&pools[0].datasets[1]).unwrap();
        let err = &json["sharenfs_error"];
        assert!(
            err["error"].as_str().is_some_and(|c| c != "not_found"),
            "{err}"
        );
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|m| m.contains("zfs get failed")),
            "{err}"
        );
    }

    // ---- mixed ZFS/btrfs rendering ----

    #[tokio::test]
    async fn mixed_zfs_and_btrfs_inventory_renders_both() {
        let inv = inv_with(vec![
            ("box4", zfs_node("box4-host")),
            ("desk", btrfs_node("desk-host", Some("/mnt/data"))),
        ]);
        let cfg = test_cfg();

        // box4 (zfs): 1 pool, then zfs.list for that pool.
        let h = helper(&[], &["tank"], &[("tank/docker", "/tank/docker")]);

        // desk (btrfs): btrfs.filesystems, then btrfs.usage and
        // btrfs.subvolumes for the configured docker_root.
        let desk = btrfs_helper(vec![filesystem(Some(1), &[1])], &["docker"]);
        let runner = Hosts::per_host(&h, &[("desk-host", &desk)], &[]);

        let report = build_storage_report(
            runner,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("mixed fleet must succeed");
        assert_eq!(report.volumes.len(), 2);

        let box4 = report
            .volumes
            .iter()
            .find(|v| v.node == "box4")
            .expect("box4 present");
        match &box4.result {
            NodeVolumesResult::Zfs {
                pools,
                hidden_pools,
            } => {
                assert_eq!(pools.len(), 1);
                assert_eq!(pools[0].name, "tank");
                assert_eq!(pools[0].datasets.len(), 1);
                assert_eq!(pools[0].datasets[0].name, "tank/docker");
                // Nothing is guard-blocked in this fixture, so both counts
                // must be zero rather than merely absent.
                assert_eq!(*hidden_pools, 0);
                assert_eq!(pools[0].masked_by_policy, 0);
            }
            other => panic!("expected Zfs result, got {other:?}"),
        }

        let desk = report
            .volumes
            .iter()
            .find(|v| v.node == "desk")
            .expect("desk present");
        match &desk.result {
            NodeVolumesResult::Btrfs { filesystems, mount } => {
                assert_eq!(filesystems.len(), 1);
                assert_eq!(filesystems[0].uuid, "1a2b3c4d-5678-90ab-cdef-1234567890ab");
                let mount = mount.as_ref().expect("docker_root configured");
                assert_eq!(mount.mount, "/mnt/data");
                assert_eq!(mount.used, Some(5368709120));
                assert_eq!(mount.subvolumes.len(), 1);
                assert_eq!(mount.subvolumes[0].path, "docker");
                // Never faked as 0 — btrfs cannot report this without qgroups.
                assert_eq!(mount.subvolumes[0].used, None);
                assert_eq!(mount.subvolumes[0].avail, None);
            }
            other => panic!("expected Btrfs result, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn btrfs_node_without_docker_root_skips_mount_report() {
        let inv = inv_with(vec![("desk", btrfs_node("desk-host", None))]);
        let cfg = test_cfg();
        let h = btrfs_helper(vec![filesystem(Some(1), &[1])], &[]);

        let report = build_storage_report(
            Arc::new(h.clone()),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("must succeed");
        match &report.volumes[0].result {
            NodeVolumesResult::Btrfs { filesystems, mount } => {
                assert_eq!(filesystems.len(), 1);
                assert!(mount.is_none(), "no docker_root, no mount report");
            }
            other => panic!("expected Btrfs result, got {other:?}"),
        }
        // Only the filesystems were read — no usage or subvolume reads.
        assert_eq!(h.methods(), vec![Method::BtrfsFilesystems]);
    }

    /// `device_size_total` must not be a bare sum over a device list shorter
    /// than the filesystem declares: that reports 5 GiB used on 0 bytes of
    /// devices — a fabricated fact, on the MCP wire. It must serialise
    /// `null`, not `0`.
    #[tokio::test]
    async fn btrfs_an_incomplete_device_list_makes_device_size_total_null_not_zero() {
        let inv = inv_with(vec![("desk", btrfs_node("desk-host", None))]);
        let cfg = test_cfg();
        // `Total devices 2` and a real `FS bytes used`, with no device rows.
        let h = btrfs_helper(vec![filesystem(Some(2), &[])], &[]);

        let report = build_storage_report(
            Arc::new(h),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("must succeed");
        match &report.volumes[0].result {
            NodeVolumesResult::Btrfs { filesystems, .. } => {
                assert_eq!(filesystems.len(), 1, "the filesystem must not be dropped");
                assert_eq!(
                    filesystems[0].device_size_total, None,
                    "an unknown device total must be None, never 0"
                );
                assert_eq!(filesystems[0].fs_bytes_used, Some(5368709120));
            }
            other => panic!("expected Btrfs result, got {other:?}"),
        }

        let rendered = serde_json::to_value(&report).expect("must serialise");
        let fs = &rendered["volumes"][0]["filesystems"][0];
        assert!(
            fs["device_size_total"].is_null(),
            "device_size_total must be null on the wire: {fs}"
        );
    }

    /// The complementary case, so `null` above means something: a readable
    /// device list still reports its real total.
    #[tokio::test]
    async fn btrfs_a_complete_device_list_reports_the_real_device_size_total() {
        let inv = inv_with(vec![("desk", btrfs_node("desk-host", None))]);
        let cfg = test_cfg();
        let h = btrfs_helper(vec![filesystem(Some(2), &[1, 2])], &[]);

        let report = build_storage_report(
            Arc::new(h),
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("must succeed");
        match &report.volumes[0].result {
            NodeVolumesResult::Btrfs { filesystems, .. } => {
                assert_eq!(filesystems[0].device_size_total, Some(21474836480));
            }
            other => panic!("expected Btrfs result, got {other:?}"),
        }
    }

    // ---- unreachable node: per-node error, run doesn't fail ----

    #[tokio::test]
    async fn unreachable_node_yields_error_entry_without_failing_run() {
        let inv = inv_with(vec![
            ("good", zfs_node("good-host")),
            ("bad", zfs_node("bad-host")),
        ]);
        let cfg = test_cfg();

        // "good" answers (a pool with no datasets); "bad" is down, so even
        // its policy cannot be read.
        let h = helper(&[], &["tank"], &[]);
        let runner = Hosts::with_down(&h, &["bad-host"]);

        let report = build_storage_report(
            runner,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            None,
            1,
        )
        .await
        .expect("one good node must keep the run succeeding");
        assert_eq!(report.volumes.len(), 2);

        let good = report.volumes.iter().find(|v| v.node == "good").unwrap();
        assert!(matches!(good.result, NodeVolumesResult::Zfs { .. }));

        let bad = report.volumes.iter().find(|v| v.node == "bad").unwrap();
        match &bad.result {
            NodeVolumesResult::Error { message } => {
                assert!(
                    message.to_lowercase().contains("unreachable")
                        || message.to_lowercase().contains("connection"),
                    "expected an unreachable/connection error, got: {message}"
                );
            }
            other => panic!("expected Error result for bad node, got {other:?}"),
        }
    }

    // ---- --node targeting ----

    #[tokio::test]
    async fn unknown_node_flag_is_unknown_node_error() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let cfg = test_cfg();
        let runner = Arc::new(FakeHelper::new());

        let err = build_storage_report(
            runner,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            Some("nope"),
            1,
        )
        .await
        .expect_err("unknown --node must error");
        assert!(matches!(err, HlError::UnknownNode { .. }), "got {err:?}");
    }

    #[tokio::test]
    async fn single_non_capable_node_flag_is_unsupported() {
        let inv = inv_with(vec![("nodeA", unsupported_node("hosta"))]);
        let cfg = test_cfg();
        let runner = Arc::new(FakeHelper::new());

        let err = build_storage_report(
            runner,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            Some("nodeA"),
            1,
        )
        .await
        .expect_err("non-capable --node target must error");
        assert!(
            matches!(err, HlError::Unsupported { node: Some(_), .. }),
            "got {err:?}"
        );
    }

    // ── narrow_to_pool ──────────────────────────────────────────────────

    fn pool_report(name: &str) -> ZfsPoolReport {
        ZfsPoolReport {
            name: name.into(),
            size: 100,
            alloc: 25,
            free: 75,
            capacity: Some(25),
            health: "ONLINE".into(),
            datasets: Vec::new(),
            masked_by_policy: 0,
            truncated: false,
        }
    }

    fn zfs_volume(pools: &[&str], hidden_pools: usize) -> NodeVolumes {
        NodeVolumes {
            node: "nodeA".into(),
            backend: Backend::Zfs,
            result: NodeVolumesResult::Zfs {
                pools: pools.iter().map(|p| pool_report(p)).collect(),
                hidden_pools,
            },
        }
    }

    #[test]
    fn narrow_to_pool_keeps_only_the_named_pool_and_the_hidden_count() {
        let mut v = zfs_volume(&["tank", "fast", "cold"], 2);
        narrow_to_pool(&mut v, "fast").expect("fast is listed");
        let NodeVolumesResult::Zfs {
            pools,
            hidden_pools,
        } = &v.result
        else {
            panic!("still a zfs report: {v:?}");
        };
        let names: Vec<&str> = pools.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["fast"]);
        assert_eq!(*hidden_pools, 2);
    }

    #[test]
    fn narrow_to_pool_absent_pool_is_not_found() {
        let mut v = zfs_volume(&["tank"], 0);
        let err = narrow_to_pool(&mut v, "fast").expect_err("fast is not listed");
        match err {
            HlError::NotFound { message, .. } => {
                assert_eq!(message, r#"node "nodeA" has no pool named "fast""#)
            }
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[test]
    fn narrow_to_pool_on_a_node_with_no_pools_is_not_found() {
        let mut v = zfs_volume(&[], 0);
        let err = narrow_to_pool(&mut v, "tank").expect_err("nothing listed");
        assert!(matches!(err, HlError::NotFound { .. }), "got {err:?}");
    }

    #[test]
    fn narrow_to_pool_rejects_a_wildcard() {
        for pool in ["t*", "tan?", "[t]ank"] {
            let mut v = zfs_volume(&["tank"], 0);
            let err = narrow_to_pool(&mut v, pool).expect_err("wildcard");
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{pool}: {err:?}"
            );
            let NodeVolumesResult::Zfs { pools, .. } = &v.result else {
                panic!("unchanged");
            };
            assert_eq!(pools.len(), 1, "{pool}: the report is left as it was");
        }
    }

    #[test]
    fn narrow_to_pool_on_btrfs_is_invalid_input() {
        let mut v = NodeVolumes {
            node: "nodeB".into(),
            backend: Backend::Btrfs,
            result: NodeVolumesResult::Btrfs {
                filesystems: Vec::new(),
                mount: None,
            },
        };
        let err = narrow_to_pool(&mut v, "tank").expect_err("btrfs has no pool");
        match err {
            HlError::InvalidInput { message } => assert!(
                message.starts_with(r#"node "nodeB" is btrfs-backed"#),
                "{message}"
            ),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn narrow_to_pool_leaves_a_node_error_untouched() {
        let mut v = NodeVolumes {
            node: "nodeA".into(),
            backend: Backend::Zfs,
            result: NodeVolumesResult::Error {
                message: "unreachable".into(),
            },
        };
        narrow_to_pool(&mut v, "tank").expect("nothing to narrow");
        assert!(matches!(
            &v.result,
            NodeVolumesResult::Error { message } if message == "unreachable"
        ));
    }

    // ── recursive listing, parent, child_count, truncation ─────────────────

    /// Rows of the fake pool: two top-level datasets, one holding a tree.
    fn tree() -> FakeHelper {
        helper(
            &[],
            &["tank"],
            &[
                ("tank", "/tank"),
                ("tank/docker", "/tank/docker"),
                ("tank/docker/web", "/tank/docker/web"),
                ("tank/docker/web/data", "/tank/docker/web/data"),
                ("tank/docker/db", "/tank/docker/db"),
                ("tank/vms", "/tank/vms"),
            ],
        )
    }

    async fn list(h: FakeHelper, scope: &ListScope) -> Vec<ZfsPoolReport> {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let report = build_storage_report_scoped(
            Arc::new(h),
            &inv,
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            None,
            scope,
        )
        .await
        .expect("must succeed");
        match report.volumes.into_iter().next().unwrap().result {
            NodeVolumesResult::Zfs { pools, .. } => pools,
            other => panic!("expected Zfs result, got {other:?}"),
        }
    }

    fn names(pool: &ZfsPoolReport) -> Vec<&str> {
        pool.datasets.iter().map(|d| d.name.as_str()).collect()
    }

    /// A depth-1 listing shows two datasets and says, per row, that more lie
    /// below: the count cannot be mistaken for the pool's size.
    #[tokio::test]
    async fn a_depth_one_listing_carries_child_counts_for_what_it_did_not_show() {
        let pools = list(tree(), &ListScope::from_depth(1)).await;
        assert_eq!(names(&pools[0]), ["tank/docker", "tank/vms"]);
        let counts: Vec<usize> = pools[0].datasets.iter().map(|d| d.child_count).collect();
        assert_eq!(counts, [3, 0]);
        assert!(!pools[0].truncated);
    }

    #[tokio::test]
    async fn recursive_lists_the_whole_subtree() {
        let scope = ListScope::new(None, true, None, None).unwrap();
        let pools = list(tree(), &scope).await;
        assert_eq!(pools[0].datasets.len(), 5);
        let web = pools[0]
            .datasets
            .iter()
            .find(|d| d.name == "tank/docker/web")
            .unwrap();
        assert_eq!(web.child_count, 1);
    }

    /// A `parent` lists itself and its descendants, depth counting from it,
    /// and asks the helper for that dataset only.
    #[tokio::test]
    async fn a_parent_lists_itself_and_its_descendants_from_there() {
        let h = tree();
        let scope = ListScope::new(Some(1), false, Some("tank/docker"), Some("tank")).unwrap();
        let pools = list(h.clone(), &scope).await;
        assert_eq!(
            names(&pools[0]),
            ["tank/docker", "tank/docker/web", "tank/docker/db"]
        );
        assert_eq!(pools[0].datasets[0].child_count, 3);
        assert_eq!(h.calls_of(Method::ZfsList)[0].params["root"], "tank/docker");
    }

    #[tokio::test]
    async fn an_unknown_parent_is_a_node_error_not_an_empty_listing() {
        let h = tree();
        h.on::<ZfsList, _>(|_| {
            Ok(ZfsListResult {
                rows: Vec::new(),
                hidden: 0,
            })
        });
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let scope = ListScope::new(None, true, Some("tank/gone"), None).unwrap();
        let report = build_storage_report_scoped(
            Arc::new(h),
            &inv,
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            None,
            &scope,
        )
        .await
        .unwrap();
        assert!(matches!(
            &report.volumes[0].result,
            NodeVolumesResult::Error { message } if message.contains("tank/gone")
        ));
    }

    /// A descendant the node policy masks is neither counted nor named; the
    /// pool says how many it masked.
    #[tokio::test]
    async fn child_count_leaves_out_policy_masked_descendants() {
        let h = helper(
            &["tank/docker/secret"],
            &["tank"],
            &[
                ("tank/docker", "/tank/docker"),
                ("tank/docker/web", "/tank/docker/web"),
                ("tank/docker/secret", "/tank/docker/secret"),
            ],
        );
        let pools = list(h, &ListScope::from_depth(1)).await;
        assert_eq!(names(&pools[0]), ["tank/docker"]);
        assert_eq!(pools[0].datasets[0].child_count, 1);
        assert_eq!(pools[0].masked_by_policy, 1);
        let rendered = serde_json::to_string(&pools[0]).unwrap();
        assert!(!rendered.contains("secret"), "{rendered}");
        assert!(rendered.contains("masked_by_policy"), "{rendered}");
        assert!(!rendered.contains("hidden_datasets"), "{rendered}");
    }

    #[tokio::test]
    async fn a_listing_past_the_row_cap_is_truncated_and_says_so() {
        let scope = ListScope::new(None, true, None, None)
            .unwrap()
            .with_max_rows(2);
        let pools = list(tree(), &scope).await;
        assert_eq!(pools[0].datasets.len(), 2);
        assert!(pools[0].truncated);
        let at_cap = ListScope::new(None, true, None, None)
            .unwrap()
            .with_max_rows(5);
        assert!(!list(tree(), &at_cap).await[0].truncated);
    }

    #[test]
    fn list_scope_refuses_conflicts_and_bad_parents() {
        let invalid = |r: Result<ListScope>| matches!(r, Err(HlError::InvalidInput { .. }));
        assert!(invalid(ListScope::new(Some(1), true, None, None)));
        assert!(invalid(ListScope::new(None, false, Some("tank/a*"), None)));
        assert!(invalid(ListScope::new(None, false, Some("/tank"), None)));
        assert!(invalid(ListScope::new(
            None,
            false,
            Some("tank/a"),
            Some("other")
        )));
        let ok = ListScope::new(Some(3), false, Some("tank/a"), Some("tank")).unwrap();
        assert_eq!((ok.depth(), ok.recursive()), (3, false));
        assert_eq!(ListScope::new(None, false, None, None).unwrap().depth(), 1);
    }

    #[test]
    fn descendant_counts_count_every_ancestor() {
        let c = descendant_counts(["a", "a/b", "a/b/c", "a/d"].into_iter());
        assert_eq!(c.get("a"), Some(&3));
        assert_eq!(c.get("a/b"), Some(&1));
        assert_eq!(c.get("a/b/c"), None);
    }
}
