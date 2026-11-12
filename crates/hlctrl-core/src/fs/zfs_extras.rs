//! ZFS-specific enumeration and property reads.
//!
//! This module implements [`crate::fs::traits::ZfsExtras`] for
//! [`ZfsManager`] — the surface `FsBase::as_zfs()` narrows to. Every method is
//! a **read**, and each is one node-helper op (§11.6 of
//! `docs/decisions/node-privileged-helper.md`): `zfs.pools`, `zfs.list`,
//! `zfs.snapshots`, `zfs.get`, `zfs.holds` and `zfs.resolve_path`. The helper
//! runs `zfs`/`zpool` with `-p` and parses the output; numbers arrive as
//! integers, never as humanised sizes.
//!
//! A helper failure keeps its class: it is wrapped with
//! [`FsError::zfs_call`], so a powered-off node is still `unreachable`, a
//! missing dataset `not_found`, a policy refusal `denied`.
//!
//! ## The path guard
//!
//! The helper applies the node's policy to every row it returns and reports
//! how many it hid. The manager's guard is the same policy's
//! ([`crate::node_policy::NodePolicy::guard`]) and is applied again here, so a
//! row is shown only when both admit it, and `hidden` counts both.
//! Enumerations ([`ZfsExtras::list_pools`], [`ZfsExtras::list_datasets`],
//! [`ZfsExtras::list_snapshots`]) hide a denied entry and count it
//! ([`Operation::Enumerate`] semantics — see `fs::guard`). The single-target
//! reads ([`ZfsExtras::get_properties`], [`ZfsExtras::list_holds`],
//! [`ZfsExtras::resolve_volume_for_path`]) evaluate [`Operation::Read`] and
//! propagate a denial as `Err`: the caller named a specific object, so
//! silently returning nothing would be a lie.
//!
//! [`Operation::Enumerate`]: crate::fs::guard::Operation::Enumerate
//! [`Operation::Read`]: crate::fs::guard::Operation::Read

use std::collections::HashMap;

use async_trait::async_trait;

use hlctrl_priv::proto::ops::NoParams;
use hlctrl_priv::proto::types::NameError;
use hlctrl_priv::proto::zfs_ops::{
    Dataset, DatasetRow, HOLDS_MAX, ListDepth, ListView, PropName, PropValue, SnapshotName,
    ZfsDepthN, ZfsGet, ZfsGetParams, ZfsHolds, ZfsHoldsParams, ZfsList, ZfsListParams, ZfsPools,
    ZfsResolvePath, ZfsResolvePathParams, ZfsSnapshots, ZfsSnapshotsParams,
};

use crate::error::HlError;
use crate::fs::error::FsError;
use crate::fs::guard::{Operation, Target};
use crate::fs::path::{DatasetName, NormPath};
use crate::fs::traits::ZfsExtras;
use crate::fs::zfs::ZfsManager;

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// A dataset's `mountpoint` property.
///
/// `zfs list`/`zfs get` render an unmounted-by-design dataset's mountpoint as
/// the literal string `none` or `legacy`, and a volume's as `-`; none of the
/// three is a path — so this is a closed enum rather than an `Option<String>`
/// that could be mistaken for "not read" versus "not applicable".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mountpoint {
    /// An absolute path, e.g. `/tank/services/media`.
    Path(String),
    /// `mountpoint=none`: the dataset is deliberately never mounted.
    None,
    /// `mountpoint=legacy`: mounted by the traditional `/etc/fstab` path
    /// rather than by ZFS automount.
    Legacy,
    /// `mountpoint=-`: the property does not apply. A zvol reports this.
    ///
    /// Distinct from [`Mountpoint::None`], which is a filesystem that *has*
    /// the property and has it set to "never mount me".
    NotApplicable,
}

impl Mountpoint {
    /// Read the column as ZFS prints it; `-` (or no column, a volume's) is
    /// [`Mountpoint::NotApplicable`], never a relative path.
    pub fn parse(value: Option<&str>) -> Self {
        match value {
            Some("none") => Mountpoint::None,
            Some("legacy") => Mountpoint::Legacy,
            Some("-") | None => Mountpoint::NotApplicable,
            Some(other) => Mountpoint::Path(other.to_string()),
        }
    }
}

/// One pool, as `zfs.pools` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolInfo {
    pub name: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    /// Percentage, 0-100.
    pub capacity: Option<u64>,
    pub health: String,
    /// Percentage, 0-100. `None` on pool states where fragmentation is not
    /// tracked.
    pub fragmentation: Option<u64>,
}

/// One filesystem, as `zfs.list`'s `report` view reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetInfo {
    pub name: String,
    pub used: u64,
    /// `None` when not applicable — never `0`.
    pub avail: Option<u64>,
    pub refer: u64,
    /// `None` when not applicable — never `0`.
    pub usedsnap: Option<u64>,
    pub mountpoint: Mountpoint,
    pub mounted: bool,
}

/// One snapshot, as `zfs.snapshots` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// `dataset@name`.
    pub name: String,
    /// Epoch seconds.
    pub creation: u64,
    /// The transaction group the snapshot was taken in: the creation order.
    pub createtxg: u64,
    /// How many user holds the snapshot carries.
    pub userrefs: u64,
}

/// One user hold on a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldInfo {
    pub tag: String,
    /// As `zfs holds` printed it.
    pub timestamp: String,
}

// ---------------------------------------------------------------------------
// Enumeration result wrappers
// ---------------------------------------------------------------------------
//
// `Operation::Enumerate` semantics are "hide the denied entry and **count**
// it" (`docs/operation-safety-architecture.md` §7). These wrappers are the ZFS
// counterparts of [`crate::fs::btrfs_extras::SubvolumeList`] — deliberately
// the same `{ entries, hidden }` shape — so every backend reports a hidden
// count the same way and `report.rs` can surface them uniformly.
//
// `hidden` is a count and nothing else: naming what was hidden would leak
// exactly the thing the rule hides.

/// The result of a pool enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PoolList {
    pub entries: Vec<PoolInfo>,
    /// How many pools the policy hid from this listing. Never the identities.
    pub hidden: usize,
}

/// The result of a filesystem enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DatasetList {
    pub entries: Vec<DatasetInfo>,
    /// How many datasets the policy hid from this listing.
    pub hidden: usize,
}

/// The result of a snapshot enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotList {
    pub entries: Vec<SnapshotInfo>,
    /// How many snapshots the policy hid from this listing — a snapshot is
    /// hidden when its *owning dataset* is denied.
    pub hidden: usize,
}

/// The result of resolving a path to its owning dataset.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VolumeResolution {
    /// The owning dataset's name, or `None` when the path is not on a ZFS
    /// filesystem.
    pub volume: Option<String>,
    /// Always `0`: the helper resolves the path by its device, so no listing
    /// is read and nothing is hidden from one. A dataset the policy denies is
    /// an error, never a quiet `None`.
    pub hidden: usize,
    /// The owning dataset's mountpoint, when the helper reported one.
    pub mountpoint: Option<String>,
    /// Set when the path is inside the dataset's `.zfs/snapshot/<s>`: the
    /// snapshot `<dataset>@<s>` it reads from.
    pub snapshot: Option<String>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A caller-supplied name the helper would refuse, refused here first.
fn invalid(e: NameError) -> FsError {
    FsError::Denied(e.to_string())
}

/// `name` as the helper takes a dataset.
fn dataset(name: &str) -> Result<Dataset, FsError> {
    Dataset::parse(name).map_err(invalid)
}

/// A count from the helper, as this module reports counts.
fn count(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// A row column the view promises.
fn column(row: &DatasetRow, field: &str, value: Option<u64>) -> Result<u64, FsError> {
    value
        .ok_or_else(|| FsError::Parse(format!("zfs.list row {:?} has no {field} column", row.name)))
}

// ---------------------------------------------------------------------------
// ZfsExtras for ZfsManager
// ---------------------------------------------------------------------------

/// The ZFS enumeration surface, and what [`FsBase::as_zfs`] narrows to.
///
/// [`FsBase::as_zfs`]: crate::fs::traits::FsBase::as_zfs
#[async_trait]
impl ZfsExtras for ZfsManager {
    /// `zfs.pools`. No pools is an empty [`PoolList`], not an error.
    async fn list_pools(&self) -> Result<PoolList, FsError> {
        list_pools_with(&self.client(), self.guard()).await
    }

    /// `zfs.list` of `root`'s filesystems to `depth`, `report` view. A depth
    /// past the helper's 16 lists the whole tree. A missing `root` is an
    /// empty list.
    async fn list_datasets(&self, root: &str, depth: u32) -> Result<DatasetList, FsError> {
        let params = ZfsListParams {
            root: dataset(root)?,
            depth: match ZfsDepthN::parse(depth) {
                Ok(n) => ListDepth::Exact(n),
                Err(_) => ListDepth::Recursive,
            },
            view: ListView::Report,
        };
        let r = match self.client().call::<ZfsList>(&params).await {
            Ok(r) => r,
            Err(HlError::NotFound { .. }) => return Ok(DatasetList::default()),
            Err(e) => {
                return Err(FsError::zfs_call(
                    format!("Failed to list datasets under {root}"),
                    e,
                ));
            }
        };
        let mut filter = self.guard().enumeration();
        let mut datasets = Vec::new();
        for row in r.rows {
            // `report` lists volumes too; only a filesystem is a dataset
            // here.
            if row.kind == Some(hlctrl_priv::proto::zfs_ops::DatasetType::Volume) {
                continue;
            }
            let name = DatasetName::parse(&row.name).map_err(|e| {
                FsError::Parse(format!(
                    "unparseable dataset name {:?} from zfs.list: {e}",
                    row.name
                ))
            })?;
            if !filter.admit(Target::Dataset(&name)) {
                continue;
            }
            datasets.push(DatasetInfo {
                used: column(&row, "used", row.used)?,
                avail: row.avail,
                refer: column(&row, "refer", row.refer)?,
                usedsnap: row.usedsnap,
                mountpoint: Mountpoint::parse(row.mountpoint.as_deref()),
                mounted: row.mounted.unwrap_or(false),
                name: row.name,
            });
        }
        Ok(DatasetList {
            entries: datasets,
            hidden: count(r.hidden) + filter.hidden(),
        })
    }

    /// `zfs.snapshots` of `dataset` itself, in creation order. A missing
    /// dataset is an empty list.
    async fn list_snapshots(&self, dataset_name: &str) -> Result<SnapshotList, FsError> {
        let params = ZfsSnapshotsParams {
            root: dataset(dataset_name)?,
            recursive: false,
            prefix: None,
        };
        let r = match self.client().call::<ZfsSnapshots>(&params).await {
            Ok(r) => r,
            Err(HlError::NotFound { .. }) => return Ok(SnapshotList::default()),
            Err(e) => {
                return Err(FsError::zfs_call(
                    format!("Failed to list snapshots for {dataset_name}"),
                    e,
                ));
            }
        };
        let mut filter = self.guard().enumeration();
        let mut snapshots = Vec::new();
        for s in r.snapshots {
            if !filter.admit(Target::Dataset(s.name.dataset())) {
                continue;
            }
            snapshots.push(SnapshotInfo {
                name: s.name.to_string(),
                creation: s.creation,
                createtxg: s.createtxg,
                userrefs: s.userrefs,
            });
        }
        Ok(SnapshotList {
            entries: snapshots,
            hidden: count(r.hidden) + filter.hidden(),
        })
    }

    /// `zfs.get` of `keys` on the dataset `target`. A snapshot or an empty
    /// `keys` (which asked for every property) is refused: the helper reads
    /// named, allow-listed properties of datasets only.
    async fn get_properties(
        &self,
        target: &str,
        keys: &[&str],
    ) -> Result<HashMap<String, PropValue>, FsError> {
        if target.contains('@') {
            return Err(FsError::NotSupported(format!(
                "properties of the snapshot {target}: the node helper reads dataset properties \
                 only"
            )));
        }
        if keys.is_empty() {
            return Err(FsError::NotSupported(format!(
                "every property of {target}: the node helper reads named properties only"
            )));
        }
        let ds = dataset(target)?;
        let props = keys
            .iter()
            .map(|k| PropName::parse(k).map_err(invalid))
            .collect::<Result<Vec<_>, _>>()?;
        self.guard()
            .permits(Target::Dataset(ds.name()), Operation::Read)?;
        let r = self
            .client()
            .call::<ZfsGet>(&ZfsGetParams { dataset: ds, props })
            .await
            .map_err(|e| FsError::zfs_call(format!("Failed to get properties for {target}"), e))?;
        Ok(r.into_iter().collect())
    }

    /// `zfs.holds` of one snapshot. A missing snapshot is `not_found`; an
    /// existing one with no holds is `Ok(vec![])`.
    async fn list_holds(&self, snapshot: &str) -> Result<Vec<HoldInfo>, FsError> {
        let snap = SnapshotName::parse(snapshot).map_err(invalid)?;
        self.guard()
            .permits(Target::Dataset(snap.dataset()), Operation::Read)?;
        let rows = self
            .client()
            .call::<ZfsHolds>(&ZfsHoldsParams {
                snapshots: vec![snap],
            })
            .await
            .map_err(|e| FsError::zfs_call(format!("Failed to list holds for {snapshot}"), e))?;
        Ok(rows
            .into_iter()
            .map(|h| HoldInfo {
                tag: h.tag,
                timestamp: h.timestamp,
            })
            .collect())
    }

    /// `zfs.holds` of many snapshots, [`HOLDS_MAX`] per call.
    async fn list_holds_many(
        &self,
        snapshots: &[String],
    ) -> Result<HashMap<String, Vec<HoldInfo>>, FsError> {
        let mut names = Vec::with_capacity(snapshots.len());
        for s in snapshots {
            let snap = SnapshotName::parse(s).map_err(invalid)?;
            self.guard()
                .permits(Target::Dataset(snap.dataset()), Operation::Read)?;
            names.push(snap);
        }
        let mut held: HashMap<String, Vec<HoldInfo>> = HashMap::new();
        for chunk in names.chunks(HOLDS_MAX) {
            let rows = self
                .client()
                .call::<ZfsHolds>(&ZfsHoldsParams {
                    snapshots: chunk.to_vec(),
                })
                .await
                .map_err(|e| FsError::zfs_call("Failed to list snapshot holds", e))?;
            for h in rows {
                held.entry(h.snapshot.to_string())
                    .or_default()
                    .push(HoldInfo {
                        tag: h.tag,
                        timestamp: h.timestamp,
                    });
            }
        }
        Ok(held)
    }

    /// `zfs.resolve_path`: the dataset whose filesystem `path` is on, found
    /// by the path's device in the node's mount table. `path` must lie
    /// beneath one of the node's roots.
    ///
    /// A dataset the guard denies is [`FsError::Denied`], naming only the
    /// queried path: answering `None`, or an ancestor, would hand the caller
    /// a dataset that does not hold that path's data.
    async fn resolve_volume_for_path(&self, path: &str) -> Result<VolumeResolution, FsError> {
        let norm = NormPath::parse(path)?;
        let client = self.client();
        let context = format!("Failed to resolve the dataset of {norm}");
        let policy = client
            .policy()
            .await
            .map_err(|e| FsError::zfs_call(&context, e))?;
        let path_ref = policy
            .path_ref_for_read(&norm)
            .map_err(|e| FsError::zfs_call(&context, e))?;
        let r = client
            .call::<ZfsResolvePath>(&ZfsResolvePathParams {
                path: path_ref,
                role: self.role(),
            })
            .await
            .map_err(|e| FsError::zfs_call(&context, e))?;
        let Some(ds) = r.dataset else {
            return Ok(VolumeResolution::default());
        };
        if !self
            .guard()
            .evaluate(Target::Dataset(ds.name()), Operation::Read)
            .is_allowed()
        {
            return Err(FsError::Denied(format!(
                "the dataset whose mountpoint owns {norm} is not reachable under this node's \
                 filesystem rules"
            )));
        }
        Ok(VolumeResolution {
            volume: Some(ds.to_string()),
            hidden: 0,
            mountpoint: r.mountpoint,
            snapshot: r.snapshot.map(|s| s.to_string()),
        })
    }
}

/// `zfs.pools`, filtered through `guard`: what [`ZfsManager`]'s
/// `list_pools` answers, without a manager (a pool lookup knows no caller,
/// and `zfs.pools` carries no role).
pub(crate) async fn list_pools_with(
    client: &crate::priv_client::PrivClient,
    guard: &crate::fs::guard::PathGuard,
) -> Result<PoolList, FsError> {
    let r = client
        .call::<ZfsPools>(&NoParams {})
        .await
        .map_err(|e| FsError::zfs_call("Failed to list zpools", e))?;
    let mut filter = guard.enumeration();
    let mut pools = Vec::new();
    for p in r.pools {
        let name = DatasetName::parse(&p.name).map_err(|e| {
            FsError::Parse(format!(
                "unparseable pool name {:?} from zfs.pools: {e}",
                p.name
            ))
        })?;
        if !filter.admit(Target::Dataset(&name)) {
            continue;
        }
        pools.push(PoolInfo {
            name: p.name,
            size: p.size,
            alloc: p.alloc,
            free: p.free,
            capacity: Some(p.capacity),
            health: p.health,
            fragmentation: p.fragmentation,
        });
    }
    Ok(PoolList {
        entries: pools,
        hidden: count(r.hidden) + filter.hidden(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::zfs_ops::{
        HoldRow, Pool, PoolsResult, PropValue, SnapshotRow, ZfsListResult, ZfsResolvePathResult,
        ZfsSnapshotsResult,
    };
    use hlctrl_priv::proto::{ErrorKind, HelperError};

    use super::*;
    use crate::fs::testing::Hosts;
    use crate::priv_client::testing::{FakeHelper, policy};
    use crate::ssh::SshRunner;

    /// A helper whose policy roots `/tank` and blocks `blocked` datasets.
    fn helper(blocked: &[&str]) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("data", "/tank", false)],
            FsSection {
                allow_paths: vec!["/tank/**".into()],
                allow_datasets: vec!["tank".into(), "other".into()],
                block_datasets: blocked.iter().map(ToString::to_string).collect(),
                ..Default::default()
            },
        ));
        h
    }

    /// A manager guarded by the helper's own policy, as `zfs_manager_for`
    /// builds it.
    async fn mgr(runner: Arc<dyn SshRunner>) -> ZfsManager {
        let guard = runner
            .priv_client("host", "deploy")
            .policy()
            .await
            .unwrap()
            .guard()
            .clone();
        ZfsManager::new(runner, "host", "deploy", crate::caller::CallerRole::Admin)
            .with_guard(guard)
    }

    fn pool(name: &str) -> Pool {
        Pool {
            name: name.into(),
            size: 100,
            alloc: 40,
            free: 60,
            capacity: 40,
            health: "ONLINE".into(),
            fragmentation: None,
        }
    }

    fn row(name: &str, mountpoint: &str) -> DatasetRow {
        DatasetRow {
            name: name.into(),
            used: Some(10),
            avail: Some(20),
            refer: Some(5),
            usedsnap: None,
            mountpoint: Some(mountpoint.into()),
            mounted: Some(true),
            ..DatasetRow::default()
        }
    }

    fn not_found() -> HelperError {
        HelperError::new(ErrorKind::NotFound, "dataset tank/x does not exist")
    }

    fn down() -> (FakeHelper, Arc<dyn SshRunner>) {
        let h = helper(&[]);
        let runner = Hosts::with_down(&h, &["host"]);
        (h, runner)
    }

    // ── list_pools ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_pools_maps_the_helper_rows() {
        let h = helper(&[]);
        h.on::<ZfsPools, _>(|_| {
            Ok(PoolsResult {
                pools: vec![pool("tank")],
                hidden: 0,
            })
        });
        let m = mgr(Arc::new(h.clone())).await;
        let pools = m.list_pools().await.unwrap();
        assert_eq!(pools.hidden, 0);
        assert_eq!(
            pools.entries,
            vec![PoolInfo {
                name: "tank".into(),
                size: 100,
                alloc: 40,
                free: 60,
                capacity: Some(40),
                health: "ONLINE".into(),
                fragmentation: None,
            }]
        );
        assert_eq!(h.methods(), vec![Method::ZfsPools]);
    }

    #[tokio::test]
    async fn list_pools_counts_what_the_helper_and_the_guard_hid() {
        let h = helper(&["other"]);
        h.on::<ZfsPools, _>(|_| {
            Ok(PoolsResult {
                pools: vec![pool("tank"), pool("other")],
                hidden: 2,
            })
        });
        let m = mgr(Arc::new(h)).await;
        let pools = m.list_pools().await.unwrap();
        assert_eq!(pools.entries.len(), 1);
        assert_eq!(pools.entries[0].name, "tank");
        assert_eq!(pools.hidden, 3);
    }

    // ── list_datasets ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_datasets_asks_for_the_report_view_and_maps_mountpoints() {
        let h = helper(&[]);
        h.on::<ZfsList, _>(|p| {
            assert_eq!(p.view, ListView::Report);
            assert_eq!(p.depth, ListDepth::Exact(ZfsDepthN::parse(1).unwrap()));
            Ok(ZfsListResult {
                rows: vec![
                    row("tank", "/tank"),
                    row("tank/none", "none"),
                    row("tank/legacy", "legacy"),
                    DatasetRow {
                        kind: Some(hlctrl_priv::proto::zfs_ops::DatasetType::Volume),
                        ..row("tank/vol", "-")
                    },
                ],
                hidden: 0,
            })
        });
        let m = mgr(Arc::new(h.clone())).await;
        let list = m.list_datasets("tank", 1).await.unwrap();
        let mps: Vec<_> = list.entries.iter().map(|d| d.mountpoint.clone()).collect();
        assert_eq!(
            mps,
            vec![
                Mountpoint::Path("/tank".into()),
                Mountpoint::None,
                Mountpoint::Legacy
            ],
            "a volume is not a filesystem"
        );
        assert_eq!(list.entries[0].used, 10);
        assert_eq!(list.entries[0].usedsnap, None);
        assert_eq!(
            h.calls_of(Method::ZfsList)[0].params["root"],
            serde_json::json!("tank")
        );
    }

    #[tokio::test]
    async fn list_datasets_past_the_helper_depth_lists_the_whole_tree() {
        let h = helper(&[]);
        h.on::<ZfsList, _>(|p| {
            assert_eq!(p.depth, ListDepth::Recursive);
            Ok(ZfsListResult {
                rows: vec![],
                hidden: 0,
            })
        });
        let m = mgr(Arc::new(h)).await;
        m.list_datasets("tank", 64).await.unwrap();
    }

    #[tokio::test]
    async fn list_datasets_hides_denied_rows_and_counts_them() {
        let h = helper(&["tank/secret"]);
        h.on::<ZfsList, _>(|_| {
            Ok(ZfsListResult {
                rows: vec![row("tank", "/tank"), row("tank/secret", "/tank/secret")],
                hidden: 1,
            })
        });
        let m = mgr(Arc::new(h)).await;
        let list = m.list_datasets("tank", 1).await.unwrap();
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.hidden, 2);
    }

    #[tokio::test]
    async fn list_datasets_accepts_a_space_bearing_name() {
        let h = helper(&[]);
        h.on::<ZfsList, _>(|_| {
            Ok(ZfsListResult {
                rows: vec![row("tank/my data", "/tank/my data")],
                hidden: 0,
            })
        });
        let m = mgr(Arc::new(h)).await;
        let list = m.list_datasets("tank/my data", 1).await.unwrap();
        assert_eq!(list.entries[0].name, "tank/my data");
    }

    #[tokio::test]
    async fn list_datasets_of_a_missing_root_is_empty() {
        let h = helper(&[]);
        h.on::<ZfsList, _>(|_| Err(not_found()));
        let m = mgr(Arc::new(h)).await;
        assert_eq!(
            m.list_datasets("tank/x", 1).await.unwrap(),
            DatasetList::default()
        );
    }

    #[tokio::test]
    async fn a_row_without_a_promised_column_is_a_parse_error() {
        let h = helper(&[]);
        h.on::<ZfsList, _>(|_| {
            Ok(ZfsListResult {
                rows: vec![DatasetRow {
                    used: None,
                    ..row("tank", "/tank")
                }],
                hidden: 0,
            })
        });
        let m = mgr(Arc::new(h)).await;
        assert!(matches!(
            m.list_datasets("tank", 0).await,
            Err(FsError::Parse(_))
        ));
    }

    #[tokio::test]
    async fn names_the_helper_would_refuse_are_refused_before_any_call() {
        let h = helper(&[]);
        let m = mgr(Arc::new(h.clone())).await;
        for bad in ["", "-r", "tank//a", "/tank", "tank/a@s"] {
            assert!(
                matches!(m.list_datasets(bad, 1).await, Err(FsError::Denied(_))),
                "{bad:?}"
            );
        }
        assert!(matches!(
            m.list_holds("tank/a").await,
            Err(FsError::Denied(_))
        ));
        assert!(h.methods().is_empty());
    }

    // ── list_snapshots ──────────────────────────────────────────────────────

    fn snap(name: &str, txg: u64) -> SnapshotRow {
        SnapshotRow {
            name: SnapshotName::parse(name).unwrap(),
            userrefs: 0,
            clones: vec![],
            clones_hidden: 0,
            creation: 1_700_000_000 + txg,
            createtxg: txg,
            guid: None,
        }
    }

    #[tokio::test]
    async fn list_snapshots_lists_the_dataset_itself_and_hides_denied_owners() {
        let h = helper(&["tank/secret"]);
        h.on::<ZfsSnapshots, _>(|p| {
            assert!(!p.recursive);
            Ok(ZfsSnapshotsResult {
                snapshots: vec![snap("tank/app@a", 1), snap("tank/secret@b", 2)],
                hidden: 0,
            })
        });
        let m = mgr(Arc::new(h)).await;
        let list = m.list_snapshots("tank/app").await.unwrap();
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].name, "tank/app@a");
        assert_eq!(list.entries[0].createtxg, 1);
        assert_eq!(list.hidden, 1);
    }

    #[tokio::test]
    async fn list_snapshots_of_a_missing_dataset_is_empty() {
        let h = helper(&[]);
        h.on::<ZfsSnapshots, _>(|_| Err(not_found()));
        let m = mgr(Arc::new(h)).await;
        assert!(m.list_snapshots("tank/x").await.unwrap().entries.is_empty());
    }

    // ── get_properties ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn get_properties_reads_named_properties_and_keeps_their_whitespace() {
        let h = helper(&[]);
        h.on::<ZfsGet, _>(|p| {
            assert_eq!(p.dataset.to_string(), "tank/app");
            Ok(p.props
                .iter()
                .map(|k| {
                    (
                        k.to_string(),
                        PropValue {
                            value: "7d ".into(),
                            source: "local".into(),
                        },
                    )
                })
                .collect())
        });
        let m = mgr(Arc::new(h)).await;
        let props = m.get_properties("tank/app", &["dredge:ttl"]).await.unwrap();
        let ttl = props.get("dredge:ttl").expect("dredge:ttl read");
        assert_eq!((ttl.value.as_str(), ttl.source.as_str()), ("7d ", "local"));
    }

    #[tokio::test]
    async fn get_properties_refuses_what_the_helper_cannot_read_before_any_call() {
        let h = helper(&["tank/secret"]);
        let m = mgr(Arc::new(h.clone())).await;
        assert!(matches!(
            m.get_properties("tank/app@s", &["used"]).await,
            Err(FsError::NotSupported(_))
        ));
        assert!(matches!(
            m.get_properties("tank/app", &[]).await,
            Err(FsError::NotSupported(_))
        ));
        assert!(matches!(
            m.get_properties("tank/app", &["keylocation"]).await,
            Err(FsError::Denied(_))
        ));
        assert!(matches!(
            m.get_properties("tank/secret", &["used"]).await,
            Err(FsError::Denied(_))
        ));
        assert!(h.methods().is_empty());
    }

    #[tokio::test]
    async fn get_properties_of_a_missing_dataset_stays_not_found() {
        let h = helper(&[]);
        h.on::<ZfsGet, _>(|_| Err(not_found()));
        let m = mgr(Arc::new(h)).await;
        let e: HlError = m
            .get_properties("tank/x", &["used"])
            .await
            .unwrap_err()
            .into();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    }

    // ── list_holds ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_holds_maps_tag_and_timestamp() {
        let h = helper(&[]);
        h.on::<ZfsHolds, _>(|p| {
            assert_eq!(p.snapshots.len(), 1);
            Ok(vec![HoldRow {
                snapshot: p.snapshots[0].clone(),
                tag: "keep".into(),
                timestamp: "Mon Jan  1 00:00 2024".into(),
            }])
        });
        let m = mgr(Arc::new(h)).await;
        assert_eq!(
            m.list_holds("tank/app@s").await.unwrap(),
            vec![HoldInfo {
                tag: "keep".into(),
                timestamp: "Mon Jan  1 00:00 2024".into()
            }]
        );
    }

    #[tokio::test]
    async fn list_holds_of_a_denied_owner_is_refused_before_any_call() {
        let h = helper(&["tank/secret"]);
        let m = mgr(Arc::new(h.clone())).await;
        assert!(matches!(
            m.list_holds("tank/secret@s").await,
            Err(FsError::Denied(_))
        ));
        assert!(h.methods().is_empty());
    }

    #[tokio::test]
    async fn list_holds_many_batches_at_the_helper_limit_and_keys_by_snapshot() {
        let h = helper(&[]);
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = calls.clone();
        h.on::<ZfsHolds, _>(move |p| {
            seen.lock().unwrap().push(p.snapshots.len());
            Ok(p.snapshots
                .iter()
                .map(|s| HoldRow {
                    snapshot: s.clone(),
                    tag: "keep".into(),
                    timestamp: "Mon Jan  1 00:00 2024".into(),
                })
                .collect())
        });
        let m = mgr(Arc::new(h)).await;
        let names: Vec<String> = (0..=HOLDS_MAX).map(|i| format!("tank/app@s{i}")).collect();
        let held = m.list_holds_many(&names).await.unwrap();
        assert_eq!(held.len(), names.len());
        assert_eq!(held["tank/app@s0"][0].tag, "keep");
        assert_eq!(*calls.lock().unwrap(), vec![HOLDS_MAX, 1]);
    }

    #[tokio::test]
    async fn list_holds_many_of_nothing_makes_no_call_and_a_denied_owner_is_refused() {
        let h = helper(&["tank/secret"]);
        let m = mgr(Arc::new(h.clone())).await;
        assert!(m.list_holds_many(&[]).await.unwrap().is_empty());
        assert!(matches!(
            m.list_holds_many(&["tank/secret@s".to_string()]).await,
            Err(FsError::Denied(_))
        ));
        assert!(h.methods().is_empty());
    }

    // ── resolve_volume_for_path ─────────────────────────────────────────────

    #[tokio::test]
    async fn resolve_volume_for_path_sends_the_path_relative_to_its_root() {
        let h = helper(&[]);
        h.on::<ZfsResolvePath, _>(|_| {
            Ok(ZfsResolvePathResult {
                dataset: Some(Dataset::parse("tank/app").unwrap()),
                snapshot: None,
                mountpoint: Some("/tank/app".into()),
            })
        });
        let m = mgr(Arc::new(h.clone())).await;
        let r = m
            .resolve_volume_for_path("/tank/app/conf/x.yml")
            .await
            .unwrap();
        assert_eq!(r.volume.as_deref(), Some("tank/app"));
        let call = &h.calls_of(Method::ZfsResolvePath)[0];
        assert_eq!(call.params["path"]["root"], "data");
        assert_eq!(call.params["path"]["rel"], "app/conf/x.yml");
    }

    #[tokio::test]
    async fn a_path_not_on_zfs_resolves_to_none() {
        let h = helper(&[]);
        h.on::<ZfsResolvePath, _>(|_| Ok(ZfsResolvePathResult::default()));
        let m = mgr(Arc::new(h)).await;
        assert_eq!(
            m.resolve_volume_for_path("/tank/x").await.unwrap(),
            VolumeResolution::default()
        );
    }

    #[tokio::test]
    async fn resolve_volume_for_path_refuses_a_denied_owner_without_naming_it() {
        let h = helper(&["tank/secret"]);
        h.on::<ZfsResolvePath, _>(|_| {
            Ok(ZfsResolvePathResult {
                dataset: Some(Dataset::parse("tank/secret").unwrap()),
                ..ZfsResolvePathResult::default()
            })
        });
        let m = mgr(Arc::new(h)).await;
        let Err(FsError::Denied(msg)) = m.resolve_volume_for_path("/tank/secret/x").await else {
            panic!("a denied owner must be refused");
        };
        assert!(msg.contains("/tank/secret/x") && !msg.contains("tank/secret is"));
    }

    #[tokio::test]
    async fn resolve_volume_for_path_rejects_parent_dir_and_foreign_paths_before_any_call() {
        let h = helper(&[]);
        let m = mgr(Arc::new(h.clone())).await;
        assert!(m.resolve_volume_for_path("/tank/../etc").await.is_err());
        assert!(m.resolve_volume_for_path("/etc/passwd").await.is_err());
        assert!(h.methods().is_empty());
    }

    // ── unreachable ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn every_read_of_a_down_node_stays_classifiable_as_unreachable() {
        let (_h, runner) = down();
        let m = ZfsManager::new(runner, "host", "deploy", crate::caller::CallerRole::Admin);
        let errors: Vec<FsError> = vec![
            m.list_pools().await.unwrap_err(),
            m.list_datasets("tank", 1).await.unwrap_err(),
            m.list_snapshots("tank").await.unwrap_err(),
            m.get_properties("tank", &["used"]).await.unwrap_err(),
            m.list_holds("tank@s").await.unwrap_err(),
            m.resolve_volume_for_path("/tank/x").await.unwrap_err(),
        ];
        for e in errors {
            let text = e.to_string();
            let hl: HlError = e.into();
            assert!(matches!(hl, HlError::Unreachable { .. }), "{text}: {hl:?}");
        }
    }
}
