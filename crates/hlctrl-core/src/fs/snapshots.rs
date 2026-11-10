//! The snapshot listing both `homelab_snapshot_list` and `hlctrl
//! snapshot-list` answer with: a dataset's snapshots (and, recursively, its
//! descendants'), each with its age and user holds.
//!
//! The assembly lives here so the two edges cannot drift. What differs is who
//! may see which descendant, which the caller supplies as `keep`.

use hlctrl_priv::proto::zfs_ops::Dataset;

use crate::error::Result;
use crate::fs::path::DatasetName;
use crate::fs::traits::ZfsExtras;
use crate::fs::zfs::ZfsManager;

/// What `snapshot-list` returns, before the edge adds the node.
#[derive(Debug, serde::Serialize)]
pub struct SnapshotListing {
    pub snapshots: Vec<SnapshotEntry>,
    /// Snapshots the node's policy hid from the listing.
    pub hidden: usize,
}

/// One snapshot of a [`SnapshotListing`].
#[derive(Debug, serde::Serialize)]
pub struct SnapshotEntry {
    /// `dataset@name`.
    pub name: String,
    /// Epoch seconds.
    pub creation: u64,
    /// Seconds from `creation` to the call (never negative).
    pub age_seconds: u64,
    pub createtxg: u64,
    pub userrefs: u64,
    /// Empty when the snapshot has no holds.
    pub holds: Vec<SnapshotHoldEntry>,
}

/// One user hold on a [`SnapshotEntry`].
#[derive(Debug, serde::Serialize)]
pub struct SnapshotHoldEntry {
    pub tag: String,
    /// As `zfs holds` printed it.
    pub timestamp: String,
}

impl ZfsManager {
    /// The snapshots of `dataset`, with their holds. With `recursive`, those
    /// of its descendants too, each descendant kept only when `keep` accepts
    /// its name: a caller whose view is narrower than the node's never learns
    /// of a dataset outside it. `keep` is not asked about `dataset` itself.
    ///
    /// # Errors
    ///
    /// A failed listing or hold lookup, as the [`HlError`](crate::HlError) of
    /// the underlying [`FsError`](crate::fs::error::FsError).
    pub async fn list_snapshots_with_holds(
        &self,
        dataset: &DatasetName,
        recursive: bool,
        keep: impl Fn(&str) -> bool,
    ) -> Result<SnapshotListing> {
        let mut datasets = vec![dataset.to_string()];
        if recursive {
            let tree = self.list_datasets(&datasets[0], u32::MAX).await?;
            for d in tree.entries {
                if d.name != datasets[0] && keep(&d.name) {
                    datasets.push(d.name);
                }
            }
        }
        let mut entries = Vec::new();
        let mut hidden = 0;
        for dataset in &datasets {
            let list = self.list_snapshots(dataset).await?;
            hidden += list.hidden;
            entries.extend(list.entries);
        }
        let held: Vec<String> = entries
            .iter()
            .filter(|s| s.userrefs > 0)
            .map(|s| s.name.clone())
            .collect();
        let mut holds = self.list_holds_many(&held).await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let snapshots = entries
            .into_iter()
            .map(|s| SnapshotEntry {
                age_seconds: now.saturating_sub(s.creation),
                holds: holds
                    .remove(&s.name)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|h| SnapshotHoldEntry {
                        tag: h.tag,
                        timestamp: h.timestamp,
                    })
                    .collect(),
                name: s.name,
                creation: s.creation,
                createtxg: s.createtxg,
                userrefs: s.userrefs,
            })
            .collect();
        Ok(SnapshotListing { snapshots, hidden })
    }

    /// The pool-root refusal of a snapshot request: a pool root cannot be
    /// snapshotted through this layer (`invalid_input`).
    pub(crate) fn require_not_pool_root(dataset: &Dataset) -> Result<()> {
        if dataset.name().parent().is_none() {
            return Err(crate::HlError::InvalidInput {
                message: format!("{dataset} is a pool root; snapshot a dataset beneath it"),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::zfs_ops::{
        DatasetRow, HoldRow, SnapshotName, SnapshotRow, ZfsHolds, ZfsList, ZfsListResult,
        ZfsSnapshots, ZfsSnapshotsResult,
    };

    use super::*;
    use crate::priv_client::testing::{FakeHelper, policy};
    use crate::ssh::SshRunner;

    async fn mgr(h: &FakeHelper) -> ZfsManager {
        h.with_policy(policy(
            &[("data", "/tank", false)],
            FsSection {
                allow_paths: vec!["/tank/**".into()],
                allow_datasets: vec!["tank".into(), "tank/*".into()],
                ..Default::default()
            },
        ));
        let runner: Arc<dyn SshRunner> = Arc::new(h.clone());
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

    fn snap(name: &str, txg: u64, userrefs: u64) -> SnapshotRow {
        SnapshotRow {
            name: SnapshotName::parse(name).unwrap(),
            userrefs,
            clones: vec![],
            clones_hidden: 0,
            creation: 1_700_000_000 + txg,
            createtxg: txg,
            guid: None,
        }
    }

    fn drow(name: &str) -> DatasetRow {
        DatasetRow {
            name: name.into(),
            used: Some(1),
            avail: Some(1),
            refer: Some(1),
            mountpoint: Some(format!("/{name}")),
            mounted: Some(true),
            ..DatasetRow::default()
        }
    }

    fn name(s: &str) -> DatasetName {
        DatasetName::parse(s).unwrap()
    }

    fn serve(h: &FakeHelper) {
        h.on::<ZfsList, _>(|_| {
            Ok(ZfsListResult {
                rows: vec![drow("tank/app"), drow("tank/app/a"), drow("tank/app/b")],
                hidden: 0,
            })
        });
        h.on::<ZfsSnapshots, _>(|p| {
            assert!(!p.recursive);
            let ds = p.root.to_string();
            Ok(ZfsSnapshotsResult {
                snapshots: vec![snap(&format!("{ds}@s"), ds.len() as u64, 1)],
                hidden: 1,
            })
        });
        h.on::<ZfsHolds, _>(|p| {
            Ok(p.snapshots
                .iter()
                .map(|s| HoldRow {
                    snapshot: s.clone(),
                    tag: "keep".into(),
                    timestamp: "Mon Jan  1 00:00 2024".into(),
                })
                .collect())
        });
    }

    #[tokio::test]
    async fn a_flat_listing_asks_about_the_dataset_alone() {
        let h = FakeHelper::new();
        serve(&h);
        let m = mgr(&h).await;
        let l = m
            .list_snapshots_with_holds(&name("tank/app"), false, |_| panic!("asked keep"))
            .await
            .unwrap();
        assert_eq!(l.snapshots.len(), 1);
        assert_eq!(l.snapshots[0].name, "tank/app@s");
        assert_eq!(l.snapshots[0].userrefs, 1);
        assert_eq!(l.snapshots[0].holds[0].tag, "keep");
        assert_eq!(l.hidden, 1);
        assert!(l.snapshots[0].age_seconds > 0);
        let json = serde_json::to_value(&l).unwrap();
        assert!(json["snapshots"][0].get("createtxg").is_some());
        assert_eq!(json["hidden"], 1);
    }

    #[tokio::test]
    async fn a_recursive_listing_keeps_only_the_descendants_keep_accepts() {
        let h = FakeHelper::new();
        serve(&h);
        let m = mgr(&h).await;
        let l = m
            .list_snapshots_with_holds(&name("tank/app"), true, |d| d != "tank/app/b")
            .await
            .unwrap();
        let names: Vec<&str> = l.snapshots.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["tank/app@s", "tank/app/a@s"]);
        // One hidden count per dataset listed.
        assert_eq!(l.hidden, 2);
    }

    #[test]
    fn a_pool_root_is_refused_and_a_dataset_is_not() {
        let root = Dataset::parse("tank").unwrap();
        let e = ZfsManager::require_not_pool_root(&root).unwrap_err();
        assert!(
            matches!(e, crate::HlError::InvalidInput { ref message } if message.contains("pool root")),
            "{e:?}"
        );
        assert!(ZfsManager::require_not_pool_root(&Dataset::parse("tank/app").unwrap()).is_ok());
    }
}
