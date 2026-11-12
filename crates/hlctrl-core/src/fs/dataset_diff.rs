//! What changed in one dataset between two of its snapshots: the diff both
//! `homelab_dataset_diff` and `hlctrl dataset-diff` answer with
//! (`zfs.diff`). Read-only.
//!
//! The caller names the dataset and two snapshots of it; each snapshot is
//! either the part after `@` or the full `<dataset>@<name>`. Both are lookup
//! keys: the dataset's own listing (`zfs.snapshots`) must have them, `from`
//! must be the older by `createtxg`, and the helper is sent the listed names.
//! Only snapshots are diffed: there is no form of the request that names the
//! live filesystem.

use hlctrl_priv::proto::zfs_ops::{
    DIFF_LIMIT_DEFAULT, DIFF_LIMIT_MAX, Dataset, DiffEntry, SnapshotName, ZfsDiff, ZfsDiffParams,
    ZfsSnapshots, ZfsSnapshotsParams,
};

use crate::error::{HlError, Result};
use crate::fs::path::DatasetName;
use crate::fs::resolve::reject_wildcard;
use crate::fs::zfs::ZfsManager;
use crate::fs::zfs_mutate::{parse_dataset, parse_snapshot};

fn invalid(message: impl Into<String>) -> HlError {
    HlError::InvalidInput {
        message: message.into(),
    }
}

/// One `dataset-diff` request, every value parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffRequest {
    pub dataset: Dataset,
    /// The older snapshot, as `<dataset>@<name>`.
    pub from: SnapshotName,
    /// The newer snapshot.
    pub to: SnapshotName,
    /// 1..=[`DIFF_LIMIT_MAX`].
    pub limit: u32,
}

/// A snapshot of `dataset` from a caller: the part after `@`, or the full
/// name, which must then be of `dataset`.
fn parse_snapshot_of(field: &str, dataset: &Dataset, s: &str) -> Result<SnapshotName> {
    reject_wildcard(field, s)?;
    if s.contains('@') {
        let snap = parse_snapshot(s)?;
        if snap.dataset() != dataset.name() {
            return Err(invalid(format!(
                "`{field}` {snap} is a snapshot of {}, not of {dataset}: both snapshots must \
                 be of the dataset diffed",
                snap.dataset()
            )));
        }
        return Ok(snap);
    }
    SnapshotName::new(dataset.name(), s).map_err(|e| invalid(format!("`{field}`: {e}")))
}

impl DiffRequest {
    /// Parse a caller's arguments: `dataset`, two snapshots of it (short or
    /// full names), and an optional `limit` (default [`DIFF_LIMIT_DEFAULT`]).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a wildcard, a malformed name, a snapshot
    /// of another dataset, the same snapshot twice, or a limit outside
    /// 1..=[`DIFF_LIMIT_MAX`].
    pub fn parse(dataset: &str, from: &str, to: &str, limit: Option<u32>) -> Result<Self> {
        let dataset = parse_dataset(dataset)?;
        let from = parse_snapshot_of("from", &dataset, from)?;
        let to = parse_snapshot_of("to", &dataset, to)?;
        if from == to {
            return Err(invalid(format!(
                "`from` and `to` both name {from}: a diff needs two snapshots"
            )));
        }
        let limit = limit.unwrap_or(DIFF_LIMIT_DEFAULT);
        if limit == 0 || limit > DIFF_LIMIT_MAX {
            return Err(invalid(format!(
                "limit {limit} is out of range: 1..={DIFF_LIMIT_MAX}"
            )));
        }
        Ok(Self {
            dataset,
            from,
            to,
            limit,
        })
    }
}

/// What `dataset-diff` returns, before the edge adds the node.
#[derive(Debug, serde::Serialize)]
pub struct DatasetDiff {
    pub dataset: String,
    /// The snapshots diffed, as the dataset lists them.
    pub from: String,
    pub to: String,
    /// In `zfs diff`'s order.
    pub entries: Vec<DiffEntry>,
    /// `zfs diff` had more rows past `limit` (or the helper's path-byte bound)
    /// and was stopped there.
    pub truncated: bool,
    /// Rows the node's path policy does not show for reading (denied,
    /// write-only secrets, outside every root, or a path that is not UTF-8).
    /// A non-zero count means something changed that this view cannot name.
    pub hidden: u64,
}

impl ZfsManager {
    /// Diff two snapshots of `dataset` (`zfs.diff`). `req.from` and `req.to`
    /// are resolved against the dataset's snapshot listing, and the listed
    /// names are what the helper is sent.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a request of another dataset or `from`
    /// not older than `to`; [`HlError::NotFound`] for a snapshot the dataset
    /// does not list; the helper's refusals (`denied`, `limit_exceeded`,
    /// `command_failed`), whole.
    pub async fn dataset_diff(
        &self,
        dataset: &DatasetName,
        req: &DiffRequest,
    ) -> Result<DatasetDiff> {
        if req.dataset.name() != dataset {
            return Err(invalid(format!(
                "the request is for {}, not {dataset}",
                req.dataset
            )));
        }
        let client = self.client();
        let root = Dataset::from(dataset.clone());
        let listed = client
            .call::<ZfsSnapshots>(&ZfsSnapshotsParams {
                root: root.clone(),
                recursive: false,
                prefix: None,
            })
            .await?;
        let find = |want: &SnapshotName| {
            listed
                .snapshots
                .iter()
                .find(|r| r.name.snap() == want.snap() && r.name.dataset() == dataset)
                .ok_or_else(|| HlError::NotFound {
                    data: Default::default(),
                    message: format!("snapshot {want} does not exist"),
                })
        };
        let (from, to) = (find(&req.from)?, find(&req.to)?);
        if from.createtxg >= to.createtxg {
            return Err(invalid(format!(
                "{} is not older than {}: `from` must be the earlier snapshot",
                from.name, to.name
            )));
        }
        let r = client
            .call::<ZfsDiff>(&ZfsDiffParams {
                dataset: root,
                from: from.name.clone(),
                to: to.name.clone(),
                limit: Some(req.limit),
                role: self.role(),
            })
            .await?;
        Ok(DatasetDiff {
            dataset: dataset.to_string(),
            from: from.name.to_string(),
            to: to.name.to_string(),
            entries: r.entries,
            truncated: r.truncated,
            hidden: r.hidden,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::Method;
    use hlctrl_priv::proto::zfs_ops::{
        DiffChange, DiffKind, SnapshotRow, ZfsDiffResult, ZfsSnapshotsResult,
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

    fn row(name: &str, txg: u64) -> SnapshotRow {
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

    fn serve(h: &FakeHelper) {
        h.on::<ZfsSnapshots, _>(|p| {
            assert!(!p.recursive);
            assert_eq!(p.root.to_string(), "tank/app");
            Ok(ZfsSnapshotsResult {
                snapshots: vec![row("tank/app@golden", 5), row("tank/app@now", 9)],
                hidden: 0,
            })
        });
        h.on::<ZfsDiff, _>(|p| {
            assert_eq!(p.limit, Some(7));
            Ok(ZfsDiffResult {
                entries: vec![DiffEntry {
                    change: DiffChange::Modified,
                    kind: DiffKind::File,
                    path: "/tank/app/f".into(),
                    new_path: None,
                    link_delta: None,
                }],
                truncated: false,
                hidden: 2,
            })
        });
    }

    fn name(s: &str) -> DatasetName {
        DatasetName::parse(s).unwrap()
    }

    #[test]
    fn requests_take_short_or_full_names_of_the_one_dataset() {
        let r = DiffRequest::parse("tank/app", "golden", "tank/app@now", None).unwrap();
        assert_eq!(r.from.to_string(), "tank/app@golden");
        assert_eq!(r.to.to_string(), "tank/app@now");
        assert_eq!(r.limit, DIFF_LIMIT_DEFAULT);
        for (ds, from, to, limit) in [
            ("tank/*", "a", "b", None),
            ("tank/app", "a*", "b", None),
            ("tank/app", "a", "b?", None),
            ("tank/app", "tank/other@a", "b", None),
            ("tank/app", "a", "a", None),
            ("tank/app", "a", "tank/app@a", None),
            ("tank/app", "-r", "b", None),
            ("tank/app", "a", "", None),
            ("tank/app", "a", "b", Some(0)),
            ("tank/app", "a", "b", Some(DIFF_LIMIT_MAX + 1)),
        ] {
            let e = DiffRequest::parse(ds, from, to, limit).unwrap_err();
            assert!(
                matches!(e, HlError::InvalidInput { .. }),
                "{ds} {from} {to}: {e:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_diff_sends_the_listed_names_in_order() {
        let h = FakeHelper::new();
        serve(&h);
        let m = mgr(&h).await;
        let req = DiffRequest::parse("tank/app", "golden", "now", Some(7)).unwrap();
        let d = m.dataset_diff(&name("tank/app"), &req).await.unwrap();
        assert_eq!(d.from, "tank/app@golden");
        assert_eq!(d.to, "tank/app@now");
        assert_eq!(d.entries.len(), 1);
        assert_eq!(d.hidden, 2);
        let sent = &h.calls_of(Method::ZfsDiff)[0].params;
        assert_eq!(sent["from"], "tank/app@golden");
        assert_eq!(sent["to"], "tank/app@now");
        assert_eq!(sent["dataset"], "tank/app");
        let json = serde_json::to_value(&d).unwrap();
        assert_eq!(json["entries"][0]["change"], "modified");
        assert_eq!(json["truncated"], false);
    }

    #[tokio::test]
    async fn the_order_and_the_listing_are_checked_before_the_diff() {
        let h = FakeHelper::new();
        serve(&h);
        let m = mgr(&h).await;
        let reversed = DiffRequest::parse("tank/app", "now", "golden", Some(7)).unwrap();
        let e = m
            .dataset_diff(&name("tank/app"), &reversed)
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        let missing = DiffRequest::parse("tank/app", "gone", "now", Some(7)).unwrap();
        let e = m
            .dataset_diff(&name("tank/app"), &missing)
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        // A request parsed for another dataset is refused outright.
        let other = DiffRequest::parse("tank/other", "golden", "now", Some(7)).unwrap();
        let e = m.dataset_diff(&name("tank/app"), &other).await.unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.calls_of(Method::ZfsDiff).is_empty());
    }
}
