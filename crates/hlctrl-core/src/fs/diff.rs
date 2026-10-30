//! The dataset diff both `homelab_dataset_diff` and `hlctrl dataset-diff`
//! answer with: what changed in one dataset since a snapshot, against a
//! later snapshot or the live filesystem (`zfs.diff`, read-only).
//!
//! Both edges parse the caller's strings with [`DiffRequest::parse`] and call
//! [`ZfsManager::diff_dataset`]; the helper resolves both snapshots against
//! the dataset's own listing, runs `zfs diff`, caps the entries and withholds
//! paths under the secrets floor. Its result reaches the caller whole, and a
//! refusal keeps its class (`not_found`, `denied`, `conflict`, ...).

use hlctrl_priv::proto::zfs_ops::{Dataset, SnapshotName, ZfsDiff, ZfsDiffParams, ZfsDiffResult};

use crate::error::{HlError, Result};
use crate::fs::guard::{Operation, Target};
use crate::fs::resolve::reject_wildcard;
use crate::fs::zfs::ZfsManager;
use crate::fs::zfs_mutate::{parse_dataset, parse_snapshot};

/// A `zfs.diff` request, every value parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffRequest {
    pub dataset: Dataset,
    pub from: SnapshotName,
    pub to: Option<SnapshotName>,
}

impl DiffRequest {
    /// Parse a caller's diff request. `from` and `to` are snapshots of
    /// `dataset`, each given as the full `<dataset>@<name>` or as the name
    /// after `@`; a full name of another dataset is refused.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`], before anything is sent.
    pub fn parse(dataset: &str, from: &str, to: Option<&str>) -> Result<Self> {
        let dataset = parse_dataset(dataset)?;
        let from = snapshot_of(&dataset, "from", from)?;
        let to = to.map(|t| snapshot_of(&dataset, "to", t)).transpose()?;
        Ok(Self { dataset, from, to })
    }

    fn params(&self) -> ZfsDiffParams {
        ZfsDiffParams {
            dataset: self.dataset.clone(),
            from: self.from.clone(),
            to: self.to.clone(),
        }
    }
}

/// A snapshot of `dataset` from a caller's `field`: the full
/// `<dataset>@<name>` or the name after `@`; a wildcard or a full name of
/// another dataset is refused.
pub(crate) fn snapshot_of(dataset: &Dataset, field: &str, value: &str) -> Result<SnapshotName> {
    reject_wildcard(field, value)?;
    let snap = if value.contains('@') {
        parse_snapshot(value)?
    } else {
        SnapshotName::new(dataset.name(), value).map_err(|e| HlError::InvalidInput {
            message: format!("{field}: {e}"),
        })?
    };
    if snap.dataset() != dataset.name() {
        return Err(HlError::InvalidInput {
            message: format!("{field}: {snap} is not a snapshot of {dataset}"),
        });
    }
    Ok(snap)
}

impl ZfsManager {
    /// What changed in `req.dataset` from `req.from` to `req.to` (the live
    /// filesystem when absent). Never recursive. The helper withholds and
    /// counts paths under the secrets floor, and caps the entries.
    ///
    /// # Errors
    ///
    /// `denied` for a dataset this node's policy hides (here or in the
    /// helper); the helper's refusals: `not_found` for a snapshot the
    /// dataset does not have, `conflict` (`snapshot_order`, `no_mountpoint`),
    /// `command_failed` when `zfs diff` itself fails.
    pub async fn diff_dataset(&self, req: &DiffRequest) -> Result<ZfsDiffResult> {
        self.guard()
            .permits(Target::Dataset(req.dataset.name()), Operation::Read)?;
        self.client().call::<ZfsDiff>(&req.params()).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::zfs_ops::{DiffChange, DiffEntry, DiffFileType};
    use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

    use super::*;
    use crate::priv_client::testing::{FakeHelper, policy};
    use crate::ssh::SshRunner;

    async fn mgr(h: &FakeHelper) -> ZfsManager {
        h.with_policy(policy(
            &[("data", "/tank", false)],
            FsSection {
                allow_paths: vec!["/tank/**".into()],
                allow_datasets: vec!["tank".into(), "tank/*".into()],
                block_datasets: vec!["tank/hidden".into()],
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
        ZfsManager::new(runner, "host", "deploy").with_guard(guard)
    }

    #[test]
    fn a_request_takes_full_or_short_snapshot_names_of_its_dataset_only() {
        let r = DiffRequest::parse("tank/app", "golden", None).unwrap();
        assert_eq!(r.from.to_string(), "tank/app@golden");
        assert_eq!(r.to, None);
        let r = DiffRequest::parse("tank/app", "tank/app@golden", Some("later")).unwrap();
        assert_eq!(r.from.to_string(), "tank/app@golden");
        assert_eq!(r.to.unwrap().to_string(), "tank/app@later");
        for (dataset, from, to) in [
            ("tank/*", "golden", None),
            ("tank/app", "gold*", None),
            ("tank/app", "golden", Some("l?ter")),
            ("tank/app", "tank/other@golden", None),
            ("tank/app", "golden", Some("tank/other@later")),
            ("tank/app", "-r", None),
            ("tank/app", "", None),
            ("tank/app", "a@b@c", None),
        ] {
            let e = DiffRequest::parse(dataset, from, to).unwrap_err();
            assert!(
                matches!(e, HlError::InvalidInput { .. }),
                "{dataset} {from} {to:?}: {e:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_diff_sends_the_parsed_request_and_returns_the_helper_result() {
        let h = FakeHelper::new();
        h.on::<ZfsDiff, _>(|p| {
            assert_eq!(p.dataset.to_string(), "tank/app");
            assert_eq!(p.from.to_string(), "tank/app@golden");
            assert!(p.to.is_none());
            Ok(ZfsDiffResult {
                from: p.from,
                to: None,
                mountpoint: "/tank/app".into(),
                entries: vec![DiffEntry {
                    change: DiffChange::Added,
                    file_type: DiffFileType::File,
                    path: "new file".into(),
                    new_path: None,
                    link_delta: None,
                }],
                total: 2,
                truncated: false,
                withheld: 1,
            })
        });
        let m = mgr(&h).await;
        let req = DiffRequest::parse("tank/app", "golden", None).unwrap();
        let out = m.diff_dataset(&req).await.unwrap();
        assert_eq!(out.entries[0].path, "new file");
        assert_eq!(out.withheld, 1);
        let json = serde_json::to_value(&out).unwrap();
        assert_eq!(json["entries"][0]["change"], "added");
        assert!(json.get("to").is_none());
    }

    #[tokio::test]
    async fn a_helper_refusal_keeps_its_class_and_a_hidden_dataset_is_never_asked() {
        let h = FakeHelper::new();
        h.on::<ZfsDiff, _>(|_| {
            Err(HelperError::new(
                ErrorKind::NotFound,
                "snapshot tank/app@nope does not exist",
            ))
        });
        let m = mgr(&h).await;
        let req = DiffRequest::parse("tank/app", "nope", None).unwrap();
        let e = m.diff_dataset(&req).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");

        let req = DiffRequest::parse("tank/hidden", "golden", None).unwrap();
        let before = h.calls_of(Method::ZfsDiff).len();
        assert!(m.diff_dataset(&req).await.is_err());
        assert_eq!(h.calls_of(Method::ZfsDiff).len(), before);
    }
}
