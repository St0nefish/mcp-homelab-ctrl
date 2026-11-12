//! The inverse of a dataset's mountpoint: which dataset owns an absolute path
//! (`homelab_dataset_for_path`, `hlctrl dataset-for-path`).
//!
//! One `zfs.resolve_path` call, judged as the caller's role, so a path the
//! role could not read is refused as it would be reading it. ZFS only: a
//! btrfs or directory node is [`HlError::Unsupported`] (capability
//! `owning_dataset`).

use std::sync::Arc;

use serde::Serialize;

use crate::caller::CallerRole;
use crate::config::Config;
use crate::error::{HlError, Result};
use crate::fs::capability::Capability;
use crate::fs::path::NormPath;
use crate::fs::resolve::require_capability;
use crate::fs::traits::ZfsExtras;
use crate::fs::zfs::ZfsManager;
use crate::inventory::Inventory;
use crate::ssh::SshRunner;

/// The dataset an absolute path lives in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DatasetOwner {
    pub node: String,
    /// The path asked about, normalised.
    pub path: String,
    /// The owning dataset; `None` when the path is not on a ZFS dataset.
    pub dataset: Option<String>,
    /// The dataset's mountpoint.
    pub mountpoint: Option<String>,
    /// `path` relative to `mountpoint` (empty at the mountpoint itself).
    pub relative_path: Option<String>,
    /// Set when the path is inside the dataset's `.zfs/snapshot/<s>`: the
    /// snapshot `<dataset>@<s>` it reads from.
    pub snapshot: Option<String>,
}

/// `path` relative to `mountpoint`: empty at the mountpoint, `None` when the
/// path is not beneath it.
fn relative_to(mountpoint: &str, path: &str) -> Option<String> {
    if path == mountpoint {
        return Some(String::new());
    }
    let base = mountpoint.trim_end_matches('/');
    path.strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('/'))
        .map(str::to_string)
}

/// The dataset that owns `path` on `node`.
///
/// # Errors
/// - [`HlError::UnknownNode`] for a node the inventory lacks or has disabled.
/// - [`HlError::Unsupported`] when the node's filesystem is not ZFS.
/// - [`HlError::InvalidInput`] for a path that is not absolute, holds `..`
///   or a wildcard.
/// - [`HlError::Denied`] when `path` is beneath none of the node's policy
///   roots, or its owning dataset is masked by the node's policy.
pub async fn dataset_for_path(
    runner: Arc<dyn SshRunner>,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    node: &str,
    path: &str,
) -> Result<DatasetOwner> {
    crate::fs::resolve::reject_wildcard("path", path)?;
    let norm = NormPath::parse(path).map_err(|e| HlError::InvalidInput {
        message: format!("path: {e}"),
    })?;
    let entry = match inv.get(node) {
        Some(entry) if entry.enabled => entry,
        _ => {
            return Err(HlError::UnknownNode {
                node: node.to_string(),
            });
        }
    };
    require_capability(node, entry, Capability::OwningDataset)?;
    let norm_str = norm.to_string();
    let guard = runner
        .priv_client(&entry.ssh_host, &cfg.deploy_user)
        .policy()
        .await
        .map(|p| p.guard().clone())?;
    let mgr = ZfsManager::new(
        runner,
        entry.ssh_host.clone(),
        cfg.deploy_user.clone(),
        caller,
    )
    .with_guard(guard);
    let resolved = mgr.resolve_volume_for_path(&norm_str).await?;
    let relative_path = resolved
        .mountpoint
        .as_deref()
        .and_then(|mp| relative_to(mp, &norm_str));
    Ok(DatasetOwner {
        node: node.to_string(),
        path: norm_str,
        dataset: resolved.volume,
        mountpoint: resolved.mountpoint,
        relative_path,
        snapshot: resolved.snapshot,
    })
}

#[cfg(test)]
mod tests {
    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::zfs_ops::{Dataset, ZfsResolvePath, ZfsResolvePathResult};

    use super::*;
    use crate::priv_client::testing::{FakeHelper, policy};

    fn inv(filesystem: &str) -> Inventory {
        Inventory::from_str(&format!(
            "nodes:\n  box:\n    ssh_host: box-host\n    ssh_user: admin\n    \
             filesystem: {filesystem}\n"
        ))
        .unwrap()
    }

    fn helper(blocked: &[&str]) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("data", "/tank", true)],
            FsSection {
                block_datasets: blocked.iter().map(ToString::to_string).collect(),
                ..Default::default()
            },
        ));
        h.on::<ZfsResolvePath, _>(|p| {
            Ok(ZfsResolvePathResult {
                dataset: Some(Dataset::parse("tank/app").unwrap()),
                snapshot: None,
                mountpoint: Some(format!(
                    "/tank/{}",
                    p.path.rel.to_string().split('/').next().unwrap()
                )),
            })
        });
        h
    }

    async fn ask(h: &FakeHelper, fs: &str, path: &str, role: CallerRole) -> Result<DatasetOwner> {
        dataset_for_path(
            Arc::new(h.clone()),
            &inv(fs),
            &Config::with_state_root("/nonexistent"),
            role,
            "box",
            path,
        )
        .await
    }

    #[tokio::test]
    async fn the_owner_comes_back_with_the_relative_path_and_the_callers_role() {
        let h = helper(&[]);
        let owner = ask(&h, "zfs", "/tank/app/conf/x.yml", CallerRole::Admin)
            .await
            .unwrap();
        assert_eq!(owner.dataset.as_deref(), Some("tank/app"));
        assert_eq!(owner.mountpoint.as_deref(), Some("/tank/app"));
        assert_eq!(owner.relative_path.as_deref(), Some("conf/x.yml"));
        let call = &h.calls_of(hlctrl_priv::proto::method::Method::ZfsResolvePath)[0];
        assert_eq!(call.params["role"], "admin");
    }

    #[tokio::test]
    async fn a_path_off_zfs_is_a_null_dataset() {
        let h = helper(&[]);
        h.on::<ZfsResolvePath, _>(|_| Ok(ZfsResolvePathResult::default()));
        let owner = ask(&h, "zfs", "/tank/x", CallerRole::Admin).await.unwrap();
        assert_eq!(owner.dataset, None);
        assert_eq!(owner.relative_path, None);
    }

    #[tokio::test]
    async fn a_masked_owner_is_denied_without_being_named() {
        let h = helper(&["tank/app"]);
        let err = ask(&h, "zfs", "/tank/app/x", CallerRole::Admin)
            .await
            .unwrap_err();
        assert!(
            matches!(err, HlError::Fs(_) | HlError::Denied { .. }),
            "{err:?}"
        );
        assert!(!err.to_string().contains("tank/app is"), "{err}");
    }

    #[tokio::test]
    async fn btrfs_and_directory_nodes_are_unsupported_before_the_helper_is_asked() {
        for fs in ["btrfs", "directory"] {
            let h = helper(&[]);
            let err = ask(&h, fs, "/tank/app/x", CallerRole::Admin)
                .await
                .unwrap_err();
            assert!(matches!(err, HlError::Unsupported { .. }), "{fs}: {err:?}");
            assert!(h.logged().is_empty(), "{fs}");
        }
    }

    #[tokio::test]
    async fn a_bad_path_or_node_is_refused_before_the_helper_is_asked() {
        let h = helper(&[]);
        for path in ["relative/x", "/tank/../etc", "/tank/a*"] {
            let err = ask(&h, "zfs", path, CallerRole::Admin).await.unwrap_err();
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{path}: {err:?}"
            );
        }
        let err = dataset_for_path(
            Arc::new(h.clone()),
            &inv("zfs"),
            &Config::with_state_root("/nonexistent"),
            CallerRole::Admin,
            "nope",
            "/tank/x",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::UnknownNode { .. }));
        assert!(h.logged().is_empty());
    }

    #[test]
    fn relative_to_is_component_wise() {
        assert_eq!(relative_to("/tank/app", "/tank/app"), Some(String::new()));
        assert_eq!(
            relative_to("/tank/app", "/tank/app/conf/x"),
            Some("conf/x".to_string())
        );
        assert_eq!(relative_to("/tank/app", "/tank/apple/x"), None);
        assert_eq!(relative_to("/", "/etc/x"), Some("etc/x".to_string()));
    }
}
