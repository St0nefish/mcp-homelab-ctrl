//! Storage/snapshot backends (async).
//!
//! Ported from the legacy homelab-deployer `storage/` — sync→async conversion,
//! `SshClient` replaced by `Arc<dyn SshRunner>` + host/user parameters.

pub mod btrfs;
pub mod directory;
pub mod zfs;

use std::sync::Arc;

use async_trait::async_trait;
use hlctl_core::ssh::SshRunner;

use crate::config::{BtrfsConfig, DirectoriesConfig, ZfsConfig};
use crate::error::DeployError;
use crate::ssh_push::SshPush;

/// Trait for the storage/snapshot backends.  All I/O methods are `async`.
///
/// The sync-only query methods (`supports_snapshots`, `snapshot_prefix`) remain
/// non-async because they perform no I/O and are used in hot-path conditionals.
#[async_trait]
pub trait StorageManager: Send + Sync {
    async fn prepare(&self) -> Result<(), DeployError>;
    async fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<String>, DeployError>;
    /// Roll back to the given set of snapshots.
    ///
    /// All snapshots are attempted; errors are collected and returned as a
    /// single `Err` that names which datasets succeeded and which failed.
    /// Neither ZFS nor btrfs has an atomic multi-dataset rollback primitive —
    /// collecting all results is the practical bound rather than stopping on
    /// first failure.
    async fn rollback(&self, snapshot_ids: &[String]) -> Result<(), DeployError>;
    async fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, DeployError>;
    fn supports_snapshots(&self) -> bool;
    fn snapshot_prefix(&self) -> &str;
    /// List snapshot identifiers for the given prefix, oldest-first.
    ///
    /// Returns `Err` on SSH/infrastructure failures so callers can distinguish
    /// a real communication error from a legitimate "zero snapshots" result.
    async fn list_snapshots_for_prefix(&self, prefix: &str) -> Result<Vec<String>, DeployError>;
}

/// Select and construct the appropriate storage manager for `config`.
///
/// Returns `None` when the config has no storage backend configured.
/// Priority order matches the sync deployer: ZFS > btrfs > directories.
///
/// `ssh_push` is required by `DirectoryStorageManager` for `prepare()`.
/// For ZFS and btrfs, only `runner`, `host`, and `user` are used.
pub fn create_storage_manager(
    zfs: Option<&ZfsConfig>,
    btrfs: Option<&BtrfsConfig>,
    dirs: Option<&DirectoriesConfig>,
    runner: Arc<dyn SshRunner>,
    host: impl Into<String>,
    user: impl Into<String>,
    ssh_push: Option<SshPush>,
) -> Option<Box<dyn StorageManager>> {
    let host = host.into();
    let user = user.into();

    if let Some(zfs_config) = zfs
        && !zfs_config.datasets.is_empty()
    {
        return Some(Box::new(zfs::ZfsManager::new(
            runner,
            host,
            user,
            zfs_config.datasets.clone(),
            Some(zfs_config.snapshots.clone()),
        )));
    }

    if let Some(btrfs_config) = btrfs
        && !btrfs_config.subvolumes.is_empty()
    {
        return Some(Box::new(btrfs::BtrfsManager::new(
            runner,
            host,
            user,
            btrfs_config.subvolumes.clone(),
            Some(btrfs_config.snapshots.clone()),
        )));
    }

    if let Some(dirs_config) = dirs
        && !dirs_config.paths.is_empty()
        && let Some(push) = ssh_push
    {
        return Some(Box::new(directory::DirectoryStorageManager::new(
            push,
            dirs_config.paths.clone(),
        )));
    }

    None
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctl_core::ssh::MockSshRunner;

    use super::*;
    use crate::config::{
        BtrfsConfig, DatasetConfig, DirectoriesConfig, DirectoryConfig, SnapshotRetentionConfig,
        SubvolumeConfig, ZfsConfig,
    };

    fn ok_runner() -> Arc<MockSshRunner> {
        Arc::new(MockSshRunner::new(vec![]))
    }

    #[test]
    fn create_storage_manager_directory_only_returns_some_no_snapshot() {
        let dirs = DirectoriesConfig {
            paths: vec![DirectoryConfig {
                path: "/opt/test".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
                mode: "755".into(),
            }],
        };
        // build an SshPush around the runner
        let runner = ok_runner();
        let push = SshPush::new(
            Arc::clone(&runner) as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
            None,
            true,
        );
        let mgr = create_storage_manager(
            None,
            None,
            Some(&dirs),
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            Some(push),
        );
        assert!(mgr.is_some());
        let mgr = mgr.unwrap();
        assert!(!mgr.supports_snapshots());
    }

    #[test]
    fn create_storage_manager_zfs_returns_some_supports_snapshots() {
        use std::collections::HashMap;
        let dataset = DatasetConfig {
            name: "pool/test".into(),
            mountpoint: "/pool/test".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: HashMap::new(),
        };
        let zfs = ZfsConfig {
            datasets: vec![dataset],
            snapshots: SnapshotRetentionConfig::default(),
        };
        let runner = ok_runner();
        let mgr = create_storage_manager(
            Some(&zfs),
            None,
            None,
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
        );
        assert!(mgr.is_some());
        assert!(mgr.unwrap().supports_snapshots());
    }

    #[test]
    fn create_storage_manager_zfs_takes_precedence_over_directories() {
        use std::collections::HashMap;
        let dataset = DatasetConfig {
            name: "tank/app".into(),
            mountpoint: "/opt/test".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: HashMap::new(),
        };
        let zfs = ZfsConfig {
            datasets: vec![dataset],
            snapshots: SnapshotRetentionConfig::default(),
        };
        let dirs = DirectoriesConfig {
            paths: vec![DirectoryConfig {
                path: "/opt/test".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
                mode: "755".into(),
            }],
        };
        let runner = ok_runner();
        let push = SshPush::new(
            Arc::new(MockSshRunner::new(vec![])) as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
            None,
            true,
        );
        let mgr = create_storage_manager(
            Some(&zfs),
            None,
            Some(&dirs),
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            Some(push),
        );
        assert!(mgr.is_some());
        // ZFS takes precedence → supports snapshots
        assert!(mgr.unwrap().supports_snapshots());
    }

    #[test]
    fn create_storage_manager_btrfs_returns_some_supports_snapshots() {
        let btrfs = BtrfsConfig {
            subvolumes: vec![SubvolumeConfig {
                path: "/data/myapp".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
            }],
            snapshots: SnapshotRetentionConfig::default(),
        };
        let runner = ok_runner();
        let mgr = create_storage_manager(
            None,
            Some(&btrfs),
            None,
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
        );
        assert!(mgr.is_some());
        assert!(mgr.unwrap().supports_snapshots());
    }

    #[test]
    fn create_storage_manager_none_when_all_empty() {
        let runner = ok_runner();
        let mgr = create_storage_manager(
            None,
            None,
            None,
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
        );
        assert!(mgr.is_none());
    }
}
