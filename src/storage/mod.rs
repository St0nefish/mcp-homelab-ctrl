pub mod btrfs;
pub mod directory;
pub mod zfs;

use crate::config::ProjectConfig;
use crate::error::DeployerError;
use crate::ssh::SshClient;

pub trait StorageManager {
    fn prepare(&self) -> Result<(), DeployerError>;
    fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<String>, DeployerError>;
    /// Roll back to the given set of snapshots.
    ///
    /// All snapshots are attempted; errors are collected and returned as a
    /// single `Err` that names which datasets succeeded and which failed.
    /// ZFS has no atomic multi-dataset rollback primitive — collecting all
    /// results is the practical bound rather than stopping on first failure.
    fn rollback(&self, snapshot_ids: &[String]) -> Result<(), DeployerError>;
    fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, DeployerError>;
    fn supports_snapshots(&self) -> bool;
    fn snapshot_prefix(&self) -> &str;
    /// List snapshot identifiers for the given prefix, oldest-first.
    fn list_snapshots_for_prefix(&self, prefix: &str) -> Vec<String>;
}

pub fn create_storage_manager<'a>(
    config: &ProjectConfig,
    ssh: &'a SshClient,
) -> Option<Box<dyn StorageManager + 'a>> {
    if let Some(ref zfs_config) = config.zfs {
        if !zfs_config.datasets.is_empty() {
            return Some(Box::new(zfs::ZfsManager::new(
                ssh,
                zfs_config.datasets.clone(),
                Some(zfs_config.snapshots.clone()),
            )));
        }
    }
    if let Some(ref btrfs_config) = config.btrfs {
        if !btrfs_config.subvolumes.is_empty() {
            return Some(Box::new(btrfs::BtrfsManager::new(
                ssh,
                btrfs_config.subvolumes.clone(),
                Some(btrfs_config.snapshots.clone()),
            )));
        }
    }
    if let Some(ref dirs_config) = config.directories {
        if !dirs_config.paths.is_empty() {
            return Some(Box::new(directory::DirectoryStorageManager::new(
                ssh,
                dirs_config.paths.clone(),
            )));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::config::{DatasetConfig, SnapshotRetentionConfig, ZfsConfig};
    use crate::test_utils::mock_ssh_client;

    #[test]
    fn test_create_storage_manager_directory_only_returns_some() {
        let config: ProjectConfig = serde_json::from_str(
            r#"{"path": "/opt/test", "directories": {"paths": [{"path": "/opt/test", "owner": "deploy", "group": "deploy"}]}}"#,
        )
        .unwrap();
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = create_storage_manager(&config, &ssh);
        assert!(mgr.is_some());
        let mgr = mgr.unwrap();
        assert!(!mgr.supports_snapshots());
    }

    #[test]
    fn create_storage_manager_zfs_config_returns_some_supports_snapshots() {
        let (ssh, _) = mock_ssh_client(vec![]);

        let dataset = DatasetConfig {
            name: "pool/test".into(),
            mountpoint: "/pool/test".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: HashMap::new(),
        };
        let config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: true,
            path: "/opt/test".into(),
            priority: 1,
            services: vec![],
            zfs: Some(ZfsConfig {
                datasets: vec![dataset],
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            healthcheck: None,
            healthchecks: None,
            version: None,
        };

        let manager = create_storage_manager(&config, &ssh);
        assert!(
            manager.is_some(),
            "expected Some storage manager for ZFS config"
        );
        assert!(
            manager.unwrap().supports_snapshots(),
            "ZFS manager should support snapshots"
        );
    }

    #[test]
    fn test_create_storage_manager_zfs_takes_precedence_over_directories() {
        // Config has both ZFS datasets and directories; ZFS should win.
        let config: ProjectConfig = serde_json::from_str(
            r#"{
            "path": "/opt/test",
            "zfs": {"datasets": [{"name": "tank/app", "mountpoint": "/opt/test"}]},
            "directories": {"paths": [{"path": "/opt/test", "owner": "deploy", "group": "deploy"}]}
        }"#,
        )
        .unwrap();
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = create_storage_manager(&config, &ssh);
        assert!(mgr.is_some());
        let mgr = mgr.unwrap();
        // ZfsManager supports snapshots
        assert!(mgr.supports_snapshots());
    }
}
