pub mod btrfs;
pub mod directory;
pub mod zfs;

use crate::config::ProjectConfig;
use crate::error::DeployerError;
use crate::ssh::SshClient;

pub trait StorageManager {
    fn prepare(&self) -> Result<(), DeployerError>;
    fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<String>, DeployerError>;
    fn rollback(&self, snapshot_id: &str) -> Result<(), DeployerError>;
    fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, DeployerError>;
    fn supports_snapshots(&self) -> bool;
    fn snapshot_prefix(&self) -> &str;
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
