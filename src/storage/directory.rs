use crate::config::DirectoryConfig;
use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

use super::StorageManager;

pub struct DirectoryStorageManager<'a> {
    ssh: &'a SshClient,
    directories: Vec<DirectoryConfig>,
}

impl<'a> DirectoryStorageManager<'a> {
    pub fn new(ssh: &'a SshClient, directories: Vec<DirectoryConfig>) -> Self {
        Self { ssh, directories }
    }
}

impl StorageManager for DirectoryStorageManager<'_> {
    fn prepare(&self) -> Result<(), DeployerError> {
        if self.directories.is_empty() {
            return Ok(());
        }

        output::log_step(&format!(
            "Preparing {} directory(s)...",
            self.directories.len()
        ));

        for dir_config in &self.directories {
            self.ssh.prepare_directory(
                &dir_config.path,
                &dir_config.owner,
                &dir_config.group,
                Some(&dir_config.mode),
            )?;
        }

        Ok(())
    }

    fn snapshot(&self, _prefix: &str, _build_id: &str) -> Result<Vec<String>, DeployerError> {
        Ok(Vec::new())
    }

    fn rollback(&self, _snapshot_id: &str) -> Result<(), DeployerError> {
        Ok(())
    }

    fn cleanup(&self, _prefix: &str, _keep: u32) -> Result<u32, DeployerError> {
        Ok(0)
    }

    fn supports_snapshots(&self) -> bool {
        false
    }

    fn snapshot_prefix(&self) -> &str {
        ""
    }
}
