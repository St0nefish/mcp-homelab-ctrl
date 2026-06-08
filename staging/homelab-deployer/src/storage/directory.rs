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

    fn rollback(&self, _snapshot_ids: &[String]) -> Result<(), DeployerError> {
        let paths: Vec<&str> = self.directories.iter().map(|d| d.path.as_str()).collect();
        let path_list = if paths.is_empty() {
            "(no directories configured)".to_string()
        } else {
            paths.join(", ")
        };
        Err(DeployerError::NotSupported(format!(
            "directory backend has no rollback capability; manual intervention required at: {path_list}"
        )))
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

    fn list_snapshots_for_prefix(&self, _prefix: &str) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DirectoryConfig;
    use crate::test_utils::{mock_ssh_client, MockResponse};

    fn dir_config(path: &str) -> DirectoryConfig {
        DirectoryConfig {
            path: path.into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            mode: "755".into(),
        }
    }

    fn stat_ok() -> MockResponse {
        MockResponse {
            stdout: "deploy\tdeploy\t755".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    fn stat_fail() -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 1,
        }
    }

    fn mkdir_ok() -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    // --- prepare ---

    #[test]
    fn test_prepare_empty_directories_is_noop() {
        let (ssh, calls) = mock_ssh_client(vec![]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![]);
        let result = mgr.prepare();
        assert!(result.is_ok());
        assert!(calls.lock().unwrap().is_empty());
    }

    #[test]
    fn test_prepare_single_directory_creates_when_missing() {
        // stat fails → mkdir runs
        let (ssh, calls) = mock_ssh_client(vec![stat_fail(), mkdir_ok()]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![dir_config("/opt/test")]);
        mgr.prepare().unwrap();
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2, "expected stat + mkdir commands");
    }

    #[test]
    fn test_prepare_single_directory_skips_when_exists() {
        // stat succeeds → no mkdir
        let (ssh, calls) = mock_ssh_client(vec![stat_ok()]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![dir_config("/opt/test")]);
        mgr.prepare().unwrap();
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1, "expected only stat command");
    }

    #[test]
    fn test_prepare_multiple_directories_calls_prepare_for_each() {
        // Two dirs, both exist: 2 stat calls
        let (ssh, calls) = mock_ssh_client(vec![stat_ok(), stat_ok()]);
        let mgr =
            DirectoryStorageManager::new(&ssh, vec![dir_config("/opt/a"), dir_config("/opt/b")]);
        mgr.prepare().unwrap();
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2, "expected one stat call per directory");
    }

    #[test]
    fn test_prepare_mode_passthrough_to_prepare_directory() {
        // stat fails → mkdir is called; the mkdir command must contain the mode
        let custom_mode = "750";
        let (ssh, calls) = mock_ssh_client(vec![stat_fail(), mkdir_ok()]);
        let mgr = DirectoryStorageManager::new(
            &ssh,
            vec![DirectoryConfig {
                path: "/opt/test".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
                mode: custom_mode.into(),
            }],
        );
        mgr.prepare().unwrap();
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let mkdir_cmd = recorded[1].last().unwrap();
        assert!(
            mkdir_cmd.contains(custom_mode),
            "expected mode '{custom_mode}' in mkdir cmd: {mkdir_cmd}"
        );
    }

    // --- no-op methods ---

    #[test]
    fn test_snapshot_returns_empty_vec() {
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![]);
        let result = mgr.snapshot("pre", "build-1").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_rollback_returns_err_with_no_directories() {
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![]);
        let err = mgr.rollback(&[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no rollback capability"),
            "expected 'no rollback capability' in: {msg}"
        );
    }

    #[test]
    fn test_rollback_returns_err_with_directory_path() {
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![dir_config("/opt/myapp")]);
        let err = mgr.rollback(&["snap-1".to_string()]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("/opt/myapp"),
            "expected path '/opt/myapp' in error message: {msg}"
        );
        assert!(
            msg.contains("no rollback capability"),
            "expected 'no rollback capability' in: {msg}"
        );
    }

    /// #157 R1#10 — rollback must return the NotSupported variant, not Deployment.
    #[test]
    fn test_rollback_returns_not_supported_variant() {
        use crate::error::DeployerError;
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![dir_config("/opt/myapp")]);
        let err = mgr.rollback(&[]).unwrap_err();
        match err {
            DeployerError::NotSupported(_) => {}
            other => panic!("expected DeployerError::NotSupported, got: {other:?}"),
        }
    }

    #[test]
    fn test_cleanup_returns_zero() {
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![]);
        let count = mgr.cleanup("pre", 5).unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn test_supports_snapshots_returns_false() {
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![]);
        assert!(!mgr.supports_snapshots());
    }

    // --- snapshot_prefix ---

    #[test]
    fn test_snapshot_prefix_returns_empty_string() {
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = DirectoryStorageManager::new(&ssh, vec![]);
        assert_eq!(mgr.snapshot_prefix(), "");
    }
}
