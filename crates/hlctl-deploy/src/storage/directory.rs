//! Directory (no-snapshot) storage backend — async port of
//! the legacy homelab-deployer `storage/directory.rs`.
//!
//! `prepare()` delegates to `SshPush::prepare_directory`.
//! `snapshot`, `cleanup`, and `list_snapshots_for_prefix` are no-ops.
//! `rollback` returns `DeployError::NotSupported`.
//! `supports_snapshots` returns `false`.

use async_trait::async_trait;

use super::StorageManager;
use crate::config::DirectoryConfig;
use crate::error::DeployError;
use crate::output;
use crate::ssh_push::SshPush;

pub struct DirectoryStorageManager {
    push: SshPush,
    directories: Vec<DirectoryConfig>,
}

impl DirectoryStorageManager {
    pub fn new(push: SshPush, directories: Vec<DirectoryConfig>) -> Self {
        Self { push, directories }
    }
}

#[async_trait]
impl StorageManager for DirectoryStorageManager {
    async fn prepare(&self) -> Result<(), DeployError> {
        if self.directories.is_empty() {
            return Ok(());
        }

        output::log_step(&format!(
            "Preparing {} directory(s)...",
            self.directories.len()
        ));

        for dir_config in &self.directories {
            self.push
                .prepare_directory(
                    &dir_config.path,
                    &dir_config.owner,
                    &dir_config.group,
                    Some(&dir_config.mode),
                )
                .await?;
        }

        Ok(())
    }

    async fn snapshot(&self, _prefix: &str, _build_id: &str) -> Result<Vec<String>, DeployError> {
        Ok(Vec::new())
    }

    async fn rollback(&self, _snapshot_ids: &[String]) -> Result<(), DeployError> {
        let paths: Vec<&str> = self.directories.iter().map(|d| d.path.as_str()).collect();
        let path_list = if paths.is_empty() {
            "(no directories configured)".to_string()
        } else {
            paths.join(", ")
        };
        Err(DeployError::NotSupported(format!(
            "directory backend has no rollback capability; manual intervention required at: {path_list}"
        )))
    }

    async fn cleanup(&self, _prefix: &str, _keep: u32) -> Result<u32, DeployError> {
        Ok(0)
    }

    fn supports_snapshots(&self) -> bool {
        false
    }

    fn snapshot_prefix(&self) -> &str {
        ""
    }

    async fn list_snapshots_for_prefix(&self, _prefix: &str) -> Result<Vec<String>, DeployError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctl_core::error::SshError;
    use hlctl_core::ssh::{MockSshRunner, SshOutput, SshRunner};

    use super::*;
    use crate::config::DirectoryConfig;
    use crate::error::DeployError;
    use crate::ssh_push::SshPush;

    fn dir_config(path: &str) -> DirectoryConfig {
        DirectoryConfig {
            path: path.into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            mode: "755".into(),
        }
    }

    fn make_push(runner: Arc<MockSshRunner>) -> SshPush {
        SshPush::new(
            runner as Arc<dyn SshRunner>,
            "test-host",
            "deploy",
            None,
            None,
            true,
        )
    }

    fn stat_ok() -> Result<SshOutput, SshError> {
        Ok(SshOutput {
            stdout: "deploy\tdeploy\t755".to_string(),
            stderr: String::new(),
            exit_code: 0,
        })
    }

    fn stat_fail() -> Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "test-host".into(),
            code: 1,
            stderr: String::new(),
        })
    }

    fn mkdir_ok() -> Result<SshOutput, SshError> {
        Ok(SshOutput::ok(""))
    }

    // --- prepare ---

    #[tokio::test]
    async fn test_prepare_empty_directories_is_noop() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![]);
        let result = mgr.prepare().await;
        assert!(result.is_ok());
        assert!(runner.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn test_prepare_single_directory_creates_when_missing() {
        // stat fails → mkdir runs
        let runner = Arc::new(MockSshRunner::new(vec![stat_fail(), mkdir_ok()]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![dir_config("/opt/test")]);
        mgr.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2, "expected stat + mkdir commands");
    }

    #[tokio::test]
    async fn test_prepare_single_directory_skips_when_exists() {
        // stat succeeds → no mkdir
        let runner = Arc::new(MockSshRunner::new(vec![stat_ok()]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![dir_config("/opt/test")]);
        mgr.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 1, "expected only stat command");
    }

    #[tokio::test]
    async fn test_prepare_multiple_directories_calls_prepare_for_each() {
        // Two dirs, both exist: 2 stat calls
        let runner = Arc::new(MockSshRunner::new(vec![stat_ok(), stat_ok()]));
        let push = make_push(Arc::clone(&runner));
        let mgr =
            DirectoryStorageManager::new(push, vec![dir_config("/opt/a"), dir_config("/opt/b")]);
        mgr.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2, "expected one stat call per directory");
    }

    #[tokio::test]
    async fn test_prepare_mode_passthrough_to_prepare_directory() {
        // stat fails → mkdir is called; the mkdir command must contain the mode
        let custom_mode = "750";
        let runner = Arc::new(MockSshRunner::new(vec![stat_fail(), mkdir_ok()]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(
            push,
            vec![DirectoryConfig {
                path: "/opt/test".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
                mode: custom_mode.into(),
            }],
        );
        mgr.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2);
        let mkdir_cmd = &recorded[1].2;
        assert!(
            mkdir_cmd.contains(custom_mode),
            "expected mode '{custom_mode}' in mkdir cmd: {mkdir_cmd}"
        );
    }

    // --- no-op methods ---

    #[tokio::test]
    async fn test_snapshot_returns_empty_vec() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![]);
        let result = mgr.snapshot("pre", "build-1").await.unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_rollback_returns_err_with_no_directories() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![]);
        let err = mgr.rollback(&[]).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no rollback capability"),
            "expected 'no rollback capability' in: {msg}"
        );
    }

    #[tokio::test]
    async fn test_rollback_returns_err_with_directory_path() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![dir_config("/opt/myapp")]);
        let err = mgr.rollback(&["snap-1".to_string()]).await.unwrap_err();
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

    /// rollback must return the NotSupported variant, not Deployment.
    #[tokio::test]
    async fn test_rollback_returns_not_supported_variant() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![dir_config("/opt/myapp")]);
        let err = mgr.rollback(&[]).await.unwrap_err();
        match err {
            DeployError::NotSupported(_) => {}
            other => panic!("expected DeployError::NotSupported, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_cleanup_returns_zero() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![]);
        let count = mgr.cleanup("pre", 5).await.unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn test_supports_snapshots_returns_false() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![]);
        assert!(!mgr.supports_snapshots());
    }

    #[tokio::test]
    async fn test_snapshot_prefix_returns_empty_string() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = DirectoryStorageManager::new(push, vec![]);
        assert_eq!(mgr.snapshot_prefix(), "");
    }
}
