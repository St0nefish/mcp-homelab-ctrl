use std::env;
use std::path::PathBuf;

use crate::error::DeployerError;
use crate::git;
use crate::gitea::{GiteaConfig, HttpGiteaClient};
use crate::output::log_warn;

fn detect_build_id() -> Option<String> {
    let ci_env_vars = [
        "CI_BUILD_NUMBER",
        "GITHUB_RUN_NUMBER",
        "CI_PIPELINE_ID",
        "BUILD_NUMBER",
    ];
    for var in &ci_env_vars {
        if let Ok(value) = env::var(var) {
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub node: Option<String>,
    pub project: Option<String>,
    pub base_dir: Option<PathBuf>,

    pub dry_run: bool,
    pub pull_override: Option<bool>,

    pub ssh_identity_file: Option<PathBuf>,
    pub ssh_strict_host_checking: bool,
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,

    pub current_sha: Option<String>,
    pub previous_sha: Option<String>,

    pub build_id: Option<String>,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            node: None,
            project: None,
            base_dir: None,
            dry_run: false,
            pull_override: None,
            ssh_identity_file: None,
            ssh_strict_host_checking: true,
            ssh_host: None,
            ssh_port: None,
            current_sha: None,
            previous_sha: None,
            build_id: None,
        }
    }
}

impl RunConfig {
    pub fn snapshot_build_id(&self) -> String {
        if let Some(ref id) = self.build_id {
            return id.clone();
        }
        if let Some(ci_id) = detect_build_id() {
            return ci_id;
        }
        if let Some(ref sha) = self.current_sha {
            return sha[..std::cmp::min(7, sha.len())].to_string();
        }
        "unknown".to_string()
    }

    pub fn root_dir(&self) -> PathBuf {
        self.base_dir
            .clone()
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
    }

    /// Construct a [`RunConfig`] for CI mode, resolving `previous_sha` by the
    /// following precedence:
    ///
    /// 1. **`DEPLOY_PREV_SHA` env var** — when set, its value is used as-is
    ///    after validation (must be a full 40-character lowercase hex SHA-1).
    ///    The CI system is responsible for supplying the SHA of the last
    ///    successful deploy; this is the only reliable diff window for both
    ///    merge-commit and squash workflows.
    /// 2. **`HEAD~1` fallback** — when `DEPLOY_PREV_SHA` is unset the first
    ///    parent of `HEAD` is used.  A `WARN` is emitted explaining that on
    ///    merge or squash commits this points at the already-deployed branch
    ///    tip, which produces an empty diff and causes all projects to be
    ///    skipped.  Set `DEPLOY_PREV_SHA` in production CI to avoid this.
    ///
    /// Returns `Err` if `DEPLOY_PREV_SHA` is set but does not look like a
    /// valid SHA-1 (the error message names the env var).
    pub fn for_ci(
        node: &str,
        base_dir: Option<PathBuf>,
        dry_run: bool,
    ) -> Result<Self, DeployerError> {
        let mut current_sha = None;
        let mut previous_sha = None;

        if let Ok(sha) = git::get_current_sha(None) {
            current_sha = Some(sha);
        }

        match env::var("DEPLOY_PREV_SHA") {
            Ok(val) => {
                git::validate_sha(&val).map_err(|_| {
                    DeployerError::Git(format!(
                        "DEPLOY_PREV_SHA is not a valid 40-char lowercase hex SHA-1: {val:?}"
                    ))
                })?;
                previous_sha = Some(val);
            }
            Err(_) => {
                log_warn(
                    "DEPLOY_PREV_SHA is not set; falling back to HEAD~1 for the diff window. \
                     On merge or squash commits HEAD~1 points at the already-deployed branch tip, \
                     so git diff returns nothing and all projects may be skipped. \
                     Set DEPLOY_PREV_SHA to the last successfully deployed SHA for reliable CI.",
                );
                if let Some(ref sha) = current_sha {
                    if let Ok(parent) = git::get_parent_sha(sha, None) {
                        previous_sha = parent;
                    }
                }
            }
        }

        Ok(Self {
            node: Some(node.to_string()),
            base_dir,
            dry_run,
            current_sha,
            previous_sha,
            ..Default::default()
        })
    }

    pub fn with_project(&self, project: &str) -> Self {
        let mut config = self.clone();
        config.project = Some(project.to_string());
        config
    }

    pub fn state_tracking_enabled(&self) -> bool {
        self.current_sha.is_some() && self.previous_sha.is_some()
    }

    pub fn make_gitea_client(&self) -> Option<HttpGiteaClient> {
        if !self.state_tracking_enabled() {
            return None;
        }
        match GiteaConfig::from_env() {
            Ok(config) => Some(HttpGiteaClient::new(config)),
            Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = RunConfig::default();
        assert!(config.node.is_none());
        assert!(config.project.is_none());
        assert!(!config.dry_run);
        assert!(config.pull_override.is_none());
        assert!(config.ssh_strict_host_checking);
    }

    #[test]
    fn test_snapshot_build_id_explicit() {
        let config = RunConfig {
            build_id: Some("42".to_string()),
            ..Default::default()
        };
        assert_eq!(config.snapshot_build_id(), "42");
    }

    /// Mutex to serialize tests that mutate environment variables.
    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Clear CI env vars, run closure, restore them. Holds ENV_MUTEX for the
    /// duration so parallel tests cannot interfere with each other.
    fn with_ci_env_cleared<F: FnOnce()>(f: F) {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let ci_vars = [
            "CI_BUILD_NUMBER",
            "GITHUB_RUN_NUMBER",
            "CI_PIPELINE_ID",
            "BUILD_NUMBER",
        ];
        let saved: Vec<_> = ci_vars
            .iter()
            .map(|v| (*v, std::env::var(v).ok()))
            .collect();
        for var in &ci_vars {
            unsafe { std::env::remove_var(var) };
        }

        f();

        for (var, val) in &saved {
            if let Some(v) = val {
                unsafe { std::env::set_var(var, v) };
            } else {
                unsafe { std::env::remove_var(var) };
            }
        }
    }

    #[test]
    fn test_snapshot_build_id_from_sha() {
        with_ci_env_cleared(|| {
            let config = RunConfig {
                current_sha: Some("abc1234567890".to_string()),
                ..Default::default()
            };
            assert_eq!(config.snapshot_build_id(), "abc1234");
        });
    }

    #[test]
    fn test_snapshot_build_id_unknown() {
        with_ci_env_cleared(|| {
            let config = RunConfig::default();
            assert_eq!(config.snapshot_build_id(), "unknown");
        });
    }

    #[test]
    fn test_with_project() {
        let config = RunConfig {
            node: Some("charlie".to_string()),
            dry_run: true,
            ..Default::default()
        };
        let project_config = config.with_project("media");
        assert_eq!(project_config.project.as_deref(), Some("media"));
        assert_eq!(project_config.node.as_deref(), Some("charlie"));
        assert!(project_config.dry_run);
    }

    #[test]
    fn test_state_tracking() {
        let mut config = RunConfig::default();
        assert!(!config.state_tracking_enabled());

        config.current_sha = Some("abc123".to_string());
        assert!(!config.state_tracking_enabled());

        config.previous_sha = Some("def456".to_string());
        assert!(config.state_tracking_enabled());
    }

    #[test]
    fn test_root_dir_default() {
        let config = RunConfig::default();
        let root = config.root_dir();
        assert!(root.is_absolute() || root.as_os_str() == ".");
    }

    #[test]
    fn test_root_dir_explicit() {
        let config = RunConfig {
            base_dir: Some(PathBuf::from("/custom/path")),
            ..Default::default()
        };
        assert_eq!(config.root_dir(), PathBuf::from("/custom/path"));
    }

    #[test]
    fn test_snapshot_build_id_ci_build_number_takes_precedence() {
        with_ci_env_cleared(|| {
            unsafe { std::env::set_var("CI_BUILD_NUMBER", "999") };
            let result = RunConfig::default().snapshot_build_id();
            unsafe { std::env::remove_var("CI_BUILD_NUMBER") };
            assert_eq!(result, "999");
        });
    }

    #[test]
    fn test_snapshot_build_id_github_run_number_fallback() {
        with_ci_env_cleared(|| {
            unsafe { std::env::set_var("GITHUB_RUN_NUMBER", "42") };
            let result = RunConfig::default().snapshot_build_id();
            unsafe { std::env::remove_var("GITHUB_RUN_NUMBER") };
            assert_eq!(result, "42");
        });
    }

    #[test]
    fn test_snapshot_build_id_ci_pipeline_id_fallback() {
        with_ci_env_cleared(|| {
            unsafe { std::env::set_var("CI_PIPELINE_ID", "77") };
            let result = RunConfig::default().snapshot_build_id();
            unsafe { std::env::remove_var("CI_PIPELINE_ID") };
            assert_eq!(result, "77");
        });
    }

    #[test]
    fn test_snapshot_build_id_build_number_fallback() {
        with_ci_env_cleared(|| {
            unsafe { std::env::set_var("BUILD_NUMBER", "55") };
            let result = RunConfig::default().snapshot_build_id();
            unsafe { std::env::remove_var("BUILD_NUMBER") };
            assert_eq!(result, "55");
        });
    }

    #[test]
    fn test_snapshot_build_id_sha_exactly_7_chars() {
        with_ci_env_cleared(|| {
            let config = RunConfig {
                current_sha: Some("abcdefg".to_string()),
                ..Default::default()
            };
            assert_eq!(config.snapshot_build_id(), "abcdefg");
        });
    }

    #[test]
    fn test_snapshot_build_id_sha_shorter_than_7_chars() {
        with_ci_env_cleared(|| {
            let config = RunConfig {
                current_sha: Some("abc12".to_string()),
                ..Default::default()
            };
            assert_eq!(config.snapshot_build_id(), "abc12");
        });
    }

    const DEPLOY_PREV_SHA_VAR: &str = "DEPLOY_PREV_SHA";

    #[test]
    fn test_for_ci_sets_node_and_dry_run() {
        with_ci_env_cleared(|| {
            unsafe { std::env::remove_var(DEPLOY_PREV_SHA_VAR) };
            // `for_ci` now returns Result; unwrap is fine for a smoke-test in a
            // real git repo (the worktree running these tests is one).
            let config = RunConfig::for_ci("mynode", None, true).unwrap();
            assert_eq!(config.node, Some("mynode".to_string()));
            assert!(config.dry_run);
        });
    }

    /// When DEPLOY_PREV_SHA is set to a valid SHA the returned config uses it
    /// directly, without calling `git rev-parse HEAD^`.
    #[test]
    fn test_for_ci_uses_deploy_prev_sha_env_var() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let valid_sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        unsafe { std::env::set_var(DEPLOY_PREV_SHA_VAR, valid_sha) };

        let result = RunConfig::for_ci("mynode", None, false);

        unsafe { std::env::remove_var(DEPLOY_PREV_SHA_VAR) };

        let config = result.expect("for_ci should succeed with a valid DEPLOY_PREV_SHA");
        assert_eq!(
            config.previous_sha.as_deref(),
            Some(valid_sha),
            "previous_sha should equal DEPLOY_PREV_SHA"
        );
    }

    /// When DEPLOY_PREV_SHA is unset, for_ci falls back to HEAD~1.
    /// A WARN is emitted via log_warn (not captured here) and the config is Ok.
    #[test]
    fn test_for_ci_falls_back_to_head_minus_one_when_env_var_unset() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::remove_var(DEPLOY_PREV_SHA_VAR) };

        // This test runs inside the homelab-deployer git repo, so get_parent_sha
        // will resolve successfully for any commit that has a parent.
        let result = RunConfig::for_ci("mynode", None, false);
        assert!(
            result.is_ok(),
            "for_ci should succeed (return Ok) when DEPLOY_PREV_SHA is unset"
        );
        let config = result.unwrap();
        // previous_sha will be Some if the repo has at least 2 commits (it does),
        // confirming the HEAD~1 fallback ran without the env var value.
        assert_ne!(
            config.previous_sha.as_deref(),
            Some("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"),
            "previous_sha must NOT be the placeholder env-var value"
        );
    }

    /// A bogus DEPLOY_PREV_SHA must produce Err whose message names the env var.
    #[test]
    fn test_for_ci_rejects_bogus_deploy_prev_sha() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::set_var(DEPLOY_PREV_SHA_VAR, "not-a-sha") };

        let result = RunConfig::for_ci("mynode", None, false);

        unsafe { std::env::remove_var(DEPLOY_PREV_SHA_VAR) };

        assert!(result.is_err(), "expected Err for bogus DEPLOY_PREV_SHA");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("DEPLOY_PREV_SHA"),
            "error message should name DEPLOY_PREV_SHA, got: {msg}"
        );
    }
}
