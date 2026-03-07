use std::env;
use std::path::PathBuf;

use crate::git;
use crate::gitea::{GiteaClient, GiteaConfig};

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

    pub fn for_ci(node: &str, base_dir: Option<PathBuf>, dry_run: bool) -> Self {
        let mut current_sha = None;
        let mut previous_sha = None;

        if let Ok(sha) = git::get_current_sha(None) {
            if let Ok(parent) = git::get_parent_sha(&sha, None) {
                previous_sha = parent;
            }
            current_sha = Some(sha);
        }

        Self {
            node: Some(node.to_string()),
            base_dir,
            dry_run,
            current_sha,
            previous_sha,
            ..Default::default()
        }
    }

    pub fn with_project(&self, project: &str) -> Self {
        let mut config = self.clone();
        config.project = Some(project.to_string());
        config
    }

    pub fn state_tracking_enabled(&self) -> bool {
        self.current_sha.is_some() && self.previous_sha.is_some()
    }

    pub fn make_gitea_client(&self) -> Option<GiteaClient> {
        if !self.state_tracking_enabled() {
            return None;
        }
        match GiteaConfig::from_env() {
            Ok(config) => Some(GiteaClient::new(config)),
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

    /// Clear CI env vars, run closure, restore them
    unsafe fn with_ci_env_cleared<F: FnOnce()>(f: F) {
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
            }
        }
    }

    #[test]
    fn test_snapshot_build_id_from_sha() {
        unsafe {
            with_ci_env_cleared(|| {
                let config = RunConfig {
                    current_sha: Some("abc1234567890".to_string()),
                    ..Default::default()
                };
                assert_eq!(config.snapshot_build_id(), "abc1234");
            });
        }
    }

    #[test]
    fn test_snapshot_build_id_unknown() {
        unsafe {
            with_ci_env_cleared(|| {
                let config = RunConfig::default();
                assert_eq!(config.snapshot_build_id(), "unknown");
            });
        }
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
        assert!(root.is_absolute() || root == PathBuf::from("."));
    }

    #[test]
    fn test_root_dir_explicit() {
        let config = RunConfig {
            base_dir: Some(PathBuf::from("/custom/path")),
            ..Default::default()
        };
        assert_eq!(config.root_dir(), PathBuf::from("/custom/path"));
    }
}
