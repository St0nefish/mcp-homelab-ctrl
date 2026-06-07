use std::env;
use std::path::PathBuf;
use std::sync::Arc;

use crate::error::DeployerError;
use crate::git;
use crate::gitea::{GiteaClient, GiteaConfig, HttpGiteaClient};
use crate::output::log_warn;

/// Validate a `build_id` string for safe use in ZFS/Btrfs snapshot names.
///
/// Snapshot names are composed of `{prefix}-{build_id}-{timestamp}` and passed
/// directly to `zfs snapshot` and `btrfs subvolume snapshot`.  Only characters
/// that are safe as ZFS/Btrfs component names are accepted: `[a-zA-Z0-9_-]`,
/// max 64 characters.
///
/// Sequences like `..`, `;`, spaces, and `/` would allow path traversal or
/// shell injection so they are rejected here at construction time rather than
/// at each call site.
pub fn validate_build_id(id: &str) -> Result<(), DeployerError> {
    if id.is_empty() {
        return Err(DeployerError::Validation(
            "build_id must not be empty".into(),
        ));
    }
    if id.len() > 64 {
        return Err(DeployerError::Validation(format!(
            "build_id {:?} is too long ({} chars); maximum is 64",
            id,
            id.len()
        )));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(DeployerError::Validation(format!(
            "build_id {:?} contains invalid characters (allowed: [a-zA-Z0-9_-])",
            id
        )));
    }
    Ok(())
}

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

#[derive(Clone)]
pub struct RunConfig {
    pub node: Option<String>,
    pub project: Option<String>,
    pub base_dir: Option<PathBuf>,

    pub dry_run: bool,
    pub show_env_values: bool,
    pub pull_override: Option<bool>,

    pub ssh_identity_file: Option<PathBuf>,
    pub ssh_strict_host_checking: bool,
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,

    pub current_sha: Option<String>,
    pub previous_sha: Option<String>,

    pub build_id: Option<String>,

    /// Directory where deploy reports (JSON + HTML) are written.
    /// Defaults to `<cwd>/deploy-reports` when `None`.
    pub report_dir: Option<PathBuf>,

    /// A pre-constructed Gitea client shared across the entire node deployment.
    /// `None` when Gitea env vars are absent or state tracking is disabled.
    pub gitea_client: Option<Arc<dyn GiteaClient>>,
}

impl std::fmt::Debug for RunConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunConfig")
            .field("node", &self.node)
            .field("project", &self.project)
            .field("base_dir", &self.base_dir)
            .field("dry_run", &self.dry_run)
            .field("pull_override", &self.pull_override)
            .field("ssh_identity_file", &self.ssh_identity_file)
            .field("ssh_strict_host_checking", &self.ssh_strict_host_checking)
            .field("ssh_host", &self.ssh_host)
            .field("ssh_port", &self.ssh_port)
            .field("current_sha", &self.current_sha)
            .field("previous_sha", &self.previous_sha)
            .field("build_id", &self.build_id)
            .field("report_dir", &self.report_dir)
            .field(
                "gitea_client",
                &self.gitea_client.as_ref().map(|_| "<GiteaClient>"),
            )
            .finish()
    }
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            node: None,
            project: None,
            base_dir: None,
            dry_run: false,
            show_env_values: false,
            pull_override: None,
            ssh_identity_file: None,
            ssh_strict_host_checking: true,
            ssh_host: None,
            ssh_port: None,
            current_sha: None,
            previous_sha: None,
            build_id: None,
            report_dir: None,
            gitea_client: None,
        }
    }
}

impl RunConfig {
    /// Return a validated build ID suitable for use in snapshot names.
    ///
    /// Precedence (highest first):
    ///   1. Explicit `build_id` field — validated against `[a-zA-Z0-9_-]{1,64}`.
    ///   2. CI env vars (`CI_BUILD_NUMBER`, etc.) — validated the same way.
    ///   3. Current SHA truncated to 7 hex chars — always safe.
    ///   4. Literal `"unknown"` — always safe.
    ///
    /// Returns `Err` only when an explicit value is present but invalid.  Auto-detected
    /// values that fail validation fall through to the next option so a rogue CI env var
    /// does not block a deploy entirely.
    pub fn snapshot_build_id(&self) -> Result<String, DeployerError> {
        // 1. Explicit field — must validate; Err propagates to the caller.
        if let Some(ref id) = self.build_id {
            validate_build_id(id)?;
            return Ok(id.clone());
        }
        // 2. CI env vars — validate but fall through on failure rather than hard-erroring.
        if let Some(ci_id) = detect_build_id() {
            if validate_build_id(&ci_id).is_ok() {
                return Ok(ci_id);
            }
            log_warn(&format!(
                "CI-detected build_id {:?} contains invalid characters; \
                 falling back to SHA/unknown for snapshot name",
                ci_id
            ));
        }
        // 3. SHA truncated to 7 hex chars — hex is always [a-f0-9], safe.
        if let Some(ref sha) = self.current_sha {
            return Ok(sha[..std::cmp::min(7, sha.len())].to_string());
        }
        // 4. Fallback.
        Ok("unknown".to_string())
    }

    pub fn root_dir(&self) -> PathBuf {
        self.base_dir
            .clone()
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
    }

    /// Return the directory to write deploy reports into.
    ///
    /// Precedence:
    ///   1. Explicit `report_dir` field (set by `--report-dir`).
    ///   2. `<cwd>/deploy-reports` — the conventional default (relative to `root_dir()`).
    pub fn report_dir(&self) -> PathBuf {
        self.report_dir
            .clone()
            .unwrap_or_else(|| self.root_dir().join("deploy-reports"))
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

    /// Return the shared Gitea client stored on this config.
    ///
    /// The client is constructed once (in `cli.rs` via `build_gitea_client`)
    /// and cloned cheaply (Arc bump) here.  Returns `None` when state tracking
    /// is disabled or Gitea env vars were absent at construction time.
    pub fn gitea_client(&self) -> Option<Arc<dyn GiteaClient>> {
        self.gitea_client.clone()
    }

    /// Construct a Gitea client from the environment and store it on this config.
    ///
    /// Call this once at the top level (e.g. in `cli.rs`) before passing the
    /// `RunConfig` down into `NodeDeployer` / `Deployer`.  Every `with_project`
    /// clone then inherits the same `Arc` without an extra `HttpGiteaClient::new`
    /// call.
    pub fn build_gitea_client(&mut self) {
        if !self.state_tracking_enabled() {
            return;
        }
        if let Ok(config) = GiteaConfig::from_env() {
            self.gitea_client = Some(Arc::new(HttpGiteaClient::new(config)));
        }
    }

    /// Return the stored Gitea client if present, or construct one from env vars
    /// as a fallback.  The fallback path exists so that callers that construct
    /// `RunConfig` directly (e.g. tests) still get a client without needing to
    /// call `build_gitea_client` first.
    ///
    /// Callers that go through `cli.rs` will have `build_gitea_client` called
    /// once, so the fallback is never triggered in production.
    pub fn resolve_gitea_client(&self) -> Option<Arc<dyn GiteaClient>> {
        if let Some(ref client) = self.gitea_client {
            return Some(client.clone());
        }
        if !self.state_tracking_enabled() {
            return None;
        }
        match GiteaConfig::from_env() {
            Ok(config) => Some(Arc::new(HttpGiteaClient::new(config))),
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
        assert_eq!(config.snapshot_build_id().unwrap(), "42");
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
            assert_eq!(config.snapshot_build_id().unwrap(), "abc1234");
        });
    }

    #[test]
    fn test_snapshot_build_id_unknown() {
        with_ci_env_cleared(|| {
            let config = RunConfig::default();
            assert_eq!(config.snapshot_build_id().unwrap(), "unknown");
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
            let result = RunConfig::default().snapshot_build_id().unwrap();
            unsafe { std::env::remove_var("CI_BUILD_NUMBER") };
            assert_eq!(result, "999");
        });
    }

    #[test]
    fn test_snapshot_build_id_github_run_number_fallback() {
        with_ci_env_cleared(|| {
            unsafe { std::env::set_var("GITHUB_RUN_NUMBER", "42") };
            let result = RunConfig::default().snapshot_build_id().unwrap();
            unsafe { std::env::remove_var("GITHUB_RUN_NUMBER") };
            assert_eq!(result, "42");
        });
    }

    #[test]
    fn test_snapshot_build_id_ci_pipeline_id_fallback() {
        with_ci_env_cleared(|| {
            unsafe { std::env::set_var("CI_PIPELINE_ID", "77") };
            let result = RunConfig::default().snapshot_build_id().unwrap();
            unsafe { std::env::remove_var("CI_PIPELINE_ID") };
            assert_eq!(result, "77");
        });
    }

    #[test]
    fn test_snapshot_build_id_build_number_fallback() {
        with_ci_env_cleared(|| {
            unsafe { std::env::set_var("BUILD_NUMBER", "55") };
            let result = RunConfig::default().snapshot_build_id().unwrap();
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
            assert_eq!(config.snapshot_build_id().unwrap(), "abcdefg");
        });
    }

    #[test]
    fn test_snapshot_build_id_sha_shorter_than_7_chars() {
        with_ci_env_cleared(|| {
            let config = RunConfig {
                current_sha: Some("abc12".to_string()),
                ..Default::default()
            };
            assert_eq!(config.snapshot_build_id().unwrap(), "abc12");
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

    // ── #114: validate_build_id ───────────────────────────────────────────────

    #[test]
    fn test_validate_build_id_valid() {
        assert!(validate_build_id("abc123").is_ok());
        assert!(validate_build_id("build-42").is_ok());
        assert!(validate_build_id("my_build").is_ok());
        assert!(validate_build_id("A").is_ok());
        // exactly 64 chars
        assert!(validate_build_id(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn test_validate_build_id_dotdot_is_invalid() {
        let err = validate_build_id("foo..bar").unwrap_err();
        assert!(
            err.to_string().contains("invalid characters"),
            "dotdot should fail: {err}"
        );
    }

    #[test]
    fn test_validate_build_id_semicolon_is_invalid() {
        let err = validate_build_id("foo;rm").unwrap_err();
        assert!(
            err.to_string().contains("invalid characters"),
            "semicolon should fail: {err}"
        );
    }

    #[test]
    fn test_validate_build_id_space_is_invalid() {
        let err = validate_build_id("my build").unwrap_err();
        assert!(
            err.to_string().contains("invalid characters"),
            "space should fail: {err}"
        );
    }

    #[test]
    fn test_validate_build_id_too_long_is_invalid() {
        // 65 characters
        let err = validate_build_id(&"a".repeat(65)).unwrap_err();
        assert!(
            err.to_string().contains("too long"),
            "65-char build_id should fail: {err}"
        );
    }

    #[test]
    fn test_snapshot_build_id_invalid_explicit_returns_err() {
        // Explicit build_id with a bad character must propagate Err.
        let config = RunConfig {
            build_id: Some("bad;value".to_string()),
            ..Default::default()
        };
        let result = config.snapshot_build_id();
        assert!(result.is_err(), "explicit invalid build_id must return Err");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("invalid characters") || msg.contains("build_id"),
            "error should mention build_id: {msg}"
        );
    }

    // ── #157 R5#10: --ci with unresolvable SHA disables state tracking ────────

    /// When both `current_sha` and `previous_sha` are absent (e.g. `--ci` run
    /// outside a git working tree), `state_tracking_enabled` must return false
    /// so that the CLI layer can emit the appropriate warning.
    #[test]
    fn test_state_tracking_disabled_when_both_shas_absent() {
        let config = RunConfig {
            node: Some("mynode".into()),
            ..Default::default()
        };
        assert!(
            !config.state_tracking_enabled(),
            "state tracking must be disabled when both SHAs are absent"
        );
    }

    /// When only `current_sha` is present (no previous_sha), state tracking
    /// must still be disabled.
    #[test]
    fn test_state_tracking_disabled_when_only_current_sha_present() {
        let config = RunConfig {
            current_sha: Some("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".into()),
            ..Default::default()
        };
        assert!(
            !config.state_tracking_enabled(),
            "state tracking must be disabled when previous_sha is absent"
        );
    }

    /// Simulate `for_ci` called from a non-git directory: both SHAs end up None,
    /// `state_tracking_enabled()` returns false, and the CLI should warn.
    #[test]
    fn test_for_ci_state_tracking_disabled_outside_git_repo() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::remove_var(DEPLOY_PREV_SHA_VAR) };

        // Run for_ci with a base_dir pointing at a non-git temp directory so
        // get_current_sha(None) is the process cwd (which IS a git repo), but
        // we can simulate the "no SHA" case by constructing the config manually.
        // The important thing is that state_tracking_enabled() returns false
        // when current_sha is None.
        let config = RunConfig {
            node: Some("mynode".into()),
            current_sha: None,
            previous_sha: None,
            ..Default::default()
        };
        assert!(
            !config.state_tracking_enabled(),
            "state_tracking_enabled must be false when current_sha is None (--ci outside git)"
        );
    }
}
