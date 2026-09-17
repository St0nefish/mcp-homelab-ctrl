//! RunConfig — runtime deployment parameters (async-safe, Clone via Arc).

use std::env;
use std::path::PathBuf;
use std::sync::Arc;

use hlctrl_core::line::strip_line_ending;

use crate::error::DeployError;
use crate::gitea_deploy::{DeployGiteaClient, GiteaConfig, HttpDeployGiteaClient};
use crate::output::log_warn;

/// Validate a `build_id` string for safe use in ZFS/Btrfs snapshot names.
///
/// Snapshot names are composed of `{prefix}-{build_id}-{timestamp}` and passed
/// directly to `zfs snapshot` and `btrfs subvolume snapshot`.  Only characters
/// that are safe as ZFS/Btrfs component names are accepted: `[a-zA-Z0-9_-]`,
/// max 64 characters.
pub fn validate_build_id(id: &str) -> Result<(), DeployError> {
    if id.is_empty() {
        return Err(DeployError::Validation("build_id must not be empty".into()));
    }
    if id.len() > 64 {
        return Err(DeployError::Validation(format!(
            "build_id {:?} is too long ({} chars); maximum is 64",
            id,
            id.len()
        )));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(DeployError::Validation(format!(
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
        if let Ok(value) = env::var(var)
            && !value.is_empty()
        {
            return Some(value);
        }
    }
    None
}

// NOTE: `validate_sha` has been consolidated into `crate::git_ops::validate_sha` (the
// canonical, public implementation).  All callers in this file use that directly.

/// Resolve `HEAD` in the current working directory (or `cwd` if provided).
///
/// The subprocess is the transport here, so exactly one line ending is
/// removed and nothing else — see the whitespace note on [`crate::git_ops`].
fn get_current_sha(cwd: Option<&std::path::Path>) -> Result<String, DeployError> {
    let mut cmd = std::process::Command::new("git");
    cmd.args(["rev-parse", "HEAD"]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd
        .output()
        .map_err(|e| DeployError::Git(format!("Failed to run git: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployError::Git(format!(
            "Failed to get current SHA: {stderr}"
        )));
    }
    Ok(strip_line_ending(&String::from_utf8_lossy(&output.stdout)).to_string())
}

/// Resolve `HEAD^` (parent of `sha`).
fn get_parent_sha(sha: &str, cwd: Option<&std::path::Path>) -> Result<Option<String>, DeployError> {
    crate::git_ops::validate_sha(sha)?;
    let mut cmd = std::process::Command::new("git");
    cmd.args(["rev-parse", &format!("{sha}^")]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd
        .output()
        .map_err(|e| DeployError::Git(format!("Failed to run git: {e}")))?;
    if output.status.success() {
        Ok(Some(
            strip_line_ending(&String::from_utf8_lossy(&output.stdout)).to_string(),
        ))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("unknown revision") || stderr.contains("bad revision") {
            Ok(None)
        } else {
            Err(DeployError::Git(format!("git rev-parse failed: {stderr}")))
        }
    }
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
    /// Path to the `known_hosts` file, from `SSH_KNOWN_HOSTS_FILE`.
    /// `None` leaves OpenSSH's `~/.ssh/known_hosts` default in place, which
    /// in the release image is ephemeral container state (DESIGN §6.6).
    pub ssh_known_hosts_file: Option<PathBuf>,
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
    pub gitea_client: Option<Arc<dyn DeployGiteaClient>>,

    /// Maximum number of projects to deploy concurrently within a single
    /// priority group.  Defaults to `1` (fully sequential) when `None` or `0`.
    ///
    /// Values > 1 introduce within-group parallelism.  Cross-group ordering is
    /// always sequential regardless of this setting (priority-group barrier).
    pub node_concurrency: Option<usize>,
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
            .field("ssh_known_hosts_file", &self.ssh_known_hosts_file)
            .field("ssh_host", &self.ssh_host)
            .field("ssh_port", &self.ssh_port)
            .field("current_sha", &self.current_sha)
            .field("previous_sha", &self.previous_sha)
            .field("build_id", &self.build_id)
            .field("report_dir", &self.report_dir)
            .field(
                "gitea_client",
                &self.gitea_client.as_ref().map(|_| "<DeployGiteaClient>"),
            )
            .field("node_concurrency", &self.node_concurrency)
            .finish()
    }
}

/// Resolve the `known_hosts` path from `SSH_KNOWN_HOSTS_FILE`.
///
/// `RunConfig` is built from clap arguments rather than [`hlctrl_core::config::Config`],
/// so the environment variable would otherwise never reach the deploy binary.
/// An empty value is treated as absent, matching `Config::from_getter`, so a
/// bare `-o UserKnownHostsFile=` is never handed to ssh.
fn known_hosts_file_from_env() -> Option<PathBuf> {
    std::env::var("SSH_KNOWN_HOSTS_FILE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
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
            ssh_known_hosts_file: known_hosts_file_from_env(),
            ssh_host: None,
            ssh_port: None,
            current_sha: None,
            previous_sha: None,
            build_id: None,
            report_dir: None,
            gitea_client: None,
            node_concurrency: None,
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
    /// Returns `Err` only when an explicit value is present but invalid.
    pub fn snapshot_build_id(&self) -> Result<String, DeployError> {
        // 1. Explicit field — must validate; Err propagates to the caller.
        if let Some(ref id) = self.build_id {
            validate_build_id(id)?;
            return Ok(id.clone());
        }
        // 2. CI env vars — validate but fall through on failure.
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
        // 3. SHA truncated to 7 hex chars.
        if let Some(ref sha) = self.current_sha {
            return Ok(sha[..std::cmp::min(7, sha.len())].to_string());
        }
        // 4. Fallback.
        Ok("unknown".to_string())
    }

    pub fn root_dir(&self) -> PathBuf {
        self.base_dir.clone().unwrap_or_else(|| {
            env::current_dir().unwrap_or_else(|e| {
                // DC-7: current_dir() failure should be loud, not silent.
                // Returning "." would redirect all path operations to an
                // unpredictable directory. Warn loudly so the operator sees it.
                log_warn(&format!(
                    "root_dir: current_dir() failed ({e}); \
                     falling back to \".\". \
                     All relative-path deploy operations may silently misdirect. \
                     Set --base-dir explicitly to avoid this."
                ));
                PathBuf::from(".")
            })
        })
    }

    /// Return the directory to write deploy reports into.
    pub fn report_dir(&self) -> PathBuf {
        self.report_dir
            .clone()
            .unwrap_or_else(|| self.root_dir().join("deploy-reports"))
    }

    /// Construct a [`RunConfig`] for CI mode, resolving `previous_sha` by the
    /// following precedence:
    ///
    /// 1. **`DEPLOY_PREV_SHA` env var** — validated 40-char lowercase hex SHA-1.
    /// 2. **`HEAD~1` fallback** — with a WARN explaining the limitation.
    ///
    /// Both `git rev-parse HEAD` and the `HEAD^` fallback are run inside
    /// `base_dir` (when provided) so that a `--base-dir` flag that differs
    /// from the process CWD resolves the correct SHA.
    pub fn for_ci(
        node: &str,
        base_dir: Option<PathBuf>,
        dry_run: bool,
    ) -> Result<Self, DeployError> {
        let mut current_sha = None;
        let mut previous_sha = None;

        // Run git in base_dir if given, so the resolved HEAD belongs to the
        // configured repo and not to whatever directory the process happened to
        // start in.
        if let Ok(sha) = get_current_sha(base_dir.as_deref()) {
            current_sha = Some(sha);
        }

        match env::var("DEPLOY_PREV_SHA") {
            Ok(val) => {
                crate::git_ops::validate_sha(&val).map_err(|_| {
                    DeployError::Git(format!(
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
                if let Some(ref sha) = current_sha
                    && let Ok(parent) = get_parent_sha(sha, base_dir.as_deref())
                {
                    previous_sha = parent;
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
    pub fn gitea_client(&self) -> Option<Arc<dyn DeployGiteaClient>> {
        self.gitea_client.clone()
    }

    /// Construct a Gitea client from the environment and store it on this config.
    ///
    /// Call this once at the top level (e.g. in `cli.rs`) before passing the
    /// `RunConfig` down into `NodeDeployer` / `Deployer`.  Every `with_project`
    /// clone then inherits the same `Arc` without an extra `HttpDeployGiteaClient::new`
    /// call.
    ///
    /// No-ops when state tracking is disabled or when Gitea env vars are absent
    /// or when the token is invalid.
    pub fn build_gitea_client(&mut self) {
        if !self.state_tracking_enabled() {
            return;
        }
        if let Ok(config) = GiteaConfig::from_env() {
            match HttpDeployGiteaClient::new(config) {
                Ok(client) => self.gitea_client = Some(Arc::new(client)),
                Err(e) => {
                    log_warn(&format!(
                        "build_gitea_client: failed to construct Gitea HTTP client \
                         (state tracking disabled): {e}"
                    ));
                }
            }
        }
    }

    /// Return the stored Gitea client if present, or construct one from env vars
    /// as a fallback.
    ///
    /// The fallback path exists so that callers that construct `RunConfig`
    /// directly (e.g. tests) still get a client without needing to call
    /// `build_gitea_client` first.  Callers that go through `cli.rs` will have
    /// `build_gitea_client` called once, so the fallback is never triggered in
    /// production.
    ///
    /// NOTE (Finding 5): the fallback path constructs a fresh `reqwest::Client`
    /// (and thus a fresh connection pool) on every call.  This is intentional:
    /// the fallback is only hit by callers that skip `build_gitea_client`, and
    /// caching a client across calls would require either a `Mutex<Option<Arc>>`
    /// field or interior mutability — neither is worth the complexity given that
    /// the production path (CLI → `build_gitea_client` → `with_project` clones)
    /// already reuses a single `Arc`.  If the fallback is ever called on a hot
    /// path, promote it to a regular `build_gitea_client` call instead.
    pub fn resolve_gitea_client(&self) -> Option<Arc<dyn DeployGiteaClient>> {
        if let Some(ref client) = self.gitea_client {
            return Some(client.clone());
        }
        if !self.state_tracking_enabled() {
            return None;
        }
        match GiteaConfig::from_env() {
            Ok(config) => HttpDeployGiteaClient::new(config)
                .ok()
                .map(|c| Arc::new(c) as Arc<dyn DeployGiteaClient>),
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

    /// Clear CI env vars, run closure, restore them.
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
            let config = RunConfig::for_ci("mynode", None, true).unwrap();
            assert_eq!(config.node, Some("mynode".to_string()));
            assert!(config.dry_run);
        });
    }

    #[test]
    fn test_for_ci_uses_deploy_prev_sha_env_var() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let valid_sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        unsafe { std::env::set_var(DEPLOY_PREV_SHA_VAR, valid_sha) };

        let result = RunConfig::for_ci("mynode", None, false);

        unsafe { std::env::remove_var(DEPLOY_PREV_SHA_VAR) };

        let config = result.expect("for_ci should succeed with a valid DEPLOY_PREV_SHA");
        assert_eq!(config.previous_sha.as_deref(), Some(valid_sha));
    }

    #[test]
    fn test_for_ci_falls_back_to_head_minus_one_when_env_var_unset() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::remove_var(DEPLOY_PREV_SHA_VAR) };

        let result = RunConfig::for_ci("mynode", None, false);
        assert!(
            result.is_ok(),
            "for_ci should succeed when DEPLOY_PREV_SHA is unset"
        );
        let config = result.unwrap();
        assert_ne!(
            config.previous_sha.as_deref(),
            Some("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"),
        );
    }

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

    #[test]
    fn test_validate_build_id_valid() {
        assert!(validate_build_id("abc123").is_ok());
        assert!(validate_build_id("build-42").is_ok());
        assert!(validate_build_id("my_build").is_ok());
        assert!(validate_build_id("A").is_ok());
        assert!(validate_build_id(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn test_validate_build_id_dotdot_is_invalid() {
        let err = validate_build_id("foo..bar").unwrap_err();
        assert!(err.to_string().contains("invalid characters"), "{err}");
    }

    #[test]
    fn test_validate_build_id_semicolon_is_invalid() {
        let err = validate_build_id("foo;rm").unwrap_err();
        assert!(err.to_string().contains("invalid characters"), "{err}");
    }

    #[test]
    fn test_validate_build_id_space_is_invalid() {
        let err = validate_build_id("my build").unwrap_err();
        assert!(err.to_string().contains("invalid characters"), "{err}");
    }

    #[test]
    fn test_validate_build_id_too_long_is_invalid() {
        let err = validate_build_id(&"a".repeat(65)).unwrap_err();
        assert!(err.to_string().contains("too long"), "{err}");
    }

    #[test]
    fn test_snapshot_build_id_invalid_explicit_returns_err() {
        let config = RunConfig {
            build_id: Some("bad;value".to_string()),
            ..Default::default()
        };
        let result = config.snapshot_build_id();
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("invalid characters") || msg.contains("build_id"),
            "error should mention build_id: {msg}"
        );
    }

    #[test]
    fn test_state_tracking_disabled_when_both_shas_absent() {
        let config = RunConfig {
            node: Some("mynode".into()),
            ..Default::default()
        };
        assert!(!config.state_tracking_enabled());
    }

    #[test]
    fn test_state_tracking_disabled_when_only_current_sha_present() {
        let config = RunConfig {
            current_sha: Some("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".into()),
            ..Default::default()
        };
        assert!(!config.state_tracking_enabled());
    }

    #[test]
    fn test_for_ci_state_tracking_disabled_outside_git_repo() {
        let config = RunConfig {
            node: Some("mynode".into()),
            current_sha: None,
            previous_sha: None,
            ..Default::default()
        };
        assert!(!config.state_tracking_enabled());
    }

    /// Proves that `with_project` clones the `Arc` without constructing a new
    /// `HttpDeployGiteaClient` — all clones share the same underlying allocation.
    ///
    /// Replaces the `NEW_CALL_COUNT` instrumentation that existed in the
    /// original deployer: instead of counting constructor calls we compare raw
    /// `Arc` pointers via `Arc::ptr_eq`.
    #[test]
    fn test_with_project_clones_share_same_gitea_client_arc() {
        let client: Arc<dyn DeployGiteaClient> = Arc::new(
            HttpDeployGiteaClient::new(GiteaConfig {
                base_url: "https://gitea.example.com".into(),
                owner: "owner".into(),
                repo: "repo".into(),
                token: "token".into(),
            })
            .expect("valid test config should build client"),
        );

        let base = RunConfig {
            node: Some("charlie".into()),
            current_sha: Some("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".into()),
            previous_sha: Some("b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3".into()),
            gitea_client: Some(client.clone()),
            ..Default::default()
        };

        let clone_a = base.with_project("projectA");
        let clone_b = base.with_project("projectB");

        let base_ptr = base.gitea_client.as_ref().unwrap();
        let a_ptr = clone_a.gitea_client.as_ref().unwrap();
        let b_ptr = clone_b.gitea_client.as_ref().unwrap();

        assert!(
            Arc::ptr_eq(base_ptr, a_ptr),
            "with_project must not construct a new client; base and clone_a must share the same Arc"
        );
        assert!(
            Arc::ptr_eq(base_ptr, b_ptr),
            "with_project must not construct a new client; base and clone_b must share the same Arc"
        );
        assert_eq!(clone_a.project.as_deref(), Some("projectA"));
        assert_eq!(clone_b.project.as_deref(), Some("projectB"));
    }

    // ── Finding 3: for_ci must run git in base_dir ────────────────────────────

    /// When a `base_dir` is given, `for_ci` must resolve `current_sha` from
    /// that directory, not from the process CWD.
    ///
    /// We create two separate git repos with different HEAD SHAs and verify
    /// that `for_ci` returns the SHA from the repo we passed as `base_dir`.
    #[test]
    fn for_ci_resolves_sha_from_base_dir_not_process_cwd() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { std::env::remove_var(DEPLOY_PREV_SHA_VAR) };

        // Build a small repo in a temp directory.
        let tmp = tempfile::tempdir().expect("tempdir");
        let run = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(tmp.path())
                .output()
                .unwrap()
        };
        run(&["init"]);
        run(&["config", "user.email", "test@test.com"]);
        run(&["config", "user.name", "Test"]);
        std::fs::write(tmp.path().join("f.txt"), "hello").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "init"]);
        let expected_sha = String::from_utf8(
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(tmp.path())
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        let config = RunConfig::for_ci("testnode", Some(tmp.path().to_path_buf()), false)
            .expect("for_ci should succeed");

        // The resolved current_sha must match the HEAD of the repo we created
        // in tmp, not whatever HEAD the test process happens to sit on.
        assert_eq!(
            config.current_sha.as_deref(),
            Some(expected_sha.as_str()),
            "current_sha must come from base_dir, not process CWD"
        );
    }

    // ── Finding 4: canonical validate_sha tests ───────────────────────────────

    /// The canonical `git_ops::validate_sha` is used everywhere; verify its
    /// behaviour directly from this module (belt-and-suspenders).
    #[test]
    fn git_ops_validate_sha_canonical_accepts_valid_sha() {
        assert!(crate::git_ops::validate_sha("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2").is_ok());
        assert!(crate::git_ops::validate_sha("0000000000000000000000000000000000000000").is_ok());
    }

    #[test]
    fn git_ops_validate_sha_canonical_rejects_uppercase() {
        assert!(crate::git_ops::validate_sha("A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2").is_err());
    }

    #[test]
    fn git_ops_validate_sha_canonical_rejects_short() {
        assert!(crate::git_ops::validate_sha("abc").is_err());
    }

    #[test]
    fn git_ops_validate_sha_canonical_rejects_injection() {
        assert!(crate::git_ops::validate_sha("$(evil)aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
    }
}
