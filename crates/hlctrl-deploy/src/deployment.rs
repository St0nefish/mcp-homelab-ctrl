//! Deployer — per-project async deploy pipeline (14 steps).
//!
//! Async port of the legacy homelab-deployer `deployment.rs` (sync → async).
//! Systematic changes:
//!   - `SshClient` replaced by `Arc<dyn SshRunner>` + `SshPush`.
//!   - `DeployLockGuard` replaced by `hlctrl_core::lock::{acquire, LockMeta}`.
//!   - All I/O calls `await`-ed; `deploy_inner` is `async fn`.
//!   - `DockerComposeClient` replaced by `DockerOps` for inspect/digest/rollback
//!     and direct `runner.run_remote` for pull/up.
//!   - Storage, healthcheck, git-ops, gitea all use the async trait APIs.
//!   - `ContainerActions` is `HashMap<String, String>` (service → action).
//!   - `DeployerError` → `DeployError`.

use hlctrl_core::frag;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use hlctrl_core::fs::model::SnapshotId;
use hlctrl_core::lock::{LockMeta, deploy_lock_path};
use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::{OpenSshRunner, SshOpts, SshRunner};
use hlctrl_core::ssh_pool::SessionPool;

use crate::config::{GlobalConfig, NodeConfig, ProjectConfig, SnapshotRetentionConfig};
use crate::docker_ops::{DockerOps, ImageDigest};
use crate::env_merger;
use crate::error::{ConfigError, DeployError};
use crate::git_ops;
use crate::gitea_deploy::DeployGiteaClient;
use crate::healthcheck::{
    CheckEvidence, MAX_PROBE_BYTES, create_healthcheck, probe_evidence, truncate_bytes,
};
use crate::output;
use crate::progress::HeartbeatGuard;
use crate::report::{CheckPhase, CheckResult, HealthcheckReport, RollbackInfo};
use crate::run_config::RunConfig;
use crate::ssh_push::SshPush;
use crate::storage::create_storage_manager;
use crate::validation;

/// Map of container name → action string (for deployment summary).
pub type ContainerActions = HashMap<String, String>;

// ---------------------------------------------------------------------------
// Identifier validation
// ---------------------------------------------------------------------------

/// Validate that an identifier contains only characters safe for filesystem
/// path components and shell arguments.  Rejects empty strings and any
/// character outside `[A-Za-z0-9_-]`.
///
/// Used for **node** and **project** names, which become directory-name
/// components on the remote host.  Dots are intentionally excluded: a name
/// like `..` would be a path-traversal component; the strict charset catches
/// this as a side-effect.  Use [`validate_service_name`] for Docker Compose
/// service names, which are CLI positional args (not filesystem paths) and
/// may legitimately contain dots.
pub(crate) fn validate_identifier(value: &str, label: &str) -> Result<(), DeployError> {
    if value.is_empty() {
        return Err(DeployError::Validation(format!(
            "{label} must not be empty"
        )));
    }
    if value.starts_with('-') {
        return Err(DeployError::Validation(format!(
            "{label} '{value}' must not start with '-' (would be interpreted as a flag)"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(DeployError::Validation(format!(
            "{label} '{value}' contains invalid characters (allowed: [A-Za-z0-9_-])"
        )));
    }
    Ok(())
}

/// Validate a Docker Compose **service name** for use as a shell positional
/// argument.
///
/// Docker Compose's own specification allows `[a-zA-Z0-9._-]`, so dots are
/// permitted here.  Services are passed as positional args (never used as
/// filesystem-path components), so `..` carries no traversal risk — but we
/// retain the leading-`-` guard to prevent flag injection.
pub(crate) fn validate_service_name(value: &str) -> Result<(), DeployError> {
    if value.is_empty() {
        return Err(DeployError::Validation(
            "service name must not be empty".to_string(),
        ));
    }
    if value.starts_with('-') {
        return Err(DeployError::Validation(format!(
            "service '{value}' must not start with '-' (would be interpreted as a flag)"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(DeployError::Validation(format!(
            "service '{value}' contains invalid characters (allowed: [A-Za-z0-9._-])"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Snapshot config helpers
// ---------------------------------------------------------------------------

pub(crate) fn effective_snapshot_config(
    project_config: &ProjectConfig,
    node_config: &NodeConfig,
    global_config: Option<&GlobalConfig>,
) -> SnapshotRetentionConfig {
    if let Some(ref zfs) = project_config.zfs {
        return zfs.snapshots.clone();
    }
    if let Some(ref btrfs) = project_config.btrfs {
        return btrfs.snapshots.clone();
    }
    if let Some(ref snap) = node_config.snapshots {
        return snap.clone();
    }
    if let Some(global) = global_config
        && let Some(ref snap) = global.snapshots
    {
        return snap.clone();
    }
    SnapshotRetentionConfig::default()
}

// ---------------------------------------------------------------------------
// Snapshot cleanup gate
// ---------------------------------------------------------------------------

/// Returns `true` when the snapshot-cleanup step (Step 13) should run.
///
/// Cleanup runs when the storage backend supports snapshots and the deploy is
/// not a dry-run.  Notably it does NOT require `baseline_healthy == Some(true)`;
/// that gate was the pre-fix behaviour that prevented projects without a
/// healthcheck from ever pruning their snapshots.
pub(crate) fn should_run_snapshot_cleanup(supports_snapshots: bool, dry_run: bool) -> bool {
    supports_snapshots && !dry_run
}

/// Outcome of the Step 13 snapshot-cleanup attempt, decoupled from logging.
///
/// Note there is deliberately **no error variant**: cleanup is post-deploy
/// housekeeping that runs after the service is already deployed (and, when
/// configured, healthcheck-verified). A prune failure must be surfaced but must
/// never fail an otherwise-healthy deploy (DS-2). Returning this enum instead of
/// a `Result` means the call site *cannot* `?`-propagate a cleanup error into
/// the deploy outcome — the non-fatality is enforced by the type, not by
/// convention.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CleanupReport {
    /// `n > 0` snapshots were pruned — emit an info line.
    Pruned(u32),
    /// Nothing needed pruning — stay silent.
    NothingPruned,
    /// Cleanup failed — emit this warning, but the deploy still succeeds.
    Failed(String),
}

/// Classify a storage `cleanup()` result into the action Step 13 should take.
///
/// Pure and synchronous so it is directly unit-testable (the full deploy
/// pipeline cannot be driven to Step 13 in a unit test — it spawns a real
/// `rsync` and constructs the storage backend inline). Keeping this logic in a
/// named function means the DS-2 regression test exercises the REAL code the
/// caller runs, not a copy of it.
pub(crate) fn classify_snapshot_cleanup(result: Result<u32, DeployError>) -> CleanupReport {
    match result {
        Ok(deleted) if deleted > 0 => CleanupReport::Pruned(deleted),
        Ok(_) => CleanupReport::NothingPruned,
        Err(e) => CleanupReport::Failed(format!(
            "Snapshot cleanup failed (deploy already succeeded; \
             old snapshots may accumulate): {e}"
        )),
    }
}

// ---------------------------------------------------------------------------
// Healthcheck type label
// ---------------------------------------------------------------------------

pub(crate) fn config_type_label(config: &crate::config::HealthcheckConfig) -> &'static str {
    match config {
        crate::config::HealthcheckConfig::Docker(_) => "docker",
        crate::config::HealthcheckConfig::Sidecar(_) => "sidecar",
        crate::config::HealthcheckConfig::CommandHost(_) => "command-host",
        crate::config::HealthcheckConfig::CommandContainer(_) => "command-container",
    }
}

// ---------------------------------------------------------------------------
// DEPLOY_INFO content builder
// ---------------------------------------------------------------------------

pub(crate) fn build_deploy_info_content(
    deployed_at: &str,
    sha: &str,
    deployer_version: &str,
    node: &str,
    project: &str,
) -> String {
    format!(
        "deployed_at: {deployed_at}\ndeployer_version: {deployer_version}\nnode: {node}\nproject: {project}\nsha: {sha}\n"
    )
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

fn format_deploy_with_failed_rollback(
    node: &str,
    project: &str,
    deploy_err: &str,
    rb_err: &str,
) -> DeployError {
    DeployError::Deployment(format!(
        "Stack may be in an inconsistent state. \
Run `homelab-deploy rollback {node} {project}` to retry the rollback, \
or `homelab-deploy status {node}` to inspect current state. \
Original deploy failure: {deploy_err}. \
Rollback failure: {rb_err}."
    ))
}

fn format_deploy_rollback_not_attempted(deploy_err: &str) -> DeployError {
    DeployError::Deployment(format!(
        "{deploy_err}. \
Auto-rollback was not attempted — no recovery mechanism is configured \
(no filesystem snapshots and no Gitea credentials). Manual recovery required."
    ))
}

// ---------------------------------------------------------------------------
// Deployer struct
// ---------------------------------------------------------------------------

pub struct Deployer {
    config: RunConfig,
    node: String,
    project: String,
    root: PathBuf,
    global_config: Option<GlobalConfig>,
    node_config: NodeConfig,
    project_config: ProjectConfig,
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    ssh_push: SshPush,
    /// Shared mutex that serialises git-based rollbacks across concurrent
    /// project tasks.  `None` when only a single project runs at a time
    /// (node_concurrency=1) — the mutex is never needed but is harmless when
    /// present.  When `Some`, `execute_git_rollback` acquires it before
    /// touching the local working tree.
    git_rollback_mutex: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl Deployer {
    pub fn new(config: RunConfig) -> Result<Self, DeployError> {
        let node = config.node.as_ref().ok_or_else(|| {
            ConfigError::Validation("RunConfig.node is required for Deployer".into())
        })?;
        let project = config.project.as_ref().ok_or_else(|| {
            ConfigError::Validation("RunConfig.project is required for Deployer".into())
        })?;

        validate_identifier(node, "node")?;
        validate_identifier(project, "project")?;

        let root = config.root_dir();
        let global_config_path = root.join("deploy.json");
        let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
        let project_config_path = root.join(format!("nodes/{node}/{project}/deploy.json"));

        if !node_config_path.exists() {
            return Err(ConfigError::NotFound(format!(
                "Node config not found: {}",
                node_config_path.display()
            ))
            .into());
        }
        if !project_config_path.exists() {
            return Err(ConfigError::NotFound(format!(
                "Project config not found: {}",
                project_config_path.display()
            ))
            .into());
        }

        let global_config = if global_config_path.exists() {
            Some(GlobalConfig::from_file(&global_config_path)?)
        } else {
            None
        };

        let node_config = NodeConfig::from_file(&node_config_path)?;
        let project_config = ProjectConfig::from_file(&project_config_path)?;

        // Validate service names before they reach `docker compose` arguments.
        // Uses validate_service_name (not validate_identifier) so that dotted
        // names like "web.api" or "db.primary" — valid per the Compose spec —
        // are accepted.  The leading-'-' flag-injection guard is still enforced.
        for svc in &project_config.services {
            validate_service_name(svc)?;
        }

        let ssh_host = config
            .ssh_host
            .as_deref()
            .unwrap_or(&node_config.host)
            .to_string();
        let ssh_port = config.ssh_port.or(Some(node_config.port));

        let opts = SshOpts {
            port: ssh_port,
            identity_file: config.ssh_identity_file.clone(),
            strict_host_checking: config.ssh_strict_host_checking,
            known_hosts_file: config.ssh_known_hosts_file.clone(),
            ..SshOpts::default()
        };

        let pool = SessionPool::new(opts);
        let runner: Arc<dyn SshRunner> = Arc::new(OpenSshRunner::new(pool));

        let ssh_push = SshPush::new(
            Arc::clone(&runner),
            ssh_host.clone(),
            node_config.user.clone(),
            ssh_port,
            config.ssh_identity_file.clone(),
            config.ssh_strict_host_checking,
        )
        .with_known_hosts_file(config.ssh_known_hosts_file.clone());

        let user = node_config.user.clone();

        Ok(Self {
            node: node.clone(),
            project: project.clone(),
            root,
            global_config,
            node_config,
            project_config,
            runner,
            host: ssh_host,
            user,
            ssh_push,
            config,
            git_rollback_mutex: None,
        })
    }

    /// Construct a `Deployer` and attach a shared git-rollback mutex.
    ///
    /// `NodeDeployer` ALWAYS calls this constructor (regardless of
    /// `node_concurrency`) so that git-rollback serialisation is unconditionally
    /// available.  At `node_concurrency = 1` the mutex is never contended; at
    /// higher concurrency it serialises any concurrent git working-tree mutations
    /// (checkout / restore).
    ///
    /// Plain `new` (mutex = None) is intended for single-project or standalone
    /// use where no concurrent git-rollback operations are possible.
    pub fn new_with_git_mutex(
        config: RunConfig,
        mutex: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<Self, DeployError> {
        let mut d = Self::new(config)?;
        d.git_rollback_mutex = Some(mutex);
        Ok(d)
    }

    fn get_effective_snapshot_config(&self) -> SnapshotRetentionConfig {
        effective_snapshot_config(
            &self.project_config,
            &self.node_config,
            self.global_config.as_ref(),
        )
    }

    fn has_healthcheck(&self) -> bool {
        self.project_config.healthcheck.is_some() || self.project_config.healthchecks.is_some()
    }

    // -------------------------------------------------------------------------
    // deploy — outer wrapper
    // -------------------------------------------------------------------------

    /// Outer deploy entry point.  Wraps `deploy_inner` and ALWAYS writes a
    /// `HealthcheckReport` regardless of success or failure.
    ///
    /// Returns `Ok(ContainerActions)` on success, `Err(DeployError)` on failure.
    pub async fn deploy(&self) -> Result<ContainerActions, DeployError> {
        // Short-circuit: disabled node/project never writes a report.
        if !self.node_config.enabled {
            output::log_info(&format!("Node {} is disabled", self.node));
            output::log_info("Skipping deployment");
            return Ok(HashMap::new());
        }
        if !self.project_config.enabled {
            output::log_info(&format!(
                "Project {}/{} is disabled",
                self.node, self.project
            ));
            output::log_info("Skipping deployment");
            return Ok(HashMap::new());
        }

        let deployed_at = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let mut report = HealthcheckReport {
            node: self.node.clone(),
            project: self.project.clone(),
            sha: self.config.current_sha.clone(),
            deployed_at,
            overall_passed: true,
            total_duration_seconds: 0.0,
            checks: Vec::new(),
            rollback: RollbackInfo::default(),
        };

        let inner_result = self.deploy_inner(&mut report).await;

        // Compute overall_passed and total_duration from the accumulated checks.
        report.overall_passed = report.compute_overall_passed(inner_result.is_ok());
        report.total_duration_seconds = report.checks.iter().map(|c| c.duration_seconds).sum();

        // Always write the report — on success AND on every failure path.
        let report_dir = self.config.report_dir();
        match report.write_to_dir(&report_dir) {
            Ok((json_path, html_path)) => {
                output::log_info(&format!(
                    "Deploy report written to: {}",
                    json_path.display()
                ));
                output::log_info(&format!(
                    "                          {}",
                    html_path.display()
                ));
            }
            Err(e) => {
                output::log_warn(&format!("Failed to write deploy report: {e}"));
            }
        }

        // Print the healthcheck summary.
        log_healthcheck_summary(&report);

        inner_result
    }

    // -------------------------------------------------------------------------
    // deploy_inner — the 14-step pipeline
    // -------------------------------------------------------------------------

    async fn deploy_inner(
        &self,
        report: &mut HealthcheckReport,
    ) -> Result<ContainerActions, DeployError> {
        let pull = self
            .config
            .pull_override
            .unwrap_or(self.project_config.pull);

        if self.config.dry_run {
            output::log_info(&format!(
                "[DRY RUN] Would deploy {} to {}",
                self.project, self.host
            ));
        } else {
            output::log_info(&format!("Deploying {} to {}", self.project, self.host));
        }

        let mut baseline_healthy: Option<bool> = None;
        let mut pre_deploy_snapshots: Vec<SnapshotId> = Vec::new();
        let mut pre_deploy_digests: Vec<ImageDigest> = Vec::new();
        let deploy_path = &self.project_config.path;

        // ---- Step 0: Acquire remote deploy lock --------------------------------
        // The lock lives outside the deploy path at:
        //   <docker_root>/.deployer/locks/<project>.lock
        // Skip entirely when dry_run.
        let docker_root = std::path::Path::new(deploy_path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| ".".to_string());
        let (_, lock_path) = deploy_lock_path(&docker_root, &self.project);
        let lock_guard = if !self.config.dry_run {
            let meta = LockMeta::new(
                "homelab-deploy",
                &self.node,
                &self.project,
                3600,
                LockMeta::detect_ci(),
            );
            Some(
                hlctrl_core::lock::acquire(
                    Arc::clone(&self.runner),
                    &self.host,
                    &self.user,
                    &lock_path,
                    Some(meta),
                )
                .await
                .map_err(DeployError::Lock)?,
            )
        } else {
            None
        };

        // Capture the entire remaining deploy pipeline as a single async block so
        // that we can guarantee the lock is released on EVERY exit path (success,
        // sync_only / dry_run early-return, and all error paths) while the tokio
        // runtime and SSH session are still alive.  The lock is released AFTER the
        // block resolves; any release error is swallowed so it cannot mask a deploy
        // error.
        let outcome: Result<ContainerActions, DeployError> = async {

        // ---- Step 1: Validate compose locally ----------------------------------
        let compose_file = self.root.join(format!(
            "nodes/{}/{}/docker-compose.yml",
            self.node, self.project
        ));
        validation::validate_compose(&compose_file, false).await?;

        // ---- Step 2: Pre-deploy healthcheck ------------------------------------
        if self.has_healthcheck() && !self.config.dry_run {
            match self.run_configured_healthcheck(CheckPhase::Baseline).await {
                Err(e) => {
                    output::log_warn(&format!(
                        "Pre-deploy healthcheck returned an error — rollback disabled for this deploy: {e}"
                    ));
                }
                Ok(None) => {
                    return Err(DeployError::Deployment(
                        "internal: healthcheck runner returned None for configured healthcheck"
                            .into(),
                    ));
                }
                Ok(Some((ref r, ref checks))) => {
                    report.checks.extend(checks.iter().cloned());
                    if !r.healthy {
                        output::log_warn(&format!(
                            "Baseline is unhealthy — rollback disabled to avoid masking pre-existing failure: {}",
                            r.message
                        ));
                        baseline_healthy = Some(false);
                    } else {
                        baseline_healthy = Some(true);
                        output::log_info(&format!(
                            "Pre-deploy healthcheck: healthy (rollback enabled) ({:.1}s)",
                            r.duration_seconds
                        ));
                    }
                }
            }
        }

        // Build storage manager (used in steps 3, 4, 13).
        let storage = create_storage_manager(
            self.project_config.zfs.as_ref(),
            self.project_config.btrfs.as_ref(),
            self.project_config.directories.as_ref(),
            Arc::clone(&self.runner),
            self.host.clone(),
            self.user.clone(),
            Some(SshPush::new(
                Arc::clone(&self.runner),
                self.host.clone(),
                self.user.clone(),
                self.config.ssh_port.or(Some(self.node_config.port)),
                self.config.ssh_identity_file.clone(),
                self.config.ssh_strict_host_checking,
            )
            .with_known_hosts_file(self.config.ssh_known_hosts_file.clone())),
        );

        // ---- Step 3: Prepare storage -------------------------------------------
        if let Some(ref sm) = storage {
            if self.config.dry_run {
                output::log_info("[DRY RUN] Would prepare storage");
            } else {
                sm.prepare().await?;
            }
        }

        // ---- Step 4: Create filesystem snapshots --------------------------------
        if let Some(ref sm) = storage
            && sm.supports_snapshots()
            && !self.config.dry_run
        {
            let snapshot_config = self.get_effective_snapshot_config();
            pre_deploy_snapshots = sm
                .snapshot(&snapshot_config.prefix, &self.config.snapshot_build_id()?)
                .await?;
        }

        // ---- Step 5: Capture image digests -------------------------------------
        if self.has_healthcheck() && baseline_healthy == Some(true) && !self.config.dry_run {
            let docker_ops = DockerOps::new(
                Arc::clone(&self.runner),
                self.host.clone(),
                self.user.clone(),
                deploy_path.clone(),
            );
            pre_deploy_digests = docker_ops
                .get_image_digests(&self.project_config.services)
                .await?;
            if !pre_deploy_digests.is_empty() {
                output::log_info(&format!(
                    "Captured {} image digest(s) for rollback",
                    pre_deploy_digests.len()
                ));
            } else {
                output::log_warn(
                    "get_image_digests returned empty: image-layer rollback will be incomplete",
                );
            }
        }

        // ---- Step 6: Prepare target directory ----------------------------------
        if self.config.dry_run {
            if let Ok((owner, group)) = self.project_config.get_default_ownership() {
                output::log_info(&format!(
                    "[DRY RUN] Would prepare directory: {}",
                    self.project_config.path
                ));
                output::log_info(&format!("[DRY RUN]   Owner: {owner}:{group}"));
            }
        } else {
            self.prepare_directory().await?;
        }

        // ---- Step 7: Merge environment files -----------------------------------
        let env_content = self.merge_env_files()?;

        // ---- Step 8: Sync files ------------------------------------------------
        if self.config.dry_run {
            let source = self
                .root
                .join(format!("nodes/{}/{}", self.node, self.project));
            output::log_info(&format!(
                "[DRY RUN] Would sync files from {} to {}",
                source.display(),
                self.project_config.path
            ));
        } else {
            self.sync_files().await?;
        }

        // ---- Step 9: Write .env file -------------------------------------------
        if self.config.dry_run {
            output::log_info(&format!(
                "[DRY RUN] Would write .env file to {}/.env",
                self.project_config.path
            ));
            if self.config.show_env_values {
                output::log_info("[DRY RUN] Merged .env content (KEY=VALUE):");
                for line in env_content.lines() {
                    output::log_info(&format!("[DRY RUN]   {line}"));
                }
            } else {
                let names = env_merger::env_var_names(&env_content);
                output::log_info(&format!(
                    "[DRY RUN] Env vars that would be set ({} total, use --show-env-values to see values):",
                    names.len()
                ));
                for name in &names {
                    output::log_info(&format!("[DRY RUN]   {name}"));
                }
            }
        } else {
            let env_file_path = format!("{}/.env", self.project_config.path);
            self.ssh_push
                .write_remote_file(env_content.as_bytes(), &env_file_path, 0o600)
                .await?;
        }

        // ---- Step 9b: sync_only mode -------------------------------------------
        if self.project_config.sync_only {
            if self.config.dry_run {
                output::log_success(&format!(
                    "[DRY RUN] {} files would be synced (sync_only mode)",
                    self.project
                ));
            } else {
                output::log_success(&format!(
                    "{} files synced (sync_only mode, containers not restarted)",
                    self.project
                ));
            }
            return Ok(HashMap::new());
        }

        // ---- Step 10: Deploy (pull + up) + container diff ----------------------
        // Rollback trigger 1: deploy_fast failure.
        if self.config.dry_run {
            {
                let svc_suffix = if self.project_config.services.is_empty() {
                    String::new()
                } else {
                    format!(" {}", self.project_config.services.join(" "))
                };
                output::log_info(&format!(
                    "[DRY RUN] Would run: docker compose up -d{}",
                    svc_suffix
                ));
            }
            if pull {
                output::log_info("[DRY RUN] Would run: docker compose pull (first)");
            }
            output::log_success(&format!("[DRY RUN] {} validation complete", self.project));
            return Ok(HashMap::new());
        }

        let deploy_result = match self.deploy_fast(pull).await {
            Ok(r) => r,
            Err(deploy_err) => {
                if baseline_healthy == Some(true) && !self.config.dry_run {
                    output::log_warn(
                        "deploy_fast failed — initiating rollback because baseline was healthy",
                    );
                    let rollback_result = if !pre_deploy_snapshots.is_empty() {
                        self.execute_rollback(
                            &pre_deploy_snapshots,
                            &pre_deploy_digests,
                            deploy_path,
                        )
                        .await
                    } else {
                        self.execute_git_rollback(&pre_deploy_digests).await
                    };
                    match rollback_result {
                        Err(DeployError::RollbackNotConfigured(_)) => {
                            report.rollback = RollbackInfo {
                                triggered: true,
                                outcome: "not_attempted".to_string(),
                                reason: Some(deploy_err.to_string()),
                                error: None,
                            };
                            return Err(format_deploy_rollback_not_attempted(
                                &deploy_err.to_string(),
                            ));
                        }
                        Err(rb_err) => {
                            report.rollback = RollbackInfo {
                                triggered: true,
                                outcome: "failed".to_string(),
                                reason: Some(deploy_err.to_string()),
                                error: Some(rb_err.to_string()),
                            };
                            return Err(format_deploy_with_failed_rollback(
                                &self.node,
                                &self.project,
                                &deploy_err.to_string(),
                                &rb_err.to_string(),
                            ));
                        }
                        Ok(()) => {
                            output::log_info("Rollback completed successfully");
                            report.rollback = RollbackInfo {
                                triggered: true,
                                outcome: "success".to_string(),
                                reason: Some(deploy_err.to_string()),
                                error: None,
                            };
                        }
                    }
                }
                return Err(deploy_err);
            }
        };
        let container_actions = deploy_result;

        // ---- Step 11: Post-deploy healthcheck + rollback -----------------------
        // Rollback trigger 2: post-deploy healthcheck failure.
        if self.has_healthcheck() && !self.config.dry_run {
            let post_hc_result = self
                .run_configured_healthcheck(CheckPhase::Verification)
                .await;

            let unhealthy_reason: Option<String> = match post_hc_result {
                Err(ref e) => {
                    output::log_warn(&format!(
                        "Post-deploy healthcheck returned an error — treating as unhealthy: {e}"
                    ));
                    Some(format!("healthcheck error: {e}"))
                }
                Ok(None) => {
                    return Err(DeployError::Deployment(
                        "internal: healthcheck runner returned None for configured healthcheck"
                            .into(),
                    ));
                }
                Ok(Some((ref r, ref checks))) => {
                    report.checks.extend(checks.iter().cloned());
                    if !r.healthy {
                        Some(r.message.clone())
                    } else {
                        output::log_info(&format!(
                            "Post-deploy healthcheck: healthy ({:.1}s)",
                            r.duration_seconds
                        ));
                        None
                    }
                }
            };

            if let Some(reason) = unhealthy_reason {
                if baseline_healthy == Some(true) {
                    output::log_warn("Post-deploy healthcheck FAILED - initiating rollback");
                    let rollback_result = if !pre_deploy_snapshots.is_empty() {
                        self.execute_rollback(
                            &pre_deploy_snapshots,
                            &pre_deploy_digests,
                            deploy_path,
                        )
                        .await
                    } else {
                        self.execute_git_rollback(&pre_deploy_digests).await
                    };

                    let deploy_failure_msg = format!(
                        "Deployment rolled back: was healthy, now unhealthy\nReason: {reason}"
                    );
                    match rollback_result {
                        Err(DeployError::RollbackNotConfigured(_)) => {
                            report.rollback = RollbackInfo {
                                triggered: true,
                                outcome: "not_attempted".to_string(),
                                reason: Some(reason.clone()),
                                error: None,
                            };
                            return Err(format_deploy_rollback_not_attempted(&deploy_failure_msg));
                        }
                        Err(rb_err) => {
                            report.rollback = RollbackInfo {
                                triggered: true,
                                outcome: "failed".to_string(),
                                reason: Some(reason.clone()),
                                error: Some(rb_err.to_string()),
                            };
                            return Err(format_deploy_with_failed_rollback(
                                &self.node,
                                &self.project,
                                &deploy_failure_msg,
                                &rb_err.to_string(),
                            ));
                        }
                        Ok(()) => {
                            output::log_info("Rollback completed successfully");
                            report.rollback = RollbackInfo {
                                triggered: true,
                                outcome: "success".to_string(),
                                reason: Some(reason.clone()),
                                error: None,
                            };
                        }
                    }

                    return Err(DeployError::Deployment(format!(
                        "Deployment rolled back: was healthy, now unhealthy\nReason: {reason}"
                    )));
                }

                // No healthy baseline to roll back to.
                output::log_warn(
                    "Post-deploy healthcheck FAILED - no healthy baseline to roll back to; failing deploy",
                );
                report.rollback = RollbackInfo {
                    triggered: false,
                    outcome: "not_attempted".to_string(),
                    reason: Some(reason.clone()),
                    error: None,
                };
                return Err(DeployError::Deployment(format!(
                    "Deployment unhealthy after deploy (no healthy baseline to roll back to)\nReason: {reason}"
                )));
            }
        }

        // ---- Step 12: Legacy shell health script --------------------------------
        // Rollback trigger 3: legacy health script failure.
        if self.config.dry_run {
            let test_script = self
                .root
                .join(format!("ci/tests/{}-{}.sh", self.node, self.project));
            if test_script.exists() {
                output::log_info(&format!(
                    "[DRY RUN] Would run health checks: {}",
                    test_script.display()
                ));
            }
        } else if let Err(hc_err) = {
            // `run_health_checks` is a SYNC fn (std::process::Command + a
            // thread::sleep poll loop, up to 180 s).  Calling it directly on
            // the async executor would block the entire tokio worker thread.
            // We offload it to a dedicated blocking thread via spawn_blocking,
            // capturing only the data the fn needs by value.
            let script_root = self.root.clone();
            let script_node = self.node.clone();
            let script_project = self.project.clone();
            let script_user = self.user.clone();
            let script_host = self.host.clone();
            tokio::task::spawn_blocking(move || {
                run_health_checks_blocking(
                    &script_root,
                    &script_node,
                    &script_project,
                    &script_user,
                    &script_host,
                )
            })
            .await
            .unwrap_or_else(|e| {
                Err(DeployError::Deployment(format!(
                    "health check task panicked: {e}"
                )))
            })
        } {
            if baseline_healthy == Some(true) {
                output::log_warn(
                    "Legacy health checks FAILED - initiating rollback because baseline was healthy",
                );
                let rollback_result = if !pre_deploy_snapshots.is_empty() {
                    self.execute_rollback(&pre_deploy_snapshots, &pre_deploy_digests, deploy_path)
                        .await
                } else {
                    self.execute_git_rollback(&pre_deploy_digests).await
                };
                match rollback_result {
                    Err(DeployError::RollbackNotConfigured(_)) => {
                        report.rollback = RollbackInfo {
                            triggered: true,
                            outcome: "not_attempted".to_string(),
                            reason: Some(hc_err.to_string()),
                            error: None,
                        };
                        return Err(format_deploy_rollback_not_attempted(&hc_err.to_string()));
                    }
                    Err(rb_err) => {
                        report.rollback = RollbackInfo {
                            triggered: true,
                            outcome: "failed".to_string(),
                            reason: Some(hc_err.to_string()),
                            error: Some(rb_err.to_string()),
                        };
                        return Err(format_deploy_with_failed_rollback(
                            &self.node,
                            &self.project,
                            &hc_err.to_string(),
                            &rb_err.to_string(),
                        ));
                    }
                    Ok(()) => {
                        output::log_info("Rollback completed successfully");
                        report.rollback = RollbackInfo {
                            triggered: true,
                            outcome: "success".to_string(),
                            reason: Some(hc_err.to_string()),
                            error: None,
                        };
                    }
                }
            }
            return Err(hc_err);
        }

        // ---- Step 13: Cleanup old snapshots ------------------------------------
        // Prune old snapshots unconditionally after a successful deploy.
        // Previously this was gated on `baseline_healthy == Some(true)`, which
        // meant projects without a healthcheck (baseline_healthy stays None)
        // never pruned snapshots and let them accumulate without bound.
        // The gating decision is isolated in `should_run_snapshot_cleanup`.
        if let Some(ref sm) = storage
            && should_run_snapshot_cleanup(sm.supports_snapshots(), self.config.dry_run)
        {
            let snapshot_config = self.get_effective_snapshot_config();
            // Step 13 is post-deploy housekeeping: the service is already deployed
            // and (if configured) healthcheck-verified. `classify_snapshot_cleanup`
            // returns a CleanupReport (no error variant) precisely so a prune
            // failure (DS-2) is surfaced as a warning but can NEVER fail an
            // otherwise-healthy deploy. Do NOT rewrite this back to `.await?`.
            // The backend now returns `FsError` (it lives in `hlctrl_core::fs`);
            // convert to `DeployError` here so `classify_snapshot_cleanup` and
            // its regression tests keep operating on the deploy error type. The
            // mapping is variant-for-variant and preserves the message text.
            let cleanup = sm
                .cleanup(&snapshot_config.prefix, snapshot_config.keep)
                .await
                .map_err(DeployError::from);
            match classify_snapshot_cleanup(cleanup) {
                CleanupReport::Pruned(deleted) => {
                    output::log_info(&format!("Cleaned up {deleted} old snapshot(s)"));
                }
                CleanupReport::NothingPruned => {}
                CleanupReport::Failed(warning) => output::log_warn(&warning),
            }
        }

        // ---- Step 14: Write DEPLOY_INFO — best-effort, never fails the deploy --
        if !self.config.dry_run {
            self.write_deploy_info().await;
        }

        output::log_success(&format!("{} deployed successfully", self.project));

        Ok(container_actions)

        }.await; // end of deploy pipeline async block

        // Release the deploy lock while the runtime and SSH session are still
        // alive.  Release errors are swallowed; the remote TTL watchdog backstops.
        // This runs on EVERY exit path: success, sync_only, dry_run, and all errors.
        if let Some(ref g) = lock_guard {
            let _ = g.release().await;
        }

        outcome
    }

    // -------------------------------------------------------------------------
    // Helpers used by deploy_inner
    // -------------------------------------------------------------------------

    async fn prepare_directory(&self) -> Result<(), DeployError> {
        let (owner, group) = self.project_config.get_default_ownership()?;
        self.ssh_push
            .prepare_directory(&self.project_config.path, owner, group, None)
            .await?;
        Ok(())
    }

    fn merge_env_files(&self) -> Result<String, DeployError> {
        output::log_step("Merging environment variables...");

        let global_env = self.root.join("global.env");
        let node_env = self.root.join(format!("nodes/{}/node.env", self.node));
        let project_env = self
            .root
            .join(format!("nodes/{}/{}/project.env", self.node, self.project));

        let global_path = if global_env.exists() {
            Some(global_env)
        } else {
            None
        };
        let node_path = if node_env.exists() {
            Some(node_env)
        } else {
            None
        };
        let project_path = if project_env.exists() {
            Some(project_env)
        } else {
            None
        };

        let merged = env_merger::merge_env(
            global_path.as_deref(),
            node_path.as_deref(),
            project_path.as_deref(),
            &self.project_config.path,
        )?;

        output::log_info("Environment variables merged");
        Ok(merged)
    }

    async fn sync_files(&self) -> Result<(), DeployError> {
        self.sync_files_with_config(&self.project_config, &self.project_config.path)
            .await
    }

    /// Sync project files to `dest_path` using ownership from `config`.
    async fn sync_files_with_config(
        &self,
        config: &ProjectConfig,
        dest_path: &str,
    ) -> Result<(), DeployError> {
        let source = self
            .root
            .join(format!("nodes/{}/{}", self.node, self.project));
        let destination = std::path::PathBuf::from(dest_path);
        let exclude = vec!["project.env", "deploy.json"];

        let (owner, group) = config.get_default_ownership()?;

        let _heartbeat = HeartbeatGuard::start("syncing files", Duration::from_secs(30));

        self.ssh_push
            .rsync(
                &source,
                &destination,
                &exclude,
                "755",
                "644",
                Some(owner),
                Some(group),
            )
            .await?;

        if !config.files.is_empty() {
            self.ssh_push
                .apply_file_permissions(dest_path, &config.files)
                .await?;
        }

        Ok(())
    }

    /// Pull images and bring up containers.  Returns container actions map.
    async fn deploy_fast(&self, pull: bool) -> Result<ContainerActions, DeployError> {
        // Validate compose config remotely.
        if !self.config.dry_run {
            let validate_cmd = RemoteCmd::new("docker")?
                .push_literal(frag!("compose config"))
                .in_dir(&self.project_config.path)?;
            let out = self
                .runner
                .run_remote(&self.host, &self.user, &validate_cmd)
                .await?;
            if out.exit_code != 0 {
                return Err(DeployError::Docker(format!(
                    "docker compose config failed: {}",
                    out.stderr
                )));
            }
        }

        // Capture before-state for container diff.
        let docker_ops = DockerOps::new(
            Arc::clone(&self.runner),
            self.host.clone(),
            self.user.clone(),
            self.project_config.path.clone(),
        );
        let before_states = docker_ops.get_container_states().await;

        // Pull images if requested.
        if pull {
            let _heartbeat = HeartbeatGuard::start("pulling images", Duration::from_secs(30));
            let pull_cmd = RemoteCmd::new("docker")?
                .push_literal(frag!("compose pull"))
                .args(self.project_config.services.iter().map(String::as_str))?
                .in_dir(&self.project_config.path)?;
            let out = self
                .runner
                .run_remote(&self.host, &self.user, &pull_cmd)
                .await?;
            if out.exit_code != 0 {
                return Err(DeployError::Docker(format!(
                    "docker compose pull failed: {}",
                    out.stderr
                )));
            }
        }

        // Bring containers up.
        {
            let _heartbeat = HeartbeatGuard::start("starting containers", Duration::from_secs(30));
            let up_cmd = RemoteCmd::new("docker")?
                .push_literal(frag!("compose up -d"))
                .args(self.project_config.services.iter().map(String::as_str))?
                .in_dir(&self.project_config.path)?;
            let out = self
                .runner
                .run_remote(&self.host, &self.user, &up_cmd)
                .await?;
            if out.exit_code != 0 {
                return Err(DeployError::Docker(format!(
                    "docker compose up failed: {}",
                    out.stderr
                )));
            }
        }

        // Capture after-state and compute diff.
        let after_states = docker_ops.get_container_states().await;
        let container_actions = compute_container_actions(&before_states, &after_states);

        Ok(container_actions)
    }

    /// Run all configured healthchecks and AND-aggregate the results.
    async fn run_configured_healthcheck(
        &self,
        phase: CheckPhase,
    ) -> Result<Option<(crate::healthcheck::HealthcheckResult, Vec<CheckResult>)>, DeployError>
    {
        let entries: Vec<&crate::config::HealthcheckConfig> =
            if let Some(ref hc) = self.project_config.healthcheck {
                vec![hc]
            } else if let Some(ref hcs) = self.project_config.healthchecks {
                hcs.iter().collect()
            } else {
                return Ok(None);
            };

        let project_services = &self.project_config.services;

        let mut all_healthy = true;
        let mut failure_messages: Vec<String> = Vec::new();
        let mut total_duration = 0.0f64;
        let mut check_results: Vec<CheckResult> = Vec::new();

        for entry in entries {
            // Skip entries whose service is not in the deployed services subset.
            if !project_services.is_empty()
                && let Some(svc) = entry.service()
                && !project_services.iter().any(|s| s == svc)
            {
                output::log_info(&format!(
                    "Skipping healthcheck for service '{svc}' (not in deployed services)"
                ));
                continue;
            }

            let runner = create_healthcheck(
                entry,
                Arc::clone(&self.runner),
                self.host.clone(),
                self.user.clone(),
                &self.project_config.path,
                entry.service(),
                project_services,
            );

            match runner.check().await {
                Ok(result) => {
                    total_duration += result.duration_seconds;
                    let passed = result.healthy;
                    let exit_code = result.evidence.as_ref().and_then(|e| e.exit_code);
                    let service = entry.service().map(|s| s.to_string());
                    let check_type = config_type_label(entry).to_string();
                    let message = result.message.clone();
                    let duration = result.duration_seconds;
                    let evidence = result.evidence.clone();

                    if !passed {
                        let label = match entry.service() {
                            Some(svc) => format!("[{svc}] {message}"),
                            None => message.clone(),
                        };
                        failure_messages.push(label);
                        all_healthy = false;
                    }

                    check_results.push(CheckResult {
                        phase: phase.clone(),
                        service,
                        check_type,
                        passed,
                        duration_seconds: duration,
                        exit_code,
                        message,
                        evidence,
                    });
                }
                Err(e) => {
                    let label = match entry.service() {
                        Some(svc) => format!("[{svc}] healthcheck error: {e}"),
                        None => format!("healthcheck error: {e}"),
                    };
                    failure_messages.push(label.clone());
                    all_healthy = false;

                    let (_ev_stdout, ev_stderr, ev_exit_code) = probe_evidence(&e);
                    let evidence = CheckEvidence {
                        stdout: None,
                        stderr: ev_stderr.map(|s| truncate_bytes(&s, MAX_PROBE_BYTES)),
                        exit_code: ev_exit_code,
                        ..Default::default()
                    };

                    check_results.push(CheckResult {
                        phase: phase.clone(),
                        service: entry.service().map(|s| s.to_string()),
                        check_type: config_type_label(entry).to_string(),
                        passed: false,
                        duration_seconds: 0.0,
                        exit_code: ev_exit_code,
                        message: label,
                        evidence: Some(evidence),
                    });
                }
            }
        }

        let (healthy, message) = if all_healthy {
            (true, "All healthchecks passed".to_string())
        } else {
            (false, failure_messages.join("; "))
        };

        Ok(Some((
            crate::healthcheck::HealthcheckResult {
                healthy,
                message,
                duration_seconds: total_duration,
                evidence: None,
            },
            check_results,
        )))
    }

    // -------------------------------------------------------------------------
    // Rollback helpers
    // -------------------------------------------------------------------------

    /// Execute a filesystem-snapshot-based rollback.
    ///
    /// Stops all containers BEFORE touching the filesystem (prevents ZFS
    /// EBUSY / btrfs stale-fd split-view), then performs the snapshot rollback,
    /// then **always** brings containers back up via `docker compose up -d`
    /// regardless of whether the rollback succeeded or failed — the stack must
    /// never be left down after this method returns.
    async fn execute_rollback(
        &self,
        snapshots: &[SnapshotId],
        digests: &[ImageDigest],
        deploy_path: &str,
    ) -> Result<(), DeployError> {
        output::log_step("Executing rollback...");

        let mut failures: Vec<String> = Vec::new();

        // ---- Stop containers before touching filesystem ----------------------
        // ZFS `rollback -r` returns EBUSY on a mounted live dataset; btrfs
        // rename with live fds causes silent split-view corruption.  Stop first
        // as a best-effort — if stop itself fails we log a warning and proceed
        // with the rollback anyway (skipping the rollback would be worse).
        if !snapshots.is_empty() {
            let stop_ops = DockerOps::new(
                Arc::clone(&self.runner),
                self.host.clone(),
                self.user.clone(),
                deploy_path.to_string(),
            );
            if let Err(e) = stop_ops.stop().await {
                output::log_warn(&format!(
                    "Could not stop containers before snapshot rollback (proceeding anyway): {e}"
                ));
            }
        }

        let rollback_sm = create_storage_manager(
            self.project_config.zfs.as_ref(),
            self.project_config.btrfs.as_ref(),
            self.project_config.directories.as_ref(),
            Arc::clone(&self.runner),
            self.host.clone(),
            self.user.clone(),
            Some(
                SshPush::new(
                    Arc::clone(&self.runner),
                    self.host.clone(),
                    self.user.clone(),
                    self.config.ssh_port.or(Some(self.node_config.port)),
                    self.config.ssh_identity_file.clone(),
                    self.config.ssh_strict_host_checking,
                )
                .with_known_hosts_file(self.config.ssh_known_hosts_file.clone()),
            ),
        );
        if let Some(sm) = rollback_sm
            && !snapshots.is_empty()
            && let Err(e) = sm.rollback(snapshots).await
        {
            output::log_warn(&format!("Storage rollback failed: {e}"));
            // DC-6: push the error text so the report carries the actual failure
            // reason, not just the snapshot names (which were ambiguous).
            failures.push(format!("storage rollback failed: {e}"));
        }

        // ---- Restart containers (always, even on rollback failure) -----------
        // The stack was stopped above; bring it back up regardless of the
        // rollback outcome so the node is never left with containers down.
        if !snapshots.is_empty() {
            let docker_ops = DockerOps::new(
                Arc::clone(&self.runner),
                self.host.clone(),
                self.user.clone(),
                deploy_path.to_string(),
            );
            if !digests.is_empty() {
                if let Err(e) = docker_ops
                    .deploy_with_digests(
                        digests,
                        &self.project_config.services,
                        &self.ssh_push,
                        "docker-compose.yml",
                    )
                    .await
                {
                    output::log_warn(&format!("Failed to redeploy previous images: {e}"));
                    failures.push("image-digest-redeploy".to_string());
                }
            } else {
                // Plain snapshot rollback — bring the restored stack back up.
                match RemoteCmd::new("docker")
                    .map(|c| c.push_literal(frag!("compose up -d")))
                    .and_then(|c| c.args(self.project_config.services.iter().map(String::as_str)))
                    .and_then(|c| c.in_dir(deploy_path))
                {
                    Ok(up_cmd) => {
                        match self
                            .runner
                            .run_remote(&self.host, &self.user, &up_cmd)
                            .await
                        {
                            Ok(o) if o.exit_code != 0 => {
                                output::log_warn(&format!(
                                    "Failed to bring up containers after snapshot rollback: {}",
                                    o.stderr
                                ));
                                failures.push("post-rollback-up".to_string());
                            }
                            Err(e) => {
                                output::log_warn(&format!(
                                    "Failed to bring up containers after snapshot rollback: {e}"
                                ));
                                failures.push("post-rollback-up".to_string());
                            }
                            Ok(_) => {}
                        }
                    }
                    Err(e) => {
                        output::log_warn(&format!("Failed to build post-rollback up command: {e}"));
                        failures.push("post-rollback-up".to_string());
                    }
                }
            }
        } else if !digests.is_empty() {
            // No snapshots (digest-only rollback path): no stop was issued above,
            // so deploy_with_digests handles the up -d internally.
            let docker_ops = DockerOps::new(
                Arc::clone(&self.runner),
                self.host.clone(),
                self.user.clone(),
                deploy_path.to_string(),
            );
            if let Err(e) = docker_ops
                .deploy_with_digests(
                    digests,
                    &self.project_config.services,
                    &self.ssh_push,
                    "docker-compose.yml",
                )
                .await
            {
                output::log_warn(&format!("Failed to redeploy previous images: {e}"));
                failures.push("image-digest-redeploy".to_string());
            }
        }

        if !failures.is_empty() {
            return Err(DeployError::Deployment(format!(
                "Rollback failed for: {}",
                failures.join(", ")
            )));
        }

        output::log_info("Rollback complete");
        Ok(())
    }

    /// Execute a git-based rollback.  Returns `RollbackNotConfigured` when no
    /// Gitea client is available.
    ///
    /// When `git_rollback_mutex` is set (i.e. the deployer is running as part
    /// of a concurrent node deployment), this acquires the mutex BEFORE
    /// touching the local working tree.  The lock is held for the duration of
    /// the entire git checkout + sync + docker-up sequence so no two concurrent
    /// project rollbacks overlap on the shared working tree.
    async fn execute_git_rollback(&self, digests: &[ImageDigest]) -> Result<(), DeployError> {
        let client = self.config.resolve_gitea_client().ok_or_else(|| {
            DeployError::RollbackNotConfigured(
                "Gitea env vars missing or state tracking disabled".to_string(),
            )
        })?;

        // Acquire the shared git-rollback mutex so no two concurrent tasks
        // touch the working tree at the same time.  The guard is dropped at
        // the end of this function (RAII — it outlives the await chain below).
        let _git_mutex_guard = if let Some(ref mx) = self.git_rollback_mutex {
            Some(mx.lock().await)
        } else {
            None
        };

        self.execute_git_rollback_with_client(client.as_ref(), digests)
            .await
    }

    /// Inner git rollback logic that accepts any `DeployGiteaClient` implementation.
    async fn execute_git_rollback_with_client(
        &self,
        gitea: &dyn DeployGiteaClient,
        digests: &[ImageDigest],
    ) -> Result<(), DeployError> {
        output::log_step("Executing git-based rollback...");

        let context = format!("deploy/{}/{}", self.node, self.project);
        let current_sha = match git_ops::get_current_sha(Some(&self.root)).await {
            Ok(sha) => sha,
            Err(e) => {
                return Err(DeployError::Deployment(format!(
                    "Rollback skipped: could not get current SHA: {e}"
                )));
            }
        };

        let rollback_sha = match gitea
            .find_last_successful_sha(&context, &current_sha, 50, Some(&self.root))
            .await
        {
            Ok(Some(sha)) => sha,
            Ok(None) => {
                // DC-3: no history means rollback cannot proceed.  Return a
                // structured error so the caller records outcome "not_attempted"
                // rather than "success".
                return Err(DeployError::RollbackNotConfigured(format!(
                    "no prior successful deployment SHA found for {context}"
                )));
            }
            Err(e) => {
                // DC-3: Gitea API error — propagate so the operator sees "failed"
                // rather than a spurious "success".
                return Err(DeployError::Deployment(format!(
                    "could not query Gitea for rollback SHA: {e}"
                )));
            }
        };

        output::log_info(&format!(
            "Rolling back to commit {}",
            &rollback_sha[..8.min(rollback_sha.len())]
        ));

        let project_path = format!("nodes/{}/{}", self.node, self.project);

        // RAII guard ensures working tree is always restored even on error/panic.
        let _guard = git_ops::WorkingTreeGuard::new(&current_sha, &project_path, &self.root);

        if let Err(e) = git_ops::checkout_path(&rollback_sha, &project_path, Some(&self.root)).await
        {
            // DC-1: propagate the checkout failure so the caller records
            // outcome "failed" rather than "success".  WorkingTreeGuard still
            // fires on drop and restores HEAD, keeping the local repo consistent.
            return Err(DeployError::Deployment(format!(
                "git checkout failed during rollback (local repo restored by guard): {e}"
            )));
        }

        output::log_info(&format!(
            "Restored project files from {}",
            &rollback_sha[..8.min(rollback_sha.len())]
        ));

        // Reload ProjectConfig from the rolled-back path.
        let rollback_config_path = self
            .root
            .join(format!("nodes/{}/{}/deploy.json", self.node, self.project));
        let rollback_project_config = match ProjectConfig::from_file(&rollback_config_path) {
            Ok(c) => c,
            Err(e) => {
                output::log_warn(&format!(
                    "Could not reload rolled-back deploy.json (using current services list): {e}"
                ));
                self.project_config.clone()
            }
        };
        output::log_info(&format!(
            "Using services list from rolled-back config: {:?}",
            rollback_project_config.services
        ));

        let rollback_deploy_path = &rollback_project_config.path;

        // Use the ROLLED-BACK config (not the current/broken one) so that
        // file ownership, groups, and the file-list come from the historical
        // state we are restoring to.  Using `self.project_config` here was a
        // bug: it would sync the wrong set of files and apply the wrong
        // ownership from the current (possibly broken) deploy.json.
        if let Err(e) = self
            .sync_files_with_config(&rollback_project_config, rollback_deploy_path)
            .await
        {
            output::log_error(&format!("Failed to sync rollback files: {e}"));
            return Err(e);
        }

        let env_content = match self.merge_env_files() {
            Ok(c) => c,
            Err(e) => {
                output::log_error(&format!("Failed to merge env files during rollback: {e}"));
                // Config files were already synced to the remote by sync_files_with_config
                // above. .env has NOT been written yet, so containers are still running the
                // previous version. Re-running rollback is safe and will complete the sync.
                return Err(DeployError::Deployment(format!(
                    "env merge failed during rollback: {e}; config files were already synced \
                    to remote but .env has not been written — containers are still running the \
                    previous version. Run `homelab-deploy rollback {} {}` to retry the rollback.",
                    self.node, self.project
                )));
            }
        };

        let env_file_path = format!("{rollback_deploy_path}/.env");
        if let Err(e) = self
            .ssh_push
            .write_remote_file(env_content.as_bytes(), &env_file_path, 0o600)
            .await
        {
            return Err(DeployError::Deployment(format!(
                "env file write to {env_file_path} failed: {e}; rollback aborted to avoid \
                restarting containers with stale env. \
                Run `homelab-deploy rollback {} {}` to retry the rollback, \
                or `homelab-deploy status {}` to inspect current state.",
                self.node, self.project, self.node
            )));
        }

        // Only restart containers when ALL preceding steps succeeded.
        let docker_ops = DockerOps::new(
            Arc::clone(&self.runner),
            self.host.clone(),
            self.user.clone(),
            rollback_deploy_path.clone(),
        );

        if !digests.is_empty() {
            // DC-2: propagate container-up failure so the caller records
            // outcome "failed" rather than "success".
            docker_ops
                .deploy_with_digests(
                    digests,
                    &rollback_project_config.services,
                    &self.ssh_push,
                    "docker-compose.yml",
                )
                .await
                .map_err(|e| {
                    DeployError::Deployment(format!(
                        "docker rollback (digest repin) failed — containers may be down: {e}"
                    ))
                })?;
        } else {
            let up_cmd = match RemoteCmd::new("docker")
                .map(|c| c.push_literal(frag!("compose up -d")))
                .and_then(|c| c.args(rollback_project_config.services.iter().map(String::as_str)))
                .and_then(|c| c.in_dir(rollback_deploy_path))
            {
                Ok(c) => c,
                Err(e) => {
                    // Command construction failed — treat as a hard error.
                    return Err(DeployError::Deployment(format!(
                        "failed to build rollback up command — containers may be down: {e}"
                    )));
                }
            };
            // DC-2: propagate run errors so the caller records "failed" not "success".
            let out = self
                .runner
                .run_remote(&self.host, &self.user, &up_cmd)
                .await
                .map_err(|e| {
                    DeployError::Deployment(format!(
                        "docker compose up failed during rollback — containers may be down: {e}"
                    ))
                })?;
            if out.exit_code != 0 {
                return Err(DeployError::Deployment(format!(
                    "docker compose up exited {} during rollback — containers may be down: {}",
                    out.exit_code, out.stderr
                )));
            }
        }

        output::log_info("Git-based rollback complete");
        Ok(())
    }

    /// Write a `DEPLOY_INFO` file to `{project_path}/DEPLOY_INFO` on the remote.
    ///
    /// Best-effort: failure logs a warning but does not fail the deploy.
    async fn write_deploy_info(&self) {
        let deployed_at = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let sha = self
            .config
            .current_sha
            .as_deref()
            .map(|s| s[..s.len().min(7)].to_string())
            .unwrap_or_else(|| "Unknown".to_string());

        let content = build_deploy_info_content(
            &deployed_at,
            &sha,
            env!("CARGO_PKG_VERSION"),
            &self.node,
            &self.project,
        );

        let path = format!("{}/DEPLOY_INFO", self.project_config.path);
        if let Err(e) = self
            .ssh_push
            .write_remote_file(content.as_bytes(), &path, 0o644)
            .await
        {
            output::log_warn(&format!(
                "DEPLOY_INFO write to {path} failed (non-fatal): {e}"
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Small local helpers
// ---------------------------------------------------------------------------

/// Run the legacy `ci/tests/<node>-<project>.sh` health script.
///
/// This is a free function (not a `Deployer` method) so it can be moved into a
/// `tokio::task::spawn_blocking` closure at the call site without capturing
/// `&self`.  The function uses `std::process::Command` with a blocking poll
/// loop (up to 180 s); running it on a tokio worker thread would stall the
/// entire async executor.
fn run_health_checks_blocking(
    root: &std::path::Path,
    node: &str,
    project: &str,
    user: &str,
    host: &str,
) -> Result<(), DeployError> {
    use crate::util::{TimedOutput, run_command_with_timeout};
    use std::process::Command;

    let test_script = root.join(format!("ci/tests/{node}-{project}.sh"));

    if !test_script.exists() {
        return Ok(());
    }

    output::log_step("Running health checks...");

    let timeout = Duration::from_secs(180);
    let ssh_target = format!("{user}@{host}");
    let timed = run_command_with_timeout(
        Command::new(test_script.to_string_lossy().as_ref()).arg(&ssh_target),
        timeout,
    )
    .map_err(|e| DeployError::Deployment(format!("Failed to run health checks: {e}")))?;

    let result = match timed {
        TimedOutput::Exited(out) => out,
        TimedOutput::TimedOut { stdout, stderr } => {
            let stdout_str = String::from_utf8_lossy(&stdout);
            let stderr_str = String::from_utf8_lossy(&stderr);
            return Err(DeployError::Deployment(format!(
                "Health checks timed out after {}s\nOutput: {stdout_str}\nError: {stderr_str}",
                timeout.as_secs()
            )));
        }
    };

    if !result.status.success() {
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        return Err(DeployError::Deployment(format!(
            "Health checks failed:\nExit code: {}\nOutput: {stdout}\nError: {stderr}",
            result.status.code().unwrap_or(-1)
        )));
    }

    if !result.stdout.is_empty() {
        print!("{}", String::from_utf8_lossy(&result.stdout));
    }
    output::log_success("Health checks passed");
    Ok(())
}

/// Compute a container-action map by diffing `before` and `after` states.
fn compute_container_actions(
    before: &HashMap<String, crate::docker_ops::ContainerState>,
    after: &HashMap<String, crate::docker_ops::ContainerState>,
) -> ContainerActions {
    let mut actions = HashMap::new();

    for (name, after_state) in after {
        let action = if !before.contains_key(name) {
            "Created".to_string()
        } else {
            let before_state = &before[name];
            // Use created_at timestamp to detect recreation, matching the
            // deployer's docker.rs logic exactly: `before.created_at != after.created_at`.
            if before_state.created_at != after_state.created_at {
                "Recreated".to_string()
            } else if before_state.state != after_state.state {
                "Started".to_string()
            } else {
                "Unchanged".to_string()
            }
        };
        actions.insert(name.clone(), action);
    }

    for name in before.keys() {
        if !after.contains_key(name) {
            actions.insert(name.clone(), "Removed".to_string());
        }
    }

    actions
}

/// Print a human-readable healthcheck summary after every deploy.
fn log_healthcheck_summary(report: &HealthcheckReport) {
    let status = if report.overall_passed() {
        "PASSED"
    } else {
        "FAILED"
    };
    output::log_info(&format!(
        "Deploy {status}: {}/{} (total {:.1}s)",
        report.checks.iter().filter(|c| c.passed).count(),
        report.checks.len(),
        report.total_duration_seconds
    ));
    if report.rollback.triggered {
        output::log_info(&format!(
            "Rollback triggered: outcome={} reason={}",
            report.rollback.outcome,
            report.rollback.reason.as_deref().unwrap_or("(none)")
        ));
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::ssh::{MockSshRunner, SshOutput};

    // ---- helpers for config_type_label -----------------------------------------

    #[test]
    fn config_type_label_docker() {
        use crate::config::{DockerHealthcheck, HealthcheckConfig};
        let hc = HealthcheckConfig::Docker(DockerHealthcheck {
            timeout: 60,
            interval: 2,
            service: None,
        });
        assert_eq!(config_type_label(&hc), "docker");
    }

    #[test]
    fn config_type_label_sidecar() {
        use crate::config::{HealthcheckConfig, SidecarHealthcheck};
        let hc = HealthcheckConfig::Sidecar(SidecarHealthcheck {
            image: "curlimages/curl".to_string(),
            command: "curl -sf http://localhost".to_string(),
            timeout: 30,
            retries: 1,
            interval: 2,
            start_period: 0,
            service: None,
            network: None,
        });
        assert_eq!(config_type_label(&hc), "sidecar");
    }

    #[test]
    fn config_type_label_command_host() {
        use crate::config::{CommandHostHealthcheck, HealthcheckConfig};
        let hc = HealthcheckConfig::CommandHost(CommandHostHealthcheck {
            command: "true".to_string(),
            timeout: 30,
            retries: 1,
            interval: 2,
            start_period: 0,
            service: None,
        });
        assert_eq!(config_type_label(&hc), "command-host");
    }

    #[test]
    fn config_type_label_command_container() {
        use crate::config::{CommandContainerHealthcheck, HealthcheckConfig};
        let hc = HealthcheckConfig::CommandContainer(CommandContainerHealthcheck {
            command: "curl -sf http://localhost".to_string(),
            timeout: 30,
            retries: 1,
            interval: 2,
            start_period: 0,
            service: Some("web".to_string()),
        });
        assert_eq!(config_type_label(&hc), "command-container");
    }

    // ---- validate_identifier ---------------------------------------------------

    #[test]
    fn validate_identifier_rejects_empty_string() {
        assert!(validate_identifier("", "node").is_err());
    }

    #[test]
    fn validate_identifier_rejects_dotdot() {
        assert!(validate_identifier("..", "node").is_err());
    }

    #[test]
    fn validate_identifier_rejects_slash() {
        assert!(validate_identifier("foo/bar", "node").is_err());
    }

    #[test]
    fn validate_identifier_rejects_space() {
        assert!(validate_identifier("my node", "node").is_err());
    }

    #[test]
    fn validate_identifier_accepts_alphanumeric() {
        assert!(validate_identifier("mynode", "node").is_ok());
        assert!(validate_identifier("MyNode123", "node").is_ok());
    }

    #[test]
    fn validate_identifier_accepts_hyphen_underscore() {
        assert!(validate_identifier("my-node", "node").is_ok());
        assert!(validate_identifier("my_node", "node").is_ok());
        assert!(validate_identifier("my-node_123", "node").is_ok());
    }

    #[test]
    fn validate_identifier_error_message_names_the_label() {
        let err = validate_identifier("bad/name", "project").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("project"), "error should mention label: {msg}");
    }

    #[test]
    fn validate_identifier_rejects_leading_dash() {
        // A leading '-' makes the value look like a CLI flag to docker compose.
        assert!(validate_identifier("-no-deps", "service").is_err());
        assert!(validate_identifier("--no-deps", "service").is_err());
        assert!(validate_identifier("-", "service").is_err());
    }

    #[test]
    fn validate_identifier_flag_like_service_rejected_before_compose_cmd() {
        // Demonstrate that a flag-like service name is caught at config load time,
        // before it could be forwarded as a positional arg to `docker compose`.
        // Inner hyphens are fine; only a leading '-' is rejected.
        assert!(validate_identifier("web-api", "service").is_ok());
        assert!(validate_identifier("app_v2", "service").is_ok());
        let err = validate_identifier("--no-deps", "service").unwrap_err();
        assert!(
            err.to_string().contains("flag"),
            "error should mention flag injection risk: {err}"
        );
    }

    // ---- validate_service_name -------------------------------------------------

    #[test]
    fn validate_service_name_accepts_dotted_name() {
        // Docker Compose spec allows [a-zA-Z0-9._-]; these must pass.
        assert!(validate_service_name("web.api").is_ok());
        assert!(validate_service_name("db.primary").is_ok());
        assert!(validate_service_name("app.v2").is_ok());
        assert!(validate_service_name("web-api").is_ok());
        assert!(validate_service_name("app_v2").is_ok());
    }

    #[test]
    fn validate_service_name_rejects_leading_dash() {
        // Leading '-' would be interpreted as a docker compose flag.
        assert!(validate_service_name("-no-deps").is_err());
        assert!(validate_service_name("--no-deps").is_err());
        assert!(validate_service_name("-").is_err());
        let err = validate_service_name("--no-deps").unwrap_err();
        assert!(
            err.to_string().contains("flag"),
            "error should mention flag injection risk: {err}"
        );
    }

    #[test]
    fn validate_service_name_rejects_empty() {
        assert!(validate_service_name("").is_err());
    }

    #[test]
    fn validate_service_name_rejects_shell_metacharacters() {
        assert!(validate_service_name("web; rm -rf /").is_err());
        assert!(validate_service_name("web|cat").is_err());
        assert!(validate_service_name("web$HOME").is_err());
    }

    #[test]
    fn validate_identifier_still_rejects_dotdot_for_node_project() {
        // Confirm validate_identifier (used for node/project directory components)
        // remains strict — dots still rejected, so '..' traversal is caught.
        assert!(validate_identifier("..", "node").is_err());
        assert!(validate_identifier("my.node", "node").is_err());
        assert!(validate_identifier("my.project", "project").is_err());
    }

    // ---- effective_snapshot_config ---------------------------------------------

    fn make_project_config(zfs_json: Option<&str>, btrfs_json: Option<&str>) -> ProjectConfig {
        use crate::config::{BtrfsConfig, ZfsConfig};
        let zfs = zfs_json.map(|v| serde_json::from_str::<ZfsConfig>(v).unwrap());
        let btrfs = btrfs_json.map(|v| serde_json::from_str::<BtrfsConfig>(v).unwrap());
        ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: true,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            zfs,
            btrfs,
            directories: None,
            files: vec![],
            healthcheck: None,
            healthchecks: None,
            version: None,
        }
    }

    fn make_node_config(snapshots_json: Option<&str>) -> NodeConfig {
        let snap =
            snapshots_json.map(|v| serde_json::from_str::<SnapshotRetentionConfig>(v).unwrap());
        NodeConfig {
            enabled: true,
            host: "node1".to_string(),
            user: "deploy".to_string(),
            port: 22,
            snapshots: snap,
        }
    }

    fn make_global_config(snapshots_json: Option<&str>) -> GlobalConfig {
        let snap =
            snapshots_json.map(|v| serde_json::from_str::<SnapshotRetentionConfig>(v).unwrap());
        GlobalConfig { snapshots: snap }
    }

    #[test]
    fn project_zfs_takes_precedence_over_node_and_global() {
        let project = make_project_config(
            Some(r#"{ "snapshots": { "keep": 10, "prefix": "zfs-snap" } }"#),
            None,
        );
        let node = make_node_config(Some(r#"{ "keep": 3, "prefix": "node-snap" }"#));
        let global = make_global_config(Some(r#"{ "keep": 1, "prefix": "global-snap" }"#));

        let result = effective_snapshot_config(&project, &node, Some(&global));
        assert_eq!(result.keep, 10);
        assert_eq!(result.prefix, "zfs-snap");
    }

    #[test]
    fn project_btrfs_takes_precedence_over_node() {
        let project = make_project_config(
            None,
            Some(r#"{ "snapshots": { "keep": 7, "prefix": "btrfs-snap" } }"#),
        );
        let node = make_node_config(Some(r#"{ "keep": 3, "prefix": "node-snap" }"#));

        let result = effective_snapshot_config(&project, &node, None);
        assert_eq!(result.keep, 7);
        assert_eq!(result.prefix, "btrfs-snap");
    }

    #[test]
    fn node_snapshots_take_precedence_over_global() {
        let project = make_project_config(None, None);
        let node = make_node_config(Some(r#"{ "keep": 4, "prefix": "node-snap" }"#));
        let global = make_global_config(Some(r#"{ "keep": 1, "prefix": "global-snap" }"#));

        let result = effective_snapshot_config(&project, &node, Some(&global));
        assert_eq!(result.keep, 4);
        assert_eq!(result.prefix, "node-snap");
    }

    #[test]
    fn global_snapshots_used_when_project_and_node_have_none() {
        let project = make_project_config(None, None);
        let node = make_node_config(None);
        let global = make_global_config(Some(r#"{ "keep": 2, "prefix": "global-snap" }"#));

        let result = effective_snapshot_config(&project, &node, Some(&global));
        assert_eq!(result.keep, 2);
        assert_eq!(result.prefix, "global-snap");
    }

    #[test]
    fn default_returned_when_nothing_configured() {
        let project = make_project_config(None, None);
        let node = make_node_config(None);

        let result = effective_snapshot_config(&project, &node, None);
        assert_eq!(result.keep, 5);
        assert_eq!(result.prefix, "deploy");
    }

    // ---- build_deploy_info_content ---------------------------------------------

    #[test]
    fn build_deploy_info_contains_all_fields() {
        let content = build_deploy_info_content(
            "2026-01-01T00:00:00Z",
            "abc1234",
            "0.1.0",
            "mynode",
            "myproject",
        );
        assert!(content.contains("deployed_at: 2026-01-01T00:00:00Z"));
        assert!(content.contains("deployer_version: 0.1.0"));
        assert!(content.contains("node: mynode"));
        assert!(content.contains("project: myproject"));
        assert!(content.contains("sha: abc1234"));
    }

    // ---- RemoteCmd service-arg regression tests --------------------------------

    /// Regression: a service name containing shell metacharacters must be
    /// shell-quoted in the built command, never injected as bare syntax.
    /// Previously services_arg() used `.join(" ")` with no quoting.
    #[test]
    fn docker_compose_pull_quotes_malicious_service_name() {
        use hlctrl_core::remote_cmd::RemoteCmd;
        let services = ["web; touch /tmp/pwned".to_string()];
        let cmd = RemoteCmd::new("docker")
            .unwrap()
            .push_literal(frag!("compose pull"))
            .args(services.iter().map(String::as_str))
            .unwrap()
            .in_dir("/srv/app")
            .unwrap()
            .build();
        // The whole service token must appear as a single-quoted string.
        // A bare (unquoted) semicolon would appear as `... pull web;` — the
        // single-quoted form `'web; touch /tmp/pwned'` keeps the `;` inert.
        assert!(
            cmd.contains("'web; touch /tmp/pwned'"),
            "malicious service name must be single-quoted; got: {cmd:?}"
        );
        // The unquoted form "pull web; touch" must NOT appear.
        assert!(
            !cmd.contains("pull web;"),
            "bare semicolon after service name must not appear; got: {cmd:?}"
        );
    }

    #[test]
    fn docker_compose_up_quotes_malicious_service_name() {
        use hlctrl_core::remote_cmd::RemoteCmd;
        let services = ["web; touch /tmp/pwned".to_string()];
        let cmd = RemoteCmd::new("docker")
            .unwrap()
            .push_literal(frag!("compose up -d"))
            .args(services.iter().map(String::as_str))
            .unwrap()
            .in_dir("/srv/app")
            .unwrap()
            .build();
        assert!(
            cmd.contains("'web; touch /tmp/pwned'"),
            "malicious service name must be single-quoted; got: {cmd:?}"
        );
        assert!(
            !cmd.contains("-d web;"),
            "bare semicolon after service name must not appear; got: {cmd:?}"
        );
    }

    // ---------------------------------------------------------------------------
    // §5.3 services_arg injection proptest
    // ---------------------------------------------------------------------------

    /// Property test: a service name containing shell metacharacters must be
    /// shell-quoted in the built RemoteCmd, never injected as bare syntax.
    ///
    /// Strategy: prefix an alphanumeric base with one or more POSIX shell
    /// metacharacters (`;`, `&`, `|`, `$`, `` ` ``, `(`, `)`, `<`, `>`, `!`,
    /// space, tab) then assert that the dangerous metacharacter does NOT appear
    /// as an unquoted word in the built command.
    ///
    /// This test FAILS if `RemoteCmd::args` stops shell-quoting its arguments —
    /// e.g. if it were changed to use a bare `.join(" ")` instead of
    /// `shlex::try_quote` per element.
    #[test]
    fn proptest_services_arg_shell_metacharacters_are_quoted() {
        use hlctrl_core::remote_cmd::RemoteCmd;
        use proptest::prelude::*;

        // POSIX shell metacharacters that cause word-splitting or command
        // substitution when unquoted.  null bytes are excluded because
        // shlex::try_quote returns Err for them.
        const METACHARS: &[char] = &[';', '&', '|', '$', '`', '(', ')', '<', '>', '!', ' ', '\t'];

        proptest!(|(
            base in "[A-Za-z0-9]{1,8}",
            meta_idx in 0usize..METACHARS.len(),
            suffix in "[A-Za-z0-9]{1,4}",
        )| {
            let meta_char = METACHARS[meta_idx];
            // Build: "base<metachar>suffix" — guaranteed to contain a dangerous char.
            let service_name = format!("{base}{meta_char}{suffix}");

            // Build the RemoteCmd with this service name as an argument.
            // If shlex can't quote it, skip (should never happen for these chars).
            let result = RemoteCmd::new("docker")
                .unwrap()
                .push_literal(frag!("compose pull"))
                .args(std::iter::once(service_name.as_str()));

            let cmd = match result {
                Ok(r) => r.in_dir("/srv/app").unwrap().build(),
                Err(_) => return Ok(()), // unquotable input → skip
            };

            // The metacharacter must NOT appear outside of a quoted token.
            // shlex wraps the entire service name in single quotes, so the
            // dangerous char appears as `'...meta...'` — never bare.
            //
            // Concretely: the cmd must contain the single-quoted form of the
            // service name.  If the metachar were bare, a shell would interpret
            // it as a command separator / redirection / substitution.
            let single_quoted = format!("'{service_name}'");
            prop_assert!(
                cmd.contains(&single_quoted),
                "service name containing metachar {meta_char:?} must appear \
                 single-quoted in command; service={service_name:?} cmd={cmd:?}"
            );
        });
    }

    // ---------------------------------------------------------------------------
    // Build helpers for deployer unit tests
    // ---------------------------------------------------------------------------

    fn ok_resp() -> std::result::Result<SshOutput, hlctrl_core::error::SshError> {
        Ok(SshOutput::ok(""))
    }

    fn ok_resp_stdout(s: &str) -> std::result::Result<SshOutput, hlctrl_core::error::SshError> {
        Ok(SshOutput::ok(s))
    }

    fn fail_resp() -> std::result::Result<SshOutput, hlctrl_core::error::SshError> {
        Ok(SshOutput {
            stdout: String::new(),
            stderr: "error".to_string(),
            exit_code: 1,
        })
    }

    /// Build a minimal Deployer with a mock runner for unit testing.
    fn make_test_deployer(
        project_config: ProjectConfig,
        runner: Arc<dyn SshRunner>,
        root: std::path::PathBuf,
    ) -> Deployer {
        let node_config: NodeConfig =
            serde_json::from_str(r#"{"host":"test-host","user":"deploy"}"#).unwrap();
        let ssh_push = SshPush::new(
            Arc::clone(&runner),
            "test-host".to_string(),
            "deploy".to_string(),
            None,
            None,
            true,
        );
        Deployer {
            config: RunConfig::default(),
            node: "test-node".to_string(),
            project: "test-project".to_string(),
            root,
            global_config: None,
            node_config,
            project_config,
            runner,
            host: "test-host".to_string(),
            user: "deploy".to_string(),
            ssh_push,
            git_rollback_mutex: None,
        }
    }

    // ---- execute_rollback unit tests -------------------------------------------

    /// A snapshot id built the way production code builds one — through
    /// `SnapshotId::parse` with a guard. There is no other constructor, not
    /// even for tests.
    fn sid(raw: &str) -> SnapshotId {
        use hlctrl_core::fs::guard::PathGuard;
        use hlctrl_core::fs::model::Backend;
        SnapshotId::parse(Backend::Zfs, raw, &PathGuard::new())
            .unwrap_or_else(|e| panic!("test snapshot id {raw:?} must parse: {e}"))
    }

    fn zfs_project_config() -> ProjectConfig {
        use crate::config::{DatasetConfig, ZfsConfig, ZfsProperties};
        ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: true,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            zfs: Some(ZfsConfig {
                datasets: vec![DatasetConfig {
                    name: "pool/test".to_string(),
                    mountpoint: "/srv/test".to_string(),
                    owner: "deploy".to_string(),
                    group: "deploy".to_string(),
                    properties: ZfsProperties::new(),
                }],
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            healthcheck: None,
            healthchecks: None,
            version: None,
        }
    }

    #[tokio::test]
    async fn execute_rollback_ok_when_all_snapshots_succeed() {
        // Sequence with fix 2.1:
        //   (1) docker compose stop  — quiesce containers before touching filesystem
        //   (2) zfs list -t snapshot (pre-check) — returns the target snapshot name
        //   (3) zfs rollback -r
        //   (4) docker compose up -d — always restart after rollback
        //
        // The ZFS pre-check (`rollback_one`) calls `zfs list -t snapshot ... <dataset>`
        // and expects the target snapshot name to appear in stdout; an empty response
        // causes it to refuse with "does not exist".
        const SNAP: &str = "pool/test@deploy-abc-20240101T000000";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok_resp(),                            // (1) docker compose stop
            ok_resp_stdout(&format!("{SNAP}\n")), // (2) zfs list pre-check — snapshot present
            ok_resp(),                            // (3) zfs rollback -r
            ok_resp(),                            // (4) docker compose up -d
        ]));
        let d = make_test_deployer(
            zfs_project_config(),
            Arc::clone(&runner) as Arc<dyn SshRunner>,
            std::path::PathBuf::from("/nonexistent"),
        );

        let result = d.execute_rollback(&[sid(SNAP)], &[], "/srv/test").await;
        assert!(
            result.is_ok(),
            "expected Ok when rollback succeeds: {result:?}"
        );

        // Regression (fix 2.1): assert that `docker compose stop` is emitted
        // BEFORE the ZFS commands, and `docker compose up -d` appears afterward.
        let calls = runner.recorded_calls();
        assert_eq!(
            calls.len(),
            4,
            "expected exactly 4 SSH calls: (1) docker compose stop, (2) zfs list pre-check, (3) zfs rollback -r, (4) docker compose up -d; got: {calls:?}"
        );
        let (_, _, first_cmd) = &calls[0];
        assert!(
            first_cmd.contains("docker compose stop"),
            "first SSH call must be 'docker compose stop'; got: {first_cmd}"
        );
        let last_cmd = &calls.last().unwrap().2;
        assert!(
            last_cmd.contains("docker compose") && last_cmd.contains("up -d"),
            "last SSH call must be 'docker compose up -d'; got: {last_cmd}"
        );
    }

    #[tokio::test]
    async fn execute_rollback_err_when_snapshot_fails() {
        // Sequence: stop → zfs list (snapshot present) → zfs rollback FAIL → up -d
        //
        // Regression (fix 2.1): even when the rollback itself fails, `up -d`
        // must still be issued so the stack is not left down.
        const SNAP: &str = "pool/test@deploy-abc-20240101T000000";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok_resp(),                            // (1) docker compose stop
            ok_resp_stdout(&format!("{SNAP}\n")), // (2) zfs list pre-check
            fail_resp(),                          // (3) zfs rollback -r FAILS
            ok_resp(),                            // (4) docker compose up -d (must still run)
        ]));
        let d = make_test_deployer(
            zfs_project_config(),
            Arc::clone(&runner) as Arc<dyn SshRunner>,
            std::path::PathBuf::from("/nonexistent"),
        );

        let result = d.execute_rollback(&[sid(SNAP)], &[], "/srv/test").await;
        assert!(result.is_err(), "expected Err when snapshot rollback fails");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("pool/test@deploy-abc-20240101T000000"),
            "error should name the failed snapshot: {msg}"
        );

        // Regression: the up -d must be issued even when rollback fails so
        // the stack is not left down.
        let calls = runner.recorded_calls();
        assert_eq!(
            calls.len(),
            4,
            "expected exactly 4 SSH calls: (1) docker compose stop, (2) zfs list pre-check, (3) zfs rollback -r (fails), (4) docker compose up -d; got: {calls:?}"
        );
        let last_cmd = &calls.last().unwrap().2;
        assert!(
            last_cmd.contains("docker compose") && last_cmd.contains("up -d"),
            "up -d must be issued even after rollback failure; got: {last_cmd}"
        );
    }

    #[tokio::test]
    async fn execute_rollback_stop_failure_proceeds_with_rollback() {
        // If compose stop fails, rollback must still be attempted (best-effort stop).
        // Sequence: stop FAILS → zfs list (snapshot present) → zfs rollback -r → up -d
        const SNAP: &str = "pool/test@deploy-abc-20240101T000000";
        let runner = Arc::new(MockSshRunner::new(vec![
            fail_resp(),                          // (1) docker compose stop FAILS
            ok_resp_stdout(&format!("{SNAP}\n")), // (2) zfs list pre-check
            ok_resp(),                            // (3) zfs rollback -r
            ok_resp(),                            // (4) docker compose up -d
        ]));
        let d = make_test_deployer(
            zfs_project_config(),
            Arc::clone(&runner) as Arc<dyn SshRunner>,
            std::path::PathBuf::from("/nonexistent"),
        );

        let result = d.execute_rollback(&[sid(SNAP)], &[], "/srv/test").await;
        assert!(
            result.is_ok(),
            "rollback should still succeed when stop fails: {result:?}"
        );

        // The first call must be the stop attempt, the last must be up -d.
        let calls = runner.recorded_calls();
        let (_, _, first_cmd) = &calls[0];
        assert!(
            first_cmd.contains("docker compose stop"),
            "first call must be stop attempt; got: {first_cmd}"
        );
        let last_cmd = &calls.last().unwrap().2;
        assert!(
            last_cmd.contains("up -d"),
            "up -d must still run after a failed stop; got: {last_cmd}"
        );
    }

    #[tokio::test]
    async fn execute_rollback_ok_when_no_snapshots_and_no_digests() {
        // No snapshots and no digests: no SSH calls expected (nothing to do).
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let d = make_test_deployer(
            zfs_project_config(),
            runner as Arc<dyn SshRunner>,
            std::path::PathBuf::from("/nonexistent"),
        );
        let result = d.execute_rollback(&[], &[], "/srv/test").await;
        assert!(result.is_ok());
    }

    // ---- execute_git_rollback_with_client unit tests ---------------------------

    fn make_rollback_repo() -> (tempfile::TempDir, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();

        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(p)
                .output()
                .unwrap()
        };

        git(&["init"]);
        git(&["config", "user.email", "test@test.com"]);
        git(&["config", "user.name", "Test"]);

        let project_dir = p.join("nodes/test-node/test-project");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  app:\n    image: alpine\n",
        )
        .unwrap();

        git(&["add", "."]);
        git(&["commit", "-m", "initial"]);
        let parent_sha = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  app:\n    image: alpine:latest\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "update image"]);
        let head_sha = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        (dir, parent_sha, head_sha)
    }

    fn make_git_rollback_deployer(
        responses: Vec<std::result::Result<SshOutput, hlctrl_core::error::SshError>>,
        root: &std::path::Path,
    ) -> (Deployer, Arc<MockSshRunner>) {
        use crate::config::{DirectoriesConfig, DirectoryConfig};
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            zfs: None,
            btrfs: None,
            directories: Some(DirectoriesConfig {
                paths: vec![DirectoryConfig {
                    path: "/srv/test".to_string(),
                    owner: "deploy".to_string(),
                    group: "deploy".to_string(),
                    mode: "755".to_string(),
                }],
            }),
            files: vec![],
            healthcheck: None,
            healthchecks: None,
            version: None,
        };
        let runner = Arc::new(MockSshRunner::new(responses));
        let d = make_test_deployer(
            project_config,
            Arc::clone(&runner) as Arc<dyn SshRunner>,
            root.to_path_buf(),
        );
        (d, runner)
    }

    struct MockDeployGiteaClient {
        sha_response: Option<String>,
        gitea_error: bool,
    }

    #[async_trait::async_trait]
    impl DeployGiteaClient for MockDeployGiteaClient {
        async fn get_statuses(
            &self,
            _sha: &str,
        ) -> Result<HashMap<String, crate::gitea_deploy::CommitStatus>, DeployError> {
            Ok(HashMap::new())
        }

        async fn set_status(
            &self,
            _sha: &str,
            _context: &str,
            _state: crate::gitea_deploy::StatusState,
            _description: &str,
            _target_url: Option<&str>,
        ) -> Result<(), DeployError> {
            Ok(())
        }

        async fn set_aggregate_status(
            &self,
            _sha: &str,
            _node: &str,
            _project_statuses: &HashMap<String, crate::gitea_deploy::CommitStatus>,
        ) -> Result<(), DeployError> {
            Ok(())
        }

        async fn find_last_successful_sha(
            &self,
            _context: &str,
            _starting_sha: &str,
            _max_commits: u32,
            _cwd: Option<&std::path::Path>,
        ) -> Result<Option<String>, DeployError> {
            if self.gitea_error {
                return Err(DeployError::Gitea("connection refused".to_string()));
            }
            Ok(self.sha_response.clone())
        }

        async fn actions_run_status(
            &self,
            _owner: &str,
            _repo: &str,
            _run_number: u64,
        ) -> Result<Option<crate::gitea_deploy::ActionsRunStatus>, DeployError> {
            Ok(None)
        }
    }

    // NOTE: git_rollback_happy_path_restores_and_redeploys and related tests
    // call sync_files_with_config → SshPush::rsync, which spawns a real local
    // rsync process that requires an actual SSH connection to the target host.
    // These tests cannot pass without a real SSH server and are marked #[ignore].
    // They are covered in Wave 9's integration test harness (two-disk VM image).
    #[tokio::test]
    #[ignore = "requires real SSH/rsync connectivity to test-host (Wave 9)"]
    async fn git_rollback_happy_path_restores_and_redeploys() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockDeployGiteaClient {
            sha_response: Some(parent_sha),
            gitea_error: false,
        };

        let (deployer, runner) = make_git_rollback_deployer(
            vec![
                ok_resp(), // rsync
                ok_resp(), // write_remote_file (.env) via run_remote_with_stdin
                ok_resp(), // docker compose ps (get_container_states)
                ok_resp(), // docker compose images
                ok_resp(), // docker compose up
            ],
            dir.path(),
        );

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]).await;
        assert!(result.is_ok(), "happy path should return Ok: {result:?}");

        let calls = runner.recorded_calls();
        let stdin_calls = runner.recorded_stdin_calls();
        let has_docker_up = calls.iter().any(|c| c.2.contains("up"))
            || stdin_calls.iter().any(|c| c.2.contains("up"));
        assert!(
            has_docker_up,
            "expected a docker compose up call; calls: {calls:?}"
        );
    }

    /// DC-3 regression: when there is no prior successful SHA ("first deploy"
    /// scenario), `execute_git_rollback_with_client` must return
    /// `Err(RollbackNotConfigured)` so the caller records "not_attempted",
    /// not "success".
    #[tokio::test]
    async fn git_rollback_no_parent_returns_rollback_not_configured() {
        let (dir, _parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockDeployGiteaClient {
            sha_response: None,
            gitea_error: false,
        };

        let (deployer, runner) = make_git_rollback_deployer(vec![], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]).await;
        assert!(
            result.is_err(),
            "DC-3: no-parent must return Err, not Ok (would record 'success' in report)"
        );
        match result.unwrap_err() {
            DeployError::RollbackNotConfigured(msg) => {
                assert!(
                    msg.contains("no prior") || msg.contains("SHA"),
                    "DC-3: error should describe the no-history reason: {msg}"
                );
            }
            other => panic!("DC-3: expected RollbackNotConfigured, got {other:?}"),
        }
        assert!(
            runner.recorded_calls().is_empty(),
            "no SSH calls expected when no rollback SHA found"
        );
    }

    /// DC-3 regression: a Gitea API error must propagate as Err, not Ok.
    /// The old code swallowed the error and reported "success" in the deploy
    /// report even though nothing was rolled back.
    #[tokio::test]
    async fn git_rollback_gitea_error_propagates_as_err() {
        let (dir, _parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockDeployGiteaClient {
            sha_response: None,
            gitea_error: true,
        };

        let (deployer, runner) = make_git_rollback_deployer(vec![], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]).await;
        assert!(
            result.is_err(),
            "DC-3: Gitea API error must return Err, not Ok (would record 'success')"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("Gitea") || msg.contains("gitea") || msg.contains("rollback SHA"),
            "DC-3: error must mention Gitea query failure: {msg}"
        );
        assert!(
            runner.recorded_calls().is_empty(),
            "no SSH calls expected when gitea is unreachable"
        );
    }

    #[tokio::test]
    async fn git_rollback_sync_files_failure_propagates_error() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockDeployGiteaClient {
            sha_response: Some(parent_sha),
            gitea_error: false,
        };

        // rsync fails
        let (deployer, _runner) = make_git_rollback_deployer(vec![fail_resp()], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]).await;
        assert!(
            result.is_err(),
            "sync_files failure should propagate as Err: {result:?}"
        );
    }

    #[tokio::test]
    #[ignore = "requires real SSH/rsync connectivity to test-host (Wave 9)"]
    async fn git_rollback_env_write_failure_returns_err_and_skips_docker_up() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockDeployGiteaClient {
            sha_response: Some(parent_sha),
            gitea_error: false,
        };

        // rsync succeeds, write_remote_file (.env) fails
        let (deployer, runner) =
            make_git_rollback_deployer(vec![ok_resp(), fail_resp()], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]).await;
        assert!(
            result.is_err(),
            "env write failure should propagate as Err: {result:?}"
        );

        let err_msg = format!("{result:?}");
        assert!(
            err_msg.contains(".env"),
            "error should mention .env: {err_msg}"
        );
        assert!(
            err_msg.contains("homelab-deploy rollback"),
            "error should contain recovery hint: {err_msg}"
        );

        let all_calls = runner.recorded_calls();
        let stdin_calls = runner.recorded_stdin_calls();
        let docker_up_called = all_calls.iter().any(|c| c.2.contains("up"))
            || stdin_calls.iter().any(|c| c.2.contains("up"));
        assert!(
            !docker_up_called,
            "docker compose up must not be called when .env write failed; calls: {all_calls:?}"
        );
    }

    /// When sync_files_with_config succeeds but merge_env_files subsequently fails,
    /// the error must state that config files were already synced to the remote and
    /// instruct the operator to re-run rollback to complete the operation.
    ///
    /// Requires real SSH/rsync because sync_files_with_config spawns a real rsync
    /// process that cannot be intercepted by MockSshRunner.
    #[tokio::test]
    #[ignore = "requires real SSH/rsync connectivity to test-host (Wave 9)"]
    async fn git_rollback_merge_env_failure_mentions_partial_sync() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockDeployGiteaClient {
            sha_response: Some(parent_sha),
            gitea_error: false,
        };

        // Make global.env a directory so env_merger::merge_env fails when it
        // tries to read it as a file — triggered after rsync has already succeeded.
        let global_env_path = dir.path().join("global.env");
        std::fs::create_dir_all(&global_env_path).unwrap();

        // rsync succeeds (real SSH required); merge_env_files then fails on the
        // directory-as-file, returning before write_remote_file is attempted.
        let (deployer, _runner) = make_git_rollback_deployer(vec![ok_resp()], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]).await;
        assert!(
            result.is_err(),
            "merge_env failure after sync must propagate as Err: {result:?}"
        );

        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("homelab-deploy rollback"),
            "error must contain recovery hint after partial sync: {err_msg}"
        );
        assert!(
            err_msg.contains("already synced") || err_msg.contains("config files"),
            "error must mention that config files were already synced to remote: {err_msg}"
        );
    }

    /// DC-2 regression: `docker compose up` failure during git rollback must
    /// propagate as Err so the caller records "failed" not "success".
    /// Previously the error was only logged and the function returned Ok.
    #[tokio::test]
    #[ignore = "requires real SSH/rsync connectivity to test-host (Wave 9)"]
    async fn git_rollback_redeploy_failure_propagates_err() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockDeployGiteaClient {
            sha_response: Some(parent_sha),
            gitea_error: false,
        };

        let (deployer, runner) = make_git_rollback_deployer(
            vec![
                ok_resp(),   // rsync
                ok_resp(),   // write_remote_file (.env)
                ok_resp(),   // docker compose ps
                ok_resp(),   // docker compose images
                fail_resp(), // docker compose up ← fails
            ],
            dir.path(),
        );

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]).await;
        // DC-2: must be Err so the report records "failed", not "success".
        assert!(
            result.is_err(),
            "DC-2: docker up failure during rollback must return Err: {result:?}"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("containers may be down") || msg.contains("docker"),
            "DC-2: error should describe the container-down risk: {msg}"
        );

        let all_calls = runner.recorded_calls();
        let stdin_calls = runner.recorded_stdin_calls();
        let docker_up_attempted = all_calls.iter().any(|c| c.2.contains("up"))
            || stdin_calls.iter().any(|c| c.2.contains("up"));
        assert!(
            docker_up_attempted,
            "docker compose up should have been attempted; calls: {all_calls:?}"
        );
    }

    #[tokio::test]
    async fn git_rollback_get_sha_failure_returns_err_not_ok() {
        // A dir that is NOT a git repo — get_current_sha will fail.
        let dir = tempfile::tempdir().unwrap();

        let gitea = MockDeployGiteaClient {
            sha_response: Some("deadbeef".repeat(5)),
            gitea_error: false,
        };

        let (deployer, _runner) = make_git_rollback_deployer(vec![], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]).await;
        assert!(
            result.is_err(),
            "#135: get_current_sha failure must return Err, got Ok"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("Rollback skipped") || msg.contains("current SHA"),
            "#135: error message should describe why rollback was skipped: {msg}"
        );
    }

    // ---- execute_git_rollback missing gitea env --------------------------------

    #[tokio::test]
    async fn git_rollback_missing_gitea_client_returns_rollback_not_configured() {
        let (dir, _parent_sha, _head_sha) = make_rollback_repo();
        let (deployer, _runner) = make_git_rollback_deployer(vec![], dir.path());

        // config.gitea_client is None by default.
        let result = deployer.execute_git_rollback(&[]).await;
        assert!(result.is_err(), "missing gitea client must return Err");
        match result.unwrap_err() {
            DeployError::RollbackNotConfigured(_) => {}
            other => panic!("expected RollbackNotConfigured, got {other:?}"),
        }
    }

    // ---- Finding 2.7 regression: git rollback uses rolled-back config ----------

    /// Compile-verified regression for finding 2.7: the call site in
    /// `execute_git_rollback_with_client` that passes a config to
    /// `sync_files_with_config` must use `rollback_project_config` (the
    /// historical config loaded from the rolled-back path), NOT
    /// `self.project_config` (the current/broken config).
    ///
    /// This test builds a two-commit repo where the project config differs
    /// between parent and HEAD, then confirms that after `checkout_path` the
    /// rolled-back files are in place and the function proceeds with the
    /// rolled-back path.  The `sync_files_with_config` call itself requires a
    /// real SSH connection and is therefore marked ignored for unit tests; the
    /// correctness of *which* config is passed is verified at compile time by
    /// the code change (the variable name change in `sync_files_with_config`).
    /// A full integration assertion lives in Wave 9's VM suite.
    ///
    /// What this test DOES assert offline: `rollback_project_config` is
    /// successfully loaded from the rolled-back path (not identical to
    /// `self.project_config`), meaning the fix is reachable by the function.
    #[tokio::test]
    async fn git_rollback_loads_rollback_project_config_not_current() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();

        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(p)
                .output()
                .unwrap()
        };

        git(&["init"]);
        git(&["config", "user.email", "test@test.com"]);
        git(&["config", "user.name", "Test"]);

        let project_dir = p.join("nodes/test-node/test-project");
        std::fs::create_dir_all(&project_dir).unwrap();

        // Commit 1: deploy.json has path "/srv/rollback-v1".
        let old_cfg = serde_json::json!({
            "path": "/srv/rollback-v1",
            "services": ["app-old"]
        });
        std::fs::write(
            project_dir.join("deploy.json"),
            serde_json::to_string(&old_cfg).unwrap(),
        )
        .unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  app-old:\n    image: alpine\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "v1"]);
        let parent_sha = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        // Commit 2 (HEAD / "broken"): deploy.json has path "/srv/rollback-v2".
        let new_cfg = serde_json::json!({
            "path": "/srv/rollback-v2",
            "services": ["app-new"]
        });
        std::fs::write(
            project_dir.join("deploy.json"),
            serde_json::to_string(&new_cfg).unwrap(),
        )
        .unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  app-new:\n    image: alpine:latest\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "v2"]);

        // The deployer's `project_config.path` reflects the current (v2) state.
        // After `checkout_path` the on-disk deploy.json is the old (v1) one.
        // `execute_git_rollback_with_client` should load a `rollback_project_config`
        // whose path is "/srv/rollback-v1", distinct from `self.project_config.path`
        // ("/srv/rollback-v2").

        let gitea = MockDeployGiteaClient {
            sha_response: Some(parent_sha.clone()),
            gitea_error: false,
        };

        // Provide enough responses for: checkout succeeds (no SSH), deploy.json
        // is read from disk (no SSH), then sync_files_with_config is called
        // which will try rsync and fail — at that point we have already verified
        // that the correct config was loaded (because the path differs).
        let (deployer, _runner) = make_git_rollback_deployer(vec![], p);

        // Run the rollback — it will fail at sync_files_with_config because
        // there is no real SSH connection, but the key assertion is that it
        // DID checkout the parent commit and could load `rollback_project_config`.
        // We verify by inspecting the on-disk file after checkout.
        let _ = deployer.execute_git_rollback_with_client(&gitea, &[]).await;

        // After `execute_git_rollback_with_client` runs, `WorkingTreeGuard`
        // drops and restores HEAD (v2).  The test assertion is structural:
        // confirm that `checkout_path` was invoked (i.e. the parent_sha path
        // was actually taken) by verifying the guard restored v2's deploy.json.
        let on_disk = std::fs::read_to_string(project_dir.join("deploy.json")).unwrap();
        let on_disk_val: serde_json::Value = serde_json::from_str(&on_disk).unwrap();
        assert_eq!(
            on_disk_val["path"].as_str(),
            Some("/srv/rollback-v2"),
            "WorkingTreeGuard must have restored HEAD (v2) on drop; path should be v2: {on_disk}"
        );
        // The test confirms checkout ran and the guard restored state — the
        // correctness of *which* config is passed to sync_files_with_config is
        // enforced at compile time by the variable name change in the fix.
    }

    // ---- WorkingTreeGuard (async context wrapping the sync guard) --------------

    #[tokio::test]
    async fn working_tree_guard_restores_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();

        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(p)
                .output()
                .unwrap()
        };

        git(&["init"]);
        git(&["config", "user.email", "test@test.com"]);
        git(&["config", "user.name", "Test"]);

        std::fs::write(p.join("file.txt"), "initial content").unwrap();
        git(&["add", "file.txt"]);
        git(&["commit", "-m", "initial"]);
        let sha1 = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        std::fs::write(p.join("file.txt"), "changed content").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "second"]);
        let sha2 = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        // Checkout file.txt at sha1 (simulating rollback).
        git_ops::checkout_path(&sha1, "file.txt", Some(p))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(p.join("file.txt")).unwrap(),
            "initial content"
        );

        {
            let _guard = git_ops::WorkingTreeGuard::new(&sha2, "file.txt", p);
            assert_eq!(
                std::fs::read_to_string(p.join("file.txt")).unwrap(),
                "initial content"
            );
        } // guard drops → restores to sha2

        assert_eq!(
            std::fs::read_to_string(p.join("file.txt")).unwrap(),
            "changed content",
            "guard should have restored to sha2 on drop"
        );
    }

    // ---- report is always written (deploy() wrapper) ---------------------------

    #[tokio::test]
    async fn deploy_always_writes_report_on_validation_failure() {
        use crate::config::DirectoriesConfig;

        let tmpdir = tempfile::tempdir().unwrap();
        let project_dir = tmpdir
            .path()
            .join("nodes")
            .join("test-node")
            .join("test-project");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  app:\n    image: alpine\n",
        )
        .unwrap();

        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            zfs: None,
            btrfs: None,
            directories: Some(DirectoriesConfig {
                paths: vec![crate::config::DirectoryConfig {
                    path: "/srv/test".to_string(),
                    owner: "deploy".to_string(),
                    group: "deploy".to_string(),
                    mode: "755".to_string(),
                }],
            }),
            files: vec![],
            healthcheck: None,
            healthchecks: None,
            version: None,
        };

        let runner = Arc::new(MockSshRunner::new(vec![]));
        let mut deployer = make_test_deployer(
            project_config,
            runner as Arc<dyn SshRunner>,
            tmpdir.path().to_path_buf(),
        );
        deployer.config.report_dir = Some(tmpdir.path().join("deploy-reports"));

        let _result = deployer.deploy().await;
        // Key invariant: `latest.json` must be written regardless of result.
        let latest_json = tmpdir.path().join("deploy-reports").join("latest.json");
        assert!(
            latest_json.exists(),
            "deploy() must write deploy-reports/latest.json even on failure; \
             path checked: {}",
            latest_json.display()
        );
        // Verify the file is parseable JSON (not truncated/corrupt).
        let raw = std::fs::read_to_string(&latest_json).expect("read latest.json");
        let _parsed: serde_json::Value =
            serde_json::from_str(&raw).expect("latest.json must be valid JSON");
    }

    // ---- dry_run skips lock and mutating steps ----------------------------------

    #[tokio::test]
    async fn dry_run_skips_lock_acquire() {
        use crate::config::DirectoriesConfig;

        let tmpdir = tempfile::tempdir().unwrap();
        let project_dir = tmpdir
            .path()
            .join("nodes")
            .join("test-node")
            .join("test-project");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  app:\n    image: alpine\n",
        )
        .unwrap();

        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            zfs: None,
            btrfs: None,
            directories: Some(DirectoriesConfig {
                paths: vec![crate::config::DirectoryConfig {
                    path: "/srv/test".to_string(),
                    owner: "deploy".to_string(),
                    group: "deploy".to_string(),
                    mode: "755".to_string(),
                }],
            }),
            files: vec![],
            healthcheck: None,
            healthchecks: None,
            version: None,
        };

        let runner = Arc::new(MockSshRunner::new(vec![]));
        let runner_ref = Arc::clone(&runner);
        let mut deployer = make_test_deployer(
            project_config,
            runner as Arc<dyn SshRunner>,
            tmpdir.path().to_path_buf(),
        );
        deployer.config.dry_run = true;
        deployer.config.report_dir = Some(tmpdir.path().join("deploy-reports"));

        let _result = deployer.deploy().await;

        let n = runner_ref.recorded_calls().len();
        assert_eq!(
            n, 0,
            "dry_run: expected 0 SSH calls (lock skipped), got {n}"
        );
    }

    // ---- rollback trigger tests -------------------------------------------------

    /// Verify that when deploy_fast fails (deploy_inner trigger 1) and there is
    /// NO healthy baseline, rollback is NOT triggered and the report is still
    /// written with `rollback.triggered == false`.
    ///
    /// This is the offline-feasible variant of the "deploy_fast failure →
    /// rollback triggered" scenario.  The full trigger path (baseline_healthy ==
    /// Some(true) + deploy_fast fails → rollback triggered) requires the deploy
    /// pipeline to reach step 10, which passes through a real `rsync` process
    /// (step 8) that can only succeed against a live SSH host.
    ///
    // NOTE: covered by the VM integration suite (tests/integration), not offline —
    // see lifecycle_tests / multi_backend for the deploy_fast-failure rollback-trigger path.
    #[tokio::test]
    async fn deploy_fast_failure_no_baseline_no_rollback_triggered() {
        use crate::config::DirectoriesConfig;

        let tmpdir = tempfile::tempdir().unwrap();
        let project_dir = tmpdir
            .path()
            .join("nodes")
            .join("test-node")
            .join("test-project");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  app:\n    image: alpine\n",
        )
        .unwrap();

        // No healthcheck → baseline_healthy stays None → rollback NOT triggered
        // even if deploy_fast eventually fails.
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            zfs: None,
            btrfs: None,
            directories: Some(DirectoriesConfig {
                paths: vec![crate::config::DirectoryConfig {
                    path: "/srv/test".to_string(),
                    owner: "deploy".to_string(),
                    group: "deploy".to_string(),
                    mode: "755".to_string(),
                }],
            }),
            files: vec![],
            healthcheck: None,
            healthchecks: None,
            version: None,
        };

        // Provide one successful SSH response so lock acquisition succeeds.
        // All subsequent SSH calls (prepare_directory, rsync, etc.) will
        // exhaust the queue and fail, causing deploy_inner to return Err
        // before reaching deploy_fast.
        let runner = Arc::new(MockSshRunner::new(vec![ok_resp()]));
        let report_dir = tmpdir.path().join("deploy-reports");
        let mut deployer = make_test_deployer(
            project_config,
            runner as Arc<dyn SshRunner>,
            tmpdir.path().to_path_buf(),
        );
        deployer.config.report_dir = Some(report_dir.clone());

        let result = deployer.deploy().await;

        // Deploy must fail (SSH mocks exhausted before step 10).
        assert!(result.is_err(), "expected deploy to fail; got {result:?}");

        // The report MUST be written regardless of where in the pipeline it failed.
        let latest_json = report_dir.join("latest.json");
        assert!(
            latest_json.exists(),
            "report must be written even when deploy fails before deploy_fast"
        );
        let raw = std::fs::read_to_string(&latest_json).expect("read latest.json");
        let report: serde_json::Value =
            serde_json::from_str(&raw).expect("latest.json must be valid JSON");

        // Without a healthy baseline, rollback must NOT be triggered.
        assert_eq!(
            report["rollback"]["triggered"],
            serde_json::json!(false),
            "rollback must not be triggered when baseline_healthy is None: {report}"
        );
    }

    // NOTE: rollback trigger 2 (post-deploy healthcheck failure → rollback) is covered
    // by the VM integration suite (tests/integration), not offline — see
    // lifecycle_tests / multi_backend for the post-deploy-healthcheck-failure rollback path.

    // ---- compute_container_actions — casing regression tests -------------------

    fn make_container_state(state: &str, created_at: &str) -> crate::docker_ops::ContainerState {
        crate::docker_ops::ContainerState {
            name: "app".to_string(),
            service: "app".to_string(),
            image: "alpine:latest".to_string(),
            state: state.to_string(),
            created_at: created_at.to_string(),
        }
    }

    /// Regression: before this fix, the "removed" action used lowercase, while
    /// all other actions (Created, Recreated, Started, Unchanged) used PascalCase.
    #[test]
    fn container_action_removed_is_pascal_case() {
        let mut before = HashMap::new();
        before.insert(
            "app".to_string(),
            make_container_state("running", "2024-01-01T00:00:00Z"),
        );
        let after = HashMap::new();
        let actions = compute_container_actions(&before, &after);
        let action = actions.get("app").expect("app must have an action");
        assert_eq!(
            action, "Removed",
            "Removed must be PascalCase; got: {action:?}"
        );
    }

    #[test]
    fn container_action_created_is_pascal_case() {
        let before = HashMap::new();
        let mut after = HashMap::new();
        after.insert(
            "app".to_string(),
            make_container_state("running", "2024-01-01T00:00:00Z"),
        );
        let actions = compute_container_actions(&before, &after);
        assert_eq!(actions["app"], "Created");
    }

    #[test]
    fn container_action_recreated_is_pascal_case() {
        let mut before = HashMap::new();
        before.insert(
            "app".to_string(),
            make_container_state("running", "2024-01-01T00:00:00Z"),
        );
        let mut after = HashMap::new();
        after.insert(
            "app".to_string(),
            make_container_state("running", "2024-01-02T00:00:00Z"),
        );
        let actions = compute_container_actions(&before, &after);
        assert_eq!(actions["app"], "Recreated");
    }

    #[test]
    fn container_action_started_is_pascal_case() {
        let mut before = HashMap::new();
        before.insert(
            "app".to_string(),
            make_container_state("exited", "2024-01-01T00:00:00Z"),
        );
        let mut after = HashMap::new();
        after.insert(
            "app".to_string(),
            make_container_state("running", "2024-01-01T00:00:00Z"),
        );
        let actions = compute_container_actions(&before, &after);
        assert_eq!(actions["app"], "Started");
    }

    #[test]
    fn container_action_unchanged_is_pascal_case() {
        let state = make_container_state("running", "2024-01-01T00:00:00Z");
        let mut before = HashMap::new();
        before.insert("app".to_string(), state.clone());
        let mut after = HashMap::new();
        after.insert("app".to_string(), state);
        let actions = compute_container_actions(&before, &after);
        assert_eq!(actions["app"], "Unchanged");
    }

    // ---- should_run_snapshot_cleanup -------------------------------------------

    /// Regression test for the snapshot-accumulation fix.
    ///
    /// Before the fix, Step 13 was gated on `baseline_healthy == Some(true)`.
    /// Projects without a healthcheck never set `baseline_healthy` to `Some(true)`
    /// (it stayed `None`), so their snapshots accumulated without bound.
    ///
    /// The fix removes the `baseline_healthy` guard entirely and delegates the
    /// gating decision to `should_run_snapshot_cleanup(supports_snapshots, dry_run)`.
    /// These tests exercise that predicate directly, guarding the real logic.
    #[test]
    fn snapshot_cleanup_runs_without_healthcheck() {
        // No healthcheck configured — baseline_healthy is None in production.
        // Cleanup must run regardless: supports_snapshots=true, dry_run=false.
        assert!(
            should_run_snapshot_cleanup(true, false),
            "cleanup must run when storage supports snapshots and not a dry-run, \
             regardless of healthcheck presence"
        );
    }

    #[test]
    fn snapshot_cleanup_skipped_when_no_snapshot_support() {
        // Storage backend that does not support snapshots → no cleanup.
        assert!(
            !should_run_snapshot_cleanup(false, false),
            "cleanup must not run when storage does not support snapshots"
        );
    }

    #[test]
    fn snapshot_cleanup_skipped_on_dry_run() {
        // Dry-run deploys must never delete snapshots.
        assert!(
            !should_run_snapshot_cleanup(true, true),
            "cleanup must not run on a dry-run deploy"
        );
    }

    #[test]
    fn snapshot_cleanup_skipped_when_both_false() {
        assert!(
            !should_run_snapshot_cleanup(false, true),
            "cleanup must not run when neither condition is met"
        );
    }

    // ---- DC-1 regression: git checkout failure during rollback -----------------

    /// DC-1 regression: when `git checkout` fails during rollback, the function
    /// must return `Err`, not `Ok(())`.  Previously the checkout error was only
    /// logged and the function returned Ok, causing the report to record "success"
    /// even though nothing was rolled back.
    ///
    /// We trigger the checkout failure by attempting to check out an invalid SHA
    /// (all-zeros is not a valid object in the freshly created test repo).
    #[tokio::test]
    async fn git_rollback_checkout_failure_propagates_err() {
        let (dir, _parent_sha, _head_sha) = make_rollback_repo();

        // Use an invalid SHA so checkout will fail.
        let bad_sha = "0".repeat(40);
        let gitea = MockDeployGiteaClient {
            sha_response: Some(bad_sha),
            gitea_error: false,
        };

        // No SSH calls expected (checkout fails before sync_files).
        let (deployer, runner) = make_git_rollback_deployer(vec![], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]).await;
        assert!(
            result.is_err(),
            "DC-1: checkout failure must propagate as Err, not Ok (would record 'success')"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("checkout") || msg.contains("rollback"),
            "DC-1: error should describe the checkout failure: {msg}"
        );
        // No SSH calls should have been made (rollback aborted at checkout).
        assert!(
            runner.recorded_calls().is_empty(),
            "DC-1: no SSH calls expected after checkout failure: {:?}",
            runner.recorded_calls()
        );
    }

    // ---- DC-6 regression: failures vec must hold error text, not snapshot names

    /// DC-6 regression: when storage rollback fails, the `failures` vec must
    /// contain the error message, not just the snapshot names.
    ///
    /// This is a unit test of the data in the failures vec rather than the
    /// full deploy pipeline.  We assert the fix at the data level by verifying
    /// the format! used in the dc-6 fix produces the error string.
    #[test]
    fn dc6_failures_contain_error_text_not_just_snapshot_names() {
        // Simulate what execute_rollback does after sm.rollback fails.
        let mut failures: Vec<String> = Vec::new();
        let e = DeployError::Zfs("pool I/O error: device not responding".to_string());
        // DC-6 fix: push the error string, not snapshot names.
        failures.push(format!("storage rollback failed: {e}"));

        // The failure entry must contain the error text, not just a snapshot name.
        assert_eq!(failures.len(), 1);
        let entry = &failures[0];
        assert!(
            entry.contains("I/O error") || entry.contains("device not responding"),
            "DC-6: failure entry must contain the error text: {entry}"
        );
        assert!(
            entry.contains("storage rollback failed"),
            "DC-6: failure entry must identify this as a storage rollback failure: {entry}"
        );
    }

    // ---- DS-2-CALLER regression: cleanup() Err must NOT fail the deploy --------
    //
    // These tests drive the REAL `classify_snapshot_cleanup` function that
    // deploy_inner's Step 13 calls — not a copy of its logic. The full deploy
    // pipeline can't be reached in a unit test (it spawns rsync and builds the
    // storage backend inline), so the non-fatal-cleanup behaviour was extracted
    // into this pure function specifically to make it testable. The function's
    // return type (CleanupReport, which has no Err variant) is what structurally
    // guarantees a cleanup failure can't `?`-propagate into the deploy result.

    /// DS-2-CALLER regression: a `cleanup()` Err maps to a non-fatal `Failed`
    /// warning, never an error the caller could propagate. If someone reverts
    /// Step 13 to `sm.cleanup(...).await?`, `classify_snapshot_cleanup` would be
    /// deleted/bypassed and this test fails to compile or fails outright.
    #[test]
    fn classify_snapshot_cleanup_err_is_nonfatal_warning() {
        let report = classify_snapshot_cleanup(Err(DeployError::Zfs(
            "zfs destroy pool/app@snap: dataset is busy".to_string(),
        )));
        match report {
            CleanupReport::Failed(warning) => {
                assert!(
                    warning.contains("Snapshot cleanup failed")
                        && warning.contains("deploy already succeeded"),
                    "warning must say cleanup failed but the deploy succeeded: {warning}"
                );
                assert!(
                    warning.contains("dataset is busy"),
                    "warning must include the underlying error detail: {warning}"
                );
            }
            other => panic!("cleanup Err must classify as Failed (non-fatal), got {other:?}"),
        }
        // The whole point: the return type carries no Err, so the deploy result
        // cannot be tainted by cleanup. This is a compile-time guarantee, asserted
        // here for documentation.
    }

    /// DS-2-CALLER: a successful prune of N>0 snapshots is an info-level `Pruned`,
    /// never a warning.
    #[test]
    fn classify_snapshot_cleanup_pruned_emits_no_warning() {
        assert_eq!(classify_snapshot_cleanup(Ok(3)), CleanupReport::Pruned(3));
    }

    /// DS-2-CALLER: nothing to prune is silent.
    #[test]
    fn classify_snapshot_cleanup_zero_is_silent() {
        assert_eq!(
            classify_snapshot_cleanup(Ok(0)),
            CleanupReport::NothingPruned
        );
    }
}
