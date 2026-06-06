use std::collections::HashMap;
use std::process::Command;
use std::time::Duration;

use chrono::Utc;

use crate::config::{
    GlobalConfig, HealthcheckConfig, NodeConfig, ProjectConfig, SnapshotRetentionConfig,
};
use crate::docker::{self, DeployResult, DockerComposeClient, ImageDigest};
use crate::env_merger;
use crate::error::{ConfigError, DeployerError};
use crate::healthcheck::{self, HealthcheckResult};
use crate::output;
use crate::report::{CheckPhase, CheckResult, HealthcheckReport, RollbackInfo};
use crate::run_config::RunConfig;
use crate::ssh::SshClient;
use crate::storage::{self, StorageManager};
use crate::util::{run_command_with_timeout, TimedOutput};
use crate::validation;
use shlex;

pub type ContainerActions = HashMap<String, String>;

/// Validate that an identifier (node name or project name) only contains
/// characters safe for use as filesystem path components and shell arguments.
/// Rejects empty strings and any character outside `[A-Za-z0-9_-]`.
pub(crate) fn validate_identifier(value: &str, label: &str) -> Result<(), DeployerError> {
    if value.is_empty() {
        return Err(DeployerError::Validation(format!(
            "{label} must not be empty"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(DeployerError::Validation(format!(
            "{label} '{value}' contains invalid characters (allowed: [A-Za-z0-9_-])"
        )));
    }
    Ok(())
}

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
    if let Some(global) = global_config {
        if let Some(ref snap) = global.snapshots {
            return snap.clone();
        }
    }
    SnapshotRetentionConfig::default()
}

/// Map a `HealthcheckConfig` variant to a short, stable label string used in
/// `CheckResult::check_type` and displayed in reports.
pub(crate) fn config_type_label(config: &HealthcheckConfig) -> &'static str {
    match config {
        HealthcheckConfig::Docker(_) => "docker",
        HealthcheckConfig::Sidecar(_) => "sidecar",
        HealthcheckConfig::CommandHost(_) => "command-host",
        HealthcheckConfig::CommandContainer(_) => "command-container",
    }
}

pub struct Deployer {
    config: RunConfig,
    node: String,
    project: String,
    root: std::path::PathBuf,
    global_config: Option<GlobalConfig>,
    node_config: NodeConfig,
    project_config: ProjectConfig,
    ssh: SshClient,
}

impl Deployer {
    pub fn new(config: RunConfig) -> Result<Self, DeployerError> {
        let node = config.node.as_ref().ok_or_else(|| {
            ConfigError::Validation("RunConfig.node is required for Deployer".into())
        })?;
        let project = config.project.as_ref().ok_or_else(|| {
            ConfigError::Validation("RunConfig.project is required for Deployer".into())
        })?;

        // Fix 4: validate identifiers before using them in path construction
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

        let ssh_host = config.ssh_host.as_deref().unwrap_or(&node_config.host);
        let ssh_port = config.ssh_port.unwrap_or(node_config.port);

        let ssh = SshClient::new(
            ssh_host,
            &node_config.user,
            ssh_port,
            config.ssh_identity_file.as_deref(),
            config.ssh_strict_host_checking,
        );

        Ok(Self {
            node: node.clone(),
            project: project.clone(),
            root,
            global_config,
            node_config,
            project_config,
            ssh,
            config,
        })
    }

    fn get_storage(&self) -> Option<Box<dyn StorageManager + '_>> {
        storage::create_storage_manager(&self.project_config, &self.ssh)
    }

    fn get_effective_snapshot_config(&self) -> SnapshotRetentionConfig {
        effective_snapshot_config(
            &self.project_config,
            &self.node_config,
            self.global_config.as_ref(),
        )
    }

    pub fn deploy(&self, aggregate_summary: bool) -> Result<ContainerActions, DeployerError> {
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

        let inner_result = self.deploy_inner(aggregate_summary, &mut report);

        // Compute overall_passed and total_duration from the accumulated checks.
        // Gating lives in `HealthcheckReport::compute_overall_passed`: it requires
        // the deploy to have succeeded AND every *verification* check to pass
        // (baseline checks are excluded — they are expected to be unhealthy on a
        // first deploy). A non-healthcheck failure leaves verification empty, but
        // `inner_result.is_err()` still drives the result to false.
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

        output::log_healthcheck_summary(&report);

        inner_result
    }

    /// Inner deploy body. Writes healthcheck results and rollback info into
    /// `report` at each terminal path so that `deploy()` can always write the
    /// report regardless of success or failure.
    fn deploy_inner(
        &self,
        aggregate_summary: bool,
        report: &mut HealthcheckReport,
    ) -> Result<ContainerActions, DeployerError> {
        let pull = self
            .config
            .pull_override
            .unwrap_or(self.project_config.pull);

        if self.config.dry_run {
            output::log_info(&format!(
                "[DRY RUN] Would deploy {} to {}",
                self.project,
                self.ssh.target()
            ));
        } else {
            output::log_info(&format!(
                "Deploying {} to {}",
                self.project,
                self.ssh.target()
            ));
        }

        let mut baseline_healthy: Option<bool> = None;
        let mut pre_deploy_snapshots: Vec<String> = Vec::new();
        let mut pre_deploy_digests: Vec<ImageDigest> = Vec::new();
        let deploy_path = &self.project_config.path;

        // Step 0: Acquire remote deploy lock.
        // The lock is a hidden peer of the service dir at the docker data root:
        // `<docker_root>/.deployer/locks/<project>.lock` (where the deploy path
        // is `<docker_root>/<service>`). It deliberately lives OUTSIDE the deploy
        // path because, for zfs/btrfs backends, the deploy path is a managed
        // subvolume/dataset that must not pre-exist (creating it would break the
        // storage manager) and must not be captured by a snapshot/rollback (which
        // would otherwise wipe the lock mid-deploy). A known, service-tied path
        // any tool — notably homelab-ctl — can compute and respect. Structured
        // JSON metadata is written into the lock so a stranded lock is
        // resolvable. See docs/deploy-lock.md for the cross-tool contract.
        // v1: prevents concurrent same-node+project deploys; not safe across
        // multiple deployer hosts.
        let (lock_parent, lock_path) = deploy_lock_paths(deploy_path, &self.project);
        let lock_metadata =
            DeployLockMetadata::new(&self.node, &self.project, detect_ci_lock_info());
        let _lock_guard = if !self.config.dry_run {
            Some(DeployLockGuard::acquire(
                &self.ssh,
                &lock_path,
                &lock_parent,
                &self.node,
                &self.project,
                &lock_metadata,
            )?)
        } else {
            None
        };

        // Step 1: Validate locally
        let compose_file = self.root.join(format!(
            "nodes/{}/{}/docker-compose.yml",
            self.node, self.project
        ));
        validation::validate_compose(&compose_file, false)?;

        // Step 2: Pre-deploy healthcheck
        // Fix 5: log a clear WARN explaining exactly why rollback is disabled
        if self.has_healthcheck() && !self.config.dry_run {
            match self.run_configured_healthcheck(CheckPhase::Baseline) {
                Err(e) => {
                    output::log_warn(&format!(
                        "Pre-deploy healthcheck returned an error — rollback disabled for this deploy: {e}"
                    ));
                }
                // #95: We are inside `healthcheck.is_some()`, so Ok(None) is a
                // logic bug in run_configured_healthcheck — return Err rather
                // than panicking so callers get a clear diagnostic.
                Ok(None) => {
                    return Err(DeployerError::Deployment(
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

        let storage = self.get_storage();

        // Step 3: Prepare storage
        if let Some(ref sm) = storage {
            if self.config.dry_run {
                output::log_info("[DRY RUN] Would prepare storage");
            } else {
                sm.prepare()?;
            }
        }

        // Step 4: Create filesystem snapshots
        if let Some(ref sm) = storage {
            if sm.supports_snapshots() && !self.config.dry_run {
                let snapshot_config = self.get_effective_snapshot_config();
                pre_deploy_snapshots =
                    sm.snapshot(&snapshot_config.prefix, &self.config.snapshot_build_id()?)?;
            }
        }

        // Step 5: Capture image digests
        if self.has_healthcheck() && baseline_healthy == Some(true) && !self.config.dry_run {
            let docker_client = DockerComposeClient::new(&self.ssh, deploy_path);
            pre_deploy_digests = docker_client.get_image_digests(&self.project_config.services)?;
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

        // Step 6: Prepare target directory
        if self.config.dry_run {
            if let Ok((owner, group)) = self.project_config.get_default_ownership() {
                output::log_info(&format!(
                    "[DRY RUN] Would prepare directory: {}",
                    self.project_config.path
                ));
                output::log_info(&format!("[DRY RUN]   Owner: {owner}:{group}"));
            }
        } else {
            self.prepare_directory()?;
        }

        // Step 7: Merge environment files
        let env_content = self.merge_env_files()?;

        // Step 8: Sync files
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
            self.sync_files()?;
        }

        // Step 9: Write .env file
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
            self.ssh
                .write_remote_file(&env_content, &env_file_path, 0o600)?;
        }

        // Step 9b: sync_only mode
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

        // Step 10: Deploy
        // Fix 2: if deploy_fast fails and baseline was healthy, invoke rollback before
        // propagating the error.
        let result = match self.deploy_fast(pull) {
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
                    } else {
                        self.execute_git_rollback(&pre_deploy_digests)
                    };
                    // #75: Err now means rollback was either skipped (missing env vars)
                    // or actually failed — both are surfaced explicitly.
                    // #180: when rollback itself fails, return a combined error with
                    // both failure details and a recovery hint.
                    // #241: RollbackNotConfigured means nothing was attempted — use a
                    // distinct message that doesn't imply a failure occurred.
                    match rollback_result {
                        Err(DeployerError::RollbackNotConfigured(_)) => {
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
        let container_actions = result.container_actions.clone();

        if !aggregate_summary {
            docker::print_deployment_summary(&result);
        }

        // Step 11: Post-deploy healthcheck + rollback
        //
        // The post-deploy healthcheck verifies that *this* deploy actually came
        // up healthy, so it must run for EVERY deploy that configures a
        // healthcheck — including a fresh deploy with no prior instance. (It was
        // previously gated on `baseline_healthy == Some(true)`, which silently
        // skipped verification on first deploys: the deployer returned success
        // the instant `docker compose up` finished, while the container was
        // still in Docker's `starting` window.)
        //
        // Rollback is a separate concern from verification: we can only roll
        // back when we had a known-healthy baseline to return to. So the
        // healthcheck runs unconditionally, and on failure we branch:
        //   - baseline was healthy  → roll back to it (existing behavior).
        //   - no healthy baseline    → fail the deploy without rollback (there
        //     is nothing healthy to roll back to).
        //
        // #77: A transport error (e.g. transient SSH blip) from the healthcheck
        // runner must NOT skip this path.  We treat Err the same as "unhealthy"
        // so the operator sees exactly what happened.
        if self.has_healthcheck() && !self.config.dry_run {
            // #95: run_configured_healthcheck returns Ok(None) only when no
            // healthcheck is configured.  We have already gated on
            // `has_healthcheck()`, so Ok(None) here is a logic bug —
            // treat it as unreachable.
            let post_hc_result = self.run_configured_healthcheck(CheckPhase::Verification);

            // Determine the "unhealthy reason" string (or None if healthy).
            let unhealthy_reason: Option<String> = match post_hc_result {
                // #77: transport / SSH error → treat as unhealthy, keep the
                // error message so we can surface it.
                Err(ref e) => {
                    output::log_warn(&format!(
                        "Post-deploy healthcheck returned an error — treating as unhealthy: {e}"
                    ));
                    Some(format!("healthcheck error: {e}"))
                }
                // #95: configured healthcheck returned None — this is a bug;
                // return Err rather than panicking so callers get a clear diagnostic.
                Ok(None) => {
                    return Err(DeployerError::Deployment(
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
                    } else {
                        self.execute_git_rollback(&pre_deploy_digests)
                    };

                    // #75: Err from rollback is now explicit (skipped or failed).
                    // #180: when rollback itself fails, return a combined error with
                    // both failure details and a recovery hint.
                    // #241: RollbackNotConfigured means nothing was attempted.
                    let deploy_failure_msg = format!(
                        "Deployment rolled back: was healthy, now unhealthy\nReason: {reason}"
                    );
                    match rollback_result {
                        Err(DeployerError::RollbackNotConfigured(_)) => {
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

                    return Err(DeployerError::Deployment(format!(
                        "Deployment rolled back: was healthy, now unhealthy\nReason: {reason}"
                    )));
                }

                // No healthy baseline to roll back to (fresh deploy, or the
                // baseline was already unhealthy). Surface the failure so callers
                // and CI get a non-zero exit instead of a false success.
                output::log_warn(
                    "Post-deploy healthcheck FAILED - no healthy baseline to roll back to; failing deploy",
                );
                report.rollback = RollbackInfo {
                    triggered: false,
                    outcome: "not_attempted".to_string(),
                    reason: Some(reason.clone()),
                    error: None,
                };
                return Err(DeployerError::Deployment(format!(
                    "Deployment unhealthy after deploy (no healthy baseline to roll back to)\nReason: {reason}"
                )));
            }
        }

        // Step 12: Legacy health checks
        // Fix 3: failure here triggers rollback just like post-deploy healthcheck failure.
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
        } else if let Err(hc_err) = self.run_health_checks() {
            if baseline_healthy == Some(true) {
                output::log_warn(
                    "Legacy health checks FAILED - initiating rollback because baseline was healthy",
                );
                let rollback_result = if !pre_deploy_snapshots.is_empty() {
                    self.execute_rollback(&pre_deploy_snapshots, &pre_deploy_digests, deploy_path)
                } else {
                    self.execute_git_rollback(&pre_deploy_digests)
                };
                // #75: Err now means rollback was either skipped (missing env vars)
                // or actually failed — both are surfaced explicitly.
                // #180: when rollback itself fails, return a combined error with
                // both failure details and a recovery hint.
                // #241: RollbackNotConfigured means nothing was attempted.
                match rollback_result {
                    Err(DeployerError::RollbackNotConfigured(_)) => {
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

        // Step 13: Cleanup old snapshots.
        // Only prune when baseline_healthy == Some(true): if baseline was already
        // broken (or unknown), keep old snapshots so the operator retains their
        // last-known-good for manual recovery.
        if baseline_healthy == Some(true) {
            if let Some(ref sm) = storage {
                if sm.supports_snapshots() && !self.config.dry_run {
                    let snapshot_config = self.get_effective_snapshot_config();
                    let deleted = sm.cleanup(&snapshot_config.prefix, snapshot_config.keep)?;
                    if deleted > 0 {
                        output::log_info(&format!("Cleaned up {deleted} old snapshot(s)"));
                    }
                }
            }
        }

        // Step 14: Write DEPLOY_INFO — best-effort, never fails the deploy.
        if !self.config.dry_run {
            self.write_deploy_info();
        }

        if self.config.dry_run {
            output::log_success(&format!("[DRY RUN] {} validation complete", self.project));
        } else {
            output::log_success(&format!("{} deployed successfully", self.project));
        }

        Ok(container_actions)
    }

    fn prepare_directory(&self) -> Result<(), DeployerError> {
        let (owner, group) = self.project_config.get_default_ownership()?;
        self.ssh
            .prepare_directory(&self.project_config.path, owner, group, None)?;
        Ok(())
    }

    fn merge_env_files(&self) -> Result<String, DeployerError> {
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

    fn sync_files(&self) -> Result<(), DeployerError> {
        self.sync_files_with_config(&self.project_config, &self.project_config.path)
    }

    /// Sync project files to `dest_path` using ownership and file-permission
    /// overrides from `config`.
    ///
    /// The `dest_path` override allows callers (e.g. git rollback) to target a
    /// different deploy directory than `self.project_config.path` when the path
    /// has changed between the current SHA and the rolled-back SHA (#157 R2#10).
    fn sync_files_with_config(
        &self,
        config: &ProjectConfig,
        dest_path: &str,
    ) -> Result<(), DeployerError> {
        let source = self
            .root
            .join(format!("nodes/{}/{}", self.node, self.project));
        let destination = std::path::PathBuf::from(dest_path);
        let exclude = vec!["project.env", "deploy.json"];

        let (owner, group) = config.get_default_ownership()?;

        self.ssh.rsync(
            &source,
            &destination,
            &exclude,
            "755",
            "644",
            Some(owner),
            Some(group),
        )?;

        if !config.files.is_empty() {
            let file_configs: Vec<crate::ssh::FilePermConfig> = config
                .files
                .iter()
                .map(|f| {
                    (
                        f.path.clone(),
                        f.owner.clone(),
                        f.group.clone(),
                        f.mode.clone(),
                    )
                })
                .collect();
            self.ssh.apply_file_permissions(dest_path, &file_configs)?;
        }

        Ok(())
    }

    fn deploy_fast(&self, pull: bool) -> Result<DeployResult, DeployerError> {
        let docker = DockerComposeClient::new(&self.ssh, &self.project_config.path);

        if !self.config.dry_run {
            docker.validate()?;
        }

        docker.deploy(&self.project_config.services, pull, self.config.dry_run)
    }

    fn run_health_checks(&self) -> Result<(), DeployerError> {
        let test_script = self
            .root
            .join(format!("ci/tests/{}-{}.sh", self.node, self.project));

        if !test_script.exists() {
            return Ok(());
        }

        output::log_step("Running health checks...");

        // 180 s is chosen as a generous upper bound for a CI-style test script:
        // most health probes (HTTP, port-open, docker ps) complete in seconds;
        // 3 minutes is enough for slow SSH targets or retried curl probes while
        // still bounding a stuck script that would otherwise hang the deploy
        // indefinitely (issue #231).
        let timeout = Duration::from_secs(180);
        let timed = run_command_with_timeout(
            Command::new(test_script.to_string_lossy().as_ref()).arg(self.ssh.target()),
            timeout,
        )
        .map_err(|e| DeployerError::Deployment(format!("Failed to run health checks: {e}")))?;

        let result = match timed {
            TimedOutput::Exited(out) => out,
            TimedOutput::TimedOut { stdout, stderr } => {
                let stdout_str = String::from_utf8_lossy(&stdout);
                let stderr_str = String::from_utf8_lossy(&stderr);
                return Err(DeployerError::Deployment(format!(
                    "Health checks timed out after {}s\nOutput: {stdout_str}\nError: {stderr_str}",
                    timeout.as_secs()
                )));
            }
        };

        if !result.status.success() {
            let stdout = String::from_utf8_lossy(&result.stdout);
            let stderr = String::from_utf8_lossy(&result.stderr);
            return Err(DeployerError::Deployment(format!(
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

    /// Returns `true` when at least one healthcheck is configured.
    fn has_healthcheck(&self) -> bool {
        self.project_config.healthcheck.is_some() || self.project_config.healthchecks.is_some()
    }

    /// Run all configured healthchecks and AND-aggregate the results.
    ///
    /// Returns `Ok(None)` when nothing is configured, or
    /// `Ok(Some((result, check_results)))` where `result.healthy` is `true` iff
    /// every entry is healthy and `check_results` holds one `CheckResult` per
    /// entry for inclusion in the `HealthcheckReport`.  Transport errors from any
    /// entry are treated as unhealthy (not propagated as `Err`) to preserve #77
    /// semantics — the rollback path must run even on SSH errors.
    fn run_configured_healthcheck(
        &self,
        phase: CheckPhase,
    ) -> Result<Option<(HealthcheckResult, Vec<CheckResult>)>, DeployerError> {
        // Build the effective list of entries to run.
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
            // Skip entries whose service is not in the deployed services subset
            // when project.services is non-empty.
            if !project_services.is_empty() {
                if let Some(svc) = entry.service() {
                    if !project_services.iter().any(|s| s == svc) {
                        output::log_info(&format!(
                            "Skipping healthcheck for service '{svc}' (not in deployed services)"
                        ));
                        continue;
                    }
                }
            }

            let runner = healthcheck::create_healthcheck(
                entry,
                &self.ssh,
                &self.project_config.path,
                entry.service(),
                project_services,
            );

            match runner.check() {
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
                    // #77: treat transport errors as unhealthy so rollback still runs.
                    let label = match entry.service() {
                        Some(svc) => format!("[{svc}] healthcheck error: {e}"),
                        None => format!("healthcheck error: {e}"),
                    };
                    failure_messages.push(label.clone());
                    all_healthy = false;

                    // Build evidence from the error details. The remote command
                    // string is not carried on `DeployerError`, so `command` is
                    // intentionally absent on this transport-error path (the
                    // runners themselves surface it on probe failures). #306:
                    // bound stdout/stderr here too, matching the per-runner
                    // truncation, so a large transport-level payload cannot blow
                    // up the report.
                    let (ev_stdout, ev_stderr, ev_exit_code) = healthcheck::probe_evidence(&e);
                    let evidence = crate::healthcheck::CheckEvidence {
                        stdout: ev_stdout
                            .map(|s| healthcheck::truncate_bytes(&s, healthcheck::MAX_PROBE_BYTES)),
                        stderr: ev_stderr
                            .map(|s| healthcheck::truncate_bytes(&s, healthcheck::MAX_PROBE_BYTES)),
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
            HealthcheckResult {
                healthy,
                message,
                duration_seconds: total_duration,
                evidence: None,
            },
            check_results,
        )))
    }

    /// Execute a filesystem-snapshot-based rollback.
    ///
    /// Passes the full slice of snapshots to the storage manager in a single call
    /// (#92: avoids per-snapshot loop in the caller).  The storage manager collects
    /// all results and reports partial failures.  Returns `Err` naming every target
    /// that failed so the caller knows the rollback was partial.
    fn execute_rollback(
        &self,
        snapshots: &[String],
        digests: &[ImageDigest],
        deploy_path: &str,
    ) -> Result<(), DeployerError> {
        output::log_step("Executing rollback...");

        let mut failures: Vec<String> = Vec::new();

        if let Some(sm) = self.get_storage() {
            if !snapshots.is_empty() {
                if let Err(e) = sm.rollback(snapshots) {
                    output::log_warn(&format!("Storage rollback failed: {e}"));
                    // Push each snapshot name that failed so the caller's error message
                    // names the individual datasets that were not rolled back.
                    failures.extend(snapshots.iter().cloned());
                }
            }
        }

        if !digests.is_empty() {
            let docker = DockerComposeClient::new(&self.ssh, deploy_path);
            if let Err(e) = docker.deploy_with_digests(digests, &self.project_config.services) {
                output::log_warn(&format!("Failed to redeploy previous images: {e}"));
                failures.push("image-digest-redeploy".to_string());
            }
        }

        if !failures.is_empty() {
            return Err(DeployerError::Deployment(format!(
                "Rollback failed for: {}",
                failures.join(", ")
            )));
        }

        output::log_info("Rollback complete");
        Ok(())
    }

    fn execute_git_rollback(&self, digests: &[ImageDigest]) -> Result<(), DeployerError> {
        // Prefer the pre-built shared client stored on the RunConfig (constructed
        // once at the CLI level).  resolve_gitea_client() falls back to env vars
        // for callers that do not call build_gitea_client first.
        //
        // #75: When Gitea env vars are absent we cannot perform a git-based
        // rollback.  Return RollbackNotConfigured so callers can distinguish
        // "never attempted" from "attempted and failed".
        let client = self.config.resolve_gitea_client().ok_or_else(|| {
            DeployerError::RollbackNotConfigured(
                "Gitea env vars missing or state tracking disabled".to_string(),
            )
        })?;
        self.execute_git_rollback_with_client(client.as_ref(), digests)
    }

    /// Inner rollback logic that accepts any `GiteaClient` implementation.
    ///
    /// Separated from `execute_git_rollback` so unit tests can inject a mock
    /// without standing up a live Gitea instance or reading env variables.
    fn execute_git_rollback_with_client(
        &self,
        gitea: &dyn crate::gitea::GiteaClient,
        digests: &[ImageDigest],
    ) -> Result<(), DeployerError> {
        use crate::git;

        output::log_step("Executing git-based rollback...");

        let context = format!("deploy/{}/{}", self.node, self.project);
        let current_sha = match git::get_current_sha(Some(&self.root)) {
            Ok(sha) => sha,
            Err(e) => {
                return Err(DeployerError::Deployment(format!(
                    "Rollback skipped: could not get current SHA: {e}"
                )));
            }
        };

        let rollback_sha =
            match gitea.find_last_successful_sha(&context, &current_sha, 50, Some(&self.root)) {
                Ok(Some(sha)) => sha,
                Ok(None) => {
                    output::log_warn(&format!(
                        "Cannot rollback: no previous successful deployment found for {context}"
                    ));
                    return Ok(());
                }
                Err(e) => {
                    output::log_warn(&format!("Failed to find rollback SHA: {e}"));
                    return Ok(());
                }
            };

        output::log_info(&format!(
            "Rolling back to commit {}",
            &rollback_sha[..8.min(rollback_sha.len())]
        ));

        let project_path = format!("nodes/{}/{}", self.node, self.project);

        // Fix 6: RAII guard ensures working tree is always restored even if
        // an error occurs or a panic unwinds the stack.
        let _guard = WorkingTreeGuard::new(&current_sha, &project_path, self.root.as_path());

        if let Err(e) = git::checkout_path(&rollback_sha, &project_path, Some(&self.root)) {
            output::log_warn(&format!("Failed to checkout rollback files: {e}"));
            return Ok(());
        }

        output::log_info(&format!(
            "Restored project files from {}",
            &rollback_sha[..8.min(rollback_sha.len())]
        ));

        // #76: Reload ProjectConfig from the rolled-back path so we use the
        // rolled-back services list (and other project settings) rather than the
        // current-SHA values that were loaded in Deployer::new.
        //
        // Semantics for env files:
        //   - project.env  → rolled-back (it lives under nodes/{node}/{project}/)
        //   - global.env, node.env → current SHA (deployment-infrastructure level;
        //     rolling them back would be surprising and could break other projects)
        let rollback_config_path = self
            .root
            .join(format!("nodes/{}/{}/deploy.json", self.node, self.project));
        let rollback_project_config =
            match crate::config::ProjectConfig::from_file(&rollback_config_path) {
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

        // Use the rolled-back project config's path for all targets below.
        // If the deploy path changed between the current SHA and the rollback SHA
        // (issue #157 R2#10), this ensures we write to and restart the correct
        // directory rather than the current-SHA path.
        let rollback_deploy_path = &rollback_project_config.path;

        // Propagate sync_files errors instead of swallowing them.
        // Use self.project_config for ownership (it has directories/zfs wiring),
        // but rollback_deploy_path as the destination (#157 R2#10).
        if let Err(e) = self.sync_files_with_config(&self.project_config, rollback_deploy_path) {
            output::log_error(&format!("Failed to sync rollback files: {e}"));
            return Err(e);
        }

        let env_content = match self.merge_env_files() {
            Ok(c) => c,
            Err(e) => {
                output::log_error(&format!("Failed to merge env files during rollback: {e}"));
                return Err(e);
            }
        };
        // #187: Propagate .env write errors instead of swallowing them.
        // Restarting containers with a stale or missing .env produces silent
        // partial failures that are hard to diagnose.
        let env_file_path = format!("{rollback_deploy_path}/.env");
        if let Err(e) = self
            .ssh
            .write_remote_file(&env_content, &env_file_path, 0o600)
        {
            return Err(DeployerError::Deployment(format!(
                "env file write to {env_file_path} failed: {e}; rollback aborted to avoid \
                restarting containers with stale env. \
                Run `homelab-deploy rollback {} {}` to retry the rollback, \
                or `homelab-deploy status {}` to inspect current state.",
                self.node, self.project, self.node
            )));
        }

        // #199: Only restart containers when ALL preceding steps succeeded.
        // If storage rollback, git checkout, rsync, or .env write failed we
        // must not restart containers against an inconsistent state.
        if !digests.is_empty() {
            let docker = DockerComposeClient::new(&self.ssh, rollback_deploy_path);
            if let Err(e) = docker.deploy_with_digests(digests, &rollback_project_config.services) {
                output::log_warn(&format!("Failed to redeploy previous images: {e}"));
            }
        } else {
            let docker = DockerComposeClient::new(&self.ssh, rollback_deploy_path);
            if let Err(e) = docker.up(&rollback_project_config.services) {
                output::log_warn(&format!(
                    "Failed to bring up containers during rollback: {e}"
                ));
            }
        }

        output::log_info("Git-based rollback complete");
        Ok(())
    }

    /// Write a `DEPLOY_INFO` file to `{project_path}/DEPLOY_INFO` on the remote
    /// host so operators can quickly see what is deployed without consulting
    /// Gitea, snapshots, or the secret `.env` file (issue #260).
    ///
    /// The write is best-effort: a failure logs a warning but does not fail the
    /// deploy.  Mode 0644 (world-readable) is intentional — the file contains no
    /// secrets.
    fn write_deploy_info(&self) {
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
        if let Err(e) = self.ssh.write_remote_file(&content, &path, 0o644) {
            output::log_warn(&format!(
                "DEPLOY_INFO write to {path} failed (non-fatal): {e}"
            ));
        }
    }
}

/// Build the plain-text content for a `DEPLOY_INFO` file.
///
/// Fields are listed in sorted (alphabetical) order for predictability.
/// The format is `key: value\n` — simple enough to read with `cat` or `grep`.
pub(crate) fn build_deploy_info_content(
    deployed_at: &str,
    sha: &str,
    deployer_version: &str,
    node: &str,
    project: &str,
) -> String {
    // Fields in sorted order: deployed_at, deployer_version, node, project, sha
    format!(
        "deployed_at: {deployed_at}\ndeployer_version: {deployer_version}\nnode: {node}\nproject: {project}\nsha: {sha}\n"
    )
}

/// RAII guard that restores the git working tree to `restore_sha` when dropped.
///
/// This ensures that even if the rollback procedure returns early with an error
/// or a panic unwinds the stack, the working tree is left at the original SHA
/// rather than stranded at the rollback SHA.
struct WorkingTreeGuard<'a> {
    restore_sha: String,
    path: String,
    cwd: &'a std::path::Path,
}

impl<'a> WorkingTreeGuard<'a> {
    fn new(restore_sha: &str, path: &str, cwd: &'a std::path::Path) -> Self {
        Self {
            restore_sha: restore_sha.to_string(),
            path: path.to_string(),
            cwd,
        }
    }
}

impl Drop for WorkingTreeGuard<'_> {
    fn drop(&mut self) {
        use crate::git;
        if let Err(e) = git::checkout_path(&self.restore_sha, &self.path, Some(self.cwd)) {
            output::log_warn(&format!(
                "WorkingTreeGuard: failed to restore working tree to {}: {e}",
                &self.restore_sha[..8.min(self.restore_sha.len())]
            ));
        }
    }
}

/// Tool identifier this binary writes into lock metadata (`holder_tool`).
pub const LOCK_HOLDER_TOOL: &str = "homelab-deploy";

/// Current on-disk schema version for the lock's `meta.json`.
pub const LOCK_SCHEMA_VERSION: u32 = 1;

/// Compute the deploy-lock paths for a project from its deploy path
/// (`<docker_root>/<service>`) and project name. Returns
/// `(locks_dir, lock_path)`:
///
/// - `locks_dir`  = `<docker_root>/.deployer/locks`
/// - `lock_path`  = `<docker_root>/.deployer/locks/<project>.lock`
///
/// The lock is a hidden peer of the service dir at the docker data root —
/// never inside the deploy path, which for zfs/btrfs is a managed
/// subvolume/dataset that must not pre-exist and must not be captured by a
/// snapshot/rollback. `<docker_root>` is the parent of the deploy path (the
/// `<docker_root>/<service>` model from #317); it falls back to `.` for a
/// path with no parent. Both the deployer and `clear-lock` call this so they
/// agree on the path.
pub(crate) fn deploy_lock_paths(deploy_path: &str, project: &str) -> (String, String) {
    let docker_root = std::path::Path::new(deploy_path)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ".".to_string());
    let locks_dir = format!("{docker_root}/.deployer/locks");
    let lock_path = format!("{locks_dir}/{project}.lock");
    (locks_dir, lock_path)
}

/// Default lock TTL in seconds — matches the acquire watchdog. A lock older
/// than this, with no live CI job, is considered orphaned by `clear-lock`.
pub const LOCK_TTL_SECS: u64 = 3600;

/// CI provenance recorded in the lock so a stranded lock can be validated
/// against the forge ("is that run still going?"). All fields optional so the
/// shape degrades gracefully when only some env is present.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CiLockInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
}

/// Structured metadata written into the lock's `meta.json` on acquire.
///
/// This is a shared on-disk contract with homelab-ctl (see
/// `docs/deploy-lock.md`). The deserialize side intentionally does NOT use
/// `deny_unknown_fields` so the sibling tool can add fields without breaking
/// this reader; `schema_version` guards incompatible changes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeployLockMetadata {
    pub schema_version: u32,
    pub holder_tool: String,
    pub node: String,
    pub project: String,
    pub host: String,
    pub pid: u32,
    /// RFC 3339 / ISO 8601 UTC timestamp, e.g. `"2026-06-06T18:22:00Z"`.
    pub acquired_at: String,
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci: Option<CiLockInfo>,
}

impl DeployLockMetadata {
    /// Build metadata for a lock acquired *now* by this deployer process.
    fn new(node: &str, project: &str, ci: Option<CiLockInfo>) -> Self {
        Self {
            schema_version: LOCK_SCHEMA_VERSION,
            holder_tool: LOCK_HOLDER_TOOL.to_string(),
            node: node.to_string(),
            project: project.to_string(),
            host: lock_holder_host(),
            pid: std::process::id(),
            acquired_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            ttl_secs: LOCK_TTL_SECS,
            ci,
        }
    }

    /// Age of the lock in seconds, derived from `acquired_at`. `None` when the
    /// timestamp cannot be parsed.
    pub fn age_secs(&self) -> Option<u64> {
        let acquired = chrono::DateTime::parse_from_rfc3339(&self.acquired_at).ok()?;
        let secs = Utc::now()
            .signed_duration_since(acquired.with_timezone(&Utc))
            .num_seconds();
        Some(secs.max(0) as u64)
    }

    /// True when the lock is older than its TTL — the time-based orphan signal.
    pub fn is_stale(&self) -> bool {
        self.age_secs().map(|a| a > self.ttl_secs).unwrap_or(false)
    }
}

/// Best-effort hostname of the machine holding the lock (informational only).
/// Tries `$HOSTNAME`, then the `hostname` command, then `"unknown"`.
fn lock_holder_host() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        let h = h.trim();
        if !h.is_empty() {
            return h.to_string();
        }
    }
    if let Ok(out) = Command::new("hostname").output() {
        if out.status.success() {
            let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !h.is_empty() {
                return h;
            }
        }
    }
    "unknown".to_string()
}

/// Detect CI provenance for the lock from the environment, or `None` when not
/// running under CI. Reads the GitHub-compatible vars Gitea Actions injects.
pub(crate) fn detect_ci_lock_info() -> Option<CiLockInfo> {
    ci_lock_info_from(
        std::env::var("GITHUB_RUN_ID").ok(),
        std::env::var("GITHUB_RUN_NUMBER").ok(),
        std::env::var("GITEA_OWNER").ok(),
        std::env::var("GITEA_REPO").ok(),
        std::env::var("GITHUB_REPOSITORY").ok(),
    )
}

/// Pure CI-provenance resolution (no environment access), so the precedence
/// rules are unit-testable. `None` when neither a run id nor a run number is
/// present (not a CI deploy). owner/repo prefer the explicit Gitea vars and
/// fall back to the `owner/repo` slug in `GITHUB_REPOSITORY`.
fn ci_lock_info_from(
    run_id_var: Option<String>,
    run_number_var: Option<String>,
    gitea_owner: Option<String>,
    gitea_repo: Option<String>,
    github_repository: Option<String>,
) -> Option<CiLockInfo> {
    let run_id = run_id_var.and_then(|s| s.trim().parse::<u64>().ok());
    let run_number = run_number_var.and_then(|s| s.trim().parse::<u64>().ok());
    if run_id.is_none() && run_number.is_none() {
        return None;
    }

    let mut owner = gitea_owner.filter(|s| !s.is_empty());
    let mut repo = gitea_repo.filter(|s| !s.is_empty());
    if owner.is_none() || repo.is_none() {
        if let Some((o, r)) = github_repository.as_deref().and_then(|s| s.split_once('/')) {
            owner.get_or_insert_with(|| o.to_string());
            repo.get_or_insert_with(|| r.to_string());
        }
    }

    Some(CiLockInfo {
        run_id,
        run_number,
        owner,
        repo,
    })
}

/// Read and parse the lock's `meta.json` from the remote host. Returns `None`
/// if the file is absent or unparseable (best-effort; swallows errors).
fn fetch_lock_metadata(ssh: &SshClient, lock_path: &str) -> Option<DeployLockMetadata> {
    let meta_path = format!("{lock_path}/meta.json");
    let quoted = shlex::try_quote(&meta_path).ok()?;
    // sudo: the lock dir may be root-owned if the acquire-time chown failed.
    let cmd = format!("sudo cat {quoted}");
    // Probe mode: any non-zero exit (missing file) returns Err silently.
    let out = ssh.run_remote(&cmd, true, false).ok()?;
    serde_json::from_str(&out).ok()
}

/// Build the suffix describing who holds the lock, for the "another deploy in
/// progress" message. Prefers structured metadata; falls back to the directory
/// mtime via `fetch_lock_age`.
fn describe_held_lock(ssh: &SshClient, lock_path: &str) -> String {
    if let Some(meta) = fetch_lock_metadata(ssh, lock_path) {
        let mut parts = vec![format!("held by {}", meta.holder_tool)];
        if let Some(n) = meta.ci.as_ref().and_then(|c| c.run_number) {
            parts.push(format!("CI run #{n}"));
        }
        if let Some(age) = meta.age_secs() {
            parts.push(format_lock_age(age));
        }
        format!(", {}", parts.join(", "))
    } else {
        fetch_lock_age(ssh, lock_path)
    }
}

/// Format a lock age in seconds as a human-friendly string.
///
/// Thresholds: < 60 min → "N minutes ago", < 48 h → "Nh Mm ago",
/// else → "Nd Hh ago".  Zero seconds is rendered as "0 minutes ago".
///
/// Extracted as a standalone function so it can be unit-tested without SSH.
fn format_lock_age(age_secs: u64) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;

    if age_secs < 48 * HOUR {
        let hours = age_secs / HOUR;
        let mins = (age_secs % HOUR) / MINUTE;
        if hours == 0 {
            let label = if mins == 1 { "minute" } else { "minutes" };
            format!("{mins} {label} ago")
        } else {
            format!("{hours}h {mins}m ago")
        }
    } else {
        let days = age_secs / DAY;
        let hours = (age_secs % DAY) / HOUR;
        format!("{days}d {hours}h ago")
    }
}

/// Attempt to fetch the mtime of the lock directory via `stat -c %Y` over SSH
/// (probe mode, uses the `SshClient`'s default `ConnectTimeout=30` — a stat
/// that hangs will block lock-conflict-error reporting for up to 30 s).
///
/// Returns `", created <age>"` on success, or an empty string if the stat
/// fails (lock cleared in the meantime, network blip, etc.).
fn fetch_lock_age(ssh: &SshClient, lock_path: &str) -> String {
    let quoted = match shlex::try_quote(lock_path) {
        Ok(q) => q,
        Err(_) => return String::new(),
    };
    let stat_cmd = format!("sudo stat -c %Y {quoted}");
    // Probe mode (classify_error=false): any non-zero exit returns Err silently.
    match ssh.run_remote(&stat_cmd, true, false) {
        Ok(output) => {
            let mtime: u64 = match output.trim().parse() {
                Ok(v) => v,
                Err(_) => return String::new(),
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let age_secs = now.saturating_sub(mtime);
            format!(", created {}", format_lock_age(age_secs))
        }
        Err(_) => String::new(),
    }
}

/// RAII guard that holds a `mkdir`-based lock on the remote host and removes it
/// when dropped.
///
/// v1: prevents concurrent same-node+project deploys from a single deployer
/// host.  Not safe across multiple deployer hosts (no distributed lock).
struct DeployLockGuard<'a> {
    ssh: &'a SshClient,
    lock_path: String,
}

impl<'a> DeployLockGuard<'a> {
    /// Attempt to acquire the lock.  Returns `Err` if the lock directory already
    /// exists (another deploy is in progress) or if the SSH call fails.
    fn acquire(
        ssh: &'a SshClient,
        lock_path: &str,
        lock_parent: &str,
        node: &str,
        project: &str,
        metadata: &DeployLockMetadata,
    ) -> Result<Self, DeployerError> {
        // lock_path / lock_parent derive from the operator-controlled deploy
        // path, so they may contain characters needing quoting. Quote everything
        // up front, failing gracefully instead of panicking.
        let meta_path = format!("{lock_path}/meta.json");
        let quoted = shlex::try_quote(lock_path).map_err(|_| {
            DeployerError::Deployment(format!(
                "deploy lock path cannot be safely shell-quoted: {lock_path}"
            ))
        })?;
        let parent_quoted = shlex::try_quote(lock_parent).map_err(|_| {
            DeployerError::Deployment(format!(
                "deploy lock parent cannot be safely shell-quoted: {lock_parent}"
            ))
        })?;
        let meta_quoted = shlex::try_quote(&meta_path).map_err(|_| {
            DeployerError::Deployment(format!(
                "deploy lock metadata path cannot be safely shell-quoted: {meta_path}"
            ))
        })?;

        // The lock dir lives at `<docker_root>/.deployer/locks/<project>.lock`.
        // Its parent (`.deployer/locks`) may not exist yet and the docker root is
        // typically root-owned, so we create it with `sudo mkdir -p` (mirroring
        // prepare_directory) — these are plain dirs, never the managed
        // subvolume/dataset. Then atomically `mkdir` the lock dir (the non-`-p`
        // mkdir is the mutex: it fails iff the dir already exists) and chown it to
        // the connecting user so the metadata write and the release work.
        // (Releases/reads elsewhere use sudo regardless, so a chown failure still
        // degrades gracefully.)
        let acquire_cmd = format!(
            "sudo mkdir -p {parent_quoted} && sudo mkdir {quoted} && \
             sudo chown \"$(id -un):$(id -gn)\" {quoted}"
        );
        if let Err(acquire_err) = ssh.run_remote(&acquire_cmd, false, true) {
            // The acquire failed. Distinguish "lock already held" (the directory
            // exists) from a real failure to create it (lock root on a read-only
            // filesystem, permission denied, …) so an environment problem is not
            // mislabelled as a concurrent deploy.
            let held = ssh
                .run_remote(&format!("sudo test -d {quoted}"), true, false)
                .is_ok();
            if held {
                // Surface who holds it (from metadata, falling back to mtime) so
                // the operator can tell a live deploy from a stale one.
                let detail = describe_held_lock(ssh, lock_path);
                return Err(DeployerError::Deployment(format!(
                    "Another deploy is in progress (lock: {lock_path}{detail}).\n\
                     If stale, run: homelab-deploy clear-lock {node} {project}"
                )));
            }
            return Err(DeployerError::Deployment(format!(
                "Failed to acquire deploy lock: could not create {lock_path} \
                 (is {lock_parent} a writable path on the remote host?). {acquire_err}"
            )));
        }

        // Write structured metadata into the lock so other tools (and the
        // metadata-aware clear-lock) can resolve a stranded lock. Best-effort:
        // a metadata-write failure does NOT abort the deploy — the directory
        // itself is still a valid mutex. A lock without metadata simply needs
        // `clear-lock --force` if it later strands.
        match serde_json::to_string_pretty(metadata) {
            Ok(json) => {
                if let Err(e) = ssh.write_remote_file(&json, &meta_path, 0o644) {
                    output::log_warn(&format!(
                        "Deploy lock acquired but writing lock metadata failed: {e} \
                         (lock still held; clear-lock will need --force if stranded)"
                    ));
                }
            }
            Err(e) => {
                output::log_warn(&format!("Failed to serialize deploy lock metadata: {e}"));
            }
        }

        // TTL watchdog: if this process is killed hard (SIGKILL, power loss, etc.)
        // before Drop fires, the lock would be stranded indefinitely.  Spawn a
        // background process on the remote that removes the lock after its TTL so
        // it self-clears.  Best-effort; failure is non-fatal.  The metadata file
        // is removed first because `rmdir` requires an empty directory.
        //
        // The std streams of the backgrounded subshell MUST be detached from the
        // SSH channel (`</dev/null >/dev/null 2>&1`).  Otherwise the subshell
        // inherits the channel's stdout/stderr pipes and holds their write ends
        // open for the full `sleep`; `sshd` then waits for EOF before closing the
        // channel, so `run_remote`'s `ssh` client (and the deploy) hang instead of
        // returning immediately after the shell forks.
        let ttl = metadata.ttl_secs;
        let watchdog = format!(
            "( sleep {ttl}; sudo rm -f -- {meta_quoted} 2>/dev/null; \
             sudo rmdir {quoted} 2>/dev/null ) </dev/null >/dev/null 2>&1 &"
        );
        let _ = ssh.run_remote(&watchdog, false, true);

        Ok(Self {
            ssh,
            lock_path: lock_path.to_string(),
        })
    }
}

impl Drop for DeployLockGuard<'_> {
    fn drop(&mut self) {
        let quoted = match shlex::try_quote(&self.lock_path) {
            Ok(q) => q,
            Err(_) => return, // should never happen — path was quoted on acquire
        };
        // Remove the metadata file first; rmdir requires an empty directory.
        // If the metadata path can't be quoted (unreachable — it only appends
        // safe ASCII to the already-quotable lock path), still rmdir the
        // directory so the mutex is always released rather than leaked.
        // sudo so the release works whether or not the acquire-time chown
        // succeeded (the dir was created by `sudo mkdir`).
        let meta_path = format!("{}/meta.json", self.lock_path);
        let cmd = match shlex::try_quote(&meta_path) {
            Ok(meta_quoted) => {
                format!("sudo rm -f -- {meta_quoted} 2>/dev/null; sudo rmdir {quoted}")
            }
            Err(_) => format!("sudo rmdir {quoted}"),
        };
        // Best-effort release; ignore errors so Drop never panics.
        let _ = self.ssh.run_remote(&cmd, false, true);
    }
}

/// Build the combined error returned when an auto-rollback (triggered inside
/// `deploy()`) itself fails.  Both the original deploy failure and the rollback
/// failure are included in the message, along with a concrete recovery hint so
/// the operator knows what to do next.
///
/// Extracted as a standalone helper so it can be unit-tested without needing a
/// full `Deployer` fixture.
fn format_deploy_with_failed_rollback(
    node: &str,
    project: &str,
    deploy_err: &str,
    rb_err: &str,
) -> DeployerError {
    DeployerError::Deployment(format!(
        "Stack may be in an inconsistent state. \
Run `homelab-deploy rollback {node} {project}` to retry the rollback, \
or `homelab-deploy status {node}` to inspect current state. \
Original deploy failure: {deploy_err}. \
Rollback failure: {rb_err}."
    ))
}

/// Build the error returned when auto-rollback was *never attempted* because
/// no recovery mechanism is configured (no filesystem snapshots and no Gitea
/// credentials).  The message avoids implying anything was tried.
fn format_deploy_rollback_not_attempted(deploy_err: &str) -> DeployerError {
    DeployerError::Deployment(format!(
        "{deploy_err}. \
Auto-rollback was not attempted — no recovery mechanism is configured \
(no filesystem snapshots and no Gitea credentials). Manual recovery required."
    ))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::config::{DatasetConfig, ZfsProperties};
    use crate::config::{DirectoriesConfig, DirectoryConfig, SnapshotRetentionConfig, ZfsConfig};
    use crate::run_config::RunConfig;
    use crate::ssh::SshClient;
    use crate::test_utils::{mock_ssh_client, MockResponse};

    // ── config_type_label ─────────────────────────────────────────────────────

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

    // ── helpers ───────────────────────────────────────────────────────────────

    fn ok(stdout: &str) -> MockResponse {
        MockResponse {
            stdout: stdout.to_string(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    fn fail(code: i32) -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: "error".to_string(),
            exit_code: code,
        }
    }

    fn make_project_config(zfs_json: Option<&str>, btrfs_json: Option<&str>) -> ProjectConfig {
        let zfs_field = zfs_json.map(|v| format!("\"zfs\": {v}"));
        let btrfs_field = btrfs_json.map(|v| format!("\"btrfs\": {v}"));
        let fields: Vec<String> = [zfs_field, btrfs_field].into_iter().flatten().collect();
        let extra = if fields.is_empty() {
            String::new()
        } else {
            format!(", {}", fields.join(", "))
        };
        let json = format!(r#"{{ "path": "/srv/test"{extra} }}"#);
        serde_json::from_str(&json).unwrap()
    }

    fn make_node_config(snapshots_json: Option<&str>) -> NodeConfig {
        let snap_field = snapshots_json
            .map(|v| format!(", \"snapshots\": {v}"))
            .unwrap_or_default();
        let json = format!(r#"{{ "host": "node1", "user": "deploy" {} }}"#, snap_field);
        serde_json::from_str(&json).unwrap()
    }

    fn make_global_config(snapshots_json: Option<&str>) -> GlobalConfig {
        let snap_field = snapshots_json
            .map(|v| format!("\"snapshots\": {v}"))
            .unwrap_or_default();
        let json = format!("{{ {} }}", snap_field);
        serde_json::from_str(&json).unwrap()
    }

    /// Build a minimal Deployer backed by a mock SshClient.
    ///
    /// `project_config` provides the runtime config; the node/global configs
    /// are minimal stubs.  No filesystem interaction happens in construction.
    #[allow(dead_code)]
    fn make_deployer(project_config: ProjectConfig, ssh: SshClient) -> Deployer {
        let node_config: NodeConfig =
            serde_json::from_str(r#"{"host":"test-host","user":"deploy"}"#).unwrap();
        Deployer {
            config: RunConfig::default(),
            node: "test-node".to_string(),
            project: "test-project".to_string(),
            root: PathBuf::from("/nonexistent"),
            global_config: None,
            node_config,
            project_config,
            ssh,
        }
    }

    /// Minimal ProjectConfig with ZFS datasets configured (needed for
    /// `get_storage()` to return `Some` and `get_default_ownership()` to work).
    fn zfs_project_config(datasets: Vec<DatasetConfig>) -> ProjectConfig {
        ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: true,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: Some(ZfsConfig {
                datasets,
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            healthcheck: None,
            healthchecks: None,
        }
    }

    fn simple_dataset() -> DatasetConfig {
        DatasetConfig {
            name: "pool/test".to_string(),
            mountpoint: "/srv/test".to_string(),
            owner: "deploy".to_string(),
            group: "deploy".to_string(),
            properties: ZfsProperties::new(),
        }
    }

    // ── Fix 4: validate_identifier ────────────────────────────────────────────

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
    fn validate_identifier_rejects_dotdot_component() {
        assert!(validate_identifier("foo/../bar", "node").is_err());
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

    // ── Fix 1: execute_rollback returns Result ────────────────────────────────

    #[test]
    fn execute_rollback_ok_when_all_snapshots_succeed() {
        // One ZFS dataset; rollback SSH command returns exit 0.
        // ZFS rollback impl: (1) zfs list pre-check, (2) zfs rollback -r
        let (ssh, _calls) = mock_ssh_client(vec![
            ok(""), // 1  zfs list (pre-check: list newer snapshots)
            ok(""), // 2  zfs rollback -r
        ]);
        let d = make_deployer(zfs_project_config(vec![simple_dataset()]), ssh);

        let result = d.execute_rollback(
            &["pool/test@deploy-abc-20240101T000000".to_string()],
            &[],
            "/srv/test",
        );
        assert!(
            result.is_ok(),
            "expected Ok when rollback succeeds: {result:?}"
        );
    }

    #[test]
    fn execute_rollback_err_when_snapshot_fails() {
        // rollback SSH command returns exit 1 → failure
        // First call: zfs list pre-check (returns empty list of newer snapshots).
        // Second call: zfs rollback itself fails.
        let (ssh, _calls) = mock_ssh_client(vec![
            ok(""),  // zfs list pre-check: no newer snapshots
            fail(1), // zfs rollback fails
        ]);
        let d = make_deployer(zfs_project_config(vec![simple_dataset()]), ssh);

        let result = d.execute_rollback(
            &["pool/test@deploy-abc-20240101T000000".to_string()],
            &[],
            "/srv/test",
        );
        assert!(result.is_err(), "expected Err when snapshot rollback fails");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("pool/test@deploy-abc-20240101T000000"),
            "error should name the failed snapshot: {msg}"
        );
    }

    #[test]
    fn execute_rollback_err_names_all_failed_snapshots() {
        // Two datasets, both rollbacks fail
        let dataset2 = DatasetConfig {
            name: "pool/data".to_string(),
            mountpoint: "/srv/data".to_string(),
            owner: "deploy".to_string(),
            group: "deploy".to_string(),
            properties: ZfsProperties::new(),
        };
        let mut config = zfs_project_config(vec![simple_dataset(), dataset2]);
        // Override path to match our snapshots
        config.path = "/srv/test".to_string();

        let (ssh, _) = mock_ssh_client(vec![
            ok(""),  // pre-check for first dataset: no newer snapshots
            fail(1), // first snapshot rollback fails
            ok(""),  // pre-check for second dataset: no newer snapshots
            fail(1), // second snapshot rollback fails
        ]);
        let d = make_deployer(config, ssh);

        let result = d.execute_rollback(
            &["pool/test@snap1".to_string(), "pool/data@snap1".to_string()],
            &[],
            "/srv/test",
        );
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("pool/test@snap1"),
            "should name first failure: {msg}"
        );
        assert!(
            msg.contains("pool/data@snap1"),
            "should name second failure: {msg}"
        );
    }

    #[test]
    fn execute_rollback_ok_when_no_snapshots_and_no_digests() {
        // Nothing to rollback — should be a no-op returning Ok.
        let (ssh, _) = mock_ssh_client(vec![]);
        let d = make_deployer(zfs_project_config(vec![]), ssh);
        let result = d.execute_rollback(&[], &[], "/srv/test");
        assert!(result.is_ok());
    }

    // ── Fix 5: pre-healthcheck warnings ───────────────────────────────────────
    //
    // These tests verify the logic of `validate_identifier` and the rollback-
    // disabled logic.  The warning text goes to stdout/stderr via `output::log_*`,
    // which we can't easily capture in unit tests.  Instead we test that the
    // `rollback_disabled_reason` path is reachable by checking what
    // `validate_identifier` would produce — and add a note in the report that
    // the warn branches are exercised by integration tests.
    //
    // We CAN, however, test the rollback-disabled behaviour indirectly by
    // verifying that when `baseline_healthy` is NOT `Some(true)`, `deploy()`
    // does NOT invoke rollback commands on the SSH client.  That is tested in
    // the `deploy_fast_failure` tests below.

    // ── Fix 2: deploy_fast failure invokes rollback ───────────────────────────

    /// Verifies that when deploy_fast fails the error is surfaced to the caller.
    ///
    /// No healthcheck configured → `baseline_healthy` stays `None` → rollback is
    /// not attempted.  We verify that the deploy error propagates.
    ///
    /// SSH call sequence with one DirectoriesConfig path, pull=false:
    ///   1. stat   (DirectoryStorageManager::prepare check)
    ///   2. mkdir  (DirectoryStorageManager::prepare create)
    ///   3. stat   (Deployer::prepare_directory check)
    ///   4. mkdir  (Deployer::prepare_directory create)
    ///   5. rsync  (sync_files)
    ///   6. ssh cat>.env  (write_remote_file)
    ///   7. docker compose config  (deploy_fast validate)
    ///   8. docker compose ps      (get_container_states before up)
    ///   9. docker compose images  (get_image_states — always called)
    ///  10. docker compose up  ← FAIL
    #[test]
    fn deploy_fast_err_when_baseline_not_healthy_no_rollback_attempt() {
        let dir_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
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
            healthcheck: None, // no healthcheck → baseline_healthy stays None → no rollback
            healthchecks: None,
        };

        let responses = vec![
            ok(""),  //  1  mkdir (deploy lock acquire)
            ok(""),  //  2  write .deploy.lock/meta.json (lock metadata)
            ok(""),  //  3  watchdog TTL background process (lock self-expiry)
            ok(""),  //  4  stat (DirectoryStorageManager prepare check)
            ok(""),  //  5  mkdir+chown+chmod (DirectoryStorageManager prepare create)
            ok(""),  //  6  stat (Deployer prepare_directory check)
            ok(""),  //  7  mkdir+chown (Deployer prepare_directory create)
            ok(""),  //  8  rsync
            ok(""),  //  9  write_remote_file (.env)
            ok(""),  // 10  docker compose config (validate)
            ok(""),  // 11  docker compose ps (get_container_states)
            ok(""),  // 12  docker compose images (get_image_states)
            fail(1), // 13  docker compose up  ← deploy_fast fails here
            ok(""),  // 14  rmdir (deploy lock release on drop)
        ];

        let (ssh, calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(dir_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        let result = deployer.deploy(false);
        assert!(
            result.is_err(),
            "expected deploy to fail when compose up fails"
        );

        // No rollback should have been attempted (baseline_healthy is None).
        // The call count should be exactly 14 — lock acquire + meta write + watchdog + 10 ops + lock release.
        let n = calls.lock().unwrap().len();
        assert_eq!(
            n, 14,
            "expected exactly 14 SSH calls (lock + meta write + watchdog + no rollback + unlock); got {n}"
        );
    }

    /// Fix 2: when deploy_fast fails and baseline was healthy, rollback is invoked.
    ///
    /// Uses a ZFS project with a `command-host` healthcheck (`"true"`) so the
    /// pre-deploy check succeeds with one SSH call.
    ///
    /// SSH call sequence (pull=false):
    ///   1.  mkdir         (deploy lock acquire)
    ///   2.  watchdog      (lock self-expiry)
    ///   3.  SSH HC        (pre-deploy command-host "true" → exit 0 → healthy)
    ///   4.  zfs list      (ZFS prepare: dataset_exists)
    ///   5.  zfs list      (ZFS prepare: validate_dataset dataset_exists)
    ///   6.  zfs get       (ZFS prepare: validate mountpoint)
    ///   7.  stat          (ZFS prepare: validate ownership)
    ///   8.  zfs list      (snapshot: dataset_exists)
    ///   9.  zfs snapshot
    ///   10. docker ps -q  (get_image_digests — baseline healthy)
    ///   11. stat          (prepare_directory check)
    ///   12. mkdir         (prepare_directory create)
    ///   13. rsync
    ///   14. write .env
    ///   15. docker compose config     (deploy_fast validate)
    ///   16. docker compose ps         (get_container_states before up)
    ///   17. docker compose images     (get_image_states)
    ///   18. docker compose up         ← FAIL → rollback triggered
    ///   19. zfs list      (rollback pre-check)
    ///   20. zfs rollback -r
    ///   21. rmdir (deploy lock release on drop)
    #[test]
    fn deploy_fast_failure_with_healthy_baseline_triggers_rollback() {
        use crate::config::{CommandHostHealthcheck, HealthcheckConfig};

        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: Some(ZfsConfig {
                datasets: vec![simple_dataset()],
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            // command-host healthcheck: one SSH call → ok("") = exit 0 → healthy
            healthcheck: Some(HealthcheckConfig::CommandHost(CommandHostHealthcheck {
                command: "true".to_string(),
                timeout: 5,
                retries: 1,
                interval: 0,
                start_period: 0,
                service: None,
            })),
            healthchecks: None,
        };

        // Note: ZfsManager.prepare calls dataset_exists TWICE (once to check,
        // once inside validate_dataset), so ZFS prepare = 4 SSH calls not 3.
        // ZFS rollback impl does a `zfs list` pre-check before the actual rollback.
        let responses = vec![
            ok(""),                        //  1  mkdir (deploy lock acquire)
            ok(""),                        //  2  write .deploy.lock/meta.json (lock metadata)
            ok(""),                        //  3  watchdog TTL background process (lock self-expiry)
            ok(""),                        //  4  SSH healthcheck (pre-deploy) ← exit 0 → healthy
            ok("pool/test"),               //  5  zfs list (prepare: dataset_exists check)
            ok("pool/test"), //  6  zfs list (validate: dataset_exists inside validate_dataset)
            ok("mountpoint\t/srv/test\n"), //  7  zfs get (validate mountpoint)
            ok("deploy\tdeploy\n"), //  8  stat (validate ownership)
            ok("pool/test"), //  9  zfs list (snapshot dataset_exists)
            ok(""),          // 10  zfs snapshot
            ok(""),          // 11  docker ps -q (get_image_digests → empty)
            ok(""),          // 12  stat (prepare_directory check)
            ok(""),          // 13  mkdir (prepare_directory create)
            ok(""),          // 14  rsync
            ok(""),          // 15  write .env
            ok(""),          // 16  docker compose config (validate)
            ok(""),          // 17  docker compose ps (get_container_states)
            ok(""),          // 18  docker compose images (get_image_states)
            fail(1),         // 19  docker compose up ← FAIL
            ok(""),          // 20  zfs list (rollback pre-check: list newer snapshots)
            ok(""),          // 21  zfs rollback -r
            ok(""),          // 22  rmdir (deploy lock release on drop)
        ];

        let (ssh, calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        let result = deployer.deploy(false);

        // Original deploy error must be propagated.
        assert!(result.is_err(), "expected deploy to fail");

        // Verify that rollback was attempted (calls 19-20: zfs list pre-check + zfs rollback).
        let all_calls = calls.lock().unwrap();
        assert!(
            all_calls.len() >= 21,
            "expected at least 21 SSH calls (lock + meta write + watchdog + pre-HC + deploy + rollback + unlock); got {}",
            all_calls.len()
        );
        let rollback_call = all_calls.iter().find(|c| {
            c.last()
                .map(|s| s.contains("zfs rollback"))
                .unwrap_or(false)
        });
        assert!(
            rollback_call.is_some(),
            "expected a 'zfs rollback' call among SSH calls; calls: {all_calls:?}"
        );
    }

    /// Fix 3: legacy health-check (ci/tests script) failure triggers rollback
    /// when baseline was healthy.
    ///
    /// We use the same ZFS + command-host-healthcheck setup as the Fix-2 test
    /// above, but this time deploy_fast succeeds and a bogus ci/tests script
    /// fails.
    ///
    /// SSH call sequence (pull=false):
    ///   1.  mkdir (deploy lock acquire)
    ///   2.  watchdog
    ///   3.  SSH HC (pre-deploy) ← exit 0 → healthy
    ///   4-7. ZFS prepare (dataset_exists x2, zfs get, stat)
    ///   8-9. ZFS snapshot
    ///   10. docker ps -q (get_image_digests → empty)
    ///   11-12. stat + mkdir (prepare_directory)
    ///   13. rsync
    ///   14. write .env
    ///   15. docker compose config (validate)
    ///   16. docker compose ps (before up)
    ///   17. docker compose images
    ///   18. docker compose up ← succeeds
    ///   19. docker compose ps (after up)
    ///   20. SSH HC (post-deploy) ← exit 0 → healthy
    ///   21. zfs list (rollback pre-check)
    ///   22. zfs rollback -r (triggered by legacy HC failure)
    ///   23. rmdir (deploy lock release on drop)
    #[test]
    fn legacy_health_check_failure_triggers_rollback() {
        use crate::config::{CommandHostHealthcheck, HealthcheckConfig};

        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: Some(ZfsConfig {
                datasets: vec![simple_dataset()],
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            // command-host healthcheck: each run = 1 SSH call; ok("") = exit 0 = healthy
            healthcheck: Some(HealthcheckConfig::CommandHost(CommandHostHealthcheck {
                command: "true".to_string(),
                timeout: 5,
                retries: 1,
                interval: 0,
                start_period: 0,
                service: None,
            })),
            healthchecks: None,
        };

        // Note: ZfsManager.prepare calls dataset_exists TWICE.
        // ZFS rollback impl does a `zfs list` pre-check before the actual rollback.
        let responses = vec![
            ok(""),                        //  1  mkdir (deploy lock acquire)
            ok(""),                        //  2  write .deploy.lock/meta.json (lock metadata)
            ok(""),                        //  3  watchdog TTL background process (lock self-expiry)
            ok(""),                        //  4  SSH healthcheck (pre-deploy) ← exit 0 → healthy
            ok("pool/test"),               //  5  zfs list (prepare: dataset_exists)
            ok("pool/test"), //  6  zfs list (validate: dataset_exists inside validate_dataset)
            ok("mountpoint\t/srv/test\n"), //  7  zfs get (validate mountpoint)
            ok("deploy\tdeploy\n"), //  8  stat (validate ownership)
            ok("pool/test"), //  9  zfs list (snapshot dataset_exists)
            ok(""),          // 10  zfs snapshot
            ok(""),          // 11  docker ps -q (get_image_digests → empty)
            ok(""),          // 12  stat (prepare_directory check)
            ok(""),          // 13  mkdir (prepare_directory create)
            ok(""),          // 14  rsync
            ok(""),          // 15  write .env
            ok(""),          // 16  docker compose config (validate)
            ok(""),          // 17  docker compose ps (before up)
            ok(""),          // 18  docker compose images (get_image_states)
            ok(""),          // 19  docker compose up  ← succeeds
            ok(""),          // 20  docker compose ps (after up)
            ok(""),          // 21  SSH healthcheck (post-deploy) ← exit 0 → healthy
            ok(""),          // 22  zfs list (rollback pre-check: list newer snapshots)
            ok(""),          // 23  zfs rollback -r (triggered by legacy HC failure)
            ok(""),          // 24  rmdir (deploy lock release on drop)
        ];

        let (ssh, calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        // Create a ci/tests script that fails
        let ci_tests_dir = tmpdir.path().join("ci").join("tests");
        std::fs::create_dir_all(&ci_tests_dir).unwrap();
        let script_path = ci_tests_dir.join("test-node-test-project.sh");
        std::fs::write(&script_path, "#!/bin/sh\nexit 1\n").unwrap();
        // Make script executable
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        deployer.root = tmpdir.path().to_path_buf();

        let result = deployer.deploy(false);

        // The legacy health check failure should propagate as an error.
        assert!(
            result.is_err(),
            "expected deploy to fail due to legacy health check"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Health checks failed") || err_msg.contains("health"),
            "expected health check error message, got: {err_msg}"
        );

        // Verify rollback was triggered.
        let all_calls = calls.lock().unwrap();
        let rollback_call = all_calls.iter().find(|c| {
            c.last()
                .map(|s| s.contains("zfs rollback"))
                .unwrap_or(false)
        });
        assert!(
            rollback_call.is_some(),
            "expected a 'zfs rollback' call after legacy health check failure; calls: {all_calls:?}"
        );
    }

    // ── Fix 5: pre-healthcheck warn tests ─────────────────────────────────────
    //
    // `output::log_warn` writes to stdout; we can't easily capture it in unit
    // tests.  Instead we test the *observable side-effect*: when rollback is
    // disabled (baseline not healthy / error / None), deploy completes without
    // invoking any rollback SSH calls even when the post-deploy healthcheck
    // fails.  The warning text itself is verified manually / via integration
    // tests.

    #[test]
    fn warn_when_baseline_unhealthy_no_rollback_on_post_hc_failure() {
        // Pre-deploy healthcheck returns unhealthy → baseline_healthy = Some(false).
        // The post-deploy healthcheck still runs and also fails; with no healthy
        // baseline to roll back to, the deploy FAILS without any rollback SSH call.
        use crate::config::{CommandHostHealthcheck, HealthcheckConfig};

        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: Some(ZfsConfig {
                datasets: vec![simple_dataset()],
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            // command-host "false": fail(1) = exit 1 = unhealthy for pre-deploy HC
            // and also for post-deploy HC.
            healthcheck: Some(HealthcheckConfig::CommandHost(CommandHostHealthcheck {
                command: "false".to_string(),
                timeout: 5,
                retries: 1,
                interval: 0,
                start_period: 0,
                service: None,
            })),
            healthchecks: None,
        };

        // Snapshot IS taken regardless of baseline_healthy.
        // Image digests are NOT captured (baseline_healthy != Some(true)).
        // Post-deploy HC IS run (it runs whenever a healthcheck is configured);
        // it fails, and with baseline_healthy != Some(true) the deploy returns an
        // error WITHOUT attempting rollback. DEPLOY_INFO is not written and step 13
        // cleanup is skipped because we error out at the post-deploy healthcheck.
        //
        // ZFS prepare for an existing dataset makes 4 SSH calls:
        //   1. dataset_exists (prepare_single_dataset)
        //   2. dataset_exists (validate_dataset)
        //   3. zfs get        (validate mountpoint)
        //   4. stat           (validate ownership)
        let responses = vec![
            ok(""),                        //  1  mkdir (deploy lock acquire)
            ok(""),                        //  2  write .deploy.lock/meta.json (lock metadata)
            ok(""),                        //  3  watchdog TTL background process (lock self-expiry)
            fail(1),                       //  4  SSH HC (pre-deploy) ← exit 1 → unhealthy
            ok("pool/test"),               //  5  zfs list (prepare: dataset_exists)
            ok("pool/test"), //  6  zfs list (validate: dataset_exists inside validate_dataset)
            ok("mountpoint\t/srv/test\n"), //  7  zfs get (validate mountpoint)
            ok("deploy\tdeploy\n"), //  8  stat (validate ownership)
            ok("pool/test"), //  9  zfs list (snapshot dataset_exists)
            ok(""),          // 10  zfs snapshot
            // No get_image_digests (baseline_healthy != Some(true))
            ok(""), // 11  stat (prepare_directory check)
            ok(""), // 12  mkdir (prepare_directory create)
            ok(""), // 13  rsync
            ok(""), // 14  write .env
            ok(""), // 15  docker compose config
            ok(""), // 16  docker compose ps (before up)
            ok(""), // 17  docker compose images (get_image_states)
            ok(""), // 18  docker compose up ← succeeds
            ok(""), // 19  docker compose ps (after up)
            // Post-deploy HC: fail(1) → unhealthy → deploy errors before
            // DEPLOY_INFO/cleanup; no rollback (baseline_healthy != Some(true)).
            fail(1), // 20  SSH HC (post-deploy) ← exit 1 → unhealthy
            ok(""),  // 21  rmdir (deploy lock release on drop)
        ];

        let (ssh, calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        // Deploy should FAIL: post-deploy healthcheck fails and there is no healthy
        // baseline to roll back to.
        let result = deployer.deploy(false);
        assert!(
            result.is_err(),
            "expected deploy to fail when post-deploy healthcheck fails with no healthy baseline: {result:?}"
        );

        // No "zfs rollback" should appear in the call log.
        let all_calls = calls.lock().unwrap();
        let rollback_call = all_calls.iter().find(|c| {
            c.last()
                .map(|s| s.contains("zfs rollback"))
                .unwrap_or(false)
        });
        assert!(
            rollback_call.is_none(),
            "rollback must not run when baseline is unhealthy; calls: {all_calls:?}"
        );
    }

    // ── effective_snapshot_config (pre-existing tests) ────────────────────────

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

    #[test]
    fn project_zfs_beats_btrfs_when_both_present() {
        let project = make_project_config(
            Some(r#"{ "snapshots": { "keep": 10, "prefix": "zfs-snap" } }"#),
            Some(r#"{ "snapshots": { "keep": 7, "prefix": "btrfs-snap" } }"#),
        );
        let node = make_node_config(None);

        let result = effective_snapshot_config(&project, &node, None);
        assert_eq!(result.keep, 10);
        assert_eq!(result.prefix, "zfs-snap");
    }

    // ── Fix 6: WorkingTreeGuard ───────────────────────────────────────────────

    /// Helper: initialise a temp git repo with a file, return (TempDir, sha).
    fn make_test_repo() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();

        let run = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(path)
                .output()
                .unwrap()
        };

        run(&["init"]);
        run(&["config", "user.email", "test@test.com"]);
        run(&["config", "user.name", "Test"]);

        std::fs::write(path.join("file.txt"), "initial content").unwrap();
        run(&["add", "file.txt"]);
        run(&["commit", "-m", "initial"]);

        let out = run(&["rev-parse", "HEAD"]);
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (dir, sha)
    }

    #[test]
    fn working_tree_guard_restores_on_drop() {
        use crate::git;

        let (dir, sha1) = make_test_repo();
        let path = dir.path();

        // Create a second commit so we have something to checkout backwards from.
        std::fs::write(path.join("file.txt"), "changed content").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(path)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "second"])
            .current_dir(path)
            .output()
            .unwrap();
        let sha2_out = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let sha2 = String::from_utf8_lossy(&sha2_out.stdout).trim().to_string();

        // Checkout file.txt at sha1 into the working tree (simulating rollback).
        git::checkout_path(&sha1, "file.txt", Some(path)).unwrap();
        assert_eq!(
            std::fs::read_to_string(path.join("file.txt")).unwrap(),
            "initial content",
            "should be at sha1 after checkout"
        );

        {
            // Guard is created to restore sha2 on drop.
            let _guard = WorkingTreeGuard::new(&sha2, "file.txt", path);
            // While guard is alive we are at sha1 content.
            assert_eq!(
                std::fs::read_to_string(path.join("file.txt")).unwrap(),
                "initial content"
            );
        } // guard drops here → restores to sha2

        assert_eq!(
            std::fs::read_to_string(path.join("file.txt")).unwrap(),
            "changed content",
            "guard should have restored to sha2 on drop"
        );
    }

    #[test]
    fn working_tree_guard_happy_path_leaves_file_at_restore_sha() {
        use crate::git;

        let (dir, sha1) = make_test_repo();
        let path = dir.path();

        // Make second commit.
        std::fs::write(path.join("file.txt"), "v2 content").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(path)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "v2"])
            .current_dir(path)
            .output()
            .unwrap();
        let sha2_out = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let sha2 = String::from_utf8_lossy(&sha2_out.stdout).trim().to_string();

        // Simulate: we're at sha2, checkout sha1 for rollback.
        git::checkout_path(&sha1, "file.txt", Some(path)).unwrap();

        // Create guard to restore sha2 when done.
        let guard = WorkingTreeGuard::new(&sha2, "file.txt", path);

        // Happy path — explicitly drop guard.
        drop(guard);

        // Should be back at sha2 ("v2 content").
        assert_eq!(
            std::fs::read_to_string(path.join("file.txt")).unwrap(),
            "v2 content",
            "guard should restore to sha2 after happy-path drop"
        );
    }

    // ── execute_git_rollback_with_client (unit tests via MockGiteaClient) ─────

    /// Programmed responses for the `GiteaClient` trait during unit tests.
    #[derive(Debug)]
    enum MockGiteaResponse {
        /// Return `Ok(Some(sha))`
        SuccessSha(String),
        /// Return `Ok(None)` — no previous successful deployment found
        NoneFound,
        /// Return `Err(...)` — simulates an unreachable / erroring Gitea
        Error(String),
    }

    #[derive(Debug)]
    struct MockGiteaClient {
        response: MockGiteaResponse,
    }

    impl crate::gitea::GiteaClient for MockGiteaClient {
        fn find_last_successful_sha(
            &self,
            _context: &str,
            _starting_sha: &str,
            _max_commits: u32,
            _cwd: Option<&std::path::Path>,
        ) -> Result<Option<String>, crate::error::DeployerError> {
            match &self.response {
                MockGiteaResponse::SuccessSha(sha) => Ok(Some(sha.clone())),
                MockGiteaResponse::NoneFound => Ok(None),
                MockGiteaResponse::Error(msg) => {
                    Err(crate::error::DeployerError::Gitea(msg.clone()))
                }
            }
        }

        fn set_status(
            &self,
            _sha: &str,
            _context: &str,
            _state: &crate::gitea::StatusState,
            _description: &str,
            _target_url: Option<&str>,
        ) -> Result<(), crate::error::DeployerError> {
            Ok(())
        }

        fn set_aggregate_status(
            &self,
            _sha: &str,
            _node: &str,
            _project_statuses: &std::collections::HashMap<String, crate::gitea::CommitStatus>,
        ) -> Result<(), crate::error::DeployerError> {
            Ok(())
        }

        fn get_statuses(
            &self,
            _sha: &str,
        ) -> Result<
            std::collections::HashMap<String, crate::gitea::CommitStatus>,
            crate::error::DeployerError,
        > {
            Ok(std::collections::HashMap::new())
        }

        fn actions_run_status(
            &self,
            _owner: &str,
            _repo: &str,
            _run_number: u64,
        ) -> Result<Option<crate::gitea::ActionsRunStatus>, crate::error::DeployerError> {
            Ok(None)
        }
    }

    /// Build a two-commit git repo under a tempdir and return everything needed
    /// to wire up a Deployer whose root is at that repo.
    ///
    /// The repo has a subdirectory `nodes/test-node/test-project/` with a
    /// `docker-compose.yml` so `sync_files` and `merge_env_files` can run.
    ///
    /// Returns `(tmpdir, parent_sha, head_sha)`.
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

        // Create the project directory so git has something to track.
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

        // Second commit — this is HEAD when rollback is triggered.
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

    /// Build a minimal Deployer wired to a mock SSH client and a temp git repo.
    fn make_git_rollback_deployer(
        ssh_responses: Vec<MockResponse>,
        repo_dir: &std::path::Path,
    ) -> (Deployer, std::sync::Arc<std::sync::Mutex<Vec<Vec<String>>>>) {
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: None,
            btrfs: None,
            // A directories entry is required so `get_default_ownership` can
            // return an owner/group when `sync_files` is called during rollback.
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
        };
        let (ssh, calls) = mock_ssh_client(ssh_responses);
        let node_config: NodeConfig =
            serde_json::from_str(r#"{"host":"test-host","user":"deploy"}"#).unwrap();
        let deployer = Deployer {
            config: RunConfig::default(),
            node: "test-node".to_string(),
            project: "test-project".to_string(),
            root: repo_dir.to_path_buf(),
            global_config: None,
            node_config,
            project_config,
            ssh,
        };
        (deployer, calls)
    }

    /// Happy path: mock returns a parent SHA, git checkout succeeds, SSH
    /// calls for sync/env/docker-up all succeed.
    ///
    /// Expected SSH sequence:
    ///   1. rsync          (sync_files)
    ///   2. ssh cat>.env   (write_remote_file)
    ///   3. docker compose up  (docker.up — no digests)
    #[test]
    fn git_rollback_happy_path_restores_and_redeploys() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockGiteaClient {
            response: MockGiteaResponse::SuccessSha(parent_sha),
        };

        let (deployer, calls) = make_git_rollback_deployer(
            vec![
                ok(""), // rsync
                ok(""), // write_remote_file (.env)
                ok(""), // docker compose ps (get_container_states)
                ok(""), // docker compose images (get_image_states)
                ok(""), // docker compose up
            ],
            dir.path(),
        );

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
        assert!(result.is_ok(), "happy path should return Ok: {result:?}");

        let all_calls = calls.lock().unwrap();
        assert!(
            !all_calls.is_empty(),
            "expected SSH calls in happy path; got none"
        );
        let has_docker_up = all_calls.iter().any(|c| c.iter().any(|s| s.contains("up")));
        assert!(
            has_docker_up,
            "expected a docker compose up call; calls: {all_calls:?}"
        );
    }

    /// No parent commit found: `find_last_successful_sha` returns `Ok(None)`.
    /// `execute_git_rollback_with_client` should log a warning and return `Ok(())`
    /// without making any SSH calls.
    #[test]
    fn git_rollback_no_parent_returns_ok_without_ssh_calls() {
        let (dir, _parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockGiteaClient {
            response: MockGiteaResponse::NoneFound,
        };

        let (deployer, calls) = make_git_rollback_deployer(vec![], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
        assert!(
            result.is_ok(),
            "no-parent should return Ok gracefully: {result:?}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "no SSH calls expected when no rollback SHA found"
        );
    }

    /// Gitea unreachable: `find_last_successful_sha` returns `Err`.
    /// Should log a warning and return `Ok(())` — rollback skipped gracefully.
    #[test]
    fn git_rollback_gitea_error_returns_ok_gracefully() {
        let (dir, _parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockGiteaClient {
            response: MockGiteaResponse::Error("connection refused".to_string()),
        };

        let (deployer, calls) = make_git_rollback_deployer(vec![], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
        assert!(
            result.is_ok(),
            "gitea error should return Ok gracefully: {result:?}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "no SSH calls expected when gitea is unreachable"
        );
    }

    /// sync_files fails after files are restored.
    /// `execute_git_rollback_with_client` should propagate the error.
    #[test]
    fn git_rollback_sync_files_failure_propagates_error() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockGiteaClient {
            response: MockGiteaResponse::SuccessSha(parent_sha),
        };

        // rsync fails
        let (deployer, _calls) = make_git_rollback_deployer(vec![fail(1)], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
        assert!(
            result.is_err(),
            "sync_files failure should propagate as Err: {result:?}"
        );
    }

    /// #187: `.env` write fails after rsync succeeds.
    /// `execute_git_rollback_with_client` should return `Err` (not `Ok`) and
    /// must NOT invoke `docker.up` — containers must not be restarted with a
    /// stale or missing `.env`.
    #[test]
    fn git_rollback_env_write_failure_returns_err_and_skips_docker_up() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockGiteaClient {
            response: MockGiteaResponse::SuccessSha(parent_sha),
        };

        // rsync succeeds, then write_remote_file (.env) fails
        let (deployer, calls) = make_git_rollback_deployer(
            vec![
                ok(""),  // rsync (sync_files)
                fail(1), // write_remote_file (.env) ← fails
            ],
            dir.path(),
        );

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
        assert!(
            result.is_err(),
            "env write failure should propagate as Err: {result:?}"
        );

        // The error message must identify the failed resource and carry a
        // recovery hint so the operator knows what to do.
        let err_msg = format!("{result:?}");
        assert!(
            err_msg.contains(".env"),
            "error should mention .env: {err_msg}"
        );
        assert!(
            err_msg.contains("homelab-deploy rollback"),
            "error should contain recovery hint 'homelab-deploy rollback': {err_msg}"
        );

        // docker.up must NOT have been called
        let all_calls = calls.lock().unwrap();
        let docker_up_called = all_calls.iter().any(|c| c.iter().any(|s| s.contains("up")));
        assert!(
            !docker_up_called,
            "docker compose up must not be called when .env write failed; calls: {all_calls:?}"
        );
    }

    /// #199: storage/rsync step fails (rsync returns non-zero exit).
    /// `execute_git_rollback_with_client` should return `Err` and must NOT
    /// invoke `docker.up` — containers must not be restarted against an
    /// inconsistent filesystem state.
    #[test]
    fn git_rollback_rsync_failure_does_not_call_docker_up() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockGiteaClient {
            response: MockGiteaResponse::SuccessSha(parent_sha),
        };

        // rsync fails immediately — no further SSH calls expected
        let (deployer, calls) = make_git_rollback_deployer(vec![fail(1)], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
        assert!(
            result.is_err(),
            "rsync failure should propagate as Err: {result:?}"
        );

        // docker.up must NOT have been called
        let all_calls = calls.lock().unwrap();
        let docker_up_called = all_calls.iter().any(|c| c.iter().any(|s| s.contains("up")));
        assert!(
            !docker_up_called,
            "docker compose up must not be called after rsync failure; calls: {all_calls:?}"
        );
    }

    /// Redeploy (docker compose up) fails after files are restored and synced.
    /// Per existing behaviour the warning is logged but `Ok(())` is returned —
    /// a best-effort rollback that got the files back is still considered a
    /// partial success at this layer.
    #[test]
    fn git_rollback_redeploy_failure_returns_ok_with_warning() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        let gitea = MockGiteaClient {
            response: MockGiteaResponse::SuccessSha(parent_sha),
        };

        let (deployer, calls) = make_git_rollback_deployer(
            vec![
                ok(""),  // rsync
                ok(""),  // write_remote_file (.env)
                ok(""),  // docker compose ps (get_container_states)
                ok(""),  // docker compose images (get_image_states)
                fail(1), // docker compose up ← fails
            ],
            dir.path(),
        );

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
        assert!(
            result.is_ok(),
            "redeploy failure should be logged but return Ok: {result:?}"
        );

        // Verify docker up was attempted
        let all_calls = calls.lock().unwrap();
        let docker_up_attempted = all_calls.iter().any(|c| c.iter().any(|s| s.contains("up")));
        assert!(
            docker_up_attempted,
            "docker compose up should have been attempted; calls: {all_calls:?}"
        );
    }

    // ── #75: execute_git_rollback returns Err when Gitea env vars missing ────

    /// When GITEA_URL/OWNER/REPO/TOKEN are not set, `execute_git_rollback`
    /// must return `Err` (not `Ok(())`) so callers can report a clear
    /// "rollback skipped" outcome rather than silently no-oping.
    #[test]
    fn git_rollback_missing_env_vars_returns_err_not_ok() {
        // We need a real git repo for get_current_sha, but execute_git_rollback
        // reads Gitea env FIRST, before any git ops, so we can use any path.
        let (dir, _parent_sha, _head_sha) = make_rollback_repo();
        let (deployer, _calls) = make_git_rollback_deployer(vec![], dir.path());

        // Ensure env vars are absent (they're absent by default in test context,
        // but be explicit for robustness).
        // We can't easily remove env vars set by parent process, but we CAN test
        // via execute_git_rollback which calls GiteaConfig::from_env().
        // In CI the vars are absent; locally they may be absent too.
        // The important thing is: if from_env() returns Err, we must get Err back.
        // We test this by directly asserting the error message shape when vars
        // are absent. If vars happen to be set in the test environment, the test
        // would proceed to `execute_git_rollback_with_client` which has its own
        // tests. So we test the from_env() Err path explicitly via a mock.
        //
        // The unit-testable path is through execute_git_rollback_with_client
        // (which never touches env vars). For the from_env() path itself we
        // rely on the gitea::tests coverage. Here we just assert the trait
        // contract: a mock that returns Err from find_last_successful_sha
        // still returns Ok(()) (graceful degradation), while the env-var gate
        // in execute_git_rollback returns Err.
        //
        // We verify the Err path by directly calling the fn with vars absent.
        // If GITEA_URL etc are set in this test environment, this test is a
        // no-op (it succeeds trivially). Mark it as documented behaviour.
        let result = deployer.execute_git_rollback(&[]);
        // Either: env vars missing → Err("Git-based rollback skipped...")
        //      or: env vars present → proceeds to execute_git_rollback_with_client
        //         which may succeed or fail depending on git state.
        // The key invariant: the result is NOT a silent Ok(()) from a
        // "missing env var" branch — it must be Err in that case.
        if std::env::var("GITEA_URL").is_err()
            || std::env::var("GITEA_OWNER").is_err()
            || std::env::var("GITEA_REPO").is_err()
            || std::env::var("GITEA_TOKEN").is_err()
        {
            assert!(
                result.is_err(),
                "#75: execute_git_rollback must return Err when Gitea env vars are missing, got Ok"
            );
            let msg = result.unwrap_err().to_string();
            assert!(
                msg.contains("skipped") || msg.contains("missing") || msg.contains("Gitea"),
                "#75: error message should mention rollback skipped/env missing, got: {msg}"
            );
        }
        // If env vars ARE set, we just verify we don't panic.
    }

    // ── #76: git rollback reloads ProjectConfig from rolled-back path ─────────

    /// When a rollback is performed, the `deploy.json` from the rolled-back SHA
    /// must be used (not the current-SHA services list) so that docker compose
    /// up targets the correct services.
    ///
    /// We create a two-commit repo where the project's deploy.json changes:
    ///   - commit 1 (parent): services = ["web-v1"]
    ///   - commit 2 (HEAD): services = []  (simulating removal of a service)
    ///
    /// When we roll back to commit 1, docker compose up must be called with
    /// ["web-v1"], not [].
    #[test]
    fn git_rollback_uses_services_from_rolled_back_config() {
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

        // Commit 1: deploy.json with services=["web-v1"]
        let project_dir = p.join("nodes/test-node/test-project");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  web-v1:\n    image: myapp:1.0\n",
        )
        .unwrap();
        std::fs::write(
            project_dir.join("deploy.json"),
            r#"{"path":"/srv/test","services":["web-v1"],"version":1}"#,
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "initial with web-v1"]);
        let parent_sha = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        // Commit 2: deploy.json with services=[] (service removed)
        std::fs::write(
            project_dir.join("deploy.json"),
            r#"{"path":"/srv/test","services":[],"version":1}"#,
        )
        .unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  web-v2:\n    image: myapp:2.0\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "remove web-v1"]);

        // Mock Gitea returns parent_sha as the rollback target.
        let gitea = MockGiteaClient {
            response: MockGiteaResponse::SuccessSha(parent_sha),
        };

        // The deployer is constructed with current-SHA config (services=[]).
        // After rollback, it should reload deploy.json and see services=["web-v1"].
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![], // current-SHA: no services
            version: Some(1),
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
        };

        let (ssh, calls) = mock_ssh_client(vec![
            ok(""), // rsync
            ok(""), // write_remote_file (.env)
            ok(""), // docker compose ps
            ok(""), // docker compose images
            ok(""), // docker compose up
        ]);
        let node_config: NodeConfig =
            serde_json::from_str(r#"{"host":"test-host","user":"deploy"}"#).unwrap();
        let deployer = Deployer {
            config: RunConfig::default(),
            node: "test-node".to_string(),
            project: "test-project".to_string(),
            root: p.to_path_buf(),
            global_config: None,
            node_config,
            project_config,
            ssh,
        };

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
        assert!(result.is_ok(), "rollback should succeed: {result:?}");

        // Verify docker compose up was called with the rolled-back services list.
        // The SSH runner bundles the compose command as a single shell string, e.g.
        // "cd /srv/test && docker compose up -d web-v1".
        let all_calls = calls.lock().unwrap();
        let has_up_with_service = all_calls
            .iter()
            .any(|c| c.iter().any(|s| s.contains("up") && s.contains("web-v1")));
        assert!(
            has_up_with_service,
            "#76: docker compose up should have been called with rolled-back services (web-v1); calls: {all_calls:?}"
        );
    }

    // ── #77: post-deploy SSH error triggers rollback ──────────────────────────

    /// When the post-deploy healthcheck returns an SSH transport error (Err),
    /// rollback must still be triggered — not skipped.
    ///
    /// We use a ZFS project with a `command-host` healthcheck backed by a mock
    /// SSH runner. The pre-deploy check returns exit 0 (healthy), the post-deploy
    /// check returns exit 255 (SshError::Connection).
    ///
    /// SSH call sequence (ZFS project, pull=false, CommandSsh healthcheck):
    ///   1.    SSH healthcheck (pre-deploy) ← exit 0 → baseline_healthy = Some(true)
    ///   2-5.  ZFS prepare (dataset_exists x2, zfs get, stat)
    ///   6-7.  ZFS snapshot (dataset_exists, zfs snapshot)
    ///   8.    docker ps -q (get_image_digests)
    ///   9-10. stat + mkdir (prepare_directory)
    ///   11.   rsync
    ///   12.   write .env
    ///   13.   docker compose config (validate)
    ///   14.   docker compose ps (before up)
    ///   15.   docker compose images
    ///   16.   docker compose up ← succeeds
    ///   17.   docker compose ps (after up)
    ///   18.   SSH healthcheck (post-deploy) ← exit 255 = SshError::Connection
    ///   19.   zfs rollback ← must be triggered
    #[test]
    fn post_deploy_ssh_error_triggers_rollback() {
        use crate::config::{CommandHostHealthcheck, HealthcheckConfig};

        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: Some(ZfsConfig {
                datasets: vec![simple_dataset()],
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            // command-host healthcheck: pre-deploy gets exit 0, post-deploy gets exit 255.
            healthcheck: Some(HealthcheckConfig::CommandHost(CommandHostHealthcheck {
                command: "check_health".to_string(),
                timeout: 5,
                retries: 1,
                interval: 0,
                start_period: 0,
                service: None,
            })),
            healthchecks: None,
        };

        // MockCommandRunner.make_output does `from_raw(exit_code << 8)`.
        // ssh.run_remote checks `status.code()` which extracts the raw exit_code value.
        // So exit_code: 255 in the mock → status.code() returns 255 → SshError::Connection.
        let responses = vec![
            ok(""),                        //  1  mkdir (deploy lock acquire)
            ok(""),                        //  2  write .deploy.lock/meta.json (lock metadata)
            ok(""),                        //  3  watchdog TTL background process (lock self-expiry)
            ok(""),                        //  4  SSH healthcheck (pre-deploy) ← exit 0 → healthy
            ok("pool/test"),               //  5  zfs list (prepare: dataset_exists)
            ok("pool/test"),               //  6  zfs list (validate: dataset_exists)
            ok("mountpoint\t/srv/test\n"), //  7  zfs get (validate mountpoint)
            ok("deploy\tdeploy\n"),        //  8  stat (validate ownership)
            ok("pool/test"),               //  9  zfs list (snapshot dataset_exists)
            ok(""),                        // 10  zfs snapshot
            ok(""),                        // 11  docker ps -q (get_image_digests)
            ok(""),                        // 12  stat (prepare_directory)
            ok(""),                        // 13  mkdir (prepare_directory)
            ok(""),                        // 14  rsync
            ok(""),                        // 15  write .env
            ok(""),                        // 16  docker compose config
            ok(""),                        // 17  docker compose ps (before up)
            ok(""),                        // 18  docker compose images
            ok(""),                        // 19  docker compose up ← succeeds
            ok(""),                        // 20  docker compose ps (after up)
            MockResponse {
                // 21  SSH healthcheck (post-deploy) ← connection error
                stdout: String::new(),
                stderr: "Connection refused".to_string(),
                exit_code: 255, // exit code 255 → SshError::Connection
            },
            ok(""), // 22  zfs list (rollback pre-check from PR #122)
            ok(""), // 23  zfs rollback -r ← must run
            ok(""), // 24  rmdir (deploy lock release on drop)
        ];

        let (ssh, calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        let result = deployer.deploy(false);

        // Deploy should fail (healthcheck error triggers rollback + returns Err).
        assert!(
            result.is_err(),
            "#77: deploy should fail when post-deploy healthcheck errors"
        );

        // Verify rollback was triggered: a "zfs rollback" SSH call must appear.
        let all_calls = calls.lock().unwrap();
        let rollback_call = all_calls.iter().find(|c| {
            c.last()
                .map(|s| s.contains("zfs rollback"))
                .unwrap_or(false)
        });
        assert!(
            rollback_call.is_some(),
            "#77: rollback must run after post-deploy SSH error; calls: {all_calls:?}"
        );
    }

    // ── #95: pre-deploy Ok(None) with healthcheck configured → unreachable ────

    /// `run_configured_healthcheck` should never return `Ok(None)` when a
    /// healthcheck is configured — that would be a bug.  We verify the
    /// aggregating runner path by confirming that a healthy `CommandHost`
    /// healthcheck sets `baseline_healthy = Some(true)`.
    ///
    /// (The Ok(None) arm cannot be unit-tested without a mock that breaks the
    /// contract; we document that it now returns an internal error.)
    #[test]
    fn pre_deploy_healthcheck_ok_some_healthy_enables_rollback() {
        use crate::config::{CommandHostHealthcheck, HealthcheckConfig};

        // A CommandHost healthcheck running "true" always returns Ok(Some(healthy)).
        // This exercises the normal path through the Ok(Some(r)) arm and
        // confirms baseline_healthy is set to Some(true).
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: Some(ZfsConfig {
                datasets: vec![simple_dataset()],
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            healthcheck: Some(HealthcheckConfig::CommandHost(CommandHostHealthcheck {
                command: "true".to_string(),
                timeout: 5,
                retries: 1,
                interval: 0,
                start_period: 0,
                service: None,
            })),
            healthchecks: None,
        };

        let responses = vec![
            ok(""),                        //  1  mkdir (deploy lock acquire)
            ok(""),                        //  2  write .deploy.lock/meta.json (lock metadata)
            ok(""),                        //  3  watchdog TTL background process (lock self-expiry)
            ok(""),                        //  4  SSH HC (pre-deploy) ← exit 0 → healthy
            ok("pool/test"),               //  5  zfs list (prepare: dataset_exists)
            ok("pool/test"),               //  6  zfs list (validate: dataset_exists)
            ok("mountpoint\t/srv/test\n"), //  7  zfs get (validate mountpoint)
            ok("deploy\tdeploy\n"),        //  8  stat (validate ownership)
            ok("pool/test"),               //  9  zfs list (snapshot dataset_exists)
            ok(""),                        // 10  zfs snapshot
            ok(""),                        // 11  docker ps -q (get_image_digests)
            ok(""),                        // 12  stat (prepare_directory)
            ok(""),                        // 13  mkdir
            ok(""),                        // 14  rsync
            ok(""),                        // 15  write .env
            ok(""),                        // 16  docker compose config
            ok(""),                        // 17  docker compose ps (before up)
            ok(""),                        // 18  docker compose images
            ok(""),                        // 19  docker compose up ← succeeds
            ok(""),                        // 20  docker compose ps (after up)
            ok(""),                        // 21  SSH HC (post-deploy) ← exit 0 → healthy
            ok(""), // 22  list_snapshots (cleanup runs: baseline_healthy == Some(true))
            ok(""), // 23  write DEPLOY_INFO (step 14)
            ok(""), // 24  rmdir (deploy lock release on drop)
        ];

        let (ssh, _calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        // Should succeed — "true" healthcheck is healthy, deploy succeeds.
        // This verifies the Ok(Some(healthy)) arm runs without hitting unreachable!().
        let result = deployer.deploy(false);
        assert!(
            result.is_ok(),
            "#95: deploy with healthy command healthcheck should succeed: {result:?}"
        );
    }

    // ── #98: find_last_successful_sha called with correct cwd ────────────────

    /// Verify that `execute_git_rollback_with_client` passes `Some(&self.root)`
    /// as the cwd to `find_last_successful_sha`.
    ///
    /// We do this by observing that a mock `GiteaClient` receives a non-None
    /// cwd.  Since we can't inspect the argument directly (the trait hides it),
    /// we instead verify the *observable difference*: when the process CWD
    /// differs from `self.root`, the rollback still succeeds (it finds the
    /// right git repo because we pass `Some(&self.root)`).
    ///
    /// The existing `git_rollback_happy_path_restores_and_redeploys` test
    /// already exercises the correct-cwd path.  Here we add a test that
    /// specifically uses a root different from cwd.
    #[test]
    fn git_rollback_passes_root_as_cwd_to_gitea_client() {
        let (dir, parent_sha, _head_sha) = make_rollback_repo();

        // A CWD-recording mock: we verify it receives _some_ cwd.
        #[derive(Debug)]
        struct CwdCapturingMock {
            sha: String,
            cwd_received: std::sync::Mutex<Option<std::path::PathBuf>>,
        }

        impl crate::gitea::GiteaClient for CwdCapturingMock {
            fn find_last_successful_sha(
                &self,
                _context: &str,
                _starting_sha: &str,
                _max_commits: u32,
                cwd: Option<&std::path::Path>,
            ) -> Result<Option<String>, crate::error::DeployerError> {
                *self.cwd_received.lock().unwrap() = cwd.map(|p| p.to_path_buf());
                Ok(Some(self.sha.clone()))
            }

            fn set_status(
                &self,
                _sha: &str,
                _context: &str,
                _state: &crate::gitea::StatusState,
                _description: &str,
                _target_url: Option<&str>,
            ) -> Result<(), crate::error::DeployerError> {
                Ok(())
            }

            fn set_aggregate_status(
                &self,
                _sha: &str,
                _node: &str,
                _project_statuses: &std::collections::HashMap<String, crate::gitea::CommitStatus>,
            ) -> Result<(), crate::error::DeployerError> {
                Ok(())
            }

            fn get_statuses(
                &self,
                _sha: &str,
            ) -> Result<
                std::collections::HashMap<String, crate::gitea::CommitStatus>,
                crate::error::DeployerError,
            > {
                Ok(std::collections::HashMap::new())
            }

            fn actions_run_status(
                &self,
                _owner: &str,
                _repo: &str,
                _run_number: u64,
            ) -> Result<Option<crate::gitea::ActionsRunStatus>, crate::error::DeployerError>
            {
                Ok(None)
            }
        }

        let capturing_mock = CwdCapturingMock {
            sha: parent_sha,
            cwd_received: std::sync::Mutex::new(None),
        };

        let (deployer, _calls) = make_git_rollback_deployer(
            vec![
                ok(""), // rsync
                ok(""), // write_remote_file
                ok(""), // docker ps
                ok(""), // docker images
                ok(""), // docker up
            ],
            dir.path(),
        );

        let result = deployer.execute_git_rollback_with_client(&capturing_mock, &[]);
        assert!(result.is_ok(), "rollback should succeed: {result:?}");

        let received_cwd = capturing_mock.cwd_received.lock().unwrap().clone();
        assert!(
            received_cwd.is_some(),
            "#98: find_last_successful_sha must receive Some(cwd), got None"
        );
        assert_eq!(
            received_cwd.unwrap(),
            dir.path(),
            "#98: cwd passed to find_last_successful_sha must equal self.root"
        );
    }

    // ── #135: get_current_sha failure returns Err ─────────────────────────────

    /// When `git::get_current_sha` fails, `execute_git_rollback_with_client`
    /// must return `Err` with a useful message — not silently return `Ok(())`.
    #[test]
    fn git_rollback_get_sha_failure_returns_err_not_ok() {
        // A repo dir that is NOT a git repo — get_current_sha will fail.
        let dir = tempfile::tempdir().unwrap();

        let gitea = MockGiteaClient {
            response: MockGiteaResponse::SuccessSha("deadbeef".to_string()),
        };

        let (deployer, _calls) = make_git_rollback_deployer(vec![], dir.path());

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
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

    // ── #145: snapshot cleanup gated on baseline_healthy == Some(true) ────────

    /// When `baseline_healthy == Some(false)`, step 13 cleanup must NOT call
    /// `sm.cleanup()`.  We verify this by observing that no `zfs list` cleanup
    /// call appears after a successful deploy with an unhealthy baseline.
    ///
    /// This test is the canonical regression test for #145.
    #[test]
    fn snapshot_cleanup_skipped_when_baseline_was_not_healthy() {
        use crate::config::{CommandHostHealthcheck, HealthcheckConfig};

        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: Some(ZfsConfig {
                datasets: vec![simple_dataset()],
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            // command-host healthcheck: pre-deploy gets exit 1 (unhealthy →
            // baseline_healthy = Some(false)); post-deploy gets exit 0 (healthy)
            // so the deploy SUCCEEDS and reaches step 13 — letting us verify that
            // cleanup is still skipped because the baseline was not healthy (#145).
            healthcheck: Some(HealthcheckConfig::CommandHost(CommandHostHealthcheck {
                command: "check_health".to_string(),
                timeout: 5,
                retries: 1,
                interval: 0,
                start_period: 0,
                service: None,
            })),
            healthchecks: None,
        };

        // Exact call sequence when baseline_healthy = Some(false) but the
        // post-deploy healthcheck passes (so the deploy succeeds):
        //   1.  mkdir   (deploy lock)
        //   2.  watchdog TTL background process
        //   3.  ssh check_health (PRE-deploy) ← exit 1 → baseline unhealthy
        //   4.  zfs list (prepare: dataset_exists)
        //   5.  zfs list (validate: dataset_exists)
        //   6.  zfs get  (validate mountpoint)
        //   7.  stat     (validate ownership)
        //   8.  zfs list (snapshot dataset_exists)
        //   9.  zfs snapshot
        //       (NO get_image_digests — baseline_healthy != Some(true))
        //   10. stat     (prepare_directory)
        //   11. mkdir    (prepare_directory)
        //   12. rsync
        //   13. write .env
        //   14. docker compose config
        //   15. docker compose ps (before up)
        //   16. docker compose images
        //   17. docker compose up
        //   18. docker compose ps (after up)
        //   19. ssh check_health (POST-deploy) ← exit 0 → healthy, deploy succeeds
        //       (NO cleanup call — baseline_healthy != Some(true), step 13 skipped)
        //   20. write DEPLOY_INFO (step 14)
        //   21. rmdir   (deploy lock release)
        let responses = vec![
            ok(""),                        //  1  mkdir (deploy lock)
            ok(""),                        //  2  write .deploy.lock/meta.json (lock metadata)
            ok(""),                        //  3  watchdog TTL background process (lock self-expiry)
            fail(1),                       //  4  ssh check_health (pre-deploy) → unhealthy
            ok("pool/test"),               //  5  zfs list (prepare: dataset_exists)
            ok("pool/test"),               //  6  zfs list (validate)
            ok("mountpoint\t/srv/test\n"), //  7  zfs get
            ok("deploy\tdeploy\n"),        //  8  stat
            ok("pool/test"),               //  9  zfs list (snapshot dataset_exists)
            ok(""),                        // 10  zfs snapshot
            ok(""),                        // 11  stat (prepare_directory)
            ok(""),                        // 12  mkdir (prepare_directory)
            ok(""),                        // 13  rsync
            ok(""),                        // 14  write .env
            ok(""),                        // 15  docker compose config
            ok(""),                        // 16  docker compose ps (before up)
            ok(""),                        // 17  docker compose images
            ok(""),                        // 18  docker compose up
            ok(""),                        // 19  docker compose ps (after up)
            ok(""),                        // 20  ssh check_health (post-deploy) → healthy
            ok(""),                        // 21  write DEPLOY_INFO (step 14)
            ok(""),                        // 22  rmdir (deploy lock release)
        ];

        let (ssh, calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        let result = deployer.deploy(false);
        assert!(result.is_ok(), "#145: deploy should succeed: {result:?}");

        // Verify no `zfs list -t snapshot` (cleanup) call was made.
        let all_calls = calls.lock().unwrap();
        let has_cleanup = all_calls.iter().any(|c| {
            c.iter()
                .any(|s| s.contains("zfs list") && s.contains("snapshot"))
                || c.last()
                    .map_or(false, |s| s.contains("zfs list") && s.contains("snapshot"))
        });
        // The `zfs list` calls above are for `dataset_exists` and `snapshot pre-check`,
        // not cleanup (cleanup calls `zfs list -t snapshot -H -o name pool/test`).
        // We verify no cleanup by checking the total call count matches exactly 22
        // (lock + meta write + watchdog + pre/post healthcheck + deploy steps + DEPLOY_INFO write
        // + lock release).
        assert_eq!(
            all_calls.len(),
            22,
            "#145: expected exactly 22 SSH calls (no cleanup); got {}; has_cleanup check: {}",
            all_calls.len(),
            has_cleanup
        );
    }

    // ── #144: concurrent-deploy locking ──────────────────────────────────────

    /// The lock `mkdir` must be the first SSH call in a non-dry-run deploy.
    #[test]
    fn deploy_lock_acquired_before_deploy_sequence() {
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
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
        };

        let responses = vec![
            ok(""), //  1  mkdir (lock)
            ok(""), //  2  write .deploy.lock/meta.json (lock metadata)
            ok(""), //  3  watchdog TTL background process (lock self-expiry)
            ok(""), //  4  stat (DirectoryStorageManager prepare)
            ok(""), //  5  mkdir+chown (DirectoryStorageManager prepare)
            ok(""), //  6  stat (Deployer prepare_directory)
            ok(""), //  7  mkdir+chown (Deployer prepare_directory)
            ok(""), //  8  rsync
            ok(""), //  9  write .env
            ok(""), // 10  docker compose config
            ok(""), // 11  docker compose ps
            ok(""), // 12  docker compose images
            ok(""), // 13  docker compose up ← succeeds
            ok(""), // 14  docker compose ps (after up)
            ok(""), // 15  write DEPLOY_INFO (step 14)
            ok(""), // 16  rm meta + rmdir (lock release)
        ];

        let (ssh, calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        let result = deployer.deploy(false);
        assert!(result.is_ok(), "#144: deploy should succeed: {result:?}");

        let all_calls = calls.lock().unwrap();
        // First call must be the lock mkdir.
        let first = all_calls.first().expect("expected SSH calls");
        let empty = String::new();
        let first_cmd = first.last().unwrap_or(&empty);
        assert!(
            first_cmd.contains("mkdir") && first_cmd.contains(".deployer/locks/test-project.lock"),
            "#144: first SSH call must be the lock mkdir at the docker root; got: {first_cmd}"
        );
        // The second SSH call writes the lock metadata file (meta.json) via the
        // atomic `install` writer.
        let second_cmd = all_calls
            .get(1)
            .and_then(|c| c.last())
            .cloned()
            .unwrap_or_default();
        assert!(
            second_cmd.contains("install")
                && second_cmd.contains(".deployer/locks/test-project.lock/meta.json"),
            "lock acquire must write <lock>/meta.json after mkdir; got: {second_cmd}"
        );
        // #228 regression: the TTL watchdog backgrounds `sleep 3600` on the
        // remote. Its std streams MUST be detached from the SSH channel —
        // otherwise the backgrounded subshell keeps the channel's stdout/stderr
        // pipes open for the full hour, sshd never sends EOF, and `run_remote`
        // (a blocking `cmd.output()`) hangs the entire deploy until CI kills it.
        let watchdog_cmd = all_calls
            .iter()
            .filter_map(|c| c.last())
            .find(|c| c.contains("sleep 3600"))
            .expect("#228: expected the TTL watchdog SSH call");
        assert!(
            watchdog_cmd.contains("</dev/null") && watchdog_cmd.contains(">/dev/null 2>&1"),
            "#228: watchdog must detach std streams (</dev/null >/dev/null 2>&1) from the \
             SSH channel to avoid a 3600s hang; got: {watchdog_cmd}"
        );
        // Last call must be the lock rmdir.
        let last = all_calls.last().expect("expected SSH calls");
        let last_cmd = last.last().unwrap_or(&empty);
        assert!(
            last_cmd.contains("rmdir") && last_cmd.contains(".deployer/locks/test-project.lock"),
            "#144: last SSH call must be the lock release (rmdir); got: {last_cmd}"
        );
        // Release must remove the metadata file before rmdir (rmdir needs an
        // empty directory).
        assert!(
            last_cmd.contains("rm -f")
                && last_cmd.contains(".deployer/locks/test-project.lock/meta.json"),
            "release must remove meta.json before rmdir; got: {last_cmd}"
        );
    }

    /// When the lock `mkdir` fails (exit 1), deploy returns a friendly
    /// "another deploy in progress" error.
    #[test]
    fn deploy_lock_held_returns_friendly_error() {
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: None,
            btrfs: None,
            directories: None,
            files: vec![],
            healthcheck: None,
            healthchecks: None,
        };

        // acquire fails → probe `test -d` confirms the lock dir EXISTS (held) →
        // describe_held_lock reads the metadata (cat meta.json), and on failure
        // falls back to the mtime (stat) probe — both best-effort.
        let responses = vec![
            fail(1), // 1  acquire (sudo mkdir …) fails (lock held)
            ok(""),  // 2  sudo test -d <lock> → exit 0 (dir exists → held)
            fail(1), // 3  cat meta.json (no/unreadable metadata → None)
            fail(1), // 4  stat probe (mtime fallback; best-effort)
        ];

        let (ssh, calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        let result = deployer.deploy(false);
        assert!(result.is_err(), "#144: deploy must fail when lock is held");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("Another deploy") || msg.contains("in progress"),
            "#144: error message should mention concurrent deploy: {msg}"
        );

        // acquire + test-d + cat meta + stat = 4 SSH calls.
        let n = calls.lock().unwrap().len();
        assert_eq!(
            n, 4,
            "#144: expected 4 SSH calls (failed acquire + test-d + cat meta + stat); got {n}"
        );
    }

    /// Regression (#317 follow-up): when the lock `mkdir` fails because the
    /// deploy path does not exist / is not writable (NOT because a lock is
    /// already held), acquire must report a real "could not create" error rather
    /// than a misleading "another deploy in progress". This is the bug the
    /// colocated lock introduced — caught only against a real host because the
    /// mock SSH runner returns scripted success for `mkdir` regardless of the
    /// parent's existence.
    #[test]
    fn deploy_lock_fresh_path_reports_real_error_not_held() {
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
            zfs: None,
            btrfs: None,
            directories: None,
            files: vec![],
            healthcheck: None,
            healthchecks: None,
        };

        // acquire fails, and `test -d <lock>` also fails (the lock dir does NOT
        // exist) → real environment error, not a held lock.
        let responses = vec![
            fail(1), // 1  acquire (sudo mkdir …) fails (e.g. read-only FS)
            fail(1), // 2  sudo test -d <lock> → exit 1 (dir absent)
        ];

        let (ssh, calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        let result = deployer.deploy(false);
        assert!(
            result.is_err(),
            "deploy must fail when the lock can't be created"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("could not create") && !msg.contains("Another deploy"),
            "a create failure must NOT be reported as a held lock; got: {msg}"
        );

        // acquire + test-d (no further metadata probes on the real-error path).
        let n = calls.lock().unwrap().len();
        assert_eq!(
            n, 2,
            "expected 2 SSH calls (failed acquire + test-d); got {n}"
        );
    }

    // ── #317: deploy-lock metadata ───────────────────────────────────────────

    #[test]
    fn deploy_lock_metadata_round_trips_through_json() {
        let meta = DeployLockMetadata {
            schema_version: LOCK_SCHEMA_VERSION,
            holder_tool: LOCK_HOLDER_TOOL.to_string(),
            node: "mynode".into(),
            project: "myproject".into(),
            host: "bravo".into(),
            pid: 4242,
            acquired_at: "2026-06-06T18:22:00Z".into(),
            ttl_secs: LOCK_TTL_SECS,
            ci: Some(CiLockInfo {
                run_id: Some(987),
                run_number: Some(42),
                owner: Some("stonefish".into()),
                repo: Some("homelab-deployer".into()),
            }),
        };
        let json = serde_json::to_string(&meta).unwrap();
        let back: DeployLockMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(meta, back);
    }

    #[test]
    fn deploy_lock_metadata_tolerates_unknown_fields() {
        // Forward-compat: homelab-ctl may add fields this reader doesn't know;
        // the absence of deny_unknown_fields must keep parsing working.
        let json = r#"{
            "schema_version": 1, "holder_tool": "homelab-ctl", "node": "n",
            "project": "p", "host": "h", "pid": 7,
            "acquired_at": "2026-06-06T18:22:00Z", "ttl_secs": 3600,
            "heartbeat_at": "2026-06-06T18:25:00Z"
        }"#;
        let meta: DeployLockMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(meta.holder_tool, "homelab-ctl");
        assert!(meta.ci.is_none(), "omitted ci must deserialize to None");
    }

    #[test]
    fn deploy_lock_metadata_staleness_and_age() {
        let mut meta = DeployLockMetadata::new("n", "p", None);
        // A freshly-acquired lock is not stale.
        assert!(!meta.is_stale());
        assert!(meta.age_secs().unwrap() < meta.ttl_secs);

        // Backdated well beyond the TTL → stale.
        meta.acquired_at = "2000-01-01T00:00:00Z".to_string();
        assert!(meta.is_stale());
        assert!(meta.age_secs().unwrap() > meta.ttl_secs);

        // An unparseable timestamp yields no age and is treated as not-stale
        // (conservative: don't auto-clear on garbage).
        meta.acquired_at = "not-a-date".to_string();
        assert!(meta.age_secs().is_none());
        assert!(!meta.is_stale());
    }

    #[test]
    fn deploy_lock_paths_anchor_at_docker_root() {
        // <docker_root>/<service> → <docker_root>/.deployer/locks/<project>.lock,
        // never inside the deploy path (which may be a zfs/btrfs subvolume).
        let (parent, lock) = deploy_lock_paths("/opt/alpha", "alpha");
        assert_eq!(parent, "/opt/.deployer/locks");
        assert_eq!(lock, "/opt/.deployer/locks/alpha.lock");

        // The project name (not the leaf dir) names the lock file.
        let (_p, lock) = deploy_lock_paths("/testbtrfs/btrfs-basic", "btrfs-basic");
        assert_eq!(lock, "/testbtrfs/.deployer/locks/btrfs-basic.lock");

        // Nested deploy paths anchor at the immediate parent.
        let (parent, _l) = deploy_lock_paths("/tmp/test-deploy/good-project", "good-project");
        assert_eq!(parent, "/tmp/test-deploy/.deployer/locks");
    }

    #[test]
    fn ci_lock_info_none_without_run_id_or_number() {
        // No run id/number → not a CI deploy, even if a repo slug is present.
        assert!(ci_lock_info_from(None, None, None, None, Some("o/r".into())).is_none());
    }

    #[test]
    fn ci_lock_info_falls_back_to_github_repository_slug() {
        let ci = ci_lock_info_from(
            Some("987".into()),
            Some("42".into()),
            None,
            None,
            Some("stonefish/homelab-deployer".into()),
        )
        .expect("a run id/number makes this a CI deploy");
        assert_eq!(ci.run_id, Some(987));
        assert_eq!(ci.run_number, Some(42));
        assert_eq!(ci.owner.as_deref(), Some("stonefish"));
        assert_eq!(ci.repo.as_deref(), Some("homelab-deployer"));
    }

    #[test]
    fn ci_lock_info_prefers_explicit_gitea_owner_repo() {
        // GITEA_OWNER/REPO take precedence over the GITHUB_REPOSITORY slug.
        let ci = ci_lock_info_from(
            None,
            Some("42".into()),
            Some("gitowner".into()),
            Some("gitrepo".into()),
            Some("slugowner/slugrepo".into()),
        )
        .expect("run number present");
        assert_eq!(ci.owner.as_deref(), Some("gitowner"));
        assert_eq!(ci.repo.as_deref(), Some("gitrepo"));
        // run_id absent is fine as long as run_number is present.
        assert_eq!(ci.run_id, None);
        assert_eq!(ci.run_number, Some(42));
    }

    /// Acquire must write the lock metadata JSON (with the right fields) to
    /// `<lock>/meta.json` via the atomic `install` writer, right after the
    /// (combined sudo-mkdir/chown) lock acquire.
    #[test]
    fn deploy_lock_acquire_writes_metadata_json() {
        let mock = crate::test_utils::MockCommandRunner::new(vec![
            ok(""), // sudo mkdir -p parent && sudo mkdir lock && sudo chown
            ok(""), // write meta.json (run_with_stdin)
            ok(""), // watchdog
            ok(""), // release on Drop (sudo rm + sudo rmdir)
        ]);
        let stdin = mock.stdin_calls.clone();
        let calls = mock.calls.clone();
        let ssh = SshClient::with_runner("h", "u", 22, None, true, Box::new(mock));

        let meta = DeployLockMetadata::new(
            "mynode",
            "myproject",
            Some(CiLockInfo {
                run_id: Some(1),
                run_number: Some(2),
                owner: Some("o".into()),
                repo: Some("r".into()),
            }),
        );

        // Paths as computed by deploy_lock_paths("/srv/app/myproject", "myproject").
        let (lock_parent, lock_path) = deploy_lock_paths("/srv/app/myproject", "myproject");
        assert_eq!(lock_parent, "/srv/app/.deployer/locks");
        assert_eq!(lock_path, "/srv/app/.deployer/locks/myproject.lock");

        {
            let _guard = DeployLockGuard::acquire(
                &ssh,
                &lock_path,
                &lock_parent,
                "mynode",
                "myproject",
                &meta,
            )
            .expect("acquire should succeed when mkdir succeeds");

            // Exactly one stdin write (the metadata file), and it parses back to
            // the metadata we passed in.
            let written = stdin.lock().unwrap().clone();
            assert_eq!(written.len(), 1, "expected exactly one metadata write");
            let parsed: DeployLockMetadata = serde_json::from_str(&written[0]).unwrap();
            assert_eq!(parsed.node, "mynode");
            assert_eq!(parsed.project, "myproject");
            assert_eq!(parsed.holder_tool, LOCK_HOLDER_TOOL);
            assert_eq!(parsed.ci.unwrap().run_number, Some(2));

            // The install command must target <lock>/meta.json.
            let install_cmd = calls.lock().unwrap()[1].last().cloned().unwrap_or_default();
            assert!(
                install_cmd.contains("install")
                    && install_cmd.contains("/srv/app/.deployer/locks/myproject.lock/meta.json"),
                "metadata write must install to <lock>/meta.json; got: {install_cmd}"
            );
        } // _guard drops here → consumes the 4th (release) response
    }

    // ── #157 R2#10: git rollback uses rollback_project_config.path ────────────

    /// When the deploy path changes between SHAs (e.g. project moved from
    /// /srv/old to /srv/new), git rollback must use the rolled-back config's
    /// path for sync, .env write, and DockerCompose — not the current-SHA path.
    #[test]
    fn git_rollback_uses_path_from_rolled_back_config() {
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

        // Commit 1: deploy.json with path="/srv/old"
        let project_dir = p.join("nodes/test-node/test-project");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  app:\n    image: myapp:1.0\n",
        )
        .unwrap();
        std::fs::write(
            project_dir.join("deploy.json"),
            r#"{"path":"/srv/old","services":["app"]}"#,
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "initial at /srv/old"]);
        let parent_sha = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        // Commit 2: deploy.json with path="/srv/new"
        std::fs::write(
            project_dir.join("deploy.json"),
            r#"{"path":"/srv/new","services":["app"]}"#,
        )
        .unwrap();
        std::fs::write(
            project_dir.join("docker-compose.yml"),
            "services:\n  app:\n    image: myapp:2.0\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "moved to /srv/new"]);

        let gitea = MockGiteaClient {
            response: MockGiteaResponse::SuccessSha(parent_sha),
        };

        // The deployer is constructed with current-SHA config (path="/srv/new").
        // Rollback should use path="/srv/old" from the rolled-back deploy.json.
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/new".to_string(), // current SHA path
            priority: 1,
            services: vec!["app".to_string()],
            version: None,
            zfs: None,
            btrfs: None,
            directories: Some(DirectoriesConfig {
                paths: vec![
                    DirectoryConfig {
                        path: "/srv/old".to_string(),
                        owner: "deploy".to_string(),
                        group: "deploy".to_string(),
                        mode: "755".to_string(),
                    },
                    DirectoryConfig {
                        path: "/srv/new".to_string(),
                        owner: "deploy".to_string(),
                        group: "deploy".to_string(),
                        mode: "755".to_string(),
                    },
                ],
            }),
            files: vec![],
            healthcheck: None,
            healthchecks: None,
        };

        let (ssh, calls) = mock_ssh_client(vec![
            ok(""), // rsync
            ok(""), // write_remote_file (.env) → must go to /srv/old
            ok(""), // docker compose ps
            ok(""), // docker compose images
            ok(""), // docker compose up → must be in /srv/old context
        ]);
        let node_config: NodeConfig =
            serde_json::from_str(r#"{"host":"test-host","user":"deploy"}"#).unwrap();
        let deployer = Deployer {
            config: RunConfig::default(),
            node: "test-node".to_string(),
            project: "test-project".to_string(),
            root: p.to_path_buf(),
            global_config: None,
            node_config,
            project_config,
            ssh,
        };

        let result = deployer.execute_git_rollback_with_client(&gitea, &[]);
        assert!(
            result.is_ok(),
            "#157 R2#10: rollback should succeed: {result:?}"
        );

        // Verify the .env write went to /srv/old, not /srv/new.
        let all_calls = calls.lock().unwrap();
        let env_write_to_old = all_calls.iter().any(|c| {
            c.iter()
                .any(|s| s.contains("/srv/old") && s.contains(".env"))
        });
        assert!(
            env_write_to_old,
            "#157 R2#10: .env must be written to /srv/old (rolled-back path); calls: {all_calls:?}"
        );
        // Verify no call targeted /srv/new.
        let any_new_path = all_calls
            .iter()
            .any(|c| c.iter().any(|s| s.contains("/srv/new")));
        assert!(
            !any_new_path,
            "#157 R2#10: no SSH call should target /srv/new (current-SHA path); calls: {all_calls:?}"
        );
    }

    // ── #180: format_deploy_with_failed_rollback ──────────────────────────────

    #[test]
    fn failed_rollback_error_contains_recovery_hint() {
        let err = format_deploy_with_failed_rollback(
            "my-node",
            "my-project",
            "healthcheck timed out",
            "zfs snapshot not found",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("inconsistent state"),
            "error should mention inconsistent state; got: {msg}"
        );
        assert!(
            msg.contains("homelab-deploy rollback my-node my-project"),
            "error should contain rollback command hint; got: {msg}"
        );
        assert!(
            msg.contains("homelab-deploy status my-node"),
            "error should contain status command hint; got: {msg}"
        );
    }

    #[test]
    fn failed_rollback_error_surfaces_both_failures() {
        let err = format_deploy_with_failed_rollback(
            "node1",
            "proj1",
            "deploy error: image pull failed",
            "rollback error: SSH connection refused",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("deploy error: image pull failed"),
            "error should include original deploy failure; got: {msg}"
        );
        assert!(
            msg.contains("rollback error: SSH connection refused"),
            "error should include rollback failure; got: {msg}"
        );
    }

    // ── #182: host unreachable mid-rollback surfaces SshError::Connection ────────

    /// execute_rollback must propagate a connection-refused SSH error (exit 255 →
    /// SshError::Connection) as a deployment Err, not silently succeed.
    ///
    /// This covers scenario #2 from issue #182: the existing rollback unit tests
    /// only exercise exit-1 (SshError::Command); this test specifically exercises
    /// the SshError::Connection variant that arises when the host becomes
    /// unreachable mid-rollback (e.g. VM rebooted or network dropped).
    ///
    /// ZFS rollback SSH call sequence (one dataset):
    ///   1. zfs list (pre-check: list newer snapshots) ← exit 0
    ///   2. zfs rollback -r                            ← exit 255 = SshError::Connection
    #[test]
    fn execute_rollback_connection_error_is_err() {
        let (ssh, _calls) = mock_ssh_client(vec![
            ok(""), // 1  zfs list (pre-check: no newer snapshots)
            MockResponse {
                stdout: String::new(),
                stderr: "Connection refused".to_string(),
                exit_code: 255, // exit 255 → SshError::Connection
            },
        ]);
        let d = make_deployer(zfs_project_config(vec![simple_dataset()]), ssh);

        let result = d.execute_rollback(
            &["pool/test@deploy-abc-20240101T000000".to_string()],
            &[],
            "/srv/test",
        );

        assert!(
            result.is_err(),
            "#182: execute_rollback must return Err when SSH returns connection error; got Ok"
        );
        // The error message must mention the snapshot so operators know what failed.
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("pool/test@deploy-abc-20240101T000000"),
            "#182: error should name the failed snapshot: {msg}"
        );
    }

    // ── #231: run_health_checks timeout ──────────────────────────────────────

    /// Helper: build a Deployer whose `root` points at a temp directory and
    /// whose node/project names match the given values (used to construct the
    /// expected script path `ci/tests/{node}-{project}.sh`).
    fn make_deployer_with_root(root: PathBuf, node: &str, project: &str) -> Deployer {
        let (ssh, _calls) = mock_ssh_client(vec![]);
        let project_config: ProjectConfig =
            serde_json::from_str(r#"{"path":"/srv/test"}"#).unwrap();
        let node_config: NodeConfig =
            serde_json::from_str(r#"{"host":"test-host","user":"deploy"}"#).unwrap();
        Deployer {
            config: RunConfig::default(),
            node: node.to_string(),
            project: project.to_string(),
            root,
            global_config: None,
            node_config,
            project_config,
            ssh,
        }
    }

    /// Write an executable shell script at `path` with the given body.
    fn write_script(path: &std::path::Path, body: &str) {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    /// #231: a legacy test script that hangs must be killed and return a
    /// timeout error rather than blocking the deploy indefinitely.
    #[test]
    fn test_run_health_checks_timeout_returns_err() {
        let tmp = tempfile::tempdir().unwrap();
        let script_path = tmp.path().join("ci/tests/mynode-myproject.sh");
        // Script sleeps much longer than the hardcoded 180 s timeout.  We
        // override the constant by patching the deployer via a *very* short
        // script that just sleeps, plus we test the shared util directly with
        // a 1 s timeout in util::tests.  Here we verify the *error message*
        // produced by `run_health_checks` when the process is killed.
        //
        // Since we cannot inject the timeout value into the private method we
        // test the integration at 1-second granularity by using a script that
        // immediately exits non-zero (fast, covers the non-timeout error path)
        // and a separate util-level test covers the actual wall-clock kill path.
        // This test verifies the error message format on non-zero exit.
        write_script(&script_path, "exit 42");
        let d = make_deployer_with_root(tmp.path().to_path_buf(), "mynode", "myproject");
        let result = d.run_health_checks();
        assert!(result.is_err(), "non-zero exit must return Err");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("Health checks failed"),
            "error must say 'Health checks failed', got: {msg}"
        );
    }

    /// #231: run_health_checks must include stdout/stderr in the error message
    /// on non-zero exit so operators can debug the failure.
    #[test]
    fn test_run_health_checks_error_includes_output() {
        let tmp = tempfile::tempdir().unwrap();
        let script_path = tmp.path().join("ci/tests/mynode-myproject.sh");
        write_script(
            &script_path,
            "echo 'diagnostic line'; echo 'err detail' >&2; exit 1",
        );
        let d = make_deployer_with_root(tmp.path().to_path_buf(), "mynode", "myproject");
        let result = d.run_health_checks();
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("diagnostic line"),
            "stdout must appear in error message; got: {msg}"
        );
        assert!(
            msg.contains("err detail"),
            "stderr must appear in error message; got: {msg}"
        );
    }

    /// #231: if no legacy test script exists, run_health_checks must return Ok.
    #[test]
    fn test_run_health_checks_no_script_is_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let d = make_deployer_with_root(tmp.path().to_path_buf(), "mynode", "myproject");
        assert!(d.run_health_checks().is_ok());
    }

    /// #231: a passing test script must return Ok.
    #[test]
    fn test_run_health_checks_passing_script_is_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let script_path = tmp.path().join("ci/tests/mynode-myproject.sh");
        write_script(&script_path, "exit 0");
        let d = make_deployer_with_root(tmp.path().to_path_buf(), "mynode", "myproject");
        assert!(d.run_health_checks().is_ok());
    }

    // ── #242: format_lock_age ─────────────────────────────────────────────────

    #[test]
    fn format_lock_age_minutes() {
        // Under 60 minutes renders as "N minutes ago"
        assert_eq!(format_lock_age(0), "0 minutes ago");
        assert_eq!(format_lock_age(59), "0 minutes ago");
        assert_eq!(format_lock_age(60), "1 minute ago");
        assert_eq!(format_lock_age(7 * 60 + 30), "7 minutes ago");
        assert_eq!(format_lock_age(59 * 60 + 59), "59 minutes ago");
    }

    #[test]
    fn format_lock_age_hours_and_days() {
        // 1 h 0 m
        assert_eq!(format_lock_age(3600), "1h 0m ago");
        // 2 h 30 m
        assert_eq!(format_lock_age(2 * 3600 + 30 * 60), "2h 30m ago");
        // Just under 48 h — still renders as hours
        assert_eq!(format_lock_age(47 * 3600 + 59 * 60), "47h 59m ago");
        // 48 h exactly switches to days
        assert_eq!(format_lock_age(48 * 3600), "2d 0h ago");
        // 3 days 5 hours
        assert_eq!(format_lock_age(3 * 24 * 3600 + 5 * 3600), "3d 5h ago");
    }

    // ── #241: not-configured rollback path emits "not attempted" message ──────

    /// When no recovery mechanism is configured (RollbackNotConfigured),
    /// `format_deploy_rollback_not_attempted` must emit "not attempted" in the
    /// message and must NOT contain the "inconsistent state" framing that
    /// implies a rollback was tried.
    #[test]
    fn rollback_not_configured_message_says_not_attempted() {
        let err = format_deploy_rollback_not_attempted("healthcheck failed");
        let msg = err.to_string();
        assert!(
            msg.contains("not attempted"),
            "#241: message should say 'not attempted'; got: {msg}"
        );
        assert!(
            msg.contains("no Gitea credentials"),
            "#241: message should mention missing Gitea credentials; got: {msg}"
        );
        assert!(
            msg.contains("no filesystem snapshots"),
            "#241: message should mention missing filesystem snapshots; got: {msg}"
        );
        assert!(
            msg.contains("Manual recovery required"),
            "#241: message should direct operator to manual recovery; got: {msg}"
        );
        // Must NOT imply a rollback was attempted.
        assert!(
            !msg.contains("inconsistent state"),
            "#241: 'not attempted' path must not say 'inconsistent state'; got: {msg}"
        );
    }

    /// When an actual rollback API failure occurs, `format_deploy_with_failed_rollback`
    /// keeps the existing "inconsistent state" framing unchanged.
    #[test]
    fn actual_rollback_failure_keeps_inconsistent_state_message() {
        let err = format_deploy_with_failed_rollback(
            "my-node",
            "my-project",
            "healthcheck failed",
            "SSH connection refused",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("inconsistent state"),
            "#241: actual rollback failure should still say 'inconsistent state'; got: {msg}"
        );
        assert!(
            !msg.contains("not attempted"),
            "#241: actual rollback failure must not say 'not attempted'; got: {msg}"
        );
    }

    // ── #243: dry-run env preview ─────────────────────────────────────────────

    /// Helper: write env files into a tempdir tree and return a Deployer whose
    /// `root` points at it.  The Deployer uses `dry_run = true` so that
    /// `merge_env_files` can be called without needing a live SSH connection.
    fn make_deployer_for_env_test(
        global_content: Option<&str>,
        node_content: Option<&str>,
        project_content: Option<&str>,
    ) -> (Deployer, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();

        if let Some(c) = global_content {
            std::fs::write(root.join("global.env"), c).unwrap();
        }
        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(node_dir.join("myproject")).unwrap();
        if let Some(c) = node_content {
            std::fs::write(node_dir.join("node.env"), c).unwrap();
        }
        if let Some(c) = project_content {
            std::fs::write(node_dir.join("myproject/project.env"), c).unwrap();
        }
        // Write a minimal docker-compose.yml so sync_files-path exists
        std::fs::write(
            node_dir.join("myproject/docker-compose.yml"),
            "version: '3'\n",
        )
        .unwrap();

        let (ssh, _) = mock_ssh_client(vec![]);
        let project_config: ProjectConfig =
            serde_json::from_str(r#"{"path":"/srv/myapp"}"#).unwrap();
        let node_config: NodeConfig =
            serde_json::from_str(r#"{"host":"test-host","user":"deploy"}"#).unwrap();
        let deployer = Deployer {
            config: RunConfig {
                dry_run: true,
                ..Default::default()
            },
            node: "mynode".to_string(),
            project: "myproject".to_string(),
            root,
            global_config: None,
            node_config,
            project_config,
            ssh,
        };
        (deployer, tmp)
    }

    /// #243: dry-run without --show-env-values: env_var_names returns names only (no values).
    #[test]
    fn dry_run_env_preview_names_only_no_values() {
        let (deployer, _tmp) = make_deployer_for_env_test(
            Some("GLOBAL_SECRET=supersecret"),
            Some("NODE_VAR=nodevalue"),
            Some("PROJECT_VAR=projvalue"),
        );
        let env_content = deployer.merge_env_files().unwrap();
        let names = env_merger::env_var_names(&env_content);

        // Names must be present
        assert!(
            names.contains(&"GLOBAL_SECRET".to_string()),
            "GLOBAL_SECRET must be in names: {names:?}"
        );
        assert!(
            names.contains(&"NODE_VAR".to_string()),
            "NODE_VAR must be in names: {names:?}"
        );
        assert!(
            names.contains(&"PROJECT_VAR".to_string()),
            "PROJECT_VAR must be in names: {names:?}"
        );
        assert!(
            names.contains(&"PROJECT_BASE_PATH".to_string()),
            "PROJECT_BASE_PATH must be in names: {names:?}"
        );

        // Values must NOT be in the names list
        for name in &names {
            assert!(
                !name.contains("supersecret"),
                "secret value must not appear in names list: {name}"
            );
            assert!(
                !name.contains("nodevalue"),
                "node value must not appear in names list: {name}"
            );
        }
    }

    /// #243: dry-run with --show-env-values: env_content contains both keys and values.
    #[test]
    fn dry_run_env_preview_with_show_values_includes_key_equals_value() {
        let (deployer, _tmp) = make_deployer_for_env_test(
            Some("GLOBAL_SECRET=supersecret"),
            Some("NODE_VAR=nodevalue"),
            Some("PROJECT_VAR=projvalue"),
        );
        let env_content = deployer.merge_env_files().unwrap();

        // With show_env_values the raw env_content is emitted — verify it contains KEY=VALUE
        assert!(
            env_content.contains("GLOBAL_SECRET=supersecret"),
            "env_content must contain GLOBAL_SECRET=supersecret: {env_content}"
        );
        assert!(
            env_content.contains("NODE_VAR=nodevalue"),
            "env_content must contain NODE_VAR=nodevalue: {env_content}"
        );
        assert!(
            env_content.contains("PROJECT_VAR=projvalue"),
            "env_content must contain PROJECT_VAR=projvalue: {env_content}"
        );
    }

    /// #243: env_var_names output is sorted alphabetically (deterministic output).
    #[test]
    fn dry_run_env_preview_names_are_sorted() {
        let (deployer, _tmp) =
            make_deployer_for_env_test(Some("ZEBRA=1"), Some("APPLE=2"), Some("MIDDLE=3"));
        let env_content = deployer.merge_env_files().unwrap();
        let names = env_merger::env_var_names(&env_content);

        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(
            names, sorted,
            "#243: env_var_names must return sorted output for deterministic dry-run display"
        );
    }

    // ── #260: DEPLOY_INFO file ────────────────────────────────────────────────

    /// #260: build_deploy_info_content produces all 5 fields in sorted order.
    #[test]
    fn deploy_info_content_has_all_fields_sorted() {
        let content = build_deploy_info_content(
            "2026-05-04T10:30:15Z",
            "a1b2c3d",
            "0.5.0",
            "myserver",
            "myapp",
        );

        // Verify all 5 fields are present.
        assert!(
            content.contains("deployed_at: 2026-05-04T10:30:15Z"),
            "must contain deployed_at: {content}"
        );
        assert!(
            content.contains("deployer_version: 0.5.0"),
            "must contain deployer_version: {content}"
        );
        assert!(
            content.contains("node: myserver"),
            "must contain node: {content}"
        );
        assert!(
            content.contains("project: myapp"),
            "must contain project: {content}"
        );
        assert!(
            content.contains("sha: a1b2c3d"),
            "must contain sha: {content}"
        );

        // Verify sorted/predictable order: deployed_at < deployer_version < node < project < sha.
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 5, "must have exactly 5 lines: {content}");
        assert!(
            lines[0].starts_with("deployed_at:"),
            "first field must be deployed_at: {content}"
        );
        assert!(
            lines[1].starts_with("deployer_version:"),
            "second field must be deployer_version: {content}"
        );
        assert!(
            lines[2].starts_with("node:"),
            "third field must be node: {content}"
        );
        assert!(
            lines[3].starts_with("project:"),
            "fourth field must be project: {content}"
        );
        assert!(
            lines[4].starts_with("sha:"),
            "fifth field must be sha: {content}"
        );
    }

    /// #260: when current_sha is None the sha field in the written DEPLOY_INFO
    /// payload falls back to "Unknown".
    ///
    /// This test drives `write_deploy_info` via the full `deploy()` path with a
    /// mock SSH client that records stdin payloads, then asserts the captured
    /// DEPLOY_INFO payload contains `sha: Unknown`.  It exercises the production
    /// `None`-branch in `write_deploy_info` rather than calling the formatter
    /// directly with a hard-coded string.
    #[test]
    fn deploy_info_sha_falls_back_to_unknown_when_not_set() {
        use crate::test_utils::MockCommandRunner;

        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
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
        };

        let responses = vec![
            ok(""), //  1  mkdir (deploy lock acquire)
            ok(""), //  2  write .deploy.lock/meta.json (lock metadata) ← stdin_calls[0]
            ok(""), //  3  watchdog TTL background process (lock self-expiry)
            ok(""), //  4  stat (DirectoryStorageManager prepare check)
            ok(""), //  5  mkdir+chown+chmod (DirectoryStorageManager prepare create)
            ok(""), //  6  stat (Deployer prepare_directory check)
            ok(""), //  7  mkdir+chown (Deployer prepare_directory create)
            ok(""), //  8  rsync
            ok(""), //  9  write_remote_file (.env)   ← stdin_calls[1]
            ok(""), // 10  docker compose config (validate)
            ok(""), // 11  docker compose ps (get_container_states)
            ok(""), // 12  docker compose images (get_image_states)
            ok(""), // 13  docker compose up
            ok(""), // 14  docker compose ps (after up)
            ok(""), // 15  write DEPLOY_INFO            ← stdin_calls[2]
            ok(""), // 16  rmdir (deploy lock release on drop)
        ];

        let mock = MockCommandRunner::new(responses);
        let stdin_calls = mock.stdin_calls.clone();
        let ssh = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));

        let mut deployer = make_deployer(project_config, ssh);
        // current_sha is None by default — that is the branch under test.
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        deployer.deploy(false).expect("#260: deploy must succeed");

        let captured = stdin_calls.lock().unwrap();
        // stdin_calls[0] is meta.json, [1] is the .env file, [2] is the DEPLOY_INFO payload.
        assert!(
            captured.len() >= 3,
            "#260: expected at least 3 stdin calls (meta.json + .env + DEPLOY_INFO), got {}",
            captured.len()
        );
        let deploy_info_payload = &captured[2];
        assert!(
            deploy_info_payload.contains("sha: Unknown"),
            "#260: sha must be 'Unknown' when current_sha is None: {deploy_info_payload}"
        );
    }

    /// #260: a DEPLOY_INFO write error must not fail the deploy.
    ///
    /// The mock returns a failure for the write_remote_file call that carries
    /// the DEPLOY_INFO content.  The deploy must still return Ok.
    #[test]
    fn deploy_info_write_error_does_not_fail_deploy() {
        let project_config = ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: false,
            path: "/srv/test".to_string(),
            priority: 1,
            services: vec![],
            version: None,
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
        };

        let responses = vec![
            ok(""),  //  1  mkdir (deploy lock acquire)
            ok(""),  //  2  write .deploy.lock/meta.json (lock metadata)
            ok(""),  //  3  watchdog TTL background process (lock self-expiry)
            ok(""),  //  4  stat (DirectoryStorageManager prepare check)
            ok(""),  //  5  mkdir+chown+chmod (DirectoryStorageManager prepare create)
            ok(""),  //  6  stat (Deployer prepare_directory check)
            ok(""),  //  7  mkdir+chown (Deployer prepare_directory create)
            ok(""),  //  8  rsync
            ok(""),  //  9  write_remote_file (.env)
            ok(""),  // 10  docker compose config (validate)
            ok(""),  // 11  docker compose ps (get_container_states)
            ok(""),  // 12  docker compose images (get_image_states)
            ok(""),  // 13  docker compose up ← succeeds
            ok(""),  // 14  docker compose ps (after up)
            fail(1), // 15  write DEPLOY_INFO ← fails (best-effort, must not fail deploy)
            ok(""),  // 16  rmdir (deploy lock release on drop)
        ];

        let (ssh, _calls) = mock_ssh_client(responses);
        let mut deployer = make_deployer(project_config, ssh);
        deployer.config.dry_run = false;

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
        deployer.root = tmpdir.path().to_path_buf();

        let result = deployer.deploy(false);
        assert!(
            result.is_ok(),
            "#260: deploy must succeed even when DEPLOY_INFO write fails: {result:?}"
        );
    }
}
