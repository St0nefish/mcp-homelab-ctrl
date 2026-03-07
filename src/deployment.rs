use std::collections::HashMap;
use std::process::Command;

use crate::config::{GlobalConfig, NodeConfig, ProjectConfig, SnapshotRetentionConfig};
use crate::docker::{self, DeployResult, DockerComposeClient, ImageDigest};
use crate::env_merger;
use crate::error::{ConfigError, DeployerError};
use crate::healthcheck::{self, HealthcheckResult};
use crate::output;
use crate::run_config::RunConfig;
use crate::ssh::SshClient;
use crate::storage::{self, StorageManager};
use crate::validation;

pub type ContainerActions = HashMap<String, String>;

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

        // Step 1: Validate locally
        let compose_file = self.root.join(format!(
            "nodes/{}/{}/docker-compose.yml",
            self.node, self.project
        ));
        validation::validate_compose(&compose_file)?;

        // Step 2: Pre-deploy healthcheck
        if self.project_config.healthcheck.is_some() && !self.config.dry_run {
            let result = self.run_configured_healthcheck()?;
            if let Some(ref r) = result {
                baseline_healthy = Some(r.healthy);
                if r.healthy {
                    output::log_info("Pre-deploy healthcheck: healthy (rollback enabled)");
                } else {
                    output::log_info("Pre-deploy healthcheck: unhealthy (rollback disabled)");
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
                    sm.snapshot(&snapshot_config.prefix, &self.config.snapshot_build_id())?;
            }
        }

        // Step 5: Capture image digests
        if self.project_config.healthcheck.is_some()
            && baseline_healthy == Some(true)
            && !self.config.dry_run
        {
            let docker_client = DockerComposeClient::new(&self.ssh, deploy_path);
            pre_deploy_digests = docker_client.get_image_digests(&self.project_config.services)?;
            if !pre_deploy_digests.is_empty() {
                output::log_info(&format!(
                    "Captured {} image digest(s) for rollback",
                    pre_deploy_digests.len()
                ));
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
        let env_content = self.merge_env_files();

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
        let result = self.deploy_fast(pull)?;
        let container_actions = result.container_actions.clone();

        if !aggregate_summary {
            docker::print_deployment_summary(&result);
        }

        // Step 11: Post-deploy healthcheck + rollback
        if self.project_config.healthcheck.is_some()
            && baseline_healthy == Some(true)
            && !self.config.dry_run
        {
            let post_result = self.run_configured_healthcheck()?;
            if let Some(ref r) = post_result {
                if !r.healthy {
                    output::log_warn("Post-deploy healthcheck FAILED - initiating rollback");

                    if !pre_deploy_snapshots.is_empty() {
                        self.execute_rollback(
                            &pre_deploy_snapshots,
                            &pre_deploy_digests,
                            deploy_path,
                        );
                    } else {
                        self.execute_git_rollback(&pre_deploy_digests, deploy_path);
                    }

                    return Err(DeployerError::Deployment(format!(
                        "Deployment rolled back: was healthy, now unhealthy\nReason: {}",
                        r.message
                    )));
                } else {
                    output::log_info(&format!(
                        "Post-deploy healthcheck: healthy ({:.1}s)",
                        r.duration_seconds
                    ));
                }
            }
        }

        // Step 12: Legacy health checks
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
        } else {
            self.run_health_checks()?;
        }

        // Step 13: Cleanup old snapshots
        if let Some(ref sm) = storage {
            if sm.supports_snapshots() && !self.config.dry_run {
                let snapshot_config = self.get_effective_snapshot_config();
                let deleted = sm.cleanup(&snapshot_config.prefix, snapshot_config.keep)?;
                if deleted > 0 {
                    output::log_info(&format!("Cleaned up {deleted} old snapshot(s)"));
                }
            }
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

    fn merge_env_files(&self) -> String {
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
        );

        output::log_info("Environment variables merged");
        merged
    }

    fn sync_files(&self) -> Result<(), DeployerError> {
        let source = self
            .root
            .join(format!("nodes/{}/{}", self.node, self.project));
        let destination = std::path::PathBuf::from(&self.project_config.path);
        let exclude = vec!["project.env", "deploy.json"];

        let (owner, group) = self.project_config.get_default_ownership()?;

        self.ssh.rsync(
            &source,
            &destination,
            &exclude,
            "755",
            "644",
            Some(owner),
            Some(group),
        )?;

        if !self.project_config.files.is_empty() {
            let file_configs: Vec<crate::ssh::FilePermConfig> = self
                .project_config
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
            self.ssh
                .apply_file_permissions(&self.project_config.path, &file_configs)?;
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

        let result = Command::new(test_script.to_string_lossy().as_ref())
            .arg(self.ssh.target())
            .output()
            .map_err(|e| DeployerError::Deployment(format!("Failed to run health checks: {e}")))?;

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

    fn run_configured_healthcheck(&self) -> Result<Option<HealthcheckResult>, DeployerError> {
        let hc_config = match &self.project_config.healthcheck {
            Some(c) => c,
            None => return Ok(None),
        };

        let runner = healthcheck::create_healthcheck(
            hc_config,
            &self.ssh,
            &self.project_config.path,
            &self.project_config.services,
        );
        let result = runner.check()?;
        Ok(Some(result))
    }

    fn execute_rollback(&self, snapshots: &[String], digests: &[ImageDigest], deploy_path: &str) {
        output::log_step("Executing rollback...");

        if let Some(sm) = self.get_storage() {
            for snapshot in snapshots {
                if let Err(e) = sm.rollback(snapshot) {
                    output::log_warn(&format!("Failed to rollback snapshot {snapshot}: {e}"));
                }
            }
        }

        if !digests.is_empty() {
            let docker = DockerComposeClient::new(&self.ssh, deploy_path);
            if let Err(e) = docker.deploy_with_digests(digests, &self.project_config.services) {
                output::log_warn(&format!("Failed to redeploy previous images: {e}"));
            }
        }

        output::log_info("Rollback complete");
    }

    fn execute_git_rollback(&self, digests: &[ImageDigest], deploy_path: &str) {
        use crate::git;
        use crate::gitea::{GiteaClient, GiteaConfig};

        output::log_step("Executing git-based rollback...");

        let gitea_config = match GiteaConfig::from_env() {
            Ok(c) => c,
            Err(e) => {
                output::log_warn(&format!(
                    "Git-based rollback requires Gitea integration: {e}"
                ));
                return;
            }
        };
        let gitea = GiteaClient::new(gitea_config);

        let context = format!("deploy/{}/{}", self.node, self.project);
        let current_sha = match git::get_current_sha(Some(&self.root)) {
            Ok(sha) => sha,
            Err(_) => {
                output::log_warn("Failed to get current SHA for rollback");
                return;
            }
        };

        let rollback_sha = match gitea.find_last_successful_sha(&context, &current_sha, 50, None) {
            Ok(Some(sha)) => sha,
            Ok(None) => {
                output::log_warn(&format!(
                    "Cannot rollback: no previous successful deployment found for {context}"
                ));
                return;
            }
            Err(e) => {
                output::log_warn(&format!("Failed to find rollback SHA: {e}"));
                return;
            }
        };

        output::log_info(&format!(
            "Rolling back to commit {}",
            &rollback_sha[..8.min(rollback_sha.len())]
        ));

        let project_path = format!("nodes/{}/{}", self.node, self.project);
        if let Err(e) = git::checkout_path(&rollback_sha, &project_path, Some(&self.root)) {
            output::log_warn(&format!("Failed to checkout rollback files: {e}"));
            return;
        }

        output::log_info(&format!(
            "Restored project files from {}",
            &rollback_sha[..8.min(rollback_sha.len())]
        ));

        // Re-sync and redeploy
        let _ = self.sync_files();
        let env_content = self.merge_env_files();
        let env_file_path = format!("{deploy_path}/.env");
        let _ = self
            .ssh
            .write_remote_file(&env_content, &env_file_path, 0o600);

        if !digests.is_empty() {
            let docker = DockerComposeClient::new(&self.ssh, deploy_path);
            if let Err(e) = docker.deploy_with_digests(digests, &self.project_config.services) {
                output::log_warn(&format!("Failed to redeploy previous images: {e}"));
            }
        } else {
            let docker = DockerComposeClient::new(&self.ssh, deploy_path);
            let _ = docker.up(&self.project_config.services);
        }

        // Restore working tree
        if let Err(e) = git::checkout_path(&current_sha, &project_path, Some(&self.root)) {
            output::log_warn(&format!("Failed to restore working tree: {e}"));
        }

        output::log_info("Git-based rollback complete");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
