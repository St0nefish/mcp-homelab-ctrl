use std::collections::HashMap;
use std::path::PathBuf;

use crate::config::{NodeConfig, ProjectConfig};
use crate::deployment::{ContainerActions, Deployer};
use crate::error::{ConfigError, DeployerError};
use crate::git;
use crate::gitea::{CommitStatus, StatusState};
use crate::healthcheck;
use crate::output;
use crate::run_config::RunConfig;
use crate::ssh::SshClient;

struct ProjectInfo {
    name: String,
    priority: i32,
    enabled: bool,
}

pub struct NodeDeployer {
    config: RunConfig,
    node: String,
    root: PathBuf,
}

impl NodeDeployer {
    pub fn new(config: RunConfig) -> Result<Self, DeployerError> {
        let node = config.node.as_ref().ok_or_else(|| {
            ConfigError::Validation("RunConfig.node is required for NodeDeployer".into())
        })?;

        Ok(Self {
            node: node.clone(),
            root: config.root_dir(),
            config,
        })
    }

    pub fn deploy_all(&self) -> Result<(), DeployerError> {
        // Check if node is enabled
        let node_config_path = self.root.join(format!("nodes/{}/deploy.json", self.node));
        if node_config_path.exists() {
            let node_config = NodeConfig::from_file(&node_config_path)?;
            if !node_config.enabled {
                output::log_info(&format!(
                    "Node {} is disabled, skipping deployment",
                    self.node
                ));
                return Ok(());
            }
        }

        output::log_info(&format!("Deploying all enabled projects on {}", self.node));

        let projects = self.discover_projects()?;
        if projects.is_empty() {
            output::log_warn(&format!("No projects found for {}", self.node));
            return Ok(());
        }

        let projects_by_priority = group_by_priority(&projects);

        let total_count = projects.len();
        let enabled_count = projects.iter().filter(|p| p.enabled).count();
        let skipped_count = total_count - enabled_count;

        output::log_info(&format!(
            "Found {total_count} project(s): {enabled_count} enabled, {skipped_count} disabled"
        ));

        // Get previous statuses
        let gitea = self.config.make_gitea_client();
        let mut prev_statuses: HashMap<String, CommitStatus> = HashMap::new();
        if let Some(ref client) = gitea {
            if let Some(ref prev_sha) = self.config.previous_sha {
                match client.get_statuses(prev_sha) {
                    Ok(statuses) => {
                        output::log_info(&format!(
                            "State tracking enabled: {} previous status(es)",
                            statuses.len()
                        ));
                        prev_statuses = statuses;
                    }
                    Err(e) => {
                        output::log_warn(&format!("Failed to get previous statuses: {e}"));
                    }
                }
            }
        }

        let mut deployed_count = 0u32;
        let mut skipped_unchanged = 0u32;
        let mut all_container_actions: ContainerActions = HashMap::new();
        let mut current_statuses: HashMap<String, CommitStatus> = HashMap::new();
        let mut deployment_error: Option<DeployerError> = None;

        let mut sorted_priorities: Vec<i32> = projects_by_priority.keys().copied().collect();
        sorted_priorities.sort();

        'outer: for priority in sorted_priorities {
            let priority_projects = &projects_by_priority[&priority];

            for project_info in priority_projects {
                let context = format!("deploy/{}/{}", self.node, project_info.name);

                if !project_info.enabled {
                    output::log_info(&format!("Skipping {}: disabled", project_info.name));
                    continue;
                }

                let (should_skip, status_to_copy) =
                    self.should_skip_deploy(project_info, &context, &prev_statuses);
                if should_skip {
                    if let Some(status) = status_to_copy {
                        current_statuses.insert(context, status);
                        skipped_unchanged += 1;
                    }
                    continue;
                }

                output::log_step(&format!(
                    "Deploying {} (priority {})...",
                    project_info.name, project_info.priority
                ));

                let project_config = self.config.with_project(&project_info.name);
                match Deployer::new(project_config) {
                    Ok(deployer) => match deployer.deploy(true) {
                        Ok(actions) => {
                            all_container_actions.extend(actions);
                            deployed_count += 1;

                            if gitea.is_some() && self.config.current_sha.is_some() {
                                let timestamp = chrono::Utc::now()
                                    .format("%Y-%m-%d %H:%M:%S UTC")
                                    .to_string();
                                current_statuses.insert(
                                    context,
                                    CommitStatus {
                                        context: format!(
                                            "deploy/{}/{}",
                                            self.node, project_info.name
                                        ),
                                        state: StatusState::Success,
                                        description: format!("Deployed at {timestamp}"),
                                        target_url: None,
                                    },
                                );
                            }
                        }
                        Err(e) => {
                            if gitea.is_some() && self.config.current_sha.is_some() {
                                let desc = format!(
                                    "Failed: {}",
                                    &e.to_string()[..100.min(e.to_string().len())]
                                );
                                current_statuses.insert(
                                    context,
                                    CommitStatus {
                                        context: format!(
                                            "deploy/{}/{}",
                                            self.node, project_info.name
                                        ),
                                        state: StatusState::Failure,
                                        description: desc,
                                        target_url: None,
                                    },
                                );
                            }
                            output::log_error(&format!(
                                "{} deployment failed: {e}",
                                project_info.name
                            ));
                            deployment_error = Some(e);
                            break 'outer;
                        }
                    },
                    Err(e) => {
                        output::log_error(&format!("{} deployment failed: {e}", project_info.name));
                        deployment_error = Some(e);
                        break 'outer;
                    }
                }
            }
        }

        // Write statuses
        if let Some(ref client) = gitea {
            if let Some(ref current_sha) = self.config.current_sha {
                if !self.config.dry_run {
                    self.write_statuses(client, current_sha, &current_statuses);
                }
            }
        }

        // Print summary
        self.print_deployment_summary(&all_container_actions);

        if let Some(err) = deployment_error {
            return Err(err);
        }

        output::log_success(&format!("Deployment complete for {}", self.node));
        if skipped_unchanged > 0 {
            output::log_info(&format!(
                "Deployed: {deployed_count}, Unchanged: {skipped_unchanged}, Disabled: {skipped_count}"
            ));
        } else {
            output::log_info(&format!(
                "Deployed: {deployed_count}, Skipped: {skipped_count}"
            ));
        }

        Ok(())
    }

    fn should_skip_deploy(
        &self,
        project_info: &ProjectInfo,
        context: &str,
        prev_statuses: &HashMap<String, CommitStatus>,
    ) -> (bool, Option<CommitStatus>) {
        if !self.config.state_tracking_enabled() {
            return (false, None);
        }

        let project_path = format!("nodes/{}/{}", self.node, project_info.name);
        let changed = match git::tree_changed(
            &project_path,
            self.config.previous_sha.as_deref().unwrap(),
            self.config.current_sha.as_deref().unwrap(),
            Some(&self.root),
        ) {
            Ok(c) => c,
            Err(e) => {
                output::log_warn(&format!(
                    "Tree change check failed for {}: {e}",
                    project_info.name
                ));
                return (false, None);
            }
        };

        if changed {
            let prev = prev_statuses.get(context);
            if prev.map(|s| &s.state) == Some(&StatusState::Failure) {
                output::log_info(&format!(
                    "Deploying {}: files changed (was failed, retrying)",
                    project_info.name
                ));
            } else {
                output::log_info(&format!("Deploying {}: files changed", project_info.name));
            }
            return (false, None);
        }

        if let Some(prev) = prev_statuses.get(context) {
            if prev.state == StatusState::Failure {
                output::log_info(&format!(
                    "Skipping {}: no changes (previous failure)",
                    project_info.name
                ));
            } else {
                output::log_info(&format!("Skipping {}: no changes", project_info.name));
            }
            return (true, Some(prev.clone()));
        }

        // Probe baseline
        if let Some(baseline) = self.probe_baseline_status(project_info, context) {
            if baseline.state == StatusState::Success {
                output::log_info(&format!(
                    "Skipping {}: no changes (baseline healthy)",
                    project_info.name
                ));
            } else {
                output::log_info(&format!(
                    "Skipping {}: no changes (baseline unhealthy)",
                    project_info.name
                ));
            }
            return (true, Some(baseline));
        }

        output::log_info(&format!(
            "Deploying {}: no previous state",
            project_info.name
        ));
        (false, None)
    }

    fn probe_baseline_status(
        &self,
        project_info: &ProjectInfo,
        context: &str,
    ) -> Option<CommitStatus> {
        let project_config_path = self.root.join(format!(
            "nodes/{}/{}/deploy.json",
            self.node, project_info.name
        ));
        if !project_config_path.exists() {
            return None;
        }

        let project_config = ProjectConfig::from_file(&project_config_path).ok()?;
        let node_config_path = self.root.join(format!("nodes/{}/deploy.json", self.node));
        let node_config = NodeConfig::from_file(&node_config_path).ok()?;

        let ssh_host = self.config.ssh_host.as_deref().unwrap_or(&node_config.host);
        let ssh_port = self.config.ssh_port.unwrap_or(node_config.port);
        let ssh = SshClient::new(
            ssh_host,
            &node_config.user,
            ssh_port,
            self.config.ssh_identity_file.as_deref(),
            self.config.ssh_strict_host_checking,
        );

        let deploy_path = &project_config.path;

        // Check if containers exist
        let cmd = format!("cd {deploy_path} && docker compose ps -q 2>/dev/null");
        let containers = match ssh.run_remote(&cmd, true, true) {
            Ok(output) => output.lines().filter(|l| !l.trim().is_empty()).count(),
            Err(_) => 0,
        };

        if containers == 0 {
            output::log_info(&format!(
                "  No containers found for {}, treating as new",
                project_info.name
            ));
            return None;
        }

        if let Some(ref hc_config) = project_config.healthcheck {
            output::log_info(&format!(
                "  Probing baseline health for {}...",
                project_info.name
            ));
            let runner = healthcheck::create_healthcheck(
                hc_config,
                &ssh,
                deploy_path,
                &project_config.services,
            );
            match runner.check() {
                Ok(result) => {
                    if result.healthy {
                        Some(CommitStatus {
                            context: context.to_string(),
                            state: StatusState::Success,
                            description: "Baseline healthy (imported)".to_string(),
                            target_url: None,
                        })
                    } else {
                        Some(CommitStatus {
                            context: context.to_string(),
                            state: StatusState::Failure,
                            description: format!(
                                "Baseline unhealthy: {}",
                                &result.message[..80.min(result.message.len())]
                            ),
                            target_url: None,
                        })
                    }
                }
                Err(_) => None,
            }
        } else {
            output::log_info(&format!(
                "  Containers running for {}, assuming healthy",
                project_info.name
            ));
            Some(CommitStatus {
                context: context.to_string(),
                state: StatusState::Success,
                description: "Baseline running (imported, no healthcheck)".to_string(),
                target_url: None,
            })
        }
    }

    fn write_statuses(
        &self,
        gitea: &crate::gitea::GiteaClient,
        current_sha: &str,
        statuses: &HashMap<String, CommitStatus>,
    ) {
        for (context, status) in statuses {
            if let Err(e) = gitea.set_status(
                current_sha,
                context,
                &status.state,
                &status.description,
                status.target_url.as_deref(),
            ) {
                output::log_warn(&format!("Failed to write status for {context}: {e}"));
            }
        }

        if let Err(e) = gitea.set_aggregate_status(current_sha, &self.node, statuses) {
            output::log_warn(&format!("Failed to write aggregate status: {e}"));
        }
    }

    fn discover_projects(&self) -> Result<Vec<ProjectInfo>, DeployerError> {
        output::log_step(&format!("Finding projects for {}...", self.node));

        let node_dir = self.root.join(format!("nodes/{}", self.node));
        if !node_dir.exists() {
            return Err(ConfigError::NotFound(format!(
                "Node directory not found: {}",
                node_dir.display()
            ))
            .into());
        }

        let mut projects = Vec::new();

        // Find docker-compose.yml files
        let mut entries: Vec<_> = std::fs::read_dir(&node_dir)
            .map_err(|e| {
                DeployerError::Io(std::io::Error::other(format!(
                    "Failed to read node dir: {e}"
                )))
            })?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let project_dir = entry.path();
            let compose_file = project_dir.join("docker-compose.yml");
            if !compose_file.exists() {
                continue;
            }

            let project_name = project_dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_string();
            let deploy_json = project_dir.join("deploy.json");

            if !deploy_json.exists() {
                output::log_warn(&format!("Skipping {project_name}: no deploy.json found"));
                continue;
            }

            match ProjectConfig::from_file(&deploy_json) {
                Ok(config) => {
                    projects.push(ProjectInfo {
                        name: project_name,
                        priority: config.priority,
                        enabled: config.enabled,
                    });
                }
                Err(e) => {
                    output::log_warn(&format!(
                        "Skipping {project_name}: failed to load deploy.json ({e})"
                    ));
                }
            }
        }

        output::log_info(&format!(
            "Found {} project(s) with deploy.json",
            projects.len()
        ));

        Ok(projects)
    }

    fn print_deployment_summary(&self, actions: &ContainerActions) {
        if actions.is_empty() {
            println!("\n▶ Deployment summary: No containers deployed");
            return;
        }

        let mut recreated = Vec::new();
        let mut started = Vec::new();
        let mut created = Vec::new();
        let mut unchanged = Vec::new();

        for (container, action) in actions {
            match action.as_str() {
                "Recreated" => recreated.push(container.as_str()),
                "Started" => started.push(container.as_str()),
                "Created" => created.push(container.as_str()),
                "Unchanged" => unchanged.push(container.as_str()),
                _ => started.push(container.as_str()),
            }
        }

        println!("{}", "=".repeat(60));
        println!("Deployment Summary for {}", self.node);
        println!("{}", "=".repeat(60));

        if !recreated.is_empty() {
            recreated.sort();
            println!("  [~] Recreated ({}):", recreated.len());
            for c in &recreated {
                println!("      - {c}");
            }
        }

        if !created.is_empty() {
            created.sort();
            println!("  [+] Created ({}):", created.len());
            for c in &created {
                println!("      - {c}");
            }
        }

        if !started.is_empty() {
            started.sort();
            println!("  [>] Started ({}):", started.len());
            for c in &started {
                println!("      - {c}");
            }
        }

        if !unchanged.is_empty() {
            unchanged.sort();
            println!("  [=] Unchanged ({}):", unchanged.len());
            for c in &unchanged {
                println!("      - {c}");
            }
        }

        let total = actions.len();
        let changed = recreated.len() + created.len() + started.len();
        println!(
            "  Total: {total} containers, {changed} changed, {} unchanged",
            unchanged.len()
        );
        println!("{}", "=".repeat(60));
        println!("Container Status:");

        self.show_container_status(actions);
    }

    fn show_container_status(&self, actions: &ContainerActions) {
        if actions.is_empty() {
            return;
        }

        let node_config_path = self.root.join(format!("nodes/{}/deploy.json", self.node));
        let node_config = match NodeConfig::from_file(&node_config_path) {
            Ok(c) => c,
            Err(_) => return,
        };

        let ssh_host = self.config.ssh_host.as_deref().unwrap_or(&node_config.host);
        let ssh_port = self.config.ssh_port.unwrap_or(node_config.port);
        let ssh = SshClient::new(
            ssh_host,
            &node_config.user,
            ssh_port,
            self.config.ssh_identity_file.as_deref(),
            self.config.ssh_strict_host_checking,
        );

        let filters: String = actions
            .keys()
            .map(|name| format!("--filter name={name}"))
            .collect::<Vec<_>>()
            .join(" ");
        let cmd = format!(
            "docker ps {filters} --format 'table {{{{.Names}}}}\\t{{{{.Image}}}}\\t{{{{.Status}}}}\\t{{{{.Ports}}}}'"
        );

        if let Ok(output) = ssh.run_remote(&cmd, true, true) {
            if !output.is_empty() {
                println!("{output}");
            }
        }
    }
}

fn group_by_priority(projects: &[ProjectInfo]) -> HashMap<i32, Vec<&ProjectInfo>> {
    let mut grouped: HashMap<i32, Vec<&ProjectInfo>> = HashMap::new();
    for project in projects {
        grouped.entry(project.priority).or_default().push(project);
    }
    grouped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_project(name: &str, priority: i32, enabled: bool) -> ProjectInfo {
        ProjectInfo {
            name: name.to_string(),
            priority,
            enabled,
        }
    }

    #[test]
    fn single_group_all_same_priority() {
        let projects = vec![
            make_project("alpha", 5, true),
            make_project("beta", 5, true),
            make_project("gamma", 5, false),
        ];
        let result = group_by_priority(&projects);
        assert_eq!(result.len(), 1);
        assert!(result.contains_key(&5));
    }

    #[test]
    fn multiple_groups_distinct_priorities() {
        let projects = vec![
            make_project("alpha", 1, true),
            make_project("beta", 2, true),
            make_project("gamma", 3, true),
        ];
        let result = group_by_priority(&projects);
        assert_eq!(result.len(), 3);
        assert!(result.contains_key(&1));
        assert!(result.contains_key(&2));
        assert!(result.contains_key(&3));
    }

    #[test]
    fn empty_list_returns_empty_map() {
        let projects: Vec<ProjectInfo> = vec![];
        let result = group_by_priority(&projects);
        assert!(result.is_empty());
    }

    #[test]
    fn all_same_priority_all_in_one_bucket() {
        let projects = vec![
            make_project("alpha", 1, true),
            make_project("beta", 1, false),
            make_project("gamma", 1, true),
        ];
        let result = group_by_priority(&projects);
        assert_eq!(result.len(), 1);
        assert_eq!(result[&1].len(), 3);
    }

    #[test]
    fn keys_sorted_ascending() {
        let projects = vec![
            make_project("c", 30, true),
            make_project("a", 10, true),
            make_project("b", 20, true),
        ];
        let result = group_by_priority(&projects);
        let mut keys: Vec<i32> = result.keys().copied().collect();
        keys.sort();
        assert_eq!(keys, vec![10, 20, 30]);
    }
}
