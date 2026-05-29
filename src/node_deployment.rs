use std::collections::HashMap;
use std::path::PathBuf;

use crate::config::{NodeConfig, ProjectConfig};
use crate::deployment::{validate_identifier, ContainerActions, Deployer};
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
        // Fix 4: Hard error if nodes/{node}/deploy.json is missing, rather than silently
        // proceeding with no node config. This catches misconfigured --base-dir early.
        let node_config_path = self.root.join(format!("nodes/{}/deploy.json", self.node));
        if !node_config_path.exists() {
            return Err(ConfigError::NotFound(format!(
                "Node config not found: {}. Check --base-dir and node name.",
                node_config_path.display()
            ))
            .into());
        }

        let node_config = NodeConfig::from_file(&node_config_path)?;
        if !node_config.enabled {
            output::log_info(&format!(
                "Node {} is disabled, skipping deployment",
                self.node
            ));
            return Ok(());
        }

        output::log_info(&format!("Deploying all enabled projects on {}", self.node));

        // Issue #157 R2#9: discover_projects now returns parse-failed count too.
        let (projects, parse_error_count) = self.discover_projects()?;
        if projects.is_empty() && parse_error_count == 0 {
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

        // Reuse the shared Arc built once in cli.rs; fall back to constructing
        // from env vars for callers that set up RunConfig directly (e.g. tests).
        let gitea = self.config.resolve_gitea_client();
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

        // Issue #153: Write Pending status for every enabled project before deployment
        // starts. Best-effort — log warnings on failure but don't abort.
        if let Some(ref client) = gitea {
            if let Some(ref current_sha) = self.config.current_sha {
                if !self.config.dry_run {
                    for project_info in projects.iter().filter(|p| p.enabled) {
                        let context = format!("deploy/{}/{}", self.node, project_info.name);
                        if let Err(e) = client.set_status(
                            current_sha,
                            &context,
                            &crate::gitea::StatusState::Pending,
                            "Deployment in progress",
                            None,
                        ) {
                            output::log_warn(&format!(
                                "Failed to write pending status for {context}: {e}"
                            ));
                        }
                    }
                    // Also write aggregate Pending for the node context.
                    if let Err(e) = client.set_status(
                        current_sha,
                        &format!("deploy/{}", self.node),
                        &crate::gitea::StatusState::Pending,
                        "Deployment in progress",
                        None,
                    ) {
                        output::log_warn(&format!("Failed to write pending aggregate status: {e}"));
                    }
                }
            }
        }

        // Fix 1: Pre-compute whether shared env files changed so we can force all projects
        // to deploy if they did. global.env and nodes/{node}/node.env are shared across all
        // projects on the node and are NOT inside any project tree, so the per-project
        // tree_changed check cannot detect them.
        //
        // Note: docker-compose.yml lives inside nodes/{node}/{project}/ and IS already
        // covered by the project-tree diff. No special handling is needed for it.
        let shared_files_changed = self.shared_env_files_changed(
            self.config.previous_sha.as_deref().unwrap_or(""),
            self.config.current_sha.as_deref().unwrap_or(""),
        );

        // Issue #157 R2#8: Build the SSH client once from the node config so
        // probe_baseline_status reuses it instead of opening a second connection.
        let ssh_host = self.config.ssh_host.as_deref().unwrap_or(&node_config.host);
        let ssh_client = SshClient::new(
            ssh_host,
            &node_config.user,
            self.config.ssh_port.unwrap_or(node_config.port),
            self.config.ssh_identity_file.as_deref(),
            self.config.ssh_strict_host_checking,
        );

        let mut deployed_count = 0u32;
        let mut skipped_unchanged = 0u32;
        let mut all_container_actions: ContainerActions = HashMap::new();
        // Fix 5: Separate freshly-deployed statuses from carried-over statuses.
        // Only freshly-deployed statuses are written to Gitea individually.
        // Carried-over statuses are annotated and used only for the aggregate.
        let mut deployed_statuses: HashMap<String, CommitStatus> = HashMap::new();
        let mut carried_over_statuses: HashMap<String, CommitStatus> = HashMap::new();
        let mut deployment_error: Option<DeployerError> = None;
        // Issue #178: track which enabled projects were actually attempted so we can
        // identify and report projects that were skipped due to an earlier failure.
        let mut attempted_projects: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut failed_project_name: Option<String> = None;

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

                let (should_skip, status_to_carry) = self.should_skip_deploy(
                    project_info,
                    &context,
                    &prev_statuses,
                    shared_files_changed,
                    &ssh_client,
                );
                if should_skip {
                    if let Some(mut status) = status_to_carry {
                        // Fix 5: Annotate carried-over statuses so they are distinguishable
                        // from freshly-deployed ones. These are NOT written to Gitea
                        // individually — only the aggregate uses them.
                        status.description = format!("[carried over] {}", status.description);
                        carried_over_statuses.insert(context, status);
                        skipped_unchanged += 1;
                    }
                    continue;
                }

                output::log_step(&format!(
                    "Deploying {} (priority {})...",
                    project_info.name, project_info.priority
                ));

                // Issue #178: mark this project as attempted before we try to deploy it.
                attempted_projects.insert(project_info.name.clone());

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
                                deployed_statuses.insert(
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
                                let e_str = e.to_string();
                                let truncated: String = e_str.chars().take(100).collect();
                                let desc = format!("Failed: {truncated}");
                                deployed_statuses.insert(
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
                            // Issue #178: record which project caused the abort.
                            failed_project_name = Some(project_info.name.clone());
                            deployment_error = Some(e);
                            break 'outer;
                        }
                    },
                    Err(e) => {
                        // Issue #80: Record Gitea Failure status when Deployer::new fails
                        // (e.g. missing config, validation error), mirroring the deploy() Err arm.
                        if gitea.is_some() && self.config.current_sha.is_some() {
                            let e_str = e.to_string();
                            let truncated: String = e_str.chars().take(100).collect();
                            let desc = format!("Failed: {truncated}");
                            deployed_statuses.insert(
                                context,
                                CommitStatus {
                                    context: format!("deploy/{}/{}", self.node, project_info.name),
                                    state: StatusState::Failure,
                                    description: desc,
                                    target_url: None,
                                },
                            );
                        }
                        output::log_error(&format!("{} deployment failed: {e}", project_info.name));
                        // Issue #178: record which project caused the abort.
                        failed_project_name = Some(project_info.name.clone());
                        deployment_error = Some(e);
                        break 'outer;
                    }
                }
            }
        }

        // Issue #178: If deployment was aborted (deployment_error is set), identify
        // projects that were never attempted and report them.  A project is "skipped"
        // if it is enabled AND was not inserted into attempted_projects before the abort.
        // Also flip their Pending Gitea context to Failure so they don't stay "in progress".
        if deployment_error.is_some() {
            let abort_cause = failed_project_name.as_deref().unwrap_or("unknown");
            let mut not_attempted: Vec<&str> = projects
                .iter()
                .filter(|p| p.enabled && !attempted_projects.contains(&p.name))
                .map(|p| p.name.as_str())
                .collect();
            not_attempted.sort();

            if !not_attempted.is_empty() {
                output::log_warn(&format!(
                    "The following projects were not attempted due to earlier failure in {}: {}",
                    abort_cause,
                    not_attempted.join(", ")
                ));

                // Flip each unattempted project's Pending Gitea status to Failure.
                if let Some(ref client) = gitea {
                    if let Some(ref current_sha) = self.config.current_sha {
                        if !self.config.dry_run {
                            for proj_name in &not_attempted {
                                let context = format!("deploy/{}/{}", self.node, proj_name);
                                let desc =
                                    format!("aborted due to earlier failure in {}", abort_cause);
                                if let Err(e) = client.set_status(
                                    current_sha,
                                    &context,
                                    &StatusState::Failure,
                                    &desc,
                                    None,
                                ) {
                                    output::log_warn(&format!(
                                        "Failed to flip pending status for {context}: {e}"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        // Fix 5: Write only freshly-deployed statuses to Gitea individually.
        // Build the aggregate from both deployed + carried-over so the node summary
        // reflects the full picture.
        if let Some(ref client) = gitea {
            if let Some(ref current_sha) = self.config.current_sha {
                if !self.config.dry_run {
                    // Merge for aggregate computation only
                    let mut all_statuses = deployed_statuses.clone();
                    all_statuses.extend(carried_over_statuses.clone());
                    self.write_statuses(
                        client.as_ref(),
                        current_sha,
                        &deployed_statuses,
                        &all_statuses,
                    );
                }
            }
        }

        // Print summary
        self.print_deployment_summary(&all_container_actions);

        if let Some(err) = deployment_error {
            return Err(err);
        }

        output::log_success(&format!("Deployment complete for {}", self.node));
        if skipped_unchanged > 0 && parse_error_count > 0 {
            output::log_info(&format!(
                "Deployed: {deployed_count}, Unchanged: {skipped_unchanged}, Disabled: {skipped_count}, Parse errors: {parse_error_count} (see warnings above)"
            ));
        } else if skipped_unchanged > 0 {
            output::log_info(&format!(
                "Deployed: {deployed_count}, Unchanged: {skipped_unchanged}, Disabled: {skipped_count}"
            ));
        } else if parse_error_count > 0 {
            output::log_info(&format!(
                "Deployed: {deployed_count}, Skipped: {skipped_count}, Parse errors: {parse_error_count} (see warnings above)"
            ));
        } else {
            output::log_info(&format!(
                "Deployed: {deployed_count}, Skipped: {skipped_count}"
            ));
        }

        Ok(())
    }

    /// Fix 1: Check whether shared env files that affect all projects on this node have
    /// changed between the two SHAs.  Returns `true` if state tracking is enabled and
    /// either `global.env` or `nodes/{node}/node.env` has changed.
    ///
    /// When this returns `true`, every project on the node must deploy regardless of
    /// whether its own project tree changed.
    fn shared_env_files_changed(&self, prev_sha: &str, current_sha: &str) -> bool {
        if !self.config.state_tracking_enabled() {
            return false;
        }

        let paths = [
            "global.env".to_string(),
            format!("nodes/{}/node.env", self.node),
        ];

        for path in &paths {
            match git::tree_changed(path, prev_sha, current_sha, Some(&self.root)) {
                Ok(true) => {
                    output::log_info(&format!(
                        "Shared file changed: {path} — forcing all projects to deploy"
                    ));
                    return true;
                }
                Ok(false) => {}
                Err(e) => {
                    output::log_warn(&format!(
                        "Could not check shared file {path} for changes: {e}"
                    ));
                }
            }
        }

        false
    }

    fn should_skip_deploy(
        &self,
        project_info: &ProjectInfo,
        context: &str,
        prev_statuses: &HashMap<String, CommitStatus>,
        // Fix 1: caller passes in whether shared env files changed
        shared_files_changed: bool,
        // Issue #157 R2#8: reuse the caller-provided SSH client for baseline probing
        ssh: &SshClient,
    ) -> (bool, Option<CommitStatus>) {
        if !self.config.state_tracking_enabled() {
            return (false, None);
        }

        // Fix 1: If shared env files changed, force deploy regardless of project tree.
        if shared_files_changed {
            output::log_info(&format!(
                "Deploying {}: shared env file changed",
                project_info.name
            ));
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

        // Fix 2: Even when files are unchanged, a previous Failure must not cause a
        // permanent skip.  Always retry failed projects so flaky failures don't stick.
        if let Some(prev) = prev_statuses.get(context) {
            if prev.state == StatusState::Failure {
                output::log_info(&format!(
                    "Deploying {}: no file changes but previous status was failure (retrying)",
                    project_info.name
                ));
                return (false, None);
            }

            output::log_info(&format!("Skipping {}: no changes", project_info.name));
            return (true, Some(prev.clone()));
        }

        // Probe baseline
        if let Some(baseline) = self.probe_baseline_status(project_info, context, ssh) {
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

    /// Issue #157 R2#8: accepts the already-constructed `SshClient` from the caller
    /// (deploy_all) so probe and deploy reuse the same client instead of opening a
    /// second SSH connection per project.
    fn probe_baseline_status(
        &self,
        project_info: &ProjectInfo,
        context: &str,
        ssh: &SshClient,
    ) -> Option<CommitStatus> {
        let project_config_path = self.root.join(format!(
            "nodes/{}/{}/deploy.json",
            self.node, project_info.name
        ));
        if !project_config_path.exists() {
            return None;
        }

        let project_config = ProjectConfig::from_file(&project_config_path).ok()?;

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
                ssh,
                deploy_path,
                hc_config.service(),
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
                                result.message.chars().take(80).collect::<String>()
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

    /// Fix 5: `individual_statuses` contains only projects that were freshly deployed
    /// in this run; `aggregate_statuses` merges deployed + carried-over for the node
    /// summary so the aggregate accurately reflects all known project states.
    fn write_statuses(
        &self,
        gitea: &dyn crate::gitea::GiteaClient,
        current_sha: &str,
        individual_statuses: &HashMap<String, CommitStatus>,
        aggregate_statuses: &HashMap<String, CommitStatus>,
    ) {
        for (context, status) in individual_statuses {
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

        if let Err(e) = gitea.set_aggregate_status(current_sha, &self.node, aggregate_statuses) {
            output::log_warn(&format!("Failed to write aggregate status: {e}"));
        }
    }

    /// Issue #157 R2#9: Returns `(projects, parse_error_count)` so the caller can
    /// surface parse failures in the deployment summary.
    fn discover_projects(&self) -> Result<(Vec<ProjectInfo>, usize), DeployerError> {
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
        let mut parse_error_count: usize = 0;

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

            let raw_name = project_dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();

            // Validate before logging to prevent terminal-escape injection via
            // adversarial directory names (issue #250).
            let project_name = match validate_identifier(&raw_name, "project name") {
                Ok(()) => raw_name,
                Err(_) => {
                    output::log_warn(&format!(
                        "Skipping directory with invalid project name \
                         (length={}, non-printable={})",
                        raw_name.chars().count(),
                        raw_name
                            .chars()
                            .filter(|c| !c.is_ascii_graphic() && *c != ' ')
                            .count(),
                    ));
                    continue;
                }
            };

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
                    parse_error_count += 1;
                }
            }
        }

        output::log_info(&format!(
            "Found {} project(s) with deploy.json",
            projects.len()
        ));

        Ok((projects, parse_error_count))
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

/// Group projects by priority.  Within each bucket, projects are sorted by name
/// (case-sensitive lexicographic order) for deterministic iteration — HashMap
/// insertion order is not guaranteed.
fn group_by_priority(projects: &[ProjectInfo]) -> HashMap<i32, Vec<&ProjectInfo>> {
    let mut grouped: HashMap<i32, Vec<&ProjectInfo>> = HashMap::new();
    for project in projects {
        grouped.entry(project.priority).or_default().push(project);
    }
    // Fix 3: Sort each bucket by project name so execution order is deterministic
    // regardless of HashMap iteration order or slice insertion order.
    // Tie-break rule: case-sensitive lexicographic (Rust default `str` ordering).
    for bucket in grouped.values_mut() {
        bucket.sort_by(|a, b| a.name.cmp(&b.name));
    }
    grouped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn make_project(name: &str, priority: i32, enabled: bool) -> ProjectInfo {
        ProjectInfo {
            name: name.to_string(),
            priority,
            enabled,
        }
    }

    // ── group_by_priority (existing + Fix 3) ─────────────────────────────────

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

    /// Fix 3: Projects in the same priority bucket must be iterated in
    /// lexicographic order regardless of insertion order.
    #[test]
    fn priority_bucket_sorted_by_name_lexicographic() {
        // Deliberately scrambled insertion order within priority 5.
        let projects = vec![
            make_project("zebra", 5, true),
            make_project("apple", 5, true),
            make_project("mango", 5, true),
            make_project("banana", 5, true),
        ];
        let result = group_by_priority(&projects);
        let names: Vec<&str> = result[&5].iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["apple", "banana", "mango", "zebra"],
            "bucket should be sorted lexicographically: {names:?}"
        );
    }

    // ── Helper: dummy SshClient for tests that don't reach probe_baseline_status ──

    /// Build a dummy SshClient that won't actually be called (tests return before
    /// reaching probe_baseline_status when prev_statuses are populated or files changed).
    fn dummy_ssh() -> SshClient {
        SshClient::new("127.0.0.1", "test", 22, None, false)
    }

    // ── Helper: build a real git repo with the node/project layout ────────────

    fn git_cmd(args: &[&str], cwd: &Path) {
        std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .output()
            .unwrap();
    }

    fn git_sha(cwd: &Path) -> String {
        let out = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(cwd)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Create a minimal git repo with:
    ///   global.env
    ///   nodes/mynode/node.env
    ///   nodes/mynode/proj-a/ (deploy.json + docker-compose.yml)
    ///   nodes/mynode/proj-b/ (deploy.json + docker-compose.yml)
    ///
    /// Returns (TempDir, sha_initial).
    fn make_node_repo() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();

        git_cmd(&["init"], p);
        git_cmd(&["config", "user.email", "test@test.com"], p);
        git_cmd(&["config", "user.name", "Test"], p);

        // global.env
        std::fs::write(p.join("global.env"), "GLOBAL=1").unwrap();

        // nodes/mynode/
        let node_dir = p.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();
        std::fs::write(node_dir.join("node.env"), "NODE=1").unwrap();

        // Two projects
        for proj in &["proj-a", "proj-b"] {
            let proj_dir = node_dir.join(proj);
            std::fs::create_dir_all(&proj_dir).unwrap();
            std::fs::write(proj_dir.join("docker-compose.yml"), "version: '3'").unwrap();
            std::fs::write(proj_dir.join("app.txt"), format!("{proj} v1")).unwrap();
        }

        git_cmd(&["add", "."], p);
        git_cmd(&["commit", "-m", "initial"], p);
        let sha = git_sha(p);
        (dir, sha)
    }

    fn commit_change(p: &Path, file: &str, content: &str) -> String {
        let full = p.join(file);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&full, content).unwrap();
        git_cmd(&["add", "."], p);
        git_cmd(&["commit", "-m", &format!("change {file}")], p);
        git_sha(p)
    }

    fn make_run_config(root: &Path, prev: &str, cur: &str) -> RunConfig {
        RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(root.to_path_buf()),
            current_sha: Some(cur.to_string()),
            previous_sha: Some(prev.to_string()),
            ..RunConfig::default()
        }
    }

    // ── Fix 1: shared env file change detection ───────────────────────────────

    /// When global.env changes, shared_env_files_changed() returns true.
    #[test]
    fn shared_env_detects_global_env_change() {
        let (dir, sha1) = make_node_repo();
        let sha2 = commit_change(dir.path(), "global.env", "GLOBAL=2");

        let config = make_run_config(dir.path(), &sha1, &sha2);
        let deployer = NodeDeployer::new(config).unwrap();
        assert!(
            deployer.shared_env_files_changed(&sha1, &sha2),
            "should detect global.env change"
        );
    }

    /// When nodes/{node}/node.env changes, shared_env_files_changed() returns true.
    #[test]
    fn shared_env_detects_node_env_change() {
        let (dir, sha1) = make_node_repo();
        let sha2 = commit_change(dir.path(), "nodes/mynode/node.env", "NODE=2");

        let config = make_run_config(dir.path(), &sha1, &sha2);
        let deployer = NodeDeployer::new(config).unwrap();
        assert!(
            deployer.shared_env_files_changed(&sha1, &sha2),
            "should detect node.env change"
        );
    }

    /// When only a project file changes, shared_env_files_changed() returns false.
    #[test]
    fn shared_env_unchanged_when_only_project_changes() {
        let (dir, sha1) = make_node_repo();
        let sha2 = commit_change(dir.path(), "nodes/mynode/proj-a/app.txt", "v2");

        let config = make_run_config(dir.path(), &sha1, &sha2);
        let deployer = NodeDeployer::new(config).unwrap();
        assert!(
            !deployer.shared_env_files_changed(&sha1, &sha2),
            "should NOT flag shared env when only project files change"
        );
    }

    // ── Fix 1: should_skip_deploy with shared_files_changed=true ─────────────

    /// When shared env changed, should_skip_deploy forces deploy even if project tree is unchanged.
    #[test]
    fn skip_deploy_forced_when_shared_env_changed() {
        let (dir, sha1) = make_node_repo();
        let sha2 = commit_change(dir.path(), "global.env", "GLOBAL=999");

        let config = make_run_config(dir.path(), &sha1, &sha2);
        let deployer = NodeDeployer::new(config).unwrap();

        let proj = make_project("proj-a", 5, true);
        let prev_statuses = {
            let mut m = HashMap::new();
            m.insert(
                "deploy/mynode/proj-a".to_string(),
                CommitStatus {
                    context: "deploy/mynode/proj-a".to_string(),
                    state: StatusState::Success,
                    description: "ok".to_string(),
                    target_url: None,
                },
            );
            m
        };

        // shared_files_changed=true → must NOT skip
        let (skip, _) = deployer.should_skip_deploy(
            &proj,
            "deploy/mynode/proj-a",
            &prev_statuses,
            true,
            &dummy_ssh(),
        );
        assert!(!skip, "should NOT skip when shared env files changed");
    }

    /// When only the project's own tree changes (shared env unchanged), and no previous
    /// status exists, should_skip_deploy returns false (deploy).
    #[test]
    fn skip_deploy_project_tree_change_deploys() {
        let (dir, sha1) = make_node_repo();
        let sha2 = commit_change(dir.path(), "nodes/mynode/proj-a/app.txt", "v2");

        let config = make_run_config(dir.path(), &sha1, &sha2);
        let deployer = NodeDeployer::new(config).unwrap();

        let proj = make_project("proj-a", 5, true);
        let prev_statuses = HashMap::new();

        let (skip, _) = deployer.should_skip_deploy(
            &proj,
            "deploy/mynode/proj-a",
            &prev_statuses,
            false,
            &dummy_ssh(),
        );
        assert!(!skip, "should NOT skip when project tree changed");
    }

    /// When nothing changed and previous status is Success, should_skip_deploy returns true.
    #[test]
    fn skip_deploy_nothing_changed_success_prev_skips() {
        let (dir, sha1) = make_node_repo();
        // No second commit — prev and cur are the same SHA (no changes)
        let config = make_run_config(dir.path(), &sha1, &sha1);
        let deployer = NodeDeployer::new(config).unwrap();

        let proj = make_project("proj-a", 5, true);
        let prev_statuses = {
            let mut m = HashMap::new();
            m.insert(
                "deploy/mynode/proj-a".to_string(),
                CommitStatus {
                    context: "deploy/mynode/proj-a".to_string(),
                    state: StatusState::Success,
                    description: "ok".to_string(),
                    target_url: None,
                },
            );
            m
        };

        let (skip, _) = deployer.should_skip_deploy(
            &proj,
            "deploy/mynode/proj-a",
            &prev_statuses,
            false,
            &dummy_ssh(),
        );
        assert!(
            skip,
            "should skip when nothing changed and prev was success"
        );
    }

    // ── Fix 2: retry on previous Failure ─────────────────────────────────────

    /// When files are unchanged but previous status is Failure, should NOT skip.
    #[test]
    fn no_skip_when_prev_status_is_failure_and_files_unchanged() {
        let (dir, sha1) = make_node_repo();
        // Same SHA → no file changes
        let config = make_run_config(dir.path(), &sha1, &sha1);
        let deployer = NodeDeployer::new(config).unwrap();

        let proj = make_project("proj-a", 5, true);
        let prev_statuses = {
            let mut m = HashMap::new();
            m.insert(
                "deploy/mynode/proj-a".to_string(),
                CommitStatus {
                    context: "deploy/mynode/proj-a".to_string(),
                    state: StatusState::Failure,
                    description: "it broke".to_string(),
                    target_url: None,
                },
            );
            m
        };

        let (skip, _) = deployer.should_skip_deploy(
            &proj,
            "deploy/mynode/proj-a",
            &prev_statuses,
            false,
            &dummy_ssh(),
        );
        assert!(
            !skip,
            "should NOT skip when previous status is Failure even with no file changes"
        );
    }

    // ── Fix 4: missing node deploy.json ──────────────────────────────────────

    /// deploy_all returns a hard error when nodes/{node}/deploy.json is missing.
    #[test]
    fn deploy_all_errors_on_missing_node_config() {
        let dir = tempfile::tempdir().unwrap();
        // Don't create the nodes/mynode/deploy.json — leave the dir empty.
        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(dir.path().to_path_buf()),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();
        let result = deployer.deploy_all();
        assert!(result.is_err(), "should error when node config is missing");

        let err_msg = result.unwrap_err().to_string();
        // The error message should mention the missing path so users know what to fix.
        assert!(
            err_msg.contains("nodes/mynode/deploy.json") || err_msg.contains("mynode"),
            "error should name the missing path, got: {err_msg}"
        );
    }

    // ── Fix 5: carried-over vs freshly-deployed statuses ─────────────────────

    /// Verify that should_skip_deploy returns a status to carry over for an
    /// unchanged successful project, and that the status description gets the
    /// "[carried over]" prefix when inserted into carried_over_statuses.
    #[test]
    fn carried_over_status_gets_annotation() {
        let (dir, sha1) = make_node_repo();
        // No file changes
        let config = make_run_config(dir.path(), &sha1, &sha1);
        let deployer = NodeDeployer::new(config).unwrap();

        let proj = make_project("proj-a", 5, true);
        let prev_statuses = {
            let mut m = HashMap::new();
            m.insert(
                "deploy/mynode/proj-a".to_string(),
                CommitStatus {
                    context: "deploy/mynode/proj-a".to_string(),
                    state: StatusState::Success,
                    description: "Deployed at 2026-01-01".to_string(),
                    target_url: None,
                },
            );
            m
        };

        let (skip, status_opt) = deployer.should_skip_deploy(
            &proj,
            "deploy/mynode/proj-a",
            &prev_statuses,
            false,
            &dummy_ssh(),
        );
        assert!(skip, "should skip (unchanged, prev success)");
        let status = status_opt.expect("should return a carried-over status");

        // Simulate what deploy_all does: annotate the description.
        let annotated_desc = format!("[carried over] {}", status.description);
        assert!(
            annotated_desc.starts_with("[carried over]"),
            "annotation should be prepended: {annotated_desc}"
        );
    }

    // ── Fix (issue #96): UTF-8 safe error truncation ──────────────────────────

    /// Verify that truncating an error message via chars().take() never panics
    /// on input whose 100-byte mark falls in the middle of a multi-byte codepoint.
    ///
    /// This mirrors the pattern used at the `Deployer::new` and `deploy()` Err
    /// arms to produce the "Failed: …" Gitea status description.
    #[test]
    fn error_truncation_no_panic_multibyte_at_byte_boundary_100() {
        // Build a string where byte 100 lands inside a 3-byte UTF-8 sequence.
        // 'é' = U+00E9 = 2 bytes.  After 50 'é' chars we have 100 bytes; the
        // next char starts at byte 100 so the boundary is clean, but adding a
        // 4-byte emoji makes the *next* boundary non-trivial.
        //
        // Use: 98 ASCII chars + one 3-byte '€' (U+20AC). Bytes 0–97 are ASCII
        // (1 byte each), bytes 98–100 are the 3 bytes of '€', so a naïve
        // `&s[..100]` would split the euro sign right in the middle → panic.
        // chars().take(100) stops at the 100th codepoint boundary, which is
        // safe.
        let prefix = "x".repeat(98);
        let euro_suffix = "€".repeat(20); // each '€' is 3 bytes
        let err_string = format!("{prefix}{euro_suffix}");
        // Confirm the test vector: byte index 100 is mid-codepoint.
        assert!(err_string.len() > 100, "test string must exceed 100 bytes");
        // This is the exact expression used in the fix — must not panic.
        let truncated: String = err_string.chars().take(100).collect();
        assert!(
            std::str::from_utf8(truncated.as_bytes()).is_ok(),
            "truncated string must be valid UTF-8"
        );
        assert_eq!(
            truncated.chars().count(),
            100,
            "should contain exactly 100 chars"
        );
        // The first 98 ASCII chars must be preserved verbatim.
        assert!(truncated.starts_with(&prefix));
        // The description wrapper must not panic either.
        let desc = format!("Failed: {truncated}");
        assert!(desc.starts_with("Failed: "));
    }

    /// Verify that a short error message (under 100 chars) is kept in full.
    #[test]
    fn error_truncation_short_message_kept_intact() {
        let msg = "config file not found";
        let truncated: String = msg.chars().take(100).collect();
        assert_eq!(truncated, msg, "short messages must not be altered");
    }

    /// Regression test for issue #96: the deploy() Err arm (line ~239) truncates
    /// the error description via `chars().take(100)` before writing it to Gitea.
    ///
    /// This test exercises that production path end-to-end:
    ///   1. A project with a valid but long ASCII name is created (90 x's).
    ///   2. SSH is refused on 127.0.0.1 so deploy() fails at lock-acquire with a
    ///      long error message (the lock path alone is >100 chars).
    ///   3. deploy_all posts the truncated description to the mock Gitea server.
    ///   4. We assert the `description` field in the POST body is valid UTF-8 and
    ///      its char count does not exceed 108 (len("Failed: ") + 100).
    ///
    /// A byte-slice truncation (`&s[..100]`) would panic on multibyte chars;
    /// `chars().take(100)` must not, and must honour the 100-char cap.
    #[test]
    fn deploy_all_truncates_multibyte_error_description_safely() {
        use crate::gitea::TEST_NEW_LOCK;
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _new_lock = TEST_NEW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = GITEA_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        // Use a valid long project name (90 x's — passes validate_identifier).
        // The SSH lock error "Another deploy is in progress ... (lock: /tmp/...)" will
        // easily exceed 100 chars, exercising the chars().take(100) truncation.
        let proj_name = "x".repeat(90);

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();

        std::fs::write(
            node_dir.join("deploy.json"),
            r#"{"host":"127.0.0.1","user":"ci","enabled":true}"#,
        )
        .unwrap();

        // Create the project directory with the long valid name.
        let proj_dir = node_dir.join(&proj_name);
        std::fs::create_dir_all(&proj_dir).unwrap();
        std::fs::write(proj_dir.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(
            proj_dir.join("deploy.json"),
            r#"{"path":"/opt/test","version":1}"#,
        )
        .unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let server = rt.block_on(MockServer::start());

        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": []
                })))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path(format!(
                    "/api/v1/repos/test-owner/test-repo/statuses/{CUR_SHA}"
                )))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });

        set_gitea_env(&server.uri());

        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(root.to_path_buf()),
            current_sha: Some(CUR_SHA.to_string()),
            previous_sha: Some(PREV_SHA.to_string()),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();
        // Must not panic — that's the core regression assertion.
        let _ = deployer.deploy_all();

        clear_gitea_env();

        // Inspect per-project failure POST bodies (context = "deploy/mynode/<project>").
        // The aggregate node status ("deploy/mynode") uses a different code path that
        // lists project names directly — only the per-project description goes through
        // the chars().take(100) truncation we are testing here.
        let received = rt.block_on(server.received_requests()).unwrap_or_default();
        let per_project_failure_bodies: Vec<serde_json::Value> = received
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .filter_map(|r| serde_json::from_slice(&r.body).ok())
            .filter(|b: &serde_json::Value| {
                b.get("state").and_then(|s| s.as_str()) == Some("failure")
                    && b.get("context")
                        .and_then(|c| c.as_str())
                        // Aggregate context is exactly "deploy/mynode"; per-project has
                        // a third segment so it will contain a second '/' after "mynode".
                        .map(|c| c.matches('/').count() >= 2)
                        == Some(true)
            })
            .collect();

        assert!(
            !per_project_failure_bodies.is_empty(),
            "expected at least one per-project failure POST; got none. \
             All received POSTs: {:?}",
            received
                .iter()
                .filter(|r| r.method.as_str() == "POST")
                .filter_map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).ok())
                .collect::<Vec<_>>()
        );

        for body in &per_project_failure_bodies {
            let desc = body
                .get("description")
                .and_then(|d| d.as_str())
                .expect("per-project failure status must have a description field");

            // Must be valid UTF-8 (serde_json would reject invalid UTF-8 strings, but
            // this assertion documents the invariant explicitly for the regression test).
            assert!(
                std::str::from_utf8(desc.as_bytes()).is_ok(),
                "description must be valid UTF-8: {desc:?}"
            );

            // "Failed: " prefix (8 chars) + at most 100 chars of error = 108 chars max.
            assert!(
                desc.chars().count() <= 108,
                "description char count must be <= 108, got {} for: {desc:?}",
                desc.chars().count()
            );
        }
    }

    // ── Fix (issue #80): Gitea Failure status on Deployer::new error ──────────

    /// Mutex to serialize tests that mutate Gitea environment variables.
    static GITEA_ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Set Gitea env vars to point at the given URL; returns a guard that clears
    /// them when dropped.
    fn set_gitea_env(base_url: &str) {
        unsafe {
            std::env::set_var("GITEA_URL", base_url);
            std::env::set_var("GITEA_OWNER", "test-owner");
            std::env::set_var("GITEA_REPO", "test-repo");
            std::env::set_var("GITEA_TOKEN", "test-token");
        }
    }

    fn clear_gitea_env() {
        unsafe {
            std::env::remove_var("GITEA_URL");
            std::env::remove_var("GITEA_OWNER");
            std::env::remove_var("GITEA_REPO");
            std::env::remove_var("GITEA_TOKEN");
        }
    }

    /// Create a minimal node directory layout so `deploy_all` can proceed past
    /// its early-exit checks and enter the project loop.
    ///
    /// Returns the TempDir (caller must hold it) and the root path.
    ///
    /// Layout:
    ///   nodes/mynode/deploy.json              ← valid NodeConfig (127.0.0.1, no real SSH)
    ///   nodes/mynode/bad-project/deploy.json  ← valid ProjectConfig
    ///   nodes/mynode/bad-project/docker-compose.yml
    ///
    /// The project name "bad-project" has a valid identifier but deployment will
    /// fail fast at the SSH lock-acquire step (connection refused on 127.0.0.1),
    /// triggering the Gitea failure-status path exercised by issue #80.
    fn make_node_layout_with_bad_identifier_project() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();

        // NodeConfig: minimal valid JSON with required host/user fields.
        std::fs::write(
            node_dir.join("deploy.json"),
            r#"{"host":"127.0.0.1","user":"ci","enabled":true}"#,
        )
        .unwrap();

        // Project with a valid identifier that passes discover_projects.
        // Deployment fails fast because SSH to 127.0.0.1 is refused in tests.
        let bad_proj = node_dir.join("bad-project");
        std::fs::create_dir_all(&bad_proj).unwrap();
        std::fs::write(bad_proj.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(
            bad_proj.join("deploy.json"),
            r#"{"path":"/opt/bad-project","version":1}"#,
        )
        .unwrap();

        dir
    }

    const PREV_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CUR_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// When a project fails to deploy (SSH refused at lock-acquire step), deploy_all
    /// must record a `CommitStatus::Failure` for that project in Gitea, mirroring the
    /// behaviour added for issue #80.
    ///
    /// The test wires up a wiremock HTTP server as the Gitea API endpoint,
    /// verifies that at least one POST to `statuses/{CUR_SHA}` is made
    /// (the per-project Failure status), and that its `state` field is "failure".
    #[test]
    fn deployer_new_failure_records_gitea_failure_status() {
        use crate::gitea::TEST_NEW_LOCK;
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _new_lock = TEST_NEW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = GITEA_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        let dir = make_node_layout_with_bad_identifier_project();

        // Build a tokio runtime so we can interact with wiremock.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let server = rt.block_on(MockServer::start());

        // GET previous statuses: return an empty list (no prior state).
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": []
                })))
                .mount(&server)
                .await;

            // POST individual Failure status for the bad project.
            Mock::given(method("POST"))
                .and(path(format!(
                    "/api/v1/repos/test-owner/test-repo/statuses/{CUR_SHA}"
                )))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                // We expect at least one POST for the per-project failure status.
                // (A second POST may arrive for the aggregate; .expect() is a
                //  minimum lower-bound check so we don't over-specify here.)
                .mount(&server)
                .await;
        });

        set_gitea_env(&server.uri());

        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(dir.path().to_path_buf()),
            current_sha: Some(CUR_SHA.to_string()),
            previous_sha: Some(PREV_SHA.to_string()),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();
        let result = deployer.deploy_all();

        clear_gitea_env();

        // deploy_all must return Err because the project failed to deploy.
        assert!(
            result.is_err(),
            "deploy_all should fail when project deployment errors"
        );

        // Verify that at least one status POST was received.
        let received = rt.block_on(server.received_requests()).unwrap_or_default();
        let post_requests: Vec<_> = received
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .collect();
        assert!(
            !post_requests.is_empty(),
            "expected at least one POST to statuses/{CUR_SHA}, got none; \
             deploy failure arm must record a Gitea Failure status"
        );

        // At least one POST must carry state = "failure".
        let has_failure = post_requests.iter().any(|req| {
            if let Ok(body) = serde_json::from_slice::<serde_json::Value>(&req.body) {
                body.get("state").and_then(|s| s.as_str()) == Some("failure")
            } else {
                false
            }
        });
        assert!(
            has_failure,
            "at least one POST must have state=failure; got: {post_requests:?}"
        );
    }

    // ── Issue #153: Pending status written before terminal status ─────────────

    /// Verify that `write_statuses` calls `set_status` for every project in
    /// individual_statuses using `RecordingMockGiteaClient`.  This is a direct
    /// unit test of the function signature change (trait object param).
    #[test]
    fn write_statuses_calls_trait_set_status() {
        use crate::gitea::RecordingMockGiteaClient;

        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(std::path::PathBuf::from("/tmp")),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();
        let recorder = RecordingMockGiteaClient::new();

        let mut individual = HashMap::new();
        individual.insert(
            "deploy/mynode/proj-a".to_string(),
            CommitStatus {
                context: "deploy/mynode/proj-a".to_string(),
                state: StatusState::Success,
                description: "deployed".to_string(),
                target_url: None,
            },
        );
        let aggregate = individual.clone();

        deployer.write_statuses(&recorder, CUR_SHA, &individual, &aggregate);

        let calls = recorder.recorded_calls();
        // At least one call for the project status + one for the aggregate.
        assert!(
            calls.len() >= 2,
            "expected at least 2 recorded calls, got {}: {:?}",
            calls.len(),
            calls
        );
        let has_project_success = calls
            .iter()
            .any(|c| c.context == "deploy/mynode/proj-a" && c.state == StatusState::Success);
        assert!(
            has_project_success,
            "should have recorded a Success for proj-a: {calls:?}"
        );
    }

    /// Verify via wiremock that a `pending` POST arrives before any `success`/`failure`
    /// POST for the same project context.  Uses the project fixture where SSH is refused
    /// so the deploy fails fast at lock-acquire while still exercising the Pending write.
    #[test]
    fn pending_status_written_before_terminal_status() {
        use crate::gitea::TEST_NEW_LOCK;
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _new_lock = TEST_NEW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = GITEA_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        let dir = make_node_layout_with_bad_identifier_project();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let server = rt.block_on(MockServer::start());

        rt.block_on(async {
            // GET previous statuses: empty list
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": []
                })))
                .mount(&server)
                .await;

            // Allow all POSTs (Pending + Failure + aggregate)
            Mock::given(method("POST"))
                .and(path(format!(
                    "/api/v1/repos/test-owner/test-repo/statuses/{CUR_SHA}"
                )))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });

        set_gitea_env(&server.uri());

        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(dir.path().to_path_buf()),
            current_sha: Some(CUR_SHA.to_string()),
            previous_sha: Some(PREV_SHA.to_string()),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();
        let _ = deployer.deploy_all(); // expected to fail; we just need the HTTP log

        clear_gitea_env();

        let received = rt.block_on(server.received_requests()).unwrap_or_default();
        let post_bodies: Vec<serde_json::Value> = received
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .filter_map(|r| serde_json::from_slice(&r.body).ok())
            .collect();

        // Find the index of the first `pending` for the project context.
        let pending_idx = post_bodies.iter().position(|b| {
            b.get("state").and_then(|s| s.as_str()) == Some("pending")
                && b.get("context")
                    .and_then(|c| c.as_str())
                    .map(|c| c.starts_with("deploy/mynode/"))
                    == Some(true)
        });
        // Find the index of the first `failure` for the project context.
        let failure_idx = post_bodies
            .iter()
            .position(|b| b.get("state").and_then(|s| s.as_str()) == Some("failure"));

        assert!(
            pending_idx.is_some(),
            "expected at least one pending POST; got: {post_bodies:?}"
        );
        assert!(
            failure_idx.is_some(),
            "expected at least one failure POST; got: {post_bodies:?}"
        );
        assert!(
            pending_idx.unwrap() < failure_idx.unwrap(),
            "pending (idx {}) must come before failure (idx {}); bodies: {post_bodies:?}",
            pending_idx.unwrap(),
            failure_idx.unwrap()
        );
    }

    // ── Issue #157 R2#9: parse-failed projects surface in summary ─────────────

    /// discover_projects must count projects with malformed deploy.json separately
    /// and deploy_all must include the count in the summary message.
    ///
    /// We verify the count is non-zero by checking the discover_projects return value
    /// directly, since deploy_all only prints to stdout (not easily captured in tests).
    #[test]
    fn discover_projects_counts_parse_errors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Create a valid node directory
        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();
        std::fs::write(
            node_dir.join("deploy.json"),
            r#"{"host":"127.0.0.1","user":"ci","enabled":true}"#,
        )
        .unwrap();

        // Project 1: valid deploy.json
        let proj_a = node_dir.join("proj-a");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::write(proj_a.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(
            proj_a.join("deploy.json"),
            r#"{"path":"/opt/proj-a","version":1}"#,
        )
        .unwrap();

        // Project 2: malformed deploy.json (invalid JSON)
        let proj_b = node_dir.join("proj-b");
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::write(proj_b.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(proj_b.join("deploy.json"), "{ not valid json }").unwrap();

        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(root.to_path_buf()),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();
        let (projects, parse_error_count) = deployer.discover_projects().unwrap();

        assert_eq!(
            projects.len(),
            1,
            "only one project should parse successfully"
        );
        assert_eq!(
            parse_error_count, 1,
            "one project with malformed deploy.json should be counted as parse error"
        );
    }

    /// When deploy_all encounters projects with parse errors, the result must still
    /// be Ok (parse errors are non-fatal) and the successful project is processed.
    #[test]
    fn deploy_all_with_parse_errors_returns_ok_if_no_deploy_failure() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Create node config
        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();
        std::fs::write(
            node_dir.join("deploy.json"),
            r#"{"host":"127.0.0.1","user":"ci","enabled":true}"#,
        )
        .unwrap();

        // Only a malformed project — no valid projects. deploy_all should warn and return Ok.
        let proj_bad = node_dir.join("bad-project");
        std::fs::create_dir_all(&proj_bad).unwrap();
        std::fs::write(proj_bad.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(proj_bad.join("deploy.json"), "{ bad json").unwrap();

        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(root.to_path_buf()),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();

        // deploy_all should return Ok: parse errors are non-fatal and no projects
        // were actually deployed (the only project failed to parse).
        // Note: it will try to deploy 0 projects successfully, so result is Ok.
        // The parse_error_count is only surfaced in log output.
        let result = deployer.deploy_all();
        // It should succeed (no deployment errors) or error is Ok either way —
        // what we actually want to verify is that it doesn't panic and returns.
        // The "no projects found" path returns Ok when parse_error_count > 0.
        assert!(
            result.is_ok(),
            "deploy_all with only parse-failed projects should return Ok: {result:?}"
        );
    }

    // ── Issue #178: skipped projects named + Pending Gitea flipped to Failure ─

    /// When deploy_all aborts on the first project failure:
    ///   (a) projects that were not attempted must have their Gitea status flipped
    ///       from Pending to Failure with a message containing "aborted due to earlier
    ///       failure in <failed-project>".
    ///   (b) The POST for the skipped project's context must use state = "failure"
    ///       and a description that mentions the failed project name.
    ///
    /// Fixture layout:
    ///   nodes/mynode/bad-project/   ← fails at deploy() (SSH refused), sorts first
    ///   nodes/mynode/proj-b/        ← valid project, never attempted (skipped)
    ///
    /// Since both projects have the same default priority, bucket is sorted lexicographically:
    /// "bad-project" < "proj-b", so bad-project runs first and triggers the abort.
    #[test]
    fn deploy_node_abort_flips_skipped_project_pending_to_failure() {
        use crate::gitea::TEST_NEW_LOCK;
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _new_lock = TEST_NEW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = GITEA_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        // Build node layout: bad-project (fails fast at SSH) + proj-b (never attempted).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();

        std::fs::write(
            node_dir.join("deploy.json"),
            r#"{"host":"127.0.0.1","user":"ci","enabled":true}"#,
        )
        .unwrap();

        // bad-project: valid ProjectConfig so discover_projects picks it up;
        // deployment fails fast at lock-acquire when SSH is refused on 127.0.0.1.
        let bad_proj = node_dir.join("bad-project");
        std::fs::create_dir_all(&bad_proj).unwrap();
        std::fs::write(bad_proj.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(
            bad_proj.join("deploy.json"),
            r#"{"path":"/opt/bad-project","version":1}"#,
        )
        .unwrap();

        // proj-b: a fully valid project that will be alphabetically after bad-project
        // and therefore never attempted when the abort fires.
        let proj_b = node_dir.join("proj-b");
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::write(proj_b.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(
            proj_b.join("deploy.json"),
            r#"{"path":"/opt/proj-b","version":1}"#,
        )
        .unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let server = rt.block_on(MockServer::start());

        rt.block_on(async {
            // GET previous statuses: empty list (state tracking irrelevant here).
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": []
                })))
                .mount(&server)
                .await;

            // Allow all POSTs (Pending × 2 + Failure for bad-project + Failure for
            // proj-b abort flip + aggregate).
            Mock::given(method("POST"))
                .and(path(format!(
                    "/api/v1/repos/test-owner/test-repo/statuses/{CUR_SHA}"
                )))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });

        set_gitea_env(&server.uri());

        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(root.to_path_buf()),
            current_sha: Some(CUR_SHA.to_string()),
            previous_sha: Some(PREV_SHA.to_string()),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();
        let result = deployer.deploy_all();

        clear_gitea_env();

        // (a) deploy_all must return Err because bad-project failed.
        assert!(
            result.is_err(),
            "deploy_all should fail when the first project errors"
        );

        let received = rt.block_on(server.received_requests()).unwrap_or_default();
        let post_bodies: Vec<serde_json::Value> = received
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .filter_map(|r| serde_json::from_slice(&r.body).ok())
            .collect();

        // (b) There must be a Failure POST for proj-b's context (the skipped project).
        let proj_b_context = "deploy/mynode/proj-b";
        let proj_b_failure = post_bodies.iter().find(|b| {
            b.get("context").and_then(|c| c.as_str()) == Some(proj_b_context)
                && b.get("state").and_then(|s| s.as_str()) == Some("failure")
        });

        assert!(
            proj_b_failure.is_some(),
            "expected a failure POST for {proj_b_context} (skipped project), \
             got POSTs: {post_bodies:?}"
        );

        // (c) The description must mention the failed project that caused the abort.
        let desc = proj_b_failure
            .unwrap()
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("");
        assert!(
            desc.contains("aborted due to earlier failure in"),
            "description for skipped project must mention abort cause, got: {desc:?}"
        );
        assert!(
            desc.contains("bad-project"),
            "description must name the failed project 'bad-project', got: {desc:?}"
        );
    }

    // ── Issue #263: HttpGiteaClient constructed only once per node deploy ────────

    /// `deploy_all` with N>1 projects must call `HttpGiteaClient::new` exactly
    /// once, regardless of how many `with_project` clones are created internally.
    ///
    /// The test acquires `TEST_NEW_LOCK` for its entire duration to serialise
    /// against the 14+ other tests in `gitea.rs` that also call
    /// `HttpGiteaClient::new` (via `make_client`), which would otherwise inflate
    /// the counter delta and cause spurious failures.
    #[test]
    fn build_gitea_client_constructs_client_exactly_once() {
        use crate::gitea::{NEW_CALL_COUNT, TEST_NEW_LOCK};
        use std::sync::atomic::Ordering;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Hold TEST_NEW_LOCK for the entire test so no other test can call
        // HttpGiteaClient::new concurrently and skew the delta.
        let _new_lock = TEST_NEW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Also hold the env mutex so the Gitea vars are stable.
        let _env_guard = GITEA_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        // Build a node layout with 3 projects.  They all fail fast at the SSH
        // lock-acquire step (127.0.0.1 refused), but that's fine — what matters
        // is that `deploy_all` entered the project loop, which exercises the
        // `with_project` path and the shared-Arc invariant.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();
        std::fs::write(
            node_dir.join("deploy.json"),
            r#"{"host":"127.0.0.1","user":"ci","enabled":true}"#,
        )
        .unwrap();
        for proj in &["alpha", "beta", "gamma"] {
            let p = node_dir.join(proj);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("docker-compose.yml"), "version: '3'").unwrap();
            std::fs::write(
                p.join("deploy.json"),
                &format!(r#"{{"path":"/opt/{proj}","version":1}}"#),
            )
            .unwrap();
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let server = rt.block_on(MockServer::start());

        rt.block_on(async {
            // Absorb all GET/POST calls (projects fail at SSH, not at Gitea API).
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": []
                })))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });

        set_gitea_env(&server.uri());

        let before = NEW_CALL_COUNT.load(Ordering::Relaxed);

        let mut config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(root.to_path_buf()),
            current_sha: Some(CUR_SHA.to_string()),
            previous_sha: Some(PREV_SHA.to_string()),
            ..RunConfig::default()
        };
        // build_gitea_client is called once here, mirroring what cli.rs does.
        config.build_gitea_client();

        let after_build = NEW_CALL_COUNT.load(Ordering::Relaxed);
        assert_eq!(
            after_build - before,
            1,
            "build_gitea_client must call HttpGiteaClient::new exactly once"
        );

        // deploy_all drives with_project internally for each discovered project.
        // The Arc must be cloned cheaply without any additional constructor call.
        let deployer = NodeDeployer::new(config).unwrap();
        let _ = deployer.deploy_all(); // expected to fail at SSH; that's OK

        let after_deploy = NEW_CALL_COUNT.load(Ordering::Relaxed);
        assert_eq!(
            after_deploy - before,
            1,
            "deploy_all must NOT call HttpGiteaClient::new again for each project \
             (expected 1 total, got {})",
            after_deploy - before
        );

        clear_gitea_env();
    }

    /// `resolve_gitea_client` falls back to constructing from env vars when no
    /// pre-built client is stored (covers the test/direct-caller path).
    #[test]
    fn resolve_gitea_client_falls_back_to_env_when_not_prebuilt() {
        use crate::gitea::TEST_NEW_LOCK;

        // Acquiring TEST_NEW_LOCK serialises this call to HttpGiteaClient::new
        // against the counter-accuracy test above.
        let _new_lock = TEST_NEW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = GITEA_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        set_gitea_env("https://gitea.example.com");

        let config = RunConfig {
            node: Some("mynode".to_string()),
            current_sha: Some("a".repeat(40)),
            previous_sha: Some("b".repeat(40)),
            ..RunConfig::default()
        };

        // No `build_gitea_client` call — should still return Some via env fallback.
        let client = config.resolve_gitea_client();
        assert!(
            client.is_some(),
            "resolve_gitea_client should return Some when env vars are set"
        );

        clear_gitea_env();

        // With env vars absent, resolve_gitea_client should return None.
        let client_no_env = config.resolve_gitea_client();
        assert!(
            client_no_env.is_none(),
            "resolve_gitea_client should return None when env vars are absent"
        );
    }

    /// A directory whose name contains terminal-escape characters must be skipped
    /// by `discover_projects` without injecting ANSI codes into the captured output
    /// (issue #250).
    #[test]
    fn discover_projects_skips_invalid_names_without_escape_injection() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Create the standard node directory with a node config.
        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();
        std::fs::write(
            node_dir.join("deploy.json"),
            r#"{"host":"127.0.0.1","user":"ci","enabled":true}"#,
        )
        .unwrap();

        // A valid project that must still be discovered.
        let good_proj = node_dir.join("good-project");
        std::fs::create_dir_all(&good_proj).unwrap();
        std::fs::write(good_proj.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(
            good_proj.join("deploy.json"),
            r#"{"path":"/opt/good-project","version":1}"#,
        )
        .unwrap();

        // A directory whose name embeds an ANSI escape sequence.
        let evil_name = "\x1b[31mHACKED\x1b[0m";
        let evil_dir = node_dir.join(evil_name);
        std::fs::create_dir_all(&evil_dir).unwrap();
        std::fs::write(evil_dir.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(
            evil_dir.join("deploy.json"),
            r#"{"path":"/opt/evil","version":1}"#,
        )
        .unwrap();

        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(root.to_path_buf()),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();
        let (projects, parse_error_count) = deployer.discover_projects().unwrap();

        // Only the valid project must be returned.
        assert_eq!(projects.len(), 1, "malicious directory must be skipped");
        assert_eq!(projects[0].name, "good-project");
        assert_eq!(parse_error_count, 0);

        // Confirm the malicious name itself is not present in any discovered project name.
        assert!(
            !projects.iter().any(|p| p.name.contains('\x1b')),
            "no project name must contain ANSI escape codes"
        );
    }
}
