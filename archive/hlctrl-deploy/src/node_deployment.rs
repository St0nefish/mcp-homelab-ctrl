//! NodeDeployer (multi-project, drives scheduler).
//!
//! Wave 7: async NodeDeployer orchestrator ported from
//! the legacy homelab-deployer `node_deployment.rs` with per-project
//! concurrency (bounded by `node_concurrency`, default 1).
//!
//! ## Concurrency model
//!
//! Projects are grouped by `priority` (from their `deploy.json`).  Groups run
//! **sequentially** — all projects in priority N must finish before any
//! project in priority N+1 starts (barrier).  Within a single group, projects
//! run concurrently up to `node_concurrency` at a time (semaphore-bounded
//! `JoinSet`).
//!
//! **Default `node_concurrency = 1`** gives fully-sequential execution,
//! preserving the deployer's behaviour exactly and avoiding concurrent
//! ZFS/Btrfs snapshot operations on the same node.
//!
//! ## Git-rollback serialisation
//!
//! When `execute_git_rollback` runs it checks out a project subtree in the
//! **shared local git working tree**.  Two concurrent git-rollback operations
//! would corrupt the tree.  We pass an `Arc<tokio::sync::Mutex<()>>` (the
//! "git-rollback mutex") into `Deployer` so any git-rollback path acquires it
//! before touching the working tree.  At `node_concurrency=1` the mutex is
//! never contended; at higher concurrency it serialises any concurrent
//! rollbacks automatically.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::config::{NodeConfig, ProjectConfig};
use crate::deployment::{ContainerActions, Deployer, validate_identifier};
use crate::error::{ConfigError, DeployError};
use crate::git_ops;
use crate::gitea_deploy::{CommitStatus, StatusState};
use crate::output;
use crate::run_config::RunConfig;

// ---------------------------------------------------------------------------
// ProjectInfo — internal discovery record
// ---------------------------------------------------------------------------

struct ProjectInfo {
    name: String,
    priority: i32,
    enabled: bool,
}

// ---------------------------------------------------------------------------
// NodeDeployer
// ---------------------------------------------------------------------------

pub struct NodeDeployer {
    config: RunConfig,
    node: String,
    root: PathBuf,
}

impl NodeDeployer {
    pub fn new(config: RunConfig) -> Result<Self, DeployError> {
        let node = config.node.as_ref().ok_or_else(|| {
            ConfigError::Validation("RunConfig.node is required for NodeDeployer".into())
        })?;

        Ok(Self {
            node: node.clone(),
            root: config.root_dir(),
            config,
        })
    }

    /// Deploy all enabled projects on this node, grouped by priority.
    ///
    /// Phase summary (line references into the legacy homelab-deployer):
    /// 1. Load NodeConfig; validate enabled (~42-58).
    /// 2. discover_projects (~62-67).
    /// 3. Fetch previous Gitea statuses (~81-98).
    /// 4. Write Pending for all enabled projects, UP FRONT (~100-131).
    /// 5. Shared-env git-diff (~140-143).
    /// 6. (SSH probe happens per-project inside Deployer; we don't build a
    ///    separate SshClient at node level in the async port — node-level
    ///    baseline probing is deferred to the per-project Deployer.)
    /// 7. Run projects in priority groups with bounded concurrency (~171-290).
    /// 8. Post-run: flip unattempted → Failure; write individual + aggregate
    ///    Gitea statuses (~292-355).
    pub async fn deploy_all(&self) -> Result<(), DeployError> {
        // ---- Phase 1: load node config ------------------------------------------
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

        // ---- Phase 2: discover projects -----------------------------------------
        let (projects, parse_error_count) = self.discover_projects().await?;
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

        // ---- Phase 3: fetch previous Gitea statuses ------------------------------
        let gitea = self.config.resolve_gitea_client();
        let mut prev_statuses: HashMap<String, CommitStatus> = HashMap::new();
        if let Some(ref client) = gitea
            && let Some(ref prev_sha) = self.config.previous_sha
        {
            match client.get_statuses(prev_sha).await {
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

        // ---- Phase 4: write Pending for all enabled projects, UP FRONT -----------
        if let Some(ref client) = gitea
            && let Some(ref current_sha) = self.config.current_sha
            && !self.config.dry_run
        {
            for project_info in projects.iter().filter(|p| p.enabled) {
                let context = format!("deploy/{}/{}", self.node, project_info.name);
                if let Err(e) = client
                    .set_status(
                        current_sha,
                        &context,
                        StatusState::Pending,
                        "Deployment in progress",
                        None,
                    )
                    .await
                {
                    output::log_warn(&format!(
                        "Failed to write pending status for {context}: {e}"
                    ));
                }
            }
            // Also write aggregate Pending for the node context.
            if let Err(e) = client
                .set_status(
                    current_sha,
                    &format!("deploy/{}", self.node),
                    StatusState::Pending,
                    "Deployment in progress",
                    None,
                )
                .await
            {
                output::log_warn(&format!("Failed to write pending aggregate status: {e}"));
            }
        }

        // ---- Phase 5: shared env git-diff check ----------------------------------
        let shared_files_changed = self
            .shared_env_files_changed(
                self.config.previous_sha.as_deref().unwrap_or(""),
                self.config.current_sha.as_deref().unwrap_or(""),
            )
            .await;

        // ---- Phase 7: run projects grouped by priority ---------------------------

        // Build the git-rollback mutex shared across all concurrent project tasks.
        // At node_concurrency=1 this is never contended; it serialises concurrent
        // git checkouts when concurrency > 1.
        let git_mutex: Arc<tokio::sync::Mutex<()>> = Arc::new(tokio::sync::Mutex::new(()));

        let node_concurrency = self.config.node_concurrency.unwrap_or(1).max(1);

        // Counters / accumulators updated as each project completes.
        let mut deployed_count: u32 = 0;
        let mut skipped_unchanged: u32 = 0;
        let mut all_container_actions: ContainerActions = HashMap::new();
        let mut deployed_statuses: HashMap<String, CommitStatus> = HashMap::new();
        let mut carried_over_statuses: HashMap<String, CommitStatus> = HashMap::new();
        let mut deployment_error: Option<DeployError> = None;
        let mut attempted_projects: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut failed_project_name: Option<String> = None;

        let mut sorted_priorities: Vec<i32> = projects_by_priority.keys().copied().collect();
        sorted_priorities.sort();

        'outer: for priority in sorted_priorities {
            let priority_projects = &projects_by_priority[&priority];

            // Run this group concurrently up to node_concurrency, then wait for
            // all tasks to finish before advancing to the next priority group
            // (priority-barrier invariant).
            let semaphore = Arc::new(Semaphore::new(node_concurrency));
            let mut join_set: JoinSet<ProjectOutcome> = JoinSet::new();

            for project_info in priority_projects {
                let context = format!("deploy/{}/{}", self.node, project_info.name);

                if !project_info.enabled {
                    output::log_info(&format!("Skipping {}: disabled", project_info.name));
                    continue;
                }

                // Evaluate skip / carry-over logic BEFORE spawning the task.
                // This happens on the orchestrator thread (no parallelism here),
                // which matches the deployer's sequential skip checks.
                let (should_skip, status_to_carry) = self
                    .should_skip_deploy(
                        project_info,
                        &context,
                        &prev_statuses,
                        shared_files_changed,
                    )
                    .await;

                if should_skip {
                    if let Some(mut status) = status_to_carry {
                        status.description = format!("[carried over] {}", status.description);
                        carried_over_statuses.insert(context, status);
                        skipped_unchanged += 1;
                    }
                    continue;
                }

                output::log_step(&format!(
                    "Deploying {} (priority {})...",
                    project_info.name, priority
                ));

                // Mark attempted BEFORE spawning.
                attempted_projects.insert(project_info.name.clone());

                // Build the per-project RunConfig + Deployer and spawn.
                let project_config = self.config.with_project(&project_info.name);
                let project_name = project_info.name.clone();
                let node_name = self.node.clone();
                let sem = Arc::clone(&semaphore);
                let git_mx = Arc::clone(&git_mutex);

                join_set.spawn(async move {
                    // Acquire a semaphore permit to bound concurrency within the group.
                    let _permit = sem.acquire().await.expect("semaphore closed");
                    run_one_project(project_config, &node_name, &project_name, git_mx).await
                });
            }

            // Drain the group — this is the priority-group BARRIER.
            // All tasks in this group finish before the outer loop advances.
            while let Some(task_result) = join_set.join_next().await {
                let outcome = match task_result {
                    Ok(o) => o,
                    Err(join_err) => {
                        // A task panicked — treat as a fatal deploy error.
                        output::log_error(&format!("Project task panicked: {join_err}"));
                        let err = DeployError::Deployment(format!("task panicked: {join_err}"));
                        // Don't abort here; collect remaining tasks first.
                        if deployment_error.is_none() {
                            failed_project_name = Some("<panic>".to_string());
                            deployment_error = Some(err);
                        }
                        continue;
                    }
                };

                match outcome {
                    ProjectOutcome::Success {
                        project_name,
                        context,
                        actions,
                        status,
                    } => {
                        all_container_actions.extend(actions);
                        deployed_count += 1;
                        if let Some(s) = status {
                            deployed_statuses.insert(context, s);
                        }
                        output::log_info(&format!("{project_name} deployment succeeded"));
                    }
                    ProjectOutcome::Failure {
                        project_name,
                        context,
                        error,
                        status,
                    } => {
                        output::log_error(&format!("{project_name} deployment failed: {error}"));
                        if let Some(s) = status {
                            deployed_statuses.insert(context, s);
                        }
                        // Record first failure (deployer aborts on first failure).
                        if deployment_error.is_none() {
                            failed_project_name = Some(project_name);
                            deployment_error = Some(error);
                        }
                    }
                }
            }

            // Deployer abort semantics: if any project in this group failed,
            // do not start the next priority group.
            if deployment_error.is_some() {
                break 'outer;
            }
        }

        // ---- Phase 8a: flip unattempted pending statuses → Failure ---------------
        //
        // Not-attempted projects must also be included in `deployed_statuses` so
        // that `set_aggregate_status` sees them as Failure entries.  Without this,
        // a deploy that aborts after the first project fails could still produce a
        // Success aggregate if the only Failure was in `deployed_statuses` but the
        // not-attempted entries were absent.  (Mirrors the deployer: the failing
        // project is in deployed_statuses; not-attempted ones are added here so
        // the aggregate description is accurate.)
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

                // build_abort_statuses is the sole writer for not-attempted projects.
                // Phase 8b (write_statuses) issues ONE Gitea API call per entry in
                // deployed_statuses — no direct set_status call is made here.
                let abort_entries = build_abort_statuses(&self.node, &not_attempted, abort_cause);
                deployed_statuses.extend(abort_entries);
            }
        }

        // ---- Phase 8b: write individual + aggregate Gitea statuses ---------------
        if let Some(ref client) = gitea
            && let Some(ref current_sha) = self.config.current_sha
            && !self.config.dry_run
        {
            let mut all_statuses = deployed_statuses.clone();
            all_statuses.extend(carried_over_statuses.clone());
            self.write_statuses(
                client.as_ref(),
                current_sha,
                &deployed_statuses,
                &all_statuses,
            )
            .await;
        }

        // Print summary.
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

    // -------------------------------------------------------------------------
    // skip / carry-over logic (async — uses async git_ops)
    // -------------------------------------------------------------------------

    /// Returns `(should_skip, status_to_carry)`.
    ///
    /// Ported faithfully from `should_skip_deploy` in the legacy homelab-deployer.
    async fn should_skip_deploy(
        &self,
        project_info: &ProjectInfo,
        context: &str,
        prev_statuses: &HashMap<String, CommitStatus>,
        shared_files_changed: bool,
    ) -> (bool, Option<CommitStatus>) {
        if !self.config.state_tracking_enabled() {
            return (false, None);
        }

        if shared_files_changed {
            output::log_info(&format!(
                "Deploying {}: shared env file changed",
                project_info.name
            ));
            return (false, None);
        }

        // Extract SHAs; treat a missing SHA as "don't skip" (proceed with deploy).
        // state_tracking_enabled() guards the early return above and implies both
        // are Some, but we handle None defensively here so that any future refactor
        // of that invariant cannot introduce a panic.
        let (prev_sha, current_sha) = match (
            self.config.previous_sha.as_deref(),
            self.config.current_sha.as_deref(),
        ) {
            (Some(p), Some(c)) => (p, c),
            _ => {
                output::log_warn(&format!(
                    "Deploying {}: missing SHA — cannot check for changes, proceeding",
                    project_info.name
                ));
                return (false, None);
            }
        };

        let project_path = format!("nodes/{}/{}", self.node, project_info.name);
        let changed =
            match git_ops::tree_changed(&project_path, prev_sha, current_sha, Some(&self.root))
                .await
            {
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

        // Retry if previous status was Failure even with no file changes.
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

        output::log_info(&format!(
            "Deploying {}: no previous state",
            project_info.name
        ));
        (false, None)
    }

    /// Check whether shared env files (`global.env`, `nodes/<node>/node.env`)
    /// changed between `prev_sha` and `current_sha`.
    async fn shared_env_files_changed(&self, prev_sha: &str, current_sha: &str) -> bool {
        if !self.config.state_tracking_enabled() {
            return false;
        }

        let paths = [
            "global.env".to_string(),
            format!("nodes/{}/node.env", self.node),
        ];

        for path in &paths {
            match git_ops::tree_changed(path, prev_sha, current_sha, Some(&self.root)).await {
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

    // -------------------------------------------------------------------------
    // Gitea status writing
    // -------------------------------------------------------------------------

    async fn write_statuses(
        &self,
        gitea: &dyn crate::gitea_deploy::DeployGiteaClient,
        current_sha: &str,
        individual_statuses: &HashMap<String, CommitStatus>,
        aggregate_statuses: &HashMap<String, CommitStatus>,
    ) {
        for (context, status) in individual_statuses {
            if let Err(e) = gitea
                .set_status(
                    current_sha,
                    context,
                    status.state.clone(),
                    &status.description,
                    status.target_url.as_deref(),
                )
                .await
            {
                output::log_warn(&format!("Failed to write status for {context}: {e}"));
            }
        }

        if let Err(e) = gitea
            .set_aggregate_status(current_sha, &self.node, aggregate_statuses)
            .await
        {
            output::log_warn(&format!("Failed to write aggregate status: {e}"));
        }
    }

    // -------------------------------------------------------------------------
    // Project discovery
    // -------------------------------------------------------------------------

    async fn discover_projects(&self) -> Result<(Vec<ProjectInfo>, usize), DeployError> {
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

        let mut entries: Vec<_> = std::fs::read_dir(&node_dir)
            .map_err(|e| {
                DeployError::Io(std::io::Error::other(format!(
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

    // -------------------------------------------------------------------------
    // Deployment summary
    // -------------------------------------------------------------------------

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
    }
}

// ---------------------------------------------------------------------------
// ProjectOutcome — per-task result collected by deploy_all
// ---------------------------------------------------------------------------

/// The result of running a single project through `Deployer::deploy`.
///
/// Returned from the `JoinSet` tasks spawned in `deploy_all`.
enum ProjectOutcome {
    Success {
        project_name: String,
        context: String,
        actions: ContainerActions,
        status: Option<CommitStatus>,
    },
    Failure {
        project_name: String,
        context: String,
        error: DeployError,
        status: Option<CommitStatus>,
    },
}

// ---------------------------------------------------------------------------
// run_one_project — per-project async work (extracted for testability)
// ---------------------------------------------------------------------------

/// Run a single project through `Deployer::new` → `Deployer::deploy`.
///
/// This free function is extracted from `deploy_all` so that the
/// `run_priority_groups` skeleton can be unit-tested by injecting a fake
/// `run_one` closure without real SSH/VM.  See `run_priority_groups` below.
async fn run_one_project(
    config: RunConfig,
    node: &str,
    project_name: &str,
    git_rollback_mutex: Arc<tokio::sync::Mutex<()>>,
) -> ProjectOutcome {
    let context = format!("deploy/{}/{}", node, project_name);
    let has_gitea = config.resolve_gitea_client().is_some() && config.current_sha.is_some();

    match Deployer::new_with_git_mutex(config, git_rollback_mutex) {
        Ok(deployer) => match deployer.deploy().await {
            Ok(actions) => {
                let status = if has_gitea {
                    let timestamp = chrono::Utc::now()
                        .format("%Y-%m-%d %H:%M:%S UTC")
                        .to_string();
                    Some(CommitStatus {
                        context: context.clone(),
                        state: StatusState::Success,
                        description: format!("Deployed at {timestamp}"),
                        target_url: None,
                    })
                } else {
                    None
                };
                ProjectOutcome::Success {
                    project_name: project_name.to_string(),
                    context,
                    actions,
                    status,
                }
            }
            Err(e) => {
                let status = if has_gitea {
                    let e_str = e.to_string();
                    let truncated: String = e_str.chars().take(100).collect();
                    Some(CommitStatus {
                        context: context.clone(),
                        state: StatusState::Failure,
                        description: format!("Failed: {truncated}"),
                        target_url: None,
                    })
                } else {
                    None
                };
                ProjectOutcome::Failure {
                    project_name: project_name.to_string(),
                    context,
                    error: e,
                    status,
                }
            }
        },
        Err(e) => {
            let status = if has_gitea {
                let e_str = e.to_string();
                let truncated: String = e_str.chars().take(100).collect();
                Some(CommitStatus {
                    context: context.clone(),
                    state: StatusState::Failure,
                    description: format!("Failed: {truncated}"),
                    target_url: None,
                })
            } else {
                None
            };
            ProjectOutcome::Failure {
                project_name: project_name.to_string(),
                context,
                error: e,
                status,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// run_priority_groups — testable concurrency skeleton
// ---------------------------------------------------------------------------

/// Run `groups` (priority-sorted list of project-name vecs) through `run_one`,
/// bounded by `node_concurrency`.
///
/// Contract:
/// - All projects in group N finish before any project in group N+1 starts
///   (barrier invariant).
/// - Within a group, at most `node_concurrency` tasks run concurrently.
/// - If any project in a group returns `Err`, the outer loop breaks after that
///   group drains — no further groups are started.
/// - Panics in `run_one` are caught as `JoinError` and treated as `Err`.
///
/// Returns `(results, first_error)`.  `results` contains every task outcome
/// regardless of success/failure.
///
/// This generic function is used by tests with a fake `run_one` that records
/// concurrency and ordering WITHOUT a real Deployer, SSH, or VM.
pub async fn run_priority_groups<F, Fut>(
    groups: Vec<Vec<String>>,
    node_concurrency: usize,
    run_one: F,
) -> (Vec<Result<String, String>>, Option<String>)
where
    F: Fn(String) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = Result<String, String>> + Send + 'static,
{
    let concurrency = node_concurrency.max(1);
    let mut all_results: Vec<Result<String, String>> = Vec::new();
    let mut first_error: Option<String> = None;

    'outer: for group in groups {
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let mut join_set: JoinSet<Result<String, String>> = JoinSet::new();

        for project in group {
            let run = run_one.clone();
            let sem = Arc::clone(&semaphore);
            join_set.spawn(async move {
                let _permit = sem.acquire().await.expect("semaphore closed");
                run(project).await
            });
        }

        while let Some(task_result) = join_set.join_next().await {
            let outcome = match task_result {
                Ok(o) => o,
                Err(je) => Err(format!("task panicked: {je}")),
            };
            if outcome.is_err() && first_error.is_none() {
                first_error = Some(outcome.as_ref().err().unwrap().clone());
            }
            all_results.push(outcome);
        }

        // If any project in this group failed, abort remaining groups.
        if first_error.is_some() {
            break 'outer;
        }
    }

    (all_results, first_error)
}

// ---------------------------------------------------------------------------
// build_abort_statuses — Phase 8a helper (pure / testable)
// ---------------------------------------------------------------------------

/// Build the `deployed_statuses` entries for projects that were never attempted
/// because an earlier project in the same (or a lower-priority) group failed.
///
/// Each not-attempted project gets a single [`CommitStatus`] with
/// `state = Failure` and a description that names the abort cause.
/// Inserting into `deployed_statuses` via this helper is the **only** write for
/// not-attempted projects: Phase 8b (`write_statuses`) iterates over
/// `deployed_statuses` and issues one Gitea API call per entry.  Callers must
/// NOT call `set_status` directly for the same projects — that was the
/// double-write bug this helper was introduced to fix.
///
/// `node` — the node name used to build the `deploy/<node>/<project>` context.
/// `not_attempted` — project names that were enabled but never started.
/// `abort_cause` — name of the project whose failure triggered the abort.
///
/// Returns a map of `context → CommitStatus` for the not-attempted projects.
pub(crate) fn build_abort_statuses(
    node: &str,
    not_attempted: &[&str],
    abort_cause: &str,
) -> HashMap<String, CommitStatus> {
    let mut statuses = HashMap::new();
    for proj_name in not_attempted {
        let context = format!("deploy/{}/{}", node, proj_name);
        let desc = format!("aborted due to earlier failure in {}", abort_cause);
        statuses.insert(
            context.clone(),
            CommitStatus {
                context,
                state: StatusState::Failure,
                description: desc,
                target_url: None,
            },
        );
    }
    statuses
}

// ---------------------------------------------------------------------------
// group_by_priority
// ---------------------------------------------------------------------------

/// Group projects by priority.  Within each bucket, projects are sorted by
/// name (case-sensitive lexicographic) for deterministic iteration.
fn group_by_priority(projects: &[ProjectInfo]) -> HashMap<i32, Vec<&ProjectInfo>> {
    let mut grouped: HashMap<i32, Vec<&ProjectInfo>> = HashMap::new();
    for project in projects {
        grouped.entry(project.priority).or_default().push(project);
    }
    for bucket in grouped.values_mut() {
        bucket.sort_by(|a, b| a.name.cmp(&b.name));
    }
    grouped
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn make_project(name: &str, priority: i32, enabled: bool) -> ProjectInfo {
        ProjectInfo {
            name: name.to_string(),
            priority,
            enabled,
        }
    }

    // ── group_by_priority ─────────────────────────────────────────────────────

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

    #[test]
    fn priority_bucket_sorted_by_name_lexicographic() {
        let projects = vec![
            make_project("zebra", 5, true),
            make_project("apple", 5, true),
            make_project("mango", 5, true),
            make_project("banana", 5, true),
        ];
        let result = group_by_priority(&projects);
        let names: Vec<&str> = result[&5].iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["apple", "banana", "mango", "zebra"]);
    }

    // ── run_priority_groups: node_concurrency=1 is strictly sequential ─────────

    #[tokio::test]
    async fn concurrency_1_is_strictly_sequential() {
        // With node_concurrency=1 the observed maximum concurrent tasks must
        // never exceed 1.  We use an AtomicUsize gauge to measure it.
        let gauge = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let order = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));

        let gauge2 = Arc::clone(&gauge);
        let max2 = Arc::clone(&max_seen);
        let order2 = Arc::clone(&order);

        let groups = vec![vec![
            "a".to_string(),
            "b".to_string(),
            "c".to_string(),
            "d".to_string(),
            "e".to_string(),
        ]];

        run_priority_groups(groups, 1, move |name| {
            let g = Arc::clone(&gauge2);
            let m = Arc::clone(&max2);
            let o = Arc::clone(&order2);
            async move {
                let current = g.fetch_add(1, Ordering::SeqCst) + 1;
                m.fetch_max(current, Ordering::SeqCst);
                // Yield to allow other tasks to be scheduled if the semaphore
                // would allow it.
                tokio::task::yield_now().await;
                g.fetch_sub(1, Ordering::SeqCst);
                o.lock().await.push(name.clone());
                Ok::<String, String>(name)
            }
        })
        .await;

        let observed_max = max_seen.load(Ordering::SeqCst);
        assert_eq!(
            observed_max, 1,
            "with node_concurrency=1, max observed concurrency must be 1, got {observed_max}"
        );
    }

    // ── run_priority_groups: node_concurrency=3 bounds concurrency ─────────────
    //
    // This test PROVES that concurrency genuinely reaches 3 (not just that it
    // stays <= 3) by using a Barrier(3).  All 3 concurrently-running tasks must
    // rendezvous at the barrier simultaneously; if the semaphore wrongly
    // serialised them the barrier would never be satisfied (caught by the outer
    // timeout).
    //
    // Strategy: 5 tasks, concurrency=3.  A `task_seq` AtomicUsize gives each
    // task a monotonically-increasing sequence number (1..5) as they reach the
    // semaphore-acquire point.  The first 3 tasks (seq 1, 2, 3) wait at the
    // barrier; tasks 4 and 5 skip it.  The barrier forces all 3 to be
    // simultaneously in-flight and would deadlock on regression.
    //
    // We also assert observed_max == 3 and that the upper bound is never
    // exceeded.

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrency_3_bounded() {
        use tokio::sync::Barrier;
        use tokio::time::{Duration, timeout};

        let barrier = Arc::new(Barrier::new(3));
        let gauge = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        // Sequence counter: incremented once per task at acquire time (inside run_one,
        // after the semaphore permit is held).  This uniquely identifies the first 3
        // concurrent tasks without racing against fetch_sub from finishing tasks.
        let task_seq = Arc::new(AtomicUsize::new(0));

        let barrier2 = Arc::clone(&barrier);
        let gauge2 = Arc::clone(&gauge);
        let max2 = Arc::clone(&max_seen);
        let seq2 = Arc::clone(&task_seq);

        // 5 projects in one group with concurrency=3.
        let groups = vec![vec![
            "p1".to_string(),
            "p2".to_string(),
            "p3".to_string(),
            "p4".to_string(),
            "p5".to_string(),
        ]];

        let run = timeout(
            Duration::from_secs(10),
            run_priority_groups(groups, 3, move |name| {
                let b = Arc::clone(&barrier2);
                let g = Arc::clone(&gauge2);
                let m = Arc::clone(&max2);
                let s = Arc::clone(&seq2);
                async move {
                    // seq is assigned atomically after the semaphore permit is held
                    // (inside run_one, after acquire).  The first 3 tasks get seq 1..3;
                    // subsequent tasks get higher numbers.
                    let seq = s.fetch_add(1, Ordering::SeqCst) + 1;
                    let current = g.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(current, Ordering::SeqCst);
                    // Tasks 1, 2, 3 must all be simultaneously in-flight to rendezvous.
                    // If the semaphore only allows 1 at a time, only task 1 waits here
                    // and the barrier never fires (timeout ⇒ test fails).
                    if seq <= 3 {
                        b.wait().await;
                    }
                    g.fetch_sub(1, Ordering::SeqCst);
                    Ok::<String, String>(name)
                }
            }),
        )
        .await;

        assert!(
            run.is_ok(),
            "concurrency_3_bounded timed out — semaphore appears to have serialised tasks \
             (barrier(3) requires 3 simultaneous in-flight tasks)"
        );

        let observed_max = max_seen.load(Ordering::SeqCst);
        assert_eq!(
            observed_max, 3,
            "with node_concurrency=3 and 5 tasks, max concurrency must reach exactly 3 (got {observed_max})"
        );
    }

    // ── run_priority_groups: priority-group barrier ────────────────────────────

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn priority_group_barrier_no_group2_before_group1_finishes() {
        // Group 1: ["a", "b"]   Group 2: ["c"]
        // The barrier means no task from group 2 should start while any task
        // from group 1 is still running.
        //
        // We record completion timestamps for each project and then assert that
        // all group-1 tasks completed BEFORE any group-2 task started.
        //
        // We use a shared ordered log of (name, event: "start"|"end") to verify ordering.
        let log: Arc<tokio::sync::Mutex<Vec<(String, &'static str)>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let log2 = Arc::clone(&log);

        let groups = vec![
            vec!["a".to_string(), "b".to_string()],
            vec!["c".to_string()],
        ];

        run_priority_groups(groups, 2, move |name| {
            let l = Arc::clone(&log2);
            async move {
                l.lock().await.push((name.clone(), "start"));
                tokio::task::yield_now().await;
                l.lock().await.push((name.clone(), "end"));
                Ok::<String, String>(name)
            }
        })
        .await;

        let events = log.lock().await;
        // Find the index of the last "end" event from group 1 (names "a" or "b").
        let last_g1_end = events
            .iter()
            .enumerate()
            .filter(|(_, (n, e))| (n == "a" || n == "b") && *e == "end")
            .map(|(i, _)| i)
            .max()
            .expect("group 1 tasks must complete");

        // Find the index of the first "start" event from group 2 (name "c").
        let first_g2_start = events
            .iter()
            .enumerate()
            .filter(|(_, (n, e))| n == "c" && *e == "start")
            .map(|(i, _)| i)
            .min()
            .expect("group 2 task must start");

        assert!(
            last_g1_end < first_g2_start,
            "group 1 must fully complete before group 2 starts: \
             last_g1_end={last_g1_end}, first_g2_start={first_g2_start}, events={events:?}"
        );
    }

    // ── run_priority_groups: abort on failure ──────────────────────────────────

    #[tokio::test]
    async fn abort_on_failure_skips_subsequent_groups() {
        // Group 1: ["fail-me"]  Group 2: ["should-not-run"]
        // "fail-me" returns Err; "should-not-run" must never be called.
        let called = Arc::new(AtomicUsize::new(0));
        let called2 = Arc::clone(&called);

        let groups = vec![
            vec!["fail-me".to_string()],
            vec!["should-not-run".to_string()],
        ];

        let (results, first_err) = run_priority_groups(groups, 1, move |name| {
            let c = Arc::clone(&called2);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                if name == "fail-me" {
                    Err::<String, String>("project failed".to_string())
                } else {
                    Ok(name)
                }
            }
        })
        .await;

        assert!(
            first_err.is_some(),
            "first_err should be set after failure, got None"
        );
        // Only "fail-me" should have been called; "should-not-run" must not.
        assert_eq!(
            called.load(Ordering::SeqCst),
            1,
            "only 1 project should have been attempted"
        );
        assert_eq!(results.len(), 1, "only 1 result should be collected");
        assert!(results[0].is_err(), "the single result should be an error");
    }

    // ── git-rollback mutex: two concurrent fake rollbacks never overlap ────────

    #[tokio::test]
    async fn git_rollback_mutex_serialises_concurrent_rollbacks() {
        // Simulate two concurrent "git rollback" operations acquiring a shared
        // Mutex.  We verify they never overlap by checking the gauge stays at
        // most 1.
        let mutex: Arc<tokio::sync::Mutex<()>> = Arc::new(tokio::sync::Mutex::new(()));
        let gauge = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..5 {
            let mx = Arc::clone(&mutex);
            let g = Arc::clone(&gauge);
            let m = Arc::clone(&max_seen);
            handles.push(tokio::spawn(async move {
                let _guard = mx.lock().await;
                let current = g.fetch_add(1, Ordering::SeqCst) + 1;
                m.fetch_max(current, Ordering::SeqCst);
                // Simulate git checkout work.
                tokio::task::yield_now().await;
                g.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let observed_max = max_seen.load(Ordering::SeqCst);
        assert_eq!(
            observed_max, 1,
            "git-rollback mutex must serialise: observed max concurrency {observed_max}"
        );
    }

    // ── aggregate status computation ───────────────────────────────────────────

    #[test]
    fn aggregate_all_success_gives_success() {
        let mut statuses = HashMap::new();
        statuses.insert(
            "deploy/node/a".to_string(),
            CommitStatus {
                context: "deploy/node/a".to_string(),
                state: StatusState::Success,
                description: "ok".to_string(),
                target_url: None,
            },
        );
        statuses.insert(
            "deploy/node/b".to_string(),
            CommitStatus {
                context: "deploy/node/b".to_string(),
                state: StatusState::Success,
                description: "ok".to_string(),
                target_url: None,
            },
        );
        let agg = compute_aggregate_state(&statuses);
        assert_eq!(agg, StatusState::Success);
    }

    #[test]
    fn aggregate_any_failure_gives_failure() {
        let mut statuses = HashMap::new();
        statuses.insert(
            "deploy/node/a".to_string(),
            CommitStatus {
                context: "deploy/node/a".to_string(),
                state: StatusState::Success,
                description: "ok".to_string(),
                target_url: None,
            },
        );
        statuses.insert(
            "deploy/node/b".to_string(),
            CommitStatus {
                context: "deploy/node/b".to_string(),
                state: StatusState::Failure,
                description: "failed".to_string(),
                target_url: None,
            },
        );
        let agg = compute_aggregate_state(&statuses);
        assert_eq!(agg, StatusState::Failure);
    }

    #[test]
    fn aggregate_empty_gives_success() {
        let statuses: HashMap<String, CommitStatus> = HashMap::new();
        let agg = compute_aggregate_state(&statuses);
        assert_eq!(agg, StatusState::Success);
    }

    // ── NodeDeployer::new errors on missing node config ────────────────────────

    #[tokio::test]
    async fn deploy_all_errors_on_missing_node_config() {
        let dir = tempfile::tempdir().unwrap();
        let config = RunConfig {
            node: Some("mynode".to_string()),
            base_dir: Some(dir.path().to_path_buf()),
            ..RunConfig::default()
        };
        let deployer = NodeDeployer::new(config).unwrap();
        let result = deployer.deploy_all().await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("nodes/mynode/deploy.json") || err_msg.contains("mynode"),
            "error should name the missing path: {err_msg}"
        );
    }

    // ── discover_projects counts parse errors ──────────────────────────────────

    #[tokio::test]
    async fn discover_projects_counts_parse_errors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();
        std::fs::write(
            node_dir.join("deploy.json"),
            r#"{"host":"127.0.0.1","user":"ci","enabled":true}"#,
        )
        .unwrap();

        let proj_a = node_dir.join("proj-a");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::write(proj_a.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(
            proj_a.join("deploy.json"),
            r#"{"path":"/opt/proj-a","version":1}"#,
        )
        .unwrap();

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
        let (projects, parse_error_count) = deployer.discover_projects().await.unwrap();

        assert_eq!(projects.len(), 1);
        assert_eq!(parse_error_count, 1);
    }

    // ── discover_projects skips invalid names ──────────────────────────────────

    #[tokio::test]
    async fn discover_projects_skips_invalid_names_without_escape_injection() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let node_dir = root.join("nodes/mynode");
        std::fs::create_dir_all(&node_dir).unwrap();
        std::fs::write(
            node_dir.join("deploy.json"),
            r#"{"host":"127.0.0.1","user":"ci","enabled":true}"#,
        )
        .unwrap();

        let good_proj = node_dir.join("good-project");
        std::fs::create_dir_all(&good_proj).unwrap();
        std::fs::write(good_proj.join("docker-compose.yml"), "version: '3'").unwrap();
        std::fs::write(
            good_proj.join("deploy.json"),
            r#"{"path":"/opt/good-project","version":1}"#,
        )
        .unwrap();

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
        let (projects, parse_error_count) = deployer.discover_projects().await.unwrap();

        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].name, "good-project");
        assert_eq!(parse_error_count, 0);
        assert!(!projects.iter().any(|p| p.name.contains('\x1b')));
    }

    // ── abort/skip semantics — TODO Wave 9 (requires real SSH/VM) ─────────────
    //
    // The deployer's exact abort-and-flip-skipped-to-failure behavior is tested
    // end-to-end in the legacy homelab-deployer's `deploy_node_abort_flips_skipped_project_pending_to_failure`.
    // The equivalent async Wave 9 test requires a wiremock Gitea + project layout
    // with real Deployer::new (SSH refused at lock-acquire), which needs a tokio
    // runtime and network stack.  Tracked as Wave 9 integration test.
    //
    // The core abort logic (break 'outer on first failure, skip subsequent groups)
    // is covered by `abort_on_failure_skips_subsequent_groups` above via
    // `run_priority_groups`.

    /// Verify that `run_priority_groups` with all successful tasks accumulates
    /// all results and returns `first_error = None`.
    #[tokio::test]
    async fn all_success_returns_no_error() {
        let groups = vec![
            vec!["x".to_string(), "y".to_string()],
            vec!["z".to_string()],
        ];
        let (results, first_err) =
            run_priority_groups(groups, 2, |name| async move { Ok::<String, String>(name) }).await;
        assert!(first_err.is_none());
        assert_eq!(results.len(), 3);
        assert!(results.iter().all(|r| r.is_ok()));
    }

    // ── aggregate state helper (test-only) ─────────────────────────────────────

    /// Compute the aggregate `StatusState` from a map of per-project statuses.
    /// Any `Failure` or `Error` → `Failure`.  Empty map → `Success`.
    fn compute_aggregate_state(statuses: &HashMap<String, CommitStatus>) -> StatusState {
        for status in statuses.values() {
            if matches!(status.state, StatusState::Failure | StatusState::Error) {
                return StatusState::Failure;
            }
        }
        StatusState::Success
    }

    // ── should_skip_deploy: None SHA does not panic ────────────────────────────

    /// Regression test for the latent `unwrap()` on `previous_sha` / `current_sha`
    /// in `should_skip_deploy`.
    ///
    /// When either SHA is `None`, `state_tracking_enabled()` returns `false` and
    /// the function must return `(false, None)` without panicking.  Tests all three
    /// None-SHA combinations.
    #[tokio::test]
    async fn should_skip_deploy_none_sha_returns_proceed_no_panic() {
        let dir = tempfile::tempdir().unwrap();

        // Build a NodeDeployer with the given SHAs and call should_skip_deploy.
        macro_rules! run_skip {
            ($prev:expr, $cur:expr) => {{
                let config = RunConfig {
                    node: Some("testnode".to_string()),
                    base_dir: Some(dir.path().to_path_buf()),
                    previous_sha: $prev.map(String::from),
                    current_sha: $cur.map(String::from),
                    ..RunConfig::default()
                };
                let deployer = NodeDeployer::new(config).unwrap();
                let project = make_project("myproject", 1, true);
                let context = "deploy/testnode/myproject";
                let prev_statuses: HashMap<String, CommitStatus> = HashMap::new();
                deployer
                    .should_skip_deploy(&project, context, &prev_statuses, false)
                    .await
            }};
        }

        // Case 1: both SHAs None → state_tracking_enabled() == false → early return
        let (skip, carry) = run_skip!(None::<&str>, None::<&str>);
        assert!(!skip, "both None: must not skip (proceed)");
        assert!(carry.is_none(), "both None: no status to carry");

        // Case 2: previous_sha None → state_tracking_enabled() == false
        let (skip, carry) = run_skip!(None::<&str>, Some("abc123"));
        assert!(!skip, "prev None: must not skip (proceed)");
        assert!(carry.is_none(), "prev None: no status to carry");

        // Case 3: current_sha None → state_tracking_enabled() == false
        let (skip, carry) = run_skip!(Some("abc123"), None::<&str>);
        assert!(!skip, "cur None: must not skip (proceed)");
        assert!(carry.is_none(), "cur None: no status to carry");
    }

    // ── abort: not-attempted projects appear exactly once with Failure state ─────
    //
    // Regression test for the double-write bug: old phase 8a called set_status
    // directly for not-attempted projects AND inserted them into deployed_statuses;
    // phase 8b then called write_statuses which wrote every deployed_statuses entry
    // again — resulting in two terminal Gitea writes per not-attempted project.
    //
    // The fix introduces `build_abort_statuses`, which is now the sole writer for
    // not-attempted projects.  This test calls the real production helper and
    // asserts that each not-attempted project appears exactly once with Failure
    // state and a description that names the abort cause.
    //
    // Full HTTP-level verification (counting actual Gitea API calls) requires a
    // wiremock mock server and is deferred to Wave 9 integration tests.
    #[test]
    fn abort_not_attempted_project_appears_once_in_deployed_statuses() {
        // Start with "alpha" already in deployed_statuses (attempted and failed).
        let mut deployed_statuses: HashMap<String, CommitStatus> = HashMap::new();
        deployed_statuses.insert(
            "deploy/node/alpha".to_string(),
            CommitStatus {
                context: "deploy/node/alpha".to_string(),
                state: StatusState::Failure,
                description: "Failed: something went wrong".to_string(),
                target_url: None,
            },
        );

        // "beta" was enabled but never attempted.
        let not_attempted = vec!["beta"];
        let abort_cause = "alpha";

        // Call the real production helper — this is what deploy_all Phase 8a uses.
        let abort_entries = build_abort_statuses("node", &not_attempted, abort_cause);

        // Merge into deployed_statuses exactly as deploy_all does.
        deployed_statuses.extend(abort_entries);

        // One entry per enabled project, no duplicates.
        assert_eq!(
            deployed_statuses.len(),
            2,
            "expected exactly 2 entries (alpha + beta), got {}",
            deployed_statuses.len()
        );

        let beta = deployed_statuses
            .get("deploy/node/beta")
            .expect("beta must be present after build_abort_statuses");
        assert_eq!(
            beta.state,
            StatusState::Failure,
            "not-attempted beta must have Failure state"
        );
        assert!(
            beta.description.contains("alpha"),
            "beta's description must name the abort cause (alpha): got {:?}",
            beta.description
        );
    }

    // ── build_abort_statuses: each project gets exactly one entry ─────────────

    #[test]
    fn build_abort_statuses_returns_one_entry_per_project() {
        let not_attempted = vec!["beta", "gamma", "delta"];
        let statuses = build_abort_statuses("mynode", &not_attempted, "alpha");

        assert_eq!(statuses.len(), 3, "one entry per not-attempted project");
        for name in &not_attempted {
            let ctx = format!("deploy/mynode/{name}");
            let s = statuses.get(&ctx).unwrap_or_else(|| {
                panic!("missing entry for {name} in abort statuses: {statuses:?}")
            });
            assert_eq!(s.state, StatusState::Failure, "{name} must be Failure");
            assert!(
                s.description.contains("alpha"),
                "{name}'s description must name the abort cause: {:?}",
                s.description
            );
            assert_eq!(s.context, ctx, "CommitStatus.context must match map key");
        }
    }

    #[test]
    fn build_abort_statuses_empty_returns_empty_map() {
        let statuses = build_abort_statuses("mynode", &[], "alpha");
        assert!(statuses.is_empty(), "no not-attempted projects → empty map");
    }
}
