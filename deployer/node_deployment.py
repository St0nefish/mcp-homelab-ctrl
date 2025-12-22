"""Node-level deployment orchestration."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .config import NodeConfig, NodeName, ProjectConfig, ProjectName
from .deployment import ContainerActions, Deployer
from .exceptions import ConfigError, DeployerError
from .git import tree_changed
from .gitea import CommitStatus, GiteaError
from .healthcheck import create_healthcheck
from .output import fatal, log_error_no_exit, log_info, log_step, log_success, log_warn
from .run_config import RunConfig
from .ssh import SSHClient


@dataclass(frozen=True)
class ProjectInfo:
    """Project information for deployment."""

    name: ProjectName
    priority: int
    enabled: bool


class NodeDeployer:
    """Deploys all enabled projects on a node.

    Takes ONLY a RunConfig object. All configuration flows through RunConfig.
    Do not add constructor parameters - add fields to RunConfig instead.
    """

    def __init__(self, config: RunConfig) -> None:
        """
        Initialize node deployer.

        Args:
            config: Runtime configuration containing node and all settings
        """
        if config.node is None:
            fatal("RunConfig.node is required for NodeDeployer", ConfigError)

        self._config: RunConfig = config
        self._node: NodeName = config.node
        self._root: Path = config.root_dir

    def deploy_all(self) -> None:
        """
        Deploy all enabled projects on the node in priority order.

        When state tracking is enabled (RunConfig has current_sha and previous_sha):
        - Checks if project files changed between commits
        - Skips deployment if files unchanged, copies previous status forward
        - Deploys and writes new status if files changed
        - Writes aggregate node status at the end

        Raises:
            SystemExit: If any deployment fails
        """
        # Check if node is enabled
        node_config_path = self._root / f"nodes/{self._node}/deploy.json"
        if node_config_path.exists():
            node_config = NodeConfig.from_file(node_config_path)
            if not node_config.enabled:
                log_info(f"Node {self._node} is disabled, skipping deployment")
                return

        log_info(f"Deploying all enabled projects on {self._node}")

        # Find all projects
        projects: list[ProjectInfo] = self._discover_projects()

        if not projects:
            log_warn(f"No projects found for {self._node}")
            return

        # Group by priority
        projects_by_priority: dict[int, list[ProjectInfo]] = self._group_by_priority(
            projects
        )

        # Count statistics
        total_count: int = len(projects)
        enabled_count: int = sum(1 for p in projects if p.enabled)
        skipped_count: int = total_count - enabled_count

        log_info(
            f"Found {total_count} project(s): "
            f"{enabled_count} enabled, {skipped_count} disabled"
        )

        # Get previous statuses if state tracking is enabled
        prev_statuses: dict[str, CommitStatus] = {}
        if self._config.gitea and self._config.previous_sha:
            try:
                prev_statuses = self._config.gitea.get_statuses(self._config.previous_sha)
                log_info(f"State tracking enabled: {len(prev_statuses)} previous status(es)")
            except GiteaError as e:
                log_warn(f"Failed to get previous statuses: {e}")

        # Deploy in priority order, collecting container actions and statuses
        deployed_count: int = 0
        skipped_unchanged: int = 0
        all_container_actions: ContainerActions = {}
        current_statuses: dict[str, CommitStatus] = {}
        deployment_error: DeployerError | None = None

        try:
            for priority in sorted(projects_by_priority.keys()):
                priority_projects: list[ProjectInfo] = projects_by_priority[priority]

                for project_info in priority_projects:
                    context = f"deploy/{self._node}/{project_info.name}"

                    if not project_info.enabled:
                        log_info(f"Skipping {project_info.name}: disabled")
                        continue

                    # Check if we should skip based on state tracking
                    should_skip, status_to_copy = self._should_skip_deploy(
                        project_info, context, prev_statuses
                    )
                    if should_skip:
                        # Copy forward status (from Gitea or probed baseline)
                        if status_to_copy:
                            current_statuses[context] = status_to_copy
                            skipped_unchanged += 1
                        continue

                    log_step(
                        f"Deploying {project_info.name} (priority {project_info.priority})..."
                    )

                    try:
                        project_config = self._config.with_project(project_info.name)
                        deployer = Deployer(project_config)
                        actions = deployer.deploy(aggregate_summary=True)
                        # Merge container actions
                        all_container_actions.update(actions)
                        deployed_count += 1

                        # Record success status
                        if self._config.gitea and self._config.current_sha:
                            timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                            current_statuses[context] = CommitStatus(
                                context=context,
                                state="success",
                                description=f"Deployed at {timestamp}",
                            )

                    except DeployerError as e:
                        # Record failure status
                        if self._config.gitea and self._config.current_sha:
                            current_statuses[context] = CommitStatus(
                                context=context,
                                state="failure",
                                description=f"Failed: {str(e)[:100]}",
                            )

                        log_error_no_exit(f"{project_info.name} deployment failed: {e}")
                        deployment_error = e
                        # Break out of loops to write statuses before failing
                        break

                # Break outer loop if we hit an error
                if deployment_error:
                    break

        finally:
            # Always write statuses to Gitea, even on failure
            if self._config.gitea and self._config.current_sha and not self._config.dry_run:
                self._write_statuses(current_statuses)

        # Print aggregated deployment summary with container status grid
        self._print_deployment_summary(all_container_actions)

        # Re-raise after writing statuses
        if deployment_error:
            raise deployment_error

        log_success(f"Deployment complete for {self._node}")
        if skipped_unchanged > 0:
            log_info(f"Deployed: {deployed_count}, Unchanged: {skipped_unchanged}, Disabled: {skipped_count}")
        else:
            log_info(f"Deployed: {deployed_count}, Skipped: {skipped_count}")

    def _should_skip_deploy(
        self,
        project_info: ProjectInfo,
        context: str,
        prev_statuses: dict[str, CommitStatus],
    ) -> tuple[bool, CommitStatus | None]:
        """
        Check if deployment should be skipped based on state tracking.

        Args:
            project_info: Project information
            context: Status context (e.g., "deploy/charlie/project1")
            prev_statuses: Previous commit statuses

        Returns:
            Tuple of (should_skip, status_to_copy_forward)
            - should_skip: True if deployment should be skipped
            - status_to_copy_forward: Status to write for this project (if skipping)
        """
        # No state tracking - always deploy
        if not self._config.state_tracking_enabled:
            return False, None

        # Check if project files changed
        project_path = f"nodes/{self._node}/{project_info.name}"
        try:
            changed = tree_changed(
                path=project_path,
                from_sha=self._config.previous_sha,  # type: ignore[arg-type]
                to_sha=self._config.current_sha,  # type: ignore[arg-type]
                cwd=self._root,
            )
        except Exception as e:
            # If tree check fails, deploy to be safe
            log_warn(f"Tree change check failed for {project_info.name}: {e}")
            return False, None

        if changed:
            # Files changed - deploy regardless of previous state
            prev_status = prev_statuses.get(context)
            if prev_status and prev_status.state == "failure":
                log_info(f"Deploying {project_info.name}: files changed (was failed, retrying)")
            else:
                log_info(f"Deploying {project_info.name}: files changed")
            return False, None

        # Files unchanged - check previous status
        prev_status = prev_statuses.get(context)

        if prev_status:
            # Have previous Gitea status - use it
            if prev_status.state == "failure":
                log_info(f"Skipping {project_info.name}: no changes (previous failure)")
            else:
                log_info(f"Skipping {project_info.name}: no changes")
            return True, prev_status

        # No previous Gitea status - probe baseline from remote
        # This handles importing existing long-running projects
        baseline_status = self._probe_baseline_status(project_info, context)
        if baseline_status:
            if baseline_status.state == "success":
                log_info(f"Skipping {project_info.name}: no changes (baseline healthy)")
            else:
                log_info(f"Skipping {project_info.name}: no changes (baseline unhealthy)")
            return True, baseline_status

        # No baseline available - deploy as new project
        log_info(f"Deploying {project_info.name}: no previous state")
        return False, None

    def _probe_baseline_status(
        self,
        project_info: ProjectInfo,
        context: str,
    ) -> CommitStatus | None:
        """
        Probe the current state of an existing project on the remote.

        This is used when no previous Gitea status exists, to bootstrap
        state tracking for long-running projects.

        Args:
            project_info: Project information
            context: Status context for the resulting status

        Returns:
            CommitStatus if project exists and state can be determined, None otherwise
        """
        # Load project config
        project_config_path = self._root / f"nodes/{self._node}/{project_info.name}/deploy.json"
        if not project_config_path.exists():
            return None

        try:
            project_config = ProjectConfig.from_file(project_config_path)
        except Exception:
            return None

        # Load node config for SSH
        node_config_path = self._root / f"nodes/{self._node}/deploy.json"
        if not node_config_path.exists():
            return None

        try:
            node_config = NodeConfig.from_file(node_config_path)
        except Exception:
            return None

        # Connect to remote (CLI overrides take precedence)
        ssh_host = self._config.ssh_host or node_config.host
        ssh_port = self._config.ssh_port or node_config.port
        ssh = SSHClient(
            ssh_host,
            node_config.user,
            ssh_port,
            identity_file=self._config.ssh_identity_file,
            strict_host_checking=self._config.ssh_strict_host_checking,
        )
        deploy_path = Path(project_config.path)

        try:
            # Check if containers exist via docker compose ps
            cmd = f"cd {deploy_path} && docker compose ps -q 2>/dev/null"
            try:
                output = ssh.run_remote(cmd, hide_output=True)
                containers = [c.strip() for c in output.strip().split("\n") if c.strip()]
            except Exception:
                containers = []

            if not containers:
                # No containers running - can't determine baseline
                log_info(f"  No containers found for {project_info.name}, treating as new")
                return None

            # Containers exist - run healthcheck if configured
            if project_config.healthcheck:
                log_info(f"  Probing baseline health for {project_info.name}...")
                runner = create_healthcheck(
                    project_config.healthcheck,
                    ssh,
                    deploy_path,
                    services=project_config.services or None,
                )
                result = runner.check()

                if result.healthy:
                    return CommitStatus(
                        context=context,
                        state="success",
                        description="Baseline healthy (imported)",
                    )
                else:
                    return CommitStatus(
                        context=context,
                        state="failure",
                        description=f"Baseline unhealthy: {result.message[:80]}",
                    )
            else:
                # No healthcheck configured - assume healthy if containers running
                log_info(f"  Containers running for {project_info.name}, assuming healthy")
                return CommitStatus(
                    context=context,
                    state="success",
                    description="Baseline running (imported, no healthcheck)",
                )

        finally:
            ssh.close()

    def _write_statuses(self, statuses: dict[str, CommitStatus]) -> None:
        """
        Write statuses to Gitea for current commit.

        Args:
            statuses: Dictionary mapping context to CommitStatus
        """
        gitea = self._config.gitea
        current_sha = self._config.current_sha
        if not gitea or not current_sha:
            return

        for context, status in statuses.items():
            try:
                gitea.set_status(
                    sha=current_sha,
                    context=context,
                    state=status.state,
                    description=status.description,
                    target_url=status.target_url,
                )
            except GiteaError as e:
                log_warn(f"Failed to write status for {context}: {e}")

        # Write aggregate node status
        try:
            gitea.set_aggregate_status(
                sha=current_sha,
                node=self._node,
                project_statuses=statuses,
            )
        except GiteaError as e:
            log_warn(f"Failed to write aggregate status: {e}")

    def _discover_projects(self) -> list[ProjectInfo]:
        """
        Discover all projects for this node.

        Returns:
            List of project information
        """
        log_step(f"Finding projects for {self._node}...")

        node_dir: Path = self._root / f"nodes/{self._node}"

        if not node_dir.exists():
            fatal(f"Node directory not found: {node_dir}", ConfigError)

        projects: list[ProjectInfo] = []

        # Find all docker-compose.yml files
        compose_files: list[Path] = sorted(node_dir.glob("*/docker-compose.yml"))

        for compose_file in compose_files:
            project_dir: Path = compose_file.parent
            project_name = ProjectName(project_dir.name)
            deploy_json: Path = project_dir / "deploy.json"

            # Skip if no deploy.json
            if not deploy_json.exists():
                log_warn(f"Skipping {project_name}: no deploy.json found")
                continue

            # Load project config to get priority and enabled status
            try:
                config: ProjectConfig = ProjectConfig.from_file(deploy_json)

                projects.append(
                    ProjectInfo(
                        name=project_name,
                        priority=config.priority,
                        enabled=config.enabled,
                    )
                )

            except Exception as e:
                log_warn(
                    f"Skipping {project_name}: failed to load deploy.json ({e})"
                )
                continue

        log_info(f"Found {len(projects)} project(s) with deploy.json")

        return projects

    def _group_by_priority(
        self, projects: list[ProjectInfo]
    ) -> dict[int, list[ProjectInfo]]:
        """
        Group projects by priority.

        Args:
            projects: List of project information

        Returns:
            Dictionary mapping priority to list of projects
        """
        grouped: dict[int, list[ProjectInfo]] = defaultdict(list)

        for project in projects:
            grouped[project.priority].append(project)

        return dict(grouped)

    def _print_deployment_summary(self, actions: ContainerActions) -> None:
        """
        Print aggregated deployment summary for all projects.

        Args:
            actions: Dictionary mapping container names to actions
        """
        if not actions:
            print("\n▶ Deployment summary: No containers deployed")
            return

        # Group by action type
        recreated: list[str] = []
        started: list[str] = []
        created: list[str] = []
        unchanged: list[str] = []  # "Running" means no changes needed

        for container, action in actions.items():
            if action == "Recreated":
                recreated.append(container)
            elif action == "Started":
                started.append(container)
            elif action == "Created":
                created.append(container)
            elif action == "Unchanged":
                unchanged.append(container)
            else:
                # Unknown action, treat as started
                started.append(f"{container} ({action})")

        print("=" * 60)
        print(f"Deployment Summary for {self._node}")
        print("=" * 60)

        if recreated:
            print(f"  [~] Recreated ({len(recreated)}):")
            for c in sorted(recreated):
                print(f"      - {c}")

        if created:
            print(f"  [+] Created ({len(created)}):")
            for c in sorted(created):
                print(f"      - {c}")

        if started:
            print(f"  [>] Started ({len(started)}):")
            for c in sorted(started):
                print(f"      - {c}")

        if unchanged:
            print(f"  [=] Unchanged ({len(unchanged)}):")
            for c in sorted(unchanged):
                print(f"      - {c}")

        total = len(actions)
        changed = len(recreated) + len(created) + len(started)
        print(f"  Total: {total} containers, {changed} changed, {len(unchanged)} unchanged")
        print("=" * 60)
        print("Container Status:")

        # Show container status grid
        self._show_container_status(list(actions.keys()))

    def _show_container_status(self, container_names: list[str]) -> None:
        """
        Show docker ps output for the deployed containers.

        Args:
            container_names: List of container names to show status for
        """
        if not container_names:
            return

        # Load node config to get SSH connection info
        node_config_path = self._root / f"nodes/{self._node}/deploy.json"
        if not node_config_path.exists():
            return

        node_config = NodeConfig.from_file(node_config_path)
        # CLI overrides take precedence over node config
        ssh_host = self._config.ssh_host or node_config.host
        ssh_port = self._config.ssh_port or node_config.port
        ssh = SSHClient(
            ssh_host,
            node_config.user,
            ssh_port,
            identity_file=self._config.ssh_identity_file,
            strict_host_checking=self._config.ssh_strict_host_checking,
        )

        try:
            # Build filter for just our containers
            filters = " ".join(f"--filter name={name}" for name in container_names)
            cmd = f"docker ps {filters} --format 'table {{{{.Names}}}}\\t{{{{.Image}}}}\\t{{{{.Status}}}}\\t{{{{.Ports}}}}'"

            output = ssh.run_remote(cmd, hide_output=True)
            if output:
                print(output)
        finally:
            ssh.close()
