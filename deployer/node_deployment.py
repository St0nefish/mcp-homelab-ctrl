"""Node-level deployment orchestration."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .config import NodeConfig, NodeName, ProjectConfig, ProjectName
from .deployment import ContainerActions, Deployer
from .exceptions import ConfigError, DeployerError
from .output import fatal, log_error_no_exit, log_info, log_step, log_success, log_warn
from .ssh import SSHClient


@dataclass(frozen=True)
class ProjectInfo:
    """Project information for deployment."""

    name: ProjectName
    priority: int
    enabled: bool


class NodeDeployer:
    """Deploys all enabled projects on a node."""

    def __init__(
        self, node: NodeName, root_dir: Path | None = None, dry_run: bool = False
    ) -> None:
        """
        Initialize node deployer.

        Args:
            node: Node name
            root_dir: Repository root directory (defaults to current directory)
            dry_run: If True, show what would be done without making changes
        """
        self._node: NodeName = node
        self._root: Path = root_dir or Path.cwd()
        self._dry_run: bool = dry_run

    def deploy_all(self, pull_override: bool | None = None) -> None:
        """
        Deploy all enabled projects on the node in priority order.

        Args:
            pull_override: If set, overrides project config pull setting.
                           None = use project config, True = force pull, False = skip pull

        Raises:
            SystemExit: If any deployment fails
        """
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

        # Deploy in priority order, collecting container actions for summary
        deployed_count: int = 0
        all_container_actions: ContainerActions = {}

        for priority in sorted(projects_by_priority.keys()):
            priority_projects: list[ProjectInfo] = projects_by_priority[priority]

            for project_info in priority_projects:
                if not project_info.enabled:
                    log_info(f"Skipping {project_info.name}: disabled")
                    continue

                log_step(
                    f"Deploying {project_info.name} (priority {project_info.priority})..."
                )

                try:
                    deployer = Deployer(
                        self._node, project_info.name, self._root, dry_run=self._dry_run
                    )
                    actions = deployer.deploy(
                        aggregate_summary=True, pull_override=pull_override
                    )
                    # Merge container actions
                    all_container_actions.update(actions)
                    deployed_count += 1

                except DeployerError as e:
                    # Log but continue with other projects
                    log_error_no_exit(f"{project_info.name} deployment failed: {e}")
                    # Re-raise to stop deployment (fail fast)
                    raise

        # Print aggregated deployment summary with container status grid
        self._print_deployment_summary(all_container_actions)

        log_success(f"Deployment complete for {self._node}")
        log_info(f"Deployed: {deployed_count}, Skipped: {skipped_count}")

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
        ssh = SSHClient(node_config.host, node_config.user, node_config.port)

        try:
            # Build filter for just our containers
            filters = " ".join(f"--filter name={name}" for name in container_names)
            cmd = f"docker ps {filters} --format 'table {{{{.Names}}}}\\t{{{{.Image}}}}\\t{{{{.Status}}}}\\t{{{{.Ports}}}}'"

            output = ssh.run_remote(cmd, hide_output=True)
            if output:
                print(output)
        finally:
            ssh.close()
