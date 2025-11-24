"""Node-level deployment orchestration."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .config import NodeName, ProjectConfig, ProjectName
from .deployment import Deployer
from .output import log_error, log_info, log_step, log_success, log_warn


@dataclass(frozen=True)
class ProjectInfo:
    """Project information for deployment."""

    name: ProjectName
    priority: int
    enabled: bool


class NodeDeployer:
    """Deploys all enabled projects on a node."""

    def __init__(self, node: NodeName, root_dir: Path | None = None) -> None:
        """
        Initialize node deployer.

        Args:
            node: Node name
            root_dir: Repository root directory (defaults to current directory)
        """
        self._node: NodeName = node
        self._root: Path = root_dir or Path.cwd()

    def deploy_all(self) -> None:
        """
        Deploy all enabled projects on the node in priority order.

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

        # Deploy in priority order
        deployed_count: int = 0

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
                    deployer = Deployer(self._node, project_info.name, self._root)
                    deployer.deploy()
                    log_success(f"✓ {project_info.name} deployed")
                    deployed_count += 1

                except SystemExit:
                    log_error(f"✗ {project_info.name} deployment failed")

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
            log_error(f"Node directory not found: {node_dir}")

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
