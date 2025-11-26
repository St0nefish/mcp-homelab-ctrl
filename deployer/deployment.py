"""Core deployment orchestration."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Literal

from .config import NodeConfig, NodeName, ProjectConfig, ProjectName
from .env_merger import EnvMerger
from .output import log_error, log_info, log_step, log_success
from .ssh import SSHClient
from .validation import ComposeValidator
from .zfs import REMOTE_UTILS_PATH, ZFSManager

DeployMode = Literal["fast", "blue-green"]

# Type alias for container actions
ContainerActions = dict[str, str]


class Deployer:
    """Orchestrates deployment of a single project."""

    def __init__(
        self,
        node: NodeName,
        project: ProjectName,
        root_dir: Path | None = None,
    ) -> None:
        """
        Initialize deployer.

        Args:
            node: Node name
            project: Project name
            root_dir: Repository root directory (defaults to current directory)
        """
        self._node: NodeName = node
        self._project: ProjectName = project
        self._root: Path = root_dir or Path.cwd()

        # Load configurations
        node_config_path: Path = self._root / f"nodes/{node}/deploy.json"
        project_config_path: Path = self._root / f"nodes/{node}/{project}/deploy.json"

        if not node_config_path.exists():
            log_error(f"Node config not found: {node_config_path}")

        if not project_config_path.exists():
            log_error(f"Project config not found: {project_config_path}")

        self._node_config: NodeConfig = NodeConfig.from_file(node_config_path)
        self._project_config: ProjectConfig = ProjectConfig.from_file(
            project_config_path
        )

        # Initialize components
        self._ssh: SSHClient = SSHClient(
            self._node_config.host,
            self._node_config.user,
            self._node_config.port,
        )
        self._zfs: ZFSManager = ZFSManager(self._ssh)
        self._validator: ComposeValidator = ComposeValidator(node, project)
        self._env_merger: EnvMerger = EnvMerger()

    def deploy(
        self,
        mode: DeployMode = "fast",
        aggregate_summary: bool = False,
        pull_override: bool | None = None,
    ) -> ContainerActions:
        """
        Execute deployment.

        Args:
            mode: Deployment mode (fast or blue-green)
            aggregate_summary: If True, suppress per-project summary and return
                               container actions for aggregation at node level
            pull_override: If set, overrides project config pull setting.
                           None = use project config, True = force pull, False = skip pull

        Returns:
            Dictionary mapping container names to actions (for aggregation)

        Raises:
            SystemExit: If deployment fails at any step
        """
        if not self._project_config.enabled:
            log_info(f"Project {self._node}/{self._project} is disabled")
            log_info("Skipping deployment")
            return {}

        # Determine pull behavior: CLI override > project config
        pull = pull_override if pull_override is not None else self._project_config.pull

        log_info(f"Deploying {self._project} to {self._ssh.target}")

        container_actions: ContainerActions = {}

        try:
            # Step 1: Validate locally
            self._validator.validate()

            # Step 2: Prepare ZFS datasets (if any)
            if self._project_config.datasets:
                self._zfs.prepare_datasets(self._project_config.datasets)

            # Step 3: Prepare target directory
            self._prepare_directory()

            # Step 4: Merge environment files
            env_content: str = self._merge_env_files()

            # Step 5: Sync files to target
            self._sync_files()

            # Step 6: Deploy based on mode
            if mode == "blue-green":
                log_error("Blue-green deployment not yet implemented")
            else:
                container_actions = self._deploy_fast(
                    env_content, json_output=aggregate_summary, pull=pull
                )

            # Step 7: Run health checks if available
            self._run_health_checks()

            log_success(f"{self._project} deployed successfully")

        finally:
            self._ssh.close()

        return container_actions

    def _prepare_directory(self) -> None:
        """Prepare deployment directory on remote host."""
        deploy_path: Path = Path(self._project_config.path)
        self._ssh.prepare_directory(
            deploy_path,
            self._project_config.owner,
            self._project_config.group,
        )

    def _merge_env_files(self) -> str:
        """
        Merge environment files in hierarchical order.

        Returns:
            Merged environment file content
        """
        log_step("Merging environment variables...")

        # Define all possible env file paths
        global_env: Path | None = self._root / "global.env"
        node_env: Path | None = self._root / f"nodes/{self._node}/node.env"
        project_env: Path | None = (
            self._root / f"nodes/{self._node}/{self._project}/project.env"
        )

        # Secret paths
        global_secrets: Path | None = self._root / "secrets/global.env"
        node_secrets: Path | None = self._root / f"secrets/{self._node}/node.env"
        project_secrets: Path | None = (
            self._root / f"secrets/{self._node}/{self._project}.env"
        )

        # Convert to None if files don't exist
        if global_env is not None and not global_env.exists():
            global_env = None
        if node_env is not None and not node_env.exists():
            node_env = None
        if project_env is not None and not project_env.exists():
            project_env = None
        if global_secrets is not None and not global_secrets.exists():
            global_secrets = None
        if node_secrets is not None and not node_secrets.exists():
            node_secrets = None
        if project_secrets is not None and not project_secrets.exists():
            project_secrets = None

        # Merge using EnvMerger
        merged: str = self._env_merger.merge(
            global_env=global_env,
            node_env=node_env,
            project_env=project_env,
            project_path=self._project_config.path,
            global_secrets=global_secrets,
            node_secrets=node_secrets,
            project_secrets=project_secrets,
        )

        log_info("Environment variables merged")
        return merged

    def _sync_files(self) -> None:
        """Sync project files to remote host via rsync."""
        source: Path = self._root / f"nodes/{self._node}/{self._project}"
        destination: Path = Path(self._project_config.path)

        # Exclude files that shouldn't be deployed
        exclude: list[str] = ["project.env", "deploy.json"]

        self._ssh.rsync(source, destination, exclude=exclude)

    def _deploy_fast(
        self, env_content: str, json_output: bool = False, pull: bool = True
    ) -> ContainerActions:
        """
        Deploy using fast mode (direct docker compose up).

        Args:
            env_content: Merged environment file content
            json_output: If True, request JSON output from remote and parse it
            pull: If True, pull latest images before deploying

        Returns:
            Dictionary mapping container names to actions
        """
        log_step("Deploying with docker compose...")

        deploy_path: Path = Path(self._project_config.path)

        # Write .env file to remote
        env_file_path: Path = deploy_path / ".env"
        self._ssh.write_remote_file(env_content, env_file_path, mode=0o600)

        # Call remote Docker manager utility
        cmd = [
            "python3",
            f"{REMOTE_UTILS_PATH}/docker_manager.py",
            "deploy",
            str(deploy_path),
        ]

        # Add specific services if configured
        if self._project_config.services:
            cmd.append("--services")
            cmd.extend(self._project_config.services)

        # Add pull flag
        if not pull:
            cmd.append("--no-pull")

        # Request JSON output for aggregation
        if json_output:
            cmd.extend(["--output-format", "json"])

        # Execute remote deployment
        output = self._ssh.run_remote(cmd, hide_output=json_output)

        # Parse JSON output if requested
        if json_output and output:
            return self._parse_deploy_json(output)

        return {}

    def _parse_deploy_json(self, output: str) -> ContainerActions:
        """
        Parse JSON output from docker_manager.py.

        Args:
            output: Raw output from remote command

        Returns:
            Dictionary mapping container names to actions
        """
        # Look for JSON between markers
        match = re.search(
            r"__DEPLOY_RESULT_JSON__\s*\n(.+?)\n\s*__DEPLOY_RESULT_END__",
            output,
            re.DOTALL,
        )
        if match:
            try:
                data = json.loads(match.group(1).strip())
                # New format: {"container_actions": {...}, "pull_results": {...}}
                if isinstance(data, dict) and "container_actions" in data:
                    result: ContainerActions = data["container_actions"]
                    return result
                # Legacy format: just container actions dict
                if isinstance(data, dict):
                    return dict(data)
            except json.JSONDecodeError:
                pass
        return {}

    def _run_health_checks(self) -> None:
        """Run health check script if available."""
        test_script: Path = self._root / f"ci/tests/{self._node}-{self._project}.sh"

        if not test_script.exists():
            return

        log_step("Running health checks...")

        try:
            result = subprocess.run(
                [str(test_script), self._ssh.target],
                check=True,
                capture_output=True,
                text=True,
            )

            if result.stdout:
                print(result.stdout)

            log_success("Health checks passed")

        except subprocess.CalledProcessError as e:
            log_error(
                f"Health checks failed:\n"
                f"Exit code: {e.returncode}\n"
                f"Output: {e.stdout}\n"
                f"Error: {e.stderr}"
            )
