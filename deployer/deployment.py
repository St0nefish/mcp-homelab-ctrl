"""Core deployment orchestration."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Literal

from .config import NodeConfig, NodeName, ProjectConfig, ProjectName
from .docker import DeployResult, DockerComposeClient, print_deployment_summary
from .env_merger import EnvMerger
from .exceptions import ConfigError, DeploymentError
from .output import fatal, log_info, log_step, log_success
from .ssh import SSHClient
from .validation import ComposeValidator
from .zfs import ZFSManager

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
        dry_run: bool = False,
    ) -> None:
        """
        Initialize deployer.

        Args:
            node: Node name
            project: Project name
            root_dir: Repository root directory (defaults to current directory)
            dry_run: If True, show what would be done without making changes
        """
        self._node: NodeName = node
        self._project: ProjectName = project
        self._root: Path = root_dir or Path.cwd()
        self._dry_run: bool = dry_run

        # Load configurations
        node_config_path: Path = self._root / f"nodes/{node}/deploy.json"
        project_config_path: Path = self._root / f"nodes/{node}/{project}/deploy.json"

        if not node_config_path.exists():
            fatal(f"Node config not found: {node_config_path}", ConfigError)

        if not project_config_path.exists():
            fatal(f"Project config not found: {project_config_path}", ConfigError)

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

        if self._dry_run:
            log_info(f"[DRY RUN] Would deploy {self._project} to {self._ssh.target}")
        else:
            log_info(f"Deploying {self._project} to {self._ssh.target}")

        container_actions: ContainerActions = {}

        try:
            # Step 1: Validate locally (read-only, always run)
            self._validator.validate()

            # Step 2: Prepare ZFS datasets (if any)
            if self._project_config.datasets:
                if self._dry_run:
                    for ds in self._project_config.datasets:
                        log_info(f"[DRY RUN] Would create ZFS dataset: {ds.name}")
                        if ds.properties:
                            log_info(f"[DRY RUN]   Properties: {ds.properties}")
                        log_info(f"[DRY RUN]   Owner: {ds.owner}:{ds.group}")
                else:
                    self._zfs.prepare_datasets(self._project_config.datasets)

            # Step 3: Prepare target directory
            if self._dry_run:
                log_info(f"[DRY RUN] Would prepare directory: {self._project_config.path}")
                log_info(f"[DRY RUN]   Owner: {self._project_config.owner}:{self._project_config.group}")
            else:
                self._prepare_directory()

            # Step 4: Merge environment files (read-only, always run)
            env_content: str = self._merge_env_files()

            # Step 5: Sync files to target
            if self._dry_run:
                source = self._root / f"nodes/{self._node}/{self._project}"
                log_info(f"[DRY RUN] Would sync files from {source} to {self._project_config.path}")
            else:
                self._sync_files()

            # Step 6: Write .env file
            if self._dry_run:
                env_file_path = Path(self._project_config.path) / ".env"
                log_info(f"[DRY RUN] Would write .env file to {env_file_path}")
            else:
                self._write_env_file(env_content)

            # Step 7: Deploy based on mode
            if mode == "blue-green":
                fatal("Blue-green deployment not yet implemented", DeploymentError)
            else:
                result = self._deploy_fast(pull=pull, dry_run=self._dry_run)
                container_actions = result.container_actions

                # Print summary unless aggregating
                if not aggregate_summary:
                    print_deployment_summary(result)

            # Step 8: Run health checks if available
            if self._dry_run:
                test_script = self._root / f"ci/tests/{self._node}-{self._project}.sh"
                if test_script.exists():
                    log_info(f"[DRY RUN] Would run health checks: {test_script}")
            else:
                self._run_health_checks()

            if self._dry_run:
                log_success(f"[DRY RUN] {self._project} validation complete")
            else:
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

        # Define env file paths (all may be git-crypt encrypted)
        global_env: Path | None = self._root / "global.env"
        node_env: Path | None = self._root / f"nodes/{self._node}/node.env"
        project_env: Path | None = (
            self._root / f"nodes/{self._node}/{self._project}/project.env"
        )

        # Convert to None if files don't exist
        if global_env is not None and not global_env.exists():
            global_env = None
        if node_env is not None and not node_env.exists():
            node_env = None
        if project_env is not None and not project_env.exists():
            project_env = None

        # Merge using EnvMerger
        merged: str = self._env_merger.merge(
            global_env=global_env,
            node_env=node_env,
            project_env=project_env,
            project_path=self._project_config.path,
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

    def _write_env_file(self, env_content: str) -> None:
        """Write .env file to remote host."""
        deploy_path: Path = Path(self._project_config.path)
        env_file_path: Path = deploy_path / ".env"
        self._ssh.write_remote_file(env_content, env_file_path, mode=0o600)

    def _deploy_fast(self, pull: bool = True, dry_run: bool = False) -> DeployResult:
        """
        Deploy using fast mode (direct docker compose up).

        Args:
            pull: If True, pull latest images before deploying
            dry_run: If True, show what would be done without making changes

        Returns:
            DeployResult with container actions and pull info
        """
        deploy_path = Path(self._project_config.path)

        # Create Docker Compose client
        docker = DockerComposeClient(self._ssh, deploy_path)

        # Validate on remote (catches issues with .env interpolation)
        # Skip remote validation in dry-run since we haven't synced files
        if not dry_run:
            docker.validate()

        # Deploy with state tracking
        return docker.deploy(
            services=self._project_config.services,
            pull=pull,
            dry_run=dry_run,
        )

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
            fatal(
                f"Health checks failed:\n"
                f"Exit code: {e.returncode}\n"
                f"Output: {e.stdout}\n"
                f"Error: {e.stderr}",
                DeploymentError,
            )
