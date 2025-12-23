"""Core deployment orchestration."""

from __future__ import annotations

import subprocess
from pathlib import Path

from .btrfs import BtrfsManager
from .config import (
    GlobalConfig,
    NodeConfig,
    NodeName,
    ProjectConfig,
    ProjectName,
    SnapshotRetentionConfig,
)
from .docker import DeployResult, DockerComposeClient, ImageDigest, print_deployment_summary
from .env_merger import EnvMerger
from .exceptions import ConfigError, DeploymentError
from .healthcheck import HealthcheckResult, create_healthcheck
from .output import fatal, log_info, log_step, log_success, log_warn
from .run_config import RunConfig
from .ssh import SSHClient
from .storage import StorageManager
from .storage_directory import DirectoryStorageManager
from .validation import ComposeValidator
from .zfs import ZFSManager

# Type alias for container actions
ContainerActions = dict[str, str]


class Deployer:
    """Orchestrates deployment of a single project.

    Takes ONLY a RunConfig object. All configuration flows through RunConfig.
    Do not add constructor parameters - add fields to RunConfig instead.
    """

    def __init__(self, config: RunConfig) -> None:
        """
        Initialize deployer.

        Args:
            config: Runtime configuration containing node, project, and all settings
        """
        if config.node is None:
            fatal("RunConfig.node is required for Deployer", ConfigError)
        if config.project is None:
            fatal("RunConfig.project is required for Deployer", ConfigError)

        self._config: RunConfig = config
        self._node: NodeName = config.node
        self._project: ProjectName = config.project
        self._root: Path = config.root_dir

        # Load configurations
        global_config_path: Path = self._root / "deploy.json"
        node_config_path: Path = self._root / f"nodes/{self._node}/deploy.json"
        project_config_path: Path = self._root / f"nodes/{self._node}/{self._project}/deploy.json"

        if not node_config_path.exists():
            fatal(f"Node config not found: {node_config_path}", ConfigError)

        if not project_config_path.exists():
            fatal(f"Project config not found: {project_config_path}", ConfigError)

        # Global config is optional
        self._global_config: GlobalConfig | None = None
        if global_config_path.exists():
            self._global_config = GlobalConfig.from_file(global_config_path)

        self._node_config: NodeConfig = NodeConfig.from_file(node_config_path)
        self._project_config: ProjectConfig = ProjectConfig.from_file(
            project_config_path
        )

        # Initialize components
        # CLI overrides take precedence over node config
        ssh_host = config.ssh_host or self._node_config.host
        ssh_port = config.ssh_port or self._node_config.port
        self._ssh: SSHClient = SSHClient(
            ssh_host,
            self._node_config.user,
            ssh_port,
            identity_file=config.ssh_identity_file,
            strict_host_checking=config.ssh_strict_host_checking,
        )
        self._storage: StorageManager | None = self._create_storage_manager()
        self._validator: ComposeValidator = ComposeValidator(config)
        self._env_merger: EnvMerger = EnvMerger()

    def _create_storage_manager(self) -> StorageManager | None:
        """Create appropriate storage manager based on project config.

        Returns:
            StorageManager for ZFS/Btrfs/directories, or None if no storage config
        """
        if self._project_config.zfs and self._project_config.zfs.datasets:
            return ZFSManager(
                self._ssh,
                self._project_config.zfs.datasets,
                self._project_config.zfs.snapshots,
            )
        if self._project_config.btrfs and self._project_config.btrfs.subvolumes:
            return BtrfsManager(
                self._ssh,
                self._project_config.btrfs.subvolumes,
                self._project_config.btrfs.snapshots,
            )
        if self._project_config.directories and self._project_config.directories.paths:
            return DirectoryStorageManager(
                self._ssh,
                self._project_config.directories.paths,
            )
        return None

    def _get_effective_snapshot_config(self) -> SnapshotRetentionConfig:
        """Get effective snapshot config with hierarchical fallback.

        Priority (highest to lowest):
        1. Project-level (zfs.snapshots or btrfs.snapshots)
        2. Node-level (node deploy.json snapshots)
        3. Global-level (root deploy.json snapshots)
        4. Default (keep=5, prefix="deploy")

        Returns:
            SnapshotRetentionConfig with resolved values
        """
        # Check project-level first (from ZFS or Btrfs config)
        if self._project_config.zfs:
            return self._project_config.zfs.snapshots
        if self._project_config.btrfs:
            return self._project_config.btrfs.snapshots

        # Check node-level
        if self._node_config.snapshots:
            return self._node_config.snapshots

        # Check global-level
        if self._global_config and self._global_config.snapshots:
            return self._global_config.snapshots

        # Return default
        return SnapshotRetentionConfig()

    def deploy(
        self,
        aggregate_summary: bool = False,
    ) -> ContainerActions:
        """
        Execute deployment.

        Args:
            aggregate_summary: If True, suppress per-project summary and return
                               container actions for aggregation at node level

        Returns:
            Dictionary mapping container names to actions (for aggregation)

        Raises:
            SystemExit: If deployment fails at any step
        """
        if not self._node_config.enabled:
            log_info(f"Node {self._node} is disabled")
            log_info("Skipping deployment")
            return {}

        if not self._project_config.enabled:
            log_info(f"Project {self._node}/{self._project} is disabled")
            log_info("Skipping deployment")
            return {}

        # Determine pull behavior: RunConfig override > project config
        pull = (
            self._config.pull_override
            if self._config.pull_override is not None
            else self._project_config.pull
        )

        if self._config.dry_run:
            log_info(f"[DRY RUN] Would deploy {self._project} to {self._ssh.target}")
        else:
            log_info(f"Deploying {self._project} to {self._ssh.target}")

        container_actions: ContainerActions = {}

        # Rollback state
        baseline_healthy: bool | None = None
        pre_deploy_snapshots: list[str] = []
        pre_deploy_digests: list[ImageDigest] = []
        deploy_path = Path(self._project_config.path)

        try:
            # Step 1: Validate locally (read-only, always run)
            self._validator.validate()

            # Step 2: Pre-deploy healthcheck (if configured) - establish baseline
            if self._project_config.healthcheck and not self._config.dry_run:
                baseline_result = self._run_configured_healthcheck()
                baseline_healthy = baseline_result.healthy if baseline_result else None
                if baseline_healthy:
                    log_info("Pre-deploy healthcheck: healthy (rollback enabled)")
                else:
                    log_info("Pre-deploy healthcheck: unhealthy (rollback disabled)")

            # Step 3: Prepare storage (ZFS datasets or Btrfs subvolumes)
            if self._storage:
                if self._config.dry_run:
                    log_info("[DRY RUN] Would prepare storage")
                else:
                    self._storage.prepare()

            # Step 4: Create filesystem snapshots (always, when storage supports it)
            if self._storage and self._storage.supports_snapshots and not self._config.dry_run:
                snapshot_config = self._get_effective_snapshot_config()
                pre_deploy_snapshots = self._storage.snapshot(
                    prefix=snapshot_config.prefix,
                    build_id=self._config.snapshot_build_id,
                )

            # Step 5: Capture image digests (if healthcheck configured and baseline healthy)
            if self._project_config.healthcheck and baseline_healthy and not self._config.dry_run:
                docker = DockerComposeClient(self._ssh, deploy_path)
                pre_deploy_digests = docker.get_image_digests(
                    services=self._project_config.services or None
                )
                if pre_deploy_digests:
                    log_info(f"Captured {len(pre_deploy_digests)} image digest(s) for rollback")

            # Step 6: Prepare target directory
            if self._config.dry_run:
                owner, group = self._project_config.get_default_ownership()
                log_info(f"[DRY RUN] Would prepare directory: {self._project_config.path}")
                log_info(f"[DRY RUN]   Owner: {owner}:{group}")
            else:
                self._prepare_directory()

            # Step 7: Merge environment files (read-only, always run)
            env_content: str = self._merge_env_files()

            # Step 8: Sync files to target
            if self._config.dry_run:
                source = self._root / f"nodes/{self._node}/{self._project}"
                log_info(f"[DRY RUN] Would sync files from {source} to {self._project_config.path}")
            else:
                self._sync_files()

            # Step 9: Write .env file
            if self._config.dry_run:
                env_file_path = Path(self._project_config.path) / ".env"
                log_info(f"[DRY RUN] Would write .env file to {env_file_path}")
            else:
                self._write_env_file(env_content)

            # Step 9b: Check for sync_only mode
            if self._project_config.sync_only:
                if self._config.dry_run:
                    log_success(f"[DRY RUN] {self._project} files would be synced (sync_only mode)")
                else:
                    log_success(f"{self._project} files synced (sync_only mode, containers not restarted)")
                return {}

            # Step 10: Deploy
            result = self._deploy_fast(pull=pull, dry_run=self._config.dry_run)
            container_actions = result.container_actions

            # Print summary unless aggregating
            if not aggregate_summary:
                print_deployment_summary(result)

            # Step 11: Post-deploy healthcheck & rollback decision
            if self._project_config.healthcheck and baseline_healthy and not self._config.dry_run:
                post_result = self._run_configured_healthcheck()
                if post_result and not post_result.healthy:
                    log_warn("Post-deploy healthcheck FAILED - initiating rollback")

                    # Choose rollback strategy based on available snapshots
                    if pre_deploy_snapshots:
                        # Use filesystem snapshot rollback (ZFS/Btrfs)
                        self._execute_rollback(
                            pre_deploy_snapshots,
                            pre_deploy_digests,
                            deploy_path,
                        )
                    else:
                        # Fall back to git-based rollback
                        self._execute_git_rollback(
                            pre_deploy_digests,
                            deploy_path,
                            self._get_git_sha(),
                        )

                    fatal(
                        f"Deployment rolled back: was healthy, now unhealthy\n"
                        f"Reason: {post_result.message}",
                        DeploymentError,
                    )
                elif post_result:
                    log_info(f"Post-deploy healthcheck: healthy ({post_result.duration_seconds:.1f}s)")

            # Step 12: Run legacy health checks (external script) if available
            if self._config.dry_run:
                test_script = self._root / f"ci/tests/{self._node}-{self._project}.sh"
                if test_script.exists():
                    log_info(f"[DRY RUN] Would run health checks: {test_script}")
            else:
                self._run_health_checks()

            # Step 13: Cleanup old snapshots (always, when storage supports it)
            if self._storage and self._storage.supports_snapshots and not self._config.dry_run:
                snapshot_config = self._get_effective_snapshot_config()

                deleted = self._storage.cleanup(
                    prefix=snapshot_config.prefix,
                    keep=snapshot_config.keep,
                )
                if deleted > 0:
                    log_info(f"Cleaned up {deleted} old snapshot(s)")

            if self._config.dry_run:
                log_success(f"[DRY RUN] {self._project} validation complete")
            else:
                log_success(f"{self._project} deployed successfully")

        finally:
            self._ssh.close()

        return container_actions

    def _prepare_directory(self) -> None:
        """Prepare deployment directory on remote host."""
        deploy_path: Path = Path(self._project_config.path)
        owner, group = self._project_config.get_default_ownership()
        self._ssh.prepare_directory(
            deploy_path,
            owner,
            group,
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
        """Sync project files to remote host via rsync with proper permissions.

        IMPORTANT: Only synced files have ownership applied. Pre-existing files
        (like container data, databases, logs) are NOT touched. This prevents
        breaking running containers by changing ownership on their data files.
        """
        source: Path = self._root / f"nodes/{self._node}/{self._project}"
        destination: Path = Path(self._project_config.path)

        # Exclude files that shouldn't be deployed
        exclude: list[str] = ["project.env", "deploy.json"]

        # Get default ownership from storage config
        owner, group = self._project_config.get_default_ownership()

        # Sync files with explicit permissions AND ownership
        # rsync --chown only affects files being synced, not pre-existing data
        self._ssh.rsync(source, destination, exclude=exclude, owner=owner, group=group)

        # Apply per-file permission overrides (for files that need different perms)
        if self._project_config.files:
            file_configs = [
                (f.path, f.owner, f.group, f.mode)
                for f in self._project_config.files
            ]
            self._ssh.apply_file_permissions(destination, file_configs)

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

    def _run_configured_healthcheck(self) -> HealthcheckResult | None:
        """
        Run the configured healthcheck for this project.

        Returns:
            HealthcheckResult if healthcheck is configured, None otherwise
        """
        if not self._project_config.healthcheck:
            return None

        deploy_path = Path(self._project_config.path)
        runner = create_healthcheck(
            self._project_config.healthcheck,
            self._ssh,
            deploy_path,
            services=self._project_config.services or None,
        )
        return runner.check()

    def _execute_rollback(
        self,
        snapshots: list[str],
        digests: list[ImageDigest],
        deploy_path: Path,
    ) -> None:
        """
        Execute rollback to pre-deployment state.

        Args:
            snapshots: List of filesystem snapshots to rollback
            digests: List of image digests to redeploy
            deploy_path: Path to the compose directory
        """
        log_step("Executing rollback...")

        # Rollback filesystem snapshots (restores data/volumes)
        if self._storage:
            for snapshot in snapshots:
                try:
                    self._storage.rollback(snapshot)
                except Exception as e:
                    log_warn(f"Failed to rollback snapshot {snapshot}: {e}")

        # Redeploy previous images
        if digests:
            docker = DockerComposeClient(self._ssh, deploy_path)
            try:
                docker.deploy_with_digests(
                    digests,
                    services=self._project_config.services or None,
                )
            except Exception as e:
                log_warn(f"Failed to redeploy previous images: {e}")

        log_info("Rollback complete")

    def _get_git_sha(self) -> str:
        """
        Get the current git SHA.

        Returns:
            Git SHA string (or 'unknown' if not in a git repo)
        """
        try:
            result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
                cwd=self._root,
            )
            return result.stdout.strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            return "unknown"

    def _execute_git_rollback(
        self,
        digests: list[ImageDigest],
        deploy_path: Path,
        current_sha: str,
    ) -> None:
        """
        Execute git-based rollback (fallback when no filesystem snapshots).

        This is used for projects without ZFS/Btrfs configured. It:
        1. Finds the last successful deployment SHA via Gitea API
        2. Checks out that SHA's version of the project files
        3. Re-syncs files to remote
        4. Redeploys with captured image digests
        5. Restores the working tree to current SHA

        Args:
            digests: List of image digests to redeploy
            deploy_path: Path to the compose directory on remote
            current_sha: Current git SHA (to restore after rollback)

        Raises:
            DeploymentError: If Gitea is not configured or no successful SHA found
        """
        from . import git
        from .gitea import GiteaClient, GiteaConfig, GiteaError

        log_step("Executing git-based rollback...")

        # Require Gitea integration for git-based rollback
        # TODO: Add fallback to parent commit when Gitea is not available
        try:
            gitea_config = GiteaConfig.from_env()
            gitea = GiteaClient(gitea_config)
        except GiteaError as e:
            raise DeploymentError(
                f"Git-based rollback requires Gitea integration: {e}"
            ) from e

        # Find last successful deployment SHA
        context = f"deploy/{self._node}/{self._project}"
        rollback_sha = gitea.find_last_successful_sha(context, current_sha)

        if rollback_sha is None:
            raise DeploymentError(
                f"Cannot rollback: no previous successful deployment found for {context}"
            )

        log_info(f"Rolling back to commit {rollback_sha[:8]}")

        # Checkout the project directory at the rollback SHA
        project_path = f"nodes/{self._node}/{self._project}"
        try:
            git.checkout_path(rollback_sha, project_path, cwd=self._root)
            log_info(f"Restored project files from {rollback_sha[:8]}")
        except git.GitError as e:
            raise DeploymentError(f"Failed to checkout rollback files: {e}") from e

        try:
            # Re-sync files to remote
            self._sync_files()

            # Re-merge and write env file (in case project.env changed)
            env_content = self._merge_env_files()
            self._write_env_file(env_content)

            # Redeploy with previous image digests
            if digests:
                docker = DockerComposeClient(self._ssh, deploy_path)
                try:
                    docker.deploy_with_digests(
                        digests,
                        services=self._project_config.services or None,
                    )
                except Exception as e:
                    log_warn(f"Failed to redeploy previous images: {e}")
            else:
                # No digests captured - just do a regular deploy with pulled images
                docker = DockerComposeClient(self._ssh, deploy_path)
                docker.up(services=self._project_config.services or None)

        finally:
            # Always restore working tree to current SHA
            try:
                git.checkout_path(current_sha, project_path, cwd=self._root)
            except git.GitError as e:
                log_warn(f"Failed to restore working tree: {e}")

        log_info("Git-based rollback complete")
