"""Runtime configuration for deployments.

Architecture Note:
    RunConfig is the SINGLE source of configuration for all deployment operations.
    Deployer and NodeDeployer constructors take ONLY a RunConfig object.

    When adding new configuration options:
    1. Add the field here with a sensible default
    2. Add CLI flags to populate it (in cli.py)
    3. Use it where needed in the deployer code

    Do NOT add parameters to Deployer/NodeDeployer constructors. All config
    flows through RunConfig. This keeps the API clean and makes testing simple.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import git
from .config import NodeName, ProjectName
from .gitea import GiteaClient, GiteaConfig, GiteaError


@dataclass
class RunConfig:
    """
    Runtime configuration for deployment operations.

    This object is created once (typically by CLI) and passed to Deployer
    or NodeDeployer. It holds ALL settings that affect deployment.

    Deployers take ONLY this config object - no other constructor parameters.
    This ensures configuration is centralized and easy to extend.
    """

    # Target specification
    node: NodeName | None = None
    project: ProjectName | None = None  # None for node-level deployment
    base_dir: Path | None = None  # None = use current directory

    # Deployment behavior
    dry_run: bool = False
    pull_override: bool | None = None  # None = use project config

    # SSH settings (override node config)
    ssh_identity_file: Path | None = None  # Path to SSH private key
    ssh_strict_host_checking: bool = True  # Set False for testing
    ssh_host: str | None = None  # Override node config host
    ssh_port: int | None = None  # Override node config port

    # State tracking (for skipping unchanged projects)
    current_sha: str | None = None
    previous_sha: str | None = None

    # Lazily initialized Gitea client (when state tracking is enabled)
    _gitea: GiteaClient | None = field(default=None, repr=False, compare=False)
    _gitea_initialized: bool = field(default=False, repr=False, compare=False)

    @property
    def root_dir(self) -> Path:
        """Resolve the base directory (defaults to cwd if not set)."""
        return self.base_dir or Path.cwd()

    @classmethod
    def default(cls) -> RunConfig:
        """Create config with defaults for manual/interactive use."""
        return cls()

    @classmethod
    def for_ci(
        cls,
        node: NodeName,
        project: ProjectName | None = None,
        base_dir: Path | None = None,
        dry_run: bool = False,
    ) -> RunConfig:
        """
        Create config for CI context with auto-detected git SHAs.

        Automatically detects current commit and its parent for state tracking.
        Falls back gracefully if not in a git repo.
        """
        current_sha: str | None = None
        previous_sha: str | None = None

        try:
            current_sha = git.get_current_sha()
            previous_sha = git.get_parent_sha(current_sha)
        except git.GitError:
            # Not in a git repo or git not available - disable state tracking
            pass

        return cls(
            node=node,
            project=project,
            base_dir=base_dir,
            dry_run=dry_run,
            current_sha=current_sha,
            previous_sha=previous_sha,
        )

    def with_project(self, project: ProjectName) -> RunConfig:
        """Create a copy of this config with the project field set.

        Used by NodeDeployer to create per-project configs for Deployer.
        """
        return RunConfig(
            node=self.node,
            project=project,
            base_dir=self.base_dir,
            dry_run=self.dry_run,
            pull_override=self.pull_override,
            ssh_identity_file=self.ssh_identity_file,
            ssh_strict_host_checking=self.ssh_strict_host_checking,
            ssh_host=self.ssh_host,
            ssh_port=self.ssh_port,
            current_sha=self.current_sha,
            previous_sha=self.previous_sha,
        )

    @property
    def state_tracking_enabled(self) -> bool:
        """Check if state tracking is possible (both SHAs available)."""
        return bool(self.current_sha and self.previous_sha)

    @property
    def gitea(self) -> GiteaClient | None:
        """
        Get Gitea client for state tracking.

        Lazily initializes on first access. Returns None if:
        - State tracking not enabled (missing SHAs)
        - Gitea env vars not configured
        """
        if not self.state_tracking_enabled:
            return None

        if not self._gitea_initialized:
            try:
                config = GiteaConfig.from_env()
                object.__setattr__(self, "_gitea", GiteaClient(config))
            except GiteaError:
                # Gitea not configured - state tracking disabled
                object.__setattr__(self, "_gitea", None)
            object.__setattr__(self, "_gitea_initialized", True)

        return self._gitea
