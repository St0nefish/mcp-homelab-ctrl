"""Runtime configuration for deployments."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import git
from .gitea import GiteaClient, GiteaConfig, GiteaError


@dataclass
class RunConfig:
    """
    Runtime configuration for deployment operations.

    This object is created once (typically by CLI or CI) and passed through
    the deployment chain. It holds all runtime settings that affect how
    deployments are executed.
    """

    # Deployment behavior
    dry_run: bool = False
    pull_override: bool | None = None  # None = use project config

    # State tracking (for skipping unchanged projects)
    current_sha: str | None = None
    previous_sha: str | None = None

    # Lazily initialized Gitea client (when state tracking is enabled)
    _gitea: GiteaClient | None = field(default=None, repr=False, compare=False)
    _gitea_initialized: bool = field(default=False, repr=False, compare=False)

    @classmethod
    def default(cls) -> RunConfig:
        """Create config with defaults for manual/interactive use."""
        return cls()

    @classmethod
    def for_ci(cls, dry_run: bool = False) -> RunConfig:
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
            dry_run=dry_run,
            current_sha=current_sha,
            previous_sha=previous_sha,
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
