"""Directory-based storage manager for projects without ZFS/Btrfs.

This manager creates plain directories with specified ownership.
It does not support snapshots - rollback is handled via git.
"""

from __future__ import annotations

from .config import DirectoryConfig
from .output import log_info, log_step
from .ssh import SSHClient
from .storage import StorageManager


class DirectoryStorageManager(StorageManager):
    """Manages plain directories for projects without ZFS/Btrfs.

    This is a minimal storage manager that:
    - Creates directories with specified owner/group/mode
    - Does NOT support filesystem snapshots
    - Relies on git-based rollback when healthcheck fails

    Use this for projects deployed to regular filesystems (ext4, xfs, etc.)
    where ZFS or Btrfs is not available.
    """

    def __init__(
        self,
        ssh: SSHClient,
        directories: list[DirectoryConfig],
    ) -> None:
        """
        Initialize directory storage manager.

        Args:
            ssh: SSH client for remote operations
            directories: List of directories to prepare
        """
        self._ssh = ssh
        self._directories = directories

    @property
    def supports_snapshots(self) -> bool:
        """Directory storage does not support snapshots."""
        return False

    @property
    def snapshot_prefix(self) -> str:
        """No snapshot prefix (snapshots not supported)."""
        return ""

    def prepare(self) -> None:
        """Create directories with specified ownership and permissions."""
        if not self._directories:
            return

        log_step(f"Preparing {len(self._directories)} directory(s)...")

        for dir_config in self._directories:
            self._ssh.prepare_directory(
                path=dir_config.path,
                owner=dir_config.owner,
                group=dir_config.group,
                mode=dir_config.mode,
            )
            log_info(
                f"  {dir_config.path} "
                f"({dir_config.owner}:{dir_config.group}, mode {dir_config.mode})"
            )

    def snapshot(self, prefix: str, git_sha: str) -> list[str]:
        """No-op: Directory storage does not support snapshots.

        Returns:
            Empty list (no snapshots created)
        """
        return []

    def rollback(self, snapshot_id: str) -> None:
        """No-op: Rollback is handled via git for directory storage."""
        pass

    def cleanup(self, prefix: str, keep: int) -> int:
        """No-op: No snapshots to clean up.

        Returns:
            0 (no snapshots deleted)
        """
        return 0
