"""Abstract storage manager interface for unified filesystem operations."""

from __future__ import annotations

from abc import ABC, abstractmethod


class StorageManager(ABC):
    """Abstract base class for filesystem storage managers.

    Provides a unified interface for ZFS, Btrfs, and plain directory storage.
    Each implementation handles prepare, snapshot, rollback, and cleanup
    operations specific to its filesystem type.
    """

    @abstractmethod
    def prepare(self) -> None:
        """Prepare storage (create directories/datasets/subvolumes with ownership).

        Raises:
            SystemExit: If preparation fails
        """

    @abstractmethod
    def snapshot(self, prefix: str, build_id: str) -> list[str]:
        """Create pre-deploy snapshots.

        Args:
            prefix: Snapshot name prefix (e.g., 'deploy')
            build_id: Build identifier for snapshot naming (CI build number or git SHA)

        Returns:
            List of snapshot identifiers (format varies by implementation)

        Raises:
            SystemExit: If snapshot creation fails
        """

    @abstractmethod
    def rollback(self, snapshot_id: str) -> None:
        """Rollback to a previous snapshot.

        Args:
            snapshot_id: Snapshot identifier returned from snapshot()

        Raises:
            SystemExit: If rollback fails
        """

    @abstractmethod
    def cleanup(self, prefix: str, keep: int) -> int:
        """Clean up old snapshots, keeping the N most recent.

        Args:
            prefix: Snapshot prefix to filter (e.g., 'deploy')
            keep: Number of most recent snapshots to keep

        Returns:
            Number of snapshots deleted
        """

    @property
    @abstractmethod
    def supports_snapshots(self) -> bool:
        """Whether this storage backend supports snapshots."""

    @property
    @abstractmethod
    def snapshot_prefix(self) -> str:
        """Default snapshot prefix for this storage configuration."""
