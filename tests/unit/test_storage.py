"""Tests for the StorageManager abstract base class."""

from __future__ import annotations

import pytest

from deployer.storage import StorageManager


class TestStorageManagerABC:
    """Tests for StorageManager abstract base class."""

    def test_cannot_instantiate_directly(self) -> None:
        """StorageManager cannot be instantiated directly."""
        with pytest.raises(TypeError, match="Can't instantiate abstract class"):
            StorageManager()  # type: ignore[abstract]

    def test_abstract_methods_defined(self) -> None:
        """StorageManager defines required abstract methods."""
        abstract_methods = StorageManager.__abstractmethods__
        assert "prepare" in abstract_methods
        assert "snapshot" in abstract_methods
        assert "rollback" in abstract_methods
        assert "cleanup" in abstract_methods
        assert "supports_snapshots" in abstract_methods
        assert "snapshot_prefix" in abstract_methods

    def test_incomplete_implementation_fails(self) -> None:
        """Subclass missing abstract methods cannot be instantiated."""

        class PartialStorage(StorageManager):
            def prepare(self) -> None:
                pass

        with pytest.raises(TypeError, match="Can't instantiate abstract class"):
            PartialStorage()  # type: ignore[abstract]


class TestStorageManagerContract:
    """Tests verifying the StorageManager interface contract."""

    def test_complete_implementation_can_instantiate(self) -> None:
        """A complete implementation can be instantiated."""

        class CompleteStorage(StorageManager):
            def prepare(self) -> None:
                pass

            def snapshot(self, prefix: str, build_id: str) -> list[str]:
                return [f"{prefix}-{build_id}"]

            def rollback(self, snapshot_id: str) -> None:
                pass

            def cleanup(self, prefix: str, keep: int) -> int:
                return 0

            @property
            def supports_snapshots(self) -> bool:
                return True

            @property
            def snapshot_prefix(self) -> str:
                return "test"

        storage = CompleteStorage()
        assert storage is not None

    def test_supports_snapshots_returns_bool(self) -> None:
        """supports_snapshots property returns a boolean."""

        class SnapshotStorage(StorageManager):
            def prepare(self) -> None:
                pass

            def snapshot(self, prefix: str, build_id: str) -> list[str]:
                return []

            def rollback(self, snapshot_id: str) -> None:
                pass

            def cleanup(self, prefix: str, keep: int) -> int:
                return 0

            @property
            def supports_snapshots(self) -> bool:
                return True

            @property
            def snapshot_prefix(self) -> str:
                return "snap"

        storage = SnapshotStorage()
        assert storage.supports_snapshots is True
        assert isinstance(storage.supports_snapshots, bool)

    def test_snapshot_prefix_returns_string(self) -> None:
        """snapshot_prefix property returns a string."""

        class PrefixStorage(StorageManager):
            def prepare(self) -> None:
                pass

            def snapshot(self, prefix: str, build_id: str) -> list[str]:
                return []

            def rollback(self, snapshot_id: str) -> None:
                pass

            def cleanup(self, prefix: str, keep: int) -> int:
                return 0

            @property
            def supports_snapshots(self) -> bool:
                return False

            @property
            def snapshot_prefix(self) -> str:
                return "deploy"

        storage = PrefixStorage()
        assert storage.snapshot_prefix == "deploy"
        assert isinstance(storage.snapshot_prefix, str)

    def test_snapshot_returns_list(self) -> None:
        """snapshot method returns a list of snapshot identifiers."""

        class ListStorage(StorageManager):
            def prepare(self) -> None:
                pass

            def snapshot(self, prefix: str, build_id: str) -> list[str]:
                return [f"{prefix}-{build_id}-1", f"{prefix}-{build_id}-2"]

            def rollback(self, snapshot_id: str) -> None:
                pass

            def cleanup(self, prefix: str, keep: int) -> int:
                return 0

            @property
            def supports_snapshots(self) -> bool:
                return True

            @property
            def snapshot_prefix(self) -> str:
                return "snap"

        storage = ListStorage()
        snapshots = storage.snapshot("deploy", "abc123")
        assert isinstance(snapshots, list)
        assert len(snapshots) == 2
        assert all(isinstance(s, str) for s in snapshots)

    def test_cleanup_returns_int(self) -> None:
        """cleanup method returns count of deleted snapshots."""

        class CleanupStorage(StorageManager):
            def prepare(self) -> None:
                pass

            def snapshot(self, prefix: str, build_id: str) -> list[str]:
                return []

            def rollback(self, snapshot_id: str) -> None:
                pass

            def cleanup(self, prefix: str, keep: int) -> int:
                return 5

            @property
            def supports_snapshots(self) -> bool:
                return True

            @property
            def snapshot_prefix(self) -> str:
                return "snap"

        storage = CleanupStorage()
        deleted = storage.cleanup("deploy", keep=3)
        assert deleted == 5
        assert isinstance(deleted, int)
