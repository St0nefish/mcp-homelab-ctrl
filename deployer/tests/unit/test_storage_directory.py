"""Unit tests for DirectoryStorageManager."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from deployer.config import DirectoryConfig
from deployer.storage_directory import DirectoryStorageManager


@pytest.fixture
def mock_ssh() -> MagicMock:
    """Create mock SSH client."""
    return MagicMock()


class TestDirectoryStorageManagerInit:
    """Tests for DirectoryStorageManager initialization."""

    def test_init_stores_ssh_client(self, mock_ssh: MagicMock) -> None:
        """SSH client is stored during init."""
        manager = DirectoryStorageManager(mock_ssh, [])
        assert manager._ssh is mock_ssh

    def test_init_stores_directories(self, mock_ssh: MagicMock) -> None:
        """Directories list is stored during init."""
        dirs = [
            DirectoryConfig(path="/opt/app", owner="appuser", group="appgroup"),
            DirectoryConfig(path="/data/app", owner="datauser", group="datagroup"),
        ]
        manager = DirectoryStorageManager(mock_ssh, dirs)
        assert manager._directories == dirs


class TestSupportsSnapshots:
    """Tests for supports_snapshots property."""

    def test_supports_snapshots_returns_false(self, mock_ssh: MagicMock) -> None:
        """Directory storage does not support snapshots."""
        manager = DirectoryStorageManager(mock_ssh, [])
        assert manager.supports_snapshots is False


class TestSnapshotPrefix:
    """Tests for snapshot_prefix property."""

    def test_snapshot_prefix_returns_empty(self, mock_ssh: MagicMock) -> None:
        """No snapshot prefix for directory storage."""
        manager = DirectoryStorageManager(mock_ssh, [])
        assert manager.snapshot_prefix == ""


class TestPrepare:
    """Tests for prepare method."""

    def test_prepare_empty_list(self, mock_ssh: MagicMock) -> None:
        """Empty directories list does nothing."""
        manager = DirectoryStorageManager(mock_ssh, [])
        manager.prepare()
        mock_ssh.prepare_directory.assert_not_called()

    def test_prepare_single_directory(self, mock_ssh: MagicMock) -> None:
        """Single directory is prepared with correct parameters."""
        dirs = [
            DirectoryConfig(path="/opt/app", owner="appuser", group="appgroup", mode="755"),
        ]
        manager = DirectoryStorageManager(mock_ssh, dirs)
        manager.prepare()

        mock_ssh.prepare_directory.assert_called_once_with(
            path="/opt/app",
            owner="appuser",
            group="appgroup",
            mode="755",
        )

    def test_prepare_multiple_directories(self, mock_ssh: MagicMock) -> None:
        """Multiple directories are all prepared."""
        dirs = [
            DirectoryConfig(path="/opt/app", owner="app", group="app"),
            DirectoryConfig(path="/data/app", owner="data", group="data", mode="700"),
            DirectoryConfig(path="/var/log/app", owner="root", group="adm", mode="750"),
        ]
        manager = DirectoryStorageManager(mock_ssh, dirs)
        manager.prepare()

        assert mock_ssh.prepare_directory.call_count == 3
        calls = mock_ssh.prepare_directory.call_args_list

        # Check first call
        assert calls[0].kwargs["path"] == "/opt/app"
        assert calls[0].kwargs["owner"] == "app"
        assert calls[0].kwargs["group"] == "app"
        assert calls[0].kwargs["mode"] == "755"  # default

        # Check second call
        assert calls[1].kwargs["path"] == "/data/app"
        assert calls[1].kwargs["owner"] == "data"
        assert calls[1].kwargs["group"] == "data"
        assert calls[1].kwargs["mode"] == "700"

        # Check third call
        assert calls[2].kwargs["path"] == "/var/log/app"
        assert calls[2].kwargs["owner"] == "root"
        assert calls[2].kwargs["group"] == "adm"
        assert calls[2].kwargs["mode"] == "750"


class TestSnapshot:
    """Tests for snapshot method."""

    def test_snapshot_returns_empty_list(self, mock_ssh: MagicMock) -> None:
        """Snapshot always returns empty list (not supported)."""
        manager = DirectoryStorageManager(mock_ssh, [])
        result = manager.snapshot(prefix="deploy", git_sha="abc123")
        assert result == []

    def test_snapshot_with_directories(self, mock_ssh: MagicMock) -> None:
        """Snapshot returns empty list even with directories configured."""
        dirs = [DirectoryConfig(path="/opt/app", owner="app", group="app")]
        manager = DirectoryStorageManager(mock_ssh, dirs)
        result = manager.snapshot(prefix="deploy", git_sha="abc123")
        assert result == []


class TestRollback:
    """Tests for rollback method."""

    def test_rollback_is_noop(self, mock_ssh: MagicMock) -> None:
        """Rollback does nothing (git handles rollback)."""
        manager = DirectoryStorageManager(mock_ssh, [])
        # Should not raise
        manager.rollback("some-snapshot-id")
        # No SSH calls expected
        mock_ssh.run_remote.assert_not_called()


class TestCleanup:
    """Tests for cleanup method."""

    def test_cleanup_returns_zero(self, mock_ssh: MagicMock) -> None:
        """Cleanup always returns 0 (no snapshots to clean)."""
        manager = DirectoryStorageManager(mock_ssh, [])
        result = manager.cleanup(prefix="deploy", keep=5)
        assert result == 0

    def test_cleanup_with_directories(self, mock_ssh: MagicMock) -> None:
        """Cleanup returns 0 even with directories configured."""
        dirs = [DirectoryConfig(path="/opt/app", owner="app", group="app")]
        manager = DirectoryStorageManager(mock_ssh, dirs)
        result = manager.cleanup(prefix="deploy", keep=5)
        assert result == 0
