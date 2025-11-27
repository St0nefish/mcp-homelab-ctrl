"""Tests for ZFS dataset management."""

from __future__ import annotations

import subprocess
from unittest.mock import MagicMock, call

import pytest

from deployer.config import DatasetConfig
from deployer.exceptions import SSHCommandError, ZFSError
from deployer.zfs import ZFSManager


class TestZFSManagerInit:
    """Tests for ZFSManager initialization."""

    def test_init_stores_ssh_client(self) -> None:
        """Test that SSH client is stored."""
        mock_ssh = MagicMock()
        manager = ZFSManager(ssh=mock_ssh)

        assert manager._ssh is mock_ssh


class TestDatasetExists:
    """Tests for _dataset_exists method."""

    def test_dataset_exists_returns_true_when_exists(self) -> None:
        """Test that _dataset_exists returns True when dataset exists."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "fast/media"
        manager = ZFSManager(ssh=mock_ssh)

        result = manager._dataset_exists("fast/media")

        assert result is True
        mock_ssh.run_remote.assert_called_once()
        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "zfs list" in call_args
        assert "fast/media" in call_args

    def test_dataset_exists_returns_false_when_not_exists(self) -> None:
        """Test that _dataset_exists returns False when dataset doesn't exist."""
        mock_ssh = MagicMock()
        error = subprocess.CalledProcessError(1, "ssh")
        error.stderr = ""
        mock_ssh.run_remote.side_effect = error
        manager = ZFSManager(ssh=mock_ssh)

        result = manager._dataset_exists("fast/missing")

        assert result is False

    def test_dataset_exists_raises_on_ssh_failure(self) -> None:
        """Test that _dataset_exists raises SystemExit on SSH connection failure."""
        mock_ssh = MagicMock()
        mock_ssh.target = "user@host"
        error = subprocess.CalledProcessError(255, "ssh")
        error.stderr = "Host key verification failed"
        mock_ssh.run_remote.side_effect = error
        manager = ZFSManager(ssh=mock_ssh)

        with pytest.raises(ZFSError):
            manager._dataset_exists("fast/missing")


class TestPrepareDatasets:
    """Tests for prepare_datasets method."""

    def test_prepare_datasets_empty_list(self) -> None:
        """Test that empty dataset list is a no-op."""
        mock_ssh = MagicMock()
        manager = ZFSManager(ssh=mock_ssh)

        # Should not call SSH at all
        manager.prepare_datasets([])

        mock_ssh.run_remote.assert_not_called()

    def test_prepare_datasets_skips_existing(self) -> None:
        """Test that existing datasets are skipped."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "fast/media"  # Dataset exists
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="fast/media",
            mountpoint="/fast/media",
            owner="stonefish",
            group="stonefish",
        )

        manager.prepare_datasets([dataset])

        # Should only call run_remote once (the exists check)
        assert mock_ssh.run_remote.call_count == 1

    def test_prepare_datasets_creates_new(self) -> None:
        """Test that new datasets are created."""
        mock_ssh = MagicMock()

        # First call (exists check) fails, subsequent calls succeed
        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            call_count[0] += 1
            if call_count[0] == 1:  # Exists check
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="fast/new",
            mountpoint="/fast/new",
            owner="stonefish",
            group="stonefish",
            properties={"compression": "lz4"},
        )

        manager.prepare_datasets([dataset])

        # Should have called: exists check, create, chown
        assert mock_ssh.run_remote.call_count == 3

    def test_prepare_datasets_create_command(self) -> None:
        """Test that create command is correct."""
        mock_ssh = MagicMock()

        calls: list[str] = []

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            if len(calls) == 1:  # Exists check
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",
            owner="app",
            group="app",
            properties={"compression": "zstd", "quota": "1T"},
        )

        manager.prepare_datasets([dataset])

        # Check create command (second call)
        create_cmd = calls[1]
        assert "sudo zfs create" in create_cmd
        assert "mountpoint=/tank/data" in create_cmd
        assert "compression=zstd" in create_cmd
        assert "quota=1T" in create_cmd
        assert "tank/data" in create_cmd

        # Check chown command (third call)
        chown_cmd = calls[2]
        assert "sudo chown app:app" in chown_cmd
        assert "/tank/data" in chown_cmd

    def test_prepare_datasets_multiple(self) -> None:
        """Test preparing multiple datasets."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "existing"  # All exist
        manager = ZFSManager(ssh=mock_ssh)

        datasets = [
            DatasetConfig(name="fast/media", mountpoint="/fast/media"),
            DatasetConfig(name="fast/config", mountpoint="/fast/config"),
            DatasetConfig(name="fast/data", mountpoint="/fast/data"),
        ]

        manager.prepare_datasets(datasets)

        # Should have called run_remote three times (one exists check per dataset)
        assert mock_ssh.run_remote.call_count == 3

    def test_prepare_datasets_default_owner_group(self) -> None:
        """Test that default owner/group (root:root) is used."""
        mock_ssh = MagicMock()

        calls: list[str] = []

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            if len(calls) == 1:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/default",
            mountpoint="/tank/default",
        )

        manager.prepare_datasets([dataset])

        # Check chown uses root:root
        chown_cmd = calls[2]
        assert "sudo chown root:root" in chown_cmd

    def test_prepare_datasets_failure_propagates(self) -> None:
        """Test that SSH failure during create propagates (raises SSHCommandError)."""
        mock_ssh = MagicMock()

        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            call_count[0] += 1
            if call_count[0] == 1:  # Exists check
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error  # Doesn't exist
            if call_count[0] == 2:  # Create
                raise SSHCommandError("Create failed")  # Create fails
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/fail",
            mountpoint="/tank/fail",
        )

        with pytest.raises(SSHCommandError):
            manager.prepare_datasets([dataset])

    def test_prepare_datasets_hides_output(self) -> None:
        """Test that individual commands hide output."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "existing"
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/visible",
            mountpoint="/tank/visible",
        )

        manager.prepare_datasets([dataset])

        # Verify hide_output=True was passed (we log our own messages)
        call_kwargs = mock_ssh.run_remote.call_args[1]
        assert call_kwargs.get("hide_output") is True

    def test_prepare_datasets_empty_properties(self) -> None:
        """Test that datasets with no properties work correctly."""
        mock_ssh = MagicMock()

        calls: list[str] = []

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            if len(calls) == 1:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/simple",
            mountpoint="/tank/simple",
        )

        manager.prepare_datasets([dataset])

        # Create command should still have mountpoint but no other -o options
        create_cmd = calls[1]
        assert "mountpoint=/tank/simple" in create_cmd
        # Should not have compression, quota, etc. since properties is empty
        assert "compression=" not in create_cmd
