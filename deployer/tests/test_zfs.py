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
        """Test that existing datasets skip creation but still validate."""
        mock_ssh = MagicMock()

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "zfs list" in cmd:
                return "fast/media"  # Dataset exists
            if "zfs get" in cmd:
                return "mountpoint\t/fast/media"  # Correct mountpoint
            if "stat" in cmd:
                return "stonefish\tstonefish"  # Correct owner/group
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="fast/media",
            mountpoint="/fast/media",
            owner="stonefish",
            group="stonefish",
        )

        manager.prepare_datasets([dataset])

        # Should call: exists check, then validation (exists check, zfs get, stat)
        assert mock_ssh.run_remote.call_count == 4

    def test_prepare_datasets_creates_new(self) -> None:
        """Test that new datasets are created and then validated."""
        mock_ssh = MagicMock()

        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            call_count[0] += 1
            # First exists check (before create) - doesn't exist
            if call_count[0] == 1 and "zfs list" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            # Validation exists check (after create) - now exists
            if "zfs list" in cmd:
                return "fast/new"
            if "zfs get" in cmd:
                return "mountpoint\t/fast/new\ncompression\tlz4"
            if "stat" in cmd:
                return "stonefish\tstonefish"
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

        # Should have called: exists check, create, chown, validation (exists, zfs get, stat)
        assert mock_ssh.run_remote.call_count == 6

    def test_prepare_datasets_create_command(self) -> None:
        """Test that create command is correct."""
        mock_ssh = MagicMock()

        calls: list[str] = []
        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            call_count[0] += 1
            # First exists check - doesn't exist
            if call_count[0] == 1 and "zfs list" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            # Validation phase
            if "zfs list" in cmd:
                return "tank/data"
            if "zfs get" in cmd:
                return "mountpoint\t/tank/data\ncompression\tzstd\nquota\t1T"
            if "stat" in cmd:
                return "app\tapp"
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

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "zfs list" in cmd:
                return "existing"  # All exist
            if "zfs get" in cmd:
                # Return correct mountpoint for whichever dataset is being checked
                if "fast/media" in cmd:
                    return "mountpoint\t/fast/media"
                if "fast/config" in cmd:
                    return "mountpoint\t/fast/config"
                if "fast/data" in cmd:
                    return "mountpoint\t/fast/data"
            if "stat" in cmd:
                return "root\troot"  # Default owner/group
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        datasets = [
            DatasetConfig(name="fast/media", mountpoint="/fast/media"),
            DatasetConfig(name="fast/config", mountpoint="/fast/config"),
            DatasetConfig(name="fast/data", mountpoint="/fast/data"),
        ]

        manager.prepare_datasets(datasets)

        # Each dataset: exists check + validation (exists, zfs get, stat) = 4 calls
        # 3 datasets * 4 = 12 calls
        assert mock_ssh.run_remote.call_count == 12

    def test_prepare_datasets_default_owner_group(self) -> None:
        """Test that default owner/group (root:root) is used."""
        mock_ssh = MagicMock()

        calls: list[str] = []
        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            call_count[0] += 1
            # First exists check - doesn't exist
            if call_count[0] == 1 and "zfs list" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            # Validation phase
            if "zfs list" in cmd:
                return "tank/default"
            if "zfs get" in cmd:
                return "mountpoint\t/tank/default"
            if "stat" in cmd:
                return "root\troot"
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

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "zfs list" in cmd:
                return "tank/visible"
            if "zfs get" in cmd:
                return "mountpoint\t/tank/visible"
            if "stat" in cmd:
                return "root\troot"
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/visible",
            mountpoint="/tank/visible",
        )

        manager.prepare_datasets([dataset])

        # Verify hide_output=True was passed for all calls
        for call in mock_ssh.run_remote.call_args_list:
            assert call[1].get("hide_output") is True

    def test_prepare_datasets_empty_properties(self) -> None:
        """Test that datasets with no properties work correctly."""
        mock_ssh = MagicMock()

        calls: list[str] = []
        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            call_count[0] += 1
            # First exists check - doesn't exist
            if call_count[0] == 1 and "zfs list" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            # Validation phase
            if "zfs list" in cmd:
                return "tank/simple"
            if "zfs get" in cmd:
                return "mountpoint\t/tank/simple"
            if "stat" in cmd:
                return "root\troot"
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


class TestValidation:
    """Tests for ZFS dataset validation."""

    def test_mountpoint_mismatch_is_fatal(self) -> None:
        """Test that mountpoint mismatch raises ZFSError."""
        mock_ssh = MagicMock()

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "zfs list" in cmd:
                return "tank/data"  # Exists
            if "zfs get" in cmd:
                return "mountpoint\t/wrong/path"  # Wrong mountpoint!
            if "stat" in cmd:
                return "root\troot"
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",  # Config says /tank/data
        )

        with pytest.raises(ZFSError):
            manager.prepare_datasets([dataset])

    def test_property_mismatch_logs_warning(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test that property mismatch logs a warning but doesn't fail."""
        mock_ssh = MagicMock()

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "zfs list" in cmd:
                return "tank/data"
            if "zfs get" in cmd:
                return "mountpoint\t/tank/data\ncompression\tlz4"  # Config wants zstd
            if "stat" in cmd:
                return "root\troot"
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",
            properties={"compression": "zstd"},  # Config wants zstd
        )

        # Should not raise
        manager.prepare_datasets([dataset])

        captured = capsys.readouterr()
        assert "Property mismatch" in captured.out
        assert "compression=lz4" in captured.out
        assert "config: zstd" in captured.out

    def test_owner_mismatch_logs_warning(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test that owner mismatch logs a warning but doesn't fail."""
        mock_ssh = MagicMock()

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "zfs list" in cmd:
                return "tank/data"
            if "zfs get" in cmd:
                return "mountpoint\t/tank/data"
            if "stat" in cmd:
                return "root\troot"  # Actual is root:root
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",
            owner="app",  # Config wants app
            group="app",
        )

        # Should not raise
        manager.prepare_datasets([dataset])

        captured = capsys.readouterr()
        assert "Owner mismatch" in captured.out
        assert "root" in captured.out
        assert "config: app" in captured.out

    def test_validation_after_create_confirms_exists(self) -> None:
        """Test that validation confirms dataset exists after creation."""
        mock_ssh = MagicMock()

        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            call_count[0] += 1
            # First exists check - doesn't exist
            if call_count[0] == 1 and "zfs list" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            # Validation exists check - still doesn't exist (create failed silently?)
            if "zfs list" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        mock_ssh.target = "user@host"
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",
        )

        # Should raise because validation finds dataset doesn't exist
        with pytest.raises(ZFSError):
            manager.prepare_datasets([dataset])
