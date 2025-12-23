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
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        assert manager._ssh is mock_ssh

    def test_init_stores_datasets(self) -> None:
        """Test that datasets are stored."""
        mock_ssh = MagicMock()
        datasets = [DatasetConfig(name="tank/data", mountpoint="/tank/data")]
        manager = ZFSManager(ssh=mock_ssh, datasets=datasets)

        assert manager._datasets == datasets

    def test_supports_snapshots(self) -> None:
        """Test that ZFS supports snapshots."""
        mock_ssh = MagicMock()
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        assert manager.supports_snapshots is True


class TestDatasetExists:
    """Tests for _dataset_exists method."""

    def test_dataset_exists_returns_true_when_exists(self) -> None:
        """Test that _dataset_exists returns True when dataset exists."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "fast/media"
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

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
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        result = manager._dataset_exists("fast/missing")

        assert result is False

    def test_dataset_exists_raises_on_ssh_failure(self) -> None:
        """Test that _dataset_exists raises SystemExit on SSH connection failure."""
        mock_ssh = MagicMock()
        mock_ssh.target = "user@host"
        error = subprocess.CalledProcessError(255, "ssh")
        error.stderr = "Host key verification failed"
        mock_ssh.run_remote.side_effect = error
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        with pytest.raises(ZFSError, match="SSH connection failed"):
            manager._dataset_exists("fast/missing")


class TestPrepare:
    """Tests for prepare method."""

    def test_prepare_empty_list(self) -> None:
        """Test that empty dataset list is a no-op."""
        mock_ssh = MagicMock()
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        # Should not call SSH at all
        manager.prepare()

        mock_ssh.run_remote.assert_not_called()

    def test_prepare_skips_existing(self) -> None:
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

        dataset = DatasetConfig(
            name="fast/media",
            mountpoint="/fast/media",
            owner="stonefish",
            group="stonefish",
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        manager.prepare()

        # Should call: exists check, then validation (exists check, zfs get, stat)
        assert mock_ssh.run_remote.call_count == 4

    def test_prepare_creates_new(self) -> None:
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

        dataset = DatasetConfig(
            name="fast/new",
            mountpoint="/fast/new",
            owner="stonefish",
            group="stonefish",
            properties={"compression": "lz4"},
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        manager.prepare()

        # Should have called: exists check, create, chown, validation (exists, zfs get, stat)
        assert mock_ssh.run_remote.call_count == 6

    def test_prepare_create_command(self) -> None:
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

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",
            owner="app",
            group="app",
            properties={"compression": "zstd", "quota": "1T"},
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        manager.prepare()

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

    def test_prepare_multiple(self) -> None:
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

        datasets = [
            DatasetConfig(name="fast/media", mountpoint="/fast/media"),
            DatasetConfig(name="fast/config", mountpoint="/fast/config"),
            DatasetConfig(name="fast/data", mountpoint="/fast/data"),
        ]
        manager = ZFSManager(ssh=mock_ssh, datasets=datasets)

        manager.prepare()

        # Each dataset: exists check + validation (exists, zfs get, stat) = 4 calls
        # 3 datasets * 4 = 12 calls
        assert mock_ssh.run_remote.call_count == 12

    def test_prepare_default_owner_group(self) -> None:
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

        dataset = DatasetConfig(
            name="tank/default",
            mountpoint="/tank/default",
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        manager.prepare()

        # Check chown uses root:root
        chown_cmd = calls[2]
        assert "sudo chown root:root" in chown_cmd

    def test_prepare_failure_propagates(self) -> None:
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

        dataset = DatasetConfig(
            name="tank/fail",
            mountpoint="/tank/fail",
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        with pytest.raises(SSHCommandError, match="Create failed"):
            manager.prepare()

    def test_prepare_hides_output(self) -> None:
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

        dataset = DatasetConfig(
            name="tank/visible",
            mountpoint="/tank/visible",
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        manager.prepare()

        # Verify hide_output=True was passed for all calls
        for call in mock_ssh.run_remote.call_args_list:
            assert call[1].get("hide_output") is True

    def test_prepare_empty_properties(self) -> None:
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

        dataset = DatasetConfig(
            name="tank/simple",
            mountpoint="/tank/simple",
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        manager.prepare()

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

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",  # Config says /tank/data
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        with pytest.raises(ZFSError, match="mountpoint mismatch"):
            manager.prepare()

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

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",
            properties={"compression": "zstd"},  # Config wants zstd
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        # Should not raise
        manager.prepare()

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

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",
            owner="app",  # Config wants app
            group="app",
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        # Should not raise
        manager.prepare()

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

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[dataset])

        # Should raise because validation finds dataset doesn't exist
        with pytest.raises(ZFSError, match="does not exist after creation"):
            manager.prepare()


class TestSnapshot:
    """Tests for snapshot method."""

    def test_snapshot_creates_snapshots(self) -> None:
        """Test that snapshot creates snapshots for each dataset."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "tank/data"  # Dataset exists

        datasets = [
            DatasetConfig(name="tank/data", mountpoint="/tank/data"),
            DatasetConfig(name="tank/config", mountpoint="/tank/config"),
        ]
        manager = ZFSManager(ssh=mock_ssh, datasets=datasets)

        snapshots = manager.snapshot(prefix="deploy", git_sha="abc1234def")

        assert len(snapshots) == 2
        # Snapshot names should contain prefix, git sha, and dataset name
        assert all("deploy-abc1234" in s for s in snapshots)
        assert any("tank/data@" in s for s in snapshots)
        assert any("tank/config@" in s for s in snapshots)

    def test_snapshot_empty_list_returns_empty(self) -> None:
        """Test that empty dataset list returns empty snapshot list."""
        mock_ssh = MagicMock()
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        snapshots = manager.snapshot(prefix="deploy", git_sha="abc1234")

        assert snapshots == []
        mock_ssh.run_remote.assert_not_called()

    def test_snapshot_skips_nonexistent_dataset(self) -> None:
        """Test that nonexistent datasets are skipped."""
        mock_ssh = MagicMock()

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "zfs list" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        datasets = [DatasetConfig(name="tank/missing", mountpoint="/tank/missing")]
        manager = ZFSManager(ssh=mock_ssh, datasets=datasets)

        snapshots = manager.snapshot(prefix="deploy", git_sha="abc1234")

        assert snapshots == []

    def test_snapshot_command_format(self) -> None:
        """Test that snapshot command is correctly formatted."""
        mock_ssh = MagicMock()
        calls: list[str] = []

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            return "tank/data"

        mock_ssh.run_remote.side_effect = mock_run_remote

        datasets = [DatasetConfig(name="tank/data", mountpoint="/tank/data")]
        manager = ZFSManager(ssh=mock_ssh, datasets=datasets)
        manager.snapshot(prefix="deploy", git_sha="abc1234")

        # Find the snapshot command
        snapshot_cmd = [c for c in calls if "zfs snapshot" in c][0]
        assert "sudo zfs snapshot" in snapshot_cmd
        assert "tank/data@deploy-abc1234" in snapshot_cmd


class TestListSnapshots:
    """Tests for list_snapshots method."""

    def test_list_snapshots_returns_matching(self) -> None:
        """Test that list_snapshots returns snapshots matching prefix."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = (
            "tank/data@deploy-abc1234-20250101T120000\n"
            "tank/data@deploy-def5678-20250102T120000\n"
            "tank/data@autosnap_2025-01-01_00:00:00_daily\n"
        )
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        snapshots = manager.list_snapshots("tank/data", "deploy")

        assert len(snapshots) == 2
        assert "tank/data@deploy-abc1234-20250101T120000" in snapshots
        assert "tank/data@deploy-def5678-20250102T120000" in snapshots
        # Should not include sanoid snapshot
        assert not any("autosnap" in s for s in snapshots)

    def test_list_snapshots_returns_empty_on_error(self) -> None:
        """Test that list_snapshots returns empty list on error."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.side_effect = subprocess.CalledProcessError(1, "ssh")
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        snapshots = manager.list_snapshots("tank/missing", "deploy")

        assert snapshots == []


class TestRollback:
    """Tests for rollback method."""

    def test_rollback_calls_zfs_rollback(self) -> None:
        """Test that rollback calls zfs rollback."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        manager.rollback("tank/data@deploy-abc1234-20250101T120000")

        mock_ssh.run_remote.assert_called_once()
        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "sudo zfs rollback -r" in call_args
        assert "tank/data@deploy-abc1234-20250101T120000" in call_args

    def test_rollback_raises_on_failure(self) -> None:
        """Test that rollback raises ZFSError on failure."""
        mock_ssh = MagicMock()
        error = subprocess.CalledProcessError(1, "ssh")
        error.stderr = "cannot rollback"
        mock_ssh.run_remote.side_effect = error
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        with pytest.raises(ZFSError, match="Failed to rollback"):
            manager.rollback("tank/data@deploy-abc1234-20250101T120000")


class TestCleanup:
    """Tests for cleanup method."""

    def test_cleanup_keeps_recent_snapshots(self) -> None:
        """Test that cleanup keeps the N most recent snapshots."""
        mock_ssh = MagicMock()

        calls: list[str] = []

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            if "zfs list -t snapshot" in cmd:
                return (
                    "tank/data@deploy-aaa-20250101T100000\n"
                    "tank/data@deploy-bbb-20250101T110000\n"
                    "tank/data@deploy-ccc-20250101T120000\n"
                    "tank/data@deploy-ddd-20250101T130000\n"
                    "tank/data@deploy-eee-20250101T140000\n"
                )
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        datasets = [DatasetConfig(name="tank/data", mountpoint="/tank/data")]
        manager = ZFSManager(ssh=mock_ssh, datasets=datasets)
        deleted = manager.cleanup(prefix="deploy", keep=3)

        # Should delete 2 oldest (aaa, bbb), keep 3 newest (ccc, ddd, eee)
        assert deleted == 2
        destroy_calls = [c for c in calls if "zfs destroy" in c]
        assert len(destroy_calls) == 2
        assert any("aaa" in c for c in destroy_calls)
        assert any("bbb" in c for c in destroy_calls)

    def test_cleanup_does_nothing_when_under_limit(self) -> None:
        """Test that cleanup does nothing when snapshot count <= keep."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = (
            "tank/data@deploy-aaa-20250101T100000\n"
            "tank/data@deploy-bbb-20250101T110000\n"
        )

        datasets = [DatasetConfig(name="tank/data", mountpoint="/tank/data")]
        manager = ZFSManager(ssh=mock_ssh, datasets=datasets)
        deleted = manager.cleanup(prefix="deploy", keep=5)

        assert deleted == 0
        # Should only call list, not destroy
        assert mock_ssh.run_remote.call_count == 1

    def test_cleanup_empty_datasets_returns_zero(self) -> None:
        """Test that empty dataset list returns 0."""
        mock_ssh = MagicMock()
        manager = ZFSManager(ssh=mock_ssh, datasets=[])

        deleted = manager.cleanup(prefix="deploy", keep=5)

        assert deleted == 0
        mock_ssh.run_remote.assert_not_called()
