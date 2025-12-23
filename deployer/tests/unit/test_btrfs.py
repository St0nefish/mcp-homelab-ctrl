"""Tests for Btrfs subvolume management."""

from __future__ import annotations

import subprocess
from unittest.mock import MagicMock

import pytest

from deployer.config import SubvolumeConfig
from deployer.exceptions import BtrfsError, SSHCommandError
from deployer.btrfs import BtrfsManager


class TestBtrfsManagerInit:
    """Tests for BtrfsManager initialization."""

    def test_init_stores_ssh_client(self) -> None:
        """Test that SSH client is stored."""
        mock_ssh = MagicMock()
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        assert manager._ssh is mock_ssh

    def test_init_stores_subvolumes(self) -> None:
        """Test that subvolumes are stored."""
        mock_ssh = MagicMock()
        subvolumes = [SubvolumeConfig(path="/data/app")]
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=subvolumes)

        assert manager._subvolumes == subvolumes

    def test_supports_snapshots(self) -> None:
        """Test that Btrfs supports snapshots."""
        mock_ssh = MagicMock()
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        assert manager.supports_snapshots is True


class TestSubvolumeExists:
    """Tests for _subvolume_exists method."""

    def test_subvolume_exists_returns_true_when_exists(self) -> None:
        """Test that _subvolume_exists returns True when subvolume exists."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "/data/myapp\n  Name: ...\n"
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        result = manager._subvolume_exists("/data/myapp")

        assert result is True
        mock_ssh.run_remote.assert_called_once()
        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "btrfs subvolume show" in call_args
        assert "/data/myapp" in call_args

    def test_subvolume_exists_returns_false_when_not_exists(self) -> None:
        """Test that _subvolume_exists returns False when subvolume doesn't exist."""
        mock_ssh = MagicMock()
        error = subprocess.CalledProcessError(1, "ssh")
        error.stderr = ""
        mock_ssh.run_remote.side_effect = error
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        result = manager._subvolume_exists("/data/missing")

        assert result is False

    def test_subvolume_exists_raises_on_ssh_failure(self) -> None:
        """Test that _subvolume_exists raises SystemExit on SSH connection failure."""
        mock_ssh = MagicMock()
        mock_ssh.target = "user@host"
        error = subprocess.CalledProcessError(255, "ssh")
        error.stderr = "Host key verification failed"
        mock_ssh.run_remote.side_effect = error
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        with pytest.raises(BtrfsError, match="SSH connection failed"):
            manager._subvolume_exists("/data/missing")


class TestPrepare:
    """Tests for prepare method."""

    def test_prepare_empty_list(self) -> None:
        """Test that empty subvolume list is a no-op."""
        mock_ssh = MagicMock()
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        # Should not call SSH at all
        manager.prepare()

        mock_ssh.run_remote.assert_not_called()

    def test_prepare_skips_existing(self) -> None:
        """Test that existing subvolumes skip creation but still validate."""
        mock_ssh = MagicMock()

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "btrfs subvolume show" in cmd:
                return "/data/myapp\n  Name: myapp"  # Subvolume exists
            if "stat" in cmd:
                return "stonefish\tstonefish"  # Correct owner/group
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolume = SubvolumeConfig(
            path="/data/myapp",
            owner="stonefish",
            group="stonefish",
        )
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[subvolume])

        manager.prepare()

        # Should call: exists check, then validation (exists check, stat)
        assert mock_ssh.run_remote.call_count == 3

    def test_prepare_creates_new(self) -> None:
        """Test that new subvolumes are created and then validated."""
        mock_ssh = MagicMock()

        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            call_count[0] += 1
            # First exists check (before create) - doesn't exist
            if call_count[0] == 1 and "btrfs subvolume show" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            # Validation exists check (after create) - now exists
            if "btrfs subvolume show" in cmd:
                return "/data/new\n  Name: new"
            if "stat" in cmd:
                return "stonefish\tstonefish"
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolume = SubvolumeConfig(
            path="/data/new",
            owner="stonefish",
            group="stonefish",
        )
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[subvolume])

        manager.prepare()

        # Should have called: exists check, mkdir, create, chown, mkdir snapshots, chown snapshots, validation (exists, stat)
        assert mock_ssh.run_remote.call_count == 8

    def test_prepare_create_command(self) -> None:
        """Test that create command is correct."""
        mock_ssh = MagicMock()

        calls: list[str] = []
        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            call_count[0] += 1
            # First exists check - doesn't exist
            if call_count[0] == 1 and "btrfs subvolume show" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            # Validation phase
            if "btrfs subvolume show" in cmd:
                return "/data/app\n  Name: app"
            if "stat" in cmd:
                return "app\tapp"
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolume = SubvolumeConfig(
            path="/data/app",
            owner="app",
            group="app",
        )
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[subvolume])

        manager.prepare()

        # Check create command (third call, after mkdir)
        create_cmd = calls[2]
        assert "sudo btrfs subvolume create" in create_cmd
        assert "/data/app" in create_cmd

        # Check chown command (fourth call)
        chown_cmd = calls[3]
        assert "sudo chown app:app" in chown_cmd
        assert "/data/app" in chown_cmd

    def test_prepare_multiple(self) -> None:
        """Test preparing multiple subvolumes."""
        mock_ssh = MagicMock()

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "btrfs subvolume show" in cmd:
                return "existing"  # All exist
            if "stat" in cmd:
                return "root\troot"  # Default owner/group
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolumes = [
            SubvolumeConfig(path="/data/app1"),
            SubvolumeConfig(path="/data/app2"),
            SubvolumeConfig(path="/data/app3"),
        ]
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=subvolumes)

        manager.prepare()

        # Each subvolume: exists check + validation (exists, stat) = 3 calls
        # 3 subvolumes * 3 = 9 calls
        assert mock_ssh.run_remote.call_count == 9

    def test_prepare_default_owner_group(self) -> None:
        """Test that default owner/group (root:root) is used."""
        mock_ssh = MagicMock()

        calls: list[str] = []
        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            call_count[0] += 1
            # First exists check - doesn't exist
            if call_count[0] == 1 and "btrfs subvolume show" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            # Validation phase
            if "btrfs subvolume show" in cmd:
                return "/data/default"
            if "stat" in cmd:
                return "root\troot"
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolume = SubvolumeConfig(path="/data/default")
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[subvolume])

        manager.prepare()

        # Check chown uses root:root
        chown_cmd = calls[3]
        assert "sudo chown root:root" in chown_cmd

    def test_prepare_failure_propagates(self) -> None:
        """Test that SSH failure during create propagates."""
        mock_ssh = MagicMock()

        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            call_count[0] += 1
            if call_count[0] == 1:  # Exists check
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error  # Doesn't exist
            if call_count[0] == 3:  # Create (after mkdir)
                raise SSHCommandError("Create failed")  # Create fails
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolume = SubvolumeConfig(path="/data/fail")
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[subvolume])

        with pytest.raises(SSHCommandError, match="Create failed"):
            manager.prepare()


class TestValidation:
    """Tests for Btrfs subvolume validation."""

    def test_owner_mismatch_logs_warning(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test that owner mismatch logs a warning but doesn't fail."""
        mock_ssh = MagicMock()

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "btrfs subvolume show" in cmd:
                return "/data/app"  # Exists
            if "stat" in cmd:
                return "root\troot"  # Actual is root:root
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolume = SubvolumeConfig(
            path="/data/app",
            owner="app",  # Config wants app
            group="app",
        )
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[subvolume])

        # Should not raise
        manager.prepare()

        captured = capsys.readouterr()
        assert "Owner mismatch" in captured.out
        assert "root" in captured.out
        assert "config: app" in captured.out

    def test_validation_after_create_confirms_exists(self) -> None:
        """Test that validation confirms subvolume exists after creation."""
        mock_ssh = MagicMock()

        call_count = [0]

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            call_count[0] += 1
            # First exists check - doesn't exist
            if call_count[0] == 1 and "btrfs subvolume show" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            # Validation exists check - still doesn't exist (create failed silently?)
            if "btrfs subvolume show" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        mock_ssh.target = "user@host"

        subvolume = SubvolumeConfig(path="/data/fail")
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[subvolume])

        # Should raise because validation finds subvolume doesn't exist
        with pytest.raises(BtrfsError, match="does not exist after creation"):
            manager.prepare()


class TestSnapshot:
    """Tests for snapshot method."""

    def test_snapshot_creates_snapshots(self) -> None:
        """Test that snapshot creates snapshots for each subvolume."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "/data/app"  # Subvolume exists

        subvolumes = [
            SubvolumeConfig(path="/data/app1"),
            SubvolumeConfig(path="/data/app2"),
        ]
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=subvolumes)

        snapshots = manager.snapshot(prefix="deploy", git_sha="abc1234def")

        assert len(snapshots) == 2
        # Snapshot paths should contain prefix, git sha, and be in .snapshots dir
        assert all("deploy-abc1234" in s for s in snapshots)
        assert all(".snapshots" in s for s in snapshots)
        assert any("/data/app1/.snapshots/" in s for s in snapshots)
        assert any("/data/app2/.snapshots/" in s for s in snapshots)

    def test_snapshot_empty_list_returns_empty(self) -> None:
        """Test that empty subvolume list returns empty snapshot list."""
        mock_ssh = MagicMock()
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        snapshots = manager.snapshot(prefix="deploy", git_sha="abc1234")

        assert snapshots == []
        mock_ssh.run_remote.assert_not_called()

    def test_snapshot_skips_nonexistent_subvolume(self) -> None:
        """Test that nonexistent subvolumes are skipped."""
        mock_ssh = MagicMock()

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            if "btrfs subvolume show" in cmd:
                error = subprocess.CalledProcessError(1, "ssh")
                error.stderr = ""
                raise error
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolumes = [SubvolumeConfig(path="/data/missing")]
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=subvolumes)

        snapshots = manager.snapshot(prefix="deploy", git_sha="abc1234")

        assert snapshots == []

    def test_snapshot_command_format(self) -> None:
        """Test that snapshot command is correctly formatted."""
        mock_ssh = MagicMock()
        calls: list[str] = []

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            return "/data/app"

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolumes = [SubvolumeConfig(path="/data/app")]
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=subvolumes)
        manager.snapshot(prefix="deploy", git_sha="abc1234")

        # Find the snapshot command
        snapshot_cmd = [c for c in calls if "btrfs subvolume snapshot" in c][0]
        assert "sudo btrfs subvolume snapshot -r" in snapshot_cmd
        assert "/data/app" in snapshot_cmd
        assert ".snapshots/deploy-abc1234" in snapshot_cmd


class TestListSnapshots:
    """Tests for list_snapshots method."""

    def test_list_snapshots_returns_matching(self) -> None:
        """Test that list_snapshots returns snapshots matching prefix."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = (
            "deploy-abc1234-20250101T120000\n"
            "deploy-def5678-20250102T120000\n"
            "manual-backup\n"
        )
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        snapshots = manager.list_snapshots("/data/app", "deploy")

        assert len(snapshots) == 2
        assert "/data/app/.snapshots/deploy-abc1234-20250101T120000" in snapshots
        assert "/data/app/.snapshots/deploy-def5678-20250102T120000" in snapshots
        # Should not include manual snapshot
        assert not any("manual" in s for s in snapshots)

    def test_list_snapshots_returns_empty_on_error(self) -> None:
        """Test that list_snapshots returns empty list on error."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.side_effect = subprocess.CalledProcessError(1, "ssh")
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        snapshots = manager.list_snapshots("/data/missing", "deploy")

        assert snapshots == []


class TestRollback:
    """Tests for rollback method."""

    def test_rollback_replaces_subvolume(self) -> None:
        """Test that rollback replaces subvolume with snapshot."""
        mock_ssh = MagicMock()
        calls: list[str] = []

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        manager.rollback("/data/app/.snapshots/deploy-abc1234-20250101T120000")

        # Should have 4 commands: mv, snapshot, cleanup nested snapshots, delete old
        assert len(calls) == 4

        # Check mv command
        assert "sudo mv" in calls[0]
        assert "/data/app" in calls[0]
        assert "/data/app.old" in calls[0]

        # Check snapshot command (creates writable copy from moved location)
        assert "btrfs subvolume snapshot" in calls[1]
        # Snapshot path is now at .old/.snapshots/... after the move
        assert "/data/app.old/.snapshots/deploy-abc1234-20250101T120000" in calls[1]
        assert "-r" not in calls[1]  # Should be writable, not readonly

        # Check cleanup of nested snapshots in .old
        assert "find" in calls[2]
        assert "/data/app.old/.snapshots" in calls[2]
        assert "btrfs subvolume delete" in calls[2]

        # Check delete old subvolume command
        assert "btrfs subvolume delete" in calls[3]
        assert "/data/app.old" in calls[3]

    def test_rollback_raises_on_failure(self) -> None:
        """Test that rollback raises BtrfsError on failure."""
        mock_ssh = MagicMock()
        error = subprocess.CalledProcessError(1, "ssh")
        error.stderr = "cannot rollback"
        mock_ssh.run_remote.side_effect = error
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        with pytest.raises(BtrfsError, match="Failed to rollback"):
            manager.rollback("/data/app/.snapshots/deploy-abc1234-20250101T120000")

    def test_rollback_invalid_path_format(self) -> None:
        """Test that rollback raises on invalid snapshot path."""
        mock_ssh = MagicMock()
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        with pytest.raises(BtrfsError, match="Invalid snapshot path format"):
            manager.rollback("/data/app/invalid-path")


class TestCleanup:
    """Tests for cleanup method."""

    def test_cleanup_keeps_recent_snapshots(self) -> None:
        """Test that cleanup keeps the N most recent snapshots."""
        mock_ssh = MagicMock()

        calls: list[str] = []

        def mock_run_remote(cmd: str, hide_output: bool = False, check: bool = True) -> str:
            calls.append(cmd)
            if "ls -1t" in cmd:
                return (
                    "deploy-eee-20250101T140000\n"
                    "deploy-ddd-20250101T130000\n"
                    "deploy-ccc-20250101T120000\n"
                    "deploy-bbb-20250101T110000\n"
                    "deploy-aaa-20250101T100000\n"
                )
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        subvolumes = [SubvolumeConfig(path="/data/app")]
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=subvolumes)
        deleted = manager.cleanup(prefix="deploy", keep=3)

        # Should delete 2 oldest (aaa, bbb), keep 3 newest (ccc, ddd, eee)
        assert deleted == 2
        delete_calls = [c for c in calls if "btrfs subvolume delete" in c]
        assert len(delete_calls) == 2
        assert any("aaa" in c for c in delete_calls)
        assert any("bbb" in c for c in delete_calls)

    def test_cleanup_does_nothing_when_under_limit(self) -> None:
        """Test that cleanup does nothing when snapshot count <= keep."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = (
            "deploy-aaa-20250101T100000\n"
            "deploy-bbb-20250101T110000\n"
        )

        subvolumes = [SubvolumeConfig(path="/data/app")]
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=subvolumes)
        deleted = manager.cleanup(prefix="deploy", keep=5)

        assert deleted == 0
        # Should only call list, not delete
        assert mock_ssh.run_remote.call_count == 1

    def test_cleanup_empty_subvolumes_returns_zero(self) -> None:
        """Test that empty subvolume list returns 0."""
        mock_ssh = MagicMock()
        manager = BtrfsManager(ssh=mock_ssh, subvolumes=[])

        deleted = manager.cleanup(prefix="deploy", keep=5)

        assert deleted == 0
        mock_ssh.run_remote.assert_not_called()
