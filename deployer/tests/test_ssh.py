"""Tests for SSH operations."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from deployer.ssh import SSHClient


class TestSSHClientInit:
    """Tests for SSHClient initialization."""

    def test_init_defaults(self) -> None:
        """Test default port is 22."""
        client = SSHClient(host="example.com", user="testuser")

        assert client._host == "example.com"
        assert client._user == "testuser"
        assert client._port == 22
        assert client.target == "testuser@example.com"

    def test_init_custom_port(self) -> None:
        """Test custom port configuration."""
        client = SSHClient(host="example.com", user="testuser", port=2222)

        assert client._port == 2222

    def test_target_property(self) -> None:
        """Test target property formatting."""
        client = SSHClient(host="192.168.1.100", user="admin")

        assert client.target == "admin@192.168.1.100"


class TestRunRemote:
    """Tests for run_remote method."""

    def test_run_remote_success_string_command(self) -> None:
        """Test successful command execution with string command."""
        client = SSHClient(host="example.com", user="testuser", port=2222)

        mock_result = MagicMock()
        mock_result.stdout = "command output\n"
        mock_result.returncode = 0

        with patch("deployer.ssh.subprocess.run", return_value=mock_result) as mock_run:
            result = client.run_remote("echo hello", hide_output=True)

            mock_run.assert_called_once_with(
                ["ssh", "-p", "2222", "testuser@example.com", "echo hello"],
                check=True,
                capture_output=True,
                text=True,
            )
            assert result == "command output"

    def test_run_remote_success_list_command(self) -> None:
        """Test successful command execution with list command."""
        client = SSHClient(host="example.com", user="testuser")

        mock_result = MagicMock()
        mock_result.stdout = "output\n"
        mock_result.returncode = 0

        with patch("deployer.ssh.subprocess.run", return_value=mock_result) as mock_run:
            result = client.run_remote(["ls", "-la"], hide_output=True)

            # List commands are joined and quoted for remote shell
            mock_run.assert_called_once_with(
                ["ssh", "-p", "22", "testuser@example.com", "ls -la"],
                check=True,
                capture_output=True,
                text=True,
            )
            assert result == "output"

    def test_run_remote_list_command_quotes_special_chars(self) -> None:
        """Test that list commands properly quote special shell characters like JSON."""
        client = SSHClient(host="example.com", user="testuser")

        mock_result = MagicMock()
        mock_result.stdout = ""
        mock_result.returncode = 0

        with patch("deployer.ssh.subprocess.run", return_value=mock_result) as mock_run:
            # Simulate passing JSON with curly braces (like ZFS properties)
            client.run_remote(
                ["python3", "script.py", "--properties", '{"compression": "lz4"}'],
                hide_output=True,
            )

            # The JSON should be properly quoted to survive remote shell
            call_args = mock_run.call_args[0][0]
            # Should be a single quoted command string as the last arg
            assert len(call_args) == 5  # ssh, -p, 22, user@host, "quoted command"
            assert call_args[4] == "python3 script.py --properties '{\"compression\": \"lz4\"}'"

    def test_run_remote_prints_output_when_not_hidden(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test that output is printed when hide_output=False."""
        client = SSHClient(host="example.com", user="testuser")

        mock_result = MagicMock()
        mock_result.stdout = "visible output\n"
        mock_result.returncode = 0

        with patch("deployer.ssh.subprocess.run", return_value=mock_result):
            client.run_remote("echo test", hide_output=False)

            captured = capsys.readouterr()
            assert "visible output" in captured.out

    def test_run_remote_hides_output(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test that output is hidden when hide_output=True."""
        client = SSHClient(host="example.com", user="testuser")

        mock_result = MagicMock()
        mock_result.stdout = "hidden output\n"
        mock_result.returncode = 0

        with patch("deployer.ssh.subprocess.run", return_value=mock_result):
            client.run_remote("echo test", hide_output=True)

            captured = capsys.readouterr()
            assert "hidden output" not in captured.out

    def test_run_remote_failure_exits(self) -> None:
        """Test that command failure raises SystemExit."""
        client = SSHClient(host="example.com", user="testuser")

        error = subprocess.CalledProcessError(1, "ssh")
        error.stderr = "Connection refused"

        with patch("deployer.ssh.subprocess.run", side_effect=error):
            with pytest.raises(SystemExit):
                client.run_remote("failing command")


class TestRsync:
    """Tests for rsync method."""

    def test_rsync_basic(self) -> None:
        """Test basic rsync without exclusions."""
        client = SSHClient(host="example.com", user="testuser")

        with patch("deployer.ssh.subprocess.run") as mock_run:
            client.rsync(Path("/local/path"), Path("/remote/path"))

            mock_run.assert_called_once()
            call_args = mock_run.call_args[0][0]

            assert call_args[0] == "rsync"
            assert "-a" in call_args
            assert "-e" in call_args
            assert "ssh -p 22" in call_args
            assert "/local/path/" in call_args
            assert "testuser@example.com:/remote/path/" in call_args

    def test_rsync_with_exclusions(self) -> None:
        """Test rsync with exclusion patterns."""
        client = SSHClient(host="example.com", user="testuser")

        with patch("deployer.ssh.subprocess.run") as mock_run:
            client.rsync(
                Path("/local/path"),
                Path("/remote/path"),
                exclude=["*.pyc", "__pycache__", ".git"],
            )

            call_args = mock_run.call_args[0][0]

            # Check exclusions are in command
            assert "--exclude" in call_args
            pyc_idx = call_args.index("--exclude")
            assert call_args[pyc_idx + 1] == "*.pyc"

    def test_rsync_custom_port(self) -> None:
        """Test rsync uses custom SSH port."""
        client = SSHClient(host="example.com", user="testuser", port=2222)

        with patch("deployer.ssh.subprocess.run") as mock_run:
            client.rsync(Path("/local"), Path("/remote"))

            call_args = mock_run.call_args[0][0]
            assert "ssh -p 2222" in call_args

    def test_rsync_failure_exits(self) -> None:
        """Test that rsync failure raises SystemExit."""
        client = SSHClient(host="example.com", user="testuser")

        error = subprocess.CalledProcessError(1, "rsync")
        error.stderr = "rsync error"

        with patch("deployer.ssh.subprocess.run", side_effect=error):
            with pytest.raises(SystemExit):
                client.rsync(Path("/local"), Path("/remote"))


class TestWriteRemoteFile:
    """Tests for write_remote_file method."""

    def test_write_remote_file_success(self) -> None:
        """Test successful remote file write."""
        client = SSHClient(host="example.com", user="testuser", port=2222)

        mock_result = MagicMock()
        mock_result.stdout = ""
        mock_result.returncode = 0

        with patch("deployer.ssh.subprocess.run", return_value=mock_result) as mock_run:
            client.write_remote_file(
                content="file content",
                remote_path=Path("/remote/file.txt"),
                mode=0o644,
            )

            # Should have two calls: scp and chmod via ssh
            assert mock_run.call_count == 2

            # First call should be scp
            scp_call = mock_run.call_args_list[0]
            scp_args = scp_call[0][0]
            assert scp_args[0] == "scp"
            assert "-P" in scp_args
            assert "2222" in scp_args
            assert "testuser@example.com:/remote/file.txt" in scp_args

            # Second call should be ssh chmod
            chmod_call = mock_run.call_args_list[1]
            chmod_args = chmod_call[0][0]
            assert chmod_args[0] == "ssh"
            assert "chmod 644 /remote/file.txt" in chmod_args

    def test_write_remote_file_default_mode(self) -> None:
        """Test remote file write with default mode (0o600)."""
        client = SSHClient(host="example.com", user="testuser")

        mock_result = MagicMock()
        mock_result.stdout = ""

        with patch("deployer.ssh.subprocess.run", return_value=mock_result) as mock_run:
            client.write_remote_file(
                content="secret content",
                remote_path=Path("/remote/secret.txt"),
            )

            # Check chmod uses 600
            chmod_call = mock_run.call_args_list[1]
            chmod_args = chmod_call[0][0]
            assert "chmod 600" in chmod_args[-1]

    def test_write_remote_file_failure_exits(self) -> None:
        """Test that scp failure raises SystemExit."""
        client = SSHClient(host="example.com", user="testuser")

        error = subprocess.CalledProcessError(1, "scp")
        error.stderr = "scp error"

        with patch("deployer.ssh.subprocess.run", side_effect=error):
            with pytest.raises(SystemExit):
                client.write_remote_file(
                    content="content",
                    remote_path=Path("/remote/file.txt"),
                )


class TestPrepareDirectory:
    """Tests for prepare_directory method."""

    def test_prepare_directory_success(self) -> None:
        """Test successful directory preparation."""
        client = SSHClient(host="example.com", user="testuser")

        mock_result = MagicMock()
        mock_result.stdout = ""

        with patch("deployer.ssh.subprocess.run", return_value=mock_result) as mock_run:
            client.prepare_directory(
                path=Path("/opt/app"),
                owner="appuser",
                group="appgroup",
            )

            # Should call ssh with mkdir and chown
            call_args = mock_run.call_args[0][0]
            assert call_args[0] == "ssh"
            cmd = call_args[-1]
            assert "sudo mkdir -p '/opt/app'" in cmd
            assert "sudo chown appuser:appgroup '/opt/app'" in cmd

    def test_prepare_directory_failure_exits(self) -> None:
        """Test that directory prep failure raises SystemExit."""
        client = SSHClient(host="example.com", user="testuser")

        error = subprocess.CalledProcessError(1, "ssh")
        error.stderr = "Permission denied"

        with patch("deployer.ssh.subprocess.run", side_effect=error):
            with pytest.raises(SystemExit):
                client.prepare_directory(
                    path=Path("/opt/app"),
                    owner="user",
                    group="group",
                )


class TestSyncRemoteUtilities:
    """Tests for sync_remote_utilities method."""

    def test_sync_remote_utilities_success(self) -> None:
        """Test successful utility sync."""
        client = SSHClient(host="example.com", user="testuser")

        mock_result = MagicMock()
        mock_result.stdout = ""

        with patch("deployer.ssh.subprocess.run", return_value=mock_result) as mock_run:
            client.sync_remote_utilities(
                local_utils_dir=Path("/local/utils"),
                remote_utils_dir="/opt/homelab/bin",
            )

            # Should have multiple calls:
            # 1. SSH mkdir for remote dir
            # 2. rsync for files
            # 3. SSH chmod for executables
            assert mock_run.call_count >= 3

            # Check mkdir call
            mkdir_call = mock_run.call_args_list[0]
            mkdir_args = mkdir_call[0][0]
            assert "sudo mkdir -p /opt/homelab/bin" in mkdir_args[-1]

            # Check rsync call
            rsync_call = mock_run.call_args_list[1]
            rsync_args = rsync_call[0][0]
            assert rsync_args[0] == "rsync"

            # Check chmod call
            chmod_call = mock_run.call_args_list[2]
            chmod_args = chmod_call[0][0]
            assert "sudo chmod +x /opt/homelab/bin/*.py" in chmod_args[-1]

    def test_sync_remote_utilities_excludes_pycache(self) -> None:
        """Test that __pycache__ and .pyc files are excluded."""
        client = SSHClient(host="example.com", user="testuser")

        mock_result = MagicMock()
        mock_result.stdout = ""

        with patch("deployer.ssh.subprocess.run", return_value=mock_result) as mock_run:
            client.sync_remote_utilities(
                local_utils_dir=Path("/local/utils"),
                remote_utils_dir="/opt/homelab/bin",
            )

            # Find rsync call
            rsync_call = mock_run.call_args_list[1]
            rsync_args = rsync_call[0][0]

            # Should have exclusions
            assert "--exclude" in rsync_args
            exclude_indices = [i for i, x in enumerate(rsync_args) if x == "--exclude"]
            excluded_patterns = [rsync_args[i + 1] for i in exclude_indices]
            assert "__pycache__" in excluded_patterns
            assert "*.pyc" in excluded_patterns


class TestClose:
    """Tests for close method."""

    def test_close_is_noop(self) -> None:
        """Test that close is a no-op (doesn't raise)."""
        client = SSHClient(host="example.com", user="testuser")

        # Should not raise
        client.close()
