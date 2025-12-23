"""Tests for SSH operations."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from deployer.exceptions import SSHCommandError, SSHError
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

    def test_init_sets_up_control_path(self) -> None:
        """Test that init sets up ControlMaster socket path."""
        client = SSHClient(host="example.com", user="testuser", port=2222)

        assert client._control_path is not None
        assert "cm-testuser@example.com:2222" in str(client._control_path)
        assert client._ssh_opts is not None
        assert "-o" in client._ssh_opts
        assert "ControlMaster=auto" in client._ssh_opts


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

            mock_run.assert_called_once()
            call_args = mock_run.call_args[0][0]

            # Check command structure includes multiplexing options
            assert call_args[0] == "ssh"
            assert "-o" in call_args
            assert "ControlMaster=auto" in call_args
            assert "-p" in call_args
            assert "2222" in call_args
            assert "testuser@example.com" in call_args
            assert call_args[-1] == "echo hello"
            assert result == "command output"

    def test_run_remote_success_list_command(self) -> None:
        """Test successful command execution with list command."""
        client = SSHClient(host="example.com", user="testuser")

        mock_result = MagicMock()
        mock_result.stdout = "output\n"
        mock_result.returncode = 0

        with patch("deployer.ssh.subprocess.run", return_value=mock_result) as mock_run:
            result = client.run_remote(["ls", "-la"], hide_output=True)

            call_args = mock_run.call_args[0][0]

            # List commands are joined and quoted for remote shell
            assert call_args[0] == "ssh"
            assert call_args[-1] == "ls -la"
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
            # Last arg should be the quoted command string
            assert call_args[-1] == "python3 script.py --properties '{\"compression\": \"lz4\"}'"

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
            with pytest.raises(SSHCommandError, match="Remote command failed"):
                client.run_remote("failing command")


class TestRsync:
    """Tests for rsync method."""

    def test_rsync_basic(self) -> None:
        """Test basic rsync with default permissions."""
        client = SSHClient(host="example.com", user="testuser")

        with patch("deployer.ssh.subprocess.run") as mock_run:
            client.rsync(Path("/local/path"), Path("/remote/path"))

            mock_run.assert_called_once()
            call_args = mock_run.call_args[0][0]

            assert call_args[0] == "rsync"
            assert "-rl" in call_args
            assert "--checksum" in call_args
            assert "--chmod=D755,F644" in call_args
            assert "-e" in call_args
            # Find the -e argument value
            e_idx = call_args.index("-e")
            ssh_cmd = call_args[e_idx + 1]
            assert "ssh" in ssh_cmd
            assert "-p 22" in ssh_cmd
            assert "ControlMaster=auto" in ssh_cmd
            assert "/local/path/" in call_args
            assert "testuser@example.com:/remote/path/" in call_args

    def test_rsync_custom_permissions(self) -> None:
        """Test rsync with custom dir/file modes."""
        client = SSHClient(host="example.com", user="testuser")

        with patch("deployer.ssh.subprocess.run") as mock_run:
            client.rsync(
                Path("/local/path"),
                Path("/remote/path"),
                dir_mode="750",
                file_mode="640",
            )

            call_args = mock_run.call_args[0][0]
            assert "--chmod=D750,F640" in call_args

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
            e_idx = call_args.index("-e")
            ssh_cmd = call_args[e_idx + 1]
            assert "-p 2222" in ssh_cmd

    def test_rsync_with_ownership(self) -> None:
        """Test rsync with owner and group sets up sudo rsync and --chown."""
        client = SSHClient(host="example.com", user="testuser")

        with patch("deployer.ssh.subprocess.run") as mock_run:
            client.rsync(
                Path("/local/path"),
                Path("/remote/path"),
                owner="appuser",
                group="appgroup",
            )

            call_args = mock_run.call_args[0][0]
            assert "--rsync-path=sudo rsync" in call_args
            assert "--chown=appuser:appgroup" in call_args

    def test_rsync_with_owner_only(self) -> None:
        """Test rsync with only owner specified."""
        client = SSHClient(host="example.com", user="testuser")

        with patch("deployer.ssh.subprocess.run") as mock_run:
            client.rsync(
                Path("/local/path"),
                Path("/remote/path"),
                owner="appuser",
            )

            call_args = mock_run.call_args[0][0]
            assert "--rsync-path=sudo rsync" in call_args
            assert "--chown=appuser:" in call_args

    def test_rsync_without_ownership(self) -> None:
        """Test rsync without ownership doesn't add sudo rsync or --chown."""
        client = SSHClient(host="example.com", user="testuser")

        with patch("deployer.ssh.subprocess.run") as mock_run:
            client.rsync(
                Path("/local/path"),
                Path("/remote/path"),
            )

            call_args = mock_run.call_args[0][0]
            assert "--rsync-path=sudo rsync" not in call_args
            assert not any("--chown" in arg for arg in call_args)

    def test_rsync_failure_exits(self) -> None:
        """Test that rsync failure raises SystemExit."""
        client = SSHClient(host="example.com", user="testuser")

        error = subprocess.CalledProcessError(1, "rsync")
        error.stderr = "rsync error"

        with patch("deployer.ssh.subprocess.run", side_effect=error):
            with pytest.raises(SSHError, match="rsync failed"):
                client.rsync(Path("/local"), Path("/remote"))


class TestApplyOwnership:
    """Tests for apply_ownership method."""

    def test_apply_ownership_recursive(self) -> None:
        """Test applying ownership recursively."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "run_remote") as mock_run:
            client.apply_ownership("/opt/app", "appuser", "appgroup")

            mock_run.assert_called_once()
            cmd = mock_run.call_args[0][0]
            assert "sudo chown -R" in cmd
            assert "appuser:appgroup" in cmd
            assert "/opt/app" in cmd

    def test_apply_ownership_non_recursive(self) -> None:
        """Test applying ownership non-recursively."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "run_remote") as mock_run:
            client.apply_ownership("/opt/app", "appuser", "appgroup", recursive=False)

            cmd = mock_run.call_args[0][0]
            assert "sudo chown " in cmd
            assert "-R" not in cmd


class TestApplyFilePermissions:
    """Tests for apply_file_permissions method."""

    def test_apply_file_permissions_empty_list(self) -> None:
        """Test that empty list does nothing."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "run_remote") as mock_run:
            client.apply_file_permissions("/opt/app", [])

            mock_run.assert_not_called()

    def test_apply_file_permissions_owner_only(self) -> None:
        """Test applying only owner change."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "run_remote") as mock_run:
            client.apply_file_permissions("/opt/app", [
                ("config.yml", "root", None, None),
            ])

            assert mock_run.call_count == 1
            cmd = mock_run.call_args[0][0]
            assert "sudo chown" in cmd
            assert "root" in cmd
            assert "/opt/app/config.yml" in cmd

    def test_apply_file_permissions_mode_only(self) -> None:
        """Test applying only mode change."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "run_remote") as mock_run:
            client.apply_file_permissions("/opt/app", [
                ("secrets.env", None, None, "600"),
            ])

            assert mock_run.call_count == 1
            cmd = mock_run.call_args[0][0]
            assert "sudo chmod" in cmd
            assert "600" in cmd
            assert "/opt/app/secrets.env" in cmd

    def test_apply_file_permissions_full(self) -> None:
        """Test applying owner, group, and mode."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "run_remote") as mock_run:
            client.apply_file_permissions("/opt/app", [
                ("docker-compose.yml", "root", "docker", "640"),
            ])

            # Should have 2 calls: chown and chmod
            assert mock_run.call_count == 2
            calls = [call[0][0] for call in mock_run.call_args_list]
            assert any("chown" in c and "root:docker" in c for c in calls)
            assert any("chmod" in c and "640" in c for c in calls)

    def test_apply_file_permissions_multiple_files(self) -> None:
        """Test applying permissions to multiple files."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "run_remote") as mock_run:
            client.apply_file_permissions("/opt/app", [
                ("file1.txt", "user1", "group1", None),
                ("file2.txt", None, None, "600"),
            ])

            # file1: chown only, file2: chmod only
            assert mock_run.call_count == 2


class TestWriteRemoteFile:
    """Tests for write_remote_file method."""

    def test_write_remote_file_success(self) -> None:
        """Test successful remote file write via SSH pipe."""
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

            # Should have single SSH call with piped input
            mock_run.assert_called_once()
            call_args = mock_run.call_args[0][0]
            call_kwargs = mock_run.call_args[1]

            # Check SSH command structure
            assert call_args[0] == "ssh"
            assert "-p" in call_args
            assert "2222" in call_args
            assert "testuser@example.com" in call_args

            # Check remote command does cat + chmod
            remote_cmd = call_args[-1]
            assert "cat > /remote/file.txt" in remote_cmd
            assert "chmod 644 /remote/file.txt" in remote_cmd

            # Check content is piped via input
            assert call_kwargs["input"] == "file content"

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

            call_args = mock_run.call_args[0][0]
            remote_cmd = call_args[-1]
            assert "chmod 600" in remote_cmd

    def test_write_remote_file_failure_exits(self) -> None:
        """Test that SSH failure raises SystemExit."""
        client = SSHClient(host="example.com", user="testuser")

        error = subprocess.CalledProcessError(1, "ssh")
        error.stderr = "write error"

        with patch("deployer.ssh.subprocess.run", side_effect=error):
            with pytest.raises(SSHError, match="Failed to write"):
                client.write_remote_file(
                    content="content",
                    remote_path=Path("/remote/file.txt"),
                )


class TestPrepareDirectory:
    """Tests for prepare_directory method."""

    def test_prepare_directory_creates_when_missing(self) -> None:
        """Test that missing directory is created with ownership."""
        client = SSHClient(host="example.com", user="testuser")

        # First call (stat) fails - directory doesn't exist
        # Second call (mkdir) succeeds
        stat_error = subprocess.CalledProcessError(1, "ssh")
        stat_error.stderr = "No such file"

        mkdir_result = MagicMock()
        mkdir_result.stdout = ""

        with patch("deployer.ssh.subprocess.run") as mock_run:
            mock_run.side_effect = [stat_error, mkdir_result]

            result = client.prepare_directory(
                path=Path("/opt/app"),
                owner="appuser",
                group="appgroup",
            )

            assert result is True  # Directory was created
            assert mock_run.call_count == 2

            # Second call should be mkdir + chown
            mkdir_call = mock_run.call_args_list[1][0][0]
            cmd = mkdir_call[-1]
            assert "sudo mkdir -p /opt/app" in cmd
            assert "sudo chown appuser:appgroup /opt/app" in cmd

    def test_prepare_directory_skips_existing(self) -> None:
        """Test that existing directory is not modified."""
        client = SSHClient(host="example.com", user="testuser")

        # stat succeeds - directory exists with matching ownership
        stat_result = MagicMock()
        stat_result.stdout = "appuser\tappgroup\t755\n"

        with patch("deployer.ssh.subprocess.run", return_value=stat_result) as mock_run:
            result = client.prepare_directory(
                path=Path("/opt/app"),
                owner="appuser",
                group="appgroup",
            )

            assert result is False  # Directory already existed
            # Only one call (stat), no mkdir
            assert mock_run.call_count == 1

    def test_prepare_directory_warns_on_owner_mismatch(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test that ownership mismatch logs a warning."""
        client = SSHClient(host="example.com", user="testuser")

        # stat returns different owner
        stat_result = MagicMock()
        stat_result.stdout = "otheruser\tappgroup\t755\n"

        with patch("deployer.ssh.subprocess.run", return_value=stat_result):
            result = client.prepare_directory(
                path=Path("/opt/app"),
                owner="appuser",
                group="appgroup",
            )

            assert result is False
            captured = capsys.readouterr()
            assert "owner mismatch" in captured.out.lower() or "owner mismatch" in captured.err.lower()

    def test_prepare_directory_warns_on_mode_mismatch(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test that mode mismatch logs a warning."""
        client = SSHClient(host="example.com", user="testuser")

        # stat returns different mode
        stat_result = MagicMock()
        stat_result.stdout = "appuser\tappgroup\t777\n"

        with patch("deployer.ssh.subprocess.run", return_value=stat_result):
            result = client.prepare_directory(
                path=Path("/opt/app"),
                owner="appuser",
                group="appgroup",
                mode="755",
            )

            assert result is False
            captured = capsys.readouterr()
            assert "mode mismatch" in captured.out.lower() or "mode mismatch" in captured.err.lower()

    def test_prepare_directory_creates_with_mode(self) -> None:
        """Test that new directory is created with specified mode."""
        client = SSHClient(host="example.com", user="testuser")

        stat_error = subprocess.CalledProcessError(1, "ssh")
        stat_error.stderr = "No such file"

        mkdir_result = MagicMock()
        mkdir_result.stdout = ""

        with patch("deployer.ssh.subprocess.run") as mock_run:
            mock_run.side_effect = [stat_error, mkdir_result]

            client.prepare_directory(
                path=Path("/opt/app"),
                owner="appuser",
                group="appgroup",
                mode="750",
            )

            mkdir_call = mock_run.call_args_list[1][0][0]
            cmd = mkdir_call[-1]
            assert "sudo chmod 750 /opt/app" in cmd

    def test_prepare_directory_failure_on_create_exits(self) -> None:
        """Test that mkdir failure raises SystemExit."""
        client = SSHClient(host="example.com", user="testuser")

        stat_error = subprocess.CalledProcessError(1, "ssh")
        stat_error.stderr = "No such file"

        mkdir_error = subprocess.CalledProcessError(1, "ssh")
        mkdir_error.stderr = "Permission denied"

        with patch("deployer.ssh.subprocess.run") as mock_run:
            mock_run.side_effect = [stat_error, mkdir_error]

            with pytest.raises(SSHCommandError, match="Remote command failed"):
                client.prepare_directory(
                    path=Path("/opt/app"),
                    owner="user",
                    group="group",
                )


class TestClose:
    """Tests for close method."""

    def test_close_terminates_control_master(self) -> None:
        """Test that close terminates the ControlMaster connection."""
        client = SSHClient(host="example.com", user="testuser")

        # Create a fake control socket file
        client._control_path.parent.mkdir(parents=True, exist_ok=True)
        client._control_path.touch()

        with patch("deployer.ssh.subprocess.run") as mock_run:
            client.close()

            # Should call ssh -O exit to terminate master
            mock_run.assert_called_once()
            call_args = mock_run.call_args[0][0]
            assert call_args[0] == "ssh"
            assert "-O" in call_args
            assert "exit" in call_args

    def test_close_handles_missing_socket(self) -> None:
        """Test that close handles missing socket gracefully."""
        client = SSHClient(host="example.com", user="testuser")

        # Ensure socket doesn't exist
        if client._control_path.exists():
            client._control_path.unlink()

        # Should not raise
        client.close()

    def test_close_handles_subprocess_error(self) -> None:
        """Test that close handles subprocess errors gracefully."""
        client = SSHClient(host="example.com", user="testuser")

        # Create a fake control socket file
        client._control_path.parent.mkdir(parents=True, exist_ok=True)
        client._control_path.touch()

        error = subprocess.CalledProcessError(1, "ssh")

        with patch("deployer.ssh.subprocess.run", side_effect=error):
            # Should not raise
            client.close()


class TestContextManager:
    """Tests for context manager support."""

    def test_context_manager_returns_client(self) -> None:
        """Test that entering context returns the client."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "close"):
            with client as ctx:
                assert ctx is client

    def test_context_manager_calls_close(self) -> None:
        """Test that exiting context calls close."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "close") as mock_close:
            with client:
                pass

            mock_close.assert_called_once()

    def test_context_manager_calls_close_on_exception(self) -> None:
        """Test that close is called even when exception occurs."""
        client = SSHClient(host="example.com", user="testuser")

        with patch.object(client, "close") as mock_close:
            with pytest.raises(ValueError):
                with client:
                    raise ValueError("test error")

            mock_close.assert_called_once()
