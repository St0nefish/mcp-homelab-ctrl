"""Integration tests for SSH operations against DinD test node."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from deployer.ssh import SSHClient

from .conftest import NodeInfo


@pytest.mark.integration
@pytest.mark.dind
class TestSSHConnect:
    """Tests for SSH connectivity."""

    def test_ssh_connect_with_key(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
    ) -> None:
        """Test SSH connection to test node using key authentication."""
        result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "echo",
                "hello",
            ],
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0
        assert "hello" in result.stdout


@pytest.mark.integration
@pytest.mark.dind
class TestSSHRunCommand:
    """Tests for running remote commands via SSH."""

    def test_run_simple_command(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
    ) -> None:
        """Test executing a simple echo command."""
        result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "echo",
                "test output",
            ],
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0
        assert "test output" in result.stdout

    def test_run_command_with_exit_code(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
    ) -> None:
        """Test command failure returns correct exit code."""
        result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "exit",
                "42",
            ],
            capture_output=True,
            text=True,
        )

        assert result.returncode == 42

    def test_run_command_captures_stderr(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
    ) -> None:
        """Test stderr is captured from remote command."""
        result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "echo error message >&2",
            ],
            capture_output=True,
            text=True,
        )

        assert "error message" in result.stderr

    def test_docker_available_on_test_node(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
    ) -> None:
        """Test Docker is available on the test node."""
        result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "docker",
                "info",
            ],
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0
        assert "Server Version" in result.stdout


@pytest.mark.integration
@pytest.mark.dind
class TestSSHRsync:
    """Tests for rsync file transfer."""

    def test_rsync_directory(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        tmp_path: Path,
    ) -> None:
        """Test syncing a directory to remote host."""
        # Create test directory with files
        source_dir = tmp_path / "source"
        source_dir.mkdir()
        (source_dir / "file1.txt").write_text("content1")
        (source_dir / "file2.txt").write_text("content2")

        # Rsync to remote
        remote_path = "/tmp/test_rsync"
        ssh_opts = " ".join(ssh_options)

        result = subprocess.run(
            [
                "rsync",
                "-a",
                "-e",
                f"ssh {ssh_opts} -p {test_node.port}",
                f"{source_dir}/",
                f"{test_node.user}@{test_node.host}:{remote_path}/",
            ],
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0

        # Verify files exist on remote
        verify_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cat {remote_path}/file1.txt",
            ],
            capture_output=True,
            text=True,
        )

        assert verify_result.returncode == 0
        assert "content1" in verify_result.stdout

    def test_rsync_with_exclusions(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        tmp_path: Path,
    ) -> None:
        """Test rsync excludes specified patterns."""
        # Create test directory with files
        source_dir = tmp_path / "source"
        source_dir.mkdir()
        (source_dir / "include.txt").write_text("included")
        (source_dir / "exclude.env").write_text("excluded")

        # Rsync to remote with exclusion
        remote_path = "/tmp/test_rsync_exclude"
        ssh_opts = " ".join(ssh_options)

        result = subprocess.run(
            [
                "rsync",
                "-a",
                "-e",
                f"ssh {ssh_opts} -p {test_node.port}",
                "--exclude",
                "*.env",
                f"{source_dir}/",
                f"{test_node.user}@{test_node.host}:{remote_path}/",
            ],
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0

        # Verify excluded file doesn't exist
        verify_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"ls {remote_path}/",
            ],
            capture_output=True,
            text=True,
        )

        assert "include.txt" in verify_result.stdout
        assert "exclude.env" not in verify_result.stdout


@pytest.mark.integration
@pytest.mark.dind
class TestSSHWriteFile:
    """Tests for writing files to remote host."""

    def test_write_remote_file(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        tmp_path: Path,
    ) -> None:
        """Test writing a file to remote host via scp."""
        # Create local file
        local_file = tmp_path / "test.txt"
        local_file.write_text("test content")

        remote_path = "/tmp/test_write.txt"
        ssh_opts = " ".join(ssh_options)

        # Transfer via scp
        result = subprocess.run(
            [
                "scp",
                *ssh_options,
                "-P",
                str(test_node.port),
                str(local_file),
                f"{test_node.user}@{test_node.host}:{remote_path}",
            ],
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0

        # Verify content
        verify_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cat {remote_path}",
            ],
            capture_output=True,
            text=True,
        )

        assert "test content" in verify_result.stdout

    def test_write_file_with_permissions(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        tmp_path: Path,
    ) -> None:
        """Test file permissions are set correctly after write."""
        # Create local file
        local_file = tmp_path / "secret.txt"
        local_file.write_text("secret")

        remote_path = "/tmp/test_secret.txt"

        # Transfer via scp
        subprocess.run(
            [
                "scp",
                *ssh_options,
                "-P",
                str(test_node.port),
                str(local_file),
                f"{test_node.user}@{test_node.host}:{remote_path}",
            ],
            check=True,
            capture_output=True,
        )

        # Set restrictive permissions
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"chmod 600 {remote_path}",
            ],
            check=True,
            capture_output=True,
        )

        # Verify permissions
        verify_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"stat -c %a {remote_path}",
            ],
            capture_output=True,
            text=True,
        )

        assert "600" in verify_result.stdout


@pytest.mark.integration
@pytest.mark.dind
class TestSSHPrepareDirectory:
    """Tests for preparing directories on remote host."""

    def test_prepare_directory_creates_path(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
    ) -> None:
        """Test creating a directory path on remote host."""
        remote_path = "/tmp/test_prepare/nested/dir"

        # Create directory
        result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"mkdir -p {remote_path}",
            ],
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0

        # Verify directory exists
        verify_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"test -d {remote_path} && echo exists",
            ],
            capture_output=True,
            text=True,
        )

        assert "exists" in verify_result.stdout
