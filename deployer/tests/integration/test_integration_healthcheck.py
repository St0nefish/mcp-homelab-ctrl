"""Integration tests for healthcheck functionality against DinD test node."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Callable, TYPE_CHECKING

import pytest

from deployer.config import DockerHealthcheck, CommandSSHHealthcheck
from deployer.healthcheck import (
    DockerHealthcheckRunner,
    CommandSSHHealthcheckRunner,
    create_healthcheck,
)

from .conftest import NodeInfo

if TYPE_CHECKING:
    from deployer.ssh import SSHClient


@pytest.mark.integration
@pytest.mark.dind
class TestDockerHealthcheck:
    """Integration tests for Docker healthcheck type."""

    def test_docker_healthcheck_detects_healthy_container(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
        cleanup_remote_containers: None,
        ssh_client_factory: Callable[[], "SSHClient"],
    ) -> None:
        """Test that Docker healthcheck correctly detects a healthy container."""
        deploy_path = "/opt/homelab/deployments/test-app-healthcheck"

        # Prepare directory
        self._prepare_directory(test_node, ssh_options, deploy_path)

        # Sync project files
        source_dir = test_fixtures_dir / "nodes" / "test-node" / "test-app-healthcheck"
        self._rsync_project(test_node, ssh_options, source_dir, deploy_path)

        # Start container
        compose_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cd {deploy_path} && docker compose up -d",
            ],
            capture_output=True,
            text=True,
        )
        assert compose_result.returncode == 0, f"Docker compose failed: {compose_result.stderr}"

        # Wait for container to become healthy
        time.sleep(10)

        # Create SSH client and run healthcheck
        ssh = ssh_client_factory()
        config = DockerHealthcheck(timeout=30, interval=2)
        runner = DockerHealthcheckRunner(config, ssh, Path(deploy_path))
        hc_result = runner.check()

        assert hc_result.healthy is True
        assert "healthy" in hc_result.message.lower()

    def test_docker_healthcheck_returns_healthy_when_no_healthcheck_defined(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
        cleanup_remote_containers: None,
        ssh_client_factory: Callable[[], "SSHClient"],
    ) -> None:
        """Test that Docker healthcheck returns healthy when no containers have healthcheck."""
        deploy_path = "/opt/homelab/deployments/test-app-basic"

        # Prepare directory
        self._prepare_directory(test_node, ssh_options, deploy_path)

        # Sync basic project (no healthcheck defined)
        source_dir = test_fixtures_dir / "nodes" / "test-node" / "test-app-basic"
        self._rsync_project(test_node, ssh_options, source_dir, deploy_path)

        # Start container
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cd {deploy_path} && docker compose up -d",
            ],
            check=True,
            capture_output=True,
        )

        time.sleep(3)

        # Create SSH client and run healthcheck
        ssh = ssh_client_factory()
        config = DockerHealthcheck(timeout=10, interval=2)
        runner = DockerHealthcheckRunner(config, ssh, Path(deploy_path))
        hc_result = runner.check()

        # Should return healthy (no containers with healthcheck = pass)
        assert hc_result.healthy is True
        assert "no containers with healthcheck" in hc_result.message.lower()

    def _prepare_directory(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        path: str,
    ) -> None:
        """Prepare deployment directory on remote."""
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"mkdir -p {path}",
            ],
            check=True,
            capture_output=True,
        )

    def _rsync_project(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        source: Path,
        dest: str,
    ) -> None:
        """Rsync project files to remote."""
        ssh_opts = " ".join(ssh_options)
        subprocess.run(
            [
                "rsync",
                "-a",
                "-e",
                f"ssh {ssh_opts} -p {test_node.port}",
                "--exclude",
                "project.env",
                "--exclude",
                "deploy.json",
                f"{source}/",
                f"{test_node.user}@{test_node.host}:{dest}/",
            ],
            check=True,
            capture_output=True,
        )


@pytest.mark.integration
@pytest.mark.dind
class TestCommandSSHHealthcheck:
    """Integration tests for command-ssh healthcheck type."""

    def test_command_ssh_healthcheck_passes_when_service_up(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
        cleanup_remote_containers: None,
        ssh_client_factory: Callable[[], "SSHClient"],
    ) -> None:
        """Test that command-ssh healthcheck passes when service is reachable."""
        deploy_path = "/opt/homelab/deployments/test-app-healthcheck-ssh"

        # Prepare directory
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"mkdir -p {deploy_path}",
            ],
            check=True,
            capture_output=True,
        )

        # Sync project files
        source_dir = test_fixtures_dir / "nodes" / "test-node" / "test-app-healthcheck-ssh"
        ssh_opts = " ".join(ssh_options)
        subprocess.run(
            [
                "rsync",
                "-a",
                "-e",
                f"ssh {ssh_opts} -p {test_node.port}",
                "--exclude",
                "project.env",
                "--exclude",
                "deploy.json",
                f"{source_dir}/",
                f"{test_node.user}@{test_node.host}:{deploy_path}/",
            ],
            check=True,
            capture_output=True,
        )

        # Start container
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cd {deploy_path} && docker compose up -d",
            ],
            check=True,
            capture_output=True,
        )

        # Wait for nginx to start
        time.sleep(5)

        # Run healthcheck using command-ssh type
        ssh = ssh_client_factory()
        config = CommandSSHHealthcheck(
            command="wget -q -O- http://localhost:8082/ > /dev/null",
            timeout=30,
        )
        runner = CommandSSHHealthcheckRunner(config, ssh)
        result = runner.check()

        assert result.healthy is True

    def test_command_ssh_healthcheck_fails_when_service_down(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        cleanup_remote_containers: None,
        ssh_client_factory: Callable[[], "SSHClient"],
    ) -> None:
        """Test that command-ssh healthcheck fails when service is unreachable."""
        # Don't start any container - just run healthcheck against non-existent service

        ssh = ssh_client_factory()
        config = CommandSSHHealthcheck(
            command="wget -q -O- http://localhost:9999/ > /dev/null",
            timeout=5,
        )
        runner = CommandSSHHealthcheckRunner(config, ssh)
        result = runner.check()

        assert result.healthy is False


@pytest.mark.integration
@pytest.mark.dind
class TestImageDigestCapture:
    """Integration tests for image digest capture."""

    def test_capture_image_digests(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
        cleanup_remote_containers: None,
        ssh_client_factory: Callable[[], "SSHClient"],
    ) -> None:
        """Test capturing image digests from running containers."""
        from deployer.docker import DockerComposeClient

        deploy_path = "/opt/homelab/deployments/test-app-basic"

        # Prepare directory
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"mkdir -p {deploy_path}",
            ],
            check=True,
            capture_output=True,
        )

        # Sync project files
        source_dir = test_fixtures_dir / "nodes" / "test-node" / "test-app-basic"
        ssh_opts = " ".join(ssh_options)
        subprocess.run(
            [
                "rsync",
                "-a",
                "-e",
                f"ssh {ssh_opts} -p {test_node.port}",
                "--exclude",
                "project.env",
                "--exclude",
                "deploy.json",
                f"{source_dir}/",
                f"{test_node.user}@{test_node.host}:{deploy_path}/",
            ],
            check=True,
            capture_output=True,
        )

        # Start container
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cd {deploy_path} && docker compose up -d",
            ],
            check=True,
            capture_output=True,
        )

        time.sleep(3)

        # Capture image digests
        ssh = ssh_client_factory()
        docker = DockerComposeClient(ssh, Path(deploy_path))
        digests = docker.get_image_digests()

        # Should have at least one digest
        assert len(digests) >= 1

        # Check the digest has expected fields
        for digest in digests:
            assert digest.service  # Should have service name
            assert digest.image_ref  # Should have image reference
            # digest.digest may be empty for local images


@pytest.mark.integration
@pytest.mark.dind
class TestCreateHealthcheckFactory:
    """Integration tests for healthcheck factory function."""

    def test_factory_creates_correct_runner_types(
        self,
        test_node: NodeInfo,
        ssh_client_factory: Callable[[], "SSHClient"],
    ) -> None:
        """Test that factory creates correct runner types."""
        ssh = ssh_client_factory()

        # Test Docker healthcheck
        docker_config = DockerHealthcheck()
        docker_runner = create_healthcheck(docker_config, ssh, Path("/opt/app"))
        assert isinstance(docker_runner, DockerHealthcheckRunner)

        # Test command-ssh healthcheck
        ssh_config = CommandSSHHealthcheck(command="echo ok")
        ssh_runner = create_healthcheck(ssh_config, ssh, Path("/opt/app"))
        assert isinstance(ssh_runner, CommandSSHHealthcheckRunner)
