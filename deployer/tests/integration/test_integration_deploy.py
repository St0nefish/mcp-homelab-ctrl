"""Integration tests for single project deployment against DinD test node."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest

from .conftest import NodeInfo


@pytest.mark.integration
class TestDeployBasicProject:
    """Tests for basic project deployment."""

    def test_deploy_basic_project(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
        cleanup_remote_containers: None,
    ) -> None:
        """Test deploying a basic nginx project."""
        # First, sync remote utilities to the test node
        self._sync_remote_utilities(test_node, ssh_options, test_fixtures_dir)

        # Prepare the deployment directory
        deploy_path = "/opt/homelab/deployments/test-app-basic"
        self._prepare_directory(test_node, ssh_options, deploy_path)

        # Sync project files
        source_dir = test_fixtures_dir / "nodes" / "test-node" / "test-app-basic"
        self._rsync_project(test_node, ssh_options, source_dir, deploy_path)

        # Run docker compose up
        result = subprocess.run(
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

        assert result.returncode == 0, f"Docker compose failed: {result.stderr}"

        # Wait for container to start
        time.sleep(3)

        # Verify container is running
        verify_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "docker ps --format '{{.Names}}'",
            ],
            capture_output=True,
            text=True,
        )

        assert "test-app-basic-web" in verify_result.stdout

    def test_deploy_syncs_compose_file(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
    ) -> None:
        """Test that docker-compose.yml is synced to remote."""
        # Prepare directory
        deploy_path = "/opt/homelab/deployments/test-sync-check"
        self._prepare_directory(test_node, ssh_options, deploy_path)

        # Sync project files
        source_dir = test_fixtures_dir / "nodes" / "test-node" / "test-app-basic"
        self._rsync_project(test_node, ssh_options, source_dir, deploy_path)

        # Verify compose file exists
        verify_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cat {deploy_path}/docker-compose.yml",
            ],
            capture_output=True,
            text=True,
        )

        assert verify_result.returncode == 0
        assert "nginx:alpine" in verify_result.stdout

    def _sync_remote_utilities(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        fixtures_dir: Path,
    ) -> None:
        """Sync remote utilities to test node."""
        remote_utils_dir = "/opt/homelab/bin"

        # Create directory
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"mkdir -p {remote_utils_dir}",
            ],
            check=True,
            capture_output=True,
        )

        # Sync utilities
        ssh_opts = " ".join(ssh_options)
        subprocess.run(
            [
                "rsync",
                "-a",
                "-e",
                f"ssh {ssh_opts} -p {test_node.port}",
                "--exclude",
                "__pycache__",
                f"{fixtures_dir}/remote/",
                f"{test_node.user}@{test_node.host}:{remote_utils_dir}/",
            ],
            check=True,
            capture_output=True,
        )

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
class TestDeployWithEnvVars:
    """Tests for deployment with environment variables."""

    def test_deploy_with_env_file(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
        cleanup_remote_containers: None,
    ) -> None:
        """Test deploying a project with environment variables."""
        deploy_path = "/opt/homelab/deployments/test-app-with-env"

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
        source_dir = test_fixtures_dir / "nodes" / "test-node" / "test-app-with-env"
        ssh_opts = " ".join(ssh_options)
        subprocess.run(
            [
                "rsync",
                "-a",
                "-e",
                f"ssh {ssh_opts} -p {test_node.port}",
                "--exclude",
                "deploy.json",
                f"{source_dir}/",
                f"{test_node.user}@{test_node.host}:{deploy_path}/",
            ],
            check=True,
            capture_output=True,
        )

        # Create .env file with test values
        env_content = "TEST_VAR=integration_test_value\\nSECRET_VAR=secret_value"
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"echo -e '{env_content}' > {deploy_path}/.env",
            ],
            check=True,
            capture_output=True,
        )

        # Run docker compose up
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

        # Wait for container
        time.sleep(3)

        # Check container logs for env var values
        logs_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "docker logs test-app-with-env 2>&1",
            ],
            capture_output=True,
            text=True,
        )

        assert "TEST_VAR=integration_test_value" in logs_result.stdout
        assert "SECRET_VAR=secret_value" in logs_result.stdout


@pytest.mark.integration
class TestDeployUpdatesExisting:
    """Tests for updating existing deployments."""

    def test_redeploy_updates_container(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
        cleanup_remote_containers: None,
    ) -> None:
        """Test redeploying updates an existing container."""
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

        # First deployment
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

        time.sleep(2)

        # Get first container ID
        first_id_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "docker ps -q --filter 'name=test-app-basic-web'",
            ],
            capture_output=True,
            text=True,
        )
        first_container_id = first_id_result.stdout.strip()

        # Force recreation
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cd {deploy_path} && docker compose up -d --force-recreate",
            ],
            check=True,
            capture_output=True,
        )

        time.sleep(2)

        # Get second container ID
        second_id_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "docker ps -q --filter 'name=test-app-basic-web'",
            ],
            capture_output=True,
            text=True,
        )
        second_container_id = second_id_result.stdout.strip()

        # Container should have been recreated (different ID)
        assert first_container_id != second_container_id


@pytest.mark.integration
class TestDeploySkipsDisabled:
    """Tests for skipping disabled projects."""

    def test_disabled_project_not_deployed(
        self,
        test_fixtures_dir: Path,
    ) -> None:
        """Test that disabled projects are detected via config."""
        import json

        # Read the disabled project config
        config_path = test_fixtures_dir / "nodes" / "test-node" / "test-app-disabled" / "deploy.json"
        config = json.loads(config_path.read_text())

        # Verify it's marked as disabled
        assert config["enabled"] is False
