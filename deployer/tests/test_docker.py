"""Tests for Docker Compose client."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from deployer.docker import (
    ContainerState,
    DeployResult,
    DockerComposeClient,
    ImageState,
    print_deployment_summary,
)
from deployer.exceptions import SSHError


class TestDockerComposeClientInit:
    """Tests for DockerComposeClient initialization."""

    def test_init_stores_ssh_and_path(self) -> None:
        """Test that SSH client and compose dir are stored."""
        mock_ssh = MagicMock()
        compose_dir = Path("/opt/app")

        client = DockerComposeClient(mock_ssh, compose_dir)

        assert client._ssh is mock_ssh
        assert client._compose_dir == compose_dir


class TestGetContainerStates:
    """Tests for get_container_states method."""

    def test_parses_ndjson_output(self) -> None:
        """Test parsing NDJSON output from docker compose ps."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = (
            '{"Name":"web-1","Service":"web","Image":"nginx:alpine","CreatedAt":"2025-01-01","State":"running"}\n'
            '{"Name":"db-1","Service":"db","Image":"postgres","CreatedAt":"2025-01-01","State":"running"}\n'
        )

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        states = client.get_container_states()

        assert len(states) == 2
        assert "web-1" in states
        assert states["web-1"].service == "web"
        assert states["web-1"].image == "nginx:alpine"
        assert states["web-1"].state == "running"

    def test_returns_empty_on_failure(self) -> None:
        """Test returns empty dict when command fails."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.side_effect = SSHError("test error")

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        states = client.get_container_states()

        assert states == {}

    def test_handles_empty_output(self) -> None:
        """Test handles empty output gracefully."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        states = client.get_container_states()

        assert states == {}


class TestGetImageStates:
    """Tests for get_image_states method."""

    def test_parses_json_array(self) -> None:
        """Test parsing JSON array from docker compose images."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = json.dumps([
            {
                "ContainerName": "web-1",
                "ID": "sha256:abc123",
                "Repository": "nginx",
                "Tag": "alpine",
            }
        ])

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        states = client.get_image_states()

        assert "web-1" in states
        assert states["web-1"].image_id == "sha256:abc123"
        assert states["web-1"].repository == "nginx"
        assert states["web-1"].tag == "alpine"

    def test_returns_empty_on_failure(self) -> None:
        """Test returns empty dict when command fails."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.side_effect = SSHError("test error")

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        states = client.get_image_states()

        assert states == {}


class TestValidate:
    """Tests for validate method."""

    def test_validate_calls_config(self) -> None:
        """Test that validate runs docker compose config."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        client.validate()

        mock_ssh.run_remote.assert_called_once()
        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "docker compose config" in call_args


class TestPull:
    """Tests for pull method."""

    def test_pull_calls_compose_pull(self) -> None:
        """Test that pull runs docker compose pull."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        client.pull()

        mock_ssh.run_remote.assert_called_once()
        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "docker compose pull" in call_args

    def test_pull_with_services(self) -> None:
        """Test pull with specific services."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        client.pull(services=["web", "worker"])

        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "web" in call_args
        assert "worker" in call_args


class TestUp:
    """Tests for up method."""

    def test_up_calls_compose_up(self) -> None:
        """Test that up runs docker compose up -d."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        client.up()

        mock_ssh.run_remote.assert_called_once()
        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "docker compose up -d" in call_args

    def test_up_with_services(self) -> None:
        """Test up with specific services."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        client.up(services=["web", "worker"])

        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "web" in call_args
        assert "worker" in call_args


class TestDeploy:
    """Tests for deploy method."""

    def test_deploy_detects_created_container(self) -> None:
        """Test deploy detects newly created container."""
        mock_ssh = MagicMock()

        # Set up return values for each call
        call_count = [0]

        def mock_run_remote(cmd: str, **kwargs: object) -> str:
            call_count[0] += 1
            if "ps" in cmd:
                if call_count[0] <= 2:  # First two ps calls (before)
                    return ""
                else:  # After up
                    return '{"Name":"web-1","Service":"web","Image":"nginx","CreatedAt":"2025-01-01","State":"running"}\n'
            elif "images" in cmd:
                return "[]"
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        result = client.deploy(pull=False)

        assert result.container_actions.get("web-1") == "Created"

    def test_deploy_detects_recreated_container(self) -> None:
        """Test deploy detects recreated container."""
        mock_ssh = MagicMock()

        call_count = [0]

        def mock_run_remote(cmd: str, **kwargs: object) -> str:
            call_count[0] += 1
            if "ps" in cmd:
                if call_count[0] == 1:  # Before
                    return '{"Name":"web-1","Service":"web","Image":"nginx","CreatedAt":"2025-01-01 00:00:00","State":"running"}\n'
                else:  # After
                    return '{"Name":"web-1","Service":"web","Image":"nginx","CreatedAt":"2025-01-01 01:00:00","State":"running"}\n'
            elif "images" in cmd:
                return "[]"
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        result = client.deploy(pull=False)

        assert result.container_actions.get("web-1") == "Recreated"

    def test_deploy_detects_unchanged_container(self) -> None:
        """Test deploy detects unchanged container."""
        mock_ssh = MagicMock()

        container_json = '{"Name":"web-1","Service":"web","Image":"nginx","CreatedAt":"2025-01-01","State":"running"}\n'

        def mock_run_remote(cmd: str, **kwargs: object) -> str:
            if "ps" in cmd:
                return container_json
            elif "images" in cmd:
                return "[]"
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        result = client.deploy(pull=False)

        assert result.container_actions.get("web-1") == "Unchanged"

    def test_deploy_tracks_pulled_images(self) -> None:
        """Test deploy tracks which images were actually pulled."""
        mock_ssh = MagicMock()

        call_count = [0]

        def mock_run_remote(cmd: str, **kwargs: object) -> str:
            call_count[0] += 1
            if "ps" in cmd:
                return ""
            elif "images" in cmd:
                if call_count[0] <= 2:  # Before pull
                    return json.dumps([{"ContainerName": "web-1", "ID": "sha256:old", "Repository": "nginx", "Tag": "alpine"}])
                else:  # After pull
                    return json.dumps([{"ContainerName": "web-1", "ID": "sha256:new", "Repository": "nginx", "Tag": "alpine"}])
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))
        result = client.deploy(pull=True)

        assert "web-1" in result.images_pulled

    def test_deploy_without_pull(self) -> None:
        """Test deploy with pull=False skips pulling."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""

        client = DockerComposeClient(mock_ssh, Path("/opt/app"))

        # Track calls
        calls: list[str] = []

        def track_calls(cmd: str, **kwargs: object) -> str:
            calls.append(cmd)
            return ""

        mock_ssh.run_remote.side_effect = track_calls

        client.deploy(pull=False)

        # Should not have called pull
        assert not any("pull" in c for c in calls)


class TestDeployResult:
    """Tests for DeployResult dataclass."""

    def test_create_with_defaults(self) -> None:
        """Test creating DeployResult with default images_pulled."""
        result = DeployResult(container_actions={"web-1": "Created"})

        assert result.container_actions == {"web-1": "Created"}
        assert result.images_pulled == []

    def test_create_with_images_pulled(self) -> None:
        """Test creating DeployResult with images_pulled."""
        result = DeployResult(
            container_actions={"web-1": "Recreated"},
            images_pulled=["web-1"],
        )

        assert result.images_pulled == ["web-1"]


class TestPrintDeploymentSummary:
    """Tests for print_deployment_summary function."""

    def test_summary_shows_recreated(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary shows recreated containers."""
        result = DeployResult(
            container_actions={"web-1": "Recreated", "db-1": "Recreated"},
        )

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "[~] Recreated (2)" in captured.out
        assert "web-1" in captured.out
        assert "db-1" in captured.out

    def test_summary_shows_created(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary shows created containers."""
        result = DeployResult(
            container_actions={"web-1": "Created"},
        )

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "[+] Created (1)" in captured.out

    def test_summary_shows_started(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary shows started containers."""
        result = DeployResult(
            container_actions={"web-1": "Started"},
        )

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "[>] Started (1)" in captured.out

    def test_summary_shows_unchanged(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary shows unchanged containers."""
        result = DeployResult(
            container_actions={"web-1": "Unchanged"},
        )

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "[=] Unchanged (1)" in captured.out

    def test_summary_shows_images_pulled(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary shows images that were pulled."""
        result = DeployResult(
            container_actions={"web-1": "Recreated"},
            images_pulled=["web-1", "db-1"],
        )

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "[v] Images pulled (2)" in captured.out
        assert "Images: 2 pulled" in captured.out

    def test_summary_shows_totals(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary shows total counts."""
        result = DeployResult(
            container_actions={
                "web-1": "Recreated",
                "db-1": "Unchanged",
                "cache-1": "Started",
            },
        )

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "Total: 3 containers, 2 changed, 1 unchanged" in captured.out

    def test_summary_empty_containers(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary with no containers."""
        result = DeployResult(container_actions={})

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "No containers found" in captured.out
