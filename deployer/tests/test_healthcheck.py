"""Tests for healthcheck implementations."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from deployer.config import (
    CommandHealthcheck,
    CommandSSHHealthcheck,
    ContainerHealthcheck,
    DockerHealthcheck,
)
from deployer.healthcheck import (
    CommandHealthcheckRunner,
    CommandSSHHealthcheckRunner,
    ContainerHealthcheckRunner,
    DockerHealthcheckRunner,
    HealthcheckResult,
    create_healthcheck,
)


class TestHealthcheckResult:
    """Tests for HealthcheckResult dataclass."""

    def test_create_healthy_result(self) -> None:
        """Test creating a healthy result."""
        result = HealthcheckResult(
            healthy=True,
            message="All containers healthy",
            duration_seconds=1.5,
        )

        assert result.healthy is True
        assert result.message == "All containers healthy"
        assert result.duration_seconds == 1.5

    def test_create_unhealthy_result(self) -> None:
        """Test creating an unhealthy result."""
        result = HealthcheckResult(
            healthy=False,
            message="Container web-1 is unhealthy",
            duration_seconds=30.0,
        )

        assert result.healthy is False
        assert "unhealthy" in result.message


class TestDockerHealthcheckRunner:
    """Tests for DockerHealthcheckRunner."""

    def test_check_returns_healthy_when_all_containers_healthy(self) -> None:
        """Test check returns healthy when all containers report healthy."""
        mock_ssh = MagicMock()
        config = DockerHealthcheck(timeout=10, interval=1)

        # Mock docker compose ps -q returning container IDs
        # Mock docker inspect returning healthy containers
        def mock_run_remote(cmd: str, hide_output: bool = False) -> str:
            if "ps -q" in cmd:
                return "abc123\ndef456\n"
            if "docker inspect" in cmd:
                return json.dumps([
                    {
                        "Name": "/web-1",
                        "Config": {
                            "Labels": {"com.docker.compose.service": "web"},
                            "Healthcheck": {"Test": ["CMD", "curl", "-f", "http://localhost"]},
                        },
                        "State": {"Health": {"Status": "healthy"}},
                    },
                    {
                        "Name": "/db-1",
                        "Config": {
                            "Labels": {"com.docker.compose.service": "db"},
                            "Healthcheck": {"Test": ["CMD", "pg_isready"]},
                        },
                        "State": {"Health": {"Status": "healthy"}},
                    },
                ])
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        runner = DockerHealthcheckRunner(config, mock_ssh, Path("/opt/app"))
        result = runner.check()

        assert result.healthy is True
        assert "2 containers healthy" in result.message

    def test_check_returns_unhealthy_on_timeout(self) -> None:
        """Test check returns unhealthy when containers don't become healthy."""
        mock_ssh = MagicMock()
        config = DockerHealthcheck(timeout=1, interval=1)

        def mock_run_remote(cmd: str, hide_output: bool = False) -> str:
            if "ps -q" in cmd:
                return "abc123\n"
            if "docker inspect" in cmd:
                return json.dumps([
                    {
                        "Name": "/web-1",
                        "Config": {
                            "Labels": {"com.docker.compose.service": "web"},
                            "Healthcheck": {"Test": ["CMD", "curl", "-f", "http://localhost"]},
                        },
                        "State": {"Health": {"Status": "unhealthy"}},
                    },
                ])
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        runner = DockerHealthcheckRunner(config, mock_ssh, Path("/opt/app"))
        result = runner.check()

        assert result.healthy is False
        assert "unhealthy" in result.message
        assert "web-1" in result.message

    def test_check_returns_healthy_when_no_healthcheck_defined(self) -> None:
        """Test check returns healthy when no containers have healthcheck."""
        mock_ssh = MagicMock()
        config = DockerHealthcheck(timeout=10, interval=1)

        def mock_run_remote(cmd: str, hide_output: bool = False) -> str:
            if "ps -q" in cmd:
                return "abc123\n"
            if "docker inspect" in cmd:
                return json.dumps([
                    {
                        "Name": "/web-1",
                        "Config": {
                            "Labels": {"com.docker.compose.service": "web"},
                            # No Healthcheck key
                        },
                        "State": {},
                    },
                ])
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        runner = DockerHealthcheckRunner(config, mock_ssh, Path("/opt/app"))
        result = runner.check()

        assert result.healthy is True
        assert "No containers with healthcheck" in result.message

    def test_check_filters_by_services(self) -> None:
        """Test check only checks specified services."""
        mock_ssh = MagicMock()
        config = DockerHealthcheck(timeout=10, interval=1)

        def mock_run_remote(cmd: str, hide_output: bool = False) -> str:
            if "ps -q" in cmd:
                return "abc123\ndef456\n"
            if "docker inspect" in cmd:
                return json.dumps([
                    {
                        "Name": "/web-1",
                        "Config": {
                            "Labels": {"com.docker.compose.service": "web"},
                            "Healthcheck": {"Test": ["CMD", "curl"]},
                        },
                        "State": {"Health": {"Status": "healthy"}},
                    },
                    {
                        "Name": "/db-1",
                        "Config": {
                            "Labels": {"com.docker.compose.service": "db"},
                            "Healthcheck": {"Test": ["CMD", "pg_isready"]},
                        },
                        "State": {"Health": {"Status": "unhealthy"}},
                    },
                ])
            return ""

        mock_ssh.run_remote.side_effect = mock_run_remote

        # Only check "web" service - should be healthy even though db is unhealthy
        runner = DockerHealthcheckRunner(config, mock_ssh, Path("/opt/app"), services=["web"])
        result = runner.check()

        assert result.healthy is True


class TestContainerHealthcheckRunner:
    """Tests for ContainerHealthcheckRunner."""

    def test_check_returns_healthy_on_success(self) -> None:
        """Test check returns healthy when container command succeeds."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "OK"
        config = ContainerHealthcheck(
            image="busybox",
            command="wget -q -O- http://api:8080/health",
        )

        runner = ContainerHealthcheckRunner(config, mock_ssh, Path("/opt/app"))
        result = runner.check()

        assert result.healthy is True
        # Verify docker run was called
        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "docker run --rm" in call_args
        assert "busybox" in call_args
        assert "wget" in call_args

    def test_check_includes_network_when_specified(self) -> None:
        """Test check includes network flag when network is specified."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "OK"
        config = ContainerHealthcheck(
            image="busybox",
            command="wget -q -O- http://api:8080/health",
            network="myapp_internal",
        )

        runner = ContainerHealthcheckRunner(config, mock_ssh, Path("/opt/app"))
        runner.check()

        call_args = mock_ssh.run_remote.call_args[0][0]
        assert "--network" in call_args
        assert "myapp_internal" in call_args

    def test_check_returns_unhealthy_on_failure(self) -> None:
        """Test check returns unhealthy when container command fails."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.side_effect = Exception("Connection refused")
        config = ContainerHealthcheck(
            image="busybox",
            command="wget -q -O- http://api:8080/health",
        )

        runner = ContainerHealthcheckRunner(config, mock_ssh, Path("/opt/app"))
        result = runner.check()

        assert result.healthy is False
        assert "failed" in result.message.lower()


class TestCommandHealthcheckRunner:
    """Tests for CommandHealthcheckRunner."""

    def test_check_returns_healthy_on_success(self) -> None:
        """Test check returns healthy when command succeeds."""
        config = CommandHealthcheck(command="echo ok", timeout=30)

        runner = CommandHealthcheckRunner(config)
        result = runner.check()

        assert result.healthy is True

    def test_check_returns_unhealthy_on_failure(self) -> None:
        """Test check returns unhealthy when command fails."""
        config = CommandHealthcheck(command="exit 1", timeout=30)

        runner = CommandHealthcheckRunner(config)
        result = runner.check()

        assert result.healthy is False
        assert "exit code" in result.message.lower()

    def test_check_returns_unhealthy_on_timeout(self) -> None:
        """Test check returns unhealthy when command times out."""
        config = CommandHealthcheck(command="sleep 10", timeout=1)

        runner = CommandHealthcheckRunner(config)
        result = runner.check()

        assert result.healthy is False
        assert "timed out" in result.message.lower()


class TestCommandSSHHealthcheckRunner:
    """Tests for CommandSSHHealthcheckRunner."""

    def test_check_returns_healthy_on_success(self) -> None:
        """Test check returns healthy when remote command succeeds."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = "OK"
        mock_ssh.target = "user@host"
        config = CommandSSHHealthcheck(command="curl -sf http://localhost:8080/health")

        runner = CommandSSHHealthcheckRunner(config, mock_ssh)
        result = runner.check()

        assert result.healthy is True
        mock_ssh.run_remote.assert_called_once()

    def test_check_returns_unhealthy_on_failure(self) -> None:
        """Test check returns unhealthy when remote command fails."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.side_effect = Exception("Command failed")
        mock_ssh.target = "user@host"
        config = CommandSSHHealthcheck(command="curl -sf http://localhost:8080/health")

        runner = CommandSSHHealthcheckRunner(config, mock_ssh)
        result = runner.check()

        assert result.healthy is False
        assert "failed" in result.message.lower()


class TestCreateHealthcheck:
    """Tests for create_healthcheck factory function."""

    def test_creates_docker_healthcheck(self) -> None:
        """Test factory creates DockerHealthcheckRunner."""
        mock_ssh = MagicMock()
        config = DockerHealthcheck()

        runner = create_healthcheck(config, mock_ssh, Path("/opt/app"))

        assert isinstance(runner, DockerHealthcheckRunner)

    def test_creates_container_healthcheck(self) -> None:
        """Test factory creates ContainerHealthcheckRunner."""
        mock_ssh = MagicMock()
        config = ContainerHealthcheck(image="busybox", command="echo ok")

        runner = create_healthcheck(config, mock_ssh, Path("/opt/app"))

        assert isinstance(runner, ContainerHealthcheckRunner)

    def test_creates_command_healthcheck(self) -> None:
        """Test factory creates CommandHealthcheckRunner."""
        mock_ssh = MagicMock()
        config = CommandHealthcheck(command="echo ok")

        runner = create_healthcheck(config, mock_ssh, Path("/opt/app"))

        assert isinstance(runner, CommandHealthcheckRunner)

    def test_creates_command_ssh_healthcheck(self) -> None:
        """Test factory creates CommandSSHHealthcheckRunner."""
        mock_ssh = MagicMock()
        config = CommandSSHHealthcheck(command="echo ok")

        runner = create_healthcheck(config, mock_ssh, Path("/opt/app"))

        assert isinstance(runner, CommandSSHHealthcheckRunner)

    def test_passes_services_to_docker_healthcheck(self) -> None:
        """Test factory passes services to DockerHealthcheckRunner."""
        mock_ssh = MagicMock()
        config = DockerHealthcheck()

        runner = create_healthcheck(config, mock_ssh, Path("/opt/app"), services=["web"])

        assert isinstance(runner, DockerHealthcheckRunner)
        assert runner._services == ["web"]


class TestCommandSSHHealthcheckRetries:
    """Tests for CommandSSHHealthcheckRunner retry functionality."""

    def test_retries_on_failure(self) -> None:
        """Test that healthcheck retries the configured number of times."""
        mock_ssh = MagicMock()
        mock_ssh.target = "user@host"
        mock_ssh.run_remote.side_effect = [
            Exception("Connection refused"),
            Exception("Connection refused"),
            None,  # Success on third attempt
        ]

        config = CommandSSHHealthcheck(command="echo ok", retries=3, interval=0)
        runner = CommandSSHHealthcheckRunner(config, mock_ssh)

        result = runner.check()

        assert result.healthy is True
        assert mock_ssh.run_remote.call_count == 3

    def test_fails_after_all_retries_exhausted(self) -> None:
        """Test that healthcheck fails after all retries are exhausted."""
        mock_ssh = MagicMock()
        mock_ssh.target = "user@host"
        mock_ssh.run_remote.side_effect = Exception("Connection refused")

        config = CommandSSHHealthcheck(command="echo ok", retries=3, interval=0)
        runner = CommandSSHHealthcheckRunner(config, mock_ssh)

        result = runner.check()

        assert result.healthy is False
        assert "after 3 attempts" in result.message
        assert mock_ssh.run_remote.call_count == 3

    def test_start_period_delays_first_check(self) -> None:
        """Test that start_period causes a delay before first check."""
        mock_ssh = MagicMock()
        mock_ssh.target = "user@host"
        mock_ssh.run_remote.return_value = None

        config = CommandSSHHealthcheck(command="echo ok", start_period=1)
        runner = CommandSSHHealthcheckRunner(config, mock_ssh)

        with patch("deployer.healthcheck.time.sleep") as mock_sleep:
            runner.check()
            mock_sleep.assert_called_with(1)


class TestContainerHealthcheckRetries:
    """Tests for ContainerHealthcheckRunner retry functionality."""

    def test_retries_on_failure(self) -> None:
        """Test that container healthcheck retries."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.side_effect = [
            Exception("Container failed"),
            None,  # Success on second attempt
        ]

        config = ContainerHealthcheck(
            image="busybox", command="echo ok", retries=2, interval=0
        )
        runner = ContainerHealthcheckRunner(config, mock_ssh, Path("/opt/app"))

        result = runner.check()

        assert result.healthy is True
        assert mock_ssh.run_remote.call_count == 2


class TestCommandHealthcheckRetries:
    """Tests for CommandHealthcheckRunner retry functionality."""

    def test_retries_on_nonzero_exit(self) -> None:
        """Test that command healthcheck retries on non-zero exit code."""
        failed_result = MagicMock()
        failed_result.returncode = 1
        failed_result.stderr = "error"

        success_result = MagicMock()
        success_result.returncode = 0

        config = CommandHealthcheck(command="echo ok", retries=2, interval=0)
        runner = CommandHealthcheckRunner(config)

        with patch("subprocess.run", side_effect=[failed_result, success_result]):
            result = runner.check()

        assert result.healthy is True

    def test_fails_after_retries(self) -> None:
        """Test that command healthcheck fails after retries exhausted."""
        failed_result = MagicMock()
        failed_result.returncode = 1
        failed_result.stderr = "error"

        config = CommandHealthcheck(command="echo ok", retries=2, interval=0)
        runner = CommandHealthcheckRunner(config)

        with patch("subprocess.run", return_value=failed_result):
            result = runner.check()

        assert result.healthy is False
        assert "after 2 attempts" in result.message
