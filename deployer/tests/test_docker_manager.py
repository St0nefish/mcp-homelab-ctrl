"""Tests for remote docker_manager.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest

# Load docker_manager module dynamically to avoid mypy import issues
_remote_path = Path(__file__).parent.parent.parent / "remote" / "docker_manager.py"
_spec = importlib.util.spec_from_file_location("docker_manager", _remote_path)
assert _spec is not None and _spec.loader is not None
docker_manager = importlib.util.module_from_spec(_spec)
sys.modules["docker_manager"] = docker_manager
_spec.loader.exec_module(docker_manager)

# Get the functions/classes we need
DeployResult = docker_manager.DeployResult
deploy_compose = docker_manager.deploy_compose
print_deployment_summary = docker_manager.print_deployment_summary
pull_images = docker_manager.pull_images
validate_compose = docker_manager.validate_compose


class TestPullImages:
    """Tests for pull_images function."""

    def test_pull_images_success(self, tmp_path: Path) -> None:
        """Test successful image pull."""
        with patch("docker_manager.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stderr="",
            )

            pull_images(tmp_path)

            mock_run.assert_called_once()
            cmd = mock_run.call_args[0][0]
            assert cmd == ["docker", "compose", "pull", "--quiet"]

    def test_pull_images_with_services(self, tmp_path: Path) -> None:
        """Test pull with specific services."""
        with patch("docker_manager.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stderr="",
            )

            pull_images(tmp_path, services=["nginx"])

            cmd = mock_run.call_args[0][0]
            assert cmd == ["docker", "compose", "pull", "--quiet", "nginx"]

    def test_pull_images_failure_exits(self, tmp_path: Path) -> None:
        """Test that pull failure exits."""
        with patch("docker_manager.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=1,
                stderr="Error: pull failed",
            )

            with pytest.raises(SystemExit):
                pull_images(tmp_path)


class TestDeployCompose:
    """Tests for deploy_compose function."""

    def test_deploy_with_pull_default(self, tmp_path: Path) -> None:
        """Test deploy calls pull by default."""
        with patch("docker_manager.pull_images") as mock_pull:
            with patch("docker_manager.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(
                    returncode=0,
                    stderr="Container nginx-1  Started\n",
                )

                result = deploy_compose(tmp_path)

                mock_pull.assert_called_once_with(tmp_path, None)
                assert result.container_actions == {"nginx-1": "Started"}

    def test_deploy_without_pull(self, tmp_path: Path) -> None:
        """Test deploy with pull=False skips pull."""
        with patch("docker_manager.pull_images") as mock_pull:
            with patch("docker_manager.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(
                    returncode=0,
                    stderr="Container nginx-1  Running\n",
                )

                result = deploy_compose(tmp_path, pull=False)

                mock_pull.assert_not_called()
                assert result.container_actions == {"nginx-1": "Running"}

    def test_deploy_with_services(self, tmp_path: Path) -> None:
        """Test deploy with specific services."""
        with patch("docker_manager.pull_images") as mock_pull:
            with patch("docker_manager.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(
                    returncode=0,
                    stderr="Container api-1  Started\n",
                )

                result = deploy_compose(tmp_path, services=["api", "worker"])

                cmd = mock_run.call_args[0][0]
                assert "api" in cmd
                assert "worker" in cmd


class TestDeployResult:
    """Tests for DeployResult dataclass."""

    def test_deploy_result_creation(self) -> None:
        """Test DeployResult can be created."""
        result = DeployResult(
            container_actions={"web-1": "Started"},
        )

        assert result.container_actions == {"web-1": "Started"}


class TestPrintDeploymentSummary:
    """Tests for print_deployment_summary function."""

    def test_summary_shows_recreated(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary shows recreated containers (indicates new image pulled)."""
        result = DeployResult(
            container_actions={"web-1": "Recreated", "db-1": "Recreated"},
        )

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "[~] Recreated (2)" in captured.out
        assert "web-1" in captured.out
        assert "db-1" in captured.out

    def test_summary_shows_unchanged(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary shows unchanged containers."""
        result = DeployResult(
            container_actions={"web-1": "Running"},
        )

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "[=] Unchanged (1)" in captured.out

    def test_summary_shows_totals(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Test summary shows total counts."""
        result = DeployResult(
            container_actions={
                "web-1": "Recreated",
                "db-1": "Running",
                "cache-1": "Started",
            },
        )

        print_deployment_summary(result)

        captured = capsys.readouterr()
        assert "Total: 3 containers, 2 changed, 1 unchanged" in captured.out
