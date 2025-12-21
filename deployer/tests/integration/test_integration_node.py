"""Integration tests for multi-project node deployment against DinD test node."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest

from .conftest import NodeInfo


@pytest.mark.integration
@pytest.mark.dind
class TestNodeDeployAll:
    """Tests for deploying all projects on a node."""

    def test_deploy_all_enabled_projects(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
        cleanup_remote_containers: None,
    ) -> None:
        """Test deploying all enabled projects on a node."""
        # Get list of enabled projects
        nodes_dir = test_fixtures_dir / "nodes" / "test-node"
        enabled_projects = []

        for project_dir in nodes_dir.iterdir():
            if project_dir.is_dir():
                config_path = project_dir / "deploy.json"
                if config_path.exists():
                    config = json.loads(config_path.read_text())
                    if config.get("enabled", True):
                        enabled_projects.append(project_dir.name)

        # Should have at least 3 enabled projects
        assert len(enabled_projects) >= 3, f"Expected at least 3 enabled projects, found {enabled_projects}"

        # Deploy each enabled project
        for project in enabled_projects:
            project_dir = nodes_dir / project
            config = json.loads((project_dir / "deploy.json").read_text())
            deploy_path = config["path"]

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
                    f"{project_dir}/",
                    f"{test_node.user}@{test_node.host}:{deploy_path}/",
                ],
                check=True,
                capture_output=True,
            )

            # Deploy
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

        # Wait for all containers
        time.sleep(5)

        # Verify all expected containers are running
        ps_result = subprocess.run(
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

        running_containers = ps_result.stdout.strip().split("\n")

        # Each enabled project should have at least one container
        assert len(running_containers) >= 3


@pytest.mark.integration
@pytest.mark.dind
class TestNodeDeployPriorityOrder:
    """Tests for priority-based deployment ordering."""

    def test_priority_ordering(
        self,
        test_fixtures_dir: Path,
    ) -> None:
        """Test that projects with lower priority numbers are ordered first."""
        nodes_dir = test_fixtures_dir / "nodes" / "test-node"
        projects = []

        for project_dir in nodes_dir.iterdir():
            if project_dir.is_dir():
                config_path = project_dir / "deploy.json"
                if config_path.exists():
                    config = json.loads(config_path.read_text())
                    if config.get("enabled", True):
                        priority = config.get("priority", 50)  # Default priority
                        projects.append((project_dir.name, priority))

        # Sort by priority
        sorted_projects = sorted(projects, key=lambda x: x[1])

        # test-app-priority should be first (priority 10)
        assert sorted_projects[0][0] == "test-app-priority"
        assert sorted_projects[0][1] == 10


@pytest.mark.integration
@pytest.mark.dind
class TestNodeDeploySkipsDisabled:
    """Tests for skipping disabled projects during node deployment."""

    def test_disabled_project_skipped(
        self,
        test_fixtures_dir: Path,
    ) -> None:
        """Test that disabled projects are not included in enabled list."""
        nodes_dir = test_fixtures_dir / "nodes" / "test-node"
        enabled_projects = []
        disabled_projects = []

        for project_dir in nodes_dir.iterdir():
            if project_dir.is_dir():
                config_path = project_dir / "deploy.json"
                if config_path.exists():
                    config = json.loads(config_path.read_text())
                    if config.get("enabled", True):
                        enabled_projects.append(project_dir.name)
                    else:
                        disabled_projects.append(project_dir.name)

        # test-app-disabled should be in disabled list
        assert "test-app-disabled" in disabled_projects
        assert "test-app-disabled" not in enabled_projects


@pytest.mark.integration
@pytest.mark.dind
class TestNodeDeployContinuesOnFailure:
    """Tests for deployment continuation after failures."""

    def test_continues_after_project_failure(
        self,
        test_node: NodeInfo,
        ssh_options: list[str],
        test_fixtures_dir: Path,
        cleanup_remote_containers: None,
    ) -> None:
        """Test that node deployment continues even if one project fails."""
        # Create a broken compose file
        broken_dir = test_fixtures_dir / "nodes" / "test-node" / "test-app-broken"
        broken_dir.mkdir(exist_ok=True)

        # Create minimal broken config
        (broken_dir / "deploy.json").write_text(json.dumps({
            "enabled": True,
            "path": "/opt/homelab/deployments/test-app-broken",
            "directories": {
                "paths": [{"path": "/opt/homelab/deployments/test-app-broken", "owner": "deploy", "group": "deploy"}]
            },
        }))

        # Create invalid compose file
        (broken_dir / "docker-compose.yml").write_text("invalid: yaml: content: [")

        # Deploy a working project first
        working_project = test_fixtures_dir / "nodes" / "test-node" / "test-app-basic"
        working_config = json.loads((working_project / "deploy.json").read_text())
        working_path = working_config["path"]

        # Prepare and deploy working project
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"mkdir -p {working_path}",
            ],
            check=True,
            capture_output=True,
        )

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
                f"{working_project}/",
                f"{test_node.user}@{test_node.host}:{working_path}/",
            ],
            check=True,
            capture_output=True,
        )

        # Deploy working project
        result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cd {working_path} && docker compose up -d",
            ],
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0

        # Now try to deploy broken project (should fail)
        broken_path = "/opt/homelab/deployments/test-app-broken"
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"mkdir -p {broken_path}",
            ],
            check=True,
            capture_output=True,
        )

        subprocess.run(
            [
                "rsync",
                "-a",
                "-e",
                f"ssh {ssh_opts} -p {test_node.port}",
                "--exclude",
                "deploy.json",
                f"{broken_dir}/",
                f"{test_node.user}@{test_node.host}:{broken_path}/",
            ],
            check=True,
            capture_output=True,
        )

        broken_result = subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                f"cd {broken_path} && docker compose up -d",
            ],
            capture_output=True,
            text=True,
        )

        # Broken project should fail
        assert broken_result.returncode != 0

        # But the working container should still be running
        time.sleep(2)
        ps_result = subprocess.run(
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

        assert "test-app-basic-web" in ps_result.stdout
