"""Tests for core deployment orchestration."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch, call

import pytest

from deployer.config import NodeName, ProjectName
from deployer.deployment import Deployer, DeployMode


def create_test_configs(tmp_path: Path, node: str = "testnode", project: str = "testproject") -> Path:
    """Helper to create test node and project configs."""
    # Create node config
    node_dir = tmp_path / "nodes" / node
    node_dir.mkdir(parents=True)
    node_config = node_dir / "deploy.json"
    node_config.write_text(json.dumps({
        "host": "192.168.1.100",
        "user": "testuser",
        "port": 22,
    }))

    # Create project config
    project_dir = node_dir / project
    project_dir.mkdir()
    project_config = project_dir / "deploy.json"
    project_config.write_text(json.dumps({
        "enabled": True,
        "path": "/opt/app",
        "owner": "appuser",
        "group": "appgroup",
        "priority": 1,
        "services": [],
        "datasets": [],
    }))

    # Create compose file for validator
    compose_file = project_dir / "docker-compose.yml"
    compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

    return tmp_path


class TestDeployerInit:
    """Tests for Deployer initialization."""

    def test_init_loads_configs(self, tmp_path: Path) -> None:
        """Test that configs are loaded from files."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(
                node=NodeName("testnode"),
                project=ProjectName("testproject"),
                root_dir=root,
            )

            assert deployer._node == "testnode"
            assert deployer._project == "testproject"
            assert deployer._node_config.host == "192.168.1.100"
            assert deployer._project_config.path == "/opt/app"

    def test_init_missing_node_config(self, tmp_path: Path) -> None:
        """Test that missing node config raises SystemExit."""
        with pytest.raises(SystemExit):
            Deployer(
                node=NodeName("nonexistent"),
                project=ProjectName("project"),
                root_dir=tmp_path,
            )

    def test_init_missing_project_config(self, tmp_path: Path) -> None:
        """Test that missing project config raises SystemExit."""
        # Create node config only
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        node_config = node_dir / "deploy.json"
        node_config.write_text(json.dumps({
            "host": "192.168.1.100",
            "user": "testuser",
        }))

        with pytest.raises(SystemExit):
            Deployer(
                node=NodeName("testnode"),
                project=ProjectName("nonexistent"),
                root_dir=tmp_path,
            )

    def test_init_creates_components(self, tmp_path: Path) -> None:
        """Test that SSH, ZFS, validator, and env merger are created."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient") as mock_ssh:
            deployer = Deployer(
                node=NodeName("testnode"),
                project=ProjectName("testproject"),
                root_dir=root,
            )

            # SSH client should be created with config values
            mock_ssh.assert_called_once_with("192.168.1.100", "testuser", 22)

            # Other components should exist
            assert deployer._zfs is not None
            assert deployer._validator is not None
            assert deployer._env_merger is not None


class TestDeploy:
    """Tests for deploy method."""

    def test_deploy_disabled_project_skips(self, tmp_path: Path) -> None:
        """Test that disabled projects are skipped."""
        root = create_test_configs(tmp_path)

        # Update project config to disabled
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": False,
            "path": "/opt/app",
            "owner": "appuser",
            "group": "appgroup",
        }))

        with patch("deployer.deployment.SSHClient") as mock_ssh:
            deployer = Deployer(
                node=NodeName("testnode"),
                project=ProjectName("testproject"),
                root_dir=root,
            )

            # Should not raise, just skip
            deployer.deploy()

            # SSH should not be used for deployment
            mock_ssh.return_value.rsync.assert_not_called()
            mock_ssh.return_value.run_remote.assert_not_called()

    def test_deploy_calls_validator(self, tmp_path: Path) -> None:
        """Test that validator is called first."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                # Make validator pass, but stop at ZFS
                mock_validator.return_value.validate.return_value = None
                deployer._zfs = MagicMock()
                deployer._ssh = MagicMock()

                deployer.deploy()

                mock_validator.return_value.validate.assert_called_once()

    def test_deploy_prepares_zfs_when_datasets_configured(self, tmp_path: Path) -> None:
        """Test that ZFS datasets are prepared when configured."""
        root = create_test_configs(tmp_path)

        # Update project config with datasets
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "owner": "appuser",
            "group": "appgroup",
            "datasets": [
                {"name": "tank/data", "mountpoint": "/tank/data"}
            ],
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._zfs = MagicMock()
                deployer._ssh = MagicMock()

                deployer.deploy()

                deployer._zfs.prepare_datasets.assert_called_once()
                # Verify dataset was passed
                call_args = deployer._zfs.prepare_datasets.call_args[0][0]
                assert len(call_args) == 1
                assert call_args[0].name == "tank/data"

    def test_deploy_skips_zfs_when_no_datasets(self, tmp_path: Path) -> None:
        """Test that ZFS is skipped when no datasets configured."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._zfs = MagicMock()
                deployer._ssh = MagicMock()

                deployer.deploy()

                deployer._zfs.prepare_datasets.assert_not_called()

    def test_deploy_prepares_directory(self, tmp_path: Path) -> None:
        """Test that remote directory is prepared."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                deployer.deploy()

                deployer._ssh.prepare_directory.assert_called_once_with(
                    Path("/opt/app"),
                    "appuser",
                    "appgroup",
                )

    def test_deploy_syncs_files(self, tmp_path: Path) -> None:
        """Test that files are synced via rsync."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                deployer.deploy()

                deployer._ssh.rsync.assert_called_once()
                call_args = deployer._ssh.rsync.call_args
                assert call_args[0][0] == root / "nodes" / "testnode" / "testproject"
                assert call_args[0][1] == Path("/opt/app")
                assert "project.env" in call_args[1]["exclude"]
                assert "deploy.json" in call_args[1]["exclude"]

    def test_deploy_writes_env_file(self, tmp_path: Path) -> None:
        """Test that merged .env file is written to remote."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                deployer.deploy()

                # Should write .env file
                write_calls = deployer._ssh.write_remote_file.call_args_list
                assert len(write_calls) >= 1
                env_call = write_calls[0]
                assert env_call[0][1] == Path("/opt/app/.env")
                assert env_call[1]["mode"] == 0o600

    def test_deploy_calls_docker_manager(self, tmp_path: Path) -> None:
        """Test that remote docker_manager.py is called."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                deployer.deploy()

                # Find the docker manager call
                run_remote_calls = deployer._ssh.run_remote.call_args_list
                docker_call = None
                for c in run_remote_calls:
                    args = c[0][0]
                    if isinstance(args, list) and "docker_manager.py" in str(args):
                        docker_call = c
                        break

                assert docker_call is not None
                assert "deploy" in docker_call[0][0]
                assert "/opt/app" in docker_call[0][0]

    def test_deploy_with_services(self, tmp_path: Path) -> None:
        """Test that specific services are passed to docker_manager."""
        root = create_test_configs(tmp_path)

        # Update project config with services
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "owner": "appuser",
            "group": "appgroup",
            "services": ["web", "worker"],
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                deployer.deploy()

                # Find the docker manager call
                run_remote_calls = deployer._ssh.run_remote.call_args_list
                docker_call = None
                for c in run_remote_calls:
                    args = c[0][0]
                    if isinstance(args, list) and "docker_manager.py" in str(args):
                        docker_call = c
                        break

                assert docker_call is not None
                cmd = docker_call[0][0]
                assert "--services" in cmd
                assert "web" in cmd
                assert "worker" in cmd

    def test_deploy_blue_green_not_implemented(self, tmp_path: Path) -> None:
        """Test that blue-green mode raises SystemExit."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                with pytest.raises(SystemExit):
                    deployer.deploy(mode="blue-green")

    def test_deploy_closes_ssh_on_success(self, tmp_path: Path) -> None:
        """Test that SSH connection is closed after deployment."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                deployer.deploy()

                deployer._ssh.close.assert_called_once()

    def test_deploy_closes_ssh_on_failure(self, tmp_path: Path) -> None:
        """Test that SSH connection is closed even on failure."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                # Make validator fail
                mock_validator.return_value.validate.side_effect = SystemExit(1)

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                with pytest.raises(SystemExit):
                    deployer.deploy()

                deployer._ssh.close.assert_called_once()


class TestHealthChecks:
    """Tests for health check functionality."""

    def test_health_checks_run_when_script_exists(self, tmp_path: Path) -> None:
        """Test that health check script is run when it exists."""
        root = create_test_configs(tmp_path)

        # Create health check script
        ci_tests = root / "ci" / "tests"
        ci_tests.mkdir(parents=True)
        test_script = ci_tests / "testnode-testproject.sh"
        test_script.write_text("#!/bin/bash\necho 'healthy'")
        test_script.chmod(0o755)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()
                deployer._ssh.target = "testuser@192.168.1.100"

                # Patch subprocess at the module level where it's imported
                with patch("deployer.deployment.subprocess.run") as mock_run:
                    mock_run.return_value = MagicMock(stdout="healthy", returncode=0)

                    deployer.deploy()

                    # Health check should be called
                    mock_run.assert_called()
                    call_args = mock_run.call_args[0][0]
                    assert str(test_script) in call_args
                    assert "testuser@192.168.1.100" in call_args

    def test_health_checks_skipped_when_no_script(self, tmp_path: Path) -> None:
        """Test that health checks are skipped when script doesn't exist."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                with patch("deployer.deployment.subprocess.run") as mock_run:
                    deployer.deploy()

                    # Health check should NOT be called
                    mock_run.assert_not_called()

    def test_health_check_failure_raises(self, tmp_path: Path) -> None:
        """Test that health check failure raises SystemExit."""
        root = create_test_configs(tmp_path)

        # Create health check script
        ci_tests = root / "ci" / "tests"
        ci_tests.mkdir(parents=True)
        test_script = ci_tests / "testnode-testproject.sh"
        test_script.write_text("#!/bin/bash\nexit 1")
        test_script.chmod(0o755)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()
                deployer._ssh.target = "testuser@192.168.1.100"

                import subprocess
                with patch("deployer.deployment.subprocess.run") as mock_run:
                    error = subprocess.CalledProcessError(1, "test")
                    error.stdout = "output"
                    error.stderr = "error"
                    mock_run.side_effect = error

                    with pytest.raises(SystemExit):
                        deployer.deploy()


class TestEnvMerging:
    """Tests for environment file merging in deploy context."""

    def test_merge_uses_existing_env_files(self, tmp_path: Path) -> None:
        """Test that existing env files are found and merged."""
        root = create_test_configs(tmp_path)

        # Create env files
        global_env = root / "global.env"
        global_env.write_text("GLOBAL_VAR=global")

        node_env = root / "nodes" / "testnode" / "node.env"
        node_env.write_text("NODE_VAR=node")

        project_env = root / "nodes" / "testnode" / "testproject" / "project.env"
        project_env.write_text("PROJECT_VAR=project")

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                deployer.deploy()

                # Check what was written to .env
                write_call = deployer._ssh.write_remote_file.call_args
                env_content = write_call[0][0]

                assert "GLOBAL_VAR=global" in env_content
                assert "NODE_VAR=node" in env_content
                assert "PROJECT_VAR=project" in env_content

    def test_merge_handles_missing_env_files(self, tmp_path: Path) -> None:
        """Test that missing env files don't cause errors."""
        root = create_test_configs(tmp_path)

        # Don't create any env files

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()

                # Should not raise
                deployer.deploy()

                # Should still write .env file (with PROJECT_BASE_PATH at minimum)
                deployer._ssh.write_remote_file.assert_called()


class TestAggregateSummary:
    """Tests for aggregate_summary functionality and JSON output parsing."""

    def test_deploy_returns_empty_dict_by_default(self, tmp_path: Path) -> None:
        """Test that deploy returns empty dict when aggregate_summary=False."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()
                deployer._ssh.run_remote.return_value = "some output"

                result = deployer.deploy(aggregate_summary=False)

                assert result == {}

    def test_deploy_returns_container_actions_when_aggregate_summary_true(
        self, tmp_path: Path
    ) -> None:
        """Test that deploy returns container actions when aggregate_summary=True."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()
                # Simulate JSON output from docker_manager.py
                json_output = """▶ Validating compose configuration...
✓ Validation passed (no warnings or errors)
▶ Deploying with docker compose...
__DEPLOY_RESULT_JSON__
{"webapp-nginx": "Started", "webapp-redis": "Recreated"}
__DEPLOY_RESULT_END__
"""
                deployer._ssh.run_remote.return_value = json_output

                result = deployer.deploy(aggregate_summary=True)

                assert result == {"webapp-nginx": "Started", "webapp-redis": "Recreated"}

    def test_deploy_passes_json_output_format_when_aggregate_summary_true(
        self, tmp_path: Path
    ) -> None:
        """Test that --output-format json is passed to docker_manager when aggregate_summary=True."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()
                deployer._ssh.run_remote.return_value = "__DEPLOY_RESULT_JSON__\n{}\n__DEPLOY_RESULT_END__"

                deployer.deploy(aggregate_summary=True)

                # Check that run_remote was called with --output-format json
                run_remote_calls = deployer._ssh.run_remote.call_args_list
                deploy_call = [c for c in run_remote_calls if "docker_manager.py" in str(c)][0]
                cmd_args = deploy_call[0][0]
                assert "--output-format" in cmd_args
                assert "json" in cmd_args

    def test_deploy_hides_output_when_aggregate_summary_true(
        self, tmp_path: Path
    ) -> None:
        """Test that output is hidden when aggregate_summary=True."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(
                    node=NodeName("testnode"),
                    project=ProjectName("testproject"),
                    root_dir=root,
                )

                deployer._ssh = MagicMock()
                deployer._ssh.run_remote.return_value = "__DEPLOY_RESULT_JSON__\n{}\n__DEPLOY_RESULT_END__"

                deployer.deploy(aggregate_summary=True)

                # Find the docker_manager.py call and check hide_output
                run_remote_calls = deployer._ssh.run_remote.call_args_list
                deploy_call = [c for c in run_remote_calls if "docker_manager.py" in str(c)][0]
                assert deploy_call[1]["hide_output"] is True

    def test_parse_deploy_json_extracts_data_correctly(self, tmp_path: Path) -> None:
        """Test that _parse_deploy_json correctly extracts JSON from output."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(
                node=NodeName("testnode"),
                project=ProjectName("testproject"),
                root_dir=root,
            )

            output = """Some prefix output
__DEPLOY_RESULT_JSON__
{"container1": "Started", "container2": "Running"}
__DEPLOY_RESULT_END__
Some suffix output"""

            result = deployer._parse_deploy_json(output)
            assert result == {"container1": "Started", "container2": "Running"}

    def test_parse_deploy_json_returns_empty_on_invalid_json(
        self, tmp_path: Path
    ) -> None:
        """Test that _parse_deploy_json returns empty dict on invalid JSON."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(
                node=NodeName("testnode"),
                project=ProjectName("testproject"),
                root_dir=root,
            )

            output = """__DEPLOY_RESULT_JSON__
{invalid json}
__DEPLOY_RESULT_END__"""

            result = deployer._parse_deploy_json(output)
            assert result == {}

    def test_parse_deploy_json_returns_empty_on_missing_markers(
        self, tmp_path: Path
    ) -> None:
        """Test that _parse_deploy_json returns empty dict when markers are missing."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(
                node=NodeName("testnode"),
                project=ProjectName("testproject"),
                root_dir=root,
            )

            output = "Just regular output without JSON markers"

            result = deployer._parse_deploy_json(output)
            assert result == {}

    def test_deploy_disabled_project_returns_empty_dict(self, tmp_path: Path) -> None:
        """Test that disabled projects return empty dict."""
        root = create_test_configs(tmp_path)

        # Update project config to be disabled
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": False,
            "path": "/opt/app",
            "owner": "appuser",
            "group": "appgroup",
        }))

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(
                node=NodeName("testnode"),
                project=ProjectName("testproject"),
                root_dir=root,
            )

            result = deployer.deploy(aggregate_summary=True)

            assert result == {}
