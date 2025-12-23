"""Tests for core deployment orchestration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch, call

import pytest

from deployer.config import NodeName, ProjectName
from deployer.deployment import Deployer
from deployer.docker import DeployResult
from deployer.exceptions import ConfigError, DeploymentError
from deployer.run_config import RunConfig


def make_config(
    base_dir: Path,
    node: str = "testnode",
    project: str = "testproject",
    **kwargs: Any,
) -> RunConfig:
    """Create a RunConfig for testing.

    Args:
        base_dir: Base directory (required)
        node: Node name (defaults to "testnode")
        project: Project name (defaults to "testproject")
        **kwargs: Additional RunConfig fields (dry_run, pull_override, etc.)
    """
    return RunConfig(
        node=NodeName(node),
        project=ProjectName(project),
        base_dir=base_dir,
        **kwargs,
    )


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
        "priority": 1,
        "services": [],
        "directories": {
            "paths": [
                {"path": "/opt/app", "owner": "appuser", "group": "appgroup"}
            ]
        },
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
            deployer = Deployer(make_config(root))

            assert deployer._node == "testnode"
            assert deployer._project == "testproject"
            assert deployer._node_config.host == "192.168.1.100"
            assert deployer._project_config.path == "/opt/app"

    def test_init_missing_node_config(self, tmp_path: Path) -> None:
        """Test that missing node config raises ConfigError."""
        with pytest.raises(ConfigError, match="Node config not found"):
            Deployer(make_config(tmp_path, node="nonexistent", project="project"))

    def test_init_missing_project_config(self, tmp_path: Path) -> None:
        """Test that missing project config raises ConfigError."""
        # Create node config only
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        node_config = node_dir / "deploy.json"
        node_config.write_text(json.dumps({
            "host": "192.168.1.100",
            "user": "testuser",
        }))

        with pytest.raises(ConfigError, match="Project config not found"):
            Deployer(make_config(tmp_path, project="nonexistent"))

    def test_init_creates_components(self, tmp_path: Path) -> None:
        """Test that SSH, validator, and env merger are created."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient") as mock_ssh:
            deployer = Deployer(make_config(root))

            # SSH client should be created with config values
            mock_ssh.assert_called_once_with(
                "192.168.1.100",
                "testuser",
                22,
                identity_file=None,
                strict_host_checking=True,
            )

            # Other components should exist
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
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
        }))

        with patch("deployer.deployment.SSHClient") as mock_ssh:
            deployer = Deployer(make_config(root))

            # Should not raise, just skip
            deployer.deploy()

            # SSH should not be used for deployment
            mock_ssh.return_value.rsync.assert_not_called()
            mock_ssh.return_value.run_remote.assert_not_called()

    def test_deploy_disabled_node_skips(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that disabled nodes skip deployment."""
        root = create_test_configs(tmp_path)

        # Update node config to disabled
        node_config = root / "nodes" / "testnode" / "deploy.json"
        node_config.write_text(json.dumps({
            "host": "192.168.1.100",
            "user": "testuser",
            "port": 22,
            "enabled": False,
        }))

        with patch("deployer.deployment.SSHClient") as mock_ssh:
            deployer = Deployer(make_config(root))

            # Should not raise, just skip
            result = deployer.deploy()

            # Should return empty dict
            assert result == {}

            # SSH should not be used for deployment
            mock_ssh.return_value.rsync.assert_not_called()
            mock_ssh.return_value.run_remote.assert_not_called()

        captured = capsys.readouterr()
        assert "disabled" in captured.out.lower()
        assert "testnode" in captured.out

    def test_deploy_calls_validator(self, tmp_path: Path) -> None:
        """Test that validator is called first."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    deployer = Deployer(make_config(root))

                    # Make validator pass
                    mock_validator.return_value.validate.return_value = None
                    mock_storage = MagicMock()
                    mock_storage.supports_snapshots = False
                    deployer._storage = mock_storage
                    deployer._ssh = MagicMock()

                    deployer.deploy()

                    mock_validator.return_value.validate.assert_called_once()

    def test_deploy_prepares_storage_when_zfs_configured(self, tmp_path: Path) -> None:
        """Test that storage is prepared when ZFS datasets configured."""
        root = create_test_configs(tmp_path)

        # Update project config with ZFS datasets
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "zfs": {
                "datasets": [
                    {"name": "tank/data", "mountpoint": "/tank/data", "owner": "appuser", "group": "appgroup"}
                ]
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    with patch("deployer.deployment.ZFSManager") as mock_zfs:
                        mock_docker.return_value.deploy.return_value = DeployResult(
                            container_actions={}, images_pulled=[]
                        )
                        mock_validator.return_value.validate.return_value = None
                        mock_zfs.return_value.supports_snapshots = True
                        mock_zfs.return_value.snapshot_prefix = "deploy"
                        mock_zfs.return_value.snapshot.return_value = []
                        mock_zfs.return_value.cleanup.return_value = 0

                        deployer = Deployer(make_config(root))
                        deployer._ssh = MagicMock()

                        deployer.deploy()

                        # Storage manager should have prepare() called
                        mock_zfs.return_value.prepare.assert_called_once()

    def test_deploy_uses_directory_storage_when_directories_configured(self, tmp_path: Path) -> None:
        """Test that DirectoryStorageManager is used when directories configured."""
        from deployer.storage_directory import DirectoryStorageManager
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))
                    deployer._ssh = MagicMock()

                    # Storage should be DirectoryStorageManager when directories configured
                    assert isinstance(deployer._storage, DirectoryStorageManager)

                    deployer.deploy()

    def test_deploy_prepares_directory(self, tmp_path: Path) -> None:
        """Test that remote directory is prepared."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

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
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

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
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

                    deployer._ssh = MagicMock()

                    deployer.deploy()

                    # Should write .env file
                    write_calls = deployer._ssh.write_remote_file.call_args_list
                    assert len(write_calls) >= 1
                    env_call = write_calls[0]
                    assert env_call[0][1] == Path("/opt/app/.env")
                    assert env_call[1]["mode"] == 0o600

    def test_deploy_uses_docker_compose_client(self, tmp_path: Path) -> None:
        """Test that DockerComposeClient is used for deployment."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={"web-1": "Started"}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

                    deployer._ssh = MagicMock()

                    deployer.deploy()

                    # DockerComposeClient should be created and deploy called
                    mock_docker.assert_called_once()
                    mock_docker.return_value.validate.assert_called_once()
                    mock_docker.return_value.deploy.assert_called_once()

    def test_deploy_with_services(self, tmp_path: Path) -> None:
        """Test that specific services are passed to DockerComposeClient."""
        root = create_test_configs(tmp_path)

        # Update project config with services
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
            "services": ["web", "worker"],
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

                    deployer._ssh = MagicMock()

                    deployer.deploy()

                    # Check that services were passed
                    deploy_call = mock_docker.return_value.deploy.call_args
                    assert deploy_call[1]["services"] == ["web", "worker"]

    def test_deploy_closes_ssh_on_success(self, tmp_path: Path) -> None:
        """Test that SSH connection is closed after deployment."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

                    deployer._ssh = MagicMock()

                    deployer.deploy()

                    deployer._ssh.close.assert_called_once()

    def test_deploy_closes_ssh_on_failure(self, tmp_path: Path) -> None:
        """Test that SSH connection is closed even on failure."""
        from deployer.exceptions import ValidationError

        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                # Make validator fail
                mock_validator.return_value.validate.side_effect = ValidationError("test")

                deployer = Deployer(make_config(root))

                deployer._ssh = MagicMock()

                with pytest.raises(ValidationError, match="test"):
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
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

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
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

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
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

                    deployer._ssh = MagicMock()
                    deployer._ssh.target = "testuser@192.168.1.100"

                    import subprocess
                    with patch("deployer.deployment.subprocess.run") as mock_run:
                        error = subprocess.CalledProcessError(1, "test")
                        error.stdout = "output"
                        error.stderr = "error"
                        mock_run.side_effect = error

                        with pytest.raises(DeploymentError, match="Health checks failed"):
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
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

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
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

                    deployer._ssh = MagicMock()

                    # Should not raise
                    deployer.deploy()

                    # Should still write .env file (with PROJECT_BASE_PATH at minimum)
                    deployer._ssh.write_remote_file.assert_called()


class TestAggregateSummary:
    """Tests for aggregate_summary functionality."""

    def test_deploy_returns_container_actions_when_aggregate_summary_true(
        self, tmp_path: Path
    ) -> None:
        """Test that deploy returns container actions when aggregate_summary=True."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={"webapp-nginx": "Started", "webapp-redis": "Recreated"},
                        images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

                    deployer._ssh = MagicMock()

                    result = deployer.deploy(aggregate_summary=True)

                    assert result == {"webapp-nginx": "Started", "webapp-redis": "Recreated"}

    def test_deploy_disabled_project_returns_empty_dict(self, tmp_path: Path) -> None:
        """Test that disabled projects return empty dict."""
        root = create_test_configs(tmp_path)

        # Update project config to be disabled
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": False,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(make_config(root))

            result = deployer.deploy(aggregate_summary=True)

            assert result == {}


class TestSyncOnly:
    """Tests for sync_only mode."""

    def test_sync_only_skips_docker_compose(self, tmp_path: Path) -> None:
        """Test that sync_only=True syncs files but skips docker compose up."""
        root = create_test_configs(tmp_path)

        # Update project config with sync_only
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "sync_only": True,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))

                    deployer._ssh = MagicMock()

                    result = deployer.deploy()

                    # Files should be synced
                    deployer._ssh.rsync.assert_called_once()

                    # .env should be written
                    deployer._ssh.write_remote_file.assert_called()

                    # Docker compose should NOT be called
                    mock_docker.return_value.deploy.assert_not_called()
                    mock_docker.return_value.validate.assert_not_called()

                    # Result should be empty dict
                    assert result == {}

    def test_sync_only_returns_empty_actions(self, tmp_path: Path) -> None:
        """Test that sync_only returns empty container actions for aggregation."""
        root = create_test_configs(tmp_path)

        # Update project config with sync_only
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "sync_only": True,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(make_config(root))

                deployer._ssh = MagicMock()

                result = deployer.deploy(aggregate_summary=True)

                assert result == {}

    def test_sync_only_still_prepares_directory(self, tmp_path: Path) -> None:
        """Test that sync_only still prepares the remote directory."""
        root = create_test_configs(tmp_path)

        # Update project config with sync_only
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "sync_only": True,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(make_config(root))

                deployer._ssh = MagicMock()

                deployer.deploy()

                # Directory should still be prepared
                deployer._ssh.prepare_directory.assert_called_once_with(
                    Path("/opt/app"),
                    "appuser",
                    "appgroup",
                )

    def test_sync_only_dry_run(self, tmp_path: Path) -> None:
        """Test sync_only in dry-run mode."""
        root = create_test_configs(tmp_path)

        # Update project config with sync_only
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "sync_only": True,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(make_config(root, dry_run=True))

                deployer._ssh = MagicMock()

                result = deployer.deploy()

                # In dry-run, nothing should actually be synced
                deployer._ssh.rsync.assert_not_called()
                deployer._ssh.write_remote_file.assert_not_called()

                # Result should be empty dict
                assert result == {}


class TestPullOverride:
    """Tests for pull_override via RunConfig."""

    def test_deploy_passes_pull_override_true(self, tmp_path: Path) -> None:
        """Test that pull_override=True in RunConfig forces pull."""
        root = create_test_configs(tmp_path)

        # Set pull=False in config
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
            "pull": False,
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root, pull_override=True))

                    deployer._ssh = MagicMock()
                    deployer.deploy()

                    # Should pull despite config saying False
                    deploy_call = mock_docker.return_value.deploy.call_args
                    assert deploy_call[1]["pull"] is True

    def test_deploy_passes_pull_override_false(self, tmp_path: Path) -> None:
        """Test that pull_override=False in RunConfig skips pull."""
        root = create_test_configs(tmp_path)

        # Set pull=True in config (default)
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
            "pull": True,
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root, pull_override=False))

                    deployer._ssh = MagicMock()
                    deployer.deploy()

                    # Should not pull despite config saying True
                    deploy_call = mock_docker.return_value.deploy.call_args
                    assert deploy_call[1]["pull"] is False

    def test_deploy_uses_config_pull_when_no_override(self, tmp_path: Path) -> None:
        """Test that config pull value is used when no override in RunConfig."""
        root = create_test_configs(tmp_path)

        # Set pull=False in config
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
            "pull": False,
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    # No pull_override in RunConfig (defaults to None)
                    deployer = Deployer(make_config(root))

                    deployer._ssh = MagicMock()
                    deployer.deploy()

                    # Should use config value (False)
                    deploy_call = mock_docker.return_value.deploy.call_args
                    assert deploy_call[1]["pull"] is False


class TestGitRollback:
    """Tests for git-based rollback functionality."""

    def test_git_rollback_requires_gitea(self, tmp_path: Path) -> None:
        """Git rollback raises DeploymentError when Gitea not configured."""
        from deployer.gitea import GiteaError
        from deployer.docker import ImageDigest

        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(make_config(root))
            deployer._ssh = MagicMock()

            # Make GiteaConfig.from_env raise GiteaError (patch in gitea module)
            with patch("deployer.gitea.GiteaConfig.from_env") as mock_from_env:
                mock_from_env.side_effect = GiteaError("not configured")

                with pytest.raises(DeploymentError, match="Gitea integration"):
                    deployer._execute_git_rollback(
                        digests=[ImageDigest(service="web", image_ref="nginx", digest="sha256:abc")],
                        deploy_path=Path("/opt/app"),
                        current_sha="abc123",
                    )

    def test_git_rollback_no_previous_sha_raises(self, tmp_path: Path) -> None:
        """Git rollback raises DeploymentError when no previous successful SHA found."""
        from deployer.docker import ImageDigest

        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(make_config(root))
            deployer._ssh = MagicMock()

            with patch("deployer.gitea.GiteaConfig.from_env") as mock_from_env:
                with patch("deployer.gitea.GiteaClient") as mock_gitea_client:
                    mock_from_env.return_value = MagicMock()
                    # No previous successful deployment found
                    mock_gitea_client.return_value.find_last_successful_sha.return_value = None

                    with pytest.raises(DeploymentError, match="no previous successful deployment"):
                        deployer._execute_git_rollback(
                            digests=[ImageDigest(service="web", image_ref="nginx", digest="sha256:abc")],
                            deploy_path=Path("/opt/app"),
                            current_sha="abc123",
                        )

    def test_git_rollback_calls_git_checkout(self, tmp_path: Path) -> None:
        """Git rollback calls git.checkout_path with correct SHA and path."""
        from deployer.docker import ImageDigest

        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(make_config(root))
            deployer._ssh = MagicMock()

            with patch("deployer.gitea.GiteaConfig.from_env") as mock_from_env:
                with patch("deployer.gitea.GiteaClient") as mock_gitea_client:
                    with patch("deployer.git.checkout_path") as mock_checkout:
                        with patch("deployer.deployment.DockerComposeClient"):
                            mock_from_env.return_value = MagicMock()
                            mock_gitea_client.return_value.find_last_successful_sha.return_value = "rollback123"

                            deployer._execute_git_rollback(
                                digests=[ImageDigest(service="web", image_ref="nginx", digest="sha256:abc")],
                                deploy_path=Path("/opt/app"),
                                current_sha="current456",
                            )

                            # Should checkout the rollback SHA for the project path
                            checkout_calls = mock_checkout.call_args_list
                            assert len(checkout_calls) >= 1

                            # First call should be to checkout rollback SHA
                            first_call = checkout_calls[0]
                            assert first_call[0][0] == "rollback123"
                            assert "testnode/testproject" in first_call[0][1]

    def test_git_rollback_restores_working_tree(self, tmp_path: Path) -> None:
        """Git rollback restores working tree to current SHA after completion."""
        from deployer.docker import ImageDigest

        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(make_config(root))
            deployer._ssh = MagicMock()

            with patch("deployer.gitea.GiteaConfig.from_env") as mock_from_env:
                with patch("deployer.gitea.GiteaClient") as mock_gitea_client:
                    with patch("deployer.git.checkout_path") as mock_checkout:
                        with patch("deployer.deployment.DockerComposeClient"):
                            mock_from_env.return_value = MagicMock()
                            mock_gitea_client.return_value.find_last_successful_sha.return_value = "rollback123"

                            deployer._execute_git_rollback(
                                digests=[ImageDigest(service="web", image_ref="nginx", digest="sha256:abc")],
                                deploy_path=Path("/opt/app"),
                                current_sha="current456",
                            )

                            # Should restore to current SHA in finally block
                            checkout_calls = mock_checkout.call_args_list
                            assert len(checkout_calls) >= 2

                            # Last call should restore current SHA
                            last_call = checkout_calls[-1]
                            assert last_call[0][0] == "current456"

    def test_git_rollback_checkout_failure_raises(self, tmp_path: Path) -> None:
        """Git rollback raises DeploymentError when git checkout fails."""
        from deployer.git import GitError
        from deployer.docker import ImageDigest

        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(make_config(root))
            deployer._ssh = MagicMock()

            with patch("deployer.gitea.GiteaConfig.from_env") as mock_from_env:
                with patch("deployer.gitea.GiteaClient") as mock_gitea_client:
                    with patch("deployer.git.checkout_path") as mock_checkout:
                        mock_from_env.return_value = MagicMock()
                        mock_gitea_client.return_value.find_last_successful_sha.return_value = "rollback123"
                        mock_checkout.side_effect = GitError("checkout failed")

                        with pytest.raises(DeploymentError, match="Failed to checkout rollback"):
                            deployer._execute_git_rollback(
                                digests=[ImageDigest(service="web", image_ref="nginx", digest="sha256:abc")],
                                deploy_path=Path("/opt/app"),
                                current_sha="current456",
                            )

    def test_git_rollback_redeploys_with_digests(self, tmp_path: Path) -> None:
        """Git rollback redeploys using captured image digests."""
        from deployer.docker import ImageDigest

        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(make_config(root))
            deployer._ssh = MagicMock()

            digests = [
                ImageDigest(service="web", image_ref="nginx", digest="sha256:abc"),
                ImageDigest(service="api", image_ref="python", digest="sha256:def"),
            ]

            with patch("deployer.gitea.GiteaConfig.from_env") as mock_from_env:
                with patch("deployer.gitea.GiteaClient") as mock_gitea_client:
                    with patch("deployer.git.checkout_path"):
                        with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                            mock_from_env.return_value = MagicMock()
                            mock_gitea_client.return_value.find_last_successful_sha.return_value = "rollback123"

                            deployer._execute_git_rollback(
                                digests=digests,
                                deploy_path=Path("/opt/app"),
                                current_sha="current456",
                            )

                            # Should create DockerComposeClient and deploy with digests
                            mock_docker.return_value.deploy_with_digests.assert_called_once()
                            deploy_call = mock_docker.return_value.deploy_with_digests.call_args
                            assert deploy_call[0][0] == digests

    def test_git_rollback_without_digests_does_regular_up(self, tmp_path: Path) -> None:
        """Git rollback without digests does regular docker compose up."""
        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(make_config(root))
            deployer._ssh = MagicMock()

            with patch("deployer.gitea.GiteaConfig.from_env") as mock_from_env:
                with patch("deployer.gitea.GiteaClient") as mock_gitea_client:
                    with patch("deployer.git.checkout_path"):
                        with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                            mock_from_env.return_value = MagicMock()
                            mock_gitea_client.return_value.find_last_successful_sha.return_value = "rollback123"

                            deployer._execute_git_rollback(
                                digests=[],  # No digests
                                deploy_path=Path("/opt/app"),
                                current_sha="current456",
                            )

                            # Should do regular up() instead of deploy_with_digests()
                            mock_docker.return_value.up.assert_called_once()
                            mock_docker.return_value.deploy_with_digests.assert_not_called()

    def test_git_rollback_triggered_when_no_snapshots(self, tmp_path: Path) -> None:
        """Git rollback is triggered when no filesystem snapshots exist.

        This tests the rollback decision logic: when storage doesn't support
        snapshots (or snapshot list is empty), git rollback should be used.
        """
        from deployer.docker import DeployResult, ImageDigest
        from deployer.healthcheck import HealthcheckResult

        root = create_test_configs(tmp_path)

        # Update project config to have a healthcheck
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "directories": {
                "paths": [{"path": "/opt/app", "owner": "appuser", "group": "appgroup"}]
            },
            "healthcheck": {
                "type": "docker",
                "timeout": 30,
                "interval": 2,
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_validator.return_value.validate.return_value = None
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={"web-1": "Started"}, images_pulled=[]
                    )
                    mock_docker.return_value.get_image_digests.return_value = [
                        ImageDigest(service="web", image_ref="nginx", digest="sha256:abc"),
                    ]

                    deployer = Deployer(make_config(root))
                    deployer._ssh = MagicMock()

                    # Storage doesn't support snapshots - mock the storage
                    mock_storage = MagicMock()
                    mock_storage.supports_snapshots = False
                    mock_storage.snapshot.return_value = []
                    deployer._storage = mock_storage

                    # Set up for git rollback to be called
                    with patch.object(deployer, "_execute_git_rollback") as mock_git_rollback:
                        with patch.object(deployer, "_run_configured_healthcheck") as mock_hc:
                            # First call (pre): healthy, second call (post): unhealthy
                            mock_hc.side_effect = [
                                HealthcheckResult(healthy=True, message="ok", duration_seconds=1.0),
                                HealthcheckResult(healthy=False, message="failed", duration_seconds=1.0),
                            ]

                            with pytest.raises(DeploymentError, match="rolled back"):
                                deployer.deploy()

                            # Git rollback should have been called
                            mock_git_rollback.assert_called_once()

    def test_git_rollback_uses_current_sha(self, tmp_path: Path) -> None:
        """Git rollback captures current SHA for restoration."""
        from deployer.docker import ImageDigest

        root = create_test_configs(tmp_path)

        with patch("deployer.deployment.SSHClient"):
            deployer = Deployer(make_config(root))
            deployer._ssh = MagicMock()

            with patch("deployer.gitea.GiteaConfig.from_env") as mock_from_env:
                with patch("deployer.gitea.GiteaClient") as mock_gitea_client:
                    with patch("deployer.git.checkout_path") as mock_checkout:
                        with patch("deployer.deployment.DockerComposeClient"):
                            mock_from_env.return_value = MagicMock()
                            mock_gitea_client.return_value.find_last_successful_sha.return_value = "rollback123"

                            # Call with specific current SHA
                            deployer._execute_git_rollback(
                                digests=[ImageDigest(service="web", image_ref="nginx", digest="sha256:abc")],
                                deploy_path=Path("/opt/app"),
                                current_sha="specific_sha_12345",
                            )

                            # Verify current SHA is used for restoration
                            checkout_calls = mock_checkout.call_args_list
                            restore_call = checkout_calls[-1]
                            assert restore_call[0][0] == "specific_sha_12345"


class TestSnapshotBehavior:
    """Tests for snapshot creation and cleanup behavior."""

    def test_snapshot_created_without_healthcheck(self, tmp_path: Path) -> None:
        """Snapshots should be created even without healthcheck configured."""
        root = create_test_configs(tmp_path)

        # Update project config with ZFS but NO healthcheck
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "zfs": {
                "datasets": [
                    {"name": "tank/data", "mountpoint": "/tank/data", "owner": "appuser", "group": "appgroup"}
                ]
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    with patch("deployer.deployment.ZFSManager") as mock_zfs:
                        mock_docker.return_value.deploy.return_value = DeployResult(
                            container_actions={}, images_pulled=[]
                        )
                        mock_validator.return_value.validate.return_value = None

                        # Configure ZFS mock
                        mock_zfs.return_value.supports_snapshots = True
                        mock_zfs.return_value.snapshot_prefix = "deploy"
                        mock_zfs.return_value.snapshot.return_value = ["tank/data@deploy-123-20250101T000000"]
                        mock_zfs.return_value.cleanup.return_value = 0

                        deployer = Deployer(make_config(root, build_id="123"))
                        deployer._ssh = MagicMock()

                        deployer.deploy()

                        # Snapshot should be called even without healthcheck
                        mock_zfs.return_value.snapshot.assert_called_once_with(
                            prefix="deploy",
                            build_id="123",
                        )

    def test_snapshot_cleanup_runs_without_healthcheck(self, tmp_path: Path) -> None:
        """Snapshot cleanup should run even without healthcheck configured."""
        root = create_test_configs(tmp_path)

        # Update project config with ZFS but NO healthcheck
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "zfs": {
                "datasets": [
                    {"name": "tank/data", "mountpoint": "/tank/data", "owner": "appuser", "group": "appgroup"}
                ],
                "snapshots": {"keep": 3, "prefix": "deploy"},
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    with patch("deployer.deployment.ZFSManager") as mock_zfs:
                        mock_docker.return_value.deploy.return_value = DeployResult(
                            container_actions={}, images_pulled=[]
                        )
                        mock_validator.return_value.validate.return_value = None

                        # Configure ZFS mock
                        mock_zfs.return_value.supports_snapshots = True
                        mock_zfs.return_value.snapshot_prefix = "deploy"
                        mock_zfs.return_value.snapshot.return_value = ["tank/data@deploy-123-20250101T000000"]
                        mock_zfs.return_value.cleanup.return_value = 2

                        deployer = Deployer(make_config(root))
                        deployer._ssh = MagicMock()

                        deployer.deploy()

                        # Cleanup should be called even without healthcheck
                        mock_zfs.return_value.cleanup.assert_called_once_with(
                            prefix="deploy",
                            keep=3,
                        )

    def test_snapshot_uses_build_id_from_config(self, tmp_path: Path) -> None:
        """Snapshot should use build_id from RunConfig."""
        root = create_test_configs(tmp_path)

        # Update project config with ZFS
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "zfs": {
                "datasets": [
                    {"name": "tank/data", "mountpoint": "/tank/data", "owner": "appuser", "group": "appgroup"}
                ]
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    with patch("deployer.deployment.ZFSManager") as mock_zfs:
                        mock_docker.return_value.deploy.return_value = DeployResult(
                            container_actions={}, images_pulled=[]
                        )
                        mock_validator.return_value.validate.return_value = None

                        # Configure ZFS mock
                        mock_zfs.return_value.supports_snapshots = True
                        mock_zfs.return_value.snapshot_prefix = "deploy"
                        mock_zfs.return_value.snapshot.return_value = []
                        mock_zfs.return_value.cleanup.return_value = 0

                        # Use explicit build_id
                        deployer = Deployer(make_config(root, build_id="build-999"))
                        deployer._ssh = MagicMock()

                        deployer.deploy()

                        # Should use build_id from config
                        mock_zfs.return_value.snapshot.assert_called_once_with(
                            prefix="deploy",
                            build_id="build-999",
                        )

    def test_no_snapshot_in_dry_run(self, tmp_path: Path) -> None:
        """Snapshots should not be created in dry-run mode."""
        root = create_test_configs(tmp_path)

        # Update project config with ZFS
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "zfs": {
                "datasets": [
                    {"name": "tank/data", "mountpoint": "/tank/data", "owner": "appuser", "group": "appgroup"}
                ]
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    with patch("deployer.deployment.ZFSManager") as mock_zfs:
                        mock_docker.return_value.deploy.return_value = DeployResult(
                            container_actions={}, images_pulled=[]
                        )
                        mock_validator.return_value.validate.return_value = None

                        # Configure ZFS mock
                        mock_zfs.return_value.supports_snapshots = True
                        mock_zfs.return_value.snapshot_prefix = "deploy"

                        # Use dry_run=True
                        deployer = Deployer(make_config(root, dry_run=True))
                        deployer._ssh = MagicMock()

                        deployer.deploy()

                        # Snapshot should NOT be called in dry-run
                        mock_zfs.return_value.snapshot.assert_not_called()
                        mock_zfs.return_value.cleanup.assert_not_called()

    def test_no_snapshot_when_storage_not_configured(self, tmp_path: Path) -> None:
        """No snapshots when only directories configured (not ZFS/Btrfs)."""
        root = create_test_configs(tmp_path)

        # Default config uses directories, not ZFS

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.DockerComposeClient") as mock_docker:
                    mock_docker.return_value.deploy.return_value = DeployResult(
                        container_actions={}, images_pulled=[]
                    )
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))
                    deployer._ssh = MagicMock()

                    # Storage should be DirectoryStorageManager (no snapshots)
                    assert deployer._storage is not None
                    assert deployer._storage.supports_snapshots is False

                    # Should complete without error
                    deployer.deploy()


class TestSnapshotConfigHierarchy:
    """Tests for hierarchical snapshot config resolution."""

    def test_project_zfs_config_takes_precedence(self, tmp_path: Path) -> None:
        """Project ZFS config overrides node and global settings."""
        root = create_test_configs(tmp_path)

        # Create global config with keep=20
        (root / "deploy.json").write_text(json.dumps({
            "snapshots": {"keep": 20, "prefix": "global"}
        }))

        # Node config with keep=15
        node_config = root / "nodes" / "testnode" / "deploy.json"
        node_config.write_text(json.dumps({
            "host": "test.local",
            "user": "test",
            "snapshots": {"keep": 15, "prefix": "node"}
        }))

        # Project config with ZFS and keep=3
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "zfs": {
                "datasets": [{"name": "tank/data", "mountpoint": "/tank/data"}],
                "snapshots": {"keep": 3, "prefix": "project"}
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.ZFSManager"):
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))
                    snapshot_config = deployer._get_effective_snapshot_config()

                    assert snapshot_config.keep == 3
                    assert snapshot_config.prefix == "project"

    def test_node_config_used_when_no_project_zfs(self, tmp_path: Path) -> None:
        """Node config is used when project doesn't have ZFS/Btrfs."""
        root = create_test_configs(tmp_path)

        # Create global config
        (root / "deploy.json").write_text(json.dumps({
            "snapshots": {"keep": 20}
        }))

        # Node config with snapshots
        node_config = root / "nodes" / "testnode" / "deploy.json"
        node_config.write_text(json.dumps({
            "host": "test.local",
            "user": "test",
            "snapshots": {"keep": 10, "prefix": "node-snaps"}
        }))

        # Project config with directories only (no snapshots)
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "directories": {"paths": [{"path": "/opt/app"}]}
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(make_config(root))
                snapshot_config = deployer._get_effective_snapshot_config()

                assert snapshot_config.keep == 10
                assert snapshot_config.prefix == "node-snaps"

    def test_global_config_used_when_no_node_or_project(self, tmp_path: Path) -> None:
        """Global config is used when node doesn't have snapshots."""
        root = create_test_configs(tmp_path)

        # Create global config
        (root / "deploy.json").write_text(json.dumps({
            "snapshots": {"keep": 25, "prefix": "global-backup"}
        }))

        # Node config WITHOUT snapshots
        node_config = root / "nodes" / "testnode" / "deploy.json"
        node_config.write_text(json.dumps({
            "host": "test.local",
            "user": "test"
        }))

        # Project config with directories only
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "directories": {"paths": [{"path": "/opt/app"}]}
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(make_config(root))
                snapshot_config = deployer._get_effective_snapshot_config()

                assert snapshot_config.keep == 25
                assert snapshot_config.prefix == "global-backup"

    def test_default_used_when_no_config_anywhere(self, tmp_path: Path) -> None:
        """Default values used when no snapshot config at any level."""
        root = create_test_configs(tmp_path)

        # No global config

        # Node config WITHOUT snapshots
        node_config = root / "nodes" / "testnode" / "deploy.json"
        node_config.write_text(json.dumps({
            "host": "test.local",
            "user": "test"
        }))

        # Project config with directories only
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "directories": {"paths": [{"path": "/opt/app"}]}
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                mock_validator.return_value.validate.return_value = None

                deployer = Deployer(make_config(root))
                snapshot_config = deployer._get_effective_snapshot_config()

                # Should get defaults
                assert snapshot_config.keep == 5
                assert snapshot_config.prefix == "deploy"

    def test_btrfs_config_takes_precedence(self, tmp_path: Path) -> None:
        """Project Btrfs config overrides node and global settings."""
        root = create_test_configs(tmp_path)

        # Create global config
        (root / "deploy.json").write_text(json.dumps({
            "snapshots": {"keep": 20}
        }))

        # Project config with Btrfs
        project_config = root / "nodes" / "testnode" / "testproject" / "deploy.json"
        project_config.write_text(json.dumps({
            "enabled": True,
            "path": "/opt/app",
            "btrfs": {
                "subvolumes": [{"path": "/data/app"}],
                "snapshots": {"keep": 7, "prefix": "btrfs-snap"}
            },
        }))

        with patch("deployer.deployment.SSHClient"):
            with patch("deployer.deployment.ComposeValidator") as mock_validator:
                with patch("deployer.deployment.BtrfsManager"):
                    mock_validator.return_value.validate.return_value = None

                    deployer = Deployer(make_config(root))
                    snapshot_config = deployer._get_effective_snapshot_config()

                    assert snapshot_config.keep == 7
                    assert snapshot_config.prefix == "btrfs-snap"
