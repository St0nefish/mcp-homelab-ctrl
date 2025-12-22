"""Tests for node-level deployment orchestration."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch, call

import pytest

from deployer.node_deployment import NodeDeployer, ProjectInfo
from deployer.config import NodeName, ProjectName
from deployer.run_config import RunConfig


def make_config(
    base_dir: Path | None = None,
    node: str = "testnode",
    **kwargs: Any,
) -> RunConfig:
    """Create a RunConfig for testing.

    Args:
        base_dir: Base directory (required for most tests)
        node: Node name (defaults to "testnode")
        **kwargs: Additional RunConfig fields (pull_override, current_sha, etc.)
    """
    return RunConfig(node=NodeName(node), base_dir=base_dir, **kwargs)


class TestProjectInfo:
    """Tests for ProjectInfo dataclass."""

    def test_project_info_creation(self) -> None:
        """Test ProjectInfo can be created with all fields."""
        info = ProjectInfo(
            name=ProjectName("myapp"),
            priority=10,
            enabled=True,
        )

        assert info.name == "myapp"
        assert info.priority == 10
        assert info.enabled is True

    def test_project_info_frozen(self) -> None:
        """Test ProjectInfo is immutable (frozen dataclass)."""
        info = ProjectInfo(
            name=ProjectName("myapp"),
            priority=10,
            enabled=True,
        )

        with pytest.raises(AttributeError):
            info.priority = 20  # type: ignore[misc]


class TestNodeDeployerInit:
    """Tests for NodeDeployer initialization."""

    def test_init_with_defaults(self) -> None:
        """Test initialization with minimal config."""
        deployer = NodeDeployer(make_config())

        assert deployer._node == "testnode"
        assert deployer._root == Path.cwd()

    def test_init_with_base_dir(self) -> None:
        """Test initialization with custom base directory."""
        deployer = NodeDeployer(make_config(base_dir=Path("/custom/root")))

        assert deployer._node == "testnode"
        assert deployer._root == Path("/custom/root")


class TestDiscoverProjects:
    """Tests for _discover_projects method."""

    def test_discover_projects_finds_valid_projects(self, tmp_path: Path) -> None:
        """Test that valid projects with deploy.json are discovered."""
        # Setup: create node directory structure
        node_dir = tmp_path / "nodes" / "testnode"

        # Project 1: valid (ProjectConfig requires path, owner, group)
        proj1_dir = node_dir / "webapp"
        proj1_dir.mkdir(parents=True)
        (proj1_dir / "docker-compose.yml").write_text("version: '3'")
        (proj1_dir / "deploy.json").write_text(
            '{"priority": 10, "enabled": true, "path": "/opt/webapp", "directories": {"paths": [{"path": "/opt/webapp", "owner": "app", "group": "app"}]}}'
        )

        # Project 2: valid but disabled
        proj2_dir = node_dir / "database"
        proj2_dir.mkdir(parents=True)
        (proj2_dir / "docker-compose.yml").write_text("version: '3'")
        (proj2_dir / "deploy.json").write_text(
            '{"priority": 5, "enabled": false, "path": "/opt/db", "directories": {"paths": [{"path": "/opt/db", "owner": "db", "group": "db"}]}}'
        )

        deployer = NodeDeployer(make_config(tmp_path))
        projects = deployer._discover_projects()

        assert len(projects) == 2

        # Check both projects found (sorted alphabetically by name)
        names = [p.name for p in projects]
        assert "database" in names
        assert "webapp" in names

    def test_discover_projects_skips_missing_deploy_json(self, tmp_path: Path) -> None:
        """Test that projects without deploy.json are skipped."""
        node_dir = tmp_path / "nodes" / "testnode"

        # Project with docker-compose but no deploy.json
        proj_dir = node_dir / "incomplete"
        proj_dir.mkdir(parents=True)
        (proj_dir / "docker-compose.yml").write_text("version: '3'")

        deployer = NodeDeployer(make_config(tmp_path))
        projects = deployer._discover_projects()

        assert len(projects) == 0

    def test_discover_projects_skips_invalid_deploy_json(self, tmp_path: Path) -> None:
        """Test that projects with invalid deploy.json are skipped."""
        node_dir = tmp_path / "nodes" / "testnode"

        proj_dir = node_dir / "broken"
        proj_dir.mkdir(parents=True)
        (proj_dir / "docker-compose.yml").write_text("version: '3'")
        (proj_dir / "deploy.json").write_text("not valid json {{{")

        deployer = NodeDeployer(make_config(tmp_path))
        projects = deployer._discover_projects()

        assert len(projects) == 0

    def test_discover_projects_empty_node(self, tmp_path: Path) -> None:
        """Test discovery on node with no projects."""
        node_dir = tmp_path / "nodes" / "emptynode"
        node_dir.mkdir(parents=True)

        deployer = NodeDeployer(make_config(tmp_path, node="emptynode"))
        projects = deployer._discover_projects()

        assert len(projects) == 0


class TestGroupByPriority:
    """Tests for _group_by_priority method."""

    def test_group_by_priority_basic(self) -> None:
        """Test grouping projects by priority."""
        deployer = NodeDeployer(make_config())

        projects = [
            ProjectInfo(name=ProjectName("low"), priority=100, enabled=True),
            ProjectInfo(name=ProjectName("high"), priority=10, enabled=True),
            ProjectInfo(name=ProjectName("medium"), priority=50, enabled=True),
            ProjectInfo(name=ProjectName("also_high"), priority=10, enabled=True),
        ]

        grouped = deployer._group_by_priority(projects)

        assert len(grouped) == 3
        assert len(grouped[10]) == 2  # high and also_high
        assert len(grouped[50]) == 1  # medium
        assert len(grouped[100]) == 1  # low

    def test_group_by_priority_empty(self) -> None:
        """Test grouping empty list."""
        deployer = NodeDeployer(make_config())

        grouped = deployer._group_by_priority([])

        assert grouped == {}


class TestDeployAll:
    """Tests for deploy_all method."""

    def test_deploy_all_no_projects(self, tmp_path: Path) -> None:
        """Test deploy_all with no projects logs warning."""
        node_dir = tmp_path / "nodes" / "emptynode"
        node_dir.mkdir(parents=True)

        deployer = NodeDeployer(make_config(tmp_path, node="emptynode"))

        # Should not raise, just warn
        deployer.deploy_all()

    def test_deploy_all_disabled_node(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that deploy_all returns early when node is disabled."""
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        (node_dir / "deploy.json").write_text(
            '{"host": "test.example.com", "user": "deploy", "enabled": false}'
        )

        # Create a project that would normally be deployed
        proj_dir = node_dir / "webapp"
        proj_dir.mkdir(parents=True)
        (proj_dir / "docker-compose.yml").write_text("version: '3'")
        (proj_dir / "deploy.json").write_text(
            '{"priority": 10, "enabled": true, "path": "/opt/webapp", '
            '"directories": {"paths": [{"path": "/opt/webapp", "owner": "app", "group": "app"}]}}'
        )

        deployer = NodeDeployer(make_config(tmp_path))

        with patch("deployer.node_deployment.Deployer") as mock_deployer_class:
            deployer.deploy_all()
            # Deployer should never be called for a disabled node
            mock_deployer_class.assert_not_called()

        captured = capsys.readouterr()
        assert "disabled" in captured.out.lower()
        assert "testnode" in captured.out

    def test_deploy_all_skips_disabled(self, tmp_path: Path) -> None:
        """Test that disabled projects are skipped."""
        node_dir = tmp_path / "nodes" / "testnode"

        proj_dir = node_dir / "disabled_app"
        proj_dir.mkdir(parents=True)
        (proj_dir / "docker-compose.yml").write_text("version: '3'")
        (proj_dir / "deploy.json").write_text('{"priority": 10, "enabled": false}')

        deployer = NodeDeployer(make_config(tmp_path))

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("disabled_app"), priority=10, enabled=False)
            ]

            # Should not create a Deployer for disabled project
            with patch("deployer.node_deployment.Deployer") as mock_deployer_class:
                deployer.deploy_all()
                mock_deployer_class.assert_not_called()

    def test_deploy_all_priority_order(self, tmp_path: Path) -> None:
        """Test that projects are deployed in priority order (lower first)."""
        deployer = NodeDeployer(make_config(tmp_path))

        deploy_order: list[str] = []

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("low_priority"), priority=100, enabled=True),
                ProjectInfo(name=ProjectName("high_priority"), priority=10, enabled=True),
                ProjectInfo(name=ProjectName("medium_priority"), priority=50, enabled=True),
            ]

            def track_deploy(config: RunConfig) -> MagicMock:
                mock = MagicMock()
                def deploy_side_effect(aggregate_summary: bool = False) -> dict[str, str]:
                    deploy_order.append(str(config.project))
                    return {}
                mock.deploy.side_effect = deploy_side_effect
                return mock

            with patch("deployer.node_deployment.Deployer", side_effect=track_deploy):
                deployer.deploy_all()

        # Should be: high (10), medium (50), low (100)
        assert deploy_order == ["high_priority", "medium_priority", "low_priority"]

    def test_deploy_all_stops_on_failure(self, tmp_path: Path) -> None:
        """Test that deploy_all stops when a project fails (log_error raises SystemExit)."""
        deployer = NodeDeployer(make_config(tmp_path))

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("will_fail"), priority=10, enabled=True),
                ProjectInfo(name=ProjectName("will_succeed"), priority=20, enabled=True),
            ]

            mock_deployer = MagicMock()
            mock_deployer.deploy.side_effect = SystemExit(1)
            mock_deployer.deploy.return_value = {}

            with patch("deployer.node_deployment.Deployer", return_value=mock_deployer):
                # Should raise SystemExit because log_error always raises
                with pytest.raises(SystemExit):
                    deployer.deploy_all()

    def test_deploy_all_creates_deployer_correctly(self, tmp_path: Path) -> None:
        """Test that Deployer is created with correct arguments."""
        deployer = NodeDeployer(make_config(tmp_path))

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            with patch("deployer.node_deployment.Deployer") as mock_deployer_class:
                mock_instance = MagicMock()
                mock_instance.deploy.return_value = {}
                mock_deployer_class.return_value = mock_instance
                deployer.deploy_all()

                # Deployer takes single config argument with all settings
                call_args = mock_deployer_class.call_args
                config = call_args[0][0]
                assert config.node == "testnode"
                assert config.project == "myapp"
                assert config.base_dir == tmp_path
                assert config.dry_run is False


class TestDeploymentSummary:
    """Tests for aggregated deployment summary."""

    def test_deploy_all_aggregates_container_actions(self, tmp_path: Path) -> None:
        """Test that container actions from all projects are aggregated."""
        deployer = NodeDeployer(make_config(tmp_path))

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("project1"), priority=10, enabled=True),
                ProjectInfo(name=ProjectName("project2"), priority=20, enabled=True),
            ]

            def create_mock_deployer(config: RunConfig) -> MagicMock:
                mock = MagicMock()
                if config.project == "project1":
                    mock.deploy.return_value = {"app1-web": "Started", "app1-db": "Recreated"}
                else:
                    mock.deploy.return_value = {"app2-api": "Running", "app2-cache": "Created"}
                return mock

            with patch("deployer.node_deployment.Deployer", side_effect=create_mock_deployer):
                with patch.object(deployer, '_print_deployment_summary') as mock_summary:
                    deployer.deploy_all()

                    # Should have been called with aggregated actions
                    mock_summary.assert_called_once()
                    aggregated = mock_summary.call_args[0][0]
                    assert aggregated == {
                        "app1-web": "Started",
                        "app1-db": "Recreated",
                        "app2-api": "Running",
                        "app2-cache": "Created",
                    }

    def test_deploy_all_calls_deploy_with_aggregate_summary_true(
        self, tmp_path: Path
    ) -> None:
        """Test that deploy is called with aggregate_summary=True."""
        deployer = NodeDeployer(make_config(tmp_path))

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            mock_deployer_instance = MagicMock()
            mock_deployer_instance.deploy.return_value = {}

            with patch("deployer.node_deployment.Deployer", return_value=mock_deployer_instance):
                deployer.deploy_all()

                mock_deployer_instance.deploy.assert_called_once_with(
                    aggregate_summary=True
                )

    def test_deploy_all_respects_pull_override_in_config(
        self, tmp_path: Path
    ) -> None:
        """Test that pull_override in RunConfig is passed through to Deployer."""
        deployer = NodeDeployer(make_config(tmp_path, pull_override=False))

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            with patch("deployer.node_deployment.Deployer") as mock_deployer_class:
                mock_deployer_instance = MagicMock()
                mock_deployer_instance.deploy.return_value = {}
                mock_deployer_class.return_value = mock_deployer_instance

                deployer.deploy_all()

                # Check that Deployer was called with config containing pull_override
                config = mock_deployer_class.call_args[0][0]
                assert config.pull_override is False

    def test_print_deployment_summary_groups_by_action(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that _print_deployment_summary groups containers by action type."""
        deployer = NodeDeployer(make_config(tmp_path))

        actions = {
            "container1": "Started",
            "container2": "Recreated",
            "container3": "Unchanged",
            "container4": "Created",
            "container5": "Started",
        }

        deployer._print_deployment_summary(actions)

        captured = capsys.readouterr()
        output = captured.out

        # Check section headers
        assert "Deployment Summary for testnode" in output
        assert "Recreated (1)" in output
        assert "Created (1)" in output
        assert "Started (2)" in output
        assert "Unchanged (1)" in output

        # Check totals
        assert "Total: 5 containers, 4 changed, 1 unchanged" in output

    def test_print_deployment_summary_empty_actions(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that _print_deployment_summary handles empty actions."""
        deployer = NodeDeployer(make_config(tmp_path))

        deployer._print_deployment_summary({})

        captured = capsys.readouterr()
        assert "No containers deployed" in captured.out

    def test_print_deployment_summary_unknown_action(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that unknown actions are treated as started."""
        deployer = NodeDeployer(make_config(tmp_path))

        actions = {"container1": "SomeUnknownAction"}

        deployer._print_deployment_summary(actions)

        captured = capsys.readouterr()
        # Unknown action should be in Started section with the action name
        assert "Started (1)" in captured.out
        assert "SomeUnknownAction" in captured.out


class TestShowContainerStatus:
    """Tests for _show_container_status method."""

    def test_show_container_status_empty_list(self, tmp_path: Path) -> None:
        """Test that empty container list returns early."""
        deployer = NodeDeployer(make_config(tmp_path))

        # Should not raise or attempt SSH connection
        deployer._show_container_status([])

    def test_show_container_status_missing_node_config(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that missing node config returns early."""
        deployer = NodeDeployer(make_config(tmp_path))

        # Should not raise even without node config
        deployer._show_container_status(["container1"])

        captured = capsys.readouterr()
        assert "Container Status" not in captured.out

    def test_show_container_status_calls_ssh_with_filters(self, tmp_path: Path) -> None:
        """Test that SSH is called with correct docker ps command."""
        # Setup node config
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        (node_dir / "deploy.json").write_text(
            '{"host": "test.example.com", "user": "deploy", "port": 22}'
        )

        deployer = NodeDeployer(make_config(tmp_path))

        with patch("deployer.node_deployment.SSHClient") as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh.run_remote.return_value = "NAMES\tIMAGE\tSTATUS\ncontainer1\timage:latest\tUp 1 hour"
            mock_ssh_class.return_value = mock_ssh

            deployer._show_container_status(["container1", "container2"])

            # Verify SSH client was created with correct params
            mock_ssh_class.assert_called_once_with(
                "test.example.com", "deploy", 22,
                identity_file=None, strict_host_checking=True
            )

            # Verify docker ps was called with filters
            call_args = mock_ssh.run_remote.call_args
            cmd = call_args[0][0]
            assert "docker ps" in cmd
            assert "--filter name=container1" in cmd
            assert "--filter name=container2" in cmd
            assert "--format" in cmd

            # Verify SSH was closed
            mock_ssh.close.assert_called_once()

    def test_show_container_status_prints_output(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that container status output is printed."""
        # Setup node config
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        (node_dir / "deploy.json").write_text(
            '{"host": "test.example.com", "user": "deploy", "port": 22}'
        )

        deployer = NodeDeployer(make_config(tmp_path))

        mock_output = "NAMES\tIMAGE\tSTATUS\tPORTS\napp-web-1\tnginx:latest\tUp 2 hours\t80/tcp"

        with patch("deployer.node_deployment.SSHClient") as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh.run_remote.return_value = mock_output
            mock_ssh_class.return_value = mock_ssh

            deployer._show_container_status(["app-web-1"])

            captured = capsys.readouterr()
            assert mock_output in captured.out

    def test_show_container_status_closes_ssh_on_error(self, tmp_path: Path) -> None:
        """Test that SSH is closed even if command fails."""
        # Setup node config
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        (node_dir / "deploy.json").write_text(
            '{"host": "test.example.com", "user": "deploy", "port": 22}'
        )

        deployer = NodeDeployer(make_config(tmp_path))

        with patch("deployer.node_deployment.SSHClient") as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh.run_remote.side_effect = Exception("SSH error")
            mock_ssh_class.return_value = mock_ssh

            # Should raise but still close SSH
            with pytest.raises(Exception, match="SSH error"):
                deployer._show_container_status(["container1"])

            mock_ssh.close.assert_called_once()


class TestStateTracking:
    """Tests for deployment state tracking."""

    def test_should_skip_deploy_returns_false_without_state_tracking(
        self, tmp_path: Path
    ) -> None:
        """Test that _should_skip_deploy returns False when state tracking disabled."""
        # No SHAs = no state tracking
        deployer = NodeDeployer(make_config(tmp_path))
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        should_skip, status = deployer._should_skip_deploy(
            project_info, "deploy/testnode/myapp", {}
        )

        assert should_skip is False
        assert status is None

    def test_should_skip_deploy_returns_false_when_files_changed(
        self, tmp_path: Path
    ) -> None:
        """Test that _should_skip_deploy returns False when project files changed."""
        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        # Mock gitea client to enable state tracking
        with patch.object(config, "_gitea", MagicMock()):
            with patch.object(config, "_gitea_initialized", True):
                with patch("deployer.node_deployment.tree_changed", return_value=True):
                    should_skip, status = deployer._should_skip_deploy(
                        project_info, "deploy/testnode/myapp", {}
                    )

        assert should_skip is False
        assert status is None

    def test_should_skip_deploy_returns_true_when_no_changes(
        self, tmp_path: Path
    ) -> None:
        """Test that _should_skip_deploy returns True when no file changes and has prev status."""
        from deployer.gitea import CommitStatus

        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        # Provide previous status so we don't try to probe baseline
        prev_statuses = {
            "deploy/testnode/myapp": CommitStatus(
                "deploy/testnode/myapp", "success", "Previously successful"
            )
        }

        # Mock to enable state tracking
        with patch.object(config, "_gitea", MagicMock()):
            with patch.object(config, "_gitea_initialized", True):
                with patch("deployer.node_deployment.tree_changed", return_value=False):
                    should_skip, status = deployer._should_skip_deploy(
                        project_info, "deploy/testnode/myapp", prev_statuses
                    )

        assert should_skip is True
        assert status is not None
        assert status.state == "success"

    def test_should_skip_deploy_logs_previous_failure(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that skipping logs previous failure status."""
        from deployer.gitea import CommitStatus

        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        prev_statuses = {
            "deploy/testnode/myapp": CommitStatus(
                "deploy/testnode/myapp", "failure", "Previous failure"
            )
        }

        with patch.object(config, "_gitea", MagicMock()):
            with patch.object(config, "_gitea_initialized", True):
                with patch("deployer.node_deployment.tree_changed", return_value=False):
                    deployer._should_skip_deploy(
                        project_info, "deploy/testnode/myapp", prev_statuses
                    )

        captured = capsys.readouterr()
        assert "previous failure" in captured.out.lower()

    def test_should_skip_deploy_handles_tree_check_error(
        self, tmp_path: Path
    ) -> None:
        """Test that _should_skip_deploy returns False on tree check error."""
        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        with patch.object(config, "_gitea", MagicMock()):
            with patch.object(config, "_gitea_initialized", True):
                with patch("deployer.node_deployment.tree_changed") as mock_tree:
                    mock_tree.side_effect = Exception("git error")

                    should_skip, status = deployer._should_skip_deploy(
                        project_info, "deploy/testnode/myapp", {}
                    )

        # Should return False (deploy to be safe) on error
        assert should_skip is False
        assert status is None

    def test_write_statuses_does_nothing_without_gitea(self, tmp_path: Path) -> None:
        """Test that _write_statuses does nothing when gitea not available."""
        deployer = NodeDeployer(make_config(tmp_path))

        # Should not raise
        deployer._write_statuses({})

    def test_write_statuses_writes_each_status(self, tmp_path: Path) -> None:
        """Test that _write_statuses writes each status to Gitea."""
        from deployer.gitea import CommitStatus

        config = make_config(tmp_path, current_sha="abc123", previous_sha="def456")
        deployer = NodeDeployer(config)

        mock_gitea = MagicMock()
        statuses = {
            "deploy/testnode/app1": CommitStatus("deploy/testnode/app1", "success", "OK"),
            "deploy/testnode/app2": CommitStatus("deploy/testnode/app2", "failure", "Failed"),
        }

        with patch.object(config, "_gitea", mock_gitea):
            with patch.object(config, "_gitea_initialized", True):
                deployer._write_statuses(statuses)

        # Should have called set_status twice + set_aggregate_status once
        assert mock_gitea.set_status.call_count == 2
        mock_gitea.set_aggregate_status.assert_called_once()

    def test_deploy_all_skips_unchanged_projects(self, tmp_path: Path) -> None:
        """Test that deploy_all skips projects with no file changes."""
        from deployer.gitea import CommitStatus

        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)

        with patch.object(deployer, "_discover_projects") as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("app1"), priority=10, enabled=True),
                ProjectInfo(name=ProjectName("app2"), priority=20, enabled=True),
            ]

            with patch.object(deployer, "_should_skip_deploy") as mock_skip:
                # app1 unchanged (skip with status), app2 changed (deploy)
                app1_status = CommitStatus("deploy/testnode/app1", "success", "OK")
                mock_skip.side_effect = [(True, app1_status), (False, None)]

                mock_deployer_instance = MagicMock()
                mock_deployer_instance.deploy.return_value = {}

                with patch("deployer.node_deployment.Deployer", return_value=mock_deployer_instance):
                    with patch.object(deployer, "_write_statuses"):
                        with patch.object(deployer, "_print_deployment_summary"):
                            deployer.deploy_all()

                # Deployer should only be called once (for app2)
                assert mock_deployer_instance.deploy.call_count == 1

    def test_deploy_all_records_success_status(self, tmp_path: Path) -> None:
        """Test that deploy_all records success status after deployment."""
        from deployer.gitea import CommitStatus

        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)

        mock_gitea = MagicMock()

        with patch.object(deployer, "_discover_projects") as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            with patch.object(deployer, "_should_skip_deploy", return_value=(False, None)):
                mock_deployer_instance = MagicMock()
                mock_deployer_instance.deploy.return_value = {}

                with patch("deployer.node_deployment.Deployer", return_value=mock_deployer_instance):
                    with patch.object(config, "_gitea", mock_gitea):
                        with patch.object(config, "_gitea_initialized", True):
                            with patch.object(deployer, "_print_deployment_summary"):
                                deployer.deploy_all()

        # Check that success status was written
        mock_gitea.set_status.assert_called()
        call_kwargs = mock_gitea.set_status.call_args[1]
        assert call_kwargs["state"] == "success"
        assert "deploy/testnode/myapp" == call_kwargs["context"]

    def test_deploy_all_copies_status_for_unchanged(self, tmp_path: Path) -> None:
        """Test that deploy_all copies previous status for unchanged projects."""
        from deployer.gitea import CommitStatus

        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)

        mock_gitea = MagicMock()
        prev_status = CommitStatus("deploy/testnode/myapp", "failure", "Previous failure")
        mock_gitea.get_statuses.return_value = {"deploy/testnode/myapp": prev_status}

        with patch.object(deployer, "_discover_projects") as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            # Simulate unchanged project - return tuple with skip=True and the status to copy
            with patch.object(deployer, "_should_skip_deploy", return_value=(True, prev_status)):
                with patch.object(config, "_gitea", mock_gitea):
                    with patch.object(config, "_gitea_initialized", True):
                        with patch.object(deployer, "_write_statuses") as mock_write:
                            with patch.object(deployer, "_print_deployment_summary"):
                                deployer.deploy_all()

        # Check that previous status was preserved and written
        mock_write.assert_called_once()
        statuses = mock_write.call_args[0][0]
        assert "deploy/testnode/myapp" in statuses
        assert statuses["deploy/testnode/myapp"].state == "failure"


class TestBaselineProbing:
    """Tests for baseline status probing."""

    def test_probe_baseline_returns_none_without_config(self, tmp_path: Path) -> None:
        """Test that _probe_baseline_status returns None when config missing."""
        deployer = NodeDeployer(make_config(tmp_path))
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        result = deployer._probe_baseline_status(project_info, "deploy/testnode/myapp")

        assert result is None

    def test_probe_baseline_returns_none_when_no_containers(
        self, tmp_path: Path
    ) -> None:
        """Test that _probe_baseline_status returns None when no containers running."""
        # Create config files
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        project_dir = node_dir / "myapp"
        project_dir.mkdir()

        (node_dir / "deploy.json").write_text('{"host": "testhost", "user": "testuser"}')
        (project_dir / "deploy.json").write_text(
            '{"enabled": true, "path": "/opt/myapp", "directories": {"paths": [{"path": "/opt/myapp", "owner": "deploy", "group": "deploy"}]}}'
        )

        deployer = NodeDeployer(make_config(tmp_path))
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        with patch("deployer.node_deployment.SSHClient") as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh_class.return_value = mock_ssh
            mock_ssh.run_remote.return_value = ""  # No containers

            result = deployer._probe_baseline_status(project_info, "deploy/testnode/myapp")

        assert result is None
        mock_ssh.close.assert_called_once()

    def test_probe_baseline_returns_success_when_containers_running_no_healthcheck(
        self, tmp_path: Path
    ) -> None:
        """Test baseline returns success when containers running without healthcheck."""
        # Create config files
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        project_dir = node_dir / "myapp"
        project_dir.mkdir()

        (node_dir / "deploy.json").write_text('{"host": "testhost", "user": "testuser"}')
        (project_dir / "deploy.json").write_text(
            '{"enabled": true, "path": "/opt/myapp", "directories": {"paths": [{"path": "/opt/myapp", "owner": "deploy", "group": "deploy"}]}}'
        )

        deployer = NodeDeployer(make_config(tmp_path))
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        with patch("deployer.node_deployment.SSHClient") as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh_class.return_value = mock_ssh
            mock_ssh.run_remote.return_value = "abc123\ndef456\n"  # Two containers

            result = deployer._probe_baseline_status(project_info, "deploy/testnode/myapp")

        assert result is not None
        assert result.state == "success"
        assert "imported" in result.description.lower()
        mock_ssh.close.assert_called_once()

    def test_probe_baseline_runs_healthcheck_when_configured(
        self, tmp_path: Path
    ) -> None:
        """Test baseline runs healthcheck when configured and healthy."""
        from deployer.healthcheck import HealthcheckResult

        # Create config files with healthcheck
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        project_dir = node_dir / "myapp"
        project_dir.mkdir()

        (node_dir / "deploy.json").write_text('{"host": "testhost", "user": "testuser"}')
        (project_dir / "deploy.json").write_text(
            '{"enabled": true, "path": "/opt/myapp", "directories": {"paths": [{"path": "/opt/myapp", "owner": "deploy", "group": "deploy"}]}, "healthcheck": {"type": "command-ssh", "command": "true"}}'
        )

        deployer = NodeDeployer(make_config(tmp_path))
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        with patch("deployer.node_deployment.SSHClient") as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh_class.return_value = mock_ssh
            mock_ssh.run_remote.return_value = "abc123\n"  # One container

            with patch("deployer.node_deployment.create_healthcheck") as mock_create:
                mock_runner = MagicMock()
                mock_runner.check.return_value = HealthcheckResult(
                    healthy=True, message="OK", duration_seconds=0.5
                )
                mock_create.return_value = mock_runner

                result = deployer._probe_baseline_status(
                    project_info, "deploy/testnode/myapp"
                )

        assert result is not None
        assert result.state == "success"
        mock_runner.check.assert_called_once()

    def test_probe_baseline_returns_failure_when_healthcheck_fails(
        self, tmp_path: Path
    ) -> None:
        """Test baseline returns failure when healthcheck fails."""
        from deployer.healthcheck import HealthcheckResult

        # Create config files with healthcheck
        node_dir = tmp_path / "nodes" / "testnode"
        node_dir.mkdir(parents=True)
        project_dir = node_dir / "myapp"
        project_dir.mkdir()

        (node_dir / "deploy.json").write_text('{"host": "testhost", "user": "testuser"}')
        (project_dir / "deploy.json").write_text(
            '{"enabled": true, "path": "/opt/myapp", "directories": {"paths": [{"path": "/opt/myapp", "owner": "deploy", "group": "deploy"}]}, "healthcheck": {"type": "command-ssh", "command": "false"}}'
        )

        deployer = NodeDeployer(make_config(tmp_path))
        project_info = ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True)

        with patch("deployer.node_deployment.SSHClient") as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh_class.return_value = mock_ssh
            mock_ssh.run_remote.return_value = "abc123\n"  # One container

            with patch("deployer.node_deployment.create_healthcheck") as mock_create:
                mock_runner = MagicMock()
                mock_runner.check.return_value = HealthcheckResult(
                    healthy=False, message="Connection refused", duration_seconds=1.0
                )
                mock_create.return_value = mock_runner

                result = deployer._probe_baseline_status(
                    project_info, "deploy/testnode/myapp"
                )

        assert result is not None
        assert result.state == "failure"
        assert "unhealthy" in result.description.lower()


class TestStatusWritingOnFailure:
    """Tests for writing statuses even when deployment fails."""

    def test_deploy_all_writes_statuses_on_failure(self, tmp_path: Path) -> None:
        """Test that statuses are written to Gitea even when a deployment fails."""
        from deployer.gitea import CommitStatus
        from deployer.exceptions import DeployerError

        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)

        mock_gitea = MagicMock()
        mock_gitea.get_statuses.return_value = {}

        with patch.object(deployer, "_discover_projects") as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("project1"), priority=10, enabled=True),
                ProjectInfo(name=ProjectName("project2"), priority=20, enabled=True),
            ]

            with patch.object(deployer, "_should_skip_deploy", return_value=(False, None)):
                # First project succeeds, second fails
                mock_deployer1 = MagicMock()
                mock_deployer1.deploy.return_value = {"app1": "Started"}

                mock_deployer2 = MagicMock()
                mock_deployer2.deploy.side_effect = DeployerError("Deployment failed")

                def create_deployer(config: RunConfig) -> MagicMock:
                    if config.project == "project1":
                        return mock_deployer1
                    return mock_deployer2

                with patch("deployer.node_deployment.Deployer", side_effect=create_deployer):
                    with patch.object(config, "_gitea", mock_gitea):
                        with patch.object(config, "_gitea_initialized", True):
                            with patch.object(deployer, "_print_deployment_summary"):
                                with pytest.raises(DeployerError):
                                    deployer.deploy_all()

        # Verify statuses were written despite the failure
        mock_gitea.set_status.assert_called()

        # Check both success and failure statuses were written
        calls = mock_gitea.set_status.call_args_list
        contexts = [c[1]["context"] for c in calls]
        states = {c[1]["context"]: c[1]["state"] for c in calls}

        assert "deploy/testnode/project1" in contexts
        assert "deploy/testnode/project2" in contexts
        assert states["deploy/testnode/project1"] == "success"
        assert states["deploy/testnode/project2"] == "failure"

    def test_deploy_all_writes_failure_status_with_error_message(
        self, tmp_path: Path
    ) -> None:
        """Test that failure status includes error message."""
        from deployer.exceptions import DeployerError

        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)

        mock_gitea = MagicMock()
        mock_gitea.get_statuses.return_value = {}

        with patch.object(deployer, "_discover_projects") as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            with patch.object(deployer, "_should_skip_deploy", return_value=(False, None)):
                mock_deployer = MagicMock()
                mock_deployer.deploy.side_effect = DeployerError("Healthcheck failed: connection refused")

                with patch("deployer.node_deployment.Deployer", return_value=mock_deployer):
                    with patch.object(config, "_gitea", mock_gitea):
                        with patch.object(config, "_gitea_initialized", True):
                            with patch.object(deployer, "_print_deployment_summary"):
                                with pytest.raises(DeployerError):
                                    deployer.deploy_all()

        # Verify failure status contains error message
        mock_gitea.set_status.assert_called()
        call_kwargs = mock_gitea.set_status.call_args[1]
        assert call_kwargs["state"] == "failure"
        assert "Healthcheck failed" in call_kwargs["description"]

    def test_deploy_all_reraises_exception_after_writing_statuses(
        self, tmp_path: Path
    ) -> None:
        """Test that the original exception is re-raised after writing statuses."""
        from deployer.exceptions import DeployerError

        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)

        mock_gitea = MagicMock()
        mock_gitea.get_statuses.return_value = {}

        with patch.object(deployer, "_discover_projects") as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            with patch.object(deployer, "_should_skip_deploy", return_value=(False, None)):
                mock_deployer = MagicMock()
                original_error = DeployerError("Original error message")
                mock_deployer.deploy.side_effect = original_error

                with patch("deployer.node_deployment.Deployer", return_value=mock_deployer):
                    with patch.object(config, "_gitea", mock_gitea):
                        with patch.object(config, "_gitea_initialized", True):
                            with patch.object(deployer, "_print_deployment_summary"):
                                with pytest.raises(DeployerError) as exc_info:
                                    deployer.deploy_all()

        # Verify the exact same exception is re-raised
        assert exc_info.value is original_error
        assert str(exc_info.value) == "Original error message"

    def test_deploy_all_writes_aggregate_status_on_failure(
        self, tmp_path: Path
    ) -> None:
        """Test that aggregate node status is written even on failure."""
        from deployer.exceptions import DeployerError

        config = make_config(tmp_path, current_sha="new123", previous_sha="old456")
        deployer = NodeDeployer(config)

        mock_gitea = MagicMock()
        mock_gitea.get_statuses.return_value = {}

        with patch.object(deployer, "_discover_projects") as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            with patch.object(deployer, "_should_skip_deploy", return_value=(False, None)):
                mock_deployer = MagicMock()
                mock_deployer.deploy.side_effect = DeployerError("Deployment failed")

                with patch("deployer.node_deployment.Deployer", return_value=mock_deployer):
                    with patch.object(config, "_gitea", mock_gitea):
                        with patch.object(config, "_gitea_initialized", True):
                            with patch.object(deployer, "_print_deployment_summary"):
                                with pytest.raises(DeployerError):
                                    deployer.deploy_all()

        # Verify aggregate status was written
        mock_gitea.set_aggregate_status.assert_called_once()
        call_kwargs = mock_gitea.set_aggregate_status.call_args[1]
        assert call_kwargs["sha"] == "new123"
        assert call_kwargs["node"] == "testnode"
