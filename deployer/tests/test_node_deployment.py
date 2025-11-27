"""Tests for node-level deployment orchestration."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch, call

import pytest

from deployer.node_deployment import NodeDeployer, ProjectInfo
from deployer.config import NodeName, ProjectName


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

    def test_init_with_node_only(self) -> None:
        """Test initialization with just node name."""
        deployer = NodeDeployer(node=NodeName("testnode"))

        assert deployer._node == "testnode"
        assert deployer._root == Path.cwd()

    def test_init_with_root_dir(self) -> None:
        """Test initialization with custom root directory."""
        deployer = NodeDeployer(
            node=NodeName("testnode"),
            root_dir=Path("/custom/root"),
        )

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
            '{"priority": 10, "enabled": true, "path": "/opt/webapp", "owner": "app", "group": "app"}'
        )

        # Project 2: valid but disabled
        proj2_dir = node_dir / "database"
        proj2_dir.mkdir(parents=True)
        (proj2_dir / "docker-compose.yml").write_text("version: '3'")
        (proj2_dir / "deploy.json").write_text(
            '{"priority": 5, "enabled": false, "path": "/opt/db", "owner": "db", "group": "db"}'
        )

        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)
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

        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)
        projects = deployer._discover_projects()

        assert len(projects) == 0

    def test_discover_projects_skips_invalid_deploy_json(self, tmp_path: Path) -> None:
        """Test that projects with invalid deploy.json are skipped."""
        node_dir = tmp_path / "nodes" / "testnode"

        proj_dir = node_dir / "broken"
        proj_dir.mkdir(parents=True)
        (proj_dir / "docker-compose.yml").write_text("version: '3'")
        (proj_dir / "deploy.json").write_text("not valid json {{{")

        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)
        projects = deployer._discover_projects()

        assert len(projects) == 0

    def test_discover_projects_empty_node(self, tmp_path: Path) -> None:
        """Test discovery on node with no projects."""
        node_dir = tmp_path / "nodes" / "emptynode"
        node_dir.mkdir(parents=True)

        deployer = NodeDeployer(node=NodeName("emptynode"), root_dir=tmp_path)
        projects = deployer._discover_projects()

        assert len(projects) == 0


class TestGroupByPriority:
    """Tests for _group_by_priority method."""

    def test_group_by_priority_basic(self) -> None:
        """Test grouping projects by priority."""
        deployer = NodeDeployer(node=NodeName("testnode"))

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
        deployer = NodeDeployer(node=NodeName("testnode"))

        grouped = deployer._group_by_priority([])

        assert grouped == {}


class TestDeployAll:
    """Tests for deploy_all method."""

    def test_deploy_all_no_projects(self, tmp_path: Path) -> None:
        """Test deploy_all with no projects logs warning."""
        node_dir = tmp_path / "nodes" / "emptynode"
        node_dir.mkdir(parents=True)

        deployer = NodeDeployer(node=NodeName("emptynode"), root_dir=tmp_path)

        # Should not raise, just warn
        deployer.deploy_all()

    def test_deploy_all_skips_disabled(self, tmp_path: Path) -> None:
        """Test that disabled projects are skipped."""
        node_dir = tmp_path / "nodes" / "testnode"

        proj_dir = node_dir / "disabled_app"
        proj_dir.mkdir(parents=True)
        (proj_dir / "docker-compose.yml").write_text("version: '3'")
        (proj_dir / "deploy.json").write_text('{"priority": 10, "enabled": false}')

        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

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
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

        deploy_order: list[str] = []

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("low_priority"), priority=100, enabled=True),
                ProjectInfo(name=ProjectName("high_priority"), priority=10, enabled=True),
                ProjectInfo(name=ProjectName("medium_priority"), priority=50, enabled=True),
            ]

            def track_deploy(
                node: str, project: str, root: Path, dry_run: bool = False
            ) -> MagicMock:
                mock = MagicMock()
                def deploy_side_effect(
                    aggregate_summary: bool = False, pull_override: bool | None = None
                ) -> dict[str, str]:
                    deploy_order.append(project)
                    return {}
                mock.deploy.side_effect = deploy_side_effect
                return mock

            with patch("deployer.node_deployment.Deployer", side_effect=track_deploy):
                deployer.deploy_all()

        # Should be: high (10), medium (50), low (100)
        assert deploy_order == ["high_priority", "medium_priority", "low_priority"]

    def test_deploy_all_stops_on_failure(self, tmp_path: Path) -> None:
        """Test that deploy_all stops when a project fails (log_error raises SystemExit)."""
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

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
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            with patch("deployer.node_deployment.Deployer") as mock_deployer_class:
                mock_instance = MagicMock()
                mock_instance.deploy.return_value = {}
                mock_deployer_class.return_value = mock_instance
                deployer.deploy_all()

                mock_deployer_class.assert_called_once_with(
                    NodeName("testnode"),
                    ProjectName("myapp"),
                    tmp_path,
                    dry_run=False,
                )


class TestDeploymentSummary:
    """Tests for aggregated deployment summary."""

    def test_deploy_all_aggregates_container_actions(self, tmp_path: Path) -> None:
        """Test that container actions from all projects are aggregated."""
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("project1"), priority=10, enabled=True),
                ProjectInfo(name=ProjectName("project2"), priority=20, enabled=True),
            ]

            def create_mock_deployer(
                node: str, project: str, root: Path, dry_run: bool = False
            ) -> MagicMock:
                mock = MagicMock()
                if project == "project1":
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
        """Test that deploy is called with aggregate_summary=True and pull_override=None."""
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            mock_deployer_instance = MagicMock()
            mock_deployer_instance.deploy.return_value = {}

            with patch("deployer.node_deployment.Deployer", return_value=mock_deployer_instance):
                deployer.deploy_all()

                mock_deployer_instance.deploy.assert_called_once_with(
                    aggregate_summary=True, pull_override=None
                )

    def test_deploy_all_respects_no_pull_override(
        self, tmp_path: Path
    ) -> None:
        """Test that deploy is called with pull_override=False when specified."""
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

        with patch.object(deployer, '_discover_projects') as mock_discover:
            mock_discover.return_value = [
                ProjectInfo(name=ProjectName("myapp"), priority=10, enabled=True),
            ]

            mock_deployer_instance = MagicMock()
            mock_deployer_instance.deploy.return_value = {}

            with patch("deployer.node_deployment.Deployer", return_value=mock_deployer_instance):
                deployer.deploy_all(pull_override=False)

                mock_deployer_instance.deploy.assert_called_once_with(
                    aggregate_summary=True, pull_override=False
                )

    def test_print_deployment_summary_groups_by_action(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that _print_deployment_summary groups containers by action type."""
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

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
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

        deployer._print_deployment_summary({})

        captured = capsys.readouterr()
        assert "No containers deployed" in captured.out

    def test_print_deployment_summary_unknown_action(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that unknown actions are treated as started."""
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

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
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

        # Should not raise or attempt SSH connection
        deployer._show_container_status([])

    def test_show_container_status_missing_node_config(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that missing node config returns early."""
        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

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

        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

        with patch("deployer.node_deployment.SSHClient") as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh.run_remote.return_value = "NAMES\tIMAGE\tSTATUS\ncontainer1\timage:latest\tUp 1 hour"
            mock_ssh_class.return_value = mock_ssh

            deployer._show_container_status(["container1", "container2"])

            # Verify SSH client was created with correct params
            mock_ssh_class.assert_called_once_with("test.example.com", "deploy", 22)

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

        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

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

        deployer = NodeDeployer(node=NodeName("testnode"), root_dir=tmp_path)

        with patch("deployer.node_deployment.SSHClient") as mock_ssh_class:
            mock_ssh = MagicMock()
            mock_ssh.run_remote.side_effect = Exception("SSH error")
            mock_ssh_class.return_value = mock_ssh

            # Should raise but still close SSH
            with pytest.raises(Exception, match="SSH error"):
                deployer._show_container_status(["container1"])

            mock_ssh.close.assert_called_once()
