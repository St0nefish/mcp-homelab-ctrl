"""Tests for configuration models."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from deployer.config import (
    BtrfsConfig,
    CommandHealthcheck,
    CommandSSHHealthcheck,
    ContainerHealthcheck,
    DatasetConfig,
    DirectoriesConfig,
    DirectoryConfig,
    DockerHealthcheck,
    GlobalConfig,
    NodeConfig,
    ProjectConfig,
    SnapshotConfig,
    SnapshotRetentionConfig,
    SubvolumeConfig,
    ZFSConfig,
)


class TestNodeConfig:
    """Tests for NodeConfig."""

    def test_valid_node_config(self) -> None:
        """Test loading valid node config."""
        config = NodeConfig(host="198.18.2.10", user="stonefish")

        assert config.host == "198.18.2.10"
        assert config.user == "stonefish"

    def test_node_config_enabled_default(self) -> None:
        """Test that enabled defaults to True."""
        config = NodeConfig(host="198.18.2.10", user="stonefish")

        assert config.enabled is True

    def test_node_config_enabled_false(self) -> None:
        """Test setting enabled to False."""
        config = NodeConfig(host="198.18.2.10", user="stonefish", enabled=False)

        assert config.enabled is False

    def test_node_config_from_file(self) -> None:
        """Test loading node config from JSON file."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            json.dump({"host": "198.18.2.20", "user": "admin"}, f)
            temp_path = Path(f.name)

        try:
            config = NodeConfig.from_file(temp_path)
            assert config.host == "198.18.2.20"
            assert config.user == "admin"
            assert config.enabled is True  # Default
        finally:
            temp_path.unlink()

    def test_node_config_from_file_disabled(self) -> None:
        """Test loading disabled node config from JSON file."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            json.dump({"host": "198.18.2.20", "user": "admin", "enabled": False}, f)
            temp_path = Path(f.name)

        try:
            config = NodeConfig.from_file(temp_path)
            assert config.host == "198.18.2.20"
            assert config.user == "admin"
            assert config.enabled is False
        finally:
            temp_path.unlink()

    def test_node_config_strict_mode(self) -> None:
        """Test that strict mode prevents type coercion."""
        # This should work (correct types)
        NodeConfig(host="localhost", user="root")

        # This should fail in strict mode (int instead of str)
        with pytest.raises(ValidationError):
            NodeConfig(host=12345, user="root")  # type: ignore

    def test_node_config_with_snapshots(self) -> None:
        """Test NodeConfig with snapshot settings."""
        config = NodeConfig(
            host="localhost",
            user="root",
            snapshots={"keep": 10, "prefix": "backup"},
        )

        assert config.snapshots is not None
        assert config.snapshots.keep == 10
        assert config.snapshots.prefix == "backup"

    def test_node_config_snapshots_defaults_to_none(self) -> None:
        """Test that snapshots defaults to None."""
        config = NodeConfig(host="localhost", user="root")
        assert config.snapshots is None


class TestGlobalConfig:
    """Tests for GlobalConfig."""

    def test_global_config_with_snapshots(self) -> None:
        """Test GlobalConfig with snapshot settings."""
        config = GlobalConfig(snapshots={"keep": 20, "prefix": "global-snap"})

        assert config.snapshots is not None
        assert config.snapshots.keep == 20
        assert config.snapshots.prefix == "global-snap"

    def test_global_config_snapshots_defaults_to_none(self) -> None:
        """Test that snapshots defaults to None."""
        config = GlobalConfig()
        assert config.snapshots is None

    def test_global_config_from_file(self) -> None:
        """Test loading global config from JSON file."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            json.dump({"snapshots": {"keep": 15}}, f)
            temp_path = Path(f.name)

        try:
            config = GlobalConfig.from_file(temp_path)
            assert config.snapshots is not None
            assert config.snapshots.keep == 15
            assert config.snapshots.prefix == "deploy"  # default
        finally:
            temp_path.unlink()

    def test_global_config_empty_file(self) -> None:
        """Test loading empty global config."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            json.dump({}, f)
            temp_path = Path(f.name)

        try:
            config = GlobalConfig.from_file(temp_path)
            assert config.snapshots is None
        finally:
            temp_path.unlink()


class TestDatasetConfig:
    """Tests for DatasetConfig."""

    def test_valid_dataset_config(self) -> None:
        """Test creating valid dataset config."""
        config = DatasetConfig(
            name="fast/media",
            mountpoint="/fast/media",
            owner="stonefish",
            group="stonefish",
            properties={"compression": "lz4", "quota": "1T"},
        )

        assert config.name == "fast/media"
        assert config.mountpoint == "/fast/media"
        assert config.owner == "stonefish"
        assert config.group == "stonefish"
        assert config.properties["compression"] == "lz4"
        assert config.properties["quota"] == "1T"

    def test_dataset_defaults(self) -> None:
        """Test dataset config defaults."""
        config = DatasetConfig(name="tank/data", mountpoint="/tank/data")

        assert config.owner == "root"
        assert config.group == "root"
        assert config.properties == {}


class TestSubvolumeConfig:
    """Tests for SubvolumeConfig."""

    def test_valid_subvolume_config(self) -> None:
        """Test creating valid subvolume config."""
        config = SubvolumeConfig(
            path="/data/myapp",
            owner="app",
            group="app",
        )

        assert config.path == "/data/myapp"
        assert config.owner == "app"
        assert config.group == "app"

    def test_subvolume_defaults(self) -> None:
        """Test subvolume config defaults."""
        config = SubvolumeConfig(path="/data/test")

        assert config.owner == "root"
        assert config.group == "root"


class TestZFSConfig:
    """Tests for ZFSConfig."""

    def test_zfs_config_defaults(self) -> None:
        """Test ZFSConfig defaults."""
        config = ZFSConfig()

        assert config.datasets == []
        assert config.snapshots.keep == 5
        assert config.snapshots.prefix == "deploy"

    def test_zfs_config_with_datasets(self) -> None:
        """Test ZFSConfig with datasets."""
        config = ZFSConfig(
            datasets=[
                DatasetConfig(name="tank/data", mountpoint="/tank/data"),
                DatasetConfig(name="tank/config", mountpoint="/tank/config"),
            ],
            snapshots=SnapshotConfig(keep=10),
        )

        assert len(config.datasets) == 2
        assert config.snapshots.keep == 10


class TestBtrfsConfig:
    """Tests for BtrfsConfig."""

    def test_btrfs_config_defaults(self) -> None:
        """Test BtrfsConfig defaults."""
        config = BtrfsConfig()

        assert config.subvolumes == []
        assert config.snapshots.keep == 5
        assert config.snapshots.prefix == "deploy"

    def test_btrfs_config_with_subvolumes(self) -> None:
        """Test BtrfsConfig with subvolumes."""
        config = BtrfsConfig(
            subvolumes=[
                SubvolumeConfig(path="/data/app1"),
                SubvolumeConfig(path="/data/app2", owner="app", group="app"),
            ],
            snapshots=SnapshotConfig(keep=3, prefix="rollback"),
        )

        assert len(config.subvolumes) == 2
        assert config.subvolumes[1].owner == "app"
        assert config.snapshots.keep == 3
        assert config.snapshots.prefix == "rollback"


def _make_directories(owner: str = "user", group: str = "user") -> DirectoriesConfig:
    """Helper to create a DirectoriesConfig for testing."""
    return DirectoriesConfig(
        paths=[DirectoryConfig(path="/opt/app", owner=owner, group=group)]
    )


class TestProjectConfig:
    """Tests for ProjectConfig."""

    def test_valid_project_config(self) -> None:
        """Test creating valid project config."""
        config = ProjectConfig(
            enabled=True,
            path="/store/docker/config/test",
            directories=DirectoriesConfig(
                paths=[DirectoryConfig(
                    path="/store/docker/config/test",
                    owner="stonefish",
                    group="stonefish",
                )]
            ),
            priority=1,
            services=["web", "db"],
        )

        assert config.enabled is True
        assert config.path == "/store/docker/config/test"
        assert config.priority == 1
        assert config.services == ["web", "db"]

    def test_project_config_defaults(self) -> None:
        """Test project config defaults."""
        config = ProjectConfig(
            path="/opt/app",
            directories=_make_directories("appuser", "appuser"),
        )

        assert config.enabled is True
        assert config.sync_only is False
        assert config.pull is True
        assert config.priority == 1
        assert config.services == []
        assert config.zfs is None
        assert config.btrfs is None

    def test_project_config_sync_only(self) -> None:
        """Test project config with sync_only enabled."""
        config = ProjectConfig(
            path="/opt/app",
            directories=_make_directories("appuser", "appuser"),
            sync_only=True,
        )

        assert config.enabled is True
        assert config.sync_only is True

    def test_project_config_pull_false(self) -> None:
        """Test project config with pull disabled."""
        config = ProjectConfig(
            path="/opt/app",
            directories=_make_directories("appuser", "appuser"),
            pull=False,
        )

        assert config.enabled is True
        assert config.pull is False

    def test_priority_validation(self) -> None:
        """Test priority must be non-negative."""
        # Valid priorities
        ProjectConfig(
            path="/opt/app", directories=_make_directories(), priority=0
        )
        ProjectConfig(
            path="/opt/app", directories=_make_directories(), priority=100
        )

        # Invalid priority
        with pytest.raises(ValidationError, match="non-negative"):
            ProjectConfig(
                path="/opt/app", directories=_make_directories(), priority=-1
            )

    def test_project_config_immutable(self) -> None:
        """Test that configs are frozen (immutable)."""
        config = ProjectConfig(
            path="/opt/app", directories=_make_directories()
        )

        # Should not be able to modify
        with pytest.raises(ValidationError):
            config.priority = 5

    def test_project_config_with_healthcheck(self) -> None:
        """Test project config with healthcheck configured."""
        config = ProjectConfig(
            path="/opt/app",
            directories=_make_directories(),
            healthcheck=DockerHealthcheck(),
        )

        assert config.healthcheck is not None
        assert isinstance(config.healthcheck, DockerHealthcheck)

    def test_project_config_healthcheck_default_none(self) -> None:
        """Test project config defaults to no healthcheck."""
        config = ProjectConfig(
            path="/opt/app", directories=_make_directories()
        )

        assert config.healthcheck is None

    def test_project_config_with_zfs(self) -> None:
        """Test project config with ZFS configuration."""
        config = ProjectConfig(
            path="/opt/app",
            zfs=ZFSConfig(
                datasets=[
                    DatasetConfig(name="tank/data", mountpoint="/tank/data")
                ],
                snapshots=SnapshotConfig(keep=3, prefix="deploy"),
            ),
        )

        assert config.zfs is not None
        assert len(config.zfs.datasets) == 1
        assert config.zfs.datasets[0].name == "tank/data"
        assert config.zfs.snapshots.keep == 3

    def test_project_config_with_btrfs(self) -> None:
        """Test project config with Btrfs configuration."""
        config = ProjectConfig(
            path="/opt/app",
            btrfs=BtrfsConfig(
                subvolumes=[
                    SubvolumeConfig(path="/data/myapp", owner="app", group="app")
                ],
            ),
        )

        assert config.btrfs is not None
        assert len(config.btrfs.subvolumes) == 1
        assert config.btrfs.subvolumes[0].path == "/data/myapp"
        assert config.btrfs.snapshots.keep == 5  # default

    def test_get_default_ownership_from_zfs(self) -> None:
        """Test get_default_ownership returns ZFS dataset ownership."""
        config = ProjectConfig(
            path="/opt/app",
            zfs=ZFSConfig(
                datasets=[
                    DatasetConfig(
                        name="tank/data",
                        mountpoint="/tank/data",
                        owner="zfsuser",
                        group="zfsgroup",
                    )
                ],
            ),
        )

        owner, group = config.get_default_ownership()
        assert owner == "zfsuser"
        assert group == "zfsgroup"

    def test_get_default_ownership_from_btrfs(self) -> None:
        """Test get_default_ownership returns Btrfs subvolume ownership."""
        config = ProjectConfig(
            path="/opt/app",
            btrfs=BtrfsConfig(
                subvolumes=[
                    SubvolumeConfig(
                        path="/data/myapp",
                        owner="btrfsuser",
                        group="btrfsgroup",
                    )
                ],
            ),
        )

        owner, group = config.get_default_ownership()
        assert owner == "btrfsuser"
        assert group == "btrfsgroup"

    def test_get_default_ownership_from_directories(self) -> None:
        """Test get_default_ownership returns directory ownership."""
        config = ProjectConfig(
            path="/opt/app",
            directories=DirectoriesConfig(
                paths=[
                    DirectoryConfig(
                        path="/opt/app",
                        owner="diruser",
                        group="dirgroup",
                    )
                ]
            ),
        )

        owner, group = config.get_default_ownership()
        assert owner == "diruser"
        assert group == "dirgroup"

    def test_get_default_ownership_zfs_priority_over_directories(self) -> None:
        """Test ZFS takes priority over directories for ownership."""
        config = ProjectConfig(
            path="/opt/app",
            zfs=ZFSConfig(
                datasets=[
                    DatasetConfig(
                        name="tank/data",
                        mountpoint="/tank/data",
                        owner="zfsuser",
                        group="zfsgroup",
                    )
                ],
            ),
            directories=DirectoriesConfig(
                paths=[
                    DirectoryConfig(path="/opt/app", owner="diruser", group="dirgroup")
                ]
            ),
        )

        owner, group = config.get_default_ownership()
        assert owner == "zfsuser"
        assert group == "zfsgroup"

    def test_get_default_ownership_no_storage_raises(self) -> None:
        """Test get_default_ownership raises when no storage is configured."""
        config = ProjectConfig(path="/opt/app")

        with pytest.raises(ValueError, match="No storage configuration found"):
            config.get_default_ownership()


class TestHealthcheckConfigs:
    """Tests for healthcheck configuration types."""

    def test_docker_healthcheck_defaults(self) -> None:
        """Test DockerHealthcheck with defaults."""
        config = DockerHealthcheck()

        assert config.type == "docker"
        assert config.timeout == 60
        assert config.interval == 2

    def test_docker_healthcheck_custom_values(self) -> None:
        """Test DockerHealthcheck with custom values."""
        config = DockerHealthcheck(timeout=120, interval=5)

        assert config.timeout == 120
        assert config.interval == 5

    def test_container_healthcheck_required_fields(self) -> None:
        """Test ContainerHealthcheck requires image and command."""
        config = ContainerHealthcheck(
            image="busybox",
            command="wget -q -O- http://api:8080/health",
        )

        assert config.type == "container"
        assert config.image == "busybox"
        assert config.command == "wget -q -O- http://api:8080/health"
        assert config.network is None
        assert config.timeout == 30

    def test_container_healthcheck_with_network(self) -> None:
        """Test ContainerHealthcheck with network."""
        config = ContainerHealthcheck(
            image="curlimages/curl",
            command="curl -sf http://api:8080/health",
            network="myapp_internal",
        )

        assert config.network == "myapp_internal"

    def test_container_healthcheck_missing_required(self) -> None:
        """Test ContainerHealthcheck fails without required fields."""
        with pytest.raises(ValidationError):
            ContainerHealthcheck(image="busybox")  # type: ignore[call-arg]

    def test_command_healthcheck(self) -> None:
        """Test CommandHealthcheck."""
        config = CommandHealthcheck(
            command="curl -sf http://localhost:8080/health",
        )

        assert config.type == "command"
        assert config.command == "curl -sf http://localhost:8080/health"
        assert config.timeout == 30

    def test_command_ssh_healthcheck(self) -> None:
        """Test CommandSSHHealthcheck."""
        config = CommandSSHHealthcheck(
            command="curl -sf http://localhost:8080/health",
            timeout=60,
        )

        assert config.type == "command-ssh"
        assert config.command == "curl -sf http://localhost:8080/health"
        assert config.timeout == 60

    def test_healthcheck_discriminator(self) -> None:
        """Test that all healthcheck types work with ProjectConfig."""
        dirs = _make_directories()

        docker_config = ProjectConfig(
            path="/opt/app",
            directories=dirs,
            healthcheck=DockerHealthcheck(timeout=90),
        )
        assert isinstance(docker_config.healthcheck, DockerHealthcheck)
        assert docker_config.healthcheck.timeout == 90

        container_config = ProjectConfig(
            path="/opt/app",
            directories=dirs,
            healthcheck=ContainerHealthcheck(image="busybox", command="echo ok"),
        )
        assert isinstance(container_config.healthcheck, ContainerHealthcheck)

        command_config = ProjectConfig(
            path="/opt/app",
            directories=dirs,
            healthcheck=CommandHealthcheck(command="echo ok"),
        )
        assert isinstance(command_config.healthcheck, CommandHealthcheck)

        ssh_config = ProjectConfig(
            path="/opt/app",
            directories=dirs,
            healthcheck=CommandSSHHealthcheck(command="echo ok"),
        )
        assert isinstance(ssh_config.healthcheck, CommandSSHHealthcheck)


class TestSnapshotConfig:
    """Tests for SnapshotConfig."""

    def test_snapshot_config_defaults(self) -> None:
        """Test SnapshotConfig defaults."""
        config = SnapshotConfig()

        assert config.keep == 5
        assert config.prefix == "deploy"

    def test_snapshot_config_custom_values(self) -> None:
        """Test SnapshotConfig with custom values."""
        config = SnapshotConfig(keep=10, prefix="rollback")

        assert config.keep == 10
        assert config.prefix == "rollback"

    def test_snapshot_config_keep_validation(self) -> None:
        """Test keep must be at least 1."""
        with pytest.raises(ValidationError, match="at least 1"):
            SnapshotConfig(keep=0)

        with pytest.raises(ValidationError):
            SnapshotConfig(keep=-1)
