"""Test data builders for creating config objects with sensible defaults."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing_extensions import Self

from deployer.config import (
    BtrfsConfig,
    DatasetConfig,
    DirectoriesConfig,
    DirectoryConfig,
    DockerHealthcheck,
    NodeConfig,
    ProjectConfig,
    SubvolumeConfig,
    ZFSConfig,
)


class NodeConfigBuilder:
    """Fluent builder for NodeConfig with sensible defaults."""

    def __init__(self) -> None:
        self._host: str = "192.168.1.100"
        self._user: str = "deploy"
        self._port: int = 22
        self._enabled: bool = True

    def with_host(self, host: str) -> Self:
        """Set the host."""
        self._host = host
        return self

    def with_user(self, user: str) -> Self:
        """Set the SSH user."""
        self._user = user
        return self

    def with_port(self, port: int) -> Self:
        """Set the SSH port."""
        self._port = port
        return self

    def with_enabled(self, enabled: bool) -> Self:
        """Set whether the node is enabled."""
        self._enabled = enabled
        return self

    def build(self) -> NodeConfig:
        """Build the NodeConfig instance."""
        return NodeConfig(
            host=self._host,
            user=self._user,
            port=self._port,
            enabled=self._enabled,
        )


class ProjectConfigBuilder:
    """Fluent builder for ProjectConfig with sensible defaults."""

    def __init__(self) -> None:
        self._path: str = "/opt/testapp"
        self._owner: str = "deploy"
        self._group: str = "deploy"
        self._enabled: bool = True
        self._sync_only: bool = False
        self._pull: bool = True
        self._priority: int = 1
        self._services: list[str] = []
        self._zfs: ZFSConfig | None = None
        self._btrfs: BtrfsConfig | None = None
        self._directories: DirectoriesConfig | None = None
        self._healthcheck: DockerHealthcheck | None = None

    def with_path(self, path: str) -> Self:
        """Set the deployment path."""
        self._path = path
        return self

    def with_owner(self, owner: str) -> Self:
        """Set the owner."""
        self._owner = owner
        return self

    def with_group(self, group: str) -> Self:
        """Set the group."""
        self._group = group
        return self

    def with_enabled(self, enabled: bool) -> Self:
        """Set whether the project is enabled."""
        self._enabled = enabled
        return self

    def with_sync_only(self, sync_only: bool = True) -> Self:
        """Set sync-only mode."""
        self._sync_only = sync_only
        return self

    def with_pull(self, pull: bool) -> Self:
        """Set whether to pull images."""
        self._pull = pull
        return self

    def with_priority(self, priority: int) -> Self:
        """Set the deployment priority."""
        self._priority = priority
        return self

    def with_services(self, services: list[str]) -> Self:
        """Set specific services to deploy."""
        self._services = services
        return self

    def with_zfs(
        self,
        dataset_name: str | None = None,
        mountpoint: str | None = None,
    ) -> Self:
        """Add ZFS configuration with a dataset."""
        name = dataset_name or "testpool/testapp"
        mount = mountpoint or self._path
        self._zfs = ZFSConfig(
            datasets=[
                DatasetConfig(
                    name=name,
                    mountpoint=mount,
                    owner=self._owner,
                    group=self._group,
                )
            ]
        )
        return self

    def with_btrfs(
        self,
        subvolume_path: str | None = None,
    ) -> Self:
        """Add Btrfs configuration with a subvolume."""
        path = subvolume_path or self._path
        self._btrfs = BtrfsConfig(
            subvolumes=[
                SubvolumeConfig(
                    path=path,
                    owner=self._owner,
                    group=self._group,
                )
            ]
        )
        return self

    def with_directories(
        self,
        directory_path: str | None = None,
    ) -> Self:
        """Add plain directory configuration."""
        path = directory_path or self._path
        self._directories = DirectoriesConfig(
            paths=[
                DirectoryConfig(
                    path=path,
                    owner=self._owner,
                    group=self._group,
                )
            ]
        )
        return self

    def with_docker_healthcheck(
        self,
        timeout: int = 60,
        interval: int = 2,
    ) -> Self:
        """Add Docker healthcheck configuration."""
        self._healthcheck = DockerHealthcheck(
            timeout=timeout,
            interval=interval,
        )
        return self

    def build(self) -> ProjectConfig:
        """Build the ProjectConfig instance."""
        return ProjectConfig(
            path=self._path,
            enabled=self._enabled,
            sync_only=self._sync_only,
            pull=self._pull,
            priority=self._priority,
            services=self._services,
            zfs=self._zfs,
            btrfs=self._btrfs,
            directories=self._directories,
            healthcheck=self._healthcheck,
        )
