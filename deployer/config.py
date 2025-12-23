"""Configuration models using Pydantic for validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Literal, NewType, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Domain types for type safety
NodeName = NewType("NodeName", str)
ProjectName = NewType("ProjectName", str)

# ZFS properties are always strings (quota="1T", compression="lz4")
ZFSProperties = dict[str, str]


class SnapshotRetentionConfig(BaseModel):
    """Snapshot retention defaults (used at global and node level)."""

    model_config = ConfigDict(strict=True, frozen=True)

    keep: int = Field(default=5, description="Number of deploy snapshots to retain")
    prefix: str = Field(default="deploy", description="Snapshot name prefix")

    @field_validator("keep")
    @classmethod
    def validate_keep(cls, v: int) -> int:
        """Ensure keep is positive."""
        if v < 1:
            raise ValueError("keep must be at least 1")
        return v


class GlobalConfig(BaseModel):
    """Global deployment configuration from deploy.json at repo root."""

    model_config = ConfigDict(strict=True, frozen=True)

    snapshots: SnapshotRetentionConfig | None = Field(
        default=None, description="Default snapshot retention for all nodes/projects"
    )

    @classmethod
    def from_file(cls, path: Path) -> GlobalConfig:
        """Load global config from JSON file."""
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            return cls(**data)


class NodeConfig(BaseModel):
    """Node deployment configuration from nodes/{node}/deploy.json."""

    model_config = ConfigDict(strict=True, frozen=True)

    enabled: bool = Field(default=True, description="Whether node should be deployed to")
    host: str = Field(..., description="Target host IP or hostname")
    user: str = Field(..., description="SSH user for deployment")
    port: int = Field(default=22, description="SSH port (default: 22)")
    snapshots: SnapshotRetentionConfig | None = Field(
        default=None, description="Default snapshot retention for projects on this node"
    )

    @classmethod
    def from_file(cls, path: Path) -> NodeConfig:
        """Load node config from JSON file."""
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            return cls(**data)


class DatasetConfig(BaseModel):
    """ZFS dataset configuration."""

    model_config = ConfigDict(strict=True, frozen=True)

    name: str = Field(..., description="ZFS dataset name (e.g., 'fast/media')")
    mountpoint: str = Field(..., description="Mount path (e.g., '/fast/media')")
    owner: str = Field(default="root", description="Directory owner")
    group: str = Field(default="root", description="Directory group")
    properties: ZFSProperties = Field(
        default_factory=dict,
        description="ZFS properties (compression, quota, etc.)",
    )


class SubvolumeConfig(BaseModel):
    """Btrfs subvolume configuration."""

    model_config = ConfigDict(strict=True, frozen=True)

    path: str = Field(..., description="Subvolume path (e.g., '/data/myapp')")
    owner: str = Field(default="root", description="Directory owner")
    group: str = Field(default="root", description="Directory group")


class DirectoryConfig(BaseModel):
    """Plain directory configuration (for projects without ZFS/Btrfs)."""

    model_config = ConfigDict(strict=True, frozen=True)

    path: str = Field(..., description="Directory path (e.g., '/opt/myapp')")
    owner: str = Field(default="root", description="Directory owner")
    group: str = Field(default="root", description="Directory group")
    mode: str = Field(default="755", description="Directory permissions (octal)")


class FilePermissionConfig(BaseModel):
    """Per-file permission override configuration."""

    model_config = ConfigDict(strict=True, frozen=True)

    path: str = Field(..., description="Relative path within project (e.g., 'docker-compose.yml')")
    owner: str | None = Field(default=None, description="File owner (None = use default)")
    group: str | None = Field(default=None, description="File group (None = use default)")
    mode: str | None = Field(default=None, description="File permissions (None = use default)")


# Healthcheck configuration types
class DockerHealthcheck(BaseModel):
    """Use container's built-in HEALTHCHECK."""

    model_config = ConfigDict(strict=True, frozen=True)

    type: Literal["docker"] = "docker"
    timeout: int = Field(default=60, description="Max seconds to wait for healthy")
    interval: int = Field(default=2, description="Seconds between health checks")


class ContainerHealthcheck(BaseModel):
    """Spin up a sidecar container to run healthcheck command."""

    model_config = ConfigDict(strict=True, frozen=True)

    type: Literal["container"] = "container"
    image: str = Field(..., description="Container image (e.g., 'busybox', 'curlimages/curl')")
    command: str = Field(..., description="Command to run (e.g., 'wget -q -O- http://api:8080/health')")
    network: str | None = Field(default=None, description="Docker network to attach to")
    timeout: int = Field(default=30, description="Max seconds for command to complete")
    retries: int = Field(default=1, description="Number of attempts before failing")
    interval: int = Field(default=2, description="Seconds between retry attempts")
    start_period: int = Field(default=0, description="Seconds to wait before first check")


class CommandHealthcheck(BaseModel):
    """Run a local command (from CI) for healthcheck."""

    model_config = ConfigDict(strict=True, frozen=True)

    type: Literal["command"] = "command"
    command: str = Field(..., description="Command to run locally")
    timeout: int = Field(default=30, description="Max seconds for command to complete")
    retries: int = Field(default=1, description="Number of attempts before failing")
    interval: int = Field(default=2, description="Seconds between retry attempts")
    start_period: int = Field(default=0, description="Seconds to wait before first check")


class CommandSSHHealthcheck(BaseModel):
    """SSH to remote node and run healthcheck command."""

    model_config = ConfigDict(strict=True, frozen=True)

    type: Literal["command-ssh"] = "command-ssh"
    command: str = Field(..., description="Command to run on remote node")
    timeout: int = Field(default=30, description="Max seconds for command to complete")
    retries: int = Field(default=1, description="Number of attempts before failing")
    interval: int = Field(default=2, description="Seconds between retry attempts")
    start_period: int = Field(default=0, description="Seconds to wait before first check")


# Discriminated union for healthcheck types
HealthcheckConfig = Annotated[
    Union[DockerHealthcheck, ContainerHealthcheck, CommandHealthcheck, CommandSSHHealthcheck],
    Field(discriminator="type"),
]


# Alias for backward compatibility - SnapshotConfig is used in ZFSConfig/BtrfsConfig
SnapshotConfig = SnapshotRetentionConfig


class ZFSConfig(BaseModel):
    """ZFS configuration block for a project."""

    model_config = ConfigDict(strict=True, frozen=True)

    datasets: list[DatasetConfig] = Field(
        default_factory=list, description="ZFS datasets to prepare"
    )
    snapshots: SnapshotConfig = Field(
        default_factory=SnapshotConfig, description="Snapshot retention settings"
    )


class BtrfsConfig(BaseModel):
    """Btrfs configuration block for a project."""

    model_config = ConfigDict(strict=True, frozen=True)

    subvolumes: list[SubvolumeConfig] = Field(
        default_factory=list, description="Btrfs subvolumes to prepare"
    )
    snapshots: SnapshotConfig = Field(
        default_factory=SnapshotConfig, description="Snapshot retention settings"
    )


class DirectoriesConfig(BaseModel):
    """Plain directories configuration block for a project (no snapshots)."""

    model_config = ConfigDict(strict=True, frozen=True)

    paths: list[DirectoryConfig] = Field(
        default_factory=list, description="Directories to prepare with ownership"
    )


class ProjectConfig(BaseModel):
    """Project deployment configuration from nodes/{node}/{project}/deploy.json."""

    model_config = ConfigDict(strict=True, frozen=True)

    enabled: bool = Field(
        default=True, description="Whether project should be deployed"
    )
    sync_only: bool = Field(
        default=False,
        description="Sync files only, don't restart containers (for gitea, etc.)",
    )
    pull: bool = Field(
        default=True, description="Whether to pull latest images before deploying"
    )
    path: str = Field(..., description="Deployment path on target host")
    priority: int = Field(
        default=1,
        description="Deployment priority (lower = earlier, 0=infrastructure, 1=apps)",
    )
    services: list[str] = Field(
        default_factory=list, description="Specific services to deploy (empty = all)"
    )
    zfs: ZFSConfig | None = Field(
        default=None, description="ZFS dataset and snapshot configuration"
    )
    btrfs: BtrfsConfig | None = Field(
        default=None, description="Btrfs subvolume and snapshot configuration"
    )
    directories: DirectoriesConfig | None = Field(
        default=None, description="Plain directories configuration (no snapshots)"
    )
    files: list[FilePermissionConfig] = Field(
        default_factory=list,
        description="Per-file permission overrides (applied after rsync)",
    )
    healthcheck: HealthcheckConfig | None = Field(
        default=None, description="Healthcheck configuration (enables rollback)"
    )

    @field_validator("priority")
    @classmethod
    def validate_priority(cls, v: int) -> int:
        """Ensure priority is non-negative."""
        if v < 0:
            raise ValueError("Priority must be non-negative")
        return v

    def get_default_ownership(self) -> tuple[str, str]:
        """Get default ownership (owner, group) from storage configuration.

        Derives ownership from the first configured storage source:
        1. First ZFS dataset
        2. First Btrfs subvolume
        3. First directories path

        Returns:
            Tuple of (owner, group)

        Raises:
            ValueError: If no storage configuration is present
        """
        # Check ZFS datasets
        if self.zfs and self.zfs.datasets:
            first_dataset = self.zfs.datasets[0]
            return (first_dataset.owner, first_dataset.group)

        # Check Btrfs subvolumes
        if self.btrfs and self.btrfs.subvolumes:
            first_subvol = self.btrfs.subvolumes[0]
            return (first_subvol.owner, first_subvol.group)

        # Check plain directories
        if self.directories and self.directories.paths:
            first_dir = self.directories.paths[0]
            return (first_dir.owner, first_dir.group)

        raise ValueError(
            "No storage configuration found. "
            "Configure zfs.datasets, btrfs.subvolumes, or directories.paths "
            "to specify ownership."
        )

    @classmethod
    def from_file(cls, path: Path) -> ProjectConfig:
        """Load project config from JSON file."""
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            # Pydantic will validate the types at runtime
            return cls(**data)
