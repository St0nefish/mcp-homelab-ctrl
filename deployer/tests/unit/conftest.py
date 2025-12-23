"""Shared fixtures for unit tests."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Callable
from unittest.mock import MagicMock

import pytest

from deployer.docker import ImageDigest

if TYPE_CHECKING:
    from deployer.config import NodeConfig, ProjectConfig
    from deployer.run_config import RunConfig


@pytest.fixture
def mock_ssh_client() -> MagicMock:
    """Create a mock SSH client with common method stubs."""
    client = MagicMock()
    client.target = "testuser@testhost"
    client._host = "testhost"
    client._user = "testuser"
    client._port = 22
    client.run_remote.return_value = ""
    client.rsync.return_value = None
    client.prepare_directory.return_value = None
    return client


@pytest.fixture
def mock_docker_client() -> MagicMock:
    """Create a mock Docker Compose client with common method stubs."""
    client = MagicMock()
    client.validate.return_value = None
    client.get_container_states.return_value = []
    client.get_image_digests.return_value = []
    client.up.return_value = MagicMock(container_actions={}, images_pulled=[])
    client.down.return_value = None
    return client


@pytest.fixture
def mock_run_config(tmp_path: Path) -> MagicMock:
    """Create a mock RunConfig with common properties."""
    config = MagicMock()
    config.node = "test-node"
    config.project = "test-project"
    config.dry_run = False
    config.pull_override = None
    config.ssh_identity_file = None
    config.ssh_strict_host_checking = True
    config.ssh_host = None
    config.ssh_port = None
    config.current_sha = None
    config.previous_sha = None
    config.root_dir = tmp_path
    config.gitea = None
    config.state_tracking_enabled = False
    return config


@pytest.fixture
def project_config_builder() -> Callable[..., ProjectConfig]:
    """Factory fixture for building ProjectConfig instances.

    Usage:
        config = project_config_builder(path="/opt/app", owner="deploy")
        config = project_config_builder(with_zfs=True)
    """
    from .builders import ProjectConfigBuilder

    def _builder(**kwargs: object) -> ProjectConfig:
        builder = ProjectConfigBuilder()
        if kwargs.get("with_zfs"):
            builder = builder.with_zfs()
        if kwargs.get("with_btrfs"):
            builder = builder.with_btrfs()
        if kwargs.get("with_docker_healthcheck"):
            builder = builder.with_docker_healthcheck()
        if "path" in kwargs:
            builder._path = str(kwargs["path"])
        if "owner" in kwargs:
            builder._owner = str(kwargs["owner"])
        if "group" in kwargs:
            builder._group = str(kwargs["group"])
        return builder.build()

    return _builder


@pytest.fixture
def node_config_builder() -> Callable[..., NodeConfig]:
    """Factory fixture for building NodeConfig instances.

    Usage:
        config = node_config_builder(host="192.168.1.100")
        config = node_config_builder(host="myhost", port=2222)
    """
    from .builders import NodeConfigBuilder

    def _builder(**kwargs: object) -> NodeConfig:
        builder = NodeConfigBuilder()
        if "host" in kwargs:
            builder = builder.with_host(str(kwargs["host"]))
        if "user" in kwargs:
            builder = builder.with_user(str(kwargs["user"]))
        if "port" in kwargs:
            port_val = kwargs["port"]
            builder = builder.with_port(int(port_val) if isinstance(port_val, (int, str)) else 22)
        if "enabled" in kwargs:
            builder = builder.with_enabled(bool(kwargs["enabled"]))
        return builder.build()

    return _builder


@pytest.fixture
def sample_container_states() -> list[dict[str, str]]:
    """Sample container state data for testing Docker client parsing."""
    return [
        {
            "Name": "testapp-web-1",
            "Service": "web",
            "Image": "nginx:latest",
            "CreatedAt": "2024-01-15T10:00:00Z",
            "State": "running",
        },
        {
            "Name": "testapp-api-1",
            "Service": "api",
            "Image": "python:3.11",
            "CreatedAt": "2024-01-15T10:00:00Z",
            "State": "running",
        },
    ]


@pytest.fixture
def sample_image_digests() -> list[ImageDigest]:
    """Sample image digest data for testing rollback functionality."""
    return [
        ImageDigest(
            service="web",
            image_ref="nginx:latest",
            digest="sha256:abc123def456",
        ),
        ImageDigest(
            service="api",
            image_ref="python:3.11",
            digest="sha256:789xyz000111",
        ),
    ]
