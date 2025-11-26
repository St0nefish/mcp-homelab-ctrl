"""Tests for configuration models."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from deployer.config import DatasetConfig, NodeConfig, ProjectConfig


class TestNodeConfig:
    """Tests for NodeConfig."""

    def test_valid_node_config(self) -> None:
        """Test loading valid node config."""
        config = NodeConfig(host="198.18.2.10", user="stonefish")

        assert config.host == "198.18.2.10"
        assert config.user == "stonefish"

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
        finally:
            temp_path.unlink()

    def test_node_config_strict_mode(self) -> None:
        """Test that strict mode prevents type coercion."""
        # This should work (correct types)
        NodeConfig(host="localhost", user="root")

        # This should fail in strict mode (int instead of str)
        with pytest.raises(ValidationError):
            NodeConfig(host=12345, user="root")  # type: ignore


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


class TestProjectConfig:
    """Tests for ProjectConfig."""

    def test_valid_project_config(self) -> None:
        """Test creating valid project config."""
        config = ProjectConfig(
            enabled=True,
            path="/store/docker/config/test",
            owner="stonefish",
            group="stonefish",
            priority=1,
            services=["web", "db"],
            datasets=[],
        )

        assert config.enabled is True
        assert config.path == "/store/docker/config/test"
        assert config.priority == 1
        assert config.services == ["web", "db"]

    def test_project_config_defaults(self) -> None:
        """Test project config defaults."""
        config = ProjectConfig(
            path="/opt/app", owner="appuser", group="appuser"
        )

        assert config.enabled is True
        assert config.pull is True
        assert config.priority == 1
        assert config.services == []
        assert config.datasets == []

    def test_project_config_pull_false(self) -> None:
        """Test project config with pull disabled."""
        config = ProjectConfig(
            path="/opt/app", owner="appuser", group="appuser", pull=False
        )

        assert config.enabled is True
        assert config.pull is False

    def test_priority_validation(self) -> None:
        """Test priority must be non-negative."""
        # Valid priorities
        ProjectConfig(
            path="/opt/app", owner="user", group="user", priority=0
        )
        ProjectConfig(
            path="/opt/app", owner="user", group="user", priority=100
        )

        # Invalid priority
        with pytest.raises(ValidationError, match="non-negative"):
            ProjectConfig(
                path="/opt/app", owner="user", group="user", priority=-1
            )

    def test_project_config_immutable(self) -> None:
        """Test that configs are frozen (immutable)."""
        config = ProjectConfig(
            path="/opt/app", owner="user", group="user"
        )

        # Should not be able to modify
        with pytest.raises(ValidationError):
            config.priority = 5
