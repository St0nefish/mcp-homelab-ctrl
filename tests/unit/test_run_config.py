"""Tests for runtime configuration."""

from __future__ import annotations

import os
from unittest.mock import patch, MagicMock

import pytest

from deployer.config import NodeName
from deployer.run_config import RunConfig
from deployer.gitea import GiteaError


class TestRunConfigDefaults:
    """Tests for RunConfig default values."""

    def test_default_creates_basic_config(self) -> None:
        """Test that default() creates config with defaults."""
        config = RunConfig.default()

        assert config.dry_run is False
        assert config.pull_override is None
        assert config.current_sha is None
        assert config.previous_sha is None

    def test_default_values_in_constructor(self) -> None:
        """Test that constructor has sensible defaults."""
        config = RunConfig()

        assert config.dry_run is False
        assert config.pull_override is None
        assert config.current_sha is None
        assert config.previous_sha is None

    def test_constructor_accepts_values(self) -> None:
        """Test that constructor accepts custom values."""
        config = RunConfig(
            dry_run=True,
            pull_override=False,
            current_sha="abc123",
            previous_sha="def456",
        )

        assert config.dry_run is True
        assert config.pull_override is False
        assert config.current_sha == "abc123"
        assert config.previous_sha == "def456"


class TestRunConfigForCi:
    """Tests for RunConfig.for_ci() factory."""

    def test_for_ci_auto_detects_shas(self) -> None:
        """Test that for_ci() auto-detects git SHAs."""
        with patch("deployer.run_config.git") as mock_git:
            mock_git.get_current_sha.return_value = "current123"
            mock_git.get_parent_sha.return_value = "parent456"

            config = RunConfig.for_ci(node=NodeName("testnode"))

            assert config.current_sha == "current123"
            assert config.previous_sha == "parent456"
            mock_git.get_current_sha.assert_called_once()
            mock_git.get_parent_sha.assert_called_once_with("current123")

    def test_for_ci_passes_dry_run(self) -> None:
        """Test that for_ci() passes dry_run parameter."""
        with patch("deployer.run_config.git") as mock_git:
            mock_git.get_current_sha.return_value = "abc"
            mock_git.get_parent_sha.return_value = "def"

            config = RunConfig.for_ci(node=NodeName("testnode"), dry_run=True)

            assert config.dry_run is True

    def test_for_ci_handles_git_error(self) -> None:
        """Test that for_ci() handles git errors gracefully."""
        from deployer.git import GitError

        with patch("deployer.run_config.git") as mock_git:
            mock_git.GitError = GitError
            mock_git.get_current_sha.side_effect = GitError("not a repo")

            config = RunConfig.for_ci(node=NodeName("testnode"))

            # Should still create config, just without SHAs
            assert config.current_sha is None
            assert config.previous_sha is None

    def test_for_ci_handles_no_parent(self) -> None:
        """Test that for_ci() handles initial commit (no parent)."""
        with patch("deployer.run_config.git") as mock_git:
            mock_git.get_current_sha.return_value = "initial123"
            mock_git.get_parent_sha.return_value = None

            config = RunConfig.for_ci(node=NodeName("testnode"))

            assert config.current_sha == "initial123"
            assert config.previous_sha is None


class TestStateTrackingEnabled:
    """Tests for state_tracking_enabled property."""

    def test_enabled_when_both_shas_present(self) -> None:
        """Test that state_tracking_enabled is True when both SHAs present."""
        config = RunConfig(current_sha="abc", previous_sha="def")

        assert config.state_tracking_enabled is True

    def test_disabled_when_current_sha_missing(self) -> None:
        """Test that state_tracking_enabled is False when current_sha missing."""
        config = RunConfig(previous_sha="def")

        assert config.state_tracking_enabled is False

    def test_disabled_when_previous_sha_missing(self) -> None:
        """Test that state_tracking_enabled is False when previous_sha missing."""
        config = RunConfig(current_sha="abc")

        assert config.state_tracking_enabled is False

    def test_disabled_when_both_missing(self) -> None:
        """Test that state_tracking_enabled is False when both SHAs missing."""
        config = RunConfig()

        assert config.state_tracking_enabled is False


class TestGiteaProperty:
    """Tests for lazy gitea client initialization."""

    def test_gitea_returns_none_when_tracking_disabled(self) -> None:
        """Test that gitea property returns None when state tracking disabled."""
        config = RunConfig()  # No SHAs

        assert config.gitea is None

    def test_gitea_initializes_client_from_env(self) -> None:
        """Test that gitea property initializes client from environment."""
        env = {
            "GITEA_URL": "https://gitea.example.com",
            "GITEA_OWNER": "myorg",
            "GITEA_REPO": "myrepo",
            "GITEA_TOKEN": "secret",
        }
        config = RunConfig(current_sha="abc", previous_sha="def")

        with patch.dict(os.environ, env, clear=True):
            client = config.gitea

            assert client is not None
            assert client._config.base_url == "https://gitea.example.com"

    def test_gitea_returns_none_when_env_missing(self) -> None:
        """Test that gitea property returns None when env vars missing."""
        config = RunConfig(current_sha="abc", previous_sha="def")

        with patch.dict(os.environ, {}, clear=True):
            client = config.gitea

            assert client is None

    def test_gitea_caches_client(self) -> None:
        """Test that gitea property caches the client."""
        env = {
            "GITEA_URL": "https://gitea.example.com",
            "GITEA_OWNER": "myorg",
            "GITEA_REPO": "myrepo",
            "GITEA_TOKEN": "secret",
        }
        config = RunConfig(current_sha="abc", previous_sha="def")

        with patch.dict(os.environ, env, clear=True):
            client1 = config.gitea
            client2 = config.gitea

            assert client1 is client2

    def test_gitea_caches_none_result(self) -> None:
        """Test that gitea property caches None result."""
        config = RunConfig(current_sha="abc", previous_sha="def")

        with patch.dict(os.environ, {}, clear=True):
            with patch("deployer.run_config.GiteaConfig.from_env") as mock_from_env:
                mock_from_env.side_effect = GiteaError("missing vars")

                # First call
                result1 = config.gitea
                # Second call
                result2 = config.gitea

                # from_env should only be called once
                assert mock_from_env.call_count == 1
                assert result1 is None
                assert result2 is None


class TestSnapshotBuildId:
    """Tests for snapshot_build_id property."""

    def test_uses_explicit_build_id_when_set(self) -> None:
        """Test that explicit build_id takes precedence."""
        config = RunConfig(
            build_id="42",
            current_sha="abc123def456",
        )

        assert config.snapshot_build_id == "42"

    def test_uses_ci_build_number_env(self) -> None:
        """Test detection of CI_BUILD_NUMBER (Woodpecker/Drone)."""
        config = RunConfig(current_sha="abc123def456")

        with patch.dict(os.environ, {"CI_BUILD_NUMBER": "123"}, clear=True):
            assert config.snapshot_build_id == "123"

    def test_uses_github_run_number_env(self) -> None:
        """Test detection of GITHUB_RUN_NUMBER (GitHub Actions)."""
        config = RunConfig(current_sha="abc123def456")

        with patch.dict(os.environ, {"GITHUB_RUN_NUMBER": "456"}, clear=True):
            assert config.snapshot_build_id == "456"

    def test_uses_ci_pipeline_id_env(self) -> None:
        """Test detection of CI_PIPELINE_ID (GitLab CI)."""
        config = RunConfig(current_sha="abc123def456")

        with patch.dict(os.environ, {"CI_PIPELINE_ID": "789"}, clear=True):
            assert config.snapshot_build_id == "789"

    def test_uses_build_number_env(self) -> None:
        """Test detection of BUILD_NUMBER (Jenkins)."""
        config = RunConfig(current_sha="abc123def456")

        with patch.dict(os.environ, {"BUILD_NUMBER": "999"}, clear=True):
            assert config.snapshot_build_id == "999"

    def test_prefers_earlier_env_vars(self) -> None:
        """Test that CI_BUILD_NUMBER takes precedence over others."""
        config = RunConfig(current_sha="abc123def456")

        env = {
            "CI_BUILD_NUMBER": "100",
            "GITHUB_RUN_NUMBER": "200",
            "BUILD_NUMBER": "300",
        }
        with patch.dict(os.environ, env, clear=True):
            assert config.snapshot_build_id == "100"

    def test_falls_back_to_git_sha(self) -> None:
        """Test fallback to git SHA when no CI env vars."""
        config = RunConfig(current_sha="abc123def456789")

        with patch.dict(os.environ, {}, clear=True):
            # Should truncate to 7 chars
            assert config.snapshot_build_id == "abc123d"

    def test_falls_back_to_unknown(self) -> None:
        """Test fallback to 'unknown' when no build_id or SHA."""
        config = RunConfig()

        with patch.dict(os.environ, {}, clear=True):
            assert config.snapshot_build_id == "unknown"

    def test_explicit_build_id_takes_precedence_over_env(self) -> None:
        """Test that explicit build_id beats environment variables."""
        config = RunConfig(build_id="explicit-42", current_sha="abc123")

        with patch.dict(os.environ, {"CI_BUILD_NUMBER": "env-99"}, clear=True):
            assert config.snapshot_build_id == "explicit-42"
