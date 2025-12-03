"""Tests for Gitea API client."""

from __future__ import annotations

import os
from unittest.mock import patch, MagicMock

import pytest

from deployer.gitea import (
    GiteaClient,
    GiteaConfig,
    GiteaError,
    CommitStatus,
)


class TestGiteaConfig:
    """Tests for GiteaConfig."""

    def test_from_env_creates_config(self) -> None:
        """Test that from_env creates config from environment variables."""
        env = {
            "GITEA_URL": "https://gitea.example.com",
            "GITEA_OWNER": "myorg",
            "GITEA_REPO": "myrepo",
            "GITEA_TOKEN": "secret123",
        }
        with patch.dict(os.environ, env, clear=True):
            config = GiteaConfig.from_env()

            assert config.base_url == "https://gitea.example.com"
            assert config.owner == "myorg"
            assert config.repo == "myrepo"
            assert config.token == "secret123"

    def test_from_env_strips_trailing_slash(self) -> None:
        """Test that from_env strips trailing slash from URL."""
        env = {
            "GITEA_URL": "https://gitea.example.com/",
            "GITEA_OWNER": "myorg",
            "GITEA_REPO": "myrepo",
            "GITEA_TOKEN": "secret123",
        }
        with patch.dict(os.environ, env, clear=True):
            config = GiteaConfig.from_env()

            assert config.base_url == "https://gitea.example.com"

    def test_from_env_raises_when_missing_vars(self) -> None:
        """Test that from_env raises GiteaError when env vars are missing."""
        env = {"GITEA_URL": "https://gitea.example.com"}
        with patch.dict(os.environ, env, clear=True):
            with pytest.raises(GiteaError) as exc_info:
                GiteaConfig.from_env()

            assert "GITEA_OWNER" in str(exc_info.value)
            assert "GITEA_REPO" in str(exc_info.value)
            assert "GITEA_TOKEN" in str(exc_info.value)

    def test_from_env_raises_when_all_missing(self) -> None:
        """Test that from_env lists all missing vars."""
        with patch.dict(os.environ, {}, clear=True):
            with pytest.raises(GiteaError) as exc_info:
                GiteaConfig.from_env()

            error_msg = str(exc_info.value)
            assert "GITEA_URL" in error_msg
            assert "GITEA_OWNER" in error_msg
            assert "GITEA_REPO" in error_msg
            assert "GITEA_TOKEN" in error_msg


class TestGiteaClient:
    """Tests for GiteaClient."""

    @pytest.fixture
    def config(self) -> GiteaConfig:
        """Create a test config."""
        return GiteaConfig(
            base_url="https://gitea.example.com",
            owner="myorg",
            repo="myrepo",
            token="secret123",
        )

    @pytest.fixture
    def client(self, config: GiteaConfig) -> GiteaClient:
        """Create a test client."""
        return GiteaClient(config)

    def test_get_statuses_returns_dict(self, client: GiteaClient) -> None:
        """Test that get_statuses returns dictionary of statuses."""
        mock_response = MagicMock()
        mock_response.json.return_value = {
            "statuses": [
                {
                    "context": "deploy/charlie/app1",
                    "status": "success",
                    "description": "Deployed at 2024-01-01",
                    "target_url": "https://example.com/logs",
                },
                {
                    "context": "deploy/charlie/app2",
                    "status": "failure",
                    "description": "Failed: healthcheck timeout",
                    "target_url": None,
                },
            ]
        }

        with patch.object(client._session, "get", return_value=mock_response) as mock_get:
            mock_get.return_value.raise_for_status = MagicMock()

            result = client.get_statuses("abc123")

            assert len(result) == 2
            assert "deploy/charlie/app1" in result
            assert result["deploy/charlie/app1"].state == "success"
            assert result["deploy/charlie/app2"].state == "failure"

    def test_get_statuses_returns_empty_dict_for_no_statuses(self, client: GiteaClient) -> None:
        """Test that get_statuses returns empty dict when no statuses."""
        mock_response = MagicMock()
        mock_response.json.return_value = {"statuses": []}

        with patch.object(client._session, "get", return_value=mock_response) as mock_get:
            mock_get.return_value.raise_for_status = MagicMock()

            result = client.get_statuses("abc123")

            assert result == {}

    def test_get_statuses_raises_on_error(self, client: GiteaClient) -> None:
        """Test that get_statuses raises GiteaError on request failure."""
        import requests

        with patch.object(client._session, "get") as mock_get:
            mock_get.side_effect = requests.RequestException("Connection failed")

            with pytest.raises(GiteaError) as exc_info:
                client.get_statuses("abc123")

            assert "Failed to get commit statuses" in str(exc_info.value)

    def test_set_status_posts_to_api(self, client: GiteaClient) -> None:
        """Test that set_status posts correct payload to API."""
        mock_response = MagicMock()

        with patch.object(client._session, "post", return_value=mock_response) as mock_post:
            mock_post.return_value.raise_for_status = MagicMock()

            client.set_status(
                sha="abc123",
                context="deploy/charlie/app1",
                state="success",
                description="Deployed successfully",
                target_url="https://example.com/logs",
            )

            mock_post.assert_called_once()
            call_args = mock_post.call_args

            # Check URL
            assert "statuses/abc123" in call_args[0][0]

            # Check payload
            payload = call_args[1]["json"]
            assert payload["context"] == "deploy/charlie/app1"
            assert payload["state"] == "success"
            assert payload["description"] == "Deployed successfully"
            assert payload["target_url"] == "https://example.com/logs"

    def test_set_status_truncates_description(self, client: GiteaClient) -> None:
        """Test that set_status truncates description to 140 chars."""
        mock_response = MagicMock()
        long_description = "x" * 200

        with patch.object(client._session, "post", return_value=mock_response) as mock_post:
            mock_post.return_value.raise_for_status = MagicMock()

            client.set_status(
                sha="abc123",
                context="deploy/charlie/app1",
                state="failure",
                description=long_description,
            )

            payload = mock_post.call_args[1]["json"]
            assert len(payload["description"]) == 140

    def test_set_status_omits_target_url_when_none(self, client: GiteaClient) -> None:
        """Test that set_status omits target_url when None."""
        mock_response = MagicMock()

        with patch.object(client._session, "post", return_value=mock_response) as mock_post:
            mock_post.return_value.raise_for_status = MagicMock()

            client.set_status(
                sha="abc123",
                context="deploy/charlie/app1",
                state="success",
                description="Done",
            )

            payload = mock_post.call_args[1]["json"]
            assert "target_url" not in payload

    def test_set_status_raises_on_error(self, client: GiteaClient) -> None:
        """Test that set_status raises GiteaError on request failure."""
        import requests

        with patch.object(client._session, "post") as mock_post:
            mock_post.side_effect = requests.RequestException("Connection failed")

            with pytest.raises(GiteaError) as exc_info:
                client.set_status("abc123", "ctx", "success", "desc")

            assert "Failed to set commit status" in str(exc_info.value)

    def test_copy_status_copies_existing(self, client: GiteaClient) -> None:
        """Test that copy_status copies status from one commit to another."""
        mock_get_response = MagicMock()
        mock_get_response.json.return_value = {
            "statuses": [
                {
                    "context": "deploy/charlie/app1",
                    "status": "success",
                    "description": "Original description",
                    "target_url": "https://example.com",
                },
            ]
        }

        with patch.object(client._session, "get", return_value=mock_get_response) as mock_get:
            mock_get.return_value.raise_for_status = MagicMock()

            with patch.object(client._session, "post") as mock_post:
                mock_post.return_value.raise_for_status = MagicMock()

                result = client.copy_status("from_sha", "to_sha", "deploy/charlie/app1")

                assert result is True
                mock_post.assert_called_once()
                payload = mock_post.call_args[1]["json"]
                assert payload["context"] == "deploy/charlie/app1"
                assert payload["state"] == "success"

    def test_copy_status_returns_false_when_not_found(self, client: GiteaClient) -> None:
        """Test that copy_status returns False when source status not found."""
        mock_get_response = MagicMock()
        mock_get_response.json.return_value = {"statuses": []}

        with patch.object(client._session, "get", return_value=mock_get_response) as mock_get:
            mock_get.return_value.raise_for_status = MagicMock()

            result = client.copy_status("from_sha", "to_sha", "deploy/charlie/app1")

            assert result is False

    def test_set_aggregate_status_success(self, client: GiteaClient) -> None:
        """Test that set_aggregate_status sets success when all pass."""
        statuses = {
            "deploy/charlie/app1": CommitStatus("deploy/charlie/app1", "success", "OK"),
            "deploy/charlie/app2": CommitStatus("deploy/charlie/app2", "success", "OK"),
        }

        with patch.object(client, "set_status") as mock_set:
            client.set_aggregate_status("abc123", "charlie", statuses)

            mock_set.assert_called_once()
            call_args = mock_set.call_args
            assert call_args[1]["context"] == "deploy/charlie"
            assert call_args[1]["state"] == "success"
            assert "2/2" in call_args[1]["description"]

    def test_set_aggregate_status_failure(self, client: GiteaClient) -> None:
        """Test that set_aggregate_status sets failure when any fail."""
        statuses = {
            "deploy/charlie/app1": CommitStatus("deploy/charlie/app1", "success", "OK"),
            "deploy/charlie/app2": CommitStatus("deploy/charlie/app2", "failure", "Failed"),
        }

        with patch.object(client, "set_status") as mock_set:
            client.set_aggregate_status("abc123", "charlie", statuses)

            mock_set.assert_called_once()
            call_args = mock_set.call_args
            assert call_args[1]["state"] == "failure"
            assert "1/2" in call_args[1]["description"]
            assert "app2" in call_args[1]["description"]

    def test_set_aggregate_status_skips_empty(self, client: GiteaClient) -> None:
        """Test that set_aggregate_status does nothing for empty statuses."""
        with patch.object(client, "set_status") as mock_set:
            client.set_aggregate_status("abc123", "charlie", {})

            mock_set.assert_not_called()


class TestFindLastSuccessfulSha:
    """Tests for find_last_successful_sha method."""

    @pytest.fixture
    def config(self) -> GiteaConfig:
        """Create a test config."""
        return GiteaConfig(
            base_url="https://gitea.example.com",
            owner="myorg",
            repo="myrepo",
            token="secret123",
        )

    @pytest.fixture
    def client(self, config: GiteaConfig) -> GiteaClient:
        """Create a test client."""
        return GiteaClient(config)

    def test_find_last_successful_sha_returns_first_success(self, client: GiteaClient) -> None:
        """Test that find_last_successful_sha returns first commit with success status."""
        with patch("deployer.git.get_parent_sha") as mock_parent:
            # current -> parent1 -> parent2
            mock_parent.side_effect = ["parent1", "parent2", "parent3"]

            with patch.object(client, "get_statuses") as mock_statuses:
                # parent1 has failure, parent2 has success
                mock_statuses.side_effect = [
                    {"deploy/charlie/app1": CommitStatus("deploy/charlie/app1", "failure", "Failed")},
                    {"deploy/charlie/app1": CommitStatus("deploy/charlie/app1", "success", "OK")},
                ]

                result = client.find_last_successful_sha("deploy/charlie/app1", "current_sha")

                assert result == "parent2"

    def test_find_last_successful_sha_returns_none_when_no_success(self, client: GiteaClient) -> None:
        """Test that find_last_successful_sha returns None when no success found."""
        with patch("deployer.git.get_parent_sha") as mock_parent:
            # Only one parent, then initial commit
            mock_parent.side_effect = ["parent1", None]

            with patch.object(client, "get_statuses") as mock_statuses:
                mock_statuses.return_value = {
                    "deploy/charlie/app1": CommitStatus("deploy/charlie/app1", "failure", "Failed")
                }

                result = client.find_last_successful_sha("deploy/charlie/app1", "current_sha")

                assert result is None

    def test_find_last_successful_sha_returns_none_for_initial_commit(self, client: GiteaClient) -> None:
        """Test that find_last_successful_sha returns None if starting at initial commit."""
        with patch("deployer.git.get_parent_sha") as mock_parent:
            mock_parent.return_value = None  # No parent (initial commit)

            result = client.find_last_successful_sha("deploy/charlie/app1", "current_sha")

            assert result is None

    def test_find_last_successful_sha_respects_max_commits(self, client: GiteaClient) -> None:
        """Test that find_last_successful_sha stops after max_commits."""
        with patch("deployer.git.get_parent_sha") as mock_parent:
            # Infinite chain of parents
            mock_parent.side_effect = lambda sha: f"{sha}_parent"

            with patch.object(client, "get_statuses") as mock_statuses:
                # Never return success
                mock_statuses.return_value = {}

                result = client.find_last_successful_sha(
                    "deploy/charlie/app1", "current_sha", max_commits=3
                )

                assert result is None
                # Should have checked 3 parents
                assert mock_parent.call_count == 3

    def test_find_last_successful_sha_continues_on_api_error(self, client: GiteaClient) -> None:
        """Test that find_last_successful_sha continues searching after API errors."""
        with patch("deployer.git.get_parent_sha") as mock_parent:
            mock_parent.side_effect = ["parent1", "parent2", "parent3"]

            with patch.object(client, "get_statuses") as mock_statuses:
                # First call raises error, second returns success
                mock_statuses.side_effect = [
                    GiteaError("API error"),
                    {"deploy/charlie/app1": CommitStatus("deploy/charlie/app1", "success", "OK")},
                ]

                result = client.find_last_successful_sha("deploy/charlie/app1", "current_sha")

                assert result == "parent2"

    def test_find_last_successful_sha_ignores_wrong_context(self, client: GiteaClient) -> None:
        """Test that find_last_successful_sha ignores statuses with wrong context."""
        with patch("deployer.git.get_parent_sha") as mock_parent:
            mock_parent.side_effect = ["parent1", "parent2", None]

            with patch.object(client, "get_statuses") as mock_statuses:
                # Has success for different context
                mock_statuses.return_value = {
                    "deploy/charlie/other_app": CommitStatus("deploy/charlie/other_app", "success", "OK")
                }

                result = client.find_last_successful_sha("deploy/charlie/app1", "current_sha")

                assert result is None
