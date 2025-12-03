"""Gitea API client for commit status operations."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urljoin

import requests

from .exceptions import DeployerError

StatusState = Literal["success", "failure", "pending", "error"]


class GiteaError(DeployerError):
    """Gitea API operation failed."""

    pass


@dataclass(frozen=True)
class CommitStatus:
    """Represents a commit status entry."""

    context: str
    state: StatusState
    description: str
    target_url: str | None = None


@dataclass
class GiteaConfig:
    """Gitea API configuration."""

    base_url: str
    owner: str
    repo: str
    token: str

    @classmethod
    def from_env(cls) -> GiteaConfig:
        """
        Create config from environment variables.

        Required env vars:
            GITEA_URL: Base URL (e.g., https://gitea.example.com)
            GITEA_OWNER: Repository owner
            GITEA_REPO: Repository name
            GITEA_TOKEN: API token

        Returns:
            GiteaConfig instance

        Raises:
            GiteaError: If required env vars are missing
        """
        missing = []
        base_url = os.environ.get("GITEA_URL", "")
        owner = os.environ.get("GITEA_OWNER", "")
        repo = os.environ.get("GITEA_REPO", "")
        token = os.environ.get("GITEA_TOKEN", "")

        if not base_url:
            missing.append("GITEA_URL")
        if not owner:
            missing.append("GITEA_OWNER")
        if not repo:
            missing.append("GITEA_REPO")
        if not token:
            missing.append("GITEA_TOKEN")

        if missing:
            raise GiteaError(f"Missing required environment variables: {', '.join(missing)}")

        return cls(base_url=base_url.rstrip("/"), owner=owner, repo=repo, token=token)


class GiteaClient:
    """Client for Gitea commit status API."""

    def __init__(self, config: GiteaConfig) -> None:
        """
        Initialize Gitea client.

        Args:
            config: Gitea API configuration
        """
        self._config = config
        self._session = requests.Session()
        self._session.headers.update(
            {
                "Authorization": f"token {config.token}",
                "Content-Type": "application/json",
            }
        )

    def _api_url(self, path: str) -> str:
        """Build full API URL."""
        return urljoin(
            self._config.base_url,
            f"/api/v1/repos/{self._config.owner}/{self._config.repo}/{path}",
        )

    def get_statuses(self, sha: str) -> dict[str, CommitStatus]:
        """
        Get all commit statuses for a SHA.

        Args:
            sha: Git commit SHA

        Returns:
            Dictionary mapping context to CommitStatus

        Raises:
            GiteaError: If API request fails
        """
        url = self._api_url(f"commits/{sha}/status")

        try:
            response = self._session.get(url, timeout=30)
            response.raise_for_status()
        except requests.RequestException as e:
            raise GiteaError(f"Failed to get commit statuses: {e}") from e

        data = response.json()
        statuses: dict[str, CommitStatus] = {}

        # Gitea returns {"statuses": [...]} with the combined status
        for status in data.get("statuses", []):
            context = status.get("context", "")
            if context:
                statuses[context] = CommitStatus(
                    context=context,
                    state=status.get("status", "pending"),
                    description=status.get("description", ""),
                    target_url=status.get("target_url"),
                )

        return statuses

    def set_status(
        self,
        sha: str,
        context: str,
        state: StatusState,
        description: str,
        target_url: str | None = None,
    ) -> None:
        """
        Set commit status for a SHA.

        Args:
            sha: Git commit SHA
            context: Status context (e.g., "deploy/charlie/project1")
            state: Status state (success, failure, pending, error)
            description: Human-readable description
            target_url: Optional URL for more details

        Raises:
            GiteaError: If API request fails
        """
        url = self._api_url(f"statuses/{sha}")

        payload = {
            "context": context,
            "state": state,
            "description": description[:140],  # Gitea limit
        }
        if target_url:
            payload["target_url"] = target_url

        try:
            response = self._session.post(url, json=payload, timeout=30)
            response.raise_for_status()
        except requests.RequestException as e:
            raise GiteaError(f"Failed to set commit status: {e}") from e

    def copy_status(self, from_sha: str, to_sha: str, context: str) -> bool:
        """
        Copy a status from one commit to another.

        Args:
            from_sha: Source commit SHA
            to_sha: Destination commit SHA
            context: Status context to copy

        Returns:
            True if status was copied, False if source status not found

        Raises:
            GiteaError: If API request fails
        """
        statuses = self.get_statuses(from_sha)
        if context not in statuses:
            return False

        status = statuses[context]
        self.set_status(
            sha=to_sha,
            context=status.context,
            state=status.state,
            description=status.description,
            target_url=status.target_url,
        )
        return True

    def set_aggregate_status(
        self,
        sha: str,
        node: str,
        project_statuses: dict[str, CommitStatus],
    ) -> None:
        """
        Set aggregate node status based on project statuses.

        Args:
            sha: Git commit SHA
            node: Node name
            project_statuses: Dictionary mapping context to status
        """
        total = len(project_statuses)
        if total == 0:
            return

        failures = [
            ctx for ctx, status in project_statuses.items() if status.state == "failure"
        ]
        healthy_count = total - len(failures)

        if failures:
            # Extract project names from contexts like "deploy/node/project"
            failed_projects = [ctx.split("/")[-1] for ctx in failures]
            description = f"{healthy_count}/{total} healthy, failed: {', '.join(failed_projects)}"
            state: StatusState = "failure"
        else:
            description = f"{total}/{total} projects healthy"
            state = "success"

        self.set_status(
            sha=sha,
            context=f"deploy/{node}",
            state=state,
            description=description,
        )

    def find_last_successful_sha(
        self,
        context: str,
        starting_sha: str,
        max_commits: int = 50,
    ) -> str | None:
        """
        Find the most recent commit with a successful status for the given context.

        Walks back through git history starting from starting_sha's parent,
        checking each commit for a successful deployment status.

        Args:
            context: Status context to check (e.g., "deploy/charlie/project1")
            starting_sha: SHA to start searching from (will check its parent first)
            max_commits: Maximum number of commits to search (default: 50)

        Returns:
            SHA of the last successful commit, or None if not found

        Raises:
            GiteaError: If API request fails
        """
        from . import git  # Import here to avoid circular dependency

        current_sha: str = starting_sha

        for _ in range(max_commits):
            # Get parent of current commit
            parent_sha = git.get_parent_sha(current_sha)
            if parent_sha is None:
                # Reached initial commit with no parent
                return None

            # Check if parent has successful status for this context
            try:
                statuses = self.get_statuses(parent_sha)
                if context in statuses and statuses[context].state == "success":
                    return parent_sha
            except GiteaError:
                # API error - skip this commit and continue searching
                pass

            current_sha = parent_sha

        # Exhausted max_commits without finding success
        return None
