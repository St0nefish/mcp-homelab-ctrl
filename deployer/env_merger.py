"""Environment variable merging logic."""

from __future__ import annotations

from pathlib import Path
from typing import Final

# Environment variable dictionary type
EnvDict = dict[str, str]


class EnvMerger:
    """Merges environment files in hierarchical order."""

    # Section headers for clarity in merged .env file
    GLOBAL_HEADER: Final[str] = "# Global environment variables"
    NODE_HEADER: Final[str] = "# Node-specific environment variables"
    PROJECT_PATH_HEADER: Final[str] = "# Project deployment path (from deploy.json)"
    PROJECT_HEADER: Final[str] = "# Project-specific environment variables"
    GLOBAL_SECRETS_HEADER: Final[str] = "# Global secrets"
    NODE_SECRETS_HEADER: Final[str] = "# Node secrets"
    PROJECT_SECRETS_HEADER: Final[str] = "# Project secrets"

    def __init__(self) -> None:
        """Initialize the environment merger."""
        pass

    @staticmethod
    def _read_env_file(path: Path) -> str:
        """Read environment file content, return empty string if missing."""
        if not path.exists():
            return ""
        with open(path, encoding="utf-8") as f:
            content: str = f.read()
        return content.strip()

    def merge(
        self,
        global_env: Path | None,
        node_env: Path | None,
        project_env: Path | None,
        project_path: str,
        global_secrets: Path | None,
        node_secrets: Path | None,
        project_secrets: Path | None,
    ) -> str:
        """
        Merge environment files in hierarchical order.

        Order (later wins):
        1. global.env
        2. nodes/{node}/node.env
        3. PROJECT_BASE_PATH (from deploy.json)
        4. nodes/{node}/{project}/project.env
        5. secrets/global.env
        6. secrets/{node}/node.env
        7. secrets/{node}/{project}.env

        Args:
            global_env: Path to global.env
            node_env: Path to node.env
            project_env: Path to project.env
            project_path: Deployment path from deploy.json
            global_secrets: Path to secrets/global.env
            node_secrets: Path to secrets/{node}/node.env
            project_secrets: Path to secrets/{node}/{project}.env

        Returns:
            Merged environment file content as string
        """
        sections: list[str] = []

        # Global environment
        if global_env:
            content = self._read_env_file(global_env)
            if content:
                sections.append(f"{self.GLOBAL_HEADER}\n{content}")

        # Node environment
        if node_env:
            content = self._read_env_file(node_env)
            if content:
                sections.append(f"{self.NODE_HEADER}\n{content}")

        # Project base path (from deploy.json - single source of truth)
        sections.append(
            f"{self.PROJECT_PATH_HEADER}\nPROJECT_BASE_PATH={project_path}"
        )

        # Project environment
        if project_env:
            content = self._read_env_file(project_env)
            if content:
                sections.append(f"{self.PROJECT_HEADER}\n{content}")

        # Global secrets
        if global_secrets:
            content = self._read_env_file(global_secrets)
            if content:
                sections.append(f"{self.GLOBAL_SECRETS_HEADER}\n{content}")

        # Node secrets
        if node_secrets:
            content = self._read_env_file(node_secrets)
            if content:
                sections.append(f"{self.NODE_SECRETS_HEADER}\n{content}")

        # Project secrets
        if project_secrets:
            content = self._read_env_file(project_secrets)
            if content:
                sections.append(f"{self.PROJECT_SECRETS_HEADER}\n{content}")

        # Join with double newlines for readability
        merged: str = "\n\n".join(sections)
        return merged
