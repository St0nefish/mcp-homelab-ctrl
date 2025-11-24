"""Docker compose validation."""

from __future__ import annotations

import subprocess
from pathlib import Path

from .config import NodeName, ProjectName
from .output import log_error, log_step, log_success


class ComposeValidator:
    """Validates Docker Compose files."""

    def __init__(self, node: NodeName, project: ProjectName) -> None:
        """
        Initialize validator.

        Args:
            node: Node name
            project: Project name
        """
        self._node: NodeName = node
        self._project: ProjectName = project
        self._compose_file: Path = Path(f"nodes/{node}/{project}/docker-compose.yml")

    def validate(self) -> None:
        """
        Validate compose file syntax and structure.

        Raises:
            SystemExit: If validation fails
        """
        log_step(f"Validating {self._compose_file}")

        if not self._compose_file.exists():
            log_error(f"Compose file not found: {self._compose_file}")

        # Run docker compose config to check syntax
        try:
            result = subprocess.run(
                ["docker", "compose", "-f", str(self._compose_file), "config"],
                capture_output=True,
                text=True,
                check=False,
            )

            # Filter out variable warnings - they'll be validated on remote with actual .env
            # We only care about structural/syntax errors here
            output_lines: list[str] = result.stderr.split("\n") if result.stderr else []
            critical_errors: list[str] = [
                line
                for line in output_lines
                if line
                and "variable is not set" not in line.lower()
                and any(
                    keyword in line.lower()
                    for keyword in ["error", "invalid", "unknown", "deprecated"]
                )
            ]

            if result.returncode != 0 or critical_errors:
                error_msg = "\n".join(critical_errors) if critical_errors else result.stderr
                log_error(
                    f"Compose file has critical errors:\n{error_msg}"
                )

            log_success("Validation passed")

        except FileNotFoundError:
            log_error(
                "docker command not found. Is Docker installed?\n"
                "Validation requires docker to be available locally."
            )
        except Exception as e:
            log_error(f"Validation failed: {e}")
