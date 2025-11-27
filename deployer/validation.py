"""Docker compose validation."""

from __future__ import annotations

import subprocess
from pathlib import Path

from .config import NodeName, ProjectName
from .exceptions import ValidationError
from .output import fatal, log_step, log_success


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
            ValidationError: If validation fails
        """
        log_step(f"Validating {self._compose_file}")

        if not self._compose_file.exists():
            fatal(f"Compose file not found: {self._compose_file}", ValidationError)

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
                fatal(f"Compose file has critical errors:\n{error_msg}", ValidationError)

            log_success("Validation passed")

        except FileNotFoundError:
            fatal(
                "docker command not found. Is Docker installed?\n"
                "Validation requires docker to be available locally.",
                ValidationError,
            )
        except Exception as e:
            fatal(f"Validation failed: {e}", ValidationError)
