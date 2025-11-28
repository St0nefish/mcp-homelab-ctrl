"""Healthcheck implementations for deployment validation."""

from __future__ import annotations

import json
import shlex
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from .config import (
    CommandHealthcheck,
    CommandSSHHealthcheck,
    ContainerHealthcheck,
    DockerHealthcheck,
    HealthcheckConfig,
)
from .output import log_info, log_step, log_warn
from .ssh import SSHClient


@dataclass
class HealthcheckResult:
    """Result of a healthcheck."""

    healthy: bool
    message: str
    duration_seconds: float


class BaseHealthcheck(ABC):
    """Base class for healthcheck implementations."""

    @abstractmethod
    def check(self) -> HealthcheckResult:
        """Run the healthcheck and return result."""
        ...


class DockerHealthcheckRunner(BaseHealthcheck):
    """Check container health using Docker's built-in HEALTHCHECK."""

    def __init__(
        self,
        config: DockerHealthcheck,
        ssh: SSHClient,
        compose_dir: Path,
        services: list[str] | None = None,
    ) -> None:
        self._config = config
        self._ssh = ssh
        self._compose_dir = compose_dir
        self._services = services

    def check(self) -> HealthcheckResult:
        """Wait for all containers to report healthy."""
        log_step("Checking container health (docker healthcheck)...")
        start_time = time.time()

        deadline = start_time + self._config.timeout
        checked_count = 0

        while time.time() < deadline:
            statuses = self._get_health_statuses()

            # Filter by services if specified
            if self._services:
                statuses = {
                    name: info
                    for name, info in statuses.items()
                    if info["service"] in self._services
                }

            # Only care about containers that have a healthcheck defined
            with_healthcheck = {
                name: info
                for name, info in statuses.items()
                if info["has_healthcheck"]
            }

            if not with_healthcheck:
                return HealthcheckResult(
                    healthy=True,
                    message="No containers with healthcheck found",
                    duration_seconds=time.time() - start_time,
                )

            if checked_count == 0:
                log_info(f"Waiting for {len(with_healthcheck)} container(s) to be healthy...")
                checked_count = len(with_healthcheck)

            unhealthy = [
                f"{name}={info['health_status']}"
                for name, info in with_healthcheck.items()
                if info["health_status"] != "healthy"
            ]

            if not unhealthy:
                duration = time.time() - start_time
                log_info(f"All containers healthy after {duration:.1f}s")
                return HealthcheckResult(
                    healthy=True,
                    message=f"All {len(with_healthcheck)} containers healthy",
                    duration_seconds=duration,
                )

            time.sleep(self._config.interval)

        duration = time.time() - start_time
        return HealthcheckResult(
            healthy=False,
            message=f"Timeout after {duration:.1f}s, unhealthy: {', '.join(unhealthy)}",
            duration_seconds=duration,
        )

    def _get_health_statuses(self) -> dict[str, dict[str, str | bool]]:
        """Get health status of all containers in one call."""
        compose_dir_quoted = shlex.quote(str(self._compose_dir))

        # Get all info in one docker inspect call using JSON output
        # First get container names from compose
        names_cmd = f"cd {compose_dir_quoted} && docker compose ps -q"
        try:
            output = self._ssh.run_remote(names_cmd, hide_output=True)
        except Exception:
            return {}

        container_ids = [c.strip() for c in output.strip().split("\n") if c.strip()]
        if not container_ids:
            return {}

        # Inspect all containers at once - returns JSON array
        ids_arg = " ".join(shlex.quote(cid) for cid in container_ids)
        inspect_cmd = f"docker inspect {ids_arg}"
        try:
            output = self._ssh.run_remote(inspect_cmd, hide_output=True)
            containers = json.loads(output)
        except Exception:
            return {}

        result: dict[str, dict[str, str | bool]] = {}
        for container in containers:
            name = container.get("Name", "").lstrip("/")
            service = container.get("Config", {}).get("Labels", {}).get(
                "com.docker.compose.service", ""
            )
            healthcheck_config = container.get("Config", {}).get("Healthcheck")
            health_state = container.get("State", {}).get("Health", {})
            health_status = health_state.get("Status", "") if health_state else ""

            result[name] = {
                "service": service,
                "has_healthcheck": healthcheck_config is not None,
                "health_status": health_status or "none",
            }

        return result


class ContainerHealthcheckRunner(BaseHealthcheck):
    """Run healthcheck command in a sidecar container."""

    def __init__(
        self,
        config: ContainerHealthcheck,
        ssh: SSHClient,
        compose_dir: Path,
    ) -> None:
        self._config = config
        self._ssh = ssh
        self._compose_dir = compose_dir

    def check(self) -> HealthcheckResult:
        """Spin up container and run healthcheck command with retries."""
        log_step(f"Running healthcheck in container ({self._config.image})...")
        start_time = time.time()

        # Wait for start_period before first check
        if self._config.start_period > 0:
            log_info(f"Waiting {self._config.start_period}s before first check...")
            time.sleep(self._config.start_period)

        # Build docker run command
        docker_cmd = ["docker", "run", "--rm"]

        # Add network if specified
        if self._config.network:
            docker_cmd.extend(["--network", self._config.network])

        docker_cmd.extend([self._config.image, "sh", "-c", self._config.command])

        # Quote for remote execution
        remote_cmd = " ".join(shlex.quote(arg) for arg in docker_cmd)

        last_error: Exception | None = None
        for attempt in range(self._config.retries):
            try:
                self._ssh.run_remote(remote_cmd, hide_output=True)
                duration = time.time() - start_time
                log_info(f"Healthcheck passed in {duration:.1f}s")
                return HealthcheckResult(
                    healthy=True,
                    message="Container healthcheck passed",
                    duration_seconds=duration,
                )
            except Exception as e:
                last_error = e
                if attempt < self._config.retries - 1:
                    log_info(f"Healthcheck attempt {attempt + 1}/{self._config.retries} failed, retrying in {self._config.interval}s...")
                    time.sleep(self._config.interval)

        duration = time.time() - start_time
        return HealthcheckResult(
            healthy=False,
            message=f"Container healthcheck failed after {self._config.retries} attempts: {last_error}",
            duration_seconds=duration,
        )


class CommandHealthcheckRunner(BaseHealthcheck):
    """Run healthcheck command locally (from CI)."""

    def __init__(self, config: CommandHealthcheck) -> None:
        self._config = config

    def check(self) -> HealthcheckResult:
        """Run local command for healthcheck with retries."""
        log_step("Running local healthcheck command...")
        start_time = time.time()

        # Wait for start_period before first check
        if self._config.start_period > 0:
            log_info(f"Waiting {self._config.start_period}s before first check...")
            time.sleep(self._config.start_period)

        last_error: str | None = None
        for attempt in range(self._config.retries):
            try:
                result = subprocess.run(
                    self._config.command,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=self._config.timeout,
                )
                duration = time.time() - start_time

                if result.returncode == 0:
                    log_info(f"Healthcheck passed in {duration:.1f}s")
                    return HealthcheckResult(
                        healthy=True,
                        message="Command healthcheck passed",
                        duration_seconds=duration,
                    )
                else:
                    last_error = f"Command failed with exit code {result.returncode}: {result.stderr}"
            except subprocess.TimeoutExpired:
                last_error = f"Command timed out after {self._config.timeout}s"
            except Exception as e:
                last_error = f"Command failed: {e}"

            if attempt < self._config.retries - 1:
                log_info(f"Healthcheck attempt {attempt + 1}/{self._config.retries} failed, retrying in {self._config.interval}s...")
                time.sleep(self._config.interval)

        duration = time.time() - start_time
        return HealthcheckResult(
            healthy=False,
            message=f"{last_error} (after {self._config.retries} attempts)",
            duration_seconds=duration,
        )


class CommandSSHHealthcheckRunner(BaseHealthcheck):
    """Run healthcheck command on remote node via SSH."""

    def __init__(self, config: CommandSSHHealthcheck, ssh: SSHClient) -> None:
        self._config = config
        self._ssh = ssh

    def check(self) -> HealthcheckResult:
        """Run remote command for healthcheck with retries."""
        log_step(f"Running healthcheck on {self._ssh.target}...")
        start_time = time.time()

        # Wait for start_period before first check
        if self._config.start_period > 0:
            log_info(f"Waiting {self._config.start_period}s before first check...")
            time.sleep(self._config.start_period)

        last_error: Exception | None = None
        for attempt in range(self._config.retries):
            try:
                self._ssh.run_remote(self._config.command, hide_output=True)
                duration = time.time() - start_time
                log_info(f"Healthcheck passed in {duration:.1f}s")
                return HealthcheckResult(
                    healthy=True,
                    message="SSH command healthcheck passed",
                    duration_seconds=duration,
                )
            except Exception as e:
                last_error = e
                if attempt < self._config.retries - 1:
                    log_info(f"Healthcheck attempt {attempt + 1}/{self._config.retries} failed, retrying in {self._config.interval}s...")
                    time.sleep(self._config.interval)

        duration = time.time() - start_time
        return HealthcheckResult(
            healthy=False,
            message=f"SSH command failed after {self._config.retries} attempts: {last_error}",
            duration_seconds=duration,
        )


def create_healthcheck(
    config: HealthcheckConfig,
    ssh: SSHClient,
    compose_dir: Path,
    services: list[str] | None = None,
) -> BaseHealthcheck:
    """
    Factory function to create the appropriate healthcheck runner.

    Args:
        config: Healthcheck configuration
        ssh: SSH client for remote operations
        compose_dir: Remote directory containing docker-compose.yml
        services: Optional list of services to check (for docker type)

    Returns:
        Appropriate healthcheck runner instance
    """
    if isinstance(config, DockerHealthcheck):
        return DockerHealthcheckRunner(config, ssh, compose_dir, services)
    elif isinstance(config, ContainerHealthcheck):
        return ContainerHealthcheckRunner(config, ssh, compose_dir)
    elif isinstance(config, CommandHealthcheck):
        return CommandHealthcheckRunner(config)
    elif isinstance(config, CommandSSHHealthcheck):
        return CommandSSHHealthcheckRunner(config, ssh)
    else:
        raise ValueError(f"Unknown healthcheck type: {type(config)}")
