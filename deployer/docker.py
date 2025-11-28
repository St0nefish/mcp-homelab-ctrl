"""Docker Compose operations via SSH."""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from .exceptions import DockerError, SSHError
from .output import fatal, log_info, log_step
from .ssh import SSHClient


@dataclass
class ContainerState:
    """State of a container from docker compose ps."""

    name: str
    service: str
    image: str
    created_at: str
    state: str  # running, exited, etc.


@dataclass
class ImageState:
    """State of an image from docker compose images."""

    container_name: str
    image_id: str
    repository: str
    tag: str


@dataclass
class ImageDigest:
    """Image digest for rollback - uniquely identifies an image."""

    service: str
    image_ref: str  # repository:tag or repository@digest
    digest: str  # sha256:... (empty if local-only image)


@dataclass
class DeployResult:
    """Result of a deployment operation."""

    container_actions: dict[str, str]  # container_name -> action
    images_pulled: list[str] = field(default_factory=list)  # containers with new images

    # Action types:
    # - "Created": New container (didn't exist before)
    # - "Recreated": Container recreated (new image or config change)
    # - "Started": Container was stopped, now started
    # - "Unchanged": Container already running, no changes


class DockerComposeClient:
    """Docker Compose client that executes commands via SSH."""

    def __init__(self, ssh: SSHClient, compose_dir: Path) -> None:
        """
        Initialize Docker Compose client.

        Args:
            ssh: SSH client for remote execution
            compose_dir: Remote directory containing docker-compose.yml
        """
        self._ssh = ssh
        self._compose_dir = compose_dir

    def _run(self, cmd: str, hide_output: bool = False, check: bool = True) -> str:
        """
        Run a docker compose command in the compose directory.

        Args:
            cmd: Command to run (without 'docker compose' prefix)
            hide_output: Whether to hide command output
            check: Whether to exit on failure (default: True)

        Returns:
            Command stdout
        """
        # Quote compose_dir to prevent shell injection
        full_cmd = f"cd {shlex.quote(str(self._compose_dir))} && docker compose {cmd}"
        return self._ssh.run_remote(full_cmd, hide_output=hide_output)

    def validate(self) -> None:
        """
        Validate docker-compose configuration.

        Raises:
            SystemExit: If validation fails
        """
        log_step("Validating compose configuration...")

        # Run config to validate - captures stderr for warnings
        output = self._run("config", hide_output=True)

        # Check validation passed (if we got here, returncode was 0)
        log_info("Validation passed")

    def get_container_states(self) -> dict[str, ContainerState]:
        """
        Get current container states.

        Returns:
            Dictionary mapping container name to ContainerState
        """
        try:
            output = self._run("ps --format json -a", hide_output=True)
        except SSHError:
            # If SSH/docker fails, return empty (no containers known)
            return {}

        states: dict[str, ContainerState] = {}
        # Output is one JSON object per line (NDJSON format)
        for line in output.strip().split("\n"):
            if not line:
                continue
            try:
                data = json.loads(line)
                name = data.get("Name", "")
                if name:
                    states[name] = ContainerState(
                        name=name,
                        service=data.get("Service", ""),
                        image=data.get("Image", ""),
                        created_at=data.get("CreatedAt", ""),
                        state=data.get("State", ""),
                    )
            except json.JSONDecodeError:
                continue

        return states

    def get_image_states(self) -> dict[str, ImageState]:
        """
        Get current image states.

        Returns:
            Dictionary mapping container name to ImageState
        """
        try:
            output = self._run("images --format json", hide_output=True)
        except SSHError:
            # If SSH/docker fails, return empty (no images known)
            return {}

        states: dict[str, ImageState] = {}
        try:
            data = json.loads(output)
            if isinstance(data, list):
                for item in data:
                    container_name = item.get("ContainerName", "")
                    if container_name:
                        states[container_name] = ImageState(
                            container_name=container_name,
                            image_id=item.get("ID", ""),
                            repository=item.get("Repository", ""),
                            tag=item.get("Tag", ""),
                        )
        except json.JSONDecodeError:
            pass

        return states

    def pull(self, services: list[str] | None = None) -> None:
        """
        Pull latest images.

        Args:
            services: Specific services to pull (None = all)

        Raises:
            SystemExit: If pull fails
        """
        log_step("Pulling latest images...")

        cmd = "pull --quiet"
        if services:
            # Quote service names to prevent shell injection
            cmd += " " + " ".join(shlex.quote(s) for s in services)

        self._run(cmd, hide_output=True)
        log_info("Images pulled")

    def up(self, services: list[str] | None = None) -> None:
        """
        Start containers with docker compose up -d.

        Args:
            services: Specific services to start (None = all)

        Raises:
            SystemExit: If deployment fails
        """
        log_step("Deploying with docker compose...")

        cmd = "up -d"
        if services:
            # Quote service names to prevent shell injection
            cmd += " " + " ".join(shlex.quote(s) for s in services)

        self._run(cmd, hide_output=True)
        log_info("Containers started")

    def deploy(
        self,
        services: list[str] | None = None,
        pull: bool = True,
        dry_run: bool = False,
    ) -> DeployResult:
        """
        Deploy docker-compose stack with state tracking.

        Args:
            services: Specific services to deploy (None = all)
            pull: Whether to pull images before deploying
            dry_run: If True, only show what would be done without making changes

        Returns:
            DeployResult with container actions and pull info
        """
        # Capture state before operations
        containers_before = self.get_container_states()
        images_before = self.get_image_states()

        # Pull images if requested
        images_pulled: list[str] = []
        if pull:
            if dry_run:
                # In dry-run mode, just log what would be pulled
                services_str = " ".join(services) if services else "all services"
                log_info(f"[DRY RUN] Would pull images for: {services_str}")
            else:
                self.pull(services)
                # Check which images actually changed
                images_after_pull = self.get_image_states()
                for name, img_state in images_after_pull.items():
                    img_before = images_before.get(name)
                    if img_before is None or img_before.image_id != img_state.image_id:
                        images_pulled.append(name)

        # Deploy
        if dry_run:
            # In dry-run mode, just log what would be started
            services_str = " ".join(services) if services else "all services"
            log_info(f"[DRY RUN] Would start containers for: {services_str}")
            # Use current state as "after" state since we didn't change anything
            containers_after = containers_before
        else:
            self.up(services)
            # Get state after deployment
            containers_after = self.get_container_states()

        # Determine actions by comparing before/after states
        actions: dict[str, str] = {}
        for name, container_after in containers_after.items():
            container_before = containers_before.get(name)
            if container_before is None:
                actions[name] = "Created"
            elif container_before.created_at != container_after.created_at:
                actions[name] = "Recreated"
            elif container_before.state != "running" and container_after.state == "running":
                actions[name] = "Started"
            else:
                actions[name] = "Unchanged"

        return DeployResult(container_actions=actions, images_pulled=images_pulled)

    def ps(self) -> str:
        """
        Get container status (human-readable).

        Returns:
            Container status output
        """
        return self._run("ps", hide_output=True)

    def get_image_digests(self, services: list[str] | None = None) -> list[ImageDigest]:
        """
        Get image digests for running containers (for rollback).

        Args:
            services: Specific services to get digests for (None = all)

        Returns:
            List of ImageDigest objects with service name, image ref, and digest
        """
        # Get container IDs from compose
        try:
            output = self._run("ps -q", hide_output=True)
        except SSHError:
            return []

        container_ids = [c.strip() for c in output.strip().split("\n") if c.strip()]
        if not container_ids:
            return []

        # Inspect all containers at once
        ids_arg = " ".join(shlex.quote(cid) for cid in container_ids)
        inspect_cmd = f"docker inspect {ids_arg}"
        try:
            output = self._ssh.run_remote(inspect_cmd, hide_output=True)
            containers = json.loads(output)
        except Exception:
            return []

        result: list[ImageDigest] = []
        for container in containers:
            service = container.get("Config", {}).get("Labels", {}).get(
                "com.docker.compose.service", ""
            )

            # Skip if services filter is set and this isn't in it
            if services and service not in services:
                continue

            image_ref = container.get("Config", {}).get("Image", "")

            # Get actual digest from image inspect
            image_id = container.get("Image", "")
            digest = ""
            if image_id:
                try:
                    img_output = self._ssh.run_remote(
                        f"docker image inspect {shlex.quote(image_id)} --format '{{{{index .RepoDigests 0}}}}'",
                        hide_output=True,
                    )
                    # RepoDigests format: repo@sha256:...
                    if "@sha256:" in img_output:
                        digest = img_output.split("@")[1].strip()
                except Exception:
                    pass

            result.append(ImageDigest(
                service=service,
                image_ref=image_ref,
                digest=digest,
            ))

        return result

    def deploy_with_digests(
        self,
        digests: list[ImageDigest],
        services: list[str] | None = None,
    ) -> None:
        """
        Redeploy using specific image digests (for rollback).

        Creates a temporary override file to pin images to their digests.

        Args:
            digests: List of ImageDigest objects to deploy
            services: Specific services to deploy (None = all from digests)
        """
        if not digests:
            return

        log_step("Redeploying previous images...")

        # Build image overrides - use digest if available, otherwise image_ref
        overrides: dict[str, str] = {}
        for d in digests:
            if services and d.service not in services:
                continue
            if d.digest:
                # Use the full digest reference for exact image
                repo = d.image_ref.split(":")[0] if ":" in d.image_ref else d.image_ref
                overrides[d.service] = f"{repo}@{d.digest}"
            else:
                overrides[d.service] = d.image_ref

        if not overrides:
            log_info("No image overrides to apply")
            return

        # Generate simple YAML for docker-compose override
        yaml_lines = ["services:"]
        for service, image in overrides.items():
            yaml_lines.append(f"  {service}:")
            yaml_lines.append(f"    image: {image}")
        override_yaml = "\n".join(yaml_lines) + "\n"

        override_path = Path(f"{self._compose_dir}/docker-compose.rollback.yml")

        # Write override file via SSH client
        self._ssh.write_remote_file(override_yaml, override_path, mode=0o644)

        try:
            # Deploy with override
            self._run("-f docker-compose.yml -f docker-compose.rollback.yml up -d", hide_output=True)
            log_info("Redeployed with previous images")
        finally:
            # Clean up override file
            self._ssh.run_remote(f"rm -f {shlex.quote(str(override_path))}", hide_output=True)


def print_deployment_summary(result: DeployResult) -> None:
    """
    Print a summary of deployment actions.

    Args:
        result: DeployResult with container actions and images pulled
    """
    actions = result.container_actions
    images_pulled = result.images_pulled

    if not actions:
        print("\n▶ Deployment summary: No containers found")
        return

    # Group by action type
    recreated: list[str] = []
    started: list[str] = []
    created: list[str] = []
    unchanged: list[str] = []

    for container, action in actions.items():
        if action == "Recreated":
            recreated.append(container)
        elif action == "Started":
            started.append(container)
        elif action == "Created":
            created.append(container)
        elif action == "Unchanged":
            unchanged.append(container)
        else:
            started.append(f"{container} ({action})")

    print("\n" + "=" * 50)
    print("▶ Deployment Summary")
    print("=" * 50)

    if images_pulled:
        print(f"\n  [v] Images pulled ({len(images_pulled)}):")
        for c in sorted(images_pulled):
            print(f"      - {c}")

    if recreated:
        print(f"\n  [~] Recreated ({len(recreated)}):")
        for c in sorted(recreated):
            print(f"      - {c}")

    if created:
        print(f"\n  [+] Created ({len(created)}):")
        for c in sorted(created):
            print(f"      - {c}")

    if started:
        print(f"\n  [>] Started ({len(started)}):")
        for c in sorted(started):
            print(f"      - {c}")

    if unchanged:
        print(f"\n  [=] Unchanged ({len(unchanged)}):")
        for c in sorted(unchanged):
            print(f"      - {c}")

    total = len(actions)
    changed = len(recreated) + len(created) + len(started)
    print(f"\n  Total: {total} containers, {changed} changed, {len(unchanged)} unchanged")
    if images_pulled:
        print(f"  Images: {len(images_pulled)} pulled")
    print("=" * 50)
