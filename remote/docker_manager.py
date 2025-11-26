#!/usr/bin/env python3
"""Docker Compose management utility (runs on remote nodes)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


def validate_compose(compose_dir: Path) -> None:
    """
    Validate docker-compose configuration.

    Args:
        compose_dir: Directory containing docker-compose.yml and .env

    Raises:
        SystemExit: If validation fails
    """
    print("▶ Validating compose configuration...")

    result = subprocess.run(
        ["docker", "compose", "config"],
        cwd=compose_dir,
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        print(f"ERROR: Compose validation failed (exit code {result.returncode}):")
        print(result.stderr, file=sys.stderr)
        sys.exit(1)

    # Check for warnings
    if "warning" in result.stderr.lower():
        print("ERROR: Compose validation produced warnings:")
        for line in result.stderr.split("\n"):
            if "warning" in line.lower():
                print(line, file=sys.stderr)
        sys.exit(1)

    print("✓ Validation passed (no warnings or errors)")


def pull_images(compose_dir: Path, services: list[str] | None = None) -> dict[str, str]:
    """
    Pull latest images for docker-compose stack.

    Args:
        compose_dir: Directory containing docker-compose.yml and .env
        services: Specific services to pull (empty = all)

    Returns:
        Dictionary mapping service names to pull status (Pulled, Up to date, etc.)

    Raises:
        SystemExit: If pull fails
    """
    print("▶ Pulling latest images...")

    cmd: list[str] = ["docker", "compose", "pull"]

    if services:
        cmd.extend(services)

    result = subprocess.run(
        cmd,
        cwd=compose_dir,
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        print(f"ERROR: Pull failed (exit code {result.returncode}):")
        print(result.stderr, file=sys.stderr)
        sys.exit(1)

    # Parse pull results from stderr
    # Lines look like: " ✔ nginx Pulled" or " ✔ redis Pulled"
    pull_results: dict[str, str] = {}
    for line in result.stderr.split("\n"):
        line = line.strip()
        if not line:
            continue
        # Remove leading checkmark/status symbol
        if line.startswith("✔") or line.startswith("✓"):
            line = line[1:].strip()
        # Parse "service_name Status" format
        parts = line.split()
        if len(parts) >= 2:
            service_name = parts[0]
            status = parts[-1]  # Pulled, etc.
            pull_results[service_name] = status

    pulled_count = sum(1 for s in pull_results.values() if s == "Pulled")
    print(f"✓ Images pulled ({pulled_count} updated)")

    return pull_results


@dataclass
class DeployResult:
    """Result of a deployment operation."""

    container_actions: dict[str, str]  # container_name -> action (Started, Recreated, etc.)
    pull_results: dict[str, str]  # service_name -> status (Pulled, etc.)


def deploy_compose(
    compose_dir: Path,
    services: list[str] | None = None,
    pull: bool = True,
) -> DeployResult:
    """
    Deploy docker-compose stack.

    Args:
        compose_dir: Directory containing docker-compose.yml and .env
        services: Specific services to deploy (empty = all)
        pull: If True, pull latest images before deploying

    Returns:
        DeployResult with container actions and pull results

    Raises:
        SystemExit: If deployment fails
    """
    # Pull images first if requested
    pull_results: dict[str, str] = {}
    if pull:
        pull_results = pull_images(compose_dir, services)

    print("▶ Deploying with docker compose...")

    cmd: list[str] = ["docker", "compose", "up", "-d"]

    if services:
        cmd.extend(services)

    result = subprocess.run(
        cmd,
        cwd=compose_dir,
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        print(f"ERROR: Deployment failed (exit code {result.returncode}):")
        print(result.stderr, file=sys.stderr)
        sys.exit(1)

    # Parse container actions from stderr (docker compose outputs status there)
    actions: dict[str, str] = {}
    for line in result.stderr.split("\n"):
        line = line.strip()
        if not line:
            continue
        # Lines look like: "Container myapp-web-1  Started" or "Container myapp-db-1  Running"
        if line.startswith("Container "):
            parts = line.split()
            if len(parts) >= 3:
                container_name = parts[1]
                action = parts[-1]  # Started, Recreated, Running, Created, etc.
                actions[container_name] = action

    return DeployResult(container_actions=actions, pull_results=pull_results)


def show_status(compose_dir: Path) -> None:
    """
    Show container status.

    Args:
        compose_dir: Directory containing docker-compose.yml
    """
    print("▶ Container status:")

    result = subprocess.run(
        ["docker", "compose", "ps"],
        cwd=compose_dir,
        capture_output=True,
        text=True,
    )

    if result.stdout:
        print(result.stdout)


def print_deployment_summary(result: DeployResult) -> None:
    """
    Print a summary of deployment actions.

    Args:
        result: DeployResult with container actions and pull results
    """
    actions = result.container_actions
    pull_results = result.pull_results

    if not actions:
        print("\n▶ Deployment summary: No containers found")
        return

    # Group by action type
    recreated: list[str] = []
    started: list[str] = []
    created: list[str] = []
    unchanged: list[str] = []  # "Running" means no changes needed

    for container, action in actions.items():
        if action == "Recreated":
            recreated.append(container)
        elif action == "Started":
            started.append(container)
        elif action == "Created":
            created.append(container)
        elif action == "Running":
            unchanged.append(container)
        else:
            # Unknown action, treat as started
            started.append(f"{container} ({action})")

    # Group pull results
    pulled: list[str] = [svc for svc, status in pull_results.items() if status == "Pulled"]

    print("\n" + "=" * 50)
    print("▶ Deployment Summary")
    print("=" * 50)

    if pulled:
        print(f"\n  [v] Pulled ({len(pulled)}):")
        for s in sorted(pulled):
            print(f"     - {s}")

    if recreated:
        print(f"\n  [~] Recreated ({len(recreated)}):")
        for c in sorted(recreated):
            print(f"     - {c}")

    if created:
        print(f"\n  [+] Created ({len(created)}):")
        for c in sorted(created):
            print(f"     - {c}")

    if started:
        print(f"\n  [>] Started ({len(started)}):")
        for c in sorted(started):
            print(f"     - {c}")

    if unchanged:
        print(f"\n  [=] Unchanged ({len(unchanged)}):")
        for c in sorted(unchanged):
            print(f"     - {c}")

    total = len(actions)
    changed = len(recreated) + len(created) + len(started)
    print(f"\n  Total: {total} containers, {changed} changed, {len(unchanged)} unchanged")
    if pulled:
        print(f"  Images: {len(pulled)} pulled")
    print("=" * 50)


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Docker Compose management")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # validate command
    validate_parser = subparsers.add_parser(
        "validate", help="Validate compose configuration"
    )
    validate_parser.add_argument("compose_dir", type=Path, help="Compose directory")

    # deploy command
    deploy_parser = subparsers.add_parser("deploy", help="Deploy compose stack")
    deploy_parser.add_argument("compose_dir", type=Path, help="Compose directory")
    deploy_parser.add_argument(
        "--services",
        nargs="*",
        help="Specific services to deploy (default: all)",
    )
    deploy_parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    deploy_parser.add_argument(
        "--pull/--no-pull",
        dest="pull",
        default=True,
        action=argparse.BooleanOptionalAction,
        help="Pull latest images before deploying (default: pull)",
    )

    # status command
    status_parser = subparsers.add_parser("status", help="Show container status")
    status_parser.add_argument("compose_dir", type=Path, help="Compose directory")

    args = parser.parse_args()

    if args.command == "validate":
        validate_compose(args.compose_dir)

    elif args.command == "deploy":
        # Validate first
        validate_compose(args.compose_dir)
        # Then deploy
        result = deploy_compose(args.compose_dir, args.services, pull=args.pull)

        if args.output_format == "json":
            # Output JSON for machine parsing (used by node-level aggregation)
            print("__DEPLOY_RESULT_JSON__")
            print(json.dumps({
                "container_actions": result.container_actions,
                "pull_results": result.pull_results,
            }))
            print("__DEPLOY_RESULT_END__")
        else:
            # Print human-readable deployment summary
            print_deployment_summary(result)
            # Show status
            show_status(args.compose_dir)

    elif args.command == "status":
        show_status(args.compose_dir)


if __name__ == "__main__":
    main()
