#!/usr/bin/env python3
"""Docker Compose management utility (runs on remote nodes)."""

from __future__ import annotations

import argparse
import subprocess
import sys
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


def deploy_compose(compose_dir: Path, services: list[str] | None = None) -> None:
    """
    Deploy docker-compose stack.

    Args:
        compose_dir: Directory containing docker-compose.yml and .env
        services: Specific services to deploy (empty = all)

    Raises:
        SystemExit: If deployment fails
    """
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

    # Print output
    if result.stdout:
        print(result.stdout)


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
        deploy_compose(args.compose_dir, args.services)
        # Show status
        show_status(args.compose_dir)

    elif args.command == "status":
        show_status(args.compose_dir)


if __name__ == "__main__":
    main()
