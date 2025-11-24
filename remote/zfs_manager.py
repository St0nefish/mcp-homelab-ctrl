#!/usr/bin/env python3
"""ZFS dataset management utility (runs on remote nodes)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys


def dataset_exists(name: str) -> bool:
    """Check if ZFS dataset exists."""
    result = subprocess.run(
        ["sudo", "zfs", "list", "-H", "-o", "name", name],
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


def create_dataset(
    name: str,
    mountpoint: str,
    owner: str,
    group: str,
    properties: dict[str, str],
) -> None:
    """
    Create ZFS dataset with specified properties.

    Args:
        name: Dataset name (e.g., 'fast/media')
        mountpoint: Mount path (e.g., '/fast/media')
        owner: Directory owner
        group: Directory group
        properties: ZFS properties (compression, quota, etc.)
    """
    if dataset_exists(name):
        print(f"  ✓ Dataset {name} already exists")
        return

    print(f"  Creating dataset {name}...")

    # Build zfs create command
    cmd: list[str] = ["sudo", "zfs", "create", "-o", f"mountpoint={mountpoint}"]

    # Add additional properties
    for key, value in properties.items():
        cmd.extend(["-o", f"{key}={value}"])

    cmd.append(name)

    # Create dataset
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        print(f"  ✓ Dataset created")
    except subprocess.CalledProcessError as e:
        print(f"  ✗ Failed to create dataset: {e.stderr}", file=sys.stderr)
        sys.exit(1)

    # Ensure mountpoint has correct ownership
    if mountpoint:
        try:
            subprocess.run(
                ["sudo", "chown", f"{owner}:{group}", mountpoint],
                check=True,
                capture_output=True,
                text=True,
            )
            print(f"  ✓ Ownership set: {owner}:{group}")
        except subprocess.CalledProcessError as e:
            print(f"  ✗ Failed to set ownership: {e.stderr}", file=sys.stderr)
            sys.exit(1)


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(description="ZFS dataset management")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # exists command
    exists_parser = subparsers.add_parser("exists", help="Check if dataset exists")
    exists_parser.add_argument("name", help="Dataset name")

    # create command
    create_parser = subparsers.add_parser("create", help="Create dataset")
    create_parser.add_argument("name", help="Dataset name")
    create_parser.add_argument("--mountpoint", required=True, help="Mount point")
    create_parser.add_argument("--owner", default="root", help="Directory owner")
    create_parser.add_argument("--group", default="root", help="Directory group")
    create_parser.add_argument(
        "--properties",
        type=json.loads,
        default={},
        help="ZFS properties as JSON",
    )

    args = parser.parse_args()

    if args.command == "exists":
        exists = dataset_exists(args.name)
        print("true" if exists else "false")
        sys.exit(0 if exists else 1)

    elif args.command == "create":
        create_dataset(
            args.name,
            args.mountpoint,
            args.owner,
            args.group,
            args.properties,
        )


if __name__ == "__main__":
    main()
