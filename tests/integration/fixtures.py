"""
VM-based pytest fixtures for integration tests requiring real filesystems.

This module provides fixtures that connect to an externally-managed QEMU VM,
enabling tests that require ZFS, btrfs, or other kernel-level features.

The VM lifecycle is managed by vm-test.sh on the host. Pytest runs inside
a container and connects to the VM via SSH.

Required environment variables (set by vm-test.sh via docker-compose):
    VM_GUEST_ADDR: SSH host (usually localhost via port forward)
    VM_GUEST_PORT: SSH port (usually 2222)
    VM_GUEST_USER: SSH user (usually deploy)
    VM_GUEST_SSH_KEY: Path to SSH private key

Usage:
    @pytest.mark.zfs
    def test_zfs_snapshot(vm_test_node):
        # vm_test_node provides same interface as test_node fixture
        pass
"""

from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest


@dataclass
class VMNodeInfo:
    """Information about the external VM test node."""

    host: str
    user: str
    port: int
    ssh_key_path: Path


def _wait_for_ssh(host: str, port: int, key_path: Path, user: str, timeout: int = 60) -> bool:
    """Wait for SSH to become available."""
    start_time = time.time()
    print(f"Waiting for SSH at {host}:{port} (timeout: {timeout}s)...")

    while time.time() - start_time < timeout:
        try:
            result = subprocess.run(
                [
                    "ssh",
                    "-i",
                    str(key_path),
                    "-p",
                    str(port),
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "-o",
                    "ConnectTimeout=5",
                    "-o",
                    "BatchMode=yes",
                    f"{user}@{host}",
                    "echo",
                    "ready",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )

            if result.returncode == 0 and "ready" in result.stdout:
                elapsed = int(time.time() - start_time)
                print(f"SSH ready after {elapsed}s")
                return True

        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass

        time.sleep(2)

    return False


@pytest.fixture(scope="session")
def vm_test_node() -> Iterator[VMNodeInfo]:
    """
    Pytest fixture that connects to an external test VM.

    The VM must be started externally (by vm-test.sh) before running tests.
    Connection details are provided via environment variables.

    The VM has:
    - ZFS tools with /dev/vdb available for pool creation
    - btrfs tools with /dev/vdc available for volume creation
    - Docker installed and running
    - SSH access as 'deploy' user with sudo

    Yields VMNodeInfo with same interface as NodeInfo (host, user, port, ssh_key_path).
    """
    # Get connection info from environment (set by vm-test.sh via docker-compose)
    host = os.environ.get("VM_GUEST_ADDR")
    port_str = os.environ.get("VM_GUEST_PORT")
    user = os.environ.get("VM_GUEST_USER")
    ssh_key = os.environ.get("VM_GUEST_SSH_KEY")

    if not all([host, port_str, user, ssh_key]):
        pytest.skip(
            "VM test environment not configured. "
            "Run tests via 'make vm-test' which sets up the VM and environment."
        )

    port = int(port_str)  # type: ignore[arg-type]
    ssh_key_path = Path(ssh_key)  # type: ignore[arg-type]

    if not ssh_key_path.exists():
        pytest.fail(f"SSH key not found: {ssh_key_path}")

    node_info = VMNodeInfo(
        host=host,  # type: ignore[arg-type]
        user=user,  # type: ignore[arg-type]
        port=port,
        ssh_key_path=ssh_key_path,
    )

    print(f"\n==> Connecting to external VM at {host}:{port}")

    # Wait for SSH to be available (VM should already be running)
    if not _wait_for_ssh(host, port, ssh_key_path, user):  # type: ignore[arg-type]
        pytest.fail("SSH connection to VM failed - is the VM running?")

    yield node_info

    # No cleanup needed - VM lifecycle managed externally by vm-test.sh
