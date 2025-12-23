"""
Smoke tests for VM-based test infrastructure.

These tests verify that the VM boots correctly and has the expected
filesystems available for testing.
"""

import subprocess

import pytest

from .fixtures import VMNodeInfo


@pytest.mark.integration
@pytest.mark.vm
def test_vm_boots_and_ssh_works(vm_test_node: VMNodeInfo) -> None:
    """Verify VM boots and SSH is accessible."""
    result = subprocess.run(
        [
            "ssh",
            "-i",
            str(vm_test_node.ssh_key_path),
            "-p",
            str(vm_test_node.port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            f"{vm_test_node.user}@{vm_test_node.host}",
            "echo 'hello from VM'",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "hello from VM" in result.stdout


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.zfs
def test_zfs_available(vm_test_node: VMNodeInfo) -> None:
    """Verify ZFS tools are installed and /dev/vdb is available for pool creation."""
    result = subprocess.run(
        [
            "ssh",
            "-i",
            str(vm_test_node.ssh_key_path),
            "-p",
            str(vm_test_node.port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            f"{vm_test_node.user}@{vm_test_node.host}",
            "zpool list && ls -la /dev/vdb",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "/dev/vdb" in result.stdout


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
def test_btrfs_available(vm_test_node: VMNodeInfo) -> None:
    """Verify btrfs tools are installed and /dev/vdc is available."""
    result = subprocess.run(
        [
            "ssh",
            "-i",
            str(vm_test_node.ssh_key_path),
            "-p",
            str(vm_test_node.port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            f"{vm_test_node.user}@{vm_test_node.host}",
            "btrfs --version && ls -la /dev/vdc",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "/dev/vdc" in result.stdout


@pytest.mark.integration
@pytest.mark.vm
def test_docker_available(vm_test_node: VMNodeInfo) -> None:
    """Verify Docker is running in the VM."""
    result = subprocess.run(
        [
            "ssh",
            "-i",
            str(vm_test_node.ssh_key_path),
            "-p",
            str(vm_test_node.port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            f"{vm_test_node.user}@{vm_test_node.host}",
            "docker info --format '{{.ServerVersion}}'",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    # Should have a version like "27.1.1"
    assert result.stdout.strip()
