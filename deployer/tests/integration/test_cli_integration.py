"""
CLI integration tests using VM fixtures.

Tests CLI commands in integration context:
- validate: Validates docker-compose files without deploying
- --dry-run: Shows what would happen without making changes

These tests run commands via `docker exec deployer ...` to test the actual
built Docker image.
"""

from __future__ import annotations

import os
import subprocess
from typing import Iterator

import pytest

from .fixtures import VMNodeInfo


# Container paths - repo is copied to /deploy via docker cp
VM_NAMESPACE = os.environ.get("VM_NAMESPACE", "ci")
DEPLOYER_CONTAINER = f"deployer-test-{VM_NAMESPACE}"
CONTAINER_FIXTURES_DIR = "/deploy/deployer/tests/integration/fixtures"
CONTAINER_SSH_KEY = "/deploy/.vm_ssh_keys/id_ed25519"


def run_ssh_cmd(vm: VMNodeInfo, cmd: str) -> subprocess.CompletedProcess[str]:
    """Run a command on the VM via SSH."""
    return subprocess.run(
        [
            "ssh",
            "-i", str(vm.ssh_key_path),
            "-p", str(vm.port),
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes",
            f"{vm.user}@{vm.host}",
            cmd,
        ],
        capture_output=True,
        text=True,
    )


def run_deployer_cmd(
    args: list[str],
    vm: VMNodeInfo | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run homelab-deploy command via docker exec."""
    cmd = [
        "docker", "exec",
        DEPLOYER_CONTAINER,
        "homelab-deploy",
    ] + args

    if vm:
        cmd.extend([
            "--ssh-key", CONTAINER_SSH_KEY,
            "--no-strict-host-check",
            "--host", vm.host,
            "--port", str(vm.port),
        ])

    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.fixture(scope="module")
def dir_base(vm_test_node: VMNodeInfo) -> Iterator[str]:
    """Create base directory for CLI tests."""
    base_path = "/tmp/test-deploy"

    # Clean up if exists
    run_ssh_cmd(vm_test_node, f"sudo rm -rf {base_path}")
    run_ssh_cmd(vm_test_node, f"sudo mkdir -p {base_path}")
    run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {base_path}")

    yield base_path

    # Cleanup
    run_ssh_cmd(vm_test_node, "docker rm -f $(docker ps -aq) 2>/dev/null || true")
    run_ssh_cmd(vm_test_node, f"sudo rm -rf {base_path}")


@pytest.mark.integration
@pytest.mark.vm
class TestValidateCommand:
    """Test the validate CLI command."""

    def test_validate_valid_compose(
        self,
        vm_test_node: VMNodeInfo,
    ) -> None:
        """validate command succeeds for valid compose file."""
        container_base_dir = f"{CONTAINER_FIXTURES_DIR}/multi-backend"

        result = run_deployer_cmd([
            "validate",
            "--base-dir", container_base_dir,
            "vm-node", "dir-basic",
        ])

        # Should succeed
        assert result.returncode == 0, f"Validate failed: {result.stderr}\n{result.stdout}"

    def test_validate_invalid_compose(
        self,
        vm_test_node: VMNodeInfo,
    ) -> None:
        """validate command fails for invalid compose file."""
        # Use a non-existent project to simulate invalid config
        container_base_dir = f"{CONTAINER_FIXTURES_DIR}/multi-backend"

        result = run_deployer_cmd([
            "validate",
            "--base-dir", container_base_dir,
            "vm-node", "nonexistent-project",
        ])

        # Should fail
        assert result.returncode != 0, "Validate should fail for non-existent project"


@pytest.mark.integration
@pytest.mark.vm
class TestDryRunMode:
    """Test the --dry-run CLI option."""

    def test_dry_run_no_changes(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
    ) -> None:
        """--dry-run validates but makes no changes."""
        # Clean up any previous containers
        run_ssh_cmd(vm_test_node, "docker rm -f dir-basic-web 2>/dev/null || true")
        run_ssh_cmd(vm_test_node, f"sudo rm -rf {dir_base}/dir-basic")

        container_base_dir = f"{CONTAINER_FIXTURES_DIR}/multi-backend"

        # Run with --dry-run
        result = subprocess.run(
            [
                "docker", "exec",
                DEPLOYER_CONTAINER,
                "homelab-deploy",
                "deploy", "project",
                "vm-node", "dir-basic",
                "--base-dir", container_base_dir,
                "--ssh-key", CONTAINER_SSH_KEY,
                "--no-strict-host-check",
                "--host", vm_test_node.host,
                "--port", str(vm_test_node.port),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )

        # Should succeed
        assert result.returncode == 0, f"Dry run failed: {result.stderr}\n{result.stdout}"

        # Verify output mentions dry-run
        output_lower = (result.stdout + result.stderr).lower()
        assert "dry" in output_lower or "would" in output_lower, \
            f"Expected dry-run indication: {result.stdout}"

        # Verify NO containers were created
        result = run_ssh_cmd(vm_test_node, "docker ps -a --format '{{.Names}}'")
        assert "dir-basic-web" not in result.stdout, \
            "Container should not be created in dry-run mode"

        # Verify NO directories were created
        result = run_ssh_cmd(vm_test_node, f"test -d {dir_base}/dir-basic && echo exists || echo missing")
        assert "missing" in result.stdout, \
            "Directory should not be created in dry-run mode"
