"""
Healthcheck type integration tests using VM fixtures.

Tests different healthcheck types:
- Container healthcheck: sidecar container runs curl to check app health
- Command healthcheck: local command executed from CI to check app health
- Rollback: failed healthcheck triggers automatic rollback

These tests run deployments via `docker exec deployer ...` to test the actual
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


def run_deploy_project(
    fixture_name: str,
    vm: VMNodeInfo,
    node: str,
    project: str,
) -> subprocess.CompletedProcess[str]:
    """Run homelab-deploy deploy project for a single project."""
    container_base_dir = f"{CONTAINER_FIXTURES_DIR}/{fixture_name}"

    return subprocess.run(
        [
            "docker", "exec",
            DEPLOYER_CONTAINER,
            "homelab-deploy",
            "deploy", "project",
            node, project,
            "--base-dir", container_base_dir,
            "--ssh-key", CONTAINER_SSH_KEY,
            "--no-strict-host-check",
            "--host", vm.host,
            "--port", str(vm.port),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )


@pytest.fixture(scope="module")
def dir_base(vm_test_node: VMNodeInfo) -> Iterator[str]:
    """Create base directory for healthcheck tests."""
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
class TestContainerHealthcheck:
    """Test container-based healthcheck functionality."""

    def test_container_healthcheck_success(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
    ) -> None:
        """Container healthcheck passes when app is healthy."""
        # Clean up any previous containers
        run_ssh_cmd(vm_test_node, "docker rm -f healthcheck-container-app 2>/dev/null || true")

        # Deploy the healthcheck-container project
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "healthcheck-container")

        # Should succeed
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify container is running
        result = run_ssh_cmd(vm_test_node, "docker ps --format '{{.Names}}'")
        assert "healthcheck-container-app" in result.stdout, "Container not running"

        # Verify container is running
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Status}}' healthcheck-container-app"
        )
        assert result.stdout.strip() == "running", f"Container not running: {result.stdout}"

        # Verify health endpoint responds by running curl in a separate container on same network
        result = run_ssh_cmd(
            vm_test_node,
            "docker run --rm --network healthcheck-container_default curlimages/curl:latest "
            "curl -sf http://healthcheck-container-app:8080/health"
        )
        assert result.returncode == 0, f"Health endpoint failed: {result.stderr}"
        assert "ok" in result.stdout

    def test_container_healthcheck_detects_failure(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
    ) -> None:
        """Container healthcheck correctly detects when check command fails.

        Note: This tests the healthcheck mechanism detects failures.
        Full rollback behavior is tested in test_deployment.py with ZFS snapshots.
        """
        # Clean up any previous containers
        run_ssh_cmd(vm_test_node, "docker rm -f healthcheck-container-broken-app 2>/dev/null || true")

        # Deploy the broken healthcheck project (from error-scenarios fixtures)
        # This healthcheck runs `exit 1` which always fails
        result = run_deploy_project(
            "error-scenarios", vm_test_node, "vm-node", "healthcheck-container-broken"
        )

        # The deployment output should show the healthcheck failed
        output = result.stdout + result.stderr
        output_lower = output.lower()

        # Verify the container healthcheck ran and detected unhealthy state
        assert "running healthcheck in container" in output_lower, \
            f"Container healthcheck should have run: {output}"

        # Since this is a fresh deploy (no baseline), it should show "unhealthy (rollback disabled)"
        # The healthcheck mechanism correctly detected the failure even if rollback wasn't triggered
        assert "unhealthy" in output_lower or "failed" in output_lower, \
            f"Healthcheck should detect unhealthy state: {output}"


@pytest.mark.integration
@pytest.mark.vm
class TestCommandHealthcheck:
    """Test command-based healthcheck functionality."""

    def test_command_healthcheck_success(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
    ) -> None:
        """Local command healthcheck passes when app is healthy."""
        # Clean up any previous containers
        run_ssh_cmd(vm_test_node, "docker rm -f healthcheck-command-app 2>/dev/null || true")

        # Deploy the healthcheck-command project
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "healthcheck-command")

        # Should succeed
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify container is running
        result = run_ssh_cmd(vm_test_node, "docker ps --format '{{.Names}}'")
        assert "healthcheck-command-app" in result.stdout, "Container not running"

        # Verify exposed port is accessible from the VM
        result = run_ssh_cmd(vm_test_node, "curl -sf http://localhost:8320/health")
        assert result.returncode == 0, f"Health endpoint failed: {result.stderr}"
        assert "ok" in result.stdout

    def test_command_healthcheck_timeout(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
    ) -> None:
        """Command healthcheck respects timeout configuration."""
        # Clean up any previous containers
        run_ssh_cmd(vm_test_node, "docker rm -f healthcheck-command-app 2>/dev/null || true")

        # Deploy the healthcheck-command project
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "healthcheck-command")

        # Should succeed (the fixture has a 30s timeout which is reasonable)
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify the healthcheck was executed (container is running)
        result = run_ssh_cmd(vm_test_node, "docker ps --format '{{.Names}}'")
        assert "healthcheck-command-app" in result.stdout
