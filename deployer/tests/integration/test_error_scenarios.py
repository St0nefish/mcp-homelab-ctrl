"""
Error scenario integration tests using VM fixtures.

Tests that error conditions are handled gracefully with clear messages:
- Permission denied on directory creation
- Other permission-related errors

These tests run deployments via `docker exec deployer ...` to test the actual
built Docker image.
"""

from __future__ import annotations

import os
import subprocess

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


@pytest.mark.integration
@pytest.mark.vm
class TestPermissionErrors:
    """Test permission error handling."""

    def test_permission_denied_on_directory_create(
        self,
        vm_test_node: VMNodeInfo,
    ) -> None:
        """Deployment fails gracefully when directory creation is denied."""
        # Deploy the permission-denied project which tries to write to /root/
        result = run_deploy_project(
            "error-scenarios", vm_test_node, "vm-node", "permission-denied"
        )

        # Should fail (deploy user cannot write to /root/)
        assert result.returncode != 0, \
            f"Deploy should fail with permission denied: {result.stdout}\n{result.stderr}"

        # Verify no container was started
        result_containers = run_ssh_cmd(
            vm_test_node,
            "docker ps -a --format '{{.Names}}' | grep permission-denied || true"
        )
        assert "permission-denied-app" not in result_containers.stdout, \
            "Container should not be created when directory creation fails"

    def test_permission_denied_clear_error_message(
        self,
        vm_test_node: VMNodeInfo,
    ) -> None:
        """Error message clearly indicates permission problem."""
        # Deploy the permission-denied project
        result = run_deploy_project(
            "error-scenarios", vm_test_node, "vm-node", "permission-denied"
        )

        # Should fail
        assert result.returncode != 0

        # Verify error message indicates permission issue
        combined_output = (result.stdout + result.stderr).lower()
        # Check for various permission-related error indicators
        permission_indicators = [
            "permission",
            "denied",
            "access",
            "cannot create",
            "failed to create",
            "operation not permitted",
        ]
        has_permission_indicator = any(
            indicator in combined_output for indicator in permission_indicators
        )
        assert has_permission_indicator, \
            f"Expected permission-related error message, got: {result.stdout}\n{result.stderr}"
