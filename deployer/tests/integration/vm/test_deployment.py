"""
Deployment integration tests using VM fixtures.

Tests the full deployment flow: fresh deploy → update → rollback.
Uses project-v1, project-v2, and project-v2-broken fixtures.

These tests run deployments via `docker exec deployer ...` to test the actual
built Docker image, not just the code. This catches issues like missing
dependencies in the production image.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Iterator

import pytest

from .fixtures import VMNodeInfo


# Container paths - repo is copied to /deploy via docker cp
DEPLOYER_CONTAINER = "deployer-test"
CONTAINER_FIXTURES_DIR = "/deploy/deployer/tests/integration/vm/fixtures"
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


def run_deploy(
    fixture_name: str,
    vm: VMNodeInfo,
    node: str = "vm-node",
    project: str = "testapp",
) -> subprocess.CompletedProcess[str]:
    """
    Run homelab-deploy against a fixture via docker exec.

    The deployer container is started by vm-test.sh with:
    - Repo mounted at /deploy
    - SSH keys mounted at /ssh_keys
    - Host networking for VM access
    """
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
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )


@pytest.fixture(scope="module")
def zfs_pool(vm_test_node: VMNodeInfo) -> Iterator[str]:
    """Create a ZFS pool for deployment tests."""
    pool_name = "testpool"

    # Destroy if exists from previous run
    result = run_ssh_cmd(vm_test_node, f"sudo zpool list {pool_name} 2>/dev/null")
    if result.returncode == 0:
        run_ssh_cmd(vm_test_node, f"sudo zpool destroy -f {pool_name}")

    # Create pool
    result = run_ssh_cmd(vm_test_node, f"sudo zpool create {pool_name} /dev/vdb")
    if result.returncode != 0:
        pytest.fail(f"Failed to create ZFS pool: {result.stderr}")

    # Note: Deployer creates ZFS datasets for deployment path automatically
    # Don't create /testpool/deployments as a directory - it conflicts with ZFS dataset

    yield pool_name

    # Cleanup
    # Stop any running containers first
    run_ssh_cmd(vm_test_node, "docker rm -f testapp-web testapp-api 2>/dev/null || true")
    run_ssh_cmd(vm_test_node, f"sudo zpool destroy -f {pool_name}")


@pytest.fixture
def clean_containers(vm_test_node: VMNodeInfo) -> Iterator[None]:
    """Ensure containers are cleaned up before/after test."""
    # Cleanup before
    run_ssh_cmd(vm_test_node, "docker rm -f testapp-web testapp-api 2>/dev/null || true")
    yield
    # Cleanup after
    run_ssh_cmd(vm_test_node, "docker rm -f testapp-web testapp-api 2>/dev/null || true")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.deployment
class TestFreshDeployment:
    """Test fresh deployment to empty environment."""

    def test_deploy_fresh_zfs(
        self,
        vm_test_node: VMNodeInfo,
        zfs_pool: str,
        clean_containers: None,
    ) -> None:
        """Fresh deployment creates ZFS dataset and healthy containers."""
        # Deploy v1
        result = run_deploy("project-v1", vm_test_node)

        # Should succeed
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify ZFS dataset created
        result = run_ssh_cmd(vm_test_node, f"sudo zfs list {zfs_pool}/testapp-data")
        assert result.returncode == 0, "ZFS dataset not created"

        # Verify compression property
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo zfs get -H -o value compression {zfs_pool}/testapp-data"
        )
        assert result.stdout.strip() == "lz4", "Compression not set"

        # Verify containers running
        result = run_ssh_cmd(vm_test_node, "docker ps --format '{{.Names}}'")
        assert "testapp-web" in result.stdout, "web container not running"
        assert "testapp-api" in result.stdout, "api container not running"

        # Verify containers healthy
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' testapp-web"
        )
        assert result.stdout.strip() == "healthy", f"web not healthy: {result.stdout}"

        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' testapp-api"
        )
        assert result.stdout.strip() == "healthy", f"api not healthy: {result.stdout}"

        # Verify snapshot created
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo zfs list -t snapshot -H -o name {zfs_pool}/testapp-data"
        )
        assert "deploy-" in result.stdout, "No deploy snapshot created"

        # Verify content served
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8080/")
        assert "Version 1" in result.stdout, f"Wrong content: {result.stdout}"

        # Verify API response
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8081/")
        assert "v1-healthy" in result.stdout, f"Wrong API response: {result.stdout}"


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.deployment
class TestUpdateDeployment:
    """Test updating an existing deployment."""

    def test_update_zfs(
        self,
        vm_test_node: VMNodeInfo,
        zfs_pool: str,
        clean_containers: None,
    ) -> None:
        """Update deployment changes content and creates new snapshot."""
        # Deploy v1 first
        result = run_deploy("project-v1", vm_test_node)
        assert result.returncode == 0, f"v1 deploy failed: {result.stderr}"

        # Write marker to ZFS dataset to verify it persists
        run_ssh_cmd(vm_test_node, f"echo 'v1-marker' > /{zfs_pool}/testapp-data/marker.txt")

        # Get initial snapshot count
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo zfs list -t snapshot -H {zfs_pool}/testapp-data | wc -l"
        )
        initial_snapshots = int(result.stdout.strip())

        # Deploy v2
        result = run_deploy("project-v2", vm_test_node)
        assert result.returncode == 0, f"v2 deploy failed: {result.stderr}\n{result.stdout}"

        # Debug: check what's actually on disk vs served
        file_result = run_ssh_cmd(vm_test_node, f"cat /{zfs_pool}/testapp/html/index.html")
        container_result = run_ssh_cmd(vm_test_node, "docker inspect --format='{{.Created}}' testapp-web")
        curl_result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8080/")

        # Verify content updated
        assert "Version 2" in curl_result.stdout, (
            f"Content not updated.\n"
            f"File on disk: {file_result.stdout}\n"
            f"Container created: {container_result.stdout}\n"
            f"Curl response: {curl_result.stdout}"
        )

        # Verify API updated
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8081/")
        assert "v2-healthy" in result.stdout, f"API not updated: {result.stdout}"

        # Verify new snapshot created
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo zfs list -t snapshot -H {zfs_pool}/testapp-data | wc -l"
        )
        new_snapshots = int(result.stdout.strip())
        assert new_snapshots > initial_snapshots, "No new snapshot created"

        # Verify marker file still exists (data preserved)
        result = run_ssh_cmd(vm_test_node, f"cat /{zfs_pool}/testapp-data/marker.txt")
        assert "v1-marker" in result.stdout, "Data not preserved during update"

        # Verify containers still healthy
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' testapp-web"
        )
        assert result.stdout.strip() == "healthy"


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.deployment
class TestRollbackDeployment:
    """Test automatic rollback on healthcheck failure."""

    def test_rollback_zfs(
        self,
        vm_test_node: VMNodeInfo,
        zfs_pool: str,
        clean_containers: None,
    ) -> None:
        """Failed healthcheck triggers rollback to previous state."""
        # Deploy v1 (healthy baseline)
        result = run_deploy("project-v1", vm_test_node)
        assert result.returncode == 0, f"v1 deploy failed: {result.stderr}"

        # Write marker to verify rollback restores data
        run_ssh_cmd(vm_test_node, f"echo 'pre-broken' > /{zfs_pool}/testapp-data/marker.txt")

        # Verify v1 is healthy
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8080/")
        assert "Version 1" in result.stdout

        # Record pre-broken image digest for web
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.Image}}' testapp-web"
        )
        v1_image = result.stdout.strip()

        # Deploy v2-broken (healthcheck will fail)
        result = run_deploy("project-v2-broken", vm_test_node)

        # Deployment should fail (non-zero exit) due to healthcheck failure
        assert result.returncode != 0, "Broken deployment should fail"
        assert "healthcheck" in result.stdout.lower() or "rollback" in result.stdout.lower(), \
            f"Expected healthcheck/rollback message: {result.stdout}"

        # After rollback, containers should be back to v1 state
        # Give a moment for rollback to complete
        import time
        time.sleep(2)

        # Verify content rolled back to v1
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8080/")
        assert "Version 1" in result.stdout, f"Content not rolled back: {result.stdout}"

        # Verify API rolled back
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8081/")
        assert "v1-healthy" in result.stdout, f"API not rolled back: {result.stdout}"

        # Verify marker file restored (ZFS rollback worked)
        result = run_ssh_cmd(vm_test_node, f"cat /{zfs_pool}/testapp-data/marker.txt")
        assert "pre-broken" in result.stdout, f"ZFS data not rolled back: {result.stdout}"

        # Verify image rolled back
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.Image}}' testapp-web"
        )
        assert result.stdout.strip() == v1_image, "Docker image not rolled back"
