"""
Multi-backend integration tests using VM fixtures.

Tests deployment across all three storage backends (ZFS, Btrfs, directories)
with comprehensive validation of:
- Storage manager preparation (datasets, subvolumes, directories)
- Multi-container deployments with dependencies
- Environment variable cascade (global -> node -> project)
- Service filtering via services array
- Disabled project skipping
- SSH-based healthchecks
- ZFS/Btrfs snapshots and properties

These tests run deployments via `docker exec deployer ...` to test the actual
built Docker image, not just the code.
"""

from __future__ import annotations

import os
import subprocess
from typing import Iterator

import pytest

from .fixtures import VMNodeInfo


# Container paths - repo is copied to /deploy via docker cp
# Container name is namespaced to allow parallel CI + local runs
VM_NAMESPACE = os.environ.get("VM_NAMESPACE", "ci")
DEPLOYER_CONTAINER = f"deployer-test-{VM_NAMESPACE}"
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


def run_deploy_node(
    fixture_name: str,
    vm: VMNodeInfo,
    node: str = "vm-node",
) -> subprocess.CompletedProcess[str]:
    """
    Run homelab-deploy deploy node against a fixture via docker exec.

    Deploys all enabled projects in the node.
    """
    container_base_dir = f"{CONTAINER_FIXTURES_DIR}/{fixture_name}"

    return subprocess.run(
        [
            "docker", "exec",
            DEPLOYER_CONTAINER,
            "homelab-deploy",
            "deploy", "node",
            node,
            "--base-dir", container_base_dir,
            "--ssh-key", CONTAINER_SSH_KEY,
            "--no-strict-host-check",
            "--host", vm.host,
            "--port", str(vm.port),
        ],
        capture_output=True,
        text=True,
        timeout=300,  # 5 min for full node deployment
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
def zfs_pool(vm_test_node: VMNodeInfo) -> Iterator[str]:
    """Create a ZFS pool for multi-backend tests."""
    pool_name = "testpool"

    # Destroy if exists from previous run
    result = run_ssh_cmd(vm_test_node, f"sudo zpool list {pool_name} 2>/dev/null")
    if result.returncode == 0:
        run_ssh_cmd(vm_test_node, f"sudo zpool destroy -f {pool_name}")

    # Create pool
    result = run_ssh_cmd(vm_test_node, f"sudo zpool create {pool_name} /dev/vdb")
    if result.returncode != 0:
        pytest.fail(f"Failed to create ZFS pool: {result.stderr}")

    yield pool_name

    # Cleanup - stop containers first
    run_ssh_cmd(vm_test_node, "docker rm -f $(docker ps -aq) 2>/dev/null || true")
    run_ssh_cmd(vm_test_node, f"sudo zpool destroy -f {pool_name}")


@pytest.fixture(scope="module")
def btrfs_mount(vm_test_node: VMNodeInfo) -> Iterator[str]:
    """Create a btrfs filesystem for multi-backend tests."""
    mount_point = "/testbtrfs"

    # Unmount if already mounted
    run_ssh_cmd(vm_test_node, f"sudo umount {mount_point} 2>/dev/null || true")

    # Format with btrfs
    result = run_ssh_cmd(vm_test_node, "sudo mkfs.btrfs -f /dev/vdc")
    if result.returncode != 0:
        pytest.fail(f"Failed to format btrfs: {result.stderr}")

    # Create mount point and mount
    run_ssh_cmd(vm_test_node, f"sudo mkdir -p {mount_point}")
    result = run_ssh_cmd(vm_test_node, f"sudo mount /dev/vdc {mount_point}")
    if result.returncode != 0:
        pytest.fail(f"Failed to mount btrfs: {result.stderr}")

    # Make writable
    run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {mount_point}")

    yield mount_point

    # Cleanup
    run_ssh_cmd(vm_test_node, f"sudo umount {mount_point}")


@pytest.fixture(scope="module")
def dir_base(vm_test_node: VMNodeInfo) -> Iterator[str]:
    """Create base directory for plain directory tests."""
    base_path = "/tmp/test-deploy"

    # Clean up if exists
    run_ssh_cmd(vm_test_node, f"sudo rm -rf {base_path}")
    run_ssh_cmd(vm_test_node, f"sudo mkdir -p {base_path}")
    run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {base_path}")

    yield base_path

    # Cleanup
    run_ssh_cmd(vm_test_node, f"sudo rm -rf {base_path}")


@pytest.fixture
def clean_containers(vm_test_node: VMNodeInfo) -> Iterator[None]:
    """Ensure containers are cleaned up before/after test."""
    # Cleanup before - stop all test containers
    containers = [
        "zfs-basic-web", "zfs-webapp-nginx", "zfs-webapp-redis",
        "btrfs-basic-web", "btrfs-webapp-nginx", "btrfs-webapp-redis",
        "dir-basic-web", "dir-webapp-nginx", "dir-webapp-redis",
        "service-filter-api", "service-filter-worker", "service-filter-debug",
        "disabled-shouldnt-run", "healthcheck-ssh-app",
    ]
    for container in containers:
        run_ssh_cmd(vm_test_node, f"docker rm -f {container} 2>/dev/null || true")
    yield
    # Cleanup after
    for container in containers:
        run_ssh_cmd(vm_test_node, f"docker rm -f {container} 2>/dev/null || true")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.deployment
class TestMultiBackendDeployment:
    """Test deploying all backends in a single node deployment."""

    def test_deploy_all_backends(
        self,
        vm_test_node: VMNodeInfo,
        zfs_pool: str,
        btrfs_mount: str,
        dir_base: str,
        clean_containers: None,
    ) -> None:
        """Deploy all enabled projects across ZFS, Btrfs, and directory backends."""
        # Deploy entire node
        result = run_deploy_node("multi-backend", vm_test_node)

        # Should succeed
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify all expected containers are running
        result = run_ssh_cmd(vm_test_node, "docker ps --format '{{.Names}}'")
        running = result.stdout

        # ZFS containers
        assert "zfs-basic-web" in running, "ZFS basic web not running"
        assert "zfs-webapp-nginx" in running, "ZFS webapp nginx not running"
        assert "zfs-webapp-redis" in running, "ZFS webapp redis not running"

        # Btrfs containers
        assert "btrfs-basic-web" in running, "Btrfs basic web not running"
        assert "btrfs-webapp-nginx" in running, "Btrfs webapp nginx not running"
        assert "btrfs-webapp-redis" in running, "Btrfs webapp redis not running"

        # Directory containers
        assert "dir-basic-web" in running, "Dir basic web not running"
        assert "dir-webapp-nginx" in running, "Dir webapp nginx not running"
        assert "dir-webapp-redis" in running, "Dir webapp redis not running"

        # Service filter containers (only api and worker, NOT debug)
        assert "service-filter-api" in running, "Service filter api not running"
        assert "service-filter-worker" in running, "Service filter worker not running"
        assert "service-filter-debug" not in running, "Debug service should be filtered"

        # Healthcheck SSH container
        assert "healthcheck-ssh-app" in running, "Healthcheck SSH app not running"

        # Disabled container should NOT be running
        assert "disabled-shouldnt-run" not in running, "Disabled container should not run"


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.zfs
class TestZFSBackend:
    """Test ZFS-specific deployment features."""

    def test_zfs_basic_deployment(
        self,
        vm_test_node: VMNodeInfo,
        zfs_pool: str,
        clean_containers: None,
    ) -> None:
        """Deploy basic ZFS project and verify dataset creation."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "zfs-basic")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify ZFS dataset created
        result = run_ssh_cmd(vm_test_node, f"sudo zfs list {zfs_pool}/zfs-basic")
        assert result.returncode == 0, "ZFS dataset not created"

        # Verify compression property
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo zfs get -H -o value compression {zfs_pool}/zfs-basic"
        )
        assert result.stdout.strip() == "lz4", "Compression not set"

        # Verify container healthy
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' zfs-basic-web"
        )
        assert result.stdout.strip() == "healthy", f"Container not healthy: {result.stdout}"

        # Verify HTTP response
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8100/")
        assert result.returncode == 0, f"HTTP request failed: {result.stderr}"

    def test_zfs_webapp_nested_datasets(
        self,
        vm_test_node: VMNodeInfo,
        zfs_pool: str,
        clean_containers: None,
    ) -> None:
        """Deploy ZFS webapp with nested datasets and verify hierarchy."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "zfs-webapp")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify parent dataset
        result = run_ssh_cmd(vm_test_node, f"sudo zfs list {zfs_pool}/zfs-webapp")
        assert result.returncode == 0, "Parent ZFS dataset not created"

        # Verify child dataset with different properties
        result = run_ssh_cmd(vm_test_node, f"sudo zfs list {zfs_pool}/zfs-webapp/redis-data")
        assert result.returncode == 0, "Child ZFS dataset not created"

        # Verify recordsize on redis-data
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo zfs get -H -o value recordsize {zfs_pool}/zfs-webapp/redis-data"
        )
        assert result.stdout.strip() == "16K", f"recordsize not 16K: {result.stdout}"

        # Verify different ownership
        result = run_ssh_cmd(vm_test_node, f"stat -c '%U:%G' /{zfs_pool}/zfs-webapp")
        assert result.stdout.strip() == "deploy:deploy", "Parent ownership incorrect"

        result = run_ssh_cmd(vm_test_node, f"stat -c '%u:%g' /{zfs_pool}/zfs-webapp/redis-data")
        assert result.stdout.strip() == "999:999", "Redis data ownership incorrect"

        # Verify both containers healthy
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' zfs-webapp-nginx"
        )
        assert result.stdout.strip() == "healthy"

        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' zfs-webapp-redis"
        )
        assert result.stdout.strip() == "healthy"

        # Verify HTML content served
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8110/")
        assert "ZFS Multi-Container Deployment" in result.stdout

    def test_zfs_snapshots_created(
        self,
        vm_test_node: VMNodeInfo,
        zfs_pool: str,
        clean_containers: None,
    ) -> None:
        """Verify ZFS snapshots are created for webapp project."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "zfs-webapp")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}"

        # Verify snapshot created
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo zfs list -t snapshot -H -o name {zfs_pool}/zfs-webapp"
        )
        assert "deploy-" in result.stdout, f"No deploy snapshot created: {result.stdout}"


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
class TestBtrfsBackend:
    """Test Btrfs-specific deployment features."""

    def test_btrfs_basic_deployment(
        self,
        vm_test_node: VMNodeInfo,
        btrfs_mount: str,
        clean_containers: None,
    ) -> None:
        """Deploy basic Btrfs project and verify subvolume creation."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "btrfs-basic")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify Btrfs subvolume created
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo btrfs subvolume show {btrfs_mount}/btrfs-basic"
        )
        assert result.returncode == 0, "Btrfs subvolume not created"

        # Verify container healthy
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' btrfs-basic-web"
        )
        assert result.stdout.strip() == "healthy"

        # Verify HTTP response
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8200/")
        assert result.returncode == 0

    def test_btrfs_webapp_nested_subvolumes(
        self,
        vm_test_node: VMNodeInfo,
        btrfs_mount: str,
        clean_containers: None,
    ) -> None:
        """Deploy Btrfs webapp with nested subvolumes."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "btrfs-webapp")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify parent subvolume
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo btrfs subvolume show {btrfs_mount}/btrfs-webapp"
        )
        assert result.returncode == 0, "Parent subvolume not created"

        # Verify child subvolume
        result = run_ssh_cmd(
            vm_test_node,
            f"sudo btrfs subvolume show {btrfs_mount}/btrfs-webapp/redis-data"
        )
        assert result.returncode == 0, "Child subvolume not created"

        # Verify different ownership
        result = run_ssh_cmd(
            vm_test_node,
            f"stat -c '%U:%G' {btrfs_mount}/btrfs-webapp"
        )
        assert result.stdout.strip() == "deploy:deploy"

        result = run_ssh_cmd(
            vm_test_node,
            f"stat -c '%u:%g' {btrfs_mount}/btrfs-webapp/redis-data"
        )
        assert result.stdout.strip() == "999:999"

        # Verify both containers healthy
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' btrfs-webapp-nginx"
        )
        assert result.stdout.strip() == "healthy"

        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' btrfs-webapp-redis"
        )
        assert result.stdout.strip() == "healthy"

        # Verify HTML content
        result = run_ssh_cmd(vm_test_node, "curl -s http://localhost:8210/")
        assert "Btrfs Multi-Container Deployment" in result.stdout


@pytest.mark.integration
@pytest.mark.vm
class TestDirectoryBackend:
    """Test directory storage backend deployment."""

    def test_dir_basic_deployment(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
        clean_containers: None,
    ) -> None:
        """Deploy basic directory project."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "dir-basic")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify directory created
        result = run_ssh_cmd(vm_test_node, f"test -d {dir_base}/dir-basic && echo ok")
        assert "ok" in result.stdout, "Directory not created"

        # Verify ownership
        result = run_ssh_cmd(vm_test_node, f"stat -c '%U:%G' {dir_base}/dir-basic")
        assert result.stdout.strip() == "deploy:deploy"

        # Verify container healthy
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' dir-basic-web"
        )
        assert result.stdout.strip() == "healthy"

    def test_dir_webapp_nested_directories(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
        clean_containers: None,
    ) -> None:
        """Deploy directory webapp with nested directories."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "dir-webapp")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify parent directory
        result = run_ssh_cmd(vm_test_node, f"test -d {dir_base}/dir-webapp && echo ok")
        assert "ok" in result.stdout

        # Verify child directory
        result = run_ssh_cmd(vm_test_node, f"test -d {dir_base}/dir-webapp/redis-data && echo ok")
        assert "ok" in result.stdout

        # Verify different ownership
        result = run_ssh_cmd(vm_test_node, f"stat -c '%u:%g' {dir_base}/dir-webapp/redis-data")
        assert result.stdout.strip() == "999:999"

        # Verify both containers healthy
        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' dir-webapp-nginx"
        )
        assert result.stdout.strip() == "healthy"

        result = run_ssh_cmd(
            vm_test_node,
            "docker inspect --format='{{.State.Health.Status}}' dir-webapp-redis"
        )
        assert result.stdout.strip() == "healthy"


@pytest.mark.integration
@pytest.mark.vm
class TestEnvVarCascade:
    """Test environment variable cascade: global -> node -> project."""

    def test_env_cascade_in_container(
        self,
        vm_test_node: VMNodeInfo,
        zfs_pool: str,
        clean_containers: None,
    ) -> None:
        """Verify environment variables cascade correctly into containers."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "zfs-basic")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}"

        # Check env vars inside container
        result = run_ssh_cmd(
            vm_test_node,
            "docker exec zfs-basic-web env"
        )
        env_output = result.stdout

        # Global var should be present
        assert "GLOBAL_VAR=from-global" in env_output, f"GLOBAL_VAR not set: {env_output}"

        # Node var should be present
        assert "NODE_VAR=from-node" in env_output, f"NODE_VAR not set: {env_output}"

        # Project var should be present
        assert "PROJECT_VAR=from-zfs-basic" in env_output, f"PROJECT_VAR not set: {env_output}"

        # Cascade test - project should override
        assert "CASCADE_TEST=project-overrides-all" in env_output, \
            f"CASCADE_TEST wrong value: {env_output}"


@pytest.mark.integration
@pytest.mark.vm
class TestServiceFiltering:
    """Test selective service deployment via services array."""

    def test_services_array_filters_correctly(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
        clean_containers: None,
    ) -> None:
        """Verify only specified services are deployed."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "service-filter")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Check running containers
        result = run_ssh_cmd(vm_test_node, "docker ps --format '{{.Names}}'")
        running = result.stdout

        # api and worker should be running
        assert "service-filter-api" in running
        assert "service-filter-worker" in running

        # debug should NOT be running (filtered out)
        assert "service-filter-debug" not in running, \
            "Debug service should be filtered by services array"


@pytest.mark.integration
@pytest.mark.vm
class TestDisabledProjects:
    """Test that disabled projects are skipped."""

    def test_disabled_project_not_deployed(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
        clean_containers: None,
    ) -> None:
        """Verify disabled project is not deployed."""
        # Deploy entire node
        result = run_deploy_node("multi-backend", vm_test_node)

        # Check output mentions skipping
        assert "disabled-app" not in result.stdout or "skip" in result.stdout.lower() or \
               "disabled" in result.stdout.lower(), \
            "Disabled project should be mentioned as skipped"

        # Verify container is NOT running
        result = run_ssh_cmd(vm_test_node, "docker ps -a --format '{{.Names}}'")
        assert "disabled-shouldnt-run" not in result.stdout, \
            "Disabled container should not exist"


@pytest.mark.integration
@pytest.mark.vm
class TestSSHHealthcheck:
    """Test SSH-based healthcheck functionality."""

    def test_ssh_healthcheck_success(
        self,
        vm_test_node: VMNodeInfo,
        dir_base: str,
        clean_containers: None,
    ) -> None:
        """Verify SSH healthcheck passes when health file exists."""
        result = run_deploy_project("multi-backend", vm_test_node, "vm-node", "healthcheck-ssh")
        assert result.returncode == 0, f"Deploy failed: {result.stderr}\n{result.stdout}"

        # Verify container is running
        result = run_ssh_cmd(
            vm_test_node,
            "docker ps --format '{{.Names}}' | grep healthcheck-ssh-app"
        )
        assert "healthcheck-ssh-app" in result.stdout

        # Verify health file was created by container
        result = run_ssh_cmd(
            vm_test_node,
            f"cat {dir_base}/healthcheck-ssh/data/health"
        )
        assert "ok" in result.stdout, "Health file should contain 'ok'"
