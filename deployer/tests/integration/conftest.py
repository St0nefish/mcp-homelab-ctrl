"""Pytest configuration and fixtures for integration tests."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, TYPE_CHECKING

if TYPE_CHECKING:
    from deployer.ssh import SSHClient

import pytest


@dataclass
class NodeInfo:
    """Information about the test node (VM or container)."""

    host: str
    user: str
    port: int
    ssh_key_path: Path


# Directory paths
INTEGRATION_DIR = Path(__file__).parent
FIXTURES_DIR = INTEGRATION_DIR.parent / "fixtures"


def _wait_for_ssh(host: str, port: int, key_path: Path, timeout: int = 60) -> bool:
    """Wait for SSH to be available."""
    start_time = time.time()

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
                    f"deploy@{host}",
                    "echo",
                    "ready",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )

            if result.returncode == 0 and "ready" in result.stdout:
                return True

        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass

        time.sleep(2)

    return False


@pytest.fixture(scope="session")
def test_node() -> Iterator[NodeInfo]:
    """
    Provide test node connection info for integration testing.

    Checks for VM environment variables first (VM_GUEST_ADDR, etc.),
    then falls back to TEST_NODE_HOST for legacy compatibility.

    When running via 'make vm-pytest', VM env vars are set and tests
    run against the QEMU VM which has Docker, SSH, ZFS, and btrfs.
    """
    # Check for VM test environment (preferred - set by vm-test.sh / docker-compose)
    vm_host = os.environ.get("VM_GUEST_ADDR")
    vm_port = os.environ.get("VM_GUEST_PORT")
    vm_user = os.environ.get("VM_GUEST_USER")
    vm_ssh_key = os.environ.get("VM_GUEST_SSH_KEY")

    if all([vm_host, vm_port, vm_user, vm_ssh_key]):
        ssh_key_path = Path(vm_ssh_key)  # type: ignore[arg-type]
        if not ssh_key_path.exists():
            raise RuntimeError(f"VM SSH key not found: {ssh_key_path}")

        node_info = NodeInfo(
            host=vm_host,  # type: ignore[arg-type]
            user=vm_user,  # type: ignore[arg-type]
            port=int(vm_port),  # type: ignore[arg-type]
            ssh_key_path=ssh_key_path,
        )
        print(f"\nUsing VM test node: {node_info.host}:{node_info.port}")

        if not _wait_for_ssh(node_info.host, node_info.port, ssh_key_path):
            raise RuntimeError("SSH failed to become available on VM")

        yield node_info
        return

    # Legacy: check for external test node (TEST_NODE_HOST)
    external_host = os.environ.get("TEST_NODE_HOST")
    if external_host:
        ssh_key_path = Path(os.environ.get("SSH_KEY_PATH", "/tmp/ssh_keys/id_rsa"))
        node_info = NodeInfo(
            host=external_host,
            user=os.environ.get("TEST_NODE_USER", "deploy"),
            port=int(os.environ.get("TEST_NODE_PORT", "22")),
            ssh_key_path=ssh_key_path,
        )
        print(f"\nUsing external test node: {node_info.host}:{node_info.port}")

        if not _wait_for_ssh(node_info.host, node_info.port, ssh_key_path):
            raise RuntimeError("SSH failed to become available on external node")

        yield node_info
        return

    # No external node configured - skip (DinD fallback removed)
    pytest.skip(
        "No test node configured. Set VM_GUEST_ADDR/VM_GUEST_PORT/VM_GUEST_USER/VM_GUEST_SSH_KEY "
        "or run via 'make vm-pytest'."
    )


@pytest.fixture
def ssh_env(test_node: NodeInfo) -> dict[str, str]:
    """
    Provide SSH environment variables for subprocess calls.

    Returns environment dict with SSH options for non-interactive testing.
    """
    return {
        **os.environ,
        "SSH_AUTH_SOCK": "",  # Disable SSH agent
    }


@pytest.fixture
def ssh_options(test_node: NodeInfo) -> list[str]:
    """
    Provide common SSH options for testing.

    Returns list of SSH command options.
    """
    return [
        "-i",
        str(test_node.ssh_key_path),
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ConnectTimeout=10",
    ]


@pytest.fixture
def test_fixtures_dir(tmp_path: Path) -> Path:
    """
    Copy test fixtures to a temporary directory.

    Returns path to the temporary fixtures directory structured
    like a homelab deployment repository. Always copies to tmp_path
    so tests can modify fixtures as needed.
    """
    # Determine source fixtures path
    vm_host = os.environ.get("VM_GUEST_ADDR")
    if vm_host:
        # Inside container, fixtures are at /app/deployer/tests/fixtures
        source_fixtures = Path("/app/deployer/tests/fixtures")
    else:
        source_fixtures = FIXTURES_DIR

    # Always copy to tmp_path so tests can modify
    nodes_dir = tmp_path / "nodes"
    shutil.copytree(source_fixtures / "nodes" / "test-node", nodes_dir / "test-node")

    return tmp_path


@pytest.fixture
def ssh_client_factory(test_node: NodeInfo) -> Iterator[Callable[[], "SSHClient"]]:
    """
    Factory fixture for creating SSHClient instances with proper test configuration.

    Returns a function that creates SSHClient instances configured for the test node.
    """
    from deployer.ssh import SSHClient

    clients: list[SSHClient] = []

    def create_client() -> SSHClient:
        client = SSHClient(
            test_node.host,
            test_node.user,
            test_node.port,
            identity_file=test_node.ssh_key_path,
            strict_host_checking=False,
        )
        clients.append(client)
        return client

    yield create_client

    # Clean up all created clients
    for client in clients:
        client.close()


@pytest.fixture
def cleanup_remote_containers(test_node: NodeInfo, ssh_options: list[str]) -> Iterator[None]:
    """
    Cleanup any containers created during tests.

    Runs after each test to ensure clean state.
    """
    yield

    # Stop and remove all containers on the test node
    try:
        subprocess.run(
            [
                "ssh",
                *ssh_options,
                "-p",
                str(test_node.port),
                f"{test_node.user}@{test_node.host}",
                "docker rm -f $(docker ps -aq) 2>/dev/null || true",
            ],
            capture_output=True,
            timeout=30,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        pass  # Ignore cleanup errors


# =============================================================================
# VM-based test fixtures (for ZFS/btrfs testing)
# =============================================================================

# Import VM fixture for tests that need real filesystems
# Usage: @pytest.mark.zfs or @pytest.mark.btrfs tests use vm_test_node
try:
    from deployer.tests.integration.vm.fixtures import vm_test_node  # noqa: F401
except ImportError:
    # VM fixtures may not be available in all environments (e.g., CI without KVM)
    pass


def pytest_configure(config: pytest.Config) -> None:
    """Register custom pytest markers."""
    config.addinivalue_line(
        "markers",
        "zfs: mark test as requiring ZFS filesystem support (runs on VM, not DinD)",
    )
    config.addinivalue_line(
        "markers",
        "btrfs: mark test as requiring btrfs filesystem support (runs on VM, not DinD)",
    )
    config.addinivalue_line(
        "markers",
        "vm: mark test as requiring a real VM (not Docker container)",
    )


def _validate_vm_infrastructure() -> None:
    """
    Validate critical VM infrastructure before running any tests.

    Fails fast if:
    - VM environment variables are not set
    - SSH key doesn't exist
    - Cannot connect to VM via SSH
    - Docker is not available on VM
    - ZFS/btrfs filesystems are not ready

    This runs once at session start to avoid wasting time on broken infra.
    """
    import sys

    # Check environment variables
    vm_host = os.environ.get("VM_GUEST_ADDR")
    vm_port = os.environ.get("VM_GUEST_PORT")
    vm_user = os.environ.get("VM_GUEST_USER")
    vm_ssh_key = os.environ.get("VM_GUEST_SSH_KEY")

    if not all([vm_host, vm_port, vm_user, vm_ssh_key]):
        # Not running in VM mode, skip validation
        return

    print("\n" + "=" * 60)
    print("VALIDATING VM INFRASTRUCTURE")
    print("=" * 60)

    ssh_key_path = Path(vm_ssh_key)  # type: ignore[arg-type]
    port = int(vm_port)  # type: ignore[arg-type]

    # Check SSH key exists
    print(f"\n[1/4] Checking SSH key: {ssh_key_path}")
    if not ssh_key_path.exists():
        print(f"  FAILED: SSH key not found")
        sys.exit(1)
    print("  OK")

    # Check SSH connection
    print(f"\n[2/4] Connecting to VM at {vm_host}:{port}")
    ssh_cmd = [
        "ssh", "-i", str(ssh_key_path), "-p", str(port),
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=30",
        "-o", "BatchMode=yes",
        f"{vm_user}@{vm_host}",
        "echo ready"
    ]
    try:
        result = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=15)
        if result.returncode != 0 or "ready" not in result.stdout:
            print(f"  FAILED: SSH connection failed")
            print(f"  stderr: {result.stderr}")
            sys.exit(1)
    except subprocess.TimeoutExpired:
        print(f"  FAILED: SSH connection timed out")
        sys.exit(1)
    print("  OK")

    # Check Docker is available
    print(f"\n[3/4] Checking Docker on VM")
    docker_cmd = ssh_cmd[:-1] + ["docker info --format '{{.ServerVersion}}'"]
    try:
        result = subprocess.run(docker_cmd, capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            print(f"  FAILED: Docker not available")
            print(f"  stderr: {result.stderr}")
            sys.exit(1)
        print(f"  OK (Docker {result.stdout.strip()})")
    except subprocess.TimeoutExpired:
        print(f"  FAILED: Docker check timed out")
        sys.exit(1)

    # Check ZFS is available
    print(f"\n[4/5] Checking ZFS on VM")
    zfs_cmd = ssh_cmd[:-1] + ["zpool list -H -o name 2>/dev/null || echo 'no pools'; ls /dev/vdb"]
    try:
        result = subprocess.run(zfs_cmd, capture_output=True, text=True, timeout=15)
        if result.returncode != 0 or "/dev/vdb" not in result.stdout:
            print(f"  FAILED: ZFS disk /dev/vdb not available")
            print(f"  stdout: {result.stdout}")
            print(f"  stderr: {result.stderr}")
            sys.exit(1)
        print("  OK (/dev/vdb available for ZFS)")
    except subprocess.TimeoutExpired:
        print(f"  FAILED: ZFS check timed out")
        sys.exit(1)

    # Check btrfs disk is available
    print(f"\n[5/5] Checking btrfs on VM")
    btrfs_cmd = ssh_cmd[:-1] + ["ls /dev/vdc && which mkfs.btrfs"]
    try:
        result = subprocess.run(btrfs_cmd, capture_output=True, text=True, timeout=15)
        if result.returncode != 0 or "/dev/vdc" not in result.stdout:
            print(f"  FAILED: btrfs disk /dev/vdc not available")
            print(f"  stdout: {result.stdout}")
            print(f"  stderr: {result.stderr}")
            sys.exit(1)
        print("  OK (/dev/vdc available for btrfs)")
    except subprocess.TimeoutExpired:
        print(f"  FAILED: btrfs check timed out")
        sys.exit(1)

    print("\n" + "=" * 60)
    print("VM INFRASTRUCTURE READY")
    print("=" * 60 + "\n")


def pytest_sessionstart(session: pytest.Session) -> None:
    """Validate VM infrastructure before running any tests."""
    _validate_vm_infrastructure()


# Store test durations for inline reporting
_test_durations: dict[str, float] = {}


def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo) -> None:  # type: ignore[type-arg]
    """Capture test duration after each test phase."""
    if call.when == "call":
        _test_durations[item.nodeid] = call.duration


def pytest_report_teststatus(
    report: pytest.TestReport, config: pytest.Config
) -> tuple[str, str, str] | None:
    """Add timing to test output."""
    if report.when == "call" and report.nodeid in _test_durations:
        duration = _test_durations[report.nodeid]
        if report.passed:
            return "passed", ".", f"PASSED ({duration:.1f}s)"
        elif report.failed:
            return "failed", "F", f"FAILED ({duration:.1f}s)"
    return None
