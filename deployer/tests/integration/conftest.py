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

    Checks for VM environment variables first (VM_TEST_HOST, etc.),
    then falls back to TEST_NODE_HOST for legacy compatibility.

    When running via 'make vm-pytest', VM env vars are set and tests
    run against the QEMU VM which has Docker, SSH, ZFS, and btrfs.
    """
    # Check for VM test environment (preferred - set by vm-test.sh / docker-compose)
    vm_host = os.environ.get("VM_TEST_HOST")
    vm_port = os.environ.get("VM_TEST_PORT")
    vm_user = os.environ.get("VM_TEST_USER")
    vm_ssh_key = os.environ.get("VM_TEST_SSH_KEY")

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
        "No test node configured. Set VM_TEST_HOST/VM_TEST_PORT/VM_TEST_USER/VM_TEST_SSH_KEY "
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
    vm_host = os.environ.get("VM_TEST_HOST")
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
