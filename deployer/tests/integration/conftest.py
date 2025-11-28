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
    """Information about the test node container."""

    host: str
    user: str
    port: int
    ssh_key_path: Path


# Directory paths
INTEGRATION_DIR = Path(__file__).parent
SSH_KEYS_DIR = INTEGRATION_DIR / "ssh_keys"
FIXTURES_DIR = INTEGRATION_DIR.parent / "fixtures"


def _generate_ssh_keys() -> Path:
    """Generate SSH key pair for testing."""
    SSH_KEYS_DIR.mkdir(exist_ok=True)

    private_key = SSH_KEYS_DIR / "id_rsa"
    public_key = SSH_KEYS_DIR / "id_rsa.pub"
    authorized_keys = SSH_KEYS_DIR / "authorized_keys"

    # Generate new key if it doesn't exist
    if not private_key.exists():
        subprocess.run(
            [
                "ssh-keygen",
                "-t",
                "rsa",
                "-b",
                "2048",
                "-f",
                str(private_key),
                "-N",
                "",  # No passphrase
                "-C",
                "test@homelab-deployer",
            ],
            check=True,
            capture_output=True,
        )

    # Create authorized_keys file
    public_key_content = public_key.read_text()
    authorized_keys.write_text(public_key_content)
    authorized_keys.chmod(0o600)

    return private_key


def _wait_for_container_healthy(container_name: str, timeout: int = 120) -> bool:
    """Wait for container to become healthy."""
    start_time = time.time()

    while time.time() - start_time < timeout:
        try:
            result = subprocess.run(
                ["docker", "inspect", "--format", "{{.State.Health.Status}}", container_name],
                capture_output=True,
                text=True,
            )

            if result.returncode == 0:
                status = result.stdout.strip()
                if status == "healthy":
                    return True
                elif status == "unhealthy":
                    # Get logs for debugging
                    logs = subprocess.run(
                        ["docker", "logs", "--tail", "50", container_name],
                        capture_output=True,
                        text=True,
                    )
                    print(f"Container unhealthy. Logs:\n{logs.stdout}\n{logs.stderr}")
                    return False

        except subprocess.CalledProcessError:
            pass

        time.sleep(2)

    return False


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

    If TEST_NODE_HOST environment variable is set, use external container
    (e.g., when running inside the integration test runner script).

    Otherwise, start a local DinD container:
    1. Generates SSH keys for authentication
    2. Starts the docker-compose test infrastructure
    3. Waits for container to be healthy
    4. Waits for SSH to be available
    5. Yields node connection info
    6. Cleans up container after tests complete
    """
    # Check if running with external test node (from run-integration-tests.sh)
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

        # Wait for SSH to be available
        if not _wait_for_ssh(node_info.host, node_info.port, ssh_key_path):
            raise RuntimeError("SSH failed to become available on external node")

        yield node_info
        return  # No cleanup needed for external node

    # Generate SSH keys for local container
    ssh_key_path = _generate_ssh_keys()

    # Change to integration directory for docker-compose
    original_dir = os.getcwd()
    os.chdir(INTEGRATION_DIR)

    try:
        # Build and start the test container
        print("\nStarting test node container...")
        subprocess.run(
            ["docker", "compose", "-f", "docker-compose.test.yml", "build"],
            check=True,
            capture_output=True,
        )

        subprocess.run(
            ["docker", "compose", "-f", "docker-compose.test.yml", "up", "-d"],
            check=True,
            capture_output=True,
        )

        # Wait for container to be healthy
        container_name = "integration-test-node-1"
        print("Waiting for container to be healthy...")
        if not _wait_for_container_healthy(container_name):
            # Try alternate container name format
            container_name = "integration_test-node_1"
            if not _wait_for_container_healthy(container_name):
                raise RuntimeError("Container failed to become healthy")

        # Wait for SSH to be available
        print("Waiting for SSH to be available...")
        node_info = NodeInfo(
            host="localhost",
            user="deploy",
            port=2222,
            ssh_key_path=ssh_key_path,
        )

        if not _wait_for_ssh(node_info.host, node_info.port, ssh_key_path):
            raise RuntimeError("SSH failed to become available")

        print("Test node ready!")
        yield node_info

    finally:
        # Cleanup
        print("\nStopping test node container...")
        subprocess.run(
            ["docker", "compose", "-f", "docker-compose.test.yml", "down", "-v"],
            capture_output=True,
        )
        os.chdir(original_dir)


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
    like a homelab deployment repository.
    """
    # When running with external node (in container), fixtures are at a fixed path
    external_host = os.environ.get("TEST_NODE_HOST")
    if external_host:
        # Inside the container, fixtures are at /workspace/deployer/tests/fixtures
        container_fixtures = Path("/workspace/deployer/tests/fixtures")
        if container_fixtures.exists():
            return container_fixtures

    # Create nodes directory structure
    nodes_dir = tmp_path / "nodes"

    # Copy test-node fixtures (fixtures are under nodes/test-node)
    shutil.copytree(FIXTURES_DIR / "nodes" / "test-node", nodes_dir / "test-node")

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
