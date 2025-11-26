"""Command-line interface using Click."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import click

from .config import NodeConfig, NodeName, ProjectName
from .deployment import Deployer
from .node_deployment import NodeDeployer
from .output import log_error, log_info, log_step, log_success
from .ssh import SSHClient
from .validation import ComposeValidator


@click.group()
@click.version_option(version="0.1.0", prog_name="homelab-deploy")
def cli() -> None:
    """Homelab deployment tools."""
    pass


@cli.group()
def deploy() -> None:
    """Deployment commands."""
    pass


@deploy.command(name="project")
@click.argument("node", type=str)
@click.argument("project", type=str)
@click.option(
    "--mode",
    type=click.Choice(["fast", "blue-green"]),
    default="fast",
    help="Deployment mode",
)
@click.option(
    "--pull/--no-pull",
    default=None,
    help="Pull latest images before deploying (default: use project config)",
)
def deploy_project(node: str, project: str, mode: str, pull: bool | None) -> None:
    """
    Deploy a single project.

    Examples:
        homelab-deploy deploy project charlie media
        homelab-deploy deploy project alpha admin --mode blue-green
        homelab-deploy deploy project charlie media --no-pull
    """
    node_name = NodeName(node)
    project_name = ProjectName(project)

    deployer = Deployer(node_name, project_name)

    if mode == "fast":
        deployer.deploy(mode="fast", pull_override=pull)
    elif mode == "blue-green":
        deployer.deploy(mode="blue-green", pull_override=pull)


@deploy.command(name="node")
@click.argument("node", type=str)
@click.option(
    "--pull/--no-pull",
    default=None,
    help="Pull latest images before deploying (default: use project config)",
)
def deploy_node(node: str, pull: bool | None) -> None:
    """
    Deploy all enabled projects on a node.

    Examples:
        homelab-deploy deploy node charlie
        homelab-deploy deploy node alpha
        homelab-deploy deploy node charlie --no-pull
    """
    node_name = NodeName(node)

    deployer = NodeDeployer(node_name)
    deployer.deploy_all(pull_override=pull)


@cli.command()
@click.argument("node", type=str)
@click.argument("project", type=str)
def validate(node: str, project: str) -> None:
    """
    Validate docker-compose file.

    Examples:
        homelab-deploy validate charlie media
    """
    node_name = NodeName(node)
    project_name = ProjectName(project)

    validator = ComposeValidator(node_name, project_name)
    validator.validate()


@cli.command(name="unlock-secrets")
@click.option(
    "--key",
    envvar="GIT_CRYPT_KEY",
    required=True,
    help="Base64-encoded git-crypt key (or set GIT_CRYPT_KEY env var).",
)
def unlock_secrets(key: str) -> None:
    """
    Unlock git-crypt encrypted secrets.

    The key should be base64-encoded. This is typically set as a CI secret.

    Examples:
        GIT_CRYPT_KEY="..." homelab-deploy unlock-secrets
        homelab-deploy unlock-secrets --key "base64-encoded-key"
    """
    import base64
    import tempfile

    log_step("Unlocking git-crypt secrets...")

    # Decode the base64 key
    try:
        key_bytes = base64.b64decode(key)
    except Exception as e:
        log_error(f"Failed to decode base64 key: {e}")

    # Write to temp file
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(key_bytes)
        key_file = f.name

    try:
        # Run git-crypt unlock
        result = subprocess.run(
            ["git-crypt", "unlock", key_file],
            check=True,
            capture_output=True,
            text=True,
        )

        log_success("Secrets unlocked")

        # Show status for verification
        status_result = subprocess.run(
            ["git-crypt", "status"],
            capture_output=True,
            text=True,
        )
        # Count decrypted files
        decrypted = [
            line for line in status_result.stdout.split("\n")
            if "secrets/" in line and "not encrypted" not in line.lower()
        ]
        if decrypted:
            log_info(f"Decrypted {len(decrypted)} secret file(s)")

    except subprocess.CalledProcessError as e:
        log_error(f"git-crypt unlock failed: {e.stderr}")
    finally:
        # Clean up key file
        Path(key_file).unlink(missing_ok=True)


@cli.command(name="setup-ssh")
@click.argument("nodes", nargs=-1, required=True)
@click.option(
    "--key",
    envvar="SSH_KEY",
    required=False,
    help="SSH private key (or set SSH_KEY env var). If not provided, uses SSH agent.",
)
@click.option(
    "--ssh-dir",
    type=click.Path(path_type=Path),
    default=None,
    hidden=True,
    help="SSH directory (defaults to ~/.ssh, used for testing).",
)
def setup_ssh(nodes: tuple[str, ...], key: str | None, ssh_dir: Path | None) -> None:
    """
    Configure SSH for CI/CD deployment and sync remote utilities.

    Reads hostnames from nodes/{node}/deploy.json for each node.

    Examples:
        # Using SSH agent (1Password, ssh-agent, etc.)
        homelab-deploy setup-ssh charlie alpha

        # Using explicit key
        SSH_KEY="$(cat ~/.ssh/id_rsa)" homelab-deploy setup-ssh charlie
    """
    log_step("Configuring SSH...")

    # Setup SSH directory (default to ~/.ssh)
    if ssh_dir is None:
        ssh_dir = Path.home() / ".ssh"
    ssh_dir.mkdir(mode=0o700, exist_ok=True)

    # Write SSH key only if provided
    if key:
        key_path: Path = ssh_dir / "id_rsa"
        # Ensure key ends with newline (required for SSH)
        key_content = key if key.endswith("\n") else key + "\n"
        key_path.write_text(key_content, encoding="utf-8")
        key_path.chmod(0o600)
        log_info(f"SSH key written to {key_path}")
    else:
        log_info("Using SSH agent for authentication")

    # Remote utilities directory
    remote_utils_path = "/opt/homelab/bin"
    # Look for remote utilities in Docker image location first, then local
    docker_utils_dir: Path = Path("/opt/deployer/remote")
    local_utils_dir: Path = docker_utils_dir if docker_utils_dir.exists() else Path("remote")

    # Add host keys and sync utilities for each node
    for node in nodes:
        node_config_path: Path = Path(f"nodes/{node}/deploy.json")

        if not node_config_path.exists():
            log_error(f"Node deploy.json not found: {node_config_path}")

        node_config: NodeConfig = NodeConfig.from_file(node_config_path)
        host: str = node_config.host

        log_info(f"Adding host key for {node} ({host})...")

        # Run ssh-keyscan
        try:
            result = subprocess.run(
                ["ssh-keyscan", "-H", host],
                check=True,
                capture_output=True,
                text=True,
            )

            # Append to known_hosts
            known_hosts: Path = ssh_dir / "known_hosts"
            with open(known_hosts, "a", encoding="utf-8") as f:
                f.write(result.stdout)

            log_success(f"SSH configured for: {node} ({host})")

            # Sync remote utilities
            ssh_client = SSHClient(host, node_config.user, node_config.port)
            ssh_client.sync_remote_utilities(local_utils_dir, remote_utils_path)

        except subprocess.CalledProcessError as e:
            log_error(f"ssh-keyscan failed for {host}: {e.stderr}")

    log_success(f"SSH setup complete for {len(nodes)} node(s)")


if __name__ == "__main__":
    cli()
