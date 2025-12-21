"""Command-line interface using Click."""

from __future__ import annotations

import subprocess
from pathlib import Path

import click

from . import __version__
from .config import NodeConfig, NodeName, ProjectName
from .deployment import Deployer
from .node_deployment import NodeDeployer
from .output import log_error, log_info, log_step, log_success
from .run_config import RunConfig
from .validation import ComposeValidator


@click.group()
@click.version_option(version=__version__, prog_name="homelab-deploy")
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
    "--pull/--no-pull",
    default=None,
    help="Pull latest images before deploying (default: use project config)",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Show what would be deployed without making changes",
)
@click.option(
    "--base-dir",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    help="Base directory containing nodes/ (default: current directory)",
)
@click.option(
    "--ssh-key",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Path to SSH private key file",
)
@click.option(
    "--no-strict-host-check",
    is_flag=True,
    default=False,
    help="Disable SSH strict host key checking (for testing)",
)
@click.option(
    "--host",
    type=str,
    default=None,
    help="Override SSH host from node config",
)
@click.option(
    "--port",
    type=int,
    default=None,
    help="Override SSH port from node config",
)
def deploy_project(
    node: str,
    project: str,
    pull: bool | None,
    dry_run: bool,
    base_dir: Path | None,
    ssh_key: Path | None,
    no_strict_host_check: bool,
    host: str | None,
    port: int | None,
) -> None:
    """
    Deploy a single project.

    Examples:
        homelab-deploy deploy project charlie media
        homelab-deploy deploy project charlie media --no-pull
        homelab-deploy deploy project charlie media --base-dir /path/to/config
    """
    config = RunConfig(
        node=NodeName(node),
        project=ProjectName(project),
        base_dir=base_dir,
        dry_run=dry_run,
        pull_override=pull,
        ssh_identity_file=ssh_key,
        ssh_strict_host_checking=not no_strict_host_check,
        ssh_host=host,
        ssh_port=port,
    )
    Deployer(config).deploy()


@deploy.command(name="node")
@click.argument("node", type=str)
@click.option(
    "--pull/--no-pull",
    default=None,
    help="Pull latest images before deploying (default: use project config)",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Show what would be deployed without making changes",
)
@click.option(
    "--ci",
    is_flag=True,
    default=False,
    help="Enable CI mode: auto-detect git SHAs for state tracking",
)
@click.option(
    "--base-dir",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    help="Base directory containing nodes/ (default: current directory)",
)
@click.option(
    "--ssh-key",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Path to SSH private key file",
)
@click.option(
    "--no-strict-host-check",
    is_flag=True,
    default=False,
    help="Disable SSH strict host key checking (for testing)",
)
@click.option(
    "--host",
    type=str,
    default=None,
    help="Override SSH host from node config",
)
@click.option(
    "--port",
    type=int,
    default=None,
    help="Override SSH port from node config",
)
def deploy_node(
    node: str,
    pull: bool | None,
    dry_run: bool,
    ci: bool,
    base_dir: Path | None,
    ssh_key: Path | None,
    no_strict_host_check: bool,
    host: str | None,
    port: int | None,
) -> None:
    """
    Deploy all enabled projects on a node.

    State tracking (--ci flag):
        In CI mode, deployment state is tracked via Gitea commit statuses.
        Projects with unchanged files are skipped, and their previous status
        is propagated forward. Requires GITEA_URL, GITEA_OWNER, GITEA_REPO,
        and GITEA_TOKEN env vars.

    Examples:
        homelab-deploy deploy node charlie
        homelab-deploy deploy node charlie --no-pull
        homelab-deploy deploy node charlie --ci
        homelab-deploy deploy node charlie --base-dir /path/to/config
    """
    node_name = NodeName(node)
    if ci:
        config = RunConfig.for_ci(
            node=node_name,
            base_dir=base_dir,
            dry_run=dry_run,
        )
        # Apply pull override and SSH settings if specified
        config = RunConfig(
            node=config.node,
            base_dir=config.base_dir,
            dry_run=config.dry_run,
            pull_override=pull if pull is not None else config.pull_override,
            ssh_identity_file=ssh_key,
            ssh_strict_host_checking=not no_strict_host_check,
            ssh_host=host,
            ssh_port=port,
            current_sha=config.current_sha,
            previous_sha=config.previous_sha,
        )
    else:
        config = RunConfig(
            node=node_name,
            base_dir=base_dir,
            dry_run=dry_run,
            pull_override=pull,
            ssh_identity_file=ssh_key,
            ssh_strict_host_checking=not no_strict_host_check,
            ssh_host=host,
            ssh_port=port,
        )

    NodeDeployer(config).deploy_all()


@cli.command()
@click.argument("node", type=str)
@click.argument("project", type=str)
@click.option(
    "--base-dir",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Base directory for configuration files (default: current directory)",
)
def validate(node: str, project: str, base_dir: Path | None) -> None:
    """
    Validate docker-compose file.

    Examples:
        homelab-deploy validate charlie media
    """
    config = RunConfig(
        node=NodeName(node),
        project=ProjectName(project),
        base_dir=base_dir,
    )

    validator = ComposeValidator(config)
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
    Configure SSH for CI/CD deployment.

    Sets up SSH key (if provided) and adds host keys to known_hosts.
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

    # Add host keys for each node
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

        except subprocess.CalledProcessError as e:
            log_error(f"ssh-keyscan failed for {host}: {e.stderr}")

    log_success(f"SSH setup complete for {len(nodes)} node(s)")


if __name__ == "__main__":
    cli()
