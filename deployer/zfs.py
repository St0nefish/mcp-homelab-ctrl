"""ZFS dataset management via SSH."""

from __future__ import annotations

import shlex
import subprocess

from .config import DatasetConfig
from .exceptions import ZFSError
from .output import fatal, log_info, log_step
from .ssh import SSHClient


class ZFSManager:
    """Manages ZFS datasets on remote hosts via direct SSH commands."""

    def __init__(self, ssh: SSHClient) -> None:
        """
        Initialize ZFS manager.

        Args:
            ssh: SSH client for remote operations
        """
        self._ssh: SSHClient = ssh

    def prepare_datasets(self, datasets: list[DatasetConfig]) -> None:
        """
        Prepare ZFS datasets on remote host.

        Creates datasets if they don't exist, sets properties, and ensures
        correct ownership on mountpoints.

        Args:
            datasets: List of dataset configurations to prepare

        Raises:
            SystemExit: If dataset preparation fails
        """
        if not datasets:
            return

        dataset_count: int = len(datasets)
        log_info(f"Preparing {dataset_count} ZFS dataset(s)...")

        for dataset in datasets:
            self._prepare_single_dataset(dataset)

        log_step("ZFS datasets prepared")

    def _dataset_exists(self, name: str) -> bool:
        """
        Check if ZFS dataset exists.

        Args:
            name: Dataset name (e.g., 'fast/media')

        Returns:
            True if dataset exists, False otherwise

        Raises:
            SystemExit: If SSH connection fails (exit code 255)
        """
        # Quote dataset name to prevent shell injection
        cmd = f"sudo zfs list -H -o name {shlex.quote(name)} 2>/dev/null"
        try:
            self._ssh.run_remote(cmd, hide_output=True, check=False)
            return True
        except subprocess.CalledProcessError as e:
            # Exit code 1 = dataset doesn't exist (normal)
            # Exit code 255 = SSH connection failed (fatal)
            if e.returncode == 255:
                fatal(
                    f"SSH connection failed to {self._ssh.target}\n"
                    f"Stderr: {e.stderr}",
                    ZFSError,
                )
            return False

    def _prepare_single_dataset(self, dataset: DatasetConfig) -> None:
        """
        Prepare a single ZFS dataset using direct SSH commands.

        Args:
            dataset: Dataset configuration

        Raises:
            SystemExit: If preparation fails
        """
        log_info(f"  Dataset: {dataset.name} -> {dataset.mountpoint}")

        # Check if dataset already exists
        if self._dataset_exists(dataset.name):
            log_info(f"    ✓ Dataset already exists")
            return

        # Build zfs create command with proper quoting
        cmd_parts = ["sudo", "zfs", "create"]
        cmd_parts.extend(["-o", f"mountpoint={shlex.quote(dataset.mountpoint)}"])

        # Add additional properties (quote values to be safe)
        for key, value in dataset.properties.items():
            cmd_parts.extend(["-o", f"{shlex.quote(key)}={shlex.quote(value)}"])

        cmd_parts.append(shlex.quote(dataset.name))

        # Create dataset
        log_info(f"    Creating dataset...")
        cmd = " ".join(cmd_parts)
        self._ssh.run_remote(cmd, hide_output=True)
        log_info(f"    ✓ Dataset created")

        # Set ownership on mountpoint (quote all user-provided values)
        owner_quoted = shlex.quote(dataset.owner)
        group_quoted = shlex.quote(dataset.group)
        mountpoint_quoted = shlex.quote(dataset.mountpoint)
        chown_cmd = f"sudo chown {owner_quoted}:{group_quoted} {mountpoint_quoted}"
        self._ssh.run_remote(chown_cmd, hide_output=True)
        log_info(f"    ✓ Ownership set: {dataset.owner}:{dataset.group}")
