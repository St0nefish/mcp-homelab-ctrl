"""ZFS dataset management."""

from __future__ import annotations

import json
from pathlib import Path

from .config import DatasetConfig
from .output import log_info, log_step
from .ssh import SSHClient

# Remote utility path (where utilities are synced on remote nodes)
REMOTE_UTILS_PATH = "/opt/homelab/bin"


class ZFSManager:
    """Manages ZFS datasets on remote hosts."""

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

    def _prepare_single_dataset(self, dataset: DatasetConfig) -> None:
        """
        Prepare a single ZFS dataset using remote utility.

        Args:
            dataset: Dataset configuration

        Raises:
            SystemExit: If preparation fails
        """
        log_info(f"  Dataset: {dataset.name} -> {dataset.mountpoint}")

        # Call remote ZFS manager utility
        props_json = json.dumps(dataset.properties)

        cmd = [
            "python3",
            f"{REMOTE_UTILS_PATH}/zfs_manager.py",
            "create",
            dataset.name,
            "--mountpoint",
            dataset.mountpoint,
            "--owner",
            dataset.owner,
            "--group",
            dataset.group,
            "--properties",
            props_json,
        ]

        # Execute remote utility (output is already formatted)
        self._ssh.run_remote(cmd, hide_output=False)
