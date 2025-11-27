"""ZFS dataset management via SSH."""

from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass

from .config import DatasetConfig
from .exceptions import ZFSError
from .output import fatal, log_info, log_step, log_warn
from .ssh import SSHClient


@dataclass
class DatasetState:
    """Current state of a ZFS dataset."""

    exists: bool
    properties: dict[str, str]  # property name -> value
    owner: str | None
    group: str | None
    mountpoint: str | None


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

    def _get_dataset_state(self, dataset: DatasetConfig) -> DatasetState:
        """
        Get current state of a ZFS dataset.

        Args:
            dataset: Dataset configuration to check against

        Returns:
            DatasetState with current properties and ownership
        """
        name_quoted = shlex.quote(dataset.name)

        # Check if dataset exists
        if not self._dataset_exists(dataset.name):
            return DatasetState(
                exists=False, properties={}, owner=None, group=None, mountpoint=None
            )

        # Get ZFS properties - always include mountpoint, plus any configured properties
        prop_list = ["mountpoint"] + list(dataset.properties.keys())
        prop_names = ",".join(prop_list)
        properties: dict[str, str] = {}
        cmd = f"sudo zfs get -H -o property,value {prop_names} {name_quoted}"
        try:
            output = self._ssh.run_remote(cmd, hide_output=True)
            for line in output.strip().split("\n"):
                if "\t" in line:
                    prop, value = line.split("\t", 1)
                    properties[prop] = value
        except subprocess.CalledProcessError:
            pass  # Failed to get properties, will show as empty

        # Get actual mountpoint from ZFS
        actual_mountpoint = properties.pop("mountpoint", None)

        # Get mountpoint ownership (use actual mountpoint if available)
        owner: str | None = None
        group: str | None = None
        mountpoint_to_check = actual_mountpoint or dataset.mountpoint
        mountpoint_quoted = shlex.quote(mountpoint_to_check)
        cmd = f"stat -c '%U\\t%G' {mountpoint_quoted} 2>/dev/null"
        try:
            output = self._ssh.run_remote(cmd, hide_output=True)
            parts = output.strip().split("\t")
            if len(parts) == 2:
                owner, group = parts
        except subprocess.CalledProcessError:
            pass  # Mountpoint might not exist yet

        return DatasetState(
            exists=True,
            properties=properties,
            owner=owner,
            group=group,
            mountpoint=actual_mountpoint,
        )

    def _validate_dataset(self, dataset: DatasetConfig) -> None:
        """
        Validate dataset exists and matches config.

        - Mountpoint mismatch is fatal (data would go to wrong location)
        - Property/ownership mismatches are warnings

        Args:
            dataset: Dataset configuration to validate against

        Raises:
            SystemExit: If dataset doesn't exist or mountpoint doesn't match
        """
        state = self._get_dataset_state(dataset)

        if not state.exists:
            fatal(
                f"Dataset {dataset.name} does not exist after creation!",
                ZFSError,
            )

        # Mountpoint mismatch is fatal - data would go to wrong location
        if state.mountpoint is not None and state.mountpoint != dataset.mountpoint:
            fatal(
                f"Dataset {dataset.name} mountpoint mismatch!\n"
                f"  Actual: {state.mountpoint}\n"
                f"  Config: {dataset.mountpoint}\n"
                f"Data would be written to the wrong location.",
                ZFSError,
            )

        # Check ZFS properties (warnings only)
        for prop, expected in dataset.properties.items():
            actual = state.properties.get(prop)
            if actual is not None and actual != expected:
                log_warn(
                    f"    Property mismatch: {prop}={actual} (config: {expected})"
                )

        # Check ownership (warnings only)
        if state.owner is not None and state.owner != dataset.owner:
            log_warn(
                f"    Owner mismatch: {state.owner} (config: {dataset.owner})"
            )
        if state.group is not None and state.group != dataset.group:
            log_warn(
                f"    Group mismatch: {state.group} (config: {dataset.group})"
            )

    def _prepare_single_dataset(self, dataset: DatasetConfig) -> None:
        """
        Prepare a single ZFS dataset using direct SSH commands.

        Creates dataset if it doesn't exist, then validates it matches config.

        Args:
            dataset: Dataset configuration

        Raises:
            SystemExit: If preparation or validation fails
        """
        log_info(f"  Dataset: {dataset.name} -> {dataset.mountpoint}")

        # Check if dataset already exists
        if self._dataset_exists(dataset.name):
            log_info(f"    Dataset already exists, validating...")
        else:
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

        # Always validate - confirms creation worked or checks existing matches config
        self._validate_dataset(dataset)
        log_info(f"    ✓ Validated")
