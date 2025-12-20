"""ZFS dataset management via SSH."""

from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass

from .config import DatasetConfig, SnapshotConfig
from .exceptions import ZFSError
from .output import fatal, log_info, log_step, log_warn
from .ssh import SSHClient
from .storage import StorageManager


@dataclass
class DatasetState:
    """Current state of a ZFS dataset."""

    exists: bool
    properties: dict[str, str]  # property name -> value
    owner: str | None
    group: str | None
    mountpoint: str | None


class ZFSManager(StorageManager):
    """Manages ZFS datasets on remote hosts via direct SSH commands."""

    def __init__(
        self,
        ssh: SSHClient,
        datasets: list[DatasetConfig],
        snapshots: SnapshotConfig | None = None,
    ) -> None:
        """
        Initialize ZFS manager.

        Args:
            ssh: SSH client for remote operations
            datasets: List of dataset configurations to manage
            snapshots: Snapshot retention settings (optional)
        """
        self._ssh: SSHClient = ssh
        self._datasets: list[DatasetConfig] = datasets
        self._snapshots: SnapshotConfig = snapshots or SnapshotConfig()

    @property
    def supports_snapshots(self) -> bool:
        """ZFS supports snapshots."""
        return True

    @property
    def snapshot_prefix(self) -> str:
        """Return configured snapshot prefix."""
        return self._snapshots.prefix

    def prepare(self) -> None:
        """
        Prepare ZFS datasets on remote host.

        Creates datasets if they don't exist, sets properties, and ensures
        correct ownership on mountpoints.

        Raises:
            SystemExit: If dataset preparation fails
        """
        if not self._datasets:
            return

        dataset_count: int = len(self._datasets)
        log_info(f"Preparing {dataset_count} ZFS dataset(s)...")

        for dataset in self._datasets:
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

    def snapshot(self, prefix: str, git_sha: str) -> list[str]:
        """
        Create snapshots of datasets for rollback.

        Snapshot naming: {dataset}@{prefix}-{git_sha_short}-{timestamp}
        Example: tank/myapp/data@deploy-a1b2c3d-20250127T143022

        Args:
            prefix: Snapshot name prefix (e.g., 'deploy')
            git_sha: Git commit SHA (will be truncated to 7 chars)

        Returns:
            List of created snapshot names (dataset@snapshot)

        Raises:
            SystemExit: If snapshot creation fails
        """
        if not self._datasets:
            return []

        from datetime import datetime

        timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%S")
        git_short = git_sha[:7] if git_sha else "unknown"
        snapshot_suffix = f"{prefix}-{git_short}-{timestamp}"

        created: list[str] = []
        log_step(f"Creating ZFS snapshots ({snapshot_suffix})...")

        for dataset in self._datasets:
            if not self._dataset_exists(dataset.name):
                log_warn(f"  Dataset {dataset.name} does not exist, skipping snapshot")
                continue

            snapshot_name = f"{dataset.name}@{snapshot_suffix}"
            name_quoted = shlex.quote(snapshot_name)
            cmd = f"sudo zfs snapshot {name_quoted}"

            try:
                self._ssh.run_remote(cmd, hide_output=True)
                created.append(snapshot_name)
                log_info(f"  ✓ {snapshot_name}")
            except subprocess.CalledProcessError as e:
                fatal(
                    f"Failed to create snapshot {snapshot_name}\n"
                    f"Stderr: {e.stderr}",
                    ZFSError,
                )

        return created

    def list_snapshots(self, dataset: str, prefix: str) -> list[str]:
        """
        List snapshots for a dataset matching prefix.

        Args:
            dataset: Dataset name (e.g., 'tank/myapp/data')
            prefix: Snapshot prefix to filter (e.g., 'deploy')

        Returns:
            List of snapshot names sorted oldest first
        """
        name_quoted = shlex.quote(dataset)
        cmd = f"sudo zfs list -t snapshot -H -o name -s creation {name_quoted} 2>/dev/null"

        try:
            output = self._ssh.run_remote(cmd, hide_output=True)
        except subprocess.CalledProcessError:
            return []

        snapshots: list[str] = []
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            # Check if snapshot matches prefix pattern: dataset@{prefix}-*
            if "@" in line:
                snap_suffix = line.split("@", 1)[1]
                if snap_suffix.startswith(f"{prefix}-"):
                    snapshots.append(line)

        return snapshots

    def rollback(self, snapshot_id: str) -> None:
        """
        Rollback dataset to a snapshot.

        WARNING: This destroys all data created after the snapshot.

        Args:
            snapshot_id: Full snapshot name (dataset@snapshot)

        Raises:
            SystemExit: If rollback fails
        """
        log_step(f"Rolling back to snapshot {snapshot_id}...")
        name_quoted = shlex.quote(snapshot_id)

        # -r destroys any snapshots more recent than the one specified
        cmd = f"sudo zfs rollback -r {name_quoted}"

        try:
            self._ssh.run_remote(cmd, hide_output=True)
            log_info(f"  ✓ Rolled back to {snapshot_id}")
        except subprocess.CalledProcessError as e:
            fatal(
                f"Failed to rollback to {snapshot_id}\n"
                f"Stderr: {e.stderr}",
                ZFSError,
            )

    def cleanup(self, prefix: str, keep: int) -> int:
        """
        Clean up old deploy snapshots, keeping the N most recent.

        Only removes snapshots matching the prefix (won't touch sanoid's autosnap_*, etc.)

        Args:
            prefix: Snapshot prefix to filter (e.g., 'deploy')
            keep: Number of most recent snapshots to keep

        Returns:
            Number of snapshots deleted
        """
        if not self._datasets:
            return 0

        deleted = 0
        for dataset in self._datasets:
            snapshots = self.list_snapshots(dataset.name, prefix)

            # Keep the most recent N, delete older ones
            to_delete = snapshots[:-keep] if len(snapshots) > keep else []

            for snapshot in to_delete:
                name_quoted = shlex.quote(snapshot)
                cmd = f"sudo zfs destroy {name_quoted}"
                try:
                    self._ssh.run_remote(cmd, hide_output=True)
                    log_info(f"  Cleaned up old snapshot: {snapshot}")
                    deleted += 1
                except subprocess.CalledProcessError:
                    log_warn(f"  Failed to delete snapshot: {snapshot}")

        return deleted
