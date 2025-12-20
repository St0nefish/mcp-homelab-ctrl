"""Btrfs subvolume management via SSH."""

from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass

from .config import SnapshotConfig, SubvolumeConfig
from .exceptions import BtrfsError
from .output import fatal, log_info, log_step, log_warn
from .ssh import SSHClient
from .storage import StorageManager


@dataclass
class SubvolumeState:
    """Current state of a Btrfs subvolume."""

    exists: bool
    owner: str | None
    group: str | None


class BtrfsManager(StorageManager):
    """Manages Btrfs subvolumes on remote hosts via direct SSH commands."""

    def __init__(
        self,
        ssh: SSHClient,
        subvolumes: list[SubvolumeConfig],
        snapshots: SnapshotConfig | None = None,
    ) -> None:
        """
        Initialize Btrfs manager.

        Args:
            ssh: SSH client for remote operations
            subvolumes: List of subvolume configurations to manage
            snapshots: Snapshot retention settings (optional)
        """
        self._ssh: SSHClient = ssh
        self._subvolumes: list[SubvolumeConfig] = subvolumes
        self._snapshots: SnapshotConfig = snapshots or SnapshotConfig()

    @property
    def supports_snapshots(self) -> bool:
        """Btrfs supports snapshots."""
        return True

    @property
    def snapshot_prefix(self) -> str:
        """Return configured snapshot prefix."""
        return self._snapshots.prefix

    def prepare(self) -> None:
        """
        Prepare Btrfs subvolumes on remote host.

        Creates subvolumes if they don't exist and ensures correct ownership.

        Raises:
            SystemExit: If subvolume preparation fails
        """
        if not self._subvolumes:
            return

        subvolume_count: int = len(self._subvolumes)
        log_info(f"Preparing {subvolume_count} Btrfs subvolume(s)...")

        for subvolume in self._subvolumes:
            self._prepare_single_subvolume(subvolume)

        log_step("Btrfs subvolumes prepared")

    def _subvolume_exists(self, path: str) -> bool:
        """
        Check if Btrfs subvolume exists.

        Args:
            path: Subvolume path (e.g., '/data/myapp')

        Returns:
            True if subvolume exists, False otherwise

        Raises:
            SystemExit: If SSH connection fails (exit code 255)
        """
        # Check if path exists and is a btrfs subvolume
        # Use sudo since btrfs subvolume show requires root to read subvolume info
        path_quoted = shlex.quote(path)
        cmd = f"sudo btrfs subvolume show {path_quoted} 2>/dev/null"
        try:
            self._ssh.run_remote(cmd, hide_output=True, check=False)
            return True
        except subprocess.CalledProcessError as e:
            # Exit code 1 = not a subvolume or doesn't exist (normal)
            # Exit code 255 = SSH connection failed (fatal)
            if e.returncode == 255:
                fatal(
                    f"SSH connection failed to {self._ssh.target}\n"
                    f"Stderr: {e.stderr}",
                    BtrfsError,
                )
            return False

    def _get_subvolume_state(self, subvolume: SubvolumeConfig) -> SubvolumeState:
        """
        Get current state of a Btrfs subvolume.

        Args:
            subvolume: Subvolume configuration to check against

        Returns:
            SubvolumeState with current ownership
        """
        # Check if subvolume exists
        if not self._subvolume_exists(subvolume.path):
            return SubvolumeState(exists=False, owner=None, group=None)

        # Get ownership
        owner: str | None = None
        group: str | None = None
        path_quoted = shlex.quote(subvolume.path)
        cmd = f"stat -c '%U\\t%G' {path_quoted} 2>/dev/null"
        try:
            output = self._ssh.run_remote(cmd, hide_output=True)
            parts = output.strip().split("\t")
            if len(parts) == 2:
                owner, group = parts
        except subprocess.CalledProcessError:
            pass  # Path might not exist yet

        return SubvolumeState(exists=True, owner=owner, group=group)

    def _validate_subvolume(self, subvolume: SubvolumeConfig) -> None:
        """
        Validate subvolume exists and matches config.

        - Ownership mismatches are warnings

        Args:
            subvolume: Subvolume configuration to validate against

        Raises:
            SystemExit: If subvolume doesn't exist
        """
        state = self._get_subvolume_state(subvolume)

        if not state.exists:
            fatal(
                f"Subvolume {subvolume.path} does not exist after creation!",
                BtrfsError,
            )

        # Check ownership (warnings only)
        if state.owner is not None and state.owner != subvolume.owner:
            log_warn(
                f"    Owner mismatch: {state.owner} (config: {subvolume.owner})"
            )
        if state.group is not None and state.group != subvolume.group:
            log_warn(
                f"    Group mismatch: {state.group} (config: {subvolume.group})"
            )

    def _prepare_single_subvolume(self, subvolume: SubvolumeConfig) -> None:
        """
        Prepare a single Btrfs subvolume using direct SSH commands.

        Creates subvolume if it doesn't exist, then validates it matches config.

        Args:
            subvolume: Subvolume configuration

        Raises:
            SystemExit: If preparation or validation fails
        """
        log_info(f"  Subvolume: {subvolume.path}")

        # Check if subvolume already exists
        if self._subvolume_exists(subvolume.path):
            log_info(f"    Subvolume already exists, validating...")
        else:
            # Create parent directory if needed
            parent_quoted = shlex.quote(str(subvolume.path.rsplit("/", 1)[0]))
            mkdir_cmd = f"sudo mkdir -p {parent_quoted}"
            self._ssh.run_remote(mkdir_cmd, hide_output=True)

            # Create subvolume
            path_quoted = shlex.quote(subvolume.path)
            cmd = f"sudo btrfs subvolume create {path_quoted}"
            log_info(f"    Creating subvolume...")
            self._ssh.run_remote(cmd, hide_output=True)
            log_info(f"    Subvolume created")

            # Set ownership
            owner_quoted = shlex.quote(subvolume.owner)
            group_quoted = shlex.quote(subvolume.group)
            chown_cmd = f"sudo chown {owner_quoted}:{group_quoted} {path_quoted}"
            self._ssh.run_remote(chown_cmd, hide_output=True)
            log_info(f"    Ownership set: {subvolume.owner}:{subvolume.group}")

            # Create .snapshots directory for this subvolume
            snapshots_dir = f"{subvolume.path}/.snapshots"
            snapshots_quoted = shlex.quote(snapshots_dir)
            self._ssh.run_remote(f"sudo mkdir -p {snapshots_quoted}", hide_output=True)
            self._ssh.run_remote(
                f"sudo chown {owner_quoted}:{group_quoted} {snapshots_quoted}",
                hide_output=True,
            )

        # Always validate - confirms creation worked or checks existing matches config
        self._validate_subvolume(subvolume)
        log_info(f"    Validated")

    def snapshot(self, prefix: str, git_sha: str) -> list[str]:
        """
        Create readonly snapshots of subvolumes for rollback.

        Snapshot naming: {subvolume}/.snapshots/{prefix}-{git_sha_short}-{timestamp}
        Example: /data/myapp/.snapshots/deploy-a1b2c3d-20250127T143022

        Args:
            prefix: Snapshot name prefix (e.g., 'deploy')
            git_sha: Git commit SHA (will be truncated to 7 chars)

        Returns:
            List of created snapshot paths

        Raises:
            SystemExit: If snapshot creation fails
        """
        if not self._subvolumes:
            return []

        from datetime import datetime

        timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%S")
        git_short = git_sha[:7] if git_sha else "unknown"
        snapshot_suffix = f"{prefix}-{git_short}-{timestamp}"

        created: list[str] = []
        log_step(f"Creating Btrfs snapshots ({snapshot_suffix})...")

        for subvolume in self._subvolumes:
            if not self._subvolume_exists(subvolume.path):
                log_warn(f"  Subvolume {subvolume.path} does not exist, skipping snapshot")
                continue

            snapshot_path = f"{subvolume.path}/.snapshots/{snapshot_suffix}"
            src_quoted = shlex.quote(subvolume.path)
            dst_quoted = shlex.quote(snapshot_path)

            # Create readonly snapshot
            cmd = f"sudo btrfs subvolume snapshot -r {src_quoted} {dst_quoted}"

            try:
                self._ssh.run_remote(cmd, hide_output=True)
                created.append(snapshot_path)
                log_info(f"  {snapshot_path}")
            except subprocess.CalledProcessError as e:
                fatal(
                    f"Failed to create snapshot {snapshot_path}\n"
                    f"Stderr: {e.stderr}",
                    BtrfsError,
                )

        return created

    def list_snapshots(self, subvolume_path: str, prefix: str) -> list[str]:
        """
        List snapshots for a subvolume matching prefix.

        Args:
            subvolume_path: Subvolume path (e.g., '/data/myapp')
            prefix: Snapshot prefix to filter (e.g., 'deploy')

        Returns:
            List of snapshot paths sorted oldest first
        """
        snapshots_dir = f"{subvolume_path}/.snapshots"
        snapshots_quoted = shlex.quote(snapshots_dir)

        # List directories in .snapshots that match the prefix
        cmd = f"ls -1t {snapshots_quoted} 2>/dev/null | grep '^{prefix}-' || true"

        try:
            output = self._ssh.run_remote(cmd, hide_output=True)
        except subprocess.CalledProcessError:
            return []

        snapshots: list[str] = []
        for line in output.strip().split("\n"):
            line = line.strip()
            if line and line.startswith(f"{prefix}-"):
                snapshots.append(f"{snapshots_dir}/{line}")

        # Reverse to get oldest first (ls -1t gives newest first)
        return list(reversed(snapshots))

    def rollback(self, snapshot_id: str) -> None:
        """
        Rollback subvolume to a snapshot.

        This replaces the current subvolume with the snapshot by:
        1. Moving current subvolume to .old
        2. Creating a writable snapshot from the readonly snapshot
        3. Deleting the .old subvolume

        WARNING: This destroys all data created after the snapshot.

        Args:
            snapshot_id: Full path to snapshot (e.g., '/data/myapp/.snapshots/deploy-xxx')

        Raises:
            SystemExit: If rollback fails
        """
        # Extract subvolume path from snapshot path
        # /data/myapp/.snapshots/deploy-xxx -> /data/myapp
        parts = snapshot_id.rsplit("/.snapshots/", 1)
        if len(parts) != 2:
            fatal(
                f"Invalid snapshot path format: {snapshot_id}",
                BtrfsError,
            )

        subvolume_path = parts[0]
        snapshot_name = parts[1]  # e.g., "deploy-a1b2c3d-20250127T143022"
        log_step(f"Rolling back {subvolume_path} to snapshot...")

        subvol_quoted = shlex.quote(subvolume_path)
        old_subvol = f"{subvolume_path}.old"
        old_quoted = shlex.quote(old_subvol)
        # After moving subvolume to .old, snapshot is at .old/.snapshots/name
        moved_snapshot_path = f"{old_subvol}/.snapshots/{snapshot_name}"
        moved_snap_quoted = shlex.quote(moved_snapshot_path)

        try:
            # Step 1: Move current subvolume out of the way
            # This also moves the .snapshots directory with it
            self._ssh.run_remote(
                f"sudo mv {subvol_quoted} {old_quoted}",
                hide_output=True,
            )

            # Step 2: Create writable snapshot from the readonly snapshot
            # Use the moved snapshot path since original subvolume was moved
            self._ssh.run_remote(
                f"sudo btrfs subvolume snapshot {moved_snap_quoted} {subvol_quoted}",
                hide_output=True,
            )

            # Step 3: Delete the old subvolume (including nested snapshots)
            # First delete all nested snapshots, then the subvolume itself
            old_snapshots_dir = f"{old_subvol}/.snapshots"
            old_snapshots_quoted = shlex.quote(old_snapshots_dir)
            # List and delete all snapshots in .old/.snapshots
            self._ssh.run_remote(
                f"sudo find {old_snapshots_quoted} -mindepth 1 -maxdepth 1 -type d "
                f"-exec btrfs subvolume delete {{}} \\; 2>/dev/null || true",
                hide_output=True,
            )
            # Now delete the old subvolume itself
            self._ssh.run_remote(
                f"sudo btrfs subvolume delete {old_quoted}",
                hide_output=True,
            )

            log_info(f"  Rolled back to {snapshot_id}")

        except subprocess.CalledProcessError as e:
            fatal(
                f"Failed to rollback to {snapshot_id}\n"
                f"Stderr: {e.stderr}",
                BtrfsError,
            )

    def cleanup(self, prefix: str, keep: int) -> int:
        """
        Clean up old deploy snapshots, keeping the N most recent.

        Only removes snapshots matching the prefix.

        Args:
            prefix: Snapshot prefix to filter (e.g., 'deploy')
            keep: Number of most recent snapshots to keep

        Returns:
            Number of snapshots deleted
        """
        if not self._subvolumes:
            return 0

        deleted = 0
        for subvolume in self._subvolumes:
            snapshots = self.list_snapshots(subvolume.path, prefix)

            # Keep the most recent N, delete older ones
            to_delete = snapshots[:-keep] if len(snapshots) > keep else []

            for snapshot in to_delete:
                snap_quoted = shlex.quote(snapshot)
                cmd = f"sudo btrfs subvolume delete {snap_quoted}"
                try:
                    self._ssh.run_remote(cmd, hide_output=True)
                    log_info(f"  Cleaned up old snapshot: {snapshot}")
                    deleted += 1
                except subprocess.CalledProcessError:
                    log_warn(f"  Failed to delete snapshot: {snapshot}")

        return deleted
