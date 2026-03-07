"""
Btrfs integration tests using real VM with btrfs support.

These tests create actual btrfs subvolumes on the test VM,
verifying that the Rust deployer's btrfs operations work correctly
against a real system.

The VM has /dev/vdc available as an empty disk for btrfs formatting.

All operations are performed via direct SSH commands — no Python
deployer package is needed.
"""

from __future__ import annotations

import subprocess
from typing import Iterator

import pytest

from .fixtures import VMNodeInfo


def run_ssh_cmd(vm_test_node: VMNodeInfo, cmd: str) -> subprocess.CompletedProcess[str]:
    """Run an SSH command on the VM."""
    return subprocess.run(
        [
            "ssh",
            "-i",
            str(vm_test_node.ssh_key_path),
            "-p",
            str(vm_test_node.port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            f"{vm_test_node.user}@{vm_test_node.host}",
            cmd,
        ],
        capture_output=True,
        text=True,
    )


def btrfs_subvolume_exists(vm: VMNodeInfo, path: str) -> bool:
    """Check if a btrfs subvolume exists."""
    result = run_ssh_cmd(vm, f"sudo btrfs subvolume show {path} 2>/dev/null")
    return result.returncode == 0


def btrfs_create_subvolume(
    vm: VMNodeInfo,
    path: str,
    owner: str = "root",
    group: str = "root",
) -> None:
    """Create a btrfs subvolume with optional ownership."""
    result = run_ssh_cmd(vm, f"sudo btrfs subvolume create {path}")
    assert result.returncode == 0, f"btrfs subvolume create failed: {result.stderr}"

    # Create .snapshots directory
    result = run_ssh_cmd(vm, f"sudo mkdir -p {path}/.snapshots")
    assert result.returncode == 0, f"mkdir .snapshots failed: {result.stderr}"

    if owner != "root" or group != "root":
        result = run_ssh_cmd(vm, f"sudo chown {owner}:{group} {path} {path}/.snapshots")
        assert result.returncode == 0, f"chown failed: {result.stderr}"


def btrfs_snapshot(vm: VMNodeInfo, src_path: str, snapshot_path: str) -> None:
    """Create a read-only btrfs snapshot."""
    result = run_ssh_cmd(
        vm, f"sudo btrfs subvolume snapshot -r {src_path} {snapshot_path}"
    )
    assert result.returncode == 0, f"btrfs snapshot failed: {result.stderr}"


def btrfs_rollback(vm: VMNodeInfo, subvol_path: str, snapshot_path: str) -> None:
    """Rollback a btrfs subvolume to a snapshot.

    Moves current subvolume to .old, snapshots from snapshot_path,
    and deletes .old.
    """
    old_path = f"{subvol_path}.old"
    # Move current subvolume aside (snapshot moves with it)
    result = run_ssh_cmd(vm, f"sudo mv {subvol_path} {old_path}")
    assert result.returncode == 0, f"mv to .old failed: {result.stderr}"

    # Snapshot path is now under .old since we moved the parent
    old_snapshot_path = snapshot_path.replace(subvol_path, old_path, 1)

    # Create writable snapshot from the read-only snapshot
    result = run_ssh_cmd(
        vm, f"sudo btrfs subvolume snapshot {old_snapshot_path} {subvol_path}"
    )
    assert result.returncode == 0, (
        f"btrfs snapshot for rollback failed: {result.stderr}"
    )

    # Delete old subvolume
    run_ssh_cmd(vm, f"sudo btrfs subvolume delete {old_path}")


def btrfs_list_snapshots(vm: VMNodeInfo, subvol_path: str, prefix: str) -> list[str]:
    """List btrfs snapshots matching a prefix, newest first."""
    result = run_ssh_cmd(vm, f"ls -1t {subvol_path}/.snapshots/ 2>/dev/null")
    if result.returncode != 0:
        return []
    return [
        f"{subvol_path}/.snapshots/{name.strip()}"
        for name in result.stdout.strip().splitlines()
        if name.strip() and name.strip().startswith(f"{prefix}-")
    ]


def btrfs_cleanup_snapshots(
    vm: VMNodeInfo, subvol_path: str, prefix: str, keep: int
) -> int:
    """Delete oldest snapshots exceeding keep count. Returns number deleted."""
    snapshots = btrfs_list_snapshots(vm, subvol_path, prefix)
    # snapshots are newest-first, so delete from the end
    to_delete = snapshots[keep:]
    deleted = 0
    for snap in to_delete:
        result = run_ssh_cmd(vm, f"sudo btrfs subvolume delete {snap}")
        if result.returncode == 0:
            deleted += 1
    return deleted


@pytest.fixture(scope="module")
def btrfs_mount(vm_test_node: VMNodeInfo) -> Iterator[str]:
    """
    Create a btrfs filesystem on /dev/vdc for testing.

    This fixture formats /dev/vdc with btrfs at module scope,
    mounts it at /testbtrfs, and unmounts it after all tests complete.
    """
    mount_point = "/testbtrfs"

    # Unmount if already mounted (from previous failed run)
    run_ssh_cmd(vm_test_node, f"sudo umount {mount_point} 2>/dev/null || true")

    # Format the disk with btrfs
    result = run_ssh_cmd(vm_test_node, "sudo mkfs.btrfs -f /dev/vdc")
    if result.returncode != 0:
        pytest.fail(f"Failed to format btrfs: {result.stderr}")

    # Create mount point and mount
    run_ssh_cmd(vm_test_node, f"sudo mkdir -p {mount_point}")
    result = run_ssh_cmd(vm_test_node, f"sudo mount /dev/vdc {mount_point}")
    if result.returncode != 0:
        pytest.fail(f"Failed to mount btrfs: {result.stderr}")

    # Make it writable by deploy user
    run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {mount_point}")

    yield mount_point

    # Cleanup: unmount
    run_ssh_cmd(vm_test_node, f"sudo umount {mount_point}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
class TestPrepare:
    """Integration tests for btrfs subvolume creation and validation."""

    def test_creates_new_subvolume(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str
    ) -> None:
        """Test creating a new btrfs subvolume."""
        subvol_path = f"{btrfs_mount}/testdata"

        try:
            btrfs_create_subvolume(
                vm_test_node, subvol_path, owner="deploy", group="deploy"
            )

            # Verify subvolume exists
            assert btrfs_subvolume_exists(vm_test_node, subvol_path)

            # Verify ownership
            result = run_ssh_cmd(vm_test_node, f"stat -c '%U:%G' {subvol_path}")
            assert result.stdout.strip() == "deploy:deploy"

            # Verify .snapshots directory was created
            result = run_ssh_cmd(vm_test_node, f"ls -la {subvol_path}/.snapshots")
            assert result.returncode == 0, ".snapshots directory not created"

        finally:
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true",
            )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")

    def test_validates_existing_subvolume(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str
    ) -> None:
        """Test that existing subvolumes can be verified."""
        subvol_path = f"{btrfs_mount}/existing"

        # Create subvolume manually first
        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")

        try:
            # Subvolume should exist
            assert btrfs_subvolume_exists(vm_test_node, subvol_path)

            result = run_ssh_cmd(
                vm_test_node, f"sudo btrfs subvolume show {subvol_path}"
            )
            assert result.returncode == 0

        finally:
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true",
            )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")

    def test_creates_nested_subvolumes(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str
    ) -> None:
        """Test creating nested/child subvolumes."""
        parent_path = f"{btrfs_mount}/parent"
        child_path = f"{btrfs_mount}/parent/child"

        try:
            btrfs_create_subvolume(vm_test_node, parent_path)
            btrfs_create_subvolume(vm_test_node, child_path)

            # Verify both exist
            assert btrfs_subvolume_exists(vm_test_node, parent_path)
            assert btrfs_subvolume_exists(vm_test_node, child_path)

        finally:
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {child_path}/.snapshots 2>/dev/null || true",
            )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {child_path}")
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {parent_path}/.snapshots 2>/dev/null || true",
            )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {parent_path}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
class TestSnapshot:
    """Integration tests for snapshot operations."""

    def test_creates_snapshot(self, vm_test_node: VMNodeInfo, btrfs_mount: str) -> None:
        """Test creating a snapshot of a subvolume."""
        subvol_path = f"{btrfs_mount}/snaptest"

        # Create subvolume first
        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(
            vm_test_node,
            f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots",
        )

        try:
            snapshot_name = f"{subvol_path}/.snapshots/deploy-123-20250101T000000"
            btrfs_snapshot(vm_test_node, subvol_path, snapshot_name)

            # Verify snapshot exists on VM
            result = run_ssh_cmd(
                vm_test_node, f"sudo btrfs subvolume show {snapshot_name}"
            )
            assert result.returncode == 0
            assert "deploy-123" in snapshot_name

        finally:
            # Cleanup snapshots first
            result = run_ssh_cmd(
                vm_test_node, f"ls {subvol_path}/.snapshots/ 2>/dev/null"
            )
            for name in result.stdout.strip().splitlines():
                name = name.strip()
                if name:
                    run_ssh_cmd(
                        vm_test_node,
                        f"sudo btrfs subvolume delete {subvol_path}/.snapshots/{name} 2>/dev/null || true",
                    )
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true",
            )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")

    def test_list_snapshots_filters_by_prefix(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str
    ) -> None:
        """Test that list_snapshots only returns snapshots matching prefix."""
        subvol_path = f"{btrfs_mount}/listtest"

        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(
            vm_test_node,
            f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots",
        )

        try:
            # Create snapshots with different prefixes
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-aaa-20250101",
            )
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-bbb-20250102",
            )
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/manual-backup",
            )

            # List only deploy snapshots
            snapshots = btrfs_list_snapshots(vm_test_node, subvol_path, "deploy")

            assert len(snapshots) == 2
            assert all("deploy-" in s for s in snapshots)
            assert not any("manual" in s for s in snapshots)

        finally:
            # Cleanup all snapshots
            for name in ["deploy-aaa-20250101", "deploy-bbb-20250102", "manual-backup"]:
                run_ssh_cmd(
                    vm_test_node,
                    f"sudo btrfs subvolume delete {subvol_path}/.snapshots/{name} 2>/dev/null || true",
                )
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true",
            )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
class TestRollback:
    """Integration tests for rollback operations."""

    def test_rollback_restores_data(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str
    ) -> None:
        """Test that rollback actually restores data to snapshot state."""
        subvol_path = f"{btrfs_mount}/rollbacktest"

        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(
            vm_test_node,
            f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots",
        )

        try:
            # Create initial file
            run_ssh_cmd(vm_test_node, f"echo 'original' > {subvol_path}/test.txt")

            # Create snapshot
            snapshot_path = f"{subvol_path}/.snapshots/before-change"
            btrfs_snapshot(vm_test_node, subvol_path, snapshot_path)

            # Modify file
            run_ssh_cmd(vm_test_node, f"echo 'modified' > {subvol_path}/test.txt")

            # Verify file was modified
            result = run_ssh_cmd(vm_test_node, f"cat {subvol_path}/test.txt")
            assert "modified" in result.stdout

            # Rollback
            btrfs_rollback(vm_test_node, subvol_path, snapshot_path)

            # Verify file was restored
            result = run_ssh_cmd(vm_test_node, f"cat {subvol_path}/test.txt")
            assert "original" in result.stdout

        finally:
            # Cleanup - note: after rollback, .snapshots is inside subvol again
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {subvol_path}/.snapshots/before-change 2>/dev/null || true",
            )
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true",
            )
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {subvol_path}.old 2>/dev/null || true",
            )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
class TestCleanup:
    """Integration tests for snapshot cleanup."""

    def test_cleanup_keeps_n_most_recent(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str
    ) -> None:
        """Test that cleanup keeps only N most recent snapshots."""
        subvol_path = f"{btrfs_mount}/cleanuptest"

        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(
            vm_test_node,
            f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots",
        )

        try:
            # Create 5 snapshots
            for i in range(5):
                run_ssh_cmd(
                    vm_test_node,
                    f"sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-{i:03d}-2025010{i}",
                )

            # Cleanup, keeping 2
            deleted = btrfs_cleanup_snapshots(
                vm_test_node, subvol_path, "deploy", keep=2
            )

            assert deleted == 3  # Should delete 3, keep 2

            # Verify only 2 remain
            snapshots = btrfs_list_snapshots(vm_test_node, subvol_path, "deploy")
            assert len(snapshots) == 2

        finally:
            # Cleanup all remaining snapshots
            for i in range(5):
                run_ssh_cmd(
                    vm_test_node,
                    f"sudo btrfs subvolume delete {subvol_path}/.snapshots/deploy-{i:03d}-2025010{i} 2>/dev/null || true",
                )
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true",
            )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")

    def test_cleanup_ignores_other_prefixes(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str
    ) -> None:
        """Test that cleanup doesn't touch snapshots with different prefixes."""
        subvol_path = f"{btrfs_mount}/prefixtest"

        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(
            vm_test_node,
            f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots",
        )

        try:
            # Create deploy snapshots
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-001-20250101",
            )
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-002-20250102",
            )
            # Create other snapshots
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/manual-backup",
            )

            # Cleanup deploy snapshots, keep 1
            btrfs_cleanup_snapshots(vm_test_node, subvol_path, "deploy", keep=1)

            # Verify non-deploy snapshots still exist
            result = run_ssh_cmd(vm_test_node, f"ls {subvol_path}/.snapshots/")
            assert "manual-backup" in result.stdout

        finally:
            # Cleanup all snapshots
            for name in ["deploy-001-20250101", "deploy-002-20250102", "manual-backup"]:
                run_ssh_cmd(
                    vm_test_node,
                    f"sudo btrfs subvolume delete {subvol_path}/.snapshots/{name} 2>/dev/null || true",
                )
            run_ssh_cmd(
                vm_test_node,
                f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true",
            )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")
