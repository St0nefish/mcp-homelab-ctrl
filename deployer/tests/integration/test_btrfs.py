"""
Btrfs integration tests using real VM with btrfs support.

These tests create actual btrfs subvolumes on the test VM,
verifying that BtrfsManager works correctly against a real system.

The VM has /dev/vdc available as an empty disk for btrfs formatting.
"""

from __future__ import annotations

import subprocess
from typing import Iterator

import pytest

from deployer.config import SubvolumeConfig
from deployer.ssh import SSHClient
from deployer.btrfs import BtrfsManager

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


@pytest.fixture
def ssh_client(vm_test_node: VMNodeInfo) -> Iterator[SSHClient]:
    """Create an SSHClient connected to the VM."""
    client = SSHClient(
        vm_test_node.host,
        vm_test_node.user,
        vm_test_node.port,
        identity_file=vm_test_node.ssh_key_path,
        strict_host_checking=False,
    )
    yield client
    client.close()


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
class TestPrepare:
    """Integration tests for prepare method."""

    def test_creates_new_subvolume(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str, ssh_client: SSHClient
    ) -> None:
        """Test creating a new btrfs subvolume."""
        subvol_path = f"{btrfs_mount}/testdata"

        subvolume = SubvolumeConfig(
            path=subvol_path,
            owner="deploy",
            group="deploy",
        )

        manager = BtrfsManager(ssh=ssh_client, subvolumes=[subvolume])

        try:
            # Create the subvolume
            manager.prepare()

            # Verify subvolume exists
            result = run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume show {subvol_path}")
            assert result.returncode == 0, f"Subvolume not created: {result.stderr}"

            # Verify ownership
            result = run_ssh_cmd(vm_test_node, f"stat -c '%U:%G' {subvol_path}")
            assert result.stdout.strip() == "deploy:deploy"

            # Verify .snapshots directory was created
            result = run_ssh_cmd(vm_test_node, f"ls -la {subvol_path}/.snapshots")
            assert result.returncode == 0, ".snapshots directory not created"

        finally:
            # Cleanup
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")

    def test_validates_existing_subvolume(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str, ssh_client: SSHClient
    ) -> None:
        """Test that existing subvolumes are validated without recreation."""
        subvol_path = f"{btrfs_mount}/existing"

        # Create subvolume manually first
        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")

        try:
            subvolume = SubvolumeConfig(path=subvol_path)
            manager = BtrfsManager(ssh=ssh_client, subvolumes=[subvolume])

            # Should succeed - subvolume exists
            manager.prepare()

            # Subvolume should still exist
            result = run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume show {subvol_path}")
            assert result.returncode == 0

        finally:
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")

    def test_creates_nested_subvolumes(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str, ssh_client: SSHClient
    ) -> None:
        """Test creating nested/child subvolumes."""
        parent_path = f"{btrfs_mount}/parent"
        child_path = f"{btrfs_mount}/parent/child"

        subvolumes = [
            SubvolumeConfig(path=parent_path),
            SubvolumeConfig(path=child_path),
        ]

        manager = BtrfsManager(ssh=ssh_client, subvolumes=subvolumes)

        try:
            manager.prepare()

            # Verify both exist
            result = run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume show {parent_path}")
            assert result.returncode == 0

            result = run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume show {child_path}")
            assert result.returncode == 0

        finally:
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {child_path}/.snapshots 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {child_path}")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {parent_path}/.snapshots 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {parent_path}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
class TestSnapshot:
    """Integration tests for snapshot operations."""

    def test_creates_snapshot(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str, ssh_client: SSHClient
    ) -> None:
        """Test creating a snapshot of a subvolume."""
        subvol_path = f"{btrfs_mount}/snaptest"

        # Create subvolume first
        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots")

        try:
            subvolume = SubvolumeConfig(path=subvol_path)
            manager = BtrfsManager(ssh=ssh_client, subvolumes=[subvolume])

            # Create snapshot
            snapshots = manager.snapshot(prefix="deploy", git_sha="abc1234def")

            assert len(snapshots) == 1
            assert subvol_path in snapshots[0]
            assert "deploy-abc1234" in snapshots[0]

            # Verify snapshot exists on VM
            result = run_ssh_cmd(
                vm_test_node, f"sudo btrfs subvolume show {snapshots[0]}"
            )
            assert result.returncode == 0

        finally:
            # Cleanup snapshots first
            result = run_ssh_cmd(
                vm_test_node, f"sudo btrfs subvolume list -o {subvol_path}/.snapshots"
            )
            for line in result.stdout.strip().split("\n"):
                if "deploy-" in line:
                    snap_path = line.split("path ")[-1] if "path " in line else ""
                    if snap_path:
                        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete /{snap_path}")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")

    def test_list_snapshots_filters_by_prefix(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str, ssh_client: SSHClient
    ) -> None:
        """Test that list_snapshots only returns snapshots matching prefix."""
        subvol_path = f"{btrfs_mount}/listtest"

        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots")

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

            manager = BtrfsManager(ssh=ssh_client, subvolumes=[])

            # List only deploy snapshots
            snapshots = manager.list_snapshots(subvol_path, "deploy")

            assert len(snapshots) == 2
            assert all("deploy-" in s for s in snapshots)
            assert not any("manual" in s for s in snapshots)

        finally:
            # Cleanup all snapshots
            for name in ["deploy-aaa-20250101", "deploy-bbb-20250102", "manual-backup"]:
                run_ssh_cmd(
                    vm_test_node, f"sudo btrfs subvolume delete {subvol_path}/.snapshots/{name} 2>/dev/null || true"
                )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
class TestRollback:
    """Integration tests for rollback operations."""

    def test_rollback_restores_data(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str, ssh_client: SSHClient
    ) -> None:
        """Test that rollback actually restores data to snapshot state."""
        subvol_path = f"{btrfs_mount}/rollbacktest"

        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots")

        try:
            # Create initial file
            run_ssh_cmd(vm_test_node, f"echo 'original' > {subvol_path}/test.txt")

            # Create snapshot
            snapshot_path = f"{subvol_path}/.snapshots/before-change"
            run_ssh_cmd(
                vm_test_node, f"sudo btrfs subvolume snapshot -r {subvol_path} {snapshot_path}"
            )

            # Modify file
            run_ssh_cmd(vm_test_node, f"echo 'modified' > {subvol_path}/test.txt")

            # Verify file was modified
            result = run_ssh_cmd(vm_test_node, f"cat {subvol_path}/test.txt")
            assert "modified" in result.stdout

            manager = BtrfsManager(ssh=ssh_client, subvolumes=[])

            # Rollback
            manager.rollback(snapshot_path)

            # Verify file was restored
            result = run_ssh_cmd(vm_test_node, f"cat {subvol_path}/test.txt")
            assert "original" in result.stdout

        finally:
            # Cleanup - note: after rollback, .snapshots is inside subvol again
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}/.snapshots/before-change 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}.old 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.btrfs
class TestCleanup:
    """Integration tests for snapshot cleanup."""

    def test_cleanup_keeps_n_most_recent(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str, ssh_client: SSHClient
    ) -> None:
        """Test that cleanup keeps only N most recent snapshots."""
        subvol_path = f"{btrfs_mount}/cleanuptest"

        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots")

        try:
            # Create 5 snapshots
            for i in range(5):
                run_ssh_cmd(
                    vm_test_node,
                    f"sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-{i:03d}-2025010{i}",
                )

            subvolume = SubvolumeConfig(path=subvol_path)
            manager = BtrfsManager(ssh=ssh_client, subvolumes=[subvolume])

            # Cleanup, keeping 2
            deleted = manager.cleanup(prefix="deploy", keep=2)

            assert deleted == 3  # Should delete 3, keep 2

            # Verify only 2 remain
            snapshots = manager.list_snapshots(subvol_path, "deploy")
            assert len(snapshots) == 2

        finally:
            # Cleanup all remaining snapshots
            for i in range(5):
                run_ssh_cmd(
                    vm_test_node,
                    f"sudo btrfs subvolume delete {subvol_path}/.snapshots/deploy-{i:03d}-2025010{i} 2>/dev/null || true",
                )
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")

    def test_cleanup_ignores_other_prefixes(
        self, vm_test_node: VMNodeInfo, btrfs_mount: str, ssh_client: SSHClient
    ) -> None:
        """Test that cleanup doesn't touch snapshots with different prefixes."""
        subvol_path = f"{btrfs_mount}/prefixtest"

        run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume create {subvol_path}")
        run_ssh_cmd(vm_test_node, f"sudo mkdir -p {subvol_path}/.snapshots")
        run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {subvol_path} {subvol_path}/.snapshots")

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

            subvolume = SubvolumeConfig(path=subvol_path)
            manager = BtrfsManager(ssh=ssh_client, subvolumes=[subvolume])

            # Cleanup deploy snapshots, keep 1
            manager.cleanup(prefix="deploy", keep=1)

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
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true")
            run_ssh_cmd(vm_test_node, f"sudo btrfs subvolume delete {subvol_path}")
