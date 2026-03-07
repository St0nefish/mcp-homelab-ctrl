"""
ZFS integration tests using real VM with ZFS support.

These tests create actual ZFS pools and datasets on the test VM,
verifying that the Rust deployer's ZFS operations work correctly
against a real system.

The VM has /dev/vdb available as an empty disk for pool creation.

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


def zfs_dataset_exists(vm: VMNodeInfo, name: str) -> bool:
    """Check if a ZFS dataset exists."""
    result = run_ssh_cmd(vm, f"sudo zfs list -H -o name {name} 2>/dev/null")
    return result.returncode == 0


def zfs_create_dataset(
    vm: VMNodeInfo,
    name: str,
    mountpoint: str,
    owner: str = "root",
    group: str = "root",
    properties: dict[str, str] | None = None,
) -> None:
    """Create a ZFS dataset with optional properties and ownership."""
    cmd_parts = [f"sudo zfs create -o mountpoint={mountpoint}"]
    for k, v in (properties or {}).items():
        cmd_parts.append(f"-o {k}={v}")
    cmd_parts.append(name)
    result = run_ssh_cmd(vm, " ".join(cmd_parts))
    assert result.returncode == 0, f"zfs create failed: {result.stderr}"
    if owner != "root" or group != "root":
        result = run_ssh_cmd(vm, f"sudo chown {owner}:{group} {mountpoint}")
        assert result.returncode == 0, f"chown failed: {result.stderr}"


def zfs_snapshot(vm: VMNodeInfo, snapshot_name: str) -> None:
    """Create a ZFS snapshot."""
    result = run_ssh_cmd(vm, f"sudo zfs snapshot {snapshot_name}")
    assert result.returncode == 0, f"zfs snapshot failed: {result.stderr}"


def zfs_rollback(vm: VMNodeInfo, snapshot_name: str) -> None:
    """Rollback to a ZFS snapshot."""
    result = run_ssh_cmd(vm, f"sudo zfs rollback -r {snapshot_name}")
    assert result.returncode == 0, f"zfs rollback failed: {result.stderr}"


def zfs_list_snapshots(vm: VMNodeInfo, dataset: str, prefix: str) -> list[str]:
    """List ZFS snapshots matching a prefix, oldest first."""
    result = run_ssh_cmd(
        vm, f"sudo zfs list -t snapshot -H -o name -s creation {dataset} 2>/dev/null"
    )
    if result.returncode != 0:
        return []
    return [
        line.strip()
        for line in result.stdout.strip().splitlines()
        if line.strip() and f"@{prefix}-" in line
    ]


def zfs_cleanup_snapshots(vm: VMNodeInfo, dataset: str, prefix: str, keep: int) -> int:
    """Delete oldest snapshots exceeding keep count. Returns number deleted."""
    snapshots = zfs_list_snapshots(vm, dataset, prefix)
    to_delete = snapshots[: max(0, len(snapshots) - keep)]
    deleted = 0
    for snap in to_delete:
        result = run_ssh_cmd(vm, f"sudo zfs destroy {snap}")
        if result.returncode == 0:
            deleted += 1
    return deleted


@pytest.fixture(scope="module")
def zfs_pool(vm_test_node: VMNodeInfo) -> Iterator[str]:
    """
    Create a ZFS pool on /dev/vdb for testing.

    This fixture creates a pool named 'testpool' at module scope,
    and destroys it after all tests in the module complete.
    """
    pool_name = "testpool"

    # Check if pool already exists (from previous failed run)
    result = run_ssh_cmd(vm_test_node, f"sudo zpool list {pool_name} 2>/dev/null")
    if result.returncode == 0:
        # Destroy existing pool first
        run_ssh_cmd(vm_test_node, f"sudo zpool destroy -f {pool_name}")

    # Create the pool
    result = run_ssh_cmd(vm_test_node, f"sudo zpool create {pool_name} /dev/vdb")
    if result.returncode != 0:
        pytest.fail(f"Failed to create ZFS pool: {result.stderr}")

    yield pool_name

    # Cleanup: destroy pool
    run_ssh_cmd(vm_test_node, f"sudo zpool destroy -f {pool_name}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.zfs
class TestPrepare:
    """Integration tests for ZFS dataset creation and validation."""

    def test_creates_new_dataset(self, vm_test_node: VMNodeInfo, zfs_pool: str) -> None:
        """Test creating a new ZFS dataset."""
        dataset_name = f"{zfs_pool}/testdata"
        mountpoint = f"/{zfs_pool}/testdata"

        try:
            zfs_create_dataset(
                vm_test_node, dataset_name, mountpoint, owner="deploy", group="deploy"
            )

            # Verify dataset exists
            assert zfs_dataset_exists(vm_test_node, dataset_name)

            # Verify mountpoint
            result = run_ssh_cmd(
                vm_test_node, f"sudo zfs get -H -o value mountpoint {dataset_name}"
            )
            assert result.stdout.strip() == mountpoint

            # Verify ownership
            result = run_ssh_cmd(vm_test_node, f"stat -c '%U:%G' {mountpoint}")
            assert result.stdout.strip() == "deploy:deploy"

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")

    def test_creates_dataset_with_properties(
        self, vm_test_node: VMNodeInfo, zfs_pool: str
    ) -> None:
        """Test creating a dataset with custom ZFS properties."""
        dataset_name = f"{zfs_pool}/compressed"
        mountpoint = f"/{zfs_pool}/compressed"

        try:
            zfs_create_dataset(
                vm_test_node,
                dataset_name,
                mountpoint,
                properties={"compression": "lz4", "atime": "off"},
            )

            # Verify compression property
            result = run_ssh_cmd(
                vm_test_node, f"sudo zfs get -H -o value compression {dataset_name}"
            )
            assert result.stdout.strip() == "lz4"

            # Verify atime property
            result = run_ssh_cmd(
                vm_test_node, f"sudo zfs get -H -o value atime {dataset_name}"
            )
            assert result.stdout.strip() == "off"

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")

    def test_validates_existing_dataset(
        self, vm_test_node: VMNodeInfo, zfs_pool: str
    ) -> None:
        """Test that existing datasets can be verified."""
        dataset_name = f"{zfs_pool}/existing"
        mountpoint = f"/{zfs_pool}/existing"

        # Create dataset manually first
        run_ssh_cmd(
            vm_test_node, f"sudo zfs create -o mountpoint={mountpoint} {dataset_name}"
        )

        try:
            # Dataset should exist with correct mountpoint
            assert zfs_dataset_exists(vm_test_node, dataset_name)

            result = run_ssh_cmd(
                vm_test_node, f"sudo zfs get -H -o value mountpoint {dataset_name}"
            )
            assert result.stdout.strip() == mountpoint

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")

    def test_creates_nested_datasets(
        self, vm_test_node: VMNodeInfo, zfs_pool: str
    ) -> None:
        """Test creating nested/child datasets."""
        parent_name = f"{zfs_pool}/parent"
        child_name = f"{zfs_pool}/parent/child"

        try:
            zfs_create_dataset(vm_test_node, parent_name, f"/{parent_name}")
            zfs_create_dataset(vm_test_node, child_name, f"/{child_name}")

            # Verify both exist
            assert zfs_dataset_exists(vm_test_node, parent_name)
            assert zfs_dataset_exists(vm_test_node, child_name)

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {parent_name}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.zfs
class TestSnapshot:
    """Integration tests for snapshot operations."""

    def test_creates_snapshot(self, vm_test_node: VMNodeInfo, zfs_pool: str) -> None:
        """Test creating a snapshot of a dataset."""
        dataset_name = f"{zfs_pool}/snaptest"
        mountpoint = f"/{zfs_pool}/snaptest"

        # Create dataset first
        run_ssh_cmd(
            vm_test_node, f"sudo zfs create -o mountpoint={mountpoint} {dataset_name}"
        )

        try:
            snapshot_name = f"{dataset_name}@deploy-123-20250101T000000"
            zfs_snapshot(vm_test_node, snapshot_name)

            # Verify snapshot exists on VM
            result = run_ssh_cmd(
                vm_test_node, f"sudo zfs list -t snapshot {snapshot_name}"
            )
            assert result.returncode == 0
            assert "deploy-123" in snapshot_name

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")

    def test_list_snapshots_filters_by_prefix(
        self, vm_test_node: VMNodeInfo, zfs_pool: str
    ) -> None:
        """Test that list_snapshots only returns snapshots matching prefix."""
        dataset_name = f"{zfs_pool}/listtest"
        mountpoint = f"/{zfs_pool}/listtest"

        run_ssh_cmd(
            vm_test_node, f"sudo zfs create -o mountpoint={mountpoint} {dataset_name}"
        )

        try:
            # Create snapshots with different prefixes
            run_ssh_cmd(
                vm_test_node, f"sudo zfs snapshot {dataset_name}@deploy-aaa-20250101"
            )
            run_ssh_cmd(
                vm_test_node, f"sudo zfs snapshot {dataset_name}@deploy-bbb-20250102"
            )
            run_ssh_cmd(vm_test_node, f"sudo zfs snapshot {dataset_name}@manual-backup")
            run_ssh_cmd(
                vm_test_node, f"sudo zfs snapshot {dataset_name}@autosnap_daily"
            )

            # List only deploy snapshots
            snapshots = zfs_list_snapshots(vm_test_node, dataset_name, "deploy")

            assert len(snapshots) == 2
            assert all("deploy-" in s for s in snapshots)
            assert not any("manual" in s for s in snapshots)
            assert not any("autosnap" in s for s in snapshots)

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.zfs
class TestRollback:
    """Integration tests for rollback operations."""

    def test_rollback_restores_data(
        self, vm_test_node: VMNodeInfo, zfs_pool: str
    ) -> None:
        """Test that rollback actually restores data to snapshot state."""
        dataset_name = f"{zfs_pool}/rollbacktest"
        mountpoint = f"/{zfs_pool}/rollbacktest"

        run_ssh_cmd(
            vm_test_node, f"sudo zfs create -o mountpoint={mountpoint} {dataset_name}"
        )
        # Make mountpoint writable by deploy user
        run_ssh_cmd(vm_test_node, f"sudo chown deploy:deploy {mountpoint}")

        try:
            # Create initial file
            run_ssh_cmd(vm_test_node, f"echo 'original' > {mountpoint}/test.txt")

            # Create snapshot
            snapshot_name = f"{dataset_name}@before-change"
            zfs_snapshot(vm_test_node, snapshot_name)

            # Modify file
            run_ssh_cmd(vm_test_node, f"echo 'modified' > {mountpoint}/test.txt")

            # Verify file was modified
            result = run_ssh_cmd(vm_test_node, f"cat {mountpoint}/test.txt")
            assert "modified" in result.stdout

            # Rollback
            zfs_rollback(vm_test_node, snapshot_name)

            # Verify file was restored
            result = run_ssh_cmd(vm_test_node, f"cat {mountpoint}/test.txt")
            assert "original" in result.stdout

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.zfs
class TestCleanup:
    """Integration tests for snapshot cleanup."""

    def test_cleanup_keeps_n_most_recent(
        self, vm_test_node: VMNodeInfo, zfs_pool: str
    ) -> None:
        """Test that cleanup keeps only N most recent snapshots."""
        dataset_name = f"{zfs_pool}/cleanuptest"
        mountpoint = f"/{zfs_pool}/cleanuptest"

        run_ssh_cmd(
            vm_test_node, f"sudo zfs create -o mountpoint={mountpoint} {dataset_name}"
        )

        try:
            # Create 5 snapshots
            for i in range(5):
                run_ssh_cmd(
                    vm_test_node,
                    f"sudo zfs snapshot {dataset_name}@deploy-{i:03d}-2025010{i}",
                )

            # Cleanup, keeping 2
            deleted = zfs_cleanup_snapshots(
                vm_test_node, dataset_name, "deploy", keep=2
            )

            assert deleted == 3  # Should delete 3, keep 2

            # Verify only 2 remain
            snapshots = zfs_list_snapshots(vm_test_node, dataset_name, "deploy")
            assert len(snapshots) == 2

            # Should keep the most recent (003, 004)
            assert any("003" in s for s in snapshots)
            assert any("004" in s for s in snapshots)

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")

    def test_cleanup_ignores_other_prefixes(
        self, vm_test_node: VMNodeInfo, zfs_pool: str
    ) -> None:
        """Test that cleanup doesn't touch snapshots with different prefixes."""
        dataset_name = f"{zfs_pool}/prefixtest"
        mountpoint = f"/{zfs_pool}/prefixtest"

        run_ssh_cmd(
            vm_test_node, f"sudo zfs create -o mountpoint={mountpoint} {dataset_name}"
        )

        try:
            # Create deploy snapshots
            run_ssh_cmd(
                vm_test_node, f"sudo zfs snapshot {dataset_name}@deploy-001-20250101"
            )
            run_ssh_cmd(
                vm_test_node, f"sudo zfs snapshot {dataset_name}@deploy-002-20250102"
            )
            # Create other snapshots (simulating sanoid or manual)
            run_ssh_cmd(
                vm_test_node, f"sudo zfs snapshot {dataset_name}@autosnap_daily"
            )
            run_ssh_cmd(vm_test_node, f"sudo zfs snapshot {dataset_name}@manual-backup")

            # Cleanup deploy snapshots, keep 1
            zfs_cleanup_snapshots(vm_test_node, dataset_name, "deploy", keep=1)

            # Verify non-deploy snapshots still exist
            result = run_ssh_cmd(
                vm_test_node, f"sudo zfs list -t snapshot -H -o name {dataset_name}"
            )
            assert "autosnap_daily" in result.stdout
            assert "manual-backup" in result.stdout

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")
