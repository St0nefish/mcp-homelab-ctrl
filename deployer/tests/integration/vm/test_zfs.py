"""
ZFS integration tests using real VM with ZFS support.

These tests create actual ZFS pools and datasets on the test VM,
verifying that ZFSManager works correctly against a real system.

The VM has /dev/vdb available as an empty disk for pool creation.
"""

from __future__ import annotations

import subprocess
from typing import Iterator

import pytest

from deployer.config import DatasetConfig
from deployer.ssh import SSHClient
from deployer.zfs import ZFSManager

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
@pytest.mark.zfs
class TestPrepare:
    """Integration tests for prepare method."""

    def test_creates_new_dataset(self, vm_test_node: VMNodeInfo, zfs_pool: str, ssh_client: SSHClient) -> None:
        """Test creating a new ZFS dataset."""
        dataset_name = f"{zfs_pool}/testdata"
        mountpoint = f"/{zfs_pool}/testdata"

        dataset = DatasetConfig(
            name=dataset_name,
            mountpoint=mountpoint,
            owner="deploy",
            group="deploy",
        )

        manager = ZFSManager(ssh=ssh_client, datasets=[dataset])

        try:
            # Create the dataset
            manager.prepare()

            # Verify dataset exists
            result = run_ssh_cmd(vm_test_node, f"sudo zfs list {dataset_name}")
            assert result.returncode == 0, f"Dataset not created: {result.stderr}"

            # Verify mountpoint
            result = run_ssh_cmd(
                vm_test_node, f"sudo zfs get -H -o value mountpoint {dataset_name}"
            )
            assert result.stdout.strip() == mountpoint

            # Verify ownership
            result = run_ssh_cmd(vm_test_node, f"stat -c '%U:%G' {mountpoint}")
            assert result.stdout.strip() == "deploy:deploy"

        finally:
            # Cleanup
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")

    def test_creates_dataset_with_properties(self, vm_test_node: VMNodeInfo, zfs_pool: str, ssh_client: SSHClient) -> None:
        """Test creating a dataset with custom ZFS properties."""
        dataset_name = f"{zfs_pool}/compressed"
        mountpoint = f"/{zfs_pool}/compressed"

        dataset = DatasetConfig(
            name=dataset_name,
            mountpoint=mountpoint,
            properties={"compression": "lz4", "atime": "off"},
        )

        manager = ZFSManager(ssh=ssh_client, datasets=[dataset])

        try:
            manager.prepare()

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

    def test_validates_existing_dataset(self, vm_test_node: VMNodeInfo, zfs_pool: str, ssh_client: SSHClient) -> None:
        """Test that existing datasets are validated without recreation."""
        dataset_name = f"{zfs_pool}/existing"
        mountpoint = f"/{zfs_pool}/existing"

        # Create dataset manually first
        run_ssh_cmd(
            vm_test_node, f"sudo zfs create -o mountpoint={mountpoint} {dataset_name}"
        )

        try:
            dataset = DatasetConfig(
                name=dataset_name,
                mountpoint=mountpoint,
            )

            manager = ZFSManager(ssh=ssh_client, datasets=[dataset])

            # Should succeed - dataset exists with correct mountpoint
            manager.prepare()

            # Dataset should still exist
            result = run_ssh_cmd(vm_test_node, f"sudo zfs list {dataset_name}")
            assert result.returncode == 0

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")

    def test_creates_nested_datasets(self, vm_test_node: VMNodeInfo, zfs_pool: str, ssh_client: SSHClient) -> None:
        """Test creating nested/child datasets."""
        parent_name = f"{zfs_pool}/parent"
        child_name = f"{zfs_pool}/parent/child"

        datasets = [
            DatasetConfig(
                name=parent_name,
                mountpoint=f"/{parent_name}",
            ),
            DatasetConfig(
                name=child_name,
                mountpoint=f"/{child_name}",
            ),
        ]

        manager = ZFSManager(ssh=ssh_client, datasets=datasets)

        try:
            manager.prepare()

            # Verify both exist
            result = run_ssh_cmd(vm_test_node, f"sudo zfs list {parent_name}")
            assert result.returncode == 0

            result = run_ssh_cmd(vm_test_node, f"sudo zfs list {child_name}")
            assert result.returncode == 0

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {parent_name}")


@pytest.mark.integration
@pytest.mark.vm
@pytest.mark.zfs
class TestSnapshot:
    """Integration tests for snapshot operations."""

    def test_creates_snapshot(self, vm_test_node: VMNodeInfo, zfs_pool: str, ssh_client: SSHClient) -> None:
        """Test creating a snapshot of a dataset."""
        dataset_name = f"{zfs_pool}/snaptest"
        mountpoint = f"/{zfs_pool}/snaptest"

        # Create dataset first
        run_ssh_cmd(
            vm_test_node, f"sudo zfs create -o mountpoint={mountpoint} {dataset_name}"
        )

        try:
            dataset = DatasetConfig(name=dataset_name, mountpoint=mountpoint)
            manager = ZFSManager(ssh=ssh_client, datasets=[dataset])

            # Create snapshot
            snapshots = manager.snapshot(prefix="deploy", git_sha="abc1234def")

            assert len(snapshots) == 1
            assert dataset_name in snapshots[0]
            assert "deploy-abc1234" in snapshots[0]

            # Verify snapshot exists on VM
            result = run_ssh_cmd(
                vm_test_node, f"sudo zfs list -t snapshot {snapshots[0]}"
            )
            assert result.returncode == 0

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")

    def test_list_snapshots_filters_by_prefix(self, vm_test_node: VMNodeInfo, zfs_pool: str, ssh_client: SSHClient) -> None:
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
            run_ssh_cmd(
                vm_test_node, f"sudo zfs snapshot {dataset_name}@manual-backup"
            )
            run_ssh_cmd(
                vm_test_node, f"sudo zfs snapshot {dataset_name}@autosnap_daily"
            )

            manager = ZFSManager(ssh=ssh_client, datasets=[])

            # List only deploy snapshots
            snapshots = manager.list_snapshots(dataset_name, "deploy")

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

    def test_rollback_restores_data(self, vm_test_node: VMNodeInfo, zfs_pool: str, ssh_client: SSHClient) -> None:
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
            run_ssh_cmd(vm_test_node, f"sudo zfs snapshot {snapshot_name}")

            # Modify file
            run_ssh_cmd(vm_test_node, f"echo 'modified' > {mountpoint}/test.txt")

            # Verify file was modified
            result = run_ssh_cmd(vm_test_node, f"cat {mountpoint}/test.txt")
            assert "modified" in result.stdout

            manager = ZFSManager(ssh=ssh_client, datasets=[])

            # Rollback
            manager.rollback(snapshot_name)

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

    def test_cleanup_keeps_n_most_recent(self, vm_test_node: VMNodeInfo, zfs_pool: str, ssh_client: SSHClient) -> None:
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

            dataset = DatasetConfig(name=dataset_name, mountpoint=mountpoint)
            manager = ZFSManager(ssh=ssh_client, datasets=[dataset])

            # Cleanup, keeping 2
            deleted = manager.cleanup(prefix="deploy", keep=2)

            assert deleted == 3  # Should delete 3, keep 2

            # Verify only 2 remain
            snapshots = manager.list_snapshots(dataset_name, "deploy")
            assert len(snapshots) == 2

            # Should keep the most recent (003, 004)
            assert any("003" in s for s in snapshots)
            assert any("004" in s for s in snapshots)

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")

    def test_cleanup_ignores_other_prefixes(self, vm_test_node: VMNodeInfo, zfs_pool: str, ssh_client: SSHClient) -> None:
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
            run_ssh_cmd(
                vm_test_node, f"sudo zfs snapshot {dataset_name}@manual-backup"
            )

            dataset = DatasetConfig(name=dataset_name, mountpoint=mountpoint)
            manager = ZFSManager(ssh=ssh_client, datasets=[dataset])

            # Cleanup deploy snapshots, keep 1
            manager.cleanup(prefix="deploy", keep=1)

            # Verify non-deploy snapshots still exist
            result = run_ssh_cmd(
                vm_test_node, f"sudo zfs list -t snapshot -H -o name {dataset_name}"
            )
            assert "autosnap_daily" in result.stdout
            assert "manual-backup" in result.stdout

        finally:
            run_ssh_cmd(vm_test_node, f"sudo zfs destroy -r {dataset_name}")
