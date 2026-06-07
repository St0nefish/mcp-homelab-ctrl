use serial_test::serial;

use crate::common::deploy::run_deploy_project;
use crate::common::fixtures::ZfsPool;
use crate::common::ssh::{ssh, ssh_check};
use crate::common::vm::VmNode;

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

fn zfs_dataset_exists(vm: &VmNode, name: &str) -> bool {
    let out = ssh(vm, &format!("sudo zfs list -H -o name {name} 2>/dev/null"));
    out.status == 0
}

fn zfs_create_dataset(
    vm: &VmNode,
    name: &str,
    mountpoint: &str,
    owner: &str,
    group: &str,
    properties: Option<&[(&str, &str)]>,
) {
    let mut cmd = format!("sudo zfs create -o mountpoint={mountpoint}");
    if let Some(props) = properties {
        for (k, v) in props {
            cmd.push_str(&format!(" -o {k}={v}"));
        }
    }
    cmd.push(' ');
    cmd.push_str(name);

    let out = ssh(vm, &cmd);
    assert!(out.status == 0, "zfs create failed: {}", out.stderr);

    if owner != "root" || group != "root" {
        let out = ssh(vm, &format!("sudo chown {owner}:{group} {mountpoint}"));
        assert!(out.status == 0, "chown failed: {}", out.stderr);
    }
}

fn zfs_snapshot(vm: &VmNode, snapshot_name: &str) {
    let out = ssh(vm, &format!("sudo zfs snapshot {snapshot_name}"));
    assert!(out.status == 0, "zfs snapshot failed: {}", out.stderr);
}

fn zfs_rollback(vm: &VmNode, snapshot_name: &str) {
    let out = ssh(vm, &format!("sudo zfs rollback -r {snapshot_name}"));
    assert!(out.status == 0, "zfs rollback failed: {}", out.stderr);
}

/// List ZFS snapshots matching a prefix, oldest first.
fn zfs_list_snapshots(vm: &VmNode, dataset: &str, prefix: &str) -> Vec<String> {
    let out = ssh(
        vm,
        &format!("sudo zfs list -t snapshot -H -o name -s creation {dataset} 2>/dev/null"),
    );
    if out.status != 0 {
        return vec![];
    }
    out.stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && line.contains(&format!("@{prefix}-")))
        .map(|line| line.to_string())
        .collect()
}

/// Delete oldest snapshots exceeding keep count. Returns number deleted.
fn zfs_cleanup_snapshots(vm: &VmNode, dataset: &str, prefix: &str, keep: usize) -> usize {
    let snapshots = zfs_list_snapshots(vm, dataset, prefix);
    let to_delete_count = snapshots.len().saturating_sub(keep);
    let to_delete = &snapshots[..to_delete_count];
    let mut deleted = 0;
    for snap in to_delete {
        let out = ssh(vm, &format!("sudo zfs destroy {snap}"));
        if out.status == 0 {
            deleted += 1;
        }
    }
    deleted
}

// ---------------------------------------------------------------------------
// Tests: Dataset creation
// ---------------------------------------------------------------------------

#[test]
#[ignore]
#[serial(zfs)]
fn test_creates_new_dataset() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let dataset_name = format!("{}/testdata", pool.name);
    let mountpoint = format!("/{}/testdata", pool.name);

    zfs_create_dataset(vm, &dataset_name, &mountpoint, "deploy", "deploy", None);

    // Verify dataset exists
    assert!(
        zfs_dataset_exists(vm, &dataset_name),
        "Dataset {dataset_name} should exist"
    );

    // Verify mountpoint
    let out = ssh_check(
        vm,
        &format!("sudo zfs get -H -o value mountpoint {dataset_name}"),
    );
    assert_eq!(out.stdout.trim(), mountpoint, "Mountpoint mismatch");

    // Verify ownership
    let out = ssh_check(vm, &format!("stat -c '%U:%G' {mountpoint}"));
    assert_eq!(out.stdout.trim(), "deploy:deploy", "Ownership mismatch");

    // pool drops automatically, destroying the pool and all datasets
}

#[test]
#[ignore]
#[serial(zfs)]
fn test_creates_dataset_with_properties() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let dataset_name = format!("{}/compressed", pool.name);
    let mountpoint = format!("/{}/compressed", pool.name);

    zfs_create_dataset(
        vm,
        &dataset_name,
        &mountpoint,
        "root",
        "root",
        Some(&[("compression", "lz4"), ("atime", "off")]),
    );

    // Verify compression property
    let out = ssh_check(
        vm,
        &format!("sudo zfs get -H -o value compression {dataset_name}"),
    );
    assert_eq!(out.stdout.trim(), "lz4", "compression property mismatch");

    // Verify atime property
    let out = ssh_check(
        vm,
        &format!("sudo zfs get -H -o value atime {dataset_name}"),
    );
    assert_eq!(out.stdout.trim(), "off", "atime property mismatch");
}

#[test]
#[ignore]
#[serial(zfs)]
fn test_validates_existing_dataset() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let dataset_name = format!("{}/existing", pool.name);
    let mountpoint = format!("/{}/existing", pool.name);

    // Create dataset manually first
    ssh_check(
        vm,
        &format!("sudo zfs create -o mountpoint={mountpoint} {dataset_name}"),
    );

    // Dataset should exist with correct mountpoint
    assert!(
        zfs_dataset_exists(vm, &dataset_name),
        "Dataset {dataset_name} should exist"
    );

    let out = ssh_check(
        vm,
        &format!("sudo zfs get -H -o value mountpoint {dataset_name}"),
    );
    assert_eq!(out.stdout.trim(), mountpoint, "Mountpoint mismatch");
}

#[test]
#[ignore]
#[serial(zfs)]
fn test_creates_nested_datasets() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let parent_name = format!("{}/parent", pool.name);
    let child_name = format!("{}/parent/child", pool.name);

    zfs_create_dataset(
        vm,
        &parent_name,
        &format!("/{parent_name}"),
        "root",
        "root",
        None,
    );
    zfs_create_dataset(
        vm,
        &child_name,
        &format!("/{child_name}"),
        "root",
        "root",
        None,
    );

    // Verify both exist
    assert!(
        zfs_dataset_exists(vm, &parent_name),
        "Parent dataset should exist"
    );
    assert!(
        zfs_dataset_exists(vm, &child_name),
        "Child dataset should exist"
    );
}

// ---------------------------------------------------------------------------
// Tests: Snapshots
// ---------------------------------------------------------------------------

#[test]
#[ignore]
#[serial(zfs)]
fn test_creates_snapshot() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let dataset_name = format!("{}/snaptest", pool.name);
    let mountpoint = format!("/{}/snaptest", pool.name);

    ssh_check(
        vm,
        &format!("sudo zfs create -o mountpoint={mountpoint} {dataset_name}"),
    );

    let snapshot_name = format!("{dataset_name}@deploy-123-20250101T000000");
    zfs_snapshot(vm, &snapshot_name);

    // Verify snapshot exists on VM
    let out = ssh(vm, &format!("sudo zfs list -t snapshot {snapshot_name}"));
    assert_eq!(out.status, 0, "Snapshot should exist: {}", out.stderr);
    assert!(
        snapshot_name.contains("deploy-123"),
        "Snapshot name should contain 'deploy-123'"
    );
}

#[test]
#[ignore]
#[serial(zfs)]
fn test_list_snapshots_filters_by_prefix() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let dataset_name = format!("{}/listtest", pool.name);
    let mountpoint = format!("/{}/listtest", pool.name);

    ssh_check(
        vm,
        &format!("sudo zfs create -o mountpoint={mountpoint} {dataset_name}"),
    );

    // Create snapshots with different prefixes
    ssh_check(
        vm,
        &format!("sudo zfs snapshot {dataset_name}@deploy-aaa-20250101"),
    );
    ssh_check(
        vm,
        &format!("sudo zfs snapshot {dataset_name}@deploy-bbb-20250102"),
    );
    ssh_check(
        vm,
        &format!("sudo zfs snapshot {dataset_name}@manual-backup"),
    );
    ssh_check(
        vm,
        &format!("sudo zfs snapshot {dataset_name}@autosnap_daily"),
    );

    // List only deploy snapshots
    let snapshots = zfs_list_snapshots(vm, &dataset_name, "deploy");

    assert_eq!(
        snapshots.len(),
        2,
        "Should have exactly 2 deploy snapshots, got: {snapshots:?}"
    );
    assert!(
        snapshots.iter().all(|s| s.contains("deploy-")),
        "All snapshots should contain 'deploy-': {snapshots:?}"
    );
    assert!(
        !snapshots.iter().any(|s| s.contains("manual")),
        "No snapshots should contain 'manual': {snapshots:?}"
    );
    assert!(
        !snapshots.iter().any(|s| s.contains("autosnap")),
        "No snapshots should contain 'autosnap': {snapshots:?}"
    );
}

// ---------------------------------------------------------------------------
// Tests: Rollback
// ---------------------------------------------------------------------------

#[test]
#[ignore]
#[serial(zfs)]
fn test_rollback_restores_data() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let dataset_name = format!("{}/rollbacktest", pool.name);
    let mountpoint = format!("/{}/rollbacktest", pool.name);

    ssh_check(
        vm,
        &format!("sudo zfs create -o mountpoint={mountpoint} {dataset_name}"),
    );
    // Make mountpoint writable by deploy user
    ssh_check(vm, &format!("sudo chown deploy:deploy {mountpoint}"));

    // Create initial file
    ssh_check(vm, &format!("echo 'original' > {mountpoint}/test.txt"));

    // Create snapshot
    let snapshot_name = format!("{dataset_name}@before-change");
    zfs_snapshot(vm, &snapshot_name);

    // Modify file
    ssh_check(vm, &format!("echo 'modified' > {mountpoint}/test.txt"));

    // Verify file was modified
    let out = ssh_check(vm, &format!("cat {mountpoint}/test.txt"));
    assert!(
        out.stdout.contains("modified"),
        "File should contain 'modified': {}",
        out.stdout
    );

    // Rollback
    zfs_rollback(vm, &snapshot_name);

    // Verify file was restored
    let out = ssh_check(vm, &format!("cat {mountpoint}/test.txt"));
    assert!(
        out.stdout.contains("original"),
        "File should contain 'original' after rollback: {}",
        out.stdout
    );
}

// ---------------------------------------------------------------------------
// Tests: Cleanup
// ---------------------------------------------------------------------------

#[test]
#[ignore]
#[serial(zfs)]
fn test_cleanup_keeps_n_most_recent() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let dataset_name = format!("{}/cleanuptest", pool.name);
    let mountpoint = format!("/{}/cleanuptest", pool.name);

    ssh_check(
        vm,
        &format!("sudo zfs create -o mountpoint={mountpoint} {dataset_name}"),
    );

    // Create 5 snapshots
    for i in 0..5usize {
        ssh_check(
            vm,
            &format!("sudo zfs snapshot {dataset_name}@deploy-{i:03}-2025010{i}"),
        );
    }

    // Cleanup, keeping 2
    let deleted = zfs_cleanup_snapshots(vm, &dataset_name, "deploy", 2);
    assert_eq!(deleted, 3, "Should delete 3 snapshots, keep 2");

    // Verify only 2 remain
    let snapshots = zfs_list_snapshots(vm, &dataset_name, "deploy");
    assert_eq!(
        snapshots.len(),
        2,
        "Should have exactly 2 remaining snapshots"
    );

    // Should keep the most recent (003, 004)
    assert!(
        snapshots.iter().any(|s| s.contains("003")),
        "Snapshot 003 should be kept: {snapshots:?}"
    );
    assert!(
        snapshots.iter().any(|s| s.contains("004")),
        "Snapshot 004 should be kept: {snapshots:?}"
    );
}

#[test]
#[ignore]
#[serial(zfs)]
fn test_cleanup_ignores_other_prefixes() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let dataset_name = format!("{}/prefixtest", pool.name);
    let mountpoint = format!("/{}/prefixtest", pool.name);

    ssh_check(
        vm,
        &format!("sudo zfs create -o mountpoint={mountpoint} {dataset_name}"),
    );

    // Create deploy snapshots
    ssh_check(
        vm,
        &format!("sudo zfs snapshot {dataset_name}@deploy-001-20250101"),
    );
    ssh_check(
        vm,
        &format!("sudo zfs snapshot {dataset_name}@deploy-002-20250102"),
    );
    // Create other snapshots (simulating sanoid or manual)
    ssh_check(
        vm,
        &format!("sudo zfs snapshot {dataset_name}@autosnap_daily"),
    );
    ssh_check(
        vm,
        &format!("sudo zfs snapshot {dataset_name}@manual-backup"),
    );

    // Cleanup deploy snapshots, keep 1
    zfs_cleanup_snapshots(vm, &dataset_name, "deploy", 1);

    // Verify non-deploy snapshots still exist
    let out = ssh_check(
        vm,
        &format!("sudo zfs list -t snapshot -H -o name {dataset_name}"),
    );
    assert!(
        out.stdout.contains("autosnap_daily"),
        "autosnap_daily should still exist: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("manual-backup"),
        "manual-backup should still exist: {}",
        out.stdout
    );
}

// ---------------------------------------------------------------------------
// Tests: E2E snapshot retention via deployer (issue #119)
// ---------------------------------------------------------------------------

/// test_zfs_snapshot_retention_via_deployer: deploy the same project 3 times
/// with `snapshots.keep: 2` and assert that exactly 2 deploy-prefix snapshots
/// remain on the pool after the third deploy.
///
/// Unlike the unit-style `test_cleanup_keeps_n_most_recent` above (which issues
/// `zfs destroy` directly), this test drives the deployer end-to-end so that the
/// real `src/storage/zfs.rs` cleanup code is exercised against live ZFS responses.
///
/// Also verifies that foreign-prefix snapshots (simulating sanoid or manual
/// backups) are left untouched.
#[test]
#[ignore]
#[serial(zfs)]
fn test_zfs_snapshot_retention_via_deployer() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    // Create a "foreign" snapshot on the retention-app-data dataset before any
    // deploy runs. After three deploys the deployer must not have touched it.
    // The dataset does not yet exist, so we create it here purely for this
    // out-of-band snapshot, then the deployer will manage it.
    // Strategy: plant the foreign snapshot after the first deploy (so the
    // dataset exists) but before we count final snapshots.

    // -------------------------------------------------------------------------
    // Deploy 1
    // -------------------------------------------------------------------------
    let r1 = run_deploy_project("zfs-retention", vm, "vm-node", "retention-app");
    assert!(
        r1.status == 0,
        "First deploy failed: {}\n{}",
        r1.stderr,
        r1.stdout
    );

    // Plant a foreign-prefix snapshot to verify isolation.
    ssh_check(
        vm,
        &format!(
            "sudo zfs snapshot {}/retention-app-data@autosnap-manual-001",
            pool.name
        ),
    );

    // -------------------------------------------------------------------------
    // Deploy 2
    // -------------------------------------------------------------------------
    let r2 = run_deploy_project("zfs-retention", vm, "vm-node", "retention-app");
    assert!(
        r2.status == 0,
        "Second deploy failed: {}\n{}",
        r2.stderr,
        r2.stdout
    );

    // -------------------------------------------------------------------------
    // Deploy 3 — this deploy triggers retention enforcement (keep=2 → delete oldest)
    // -------------------------------------------------------------------------
    let r3 = run_deploy_project("zfs-retention", vm, "vm-node", "retention-app");
    assert!(
        r3.status == 0,
        "Third deploy failed: {}\n{}",
        r3.stderr,
        r3.stdout
    );

    // -------------------------------------------------------------------------
    // Assert: exactly 2 deploy-prefix snapshots remain on retention-app-data
    // -------------------------------------------------------------------------
    let dataset = format!("{}/retention-app-data", pool.name);
    let deploy_snaps = zfs_list_snapshots(vm, &dataset, "deploy");
    assert_eq!(
        deploy_snaps.len(),
        2,
        "Expected exactly 2 deploy-prefix snapshots after keep=2 enforced by deployer, \
         got {}: {:?}",
        deploy_snaps.len(),
        deploy_snaps
    );

    // -------------------------------------------------------------------------
    // Assert: the foreign snapshot was NOT deleted
    // -------------------------------------------------------------------------
    let all_snaps = ssh_check(
        vm,
        &format!("sudo zfs list -t snapshot -H -o name {dataset}"),
    );
    assert!(
        all_snaps.stdout.contains("autosnap-manual-001"),
        "Foreign snapshot autosnap-manual-001 should be untouched by deployer cleanup\n{}",
        all_snaps.stdout
    );
}
