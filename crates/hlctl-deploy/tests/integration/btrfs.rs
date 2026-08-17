//! Btrfs storage unit-style integration tests: subvolume creation, snapshots,
//! rollback, and cleanup.
//!
//! Ported from homelab-deployer/tests/integration/btrfs.rs.
//! All tests require a live VM with /dev/vdc and are `#[ignore]`-gated.

use serial_test::serial;

use crate::common::fixtures::BtrfsMount;
use crate::common::ssh::{ssh, ssh_check};
use crate::common::vm::VmNode;

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

fn btrfs_subvolume_exists(vm: &VmNode, path: &str) -> bool {
    let out = ssh(vm, &format!("sudo btrfs subvolume show {path} 2>/dev/null"));
    out.status == 0
}

/// Create a btrfs subvolume with optional ownership. Also creates `.snapshots` dir.
fn btrfs_create_subvolume(vm: &VmNode, path: &str, owner: &str, group: &str) {
    let out = ssh(vm, &format!("sudo btrfs subvolume create {path}"));
    assert!(
        out.status == 0,
        "btrfs subvolume create failed: {}",
        out.stderr
    );

    // Create .snapshots directory
    let out = ssh(vm, &format!("sudo mkdir -p {path}/.snapshots"));
    assert!(out.status == 0, "mkdir .snapshots failed: {}", out.stderr);

    if owner != "root" || group != "root" {
        let out = ssh(
            vm,
            &format!("sudo chown {owner}:{group} {path} {path}/.snapshots"),
        );
        assert!(out.status == 0, "chown failed: {}", out.stderr);
    }
}

/// Create a read-only btrfs snapshot.
fn btrfs_snapshot(vm: &VmNode, src_path: &str, snapshot_path: &str) {
    let out = ssh(
        vm,
        &format!("sudo btrfs subvolume snapshot -r {src_path} {snapshot_path}"),
    );
    assert!(out.status == 0, "btrfs snapshot failed: {}", out.stderr);
}

/// Rollback a btrfs subvolume to a snapshot.
///
/// Moves current subvolume to `.old`, creates a writable snapshot from the
/// read-only snapshot, then deletes `.old`.
fn btrfs_rollback(vm: &VmNode, subvol_path: &str, snapshot_path: &str) {
    let old_path = format!("{subvol_path}.old");

    // Move current subvolume aside (snapshot moves with it)
    let out = ssh(vm, &format!("sudo mv {subvol_path} {old_path}"));
    assert!(out.status == 0, "mv to .old failed: {}", out.stderr);

    // Snapshot path is now under .old since we moved the parent
    let old_snapshot_path = snapshot_path.replacen(subvol_path, &old_path, 1);

    // Create writable snapshot from the read-only snapshot
    let out = ssh(
        vm,
        &format!("sudo btrfs subvolume snapshot {old_snapshot_path} {subvol_path}"),
    );
    assert!(
        out.status == 0,
        "btrfs snapshot for rollback failed: {}",
        out.stderr
    );

    // Delete old subvolume (best-effort)
    ssh(vm, &format!("sudo btrfs subvolume delete {old_path}"));
}

/// List btrfs snapshots matching a prefix, newest first (as returned by `ls -1t`).
fn btrfs_list_snapshots(vm: &VmNode, subvol_path: &str, prefix: &str) -> Vec<String> {
    let out = ssh(vm, &format!("ls -1t {subvol_path}/.snapshots/ 2>/dev/null"));
    if out.status != 0 {
        return vec![];
    }
    out.stdout
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty() && name.starts_with(&format!("{prefix}-")))
        .map(|name| format!("{subvol_path}/.snapshots/{name}"))
        .collect()
}

/// Delete oldest snapshots exceeding keep count. Returns number deleted.
fn btrfs_cleanup_snapshots(vm: &VmNode, subvol_path: &str, prefix: &str, keep: usize) -> usize {
    let snapshots = btrfs_list_snapshots(vm, subvol_path, prefix);
    // snapshots are newest-first, so delete from the end
    let to_delete = &snapshots[keep.min(snapshots.len())..];
    let mut deleted = 0;
    for snap in to_delete {
        let out = ssh(vm, &format!("sudo btrfs subvolume delete {snap}"));
        if out.status == 0 {
            deleted += 1;
        }
    }
    deleted
}

// ---------------------------------------------------------------------------
// Tests: Subvolume creation
// ---------------------------------------------------------------------------

#[test]
#[ignore]
#[serial(btrfs)]
fn test_creates_new_subvolume() {
    let vm = crate::common::vm::vm_node();
    let mount = BtrfsMount::new(vm, "/testbtrfs");

    let subvol_path = format!("{}/testdata", mount.path);

    btrfs_create_subvolume(vm, &subvol_path, "deployer", "deployer");

    // Verify subvolume exists
    assert!(
        btrfs_subvolume_exists(vm, &subvol_path),
        "Subvolume {subvol_path} should exist"
    );

    // Verify ownership
    let out = ssh_check(vm, &format!("stat -c '%U:%G' {subvol_path}"));
    assert_eq!(out.stdout.trim(), "deployer:deployer", "Ownership mismatch");

    // Verify .snapshots directory was created
    let out = ssh(vm, &format!("ls -la {subvol_path}/.snapshots"));
    assert_eq!(
        out.status, 0,
        ".snapshots directory not created: {}",
        out.stderr
    );

    // Cleanup
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true"),
    );
    ssh(vm, &format!("sudo btrfs subvolume delete {subvol_path}"));
}

#[test]
#[ignore]
#[serial(btrfs)]
fn test_validates_existing_subvolume() {
    let vm = crate::common::vm::vm_node();
    let mount = BtrfsMount::new(vm, "/testbtrfs");

    let subvol_path = format!("{}/existing", mount.path);

    // Create subvolume manually first
    ssh_check(vm, &format!("sudo btrfs subvolume create {subvol_path}"));
    ssh_check(vm, &format!("sudo mkdir -p {subvol_path}/.snapshots"));

    // Subvolume should exist
    assert!(
        btrfs_subvolume_exists(vm, &subvol_path),
        "Subvolume {subvol_path} should exist"
    );

    let out = ssh(vm, &format!("sudo btrfs subvolume show {subvol_path}"));
    assert_eq!(out.status, 0, "btrfs subvolume show failed: {}", out.stderr);

    // Cleanup
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true"),
    );
    ssh(vm, &format!("sudo btrfs subvolume delete {subvol_path}"));
}

#[test]
#[ignore]
#[serial(btrfs)]
fn test_creates_nested_subvolumes() {
    let vm = crate::common::vm::vm_node();
    let mount = BtrfsMount::new(vm, "/testbtrfs");

    let parent_path = format!("{}/parent", mount.path);
    let child_path = format!("{}/parent/child", mount.path);

    btrfs_create_subvolume(vm, &parent_path, "root", "root");
    btrfs_create_subvolume(vm, &child_path, "root", "root");

    // Verify both exist
    assert!(
        btrfs_subvolume_exists(vm, &parent_path),
        "Parent subvolume should exist"
    );
    assert!(
        btrfs_subvolume_exists(vm, &child_path),
        "Child subvolume should exist"
    );

    // Cleanup (children before parents)
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {child_path}/.snapshots 2>/dev/null || true"),
    );
    ssh(vm, &format!("sudo btrfs subvolume delete {child_path}"));
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {parent_path}/.snapshots 2>/dev/null || true"),
    );
    ssh(vm, &format!("sudo btrfs subvolume delete {parent_path}"));
}

// ---------------------------------------------------------------------------
// Tests: Snapshots
// ---------------------------------------------------------------------------

#[test]
#[ignore]
#[serial(btrfs)]
fn test_creates_snapshot() {
    let vm = crate::common::vm::vm_node();
    let mount = BtrfsMount::new(vm, "/testbtrfs");

    let subvol_path = format!("{}/snaptest", mount.path);

    // Create subvolume first
    ssh_check(vm, &format!("sudo btrfs subvolume create {subvol_path}"));
    ssh_check(vm, &format!("sudo mkdir -p {subvol_path}/.snapshots"));
    ssh_check(
        vm,
        &format!("sudo chown deployer:deployer {subvol_path} {subvol_path}/.snapshots"),
    );

    let snapshot_name = format!("{subvol_path}/.snapshots/deploy-123-20250101T000000");
    btrfs_snapshot(vm, &subvol_path, &snapshot_name);

    // Verify snapshot exists on VM
    let out = ssh(vm, &format!("sudo btrfs subvolume show {snapshot_name}"));
    assert_eq!(out.status, 0, "Snapshot should exist: {}", out.stderr);
    assert!(
        snapshot_name.contains("deploy-123"),
        "Snapshot name should contain 'deploy-123'"
    );

    // Cleanup snapshots first, then subvolume
    let list_out = ssh(vm, &format!("ls {subvol_path}/.snapshots/ 2>/dev/null"));
    for name in list_out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        ssh(
            vm,
            &format!(
                "sudo btrfs subvolume delete {subvol_path}/.snapshots/{name} 2>/dev/null || true"
            ),
        );
    }
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true"),
    );
    ssh(vm, &format!("sudo btrfs subvolume delete {subvol_path}"));
}

#[test]
#[ignore]
#[serial(btrfs)]
fn test_list_snapshots_filters_by_prefix() {
    let vm = crate::common::vm::vm_node();
    let mount = BtrfsMount::new(vm, "/testbtrfs");

    let subvol_path = format!("{}/listtest", mount.path);

    ssh_check(vm, &format!("sudo btrfs subvolume create {subvol_path}"));
    ssh_check(vm, &format!("sudo mkdir -p {subvol_path}/.snapshots"));
    ssh_check(
        vm,
        &format!("sudo chown deployer:deployer {subvol_path} {subvol_path}/.snapshots"),
    );

    // Create snapshots with different prefixes
    ssh_check(
        vm,
        &format!(
            "sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-aaa-20250101"
        ),
    );
    ssh_check(
        vm,
        &format!(
            "sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-bbb-20250102"
        ),
    );
    ssh_check(
        vm,
        &format!(
            "sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/manual-backup"
        ),
    );

    // List only deploy snapshots
    let snapshots = btrfs_list_snapshots(vm, &subvol_path, "deploy");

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

    // Cleanup
    for name in [
        "deploy-aaa-20250101",
        "deploy-bbb-20250102",
        "manual-backup",
    ] {
        ssh(
            vm,
            &format!(
                "sudo btrfs subvolume delete {subvol_path}/.snapshots/{name} 2>/dev/null || true"
            ),
        );
    }
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true"),
    );
    ssh(vm, &format!("sudo btrfs subvolume delete {subvol_path}"));
}

// ---------------------------------------------------------------------------
// Tests: Rollback
// ---------------------------------------------------------------------------

#[test]
#[ignore]
#[serial(btrfs)]
fn test_rollback_restores_data() {
    let vm = crate::common::vm::vm_node();
    let mount = BtrfsMount::new(vm, "/testbtrfs");

    let subvol_path = format!("{}/rollbacktest", mount.path);

    ssh_check(vm, &format!("sudo btrfs subvolume create {subvol_path}"));
    ssh_check(vm, &format!("sudo mkdir -p {subvol_path}/.snapshots"));
    ssh_check(
        vm,
        &format!("sudo chown deployer:deployer {subvol_path} {subvol_path}/.snapshots"),
    );

    // Create initial file
    ssh_check(vm, &format!("echo 'original' > {subvol_path}/test.txt"));

    // Create snapshot
    let snapshot_path = format!("{subvol_path}/.snapshots/before-change");
    btrfs_snapshot(vm, &subvol_path, &snapshot_path);

    // Modify file
    ssh_check(vm, &format!("echo 'modified' > {subvol_path}/test.txt"));

    // Verify file was modified
    let out = ssh_check(vm, &format!("cat {subvol_path}/test.txt"));
    assert!(
        out.stdout.contains("modified"),
        "File should contain 'modified': {}",
        out.stdout
    );

    // Rollback
    btrfs_rollback(vm, &subvol_path, &snapshot_path);

    // Verify file was restored
    let out = ssh_check(vm, &format!("cat {subvol_path}/test.txt"));
    assert!(
        out.stdout.contains("original"),
        "File should contain 'original' after rollback: {}",
        out.stdout
    );

    // Cleanup — after rollback, .snapshots is inside subvol again
    ssh(
        vm,
        &format!(
            "sudo btrfs subvolume delete {subvol_path}/.snapshots/before-change 2>/dev/null || true"
        ),
    );
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true"),
    );
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {subvol_path}.old 2>/dev/null || true"),
    );
    ssh(vm, &format!("sudo btrfs subvolume delete {subvol_path}"));
}

// ---------------------------------------------------------------------------
// Tests: Cleanup
// ---------------------------------------------------------------------------

#[test]
#[ignore]
#[serial(btrfs)]
fn test_cleanup_keeps_n_most_recent() {
    let vm = crate::common::vm::vm_node();
    let mount = BtrfsMount::new(vm, "/testbtrfs");

    let subvol_path = format!("{}/cleanuptest", mount.path);

    ssh_check(vm, &format!("sudo btrfs subvolume create {subvol_path}"));
    ssh_check(vm, &format!("sudo mkdir -p {subvol_path}/.snapshots"));
    ssh_check(
        vm,
        &format!("sudo chown deployer:deployer {subvol_path} {subvol_path}/.snapshots"),
    );

    // Create 5 snapshots
    for i in 0..5usize {
        ssh_check(
            vm,
            &format!(
                "sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-{i:03}-2025010{i}"
            ),
        );
    }

    // Cleanup, keeping 2
    let deleted = btrfs_cleanup_snapshots(vm, &subvol_path, "deploy", 2);
    assert_eq!(deleted, 3, "Should delete 3 snapshots, keep 2");

    // Verify only 2 remain
    let snapshots = btrfs_list_snapshots(vm, &subvol_path, "deploy");
    assert_eq!(
        snapshots.len(),
        2,
        "Should have exactly 2 remaining snapshots"
    );

    // Cleanup all remaining snapshots
    for i in 0..5usize {
        ssh(
            vm,
            &format!(
                "sudo btrfs subvolume delete {subvol_path}/.snapshots/deploy-{i:03}-2025010{i} 2>/dev/null || true"
            ),
        );
    }
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true"),
    );
    ssh(vm, &format!("sudo btrfs subvolume delete {subvol_path}"));
}

#[test]
#[ignore]
#[serial(btrfs)]
fn test_cleanup_ignores_other_prefixes() {
    let vm = crate::common::vm::vm_node();
    let mount = BtrfsMount::new(vm, "/testbtrfs");

    let subvol_path = format!("{}/prefixtest", mount.path);

    ssh_check(vm, &format!("sudo btrfs subvolume create {subvol_path}"));
    ssh_check(vm, &format!("sudo mkdir -p {subvol_path}/.snapshots"));
    ssh_check(
        vm,
        &format!("sudo chown deployer:deployer {subvol_path} {subvol_path}/.snapshots"),
    );

    // Create deploy snapshots
    ssh_check(
        vm,
        &format!(
            "sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-001-20250101"
        ),
    );
    ssh_check(
        vm,
        &format!(
            "sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/deploy-002-20250102"
        ),
    );
    // Create other snapshots
    ssh_check(
        vm,
        &format!(
            "sudo btrfs subvolume snapshot -r {subvol_path} {subvol_path}/.snapshots/manual-backup"
        ),
    );

    // Cleanup deploy snapshots, keep 1
    btrfs_cleanup_snapshots(vm, &subvol_path, "deploy", 1);

    // Verify non-deploy snapshots still exist
    let out = ssh_check(vm, &format!("ls {subvol_path}/.snapshots/"));
    assert!(
        out.stdout.contains("manual-backup"),
        "manual-backup should still exist: {}",
        out.stdout
    );

    // Cleanup
    for name in [
        "deploy-001-20250101",
        "deploy-002-20250102",
        "manual-backup",
    ] {
        ssh(
            vm,
            &format!(
                "sudo btrfs subvolume delete {subvol_path}/.snapshots/{name} 2>/dev/null || true"
            ),
        );
    }
    ssh(
        vm,
        &format!("sudo btrfs subvolume delete {subvol_path}/.snapshots 2>/dev/null || true"),
    );
    ssh(vm, &format!("sudo btrfs subvolume delete {subvol_path}"));
}
