use serial_test::serial;

use crate::common::ssh::ssh;

// NOTE: --test-threads=1 is required when running integration tests directly
// (e.g. `cargo test --test integration -- --ignored --test-threads=1`).
// The #[serial] markers below are the code-level guarantee: they prevent
// concurrent ZFS/btrfs teardown races if the thread count is ever raised.

#[test]
#[ignore]
#[serial(vm)]
fn test_ssh_connectivity() {
    let vm = crate::common::vm::vm_node();
    let out = ssh(vm, "echo 'hello from VM'");
    assert_eq!(out.status, 0, "SSH command failed: {}", out.stderr);
    assert!(
        out.stdout.contains("hello from VM"),
        "Expected 'hello from VM' in stdout, got: {}",
        out.stdout
    );
}

#[test]
#[ignore]
#[serial(zfs)]
fn test_zfs_available() {
    let vm = crate::common::vm::vm_node();
    let out = ssh(vm, "zpool list && ls -la /dev/vdb");
    assert_eq!(out.status, 0, "Command failed: {}", out.stderr);
    assert!(
        out.stdout.contains("/dev/vdb"),
        "Expected '/dev/vdb' in stdout, got: {}",
        out.stdout
    );
}

#[test]
#[ignore]
#[serial(btrfs)]
fn test_btrfs_available() {
    let vm = crate::common::vm::vm_node();
    let out = ssh(vm, "btrfs --version && ls -la /dev/vdc");
    assert_eq!(out.status, 0, "Command failed: {}", out.stderr);
    assert!(
        out.stdout.contains("/dev/vdc"),
        "Expected '/dev/vdc' in stdout, got: {}",
        out.stdout
    );
}

#[test]
#[ignore]
#[serial(vm)]
fn test_docker_available() {
    let vm = crate::common::vm::vm_node();
    let out = ssh(vm, "docker info --format '{{.ServerVersion}}'");
    assert_eq!(out.status, 0, "Docker info failed: {}", out.stderr);
    assert!(
        !out.stdout.trim().is_empty(),
        "Expected non-empty Docker server version in stdout"
    );
}
