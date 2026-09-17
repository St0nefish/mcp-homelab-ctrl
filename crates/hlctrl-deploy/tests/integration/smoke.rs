//! Smoke tests: verify that the basic VM infrastructure the deploy tests rely on
//! is available and healthy.
//!
//! These tests do NOT invoke the `hlctrl-deploy` binary — they use raw SSH to
//! confirm the guest environment (connectivity, ZFS disk, btrfs disk, Docker).
//!
//! All tests are `#[ignore]`-gated and must be run explicitly:
//!   cargo test -p hlctrl-deploy --test integration smoke -- --ignored --test-threads=1

use serial_test::serial;

use crate::common::ssh::ssh;

// NOTE: --test-threads=1 is required when running integration tests directly.
// The `#[serial]` markers are the code-level guarantee that prevents concurrent
// VM-side state changes (ZFS/btrfs teardown races) even if thread count is raised.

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
    assert_eq!(
        out.status, 0,
        "ZFS tools or /dev/vdb not available: {}",
        out.stderr
    );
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
    assert_eq!(
        out.status, 0,
        "btrfs tools or /dev/vdc not available: {}",
        out.stderr
    );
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
