use crate::common::ssh::ssh;

#[test]
#[ignore]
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
fn test_docker_available() {
    let vm = crate::common::vm::vm_node();
    let out = ssh(vm, "docker info --format '{{.ServerVersion}}'");
    assert_eq!(out.status, 0, "Docker info failed: {}", out.stderr);
    assert!(
        !out.stdout.trim().is_empty(),
        "Expected non-empty Docker server version in stdout"
    );
}
