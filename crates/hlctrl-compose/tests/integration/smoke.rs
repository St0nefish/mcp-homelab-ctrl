//! VM integration tests: smoke — sanity that the VM + engine plumbing works.
//!
//! These tests do NOT exercise compose or Docker in depth; they verify that:
//! 1. The VM is reachable over SSH.
//! 2. Docker is available on the VM.
//! 3. The `docker compose` v2 plugin is available.
//! 4. The `OpenSshRunner` wired to the VM's port + key actually reaches the VM
//!    (i.e. the engine transport layer works, not just the raw `ssh` test helper).
//!
//! All tests are `#[ignore]` (no VM in CI by default) and `#[serial]` (one VM,
//! one Docker daemon — no concurrent test execution).

use hlctrl_core::remote_cmd::RemoteCmd;
use serial_test::serial;

use crate::common::ssh;
use crate::common::vm;

/// Verify that the VM is reachable over SSH and `echo hello` works.
///
/// Calls `vm_node()` which performs the full infrastructure validation on first
/// invocation (SSH availability + Docker daemon + compose plugin).
#[tokio::test]
#[ignore]
#[serial]
async fn test_vm_reachable() {
    let vm = vm::vm_node();
    let out = ssh::ssh(vm, "echo hello");
    assert_eq!(out.status, 0, "ssh echo failed: {}", out.stderr);
    assert!(
        out.stdout.contains("hello"),
        "expected 'hello' in stdout; got: {:?}",
        out.stdout
    );
}

/// Verify that the Docker daemon is running on the VM and reports a version.
#[tokio::test]
#[ignore]
#[serial]
async fn test_docker_available() {
    let vm = vm::vm_node();
    let out = ssh::ssh(vm, "docker info --format '{{.ServerVersion}}'");
    assert_eq!(
        out.status, 0,
        "docker info failed (exit {}): {}",
        out.status, out.stderr
    );
    assert!(
        !out.stdout.trim().is_empty(),
        "expected non-empty Docker server version in stdout; got: {:?}",
        out.stdout
    );
}

/// Verify that the `docker compose` v2 plugin is installed and accessible for
/// the deployer user (without sudo).
#[tokio::test]
#[ignore]
#[serial]
async fn test_docker_compose_v2_available() {
    let vm = vm::vm_node();
    let out = ssh::ssh(vm, "docker compose version");
    assert_eq!(
        out.status, 0,
        "docker compose version failed (exit {}): {}",
        out.status, out.stderr
    );
    // "Docker Compose version v2.x.y" or similar — just check non-empty.
    assert!(
        !out.stdout.trim().is_empty(),
        "expected compose version string in stdout; got: {:?}",
        out.stdout
    );
}

/// Verify that the `OpenSshRunner` built by `common::vm::runner()` — the same
/// runner the engine uses in production — can reach the VM.
///
/// This test drives `runner.run_remote()` directly to confirm that the port-
/// configured `OpenSshRunner` (engine transport) reaches the guest, not just
/// the raw `ssh()` helper (which uses its own `ssh` invocation).
#[tokio::test]
#[ignore]
#[serial]
async fn test_engine_runner_round_trips() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);

    // Drive the engine's SSH transport directly — this is the actual path the
    // compose engine takes, not the test helper's `ssh()` call.
    let result = runner
        .run_remote(
            &vm.host,
            &vm.user,
            &RemoteCmd::new("echo").unwrap().arg("from-engine").unwrap(),
        )
        .await;

    assert!(
        result.is_ok(),
        "engine runner.run_remote returned Err: {:?}",
        result.err()
    );

    let out = result.unwrap();
    assert_eq!(
        out.exit_code, 0,
        "expected exit_code 0; got {}",
        out.exit_code
    );
    assert!(
        out.stdout.contains("from-engine"),
        "expected 'from-engine' in stdout; got: {:?}",
        out.stdout
    );
}
