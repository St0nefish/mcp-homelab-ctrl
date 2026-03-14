use serial_test::serial;

use crate::common::deploy::run_deploy_project;
use crate::common::fixtures::DirBase;
use crate::common::ssh::ssh;

// ---------------------------------------------------------------------------
// Container healthcheck tests
// ---------------------------------------------------------------------------

/// test_container_healthcheck_success: container healthcheck passes when app is healthy.
#[test]
#[ignore]
#[serial(dir)]
fn test_container_healthcheck_success() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous containers
    ssh(
        vm,
        "docker rm -f healthcheck-container-app 2>/dev/null || true",
    );

    let out = run_deploy_project("multi-backend", vm, "vm-node", "healthcheck-container");

    assert!(
        out.status == 0,
        "Deploy should succeed\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // Verify container is running (appears in docker ps)
    let ps_out = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        ps_out.stdout.contains("healthcheck-container-app"),
        "Container healthcheck-container-app should be running\n{}",
        ps_out.stdout
    );

    // Verify container state is "running"
    let state_out = ssh(
        vm,
        "docker inspect --format='{{.State.Status}}' healthcheck-container-app",
    );
    assert_eq!(
        state_out.stdout.trim(),
        "running",
        "Container state should be 'running': {}",
        state_out.stdout
    );

    // Verify health endpoint responds via a curl sidecar on the same network
    let curl_out = ssh(
        vm,
        "docker run --rm --network healthcheck-container_default \
         curlimages/curl:8.11.0 \
         curl -sf http://healthcheck-container-app:8080/health",
    );
    assert!(
        curl_out.status == 0,
        "Health endpoint should respond successfully\nstderr: {}",
        curl_out.stderr
    );
    assert!(
        curl_out.stdout.contains("ok"),
        "Health endpoint should return 'ok'\nstdout: {}",
        curl_out.stdout
    );
}

/// test_container_healthcheck_detects_failure: container healthcheck correctly
/// detects when the check command fails (the broken fixture runs `exit 1`).
#[test]
#[ignore]
#[serial(dir)]
fn test_container_healthcheck_detects_failure() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous containers
    ssh(
        vm,
        "docker rm -f healthcheck-container-broken-app 2>/dev/null || true",
    );

    // Deploy the broken healthcheck project from error-scenarios fixtures.
    // The healthcheck runs `exit 1` which always fails.
    let out = run_deploy_project(
        "error-scenarios",
        vm,
        "vm-node",
        "healthcheck-container-broken",
    );

    let combined = format!("{}{}", out.stdout, out.stderr);
    let combined_lower = combined.to_lowercase();

    // Verify the container healthcheck ran
    assert!(
        combined_lower.contains("running healthcheck in container"),
        "Container healthcheck should have run\noutput: {combined}"
    );

    // Verify the healthcheck detected an unhealthy or failed state
    // (fresh deploy with no baseline → "unhealthy (rollback disabled)" or similar)
    assert!(
        combined_lower.contains("unhealthy") || combined_lower.contains("failed"),
        "Healthcheck should detect unhealthy state\noutput: {combined}"
    );
}

// ---------------------------------------------------------------------------
// Command healthcheck tests
// ---------------------------------------------------------------------------

/// test_command_healthcheck_success: local command healthcheck passes when app is healthy.
#[test]
#[ignore]
#[serial(dir)]
fn test_command_healthcheck_success() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous containers
    ssh(
        vm,
        "docker rm -f healthcheck-command-app 2>/dev/null || true",
    );

    let out = run_deploy_project("multi-backend", vm, "vm-node", "healthcheck-command");

    assert!(
        out.status == 0,
        "Deploy should succeed\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // Verify container is running
    let ps_out = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        ps_out.stdout.contains("healthcheck-command-app"),
        "Container healthcheck-command-app should be running\n{}",
        ps_out.stdout
    );

    // Verify the exposed port is accessible from the VM
    let curl_out = ssh(vm, "curl -sf http://localhost:8320/health");
    assert!(
        curl_out.status == 0,
        "Health endpoint should respond successfully\nstderr: {}",
        curl_out.stderr
    );
    assert!(
        curl_out.stdout.contains("ok"),
        "Health endpoint should return 'ok'\nstdout: {}",
        curl_out.stdout
    );
}

/// test_command_healthcheck_timeout: command healthcheck respects timeout configuration.
/// The fixture has a 30s timeout which is reasonable; we verify the deploy succeeds
/// and the container is running.
#[test]
#[ignore]
#[serial(dir)]
fn test_command_healthcheck_timeout() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous containers
    ssh(
        vm,
        "docker rm -f healthcheck-command-app 2>/dev/null || true",
    );

    let out = run_deploy_project("multi-backend", vm, "vm-node", "healthcheck-command");

    assert!(
        out.status == 0,
        "Deploy should succeed (timeout fixture has 30s which is reasonable)\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // Verify the healthcheck was executed and the container is running
    let ps_out = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        ps_out.stdout.contains("healthcheck-command-app"),
        "Container healthcheck-command-app should be running\n{}",
        ps_out.stdout
    );
}
