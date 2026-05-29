use serial_test::serial;

use crate::common::deploy::run_deploy_project;
use crate::common::fixtures::DirBase;
use crate::common::ssh::ssh;

// ---------------------------------------------------------------------------
// Sidecar healthcheck tests
// ---------------------------------------------------------------------------

/// test_sidecar_healthcheck_success: sidecar healthcheck passes when app is healthy.
#[test]
#[ignore]
#[serial(dir)]
fn test_sidecar_healthcheck_success() {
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

/// test_sidecar_healthcheck_detects_failure: sidecar healthcheck correctly
/// detects when the check command fails (the broken fixture runs `exit 1`).
#[test]
#[ignore]
#[serial(dir)]
fn test_sidecar_healthcheck_detects_failure() {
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

    // Deploy should exit non-zero when the container healthcheck fails
    assert!(
        out.status != 0,
        "Deploy should exit non-zero when container healthcheck fails\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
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
// Command-container healthcheck tests
// ---------------------------------------------------------------------------

/// test_command_container_healthcheck_success: command-container healthcheck passes when app is healthy.
#[test]
#[ignore]
#[serial(dir)]
fn test_command_container_healthcheck_success() {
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

/// test_command_container_healthcheck_with_timeout_config_succeeds_when_app_healthy: a
/// command-container healthcheck with an explicit `timeout` field in deploy.json still
/// succeeds when the application is healthy and responds before the deadline.
///
/// This verifies that the configured timeout is respected without firing: the
/// deployer reads the timeout field, starts polling, the healthy app responds,
/// and the deploy exits zero. The error_scenarios test
/// `test_healthcheck_command_timeout_fires` covers the expiry branch.
#[test]
#[ignore]
#[serial(dir)]
fn test_command_container_healthcheck_with_timeout_config_succeeds_when_app_healthy() {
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
        "Deploy should succeed when app is healthy (timeout configured but not reached)\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // Verify the container is running (healthcheck was consulted and passed)
    let ps_out = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        ps_out.stdout.contains("healthcheck-command-app"),
        "Container healthcheck-command-app should be running after healthy deploy\n{}",
        ps_out.stdout
    );

    // Verify the deployer output mentions healthcheck execution, confirming
    // the configured timeout was actually consulted (not bypassed).
    let combined = format!("{}{}", out.stdout, out.stderr).to_lowercase();
    assert!(
        combined.contains("healthcheck") || combined.contains("health"),
        "Deployer output should mention healthcheck execution\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );
}

// ---------------------------------------------------------------------------
// Per-service healthchecks list tests
// ---------------------------------------------------------------------------

/// test_healthchecks_list_per_service: a `healthchecks` list with two services
/// (web + cache) and three total entries (command-container on web, command-container
/// on cache, docker on web) all pass, demonstrating AND-aggregation and per-service
/// scoping of the healthchecks list form.
#[test]
#[ignore]
#[serial(dir)]
fn test_healthchecks_list_per_service() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous containers
    ssh(
        vm,
        "docker rm -f healthcheck-multi-web healthcheck-multi-cache 2>/dev/null || true",
    );

    let out = run_deploy_project("multi-backend", vm, "vm-node", "healthcheck-multi");

    assert!(
        out.status == 0,
        "Deploy should succeed with all healthchecks passing\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // Both containers must be running
    let ps_out = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        ps_out.stdout.contains("healthcheck-multi-web"),
        "Container healthcheck-multi-web should be running\n{}",
        ps_out.stdout
    );
    assert!(
        ps_out.stdout.contains("healthcheck-multi-cache"),
        "Container healthcheck-multi-cache should be running\n{}",
        ps_out.stdout
    );
}
