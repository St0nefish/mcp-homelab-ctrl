use serial_test::serial;

use crate::common::deploy::run_deploy_project;
use crate::common::fixtures::DirBase;
use crate::common::ssh::ssh;

/// test_permission_denied_on_directory_create: deployment fails gracefully when
/// directory creation is denied (the permission-denied project tries to write to /root/).
#[test]
#[ignore]
#[serial(dir)]
fn test_permission_denied_on_directory_create() {
    let vm = crate::common::vm::vm_node();

    let out = run_deploy_project("error-scenarios", vm, "vm-node", "permission-denied");

    assert!(
        out.status != 0,
        "Deploy should fail with permission denied\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // Verify no container was started
    let container_check = ssh(
        vm,
        "docker ps -a --format '{{.Names}}' | grep permission-denied || true",
    );
    assert!(
        !container_check.stdout.contains("permission-denied-app"),
        "Container permission-denied-app should not be created when directory creation fails\n{}",
        container_check.stdout
    );
}

/// test_permission_denied_clear_error_message: error message clearly indicates
/// a permission problem.
#[test]
#[ignore]
#[serial(dir)]
fn test_permission_denied_clear_error_message() {
    let vm = crate::common::vm::vm_node();

    let out = run_deploy_project("error-scenarios", vm, "vm-node", "permission-denied");

    assert!(
        out.status != 0,
        "Deploy should fail with permission denied\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    let combined = format!("{}{}", out.stdout, out.stderr).to_lowercase();

    let permission_indicators = [
        "permission",
        "denied",
        "access",
        "cannot create",
        "failed to create",
        "operation not permitted",
    ];

    let has_permission_indicator = permission_indicators
        .iter()
        .any(|indicator| combined.contains(indicator));

    assert!(
        has_permission_indicator,
        "Expected a permission-related error message in output\nstdout: {}\nstderr: {}",
        out.stdout, out.stderr
    );
}

/// test_healthcheck_command_timeout_fires: when a deployer-level docker healthcheck
/// has a short `timeout` (5s) and the container's Docker HEALTHCHECK always fails,
/// the docker_hc runner must exhaust its wait window and emit a "Timeout after Xs"
/// message, causing the deploy to exit non-zero.
///
/// Two-phase test:
///   Phase 1 — deploy a healthy v1 baseline so that `baseline_healthy = Some(true)`
///   Phase 2 — deploy a broken v2 (container healthcheck = /bin/false, deployer
///              timeout 5s) and assert the deploy exits non-zero with "timeout" in output.
///
/// This exercises the timeout-expiry code path inside docker_hc — the existing
/// test_command_healthcheck_timeout only verifies the success branch.
#[test]
#[ignore]
#[serial(dir)]
fn test_healthcheck_command_timeout_fires() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous container
    ssh(
        vm,
        "docker rm -f healthcheck-timeout-app 2>/dev/null || true",
    );

    // Phase 1: Deploy a healthy v1 baseline so that the pre-deploy healthcheck
    // succeeds and `baseline_healthy = Some(true)`.
    let v1 = run_deploy_project("error-scenarios", vm, "vm-node", "healthcheck-timeout-v1");
    assert!(
        v1.status == 0,
        "v1 baseline deploy should succeed\nstdout: {}\nstderr: {}",
        v1.stdout,
        v1.stderr
    );

    // Phase 2: Deploy broken v2 — container healthcheck always returns /bin/false
    // so Docker marks it "unhealthy". The deployer's docker_hc has timeout: 5s;
    // after 5 seconds it emits "Timeout after Xs, unhealthy: ..." and returns non-zero.
    let out = run_deploy_project(
        "error-scenarios",
        vm,
        "vm-node",
        "healthcheck-command-timeout",
    );

    // The deploy must fail because the docker_hc runner timed out.
    assert!(
        out.status != 0,
        "Deploy should fail when docker healthcheck times out\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // The output must contain "timeout" so operators know why it failed.
    let combined = format!("{}{}", out.stdout, out.stderr).to_lowercase();
    assert!(
        combined.contains("timeout") || combined.contains("timed out"),
        "Output should mention timeout\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );
}

/// test_rsync_failure_propagates_error: rsync to a root-owned path fails before
/// `docker compose up` is ever called, so no container should be created.
///
/// This verifies that a sync failure aborts the deploy early.
#[test]
#[ignore]
#[serial(dir)]
fn test_rsync_failure_propagates_error() {
    let vm = crate::common::vm::vm_node();

    // Ensure the target path does not exist (and cannot be created by deploy user).
    ssh(
        vm,
        "sudo rm -rf /root/rsync-failure-target 2>/dev/null || true",
    );

    let out = run_deploy_project("error-scenarios", vm, "vm-node", "rsync-failure");

    // Deploy must return non-zero because rsync cannot write to /root/.
    assert!(
        out.status != 0,
        "Deploy should fail when rsync target is not writable\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // The rsync-failure container must NOT have been started — the error must
    // have aborted before `docker compose up`.
    let ps = ssh(
        vm,
        "docker ps -a --format '{{.Names}}' | grep rsync-failure || true",
    );
    assert!(
        !ps.stdout.contains("rsync-failure-app"),
        "rsync-failure-app container should not exist when rsync fails\n{}",
        ps.stdout
    );
}
