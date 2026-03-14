use serial_test::serial;

use crate::common::deploy::run_deploy_project;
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
