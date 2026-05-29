use std::process::Command;

use serial_test::serial;

use crate::common::deploy::{
    read_deployer_file, run_deploy_node, run_deploy_project, run_deploy_project_with_args,
};
use crate::common::fixtures::DirBase;
use crate::common::ssh::ssh;

/// test_permission_denied: deployment fails gracefully when directory creation is
/// denied (the permission-denied project tries to write to /root/).
///
/// Asserts all properties of the failure in a single deploy to avoid paying the
/// VM deploy cost twice for the same fixture (merged from the original
/// test_permission_denied_on_directory_create and test_permission_denied_clear_error_message).
#[test]
#[ignore]
#[serial(dir)]
fn test_permission_denied() {
    let vm = crate::common::vm::vm_node();

    let out = run_deploy_project("error-scenarios", vm, "vm-node", "permission-denied");

    // Deploy must exit non-zero.
    assert!(
        out.status != 0,
        "Deploy should fail with permission denied\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // No container must have been started.
    let container_check = ssh(
        vm,
        "docker ps -a --format '{{.Names}}' | grep permission-denied || true",
    );
    assert!(
        !container_check.stdout.contains("permission-denied-app"),
        "Container permission-denied-app should not be created when directory creation fails\n{}",
        container_check.stdout
    );

    // The error message must clearly indicate a permission problem.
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
    let report_dir = "/tmp/hc-report-cmd-timeout";
    let out = run_deploy_project_with_args(
        "error-scenarios",
        vm,
        "vm-node",
        "healthcheck-command-timeout",
        &["--report-dir", report_dir],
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

    // Verify the deployer logged that a report was written.
    assert!(
        combined.contains("deploy report"),
        "Deployer should emit a 'Deploy report written to' message on timeout failure\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // Verify the actual report FILE was written and reflects the timeout failure.
    // A healthy v1 baseline was deployed in phase 1, so the post-deploy
    // verification check is what fails here and drives overall_passed=false.
    let report_json = read_deployer_file(&format!("{report_dir}/latest.json"))
        .expect("timed-out deploy must still write latest.json to the report dir");
    assert!(
        report_json.contains("\"overall_passed\": false"),
        "timed-out deploy report must be overall_passed=false\njson: {report_json}"
    );
    assert!(
        report_json.contains("\"passed\": false"),
        "report must record at least one failed check\njson: {report_json}"
    );
    let report_html = read_deployer_file(&format!("{report_dir}/latest.html"))
        .expect("timed-out deploy must still write latest.html to the report dir");
    assert!(
        report_html.contains("FAILED"),
        "HTML report must show a FAILED badge for a timed-out deploy"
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

// ── #182 scenario 1: SSH connection fails ────────────────────────────────────

/// test_ssh_connection_refused: deploy to a port where nothing is listening
/// must fail with non-zero exit and a connection-related error message.
///
/// This simulates "SSH drops mid-deploy" from the deployer's perspective:
/// the TCP connection is refused immediately (nothing listening on port 65432),
/// so the deployer never reaches rsync or docker compose up.  We assert:
///   (a) non-zero exit code
///   (b) output contains a connection-failure indicator ("connection", "refused",
///       "ssh", or "failed")
///
/// Using a nonexistent port is race-free and requires no sshd manipulation.
/// The fixture (ssh-refused) is a minimal dir-based project; the `--port 65432`
/// CLI override ensures the connection is refused before any filesystem access.
#[test]
#[ignore]
#[serial(dir)]
fn test_ssh_connection_refused() {
    // vm_node() is called to validate infrastructure is ready, but we use port
    // 65432 (nothing listening) so the deploy is guaranteed to fail.
    let _vm = crate::common::vm::vm_node();

    let ns = std::env::var("VM_NAMESPACE").unwrap_or_else(|_| "ci".to_string());
    let deployer_container = format!("deployer-test-{ns}");
    const CONTAINER_FIXTURES_DIR: &str = "/deploy/tests/integration/fixtures";
    const CONTAINER_SSH_KEY: &str = "/deploy/.vm_ssh_keys/id_ed25519";

    // Deploy to port 65432 — nothing listens there, so SSH is immediately refused.
    let result = Command::new("docker")
        .args([
            "exec",
            &deployer_container,
            "homelab-deploy",
            "deploy",
            "project",
            "vm-node",
            "ssh-refused",
            "--base-dir",
            &format!("{CONTAINER_FIXTURES_DIR}/error-scenarios"),
            "--host",
            "localhost",
            "--port",
            "65432", // nothing listening → connection refused
            "--ssh-key",
            CONTAINER_SSH_KEY,
            "--no-strict-host-check",
        ])
        .output()
        .expect("failed to exec docker for ssh-refused");

    let status = result.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();

    assert!(
        status != 0,
        "Deploy to refused port should fail\nstdout: {stdout}\nstderr: {stderr}"
    );

    // The combined output must contain a connection-failure indicator.
    let combined = format!("{stdout}{stderr}").to_lowercase();
    let connection_indicators = ["connection", "refused", "ssh", "failed", "connect"];
    let has_indicator = connection_indicators.iter().any(|kw| combined.contains(kw));
    assert!(
        has_indicator,
        "Expected connection-failure message in output\nstdout: {stdout}\nstderr: {stderr}"
    );
}

// ── #182 scenario 4: malformed deploy.json in one project ────────────────────

/// test_malformed_deploy_json_warns_but_continues: when one project under a
/// node has an unparseable deploy.json, `deploy node` must:
///   (a) warn about the malformed project (non-fatal)
///   (b) successfully deploy the valid sibling project (exit 0)
///   (c) start the good project's container
///
/// Fixture layout (fixtures/malformed-json/nodes/vm-node/):
///   bad-project/   — deploy.json is invalid JSON → parse error, warn and skip
///   good-project/  — deploy.json is valid, container should start
///
/// The unit tests `discover_projects_counts_parse_errors` and
/// `deploy_all_with_parse_errors_returns_ok_if_no_deploy_failure` verify the
/// logic in isolation; this integration test confirms the full CLI path on
/// a real VM.
#[test]
#[ignore]
#[serial(dir)]
fn test_malformed_deploy_json_warns_but_continues() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous run.
    ssh(
        vm,
        "docker rm -f malformed-json-good-app 2>/dev/null || true",
    );

    let out = run_deploy_node("malformed-json", vm, "vm-node");

    // deploy node must succeed overall (parse errors are non-fatal).
    assert!(
        out.status == 0,
        "deploy node must succeed when only one project has a malformed deploy.json\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // The valid project's container must be running.
    let ps = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        ps.stdout.contains("malformed-json-good-app"),
        "good-project container must be running after node deploy\n{}",
        ps.stdout
    );

    // The output must mention the skipped bad project (warning log).
    let combined = format!("{}{}", out.stdout, out.stderr).to_lowercase();
    assert!(
        combined.contains("bad-project") || combined.contains("skipping"),
        "Expected a warning about bad-project in output\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );
}

// ── #182 scenario 5: partial multi-service compose start ─────────────────────

/// test_partial_compose_start_fails_with_error: when a compose project has two
/// services and one uses an invalid (non-pullable) image, `deploy project` must:
///   (a) exit non-zero
///   (b) include an error message that references the failure
///
/// Fixture (error-scenarios/nodes/vm-node/partial-compose-start/):
///   good-svc  — alpine:3.21  (valid, pullable)
///   bad-svc   — this-registry.invalid/no-such-image:notag  (pull will fail)
///
/// `pull: true` in deploy.json forces Docker to attempt image pulls so that
/// the bad image triggers an immediate error rather than deferring until
/// container start.
#[test]
#[ignore]
#[serial(dir)]
fn test_partial_compose_start_fails_with_error() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any leftover containers from a previous run.
    ssh(
        vm,
        "docker rm -f partial-compose-good-svc partial-compose-bad-svc 2>/dev/null || true",
    );

    let out = run_deploy_project("error-scenarios", vm, "vm-node", "partial-compose-start");

    // Deploy must fail because the bad-svc image cannot be pulled.
    assert!(
        out.status != 0,
        "Deploy should fail when one service has an invalid image\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // The combined output must contain an error or failure indicator.
    let combined = format!("{}{}", out.stdout, out.stderr).to_lowercase();
    let failure_indicators = ["error", "failed", "pull", "no such", "not found", "invalid"];
    let has_indicator = failure_indicators.iter().any(|kw| combined.contains(kw));
    assert!(
        has_indicator,
        "Expected a failure message in output\nstdout: {}\nstderr: {}",
        out.stdout, out.stderr
    );
}
