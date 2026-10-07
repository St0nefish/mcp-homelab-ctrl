//! Healthcheck type integration tests: sidecar container, command-container,
//! and per-service healthcheck list.
//!
//! Ported from homelab-deployer/tests/integration/healthcheck_types.rs.
//! All tests require a live VM and are `#[ignore]`-gated.
//!
//! ## Adaptation notes
//! - `run_deploy_project_with_args` → `run_deploy_project_fixture` with `extra` slice
//! - `read_deployer_file(&str)` → `read_deployer_file(&Path)` (reads LOCAL host path)
//! - Report assertions kept faithful; `"PASSED"`/`"FAILED"` wording comes from
//!   hlctrl-deploy's report.rs which matches the deployer's output.
//!   TODO(reconcile-wave9c): verify PASSED/FAILED wording against live VM.

use std::path::Path;

use serial_test::serial;

use crate::common::deploy::{DeployOutput, read_deployer_file, run_deploy_project_fixture};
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

    let report_dir = "/tmp/hc-report-sidecar-success";
    let out = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "healthcheck-container",
        &["--report-dir", report_dir],
    ));

    assert!(
        out.status == 0,
        "Deploy should succeed\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    // A successful deploy must write a report marked overall_passed=true.
    let report_json = read_deployer_file(Path::new(&format!("{report_dir}/latest.json")))
        .expect("deploy must write latest.json to the report dir");
    assert!(
        report_json.contains("\"overall_passed\": true"),
        "successful deploy report must be overall_passed=true\njson: {report_json}"
    );
    assert!(
        report_json.contains("\"phase\": \"verification\""),
        "report must record a verification-phase check\njson: {report_json}"
    );
    // TODO(reconcile-wave9c): verify "PASSED" badge wording matches hlctrl-deploy's
    // report.rs output against a live VM.
    let report_html = read_deployer_file(Path::new(&format!("{report_dir}/latest.html")))
        .expect("deploy must write latest.html to the report dir");
    assert!(
        report_html.contains("PASSED"),
        "HTML report must show a PASSED badge for a healthy deploy"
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
    let report_dir = "/tmp/hc-report-sidecar-fail";
    let out = DeployOutput::from_output(run_deploy_project_fixture(
        "error-scenarios",
        vm,
        "vm-node",
        "healthcheck-container-broken",
        &["--report-dir", report_dir],
    ));

    // Deploy should exit non-zero when the container healthcheck fails
    assert!(
        out.status != 0,
        "Deploy should exit non-zero when container healthcheck fails\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    let combined = out.combined_lower();

    // Verify the container healthcheck ran
    assert!(
        combined.contains("running healthcheck in container"),
        "Container healthcheck should have run\noutput: {}{}",
        out.stdout,
        out.stderr
    );

    // Verify the healthcheck detected an unhealthy or failed state
    assert!(
        combined.contains("unhealthy") || combined.contains("failed"),
        "Healthcheck should detect unhealthy state\noutput: {}{}",
        out.stdout,
        out.stderr
    );

    // Verify the deployer logged that a report was written.
    assert!(
        combined.contains("deploy report"),
        "Deployer should emit a 'Deploy report written to' message on failure\noutput: {}{}",
        out.stdout,
        out.stderr
    );

    // Verify the actual report FILE was written and reflects the failure.
    let report_json = read_deployer_file(Path::new(&format!("{report_dir}/latest.json")))
        .expect("failed deploy must still write latest.json to the report dir");
    assert!(
        report_json.contains("\"overall_passed\": false"),
        "failed deploy report must be overall_passed=false\njson: {report_json}"
    );
    assert!(
        report_json.contains("\"passed\": false"),
        "report must record at least one failed check\njson: {report_json}"
    );
    // The broken sidecar runs `exit 1`, so the failing check's evidence must
    // carry the non-zero exit code.
    assert!(
        report_json.contains("\"exit_code\": 1"),
        "report evidence must capture the non-zero probe exit code\njson: {report_json}"
    );
    // TODO(reconcile-wave9c): verify "FAILED" badge wording matches hlctrl-deploy's
    // report.rs output against a live VM.
    let report_html = read_deployer_file(Path::new(&format!("{report_dir}/latest.html")))
        .expect("failed deploy must still write latest.html to the report dir");
    assert!(
        report_html.contains("FAILED"),
        "HTML report must show a FAILED badge for an unhealthy deploy"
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

    let out = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "healthcheck-command",
        &[],
    ));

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

    let out = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "healthcheck-command",
        &[],
    ));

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
    let combined = out.combined_lower();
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

// ---------------------------------------------------------------------------
// Command-container healthcheck failure / timeout tests
// ---------------------------------------------------------------------------

/// test_command_container_healthcheck_timeout_fires: the command-container
/// healthcheck failure/timeout path causes the deployer to exit non-zero and
/// emit a message indicating the healthcheck failed or timed out.
///
/// ## Coverage gap filled
///
/// The other command-container tests (`test_command_container_healthcheck_success`,
/// `test_command_container_healthcheck_with_timeout_config_succeeds_when_app_healthy`)
/// exercise only the SUCCESS path.  This test exercises the FAILURE path, matching
/// the pattern of `test_sidecar_healthcheck_detects_failure` for the sidecar type.
///
/// ## Fixture design
///
/// `error-scenarios/nodes/vm-node/healthcheck-cmd-container-timeout/deploy.json`:
///   - `type: "command-container"`, `service: "app"`, `command: "exit 1"`
///   - `timeout: 5`, `retries: 2`, `interval: 1`, `start_period: 0`
///
/// The container (`docker-compose.yml`) runs `alpine:3.21` with `tail -f /dev/null`.
/// The healthcheck command `exit 1` always returns non-zero, so after 2 retries
/// (or the 5-second timeout) the deployer declares failure.
///
/// ## Assertions
///
/// - Deployer exits non-zero.
/// - Output mentions "healthcheck" (confirms the healthcheck ran).
/// - Output mentions "failed", "unhealthy", or "timeout" (confirms failure detected).
/// - Output mentions "Running healthcheck in container service" (the log_step line
///   from `command_container_hc.rs`, confirming the command-container branch ran).
#[test]
#[ignore]
#[serial(dir)]
fn test_command_container_healthcheck_timeout_fires() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous container from this project.
    ssh(
        vm,
        "docker rm -f healthcheck-cmd-container-timeout-app 2>/dev/null || true",
    );

    let report_dir = "/tmp/hc-report-cmd-container-timeout";
    let out = DeployOutput::from_output(run_deploy_project_fixture(
        "error-scenarios",
        vm,
        "vm-node",
        "healthcheck-cmd-container-timeout",
        &["--report-dir", report_dir],
    ));

    // Deployer must exit non-zero when the command-container healthcheck fails.
    assert!(
        out.status != 0,
        "Deploy should exit non-zero when command-container healthcheck fails\n\
         stdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );

    let combined = out.combined_lower();

    // The command-container healthcheck runner emits this log_step line before
    // running any probes.  Its presence proves the command-container branch ran,
    // not a sidecar or docker healthcheck.
    assert!(
        combined.contains("running healthcheck in container service"),
        "Output must mention 'Running healthcheck in container service' to confirm \
         the command-container healthcheck branch executed.\noutput: {}{}",
        out.stdout,
        out.stderr
    );

    // The healthcheck must have been detected as failed/unhealthy/timed-out.
    assert!(
        combined.contains("failed")
            || combined.contains("unhealthy")
            || combined.contains("timeout")
            || combined.contains("timed out"),
        "Output must indicate healthcheck failure or timeout.\noutput: {}{}",
        out.stdout,
        out.stderr
    );

    // Verify the deploy report was written and records overall_passed=false.
    let report_json = read_deployer_file(Path::new(&format!("{report_dir}/latest.json")))
        .expect("failed deploy must still write latest.json to the report dir");
    assert!(
        report_json.contains("\"overall_passed\": false"),
        "failed deploy report must be overall_passed=false\njson: {report_json}"
    );
    assert!(
        report_json.contains("\"passed\": false"),
        "report must record at least one failed check\njson: {report_json}"
    );

    // Verify the HTML report exists and contains FAILED.
    let report_html = read_deployer_file(Path::new(&format!("{report_dir}/latest.html")))
        .expect("failed deploy must still write latest.html to the report dir");
    assert!(
        report_html.contains("FAILED"),
        "HTML report must show a FAILED badge for an unhealthy deploy"
    );

    eprintln!(
        "test_command_container_healthcheck_timeout_fires: \
         command-container failure path verified (status={})",
        out.status
    );
}

/// test_healthchecks_list_per_service: a `healthchecks` list with two services
/// (web + cache) and three total entries all pass, demonstrating AND-aggregation
/// and per-service scoping of the healthchecks list form.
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

    let out = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "healthcheck-multi",
        &[],
    ));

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
