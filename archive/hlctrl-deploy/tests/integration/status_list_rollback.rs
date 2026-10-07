//! Status, list-deployments, and rollback CLI integration tests.
//!
//! Ported from homelab-deployer/tests/integration/status_list_rollback.rs.
//! All tests require a live VM with ZFS and are `#[ignore]`-gated.
//!
//! ## Key adaptations (Wave 9b)
//!
//! ### Binary invocation model
//! The deployer ran commands via `docker exec deployer-container homelab-deploy ...`
//! and had a `run_deployer_cmd_on_vm` helper.  Here we use the new harness's
//! `run_deployer_cmd(args, base_dir, vm)` which invokes `hlctrl-deploy` directly
//! on the test-runner host and appends SSH flags from the VM automatically.
//!
//! ### status output format
//! The deployer's `status` output is unknown (not recorded in this file).
//! hlctrl-deploy prints:
//!   ```text
//!   node: <node>
//!     <project>             <health>   <running>/<total>
//!   ```
//! with `--json` producing a JSON array of `StatusRow` objects.
//! Tests assert on the hlctrl-deploy format.
//!
//! ### list-deployments output format
//! hlctrl-deploy prints `# newest first` followed by one snapshot per line —
//! same as the deployer.  These assertions are unchanged.
//!
//! ### rollback output
//! hlctrl-deploy prints "Rollback complete: …" on success.
//! The deployer's wording was similar ("rollback" or "complete").
//! Tests use the same loose substring check as the original.
//!
//! ### TODO(reconcile-wave9c) items
//! - `test_status_json_output`: asserts specific JSON field names (`node`,
//!   `project`, `health`, `running`, `total`).  These match `StatusRow` in
//!   hlctrl-deploy's cli.rs — verify against a live VM in Wave 9c.
//! - `test_list_deployments_after_multiple_deploys`: the newest-first timestamp
//!   comparison uses rsplit('-') on each snapshot string.  Compatible with both
//!   ZFS (`pool/dataset@deploy-ABC-20250101T120000`) and btrfs snapshot names.

use serial_test::serial;

use crate::common::deploy::{
    DeployOutput, fixture_path, run_deploy_project_fixture, run_deployer_cmd,
};
use crate::common::fixtures::ZfsPool;
use crate::common::ssh::{poll_until, ssh};

// ---------------------------------------------------------------------------
// Issue #84 — status command E2E
// ---------------------------------------------------------------------------

/// test_status_after_deploy: `hlctrl-deploy status vm-node testapp` against a
/// deployed ZFS fixture reports non-empty output and exits zero.
///
/// ## Adaptation
/// Uses `run_deployer_cmd` with explicit `--base-dir` + VM flags (replaces
/// the deployer's `run_deployer_cmd_on_vm`).
///
/// ## hlctrl-deploy status output format
/// ```text
/// node: vm-node
///   testapp              healthy    2/2
/// ```
/// The test checks for "testapp", "running", or "vm-node" in combined output —
/// a broad check compatible with the new format.
/// TODO(reconcile-wave9c): verify exact output format against a live VM.
#[test]
#[ignore]
#[serial(zfs)]
fn test_status_after_deploy() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool; // keep alive for Drop

    // Deploy v1 so there is a live project to query.
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v1",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        result.status == 0,
        "Setup deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    let base_dir = fixture_path("project-v1");
    let base_dir_str = base_dir.to_str().expect("base_dir is not valid UTF-8");

    let out = run_deployer_cmd(
        &["status", "vm-node", "testapp", "--base-dir", base_dir_str],
        None,
        Some(vm),
    );

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert!(
        status == 0,
        "status should exit 0 for a deployed project\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Output must be non-empty and mention the project.
    let combined = format!("{stdout}{stderr}");
    assert!(
        !combined.trim().is_empty(),
        "status output should be non-empty"
    );
    assert!(
        combined.contains("testapp")
            || combined.contains("running")
            || combined.contains("vm-node"),
        "status output should contain project/node info\noutput: {combined}"
    );
}

/// test_status_json_output: `status --json` produces valid JSON with the expected
/// shape (node, project, health, running, total fields).
///
/// ## Adaptation
/// The `StatusRow` struct in hlctrl-deploy's cli.rs has fields: `node`, `project`,
/// `health`, `running`, `total`, `containers`.  The test asserts the first five.
/// TODO(reconcile-wave9c): verify JSON field names against a live VM.
#[test]
#[ignore]
#[serial(zfs)]
fn test_status_json_output() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool;

    // Deploy v1 first.
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v1",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        result.status == 0,
        "Setup deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    let base_dir = fixture_path("project-v1");
    let base_dir_str = base_dir.to_str().expect("base_dir is not valid UTF-8");

    let out = run_deployer_cmd(
        &[
            "status",
            "vm-node",
            "testapp",
            "--base-dir",
            base_dir_str,
            "--json",
        ],
        None,
        Some(vm),
    );

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert!(
        status == 0,
        "status --json should exit 0\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Output must be parseable JSON and contain expected fields.
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("status --json output is not valid JSON: {e}\noutput: {stdout}")
    });

    // The output is a JSON array of StatusRow objects.
    let arr = parsed
        .as_array()
        .expect("status --json should produce a JSON array");
    assert!(!arr.is_empty(), "status --json array should be non-empty");

    let first = &arr[0];
    assert!(
        first.get("node").is_some(),
        "StatusRow must have 'node' field"
    );
    assert!(
        first.get("project").is_some(),
        "StatusRow must have 'project' field"
    );
    assert!(
        first.get("health").is_some(),
        "StatusRow must have 'health' field"
    );
    assert!(
        first.get("running").is_some(),
        "StatusRow must have 'running' field"
    );
    assert!(
        first.get("total").is_some(),
        "StatusRow must have 'total' field"
    );

    // With a healthy deploy the health field should be a known value.
    let health = first["health"].as_str().unwrap_or("");
    assert!(
        health == "healthy" || health == "unhealthy" || health == "no containers",
        "health field should be a known value, got: {health}"
    );
}

// ---------------------------------------------------------------------------
// Issue #84 — list-deployments command E2E
// ---------------------------------------------------------------------------

/// test_list_deployments_after_multiple_deploys: after deploying the same project
/// twice, `list-deployments` must list at least 2 snapshots newest-first.
///
/// ## Adaptation
/// `list-deployments` is a standalone top-level subcommand in hlctrl-deploy (same
/// as the deployer).  Output format: `# newest first` header + snapshot per line.
/// TODO(reconcile-wave9c): verify newest-first ordering against a live VM.
#[test]
#[ignore]
#[serial(zfs)]
fn test_list_deployments_after_multiple_deploys() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool;

    // First deploy.
    let r1 = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v1",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        r1.status == 0,
        "First deploy failed: {}\n{}",
        r1.stderr,
        r1.stdout
    );

    // Second deploy (v2).
    let r2 = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v2",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        r2.status == 0,
        "Second deploy failed: {}\n{}",
        r2.stderr,
        r2.stdout
    );

    let base_dir = fixture_path("project-v1");
    let base_dir_str = base_dir.to_str().expect("base_dir is not valid UTF-8");

    let out = run_deployer_cmd(
        &[
            "list-deployments",
            "vm-node",
            "testapp",
            "--base-dir",
            base_dir_str,
        ],
        None,
        Some(vm),
    );

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert!(
        status == 0,
        "list-deployments should exit 0\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Must list at least 2 snapshots.
    // Skip blank lines and the `# newest first` header comment.
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    assert!(
        lines.len() >= 2,
        "Expected at least 2 snapshots after 2 deploys, got {}: {}",
        lines.len(),
        stdout
    );

    // Each line should contain "deploy-" (the snapshot prefix).
    for line in &lines {
        assert!(
            line.contains("deploy-"),
            "Snapshot line should contain 'deploy-' prefix: {line}"
        );
    }

    // Newest-first: compare the TIMESTAMP component (substring after the last '-'
    // in each snapshot name, format YYYYMMDDTHHmmSS).
    if lines.len() >= 2 {
        let first = lines[0];
        let last = lines[lines.len() - 1];
        let first_ts = first.rsplit('-').next().unwrap_or("");
        let last_ts = last.rsplit('-').next().unwrap_or("");
        assert!(
            first_ts >= last_ts,
            "list-deployments should list newest-first: first_ts={first_ts} (from {first}), last_ts={last_ts} (from {last})"
        );
    }
}

// ---------------------------------------------------------------------------
// Issue #84 — rollback command E2E
// ---------------------------------------------------------------------------

/// test_rollback_list_flag: `rollback --list vm-node testapp` lists available
/// snapshots and exits zero without making any changes.
#[test]
#[ignore]
#[serial(zfs)]
fn test_rollback_list_flag() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool;

    // Deploy v1 to create at least one snapshot.
    let r = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v1",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        r.status == 0,
        "Setup deploy failed: {}\n{}",
        r.stderr,
        r.stdout
    );

    let base_dir = fixture_path("project-v1");
    let base_dir_str = base_dir.to_str().expect("base_dir is not valid UTF-8");

    let out = run_deployer_cmd(
        &[
            "rollback",
            "vm-node",
            "testapp",
            "--list",
            "--base-dir",
            base_dir_str,
        ],
        None,
        Some(vm),
    );

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert!(
        status == 0,
        "rollback --list should exit 0\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Must list at least one snapshot.
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        !lines.is_empty(),
        "rollback --list should print at least one snapshot\nstdout: {stdout}"
    );
}

/// test_rollback_to_restores_service: after deploying v1 then v2, operator-initiated
/// `rollback --to <snap> --yes` rolls back to the v1 snapshot and restores the service.
///
/// ## Adaptation
/// hlctrl-deploy's rollback emits "Rollback complete: …" on success.
/// The test uses a loose check for "rollback" or "complete" — compatible with both
/// the deployer and hlctrl-deploy wording.
/// TODO(reconcile-wave9c): verify exact rollback completion message against a live VM.
#[test]
#[ignore]
#[serial(zfs)]
fn test_rollback_to_restores_service() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool;

    // Deploy v1 to establish a snapshot we can roll back to.
    let r1 = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v1",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        r1.status == 0,
        "v1 deploy failed: {}\n{}",
        r1.stderr,
        r1.stdout
    );

    // Verify v1 is serving.
    let r = ssh(vm, "curl -s http://localhost:8080/");
    assert!(
        r.stdout.contains("Version 1"),
        "v1 not serving: {}",
        r.stdout
    );

    // Write a marker file into the ZFS dataset so we can confirm rollback
    // restores data state.  Written BEFORE the v2 deploy so the pre-v2 snapshot
    // (taken at the START of the v2 deploy) captures both the v1 files and
    // this marker.
    ssh(
        vm,
        &format!(
            "echo 'v1-rollback-marker' > /{}/testapp-data/rollback-marker.txt",
            pool.name
        ),
    );

    // Deploy v2 to advance state.
    let r2 = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v2",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        r2.status == 0,
        "v2 deploy failed: {}\n{}",
        r2.stderr,
        r2.stdout
    );

    // Verify v2 is serving.
    let r = ssh(vm, "curl -s http://localhost:8080/");
    assert!(
        r.stdout.contains("Version 2"),
        "v2 not serving after v2 deploy: {}",
        r.stdout
    );

    // Record the snapshot to roll back to.  After the v2 deploy, testapp-data has
    // two snapshots; `tail -1` returns the newest (pre-v2), which captures the v1
    // state + marker.
    let r = ssh(
        vm,
        &format!(
            "sudo zfs list -t snapshot -H -o name {}/testapp-data | tail -1",
            pool.name
        ),
    );
    let v1_snapshot = r.stdout.trim().to_string();
    assert!(!v1_snapshot.is_empty(), "No snapshot found after v2 deploy");
    assert!(
        v1_snapshot.contains("deploy-"),
        "Snapshot should have deploy- prefix: {v1_snapshot}"
    );

    // Operator-initiated rollback to the v1 snapshot.
    let base_dir = fixture_path("project-v1");
    let base_dir_str = base_dir.to_str().expect("base_dir is not valid UTF-8");

    let out = run_deployer_cmd(
        &[
            "rollback",
            "vm-node",
            "testapp",
            "--to",
            &v1_snapshot,
            "--yes",
            "--base-dir",
            base_dir_str,
        ],
        None,
        Some(vm),
    );

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert!(
        status == 0,
        "rollback --to --yes should exit 0\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Output should mention rollback success.
    // hlctrl-deploy prints: "Rollback complete: vm-node/testapp is now at <snap>"
    // TODO(reconcile-wave9c): verify exact wording against a live VM.
    let combined = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        combined.contains("rollback") || combined.contains("complete"),
        "rollback output should mention completion\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Wait for the container to come back up and serve v1 content.
    let r = poll_until(
        vm,
        "curl -s http://localhost:8080/",
        |o| o.stdout.contains("Version 1"),
        15,
    );
    assert!(
        r.stdout.contains("Version 1"),
        "Service should serve v1 after rollback\nstdout: {}",
        r.stdout
    );

    // Verify the ZFS dataset was rolled back: the marker file was written BEFORE
    // the v2 deploy, so the pre-v2 snapshot captured it.
    let r = ssh(
        vm,
        &format!(
            "test -f /{}/testapp-data/rollback-marker.txt && echo exists || echo gone",
            pool.name
        ),
    );
    assert!(
        r.stdout.trim() == "exists",
        "Marker file should be restored after ZFS rollback to pre-v2 snapshot\ngot: {}",
        r.stdout
    );
}
