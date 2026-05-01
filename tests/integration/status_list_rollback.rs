use std::process::Command;

use serial_test::serial;

use crate::common::deploy::run_deploy_project;
use crate::common::fixtures::ZfsPool;
use crate::common::ssh::ssh;

const CONTAINER_FIXTURES_DIR: &str = "/deploy/tests/integration/fixtures";
const CONTAINER_SSH_KEY: &str = "/deploy/.vm_ssh_keys/id_ed25519";

fn deployer_container() -> String {
    let ns = std::env::var("VM_NAMESPACE").unwrap_or_else(|_| "ci".to_string());
    format!("deployer-test-{ns}")
}

/// Run `homelab-deploy <subcommand> ...` inside the deployer container with the
/// standard SSH flags (key + no-strict-host-check) but WITHOUT --host/--port
/// overrides — for commands that read the SSH target from deploy.json (status,
/// list-deployments, rollback).  The vm-node deploy.json already has the correct
/// host/port for the container-side network.
fn run_deployer_cmd_no_host_override(args: &[&str]) -> (i32, String, String) {
    let container = deployer_container();
    let mut cmd_args: Vec<String> =
        vec!["exec".to_string(), container, "homelab-deploy".to_string()];
    cmd_args.extend(args.iter().map(|s| s.to_string()));

    let result = Command::new("docker")
        .args(&cmd_args)
        .output()
        .expect("failed to exec docker");

    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    let status = result.status.code().unwrap_or(-1);
    (status, stdout, stderr)
}

// ---------------------------------------------------------------------------
// Issue #84 — status command E2E
// ---------------------------------------------------------------------------

/// test_status_after_deploy: `homelab-deploy status vm-node testapp` against a
/// deployed ZFS fixture reports non-empty output and exits zero.
///
/// Acceptance criteria (from issue #84):
///   - Non-empty output
///   - Exit 0
///   - Output contains at least one container state entry
#[test]
#[ignore]
#[serial(zfs)]
fn test_status_after_deploy() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool; // keep alive for Drop

    // Deploy v1 so there is a live project to query.
    let result = run_deploy_project("project-v1", vm, "vm-node", "testapp");
    assert!(
        result.status == 0,
        "Setup deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/project-v1");

    let (status, stdout, stderr) = run_deployer_cmd_no_host_override(&[
        "status",
        "vm-node",
        "testapp",
        "--base-dir",
        &container_base_dir,
        "--ssh-key",
        CONTAINER_SSH_KEY,
        "--no-strict-host-check",
    ]);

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
#[test]
#[ignore]
#[serial(zfs)]
fn test_status_json_output() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool;

    // Deploy v1 first.
    let result = run_deploy_project("project-v1", vm, "vm-node", "testapp");
    assert!(
        result.status == 0,
        "Setup deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/project-v1");

    let (status, stdout, stderr) = run_deployer_cmd_no_host_override(&[
        "status",
        "vm-node",
        "testapp",
        "--base-dir",
        &container_base_dir,
        "--ssh-key",
        CONTAINER_SSH_KEY,
        "--no-strict-host-check",
        "--json",
    ]);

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

    // With a healthy deploy the health field should be "healthy".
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
/// Acceptance criteria (from issue #84):
///   - At least N snapshots listed
///   - Newest-first order (later timestamp sorts after earlier)
#[test]
#[ignore]
#[serial(zfs)]
fn test_list_deployments_after_multiple_deploys() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool;

    // First deploy.
    let r1 = run_deploy_project("project-v1", vm, "vm-node", "testapp");
    assert!(
        r1.status == 0,
        "First deploy failed: {}\n{}",
        r1.stderr,
        r1.stdout
    );

    // Second deploy (v2).
    let r2 = run_deploy_project("project-v2", vm, "vm-node", "testapp");
    assert!(
        r2.status == 0,
        "Second deploy failed: {}\n{}",
        r2.stderr,
        r2.stdout
    );

    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/project-v1");

    let (status, stdout, stderr) = run_deployer_cmd_no_host_override(&[
        "list-deployments",
        "vm-node",
        "testapp",
        "--base-dir",
        &container_base_dir,
        "--ssh-key",
        CONTAINER_SSH_KEY,
        "--no-strict-host-check",
    ]);

    assert!(
        status == 0,
        "list-deployments should exit 0\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Must list at least 2 snapshots.
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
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

    // Newest-first: the first line should sort after the last line lexicographically
    // (snapshot names encode timestamp, so lexicographic order == chronological order).
    if lines.len() >= 2 {
        let first = lines[0];
        let last = lines[lines.len() - 1];
        assert!(
            first >= last,
            "list-deployments should list newest-first: first={first}, last={last}"
        );
    }
}

// ---------------------------------------------------------------------------
// Issue #84 — rollback command E2E
// ---------------------------------------------------------------------------

/// test_rollback_list_flag: `rollback --list vm-node testapp` lists available
/// snapshots and exits zero without making any changes.
///
/// Acceptance criteria (from issue #84):
///   - Exit 0
///   - Non-empty list output
#[test]
#[ignore]
#[serial(zfs)]
fn test_rollback_list_flag() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool;

    // Deploy v1 to create at least one snapshot.
    let r = run_deploy_project("project-v1", vm, "vm-node", "testapp");
    assert!(
        r.status == 0,
        "Setup deploy failed: {}\n{}",
        r.stderr,
        r.stdout
    );

    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/project-v1");

    let (status, stdout, stderr) = run_deployer_cmd_no_host_override(&[
        "rollback",
        "vm-node",
        "testapp",
        "--list",
        "--base-dir",
        &container_base_dir,
        "--ssh-key",
        CONTAINER_SSH_KEY,
        "--no-strict-host-check",
    ]);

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
/// `rollback --to <snap> --yes` rolls back to the v1 snapshot and `docker compose up`
/// brings v1 back.
///
/// Acceptance criteria (from issue #84):
///   - rollback exits 0
///   - service is restored (web endpoint serves v1 content again)
#[test]
#[ignore]
#[serial(zfs)]
fn test_rollback_to_restores_service() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");
    let _ = &pool;

    // Deploy v1 to establish a snapshot we can roll back to.
    let r1 = run_deploy_project("project-v1", vm, "vm-node", "testapp");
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

    // Record the v1 snapshot name via ZFS directly.
    let r = ssh(
        vm,
        &format!(
            "sudo zfs list -t snapshot -H -o name {}/testapp-data | tail -1",
            pool.name
        ),
    );
    let v1_snapshot = r.stdout.trim().to_string();
    assert!(!v1_snapshot.is_empty(), "No snapshot after v1 deploy");
    assert!(
        v1_snapshot.contains("deploy-"),
        "Snapshot should have deploy- prefix: {v1_snapshot}"
    );

    // Write a marker file into the ZFS dataset so we can confirm rollback
    // restores data state.
    ssh(
        vm,
        &format!(
            "echo 'v1-rollback-marker' > /{}/testapp-data/rollback-marker.txt",
            pool.name
        ),
    );

    // Deploy v2 to advance state.
    let r2 = run_deploy_project("project-v2", vm, "vm-node", "testapp");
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

    // Now operator-initiated rollback to the v1 snapshot.
    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/project-v1");
    let (status, stdout, stderr) = run_deployer_cmd_no_host_override(&[
        "rollback",
        "vm-node",
        "testapp",
        "--to",
        &v1_snapshot,
        "--yes",
        "--base-dir",
        &container_base_dir,
        "--ssh-key",
        CONTAINER_SSH_KEY,
        "--no-strict-host-check",
    ]);

    assert!(
        status == 0,
        "rollback --to --yes should exit 0\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Output should mention rollback success.
    let combined = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        combined.contains("rollback") || combined.contains("complete"),
        "rollback output should mention completion\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Wait for the container to come back up and serve v1 content.
    // The rollback CLI does `docker compose up` synchronously, so poll briefly.
    use crate::common::ssh::poll_until;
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

    // Verify the ZFS dataset was rolled back: marker file should no longer
    // exist (it was written after the v1 snapshot was taken).
    let r = ssh(
        vm,
        &format!(
            "test -f /{}/testapp-data/rollback-marker.txt && echo exists || echo gone",
            pool.name
        ),
    );
    assert!(
        r.stdout.trim() == "gone",
        "Marker file should be gone after ZFS rollback to v1 snapshot\ngot: {}",
        r.stdout
    );
}
