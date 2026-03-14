use std::process::Command;

use serial_test::serial;

use crate::common::deploy::run_deployer_cmd;
use crate::common::fixtures::DirBase;
use crate::common::ssh::ssh;

const CONTAINER_FIXTURES_DIR: &str = "/deploy/tests/integration/fixtures";
const CONTAINER_SSH_KEY: &str = "/deploy/.vm_ssh_keys/id_ed25519";

fn deployer_container() -> String {
    let ns = std::env::var("VM_NAMESPACE").unwrap_or_else(|_| "ci".to_string());
    format!("deployer-test-{ns}")
}

/// test_validate_valid_compose: validate command succeeds for a valid compose file.
#[test]
#[ignore]
#[serial(cli)]
fn test_validate_valid_compose() {
    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/multi-backend");

    let out = run_deployer_cmd(
        &[
            "validate",
            "--base-dir",
            &container_base_dir,
            "vm-node",
            "dir-basic",
        ],
        None,
    );

    assert!(
        out.status == 0,
        "validate should succeed for valid compose file\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );
}

/// test_validate_invalid_compose: validate command fails for a non-existent project.
#[test]
#[ignore]
#[serial(cli)]
fn test_validate_invalid_compose() {
    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/multi-backend");

    let out = run_deployer_cmd(
        &[
            "validate",
            "--base-dir",
            &container_base_dir,
            "vm-node",
            "nonexistent-project",
        ],
        None,
    );

    assert!(
        out.status != 0,
        "validate should fail for non-existent project\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );
}

/// test_dry_run_no_changes: --dry-run validates but makes no changes.
#[test]
#[ignore]
#[serial(dir)]
fn test_dry_run_no_changes() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous containers and directory
    ssh(vm, "docker rm -f dir-basic-web 2>/dev/null || true");
    ssh(vm, "sudo rm -rf /tmp/test-deploy/dir-basic");

    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/multi-backend");

    // Run with --dry-run by building the docker exec command manually,
    // since run_deploy_project does not support --dry-run.
    let result = Command::new("docker")
        .args([
            "exec",
            &deployer_container(),
            "homelab-deploy",
            "deploy",
            "project",
            "vm-node",
            "dir-basic",
            "--base-dir",
            &container_base_dir,
            "--ssh-key",
            CONTAINER_SSH_KEY,
            "--no-strict-host-check",
            "--host",
            &vm.host,
            "--port",
            &vm.port.to_string(),
            "--dry-run",
        ])
        .output()
        .expect("failed to exec docker for dry-run");

    let status = result.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();

    assert!(
        status == 0,
        "dry-run should succeed\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Verify output mentions dry-run behaviour
    let output_lower = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        output_lower.contains("dry") || output_lower.contains("would"),
        "Expected dry-run indication in output\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Verify NO container was created
    let container_check = ssh(vm, "docker ps -a --format '{{.Names}}'");
    assert!(
        !container_check.stdout.contains("dir-basic-web"),
        "Container dir-basic-web should not be created in dry-run mode\n{}",
        container_check.stdout
    );

    // Verify NO directory was created
    let dir_check = ssh(
        vm,
        "test -d /tmp/test-deploy/dir-basic && echo exists || echo missing",
    );
    assert!(
        dir_check.stdout.contains("missing"),
        "Directory /tmp/test-deploy/dir-basic should not be created in dry-run mode\n{}",
        dir_check.stdout
    );
}
