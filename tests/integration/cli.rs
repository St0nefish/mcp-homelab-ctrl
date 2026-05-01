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

/// test_setup_ssh_live_keyscan: `setup-ssh vm-node` runs ssh-keyscan against the
/// live VM, appends the host key to known_hosts, and exits zero.
///
/// Uses `--ssh-dir /tmp/test-setup-ssh-<pid>` inside the deployer container so
/// we don't pollute the real `~/.ssh` directory and the temp dir is isolated
/// per run. This exercises the live keyscan → fingerprint parse → known_hosts
/// append path end-to-end.
#[test]
#[ignore]
#[serial(cli)]
fn test_setup_ssh_live_keyscan() {
    // Unique temp SSH dir inside the deployer container for this test run.
    let ssh_dir = format!("/tmp/test-setup-ssh-{}", std::process::id());
    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/multi-backend");

    // Run setup-ssh against vm-node (host: localhost, port: 2222 in the fixture).
    // --ssh-dir writes known_hosts there without touching ~/.ssh.
    let result = Command::new("docker")
        .args([
            "exec",
            &deployer_container(),
            "homelab-deploy",
            "setup-ssh",
            "vm-node",
            "--base-dir",
            &container_base_dir,
            "--ssh-dir",
            &ssh_dir,
        ])
        .output()
        .expect("failed to exec docker for setup-ssh");

    let status = result.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();

    assert!(
        status == 0,
        "setup-ssh should succeed against live VM\nstdout: {stdout}\nstderr: {stderr}"
    );

    // The output must mention successful SSH setup.
    let combined_lower = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        combined_lower.contains("ssh") || combined_lower.contains("configured"),
        "Expected SSH setup confirmation in output\nstdout: {stdout}\nstderr: {stderr}"
    );

    // known_hosts must have been written and must be non-empty.
    let kh_check = Command::new("docker")
        .args([
            "exec",
            &deployer_container(),
            "sh",
            "-c",
            &format!("test -s {ssh_dir}/known_hosts && echo nonempty || echo empty"),
        ])
        .output()
        .expect("failed to check known_hosts");
    let kh_output = String::from_utf8_lossy(&kh_check.stdout).into_owned();
    assert!(
        kh_output.trim() == "nonempty",
        "known_hosts should be non-empty after setup-ssh\ngot: {kh_output}"
    );

    // Clean up the temp ssh dir inside the deployer container.
    let _ = Command::new("docker")
        .args(["exec", &deployer_container(), "rm", "-rf", &ssh_dir])
        .output();
}

/// test_setup_ssh_fingerprint_mismatch_aborts: when `--expected-fingerprint` is
/// provided but does not match the live VM's key, setup-ssh must exit non-zero
/// and mention "fingerprint" or "mismatch" in the output.
#[test]
#[ignore]
#[serial(cli)]
fn test_setup_ssh_fingerprint_mismatch_aborts() {
    let ssh_dir = format!("/tmp/test-setup-ssh-mismatch-{}", std::process::id());
    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/multi-backend");

    // Use a deliberately wrong fingerprint.
    let wrong_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    let result = Command::new("docker")
        .args([
            "exec",
            &deployer_container(),
            "homelab-deploy",
            "setup-ssh",
            "vm-node",
            "--base-dir",
            &container_base_dir,
            "--ssh-dir",
            &ssh_dir,
            "--expected-fingerprint",
            wrong_fp,
        ])
        .output()
        .expect("failed to exec docker for setup-ssh fingerprint mismatch");

    let status = result.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();

    assert!(
        status != 0,
        "setup-ssh with wrong fingerprint should fail\nstdout: {stdout}\nstderr: {stderr}"
    );

    let combined_lower = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        combined_lower.contains("fingerprint") || combined_lower.contains("mismatch"),
        "Output should mention fingerprint mismatch\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Clean up
    let _ = Command::new("docker")
        .args(["exec", &deployer_container(), "rm", "-rf", &ssh_dir])
        .output();
}
