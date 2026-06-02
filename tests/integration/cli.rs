use std::process::Command;

use serial_test::serial;

use crate::common::deploy::{run_deploy_node_with_args, run_deployer_cmd};
use crate::common::fixtures::{BtrfsMount, DirBase, ZfsPool};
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
    let vm = crate::common::vm::vm_node();
    // Unique temp SSH dir inside the deployer container for this test run.
    let ssh_dir = format!("/tmp/test-setup-ssh-{}", std::process::id());
    let container_base_dir = format!("{CONTAINER_FIXTURES_DIR}/multi-backend");

    // Run setup-ssh against vm-node using --host/--port from VM_GUEST_ADDR/VM_GUEST_PORT
    // so the test works under bridge networking with the per-run forward port.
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
            "--host",
            &vm.host,
            "--port",
            &vm.port.to_string(),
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
    let vm = crate::common::vm::vm_node();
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
            "--host",
            &vm.host,
            "--port",
            &vm.port.to_string(),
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

// ---------------------------------------------------------------------------
// test_deploy_node_dry_run_no_state_changes
// ---------------------------------------------------------------------------

/// `deploy node --dry-run` must make no state changes across any storage backend.
///
/// Uses the multi-backend fixture (ZFS + Btrfs + directory projects) and runs
/// `homelab-deploy deploy node vm-node --dry-run`.  Asserts:
///   1. The command exits zero.
///   2. The output mentions dry-run behaviour.
///   3. No containers were created (docker ps -a shows nothing for any of the
///      project stack names).
///   4. No ZFS datasets were created under testpool.
///   5. No Btrfs subvolumes were created under /testbtrfs.
///   6. No directory was created under /tmp/test-deploy.
///
/// This test catches any `if !self.config.dry_run` guard that is missing in
/// `NodeDeployer::deploy_all`, which would cause real side effects during a
/// multi-project dry-run.
#[test]
#[ignore]
#[serial(zfs)]
fn test_deploy_node_dry_run_no_state_changes() {
    let vm = crate::common::vm::vm_node();
    // Set up clean backing stores so we can assert their absence after the dry-run.
    let pool = ZfsPool::new(vm, "testpool");
    let btrfs = BtrfsMount::new(vm, "/testbtrfs");
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Remove any leftover containers from previous runs.
    ssh(vm, "docker rm -f $(docker ps -aq) 2>/dev/null || true");

    let result = run_deploy_node_with_args("multi-backend", vm, "vm-node", &["--dry-run"]);

    let stdout = &result.stdout;
    let stderr = &result.stderr;

    // 1. Command must exit zero.
    assert!(
        result.status == 0,
        "deploy node --dry-run should succeed\nstdout: {stdout}\nstderr: {stderr}"
    );

    // 2. Output must indicate dry-run mode.
    let output_lower = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        output_lower.contains("dry") || output_lower.contains("would"),
        "Expected dry-run indication in output\nstdout: {stdout}\nstderr: {stderr}"
    );

    // 3. No containers must have been created.
    let ps = ssh(vm, "docker ps -a --format '{{.Names}}'");
    let containers = &ps.stdout;
    for name in &[
        "zfs-basic-web",
        "zfs-webapp-nginx",
        "btrfs-basic-web",
        "btrfs-webapp-nginx",
        "dir-basic-web",
        "dir-webapp-nginx",
    ] {
        assert!(
            !containers.contains(name),
            "Container {name} must not exist after dry-run\n{containers}"
        );
    }

    // 4. No ZFS datasets must have been created under testpool.
    let zfs_list = ssh(
        vm,
        &format!(
            "sudo zfs list -r -H -o name {} 2>/dev/null || true",
            pool.name
        ),
    );
    // After pool creation the only entry is the pool root itself.
    let dataset_lines: Vec<&str> = zfs_list
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty() && l.trim() != pool.name)
        .collect();
    assert!(
        dataset_lines.is_empty(),
        "ZFS datasets must not be created during dry-run: {:?}",
        dataset_lines
    );

    // 5. No Btrfs subvolumes must have been created under /testbtrfs.
    let btrfs_list = ssh(
        vm,
        &format!(
            "sudo btrfs subvolume list {} 2>/dev/null || true",
            btrfs.path
        ),
    );
    assert!(
        btrfs_list.stdout.trim().is_empty(),
        "Btrfs subvolumes must not be created during dry-run: {}",
        btrfs_list.stdout
    );

    // 6. No directory must have been created under /tmp/test-deploy.
    let dir_check = ssh(
        vm,
        "ls /tmp/test-deploy/ 2>/dev/null | head -5 || echo empty",
    );
    assert!(
        dir_check.stdout.trim() == "empty" || dir_check.stdout.trim().is_empty(),
        "Directories under /tmp/test-deploy must not be created during dry-run: {}",
        dir_check.stdout
    );
}

// ---------------------------------------------------------------------------
// test_deploy_node_abort_names_skipped_projects
// ---------------------------------------------------------------------------

/// When a node deploy aborts because project A fails, project B (lower
/// priority, not yet started) must be reported as skipped in the output.
///
/// Uses the `node-abort` fixture:
///   - `abort-project-a` (priority 1): targets `/root/abort-test-project-a`,
///     which the `deploy` user cannot write to, so the deploy fails early.
///   - `abort-project-b` (priority 10): a valid directory-backed project that
///     would succeed if reached.
///
/// Asserts:
///   1. The `deploy node` command exits non-zero.
///   2. The output names `abort-project-b` as a project that was not attempted
///      (the #178 "skipped due to earlier failure" warning).
///   3. No container for `abort-project-b` is running or exists.
///
/// Note: the Gitea status-flip branch (setting Pending → Failure for B) runs
/// only when `GITEA_URL`/`GITEA_TOKEN` are configured in the deployer container.
/// When they are absent the output still names the skipped project, so the test
/// is meaningful in both CI configurations.
#[test]
#[ignore]
#[serial(dir)]
fn test_deploy_node_abort_names_skipped_projects() {
    let vm = crate::common::vm::vm_node();
    // Create the base directory that abort-project-b would use if it ran.
    let _dir = DirBase::new(vm, "/tmp/node-abort-test");

    // Ensure no leftover containers from previous runs.
    ssh(
        vm,
        "docker rm -f abort-project-a-app abort-project-b-app 2>/dev/null || true",
    );

    let result = run_deploy_node_with_args("node-abort", vm, "vm-node", &[]);

    let stdout = &result.stdout;
    let stderr = &result.stderr;

    // 1. Node deploy must fail because abort-project-a fails.
    assert!(
        result.status != 0,
        "deploy node should fail when abort-project-a cannot create its directory\n\
         stdout: {stdout}\nstderr: {stderr}"
    );

    // 2. The output must name abort-project-b as not attempted / skipped.
    let combined = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        combined.contains("abort-project-b"),
        "Output must mention abort-project-b as skipped/not-attempted\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    // The #178 warning uses "not attempted" or "skipped".
    assert!(
        combined.contains("not attempted") || combined.contains("skipped"),
        "Output must say projects were not attempted / skipped\n\
         stdout: {stdout}\nstderr: {stderr}"
    );

    // 3. abort-project-b container must not have been created.
    let ps = ssh(vm, "docker ps -a --format '{{.Names}}'");
    assert!(
        !ps.stdout.contains("abort-project-b-app"),
        "abort-project-b-app container must not exist when node deploy aborts\n{}",
        ps.stdout
    );
}
