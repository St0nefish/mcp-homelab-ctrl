//! CLI integration tests: exercise the compiled `hlctrl-deploy` binary end-to-end.
//!
//! These tests launch the ACTUAL `hlctrl-deploy` binary as a subprocess on the
//! test-runner host.  The binary SSHes to the VM from the host.
//!
//! Fixture scenarios live at `tests/integration/fixtures/<scenario>/` (local
//! paths on the test-runner host).  The `--base-dir` flag points the binary at
//! the local fixture tree; `--host`/`--port`/`--ssh-key` override the SSH
//! connection to target the running VM.
//!
//! All tests are `#[ignore]`-gated.  Run explicitly:
//!   cargo test -p hlctrl-deploy --test integration cli -- --ignored --test-threads=1

use std::process::Command;

use serial_test::serial;

use crate::common::deploy::{fixture_path, hlctrl_deploy_bin, run_deploy_node_fixture};
use crate::common::fixtures::{BtrfsMount, DirBase, ZfsPool};
use crate::common::ssh::ssh;

// ---------------------------------------------------------------------------
// test_validate_valid_compose
// ---------------------------------------------------------------------------

/// `validate` command succeeds for a valid compose file and known project.
#[test]
#[ignore]
#[serial(cli)]
fn test_validate_valid_compose() {
    let base_dir = fixture_path("multi-backend");

    let out = Command::new(hlctrl_deploy_bin())
        .args([
            "validate",
            "vm-node",
            "dir-basic",
            "--base-dir",
            base_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to spawn hlctrl-deploy validate");

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        status == 0,
        "validate should succeed for valid compose file\nstdout: {stdout}\nstderr: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// test_validate_invalid_compose
// ---------------------------------------------------------------------------

/// `validate` command exits non-zero for a non-existent project.
#[test]
#[ignore]
#[serial(cli)]
fn test_validate_invalid_compose() {
    let base_dir = fixture_path("multi-backend");

    let out = Command::new(hlctrl_deploy_bin())
        .args([
            "validate",
            "vm-node",
            "nonexistent-project",
            "--base-dir",
            base_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to spawn hlctrl-deploy validate");

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        status != 0,
        "validate should fail for non-existent project\nstdout: {stdout}\nstderr: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// test_dry_run_no_changes
// ---------------------------------------------------------------------------

/// `deploy project --dry-run` validates but makes no state changes.
#[test]
#[ignore]
#[serial(dir)]
fn test_dry_run_no_changes() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    // Clean up any previous containers and directory.
    ssh(vm, "docker rm -f dir-basic-web 2>/dev/null || true");
    ssh(vm, "sudo rm -rf /tmp/test-deploy/dir-basic");

    let base_dir = fixture_path("multi-backend");

    let out = Command::new(hlctrl_deploy_bin())
        .args([
            "deploy",
            "project",
            "vm-node",
            "dir-basic",
            "--base-dir",
            base_dir.to_str().unwrap(),
            "--host",
            &vm.host,
            "--port",
            &vm.port.to_string(),
            "--ssh-key",
            vm.ssh_key_path.to_str().unwrap(),
            "--no-strict-host-check",
            "--dry-run",
        ])
        .output()
        .expect("failed to spawn hlctrl-deploy for dry-run");

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert!(
        status == 0,
        "dry-run should succeed\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Output must indicate dry-run behaviour.
    let output_lower = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        output_lower.contains("dry") || output_lower.contains("would"),
        "Expected dry-run indication in output\nstdout: {stdout}\nstderr: {stderr}"
    );

    // No container must have been created.
    let container_check = ssh(vm, "docker ps -a --format '{{.Names}}'");
    assert!(
        !container_check.stdout.contains("dir-basic-web"),
        "Container dir-basic-web must not be created in dry-run mode\n{}",
        container_check.stdout
    );

    // No directory must have been created.
    let dir_check = ssh(
        vm,
        "test -d /tmp/test-deploy/dir-basic && echo exists || echo missing",
    );
    assert!(
        dir_check.stdout.contains("missing"),
        "Directory /tmp/test-deploy/dir-basic must not be created in dry-run mode\n{}",
        dir_check.stdout
    );
}

// ---------------------------------------------------------------------------
// test_setup_ssh_live_keyscan
// ---------------------------------------------------------------------------

/// `setup-ssh vm-node` runs ssh-keyscan against the live VM, writes
/// known_hosts to a temp dir, and exits zero.
///
/// Uses `--ssh-dir <tmp>` so we don't pollute the real `~/.ssh`.
#[test]
#[ignore]
#[serial(cli)]
fn test_setup_ssh_live_keyscan() {
    let vm = crate::common::vm::vm_node();

    // Use a unique temp SSH dir on the test-runner host.
    let ssh_dir = std::env::temp_dir().join(format!(
        "hlctrl-deploy-itest-setup-ssh-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&ssh_dir);
    std::fs::create_dir_all(&ssh_dir).expect("failed to create temp ssh_dir");

    let base_dir = fixture_path("multi-backend");

    let out = Command::new(hlctrl_deploy_bin())
        .args([
            "setup-ssh",
            "vm-node",
            "--base-dir",
            base_dir.to_str().unwrap(),
            "--ssh-dir",
            ssh_dir.to_str().unwrap(),
            "--host",
            &vm.host,
            "--port",
            &vm.port.to_string(),
        ])
        .output()
        .expect("failed to spawn hlctrl-deploy setup-ssh");

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert!(
        status == 0,
        "setup-ssh should succeed against live VM\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Output must mention SSH setup completion.
    let combined_lower = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        combined_lower.contains("ssh") || combined_lower.contains("configured"),
        "Expected SSH setup confirmation in output\nstdout: {stdout}\nstderr: {stderr}"
    );

    // known_hosts must have been written and must be non-empty.
    let known_hosts_path = ssh_dir.join("known_hosts");
    let kh_content = std::fs::read_to_string(&known_hosts_path).unwrap_or_else(|e| {
        panic!(
            "known_hosts not found at {}: {e}",
            known_hosts_path.display()
        )
    });
    assert!(
        !kh_content.trim().is_empty(),
        "known_hosts should be non-empty after setup-ssh"
    );

    // Clean up.
    let _ = std::fs::remove_dir_all(&ssh_dir);
}

// ---------------------------------------------------------------------------
// test_setup_ssh_fingerprint_mismatch_aborts
// ---------------------------------------------------------------------------

/// `setup-ssh --expected-fingerprint <wrong>` must exit non-zero and mention
/// "fingerprint" or "mismatch" in its output.
#[test]
#[ignore]
#[serial(cli)]
fn test_setup_ssh_fingerprint_mismatch_aborts() {
    let vm = crate::common::vm::vm_node();

    let ssh_dir = std::env::temp_dir().join(format!(
        "hlctrl-deploy-itest-fp-mismatch-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&ssh_dir);
    std::fs::create_dir_all(&ssh_dir).expect("failed to create temp ssh_dir");

    let base_dir = fixture_path("multi-backend");

    // A deliberately wrong fingerprint.
    let wrong_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    let out = Command::new(hlctrl_deploy_bin())
        .args([
            "setup-ssh",
            "vm-node",
            "--base-dir",
            base_dir.to_str().unwrap(),
            "--ssh-dir",
            ssh_dir.to_str().unwrap(),
            "--host",
            &vm.host,
            "--port",
            &vm.port.to_string(),
            "--expected-fingerprint",
            wrong_fp,
        ])
        .output()
        .expect("failed to spawn hlctrl-deploy setup-ssh fingerprint mismatch");

    let status = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert!(
        status != 0,
        "setup-ssh with wrong fingerprint should fail\nstdout: {stdout}\nstderr: {stderr}"
    );

    let combined_lower = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        combined_lower.contains("fingerprint") || combined_lower.contains("mismatch"),
        "Output should mention fingerprint mismatch\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Clean up.
    let _ = std::fs::remove_dir_all(&ssh_dir);
}

// ---------------------------------------------------------------------------
// test_deploy_node_dry_run_no_state_changes
// ---------------------------------------------------------------------------

/// `deploy node --dry-run` must make no state changes across any storage backend.
///
/// Uses the multi-backend fixture (ZFS + Btrfs + directory projects) and runs
/// `hlctrl-deploy deploy node vm-node --dry-run`.  Asserts:
///   1. The command exits zero.
///   2. Output mentions dry-run behaviour.
///   3. No containers were created.
///   4. No ZFS datasets were created under testpool.
///   5. No Btrfs subvolumes were created under /testbtrfs.
///   6. No directory was created under /tmp/test-deploy.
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

    let result = run_deploy_node_fixture("multi-backend", vm, "vm-node", &["--dry-run"]);

    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    let status = result.status.code().unwrap_or(-1);

    // 1. Command must exit zero.
    assert!(
        status == 0,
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

/// When a node deploy aborts because project A fails, project B must be
/// reported as skipped in the output.
///
/// Uses the `node-abort` fixture:
///   - `abort-project-a` (priority 1): targets `/root/abort-test-project-a`,
///     which the `deploy` user cannot write to → fails early.
///   - `abort-project-b` (priority 10): a valid directory-backed project that
///     would succeed if reached.
///
/// Asserts:
///   1. `deploy node` exits non-zero.
///   2. Output names `abort-project-b` as not attempted / skipped.
///   3. No container for `abort-project-b` is created.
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

    let result = run_deploy_node_fixture("node-abort", vm, "vm-node", &[]);

    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    let status = result.status.code().unwrap_or(-1);

    // 1. Node deploy must fail because abort-project-a fails.
    assert!(
        status != 0,
        "deploy node should fail when abort-project-a cannot create its directory\n\
         stdout: {stdout}\nstderr: {stderr}"
    );

    // 2. Output must name abort-project-b as not attempted / skipped.
    let combined = format!("{stdout}{stderr}").to_lowercase();
    assert!(
        combined.contains("abort-project-b"),
        "Output must mention abort-project-b as skipped/not-attempted\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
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
