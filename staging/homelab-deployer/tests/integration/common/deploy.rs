use std::process::Command;

use super::ssh::SshOutput;
use super::vm::VmNode;

/// Container paths — repo is copied to /deploy via docker cp.
const CONTAINER_FIXTURES_DIR: &str = "/deploy/tests/integration/fixtures";
const CONTAINER_SSH_KEY: &str = "/deploy/.vm_ssh_keys/id_ed25519";

/// Deployer container name, namespaced for parallel CI + local runs.
fn deployer_container() -> String {
    let ns = std::env::var("VM_NAMESPACE").unwrap_or_else(|_| "ci".to_string());
    format!("deployer-test-{ns}")
}

/// Run `homelab-deploy deploy project <node> <project>` inside the deployer container.
pub fn run_deploy_project(fixture_name: &str, vm: &VmNode, node: &str, project: &str) -> SshOutput {
    run_deploy_project_with_args(fixture_name, vm, node, project, &[])
}

/// Run `homelab-deploy deploy project <node> <project>` with extra flags inside
/// the deployer container.  `extra_args` is appended after the standard flags —
/// pass e.g. `&["--report-dir", "/tmp/reports"]` to control where the deploy
/// report is written.
pub fn run_deploy_project_with_args(
    fixture_name: &str,
    vm: &VmNode,
    node: &str,
    project: &str,
    extra_args: &[&str],
) -> SshOutput {
    // Keep owned Strings alive for the duration of the args slice.
    let container = deployer_container();
    let base_dir = format!("{CONTAINER_FIXTURES_DIR}/{fixture_name}");
    let port_str = vm.port.to_string();

    let mut args: Vec<&str> = vec![
        "exec",
        &container,
        "homelab-deploy",
        "deploy",
        "project",
        node,
        project,
        "--base-dir",
        &base_dir,
        "--host",
        &vm.host,
        "--port",
        &port_str,
        "--ssh-key",
        CONTAINER_SSH_KEY,
        "--no-strict-host-check",
    ];
    args.extend_from_slice(extra_args);

    let result = Command::new("docker")
        .args(&args)
        .output()
        .expect("failed to exec docker");

    SshOutput {
        stdout: String::from_utf8_lossy(&result.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&result.stderr).into_owned(),
        status: result.status.code().unwrap_or(-1),
    }
}

/// Read a file from inside the deployer container (`docker exec <c> cat <path>`).
///
/// Returns `None` when the file does not exist or cannot be read (non-zero
/// exit). Used by report tests to read back the JSON/HTML the deployer wrote.
pub fn read_deployer_file(path: &str) -> Option<String> {
    let result = Command::new("docker")
        .args(["exec", &deployer_container(), "cat", path])
        .output()
        .expect("failed to exec docker");

    if result.status.success() {
        Some(String::from_utf8_lossy(&result.stdout).into_owned())
    } else {
        None
    }
}

/// Run `homelab-deploy deploy node <node>` inside the deployer container.
pub fn run_deploy_node(fixture_name: &str, vm: &VmNode, node: &str) -> SshOutput {
    run_deploy_node_with_args(fixture_name, vm, node, &[])
}

/// Run `homelab-deploy deploy node <node>` with extra flags inside the deployer container.
///
/// `extra_args` is appended after the standard flags.  Pass e.g. `&["--dry-run"]`
/// to exercise the dry-run path without having to hand-build the docker exec command.
pub fn run_deploy_node_with_args(
    fixture_name: &str,
    vm: &VmNode,
    node: &str,
    extra_args: &[&str],
) -> SshOutput {
    // Keep owned Strings alive for the duration of the args slice.
    let container = deployer_container();
    let base_dir = format!("{CONTAINER_FIXTURES_DIR}/{fixture_name}");
    let port_str = vm.port.to_string();

    let mut args: Vec<&str> = vec![
        "exec",
        &container,
        "homelab-deploy",
        "deploy",
        "node",
        node,
        "--base-dir",
        &base_dir,
        "--ssh-key",
        CONTAINER_SSH_KEY,
        "--no-strict-host-check",
        "--host",
        &vm.host,
        "--port",
        &port_str,
    ];
    args.extend_from_slice(extra_args);

    let result = Command::new("docker")
        .args(&args)
        .output()
        .expect("failed to exec docker");

    SshOutput {
        stdout: String::from_utf8_lossy(&result.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&result.stderr).into_owned(),
        status: result.status.code().unwrap_or(-1),
    }
}

/// Run an arbitrary `homelab-deploy` command inside the deployer container.
/// If `vm` is provided, appends --ssh-key, --no-strict-host-check, --host, --port.
pub fn run_deployer_cmd(args: &[&str], vm: Option<&VmNode>) -> SshOutput {
    let container = deployer_container();
    let mut cmd_args: Vec<String> =
        vec!["exec".to_string(), container, "homelab-deploy".to_string()];
    cmd_args.extend(args.iter().map(|s| s.to_string()));

    if let Some(vm) = vm {
        cmd_args.extend([
            "--ssh-key".to_string(),
            CONTAINER_SSH_KEY.to_string(),
            "--no-strict-host-check".to_string(),
            "--host".to_string(),
            vm.host.clone(),
            "--port".to_string(),
            vm.port.to_string(),
        ]);
    }

    let result = Command::new("docker")
        .args(&cmd_args)
        .output()
        .expect("failed to exec docker");

    SshOutput {
        stdout: String::from_utf8_lossy(&result.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&result.stderr).into_owned(),
        status: result.status.code().unwrap_or(-1),
    }
}
