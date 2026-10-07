//! Helpers to invoke the `hlctrl-deploy` binary under test.
//!
//! The key architectural difference from the deployer's harness:
//!
//! - **Old model** (deployer): `docker exec deployer-container homelab-deploy …`
//!   The binary ran INSIDE a container.  `--base-dir` was a path inside the container.
//!   Report files were read back with `docker exec … cat <path>`.
//!
//! - **New model** (this harness): `hlctrl-deploy …` is invoked directly as a
//!   subprocess on the TEST-RUNNER HOST.  The binary SSHes out to the VM from the
//!   host.  `--base-dir` is a LOCAL path (into `tests/integration/fixtures/`).
//!   `--report-dir` is a LOCAL path on the host; report files are read directly
//!   with `std::fs::read_to_string`.
//!
//! ## CARGO_BIN_EXE_hlctrl-deploy
//!
//! Cargo sets this env var at test-compile time when the crate has a `[[bin]]`
//! entry named `hlctrl-deploy`.  Hyphens in the bin name are preserved in the env
//! var name; the macro resolves to the full path of the compiled binary.
//!
//! ## Fixture base-dir
//!
//! Fixtures live at `tests/integration/fixtures/<scenario>/` relative to the crate
//! root.  At runtime the path is computed from `env!("CARGO_MANIFEST_DIR")` so it
//! works regardless of where `cargo test` is invoked from.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use super::vm::VmNode;

// ---------------------------------------------------------------------------
// Binary path
// ---------------------------------------------------------------------------

/// Path to the compiled `hlctrl-deploy` binary.
///
/// Resolution order:
/// 1. `HLCTRL_DEPLOY_BIN` environment variable (runtime override, used in CI
///    container where the workspace is mounted at a path different from where
///    the binary was compiled).
/// 2. `CARGO_BIN_EXE_hlctrl-deploy` — set by Cargo at compile time; works for
///    normal `cargo test` on the build host.
///
/// Returns an owned `String` so callers can hold it across `Command` lifetimes
/// without a temporary borrow issue.
pub fn hlctrl_deploy_bin() -> String {
    if let Ok(p) = std::env::var("HLCTRL_DEPLOY_BIN") {
        return p;
    }
    env!("CARGO_BIN_EXE_hlctrl-deploy").to_owned()
}

// ---------------------------------------------------------------------------
// Fixture path resolution
// ---------------------------------------------------------------------------

/// Return the absolute path to the integration test fixtures directory.
///
/// Resolution order:
/// 1. `HLCTRL_FIXTURES_DIR` environment variable (runtime override, used in the
///    CI container where `CARGO_MANIFEST_DIR` bakes the build-host path but the
///    workspace is mounted at `/workspace`).
/// 2. `CARGO_MANIFEST_DIR` + `tests/integration/fixtures` — works for normal
///    `cargo test` on the build host.
pub fn fixtures_dir() -> PathBuf {
    if let Ok(p) = std::env::var("HLCTRL_FIXTURES_DIR") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/integration/fixtures")
}

/// Return the absolute path to a specific fixture scenario directory.
pub fn fixture_path(scenario: &str) -> PathBuf {
    fixtures_dir().join(scenario)
}

// ---------------------------------------------------------------------------
// SSH key resolution
// ---------------------------------------------------------------------------

/// The VM SSH key path from the test environment, used as `--ssh-key`.
fn vm_ssh_key(vm: &VmNode) -> String {
    vm.ssh_key_path.to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------------
// Core binary invocation helpers
// ---------------------------------------------------------------------------

/// Run `hlctrl-deploy deploy project <node> <project>` with standard VM flags.
///
/// `base_dir` is the LOCAL path to the fixture scenario root (the directory
/// that contains `nodes/<node>/…`).
pub fn run_deploy_project(
    base_dir: &Path,
    vm: &VmNode,
    node: &str,
    project: &str,
    extra: &[&str],
) -> Output {
    let port_str = vm.port.to_string();
    let key = vm_ssh_key(vm);

    let mut cmd = Command::new(hlctrl_deploy_bin());
    cmd.args([
        "deploy",
        "project",
        node,
        project,
        "--base-dir",
        base_dir.to_str().expect("base_dir is not valid UTF-8"),
        "--host",
        &vm.host,
        "--port",
        &port_str,
        "--ssh-key",
        &key,
        "--no-strict-host-check",
    ]);
    cmd.args(extra);
    cmd.output().expect("failed to spawn hlctrl-deploy")
}

/// Run `hlctrl-deploy deploy project <node> <project>` for a named fixture scenario.
///
/// Convenience wrapper: resolves the fixture path from the scenario name and
/// calls `run_deploy_project`.
pub fn run_deploy_project_fixture(
    scenario: &str,
    vm: &VmNode,
    node: &str,
    project: &str,
    extra: &[&str],
) -> Output {
    run_deploy_project(&fixture_path(scenario), vm, node, project, extra)
}

/// Run `hlctrl-deploy deploy node <node>` with standard VM flags.
pub fn run_deploy_node(base_dir: &Path, vm: &VmNode, node: &str, extra: &[&str]) -> Output {
    let port_str = vm.port.to_string();
    let key = vm_ssh_key(vm);

    let mut cmd = Command::new(hlctrl_deploy_bin());
    cmd.args([
        "deploy",
        "node",
        node,
        "--base-dir",
        base_dir.to_str().expect("base_dir is not valid UTF-8"),
        "--host",
        &vm.host,
        "--port",
        &port_str,
        "--ssh-key",
        &key,
        "--no-strict-host-check",
    ]);
    cmd.args(extra);
    cmd.output().expect("failed to spawn hlctrl-deploy")
}

/// Run `hlctrl-deploy deploy node <node>` for a named fixture scenario.
pub fn run_deploy_node_fixture(scenario: &str, vm: &VmNode, node: &str, extra: &[&str]) -> Output {
    run_deploy_node(&fixture_path(scenario), vm, node, extra)
}

/// Run an arbitrary `hlctrl-deploy` subcommand.
///
/// `args` is the full subcommand + flags (e.g. `&["validate", "--base-dir", path, node, project]`).
///
/// If `vm` is `Some`, the standard SSH flags (`--ssh-key`, `--no-strict-host-check`,
/// `--host`, `--port`) are appended AFTER `args`.  This matches commands that accept
/// them as trailing global options (e.g. `rollback`, `status`, `list-deployments`,
/// `clear-lock`).  For `validate` and `setup-ssh` which carry their own `--host`/`--port`
/// inline, pass `None` for `vm` and include the flags in `args` directly.
pub fn run_deployer_cmd(args: &[&str], base_dir: Option<&Path>, vm: Option<&VmNode>) -> Output {
    let mut cmd = Command::new(hlctrl_deploy_bin());
    cmd.args(args);

    if let Some(base) = base_dir {
        // Only add --base-dir if the subcommand doesn't already include it.
        if !args.contains(&"--base-dir") {
            cmd.args([
                "--base-dir",
                base.to_str().expect("base_dir is not valid UTF-8"),
            ]);
        }
    }

    if let Some(vm) = vm {
        let port_str = vm.port.to_string();
        let key = vm_ssh_key(vm);
        cmd.args([
            "--ssh-key",
            &key,
            "--no-strict-host-check",
            "--host",
            &vm.host,
            "--port",
            &port_str,
        ]);
    }

    cmd.output().expect("failed to spawn hlctrl-deploy")
}

// ---------------------------------------------------------------------------
// Report file helpers
// ---------------------------------------------------------------------------

/// Read a deploy report file from a LOCAL directory on the test-runner host.
///
/// The `hlctrl-deploy` binary writes reports to `--report-dir` on the HOST
/// (the machine running the binary, i.e. the test runner), NOT on the remote VM.
/// This is because `HealthcheckReport::write_to_dir` is called by the binary
/// itself, which runs locally.
///
/// Returns `None` if the file does not exist or cannot be read.
pub fn read_deployer_file(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Read a report file by constructing its name from a report directory, a base
/// name, and an extension.
///
/// The deployer writes `<base>.json` and `<base>.html` files.  Pass `"json"` or
/// `"html"` as `ext`.
pub fn read_report_file(report_dir: &Path, base: &str, ext: &str) -> Option<String> {
    read_deployer_file(&report_dir.join(format!("{base}.{ext}")))
}

// ---------------------------------------------------------------------------
// Output conversion helper
// ---------------------------------------------------------------------------

/// Convert a `std::process::Output` into the `SshOutput`-like struct used by
/// most test assertions.
///
/// This avoids littering tests with `String::from_utf8_lossy` boilerplate.
pub struct DeployOutput {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

impl DeployOutput {
    pub fn from_output(out: Output) -> Self {
        Self {
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            status: out.status.code().unwrap_or(-1),
        }
    }

    /// Return `true` if the process exited with status 0.
    pub fn success(&self) -> bool {
        self.status == 0
    }

    /// Combined stdout + stderr as a lowercase string, for assertion matching.
    pub fn combined_lower(&self) -> String {
        format!("{}{}", self.stdout, self.stderr).to_lowercase()
    }
}

/// Wrap `run_deploy_project` and return a `DeployOutput`.
pub fn deploy_project(
    base_dir: &Path,
    vm: &VmNode,
    node: &str,
    project: &str,
    extra: &[&str],
) -> DeployOutput {
    DeployOutput::from_output(run_deploy_project(base_dir, vm, node, project, extra))
}

/// Wrap `run_deploy_node` and return a `DeployOutput`.
pub fn deploy_node(base_dir: &Path, vm: &VmNode, node: &str, extra: &[&str]) -> DeployOutput {
    DeployOutput::from_output(run_deploy_node(base_dir, vm, node, extra))
}
