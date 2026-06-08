//! Raw SSH helpers for test setup and assertions.
//!
//! These functions shell out to the `ssh` binary and are completely independent
//! of the `hlctl-deploy` binary under test.  Use them to seed or inspect state
//! on the VM: create ZFS pools, check container status, verify file contents,
//! etc.
//!
//! ControlMaster multiplexing is enabled (`ControlMaster=auto`,
//! `ControlPersist=600`) so all the short-lived SSH calls in a test run share
//! a single TCP connection.  The socket name `/tmp/.hlctl-deploy-ci-ssh-%C`
//! is distinct from the hlctl-cli harness (`/tmp/.hlctl-ci-ssh-%C`) and the
//! deployer harness (`/tmp/.deployer-ci-ssh-%C`) to prevent cross-suite
//! socket collisions.

use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use super::vm::VmNode;

/// Captured output from an SSH command.
pub struct SshOutput {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

/// Run a command on the VM via the system `ssh` binary.
///
/// Returns the output regardless of exit code.  Use `ssh_check` when you want
/// an inline panic on failure.
pub fn ssh(vm: &VmNode, cmd: &str) -> SshOutput {
    let result = Command::new("ssh")
        .args([
            "-i",
            vm.ssh_key_path.to_str().unwrap(),
            "-p",
            &vm.port.to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "ServerAliveInterval=5",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "ConnectTimeout=10",
            // ControlMaster multiplexing: share one TCP connection across all
            // short-lived SSH calls in the integration suite.  %C hashes the
            // host/port/user triple to keep the socket path short and unique.
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPath=/tmp/.hlctl-deploy-ci-ssh-%C",
            "-o",
            "ControlPersist=600",
            &format!("{}@{}", vm.user, vm.host),
            cmd,
        ])
        .output()
        .expect("failed to execute ssh command");

    SshOutput {
        stdout: String::from_utf8_lossy(&result.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&result.stderr).into_owned(),
        status: result.status.code().unwrap_or(-1),
    }
}

/// Run an SSH command and panic if it exits non-zero.
pub fn ssh_check(vm: &VmNode, cmd: &str) -> SshOutput {
    let out = ssh(vm, cmd);
    assert!(
        out.status == 0,
        "SSH command failed (exit {}): {}\nstdout: {}\nstderr: {}",
        out.status,
        cmd,
        out.stdout,
        out.stderr
    );
    out
}

/// Poll `cmd` on the VM until `predicate` returns `true` for the output, or
/// until `timeout_secs` elapses.
///
/// Returns the last `SshOutput` regardless of whether the predicate was
/// satisfied — callers must assert on the returned value if they care about
/// termination cause.
///
/// Prefer this over `thread::sleep` after deploy/rollback operations: it
/// returns as soon as the condition is met (fast on provisioned VMs) while
/// still tolerating slow CI by waiting up to `timeout_secs`.
pub fn poll_until<F>(vm: &VmNode, cmd: &str, predicate: F, timeout_secs: u64) -> SshOutput
where
    F: Fn(&SshOutput) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut last = ssh(vm, cmd);
    while Instant::now() < deadline {
        if predicate(&last) {
            return last;
        }
        thread::sleep(Duration::from_millis(500));
        last = ssh(vm, cmd);
    }
    last
}
