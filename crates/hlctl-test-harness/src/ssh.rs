//! Raw SSH helpers for test setup and assertions.
//!
//! These functions shell out to the `ssh` binary and are completely independent
//! of any hlctl binary under test.  Use them to seed or inspect state on the VM:
//! check container status, verify file contents, create ZFS pools, etc.
//!
//! ControlMaster multiplexing is enabled (`ControlMaster=auto`, `ControlPersist=600`)
//! so all the short-lived SSH calls in a test run share a single TCP connection.
//! This keeps the VM's sshd from churning through MaxStartups and avoids per-session
//! handshake overhead across the many `poll_until` probes a test run will issue.
//! `%C` keeps the socket path short and unique per host/port/user.
//!
//! All suites that use this shared harness run serially (enforced by `#[serial]`),
//! so a single shared ControlPath socket name is safe.

use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::vm::VmNode;

/// Captured output from an SSH command.
pub struct SshOutput {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

/// Run a command on the VM via the system `ssh` binary.
///
/// Returns the output regardless of exit code.  Use `ssh_check` when you want
/// to assert success inline.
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
            // Multiplex every test SSH over a single persistent connection.
            // The integration suite opens many short-lived SSH sessions
            // (per-command checks + poll_until); reusing one TCP connection cuts
            // per-session handshake overhead and keeps the guest's sshd from
            // churning through MaxStartups.  %C keeps the socket path short and
            // unique per host/port/user combination.
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPath=/tmp/.hlctl-shared-ci-ssh-%C",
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
/// Returns the last `SshOutput` regardless of whether the predicate was satisfied
/// — callers must assert on the returned value if they care about termination cause.
///
/// Prefer this over `thread::sleep` after compose ops: it returns as soon as the
/// condition is met (fast on provisioned VMs) while still tolerating slow CI.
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
