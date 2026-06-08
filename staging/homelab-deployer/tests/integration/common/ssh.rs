use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use super::vm::VmNode;

/// Result of an SSH command execution.
pub struct SshOutput {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

/// Run a command on the VM via SSH. Returns the output regardless of exit code.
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
            // The integration suite opens hundreds of short-lived SSH sessions
            // (per-command checks + poll_until); reusing one TCP connection cuts
            // per-session handshake overhead and keeps the guest's sshd from
            // churning through MaxStartups. (It was originally added to survive
            // QEMU user-mode/SLIRP collapse; the guest is now reached over the LAN
            // bridge, where this is a plain optimization.) %C keeps the socket
            // path short and unique per host/port/user.
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPath=/tmp/.deployer-ci-ssh-%C",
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

/// Run an SSH command and panic if it fails (non-zero exit).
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
/// Returns the last `SshOutput` seen regardless of whether the predicate was
/// satisfied — callers must assert on the returned value.
///
/// Use this instead of `thread::sleep` after rollback/deploy operations: it
/// returns as soon as the condition is met (fast on well-provisioned hosts)
/// while still tolerating slow CI by waiting up to `timeout_secs`.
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
