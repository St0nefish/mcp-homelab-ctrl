use std::process::Command;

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
