//! Raw SSH helpers for test setup and assertions.
//!
//! These functions shell out to the `ssh` binary and are completely independent
//! of any hlctrl binary under test.  Use them to seed or inspect state on the VM:
//! check container status, verify file contents, create ZFS pools, etc.
//!
//! ControlMaster multiplexing is enabled (`ControlMaster=auto`, `ControlPersist=600`)
//! so all the short-lived SSH calls in a test run share a single TCP connection.
//! This keeps the VM's sshd from churning through MaxStartups and avoids per-session
//! handshake overhead across the many `poll_until` probes a test run will issue.
//! `%C` keeps the socket path short and unique per host/port/user.
//!
//! The ControlPath is shared by every test thread of a process, so tests that run in
//! parallel (`#[parallel]`) share one master; `ssh` tears it down at most once per
//! failure, not once per thread (see `MASTER_EPOCH`).

use std::process::Command;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::vm::VmNode;

/// Captured output from an SSH command.
pub struct SshOutput {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

/// Default max attempts for an SSH call that fails at the transport/auth layer
/// (exit 255).  Override with `HLCTRL_TEST_SSH_RETRIES` (clamped to >= 1).
const DEFAULT_MAX_SSH_ATTEMPTS: u32 = 4;

const CONTROL_PATH: &str = "/tmp/.hlctrl-shared-ci-ssh-%C";

/// Resolve the transport-failure retry budget from the environment, falling
/// back to [`DEFAULT_MAX_SSH_ATTEMPTS`].  A configurable limit (rather than a
/// hardcoded constant) lets CI dial retries up on a contended runner or down
/// when debugging without a recompile.  Values below 1 are ignored.
fn max_ssh_attempts() -> u32 {
    std::env::var("HLCTRL_TEST_SSH_RETRIES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(DEFAULT_MAX_SSH_ATTEMPTS)
}

/// The shared `-o`/`-i`/`-p` options used by every SSH invocation.
fn ssh_opts(vm: &VmNode) -> Vec<String> {
    vec![
        "-i".into(),
        vm.ssh_key_path.to_string_lossy().into_owned(),
        "-p".into(),
        vm.port.to_string(),
        "-o".into(),
        "StrictHostKeyChecking=no".into(),
        "-o".into(),
        "UserKnownHostsFile=/dev/null".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ServerAliveInterval=5".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        "ConnectTimeout=10".into(),
        // Multiplex every test SSH over a single persistent connection.
        // The integration suite opens many short-lived SSH sessions
        // (per-command checks + poll_until); reusing one TCP connection cuts
        // per-session handshake overhead and keeps the guest's sshd from
        // churning through MaxStartups.  %C keeps the socket path short and
        // unique per host/port/user combination.
        "-o".into(),
        "ControlMaster=auto".into(),
        "-o".into(),
        format!("ControlPath={CONTROL_PATH}"),
        "-o".into(),
        "ControlPersist=600".into(),
    ]
}

/// Counts ControlMaster teardowns. A call remembers the value it started under and tears
/// the master down only if nobody has since: with tests running in parallel, a master
/// that one thread found wedged is found wedged by every thread with a session on it,
/// and a teardown per thread would cut the sessions the fresh master had just taken.
static MASTER_EPOCH: Mutex<u64> = Mutex::new(0);

/// Tear down any (possibly wedged) ControlMaster connection so the next call
/// establishes a fresh one. Best-effort; ignores failure.
fn clear_control_master(vm: &VmNode) {
    let _ = Command::new("ssh")
        .args(ssh_opts(vm))
        .args(["-O", "exit", &format!("{}@{}", vm.user, vm.host)])
        .output();
}

/// Run a command on the VM via the system `ssh` binary.
///
/// Returns the output regardless of the *remote command's* exit code. Use
/// `ssh_check` when you want to assert success inline.
///
/// Exit code 255 is ssh's own transport/auth failure code (distinct from any
/// remote command's 0–254). On a busy VM these are transient — a ControlMaster
/// hiccup, a momentary `Permission denied` auth race, or MaxStartups throttling.
/// We retry such failures a few times, which cannot mask a real remote-command
/// failure (those return 0–254, never 255).
///
/// # Why we tear down the master *at most once*
///
/// A wedged ControlMaster socket makes every retry fail identically, so the
/// first transport failure tears it down once to force a fresh master.  But
/// tearing it down on *every* retry is actively harmful: each teardown forces a
/// brand-new TCP connection, and under load those reconnects pile up and trip
/// the guest's `MaxStartups` — the very throttle that caused the 255 in the
/// first place.  (An earlier revision did exactly that and amplified a handful
/// of failures into dozens.)  After the one teardown we just back off and let
/// `ControlMaster=auto` reuse or re-establish the master on its own.
pub fn ssh(vm: &VmNode, cmd: &str) -> SshOutput {
    let max_attempts = max_ssh_attempts();
    let mut attempt = 0;
    let mut cleared_master = false;
    let epoch = *MASTER_EPOCH.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        attempt += 1;
        let result = Command::new("ssh")
            .args(ssh_opts(vm))
            .arg(format!("{}@{}", vm.user, vm.host))
            .arg(cmd)
            .output()
            .expect("failed to execute ssh command");

        let out = SshOutput {
            stdout: String::from_utf8_lossy(&result.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&result.stderr).into_owned(),
            status: result.status.code().unwrap_or(-1),
        };

        if out.status == 255 && attempt < max_attempts {
            // Clear a (possibly wedged) master exactly once; subsequent retries
            // back off without churning new connections — see fn-level docs.
            if !cleared_master {
                let mut torn_down = MASTER_EPOCH.lock().unwrap_or_else(|e| e.into_inner());
                if *torn_down == epoch {
                    clear_control_master(vm);
                    *torn_down += 1;
                }
                cleared_master = true;
            }
            eprintln!(
                "[harness] ssh transport failure (exit 255, attempt {attempt}/{max_attempts}), \
                 backing off and retrying: {}",
                out.stderr.trim()
            );
            thread::sleep(Duration::from_millis(500 * u64::from(attempt)));
            continue;
        }
        return out;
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
