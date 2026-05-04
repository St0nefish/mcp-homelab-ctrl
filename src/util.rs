use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The result of `run_command_with_timeout`.
pub enum TimedOutput {
    /// The process exited within the timeout; contains captured stdout/stderr and exit status.
    Exited(Output),
    /// The timeout fired before the process exited; contains whatever was captured up to that
    /// point (stdout/stderr are empty because we cannot partially read them from a killed
    /// process — include the partial buffers from the pre-kill attempt for operator context).
    TimedOut { stdout: Vec<u8>, stderr: Vec<u8> },
}

/// Run `command` with a hard wall-clock timeout, capturing stdout and stderr.
///
/// Spawns the command in its own process group so that on timeout the entire
/// group (the command *and* any grandchildren it spawned) is killed together,
/// preventing orphan processes from accumulating (see issue #186 for background
/// on the pattern used in `command_hc.rs`).
///
/// Unlike the private `run_with_timeout` in `command_hc.rs` (which discards
/// output because healthchecks only care about the exit code), this version
/// captures stdout and stderr so that callers can include them in error
/// messages for operator diagnostics.
///
/// Returns `Ok(TimedOutput::Exited(_))` when the process exits before the
/// deadline, or `Ok(TimedOutput::TimedOut { .. })` when the timeout fires.
pub fn run_command_with_timeout(
    command: &mut Command,
    timeout: Duration,
) -> Result<TimedOutput, std::io::Error> {
    use std::os::unix::process::CommandExt as _;

    let mut child: Child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Put the child in its own process group (pgid = child pid).
        // This makes killpg() reap the process *and* all grandchildren.
        .process_group(0)
        .spawn()?;

    let pgid = child.id() as libc::pid_t;
    let deadline = Instant::now() + timeout;
    let poll_interval = Duration::from_millis(50);

    loop {
        match child.try_wait()? {
            Some(_status) => {
                // Process exited — collect the full output including exit status.
                let output = child.wait_with_output()?;
                return Ok(TimedOutput::Exited(output));
            }
            None => {
                if Instant::now() >= deadline {
                    // Timeout: kill the entire process group so grandchildren
                    // spawned by the command are also reaped (not just the top-level
                    // process). SAFETY: killpg is a well-defined POSIX syscall; pgid
                    // is the child's own pid obtained from Child::id().
                    unsafe {
                        libc::killpg(pgid, libc::SIGKILL);
                    }
                    // Drain output buffers even after kill so we get whatever was
                    // written before the timeout — useful for operator diagnostics.
                    let output = child.wait_with_output()?;
                    return Ok(TimedOutput::TimedOut {
                        stdout: output.stdout,
                        stderr: output.stderr,
                    });
                }
                // Sleep a short interval, but never past the deadline.
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(poll_interval.min(remaining));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── run_command_with_timeout ─────────────────────────────────────────────

    #[test]
    fn test_fast_command_exits_cleanly() {
        let mut cmd = Command::new("true");
        let result = run_command_with_timeout(&mut cmd, Duration::from_secs(5)).unwrap();
        match result {
            TimedOutput::Exited(out) => assert!(out.status.success()),
            TimedOutput::TimedOut { .. } => panic!("expected Exited, got TimedOut"),
        }
    }

    #[test]
    fn test_failing_command_captured() {
        let mut cmd = Command::new("false");
        let result = run_command_with_timeout(&mut cmd, Duration::from_secs(5)).unwrap();
        match result {
            TimedOutput::Exited(out) => assert!(!out.status.success()),
            TimedOutput::TimedOut { .. } => panic!("expected Exited, got TimedOut"),
        }
    }

    #[test]
    fn test_stdout_captured() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo hello"]);
        let result = run_command_with_timeout(&mut cmd, Duration::from_secs(5)).unwrap();
        match result {
            TimedOutput::Exited(out) => {
                assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hello");
            }
            TimedOutput::TimedOut { .. } => panic!("expected Exited, got TimedOut"),
        }
    }

    #[test]
    fn test_stderr_captured() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo errout >&2"]);
        let result = run_command_with_timeout(&mut cmd, Duration::from_secs(5)).unwrap();
        match result {
            TimedOutput::Exited(out) => {
                assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "errout");
            }
            TimedOutput::TimedOut { .. } => panic!("expected Exited, got TimedOut"),
        }
    }

    /// #231: a command that exceeds the timeout must return TimedOut, not hang.
    #[test]
    fn test_timeout_fires_on_slow_command() {
        let wall_start = Instant::now();
        let mut cmd = Command::new("sleep");
        cmd.arg("60");
        let result = run_command_with_timeout(&mut cmd, Duration::from_secs(1)).unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        assert!(
            matches!(result, TimedOutput::TimedOut { .. }),
            "expected TimedOut for 60s sleep with 1s timeout"
        );
        // Allow generous headroom (3 s) to avoid flakiness on slow CI.
        assert!(
            elapsed < 3.0,
            "timeout should have fired within ~1s, but took {elapsed:.2}s"
        );
    }

    /// #231: stdout/stderr written before the timeout must be included in the
    /// TimedOut variant so operators can debug what the script was doing.
    #[test]
    fn test_timeout_includes_partial_output() {
        // Write to stdout, then sleep long enough to trigger timeout.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo partial_out; echo partial_err >&2; sleep 60"]);
        let result = run_command_with_timeout(&mut cmd, Duration::from_secs(1)).unwrap();
        match result {
            TimedOutput::TimedOut { stdout, stderr } => {
                assert_eq!(
                    String::from_utf8_lossy(&stdout).trim(),
                    "partial_out",
                    "stdout written before timeout must be captured"
                );
                assert_eq!(
                    String::from_utf8_lossy(&stderr).trim(),
                    "partial_err",
                    "stderr written before timeout must be captured"
                );
            }
            TimedOutput::Exited(_) => panic!("expected TimedOut, got Exited"),
        }
    }
}
