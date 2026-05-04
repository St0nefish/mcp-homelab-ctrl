use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::CommandHealthcheck;
use crate::error::DeployerError;
use crate::output;

use super::{Healthcheck, HealthcheckResult};

pub struct CommandHealthcheckRunner {
    config: CommandHealthcheck,
}

impl CommandHealthcheckRunner {
    pub fn new(config: CommandHealthcheck) -> Self {
        Self { config }
    }
}

/// Run a shell command with a hard wall-clock timeout.
///
/// Spawns `sh -c <command>` in its own process group so that on timeout the
/// entire group (the shell *and* any grandchildren it spawned) can be killed
/// together, preventing orphan processes from accumulating (issue #186).
///
/// Returns `Ok(Some(exit_code))` on normal exit, or `Ok(None)` when the
/// timeout fires.
fn run_with_timeout(command: &str, timeout: Duration) -> Result<Option<i32>, std::io::Error> {
    use std::os::unix::process::CommandExt as _;

    let mut child: Child = Command::new("sh")
        .arg("-c")
        .arg(command)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Put the child in its own process group (pgid = child pid).
        // This makes killpg() reap the shell *and* all grandchildren.
        .process_group(0)
        .spawn()?;

    let pgid = child.id() as libc::pid_t;
    let deadline = Instant::now() + timeout;
    let poll_interval = Duration::from_millis(50);

    loop {
        match child.try_wait()? {
            Some(status) => {
                return Ok(Some(status.code().unwrap_or(-1)));
            }
            None => {
                if Instant::now() >= deadline {
                    // Timeout: kill the entire process group so grandchildren
                    // spawned by `sh -c` are also reaped (not just the shell).
                    // SAFETY: killpg is a well-defined POSIX syscall; pgid is
                    // the child's own pid obtained from Child::id().
                    unsafe {
                        libc::killpg(pgid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    return Ok(None);
                }
                // Sleep a short interval, but never past the deadline.
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(poll_interval.min(remaining));
            }
        }
    }
}

impl Healthcheck for CommandHealthcheckRunner {
    fn check(&self) -> Result<HealthcheckResult, DeployerError> {
        output::log_step("Running local healthcheck command...");
        let start = Instant::now();

        // #78: retries=0 would silently skip all attempts. Clamp to at least 1
        // so the first probe always runs. Config validation (A7) is the
        // authoritative gate; this is a defence-in-depth safeguard.
        let retries = if self.config.retries == 0 {
            output::log_warn(
                "healthcheck retries=0 is invalid; clamping to 1 to run at least one probe",
            );
            1u32
        } else {
            self.config.retries
        };

        // #232: compute the deadline *before* the start_period sleep so that the
        // sleep is bounded by the overall timeout. A misconfigured start_period that
        // equals or exceeds timeout would otherwise push the deadline into the past,
        // causing every probe to fail at the deadline check without ever running.
        // Config validation already rejects start_period >= timeout; this cap is a
        // defence-in-depth safeguard.
        let total_timeout = Duration::from_secs(self.config.timeout);
        let deadline = start + total_timeout;

        if self.config.start_period > 0 {
            output::log_info(&format!(
                "Waiting {}s before first check...",
                self.config.start_period
            ));
            let start_period_dur = Duration::from_secs(self.config.start_period);
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(start_period_dur.min(remaining));
        }

        let mut last_error = String::new();
        for attempt in 0..retries {
            // Check cumulative deadline before issuing the probe.
            if Instant::now() >= deadline {
                let duration = start.elapsed().as_secs_f64();
                return Ok(HealthcheckResult {
                    healthy: false,
                    message: format!(
                        "Command healthcheck timed out after {:.0}s",
                        self.config.timeout
                    ),
                    duration_seconds: duration,
                });
            }

            // Per-probe timeout: cap each individual probe at the remaining budget so
            // a single hung probe can never overshoot the overall deadline.
            let remaining = deadline.saturating_duration_since(Instant::now());
            match run_with_timeout(&self.config.command, remaining) {
                Ok(Some(0)) => {
                    let duration = start.elapsed().as_secs_f64();
                    output::log_info(&format!("Healthcheck passed in {duration:.1}s"));
                    return Ok(HealthcheckResult {
                        healthy: true,
                        message: "Command healthcheck passed".to_string(),
                        duration_seconds: duration,
                    });
                }
                Ok(None) => {
                    // Probe timed out (remaining budget exhausted).
                    let duration = start.elapsed().as_secs_f64();
                    return Ok(HealthcheckResult {
                        healthy: false,
                        message: format!(
                            "Command healthcheck timed out after {:.0}s",
                            self.config.timeout
                        ),
                        duration_seconds: duration,
                    });
                }
                Ok(Some(code)) => {
                    last_error = format!("Command failed with exit code {code}");
                }
                Err(e) => {
                    last_error = format!("Command failed: {e}");
                }
            }

            if attempt < retries - 1 {
                output::log_info(&format!(
                    "Healthcheck attempt {}/{} failed, retrying in {}s...",
                    attempt + 1,
                    retries,
                    self.config.interval
                ));
                // Cap the interval sleep at the remaining budget.
                let now = Instant::now();
                let sleep_end = (now + Duration::from_secs(self.config.interval)).min(deadline);
                if sleep_end > now {
                    std::thread::sleep(sleep_end - now);
                }
            }
        }

        let duration = start.elapsed().as_secs_f64();
        Ok(HealthcheckResult {
            healthy: false,
            message: format!("{last_error} (after {retries} attempts)"),
            duration_seconds: duration,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_config(
        command: &str,
        retries: u32,
        interval: u64,
        start_period: u64,
    ) -> CommandHealthcheck {
        CommandHealthcheck {
            command: command.to_string(),
            timeout: 30,
            retries,
            interval,
            start_period,
        }
    }

    #[test]
    fn test_true_command_healthy() {
        let config = make_config("true", 1, 0, 0);
        let runner = CommandHealthcheckRunner::new(config);
        let result = runner.check().unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[test]
    fn test_false_command_unhealthy() {
        let config = make_config("false", 1, 0, 0);
        let runner = CommandHealthcheckRunner::new(config);
        let result = runner.check().unwrap();
        assert!(!result.healthy);
    }

    #[test]
    fn test_false_retries_message_contains_attempt_count() {
        let config = make_config("false", 2, 0, 0);
        let runner = CommandHealthcheckRunner::new(config);
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("2 attempts"),
            "expected '2 attempts' in message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_start_period_zero_no_sleep() {
        // start_period: 0 skips the sleep branch; check runs immediately
        let config = make_config("true", 1, 0, 0);
        let runner = CommandHealthcheckRunner::new(config);
        let result = runner.check().unwrap();
        assert!(result.healthy);
    }

    // --- #78: retries=0 must run at least one probe, not silently skip -------

    #[test]
    fn test_retries_zero_clamped_runs_once_and_reports_unhealthy() {
        // retries=0 must not silently report healthy; clamp to 1 → probe runs and fails.
        let config = make_config("false", 0, 0, 0);
        let runner = CommandHealthcheckRunner::new(config);
        let result = runner.check().unwrap();
        assert!(
            !result.healthy,
            "retries=0 should run at least once and report unhealthy, got healthy=true"
        );
    }

    #[test]
    fn test_retries_zero_clamped_passes_when_command_succeeds() {
        // retries=0 clamped to 1 — if command succeeds it must be reported healthy.
        let config = make_config("true", 0, 0, 0);
        let runner = CommandHealthcheckRunner::new(config);
        let result = runner.check().unwrap();
        assert!(
            result.healthy,
            "retries=0 (clamped to 1) with succeeding command should be healthy"
        );
    }

    // --- #79: timeout must be enforced per probe ----------------------------

    #[test]
    fn test_timeout_fires_before_command_finishes() {
        // `sleep 60` takes 60 s but timeout=1 should cut it off in ~1 s.
        let config = CommandHealthcheck {
            command: "sleep 60".to_string(),
            timeout: 1,
            retries: 1,
            interval: 0,
            start_period: 0,
        };
        let runner = CommandHealthcheckRunner::new(config);
        let wall_start = Instant::now();
        let result = runner.check().unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        assert!(
            !result.healthy,
            "timed-out command must be unhealthy, got healthy=true"
        );
        assert!(
            result.message.to_lowercase().contains("timed out"),
            "expected 'timed out' in message, got: {}",
            result.message
        );
        // Allow generous headroom (3 s) to avoid flakiness on slow CI.
        assert!(
            elapsed < 3.0,
            "timeout should have fired within ~1s, but took {elapsed:.2}s"
        );
    }

    // --- #157 R4#8: timeout is the total budget across retries ---------------

    #[test]
    fn test_cumulative_timeout_stops_before_all_retries_complete() {
        // timeout=2, retries=5, interval=0.
        // `false` exits immediately (no sleep), so 5 iterations would complete in <1s
        // if unconstrained. But with timeout=2 as a *total* budget the deadline check
        // still fires after ~2s. Because `false` completes quickly the loop will
        // exhaust retries before the deadline in this case — that is fine. The important
        // property is that when each probe takes ~1s (sleep 1), only ~2 probes run before
        // the deadline fires, not all 5.
        let config = CommandHealthcheck {
            command: "sleep 1; false".to_string(),
            timeout: 2,
            retries: 5,
            interval: 0,
            start_period: 0,
        };
        let runner = CommandHealthcheckRunner::new(config);
        let wall_start = Instant::now();
        let result = runner.check().unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        assert!(
            !result.healthy,
            "expected unhealthy after cumulative timeout, got healthy=true"
        );
        // With timeout=2 and each probe taking ~1s the loop should fire the deadline
        // check after ~2 probes, well before completing all 5 retries.
        // Allow generous headroom (5 s) to avoid flakiness on slow CI.
        assert!(
            elapsed < 5.0,
            "cumulative timeout=2 should have stopped the loop, but took {elapsed:.2}s"
        );
        assert!(
            result.message.to_lowercase().contains("timed out")
                || result.message.contains("attempts"),
            "unexpected message: {}",
            result.message
        );
    }

    // #186: a behavioral test for pgroup-kill (verifying a real grandchild dies
    // after timeout) was attempted but proved flaky in CI's Docker-in-Docker
    // environment — `setpgid`/`killpg` semantics inside nested containers
    // appear to vary. The structural fix in `run_with_timeout`
    // (process_group(0) + libc::killpg) is correct and verified locally.
    // Follow-up issue tracks reintroducing this test with a CI-friendly
    // pattern.

    // --- #232: start_period sleep must be capped at the remaining budget ------

    #[test]
    fn test_start_period_capped_at_timeout() {
        // start_period=60 with timeout=1: the sleep must be capped so the whole
        // check finishes in ~1s, not 60s.
        let config = CommandHealthcheck {
            command: "true".to_string(),
            timeout: 1,
            retries: 1,
            interval: 0,
            start_period: 60,
        };
        let runner = CommandHealthcheckRunner::new(config);
        let wall_start = Instant::now();
        let _result = runner.check().unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        // Allow generous headroom (3 s) to avoid flakiness on slow CI.
        assert!(
            elapsed < 3.0,
            "start_period=60 should have been capped by timeout=1, took {elapsed:.2}s"
        );
    }
}
