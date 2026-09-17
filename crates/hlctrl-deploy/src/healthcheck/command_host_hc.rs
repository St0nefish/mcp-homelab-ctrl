//! Command-host healthcheck runner (async).
//!
//! Runs a user-configured shell command over SSH and evaluates the exit code.
//!
//! Retry policy: command exit failures (non-zero exit code) are retried up to
//! the configured `retries` budget. SSH transport errors
//! (`SshError::Connection`, exit 255) indicate the remote host is unreachable
//! and are surfaced immediately without consuming the retry budget.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::SshRunner;

use crate::config::CommandHostHealthcheck;
use crate::error::DeployError;
use crate::output;

use super::{
    Healthcheck, HealthcheckResult, MAX_PROBE_BYTES, build_probe_evidence, probe_evidence,
    probe_stderr, timeout_message, truncate_bytes,
};

pub struct CommandHostHealthcheckRunner {
    config: CommandHostHealthcheck,
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
}

impl CommandHostHealthcheckRunner {
    pub fn new(
        config: CommandHostHealthcheck,
        runner: Arc<dyn SshRunner>,
        host: String,
        user: String,
    ) -> Self {
        Self {
            config,
            runner,
            host,
            user,
        }
    }
}

#[async_trait]
impl Healthcheck for CommandHostHealthcheckRunner {
    async fn check(&self) -> Result<HealthcheckResult, DeployError> {
        output::log_step(&format!("Running healthcheck on {}...", self.host));
        let start = Instant::now();

        // retries=0 would silently skip all attempts. Clamp to at least 1
        // so the first probe always runs.
        let retries = if self.config.retries == 0 {
            output::log_warn(
                "healthcheck retries=0 is invalid; clamping to 1 to run at least one probe",
            );
            1u32
        } else {
            self.config.retries
        };

        // Compute the deadline *before* the start_period sleep so that the
        // sleep is bounded by the overall timeout.  `timeout` is a hard
        // wall-clock ceiling for the entire check — start_period, probes, and
        // inter-probe sleeps all draw from the same budget.  This mirrors the
        // container runner's canonical model.
        let timeout = Duration::from_secs(self.config.timeout);
        let deadline = start + timeout;

        if self.config.start_period > 0 {
            output::log_info(&format!(
                "Waiting {}s before first check...",
                self.config.start_period
            ));
            // Cap the start_period sleep to the remaining budget so we never
            // blow past the overall deadline before the first probe.
            let start_period_dur = Duration::from_secs(self.config.start_period);
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(start_period_dur.min(remaining)).await;
        }

        // `command` is an operator-authored shell command from the project's
        // own `deploy.json` — a shell pipeline by design — so it is wrapped
        // verbatim rather than quoted as an operand.  See
        // [`RemoteCmd::operator_script`] for why that is the one sanctioned
        // unquoted path.
        let probe_cmd = RemoteCmd::operator_script(&self.config.command);

        let mut last_error = String::new();
        let mut last_probe_out: Option<String> = None;
        let mut last_probe_err: Option<String> = None;
        let mut last_probe_code: Option<i32> = None;

        for attempt in 0..retries {
            // Check deadline before issuing the probe.
            if Instant::now() >= deadline {
                let duration = start.elapsed().as_secs_f64();
                let message = timeout_message(
                    &format!(
                        "SSH command healthcheck exceeded timeout of {}s",
                        self.config.timeout
                    ),
                    &last_error,
                );
                let evidence = build_probe_evidence(
                    &self.config.command,
                    last_probe_out.as_deref(),
                    last_probe_err.as_deref(),
                    last_probe_code,
                    None,
                );
                return Ok(HealthcheckResult {
                    healthy: false,
                    message,
                    duration_seconds: duration,
                    evidence,
                });
            }

            // Wrap the probe in a per-probe timeout so a hung remote command
            // cannot stall the deploy past the overall deadline.  `remaining` is
            // the time left until the deadline; a zero remaining yields an
            // immediate Elapsed from tokio::time::timeout.
            let remaining = deadline.saturating_duration_since(Instant::now());
            let probe_result = tokio::time::timeout(
                remaining,
                self.runner.run_remote(&self.host, &self.user, &probe_cmd),
            )
            .await;

            match probe_result {
                // The per-probe timeout fired before run_remote returned — treat
                // this probe as Unhealthy and exit the loop immediately.
                Err(_elapsed) => {
                    let duration = start.elapsed().as_secs_f64();
                    let message = timeout_message(
                        &format!(
                            "SSH command healthcheck probe timed out (overall timeout {}s)",
                            self.config.timeout
                        ),
                        &last_error,
                    );
                    let evidence = build_probe_evidence(
                        &self.config.command,
                        last_probe_out.as_deref(),
                        last_probe_err.as_deref(),
                        last_probe_code,
                        None,
                    );
                    return Ok(HealthcheckResult {
                        healthy: false,
                        message,
                        duration_seconds: duration,
                        evidence,
                    });
                }
                Ok(inner) => match inner {
                    Ok(_) => {
                        let duration = start.elapsed().as_secs_f64();
                        output::log_info(&format!("Healthcheck passed in {duration:.1}s"));
                        return Ok(HealthcheckResult {
                            healthy: true,
                            message: "SSH command healthcheck passed".to_string(),
                            duration_seconds: duration,
                            evidence: None,
                        });
                    }
                    // Transport failure (SshError::Connection, exit 255) — do not retry;
                    // surface immediately.
                    Err(e @ hlctrl_core::error::SshError::Connection { .. }) => {
                        return Err(e.into());
                    }
                    Err(e) => {
                        // Extract the exit code from the structured SshError *before*
                        // converting to string so the exit code is not lost.
                        let probe_code = match &e {
                            hlctrl_core::error::SshError::RemoteExit { code, .. } => Some(*code),
                            _ => None,
                        };
                        let de: DeployError = e.into();
                        last_error = probe_stderr(&de);
                        let (out, err, _code) = probe_evidence(&de);
                        last_probe_out = out.map(|s| truncate_bytes(&s, MAX_PROBE_BYTES));
                        last_probe_err = err.map(|s| truncate_bytes(&s, MAX_PROBE_BYTES));
                        last_probe_code = probe_code;
                        if attempt < retries - 1 {
                            output::log_info(&format!(
                                "Healthcheck attempt {}/{} failed, retrying in {}s...",
                                attempt + 1,
                                retries,
                                self.config.interval
                            ));
                            // Cap the sleep so we never exceed the overall deadline.
                            let now = Instant::now();
                            let sleep_end =
                                (now + Duration::from_secs(self.config.interval)).min(deadline);
                            if sleep_end > now {
                                tokio::time::sleep(sleep_end - now).await;
                            }
                        }
                    }
                },
            }
        }

        // Post-loop: check whether we hit the deadline or exhausted retries.
        if Instant::now() >= deadline {
            let duration = start.elapsed().as_secs_f64();
            let message = timeout_message(
                &format!(
                    "SSH command healthcheck exceeded timeout of {}s",
                    self.config.timeout
                ),
                &last_error,
            );
            let evidence = build_probe_evidence(
                &self.config.command,
                last_probe_out.as_deref(),
                last_probe_err.as_deref(),
                last_probe_code,
                None,
            );
            return Ok(HealthcheckResult {
                healthy: false,
                message,
                duration_seconds: duration,
                evidence,
            });
        }

        let duration = start.elapsed().as_secs_f64();
        let evidence = build_probe_evidence(
            &self.config.command,
            last_probe_out.as_deref(),
            last_probe_err.as_deref(),
            last_probe_code,
            None,
        );
        Ok(HealthcheckResult {
            healthy: false,
            message: format!("SSH command failed after {retries} attempts: {last_error}"),
            duration_seconds: duration,
            evidence,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_core::error::SshError;
    use hlctrl_core::ssh::{MockSshRunner, SshOutput};

    use super::*;

    fn ok_response() -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        })
    }

    fn err_response() -> std::result::Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "test-host".to_string(),
            code: 1,
            stderr: "command failed".to_string(),
        })
    }

    fn ssh_conn_error_response() -> std::result::Result<SshOutput, SshError> {
        // exit code 255 → SshError::Connection
        Err(SshError::Connection {
            node: "testhost".to_string(),
            message: "Connection refused".to_string(),
        })
    }

    fn make_config(
        command: &str,
        retries: u32,
        interval: u64,
        start_period: u64,
    ) -> CommandHostHealthcheck {
        CommandHostHealthcheck {
            command: command.to_string(),
            timeout: 30,
            retries,
            interval,
            start_period,
            service: None,
        }
    }

    fn make_runner(
        mock: Arc<MockSshRunner>,
        config: CommandHostHealthcheck,
    ) -> CommandHostHealthcheckRunner {
        CommandHostHealthcheckRunner::new(
            config,
            mock as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
        )
    }

    #[tokio::test]
    async fn test_healthy_on_exit_zero() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response()]));
        let config = make_config("true", 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[tokio::test]
    async fn test_unhealthy_after_retries() {
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), err_response()]));
        let config = make_config("false", 2, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("2 attempts"),
            "expected '2 attempts' in message, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_retry_count_matches_ssh_calls() {
        let mock = Arc::new(MockSshRunner::new(vec![
            err_response(),
            err_response(),
            ok_response(),
        ]));
        let config = make_config("check.sh", 3, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(
            result.healthy,
            "expected success on 3rd attempt, got: {}",
            result.message
        );
        assert_eq!(mock.recorded_calls().len(), 3);
    }

    #[tokio::test]
    async fn test_start_period_zero_no_sleep() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response()]));
        let config = make_config("true", 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(result.healthy);
    }

    #[tokio::test]
    async fn test_ssh_connection_error_propagates_immediately() {
        // SshError::Connection (exit 255) must return Err immediately, not be retried.
        let mock = Arc::new(MockSshRunner::new(vec![
            ssh_conn_error_response(),
            ok_response(), // extra response to detect spurious retries
        ]));
        let config = make_config("check.sh", 5, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await;
        assert!(result.is_err(), "expected Err from SSH connection failure");
        match result.unwrap_err() {
            DeployError::Ssh(e) => {
                assert!(
                    matches!(e, hlctrl_core::error::SshError::Connection { .. }),
                    "expected SshError::Connection, got: {e:?}"
                );
            }
            other => panic!("expected DeployError::Ssh, got {other:?}"),
        }
        // Only 1 SSH call — the connection error must not trigger retries.
        assert_eq!(
            mock.recorded_calls().len(),
            1,
            "SSH connection error must not be retried"
        );
    }

    #[tokio::test]
    async fn test_command_exit_failure_is_retried_not_propagated() {
        // Non-255 exit (command failed) must be retried, not propagated as Err.
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), err_response()]));
        let config = make_config("false", 2, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await;
        assert!(
            result.is_ok(),
            "command failure must return Ok(unhealthy), not Err"
        );
        let hc = result.unwrap();
        assert!(!hc.healthy);
    }

    #[tokio::test]
    async fn test_retries_zero_clamped_runs_once_and_reports_unhealthy() {
        let mock = Arc::new(MockSshRunner::new(vec![err_response()]));
        let config = make_config("false", 0, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(
            !result.healthy,
            "retries=0 should report unhealthy after one probe"
        );
        assert_eq!(
            mock.recorded_calls().len(),
            1,
            "exactly one SSH call expected when retries=0 is clamped to 1"
        );
    }

    #[tokio::test]
    async fn test_retries_zero_clamped_passes_when_command_succeeds() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response()]));
        let config = make_config("true", 0, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(
            result.healthy,
            "retries=0 (clamped to 1) with succeeding command should be healthy"
        );
    }

    #[tokio::test]
    async fn test_deadline_caps_interval_sleep() {
        // timeout=1, interval=60: sleep must be capped so check finishes in ~1s.
        let mock = Arc::new(MockSshRunner::new(vec![
            err_response(),
            err_response(),
            err_response(),
        ]));
        let config = CommandHostHealthcheck {
            command: "false".to_string(),
            timeout: 1,
            retries: 3,
            interval: 60,
            start_period: 0,
            service: None,
        };
        let runner = make_runner(Arc::clone(&mock), config);
        let wall_start = Instant::now();
        let result = runner.check().await.unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        assert!(!result.healthy, "should be unhealthy after timeout/retries");
        assert!(
            elapsed < 3.0,
            "interval=60 should have been capped by timeout=1, took {elapsed:.2}s"
        );
    }

    #[tokio::test]
    async fn test_timeout_exceeded_message() {
        // timeout=0 means deadline already passed before any probe.
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let config = CommandHostHealthcheck {
            command: "false".to_string(),
            timeout: 0,
            retries: 5,
            interval: 0,
            start_period: 0,
            service: None,
        };
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy, "expected unhealthy on immediate timeout");
        assert!(
            result.message.to_lowercase().contains("timeout"),
            "expected 'timeout' in message, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_start_period_capped_at_timeout() {
        // start_period=60, timeout=1: the deadline is computed before the
        // start_period sleep, so the sleep is capped to the remaining budget
        // (~1s) and the total wall time never exceeds `timeout` + a small
        // scheduling epsilon (< 3s in practice).
        let mock = Arc::new(MockSshRunner::new(vec![ok_response()]));
        let config = CommandHostHealthcheck {
            command: "true".to_string(),
            timeout: 1,
            retries: 1,
            interval: 0,
            start_period: 60,
            service: None,
        };
        let runner = make_runner(Arc::clone(&mock), config);
        let wall_start = std::time::Instant::now();
        let _result = runner.check().await.unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        // Total elapsed must be within timeout (1s) + epsilon, not timeout + start_period.
        assert!(
            elapsed < 3.0,
            "start_period=60 should have been capped by timeout=1, took {elapsed:.2}s"
        );
    }

    #[tokio::test]
    async fn test_retries_exhausted_includes_stderr_in_message() {
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), err_response()]));
        let config = make_config("false", 2, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("command failed"),
            "expected stderr 'command failed' in message, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_no_evidence_on_success() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response()]));
        let config = make_config("true", 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(result.healthy);
        assert!(
            result.evidence.is_none(),
            "evidence must be None on success"
        );
    }

    /// Regression: a probe whose SSH runner returns `SshError::RemoteExit { code: 7, .. }`
    /// must produce evidence with `exit_code == Some(7)` and `healthy == false`.
    /// Prior to the fix the exit code was lost when `SshError` was converted to a plain
    /// `DeployError::Ssh(String)`, leaving `exit_code: None` in the report evidence.
    #[tokio::test]
    async fn test_probe_exit_code_preserved_in_evidence() {
        let mock = Arc::new(MockSshRunner::new(vec![Err(SshError::RemoteExit {
            node: "test-host".to_string(),
            code: 7,
            stderr: "probe failed with code 7".to_string(),
        })]));
        let config = make_config("sh -c 'exit 7'", 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();

        assert!(
            !result.healthy,
            "probe with non-zero exit must be unhealthy"
        );
        let evidence = result
            .evidence
            .expect("evidence must be present when probe fails");
        assert_eq!(
            evidence.exit_code,
            Some(7),
            "evidence.exit_code must be Some(7), got: {:?}",
            evidence.exit_code
        );
    }

    #[tokio::test]
    async fn test_evidence_has_command_on_retries_exhausted() {
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), err_response()]));
        let config = make_config("my-check.sh", 2, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        let evidence = result
            .evidence
            .expect("evidence must be present on failure");
        assert_eq!(
            evidence.command.as_deref(),
            Some("my-check.sh"),
            "evidence.command must be the configured command"
        );
    }

    /// Regression for Finding 4.27: when all retries fail but the deadline has
    /// NOT been reached, the message must say "attempts" (retries exhausted), not
    /// "timeout".  Before the fix the deadline was computed before start_period so
    /// some elapsed time always appeared to "timeout" even on a fast retries-only failure.
    #[tokio::test]
    async fn test_retries_exhausted_message_not_timeout() {
        // No start_period, generous timeout — retries exhaust before deadline.
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), err_response()]));
        let config = CommandHostHealthcheck {
            command: "false".to_string(),
            timeout: 60, // plenty of wall time
            retries: 2,
            interval: 0,
            start_period: 0,
            service: None,
        };
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("attempts"),
            "retries-exhausted path must say 'attempts', not 'timeout'; got: {}",
            result.message
        );
        assert!(
            !result.message.to_lowercase().contains("timeout"),
            "retries-exhausted path must NOT say 'timeout'; got: {}",
            result.message
        );
    }

    /// Regression for Finding 4.27 (timeout branch): when the deadline fires
    /// before retries are exhausted, the message must say "timeout".
    ///
    /// Uses paused tokio time: a `HangingRunner` sleeps for 1 simulated hour so
    /// each probe blocks; advancing the clock by 10 seconds fires the 5-second
    /// per-probe timeout and the check returns Unhealthy with a "timed out"
    /// message, not a "retries exhausted" message.
    #[tokio::test(start_paused = true)]
    async fn test_genuine_timeout_message_says_timeout() {
        struct HangingRunner;

        #[async_trait::async_trait]
        impl SshRunner for HangingRunner {
            async fn run_remote(
                &self,
                _host: &str,
                _user: &str,
                _command: &RemoteCmd,
            ) -> std::result::Result<SshOutput, SshError> {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(SshOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                })
            }
        }

        let hc_runner = Arc::new(CommandHostHealthcheckRunner::new(
            CommandHostHealthcheck {
                command: "check.sh".to_string(),
                timeout: 5,
                retries: 10,
                interval: 0,
                start_period: 0,
                service: None,
            },
            Arc::new(HangingRunner) as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
        ));

        let task = tokio::spawn(async move { hc_runner.check().await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;

        let result = task
            .await
            .expect("task panicked")
            .expect("check() must return Ok even on timeout");
        assert!(
            !result.healthy,
            "timed-out probe must be reported as Unhealthy"
        );
        assert!(
            result.message.to_lowercase().contains("timeout")
                || result.message.to_lowercase().contains("timed out"),
            "genuine timeout must mention 'timeout' in message; got: {}",
            result.message
        );
    }

    /// Regression for Finding 2.19: a per-probe run_remote that hangs past the
    /// overall deadline must be aborted by tokio::time::timeout instead of
    /// blocking forever.
    ///
    /// Uses paused tokio time so the test finishes instantly.
    #[tokio::test(start_paused = true)]
    async fn test_per_probe_timeout_fires_on_hung_run_remote() {
        struct HangingRunner;

        #[async_trait::async_trait]
        impl SshRunner for HangingRunner {
            async fn run_remote(
                &self,
                _host: &str,
                _user: &str,
                _command: &RemoteCmd,
            ) -> std::result::Result<SshOutput, SshError> {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(SshOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                })
            }
        }

        let hc_runner = Arc::new(CommandHostHealthcheckRunner::new(
            CommandHostHealthcheck {
                command: "true".to_string(),
                timeout: 5,
                retries: 3,
                interval: 0,
                start_period: 0,
                service: None,
            },
            Arc::new(HangingRunner) as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
        ));

        let task = tokio::spawn(async move { hc_runner.check().await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;

        let result = task
            .await
            .expect("task panicked")
            .expect("check() must return Ok even on timeout");
        assert!(!result.healthy, "hung probe must be reported as Unhealthy");
        assert!(
            result.message.to_lowercase().contains("timeout")
                || result.message.to_lowercase().contains("timed out"),
            "message must mention timeout, got: {}",
            result.message
        );
    }
}
