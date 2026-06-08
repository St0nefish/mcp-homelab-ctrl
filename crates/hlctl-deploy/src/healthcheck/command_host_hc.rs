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

use hlctl_core::ssh::SshRunner;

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
        // sleep is bounded by the overall timeout.
        let timeout = Duration::from_secs(self.config.timeout);
        let deadline = start + timeout;

        if self.config.start_period > 0 {
            output::log_info(&format!(
                "Waiting {}s before first check...",
                self.config.start_period
            ));
            let start_period_dur = Duration::from_secs(self.config.start_period);
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(start_period_dur.min(remaining)).await;
        }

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

            match self
                .runner
                .run_remote(&self.host, &self.user, &self.config.command)
                .await
            {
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
                Err(hlctl_core::error::SshError::Connection { node, message }) => {
                    return Err(DeployError::Ssh(format!(
                        "SSH connection lost during healthcheck: {message} (node: {node})"
                    )));
                }
                Err(e) => {
                    // Extract the returncode from the structured SshError *before*
                    // converting to string so the exit code is not lost.
                    let probe_code = match &e {
                        hlctl_core::error::SshError::Command { returncode, .. } => {
                            Some(*returncode)
                        }
                        _ => None,
                    };
                    last_error = probe_stderr(&DeployError::Ssh(e.to_string()));
                    let de = DeployError::Ssh(e.to_string());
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

    use hlctl_core::error::SshError;
    use hlctl_core::ssh::{MockSshRunner, SshOutput};

    use super::*;

    fn ok_response() -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        })
    }

    fn err_response() -> std::result::Result<SshOutput, SshError> {
        Err(SshError::Command {
            message: "Remote command failed (exit 1): command failed".to_string(),
            returncode: 1,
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
            DeployError::Ssh(msg) => {
                assert!(
                    msg.to_lowercase().contains("ssh connection lost"),
                    "expected 'SSH connection lost' in error message, got: {msg}"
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
        // start_period=60 with timeout=1: sleep capped so check finishes in ~1s.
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

    /// Regression: a probe whose SSH runner returns `SshError::Command { returncode: 7, .. }`
    /// must produce evidence with `exit_code == Some(7)` and `healthy == false`.
    /// Prior to the fix the exit code was lost when `SshError` was converted to a plain
    /// `DeployError::Ssh(String)`, leaving `exit_code: None` in the report evidence.
    #[tokio::test]
    async fn test_probe_exit_code_preserved_in_evidence() {
        let mock = Arc::new(MockSshRunner::new(vec![Err(SshError::Command {
            message: "command exited 7".to_string(),
            returncode: 7,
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
}
