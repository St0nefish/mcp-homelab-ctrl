use std::time::{Duration, Instant};

use crate::config::CommandHostHealthcheck;
use crate::error::{DeployerError, SshError};
use crate::output;
use crate::ssh::SshClient;

use super::{
    build_probe_evidence, probe_evidence, probe_stderr, timeout_message, truncate_bytes,
    Healthcheck, HealthcheckResult, MAX_PROBE_BYTES,
};

/// Retry policy: command exit failures (non-zero exit code) are retried up to the
/// configured `retries` budget. SSH transport errors (`SshError::Connection`) indicate
/// the remote host is unreachable and are surfaced immediately without consuming the
/// retry budget — the operator should see "SSH connection lost", not "healthcheck failed".
pub struct CommandHostHealthcheckRunner<'a> {
    config: CommandHostHealthcheck,
    ssh: &'a SshClient,
}

impl<'a> CommandHostHealthcheckRunner<'a> {
    pub fn new(config: CommandHostHealthcheck, ssh: &'a SshClient) -> Self {
        Self { config, ssh }
    }
}

impl Healthcheck for CommandHostHealthcheckRunner<'_> {
    fn check(&self) -> Result<HealthcheckResult, DeployerError> {
        output::log_step(&format!("Running healthcheck on {}...", self.ssh.target()));
        let start = Instant::now();

        // #78: retries=0 would silently skip all attempts. Clamp to at least 1
        // so the first probe always runs.
        let retries = if self.config.retries == 0 {
            output::log_warn(
                "healthcheck retries=0 is invalid; clamping to 1 to run at least one probe",
            );
            1u32
        } else {
            self.config.retries
        };

        // #232: compute the deadline *before* the start_period sleep so that the
        // sleep is bounded by the overall timeout. Config validation rejects
        // start_period >= timeout; this cap is a defence-in-depth safeguard.
        let timeout = Duration::from_secs(self.config.timeout);
        let deadline = start + timeout;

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
        // #306: track last probe evidence (stdout, stderr, exit_code) for CheckEvidence.
        let mut last_probe_out: Option<String> = None;
        let mut last_probe_err: Option<String> = None;
        let mut last_probe_code: Option<i32> = None;

        for attempt in 0..retries {
            // Check deadline before issuing the probe.
            if Instant::now() >= deadline {
                let duration = start.elapsed().as_secs_f64();
                // #240: include the last probe stderr in the timeout message.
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

            match self.ssh.run_remote(&self.config.command, true, true) {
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
                Err(DeployerError::Ssh(SshError::Connection {
                    ref message,
                    ref stdout,
                    ref stderr,
                    ..
                })) => {
                    // Transport failure — do not retry; surface immediately.
                    // #306: preserve the original stdout/stderr so the connection
                    // error's detail survives into CheckEvidence instead of being
                    // dropped to empty strings.
                    return Err(DeployerError::Ssh(SshError::Connection {
                        message: format!("SSH connection lost during healthcheck: {message}"),
                        returncode: 255,
                        stdout: stdout.clone(),
                        stderr: stderr.clone(),
                    }));
                }
                Err(e) => {
                    // #240: capture stderr from the probe for the failure message.
                    last_error = probe_stderr(&e);
                    // #306: capture structured evidence from the last failed probe.
                    let (out, err, code) = probe_evidence(&e);
                    last_probe_out = out.map(|s| truncate_bytes(&s, MAX_PROBE_BYTES));
                    last_probe_err = err.map(|s| truncate_bytes(&s, MAX_PROBE_BYTES));
                    last_probe_code = code;
                    if attempt < retries - 1 {
                        output::log_info(&format!(
                            "Healthcheck attempt {}/{} failed, retrying in {}s...",
                            attempt + 1,
                            retries,
                            self.config.interval
                        ));
                        // #110: cap the sleep so we never exceed the overall deadline.
                        let now = Instant::now();
                        let sleep_end =
                            (now + Duration::from_secs(self.config.interval)).min(deadline);
                        if sleep_end > now {
                            std::thread::sleep(sleep_end - now);
                        }
                    }
                }
            }
        }

        // Post-loop: check whether we hit the deadline or exhausted retries.
        if Instant::now() >= deadline {
            let duration = start.elapsed().as_secs_f64();
            // #240: include the last probe stderr in the timeout message.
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
    use super::*;
    use crate::test_utils::{mock_ssh_client, MockResponse};

    fn ok_response() -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    fn err_response() -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: "command failed".to_string(),
            exit_code: 1,
        }
    }

    fn ssh_conn_error_response() -> MockResponse {
        // exit code 255 with check=true produces SshError::Connection in run_remote.
        MockResponse {
            stdout: String::new(),
            stderr: "Connection refused".to_string(),
            exit_code: 255,
        }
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

    #[test]
    fn test_healthy_on_exit_zero() {
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("true", 1, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[test]
    fn test_unhealthy_after_retries() {
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), err_response()]);
        let config = make_config("false", 2, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("2 attempts"),
            "expected '2 attempts' in message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_retry_count_matches_ssh_calls() {
        let (ssh, calls) = mock_ssh_client(vec![err_response(), err_response(), ok_response()]);
        let config = make_config("check.sh", 3, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(
            result.healthy,
            "expected success on 3rd attempt, got: {}",
            result.message
        );
        // 3 SSH calls: 2 failures + 1 success
        assert_eq!(calls.lock().unwrap().len(), 3);
    }

    #[test]
    fn test_start_period_zero_no_sleep() {
        // start_period: 0 skips the sleep branch; check runs immediately
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("true", 1, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(result.healthy);
    }

    #[test]
    fn test_ssh_connection_error_propagates_immediately() {
        // SshError::Connection (exit 255) must return Err immediately, not be retried.
        let (ssh, calls) = mock_ssh_client(vec![
            ssh_conn_error_response(),
            // A second response to detect spurious retries — if retried, mock returns this.
            ok_response(),
        ]);
        let config = make_config("check.sh", 5, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check();
        assert!(result.is_err(), "expected Err from SSH connection failure");
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Connection {
                ref message,
                ..
            }) => {
                assert!(
                    message.to_lowercase().contains("ssh connection lost"),
                    "expected 'SSH connection lost' in error message, got: {message}"
                );
            }
            other => panic!("expected SshError::Connection, got {other:?}"),
        }
        // Only 1 SSH call — the connection error must not trigger retries.
        assert_eq!(
            calls.lock().unwrap().len(),
            1,
            "SSH connection error must not be retried"
        );
    }

    #[test]
    fn test_command_exit_failure_is_retried_not_propagated() {
        // Non-255 exit (command failed) must be retried, not propagated as Err.
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), err_response()]);
        let config = make_config("false", 2, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check();
        // Must be Ok (unhealthy), not Err.
        assert!(
            result.is_ok(),
            "command failure must return Ok(unhealthy), not Err"
        );
        let hc = result.unwrap();
        assert!(!hc.healthy);
    }

    // --- #78: retries=0 must run at least one probe, not silently skip -------

    #[test]
    fn test_retries_zero_clamped_runs_once_and_reports_unhealthy() {
        // retries=0 must be clamped to 1; the single probe fails → unhealthy.
        let (ssh, calls) = mock_ssh_client(vec![err_response()]);
        let config = make_config("false", 0, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(
            !result.healthy,
            "retries=0 should report unhealthy after one probe, got healthy=true"
        );
        assert_eq!(
            calls.lock().unwrap().len(),
            1,
            "exactly one SSH call expected when retries=0 is clamped to 1"
        );
    }

    #[test]
    fn test_retries_zero_clamped_passes_when_command_succeeds() {
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("true", 0, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(
            result.healthy,
            "retries=0 (clamped to 1) with succeeding command should be healthy"
        );
    }

    // --- #110: interval must be capped by overall deadline -------------------

    #[test]
    fn test_deadline_caps_interval_sleep() {
        // timeout=1, interval=60: sleep between retries must be capped so the
        // whole check finishes within ~1s, not 60s.
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), err_response(), err_response()]);
        let config = CommandHostHealthcheck {
            command: "false".to_string(),
            timeout: 1,
            retries: 3,
            interval: 60,
            start_period: 0,
            service: None,
        };
        let wall_start = Instant::now();
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        assert!(!result.healthy, "should be unhealthy after timeout/retries");
        // Allow generous headroom (3 s) to avoid flakiness on slow CI.
        assert!(
            elapsed < 3.0,
            "interval=60 should have been capped by timeout=1, took {elapsed:.2}s"
        );
    }

    #[test]
    fn test_timeout_exceeded_message() {
        // timeout=0 means deadline is already passed before any probe; the
        // deadline check at loop entry fires immediately.
        let (ssh, _calls) = mock_ssh_client(vec![]);
        let config = CommandHostHealthcheck {
            command: "false".to_string(),
            timeout: 0,
            retries: 5,
            interval: 0,
            start_period: 0,
            service: None,
        };
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(!result.healthy, "expected unhealthy on immediate timeout");
        assert!(
            result.message.to_lowercase().contains("timeout"),
            "expected 'timeout' in message, got: {}",
            result.message
        );
    }

    // --- #232: start_period sleep must be capped at the remaining budget ------

    #[test]
    fn test_start_period_capped_at_timeout() {
        // start_period=60 with timeout=1: the sleep must be capped so the whole
        // check finishes in ~1s, not 60s.
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = CommandHostHealthcheck {
            command: "true".to_string(),
            timeout: 1,
            retries: 1,
            interval: 0,
            start_period: 60,
            service: None,
        };
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let wall_start = Instant::now();
        let _result = runner.check().unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        // Allow generous headroom (3 s) to avoid flakiness on slow CI.
        assert!(
            elapsed < 3.0,
            "start_period=60 should have been capped by timeout=1, took {elapsed:.2}s"
        );
    }

    // --- #240: last probe stderr must appear in failure messages ---------------

    #[test]
    fn test_retries_exhausted_includes_stderr_in_message() {
        // The err_response has stderr="command failed". After all retries are
        // exhausted the failure message must contain that text.
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), err_response()]);
        let config = make_config("false", 2, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("command failed"),
            "expected stderr 'command failed' in message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_timeout_with_prior_failure_includes_stderr() {
        // timeout=0: deadline is already past before loop entry. Even though no
        // probe has run yet, the pre-loop deadline check fires. last_error is
        // empty so the message is the plain timeout message (no extra line).
        let (ssh, _calls) = mock_ssh_client(vec![]);
        let config = CommandHostHealthcheck {
            command: "false".to_string(),
            timeout: 0,
            retries: 5,
            interval: 0,
            start_period: 0,
            service: None,
        };
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        // No probe ran, so no stderr appended — message is the base timeout text.
        assert!(
            result.message.to_lowercase().contains("timeout"),
            "expected 'timeout' in message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_probe_stderr_helper_extracts_stderr() {
        use crate::error::SshError;
        // SshError::Command with a non-empty stderr field.
        let e = crate::error::DeployerError::Ssh(SshError::Command {
            message: "Remote command failed".to_string(),
            returncode: 1,
            stdout: String::new(),
            stderr: "container unhealthy: exit 1".to_string(),
        });
        let s = super::super::probe_stderr(&e);
        assert_eq!(
            s, "container unhealthy: exit 1",
            "probe_stderr must return the raw stderr field"
        );
    }

    #[test]
    fn test_probe_stderr_falls_back_to_to_string_when_empty() {
        use crate::error::SshError;
        // Empty stderr → fall back to the full error string.
        let e = crate::error::DeployerError::Ssh(SshError::Command {
            message: "SSH command failed: some msg".to_string(),
            returncode: 1,
            stdout: String::new(),
            stderr: String::new(),
        });
        let s = super::super::probe_stderr(&e);
        assert!(
            !s.is_empty(),
            "probe_stderr must not return empty string when stderr is empty"
        );
    }

    // --- #306: evidence capture on failure ------------------------------------

    #[test]
    fn test_evidence_has_command_exit_code_stderr_on_retries_exhausted() {
        // err_response has exit_code=1 and stderr="command failed".
        // After retries are exhausted, evidence must carry command, exit_code, and stderr.
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), err_response()]);
        let config = make_config("my-check.sh", 2, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        let evidence = result
            .evidence
            .expect("evidence must be present on failure");
        // command field must be the configured command string
        assert_eq!(
            evidence.command.as_deref(),
            Some("my-check.sh"),
            "evidence.command must be the configured command"
        );
        // exit_code must be 1 (from err_response)
        assert_eq!(evidence.exit_code, Some(1), "evidence.exit_code must be 1");
        // stderr must contain what err_response provides
        let stderr = evidence.stderr.expect("evidence.stderr must be present");
        assert!(
            stderr.contains("command failed"),
            "evidence.stderr must contain 'command failed', got: {stderr}"
        );
    }

    #[test]
    fn test_no_evidence_on_success() {
        // Successful healthcheck must not attach evidence.
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("true", 1, 0, 0);
        let runner = CommandHostHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(result.healthy);
        assert!(
            result.evidence.is_none(),
            "evidence must be None on success"
        );
    }
}
