//! Command-container healthcheck runner (async).
//!
//! Runs a command inside a running compose service container via
//! `docker compose exec -T <service> sh -c <cmd>`.
//!
//! Retry policy: command exit failures (non-zero exit code) are retried up to
//! the configured `retries` budget. SSH transport errors
//! (`SshError::Connection`, exit 255) indicate the remote host is unreachable
//! and are surfaced immediately without consuming the retry budget.

use hlctrl_core::frag;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::SshRunner;

use crate::config::CommandContainerHealthcheck;
use crate::error::DeployError;
use crate::output;

use super::{
    Healthcheck, HealthcheckResult, MAX_PROBE_BYTES, build_probe_evidence, probe_evidence,
    probe_stderr, timeout_message, truncate_bytes,
};

pub struct CommandContainerHealthcheckRunner {
    config: CommandContainerHealthcheck,
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    compose_dir: String,
}

impl CommandContainerHealthcheckRunner {
    pub fn new(
        config: CommandContainerHealthcheck,
        runner: Arc<dyn SshRunner>,
        host: String,
        user: String,
        compose_dir: String,
    ) -> Self {
        Self {
            config,
            runner,
            host,
            user,
            compose_dir,
        }
    }
}

#[async_trait]
impl Healthcheck for CommandContainerHealthcheckRunner {
    async fn check(&self) -> Result<HealthcheckResult, DeployError> {
        // service is guaranteed to be Some by validation.
        let service = self.config.service.as_deref().unwrap_or_default();

        output::log_step(&format!(
            "Running healthcheck in container service '{service}' on {}...",
            self.host
        ));
        let start = Instant::now();

        // retries=0 would silently skip all attempts. Clamp to at least 1.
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

        // Build the remote command: cd to compose dir, then docker compose exec.
        // shell_quote returns Err on null bytes; propagate as DeployError.
        let remote_cmd = RemoteCmd::new("docker")
            .map_err(DeployError::from)?
            .push_literal(frag!("compose exec -T"))
            .arg(service)
            .map_err(DeployError::from)?
            .push_literal(frag!("sh -c"))
            .arg(&self.config.command)
            .map_err(DeployError::from)?
            .in_dir(&self.compose_dir)
            .map_err(DeployError::from)?;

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
                        "Container command healthcheck exceeded timeout of {}s",
                        self.config.timeout
                    ),
                    &last_error,
                );
                let evidence = build_probe_evidence(
                    &remote_cmd.to_command_string(),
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

            // Wrap the probe in a per-probe timeout so a hung `docker compose exec`
            // (one that never returns) cannot stall the deploy past the overall
            // deadline.  `remaining` is the time left until the deadline; if it
            // is already zero the saturating subtraction yields Duration::ZERO
            // and tokio::time::timeout returns Elapsed immediately.
            let remaining = deadline.saturating_duration_since(Instant::now());
            let probe_result = tokio::time::timeout(
                remaining,
                self.runner.run_remote(&self.host, &self.user, &remote_cmd),
            )
            .await;

            match probe_result {
                // The per-probe timeout fired before run_remote returned — treat
                // this probe as Unhealthy and exit the loop immediately.
                Err(_elapsed) => {
                    let duration = start.elapsed().as_secs_f64();
                    let message = timeout_message(
                        &format!(
                            "Container command healthcheck probe timed out (overall timeout {}s)",
                            self.config.timeout
                        ),
                        &last_error,
                    );
                    let evidence = build_probe_evidence(
                        &remote_cmd.to_command_string(),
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
                            message: "Container command healthcheck passed".to_string(),
                            duration_seconds: duration,
                            evidence: None,
                        });
                    }
                    // Transport failure — do not retry; surface immediately.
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
                    "Container command healthcheck exceeded timeout of {}s",
                    self.config.timeout
                ),
                &last_error,
            );
            let evidence = build_probe_evidence(
                &remote_cmd.to_command_string(),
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
            &remote_cmd.to_command_string(),
            last_probe_out.as_deref(),
            last_probe_err.as_deref(),
            last_probe_code,
            None,
        );
        Ok(HealthcheckResult {
            healthy: false,
            message: format!("Container command failed after {retries} attempts: {last_error}"),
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

    fn make_config(command: &str, service: &str) -> CommandContainerHealthcheck {
        CommandContainerHealthcheck {
            command: command.to_string(),
            timeout: 30,
            retries: 1,
            interval: 0,
            start_period: 0,
            service: Some(service.to_string()),
        }
    }

    fn make_runner(
        mock: Arc<MockSshRunner>,
        config: CommandContainerHealthcheck,
    ) -> CommandContainerHealthcheckRunner {
        CommandContainerHealthcheckRunner::new(
            config,
            mock as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
            "/srv/myapp".to_string(),
        )
    }

    #[tokio::test]
    async fn test_healthy_on_exit_zero() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response()]));
        let config = make_config("true", "app");
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[tokio::test]
    async fn test_unhealthy_after_retries() {
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), err_response()]));
        let config = CommandContainerHealthcheck {
            command: "false".to_string(),
            timeout: 30,
            retries: 2,
            interval: 0,
            start_period: 0,
            service: Some("app".to_string()),
        };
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
    async fn test_command_includes_compose_exec() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response()]));
        let config = make_config("wget -q http://localhost/health", "app");
        let runner = make_runner(Arc::clone(&mock), config);
        runner.check().await.unwrap();
        let recorded = mock.recorded_calls();
        let (_h, _u, cmd) = &recorded[0];
        assert!(
            cmd.contains("docker compose exec"),
            "expected 'docker compose exec' in command: {cmd}"
        );
        assert!(cmd.contains("-T"), "expected '-T' flag in command: {cmd}");
        assert!(
            cmd.contains("app"),
            "expected service 'app' in command: {cmd}"
        );
    }

    #[tokio::test]
    async fn test_ssh_connection_error_propagates_immediately() {
        let conn_err = Err(SshError::Connection {
            node: "testhost".to_string(),
            message: "Connection refused".to_string(),
        });
        let mock = Arc::new(MockSshRunner::new(vec![conn_err, ok_response()]));
        let config = CommandContainerHealthcheck {
            command: "true".to_string(),
            timeout: 30,
            retries: 5,
            interval: 0,
            start_period: 0,
            service: Some("app".to_string()),
        };
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await;
        assert!(result.is_err(), "expected Err from SSH connection failure");
        // Only 1 SSH call — the connection error must not trigger retries.
        assert_eq!(
            mock.recorded_calls().len(),
            1,
            "SSH connection error must not be retried"
        );
    }

    #[tokio::test]
    async fn test_no_evidence_on_success() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response()]));
        let config = make_config("true", "app");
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
        let config = make_config("sh -c 'exit 7'", "app");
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
    async fn test_evidence_command_contains_docker_compose_exec_on_failure() {
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), err_response()]));
        let config = CommandContainerHealthcheck {
            command: "curl -f http://localhost/health".to_string(),
            timeout: 30,
            retries: 2,
            interval: 0,
            start_period: 0,
            service: Some("app".to_string()),
        };
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        let evidence = result
            .evidence
            .expect("evidence must be present on failure");
        let cmd = evidence.command.expect("evidence.command must be present");
        assert!(
            cmd.contains("docker compose exec"),
            "evidence.command must contain 'docker compose exec', got: {cmd}"
        );
        assert!(
            cmd.contains("app"),
            "evidence.command must contain the service name 'app', got: {cmd}"
        );
    }

    #[tokio::test]
    async fn test_retries_exhausted_includes_stderr_in_message() {
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), err_response()]));
        let config = CommandContainerHealthcheck {
            command: "false".to_string(),
            timeout: 30,
            retries: 2,
            interval: 0,
            start_period: 0,
            service: Some("app".to_string()),
        };
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("command failed"),
            "expected stderr in message, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_timeout_exceeded_message() {
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let config = CommandContainerHealthcheck {
            command: "false".to_string(),
            timeout: 0,
            retries: 5,
            interval: 0,
            start_period: 0,
            service: Some("app".to_string()),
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

    /// Regression for Finding 2.19: a per-probe run_remote that hangs past the
    /// overall deadline must be aborted by tokio::time::timeout instead of
    /// blocking forever.
    ///
    /// Uses tokio's paused-time mode so the test finishes instantly.  A
    /// `HangingRunner` sleeps for 1 hour; advancing the clock by 10 seconds
    /// fires the 5-second per-probe timeout and the check returns Unhealthy.
    #[tokio::test(start_paused = true)]
    async fn test_per_probe_timeout_fires_on_hung_run_remote() {
        // A runner whose run_remote sleeps for 1 simulated hour.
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

        let hc_runner = Arc::new(CommandContainerHealthcheckRunner::new(
            CommandContainerHealthcheck {
                command: "true".to_string(),
                timeout: 5, // 5-second overall timeout
                retries: 3,
                interval: 0,
                start_period: 0,
                service: Some("app".to_string()),
            },
            Arc::new(HangingRunner) as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
            "/srv/myapp".to_string(),
        ));

        // Spawn the check as a separate task so this task can advance the clock.
        let task = tokio::spawn(async move { hc_runner.check().await });

        // Yield once so the spawned task can start and park on the first sleep.
        tokio::task::yield_now().await;

        // Advance past the 5-second overall timeout — the per-probe
        // tokio::time::timeout wrapping run_remote will fire.
        tokio::time::advance(Duration::from_secs(10)).await;

        // Yield so the runtime can drive the now-awoken timeout to completion.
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

    /// start_period=60, timeout=1: the deadline is computed before the
    /// start_period sleep (canonical model), so the sleep is capped to the
    /// remaining budget (~1s) and the total wall time never exceeds `timeout` +
    /// a small scheduling epsilon — it does NOT take start_period seconds.
    #[tokio::test]
    async fn test_start_period_capped_at_timeout() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response()]));
        let config = CommandContainerHealthcheck {
            command: "true".to_string(),
            timeout: 1,
            retries: 1,
            interval: 0,
            start_period: 60,
            service: Some("app".to_string()),
        };
        let runner = make_runner(Arc::clone(&mock), config);
        let wall_start = std::time::Instant::now();
        let _result = runner.check().await.unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        // Total elapsed must be within timeout (1s) + epsilon, not timeout + start_period.
        assert!(
            elapsed < 3.0,
            "start_period=60 must be capped by timeout=1, took {elapsed:.2}s"
        );
    }

    /// Regression (Finding 4.27): when all retries fail but the deadline has
    /// NOT been reached, the message must say "attempts" (retries exhausted),
    /// not "timeout".  The deadline is fixed before the probe loop, so fast
    /// probe failures leave wall time remaining → retries-exhausted branch.
    #[tokio::test]
    async fn test_retries_exhausted_message_not_timeout() {
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), err_response()]));
        let config = CommandContainerHealthcheck {
            command: "false".to_string(),
            timeout: 60, // generous — probes exhaust long before the deadline
            retries: 2,
            interval: 0,
            start_period: 0,
            service: Some("app".to_string()),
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

    /// Regression (Finding 4.27, timeout branch): when the deadline fires
    /// before retries are exhausted, the message must say "timeout".
    ///
    /// Uses paused tokio time: a `HangingRunner` sleeps for 1 simulated hour
    /// so each probe blocks; advancing the clock by 10 seconds fires the
    /// 5-second per-probe timeout and the check returns Unhealthy with a
    /// "timed out" message, not a "retries exhausted" message.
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

        let hc_runner = Arc::new(CommandContainerHealthcheckRunner::new(
            CommandContainerHealthcheck {
                command: "check.sh".to_string(),
                timeout: 5,
                retries: 10,
                interval: 0,
                start_period: 0,
                service: Some("app".to_string()),
            },
            Arc::new(HangingRunner) as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
            "/srv/myapp".to_string(),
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
}
