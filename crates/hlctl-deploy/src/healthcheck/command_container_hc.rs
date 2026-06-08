//! Command-container healthcheck runner (async).
//!
//! Runs a command inside a running compose service container via
//! `docker compose exec -T <service> sh -c <cmd>`.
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
        let quoted_dir = shlex::try_quote(&self.compose_dir)
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| self.compose_dir.clone());
        let quoted_service = shlex::try_quote(service)
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| service.to_string());
        let quoted_command = shlex::try_quote(&self.config.command)
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| self.config.command.clone());
        let remote_cmd = format!(
            "cd {quoted_dir} && docker compose exec -T {quoted_service} sh -c {quoted_command}"
        );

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
                    &remote_cmd,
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
                .run_remote(&self.host, &self.user, &remote_cmd)
                .await
            {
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
                    "Container command healthcheck exceeded timeout of {}s",
                    self.config.timeout
                ),
                &last_error,
            );
            let evidence = build_probe_evidence(
                &remote_cmd,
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
            &remote_cmd,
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
}
