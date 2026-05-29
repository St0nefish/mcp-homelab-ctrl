use std::time::{Duration, Instant};

use crate::config::CommandContainerHealthcheck;
use crate::error::{DeployerError, SshError};
use crate::output;
use crate::ssh::SshClient;

use super::{probe_stderr, timeout_message, Healthcheck, HealthcheckResult};

/// Run a command inside a running compose service container via `docker compose exec`.
///
/// Retry policy: command exit failures (non-zero exit code) are retried up to the
/// configured `retries` budget. SSH transport errors (`SshError::Connection`) indicate
/// the remote host is unreachable and are surfaced immediately without consuming the
/// retry budget.
pub struct CommandContainerHealthcheckRunner<'a> {
    config: CommandContainerHealthcheck,
    ssh: &'a SshClient,
    compose_dir: String,
}

impl<'a> CommandContainerHealthcheckRunner<'a> {
    pub fn new(
        config: CommandContainerHealthcheck,
        ssh: &'a SshClient,
        compose_dir: String,
    ) -> Self {
        Self {
            config,
            ssh,
            compose_dir,
        }
    }
}

impl Healthcheck for CommandContainerHealthcheckRunner<'_> {
    fn check(&self) -> Result<HealthcheckResult, DeployerError> {
        // service is guaranteed to be Some by validation.
        let service = self.config.service.as_deref().unwrap_or_default();

        output::log_step(&format!(
            "Running healthcheck in container service '{service}' on {}...",
            self.ssh.target()
        ));
        let start = Instant::now();

        // #78: retries=0 would silently skip all attempts. Clamp to at least 1.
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

        // Build the remote command: cd to compose dir, then docker compose exec -T <service> sh -c '<cmd>'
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
        for attempt in 0..retries {
            // Check deadline before issuing the probe.
            if Instant::now() >= deadline {
                let duration = start.elapsed().as_secs_f64();
                // #240: include the last probe stderr in the timeout message.
                let message = timeout_message(
                    &format!(
                        "Container command healthcheck exceeded timeout of {}s",
                        self.config.timeout
                    ),
                    &last_error,
                );
                return Ok(HealthcheckResult {
                    healthy: false,
                    message,
                    duration_seconds: duration,
                });
            }

            match self.ssh.run_remote(&remote_cmd, true, true) {
                Ok(_) => {
                    let duration = start.elapsed().as_secs_f64();
                    output::log_info(&format!("Healthcheck passed in {duration:.1}s"));
                    return Ok(HealthcheckResult {
                        healthy: true,
                        message: "Container command healthcheck passed".to_string(),
                        duration_seconds: duration,
                    });
                }
                Err(DeployerError::Ssh(SshError::Connection { ref message, .. })) => {
                    // Transport failure — do not retry; surface immediately.
                    return Err(DeployerError::Ssh(SshError::Connection {
                        message: format!("SSH connection lost during healthcheck: {message}"),
                        returncode: 255,
                        stderr: String::new(),
                    }));
                }
                Err(e) => {
                    // #240: capture stderr from the probe for the failure message.
                    last_error = probe_stderr(&e);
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
                    "Container command healthcheck exceeded timeout of {}s",
                    self.config.timeout
                ),
                &last_error,
            );
            return Ok(HealthcheckResult {
                healthy: false,
                message,
                duration_seconds: duration,
            });
        }

        let duration = start.elapsed().as_secs_f64();
        Ok(HealthcheckResult {
            healthy: false,
            message: format!("Container command failed after {retries} attempts: {last_error}"),
            duration_seconds: duration,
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

    #[test]
    fn test_healthy_on_exit_zero() {
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("true", "app");
        let runner = CommandContainerHealthcheckRunner::new(config, &ssh, "/srv/myapp".to_string());
        let result = runner.check().unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[test]
    fn test_unhealthy_after_retries() {
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), err_response()]);
        let config = CommandContainerHealthcheck {
            command: "false".to_string(),
            timeout: 30,
            retries: 2,
            interval: 0,
            start_period: 0,
            service: Some("app".to_string()),
        };
        let runner = CommandContainerHealthcheckRunner::new(config, &ssh, "/srv/myapp".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("2 attempts"),
            "expected '2 attempts' in message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_command_includes_compose_exec() {
        // Verify the remote command includes `docker compose exec -T <service>`.
        let (ssh, calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("wget -q http://localhost/health", "app");
        let runner = CommandContainerHealthcheckRunner::new(config, &ssh, "/srv/myapp".to_string());
        runner.check().unwrap();
        let recorded = calls.lock().unwrap();
        let cmd = recorded[0].join(" ");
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

    #[test]
    fn test_ssh_connection_error_propagates_immediately() {
        let conn_err = MockResponse {
            stdout: String::new(),
            stderr: "Connection refused".to_string(),
            exit_code: 255,
        };
        let (ssh, calls) = mock_ssh_client(vec![conn_err, ok_response()]);
        let config = CommandContainerHealthcheck {
            command: "true".to_string(),
            timeout: 30,
            retries: 5,
            interval: 0,
            start_period: 0,
            service: Some("app".to_string()),
        };
        let runner = CommandContainerHealthcheckRunner::new(config, &ssh, "/srv/myapp".to_string());
        let result = runner.check();
        assert!(result.is_err(), "expected Err from SSH connection failure");
        // Only 1 SSH call — the connection error must not trigger retries.
        assert_eq!(
            calls.lock().unwrap().len(),
            1,
            "SSH connection error must not be retried"
        );
    }
}
