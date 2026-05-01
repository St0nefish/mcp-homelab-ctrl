use std::time::Instant;

use crate::config::CommandSshHealthcheck;
use crate::error::{DeployerError, SshError};
use crate::output;
use crate::ssh::SshClient;

use super::{Healthcheck, HealthcheckResult};

/// Retry policy: command exit failures (non-zero exit code) are retried up to the
/// configured `retries` budget. SSH transport errors (`SshError::Connection`) indicate
/// the remote host is unreachable and are surfaced immediately without consuming the
/// retry budget — the operator should see "SSH connection lost", not "healthcheck failed".
pub struct CommandSshHealthcheckRunner<'a> {
    config: CommandSshHealthcheck,
    ssh: &'a SshClient,
}

impl<'a> CommandSshHealthcheckRunner<'a> {
    pub fn new(config: CommandSshHealthcheck, ssh: &'a SshClient) -> Self {
        Self { config, ssh }
    }
}

impl Healthcheck for CommandSshHealthcheckRunner<'_> {
    fn check(&self) -> Result<HealthcheckResult, DeployerError> {
        output::log_step(&format!("Running healthcheck on {}...", self.ssh.target()));
        let start = Instant::now();

        if self.config.start_period > 0 {
            output::log_info(&format!(
                "Waiting {}s before first check...",
                self.config.start_period
            ));
            std::thread::sleep(std::time::Duration::from_secs(self.config.start_period));
        }

        let mut last_error = String::new();
        for attempt in 0..self.config.retries {
            match self.ssh.run_remote(&self.config.command, true, true) {
                Ok(_) => {
                    let duration = start.elapsed().as_secs_f64();
                    output::log_info(&format!("Healthcheck passed in {duration:.1}s"));
                    return Ok(HealthcheckResult {
                        healthy: true,
                        message: "SSH command healthcheck passed".to_string(),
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
                    last_error = e.to_string();
                    if attempt < self.config.retries - 1 {
                        output::log_info(&format!(
                            "Healthcheck attempt {}/{} failed, retrying in {}s...",
                            attempt + 1,
                            self.config.retries,
                            self.config.interval
                        ));
                        std::thread::sleep(std::time::Duration::from_secs(self.config.interval));
                    }
                }
            }
        }

        let duration = start.elapsed().as_secs_f64();
        Ok(HealthcheckResult {
            healthy: false,
            message: format!(
                "SSH command failed after {} attempts: {last_error}",
                self.config.retries
            ),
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
    ) -> CommandSshHealthcheck {
        CommandSshHealthcheck {
            command: command.to_string(),
            timeout: 30,
            retries,
            interval,
            start_period,
        }
    }

    #[test]
    fn test_healthy_on_exit_zero() {
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("true", 1, 0, 0);
        let runner = CommandSshHealthcheckRunner::new(config, &ssh);
        let result = runner.check().unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[test]
    fn test_unhealthy_after_retries() {
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), err_response()]);
        let config = make_config("false", 2, 0, 0);
        let runner = CommandSshHealthcheckRunner::new(config, &ssh);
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
        let runner = CommandSshHealthcheckRunner::new(config, &ssh);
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
        let runner = CommandSshHealthcheckRunner::new(config, &ssh);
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
        let runner = CommandSshHealthcheckRunner::new(config, &ssh);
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
        let runner = CommandSshHealthcheckRunner::new(config, &ssh);
        let result = runner.check();
        // Must be Ok (unhealthy), not Err.
        assert!(
            result.is_ok(),
            "command failure must return Ok(unhealthy), not Err"
        );
        let hc = result.unwrap();
        assert!(!hc.healthy);
    }
}
