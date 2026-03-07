use std::time::Instant;

use crate::config::CommandSshHealthcheck;
use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

use super::{Healthcheck, HealthcheckResult};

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
}
