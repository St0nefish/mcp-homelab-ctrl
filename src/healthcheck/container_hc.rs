use std::time::Instant;

use crate::config::ContainerHealthcheck;
use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

use super::{Healthcheck, HealthcheckResult};

#[allow(dead_code)]
pub struct ContainerHealthcheckRunner<'a> {
    config: ContainerHealthcheck,
    ssh: &'a SshClient,
    compose_dir: String,
}

impl<'a> ContainerHealthcheckRunner<'a> {
    pub fn new(config: ContainerHealthcheck, ssh: &'a SshClient, compose_dir: String) -> Self {
        Self {
            config,
            ssh,
            compose_dir,
        }
    }
}

impl Healthcheck for ContainerHealthcheckRunner<'_> {
    fn check(&self) -> Result<HealthcheckResult, DeployerError> {
        output::log_step(&format!(
            "Running healthcheck in container ({})...",
            self.config.image
        ));
        let start = Instant::now();

        if self.config.start_period > 0 {
            output::log_info(&format!(
                "Waiting {}s before first check...",
                self.config.start_period
            ));
            std::thread::sleep(std::time::Duration::from_secs(self.config.start_period));
        }

        let mut docker_cmd = vec!["docker".to_string(), "run".to_string(), "--rm".to_string()];

        if let Some(ref network) = self.config.network {
            docker_cmd.push("--network".to_string());
            docker_cmd.push(network.clone());
        }

        docker_cmd.push(self.config.image.clone());
        docker_cmd.push("sh".to_string());
        docker_cmd.push("-c".to_string());
        docker_cmd.push(self.config.command.clone());

        let remote_cmd: String = docker_cmd
            .iter()
            .map(|arg| {
                shlex::try_quote(arg)
                    .unwrap_or(std::borrow::Cow::Borrowed(arg))
                    .into_owned()
            })
            .collect::<Vec<_>>()
            .join(" ");

        let mut last_error = String::new();
        for attempt in 0..self.config.retries {
            match self.ssh.run_remote(&remote_cmd, true, true) {
                Ok(_) => {
                    let duration = start.elapsed().as_secs_f64();
                    output::log_info(&format!("Healthcheck passed in {duration:.1}s"));
                    return Ok(HealthcheckResult {
                        healthy: true,
                        message: "Container healthcheck passed".to_string(),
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
                "Container healthcheck failed after {} attempts: {last_error}",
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
            stderr: "healthcheck failed".to_string(),
            exit_code: 1,
        }
    }

    fn make_config(
        image: &str,
        command: &str,
        network: Option<&str>,
        retries: u32,
        interval: u64,
        start_period: u64,
    ) -> ContainerHealthcheck {
        ContainerHealthcheck {
            image: image.to_string(),
            command: command.to_string(),
            network: network.map(|s| s.to_string()),
            timeout: 30,
            retries,
            interval,
            start_period,
        }
    }

    #[test]
    fn test_healthy_on_success() {
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[test]
    fn test_unhealthy_after_retries() {
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), err_response(), err_response()]);
        let config = make_config("alpine", "false", None, 3, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("3 attempts"),
            "expected '3 attempts' in message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_retry_succeeds_on_second_attempt() {
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), ok_response()]);
        let config = make_config("alpine", "check.sh", None, 2, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(
            result.healthy,
            "expected healthy on second attempt, got: {}",
            result.message
        );
    }

    #[test]
    fn test_network_flag_included_in_command() {
        let (ssh, calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("alpine", "true", Some("mynet"), 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        runner.check().unwrap();
        let recorded = calls.lock().unwrap();
        // The SSH command is passed as a single shell string via `ssh … "<command>"`
        // calls[0] contains the ssh argv; the last arg is the remote command string
        let ssh_args = recorded[0].join(" ");
        assert!(
            ssh_args.contains("--network") && ssh_args.contains("mynet"),
            "expected --network mynet in ssh args, got: {ssh_args}"
        );
    }

    #[test]
    fn test_no_network_flag_when_not_configured() {
        let (ssh, calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        runner.check().unwrap();
        let recorded = calls.lock().unwrap();
        let ssh_args = recorded[0].join(" ");
        assert!(
            !ssh_args.contains("--network"),
            "expected no --network in ssh args, got: {ssh_args}"
        );
    }

    #[test]
    fn test_failure_message_contains_failed() {
        let (ssh, _calls) = mock_ssh_client(vec![err_response()]);
        let config = make_config("alpine", "false", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("failed"),
            "expected 'failed' in message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_start_period_zero_no_sleep() {
        // start_period: 0 means the sleep branch is skipped; check still runs normally
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.healthy);
    }

    #[test]
    fn test_duration_is_non_negative() {
        let (ssh, _calls) = mock_ssh_client(vec![ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.duration_seconds >= 0.0);
    }
}
