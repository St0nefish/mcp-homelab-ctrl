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
