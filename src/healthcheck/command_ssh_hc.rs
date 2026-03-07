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
