use std::process::Command;
use std::time::Instant;

use crate::config::CommandHealthcheck;
use crate::error::DeployerError;
use crate::output;

use super::{Healthcheck, HealthcheckResult};

pub struct CommandHealthcheckRunner {
    config: CommandHealthcheck,
}

impl CommandHealthcheckRunner {
    pub fn new(config: CommandHealthcheck) -> Self {
        Self { config }
    }
}

impl Healthcheck for CommandHealthcheckRunner {
    fn check(&self) -> Result<HealthcheckResult, DeployerError> {
        output::log_step("Running local healthcheck command...");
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
            match Command::new("sh")
                .arg("-c")
                .arg(&self.config.command)
                .output()
            {
                Ok(result) => {
                    if result.status.success() {
                        let duration = start.elapsed().as_secs_f64();
                        output::log_info(&format!("Healthcheck passed in {duration:.1}s"));
                        return Ok(HealthcheckResult {
                            healthy: true,
                            message: "Command healthcheck passed".to_string(),
                            duration_seconds: duration,
                        });
                    }
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    last_error = format!(
                        "Command failed with exit code {}: {stderr}",
                        result.status.code().unwrap_or(-1)
                    );
                }
                Err(e) => {
                    last_error = format!("Command failed: {e}");
                }
            }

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

        let duration = start.elapsed().as_secs_f64();
        Ok(HealthcheckResult {
            healthy: false,
            message: format!("{last_error} (after {} attempts)", self.config.retries),
            duration_seconds: duration,
        })
    }
}
