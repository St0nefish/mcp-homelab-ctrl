use std::time::Instant;

use crate::config::DockerHealthcheck;
use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

use super::{Healthcheck, HealthcheckResult};

pub struct DockerHealthcheckRunner<'a> {
    config: DockerHealthcheck,
    ssh: &'a SshClient,
    compose_dir: String,
    services: Vec<String>,
}

impl<'a> DockerHealthcheckRunner<'a> {
    pub fn new(
        config: DockerHealthcheck,
        ssh: &'a SshClient,
        compose_dir: String,
        services: Vec<String>,
    ) -> Self {
        Self {
            config,
            ssh,
            compose_dir,
            services,
        }
    }

    fn get_health_statuses(&self) -> std::collections::HashMap<String, (String, bool, String)> {
        let compose_dir_quoted = shlex::try_quote(&self.compose_dir)
            .unwrap_or(std::borrow::Cow::Borrowed(&self.compose_dir));

        let names_cmd = format!("cd {compose_dir_quoted} && docker compose ps -q");
        let output = match self.ssh.run_remote(&names_cmd, true, true) {
            Ok(o) => o,
            Err(_) => return std::collections::HashMap::new(),
        };

        let container_ids: Vec<&str> = output.lines().filter(|l| !l.trim().is_empty()).collect();
        if container_ids.is_empty() {
            return std::collections::HashMap::new();
        }

        let ids_arg: Vec<String> = container_ids
            .iter()
            .map(|id| {
                shlex::try_quote(id.trim())
                    .unwrap_or(std::borrow::Cow::Borrowed(id.trim()))
                    .into_owned()
            })
            .collect();
        let inspect_cmd = format!("docker inspect {}", ids_arg.join(" "));
        let inspect_output = match self.ssh.run_remote(&inspect_cmd, true, true) {
            Ok(o) => o,
            Err(_) => return std::collections::HashMap::new(),
        };

        let containers: Vec<serde_json::Value> = match serde_json::from_str(&inspect_output) {
            Ok(c) => c,
            Err(_) => return std::collections::HashMap::new(),
        };

        let mut result = std::collections::HashMap::new();
        for container in &containers {
            let name = container
                .get("Name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim_start_matches('/');
            let service = container
                .pointer("/Config/Labels/com.docker.compose.service")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let has_healthcheck = container.pointer("/Config/Healthcheck").is_some();
            let health_status = container
                .pointer("/State/Health/Status")
                .and_then(|v| v.as_str())
                .unwrap_or("none");

            result.insert(
                name.to_string(),
                (
                    service.to_string(),
                    has_healthcheck,
                    health_status.to_string(),
                ),
            );
        }

        result
    }
}

impl Healthcheck for DockerHealthcheckRunner<'_> {
    fn check(&self) -> Result<HealthcheckResult, DeployerError> {
        output::log_step("Checking container health (docker healthcheck)...");
        let start = Instant::now();
        let deadline = std::time::Duration::from_secs(self.config.timeout);
        let mut checked_count = 0;
        let mut last_unhealthy = Vec::new();

        while start.elapsed() < deadline {
            let statuses = self.get_health_statuses();

            // Filter by services if specified
            let filtered: std::collections::HashMap<&String, &(String, bool, String)> = statuses
                .iter()
                .filter(|(_, (service, _, _))| {
                    self.services.is_empty() || self.services.contains(service)
                })
                .collect();

            // Only care about containers with healthcheck
            let with_healthcheck: Vec<(&String, &(String, bool, String))> = filtered
                .into_iter()
                .filter(|(_, (_, has_hc, _))| *has_hc)
                .collect();

            if with_healthcheck.is_empty() {
                return Ok(HealthcheckResult {
                    healthy: true,
                    message: "No containers with healthcheck found".to_string(),
                    duration_seconds: start.elapsed().as_secs_f64(),
                });
            }

            if checked_count == 0 {
                output::log_info(&format!(
                    "Waiting for {} container(s) to be healthy...",
                    with_healthcheck.len()
                ));
                checked_count = with_healthcheck.len();
            }

            last_unhealthy = with_healthcheck
                .iter()
                .filter(|(_, (_, _, status))| status != "healthy")
                .map(|(name, (_, _, status))| format!("{name}={status}"))
                .collect();

            if last_unhealthy.is_empty() {
                let duration = start.elapsed().as_secs_f64();
                output::log_info(&format!("All containers healthy after {duration:.1}s"));
                return Ok(HealthcheckResult {
                    healthy: true,
                    message: format!("All {} containers healthy", with_healthcheck.len()),
                    duration_seconds: duration,
                });
            }

            std::thread::sleep(std::time::Duration::from_secs(self.config.interval));
        }

        let duration = start.elapsed().as_secs_f64();
        Ok(HealthcheckResult {
            healthy: false,
            message: format!(
                "Timeout after {duration:.1}s, unhealthy: {}",
                last_unhealthy.join(", ")
            ),
            duration_seconds: duration,
        })
    }
}
