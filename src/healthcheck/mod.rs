pub mod command_hc;
pub mod command_ssh_hc;
pub mod container_hc;
pub mod docker_hc;

use crate::config::HealthcheckConfig;
use crate::error::DeployerError;
use crate::ssh::SshClient;

#[derive(Debug)]
pub struct HealthcheckResult {
    pub healthy: bool,
    pub message: String,
    pub duration_seconds: f64,
}

pub trait Healthcheck {
    fn check(&self) -> Result<HealthcheckResult, DeployerError>;
}

pub fn create_healthcheck<'a>(
    config: &HealthcheckConfig,
    ssh: &'a SshClient,
    compose_dir: &str,
    services: &[String],
) -> Box<dyn Healthcheck + 'a> {
    match config {
        HealthcheckConfig::Docker(hc) => Box::new(docker_hc::DockerHealthcheckRunner::new(
            hc.clone(),
            ssh,
            compose_dir.to_string(),
            services.to_vec(),
        )),
        HealthcheckConfig::Container(hc) => Box::new(
            container_hc::ContainerHealthcheckRunner::new(hc.clone(), ssh, compose_dir.to_string()),
        ),
        HealthcheckConfig::Command(hc) => {
            Box::new(command_hc::CommandHealthcheckRunner::new(hc.clone()))
        }
        HealthcheckConfig::CommandSsh(hc) => Box::new(
            command_ssh_hc::CommandSshHealthcheckRunner::new(hc.clone(), ssh),
        ),
    }
}
