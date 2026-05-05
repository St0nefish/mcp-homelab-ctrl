pub mod command_hc;
pub mod command_ssh_hc;
pub mod container_hc;
pub mod docker_hc;

use crate::config::HealthcheckConfig;
use crate::error::{DeployerError, SshError};
use crate::ssh::SshClient;

/// Extract the probe stderr from an SSH command error for inclusion in failure
/// messages.  For `SshError::Command` and `SshError::Connection` variants the
/// `stderr` field holds the raw process output; for other error types we fall
/// back to the full `to_string()` representation.
///
/// #240: used by SSH-command and container healthchecks to surface the last
/// failed probe's stderr in the final failure message.
/// Append last-probe stderr to a timeout message when it is non-empty.
///
/// #240: keeps the primary message intact and appends the stderr on a new line
/// so existing tests that check for specific substrings are not broken.
pub(crate) fn timeout_message(base: &str, last_error: &str) -> String {
    if last_error.is_empty() {
        base.to_string()
    } else {
        format!("{base}\nLast probe output: {last_error}")
    }
}

pub(crate) fn probe_stderr(e: &DeployerError) -> String {
    match e {
        DeployerError::Ssh(SshError::Command { stderr, .. })
        | DeployerError::Ssh(SshError::Connection { stderr, .. }) => {
            if stderr.is_empty() {
                e.to_string()
            } else {
                stderr.trim().to_string()
            }
        }
        _ => e.to_string(),
    }
}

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
