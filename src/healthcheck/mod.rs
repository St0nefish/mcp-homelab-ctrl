pub mod command_container_hc;
pub mod command_host_hc;
pub mod docker_hc;
pub mod sidecar_hc;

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
    target_service: Option<&str>,
    services: &[String],
) -> Box<dyn Healthcheck + 'a> {
    match config {
        HealthcheckConfig::Docker(hc) => {
            let svc_list = match target_service {
                Some(s) => vec![s.to_string()],
                None => services.to_vec(),
            };
            Box::new(docker_hc::DockerHealthcheckRunner::new(
                hc.clone(),
                ssh,
                compose_dir.to_string(),
                svc_list,
            ))
        }
        HealthcheckConfig::Sidecar(hc) => Box::new(sidecar_hc::SidecarHealthcheckRunner::new(
            hc.clone(),
            ssh,
            compose_dir.to_string(),
        )),
        HealthcheckConfig::CommandHost(hc) => Box::new(
            command_host_hc::CommandHostHealthcheckRunner::new(hc.clone(), ssh),
        ),
        HealthcheckConfig::CommandContainer(hc) => Box::new(
            command_container_hc::CommandContainerHealthcheckRunner::new(
                hc.clone(),
                ssh,
                compose_dir.to_string(),
            ),
        ),
    }
}
