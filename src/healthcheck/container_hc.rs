use std::time::Instant;

use crate::config::ContainerHealthcheck;
use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

use super::{Healthcheck, HealthcheckResult};

/// RAII guard that removes a named Docker container on drop (best-effort).
///
/// This ensures the sidecar container is cleaned up even if SSH is severed
/// mid-run. The `--rm` flag on `docker run` only fires on a clean container
/// exit; this guard covers the "ssh died but container is still running" case.
struct SidecarGuard<'a> {
    ssh: &'a SshClient,
    name: String,
}

impl Drop for SidecarGuard<'_> {
    fn drop(&mut self) {
        let cmd = format!("docker rm -f {}", self.name);
        if let Err(e) = self.ssh.run_remote(&cmd, true, false) {
            // Best-effort: log but do not panic — cleanup failure must never
            // prevent the deploy result from being reported.
            output::log_warn(&format!(
                "Failed to remove sidecar container {}: {e}",
                self.name
            ));
        }
    }
}

/// Generate a deterministic, unique container name for a healthcheck sidecar.
///
/// Format: `hc-<slug>-<unix_ms>-<nonce>` where `<slug>` is the image name
/// with non-alphanumeric characters replaced by hyphens (max 30 chars).
fn sidecar_container_name(image: &str) -> String {
    let slug: String = image
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .take(30)
        .collect();
    // Trim trailing hyphens from slug for aesthetics.
    let slug = slug.trim_end_matches('-');

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    // Short nonce from the thread-local pseudo-random mix of pid + time.
    let pid = std::process::id();
    let nonce = (now_ms as u64 ^ (u64::from(pid) << 17)) & 0xFFFF;

    format!("hc-{slug}-{now_ms}-{nonce:04x}")
}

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

        let container_name = sidecar_container_name(&self.config.image);

        let mut docker_cmd = vec![
            "docker".to_string(),
            "run".to_string(),
            "--rm".to_string(),
            "--name".to_string(),
            container_name.clone(),
            "--stop-timeout".to_string(),
            "10".to_string(),
        ];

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

        // The guard runs `docker rm -f <name>` on drop, covering both the happy
        // path and any error/panic path.
        let _guard = SidecarGuard {
            ssh: self.ssh,
            name: container_name,
        };

        let timeout = std::time::Duration::from_secs(self.config.timeout);
        let deadline = start + timeout;

        let mut last_error = String::new();
        for attempt in 0..self.config.retries {
            if Instant::now() >= deadline {
                let duration = start.elapsed().as_secs_f64();
                return Ok(HealthcheckResult {
                    healthy: false,
                    message: format!("Container healthcheck timeout after {duration:.1}s"),
                    duration_seconds: duration,
                });
            }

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
                        // Sleep the interval but not past the deadline.
                        let now = Instant::now();
                        let sleep_end = (now
                            + std::time::Duration::from_secs(self.config.interval))
                        .min(deadline);
                        if sleep_end > now {
                            std::thread::sleep(sleep_end - now);
                        }
                    }
                }
            }
        }

        // Check if we exhausted retries or hit the deadline mid-loop.
        if Instant::now() >= deadline {
            let duration = start.elapsed().as_secs_f64();
            return Ok(HealthcheckResult {
                healthy: false,
                message: format!("Container healthcheck timeout after {duration:.1}s"),
                duration_seconds: duration,
            });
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
        // Two responses: docker run (ok) + docker rm -f (ok via guard drop).
        let (ssh, _calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[test]
    fn test_unhealthy_after_retries() {
        // 3 docker run failures + 1 docker rm -f (guard drop).
        let (ssh, _calls) = mock_ssh_client(vec![
            err_response(),
            err_response(),
            err_response(),
            ok_response(),
        ]);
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
        // err + ok (docker run) + ok (guard drop).
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), ok_response(), ok_response()]);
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
        let (ssh, calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", Some("mynet"), 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        runner.check().unwrap();
        let recorded = calls.lock().unwrap();
        // calls[0] is docker run; calls[1] is docker rm -f from the guard.
        let ssh_args = recorded[0].join(" ");
        assert!(
            ssh_args.contains("--network") && ssh_args.contains("mynet"),
            "expected --network mynet in ssh args, got: {ssh_args}"
        );
    }

    #[test]
    fn test_no_network_flag_when_not_configured() {
        let (ssh, calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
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
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), ok_response()]);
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
        let (ssh, _calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.healthy);
    }

    #[test]
    fn test_duration_is_non_negative() {
        let (ssh, _calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.duration_seconds >= 0.0);
    }

    #[test]
    fn test_container_name_in_command() {
        // Verify that --name and --stop-timeout appear in the docker run invocation.
        let (ssh, calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        runner.check().unwrap();
        let recorded = calls.lock().unwrap();
        let run_cmd = recorded[0].join(" ");
        assert!(
            run_cmd.contains("--name"),
            "expected --name in docker run command: {run_cmd}"
        );
        assert!(
            run_cmd.contains("--stop-timeout"),
            "expected --stop-timeout in docker run command: {run_cmd}"
        );
    }

    #[test]
    fn test_docker_rm_f_called_on_error() {
        // docker run fails → check returns unhealthy → guard drop must issue docker rm -f.
        let (ssh, calls) = mock_ssh_client(vec![err_response(), ok_response()]);
        let config = make_config("alpine", "false", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        let recorded = calls.lock().unwrap();
        // calls[0] = docker run (failed), calls[1] = docker rm -f (from guard).
        assert_eq!(
            recorded.len(),
            2,
            "expected 2 SSH calls (docker run + docker rm -f), got {}",
            recorded.len()
        );
        let rm_cmd = recorded[1].join(" ");
        assert!(
            rm_cmd.contains("docker rm -f") || rm_cmd.contains("rm -f"),
            "expected 'docker rm -f' in cleanup command: {rm_cmd}"
        );
    }

    #[test]
    fn test_docker_rm_f_called_on_success() {
        // Happy path: docker run succeeds → guard drop still issues docker rm -f (best-effort).
        let (ssh, calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.healthy);
        let recorded = calls.lock().unwrap();
        assert_eq!(
            recorded.len(),
            2,
            "expected 2 SSH calls (docker run + docker rm -f), got {}",
            recorded.len()
        );
        let rm_cmd = recorded[1].join(" ");
        assert!(
            rm_cmd.contains("docker rm -f") || rm_cmd.contains("rm -f"),
            "expected 'docker rm -f' in cleanup command: {rm_cmd}"
        );
    }

    #[test]
    fn test_timeout_enforced_when_deadline_exceeded() {
        // timeout=0 puts the deadline in the past at loop entry; the deadline check at the
        // top of the first iteration fires immediately and returns a "timeout" message.
        // Supply extra responses so the mock never accidentally returns healthy: true.
        let responses: Vec<MockResponse> = (0..10).map(|_| err_response()).collect();
        let (ssh, _calls) = mock_ssh_client(responses);
        let config = ContainerHealthcheck {
            image: "alpine".to_string(),
            command: "false".to_string(),
            network: None,
            timeout: 0,
            retries: 100,
            interval: 0,
            start_period: 0,
        };
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy, "expected unhealthy on timeout");
        assert!(
            result.message.to_lowercase().contains("timeout"),
            "expected 'timeout' in message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_retries_exhausted_before_timeout_reports_attempts() {
        // timeout=30, retries=2, interval=0 → retries run out well before the deadline;
        // message should say "attempts", not "timeout".
        let (ssh, _calls) = mock_ssh_client(vec![
            err_response(),
            err_response(),
            ok_response(), // guard drop
        ]);
        let config = ContainerHealthcheck {
            image: "alpine".to_string(),
            command: "false".to_string(),
            network: None,
            timeout: 30,
            retries: 2,
            interval: 0,
            start_period: 0,
        };
        let runner = ContainerHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("2 attempts"),
            "expected '2 attempts' in message, got: {}",
            result.message
        );
        assert!(
            !result.message.to_lowercase().contains("timeout"),
            "expected no 'timeout' in retries-exhausted message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_sidecar_container_name_format() {
        let name = sidecar_container_name("my-registry.io/app:latest");
        assert!(
            name.starts_with("hc-"),
            "name should start with 'hc-': {name}"
        );
        // Must only contain chars safe for docker container names (alphanumeric + hyphens).
        assert!(
            name.chars().all(|c| c.is_alphanumeric() || c == '-'),
            "name contains unexpected characters: {name}"
        );
    }
}
