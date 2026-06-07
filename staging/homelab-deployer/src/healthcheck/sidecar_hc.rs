use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::config::SidecarHealthcheck;
use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

use super::{
    build_probe_evidence, probe_evidence, probe_stderr, timeout_message, truncate_bytes,
    Healthcheck, HealthcheckResult, MAX_PROBE_BYTES,
};

/// Process-global counter so successive calls within the same millisecond still
/// produce different container names.
static SIDECAR_COUNTER: AtomicU64 = AtomicU64::new(0);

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
        // #157 R4#9: quote the container name defensively; use let-else to skip
        // cleanup if the name somehow contains characters that cannot be safely
        // quoted (e.g. null bytes), rather than panicking from Drop.
        let Ok(quoted) = shlex::try_quote(&self.name) else {
            output::log_warn(&format!(
                "SidecarGuard: cannot clean up sidecar {} (name contains unquotable characters)",
                self.name
            ));
            return;
        };
        let cmd = format!("docker rm -f {quoted}");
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

/// Generate a unique container name for a healthcheck sidecar.
///
/// Format: `hc-<slug>-<unix_ms>-<seq>` where `<slug>` is the image name with
/// non-alphanumeric characters replaced by hyphens (max 30 chars) and `<seq>`
/// is a process-global monotonic counter that guarantees uniqueness even when
/// two names are generated within the same millisecond.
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

    // Monotonic counter ensures uniqueness within the same millisecond.
    let seq = SIDECAR_COUNTER.fetch_add(1, Ordering::Relaxed);

    format!("hc-{slug}-{now_ms}-{seq:04x}")
}

pub struct SidecarHealthcheckRunner<'a> {
    config: SidecarHealthcheck,
    ssh: &'a SshClient,
}

impl<'a> SidecarHealthcheckRunner<'a> {
    // A sidecar uses `docker run` rather than `docker compose`, so it does not
    // need the compose directory. The parameter is kept for signature parity
    // with the other runners constructed by `create_healthcheck`.
    pub fn new(config: SidecarHealthcheck, ssh: &'a SshClient, _compose_dir: String) -> Self {
        Self { config, ssh }
    }
}

impl Healthcheck for SidecarHealthcheckRunner<'_> {
    fn check(&self) -> Result<HealthcheckResult, DeployerError> {
        output::log_step(&format!(
            "Running healthcheck in container ({})...",
            self.config.image
        ));
        let start = Instant::now();

        // #78: retries=0 would silently skip all attempts. Clamp to at least 1.
        let retries = if self.config.retries == 0 {
            output::log_warn(
                "healthcheck retries=0 is invalid; clamping to 1 to run at least one probe",
            );
            1u32
        } else {
            self.config.retries
        };

        // #232: compute the deadline *before* the start_period sleep so that the
        // sleep is bounded by the overall timeout. Config validation rejects
        // start_period >= timeout; this cap is a defence-in-depth safeguard.
        let timeout = std::time::Duration::from_secs(self.config.timeout);
        let deadline = start + timeout;

        if self.config.start_period > 0 {
            output::log_info(&format!(
                "Waiting {}s before first check...",
                self.config.start_period
            ));
            let start_period_dur = std::time::Duration::from_secs(self.config.start_period);
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(start_period_dur.min(remaining));
        }

        let mut last_error = String::new();
        // #306: track last probe evidence (stdout, stderr, exit_code, command) for CheckEvidence.
        let mut last_probe_out: Option<String> = None;
        let mut last_probe_err: Option<String> = None;
        let mut last_probe_code: Option<i32> = None;
        let mut last_remote_cmd: Option<String> = None;

        for attempt in 0..retries {
            if Instant::now() >= deadline {
                let duration = start.elapsed().as_secs_f64();
                // #240: include the last probe stderr in the timeout message.
                let message = timeout_message(
                    &format!("Container healthcheck timeout after {duration:.1}s"),
                    &last_error,
                );
                let evidence = last_remote_cmd.as_deref().and_then(|cmd| {
                    build_probe_evidence(
                        cmd,
                        last_probe_out.as_deref(),
                        last_probe_err.as_deref(),
                        last_probe_code,
                        self.config.network.as_deref(),
                    )
                });
                return Ok(HealthcheckResult {
                    healthy: false,
                    message,
                    duration_seconds: duration,
                    evidence,
                });
            }

            // #100: generate a fresh container name per attempt so that if the
            // previous sidecar hasn't been fully removed yet, the new `docker run`
            // doesn't collide on the same --name.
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

            // #306: remember the most-recently-built command for evidence capture.
            last_remote_cmd = Some(remote_cmd.clone());

            // The guard runs `docker rm -f <name>` on drop, covering both the
            // happy path and any error/panic path (including retries).
            let _guard = SidecarGuard {
                ssh: self.ssh,
                name: container_name,
            };

            match self.ssh.run_remote(&remote_cmd, true, true) {
                Ok(_) => {
                    let duration = start.elapsed().as_secs_f64();
                    output::log_info(&format!("Healthcheck passed in {duration:.1}s"));
                    return Ok(HealthcheckResult {
                        healthy: true,
                        message: "Container healthcheck passed".to_string(),
                        duration_seconds: duration,
                        evidence: None,
                    });
                }
                Err(e) => {
                    // #240: capture probe stderr for inclusion in the failure message.
                    last_error = probe_stderr(&e);
                    // #306: capture structured evidence from the last failed probe.
                    let (out, err, code) = probe_evidence(&e);
                    last_probe_out = out.map(|s| truncate_bytes(&s, MAX_PROBE_BYTES));
                    last_probe_err = err.map(|s| truncate_bytes(&s, MAX_PROBE_BYTES));
                    last_probe_code = code;
                    if attempt < retries - 1 {
                        output::log_info(&format!(
                            "Healthcheck attempt {}/{} failed, retrying in {}s...",
                            attempt + 1,
                            retries,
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
            // _guard drops here → `docker rm -f <container_name>` is issued before
            // the next iteration starts a new sidecar with a fresh name.
        }

        // Check if we exhausted retries or hit the deadline mid-loop.
        if Instant::now() >= deadline {
            let duration = start.elapsed().as_secs_f64();
            // #240: include the last probe stderr in the timeout message.
            let message = timeout_message(
                &format!("Container healthcheck timeout after {duration:.1}s"),
                &last_error,
            );
            let evidence = last_remote_cmd.as_deref().and_then(|cmd| {
                build_probe_evidence(
                    cmd,
                    last_probe_out.as_deref(),
                    last_probe_err.as_deref(),
                    last_probe_code,
                    self.config.network.as_deref(),
                )
            });
            return Ok(HealthcheckResult {
                healthy: false,
                message,
                duration_seconds: duration,
                evidence,
            });
        }

        let duration = start.elapsed().as_secs_f64();
        let evidence = last_remote_cmd.as_deref().and_then(|cmd| {
            build_probe_evidence(
                cmd,
                last_probe_out.as_deref(),
                last_probe_err.as_deref(),
                last_probe_code,
                self.config.network.as_deref(),
            )
        });
        Ok(HealthcheckResult {
            healthy: false,
            message: format!("Container healthcheck failed after {retries} attempts: {last_error}"),
            duration_seconds: duration,
            evidence,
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
    ) -> SidecarHealthcheck {
        SidecarHealthcheck {
            image: image.to_string(),
            command: command.to_string(),
            network: network.map(|s| s.to_string()),
            timeout: 30,
            retries,
            interval,
            start_period,
            service: None,
        }
    }

    #[test]
    fn test_healthy_on_success() {
        // Two responses: docker run (ok) + docker rm -f (ok via guard drop).
        let (ssh, _calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[test]
    fn test_unhealthy_after_retries() {
        // With retries=3 and name-per-attempt: 3 docker run failures, each followed
        // by its own docker rm -f (guard drop) = 6 SSH calls total.
        let (ssh, _calls) = mock_ssh_client(vec![
            err_response(), // attempt 1: docker run
            ok_response(),  // attempt 1: docker rm -f (guard)
            err_response(), // attempt 2: docker run
            ok_response(),  // attempt 2: docker rm -f (guard)
            err_response(), // attempt 3: docker run
            ok_response(),  // attempt 3: docker rm -f (guard)
        ]);
        let config = make_config("alpine", "false", None, 3, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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
        // attempt 1: docker run (err) + docker rm -f (guard ok)
        // attempt 2: docker run (ok) + docker rm -f (guard ok)
        let (ssh, _calls) = mock_ssh_client(vec![
            err_response(), // attempt 1: run fails
            ok_response(),  // attempt 1: rm guard
            ok_response(),  // attempt 2: run succeeds
            ok_response(),  // attempt 2: rm guard
        ]);
        let config = make_config("alpine", "check.sh", None, 2, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.healthy);
    }

    #[test]
    fn test_duration_is_non_negative() {
        let (ssh, _calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.duration_seconds >= 0.0);
    }

    #[test]
    fn test_container_name_in_command() {
        // Verify that --name and --stop-timeout appear in the docker run invocation.
        let (ssh, calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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
        // docker run fails (retries=1) → guard drop must issue docker rm -f.
        // With name-per-attempt: 1 docker run + 1 docker rm -f = 2 SSH calls.
        let (ssh, calls) = mock_ssh_client(vec![err_response(), ok_response()]);
        let config = make_config("alpine", "false", None, 1, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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
        let config = SidecarHealthcheck {
            image: "alpine".to_string(),
            command: "false".to_string(),
            network: None,
            timeout: 0,
            retries: 100,
            interval: 0,
            start_period: 0,
            service: None,
        };
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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
        // With name-per-attempt: 2 docker run + 2 docker rm-f = 4 SSH calls.
        let (ssh, _calls) = mock_ssh_client(vec![
            err_response(), // attempt 1: docker run
            ok_response(),  // attempt 1: docker rm -f (guard)
            err_response(), // attempt 2: docker run
            ok_response(),  // attempt 2: docker rm -f (guard)
        ]);
        let config = SidecarHealthcheck {
            image: "alpine".to_string(),
            command: "false".to_string(),
            network: None,
            timeout: 30,
            retries: 2,
            interval: 0,
            start_period: 0,
            service: None,
        };
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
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

    // --- #78: retries=0 must run at least one probe -------------------------

    #[test]
    fn test_retries_zero_clamped_runs_once_unhealthy() {
        // retries=0 clamped to 1: 1 docker run (err) + 1 docker rm-f (guard).
        let (ssh, calls) = mock_ssh_client(vec![err_response(), ok_response()]);
        let config = make_config("alpine", "false", None, 0, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(
            !result.healthy,
            "retries=0 should report unhealthy after one probe, got healthy=true"
        );
        assert_eq!(
            calls.lock().unwrap().len(),
            2,
            "expected 2 SSH calls (1 docker run + 1 docker rm-f) when retries=0 is clamped"
        );
    }

    // --- #100: each retry uses a fresh container name to avoid collision -----

    #[test]
    fn test_each_retry_uses_unique_container_name() {
        // retries=2: two docker run calls should each reference a different --name value.
        // SSH call order: run (fail), rm-f, run (fail), rm-f
        let (ssh, calls) = mock_ssh_client(vec![
            err_response(), // attempt 1: docker run
            ok_response(),  // attempt 1: docker rm -f
            err_response(), // attempt 2: docker run
            ok_response(),  // attempt 2: docker rm -f
        ]);
        let config = make_config("alpine", "false", None, 2, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        runner.check().unwrap();

        let recorded = calls.lock().unwrap();
        // calls[0] = attempt 1 docker run, calls[2] = attempt 2 docker run.
        let run1 = recorded[0].join(" ");
        let run2 = recorded[2].join(" ");

        // Both commands must include --name.
        assert!(
            run1.contains("--name"),
            "attempt 1 run missing --name: {run1}"
        );
        assert!(
            run2.contains("--name"),
            "attempt 2 run missing --name: {run2}"
        );

        // Extract the name argument following "--name" in each command.
        fn extract_name(cmd: &str) -> Option<&str> {
            let parts: Vec<&str> = cmd.split_whitespace().collect();
            parts
                .iter()
                .position(|&p| p == "--name")
                .and_then(|i| parts.get(i + 1))
                .copied()
        }
        let name1 = extract_name(&run1).expect("no --name in attempt 1");
        let name2 = extract_name(&run2).expect("no --name in attempt 2");
        assert_ne!(
            name1, name2,
            "retry attempts must use different container names to avoid collision, got same: {name1}"
        );
    }

    // --- #157 R4#9: SidecarGuard must quote the container name in docker rm -f ----

    #[test]
    fn test_docker_rm_f_uses_quoted_name() {
        // Verify that the cleanup command issued by SidecarGuard::drop quotes the
        // container name (via shlex::try_quote) so names are shell-safe.
        let (ssh, calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        runner.check().unwrap();

        let recorded = calls.lock().unwrap();
        // calls[0] = docker run, calls[1] = docker rm -f (from SidecarGuard::drop).
        assert_eq!(recorded.len(), 2, "expected 2 SSH calls");

        let run_cmd = recorded[0].join(" ");
        let rm_cmd = recorded[1].join(" ");

        // Extract the container name from the --name argument in the docker run call.
        let parts: Vec<&str> = run_cmd.split_whitespace().collect();
        let container_name = parts
            .iter()
            .position(|&p| p == "--name")
            .and_then(|i| parts.get(i + 1))
            .copied()
            .expect("--name not found in docker run command");

        // The rm -f command must reference this container name (possibly shell-quoted).
        assert!(
            rm_cmd.contains(container_name),
            "docker rm -f command must contain the container name '{container_name}', got: {rm_cmd}"
        );
        assert!(
            rm_cmd.contains("docker rm -f") || rm_cmd.contains("rm -f"),
            "expected 'docker rm -f' in cleanup command: {rm_cmd}"
        );
    }

    // --- #232: start_period sleep must be capped at the remaining budget ------

    #[test]
    fn test_start_period_capped_at_timeout() {
        // start_period=60 with timeout=1: the sleep must be capped so the whole
        // check finishes in ~1s, not 60s.
        // Two responses: docker run (ok) + docker rm -f (ok via guard drop).
        let (ssh, _calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = SidecarHealthcheck {
            image: "alpine".to_string(),
            command: "true".to_string(),
            network: None,
            timeout: 1,
            retries: 1,
            interval: 0,
            start_period: 60,
            service: None,
        };
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let wall_start = std::time::Instant::now();
        let _result = runner.check().unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        // Allow generous headroom (3 s) to avoid flakiness on slow CI.
        assert!(
            elapsed < 3.0,
            "start_period=60 should have been capped by timeout=1, took {elapsed:.2}s"
        );
    }

    // --- #306: evidence capture on failure ------------------------------------

    #[test]
    fn test_evidence_network_is_some_when_configured() {
        // When a network is configured and the healthcheck fails, evidence.network
        // must reflect the configured network name.
        // SSH calls: run (err) + rm-f (ok) = 2.
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), ok_response()]);
        let config = make_config("alpine", "false", Some("mynet"), 1, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        let evidence = result
            .evidence
            .expect("evidence must be present on failure");
        assert_eq!(
            evidence.network.as_deref(),
            Some("mynet"),
            "evidence.network must be 'mynet' when network is configured"
        );
    }

    #[test]
    fn test_evidence_network_is_none_when_not_configured() {
        // When no network is configured, evidence.network must be None.
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), ok_response()]);
        let config = make_config("alpine", "false", None, 1, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        let evidence = result
            .evidence
            .expect("evidence must be present on failure");
        assert!(
            evidence.network.is_none(),
            "evidence.network must be None when no network is configured"
        );
    }

    #[test]
    fn test_evidence_command_is_present_on_failure() {
        // evidence.command must contain the docker run invocation with the image name.
        let (ssh, _calls) = mock_ssh_client(vec![err_response(), ok_response()]);
        let config = make_config("alpine", "false", Some("mynet"), 1, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        let evidence = result
            .evidence
            .expect("evidence must be present on failure");
        let cmd = evidence.command.expect("evidence.command must be present");
        assert!(
            cmd.contains("docker run"),
            "evidence.command must contain 'docker run', got: {cmd}"
        );
        assert!(
            cmd.contains("alpine"),
            "evidence.command must contain the image name 'alpine', got: {cmd}"
        );
    }

    #[test]
    fn test_evidence_exit_code_and_stderr_on_retries_exhausted() {
        // err_response has exit_code=1 and stderr="healthcheck failed".
        // SSH calls: run (err) + rm-f (ok) × 2 retries = 4 total.
        let (ssh, _calls) = mock_ssh_client(vec![
            err_response(), // attempt 1: docker run
            ok_response(),  // attempt 1: docker rm -f
            err_response(), // attempt 2: docker run
            ok_response(),  // attempt 2: docker rm -f
        ]);
        let config = make_config("alpine", "false", None, 2, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        let evidence = result
            .evidence
            .expect("evidence must be present on failure");
        assert_eq!(
            evidence.exit_code,
            Some(1),
            "evidence.exit_code must be 1 (from err_response)"
        );
        let stderr = evidence.stderr.expect("evidence.stderr must be present");
        assert!(
            stderr.contains("healthcheck failed"),
            "evidence.stderr must contain 'healthcheck failed', got: {stderr}"
        );
    }

    #[test]
    fn test_no_evidence_on_success() {
        // Successful healthcheck must not attach evidence.
        // SSH calls: run (ok) + rm-f (ok) = 2.
        let (ssh, _calls) = mock_ssh_client(vec![ok_response(), ok_response()]);
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(result.healthy);
        assert!(
            result.evidence.is_none(),
            "evidence must be None on success"
        );
    }

    // --- #240: last probe stderr must appear in failure messages ---------------

    #[test]
    fn test_retries_exhausted_includes_stderr_in_message() {
        // err_response has stderr="healthcheck failed". After all retries are
        // exhausted the failure message must contain that text.
        // SSH calls: run (err) + rm-f (ok), run (err) + rm-f (ok) = 4 total.
        let (ssh, _calls) = mock_ssh_client(vec![
            err_response(), // attempt 1: docker run
            ok_response(),  // attempt 1: docker rm -f
            err_response(), // attempt 2: docker run
            ok_response(),  // attempt 2: docker rm -f
        ]);
        let config = make_config("alpine", "false", None, 2, 0, 0);
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("healthcheck failed"),
            "expected stderr 'healthcheck failed' in message, got: {}",
            result.message
        );
    }

    #[test]
    fn test_timeout_no_prior_probe_plain_message() {
        // timeout=0: deadline is already past before the first iteration runs.
        // last_error is empty so the message is just the base timeout string.
        let responses: Vec<MockResponse> = (0..10).map(|_| err_response()).collect();
        let (ssh, _calls) = mock_ssh_client(responses);
        let config = SidecarHealthcheck {
            image: "alpine".to_string(),
            command: "false".to_string(),
            network: None,
            timeout: 0,
            retries: 100,
            interval: 0,
            start_period: 0,
            service: None,
        };
        let runner = SidecarHealthcheckRunner::new(config, &ssh, "/app".to_string());
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.to_lowercase().contains("timeout"),
            "expected 'timeout' in message, got: {}",
            result.message
        );
    }
}
