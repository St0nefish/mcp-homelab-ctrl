//! Sidecar container healthcheck runner (async).
//!
//! Runs a one-shot Docker container via `docker run --rm --name <generated>`
//! and evaluates the exit code.  Cleanup is done EXPLICITLY via an async
//! `cleanup_sidecar()` call that runs on every return path (success and error).
//!
//! ## SidecarGuard fix (vs sync deployer)
//!
//! The sync deployer used a `SidecarGuard::Drop` that called `ssh.run_remote`
//! synchronously from `Drop`.  That pattern cannot work in async code:
//! - `Drop` cannot `.await`, so there is no way to issue an async SSH command.
//! - Doing blocking SSH in a `Drop` that fires inside a Tokio task is wrong
//!   (it blocks the executor thread).
//!
//! Instead we structure `check()` so that cleanup always runs explicitly:
//!
//! ```text
//! async fn check(&self) -> Result<HealthcheckResult, DeployError> {
//!     // start sidecar
//!     let result = self.run_probe_loop().await;  // the actual probing
//!     self.cleanup_sidecar(&name).await;         // ALWAYS runs, success or Err
//!     result
//! }
//! ```
//!
//! `cleanup_sidecar` does `docker rm -f <name>` best-effort: it logs a warning
//! on failure but never masks the probe result.
//!
//! Note: `docker run --rm` is a secondary backstop (the container self-removes
//! on a clean container exit).  The explicit cleanup handles the case where the
//! container is still running when we want to clean up.
//!
//! A lightweight panic-safety backstop: a `SpawnOnDrop` guard is created
//! before the probe loop.  Its `Drop` impl uses `Handle::try_current()` to
//! spawn a detached `tokio::spawn(docker rm -f)` if the future is dropped
//! unexpectedly.  This is the same pattern used by `hlctrl_core::lock::LockGuard`.
//! The PRIMARY cleanup is always the explicit `.await` call above.

use hlctrl_core::frag;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::SshRunner;

use crate::config::SidecarHealthcheck;
use crate::error::DeployError;
use crate::output;

use super::{
    Healthcheck, HealthcheckResult, MAX_PROBE_BYTES, build_probe_evidence, probe_evidence,
    probe_stderr, timeout_message, truncate_bytes,
};

/// Process-global counter so successive calls within the same millisecond still
/// produce different container names.
static SIDECAR_COUNTER: AtomicU64 = AtomicU64::new(0);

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
    let slug = slug.trim_end_matches('-');

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    let seq = SIDECAR_COUNTER.fetch_add(1, Ordering::Relaxed);

    format!("hc-{slug}-{now_ms}-{seq:04x}")
}

/// Panic-safety backstop guard.
///
/// When dropped (e.g. due to a panic or future cancellation), this guard
/// attempts to spawn a detached task to clean up the sidecar container.
/// Uses `Handle::try_current()` so it is safe to drop from non-Tokio contexts.
///
/// The `armed` flag is set to `false` by the owner once explicit cleanup has
/// completed, disabling the Drop fallback.
struct SpawnOnDrop {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    container_name: String,
    armed: AtomicBool,
}

impl SpawnOnDrop {
    fn new(runner: Arc<dyn SshRunner>, host: String, user: String, container_name: String) -> Self {
        Self {
            runner,
            host,
            user,
            container_name,
            armed: AtomicBool::new(true),
        }
    }

    /// Disarm the guard — the caller has already cleaned up explicitly.
    fn disarm(&self) {
        self.armed.store(false, Ordering::Relaxed);
    }
}

impl Drop for SpawnOnDrop {
    fn drop(&mut self) {
        if !self.armed.load(Ordering::Relaxed) {
            return;
        }
        // Attempt to detach a cleanup task. This fires if the future is
        // dropped (cancelled) before cleanup_sidecar() is awaited.
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let runner = Arc::clone(&self.runner);
        let host = self.host.clone();
        let user = self.user.clone();
        let name = self.container_name.clone();
        handle.spawn(async move {
            let Ok(cmd) =
                RemoteCmd::new("docker").and_then(|c| c.push_literal(frag!("rm -f")).arg(&name))
            else {
                return;
            };
            let _ = runner.run_remote(&host, &user, &cmd).await;
        });
    }
}

pub struct SidecarHealthcheckRunner {
    config: SidecarHealthcheck,
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
}

impl SidecarHealthcheckRunner {
    /// A sidecar uses `docker run` rather than `docker compose`, so it does not
    /// need the compose directory. The parameter is kept for signature parity
    /// with the other runners constructed by `create_healthcheck`.
    pub fn new(
        config: SidecarHealthcheck,
        runner: Arc<dyn SshRunner>,
        host: String,
        user: String,
        _compose_dir: String,
    ) -> Self {
        Self {
            config,
            runner,
            host,
            user,
        }
    }

    /// Issue `docker rm -f <name>` best-effort.
    ///
    /// Logs a warning on failure but NEVER returns an error so that cleanup
    /// failures never mask the probe result.
    async fn cleanup_sidecar(&self, container_name: &str) {
        let Ok(cmd) = RemoteCmd::new("docker")
            .and_then(|c| c.push_literal(frag!("rm -f")).arg(container_name))
        else {
            output::log_warn(&format!(
                "SidecarHealthcheck: cannot clean up sidecar {container_name} \
                 (name contains unquotable characters)"
            ));
            return;
        };
        if let Err(e) = self.runner.run_remote(&self.host, &self.user, &cmd).await {
            output::log_warn(&format!(
                "Failed to remove sidecar container {container_name}: {e}"
            ));
        }
    }

    /// Run the probe loop for all retries.  Returns the probe result without
    /// doing cleanup — the caller MUST call `cleanup_sidecar` afterward.
    ///
    /// Callers must pass `retries=1` — the outer `check()` owns the inter-attempt
    /// retry loop.  Calling with `retries>1` would double the inter-attempt sleep
    /// (inner loop + outer loop both sleeping for `interval`).
    async fn run_probe_loop(
        &self,
        container_name: &str,
        retries: u32,
        deadline: Instant,
        start: Instant,
    ) -> Result<HealthcheckResult, DeployError> {
        // Build the docker run command once (it uses the same container name for
        // all retries — #100 gives each retry a FRESH name in check(), so this
        // helper is called once per attempt with one name).
        let mut cmd_builder = RemoteCmd::new("docker")?
            .push_literal(frag!("run --rm --name"))
            .arg(container_name)?
            .push_literal(frag!("--stop-timeout"))
            .push_literal(frag!("10"));

        if let Some(ref network) = self.config.network {
            cmd_builder = cmd_builder.push_literal(frag!("--network")).arg(network)?;
        }

        cmd_builder = cmd_builder
            .arg(&self.config.image)?
            .push_literal(frag!("sh -c"))
            .arg(&self.config.command)?;

        let remote_cmd = cmd_builder;
        // Rendered once for the failure-evidence payload; the builder itself is
        // what actually reaches the wire.
        let remote_cmd_text = remote_cmd.to_command_string();

        let mut last_error = String::new();
        let mut last_probe_out: Option<String> = None;
        let mut last_probe_err: Option<String> = None;
        let mut last_probe_code: Option<i32> = None;

        for attempt in 0..retries {
            if Instant::now() >= deadline {
                let duration = start.elapsed().as_secs_f64();
                let message = timeout_message(
                    &format!("Container healthcheck timeout after {duration:.1}s"),
                    &last_error,
                );
                let evidence = build_probe_evidence(
                    &remote_cmd_text,
                    last_probe_out.as_deref(),
                    last_probe_err.as_deref(),
                    last_probe_code,
                    self.config.network.as_deref(),
                );
                return Ok(HealthcheckResult {
                    healthy: false,
                    message,
                    duration_seconds: duration,
                    evidence,
                });
            }

            // Wrap the probe in a per-probe timeout so a hung `docker run`
            // (image pull stall, daemon hang, network partition after connect)
            // cannot stall the deploy past the overall deadline.  `remaining`
            // is the time left until the deadline; a zero remaining yields an
            // immediate Elapsed from tokio::time::timeout.
            let remaining = deadline.saturating_duration_since(Instant::now());
            let probe_result = tokio::time::timeout(
                remaining,
                self.runner.run_remote(&self.host, &self.user, &remote_cmd),
            )
            .await;

            match probe_result {
                // The per-probe timeout fired before run_remote returned —
                // treat this probe as Unhealthy and exit the loop immediately.
                Err(_elapsed) => {
                    let duration = start.elapsed().as_secs_f64();
                    let message = timeout_message(
                        &format!(
                            "Container healthcheck probe timed out (overall timeout {}s)",
                            duration
                        ),
                        &last_error,
                    );
                    let evidence = build_probe_evidence(
                        &remote_cmd_text,
                        last_probe_out.as_deref(),
                        last_probe_err.as_deref(),
                        last_probe_code,
                        self.config.network.as_deref(),
                    );
                    return Ok(HealthcheckResult {
                        healthy: false,
                        message,
                        duration_seconds: duration,
                        evidence,
                    });
                }
                Ok(inner) => match inner {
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
                    // Transport failure (SshError::Connection, exit 255) — do not retry;
                    // surface immediately.
                    Err(e @ hlctrl_core::error::SshError::Connection { .. }) => {
                        return Err(e.into());
                    }
                    Err(e) => {
                        // Extract the exit code from the structured SshError *before*
                        // converting to string so the exit code is not lost.
                        let probe_code = match &e {
                            hlctrl_core::error::SshError::RemoteExit { code, .. } => Some(*code),
                            _ => None,
                        };
                        let de: DeployError = e.into();
                        last_error = probe_stderr(&de);
                        let (out, err, _code) = probe_evidence(&de);
                        last_probe_out = out.map(|s| truncate_bytes(&s, MAX_PROBE_BYTES));
                        last_probe_err = err.map(|s| truncate_bytes(&s, MAX_PROBE_BYTES));
                        last_probe_code = probe_code;
                        if attempt < retries - 1 {
                            output::log_info(&format!(
                                "Healthcheck attempt {}/{} failed, retrying in {}s...",
                                attempt + 1,
                                retries,
                                self.config.interval
                            ));
                            let now = Instant::now();
                            let sleep_end =
                                (now + Duration::from_secs(self.config.interval)).min(deadline);
                            if sleep_end > now {
                                tokio::time::sleep(sleep_end - now).await;
                            }
                        }
                    }
                },
            }
        }

        // Post-loop: check whether we hit the deadline or exhausted retries.
        if Instant::now() >= deadline {
            let duration = start.elapsed().as_secs_f64();
            let message = timeout_message(
                &format!("Container healthcheck timeout after {duration:.1}s"),
                &last_error,
            );
            let evidence = build_probe_evidence(
                &remote_cmd_text,
                last_probe_out.as_deref(),
                last_probe_err.as_deref(),
                last_probe_code,
                self.config.network.as_deref(),
            );
            return Ok(HealthcheckResult {
                healthy: false,
                message,
                duration_seconds: duration,
                evidence,
            });
        }

        let duration = start.elapsed().as_secs_f64();
        let evidence = build_probe_evidence(
            &remote_cmd_text,
            last_probe_out.as_deref(),
            last_probe_err.as_deref(),
            last_probe_code,
            self.config.network.as_deref(),
        );
        Ok(HealthcheckResult {
            healthy: false,
            message: format!("Container healthcheck failed after {retries} attempts: {last_error}"),
            duration_seconds: duration,
            evidence,
        })
    }
}

#[async_trait]
impl Healthcheck for SidecarHealthcheckRunner {
    async fn check(&self) -> Result<HealthcheckResult, DeployError> {
        output::log_step(&format!(
            "Running healthcheck in container ({})...",
            self.config.image
        ));
        let start = Instant::now();

        // retries=0 would silently skip all attempts. Clamp to at least 1.
        let retries = if self.config.retries == 0 {
            output::log_warn(
                "healthcheck retries=0 is invalid; clamping to 1 to run at least one probe",
            );
            1u32
        } else {
            self.config.retries
        };

        // Compute the deadline *before* the start_period sleep so that the
        // sleep is bounded by the overall timeout.
        let timeout = Duration::from_secs(self.config.timeout);
        let deadline = start + timeout;

        if self.config.start_period > 0 {
            output::log_info(&format!(
                "Waiting {}s before first check...",
                self.config.start_period
            ));
            let start_period_dur = Duration::from_secs(self.config.start_period);
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(start_period_dur.min(remaining)).await;
        }

        // Each attempt uses a fresh container name (#100) to avoid collision
        // if the previous sidecar hasn't been fully removed yet.
        //
        // Cleanup strategy:
        // 1. PRIMARY: explicit async cleanup_sidecar() on every return path.
        // 2. BACKSTOP: SpawnOnDrop guard issues a detached tokio::spawn(rm -f)
        //    if this future is cancelled before cleanup_sidecar() runs.
        // `docker run --rm` is a tertiary backstop (self-removes on clean exit).

        for attempt in 0..retries {
            if Instant::now() >= deadline {
                let duration = start.elapsed().as_secs_f64();
                let message = timeout_message(
                    &format!("Container healthcheck timeout after {duration:.1}s"),
                    "",
                );
                return Ok(HealthcheckResult {
                    healthy: false,
                    message,
                    duration_seconds: duration,
                    evidence: None,
                });
            }

            let container_name = sidecar_container_name(&self.config.image);

            // Backstop guard: disarmed after explicit cleanup below.
            let guard = SpawnOnDrop::new(
                Arc::clone(&self.runner),
                self.host.clone(),
                self.user.clone(),
                container_name.clone(),
            );

            // Run a single-attempt probe loop (1 retry).
            let result = self
                .run_probe_loop(&container_name, 1, deadline, start)
                .await;

            // PRIMARY CLEANUP — always runs, success or error.
            self.cleanup_sidecar(&container_name).await;
            guard.disarm(); // prevent SpawnOnDrop from firing a duplicate rm -f

            match result {
                Ok(ref r) if r.healthy => return result,
                Ok(r) if attempt == retries - 1 => {
                    // Last attempt — return whatever we got (could be timeout or
                    // retries-exhausted, but we need to rebuild with the full
                    // retries count in the message for the retries-exhausted case).
                    // If it's a timeout that's fine as-is. Otherwise rebuild.
                    if r.message.to_lowercase().contains("timeout") {
                        return Ok(r);
                    }
                    // Retries exhausted — rewrite message to include attempt count.
                    // Extract last_error from the evidence or message.
                    let last_err_part = r
                        .message
                        .strip_prefix("Container healthcheck failed after 1 attempts: ")
                        .unwrap_or(&r.message);
                    return Ok(HealthcheckResult {
                        healthy: false,
                        message: format!(
                            "Container healthcheck failed after {retries} attempts: {last_err_part}"
                        ),
                        duration_seconds: r.duration_seconds,
                        evidence: r.evidence,
                    });
                }
                Ok(_) => {
                    // Not healthy yet but more retries remain — continue.
                    // The interval sleep is already handled inside run_probe_loop,
                    // but since we're iterating per-attempt here, sleep between
                    // attempts if needed.
                    if attempt < retries - 1 && Instant::now() < deadline {
                        let now = Instant::now();
                        let sleep_end =
                            (now + Duration::from_secs(self.config.interval)).min(deadline);
                        if sleep_end > now {
                            tokio::time::sleep(sleep_end - now).await;
                        }
                    }
                }
                Err(e) => {
                    // Transport failure — cleanup already done above, propagate.
                    return Err(e);
                }
            }
        }

        // Should not be reached (loop covers 0..retries and always returns),
        // but provide a fallback.
        let duration = start.elapsed().as_secs_f64();
        Ok(HealthcheckResult {
            healthy: false,
            message: format!("Container healthcheck failed after {retries} attempts"),
            duration_seconds: duration,
            evidence: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_core::error::SshError;
    use hlctrl_core::ssh::{MockSshRunner, SshOutput};

    use super::*;

    fn ok_response() -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        })
    }

    fn err_response() -> std::result::Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "test-host".to_string(),
            code: 1,
            stderr: "healthcheck failed".to_string(),
        })
    }

    fn connection_err_response() -> std::result::Result<SshOutput, SshError> {
        Err(SshError::Connection {
            node: "testhost".to_string(),
            message: "Connection refused (exit 255)".to_string(),
        })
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

    fn make_runner(
        mock: Arc<MockSshRunner>,
        config: SidecarHealthcheck,
    ) -> SidecarHealthcheckRunner {
        SidecarHealthcheckRunner::new(
            config,
            mock as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
            "/app".to_string(),
        )
    }

    #[tokio::test]
    async fn test_healthy_on_success() {
        // Two responses: docker run (ok) + docker rm -f (ok via explicit cleanup).
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[tokio::test]
    async fn test_unhealthy_after_retries() {
        // With retries=3: 3 docker run failures, each followed by docker rm -f = 6 SSH calls.
        let mock = Arc::new(MockSshRunner::new(vec![
            err_response(), // attempt 1: docker run
            ok_response(),  // attempt 1: docker rm -f (cleanup)
            err_response(), // attempt 2: docker run
            ok_response(),  // attempt 2: docker rm -f (cleanup)
            err_response(), // attempt 3: docker run
            ok_response(),  // attempt 3: docker rm -f (cleanup)
        ]));
        let config = make_config("alpine", "false", None, 3, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("3 attempts"),
            "expected '3 attempts' in message, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_retry_succeeds_on_second_attempt() {
        // attempt 1: docker run (err) + docker rm -f (ok)
        // attempt 2: docker run (ok) + docker rm -f (ok)
        let mock = Arc::new(MockSshRunner::new(vec![
            err_response(), // attempt 1: run fails
            ok_response(),  // attempt 1: rm cleanup
            ok_response(),  // attempt 2: run succeeds
            ok_response(),  // attempt 2: rm cleanup
        ]));
        let config = make_config("alpine", "check.sh", None, 2, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(
            result.healthy,
            "expected healthy on second attempt, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_network_flag_included_in_command() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
        let config = make_config("alpine", "true", Some("mynet"), 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        runner.check().await.unwrap();
        let recorded = mock.recorded_calls();
        // calls[0] is docker run; calls[1] is docker rm -f from explicit cleanup.
        let (_host, _user, ssh_cmd) = &recorded[0];
        assert!(
            ssh_cmd.contains("--network") && ssh_cmd.contains("mynet"),
            "expected --network mynet in ssh args, got: {ssh_cmd}"
        );
    }

    #[tokio::test]
    async fn test_no_network_flag_when_not_configured() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        runner.check().await.unwrap();
        let recorded = mock.recorded_calls();
        let (_host, _user, ssh_cmd) = &recorded[0];
        assert!(
            !ssh_cmd.contains("--network"),
            "expected no --network in ssh args, got: {ssh_cmd}"
        );
    }

    #[tokio::test]
    async fn test_failure_message_contains_failed() {
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), ok_response()]));
        let config = make_config("alpine", "false", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("failed"),
            "expected 'failed' in message, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_start_period_zero_no_sleep() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(result.healthy);
    }

    #[tokio::test]
    async fn test_duration_is_non_negative() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(result.duration_seconds >= 0.0);
    }

    #[tokio::test]
    async fn test_container_name_in_command() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        runner.check().await.unwrap();
        let recorded = mock.recorded_calls();
        let (_host, _user, run_cmd) = &recorded[0];
        assert!(
            run_cmd.contains("--name"),
            "expected --name in docker run command: {run_cmd}"
        );
        assert!(
            run_cmd.contains("--stop-timeout"),
            "expected --stop-timeout in docker run command: {run_cmd}"
        );
    }

    /// THE SIDECARGUARD FIX TEST:
    /// Verify that `docker rm -f` is issued even when the probe loop returns an
    /// error (unhealthy). This is the key correctness guarantee of the async
    /// explicit-cleanup design vs. the sync deployer's Drop-based cleanup.
    #[tokio::test]
    async fn test_docker_rm_f_called_on_error() {
        // docker run fails (retries=1) → cleanup must issue docker rm -f.
        // 1 docker run + 1 docker rm -f = 2 SSH calls.
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), ok_response()]));
        let config = make_config("alpine", "false", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        let recorded = mock.recorded_calls();
        // calls[0] = docker run (failed), calls[1] = docker rm -f (from explicit cleanup).
        assert_eq!(
            recorded.len(),
            2,
            "expected 2 SSH calls (docker run + docker rm -f), got {}",
            recorded.len()
        );
        let (_host, _user, rm_cmd) = &recorded[1];
        assert!(
            rm_cmd.contains("docker rm -f") || rm_cmd.contains("rm -f"),
            "expected 'docker rm -f' in cleanup command: {rm_cmd}"
        );
    }

    #[tokio::test]
    async fn test_docker_rm_f_called_on_success() {
        // Happy path: docker run succeeds → cleanup still issues docker rm -f.
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(result.healthy);
        let recorded = mock.recorded_calls();
        assert_eq!(
            recorded.len(),
            2,
            "expected 2 SSH calls (docker run + docker rm -f), got {}",
            recorded.len()
        );
        let (_host, _user, rm_cmd) = &recorded[1];
        assert!(
            rm_cmd.contains("docker rm -f") || rm_cmd.contains("rm -f"),
            "expected 'docker rm -f' in cleanup command: {rm_cmd}"
        );
    }

    /// The most critical SidecarGuard fix test:
    /// Verify cleanup_sidecar IS issued when run_probe_loop returns Err.
    /// Even if the probe itself errs, cleanup must run before the error is
    /// propagated — the runner must never leak a running sidecar container.
    #[tokio::test]
    async fn test_cleanup_sidecar_called_even_when_probe_errors() {
        // We simulate a failure: docker run fails, then docker rm -f succeeds.
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), ok_response()]));
        let config = make_config("alpine", "false", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();

        assert!(!result.healthy, "probe should be unhealthy");

        let recorded = mock.recorded_calls();
        // Exactly 2 calls: 1 run + 1 rm-f.
        assert_eq!(
            recorded.len(),
            2,
            "cleanup_sidecar must have been called: expected 2 SSH calls, got {}",
            recorded.len()
        );

        let (_h, _u, rm_cmd) = &recorded[1];
        assert!(
            rm_cmd.contains("rm -f"),
            "second call must be docker rm -f, got: {rm_cmd}"
        );
    }

    #[tokio::test]
    async fn test_timeout_enforced_when_deadline_exceeded() {
        // timeout=0 puts the deadline in the past at loop entry.
        let responses: Vec<_> = (0..10).map(|_| err_response()).collect();
        let mock = Arc::new(MockSshRunner::new(responses));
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
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy, "expected unhealthy on timeout");
        assert!(
            result.message.to_lowercase().contains("timeout"),
            "expected 'timeout' in message, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_retries_exhausted_before_timeout_reports_attempts() {
        // timeout=30, retries=2, interval=0 → retries run out well before deadline.
        // 2 docker run + 2 docker rm-f = 4 SSH calls.
        let mock = Arc::new(MockSshRunner::new(vec![
            err_response(), // attempt 1: docker run
            ok_response(),  // attempt 1: docker rm -f (cleanup)
            err_response(), // attempt 2: docker run
            ok_response(),  // attempt 2: docker rm -f (cleanup)
        ]));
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
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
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

    #[tokio::test]
    async fn test_sidecar_container_name_format() {
        let name = sidecar_container_name("my-registry.io/app:latest");
        assert!(
            name.starts_with("hc-"),
            "name should start with 'hc-': {name}"
        );
        assert!(
            name.chars().all(|c| c.is_alphanumeric() || c == '-'),
            "name contains unexpected characters: {name}"
        );
    }

    #[tokio::test]
    async fn test_retries_zero_clamped_runs_once_unhealthy() {
        // retries=0 clamped to 1: 1 docker run (err) + 1 docker rm-f.
        let mock = Arc::new(MockSshRunner::new(vec![err_response(), ok_response()]));
        let config = make_config("alpine", "false", None, 0, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(
            !result.healthy,
            "retries=0 should report unhealthy after one probe"
        );
        assert_eq!(
            mock.recorded_calls().len(),
            2,
            "expected 2 SSH calls (1 docker run + 1 docker rm-f) when retries=0 is clamped"
        );
    }

    #[tokio::test]
    async fn test_each_retry_uses_unique_container_name() {
        // retries=2: two docker run calls should use different --name values.
        let mock = Arc::new(MockSshRunner::new(vec![
            err_response(), // attempt 1: docker run
            ok_response(),  // attempt 1: docker rm -f
            err_response(), // attempt 2: docker run
            ok_response(),  // attempt 2: docker rm -f
        ]));
        let config = make_config("alpine", "false", None, 2, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        runner.check().await.unwrap();

        let recorded = mock.recorded_calls();
        let (_h, _u, run1) = &recorded[0];
        let (_h, _u, run2) = &recorded[2];

        assert!(
            run1.contains("--name"),
            "attempt 1 run missing --name: {run1}"
        );
        assert!(
            run2.contains("--name"),
            "attempt 2 run missing --name: {run2}"
        );

        fn extract_name(cmd: &str) -> Option<&str> {
            let parts: Vec<&str> = cmd.split_whitespace().collect();
            parts
                .iter()
                .position(|&p| p == "--name")
                .and_then(|i| parts.get(i + 1))
                .copied()
        }
        let name1 = extract_name(run1).expect("no --name in attempt 1");
        let name2 = extract_name(run2).expect("no --name in attempt 2");
        assert_ne!(
            name1, name2,
            "retry attempts must use different container names, got same: {name1}"
        );
    }

    #[tokio::test]
    async fn test_no_evidence_on_success() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();
        assert!(result.healthy);
        assert!(
            result.evidence.is_none(),
            "evidence must be None on success"
        );
    }

    #[tokio::test]
    async fn test_start_period_capped_at_timeout() {
        // start_period=60 with timeout=1: the sleep must be capped.
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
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
        let runner = make_runner(Arc::clone(&mock), config);
        let wall_start = std::time::Instant::now();
        let _result = runner.check().await.unwrap();
        let elapsed = wall_start.elapsed().as_secs_f64();

        // Allow generous headroom (3 s) to avoid flakiness on slow CI.
        assert!(
            elapsed < 3.0,
            "start_period=60 should have been capped by timeout=1, took {elapsed:.2}s"
        );
    }

    /// FIX 2 (SIDECAR-3) + SidecarGuard cleanup-on-error guarantee:
    ///
    /// When the SSH runner returns `SshError::Connection` on the probe call
    /// (after `docker run` start), `check()` must:
    /// (a) return `Err` (transport failure, not `Ok(unhealthy)`), AND
    /// (b) still issue `docker rm -f <name>` before propagating the error.
    #[tokio::test]
    async fn test_ssh_connection_error_propagates_as_err_with_cleanup() {
        // Sequence:
        //   call 0: docker run → SshError::Connection  (probe fails with transport error)
        //   call 1: docker rm -f → ok (cleanup must still run)
        let mock = Arc::new(MockSshRunner::new(vec![
            connection_err_response(), // probe: SSH connection lost
            ok_response(),             // cleanup: docker rm -f
        ]));
        let config = make_config("alpine", "check.sh", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);

        // (a) check() must return Err, not Ok(unhealthy).
        let result = runner.check().await;
        assert!(
            result.is_err(),
            "expected Err on SshError::Connection, got Ok: {:?}",
            result
        );

        // (b) cleanup (docker rm -f) must have been issued — exactly 2 SSH calls.
        let recorded = mock.recorded_calls();
        assert_eq!(
            recorded.len(),
            2,
            "expected 2 SSH calls (docker run + docker rm -f cleanup), got {}",
            recorded.len()
        );
        let (_h, _u, rm_cmd) = &recorded[1];
        assert!(
            rm_cmd.contains("docker rm -f") || rm_cmd.contains("rm -f"),
            "second SSH call must be docker rm -f cleanup, got: {rm_cmd}"
        );
    }

    /// Regression: a probe whose SSH runner returns `SshError::RemoteExit { code: 7, .. }`
    /// must produce evidence with `exit_code == Some(7)` and `healthy == false`.
    /// Prior to the fix the exit code was lost when `SshError` was converted to a plain
    /// `DeployError::Ssh(String)`, leaving `exit_code: None` in the report evidence.
    #[tokio::test]
    async fn test_probe_exit_code_preserved_in_evidence() {
        // Probe returns code=7; cleanup rm -f returns ok.
        let mock = Arc::new(MockSshRunner::new(vec![
            Err(SshError::RemoteExit {
                node: "test-host".to_string(),
                code: 7,
                stderr: "probe failed with code 7".to_string(),
            }),
            ok_response(), // docker rm -f cleanup
        ]));
        let config = make_config("alpine", "exit 7", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        let result = runner.check().await.unwrap();

        assert!(
            !result.healthy,
            "probe with non-zero exit must be unhealthy"
        );
        let evidence = result
            .evidence
            .expect("evidence must be present when probe fails");
        assert_eq!(
            evidence.exit_code,
            Some(7),
            "evidence.exit_code must be Some(7), got: {:?}",
            evidence.exit_code
        );
    }

    /// Verify that `docker rm -f` (the rm command) references the same container name
    /// used in the preceding `docker run --name` command (shlex quoting test).
    #[tokio::test]
    async fn test_docker_rm_f_uses_correct_container_name() {
        let mock = Arc::new(MockSshRunner::new(vec![ok_response(), ok_response()]));
        let config = make_config("alpine", "true", None, 1, 0, 0);
        let runner = make_runner(Arc::clone(&mock), config);
        runner.check().await.unwrap();

        let recorded = mock.recorded_calls();
        assert_eq!(recorded.len(), 2, "expected 2 SSH calls");

        let (_h, _u, run_cmd) = &recorded[0];
        let (_h, _u, rm_cmd) = &recorded[1];

        // Extract the container name from --name in the run command.
        let parts: Vec<&str> = run_cmd.split_whitespace().collect();
        let container_name = parts
            .iter()
            .position(|&p| p == "--name")
            .and_then(|i| parts.get(i + 1))
            .copied()
            .expect("--name not found in docker run command");

        // The rm -f command must reference this container name.
        assert!(
            rm_cmd.contains(container_name),
            "docker rm -f command must contain the container name '{container_name}', got: {rm_cmd}"
        );
        assert!(
            rm_cmd.contains("docker rm -f") || rm_cmd.contains("rm -f"),
            "expected 'docker rm -f' in cleanup command: {rm_cmd}"
        );
    }

    // ---- RemoteCmd shell-injection regression tests ---------------------------

    /// Regression: a malicious image name (containing shell metacharacters) must
    /// appear as a single quoted token in the built docker run command, not as
    /// bare shell syntax that could execute arbitrary commands.
    #[test]
    fn sidecar_run_cmd_quotes_malicious_image() {
        use hlctrl_core::remote_cmd::RemoteCmd;

        let image = "x; touch /tmp/pwned";
        let command = "echo ok";
        let container_name = "hc-test-0";
        let network: Option<&str> = None;

        // Replicate the RemoteCmd builder logic from run_probe_loop.
        let mut cmd_builder = RemoteCmd::new("docker")
            .unwrap()
            .push_literal(frag!("run --rm --name"))
            .arg(container_name)
            .unwrap()
            .push_literal(frag!("--stop-timeout"))
            .push_literal(frag!("10"));

        if let Some(net) = network {
            cmd_builder = cmd_builder
                .push_literal(frag!("--network"))
                .arg(net)
                .unwrap();
        }

        let built = cmd_builder
            .arg(image)
            .unwrap()
            .push_literal(frag!("sh -c"))
            .arg(command)
            .unwrap()
            .build();

        assert!(
            built.contains("'x; touch /tmp/pwned'"),
            "malicious image must be single-quoted; got: {built:?}"
        );
        // The unquoted form would have the bare image token `x` followed by
        // a shell semicolon, like `... 10 x; touch ...`.
        assert!(
            !built.contains("10 x;"),
            "bare (unquoted) semicolon from image name must not appear; got: {built:?}"
        );
    }

    /// Regression: a malicious shell command string must be quoted so it is
    /// passed as a single argument to `sh -c`, not interpreted as separate tokens.
    #[test]
    fn sidecar_run_cmd_quotes_malicious_command() {
        use hlctrl_core::remote_cmd::RemoteCmd;

        let image = "myrepo/healthcheck:latest";
        let command = "curl http://localhost/health; touch /tmp/pwned";
        let container_name = "hc-test-1";

        let built = RemoteCmd::new("docker")
            .unwrap()
            .push_literal(frag!("run --rm --name"))
            .arg(container_name)
            .unwrap()
            .push_literal(frag!("--stop-timeout"))
            .push_literal(frag!("10"))
            .arg(image)
            .unwrap()
            .push_literal(frag!("sh -c"))
            .arg(command)
            .unwrap()
            .build();

        assert!(
            built.contains("'curl http://localhost/health; touch /tmp/pwned'"),
            "malicious command must be single-quoted; got: {built:?}"
        );
        assert!(
            !built.contains("-c curl"),
            "sh -c must not be followed by bare unquoted command tokens; got: {built:?}"
        );
    }

    /// Fix 2-N1: a `run_remote` call that hangs past the overall deadline must
    /// be aborted by `tokio::time::timeout` and return a non-healthy timeout
    /// result instead of hanging indefinitely.
    ///
    /// Uses paused tokio time so the test finishes instantly without actually
    /// waiting for a real sleep.  Mirrors the `test_per_probe_timeout_fires_on_hung_run_remote`
    /// test in `command_host_hc.rs`.
    #[tokio::test(start_paused = true)]
    async fn test_per_probe_timeout_fires_on_hung_run_remote() {
        use hlctrl_core::ssh::SshOutput;

        struct HangingRunner;

        #[async_trait::async_trait]
        impl SshRunner for HangingRunner {
            async fn run_remote(
                &self,
                _host: &str,
                _user: &str,
                _command: &RemoteCmd,
            ) -> std::result::Result<SshOutput, SshError> {
                // Sleep for 1 hour — should be cancelled by the per-probe timeout.
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(SshOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                })
            }
        }

        let config = SidecarHealthcheck {
            image: "alpine".to_string(),
            command: "check.sh".to_string(),
            network: None,
            timeout: 5,
            retries: 3,
            interval: 0,
            start_period: 0,
            service: None,
        };

        let hc_runner = Arc::new(SidecarHealthcheckRunner::new(
            config,
            Arc::new(HangingRunner) as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
            "/app".to_string(),
        ));

        let task = tokio::spawn(async move { hc_runner.check().await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;

        let result = task
            .await
            .expect("task panicked")
            .expect("check() must return Ok even on timeout");

        assert!(!result.healthy, "hung probe must be reported as Unhealthy");
        assert!(
            result.message.to_lowercase().contains("timeout")
                || result.message.to_lowercase().contains("timed out"),
            "message must mention timeout, got: {}",
            result.message
        );
    }
}
