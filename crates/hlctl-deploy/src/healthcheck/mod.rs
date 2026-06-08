//! Healthcheck subsystem (async).
//!
//! Provides the [`Healthcheck`] trait, [`HealthcheckResult`], evidence types,
//! and the [`create_healthcheck`] factory function.  The four concrete runners
//! live in their own submodules.

pub mod command_container_hc;
pub mod command_host_hc;
pub mod docker_hc;
pub mod sidecar_hc;

use std::sync::Arc;

use async_trait::async_trait;

use crate::config::HealthcheckConfig;
use crate::error::DeployError;
use hlctl_core::ssh::SshRunner;

// --- Evidence capture constants ---

/// Maximum bytes to retain from a probe's stdout or stderr.
pub(crate) const MAX_PROBE_BYTES: usize = 4096;
/// Maximum bytes to retain from container logs.
pub(crate) const MAX_LOG_BYTES: usize = 4096;
/// Maximum bytes to retain from a single Docker health-log entry.
pub(crate) const MAX_HEALTH_ENTRY_BYTES: usize = 512;
/// Number of log tail lines to fetch from a container.
pub(crate) const LOG_TAIL_LINES: usize = 50;

/// Truncate `s` to at most `max` bytes on a valid UTF-8 character boundary.
///
/// When truncation occurs the string `"… (truncated)"` is appended so readers
/// know they are seeing a partial value.  Returns an owned copy of the original
/// string unchanged when it fits within `max` bytes.
pub(crate) fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    // Walk back from `max` until we land on a char boundary.
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… (truncated)", &s[..end])
}

/// Rich evidence captured during a single healthcheck probe attempt.
///
/// All fields are `Option` so that only relevant evidence is serialised — a
/// Docker-based healthcheck will not produce `command` output while a
/// command-based one will not produce `container_logs`.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct CheckEvidence {
    /// The exact command string sent to the remote host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Exit code of the remote probe command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Captured stdout from the probe (truncated to [`MAX_PROBE_BYTES`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    /// Captured stderr from the probe (truncated to [`MAX_PROBE_BYTES`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    /// Tail of `docker logs` output for the relevant container.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_logs: Option<String>,
    /// Last entry from the Docker health-log (`docker inspect .State.Health.Log`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_log: Option<String>,
    /// Docker network the sidecar container was attached to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// Append last-probe stderr to a timeout message when it is non-empty.
///
/// Keeps the primary message intact and appends the stderr on a new line
/// so existing tests that check for specific substrings are not broken.
pub(crate) fn timeout_message(base: &str, last_error: &str) -> String {
    if last_error.is_empty() {
        base.to_string()
    } else {
        format!("{base}\nLast probe output: {last_error}")
    }
}

/// Extract the probe stderr from a `DeployError` for inclusion in failure
/// messages.
///
/// For `DeployError::Ssh`, the string payload already contains the message
/// from the SSH error (since `SshError` is converted to `String` on the way
/// in via `From<SshError>`). We just return it trimmed. For other variants we
/// fall back to the full `to_string()` representation.
pub(crate) fn probe_stderr(e: &DeployError) -> String {
    e.to_string()
}

/// Extract stdout, stderr, and exit code from a probe error.
///
/// Because `DeployError::Ssh` stores a plain string (the `From<SshError>`
/// conversion), we cannot recover structured fields. We return:
/// - `stdout`: `None`
/// - `stderr`: `Some(e.to_string())`
/// - `exit_code`: `None` (not recoverable from string)
///
/// This is intentionally conservative: the full error text is surfaced as
/// stderr so the operator still sees it in `CheckEvidence`.
pub(crate) fn probe_evidence(e: &DeployError) -> (Option<String>, Option<String>, Option<i32>) {
    (None, Some(e.to_string()), None)
}

/// Build a [`CheckEvidence`] from last-probe data shared by the command-based
/// runners (command-host, command-container, sidecar).
///
/// Returns `None` when stdout, stderr, and exit_code are all absent so that a
/// trivially empty result emits no `evidence` key. `network` is sidecar-only and
/// is passed as `None` by the host/container runners. Callers are expected to
/// have already truncated `stdout`/`stderr` to [`MAX_PROBE_BYTES`].
pub(crate) fn build_probe_evidence(
    command: &str,
    stdout: Option<&str>,
    stderr: Option<&str>,
    exit_code: Option<i32>,
    network: Option<&str>,
) -> Option<CheckEvidence> {
    if stdout.is_none() && stderr.is_none() && exit_code.is_none() {
        return None;
    }
    Some(CheckEvidence {
        command: Some(command.to_string()),
        exit_code,
        stdout: stdout.map(|s| s.to_string()),
        stderr: stderr.map(|s| s.to_string()),
        network: network.map(|s| s.to_string()),
        ..Default::default()
    })
}

/// Result from a single healthcheck invocation.
#[derive(Debug)]
pub struct HealthcheckResult {
    pub healthy: bool,
    pub message: String,
    pub duration_seconds: f64,
    pub evidence: Option<CheckEvidence>,
}

/// Async healthcheck trait.
///
/// Implementors run one logical healthcheck (polling included) and return a
/// [`HealthcheckResult`] on success or propagate a fatal [`DeployError`] for
/// transport failures that should not be silently retried.
#[async_trait]
pub trait Healthcheck: Send + Sync {
    async fn check(&self) -> Result<HealthcheckResult, DeployError>;
}

/// Factory: create a boxed [`Healthcheck`] for the given config.
///
/// `runner` is an `Arc<dyn SshRunner>` shared by all async callers.
/// `host` / `user` are the SSH target credentials.
/// `compose_dir` is the remote directory containing `docker-compose.yml`.
/// `target_service` scopes a Docker healthcheck to a single service; `None`
/// checks all services listed in `services`.
/// `services` is the list of services defined for this project.
pub fn create_healthcheck<'a>(
    config: &'a HealthcheckConfig,
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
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
                runner,
                host,
                user,
                compose_dir.to_string(),
                svc_list,
            ))
        }
        HealthcheckConfig::Sidecar(hc) => Box::new(sidecar_hc::SidecarHealthcheckRunner::new(
            hc.clone(),
            runner,
            host,
            user,
            compose_dir.to_string(),
        )),
        HealthcheckConfig::CommandHost(hc) => Box::new(
            command_host_hc::CommandHostHealthcheckRunner::new(hc.clone(), runner, host, user),
        ),
        HealthcheckConfig::CommandContainer(hc) => Box::new(
            command_container_hc::CommandContainerHealthcheckRunner::new(
                hc.clone(),
                runner,
                host,
                user,
                compose_dir.to_string(),
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- truncate_bytes tests ---

    #[test]
    fn test_truncate_bytes_no_op_under_limit() {
        let s = "hello world";
        let result = truncate_bytes(s, 100);
        assert_eq!(result, s, "short string must be returned unchanged");
    }

    #[test]
    fn test_truncate_bytes_no_op_exactly_at_limit() {
        let s = "abc";
        let result = truncate_bytes(s, 3);
        assert_eq!(result, s, "string exactly at limit must not be truncated");
    }

    #[test]
    fn test_truncate_bytes_ascii_truncation_includes_marker() {
        let s = "a".repeat(100);
        let result = truncate_bytes(&s, 50);
        assert!(
            result.contains("… (truncated)"),
            "truncated string must contain the truncation marker, got: {result}"
        );
        assert!(
            result.len() < 100,
            "truncated string must be shorter than original"
        );
    }

    #[test]
    fn test_truncate_bytes_multibyte_boundary_safety() {
        // "é" is 2 bytes (0xC3 0xA9). Build a string where truncating at a byte
        // boundary that falls inside the second byte of "é" would panic on a
        // naive slice. The function must land on a valid char boundary instead.
        let s = format!("{}é{}", "a".repeat(3), "b".repeat(10));
        // max=4 lands inside "é" (bytes 3 and 4). Must not panic.
        let result = truncate_bytes(&s, 4);
        assert!(
            result.contains("… (truncated)"),
            "multibyte boundary truncation must include marker, got: {result}"
        );
    }

    // --- probe_evidence tests (adapted for DeployError::Ssh(String)) ---

    #[test]
    fn test_probe_evidence_returns_message_as_stderr() {
        let e = DeployError::Ssh("command failed exit 1".to_string());
        let (out, err, code) = probe_evidence(&e);
        assert!(out.is_none(), "stdout must be None (not recoverable)");
        assert!(err.is_some(), "stderr must be Some with the error message");
        assert!(
            err.unwrap().contains("command failed"),
            "stderr must contain the error text"
        );
        assert!(code.is_none(), "exit_code must be None (not recoverable)");
    }

    #[test]
    fn test_probe_evidence_other_error_has_message() {
        let e = DeployError::Docker("docker failure".to_string());
        let (out, err, code) = probe_evidence(&e);
        assert!(out.is_none(), "non-SSH error must have no stdout");
        assert!(
            err.is_some(),
            "non-SSH error must have Some(message) for stderr"
        );
        assert!(
            err.unwrap().contains("docker failure"),
            "non-SSH error message must contain the original text"
        );
        assert!(code.is_none(), "non-SSH error must have no exit code");
    }

    // --- build_probe_evidence tests ---

    #[test]
    fn test_build_probe_evidence_all_absent_returns_none() {
        let result = build_probe_evidence("cmd", None, None, None, None);
        assert!(result.is_none());
    }

    #[test]
    fn test_build_probe_evidence_with_stderr_returns_some() {
        let result = build_probe_evidence("my-cmd", None, Some("some error"), None, None);
        assert!(result.is_some());
        let ev = result.unwrap();
        assert_eq!(ev.command.as_deref(), Some("my-cmd"));
        assert_eq!(ev.stderr.as_deref(), Some("some error"));
        assert!(ev.stdout.is_none());
        assert!(ev.exit_code.is_none());
    }

    #[test]
    fn test_build_probe_evidence_network_field() {
        let result = build_probe_evidence("cmd", None, Some("err"), Some(1), Some("mynet"));
        let ev = result.unwrap();
        assert_eq!(ev.network.as_deref(), Some("mynet"));
        assert_eq!(ev.exit_code, Some(1));
    }
}
