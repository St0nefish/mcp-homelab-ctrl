//! Docker native-healthcheck runner (async).
//!
//! Polls `docker compose ps -q` then `docker inspect` in a loop until all
//! containers with a `HEALTHCHECK` directive report `healthy`, or the
//! configured timeout expires.

use hlctrl_core::frag;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::SshRunner;

use crate::config::DockerHealthcheck;
use crate::error::DeployError;
use crate::output;

use super::{
    CheckEvidence, Healthcheck, HealthcheckResult, LOG_TAIL_LINES, MAX_HEALTH_ENTRY_BYTES,
    MAX_LOG_BYTES, truncate_bytes,
};

pub struct DockerHealthcheckRunner {
    config: DockerHealthcheck,
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    compose_dir: String,
    services: Vec<String>,
}

impl DockerHealthcheckRunner {
    pub fn new(
        config: DockerHealthcheck,
        runner: Arc<dyn SshRunner>,
        host: String,
        user: String,
        compose_dir: String,
        services: Vec<String>,
    ) -> Self {
        Self {
            config,
            runner,
            host,
            user,
            compose_dir,
            services,
        }
    }

    /// Fetch all Docker health-log entries for each container in `names`.
    ///
    /// Runs `docker inspect --format='{{json .State.Health}}' <name>` on the
    /// remote host, collects every entry in `Health.Log`, truncates each
    /// entry's Output to [`MAX_HEALTH_ENTRY_BYTES`] bytes, and returns a
    /// human-readable multi-line string (one entry per line, prefixed with the
    /// container name). Returns an empty string on any error so that a
    /// transient SSH failure never masks the primary timeout message.
    async fn fetch_health_log_entries(&self, names: &[String]) -> String {
        if names.is_empty() {
            return String::new();
        }

        let mut lines = Vec::new();
        for name in names {
            // FINDING 422: shlex::try_quote only fails for strings containing null bytes.
            // Docker container names are validated to be alphanumeric + [_.-] and cannot
            // contain null bytes, so this error path is unreachable in practice.
            // This is a diagnostic helper (returns String, not Result) so we cannot
            // propagate errors; skipping an unquotable name is the correct behavior here.
            let Ok(cmd) = RemoteCmd::new("docker").and_then(|c| {
                c.push_literal(frag!("inspect"))
                    .push_literal(frag!("--format='{{json .State.Health}}'"))
                    .arg(name)
            }) else {
                continue;
            };
            let Ok(output) = self.runner.run_remote(&self.host, &self.user, &cmd).await else {
                continue;
            };
            // Parse {"Status":...,"Log":[{"Output":"..."},...]}
            let health: serde_json::Value = match serde_json::from_str(&output.stdout) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let log_entries = health
                .pointer("/Log")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            for entry in &log_entries {
                // A healthcheck's captured `Output` is free-form text destined
                // only for an operator-facing message, never for a comparison
                // or a remote command. Trimming it is presentation, not
                // parsing: nothing downstream can be misled by the bytes lost.
                let entry_output = entry
                    .get("Output")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if entry_output.is_empty() {
                    continue;
                }
                // Truncate each entry to MAX_HEALTH_ENTRY_BYTES on a valid UTF-8 boundary.
                let truncated = truncate_bytes(entry_output, MAX_HEALTH_ENTRY_BYTES);
                lines.push(format!("  [{name}] {truncated}"));
            }
        }

        lines.join("\n")
    }

    /// Fetch the last `LOG_TAIL_LINES` lines of `docker logs` for each
    /// container in `names`, concatenated into a single string (truncated to
    /// `MAX_LOG_BYTES`).
    ///
    /// Returns an empty string on any error so that transient SSH failures
    /// never mask the primary failure message.
    async fn fetch_container_logs(&self, names: &[String]) -> Option<String> {
        if names.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        for name in names {
            // FINDING 422: same as fetch_health_log_entries — shlex::try_quote only fails
            // for null bytes, which cannot appear in Docker container names. Unreachable in
            // practice; skipping is correct for this best-effort diagnostic helper.
            let Ok(cmd) = RemoteCmd::new("docker").and_then(|c| {
                Ok(c.push_literal(frag!("logs --tail"))
                    .arg(&LOG_TAIL_LINES.to_string())?
                    .push_literal(frag!("--timestamps"))
                    .arg(name)?
                    .push_literal(frag!("2>&1")))
            }) else {
                continue;
            };
            let Ok(output) = self.runner.run_remote(&self.host, &self.user, &cmd).await else {
                continue;
            };
            // `docker logs` output is a diagnostic snippet pasted into a
            // failure message. It is displayed, never parsed or compared, so
            // trimming it is presentation. The blank check is the same test:
            // a log that is only whitespace carries nothing worth showing.
            if output.stdout.trim().is_empty() {
                continue;
            }
            let snippet = truncate_bytes(output.stdout.trim(), MAX_LOG_BYTES);
            parts.push(format!("[{name}]\n{snippet}"));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("\n"))
        }
    }

    /// Returns the health statuses of all compose containers.
    ///
    /// Returns `Err` when the SSH command itself fails (network blip, etc.).
    /// Returns `Ok(empty map)` when `docker compose ps -q` succeeds but lists
    /// no container IDs — that is the legitimate "project has no containers"
    /// case.
    pub(crate) async fn get_health_statuses(
        &self,
    ) -> Result<std::collections::HashMap<String, (String, bool, String)>, DeployError> {
        let names_cmd = RemoteCmd::new("docker")
            .map_err(DeployError::from)?
            .push_literal(frag!("compose ps -q"))
            .in_dir(&self.compose_dir)
            .map_err(DeployError::from)?;
        // Propagate SSH errors instead of silently returning an empty map.
        let output = self
            .runner
            .run_remote(&self.host, &self.user, &names_cmd)
            .await?;

        // Rows come from `str::lines()` verbatim; the filter drops blank rows
        // only, it does not strip the rows it keeps.
        let ids: Vec<&str> = output
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        if ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }

        // Chunk into groups of 20 to avoid ARG_MAX on large stacks.
        const INSPECT_CHUNK_SIZE: usize = 20;
        let mut containers: Vec<serde_json::Value> = Vec::new();
        for chunk in ids.chunks(INSPECT_CHUNK_SIZE) {
            let inspect_cmd = RemoteCmd::new("docker")
                .map_err(DeployError::from)?
                .push_literal(frag!("inspect"))
                .args(chunk.iter().copied())
                .map_err(DeployError::from)?;
            let inspect_output = self
                .runner
                .run_remote(&self.host, &self.user, &inspect_cmd)
                .await?;
            let chunk_containers: Vec<serde_json::Value> =
                serde_json::from_str(&inspect_output.stdout).map_err(|e| {
                    DeployError::Docker(format!("docker inspect produced invalid JSON: {e}"))
                })?;
            containers.extend(chunk_containers);
        }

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

            // Warn when a container has no compose service label and filtering
            // is active — the container will be excluded silently otherwise.
            if service.is_empty() && !self.services.is_empty() {
                output::log_warn(&format!(
                    "Container '{name}' has no com.docker.compose.service label \
                     and will be excluded by service filter {:?}",
                    self.services
                ));
            }

            // `HEALTHCHECK NONE` is represented as {"Test": ["NONE"]} in the
            // Docker inspect JSON. The Healthcheck key exists but the container
            // can never become healthy. Treat it as has_healthcheck=false so it
            // is skipped.
            let has_healthcheck = {
                let hc = container.pointer("/Config/Healthcheck");
                match hc {
                    None => false,
                    Some(hc_val) => {
                        let is_none_directive = hc_val
                            .pointer("/Test")
                            .and_then(|t| t.as_array())
                            .map(|arr| {
                                arr.first()
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.eq_ignore_ascii_case("NONE"))
                                    .unwrap_or(false)
                            })
                            .unwrap_or(false);
                        !is_none_directive
                    }
                }
            };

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

        Ok(result)
    }
}

#[async_trait]
impl Healthcheck for DockerHealthcheckRunner {
    async fn check(&self) -> Result<HealthcheckResult, DeployError> {
        output::log_step("Checking container health (docker healthcheck)...");
        let start = Instant::now();
        let timeout = Duration::from_secs(self.config.timeout);
        let interval = Duration::from_secs(self.config.interval);
        let mut checked_count = 0;
        let mut last_unhealthy = Vec::new();
        // Track container names that were unhealthy on the last poll, used to
        // fetch probe output when we time out.
        let mut last_unhealthy_names: Vec<String> = Vec::new();
        // Track whether `docker compose ps -q` has ever returned at least one
        // container ID. A zero-ID response on the first poll means containers
        // haven't started yet (image pull, slow start). We must keep polling
        // rather than immediately declaring the deploy healthy because no IDs
        // appeared.
        let mut ever_seen_any_containers = false;
        // Track whether a TARGET container (matching the services filter, or any container
        // when no filter is active) was ever present in a `filtered` result.  Unlike
        // `ever_seen_any_containers` — which fires on ANY container and is used only for
        // the unfiltered "keep polling until something appears" guard — this flag is the
        // discriminator for the filter-aware crash-detection path:
        //   • ever_seen_target_container=false → target services have never appeared yet
        //     → keep waiting (don't declare crash).
        //   • ever_seen_target_container=true  → a target container was visible, then
        //     the filtered list went empty → crash/OOM-kill/non-zero exit.
        let mut ever_seen_target_container = false;
        // Track whether any healthcheck container ever reported status="healthy".
        // Used to distinguish two empty-list scenarios:
        //   (a) container appeared, entered "starting", then crashed/was removed before
        //       becoming healthy → false positive if we return healthy here; must be
        //       healthy:false with a "disappeared before becoming healthy" message.
        //   (b) container reached "healthy" and was then scaled down / replaced → the
        //       deploy succeeded; healthy:true is correct.
        let mut ever_seen_healthy = false;

        let deadline = start + timeout;

        while start.elapsed() < timeout {
            // Record when this poll started so we can sleep the *remainder* of
            // the interval rather than a full interval on top of ssh round-trip.
            let next_check_at = Instant::now() + interval;

            // Wrap the remote call in a per-probe timeout so a hung `run_remote`
            // (one that never returns) cannot stall the deploy past the overall
            // deadline.  `remaining` is the time left until the deadline; if it
            // is already zero the saturating subtraction yields Duration::ZERO
            // and tokio::time::timeout returns Elapsed immediately.
            let remaining = deadline.saturating_duration_since(Instant::now());
            let probe_result = tokio::time::timeout(remaining, self.get_health_statuses()).await;

            let statuses = match probe_result {
                // The per-probe timeout fired before get_health_statuses returned —
                // treat this as an SSH/command error consistent with the existing
                // error handling: log and exit the loop immediately (the overall
                // deadline has been reached).
                Err(_elapsed) => {
                    output::log_warn(
                        "Docker healthcheck probe timed out waiting for remote response",
                    );
                    break;
                }
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    // SSH/command error — log it and retry until timeout.
                    output::log_warn(&format!("SSH error while polling health status: {e}"));
                    let now = Instant::now();
                    if now < deadline {
                        let sleep_until = next_check_at.min(deadline);
                        if sleep_until > now {
                            tokio::time::sleep(sleep_until - now).await;
                        }
                    }
                    continue;
                }
            };

            // ps returned zero IDs and we've never seen containers — project is
            // still starting up (image pull, slow init). Keep polling.
            if statuses.is_empty() && !ever_seen_any_containers {
                output::log_info("No containers visible yet, waiting...");
                let now = Instant::now();
                if now < deadline {
                    let sleep_until = next_check_at.min(deadline);
                    if sleep_until > now {
                        tokio::time::sleep(sleep_until - now).await;
                    }
                }
                continue;
            }

            // At least one container ID seen — we are now tracking real state.
            if !statuses.is_empty() {
                ever_seen_any_containers = true;
            }

            // Filter by services if specified
            let filtered: std::collections::HashMap<&String, &(String, bool, String)> = statuses
                .iter()
                .filter(|(_, (service, _, _))| {
                    self.services.is_empty() || self.services.contains(service)
                })
                .collect();

            // Capture emptiness before consuming filtered via into_iter().
            let filtered_is_empty = filtered.is_empty();

            // Track whether a TARGET container (matching the services filter, or any
            // container when no filter is active) has ever been visible.  Set here, after
            // `filtered` is built, so it correctly reflects only filter-matching containers.
            if !filtered_is_empty {
                ever_seen_target_container = true;
            }

            // Only care about containers with healthcheck
            let with_healthcheck: Vec<(&String, &(String, bool, String))> = filtered
                .into_iter()
                .filter(|(_, (_, has_hc, _))| *has_hc)
                .collect();

            if with_healthcheck.is_empty() {
                // Distinguish the emptiness scenarios when with_healthcheck is empty.
                //
                // When `filtered_is_empty` is true we have four sub-cases:
                //
                // A. Services filter active, target never appeared yet
                //    (ever_seen_target_container=false):
                //    → keep polling ("Waiting for target services to appear…")
                //
                // B. Target container(s) WAS seen, then the filtered list went empty,
                //    and none ever reached "healthy":
                //    → crash / OOM-kill / non-zero exit → healthy:false IMMEDIATELY.
                //    This applies whether or not a services filter is active:
                //    `ever_seen_target_container` tracks ONLY filter-matching containers
                //    so an unrelated sidecar does NOT trigger this path.
                //
                // C. At least one container previously reached "healthy" (ever_seen_healthy):
                //    → intentional scale-down / rolling replace → healthy:true.
                //
                // D. statuses is non-empty but no container declares HEALTHCHECK
                //    (filtered is non-empty but all have has_healthcheck=false):
                //    → nothing to validate → healthy:true.
                //
                // Evaluation order matters: check crash (B) before the "keep polling" (A)
                // so a filtered container that started then crashed is detected immediately
                // rather than spinning until the overall timeout.
                if filtered_is_empty && ever_seen_target_container && !ever_seen_healthy {
                    // Case B: a target container was seen, then disappeared before
                    // any healthcheck passed (crash, OOM-kill, restart:no exit).
                    let duration = start.elapsed().as_secs_f64();
                    output::log_warn(
                        "Containers disappeared before any healthcheck passed — \
                         possible crash, OOM-kill, or non-zero exit.",
                    );
                    return Ok(HealthcheckResult {
                        healthy: false,
                        message: format!(
                            "Containers disappeared after {duration:.1}s before any \
                             healthcheck passed (crashed or exited before becoming healthy); \
                             last unhealthy: {}",
                            if last_unhealthy.is_empty() {
                                "(none recorded)".to_string()
                            } else {
                                last_unhealthy.join(", ")
                            }
                        ),
                        duration_seconds: duration,
                        evidence: None,
                    });
                }

                // Case A: services filter is active but no target container has appeared yet.
                if filtered_is_empty && !self.services.is_empty() {
                    output::log_info("Waiting for target services to appear...");
                    let now = Instant::now();
                    if now < deadline {
                        let sleep_until = next_check_at.min(deadline);
                        if sleep_until > now {
                            tokio::time::sleep(sleep_until - now).await;
                        }
                    }
                    continue;
                }

                // Also handle the unfiltered "nothing yet" case for consistency —
                // though in practice the top-of-loop `statuses.is_empty() &&
                // !ever_seen_any_containers` guard catches this before we get here.
                // Reaching this point with filtered_is_empty and no filter active means
                // statuses was also empty, which only happens when ever_seen_any_containers
                // is already true (otherwise we continued above). Fall through to:

                // Cases C and D: containers were healthy and scaled down (ever_seen_healthy),
                // OR containers exist but none declare a HEALTHCHECK — nothing to validate.
                return Ok(HealthcheckResult {
                    healthy: true,
                    message: "No containers with healthcheck found".to_string(),
                    duration_seconds: start.elapsed().as_secs_f64(),
                    evidence: None,
                });
            }

            if checked_count == 0 {
                output::log_info(&format!(
                    "Waiting for {} container(s) to be healthy...",
                    with_healthcheck.len()
                ));
                checked_count = with_healthcheck.len();
            }

            // Mark that at least one container reached a confirmed-healthy state.
            // This is used below to distinguish a benign scale-down (container was
            // healthy then removed) from a crash-before-healthy scenario.
            if with_healthcheck
                .iter()
                .any(|(_, (_, _, status))| status == "healthy")
            {
                ever_seen_healthy = true;
            }

            last_unhealthy = with_healthcheck
                .iter()
                .filter(|(_, (_, _, status))| status != "healthy")
                .map(|(name, (_, _, status))| format!("{name}={status}"))
                .collect();

            // Track container names for probe-output fetch on timeout.
            last_unhealthy_names = with_healthcheck
                .iter()
                .filter(|(_, (_, _, status))| status != "healthy")
                .map(|(name, _)| (*name).clone())
                .collect();

            if last_unhealthy.is_empty() {
                let duration = start.elapsed().as_secs_f64();
                output::log_info(&format!("All containers healthy after {duration:.1}s"));
                return Ok(HealthcheckResult {
                    healthy: true,
                    message: format!("All {} containers healthy", with_healthcheck.len()),
                    duration_seconds: duration,
                    evidence: None,
                });
            }

            // Sleep until the next scheduled check, but never past the overall deadline.
            let now = Instant::now();
            if now < deadline {
                let sleep_until = next_check_at.min(deadline);
                if sleep_until > now {
                    tokio::time::sleep(sleep_until - now).await;
                }
            }
        }

        let duration = start.elapsed().as_secs_f64();

        // Fetch all health-log entries for each unhealthy container so the
        // operator can diagnose without manually SSH-ing in.
        let probe_snippet = self.fetch_health_log_entries(&last_unhealthy_names).await;

        let message = if probe_snippet.is_empty() {
            format!(
                "Timeout after {duration:.1}s, unhealthy: {}",
                last_unhealthy.join(", ")
            )
        } else {
            format!(
                "Timeout after {duration:.1}s, unhealthy: {}\nLast probe output:\n{probe_snippet}",
                last_unhealthy.join(", ")
            )
        };

        // Build structured evidence from the last unhealthy probe output and container logs.
        let container_logs = self.fetch_container_logs(&last_unhealthy_names).await;
        let health_log = if probe_snippet.is_empty() {
            None
        } else {
            Some(probe_snippet)
        };
        let evidence = if container_logs.is_some() || health_log.is_some() {
            Some(CheckEvidence {
                container_logs,
                health_log,
                ..Default::default()
            })
        } else {
            None
        };

        Ok(HealthcheckResult {
            healthy: false,
            message,
            duration_seconds: duration,
            evidence,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_core::error::SshError;
    use hlctrl_core::ssh::{MockSshRunner, SshOutput};

    use super::*;

    fn healthy_inspect_json(container_name: &str, service: &str) -> String {
        format!(
            r#"[{{"Name":"/{container_name}","Config":{{"Labels":{{"com.docker.compose.service":"{service}"}},"Healthcheck":{{}}}},"State":{{"Health":{{"Status":"healthy"}}}}}}]"#
        )
    }

    fn no_healthcheck_inspect_json(container_name: &str, service: &str) -> String {
        // No "Healthcheck" key under Config → has_healthcheck = false
        format!(
            r#"[{{"Name":"/{container_name}","Config":{{"Labels":{{"com.docker.compose.service":"{service}"}}}},"State":{{"Health":{{"Status":"none"}}}}}}]"#
        )
    }

    fn ps_response(ids: &str) -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput {
            stdout: format!("{ids}\n"),
            stderr: String::new(),
            exit_code: 0,
        })
    }

    fn inspect_response(json: &str) -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput {
            stdout: json.to_string(),
            stderr: String::new(),
            exit_code: 0,
        })
    }

    fn err_response() -> std::result::Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "test-host".to_string(),
            code: 1,
            stderr: "error".to_string(),
        })
    }

    fn make_runner(responses: Vec<std::result::Result<SshOutput, SshError>>) -> Arc<dyn SshRunner> {
        Arc::new(MockSshRunner::new(responses)) as Arc<dyn SshRunner>
    }

    fn make_hc_runner(
        mock: Arc<dyn SshRunner>,
        config: DockerHealthcheck,
        services: Vec<String>,
    ) -> DockerHealthcheckRunner {
        DockerHealthcheckRunner::new(
            config,
            mock,
            "testhost".to_string(),
            "deploy".to_string(),
            "/app".to_string(),
            services,
        )
    }

    #[tokio::test]
    async fn test_all_healthy() {
        let json = healthy_inspect_json("web_1", "web");
        let mock = make_runner(vec![ps_response("abc123"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[tokio::test]
    async fn test_no_healthcheck_containers() {
        let json = no_healthcheck_inspect_json("web_1", "web");
        let mock = make_runner(vec![ps_response("abc123"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(result.healthy);
        assert!(
            result.message.contains("No containers with healthcheck"),
            "unexpected message: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_timeout_exits_unhealthy() {
        // timeout: 0 → loop condition immediately false, loop never runs.
        let mock = make_runner(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("Timeout"),
            "unexpected message: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_service_filtering_keeps_healthy_filters_unhealthy() {
        // "web" is healthy, "db" is unhealthy. Filter to services=["web"] → result healthy.
        let json = r#"[
              {"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"healthy"}}},
              {"Name":"/db_1","Config":{"Labels":{"com.docker.compose.service":"db"},"Healthcheck":{}},"State":{"Health":{"Status":"unhealthy"}}}
            ]"#.to_string();
        let mock = make_runner(vec![ps_response("abc123 def456"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec!["web".to_string()]);
        let result = runner.check().await.unwrap();
        assert!(
            result.healthy,
            "expected healthy after filtering, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_ssh_error_on_ps_does_not_return_healthy() {
        // SSH error on `docker compose ps -q` must NOT be mistaken for "no containers".
        // With timeout: 0 the loop never runs → exits with healthy: false (timeout path).
        let mock = make_runner(vec![err_response()]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy, "SSH error must not produce healthy: true");
    }

    #[tokio::test]
    async fn test_ps_returns_empty_on_first_poll_not_immediately_healthy() {
        // Empty container list on first poll must not be declared healthy.
        let mock = make_runner(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy, "empty first poll must not return healthy");
    }

    #[tokio::test]
    async fn test_scale_down_after_healthy_reports_healthy() {
        // Genuinely exercises the ever_seen_healthy guard:
        //
        // poll 1: web_1 in "starting"      → sets ever_seen_target_container=true,
        //                                    ever_seen_healthy=false, loop continues.
        // poll 2: web_1 healthy + web_2 starting
        //                                  → sets ever_seen_healthy=true,
        //                                    last_unhealthy=[web_2=starting], loop continues.
        // poll 3: empty ps                 → filtered_is_empty=true,
        //                                    ever_seen_target_container=true,
        //                                    ever_seen_healthy=true  ← the guard fires here,
        //                                    returns healthy:true (scale-down after success).
        //
        // Without the ever_seen_healthy guard poll 3 would fall into the crash-detection
        // arm and return healthy:false — the false-negative this test is preventing.
        let starting_json = r#"[{"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"starting"}}}]"#;
        let mixed_json = r#"[
            {"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"healthy"}}},
            {"Name":"/web_2","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"starting"}}}
        ]"#;
        let empty_ps = Ok(SshOutput {
            stdout: "\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        });
        let mock = make_runner(vec![
            ps_response("id1"),
            inspect_response(starting_json), // poll 1: starting → loop continues
            ps_response("id1 id2"),
            inspect_response(mixed_json), // poll 2: one healthy, one starting → loop continues, sets ever_seen_healthy
            empty_ps,                     // poll 3: empty → ever_seen_healthy guard → healthy:true
        ]);
        let config = DockerHealthcheck {
            timeout: 5,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(
            result.healthy,
            "scale-down after healthy should remain healthy (ever_seen_healthy guard), got: {}",
            result.message
        );
    }

    // --- FINDING 2.23 regression tests ---
    // Three cases for the "containers appeared then list went empty" scenario.

    #[tokio::test]
    async fn test_crash_before_healthy_returns_unhealthy() {
        // FINDING 2.23 (a): container appeared in "starting", then was auto-removed
        // before its healthcheck ever passed (restart:no, OOM-kill, non-zero exit).
        // The runner MUST return healthy:false — not a false-positive healthy.
        let starting_json = r#"[{"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"starting"}}}]"#;
        let empty_ps = Ok(SshOutput {
            stdout: "\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        });
        let mock = make_runner(vec![
            ps_response("abc123"),
            inspect_response(starting_json), // iteration 1: container in starting state
            empty_ps,                        // iteration 2: container gone (crashed)
        ]);
        let config = DockerHealthcheck {
            timeout: 5,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(
            !result.healthy,
            "container disappeared before becoming healthy must return healthy:false, got: {}",
            result.message
        );
        assert!(
            result.message.contains("disappeared")
                || result.message.contains("crashed")
                || result.message.contains("before"),
            "message should describe that containers disappeared before health: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_filtered_crash_before_healthy_returns_unhealthy_immediately() {
        // Regression test for filter-aware crash detection (Problem 1 fix):
        // services=["web"], poll 1 returns web_1 in "starting" (sets ever_seen_target_container),
        // poll 2 returns empty → must return healthy:false IMMEDIATELY, not spin to timeout.
        //
        // Before the fix, the "Waiting for target services to appear…" arm fired first
        // (filtered_is_empty && !self.services.is_empty()) and kept looping until timeout,
        // delaying crash feedback by the full timeout duration.
        let starting_json = r#"[{"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"starting"}}}]"#;
        let empty_ps = Ok(SshOutput {
            stdout: "\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        });
        // timeout:30 — if the fix is absent the test would spin for 30s then return
        // healthy:false via timeout (not crash msg).  With the fix it returns in poll 2.
        let mock_inner = Arc::new(MockSshRunner::new(vec![
            ps_response("web_id"),
            inspect_response(starting_json), // poll 1: web_1 in starting → sets ever_seen_target_container
            empty_ps, // poll 2: web_1 gone → crash detected → return immediately
        ]));
        let config = DockerHealthcheck {
            timeout: 30,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(
            Arc::clone(&mock_inner) as Arc<dyn SshRunner>,
            config,
            vec!["web".to_string()],
        );
        let result = runner.check().await.unwrap();
        assert!(
            !result.healthy,
            "filtered container that crashed must return healthy:false, got: {}",
            result.message
        );
        assert!(
            result.message.contains("disappeared")
                || result.message.contains("crashed")
                || result.message.contains("before"),
            "expected crash message for filtered container, got: {}",
            result.message
        );
        // Confirm we only consumed the 4 planned SSH calls (ps+inspect for poll1, ps for poll2),
        // NOT additional polls that would indicate spinning to timeout.
        assert_eq!(
            mock_inner.recorded_calls().len(),
            3,
            "expected exactly 3 SSH calls (ps+inspect for poll1, ps for poll2 crash detection)"
        );
    }

    #[tokio::test]
    async fn test_no_healthcheck_configured_is_still_healthy() {
        // FINDING 2.23 (b): containers exist but none declare HEALTHCHECK.
        // This is the legitimate "no healthcheck configured" case — must still
        // return healthy:true. Ensure the crash-before-healthy fix does not
        // regress this path.
        let json = no_healthcheck_inspect_json("web_1", "web");
        let mock = make_runner(vec![ps_response("abc123"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 5,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(
            result.healthy,
            "containers without HEALTHCHECK configured must still produce healthy:true, got: {}",
            result.message
        );
        assert!(
            result.message.contains("No containers with healthcheck"),
            "unexpected message for no-healthcheck case: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_filtered_target_never_appeared_keeps_waiting_until_timeout() {
        // Regression guard: services=["web"], but only "db" containers are ever visible.
        // The "web" target never appears → ever_seen_target_container stays false.
        // Must NOT fire the crash-detection path (that requires ever_seen_target_container).
        // Must keep polling until timeout → returns healthy:false via timeout (not crash msg).
        //
        // With timeout:0 the loop never runs at all → immediately exits unhealthy via
        // the timeout path (last_unhealthy is empty → "Timeout after …s, unhealthy: ").
        let mock = make_runner(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec!["web".to_string()]);
        let result = runner.check().await.unwrap();
        assert!(
            !result.healthy,
            "target service never appearing must produce unhealthy on timeout, got: {}",
            result.message
        );
        // Must be the timeout path, NOT the crash-before-healthy path.
        assert!(
            result.message.contains("Timeout"),
            "expected Timeout message when target never appeared, got: {}",
            result.message
        );
        assert!(
            !result.message.contains("disappeared"),
            "must NOT produce crash message when target never appeared, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_inspect_failure_returns_err_not_empty_map() {
        // ps succeeds (returns container IDs) but inspect fails → get_health_statuses
        // must return Err, not Ok(empty_map).
        let mock = make_runner(vec![ps_response("abc123"), err_response()]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(Arc::clone(&mock), config, vec![]);
        let result = runner.get_health_statuses().await;
        assert!(
            result.is_err(),
            "inspect failure must return Err, not Ok(empty_map)"
        );
    }

    #[tokio::test]
    async fn test_inspect_json_parse_failure_returns_err_not_empty_map() {
        // ps succeeds but inspect returns garbage JSON → must return Err.
        let mock = make_runner(vec![
            ps_response("abc123"),
            Ok(SshOutput {
                stdout: "not valid json".to_string(),
                stderr: String::new(),
                exit_code: 0,
            }),
        ]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.get_health_statuses().await;
        assert!(
            result.is_err(),
            "JSON parse failure must return Err, not Ok(empty_map)"
        );
    }

    #[tokio::test]
    async fn test_empty_container_list_at_t0_does_not_return_healthy() {
        // With timeout>0 and first poll returning empty, the checker must keep polling.
        let json = healthy_inspect_json("web_1", "web");
        let empty_ps = Ok(SshOutput {
            stdout: "\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        });
        let mock = make_runner(vec![
            empty_ps,                // iteration 1: no containers yet
            ps_response("abc123"),   // iteration 2: containers appeared
            inspect_response(&json), // iteration 2: inspect → healthy
        ]);
        let config = DockerHealthcheck {
            timeout: 5,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(
            result.healthy,
            "should be healthy once containers appear, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_service_filter_excludes_all_visible_containers_keeps_polling() {
        // Iteration 1: containers visible but filter for "web" only — filtered is empty.
        // Must NOT return healthy=true.
        // Iteration 2: "web" service appears → healthy.
        let db_json = r#"[{"Name":"/db_1","Config":{"Labels":{"com.docker.compose.service":"db"},"Healthcheck":{}},"State":{"Health":{"Status":"healthy"}}}]"#;
        let web_json = r#"[{"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"healthy"}}}]"#;
        let mock_inner = Arc::new(MockSshRunner::new(vec![
            ps_response("db_id"),       // iteration 1: ps returns db container
            inspect_response(db_json),  // iteration 1: inspect → only "db"
            ps_response("web_id"),      // iteration 2: ps returns web container
            inspect_response(web_json), // iteration 2: inspect → "web" is healthy
        ]));
        let config = DockerHealthcheck {
            timeout: 5,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(
            Arc::clone(&mock_inner) as Arc<dyn SshRunner>,
            config,
            vec!["web".to_string()],
        );
        let result = runner.check().await.unwrap();
        assert!(
            result.healthy,
            "should be healthy once target service appears, got: {}",
            result.message
        );
        // Confirm that 4 SSH calls were made (ps+inspect twice).
        assert_eq!(
            mock_inner.recorded_calls().len(),
            4,
            "expected 4 SSH calls (2 iterations of ps+inspect)"
        );
    }

    #[tokio::test]
    async fn test_service_filter_excludes_all_times_out_unhealthy() {
        // Target service never appears — should exhaust timeout and return unhealthy.
        let mock = make_runner(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec!["web".to_string()]);
        let result = runner.check().await.unwrap();
        assert!(
            !result.healthy,
            "target service never appearing must produce unhealthy on timeout"
        );
    }

    // --- fetch_health_log_entries tests ---

    fn health_log_json(output_text: &str) -> String {
        format!(
            r#"{{"Status":"unhealthy","FailingStreak":3,"Log":[{{"Start":"2026-01-01T00:00:00Z","End":"2026-01-01T00:00:01Z","ExitCode":1,"Output":"{output_text}"}}]}}"#
        )
    }

    #[tokio::test]
    async fn test_timeout_includes_last_probe_output() {
        let health_log = health_log_json("Error response from daemon: unhealthy probe exit 1");
        let mock = make_runner(vec![Ok(SshOutput {
            stdout: health_log,
            stderr: String::new(),
            exit_code: 0,
        })]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let snippet = runner
            .fetch_health_log_entries(&["web_1".to_string()])
            .await;
        assert!(
            snippet.contains("unhealthy probe exit 1"),
            "expected probe output in snippet, got: {snippet}"
        );
        assert!(
            snippet.contains("[web_1]"),
            "expected container name label in snippet, got: {snippet}"
        );
    }

    #[tokio::test]
    async fn test_timeout_with_empty_probe_log_no_extra_line() {
        let mock = make_runner(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.check().await.unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("Timeout"),
            "expected 'Timeout' in message, got: {}",
            result.message
        );
        assert!(
            !result.message.contains("Last probe output"),
            "expected no 'Last probe output' when log is empty, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_fetch_last_probe_output_truncates_long_output() {
        let long_output = "x".repeat(600);
        let health_log = format!(
            r#"{{"Status":"unhealthy","FailingStreak":1,"Log":[{{"ExitCode":1,"Output":"{long_output}"}}]}}"#
        );
        let mock = make_runner(vec![Ok(SshOutput {
            stdout: health_log,
            stderr: String::new(),
            exit_code: 0,
        })]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let snippet = runner
            .fetch_health_log_entries(&["web_1".to_string()])
            .await;
        assert!(
            snippet.contains("truncated"),
            "expected '(truncated)' in snippet, got: {snippet}"
        );
        assert!(
            snippet.len() < 600,
            "snippet must be shorter than the original 600-char string, got len={}",
            snippet.len()
        );
    }

    #[tokio::test]
    async fn test_fetch_last_probe_output_empty_when_no_names() {
        let mock = make_runner(vec![]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let snippet = runner.fetch_health_log_entries(&[]).await;
        assert!(
            snippet.is_empty(),
            "expected empty snippet for empty names list, got: {snippet}"
        );
    }

    #[tokio::test]
    async fn test_fetch_last_probe_output_skips_ssh_error() {
        let mock = make_runner(vec![err_response()]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let snippet = runner
            .fetch_health_log_entries(&["web_1".to_string()])
            .await;
        assert!(
            snippet.is_empty(),
            "expected empty snippet on SSH error, got: {snippet}"
        );
    }

    // --- Chunked inspect tests ---

    fn single_container_json(n: usize, status: &str) -> String {
        format!(
            r#"{{"Name":"/web_{n}","Config":{{"Labels":{{"com.docker.compose.service":"web"}},"Healthcheck":{{}}}},"State":{{"Health":{{"Status":"{status}"}}}}}}"#
        )
    }

    fn wrap_array(objects: &[String]) -> String {
        format!("[{}]", objects.join(","))
    }

    #[tokio::test]
    async fn test_inspect_chunked_for_large_stack() {
        let n_containers: usize = 25;
        let ids: Vec<String> = (0..n_containers).map(|i| format!("id{i:04}")).collect();
        let ps_stdout = ids.join("\n") + "\n";

        let chunk1_json: Vec<String> = (0..20)
            .map(|i| single_container_json(i, "healthy"))
            .collect();
        let chunk1_response = inspect_response(&wrap_array(&chunk1_json));

        let chunk2_json: Vec<String> = (20..n_containers)
            .map(|i| single_container_json(i, "healthy"))
            .collect();
        let chunk2_response = inspect_response(&wrap_array(&chunk2_json));

        let ps_resp = Ok(SshOutput {
            stdout: ps_stdout,
            stderr: String::new(),
            exit_code: 0,
        });

        let mock_inner = Arc::new(MockSshRunner::new(vec![
            ps_resp,
            chunk1_response,
            chunk2_response,
        ]));
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(
            config,
            Arc::clone(&mock_inner) as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
            "/app".to_string(),
            vec![],
        );
        let statuses = runner.get_health_statuses().await.unwrap();

        assert_eq!(
            statuses.len(),
            n_containers,
            "expected {n_containers} entries, got {}",
            statuses.len()
        );

        assert_eq!(
            mock_inner.recorded_calls().len(),
            3,
            "expected 3 SSH calls (1 ps + 2 inspect chunks)"
        );

        for (name, (_svc, _has_hc, health)) in &statuses {
            assert_eq!(
                health, "healthy",
                "container {name} expected healthy, got {health}"
            );
        }
    }

    #[tokio::test]
    async fn test_inspect_exactly_20_containers_single_chunk() {
        let n_containers: usize = 20;
        let ids: Vec<String> = (0..n_containers).map(|i| format!("id{i:04}")).collect();
        let ps_stdout = ids.join("\n") + "\n";

        let chunk_json: Vec<String> = (0..n_containers)
            .map(|i| single_container_json(i, "healthy"))
            .collect();
        let chunk_response = inspect_response(&wrap_array(&chunk_json));

        let ps_resp = Ok(SshOutput {
            stdout: ps_stdout,
            stderr: String::new(),
            exit_code: 0,
        });

        let mock_inner = Arc::new(MockSshRunner::new(vec![ps_resp, chunk_response]));
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(
            Arc::clone(&mock_inner) as Arc<dyn SshRunner>,
            config,
            vec![],
        );
        let statuses = runner.get_health_statuses().await.unwrap();

        assert_eq!(statuses.len(), n_containers);
        assert_eq!(
            mock_inner.recorded_calls().len(),
            2,
            "expected exactly 2 SSH calls for exactly-20 containers"
        );
    }

    #[tokio::test]
    async fn test_healthcheck_none_treated_as_no_healthcheck() {
        let json = r#"[{"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{"Test":["NONE"]}},"State":{"Health":{"Status":"none"}}}]"#;
        let mock = make_runner(vec![ps_response("abc123"), inspect_response(json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let statuses = runner.get_health_statuses().await.unwrap();
        let entry = statuses.get("web_1").expect("web_1 must be in result");
        assert!(
            !entry.1,
            "HEALTHCHECK NONE container must have has_healthcheck=false"
        );
    }

    #[tokio::test]
    async fn test_fetch_container_logs_uses_timestamps_flag() {
        let logs_output = "2026-01-01T00:00:00.000000000Z some log line";
        let mock_inner = Arc::new(MockSshRunner::new(vec![Ok(SshOutput {
            stdout: logs_output.to_string(),
            stderr: String::new(),
            exit_code: 0,
        })]));
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(
            Arc::clone(&mock_inner) as Arc<dyn SshRunner>,
            config,
            vec![],
        );
        let result = runner.fetch_container_logs(&["web_1".to_string()]).await;
        assert!(result.is_some(), "expected Some logs output");

        let recorded = mock_inner.recorded_calls();
        assert_eq!(recorded.len(), 1, "expected exactly 1 SSH call");
        let (_host, _user, remote_cmd) = &recorded[0];
        assert!(
            remote_cmd.contains("--timestamps"),
            "docker logs command must include --timestamps, got: {remote_cmd}"
        );
    }

    #[tokio::test]
    async fn test_fetch_container_logs_returns_none_on_ssh_error() {
        let mock = make_runner(vec![err_response()]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.fetch_container_logs(&["web_1".to_string()]).await;
        assert!(result.is_none(), "SSH error must produce None, not Some");
    }

    #[tokio::test]
    async fn test_fetch_container_logs_returns_none_for_empty_names() {
        let mock = make_runner(vec![]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let result = runner.fetch_container_logs(&[]).await;
        assert!(result.is_none(), "empty names list must return None");
    }

    // Helper for the multi-entry health log test
    fn multi_entry_health_log_json(entries: &[(&str, i32)]) -> String {
        let log_array: Vec<String> = entries
            .iter()
            .map(|(text, code)| {
                format!(
                    r#"{{"Start":"2026-01-01T00:00:00Z","End":"2026-01-01T00:00:01Z","ExitCode":{code},"Output":"{text}"}}"#
                )
            })
            .collect();
        format!(
            r#"{{"Status":"unhealthy","FailingStreak":{},"Log":[{}]}}"#,
            entries.len(),
            log_array.join(",")
        )
    }

    /// Regression for §5.2: a `get_health_statuses` call that hangs past the
    /// overall deadline must be aborted by the per-probe `tokio::time::timeout`
    /// instead of blocking the healthcheck indefinitely.
    ///
    /// Uses tokio's paused-time mode so the test finishes instantly.  A
    /// `HangingRunner` sleeps for 1 simulated hour; advancing the clock by 10
    /// seconds fires the 5-second per-probe timeout and the check returns
    /// Unhealthy rather than hanging.
    ///
    /// This test FAILS if the `tokio::time::timeout(remaining, ...)` wrapper
    /// around `get_health_statuses()` in `check()` is removed — the task would
    /// then block on the 1-hour sleep and `task.await` would never return within
    /// any reasonable wall-clock limit.
    #[tokio::test(start_paused = true)]
    async fn test_per_probe_timeout_fires_on_hung_run_remote() {
        // A runner whose run_remote sleeps for 1 simulated hour.
        struct HangingRunner;

        #[async_trait::async_trait]
        impl SshRunner for HangingRunner {
            async fn run_remote(
                &self,
                _host: &str,
                _user: &str,
                _command: &RemoteCmd,
            ) -> std::result::Result<SshOutput, hlctrl_core::error::SshError> {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(SshOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                })
            }
        }

        let config = DockerHealthcheck {
            timeout: 5, // 5-second overall timeout
            interval: 0,
            service: None,
        };

        let hc_runner = Arc::new(DockerHealthcheckRunner::new(
            config,
            Arc::new(HangingRunner) as Arc<dyn SshRunner>,
            "testhost".to_string(),
            "deploy".to_string(),
            "/app".to_string(),
            vec![],
        ));

        // Spawn the check as a separate task so this task can advance the clock.
        let task = tokio::spawn(async move { hc_runner.check().await });

        // Yield once so the spawned task can start and park on the first sleep.
        tokio::task::yield_now().await;

        // Advance past the 5-second overall timeout — the per-probe
        // tokio::time::timeout wrapping get_health_statuses will fire.
        tokio::time::advance(Duration::from_secs(10)).await;

        // Yield so the runtime can drive the now-awoken timeout to completion.
        tokio::task::yield_now().await;

        let result = task
            .await
            .expect("task panicked")
            .expect("check() must return Ok even on timeout");
        assert!(
            !result.healthy,
            "hung probe must be reported as Unhealthy, got: {}",
            result.message
        );
        assert!(
            result.message.to_lowercase().contains("timeout")
                || result.message.to_lowercase().contains("timed out"),
            "message must mention timeout, got: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_fetch_health_log_entries_collects_all_entries() {
        let log_json = multi_entry_health_log_json(&[
            ("first probe failed", 1),
            ("second probe failed", 1),
            ("third probe failed", 1),
        ]);
        let mock = make_runner(vec![Ok(SshOutput {
            stdout: log_json,
            stderr: String::new(),
            exit_code: 0,
        })]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = make_hc_runner(mock, config, vec![]);
        let snippet = runner
            .fetch_health_log_entries(&["web_1".to_string()])
            .await;
        assert!(
            snippet.contains("first probe failed"),
            "expected first entry in snippet, got: {snippet}"
        );
        assert!(
            snippet.contains("second probe failed"),
            "expected second entry in snippet, got: {snippet}"
        );
        assert!(
            snippet.contains("third probe failed"),
            "expected third entry in snippet, got: {snippet}"
        );
        let count = snippet.matches("[web_1]").count();
        assert_eq!(
            count, 3,
            "expected 3 [web_1] labels (one per entry), got {count} in: {snippet}"
        );
    }
}
