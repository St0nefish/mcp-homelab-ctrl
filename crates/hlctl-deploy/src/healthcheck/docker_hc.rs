//! Docker native-healthcheck runner (async).
//!
//! Polls `docker compose ps -q` then `docker inspect` in a loop until all
//! containers with a `HEALTHCHECK` directive report `healthy`, or the
//! configured timeout expires.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use hlctl_core::ssh::SshRunner;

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
            let Ok(quoted) = shlex::try_quote(name) else {
                continue;
            };
            let cmd = format!("docker inspect --format='{{{{json .State.Health}}}}' {quoted}");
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
            let Ok(quoted) = shlex::try_quote(name) else {
                continue;
            };
            let cmd = format!("docker logs --tail {LOG_TAIL_LINES} --timestamps {quoted} 2>&1");
            let Ok(output) = self.runner.run_remote(&self.host, &self.user, &cmd).await else {
                continue;
            };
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
        let compose_dir_quoted = shlex::try_quote(&self.compose_dir)
            .unwrap_or(std::borrow::Cow::Borrowed(&self.compose_dir));

        let names_cmd = format!("cd {compose_dir_quoted} && docker compose ps -q");
        // Propagate SSH errors instead of silently returning an empty map.
        let output = self
            .runner
            .run_remote(&self.host, &self.user, &names_cmd)
            .await?;

        let container_ids: Vec<&str> = output
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        if container_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }

        let ids_arg: Vec<String> = container_ids
            .iter()
            .map(|id| {
                shlex::try_quote(id.trim())
                    .unwrap_or(std::borrow::Cow::Borrowed(id.trim()))
                    .into_owned()
            })
            .collect();

        // Chunk into groups of 20 to avoid ARG_MAX on large stacks.
        const INSPECT_CHUNK_SIZE: usize = 20;
        let mut containers: Vec<serde_json::Value> = Vec::new();
        for chunk in ids_arg.chunks(INSPECT_CHUNK_SIZE) {
            let inspect_cmd = format!("docker inspect {}", chunk.join(" "));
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

        while start.elapsed() < timeout {
            // Record when this poll started so we can sleep the *remainder* of
            // the interval rather than a full interval on top of ssh round-trip.
            let next_check_at = Instant::now() + interval;

            let statuses = match self.get_health_statuses().await {
                Ok(s) => s,
                Err(e) => {
                    // SSH/command error — log it and retry until timeout.
                    output::log_warn(&format!("SSH error while polling health status: {e}"));
                    let deadline = start + timeout;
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
                let deadline = start + timeout;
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

            // Only care about containers with healthcheck
            let with_healthcheck: Vec<(&String, &(String, bool, String))> = filtered
                .into_iter()
                .filter(|(_, (_, has_hc, _))| *has_hc)
                .collect();

            if with_healthcheck.is_empty() {
                // If the services filter is active but no containers matched it,
                // the target services haven't appeared yet — keep polling rather
                // than declaring a false-positive healthy result.
                if filtered_is_empty && !self.services.is_empty() {
                    output::log_info("Waiting for target services to appear...");
                    let deadline = start + timeout;
                    let now = Instant::now();
                    if now < deadline {
                        let sleep_until = next_check_at.min(deadline);
                        if sleep_until > now {
                            tokio::time::sleep(sleep_until - now).await;
                        }
                    }
                    continue;
                }
                // Containers exist (or were previously seen then scaled down) but
                // none define a HEALTHCHECK — nothing to validate; treat as healthy.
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
            let deadline = start + timeout;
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

    use hlctl_core::error::SshError;
    use hlctl_core::ssh::{MockSshRunner, SshOutput};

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
        Err(SshError::Command {
            message: "error".to_string(),
            returncode: 1,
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
    async fn test_scale_down_scenario_reports_healthy() {
        // After seeing containers (unhealthy on iter 1), if iter 2 returns empty
        // (scale-down), the runner should treat it as "no healthcheck containers" → healthy.
        let unhealthy_json = r#"[{"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"starting"}}}]"#;
        let empty_ps = Ok(SshOutput {
            stdout: "\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        });
        let mock = make_runner(vec![
            ps_response("abc123"),
            inspect_response(unhealthy_json), // iteration 1: unhealthy
            empty_ps,                         // iteration 2: empty (scale-down)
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
            "scale-down (empty after seeing containers) should be healthy, got: {}",
            result.message
        );
        assert!(
            result.message.contains("No containers with healthcheck"),
            "unexpected message: {}",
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
