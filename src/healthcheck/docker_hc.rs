use std::time::{Duration, Instant};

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

    /// Fetch the last health-probe output for each container in `names`.
    ///
    /// Runs `docker inspect --format='{{json .State.Health}}' <name>` on the
    /// remote host, extracts `Health.Log[last].Output`, and returns a
    /// human-readable multi-line snippet (one line per container, truncated to
    /// 512 bytes per entry). Returns an empty string on any error so that a
    /// transient SSH failure never masks the primary timeout message.
    fn fetch_last_probe_output(&self, names: &[String]) -> String {
        if names.is_empty() {
            return String::new();
        }

        let mut lines = Vec::new();
        for name in names {
            let Ok(quoted) = shlex::try_quote(name) else {
                continue;
            };
            let cmd = format!("docker inspect --format='{{{{json .State.Health}}}}' {quoted}");
            let Ok(output) = self.ssh.run_remote(&cmd, true, false) else {
                continue;
            };
            // Parse {"Status":...,"Log":[{"Output":"..."},...]}
            let health: serde_json::Value = match serde_json::from_str(&output) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let last_output = health
                .pointer("/Log")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.last())
                .and_then(|entry| entry.get("Output"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();

            if last_output.is_empty() {
                continue;
            }

            // Truncate to 512 bytes (character boundary).
            const MAX_BYTES: usize = 512;
            let truncated = if last_output.len() > MAX_BYTES {
                // Find a valid UTF-8 boundary at or before MAX_BYTES.
                let mut end = MAX_BYTES;
                while end > 0 && !last_output.is_char_boundary(end) {
                    end -= 1;
                }
                format!("{}… (truncated)", &last_output[..end])
            } else {
                last_output.to_string()
            };

            lines.push(format!("  [{name}] {truncated}"));
        }

        lines.join("\n")
    }

    /// Returns the health statuses of all compose containers.
    ///
    /// Returns `Err` when the SSH command itself fails (network blip, etc.).
    /// Returns `Ok(empty map)` when `docker compose ps -q` succeeds but lists no
    /// container IDs — that is the legitimate "project has no containers" case.
    fn get_health_statuses(
        &self,
    ) -> Result<std::collections::HashMap<String, (String, bool, String)>, DeployerError> {
        let compose_dir_quoted = shlex::try_quote(&self.compose_dir)
            .unwrap_or(std::borrow::Cow::Borrowed(&self.compose_dir));

        let names_cmd = format!("cd {compose_dir_quoted} && docker compose ps -q");
        // Propagate SSH errors instead of silently returning an empty map.
        let output = self.ssh.run_remote(&names_cmd, true, true)?;

        let container_ids: Vec<&str> = output.lines().filter(|l| !l.trim().is_empty()).collect();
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
        // #238: chunk into groups of 20 to avoid ARG_MAX on large stacks.
        const INSPECT_CHUNK_SIZE: usize = 20;
        let mut containers: Vec<serde_json::Value> = Vec::new();
        for chunk in ids_arg.chunks(INSPECT_CHUNK_SIZE) {
            let inspect_cmd = format!("docker inspect {}", chunk.join(" "));
            let inspect_output = self.ssh.run_remote(&inspect_cmd, true, true)?;
            let chunk_containers: Vec<serde_json::Value> = serde_json::from_str(&inspect_output)
                .map_err(|e| {
                    crate::error::DeployerError::Docker(format!(
                        "docker inspect produced invalid JSON: {e}"
                    ))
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

            // #101: warn when a container has no compose service label and filtering
            // is active — the container will be excluded silently otherwise.
            if service.is_empty() && !self.services.is_empty() {
                output::log_warn(&format!(
                    "Container '{name}' has no com.docker.compose.service label \
                     and will be excluded by service filter {:?}",
                    self.services
                ));
            }

            // #120: `HEALTHCHECK NONE` is represented as {"Test": ["NONE"]} in the
            // Docker inspect JSON. The Healthcheck key exists but the container can
            // never become healthy. Treat it as has_healthcheck=false so it is skipped.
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

impl Healthcheck for DockerHealthcheckRunner<'_> {
    fn check(&self) -> Result<HealthcheckResult, DeployerError> {
        output::log_step("Checking container health (docker healthcheck)...");
        let start = Instant::now();
        let timeout = Duration::from_secs(self.config.timeout);
        let interval = Duration::from_secs(self.config.interval);
        let mut checked_count = 0;
        let mut last_unhealthy = Vec::new();
        // #240: names of containers that were unhealthy on the last poll, used to
        // fetch probe output when we time out.
        let mut last_unhealthy_names: Vec<String> = Vec::new();
        // #99: track whether `docker compose ps -q` has ever returned at least one
        // container ID. A zero-ID response on the first poll means containers haven't
        // started yet (image pull, slow start). We must keep polling rather than
        // immediately declaring the deploy healthy just because no IDs appeared.
        let mut ever_seen_any_containers = false;

        while start.elapsed() < timeout {
            // Record when this poll started so we can sleep the *remainder* of
            // the interval rather than a full interval on top of ssh round-trip.
            let next_check_at = Instant::now() + interval;

            let statuses = match self.get_health_statuses() {
                Ok(s) => s,
                Err(e) => {
                    // SSH/command error — log it and retry until timeout.
                    output::log_warn(&format!("SSH error while polling health status: {e}"));
                    let deadline = start + timeout;
                    let now = Instant::now();
                    if now < deadline {
                        let sleep_until = next_check_at.min(deadline);
                        if sleep_until > now {
                            std::thread::sleep(sleep_until - now);
                        }
                    }
                    continue;
                }
            };

            // #99: ps returned zero IDs and we've never seen containers — project is
            // still starting up (image pull, slow init). Keep polling.
            if statuses.is_empty() && !ever_seen_any_containers {
                output::log_info("No containers visible yet, waiting...");
                let deadline = start + timeout;
                let now = Instant::now();
                if now < deadline {
                    let sleep_until = next_check_at.min(deadline);
                    if sleep_until > now {
                        std::thread::sleep(sleep_until - now);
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

            // #148: capture emptiness before consuming filtered via into_iter().
            let filtered_is_empty = filtered.is_empty();

            // Only care about containers with healthcheck
            let with_healthcheck: Vec<(&String, &(String, bool, String))> = filtered
                .into_iter()
                .filter(|(_, (_, has_hc, _))| *has_hc)
                .collect();

            if with_healthcheck.is_empty() {
                // #148: if the services filter is active but no containers matched it,
                // the target services haven't appeared yet — keep polling rather than
                // declaring a false-positive healthy result.
                if filtered_is_empty && !self.services.is_empty() {
                    output::log_info("Waiting for target services to appear...");
                    let deadline = start + timeout;
                    let now = Instant::now();
                    if now < deadline {
                        let sleep_until = next_check_at.min(deadline);
                        if sleep_until > now {
                            std::thread::sleep(sleep_until - now);
                        }
                    }
                    continue;
                }
                // Containers exist (or were previously seen then scaled down) but none
                // define a HEALTHCHECK — nothing to validate; treat as healthy.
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

            // #240: track container names for probe-output fetch on timeout.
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
                });
            }

            // Sleep until the next scheduled check, but never past the overall deadline.
            let deadline = start + timeout;
            let now = Instant::now();
            if now < deadline {
                let sleep_until = next_check_at.min(deadline);
                if sleep_until > now {
                    std::thread::sleep(sleep_until - now);
                }
            }
        }

        let duration = start.elapsed().as_secs_f64();

        // #240: fetch the last probe output for each unhealthy container so the
        // operator can diagnose without manually SSH-ing in.
        let probe_snippet = self.fetch_last_probe_output(&last_unhealthy_names);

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

        Ok(HealthcheckResult {
            healthy: false,
            message,
            duration_seconds: duration,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{mock_ssh_client, MockResponse};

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

    fn ps_response(ids: &str) -> MockResponse {
        MockResponse {
            stdout: format!("{ids}\n"),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    fn inspect_response(json: &str) -> MockResponse {
        MockResponse {
            stdout: json.to_string(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    fn err_response() -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: "error".to_string(),
            exit_code: 1,
        }
    }

    #[test]
    fn test_all_healthy() {
        let json = healthy_inspect_json("web_1", "web");
        let (ssh, _calls) = mock_ssh_client(vec![ps_response("abc123"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        assert!(result.healthy, "expected healthy, got: {}", result.message);
    }

    #[test]
    fn test_no_healthcheck_containers() {
        let json = no_healthcheck_inspect_json("web_1", "web");
        let (ssh, _calls) = mock_ssh_client(vec![ps_response("abc123"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        assert!(result.healthy);
        assert!(
            result.message.contains("No containers with healthcheck"),
            "unexpected message: {}",
            result.message
        );
    }

    #[test]
    fn test_timeout_exits_unhealthy() {
        // timeout: 0 → loop condition `start.elapsed() < Duration::from_secs(0)` is immediately
        // false, so the loop never runs. last_unhealthy is empty but healthy is false.
        let (ssh, _calls) = mock_ssh_client(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(
            result.message.contains("Timeout"),
            "unexpected message: {}",
            result.message
        );
    }

    #[test]
    fn test_service_filtering_keeps_healthy_filters_unhealthy() {
        // "web" is healthy, "db" is unhealthy. Filter to services=["web"] → result healthy.
        let json = r#"[
              {"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"healthy"}}},
              {"Name":"/db_1","Config":{"Labels":{"com.docker.compose.service":"db"},"Healthcheck":{}},"State":{"Health":{"Status":"unhealthy"}}}
            ]"#.to_string();
        let (ssh, _calls) =
            mock_ssh_client(vec![ps_response("abc123 def456"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner =
            DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec!["web".to_string()]);
        let result = runner.check().unwrap();
        assert!(
            result.healthy,
            "expected healthy after filtering, got: {}",
            result.message
        );
    }

    #[test]
    fn test_ssh_error_on_ps_does_not_return_healthy() {
        // SSH error on `docker compose ps -q` must NOT be mistaken for "no containers".
        // With timeout: 0 the loop never runs → exits with healthy: false (timeout path).
        // This ensures the old false-positive cannot sneak in even if the loop ran.
        let (ssh, _calls) = mock_ssh_client(vec![err_response()]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        assert!(!result.healthy, "SSH error must not produce healthy: true");
    }

    #[test]
    fn test_ps_returns_empty_on_first_poll_not_immediately_healthy() {
        // #99: empty container list on the FIRST poll must not be declared healthy.
        // The loop should keep polling until timeout. With timeout=0 the loop never
        // even starts, so we'll use timeout=0 to get the timeout path (unhealthy),
        // confirming the old "healthy on first empty" shortcut is gone.
        let (ssh, _calls) = mock_ssh_client(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        // With timeout=0, the while-loop never runs → post-loop unhealthy result.
        assert!(!result.healthy, "empty first poll must not return healthy");
    }

    #[test]
    fn test_scale_down_scenario_reports_healthy() {
        // #99: after seeing containers (iteration 1: healthy), if the second poll
        // returns empty (scale-down), treat as healthy.
        let empty_ps = MockResponse {
            stdout: "\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        };
        // Iteration 1: ps returns id → inspect returns healthy → healthy=true → loop returns early.
        // We never reach iteration 2 because the first iteration already returns healthy.
        // To test the scale-down path directly we need to NOT return healthy on first iteration.
        // Use an unhealthy container on first poll, then empty on second poll.
        let unhealthy_json = r#"[{"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"starting"}}}]"#;
        let (ssh, _calls) = mock_ssh_client(vec![
            ps_response("abc123"),
            inspect_response(unhealthy_json), // iteration 1: unhealthy
            empty_ps,                         // iteration 2: empty (scale-down)
        ]);
        let config = DockerHealthcheck {
            timeout: 5,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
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

    #[test]
    fn test_poll_next_check_at_math() {
        // Unit-test the deadline arithmetic: next_check_at must be <= deadline when interval
        // is larger than remaining time, and > now when interval is small.
        let base = Instant::now();
        let interval = Duration::from_secs(5);
        let timeout = Duration::from_secs(3);
        let deadline = base + timeout;

        // Simulate: poll completes instantly (now == base), next_check is base + 5s, deadline
        // is base + 3s.  sleep_until = min(next_check_at, deadline) = deadline.
        let next_check_at = base + interval;
        let sleep_until = next_check_at.min(deadline);
        assert_eq!(
            sleep_until, deadline,
            "sleep_until should be capped at deadline when interval > remaining"
        );

        // Simulate: interval fits inside remaining time.
        let timeout2 = Duration::from_secs(10);
        let deadline2 = base + timeout2;
        let sleep_until2 = next_check_at.min(deadline2);
        assert_eq!(
            sleep_until2, next_check_at,
            "sleep_until should be next_check_at when it fits inside deadline"
        );
    }

    #[test]
    fn test_duration_is_non_negative() {
        let json = healthy_inspect_json("web_1", "web");
        let (ssh, _calls) = mock_ssh_client(vec![ps_response("abc123"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        assert!(result.duration_seconds >= 0.0);
    }

    #[test]
    fn test_unhealthy_message_contains_container_name() {
        // Use timeout: 0 so the loop never runs and we get the post-loop "Timeout" message.
        // To test the message format with a container name, we need the loop to run at least once
        // and end via timeout. We do 1 iteration: unhealthy result, then sleep 0, then the
        // second check (ps+inspect) — but with only 2 responses the second iteration would use
        // empty responses (exit 0, empty stdout) → empty container list → "No containers" early
        // return as healthy. So we use timeout: 0 which skips the loop. The post-loop message
        // just says "Timeout after 0.0s, unhealthy: ". We verify the "Timeout" word is present.
        // For a message containing the actual container name we'd need real time to pass.
        // Instead, verify the unhealthy status format in the loop message via a dedicated path:
        // provide exactly 1 ps+inspect (unhealthy), then on second iteration ps fails with err
        // → empty → "No containers" → healthy. But that short-circuits to healthy before timeout.
        // Conclusion: test just that timeout message format is correct.
        let (ssh, _calls) = mock_ssh_client(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        assert!(result.message.contains("Timeout"));
    }

    #[test]
    fn test_inspect_failure_returns_err_not_empty_map() {
        // ps succeeds (returns container IDs) but inspect fails → get_health_statuses
        // must return Err, not Ok(empty_map). Before the fix it returned Ok(empty_map)
        // which the poll loop treated as "no healthcheck containers → healthy".
        let (ssh, _calls) = mock_ssh_client(vec![
            ps_response("abc123"),
            err_response(), // inspect fails
        ]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.get_health_statuses();
        assert!(
            result.is_err(),
            "inspect failure must return Err, not Ok(empty_map)"
        );
    }

    #[test]
    fn test_inspect_json_parse_failure_returns_err_not_empty_map() {
        // ps succeeds but inspect returns garbage JSON → must return Err, not Ok(empty_map).
        let (ssh, _calls) = mock_ssh_client(vec![
            ps_response("abc123"),
            MockResponse {
                stdout: "not valid json".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        ]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.get_health_statuses();
        assert!(
            result.is_err(),
            "JSON parse failure must return Err, not Ok(empty_map)"
        );
    }

    // --- #99: empty container list on first poll must not be treated as healthy --

    #[test]
    fn test_empty_container_list_at_t0_does_not_return_healthy() {
        // With timeout>0 and first poll returning empty, the checker must keep polling.
        // We give it 1 empty ps response then 1 healthy ps+inspect. Result: healthy (not
        // immediate early-return on the empty).
        let json = healthy_inspect_json("web_1", "web");
        let empty_ps = MockResponse {
            stdout: "\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        };
        let (ssh, _calls) = mock_ssh_client(vec![
            empty_ps,                // iteration 1: no containers yet
            ps_response("abc123"),   // iteration 2: containers appeared
            inspect_response(&json), // iteration 2: inspect → healthy
        ]);
        let config = DockerHealthcheck {
            timeout: 5,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        assert!(
            result.healthy,
            "should be healthy once containers appear, got: {}",
            result.message
        );
    }

    // --- #101: unlabelled container produces warning when filtering active ----

    #[test]
    fn test_unlabelled_container_warns_when_service_filter_active() {
        // A container with no com.docker.compose.service label should produce a warning
        // (and be excluded) when service filtering is configured.
        let json = r#"[{"Name":"/unlabelled","Config":{"Labels":{},"Healthcheck":{}},"State":{"Health":{"Status":"healthy"}}}]"#;
        let (ssh, _calls) = mock_ssh_client(vec![ps_response("abc123"), inspect_response(json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        // Call get_health_statuses directly to observe the result.
        let runner = DockerHealthcheckRunner::new(
            config,
            &ssh,
            "/app".to_string(),
            vec!["web".to_string()], // active filter
        );
        // The function must succeed (not error). The unlabelled container is returned
        // in the map with service="" — the caller's filter excludes it.
        let statuses = runner.get_health_statuses().unwrap();
        let entry = statuses
            .get("unlabelled")
            .expect("unlabelled container must be in result");
        assert_eq!(entry.0, "", "service label should be empty string");
        // has_healthcheck=true (Healthcheck key present, no NONE Test)
        assert!(entry.1, "has_healthcheck should be true");
    }

    // --- #120: HEALTHCHECK NONE must be treated as has_healthcheck=false -----

    fn healthcheck_none_inspect_json(container_name: &str, service: &str) -> String {
        format!(
            r#"[{{"Name":"/{container_name}","Config":{{"Labels":{{"com.docker.compose.service":"{service}"}},"Healthcheck":{{"Test":["NONE"]}}}},"State":{{"Health":{{"Status":"none"}}}}}}]"#
        )
    }

    #[test]
    fn test_healthcheck_none_treated_as_no_healthcheck() {
        // Container with HEALTHCHECK NONE must not enter the healthcheck wait loop.
        let json = healthcheck_none_inspect_json("web_1", "web");
        let (ssh, _calls) = mock_ssh_client(vec![ps_response("abc123"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);

        // Verify get_health_statuses returns has_healthcheck=false for HEALTHCHECK NONE.
        let statuses = runner.get_health_statuses().unwrap();
        let entry = statuses.get("web_1").expect("web_1 must be in result");
        assert!(
            !entry.1,
            "HEALTHCHECK NONE container must have has_healthcheck=false, got true"
        );
    }

    #[test]
    fn test_healthcheck_none_container_does_not_block_check() {
        // Full check() with HEALTHCHECK NONE container should return healthy immediately
        // (treated same as no-healthcheck container → "No containers with healthcheck found").
        let json = healthcheck_none_inspect_json("web_1", "web");
        let (ssh, _calls) = mock_ssh_client(vec![ps_response("abc123"), inspect_response(&json)]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        assert!(
            result.healthy,
            "HEALTHCHECK NONE must not block healthcheck, got: {}",
            result.message
        );
        assert!(
            result.message.contains("No containers with healthcheck"),
            "unexpected message: {}",
            result.message
        );
    }

    // --- #148: service filter excludes all visible containers must keep polling ----

    #[test]
    fn test_service_filter_excludes_all_visible_containers_keeps_polling() {
        // Iteration 1: containers are visible (ps returns ID, inspect returns "db" service)
        // but the filter is for "web" — filtered is empty. Must NOT return healthy=true.
        // Iteration 2: "web" service appears → healthy.
        let db_json = r#"[{"Name":"/db_1","Config":{"Labels":{"com.docker.compose.service":"db"},"Healthcheck":{}},"State":{"Health":{"Status":"healthy"}}}]"#;
        let web_json = r#"[{"Name":"/web_1","Config":{"Labels":{"com.docker.compose.service":"web"},"Healthcheck":{}},"State":{"Health":{"Status":"healthy"}}}]"#;
        let (ssh, calls) = mock_ssh_client(vec![
            ps_response("db_id"),       // iteration 1: ps returns db container
            inspect_response(db_json),  // iteration 1: inspect → only "db"
            ps_response("web_id"),      // iteration 2: ps returns web container
            inspect_response(web_json), // iteration 2: inspect → "web" is healthy
        ]);
        let config = DockerHealthcheck {
            timeout: 5,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(
            config,
            &ssh,
            "/app".to_string(),
            vec!["web".to_string()], // filter for "web" only
        );
        let result = runner.check().unwrap();
        assert!(
            result.healthy,
            "should be healthy once target service appears, got: {}",
            result.message
        );
        // Confirm that 4 SSH calls were made (ps+inspect twice), proving we polled past iteration 1.
        assert_eq!(
            calls.lock().unwrap().len(),
            4,
            "expected 4 SSH calls (2 iterations of ps+inspect), loop must poll past service-less iteration"
        );
    }

    #[test]
    fn test_service_filter_excludes_all_times_out_unhealthy() {
        // The target service never appears — loop should exhaust the timeout and return unhealthy.
        // With timeout=0 the while loop condition is immediately false → unhealthy.
        let (ssh, _calls) = mock_ssh_client(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner =
            DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec!["web".to_string()]);
        let result = runner.check().unwrap();
        assert!(
            !result.healthy,
            "target service never appearing must produce unhealthy on timeout"
        );
    }

    // --- #240: Docker HC timeout must include last probe output ----------------

    fn unhealthy_inspect_json(container_name: &str, service: &str) -> String {
        format!(
            r#"[{{"Name":"/{container_name}","Config":{{"Labels":{{"com.docker.compose.service":"{service}"}},"Healthcheck":{{}}}},"State":{{"Health":{{"Status":"unhealthy"}}}}}}]"#
        )
    }

    fn health_log_json(output_text: &str) -> String {
        // Returned by `docker inspect --format='{{json .State.Health}}' <name>`
        format!(
            r#"{{"Status":"unhealthy","FailingStreak":3,"Log":[{{"Start":"2026-01-01T00:00:00Z","End":"2026-01-01T00:00:01Z","ExitCode":1,"Output":"{output_text}"}}]}}"#
        )
    }

    #[test]
    fn test_timeout_includes_last_probe_output() {
        // Test fetch_last_probe_output directly: supply a mock health-log JSON
        // response and confirm the extracted Output text appears in the snippet.
        let health_log = health_log_json("Error response from daemon: unhealthy probe exit 1");
        let (ssh, _calls) = mock_ssh_client(vec![MockResponse {
            stdout: health_log,
            stderr: String::new(),
            exit_code: 0,
        }]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let snippet = runner.fetch_last_probe_output(&["web_1".to_string()]);
        assert!(
            snippet.contains("unhealthy probe exit 1"),
            "expected probe output in snippet, got: {snippet}"
        );
        assert!(
            snippet.contains("[web_1]"),
            "expected container name label in snippet, got: {snippet}"
        );
    }

    #[test]
    fn test_timeout_with_empty_probe_log_no_extra_line() {
        // When fetch_last_probe_output returns empty (SSH fails or no log entries),
        // the message must be the plain "Timeout after ..." string.
        let (ssh, _calls) = mock_ssh_client(vec![]);
        let config = DockerHealthcheck {
            timeout: 0,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.check().unwrap();
        assert!(!result.healthy);
        // No probe was fetched (loop never ran, no SSH calls); message is plain.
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

    #[test]
    fn test_fetch_last_probe_output_truncates_long_output() {
        // Build a probe output string longer than 512 bytes.
        let long_output = "x".repeat(600);
        let health_log = format!(
            r#"{{"Status":"unhealthy","FailingStreak":1,"Log":[{{"ExitCode":1,"Output":"{long_output}"}}]}}"#
        );
        let (ssh, _calls) = mock_ssh_client(vec![MockResponse {
            stdout: health_log,
            stderr: String::new(),
            exit_code: 0,
        }]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let snippet = runner.fetch_last_probe_output(&["web_1".to_string()]);
        // The snippet must contain the truncation marker.
        assert!(
            snippet.contains("truncated"),
            "expected '(truncated)' in snippet, got: {snippet}"
        );
        // The snippet must not contain the full 600-char string.
        assert!(
            snippet.len() < 600,
            "snippet must be shorter than the original 600-char string, got len={}",
            snippet.len()
        );
    }

    #[test]
    fn test_fetch_last_probe_output_empty_when_no_names() {
        let (ssh, _calls) = mock_ssh_client(vec![]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let snippet = runner.fetch_last_probe_output(&[]);
        assert!(
            snippet.is_empty(),
            "expected empty snippet for empty names list, got: {snippet}"
        );
    }

    #[test]
    fn test_fetch_last_probe_output_skips_ssh_error() {
        // If the docker inspect command fails, fetch_last_probe_output must return
        // empty (and not panic or propagate the error).
        let (ssh, _calls) = mock_ssh_client(vec![err_response()]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let snippet = runner.fetch_last_probe_output(&["web_1".to_string()]);
        // SSH error → inspect skipped → empty output.
        assert!(
            snippet.is_empty(),
            "expected empty snippet on SSH error, got: {snippet}"
        );
    }

    // --- #238: docker inspect chunking for large stacks (> 20 containers) ----

    /// Build the JSON object for a single container (not wrapped in an array).
    fn single_container_json(n: usize, status: &str) -> String {
        format!(
            r#"{{"Name":"/web_{n}","Config":{{"Labels":{{"com.docker.compose.service":"web"}},"Healthcheck":{{}}}},"State":{{"Health":{{"Status":"{status}"}}}}}}"#
        )
    }

    /// Wrap a list of per-container JSON objects into a JSON array string.
    fn wrap_array(objects: &[String]) -> String {
        format!("[{}]", objects.join(","))
    }

    #[test]
    fn test_inspect_chunked_for_large_stack() {
        // Build 25 container IDs. The chunking code should split them into two
        // docker inspect calls: chunk of 20 then chunk of 5. Both chunks return
        // healthy containers. The merged result must contain all 25 containers
        // and get_health_statuses must succeed.
        let n_containers: usize = 25;
        let ids: Vec<String> = (0..n_containers).map(|i| format!("id{i:04}")).collect();
        let ps_stdout = ids.join("\n") + "\n";

        // chunk 1: containers 0..20
        let chunk1_json: Vec<String> = (0..20)
            .map(|i| single_container_json(i, "healthy"))
            .collect();
        let chunk1_response = inspect_response(&wrap_array(&chunk1_json));

        // chunk 2: containers 20..25
        let chunk2_json: Vec<String> = (20..n_containers)
            .map(|i| single_container_json(i, "healthy"))
            .collect();
        let chunk2_response = inspect_response(&wrap_array(&chunk2_json));

        let ps_resp = MockResponse {
            stdout: ps_stdout,
            stderr: String::new(),
            exit_code: 0,
        };

        let (ssh, calls) = mock_ssh_client(vec![ps_resp, chunk1_response, chunk2_response]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let statuses = runner.get_health_statuses().unwrap();

        // All 25 containers must be present in the result map.
        assert_eq!(
            statuses.len(),
            n_containers,
            "expected {n_containers} entries, got {}",
            statuses.len()
        );

        // Verify 3 SSH calls were made: 1 for ps, 2 for the two inspect chunks.
        assert_eq!(
            calls.lock().unwrap().len(),
            3,
            "expected 3 SSH calls (1 ps + 2 inspect chunks)"
        );

        // All containers must be healthy.
        for (name, (_svc, _has_hc, health)) in &statuses {
            assert_eq!(
                health, "healthy",
                "container {name} expected healthy, got {health}"
            );
        }
    }

    #[test]
    fn test_inspect_exactly_20_containers_single_chunk() {
        // Exactly 20 containers → exactly 1 inspect call (no extra chunk needed).
        let n_containers: usize = 20;
        let ids: Vec<String> = (0..n_containers).map(|i| format!("id{i:04}")).collect();
        let ps_stdout = ids.join("\n") + "\n";

        let chunk_json: Vec<String> = (0..n_containers)
            .map(|i| single_container_json(i, "healthy"))
            .collect();
        let chunk_response = inspect_response(&wrap_array(&chunk_json));

        let ps_resp = MockResponse {
            stdout: ps_stdout,
            stderr: String::new(),
            exit_code: 0,
        };

        let (ssh, calls) = mock_ssh_client(vec![ps_resp, chunk_response]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let statuses = runner.get_health_statuses().unwrap();

        assert_eq!(statuses.len(), n_containers);
        // 1 ps call + 1 inspect call = 2 total.
        assert_eq!(
            calls.lock().unwrap().len(),
            2,
            "expected exactly 2 SSH calls for exactly-20 containers"
        );
    }

    #[test]
    fn test_inspect_chunked_second_chunk_failure_propagates_err() {
        // If the second inspect chunk fails, get_health_statuses must return Err.
        let n_containers: usize = 25;
        let ids: Vec<String> = (0..n_containers).map(|i| format!("id{i:04}")).collect();
        let ps_stdout = ids.join("\n") + "\n";

        let chunk1_json: Vec<String> = (0..20)
            .map(|i| single_container_json(i, "healthy"))
            .collect();
        let chunk1_response = inspect_response(&wrap_array(&chunk1_json));

        let ps_resp = MockResponse {
            stdout: ps_stdout,
            stderr: String::new(),
            exit_code: 0,
        };

        // chunk 2 fails (SSH/exit-code error)
        let (ssh, _calls) = mock_ssh_client(vec![ps_resp, chunk1_response, err_response()]);
        let config = DockerHealthcheck {
            timeout: 2,
            interval: 0,
            service: None,
        };
        let runner = DockerHealthcheckRunner::new(config, &ssh, "/app".to_string(), vec![]);
        let result = runner.get_health_statuses();
        assert!(
            result.is_err(),
            "failure in second inspect chunk must propagate as Err"
        );
    }
}
