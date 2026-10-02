//! logs — tail a service's container logs over SSH.
//!
//! Resolves the service to a single node+container via [`crate::discovery`],
//! then runs `docker logs` over SSH as the connection user (`HL_SSH_USER`).

use crate::config::Config;
use crate::discovery::{resolve_container, which};
use crate::error::{HlError, Result};
use crate::frag;
use crate::inventory::Inventory;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;
use crate::types::LogsResult;

// ---------------------------------------------------------------------------
// logs
// ---------------------------------------------------------------------------

/// Tail a service's container logs over SSH.
///
/// # Arguments
///
/// * `runner`  – SSH execution backend.
/// * `inv`     – Node inventory.
/// * `cfg`     – Runtime configuration (connection user, tail cap, …).
/// * `service` – Service name to look up via `which`.
/// * `node`    – Optional node constraint; `None` searches all enabled nodes.
/// * `tail`    – Number of log lines to fetch (capped at `cfg.log_tail_max`).
/// * `since`   – Optional `--since` duration/timestamp forwarded to `docker logs`.
///
/// # Errors
///
/// Returns `Err` when:
/// - `which` fails or the target is not found / ambiguous.
/// - The resolved node is missing from the inventory (`NotFound`).
/// - The SSH call fails (`Ssh` variant).
pub async fn logs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    tail: u32,
    since: Option<&str>,
) -> Result<LogsResult> {
    // Step 1: discover and resolve to a single container.  Logs are per
    // container, not per project, so a multi-service project must not collapse
    // to an arbitrary member — `resolve_container` prefers the service sharing
    // the queried name and otherwise reports the choice as ambiguous.
    let w = which(runner, inv, cfg, service, node).await?;
    let m = resolve_container(w.matches, node, service)?;

    // Step 2: resolve SSH host from inventory.
    let entry = inv.get(&m.node).ok_or_else(|| HlError::NotFound {
        message: format!("node '{}' not found in inventory", m.node),
    })?;
    let host = entry.ssh_host.as_str();

    // Step 3: cap tail at the configured maximum.
    let n = tail.min(cfg.log_tail_max);

    // Step 4: build the remote docker logs command.
    let mut cmd = RemoteCmd::new("docker")?
        .push_literal(frag!("logs"))
        .push_literal(frag!("--tail"))
        .arg(&n.to_string())?;
    if let Some(s) = since {
        cmd = cmd.push_literal(frag!("--since")).arg(s)?;
    }
    let cmd = cmd.operand(&m.container)?.push_literal(frag!("2>&1"));

    // Step 5: execute and collect lines.
    let output = runner.run_remote(host, &cfg.deploy_user, &cmd).await?;
    let lines: Vec<String> = output.stdout.lines().map(str::to_string).collect();

    // Step 6: return the result.
    Ok(LogsResult {
        service: m.service,
        node: m.node,
        lines,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SshError;
    use crate::inventory::Inventory;
    use crate::ssh::SshOutput;

    // -----------------------------------------------------------------------
    // ScriptedRunner
    // -----------------------------------------------------------------------

    /// A scripting rule: `(host_substring, command_substring, response)`.
    /// `None` matches anything; `Err(())` simulates a connection failure.
    type Rule = (
        Option<&'static str>,
        Option<&'static str>,
        std::result::Result<&'static str, ()>,
    );

    /// A test-only SSH runner that returns canned responses based on command
    /// content and host, rather than a FIFO queue.  First matching rule wins.
    struct ScriptedRunner {
        rules: Vec<Rule>,
    }

    impl ScriptedRunner {
        fn new(rules: Vec<Rule>) -> Self {
            Self { rules }
        }
    }

    #[async_trait::async_trait]
    impl SshRunner for ScriptedRunner {
        async fn run_remote(
            &self,
            host: &str,
            _user: &str,
            command: &RemoteCmd,
        ) -> std::result::Result<SshOutput, SshError> {
            let command = command.to_command_string();
            for (host_sub, cmd_sub, response) in &self.rules {
                let host_match = host_sub.is_none_or(|h| host.contains(h));
                let cmd_match = cmd_sub.is_none_or(|c| command.contains(c));
                if host_match && cmd_match {
                    return match response {
                        Ok(stdout) => Ok(SshOutput::ok(stdout)),
                        Err(()) => Err(SshError::Connection {
                            node: host.to_string(),
                            message: "simulated connection failure".to_string(),
                        }),
                    };
                }
            }
            // No rule matched — return empty output.
            Ok(SshOutput::ok(""))
        }
    }

    // -----------------------------------------------------------------------
    // Fixtures
    // -----------------------------------------------------------------------

    /// Single-node inventory with nodeA running on nodea.host.
    const INV_ONE_NODE: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        zfs: false
        enabled: true
"#;

    /// Two-node inventory — used for the ambiguous service test.
    const INV_TWO_NODES: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        zfs: false
        enabled: true
    nodeB:
        ssh_host: nodeb.host
        ssh_user: bob
        docker_root: /srv/docker
        zfs: false
        enabled: true
"#;

    fn one_node_inv() -> Inventory {
        Inventory::from_str(INV_ONE_NODE).expect("fixture must parse")
    }

    fn two_node_inv() -> Inventory {
        Inventory::from_str(INV_TWO_NODES).expect("fixture must parse")
    }

    fn test_cfg() -> Config {
        Config::with_data_root("/data/homelab-admin")
    }

    /// Build the unit-separator-delimited docker ps row that the ScriptedRunner
    /// will return for the `which` probe.
    fn ps_row(name: &str, project: &str, service: &str) -> String {
        // Fields: Names, State, Status, Image, config_files, working_dir, project, service, Ports
        let sep = '\u{1f}';
        format!(
            "{name}{sep}running{sep}Up 1 day{sep}img:latest{sep}{sep}/data/docker/{project}{sep}{project}{sep}{service}{sep}"
        )
    }

    // -----------------------------------------------------------------------
    // Happy path
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn happy_path_returns_lines_and_correct_metadata() {
        let ps = ps_row("jellyfin", "jellyfin", "jellyfin");
        let ps_static: &'static str = Box::leak(ps.into_boxed_str());

        let log_output = "2026-06-06T00:00:01Z line one\n2026-06-06T00:00:02Z line two\n2026-06-06T00:00:03Z line three";

        let runner = ScriptedRunner::new(vec![
            // which probe — docker ps with project label filter
            (
                Some("nodea"),
                Some("com.docker.compose.project=jellyfin"),
                Ok(ps_static),
            ),
            // docker logs call
            (Some("nodea"), Some("docker logs"), Ok(log_output)),
        ]);

        let inv = one_node_inv();
        let cfg = test_cfg();
        let result = logs(&runner, &inv, &cfg, "jellyfin", None, 100, None)
            .await
            .expect("logs must succeed");

        assert_eq!(result.service, "jellyfin", "service name mismatch");
        assert_eq!(result.node, "nodeA", "node name mismatch");
        assert_eq!(result.lines.len(), 3, "expected 3 log lines");
    }

    /// Verify the issued `docker logs` command includes `--tail`, the container
    /// name, and `2>&1`.
    #[tokio::test]
    async fn happy_path_command_shape() {
        let ps = ps_row("myapp", "myapp", "web");
        let ps_static: &'static str = Box::leak(ps.into_boxed_str());

        // We capture the issued command by using a MockSshRunner for the
        // second call and a ScriptedRunner shim for the first (which) call.
        // Simpler: use two rules on a ScriptedRunner and inspect recorded
        // calls via a thin wrapper that appends to a shared vec.
        use std::sync::{Arc, Mutex};

        struct CapturingRunner {
            inner: ScriptedRunner,
            commands: Arc<Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl SshRunner for CapturingRunner {
            async fn run_remote(
                &self,
                host: &str,
                user: &str,
                command: &RemoteCmd,
            ) -> std::result::Result<SshOutput, SshError> {
                self.commands
                    .lock()
                    .unwrap()
                    .push(command.to_command_string());
                self.inner.run_remote(host, user, command).await
            }
        }

        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let runner = CapturingRunner {
            inner: ScriptedRunner::new(vec![
                (
                    Some("nodea"),
                    Some("com.docker.compose.project=myapp"),
                    Ok(ps_static),
                ),
                (Some("nodea"), Some("docker logs"), Ok("log line")),
            ]),
            commands: Arc::clone(&captured),
        };

        let inv = one_node_inv();
        let cfg = test_cfg();
        logs(&runner, &inv, &cfg, "myapp", None, 50, None)
            .await
            .expect("logs must succeed");

        let cmds = captured.lock().unwrap().clone();
        // The last command issued should be the docker logs command.
        let logs_cmd = cmds
            .iter()
            .find(|c| c.contains("docker logs"))
            .expect("docker logs command must be issued");

        assert!(
            logs_cmd.contains("--tail"),
            "command must contain --tail; got: {logs_cmd}"
        );
        assert!(
            logs_cmd.contains("myapp"),
            "command must contain container name; got: {logs_cmd}"
        );
        assert!(
            logs_cmd.contains("2>&1"),
            "command must contain 2>&1; got: {logs_cmd}"
        );
    }

    // -----------------------------------------------------------------------
    // Tail capping
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn tail_capped_at_log_tail_max() {
        let ps = ps_row("svc", "svc", "svc");
        let ps_static: &'static str = Box::leak(ps.into_boxed_str());

        use std::sync::{Arc, Mutex};

        struct CapturingRunner {
            inner: ScriptedRunner,
            commands: Arc<Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl SshRunner for CapturingRunner {
            async fn run_remote(
                &self,
                host: &str,
                user: &str,
                command: &RemoteCmd,
            ) -> std::result::Result<SshOutput, SshError> {
                self.commands
                    .lock()
                    .unwrap()
                    .push(command.to_command_string());
                self.inner.run_remote(host, user, command).await
            }
        }

        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let runner = CapturingRunner {
            inner: ScriptedRunner::new(vec![
                (
                    Some("nodea"),
                    Some("com.docker.compose.project=svc"),
                    Ok(ps_static),
                ),
                (Some("nodea"), Some("docker logs"), Ok("a line")),
            ]),
            commands: Arc::clone(&captured),
        };

        let inv = one_node_inv();
        // Default config has log_tail_max = 500.
        let cfg = test_cfg();
        assert_eq!(cfg.log_tail_max, 500);

        logs(&runner, &inv, &cfg, "svc", None, 10_000, None)
            .await
            .expect("logs must succeed");

        let cmds = captured.lock().unwrap().clone();
        let logs_cmd = cmds
            .iter()
            .find(|c| c.contains("docker logs"))
            .expect("docker logs command must be issued");

        assert!(
            logs_cmd.contains("--tail 500"),
            "tail must be capped at 500; got: {logs_cmd}"
        );
        assert!(
            !logs_cmd.contains("10000"),
            "uncapped value must not appear; got: {logs_cmd}"
        );
    }

    // -----------------------------------------------------------------------
    // Since flag
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn since_flag_included_in_command() {
        let ps = ps_row("traefik", "traefik", "traefik");
        let ps_static: &'static str = Box::leak(ps.into_boxed_str());

        use std::sync::{Arc, Mutex};

        struct CapturingRunner {
            inner: ScriptedRunner,
            commands: Arc<Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl SshRunner for CapturingRunner {
            async fn run_remote(
                &self,
                host: &str,
                user: &str,
                command: &RemoteCmd,
            ) -> std::result::Result<SshOutput, SshError> {
                self.commands
                    .lock()
                    .unwrap()
                    .push(command.to_command_string());
                self.inner.run_remote(host, user, command).await
            }
        }

        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let runner = CapturingRunner {
            inner: ScriptedRunner::new(vec![
                (
                    Some("nodea"),
                    Some("com.docker.compose.project=traefik"),
                    Ok(ps_static),
                ),
                (Some("nodea"), Some("docker logs"), Ok("a log line")),
            ]),
            commands: Arc::clone(&captured),
        };

        let inv = one_node_inv();
        let cfg = test_cfg();
        logs(&runner, &inv, &cfg, "traefik", None, 100, Some("10m"))
            .await
            .expect("logs must succeed");

        let cmds = captured.lock().unwrap().clone();
        let logs_cmd = cmds
            .iter()
            .find(|c| c.contains("docker logs"))
            .expect("docker logs command must be issued");

        assert!(
            logs_cmd.contains("--since"),
            "command must contain --since; got: {logs_cmd}"
        );
        assert!(
            logs_cmd.contains("10m"),
            "command must contain the since value; got: {logs_cmd}"
        );
    }

    // -----------------------------------------------------------------------
    // Ambiguous service
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn ambiguous_service_returns_err() {
        // Both nodes return the same service — resolve_container should fire Ambiguous.
        let ps_a = ps_row("myapp", "myapp", "myapp");
        let ps_b = ps_row("myapp", "myapp", "myapp");
        let ps_a_static: &'static str = Box::leak(ps_a.into_boxed_str());
        let ps_b_static: &'static str = Box::leak(ps_b.into_boxed_str());

        let runner = ScriptedRunner::new(vec![
            (
                Some("nodea"),
                Some("com.docker.compose.project=myapp"),
                Ok(ps_a_static),
            ),
            (
                Some("nodeb"),
                Some("com.docker.compose.project=myapp"),
                Ok(ps_b_static),
            ),
        ]);

        let inv = two_node_inv();
        let cfg = test_cfg();
        let result = logs(&runner, &inv, &cfg, "myapp", None, 100, None).await;

        assert!(result.is_err(), "ambiguous service must return Err");
        match result.unwrap_err() {
            HlError::Ambiguous { .. } => {} // expected
            other => panic!("expected HlError::Ambiguous, got: {other:?}"),
        }
    }

    /// A multi-service project (e.g. `myapp` has a `myapp` container and a
    /// `worker` container) must pick the container whose service name matches
    /// the query, not an arbitrary/first one — this is what `resolve_container`
    /// buys over `resolve_target` at the `logs` level.
    #[tokio::test]
    async fn multi_service_project_picks_matching_service() {
        let sep = '\u{1f}';
        let row_myapp = ps_row("myapp", "myapp", "myapp");
        let row_worker = format!(
            "myapp-worker{sep}running{sep}Up 1 day{sep}img:latest{sep}{sep}/data/docker/myapp{sep}myapp{sep}worker{sep}"
        );
        let combined = format!("{row_myapp}\n{row_worker}");
        let combined_static: &'static str = Box::leak(combined.into_boxed_str());

        let runner = ScriptedRunner::new(vec![
            (
                Some("nodea"),
                Some("com.docker.compose.project=myapp"),
                Ok(combined_static),
            ),
            (Some("nodea"), Some("docker logs"), Ok("a log line")),
        ]);

        let inv = one_node_inv();
        let cfg = test_cfg();
        let result = logs(&runner, &inv, &cfg, "myapp", None, 100, None)
            .await
            .expect("logs must resolve the service sharing the project's name");

        assert_eq!(
            result.service, "myapp",
            "must pick the container whose service matches the query, not 'worker'"
        );
    }
}
