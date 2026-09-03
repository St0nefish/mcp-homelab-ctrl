//! Service discovery: `which` and `status` over SSH-exec.
//!
//! Each node operation is run as `ssh <HL_SSH_USER>@<ssh_host> 'docker ps ...'` via
//! the [`SshRunner`] trait.  This intentionally differs from `docker --context`
//! (DESIGN §3.3).

use futures::future::join_all;

use crate::config::Config;
use crate::error::{HlError, Result, SshError};
use crate::inventory::Inventory;
use crate::remote_cmd::validate_identifier;
use crate::ssh::{SshRunner, shell_quote};
use crate::types::{ContainerInfo, NodeStatus, ServiceMatch, StatusResult, WhichResult};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// ASCII Unit Separator (U+001F) used as column delimiter in `docker ps` output.
const SEP: char = '\u{1f}';

/// `docker ps --format` template.  Fields in order:
/// Names, State, Status, Image,
/// config_files label, working_dir label, project label, service label, Ports.
const PS_FORMAT: &str = "{{.Names}}\u{1f}{{.State}}\u{1f}{{.Status}}\u{1f}{{.Image}}\u{1f}{{.Label \"com.docker.compose.project.config_files\"}}\u{1f}{{.Label \"com.docker.compose.project.working_dir\"}}\u{1f}{{.Label \"com.docker.compose.project\"}}\u{1f}{{.Label \"com.docker.compose.service\"}}\u{1f}{{.Ports}}";

// ---------------------------------------------------------------------------
// Row parsing
// ---------------------------------------------------------------------------

/// A parsed row from `docker ps` output.
#[derive(Debug, Clone)]
struct PsRow {
    name: String,
    state: String,
    status: String,
    image: String,
    config_files: String,
    working_dir: String,
    project: String,
    service: String,
    ports: String,
}

impl PsRow {
    /// Parse a single `docker ps` output line split on [`SEP`].
    /// Returns `None` for blank lines or lines with too few fields.
    fn parse(line: &str) -> Option<Self> {
        if line.trim().is_empty() {
            return None;
        }
        let parts: Vec<&str> = line.split(SEP).collect();
        if parts.len() < 9 {
            return None;
        }
        Some(Self {
            name: parts[0].to_string(),
            state: parts[1].to_string(),
            status: parts[2].to_string(),
            image: parts[3].to_string(),
            config_files: parts[4].to_string(),
            working_dir: parts[5].to_string(),
            project: parts[6].to_string(),
            service: parts[7].to_string(),
            ports: parts[8].to_string(),
        })
    }

    /// Dedup key: `<node>|<working_dir_or_name>`.
    fn dedup_key(&self, node: &str) -> String {
        let location = if !self.working_dir.is_empty() {
            &self.working_dir
        } else {
            &self.name
        };
        format!("{}|{}", node, location)
    }

    /// Build the `compose_path` string from this row + inventory docker_root.
    fn compose_path(&self, docker_root: Option<&str>, queried_service: &str) -> String {
        // If the config_files label is set, use it directly.
        if !self.config_files.is_empty() {
            return self.config_files.clone();
        }
        // Fallback: construct from docker_root if available.
        let root = match docker_root {
            Some(r) if !r.is_empty() => r,
            _ => return String::new(),
        };
        let dir = if !self.project.is_empty() {
            self.project.clone()
        } else {
            queried_service.to_string()
        };
        format!("{}/{}/compose.yaml", root, dir)
    }

    /// The service name to surface: compose-service label → project label → container name.
    fn resolved_service(&self) -> String {
        if !self.service.is_empty() {
            return self.service.clone();
        }
        if !self.project.is_empty() {
            return self.project.clone();
        }
        self.name.clone()
    }

    /// Split `.Ports` on `, `, dropping empty strings.
    fn parsed_ports(&self) -> Vec<String> {
        self.ports
            .split(", ")
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Command builders
// ---------------------------------------------------------------------------

/// Build a `docker ps -a --filter <filter> --format <fmt>` command string.
/// If `filter` is `None`, omits `--filter` and uses `-a` only when `include_all`.
fn build_docker_ps_cmd(
    filter: Option<&str>,
    include_all: bool,
) -> std::result::Result<String, SshError> {
    let fmt = shell_quote(PS_FORMAT)?;
    let mut cmd = String::from("docker ps");
    if include_all || filter.is_some() {
        cmd.push_str(" -a");
    }
    if let Some(f) = filter {
        let fq = shell_quote(f)?;
        cmd.push_str(&format!(" --filter {}", fq));
    }
    cmd.push_str(&format!(" --format {}", fmt));
    Ok(cmd)
}

/// Run a docker ps command on one node and parse rows.
/// Returns `Ok(vec)` (possibly empty); propagates SSH errors.
async fn ps_on_node(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    filter: Option<&str>,
    include_all: bool,
) -> std::result::Result<Vec<PsRow>, SshError> {
    let cmd = build_docker_ps_cmd(filter, include_all)?;
    let output = runner.run_remote(host, user, &cmd).await?;
    let rows = output.stdout.lines().filter_map(PsRow::parse).collect();
    Ok(rows)
}

// ---------------------------------------------------------------------------
// which
// ---------------------------------------------------------------------------

/// Discover where a service runs.
///
/// Fans out across all target nodes, tries three exact filter strategies in
/// order, then falls back to fuzzy substring matching on image/container name.
/// Returns all matches — ambiguity is NOT an error here; that is enforced by
/// [`resolve_target`].
pub async fn which(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
) -> Result<WhichResult> {
    // CE-4: reject service names that start with '-' or contain characters
    // outside [A-Za-z0-9._-] before they can reach any docker --filter string.
    validate_identifier("service", service).map_err(HlError::from)?;

    // Determine target nodes.
    let targets: Vec<(&str, _)> = match node {
        Some(name) => {
            // Single named node — must exist and be enabled.
            match inv.get(name) {
                Some(entry) if entry.enabled => vec![(name, entry)],
                Some(_) => vec![], // disabled — treat as empty (or could error)
                None => {
                    return Err(HlError::UnknownNode {
                        node: name.to_string(),
                    });
                }
            }
        }
        None => inv.enabled_nodes().collect(),
    };

    let user = cfg.deploy_user.as_str();

    // Three exact strategies.
    let strategies: &[(&str, &str)] = &[
        (
            "label",
            &format!("label=com.docker.compose.project={service}"),
        ),
        (
            "label",
            &format!("label=com.docker.compose.service={service}"),
        ),
        ("name", &format!("name=^{service}$")),
    ];

    for (_kind, filter) in strategies {
        let futs: Vec<_> = targets
            .iter()
            .map(|(name, entry)| {
                let host = entry.ssh_host.as_str();
                let filter: &str = filter;
                async move {
                    let rows = ps_on_node(runner, host, user, Some(filter), true).await;
                    (*name, entry, rows)
                }
            })
            .collect();

        let results = join_all(futs).await;

        // Collect rows, dedup by location key.
        let mut seen_keys: Vec<String> = Vec::new();
        let mut matches: Vec<ServiceMatch> = Vec::new();

        for (node_name, entry, rows_result) in results {
            let rows = match rows_result {
                Ok(r) => r,
                // Command ran but produced a non-zero exit (docker found nothing) —
                // treat as empty results for this node.
                Err(SshError::RemoteExit { .. }) => continue,
                // Infrastructure failure: the node is unreachable or the command
                // could not be spawned.  Propagate so the operator sees
                // "node unreachable" instead of a silent "service not found".
                Err(e) => return Err(HlError::from(e)),
            };
            for row in &rows {
                let key = row.dedup_key(node_name);
                if seen_keys.contains(&key) {
                    continue;
                }
                seen_keys.push(key);
                let compose_path = row.compose_path(entry.docker_root.as_deref(), service);
                matches.push(ServiceMatch {
                    service: row.resolved_service(),
                    node: node_name.to_string(),
                    container: row.name.clone(),
                    state: row.state.clone(),
                    status: row.status.clone(),
                    image: row.image.clone(),
                    compose_path,
                    ports: row.parsed_ports(),
                });
            }
        }

        if !matches.is_empty() {
            return Ok(WhichResult {
                query: service.to_string(),
                matches,
            });
        }
    }

    // Fuzzy fallback: no filter, substring match on image or container name.
    let q = service.to_lowercase();

    let futs: Vec<_> = targets
        .iter()
        .map(|(name, entry)| {
            let host = entry.ssh_host.as_str();
            async move {
                let rows = ps_on_node(runner, host, user, None, true).await;
                (*name, entry, rows)
            }
        })
        .collect();

    let results = join_all(futs).await;

    let mut seen_keys: Vec<String> = Vec::new();
    let mut matches: Vec<ServiceMatch> = Vec::new();

    for (node_name, entry, rows_result) in results {
        let rows = match rows_result {
            Ok(r) => r,
            Err(SshError::RemoteExit { .. }) => continue,
            Err(e) => return Err(HlError::from(e)),
        };
        for row in &rows {
            let image_lc = row.image.to_lowercase();
            let name_lc = row.name.to_lowercase();
            if !image_lc.contains(&q) && !name_lc.contains(&q) {
                continue;
            }
            let key = row.dedup_key(node_name);
            if seen_keys.contains(&key) {
                continue;
            }
            seen_keys.push(key);
            let compose_path = row.compose_path(entry.docker_root.as_deref(), service);
            matches.push(ServiceMatch {
                service: row.resolved_service(),
                node: node_name.to_string(),
                container: row.name.clone(),
                state: row.state.clone(),
                status: row.status.clone(),
                image: row.image.clone(),
                compose_path,
                ports: row.parsed_ports(),
            });
        }
    }

    Ok(WhichResult {
        query: service.to_string(),
        matches,
    })
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

/// Query container status across nodes.
///
/// Returns `Err(HlError::UnknownNode)` when `node` names a node that is not
/// present (or not enabled) in the inventory — mirrors the `which()` contract.
/// Unreachable *known* nodes produce a `NodeStatus { reachable: false, error: Some(...) }`
/// entry rather than failing at the top level.
pub async fn status(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: Option<&str>,
    match_name: Option<&str>,
    include_all: bool,
) -> Result<StatusResult> {
    let user = cfg.deploy_user.as_str();

    let targets: Vec<(&str, _)> = match node {
        Some(name) => {
            // CD-7: mirror which() — unknown/disabled node is an explicit error,
            // not a silent empty result that the operator reads as "success".
            match inv.get(name) {
                Some(entry) if entry.enabled => vec![(name, entry)],
                _ => {
                    return Err(HlError::UnknownNode {
                        node: name.to_string(),
                    });
                }
            }
        }
        None => inv.enabled_nodes().collect(),
    };

    let futs: Vec<_> = targets
        .iter()
        .map(|(node_name, entry)| {
            let host = entry.ssh_host.as_str();
            async move {
                let result = ps_on_node(runner, host, user, None, include_all).await;
                match result {
                    Ok(rows) => {
                        let containers: Vec<ContainerInfo> = rows
                            .into_iter()
                            .filter(|row| match_name.map(|m| row.name.contains(m)).unwrap_or(true))
                            .map(|row| {
                                let ports = row.parsed_ports();
                                ContainerInfo {
                                    name: row.name,
                                    image: row.image,
                                    state: row.state,
                                    status: row.status,
                                    ports,
                                }
                            })
                            .collect();
                        NodeStatus {
                            node: node_name.to_string(),
                            reachable: true,
                            containers: Some(containers),
                            error: None,
                        }
                    }
                    Err(e) => NodeStatus {
                        node: node_name.to_string(),
                        reachable: false,
                        containers: None,
                        error: Some(e.to_string()),
                    },
                }
            }
        })
        .collect();

    let nodes = join_all(futs).await;
    Ok(StatusResult { nodes })
}

// ---------------------------------------------------------------------------
// resolve_target
// ---------------------------------------------------------------------------

/// Resolve a list of `which` matches to exactly one, enforcing ambiguity.
///
/// - Optionally filter by node name first.
/// - 0 matches → `Err(HlError::NotFound)`
/// - 1 match → `Ok(match)`
/// - 2+ matches → `Err(HlError::Ambiguous)`
pub fn resolve_target(matches: Vec<ServiceMatch>, node: Option<&str>) -> Result<ServiceMatch> {
    let filtered: Vec<ServiceMatch> = match node {
        Some(n) => matches.into_iter().filter(|m| m.node == n).collect(),
        None => matches,
    };

    match filtered.len() {
        1 => Ok(filtered.into_iter().next().unwrap()),
        0 => Err(HlError::NotFound {
            message: "no matching service found".to_string(),
        }),
        _ => {
            let candidates: Vec<serde_json::Value> = filtered
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "node": m.node,
                        "service": m.service,
                        "container": m.container,
                    })
                })
                .collect();
            Err(HlError::Ambiguous {
                message: format!("service matched {} locations", filtered.len()),
                candidates,
            })
        }
    }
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

    /// Error kind for scripted rules.
    enum RuleErr {
        /// Simulate a transport-level connection failure.
        Connection,
        /// Simulate a remote command that ran but exited non-zero (e.g. docker
        /// returned exit 1 with no matching containers).
        RemoteExit { code: i32, stderr: &'static str },
    }

    /// A scripting rule: `(host_substring, command_substring, response)`.
    /// `None` matches anything.
    type Rule = (
        Option<&'static str>,
        Option<&'static str>,
        std::result::Result<&'static str, RuleErr>,
    );

    /// A test-only SSH runner that returns canned responses based on command
    /// content and host, rather than a FIFO queue.
    struct ScriptedRunner {
        /// First matching rule wins.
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
            command: &str,
        ) -> std::result::Result<SshOutput, SshError> {
            for (host_sub, cmd_sub, response) in &self.rules {
                let host_match = host_sub.is_none_or(|h| host.contains(h));
                let cmd_match = cmd_sub.is_none_or(|c| command.contains(c));
                if host_match && cmd_match {
                    return match response {
                        Ok(stdout) => Ok(SshOutput::ok(stdout)),
                        Err(RuleErr::Connection) => Err(SshError::Connection {
                            node: host.to_string(),
                            message: "simulated connection failure".to_string(),
                        }),
                        Err(RuleErr::RemoteExit { code, stderr }) => Err(SshError::RemoteExit {
                            node: host.to_string(),
                            code: *code,
                            stderr: (*stderr).to_string(),
                        }),
                    };
                }
            }
            // No rule matched — return empty output.
            Ok(SshOutput::ok(""))
        }
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// Two-node inventory: "nodeA" (ssh: nodea.host, docker_root: /data/docker)
    /// and "nodeB" (ssh: nodeb.host, docker_root: /srv/docker), both enabled.
    const INV_YAML: &str = r#"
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

    fn test_inv() -> Inventory {
        Inventory::from_str(INV_YAML).expect("fixture must parse")
    }

    fn test_cfg() -> Config {
        Config::with_data_root("/data/homelab-admin")
    }

    /// Build a docker ps output row with the unit separator.
    #[allow(clippy::too_many_arguments)]
    fn ps_row(
        name: &str,
        state: &str,
        status: &str,
        image: &str,
        config_files: &str,
        working_dir: &str,
        project: &str,
        service: &str,
        ports: &str,
    ) -> String {
        [
            name,
            state,
            status,
            image,
            config_files,
            working_dir,
            project,
            service,
            ports,
        ]
        .join(&SEP.to_string())
    }

    // -----------------------------------------------------------------------
    // which tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn which_exact_project_match_one_node() {
        // nodeA returns a project-label match; nodeB returns nothing.
        let row = ps_row(
            "jellyfin",
            "running",
            "Up 3 days",
            "jellyfin/jellyfin:10.9.6",
            "/data/docker/jellyfin/docker-compose.yaml",
            "/data/docker/jellyfin",
            "jellyfin",
            "jellyfin",
            "8096/tcp",
        );
        let runner = ScriptedRunner::new(vec![
            // nodeA: project-match returns the row
            (
                Some("nodea"),
                Some("com.docker.compose.project=jellyfin"),
                Ok(Box::leak(row.into_boxed_str())),
            ),
        ]);

        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "jellyfin", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.query, "jellyfin");
        assert_eq!(result.matches.len(), 1, "expected exactly 1 match");
        let m = &result.matches[0];
        assert_eq!(m.node, "nodeA");
        assert_eq!(m.container, "jellyfin");
        assert_eq!(m.state, "running");
    }

    #[tokio::test]
    async fn which_same_service_on_two_nodes_returns_both() {
        // Both nodes return a project-label match for "myapp".
        let row_a = ps_row(
            "myapp",
            "running",
            "Up 1 day",
            "myapp:latest",
            "",
            "/data/docker/myapp",
            "myapp",
            "myapp",
            "",
        );
        let row_b = ps_row(
            "myapp",
            "running",
            "Up 2 days",
            "myapp:latest",
            "",
            "/srv/docker/myapp",
            "myapp",
            "myapp",
            "",
        );
        let row_a_static = Box::leak(row_a.into_boxed_str()) as &'static str;
        let row_b_static = Box::leak(row_b.into_boxed_str()) as &'static str;

        let runner = ScriptedRunner::new(vec![
            (
                Some("nodea"),
                Some("com.docker.compose.project=myapp"),
                Ok(row_a_static),
            ),
            (
                Some("nodeb"),
                Some("com.docker.compose.project=myapp"),
                Ok(row_b_static),
            ),
        ]);

        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "myapp", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.matches.len(), 2, "both nodes should match");
        let nodes: Vec<&str> = result.matches.iter().map(|m| m.node.as_str()).collect();
        assert!(nodes.contains(&"nodeA"), "nodeA must be in results");
        assert!(nodes.contains(&"nodeB"), "nodeB must be in results");
    }

    #[tokio::test]
    async fn which_fuzzy_fallback_by_image_substring() {
        // Exact strategies all return empty; fuzzy matches by image substring.
        let row = ps_row(
            "jellystat-db",
            "running",
            "Up 5 hours",
            "postgres:15",
            "",
            "/data/docker/jellystat",
            "jellystat",
            "db",
            "",
        );
        let row_static = Box::leak(row.into_boxed_str()) as &'static str;

        // Only the no-filter (fuzzy) call returns a row.
        let runner = ScriptedRunner::new(vec![(None, None, Ok(row_static))]);

        let inv = test_inv();
        let cfg = test_cfg();
        // "postgres" is a substring of the image "postgres:15"
        let result = which(&runner, &inv, &cfg, "postgres", None)
            .await
            .expect("which must succeed");

        assert!(
            !result.matches.is_empty(),
            "fuzzy fallback should find the container"
        );
        let m = &result.matches[0];
        assert_eq!(m.container, "jellystat-db");
    }

    #[tokio::test]
    async fn which_dedup_collapses_same_workdir() {
        // Two containers share the same working_dir — should collapse to 1 match.
        let row1 = ps_row(
            "myapp-web",
            "running",
            "Up 1 day",
            "myapp:latest",
            "",
            "/data/docker/myapp",
            "myapp",
            "web",
            "80/tcp",
        );
        let row2 = ps_row(
            "myapp-db",
            "running",
            "Up 1 day",
            "postgres:15",
            "",
            "/data/docker/myapp", // same working_dir
            "myapp",
            "db",
            "5432/tcp",
        );
        let combined = format!("{}\n{}", row1, row2);
        let combined_static = Box::leak(combined.into_boxed_str()) as &'static str;

        let runner = ScriptedRunner::new(vec![(
            Some("nodea"),
            Some("com.docker.compose.project=myapp"),
            Ok(combined_static),
        )]);

        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "myapp", None)
            .await
            .expect("which must succeed");

        assert_eq!(
            result.matches.len(),
            1,
            "two containers in same stack should dedup to 1; got: {:?}",
            result
                .matches
                .iter()
                .map(|m| &m.container)
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn which_skips_erroring_node() {
        // nodeB fails; nodeA returns a match — which succeeds with 1 result.
        //
        // NOTE: this test is now only valid for cases where at least one node
        // succeeds.  A pure infra failure (all nodes unreachable) should
        // propagate as Err — see `which_connection_error_propagates` below.
        let row = ps_row(
            "traefik",
            "running",
            "Up 7 days",
            "traefik:v3",
            "",
            "/data/docker/traefik",
            "traefik",
            "traefik",
            "80/tcp, 443/tcp",
        );
        let row_static = Box::leak(row.into_boxed_str()) as &'static str;

        let runner = ScriptedRunner::new(vec![
            (
                Some("nodea"),
                Some("com.docker.compose.project=traefik"),
                Ok(row_static),
            ),
            (Some("nodeb"), None, Err(RuleErr::Connection)),
        ]);

        let inv = test_inv();
        let cfg = test_cfg();
        // nodeA still succeeds, so which must propagate the Connection from
        // nodeB as an error (the no-longer-silent failure).
        let result = which(&runner, &inv, &cfg, "traefik", None).await;
        // Because nodeB returns a Connection error, which() must fail.
        assert!(
            result.is_err(),
            "which must propagate infra errors even when another node succeeds; got: {:?}",
            result
        );
        let err = result.unwrap_err();
        // A transport failure means the node was never reached, so it is
        // classified as `unreachable` (the TOOLS.md code), not a generic ssh
        // error — see `impl From<SshError> for HlError`.
        match &err {
            HlError::Unreachable { node, .. } => {
                assert!(
                    node.contains("nodeb"),
                    "the unreachable node must be named; got: {node}"
                );
            }
            other => panic!("expected HlError::Unreachable; got: {other}"),
        }
    }

    /// A `RemoteExit` (docker ran, found nothing, exited non-zero) must yield
    /// `Ok(WhichResult { matches: [] })` — not an error.
    #[tokio::test]
    async fn which_remote_exit_treated_as_not_found() {
        // Both nodes return RemoteExit — docker ran but found no containers.
        let runner = ScriptedRunner::new(vec![(
            None,
            None,
            Err(RuleErr::RemoteExit {
                code: 1,
                stderr: "Error: No such container",
            }),
        )]);

        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "nonexistent", None)
            .await
            .expect("RemoteExit must yield Ok(empty), not an error");

        assert!(
            result.matches.is_empty(),
            "RemoteExit should map to empty matches; got: {:?}",
            result.matches
        );
    }

    /// A `Connection` error (SSH transport failure) must propagate as `Err` so
    /// the operator sees "node unreachable", not a silent "service not found".
    #[tokio::test]
    async fn which_connection_error_propagates() {
        // All nodes fail with a transport-level error.
        let runner = ScriptedRunner::new(vec![(None, None, Err(RuleErr::Connection))]);

        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "jellyfin", None).await;

        assert!(
            result.is_err(),
            "Connection error must propagate, not silently yield empty matches"
        );
        let err = result.unwrap_err();
        // Classified as `unreachable`, not a generic ssh error: the node was
        // never reached, which is what the operator needs to know.
        match &err {
            HlError::Unreachable { node, .. } => {
                assert!(!node.is_empty(), "the unreachable node must be named")
            }
            other => panic!("expected HlError::Unreachable; got: {other}"),
        }
    }

    // -----------------------------------------------------------------------
    // status tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn status_reachable_and_unreachable() {
        let row = ps_row(
            "jellyfin",
            "running",
            "Up 3 days",
            "jellyfin/jellyfin:10.9.6",
            "",
            "",
            "jellyfin",
            "jellyfin",
            "8096/tcp",
        );
        let row_static = Box::leak(row.into_boxed_str()) as &'static str;

        // nodeA returns a row; nodeB fails.
        let runner = ScriptedRunner::new(vec![
            (Some("nodea"), None, Ok(row_static)),
            (Some("nodeb"), None, Err(RuleErr::Connection)),
        ]);

        let inv = test_inv();
        let cfg = test_cfg();
        let result = status(&runner, &inv, &cfg, None, None, false)
            .await
            .expect("status with valid node must succeed");

        assert_eq!(result.nodes.len(), 2);

        let node_a = result.nodes.iter().find(|n| n.node == "nodeA").unwrap();
        assert!(node_a.reachable);
        assert!(node_a.containers.is_some());
        assert_eq!(node_a.containers.as_ref().unwrap().len(), 1);
        assert!(node_a.error.is_none());

        let node_b = result.nodes.iter().find(|n| n.node == "nodeB").unwrap();
        assert!(!node_b.reachable);
        assert!(node_b.containers.is_none());
        assert!(node_b.error.is_some());
    }

    // -----------------------------------------------------------------------
    // resolve_target tests
    // -----------------------------------------------------------------------

    fn make_match(node: &str, service: &str, container: &str) -> ServiceMatch {
        ServiceMatch {
            service: service.to_string(),
            node: node.to_string(),
            container: container.to_string(),
            state: "running".to_string(),
            status: "Up 1 day".to_string(),
            image: "img:latest".to_string(),
            compose_path: String::new(),
            ports: vec![],
        }
    }

    #[test]
    fn resolve_target_one_ok() {
        let matches = vec![make_match("nodeA", "svc", "svc-web")];
        let result = resolve_target(matches, None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().node, "nodeA");
    }

    #[test]
    fn resolve_target_zero_not_found() {
        let result = resolve_target(vec![], None);
        assert!(matches!(result, Err(HlError::NotFound { .. })));
    }

    #[test]
    fn resolve_target_two_ambiguous() {
        let matches = vec![
            make_match("nodeA", "svc", "svc-web"),
            make_match("nodeB", "svc", "svc-web"),
        ];
        let result = resolve_target(matches, None);
        assert!(matches!(result, Err(HlError::Ambiguous { .. })));
    }

    #[test]
    fn resolve_target_node_filter_narrows_two_to_one() {
        let matches = vec![
            make_match("nodeA", "svc", "svc-web"),
            make_match("nodeB", "svc", "svc-web"),
        ];
        let result = resolve_target(matches, Some("nodeA"));
        assert!(result.is_ok());
        assert_eq!(result.unwrap().node, "nodeA");
    }

    #[test]
    fn which_returns_all_matches_not_ambiguity_error() {
        // Confirm (statically) that `which` returns WhichResult, not Result<ServiceMatch>.
        // `resolve_target` is where ambiguity is enforced.
        let m1 = make_match("nodeA", "svc", "c1");
        let m2 = make_match("nodeB", "svc", "c2");
        let result = resolve_target(vec![m1.clone(), m2.clone()], None);
        assert!(
            result.is_err(),
            "resolve_target must error on 2 matches — ambiguity is enforced there"
        );
        // But WhichResult can hold both without error.
        let wr = WhichResult {
            query: "svc".to_string(),
            matches: vec![m1, m2],
        };
        assert_eq!(wr.matches.len(), 2, "WhichResult holds all matches");
    }

    // -----------------------------------------------------------------------
    // CD-7 regression: status() unknown node
    // -----------------------------------------------------------------------

    /// CD-7 regression: `status(node=Some("typo"))` must return
    /// `Err(HlError::UnknownNode)` instead of an empty `StatusResult`.
    ///
    /// Previously the function returned `Ok(StatusResult { nodes: [] })` for
    /// both "node not found" and "node disabled", silently swallowing the
    /// operator's typo.
    #[tokio::test]
    async fn status_unknown_node_returns_err() {
        let runner = ScriptedRunner::new(vec![]);
        let inv = test_inv();
        let cfg = test_cfg();

        let result = status(&runner, &inv, &cfg, Some("does-not-exist"), None, false).await;
        assert!(
            result.is_err(),
            "CD-7: status with unknown node must return Err, not empty Ok"
        );
        match result.unwrap_err() {
            HlError::UnknownNode { node } => {
                assert_eq!(
                    node, "does-not-exist",
                    "CD-7: UnknownNode must name the bad node"
                );
            }
            other => panic!("CD-7: expected UnknownNode, got {other:?}"),
        }
    }

    /// CD-7 companion: status with a valid, enabled node must still succeed.
    #[tokio::test]
    async fn status_known_node_succeeds() {
        let row = ps_row(
            "jellyfin",
            "running",
            "Up 1 day",
            "jellyfin/jellyfin:latest",
            "",
            "",
            "jellyfin",
            "jellyfin",
            "",
        );
        let row_static = Box::leak(row.into_boxed_str()) as &'static str;
        let runner = ScriptedRunner::new(vec![(Some("nodea"), None, Ok(row_static))]);

        let inv = test_inv();
        let cfg = test_cfg();

        let result = status(&runner, &inv, &cfg, Some("nodeA"), None, false).await;
        assert!(
            result.is_ok(),
            "CD-7: status with a known node must succeed: {result:?}"
        );
        let sr = result.unwrap();
        assert_eq!(sr.nodes.len(), 1, "one node expected");
        assert_eq!(sr.nodes[0].node, "nodeA");
    }

    // -----------------------------------------------------------------------
    // CE-4 regression: which() rejects invalid service names at entry
    // -----------------------------------------------------------------------

    /// CE-4: `which()` must reject a service name that begins with '-' before
    /// issuing any SSH command, so the value can never reach a docker --filter
    /// string as a flag.
    #[tokio::test]
    async fn which_rejects_leading_dash_service_name() {
        // No SSH responses needed — the guard fires before any network call.
        let runner = ScriptedRunner::new(vec![]);
        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "--no-deps", None).await;
        assert!(
            result.is_err(),
            "CE-4: service name '--no-deps' must be rejected before any SSH call; got: {:?}",
            result
        );
    }

    /// CE-4: a service name with a shell metacharacter (outside [A-Za-z0-9._-])
    /// must also be rejected at the entry of `which()`.
    #[tokio::test]
    async fn which_rejects_shell_metachar_service_name() {
        let runner = ScriptedRunner::new(vec![]);
        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "svc;rm -rf /", None).await;
        assert!(
            result.is_err(),
            "CE-4: service name with shell metachar must be rejected; got: {:?}",
            result
        );
    }

    /// CE-4 inverse: a valid service name must still pass through `which()` normally.
    #[tokio::test]
    async fn which_accepts_valid_service_name() {
        // Both nodes return nothing — we just want to confirm the guard doesn't
        // fire for a well-formed name.
        let runner = ScriptedRunner::new(vec![]);
        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "my-app_1", None).await;
        assert!(
            result.is_ok(),
            "CE-4: valid service name 'my-app_1' must not be rejected; got: {:?}",
            result
        );
    }
}
