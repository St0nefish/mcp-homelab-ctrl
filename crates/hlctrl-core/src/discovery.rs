//! Service discovery: `which` and `status` over SSH-exec.
//!
//! Each node operation is run as `ssh <HL_SSH_USER>@<ssh_host> 'docker ps ...'` via
//! the [`SshRunner`] trait.  This intentionally differs from `docker --context`
//! (DESIGN §3.3).

use crate::frag;
use futures::future::join_all;

use crate::config::Config;
use crate::error::{HlError, Result, SshError, error_chain};
use crate::inventory::Inventory;
use crate::remote_cmd::{RemoteCmd, validate_identifier};
use crate::ssh::SshRunner;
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
            // parts[5] is the `working_dir` label.  It is still requested in
            // PS_FORMAT — dropping the column would shift every index below —
            // but deliberately not stored: it is identical for every container
            // in a compose project, so the only thing it can distinguish is the
            // project, which `project` already names.
            project: parts[6].to_string(),
            service: parts[7].to_string(),
            ports: parts[8].to_string(),
        })
    }

    /// Dedup key: `<node>|<container name>`.
    ///
    /// Container names are unique per host, so this only suppresses a genuinely
    /// duplicated row.  It deliberately does NOT key on
    /// `com.docker.compose.project.working_dir`: that label is identical for
    /// every container in a compose project, so keying on it discarded every
    /// service but the first one `docker ps` happened to list — which, since
    /// `docker ps` orders most-recently-started first, changed the answer
    /// whenever a container restarted.
    fn dedup_key(&self, node: &str) -> String {
        format!("{}|{}", node, self.name)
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

    /// The compose project to surface: project label → resolved service.
    ///
    /// The fallback covers containers that were not started by compose and so
    /// carry no project label; for those, project and service collapse to the
    /// same name rather than reporting an empty project.
    fn resolved_project(&self) -> String {
        if !self.project.is_empty() {
            return self.project.clone();
        }
        self.resolved_service()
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

/// Build a `docker ps -a --filter <filter> --format <fmt>` command.
/// If `filter` is `None`, omits `--filter` and uses `-a` only when `include_all`.
fn build_docker_ps_cmd(
    filter: Option<&str>,
    include_all: bool,
) -> std::result::Result<RemoteCmd, SshError> {
    let mut cmd = RemoteCmd::new("docker")?.push_literal(frag!("ps"));
    if include_all || filter.is_some() {
        cmd = cmd.push_literal(frag!("-a"));
    }
    if let Some(f) = filter {
        cmd = cmd.push_literal(frag!("--filter")).arg(f)?;
    }
    cmd.push_literal(frag!("--format")).arg(PS_FORMAT)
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
                    project: row.resolved_project(),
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
                project: row.resolved_project(),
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
                        // The edge for a per-node failure: a down node's `Display`
                        // alone omits why (resolution, refusal, key rejection).
                        error: Some(error_chain(&e)),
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

/// Resolve a list of `which` matches to exactly one **location**.
///
/// A location is a `(node, compose_path)` pair — i.e. one compose project on
/// one node.  Every container in a multi-service project shares a location, so
/// they collapse to a single target rather than reading as ambiguous: the
/// callers of this function (`compose_read`, the `file_*` and `secret_*`
/// resolvers, the CLI's single-service compose path) consume only `node`,
/// `project` and `compose_path`, which are identical across those containers.
/// Forcing a disambiguation there would not change the answer.
///
/// Callers needing one specific *container* must use [`resolve_container`]
/// instead: the match returned here is one representative of its location, so
/// its `service`, `container`, `state`, `status`, `image` and `ports` describe
/// that representative alone.
///
/// - Optionally filter by node name first.
/// - 0 matches → `Err(HlError::NotFound)`
/// - all matches in one location → `Ok(representative)`
/// - 2+ distinct locations → `Err(HlError::Ambiguous)`
pub fn resolve_target(matches: Vec<ServiceMatch>, node: Option<&str>) -> Result<ServiceMatch> {
    let filtered: Vec<ServiceMatch> = match node {
        Some(n) => matches.into_iter().filter(|m| m.node == n).collect(),
        None => matches,
    };

    if filtered.is_empty() {
        return Err(HlError::NotFound {
            message: "no matching service found".to_string(),
        });
    }

    // Group into locations, preserving first-seen order so the error lists
    // candidates deterministically.
    //
    // An empty `compose_path` means the location is UNKNOWN — the container
    // carries no `config_files` label and the node has no `docker_root` to
    // derive one from.  Two unknowns are not the same place, so they must never
    // group: doing so would silently collapse unrelated containers into one
    // target, which is the failure this whole resolver exists to prevent.  Give
    // each such match its own location, keyed by its container name.
    let mut locations: Vec<(String, String, Vec<ServiceMatch>)> = Vec::new();
    for m in filtered {
        let groupable = !m.compose_path.is_empty();
        match locations
            .iter_mut()
            .find(|(n, p, _)| groupable && *n == m.node && *p == m.compose_path)
        {
            Some((_, _, group)) => group.push(m),
            None => locations.push((m.node.clone(), m.compose_path.clone(), vec![m])),
        }
    }

    if locations.len() > 1 {
        let candidates: Vec<serde_json::Value> = locations
            .iter()
            .map(|(node, compose_path, group)| {
                serde_json::json!({
                    "node": node,
                    "project": group[0].project,
                    "compose_path": compose_path,
                })
            })
            .collect();
        return Err(HlError::Ambiguous {
            message: format!("service matched {} locations", locations.len()),
            candidates,
        });
    }

    let (_, _, group) = locations.into_iter().next().expect("non-empty above");
    Ok(pick_representative(group))
}

/// Choose one match to stand for a whole location.
///
/// Deterministic by construction — never positional.  `docker ps` returns
/// most-recently-started first, so picking by position made the answer change
/// when a container restarted.  Prefers the container whose service name equals
/// its project (the "main" service of a project, e.g. `traefik` in project
/// `traefik`), and otherwise takes the lexicographically smallest service name.
fn pick_representative(group: Vec<ServiceMatch>) -> ServiceMatch {
    group
        .into_iter()
        .min_by(|a, b| {
            let a_main = a.service != a.project;
            let b_main = b.service != b.project;
            a_main
                .cmp(&b_main)
                .then_with(|| a.service.cmp(&b.service))
                .then_with(|| a.container.cmp(&b.container))
        })
        .expect("group is never empty")
}

/// Resolve a list of `which` matches to exactly one **container**.
///
/// For operations that act on a single container rather than on a project —
/// `docker logs` being the motivating case.  Where [`resolve_target`] collapses
/// a project's containers into one target, this one must tell them apart.
///
/// - Optionally filter by node name first.
/// - 0 matches → `Err(HlError::NotFound)`
/// - 1 match → `Ok(match)`
/// - 2+ matches → the single container whose service name equals `query`, if
///   there is exactly one; otherwise `Err(HlError::Ambiguous)`
pub fn resolve_container(
    matches: Vec<ServiceMatch>,
    node: Option<&str>,
    query: &str,
) -> Result<ServiceMatch> {
    let filtered: Vec<ServiceMatch> = match node {
        Some(n) => matches.into_iter().filter(|m| m.node == n).collect(),
        None => matches,
    };

    if filtered.is_empty() {
        return Err(HlError::NotFound {
            message: "no matching service found".to_string(),
        });
    }
    if filtered.len() == 1 {
        return Ok(filtered.into_iter().next().unwrap());
    }

    // The query named a project holding several services; prefer the service
    // that shares its name, which is the one the caller almost certainly meant.
    let mut named: Vec<ServiceMatch> = filtered
        .iter()
        .filter(|m| m.service == query)
        .cloned()
        .collect();
    if named.len() == 1 {
        return Ok(named.remove(0));
    }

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
        message: format!(
            "'{}' matched {} containers; specify one by its service name",
            query,
            filtered.len()
        ),
        candidates,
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
            command: &RemoteCmd,
        ) -> std::result::Result<SshOutput, SshError> {
            let command = command.to_command_string();
            for (host_sub, cmd_sub, response) in &self.rules {
                let host_match = host_sub.is_none_or(|h| host.contains(h));
                let cmd_match = cmd_sub.is_none_or(|c| command.contains(c));
                if host_match && cmd_match {
                    return match response {
                        Ok(stdout) => Ok(SshOutput::ok(stdout)),
                        Err(RuleErr::Connection) => Err(SshError::Connection {
                            node: host.to_string(),
                            message: "simulated connection failure".to_string(),
                            source: Some(Box::<dyn std::error::Error + Send + Sync>::from(
                                "simulated ssh cause",
                            )),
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
    async fn which_returns_all_services_in_project() {
        // Two containers share the same working_dir (same compose project) —
        // both must be returned, not collapsed to one. Collapsing on
        // working_dir alone previously discarded every service but the first
        // `docker ps` happened to list.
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
            2,
            "both services in the project must be returned; got: {:?}",
            result
                .matches
                .iter()
                .map(|m| &m.container)
                .collect::<Vec<_>>()
        );
        assert!(
            result.matches.iter().all(|m| m.project == "myapp"),
            "every match must carry the project label; got: {:?}",
            result.matches
        );
        let services: std::collections::HashSet<&str> =
            result.matches.iter().map(|m| m.service.as_str()).collect();
        assert_eq!(
            services,
            std::collections::HashSet::from(["web", "db"]),
            "expected both services; got: {services:?}"
        );
    }

    /// Issue #54's exact shape: a differently-named service (`whoami`) sorts
    /// ahead of the service sharing the project's own name (`traefik`), which
    /// is what made the old working_dir dedup key discard the "main" service.
    #[tokio::test]
    async fn which_project_name_matching_a_service() {
        let config_files = "/data/docker/traefik/docker-compose.yaml";
        let working_dir = "/data/docker/traefik";

        let row_whoami = ps_row(
            "whoami",
            "running",
            "Up 1 day",
            "traefik/whoami:latest",
            config_files,
            working_dir,
            "traefik",
            "whoami",
            "",
        );
        let row_traefik = ps_row(
            "traefik",
            "running",
            "Up 7 days",
            "traefik:v3",
            config_files,
            working_dir,
            "traefik",
            "traefik",
            "80/tcp, 443/tcp",
        );
        let row_socket_proxy = ps_row(
            "socket-proxy",
            "running",
            "Up 7 days",
            "tecnativa/docker-socket-proxy",
            config_files,
            working_dir,
            "traefik",
            "socket-proxy",
            "",
        );
        // Emission order: a differently-named service first, THEN the service
        // sharing the project name.
        let combined = format!("{row_whoami}\n{row_traefik}\n{row_socket_proxy}");
        let combined_static = Box::leak(combined.into_boxed_str()) as &'static str;

        let runner = ScriptedRunner::new(vec![(
            Some("nodea"),
            Some("com.docker.compose.project=traefik"),
            Ok(combined_static),
        )]);

        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "traefik", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.matches.len(), 3, "all 3 containers must be returned");
        assert!(
            result.matches.iter().all(|m| m.project == "traefik"),
            "every match must carry project == traefik; got: {:?}",
            result.matches
        );
        let services: std::collections::HashSet<&str> =
            result.matches.iter().map(|m| m.service.as_str()).collect();
        assert_eq!(
            services,
            std::collections::HashSet::from(["whoami", "traefik", "socket-proxy"]),
            "expected all three services; got: {services:?}"
        );
        let paths: std::collections::HashSet<&str> = result
            .matches
            .iter()
            .map(|m| m.compose_path.as_str())
            .collect();
        assert_eq!(
            paths.len(),
            1,
            "all three containers share one compose_path; got: {paths:?}"
        );
        assert_eq!(paths.into_iter().next().unwrap(), config_files);
    }

    /// Gap 1: the fuzzy fallback path has its OWN dedup and its OWN
    /// `ServiceMatch` construction, separate from the exact-strategy path —
    /// the only existing fuzzy test (`which_fuzzy_fallback_by_image_substring`)
    /// uses a single container, so a regression in the fuzzy path's dedup or
    /// its `project` population would not be caught. Three containers of one
    /// compose project ("traefik") whose images all share a substring
    /// ("proxy-img") that names neither the project nor any service — all
    /// three exact-filter calls are ruled to return empty, so only the
    /// no-filter (fuzzy) call can produce the match.
    #[tokio::test]
    async fn which_fuzzy_fallback_returns_all_services_in_project() {
        let config_files = "/data/docker/traefik/docker-compose.yaml";
        let working_dir = "/data/docker/traefik";

        let row_whoami = ps_row(
            "whoami",
            "running",
            "Up 1 day",
            "registry/proxy-img-a:1",
            config_files,
            working_dir,
            "traefik",
            "whoami",
            "",
        );
        let row_traefik = ps_row(
            "traefik",
            "running",
            "Up 7 days",
            "registry/proxy-img-b:1",
            config_files,
            working_dir,
            "traefik",
            "traefik",
            "80/tcp, 443/tcp",
        );
        let row_socket_proxy = ps_row(
            "socket-proxy",
            "running",
            "Up 7 days",
            "registry/proxy-img-c:1",
            config_files,
            working_dir,
            "traefik",
            "socket-proxy",
            "",
        );
        let combined = format!("{row_whoami}\n{row_traefik}\n{row_socket_proxy}");
        let combined_static = Box::leak(combined.into_boxed_str()) as &'static str;

        let runner = ScriptedRunner::new(vec![
            // The three exact-filter strategies must return empty — the
            // query "proxy-img" matches none of the project/service/name
            // exact filters.
            (
                Some("nodea"),
                Some("com.docker.compose.project=proxy-img"),
                Ok(""),
            ),
            (
                Some("nodea"),
                Some("com.docker.compose.service=proxy-img"),
                Ok(""),
            ),
            (Some("nodea"), Some("name=^proxy-img$"), Ok("")),
            // Only the no-filter (fuzzy) call — anything else on nodeA —
            // returns the three rows.
            (Some("nodea"), None, Ok(combined_static)),
        ]);

        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "proxy-img", None)
            .await
            .expect("which must succeed");

        assert_eq!(
            result.matches.len(),
            3,
            "the fuzzy path must return all 3 services, not dedup them away; got: {:?}",
            result
                .matches
                .iter()
                .map(|m| &m.container)
                .collect::<Vec<_>>()
        );
        assert!(
            result.matches.iter().all(|m| m.project == "traefik"),
            "every fuzzy match must carry the project label; got: {:?}",
            result.matches
        );
        let services: std::collections::HashSet<&str> =
            result.matches.iter().map(|m| m.service.as_str()).collect();
        assert_eq!(
            services,
            std::collections::HashSet::from(["whoami", "traefik", "socket-proxy"]),
            "expected all three services from the fuzzy path; got: {services:?}"
        );
    }

    /// Gap 2: `PsRow::resolved_project` falls back to `resolved_service` when
    /// the container carries no `com.docker.compose.project` label (i.e. it
    /// was not started by compose). Confirms the fallback holds end-to-end
    /// through `which()`, not just at the `PsRow` unit level.
    #[tokio::test]
    async fn which_container_without_project_label_falls_back_to_service() {
        let row = ps_row(
            "plain-nginx",
            "running",
            "Up 1 day",
            "nginx:latest",
            "",
            "",
            "",
            "",
            "",
        );
        let row_static = Box::leak(row.into_boxed_str()) as &'static str;

        // Matched by the name strategy (the container carries no
        // project/service label at all, so the label strategies would find
        // nothing on a real daemon).
        //
        // Match on `name=` rather than the whole `name=^plain-nginx$` filter:
        // `.arg()` shell-quotes the filter, so a substring containing `^`/`$`
        // does not appear verbatim in the rendered command.  `name=` appears
        // only in this third strategy — the other two filter on `label=`.
        let runner = ScriptedRunner::new(vec![(Some("nodea"), Some("name="), Ok(row_static))]);

        let inv = test_inv();
        let cfg = test_cfg();
        let result = which(&runner, &inv, &cfg, "plain-nginx", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.matches.len(), 1, "expected exactly 1 match");
        let m = &result.matches[0];
        assert!(
            !m.project.is_empty(),
            "project must not be empty even with no compose label; got: {m:?}"
        );
        assert_eq!(
            m.project, m.service,
            "with no project label, project must fall back to the resolved service; got: {m:?}"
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
        let shown = node_b
            .error
            .as_deref()
            .expect("an unreachable node has an error");
        assert!(shown.contains("simulated connection failure"), "{shown}");
        assert!(
            shown.contains("simulated ssh cause"),
            "the cause behind the transport text must reach the status row: {shown}"
        );
    }

    // -----------------------------------------------------------------------
    // resolve_target tests
    // -----------------------------------------------------------------------

    /// Sensible default: project == service, matching the fallback in
    /// `PsRow::resolved_project` for a singleton (non-multi-service) fixture.
    fn make_match(node: &str, service: &str, container: &str) -> ServiceMatch {
        make_match_full(node, service, service, container, "")
    }

    /// Full constructor for tests that need to vary `project` and/or
    /// `compose_path` independently of `service`/`container` — e.g. several
    /// containers of one multi-service project sharing a location.
    fn make_match_full(
        node: &str,
        project: &str,
        service: &str,
        container: &str,
        compose_path: &str,
    ) -> ServiceMatch {
        ServiceMatch {
            project: project.to_string(),
            service: service.to_string(),
            node: node.to_string(),
            container: container.to_string(),
            state: "running".to_string(),
            status: "Up 1 day".to_string(),
            image: "img:latest".to_string(),
            compose_path: compose_path.to_string(),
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

    /// The three-container `traefik` project fixture, in issue #54's emission
    /// order: a differently-named service first, then the service sharing the
    /// project's own name, then another differently-named service. All three
    /// share `(node, compose_path)`.
    fn traefik_matches() -> Vec<ServiceMatch> {
        let path = "/data/docker/traefik/docker-compose.yaml";
        vec![
            make_match_full("nodeA", "traefik", "whoami", "whoami", path),
            make_match_full("nodeA", "traefik", "traefik", "traefik", path),
            make_match_full("nodeA", "traefik", "socket-proxy", "socket-proxy", path),
        ]
    }

    #[test]
    fn resolve_target_collapses_one_location() {
        let result = resolve_target(traefik_matches(), None);
        let m = result.expect("3 matches sharing one location must resolve, not error");
        assert_eq!(m.project, "traefik");
    }

    #[test]
    fn resolve_target_ambiguous_across_locations() {
        // m1 and m2 share nodeA's location; m3 is a second, distinct location
        // on nodeB. Two locations total, even though there are 3 containers.
        let path_a = "/data/docker/traefik/docker-compose.yaml";
        let path_b = "/srv/docker/traefik/docker-compose.yaml";
        let matches = vec![
            make_match_full("nodeA", "traefik", "traefik", "traefik", path_a),
            make_match_full("nodeA", "traefik", "whoami", "whoami", path_a),
            make_match_full("nodeB", "traefik", "traefik", "traefik", path_b),
        ];

        let result = resolve_target(matches, None);
        match result {
            Err(HlError::Ambiguous { candidates, .. }) => {
                assert_eq!(
                    candidates.len(),
                    2,
                    "ambiguity must count distinct locations, not containers; got: {candidates:?}"
                );
            }
            other => panic!("expected HlError::Ambiguous; got: {other:?}"),
        }
    }

    /// Gap 3: an empty `compose_path` means "unknown location" — two matches
    /// on the same node that both carry an empty `compose_path` must NEVER be
    /// silently collapsed into one location, even though they share `node`.
    /// Doing so would merge two unrelated containers into a single write
    /// target.
    #[test]
    fn resolve_target_empty_compose_path_never_groups() {
        let matches = vec![
            make_match_full("nodeA", "unknown", "svc1", "container1", ""),
            make_match_full("nodeA", "unknown", "svc2", "container2", ""),
        ];

        let result = resolve_target(matches, None);
        match result {
            Err(HlError::Ambiguous { candidates, .. }) => {
                assert_eq!(
                    candidates.len(),
                    2,
                    "two matches with empty compose_path on the same node must count as \
                     2 distinct locations, not collapse to 1; got: {candidates:?}"
                );
            }
            other => panic!(
                "expected HlError::Ambiguous — empty compose_path must never group; got: {other:?}"
            ),
        }
    }

    /// Gap 3 positive counterpart: two matches on the same node that DO share
    /// a non-empty `compose_path` collapse to one location, unlike the empty
    /// case above. `resolve_target_collapses_one_location` already exercises
    /// this via the 3-container `traefik_matches()` fixture; restated here in
    /// its minimal 2-match form to sit directly beside the negative case.
    #[test]
    fn resolve_target_shared_nonempty_compose_path_collapses() {
        let path = "/data/docker/myapp/docker-compose.yaml";
        let matches = vec![
            make_match_full("nodeA", "myapp", "web", "myapp-web", path),
            make_match_full("nodeA", "myapp", "db", "myapp-db", path),
        ];

        let result = resolve_target(matches, None);
        let m =
            result.expect("2 matches sharing one non-empty compose_path must resolve, not error");
        assert_eq!(m.project, "myapp");
    }

    #[test]
    fn resolve_target_representative_is_deterministic() {
        let base = traefik_matches();
        // Several genuinely shuffled orderings of the same 3 matches.
        let orderings: Vec<Vec<ServiceMatch>> = vec![
            vec![base[0].clone(), base[1].clone(), base[2].clone()],
            vec![base[2].clone(), base[0].clone(), base[1].clone()],
            vec![base[1].clone(), base[2].clone(), base[0].clone()],
            vec![base[2].clone(), base[1].clone(), base[0].clone()],
        ];

        let mut containers: std::collections::HashSet<String> = std::collections::HashSet::new();
        for ordering in orderings {
            let m = resolve_target(ordering, None).expect("one location must resolve");
            containers.insert(m.container);
        }

        assert_eq!(
            containers.len(),
            1,
            "the representative must not depend on input order; got: {containers:?}"
        );
        assert_eq!(
            containers.into_iter().next().unwrap(),
            "traefik",
            "the service sharing the project's name must be preferred"
        );
    }

    #[test]
    fn resolve_container_prefers_service_matching_query() {
        let result = resolve_container(traefik_matches(), None, "traefik");
        let m = result.expect("a container whose service matches the query must resolve");
        assert_eq!(m.service, "traefik");
        assert_eq!(m.container, "traefik");
    }

    #[test]
    fn resolve_container_ambiguous_without_name_match() {
        let path = "/data/docker/monitoring/docker-compose.yaml";
        let matches = vec![
            make_match_full("nodeA", "monitoring", "alloy", "alloy", path),
            make_match_full("nodeA", "monitoring", "grafana", "grafana", path),
            make_match_full("nodeA", "monitoring", "loki", "loki", path),
        ];

        let result = resolve_container(matches, None, "monitoring");
        match result {
            Err(HlError::Ambiguous { candidates, .. }) => {
                assert_eq!(candidates.len(), 3, "got: {candidates:?}");
            }
            other => panic!("expected HlError::Ambiguous; got: {other:?}"),
        }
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
