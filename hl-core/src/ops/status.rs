//! `status` — multi-node container listing via `docker ps` over SSH.

use crate::config::Config;
use crate::error::Result;
use crate::exec::NodeExecutor;
use crate::model::{ContainerInfo, NodeStatus, StatusResponse};
use crate::{inventory, ops};

/// Multi-node container listing.
///
/// Returns a [`StatusResponse`] with one [`NodeStatus`] per candidate node.
/// Unreachable nodes (exec error or non-zero exit) have `reachable: false`
/// and carry an `error` string; reachable nodes carry the container list.
pub async fn status<E: NodeExecutor>(
    exec: &E,
    cfg: &Config,
    node: Option<&str>,
    match_filter: Option<&str>,
    all: bool,
) -> Result<StatusResponse> {
    let all_nodes = inventory::load(&cfg.inventory_path)?;

    // Build candidate list.
    let candidates: Vec<crate::model::Node> = if let Some(name) = node {
        let n = inventory::find_one(&all_nodes, name)?;
        vec![n]
    } else {
        all_nodes
            .into_iter()
            .filter(|n| n.enabled && n.docker_root.is_some())
            .collect()
    };

    // Build argv: insert "-a" right after "ps" when all=true.
    let argv: Vec<&str> = if all {
        vec!["docker", "ps", "-a", "--format", "{{json .}}"]
    } else {
        vec!["docker", "ps", "--format", "{{json .}}"]
    };

    let mut nodes_out = Vec::with_capacity(candidates.len());

    for candidate in &candidates {
        let node_name = candidate.name.clone();
        let result = exec.run(candidate, &argv, cfg.ssh_user.as_deref()).await;

        let node_status = match result {
            Err(e) => NodeStatus {
                node: node_name,
                reachable: false,
                containers: None,
                error: Some(e.to_string()),
            },
            Ok(o) if o.status != 0 => {
                let err_msg = if o.stderr.trim().is_empty() {
                    format!("docker ps exited with status {}", o.status)
                } else {
                    o.stderr.trim().to_string()
                };
                NodeStatus {
                    node: node_name,
                    reachable: false,
                    containers: None,
                    error: Some(err_msg),
                }
            }
            Ok(o) => {
                let rows = ops::parse_docker_ps(&o.stdout);
                let containers: Vec<ContainerInfo> = rows
                    .into_iter()
                    .filter(|row| match match_filter {
                        Some(m) => row.names.to_lowercase().contains(&m.to_lowercase()),
                        None => true,
                    })
                    .map(|row| {
                        let ports = ops::normalize_ports(&row.ports);
                        ContainerInfo {
                            name: row.names,
                            image: row.image,
                            state: row.state,
                            status: row.status,
                            ports,
                        }
                    })
                    .collect();
                NodeStatus {
                    node: node_name,
                    reachable: true,
                    containers: Some(containers),
                    error: None,
                }
            }
        };

        nodes_out.push(node_status);
    }

    Ok(StatusResponse { nodes: nodes_out })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{CommandOutput, MockExecutor};

    /// Inline fixture — same nodes as inventory.rs tests.
    const FIXTURE_YAML: &str = r#"
nodes:
    charlie:
        context: charlie
        ssh_host: charlie
        ssh_user: stonefish
        ssh_aliases: []
        docker_root: /fast/docker/data
        zfs: true
        roles: [media, ai-inference, gpu-compute, automation, dev-ci]
        enabled: true

    alpha:
        context: alpha
        ssh_host: alpha
        ssh_user: stonefish
        ssh_aliases: []
        docker_root: /store/docker/data
        zfs: true
        roles: [control-plane, auth, monitoring, automation, home-automation, networking]
        enabled: true

    delta:
        context: delta
        ssh_host: delta.local.example.org
        ssh_user: stonefish
        ssh_aliases: [192.0.2.185, 192.0.2.91]
        docker_root: /delta/docker/data
        zfs: false
        roles: [vps, keystone-cloud, shared-infra]
        enabled: true

    pfsense:
        context: null
        ssh_host: gate01
        ssh_user: stonefish
        ssh_aliases: [198.18.0.1, 198.18.2.1]
        docker_root: null
        zfs: false
        roles: [edge-firewall, dns, dhcp, reverse-proxy-tls, wireguard-server]
        enabled: false
"#;

    const DOCKER_PS_KEY: &str = "docker ps --format {{json .}}";
    const DOCKER_PS_ALL_KEY: &str = "docker ps -a --format {{json .}}";

    struct TempInventory {
        path: std::path::PathBuf,
    }

    impl Drop for TempInventory {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn fixture_cfg() -> (Config, TempInventory) {
        use std::io::Write as _;
        let path = std::env::temp_dir().join(format!(
            "hl-core-status-test-{}.yaml",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
        ));
        let mut f = std::fs::File::create(&path).expect("create temp file");
        f.write_all(FIXTURE_YAML.as_bytes()).expect("write");
        let cfg = Config {
            inventory_path: path.clone(),
            changelog_repo: ".".into(),
            ssh_user: None,
        };
        (cfg, TempInventory { path })
    }

    fn ok_output(stdout: &str) -> CommandOutput {
        CommandOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            status: 0,
        }
    }

    fn jellyfin_line() -> String {
        r#"{"Names":"jellyfin","Image":"jellyfin/jellyfin:10.9.6","State":"running","Status":"Up 3 days","Ports":"0.0.0.0:8096->8096/tcp, :::8096->8096/tcp","ID":"a","Networks":"bridge"}"#.to_string()
    }

    fn plex_line() -> String {
        r#"{"Names":"plex","Image":"plexinc/pms-docker:latest","State":"running","Status":"Up 1 day","Ports":"32400/tcp","ID":"b","Networks":"bridge"}"#.to_string()
    }

    fn sonarr_stopped_line() -> String {
        r#"{"Names":"sonarr","Image":"linuxserver/sonarr:latest","State":"exited","Status":"Exited (0) 2 hours ago","Ports":"","ID":"c","Networks":"bridge"}"#.to_string()
    }

    // (1) Single node --node charlie, all=false, two containers → reachable, 2 ContainerInfo.
    #[tokio::test]
    async fn single_node_two_containers() {
        let (cfg, _f) = fixture_cfg();
        let two_containers = format!("{}\n{}", jellyfin_line(), plex_line());
        let exec =
            MockExecutor::new().with_response("charlie", DOCKER_PS_KEY, ok_output(&two_containers));

        let resp = status(&exec, &cfg, Some("charlie"), None, false)
            .await
            .expect("should succeed");

        assert_eq!(resp.nodes.len(), 1);
        let ns = &resp.nodes[0];
        assert_eq!(ns.node, "charlie");
        assert!(ns.reachable);
        assert!(ns.error.is_none());
        let containers = ns.containers.as_ref().expect("should have containers");
        assert_eq!(containers.len(), 2);

        // Verify jellyfin fields
        let jf = containers
            .iter()
            .find(|c| c.name == "jellyfin")
            .expect("jellyfin");
        assert_eq!(jf.image, "jellyfin/jellyfin:10.9.6");
        assert_eq!(jf.state, "running");
        assert_eq!(jf.status, "Up 3 days");
        assert_eq!(jf.ports, vec!["8096/tcp"]);

        // Verify plex fields
        let pl = containers.iter().find(|c| c.name == "plex").expect("plex");
        assert_eq!(pl.image, "plexinc/pms-docker:latest");
        assert_eq!(pl.state, "running");
        assert_eq!(pl.ports, vec!["32400/tcp"]);
    }

    // (2) match_filter = Some("jelly") narrows a 2-container listing to 1.
    #[tokio::test]
    async fn match_filter_narrows_results() {
        let (cfg, _f) = fixture_cfg();
        let two_containers = format!("{}\n{}", jellyfin_line(), plex_line());
        let exec =
            MockExecutor::new().with_response("charlie", DOCKER_PS_KEY, ok_output(&two_containers));

        let resp = status(&exec, &cfg, Some("charlie"), Some("jelly"), false)
            .await
            .expect("should succeed");

        let ns = &resp.nodes[0];
        assert!(ns.reachable);
        let containers = ns.containers.as_ref().expect("containers");
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0].name, "jellyfin");
    }

    // (3) Node with no registered response → reachable=false, containers=None, error=Some.
    #[tokio::test]
    async fn node_with_no_response_is_unreachable() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new(); // default → status=1, stderr="mock: no response configured"

        let resp = status(&exec, &cfg, Some("charlie"), None, false)
            .await
            .expect("should succeed (returns NodeStatus with reachable=false, not Err)");

        assert_eq!(resp.nodes.len(), 1);
        let ns = &resp.nodes[0];
        assert_eq!(ns.node, "charlie");
        assert!(!ns.reachable);
        assert!(ns.containers.is_none());
        assert!(ns.error.is_some());
    }

    // (4) --node nosuchnode → Err(CoreError::NotFound).
    #[tokio::test]
    async fn unknown_node_returns_not_found() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new();
        let err = status(&exec, &cfg, Some("nosuchnode"), None, false)
            .await
            .unwrap_err();
        assert!(matches!(err, crate::error::CoreError::NotFound(_)));
    }

    // (5) all=true path: stopped container appears; register under -a key.
    #[tokio::test]
    async fn all_true_includes_stopped_containers() {
        let (cfg, _f) = fixture_cfg();
        // Two containers: one running (jellyfin) and one stopped (sonarr)
        let all_containers = format!("{}\n{}", jellyfin_line(), sonarr_stopped_line());
        let exec = MockExecutor::new().with_response(
            "charlie",
            DOCKER_PS_ALL_KEY,
            ok_output(&all_containers),
        );

        let resp = status(&exec, &cfg, Some("charlie"), None, true)
            .await
            .expect("should succeed");

        let ns = &resp.nodes[0];
        assert!(ns.reachable);
        let containers = ns.containers.as_ref().expect("containers");
        assert_eq!(containers.len(), 2);

        let stopped = containers
            .iter()
            .find(|c| c.name == "sonarr")
            .expect("sonarr");
        assert_eq!(stopped.state, "exited");
        assert_eq!(stopped.status, "Exited (0) 2 hours ago");
        assert!(stopped.ports.is_empty());
    }
}
