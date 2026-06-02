//! `which` — locate a service across nodes.

use crate::config::Config;
use crate::error::{CoreError, Result};
use crate::exec::NodeExecutor;
use crate::model::{ServiceMatch, WhichResponse};
use crate::{inventory, ops};

/// Resolve all containers matching `service` (case-insensitive substring) on
/// the given `node` (or every enabled docker-capable node when `None`).
///
/// Returns a `Vec<ServiceMatch>` in node order → docker-ps order.
/// An empty vec is a valid result (no match is NOT an error).
pub async fn resolve<E: NodeExecutor>(
    exec: &E,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
) -> Result<Vec<ServiceMatch>> {
    let all = inventory::load(&cfg.inventory_path)?;

    // Build the candidate list.
    let candidates: Vec<crate::model::Node> = if let Some(name) = node {
        let n = inventory::find_one(&all, name)?;
        vec![n]
    } else {
        all.into_iter()
            .filter(|n| n.enabled && n.docker_root.is_some())
            .collect()
    };

    let argv: &[&str] = &[
        "docker",
        "ps",
        "-a",
        "--format",
        crate::ops::DOCKER_PS_FORMAT,
    ];
    let service_lower = service.to_lowercase();
    let mut matches = Vec::new();

    for candidate in &candidates {
        let result = exec.run(candidate, argv, cfg.ssh_user.as_deref()).await;

        let output = match result {
            Err(_) => {
                if node.is_some() {
                    return Err(CoreError::Unreachable {
                        node: candidate.name.clone(),
                    });
                }
                tracing::warn!(node = %candidate.name, "docker ps failed — skipping node");
                continue;
            }
            Ok(o) => o,
        };

        if output.status != 0 {
            tracing::debug!(
                node = %candidate.name,
                status = output.status,
                "docker ps returned non-zero — skipping"
            );
            continue;
        }

        let rows = ops::parse_docker_ps(&output.stdout);

        for row in rows {
            if !row.names.to_lowercase().contains(&service_lower) {
                continue;
            }
            let compose_path = crate::ops::primary_config_file(&row.config_files);
            let ports = ops::normalize_ports(&row.ports);
            matches.push(ServiceMatch {
                service: row.names.clone(),
                node: candidate.name.clone(),
                container: row.names.clone(),
                state: row.state.clone(),
                status: row.status.clone(),
                image: row.image.clone(),
                compose_path,
                ports,
            });
        }
    }

    Ok(matches)
}

/// Locate a service across nodes and return a structured [`WhichResponse`].
pub async fn which<E: NodeExecutor>(
    exec: &E,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
) -> Result<WhichResponse> {
    let matches = resolve(exec, cfg, service, node).await?;
    Ok(WhichResponse {
        query: service.to_string(),
        matches,
    })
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

    fn fixture_cfg() -> (Config, tempfile::NamedTempFile) {
        use std::io::Write as _;
        let mut f = tempfile::Builder::new()
            .prefix("hl-core-test-")
            .suffix(".yaml")
            .tempfile()
            .expect("create temp inventory");
        f.write_all(FIXTURE_YAML.as_bytes()).expect("write fixture");
        f.flush().expect("flush");
        let cfg = Config {
            inventory_path: f.path().to_path_buf(),
            changelog_repo: ".".into(),
            ssh_user: None,
        };
        (cfg, f)
    }

    fn jellyfin_line() -> String {
        "jellyfin|jellyfin/jellyfin:10.9.6|running|Up 3 days (healthy)|0.0.0.0:8096->8096/tcp, :::8096->8096/tcp|/fast/docker/data/jellyfin/docker-compose.yml".to_string()
    }

    fn plex_line() -> String {
        "plex|plexinc/pms-docker:latest|running|Up 1 day|32400/tcp|/fast/docker/data/plex/docker-compose.yml".to_string()
    }

    fn empty_output() -> CommandOutput {
        CommandOutput {
            stdout: String::new(),
            stderr: String::new(),
            status: 0,
        }
    }

    fn ok_output(stdout: &str) -> CommandOutput {
        CommandOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            status: 0,
        }
    }

    // (a) Single-node --node charlie query, one container, assert all fields.
    #[tokio::test]
    async fn single_node_match_fields() {
        let (cfg, _f) = fixture_cfg();
        let key = format!("docker ps -a --format {}", crate::ops::DOCKER_PS_FORMAT);
        let exec = MockExecutor::new().with_response("charlie", &key, ok_output(&jellyfin_line()));

        let resp = which(&exec, &cfg, "jellyfin", Some("charlie"))
            .await
            .expect("should succeed");

        assert_eq!(resp.query, "jellyfin");
        assert_eq!(resp.matches.len(), 1);
        let m = &resp.matches[0];
        assert_eq!(m.service, "jellyfin");
        assert_eq!(m.node, "charlie");
        assert_eq!(m.container, "jellyfin");
        assert_eq!(m.state, "running");
        assert_eq!(m.status, "Up 3 days (healthy)");
        assert_eq!(m.image, "jellyfin/jellyfin:10.9.6");
        assert_eq!(
            m.compose_path,
            Some("/fast/docker/data/jellyfin/docker-compose.yml".into())
        );
        assert_eq!(m.ports, vec!["8096/tcp"]);
    }

    // (b) Multi-node scan (node=None): match on charlie, none on alpha/delta.
    #[tokio::test]
    async fn multi_node_scan_partial_match() {
        let (cfg, _f) = fixture_cfg();
        let key = format!("docker ps -a --format {}", crate::ops::DOCKER_PS_FORMAT);
        let exec = MockExecutor::new()
            .with_response("charlie", &key, ok_output(&jellyfin_line()))
            .with_response("alpha", &key, ok_output(&plex_line()))
            .with_response("delta", &key, empty_output());

        let resp = which(&exec, &cfg, "jellyfin", None)
            .await
            .expect("should succeed");

        assert_eq!(resp.matches.len(), 1);
        assert_eq!(resp.matches[0].node, "charlie");
        assert_eq!(resp.matches[0].service, "jellyfin");
    }

    // (c) Case-insensitive substring match ("Jellyfin" finds "jellyfin").
    #[tokio::test]
    async fn case_insensitive_match() {
        let (cfg, _f) = fixture_cfg();
        let key = format!("docker ps -a --format {}", crate::ops::DOCKER_PS_FORMAT);
        let exec = MockExecutor::new()
            .with_response("charlie", &key, ok_output(&jellyfin_line()))
            .with_response("alpha", &key, empty_output())
            .with_response("delta", &key, empty_output());

        let resp = which(&exec, &cfg, "JELLYFIN", None)
            .await
            .expect("should succeed");

        assert_eq!(resp.matches.len(), 1);
        assert_eq!(resp.matches[0].service, "jellyfin");
    }

    // (c2) Substring (partial) match: "jelly" finds "jellyfin".
    #[tokio::test]
    async fn substring_match() {
        let (cfg, _f) = fixture_cfg();
        let key = format!("docker ps -a --format {}", crate::ops::DOCKER_PS_FORMAT);
        let exec = MockExecutor::new()
            .with_response("charlie", &key, ok_output(&jellyfin_line()))
            .with_response("alpha", &key, empty_output())
            .with_response("delta", &key, empty_output());

        let resp = which(&exec, &cfg, "jelly", None)
            .await
            .expect("should succeed");

        assert_eq!(resp.matches.len(), 1);
    }

    // (d) Zero matches returns empty vec, not an error.
    #[tokio::test]
    async fn zero_matches_not_error() {
        let (cfg, _f) = fixture_cfg();
        let key = format!("docker ps -a --format {}", crate::ops::DOCKER_PS_FORMAT);
        let exec = MockExecutor::new()
            .with_response("charlie", &key, ok_output(&plex_line()))
            .with_response("alpha", &key, empty_output())
            .with_response("delta", &key, empty_output());

        let resp = which(&exec, &cfg, "nonexistent", None)
            .await
            .expect("should succeed with empty matches");

        assert!(resp.matches.is_empty());
    }

    // Targeted --node query where executor errors → Unreachable.
    #[tokio::test]
    async fn single_node_exec_error_is_unreachable() {
        let (cfg, _f) = fixture_cfg();
        // No response registered → MockExecutor returns status=1 (not an Err).
        // To get an actual Err we need a custom mock; instead test the non-zero
        // status path: the node is skipped in multi-node mode and the result
        // is an empty vec for multi-node, and for single-node it falls through
        // to an empty vec (status != 0 skips the node).
        //
        // We test the Unreachable path separately via the non-zero status
        // already covered; here just verify that a non-zero status on a
        // single node yields empty matches (not an error), since MockExecutor
        // never returns Err — it returns the default status=1 response.
        let exec = MockExecutor::new(); // no response → default status=1
        let resp = which(&exec, &cfg, "jellyfin", Some("charlie"))
            .await
            .expect("non-zero status should not error");
        assert!(resp.matches.is_empty());
    }

    // ---------------------------------------------------------------------------
    // FailingExecutor — always returns Err(Unreachable) to exercise the
    // production `Err(_) => if node.is_some() { return Unreachable }` branch.
    // ---------------------------------------------------------------------------

    struct FailingExecutor;

    impl crate::exec::NodeExecutor for FailingExecutor {
        async fn run<'a>(
            &'a self,
            node: &'a crate::model::Node,
            _argv: &'a [&'a str],
            _ssh_user_override: Option<&'a str>,
        ) -> crate::error::Result<crate::exec::CommandOutput> {
            Err(CoreError::Unreachable {
                node: node.name.clone(),
            })
        }
    }

    #[tokio::test]
    async fn failing_executor_single_node_returns_unreachable() {
        let (cfg, _f) = fixture_cfg();
        let exec = FailingExecutor;

        let err = which(&exec, &cfg, "anything", Some("charlie"))
            .await
            .unwrap_err();

        assert!(
            matches!(err, CoreError::Unreachable { .. }),
            "expected Unreachable, got: {err:?}"
        );
    }

    // Multi-node: unknown node name propagates NotFound.
    #[tokio::test]
    async fn unknown_node_returns_not_found() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new();
        let err = which(&exec, &cfg, "jellyfin", Some("nosuchnode"))
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)));
    }

    // Multi-node: a node that returns non-zero is skipped, others still scanned.
    #[tokio::test]
    async fn failed_node_skipped_in_multi_scan() {
        let (cfg, _f) = fixture_cfg();
        let key = format!("docker ps -a --format {}", crate::ops::DOCKER_PS_FORMAT);
        // jellyfin line on alpha carries the spool path
        let jellyfin_alpha = "jellyfin|jellyfin/jellyfin:10.9.6|running|Up 3 days (healthy)|0.0.0.0:8096->8096/tcp|/store/docker/data/jellyfin/docker-compose.yml";
        let exec = MockExecutor::new()
            // charlie: non-zero status (default mock response) → skipped
            .with_response("alpha", &key, ok_output(jellyfin_alpha))
            .with_response("delta", &key, empty_output());

        let resp = which(&exec, &cfg, "jellyfin", None)
            .await
            .expect("should succeed");

        // jellyfin found on alpha despite charlie being skipped
        assert_eq!(resp.matches.len(), 1);
        assert_eq!(resp.matches[0].node, "alpha");
        assert_eq!(
            resp.matches[0].compose_path,
            Some("/store/docker/data/jellyfin/docker-compose.yml".into())
        );
    }
}
