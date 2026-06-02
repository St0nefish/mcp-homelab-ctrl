//! `logs` — tail a service's container logs via SSH.

use crate::config::Config;
use crate::error::{CoreError, Result};
use crate::exec::NodeExecutor;
use crate::inventory;
use crate::model::LogsResponse;

/// Maximum number of log lines returnable in a single call.
const MAX_TAIL: u32 = 2000;

/// Tail container logs for a service.
///
/// 1. Resolves `service` to a single container via `which::resolve`.
/// 2. Emits `NotFound` for zero matches, `Ambiguous` for two or more.
/// 3. Runs `docker logs --tail <N> [--since <S>] <container>` on the node.
/// 4. Returns stdout lines followed by stderr lines (best-effort; chronological
///    interleaving is NOT preserved — see comment in body).
pub async fn logs<E: NodeExecutor>(
    exec: &E,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    tail: Option<u32>,
    since: Option<&str>,
) -> Result<LogsResponse> {
    let matches = crate::ops::which::resolve(exec, cfg, service, node).await?;

    if matches.is_empty() {
        return Err(CoreError::NotFound(service.to_string()));
    }
    if matches.len() > 1 {
        let candidates = matches
            .iter()
            .map(|m| format!("{}/{}", m.node, m.container))
            .collect();
        return Err(CoreError::Ambiguous { candidates });
    }

    let m = &matches[0];

    // Resolve the node from inventory so we have the full Node struct for exec.
    let all = inventory::load(&cfg.inventory_path)?;
    let target_node = inventory::find_one(&all, &m.node)?;

    // Validate --since value before forwarding to docker.
    if let Some(s) = since
        && (s.is_empty() || s.len() > 64 || s.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(CoreError::Schema("invalid --since value".into()));
    }

    // Clamp tail to MAX_TAIL to bound transcript size.
    let t = tail.unwrap_or(200).min(MAX_TAIL);
    let tail_str = t.to_string();

    // Build argv as separate elements — never shell-interpolated.
    // Order: docker logs --tail <N> [--since <S>] <container>
    let mut argv: Vec<&str> = vec!["docker", "logs", "--tail", &tail_str];
    if let Some(s) = since {
        argv.push("--since");
        argv.push(s);
    }
    argv.push(&m.container);

    let output = exec
        .run(&target_node, &argv, cfg.ssh_user.as_deref())
        .await
        .map_err(|_| CoreError::Unreachable {
            node: m.node.clone(),
        })?;

    // `docker logs` emits the container's stdout on our stdout and the
    // container's stderr on our stderr. v1 concatenates stdout-then-stderr
    // and does NOT preserve chronological interleaving — acceptable for a
    // tail. Return regardless of exit status — logs are best-effort.
    let lines: Vec<String> = output
        .stdout
        .lines()
        .chain(output.stderr.lines())
        .map(String::from)
        .collect();

    Ok(LogsResponse {
        service: m.service.clone(),
        node: m.node.clone(),
        lines,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{CommandOutput, MockExecutor};

    /// Inline fixture — same nodes as inventory.rs / which.rs tests.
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

    fn docker_ps_key() -> String {
        format!("docker ps -a --format {}", crate::ops::DOCKER_PS_FORMAT)
    }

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

    fn jellyfin_ps_line() -> String {
        "jellyfin|jellyfin/jellyfin:10.9.6|running|Up 3 days|0.0.0.0:8096->8096/tcp|/fast/docker/data/jellyfin/docker-compose.yml".to_string()
    }

    fn plex_ps_line() -> String {
        "plex|plexinc/pms-docker:latest|running|Up 1 day|32400/tcp|/fast/docker/data/plex/docker-compose.yml".to_string()
    }

    fn ok_ps(line: &str) -> CommandOutput {
        CommandOutput {
            stdout: line.to_string(),
            stderr: String::new(),
            status: 0,
        }
    }

    fn empty_ps() -> CommandOutput {
        CommandOutput {
            stdout: String::new(),
            stderr: String::new(),
            status: 0,
        }
    }

    fn ok_logs(stdout: &str) -> CommandOutput {
        CommandOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            status: 0,
        }
    }

    // 1. Happy path: --node charlie, default tail, no since.
    #[tokio::test]
    async fn happy_path_default_tail() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_ps(&jellyfin_ps_line()))
            .with_response(
                "charlie",
                "docker logs --tail 200 jellyfin",
                ok_logs("line1\nline2\nline3"),
            );

        let resp = logs(&exec, &cfg, "jellyfin", Some("charlie"), None, None)
            .await
            .expect("should succeed");

        assert_eq!(resp.node, "charlie");
        assert_eq!(resp.service, "jellyfin");
        assert_eq!(resp.lines, vec!["line1", "line2", "line3"]);
    }

    // 2. Tail clamp: tail=Some(99999) is clamped to MAX_TAIL (2000).
    #[tokio::test]
    async fn tail_clamped_to_max() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_ps(&jellyfin_ps_line()))
            .with_response(
                "charlie",
                "docker logs --tail 2000 jellyfin",
                ok_logs("clamped_line1\nclamped_line2"),
            );

        let resp = logs(&exec, &cfg, "jellyfin", Some("charlie"), Some(99_999), None)
            .await
            .expect("should succeed");

        assert_eq!(resp.lines, vec!["clamped_line1", "clamped_line2"]);
    }

    // 3. --since flag is forwarded.
    #[tokio::test]
    async fn with_since() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_ps(&jellyfin_ps_line()))
            .with_response(
                "charlie",
                "docker logs --tail 200 --since 10m jellyfin",
                ok_logs("recent1\nrecent2"),
            );

        let resp = logs(&exec, &cfg, "jellyfin", Some("charlie"), None, Some("10m"))
            .await
            .expect("should succeed");

        assert_eq!(resp.lines, vec!["recent1", "recent2"]);
    }

    // 4. Ambiguous: jellyfin on both charlie and alpha, node=None → Ambiguous error.
    #[tokio::test]
    async fn ambiguous_returns_error() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_ps(&jellyfin_ps_line()))
            .with_response("alpha", docker_ps_key(), ok_ps(&jellyfin_ps_line()))
            .with_response("delta", docker_ps_key(), empty_ps());

        let err = logs(&exec, &cfg, "jellyfin", None, None, None)
            .await
            .unwrap_err();

        assert!(
            matches!(err, CoreError::Ambiguous { .. }),
            "expected Ambiguous, got {err:?}"
        );
    }

    // 5. Not found: charlie only has plex, querying jellyfin → NotFound.
    #[tokio::test]
    async fn not_found_returns_error() {
        let (cfg, _f) = fixture_cfg();
        let exec =
            MockExecutor::new().with_response("charlie", docker_ps_key(), ok_ps(&plex_ps_line()));

        let err = logs(&exec, &cfg, "jellyfin", Some("charlie"), None, None)
            .await
            .unwrap_err();

        assert!(
            matches!(err, CoreError::NotFound(_)),
            "expected NotFound, got {err:?}"
        );
    }

    // 5b. Invalid --since value (contains space) → Schema error (pre-SSH).
    #[tokio::test]
    async fn invalid_since_with_space_returns_schema_error() {
        let (cfg, _f) = fixture_cfg();
        // No executor responses needed — validation fires before any SSH call.
        let exec =
            MockExecutor::new().with_response("charlie", docker_ps_key(), ok_ps(&jellyfin_ps_line()));

        let err = logs(&exec, &cfg, "jellyfin", Some("charlie"), None, Some("10 m"))
            .await
            .unwrap_err();

        assert!(
            matches!(err, CoreError::Schema(_)),
            "expected Schema error for whitespace in --since, got: {err:?}"
        );
    }

    // 6. stdout + stderr lines are concatenated stdout-first.
    #[tokio::test]
    async fn stdout_stderr_merge() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_ps(&jellyfin_ps_line()))
            .with_response(
                "charlie",
                "docker logs --tail 200 jellyfin",
                CommandOutput {
                    stdout: "out1\nout2".to_string(),
                    stderr: "err1".to_string(),
                    status: 0,
                },
            );

        let resp = logs(&exec, &cfg, "jellyfin", Some("charlie"), None, None)
            .await
            .expect("should succeed");

        assert_eq!(resp.lines, vec!["out1", "out2", "err1"]);
    }
}
