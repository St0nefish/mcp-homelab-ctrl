//! `compose_read` — read a compose file (or a portion of one) via SSH.
//!
//! Resolves `service` to a compose path (`node.docker_root/<service>/compose.yaml`)
//! or accepts an explicit `path`. SSHes to the node and reads the file (`cat -- <path>`).
//! Applies the optional target selector (service_block, network, volume, block, lines).
//! **Refuses** to read `.env` files — secrets live there by convention.

use crate::config::Config;
use crate::error::{CoreError, Result};
use crate::exec::NodeExecutor;
use crate::model::ComposeReadResponse;
use crate::{inventory, ops};

/// Read a compose file from a node.
pub async fn compose_read<E: NodeExecutor>(
    exec: &E,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    path: Option<&str>,
    target: Option<ComposeTarget<'_>>,
) -> Result<ComposeReadResponse> {
    let all = inventory::load(&cfg.inventory_path)?;

    // -----------------------------------------------------------------------
    // Step 1: Determine (target_node, final_path)
    // -----------------------------------------------------------------------
    let (target_node, final_path) = if let Some(explicit_path) = path {
        // Explicit path given — node must be specified or service resolves to one.
        let node_obj = if let Some(name) = node {
            inventory::find_one(&all, name)?
        } else {
            let matches = ops::which::resolve(exec, cfg, service, None).await?;
            match matches.len() {
                0 => return Err(CoreError::NotFound(service.to_string())),
                1 => inventory::find_one(&all, &matches[0].node)?,
                _ => {
                    let candidates = matches
                        .iter()
                        .map(|m| format!("{}/{}", m.node, m.container))
                        .collect();
                    return Err(CoreError::Ambiguous { candidates });
                }
            }
        };
        (node_obj, explicit_path.to_string())
    } else {
        // No explicit path — resolve service (honoring node filter).
        let matches = ops::which::resolve(exec, cfg, service, node).await?;
        match matches.len() {
            0 => return Err(CoreError::NotFound(service.to_string())),
            1 => {
                let m = &matches[0];
                let derived_path = m.compose_path.clone().ok_or_else(|| {
                    CoreError::Schema("node has no docker_root; cannot derive compose path".into())
                })?;
                let node_obj = inventory::find_one(&all, &m.node)?;
                (node_obj, derived_path)
            }
            _ => {
                let candidates = matches
                    .iter()
                    .map(|m| format!("{}/{}", m.node, m.container))
                    .collect();
                return Err(CoreError::Ambiguous { candidates });
            }
        }
    };

    // -----------------------------------------------------------------------
    // Step 2: .env refusal
    // -----------------------------------------------------------------------
    let basename = final_path.rsplit('/').next().unwrap_or(&final_path);
    if basename == ".env" || basename.starts_with(".env") || basename.ends_with(".env") {
        return Err(CoreError::Schema(format!(
            "refusing to read secrets file: {final_path}"
        )));
    }

    // -----------------------------------------------------------------------
    // Step 3: Read the file via SSH
    // -----------------------------------------------------------------------
    let argv = ["cat", "--", final_path.as_str()];
    let output = exec
        .run(&target_node, &argv, cfg.ssh_user.as_deref())
        .await
        .map_err(|_| CoreError::Unreachable {
            node: target_node.name.clone(),
        })?;

    if output.status != 0 {
        return Err(CoreError::NotFound(format!(
            "{}: {}",
            final_path,
            output.stderr.trim()
        )));
    }

    let content = output.stdout;

    // -----------------------------------------------------------------------
    // Step 4: Apply target extraction
    // -----------------------------------------------------------------------
    let (out_content, label) = match target {
        None => (content, None),

        Some(ComposeTarget::Lines(spec)) => {
            let (a, b) = parse_line_range(spec)?;
            let lines: Vec<&str> = content.lines().collect();
            if a > lines.len() {
                return Err(CoreError::NotFound(format!("lines:{spec}")));
            }
            let end = b.min(lines.len());
            let extracted = lines[(a - 1)..end].join("\n");
            (extracted, Some(format!("lines:{spec}")))
        }

        Some(ComposeTarget::ServiceBlock(name)) => {
            let label = format!("service:{name}");
            match extract_nested_block(&content, "services", name) {
                Some(block) => (block, Some(label)),
                None => return Err(CoreError::NotFound(label)),
            }
        }

        Some(ComposeTarget::Network(name)) => {
            let label = format!("network:{name}");
            match extract_nested_block(&content, "networks", name) {
                Some(block) => (block, Some(label)),
                None => return Err(CoreError::NotFound(label)),
            }
        }

        Some(ComposeTarget::Volume(name)) => {
            let label = format!("volume:{name}");
            match extract_nested_block(&content, "volumes", name) {
                Some(block) => (block, Some(label)),
                None => return Err(CoreError::NotFound(label)),
            }
        }

        Some(ComposeTarget::Block(key)) => {
            let label = format!("block:{key}");
            match extract_top_level_block(&content, key) {
                Some(block) => (block, Some(label)),
                None => return Err(CoreError::NotFound(label)),
            }
        }
    };

    // -----------------------------------------------------------------------
    // Step 5: Return response
    // -----------------------------------------------------------------------
    Ok(ComposeReadResponse {
        service: service.to_string(),
        node: target_node.name.clone(),
        path: final_path,
        target: label,
        content: out_content,
    })
}

/// The optional target selector for `compose_read`.
#[derive(Debug, Clone)]
pub enum ComposeTarget<'a> {
    /// A named service block under `services:`.
    ServiceBlock(&'a str),
    /// A named network block under `networks:`.
    Network(&'a str),
    /// A named volume block under `volumes:`.
    Volume(&'a str),
    /// Any top-level key (e.g. `services`, `networks`, `volumes`, `x-*`).
    Block(&'a str),
    /// A raw line range, e.g. `"40-60"`.
    Lines(&'a str),
}

// ---------------------------------------------------------------------------
// Extraction helpers
// ---------------------------------------------------------------------------

/// Extract a top-level block by key (indentation-aware, text slicing).
///
/// Finds the first non-comment, non-indented line whose key equals `key`
/// (the portion before the first `:`), then includes that line and every
/// following line until the next top-level key (non-blank, non-indented,
/// non-comment). Returns `None` if the key is not found.
fn extract_top_level_block(content: &str, key: &str) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    let mut start = None;

    // Find the header line.
    for (i, line) in lines.iter().enumerate() {
        // Must be top-level: not blank and first char is not whitespace.
        if line.is_empty() {
            continue;
        }
        let first = line.chars().next().unwrap_or(' ');
        if first == '#' || first.is_whitespace() {
            continue;
        }
        // key-before-colon must equal `key`
        if line.split(':').next() == Some(key) {
            start = Some(i);
            break;
        }
    }

    let start = start?;

    // Collect until the next top-level key.
    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate().skip(start + 1) {
        if line.is_empty() {
            continue;
        }
        let first = line.chars().next().unwrap_or(' ');
        if first == '#' || first.is_whitespace() {
            continue;
        }
        // Non-blank, non-indented, non-comment → next top-level key.
        end = i;
        break;
    }

    // Strip trailing blank lines.
    let mut slice: Vec<&str> = lines[start..end].to_vec();
    while slice.last().map(|l: &&str| l.trim().is_empty()) == Some(true) {
        slice.pop();
    }

    Some(slice.join("\n"))
}

/// Extract a named block nested under `parent:` in the content.
///
/// First extracts the parent top-level block, then within it finds the child
/// line `  <name>:` and includes it plus all deeper-indented lines.
/// Returns `None` if parent or child isn't found.
fn extract_nested_block(content: &str, parent: &str, name: &str) -> Option<String> {
    let parent_block = extract_top_level_block(content, parent)?;
    let parent_lines: Vec<&str> = parent_block.lines().collect();

    // Skip the first line (the parent header like `services:`).
    let mut child_start = None;
    let mut child_indent = 0usize;

    for (i, line) in parent_lines.iter().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        // Check if this is the child key we're looking for.
        if trimmed.split(':').next() == Some(name) && indent > 0 {
            child_start = Some(i);
            child_indent = indent;
            break;
        }
    }

    let child_start = child_start?;

    // Collect the child block: include child header + lines that are blank or
    // have indent > child_indent.
    let mut result_lines: Vec<&str> = vec![parent_lines[child_start]];
    for line in parent_lines.iter().skip(child_start + 1) {
        if line.trim().is_empty() {
            result_lines.push(line);
            continue;
        }
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if indent > child_indent {
            result_lines.push(line);
        } else {
            // Non-blank line with indent <= child_indent → end of child block.
            break;
        }
    }

    // Strip trailing blank lines.
    while result_lines.last().map(|l: &&str| l.trim().is_empty()) == Some(true) {
        result_lines.pop();
    }

    Some(result_lines.join("\n"))
}

/// Parse a line range spec like `"A-B"` or `"A"` (1-indexed, inclusive).
///
/// Returns `(start, end)` where both are 1-indexed. Single-line spec returns
/// `(a, a)`. Returns `Err(Schema(...))` on parse failure.
fn parse_line_range(spec: &str) -> Result<(usize, usize)> {
    if let Some((a_str, b_str)) = spec.split_once('-') {
        let a = a_str
            .trim()
            .parse::<usize>()
            .map_err(|_| CoreError::Schema(format!("invalid line range: '{spec}'")))?;
        let b = b_str
            .trim()
            .parse::<usize>()
            .map_err(|_| CoreError::Schema(format!("invalid line range: '{spec}'")))?;
        if a == 0 || b < a {
            return Err(CoreError::Schema(format!("invalid line range: '{spec}'")));
        }
        Ok((a, b))
    } else {
        let a = spec
            .trim()
            .parse::<usize>()
            .map_err(|_| CoreError::Schema(format!("invalid line range: '{spec}'")))?;
        if a == 0 {
            return Err(CoreError::Schema(format!("invalid line range: '{spec}'")));
        }
        Ok((a, a))
    }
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

    /// Realistic compose file with two services, networks, volumes, x-shared, comments.
    const SAMPLE_COMPOSE: &str = r#"# Jellyfin media stack — managed by homelab-ctl
x-shared:
  restart_policy: &restart
    restart: unless-stopped

services:
  jellyfin:
    image: jellyfin/jellyfin:10.9.6
    # The main media server port
    ports:
      - "8096:8096"
    volumes:
      - jellyfin-config:/config
      - /mnt/media:/media:ro
    environment:
      - JELLYFIN_PublishedServerUrl=https://jellyfin.example.org
    networks:
      - media-net
    <<: *restart

  sonarr:
    image: linuxserver/sonarr:latest
    ports:
      - "8989:8989"
    volumes:
      - sonarr-config:/config
      - /mnt/media:/media
    networks:
      - media-net
    <<: *restart

networks:
  media-net:
    driver: bridge
    # Custom subnet for media services
    ipam:
      config:
        - subnet: 172.20.0.0/16

volumes:
  jellyfin-config:
    driver: local
  sonarr-config:
    driver: local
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

    fn jellyfin_ps_line() -> String {
        "jellyfin|jellyfin/jellyfin:10.9.6|running|Up 3 days (healthy)|0.0.0.0:8096->8096/tcp|/fast/docker/data/jellyfin/docker-compose.yml".to_string()
    }

    fn ok_output(stdout: &str) -> CommandOutput {
        CommandOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            status: 0,
        }
    }

    fn err_output(stderr: &str) -> CommandOutput {
        CommandOutput {
            stdout: String::new(),
            stderr: stderr.to_string(),
            status: 1,
        }
    }

    // (1) Whole-file read via resolved path: --node charlie, service jellyfin.
    #[tokio::test]
    async fn whole_file_resolved_path() {
        let (cfg, _f) = fixture_cfg();
        let derived_path = "/fast/docker/data/jellyfin/docker-compose.yml";
        let cat_key = format!("cat -- {derived_path}");
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_ps_line()))
            .with_response("charlie", &cat_key, ok_output(SAMPLE_COMPOSE));

        let resp = compose_read(&exec, &cfg, "jellyfin", Some("charlie"), None, None)
            .await
            .expect("should succeed");

        assert_eq!(resp.path, derived_path);
        assert!(resp.target.is_none());
        assert_eq!(resp.content, SAMPLE_COMPOSE);
        assert_eq!(resp.node, "charlie");
        assert_eq!(resp.service, "jellyfin");
    }

    // (2) ServiceBlock("jellyfin") extraction.
    #[tokio::test]
    async fn service_block_jellyfin() {
        let (cfg, _f) = fixture_cfg();
        let derived_path = "/fast/docker/data/jellyfin/docker-compose.yml";
        let cat_key = format!("cat -- {derived_path}");
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_ps_line()))
            .with_response("charlie", &cat_key, ok_output(SAMPLE_COMPOSE));

        let resp = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            None,
            Some(ComposeTarget::ServiceBlock("jellyfin")),
        )
        .await
        .expect("should succeed");

        assert_eq!(resp.target, Some("service:jellyfin".to_string()));
        assert!(
            resp.content.contains("jellyfin"),
            "should contain jellyfin key"
        );
        assert!(
            !resp.content.contains("sonarr"),
            "should NOT contain sonarr"
        );
    }

    // (3) Block("networks") returns the networks block.
    #[tokio::test]
    async fn block_networks() {
        let (cfg, _f) = fixture_cfg();
        let derived_path = "/fast/docker/data/jellyfin/docker-compose.yml";
        let cat_key = format!("cat -- {derived_path}");
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_ps_line()))
            .with_response("charlie", &cat_key, ok_output(SAMPLE_COMPOSE));

        let resp = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            None,
            Some(ComposeTarget::Block("networks")),
        )
        .await
        .expect("should succeed");

        assert_eq!(resp.target, Some("block:networks".to_string()));
        assert!(resp.content.contains("networks:"));
        assert!(resp.content.contains("media-net"));
        // Should not include volumes block
        assert!(!resp.content.contains("jellyfin-config:"));
    }

    // (4) Lines("1-3") returns exactly the first 3 lines.
    #[tokio::test]
    async fn lines_range_first_three() {
        let (cfg, _f) = fixture_cfg();
        let derived_path = "/fast/docker/data/jellyfin/docker-compose.yml";
        let cat_key = format!("cat -- {derived_path}");
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_ps_line()))
            .with_response("charlie", &cat_key, ok_output(SAMPLE_COMPOSE));

        let resp = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            None,
            Some(ComposeTarget::Lines("1-3")),
        )
        .await
        .expect("should succeed");

        assert_eq!(resp.target, Some("lines:1-3".to_string()));
        let lines: Vec<&str> = resp.content.lines().collect();
        assert_eq!(lines.len(), 3);
        // First line is the comment
        assert!(lines[0].contains("Jellyfin media stack"));
    }

    // (5) .env refusal: path=Some("/x/.env"), node=Some("charlie").
    #[tokio::test]
    async fn dotenv_refusal() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new();

        let err = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            Some("/x/.env"),
            None,
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, CoreError::Schema(_)),
            "expected Schema error, got: {err:?}"
        );
        if let CoreError::Schema(msg) = err {
            assert!(msg.contains("refusing to read secrets file"));
        }
    }

    // (5b) .env suffix refusal: path=Some("/x/secrets.env"), node=Some("charlie").
    #[tokio::test]
    async fn dotenv_suffix_refusal() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new();

        let err = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            Some("/x/secrets.env"),
            None,
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, CoreError::Schema(_)),
            "expected Schema error for .env suffix, got: {err:?}"
        );
    }

    // (6) Explicit path=/custom/compose.yaml + node=charlie.
    #[tokio::test]
    async fn explicit_path_overrides_derived() {
        let (cfg, _f) = fixture_cfg();
        let custom_path = "/custom/compose.yaml";
        let cat_key = format!("cat -- {custom_path}");
        // Note: no docker ps needed when both path + node are explicit
        let exec = MockExecutor::new().with_response("charlie", &cat_key, ok_output(SAMPLE_COMPOSE));

        let resp = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            Some(custom_path),
            None,
        )
        .await
        .expect("should succeed");

        assert_eq!(resp.path, custom_path);
        assert_eq!(resp.content, SAMPLE_COMPOSE);
    }

    // (7a) Ambiguous: two nodes match, path=None, node=None → Err(Ambiguous).
    #[tokio::test]
    async fn ambiguous_two_nodes() {
        let (cfg, _f) = fixture_cfg();
        let jellyfin_line = jellyfin_ps_line();
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_line))
            .with_response("alpha", docker_ps_key(), ok_output(&jellyfin_line))
            .with_response("delta", docker_ps_key(), ok_output(""));

        let err = compose_read(&exec, &cfg, "jellyfin", None, None, None)
            .await
            .unwrap_err();

        assert!(
            matches!(err, CoreError::Ambiguous { .. }),
            "expected Ambiguous, got: {err:?}"
        );
    }

    // (7b) Zero matches: path=None, node=None → Err(NotFound).
    #[tokio::test]
    async fn not_found_no_matches() {
        let (cfg, _f) = fixture_cfg();
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(""))
            .with_response("alpha", docker_ps_key(), ok_output(""))
            .with_response("delta", docker_ps_key(), ok_output(""));

        let err = compose_read(&exec, &cfg, "nonexistent", None, None, None)
            .await
            .unwrap_err();

        assert!(
            matches!(err, CoreError::NotFound(_)),
            "expected NotFound, got: {err:?}"
        );
    }

    // (8) ServiceBlock("nope") not present → Err(NotFound).
    #[tokio::test]
    async fn service_block_not_found() {
        let (cfg, _f) = fixture_cfg();
        let derived_path = "/fast/docker/data/jellyfin/docker-compose.yml";
        let cat_key = format!("cat -- {derived_path}");
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_ps_line()))
            .with_response("charlie", &cat_key, ok_output(SAMPLE_COMPOSE));

        let err = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            None,
            Some(ComposeTarget::ServiceBlock("nope")),
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, CoreError::NotFound(_)),
            "expected NotFound, got: {err:?}"
        );
    }

    // Extra: cat returning non-zero status → NotFound.
    #[tokio::test]
    async fn cat_nonzero_status_is_not_found() {
        let (cfg, _f) = fixture_cfg();
        let derived_path = "/fast/docker/data/jellyfin/docker-compose.yml";
        let cat_key = format!("cat -- {derived_path}");
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_ps_line()))
            .with_response("charlie", &cat_key, err_output("No such file or directory"));

        let err = compose_read(&exec, &cfg, "jellyfin", Some("charlie"), None, None)
            .await
            .unwrap_err();

        assert!(
            matches!(err, CoreError::NotFound(_)),
            "expected NotFound, got: {err:?}"
        );
    }

    // Extra: Network("media-net") extraction.
    #[tokio::test]
    async fn network_block_extraction() {
        let (cfg, _f) = fixture_cfg();
        let derived_path = "/fast/docker/data/jellyfin/docker-compose.yml";
        let cat_key = format!("cat -- {derived_path}");
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_ps_line()))
            .with_response("charlie", &cat_key, ok_output(SAMPLE_COMPOSE));

        let resp = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            None,
            Some(ComposeTarget::Network("media-net")),
        )
        .await
        .expect("should succeed");

        assert_eq!(resp.target, Some("network:media-net".to_string()));
        assert!(resp.content.contains("media-net"));
        assert!(resp.content.contains("bridge"));
    }

    // Extra: Volume("jellyfin-config") extraction.
    #[tokio::test]
    async fn volume_block_extraction() {
        let (cfg, _f) = fixture_cfg();
        let derived_path = "/fast/docker/data/jellyfin/docker-compose.yml";
        let cat_key = format!("cat -- {derived_path}");
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_ps_line()))
            .with_response("charlie", &cat_key, ok_output(SAMPLE_COMPOSE));

        let resp = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            None,
            Some(ComposeTarget::Volume("jellyfin-config")),
        )
        .await
        .expect("should succeed");

        assert_eq!(resp.target, Some("volume:jellyfin-config".to_string()));
        assert!(resp.content.contains("jellyfin-config"));
        assert!(resp.content.contains("local"));
    }

    // Extra: single-line Lines("2") spec.
    #[tokio::test]
    async fn lines_single() {
        let (cfg, _f) = fixture_cfg();
        let derived_path = "/fast/docker/data/jellyfin/docker-compose.yml";
        let cat_key = format!("cat -- {derived_path}");
        let exec = MockExecutor::new()
            .with_response("charlie", docker_ps_key(), ok_output(&jellyfin_ps_line()))
            .with_response("charlie", &cat_key, ok_output(SAMPLE_COMPOSE));

        let resp = compose_read(
            &exec,
            &cfg,
            "jellyfin",
            Some("charlie"),
            None,
            Some(ComposeTarget::Lines("2")),
        )
        .await
        .expect("should succeed");

        assert_eq!(resp.target, Some("lines:2".to_string()));
        let lines: Vec<&str> = resp.content.lines().collect();
        assert_eq!(lines.len(), 1);
    }

    // --- Unit tests for extraction helpers ---

    #[test]
    fn extract_top_level_block_services() {
        let block = extract_top_level_block(SAMPLE_COMPOSE, "services");
        assert!(block.is_some(), "services block should be found");
        let block = block.unwrap();
        assert!(block.starts_with("services:"));
        assert!(block.contains("jellyfin"));
        assert!(block.contains("sonarr"));
        // Should not extend into networks:
        assert!(!block.contains("media-net:"));
    }

    #[test]
    fn extract_top_level_block_missing() {
        let block = extract_top_level_block(SAMPLE_COMPOSE, "nonexistent");
        assert!(block.is_none());
    }

    #[test]
    fn extract_nested_block_jellyfin_service() {
        let block = extract_nested_block(SAMPLE_COMPOSE, "services", "jellyfin");
        assert!(block.is_some(), "jellyfin service block should be found");
        let block = block.unwrap();
        assert!(block.contains("jellyfin:"));
        assert!(block.contains("image:"));
        assert!(block.contains("8096"));
        // Should not contain sonarr
        assert!(!block.contains("sonarr"));
    }

    #[test]
    fn extract_nested_block_not_found() {
        let block = extract_nested_block(SAMPLE_COMPOSE, "services", "nope");
        assert!(block.is_none());
    }

    #[test]
    fn extract_nested_block_parent_missing() {
        let block = extract_nested_block(SAMPLE_COMPOSE, "nonexistent", "jellyfin");
        assert!(block.is_none());
    }

    #[test]
    fn parse_line_range_a_b() {
        let (a, b) = parse_line_range("1-3").unwrap();
        assert_eq!(a, 1);
        assert_eq!(b, 3);
    }

    #[test]
    fn parse_line_range_single() {
        let (a, b) = parse_line_range("5").unwrap();
        assert_eq!(a, 5);
        assert_eq!(b, 5);
    }

    #[test]
    fn parse_line_range_bad() {
        assert!(parse_line_range("abc").is_err());
        assert!(parse_line_range("1-abc").is_err());
        assert!(parse_line_range("0").is_err());
    }
}
