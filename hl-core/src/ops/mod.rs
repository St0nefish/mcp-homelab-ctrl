pub mod compose_read;
pub mod logs;
pub mod status;
pub mod which;

use crate::model::Node;

// ---------------------------------------------------------------------------
// Shared helpers used by multiple ops modules
// ---------------------------------------------------------------------------

/// One row from `docker ps -a --format '{{json .}}'` (NDJSON).
///
/// The `{{json .}}` format emits PascalCase keys matching this struct.
/// Extra keys in the JSON object are silently ignored.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct DockerPsRow {
    pub names: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
}

/// Parse NDJSON output from `docker ps --format '{{json .}}'`.
///
/// Each non-blank line is parsed independently as a JSON object.  Lines that
/// fail to parse (e.g. a partial write or unexpected format) are silently
/// skipped so a single bad line never aborts the whole listing.
pub(crate) fn parse_docker_ps(stdout: &str) -> Vec<DockerPsRow> {
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// Normalize the `Ports` field from `docker ps` into a deduplicated list.
///
/// The raw field looks like:
/// ```text
/// 0.0.0.0:8096->8096/tcp, :::8096->8096/tcp, 9000/tcp
/// ```
/// For entries that contain `->` the part *after* the last `->` is kept
/// (e.g. `8096/tcp`).  Entries without `->` are kept verbatim.  Empty
/// segments are dropped.  The result is deduplicated preserving first-seen
/// order.
pub(crate) fn normalize_ports(ports_field: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();

    for segment in ports_field.split(',') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let port = if let Some(idx) = trimmed.rfind("->") {
            &trimmed[idx + 2..]
        } else {
            trimmed
        };
        if !port.is_empty() && seen.insert(port.to_string()) {
            out.push(port.to_string());
        }
    }

    out
}

/// Derive the conventional compose file path for a container on a node.
///
/// Returns `Some("<docker_root>/<dir>/compose.yaml")` when `node.docker_root`
/// is set (trailing `/` is stripped), or `None` when the node has no
/// `docker_root`.
pub(crate) fn compose_path_for(node: &Node, dir: &str) -> Option<String> {
    node.docker_root.as_deref().map(|root| {
        let root = root.trim_end_matches('/');
        format!("{root}/{dir}/compose.yaml")
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ---- parse_docker_ps ---------------------------------------------------

    #[test]
    fn parse_docker_ps_single_row() {
        let line = r#"{"Names":"jellyfin","Image":"jellyfin/jellyfin:10.9.6","State":"running","Status":"Up 3 days (healthy)","Ports":"0.0.0.0:8096->8096/tcp, :::8096->8096/tcp","ID":"abc","CreatedAt":"2026-01-01","Command":"/bin/sh","Labels":"","Networks":"bridge"}"#;
        let rows = parse_docker_ps(line);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.names, "jellyfin");
        assert_eq!(r.image, "jellyfin/jellyfin:10.9.6");
        assert_eq!(r.state, "running");
        assert_eq!(r.status, "Up 3 days (healthy)");
    }

    #[test]
    fn parse_docker_ps_skips_malformed_line() {
        let input = [
            r#"{"Names":"good","Image":"img","State":"running","Status":"Up","Ports":""}"#,
            r#"not valid json at all"#,
            r#"{"Names":"also-good","Image":"img2","State":"exited","Status":"Exited (0)","Ports":""}"#,
        ]
        .join("\n");
        let rows = parse_docker_ps(&input);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].names, "good");
        assert_eq!(rows[1].names, "also-good");
    }

    #[test]
    fn parse_docker_ps_blank_lines_ignored() {
        let input = "\n\n";
        let rows = parse_docker_ps(input);
        assert!(rows.is_empty());
    }

    // ---- normalize_ports ---------------------------------------------------

    #[test]
    fn normalize_ports_example() {
        let raw = "0.0.0.0:8096->8096/tcp, :::8096->8096/tcp, 9000/tcp";
        let got = normalize_ports(raw);
        assert_eq!(got, vec!["8096/tcp", "9000/tcp"]);
    }

    #[test]
    fn normalize_ports_empty_string() {
        let got = normalize_ports("");
        assert!(got.is_empty());
    }

    #[test]
    fn normalize_ports_no_arrows() {
        let got = normalize_ports("80/tcp, 443/tcp");
        assert_eq!(got, vec!["80/tcp", "443/tcp"]);
    }

    #[test]
    fn normalize_ports_deduplicates() {
        let raw = "0.0.0.0:80->80/tcp, :::80->80/tcp";
        let got = normalize_ports(raw);
        assert_eq!(got, vec!["80/tcp"]);
    }

    // ---- compose_path_for --------------------------------------------------

    fn make_node(docker_root: Option<&str>) -> Node {
        Node {
            name: "testnode".into(),
            context: None,
            ssh_host: "testnode".into(),
            ssh_user: "stonefish".into(),
            ssh_aliases: vec![],
            docker_root: docker_root.map(|s| s.to_string()),
            zfs: false,
            roles: vec![],
            enabled: true,
        }
    }

    #[test]
    fn compose_path_for_some() {
        let node = make_node(Some("/fast/docker/data"));
        let path = compose_path_for(&node, "jellyfin");
        assert_eq!(
            path,
            Some("/fast/docker/data/jellyfin/compose.yaml".into())
        );
    }

    #[test]
    fn compose_path_for_trailing_slash_trimmed() {
        let node = make_node(Some("/fast/docker/data/"));
        let path = compose_path_for(&node, "jellyfin");
        assert_eq!(
            path,
            Some("/fast/docker/data/jellyfin/compose.yaml".into())
        );
    }

    #[test]
    fn compose_path_for_none() {
        let node = make_node(None);
        let path = compose_path_for(&node, "jellyfin");
        assert!(path.is_none());
    }
}
