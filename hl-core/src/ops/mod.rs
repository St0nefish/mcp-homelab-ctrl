pub mod compose_read;
pub mod logs;
pub mod status;
pub mod which;

// ---------------------------------------------------------------------------
// Shared helpers used by multiple ops modules
// ---------------------------------------------------------------------------

/// Pipe-delimited `docker ps` format: Names|Image|State|Status|Ports|<compose config_files label>.
/// `|` is safe — none of these fields ever contain it. The last field is the
/// container's `com.docker.compose.project.config_files` label (empty for
/// non-compose containers).
pub(crate) const DOCKER_PS_FORMAT: &str = "{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}|{{.Label \"com.docker.compose.project.config_files\"}}";

/// One row from `docker ps --format '<DOCKER_PS_FORMAT>'` (pipe-delimited).
///
/// Exactly 6 pipe-delimited fields per line. The last field is the
/// `com.docker.compose.project.config_files` label value (empty for
/// non-compose containers).
#[derive(Debug, Clone)]
pub(crate) struct DockerPsRow {
    pub names: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
    pub config_files: String, // raw label value; may be empty or comma-joined
}

/// Parse pipe-delimited output from `docker ps --format '<DOCKER_PS_FORMAT>'`.
///
/// Each non-blank line is split on `|` and must yield exactly 6 fields.
/// Lines with a wrong field count are silently skipped so a single bad line
/// never aborts the whole listing.
pub(crate) fn parse_docker_ps(stdout: &str) -> Vec<DockerPsRow> {
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| {
            let parts: Vec<&str> = l.split('|').collect();
            if parts.len() != 6 {
                return None;
            }
            Some(DockerPsRow {
                names: parts[0].to_string(),
                image: parts[1].to_string(),
                state: parts[2].to_string(),
                status: parts[3].to_string(),
                ports: parts[4].to_string(),
                config_files: parts[5].to_string(),
            })
        })
        .collect()
}

/// Return the primary compose config file from the `config_files` label value.
///
/// The label may be a comma-joined list of override files; returns the first
/// non-empty, trimmed entry as `Some(String)`, or `None` if the whole value
/// is empty/whitespace.
///
/// # Examples
/// - `"/a/compose.yml,/a/override.yml"` → `Some("/a/compose.yml")`
/// - `""` → `None`
pub(crate) fn primary_config_file(config_files: &str) -> Option<String> {
    config_files
        .split(',')
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(|s| s.to_string())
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ---- parse_docker_ps ---------------------------------------------------

    #[test]
    fn parse_docker_ps_single_row() {
        let line = "jellyfin|jellyfin/jellyfin:10.9.6|running|Up 3 days (healthy)|0.0.0.0:8096->8096/tcp, :::8096->8096/tcp|/fast/docker/data/jellyfin/docker-compose.yml";
        let rows = parse_docker_ps(line);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.names, "jellyfin");
        assert_eq!(r.image, "jellyfin/jellyfin:10.9.6");
        assert_eq!(r.state, "running");
        assert_eq!(r.status, "Up 3 days (healthy)");
        assert_eq!(r.ports, "0.0.0.0:8096->8096/tcp, :::8096->8096/tcp");
        assert_eq!(
            r.config_files,
            "/fast/docker/data/jellyfin/docker-compose.yml"
        );
    }

    #[test]
    fn parse_docker_ps_non_compose_empty_config_files() {
        let line = "gitea-runner|gitea/runner:latest|running|Up 2 days||";
        let rows = parse_docker_ps(line);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.names, "gitea-runner");
        assert_eq!(r.ports, "");
        assert_eq!(r.config_files, "");
    }

    #[test]
    fn parse_docker_ps_skips_malformed_line() {
        let input = [
            "good|img|running|Up||/path/compose.yml",
            "not valid at all (too few fields)",
            "also-good|img2|exited|Exited (0)||",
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

    // ---- primary_config_file -----------------------------------------------

    #[test]
    fn primary_config_file_single() {
        let result = primary_config_file("/fast/docker/data/jellyfin/docker-compose.yml");
        assert_eq!(
            result,
            Some("/fast/docker/data/jellyfin/docker-compose.yml".into())
        );
    }

    #[test]
    fn primary_config_file_comma_list() {
        let result = primary_config_file("/a/compose.yml,/a/override.yml");
        assert_eq!(result, Some("/a/compose.yml".into()));
    }

    #[test]
    fn primary_config_file_empty() {
        let result = primary_config_file("");
        assert!(result.is_none());
    }

    #[test]
    fn primary_config_file_whitespace_only() {
        let result = primary_config_file("   ");
        assert!(result.is_none());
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
}
