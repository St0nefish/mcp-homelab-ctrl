//! Wire-format snapshot tests for `hl-core` response types.
//!
//! These tests lock the JSON serialisation of the public model types so that
//! accidental field renames, skip_serializing_if changes, or serde-attribute
//! drift are caught immediately.  All construction is pure — no SSH, no IO.

use hl_core::model::{
    ChangelogAddResponse, ChangelogEntrySummary, ChangelogListResponse, ChangelogShowResponse,
    ComposeReadResponse, ContainerInfo, LogsResponse, NodeStatus, ServiceMatch, StatusResponse,
    WhichResponse,
};

// ---------------------------------------------------------------------------
// 1. WhichResponse — two matches: one compose, one non-compose
// ---------------------------------------------------------------------------

#[test]
fn which_response() {
    let resp = WhichResponse {
        query: "jellyfin".to_string(),
        matches: vec![
            ServiceMatch {
                service: "jellyfin".to_string(),
                node: "charlie".to_string(),
                container: "jellyfin".to_string(),
                state: "running".to_string(),
                status: "Up 3 days (healthy)".to_string(),
                image: "jellyfin/jellyfin:latest".to_string(),
                compose_path: Some("/docker/jellyfin/docker-compose.yml".to_string()),
                ports: vec!["8096/tcp".to_string()],
            },
            ServiceMatch {
                service: "jellyfin-test".to_string(),
                node: "daedalus".to_string(),
                container: "jellyfin-test".to_string(),
                state: "exited".to_string(),
                status: "Exited (1) 2 hours ago".to_string(),
                image: "jellyfin/jellyfin:10.9".to_string(),
                compose_path: None,
                ports: vec![],
            },
        ],
    };

    insta::assert_json_snapshot!("which_response", resp);
}

// ---------------------------------------------------------------------------
// 2. StatusResponse — one reachable node, one unreachable
// ---------------------------------------------------------------------------

#[test]
fn status_response() {
    let resp = StatusResponse {
        nodes: vec![
            NodeStatus {
                node: "charlie".to_string(),
                reachable: true,
                containers: Some(vec![
                    ContainerInfo {
                        name: "jellyfin".to_string(),
                        image: "jellyfin/jellyfin:latest".to_string(),
                        state: "running".to_string(),
                        status: "Up 3 days (healthy)".to_string(),
                        ports: vec!["8096/tcp".to_string()],
                    },
                    ContainerInfo {
                        name: "traefik".to_string(),
                        image: "traefik:v3".to_string(),
                        state: "running".to_string(),
                        status: "Up 5 days".to_string(),
                        ports: vec![],
                    },
                ]),
                error: None,
            },
            NodeStatus {
                node: "offline-node".to_string(),
                reachable: false,
                containers: None,
                error: Some("ssh: connect timeout".to_string()),
            },
        ],
    };

    insta::assert_json_snapshot!("status_response", resp);
}

// ---------------------------------------------------------------------------
// 3. LogsResponse
// ---------------------------------------------------------------------------

#[test]
fn logs_response() {
    let resp = LogsResponse {
        service: "jellyfin".to_string(),
        node: "charlie".to_string(),
        lines: vec![
            "[2026-06-02 12:00:01] INFO  Server started on port 8096".to_string(),
            "[2026-06-02 12:00:02] INFO  Library scan complete".to_string(),
            "[2026-06-02 12:00:03] WARN  Metadata fetch timed out for item 42".to_string(),
        ],
    };

    insta::assert_json_snapshot!("logs_response", resp);
}

// ---------------------------------------------------------------------------
// 4. ComposeReadResponse — targeted (target: Some)
// ---------------------------------------------------------------------------

#[test]
fn compose_read_targeted() {
    let resp = ComposeReadResponse {
        service: "daedalus".to_string(),
        node: "charlie".to_string(),
        path: "/docker/daedalus/docker-compose.yml".to_string(),
        target: Some("service:daedalus".to_string()),
        content: "  image: ghcr.io/example/daedalus:latest\n  restart: unless-stopped\n"
            .to_string(),
    };

    insta::assert_json_snapshot!("compose_read_targeted", resp);
}

// ---------------------------------------------------------------------------
// 5. ComposeReadResponse — whole file (target: None)
// ---------------------------------------------------------------------------

#[test]
fn compose_read_whole() {
    let resp = ComposeReadResponse {
        service: "daedalus".to_string(),
        node: "charlie".to_string(),
        path: "/docker/daedalus/docker-compose.yml".to_string(),
        target: None,
        content: "services:\n  daedalus:\n    image: ghcr.io/example/daedalus:latest\n".to_string(),
    };

    insta::assert_json_snapshot!("compose_read_whole", resp);
}

// ---------------------------------------------------------------------------
// 6. ChangelogListResponse — one full entry, one minimal (empty vecs omitted)
// ---------------------------------------------------------------------------

#[test]
fn changelog_list() {
    let resp = ChangelogListResponse {
        count: 2,
        entries: vec![
            ChangelogEntrySummary {
                file: "changes/2026-05-30-jellyfin-upgrade.md".to_string(),
                date: "2026-05-30".to_string(),
                summary: "Upgraded Jellyfin to 10.9".to_string(),
                nodes: vec!["charlie".to_string()],
                tags: vec!["jellyfin".to_string(), "upgrade".to_string()],
                issues: vec![42, 43],
            },
            ChangelogEntrySummary {
                file: "changes/2026-06-01-traefik-config.md".to_string(),
                date: "2026-06-01".to_string(),
                summary: "Tweaked Traefik TLS config".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
            },
        ],
    };

    insta::assert_json_snapshot!("changelog_list", resp);
}

// ---------------------------------------------------------------------------
// 7. ChangelogShowResponse — body + nodes/tags + content
// ---------------------------------------------------------------------------

#[test]
fn changelog_show() {
    let resp = ChangelogShowResponse {
        file: "changes/2026-05-30-jellyfin-upgrade.md".to_string(),
        date: "2026-05-30".to_string(),
        summary: "Upgraded Jellyfin to 10.9".to_string(),
        nodes: vec!["charlie".to_string()],
        tags: vec!["jellyfin".to_string(), "upgrade".to_string()],
        issues: vec![42],
        body: Some("Pulled the new image and restarted the container. Verified playback.".to_string()),
        content: "---\ndate: 2026-05-30\nsummary: Upgraded Jellyfin to 10.9\nnodes: [charlie]\ntags: [jellyfin, upgrade]\nissues: [42]\n---\n\nPulled the new image and restarted the container. Verified playback.\n".to_string(),
    };

    insta::assert_json_snapshot!("changelog_show", resp);
}

// ---------------------------------------------------------------------------
// 8. ChangelogAddResponse — write-only v1
// ---------------------------------------------------------------------------

#[test]
fn changelog_add() {
    let resp = ChangelogAddResponse {
        file: "changes/2026-06-02-153000-traefik-tls.md".to_string(),
        landed: false,
        via: "write-only".to_string(),
    };

    insta::assert_json_snapshot!("changelog_add", resp);
}
