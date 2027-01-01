//! Wire-format snapshot tests for `hlctrl-core` response types.
//!
//! These tests lock the JSON serialisation of the public model types so that
//! accidental field renames, skip_serializing_if changes, or serde-attribute
//! drift are caught immediately.  All construction is pure — no SSH, no IO.

use hlctrl_core::fs::capability::Filesystem;
use hlctrl_core::types::{
    ChangelogAddResult, ChangelogEntrySummary, ChangelogListResult, ChangelogSearchHit,
    ChangelogSearchResult, ComposeReadResult, ContainerInfo, LogsResult, LogsSource, NodeInfo,
    NodeStatus, NodesResult, ServiceMatch, StatusResult, WhichResult,
};

// ---------------------------------------------------------------------------
// 1. WhichResult — two matches: one with compose path, one without
// ---------------------------------------------------------------------------

#[test]
fn which_result() {
    let resp = WhichResult {
        query: "jellyfin".to_string(),
        matches: vec![
            ServiceMatch {
                project: "jellyfin".to_string(),
                service: "jellyfin".to_string(),
                node: "box4".to_string(),
                container: "jellyfin".to_string(),
                state: "running".to_string(),
                status: "Up 3 days (healthy)".to_string(),
                image: "jellyfin/jellyfin:latest".to_string(),
                compose_path: "/docker/jellyfin/docker-compose.yml".to_string(),
                ports: vec!["8096/tcp".to_string()],
                root: None,
            },
            ServiceMatch {
                project: "jellyfin-test".to_string(),
                service: "jellyfin-test".to_string(),
                node: "webapp".to_string(),
                container: "jellyfin-test".to_string(),
                state: "exited".to_string(),
                status: "Exited (1) 2 hours ago".to_string(),
                image: "jellyfin/jellyfin:10.9".to_string(),
                compose_path: String::new(),
                ports: vec![],
                root: None,
            },
        ],
        skipped: vec![],
        notes: vec![],
        kubernetes: vec![],
    };

    insta::assert_json_snapshot!("which_result", resp);
}

#[test]
fn which_result_skipped_round_trips_and_is_omitted_when_empty() {
    use hlctrl_core::types::SkippedNode;
    let mut r = WhichResult {
        query: "x".to_string(),
        matches: vec![],
        skipped: vec![],
        notes: vec![],
        kubernetes: vec![],
    };
    let json = serde_json::to_value(&r).unwrap();
    assert!(json.get("skipped").is_none(), "{json}");
    assert!(json.get("notes").is_none(), "{json}");
    let back: WhichResult = serde_json::from_value(json).unwrap();
    assert!(back.skipped.is_empty());
    assert!(back.notes.is_empty());

    r.skipped.push(SkippedNode {
        node: "box5".to_string(),
        error: "connection refused".to_string(),
    });
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["skipped"][0]["node"], "box5");
    assert_eq!(json["skipped"][0]["error"], "connection refused");
    let back: WhichResult = serde_json::from_value(json).unwrap();
    assert_eq!(back.skipped, r.skipped);
}

// ---------------------------------------------------------------------------
// 2. StatusResult — one reachable node, one unreachable
// ---------------------------------------------------------------------------

#[test]
fn status_result() {
    let resp = StatusResult {
        nodes: vec![
            NodeStatus {
                node: "box4".to_string(),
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
                kubernetes: None,
                kubernetes_error: None,
            },
            NodeStatus {
                node: "offline-node".to_string(),
                reachable: false,
                containers: None,
                error: Some("ssh: connect timeout".to_string()),
                kubernetes: None,
                kubernetes_error: None,
            },
        ],
    };

    insta::assert_json_snapshot!("status_result", resp);
}

// ---------------------------------------------------------------------------
// 3. NodesResult — two nodes: one full, one minimal
// ---------------------------------------------------------------------------

#[test]
fn nodes_result() {
    let resp = NodesResult {
        nodes: vec![
            NodeInfo {
                name: "box4".to_string(),
                context: Some("box4".to_string()),
                ssh_host: "box4.lan".to_string(),
                ssh_user: "deploy".to_string(),
                ssh_aliases: vec!["10.0.0.10".to_string()],
                docker_root: Some("/pool1/docker".to_string()),
                filesystem: Filesystem::Zfs,
                capabilities: Filesystem::Zfs.capabilities(),
                roles: vec!["media".to_string(), "storage".to_string()],
                enabled: true,
                kubernetes: false,
            },
            NodeInfo {
                name: "gateway".to_string(),
                context: None,
                ssh_host: "gateway.lan".to_string(),
                ssh_user: "admin".to_string(),
                ssh_aliases: vec![],
                docker_root: None,
                filesystem: Filesystem::Directory,
                capabilities: Filesystem::Directory.capabilities(),
                roles: vec!["firewall".to_string()],
                enabled: true,
                kubernetes: false,
            },
        ],
    };

    insta::assert_json_snapshot!("nodes_result", resp);
}

// ---------------------------------------------------------------------------
// 4. LogsResult
// ---------------------------------------------------------------------------

#[test]
fn logs_result() {
    let resp = LogsResult {
        service: Some("jellyfin".to_string()),
        node: "box4".to_string(),
        unit: None,
        source: LogsSource::Docker,
        lines: vec![
            "[2026-06-02 12:00:01] INFO  Server started on port 8096".to_string(),
            "[2026-06-02 12:00:02] INFO  Library scan complete".to_string(),
            "[2026-06-02 12:00:03] WARN  Metadata fetch timed out for item 42".to_string(),
        ],
        timestamps: vec![],
        truncated: false,
        redactions: 0,
        scrub_incomplete: false,
        notes: vec![],
    };

    insta::assert_json_snapshot!("logs_result", resp);
}

#[test]
fn logs_result_loki_host() {
    let resp = LogsResult {
        service: None,
        node: "box1".to_string(),
        unit: Some("docker.service".to_string()),
        source: LogsSource::Loki,
        lines: vec!["Started docker.service.".to_string()],
        timestamps: vec!["2026-06-02T12:00:01.000000000Z".to_string()],
        truncated: true,
        redactions: 0,
        scrub_incomplete: false,
        notes: vec![],
    };

    insta::assert_json_snapshot!("logs_result_loki_host", resp);
}

// ---------------------------------------------------------------------------
// 5. ComposeReadResult — targeted (target: Some)
// ---------------------------------------------------------------------------

#[test]
fn compose_read_targeted() {
    let resp = ComposeReadResult {
        service: "webapp".to_string(),
        node: "box4".to_string(),
        path: "/docker/webapp/docker-compose.yml".to_string(),
        target: Some("service:webapp".to_string()),
        content: "  image: ghcr.io/example/webapp:latest\n  restart: unless-stopped\n".to_string(),
    };

    insta::assert_json_snapshot!("compose_read_targeted", resp);
}

// ---------------------------------------------------------------------------
// 6. ComposeReadResult — whole file (target: None)
// ---------------------------------------------------------------------------

#[test]
fn compose_read_whole() {
    let resp = ComposeReadResult {
        service: "webapp".to_string(),
        node: "box4".to_string(),
        path: "/docker/webapp/docker-compose.yml".to_string(),
        target: None,
        content: "services:\n  webapp:\n    image: ghcr.io/example/webapp:latest\n".to_string(),
    };

    insta::assert_json_snapshot!("compose_read_whole", resp);
}

// ---------------------------------------------------------------------------
// 7. ChangelogListResult — two entries
// ---------------------------------------------------------------------------

#[test]
fn changelog_list() {
    let resp = ChangelogListResult {
        count: 2,
        entries: vec![
            ChangelogEntrySummary {
                file: "changes/2026-05-30-jellyfin-upgrade.md".to_string(),
                date: "2026-05-30".to_string(),
                summary: "Upgraded Jellyfin to 10.9".to_string(),
                nodes: vec!["box4".to_string()],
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
        queued: Vec::new(),
    };

    insta::assert_json_snapshot!("changelog_list", resp);
}

#[test]
fn changelog_search() {
    let resp = ChangelogSearchResult {
        count: 2,
        hits: vec![
            ChangelogSearchHit {
                file: "changes/2026-06-01-traefik-config.md".to_string(),
                date: "2026-06-01".to_string(),
                summary: "Tweaked Traefik TLS config".to_string(),
                nodes: vec!["alpha".to_string()],
                tags: vec!["traefik".to_string(), "tls".to_string()],
                snippet: "Port 443 stopped answering after the TLS option change.".to_string(),
                score: Some(0.8125),
            },
            ChangelogSearchHit {
                file: "changes/2026-05-30-jellyfin-upgrade.md".to_string(),
                date: "2026-05-30".to_string(),
                summary: "Upgraded Jellyfin to 10.9".to_string(),
                nodes: vec![],
                tags: vec![],
                snippet: String::new(),
                score: Some(0.5),
            },
        ],
        degraded: None,
    };

    insta::assert_json_snapshot!("changelog_search", resp);
}

// A keyword-fallback answer: no per-hit `score`, and a `degraded` marker.
#[test]
fn changelog_search_degraded() {
    use hlctrl_core::types::{Degraded, DegradedReason};
    let resp = ChangelogSearchResult {
        count: 1,
        hits: vec![ChangelogSearchHit {
            file: "changes/2026-06-01-traefik-config.md".to_string(),
            date: "2026-06-01".to_string(),
            summary: "Tweaked Traefik TLS config".to_string(),
            nodes: vec!["alpha".to_string()],
            tags: vec!["traefik".to_string()],
            snippet: "Port 443 stopped answering after the TLS option change.".to_string(),
            score: None,
        }],
        degraded: Some(Degraded {
            mode: "keyword".to_string(),
            reason: DegradedReason::EmbeddingUnavailable,
            message: "the wiki could not embed the query; these hits are a keyword match"
                .to_string(),
        }),
    };

    insta::assert_json_snapshot!("changelog_search_degraded", resp);
}

// ---------------------------------------------------------------------------
// 8. ChangelogAddResult — write-only v1
// ---------------------------------------------------------------------------

#[test]
fn changelog_add() {
    let resp = ChangelogAddResult {
        file: "changes/2026-06-02-153000-traefik-tls.md".to_string(),
        landed: false,
        via: "write-only".to_string(),
        pr_number: None,
        url: None,
        rules_applied: Vec::new(),
        queued: false,
        queue_id: None,
        queue_error: None,
    };

    insta::assert_json_snapshot!("changelog_add", resp);
}

// An entry spooled to the outbox because the state repo was unreachable.
#[test]
fn changelog_add_queued() {
    let resp = ChangelogAddResult {
        file: "changes/2026-06-02-153000-traefik-tls-ab12cd.md".to_string(),
        landed: false,
        via: "queued".to_string(),
        pr_number: None,
        url: None,
        rules_applied: Vec::new(),
        queued: true,
        queue_id: Some("0001780414200000-ab12cd".to_string()),
        queue_error: Some("git fetch failed: The requested URL returned error: 503".to_string()),
    };

    insta::assert_json_snapshot!("changelog_add_queued", resp);
}

// A changelog list with an entry waiting in the outbox.
#[test]
fn changelog_list_with_queued() {
    let resp = ChangelogListResult {
        count: 0,
        entries: Vec::new(),
        queued: vec![hlctrl_core::types::QueuedEntry {
            id: "0001780414200000-ab12cd".to_string(),
            date: "2026-06-02".to_string(),
            summary: "Recreated traefik".to_string(),
            queued_at: "2026-06-02T15:30:00Z".to_string(),
            attempts: 2,
            last_error: Some("503".to_string()),
        }],
    };

    insta::assert_json_snapshot!("changelog_list_with_queued", resp);
}

// An entry whose body was normalised on the way in. `rules_applied` is omitted
// entirely when empty (above), so adding it is wire-compatible for existing
// clients; this pins the shape when it is present.
#[test]
fn changelog_add_with_fixes() {
    let resp = ChangelogAddResult {
        file: "changes/2026-06-02-153000-traefik-tls.md".to_string(),
        landed: true,
        via: "push".to_string(),
        pr_number: None,
        url: None,
        rules_applied: vec!["MD009".to_string(), "MD032".to_string()],
        queued: false,
        queue_id: None,
        queue_error: None,
    };

    insta::assert_json_snapshot!("changelog_add_with_fixes", resp);
}
