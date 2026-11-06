//! Which fields of a tool result hold text that something other than this
//! server wrote: a node, a container, a file, a forge user or another caller.
//!
//! That text can carry prompt injection, so a successful result names those
//! fields in a top-level `untrusted` array ([`mark`]), and the server
//! instructions tell the agent to treat all tool output as data. The data itself is never
//! altered: `file_edit` depends on exact content and its sha256.
//!
//! A path is a JSON Pointer (`/lines`, `/entries/*/path`) in which a `*`
//! segment matches every element of an array or every value of an object. A
//! path that names an object or an array itself (`/labels`) covers everything
//! inside it, keys included.
//! The paths of a tool are static (the shape of its result), not the subset
//! present in one response. An error envelope is marked too, with [`ENVELOPE`]
//! for every tool: its `message` embeds what the node, a command or a file
//! said.

use serde_json::{Value, json};

/// The text of a sanoid change: the section as the file held it.
const SANOID_CHANGE: &[&str] = &["/before", "/after", "/kept_keys/*"];

/// The paths of an error envelope (`hlctrl_core::error::envelope`) that carry
/// remote text: the message (SSH, compose, forge, git, Loki and file errors
/// quote their sources), a helper's `data`, and the reason a lock holder gave.
/// `ambiguous` candidates are names this server enumerated.
const ENVELOPE: &[&str] = &["/message", "/data", "/holders/*/holder/reason"];

/// Every routed tool with the paths of its result that carry untrusted text.
/// `&[]` means the result holds only this server's own structured data. A new
/// tool fails `table_covers_exactly_the_registered_tools` until it has an
/// entry here.
pub const UNTRUSTED: &[(&str, &[&str])] = &[
    ("homelab_which", &["/skipped/*/error"]),
    ("homelab_status", &["/nodes/*/error"]),
    ("homelab_nodes", &[]),
    (
        "homelab_check",
        &["/errors/*", "/checks/*/registry/message"],
    ),
    ("homelab_dataset_list", &[]),
    ("homelab_dataset_destroy_preflight", &[]),
    (
        "homelab_snapshot_list",
        &["/snapshots/*/name", "/snapshots/*/holds/*/tag"],
    ),
    (
        "homelab_dataset_diff",
        &["/entries/*/path", "/entries/*/new_path"],
    ),
    ("homelab_dataset_destroy", &[]),
    ("homelab_logs", &["/lines"]),
    (
        "homelab_inspect",
        &[
            "/name",
            "/image_ref",
            "/env/*/name",
            "/env/*/value",
            "/mounts/*/source",
            "/mounts/*/destination",
            "/networks/*/name",
            "/networks/*/aliases/*",
            "/labels",
            "/health/log/*/output",
        ],
    ),
    (
        "homelab_file_read",
        &["/content", "/entries/*/path", "/entries/*/link_target"],
    ),
    ("homelab_file_edit", &["/diff"]),
    ("homelab_file_write", &["/diff"]),
    ("homelab_file_attrs", &[]),
    ("homelab_secret_list", &[]),
    ("homelab_secret_set", &[]),
    ("homelab_secret_generate", &[]),
    ("homelab_secret_copy", &[]),
    ("homelab_file_remove", &[]),
    ("homelab_file_rename", &[]),
    ("homelab_dataset_create", &[]),
    ("homelab_dataset_set", &[]),
    ("homelab_dataset_share", &[]),
    (
        "homelab_sanoid_get",
        &[
            "/sections/*/name",
            "/sections/*/keys/*/key",
            "/sections/*/keys/*/value",
            "/templates/*/name",
            "/templates/*/keys/*/key",
            "/templates/*/keys/*/value",
        ],
    ),
    ("homelab_sanoid_set", SANOID_CHANGE),
    ("homelab_sanoid_remove", SANOID_CHANGE),
    ("homelab_dataset_rollback", &[]),
    ("homelab_snapshot_create", &[]),
    ("homelab_snapshot_destroy", &[]),
    ("homelab_docker_usage", &[]),
    ("homelab_docker_image_prune", &[]),
    ("homelab_helper_update", &[]),
    ("homelab_helper_status", &[]),
    ("homelab_docker_exec", &["/stdout", "/stderr"]),
    ("homelab_compose_run", &["/stdout", "/stderr"]),
    ("homelab_lock_status", &["/locks/*/holder/reason"]),
    (
        "homelab_changelog_list",
        &[
            "/content",
            "/entries/*/summary",
            "/entries/*/tags/*",
            "/entries/*/nodes/*",
        ],
    ),
    ("homelab_usage", &[]),
    ("homelab_compose", &["/stdout", "/containers/*/reported"]),
    (
        "homelab_compose_remove",
        &["/stdout", "/containers/*/reported"],
    ),
    ("homelab_changelog_add", &[]),
    (
        "homelab_infra_issue_file",
        &[
            "/issue/title",
            "/issue/labels/*",
            "/duplicate_of/title",
            "/duplicate_of/labels/*",
        ],
    ),
    (
        "homelab_infra_issue_search",
        &["/issues/*/title", "/issues/*/labels/*"],
    ),
    ("homelab_report_status", &[]),
    ("homelab_grant_create", &[]),
    (
        "homelab_grant_list",
        &[
            "/grants/*/latest_report/message",
            "/grants/*/latest_report/link",
        ],
    ),
    (
        "homelab_grant_show",
        &["/grant/reports/*/message", "/grant/reports/*/link"],
    ),
    ("homelab_grant_revoke", &[]),
    ("homelab_grant_extend", &[]),
    ("homelab_grant_update", &[]),
    ("homelab_grant_schema", &[]),
    ("homelab_grant_validate", &[]),
    ("homelab_audit_list", &["/entries/*/reason"]),
];

/// The untrusted paths of `tool`; none for a tool without an entry.
pub fn paths(tool: &str) -> &'static [&'static str] {
    UNTRUSTED
        .iter()
        .find(|(t, _)| *t == tool)
        .map_or(&[], |(_, p)| p)
}

/// Add `"untrusted": [paths]` to an object result and return true. An object
/// with a string `error` member is an error envelope and gets [`ENVELOPE`], for
/// every tool; any other gets the tool's own paths. Nothing is added (false)
/// when `value` is not an object or the list is empty. The `untrusted` key is
/// reserved for this marker: no result type has a member of that name.
pub fn mark(tool: &str, value: &mut Value) -> bool {
    let Value::Object(map) = value else {
        return false;
    };
    let p = if map.get("error").is_some_and(Value::is_string) {
        ENVELOPE
    } else {
        paths(tool)
    };
    if p.is_empty() {
        return false;
    }
    map.insert("untrusted".to_string(), json!(p));
    true
}

/// Mark a tool's result as [`mark`] does and rebuild its text block from the
/// marked value, as `CallToolResult::structured` makes it, so the structured
/// and text bodies stay identical. An error result, or one without structured
/// content, is returned as it is.
pub fn mark_result(tool: &str, r: &mut rmcp::model::CallToolResult) {
    if r.is_error == Some(true) {
        return;
    }
    let Some(value) = r.structured_content.as_mut() else {
        return;
    };
    if mark(tool, value) {
        r.content = vec![rmcp::model::Content::text(value.to_string())];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn mark_adds_the_paths() {
        let mut v = json!({"lines": ["a"]});
        mark("homelab_logs", &mut v);
        assert_eq!(v["untrusted"], json!(["/lines"]));
        assert_eq!(v["lines"], json!(["a"]));
    }

    #[test]
    fn mark_omits_the_field_for_an_empty_list() {
        let mut v = json!({"ok": true});
        mark("homelab_nodes", &mut v);
        assert!(v.get("untrusted").is_none(), "{v}");
    }

    #[test]
    fn mark_leaves_non_objects_alone() {
        let mut v = json!(["x"]);
        assert!(!mark("homelab_logs", &mut v));
        assert_eq!(v, json!(["x"]));
    }

    #[test]
    fn mark_gives_an_error_envelope_the_envelope_paths_for_any_tool() {
        for tool in ["homelab_logs", "homelab_which"] {
            let mut e = json!({"error": "not_found", "message": "m"});
            assert!(mark(tool, &mut e));
            assert_eq!(e["untrusted"], json!(ENVELOPE), "{tool}");
        }
    }

    #[test]
    fn envelope_paths_match_real_envelopes() {
        use hlctrl_core::error::{HlError, envelope};
        use hlctrl_priv::proto::ops::{
            Holder, HolderTool, LockHolder, LockKind, LockMode, LockRef,
        };
        let locked = envelope(&HlError::Locked {
            message: s("held"),
            holders: vec![LockHolder {
                key: LockRef {
                    kind: LockKind::Project,
                    name: s("web"),
                },
                mode: LockMode::Ex,
                pid: 1,
                peer_uid: None,
                holder: Some(Holder {
                    tool: HolderTool::Mcp,
                    op: s("compose.up"),
                    reason: Some(s("because")),
                }),
                since: None,
            }],
            data: [(s("key"), json!("web"))].into_iter().collect(),
        });
        let plain = envelope(&HlError::Compose(s("stderr text")));
        let mut reached = BTreeSet::new();
        for env in [&locked, &plain] {
            for p in ENVELOPE {
                if !resolve(p, env).is_empty() {
                    reached.insert(*p);
                }
            }
        }
        assert_eq!(reached.len(), ENVELOPE.len(), "{reached:?}");
    }

    #[test]
    fn status_which_and_check_error_paths_match_the_results() {
        use hlctrl_core::types::{NodeStatus, SkippedNode, StatusResult, WhichResult};
        let status = StatusResult {
            nodes: vec![NodeStatus {
                node: s("n1"),
                reachable: false,
                containers: None,
                error: Some(s("ssh: refused")),
            }],
        };
        assert_paths_resolve("homelab_status", &serde_json::to_value(status).unwrap());
        let which = WhichResult {
            query: s("web"),
            matches: vec![],
            skipped: vec![SkippedNode {
                node: s("n1"),
                error: s("timeout"),
            }],
        };
        assert_paths_resolve("homelab_which", &serde_json::to_value(which).unwrap());
        use hlctrl_compose::checker::{ContainerCheck, RegistryCheck};
        use hlctrl_compose::registry::RegistryErrorKind;
        let check = ContainerCheck {
            key: s("n1/web"),
            node: s("n1"),
            project: s("web"),
            service: s("web"),
            container_name: s("web-1"),
            container_digest: s("a"),
            local_digest: s("a"),
            is_stale: false,
            registry_digest: None,
            update_available: None,
            registry: RegistryCheck::CheckFailed {
                kind: RegistryErrorKind::Unreachable,
                message: s("registry said"),
            },
        };
        // The shape `homelab_check` builds: serialized checks, error strings.
        let v = json!({"checks": [check], "errors": ["n1/web: failed"]});
        assert_paths_resolve("homelab_check", &v);
    }

    #[test]
    fn infra_issue_file_paths_match_the_results() {
        use hlctrl_core::infra_issue::IssueSummary;
        let issue = || IssueSummary {
            number: 1,
            title: s("t"),
            url: s("https://x/1"),
            state: s("open"),
            labels: vec![s("bug")],
        };
        let created = json!({"created": true, "repo": "o/r", "issue": issue()});
        let dup = json!({"created": false, "repo": "o/r", "duplicate_of": issue()});
        for p in paths("homelab_infra_issue_file") {
            assert!(
                !resolve(p, &created).is_empty() || !resolve(p, &dup).is_empty(),
                "{p} reaches nothing"
            );
        }
    }

    #[test]
    fn mark_result_keeps_text_and_structured_identical() {
        let mut r = rmcp::model::CallToolResult::structured(json!({"stdout": "x"}));
        mark_result("homelab_docker_exec", &mut r);
        let s = r.structured_content.as_ref().unwrap();
        assert_eq!(s["untrusted"], json!(["/stdout", "/stderr"]));
        assert_eq!(r.content.len(), 1);
        let text = r.content[0].as_text().expect("text block").text.clone();
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), *s);
    }

    #[test]
    fn mark_result_skips_an_error_result() {
        let mut r = rmcp::model::CallToolResult::structured_error(json!({"stdout": "x"}));
        mark_result("homelab_docker_exec", &mut r);
        assert!(r.structured_content.unwrap().get("untrusted").is_none());
    }

    /// Every routed tool has exactly one entry and every entry names a routed
    /// tool: a new tool fails this until someone decides whether its output
    /// is untrusted.
    #[test]
    fn table_covers_exactly_the_registered_tools() {
        let registered: BTreeSet<String> = crate::HomelabServer::tool_router()
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        let mut seen = BTreeSet::new();
        for (tool, _) in UNTRUSTED {
            assert!(
                seen.insert(tool.to_string()),
                "{tool} has more than one entry"
            );
        }
        let missing: Vec<_> = registered.difference(&seen).collect();
        let stray: Vec<_> = seen.difference(&registered).collect();
        assert!(missing.is_empty(), "tools without an entry: {missing:?}");
        assert!(stray.is_empty(), "entries for no tool: {stray:?}");
    }

    #[test]
    fn every_path_is_a_pointer() {
        for (tool, ps) in UNTRUSTED {
            for p in *ps {
                assert!(p.starts_with('/'), "{tool}: {p}");
            }
        }
    }

    /// The nodes of `v` a JSON Pointer path with `*` segments reaches.
    fn resolve<'a>(path: &str, v: &'a Value) -> Vec<&'a Value> {
        let mut nodes = vec![v];
        for seg in path.split('/').skip(1) {
            let seg = seg.replace("~1", "/").replace("~0", "~");
            nodes = nodes
                .into_iter()
                .flat_map(|n| match (seg.as_str(), n) {
                    ("*", Value::Array(a)) => a.iter().collect(),
                    ("*", Value::Object(m)) => m.values().collect(),
                    (s, Value::Object(m)) => m.get(s).into_iter().collect(),
                    _ => Vec::new(),
                })
                .collect();
        }
        nodes
    }

    /// Every path of `tool` reaches a node of `v`, a real serialized result.
    fn assert_paths_resolve(tool: &str, v: &Value) {
        for p in paths(tool) {
            assert!(
                !resolve(p, v).is_empty(),
                "{tool}: {p} reaches nothing in {v}"
            );
        }
    }

    #[test]
    fn resolve_follows_wildcards() {
        let v = json!({"a": [{"b": "x"}, {"b": "y"}], "m": {"k": {"c": 1}}});
        assert_eq!(resolve("/a/*/b", &v).len(), 2);
        assert_eq!(resolve("/m/*/c", &v).len(), 1);
        assert!(resolve("/a/*/z", &v).is_empty());
        assert!(resolve("/nope", &v).is_empty());
    }

    fn s(x: &str) -> String {
        x.to_string()
    }

    #[test]
    fn logs_paths_match_the_result() {
        use hlctrl_core::types::{LogsResult, LogsSource};
        let r = LogsResult {
            service: Some(s("web")),
            node: s("n1"),
            unit: None,
            source: LogsSource::Docker,
            lines: vec![s("a line")],
            timestamps: vec![],
            truncated: false,
        };
        assert_paths_resolve("homelab_logs", &serde_json::to_value(r).unwrap());
    }

    #[test]
    fn file_read_paths_match_the_results() {
        use hlctrl_core::files::model::{EntryKind, FileMeta, ListResult, ReadResult};
        let read = ReadResult {
            node: s("n1"),
            path: s("/srv/a"),
            content: s("text"),
            sha256: s("0"),
            size: 4,
            owner: s("root"),
            group: s("root"),
            mode: s("0644"),
        };
        let list = ListResult {
            node: s("n1"),
            path: s("/srv"),
            entries: vec![FileMeta {
                path: s("/srv/l"),
                kind: EntryKind::Symlink,
                size: Some(1),
                mtime: 0,
                owner: s("root"),
                group: s("root"),
                mode: s("0777"),
                link_target: Some(s("/etc/x")),
                redacted: false,
            }],
            hidden_count: 0,
            truncated: false,
        };
        let read = serde_json::to_value(read).unwrap();
        let list = serde_json::to_value(list).unwrap();
        // One tool, two result shapes: each path reaches a node in one of them.
        for p in paths("homelab_file_read") {
            assert!(
                !resolve(p, &read).is_empty() || !resolve(p, &list).is_empty(),
                "{p} reaches nothing"
            );
        }
    }

    #[test]
    fn changelog_list_summary_path_matches_the_result() {
        use hlctrl_core::types::{ChangelogEntrySummary, ChangelogListResult};
        let r = ChangelogListResult {
            count: 1,
            entries: vec![ChangelogEntrySummary {
                file: s("f.md"),
                date: s("2026-01-01"),
                summary: s("did a thing"),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
            }],
        };
        let v = serde_json::to_value(r).unwrap();
        assert!(!resolve("/entries/*/summary", &v).is_empty());
    }

    #[test]
    fn inspect_paths_match_the_result() {
        use hlctrl_core::types::InspectResult;
        use hlctrl_priv::proto::docker_ops::{
            ContainerDetail, DetailHealth, DetailMount, DetailNetwork, DetailState, EnvVar,
            HealthProbe,
        };
        let detail = ContainerDetail {
            id: s("abc"),
            name: s("web-1"),
            image_ref: s("img:1"),
            state: DetailState {
                status: s("running"),
                exit_code: 0,
                restart_count: 0,
                started_at: s("t"),
                finished_at: s("t"),
                oom_killed: false,
            },
            health: Some(DetailHealth {
                status: s("healthy"),
                failing_streak: 0,
                log: vec![HealthProbe {
                    start: s("t"),
                    end: s("t"),
                    exit_code: 0,
                    output: s("ok"),
                    truncated: false,
                }],
            }),
            env: vec![EnvVar {
                name: s("A"),
                value: s("b"),
                truncated: false,
                withheld: false,
            }],
            env_withheld: 0,
            mounts: vec![DetailMount {
                kind: s("bind"),
                source: s("/a"),
                destination: s("/b"),
                rw: true,
            }],
            networks: vec![DetailNetwork {
                name: s("net"),
                ip: s("10.0.0.2"),
                aliases: vec![s("web")],
            }],
            labels: [(s("com.docker.compose.project"), s("p"))].into(),
            restart_policy: s("no"),
            truncated: false,
        };
        let r = InspectResult {
            service: s("web"),
            node: s("n1"),
            detail,
            env_masked: 0,
        };
        assert_paths_resolve("homelab_inspect", &serde_json::to_value(r).unwrap());
    }

    #[test]
    fn dataset_diff_paths_match_the_result() {
        use hlctrl_core::fs::dataset_diff::DatasetDiff;
        use hlctrl_priv::proto::zfs_ops::{DiffChange, DiffEntry, DiffKind};
        let r = DatasetDiff {
            dataset: s("tank/a"),
            from: s("tank/a@1"),
            to: s("tank/a@2"),
            entries: vec![DiffEntry {
                change: DiffChange::Renamed,
                kind: DiffKind::File,
                path: s("/tank/a/x"),
                new_path: Some(s("/tank/a/y")),
                link_delta: None,
            }],
            truncated: false,
            hidden: 0,
        };
        assert_paths_resolve("homelab_dataset_diff", &serde_json::to_value(r).unwrap());
    }

    #[test]
    fn snapshot_list_paths_match_the_results() {
        use hlctrl_core::fs::btrfs_mutate;
        use hlctrl_core::fs::snapshots::{SnapshotEntry, SnapshotHoldEntry, SnapshotListing};
        let zfs = SnapshotListing {
            snapshots: vec![SnapshotEntry {
                name: s("tank/a@1"),
                creation: 1,
                age_seconds: 1,
                createtxg: 1,
                userrefs: 1,
                holds: vec![SnapshotHoldEntry {
                    tag: s("keep"),
                    timestamp: s("t"),
                }],
            }],
            hidden: 0,
        };
        let zfs = serde_json::to_value(zfs).unwrap();
        assert_paths_resolve("homelab_snapshot_list", &zfs);
        let btrfs = btrfs_mutate::SnapshotListing {
            backend: "btrfs",
            dataset: s("/srv"),
            snapshot_dir: true,
            snapshots: vec![btrfs_mutate::SnapshotEntry {
                name: s("/srv/.snapshots/a b"),
                creation: None,
                creation_time: None,
                age_seconds: None,
                subvolume_id: 1,
                uuid: s("u"),
            }],
            other: 0,
            hidden: 0,
            unreadable: 0,
            truncated: false,
        };
        let btrfs = serde_json::to_value(btrfs).unwrap();
        assert!(!resolve("/snapshots/*/name", &btrfs).is_empty());
    }

    #[test]
    fn sanoid_paths_match_the_results() {
        use hlctrl_priv::proto::sanoid_ops::{
            ConfKey, ConfSection, ConfTemplate, SanoidChangeResult, SanoidGetResult,
        };
        use hlctrl_priv::proto::stream::Sha256Hex;
        let key = || ConfKey {
            key: s("autosnap"),
            value: s("yes"),
        };
        let get = SanoidGetResult {
            sha256: Sha256Hex::of(b"x"),
            sections: vec![ConfSection {
                name: s("tank/a"),
                keys: vec![key()],
            }],
            templates: vec![ConfTemplate {
                name: s("prod"),
                keys: vec![key()],
            }],
            effective: None,
        };
        assert_paths_resolve("homelab_sanoid_get", &serde_json::to_value(get).unwrap());
        let change = SanoidChangeResult {
            changed: true,
            sha256_before: Sha256Hex::of(b"x"),
            sha256_after: Sha256Hex::of(b"y"),
            before: s("[tank/a]\n"),
            after: s("[tank/a]\nautosnap = yes\n"),
            kept_keys: vec![s("monthly")],
            warnings: vec![],
        };
        let change = serde_json::to_value(change).unwrap();
        assert_paths_resolve("homelab_sanoid_set", &change);
        assert_paths_resolve("homelab_sanoid_remove", &change);
    }

    #[test]
    fn issue_search_paths_match_the_result() {
        use hlctrl_core::infra_issue::IssueSummary;
        let v = json!({"repo": "o/r", "issues": [IssueSummary {
            number: 1,
            title: s("t"),
            url: s("https://x/1"),
            state: s("open"),
            labels: vec![s("bug")],
        }]});
        assert_paths_resolve("homelab_infra_issue_search", &v);
    }

    #[test]
    fn grant_report_paths_match_the_results() {
        use crate::grant_report::{GrantReport, ReportStatus};
        let report = || GrantReport {
            id: 1,
            at: chrono::Utc::now(),
            status: ReportStatus::Done,
            message: s("m"),
            link: Some(s("https://x/pr/1")),
        };
        // The shapes `admin::grant_list` and `grant_show` build.
        let list = json!({"grants": [{"id": "g", "latest_report": report()}]});
        assert_paths_resolve("homelab_grant_list", &list);
        let show = json!({"grant": {"id": "g", "reports": [report()]}});
        assert_paths_resolve("homelab_grant_show", &show);
    }

    #[test]
    fn file_write_diff_path_matches_the_result() {
        use hlctrl_core::files::apply::AttrsReport;
        use hlctrl_core::files::change::FileChange;
        let c = FileChange {
            node: s("n1"),
            path: s("/srv/a"),
            diff: Some(s("--- a\n+++ b\n")),
            sha256: s("0"),
            size: Some(1),
            created: false,
            attrs: AttrsReport {
                before: None,
                after: None,
                applied: vec![],
            },
            warnings: vec![],
            snapshot: None,
            change_warnings: vec![],
            replacements: Some(1),
        };
        assert_paths_resolve("homelab_file_edit", &c.to_edit_value(json!(null)));
        assert_paths_resolve("homelab_file_write", &c.to_value(json!(null)));
    }
}
