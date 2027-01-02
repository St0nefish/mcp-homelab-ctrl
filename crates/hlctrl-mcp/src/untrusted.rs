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
//! present in one response: a tool with two shapes (ZFS and btrfs, images and
//! disk usage) lists the paths of both. An error envelope is marked too, with [`ENVELOPE`]
//! for every tool: its `message` embeds what the node, a command or a file
//! said; and with the tool's own paths that reach something in it.

use serde_json::{Value, json};

/// The text of a sanoid change: the section as the file held it.
const SANOID_CHANGE: &[&str] = &["/before", "/after", "/kept_keys/*"];

/// The paths of an error envelope (`hlctrl_core::error::envelope`) that carry
/// remote text: the message (SSH, compose, forge, git, Loki and file errors
/// quote their sources), a helper's `data`, and the reason a lock holder gave.
/// `ambiguous` candidates are names this server enumerated.
const ENVELOPE: &[&str] = &["/message", "/data", "/holders/*/holder/reason"];

/// A compose-file write's result: its diff, a failed baseline record, and
/// the compose standards findings (they quote and name the file's content).
const WRITE_WITH_STANDARDS: &[&str] = &[
    "/diff",
    "/baseline/error",
    "/baseline/changes",
    "/standards/findings/*/quote",
    "/standards/findings/*/message",
    "/standards/findings/*/fix",
    "/standards/findings/*/excepted",
    "/standards/findings/*/network",
    "/standards/findings/*/yaml",
];

/// Every routed tool with the paths of its result that carry untrusted text.
/// `&[]` means the result holds only this server's own structured data. A new
/// tool fails `table_covers_exactly_the_registered_tools` until it has an
/// entry here.
pub const UNTRUSTED: &[(&str, &[&str])] = &[
    (
        "homelab_which",
        &[
            "/matches/*/project",
            "/matches/*/service",
            "/matches/*/container",
            "/matches/*/image",
            "/matches/*/compose_path",
            "/kubernetes",
            "/skipped/*/error",
            "/notes",
            // `detail`: what the nodes report of each project, and the
            // classification of a path (its names, binds and dataset).
            "/projects/*/project",
            "/projects/*/project_dir",
            "/projects/*/compose_files",
            "/projects/*/project_dir_error",
            "/projects/*/env_file",
            "/projects/*/dataset",
            "/projects/*/storage_error",
            "/projects/*/render_error",
            "/projects/*/services",
            "/projects/*/networks",
            "/projects/*/volumes",
            "/projects/*/next/*/args",
            "/detail_errors",
            "/paths/*/path",
            "/paths/*/project",
            "/paths/*/project_dir",
            "/paths/*/relative_path",
            "/paths/*/bindings",
            "/paths/*/kubernetes",
            "/paths/*/dataset",
            "/paths/*/notes",
            "/paths/*/next/*/args",
        ],
    ),
    // Everything a describe reads from the node: names, the redacted
    // definition, keys, mounts, labels, properties.
    (
        hlctrl_core::explore::DESCRIBE_TOOL,
        &[
            "/name",
            "/project",
            "/service",
            "/project_dir",
            "/compose_files",
            "/project_dir_error",
            "/env_file",
            "/env_keys",
            "/env_keys_error",
            "/dataset",
            "/storage_error",
            "/render_error",
            "/services",
            "/networks",
            "/volumes",
            "/summary",
            "/definition",
            "/definition_withheld",
            "/env_files",
            "/secrets",
            "/mounts",
            "/depends_on",
            "/references",
            "/data",
            "/baseline",
            "/labels",
            "/containers",
            "/declared",
            "/driver",
            "/subnets",
            "/compose_volume",
            "/mountpoint",
            "/properties",
            "/projects",
            "/baseline_error",
            "/next/*/args",
        ],
    ),
    (
        "homelab_status",
        &[
            "/nodes/*/containers/*/name",
            "/nodes/*/containers/*/image",
            "/nodes/*/error",
            "/nodes/*/kubernetes",
            "/nodes/*/kubernetes_error",
        ],
    ),
    ("homelab_nodes", &[]),
    (
        "homelab_check",
        &[
            "/errors/*/error/message",
            "/errors/*/error/data",
            "/errors/*/project",
            "/errors/*/key",
            "/errors/*/service",
            "/errors/*/container",
            "/checks/*/registry/message",
        ],
    ),
    // A ZFS node's pools, datasets and mountpoints; a btrfs node's
    // filesystem labels, mount and subvolume paths.
    (
        "homelab_dataset_list",
        &[
            "/pools/*/name",
            "/pools/*/datasets/*/name",
            "/pools/*/datasets/*/mountpoint",
            "/filesystems/*/label",
            "/mount/mount",
            "/mount/subvolumes/*/path",
        ],
    ),
    // The owning dataset, its mountpoint and snapshot, as the node reports
    // them.
    (
        "homelab_dataset_for_path",
        &["/dataset", "/mountpoint", "/relative_path", "/snapshot"],
    ),
    // The processes and containers holding the dataset (ZFS: `holders`, and
    // the holder and overlay blockers; btrfs: the namespace, open-reference
    // and project-directory blockers; both: a process that could not be
    // inspected), and the hold tags.
    (
        "homelab_dataset_destroy_preflight",
        &[
            "/holders/holders/*/comm",
            "/holders/holders/*/container/name",
            "/holders/overlays/*/containers/*/name",
            "/holders/uninspected/*/comm",
            "/holds/*/tag",
            "/blockers/*/comm",
            "/blockers/*/container",
            "/blockers/*/containers/*/name",
            "/blockers/*/tag",
            "/blockers/*/project",
        ],
    ),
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
            "/state/error",
            // A k3s pod's answer.
            "/pod",
            "/conditions",
            "/containers",
            "/volumes",
            "/events",
            "/events_error",
        ],
    ),
    (
        "homelab_file_read",
        &["/content", "/entries/*/path", "/entries/*/link_target"],
    ),
    // `baseline.error`: a failed `compose.baseline_add` after an approval
    // (`approval::content`), whose envelope quotes the helper.
    ("homelab_file_edit", WRITE_WITH_STANDARDS),
    ("homelab_file_write", WRITE_WITH_STANDARDS),
    ("homelab_file_attrs", &[]),
    ("homelab_secret_list", &[]),
    ("homelab_secret_set", &[]),
    ("homelab_secret_check", &[]),
    ("homelab_secret_generate", &[]),
    ("homelab_secret_copy", &[]),
    (
        "homelab_secret_delete",
        &[
            // A preflight names the env file's keys as the node read them, and
            // its refusal quotes what the helper named.
            "/keys/*",
            "/would_refuse/message",
            "/would_refuse/data",
        ],
    ),
    ("homelab_secret_wire", WRITE_WITH_STANDARDS),
    (
        "homelab_file_remove",
        &[
            // A preflight names a directory's entries as its listing shows
            // them, and its refusal quotes what the helper named.
            "/entries/*",
            "/would_refuse/message",
            "/would_refuse/data",
        ],
    ),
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
    (
        "homelab_docker_usage",
        &["/images/*/repository", "/images/*/tag"],
    ),
    // Process and container names, a GPU's name as its driver gives it, and
    // reasons that quote a command or the kernel.
    (
        "homelab_node_stats",
        &[
            "/gpus/*/name",
            "/processes/by_memory/*/name",
            "/processes/by_memory/*/container",
            "/processes/by_gpu_memory/*/name",
            "/processes/by_gpu_memory/*/container",
            "/kubernetes",
            "/kubernetes_error",
            "/unavailable/*/reason",
        ],
    ),
    ("homelab_docker_image_prune", &[]),
    (
        "homelab_docker_volumes",
        &[
            "/volumes/*/name",
            "/volumes/*/driver",
            "/volumes/*/size",
            "/volumes/*/project",
            "/volumes/*/compose_volume",
            "/volumes/*/containers/*/container",
        ],
    ),
    (
        "homelab_docker_volume_remove",
        &[
            "/name",
            "/project",
            "/residual/*/name",
            "/residual/*/driver",
            "/residual/*/size",
            "/residual/*/project",
            "/residual/*/compose_volume",
            "/residual/*/containers/*/container",
            // A preflight names the volume and its containers as the node
            // reports them, and its refusal quotes them.
            "/driver",
            "/size",
            "/compose_volume",
            "/containers/*/container",
            "/would_refuse/message",
            "/would_refuse/data",
        ],
    ),
    ("homelab_helper_update", &[]),
    ("homelab_helper_status", &[]),
    ("homelab_docker_exec", &["/stdout", "/stderr"]),
    // The answer names only what the call itself named and what the helper
    // hashed back: no text from inside the container is in it.
    ("homelab_docker_copy_in", &[]),
    (
        "homelab_compose_run",
        &["/stdout", "/stderr", "/baseline/error", "/baseline/changes"],
    ),
    // The answer names only what the call itself named and what the helper
    // named back (the job's container): no text from inside the container.
    ("homelab_job_start", &[]),
    // The jobs are what the node's docker lists: the container names, the
    // service labels and the states are the node's text, and `next` repeats
    // the container names.
    (
        "homelab_job_status",
        &[
            "/jobs/*/container",
            "/jobs/*/service",
            "/jobs/*/state",
            "/next/*/args",
        ],
    ),
    // The container and service removed are the node's names for them.
    ("homelab_job_remove", &["/container", "/service"]),
    // k3s: names, namespaces and values of objects are the cluster's and the
    // manifests' text.
    (
        "homelab_k3s_diff",
        &[
            "/changes/*/name",
            "/changes/*/fields",
            "/items",
            "/unmanaged",
            "/orphans",
            "/workloads",
        ],
    ),
    (
        "homelab_k3s_apply",
        &[
            "/changes/*/name",
            "/changes/*/fields",
            "/items",
            "/unmanaged",
            "/orphans",
            "/pruned",
            "/workloads",
            "/workloads_error",
        ],
    ),
    ("homelab_k3s_scale", &["/workloads", "/workloads_error"]),
    ("homelab_k3s_remove", &["/objects", "/kept", "/unmanaged"]),
    ("homelab_k3s_exec", &["/stdout", "/stderr"]),
    ("homelab_k3s_copy_in", &[]),
    ("homelab_k3s_pull", &[]),
    ("homelab_k3s_create", &["/files"]),
    ("homelab_k3s_build", &["/build/stdout", "/build/stderr"]),
    ("homelab_k3s_job_start", &["/job/workload"]),
    ("homelab_k3s_job_status", &["/jobs"]),
    ("homelab_k3s_job_remove", &["/removed"]),
    ("homelab_lock_status", &["/locks/*/holder/reason"]),
    (
        "homelab_changelog_list",
        &[
            "/content",
            "/entries/*/summary",
            "/entries/*/tags/*",
            "/entries/*/nodes/*",
            // An entry waiting in the outbox: its summary is the caller's
            // text and its last error is the remote's.
            "/queued/*/summary",
            "/queued/*/last_error",
        ],
    ),
    // A hit's snippet is the wiki's text of the entry; the rest is the
    // entry's own frontmatter and summary.
    (
        "homelab_changelog_search",
        &[
            "/hits/*/snippet",
            "/hits/*/summary",
            "/hits/*/tags/*",
            "/hits/*/nodes/*",
        ],
    ),
    // The live gw_priority table names the node's networks.
    ("homelab_usage", &["/content", "/gw_priority"]),
    // Answers what the call it runs answers, marked as that tool's.
    ("homelab_approve", &[]),
    (
        "homelab_compose",
        &[
            "/stdout",
            "/containers/*/reported",
            "/baseline/error",
            "/baseline/changes",
            "/standards/findings/*/quote",
            "/standards/findings/*/message",
            "/standards/findings/*/fix",
            "/standards/findings/*/excepted",
            "/standards/findings/*/network",
            "/standards/findings/*/yaml",
        ],
    ),
    // Item values come from compose files; service names are the keys.
    ("homelab_compose_baseline", &["/project_items", "/services"]),
    // The changes quote the items of a compose file and the record.
    ("homelab_compose_baseline_set", &["/changes"]),
    ("homelab_compose_baseline_add", &["/changes"]),
    ("homelab_compose_baseline_remove", &["/changes"]),
    // A finding quotes and names what a compose file holds.
    (
        "homelab_compose_standards",
        &[
            "/projects/*/findings/*/quote",
            "/projects/*/findings/*/message",
            "/projects/*/findings/*/fix",
            "/projects/*/findings/*/excepted",
            "/projects/*/findings/*/network",
            "/projects/*/findings/*/yaml",
            "/projects/*/findings/*/container",
            "/projects/*/drift_error",
            "/errors/*/error/message",
        ],
    ),
    (
        "homelab_compose_remove",
        &[
            "/stdout",
            "/containers/*/reported",
            // The project and service names of `target` are the labels the
            // node's containers carry, not names this server made.
            "/target/project",
            "/target/narrowed_to/*",
            // A preflight names the containers, images and networks the node
            // reports, and what it would do to each.
            "/containers/*/name",
            "/containers/*/service",
            "/containers/*/state",
            "/images/*",
            "/networks/*",
            // The networks and stopped containers of other projects, and the
            // node's own words for what could not be read.
            "/stopped_users/needs/*/network",
            "/stopped_users/needs/*/containers/*",
            "/stopped_users/not_checked/*",
            // A preflight's refusal quotes what the node named.
            "/would_refuse/message",
            "/would_refuse/data",
        ],
    ),
    // A lifecycle journal: step details and errors carry compose output,
    // file diffs and helper messages; dependents quote host files.
    (
        "homelab_project_create",
        &[
            "/steps/*/detail",
            "/steps/*/error/message",
            "/dependents/*/text",
            "/left_for_you/*/what",
            "/warnings/*",
        ],
    ),
    // A service create's journal, as a project lifecycle's, and what it read
    // back: the containers and data the node reports.
    (
        "homelab_service_create",
        &[
            "/steps/*/detail",
            "/steps/*/error/message",
            "/dependents/*/text",
            "/left_for_you/*/what",
            "/warnings/*",
            "/post_state",
        ],
    ),
    // A service update's journal, as a service create's: the step details
    // carry the file diff and the node's compose output, and `post_state`
    // is what the node reports back.
    (
        "homelab_service_update",
        &[
            "/steps/*/detail",
            "/steps/*/error/message",
            "/warnings/*",
            "/post_state",
        ],
    ),
    // A service removal's journal, as a project lifecycle's, with what it
    // found on the node: the items it removes and keeps (names, paths and
    // docker names from the compose files and the node) and what it read
    // back.
    (
        "homelab_service_remove",
        &[
            "/steps/*/action",
            "/steps/*/detail",
            "/steps/*/error/message",
            "/dependents/*/text",
            "/left_for_you/*/what",
            "/left_for_you/*/why",
            "/warnings/*",
            "/removed",
            "/kept",
            "/post_state",
        ],
    ),
    // What the node reports of each service: its names, image, state,
    // ports, networks, mounts and data directories.
    (
        "homelab_service_list",
        &[
            "/project",
            "/project_dir",
            "/project_dir_error",
            "/storage_error",
            "/render_error",
            "/services",
            "/next/*/args",
        ],
    ),
    // As a project lifecycle's journal; the destroy step's action names the
    // processes it accepts, by the names they gave themselves.
    (
        "homelab_project_teardown",
        &[
            "/steps/*/action",
            "/steps/*/detail",
            "/steps/*/error/message",
            "/dependents/*/text",
            "/left_for_you/*/what",
            "/left_for_you/*/why",
            "/left_for_you/*/error",
            "/warnings/*",
        ],
    ),
    (
        "homelab_project_rename",
        &[
            "/steps/*/detail",
            "/steps/*/error/message",
            "/dependents/*/text",
            "/left_for_you/*/what",
            "/left_for_you/*/why",
            "/warnings/*",
        ],
    ),
    // Findings quote compose files; errors carry helper messages.
    (
        "homelab_drift",
        &[
            "/nodes/*/checks/standards/*/findings/*/quote",
            "/nodes/*/checks/standards/*/findings/*/message",
            "/nodes/*/checks/standards/*/findings/*/fix",
            "/nodes/*/checks/standards/*/findings/*/excepted",
            "/nodes/*/checks/*/*/error/message",
            "/nodes/*/skipped/*/why",
        ],
    ),
    (
        "homelab_project_route",
        &[
            "/steps/*/action",
            "/steps/*/detail",
            "/steps/*/error/message",
            "/dependents/*/text",
            "/left_for_you/*/what",
            "/warnings/*",
        ],
    ),
    // Why a queued entry could not be pushed is the remote's own text.
    ("homelab_changelog_add", &["/queue_error"]),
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
    // A proposal holds what agents wrote (the rationale, evidence, source,
    // dedupe key and each step's arguments), what the nodes named (each
    // step's resolved target) and what the tools answered (its results), and
    // the owner's deny reason.
    ("homelab_propose", &[]),
    (
        "homelab_proposal_list",
        &[
            "/proposals/*/source",
            "/proposals/*/dedupe_key",
            "/proposals/*/rationale",
            "/proposals/*/evidence",
            "/proposals/*/deny_reason",
            "/proposals/*/result",
            "/proposals/*/steps/*/args",
            "/proposals/*/steps/*/resolved_target",
            "/proposals/*/steps/*/result",
            "/proposals/*/condition_cleared/reason",
            "/proposals/*/log/*/detail",
        ],
    ),
    (
        "homelab_proposal_get",
        &[
            "/proposal/source",
            "/proposal/dedupe_key",
            "/proposal/rationale",
            "/proposal/evidence",
            "/proposal/deny_reason",
            "/proposal/result",
            "/proposal/steps/*/args",
            "/proposal/steps/*/resolved_target",
            "/proposal/steps/*/result",
            "/proposal/condition_cleared/reason",
            "/proposal/log/*/detail",
        ],
    ),
    // Settling a proposal answers ids only. A search hit holds what agents
    // wrote and what the tools answered.
    ("homelab_proposal_sync", &[]),
    ("homelab_proposal_resolve", &[]),
    (
        "homelab_proposal_search",
        &[
            "/hits/*/source",
            "/hits/*/dedupe_key",
            "/hits/*/rationale",
            "/hits/*/deny_reason",
            "/hits/*/result",
        ],
    ),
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

/// Add `"untrusted": [paths]` to an object result and return true. An object
/// with a string `error` member is an error envelope and gets [`ENVELOPE`], for
/// every tool, and the tool's own paths that reach something in it (a failed
/// call can carry what it read); any other gets the tool's own paths. Nothing is added (false)
/// when `value` is not an object or the list is empty. The `untrusted` key is
/// reserved for this marker: no result type has a member of that name.
pub fn mark(tool: &str, value: &mut Value) -> bool {
    let Value::Object(map) = &*value else {
        return false;
    };
    let p = if map.get("error").is_some_and(Value::is_string) {
        let mut p = ENVELOPE.to_vec();
        let own = paths(tool).iter().filter(|o| !ENVELOPE.contains(o));
        p.extend(own.filter(|o| !resolve(o, value).is_empty()));
        p
    } else {
        paths(tool).to_vec()
    };
    if p.is_empty() {
        return false;
    }
    value
        .as_object_mut()
        .expect("an object, as above")
        .insert("untrusted".to_string(), json!(p));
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
        r.content = vec![rmcp::model::ContentBlock::text(value.to_string())];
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

    /// `why` and `error` of what is left quote containers, compose files and
    /// the helper; a step's action names containers.
    #[test]
    fn a_lifecycle_marks_why_an_item_was_left() {
        for tool in [
            "homelab_service_remove",
            "homelab_project_teardown",
            "homelab_project_rename",
        ] {
            assert!(paths(tool).contains(&"/left_for_you/*/why"), "{tool}");
        }
        assert!(paths("homelab_project_teardown").contains(&"/left_for_you/*/error"));
        assert!(paths("homelab_project_route").contains(&"/steps/*/action"));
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
    fn check_paths_match_the_result() {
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
        // The shape `homelab_check` builds: serialized checks, and error
        // entries carrying the cause's envelope.
        let cause = hlctrl_core::error::HlError::NotFound {
            data: serde_json::Map::from_iter([(s("reason"), json!("gone"))]),
            message: s("no such thing"),
        };
        let entry = json!({
            "node": "n1", "project": "web", "key": "n1/web",
            "service": "web", "container": "web-1", "step": "container_inspect",
            "error": hlctrl_core::error::envelope(&cause),
        });
        let v = json!({"checks": [check], "errors": [entry]});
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

    /// #356: `homelab_compose_remove` echoes the project and the services a node
    /// named in its labels, so both are marked wherever the answer carries them.
    /// A preflight names the same labels, and the containers, images and
    /// networks the node reports beside them.
    #[test]
    fn compose_remove_target_paths_match_the_result() {
        use hlctrl_core::discovery::{MatchedAs, TargetMatch};
        let mut shapes: Vec<Value> = [
            TargetMatch {
                project: s("myapp"),
                matched_as: MatchedAs::Container,
                narrowed_to: Some(vec![s("web")]),
            },
            TargetMatch {
                project: s("myapp"),
                matched_as: MatchedAs::Project,
                narrowed_to: None,
            },
        ]
        .map(|t| {
            json!({
                "stdout": "o",
                "containers": [{"reported": "myapp-web-1"}],
                "target": t,
            })
        })
        .to_vec();
        shapes.push(json!({
            "project": "myapp",
            "operation": "down",
            "target": TargetMatch {
                project: s("myapp"),
                matched_as: MatchedAs::Project,
                narrowed_to: None,
            },
            "containers": [{
                "name": "myapp-web-1",
                "service": "web",
                "state": "running",
                "would": "stop_and_remove",
            }],
            "images": ["img:latest"],
            "networks": ["myapp_default"],
            "stopped_users": hlctrl_core::lifecycle::network_users::NetworkNeeds {
                needs: vec![hlctrl_core::lifecycle::network_users::NetworkNeed {
                    network: s("myapp_default"),
                    containers: vec![s("other-idle-1")],
                }],
                not_checked: vec![s("other-old-1 could not be inspected (x)")],
            },
            "volumes": "kept",
        }));
        // A refusal: the envelope the real call would answer with, quoting
        // what the node named.
        let refuse = hlctrl_core::error::HlError::Denied {
            message: s("this is this server's own project"),
            data: serde_json::Map::from_iter([(s("rule"), json!("self_target"))]),
        };
        let refused = serde_json::to_value(hlctrl_core::discovery::RemovePreflight::refused(
            Some("box4"),
            "myapp",
            hlctrl_core::discovery::RemoveOp::Down,
            &refuse,
        ))
        .unwrap();
        shapes.push(refused.clone());
        assert_paths_resolve_in("homelab_compose_remove", &shapes);
        // The refusal's own text is the node's, and is marked.
        let marked = paths("homelab_compose_remove");
        for p in ["/would_refuse/message", "/would_refuse/data"] {
            assert!(!resolve(p, &refused).is_empty(), "{p} reaches nothing");
            assert!(marked.contains(&p), "{p} is not marked");
        }
    }

    /// #356: `homelab_file_remove`'s preflight names a directory's entries as
    /// the node's listing shows them, and its refusal quotes what the helper
    /// named. Both are the node's text.
    #[test]
    fn file_remove_preflight_paths_match_the_result() {
        use hlctrl_core::files::model::EntryKind;
        use hlctrl_core::files::remove::Preflight;
        let refuse = hlctrl_core::error::HlError::Denied {
            message: s("that path is a project's secret"),
            data: serde_json::Map::from_iter([(s("rule"), json!("secret_path"))]),
        };
        let mut pre = Preflight::refused(Some("box4"), "/srv/app/secrets", EntryKind::Dir, &refuse);
        pre.entries = Some(vec![s("id_rsa")]);
        pre.entry_count = Some(1);
        let body = serde_json::to_value(&pre).unwrap();
        assert_paths_resolve("homelab_file_remove", &body);
        // The listing and the refusal are the node's text, and are marked.
        let marked = paths("homelab_file_remove");
        for p in ["/entries/*", "/would_refuse/message", "/would_refuse/data"] {
            assert!(!resolve(p, &body).is_empty(), "{p} reaches nothing");
            assert!(marked.contains(&p), "{p} is not marked");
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

    /// Every path of `tool` reaches a node of `v`, a real serialized result.
    fn assert_paths_resolve(tool: &str, v: &Value) {
        assert_paths_resolve_in(tool, std::slice::from_ref(v));
    }

    /// Every path of `tool` reaches a node of at least one of `shapes`, the
    /// real serialized results of a tool with more than one shape.
    fn assert_paths_resolve_in(tool: &str, shapes: &[Value]) {
        for p in paths(tool) {
            assert!(
                shapes.iter().any(|v| !resolve(p, v).is_empty()),
                "{tool}: {p} reaches nothing in {shapes:?}"
            );
        }
    }

    fn k3s_workload() -> hlctrl_core::kube::KubeWorkload {
        hlctrl_core::kube::KubeWorkload {
            namespace: s("arm"),
            kind: s("Pod"),
            name: s("arm-1"),
            desired: None,
            ready: None,
            uid: s("u-1"),
            settled: Some(true),
            privileged: false,
            pods: vec![hlctrl_priv::proto::kube_ops::PodRow {
                uid: s("u-2"),
                privileged: false,
                namespace: s("arm"),
                name: s("arm-1"),
                workload: None,
                phase: s("Running"),
                status: s("Running"),
                ready: true,
                created_at: s(""),
                host_paths: vec![],
                containers: vec![],
            }],
        }
    }

    /// The names a node reports in `homelab_which`, `homelab_status`,
    /// `homelab_docker_usage`, `homelab_dataset_list` and
    /// `homelab_dataset_destroy_preflight` are marked.
    #[test]
    fn node_reported_names_are_marked() {
        use hlctrl_core::fs::destroy::{Blocker, SnapshotHold};
        use hlctrl_core::fs::holders::{
            ContainerRef, HolderClass, HolderScan, MountHolder, OverlayMount,
        };
        use hlctrl_core::fs::model::Backend;
        use hlctrl_core::fs::report::{
            BtrfsFilesystemReport, BtrfsMountReport, BtrfsSubvolumeReport, NodeVolumes,
            NodeVolumesResult, Sharenfs, ZfsDatasetReport, ZfsPoolReport,
        };
        use hlctrl_core::types::{ContainerInfo, NodeStatus, ServiceMatch, StatusResult};
        use hlctrl_priv::proto::btrfs_ops::BtrfsBlocker;
        use hlctrl_priv::proto::docker_ops::{DfResult, DfRow, ImageRow};

        let which = hlctrl_core::types::WhichResult {
            query: s("web"),
            matches: vec![ServiceMatch {
                project: s("web"),
                service: s("app"),
                node: s("n1"),
                container: s("web-app-1"),
                state: s("running"),
                status: s("Up"),
                image: s("img:1"),
                compose_path: s("/srv/web/compose.yaml"),
                ports: vec![],
                root: None,
            }],
            skipped: vec![hlctrl_core::types::SkippedNode {
                node: s("n2"),
                error: s("timeout"),
            }],
            notes: vec![s("n3: whether it defines project web could not be read")],
            kubernetes: vec![hlctrl_core::kube::KubeMatch {
                node: s("n1"),
                workload: k3s_workload(),
            }],
        };
        // The detailed shapes: a project's detail and a path's.
        let detailed = json!({
            "query": "web", "matches": [], "detail": true,
            "projects": [{"kind": "project", "node": "n1", "project": "web",
                "project_dir": "/srv/web", "compose_files": ["/srv/web/compose.yaml"],
                "env_file": "/srv/web/.env", "dataset": {"name": "tank/web"},
                "storage_error": "s", "render_error": "x", "project_dir_error": "d",
                "services": [{"name": "app"}],
                "networks": [{"name": "web_default"}], "volumes": [{"name": "web_data"}],
                "next": [{"tool": "homelab_logs", "args": {"service": "web"}, "why": "w"}]}],
            "detail_errors": [{"project": "other"}],
            "paths": [{"kind": "directory", "path": "/srv/web/data", "project": "web",
                "project_dir": "/srv/web", "relative_path": "data",
                "bindings": [{"service": "app"}], "dataset": {"name": "tank/web"},
                "kubernetes": [{"workload": "app"}],
                "notes": ["n"],
                "next": [{"tool": "homelab_file_read", "args": {"path": "data/"}, "why": "w"}]}],
        });
        assert_paths_resolve_in(
            "homelab_which",
            &[serde_json::to_value(which).unwrap(), detailed],
        );
        // `homelab_describe`'s shapes, one per kind.
        let next = json!([{"tool": "homelab_logs", "args": {"service": "app"}, "why": "w"}]);
        assert_paths_resolve_in(
            hlctrl_core::explore::DESCRIBE_TOOL,
            &[
                json!({"kind": "project", "project": "web", "project_dir": "/srv/web",
                    "compose_files": ["/srv/web/compose.yaml"], "env_file": "/srv/web/.env",
                    "env_keys": ["A"], "env_keys_error": "e", "dataset": {"name": "tank/web"},
                    "storage_error": "s", "render_error": "r", "project_dir_error": "d",
                    "services": [{"name": "app"}],
                    "networks": [{"name": "n"}], "volumes": [{"name": "v"}],
                    "baseline": {"exists": true, "project_items": 1,
                                 "services": {"app": {"items": 1, "elevated": 0}}},
                    "baseline_error": "b", "next": next}),
                json!({"kind": "service", "service": "app", "summary": {"name": "app"},
                    "definition": {"image": "x"}, "definition_withheld": "w",
                    "env_files": [{"path": "/p"}], "secrets": [{"name": "db"}],
                    "mounts": [{"source": "/d"}], "depends_on": ["db"],
                    "references": {"service": "app",
                                   "networks": [{"name": "n", "shared_with": ["other"]}],
                                   "volumes": [{"name": "v"}],
                                   "binds": [{"source": "/d", "shared_with": ["other"]}],
                                   "secrets": [{"name": "db", "detail": "/p/db"}],
                                   "configs": [], "env_files": [{"name": "/p"}],
                                   "env_vars": [{"name": "A"}], "dependents": ["other"]},
                    "data": [{"source": "/d", "relative_path": "data", "target": "/t",
                              "read_only": false, "storage": "dataset"}],
                    "temporary": false,
                    "baseline": {"exists": true,
                                 "entry": {"built": false,
                                           "items": [{"item": "privileged", "elevated": true}]}}}),
                json!({"kind": "network", "name": "net", "labels": {"a": "b"},
                    "containers": [{"container": "c"}], "declared": {"name": "net"},
                    "driver": "bridge", "subnets": ["10.0.0.0/24"]}),
                json!({"kind": "volume", "name": "v", "compose_volume": "data"}),
                json!({"kind": "dataset", "name": "tank/web", "mountpoint": "/srv/web",
                    "properties": {"used": {"value": "1"}}, "projects": [{"project": "web"}]}),
            ],
        );
        // `homelab_service_list`'s shape, `storage_error` included.
        assert!(paths("homelab_service_list").contains(&"/storage_error"));
        assert_paths_resolve(
            "homelab_service_list",
            &json!({"node": "n1", "project": "web", "project_dir": "/srv/web",
                "storage": null, "storage_error": "s", "render_error": "r", "project_dir_error": "d",
                "services": [{"name": "app", "data": [{"source": "/srv/web/data"}]}],
                "next": [{"tool": "homelab_describe", "args": {"name": "app"}, "why": "w"}]}),
        );
        let status = StatusResult {
            nodes: vec![
                NodeStatus {
                    node: s("n1"),
                    reachable: true,
                    containers: Some(vec![ContainerInfo {
                        name: s("web-app-1"),
                        image: s("img:1"),
                        state: s("running"),
                        status: s("Up"),
                        ports: vec![],
                    }]),
                    error: None,
                    kubernetes: Some(vec![k3s_workload()]),
                    kubernetes_error: Some(s("truncated")),
                },
                NodeStatus {
                    node: s("n2"),
                    reachable: false,
                    containers: None,
                    error: Some(s("refused")),
                    kubernetes: None,
                    kubernetes_error: None,
                },
            ],
        };
        assert_paths_resolve("homelab_status", &serde_json::to_value(status).unwrap());

        // `homelab_docker_usage`: the images view, and the df view, which
        // carries counts and sizes only.
        let row = ImageRow {
            id: s("sha256:1"),
            repository: s("img"),
            tag: s("1"),
            digest: s("sha256:2"),
            created_at: s("now"),
            size: s("1MB"),
        };
        let df_row = || DfRow {
            total: s("1"),
            active: s("1"),
            size: s("1MB"),
            reclaimable: s("0B"),
        };
        let df = serde_json::to_value(DfResult {
            images: df_row(),
            containers: df_row(),
            volumes: df_row(),
            build_cache: df_row(),
        })
        .unwrap();
        assert_paths_resolve_in(
            "homelab_docker_usage",
            &[json!({"node": "n1", "images": [row]}), df],
        );

        {
            use hlctrl_priv::proto::system_ops::{
                GpuStats, GpuVendor, ProcessRow, ProcessStats, SystemStatsResult, Unavailable,
            };
            let row = ProcessRow {
                name: s("llama-server"),
                container: Some(s("llm-1")),
                ..Default::default()
            };
            let mut gpu = GpuStats::new(s("0000:03:00.0"), GpuVendor::Amd);
            gpu.name = Some(s("card"));
            let stats = SystemStatsResult {
                gpus: vec![gpu],
                processes: Some(ProcessStats {
                    by_memory: vec![row.clone()],
                    by_gpu_memory: vec![row],
                }),
                unavailable: vec![Unavailable {
                    what: s("nvidia"),
                    reason: s("exit 9"),
                }],
                ..Default::default()
            };
            let stats = hlctrl_core::kube::NodeStats {
                system: stats,
                kubernetes: Some(vec![]),
                kubernetes_error: Some(s("no metrics")),
            };
            assert_paths_resolve("homelab_node_stats", &serde_json::to_value(stats).unwrap());
        }

        let zfs = NodeVolumes {
            node: s("n1"),
            backend: Backend::Zfs,
            result: NodeVolumesResult::Zfs {
                pools: vec![ZfsPoolReport {
                    name: s("tank"),
                    size: 1,
                    alloc: 1,
                    free: 1,
                    capacity: None,
                    health: s("ONLINE"),
                    datasets: vec![ZfsDatasetReport {
                        name: s("tank/web"),
                        child_count: 0,
                        used: 1,
                        avail: None,
                        mountpoint: s("/tank/web"),
                        sharenfs: Sharenfs::Absent,
                    }],
                    masked_by_policy: 0,
                    truncated: false,
                }],
                hidden_pools: 0,
            },
        };
        let btrfs = NodeVolumes {
            node: s("n2"),
            backend: Backend::Btrfs,
            result: NodeVolumesResult::Btrfs {
                filesystems: vec![BtrfsFilesystemReport {
                    label: Some(s("data")),
                    uuid: s("u"),
                    total_devices: None,
                    fs_bytes_used: None,
                    device_size_total: None,
                }],
                mount: Some(BtrfsMountReport {
                    mount: s("/srv"),
                    device_size: None,
                    used: None,
                    free_estimated: None,
                    subvolumes: vec![BtrfsSubvolumeReport {
                        id: 256,
                        path: s("web"),
                        used: None,
                        avail: None,
                    }],
                    hidden_subvolumes: 0,
                }),
            },
        };
        assert_paths_resolve_in(
            "homelab_dataset_list",
            &[
                serde_json::to_value(zfs).unwrap(),
                serde_json::to_value(btrfs).unwrap(),
            ],
        );

        // The parts of a ZFS preflight report that carry node-reported
        // names (the rest are dataset fields this server parsed), and a
        // btrfs one's blockers.
        let container = ContainerRef {
            name: s("web-app-1"),
            id: s("abc"),
        };
        let scan = HolderScan {
            holders: vec![MountHolder {
                class: HolderClass::Container,
                pid: 1,
                comm: s("sh"),
                mnt_ns: 1,
                container: Some(container.clone()),
                namespace_mount: true,
                independent_mount: true,
                open_reference: false,
                mounts: vec![],
                host_peers: None,
            }],
            overlays: vec![OverlayMount {
                mount_point: s("/x"),
                mnt_ns: 1,
                host_namespace: true,
                dirs: vec![],
                containers: vec![container.clone()],
            }],
            containers_known: true,
            truncated: false,
            uninspected: vec![hlctrl_core::fs::holders::UninspectedProcess {
                pid: 2,
                comm: Some(s("fuse-overlayfs")),
                what: vec![s("cwd")],
                errno: 13,
            }],
        };
        let zfs_blockers = vec![
            Blocker::ContainerHolder {
                container: s("web-app-1"),
                container_id: s("abc"),
                pid: 1,
                comm: s("sh"),
                mnt_ns: 1,
                namespace_mount: true,
                independent_mount: true,
                open_reference: false,
                mounts: vec![],
                host_peers: None,
            },
            Blocker::Hold {
                snapshot: s("tank/web@s"),
                tag: s("keep"),
            },
            Blocker::OverlayMount {
                mount_point: s("/x"),
                mnt_ns: 1,
                host_namespace: true,
                dirs: vec![],
                containers: vec![container],
            },
        ];
        let holds = vec![SnapshotHold {
            snapshot: s("tank/web@s"),
            tag: s("keep"),
            timestamp: s("now"),
        }];
        let btrfs_blockers = vec![
            BtrfsBlocker::NamespaceMount {
                pid: 1,
                comm: s("sh"),
                mnt_ns: 1,
                container: Some(s("web-app-1")),
            },
            BtrfsBlocker::ProjectDirectory { project: s("web") },
        ];
        assert_paths_resolve_in(
            "homelab_dataset_destroy_preflight",
            &[
                json!({"holders": scan, "holds": holds, "blockers": zfs_blockers}),
                json!({"backend": "btrfs", "blockers": btrfs_blockers}),
            ],
        );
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
            redactions: 1,
            notes: vec![],
            scrub_incomplete: false,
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
            redactions: 1,
            scrub_incomplete: false,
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
            queued: vec![hlctrl_core::types::QueuedEntry {
                id: s("0001-ab12cd"),
                date: s("2026-01-01"),
                summary: s("waiting"),
                queued_at: s("2026-01-01T00:00:00Z"),
                attempts: 1,
                last_error: Some(s("503")),
            }],
        };
        let v = serde_json::to_value(r).unwrap();
        assert!(!resolve("/entries/*/summary", &v).is_empty());
        assert!(!resolve("/queued/*/summary", &v).is_empty());
        assert!(!resolve("/queued/*/last_error", &v).is_empty());
    }

    #[test]
    fn changelog_add_queue_error_path_matches_the_result() {
        let r = hlctrl_core::types::ChangelogAddResult {
            file: s("changes/f.md"),
            landed: false,
            via: s("queued"),
            pr_number: None,
            url: None,
            rules_applied: vec![],
            queued: true,
            queue_id: Some(s("0001-ab12cd")),
            queue_error: Some(s("503")),
        };
        let v = serde_json::to_value(r).unwrap();
        assert!(!resolve("/queue_error", &v).is_empty());
    }

    #[test]
    fn changelog_search_paths_match_the_result() {
        use hlctrl_core::types::{ChangelogSearchHit, ChangelogSearchResult};
        let r = ChangelogSearchResult {
            count: 1,
            hits: vec![ChangelogSearchHit {
                file: s("changes/f.md"),
                date: s("2026-01-01"),
                summary: s("did a thing"),
                nodes: vec![s("box4")],
                tags: vec![s("net")],
                snippet: s("the text"),
                score: Some(0.5),
            }],
            degraded: None,
        };
        let v = serde_json::to_value(r).unwrap();
        for p in paths("homelab_changelog_search") {
            assert!(!resolve(p, &v).is_empty(), "{p} reaches nothing");
        }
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
                error: s("cannot start: no such file"),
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
                gw_priority: None,
            }],
            labels: [(s("com.docker.compose.project"), s("p"))].into(),
            restart_policy: s("no"),
            redactions: 0,
            scrub_incomplete: false,
            truncated: false,
        };
        let r = InspectResult {
            service: s("web"),
            node: s("n1"),
            detail,
            env_masked: 0,
        };
        // A k3s pod's shape, whose text is in other fields.
        let pod = hlctrl_core::kube::KubeInspectResult {
            service: s("arm/arm-1/arm"),
            node: s("n1"),
            engine: hlctrl_core::kube::Engine::Kubernetes,
            detail: hlctrl_priv::proto::kube_ops::PodDetail {
                pod: k3s_workload().pods.remove(0),
                service_account: s("default"),
                restart_policy: s("Always"),
                host_network: false,
                pod_ip: s("10.0.0.1"),
                conditions: vec![],
                containers: vec![],
                volumes: vec![],
                events: vec![],
                events_error: Some(s("refused")),
                redactions: 0,
                scrub_incomplete: false,
            },
            env_masked: 0,
        };
        assert_paths_resolve_in(
            "homelab_inspect",
            &[
                serde_json::to_value(r).unwrap(),
                serde_json::to_value(pod).unwrap(),
            ],
        );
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
            at: jiff::Timestamp::now(),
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
            rule_notices: vec![],
            snapshot: None,
            change_warnings: vec![],
            replacements: Some(1),
            standards: None,
            created_dirs: vec![],
        };
        // After an approval whose `compose.baseline_add` failed, the
        // handler adds `baseline: {error: <envelope>}`; after one that
        // succeeded, `baseline: {added, created, changes}`.
        let with_baseline = |mut v: Value| {
            v["baseline"] = json!({"error": {"error": "helper", "message": "m"}});
            v
        };
        let with_changes = |mut v: Value| {
            v["baseline"] = json!({"added": 1, "created": false, "changes": [{
                "project": "app", "service": "web", "added": [], "removed": []}]});
            v
        };
        // An admin's write with an excepted standards finding.
        let with_standards = |mut v: Value| {
            v["standards"] = json!({"checked": true, "summary": "s", "findings": [{
                "rule": "standards:image_digest", "severity": "error", "quote": "image: x@y",
                "message": "m", "fix": "f", "excepted": "r", "network": "n", "yaml": "y"}]});
            v
        };
        let edit = c.to_edit_value(json!(null));
        assert_paths_resolve_in(
            "homelab_file_edit",
            &[
                edit.clone(),
                with_baseline(edit.clone()),
                with_changes(edit.clone()),
                with_standards(edit),
            ],
        );
        let write = c.to_value(json!(null));
        assert_paths_resolve_in(
            "homelab_file_write",
            &[
                write.clone(),
                with_baseline(write.clone()),
                with_changes(write.clone()),
                with_standards(write),
            ],
        );
    }
}
