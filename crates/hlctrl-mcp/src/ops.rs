//! The operation table: every MCP tool, the operation keys it performs, the
//! kind of target a call resolves to, and whether a grant may carry it.
//!
//! Op keys are the `category.action` namespace of `policy.rs` (whose
//! `require_reason` table is keyed on the same strings) and of grant specs
//! (`grants::OpKey`). A tool whose call performs one of several operations
//! (`homelab_compose`, by its `operation` argument) lists each of them.
//!
//! The target kind names what a call's arguments resolve to before anything
//! runs, and so which kind of grant rule can cover it:
//!
//! | kind        | a call resolves to                                         |
//! |-------------|------------------------------------------------------------|
//! | `project`   | a compose project on a node                                |
//! | `container` | a container on a node                                      |
//! | `path`      | a file or directory on a node, within a compose project    |
//! | `dataset`   | a ZFS dataset on a node, as the node's helper listed it    |
//! | `mountpoint`| a path a dataset create would mount the new dataset at     |
//! | `node`      | an inventory node                                          |
//! | `global`    | nothing node-side (changelog, infra issues, own report)    |
//!
//! A list tool (`homelab_which`, `homelab_status`, `homelab_nodes`,
//! `homelab_dataset_list`) has the kind of the items it lists.
//!
//! A call may resolve to a second kind besides its tool's own
//! ([`ToolOps::also`]): `homelab_dataset_create` resolves to the dataset it
//! would create and, when the call names a mountpoint, to that mountpoint
//! (both are authorized). `homelab_compose` resolves to a compose project,
//! or, when the call names `services` and no project rule covers the
//! project, to the containers of those services (and for `up`/`start` of
//! their dependencies), each authorized on its own: so a container rule may
//! list its ops, and covers only calls naming its container's service.
//! A rule may list a tool's op only if its target can cover one of the
//! tool's kinds ([`crate::grants::GrantSpec::new`] refuses anything else).
//! A tool whose [`ToolOps::node_rule`] is false is further refused on a
//! `node` rule: `homelab_docker_exec`, whose op runs an arbitrary command,
//! is granted only on a container or a project, never on every container
//! of a node.
//!
//! An ungrantable op is reserved to operator principals: secret writes, and
//! (as `grants.rs` also refuses whole categories) the administration of
//! grants and the audit log. An administration tool is further reserved to an
//! operator holding the `hlctrl:admin` scope. The other way round, a
//! grant-only tool (`homelab_report_status`, about the calling grant itself)
//! is served to grant principals only. One tool is served to every grant,
//! whether or not a rule lists its op ([`ToolOps::every_grant`]):
//! `homelab_usage`, which reads compiled-in text and reaches nothing a rule
//! could scope. [`TOOL_OPS`] is the one place a tool
//! is assigned its ops; the tests hold it to the registered tool list and to
//! the op-key rules of `grants.rs`.

/// What a tool call resolves to. See the module doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Project,
    Container,
    Path,
    Dataset,
    Mountpoint,
    Node,
    Global,
}

/// One tool's entry in [`TOOL_OPS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolOps {
    /// The registered MCP tool name.
    pub tool: &'static str,
    /// Every op key a call of this tool can perform.
    pub ops: &'static [&'static str],
    /// What a call resolves to.
    pub target: TargetKind,
    /// A further kind a call may also resolve to, each authorized on its own
    /// (a dataset create's mountpoint; the containers of the services a
    /// compose lifecycle call names).
    pub also: Option<TargetKind>,
    /// Whether a grant may carry these ops. `false` reserves the tool to
    /// operator principals.
    pub grantable: bool,
    /// An administration tool (grants, the audit log): served only to an
    /// operator holding [`crate::principal::ADMIN_SCOPE`], and only when the
    /// state directory is configured. Never grantable.
    pub admin: bool,
    /// An infrastructure-issue tool: served only when the Gitea instance,
    /// token and repository are configured (`infra_issue.rs`).
    pub infra_issue: bool,
    /// Served to grant principals only: the tool acts on the caller's own
    /// grant, so an operator has nothing to call it on. Always grantable.
    pub grant_only: bool,
    /// Served only when the state directory is configured: the tool reads or
    /// writes the state database.
    pub needs_store: bool,
    /// Whether a `node` rule may list these ops. `false` restricts a grant
    /// to the narrower targets the tool's kinds name.
    pub node_rule: bool,
    /// Served to every grant, whether or not a rule lists its op: a global
    /// read of compiled-in text that names nothing of the homelab
    /// (`homelab_usage`). [`grant_sees`] and `authz::permits` both honour it.
    pub every_grant: bool,
}

const fn entry(
    tool: &'static str,
    ops: &'static [&'static str],
    target: TargetKind,
    grantable: bool,
) -> ToolOps {
    ToolOps {
        tool,
        ops,
        target,
        also: None,
        grantable,
        admin: false,
        infra_issue: false,
        grant_only: false,
        needs_store: false,
        node_rule: true,
        every_grant: false,
    }
}

const fn admin(tool: &'static str, ops: &'static [&'static str]) -> ToolOps {
    ToolOps {
        tool,
        ops,
        target: TargetKind::Global,
        also: None,
        grantable: false,
        admin: true,
        infra_issue: false,
        grant_only: false,
        needs_store: true,
        node_rule: true,
        every_grant: false,
    }
}

const fn infra(tool: &'static str, ops: &'static [&'static str]) -> ToolOps {
    ToolOps {
        tool,
        ops,
        target: TargetKind::Global,
        also: None,
        grantable: true,
        admin: false,
        infra_issue: true,
        grant_only: false,
        needs_store: false,
        node_rule: true,
        every_grant: false,
    }
}

/// A tool about the calling grant itself, stored in the state database.
const fn own_grant(tool: &'static str, ops: &'static [&'static str]) -> ToolOps {
    ToolOps {
        tool,
        ops,
        target: TargetKind::Global,
        also: None,
        grantable: true,
        admin: false,
        infra_issue: false,
        grant_only: true,
        needs_store: true,
        node_rule: true,
        every_grant: false,
    }
}

/// A global read every grant may call without a rule listing its op.
const fn every_grant(tool: &'static str, ops: &'static [&'static str]) -> ToolOps {
    ToolOps {
        every_grant: true,
        ..entry(tool, ops, TargetKind::Global, true)
    }
}

/// `e`, whose ops a `node` rule may not list.
const fn no_node_rule(e: ToolOps) -> ToolOps {
    ToolOps {
        node_rule: false,
        ..e
    }
}

/// `e`, whose calls may also resolve to `kind`.
const fn also(e: ToolOps, kind: TargetKind) -> ToolOps {
    ToolOps {
        also: Some(kind),
        ..e
    }
}

impl ToolOps {
    /// Every kind a call of this tool may resolve to: its own, then
    /// [`Self::also`].
    pub fn kinds(&self) -> impl Iterator<Item = TargetKind> {
        std::iter::once(self.target).chain(self.also)
    }
}

use TargetKind::{Container, Dataset, Global, Mountpoint, Node, Path, Project};

/// Every registered tool, exactly once.
pub const TOOL_OPS: &[ToolOps] = &[
    // Discovery and inventory reads.
    entry("homelab_which", &["service.which"], Container, true),
    entry("homelab_status", &["service.status"], Container, true),
    entry("homelab_nodes", &["node.list"], Node, true),
    entry("homelab_check", &["compose.check"], Project, true),
    entry("homelab_logs", &["logs.read"], Container, true),
    entry("homelab_inspect", &["container.inspect"], Container, true),
    // Compose. A lifecycle call naming `services` acts on their containers
    // (and, for `up`/`start`/`rebuild`, their dependencies' containers);
    // `down`, `rm` and `rmi` act on the whole project only.
    also(
        entry(
            "homelab_compose",
            &[
                "compose.up",
                "compose.start",
                "compose.stop",
                "compose.restart",
                "compose.pull",
                "compose.rebuild",
            ],
            Project,
            true,
        ),
        Container,
    ),
    entry("homelab_compose_down", &["compose.down"], Project, true),
    entry(
        "homelab_compose_remove",
        &["compose.rm", "compose.rmi"],
        Project,
        true,
    ),
    // Files.
    entry("homelab_file_list", &["file.list"], Path, true),
    entry("homelab_file_read", &["file.read"], Path, true),
    entry("homelab_file_edit", &["file.edit"], Path, true),
    entry("homelab_file_write", &["file.write"], Path, true),
    entry("homelab_file_attrs", &["file.attrs"], Path, true),
    entry("homelab_file_remove", &["file.remove"], Path, true),
    entry("homelab_dir_create", &["dir.create"], Path, true),
    entry("homelab_dir_remove", &["dir.remove"], Path, true),
    entry("homelab_file_rename", &["file.rename"], Path, true),
    // Secrets: listing names is grantable, writing a value is not.
    entry("homelab_secret_list", &["secret.list"], Project, true),
    entry("homelab_secret_set", &["secret.set"], Project, false),
    // Datasets and snapshots.
    entry("homelab_dataset_list", &["dataset.list"], Dataset, true),
    entry(
        "homelab_dataset_destroy_preflight",
        &["dataset.destroy_preflight"],
        Dataset,
        true,
    ),
    entry(
        "homelab_dataset_destroy",
        &["dataset.destroy"],
        Dataset,
        true,
    ),
    also(
        entry("homelab_dataset_create", &["dataset.create"], Dataset, true),
        Mountpoint,
    ),
    entry("homelab_dataset_set", &["dataset.set"], Dataset, true),
    entry(
        "homelab_dataset_inherit",
        &["dataset.inherit"],
        Dataset,
        true,
    ),
    entry("homelab_dataset_share", &["dataset.share"], Dataset, true),
    entry(
        "homelab_dataset_rollback",
        &["dataset.rollback"],
        Dataset,
        true,
    ),
    entry("homelab_snapshot_list", &["snapshot.list"], Dataset, true),
    entry(
        "homelab_snapshot_create",
        &["snapshot.create"],
        Dataset,
        true,
    ),
    entry(
        "homelab_snapshot_destroy",
        &["snapshot.destroy"],
        Dataset,
        true,
    ),
    // Docker and locks.
    entry("homelab_docker_image_ls", &["docker.image_ls"], Node, true),
    entry("homelab_docker_df", &["docker.df"], Node, true),
    entry(
        "homelab_docker_image_prune",
        &["docker.image_prune"],
        Node,
        true,
    ),
    // A command in one container: a container rule covers its container, a
    // project rule every container of its project. Never a node rule.
    no_node_rule(also(
        entry("homelab_docker_exec", &["docker.exec"], Container, true),
        Project,
    )),
    entry("homelab_lock_status", &["lock.status"], Node, true),
    // Changelog.
    entry("homelab_changelog_list", &["changelog.list"], Global, true),
    entry("homelab_changelog_show", &["changelog.show"], Global, true),
    entry("homelab_changelog_add", &["changelog.add"], Global, true),
    // The service-usage rules: every grant, listed or not.
    every_grant("homelab_usage", &["usage.read"]),
    // Infrastructure issues in the configured Gitea repository.
    infra("homelab_infra_issue_file", &["issue.infra_file"]),
    infra("homelab_infra_issue_search", &["issue.infra_search"]),
    // The calling grant's own status report: grant principals only.
    own_grant("homelab_report_status", &[crate::grant_report::REPORT_OP]),
    // Administration: operator principals with the admin scope only.
    admin("homelab_grant_create", &["grant.create"]),
    admin("homelab_grant_list", &["grant.list"]),
    admin("homelab_grant_show", &["grant.show"]),
    admin("homelab_grant_revoke", &["grant.revoke"]),
    admin("homelab_grant_extend", &["grant.extend"]),
    admin("homelab_grant_update", &["grant.update"]),
    admin("homelab_audit_list", &["audit.list"]),
];

/// The table entry for `tool`, if it has one.
pub fn for_tool(tool: &str) -> Option<&'static ToolOps> {
    TOOL_OPS.iter().find(|e| e.tool == tool)
}

/// The table entry of the tool performing `op`, if any tool does.
pub fn for_op(op: &str) -> Option<&'static ToolOps> {
    TOOL_OPS.iter().find(|e| e.ops.contains(&op))
}

/// Whether a call performing `op` on a compose project may instead be
/// authorized on the containers it acts on: the ops of `homelab_compose`,
/// whose calls can name `services`. Never `compose.down`, `compose.rm` or
/// `compose.rmi`.
pub fn container_scopable(op: &str) -> bool {
    for_op(op)
        .is_some_and(|e| e.target == TargetKind::Project && e.also == Some(TargetKind::Container))
}

/// Whether a grant with `spec` sees `tool` in its tool list and may call it:
/// the tool has an entry, is grantable, and some allow rule lists one of its
/// ops, or it is a [`ToolOps::every_grant`] tool, which every grant sees.
/// Which target a call may act on is decided per call, once the target is
/// resolved ([`crate::grants::GrantSpec::allows`], or [`every_grant_op`]).
pub fn grant_sees(tool: &str, spec: &crate::grants::GrantSpec) -> bool {
    for_tool(tool)
        .is_some_and(|e| e.grantable && (e.every_grant || e.ops.iter().any(|op| spec.has_op(op))))
}

/// Whether `op` is an op of a [`ToolOps::every_grant`] tool, which every
/// grant may perform on the global scope without a rule listing it.
pub fn every_grant_op(op: &str) -> bool {
    for_op(op).is_some_and(|e| e.every_grant)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::grants::{InvalidGrant, OpKey};

    /// Every registered tool has exactly one entry, and every entry names a
    /// registered tool. A new tool fails this until it is assigned its ops.
    #[test]
    fn table_covers_exactly_the_registered_tools() {
        let registered: BTreeSet<String> = crate::HomelabServer::tool_router()
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();

        let mut seen = BTreeMap::new();
        for e in TOOL_OPS {
            assert!(
                seen.insert(e.tool, ()).is_none(),
                "{} has more than one entry",
                e.tool
            );
        }
        let tabled: BTreeSet<String> = seen.keys().map(|t| t.to_string()).collect();

        let missing: Vec<_> = registered.difference(&tabled).collect();
        let stale: Vec<_> = tabled.difference(&registered).collect();
        assert!(
            missing.is_empty(),
            "tools with no TOOL_OPS entry: {missing:?}"
        );
        assert!(stale.is_empty(), "TOOL_OPS entries for no tool: {stale:?}");
    }

    /// Each op key is well-formed and belongs to one tool, every tool has at
    /// least one, and the grantable flag agrees with what `grants.rs` lets a
    /// spec carry.
    #[test]
    fn op_keys_are_unique_and_agree_with_grant_rules() {
        let mut owner: BTreeMap<&str, &str> = BTreeMap::new();
        for e in TOOL_OPS {
            assert!(!e.ops.is_empty(), "{} lists no op", e.tool);
            for op in e.ops {
                if let Some(other) = owner.insert(op, e.tool) {
                    panic!("op {op} is claimed by both {other} and {}", e.tool);
                }
                match (OpKey::parse(op), e.grantable) {
                    (Ok(_), true) | (Err(InvalidGrant::Ungrantable { .. }), false) => {}
                    (got, grantable) => {
                        panic!(
                            "{}: op {op} grantable={grantable} but parse gave {got:?}",
                            e.tool
                        )
                    }
                }
            }
        }
    }

    /// The `require_reason` policy's built-in keys are all ops of some tool,
    /// so the two tables share one namespace.
    #[test]
    fn policy_builtin_keys_are_table_ops() {
        let ops: BTreeSet<&str> = TOOL_OPS
            .iter()
            .flat_map(|e| e.ops.iter().copied())
            .collect();
        for key in crate::policy::builtin_op_keys() {
            assert!(ops.contains(key), "policy key {key} is no tool's op");
        }
    }

    #[test]
    fn a_grant_sees_the_tools_of_its_ops_only() {
        let spec: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["compose.restart", "logs.read"],
                       "target": {"kind": "project", "node": "charlie", "project": "jellyfin"}}]
        }))
        .unwrap();
        let seen: Vec<&str> = TOOL_OPS
            .iter()
            .map(|e| e.tool)
            .filter(|t| grant_sees(t, &spec))
            .collect();
        assert_eq!(seen, ["homelab_logs", "homelab_compose", "homelab_usage"]);
        // `container.inspect` is its own op: `logs.read` does not carry it.
        assert!(!grant_sees("homelab_inspect", &spec));
        let inspect: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["container.inspect"],
                       "target": {"kind": "container", "node": "charlie", "container": "jellyfin"}}]
        }))
        .unwrap();
        let seen: Vec<&str> = TOOL_OPS
            .iter()
            .map(|e| e.tool)
            .filter(|t| grant_sees(t, &inspect))
            .collect();
        assert_eq!(seen, ["homelab_inspect", "homelab_usage"]);
        assert!(!grant_sees("homelab_secret_set", &spec));
        assert!(!grant_sees("homelab_nope", &spec));
    }

    #[test]
    fn lookup_by_tool_name() {
        let e = for_tool("homelab_compose").expect("entry");
        assert_eq!(e.target, TargetKind::Project);
        assert!(e.ops.contains(&"compose.restart"));
        assert!(e.ops.contains(&"compose.pull") && e.ops.contains(&"compose.rebuild"));
        assert!(!e.ops.contains(&"compose.rm") && !e.ops.contains(&"compose.rmi"));
        assert_eq!(e.also, Some(TargetKind::Container));
        let r = for_tool("homelab_compose_remove").expect("entry");
        assert_eq!(r.target, TargetKind::Project);
        assert_eq!(r.also, None);
        assert_eq!(r.ops, ["compose.rm", "compose.rmi"]);
        assert!(r.grantable);
        assert!(!for_tool("homelab_secret_set").unwrap().grantable);
        assert!(!for_tool("homelab_secret_set").unwrap().admin);
        assert!(for_tool("homelab_nope").is_none());
    }

    /// The compose lifecycle ops may be granted on a container rule; `down`,
    /// `rm` and `rmi` only on a project (or node) rule.
    #[test]
    fn compose_lifecycle_ops_are_container_scopable_and_down_rm_rmi_are_not() {
        for op in [
            "compose.up",
            "compose.start",
            "compose.stop",
            "compose.restart",
            "compose.pull",
            "compose.rebuild",
        ] {
            assert!(container_scopable(op), "{op}");
            assert_eq!(for_op(op).unwrap().tool, "homelab_compose", "{op}");
        }
        for op in [
            "compose.down",
            "compose.rm",
            "compose.rmi",
            "logs.read",
            "container.inspect",
            "secret.list",
            "file.read",
            "docker.exec",
        ] {
            assert!(!container_scopable(op), "{op}");
        }
        let on_container = |ops: serde_json::Value| {
            serde_json::from_value::<crate::grants::GrantSpec>(serde_json::json!({
                "allow": [{"ops": ops,
                           "target": {"kind": "container", "node": "alpha",
                                      "container": "authelia"}}]
            }))
        };
        let spec = on_container(serde_json::json!([
            "compose.restart",
            "compose.up",
            "compose.pull",
            "compose.rebuild"
        ]))
        .expect("compose lifecycle ops on a container rule");
        assert!(grant_sees("homelab_compose", &spec));
        assert!(!grant_sees("homelab_compose_down", &spec));
        assert!(!grant_sees("homelab_compose_remove", &spec));
        for op in ["compose.down", "compose.rm", "compose.rmi"] {
            let err = on_container(serde_json::json!([op])).unwrap_err();
            assert!(err.to_string().contains(op), "{err}");
        }
        let project: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["compose.rm", "compose.rmi"],
                       "target": {"kind": "project", "node": "alpha", "project": "authelia"}}]
        }))
        .expect("rm and rmi on a project rule");
        assert!(grant_sees("homelab_compose_remove", &project));
        assert!(!grant_sees("homelab_compose", &project));
    }

    /// `docker.exec` may be granted on a container or a project rule only:
    /// a node rule is refused, as is anything that cannot cover a container.
    #[test]
    fn docker_exec_is_grantable_on_containers_and_projects() {
        let spec = |target: serde_json::Value| {
            serde_json::from_value::<crate::grants::GrantSpec>(serde_json::json!({
                "allow": [{"ops": ["docker.exec"], "target": target}]
            }))
        };
        for target in [
            serde_json::json!({"kind": "container", "node": "alpha", "container": "authelia"}),
            serde_json::json!({"kind": "project", "node": "alpha", "project": "authelia"}),
        ] {
            let s = spec(target.clone()).unwrap_or_else(|e| panic!("{target}: {e}"));
            assert!(grant_sees("homelab_docker_exec", &s), "{target}");
        }
        let node = spec(serde_json::json!({"kind": "node", "node": "alpha"})).unwrap_err();
        assert!(
            node.to_string().contains("docker.exec")
                && node
                    .to_string()
                    .contains("a container or a compose project"),
            "{node}"
        );
        for target in [
            serde_json::json!({"kind": "global"}),
            serde_json::json!({"kind": "dataset", "node": "alpha", "prefix": "scratch/x"}),
        ] {
            assert!(spec(target.clone()).is_err(), "{target}");
        }
        let e = for_tool("homelab_docker_exec").expect("entry");
        assert_eq!(e.target, TargetKind::Container);
        assert_eq!(e.also, Some(TargetKind::Project));
        assert!(e.grantable && !e.admin && !e.node_rule);
    }

    /// `homelab_docker_exec` is the one tool a node rule may not carry.
    #[test]
    fn only_docker_exec_refuses_a_node_rule() {
        let refused: Vec<&str> = TOOL_OPS
            .iter()
            .filter(|e| !e.node_rule)
            .map(|e| e.tool)
            .collect();
        assert_eq!(refused, ["homelab_docker_exec"]);
    }

    /// Every dataset and snapshot op resolves to a dataset, so a `dataset`
    /// rule can scope each of them.
    #[test]
    fn dataset_ops_resolve_to_a_dataset() {
        for e in TOOL_OPS {
            let dataset_op = e
                .ops
                .iter()
                .any(|op| op.starts_with("dataset.") || op.starts_with("snapshot."));
            assert_eq!(
                e.target == TargetKind::Dataset,
                dataset_op,
                "{}: {:?}",
                e.tool,
                e.target
            );
        }
    }

    /// Every administration tool is ungrantable, and every grant- or
    /// audit-category op belongs to an administration tool.
    #[test]
    fn admin_tools_are_never_grantable() {
        for e in TOOL_OPS {
            let admin_ops = e
                .ops
                .iter()
                .any(|op| op.starts_with("grant.") || op.starts_with("audit."));
            assert_eq!(e.admin, admin_ops, "{}", e.tool);
            if e.admin {
                assert!(!e.grantable, "{} is an admin tool", e.tool);
            }
        }
        let spec: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["changelog.list"], "target": {"kind": "global"}}]
        }))
        .unwrap();
        assert!(!grant_sees("homelab_grant_list", &spec));
    }

    /// The infra-issue tools are exactly the `issue.*` ops, global and
    /// grantable, and a grant sees each by its own op only.
    #[test]
    fn infra_issue_tools_are_global_and_grantable() {
        for e in TOOL_OPS {
            let issue_ops = e.ops.iter().any(|op| op.starts_with("issue."));
            assert_eq!(e.infra_issue, issue_ops, "{}", e.tool);
            if e.infra_issue {
                assert!(e.grantable && !e.admin, "{}", e.tool);
                assert_eq!(e.target, TargetKind::Global, "{}", e.tool);
            }
        }
        let spec: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["issue.infra_file"], "target": {"kind": "global"}}]
        }))
        .unwrap();
        assert!(grant_sees("homelab_infra_issue_file", &spec));
        assert!(!grant_sees("homelab_infra_issue_search", &spec));
    }

    /// `homelab_usage` is the one tool every grant sees: global, grantable
    /// and needing nothing configured. A grant whose rules list none of its
    /// ops sees it and nothing more than its rules list.
    #[test]
    fn only_usage_is_served_to_every_grant() {
        let every: Vec<&str> = TOOL_OPS
            .iter()
            .filter(|e| e.every_grant)
            .map(|e| e.tool)
            .collect();
        assert_eq!(every, ["homelab_usage"]);
        for e in TOOL_OPS.iter().filter(|e| e.every_grant) {
            assert_eq!(e.target, TargetKind::Global, "{}", e.tool);
            assert_eq!(e.also, None, "{}", e.tool);
            assert!(e.grantable, "{}", e.tool);
            assert!(
                !e.admin && !e.infra_issue && !e.grant_only && !e.needs_store,
                "{}",
                e.tool
            );
            for op in e.ops {
                assert!(every_grant_op(op), "{op}");
            }
        }
        assert!(!every_grant_op("changelog.list") && !every_grant_op("no.such"));
        let spec: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["docker.df"], "target": {"kind": "node", "node": "charlie"}}]
        }))
        .unwrap();
        let seen: Vec<&str> = TOOL_OPS
            .iter()
            .map(|e| e.tool)
            .filter(|t| grant_sees(t, &spec))
            .collect();
        assert_eq!(seen, ["homelab_docker_df", "homelab_usage"]);
    }

    /// A grant-only tool is grantable, global, stored, and no admin tool;
    /// every admin tool needs the store too.
    #[test]
    fn grant_only_and_store_flags_are_consistent() {
        let grant_only: Vec<&str> = TOOL_OPS
            .iter()
            .filter(|e| e.grant_only)
            .map(|e| e.tool)
            .collect();
        assert_eq!(grant_only, ["homelab_report_status"]);
        for e in TOOL_OPS {
            if e.grant_only {
                assert!(e.grantable && !e.admin && e.needs_store, "{}", e.tool);
                assert_eq!(e.target, TargetKind::Global, "{}", e.tool);
            }
            if e.admin {
                assert!(e.needs_store, "{}", e.tool);
            }
        }
        let spec: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["report.status"], "target": {"kind": "global"}}]
        }))
        .unwrap();
        assert!(grant_sees("homelab_report_status", &spec));
    }
}
