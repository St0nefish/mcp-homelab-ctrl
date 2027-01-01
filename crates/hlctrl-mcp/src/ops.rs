//! The operation table: every MCP tool, the operation keys it performs, the
//! kind of target a call resolves to, and whether a grant may carry it.
//!
//! Op keys are the `category.action` namespace of `policy.rs` (whose
//! `require_reason` table is keyed on the same strings) and of grant specs
//! (`grants::OpKey`). A tool whose call performs one of several operations
//! lists each of them, and its handler picks the one a call performs from
//! the call's arguments before anything is authorized: `homelab_compose`
//! and `homelab_compose_remove` by `operation`, `homelab_dataset_set` by
//! `inherit`, `homelab_snapshot_create` by whether the call names an existing
//! `snapshot` (`snapshot.hold`), `homelab_snapshot_destroy` by whether it names
//! a `release_hold` tag (`snapshot.release`), `homelab_file_read` by whether the call names
//! a directory, `homelab_file_write` and `homelab_file_remove` by `kind`,
//! `homelab_docker_usage` by `view`, `homelab_changelog_list` by whether an
//! `id` is given, `homelab_logs` by whether the call names a `service`
//! (`logs.read`, a container's logs from either source) or only a `node`
//! and optionally a `unit` (`logs.host_read`, the node's host journal). Every op of one tool shares its approval flag, which is
//! static per tool. Former tool names are [`TOOL_ALIASES`].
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
//! | `namespace` | a namespace of a node's k3s                                |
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
//! op's kinds ([`crate::grants::GrantSpec::new`] refuses anything else).
//! An op's kinds are its tool's, unless the entry narrows them per op
//! ([`ToolOps::op_kinds`]): `homelab_logs` resolves to a container and to a
//! node, but `logs.read` only ever to a container and `logs.host_read` only
//! to a node, so a container or project rule may list `logs.read` and only a
//! node rule `logs.host_read`.
//! A tool whose [`ToolOps::node_rule`] is false is further refused on a
//! `node` rule: `homelab_docker_exec`, whose op runs an arbitrary command,
//! is granted only on a container, a project or a root rule, never on
//! every container of a node; `homelab_compose_run` and `homelab_job_start`,
//! whose ops run an arbitrary command in a new container of a compose
//! service, only on a project or a root rule, and so `homelab_job_status` and
//! `homelab_job_remove`, which read and remove what those left behind; and the
//! `homelab_k3s_*` tools, which only a namespace rule names.
//!
//! A tool whose [`ToolOps::node_rule`] is false is also
//! `homelab_secret_copy`, which moves a secret from one project into another:
//! a grant lists it on a project or root rule covering each side; and
//! `homelab_secret_delete`, which destroys a secret: a grant lists it on a
//! project or root rule naming where it may delete; and
//! `homelab_secret_wire`, which edits a project's compose file.
//!
//! An ungrantable op is reserved to operator principals: `secret.set` (a value
//! from the server's 1Password account) and `secret.check` (its dry run),
//! `dir.remove_tree` and its preflight (`homelab_file_remove` with
//! `recursive`, a grantable tool whose other ops a grant may list:
//! [`ToolOps::operator_ops`]), and
//! (as `grants.rs` also refuses whole categories) the administration of
//! grants and the audit log. An administration tool is further reserved to an
//! operator signed in with OAuth, whatever its scopes ([`ToolOps::admin`]).
//! The other way round, a
//! grant-only tool (`homelab_report_status`, about the calling grant itself)
//! is served to grant principals only. One tool is served to every grant,
//! whether or not a rule lists its op ([`ToolOps::every_grant`]):
//! `homelab_usage`, which reads compiled-in text and reaches nothing a rule
//! could scope. [`TOOL_OPS`] is the one place a tool
//! is assigned its ops; the tests hold it to the registered tool list and to
//! the op-key rules of `grants.rs`.
//!
//! The dataset, snapshot and sanoid tools each need a storage capability on
//! their node ([`ToolOps::fs_need`]): such a tool is served only when some
//! enabled node of the inventory has it, and a call naming a node without it
//! is `unsupported`. Grants are unaffected: what a grant may list is decided
//! by the op-key rules alone.

use hlctrl_core::fs::capability::Capability;

/// What a tool call resolves to. See the module doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Project,
    Container,
    Path,
    Dataset,
    Mountpoint,
    Node,
    Namespace,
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
    /// An administration tool (grants, the audit log): seen and called only
    /// by an operator signed in with OAuth, whatever its token's scopes
    /// ([`crate::principal::Principal::is_oauth_operator`]; never a grant,
    /// the static token or an unauthenticated caller). It also needs the
    /// state directory and is never grantable.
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
    /// Ops whose calls resolve to fewer kinds than [`Self::kinds`]: each
    /// with the kinds it resolves to. An op not listed resolves to every
    /// kind of the tool ([`Self::kinds_of`]).
    pub op_kinds: &'static [(&'static str, &'static [TargetKind])],
    /// Ops of a grantable tool that only an operator performs (each an
    /// ungrantable key, `grants.rs` `UNGRANTABLE_OPS`): a grant may list the
    /// tool's other ops, and a call its arguments make one of these is
    /// `forbidden_by_grant` ([`Self::grantable_ops`]).
    pub operator_ops: &'static [&'static str],
    /// The storage capability every call of this tool needs on its node:
    /// the tool is served only when some enabled node of the inventory has
    /// it ([`hlctrl_core::fs::capability::FleetCaps`]), and a call on a node
    /// without it is `unsupported`. `None` for a tool that works on any
    /// filesystem.
    pub fs_need: Option<Capability>,
}

#[cfg(test)]
impl ToolOps {
    /// An administration tool ([`Self::admin`]).
    pub fn is_admin(&self) -> bool {
        self.admin
    }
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
        op_kinds: &[],
        operator_ops: &[],
        fs_need: None,
    }
}

const fn k3s(tool: &'static str, ops: &'static [&'static str]) -> ToolOps {
    no_node_rule(entry(tool, ops, TargetKind::Namespace, true))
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
        op_kinds: &[],
        operator_ops: &[],
        fs_need: None,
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
        op_kinds: &[],
        operator_ops: &[],
        fs_need: None,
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
        op_kinds: &[],
        operator_ops: &[],
        fs_need: None,
    }
}

/// A global read every grant may call without a rule listing its op.
const fn every_grant(tool: &'static str, ops: &'static [&'static str]) -> ToolOps {
    ToolOps {
        every_grant: true,
        ..entry(tool, ops, TargetKind::Global, true)
    }
}

/// `e`, served only with the state directory ([`ToolOps::needs_store`]).
const fn stored(e: ToolOps) -> ToolOps {
    ToolOps {
        needs_store: true,
        ..e
    }
}

/// `e`, whose ops a `node` rule may not list.
const fn no_node_rule(e: ToolOps) -> ToolOps {
    ToolOps {
        node_rule: false,
        ..e
    }
}

/// `e`, whose listed ops resolve to the listed kinds only
/// ([`ToolOps::op_kinds`]).
const fn per_op(e: ToolOps, op_kinds: &'static [(&'static str, &'static [TargetKind])]) -> ToolOps {
    ToolOps { op_kinds, ..e }
}

/// `e`, whose `ops` only an operator performs ([`ToolOps::operator_ops`]).
const fn operator_only(e: ToolOps, ops: &'static [&'static str]) -> ToolOps {
    ToolOps {
        operator_ops: ops,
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

/// `e`, which needs `capability` on its node ([`ToolOps::fs_need`]).
const fn needs(e: ToolOps, capability: Capability) -> ToolOps {
    ToolOps {
        fs_need: Some(capability),
        ..e
    }
}

/// The storage capability `op` needs, from the tool that performs it
/// ([`ToolOps::fs_need`]); `None` for an op that works on any filesystem or
/// that no tool performs.
pub fn capability_of_op(op: &str) -> Option<Capability> {
    TOOL_OPS
        .iter()
        .find(|e| e.ops.contains(&op))
        .and_then(|e| e.fs_need)
}

impl ToolOps {
    /// Every kind a call of this tool may resolve to: its own, then
    /// [`Self::also`].
    pub fn kinds(&self) -> impl Iterator<Item = TargetKind> {
        let own = std::iter::once(self.target).chain(self.also);
        // A kind only one op of the tool takes (`logs.read`: a namespace).
        let mut narrowed: Vec<TargetKind> = Vec::new();
        for k in self.op_kinds.iter().flat_map(|(_, kinds)| *kinds) {
            if *k != self.target && Some(*k) != self.also && !narrowed.contains(k) {
                narrowed.push(*k);
            }
        }
        own.chain(narrowed)
    }

    /// The ops a grant may list: [`Self::ops`] without
    /// [`Self::operator_ops`], or none for a tool that is not grantable.
    pub fn grantable_ops(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.ops
            .iter()
            .copied()
            .filter(|op| self.grantable && !self.operator_ops.contains(op))
    }

    /// Every kind a call performing `op` may resolve to: its
    /// [`Self::op_kinds`] row, else [`Self::kinds`].
    pub fn kinds_of(&self, op: &str) -> Vec<TargetKind> {
        match self.op_kinds.iter().find(|(o, _)| *o == op) {
            Some((_, kinds)) => kinds.to_vec(),
            None => self.kinds().collect(),
        }
    }
}

use TargetKind::{Container, Dataset, Global, Mountpoint, Namespace, Node, Path, Project};

/// Every registered tool, exactly once.
pub const TOOL_OPS: &[ToolOps] = &[
    // Discovery and inventory reads.
    // What these list, or name, may run in Docker or in k3s.
    also(
        entry("homelab_which", &["service.which"], Container, true),
        Namespace,
    ),
    // The full definition of a project, a service, a network or a volume
    // (`describe.read`: a project, or a node for a network or volume named
    // without one) or of a dataset (`describe.dataset`, operator only).
    operator_only(
        also(
            entry(
                hlctrl_core::explore::DESCRIBE_TOOL,
                &["describe.read", "describe.dataset"],
                Project,
                true,
            ),
            Node,
        ),
        &["describe.dataset"],
    ),
    also(
        entry("homelab_status", &["service.status"], Container, true),
        Namespace,
    ),
    entry("homelab_nodes", &["node.list"], Node, true),
    also(
        entry("homelab_check", &["compose.check"], Project, true),
        Namespace,
    ),
    // A service's container logs (docker.logs or Loki), or (`node` and an
    // optional `unit`, no `service`) a node's host journal from Loki.
    per_op(
        also(
            entry(
                "homelab_logs",
                &["logs.read", "logs.host_read"],
                Container,
                true,
            ),
            Node,
        ),
        &[
            ("logs.read", &[Container, Namespace]),
            ("logs.host_read", &[Node]),
        ],
    ),
    also(
        entry("homelab_inspect", &["container.inspect"], Container, true),
        Namespace,
    ),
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
                "compose.kill",
            ],
            Project,
            true,
        ),
        Container,
    ),
    entry(
        "homelab_compose_remove",
        &[
            "compose.down",
            "compose.rm",
            "compose.rmi",
            "compose.remove_preflight",
        ],
        Project,
        true,
    ),
    // A read of the project's baseline: what a tenant may keep.
    entry(
        "homelab_compose_baseline",
        &["compose.baseline"],
        Project,
        true,
    ),
    // The admin's own changes to the baseline (the ceiling a tenant works up
    // to): operator only, never in a grant.
    entry(
        "homelab_compose_baseline_set",
        &["compose.baseline_set"],
        Project,
        false,
    ),
    entry(
        "homelab_compose_baseline_add",
        &["compose.baseline_add"],
        Project,
        false,
    ),
    entry(
        "homelab_compose_baseline_remove",
        &["compose.baseline_remove"],
        Project,
        false,
    ),
    // Project lifecycles: operator only (traefik, datasets, replicas and
    // other projects' references are beyond any project).
    entry("homelab_project_route", &["project.route"], Node, false),
    // A read: a grant sees its own projects' container and standards drift.
    entry("homelab_drift", &["drift.read"], Project, true),
    entry(
        "homelab_project_rename",
        &["project.rename", "project.rename_preflight"],
        Project,
        false,
    ),
    entry(
        "homelab_project_teardown",
        &["project.teardown", "project.teardown_preflight"],
        Project,
        false,
    ),
    // A grant creates a project in a root it is granted, or under a
    // project rule naming it; never on a whole node.
    no_node_rule(entry(
        "homelab_project_create",
        &["project.create", "project.create_preflight"],
        Project,
        true,
    )),
    // A service added to a project: a grant adds one to a project it is
    // granted (its compose write is judged as the grant's file writes are),
    // never on a whole node. A dataset `data` entry is further authorized
    // as `dataset.create` on the child dataset.
    no_node_rule(entry(
        hlctrl_core::explore::SERVICE_CREATE_TOOL,
        &["service.create", "service.create_preflight"],
        Project,
        true,
    )),
    // A service changed in place: a grant changes a service of a project it
    // is granted (its compose write is judged as the grant's file writes
    // are), never on a whole node.
    no_node_rule(entry(
        hlctrl_core::explore::SERVICE_UPDATE_TOOL,
        &["service.update", "service.update_preflight"],
        Project,
        true,
    )),
    // A service taken out of a project: a grant removes one of a project it
    // is granted (its compose writes judged as the grant's file writes are;
    // volumes, trees and datasets left for the operator), never on a whole
    // node.
    no_node_rule(entry(
        hlctrl_core::explore::SERVICE_REMOVE_TOOL,
        &["service.remove", "service.remove_preflight"],
        Project,
        true,
    )),
    // A read: the project's services, their state, drift and data.
    entry(
        hlctrl_core::explore::SERVICE_LIST_TOOL,
        &["service.list"],
        Project,
        true,
    ),
    // A read: the project's compose standards findings.
    entry(
        "homelab_compose_standards",
        &["compose.standards"],
        Project,
        true,
    ),
    // Files. A read of a directory lists it; a write or a removal names
    // the kind of entry it acts on.
    entry("homelab_file_read", &["file.read", "file.list"], Path, true),
    entry("homelab_file_edit", &["file.edit"], Path, true),
    entry(
        "homelab_file_write",
        &["file.write", "dir.create"],
        Path,
        true,
    ),
    entry("homelab_file_attrs", &["file.attrs"], Path, true),
    // A recursive removal (`recursive`) is the operator's `rm -r` alone, and
    // so is its preflight. The file and empty-directory preflights are reads
    // of the same reach as the ops they preflight.
    operator_only(
        entry(
            "homelab_file_remove",
            &[
                "file.remove",
                "dir.remove",
                "dir.remove_tree",
                "file.remove_preflight",
                "dir.remove_preflight",
                "dir.remove_tree_preflight",
            ],
            Path,
            true,
        ),
        &["dir.remove_tree", "dir.remove_tree_preflight"],
    ),
    entry("homelab_file_rename", &["file.rename"], Path, true),
    // Secrets: listing names is grantable, and so are generating a value
    // and copying one between projects, which the node helper does without
    // the value leaving it; writing a value from 1Password is not. A copy
    // reads one project's secret into another, so a grant names both
    // projects (each authorized on its own) and never a whole node.
    // Each also names the `secrets/` of a k3s application, by its namespace.
    also(
        entry("homelab_secret_list", &["secret.list"], Project, true),
        Namespace,
    ),
    entry("homelab_secret_set", &["secret.set"], Project, false),
    // The dry run of a set: resolves a reference with the same account, so it
    // is as ungrantable as the set, and it names no project.
    entry("homelab_secret_check", &["secret.check"], Global, false),
    also(
        entry(
            "homelab_secret_generate",
            &["secret.generate"],
            Project,
            true,
        ),
        Namespace,
    ),
    no_node_rule(also(
        entry("homelab_secret_copy", &["secret.copy"], Project, true),
        Namespace,
    )),
    // Wiring a secret edits the project's compose file to deliver it: a
    // grant names the project, never a whole node.
    no_node_rule(entry(
        "homelab_secret_wire",
        &["secret.wire"],
        Project,
        true,
    )),
    // Deleting a secret destroys it (a `pre-` snapshot is the way back): a
    // grant names the project it may delete in, never a whole node.
    no_node_rule(also(
        entry(
            "homelab_secret_delete",
            &["secret.delete", "secret.delete_preflight"],
            Project,
            true,
        ),
        Namespace,
    )),
    // Datasets and snapshots: each needs its storage capability, so none is
    // served on a fleet without a node that has it.
    needs(
        entry("homelab_dataset_list", &["dataset.list"], Dataset, true),
        Capability::StorageReport,
    ),
    // Which dataset owns a path: a node-level read, since the path is not
    // yet a dataset when it is asked.
    needs(
        entry(
            "homelab_dataset_for_path",
            &["node.dataset_for_path"],
            Node,
            true,
        ),
        Capability::OwningDataset,
    ),
    needs(
        entry(
            "homelab_dataset_destroy_preflight",
            &["dataset.destroy_preflight"],
            Dataset,
            true,
        ),
        Capability::Datasets,
    ),
    needs(
        entry(
            "homelab_dataset_destroy",
            &["dataset.destroy"],
            Dataset,
            true,
        ),
        Capability::Datasets,
    ),
    needs(
        also(
            entry("homelab_dataset_create", &["dataset.create"], Dataset, true),
            Mountpoint,
        ),
        Capability::Datasets,
    ),
    // A property set to a value, or (`inherit: true`) returned to its
    // inherited one.
    needs(
        entry(
            "homelab_dataset_set",
            &["dataset.set", "dataset.inherit"],
            Dataset,
            true,
        ),
        Capability::Properties,
    ),
    needs(
        entry("homelab_dataset_share", &["dataset.share"], Dataset, true),
        Capability::Share,
    ),
    // The node's sanoid.conf: read it (and what applies to a dataset), set
    // or remove one dataset's section.
    needs(
        entry("homelab_sanoid_get", &["sanoid.get"], Dataset, true),
        Capability::Retention,
    ),
    needs(
        entry("homelab_sanoid_set", &["sanoid.set"], Dataset, true),
        Capability::Retention,
    ),
    needs(
        entry("homelab_sanoid_remove", &["sanoid.remove"], Dataset, true),
        Capability::Retention,
    ),
    needs(
        entry(
            "homelab_dataset_rollback",
            &["dataset.rollback"],
            Dataset,
            true,
        ),
        Capability::Rollback,
    ),
    needs(
        entry("homelab_snapshot_list", &["snapshot.list"], Dataset, true),
        Capability::Snapshots,
    ),
    needs(
        entry("homelab_dataset_diff", &["dataset.diff"], Dataset, true),
        Capability::Diff,
    ),
    // A new snapshot, or (`snapshot` named) a hold on an existing one.
    needs(
        entry(
            "homelab_snapshot_create",
            &["snapshot.create", "snapshot.hold"],
            Dataset,
            true,
        ),
        Capability::Snapshots,
    ),
    // A snapshot destroyed, or (`release_hold`) one hold released from it.
    needs(
        entry(
            "homelab_snapshot_destroy",
            &["snapshot.destroy", "snapshot.release"],
            Dataset,
            true,
        ),
        Capability::Snapshots,
    ),
    // Docker and locks.
    entry(
        "homelab_docker_usage",
        &["docker.image_ls", "docker.df"],
        Node,
        true,
    ),
    entry("homelab_node_stats", &["node.stats"], Node, true),
    entry(
        "homelab_docker_image_prune",
        &["docker.image_prune"],
        Node,
        true,
    ),
    // Docker volumes: the node-wide listing and a removal. Operator only
    // (ungrantable ops): the helper serves the listing to the admin alone, and
    // a volume is removed on the operator's say-so. So is the removal's
    // preflight: it names the same node-wide state.
    entry("homelab_docker_volumes", &["docker.volume_ls"], Node, false),
    entry(
        "homelab_docker_volume_remove",
        &["docker.volume_remove", "docker.volume_remove_preflight"],
        Node,
        false,
    ),
    // The node helper's own binary: its version and update state (read), and
    // the update itself.
    entry("homelab_helper_status", &["helper.status"], Node, true),
    entry("homelab_helper_update", &["helper.update"], Node, true),
    // A command in one container: a container rule covers its container, a
    // project rule every container of its project. Never a node rule.
    no_node_rule(also(
        entry("homelab_docker_exec", &["docker.exec"], Container, true),
        Project,
    )),
    // A file written into one container, which the container may then read:
    // the same reach as a command run in it, so the same targets and the same
    // `exec_privileged` allowance. Never a node rule.
    no_node_rule(also(
        entry(
            "homelab_docker_copy_in",
            &["docker.copy_in"],
            Container,
            true,
        ),
        Project,
    )),
    // A command in a new container of one compose service: a project or a
    // root rule covers it, never a container rule (the container is new)
    // and never a node rule.
    no_node_rule(entry(
        "homelab_compose_run",
        &["compose.oneshot"],
        Project,
        true,
    )),
    // The same command detached: the container is left behind, so the same
    // targets apply — a project or a root rule only.
    no_node_rule(entry("homelab_job_start", &["compose.job"], Project, true)),
    // Reading and removing what that left behind: the jobs of one project, so
    // the same targets again — a container rule names a job's container by no
    // name the grant could have listed before it existed.
    no_node_rule(entry("homelab_job_status", &["job.read"], Project, true)),
    no_node_rule(entry("homelab_job_remove", &["job.remove"], Project, true)),
    // k3s: an application, a workload, a pod, and the jobs left behind. Only
    // a namespace rule names any of them.
    k3s("homelab_k3s_diff", &["kube.diff"]),
    k3s("homelab_k3s_apply", &["kube.apply"]),
    k3s("homelab_k3s_scale", &["kube.scale"]),
    k3s(
        "homelab_k3s_remove",
        &["kube.remove", "kube.remove_preflight"],
    ),
    k3s("homelab_k3s_exec", &["kube.exec"]),
    k3s("homelab_k3s_copy_in", &["kube.copy_in"]),
    k3s("homelab_k3s_pull", &["kube.pull"]),
    k3s("homelab_k3s_create", &["kube.create"]),
    k3s("homelab_k3s_build", &["kube.build"]),
    k3s("homelab_k3s_job_start", &["kube.job"]),
    k3s("homelab_k3s_job_status", &["kube.job_read"]),
    k3s("homelab_k3s_job_remove", &["kube.job_remove"]),
    entry("homelab_lock_status", &["lock.status"], Node, true),
    // Changelog.
    entry(
        "homelab_changelog_list",
        &["changelog.list", "changelog.show"],
        Global,
        true,
    ),
    entry("homelab_changelog_add", &["changelog.add"], Global, true),
    // Semantic search of the changelog through the configured wiki.
    entry(
        "homelab_changelog_search",
        &["changelog.search"],
        Global,
        true,
    ),
    // The service-usage rules: every grant, listed or not.
    every_grant("homelab_usage", &["usage.read"]),
    // Runs a call the approve_tool gate held: an operator's own approval.
    entry("homelab_approve", &["approval.approve"], Global, false),
    // Infrastructure issues in the configured Gitea repository.
    infra("homelab_infra_issue_file", &["issue.infra_file"]),
    infra("homelab_infra_issue_search", &["issue.infra_search"]),
    // The calling grant's own status report: grant principals only.
    own_grant("homelab_report_status", &[crate::grant_report::REPORT_OP]),
    // Proposals (server.yaml `proposals`): a grant proposes on its own grant;
    // the reads serve a grant its own grant's proposals and an operator every
    // one.
    own_grant("homelab_propose", &[crate::proposals::tools::PROPOSE_OP]),
    stored(entry(
        "homelab_proposal_list",
        &[crate::proposals::tools::LIST_OP],
        Global,
        true,
    )),
    stored(entry(
        "homelab_proposal_get",
        &[crate::proposals::tools::READ_OP],
        Global,
        true,
    )),
    // A source settles its own grant's proposals (a grant's own, as
    // `homelab_propose`).
    own_grant("homelab_proposal_sync", &[crate::proposals::tools::SYNC_OP]),
    own_grant(
        "homelab_proposal_resolve",
        &[crate::proposals::tools::RESOLVE_OP],
    ),
    stored(entry(
        "homelab_proposal_search",
        &[crate::proposals::tools::SEARCH_OP],
        Global,
        true,
    )),
    // Administration: OAuth operator principals only.
    admin("homelab_grant_create", &["grant.create"]),
    admin("homelab_grant_list", &["grant.list"]),
    admin("homelab_grant_show", &["grant.show"]),
    admin("homelab_grant_revoke", &["grant.revoke"]),
    admin("homelab_grant_extend", &["grant.extend"]),
    admin("homelab_grant_update", &["grant.update"]),
    admin("homelab_grant_schema", &["grant.schema"]),
    admin("homelab_grant_validate", &["grant.validate"]),
    admin("homelab_audit_list", &["audit.list"]),
];

/// The table entry for `tool`, if it has one.
pub fn for_tool(tool: &str) -> Option<&'static ToolOps> {
    TOOL_OPS.iter().find(|e| e.tool == tool)
}

/// Former tool names, each with the tool that now performs its ops. Stored
/// data written under a former name keeps loading: a grant's `approval`
/// key ([`crate::grants::GrantSpec`]) is read as the current name. A call
/// under a former name is an unknown tool, and a descriptions-file key
/// (`descriptions.rs`) that names one is refused with the current name.
///
/// A grant's `approval` override stored under a former name relaxes the
/// current tool only where former names cover every op it performs
/// (`grants::current_approval_keys`).
pub const TOOL_ALIASES: &[Alias] = &[
    Alias {
        former: "homelab_dataset_inherit",
        current: "homelab_dataset_set",
        ops: &["dataset.inherit"],
    },
    Alias {
        former: "homelab_file_list",
        current: "homelab_file_read",
        ops: &["file.list"],
    },
    Alias {
        former: "homelab_dir_create",
        current: "homelab_file_write",
        ops: &["dir.create"],
    },
    Alias {
        former: "homelab_dir_remove",
        current: "homelab_file_remove",
        ops: &["dir.remove"],
    },
    Alias {
        former: "homelab_compose_down",
        current: "homelab_compose_remove",
        ops: &["compose.down"],
    },
    Alias {
        former: "homelab_docker_image_ls",
        current: "homelab_docker_usage",
        ops: &["docker.image_ls"],
    },
    Alias {
        former: "homelab_docker_df",
        current: "homelab_docker_usage",
        ops: &["docker.df"],
    },
    Alias {
        former: "homelab_changelog_show",
        current: "homelab_changelog_list",
        ops: &["changelog.show"],
    },
];

/// One [`TOOL_ALIASES`] row.
#[derive(Debug, Clone, Copy)]
pub struct Alias {
    /// The former tool name.
    pub former: &'static str,
    /// The tool that now performs its ops.
    pub current: &'static str,
    /// The ops the former tool performed, a subset of `current`'s.
    pub ops: &'static [&'static str],
}

/// The ops former tool `tool` performed ([`TOOL_ALIASES`]); empty for a
/// name that is not a former tool.
pub fn former_tool_ops(tool: &str) -> &'static [&'static str] {
    TOOL_ALIASES
        .iter()
        .find(|a| a.former == tool)
        .map_or(&[], |a| a.ops)
}

/// The current name of `tool`: its [`TOOL_ALIASES`] target when it is a
/// former name, else `tool` itself.
pub fn current_tool_name(tool: &str) -> &str {
    TOOL_ALIASES
        .iter()
        .find(|a| a.former == tool)
        .map_or(tool, |a| a.current)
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

/// A named set of ops a grant rule may list in place of the ops themselves
/// (`"@read"`). A class is resolved when a call is checked, never when the
/// grant is written, so an op added to a class reaches every grant that
/// lists it. Its members are an explicit list ([`READ_OPS`]) intersected with
/// the ops a grant may carry ([`ToolOps::grantable_ops`]): an ungrantable
/// op, an operator-only op of a grantable tool and an op of a tool that is
/// not grantable are never members, whatever a list says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpClass {
    /// Every grantable op that changes nothing.
    Read,
}

/// The ops of [`OpClass::Read`]: reads of the homelab, of its state and of
/// the changelog. Left out on purpose, each a decision the
/// `every_grantable_op_is_classified_or_deliberately_not` test forces for a
/// new op: the preflights (each reads what the write it precedes would
/// touch), `secret.*`, the ops that run or write something (`docker.exec`,
/// `compose.oneshot`, `changelog.add`, `report.status`), `job.read` (it
/// returns the output of a command a grant ran), `kube.diff` and
/// `kube.job_read` for the same two reasons, `usage.read` (every grant
/// has it) and the grant's own proposal ops.
const READ_OPS: &[&str] = &[
    "service.which",
    "service.status",
    "service.list",
    "describe.read",
    "container.inspect",
    "logs.read",
    "logs.host_read",
    "drift.read",
    "compose.check",
    "compose.baseline",
    "compose.standards",
    "file.read",
    "file.list",
    "dataset.list",
    "dataset.diff",
    "node.dataset_for_path",
    "node.list",
    "node.stats",
    "snapshot.list",
    "sanoid.get",
    "docker.df",
    "docker.image_ls",
    "helper.status",
    "lock.status",
    "changelog.list",
    "changelog.show",
    "changelog.search",
    "issue.infra_search",
];

impl OpClass {
    /// Every class.
    pub const ALL: &'static [OpClass] = &[OpClass::Read];

    /// The class's spelling in a grant spec.
    pub const fn name(self) -> &'static str {
        match self {
            OpClass::Read => "@read",
        }
    }

    /// The class `name` spells, if it spells one.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.name() == name)
    }

    /// Whether `op` is a member now.
    pub fn contains(self, op: &str) -> bool {
        let listed = match self {
            OpClass::Read => READ_OPS.contains(&op),
        };
        listed && for_op(op).is_some_and(|e| e.grantable_ops().any(|o| o == op))
    }

    /// The members now, in [`TOOL_OPS`] order.
    pub fn members(self) -> impl Iterator<Item = &'static str> {
        TOOL_OPS
            .iter()
            .flat_map(|e| e.grantable_ops())
            .filter(move |op| self.contains(op))
    }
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
                let grantable = e.grantable && !e.operator_ops.contains(op);
                match (OpKey::parse(op), grantable) {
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

    #[test]
    fn a_grant_sees_the_tools_of_its_ops_only() {
        let spec: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["compose.restart", "logs.read"],
                       "target": {"type": "project", "node": "box4", "project": "jellyfin"}}]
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
                       "target": {"type": "container", "node": "box4", "container": "jellyfin"}}]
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
        assert_eq!(
            r.ops,
            [
                "compose.down",
                "compose.rm",
                "compose.rmi",
                "compose.remove_preflight"
            ]
        );
        assert!(r.grantable);
        assert!(!for_tool("homelab_secret_set").unwrap().grantable);
        assert!(!for_tool("homelab_secret_set").unwrap().is_admin());
        assert!(for_tool("homelab_nope").is_none());
    }

    /// Each merged tool performs the ops of the tools it replaced, under
    /// their own keys.
    #[test]
    fn merged_tools_keep_every_former_op_key() {
        for (tool, ops) in [
            (
                "homelab_dataset_set",
                &["dataset.set", "dataset.inherit"][..],
            ),
            ("homelab_file_read", &["file.read", "file.list"]),
            (
                "homelab_snapshot_create",
                &["snapshot.create", "snapshot.hold"],
            ),
            (
                "homelab_snapshot_destroy",
                &["snapshot.destroy", "snapshot.release"],
            ),
            ("homelab_file_write", &["file.write", "dir.create"]),
            (
                "homelab_file_remove",
                &[
                    "file.remove",
                    "dir.remove",
                    "dir.remove_tree",
                    "file.remove_preflight",
                    "dir.remove_preflight",
                    "dir.remove_tree_preflight",
                ],
            ),
            (
                "homelab_compose_remove",
                &[
                    "compose.down",
                    "compose.rm",
                    "compose.rmi",
                    "compose.remove_preflight",
                ],
            ),
            ("homelab_docker_usage", &["docker.image_ls", "docker.df"]),
            ("homelab_logs", &["logs.read", "logs.host_read"]),
            (
                "homelab_changelog_list",
                &["changelog.list", "changelog.show"],
            ),
        ] {
            assert_eq!(for_tool(tool).expect(tool).ops, ops, "{tool}");
            for op in ops {
                assert_eq!(for_op(op).unwrap().tool, tool, "{op}");
            }
        }
    }

    /// Every former name maps to a registered tool and is not itself one;
    /// a current name maps to itself.
    #[test]
    fn tool_aliases_name_current_tools() {
        for &Alias {
            former: old,
            current: new,
            ops,
        } in TOOL_ALIASES
        {
            assert!(for_tool(old).is_none(), "{old} is still a tool");
            assert!(for_tool(new).is_some(), "{old} -> {new}, no such tool");
            assert_eq!(current_tool_name(old), new);
            let former = former_tool_ops(old);
            assert_eq!(former, ops);
            assert!(!former.is_empty(), "{old} has no former ops");
            let current = for_tool(new).unwrap().ops;
            assert!(
                former.iter().all(|op| current.contains(op)),
                "{old}: {former:?} not all performed by {new}"
            );
        }
        assert_eq!(current_tool_name("homelab_compose"), "homelab_compose");
        assert_eq!(current_tool_name("homelab_nope"), "homelab_nope");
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
            "compose.kill",
        ] {
            assert!(container_scopable(op), "{op}");
            assert_eq!(for_op(op).unwrap().tool, "homelab_compose", "{op}");
        }
        for op in [
            "compose.down",
            "compose.rm",
            "compose.rmi",
            "compose.remove_preflight",
            "logs.read",
            "logs.host_read",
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
                           "target": {"type": "container", "node": "box1",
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
        assert!(!grant_sees("homelab_compose_remove", &spec));
        for op in ["compose.down", "compose.rm", "compose.rmi"] {
            let err = on_container(serde_json::json!([op])).unwrap_err();
            assert!(err.to_string().contains(op), "{err}");
        }
        let project: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["compose.rm", "compose.rmi"],
                       "target": {"type": "project", "node": "box1", "project": "authelia"}}]
        }))
        .expect("rm and rmi on a project rule");
        assert!(grant_sees("homelab_compose_remove", &project));
        assert!(!grant_sees("homelab_compose", &project));
        let down: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["compose.down"],
                       "target": {"type": "project", "node": "box1", "project": "authelia"}}]
        }))
        .expect("down on a project rule");
        assert!(grant_sees("homelab_compose_remove", &down));
        // The preflight is its own op key: a grant reaches it through a rule
        // that lists it, on the same project rule the removals need, and a
        // grant that may remove is not thereby allowed to preview.
        let pre: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["compose.remove_preflight"],
                       "target": {"type": "project", "node": "box1", "project": "authelia"}}]
        }))
        .expect("the removal preflight on a project rule");
        assert!(grant_sees("homelab_compose_remove", &pre));
        let on_container = on_container(serde_json::json!(["compose.remove_preflight"]));
        assert!(
            on_container
                .unwrap_err()
                .to_string()
                .contains("compose.remove_preflight"),
            "the preflight is no more container-scopable than the removal"
        );
    }

    /// `docker.exec` may be granted on a container, a project or a root
    /// rule only: a node rule is refused, as is anything that cannot cover
    /// a container.
    #[test]
    fn docker_exec_is_grantable_on_containers_projects_and_roots() {
        let spec = |target: serde_json::Value| {
            serde_json::from_value::<crate::grants::GrantSpec>(serde_json::json!({
                "allow": [{"ops": ["docker.exec"], "target": target}]
            }))
        };
        for target in [
            serde_json::json!({"type": "container", "node": "box1", "container": "authelia"}),
            serde_json::json!({"type": "project", "node": "box1", "project": "authelia"}),
            serde_json::json!({"type": "root", "node": "box1", "root": "docker"}),
        ] {
            let s = spec(target.clone()).unwrap_or_else(|e| panic!("{target}: {e}"));
            assert!(grant_sees("homelab_docker_exec", &s), "{target}");
        }
        let node = spec(serde_json::json!({"type": "node", "node": "box1"})).unwrap_err();
        assert!(
            node.to_string().contains("docker.exec")
                && node
                    .to_string()
                    .contains("a container or a compose project"),
            "{node}"
        );
        for target in [
            serde_json::json!({"type": "global"}),
            serde_json::json!({"type": "dataset", "node": "box1", "prefix": "pool3/x"}),
        ] {
            assert!(spec(target.clone()).is_err(), "{target}");
        }
        let e = for_tool("homelab_docker_exec").expect("entry");
        assert_eq!(e.target, TargetKind::Container);
        assert_eq!(e.also, Some(TargetKind::Project));
        assert!(e.grantable && !e.is_admin() && !e.node_rule);
    }

    /// `docker.copy_in` is granted exactly as `docker.exec` is: a container,
    /// a project or a root rule, never a node rule.
    #[test]
    fn docker_copy_in_is_grantable_on_containers_projects_and_roots() {
        let spec = |target: serde_json::Value| {
            serde_json::from_value::<crate::grants::GrantSpec>(serde_json::json!({
                "allow": [{"ops": ["docker.copy_in"], "target": target}]
            }))
        };
        for target in [
            serde_json::json!({"type": "container", "node": "box1", "container": "authelia"}),
            serde_json::json!({"type": "project", "node": "box1", "project": "authelia"}),
            serde_json::json!({"type": "root", "node": "box1", "root": "docker"}),
        ] {
            let s = spec(target.clone()).unwrap_or_else(|e| panic!("{target}: {e}"));
            assert!(grant_sees("homelab_docker_copy_in", &s), "{target}");
        }
        let node = spec(serde_json::json!({"type": "node", "node": "box1"})).unwrap_err();
        assert!(
            node.to_string().contains("docker.copy_in")
                && node
                    .to_string()
                    .contains("a container or a compose project"),
            "{node}"
        );
        let e = for_tool("homelab_docker_copy_in").expect("entry");
        assert_eq!(e.target, TargetKind::Container);
        assert_eq!(e.also, Some(TargetKind::Project));
        assert!(e.grantable && !e.is_admin() && !e.node_rule);
    }

    /// `compose.oneshot` may be granted on a project or a root rule only:
    /// a container rule cannot cover the new container it runs in, and a
    /// node rule is refused.
    #[test]
    fn compose_oneshot_is_grantable_on_projects_and_roots_only() {
        let spec = |target: serde_json::Value| {
            serde_json::from_value::<crate::grants::GrantSpec>(serde_json::json!({
                "allow": [{"ops": ["compose.oneshot"], "target": target}]
            }))
        };
        for target in [
            serde_json::json!({"type": "project", "node": "box1", "project": "authelia"}),
            serde_json::json!({"type": "root", "node": "box1", "root": "docker"}),
        ] {
            let s = spec(target.clone()).unwrap_or_else(|e| panic!("{target}: {e}"));
            assert!(grant_sees("homelab_compose_run", &s), "{target}");
        }
        for target in [
            serde_json::json!({"type": "node", "node": "box1"}),
            serde_json::json!({"type": "container", "node": "box1", "container": "authelia"}),
            serde_json::json!({"type": "global"}),
        ] {
            assert!(spec(target.clone()).is_err(), "{target}");
        }
        let e = for_tool("homelab_compose_run").expect("entry");
        assert_eq!(e.target, TargetKind::Project);
        assert_eq!(e.also, None);
        assert!(e.grantable && !e.is_admin() && !e.node_rule);
    }

    /// `compose.job` — the one-shot's detached form — is grantable on the
    /// same targets: the job's container is new, so no container rule covers
    /// it, and a node rule is refused.
    #[test]
    fn compose_job_is_grantable_on_projects_and_roots_only() {
        let spec = |target: serde_json::Value| {
            serde_json::from_value::<crate::grants::GrantSpec>(serde_json::json!({
                "allow": [{"ops": ["compose.job"], "target": target}]
            }))
        };
        for target in [
            serde_json::json!({"type": "project", "node": "box1", "project": "authelia"}),
            serde_json::json!({"type": "root", "node": "box1", "root": "docker"}),
        ] {
            let s = spec(target.clone()).unwrap_or_else(|e| panic!("{target}: {e}"));
            assert!(grant_sees("homelab_job_start", &s), "{target}");
        }
        for target in [
            serde_json::json!({"type": "node", "node": "box1"}),
            serde_json::json!({"type": "container", "node": "box1", "container": "authelia"}),
            serde_json::json!({"type": "global"}),
        ] {
            assert!(spec(target.clone()).is_err(), "{target}");
        }
        let e = for_tool("homelab_job_start").expect("entry");
        assert_eq!(e.target, TargetKind::Project);
        assert_eq!(e.also, None);
        assert!(e.grantable && !e.is_admin() && !e.node_rule);
    }

    /// `job.read` and `job.remove` — reading and removing what
    /// `compose.job` left behind — are grantable on the same targets: a job
    /// belongs to its project, so a container rule has nothing to name and a
    /// node rule is refused.
    #[test]
    fn job_read_and_job_remove_are_grantable_on_projects_and_roots_only() {
        for (tool, op) in [
            ("homelab_job_status", "job.read"),
            ("homelab_job_remove", "job.remove"),
        ] {
            let spec = |target: serde_json::Value| {
                serde_json::from_value::<crate::grants::GrantSpec>(serde_json::json!({
                    "allow": [{"ops": [op], "target": target}]
                }))
            };
            for target in [
                serde_json::json!({"type": "project", "node": "box1", "project": "authelia"}),
                serde_json::json!({"type": "root", "node": "box1", "root": "docker"}),
            ] {
                let s = spec(target.clone()).unwrap_or_else(|e| panic!("{target}: {e}"));
                assert!(grant_sees(tool, &s), "{tool} {target}");
            }
            for target in [
                serde_json::json!({"type": "node", "node": "box1"}),
                serde_json::json!({"type": "container", "node": "box1", "container": "authelia"}),
                serde_json::json!({"type": "global"}),
            ] {
                assert!(spec(target.clone()).is_err(), "{tool} {target}");
            }
            let e = for_tool(tool).expect("entry");
            assert_eq!(e.target, TargetKind::Project);
            assert_eq!(e.also, None);
            assert!(e.grantable && !e.is_admin() && !e.node_rule);
        }
    }

    /// `homelab_docker_exec`, `homelab_docker_copy_in`, `homelab_compose_run`,
    /// `homelab_job_start`, `homelab_job_status`, `homelab_job_remove`,
    /// `homelab_secret_copy`, `homelab_secret_wire`, `homelab_secret_delete`,
    /// `homelab_project_create`, `homelab_service_create`,
    /// `homelab_service_update` and `homelab_service_remove` are the tools a
    /// node rule may not carry.
    #[test]
    fn only_command_tools_and_secret_copy_and_delete_refuse_a_node_rule() {
        let refused: Vec<&str> = TOOL_OPS
            .iter()
            .filter(|e| !e.node_rule)
            .map(|e| e.tool)
            .collect();
        assert_eq!(
            refused,
            [
                "homelab_project_create",
                "homelab_service_create",
                "homelab_service_update",
                "homelab_service_remove",
                "homelab_secret_copy",
                "homelab_secret_wire",
                "homelab_secret_delete",
                "homelab_docker_exec",
                "homelab_docker_copy_in",
                "homelab_compose_run",
                "homelab_job_start",
                "homelab_job_status",
                "homelab_job_remove",
                "homelab_k3s_diff",
                "homelab_k3s_apply",
                "homelab_k3s_scale",
                "homelab_k3s_remove",
                "homelab_k3s_exec",
                "homelab_k3s_copy_in",
                "homelab_k3s_pull",
                "homelab_k3s_create",
                "homelab_k3s_build",
                "homelab_k3s_job_start",
                "homelab_k3s_job_status",
                "homelab_k3s_job_remove"
            ]
        );
    }

    /// Every dataset, snapshot and sanoid op resolves to a dataset, so a `dataset`
    /// rule can scope each of them.
    #[test]
    fn dataset_ops_resolve_to_a_dataset() {
        for e in TOOL_OPS {
            let dataset_op = e.ops.iter().any(|op| {
                op.starts_with("dataset.")
                    || op.starts_with("snapshot.")
                    || op.starts_with("sanoid.")
            });
            assert_eq!(
                e.target == TargetKind::Dataset,
                dataset_op,
                "{}: {:?}",
                e.tool,
                e.target
            );
        }
    }

    /// Exactly the dataset, snapshot and sanoid tools need a storage
    /// capability, so the classifier cannot drift from the op names; only
    /// `homelab_dataset_list` is served by the storage report alone.
    #[test]
    fn storage_tools_and_only_they_need_a_capability() {
        for e in TOOL_OPS {
            let storage_op = e.ops.iter().any(|op| {
                op.starts_with("dataset.")
                    || op.starts_with("snapshot.")
                    || op.starts_with("sanoid.")
                    || *op == "node.dataset_for_path"
            });
            assert_eq!(e.fs_need.is_some(), storage_op, "{}", e.tool);
            for op in e.ops {
                assert_eq!(capability_of_op(op), e.fs_need, "{op}");
            }
        }
        let report_only: Vec<&str> = TOOL_OPS
            .iter()
            .filter(|e| e.fs_need == Some(Capability::StorageReport))
            .map(|e| e.tool)
            .collect();
        assert_eq!(report_only, ["homelab_dataset_list"]);
        assert_eq!(capability_of_op("file.write"), None);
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
            assert_eq!(e.is_admin(), admin_ops, "{}", e.tool);
            if e.is_admin() {
                assert!(!e.grantable, "{} is an admin tool", e.tool);
            }
        }
        let spec: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["changelog.list"], "target": {"type": "global"}}]
        }))
        .unwrap();
        assert!(!grant_sees("homelab_grant_list", &spec));
    }

    /// The administration tools are exactly the grant-minting and audit
    /// tools.
    #[test]
    fn exactly_the_grant_and_audit_tools_are_admin_tools() {
        let admin: Vec<&str> = TOOL_OPS
            .iter()
            .filter(|e| e.admin)
            .map(|e| e.tool)
            .collect();
        assert_eq!(
            admin,
            [
                "homelab_grant_create",
                "homelab_grant_list",
                "homelab_grant_show",
                "homelab_grant_revoke",
                "homelab_grant_extend",
                "homelab_grant_update",
                "homelab_grant_schema",
                "homelab_grant_validate",
                "homelab_audit_list",
            ]
        );
    }

    /// The infra-issue tools are exactly the `issue.*` ops, global and
    /// grantable, and a grant sees each by its own op only.
    #[test]
    fn infra_issue_tools_are_global_and_grantable() {
        for e in TOOL_OPS {
            let issue_ops = e.ops.iter().any(|op| op.starts_with("issue."));
            assert_eq!(e.infra_issue, issue_ops, "{}", e.tool);
            if e.infra_issue {
                assert!(e.grantable && !e.is_admin(), "{}", e.tool);
                assert_eq!(e.target, TargetKind::Global, "{}", e.tool);
            }
        }
        let spec: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["issue.infra_file"], "target": {"type": "global"}}]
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
            "allow": [{"ops": ["docker.df"], "target": {"type": "node", "node": "box4"}}]
        }))
        .unwrap();
        let seen: Vec<&str> = TOOL_OPS
            .iter()
            .map(|e| e.tool)
            .filter(|t| grant_sees(t, &spec))
            .collect();
        assert_eq!(seen, ["homelab_docker_usage", "homelab_usage"]);
    }

    /// Every [`ToolOps::op_kinds`] row names an op of its own tool, listed
    /// once, with kinds the tool resolves to; `homelab_logs` is the one tool
    /// narrowing them: `logs.read` to a container or a k3s namespace, `logs.host_read` to a
    /// node.
    #[test]
    fn op_kinds_narrow_their_own_tools_kinds() {
        for e in TOOL_OPS {
            let kinds: Vec<TargetKind> = e.kinds().collect();
            let mut seen = BTreeSet::new();
            for (op, narrowed) in e.op_kinds {
                assert!(e.ops.contains(op), "{}: {op} is not its op", e.tool);
                assert!(seen.insert(*op), "{}: {op} listed twice", e.tool);
                assert!(!narrowed.is_empty(), "{}: {op}", e.tool);
                assert!(
                    narrowed.iter().all(|k| kinds.contains(k)),
                    "{}: {op} {narrowed:?} not within {kinds:?}",
                    e.tool
                );
            }
        }
        let narrowing: Vec<&str> = TOOL_OPS
            .iter()
            .filter(|e| !e.op_kinds.is_empty())
            .map(|e| e.tool)
            .collect();
        assert_eq!(narrowing, ["homelab_logs"]);
        let logs = for_tool("homelab_logs").unwrap();
        assert_eq!(
            logs.kinds_of("logs.read"),
            [TargetKind::Container, TargetKind::Namespace]
        );
        assert_eq!(logs.kinds_of("logs.host_read"), [TargetKind::Node]);
        assert!(logs.node_rule && logs.grantable);
        // An op without a row resolves to every kind of its tool.
        let compose = for_tool("homelab_compose").unwrap();
        assert_eq!(
            compose.kinds_of("compose.up"),
            [TargetKind::Project, TargetKind::Container]
        );
    }

    /// A node rule listing `logs.host_read` shows the grant `homelab_logs`
    /// and nothing else but `homelab_usage`, as a `docker.df` node rule
    /// shows `homelab_docker_usage`; a container or project rule may not
    /// list it, while `logs.read` keeps every rule it had.
    #[test]
    fn host_logs_are_seen_through_a_node_rule_only() {
        let spec = |ops: serde_json::Value, target: serde_json::Value| {
            serde_json::from_value::<crate::grants::GrantSpec>(serde_json::json!({
                "allow": [{"ops": ops, "target": target}]
            }))
        };
        let node = spec(
            serde_json::json!(["logs.host_read"]),
            serde_json::json!({"type": "node", "node": "box4"}),
        )
        .expect("host logs on a node rule");
        let seen: Vec<&str> = TOOL_OPS
            .iter()
            .map(|e| e.tool)
            .filter(|t| grant_sees(t, &node))
            .collect();
        assert_eq!(seen, ["homelab_logs", "homelab_usage"]);
        for target in [
            serde_json::json!({"type": "container", "node": "box4", "container": "app"}),
            serde_json::json!({"type": "project", "node": "box4", "project": "app"}),
        ] {
            let err = spec(serde_json::json!(["logs.host_read"]), target.clone())
                .expect_err("host logs on a narrower rule");
            assert!(
                err.to_string().contains("logs.host_read"),
                "{target}: {err}"
            );
            let ok = spec(serde_json::json!(["logs.read"]), target.clone())
                .unwrap_or_else(|e| panic!("{target}: {e}"));
            assert!(grant_sees("homelab_logs", &ok), "{target}");
        }
        let both = spec(
            serde_json::json!(["logs.read", "logs.host_read"]),
            serde_json::json!({"type": "node", "node": "box4"}),
        )
        .expect("both log ops on a node rule");
        assert!(grant_sees("homelab_logs", &both));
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
        assert_eq!(
            grant_only,
            [
                "homelab_report_status",
                "homelab_propose",
                "homelab_proposal_sync",
                "homelab_proposal_resolve"
            ]
        );
        for e in TOOL_OPS {
            if e.grant_only {
                assert!(e.grantable && !e.is_admin() && e.needs_store, "{}", e.tool);
                assert_eq!(e.target, TargetKind::Global, "{}", e.tool);
            }
            if e.is_admin() {
                assert!(e.needs_store, "{}", e.tool);
            }
        }
        let spec: crate::grants::GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["report.status"], "target": {"type": "global"}}]
        }))
        .unwrap();
        assert!(grant_sees("homelab_report_status", &spec));
    }

    /// Every grantable op is a member of `@read` or is listed here as one that
    /// is not, so an op added to the table forces a decision about the class.
    /// A read left out of the class on purpose says why in [`READ_OPS`]'s
    /// docs.
    #[test]
    fn every_grantable_op_is_classified_or_deliberately_not() {
        let not_read: BTreeSet<&str> = [
            "compose.up",
            "compose.start",
            "compose.stop",
            "compose.restart",
            "compose.pull",
            "compose.rebuild",
            "compose.kill",
            "compose.down",
            "compose.rm",
            "compose.rmi",
            "compose.remove_preflight",
            "kube.diff",
            "kube.apply",
            "kube.scale",
            "kube.remove",
            "kube.remove_preflight",
            "kube.exec",
            "kube.copy_in",
            "kube.pull",
            "kube.create",
            "kube.build",
            "kube.job",
            "kube.job_read",
            "kube.job_remove",
            "project.create",
            "project.create_preflight",
            "service.create",
            "service.create_preflight",
            "service.update",
            "service.update_preflight",
            "service.remove",
            "service.remove_preflight",
            "file.edit",
            "file.write",
            "dir.create",
            "file.attrs",
            "file.remove",
            "dir.remove",
            "file.remove_preflight",
            "dir.remove_preflight",
            "file.rename",
            "secret.list",
            "secret.generate",
            "secret.copy",
            "secret.wire",
            "secret.delete",
            "secret.delete_preflight",
            "dataset.destroy_preflight",
            "dataset.destroy",
            "dataset.create",
            "dataset.set",
            "dataset.inherit",
            "dataset.share",
            "sanoid.set",
            "sanoid.remove",
            "dataset.rollback",
            "snapshot.create",
            "snapshot.hold",
            "snapshot.destroy",
            "snapshot.release",
            "docker.image_prune",
            "helper.update",
            "docker.exec",
            "docker.copy_in",
            "compose.oneshot",
            "compose.job",
            "job.read",
            "job.remove",
            "usage.read",
            "changelog.add",
            "issue.infra_file",
            crate::grant_report::REPORT_OP,
            crate::proposals::tools::PROPOSE_OP,
            crate::proposals::tools::LIST_OP,
            crate::proposals::tools::READ_OP,
            crate::proposals::tools::SYNC_OP,
            crate::proposals::tools::RESOLVE_OP,
            crate::proposals::tools::SEARCH_OP,
        ]
        .into_iter()
        .collect();
        for e in TOOL_OPS {
            for op in e.grantable_ops() {
                assert!(
                    OpClass::Read.contains(op) != not_read.contains(op),
                    "{op} ({}) must be a member of @read or listed as deliberately not, \
                     not both and not neither",
                    e.tool
                );
            }
        }
        for op in &not_read {
            assert!(
                for_op(op).is_some_and(|e| e.grantable_ops().any(|o| o == *op)),
                "{op} is listed as not read but is not a grantable op"
            );
        }
    }

    /// A class reaches only what a grant may carry: every member is an op of
    /// the table that `OpKey::parse` accepts, and no ungrantable op, operator
    /// op or op of a tool a grant cannot call is one, whatever the member
    /// list holds.
    #[test]
    fn a_class_never_reaches_an_ungrantable_op() {
        for class in OpClass::ALL {
            let members: Vec<&str> = class.members().collect();
            assert!(!members.is_empty(), "{} has no member", class.name());
            for op in &members {
                let e = for_op(op).unwrap_or_else(|| panic!("{op} is no op of any tool"));
                assert!(e.grantable && !e.operator_ops.contains(op), "{op}");
                assert!(!e.is_admin(), "{op}");
                assert!(OpKey::parse(op).is_ok(), "{op}");
            }
            for e in TOOL_OPS {
                for op in e.ops {
                    if !e.grantable || e.operator_ops.contains(op) {
                        assert!(
                            !class.contains(op),
                            "{} reaches the ungrantable {op}",
                            class.name()
                        );
                    }
                }
            }
        }
        // Operator-only reads are in no class.
        for op in ["describe.dataset", "docker.volume_ls", "secret.check"] {
            assert!(!OpClass::Read.contains(op), "{op}");
        }
    }

    /// A class is spelled `@name`; a bare or unknown name is no class.
    #[test]
    fn a_class_parses_from_its_spelling_only() {
        assert_eq!(OpClass::parse("@read"), Some(OpClass::Read));
        assert_eq!(OpClass::parse("read"), None);
        assert_eq!(OpClass::parse("@write"), None);
        assert_eq!(OpClass::parse("@read "), None);
        for class in OpClass::ALL {
            assert_eq!(OpClass::parse(class.name()), Some(*class));
        }
    }
}
