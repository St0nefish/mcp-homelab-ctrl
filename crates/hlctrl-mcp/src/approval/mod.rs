//! Approval for admin calls: the server decides that a call needs the
//! human, and asks through the client's gate.
//!
//! - **Who:** admin (operator) principals only. A grant's call never
//!   prompts: tenants are refused by authz and the helper instead, and keep
//!   their per-grant approval flags ([`crate::grants::GrantSpec::advertises_approval`]).
//! - **Which calls:** per tool, a [`ToolMode`] from `server.yaml`
//!   `approval.tools` over [`DEFAULT_MODES`]. `always` asks on every call;
//!   `dynamic` only when a trigger fires (`exec_privileged`, `self_target`,
//!   `secret_delete`, `dataset_props`, `root_itself`, `write_unlisted_path`,
//!   `write_unlisted_dataset`,
//!   and for compose content the items a dry run reports that nothing
//!   established yet: [`content`], [`triggers`]); `never` never asks.
//! - **One call, one prompt:** a call's gate points gather their reasons
//!   ([`CallCtx`]) and the call asks once, for all of them, before it acts:
//!   the target resolution of a tool runs gathering ([`deferring`],
//!   [`crate::HomelabServer::gathered`]) and the call asks where it settles
//!   (the end of its resolution, a compose-file write's render, a compose
//!   op's dry run). An approval covers exactly the reasons it listed; a
//!   reason it did not list is asked, never let through.
//! - **The flag (F7):** an `always` tool keeps `anthropic/requiresUserInteraction`
//!   and gets no server gate when the session gate is `approve_tool`, or is
//!   `elicitation` chosen by `auto` for a client whose `clientInfo.name` is in
//!   `honours_flag`: the client already asks, and the server would only ask
//!   twice. Otherwise the flag is stripped and the server gates the call. A
//!   tool whose handler can find a reason of its own ([`HANDLER_GATED`])
//!   never carries the flag: the server asks once for the `always` reason
//!   and the others together, so the client's flag prompt never comes on
//!   top of the server's.
//! - **No usable gate:** `approval.gate.unavailable` decides, by why the
//!   call asks: `always` for a call whose reasons hold its tool's `always`,
//!   `dynamic` for one only a trigger made ask (D17). `allow` runs the call
//!   unasked, with an audit row `no_gate_available` listing the reasons and
//!   an `approval_warning` in the result; `refuse` answers
//!   `approval_unavailable`. The defaults are `dynamic: allow` and
//!   `always: refuse`, so an irreversible `always` tool never runs unasked
//!   unless the file says so.
//! - **Gates:** [`gate::select`]. The server holds no session and cannot
//!   send the client a request, so a gate that asks holds the call
//!   ([`pending`]). `elicitation` returns the ask as an `InputRequiredResult`
//!   the client retries with the answer ([`elicit`]); `approve_tool` answers
//!   `approval_required`, and `homelab_approve {approval_id, summary}`
//!   (flagged, listed only where the gate is `approve_tool`) replays it once
//!   its summary matches; `link` is not served yet, so a `link` client has no
//!   usable gate. A refusal never falls through to another gate. Where
//!   `auto` chose elicitation for a client in `honours_flag`, each ask
//!   chooses between the two (D20, [`gate::Selected::for_summary`]):
//!   elicitation when the whole summary fits the client's dialog, else
//!   `approve_tool`. A forced gate stays forced. A hold is taken only
//!   through the gate that made it. An explicit decline, cancel or
//!   `not_approved` is final.
//! - **Summary mismatch:** a `homelab_approve` whose summary differs
//!   answers `approval_mismatch` with the stored summary in its data, and
//!   the call stays held for [`pending::MAX_MISMATCHES`] such answers; the
//!   next one discards it (`approval_stale`). Only the stored text is ever
//!   accepted, and the human approves on the `homelab_approve` call's own
//!   prompt, which shows what the agent sent: a retry with the returned
//!   text shows the human exactly what the server runs. `none`
//!   (D19) asks nothing: a call that would ask runs, with an audit row
//!   `approved_upstream` naming the client, and its content items are
//!   recorded as approved; only `approval.gate.clients.<client_id>` (the
//!   verified OAuth client) or `approval.gate.static_token` selects it,
//!   never `default`, a grant or the self-declared `clientInfo.name`
//!   ([`gate::select_for`]). A `none` session lists no `homelab_approve`
//!   and no tool flagged.
//! - **Replay:** the replayed call runs again from the top (it re-resolves
//!   its target) inside [`CallCtx::pre_approved`]; the gate it reaches must
//!   ask exactly what was approved ([`ApprovalRequest::digest`]), else
//!   `approval_stale`. An elicitation's retry is the same: its `requestState`
//!   is the held call's id, taken once for the caller that was asked and only
//!   for the same tool and arguments ([`crate::HomelabServer::take_answered`]).
//! - **Proposal capture:** a call in [`ProposalMode::Capture`] (a grant's
//!   proposal step, dispatched by the server itself, `crate::proposals`)
//!   asks no one and never acts. Each authorization it makes gathers the
//!   target it admitted ([`capture_authorized`]); at its *first* settle point
//!   (`settle_approval`, `require_approval` outside a gathering scope, or the
//!   top of any `approve_*` gate point, [`crate::HomelabServer::capture_point`])
//!   what it gathered goes to the sink and the call stops with
//!   `HlError::ProposalCaptured`, before the tool's mode, the principal or a
//!   gate is looked at; nothing is authorized or settled after it. Only the
//!   handler-gated tools of [`PROPOSABLE`] are captured, each of which settles
//!   before its first node mutation. The digest of a capture is that request's
//!   ([`ApprovalRequest::digest`]), so a replay must judge it at the same first
//!   settle point.
//! - **Proposal replay:** a call in [`ProposalMode::Replay`] (a step of a
//!   proposal the owner approved, dispatched by `crate::proposals::executor`
//!   as the grant that proposed it) runs the same code from the top, so it
//!   re-resolves its target against the world as it is now. It gathers as a
//!   capture does, and at the same first settle point it judges the digest
//!   of what it gathered (the call's arguments when nothing was, as in a
//!   capture) against the one the step captured, raw: neither the tool's
//!   mode nor a summary fit is applied, since the capture applied neither. A
//!   match lets the call go on, and from then on it is an ordinary grant
//!   call; a drift stops it with `approval_stale` before it acts, and every
//!   later settle point or authorization of the call is refused the same way
//!   ([`ReplaySink::verdict`]).
//! - **Audit:** a row per approval asked, approved, declined, expired,
//!   stale, mismatched, unavailable, let through with no gate
//!   (`no_gate_available`) or approved upstream (`approved_upstream`, gate
//!   `none`; op `approval`), beside the call's own.

pub mod config;
pub mod content;
pub mod elicit;
pub mod gate;
pub mod pending;
pub mod summary;
pub mod triggers;

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hlctrl_core::HlError;
use rmcp::model::{CallToolRequestParams, InputRequiredResult};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::principal::Principal;
pub use config::{GateKind, ToolMode};
use gate::{Selected, SessionView};

/// The tool that runs a call the `approve_tool` gate holds.
pub const APPROVE_TOOL: &str = "homelab_approve";

/// The tools whose handler can find a reason to ask of its own (a trigger),
/// so `call_tool` does not gate them up front: the handler asks once, its
/// `always` reason with the rest, where it settles. They never carry the
/// approval flag (F7), which would make the client ask beside the server.
/// Every path of these handlers settles before it acts.
pub const HANDLER_GATED: &[&str] = &[
    "homelab_docker_exec",
    "homelab_docker_copy_in",
    "homelab_compose_run",
    "homelab_job_start",
    "homelab_job_remove",
    "homelab_compose",
    "homelab_compose_remove",
    "homelab_file_edit",
    "homelab_file_write",
    "homelab_file_attrs",
    "homelab_file_remove",
    "homelab_file_rename",
    "homelab_secret_set",
    "homelab_secret_generate",
    "homelab_secret_copy",
    "homelab_secret_delete",
    "homelab_secret_wire",
    "homelab_docker_volume_remove",
    "homelab_dataset_create",
    "homelab_project_route",
    "homelab_project_create",
    "homelab_service_create",
    "homelab_service_update",
    "homelab_service_remove",
    "homelab_project_teardown",
    "homelab_project_rename",
    "homelab_compose_baseline_set",
    "homelab_compose_baseline_add",
    "homelab_compose_baseline_remove",
    "homelab_k3s_apply",
    "homelab_k3s_scale",
    "homelab_k3s_remove",
    "homelab_k3s_exec",
    "homelab_k3s_copy_in",
    "homelab_k3s_pull",
    "homelab_k3s_create",
    "homelab_k3s_build",
    "homelab_k3s_job_start",
    "homelab_k3s_job_remove",
];

/// Every tool's compiled-in mode: every tool flagged before the server
/// gated anything, plus `homelab_dataset_share`, is `always`; the tools a
/// trigger can fire for are `dynamic`; the rest `never`.
pub const DEFAULT_MODES: &[(&str, ToolMode)] = {
    use ToolMode::{Always, Dynamic, Never};
    &[
        ("homelab_which", Never),
        ("homelab_describe", Never),
        ("homelab_status", Never),
        ("homelab_nodes", Never),
        ("homelab_check", Never),
        ("homelab_logs", Never),
        ("homelab_inspect", Never),
        ("homelab_compose", Dynamic),
        ("homelab_compose_remove", Always),
        ("homelab_compose_baseline", Never),
        ("homelab_compose_baseline_set", Always),
        ("homelab_compose_baseline_add", Always),
        ("homelab_compose_baseline_remove", Always),
        ("homelab_compose_standards", Never),
        ("homelab_file_read", Never),
        ("homelab_file_edit", Dynamic),
        ("homelab_file_write", Dynamic),
        ("homelab_file_attrs", Dynamic),
        ("homelab_file_remove", Always),
        ("homelab_file_rename", Dynamic),
        ("homelab_secret_list", Never),
        ("homelab_secret_set", Always),
        ("homelab_secret_check", Never),
        ("homelab_secret_generate", Dynamic),
        ("homelab_secret_copy", Dynamic),
        ("homelab_secret_delete", Dynamic),
        ("homelab_secret_wire", Dynamic),
        ("homelab_dataset_list", Never),
        ("homelab_dataset_destroy_preflight", Never),
        ("homelab_dataset_destroy", Always),
        ("homelab_dataset_create", Dynamic),
        ("homelab_dataset_set", Always),
        ("homelab_dataset_share", Always),
        ("homelab_sanoid_get", Never),
        ("homelab_sanoid_set", Always),
        ("homelab_sanoid_remove", Always),
        ("homelab_dataset_rollback", Always),
        ("homelab_snapshot_list", Never),
        ("homelab_dataset_diff", Never),
        ("homelab_snapshot_create", Never),
        ("homelab_snapshot_destroy", Always),
        ("homelab_docker_usage", Never),
        ("homelab_node_stats", Never),
        ("homelab_docker_image_prune", Always),
        ("homelab_dataset_for_path", Never),
        ("homelab_docker_volumes", Never),
        ("homelab_docker_volume_remove", Always),
        ("homelab_helper_status", Never),
        ("homelab_helper_update", Always),
        ("homelab_docker_exec", Dynamic),
        ("homelab_docker_copy_in", Dynamic),
        ("homelab_compose_run", Dynamic),
        ("homelab_job_start", Dynamic),
        ("homelab_job_status", Never),
        ("homelab_job_remove", Always),
        ("homelab_k3s_diff", Never),
        ("homelab_k3s_apply", Dynamic),
        ("homelab_k3s_scale", Dynamic),
        ("homelab_k3s_remove", Always),
        ("homelab_k3s_exec", Dynamic),
        ("homelab_k3s_copy_in", Dynamic),
        ("homelab_k3s_pull", Dynamic),
        ("homelab_k3s_create", Dynamic),
        ("homelab_k3s_build", Dynamic),
        ("homelab_k3s_job_start", Dynamic),
        ("homelab_k3s_job_status", Never),
        ("homelab_k3s_job_remove", Always),
        ("homelab_lock_status", Never),
        ("homelab_changelog_list", Never),
        ("homelab_changelog_search", Never),
        ("homelab_changelog_add", Never),
        ("homelab_usage", Never),
        ("homelab_infra_issue_file", Never),
        ("homelab_infra_issue_search", Never),
        ("homelab_report_status", Never),
        ("homelab_propose", Never),
        ("homelab_proposal_list", Never),
        ("homelab_proposal_get", Never),
        ("homelab_proposal_sync", Never),
        ("homelab_proposal_resolve", Never),
        ("homelab_proposal_search", Never),
        ("homelab_grant_create", Always),
        ("homelab_grant_list", Never),
        ("homelab_grant_show", Never),
        ("homelab_grant_revoke", Always),
        ("homelab_grant_extend", Always),
        ("homelab_grant_update", Always),
        ("homelab_grant_schema", Never),
        ("homelab_grant_validate", Never),
        ("homelab_audit_list", Never),
        ("homelab_project_route", Dynamic),
        ("homelab_project_create", Dynamic),
        ("homelab_service_create", Dynamic),
        ("homelab_service_update", Dynamic),
        ("homelab_service_list", Never),
        ("homelab_service_remove", Always),
        ("homelab_project_teardown", Always),
        ("homelab_project_rename", Always),
        ("homelab_drift", Never),
        (APPROVE_TOOL, Never),
    ]
};

/// `tool`'s compiled-in mode; `never` for a name the table lacks.
pub fn default_mode(tool: &str) -> ToolMode {
    DEFAULT_MODES
        .iter()
        .find(|(t, _)| *t == tool)
        .map_or(ToolMode::Never, |(_, m)| *m)
}

/// Why a call asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// The tool's mode is `always`.
    AlwaysTool,
    /// `exec_privileged`: the command runs in a privileged container.
    ExecPrivileged { container: String },
    /// `self_target`: the call acts on this server's own compose project;
    /// `what` says how, in the server's words.
    SelfTarget { what: String },
    /// `new_network`, `new_bind`, `elevated`, `other`: compose items the
    /// render reports that nothing establishes yet ([`triggers::evaluate`]).
    /// Once [`summary::fit`] ran, `items` are exactly the ones its summary
    /// shows in full, and `omitted` counts those left out: they are not
    /// approved, and are asked about again by the next call.
    NewItems {
        items: Vec<hlctrl_priv::proto::docker_ops::RenderItem>,
        omitted: usize,
    },
    /// `root_itself`: the call changes policy root `path` itself.
    RootItself { path: String },
    /// `write_unlisted_path`: the call writes `path`, which no
    /// `fs.allow_paths` entry of the node covers: an absolute path outside
    /// every policy root, or a path in a root the entries leave out (a data
    /// root).
    WriteUnlistedPath { path: String },
    /// `write_unlisted_dataset`: the call creates `dataset`, which no
    /// `fs.allow_datasets` entry of the node covers.
    WriteUnlistedDataset { dataset: String },
    /// `secret_delete`: the call deletes `secret` (a secret file's name, or
    /// one key of an env file) of `project`; only its `pre-` snapshot
    /// brings it back.
    SecretDelete { project: String, secret: String },
    /// `dataset_props`: the create gives `dataset` the properties `props` (each
    /// `name=value`), which a tenant could not set.
    DatasetProps { dataset: String, props: Vec<String> },
    /// A project lifecycle call (`homelab_project_*`): every step it runs,
    /// in order, so the one prompt shows all of it. Added whenever another
    /// reason fires or the tool is `always`; never on its own.
    LifecycleSteps { op: String, steps: Vec<String> },
    /// `rp_change`: the call adds (or removes) reverse-proxy network
    /// `network` on `node`'s traefik, which recreates traefik.
    RpChange {
        node: String,
        network: String,
        add: bool,
    },
    /// `baseline_change`: the call changes the baseline (the ceiling a
    /// tenant may work up to) of `service` of `project` (`None`: the
    /// project's own items): it drops `removed` from it and/or moves the
    /// service's definition pin (`repinned`). The items it adds are asked
    /// with it as [`Reason::NewItems`].
    BaselineChange {
        project: String,
        service: Option<String>,
        removed: Vec<hlctrl_priv::proto::docker_ops::BaselineItemView>,
        repinned: bool,
    },
    /// `k3s_delete`: the call deletes these objects from `node`'s k3s (as
    /// `<Kind> <namespace>/<name>`).
    K3sDelete { node: String, objects: Vec<String> },
    /// `runs_on_k3s`: the call starts compose project `project` on `node`,
    /// where k3s already runs `workloads` under that name.
    RunsOnK3s {
        node: String,
        project: String,
        workloads: Vec<String>,
    },
    /// `runs_in_compose`: the call starts in k3s on `node` what compose
    /// already runs, as `projects`.
    RunsInCompose { node: String, projects: Vec<String> },
}

impl Reason {
    /// The reason's kind, as the audit row and the digest name it.
    pub const fn kind(&self) -> &'static str {
        match self {
            Reason::AlwaysTool => "always_tool",
            Reason::ExecPrivileged { .. } => "exec_privileged",
            Reason::SelfTarget { .. } => "self_target",
            Reason::NewItems { .. } => "new_items",
            Reason::RootItself { .. } => "root_itself",
            Reason::WriteUnlistedPath { .. } => "write_unlisted_path",
            Reason::WriteUnlistedDataset { .. } => "write_unlisted_dataset",
            Reason::SecretDelete { .. } => "secret_delete",
            Reason::DatasetProps { .. } => "dataset_props",
            Reason::LifecycleSteps { .. } => "lifecycle_steps",
            Reason::RpChange { .. } => "rp_change",
            Reason::BaselineChange { .. } => "baseline_change",
            Reason::K3sDelete { .. } => "k3s_delete",
            Reason::RunsOnK3s { .. } => "runs_on_k3s",
            Reason::RunsInCompose { .. } => "runs_in_compose",
        }
    }

    fn as_json(&self) -> Value {
        match self {
            Reason::AlwaysTool => json!({"kind": self.kind()}),
            Reason::ExecPrivileged { container } => {
                json!({"kind": self.kind(), "container": container})
            }
            Reason::SelfTarget { what } => json!({"kind": self.kind(), "what": what}),
            Reason::NewItems { items, omitted } => {
                json!({"kind": self.kind(), "items": items, "omitted": omitted})
            }
            Reason::RootItself { path } | Reason::WriteUnlistedPath { path } => {
                json!({"kind": self.kind(), "path": path})
            }
            Reason::WriteUnlistedDataset { dataset } => {
                json!({"kind": self.kind(), "dataset": dataset})
            }
            Reason::SecretDelete { project, secret } => {
                json!({"kind": self.kind(), "project": project, "secret": secret})
            }
            Reason::DatasetProps { dataset, props } => {
                json!({"kind": self.kind(), "dataset": dataset, "props": props})
            }
            Reason::LifecycleSteps { op, steps } => {
                json!({"kind": self.kind(), "op": op, "steps": steps})
            }
            Reason::RpChange { node, network, add } => {
                json!({"kind": self.kind(), "node": node, "network": network, "add": add})
            }
            Reason::BaselineChange {
                project,
                service,
                removed,
                repinned,
            } => json!({"kind": self.kind(), "project": project, "service": service,
                        "removed": removed, "repinned": repinned}),
            Reason::K3sDelete { node, objects } => {
                json!({"kind": self.kind(), "node": node, "objects": objects})
            }
            Reason::RunsOnK3s {
                node,
                project,
                workloads,
            } => json!({"kind": self.kind(), "node": node, "project": project,
                        "workloads": workloads}),
            Reason::RunsInCompose { node, projects } => {
                json!({"kind": self.kind(), "node": node, "projects": projects})
            }
        }
    }
}

/// What a call asks approval for.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalRequest {
    pub tool: String,
    pub op: String,
    /// What the summary calls [`Self::target`] (`Arguments`, `Target`).
    pub target_label: &'static str,
    /// What the call acts on, as the server resolved it.
    pub target: Map<String, Value>,
    pub reasons: Vec<Reason>,
}

/// `v` with every object's keys sorted, so equal values serialize equally.
fn canonical(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), canonical(&m[k])))
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

impl ApprovalRequest {
    /// The up-front request of an `always` tool: its op keys and the call's
    /// arguments as given.
    pub fn always(tool: &str, arguments: Option<&Map<String, Value>>) -> Self {
        Self {
            tool: tool.to_string(),
            op: crate::ops::for_tool(tool).map_or_else(String::new, |e| e.ops.join(",")),
            target_label: ARGUMENTS,
            target: arguments.cloned().unwrap_or_default(),
            reasons: Vec::new(),
        }
    }

    /// `sha256:<hex>` of the request's canonical JSON: what an approval
    /// approved, compared when the approved call replays.
    pub fn digest(&self) -> String {
        let reasons: Vec<Value> = self.reasons.iter().map(Reason::as_json).collect();
        let v = canonical(&json!({
            "tool": self.tool,
            "op": self.op,
            "target": self.target,
            "reasons": reasons,
        }));
        format!("sha256:{}", hex::encode(Sha256::digest(v.to_string())))
    }

    fn reason_kinds(&self) -> Vec<&'static str> {
        self.reasons.iter().map(Reason::kind).collect()
    }

    /// Fold `other`, a later gate point of the same call, into this one
    /// request: its ops and reasons are added (each once), and its target
    /// keys merged; a key both name with different values holds both. A
    /// resolved target replaces the arguments as given.
    fn merge(&mut self, other: ApprovalRequest) {
        for op in other.op.split(',').filter(|o| !o.is_empty()) {
            if !self.op.split(',').any(|o| o == op) {
                if !self.op.is_empty() {
                    self.op.push(',');
                }
                self.op.push_str(op);
            }
        }
        for r in other.reasons {
            if !self.reasons.contains(&r) {
                self.reasons.push(r);
            }
        }
        if other.target.is_empty()
            || other.target_label == ARGUMENTS && self.target_label != ARGUMENTS
        {
            return;
        }
        if self.target_label == ARGUMENTS && other.target_label != ARGUMENTS {
            self.target = Map::new();
            self.target_label = other.target_label;
        }
        for (k, v) in other.target {
            match self.target.get_mut(&k) {
                None => {
                    self.target.insert(k, v);
                }
                Some(cur) if *cur == v => {}
                Some(Value::Array(both)) if both.len() > 1 && !both.contains(&v) => both.push(v),
                Some(Value::Array(both)) if both.contains(&v) => {}
                Some(cur) => *cur = json!([cur.take(), v]),
            }
        }
    }
}

/// The label of a target that is the call's arguments as given.
const ARGUMENTS: &str = "Arguments";

/// The approval a replayed call runs under: the held call's id and digest,
/// and the gate that asked (`approve_tool` for `homelab_approve`,
/// `elicitation` for a 2026-07-28 retry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreApproved {
    pub approval_id: String,
    pub digest: String,
    pub gate: GateKind,
}

/// A call that ran unasked because no gate could ask in its session
/// (`approval.gate.unavailable`, the key that applied set to `allow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unasked {
    /// Why no gate could ask (`link_unavailable`, `no_subject`).
    pub why: &'static str,
    /// The `approval.gate.unavailable` key that let it run.
    pub key: &'static str,
    /// The reasons it would have asked about.
    pub reasons: Vec<&'static str>,
}

impl Unasked {
    /// The result's `approval_warning`.
    pub fn warning(&self) -> String {
        format!(
            "the owner was not asked: no approval gate can ask in this session ({}), so the \
             call ran unasked under {}: allow (it would have asked about: {})",
            self.why,
            self.key,
            self.reasons.join(", ")
        )
    }
}

/// The tools a grant may name as a proposal step (`homelab_propose`). Each
/// is handler-gated ([`HANDLER_GATED`]), so its call resolves and authorizes
/// its target inside the handler and settles ([`crate::HomelabServer::settle_approval`],
/// or one of the `approve_*` gate points) before it acts: a capture stops it
/// there. Each was checked to reach such a point on every path before its
/// first node mutation, and `crates/hlctrl-mcp` tests capture each one
/// against a recording helper and assert nothing mutating was sent. A tool
/// gated up front in `call_tool` is never proposable: its handler would not
/// run, so its target would be neither resolved nor authorized.
pub const PROPOSABLE: &[&str] = &[
    "homelab_compose",
    "homelab_compose_remove",
    "homelab_compose_run",
    "homelab_job_start",
    "homelab_job_remove",
    "homelab_docker_exec",
    "homelab_docker_copy_in",
    "homelab_k3s_apply",
    "homelab_k3s_scale",
    "homelab_k3s_remove",
    "homelab_k3s_exec",
    "homelab_k3s_copy_in",
    "homelab_k3s_pull",
    "homelab_k3s_create",
    "homelab_k3s_build",
    "homelab_k3s_job_start",
    "homelab_k3s_job_remove",
];

/// Whether a grant may name `tool` as a proposal step ([`PROPOSABLE`]).
pub fn proposable(tool: &str) -> bool {
    PROPOSABLE.contains(&tool)
}

/// The read-only preflight ops of the [`PROPOSABLE`] tools. A preflight
/// changes nothing, so it is never propose-only: a grant whose tool is
/// `approval: propose` still calls its preflight directly
/// ([`crate::grants::GrantSpec::proposes_only`]).
pub const PROPOSAL_PREFLIGHT_OPS: &[&str] = &["compose.remove_preflight", "kube.remove_preflight"];

/// Whether `key`, an approval key (a tool, or an op), may be set to
/// `approval: propose`: a [`PROPOSABLE`] tool, or an op that tool performs
/// and changes something. A [`PROPOSAL_PREFLIGHT_OPS`] op is never
/// propose-only, so `propose` on it would do nothing and is refused.
pub fn proposable_key(key: &str) -> bool {
    if PROPOSAL_PREFLIGHT_OPS.contains(&key) {
        return false;
    }
    proposable(crate::ops::current_tool_name(key))
        || crate::ops::for_op(key).is_some_and(|e| proposable(e.tool))
}

/// How a call takes part in a proposal. Set only by this server's own code
/// (the proposal dispatcher, `crate::proposals::dispatch`), as an extension
/// of the request's HTTP parts, which nothing a client sends can write: it
/// is never read from the request's arguments, `_meta` or headers.
#[derive(Clone, Default)]
pub enum ProposalMode {
    /// An ordinary call.
    #[default]
    None,
    /// The call is a proposal step being captured: it resolves and
    /// authorizes its target as usual, and at its first settle point
    /// ([`crate::HomelabServer::settle_approval`], or [`crate::HomelabServer::require_approval`]
    /// outside a gathering scope) it hands what it gathered to the sink and
    /// stops with [`HlError::ProposalCaptured`], before it acts.
    Capture(Arc<CaptureSink>),
    /// The call is a step of a proposal the owner approved, replayed under
    /// the grant that proposed it ([`ReplaySink`]): a propose-only op is
    /// admitted, and at its first settle point the digest of what it
    /// resolved to now must equal the one the step captured, else it stops
    /// with [`HlError::ApprovalStale`] before it acts.
    Replay(Arc<ReplaySink>),
}

impl std::fmt::Debug for ProposalMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProposalMode::None => f.write_str("None"),
            ProposalMode::Capture(_) => f.write_str("Capture"),
            ProposalMode::Replay(s) => write!(f, "Replay({}#{})", s.proposal_id, s.step_idx),
        }
    }
}

/// What a replay's digest check found ([`ReplaySink::verdict`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// What the call would do is what the owner approved: it went on.
    Matched,
    /// It differs (`current` is its digest now): the call stopped, nothing
    /// ran.
    Stale { current: String },
}

/// One replayed proposal step: what it must reproduce, who approved it, and
/// what its digest check found.
#[derive(Debug)]
pub struct ReplaySink {
    pub proposal_id: i64,
    pub step_idx: i64,
    /// The digest the step captured when it was proposed.
    pub digest: String,
    /// Who approved the proposal (the audit row's `approver`).
    pub approver: String,
    verdict: Mutex<Option<ReplayVerdict>>,
}

impl ReplaySink {
    pub fn new(proposal_id: i64, step_idx: i64, digest: String, approver: String) -> Self {
        Self {
            proposal_id,
            step_idx,
            digest,
            approver,
            verdict: Mutex::new(None),
        }
    }

    /// What the digest check found; `None` while the call has not reached
    /// its first settle point (or never did).
    pub fn verdict(&self) -> Option<ReplayVerdict> {
        self.verdict
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set(&self, v: ReplayVerdict) {
        *self.verdict.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
    }
}

/// The refusal of a replayed step whose digest drifted.
fn replay_stale() -> HlError {
    HlError::ApprovalStale {
        message: "what this proposal step would do changed since the owner approved it; \
                  nothing ran. Propose it again to be decided again"
            .to_string(),
    }
}

/// Where a captured call leaves what it would have asked.
#[derive(Default)]
pub struct CaptureSink {
    request: Mutex<Option<ApprovalRequest>>,
    /// Some op the call authorized resolved to `approval: propose`
    /// ([`crate::grants::GrantSpec::proposes_only`]).
    proposed: std::sync::atomic::AtomicBool,
}

impl CaptureSink {
    /// What the call would have asked, once it was captured.
    pub fn request(&self) -> Option<ApprovalRequest> {
        self.request
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Whether some op of the call resolved to `approval: propose`.
    pub fn proposed(&self) -> bool {
        self.proposed.load(Ordering::SeqCst)
    }

    pub(crate) fn mark_proposed(&self) {
        self.proposed.store(true, Ordering::SeqCst);
    }

    fn store(&self, req: ApprovalRequest) {
        *self.request.lock().unwrap_or_else(|e| e.into_inner()) = Some(req);
    }
}

/// The proposal mode a request was dispatched in: the [`ProposalMode`]
/// extension of its HTTP parts, which only the proposal dispatcher inserts;
/// [`ProposalMode::None`] for every request that came over the wire.
pub fn mode_from_context(ctx: &rmcp::service::RequestContext<rmcp::RoleServer>) -> ProposalMode {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.extensions.get::<ProposalMode>())
        .cloned()
        .unwrap_or_default()
}

/// The proposal mode of the call being served; [`ProposalMode::None`]
/// outside a call.
pub fn proposal_mode() -> ProposalMode {
    CALL.try_with(|c| c.mode.clone()).unwrap_or_default()
}

/// Why the call being served may authorize and settle nothing more: a
/// capture that was captured ([`HlError::ProposalCaptured`]), or a replay
/// whose digest drifted ([`HlError::ApprovalStale`]). `None` for every other
/// call.
pub fn halted() -> Option<HlError> {
    CALL.try_with(|c| match &c.mode {
        ProposalMode::Capture(_) if c.state().captured => Some(HlError::ProposalCaptured),
        ProposalMode::Replay(s) if matches!(s.verdict(), Some(ReplayVerdict::Stale { .. })) => {
            Some(replay_stale())
        }
        _ => None,
    })
    .ok()
    .flatten()
}

/// In a capture, or a replay before its digest check, gather `op` on
/// `target` (what [`crate::HomelabServer::authorize`] admitted) into the
/// call's one request, so the request names what the call resolved to.
/// Nothing for any other call.
pub(crate) fn capture_authorized(op: &str, target: Value) {
    let _ = CALL.try_with(|c| {
        if !judged_by_proposal(c) {
            return;
        }
        c.gather(ApprovalRequest {
            tool: c.request.name.to_string(),
            op: op.to_string(),
            target_label: "Target",
            target: match target {
                Value::Object(m) => m,
                other => {
                    let mut m = Map::new();
                    m.insert("targets".to_string(), other);
                    m
                }
            },
            reasons: Vec::new(),
        });
    });
}

/// Whether the settle points of `c` are a proposal's ([`proposal_settle`]):
/// a capture, or a replay whose digest check has not passed. A replay that
/// passed it is an ordinary grant call from then on.
fn judged_by_proposal(c: &CallCtx) -> bool {
    match &c.mode {
        ProposalMode::None => false,
        ProposalMode::Capture(_) => true,
        ProposalMode::Replay(s) => s.verdict() != Some(ReplayVerdict::Matched),
    }
}

/// The call being served, when its settle points are a proposal's
/// ([`judged_by_proposal`]).
fn capture_ctx() -> Option<Arc<CallCtx>> {
    CALL.try_with(Arc::clone)
        .ok()
        .filter(|c| judged_by_proposal(c))
}

/// A proposal call's settle point. Inside a gathering scope the call goes on
/// gathering (a scope must not act). Outside one, the request is what was
/// gathered (the call's arguments when nothing was):
///
/// - a capture hands it to the sink and stops with
///   [`HlError::ProposalCaptured`]; a call already captured stops again;
/// - a replay compares its digest with the one the step captured: a match
///   lets the call go on (and its later settle points are a grant's), a
///   drift stops it with [`HlError::ApprovalStale`], again at every later
///   settle point.
fn capture_settle(ctx: &CallCtx) -> Result<(), HlError> {
    match &ctx.mode {
        ProposalMode::None => Ok(()),
        ProposalMode::Capture(sink) => {
            let mut st = ctx.state();
            if st.captured {
                return Err(HlError::ProposalCaptured);
            }
            if ctx.gathering.load(Ordering::SeqCst) > 0 {
                return Ok(());
            }
            let req = st.pending.take().unwrap_or_else(|| {
                ApprovalRequest::always(&ctx.request.name, ctx.request.arguments.as_ref())
            });
            sink.store(req);
            st.captured = true;
            Err(HlError::ProposalCaptured)
        }
        ProposalMode::Replay(sink) => {
            match sink.verdict() {
                Some(ReplayVerdict::Matched) => return Ok(()),
                Some(ReplayVerdict::Stale { .. }) => return Err(replay_stale()),
                None => {}
            }
            if ctx.gathering.load(Ordering::SeqCst) > 0 {
                return Ok(());
            }
            let req = ctx.state().pending.take().unwrap_or_else(|| {
                ApprovalRequest::always(&ctx.request.name, ctx.request.arguments.as_ref())
            });
            let current = req.digest();
            if current == sink.digest {
                sink.set(ReplayVerdict::Matched);
                Ok(())
            } else {
                tracing::warn!(
                    proposal_id = sink.proposal_id,
                    step = sink.step_idx,
                    tool = %ctx.request.name,
                    approved = %sink.digest,
                    current = %current,
                    "a replayed proposal step drifted from what was approved; it did not run"
                );
                sink.set(ReplayVerdict::Stale { current });
                Err(replay_stale())
            }
        }
    }
}

/// What the call being served gathered and was answered.
#[derive(Default)]
struct CallState {
    /// The reasons gathered and not asked yet, as one request.
    pending: Option<ApprovalRequest>,
    /// The reasons an answer of this call covers: approved, or let through
    /// with no usable gate. A later gate point with one of them does not
    /// ask it again; one with another reason asks.
    covered: Vec<Reason>,
    /// The replay's approval was spent on an ask of this call.
    pre_spent: bool,
    unasked: Option<Unasked>,
    /// What the call's prompt also says ([`notice`]).
    notice: Option<summary::Notice>,
    /// The ask a 2026-07-28 call returns in place of its result: its gate
    /// held the call and unwound the handler.
    input_required: Option<InputRequiredResult>,
    /// A capture's request went to its sink: every later gate point and
    /// authorization of the call is refused.
    captured: bool,
}

/// The call being served, as the gates need it.
pub struct CallCtx {
    pub view: SessionView,
    /// The call as received, held by the gate that asks.
    pub request: CallToolRequestParams,
    pub pre_approved: Option<PreApproved>,
    /// How the call takes part in a proposal ([`ProposalMode`]).
    pub mode: ProposalMode,
    /// How many gathering scopes ([`deferring`]) are open: a gate point
    /// inside one gathers its reasons instead of asking.
    gathering: AtomicUsize,
    state: Mutex<CallState>,
    /// Test hook: the answers the human gives, in turn, to the asks of this
    /// call. An ask is held as in service, and the answer is then taken in
    /// place as a retry's is ([`HomelabServer::take_answered`]), so a test
    /// can run an approved or declined call in one handler run.
    #[cfg(test)]
    scripted: Mutex<std::collections::VecDeque<elicit::Answer>>,
    /// Test hook: the summaries of the elicitation asks of this call.
    #[cfg(test)]
    asked: Mutex<Vec<String>>,
}

impl CallCtx {
    pub fn new(
        view: SessionView,
        request: CallToolRequestParams,
        pre_approved: Option<PreApproved>,
    ) -> Self {
        Self {
            view,
            request,
            pre_approved,
            mode: ProposalMode::None,
            gathering: AtomicUsize::new(0),
            state: Mutex::new(CallState::default()),
            #[cfg(test)]
            scripted: Mutex::default(),
            #[cfg(test)]
            asked: Mutex::default(),
        }
    }

    /// This call in proposal mode `mode`.
    pub fn with_mode(mut self, mode: ProposalMode) -> Self {
        self.mode = mode;
        self
    }

    /// Whether this call was captured as a proposal step (and so did not
    /// run).
    pub fn was_captured(&self) -> bool {
        self.state().captured
    }

    /// Test hook: the human answers the asks of this call with `answers`.
    #[cfg(test)]
    pub fn answering(self, answers: &[elicit::Answer]) -> Self {
        *self.scripted.lock().unwrap() = answers.iter().copied().collect();
        self
    }

    /// Test hook: the summaries of the elicitation asks of this call.
    #[cfg(test)]
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// The ask the call's gate returned in place of running, if it did: the
    /// `InputRequiredResult` to answer the request with.
    pub fn take_input_required(&self) -> Option<InputRequiredResult> {
        self.state().input_required.take()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, CallState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Fold `req` into what the call has to ask, without the reasons an
    /// answer of it already covers.
    fn gather(&self, mut req: ApprovalRequest) {
        let mut st = self.state();
        req.reasons.retain(|r| !st.covered.contains(r));
        match &mut st.pending {
            Some(p) => p.merge(req),
            None => st.pending = Some(req),
        }
    }

    /// The call ran unasked: what its result warns about.
    pub fn unasked(&self) -> Option<Unasked> {
        self.state().unasked.clone()
    }

    /// The reasons gathered and never asked: none once the call settled.
    pub fn unsettled(&self) -> Vec<&'static str> {
        self.state()
            .pending
            .as_ref()
            .map(ApprovalRequest::reason_kinds)
            .unwrap_or_default()
    }
}

/// The `ElicitResult` of a test hook's scripted `answer`.
#[cfg(test)]
fn answer_json(answer: elicit::Answer) -> Value {
    use elicit::Answer::*;
    match answer {
        Approved => json!({"action": "accept", "content": {"approve": true}}),
        NotApproved => json!({"action": "accept", "content": {"approve": false}}),
        Declined => json!({"action": "decline"}),
        Cancelled => json!({"action": "cancel"}),
        NoContent => json!({"action": "accept"}),
        Failed => json!({"action": "unknown-action"}),
    }
}

tokio::task_local! {
    static CALL: Arc<CallCtx>;
}

/// Run `fut` as the call `ctx` describes.
pub async fn scope<F: Future>(ctx: Arc<CallCtx>, fut: F) -> F::Output {
    CALL.scope(ctx, fut).await
}

/// Closes a gathering scope however its future ends.
struct Gathering(Arc<CallCtx>);

impl Drop for Gathering {
    fn drop(&mut self) {
        self.0.gathering.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Run `fut` gathering: a gate point inside it adds its reasons to the
/// call's one request instead of asking. The caller settles afterwards
/// ([`crate::HomelabServer::settle_approval`], or a later gate point
/// outside any scope), before it acts. `fut` must not act on a node.
pub async fn deferring<F: Future>(fut: F) -> F::Output {
    let _open = CALL.try_with(Arc::clone).ok().map(|c| {
        c.gathering.fetch_add(1, Ordering::SeqCst);
        Gathering(c)
    });
    fut.await
}

/// Have the prompt of the call being served, if it asks at all, also show
/// `notice` (`None`: nothing). It is no reason to ask, and the approval does
/// not cover it: it stays out of the digest, so a notice that reads
/// otherwise when the approved call replays (a container that came or went, a
/// read that failed) makes nothing stale.
pub fn notice(notice: Option<summary::Notice>) {
    let _ = CALL.try_with(|c| c.state().notice = notice);
}

/// The result's `approval_warning` when the call ran unasked.
pub fn warn_result(ctx: &CallCtx, r: &mut rmcp::model::CallToolResult) {
    let Some(unasked) = ctx.unasked() else {
        return;
    };
    let Some(Value::Object(body)) = r.structured_content.as_mut() else {
        return;
    };
    body.insert("approval_warning".to_string(), json!(unasked.warning()));
    let text = Value::Object(body.clone()).to_string();
    r.content = vec![rmcp::model::ContentBlock::text(text)];
}

/// Of `items`, the ones an answer of the call being served approved: each
/// listed in full by a covered [`Reason::NewItems`]. An item the summary
/// left out is not, so it is not recorded and asks again; none outside a
/// call.
pub fn approved_items(
    items: Vec<hlctrl_priv::proto::docker_ops::RenderItem>,
) -> Vec<hlctrl_priv::proto::docker_ops::RenderItem> {
    CALL.try_with(|c| {
        let st = c.state();
        items
            .into_iter()
            .filter(|i| {
                st.covered.iter().any(
                    |r| matches!(r, Reason::NewItems { items: shown, .. } if shown.contains(i)),
                )
            })
            .collect()
    })
    .unwrap_or_default()
}

/// The tool of the call being served (the held call's, on a replay);
/// `None` outside a call.
pub fn current_tool() -> Option<String> {
    CALL.try_with(|c| c.request.name.to_string()).ok()
}

/// Whether, in a session with gate `selected`, the client's own approval
/// flag stands for the server's gate on an `always` tool (F7).
pub fn flag_carries(selected: &Selected, view: &SessionView, cfg: &config::GateSection) -> bool {
    match selected.kind {
        GateKind::ApproveTool => true,
        GateKind::Elicitation => {
            selected.source == gate::GateSource::Auto && gate::honours_flag(view, cfg)
        }
        GateKind::Link | GateKind::None => false,
    }
}

/// Whether the client's flag stands for the server's gate on `tool`, an
/// `always` tool: [`flag_carries`], and the tool finds no reason of its own
/// ([`HANDLER_GATED`]), so the flag prompt is the call's one prompt.
fn flag_stands_in(
    tool: &str,
    selected: &Selected,
    view: &SessionView,
    cfg: &config::GateSection,
) -> bool {
    !HANDLER_GATED.contains(&tool) && flag_carries(selected, view, cfg)
}

/// Whether an operator in a session with gate `selected` is advertised
/// `tool` with the approval flag.
pub fn operator_flag(
    tool: &str,
    cfg: &config::ApprovalSection,
    selected: &Selected,
    view: &SessionView,
) -> bool {
    if tool == APPROVE_TOOL {
        return selected.offers_approve_tool();
    }
    cfg.tool_mode(tool) == ToolMode::Always && flag_stands_in(tool, selected, view, &cfg.gate)
}

/// The key a held call is bound to.
pub fn caller_key(principal: &Principal) -> pending::CallerKey {
    pending::CallerKey {
        audit_name: principal.audit_name(),
        client_id: principal.client_id().map(str::to_owned),
    }
}

fn has_sub(principal: &Principal) -> bool {
    matches!(principal, Principal::Operator { sub: Some(_), .. })
}

/// The identity whose upstream approval a `none` call runs under, as its
/// audit row names it: `client_id <id>` or `static_token`.
fn upstream_identity(principal: &Principal) -> String {
    match principal.client_id() {
        Some(c) => format!("client_id {c}"),
        None => "static_token".to_string(),
    }
}

/// The target of an approval's audit row.
fn audit_target(
    approval_id: Option<&str>,
    gate: Option<GateKind>,
    tool: &str,
    op: &str,
    digest: &str,
    reasons: &[&'static str],
) -> Value {
    let mut v = json!({
        "gate": gate.map(GateKind::as_str),
        "tool": tool,
        "op": op,
        "digest": digest,
        "reasons": reasons,
    });
    if let Some(id) = approval_id {
        v["approval_id"] = json!(id);
    }
    v
}

/// What a gate hands the hold of a call waiting for `homelab_approve`: the
/// ask it is holding, and what the audit row says made it be held.
struct HeldFor<'a> {
    /// The gate that asks: `approve_tool`, or `elicitation` for a call that
    /// returns its ask to a 2026-07-28 client.
    gate: GateKind,
    summary: String,
    digest: &'a str,
    kinds: &'a [&'static str],
    ttl: Duration,
    reason: &'a str,
}

impl crate::HomelabServer {
    /// Write one approval audit row (nothing without a state directory;
    /// tracing logs it either way).
    pub(crate) async fn audit_approval(
        &self,
        principal: &Principal,
        tool: &str,
        target: Value,
        approved: bool,
        reason: String,
    ) {
        tracing::info!(tool, approved, reason = %reason, target = %target, "approval");
        if let Some(audit) = self.audit_log() {
            audit
                .record(crate::audit::AuditRecord::approval(
                    principal, tool, target, approved, reason,
                ))
                .await;
        }
    }

    /// The audit row of a call a `none` session runs unasked: approved,
    /// `approved_upstream (<identity>)`, with the reasons it would have
    /// asked about.
    async fn audit_upstream(&self, principal: &Principal, req: &ApprovalRequest) {
        let mut target = audit_target(
            None,
            Some(GateKind::None),
            &req.tool,
            &req.op,
            &req.digest(),
            &req.reason_kinds(),
        );
        target["client_id"] = json!(principal.client_id());
        self.audit_approval(
            principal,
            &req.tool,
            target,
            true,
            format!("approved_upstream ({})", upstream_identity(principal)),
        )
        .await;
    }

    /// Gather `req` into the call's one request and, unless a gathering
    /// scope is open ([`deferring`]), ask for everything gathered. `Ok`
    /// lets the call go on; every refusal is final for this call.
    pub(crate) async fn require_approval(
        &self,
        principal: &Principal,
        req: ApprovalRequest,
    ) -> Result<(), HlError> {
        // A capture (or a replay not yet checked) gathers whoever the caller
        // is, and is judged at the first settle: before the mode, the
        // principal or a gate is looked at.
        if let Some(ctx) = capture_ctx() {
            ctx.gather(req);
            return capture_settle(&ctx);
        }
        // Tenants never prompt.
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        let policy = self.policy.current();
        let cfg = policy.approval();
        let mode = cfg.tool_mode(&req.tool);
        if mode == ToolMode::Never {
            return Ok(());
        }
        let Ok(ctx) = CALL.try_with(Arc::clone) else {
            let selected = gate::select_for(principal, &SessionView::default(), &cfg.gate);
            let always = mode == ToolMode::Always
                && !flag_stands_in(&req.tool, &selected, &SessionView::default(), &cfg.gate);
            if req.reasons.is_empty() && !always {
                return Ok(());
            }
            let mut req = req;
            if always && !req.reasons.contains(&Reason::AlwaysTool) {
                req.reasons.insert(0, Reason::AlwaysTool);
            }
            if selected.kind == GateKind::None {
                self.audit_upstream(principal, &req).await;
                return Ok(());
            }
            self.audit_approval(
                principal,
                &req.tool,
                audit_target(
                    None,
                    None,
                    &req.tool,
                    &req.op,
                    &req.digest(),
                    &req.reason_kinds(),
                ),
                false,
                "unavailable (no_call)".to_string(),
            )
            .await;
            return Err(HlError::ApprovalUnavailable {
                reason: "no_call",
                message: "this call needs approval and was not made in an MCP tool call that \
                          can be asked"
                    .to_string(),
                config: None,
            });
        };
        ctx.gather(req);
        if ctx.gathering.load(Ordering::SeqCst) > 0 {
            return Ok(());
        }
        self.ask_gathered(principal, &ctx).await
    }

    /// Ask for what the call being served gathered, unless a gathering
    /// scope is still open: where a call settles before it acts. Nothing
    /// to ask outside a call or for a grant.
    pub(crate) async fn settle_approval(&self, principal: &Principal) -> Result<(), HlError> {
        if let Some(ctx) = capture_ctx() {
            return capture_settle(&ctx);
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        let Ok(ctx) = CALL.try_with(Arc::clone) else {
            return Ok(());
        };
        if ctx.gathering.load(Ordering::SeqCst) > 0 {
            return Ok(());
        }
        self.ask_gathered(principal, &ctx).await
    }

    /// In a capture, or a replay not yet checked, a settle point
    /// ([`capture_settle`]): `Some` with what the gate point returns at once
    /// instead of judging anything. Every gate point that would let a grant
    /// (or a `never` mode) through without calling [`Self::require_approval`]
    /// calls this first, so a capture stops there and a replay is checked
    /// there, whatever the caller and the policy. `None` for any other call
    /// (a replay that passed its check included: it is a grant's call).
    pub(crate) fn capture_point(&self) -> Option<Result<(), HlError>> {
        capture_ctx().map(|ctx| capture_settle(&ctx))
    }

    /// `fut` run gathering ([`deferring`]), then settled: a target
    /// resolution's gate points ask once, together, when it ends (or, inside
    /// a caller's own gathering scope, where that caller settles).
    pub(crate) async fn gathered<T>(
        &self,
        principal: &Principal,
        fut: impl Future<Output = Result<T, HlError>>,
    ) -> Result<T, HlError> {
        let out = deferring(fut).await?;
        self.settle_approval(principal).await?;
        Ok(out)
    }

    /// Hold the call and build the `approval_required` to answer with: the
    /// `approve_tool` gate's hold (run by `homelab_approve`) or the
    /// elicitation gate's (run by the retry that carries the answer, which
    /// also returns the ask). Either way the held record is bound to this
    /// caller and the gate that made it, used once, expiring after `ttl`.
    async fn hold_for_approve_tool(
        &self,
        principal: &Principal,
        ctx: &CallCtx,
        req: &ApprovalRequest,
        ask: HeldFor<'_>,
    ) -> HlError {
        let (held, expired) = self.pending.hold(pending::Hold {
            request: ctx.request.clone(),
            caller: caller_key(principal),
            gate: ask.gate,
            digest: ask.digest.to_string(),
            summary: ask.summary.clone(),
            tool: req.tool.clone(),
            reasons: ask.kinds.to_vec(),
            ttl: ask.ttl,
        });
        self.audit_expired(principal, expired).await;
        let target = |id: Option<&str>| {
            audit_target(
                id,
                Some(ask.gate),
                &req.tool,
                &req.op,
                ask.digest,
                ask.kinds,
            )
        };
        match held {
            Ok(p) => {
                self.audit_approval(
                    principal,
                    &req.tool,
                    target(Some(&p.id)),
                    false,
                    ask.reason.to_string(),
                )
                .await;
                // A 2026-07-28 call answers with the ask itself: the client
                // retries it with the human's answer, the held id its
                // `requestState`. The error unwinds the handler before it
                // acts and is never shown.
                if ask.gate == GateKind::Elicitation {
                    ctx.state().input_required = Some(elicit::input_required(&ask.summary, &p.id));
                }
                HlError::ApprovalRequired {
                    approval_id: p.id,
                    summary: ask.summary,
                    gate: ask.gate.as_str(),
                    url: None,
                }
            }
            Err(pending::TooMany) => {
                self.audit_approval(
                    principal,
                    &req.tool,
                    target(None),
                    false,
                    "unavailable (too_many_pending)".to_string(),
                )
                .await;
                HlError::ApprovalUnavailable {
                    reason: "too_many_pending",
                    message: format!(
                        "this caller already holds {} calls waiting for approval; \
                         answer them or let them expire (they last pending_ttl)",
                        pending::MAX_PER_CALLER
                    ),
                    config: None,
                }
            }
        }
    }

    /// Ask, once, for every reason the call gathered (its tool's `always`
    /// reason with them), through the call's gate.
    async fn ask_gathered(&self, principal: &Principal, ctx: &CallCtx) -> Result<(), HlError> {
        let policy = self.policy.current();
        let cfg = policy.approval();
        let selected = gate::select_for(principal, &ctx.view, &cfg.gate);
        let req = {
            let mut st = ctx.state();
            let tool = st
                .pending
                .as_ref()
                .map_or_else(|| ctx.request.name.to_string(), |p| p.tool.clone());
            let mode = cfg.tool_mode(&tool);
            let mut req = st.pending.take();
            if mode == ToolMode::Never {
                return Ok(());
            }
            if mode == ToolMode::Always
                && !flag_stands_in(&tool, &selected, &ctx.view, &cfg.gate)
                && !st.covered.contains(&Reason::AlwaysTool)
            {
                let r = req.get_or_insert_with(|| {
                    ApprovalRequest::always(&tool, ctx.request.arguments.as_ref())
                });
                if !r.reasons.contains(&Reason::AlwaysTool) {
                    r.reasons.insert(0, Reason::AlwaysTool);
                }
            }
            match req {
                Some(r) if !r.reasons.is_empty() => r,
                // Nothing to ask yet: what was gathered (its target) waits
                // for a later gate point.
                other => {
                    st.pending = other;
                    return Ok(());
                }
            }
        };
        // `none`: the caller's approval happened upstream. Nothing is asked
        // and nothing is fitted to a summary no one reads: every reason is
        // covered, so every content item is recorded as approved.
        if selected.kind == GateKind::None {
            self.audit_upstream(principal, &req).await;
            ctx.state().covered.extend(req.reasons);
            return Ok(());
        }
        // The approval covers what the summary shows: the new items it
        // cannot show in full leave the request (an elevated one refuses,
        // as does a request too large to show).
        let mut req = req;
        if let Err(unshowable) = summary::fit(&mut req) {
            self.audit_approval(
                principal,
                &req.tool,
                audit_target(
                    None,
                    Some(selected.kind),
                    &req.tool,
                    &req.op,
                    &req.digest(),
                    &req.reason_kinds(),
                ),
                false,
                format!("unavailable ({})", unshowable.reason()),
            )
            .await;
            return Err(HlError::ApprovalUnavailable {
                reason: unshowable.reason(),
                message: unshowable.message(),
                config: None,
            });
        }
        let digest = req.digest();
        let kinds = req.reason_kinds();
        let covered = |ctx: &CallCtx, req: ApprovalRequest| {
            ctx.state().covered.extend(req.reasons);
        };
        if let Some(pre) = &ctx.pre_approved {
            let target = audit_target(
                Some(&pre.approval_id),
                Some(pre.gate),
                &req.tool,
                &req.op,
                &digest,
                &kinds,
            );
            let spent = std::mem::replace(&mut ctx.state().pre_spent, true);
            if !spent && pre.digest == digest {
                covered(ctx, req);
                return Ok(());
            }
            self.audit_approval(principal, &req.tool, target, false, "stale".to_string())
                .await;
            return Err(HlError::ApprovalStale {
                message: "what the call would do changed since it was approved; nothing ran. \
                          Redo the call to be asked again"
                    .to_string(),
            });
        }
        let gate_kind =
            match selected.usable_by(principal.client_id(), has_sub(principal), &ctx.view) {
                Ok(g) => g,
                Err(u) => {
                    let (setting, key) = cfg
                        .gate
                        .unavailable
                        .for_call(req.reasons.contains(&Reason::AlwaysTool));
                    let allow = setting == config::UnavailableGate::Allow;
                    self.audit_approval(
                        principal,
                        &req.tool,
                        audit_target(
                            None,
                            Some(selected.kind),
                            &req.tool,
                            &req.op,
                            &digest,
                            &kinds,
                        ),
                        allow,
                        if allow {
                            format!("no_gate_available ({})", u.reason)
                        } else {
                            format!("unavailable ({})", u.reason)
                        },
                    )
                    .await;
                    if !allow {
                        return Err(HlError::ApprovalUnavailable {
                            reason: u.reason,
                            message: format!(
                                "{}; or set {key} to allow, to run such calls unasked",
                                u.message
                            ),
                            config: u.config,
                        });
                    }
                    let mut st = ctx.state();
                    let unasked = st.unasked.get_or_insert(Unasked {
                        why: u.reason,
                        key,
                        reasons: Vec::new(),
                    });
                    for k in &kinds {
                        if !unasked.reasons.contains(k) {
                            unasked.reasons.push(k);
                        }
                    }
                    st.covered.extend(req.reasons);
                    return Ok(());
                }
            };
        let notice = ctx.state().notice.clone();
        let summary = summary::build_with(&req, notice.as_ref());
        // D20: a session that can use both gates asks a summary the
        // elicitation dialog cannot show whole through approve_tool.
        let gate_kind = selected.for_summary(gate_kind, &summary, cfg.gate.elicitation_max_lines);
        let ttl = cfg.gate.pending_ttl.duration();
        match gate_kind {
            // The server cannot ask the client: hold the call, return the
            // form as the call's result, and let the retry that carries the
            // answer run it (`take_answered`).
            GateKind::Elicitation => {
                #[cfg(test)]
                ctx.asked.lock().unwrap().push(summary.clone());
                let held = self
                    .hold_for_approve_tool(
                        principal,
                        ctx,
                        &req,
                        HeldFor {
                            gate: GateKind::Elicitation,
                            summary,
                            digest: &digest,
                            kinds: &kinds,
                            ttl,
                            reason: "approval asked (input_required)",
                        },
                    )
                    .await;
                #[cfg(test)]
                let answer = ctx.scripted.lock().unwrap().pop_front();
                #[cfg(test)]
                if let HlError::ApprovalRequired { approval_id, .. } = &held
                    && let Some(answer) = answer
                {
                    // The human answers at once, as a retry carrying the
                    // answer does: the held call is taken as the server
                    // takes one, and the call goes on in place.
                    ctx.state().input_required = None;
                    let retry = ctx
                        .request
                        .clone()
                        .with_request_state(approval_id.clone())
                        .with_input_responses(
                            [(elicit::INPUT_KEY.to_string(), answer_json(answer))].into(),
                        );
                    self.take_answered(principal, &retry).await?;
                    covered(ctx, req);
                    return Ok(());
                }
                Err(held)
            }
            GateKind::ApproveTool => Err(self
                .hold_for_approve_tool(
                    principal,
                    ctx,
                    &req,
                    HeldFor {
                        gate: GateKind::ApproveTool,
                        summary,
                        digest: &digest,
                        kinds: &kinds,
                        ttl,
                        reason: "approval asked (approval_required)",
                    },
                )
                .await),
            // Answered above, before anything is asked.
            GateKind::None => Ok(()),
            // `usable` never returns `link`.
            GateKind::Link => Err(HlError::ApprovalUnavailable {
                reason: "link_unavailable",
                message: "the link gate is not served by this server".to_string(),
                config: Some("approval.gate.default".to_string()),
            }),
        }
    }

    /// The approval of an admin's `docker.exec` into `container`: asks when
    /// the container is privileged (trigger `exec_privileged`, read through
    /// `docker.container_inspect`), when it is a container of this server's
    /// own project (trigger `self_target`: the command runs with this
    /// server's credentials and secrets), or when the tool's mode is
    /// `always`; both triggers make one request, so one prompt. A grant and
    /// a `never` mode ask nothing and inspect nothing (a grant's exec into
    /// this server's own project is refused by `docker_exec_on`).
    pub(crate) async fn approve_exec(
        &self,
        principal: &Principal,
        inv: &hlctrl_core::inventory::Inventory,
        container: &crate::authz::Authorized<crate::authz::Container>,
        argv: &[String],
    ) -> Result<(), HlError> {
        const TOOL: &str = "homelab_docker_exec";
        if let Some(r) = self.capture_point() {
            return r;
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        let m = &container.0;
        let policy = self.policy.current();
        let cfg = policy.approval();
        if cfg.tool_mode(TOOL) == ToolMode::Never {
            return Ok(());
        }
        let mut reasons = Vec::new();
        if cfg.triggers.self_target == config::Ask::Ask
            && let Some(id) = self.self_identity.as_ref().filter(|id| id.matches(m))
        {
            reasons.push(Reason::SelfTarget {
                what: format!(
                    "the command runs in container {} of '{}' on {}, with this server's \
                     credentials and secrets",
                    m.container, id.project, id.node
                ),
            });
        }
        if cfg.triggers.exec_privileged == config::Ask::Ask
            && hlctrl_core::inspect::container_privileged(
                self.runner.as_ref(),
                inv,
                &self.cfg,
                &container.caller(),
                m,
            )
            .await?
        {
            reasons.push(Reason::ExecPrivileged {
                container: m.container.clone(),
            });
        }
        let target = json!({
            "node": m.node,
            "project": m.project,
            "service": m.service,
            "container": m.container,
            "argv": argv,
        });
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: TOOL.to_string(),
                op: "docker.exec".to_string(),
                target_label: "Target",
                target: target.as_object().cloned().unwrap_or_default(),
                reasons,
            },
        )
        .await
    }

    /// The approval of an admin's `docker.copy_in` of `req` into `container`:
    /// asks when the container is privileged (trigger `exec_privileged`, read
    /// through `docker.container_inspect`: a file the container may read is
    /// the same reach as a command run in it), when it is a container of this
    /// server's own project (trigger `self_target`: the file lands beside
    /// this server's credentials and secrets), or when the tool's mode is
    /// `always`; both triggers make one request, so one prompt. A grant and a
    /// `never` mode ask nothing and inspect nothing (a grant's copy into this
    /// server's own project is refused by `docker_copy_in_on`).
    pub(crate) async fn approve_copy_in(
        &self,
        principal: &Principal,
        inv: &hlctrl_core::inventory::Inventory,
        container: &crate::authz::Authorized<crate::authz::Container>,
        req: &hlctrl_core::node_ops::CopyInRequest,
    ) -> Result<(), HlError> {
        const TOOL: &str = "homelab_docker_copy_in";
        if let Some(r) = self.capture_point() {
            return r;
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        let m = &container.0;
        let policy = self.policy.current();
        let cfg = policy.approval();
        if cfg.tool_mode(TOOL) == ToolMode::Never {
            return Ok(());
        }
        let mut reasons = Vec::new();
        if cfg.triggers.self_target == config::Ask::Ask
            && let Some(id) = self.self_identity.as_ref().filter(|id| id.matches(m))
        {
            reasons.push(Reason::SelfTarget {
                what: format!(
                    "the file lands at {} in container {} of '{}' on {}, beside this \
                     server's credentials and secrets",
                    req.path, m.container, id.project, id.node
                ),
            });
        }
        if cfg.triggers.exec_privileged == config::Ask::Ask
            && hlctrl_core::inspect::container_privileged(
                self.runner.as_ref(),
                inv,
                &self.cfg,
                &container.caller(),
                m,
            )
            .await?
        {
            reasons.push(Reason::ExecPrivileged {
                container: m.container.clone(),
            });
        }
        let target = json!({
            "node": m.node,
            "project": m.project,
            "service": m.service,
            "container": m.container,
            "path": req.path,
            "size": req.size.get(),
            "overwrite": req.overwrite,
        });
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: TOOL.to_string(),
                op: "docker.copy_in".to_string(),
                target_label: "Target",
                target: target.as_object().cloned().unwrap_or_default(),
                reasons,
            },
        )
        .await
    }

    /// The approval of an admin's `compose.oneshot` of `service` in
    /// `project`: the project's dry run, judged for the service
    /// ([`Self::approve_compose_render`]): its new items (and the project's)
    /// the triggers fire for, a `privileged` service (trigger
    /// `exec_privileged`), the project being this server's own (trigger
    /// `self_target`: the new container runs with this server's credentials
    /// and secrets), or the tool's mode being `always`, in one request. What
    /// was approved, to record once the run succeeded. A grant asks nothing
    /// (`oneshot_target` refuses its run in this server's own project).
    pub(crate) async fn approve_oneshot(
        &self,
        principal: &Principal,
        inv: &hlctrl_core::inventory::Inventory,
        project: &hlctrl_core::types::ServiceMatch,
        service: &str,
        argv: &[String],
    ) -> Result<Option<content::Approved>, HlError> {
        let target = json!({
            "node": project.node,
            "project": project.project,
            "compose_service": service,
            "argv": argv,
        });
        let mut reasons = Vec::new();
        if self.policy.current().approval().triggers.self_target == config::Ask::Ask
            && let Some(id) = self.self_identity.as_ref().filter(|id| id.matches(project))
        {
            reasons.push(Reason::SelfTarget {
                what: format!(
                    "a new container of service {service} of '{}' on {} runs the command, \
                     with this server's credentials and secrets",
                    id.project, id.node
                ),
            });
        }
        self.approve_compose_render(
            principal,
            inv,
            project,
            "homelab_compose_run",
            "compose.oneshot",
            target,
            Some(service),
            &[],
            reasons,
            None,
        )
        .await
    }

    /// The approval of an admin's `compose.job_start` of `service` in
    /// `project`: exactly [`Self::approve_oneshot`]'s judgement — the
    /// project's dry run read for that service, its `privileged` item, the
    /// project being this server's own, or the tool's mode being `always`,
    /// in one request — because the job's container is the one-shot's, only
    /// left behind instead of removed. What was approved, to record once the
    /// job started. A grant asks nothing (`oneshot_target` refuses its job in
    /// this server's own project).
    pub(crate) async fn approve_job_start(
        &self,
        principal: &Principal,
        inv: &hlctrl_core::inventory::Inventory,
        project: &hlctrl_core::types::ServiceMatch,
        service: &str,
        argv: &[String],
    ) -> Result<Option<content::Approved>, HlError> {
        let target = json!({
            "node": project.node,
            "project": project.project,
            "compose_service": service,
            "argv": argv,
        });
        let mut reasons = Vec::new();
        if self.policy.current().approval().triggers.self_target == config::Ask::Ask
            && let Some(id) = self.self_identity.as_ref().filter(|id| id.matches(project))
        {
            reasons.push(Reason::SelfTarget {
                what: format!(
                    "a new detached container of service {service} of '{}' on {} runs the \
                     command and is left behind, with this server's credentials and secrets",
                    id.project, id.node
                ),
            });
        }
        self.approve_compose_render(
            principal,
            inv,
            project,
            "homelab_job_start",
            "compose.job",
            target,
            Some(service),
            &[],
            reasons,
            None,
        )
        .await
    }

    /// The approval of an admin's `job.remove` of `job_id` in `project`: the
    /// tool's `always` reason (its mode is `always`, as every removal in this
    /// server is), and `self_target` when the project is this server's own —
    /// a job of it is a container that ran with this server's credentials and
    /// secrets, and removing it takes its logs and exit status with it. There
    /// is no content to preview: the call removes a container the node already
    /// has, and touches no compose definition. A grant asks nothing: its own
    /// project's jobs are its to remove, and a job of this server's own
    /// project is refused before this.
    pub(crate) async fn approve_job_remove(
        &self,
        principal: &Principal,
        project: &hlctrl_core::types::ServiceMatch,
        job_id: &str,
    ) -> Result<(), HlError> {
        let mut reasons = Vec::new();
        if self.policy.current().approval().triggers.self_target == config::Ask::Ask
            && let Some(id) = self.self_identity.as_ref().filter(|id| id.matches(project))
        {
            reasons.push(Reason::SelfTarget {
                what: format!(
                    "job {job_id} of '{}' on {} is a container that ran with this server's \
                     credentials and secrets; removing it takes its logs and exit status",
                    id.project, id.node
                ),
            });
        }
        let target = json!({
            "node": project.node,
            "project": project.project,
            "job_id": job_id,
        });
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: "homelab_job_remove".to_string(),
                op: "job.remove".to_string(),
                target_label: "Target",
                target: target.as_object().cloned().unwrap_or_default(),
                reasons,
            },
        )
        .await
    }

    /// The approval of an admin's `docker.volume_remove` of `name` on `node`:
    /// the tool's `always` reason (its mode is `always`, as every removal in
    /// this server is) and nothing else — there is no content to preview, and
    /// the node's own judgement (a container that mounts the volume, a label
    /// that is not `expect_project`) is made by the removal itself. The tool
    /// is handler-gated so this is the call's one ask, and so that a
    /// `preflight: true` call, which returns before it is reached, asks
    /// nothing. A grant never reaches it: the op is not grantable.
    pub(crate) async fn approve_volume_remove(
        &self,
        principal: &Principal,
        node: &str,
        name: &str,
        expect_project: Option<&str>,
    ) -> Result<(), HlError> {
        let mut target = Map::new();
        target.insert("node".to_string(), json!(node));
        target.insert("name".to_string(), json!(name));
        if let Some(project) = expect_project {
            target.insert("expect_project".to_string(), json!(project));
        }
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: "homelab_docker_volume_remove".to_string(),
                op: "docker.volume_remove".to_string(),
                target_label: "Target",
                target,
                reasons: Vec::new(),
            },
        )
        .await
    }

    /// The approval of an admin's call that acts on this server's own
    /// compose project (trigger `self_target`), for the tool being served:
    /// `what` says how, `target` what it resolved to. `self_target: never`
    /// lets it run unasked; outside a call it is refused
    /// (`approval_unavailable`), never let through. A grant is never asked:
    /// its self-target calls are refused before this.
    pub(crate) async fn approve_self_target(
        &self,
        principal: &Principal,
        op: &str,
        target: Value,
        what: String,
    ) -> Result<(), HlError> {
        if let Some(r) = self.capture_point() {
            return r;
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        if self.policy.current().approval().triggers.self_target == config::Ask::Never {
            return Ok(());
        }
        let Some(tool) = current_tool() else {
            return Err(HlError::ApprovalUnavailable {
                reason: "no_call",
                message: format!(
                    "{what}: this call needs approval and was not made in an MCP tool call that \
                     can be asked"
                ),
                config: None,
            });
        };
        self.require_approval(
            principal,
            ApprovalRequest {
                tool,
                op: op.to_string(),
                target_label: "Target",
                target: match target {
                    Value::Object(m) => m,
                    _ => Map::new(),
                },
                reasons: vec![Reason::SelfTarget { what }],
            },
        )
        .await
    }

    /// The approval of an admin's write of `paths` on `node`, paths no
    /// `fs.allow_paths` entry covers (trigger `write_unlisted_path`; D7): a
    /// host file outside every policy root, such as `/etc/nginx/nginx.conf`,
    /// or a file in a root the entries leave out, such as a `projects: false`
    /// data root. The helper admits an admin's write there, held to every
    /// block, the floor and the project rules, and this approval stands in
    /// for the allow entry. One request covers every such path of the call.
    /// `write_unlisted_path: never` lets it run unasked; outside a call it is
    /// refused (`approval_unavailable`). A grant is never asked: it is a
    /// tenant, whose write of such a path is refused before this.
    pub(crate) async fn approve_write_unlisted_path(
        &self,
        principal: &Principal,
        op: &str,
        node: &str,
        paths: Vec<String>,
    ) -> Result<(), HlError> {
        if let Some(r) = self.capture_point() {
            return r;
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        if self
            .policy
            .current()
            .approval()
            .triggers
            .write_unlisted_path
            == config::Ask::Never
        {
            return Ok(());
        }
        let Some(tool) = current_tool() else {
            return Err(HlError::ApprovalUnavailable {
                reason: "no_call",
                message: format!(
                    "{op} of a path no fs.allow_paths entry covers needs approval and was not \
                     made in an MCP tool call that can be asked"
                ),
                config: None,
            });
        };
        let mut target = Map::new();
        target.insert("node".to_string(), json!(node));
        target.insert("paths".to_string(), json!(paths));
        self.require_approval(
            principal,
            ApprovalRequest {
                tool,
                op: op.to_string(),
                target_label: "Target",
                target,
                reasons: paths
                    .into_iter()
                    .map(|path| Reason::WriteUnlistedPath { path })
                    .collect(),
            },
        )
        .await
    }

    /// The approval of an admin's `homelab_file_attrs` on policy root `path`
    /// of `node` itself (trigger `root_itself`): the owner, group and mode of
    /// a root decide who reaches everything under it. `attrs` is what the
    /// call sets, as given. `root_itself: never` lets it run unasked. A grant
    /// is never asked: its change of a root itself is refused (`denied`,
    /// rule `root_itself`) before this.
    pub(crate) async fn approve_root_itself(
        &self,
        principal: &Principal,
        node: &str,
        path: &str,
        attrs: Map<String, Value>,
    ) -> Result<(), HlError> {
        if let Some(r) = self.capture_point() {
            return r;
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        if self.policy.current().approval().triggers.root_itself == config::Ask::Never {
            return Ok(());
        }
        let mut target = Map::new();
        target.insert("node".to_string(), json!(node));
        target.insert("path".to_string(), json!(path));
        target.extend(attrs);
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: "homelab_file_attrs".to_string(),
                op: "file.attrs".to_string(),
                target_label: "Target",
                target,
                reasons: vec![Reason::RootItself {
                    path: path.to_string(),
                }],
            },
        )
        .await
    }

    /// The approval of an admin's `secret.delete` of `name` (with `key`, of
    /// that one key of the env file `name`) in `project` (trigger
    /// `secret_delete`): a delete destroys the value, and only the `pre-`
    /// snapshot it takes brings it back. `secret_delete: never` lets it run
    /// unasked, as the tool's mode `never` does. A grant is never asked: a
    /// tenant deletes within its grant's projects.
    pub(crate) async fn approve_secret_delete(
        &self,
        principal: &Principal,
        project: &hlctrl_core::types::ServiceMatch,
        name: &str,
        key: Option<&str>,
    ) -> Result<(), HlError> {
        const TOOL: &str = "homelab_secret_delete";
        if let Some(r) = self.capture_point() {
            return r;
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        if self.policy.current().approval().triggers.secret_delete == config::Ask::Never {
            return Ok(());
        }
        let secret = match key {
            Some(key) => format!("{name} (key {key})"),
            None => name.to_string(),
        };
        let mut target = Map::new();
        target.insert("node".to_string(), json!(project.node));
        target.insert("project".to_string(), json!(project.project));
        target.insert("name".to_string(), json!(name));
        if let Some(key) = key {
            target.insert("key".to_string(), json!(key));
        }
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: TOOL.to_string(),
                op: "secret.delete".to_string(),
                target_label: "Target",
                target,
                reasons: vec![Reason::SecretDelete {
                    project: project.project.clone(),
                    secret,
                }],
            },
        )
        .await
    }

    /// The approval of an admin's `dataset.create` of `dataset` on `node`
    /// with `props`, the properties among its own that a tenant could not
    /// set ([`hlctrl_core::fs::zfs_mutate::CreateRequest::relaxed_props`],
    /// each `name=value`; trigger `dataset_props`): the node's reserved
    /// retention namespace can switch retention off for what the dataset
    /// holds, and
    /// the admin-only natives change what it stores and shares. A create of
    /// no such property is not asked about. `dataset_props: never` lets it
    /// run unasked. A grant is never asked: the properties are refused to a
    /// tenant before this.
    pub(crate) async fn approve_dataset_props(
        &self,
        principal: &Principal,
        node: &str,
        dataset: &str,
        mountpoint: Option<&str>,
        props: Vec<String>,
    ) -> Result<(), HlError> {
        if let Some(r) = self.capture_point() {
            return r;
        }
        if matches!(principal, Principal::Grant(_)) || props.is_empty() {
            return Ok(());
        }
        if self.policy.current().approval().triggers.dataset_props == config::Ask::Never {
            return Ok(());
        }
        let mut target = Map::new();
        target.insert("node".to_string(), json!(node));
        target.insert("dataset".to_string(), json!(dataset));
        if let Some(mountpoint) = mountpoint {
            target.insert("mountpoint".to_string(), json!(mountpoint));
        }
        target.insert("props".to_string(), json!(props));
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: "homelab_dataset_create".to_string(),
                op: "dataset.create".to_string(),
                target_label: "Target",
                target,
                reasons: vec![Reason::DatasetProps {
                    dataset: dataset.to_string(),
                    props,
                }],
            },
        )
        .await
    }

    /// The approval of an admin's `dataset.create` of `dataset` on `node`,
    /// a dataset no `fs.allow_datasets` entry covers (trigger
    /// `write_unlisted_dataset`). The helper admits an admin's dataset
    /// mutation outside the entries, held to `fs.block_datasets` and the
    /// floor, and this approval stands in for the entry, as
    /// `write_unlisted_path` does for a path. The other dataset mutations
    /// (`homelab_dataset_destroy`, `_set`, `_share`, `_rollback`,
    /// `homelab_snapshot_destroy`) are `always` tools and ask on every call.
    /// `write_unlisted_dataset: never` lets it run unasked. A grant is never
    /// asked: a tenant's create outside the entries is refused by the helper.
    pub(crate) async fn approve_write_unlisted_dataset(
        &self,
        principal: &Principal,
        node: &str,
        dataset: &str,
    ) -> Result<(), HlError> {
        if let Some(r) = self.capture_point() {
            return r;
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        if self
            .policy
            .current()
            .approval()
            .triggers
            .write_unlisted_dataset
            == config::Ask::Never
        {
            return Ok(());
        }
        let mut target = Map::new();
        target.insert("node".to_string(), json!(node));
        target.insert("dataset".to_string(), json!(dataset));
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: "homelab_dataset_create".to_string(),
                op: "dataset.create".to_string(),
                target_label: "Target",
                target,
                reasons: vec![Reason::WriteUnlistedDataset {
                    dataset: dataset.to_string(),
                }],
            },
        )
        .await
    }

    /// The approval of an admin's change to a project's baseline (the three
    /// `homelab_compose_baseline_*` tools): `changes` are what a `dry_run` of
    /// the helper op said it would do, so the prompt lists exactly the items
    /// that would join the baseline (elevated ones marked) and those that
    /// would leave it. Asked once, with the tool's `always` reason. A grant
    /// is never asked (it cannot call these tools).
    ///
    /// What an approval covers is what its summary showed: the items it
    /// cannot show in full are not approved, and a change that would add one
    /// of them is refused (`approval_unavailable`, `too_many_items`) before
    /// the owner is asked and before anything is written.
    pub(crate) async fn approve_baseline_change(
        &self,
        principal: &Principal,
        tool: &'static str,
        op: &'static str,
        node: &str,
        service: Option<&str>,
        changes: &[hlctrl_priv::proto::docker_ops::BaselineChange],
    ) -> Result<(), HlError> {
        use hlctrl_priv::proto::docker_ops::{ItemStatus, RenderItem};
        if let Some(r) = self.capture_point() {
            return r;
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        if self.policy.current().approval().tool_mode(tool) == ToolMode::Never {
            return Ok(());
        }
        let Some(first) = changes.first() else {
            return Ok(());
        };
        let mut target = Map::new();
        target.insert("node".to_string(), json!(node));
        target.insert("project".to_string(), json!(first.project.as_str()));
        // The service the call changes, from the call: `changes` may hold
        // more entries than that (the seed of a record the change creates is
        // reported ahead of the change's own), and the items of each are
        // listed under their own service in the summary.
        if let Some(service) = service {
            target.insert("service".to_string(), json!(service));
        }
        let mut reasons = Vec::new();
        let mut added: Vec<RenderItem> = Vec::new();
        for c in changes {
            added.extend(c.added.iter().map(|a| {
                RenderItem {
                    service: c.service.clone(),
                    item: a.item.clone(),
                    elevated: a.elevated,
                    rule: if c.seeded {
                        summary::SEEDED_RULE
                    } else {
                        "baseline"
                    }
                    .to_string(),
                    status: ItemStatus::New,
                }
            }));
            if !c.removed.is_empty() || c.repinned {
                reasons.push(Reason::BaselineChange {
                    project: c.project.as_str().to_string(),
                    service: c.service.clone(),
                    removed: c.removed.clone(),
                    repinned: c.repinned,
                });
            }
        }
        if !added.is_empty() {
            reasons.push(Reason::NewItems {
                items: added.clone(),
                omitted: 0,
            });
        }
        let request = ApprovalRequest {
            tool: tool.to_string(),
            op: op.to_string(),
            target_label: "Target",
            target,
            reasons,
        };
        // Refused before the owner is asked: an approval covers what its
        // summary showed, and a request that leaves items out of it (the same
        // fit the gate applies) approves them blind. With the gate `none`
        // nothing is shown to anyone and every item is covered. Outside a call
        // the session is the default one, as `require_approval` judges it, so
        // the fit is checked there too: it fails closed.
        let cfg = self.policy.current();
        let view = CALL.try_with(|c| c.view.clone()).unwrap_or_default();
        let selected = gate::select_for(principal, &view, &cfg.approval().gate);
        if selected.kind != GateKind::None {
            let mut probe = request.clone();
            // The gate adds the tool's `always` reason only for an `always`
            // tool the client's own flag does not stand in for: fit with it
            // present exactly then.
            if cfg.approval().tool_mode(tool) == ToolMode::Always
                && !flag_stands_in(tool, &selected, &view, &cfg.approval().gate)
            {
                probe.reasons.insert(0, Reason::AlwaysTool);
            }
            if summary::fit(&mut probe).is_ok() {
                let omitted: usize = probe
                    .reasons
                    .iter()
                    .map(|r| match r {
                        Reason::NewItems { omitted, .. } => *omitted,
                        _ => 0,
                    })
                    .sum();
                if omitted > 0 {
                    let shown = added.len() - omitted;
                    let seeded = if changes.iter().any(|c| c.seeded) {
                        " The project has no baseline record yet, so the change records \
                         what it runs now too; `hlctrl compose-baseline-*` makes it without \
                         this summary."
                    } else {
                        ""
                    };
                    return Err(HlError::ApprovalUnavailable {
                        reason: "too_many_items",
                        message: format!(
                            "this change adds {} baseline items and one approval can show \
                             only {shown} of them; nothing ran. Add the items in smaller \
                             steps with homelab_compose_baseline_add, so each approval shows \
                             every item.{seeded}",
                            added.len()
                        ),
                        config: None,
                    });
                }
            }
        }
        self.require_approval(principal, request).await
    }

    /// An `expired` row for each held call the store swept.
    pub(crate) async fn audit_expired(
        &self,
        principal: &Principal,
        expired: Vec<pending::Pending>,
    ) {
        for p in expired {
            let target = audit_target(
                Some(&p.id),
                Some(p.gate),
                &p.tool,
                "",
                &p.digest,
                &p.reasons,
            );
            self.audit_approval(principal, &p.tool, target, false, "expired".to_string())
                .await;
        }
    }

    /// `homelab_approve`: take the held call its arguments name, for this
    /// caller; the call to replay and the approval it runs under, or the
    /// envelope to answer.
    pub(crate) async fn take_approved(
        &self,
        principal: &Principal,
        arguments: Option<&Map<String, Value>>,
    ) -> Result<(CallToolRequestParams, PreApproved), HlError> {
        let arg = |k: &str| {
            arguments
                .and_then(|a| a.get(k))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let (Some(id), Some(summary)) = (arg("approval_id"), arg("summary")) else {
            return Err(HlError::InvalidInput {
                message: "homelab_approve needs approval_id and summary, both strings".to_string(),
            });
        };
        if let Some(extra) = arguments
            .into_iter()
            .flat_map(|a| a.keys())
            .find(|k| *k != "approval_id" && *k != "summary")
        {
            return Err(HlError::InvalidInput {
                message: format!("homelab_approve takes no argument {extra:?}"),
            });
        }
        let (taken, expired) = self.pending.take(&id, &caller_key(principal), &summary);
        self.audit_expired(principal, expired).await;
        let gone = || HlError::ApprovalExpired {
            message: "no call is held under this approval_id: it expired, was already run, or \
                      the server restarted. Redo the call"
                .to_string(),
        };
        match taken {
            Ok(p) => {
                self.audit_approval(
                    principal,
                    &p.tool,
                    audit_target(
                        Some(&p.id),
                        Some(GateKind::ApproveTool),
                        &p.tool,
                        "",
                        &p.digest,
                        &p.reasons,
                    ),
                    true,
                    "approved by homelab_approve".to_string(),
                )
                .await;
                Ok((
                    p.request,
                    PreApproved {
                        approval_id: p.id,
                        digest: p.digest,
                        gate: GateKind::ApproveTool,
                    },
                ))
            }
            Err(pending::TakeError::Unknown) => Err(gone()),
            Err(pending::TakeError::Expired(p)) => {
                self.audit_expired(principal, vec![*p]).await;
                Err(gone())
            }
            Err(pending::TakeError::Mismatch(why)) => {
                self.audit_approval(
                    principal,
                    APPROVE_TOOL,
                    json!({"approval_id": id, "gate": "approve_tool"}),
                    false,
                    format!("mismatch: {why}"),
                )
                .await;
                Err(HlError::ApprovalMismatch {
                    message: format!(
                        "{why}; pass data.approval_id and data.summary of the approval_required \
                         answer exactly, as the caller that made the call"
                    ),
                    retry: None,
                })
            }
            Err(pending::TakeError::SummaryMismatch { stored, left }) => {
                self.audit_approval(
                    principal,
                    APPROVE_TOOL,
                    json!({"approval_id": id, "gate": "approve_tool", "mismatches_left": left}),
                    false,
                    "mismatch: the summary differs from the one the server built".to_string(),
                )
                .await;
                Err(HlError::ApprovalMismatch {
                    message: format!(
                        "the summary differs from the one the server built, so nothing ran and \
                         the call is still held; call homelab_approve again with data.approval_id \
                         and data.summary of this answer exactly as given ({left} more \
                         mismatch(es) and the held call is discarded)"
                    ),
                    retry: Some(hlctrl_core::error::MismatchRetry {
                        approval_id: id,
                        summary: stored,
                        mismatches_left: left,
                    }),
                })
            }
            Err(pending::TakeError::Discarded(p)) => {
                self.audit_approval(
                    principal,
                    &p.tool,
                    audit_target(
                        Some(&p.id),
                        Some(GateKind::ApproveTool),
                        &p.tool,
                        "",
                        &p.digest,
                        &p.reasons,
                    ),
                    false,
                    format!(
                        "stale (summary mismatch {} times; discarded)",
                        pending::MAX_MISMATCHES + 1
                    ),
                )
                .await;
                Err(HlError::ApprovalStale {
                    message: format!(
                        "the summary differed from the one the server built {} times, so the \
                         held call was discarded; nothing ran. Redo the call to be asked again",
                        pending::MAX_MISMATCHES + 1
                    ),
                })
            }
        }
    }

    /// The retry of a 2026-07-28 call that returned its ask: `request`
    /// carries the held call's id as its `requestState` and the human's
    /// answer. The held call is taken once, for the caller that was asked,
    /// and must be the call being retried (its tool and arguments). The
    /// approval it runs under when the human approved; the envelope to
    /// answer otherwise (an answer that is not an approval is final).
    pub(crate) async fn take_answered(
        &self,
        principal: &Principal,
        request: &CallToolRequestParams,
    ) -> Result<PreApproved, HlError> {
        let Some(id) = request.request_state.as_deref() else {
            return Err(HlError::InvalidInput {
                message: "the retry carries no requestState".to_string(),
            });
        };
        let answer = elicit::answer_of(request.input_responses.as_ref());
        let (taken, expired) = self.pending.take_answered(id, &caller_key(principal));
        self.audit_expired(principal, expired).await;
        let gone = || HlError::ApprovalExpired {
            message: "no ask is held under this requestState: it expired, was already answered, \
                      or the server restarted. Redo the call to be asked again"
                .to_string(),
        };
        let p = match taken {
            Ok(p) => p,
            Err(pending::TakeError::Expired(p)) => {
                self.audit_expired(principal, vec![*p]).await;
                return Err(gone());
            }
            Err(pending::TakeError::Mismatch(why)) => {
                self.audit_approval(
                    principal,
                    &request.name,
                    json!({"approval_id": id, "gate": "elicitation"}),
                    false,
                    format!("mismatch: {why}"),
                )
                .await;
                return Err(HlError::ApprovalMismatch {
                    message: format!("{why}; nothing ran. Redo the call to be asked again"),
                    retry: None,
                });
            }
            // `take_answered` returns no other.
            Err(_) => return Err(gone()),
        };
        let target = audit_target(
            Some(&p.id),
            Some(GateKind::Elicitation),
            &p.tool,
            "",
            &p.digest,
            &p.reasons,
        );
        // The human approved the call that was asked about, not another
        // one the retry names.
        if p.request.name != request.name || p.request.arguments != request.arguments {
            self.audit_approval(
                principal,
                &p.tool,
                target,
                false,
                "mismatch: the retry is not the call that was asked about".to_string(),
            )
            .await;
            return Err(HlError::ApprovalMismatch {
                message: "the retry is not the call that was asked about, so nothing ran. \
                          Redo the call to be asked again"
                    .to_string(),
                retry: None,
            });
        }
        let approved = answer == elicit::Answer::Approved;
        self.audit_approval(
            principal,
            &p.tool,
            target,
            approved,
            if approved {
                "approved by elicitation".to_string()
            } else {
                format!("{} by elicitation", answer.as_str())
            },
        )
        .await;
        if !approved {
            return Err(HlError::ApprovalDeclined {
                gate: GateKind::Elicitation.as_str(),
                answer: answer.as_str(),
            });
        }
        Ok(PreApproved {
            approval_id: p.id,
            digest: p.digest,
            gate: GateKind::Elicitation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_modes_cover_every_tool_once() {
        let registered: std::collections::BTreeSet<String> = crate::HomelabServer::tool_router()
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        let mut tabled = std::collections::BTreeSet::new();
        for (t, _) in DEFAULT_MODES {
            assert!(tabled.insert(t.to_string()), "{t} twice");
        }
        assert_eq!(registered, tabled);
    }

    #[test]
    fn the_always_tools_are_the_formerly_flagged_ones_and_dataset_share() {
        let always: Vec<&str> = DEFAULT_MODES
            .iter()
            .filter(|(_, m)| *m == ToolMode::Always)
            .map(|(t, _)| *t)
            .collect();
        assert_eq!(
            always,
            [
                "homelab_compose_remove",
                "homelab_compose_baseline_set",
                "homelab_compose_baseline_add",
                "homelab_compose_baseline_remove",
                "homelab_file_remove",
                "homelab_secret_set",
                "homelab_dataset_destroy",
                "homelab_dataset_set",
                "homelab_dataset_share",
                "homelab_sanoid_set",
                "homelab_sanoid_remove",
                "homelab_dataset_rollback",
                "homelab_snapshot_destroy",
                "homelab_docker_image_prune",
                "homelab_docker_volume_remove",
                "homelab_helper_update",
                "homelab_job_remove",
                "homelab_k3s_remove",
                "homelab_k3s_job_remove",
                "homelab_grant_create",
                "homelab_grant_revoke",
                "homelab_grant_extend",
                "homelab_grant_update",
                "homelab_service_remove",
                "homelab_project_teardown",
                "homelab_project_rename",
            ]
        );
    }

    #[test]
    fn the_digest_is_stable_and_sees_every_part() {
        let a = ApprovalRequest {
            tool: "t".into(),
            op: "o".into(),
            target_label: "Target",
            target: json!({"b": 1, "a": {"y": 2, "x": 1}})
                .as_object()
                .unwrap()
                .clone(),
            reasons: vec![Reason::AlwaysTool],
        };
        let reordered = ApprovalRequest {
            target: json!({"a": {"x": 1, "y": 2}, "b": 1})
                .as_object()
                .unwrap()
                .clone(),
            ..a.clone()
        };
        assert_eq!(a.digest(), reordered.digest());
        assert!(a.digest().starts_with("sha256:"));
        let other_reason = ApprovalRequest {
            reasons: vec![Reason::ExecPrivileged {
                container: "c".into(),
            }],
            ..a.clone()
        };
        let other_target = ApprovalRequest {
            target: json!({"b": 2}).as_object().unwrap().clone(),
            ..a.clone()
        };
        let other_tool = ApprovalRequest {
            tool: "u".into(),
            ..a.clone()
        };
        for b in [other_reason, other_target, other_tool] {
            assert_ne!(a.digest(), b.digest());
        }
    }
}
