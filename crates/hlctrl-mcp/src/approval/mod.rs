//! Approval for admin calls: the server decides that a call needs the
//! human, and asks through the session's gate.
//!
//! - **Who:** admin (operator) principals only. A grant's call never
//!   prompts: tenants are refused by authz and the helper instead, and keep
//!   their per-grant approval flags ([`crate::grants::GrantSpec::advertises_approval`]).
//! - **Which calls:** per tool, a [`ToolMode`] from `server.yaml`
//!   `approval.tools` over [`DEFAULT_MODES`]. `always` asks on every call;
//!   `dynamic` only when a trigger fires (`exec_privileged`, `self_target`,
//!   `secret_delete`, `root_itself`, `write_outside_roots`, and for compose
//!   content the items a dry run reports that nothing
//!   established yet: [`content`], [`triggers`]); `never` never asks.
//! - **The flag (F7):** an `always` tool keeps `anthropic/requiresUserInteraction`
//!   and gets no server gate when the session gate is `approve_tool`, or is
//!   `elicitation` chosen by `auto` for a client whose `clientInfo.name` is in
//!   `honours_flag`: the client already asks, and the server would only ask
//!   twice. Otherwise the flag is stripped and the server gates the call.
//! - **Gates:** [`gate::select`]. `elicitation` asks inside the call
//!   ([`elicit`]); `approve_tool` holds the call ([`pending`]) and answers
//!   `approval_required`, and `homelab_approve {approval_id, summary}`
//!   (flagged, listed only in `approve_tool` sessions) replays it once its
//!   summary matches; `link` is not served yet and answers
//!   `approval_unavailable`. A refusal never falls through to another gate.
//! - **Replay:** the replayed call runs again from the top (it re-resolves
//!   its target) inside [`CallCtx::pre_approved`]; the gate it reaches must
//!   ask exactly what was approved ([`ApprovalRequest::digest`]), else
//!   `approval_stale`.
//! - **Audit:** a row per approval asked, approved, declined, expired,
//!   stale, mismatched or unavailable (op `approval`), beside the call's own.

pub mod config;
pub mod content;
pub mod elicit;
pub mod gate;
pub mod pending;
pub mod summary;
pub mod triggers;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hlctrl_core::HlError;
use rmcp::model::CallToolRequestParams;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::principal::Principal;
pub use config::{GateKind, ToolMode};
use gate::{Selected, SessionView};

/// The tool that runs a call the `approve_tool` gate holds.
pub const APPROVE_TOOL: &str = "homelab_approve";

/// The tools that build their own [`ApprovalRequest`] after resolving their
/// target (their `always` reason included), so `call_tool` does not gate
/// them up front.
pub const HANDLER_GATED: &[&str] = &["homelab_docker_exec", "homelab_compose_run"];

/// Every tool's compiled-in mode: every tool flagged before the server
/// gated anything, plus `homelab_dataset_share`, is `always`; the tools a
/// trigger can fire for are `dynamic`; the rest `never`.
pub const DEFAULT_MODES: &[(&str, ToolMode)] = {
    use ToolMode::{Always, Dynamic, Never};
    &[
        ("homelab_which", Never),
        ("homelab_status", Never),
        ("homelab_nodes", Never),
        ("homelab_check", Never),
        ("homelab_logs", Never),
        ("homelab_inspect", Never),
        ("homelab_compose", Dynamic),
        ("homelab_compose_remove", Always),
        ("homelab_compose_baseline", Never),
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
        ("homelab_dataset_create", Never),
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
        ("homelab_docker_image_prune", Always),
        ("homelab_helper_status", Never),
        ("homelab_helper_update", Always),
        ("homelab_docker_exec", Dynamic),
        ("homelab_compose_run", Dynamic),
        ("homelab_lock_status", Never),
        ("homelab_changelog_list", Never),
        ("homelab_changelog_add", Never),
        ("homelab_usage", Never),
        ("homelab_infra_issue_file", Never),
        ("homelab_infra_issue_search", Never),
        ("homelab_report_status", Never),
        ("homelab_grant_create", Always),
        ("homelab_grant_list", Never),
        ("homelab_grant_show", Never),
        ("homelab_grant_revoke", Always),
        ("homelab_grant_extend", Always),
        ("homelab_grant_update", Always),
        ("homelab_grant_schema", Never),
        ("homelab_grant_validate", Never),
        ("homelab_audit_list", Never),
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
    NewItems {
        items: Vec<hlctrl_priv::proto::docker_ops::RenderItem>,
    },
    /// `root_itself`: the call changes policy root `path` itself.
    RootItself { path: String },
    /// `write_outside_roots`: the call writes `path`, an absolute path
    /// outside every policy root of the node.
    WriteOutsideRoots { path: String },
    /// `secret_delete`: the call deletes `secret` (a secret file's name, or
    /// one key of an env file) of `project`; only its `pre-` snapshot
    /// brings it back.
    SecretDelete { project: String, secret: String },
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
            Reason::WriteOutsideRoots { .. } => "write_outside_roots",
            Reason::SecretDelete { .. } => "secret_delete",
        }
    }

    fn as_json(&self) -> Value {
        match self {
            Reason::AlwaysTool => json!({"kind": self.kind()}),
            Reason::ExecPrivileged { container } => {
                json!({"kind": self.kind(), "container": container})
            }
            Reason::SelfTarget { what } => json!({"kind": self.kind(), "what": what}),
            Reason::NewItems { items } => json!({"kind": self.kind(), "items": items}),
            Reason::RootItself { path } | Reason::WriteOutsideRoots { path } => {
                json!({"kind": self.kind(), "path": path})
            }
            Reason::SecretDelete { project, secret } => {
                json!({"kind": self.kind(), "project": project, "secret": secret})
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

/// Whether a gate already approved the call being served (an earlier gate
/// point of it, or the up-front gate of an `always` tool): a later gate
/// point then lets it through unasked.
pub fn already_approved() -> bool {
    CALL.try_with(|c| c.approved.load(Ordering::SeqCst))
        .unwrap_or(false)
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
            target_label: "Arguments",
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
}

/// The approval a replayed call runs under: the held call's id and digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreApproved {
    pub approval_id: String,
    pub digest: String,
}

/// The call being served, as the gates need it.
pub struct CallCtx {
    /// Asks the session's human (elicitation).
    pub asker: Arc<dyn elicit::Asker>,
    /// The `Mcp-Session-Id`.
    pub session: Option<String>,
    pub view: SessionView,
    /// The call as received, held by `approve_tool`.
    pub request: CallToolRequestParams,
    pub pre_approved: Option<PreApproved>,
    /// A gate already approved this call: a second gate point in it does
    /// not ask again.
    pub approved: AtomicBool,
}

tokio::task_local! {
    static CALL: Arc<CallCtx>;
}

/// Run `fut` as the call `ctx` describes.
pub async fn scope<F: std::future::Future>(ctx: Arc<CallCtx>, fut: F) -> F::Output {
    CALL.scope(ctx, fut).await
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
        GateKind::Link => false,
    }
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
        return selected.kind == GateKind::ApproveTool;
    }
    cfg.tool_mode(tool) == ToolMode::Always && flag_carries(selected, view, &cfg.gate)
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

    /// Ask for `req` if it needs asking, through the gate of the call
    /// being served. `Ok` lets the call run; every refusal is final for
    /// this call.
    pub(crate) async fn require_approval(
        &self,
        principal: &Principal,
        mut req: ApprovalRequest,
    ) -> Result<(), HlError> {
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
        let ctx = CALL.try_with(Arc::clone).ok();
        let view = ctx.as_ref().map(|c| c.view.clone()).unwrap_or_default();
        let selected = gate::select(principal.client_id(), &view, &cfg.gate);
        if mode == ToolMode::Always
            && !flag_carries(&selected, &view, &cfg.gate)
            && !req.reasons.contains(&Reason::AlwaysTool)
        {
            req.reasons.insert(0, Reason::AlwaysTool);
        }
        if mode == ToolMode::Always && flag_carries(&selected, &view, &cfg.gate) {
            req.reasons.retain(|r| *r != Reason::AlwaysTool);
        }
        if req.reasons.is_empty() {
            return Ok(());
        }
        let digest = req.digest();
        let kinds = req.reason_kinds();
        let Some(ctx) = ctx else {
            let e = HlError::ApprovalUnavailable {
                reason: "no_session",
                message: "this call needs approval and was not made in an MCP session that \
                          can be asked"
                    .to_string(),
                config: None,
            };
            self.audit_approval(
                principal,
                &req.tool,
                audit_target(None, None, &req.tool, &req.op, &digest, &kinds),
                false,
                "unavailable (no_session)".to_string(),
            )
            .await;
            return Err(e);
        };
        if ctx.approved.load(Ordering::SeqCst) {
            return Ok(());
        }
        if let Some(pre) = &ctx.pre_approved {
            let target = audit_target(
                Some(&pre.approval_id),
                Some(GateKind::ApproveTool),
                &req.tool,
                &req.op,
                &digest,
                &kinds,
            );
            if pre.digest == digest {
                ctx.approved.store(true, Ordering::SeqCst);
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
        let gate_kind = match selected.usable(principal.client_id(), has_sub(principal)) {
            Ok(g) => g,
            Err(u) => {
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
                    false,
                    format!("unavailable ({})", u.reason),
                )
                .await;
                return Err(HlError::ApprovalUnavailable {
                    reason: u.reason,
                    message: u.message,
                    config: u.config,
                });
            }
        };
        let summary = summary::build(&req);
        let ttl = cfg.gate.pending_ttl.duration();
        match gate_kind {
            GateKind::Elicitation => {
                let answer = ctx.asker.ask(&summary, ttl).await;
                let approved = answer == elicit::Answer::Approved;
                let reason = if approved {
                    "approved by elicitation".to_string()
                } else {
                    format!("{} by elicitation", answer.as_str())
                };
                self.audit_approval(
                    principal,
                    &req.tool,
                    audit_target(None, Some(gate_kind), &req.tool, &req.op, &digest, &kinds),
                    approved,
                    reason,
                )
                .await;
                if approved {
                    ctx.approved.store(true, Ordering::SeqCst);
                    Ok(())
                } else {
                    Err(HlError::ApprovalDeclined {
                        gate: GateKind::Elicitation.as_str(),
                        answer: answer.as_str(),
                    })
                }
            }
            GateKind::ApproveTool => {
                let (held, expired) = self.pending.hold(pending::Hold {
                    request: ctx.request.clone(),
                    caller: caller_key(principal),
                    session: ctx.session.clone(),
                    digest: digest.clone(),
                    summary: summary.clone(),
                    tool: req.tool.clone(),
                    reasons: kinds.clone(),
                    ttl,
                });
                self.audit_expired(principal, expired).await;
                let target = |id: Option<&str>| {
                    audit_target(id, Some(gate_kind), &req.tool, &req.op, &digest, &kinds)
                };
                match held {
                    Ok(p) => {
                        self.audit_approval(
                            principal,
                            &req.tool,
                            target(Some(&p.id)),
                            false,
                            "approval asked (approval_required)".to_string(),
                        )
                        .await;
                        Err(HlError::ApprovalRequired {
                            approval_id: p.id,
                            summary,
                            gate: GateKind::ApproveTool.as_str(),
                            url: None,
                        })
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
                        Err(HlError::ApprovalUnavailable {
                            reason: "too_many_pending",
                            message: format!(
                                "this caller already holds {} calls waiting for approval; \
                                 approve them or let them expire",
                                pending::MAX_PER_CALLER
                            ),
                            config: None,
                        })
                    }
                }
            }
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
            reasons,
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
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        if self.policy.current().approval().triggers.self_target == config::Ask::Never {
            return Ok(());
        }
        let Some(tool) = current_tool() else {
            return Err(HlError::ApprovalUnavailable {
                reason: "no_session",
                message: format!(
                    "{what}: this call needs approval and was not made in an MCP session that \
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

    /// The approval of an admin's write of `paths` on `node`, absolute paths
    /// outside every policy root (trigger `write_outside_roots`; D7): a host
    /// file such as `/etc/nginx/nginx.conf` is the node's own configuration,
    /// beyond the project roots the policy scopes. One request covers every
    /// such path of the call. `write_outside_roots: never` lets it run
    /// unasked; outside a call it is refused (`approval_unavailable`). A
    /// grant is never asked: its absolute paths are refused before this.
    pub(crate) async fn approve_write_outside_roots(
        &self,
        principal: &Principal,
        op: &str,
        node: &str,
        paths: Vec<String>,
    ) -> Result<(), HlError> {
        if matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        if self
            .policy
            .current()
            .approval()
            .triggers
            .write_outside_roots
            == config::Ask::Never
        {
            return Ok(());
        }
        let Some(tool) = current_tool() else {
            return Err(HlError::ApprovalUnavailable {
                reason: "no_session",
                message: format!(
                    "{op} outside the policy roots needs approval and was not made in an MCP \
                     session that can be asked"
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
                    .map(|path| Reason::WriteOutsideRoots { path })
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

    /// An `expired` row for each held call the store swept.
    pub(crate) async fn audit_expired(
        &self,
        principal: &Principal,
        expired: Vec<pending::Pending>,
    ) {
        for p in expired {
            let target = audit_target(
                Some(&p.id),
                Some(GateKind::ApproveTool),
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
    /// caller and session; the call to replay and the approval it runs
    /// under, or the envelope to answer.
    pub(crate) async fn take_approved(
        &self,
        principal: &Principal,
        session: Option<&str>,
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
        let (taken, expired) = self
            .pending
            .take(&id, &caller_key(principal), session, &summary);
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
                         answer exactly, from the session that made the call"
                    ),
                })
            }
        }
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
                "homelab_helper_update",
                "homelab_grant_create",
                "homelab_grant_revoke",
                "homelab_grant_extend",
                "homelab_grant_update",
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
