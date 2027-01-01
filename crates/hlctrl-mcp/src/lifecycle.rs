//! The MCP edge of the project lifecycles (`hlctrl_core::lifecycle`): the
//! [`LifecycleJudge`] that asks the owner once per call, the self-network
//! guard, and the context every lifecycle tool builds.
//!
//! One prompt per call: the plan's every step is one [`Reason::LifecycleSteps`],
//! asked together with the triggers the plan fires (`rp_change`,
//! `write_unlisted_dataset`, `dataset_props`, `self_target`), and asked at
//! all only when one of them fires or the tool is an `always` tool. A
//! grant is never asked: what it may not do is refused before.

use std::sync::Arc;

use async_trait::async_trait;
use hlctrl_compose::lifecycle::DispatchCompose;
use hlctrl_core::approval_gate::{ContentGate, WriteGate};
use hlctrl_core::error::HlError;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::lifecycle::ctx::LifecycleCtx;
use hlctrl_core::lifecycle::judge::{ApprovalAsk, LifecycleJudge};
use hlctrl_core::types::ServiceMatch;
use hlctrl_priv::proto::docker_ops::RenderItem;
use hlctrl_priv::proto::ops::HolderTool;
use hlctrl_priv::proto::role::AllowanceFields;
use serde_json::{Map, json};

use crate::HomelabServer;
use crate::approval::config::Ask;
use crate::approval::{ApprovalRequest, Reason, ToolMode};
use crate::principal::Principal;

/// The owner's approval and the server's guards, for one lifecycle call.
pub(crate) struct McpJudge<'a> {
    pub server: &'a HomelabServer,
    pub principal: &'a Principal,
    pub tool: &'static str,
    pub inv: &'a Inventory,
    pub gate: ContentGate,
    /// The compose items the approval asked about (`new_items`), for the
    /// handler to record in the project's baseline once the call ran.
    pub asked: std::sync::Mutex<Vec<RenderItem>>,
}

impl<'a> McpJudge<'a> {
    pub(crate) fn new(
        server: &'a HomelabServer,
        principal: &'a Principal,
        tool: &'static str,
        inv: &'a Inventory,
    ) -> Self {
        Self {
            server,
            principal,
            tool,
            inv,
            gate: HomelabServer::lifecycle_gate(principal),
            asked: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The items the approval asked about, taken.
    pub(crate) fn take_asked(&self) -> Vec<RenderItem> {
        std::mem::take(&mut *self.asked.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

#[async_trait]
impl LifecycleJudge for McpJudge<'_> {
    async fn approve(&self, ask: &ApprovalAsk) -> Result<(), HlError> {
        if ask.starts {
            self.server
                .compose_beside_k3s(
                    self.principal,
                    self.tool,
                    &ask.op,
                    self.inv,
                    &ask.node,
                    &ask.project,
                )
                .await?;
        }
        let items = self
            .server
            .approve_lifecycle(self.principal, self.tool, ask)
            .await?;
        self.asked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(items);
        Ok(())
    }

    fn write_gate(&self) -> WriteGate<'_> {
        WriteGate::fixed(&self.gate)
    }

    fn report_shared(&self, node: &str) -> Option<AllowanceFields> {
        match self.principal {
            Principal::Grant(_) => None,
            _ => Some(self.server.report_shared(node)),
        }
    }

    async fn self_network(&self, node: &str, target: &str, op: &str) -> Result<(), HlError> {
        self.server
            .lifecycle_self_network(self.inv, node, target, op)
            .await
    }

    fn refuse_self(&self, node: &str, project: &str) -> Result<(), HlError> {
        match &self.server.self_identity {
            Some(id) if id.node == node && id.project == project => Err(HlError::SelfTarget {
                message: format!(
                    "{project} on {node} is this server's own project: tear it down or rename \
                     it with hlctrl from a workstation"
                ),
            }),
            _ => Ok(()),
        }
    }
}

impl HomelabServer {
    /// The one approval of a lifecycle call of `tool`: every step, with
    /// what in it fires a trigger (the compose items its write adds among
    /// them, through the content triggers). Nothing is asked of a `dynamic`
    /// tool whose plan fires no trigger, nor of a grant. The compose items
    /// it asked about, for the baseline record.
    pub(crate) async fn approve_lifecycle(
        &self,
        principal: &Principal,
        tool: &str,
        ask: &ApprovalAsk,
    ) -> Result<Vec<RenderItem>, HlError> {
        if let Some(r) = self.capture_point() {
            return r.map(|()| Vec::new());
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(Vec::new());
        }
        let policy = self.policy.current();
        let cfg = policy.approval();
        let t = cfg.triggers;
        let mut reasons = Vec::new();
        if let Some((network, add)) = &ask.rp_change
            && t.rp_change == Ask::Ask
        {
            reasons.push(Reason::RpChange {
                node: ask.node.clone(),
                network: network.clone(),
                add: *add,
            });
        }
        if t.write_unlisted_dataset == Ask::Ask {
            for d in &ask.unlisted_datasets {
                reasons.push(Reason::WriteUnlistedDataset { dataset: d.clone() });
            }
        }
        if !ask.props.is_empty() && t.dataset_props == Ask::Ask {
            reasons.push(Reason::DatasetProps {
                dataset: ask.project.clone(),
                props: ask.props.clone(),
            });
        }
        if let Some(what) = &ask.self_target
            && t.self_target == Ask::Ask
        {
            reasons.push(Reason::SelfTarget { what: what.clone() });
        }
        let items = if cfg.tool_mode(tool) == ToolMode::Never {
            Vec::new()
        } else {
            crate::approval::triggers::evaluate(&ask.new_items, &t, ask.project_dir.as_deref())
        };
        if !items.is_empty() {
            reasons.push(Reason::NewItems {
                items: items.clone(),
                omitted: 0,
            });
        }
        if reasons.is_empty() && cfg.tool_mode(tool) != ToolMode::Always {
            return Ok(Vec::new());
        }
        reasons.insert(
            0,
            Reason::LifecycleSteps {
                op: ask.op.clone(),
                steps: ask.steps.clone(),
            },
        );
        let mut target = Map::new();
        target.insert("node".into(), json!(ask.node));
        target.insert("project".into(), json!(ask.project));
        if let Some(s) = &ask.service {
            target.insert("service".into(), json!(s));
        }
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: tool.to_string(),
                op: ask.op.clone(),
                target_label: "Target",
                target,
                reasons,
            },
        )
        .await?;
        Ok(items)
    }

    /// The self-network guard of a lifecycle step: `op` (`compose.up`,
    /// `compose.down`) on project `target` goes through the compose guard;
    /// `network.remove` of network `target` is refused when this server's
    /// own container is attached to it. Only on the server's own node, and
    /// only with its self variables set.
    pub(crate) async fn lifecycle_self_network(
        &self,
        inv: &Inventory,
        node: &str,
        target: &str,
        op: &str,
    ) -> Result<(), HlError> {
        let Some(id) = &self.self_identity else {
            return Ok(());
        };
        if id.node != node {
            return Ok(());
        }
        if op == "network.remove" {
            let own = hlctrl_core::self_network::own_networks(
                self.runner.as_ref(),
                inv,
                &self.cfg,
                &id.node,
                &id.project,
                id.service.as_deref(),
            )
            .await?;
            if own.contains(target) {
                let mut data = hlctrl_core::error::ErrorData::new();
                data.insert("node".into(), json!(node));
                data.insert("op".into(), json!(op));
                data.insert("reason".into(), json!("removes"));
                data.insert("networks".into(), json!([target]));
                return Err(HlError::SelfNetwork {
                    message: format!(
                        "removing network {target} on {node} would cut this server off: its \
                         own container is attached to it. Do it over ssh on the node, or \
                         with hlctrl from a workstation"
                    ),
                    data,
                });
            }
            return Ok(());
        }
        let op: &'static str = match op {
            "compose.up" => "compose.up",
            "compose.down" => "compose.down",
            _ => return Ok(()),
        };
        let m = ServiceMatch {
            project: target.to_string(),
            service: String::new(),
            node: node.to_string(),
            container: String::new(),
            state: String::new(),
            status: String::new(),
            image: String::new(),
            compose_path: String::new(),
            ports: vec![],
            root: None,
        };
        self.self_network_gate(op, inv, &m).await
    }

    /// A lifecycle context for `principal`'s call of `tool`.
    pub(crate) fn lifecycle_ctx<'a>(
        &'a self,
        principal: &Principal,
        inv: &'a Inventory,
        compose: &'a DispatchCompose,
        judge: &'a McpJudge<'a>,
        policy: &'a crate::policy::PolicyConfig,
        reason: Option<String>,
    ) -> LifecycleCtx<'a> {
        LifecycleCtx {
            runner: Arc::clone(&self.runner),
            inv,
            cfg: &self.cfg,
            caller: principal.caller_role(),
            standards: policy.standards(),
            file_rules: policy.file_rules(),
            tool: HolderTool::Mcp,
            reason,
            compose,
            judge,
        }
    }

    /// The compose verbs of a lifecycle call.
    pub(crate) fn lifecycle_compose(
        &self,
        principal: &Principal,
        inv: &Inventory,
    ) -> DispatchCompose {
        DispatchCompose {
            runner: Arc::clone(&self.runner),
            hosts: DispatchCompose::hosts_of(inv),
            user: self.cfg.deploy_user.clone(),
            tool: HolderTool::Mcp,
            caller: principal.caller_role(),
        }
    }

    /// The content gate of a lifecycle's compose writes: the admin's approval
    /// covered them (every step was shown); a tenant's are judged as its
    /// file writes are.
    pub(crate) fn lifecycle_gate(principal: &Principal) -> ContentGate {
        match principal {
            Principal::Grant(_) => ContentGate::Tenant,
            _ => ContentGate::Admin,
        }
    }

    /// The one changelog entry of a lifecycle call: written for a journal
    /// that completed or stopped part-way; a refusal before anything ran
    /// writes none. `history` is the baseline history outcome the entry
    /// records, when the call has one. `mode` is the call's `entry_mode` on
    /// the key it was gated on.
    pub(crate) async fn log_lifecycle(
        &self,
        journal: &hlctrl_core::lifecycle::Journal,
        reason: Option<&str>,
        history: Option<&serde_json::Value>,
        mode: hlctrl_core::changelog::EntryMode,
    ) -> serde_json::Value {
        hlctrl_core::changelog::log_lifecycle(
            &self.cfg,
            &self.state_git(),
            &self.state_guard,
            journal,
            reason,
            history,
            mode,
        )
        .await
    }

    /// A lifecycle call's reply: the journal with its changelog entry, or
    /// the error (a partial run's journal, logged too).
    pub(crate) async fn lifecycle_reply(
        &self,
        result: Result<hlctrl_core::lifecycle::Journal, HlError>,
        reason: Option<&str>,
        mode: hlctrl_core::changelog::EntryMode,
    ) -> rmcp::Json<crate::ToolOutput> {
        self.lifecycle_reply_with(result, reason, mode, None).await
    }

    /// [`lifecycle_reply`](Self::lifecycle_reply) with a `history` value
    /// added to a successful run's reply (the baseline history copy a
    /// teardown removed).
    pub(crate) async fn lifecycle_reply_with(
        &self,
        result: Result<hlctrl_core::lifecycle::Journal, HlError>,
        reason: Option<&str>,
        mode: hlctrl_core::changelog::EntryMode,
        history: Option<serde_json::Value>,
    ) -> rmcp::Json<crate::ToolOutput> {
        match result {
            Ok(mut j) => {
                if j.outcome != hlctrl_core::lifecycle::Outcome::Planned {
                    j.changelog = self.log_lifecycle(&j, reason, history.as_ref(), mode).await;
                }
                let mut body = j.to_value();
                if let Some(h) = history {
                    body["history"] = h;
                }
                rmcp::Json(crate::ToolOutput::ok(body))
            }
            Err(HlError::Lifecycle(mut l)) => {
                l.journal.changelog = self.log_lifecycle(&l.journal, reason, None, mode).await;
                rmcp::Json(crate::ToolOutput::err(&HlError::Lifecycle(l)))
            }
            Err(e) => rmcp::Json(crate::ToolOutput::err(&e)),
        }
    }
}
