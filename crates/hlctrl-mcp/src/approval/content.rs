//! Content-decided approval: an admin's compose-file write and compose op
//! ask when, and only when, what compose would render adds an item nothing
//! established yet and a trigger fires for it ([`super::triggers`]).
//!
//! - **The dry run** is the helper's `compose.config`, judged for the
//!   admin, with every profile enabled and the server's `shared` set for the
//!   node as `report_shared` (it only marks items `in_shared`). A write
//!   renders its candidate (`hlctrl_core::approval_gate`, [`WriteJudge`]);
//!   an op renders the project as it stands ([`HomelabServer::approve_compose_render`]).
//! - **Asking** is [`HomelabServer::require_approval`] with a
//!   [`Reason::NewItems`] listing exactly the items the triggers fired for,
//!   in the summary the server builds, beside every other reason the call
//!   gathered (a `self_target` of the file, the tool's `always`): one
//!   prompt. A write that renders nothing settles the call at the same
//!   point ([`ContentJudge::unrendered`]).
//! - **Remembering:** once the call succeeded, the approved items go to
//!   `compose.baseline_add` ([`HomelabServer::record_approved`]), so the
//!   next write or `up` does not ask again. A failure there is the
//!   response's `baseline.error`; it never fails the call.
//! - **A write's race:** the candidate renders again under the project lock,
//!   and a new item outside what was let through is `approval_stale`. An
//!   op's run has no such check (`compose.run` takes no gate): a compose
//!   change landing between the dry run and the run is deployed unasked.
//! - **What is not gated at write time:** a write to a file compose reads
//!   that is not one of the project's compose files (the root `.env`, an
//!   `env_file`, an `include` or `extends` source), and a rename onto a
//!   compose file. The next `up`'s dry run asks about what they changed.
//!   A write by absolute path lies in no project, so it is never rendered:
//!   a compose-named one is refused before the gate (`unvalidated_compose`),
//!   and any other asks `write_unlisted_path` instead, as a write no
//!   `fs.allow_paths` entry covers does in a root.
//! - **Tenants** are never asked. A tenant's compose-file write is refused
//!   by the render's `refusals` (`bind_denied`, each naming its item, so the
//!   hint names the grant field); a tenant's op is refused by the helper's
//!   own run, with the same structured refusal.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use hlctrl_core::HlError;
use hlctrl_core::approval_gate::{ContentGate, ContentJudge, WriteChange, WriteGate, item_key};
use hlctrl_core::files::target::ResolvedFile;
use hlctrl_core::files::validate::{RenderCheck, dry_run, project_dir};
use hlctrl_core::types::ServiceMatch;
use hlctrl_priv::proto::docker_ops::RenderItem;
use hlctrl_priv::proto::role::{AllowanceFields, Role};
use hlctrl_priv::proto::types::ProjectName;
use serde_json::{Map, Value, json};

use super::config::Ask;
use super::{ApprovalRequest, Reason, ToolMode, triggers};
use crate::principal::Principal;

/// Items an admin approved for a project, to record in its baseline once
/// the call succeeded.
#[derive(Debug, Clone)]
pub struct Approved {
    /// The inventory node, and the tool that asked, for the baseline
    /// history's commit.
    pub node: String,
    pub tool: &'static str,
    pub host: String,
    pub user: String,
    pub project: ProjectName,
    pub items: Vec<RenderItem>,
}

/// The [`ContentJudge`] of an admin's compose-file write through the
/// server: asks for the candidate's new items, and keeps what it asked so
/// the handler can record them after the write.
pub struct WriteJudge<'a> {
    server: &'a crate::HomelabServer,
    principal: &'a Principal,
    tool: &'static str,
    op: &'static str,
    asked: Mutex<Vec<RenderItem>>,
}

impl<'a> WriteJudge<'a> {
    pub fn new(
        server: &'a crate::HomelabServer,
        principal: &'a Principal,
        tool: &'static str,
        op: &'static str,
    ) -> Self {
        Self {
            server,
            principal,
            tool,
            op,
            asked: Mutex::new(Vec::new()),
        }
    }

    /// What the human approved for `resolved`'s project; `None` when
    /// nothing was asked (or the file lies in no project).
    pub fn approved(&self, resolved: &ResolvedFile) -> Option<Approved> {
        let items = std::mem::take(&mut *self.asked.lock().unwrap_or_else(|e| e.into_inner()));
        let project = resolved.project.clone()?;
        (!items.is_empty()).then(|| Approved {
            node: resolved.node.clone(),
            tool: self.tool,
            host: resolved.host.clone(),
            user: resolved.user.clone(),
            project,
            items,
        })
    }
}

impl ContentJudge for WriteJudge<'_> {
    fn judge<'b>(
        &'b self,
        resolved: &'b ResolvedFile,
        change: WriteChange<'b>,
        check: &'b RenderCheck,
    ) -> Pin<Box<dyn Future<Output = hlctrl_core::error::Result<ContentGate>> + Send + 'b>> {
        Box::pin(async move {
            let mut target = write_target(resolved, change);
            if let Some(project) = resolved.project.as_ref() {
                let policy = self.server.policy.current();
                // The prompt's findings compare ports with the node's LAN
                // address as the write's own check does.
                let lan_ip = self
                    .server
                    .load_inventory()
                    .await
                    .ok()
                    .and_then(|inv| inv.get(&resolved.node).and_then(|e| e.lan_ip));
                with_standards(
                    &mut target,
                    hlctrl_core::standards::report(
                        policy.standards(),
                        hlctrl_core::standards::Target {
                            node: &resolved.node,
                            project: project.as_str(),
                            lan_ip,
                        },
                        check,
                    )
                    .as_ref(),
                );
            }
            let asked = self
                .server
                .approve_render(
                    self.principal,
                    self.tool,
                    self.op,
                    target,
                    check,
                    Some(&resolved.service_dir),
                    Vec::new(),
                )
                .await?;
            *self.asked.lock().unwrap_or_else(|e| e.into_inner()) = asked;
            // Every new item is let through (the ones no trigger fires for
            // too); the in-lock render may add none.
            Ok(ContentGate::Approved(
                check.new_items().map(item_key).collect(),
            ))
        })
    }

    fn unrendered<'b>(
        &'b self,
        resolved: &'b ResolvedFile,
        change: WriteChange<'b>,
    ) -> Pin<Box<dyn Future<Output = hlctrl_core::error::Result<()>> + Send + 'b>> {
        Box::pin(async move {
            // The diff joins what the call asks about (a `self_target`, a
            // `write_unlisted_path`, the tool's `always`), so its one
            // prompt shows the change; it asks nothing on its own.
            if super::current_tool().is_some() {
                super::deferring(self.server.require_approval(
                    self.principal,
                    ApprovalRequest {
                        tool: self.tool.to_string(),
                        op: self.op.to_string(),
                        target_label: "Target",
                        target: match write_target(resolved, change) {
                            Value::Object(m) => m,
                            _ => Map::new(),
                        },
                        reasons: Vec::new(),
                    },
                ))
                .await?;
            }
            self.server.settle_approval(self.principal).await
        })
    }
}

/// The target of a file write's approval: where, the change as a unified
/// diff (masked for a redacted file; `null` when it cannot be masked) and
/// the owner, group and mode it sets (`attrs`, when it sets any), which the
/// summary shows and the approval's digest covers.
fn write_target(resolved: &ResolvedFile, change: WriteChange<'_>) -> Value {
    let diff = hlctrl_core::files::change::shown_diff(
        resolved,
        change.before.unwrap_or_default(),
        change.after,
    );
    let mut target = json!({
        "node": resolved.node,
        "project": resolved.project.as_ref().map(ProjectName::as_str),
        "path": resolved.path,
    });
    target[super::summary::DIFF] = json!(diff);
    if !change.attrs.is_empty() {
        let mut attrs = Map::new();
        let a = change.attrs;
        for (k, v) in [
            ("owner", a.owner.as_ref().map(ToString::to_string)),
            ("group", a.group.as_ref().map(ToString::to_string)),
            ("mode", a.mode.map(|m| m.as_octal())),
        ] {
            if let Some(v) = v {
                attrs.insert(k.to_string(), json!(v));
            }
        }
        target[super::summary::ATTRS] = Value::Object(attrs);
    }
    target
}

/// `target` with `report`'s findings for the prompt
/// ([`super::summary::STANDARDS`]), when it has any: shown if the call asks
/// anyway, never a reason to ask.
pub(crate) fn with_standards(
    target: &mut Value,
    report: Option<&hlctrl_core::standards::StandardsReport>,
) {
    if let Some(r) = report.filter(|r| !r.findings.is_empty())
        && let Value::Object(m) = target
    {
        m.insert(
            super::summary::STANDARDS.to_string(),
            json!(hlctrl_core::standards::prompt_lines(r)),
        );
    }
}

impl crate::HomelabServer {
    /// The server's `shared` set on `node`, as a dry run reports against it.
    pub(crate) fn report_shared(&self, node: &str) -> AllowanceFields {
        self.policy.current().shared_for(node)
    }

    /// The gate of a compose-file write by `principal`: a tenant's refuses
    /// the render's refusals; an admin's asks through `judge`.
    pub(crate) fn write_gate<'a>(
        principal: &Principal,
        judge: &'a WriteJudge<'a>,
        shared: &'a AllowanceFields,
        policy: &'a crate::policy::PolicyConfig,
    ) -> WriteGate<'a> {
        match principal {
            Principal::Grant(_) => hlctrl_core::approval_gate::TENANT,
            Principal::Operator { .. } => WriteGate::judged(Some(shared), judge),
        }
        .with_standards(policy.standards())
        .with_file_rules(policy.file_rules())
    }

    /// Ask an admin about `check`'s items the triggers fire for, beside
    /// `reasons` (asked even with no item), for the call of `tool` (`op`)
    /// on `target`; `project_dir` decides `new_bind: outside_project`. The
    /// items are gathered with the call's other reasons and asked in its
    /// one request (now, or where the caller's gathering scope settles).
    /// The items asked about; none when no trigger fired or the tool's mode
    /// is `never`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn approve_render(
        &self,
        principal: &Principal,
        tool: &'static str,
        op: &'static str,
        target: Value,
        check: &RenderCheck,
        project_dir: Option<&str>,
        mut reasons: Vec<Reason>,
    ) -> Result<Vec<RenderItem>, HlError> {
        if let Some(r) = self.capture_point() {
            return r.map(|()| Vec::new());
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(Vec::new());
        }
        let policy = self.policy.current();
        let cfg = policy.approval();
        if cfg.tool_mode(tool) == ToolMode::Never {
            return Ok(Vec::new());
        }
        let items = triggers::evaluate(&check.items, &cfg.triggers, project_dir);
        if !items.is_empty() {
            reasons.push(Reason::NewItems {
                items: items.clone(),
                omitted: 0,
            });
        }
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: tool.to_string(),
                op: op.to_string(),
                target_label: "Target",
                target: match target {
                    Value::Object(m) => m,
                    _ => Map::new(),
                },
                reasons,
            },
        )
        .await?;
        Ok(items)
    }

    /// The approval of an admin's compose op `op` of `tool` on project `m`
    /// (`up`, `rebuild`, or with `oneshot` the one-shot
    /// run of that compose service): the project's dry run as it stands,
    /// then [`Self::approve_render`] with `reasons`. Only the items of the
    /// services the op deploys and the project's count ([`deployed`]): for
    /// a one-shot that service alone, and a `privileged` service adds
    /// `exec_privileged`; for an `up` naming `services`, those and every
    /// service they depend on; for one naming none, every service. What
    /// was approved, for
    /// [`Self::record_approved`] once the op succeeded; `None` when nothing
    /// was asked. A tenant asks nothing and renders nothing: the helper's
    /// run refuses what its role may not run.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn approve_compose_render(
        &self,
        principal: &Principal,
        inv: &hlctrl_core::inventory::Inventory,
        m: &ServiceMatch,
        tool: &'static str,
        op: &'static str,
        target: Value,
        oneshot: Option<&str>,
        services: &[String],
        mut reasons: Vec<Reason>,
        pre: Option<RenderCheck>,
    ) -> Result<Option<Approved>, HlError> {
        if let Some(r) = self.capture_point() {
            return r.map(|()| None);
        }
        if matches!(principal, Principal::Grant(_)) {
            return Ok(None);
        }
        let policy = self.policy.current();
        let cfg = policy.approval();
        if cfg.tool_mode(tool) == ToolMode::Never {
            return Ok(None);
        }
        let entry = crate::authz::node_entry(inv, &m.node)?;
        let project = ProjectName::parse(&m.project).map_err(|e| HlError::InvalidInput {
            message: format!("project {:?}: {e}", m.project),
        })?;
        let user = self.cfg.deploy_user.clone();
        let shared = policy.shared_for(&m.node);
        let mut check = match pre {
            Some(c) => c,
            None => {
                dry_run(
                    self.runner.as_ref(),
                    &entry.ssh_host,
                    &user,
                    &project,
                    Role::Admin,
                    Some(&shared),
                )
                .await?
            }
        };
        keep_deployed(&mut check, oneshot, services);
        if let Some(service) = oneshot {
            // The one privileged judgement (`hlctrl_priv::privilege`), as an
            // exec into the service's container would meet it from the
            // helper's inspect: a root-equivalent item asks, not only
            // `privileged: true`.
            if cfg.triggers.exec_privileged == Ask::Ask
                && hlctrl_priv::privilege::items_privileged(
                    check
                        .items
                        .iter()
                        .filter(|i| i.service.as_deref() == Some(service))
                        .map(|i| &i.item),
                )
            {
                reasons.push(Reason::ExecPrivileged {
                    container: format!("a new container of compose service {service}"),
                });
            }
        }
        let dir = if triggers::needs_project_dir(&check.items, &cfg.triggers) {
            project_dir(self.runner.as_ref(), &entry.ssh_host, &user, &project).await?
        } else {
            None
        };
        let items = self
            .approve_render(principal, tool, op, target, &check, dir.as_deref(), reasons)
            .await?;
        Ok((!items.is_empty()).then(|| Approved {
            node: m.node.clone(),
            tool,
            host: entry.ssh_host.clone(),
            user,
            project,
            items,
        }))
    }

    /// The compose standards verdict on an `up` or `rebuild` of project `m`
    /// by `principal`, from a dry run of the project as it stands judged
    /// for the caller (`caller`, with the server's `shared` set reported
    /// for an admin): the report and that dry run (an admin's approval
    /// reuses it). `None` when the standards are off; nothing is rendered
    /// then.
    ///
    /// # Errors
    ///
    /// A tenant's refusal (`denied`, rule `standards`); the dry run's.
    pub(crate) async fn run_standards(
        &self,
        principal: &Principal,
        inv: &hlctrl_core::inventory::Inventory,
        m: &ServiceMatch,
        caller: &hlctrl_core::caller::CallerRole,
    ) -> Result<Option<(hlctrl_core::standards::StandardsReport, RenderCheck)>, HlError> {
        let policy = self.policy.current();
        if !policy.standards().is_some_and(|c| c.enabled) {
            return Ok(None);
        }
        let entry = crate::authz::node_entry(inv, &m.node)?;
        let project = ProjectName::parse(&m.project).map_err(|e| HlError::InvalidInput {
            message: format!("project {:?}: {e}", m.project),
        })?;
        let user = self.cfg.deploy_user.clone();
        let shared = policy.shared_for(&m.node);
        let admin = matches!(principal, Principal::Operator { .. });
        let mut check = dry_run(
            self.runner.as_ref(),
            &entry.ssh_host,
            &user,
            &project,
            caller.role_for([&project]),
            admin.then_some(&shared),
        )
        .await?;
        if let Some(cfg) = policy.standards() {
            hlctrl_core::standards::drift::complete_networks(
                self.runner.as_ref(),
                cfg,
                &m.node,
                &entry.ssh_host,
                &user,
                &m.project,
                &mut check,
            )
            .await;
        }
        // A tenant's refusal says what its call consulted.
        let report = hlctrl_core::consulted::annotated(
            hlctrl_core::standards::judge(
                policy.standards(),
                caller.kind(),
                hlctrl_core::standards::Target {
                    node: &m.node,
                    project: &m.project,
                    lan_ip: entry.lan_ip,
                },
                &check,
            ),
            caller,
            &m.node,
            &m.project,
        )?;
        Ok(report.map(|r| (r, check)))
    }

    /// Record `approved` in its project's baseline (`compose.baseline_add`):
    /// the response's `baseline` value, `{added, created, changes}` (the
    /// structured `BaselineChange`s the helper reported) or `{error}`
    /// (the call itself already succeeded and is not failed by it); `None`
    /// when nothing was approved.
    /// Only the items the approval showed in full are recorded
    /// ([`super::approved_items`]); the rest ask again. Whatever the record
    /// came to, it is then copied to the baseline history in git (`history`,
    /// best effort, see [`HomelabServer::baseline_history`]); `reason` is
    /// the call's, for the commit.
    pub(crate) async fn record_approved(
        &self,
        approved: Option<Approved>,
        reason: Option<&str>,
    ) -> Option<Recorded> {
        let mut a = approved?;
        a.items = super::approved_items(std::mem::take(&mut a.items));
        if a.items.is_empty() {
            return None;
        }
        let baseline = match hlctrl_core::compose_baseline::add(
            self.runner.as_ref(),
            &a.host,
            &a.user,
            &a.project,
            &a.items,
        )
        .await
        {
            Ok(r) => {
                json!({"added": r.added, "created": r.created, "changes": r.changes})
            }
            Err(e) => {
                tracing::warn!(project = %a.project.as_str(), error = %e,
                    "approved items were not recorded in the baseline");
                json!({"error": hlctrl_core::error::envelope(&e)})
            }
        };
        let history = self
            .baseline_history(&a.node, &a.host, &a.project, a.tool, reason)
            .await;
        Some(Recorded { baseline, history })
    }
}

/// What recording an approval produced: the response's `baseline` value and
/// its `history` value.
pub(crate) struct Recorded {
    pub baseline: Value,
    pub history: Value,
}

impl Recorded {
    /// Set `baseline` and `history` on a tool's result.
    pub(crate) fn attach(self, body: &mut Value) {
        body["baseline"] = self.baseline;
        body["history"] = self.history;
    }
}

/// `check` with only the items its op deploys: the project's, and those of
/// the services [`deployed`] names (all of them when it names none).
fn keep_deployed(check: &mut RenderCheck, oneshot: Option<&str>, services: &[String]) {
    if let Some(d) = deployed(check, oneshot, services) {
        check
            .items
            .retain(|i| i.service.as_deref().is_none_or(|s| d.contains(s)));
    }
}

/// The services a compose op deploys, whose items its approval covers (and
/// the helper's run records): a one-shot's own service (it runs
/// `--no-deps`); the named `services` and every service they depend on in
/// the render (`check.depends_on`, as the helper's run starts them); `None`
/// for an op naming none, which deploys every service.
fn deployed(
    check: &RenderCheck,
    oneshot: Option<&str>,
    services: &[String],
) -> Option<std::collections::BTreeSet<String>> {
    if let Some(service) = oneshot {
        return Some([service.to_string()].into());
    }
    if services.is_empty() {
        return None;
    }
    Some(hlctrl_priv::proto::docker_ops::dependency_closure(
        &check.depends_on,
        services.iter().map(String::as_str),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_priv::baseline::item::Item;
    use hlctrl_priv::proto::docker_ops::ItemStatus;

    /// `up web` covers `web`, what it depends on and the project's items,
    /// and no other service; a one-shot its own service; a whole-project op
    /// every service (U5).
    #[test]
    fn an_op_naming_services_covers_them_and_their_dependencies() {
        let check = RenderCheck {
            depends_on: [
                ("web".to_string(), vec!["db".to_string()]),
                ("db".to_string(), Vec::new()),
                ("other".to_string(), Vec::new()),
            ]
            .into(),
            ..RenderCheck::default()
        };
        let names = |d: Option<std::collections::BTreeSet<String>>| {
            d.map(|d| d.into_iter().collect::<Vec<_>>())
        };
        assert_eq!(
            names(deployed(&check, None, &["web".to_string()])),
            Some(vec!["db".to_string(), "web".to_string()])
        );
        assert_eq!(
            names(deployed(&check, Some("web"), &[])),
            Some(vec!["web".to_string()])
        );
        assert_eq!(deployed(&check, None, &[]), None);
        // The items each op asks about.
        let item = |service: Option<&str>| RenderItem {
            service: service.map(str::to_string),
            item: Item::Privileged,
            elevated: true,
            rule: "capability:privileged".into(),
            status: ItemStatus::New,
        };
        let asked = |oneshot: Option<&str>, services: &[String]| {
            let mut c = check.clone();
            c.items = vec![
                item(Some("web")),
                item(Some("db")),
                item(Some("other")),
                item(None),
            ];
            keep_deployed(&mut c, oneshot, services);
            c.items.into_iter().map(|i| i.service).collect::<Vec<_>>()
        };
        assert_eq!(
            asked(None, &["web".to_string()]),
            [Some("web".into()), Some("db".into()), None]
        );
        assert_eq!(asked(Some("db"), &[]), [Some("db".into()), None]);
        assert_eq!(asked(None, &[]).len(), 4);
    }
}
