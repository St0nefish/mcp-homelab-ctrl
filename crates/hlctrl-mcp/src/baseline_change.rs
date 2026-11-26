//! The admin's own changes to a project's baseline, the ceiling a tenant may
//! work up to: `homelab_compose_baseline_set`, `_add` and `_remove`.
//!
//! One flow for the three, so none can differ from another:
//!
//! 1. The caller must be an operator (a grant is `forbidden_by_grant`; the
//!    tools are not grantable and a grant does not see them).
//! 2. The project is resolved and authorized like every project tool's
//!    (`compose.baseline_*` ops), and `reason` is enforced as the policy asks.
//! 3. The helper op is asked with `dry_run`: the changes it *would* make. A
//!    call that would change nothing answers so and asks nothing.
//! 4. The owner is asked once, with those changes listed (the items that
//!    would join the baseline, elevated ones marked, and those that would
//!    leave it). A decline runs nothing.
//! 5. The op runs for real, asked to write only the plan the preview
//!    reported (`expect`): the helper recomputes it under the project's lock,
//!    so a compose file or record that changed since the owner approved is
//!    `conflict` (reason `changed`) and nothing is written. Its changes are
//!    the result, one `BaselineChange` per service with the node and the
//!    call's reason.
//!
//! A change that goes through is logged to the changelog when a `reason` was
//! given, and its record is copied to the history in git (`history`:
//! `committed`, `unchanged` or `pending`; best effort, never failing the
//! change, see `hlctrl_core::baseline_history`).
//!
//! `homelab_compose_baseline_remove` has a second form, for a project that no
//! longer exists ([`HomelabServer::baseline_remove`]): with no item and a
//! node it forgets the whole record on the node and removes its copy from the
//! history. Operators only, like the rest.

use hlctrl_core::HlError;
use hlctrl_core::compose_baseline::{self, BaselineChanged, ChangeTarget, Run};
use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::ServiceName;
use serde_json::{Value, json};

use crate::HomelabServer;
use crate::authz::node_entry;
use crate::principal::Principal;

/// What a baseline tool changes.
pub(crate) enum Change {
    /// The service's current rendered definition becomes its ceiling.
    Set { service: ServiceName },
    /// One item joins the ceiling (`service` `None`: a project item).
    Add {
        service: Option<ServiceName>,
        item: Item,
    },
    /// One item leaves the ceiling.
    Remove {
        service: Option<ServiceName>,
        item: Item,
    },
}

impl Change {
    /// The compose service whose entry changes, if any.
    fn service(&self) -> Option<&ServiceName> {
        match self {
            Change::Set { service } => Some(service),
            Change::Add { service, .. } | Change::Remove { service, .. } => service.as_ref(),
        }
    }

    /// The changelog `op` tag.
    fn tag(&self) -> &'static str {
        match self {
            Change::Set { .. } => "set",
            Change::Add { .. } => "add",
            Change::Remove { .. } => "remove",
        }
    }
}

/// Where a baseline tool's call lands: the name that locates the project
/// (a project, service or container name, as `homelab_compose_baseline`
/// takes it), the node when the name exists on more than one, the call's
/// reason and its `changelog` argument.
#[derive(Clone, Copy)]
pub(crate) struct Call<'a> {
    pub locator: &'a str,
    pub node: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub changelog: Option<bool>,
}

/// The compose service and item of an add or a remove, from the tool's
/// arguments: the item as `homelab_compose_baseline` reports it, and the
/// service its entry is under ([`compose_baseline::item_scope`], which the
/// CLI calls too).
///
/// # Errors
///
/// [`HlError::InvalidInput`] for an item that is not exactly one of the
/// baseline's, a service name that is not one, or a `compose_service` given
/// with a project item.
pub(crate) fn parse_scope(
    locator: &str,
    compose_service: Option<&str>,
    item: &Value,
) -> Result<(Option<ServiceName>, Item), HlError> {
    let item = compose_baseline::parse_item(item)?;
    let service = compose_baseline::item_scope(locator, compose_service, &item)?;
    Ok((service, item))
}

impl HomelabServer {
    /// Make the change `change` to the baseline of the project `call`
    /// locates, as described in the module docs. `tool` and `op` name the
    /// tool and its op key.
    ///
    /// # Errors
    ///
    /// A grant's call is `forbidden_by_grant`; the project's resolution and
    /// authorization errors; the helper's (`denied`, `not_found`,
    /// `validation_failed`, `schema`); the approval's (`approval_declined`
    /// and the rest), in which case nothing was changed.
    pub(crate) async fn baseline_change(
        &self,
        tool: &'static str,
        op: &'static str,
        call: Call<'_>,
        change: Change,
    ) -> Result<Value, HlError> {
        let principal = Self::caller()?;
        if matches!(principal, Principal::Grant(_)) {
            return Err(HlError::ForbiddenByGrant { op: op.to_string() });
        }
        // The target's resolution and the preview gather their gate points
        // (the tool's `always` reason among them) instead of asking: the one
        // question comes below, with the changes in it, and a change that
        // changes nothing asks none.
        let (m, host, project, preview) = crate::approval::deferring(async {
            let (inv, auth) = self
                .project_target(&principal, op, call.locator, call.node)
                .await?;
            auth.require(op)?;
            let m = auth.project().clone();
            self.enforce_policy(op, Some(&m.project), call.reason)?;
            let host = node_entry(&inv, &m.node)?.ssh_host.clone();
            let project = hlctrl_core::node_ops::oneshot_project(&m)?;
            let preview = self
                .baseline_run(&m.node, &host, &project, &call, &change, Run::DryRun)
                .await?;
            Ok::<_, HlError>((m, host, project, preview))
        })
        .await?;
        if preview.changes.is_empty() {
            return Ok(body(&preview, false, None));
        }
        let changes: Vec<_> = preview.changes.iter().map(|c| c.change.clone()).collect();
        self.approve_baseline_change(
            &principal,
            tool,
            op,
            &m.node,
            change.service().map(ServiceName::as_str),
            &changes,
        )
        .await?;
        let done = self
            .baseline_run(
                &m.node,
                &host,
                &project,
                &call,
                &change,
                Run::Expect(&preview.plan),
            )
            .await?;
        let subject = match change.service() {
            Some(s) => format!("{}/{}", m.project, s.as_str()),
            None => m.project.clone(),
        };
        let reason = call.reason.map(str::to_string);
        let logged = self
            .log_change(
                crate::PolicyKey {
                    op,
                    project: Some(&m.project),
                },
                "baseline",
                change.tag(),
                &m.node,
                &subject,
                &reason,
                call.changelog,
            )
            .await;
        let mut out = body(&done, !done.changes.is_empty(), Some(logged));
        // The change is made; its history is best effort (`history` says
        // whether git has it, `pending` that a reconcile will).
        if !done.changes.is_empty() {
            out["history"] = self
                .baseline_history(&m.node, &host, &project, tool, call.reason)
                .await;
        }
        Ok(out)
    }

    /// `homelab_compose_baseline_remove`: with an `item` (`scope`), the
    /// change [`baseline_change`](Self::baseline_change) makes; without one,
    /// the record of a project that no longer exists is forgotten
    /// ([`baseline_forget_orphan`](Self::baseline_forget_orphan)).
    ///
    /// The project is "gone" when the locator matches nothing on the `node`
    /// the call names: then an item is `invalid_input` (there is nothing to
    /// drop it from) and no item forgets the record. Without a `node` the
    /// locator's `not_found` stands, since no node is known to hold an
    /// orphan.
    ///
    /// # Errors
    ///
    /// As [`baseline_change`](Self::baseline_change); `invalid_input` for an
    /// item given for a project that is gone, or omitted for one that
    /// exists.
    pub(crate) async fn baseline_remove(
        &self,
        tool: &'static str,
        op: &'static str,
        call: Call<'_>,
        scope: Option<(Option<ServiceName>, Item)>,
    ) -> Result<Value, HlError> {
        let principal = Self::caller()?;
        if matches!(principal, Principal::Grant(_)) {
            return Err(HlError::ForbiddenByGrant { op: op.to_string() });
        }
        let Some((service, item)) = scope else {
            return match self.located_project(&principal, op, call).await {
                Ok(Some(m)) => Err(compose_baseline::item_for_existing_project(
                    &m.project, &m.node,
                )),
                Ok(None) => {
                    self.baseline_forget_orphan(&principal, tool, op, call)
                        .await
                }
                Err(e) => Err(e),
            };
        };
        match self
            .baseline_change(tool, op, call, Change::Remove { service, item })
            .await
        {
            Err(e @ HlError::NotFound { .. }) if call.node.is_some() => {
                // `not_found` is also the helper's answer for an item the
                // record does not hold: only a project that is gone changes it.
                if let Ok(None) = self.located_project(&principal, op, call).await {
                    return Err(compose_baseline::item_for_gone_project(
                        call.node.unwrap_or_default(),
                    ));
                }
                Err(e)
            }
            r => r,
        }
    }

    /// The project `call` locates, when it exists: `Ok(None)` when no project
    /// of that exact name exists on the call's `node` (and a node is named);
    /// every other failure of the lookup is its error. Asks nobody.
    async fn located_project(
        &self,
        principal: &Principal,
        op: &'static str,
        call: Call<'_>,
    ) -> Result<Option<hlctrl_core::types::ServiceMatch>, HlError> {
        // The probe matches the project label exactly: another project's
        // service, container or image carrying the name does not make a gone
        // project exist. A node that cannot be asked is its error, never
        // "gone" ([`discovery::locate_project_exact`]).
        if let Some(node) = call.node {
            let inv = self.load_inventory().await?;
            let exact = hlctrl_core::discovery::locate_project_exact(
                self.runner.as_ref(),
                &inv,
                &self.cfg,
                call.locator,
                node,
            )
            .await?;
            if exact.is_none() {
                return Ok(None);
            }
        }
        let found = crate::approval::deferring(async {
            let (_inv, auth) = self
                .project_target(principal, op, call.locator, call.node)
                .await?;
            Ok::<_, HlError>(auth.project().clone())
        })
        .await;
        match found {
            Ok(m) => Ok(Some(m)),
            Err(HlError::NotFound { .. }) if call.node.is_some() => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Forget the whole baseline record of the project named `call.locator`
    /// on `call.node`, which no longer exists there, and remove its copy
    /// from the history in git. The node's helper proves the project absent
    /// (`conflict`, reason `project_exists`, otherwise) and takes the
    /// project's lock; the answer is `removed: false` when the node held no
    /// record. The principal must be allowed `op` on the project as for any
    /// baseline change (an OAuth client limited to some projects keeps to
    /// them); the helper op is not grantable.
    async fn baseline_forget_orphan(
        &self,
        principal: &Principal,
        tool: &'static str,
        op: &'static str,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        let node = call.node.unwrap_or_default();
        let project = compose_baseline::gone_project(call.locator, node)?;
        let inv = self.load_inventory().await?;
        let host = node_entry(&inv, node)?.ssh_host.clone();
        let gone = hlctrl_core::types::ServiceMatch {
            project: project.as_str().to_string(),
            service: String::new(),
            node: node.to_string(),
            container: String::new(),
            state: String::new(),
            status: String::new(),
            image: String::new(),
            compose_path: String::new(),
            ports: Vec::new(),
            root: None,
        };
        let auth = self.authorize(principal, op, crate::authz::Project(gone))?;
        auth.require(op)?;
        self.enforce_policy(op, Some(project.as_str()), call.reason)?;
        let target = ChangeTarget {
            runner: self.runner.as_ref(),
            node,
            host: &host,
            user: &self.cfg.deploy_user,
            project: &project,
            role: &Role::Admin,
            reason: call.reason,
        };
        let forgotten = compose_baseline::forget(&target, None).await?;
        let logged = self
            .log_change(
                crate::PolicyKey {
                    op,
                    project: Some(project.as_str()),
                },
                "baseline",
                "forget",
                node,
                project.as_str(),
                &call.reason.map(str::to_string),
                call.changelog,
            )
            .await;
        let mut out = serde_json::to_value(&forgotten).unwrap_or_else(|_| json!({}));
        out["changelog"] = logged;
        out["history"] = self
            .baseline_history_removed(node, &project, tool, call.reason)
            .await;
        Ok(out)
    }

    /// The helper op for `change` on the node `node` (at `host`), run as
    /// `run` says: a preview, or the change that must be the previewed one.
    async fn baseline_run(
        &self,
        node: &str,
        host: &str,
        project: &hlctrl_priv::proto::types::ProjectName,
        call: &Call<'_>,
        change: &Change,
        run: Run<'_>,
    ) -> Result<BaselineChanged, HlError> {
        let target = ChangeTarget {
            runner: self.runner.as_ref(),
            node,
            host,
            user: &self.cfg.deploy_user,
            project,
            role: &Role::Admin,
            reason: call.reason,
        };
        match change {
            Change::Set { service } => compose_baseline::set(&target, service, run).await,
            Change::Add { service, item } => {
                compose_baseline::add_item(&target, service.as_ref(), item.clone(), run).await
            }
            Change::Remove { service, item } => {
                compose_baseline::remove(&target, service.as_ref(), item.clone(), run).await
            }
        }
    }
}

/// The tool's result: `node`, `project`, whether the record was `created`,
/// whether anything `changed`, and the `changes`.
fn body(done: &BaselineChanged, changed: bool, changelog: Option<Value>) -> Value {
    let mut v = serde_json::to_value(done).unwrap_or_else(|_| json!({}));
    v["changed"] = json!(changed);
    if let Some(c) = changelog {
        v["changelog"] = c;
    }
    v
}
