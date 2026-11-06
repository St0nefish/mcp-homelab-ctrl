//! `hlctrl privileges`: `--check` asks each node's helper who it is;
//! `--update` brings each helper to a release ([`update_nodes`], on the
//! `hlctrl_core::node_ops::helper_update` that backs `homelab_helper_update`,
//! and [`log_updates`], the changelog entry the tool writes for `--reason`);
//! `--status` reports each helper's
//! version against this build's and its update state ([`status_nodes`], on
//! the `hlctrl_core::node_ops::helper_status` that backs
//! `homelab_helper_status`).
//!
//! Every privileged operation on a node is a call to its `hlctrl-priv`
//! helper, so "is this node set up for hlctrl" reduces to "does the helper
//! answer, and does it agree with this client". The check is one `meta.hello`
//! per node (through a relay session as the `hlctrl` user) and reports what
//! the helper says about itself: its version, the protocol range it speaks, how
//! many ops it serves and the digest of the policy it enforces.
//!
//! A node marked `helper: false` in the inventory (a firewall) carries no
//! helper and is not contacted: it is reported `skipped` with the reason
//! `helper: false`, and it neither passes nor fails the check. A missing
//! `docker_root` does not skip a node. `--update` and `--status` skip it the
//! same way in a scan of every node, but refuse it when it is named with
//! `--node`, as their MCP tools do.
//!
//! A real incompatibility between this client and a helper (the client's
//! protocol outside the helper's range, ops of this client's catalogue the
//! helper does not serve, a helper that reports no op schema digests, or ops
//! whose params or result schema digests differ from this build's) is a
//! warning line, never a failure of the check. An op whose schemas differ in
//! a way the client refuses is named with `refused` in its warning and listed
//! in the JSON's `refused_ops`: every call to it on that node fails with
//! `helper_schema_mismatch` before anything is sent. A different build
//! version alone is not a warning: both versions are shown (`helper 0.3.0
//! (client 0.3.1)`). A node that cannot be reached (`unreachable`) or that
//! has no helper listening (`helper_unavailable`) fails the check.

use hlctrl_core::HlError;
use hlctrl_core::changelog::{ChangeRecord, EntryMode, log_change};
use hlctrl_core::config::Config;
use hlctrl_core::error::envelope;
use hlctrl_core::fs::capability::{Filesystem, features_mismatch};
use hlctrl_core::git::GitRepo;
use hlctrl_core::helper_update::{NodeUpdate, UpdateOpts};
use hlctrl_core::inventory::{Inventory, NodeEntry};
use hlctrl_core::node_ops::{HelperStatus, helper_status, helper_update};
use hlctrl_core::priv_client::HelloInfo;
use hlctrl_core::priv_client::proto::ops::{HelperVersion, UpdateAction};
use hlctrl_core::priv_client::proto::version::{BUILD_VERSION, VersionSkew};
use hlctrl_core::ssh::SshRunner;
use serde_json::{Value, json};
use std::sync::Arc;

/// Why a helper-less node was not asked.
pub const SKIPPED_NO_HELPER: &str = "helper: false";

/// What one node answered.
#[derive(Debug)]
pub struct NodeReport {
    pub node: String,
    pub host: String,
    /// The filesystem the inventory declares for the node, cross-checked
    /// against the helper's reported features ([`Self::warnings`]).
    pub filesystem: Filesystem,
    pub result: NodeCheck,
}

/// The outcome of checking one node.
#[derive(Debug)]
pub enum NodeCheck {
    /// The helper answered `meta.hello`.
    Answered(Arc<HelloInfo>),
    /// The node was asked and did not answer.
    Failed(HlError),
    /// The node was not asked: it carries no helper.
    Skipped { reason: &'static str },
}

impl NodeReport {
    /// The check passed for this node: its helper answered.
    pub fn answered(&self) -> bool {
        matches!(self.result, NodeCheck::Answered(_))
    }

    /// The check failed for this node: it was asked and did not answer.
    pub fn failed(&self) -> bool {
        matches!(self.result, NodeCheck::Failed(_))
    }

    /// The real incompatibilities between this client and the node's helper
    /// (protocol out of range, catalogue ops missing, no schema digests,
    /// differing op schemas), as display text, then a disagreement between
    /// the inventory's `filesystem` and the binaries the helper reports
    /// ([`features_mismatch`]). A build-version difference alone is not one.
    pub fn warnings(&self) -> Vec<String> {
        match &self.result {
            NodeCheck::Answered(info) => info
                .skew
                .iter()
                .map(ToString::to_string)
                .chain(features_mismatch(self.filesystem, &info.hello.features))
                .collect(),
            NodeCheck::Failed(_) | NodeCheck::Skipped { .. } => Vec::new(),
        }
    }
}

/// The check passed: no node failed and at least one node answered. A
/// skipped node counts neither way, so an inventory whose every node is
/// skipped checked nothing and does not pass.
pub fn check_passed(reports: &[NodeReport]) -> bool {
    reports.iter().any(NodeReport::answered) && !reports.iter().any(NodeReport::failed)
}

/// `node` as an enabled inventory entry, or every enabled node when `node` is
/// `None`.
///
/// # Errors
///
/// [`HlError::UnknownNode`] when `node` is not an enabled inventory entry.
fn resolve_targets<'a>(
    inv: &'a Inventory,
    node: Option<&'a str>,
) -> Result<Vec<(&'a str, &'a NodeEntry)>, HlError> {
    Ok(match node {
        Some(name) => {
            let entry =
                inv.get(name)
                    .filter(|e| e.enabled)
                    .ok_or_else(|| HlError::UnknownNode {
                        node: name.to_string(),
                    })?;
            vec![(name, entry)]
        }
        None => inv.enabled_nodes().collect(),
    })
}

/// `meta.hello` on `node`, or on every enabled node when `node` is `None`.
///
/// A node marked `helper: false` is reported [`NodeCheck::Skipped`] and is
/// never contacted.
///
/// # Errors
///
/// [`HlError::UnknownNode`] when `node` is not an enabled inventory entry.
/// A node that does not answer is not an error here: it is a report whose
/// `result` is [`NodeCheck::Failed`].
pub async fn check_nodes(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: Option<&str>,
) -> Result<Vec<NodeReport>, HlError> {
    let targets = resolve_targets(inv, node)?;
    let probes = targets.into_iter().map(|(node, entry)| async move {
        let result = if entry.has_helper() {
            match runner.priv_client(&entry.ssh_host, user).hello().await {
                Ok(info) => NodeCheck::Answered(info),
                Err(e) => NodeCheck::Failed(e),
            }
        } else {
            NodeCheck::Skipped {
                reason: SKIPPED_NO_HELPER,
            }
        };
        NodeReport {
            node: node.to_string(),
            host: entry.ssh_host.clone(),
            filesystem: entry.filesystem,
            result,
        }
    });
    Ok(futures::future::join_all(probes).await)
}

/// What `--update` did to one node.
#[derive(Debug)]
pub struct UpdateReport {
    pub node: String,
    pub host: String,
    pub result: NodeUpdateResult,
    /// The changelog outcome ([`log_updates`]) of a result that changed the
    /// node; `None` before logging and for one that changed nothing.
    pub changelog: Option<Value>,
}

/// The outcome of updating one node.
#[derive(Debug)]
pub enum NodeUpdateResult {
    /// What `node_ops::helper_update` made of the node, a refusal of it (a
    /// `--node` marked `helper: false`) included as [`NodeUpdate::Failed`].
    Done(NodeUpdate),
    /// The node was not asked: a scan of every node skips one that carries
    /// no helper.
    Skipped { reason: &'static str },
}

impl UpdateReport {
    /// The node was asked to update.
    pub fn attempted(&self) -> bool {
        matches!(self.result, NodeUpdateResult::Done(_))
    }

    /// The node failed or timed out.
    pub fn failed(&self) -> bool {
        matches!(&self.result, NodeUpdateResult::Done(u) if u.is_failure())
    }
}

/// The retype target for `privileges --update` over every enabled node.
pub const ALL_NODES_TARGET: &str = "all-nodes";

/// Confirm `privileges --update` before any node is asked: with `yes` nothing
/// is asked; otherwise `confirm` is asked to have the node name retyped (or
/// `all-nodes` for a scan of every node) and refuses when stdin is not a
/// terminal or the answer does not match.
///
/// # Errors
///
/// What `confirm` returns.
pub fn confirm_update(
    node: Option<&str>,
    target: &hlctrl_core::priv_client::proto::ops::HelperVersion,
    yes: bool,
    confirm: &dyn Fn(&str) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let retype = node.unwrap_or(ALL_NODES_TARGET);
    if !yes {
        eprintln!(
            "privileges --update replaces the helper binary with release {target} on {}",
            hlctrl_core::display_escape::escape_line(match node {
                Some(n) => n,
                None => "every enabled helper node",
            })
        );
    }
    crate::node_cmds::confirmed(yes, retype, confirm)
}

/// `node_ops::helper_update` (the call behind `homelab_helper_update`) to
/// `target` on `node`, or on every enabled node when `node` is `None`, the
/// nodes concurrently. A helper at or past the target is not sent the update.
/// A scan of every node skips one marked `helper: false` without contacting
/// it; a `--node` marked so is refused as the tool refuses it (`not_found`,
/// `data.reason: no_helper`).
///
/// # Errors
///
/// [`HlError::UnknownNode`] when `node` is not an enabled inventory entry. A
/// node that fails is a report, not an error.
pub async fn update_nodes(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: Option<&str>,
    target: &HelperVersion,
    opts: &UpdateOpts,
) -> Result<Vec<UpdateReport>, HlError> {
    let named = node.is_some();
    let targets = resolve_targets(inv, node)?;
    let runs = targets.into_iter().map(|(node, entry)| async move {
        let result = if named || entry.has_helper() {
            NodeUpdateResult::Done(
                match helper_update(runner, inv, user, node, target, opts).await {
                    Ok(u) => u,
                    Err(error) => NodeUpdate::Failed { error },
                },
            )
        } else {
            NodeUpdateResult::Skipped {
                reason: SKIPPED_NO_HELPER,
            }
        };
        UpdateReport {
            node: node.to_string(),
            host: entry.ssh_host.clone(),
            result,
            changelog: None,
        }
    });
    Ok(futures::future::join_all(runs).await)
}

/// Record each update that changed a node in the changelog under `reason`,
/// the entry `homelab_helper_update` writes (area `helper`, op `update`, the
/// subject of [`NodeUpdate::changelog_subject`]), one node after another.
/// Without a reason no entry is written (`{"logged": false, "reason": "no
/// reason"}`); a changelog failure never fails the update.
pub async fn log_updates(
    cfg: &Config,
    target: &HelperVersion,
    reason: Option<&str>,
    reports: &mut [UpdateReport],
) {
    let git = GitRepo::new(&cfg.state_root);
    let guard = tokio::sync::RwLock::new(());
    for r in reports.iter_mut() {
        let NodeUpdateResult::Done(u) = &r.result else {
            continue;
        };
        let Some(subject) = u.changelog_subject(target) else {
            continue;
        };
        r.changelog = Some(
            log_change(
                cfg,
                &git,
                &guard,
                ChangeRecord {
                    area: "helper",
                    op: "update",
                    node: &r.node,
                    subject: &subject,
                },
                reason,
                EntryMode::Write,
            )
            .await,
        );
    }
}

/// The JSON shape of an [`update_nodes`] result: one object per node with
/// the tool's fields ([`NodeUpdate::to_json`], and `changelog` for a change),
/// or `status: "skipped"` and its `reason`.
pub fn update_json(user: &str, target: &HelperVersion, reports: &[UpdateReport]) -> Value {
    let nodes: Vec<Value> = reports
        .iter()
        .map(|r| {
            let mut body = match &r.result {
                NodeUpdateResult::Done(u) => u.to_json(),
                NodeUpdateResult::Skipped { reason } => {
                    json!({ "status": "skipped", "reason": reason })
                }
            };
            body["node"] = json!(r.node);
            body["host"] = json!(r.host);
            if let Some(c) = &r.changelog {
                body["changelog"] = c.clone();
            }
            body
        })
        .collect();
    json!({ "user": user, "target_version": target.as_str(), "nodes": nodes })
}

/// One line per node.
pub fn render_update_table(reports: &[UpdateReport]) -> String {
    let mut out = String::new();
    for r in reports {
        let line = match &r.result {
            NodeUpdateResult::Done(NodeUpdate::Unchanged { version }) => {
                format!("unchanged: helper already {version}")
            }
            NodeUpdateResult::Done(NodeUpdate::Ahead { version }) => format!(
                "ahead: helper {version} is newer; not updated (a downgrade is installed by hand)"
            ),
            NodeUpdateResult::Done(NodeUpdate::Unparseable { version }) => {
                format!("unparseable_version: helper version {version:?} is not X.Y.Z; not updated")
            }
            NodeUpdateResult::Done(
                u @ NodeUpdate::Unverified {
                    from, to, error, ..
                },
            ) => {
                let body = envelope(error);
                format!(
                    "unverified: helper {from} -> {to} installed but not verified ({}: {}); \
                     to roll back, {}",
                    body["error"].as_str().unwrap_or("error"),
                    body["message"].as_str().unwrap_or_default(),
                    u.to_json()["rollback"].as_str().unwrap_or_default(),
                )
            }
            NodeUpdateResult::Done(NodeUpdate::Updated {
                action, from, to, ..
            }) => {
                let how = match action {
                    UpdateAction::Installed => "installed",
                    UpdateAction::Started => "upgraded",
                    UpdateAction::Unchanged => "unchanged",
                };
                format!("{how}: helper {from} -> {to}")
            }
            NodeUpdateResult::Done(NodeUpdate::Failed { error }) => {
                let body = envelope(error);
                format!(
                    "{}: {}",
                    body["error"].as_str().unwrap_or("error"),
                    body["message"].as_str().unwrap_or_default(),
                )
            }
            NodeUpdateResult::Done(NodeUpdate::Timeout {
                state,
                helper_version,
                detail,
            }) => format!(
                "timeout: helper still {}, update {}{}",
                helper_version.as_deref().unwrap_or("unknown"),
                state.map_or("state unknown".to_string(), |s| format!("{s:?}")
                    .to_lowercase()),
                detail
                    .as_deref()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default(),
            ),
            NodeUpdateResult::Skipped { reason } => format!("skipped: {reason}"),
        };
        out.push_str(&format!("{} ({}): {line}\n", r.node, r.host));
    }
    out
}

/// What `--status` found on one node.
#[derive(Debug)]
pub struct StatusReport {
    pub node: String,
    pub host: String,
    pub result: NodeStatusResult,
}

/// The outcome of asking one node for its helper status.
#[derive(Debug)]
pub enum NodeStatusResult {
    /// The node was asked: its status, or the structured error it failed with.
    Done(Box<Result<HelperStatus, HlError>>),
    /// The node was not asked: it carries no helper.
    Skipped { reason: &'static str },
}

impl StatusReport {
    /// The node was asked and did not answer.
    pub fn failed(&self) -> bool {
        matches!(&self.result, NodeStatusResult::Done(r) if r.is_err())
    }

    /// The node was asked.
    pub fn attempted(&self) -> bool {
        matches!(self.result, NodeStatusResult::Done(_))
    }
}

/// `node_ops::helper_status` (the call behind `homelab_helper_status`) on
/// `node`, or on every enabled node when `node` is `None`, the nodes
/// concurrently. A scan of every node skips one marked `helper: false`
/// without contacting it; a `--node` marked so is refused as the tool
/// refuses it (`not_found`, `data.reason: no_helper`).
///
/// # Errors
///
/// [`HlError::UnknownNode`] when `node` is not an enabled inventory entry. A
/// node that fails is a report, not an error.
pub async fn status_nodes(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: Option<&str>,
    client_version: &HelperVersion,
) -> Result<Vec<StatusReport>, HlError> {
    let named = node.is_some();
    let targets = resolve_targets(inv, node)?;
    let runs = targets.into_iter().map(|(node, entry)| async move {
        let result = if named || entry.has_helper() {
            NodeStatusResult::Done(Box::new(
                helper_status(runner, inv, user, node, client_version).await,
            ))
        } else {
            NodeStatusResult::Skipped {
                reason: SKIPPED_NO_HELPER,
            }
        };
        StatusReport {
            node: node.to_string(),
            host: entry.ssh_host.clone(),
            result,
        }
    });
    Ok(futures::future::join_all(runs).await)
}

/// A serialized status (the tool's fields) as a JSON object.
fn status_value(s: &HelperStatus) -> Value {
    match serde_json::to_value(s) {
        Ok(v @ Value::Object(_)) => v,
        _ => json!({}),
    }
}

/// The JSON shape of a [`status_nodes`] result: one object per node with the
/// tool's fields (`helper_version`, `client_version`, `plan`, `platform`,
/// `state`, `detail`), a failed node's own error envelope, or
/// `status: "skipped"` and its `reason`. Each also carries `node` and `host`.
pub fn status_json(user: &str, reports: &[StatusReport]) -> Value {
    let nodes: Vec<Value> = reports
        .iter()
        .map(|r| {
            let mut body = match &r.result {
                NodeStatusResult::Done(res) => match res.as_ref() {
                    Ok(s) => status_value(s),
                    Err(e) => envelope(e),
                },
                NodeStatusResult::Skipped { reason } => {
                    json!({ "status": "skipped", "reason": reason })
                }
            };
            body["node"] = json!(r.node);
            body["host"] = json!(r.host);
            body
        })
        .collect();
    json!({ "user": user, "nodes": nodes })
}

/// One field of a serialized status as display text (`-` when null).
fn field(v: &Value, key: &str) -> String {
    match &v[key] {
        Value::Null => "-".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A table of nodes: node, helper version, client version, plan, platform,
/// state and detail. A failed node shows `error` as its state and the error
/// code and message as its detail; a skipped one its reason.
pub fn render_status_table(reports: &[StatusReport]) -> String {
    let dash = || "-".to_string();
    let mut rows: Vec<[String; 7]> = vec![
        [
            "NODE", "HELPER", "CLIENT", "PLAN", "PLATFORM", "STATE", "DETAIL",
        ]
        .map(String::from),
    ];
    for r in reports {
        let row = match &r.result {
            NodeStatusResult::Done(res) => match res.as_ref() {
                Ok(s) => {
                    let v = status_value(s);
                    [
                        r.node.clone(),
                        field(&v, "helper_version"),
                        field(&v, "client_version"),
                        field(&v, "plan"),
                        field(&v, "platform"),
                        field(&v, "state"),
                        field(&v, "detail"),
                    ]
                }
                Err(e) => {
                    let body = envelope(e);
                    [
                        r.node.clone(),
                        dash(),
                        dash(),
                        dash(),
                        dash(),
                        "error".to_string(),
                        format!(
                            "{}: {}",
                            body["error"].as_str().unwrap_or("error"),
                            body["message"].as_str().unwrap_or_default()
                        ),
                    ]
                }
            },
            NodeStatusResult::Skipped { reason } => [
                r.node.clone(),
                dash(),
                dash(),
                dash(),
                dash(),
                "skipped".to_string(),
                (*reason).to_string(),
            ],
        };
        rows.push(row);
    }
    let mut widths = [0usize; 7];
    for row in &rows {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.chars().count());
        }
    }
    let mut out = String::new();
    for row in &rows {
        let cells: Vec<String> = row
            .iter()
            .zip(widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        out.push_str(cells.join("  ").trim_end());
        out.push('\n');
    }
    out
}

/// The JSON shape of a [`check_nodes`] result.
///
/// A node that did not answer carries its error's own `error` code
/// (`unreachable`, `helper_unavailable`, ...) and message; a node that was
/// not asked carries `status: "skipped"` and its `reason`.
pub fn privileges_json(user: &str, reports: &[NodeReport]) -> Value {
    let nodes: Vec<Value> = reports
        .iter()
        .map(|r| match &r.result {
            NodeCheck::Answered(info) => json!({
                "node": r.node,
                "host": r.host,
                "status": "ok",
                "helper_version": info.hello.helper_version,
                "client_version": BUILD_VERSION,
                "protocol":{ "min": info.hello.protocol.min, "max": info.hello.protocol.max },
                "ops": info.hello.ops.len(),
                "policy_digest": info.hello.policy_digest,
                "op_digests": !info.hello.op_digests.is_empty(),
                "schema_mismatch": schema_mismatch_json(info),
                "refused_ops": info
                    .skew
                    .iter()
                    .flat_map(VersionSkew::refused_ops)
                    .map(|m| m.op.as_str())
                    .collect::<Vec<_>>(),
                "warnings": r.warnings(),
            }),
            NodeCheck::Failed(e) => {
                let body = envelope(e);
                json!({
                    "node": r.node,
                    "host": r.host,
                    "status": body["error"],
                    "message": body["message"],
                })
            }
            NodeCheck::Skipped { reason } => json!({
                "node": r.node,
                "host": r.host,
                "status": "skipped",
                "reason": reason,
            }),
        })
        .collect();
    json!({ "user": user, "nodes": nodes })
}

/// Every op whose schemas differ between this client and the helper, with
/// which schemas differ and whether the client refuses it.
fn schema_mismatch_json(info: &HelloInfo) -> Vec<Value> {
    info.skew
        .iter()
        .flat_map(VersionSkew::mismatched_ops)
        .map(|m| {
            json!({
                "op": m.op.as_str(),
                "params": m.params,
                "result": m.result,
                "refused": m.refused,
            })
        })
        .collect()
}

/// The helper's version, followed by this client's when they differ: the
/// difference is informational, not a warning.
fn helper_version_text(helper: &str) -> String {
    if helper == BUILD_VERSION {
        helper.to_string()
    } else {
        format!("{helper} (client {BUILD_VERSION})")
    }
}

/// One line per node, then one `warning:` line per real incompatibility
/// between this client and the node's helper.
pub fn render_table(reports: &[NodeReport]) -> String {
    let mut out = String::new();
    for r in reports {
        match &r.result {
            NodeCheck::Answered(info) => {
                out.push_str(&format!(
                    "{} ({}): helper {}, protocol {}-{}, {} ops, policy {}\n",
                    r.node,
                    r.host,
                    helper_version_text(&info.hello.helper_version),
                    info.hello.protocol.min,
                    info.hello.protocol.max,
                    info.hello.ops.len(),
                    info.hello.policy_digest,
                ));
                for w in r.warnings() {
                    out.push_str(&format!("  warning: {w}\n"));
                }
            }
            NodeCheck::Failed(e) => {
                let body = envelope(e);
                out.push_str(&format!(
                    "{} ({}): {}: {}\n",
                    r.node,
                    r.host,
                    body["error"].as_str().unwrap_or("error"),
                    body["message"].as_str().unwrap_or_default(),
                ));
            }
            NodeCheck::Skipped { reason } => {
                out.push_str(&format!("{} ({}): skipped: {reason}\n", r.node, r.host));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::SshError;
    use hlctrl_core::helper_update::parse_target;
    use hlctrl_core::priv_client::testing::FakeHelper;
    use hlctrl_core::priv_client::{HelloCell, PolicyCell, PrivClient, PrivTransport};

    #[test]
    fn update_is_confirmed_by_node_or_all_nodes_unless_yes() {
        use std::cell::RefCell;
        let target = parse_target(Some("1.2.3")).unwrap();
        let asked = RefCell::new(Vec::new());
        let ok = |t: &str| {
            asked.borrow_mut().push(t.to_string());
            Ok(())
        };
        confirm_update(Some("charlie"), &target, false, &ok).unwrap();
        confirm_update(None, &target, false, &ok).unwrap();
        confirm_update(None, &target, true, &ok).unwrap();
        assert_eq!(*asked.borrow(), ["charlie", "all-nodes"]);
        let no = |_: &str| Err(anyhow::anyhow!("declined"));
        assert!(confirm_update(None, &target, false, &no).is_err());
    }

    fn inventory() -> Inventory {
        Inventory::from_str(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    \
             docker_root: /srv/docker\n    enabled: true\n  \
             off:\n    ssh_host: off-host\n    ssh_user: admin\n    docker_root: /srv/docker\n    \
             enabled: false\n",
        )
        .expect("inventory parses")
    }

    /// `charlie` plus an enabled firewall with `docker_root: null`, the shape
    /// of the real `pfsense` entry.
    fn inventory_with_firewall() -> Inventory {
        Inventory::from_str(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    \
             docker_root: /srv/docker\n    enabled: true\n  \
             pfsense:\n    ssh_host: gate01\n    ssh_user: admin\n    context: null\n    docker_root: null\n    helper: false\n    \
             enabled: true\n",
        )
        .expect("inventory parses")
    }

    #[tokio::test]
    async fn update_reports_each_node_and_skips_a_helper_less_one() {
        use hlctrl_core::priv_client::proto::ops::{HelperUpdate, HelperUpdateResult, Platform};
        let fake = FakeHelper::new();
        fake.with_helper_version("0.1.0");
        let flip = fake.clone();
        fake.on::<HelperUpdate, _>(move |p| {
            // The installed binary reports the requested version.
            flip.with_helper_version(&p.version.to_string());
            Ok(HelperUpdateResult {
                platform: Platform::Debian,
                action: UpdateAction::Installed,
                from: "0.1.0".into(),
                to: p.version.to_string(),
            })
        });
        let target = parse_target(Some("0.2.0")).unwrap();
        let reports = update_nodes(
            &fake,
            &inventory_with_firewall(),
            "admin",
            None,
            &target,
            &UpdateOpts::default(),
        )
        .await
        .expect("runs");
        assert_eq!(reports.len(), 2);
        assert!(!reports.iter().any(UpdateReport::failed));
        let value = update_json("admin", &target, &reports);
        assert_eq!(value["target_version"], "0.2.0");
        let by = |n: &str| {
            value["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["node"] == n)
                .unwrap()
                .clone()
        };
        assert_eq!(by("charlie")["status"], "updated");
        assert_eq!(by("charlie")["to"], "0.2.0");
        assert_eq!(by("pfsense")["status"], "skipped");
        let table = render_update_table(&reports);
        assert!(
            table.contains("charlie (charlie-host): installed: helper 0.1.0 -> 0.2.0"),
            "{table}"
        );
        assert!(
            table.contains("pfsense (gate01): skipped: helper: false"),
            "{table}"
        );
    }

    #[tokio::test]
    async fn update_failure_carries_the_error_envelope_and_fails() {
        // No `helper.update` handler: the fake helper refuses the op.
        let fake = FakeHelper::new();
        fake.with_helper_version("0.0.1");
        let target = parse_target(None).unwrap();
        let reports = update_nodes(
            &fake,
            &inventory(),
            "admin",
            Some("charlie"),
            &target,
            &UpdateOpts::default(),
        )
        .await
        .expect("runs");
        assert!(reports[0].failed());
        let value = update_json("admin", &target, &reports);
        assert_eq!(value["nodes"][0]["status"], "failed");
        assert!(value["nodes"][0]["error"]["error"].is_string());
        let err = update_nodes(
            &fake,
            &inventory(),
            "admin",
            Some("nope"),
            &target,
            &UpdateOpts::default(),
        )
        .await
        .expect_err("unknown");
        assert!(matches!(err, HlError::UnknownNode { .. }));
    }

    /// The same plan as the tool: a helper newer than the target is not sent
    /// the update (no `downgrade` refusal, no failure), and is not logged.
    #[tokio::test]
    async fn update_of_a_helper_ahead_is_not_sent_and_does_not_fail() {
        use hlctrl_core::priv_client::proto::ops::HelperUpdate;
        let fake = FakeHelper::new();
        fake.with_helper_version("0.3.0");
        fake.on::<HelperUpdate, _>(|_| panic!("a helper ahead must not be sent the update"));
        let target = parse_target(Some("0.2.0")).unwrap();
        let mut reports = update_nodes(
            &fake,
            &inventory(),
            "admin",
            Some("charlie"),
            &target,
            &UpdateOpts::default(),
        )
        .await
        .expect("runs");
        assert!(!reports[0].failed());
        let dir = tempfile::tempdir().unwrap();
        log_updates(
            &Config::with_state_root(dir.path()),
            &target,
            Some("r"),
            &mut reports,
        )
        .await;
        assert!(reports[0].changelog.is_none());
        let value = update_json("admin", &target, &reports);
        assert_eq!(value["nodes"][0]["status"], "ahead");
        assert_eq!(value["nodes"][0]["version"], "0.3.0");
        assert!(render_update_table(&reports).contains("ahead: helper 0.3.0"));
    }

    /// A named `helper: false` node is refused by the shared function with the
    /// tool's `not_found` / `no_helper`, and fails the command.
    #[tokio::test]
    async fn update_and_status_of_a_named_helper_less_node_are_refused() {
        let fake = FakeHelper::new();
        let target = parse_target(None).unwrap();
        let reports = update_nodes(
            &fake,
            &inventory_with_firewall(),
            "admin",
            Some("pfsense"),
            &target,
            &UpdateOpts::default(),
        )
        .await
        .expect("runs");
        assert!(reports[0].failed());
        let value = update_json("admin", &target, &reports);
        assert_eq!(value["nodes"][0]["error"]["error"], "not_found");
        assert_eq!(value["nodes"][0]["error"]["data"]["reason"], "no_helper");
        let reports = status_nodes(
            &fake,
            &inventory_with_firewall(),
            "admin",
            Some("pfsense"),
            &target,
        )
        .await
        .expect("runs");
        assert!(reports[0].failed());
        assert_eq!(
            status_json("admin", &reports)["nodes"][0]["error"],
            "not_found"
        );
        assert!(fake.calls().is_empty());
    }

    /// `--reason` writes the entry the tool writes for an update that changed
    /// the node; without it none is written.
    #[tokio::test]
    async fn an_update_that_changed_a_node_is_logged_under_the_reason() {
        use hlctrl_core::priv_client::proto::ops::{HelperUpdate, HelperUpdateResult, Platform};
        let fake = FakeHelper::new();
        fake.with_helper_version("0.1.0");
        let flip = fake.clone();
        fake.on::<HelperUpdate, _>(move |p| {
            flip.with_helper_version(p.version.as_str());
            Ok(HelperUpdateResult {
                platform: Platform::Debian,
                action: UpdateAction::Installed,
                from: "0.1.0".into(),
                to: p.version.to_string(),
            })
        });
        let target = parse_target(Some("0.2.0")).unwrap();
        let (inv, opts) = (inventory(), UpdateOpts::default());
        let run = || update_nodes(&fake, &inv, "admin", Some("charlie"), &target, &opts);
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::with_state_root(dir.path());
        let mut reports = run().await.expect("runs");
        log_updates(&cfg, &target, None, &mut reports).await;
        assert_eq!(
            reports[0].changelog,
            Some(json!({"logged": false, "reason": "no reason"}))
        );
        fake.with_helper_version("0.1.0");
        let mut reports = run().await.expect("runs");
        log_updates(&cfg, &target, Some("roll out"), &mut reports).await;
        // The state root is not a git checkout, so the entry cannot land;
        // what matters is that it was attempted and is in the body.
        let value = update_json("admin", &target, &reports);
        assert!(
            value["nodes"][0]["changelog"].get("logged").is_some(),
            "{value}"
        );
        assert_ne!(
            value["nodes"][0]["changelog"]["reason"], "no reason",
            "{value}"
        );
    }

    fn status_fake(version: &str) -> FakeHelper {
        use hlctrl_core::priv_client::proto::ops::{
            HelperUpdateStatus, HelperUpdateStatusResult, Platform, UpdateState,
        };
        let fake = FakeHelper::new();
        fake.with_helper_version(version);
        fake.on::<HelperUpdateStatus, _>(move |_| {
            Ok(HelperUpdateStatusResult {
                platform: Platform::Debian,
                state: UpdateState::Idle,
                installed_version: "0.0.1".into(),
                detail: None,
            })
        });
        fake
    }

    #[tokio::test]
    async fn status_reports_version_plan_and_state_and_skips_a_helper_less_node() {
        let fake = OnlyCharlie(status_fake("0.0.1"));
        let client = parse_target(None).unwrap();
        let reports = status_nodes(&fake, &inventory_with_firewall(), "admin", None, &client)
            .await
            .expect("runs");
        assert_eq!(reports.len(), 2);
        assert!(!reports.iter().any(StatusReport::failed));
        assert!(reports[0].attempted() && !reports[1].attempted());
        let value = status_json("admin", &reports);
        let by = |n: &str| {
            value["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["node"] == n)
                .unwrap()
                .clone()
        };
        let charlie = by("charlie");
        assert_eq!(charlie["helper_version"], "0.0.1");
        assert_eq!(charlie["client_version"], BUILD_VERSION);
        assert_eq!(charlie["plan"], "behind");
        assert_eq!(charlie["platform"], "debian");
        assert_eq!(charlie["state"], "idle");
        assert!(charlie["detail"].is_null());
        assert_eq!(charlie["host"], "charlie-host");
        assert_eq!(by("pfsense")["status"], "skipped");
        assert_eq!(by("pfsense")["reason"], "helper: false");
        let table = render_status_table(&reports);
        let first = table.lines().next().unwrap();
        assert!(first.starts_with("NODE"), "{table}");
        assert!(
            first.contains("PLAN") && first.contains("DETAIL"),
            "{table}"
        );
        let charlie_row = table.lines().find(|l| l.starts_with("charlie")).unwrap();
        assert!(charlie_row.contains("behind"), "{table}");
        assert!(charlie_row.contains("debian"), "{table}");
        let skipped = table.lines().find(|l| l.starts_with("pfsense")).unwrap();
        assert!(
            skipped.contains("skipped") && skipped.contains("helper: false"),
            "{table}"
        );
    }

    #[tokio::test]
    async fn status_of_a_helper_without_update_status_shows_no_state() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.0.1");
        let fake = OnlyCharlie(fake);
        let client = parse_target(None).unwrap();
        let reports = status_nodes(
            &fake,
            &inventory_with_firewall(),
            "admin",
            Some("charlie"),
            &client,
        )
        .await
        .expect("runs");
        assert!(!reports[0].failed());
        let value = status_json("admin", &reports);
        assert_eq!(value["nodes"][0]["plan"], "behind");
        assert!(value["nodes"][0]["state"].is_null());
        let table = render_status_table(&reports);
        let row = table.lines().find(|l| l.starts_with("charlie")).unwrap();
        assert!(
            row.contains("behind") && row.trim_end().ends_with(" -"),
            "{table}"
        );
    }

    #[tokio::test]
    async fn status_of_an_unknown_node_is_an_error_before_any_call() {
        let client = parse_target(None).unwrap();
        for name in ["nope", "off"] {
            let err = status_nodes(
                &FakeHelper::new(),
                &inventory(),
                "admin",
                Some(name),
                &client,
            )
            .await
            .expect_err("not an enabled node");
            assert!(matches!(err, HlError::UnknownNode { .. }), "{name}: {err}");
        }
    }

    #[tokio::test]
    async fn status_of_a_node_that_is_down_keeps_its_unreachable_envelope() {
        let client = parse_target(None).unwrap();
        let reports = status_nodes(&DownNodes, &inventory(), "admin", Some("charlie"), &client)
            .await
            .expect("runs");
        assert!(reports[0].failed());
        let value = status_json("admin", &reports);
        assert_eq!(value["nodes"][0]["error"], "unreachable");
        assert_eq!(value["nodes"][0]["node"], "charlie");
        let table = render_status_table(&reports);
        assert!(table.contains("unreachable: "), "{table}");
    }

    #[test]
    fn a_bad_target_version_is_invalid_input() {
        assert!(matches!(
            parse_target(Some("1.2")),
            Err(HlError::InvalidInput { .. })
        ));
        assert_eq!(parse_target(None).unwrap().as_str(), BUILD_VERSION);
    }

    #[tokio::test]
    async fn an_answering_helper_is_reported_with_its_hello() {
        let reports = check_nodes(&FakeHelper::new(), &inventory(), "admin", None)
            .await
            .expect("check runs");
        assert_eq!(reports.len(), 1, "the disabled node is not checked");
        assert!(reports[0].answered());
        assert!(check_passed(&reports));

        let value = privileges_json("admin", &reports);
        assert_eq!(value["nodes"][0]["status"], "ok");
        assert_eq!(value["nodes"][0]["node"], "charlie");
        assert!(value["nodes"][0]["ops"].as_u64().unwrap() > 0);
        assert!(
            value["nodes"][0]["policy_digest"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );

        let table = render_table(&reports);
        assert!(table.starts_with("charlie (charlie-host): helper "), "{table}");
        assert!(table.contains(" ops, policy sha256:"), "{table}");
    }

    #[tokio::test]
    async fn an_unknown_or_disabled_node_is_an_error_before_any_call() {
        for name in ["nope", "off"] {
            let err = check_nodes(&FakeHelper::new(), &inventory(), "admin", Some(name))
                .await
                .expect_err("not an enabled node");
            assert!(matches!(err, HlError::UnknownNode { .. }), "{name}: {err}");
        }
    }

    struct DownTransport(String);

    #[async_trait::async_trait]
    impl PrivTransport for DownTransport {
        async fn connect(&self) -> Result<hlctrl_core::priv_client::HelperConn, HlError> {
            Err(SshError::connection(&self.0, "connection refused").into())
        }

        async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError> {
            Ok(Arc::new(HelloCell::new()))
        }

        async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError> {
            Ok(Arc::new(PolicyCell::new()))
        }
    }

    struct DownNodes;

    #[async_trait::async_trait]
    impl SshRunner for DownNodes {
        async fn run_remote(
            &self,
            host: &str,
            _user: &str,
            _command: &hlctrl_core::remote_cmd::RemoteCmd,
        ) -> Result<hlctrl_core::ssh::SshOutput, SshError> {
            panic!("ran a shell command on {host}");
        }

        fn priv_client(&self, host: &str, _user: &str) -> PrivClient {
            PrivClient::new(host, Arc::new(DownTransport(host.to_string())))
        }
    }

    #[tokio::test]
    async fn a_node_that_is_down_is_reported_unreachable_and_fails_the_check() {
        let reports = check_nodes(&DownNodes, &inventory(), "admin", Some("charlie"))
            .await
            .expect("check runs");
        assert!(!reports[0].answered());
        assert!(!check_passed(&reports));

        let value = privileges_json("admin", &reports);
        assert_eq!(value["nodes"][0]["status"], "unreachable");

        let table = render_table(&reports);
        assert!(
            table.starts_with("charlie (charlie-host): unreachable: "),
            "{table}"
        );
    }

    /// Answers on `charlie-host` alone; contacting any other host panics, so a
    /// helper-less node that was asked fails the test.
    struct OnlyCharlie(FakeHelper);

    #[async_trait::async_trait]
    impl SshRunner for OnlyCharlie {
        async fn run_remote(
            &self,
            host: &str,
            _user: &str,
            _command: &hlctrl_core::remote_cmd::RemoteCmd,
        ) -> Result<hlctrl_core::ssh::SshOutput, SshError> {
            panic!("ran a shell command on {host}");
        }

        fn priv_client(&self, host: &str, user: &str) -> PrivClient {
            assert_eq!(host, "charlie-host", "contacted a helper-less node");
            self.0.priv_client(host, user)
        }
    }

    /// A node marked `helper: false` is not contacted, is reported
    /// `skipped: helper: false`, and does not fail the check.
    #[tokio::test]
    async fn a_helper_less_node_is_skipped_and_does_not_fail_the_check() {
        let runner = OnlyCharlie(FakeHelper::new());
        let reports = check_nodes(&runner, &inventory_with_firewall(), "admin", None)
            .await
            .expect("check runs");
        assert_eq!(reports.len(), 2);
        assert!(reports[0].answered());
        assert!(matches!(
            reports[1].result,
            NodeCheck::Skipped {
                reason: SKIPPED_NO_HELPER
            }
        ));
        assert!(check_passed(&reports), "a skipped node must not fail it");

        let value = privileges_json("admin", &reports);
        assert_eq!(value["nodes"][1]["node"], "pfsense");
        assert_eq!(value["nodes"][1]["status"], "skipped");
        assert_eq!(value["nodes"][1]["reason"], "helper: false");

        let table = render_table(&reports);
        assert!(
            table.contains("pfsense (gate01): skipped: helper: false\n"),
            "{table}"
        );

        // Named alone, it is skipped too, and a check of nothing does not pass.
        let reports = check_nodes(
            &runner,
            &inventory_with_firewall(),
            "admin",
            Some("pfsense"),
        )
        .await
        .expect("check runs");
        assert!(matches!(reports[0].result, NodeCheck::Skipped { .. }));
        assert!(!check_passed(&reports));
    }

    /// A down docker node still fails the check alongside a skipped one.
    #[tokio::test]
    async fn a_down_docker_node_fails_the_check_beside_a_skipped_one() {
        let reports = check_nodes(&DownNodes, &inventory_with_firewall(), "admin", None)
            .await
            .expect("check runs");
        assert!(reports[0].failed());
        assert!(matches!(reports[1].result, NodeCheck::Skipped { .. }));
        assert!(!check_passed(&reports));
    }

    // -- versioning (§4.6) --------------------------------------------------

    use hlctrl_core::priv_client::proto::digest::op_digest;
    use hlctrl_core::priv_client::proto::method::Method;
    use hlctrl_core::priv_client::proto::ops::{Features, HelloResult, Platform, ProtocolRange};
    use hlctrl_core::priv_client::proto::version::PROTOCOL;

    /// A report for a helper of `version` speaking `[min, max]` and serving
    /// `ops` with this build's schemas, with its skew computed as the client
    /// computes it.
    fn answered(version: &str, min: u32, max: u32, ops: &[Method]) -> Vec<NodeReport> {
        answered_with(version, min, max, ops, |_| {})
    }

    /// As [`answered`], with `edit` applied to the hello first.
    fn answered_with(
        version: &str,
        min: u32,
        max: u32,
        ops: &[Method],
        edit: impl FnOnce(&mut HelloResult),
    ) -> Vec<NodeReport> {
        let mut hello = HelloResult {
            protocol: ProtocolRange { min, max },
            helper_version: version.into(),
            platform: Platform::Debian,
            ops: ops.iter().map(|m| m.as_str().to_string()).collect(),
            features: Features::default(),
            policy_digest: "sha256:00".into(),
            peer_uid: 950,
            op_digests: ops
                .iter()
                .map(|m| (m.as_str().to_string(), op_digest(*m).unwrap().clone()))
                .collect(),
        };
        edit(&mut hello);
        vec![NodeReport {
            node: "charlie".into(),
            host: "charlie-host".into(),
            filesystem: Filesystem::Directory,
            result: NodeCheck::Answered(Arc::new(HelloInfo::new(hello))),
        }]
    }

    /// The inventory's filesystem is cross-checked against the binaries the
    /// helper reports: a disagreement is a warning, never a failure.
    #[test]
    fn a_declared_filesystem_the_helper_cannot_serve_is_a_warning() {
        let mut reports = answered("0.0.1", PROTOCOL, PROTOCOL, Method::ALL);
        reports[0].filesystem = Filesystem::Zfs;
        let w = reports[0].warnings();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("filesystem: zfs"), "{w:?}");
        assert!(check_passed(&reports));

        let mut reports = answered_with("0.0.1", PROTOCOL, PROTOCOL, Method::ALL, |h| {
            h.features.zfs = true;
        });
        assert!(reports[0].warnings()[0].contains("filesystem: directory"));
        reports[0].filesystem = Filesystem::Zfs;
        assert!(reports[0].warnings().is_empty());
    }

    /// Same protocol, every op, another build: no warning, both versions
    /// shown, and the check passes.
    #[test]
    fn a_build_difference_alone_is_shown_but_not_warned() {
        let reports = answered("0.0.1", PROTOCOL, PROTOCOL, Method::ALL);
        assert!(reports[0].warnings().is_empty());
        assert!(check_passed(&reports));

        let table = render_table(&reports);
        assert!(
            table.starts_with(&format!(
                "charlie (charlie-host): helper 0.0.1 (client {BUILD_VERSION}), "
            )),
            "{table}"
        );
        assert!(!table.contains("warning"), "{table}");

        let value = privileges_json("hlctrl", &reports);
        assert_eq!(value["nodes"][0]["helper_version"], "0.0.1");
        assert_eq!(value["nodes"][0]["client_version"], BUILD_VERSION);
        assert_eq!(value["nodes"][0]["warnings"], json!([]));
    }

    #[test]
    fn the_same_build_shows_one_version() {
        let table = render_table(&answered(BUILD_VERSION, PROTOCOL, PROTOCOL, Method::ALL));
        assert!(
            table.starts_with(&format!("charlie (charlie-host): helper {BUILD_VERSION}, ")),
            "{table}"
        );
    }

    /// A helper missing an op this client uses: a warning naming it, and
    /// the check still passes (a warning never fails it).
    #[test]
    fn a_missing_op_is_a_warning_naming_it() {
        let ops: Vec<Method> = Method::ALL
            .iter()
            .copied()
            .filter(|m| *m != Method::DockerPs)
            .collect();
        let reports = answered(BUILD_VERSION, PROTOCOL, PROTOCOL, &ops);
        assert_eq!(
            reports[0].warnings(),
            ["the helper does not serve docker.ps"]
        );
        assert!(check_passed(&reports));
        let table = render_table(&reports);
        assert!(
            table.contains("  warning: the helper does not serve docker.ps\n"),
            "{table}"
        );
        let value = privileges_json("hlctrl", &reports);
        assert_eq!(
            value["nodes"][0]["warnings"],
            json!(["the helper does not serve docker.ps"])
        );
    }

    #[test]
    fn a_protocol_out_of_range_is_a_warning() {
        let reports = answered(BUILD_VERSION, PROTOCOL + 1, PROTOCOL + 2, Method::ALL);
        let w = reports[0].warnings();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("outside the helper's range"), "{w:?}");
    }

    /// An op whose params schema differs is a warning naming it as refused,
    /// and is listed in `refused_ops`; the other ops are unaffected.
    #[test]
    fn a_params_schema_mismatch_is_reported_as_refused() {
        let reports = answered_with("0.3.4", PROTOCOL, PROTOCOL, Method::ALL, |h| {
            h.op_digests.get_mut("nfsd.clients").unwrap().params = "0".repeat(64);
        });
        assert_eq!(
            reports[0].warnings(),
            ["op schemas differ from the helper's: nfsd.clients (params; refused)"]
        );
        assert!(check_passed(&reports));
        let table = render_table(&reports);
        assert!(table.contains("nfsd.clients (params; refused)"), "{table}");
        let value = privileges_json("hlctrl", &reports);
        let node = &value["nodes"][0];
        assert_eq!(node["refused_ops"], json!(["nfsd.clients"]));
        assert_eq!(
            node["schema_mismatch"],
            json!([{"op": "nfsd.clients", "params": true, "result": false, "refused": true}])
        );
        assert_eq!(node["op_digests"], true);
    }

    /// A helper that reports no digests: one warning, nothing refused.
    #[test]
    fn a_helper_without_digests_is_a_warning() {
        let reports = answered_with("0.3.4", PROTOCOL, PROTOCOL, Method::ALL, |h| {
            h.op_digests.clear();
        });
        let w = reports[0].warnings();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("no op schema digests"), "{w:?}");
        let value = privileges_json("hlctrl", &reports);
        assert_eq!(value["nodes"][0]["op_digests"], false);
        assert_eq!(value["nodes"][0]["refused_ops"], json!([]));
        assert_eq!(value["nodes"][0]["schema_mismatch"], json!([]));
    }
}
