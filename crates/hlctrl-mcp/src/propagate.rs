//! Propagating a `homelab-state` push to the server and the nodes.
//!
//! The webhook (`webhook.rs`) answers a verified push at once and hands it to
//! [`Propagator::apply`], which, under the write side of the state guard,
//! records HEAD, pulls, records HEAD again and diffs the two. The changed
//! paths are routed by [`route`], which maps only node directories:
//! `config/nodes/<host>/**` is `policy.sync` on that host's helper, the host
//! resolved against the inventory. Every other path asks for nothing.
//!
//! Two things are checked after every successful pull, whatever changed:
//!
//! - `config/server.toml`: its sha256 is compared with that of the last
//!   successful load; when it differs the file is parsed and the live policy
//!   swapped. An invalid or missing file keeps the previous policy and
//!   reports a failed `server_config` step, again at every later push until
//!   it is fixed.
//! - the inventory: it must still load (it is read from disk per use:
//!   nothing to swap); a failure is reported as a failed `inventory` step.
//!
//! A webhook apply contacts only the nodes whose own `config/nodes/<host>/`
//! changed, plus the nodes whose sync failed in the previous apply that
//! reached its node phase (a failed pull keeps the earlier set). A push that
//! touches no node's directory contacts no node. When the diff of the pull
//! fails (a failed `diff` step), the changed paths are unknown and every
//! helper node is reconciled instead.
//!
//! Once at startup, [`Propagator::reconcile`] compares each helper node's
//! policy digest with the sha256 of its file in the clone and runs
//! `policy.sync` where they differ, so a push whose webhook was missed, or a
//! node that was down, converges at the next start.
//!
//! The outcome of each step is logged (structured `tracing` fields:
//! `delivery`, `old_head`, `new_head`, `action`, `target`, `outcome`),
//! audited under the system principal, and the last apply is kept for
//! `/healthz`.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

use hlctrl_core::HlError;
use hlctrl_core::config::Config;
use hlctrl_core::git::GitRepo;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::priv_client::PrivClient;
use hlctrl_core::ssh::SshRunner;

use crate::audit::{AuditLog, AuditRecord, STATE_APPLY_TOOL, STATE_RECONCILE_TOOL};
use crate::policy::{PolicyError, SERVER_CONFIG_PATH, SharedPolicy};
use crate::webhook::{PullError, classify_pull_error};

/// How long the pull may take before the write guard is released.
pub const PULL_TIMEOUT: Duration = Duration::from_secs(30);

/// The directory of the node policies in the state repo; a node's file is
/// `<NODES_DIR>/<host>/<NODE_POLICY_FILE>`.
pub const NODES_DIR: &str = "config/nodes";
/// A node's policy file name within its directory.
pub const NODE_POLICY_FILE: &str = "policy.toml";

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

/// What a changed path asks of the server.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    /// `config/nodes/<host>/**` changed: `policy.sync` on that node.
    SyncNode(String),
}

/// The actions a push changing `paths` needs, each once, by node name. Only
/// a file under a node's own directory asks for anything; every other path
/// asks for nothing. Pure: the host of a node path is not resolved here.
pub fn route<S: AsRef<str>>(paths: &[S]) -> Vec<Action> {
    let mut actions = BTreeSet::new();
    for path in paths {
        if let Some(rest) = path
            .as_ref()
            .strip_prefix(NODES_DIR)
            .and_then(|r| r.strip_prefix('/'))
            // A file under the node's directory: `<host>/<something>`.
            && let Some((host, below)) = rest.split_once('/')
            && !host.is_empty()
            && !below.is_empty()
        {
            actions.insert(Action::SyncNode(host.to_string()));
        }
    }
    actions.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

/// How one step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Done.
    Ok,
    /// Nothing to do: the node was in sync, or is
    /// disabled or helper-less.
    Skipped,
    /// The node could not be reached; nothing changed on it.
    Unreachable,
    /// Refused or failed; the previous state stays in force.
    Failed,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Skipped => "skipped",
            Outcome::Unreachable => "unreachable",
            Outcome::Failed => "failed",
        }
    }

    /// Whether the step left things as they should be.
    fn applied(self) -> bool {
        matches!(self, Outcome::Ok | Outcome::Skipped)
    }
}

/// One step of an apply or a reconcile.
///
/// Serialized for `/healthz`, which is unauthenticated: it carries the error
/// code (`error`) but not the message (`detail`), which can name paths and
/// hosts; the message is in the audit log and the server log.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StepReport {
    /// `pull`, `diff`, `server_config`, `inventory` or `policy_sync`.
    pub action: &'static str,
    /// The node, for `policy_sync`.
    pub target: Option<String>,
    pub outcome: Outcome,
    /// The node policy's digest after a sync.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// The error code: an `HlError` envelope's `error`, or `parse` / `io`
    /// for `config/server.toml`, `unknown_node` for an unresolved host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Why, in words: logged and audited, never served.
    #[serde(skip)]
    pub detail: Option<String>,
}

impl StepReport {
    fn new(action: &'static str, target: Option<&str>, outcome: Outcome) -> Self {
        Self {
            action,
            target: target.map(str::to_string),
            outcome,
            digest: None,
            error: None,
            detail: None,
        }
    }

    fn because(mut self, error: &str, detail: impl Into<String>) -> Self {
        self.error = Some(error.to_string());
        self.detail = Some(detail.into());
        self
    }

    /// A step that ended in `e`: `unreachable` for a node that could not be
    /// reached, otherwise failed, with the error's code.
    fn from_error(action: &'static str, target: Option<&str>, e: &HlError) -> Self {
        let outcome = if matches!(e, HlError::Unreachable { .. }) {
            Outcome::Unreachable
        } else {
            Outcome::Failed
        };
        let envelope = hlctrl_core::error::envelope(e);
        let code = envelope["error"].as_str().unwrap_or("error").to_string();
        Self::new(action, target, outcome).because(&code, e.to_string())
    }
}

/// The outcome of one webhook apply, as `/healthz` reports it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApplyReport {
    /// `X-Gitea-Delivery`.
    pub delivery: String,
    pub at: DateTime<Utc>,
    pub old_head: Option<String>,
    pub new_head: Option<String>,
    /// `ok` when every step was `ok` or `skipped`, else `failed`.
    pub outcome: Outcome,
    /// The pull and the routed actions, in order.
    pub actions: Vec<StepReport>,
}

impl ApplyReport {
    fn overall(steps: &[StepReport]) -> Outcome {
        if steps.iter().all(|s| s.outcome.applied()) {
            Outcome::Ok
        } else {
            Outcome::Failed
        }
    }
}

/// The last [`ApplyReport`], shared with `/healthz`.
#[derive(Debug, Clone, Default)]
pub struct LastApply(Arc<Mutex<Option<ApplyReport>>>);

impl LastApply {
    pub fn get(&self) -> Option<ApplyReport> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set(&self, report: ApplyReport) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(report);
    }

    #[cfg(test)]
    pub fn set_for_test(&self, report: ApplyReport) {
        self.set(report);
    }
}

// ---------------------------------------------------------------------------
// Propagator
// ---------------------------------------------------------------------------

/// Applies pushes and reconciles node policy. Cheap to clone.
#[derive(Clone)]
pub struct Propagator {
    cfg: Arc<Config>,
    runner: Arc<dyn SshRunner>,
    policy: SharedPolicy,
    state_guard: Arc<tokio::sync::RwLock<()>>,
    git: GitRepo,
    audit: Option<AuditLog>,
    last_apply: LastApply,
    /// Held across the node syncs of one apply (or of the
    /// startup reconcile), so two of them never run `policy.sync` on the same
    /// node at once: the helper runs git in one clone per node, and two
    /// concurrent fetches collide on git's lock files.
    node_sync: Arc<tokio::sync::Mutex<()>>,
    /// Nodes whose sync failed in the previous apply: contacted again by the
    /// next one, besides the nodes its diff names.
    retry: Arc<Mutex<BTreeSet<String>>>,
}

/// What a node step works on: the node's name and its helper client.
struct NodeTarget {
    host: String,
    client: PrivClient,
}

impl Propagator {
    pub fn new(
        cfg: Arc<Config>,
        runner: Arc<dyn SshRunner>,
        policy: SharedPolicy,
        state_guard: Arc<tokio::sync::RwLock<()>>,
        git: GitRepo,
        audit: Option<AuditLog>,
    ) -> Self {
        Self {
            cfg,
            runner,
            policy,
            state_guard,
            git,
            audit,
            last_apply: LastApply::default(),
            node_sync: Arc::default(),
            retry: Arc::default(),
        }
    }

    /// The last apply's report, shared with `/healthz`.
    pub fn last_apply(&self) -> LastApply {
        self.last_apply.clone()
    }

    /// Apply the push of `delivery`: pull, route the changed paths, run the
    /// actions. The only nodes contacted are those whose own directory
    /// changed and those whose sync failed in the previous apply. Every step
    /// is logged and audited; the report is kept as the last apply and
    /// returned.
    pub async fn apply(&self, delivery: &str) -> ApplyReport {
        let at = Utc::now();
        let (old_head, new_head, mut actions, syncs) = self.pull_and_route().await;

        // The node syncs run after the write guard is released. The guard
        // keeps tool calls from reading the clone while the pull rewrites it;
        // `policy.sync` reads nothing of the server's clone (the node fetches
        // its own), and each call may take up to the SSH command timeout, so
        // holding the guard across them would stall every inventory and
        // changelog tool for as long as the slowest node takes to answer.
        let _nodes = self.node_sync.lock().await;
        let pulled = actions[0].outcome.applied();
        actions.extend(sync_all(syncs).await);
        // The changed paths are unknown: compare every helper node instead.
        if actions.iter().any(|s| s.action == "diff") {
            actions.extend(self.reconcile_steps().await);
        }
        // A failed pull never reached the nodes: keep the earlier retry set.
        if pulled {
            self.remember_failures(&actions);
        }

        let report = ApplyReport {
            delivery: delivery.to_string(),
            at,
            old_head,
            new_head,
            outcome: ApplyReport::overall(&actions),
            actions,
        };
        self.record(STATE_APPLY_TOOL, &report.actions, Some(&report))
            .await;
        self.last_apply.set(report.clone());
        report
    }

    /// The nodes the next apply retries: those whose sync failed or was
    /// unreachable in `steps`, plus those already waiting that `steps` did not
    /// reach. An apply routes against the retry set before it takes the node
    /// lock, so a concurrent earlier apply can add a node after this one took
    /// its snapshot; replacing the set would forget that node unretried.
    fn remember_failures(&self, steps: &[StepReport]) {
        let reached: BTreeSet<&str> = steps
            .iter()
            .filter(|s| s.action == "policy_sync")
            .filter_map(|s| s.target.as_deref())
            .collect();
        let mut retry = self
            .retry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        retry.retain(|host| !reached.contains(host.as_str()));
        retry.extend(
            steps
                .iter()
                .filter(|s| {
                    s.action == "policy_sync"
                        && matches!(s.outcome, Outcome::Failed | Outcome::Unreachable)
                })
                .filter_map(|s| s.target.clone()),
        );
    }

    /// The reconcile run at startup: logged and audited, not kept as an
    /// apply.
    pub async fn reconcile(&self) -> Vec<StepReport> {
        let _nodes = self.node_sync.lock().await;
        let steps = self.reconcile_steps().await;
        self.record(STATE_RECONCILE_TOOL, &steps, None).await;
        steps
    }

    /// Under the write guard: HEAD, pull, HEAD, diff, route, and the actions
    /// that read the clone (inventory, `config/server.toml`); the node syncs
    /// are returned resolved, to run once the guard is released.
    async fn pull_and_route(
        &self,
    ) -> (
        Option<String>,
        Option<String>,
        Vec<StepReport>,
        Vec<NodeTarget>,
    ) {
        let _guard = self.state_guard.write().await;
        let old = match self.git.head().await {
            Ok(h) => h,
            Err(e) => {
                return (
                    None,
                    None,
                    vec![StepReport::from_error("pull", None, &e)],
                    vec![],
                );
            }
        };
        match tokio::time::timeout(PULL_TIMEOUT, self.git.pull()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let class = classify_pull_error(&e.to_string());
                if class == PullError::DivergentHistory {
                    error!(
                        old_head = %old,
                        error = %e,
                        "state repo pull failed: diverged history, manual reset of the clone required"
                    );
                }
                return (
                    Some(old),
                    None,
                    vec![StepReport::from_error("pull", None, &e)],
                    vec![],
                );
            }
            Err(_elapsed) => {
                return (
                    Some(old),
                    None,
                    vec![StepReport::new("pull", None, Outcome::Failed).because(
                        "timeout",
                        format!("git pull timed out after {}s", PULL_TIMEOUT.as_secs()),
                    )],
                    vec![],
                );
            }
        }
        let new = match self.git.head().await {
            Ok(h) => h,
            Err(e) => {
                return (
                    Some(old),
                    None,
                    vec![StepReport::from_error("pull", None, &e)],
                    vec![],
                );
            }
        };
        let mut steps = vec![StepReport::new("pull", None, Outcome::Ok)];

        // Checked after every pull, whatever the diff says: a broken file
        // stays reported until it is fixed.
        let path = self.cfg.state_root.join(SERVER_CONFIG_PATH);
        match self.policy.reload_if_changed(&path) {
            Ok(true) => steps.push(StepReport::new("server_config", None, Outcome::Ok)),
            Ok(false) => {}
            Err(e) => {
                let code = match e {
                    PolicyError::Parse(_) => "parse",
                    PolicyError::Io(_) => "io",
                };
                steps.push(
                    StepReport::new("server_config", None, Outcome::Failed)
                        .because(code, format!("{SERVER_CONFIG_PATH}: {e}")),
                );
            }
        }
        let inventory = Inventory::load(&self.cfg.inventory_path());
        if let Err(e) = &inventory {
            steps.push(StepReport::from_error("inventory", None, e));
        }

        let paths = if old == new {
            Vec::new()
        } else {
            match self.git.diff_names(&old, &new).await {
                Ok(p) => p,
                Err(e) => {
                    steps.push(StepReport::from_error("diff", None, &e));
                    return (Some(old), Some(new), steps, vec![]);
                }
            }
        };

        let mut syncs = Vec::new();
        let mut sync_hosts: BTreeSet<String> = self
            .retry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for Action::SyncNode(host) in route(&paths) {
            sync_hosts.insert(host);
        }
        for host in sync_hosts {
            match &inventory {
                Ok(inv) => match self.node_target(inv, &host) {
                    Ok(t) => syncs.push(t),
                    Err(step) => steps.push(step),
                },
                Err(e) => steps.push(StepReport::from_error("policy_sync", Some(&host), e)),
            }
        }
        (Some(old), Some(new), steps, syncs)
    }

    /// `host`'s helper client, when `host` is an enabled helper node of
    /// `inv`; otherwise the step that says why not.
    fn node_target(&self, inv: &Inventory, host: &str) -> Result<NodeTarget, StepReport> {
        let skipped = |code: &str, why: &str| {
            StepReport::new("policy_sync", Some(host), Outcome::Skipped)
                .because(code, format!("{host}: {why}"))
        };
        let Some(entry) = inv.get(host) else {
            return Err(
                StepReport::new("policy_sync", Some(host), Outcome::Failed).because(
                    "unknown_node",
                    format!("{NODES_DIR}/{host} names no inventory node"),
                ),
            );
        };
        if !entry.enabled {
            return Err(skipped("disabled", "disabled in the inventory"));
        }
        if !entry.has_helper() {
            return Err(skipped("no_helper", "has no helper"));
        }
        let client = hlctrl_core::node_ops::node_client(
            self.runner.as_ref(),
            inv,
            &self.cfg.deploy_user,
            host,
        )
        .map_err(|e| StepReport::from_error("policy_sync", Some(host), &e))?;
        Ok(NodeTarget {
            host: host.to_string(),
            client,
        })
    }

    /// Compare every helper node's policy digest with its file in the clone
    /// and sync the ones that differ.
    async fn reconcile_steps(&self) -> Vec<StepReport> {
        let mut steps = Vec::new();
        let mut checks = Vec::new();
        {
            // Read side: the clone is read, not written.
            let _guard = self.state_guard.read().await;
            let inv = match Inventory::load(&self.cfg.inventory_path()) {
                Ok(inv) => inv,
                Err(e) => return vec![StepReport::from_error("policy_sync", None, &e)],
            };
            let hosts: Vec<String> = inv.helper_nodes().map(|(n, _)| n.to_string()).collect();
            for host in hosts {
                match self.expected_digest(&host) {
                    Ok(expected) => match self.node_target(&inv, &host) {
                        Ok(t) => checks.push((t, expected)),
                        Err(step) => steps.push(step),
                    },
                    Err(step) => steps.push(step),
                }
            }
        }
        steps.extend(check_all(checks).await);
        steps.sort_by(|a, b| a.target.cmp(&b.target));
        steps
    }

    /// `sha256:<hex>` of `host`'s policy file in the clone; a failed step
    /// when the repo has none.
    fn expected_digest(&self, host: &str) -> Result<String, StepReport> {
        // The inventory names the directory; one that is not a single path
        // segment names no node directory.
        if host.is_empty() || host == "." || host == ".." || host.contains('/') {
            return Err(
                StepReport::new("policy_sync", Some(host), Outcome::Failed).because(
                    "invalid_input",
                    format!("{host:?} cannot name a directory under {NODES_DIR}"),
                ),
            );
        }
        let path = self
            .cfg
            .state_root
            .join(NODES_DIR)
            .join(host)
            .join(NODE_POLICY_FILE);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(file_digest(&bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(StepReport::new(
                "policy_sync",
                Some(host),
                Outcome::Failed,
            )
            .because(
                "no_policy_file",
                format!("{host}: no {NODES_DIR}/{host}/{NODE_POLICY_FILE} in the state repo"),
            )),
            Err(e) => Err(StepReport::from_error(
                "policy_sync",
                Some(host),
                &HlError::Io(e),
            )),
        }
    }

    /// Log and audit `steps`.
    async fn record(&self, tool: &str, steps: &[StepReport], apply: Option<&ApplyReport>) {
        let delivery = apply.map(|r| r.delivery.as_str()).unwrap_or("");
        let old_head = apply.and_then(|r| r.old_head.as_deref()).unwrap_or("");
        let new_head = apply.and_then(|r| r.new_head.as_deref()).unwrap_or("");
        let mut rows = Vec::new();
        for s in steps {
            let target = s.target.as_deref().unwrap_or("");
            let detail = s.detail.as_deref().unwrap_or("");
            match s.outcome {
                Outcome::Ok | Outcome::Skipped => info!(
                    delivery,
                    old_head,
                    new_head,
                    action = s.action,
                    target,
                    outcome = s.outcome.as_str(),
                    digest = s.digest.as_deref().unwrap_or(""),
                    detail,
                    "{tool}"
                ),
                Outcome::Unreachable => warn!(
                    delivery,
                    old_head,
                    new_head,
                    action = s.action,
                    target,
                    outcome = s.outcome.as_str(),
                    error = s.error.as_deref().unwrap_or(""),
                    detail,
                    "{tool}"
                ),
                Outcome::Failed => error!(
                    delivery,
                    old_head,
                    new_head,
                    action = s.action,
                    target,
                    outcome = s.outcome.as_str(),
                    error = s.error.as_deref().unwrap_or(""),
                    detail,
                    "{tool}"
                ),
            }
            // A node found in sync changed nothing: logged, not audited, so
            // every startup does not add a row per node.
            if tool == STATE_RECONCILE_TOOL && s.outcome == Outcome::Skipped && s.error.is_none() {
                continue;
            }
            let mut t = json!({"kind": "state", "action": s.action, "outcome": s.outcome.as_str()});
            if let Some(node) = &s.target {
                t["node"] = json!(node);
            }
            if let Some(d) = &s.digest {
                t["digest"] = json!(d);
            }
            if let Some(code) = &s.error {
                t["error"] = json!(code);
            }
            if let Some(r) = apply {
                t["delivery"] = json!(r.delivery);
                t["old_head"] = json!(r.old_head);
                t["new_head"] = json!(r.new_head);
            }
            rows.push(AuditRecord::system(
                tool,
                s.action,
                t,
                s.outcome.applied(),
                s.detail.clone(),
            ));
        }
        if let Some(log) = &self.audit
            && !rows.is_empty()
        {
            // A failure is logged by the audit log itself.
            let _ = log.record_all(rows).await;
        }
    }
}

/// `sha256:<hex>` of a policy file's bytes: the form the helper reports.
pub fn file_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// `policy.sync` on each node, concurrently; a node that cannot be reached
/// is reported as such and does not hold up the others.
async fn sync_all(targets: Vec<NodeTarget>) -> Vec<StepReport> {
    let mut set = tokio::task::JoinSet::new();
    for t in targets {
        set.spawn(async move {
            match t.client.sync_policy().await {
                Ok(digest) => StepReport {
                    digest: Some(digest),
                    ..StepReport::new("policy_sync", Some(&t.host), Outcome::Ok)
                },
                Err(e) => StepReport::from_error("policy_sync", Some(&t.host), &e),
            }
        });
    }
    let mut out = joined(set).await;
    out.sort_by(|a, b| a.target.cmp(&b.target));
    out
}

/// For each `(node, expected digest)`, the node's digest now, and a
/// `policy.sync` where it differs.
async fn check_all(checks: Vec<(NodeTarget, String)>) -> Vec<StepReport> {
    let mut set = tokio::task::JoinSet::new();
    for (t, expected) in checks {
        set.spawn(async move { check_one(t, &expected).await });
    }
    joined(set).await
}

async fn check_one(t: NodeTarget, expected: &str) -> StepReport {
    let host = t.host.as_str();
    let actual = match t.client.policy_digest().await {
        Ok(d) => d,
        Err(e) => return StepReport::from_error("policy_sync", Some(host), &e),
    };
    if actual == expected {
        return StepReport {
            digest: Some(actual),
            ..StepReport::new("policy_sync", Some(host), Outcome::Skipped)
        };
    }
    match t.client.sync_policy().await {
        Ok(digest) if digest == expected => StepReport {
            digest: Some(digest),
            ..StepReport::new("policy_sync", Some(host), Outcome::Ok)
        },
        // The node may have fetched a commit newer than the clone's, or an
        // older one; either way it does not match yet.
        Ok(digest) => StepReport {
            digest: Some(digest.clone()),
            ..StepReport::new("policy_sync", Some(host), Outcome::Failed).because(
                "digest_mismatch",
                format!(
                    "{host}: after policy.sync the node holds {digest}, the state repo {expected}"
                ),
            )
        },
        Err(e) => StepReport::from_error("policy_sync", Some(host), &e),
    }
}

/// Every task's report; a task that panicked is reported as failed.
async fn joined(mut set: tokio::task::JoinSet<StepReport>) -> Vec<StepReport> {
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        out.push(r.unwrap_or_else(|e| {
            StepReport::new("policy_sync", None, Outcome::Failed)
                .because("internal", format!("policy sync task failed: {e}"))
        }));
    }
    out
}

/// A JSON summary of a step list, for the startup log line.
pub fn summary(steps: &[StepReport]) -> Value {
    let count = |o: Outcome| steps.iter().filter(|s| s.outcome == o).count();
    json!({
        "ok": count(Outcome::Ok),
        "skipped": count(Outcome::Skipped),
        "unreachable": count(Outcome::Unreachable),
        "failed": count(Outcome::Failed),
    })
}

#[cfg(test)]
mod tests;
