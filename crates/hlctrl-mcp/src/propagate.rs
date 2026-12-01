//! Propagating pushes to the server and the nodes.
//!
//! One repository reaches this module: `homelab-state`, through the
//! server's one clone (`Config::state_root`), which this module only pulls
//! (a [`ReadOnlyClone`] view of it). The repo holds the configuration the
//! human admin writes (`inventory/nodes.yaml`, `server.yaml`,
//! `nodes/<host>/policy.yaml`) and the tool-owned directories (`changes/`,
//! `baseline/`; `hlctrl_core::git::ToolArea`) that the server and the CLI
//! commit to.
//!
//! The webhook (`webhook.rs`) answers a verified push at once and hands it
//! to [`Propagator::apply`], which, under the write side of the data guard,
//! records HEAD, pulls the clone, records HEAD again and diffs the two. A
//! push whose every changed path is tool-owned (`hlctrl_core::git::tool_owned`:
//! a changelog entry, a baseline, the server's own commits) is only pulled:
//! one `pull` step, kept as the last state pull, nothing reloaded and no node
//! contacted, so a tool commit never triggers an apply. Any other push is
//! applied: the changed paths are routed by [`route`], which maps only node
//! directories: `nodes/<host>/**` is `policy.sync` on that host's helper, the
//! host resolved against the inventory. A node's policy file is
//! `policy.yaml`, the only name read. Every other path asks for nothing.
//!
//! Two things are checked by every apply (not by a tool-only pull):
//!
//! - `server.yaml` (`Config::server_config_path`): its sha256 is compared with that of
//!   the last successful load. When it differs the file is parsed and the live policy swapped, with
//!   the Loki client its `loki` section names (`SharedPolicy::attach_loki`). An
//!   invalid file (one whose Loki client cannot be built included), or a
//!   missing one once a file has been loaded, keeps the
//!   previous policy (and Loki client) and reports a failed `server_config` step, again at
//!   every later apply until it is fixed (`policy.rs`).
//! - the inventory (`inventory/**`): it must still load (it is read from
//!   disk per use; the fleet's storage capabilities are recomputed from it);
//!   a failure is reported as a failed `inventory` step.
//!
//! A clone that is absent, or a pull that fails, applies nothing: the
//! apply stops at its failed `pull` step, the policy in force stays, and no
//! node is contacted.
//!
//! A webhook apply contacts the nodes whose own `nodes/<host>/` changed,
//! plus the retry set: the nodes whose sync failed or could not reach them in
//! the previous apply that reached its node phase, or in the startup
//! reconcile (a failed pull keeps the earlier set). A failure only a push can
//! fix is not retried: `unknown_node`, `no_policy_file`, `invalid_input`. A
//! push that touches no node's directory contacts no node but the retry set.
//! A push that changes the inventory is what names, enables or moves a node,
//! and it names no node directory of its own, so after its routed syncs every
//! other helper node is reconciled: its digest compared with the clone and
//! synced where they differ. That way a node enabled by an inventory push
//! takes up the policy the repo already holds for it instead of waiting for
//! the next start. In that compare a helper node the repo has no policy file
//! for is skipped, not failed: having no `policy.yaml` is its normal state.
//! When the diff of the pull fails (a failed `diff` step), the changed paths
//! are unknown and every helper node is reconciled instead.
//!
//! A host the inventory does not name is never contacted. When its
//! `nodes/<host>/` is gone from the clone, or it was only in the retry set,
//! it was removed: `skipped` with `node_removed`. Otherwise the push named a
//! node directory for a host the inventory lacks: failed with
//! `unknown_node`, reported once.
//!
//! Once at startup, [`Propagator::reconcile`] pulls the clone first
//! (the steps of an apply up to the node phase: pull, the server policy,
//! inventory), then compares each helper node's policy digest with the sha256
//! of its file in the clone and runs `policy.sync` where they differ, so a
//! push whose webhook was missed, or a node that was down, converges at the
//! next start. A failed pull still reconciles, against the clone as it is.
//! The nodes it fails on enter the retry set.
//!
//! After that reconcile, [`Propagator::update_helpers`] brings each helper
//! node whose helper is older than this server's version up to it
//! (`helper_update` steps, appended to the same startup report). A node whose
//! policy has no `update` section has not opted in and is skipped. There is no
//! update retry: a node not updated then (unreachable, or the update failed)
//! stays as it is until the next server start or `hlctrl privileges
//! --update`, and a failed update step never enters the retry set. Each
//! node it updated is then reconciled again (`policy_sync` steps, the
//! reconcile's replaced in the startup report): an older helper is refused
//! a `policy.sync` whose schema changed since its release, so a node whose
//! policy changed with the release converges in the same startup.
//!
//! The outcome of each step is logged (structured `tracing` fields:
//! `delivery`, `old_head`, `new_head`, `action`, `target`, `outcome`),
//! audited under the system principal, and the last apply (or the startup
//! reconcile, as delivery `startup`) is kept for `/healthz`, as is the last
//! tool-only pull.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

use hlctrl_core::HlError;
use hlctrl_core::config::Config;
pub use hlctrl_core::config::{NODE_POLICY_FILE, NODES_DIR};
use hlctrl_core::git::{PullFailureKind, ReadOnlyClone, tool_owned};
use hlctrl_core::inventory::Inventory;
use hlctrl_core::priv_client::PrivClient;
use hlctrl_core::ssh::SshRunner;

use crate::audit::{
    AuditLog, AuditRecord, CONFIG_APPLY_TOOL, CONFIG_RECONCILE_TOOL, HELPER_UPDATE_TOOL,
    STATE_PULL_TOOL,
};
use crate::fleet::LiveFleet;
use crate::policy::{SERVER_CONFIG_PATH, SharedPolicy};
use crate::sessions::{GrantSessions, OperatorSessions};
use hlctrl_core::helper_update::{NodeUpdate, UpdateOpts, update_node};
use hlctrl_core::priv_client::proto::method::Method;
use hlctrl_core::priv_client::proto::ops::HelperVersion;

/// The delivery an [`ApplyReport`] of the startup reconcile carries.
pub const STARTUP_DELIVERY: &str = "startup";

/// Codes of a node failure that retrying cannot fix: only a push changes
/// them, and a push that does routes the node itself.
const NOT_RETRIED: &[&str] = &["unknown_node", "no_policy_file", "invalid_input"];

/// The state repo's inventory directory: the directory of
/// `Config::inventory_path`, so a push that changes the inventory in any way
/// is one whose changed paths include a path under it.
const INVENTORY_DIR: &str = "inventory";

/// How long the pull may take before the write guard is released.
pub const PULL_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

/// What a changed path asks of the server.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    /// `nodes/<host>/**` changed: `policy.sync` on that node.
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

/// Whether a changed path is the inventory or something beside it: a path in
/// `INVENTORY_DIR` itself, not one that merely starts with its name.
fn under_inventory(path: &str) -> bool {
    path.strip_prefix(INVENTORY_DIR)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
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
    /// The node could not be reached (error `unreachable`), or the
    /// connection was lost after the request was sent, so whether the node
    /// applied it is unknown. Either way the node is retried by the next
    /// apply.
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
    /// `pull`, `diff`, `server_config`, `inventory`, `policy_sync` or
    /// `helper_update`.
    pub action: &'static str,
    /// The node, for `policy_sync` and `helper_update`.
    pub target: Option<String>,
    pub outcome: Outcome,
    /// The node policy's digest after a sync.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// The error code: an `HlError` envelope's `error`; for a pull,
    /// `unreachable` / `diverged` / `locked` / `git` / `timeout`; for
    /// `server.yaml`, `parse` / `io` / `absent`; for a node,
    /// `unknown_node`, `node_removed`, `no_policy_file`, `digest_mismatch`,
    /// `internal`, … (docs/TOOLS.md §Health).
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

/// The outcome of one webhook apply (or of one state-repo pull), as
/// `/healthz` reports it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApplyReport {
    /// `X-Gitea-Delivery`, or [`STARTUP_DELIVERY`] for the startup
    /// reconcile (and the startup pull of the state clone).
    pub delivery: String,
    pub at: Timestamp,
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

/// Applies pushes to the state repo and reconciles node policy. Cheap to
/// clone.
#[derive(Clone)]
pub struct Propagator {
    cfg: Arc<Config>,
    runner: Arc<dyn SshRunner>,
    policy: SharedPolicy,
    /// The data guard over the clone: a pull holds its write side, every
    /// tool that reads the clone its read side.
    state_guard: Arc<tokio::sync::RwLock<()>>,
    /// The `homelab-state` clone (`Config::state_root`), pulled only.
    clone: ReadOnlyClone,
    audit: Option<AuditLog>,
    last_apply: LastApply,
    /// The last push that changed only tool-owned paths (pulled, not
    /// applied), shared with `/healthz`.
    last_state_pull: LastApply,
    /// Held across the node syncs of one apply (or of the
    /// startup reconcile), so two of them never run `policy.sync` on the same
    /// node at once: the helper runs git in one clone per node, and two
    /// concurrent fetches collide on git's lock files.
    node_sync: Arc<tokio::sync::Mutex<()>>,
    /// Nodes whose sync failed in the previous apply: contacted again by the
    /// next one, besides the nodes its diff names.
    retry: Arc<Mutex<BTreeSet<String>>>,
    /// The helper release [`Propagator::update_helpers`] brings nodes to:
    /// this server's own version; `None` when that is not `X.Y.Z`.
    helper_target: Option<HelperVersion>,
    /// How [`Propagator::update_helpers`] waits for a started update.
    update_opts: UpdateOpts,
    /// The server's fleet capabilities, refreshed from the inventory after
    /// every config pull, and the grant sessions told when they change
    /// (`notifications/tools/list_changed`). `None` refreshes nothing.
    fleet: Option<(LiveFleet, GrantSessions)>,
    /// The operator sessions told (`notifications/tools/list_changed`)
    /// when a reload of the server policy changes its `approval` section.
    /// `None` tells no one.
    operator_sessions: Option<OperatorSessions>,
    /// Woken by every push to the state repo (the remote answered, so what an
    /// outage left behind can be pushed now).
    state_retry: Option<Arc<crate::state_retry::StateRetry>>,
}

/// What [`Propagator::pull_and_route`] found: the two heads, the steps so
/// far, the node syncs to run, the helper nodes a push that changed the
/// inventory still owes a digest compare, and whether the push changed only
/// tool-owned paths (and so is only pulled).
struct Routed {
    old_head: Option<String>,
    new_head: Option<String>,
    actions: Vec<StepReport>,
    syncs: Vec<NodeTarget>,
    /// The helper nodes this apply did not route a sync for, when the push
    /// changed the inventory: their digests are compared with the clone once
    /// the routed syncs are done. Empty for every other push, so an ordinary
    /// push still contacts only the nodes it touches.
    reconcile: BTreeSet<String>,
    tools_only: bool,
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
        clone: ReadOnlyClone,
        audit: Option<AuditLog>,
    ) -> Self {
        Self {
            cfg,
            runner,
            policy,
            state_guard,
            clone,
            audit,
            last_apply: LastApply::default(),
            last_state_pull: LastApply::default(),
            node_sync: Arc::default(),
            retry: Arc::default(),
            helper_target: hlctrl_core::helper_update::parse_target(None).ok(),
            update_opts: UpdateOpts::default(),
            fleet: None,
            operator_sessions: None,
            state_retry: None,
        }
    }

    /// This propagator telling `sessions` when a reload changes the
    /// server policy's `approval` section.
    pub fn with_operator_sessions(mut self, sessions: OperatorSessions) -> Self {
        self.operator_sessions = Some(sessions);
        self
    }

    /// This propagator waking the state retry loop (`crate::state_retry`) on
    /// every push it is told of.
    pub(crate) fn with_state_retry(mut self, retry: Arc<crate::state_retry::StateRetry>) -> Self {
        self.state_retry = Some(retry);
        self
    }

    /// This propagator refreshing `fleet` from the inventory after every
    /// config pull, and telling `sessions` when it changes.
    pub fn with_fleet(mut self, fleet: LiveFleet, sessions: GrantSessions) -> Self {
        self.fleet = Some((fleet, sessions));
        self
    }

    /// Recompute the fleet capabilities from the inventory just pulled (read
    /// under the data guard's read side); when they changed, every recorded
    /// grant session is sent `notifications/tools/list_changed`, since a
    /// storage tool may have appeared or gone. An inventory that does not
    /// load changes nothing: its failure is already the `inventory` step.
    async fn refresh_fleet(&self) {
        let Some((fleet, sessions)) = &self.fleet else {
            return;
        };
        let changed = {
            let _guard = self.state_guard.read().await;
            match Inventory::load(&self.cfg.inventory_path()) {
                Ok(inv) => fleet.set_from(&inv),
                Err(_) => false,
            }
        };
        if changed {
            let notified = sessions.notify_all_tools_changed().await;
            info!(
                sent = notified.sent,
                failed = notified.failed,
                "fleet storage capabilities changed; grant sessions notified"
            );
        }
    }

    /// When the policy in force has another `approval` or `principals` section than
    /// `before`, send every recorded operator session
    /// `notifications/tools/list_changed`: which tools carry the approval
    /// flag, and whether `homelab_approve` is listed, follow it. Sent from a
    /// task of its own, so a slow peer never holds the data guard.
    fn notify_if_approval_changed(
        &self,
        before: &crate::approval::config::ApprovalSection,
        principals_before: &crate::principals::PrincipalsSection,
    ) {
        let Some(sessions) = &self.operator_sessions else {
            return;
        };
        let now = self.policy.current();
        if now.approval() == before && now.principals() == principals_before {
            return;
        }
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let notified = sessions.notify_tools_changed().await;
            info!(
                sent = notified.sent,
                failed = notified.failed,
                "server.yaml approval or principals section changed; operator sessions notified"
            );
        });
    }

    /// The last apply's report, shared with `/healthz`.
    pub fn last_apply(&self) -> LastApply {
        self.last_apply.clone()
    }

    /// The report of the last push that changed only tool-owned paths,
    /// shared with `/healthz`.
    pub fn last_state_pull(&self) -> LastApply {
        self.last_state_pull.clone()
    }

    /// Handle the push of `delivery`: pull the clone and diff it. When it
    /// changed something and every changed path is tool-owned, that is all: one
    /// `pull` step, audited as [`STATE_PULL_TOOL`] and kept as the last state
    /// pull. Otherwise apply it: reload what changed, route the changed paths,
    /// run the actions. The nodes contacted are those whose own directory
    /// changed, those whose sync failed in the previous apply, and, after a
    /// push that changed the inventory, every other helper node whose digest
    /// still differs from the clone. Every step is logged and audited; the
    /// report is kept as the last apply and returned.
    pub async fn apply(&self, delivery: &str) -> ApplyReport {
        let at = Timestamp::now();
        if let Some(retry) = &self.state_retry {
            retry.nudge();
        }
        let Routed {
            old_head,
            new_head,
            mut actions,
            syncs,
            reconcile,
            tools_only,
        } = self.pull_and_route(true).await;
        if tools_only {
            let report = ApplyReport {
                delivery: delivery.to_string(),
                at,
                old_head,
                new_head,
                outcome: ApplyReport::overall(&actions),
                actions,
            };
            self.record(STATE_PULL_TOOL, &report.actions, Some(&report))
                .await;
            self.last_state_pull.set(report.clone());
            return report;
        }
        self.refresh_fleet().await;

        // The node syncs run after the write guard is released. The guard
        // keeps tool calls from reading the clone while the pull rewrites it;
        // `policy.sync` reads nothing of the server's clone (the node fetches
        // its own), and each call may take up to the SSH command timeout, so
        // holding the guard across them would stall every inventory and
        // changelog tool for as long as the slowest node takes to answer.
        let _nodes = self.node_sync.lock().await;
        let pulled = actions[0].outcome.applied();
        actions.extend(sync_all(syncs).await);
        if actions.iter().any(|s| s.action == "diff") {
            // The changed paths are unknown: compare every helper node instead.
            self.extend_reconcile(&mut actions, None, false).await;
        } else if !reconcile.is_empty() {
            // The push changed the inventory: compare the helper nodes it did
            // not already sync, and do not fail a node the repo has no policy
            // file for.
            self.extend_reconcile(&mut actions, Some(&reconcile), true)
                .await;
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
        self.record(CONFIG_APPLY_TOOL, &report.actions, Some(&report))
            .await;
        self.last_apply.set(report.clone());
        report
    }

    /// The nodes the next apply retries: those whose sync failed or was
    /// unreachable in `steps`, plus those already waiting that `steps` did not
    /// reach. A failure with a code in [`NOT_RETRIED`] is not retried: only a
    /// push can change it. An apply routes against the retry set before it
    /// takes the node lock, so a concurrent earlier apply can add a node after
    /// this one took its snapshot; replacing the set would forget that node
    /// unretried.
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
                .filter(|s| s.action == "policy_sync" && retried(s))
                .filter_map(|s| s.target.clone()),
        );
    }

    /// The nodes waiting to be retried by the next apply.
    #[cfg(test)]
    fn retry_set(&self) -> BTreeSet<String> {
        self.retry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The reconcile run at startup: the pull and the clone checks of an
    /// apply (so a push missed while the server was down is in the clone
    /// first), then every helper node compared with the clone and synced
    /// where it differs. The nodes it fails on enter the retry set. Logged
    /// and audited, and kept as the last apply with delivery
    /// [`STARTUP_DELIVERY`].
    pub async fn reconcile(&self) -> ApplyReport {
        let at = Timestamp::now();
        let Routed {
            old_head,
            new_head,
            mut actions,
            ..
        } = self.pull_and_route(false).await;
        self.refresh_fleet().await;
        let _nodes = self.node_sync.lock().await;
        self.extend_reconcile(&mut actions, None, false).await;
        self.remember_failures(&actions);
        let report = ApplyReport {
            delivery: STARTUP_DELIVERY.to_string(),
            at,
            old_head,
            new_head,
            outcome: ApplyReport::overall(&actions),
            actions,
        };
        self.record(CONFIG_RECONCILE_TOOL, &report.actions, Some(&report))
            .await;
        self.last_apply.set(report.clone());
        report
    }

    /// The update run at startup, after [`reconcile`](Self::reconcile): every
    /// helper node whose helper is older than this server's version is
    /// updated to it (`helper.update`; a started NixOS upgrade is polled
    /// until the helper reports the version and the unit has finished). A
    /// helper at or past the version is left alone, as is one whose version
    /// is not `X.Y.Z` and one whose policy has no `update` section. One
    /// `helper_update` step per node, run concurrently, so one slow node
    /// does not hold up the others.
    ///
    /// Holds neither the data guard nor the node-sync lock while a node
    /// updates: the inventory is read under the read side of the guard and
    /// the guard released before any node is contacted. The steps are
    /// appended to the startup report `/healthz` serves, logged, and audited
    /// ([`HELPER_UPDATE_TOOL`]). A node that failed or was unreachable is not
    /// retried: it is updated at the next server start or by hand.
    ///
    /// Every node whose helper was updated is then reconciled again, under
    /// the node-sync lock (`policy_sync` steps after the `helper_update`
    /// ones, audited as the reconcile). An older helper may have been
    /// refused the reconcile's `policy.sync` (an op whose schema changed
    /// since its release is refused before it is sent,
    /// `helper_schema_mismatch`); the updated one serves it, so the node's
    /// policy converges in the same startup instead of waiting for the next
    /// push. In the startup report each such node's new `policy_sync` step
    /// replaces the reconcile's, and the retry set is updated from it.
    pub async fn update_helpers(&self) -> ApplyReport {
        let at = Timestamp::now();
        let mut actions = self.update_steps().await;
        actions.sort_by(|a, b| a.target.cmp(&b.target));
        self.record(HELPER_UPDATE_TOOL, &actions, None).await;
        let updated: BTreeSet<String> = actions
            .iter()
            .filter(|s| s.action == "helper_update" && s.outcome == Outcome::Ok)
            .filter_map(|s| s.target.clone())
            .collect();
        let resynced = if updated.is_empty() {
            Vec::new()
        } else {
            let _nodes = self.node_sync.lock().await;
            let steps = match self.reconcile_steps(Some(&updated)).await {
                Ok(steps) => steps,
                Err(inventory) => vec![inventory],
            };
            self.remember_failures(&steps);
            steps
        };
        self.record(CONFIG_RECONCILE_TOOL, &resynced, None).await;
        actions.extend(resynced);
        let report = ApplyReport {
            delivery: STARTUP_DELIVERY.to_string(),
            at,
            old_head: None,
            new_head: None,
            outcome: ApplyReport::overall(&actions),
            actions,
        };
        // Into the startup report `/healthz` serves, unless a webhook apply
        // has replaced it since: that one stays.
        if let Some(mut startup) = self
            .last_apply
            .get()
            .filter(|r| r.delivery == STARTUP_DELIVERY)
        {
            // A node reconciled again after its update: its new step
            // replaces the one the reconcile reported.
            let resynced: BTreeSet<&str> = report
                .actions
                .iter()
                .filter(|s| s.action == "policy_sync")
                .filter_map(|s| s.target.as_deref())
                .collect();
            startup.actions.retain(|s| {
                s.action != "policy_sync"
                    || s.target.as_deref().is_none_or(|t| !resynced.contains(t))
            });
            startup.actions.extend(report.actions.iter().cloned());
            startup.outcome = ApplyReport::overall(&startup.actions);
            self.last_apply.set(startup);
        }
        report
    }

    async fn update_steps(&self) -> Vec<StepReport> {
        let Some(target) = self.helper_target.clone() else {
            return vec![
                StepReport::new("helper_update", None, Outcome::Skipped).because(
                    "unparseable_version",
                    "this server's version is not X.Y.Z; no helper is updated",
                ),
            ];
        };
        let mut tasks = NodeTasks::new("helper_update");
        {
            let _guard = self.state_guard.read().await;
            let inv = match Inventory::load(&self.cfg.inventory_path()) {
                Ok(inv) => inv,
                Err(e) => return vec![StepReport::from_error("inventory", None, &e)],
            };
            let hosts: Vec<String> = inv.helper_nodes().map(|(n, _)| n.to_string()).collect();
            for host in hosts {
                match hlctrl_core::node_ops::node_client(
                    self.runner.as_ref(),
                    &inv,
                    &self.cfg.deploy_user,
                    &host,
                ) {
                    Ok(client) => {
                        let (target, opts) = (target.clone(), self.update_opts);
                        let t = NodeTarget {
                            host: host.clone(),
                            client,
                        };
                        tasks.spawn(&host, async move { update_one(t, &target, &opts).await });
                    }
                    Err(e) => {
                        // Run as a task so the step is reported with the rest.
                        let name = host.clone();
                        tasks.spawn(&host, async move {
                            StepReport::from_error("helper_update", Some(&name), &e)
                        });
                    }
                }
            }
        }
        tasks.joined().await
    }

    /// Update `target` with `opts` instead of this server's version and the
    /// default waits (a test shortens the polls).
    #[cfg(test)]
    fn with_helper_update(mut self, target: HelperVersion, opts: UpdateOpts) -> Self {
        self.helper_target = Some(target);
        self.update_opts = opts;
        self
    }

    /// Append a digest compare of the helper nodes to `steps`: every enabled
    /// helper node, or with `only` just those of them named. An inventory that
    /// does not load is one `inventory` step, unless `steps` already reports
    /// it. With `missing_policy_skipped`, a node the state repo has no policy
    /// file for is reported skipped rather than failed: the inventory names it,
    /// and a node the admin has given no `policy.yaml` is in its normal state,
    /// so it must not fail the apply that merely noticed it.
    async fn extend_reconcile(
        &self,
        steps: &mut Vec<StepReport>,
        only: Option<&BTreeSet<String>>,
        missing_policy_skipped: bool,
    ) {
        let more = match self.reconcile_steps(only).await {
            Ok(more) => more,
            Err(inventory) => {
                if steps.iter().all(|s| s.action != "inventory") {
                    steps.push(inventory);
                }
                return;
            }
        };
        steps.extend(more.into_iter().map(|s| {
            if missing_policy_skipped && s.error.as_deref() == Some("no_policy_file") {
                StepReport::new("policy_sync", s.target.as_deref(), Outcome::Skipped)
                    .because("no_policy_file", s.detail.unwrap_or_default())
            } else {
                s
            }
        }));
    }

    /// Under the write guard: HEAD, pull, HEAD of the clone, and the
    /// actions that read it (inventory, the server policy). With `route_nodes`,
    /// the diff first: a push that changed something, all of it tool-owned, stops there
    /// (`tools_only`, nothing reloaded); otherwise the diff's routing, plus the
    /// retry set: the node syncs are returned resolved, to run once the guard
    /// is released. Without it (the startup reconcile compares every node
    /// anyway) there is no diff and no node. A failed pull — an absent clone
    /// included — stops here: nothing is reloaded and no node is routed.
    async fn pull_and_route(&self, route_nodes: bool) -> Routed {
        let _guard = self.state_guard.write().await;
        let (old, new, pull) = pull_clone(&self.clone).await;
        let (Some(old), Some(new)) = (old.clone(), new) else {
            return Routed {
                old_head: old,
                new_head: None,
                actions: vec![pull],
                syncs: vec![],
                reconcile: BTreeSet::new(),
                tools_only: false,
            };
        };
        let mut steps = vec![pull];

        let diff = if !route_nodes {
            None
        } else if old == new {
            Some(Ok(Vec::new()))
        } else {
            Some(self.clone.diff_names(&old, &new).await)
        };
        // Nothing changed (an earlier delivery pulled this push already) is
        // not tool-only: the apply still checks the files and retries.
        if let Some(Ok(paths)) = &diff
            && !paths.is_empty()
            && paths.iter().all(|p| tool_owned(p))
        {
            return Routed {
                old_head: Some(old),
                new_head: Some(new),
                actions: steps,
                syncs: vec![],
                reconcile: BTreeSet::new(),
                tools_only: true,
            };
        }

        // Checked by every apply, whatever the diff says: a broken file
        // stays reported until it is fixed.
        let path = self.cfg.server_config_path();
        let approval_before = self.policy.current().approval().clone();
        let principals_before = self.policy.current().principals().clone();
        match self.policy.reload_if_changed(&path) {
            Ok(true) => {
                steps.push(StepReport::new("server_config", None, Outcome::Ok));
                self.notify_if_approval_changed(&approval_before, &principals_before);
            }
            Ok(false) => {}
            Err(e) => {
                steps.push(
                    StepReport::new("server_config", None, Outcome::Failed).because(
                        e.code(),
                        format!(
                            "{}: {e}",
                            path.file_name()
                                .map_or_else(|| SERVER_CONFIG_PATH.into(), |n| n.to_string_lossy())
                        ),
                    ),
                );
            }
        }
        let inventory = Inventory::load(&self.cfg.inventory_path());
        match &inventory {
            Err(e) => steps.push(StepReport::from_error("inventory", None, e)),
            Ok(inv) => crate::policy::warn_unknown_nodes(&self.policy.current(), inv),
        }
        let done = |steps, syncs, reconcile| Routed {
            old_head: Some(old.clone()),
            new_head: Some(new.clone()),
            actions: steps,
            syncs,
            reconcile,
            tools_only: false,
        };
        let paths = match diff {
            None => return done(steps, vec![], BTreeSet::new()),
            Some(Ok(paths)) => paths,
            Some(Err(e)) => {
                steps.push(StepReport::from_error("diff", None, &e));
                return done(steps, vec![], BTreeSet::new());
            }
        };
        // The inventory names the fleet, so a push that changed it can enable
        // or add a node without touching any node's own directory.
        let inventory_push = paths.iter().any(|p| under_inventory(p));

        let mut syncs = Vec::new();
        let retry: BTreeSet<String> = self
            .retry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let routed: BTreeSet<String> = route(&paths)
            .into_iter()
            .map(|Action::SyncNode(host)| host)
            .collect();
        for host in retry.union(&routed) {
            match &inventory {
                Ok(inv) if inv.get(host).is_none() => {
                    steps.push(self.unknown_host(host, routed.contains(host)));
                }
                Ok(inv) => match self.node_target(inv, host) {
                    Ok(t) => syncs.push(t),
                    Err(step) => steps.push(step),
                },
                Err(e) => steps.push(StepReport::from_error("policy_sync", Some(host), e)),
            }
        }
        // After an inventory push, the helper nodes it did not already route
        // get the digest compare: the node the push enabled or moved is one of
        // them, and its policy is already in the clone.
        let reconcile = match &inventory {
            Ok(inv) if inventory_push => {
                let synced: BTreeSet<&str> = syncs.iter().map(|t| t.host.as_str()).collect();
                inv.helper_nodes()
                    .map(|(n, _)| n.to_string())
                    .filter(|n| !synced.contains(n.as_str()))
                    .collect()
            }
            _ => BTreeSet::new(),
        };
        done(steps, syncs, reconcile)
    }

    /// The step for `host`, which the inventory does not name. It was
    /// removed when its directory is gone from the clone, or when only the
    /// retry set named it (the push did not): `skipped`, `node_removed`.
    /// Otherwise the push names a node directory for a host the inventory
    /// lacks: failed, `unknown_node`. Neither is retried.
    fn unknown_host(&self, host: &str, routed: bool) -> StepReport {
        let dir_present = self.node_dir(host).is_some_and(|d| d.is_dir());
        if routed && dir_present {
            StepReport::new("policy_sync", Some(host), Outcome::Failed).because(
                "unknown_node",
                format!("{NODES_DIR}/{host} names no inventory node"),
            )
        } else {
            StepReport::new("policy_sync", Some(host), Outcome::Skipped).because(
                "node_removed",
                format!("{host}: no longer in the inventory; nothing to sync"),
            )
        }
    }

    /// `nodes/<host>` in the clone, when `host` is a single path
    /// segment; `None` for a name that cannot be a directory there.
    fn node_dir(&self, host: &str) -> Option<std::path::PathBuf> {
        if host.is_empty() || host == "." || host == ".." || host.contains('/') {
            return None;
        }
        Some(self.cfg.state_root.join(NODES_DIR).join(host))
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

    /// Compare every helper node's policy digest (or, with `only`, every one
    /// of those nodes) with its file in the clone and sync the ones that
    /// differ; `Err` is the `inventory` step when the inventory does not
    /// load.
    async fn reconcile_steps(
        &self,
        only: Option<&BTreeSet<String>>,
    ) -> Result<Vec<StepReport>, StepReport> {
        let mut steps = Vec::new();
        let mut checks = Vec::new();
        {
            // Read side: the clone is read, not written.
            let _guard = self.state_guard.read().await;
            let inv = Inventory::load(&self.cfg.inventory_path())
                .map_err(|e| StepReport::from_error("inventory", None, &e))?;
            let hosts: Vec<String> = inv
                .helper_nodes()
                .map(|(n, _)| n.to_string())
                .filter(|n| only.is_none_or(|o| o.contains(n)))
                .collect();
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
        Ok(steps)
    }

    /// `sha256:<hex>` of `host`'s policy file in the clone; a failed step
    /// when the repo has none.
    fn expected_digest(&self, host: &str) -> Result<String, StepReport> {
        // The inventory names the directory; one that is not a single path
        // segment names no node directory.
        let Some(dir) = self.node_dir(host) else {
            return Err(
                StepReport::new("policy_sync", Some(host), Outcome::Failed).because(
                    "invalid_input",
                    format!("{host:?} cannot name a directory under {NODES_DIR}"),
                ),
            );
        };
        let path = dir.join(NODE_POLICY_FILE);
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
            // The step report is where the error becomes text: its code
            // stays `io`, its detail names the file.
            Err(e) => Err(StepReport::new("policy_sync", Some(host), Outcome::Failed)
                .because("io", format!("{}: {e}", path.display()))),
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
            if matches!(tool, CONFIG_RECONCILE_TOOL | HELPER_UPDATE_TOOL)
                && s.outcome == Outcome::Skipped
                && s.error.is_none()
            {
                continue;
            }
            let kind = match tool {
                STATE_PULL_TOOL => "state",
                HELPER_UPDATE_TOOL => "helper",
                _ => "config",
            };
            let mut t = json!({"type": kind, "action": s.action, "outcome": s.outcome.as_str()});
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

/// HEAD, `git pull --ff-only` (bounded by [`PULL_TIMEOUT`]) and HEAD again
/// of `git`, the caller holding the write guard: the two heads (each `None`
/// when it could not be read, the second also when the pull failed) and the
/// `pull` step.
async fn pull_clone(git: &ReadOnlyClone) -> (Option<String>, Option<String>, StepReport) {
    let old = match git.head().await {
        Ok(h) => h,
        Err(e) => return (None, None, StepReport::from_error("pull", None, &e)),
    };
    match tokio::time::timeout(PULL_TIMEOUT, git.pull()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            match e.kind {
                PullFailureKind::Diverged => error!(
                    old_head = %old,
                    error = %e.error,
                    "state repo pull failed: diverged history, manual reset of the clone required"
                ),
                PullFailureKind::Locked => error!(
                    old_head = %old,
                    error = %e.error,
                    "state repo pull failed: a git lock file is in the clone (a git that was \
                     killed, or one still running); remove it once no git runs there"
                ),
                PullFailureKind::Unreachable | PullFailureKind::Other => {}
            }
            return (
                Some(old),
                None,
                StepReport::new("pull", None, Outcome::Failed)
                    .because(e.kind.code(), e.error.to_string()),
            );
        }
        Err(_elapsed) => {
            return (
                Some(old),
                None,
                StepReport::new("pull", None, Outcome::Failed).because(
                    "timeout",
                    format!("git pull timed out after {}s", PULL_TIMEOUT.as_secs()),
                ),
            );
        }
    }
    match git.head().await {
        Ok(new) => (
            Some(old),
            Some(new),
            StepReport::new("pull", None, Outcome::Ok),
        ),
        Err(e) => (Some(old), None, StepReport::from_error("pull", None, &e)),
    }
}

/// `sha256:<hex>` of a policy file's bytes: the form the helper reports.
pub fn file_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// Whether a node step's failure is retried by the next apply: it could not
/// reach the node, or failed with a code a retry can change.
fn retried(s: &StepReport) -> bool {
    match s.outcome {
        Outcome::Unreachable => true,
        Outcome::Failed => !s.error.as_deref().is_some_and(|c| NOT_RETRIED.contains(&c)),
        Outcome::Ok | Outcome::Skipped => false,
    }
}

/// Node tasks, each spawned with the node it works on, so a task that
/// panics is still reported against its node.
struct NodeTasks {
    /// The step `action` a task that panicked is reported under.
    action: &'static str,
    set: tokio::task::JoinSet<StepReport>,
    hosts: HashMap<tokio::task::Id, String>,
}

impl NodeTasks {
    fn new(action: &'static str) -> Self {
        Self {
            action,
            set: tokio::task::JoinSet::new(),
            hosts: HashMap::new(),
        }
    }

    fn spawn<F>(&mut self, host: &str, task: F)
    where
        F: std::future::Future<Output = StepReport> + Send + 'static,
    {
        let handle = self.set.spawn(task);
        self.hosts.insert(handle.id(), host.to_string());
    }

    /// Every task's report; a task that panicked or was cancelled is
    /// reported as failed (`internal`) against its node.
    async fn joined(mut self) -> Vec<StepReport> {
        let mut out = Vec::new();
        while let Some(r) = self.set.join_next().await {
            out.push(r.unwrap_or_else(|e| {
                let host = self.hosts.get(&e.id()).map(String::as_str);
                StepReport::new(self.action, host, Outcome::Failed)
                    .because("internal", format!("{} task failed: {e}", self.action))
            }));
        }
        out
    }
}

/// `policy.sync` on each node, concurrently; a node that cannot be reached
/// is reported as such and does not hold up the others.
async fn sync_all(targets: Vec<NodeTarget>) -> Vec<StepReport> {
    let mut tasks = NodeTasks::new("policy_sync");
    for t in targets {
        let host = t.host.clone();
        tasks.spawn(&host, async move {
            match t.client.sync_policy().await {
                Ok(digest) => StepReport {
                    digest: Some(digest),
                    ..StepReport::new("policy_sync", Some(&t.host), Outcome::Ok)
                },
                Err(e) => StepReport::from_error("policy_sync", Some(&t.host), &e),
            }
        });
    }
    let mut out = tasks.joined().await;
    out.sort_by(|a, b| a.target.cmp(&b.target));
    out
}

/// For each `(node, expected digest)`, the node's digest now, and a
/// `policy.sync` where it differs.
async fn check_all(checks: Vec<(NodeTarget, String)>) -> Vec<StepReport> {
    let mut tasks = NodeTasks::new("policy_sync");
    for (t, expected) in checks {
        let host = t.host.clone();
        tasks.spawn(&host, async move { check_one(t, &expected).await });
    }
    tasks.joined().await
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

/// Bring one node's helper to `target` if it is behind: a `helper_update`
/// step. No lock is held; [`update_node`] plans (a helper at or past the
/// target is not sent the update) and polls a started NixOS upgrade until it
/// has finished.
///
/// A node whose policy has no `update` section (`unavailable`, feature
/// `update`, reason `not_configured`) has not opted in to remote updates:
/// it is skipped, with a detail and no error, so the startup report of a
/// fleet that has not opted in stays `ok`. A helper that predates
/// `helper.update` (`unsupported_operation` for that op) is skipped the same
/// way, so a fleet being bootstrapped stays `ok`. Every other failure fails
/// the step.
async fn update_one(t: NodeTarget, target: &HelperVersion, opts: &UpdateOpts) -> StepReport {
    let host = t.host.as_str();
    let skipped = |detail: String| {
        let mut s = StepReport::new("helper_update", Some(host), Outcome::Skipped);
        s.detail = Some(detail);
        s
    };
    match update_node(&t.client, target, opts).await {
        NodeUpdate::Updated { from, to, .. } => {
            let mut s = StepReport::new("helper_update", Some(host), Outcome::Ok);
            s.detail = Some(format!("{host}: helper {from} -> {to}"));
            s
        }
        NodeUpdate::Unchanged { version } | NodeUpdate::Ahead { version } => {
            skipped(format!("{host}: helper {version}, target {target}"))
        }
        NodeUpdate::Unparseable { version } => {
            StepReport::new("helper_update", Some(host), Outcome::Skipped).because(
                "unparseable_version",
                format!("{host}: helper version {version:?} is not X.Y.Z; not updated"),
            )
        }
        NodeUpdate::Failed { error } if not_opted_in(&error) => skipped(format!(
            "{host}: the node's policy has no update section; not updated"
        )),
        NodeUpdate::Failed { error } if predates_update(&error) => skipped(format!(
            "{host}: the node's helper predates helper.update; bootstrap it with \
             packaging/ansible/update-binary.sh"
        )),
        NodeUpdate::Failed { error } => update_failure(host, &error),
        NodeUpdate::Unverified {
            from, to, error, ..
        } => StepReport::new("helper_update", Some(host), Outcome::Failed).because(
            "unverified",
            format!("{host}: helper {from} -> {to} installed but not verified: {error}"),
        ),
        NodeUpdate::Timeout {
            state,
            helper_version,
            detail,
        } => StepReport::new("helper_update", Some(host), Outcome::Failed).because(
            "timeout",
            format!(
                "{host}: helper {}, update state {state:?}{}",
                helper_version.as_deref().unwrap_or("unknown"),
                detail.map(|d| format!(" ({d})")).unwrap_or_default(),
            ),
        ),
    }
}

/// A helper that does not serve `helper.update` at all (an older helper) answers it `unsupported_operation`. It cannot update itself, so it
/// is bootstrapped by hand rather than failed.
fn predates_update(e: &HlError) -> bool {
    matches!(e, HlError::UnsupportedOperation { op, .. } if op == Method::HelperUpdate.as_str())
}

/// The helper's refusal of a node whose policy has no `update` section.
fn not_opted_in(e: &HlError) -> bool {
    matches!(e, HlError::Helper { error, .. }
        if error.kind == hlctrl_priv::proto::ErrorKind::Unavailable
            && error.data_str("feature") == Some("update")
            && error.data_str("reason") == Some("not_configured"))
}

/// The `helper_update` step for a failed call. A helper's own error is
/// reported under its kind (`unavailable`, `validation_failed`,
/// `command_failed`, …) rather than the envelope's `helper`, which names
/// none.
fn update_failure(host: &str, e: &HlError) -> StepReport {
    let mut step = StepReport::from_error("helper_update", Some(host), e);
    if let HlError::Helper { error, .. } = e {
        step.error = Some(error.kind.as_str().to_string());
    }
    step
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
