//! The server's side of the baseline history in git
//! (`hlctrl_core::baseline_history`): the best-effort copy after a baseline
//! change, and the reconcile at startup.

use serde_json::Value;
use tracing::{info, warn};

use hlctrl_core::git::GitRepo;
use hlctrl_core::inventory::Inventory;

use crate::HomelabServer;

impl HomelabServer {
    /// Copy the record `project` has on `node` (reached at `host`) to the
    /// baseline history in git, for a change `tool` made with `reason`: the
    /// call's `history` value (`committed`, `unchanged` or `pending`).
    /// **Best effort**: the change already happened, so a failure to read,
    /// commit or push is `pending` (and a `warn` log), never an error; the
    /// next reconcile commits it. See [`hlctrl_core::baseline_history`].
    pub(crate) async fn baseline_history(
        &self,
        node: &str,
        host: &str,
        project: &hlctrl_priv::proto::types::ProjectName,
        tool: &str,
        reason: Option<&str>,
    ) -> Value {
        let git = self.state_git();
        let value = hlctrl_core::baseline_history::record(
            &self.history_store(&git),
            &hlctrl_core::baseline_history::HistoryNode {
                runner: self.runner.as_ref(),
                node,
                host,
                user: &self.cfg.deploy_user,
            },
            project,
            &hlctrl_core::baseline_history::Cause::Tool { tool, reason },
        )
        .await
        .to_value();
        self.note_history(&value)
    }

    /// Have the state retry loop finish a `pending` history: `value` as the
    /// call reports it, returned unchanged.
    fn note_history(&self, value: &Value) -> Value {
        if value.get("status").and_then(Value::as_str) == Some("pending") {
            self.state_retry.history_pending();
        }
        value.clone()
    }

    /// Remove `project`'s copy on `node` from the baseline history in git,
    /// after the node's record was forgotten with the project (`tool` made
    /// the call with `reason`): the call's `history` value (`removed`,
    /// `unchanged` or `pending`). **Best effort**, as
    /// [`baseline_history`](Self::baseline_history). See
    /// [`hlctrl_core::baseline_history::remove`].
    pub(crate) async fn baseline_history_removed(
        &self,
        node: &str,
        project: &hlctrl_priv::proto::types::ProjectName,
        tool: &str,
        reason: Option<&str>,
    ) -> Value {
        let git = self.state_git();
        let value = hlctrl_core::baseline_history::remove(
            &self.history_store(&git),
            node,
            project,
            &hlctrl_core::baseline_history::Cause::Tool { tool, reason },
        )
        .await
        .to_value();
        self.note_history(&value)
    }

    /// The state clone the history is committed through.
    fn history_store<'a>(
        &'a self,
        git: &'a GitRepo,
    ) -> hlctrl_core::baseline_history::HistoryStore<'a> {
        hlctrl_core::baseline_history::HistoryStore {
            git,
            branch: &self.cfg.changelog_branch,
            guard: &self.state_guard,
        }
    }

    /// Bring the baseline history up to date for every node (the startup
    /// reconcile): each project's record is read from its node and committed
    /// when git's copy differs; a node that cannot be reached is skipped. Logs
    /// what it did; never fails. `None` when the inventory cannot be read or
    /// the node list is refused.
    pub(crate) async fn reconcile_baseline_history(
        &self,
        origin: &str,
    ) -> Option<hlctrl_core::baseline_history::Reconciled> {
        let inv = {
            let _read = self.state_guard.read().await;
            Inventory::load(&self.cfg.inventory_path())
        };
        let inv = match inv {
            Ok(inv) => inv,
            Err(e) => {
                warn!(error = %e, "baseline history reconcile skipped: the inventory is unreadable");
                return None;
            }
        };
        let git = self.state_git();
        let env = hlctrl_core::baseline_history::ReconcileEnv {
            runner: self.runner.as_ref(),
            inv: &inv,
            cfg: &self.cfg,
            store: self.history_store(&git),
        };
        match hlctrl_core::baseline_history::reconcile(&env, &[], origin).await {
            Ok(report) => {
                let (committed, removed, unchanged, pending, skipped) = report.counts();
                info!(
                    committed,
                    removed, unchanged, pending, skipped, "baseline history reconcile done"
                );
                Some(report)
            }
            Err(e) => {
                warn!(error = %e, "baseline history reconcile failed");
                None
            }
        }
    }
}
