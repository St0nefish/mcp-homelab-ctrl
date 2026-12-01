//! Catching up what the state repo missed while it was unreachable.
//!
//! Two things are written to the state repo after a tool's change already
//! happened, best effort, so a failure never fails the change:
//!
//! - the **changelog entry**, which an unreachable remote leaves in the clone's
//!   outbox (`hlctrl_core::changelog::outbox`), and
//! - the **baseline history** commit, which a failure reports as
//!   `history: pending`.
//!
//! This is the one loop that finishes both: it flushes the outbox, and re-runs
//! the baseline history reconcile while a `pending` is outstanding. It runs a
//! round at start, after every push to the state repo (the webhook: the remote
//! answers) and every [`TICK`], and backs off after a round that did not
//! finish, up to [`MAX_BACKOFF`]. The
//! outbox is durable (it lives in the clone), and the reconcile recomputes
//! what is missing from the nodes, so nothing is lost across a restart: the
//! first round at start finds both.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tracing::{info, warn};

use hlctrl_core::baseline_history::NodeOutcome;
use hlctrl_core::changelog::outbox::Outbox;

use crate::HomelabServer;

/// How often an idle server looks for something left behind.
const TICK: Duration = Duration::from_secs(60);
/// The longest wait after rounds that kept failing.
const MAX_BACKOFF: Duration = Duration::from_secs(30 * 60);
/// A wake-up never starts a round sooner than this after a failed one, so a
/// run of tool calls during an outage does not hammer the remote.
const MIN_GAP_AFTER_FAILURE: Duration = Duration::from_secs(10);

/// What wakes the loop and what it still owes.
#[derive(Default)]
pub(crate) struct StateRetry {
    wake: tokio::sync::Notify,
    /// A baseline history call reported `pending` and no reconcile has
    /// finished it since.
    history_pending: AtomicBool,
}

impl StateRetry {
    /// Wake the loop: the state repo may be reachable again.
    pub(crate) fn nudge(&self) {
        self.wake.notify_one();
    }

    /// A baseline history call reported `pending`: the loop reconciles at its
    /// next round. It is not woken: a `pending` means the remote just failed,
    /// so a round now would only fail too.
    pub(crate) fn history_pending(&self) {
        self.history_pending.store(true, Ordering::SeqCst);
    }
}

impl HomelabServer {
    /// Flush the changelog outbox, taking the state guard as every other
    /// writer of the clone does. `None` when nothing is queued (or the state
    /// root is not a clone).
    pub(crate) async fn flush_changelog_outbox(
        &self,
    ) -> Option<hlctrl_core::changelog::outbox::FlushReport> {
        let outbox = Outbox::for_clone(&self.cfg.state_root)?;
        if outbox.is_empty() {
            return None;
        }
        let _write = self.state_guard.write().await;
        let report = outbox
            .flush(&self.state_git(), &self.cfg.changelog_branch)
            .await;
        if !report.landed.is_empty() || !report.rejected.is_empty() {
            info!(
                landed = report.landed.len(),
                rejected = report.rejected.len(),
                remaining = report.remaining,
                "changelog outbox flushed"
            );
        }
        if let Some(e) = &report.error {
            warn!(remaining = report.remaining, error = %e, "changelog outbox: the state repo is still not accepting entries");
        }
        Some(report)
    }

    /// One round: flush the outbox, reconcile the baseline history if a
    /// `pending` is outstanding. Returns whether something is still owed (the
    /// loop then backs off).
    pub(crate) async fn state_retry_round(&self, origin: &str) -> bool {
        let mut owed = false;
        if let Some(report) = self.flush_changelog_outbox().await
            && report.remaining > 0
        {
            owed = true;
        }
        if self
            .state_retry
            .history_pending
            .swap(false, Ordering::SeqCst)
        {
            let finished = match self.reconcile_baseline_history(origin).await {
                Some(report) => {
                    let (_, _, _, pending, _) = report.counts();
                    // A node skipped for a git failure is the state repo being
                    // unreachable; a node that was merely unreachable is not
                    // this loop's to chase.
                    let state_repo_down = report.nodes.iter().any(|n| {
                        matches!(&n.outcome, NodeOutcome::Skipped { kind, .. } if kind == "git")
                    });
                    pending == 0 && !state_repo_down
                }
                None => false,
            };
            if !finished {
                self.state_retry
                    .history_pending
                    .store(true, Ordering::SeqCst);
                owed = true;
            }
        }
        owed
    }

    /// Run [`state_retry_round`](Self::state_retry_round) for as long as the
    /// process lives. Aborting the handle stops it between rounds.
    pub(crate) fn spawn_state_retry(&self) -> tokio::task::JoinHandle<()> {
        let server = self.clone();
        tokio::spawn(async move {
            let mut backoff = TICK;
            let mut wait = Duration::ZERO;
            let mut last_failure: Option<tokio::time::Instant> = None;
            loop {
                if !wait.is_zero() {
                    let deadline = tokio::time::Instant::now() + wait;
                    tokio::select! {
                        () = tokio::time::sleep_until(deadline) => {}
                        () = server.state_retry.wake.notified() => {
                            if let Some(failed) = last_failure {
                                tokio::time::sleep_until(failed + MIN_GAP_AFTER_FAILURE).await;
                            }
                        }
                    }
                }
                if server.state_retry_round("retry").await {
                    last_failure = Some(tokio::time::Instant::now());
                    wait = backoff;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                } else {
                    last_failure = None;
                    backoff = TICK;
                    wait = TICK;
                }
            }
        })
    }
}
