//! The ZFS backend handle.
//!
//! [`ZfsManager`] binds one node (a runner, a host and a user) to the
//! [`PathGuard`] and the [`FsObserver`] every ZFS operation consults. It owns
//! no command of its own: reads live in `fs::zfs_extras` (the [`ZfsExtras`]
//! impl) and destroy in `fs::destroy`, and both reach the node through
//! [`ZfsManager::client`], the node's helper.

use crate::caller::CallerRole;
use hlctrl_priv::proto::role::Role;
use std::sync::Arc;

use crate::fs::guard::PathGuard;
use crate::fs::observer::{self, FsObserver};
use crate::fs::traits::{FsBase, ZfsExtras};
use crate::priv_client::PrivClient;
use crate::ssh::SshRunner;
use hlctrl_priv::proto::ops::{Holder, HolderTool};

pub struct ZfsManager {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    /// Sink for progress narration. `None` — the default — routes it to
    /// `tracing` instead; see [`crate::fs::observer`].
    observer: Option<Arc<dyn FsObserver>>,
    /// Consulted by every enumeration and destroy. [`PathGuard::new()`] — the default — is
    /// unconfigured: reads are broad and every mutating operation is refused.
    guard: PathGuard,
    /// Who a destroy's `lock.session` is held for, as `lock.status` shows it.
    lock_holder: Holder,
    /// Who this manager's mutations are made for.
    caller: CallerRole,
}

impl ZfsManager {
    pub fn new(
        runner: Arc<dyn SshRunner>,
        host: impl Into<String>,
        user: impl Into<String>,
        caller: CallerRole,
    ) -> Self {
        Self {
            runner,
            host: host.into(),
            user: user.into(),
            caller,
            observer: None,
            guard: PathGuard::new(),
            lock_holder: Holder {
                tool: HolderTool::Cli,
                op: "dataset_destroy".to_string(),
                reason: None,
            },
        }
    }

    /// Install this manager's [`PathGuard`].
    ///
    /// Without one, the default is default-deny: nothing is allow-listed, so
    /// every snapshot, rollback and destroy is refused. The allow/block entries
    /// come from a node's `fs_rules:` block in `nodes.yaml`.
    #[must_use]
    pub fn with_guard(mut self, guard: PathGuard) -> Self {
        self.guard = guard;
        self
    }

    /// Attach an [`FsObserver`] to receive this manager's progress narration.
    ///
    /// Without one — the default — the narration goes to `tracing`, never to
    /// stdout, which `hlctrl -o json` owns.
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn FsObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Name who holds the locks of a destroy this manager runs (the
    /// `lock.session` holder `lock.status` reports). The default is the CLI's
    /// `dataset_destroy`.
    #[must_use]
    pub fn with_lock_holder(mut self, holder: Holder) -> Self {
        self.lock_holder = holder;
        self
    }

    /// The guard every enumeration/read in `fs::zfs_extras` must consult.
    ///
    /// `pub(crate)`, as [`client`](Self::client) is, so sibling modules —
    /// `fs::zfs_extras` and `fs::destroy` — can share the guard and the
    /// connection without them becoming part of `ZfsManager`'s public API: a
    /// sibling module cannot reach the fields directly.
    pub(crate) fn guard(&self) -> &PathGuard {
        &self.guard
    }

    /// Whether an `fs.allow_datasets` entry of this node covers `dataset`
    /// ([`PathGuard::lists`]). An admin's mutation of a dataset no entry
    /// covers is admitted by the helper and asks approval at the server
    /// (`write_unlisted_dataset`, or the tool's `always`).
    pub fn lists_dataset(&self, dataset: &crate::fs::path::DatasetName) -> bool {
        self.guard.lists(crate::fs::guard::Target::Dataset(dataset))
    }

    /// The node's retention TTL property (policy `snapshots.ttl_property`),
    /// as its helper reports it with the policy (`meta.policy_get`, cached
    /// per session): what tells a reserved property from an ordinary one
    /// ([`crate::fs::zfs_mutate::CreateRequest::relaxed_props`]).
    ///
    /// # Errors
    ///
    /// As [`PrivClient::policy`].
    pub async fn ttl_property(
        &self,
    ) -> crate::error::Result<hlctrl_priv::proto::zfs_ops::TtlProperty> {
        Ok(self
            .client()
            .policy()
            .await?
            .policy()
            .ttl_property()
            .clone())
    }

    /// The client for this manager's node helper: the route every read in
    /// `fs::zfs_extras` and every step of `fs::destroy` takes.
    pub(crate) fn client(&self) -> PrivClient {
        self.runner.priv_client(&self.host, &self.user)
    }

    /// The SSH host of this manager's node, for messages.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// The wire role of this manager's mutations: no dataset lies in a
    /// project, so a tenant is confined to none.
    /// The kind of caller this manager's mutations are made for.
    pub(crate) fn caller_kind(&self) -> hlctrl_priv::proto::role::CallerKind {
        self.caller.kind()
    }

    pub(crate) fn role(&self) -> Role {
        self.caller.role_outside_projects()
    }

    /// Who a destroy's `lock.session` is held for.
    pub(crate) fn lock_holder(&self) -> &Holder {
        &self.lock_holder
    }

    pub(crate) fn emit_info(&self, message: &str) {
        observer::emit_info(self.observer.as_ref(), message);
    }

    pub(crate) fn emit_step(&self, message: &str) {
        observer::emit_step(self.observer.as_ref(), message);
    }
}

/// Narrowing for [`ZfsManager`]: it is the [`ZfsExtras`] backend.
impl FsBase for ZfsManager {
    fn as_zfs(&self) -> Option<&dyn ZfsExtras> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::MockSshRunner;

    #[test]
    fn manager_has_no_observer_by_default() {
        let m = ZfsManager::new(
            Arc::new(MockSshRunner::new(vec![])),
            "host",
            "deploy",
            crate::caller::CallerRole::Admin,
        );
        assert!(
            m.observer.is_none(),
            "a freshly constructed manager must narrate to nobody"
        );
    }

    /// Structural guard covering all of this file: no line of code here may
    /// write to stdout, which `hlctrl -o json` owns. Doc and `//` comments are
    /// exempt — they discuss the ban.
    #[test]
    fn source_has_no_stdout_writes_outside_comments() {
        let banned = [
            concat!("print", "ln!("),
            concat!("print", "!("),
            concat!("output::", "log_"),
            concat!("io::", "stdout"),
        ];
        for (n, line) in include_str!("zfs.rs").lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            for needle in banned {
                assert!(
                    !code.contains(needle),
                    "fs/zfs.rs:{} writes to stdout ({needle}): {code}",
                    n + 1
                );
            }
        }
    }
}
