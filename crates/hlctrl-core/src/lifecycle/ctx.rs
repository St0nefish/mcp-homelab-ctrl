//! What every lifecycle step needs: the transport, the inventory and
//! config, the caller, the compose standards, and the two traits the
//! ingress paths implement (compose verbs, approval).

use std::sync::Arc;

use hlctrl_priv::proto::ops::{Holder, HolderTool};
use hlctrl_priv::proto::types::ProjectName;

use super::compose_step::ComposeStep;
use super::judge::LifecycleJudge;
use crate::caller::CallerRole;
use crate::config::Config;
use crate::error::{HlError, Result};
use crate::fs::zfs::ZfsManager;
use crate::inventory::{Inventory, NodeEntry};
use crate::priv_client::PrivClient;
use crate::ssh::SshRunner;
use crate::standards::StandardsConfig;

/// One lifecycle call's context.
pub struct LifecycleCtx<'a> {
    pub runner: Arc<dyn SshRunner>,
    pub inv: &'a Inventory,
    pub cfg: &'a Config,
    pub caller: CallerRole,
    /// The `server.yaml` `standards` section (`None`: no section).
    pub standards: Option<&'a StandardsConfig>,
    /// The `server.yaml` `file_rules` section (`None`: no section).
    pub file_rules: Option<&'a crate::file_rules::FileRules>,
    /// Which ingress the call came through, for the lock holder.
    pub tool: HolderTool,
    pub reason: Option<String>,
    pub compose: &'a dyn ComposeStep,
    pub judge: &'a dyn LifecycleJudge,
}

impl LifecycleCtx<'_> {
    /// `node`'s inventory entry: enabled, with a helper.
    ///
    /// # Errors
    ///
    /// [`HlError::UnknownNode`].
    pub fn entry(&self, node: &str) -> Result<&NodeEntry> {
        self.inv
            .get(node)
            .filter(|e| e.enabled && e.has_helper())
            .ok_or_else(|| HlError::UnknownNode {
                node: node.to_string(),
            })
    }

    /// The helper client of `node`.
    ///
    /// # Errors
    ///
    /// As [`entry`](Self::entry).
    pub fn client(&self, node: &str) -> Result<PrivClient> {
        let e = self.entry(node)?;
        Ok(self.runner.priv_client(&e.ssh_host, &self.cfg.deploy_user))
    }

    /// The dataset manager of `node`, for this caller, holding its locks
    /// for `op`.
    ///
    /// # Errors
    ///
    /// As [`entry`](Self::entry).
    pub async fn zfs(&self, node: &str, op: &str) -> Result<ZfsManager> {
        let e = self.entry(node)?;
        Ok(crate::fs::resolve::zfs_manager_for(
            e,
            &self.runner,
            &self.cfg.deploy_user,
            self.caller.clone(),
        )
        .await?
        .with_lock_holder(self.holder(op)))
    }

    /// The lock holder of a step of `op`.
    pub fn holder(&self, op: &str) -> Holder {
        crate::files::apply::write_holder(self.tool, op, self.reason.as_deref())
    }

    /// The role the helper is sent for an op on `project`.
    pub fn role_for(&self, project: &ProjectName) -> hlctrl_priv::proto::role::Role {
        self.caller.role_for([project])
    }

    /// The traefik project and service of `node`, from the standards.
    ///
    /// # Errors
    ///
    /// [`HlError::NotFound`] naming the key when no standards section names
    /// one.
    pub fn traefik(&self, node: &str) -> Result<(String, String)> {
        let s = self.standards.ok_or_else(|| HlError::NotFound {
            message: "server.yaml has no `standards` section, so no traefik project is \
                      known (standards.traefik_project, standards.nodes.<node>.traefik_project)"
                .to_string(),
            data: Default::default(),
        })?;
        Ok((
            s.traefik_project_for(node).to_string(),
            s.traefik_service_for(node).to_string(),
        ))
    }

    /// The standards facts of `node` (none configured: an empty set).
    pub fn node_standards(&self, node: &str) -> crate::standards::NodeStandards {
        self.standards.map(|s| s.node(node)).unwrap_or_default()
    }
}
