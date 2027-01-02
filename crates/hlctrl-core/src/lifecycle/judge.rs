//! The one approval a lifecycle call asks, and the gate its compose-file
//! writes run under. The CLI asks nothing ([`AdminCli`]); the MCP server
//! asks the owner once, with every step, through its approval engine.

use async_trait::async_trait;
use serde::Serialize;

use crate::approval_gate::WriteGate;
use crate::error::Result;

/// What one lifecycle call asks approval for: every step, numbered in the
/// prompt, and what in it a trigger asks about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalAsk {
    /// `project.create`, ...
    pub op: String,
    pub node: String,
    pub project: String,
    /// It starts containers of the project that may not run now: what k3s
    /// runs under that name would then run twice.
    pub starts: bool,
    /// Every step's action, in order.
    pub steps: Vec<String>,
    /// Destroys or renames data: the tool is an `always` tool.
    pub destructive: bool,
    /// A `net-rp-*` network added (`true`) or removed on the node's traefik
    /// (trigger `rp_change`): traefik is recreated.
    pub rp_change: Option<(String, bool)>,
    /// Datasets the call creates or changes that no `fs.allow_datasets`
    /// entry covers (trigger `write_unlisted_dataset`).
    pub unlisted_datasets: Vec<String>,
    /// Properties the caller added beyond the configured defaults
    /// (`name=value`; trigger `dataset_props`).
    pub props: Vec<String>,
    /// The call acts on the server's own project (trigger `self_target`).
    pub self_target: Option<String>,
    /// The compose items a compose write of the call adds that no baseline
    /// holds yet (status `new`), judged by the server's content triggers
    /// (`new_bind`, `new_network`, `elevated`, `other`).
    pub new_items: Vec<hlctrl_priv::proto::docker_ops::RenderItem>,
    /// The project's directory, which decides `new_bind: outside_project`.
    pub project_dir: Option<String>,
    /// The one service the call acts on (a service removal), named in the
    /// prompt's target.
    pub service: Option<String>,
}

/// Approves a lifecycle call and gates its compose writes.
#[async_trait]
pub trait LifecycleJudge: Send + Sync {
    /// Asked once, before anything runs.
    ///
    /// # Errors
    ///
    /// The approval's: declined, required (held), unavailable.
    async fn approve(&self, ask: &ApprovalAsk) -> Result<()>;

    /// The gate every compose-file write of the call runs under.
    fn write_gate(&self) -> WriteGate<'_>;

    /// The server's `shared` set on `node`, which a render of the call
    /// reports items against (`in_shared` admits nothing; it only keeps an
    /// item the set covers from being asked about). The CLI has none.
    fn report_shared(&self, _node: &str) -> Option<hlctrl_priv::proto::role::AllowanceFields> {
        None
    }

    /// Refuse a step that would cut the MCP server off its own networks:
    /// `op` (`compose.up`, `compose.down`, `network.remove`) on `target`
    /// (a project, or the network removed) of `node`. The server knows its
    /// own container; the CLI has none to guard.
    ///
    /// # Errors
    ///
    /// [`crate::error::HlError::SelfNetwork`].
    async fn self_network(&self, _node: &str, _target: &str, _op: &str) -> Result<()> {
        Ok(())
    }

    /// Refuse a teardown or rename of the MCP server's own project
    /// (`self_target`: use the CLI). The CLI has no own project.
    ///
    /// # Errors
    ///
    /// [`crate::error::HlError::SelfTarget`].
    fn refuse_self(&self, _node: &str, _project: &str) -> Result<()> {
        Ok(())
    }
}

/// The CLI: the owner at a terminal, asked nothing (teardown's typed
/// confirmation is the command's own), writing as the admin.
pub struct AdminCli;

#[async_trait]
impl LifecycleJudge for AdminCli {
    async fn approve(&self, _ask: &ApprovalAsk) -> Result<()> {
        Ok(())
    }

    fn write_gate(&self) -> WriteGate<'_> {
        crate::approval_gate::ADMIN
    }
}
