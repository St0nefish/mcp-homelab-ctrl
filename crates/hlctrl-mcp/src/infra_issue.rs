//! The infrastructure-issue tools: `homelab_infra_issue_file` and
//! `homelab_infra_issue_search`.
//!
//! The Gitea client, the validated values, the output shapes and the error
//! envelopes are `hlctrl_core::infra_issue`, shared with the CLI's
//! `infra-issue-file` and `infra-issue-search`; this module is what is the
//! MCP server's own: the handlers, which authorize the caller (the grant and
//! the policy) before anything is validated or sent, bound a grant's node
//! label to the nodes its rules name, and record the caller's audit name in
//! the issue.

pub use hlctrl_core::infra_issue::{
    InfraIssueFileParams, InfraIssueSearchParams, InfraIssues, Setup, SetupError,
};
#[cfg(test)]
pub use hlctrl_core::infra_issue::{MAX_SEARCH_LIMIT, StateFilter, fake};

use hlctrl_core::HlError;
use hlctrl_core::infra_issue::{InfraError, resolve_node};
use serde_json::{Value, json};

use crate::principal::Principal;
use crate::{HomelabServer, err_json};

/// The op key of `homelab_infra_issue_file`.
pub const FILE_OP: &str = "issue.infra_file";
/// The op key of `homelab_infra_issue_search`.
pub const SEARCH_OP: &str = "issue.infra_search";

/// The `via` an issue's footer names.
const VIA: &str = "hlctrl-mcp";

impl HomelabServer {
    fn infra(&self) -> Result<&InfraIssues, Value> {
        self.infra_issues
            .as_deref()
            .ok_or_else(|| InfraError::Unavailable.envelope())
    }

    pub(crate) async fn infra_issue_file(&self, p: InfraIssueFileParams) -> Result<Value, Value> {
        let caller = Self::caller().map_err(|e| err_json(&e))?;
        // Nothing is validated, and nothing leaves the server, before the
        // grant check.
        let auth = self
            .global(&caller, FILE_OP)
            .and_then(|a| self.enforce_policy(FILE_OP, None, None).map(|()| a))
            .map_err(|e| err_json(&e))?;
        auth.require(FILE_OP).map_err(|e| err_json(&e))?;
        let infra = self.infra()?;
        let draft = infra.check_file(&p).map_err(|e| e.envelope())?;
        let node = match draft.node() {
            Some(n) => Some(
                self.issue_node(&caller, n)
                    .await
                    .map_err(|e| err_json(&e))?,
            ),
            None => None,
        };
        infra
            .file_issue(draft.into_issue(node, caller.audit_name(), VIA))
            .await
            .map_err(|e| e.envelope())
    }

    /// The inventory's name of the node an issue is labelled with. A grant
    /// may label only a node one of its rules names, decided on the name
    /// before the inventory is read; any other, known or not, is the
    /// uniform refusal.
    async fn issue_node(&self, caller: &Principal, node: &str) -> Result<String, HlError> {
        let named = json!({"kind": "node", "node": node});
        if let Principal::Grant(g) = caller
            && !g.spec.named_nodes().contains(node)
        {
            return Err(self.refuse(FILE_OP, named, "the node label names no node of the grant"));
        }
        let inv = self.load_inventory().await?;
        self.conceal(caller, FILE_OP, &named, resolve_node(&inv, node))
    }

    pub(crate) async fn infra_issue_search(
        &self,
        p: InfraIssueSearchParams,
    ) -> Result<Value, Value> {
        let caller = Self::caller().map_err(|e| err_json(&e))?;
        let auth = self
            .global(&caller, SEARCH_OP)
            .and_then(|a| self.enforce_policy(SEARCH_OP, None, None).map(|()| a))
            .map_err(|e| err_json(&e))?;
        auth.require(SEARCH_OP).map_err(|e| err_json(&e))?;
        self.infra()?
            .search_issues(&p)
            .await
            .map_err(|e| e.envelope())
    }
}
