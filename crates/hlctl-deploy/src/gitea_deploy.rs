//! `DeployGiteaClient` trait + supporting public types.
//!
//! The `HttpDeployGiteaClient` implementation lands in Wave 3.
//! This file provides only what `run_config` needs to compile.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::DeployError;

// ---------------------------------------------------------------------------
// Supporting types (ported from staging/homelab-deployer/src/gitea.rs)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusState {
    Success,
    Failure,
    Pending,
    Error,
}

impl std::fmt::Display for StatusState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StatusState::Success => write!(f, "success"),
            StatusState::Failure => write!(f, "failure"),
            StatusState::Pending => write!(f, "pending"),
            StatusState::Error => write!(f, "error"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitStatus {
    pub context: String,
    pub state: StatusState,
    pub description: String,
    pub target_url: Option<String>,
}

/// Status of a Gitea Actions workflow run.
///
/// The endpoint mirrors GitHub Actions' shape: `status` is the lifecycle
/// (`"queued"`, `"in_progress"`, `"completed"`, …) and `conclusion` is the
/// terminal result (`"success"`, `"failure"`, `"cancelled"`, …, `null` while
/// still running).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionsRunStatus {
    pub status: String,
    pub conclusion: Option<String>,
}

impl ActionsRunStatus {
    /// True when the run is not in a terminal state.
    ///
    /// Conservative: any status other than `"completed"` is treated as active.
    pub fn is_active(&self) -> bool {
        !self.status.eq_ignore_ascii_case("completed")
    }
}

// ---------------------------------------------------------------------------
// Trait (async; Wave 3 supplies the HttpDeployGiteaClient impl)
// ---------------------------------------------------------------------------

/// Async Gitea client interface used by the deploy engine.
///
/// Deviations from the deployer's sync `GiteaClient` trait:
/// - All methods are `async`.
/// - Return `DeployError` instead of `DeployerError`.
/// - `set_status` takes `state: StatusState` (owned, not `&StatusState`) to
///   match the design sketch; the deployer passes `&StatusState` — Wave 3 impl
///   may borrow internally.
/// - `find_last_successful_sha` takes `cwd: &std::path::Path` (required) not
///   `Option<&Path>`, matching the design sketch; Wave 3 can default to cwd if
///   needed.
/// - `set_aggregate_status` takes `project_statuses: &HashMap<String, StatusState>`
///   (state only) not `&HashMap<String, CommitStatus>` as the deployer uses —
///   matches the design sketch (aggregate only needs state values).
#[async_trait::async_trait]
pub trait DeployGiteaClient: Send + Sync {
    async fn get_statuses(&self, sha: &str) -> Result<HashMap<String, CommitStatus>, DeployError>;

    async fn set_status(
        &self,
        sha: &str,
        context: &str,
        state: StatusState,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<(), DeployError>;

    async fn set_aggregate_status(
        &self,
        sha: &str,
        node: &str,
        project_statuses: &HashMap<String, CommitStatus>,
    ) -> Result<(), DeployError>;

    async fn find_last_successful_sha(
        &self,
        context: &str,
        starting_sha: &str,
        max_commits: u32,
        cwd: Option<&std::path::Path>,
    ) -> Result<Option<String>, DeployError>;

    async fn actions_run_status(
        &self,
        owner: &str,
        repo: &str,
        run_number: u64,
    ) -> Result<Option<ActionsRunStatus>, DeployError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_status_state_display() {
        assert_eq!(StatusState::Success.to_string(), "success");
        assert_eq!(StatusState::Failure.to_string(), "failure");
        assert_eq!(StatusState::Pending.to_string(), "pending");
        assert_eq!(StatusState::Error.to_string(), "error");
    }

    #[test]
    fn test_actions_run_status_is_active() {
        let active = ActionsRunStatus {
            status: "in_progress".to_string(),
            conclusion: None,
        };
        assert!(active.is_active());

        let done = ActionsRunStatus {
            status: "completed".to_string(),
            conclusion: Some("success".to_string()),
        };
        assert!(!done.is_active());
    }
}
