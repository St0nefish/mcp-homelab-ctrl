use std::collections::HashMap;
use std::env;

use serde::{Deserialize, Serialize};

use crate::error::DeployerError;
use crate::git;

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

#[derive(Debug, Clone)]
pub struct CommitStatus {
    pub context: String,
    pub state: StatusState,
    pub description: String,
    pub target_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GiteaConfig {
    pub base_url: String,
    pub owner: String,
    pub repo: String,
    pub token: String,
}

impl GiteaConfig {
    pub fn from_env() -> Result<Self, DeployerError> {
        let mut missing = Vec::new();

        let base_url = env::var("GITEA_URL").unwrap_or_default();
        let owner = env::var("GITEA_OWNER").unwrap_or_default();
        let repo = env::var("GITEA_REPO").unwrap_or_default();
        let token = env::var("GITEA_TOKEN").unwrap_or_default();

        if base_url.is_empty() {
            missing.push("GITEA_URL");
        }
        if owner.is_empty() {
            missing.push("GITEA_OWNER");
        }
        if repo.is_empty() {
            missing.push("GITEA_REPO");
        }
        if token.is_empty() {
            missing.push("GITEA_TOKEN");
        }

        if !missing.is_empty() {
            return Err(DeployerError::Gitea(format!(
                "Missing required environment variables: {}",
                missing.join(", ")
            )));
        }

        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            owner,
            repo,
            token,
        })
    }
}

pub struct GiteaClient {
    config: GiteaConfig,
    client: reqwest::blocking::Client,
}

impl GiteaClient {
    pub fn new(config: GiteaConfig) -> Self {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "Authorization",
            reqwest::header::HeaderValue::from_str(&format!("token {}", config.token))
                .expect("invalid token"),
        );
        headers.insert(
            "Content-Type",
            reqwest::header::HeaderValue::from_static("application/json"),
        );

        let client = reqwest::blocking::Client::builder()
            .default_headers(headers)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("failed to build HTTP client");

        Self { config, client }
    }

    fn api_url(&self, path: &str) -> String {
        format!(
            "{}/api/v1/repos/{}/{}/{}",
            self.config.base_url, self.config.owner, self.config.repo, path
        )
    }

    pub fn get_statuses(&self, sha: &str) -> Result<HashMap<String, CommitStatus>, DeployerError> {
        let url = self.api_url(&format!("commits/{sha}/status"));

        let response = self
            .client
            .get(&url)
            .send()
            .map_err(|e| DeployerError::Gitea(format!("Failed to get commit statuses: {e}")))?;

        if !response.status().is_success() {
            return Err(DeployerError::Gitea(format!(
                "Failed to get commit statuses: HTTP {}",
                response.status()
            )));
        }

        let data: serde_json::Value = response
            .json()
            .map_err(|e| DeployerError::Gitea(format!("Failed to parse response: {e}")))?;

        let mut statuses = HashMap::new();
        if let Some(status_array) = data.get("statuses").and_then(|s| s.as_array()) {
            for status in status_array {
                let context = status
                    .get("context")
                    .and_then(|c| c.as_str())
                    .unwrap_or("")
                    .to_string();
                if !context.is_empty() {
                    let state_str = status
                        .get("status")
                        .and_then(|s| s.as_str())
                        .unwrap_or("pending");
                    let state = match state_str {
                        "success" => StatusState::Success,
                        "failure" => StatusState::Failure,
                        "error" => StatusState::Error,
                        _ => StatusState::Pending,
                    };

                    statuses.insert(
                        context.clone(),
                        CommitStatus {
                            context,
                            state,
                            description: status
                                .get("description")
                                .and_then(|d| d.as_str())
                                .unwrap_or("")
                                .to_string(),
                            target_url: status
                                .get("target_url")
                                .and_then(|u| u.as_str())
                                .map(|s| s.to_string()),
                        },
                    );
                }
            }
        }

        Ok(statuses)
    }

    pub fn set_status(
        &self,
        sha: &str,
        context: &str,
        state: &StatusState,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<(), DeployerError> {
        let url = self.api_url(&format!("statuses/{sha}"));

        let truncated_desc = if description.len() > 140 {
            &description[..140]
        } else {
            description
        };

        let mut payload = serde_json::json!({
            "context": context,
            "state": state.to_string(),
            "description": truncated_desc,
        });

        if let Some(url_val) = target_url {
            payload["target_url"] = serde_json::json!(url_val);
        }

        let response = self
            .client
            .post(&url)
            .json(&payload)
            .send()
            .map_err(|e| DeployerError::Gitea(format!("Failed to set commit status: {e}")))?;

        if !response.status().is_success() {
            return Err(DeployerError::Gitea(format!(
                "Failed to set commit status: HTTP {}",
                response.status()
            )));
        }

        Ok(())
    }

    pub fn copy_status(
        &self,
        from_sha: &str,
        to_sha: &str,
        context: &str,
    ) -> Result<bool, DeployerError> {
        let statuses = self.get_statuses(from_sha)?;
        match statuses.get(context) {
            Some(status) => {
                self.set_status(
                    to_sha,
                    &status.context,
                    &status.state,
                    &status.description,
                    status.target_url.as_deref(),
                )?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub fn set_aggregate_status(
        &self,
        sha: &str,
        node: &str,
        project_statuses: &HashMap<String, CommitStatus>,
    ) -> Result<(), DeployerError> {
        let total = project_statuses.len();
        if total == 0 {
            return Ok(());
        }

        let failures: Vec<&String> = project_statuses
            .iter()
            .filter(|(_, s)| s.state == StatusState::Failure)
            .map(|(ctx, _)| ctx)
            .collect();

        let healthy_count = total - failures.len();

        let (state, description) = if failures.is_empty() {
            (
                StatusState::Success,
                format!("{total}/{total} projects healthy"),
            )
        } else {
            let failed_projects: Vec<&str> = failures
                .iter()
                .map(|ctx| ctx.rsplit('/').next().unwrap_or(ctx))
                .collect();
            (
                StatusState::Failure,
                format!(
                    "{healthy_count}/{total} healthy, failed: {}",
                    failed_projects.join(", ")
                ),
            )
        };

        self.set_status(sha, &format!("deploy/{node}"), &state, &description, None)
    }

    pub fn find_last_successful_sha(
        &self,
        context: &str,
        starting_sha: &str,
        max_commits: u32,
    ) -> Result<Option<String>, DeployerError> {
        let mut current_sha = starting_sha.to_string();

        for _ in 0..max_commits {
            let parent_sha = match git::get_parent_sha(&current_sha, None)? {
                Some(sha) => sha,
                None => return Ok(None),
            };

            match self.get_statuses(&parent_sha) {
                Ok(statuses) => {
                    if let Some(status) = statuses.get(context) {
                        if status.state == StatusState::Success {
                            return Ok(Some(parent_sha));
                        }
                    }
                }
                Err(_) => {
                    // API error - skip and continue
                }
            }

            current_sha = parent_sha;
        }

        Ok(None)
    }
}
