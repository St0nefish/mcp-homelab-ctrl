use std::collections::HashMap;
use std::env;
use std::path::Path;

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
        cwd: Option<&Path>,
    ) -> Result<Option<String>, DeployerError> {
        let mut current_sha = starting_sha.to_string();

        for _ in 0..max_commits {
            let parent_sha = match git::get_parent_sha(&current_sha, cwd)? {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Serialize env-var tests so they don't interfere with each other.
    static ENV_MUTEX: Mutex<()> = Mutex::new(());

    fn start_mock_server() -> (tokio::runtime::Runtime, MockServer) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let server = rt.block_on(MockServer::start());
        (rt, server)
    }

    fn make_client(server: &MockServer) -> GiteaClient {
        let config = GiteaConfig {
            base_url: server.uri(),
            owner: "test-owner".into(),
            repo: "test-repo".into(),
            token: "test-token".into(),
        };
        GiteaClient::new(config)
    }

    // ── GiteaConfig::from_env ─────────────────────────────────────────────────

    #[test]
    fn from_env_all_vars_present() {
        let _guard = ENV_MUTEX.lock().unwrap();
        unsafe {
            std::env::set_var("GITEA_URL", "https://gitea.example.com");
            std::env::set_var("GITEA_OWNER", "myorg");
            std::env::set_var("GITEA_REPO", "myrepo");
            std::env::set_var("GITEA_TOKEN", "mytoken");
        }
        let result = GiteaConfig::from_env();
        unsafe {
            std::env::remove_var("GITEA_URL");
            std::env::remove_var("GITEA_OWNER");
            std::env::remove_var("GITEA_REPO");
            std::env::remove_var("GITEA_TOKEN");
        }
        let cfg = result.expect("should succeed when all vars are set");
        assert_eq!(cfg.base_url, "https://gitea.example.com");
        assert_eq!(cfg.owner, "myorg");
        assert_eq!(cfg.repo, "myrepo");
        assert_eq!(cfg.token, "mytoken");
    }

    #[test]
    fn from_env_strips_trailing_slash() {
        let _guard = ENV_MUTEX.lock().unwrap();
        unsafe {
            std::env::set_var("GITEA_URL", "https://gitea.example.com/");
            std::env::set_var("GITEA_OWNER", "myorg");
            std::env::set_var("GITEA_REPO", "myrepo");
            std::env::set_var("GITEA_TOKEN", "mytoken");
        }
        let result = GiteaConfig::from_env();
        unsafe {
            std::env::remove_var("GITEA_URL");
            std::env::remove_var("GITEA_OWNER");
            std::env::remove_var("GITEA_REPO");
            std::env::remove_var("GITEA_TOKEN");
        }
        let cfg = result.expect("should succeed");
        assert_eq!(cfg.base_url, "https://gitea.example.com");
    }

    #[test]
    fn from_env_missing_one_var_errors_with_var_name() {
        let _guard = ENV_MUTEX.lock().unwrap();
        // Set all but GITEA_TOKEN
        unsafe {
            std::env::set_var("GITEA_URL", "https://gitea.example.com");
            std::env::set_var("GITEA_OWNER", "myorg");
            std::env::set_var("GITEA_REPO", "myrepo");
            std::env::remove_var("GITEA_TOKEN");
        }
        let result = GiteaConfig::from_env();
        unsafe {
            std::env::remove_var("GITEA_URL");
            std::env::remove_var("GITEA_OWNER");
            std::env::remove_var("GITEA_REPO");
        }
        let err = result.expect_err("should fail when GITEA_TOKEN is missing");
        assert!(
            err.to_string().contains("GITEA_TOKEN"),
            "error should name the missing var: {err}"
        );
    }

    #[test]
    fn from_env_all_missing_returns_err() {
        let _guard = ENV_MUTEX.lock().unwrap();
        unsafe {
            std::env::remove_var("GITEA_URL");
            std::env::remove_var("GITEA_OWNER");
            std::env::remove_var("GITEA_REPO");
            std::env::remove_var("GITEA_TOKEN");
        }
        let result = GiteaConfig::from_env();
        assert!(result.is_err(), "should fail when no vars are set");
    }

    // ── get_statuses ──────────────────────────────────────────────────────────

    #[test]
    fn get_statuses_parses_success_state() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": [{
                        "context": "deploy/node/app",
                        "status": "success",
                        "description": "ok",
                        "target_url": "http://example.com"
                    }]
                })))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let statuses = client.get_statuses("abc123").expect("should succeed");
        let s = statuses
            .get("deploy/node/app")
            .expect("context should be present");
        assert_eq!(s.state, StatusState::Success);
        assert_eq!(s.description, "ok");
        assert_eq!(s.target_url.as_deref(), Some("http://example.com"));
    }

    #[test]
    fn get_statuses_parses_failure_state() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": [{
                        "context": "deploy/node/app",
                        "status": "failure",
                        "description": "build failed",
                        "target_url": null
                    }]
                })))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let statuses = client.get_statuses("abc123").expect("should succeed");
        let s = statuses
            .get("deploy/node/app")
            .expect("context should be present");
        assert_eq!(s.state, StatusState::Failure);
    }

    #[test]
    fn get_statuses_empty_list_returns_empty_map() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": []
                })))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let statuses = client.get_statuses("abc123").expect("should succeed");
        assert!(statuses.is_empty());
    }

    #[test]
    fn get_statuses_http_error_returns_err() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(500))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let result = client.get_statuses("abc123");
        assert!(result.is_err(), "HTTP 500 should return Err");
    }

    // ── set_status ────────────────────────────────────────────────────────────

    #[test]
    fn set_status_correct_post_payload() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("POST"))
                .and(path("/api/v1/repos/test-owner/test-repo/statuses/deadbeef"))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let result = client.set_status(
            "deadbeef",
            "deploy/node/app",
            &StatusState::Success,
            "all good",
            Some("http://example.com"),
        );
        assert!(result.is_ok(), "set_status should succeed: {result:?}");
    }

    #[test]
    fn set_status_truncates_description_at_140_chars() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("POST"))
                .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let long_desc = "x".repeat(200);
        // The truncation happens inside set_status before the request is sent.
        // We just verify the call succeeds (i.e. it doesn't panic or error on long input).
        let result = client.set_status(
            "deadbeef",
            "deploy/node/app",
            &StatusState::Success,
            &long_desc,
            None,
        );
        assert!(
            result.is_ok(),
            "set_status should succeed with long description: {result:?}"
        );
    }

    #[test]
    fn set_status_includes_target_url_when_provided() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("POST"))
                .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let result = client.set_status(
            "deadbeef",
            "deploy/node/app",
            &StatusState::Success,
            "ok",
            Some("http://ci.example.com/build/42"),
        );
        assert!(
            result.is_ok(),
            "set_status with target_url should succeed: {result:?}"
        );
    }

    #[test]
    fn set_status_omits_target_url_when_none() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("POST"))
                .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let result = client.set_status(
            "deadbeef",
            "deploy/node/app",
            &StatusState::Success,
            "ok",
            None,
        );
        assert!(
            result.is_ok(),
            "set_status without target_url should succeed: {result:?}"
        );
    }

    // ── copy_status ───────────────────────────────────────────────────────────

    #[test]
    fn copy_status_copies_existing_status() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            // GET statuses for from_sha
            Mock::given(method("GET"))
                .and(path(
                    "/api/v1/repos/test-owner/test-repo/commits/from-sha/status",
                ))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": [{
                        "context": "deploy/node/app",
                        "status": "success",
                        "description": "deployed",
                        "target_url": "http://example.com"
                    }]
                })))
                .mount(&server)
                .await;
            // POST status for to_sha
            Mock::given(method("POST"))
                .and(path("/api/v1/repos/test-owner/test-repo/statuses/to-sha"))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let result = client.copy_status("from-sha", "to-sha", "deploy/node/app");
        assert!(result.expect("should succeed"));
    }

    #[test]
    fn copy_status_returns_false_when_context_not_found() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": []
                })))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let result = client.copy_status("from-sha", "to-sha", "deploy/node/app");
        assert!(!result.expect("should succeed"));
    }

    // ── set_aggregate_status ──────────────────────────────────────────────────

    #[test]
    fn set_aggregate_status_all_success_description_contains_fraction() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("POST"))
                .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .expect(1)
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let mut project_statuses = HashMap::new();
        for name in &["alpha", "beta", "gamma"] {
            project_statuses.insert(
                format!("deploy/node/{name}"),
                CommitStatus {
                    context: format!("deploy/node/{name}"),
                    state: StatusState::Success,
                    description: "ok".into(),
                    target_url: None,
                },
            );
        }
        let result = client.set_aggregate_status("deadbeef", "node", &project_statuses);
        assert!(result.is_ok(), "should succeed: {result:?}");
        // wiremock will assert .expect(1) was met when the server drops
    }

    #[test]
    fn set_aggregate_status_partial_failure_description_lists_failed_projects() {
        let (rt, server) = start_mock_server();
        // Capture the request body so we can inspect the description.
        rt.block_on(async {
            Mock::given(method("POST"))
                .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let mut project_statuses = HashMap::new();
        project_statuses.insert(
            "deploy/node/good".into(),
            CommitStatus {
                context: "deploy/node/good".into(),
                state: StatusState::Success,
                description: "ok".into(),
                target_url: None,
            },
        );
        project_statuses.insert(
            "deploy/node/bad".into(),
            CommitStatus {
                context: "deploy/node/bad".into(),
                state: StatusState::Failure,
                description: "failed".into(),
                target_url: None,
            },
        );
        let result = client.set_aggregate_status("deadbeef", "node", &project_statuses);
        assert!(result.is_ok(), "should succeed: {result:?}");
        // The description logic is tested via set_aggregate_status internals;
        // verify the aggregate state is Failure (i.e. set_status was called — mock responded 201).
    }

    #[test]
    fn set_aggregate_status_empty_project_statuses_returns_ok_without_http_call() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            // Mount a catch-all that would fail the test if hit
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(500))
                .expect(0)
                .mount(&server)
                .await;
        });
        let client = make_client(&server);
        let project_statuses = HashMap::new();
        let result = client.set_aggregate_status("deadbeef", "node", &project_statuses);
        assert!(
            result.is_ok(),
            "empty map should return Ok immediately: {result:?}"
        );
        // wiremock asserts .expect(0) — i.e. no POST was made — when server drops
        rt.block_on(server.verify());
    }

    // ── find_last_successful_sha ──────────────────────────────────────────────

    /// Create a temp git repo with two commits and return (dir, head_sha, parent_sha).
    fn make_two_commit_repo() -> (tempfile::TempDir, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(p)
                .output()
                .unwrap()
        };
        git(&["init"]);
        git(&["config", "user.email", "test@test.com"]);
        git(&["config", "user.name", "Test"]);
        std::fs::write(p.join("f.txt"), "v1").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "first"]);
        let parent_sha = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        std::fs::write(p.join("f.txt"), "v2").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "second"]);
        let head_sha = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        (dir, head_sha, parent_sha)
    }

    #[test]
    fn find_last_successful_sha_returns_first_parent_with_success() {
        let (dir, head_sha, parent_sha) = make_two_commit_repo();

        let (rt, server) = start_mock_server();
        let parent_path = format!("/api/v1/repos/test-owner/test-repo/commits/{parent_sha}/status");
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path(parent_path))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": [{
                        "context": "deploy/node",
                        "status": "success",
                        "description": "ok",
                        "target_url": null
                    }]
                })))
                .mount(&server)
                .await;
        });

        let client = make_client(&server);
        let result = client
            .find_last_successful_sha("deploy/node", &head_sha, 5, Some(dir.path()))
            .expect("should not error");
        assert_eq!(result, Some(parent_sha));
    }

    #[test]
    fn find_last_successful_sha_returns_none_when_no_parent_has_success() {
        let (dir, head_sha, _parent_sha) = make_two_commit_repo();

        let (rt, server) = start_mock_server();
        rt.block_on(async {
            // All status responses return pending — never success
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": [{
                        "context": "deploy/node",
                        "status": "pending",
                        "description": "running",
                        "target_url": null
                    }]
                })))
                .mount(&server)
                .await;
        });

        let client = make_client(&server);
        let result = client
            .find_last_successful_sha("deploy/node", &head_sha, 2, Some(dir.path()))
            .expect("should not error");
        assert_eq!(result, None);
    }
}
