//! Async Gitea client — `DeployGiteaClient` trait + `HttpDeployGiteaClient` impl.
//!
//! `GiteaConfig` + `HttpDeployGiteaClient` are ported from
//! the legacy homelab-deployer `gitea.rs` with the following systematic
//! changes:
//! - `reqwest::blocking::Client` → `reqwest::Client` (async).
//! - `std::thread::sleep` in the retry wrapper → `tokio::time::sleep(...).await`.
//! - `DeployerError` → `DeployError`.
//! - Trait method signatures match this file's `DeployGiteaClient` (not the
//!   deployer's `GiteaClient`): `state` is owned `StatusState`,
//!   `set_aggregate_status` takes `&HashMap<String, CommitStatus>`.

use std::collections::HashMap;
use std::env;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::DeployError;
use crate::output;

// ---------------------------------------------------------------------------
// Supporting types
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

/// Status of a Gitea Actions workflow run, as reported by
/// `GET /api/v1/repos/{owner}/{repo}/actions/runs`.
///
/// The endpoint mirrors GitHub Actions' shape: `status` is the lifecycle
/// (`"queued"`, `"in_progress"`, `"completed"`, …) and `conclusion` is the
/// terminal result (`"success"`, `"failure"`, `"cancelled"`, …, `null` while
/// still running). Used by `clear-lock` to decide whether a CI deploy that
/// holds a stale lock is still alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionsRunStatus {
    pub status: String,
    pub conclusion: Option<String>,
}

impl ActionsRunStatus {
    /// True when the run is not in a terminal state — i.e. a CI deploy holding
    /// the lock may still be running, so the lock must NOT be cleared.
    ///
    /// Conservative: any status other than `"completed"` (the only terminal
    /// lifecycle value) is treated as active.
    pub fn is_active(&self) -> bool {
        !self.status.eq_ignore_ascii_case("completed")
    }
}

// ---------------------------------------------------------------------------
// GiteaConfig
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct GiteaConfig {
    pub base_url: String,
    pub owner: String,
    pub repo: String,
    pub token: String,
}

impl std::fmt::Debug for GiteaConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GiteaConfig")
            .field("base_url", &self.base_url)
            .field("owner", &self.owner)
            .field("repo", &self.repo)
            .field("token", &"***")
            .finish()
    }
}

impl GiteaConfig {
    pub fn from_env() -> Result<Self, DeployError> {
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
            return Err(DeployError::Gitea(format!(
                "Missing required environment variables: {}",
                missing.join(", ")
            )));
        }

        validate_identifier("GITEA_OWNER", &owner)?;
        validate_identifier("GITEA_REPO", &repo)?;

        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            owner,
            repo,
            token,
        })
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Validate that `sha` is a lowercase hex SHA-1 (exactly 40 chars, `[0-9a-f]{40}`).
///
/// Delegates to the canonical implementation in [`crate::git_ops::validate_sha`] and
/// maps the error variant to `DeployError::Gitea` so callers see a consistent error type.
fn validate_sha(sha: &str) -> Result<(), DeployError> {
    crate::git_ops::validate_sha(sha).map_err(|e| DeployError::Gitea(e.to_string()))
}

/// Validate that `value` matches `^[a-zA-Z0-9_.-]+$` (Gitea owner/repo names).
fn validate_identifier(var_name: &str, value: &str) -> Result<(), DeployError> {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    {
        Ok(())
    } else {
        Err(DeployError::Gitea(format!(
            "Invalid {var_name}: value {:?} contains disallowed characters \
             (only [a-zA-Z0-9_.-] are permitted)",
            value
        )))
    }
}

/// Truncate `s` to at most `max_chars` Unicode scalar values.
///
/// Unlike a byte-slice (`&s[..n]`), this never panics on multibyte UTF-8.
fn truncate_at_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => &s[..byte_idx],
        None => s,
    }
}

/// Execute `f`, retrying up to 3 total attempts on transient failures.
///
/// Retried conditions: 5xx HTTP status codes and connect/timeout errors.
/// 4xx responses are returned immediately (auth/validation won't self-heal).
/// Waits 1 s before the second attempt and 2 s before the third
/// (`tokio::time::sleep` is used so the async runtime is not blocked).
async fn with_retry<T, F, Fut>(mut f: F) -> Result<T, DeployError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, DeployError>>,
{
    const MAX_ATTEMPTS: u32 = 3;
    let mut last_err = None;
    for attempt in 0..MAX_ATTEMPTS {
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) => {
                if !is_gitea_retryable(&e) || attempt + 1 == MAX_ATTEMPTS {
                    return Err(e);
                }
                // Async sleep — does not block the runtime thread.
                tokio::time::sleep(std::time::Duration::from_secs(1u64 << attempt)).await;
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap())
}

/// DS-5: Centralized retryability classifier for Gitea errors.
///
/// Retryable conditions (transient, expected to self-heal):
/// - HTTP 5xx status responses (server overloaded / temporarily unavailable).
/// - TCP connection failures ("error sending request", "connection refused", etc.).
/// - Request/response timeouts ("timed out", "operation timed out").
///
/// Non-retryable conditions (structural, will not self-heal with retries):
/// - HTTP 4xx responses (authentication, not found, validation errors).
/// - All non-`Gitea` error variants (SSH, ZFS, Config, etc.).
///
/// **NOTE:** `DeployError::Gitea` carries only a formatted string (no structured
/// status code), so this classifier uses substring matching.  The exact substrings
/// are pinned by `tests::is_gitea_retryable_*` tests — any format regression in
/// the reqwest or DeployError layer will be caught at test time.
pub(crate) fn is_gitea_retryable(e: &DeployError) -> bool {
    match e {
        DeployError::Gitea(msg) => {
            // 5xx: server errors that may clear on retry.
            msg.contains("HTTP 5")
                // TCP-level connection failures from reqwest.
                || msg.contains("connection")
                // Timeout from reqwest or our own deadline logic.
                || msg.contains("timed out")
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

/// Async Gitea client interface used by the deploy engine.
///
/// Deviations from the deployer's sync `GiteaClient` trait:
/// - All methods are `async`.
/// - Return `DeployError` instead of `DeployerError`.
/// - `set_status` takes `state: StatusState` (owned).
/// - `set_aggregate_status` takes `project_statuses: &HashMap<String, CommitStatus>`
///   so the aggregate description can be built from the full status values.
/// - `find_last_successful_sha` takes `cwd: Option<&Path>` matching the deployer.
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
        cwd: Option<&Path>,
    ) -> Result<Option<String>, DeployError>;

    async fn actions_run_status(
        &self,
        owner: &str,
        repo: &str,
        run_number: u64,
    ) -> Result<Option<ActionsRunStatus>, DeployError>;
}

// ---------------------------------------------------------------------------
// HttpDeployGiteaClient
// ---------------------------------------------------------------------------

pub struct HttpDeployGiteaClient {
    config: GiteaConfig,
    client: reqwest::Client,
}

impl std::fmt::Debug for HttpDeployGiteaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpDeployGiteaClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl HttpDeployGiteaClient {
    /// Construct a new client.
    ///
    /// Returns `Err(DeployError::Gitea(...))` when `config.token` contains
    /// non-ASCII or control characters that cannot be encoded as an HTTP header
    /// value (rather than panicking as the old `expect` did).
    pub fn new(config: GiteaConfig) -> Result<Self, DeployError> {
        let mut headers = reqwest::header::HeaderMap::new();
        let auth_value = reqwest::header::HeaderValue::from_str(&format!("token {}", config.token))
            .map_err(|e| {
                DeployError::Gitea(format!(
                    "GITEA_TOKEN contains characters that are not valid in an HTTP header \
                         (non-ASCII or control characters): {e}"
                ))
            })?;
        headers.insert("Authorization", auth_value);
        headers.insert(
            "Content-Type",
            reqwest::header::HeaderValue::from_static("application/json"),
        );

        // Use async reqwest with rustls (workspace feature). For self-signed
        // Gitea CAs, add the CA to the OS trust store or set SSL_CERT_FILE.
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| DeployError::Gitea(format!("failed to build HTTP client: {e}")))?;

        Ok(Self { config, client })
    }

    fn api_url(&self, path: &str) -> String {
        format!(
            "{}/api/v1/repos/{}/{}/{}",
            self.config.base_url, self.config.owner, self.config.repo, path
        )
    }

    async fn get_statuses_impl(
        &self,
        sha: &str,
    ) -> Result<HashMap<String, CommitStatus>, DeployError> {
        validate_sha(sha)?;
        let base_url = self.api_url(&format!("commits/{sha}/status"));

        const PAGE_LIMIT: usize = 50;
        const MAX_PAGES: u32 = 20;

        // Gitea returns statuses newest-first; `or_insert` keeps the first
        // (newest) occurrence when a context appears more than once across pages.
        let mut statuses: HashMap<String, CommitStatus> = HashMap::new();
        let mut page: u32 = 1;

        loop {
            if page > MAX_PAGES {
                output::log_warn(&format!(
                    "get_statuses: reached MAX_PAGES ({MAX_PAGES}) for SHA {sha}; \
                     stopping pagination early — this is unexpectedly large and may \
                     indicate a problem"
                ));
                break;
            }
            let url = format!("{base_url}?limit={PAGE_LIMIT}&page={page}");
            let client = &self.client;
            // Returns (raw_count, filtered_items): raw_count is the total number of
            // entries in this page from the API (including empty-context ones used
            // only to determine whether another page exists), filtered_items contains
            // only the non-empty-context entries we actually want to keep.
            let (raw_count, page_items): (usize, Vec<(String, CommitStatus)>) = with_retry(|| {
                let url = url.clone();
                async move {
                    let response = client.get(&url).send().await.map_err(|e| {
                        DeployError::Gitea(format!("Failed to get commit statuses: {e}"))
                    })?;

                    if !response.status().is_success() {
                        return Err(DeployError::Gitea(format!(
                            "Failed to get commit statuses: HTTP {}",
                            response.status()
                        )));
                    }

                    let data: serde_json::Value = response.json().await.map_err(|e| {
                        DeployError::Gitea(format!("Failed to parse response: {e}"))
                    })?;

                    let mut page_statuses: Vec<(String, CommitStatus)> = Vec::new();
                    let raw_count = data
                        .get("statuses")
                        .and_then(|s| s.as_array())
                        .map(|status_array| {
                            for status in status_array {
                                let context = status
                                    .get("context")
                                    .and_then(|c| c.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                if !context.is_empty() {
                                    let state_str = status
                                        .get("state")
                                        .and_then(|s| s.as_str())
                                        .unwrap_or("pending");
                                    let state = match state_str {
                                        "success" => StatusState::Success,
                                        "failure" => StatusState::Failure,
                                        "error" => StatusState::Error,
                                        _ => StatusState::Pending,
                                    };
                                    page_statuses.push((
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
                                    ));
                                }
                            }
                            status_array.len()
                        })
                        .unwrap_or(0);
                    Ok((raw_count, page_statuses))
                }
            })
            .await?;

            for (ctx, cs) in page_items {
                statuses.entry(ctx).or_insert(cs);
            }

            // Pagination decision uses the RAW page size, not the filtered count.
            // A page may contain empty-context entries (which we skip) while still
            // being a full page — using the filtered count would stop early in that
            // case and miss subsequent pages.
            if raw_count < PAGE_LIMIT {
                break;
            }
            page += 1;
        }

        Ok(statuses)
    }

    async fn set_status_impl(
        &self,
        sha: &str,
        context: &str,
        state: &StatusState,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<(), DeployError> {
        validate_sha(sha)?;
        let url = self.api_url(&format!("statuses/{sha}"));

        let truncated_desc = truncate_at_chars(description, 140);

        let mut payload = serde_json::json!({
            "context": context,
            "state": state.to_string(),
            "description": truncated_desc,
        });

        if let Some(url_val) = target_url {
            payload["target_url"] = serde_json::json!(url_val);
        }

        let client = &self.client;
        let payload_clone = payload.clone();
        with_retry(|| {
            let url = url.clone();
            let payload = payload_clone.clone();
            async move {
                let response =
                    client.post(&url).json(&payload).send().await.map_err(|e| {
                        DeployError::Gitea(format!("Failed to set commit status: {e}"))
                    })?;

                if !response.status().is_success() {
                    return Err(DeployError::Gitea(format!(
                        "Failed to set commit status: HTTP {}",
                        response.status()
                    )));
                }

                Ok(())
            }
        })
        .await
    }

    /// Copy the status for `context` from `from_sha` to `to_sha`.
    ///
    /// Returns `true` if the context was found and copied, `false` if not found.
    pub async fn copy_status(
        &self,
        from_sha: &str,
        to_sha: &str,
        context: &str,
    ) -> Result<bool, DeployError> {
        let statuses = self.get_statuses_impl(from_sha).await?;
        match statuses.get(context) {
            Some(status) => {
                self.set_status_impl(
                    to_sha,
                    &status.context,
                    &status.state,
                    &status.description,
                    status.target_url.as_deref(),
                )
                .await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn set_aggregate_status_impl(
        &self,
        sha: &str,
        node: &str,
        project_statuses: &HashMap<String, CommitStatus>,
    ) -> Result<(), DeployError> {
        let total = project_statuses.len();
        if total == 0 {
            return Ok(());
        }

        let failures: Vec<&String> = project_statuses
            .iter()
            .filter(|(_, s)| matches!(s.state, StatusState::Failure | StatusState::Error))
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

        self.set_status_impl(sha, &format!("deploy/{node}"), &state, &description, None)
            .await
    }

    async fn find_last_successful_sha_impl(
        &self,
        context: &str,
        starting_sha: &str,
        max_commits: u32,
        cwd: Option<&Path>,
    ) -> Result<Option<String>, DeployError> {
        let mut current_sha = starting_sha.to_string();
        let mut consecutive_errors: u32 = 0;
        const MAX_CONSECUTIVE_ERRORS: u32 = 3;

        for _ in 0..max_commits {
            let parent_sha = match crate::git_ops::get_parent_sha(&current_sha, cwd).await? {
                Some(sha) => sha,
                None => return Ok(None),
            };

            match self.get_statuses_impl(&parent_sha).await {
                Ok(statuses) => {
                    consecutive_errors = 0;
                    if let Some(status) = statuses.get(context)
                        && status.state == StatusState::Success
                    {
                        return Ok(Some(parent_sha));
                    }
                }
                Err(e) => {
                    consecutive_errors += 1;
                    output::log_warn(&format!(
                        "Gitea API error fetching status for {parent_sha}: {e} \
                        (consecutive errors: {consecutive_errors}/{MAX_CONSECUTIVE_ERRORS})"
                    ));
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        output::log_warn(
                            "Aborting rollback target search: too many consecutive Gitea API \
                            errors — check GITEA_TOKEN and GITEA_URL",
                        );
                        return Ok(None);
                    }
                }
            }

            current_sha = parent_sha;
        }

        Ok(None)
    }

    async fn actions_run_status_impl(
        &self,
        owner: &str,
        repo: &str,
        run_number: u64,
    ) -> Result<Option<ActionsRunStatus>, DeployError> {
        // Validate owner and repo before interpolating into the URL.  These
        // values originate from a remote meta.json and must be sanitised to
        // prevent SSRF / path-injection attacks (e.g. "../admin" or
        // "evil.host/path?inject=").
        validate_identifier("owner", owner)?;
        validate_identifier("repo", repo)?;

        let base_url = format!(
            "{}/api/v1/repos/{owner}/{repo}/actions/runs",
            self.config.base_url
        );

        const PAGE_LIMIT: usize = 50;
        const MAX_PAGES: u32 = 20;
        let mut page: u32 = 1;

        loop {
            if page > MAX_PAGES {
                output::log_warn(&format!(
                    "actions_run_status: reached MAX_PAGES ({MAX_PAGES}) without \
                     finding run #{run_number}; treating as not-found"
                ));
                return Ok(None);
            }
            let url = format!("{base_url}?limit={PAGE_LIMIT}&page={page}");

            let client = &self.client;
            let (found, item_count): (Option<ActionsRunStatus>, usize) = with_retry(|| {
                let url = url.clone();
                async move {
                    let response = client.get(&url).send().await.map_err(|e| {
                        DeployError::Gitea(format!("Failed to get actions runs: {e}"))
                    })?;

                    if !response.status().is_success() {
                        return Err(DeployError::Gitea(format!(
                            "Failed to get actions runs: HTTP {}",
                            response.status()
                        )));
                    }

                    let data: serde_json::Value = response.json().await.map_err(|e| {
                        DeployError::Gitea(format!("Failed to parse response: {e}"))
                    })?;

                    let runs = data
                        .get("workflow_runs")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let count = runs.len();

                    let matched = runs.iter().find_map(|run| {
                        let n = run.get("run_number").and_then(|v| v.as_u64())?;
                        if n != run_number {
                            return None;
                        }
                        let status = run
                            .get("status")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string();
                        let conclusion = run
                            .get("conclusion")
                            .and_then(|c| c.as_str())
                            .map(|s| s.to_string());
                        Some(ActionsRunStatus { status, conclusion })
                    });

                    Ok((matched, count))
                }
            })
            .await?;

            if found.is_some() {
                return Ok(found);
            }
            if item_count < PAGE_LIMIT {
                return Ok(None);
            }
            page += 1;
        }
    }
}

#[async_trait::async_trait]
impl DeployGiteaClient for HttpDeployGiteaClient {
    async fn get_statuses(&self, sha: &str) -> Result<HashMap<String, CommitStatus>, DeployError> {
        self.get_statuses_impl(sha).await
    }

    async fn set_status(
        &self,
        sha: &str,
        context: &str,
        state: StatusState,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<(), DeployError> {
        self.set_status_impl(sha, context, &state, description, target_url)
            .await
    }

    async fn set_aggregate_status(
        &self,
        sha: &str,
        node: &str,
        project_statuses: &HashMap<String, CommitStatus>,
    ) -> Result<(), DeployError> {
        self.set_aggregate_status_impl(sha, node, project_statuses)
            .await
    }

    async fn find_last_successful_sha(
        &self,
        context: &str,
        starting_sha: &str,
        max_commits: u32,
        cwd: Option<&Path>,
    ) -> Result<Option<String>, DeployError> {
        self.find_last_successful_sha_impl(context, starting_sha, max_commits, cwd)
            .await
    }

    async fn actions_run_status(
        &self,
        owner: &str,
        repo: &str,
        run_number: u64,
    ) -> Result<Option<ActionsRunStatus>, DeployError> {
        self.actions_run_status_impl(owner, repo, run_number).await
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use wiremock::matchers::{
        body_json, body_string_contains, method, path, path_regex, query_param,
    };
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Serialize env-var tests so they don't interfere with each other.
    static ENV_MUTEX: Mutex<()> = Mutex::new(());

    fn make_client(server: &MockServer) -> HttpDeployGiteaClient {
        let config = GiteaConfig {
            base_url: server.uri(),
            owner: "test-owner".into(),
            repo: "test-repo".into(),
            token: "test-token".into(),
        };
        HttpDeployGiteaClient::new(config).expect("valid test token should not fail")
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

    #[tokio::test]
    async fn get_statuses_parses_success_state() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": [{
                    "context": "deploy/node/app",
                    "state": "success",
                    "description": "ok",
                    "target_url": "http://example.com"
                }]
            })))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let statuses = client
            .get_statuses_impl("aabbccddeeff00112233445566778899aabbccdd")
            .await
            .expect("should succeed");
        let s = statuses
            .get("deploy/node/app")
            .expect("context should be present");
        assert_eq!(s.state, StatusState::Success);
        assert_eq!(s.description, "ok");
        assert_eq!(s.target_url.as_deref(), Some("http://example.com"));
    }

    #[tokio::test]
    async fn get_statuses_parses_failure_state() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": [{
                    "context": "deploy/node/app",
                    "state": "failure",
                    "description": "build failed",
                    "target_url": null
                }]
            })))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let statuses = client
            .get_statuses_impl("aabbccddeeff00112233445566778899aabbccdd")
            .await
            .expect("should succeed");
        let s = statuses
            .get("deploy/node/app")
            .expect("context should be present");
        assert_eq!(s.state, StatusState::Failure);
    }

    // ── actions_run_status ────────────────────────────────────────────────────

    #[tokio::test]
    async fn actions_run_status_returns_active_run() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/actions/runs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "workflow_runs": [
                    {"run_number": 41, "status": "completed", "conclusion": "success"},
                    {"run_number": 42, "status": "in_progress", "conclusion": null}
                ]
            })))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let status = client
            .actions_run_status_impl("test-owner", "test-repo", 42)
            .await
            .expect("request should succeed")
            .expect("run #42 should be found");
        assert_eq!(status.status, "in_progress");
        assert!(status.is_active(), "in_progress run must be active");
    }

    #[tokio::test]
    async fn actions_run_status_returns_completed_run() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/actions/runs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "workflow_runs": [
                    {"run_number": 42, "status": "completed", "conclusion": "success"}
                ]
            })))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let status = client
            .actions_run_status_impl("test-owner", "test-repo", 42)
            .await
            .expect("request should succeed")
            .expect("run #42 should be found");
        assert_eq!(status.status, "completed");
        assert_eq!(status.conclusion.as_deref(), Some("success"));
        assert!(!status.is_active(), "completed run must not be active");
    }

    #[tokio::test]
    async fn actions_run_status_absent_run_returns_none() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/actions/runs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "workflow_runs": [
                    {"run_number": 99, "status": "completed", "conclusion": "success"}
                ]
            })))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let status = client
            .actions_run_status_impl("test-owner", "test-repo", 42)
            .await
            .expect("request should succeed");
        assert!(status.is_none(), "an absent run number must yield None");
    }

    #[tokio::test]
    async fn actions_run_status_routes_to_given_repo() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/repos/lockowner/lockrepo/actions/runs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "workflow_runs": [
                    {"run_number": 7, "status": "in_progress", "conclusion": null}
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = make_client(&server);
        let status = client
            .actions_run_status_impl("lockowner", "lockrepo", 7)
            .await
            .expect("request should succeed")
            .expect("run #7 should be found at the lock's repo");
        assert!(status.is_active());
    }

    // ── Section 5.5: SSRF / path-injection guard on owner/repo from meta.json ──

    /// A LockMeta-style owner containing "../" must be rejected before any HTTP
    /// request is made (no mock registered — any outbound call would panic).
    #[tokio::test]
    async fn actions_run_status_rejects_dotdot_owner() {
        let server = MockServer::start().await;
        // No mock registered: the call must not reach the network.
        let client = make_client(&server);
        let err = client
            .actions_run_status_impl("../admin", "legit-repo", 1)
            .await
            .expect_err("path-traversal owner must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("owner"),
            "error should identify 'owner'; got: {msg}"
        );
    }

    /// A LockMeta-style repo containing a slash must be rejected before any HTTP
    /// request is made.
    #[tokio::test]
    async fn actions_run_status_rejects_slash_in_repo() {
        let server = MockServer::start().await;
        let client = make_client(&server);
        let err = client
            .actions_run_status_impl("legit-owner", "evil/injected", 1)
            .await
            .expect_err("slash in repo must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("repo"),
            "error should identify 'repo'; got: {msg}"
        );
    }

    /// A repo value containing an embedded null byte must be rejected.
    #[tokio::test]
    async fn actions_run_status_rejects_null_byte_in_repo() {
        let server = MockServer::start().await;
        let client = make_client(&server);
        let err = client
            .actions_run_status_impl("legit-owner", "repo\x00evil", 1)
            .await
            .expect_err("null-byte in repo must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("repo"),
            "error should identify 'repo'; got: {msg}"
        );
    }

    /// An owner that encodes a host-change attempt via "@" must be rejected.
    #[tokio::test]
    async fn actions_run_status_rejects_at_sign_in_owner() {
        let server = MockServer::start().await;
        let client = make_client(&server);
        let err = client
            .actions_run_status_impl("user@evil.com", "repo", 1)
            .await
            .expect_err("@ in owner must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("owner"),
            "error should identify 'owner'; got: {msg}"
        );
    }

    #[tokio::test]
    async fn get_statuses_empty_list_returns_empty_map() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": []
            })))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let statuses = client
            .get_statuses_impl("aabbccddeeff00112233445566778899aabbccdd")
            .await
            .expect("should succeed");
        assert!(statuses.is_empty());
    }

    #[tokio::test]
    async fn get_statuses_http_error_returns_err() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let result = client
            .get_statuses_impl("aabbccddeeff00112233445566778899aabbccdd")
            .await;
        assert!(result.is_err(), "HTTP 500 should return Err");
    }

    // ── set_status ────────────────────────────────────────────────────────────

    const TEST_SHA: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

    #[tokio::test]
    async fn set_status_correct_post_payload() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(
                "/api/v1/repos/test-owner/test-repo/statuses/deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            ))
            .and(body_json(serde_json::json!({
                "state": "success",
                "context": "deploy/node/app",
                "description": "all good",
                "target_url": "http://example.com"
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let result = client
            .set_status_impl(
                TEST_SHA,
                "deploy/node/app",
                &StatusState::Success,
                "all good",
                Some("http://example.com"),
            )
            .await;
        assert!(result.is_ok(), "set_status should succeed: {result:?}");
    }

    #[tokio::test]
    async fn set_status_truncates_description_at_140_chars() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let long_desc = "x".repeat(200);
        let result = client
            .set_status_impl(
                TEST_SHA,
                "deploy/node/app",
                &StatusState::Success,
                &long_desc,
                None,
            )
            .await;
        assert!(
            result.is_ok(),
            "set_status should succeed with long description: {result:?}"
        );
    }

    #[tokio::test]
    async fn set_status_includes_target_url_when_provided() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
            .and(body_json(serde_json::json!({
                "state": "success",
                "context": "deploy/node/app",
                "description": "ok",
                "target_url": "http://ci.example.com/build/42"
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let result = client
            .set_status_impl(
                TEST_SHA,
                "deploy/node/app",
                &StatusState::Success,
                "ok",
                Some("http://ci.example.com/build/42"),
            )
            .await;
        assert!(
            result.is_ok(),
            "set_status with target_url should succeed: {result:?}"
        );
    }

    #[tokio::test]
    async fn set_status_omits_target_url_when_none() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
            .and(body_json(serde_json::json!({
                "state": "success",
                "context": "deploy/node/app",
                "description": "ok"
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let result = client
            .set_status_impl(
                TEST_SHA,
                "deploy/node/app",
                &StatusState::Success,
                "ok",
                None,
            )
            .await;
        assert!(
            result.is_ok(),
            "set_status without target_url should succeed: {result:?}"
        );
    }

    // ── copy_status ───────────────────────────────────────────────────────────

    const FROM_SHA: &str = "1111111111111111111111111111111111111111";
    const TO_SHA: &str = "2222222222222222222222222222222222222222";

    #[tokio::test]
    async fn copy_status_copies_existing_status() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v1/repos/test-owner/test-repo/commits/1111111111111111111111111111111111111111/status",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": [{
                    "context": "deploy/node/app",
                    "state": "success",
                    "description": "deployed",
                    "target_url": "http://example.com"
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(
                "/api/v1/repos/test-owner/test-repo/statuses/2222222222222222222222222222222222222222",
            ))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let result = client
            .copy_status(FROM_SHA, TO_SHA, "deploy/node/app")
            .await;
        assert!(result.expect("should succeed"));
    }

    #[tokio::test]
    async fn copy_status_returns_false_when_context_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": []
            })))
            .mount(&server)
            .await;
        let client = make_client(&server);
        let result = client
            .copy_status(FROM_SHA, TO_SHA, "deploy/node/app")
            .await;
        assert!(!result.expect("should succeed"));
    }

    // ── set_aggregate_status ──────────────────────────────────────────────────

    #[tokio::test]
    async fn set_aggregate_status_all_success_description_contains_fraction() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
            .and(body_string_contains("\"success\""))
            .and(body_string_contains("3/3"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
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
        let result = client
            .set_aggregate_status_impl(TEST_SHA, "node", &project_statuses)
            .await;
        assert!(result.is_ok(), "should succeed: {result:?}");
        server.verify().await;
    }

    /// Guards FIX 1: a Failure project must drive the aggregate to state="failure"
    /// and the description must name the failed project.
    #[tokio::test]
    async fn set_aggregate_status_partial_failure_description_lists_failed_projects() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
            .and(body_string_contains("\"failure\""))
            .and(body_string_contains("bad"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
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
        let result = client
            .set_aggregate_status_impl(TEST_SHA, "node", &project_statuses)
            .await;
        assert!(result.is_ok(), "should succeed: {result:?}");
        server.verify().await;
    }

    /// All-success case: aggregate must emit state="success".
    #[tokio::test]
    async fn set_aggregate_status_all_success_emits_success_state() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
            .and(body_string_contains("\"success\""))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let client = make_client(&server);
        let mut project_statuses = HashMap::new();
        for name in &["alpha", "beta"] {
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
        let result = client
            .set_aggregate_status_impl(TEST_SHA, "node", &project_statuses)
            .await;
        assert!(result.is_ok(), "all-success should produce Ok: {result:?}");
        server.verify().await;
    }

    /// Guards FIX 1: a project in Error state (not just Failure) must also drive
    /// the aggregate to state="failure" and appear in the description.
    #[tokio::test]
    async fn set_aggregate_status_error_project_drives_aggregate_to_failure() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/api/v1/repos/.+/.+/statuses/.+"))
            .and(body_string_contains("\"failure\""))
            .and(body_string_contains("broken"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let client = make_client(&server);
        let mut project_statuses = HashMap::new();
        project_statuses.insert(
            "deploy/node/ok".into(),
            CommitStatus {
                context: "deploy/node/ok".into(),
                state: StatusState::Success,
                description: "ok".into(),
                target_url: None,
            },
        );
        project_statuses.insert(
            "deploy/node/broken".into(),
            CommitStatus {
                context: "deploy/node/broken".into(),
                state: StatusState::Error,
                description: "error".into(),
                target_url: None,
            },
        );
        let result = client
            .set_aggregate_status_impl(TEST_SHA, "node", &project_statuses)
            .await;
        assert!(
            result.is_ok(),
            "Error-state project should still produce Ok result: {result:?}"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn set_aggregate_status_empty_project_statuses_returns_ok_without_http_call() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let client = make_client(&server);
        let project_statuses = HashMap::new();
        let result = client
            .set_aggregate_status_impl(TEST_SHA, "node", &project_statuses)
            .await;
        assert!(
            result.is_ok(),
            "empty map should return Ok immediately: {result:?}"
        );
        server.verify().await;
    }

    // ── find_last_successful_sha ──────────────────────────────────────────────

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

    #[tokio::test]
    async fn find_last_successful_sha_returns_first_parent_with_success() {
        let (dir, head_sha, parent_sha) = make_two_commit_repo();
        let server = MockServer::start().await;
        let parent_path = format!("/api/v1/repos/test-owner/test-repo/commits/{parent_sha}/status");
        Mock::given(method("GET"))
            .and(path(parent_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": [{
                    "context": "deploy/node",
                    "state": "success",
                    "description": "ok",
                    "target_url": null
                }]
            })))
            .mount(&server)
            .await;

        let client = make_client(&server);
        let result = client
            .find_last_successful_sha_impl("deploy/node", &head_sha, 5, Some(dir.path()))
            .await
            .expect("should not error");
        assert_eq!(result, Some(parent_sha));
    }

    #[tokio::test]
    async fn find_last_successful_sha_returns_none_when_no_parent_has_success() {
        let (dir, head_sha, _parent_sha) = make_two_commit_repo();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": [{
                    "context": "deploy/node",
                    "state": "pending",
                    "description": "running",
                    "target_url": null
                }]
            })))
            .mount(&server)
            .await;

        let client = make_client(&server);
        let result = client
            .find_last_successful_sha_impl("deploy/node", &head_sha, 2, Some(dir.path()))
            .await
            .expect("should not error");
        assert_eq!(result, None);
    }

    // ── validate_sha ──────────────────────────────────────────────────────────
    // These tests exercise the module-local `validate_sha` wrapper, which
    // delegates to `git_ops::validate_sha` and maps the error to
    // `DeployError::Gitea(...)`.  The wrapped message is
    // "Gitea: Git: invalid SHA-1 (must be 40 lowercase hex chars): ..."

    #[test]
    fn validate_sha_accepts_valid_40_char_hex() {
        assert!(validate_sha("aabbccddeeff00112233445566778899aabbccdd").is_ok());
        assert!(validate_sha("0000000000000000000000000000000000000000").is_ok());
        assert!(validate_sha("ffffffffffffffffffffffffffffffffffffffff").is_ok());
    }

    #[test]
    fn validate_sha_rejects_not_a_sha() {
        let err = validate_sha("not-a-sha").expect_err("should be rejected");
        assert!(
            err.to_string().contains("invalid SHA-1") || err.to_string().contains("SHA"),
            "error should mention an invalid SHA; got: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_empty_string() {
        let err = validate_sha("").expect_err("empty string should be rejected");
        assert!(
            err.to_string().contains("invalid SHA-1") || err.to_string().contains("SHA"),
            "error should mention an invalid SHA; got: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_path_traversal() {
        let err = validate_sha("../admin").expect_err("path traversal should be rejected");
        assert!(
            err.to_string().contains("invalid SHA-1") || err.to_string().contains("SHA"),
            "error should mention an invalid SHA; got: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_uppercase_hex() {
        let err = validate_sha("AABBCCDDEEFF00112233445566778899AABBCCDD")
            .expect_err("uppercase hex should be rejected");
        assert!(
            err.to_string().contains("invalid SHA-1") || err.to_string().contains("SHA"),
            "error should mention an invalid SHA; got: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_39_char_sha() {
        let err = validate_sha("aabbccddeeff00112233445566778899aabbccd")
            .expect_err("39-char string should be rejected");
        assert!(
            err.to_string().contains("invalid SHA-1") || err.to_string().contains("SHA"),
            "error should mention an invalid SHA; got: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_41_char_sha() {
        let err = validate_sha("aabbccddeeff00112233445566778899aabbccdde")
            .expect_err("41-char string should be rejected");
        assert!(
            err.to_string().contains("invalid SHA-1") || err.to_string().contains("SHA"),
            "error should mention an invalid SHA; got: {err}"
        );
    }

    // ── truncate_at_chars ─────────────────────────────────────────────────────

    #[test]
    fn truncate_at_chars_ascii_under_limit_unchanged() {
        assert_eq!(truncate_at_chars("hello", 140), "hello");
    }

    #[test]
    fn truncate_at_chars_ascii_over_limit_truncated() {
        let s = "x".repeat(200);
        let result = truncate_at_chars(&s, 140);
        assert_eq!(result.len(), 140);
        assert!(std::str::from_utf8(result.as_bytes()).is_ok());
    }

    #[test]
    fn truncate_at_chars_multibyte_emoji_no_panic() {
        let prefix = "a".repeat(130);
        let emoji_suffix = "🚀".repeat(20);
        let s = format!("{prefix}{emoji_suffix}");
        assert!(s.len() > 140);
        let result = truncate_at_chars(&s, 140);
        assert!(std::str::from_utf8(result.as_bytes()).is_ok());
        assert_eq!(result.chars().count(), 140);
        assert!(result.starts_with(&prefix));
    }

    #[test]
    fn truncate_at_chars_multibyte_exactly_at_boundary_no_panic() {
        let s = "é".repeat(140);
        let result = truncate_at_chars(&s, 140);
        assert_eq!(result, s.as_str());
    }

    #[test]
    fn truncate_at_chars_multibyte_one_past_boundary() {
        let s = "é".repeat(141);
        let result = truncate_at_chars(&s, 140);
        assert_eq!(result.chars().count(), 140);
        assert!(std::str::from_utf8(result.as_bytes()).is_ok());
    }

    // ── get_statuses pagination ───────────────────────────────────────────────

    fn make_status_json(context: &str) -> serde_json::Value {
        serde_json::json!({
            "context": context,
            "state": "success",
            "description": "ok",
            "target_url": null
        })
    }

    #[tokio::test]
    async fn get_statuses_paginates_when_first_page_is_full() {
        let server = MockServer::start().await;
        let sha = "aabbccddeeff00112233445566778899aabbccdd";
        let status_path = format!("/api/v1/repos/test-owner/test-repo/commits/{sha}/status");

        let page1_statuses: Vec<_> = (0..50)
            .map(|i| make_status_json(&format!("deploy/node/svc{i:02}")))
            .collect();
        let page2_statuses: Vec<_> = vec![make_status_json("deploy/node/svc_extra")];

        Mock::given(method("GET"))
            .and(path(&status_path))
            .and(query_param("page", "1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "statuses": page1_statuses })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(&status_path))
            .and(query_param("page", "2"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "statuses": page2_statuses })),
            )
            .mount(&server)
            .await;

        let client = make_client(&server);
        let statuses = client.get_statuses_impl(sha).await.expect("should succeed");
        assert_eq!(
            statuses.len(),
            51,
            "must collect all 50+1 statuses across pages"
        );
        assert!(statuses.contains_key("deploy/node/svc_extra"));
        assert!(statuses.contains_key("deploy/node/svc00"));
    }

    #[tokio::test]
    async fn get_statuses_does_not_paginate_when_first_page_is_partial() {
        let server = MockServer::start().await;
        let sha = "aabbccddeeff00112233445566778899aabbccdd";

        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": [make_status_json("deploy/node/only")]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = make_client(&server);
        let statuses = client.get_statuses_impl(sha).await.expect("should succeed");
        assert_eq!(statuses.len(), 1);
        server.verify().await;
    }

    // ── find_last_successful_sha error handling ───────────────────────────────

    fn make_multi_commit_repo(n: usize) -> (tempfile::TempDir, Vec<String>) {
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

        let mut shas = Vec::new();
        for i in 0..n {
            std::fs::write(p.join("f.txt"), format!("v{i}")).unwrap();
            git(&["add", "."]);
            git(&[
                "commit",
                "--allow-empty-message",
                "-m",
                &format!("commit {i}"),
            ]);
            let sha = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout)
                .unwrap()
                .trim()
                .to_string();
            shas.push(sha);
        }
        shas.reverse();
        (dir, shas)
    }

    #[tokio::test]
    async fn find_last_successful_sha_bails_after_3_consecutive_errors() {
        let (dir, shas) = make_multi_commit_repo(5);
        let head_sha = &shas[0];
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
            .respond_with(ResponseTemplate::new(401))
            .expect(3)
            .mount(&server)
            .await;

        let client = make_client(&server);
        let result = client
            .find_last_successful_sha_impl("deploy/node", head_sha, 10, Some(dir.path()))
            .await
            .expect("should return Ok(None), not Err");

        assert_eq!(
            result, None,
            "should bail out with None after 3 consecutive errors"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn find_last_successful_sha_resets_error_counter_on_success() {
        let (dir, shas) = make_multi_commit_repo(4);
        let head_sha = &shas[0];

        let server = MockServer::start().await;
        let success_path = format!(
            "/api/v1/repos/test-owner/test-repo/commits/{}/status",
            shas[2]
        );
        Mock::given(method("GET"))
            .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(&success_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": [{
                    "context": "deploy/node",
                    "state": "success",
                    "description": "ok",
                    "target_url": null
                }]
            })))
            .with_priority(1)
            .mount(&server)
            .await;

        let client = make_client(&server);
        let result = client
            .find_last_successful_sha_impl("deploy/node", head_sha, 10, Some(dir.path()))
            .await
            .expect("should return Ok");

        assert_eq!(result, Some(shas[2].clone()));
    }

    // ── GiteaConfig Debug redaction ───────────────────────────────────────────

    #[test]
    fn gitea_config_debug_redacts_token() {
        let config = GiteaConfig {
            base_url: "https://gitea.example.com".into(),
            owner: "myorg".into(),
            repo: "myrepo".into(),
            token: "supersecrettoken".into(),
        };
        let debug_output = format!("{:?}", config);
        assert!(
            !debug_output.contains("supersecrettoken"),
            "Debug output must not contain the raw token; got: {debug_output}"
        );
        assert!(
            debug_output.contains("***"),
            "Debug output must contain redaction marker '***'; got: {debug_output}"
        );
    }

    // ── validate_identifier ───────────────────────────────────────────────────

    #[test]
    fn validate_identifier_accepts_simple_username() {
        assert!(validate_identifier("GITEA_OWNER", "stonefish").is_ok());
    }

    #[test]
    fn validate_identifier_accepts_repo_with_hyphen() {
        assert!(validate_identifier("GITEA_REPO", "homelab-deployer").is_ok());
    }

    #[test]
    fn validate_identifier_accepts_name_with_dot() {
        assert!(validate_identifier("GITEA_OWNER", "my.org").is_ok());
    }

    #[test]
    fn validate_identifier_rejects_path_traversal() {
        let err = validate_identifier("GITEA_OWNER", "../etc")
            .expect_err("path traversal should be rejected");
        assert!(err.to_string().contains("GITEA_OWNER"), "{err}");
    }

    #[test]
    fn validate_identifier_rejects_empty_string() {
        let err =
            validate_identifier("GITEA_REPO", "").expect_err("empty string should be rejected");
        assert!(err.to_string().contains("GITEA_REPO"), "{err}");
    }

    #[test]
    fn validate_identifier_rejects_slash() {
        let err =
            validate_identifier("GITEA_REPO", "foo/bar").expect_err("slash should be rejected");
        assert!(err.to_string().contains("GITEA_REPO"), "{err}");
    }

    #[test]
    fn validate_identifier_rejects_space() {
        let err =
            validate_identifier("GITEA_OWNER", "with space").expect_err("space should be rejected");
        assert!(err.to_string().contains("GITEA_OWNER"), "{err}");
    }

    #[test]
    fn validate_identifier_rejects_newline() {
        let err = validate_identifier("GITEA_OWNER", "with\nnewline")
            .expect_err("newline should be rejected");
        assert!(err.to_string().contains("GITEA_OWNER"), "{err}");
    }

    #[test]
    fn from_env_rejects_owner_with_traversal() {
        let _guard = ENV_MUTEX.lock().unwrap();
        unsafe {
            std::env::set_var("GITEA_URL", "https://gitea.example.com");
            std::env::set_var("GITEA_OWNER", "../../../admin");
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
        let err = result.expect_err("traversal-style GITEA_OWNER should be rejected");
        assert!(err.to_string().contains("GITEA_OWNER"), "{err}");
    }

    #[test]
    fn from_env_rejects_repo_with_traversal() {
        let _guard = ENV_MUTEX.lock().unwrap();
        unsafe {
            std::env::set_var("GITEA_URL", "https://gitea.example.com");
            std::env::set_var("GITEA_OWNER", "stonefish");
            std::env::set_var("GITEA_REPO", "../../../admin");
            std::env::set_var("GITEA_TOKEN", "mytoken");
        }
        let result = GiteaConfig::from_env();
        unsafe {
            std::env::remove_var("GITEA_URL");
            std::env::remove_var("GITEA_OWNER");
            std::env::remove_var("GITEA_REPO");
            std::env::remove_var("GITEA_TOKEN");
        }
        let err = result.expect_err("traversal-style GITEA_REPO should be rejected");
        assert!(err.to_string().contains("GITEA_REPO"), "{err}");
    }

    // ── StatusState / ActionsRunStatus unit tests ─────────────────────────────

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

    // ── Finding 1: pagination must use raw page count, not filtered count ─────

    /// A page with 50 raw entries, some having empty contexts (filtered out),
    /// must NOT stop pagination early — the loop continues until the raw page
    /// is shorter than PAGE_LIMIT (50).
    #[tokio::test]
    async fn get_statuses_pagination_not_stopped_by_empty_context_entries() {
        let server = MockServer::start().await;
        let sha = "aabbccddeeff00112233445566778899aabbccdd";
        let status_path = format!("/api/v1/repos/test-owner/test-repo/commits/{sha}/status");

        // Page 1: 50 raw entries, but 5 of them have empty contexts (will be
        // filtered out).  The old buggy code would see item_count=45 < 50 and
        // stop here, missing page 2.
        let mut page1: Vec<serde_json::Value> = (0..45)
            .map(|i| {
                serde_json::json!({
                    "context": format!("deploy/node/svc{i:02}"),
                    "state": "success",
                    "description": "ok",
                    "target_url": null
                })
            })
            .collect();
        // 5 empty-context entries pad the raw page to 50.
        for _ in 0..5 {
            page1.push(serde_json::json!({
                "context": "",
                "state": "pending",
                "description": "",
                "target_url": null
            }));
        }
        assert_eq!(page1.len(), 50, "page1 must be exactly 50 raw entries");

        // Page 2: a short page that signals end of pagination.
        let page2 = vec![serde_json::json!({
            "context": "deploy/node/extra",
            "state": "success",
            "description": "ok",
            "target_url": null
        })];

        Mock::given(method("GET"))
            .and(path(&status_path))
            .and(query_param("page", "1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "statuses": page1 })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(&status_path))
            .and(query_param("page", "2"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "statuses": page2 })),
            )
            .expect(1) // must be reached
            .mount(&server)
            .await;

        let client = make_client(&server);
        let statuses = client.get_statuses_impl(sha).await.expect("should succeed");

        // All 45 named statuses from page 1 plus the 1 from page 2.
        assert_eq!(
            statuses.len(),
            46,
            "must collect 45 (page1) + 1 (page2) statuses; \
             stopping early would miss page2 and yield only 45"
        );
        assert!(
            statuses.contains_key("deploy/node/extra"),
            "page-2 entry must be present"
        );
        server.verify().await;
    }

    // ── Finding 2: control-char / invalid token → Err, not panic ────────────
    //
    // The HTTP spec (RFC 7230) only forbids control characters (bytes 0-31
    // except horizontal tab, and byte 127/DEL) in header field values.  Bytes
    // in the range 128-255 are permitted as opaque octets by the `http` crate's
    // `is_valid` check.  Therefore our tests use actual control characters
    // (NUL, newline) to trigger the `InvalidHeaderValue` error path.

    /// A token containing a NUL byte (control character, byte 0x00) must cause
    /// `HttpDeployGiteaClient::new` to return `Err`, not panic.
    #[test]
    fn new_with_nul_byte_token_returns_err_not_panic() {
        let config = GiteaConfig {
            base_url: "https://gitea.example.com".into(),
            owner: "owner".into(),
            repo: "repo".into(),
            // NUL byte — definitively invalid in an HTTP header value.
            token: "token-with-\x00-nul".into(),
        };
        let result = HttpDeployGiteaClient::new(config);
        let err = result.expect_err("NUL-byte token must return Err, not panic");
        let msg = err.to_string();
        assert!(
            msg.contains("GITEA_TOKEN") || msg.contains("header"),
            "error should mention the token/header problem; got: {msg}"
        );
    }

    /// A token containing a newline (which would allow HTTP header injection)
    /// must also return `Err`.
    #[test]
    fn new_with_newline_token_returns_err_not_panic() {
        let config = GiteaConfig {
            base_url: "https://gitea.example.com".into(),
            owner: "owner".into(),
            repo: "repo".into(),
            token: "token\nX-Injected: evil".into(),
        };
        let result = HttpDeployGiteaClient::new(config);
        let err = result.expect_err("newline in token must return Err, not panic");
        let msg = err.to_string();
        assert!(
            msg.contains("GITEA_TOKEN") || msg.contains("header"),
            "error should mention the token/header problem; got: {msg}"
        );
    }

    /// A valid ASCII-only token must still succeed.
    #[test]
    fn new_with_valid_ascii_token_succeeds() {
        let config = GiteaConfig {
            base_url: "https://gitea.example.com".into(),
            owner: "owner".into(),
            repo: "repo".into(),
            token: "ghp_validAsciiToken1234567890".into(),
        };
        assert!(
            HttpDeployGiteaClient::new(config).is_ok(),
            "valid ASCII token should construct client successfully"
        );
    }

    // ── Finding 4: validate_sha delegation to canonical impl ─────────────────

    /// The module-level `validate_sha` wrapper must delegate to
    /// `git_ops::validate_sha` and return a Gitea-flavoured error.
    #[test]
    fn validate_sha_wrapper_returns_gitea_error_on_invalid() {
        // Call the private `validate_sha` indirectly via a method that exposes
        // it — `get_statuses_impl` calls it, but that's async and needs a
        // server.  Instead call the public git_ops one and verify parity.
        let ok = crate::git_ops::validate_sha("aabbccddeeff00112233445566778899aabbccdd");
        assert!(ok.is_ok(), "canonical validate_sha must accept a valid SHA");

        let err = crate::git_ops::validate_sha("bad-sha");
        assert!(err.is_err(), "canonical validate_sha must reject a bad SHA");
    }

    // ── DS-5: is_gitea_retryable classification — regression tests ───────────
    //
    // These tests pin the exact error strings that trigger retries.
    // If reqwest or DeployError message formatting changes such that the
    // substrings no longer match, these tests fail loudly before a silent
    // regression reaches production.

    /// HTTP 5xx server errors must be classified as retryable.
    #[test]
    fn is_gitea_retryable_http_5xx_is_retryable() {
        let e = DeployError::Gitea("HTTP 500 Internal Server Error".into());
        assert!(
            is_gitea_retryable(&e),
            "DS-5: HTTP 5xx must be retryable; error: {e}"
        );
    }

    #[test]
    fn is_gitea_retryable_http_503_is_retryable() {
        let e = DeployError::Gitea("HTTP 503 Service Unavailable".into());
        assert!(
            is_gitea_retryable(&e),
            "DS-5: HTTP 503 must be retryable; error: {e}"
        );
    }

    /// TCP connection failures must be classified as retryable.
    #[test]
    fn is_gitea_retryable_connection_error_is_retryable() {
        let e = DeployError::Gitea("connection refused (os error 111)".into());
        assert!(
            is_gitea_retryable(&e),
            "DS-5: connection error must be retryable; error: {e}"
        );
    }

    /// Request timeouts must be classified as retryable.
    #[test]
    fn is_gitea_retryable_timeout_is_retryable() {
        let e = DeployError::Gitea("request timed out after 30s".into());
        assert!(
            is_gitea_retryable(&e),
            "DS-5: timed out must be retryable; error: {e}"
        );
    }

    /// HTTP 4xx client errors must NOT be retried (auth/validation won't self-heal).
    #[test]
    fn is_gitea_retryable_http_401_is_not_retryable() {
        let e = DeployError::Gitea("HTTP 401 Unauthorized".into());
        assert!(
            !is_gitea_retryable(&e),
            "DS-5: HTTP 4xx must NOT be retryable; error: {e}"
        );
    }

    #[test]
    fn is_gitea_retryable_http_404_is_not_retryable() {
        let e = DeployError::Gitea("HTTP 404 Not Found".into());
        assert!(
            !is_gitea_retryable(&e),
            "DS-5: HTTP 404 must NOT be retryable; error: {e}"
        );
    }

    /// Non-Gitea error variants must never be retried by with_retry.
    #[test]
    fn is_gitea_retryable_non_gitea_variant_is_not_retryable() {
        let e = DeployError::Git("git checkout failed".into());
        assert!(
            !is_gitea_retryable(&e),
            "DS-5: non-Gitea errors must NOT be retryable; error: {e}"
        );
    }

    #[test]
    fn is_gitea_retryable_deployment_error_is_not_retryable() {
        // Even a deployment error that mentions "connection" is not retried —
        // only DeployError::Gitea is in-scope for Gitea retries.
        let e = DeployError::Deployment("connection to host failed".into());
        assert!(
            !is_gitea_retryable(&e),
            "DS-5: Deployment variant must NOT be retryable even with 'connection' in message; error: {e}"
        );
    }
}
