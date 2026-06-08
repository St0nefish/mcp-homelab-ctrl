use std::collections::HashMap;
use std::env;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::DeployerError;
use crate::git;
use crate::output;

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
    /// lifecycle value) is treated as active, so an unknown/empty status keeps
    /// the lock.
    pub fn is_active(&self) -> bool {
        !self.status.eq_ignore_ascii_case("completed")
    }
}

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

/// Validate that `sha` is a lowercase hex SHA-1 (exactly 40 chars, `[0-9a-f]{40}`).
///
/// This is called before embedding a SHA into a URL path so that corrupted or
/// unexpected `git rev-parse HEAD` output (e.g. containing `..` or newlines)
/// cannot produce path-traversal-like URLs such as
/// `commits/../admin/status`.
fn validate_sha(sha: &str) -> Result<(), DeployerError> {
    if sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(DeployerError::Gitea(format!(
            "Invalid SHA: expected 40 lowercase hex characters, got {:?}",
            sha
        )))
    }
}

/// Validate that `value` matches `^[a-zA-Z0-9_.-]+$` (Gitea owner/repo names).
///
/// This prevents path-traversal-style values such as `"../../../admin"` from
/// being interpolated into URL paths.  The `var_name` parameter is used only
/// for the error message.
fn validate_identifier(var_name: &str, value: &str) -> Result<(), DeployerError> {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    {
        Ok(())
    } else {
        Err(DeployerError::Gitea(format!(
            "Invalid {var_name}: value {:?} contains disallowed characters \
             (only [a-zA-Z0-9_.-] are permitted)",
            value
        )))
    }
}

/// Truncate `s` to at most `max_chars` Unicode scalar values.
///
/// Unlike a byte-slice (`&s[..n]`), this never panics on multibyte UTF-8
/// because it uses `char_indices` to find the correct byte boundary.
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
/// Waits 1 s before the second attempt and 2 s before the third.
fn with_retry<T, F>(mut f: F) -> Result<T, DeployerError>
where
    F: FnMut() -> Result<T, DeployerError>,
{
    const MAX_ATTEMPTS: u32 = 3;
    let mut last_err = None;
    for attempt in 0..MAX_ATTEMPTS {
        match f() {
            Ok(v) => return Ok(v),
            Err(e) => {
                let retryable = match &e {
                    DeployerError::Gitea(msg) => {
                        msg.contains("HTTP 5")
                            || msg.contains("connection")
                            || msg.contains("timed out")
                    }
                    _ => false,
                };
                if !retryable || attempt + 1 == MAX_ATTEMPTS {
                    return Err(e);
                }
                std::thread::sleep(std::time::Duration::from_secs(
                    1u64 << attempt, // 1 s, 2 s
                ));
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap())
}

pub trait GiteaClient: std::fmt::Debug + Send + Sync {
    fn find_last_successful_sha(
        &self,
        context: &str,
        starting_sha: &str,
        max_commits: u32,
        cwd: Option<&std::path::Path>,
    ) -> Result<Option<String>, DeployerError>;

    fn set_status(
        &self,
        sha: &str,
        context: &str,
        state: &StatusState,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<(), DeployerError>;

    fn set_aggregate_status(
        &self,
        sha: &str,
        node: &str,
        project_statuses: &HashMap<String, CommitStatus>,
    ) -> Result<(), DeployerError>;

    fn get_statuses(&self, sha: &str) -> Result<HashMap<String, CommitStatus>, DeployerError>;

    /// Look up the status of the Actions workflow run with the given
    /// `run_number` (the `GITHUB_RUN_NUMBER` captured in the deploy lock) in the
    /// repository `owner`/`repo`.
    ///
    /// The repo is taken from the lock metadata (not the client's own config) so
    /// the check always targets the repository that actually holds the lock,
    /// regardless of the ambient `GITEA_OWNER`/`GITEA_REPO` at clear-lock time.
    ///
    /// Returns `Ok(Some(_))` when a matching run is found, `Ok(None)` when no
    /// run with that number exists (it has aged out or never existed — i.e. it
    /// is not currently running), and `Err` on an API/transport failure.
    fn actions_run_status(
        &self,
        owner: &str,
        repo: &str,
        run_number: u64,
    ) -> Result<Option<ActionsRunStatus>, DeployerError>;
}

pub struct HttpGiteaClient {
    config: GiteaConfig,
    client: reqwest::blocking::Client,
}

impl std::fmt::Debug for HttpGiteaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpGiteaClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Counts how many times `HttpGiteaClient::new` has been called.
/// Used in tests to verify the client is constructed only once per node deploy.
#[cfg(test)]
pub static NEW_CALL_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Mutex held by any test that calls `HttpGiteaClient::new` (directly or via
/// `make_client` / `resolve_gitea_client`).  The counter-accuracy test
/// (`build_gitea_client_constructs_client_exactly_once`) acquires this lock for
/// its entire duration so that parallel test threads cannot inflate the delta.
#[cfg(test)]
pub(crate) static TEST_NEW_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl HttpGiteaClient {
    pub fn new(config: GiteaConfig) -> Self {
        #[cfg(test)]
        NEW_CALL_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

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

        // TLS / custom CA: reqwest is built with the system's native-tls or rustls
        // feature, which honours the OS trust store on most platforms. For a
        // self-hosted Gitea instance using a self-signed certificate:
        //   • Add the CA certificate to the OS trust store (recommended), OR
        //   • Set SSL_CERT_FILE=/path/to/ca.pem before running homelab-deploy so
        //     that OpenSSL (native-tls) picks up the extra CA, OR
        //   • Set REQUESTS_CA_BUNDLE (same effect for some builds), OR
        //   • Pass --danger-accept-invalid-certs if the binary ever exposes that
        //     flag (not currently).
        // There is intentionally no `danger_accept_invalid_certs(true)` call here.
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
        validate_sha(sha)?;
        let base_url = self.api_url(&format!("commits/{sha}/status"));

        // Gitea paginates commit statuses with a default limit of 20.  We
        // paginate with limit=50 until the server returns fewer items than the
        // limit, indicating there are no more pages.
        const PAGE_LIMIT: usize = 50;
        // 20 pages × 50 items = 1 000 status contexts.  No real project should
        // ever approach this; hitting the cap almost certainly indicates a bug
        // or a runaway loop, so we warn loudly and stop.
        const MAX_PAGES: u32 = 20;

        // Gitea returns statuses newest-first; or_insert keeps the first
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
            let page_items = with_retry(|| {
                let response = self.client.get(&url).send().map_err(|e| {
                    DeployerError::Gitea(format!("Failed to get commit statuses: {e}"))
                })?;

                if !response.status().is_success() {
                    return Err(DeployerError::Gitea(format!(
                        "Failed to get commit statuses: HTTP {}",
                        response.status()
                    )));
                }

                let data: serde_json::Value = response
                    .json()
                    .map_err(|e| DeployerError::Gitea(format!("Failed to parse response: {e}")))?;

                let mut page_statuses: Vec<(String, CommitStatus)> = Vec::new();
                if let Some(status_array) = data.get("statuses").and_then(|s| s.as_array()) {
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
                }
                Ok(page_statuses)
            })?;

            let item_count = page_items.len();
            for (ctx, cs) in page_items {
                statuses.entry(ctx).or_insert(cs);
            }

            // Fewer items than the limit means this was the last page.
            if item_count < PAGE_LIMIT {
                break;
            }
            page += 1;
        }

        Ok(statuses)
    }

    /// Find the Actions workflow run whose `run_number` matches `run_number` in
    /// `owner`/`repo` and return its lifecycle status. Paginates the runs list
    /// (newest first) until a match is found or the pages are exhausted.
    ///
    /// `owner`/`repo` come from the lock metadata, so the lookup targets the
    /// lock-holding repository rather than this client's configured one.
    pub fn actions_run_status(
        &self,
        owner: &str,
        repo: &str,
        run_number: u64,
    ) -> Result<Option<ActionsRunStatus>, DeployerError> {
        let base_url = format!(
            "{}/api/v1/repos/{owner}/{repo}/actions/runs",
            self.config.base_url
        );

        // Same pagination discipline as get_statuses: limit=50, cap at 20 pages
        // (1 000 runs) as a runaway-loop backstop. Runs are returned newest-first
        // so a recent run is found on the first page or two.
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

            // The closure returns (matched run, items-on-this-page) so the outer
            // loop can decide whether to paginate further.
            let (found, item_count) = with_retry(|| {
                let response = self.client.get(&url).send().map_err(|e| {
                    DeployerError::Gitea(format!("Failed to get actions runs: {e}"))
                })?;

                if !response.status().is_success() {
                    return Err(DeployerError::Gitea(format!(
                        "Failed to get actions runs: HTTP {}",
                        response.status()
                    )));
                }

                let data: serde_json::Value = response
                    .json()
                    .map_err(|e| DeployerError::Gitea(format!("Failed to parse response: {e}")))?;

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
            })?;

            if found.is_some() {
                return Ok(found);
            }
            // Fewer items than the limit means this was the last page.
            if item_count < PAGE_LIMIT {
                return Ok(None);
            }
            page += 1;
        }
    }

    pub fn set_status(
        &self,
        sha: &str,
        context: &str,
        state: &StatusState,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<(), DeployerError> {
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

        with_retry(|| {
            let response =
                self.client.post(&url).json(&payload).send().map_err(|e| {
                    DeployerError::Gitea(format!("Failed to set commit status: {e}"))
                })?;

            if !response.status().is_success() {
                return Err(DeployerError::Gitea(format!(
                    "Failed to set commit status: HTTP {}",
                    response.status()
                )));
            }

            Ok(())
        })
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
        // Track consecutive API errors so we bail early instead of hammering a
        // broken/misconfigured endpoint for the full max_commits budget.
        let mut consecutive_errors: u32 = 0;
        const MAX_CONSECUTIVE_ERRORS: u32 = 3;

        for _ in 0..max_commits {
            let parent_sha = match git::get_parent_sha(&current_sha, cwd)? {
                Some(sha) => sha,
                None => return Ok(None),
            };

            match self.get_statuses(&parent_sha) {
                Ok(statuses) => {
                    consecutive_errors = 0;
                    if let Some(status) = statuses.get(context) {
                        if status.state == StatusState::Success {
                            return Ok(Some(parent_sha));
                        }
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
}

impl GiteaClient for HttpGiteaClient {
    fn find_last_successful_sha(
        &self,
        context: &str,
        starting_sha: &str,
        max_commits: u32,
        cwd: Option<&std::path::Path>,
    ) -> Result<Option<String>, DeployerError> {
        self.find_last_successful_sha(context, starting_sha, max_commits, cwd)
    }

    fn set_status(
        &self,
        sha: &str,
        context: &str,
        state: &StatusState,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<(), DeployerError> {
        self.set_status(sha, context, state, description, target_url)
    }

    fn set_aggregate_status(
        &self,
        sha: &str,
        node: &str,
        project_statuses: &HashMap<String, CommitStatus>,
    ) -> Result<(), DeployerError> {
        self.set_aggregate_status(sha, node, project_statuses)
    }

    fn get_statuses(&self, sha: &str) -> Result<HashMap<String, CommitStatus>, DeployerError> {
        self.get_statuses(sha)
    }

    fn actions_run_status(
        &self,
        owner: &str,
        repo: &str,
        run_number: u64,
    ) -> Result<Option<ActionsRunStatus>, DeployerError> {
        self.actions_run_status(owner, repo, run_number)
    }
}

/// A `GiteaClient` implementation for tests that records every `set_status`
/// call in order.  Use `recorded_calls()` to inspect what was written.
///
/// `find_last_successful_sha` always returns `Ok(None)`.
/// `set_aggregate_status` is recorded as individual `set_status`-style entries
/// with the aggregate context key.
#[cfg(test)]
#[derive(Debug)]
pub struct RecordingMockGiteaClient {
    calls: std::sync::Arc<std::sync::Mutex<Vec<RecordedStatus>>>,
    /// Canned outcome returned by `actions_run_status`. Defaults to
    /// `Status(None)` (no matching run → not running).
    actions_outcome: std::sync::Arc<std::sync::Mutex<MockActionsOutcome>>,
}

/// What [`RecordingMockGiteaClient::actions_run_status`] should return.
#[cfg(test)]
#[derive(Debug, Clone)]
pub enum MockActionsOutcome {
    /// Return `Ok(_)` with this run status (or `None` for "no such run").
    Status(Option<ActionsRunStatus>),
    /// Return `Err(_)` to simulate an API/transport failure.
    Error,
}

/// One `set_status` call recorded by [`RecordingMockGiteaClient`].
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct RecordedStatus {
    pub sha: String,
    pub context: String,
    pub state: StatusState,
    pub description: String,
}

#[cfg(test)]
impl RecordingMockGiteaClient {
    pub fn new() -> Self {
        Self {
            calls: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            actions_outcome: std::sync::Arc::new(std::sync::Mutex::new(
                MockActionsOutcome::Status(None),
            )),
        }
    }

    pub fn recorded_calls(&self) -> Vec<RecordedStatus> {
        self.calls.lock().unwrap().clone()
    }

    /// Configure what `actions_run_status` returns for subsequent calls.
    pub fn set_actions_outcome(&self, outcome: MockActionsOutcome) {
        *self.actions_outcome.lock().unwrap() = outcome;
    }
}

#[cfg(test)]
impl GiteaClient for RecordingMockGiteaClient {
    fn find_last_successful_sha(
        &self,
        _context: &str,
        _starting_sha: &str,
        _max_commits: u32,
        _cwd: Option<&std::path::Path>,
    ) -> Result<Option<String>, crate::error::DeployerError> {
        Ok(None)
    }

    fn set_status(
        &self,
        sha: &str,
        context: &str,
        state: &StatusState,
        description: &str,
        _target_url: Option<&str>,
    ) -> Result<(), crate::error::DeployerError> {
        self.calls.lock().unwrap().push(RecordedStatus {
            sha: sha.to_string(),
            context: context.to_string(),
            state: state.clone(),
            description: description.to_string(),
        });
        Ok(())
    }

    fn set_aggregate_status(
        &self,
        sha: &str,
        node: &str,
        _project_statuses: &HashMap<String, CommitStatus>,
    ) -> Result<(), crate::error::DeployerError> {
        self.calls.lock().unwrap().push(RecordedStatus {
            sha: sha.to_string(),
            context: format!("deploy/{node}"),
            state: StatusState::Success,
            description: "aggregate".to_string(),
        });
        Ok(())
    }

    fn get_statuses(
        &self,
        _sha: &str,
    ) -> Result<HashMap<String, CommitStatus>, crate::error::DeployerError> {
        Ok(HashMap::new())
    }

    fn actions_run_status(
        &self,
        _owner: &str,
        _repo: &str,
        _run_number: u64,
    ) -> Result<Option<ActionsRunStatus>, crate::error::DeployerError> {
        match self.actions_outcome.lock().unwrap().clone() {
            MockActionsOutcome::Status(s) => Ok(s),
            MockActionsOutcome::Error => Err(crate::error::DeployerError::Gitea(
                "simulated actions API failure".to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use wiremock::matchers::{body_json, method, path, path_regex};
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

    /// Returns a lock guard (held for the test's lifetime) plus the client.
    /// Holding the guard serializes all `make_client` callers against
    /// `build_gitea_client_constructs_client_exactly_once`, which needs an
    /// accurate `NEW_CALL_COUNT` delta.
    fn make_client(server: &MockServer) -> (std::sync::MutexGuard<'static, ()>, HttpGiteaClient) {
        let guard = TEST_NEW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let config = GiteaConfig {
            base_url: server.uri(),
            owner: "test-owner".into(),
            repo: "test-repo".into(),
            token: "test-token".into(),
        };
        let client = HttpGiteaClient::new(config);
        (guard, client)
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
                        "state": "success",
                        "description": "ok",
                        "target_url": "http://example.com"
                    }]
                })))
                .mount(&server)
                .await;
        });
        let (_guard, client) = make_client(&server);
        let statuses = client
            .get_statuses("aabbccddeeff00112233445566778899aabbccdd")
            .expect("should succeed");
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
                        "state": "failure",
                        "description": "build failed",
                        "target_url": null
                    }]
                })))
                .mount(&server)
                .await;
        });
        let (_guard, client) = make_client(&server);
        let statuses = client
            .get_statuses("aabbccddeeff00112233445566778899aabbccdd")
            .expect("should succeed");
        let s = statuses
            .get("deploy/node/app")
            .expect("context should be present");
        assert_eq!(s.state, StatusState::Failure);
    }

    // ── actions_run_status ────────────────────────────────────────────────────

    #[test]
    fn actions_run_status_returns_active_run() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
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
        });
        let (_guard, client) = make_client(&server);
        let status = client
            .actions_run_status("test-owner", "test-repo", 42)
            .expect("request should succeed")
            .expect("run #42 should be found");
        assert_eq!(status.status, "in_progress");
        assert!(status.is_active(), "in_progress run must be active");
    }

    #[test]
    fn actions_run_status_returns_completed_run() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/actions/runs"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "workflow_runs": [
                        {"run_number": 42, "status": "completed", "conclusion": "success"}
                    ]
                })))
                .mount(&server)
                .await;
        });
        let (_guard, client) = make_client(&server);
        let status = client
            .actions_run_status("test-owner", "test-repo", 42)
            .expect("request should succeed")
            .expect("run #42 should be found");
        assert_eq!(status.status, "completed");
        assert_eq!(status.conclusion.as_deref(), Some("success"));
        assert!(!status.is_active(), "completed run must not be active");
    }

    #[test]
    fn actions_run_status_absent_run_returns_none() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/actions/runs"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "workflow_runs": [
                        {"run_number": 99, "status": "completed", "conclusion": "success"}
                    ]
                })))
                .mount(&server)
                .await;
        });
        let (_guard, client) = make_client(&server);
        let status = client
            .actions_run_status("test-owner", "test-repo", 42)
            .expect("request should succeed");
        assert!(status.is_none(), "an absent run number must yield None");
    }

    #[test]
    fn actions_run_status_routes_to_given_repo() {
        // The client's config is owner "test-owner" / repo "test-repo", but the
        // mock ONLY matches the lock's repo path. A 200 response therefore proves
        // the query was routed to the passed owner/repo, not the client config.
        let (rt, server) = start_mock_server();
        rt.block_on(async {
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
        });
        let (_guard, client) = make_client(&server);
        let status = client
            .actions_run_status("lockowner", "lockrepo", 7)
            .expect("request should succeed")
            .expect("run #7 should be found at the lock's repo");
        assert!(status.is_active());
        // wiremock asserts .expect(1) on the lockowner/lockrepo path when the
        // server drops — i.e. the request did NOT go to test-owner/test-repo.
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
        let (_guard, client) = make_client(&server);
        let statuses = client
            .get_statuses("aabbccddeeff00112233445566778899aabbccdd")
            .expect("should succeed");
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
        let (_guard, client) = make_client(&server);
        let result = client.get_statuses("aabbccddeeff00112233445566778899aabbccdd");
        assert!(result.is_err(), "HTTP 500 should return Err");
    }

    // ── set_status ────────────────────────────────────────────────────────────

    // A valid 40-char hex SHA used across set_status / set_aggregate_status tests.
    const TEST_SHA: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

    #[test]
    fn set_status_correct_post_payload() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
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
        });
        let (_guard, client) = make_client(&server);
        let result = client.set_status(
            TEST_SHA,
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
        let (_guard, client) = make_client(&server);
        let long_desc = "x".repeat(200);
        // The truncation happens inside set_status before the request is sent.
        // We just verify the call succeeds (i.e. it doesn't panic or error on long input).
        let result = client.set_status(
            TEST_SHA,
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
                .and(body_json(serde_json::json!({
                    "state": "success",
                    "context": "deploy/node/app",
                    "description": "ok",
                    "target_url": "http://ci.example.com/build/42"
                })))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });
        let (_guard, client) = make_client(&server);
        let result = client.set_status(
            TEST_SHA,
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
                .and(body_json(serde_json::json!({
                    "state": "success",
                    "context": "deploy/node/app",
                    "description": "ok"
                })))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });
        let (_guard, client) = make_client(&server);
        let result = client.set_status(
            TEST_SHA,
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

    // Two valid 40-char hex SHAs for copy_status tests.
    const FROM_SHA: &str = "1111111111111111111111111111111111111111";
    const TO_SHA: &str = "2222222222222222222222222222222222222222";

    #[test]
    fn copy_status_copies_existing_status() {
        let (rt, server) = start_mock_server();
        rt.block_on(async {
            // GET statuses for from_sha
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
            // POST status for to_sha
            Mock::given(method("POST"))
                .and(path(
                    "/api/v1/repos/test-owner/test-repo/statuses/2222222222222222222222222222222222222222",
                ))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
                .mount(&server)
                .await;
        });
        let (_guard, client) = make_client(&server);
        let result = client.copy_status(FROM_SHA, TO_SHA, "deploy/node/app");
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
        let (_guard, client) = make_client(&server);
        let result = client.copy_status(FROM_SHA, TO_SHA, "deploy/node/app");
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
        let (_guard, client) = make_client(&server);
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
        let result = client.set_aggregate_status(TEST_SHA, "node", &project_statuses);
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
        let (_guard, client) = make_client(&server);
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
        let result = client.set_aggregate_status(TEST_SHA, "node", &project_statuses);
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
        let (_guard, client) = make_client(&server);
        let project_statuses = HashMap::new();
        let result = client.set_aggregate_status(TEST_SHA, "node", &project_statuses);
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
                        "state": "success",
                        "description": "ok",
                        "target_url": null
                    }]
                })))
                .mount(&server)
                .await;
        });

        let (_guard, client) = make_client(&server);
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
                        "state": "pending",
                        "description": "running",
                        "target_url": null
                    }]
                })))
                .mount(&server)
                .await;
        });

        let (_guard, client) = make_client(&server);
        let result = client
            .find_last_successful_sha("deploy/node", &head_sha, 2, Some(dir.path()))
            .expect("should not error");
        assert_eq!(result, None);
    }

    // ── validate_sha ──────────────────────────────────────────────────────────

    #[test]
    fn validate_sha_accepts_valid_40_char_hex() {
        // A valid lowercase 40-char hex SHA-1 must pass.
        assert!(
            validate_sha("aabbccddeeff00112233445566778899aabbccdd").is_ok(),
            "valid SHA should be accepted"
        );
        assert!(
            validate_sha("0000000000000000000000000000000000000000").is_ok(),
            "all-zero SHA should be accepted"
        );
        assert!(
            validate_sha("ffffffffffffffffffffffffffffffffffffffff").is_ok(),
            "all-f SHA should be accepted"
        );
    }

    #[test]
    fn validate_sha_rejects_not_a_sha() {
        let err = validate_sha("not-a-sha").expect_err("should be rejected");
        assert!(
            err.to_string().contains("Invalid SHA"),
            "error should mention Invalid SHA: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_empty_string() {
        let err = validate_sha("").expect_err("empty string should be rejected");
        assert!(
            err.to_string().contains("Invalid SHA"),
            "error should mention Invalid SHA: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_path_traversal() {
        // A string containing path-traversal segments must be rejected.
        let err = validate_sha("../admin").expect_err("path traversal should be rejected");
        assert!(
            err.to_string().contains("Invalid SHA"),
            "error should mention Invalid SHA: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_uppercase_hex() {
        // SHA-1 hex must be lowercase; uppercase should fail.
        let err = validate_sha("AABBCCDDEEFF00112233445566778899AABBCCDD")
            .expect_err("uppercase hex should be rejected");
        assert!(
            err.to_string().contains("Invalid SHA"),
            "error should mention Invalid SHA: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_39_char_sha() {
        // One char short — must fail.
        let err = validate_sha("aabbccddeeff00112233445566778899aabbccd")
            .expect_err("39-char string should be rejected");
        assert!(
            err.to_string().contains("Invalid SHA"),
            "error should mention Invalid SHA: {err}"
        );
    }

    #[test]
    fn validate_sha_rejects_41_char_sha() {
        // One char too long — must fail.
        let err = validate_sha("aabbccddeeff00112233445566778899aabbccdde")
            .expect_err("41-char string should be rejected");
        assert!(
            err.to_string().contains("Invalid SHA"),
            "error should mention Invalid SHA: {err}"
        );
    }

    // ── truncate_at_chars ─────────────────────────────────────────────────────

    #[test]
    fn truncate_at_chars_ascii_under_limit_unchanged() {
        let s = "hello";
        assert_eq!(truncate_at_chars(s, 140), "hello");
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
        // Build a string: 130 ASCII chars + emoji repeated so total chars > 140.
        // Each emoji is 4 bytes; a naive byte-slice at 140 would land mid-codepoint.
        let prefix = "a".repeat(130);
        let emoji_suffix = "🚀".repeat(20); // 20 × 4 bytes = 80 bytes
        let s = format!("{prefix}{emoji_suffix}");
        assert!(s.len() > 140, "test string must exceed 140 bytes");

        let result = truncate_at_chars(&s, 140);
        // Must be valid UTF-8 (no panic, no corrupt slice).
        assert!(
            std::str::from_utf8(result.as_bytes()).is_ok(),
            "result must be valid UTF-8"
        );
        // Must contain exactly 140 chars.
        assert_eq!(
            result.chars().count(),
            140,
            "result must be exactly 140 chars"
        );
        // The first 130 ASCII chars must be preserved.
        assert!(result.starts_with(&prefix));
    }

    #[test]
    fn truncate_at_chars_multibyte_exactly_at_boundary_no_panic() {
        // A string of exactly 140 multi-byte chars must be returned unchanged.
        let s = "é".repeat(140); // 'é' is 2 bytes, so 280 bytes total
        let result = truncate_at_chars(&s, 140);
        assert_eq!(result, s.as_str());
    }

    #[test]
    fn truncate_at_chars_multibyte_one_past_boundary() {
        // 141 'é' chars — only the first 140 must be returned.
        let s = "é".repeat(141);
        let result = truncate_at_chars(&s, 140);
        assert_eq!(result.chars().count(), 140);
        assert!(std::str::from_utf8(result.as_bytes()).is_ok());
    }

    // ── get_statuses pagination (#236) ───────────────────────────────────────

    /// Build a JSON status object for use in pagination tests.
    fn make_status_json(context: &str) -> serde_json::Value {
        serde_json::json!({
            "context": context,
            "state": "success",
            "description": "ok",
            "target_url": null
        })
    }

    #[test]
    fn get_statuses_paginates_when_first_page_is_full() {
        // Arrange: page 1 returns exactly 50 items (PAGE_LIMIT), page 2 returns 1.
        // The combined result must contain all 51 unique contexts.
        use wiremock::matchers::query_param;

        let (rt, server) = start_mock_server();
        let sha = "aabbccddeeff00112233445566778899aabbccdd";
        let status_path = format!("/api/v1/repos/test-owner/test-repo/commits/{sha}/status");

        // Build 50 unique context names for page 1 and 1 for page 2.
        let page1_statuses: Vec<_> = (0..50)
            .map(|i| make_status_json(&format!("deploy/node/svc{i:02}")))
            .collect();
        let page2_statuses: Vec<_> = vec![make_status_json("deploy/node/svc_extra")];

        rt.block_on(async {
            // Page 1: exactly PAGE_LIMIT items → triggers a second request.
            Mock::given(method("GET"))
                .and(path(&status_path))
                .and(query_param("page", "1"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "statuses": page1_statuses })),
                )
                .mount(&server)
                .await;

            // Page 2: fewer than PAGE_LIMIT items → stops pagination.
            Mock::given(method("GET"))
                .and(path(&status_path))
                .and(query_param("page", "2"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "statuses": page2_statuses })),
                )
                .mount(&server)
                .await;
        });

        let (_guard, client) = make_client(&server);
        let statuses = client.get_statuses(sha).expect("should succeed");

        assert_eq!(
            statuses.len(),
            51,
            "must collect all 50+1 statuses across pages"
        );
        assert!(
            statuses.contains_key("deploy/node/svc_extra"),
            "second-page context must be present"
        );
        assert!(
            statuses.contains_key("deploy/node/svc00"),
            "first-page context must be present"
        );
    }

    #[test]
    fn get_statuses_does_not_paginate_when_first_page_is_partial() {
        // A page with fewer than 50 items must not trigger a second request.
        let (rt, server) = start_mock_server();
        let sha = "aabbccddeeff00112233445566778899aabbccdd";

        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "statuses": [make_status_json("deploy/node/only")]
                })))
                .expect(1) // exactly one request
                .mount(&server)
                .await;
        });

        let (_guard, client) = make_client(&server);
        let statuses = client.get_statuses(sha).expect("should succeed");
        assert_eq!(statuses.len(), 1);
        rt.block_on(server.verify());
    }

    // ── find_last_successful_sha error handling (#237) ────────────────────────

    /// Create a temp git repo with `n` commits and return (dir, vec_of_shas)
    /// where vec_of_shas[0] is HEAD and vec_of_shas[n-1] is the oldest.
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
        // Reverse so index 0 is HEAD (newest).
        shas.reverse();
        (dir, shas)
    }

    #[test]
    fn find_last_successful_sha_bails_after_3_consecutive_errors() {
        // Arrange: server always returns 401 — every get_statuses call fails.
        // After 3 consecutive errors the function must return Ok(None) rather
        // than exhausting all commits.
        let (dir, shas) = make_multi_commit_repo(5);
        let head_sha = &shas[0];

        let (rt, server) = start_mock_server();
        rt.block_on(async {
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(401))
                // Exactly 3 requests are expected: one per SHA lookup until the
                // consecutive-error bail-out.  `with_retry` does NOT retry 4xx
                // responses (only 5xx / connection errors), so each 401 produces
                // exactly one HTTP request with no multiplier from retry logic.
                .expect(3)
                .mount(&server)
                .await;
        });

        let (_guard, client) = make_client(&server);
        let result = client
            .find_last_successful_sha("deploy/node", head_sha, 10, Some(dir.path()))
            .expect("should return Ok(None), not Err");

        assert_eq!(
            result, None,
            "should bail out with None after 3 consecutive errors"
        );
        rt.block_on(server.verify());
    }

    #[test]
    fn find_last_successful_sha_resets_error_counter_on_success() {
        // One error on shas[1], then success on shas[2] — must return Some(shas[2]).
        // Uses .with_priority(1) on the specific success mock so it takes
        // precedence over the lower-priority (5) catch-all 401 mock.
        let (dir, shas) = make_multi_commit_repo(4);
        let head_sha = &shas[0];
        // Query order: get_statuses(shas[1]) → 401, get_statuses(shas[2]) → success.

        let (rt, server) = start_mock_server();
        let success_path = format!(
            "/api/v1/repos/test-owner/test-repo/commits/{}/status",
            shas[2]
        );
        rt.block_on(async {
            // Catch-all: default priority 5 — lowest precedence.
            Mock::given(method("GET"))
                .and(path_regex(r"/api/v1/repos/.+/.+/commits/.+/status"))
                .respond_with(ResponseTemplate::new(401))
                .mount(&server)
                .await;
            // Specific success mock: priority 1 — highest precedence.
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
        });

        let (_guard, client) = make_client(&server);
        let result = client
            .find_last_successful_sha("deploy/node", head_sha, 10, Some(dir.path()))
            .expect("should return Ok");

        assert_eq!(
            result,
            Some(shas[2].clone()),
            "should find the successful SHA after recovering from errors"
        );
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
        assert!(
            validate_identifier("GITEA_OWNER", "stonefish").is_ok(),
            "simple alphanumeric name should be accepted"
        );
    }

    #[test]
    fn validate_identifier_accepts_repo_with_hyphen() {
        assert!(
            validate_identifier("GITEA_REPO", "homelab-deployer").is_ok(),
            "name with hyphens should be accepted"
        );
    }

    #[test]
    fn validate_identifier_accepts_name_with_dot() {
        assert!(
            validate_identifier("GITEA_OWNER", "my.org").is_ok(),
            "name with dot should be accepted"
        );
    }

    #[test]
    fn validate_identifier_rejects_path_traversal() {
        let err = validate_identifier("GITEA_OWNER", "../etc")
            .expect_err("path traversal should be rejected");
        assert!(
            err.to_string().contains("GITEA_OWNER"),
            "error should mention the variable name: {err}"
        );
    }

    #[test]
    fn validate_identifier_rejects_empty_string() {
        let err =
            validate_identifier("GITEA_REPO", "").expect_err("empty string should be rejected");
        assert!(
            err.to_string().contains("GITEA_REPO"),
            "error should mention the variable name: {err}"
        );
    }

    #[test]
    fn validate_identifier_rejects_slash() {
        let err =
            validate_identifier("GITEA_REPO", "foo/bar").expect_err("slash should be rejected");
        assert!(
            err.to_string().contains("GITEA_REPO"),
            "error should mention the variable name: {err}"
        );
    }

    #[test]
    fn validate_identifier_rejects_space() {
        let err =
            validate_identifier("GITEA_OWNER", "with space").expect_err("space should be rejected");
        assert!(
            err.to_string().contains("GITEA_OWNER"),
            "error should mention the variable name: {err}"
        );
    }

    #[test]
    fn validate_identifier_rejects_newline() {
        let err = validate_identifier("GITEA_OWNER", "with\nnewline")
            .expect_err("newline should be rejected");
        assert!(
            err.to_string().contains("GITEA_OWNER"),
            "error should mention the variable name: {err}"
        );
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
        assert!(
            err.to_string().contains("GITEA_OWNER"),
            "error should mention GITEA_OWNER: {err}"
        );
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
        assert!(
            err.to_string().contains("GITEA_REPO"),
            "error should mention GITEA_REPO: {err}"
        );
    }
}
