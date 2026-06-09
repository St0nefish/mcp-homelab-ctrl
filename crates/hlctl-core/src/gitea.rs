//! Async Gitea REST client for homelab-ctl.
//!
//! Exposes [`GiteaOps`] as the public seam between callers and the network so
//! that tests can swap in [`MockGiteaClient`] without making real HTTP requests.

use std::sync::Mutex;

use regex::Regex;
use serde_json::Value;

use crate::error::{HlError, Result};

// ── Config ────────────────────────────────────────────────────────────────────

/// Configuration for a Gitea repository client.
#[derive(Clone)]
pub struct GiteaConfig {
    /// Base URL of the Gitea instance, e.g. `https://git.example.org`.
    pub base_url: String,
    /// Repository owner (username or organisation).
    pub owner: String,
    /// Repository name.
    pub repo: String,
    /// Gitea API token (`Authorization: token <token>`).
    pub token: String,
    /// The base branch used as the PR target (default: `"master"`).
    pub changelog_branch: String,
}

impl std::fmt::Debug for GiteaConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GiteaConfig")
            .field("base_url", &self.base_url)
            .field("owner", &self.owner)
            .field("repo", &self.repo)
            .field("token", &"***")
            .field("changelog_branch", &self.changelog_branch)
            .finish()
    }
}

// ── Value types ───────────────────────────────────────────────────────────────

/// A Gitea pull request, returned from [`GiteaOps::create_pr`].
#[derive(Debug, Clone)]
pub struct GiteaPr {
    pub number: u64,
    pub url: String,
}

// ── Trait ─────────────────────────────────────────────────────────────────────

/// Operations on a Gitea repository.  Implemented by both [`HttpGiteaClient`]
/// (real HTTP) and [`MockGiteaClient`] (in-process stub for tests).
#[async_trait::async_trait]
pub trait GiteaOps: Send + Sync {
    /// Return the repository's default branch name.
    async fn get_default_branch(&self) -> Result<String>;

    /// Open a pull request from `head` into `base` and return its number and URL.
    async fn create_pr(&self, head: &str, base: &str, title: &str, body: &str) -> Result<GiteaPr>;

    /// Merge pull request `index`.  When `merge_when_checks_succeed` is `true`
    /// Gitea queues the merge until CI passes.
    async fn merge_pr(&self, index: u64, merge_when_checks_succeed: bool) -> Result<()>;
}

// ── HttpGiteaClient ───────────────────────────────────────────────────────────

/// Production Gitea client backed by `reqwest::Client`.
pub struct HttpGiteaClient {
    config: GiteaConfig,
    client: reqwest::Client,
}

impl std::fmt::Debug for HttpGiteaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpGiteaClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Validate that `value` contains only `[A-Za-z0-9_.-]` characters.
///
/// This prevents path-traversal values such as `"../../etc"` from being
/// interpolated into URL paths.
fn validate_identifier(value: &str) -> bool {
    // A pre-compiled static would be ideal, but the set is small so a simple
    // byte scan is clear and avoids Lazy/OnceLock boilerplate.
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

impl HttpGiteaClient {
    /// Build a new client, validating `owner` and `repo` against
    /// `^[A-Za-z0-9_.-]+$` to prevent path traversal in URL assembly.
    pub fn new(config: GiteaConfig) -> Result<Self> {
        // Compile the pattern once inline — regex! macro is not available
        // without the `regex-macro` crate, so we use Regex::new and propagate
        // any (compile-time-constant) error as a programming bug via expect.
        let id_re = Regex::new(r"^[A-Za-z0-9_.\-]+$").expect("static regex is valid");

        if !id_re.is_match(&config.owner) || !validate_identifier(&config.owner) {
            return Err(HlError::Gitea("invalid owner/repo identifier".to_string()));
        }
        if !id_re.is_match(&config.repo) || !validate_identifier(&config.repo) {
            return Err(HlError::Gitea("invalid owner/repo identifier".to_string()));
        }

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_str(&format!("token {}", config.token))
                .map_err(|e| HlError::Gitea(format!("invalid token header value: {e}")))?,
        );
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("application/json"),
        );

        let client = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| HlError::Gitea(format!("failed to build HTTP client: {e}")))?;

        Ok(Self { config, client })
    }

    // ── URL builders (pure, unit-testable) ────────────────────────────────────

    /// Base path: `{base_url}/api/v1/repos/{owner}/{repo}`
    fn repo_base_url(&self) -> String {
        format!(
            "{}/api/v1/repos/{}/{}",
            self.config.base_url.trim_end_matches('/'),
            self.config.owner,
            self.config.repo,
        )
    }

    /// URL for the repo info endpoint (used by `get_default_branch`).
    fn repo_url(&self) -> String {
        self.repo_base_url()
    }

    /// URL for the pulls collection.
    fn pulls_url(&self) -> String {
        format!("{}/pulls", self.repo_base_url())
    }

    /// URL for a specific pull's merge endpoint.
    fn merge_url(&self, index: u64) -> String {
        format!("{}/pulls/{}/merge", self.repo_base_url(), index)
    }

    // ── Body builders (pure, unit-testable) ───────────────────────────────────

    fn create_pr_body(head: &str, base: &str, title: &str, body: &str) -> Value {
        serde_json::json!({
            "head":  head,
            "base":  base,
            "title": title,
            "body":  body,
        })
    }

    fn merge_body(merge_when_checks_succeed: bool) -> Value {
        serde_json::json!({
            "Do": "merge",
            "merge_when_checks_succeed": merge_when_checks_succeed,
        })
    }

    // ── Retry helper ─────────────────────────────────────────────────────────

    /// Execute `f`, retrying up to 3 total attempts on transport errors or
    /// HTTP 5xx responses.  4xx responses are returned immediately.
    ///
    /// Sleeps 1 s before attempt 2, 2 s before attempt 3.
    async fn send_with_retry<F, Fut>(&self, f: F) -> Result<reqwest::Response>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = std::result::Result<reqwest::Response, reqwest::Error>>,
    {
        const MAX_ATTEMPTS: u32 = 3;
        let mut last_err: Option<HlError> = None;

        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                let secs = u64::from(attempt); // 1 s, then 2 s
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            }

            match f().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        return Ok(resp);
                    }
                    // 4xx — don't retry, surface immediately.
                    if status.is_client_error() {
                        let body = resp.text().await.unwrap_or_default();
                        return Err(HlError::Gitea(format!("{status}: {body}")));
                    }
                    // 5xx — retryable.
                    let body = resp.text().await.unwrap_or_default();
                    last_err = Some(HlError::Gitea(format!("{status}: {body}")));
                }
                Err(e) => {
                    // Transport / timeout error — retryable.
                    last_err = Some(HlError::Gitea(format!("request failed: {e}")));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| HlError::Gitea("unknown error".to_string())))
    }
}

#[async_trait::async_trait]
impl GiteaOps for HttpGiteaClient {
    /// `GET /api/v1/repos/{owner}/{repo}` → `{ "default_branch": "..." }`
    async fn get_default_branch(&self) -> Result<String> {
        let url = self.repo_url();
        let resp = self
            .send_with_retry(|| self.client.get(&url).send())
            .await?;

        let data: Value = resp
            .json()
            .await
            .map_err(|e| HlError::Gitea(format!("failed to parse repo response: {e}")))?;

        data.get("default_branch")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| HlError::Gitea("missing `default_branch` in repo response".to_string()))
    }

    /// `POST /api/v1/repos/{owner}/{repo}/pulls`
    ///
    /// Body: `{ "head", "base", "title", "body" }`
    /// Returns: `{ "number": u64, "html_url": String }`
    async fn create_pr(&self, head: &str, base: &str, title: &str, body: &str) -> Result<GiteaPr> {
        let url = self.pulls_url();
        let payload = Self::create_pr_body(head, base, title, body);

        let resp = self
            .send_with_retry(|| self.client.post(&url).json(&payload).send())
            .await?;

        let data: Value = resp
            .json()
            .await
            .map_err(|e| HlError::Gitea(format!("failed to parse create_pr response: {e}")))?;

        let number = data
            .get("number")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| HlError::Gitea("missing `number` in pull response".to_string()))?;

        let url = data
            .get("html_url")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| HlError::Gitea("missing `html_url` in pull response".to_string()))?;

        Ok(GiteaPr { number, url })
    }

    /// `POST /api/v1/repos/{owner}/{repo}/pulls/{index}/merge`
    ///
    /// Body: `{ "Do": "merge", "merge_when_checks_succeed": <bool> }`
    /// Gitea returns 200 or 204 on success.
    async fn merge_pr(&self, index: u64, merge_when_checks_succeed: bool) -> Result<()> {
        let url = self.merge_url(index);
        let payload = Self::merge_body(merge_when_checks_succeed);

        self.send_with_retry(|| self.client.post(&url).json(&payload).send())
            .await?;

        Ok(())
    }
}

// ── MockGiteaClient ───────────────────────────────────────────────────────────

/// An in-process stub that implements [`GiteaOps`] for use in tests.
///
/// Records every call to a shared log and returns configurable canned values.
pub struct MockGiteaClient {
    calls: Mutex<Vec<String>>,
    default_branch: String,
    canned_pr: GiteaPr,
}

impl std::fmt::Debug for MockGiteaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockGiteaClient")
            .field("default_branch", &self.default_branch)
            .field("canned_pr", &self.canned_pr)
            .finish_non_exhaustive()
    }
}

impl Default for MockGiteaClient {
    fn default() -> Self {
        Self::new()
    }
}

impl MockGiteaClient {
    /// Create a mock with the default canned values:
    /// - `default_branch`: `"master"`
    /// - canned PR: `{ number: 1, url: "https://git.example.org/o/r/pulls/1" }`
    pub fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            default_branch: "master".to_string(),
            canned_pr: GiteaPr {
                number: 1,
                url: "https://git.example.org/o/r/pulls/1".to_string(),
            },
        }
    }

    /// Override the value returned by [`GiteaOps::get_default_branch`].
    pub fn with_default_branch(mut self, branch: impl Into<String>) -> Self {
        self.default_branch = branch.into();
        self
    }

    /// Override the [`GiteaPr`] returned by [`GiteaOps::create_pr`].
    pub fn with_canned_pr(mut self, pr: GiteaPr) -> Self {
        self.canned_pr = pr;
        self
    }

    /// Return a clone of all recorded call descriptions, in order.
    pub fn recorded_calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, entry: String) {
        self.calls.lock().unwrap().push(entry);
    }
}

#[async_trait::async_trait]
impl GiteaOps for MockGiteaClient {
    async fn get_default_branch(&self) -> Result<String> {
        self.record("get_default_branch".to_string());
        Ok(self.default_branch.clone())
    }

    async fn create_pr(&self, head: &str, base: &str, title: &str, body: &str) -> Result<GiteaPr> {
        self.record(format!(
            "create_pr head={head} base={base} title={title:?} body_len={}",
            body.len()
        ));
        Ok(GiteaPr {
            number: self.canned_pr.number,
            url: self.canned_pr.url.clone(),
        })
    }

    async fn merge_pr(&self, index: u64, merge_when_checks_succeed: bool) -> Result<()> {
        self.record(format!(
            "merge_pr index={index} merge_when_checks_succeed={merge_when_checks_succeed}"
        ));
        Ok(())
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── GiteaConfig Debug redaction ───────────────────────────────────────────

    #[test]
    fn gitea_config_debug_redacts_token() {
        let config = GiteaConfig {
            base_url: "https://git.example.org".to_string(),
            owner: "stonefish".to_string(),
            repo: "homelab-admin".to_string(),
            token: "supersecrettoken12345".to_string(),
            changelog_branch: "master".to_string(),
        };
        let debug_output = format!("{:?}", config);

        // Token value must NOT appear in debug output.
        assert!(
            !debug_output.contains("supersecrettoken12345"),
            "Debug output must not contain the raw token; got: {debug_output}"
        );

        // Redaction marker must be present.
        assert!(
            debug_output.contains("***"),
            "Debug output must contain redaction marker '***'; got: {debug_output}"
        );

        // Other fields must appear normally.
        assert!(
            debug_output.contains("https://git.example.org"),
            "Debug output must contain base_url; got: {debug_output}"
        );
        assert!(
            debug_output.contains("stonefish"),
            "Debug output must contain owner; got: {debug_output}"
        );
        assert!(
            debug_output.contains("homelab-admin"),
            "Debug output must contain repo; got: {debug_output}"
        );
        assert!(
            debug_output.contains("master"),
            "Debug output must contain changelog_branch; got: {debug_output}"
        );
    }

    // ── HttpGiteaClient::new validation ───────────────────────────────────────

    fn test_config(owner: &str, repo: &str) -> GiteaConfig {
        GiteaConfig {
            base_url: "https://git.example.org".to_string(),
            owner: owner.to_string(),
            repo: repo.to_string(),
            token: "test-token".to_string(),
            changelog_branch: "master".to_string(),
        }
    }

    #[test]
    fn new_accepts_valid_owner_and_repo() {
        let result = HttpGiteaClient::new(test_config("stonefish", "homelab-admin"));
        assert!(
            result.is_ok(),
            "valid owner/repo should be accepted: {result:?}"
        );
    }

    #[test]
    fn new_rejects_path_traversal_owner() {
        let result = HttpGiteaClient::new(test_config("../../etc", "homelab-admin"));
        assert!(result.is_err());
        match result.unwrap_err() {
            HlError::Gitea(msg) => assert!(
                msg.contains("invalid owner/repo identifier"),
                "unexpected message: {msg}"
            ),
            other => panic!("expected HlError::Gitea, got {other:?}"),
        }
    }

    #[test]
    fn new_rejects_slash_in_repo() {
        let result = HttpGiteaClient::new(test_config("stonefish", "a/b"));
        assert!(result.is_err());
        match result.unwrap_err() {
            HlError::Gitea(msg) => assert!(msg.contains("invalid owner/repo identifier")),
            other => panic!("expected HlError::Gitea, got {other:?}"),
        }
    }

    #[test]
    fn new_accepts_hyphenated_repo() {
        let result = HttpGiteaClient::new(test_config("stonefish", "homelab-admin"));
        assert!(result.is_ok());
    }

    #[test]
    fn new_accepts_dotted_owner() {
        let result = HttpGiteaClient::new(test_config("my.org", "repo"));
        assert!(result.is_ok());
    }

    // ── URL builders ──────────────────────────────────────────────────────────

    fn make_client() -> HttpGiteaClient {
        HttpGiteaClient::new(test_config("stonefish", "homelab-admin")).expect("valid config")
    }

    #[test]
    fn pulls_url_is_correct() {
        let client = make_client();
        assert_eq!(
            client.pulls_url(),
            "https://git.example.org/api/v1/repos/stonefish/homelab-admin/pulls"
        );
    }

    #[test]
    fn merge_url_is_correct() {
        let client = make_client();
        assert_eq!(
            client.merge_url(42),
            "https://git.example.org/api/v1/repos/stonefish/homelab-admin/pulls/42/merge"
        );
    }

    #[test]
    fn repo_url_is_correct() {
        let client = make_client();
        assert_eq!(
            client.repo_url(),
            "https://git.example.org/api/v1/repos/stonefish/homelab-admin"
        );
    }

    // ── Body builders ────────────────────────────────────────────────────────

    #[test]
    fn merge_body_true_contains_expected_fields() {
        let body = HttpGiteaClient::merge_body(true);
        assert_eq!(body["Do"], "merge");
        assert_eq!(body["merge_when_checks_succeed"], true);
    }

    #[test]
    fn merge_body_false_contains_expected_fields() {
        let body = HttpGiteaClient::merge_body(false);
        assert_eq!(body["Do"], "merge");
        assert_eq!(body["merge_when_checks_succeed"], false);
    }

    #[test]
    fn create_pr_body_contains_all_fields() {
        let body = HttpGiteaClient::create_pr_body("feature/x", "master", "My PR", "details");
        assert_eq!(body["head"], "feature/x");
        assert_eq!(body["base"], "master");
        assert_eq!(body["title"], "My PR");
        assert_eq!(body["body"], "details");
    }

    // ── MockGiteaClient ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn mock_get_default_branch_returns_master() {
        let mock = MockGiteaClient::new();
        let branch = mock.get_default_branch().await.expect("should succeed");
        assert_eq!(branch, "master");
    }

    #[tokio::test]
    async fn mock_get_default_branch_custom() {
        let mock = MockGiteaClient::new().with_default_branch("main");
        let branch = mock.get_default_branch().await.expect("should succeed");
        assert_eq!(branch, "main");
    }

    #[tokio::test]
    async fn mock_create_pr_returns_canned_pr() {
        let mock = MockGiteaClient::new();
        let pr = mock
            .create_pr("feature/x", "master", "My title", "body text")
            .await
            .expect("should succeed");
        assert_eq!(pr.number, 1);
        assert_eq!(pr.url, "https://git.example.org/o/r/pulls/1");
    }

    #[tokio::test]
    async fn mock_create_pr_custom_canned() {
        let custom_pr = GiteaPr {
            number: 99,
            url: "https://git.example.org/owner/repo/pulls/99".to_string(),
        };
        let mock = MockGiteaClient::new().with_canned_pr(custom_pr);
        let pr = mock
            .create_pr("feat", "master", "title", "body")
            .await
            .expect("should succeed");
        assert_eq!(pr.number, 99);
    }

    #[tokio::test]
    async fn mock_merge_pr_records_call() {
        let mock = MockGiteaClient::new();
        mock.merge_pr(7, true).await.expect("should succeed");
        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1);
        assert!(
            calls[0].contains("merge_pr"),
            "unexpected call: {}",
            calls[0]
        );
        assert!(calls[0].contains("index=7"));
        assert!(calls[0].contains("merge_when_checks_succeed=true"));
    }

    #[tokio::test]
    async fn mock_records_all_calls_in_order() {
        let mock = MockGiteaClient::new();

        // Drive via the trait to prove the seam works.
        let ops: &dyn GiteaOps = &mock;

        ops.get_default_branch().await.unwrap();
        ops.create_pr("head", "base", "title", "body")
            .await
            .unwrap();
        ops.merge_pr(1, false).await.unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 3);
        assert!(calls[0].starts_with("get_default_branch"));
        assert!(calls[1].starts_with("create_pr"));
        assert!(calls[2].starts_with("merge_pr"));
    }

    #[tokio::test]
    async fn mock_create_pr_records_head_base_title() {
        let mock = MockGiteaClient::new();
        mock.create_pr("my-branch", "master", "changelog: June 2026", "details")
            .await
            .unwrap();
        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].contains("head=my-branch"));
        assert!(calls[0].contains("base=master"));
        assert!(calls[0].contains("title=\"changelog: June 2026\""));
    }
}
