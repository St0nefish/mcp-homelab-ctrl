//! The infrastructure-issue tools: `homelab_infra_issue_file` and
//! `homelab_infra_issue_search` (and the CLI's `infra-issue-file` and
//! `infra-issue-search`), over a small Gitea REST API client.
//!
//! Issues live in one configured repository
//! ([`REPO_VAR`], e.g. `stonefish/homelab-admin`) on one configured Gitea
//! instance ([`URL_VAR`], authenticated by [`TOKEN_VAR`] or its `_FILE`
//! form). Without all three the tools are not listed to anyone (MCP) or
//! answer `infra_issues_unavailable` (CLI). [`InfraIssues::from_env`] reads
//! the configuration for both.
//!
//! Every caller value becomes a validated newtype at the handler boundary
//! ([`InfraIssues::check_file`], [`InfraIssues::search_issues`]): the title
//! and body are bounded, a `node` is looked up in the inventory
//! ([`resolve_node`]) and the inventory's own name is used, a `service` is a
//! bounded name, and a back-link names an issue or pull request in the
//! configured Gitea instance only, which is fetched to prove it exists before
//! it is written anywhere. The URL in the issue body is the one this module
//! builds, never the caller's string. Labels (`node:<n>`, `service:<s>`) are
//! matched exactly against the repository's labels and created when missing.
//!
//! Filing deduplicates first: an open issue whose normalized title equals the
//! requested one and which carries every requested label is returned as
//! `duplicate_of` instead of a new issue, unless the caller passes
//! `allow_duplicate`.
//!
//! This module decides nothing about who may call: the MCP server authorizes
//! before calling in, and the CLI runs as the operator. A failure keeps its
//! structure as an [`InfraError`] up to the edge ([`InfraError::envelope`]),
//! where a Gitea failure becomes the `gitea` error code with its `kind` and
//! HTTP `status`.

use std::fmt;
use std::time::Duration;

use reqwest::header::{HeaderValue, InvalidHeaderValue};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::HlError;
use crate::error::envelope;
use crate::inventory::Inventory;

/// The Gitea instance's base URL (`https://git.example.org`).
pub const URL_VAR: &str = "HOMELAB_MCP_GITEA_URL";
/// The Gitea API token (or `<VAR>_FILE`).
pub const TOKEN_VAR: &str = "HOMELAB_MCP_GITEA_TOKEN";
/// The repository infrastructure issues are filed in, `owner/name`.
pub const REPO_VAR: &str = "HOMELAB_MCP_INFRA_ISSUE_REPO";
/// Further repositories a back-link may name, besides [`REPO_VAR`]'s:
/// `owner/name` entries separated by commas or whitespace. Unset or blank:
/// none.
pub const BACKLINK_REPOS_VAR: &str = "HOMELAB_MCP_INFRA_ISSUE_BACKLINK_REPOS";

/// Longest issue title, in characters.
const MAX_TITLE_CHARS: usize = 200;
/// Longest issue body the caller may send, in bytes.
const MAX_BODY_BYTES: usize = 32 * 1024;
/// Longest search query, in characters.
const MAX_QUERY_CHARS: usize = 256;
/// Longest repository owner or name.
const MAX_REPO_PART: usize = 100;
/// Longest label name Gitea accepts.
const MAX_LABEL_CHARS: usize = 50;
/// Longest service name: `service:` plus this fits [`MAX_LABEL_CHARS`].
const MAX_SERVICE_CHARS: usize = MAX_LABEL_CHARS - "service:".len();
/// Search page size: default and upper bound.
pub const DEFAULT_SEARCH_LIMIT: u32 = 20;
pub const MAX_SEARCH_LIMIT: u32 = 50;
/// Open issues compared against a new one's title when deduplicating.
const DEDUPE_CANDIDATES: u32 = 50;
/// Label pages read before giving up (50 labels a page).
const MAX_LABEL_PAGES: u32 = 20;
const LABEL_PAGE: u32 = 50;
/// The colours of the labels this module creates.
const NODE_LABEL_COLOR: &str = "#c5def5";
const SERVICE_LABEL_COLOR: &str = "#bfdadc";
/// Longest Gitea error message kept from a response body.
const MAX_GITEA_MESSAGE: usize = 512;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Why a caller value (or a configured one) was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind} {value:?} is invalid: {why}")]
pub struct InvalidValue {
    pub kind: &'static str,
    pub value: String,
    pub why: &'static str,
}

fn invalid(kind: &'static str, value: &str, why: &'static str) -> InvalidValue {
    InvalidValue {
        kind,
        value: value.to_string(),
        why,
    }
}

/// One part of a repository slug: 1 to 100 of `[A-Za-z0-9_.-]`, not starting
/// with `.` or `-`.
fn repo_part(kind: &'static str, value: &str) -> Result<(), InvalidValue> {
    if value.is_empty() || value.len() > MAX_REPO_PART {
        return Err(invalid(kind, value, "must be 1 to 100 characters"));
    }
    if value.starts_with(['.', '-']) {
        return Err(invalid(kind, value, "must not start with '.' or '-'"));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(invalid(
            kind,
            value,
            "allowed characters are A-Z a-z 0-9 _ . -",
        ));
    }
    Ok(())
}

/// A Gitea repository, `owner/name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoSlug {
    owner: String,
    name: String,
}

impl RepoSlug {
    pub fn parse(value: &str) -> Result<Self, InvalidValue> {
        let Some((owner, name)) = value.split_once('/') else {
            return Err(invalid("repo", value, "expected owner/name"));
        };
        repo_part("repo owner", owner)?;
        repo_part("repo name", name)?;
        Ok(Self {
            owner: owner.to_string(),
            name: name.to_string(),
        })
    }

    /// The repository's API path, `/repos/<owner>/<name>`. Both parts are
    /// path-safe by construction.
    fn api(&self) -> String {
        format!("/repos/{}/{}", self.owner, self.name)
    }
}

impl fmt::Display for RepoSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

/// An issue title: 1 to 200 characters, no control character, no leading or
/// trailing whitespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueTitle(String);

impl IssueTitle {
    pub fn parse(value: &str) -> Result<Self, InvalidValue> {
        const KIND: &str = "title";
        if value.is_empty() || value.chars().count() > MAX_TITLE_CHARS {
            return Err(invalid(KIND, value, "must be 1 to 200 characters"));
        }
        if value.chars().any(char::is_control) {
            return Err(invalid(KIND, value, "contains a control character"));
        }
        if value.trim() != value {
            return Err(invalid(KIND, value, "has leading or trailing whitespace"));
        }
        Ok(Self(value.to_string()))
    }

    /// The title compared for deduplication: lowercase, whitespace runs
    /// collapsed to one space.
    fn normalized(&self) -> String {
        normalize_title(&self.0)
    }
}

fn normalize_title(title: &str) -> String {
    title
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// An issue body: 1 byte to 32 KiB of Markdown, no control character other
/// than newline, carriage return and tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueBody(String);

impl IssueBody {
    pub fn parse(value: &str) -> Result<Self, InvalidValue> {
        const KIND: &str = "body";
        if value.is_empty() || value.len() > MAX_BODY_BYTES {
            return Err(invalid(KIND, "<body>", "must be 1 byte to 32 KiB"));
        }
        if value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(invalid(
                KIND,
                "<body>",
                "contains a control character other than newline or tab",
            ));
        }
        Ok(Self(value.to_string()))
    }
}

/// A compose service name for a `service:` label: 1 to 42 of
/// `[A-Za-z0-9_.-]`, starting with a letter or digit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceName(String);

impl ServiceName {
    pub fn parse(value: &str) -> Result<Self, InvalidValue> {
        label_value("service", value, MAX_SERVICE_CHARS)?;
        Ok(Self(value.to_string()))
    }
}

/// The rules a value spliced into a label name follows.
fn label_value(kind: &'static str, value: &str, max: usize) -> Result<(), InvalidValue> {
    if value.is_empty() || value.len() > max {
        return Err(invalid(kind, value, "too long for a label, or empty"));
    }
    if !value.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return Err(invalid(kind, value, "must start with a letter or digit"));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(invalid(
            kind,
            value,
            "allowed characters are A-Z a-z 0-9 _ . -",
        ));
    }
    Ok(())
}

/// A search query: 1 to 256 characters, no control character. Gitea treats
/// it as keywords, never as a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery(String);

impl SearchQuery {
    pub fn parse(value: &str) -> Result<Self, InvalidValue> {
        const KIND: &str = "query";
        if value.trim().is_empty() || value.chars().count() > MAX_QUERY_CHARS {
            return Err(invalid(
                KIND,
                value,
                "must be 1 to 256 characters, not blank",
            ));
        }
        if value.chars().any(char::is_control) {
            return Err(invalid(KIND, value, "contains a control character"));
        }
        Ok(Self(value.to_string()))
    }
}

/// Whether a back-link names an issue or a pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BacklinkKind {
    Issue,
    Pull,
}

impl BacklinkKind {
    fn segment(self) -> &'static str {
        match self {
            BacklinkKind::Issue => "issues",
            BacklinkKind::Pull => "pulls",
        }
    }

    fn noun(self) -> &'static str {
        match self {
            BacklinkKind::Issue => "issue",
            BacklinkKind::Pull => "pull request",
        }
    }
}

/// A back-link resolved to a repository, kind and number in the configured
/// Gitea instance. Its URL is built from these, never taken from the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backlink {
    repo: RepoSlug,
    kind: BacklinkKind,
    number: u64,
}

/// Parse a decimal issue number: digits only, no leading zero, at least 1.
fn issue_number(value: &str) -> Result<u64, InvalidValue> {
    let ok = !value.is_empty()
        && value.len() <= 12
        && value.bytes().all(|b| b.is_ascii_digit())
        && !value.starts_with('0');
    if !ok {
        return Err(invalid(
            "backlink number",
            value,
            "expected a positive number",
        ));
    }
    value
        .parse()
        .map_err(|_| invalid("backlink number", value, "expected a positive number"))
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Why the infra-issue configuration was refused at startup.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{URL_VAR}={value:?} is not a usable base URL: {why}")]
    Url { value: String, why: String },
    #[error("{REPO_VAR}: {0}")]
    Repo(#[source] InvalidValue),
    #[error("{BACKLINK_REPOS_VAR}: {0}")]
    BacklinkRepos(#[source] InvalidValue),
    #[error("{TOKEN_VAR} is not a valid HTTP header value")]
    Token(#[source] InvalidHeaderValue),
    #[error("cannot build the Gitea HTTP client")]
    Client(#[source] reqwest::Error),
}

/// The outcome of reading the configuration.
pub enum Setup {
    Enabled(InfraIssues),
    /// The tools are off; `missing` names the unset variables (all three
    /// when nothing is configured).
    Disabled {
        missing: Vec<&'static str>,
    },
}

/// Why [`InfraIssues::from_env`] failed.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// [`TOKEN_VAR`] and `<TOKEN_VAR>_FILE` are both set, or the file is
    /// unreadable.
    #[error(transparent)]
    Token(#[from] oauth_resource_server::env::EnvError),
    /// A configured value is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

/// A parsed base URL: `http` or `https`, a host, no credentials, query or
/// fragment, rendered without a trailing `/`.
fn parse_base_url(value: &str) -> Result<String, ConfigError> {
    check_base_url(value).map_err(|why| ConfigError::Url {
        value: value.to_string(),
        why,
    })
}

/// The rules of [`parse_base_url`], shared with [`crate::loki`]: the URL
/// rendered without a trailing `/`, or why it is refused.
pub(crate) fn check_base_url(value: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(value).map_err(|e| e.to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("the scheme must be http or https".to_string());
    }
    if url.host_str().is_none() {
        return Err("no host".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("credentials belong in the token, not the URL".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("no query or fragment allowed".to_string());
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

impl InfraIssues {
    /// Read the configuration from the environment: [`URL_VAR`],
    /// [`REPO_VAR`], [`TOKEN_VAR`] (or `<TOKEN_VAR>_FILE`) and, when enabled,
    /// [`BACKLINK_REPOS_VAR`]. The rules of [`Self::from_parts`] and
    /// [`Self::with_backlink_repos`] apply.
    ///
    /// # Errors
    ///
    /// [`SetupError::Token`] for an unusable token source,
    /// [`SetupError::Config`] for a set but invalid value.
    pub fn from_env() -> Result<Setup, SetupError> {
        let var = |name: &str| std::env::var(name).ok();
        let token = oauth_resource_server::env::secret_from_env(TOKEN_VAR)?;
        match Self::from_parts(var(URL_VAR), var(REPO_VAR), token)? {
            Setup::Enabled(infra) => Ok(Setup::Enabled(
                infra.with_backlink_repos(var(BACKLINK_REPOS_VAR))?,
            )),
            disabled @ Setup::Disabled { .. } => Ok(disabled),
        }
    }

    /// Build from the three configured values. All three set: enabled; any
    /// unset or blank: disabled, naming what is missing. A value that is
    /// set but invalid is an error. `url` and `repo` are configured values,
    /// so surrounding whitespace is noise; `token` arrives trimmed from
    /// `secret_from_env`.
    pub fn from_parts(
        url: Option<String>,
        repo: Option<String>,
        token: Option<String>,
    ) -> Result<Setup, ConfigError> {
        let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let (url, repo, token) = (clean(url), clean(repo), clean(token));
        let mut missing = Vec::new();
        if url.is_none() {
            missing.push(URL_VAR);
        }
        if repo.is_none() {
            missing.push(REPO_VAR);
        }
        if token.is_none() {
            missing.push(TOKEN_VAR);
        }
        let (Some(url), Some(repo), Some(token)) = (url, repo, token) else {
            return Ok(Setup::Disabled { missing });
        };
        let base = parse_base_url(&url)?;
        let repo = RepoSlug::parse(&repo).map_err(ConfigError::Repo)?;
        let client = GiteaClient::new(&base, &token)?;
        Ok(Setup::Enabled(Self {
            client,
            base,
            repo,
            backlink_repos: Vec::new(),
        }))
    }

    /// Set the repositories besides the infra-issue repository a back-link
    /// may name, from [`BACKLINK_REPOS_VAR`]'s value: `owner/name` entries
    /// separated by commas or whitespace (a configured value, so the
    /// whitespace is a separator, never part of a name). Unset or blank:
    /// none. An entry that is not a repository slug is an error.
    pub fn with_backlink_repos(mut self, value: Option<String>) -> Result<Self, ConfigError> {
        self.backlink_repos = value
            .as_deref()
            .unwrap_or_default()
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(|s| RepoSlug::parse(s).map_err(ConfigError::BacklinkRepos))
            .collect::<Result<_, _>>()?;
        Ok(self)
    }

    /// The repository issues are filed in.
    pub fn repo(&self) -> &RepoSlug {
        &self.repo
    }

    /// The repositories a back-link may name: the infra-issue repository
    /// and those of [`BACKLINK_REPOS_VAR`].
    pub fn backlink_repos(&self) -> impl Iterator<Item = &RepoSlug> {
        std::iter::once(&self.repo).chain(&self.backlink_repos)
    }

    /// A back-link's repository must be one [`Self::backlink_repos`] names;
    /// any other is refused before anything is asked of the instance, with
    /// the same answer whichever it is and whether or not it exists.
    fn backlink_in_scope(&self, b: Backlink) -> Result<Backlink, InvalidValue> {
        if self.backlink_repos().any(|r| *r == b.repo) {
            Ok(b)
        } else {
            Err(invalid(
                "backlink repo",
                &b.repo.to_string(),
                "not a repository back-links may name (the infra-issue repository, or one \
                 listed in HOMELAB_MCP_INFRA_ISSUE_BACKLINK_REPOS)",
            ))
        }
    }

    /// The web URL of a back-link.
    fn backlink_url(&self, b: &Backlink) -> String {
        format!(
            "{}/{}/{}/{}/{}",
            self.base,
            b.repo.owner,
            b.repo.name,
            b.kind.segment(),
            b.number
        )
    }

    /// Resolve a caller's back-link to a repository, kind and number in this
    /// instance: either `url` alone, which must be exactly
    /// `<base>/<owner>/<repo>/(issues|pulls)/<n>`, or `kind` and `number`
    /// with an optional `repo` (default: the infra-issue repository).
    pub fn parse_backlink(&self, p: &BacklinkParams) -> Result<Backlink, InvalidValue> {
        let b = match (&p.url, p.kind, p.number) {
            (Some(url), None, None) if p.repo.is_none() => self.parse_backlink_url(url),
            (None, Some(kind), Some(number)) => {
                if number == 0 {
                    return Err(invalid(
                        "backlink number",
                        "0",
                        "expected a positive number",
                    ));
                }
                let repo = match &p.repo {
                    Some(r) => RepoSlug::parse(r)?,
                    None => self.repo.clone(),
                };
                Ok(Backlink { repo, kind, number })
            }
            _ => Err(invalid(
                "backlink",
                "",
                "give either url alone, or kind and number (and optionally repo)",
            )),
        };
        self.backlink_in_scope(b?)
    }

    fn parse_backlink_url(&self, url: &str) -> Result<Backlink, InvalidValue> {
        const KIND: &str = "backlink url";
        let Some(rest) = url
            .strip_prefix(self.base.as_str())
            .and_then(|r| r.strip_prefix('/'))
        else {
            return Err(invalid(
                KIND,
                url,
                "not a page of the configured Gitea instance",
            ));
        };
        let parts: Vec<&str> = rest.split('/').collect();
        let [owner, name, segment, number] = parts.as_slice() else {
            return Err(invalid(
                KIND,
                url,
                "expected <base>/<owner>/<repo>/issues/<n> or .../pulls/<n>",
            ));
        };
        let kind = match *segment {
            "issues" => BacklinkKind::Issue,
            "pulls" => BacklinkKind::Pull,
            _ => {
                return Err(invalid(
                    KIND,
                    url,
                    "expected <base>/<owner>/<repo>/issues/<n> or .../pulls/<n>",
                ));
            }
        };
        repo_part("repo owner", owner)?;
        repo_part("repo name", name)?;
        Ok(Backlink {
            repo: RepoSlug {
                owner: owner.to_string(),
                name: name.to_string(),
            },
            kind,
            number: issue_number(number)?,
        })
    }

    /// Fetch the back-link to prove it exists and is of its kind.
    async fn verify_backlink(&self, b: &Backlink) -> Result<(), FileError> {
        let path = format!("{}/issues/{}", b.repo.api(), b.number);
        let issue: ApiIssue = match self.client.get(&path, &[]).await {
            Ok(i) => i,
            Err(GiteaError::NotFound { .. }) => {
                return Err(FileError::Backlink(HlError::not_found(format!(
                    "backlink: {} {}#{} does not exist (or the token cannot read it)",
                    b.kind.noun(),
                    b.repo,
                    b.number
                ))));
            }
            Err(e) => return Err(e.into()),
        };
        let is_pull = issue.pull_request.as_ref().is_some_and(|v| !v.is_null());
        let actual = if is_pull {
            BacklinkKind::Pull
        } else {
            BacklinkKind::Issue
        };
        if actual != b.kind {
            return Err(FileError::Backlink(HlError::InvalidInput {
                message: format!(
                    "backlink: {}#{} is a {}, not a {}",
                    b.repo,
                    b.number,
                    actual.noun(),
                    b.kind.noun()
                ),
            }));
        }
        Ok(())
    }

    /// Every label of the repository.
    async fn labels(&self) -> Result<Vec<ApiLabel>, GiteaError> {
        let path = format!("{}/labels", self.repo.api());
        let mut all = Vec::new();
        for page in 1..=MAX_LABEL_PAGES {
            let batch: Vec<ApiLabel> = self
                .client
                .get(
                    &path,
                    &[
                        ("page", page.to_string()),
                        ("limit", LABEL_PAGE.to_string()),
                    ],
                )
                .await?;
            let done = batch.len() < LABEL_PAGE as usize;
            all.extend(batch);
            if done {
                break;
            }
        }
        Ok(all)
    }

    /// The ids of `wanted` (name, colour) labels, matched exactly against
    /// the repository's and created when missing; and the names created.
    async fn ensure_labels(
        &self,
        wanted: &[(String, &'static str)],
    ) -> Result<(Vec<i64>, Vec<String>), GiteaError> {
        if wanted.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut existing = self.labels().await?;
        let mut ids = Vec::new();
        let mut created = Vec::new();
        for (name, color) in wanted {
            if let Some(l) = existing.iter().find(|l| &l.name == name) {
                ids.push(l.id);
                continue;
            }
            let path = format!("{}/labels", self.repo.api());
            let made: Result<ApiLabel, GiteaError> = self
                .client
                .send(
                    Method::POST,
                    &path,
                    &[],
                    Some(&json!({
                        "name": name,
                        "color": color,
                        "description": "infrastructure issue label (hlctrl-mcp)",
                    })),
                )
                .await;
            match made {
                Ok(l) => {
                    ids.push(l.id);
                    created.push(l.name.clone());
                    existing.push(l);
                }
                // Created concurrently by someone else: read it back.
                Err(e @ GiteaError::Status { status, .. }) if status == 409 || status == 422 => {
                    existing = self.labels().await?;
                    match existing.iter().find(|l| &l.name == name) {
                        Some(l) => ids.push(l.id),
                        None => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok((ids, created))
    }

    /// Open issues of the repository matching `q` (keywords), newest first.
    async fn list_issues(
        &self,
        q: &str,
        state: StateFilter,
        limit: u32,
    ) -> Result<Vec<ApiIssue>, GiteaError> {
        let path = format!("{}/issues", self.repo.api());
        self.client
            .get(
                &path,
                &[
                    ("state", state.as_str().to_string()),
                    ("type", "issues".to_string()),
                    ("q", q.to_string()),
                    ("limit", limit.to_string()),
                    ("page", "1".to_string()),
                ],
            )
            .await
    }

    /// File an issue, deduplicating first unless `allow_duplicate`.
    pub async fn file(&self, issue: NewIssue) -> Result<FileOutcome, FileError> {
        let mut wanted: Vec<(String, &'static str)> = Vec::new();
        if let Some(node) = &issue.node {
            wanted.push((format!("node:{node}"), NODE_LABEL_COLOR));
        }
        if let Some(service) = &issue.service {
            wanted.push((format!("service:{}", service.0), SERVICE_LABEL_COLOR));
        }

        if !issue.allow_duplicate {
            let title = issue.title.normalized();
            let candidates = self
                .list_issues(&issue.title.0, StateFilter::Open, DEDUPE_CANDIDATES)
                .await?;
            let duplicate = candidates.into_iter().find(|c| {
                c.pull_request.as_ref().is_none_or(Value::is_null)
                    && normalize_title(&c.title) == title
                    && wanted
                        .iter()
                        .all(|(name, _)| c.labels.iter().any(|l| &l.name == name))
            });
            if let Some(d) = duplicate {
                return Ok(FileOutcome::Duplicate(d.summary()));
            }
        }

        if let Some(b) = &issue.backlink {
            self.verify_backlink(b).await?;
        }
        let (label_ids, labels_created) = self.ensure_labels(&wanted).await?;

        let mut body = issue.body.0.clone();
        body.push_str("\n\n---\n");
        body.push_str(&format!("Filed by `{}` via {}.", issue.filed_by, issue.via));
        if let Some(b) = &issue.backlink {
            body.push_str(&format!(
                "\nOriginating {}: {}",
                b.kind.noun(),
                self.backlink_url(b)
            ));
        }
        let path = format!("{}/issues", self.repo.api());
        let created: ApiIssue = self
            .client
            .send(
                Method::POST,
                &path,
                &[],
                Some(&json!({
                    "title": issue.title.0,
                    "body": body,
                    "labels": label_ids,
                })),
            )
            .await?;
        Ok(FileOutcome::Created {
            issue: created.summary(),
            labels_created,
        })
    }

    /// Search the repository's issues.
    pub async fn search(
        &self,
        query: &SearchQuery,
        state: StateFilter,
        limit: u32,
    ) -> Result<Vec<IssueSummary>, FileError> {
        Ok(self
            .list_issues(&query.0, state, limit)
            .await?
            .into_iter()
            .filter(|i| i.pull_request.as_ref().is_none_or(Value::is_null))
            .map(|i| i.summary())
            .collect())
    }
}

/// The infra-issue backend: the configured instance, its client and the
/// repository.
pub struct InfraIssues {
    client: GiteaClient,
    /// The instance's web base URL, without a trailing `/`.
    base: String,
    repo: RepoSlug,
    /// The repositories besides `repo` a back-link may name
    /// ([`BACKLINK_REPOS_VAR`]).
    backlink_repos: Vec<RepoSlug>,
}

/// A validated issue to file.
pub struct NewIssue {
    pub title: IssueTitle,
    pub body: IssueBody,
    /// The inventory's name of the node.
    pub node: Option<String>,
    pub service: Option<ServiceName>,
    pub backlink: Option<Backlink>,
    pub allow_duplicate: bool,
    /// The caller's audit name, recorded in the body.
    pub filed_by: String,
    /// The surface it was filed through (`hlctrl-mcp`, `hlctrl`), recorded
    /// in the body.
    pub via: &'static str,
}

/// What filing did.
pub enum FileOutcome {
    Created {
        issue: IssueSummary,
        labels_created: Vec<String>,
    },
    Duplicate(IssueSummary),
}

// ---------------------------------------------------------------------------
// Gitea client
// ---------------------------------------------------------------------------

/// A failed Gitea API request. `method` and `path` name the API request
/// (relative to `/api/v1`, never carrying the token).
#[derive(Debug, thiserror::Error)]
pub enum GiteaError {
    /// The request did not complete: connection, TLS or timeout.
    #[error("Gitea did not answer {method} {path}")]
    Unreachable {
        method: Method,
        path: String,
        #[source]
        source: reqwest::Error,
    },
    /// 401 or 403: the token is missing, wrong, or lacks the scope.
    #[error("Gitea refused the token ({status}) for {method} {path}")]
    Unauthorized {
        status: u16,
        method: Method,
        path: String,
    },
    /// 404: the repository, issue or label does not exist, or the token
    /// cannot see it.
    #[error("Gitea has no {path} (404 for {method})")]
    NotFound { method: Method, path: String },
    /// Any other non-success status, with Gitea's own `message`.
    #[error("Gitea answered {status} to {method} {path}: {message}")]
    Status {
        status: u16,
        method: Method,
        path: String,
        message: String,
    },
    /// A success whose body is not the expected JSON.
    #[error("Gitea's answer to {method} {path} did not parse")]
    Response {
        method: Method,
        path: String,
        #[source]
        source: reqwest::Error,
    },
}

impl GiteaError {
    /// The envelope's `kind`.
    fn kind(&self) -> &'static str {
        match self {
            GiteaError::Unreachable { .. } => "unreachable",
            GiteaError::Unauthorized { .. } => "unauthorized",
            GiteaError::NotFound { .. } => "not_found",
            GiteaError::Status { .. } => "status",
            GiteaError::Response { .. } => "response",
        }
    }

    fn status(&self) -> Option<u16> {
        match self {
            GiteaError::Unauthorized { status, .. } | GiteaError::Status { status, .. } => {
                Some(*status)
            }
            GiteaError::NotFound { .. } => Some(404),
            GiteaError::Unreachable { .. } | GiteaError::Response { .. } => None,
        }
    }
}

/// Why [`InfraIssues::file`] or [`InfraIssues::search`] failed: a Gitea
/// request, or a check of the back-link that Gitea answered (it does not
/// exist, or is of the other kind). Each keeps its own type up to the
/// envelope ([`InfraError::envelope`]).
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error(transparent)]
    Gitea(#[from] GiteaError),
    #[error(transparent)]
    Backlink(HlError),
}

/// A minimal Gitea API client: one base, one token, no redirects (the token
/// never follows one), bounded timeouts.
struct GiteaClient {
    http: reqwest::Client,
    /// `<base>/api/v1`.
    api: String,
    auth: HeaderValue,
}

impl GiteaClient {
    fn new(base: &str, token: &str) -> Result<Self, ConfigError> {
        let mut auth =
            HeaderValue::from_str(&format!("token {token}")).map_err(ConfigError::Token)?;
        auth.set_sensitive(true);
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(concat!("hlctrl-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(ConfigError::Client)?;
        Ok(Self {
            http,
            api: format!("{base}/api/v1"),
            auth,
        })
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T, GiteaError> {
        self.send(Method::GET, path, query, None).await
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<T, GiteaError> {
        let mut req = self
            .http
            .request(method.clone(), format!("{}{path}", self.api))
            .header(reqwest::header::AUTHORIZATION, self.auth.clone())
            .header(reqwest::header::ACCEPT, "application/json");
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(body) = body {
            req = req.json(body);
        }
        // The causes are kept without their URL: it names the configured
        // instance, which the envelope would otherwise hand to the caller.
        let resp = req.send().await.map_err(|source| GiteaError::Unreachable {
            method: method.clone(),
            path: path.to_string(),
            source: source.without_url(),
        })?;
        let status = resp.status();
        if status.is_success() {
            return resp.json().await.map_err(|source| GiteaError::Response {
                method,
                path: path.to_string(),
                source: source.without_url(),
            });
        }
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(GiteaError::Unauthorized {
                status: status.as_u16(),
                method,
                path: path.to_string(),
            }),
            StatusCode::NOT_FOUND => Err(GiteaError::NotFound {
                method,
                path: path.to_string(),
            }),
            _ => {
                let text = resp.text().await.unwrap_or_default();
                Err(GiteaError::Status {
                    status: status.as_u16(),
                    method,
                    path: path.to_string(),
                    message: gitea_message(&text),
                })
            }
        }
    }
}

/// Gitea's `message` from an error body (or the body itself), cut to
/// [`MAX_GITEA_MESSAGE`] characters.
fn gitea_message(body: &str) -> String {
    let msg = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| body.to_string());
    msg.chars().take(MAX_GITEA_MESSAGE).collect()
}

#[derive(Debug, Clone, Deserialize)]
struct ApiLabel {
    id: i64,
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ApiIssue {
    number: u64,
    title: String,
    html_url: String,
    state: String,
    #[serde(default)]
    labels: Vec<ApiLabel>,
    #[serde(default)]
    pull_request: Option<Value>,
}

impl ApiIssue {
    fn summary(self) -> IssueSummary {
        IssueSummary {
            number: self.number,
            title: self.title,
            url: self.html_url,
            state: self.state,
            labels: self.labels.into_iter().map(|l| l.name).collect(),
        }
    }
}

/// An issue as the tools return it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssueSummary {
    pub number: u64,
    pub title: String,
    pub url: String,
    pub state: String,
    pub labels: Vec<String>,
}

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

/// Which issues a search covers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StateFilter {
    #[default]
    Open,
    Closed,
    All,
}

impl StateFilter {
    fn as_str(self) -> &'static str {
        match self {
            StateFilter::Open => "open",
            StateFilter::Closed => "closed",
            StateFilter::All => "all",
        }
    }
}

/// A link to the pull request or issue an infrastructure issue came from,
/// in the configured Gitea instance: either `url` alone, or `kind` and
/// `number` (with `repo`, default the infra-issue repository).
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BacklinkParams {
    /// `<gitea base>/<owner>/<repo>/issues/<n>` or `.../pulls/<n>`, exactly;
    /// any other URL is refused.
    #[serde(default)]
    pub url: Option<String>,
    /// `issue` or `pull`.
    #[serde(default)]
    pub kind: Option<BacklinkKind>,
    /// `owner/name` (default: the infra-issue repository).
    #[serde(default)]
    pub repo: Option<String>,
    /// The issue or pull request number.
    #[serde(default)]
    pub number: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InfraIssueFileParams {
    /// Issue title, 1-200 characters, no control character, no leading or
    /// trailing whitespace.
    pub title: String,
    /// Issue body (Markdown), 1 byte to 32 KiB. A footer naming the caller
    /// and the back-link is appended.
    pub body: String,
    /// Inventory node the issue concerns (exact name); labels the issue
    /// `node:<node>`.
    #[serde(default)]
    pub node: Option<String>,
    /// Compose service the issue concerns, 1-42 of [A-Za-z0-9_.-]; labels
    /// the issue `service:<service>`.
    #[serde(default)]
    pub service: Option<String>,
    /// The pull request or issue this one came from (optional).
    #[serde(default)]
    pub backlink: Option<BacklinkParams>,
    /// File even when an open issue with the same title and labels exists
    /// (default false: that issue is returned as `duplicate_of` instead).
    #[serde(default)]
    pub allow_duplicate: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InfraIssueSearchParams {
    /// Keywords, 1-256 characters (Gitea's issue search).
    pub query: String,
    /// `open` (default), `closed` or `all`.
    #[serde(default)]
    pub state: StateFilter,
    /// Results, 1 to 50 (default 20).
    #[serde(default)]
    pub limit: Option<u32>,
}

// ---------------------------------------------------------------------------
// Errors and their envelopes
// ---------------------------------------------------------------------------

/// Why an infra-issue operation failed. Each keeps its own type up to the
/// edge, where [`Self::envelope`] makes it the JSON the MCP tools answer
/// with (and the CLI prints with `-o json`).
#[derive(Debug, thiserror::Error)]
pub enum InfraError {
    /// The tools are not configured ([`Self::envelope`]: the
    /// `infra_issues_unavailable` code).
    /// `missing` names the unset variables when the caller knows them
    /// ([`Setup::Disabled`]), and is empty when it does not.
    #[error("{}", unavailable_message(missing))]
    Unavailable { missing: Vec<&'static str> },
    /// A caller value was refused.
    #[error(transparent)]
    Invalid(#[from] InvalidValue),
    /// Any other refusal (an unknown node, a back-link that does not exist
    /// or is of the other kind, a limit out of range).
    #[error(transparent)]
    Hl(#[from] HlError),
    /// A Gitea request failed.
    #[error(transparent)]
    Gitea(#[from] GiteaError),
}

/// The text of [`InfraError::Unavailable`]: what to set, and which of it is
/// unset when that is known.
fn unavailable_message(missing: &[&'static str]) -> String {
    let mut m = format!(
        "infra issues are not configured: set {URL_VAR}, {REPO_VAR} and {TOKEN_VAR} \
         (or {TOKEN_VAR}_FILE)"
    );
    if !missing.is_empty() {
        m.push_str("; not set: ");
        m.push_str(&missing.join(", "));
    }
    m
}

impl From<FileError> for InfraError {
    fn from(e: FileError) -> Self {
        match e {
            FileError::Gitea(g) => InfraError::Gitea(g),
            FileError::Backlink(h) => InfraError::Hl(h),
        }
    }
}

impl InfraError {
    /// The error as JSON: `infra_issues_unavailable` for [`Self::Unavailable`];
    /// `invalid_input` for [`Self::Invalid`]; the [`HlError`]'s own envelope
    /// for [`Self::Hl`]; for [`Self::Gitea`] the code `gitea`, with the
    /// failure's `kind` (`unreachable`, `unauthorized`, `not_found`,
    /// `status`, `response`) and, when Gitea answered, its HTTP `status`.
    pub fn envelope(&self) -> Value {
        match self {
            InfraError::Unavailable { missing } => {
                let mut j = json!({
                    "error": "infra_issues_unavailable",
                    "message": self.to_string(),
                });
                if !missing.is_empty() {
                    j["missing"] = json!(missing);
                }
                j
            }
            InfraError::Invalid(e) => envelope(&HlError::InvalidInput {
                message: e.to_string(),
            }),
            InfraError::Hl(e) => envelope(e),
            InfraError::Gitea(e) => gitea_err_json(e),
        }
    }
}

/// The envelope of a failed Gitea request; the edge where a [`GiteaError`]
/// becomes text.
pub fn gitea_err_json(e: &GiteaError) -> Value {
    let mut body = json!({
        "error": "gitea",
        "kind": e.kind(),
        "message": chain(e),
    });
    if let Some(status) = e.status() {
        body["status"] = json!(status);
    }
    body
}

/// An error and its sources, `: `-joined.
fn chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(s) = cur {
        out.push_str(": ");
        out.push_str(&s.to_string());
        cur = s.source();
    }
    out
}

// ---------------------------------------------------------------------------
// The operations, as the MCP tools and the CLI commands run them
// ---------------------------------------------------------------------------

/// The inventory's name of the node an issue is labelled with.
///
/// # Errors
///
/// [`HlError::UnknownNode`] when `inv` has no node of exactly that name.
pub fn resolve_node(inv: &Inventory, node: &str) -> Result<String, HlError> {
    inv.all_nodes()
        .find(|(name, _)| *name == node)
        .map(|(name, _)| name.to_string())
        .ok_or_else(|| HlError::UnknownNode {
            node: node.to_string(),
        })
}

/// A filing whose values all validated, waiting for its node label to be
/// resolved against the inventory ([`Self::node`], [`resolve_node`]).
pub struct FileDraft {
    title: IssueTitle,
    body: IssueBody,
    node: Option<String>,
    service: Option<ServiceName>,
    backlink: Option<Backlink>,
    allow_duplicate: bool,
}

impl FileDraft {
    /// The node the caller named, which is only a lookup key: it has been
    /// checked as a label value, not yet found in the inventory.
    pub fn node(&self) -> Option<&str> {
        self.node.as_deref()
    }

    /// The issue to file, labelled with `node` (the inventory's own name,
    /// from [`resolve_node`]; `None` when the caller named none).
    pub fn into_issue(self, node: Option<String>, filed_by: String, via: &'static str) -> NewIssue {
        NewIssue {
            title: self.title,
            body: self.body,
            node,
            service: self.service,
            backlink: self.backlink,
            allow_duplicate: self.allow_duplicate,
            filed_by,
            via,
        }
    }
}

impl InfraIssues {
    /// Validate a filing request, in the order title, body, service,
    /// back-link, node label; nothing is sent anywhere.
    ///
    /// # Errors
    ///
    /// [`InfraError::Invalid`] for the first value refused.
    pub fn check_file(&self, p: &InfraIssueFileParams) -> Result<FileDraft, InfraError> {
        let title = IssueTitle::parse(&p.title)?;
        let body = IssueBody::parse(&p.body)?;
        let service = p.service.as_deref().map(ServiceName::parse).transpose()?;
        let backlink = p
            .backlink
            .as_ref()
            .map(|b| self.parse_backlink(b))
            .transpose()?;
        if let Some(node) = &p.node {
            label_value("node", node, MAX_LABEL_CHARS - "node:".len())?;
        }
        Ok(FileDraft {
            title,
            body,
            node: p.node.clone(),
            service,
            backlink,
            allow_duplicate: p.allow_duplicate,
        })
    }

    /// File `issue` and shape the answer: `{created: true, repo, issue,
    /// labels_created}`, or `{created: false, repo, duplicate_of}` when an
    /// open issue already matches.
    ///
    /// # Errors
    ///
    /// [`InfraError::Gitea`], or [`InfraError::Hl`] for a back-link that
    /// does not exist or is of the other kind.
    pub async fn file_issue(&self, issue: NewIssue) -> Result<Value, InfraError> {
        Ok(match self.file(issue).await? {
            FileOutcome::Created {
                issue,
                labels_created,
            } => json!({
                "created": true,
                "repo": self.repo().to_string(),
                "issue": issue,
                "labels_created": labels_created,
            }),
            FileOutcome::Duplicate(issue) => json!({
                "created": false,
                "repo": self.repo().to_string(),
                "duplicate_of": issue,
            }),
        })
    }

    /// Validate a search request, then search: `{repo, issues}`. `limit`
    /// defaults to [`DEFAULT_SEARCH_LIMIT`]; outside 1 to
    /// [`MAX_SEARCH_LIMIT`] it is refused, not clamped.
    ///
    /// # Errors
    ///
    /// [`InfraError::Invalid`] for the query, [`InfraError::Hl`]
    /// (`invalid_input`) for the limit, [`InfraError::Gitea`] for the
    /// request. The request is not sent when a value is refused.
    pub async fn search_issues(&self, p: &InfraIssueSearchParams) -> Result<Value, InfraError> {
        let query = SearchQuery::parse(&p.query)?;
        let limit = p.limit.unwrap_or(DEFAULT_SEARCH_LIMIT);
        if limit == 0 || limit > MAX_SEARCH_LIMIT {
            return Err(HlError::InvalidInput {
                message: format!("limit must be 1 to {MAX_SEARCH_LIMIT}, got {limit}"),
            }
            .into());
        }
        let issues = self.search(&query, p.state, limit).await?;
        Ok(json!({
            "repo": self.repo().to_string(),
            "issues": issues,
        }))
    }
}

// ---------------------------------------------------------------------------
// An in-process fake Gitea, for the tests of this module, the server and the CLI
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "test-support"))]
pub mod fake {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::{Value, json};

    pub const TOKEN: &str = "gitea-test-token";
    pub const REPO: &str = "infra/issues";

    #[derive(Debug, Clone)]
    pub struct FakeIssue {
        pub repo: String,
        pub number: u64,
        pub title: String,
        pub body: String,
        pub state: String,
        pub labels: Vec<i64>,
        pub pull: bool,
    }

    #[derive(Debug, Default)]
    pub struct FakeState {
        pub base: String,
        pub labels: Vec<(i64, String)>,
        pub issues: Vec<FakeIssue>,
        /// Every request, `METHOD path`.
        pub requests: Vec<String>,
    }

    impl FakeState {
        fn label_json(&self, id: i64) -> Value {
            let name = self
                .labels
                .iter()
                .find(|(i, _)| *i == id)
                .map(|(_, n)| n.clone())
                .unwrap_or_default();
            json!({"id": id, "name": name, "color": "c5def5"})
        }

        fn issue_json(&self, i: &FakeIssue) -> Value {
            let segment = if i.pull { "pulls" } else { "issues" };
            json!({
                "number": i.number,
                "title": i.title,
                "body": i.body,
                "state": i.state,
                "html_url": format!("{}/{}/{segment}/{}", self.base, i.repo, i.number),
                "labels": i.labels.iter().map(|id| self.label_json(*id)).collect::<Vec<_>>(),
                "pull_request": if i.pull { json!({"merged": false}) } else { Value::Null },
            })
        }

        /// Add an issue (or a pull request) to `repo` with label `names`
        /// (created as needed); returns its number.
        pub fn seed(&mut self, repo: &str, title: &str, labels: &[&str], pull: bool) -> u64 {
            let ids = labels.iter().map(|n| self.label_id(n)).collect();
            let number = self.issues.iter().filter(|i| i.repo == repo).count() as u64 + 1;
            self.issues.push(FakeIssue {
                repo: repo.to_string(),
                number,
                title: title.to_string(),
                body: String::new(),
                state: "open".to_string(),
                labels: ids,
                pull,
            });
            number
        }

        pub fn label_id(&mut self, name: &str) -> i64 {
            if let Some((id, _)) = self.labels.iter().find(|(_, n)| n == name) {
                return *id;
            }
            let id = self.labels.len() as i64 + 1;
            self.labels.push((id, name.to_string()));
            id
        }

        pub fn posts(&self) -> Vec<&str> {
            self.requests
                .iter()
                .filter(|r| r.starts_with("POST"))
                .map(String::as_str)
                .collect()
        }
    }

    type Shared = Arc<Mutex<FakeState>>;
    type Reply = (StatusCode, Json<Value>);

    fn authorized(headers: &HeaderMap) -> Result<(), Reply> {
        let ok = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == format!("token {TOKEN}"));
        if ok {
            Ok(())
        } else {
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"message": "token is required"})),
            ))
        }
    }

    fn log(state: &Shared, line: String) {
        state.lock().unwrap().requests.push(line);
    }

    async fn list_labels(
        State(state): State<Shared>,
        headers: HeaderMap,
        Path((owner, repo)): Path<(String, String)>,
        Query(q): Query<HashMap<String, String>>,
    ) -> Reply {
        log(&state, format!("GET /repos/{owner}/{repo}/labels"));
        if let Err(r) = authorized(&headers) {
            return r;
        }
        let s = state.lock().unwrap();
        let page: usize = q.get("page").and_then(|p| p.parse().ok()).unwrap_or(1);
        let limit: usize = q.get("limit").and_then(|p| p.parse().ok()).unwrap_or(50);
        let all: Vec<Value> = s.labels.iter().map(|(id, _)| s.label_json(*id)).collect();
        let page: Vec<Value> = all
            .into_iter()
            .skip((page - 1) * limit)
            .take(limit)
            .collect();
        (StatusCode::OK, Json(Value::Array(page)))
    }

    async fn create_label(
        State(state): State<Shared>,
        headers: HeaderMap,
        Path((owner, repo)): Path<(String, String)>,
        Json(body): Json<Value>,
    ) -> Reply {
        log(&state, format!("POST /repos/{owner}/{repo}/labels"));
        if let Err(r) = authorized(&headers) {
            return r;
        }
        let mut s = state.lock().unwrap();
        let name = body["name"].as_str().unwrap_or_default().to_string();
        if s.labels.iter().any(|(_, n)| *n == name) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"message": "label already exists"})),
            );
        }
        let id = s.label_id(&name);
        (StatusCode::CREATED, Json(s.label_json(id)))
    }

    async fn list_issues(
        State(state): State<Shared>,
        headers: HeaderMap,
        Path((owner, repo)): Path<(String, String)>,
        Query(q): Query<HashMap<String, String>>,
    ) -> Reply {
        log(&state, format!("GET /repos/{owner}/{repo}/issues"));
        if let Err(r) = authorized(&headers) {
            return r;
        }
        let s = state.lock().unwrap();
        let full = format!("{owner}/{repo}");
        let want_state = q.get("state").map(String::as_str).unwrap_or("open");
        let only_issues = q.get("type").map(String::as_str) == Some("issues");
        let words: Vec<String> = q
            .get("q")
            .map(|t| t.split_whitespace().map(str::to_lowercase).collect())
            .unwrap_or_default();
        let limit: usize = q.get("limit").and_then(|p| p.parse().ok()).unwrap_or(20);
        let found: Vec<Value> = s
            .issues
            .iter()
            .rev()
            .filter(|i| i.repo == full)
            .filter(|i| want_state == "all" || i.state == want_state)
            .filter(|i| !(only_issues && i.pull))
            .filter(|i| {
                let t = i.title.to_lowercase();
                words.iter().all(|w| t.contains(w.as_str()))
            })
            .take(limit)
            .map(|i| s.issue_json(i))
            .collect();
        (StatusCode::OK, Json(Value::Array(found)))
    }

    async fn create_issue(
        State(state): State<Shared>,
        headers: HeaderMap,
        Path((owner, repo)): Path<(String, String)>,
        Json(body): Json<Value>,
    ) -> Reply {
        log(&state, format!("POST /repos/{owner}/{repo}/issues"));
        if let Err(r) = authorized(&headers) {
            return r;
        }
        let mut s = state.lock().unwrap();
        let full = format!("{owner}/{repo}");
        let number = s.issues.iter().filter(|i| i.repo == full).count() as u64 + 1;
        let issue = FakeIssue {
            repo: full,
            number,
            title: body["title"].as_str().unwrap_or_default().to_string(),
            body: body["body"].as_str().unwrap_or_default().to_string(),
            state: "open".to_string(),
            labels: body["labels"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_i64).collect())
                .unwrap_or_default(),
            pull: false,
        };
        let out = s.issue_json(&issue);
        s.issues.push(issue);
        (StatusCode::CREATED, Json(out))
    }

    async fn get_issue(
        State(state): State<Shared>,
        headers: HeaderMap,
        Path((owner, repo, number)): Path<(String, String, u64)>,
    ) -> Reply {
        log(&state, format!("GET /repos/{owner}/{repo}/issues/{number}"));
        if let Err(r) = authorized(&headers) {
            return r;
        }
        let s = state.lock().unwrap();
        let full = format!("{owner}/{repo}");
        match s
            .issues
            .iter()
            .find(|i| i.repo == full && i.number == number)
        {
            Some(i) => (StatusCode::OK, Json(s.issue_json(i))),
            None => (
                StatusCode::NOT_FOUND,
                Json(json!({"message": "issue does not exist"})),
            ),
        }
    }

    /// A fake Gitea serving the API routes the client uses, until dropped.
    pub struct FakeGitea {
        pub base: String,
        pub state: Shared,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    impl FakeGitea {
        pub async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let base = format!("http://{}", listener.local_addr().expect("addr"));
            let state: Shared = Arc::new(Mutex::new(FakeState {
                base: base.clone(),
                ..FakeState::default()
            }));
            let app = Router::new()
                .route(
                    "/api/v1/repos/{owner}/{repo}/labels",
                    get(list_labels).post(create_label),
                )
                .route(
                    "/api/v1/repos/{owner}/{repo}/issues",
                    get(list_issues).post(create_issue),
                )
                .route(
                    "/api/v1/repos/{owner}/{repo}/issues/{number}",
                    get(get_issue),
                )
                .with_state(Arc::clone(&state));
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await
                    .ok();
            });
            Self {
                base,
                state,
                _shutdown: tx,
            }
        }

        /// The backend pointed at this fake, with `token`.
        pub fn infra_with_token(&self, token: &str) -> super::InfraIssues {
            match super::InfraIssues::from_parts(
                Some(self.base.clone()),
                Some(REPO.to_string()),
                Some(token.to_string()),
            )
            .expect("config")
            {
                super::Setup::Enabled(i) => i,
                super::Setup::Disabled { missing } => panic!("disabled: {missing:?}"),
            }
        }

        pub fn infra(&self) -> super::InfraIssues {
            self.infra_with_token(TOKEN)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{FakeGitea, REPO};
    use super::*;

    fn new_issue(title: &str) -> NewIssue {
        NewIssue {
            title: IssueTitle::parse(title).unwrap(),
            body: IssueBody::parse("Disk is filling up.").unwrap(),
            node: None,
            service: None,
            backlink: None,
            allow_duplicate: false,
            filed_by: "static-token".into(),
            via: "hlctrl-mcp",
        }
    }

    fn created(o: FileOutcome) -> (IssueSummary, Vec<String>) {
        match o {
            FileOutcome::Created {
                issue,
                labels_created,
            } => (issue, labels_created),
            FileOutcome::Duplicate(d) => panic!("unexpected duplicate {d:?}"),
        }
    }

    fn enabled(url: &str) -> InfraIssues {
        match InfraIssues::from_parts(Some(url.into()), Some(REPO.into()), Some("t".into())) {
            Ok(Setup::Enabled(i)) => i,
            _ => panic!("expected enabled for {url}"),
        }
    }

    #[test]
    fn values_are_validated() {
        assert!(RepoSlug::parse("stonefish/homelab-admin").is_ok());
        for bad in [
            "noslash", "a/b/c", "/b", "a/", ".a/b", "a/-b", "a b/c", "a/b?x",
        ] {
            assert!(RepoSlug::parse(bad).is_err(), "{bad}");
        }
        assert!(IssueTitle::parse("Disk full on charlie").is_ok());
        for bad in ["", " lead", "trail ", "a\nb", &"x".repeat(201)] {
            assert!(IssueTitle::parse(bad).is_err(), "{bad:?}");
        }
        assert!(IssueBody::parse("line\n\tline\r\n").is_ok());
        assert!(IssueBody::parse("").is_err());
        assert!(IssueBody::parse("bell\u{7}").is_err());
        assert!(IssueBody::parse(&"x".repeat(MAX_BODY_BYTES + 1)).is_err());
        assert!(ServiceName::parse("jellyfin").is_ok());
        for bad in ["", "-x", "a b", "a*", "a/b", "a,b", &"s".repeat(43)] {
            assert!(ServiceName::parse(bad).is_err(), "{bad:?}");
        }
        assert!(SearchQuery::parse("disk full").is_ok());
        assert!(SearchQuery::parse("  ").is_err());
        assert!(SearchQuery::parse("a\u{0}").is_err());
        assert_eq!(
            normalize_title("  Disk   FULL on\tcharlie "),
            "disk full on charlie"
        );
    }

    #[test]
    fn configuration_is_all_or_nothing_and_validated() {
        let s = |v: &str| Some(v.to_string());
        match InfraIssues::from_parts(None, None, None).unwrap() {
            Setup::Disabled { missing } => assert_eq!(missing.len(), 3),
            Setup::Enabled(_) => panic!("enabled with nothing set"),
        }
        match InfraIssues::from_parts(s("https://git.example.org"), s(REPO), s("  ")).unwrap() {
            Setup::Disabled { missing } => assert_eq!(missing, [TOKEN_VAR]),
            Setup::Enabled(_) => panic!("enabled without a token"),
        }
        for bad in [
            "ftp://git.example.org",
            "https://user:pw@git.example.org",
            "https://git.example.org/?x=1",
            "not a url",
        ] {
            assert!(
                matches!(
                    InfraIssues::from_parts(s(bad), s(REPO), s("t")),
                    Err(ConfigError::Url { .. })
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            InfraIssues::from_parts(s("https://git.example.org"), s("nope"), s("t")),
            Err(ConfigError::Repo(_))
        ));
        assert_eq!(
            enabled("https://git.example.org/").base,
            "https://git.example.org"
        );
    }

    #[test]
    fn backlinks_resolve_only_within_the_instance() {
        let i = enabled("https://git.example.org")
            .with_backlink_repos(Some("stonefish/homelab-ctrl, stonefish/other\n".into()))
            .unwrap();
        let url = |u: &str| BacklinkParams {
            url: Some(u.into()),
            kind: None,
            repo: None,
            number: None,
        };
        let b = i
            .parse_backlink(&url(
                "https://git.example.org/stonefish/homelab-ctrl/pulls/42",
            ))
            .unwrap();
        assert_eq!(b.kind, BacklinkKind::Pull);
        assert_eq!(b.number, 42);
        assert_eq!(
            i.backlink_url(&b),
            "https://git.example.org/stonefish/homelab-ctrl/pulls/42"
        );
        for bad in [
            "https://evil.example.org/stonefish/homelab-ctrl/pulls/42",
            "https://git.example.org.evil/stonefish/homelab-ctrl/pulls/42",
            "https://git.example.org/stonefish/homelab-ctrl/pulls/42?x",
            "https://git.example.org/stonefish/homelab-ctrl/pulls/42/files",
            "https://git.example.org/stonefish/homelab-ctrl/commits/42",
            "https://git.example.org/stonefish/homelab-ctrl/issues/042",
            "https://git.example.org/stonefish/homelab-ctrl/issues/0",
            "https://git.example.org/stonefish/../issues/1",
            "https://git.example.org//homelab-ctrl/issues/1",
        ] {
            assert!(i.parse_backlink(&url(bad)).is_err(), "{bad}");
        }
        let by_number = || BacklinkParams {
            url: None,
            kind: Some(BacklinkKind::Issue),
            repo: None,
            number: Some(7),
        };
        let b = i.parse_backlink(&by_number()).unwrap();
        assert_eq!(b.repo.to_string(), REPO);
        // Both forms at once, or half of one, is refused.
        let mixed = BacklinkParams {
            url: Some("https://git.example.org/a/b/issues/1".into()),
            ..by_number()
        };
        assert!(i.parse_backlink(&mixed).is_err());
        let half = BacklinkParams {
            kind: None,
            ..by_number()
        };
        assert!(i.parse_backlink(&half).is_err());
    }

    /// A back-link names the infra-issue repository or one configured in
    /// `HOMELAB_MCP_INFRA_ISSUE_BACKLINK_REPOS`; any other repository is
    /// refused while parsing, before anything is asked of the instance, with
    /// one answer whatever the repository.
    #[test]
    fn backlinks_name_only_configured_repositories() {
        let none = enabled("https://git.example.org");
        let some = enabled("https://git.example.org")
            .with_backlink_repos(Some("stonefish/homelab-ctrl".into()))
            .unwrap();
        let by_repo = |repo: &str| BacklinkParams {
            url: None,
            kind: Some(BacklinkKind::Pull),
            repo: Some(repo.into()),
            number: Some(1),
        };
        let by_url = |repo: &str| BacklinkParams {
            url: Some(format!("https://git.example.org/{repo}/pulls/1")),
            kind: None,
            repo: None,
            number: None,
        };
        // The infra-issue repository itself is always allowed.
        assert!(none.parse_backlink(&by_repo(REPO)).is_ok());
        assert!(none.parse_backlink(&by_url(REPO)).is_ok());
        // A configured one only where configured.
        for p in [
            by_repo("stonefish/homelab-ctrl"),
            by_url("stonefish/homelab-ctrl"),
        ] {
            assert!(some.parse_backlink(&p).is_ok());
            let e = none.parse_backlink(&p).unwrap_err();
            assert_eq!(e.kind, "backlink repo");
        }
        // Any other: the same refusal, whether or not it exists.
        let why = |p: BacklinkParams| some.parse_backlink(&p).unwrap_err().why;
        assert_eq!(
            why(by_repo("stonefish/secret")),
            why(by_repo("nobody/nothing"))
        );
        assert_eq!(
            why(by_url("stonefish/secret")),
            why(by_repo("stonefish/secret"))
        );
        // An entry that is not a repository is a configuration error.
        assert!(matches!(
            enabled("https://git.example.org").with_backlink_repos(Some("a/b, nope".into())),
            Err(ConfigError::BacklinkRepos(_))
        ));
        assert_eq!(
            enabled("https://git.example.org")
                .with_backlink_repos(Some(" ".into()))
                .unwrap()
                .backlink_repos()
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn filing_creates_missing_labels_and_reuses_existing_ones() {
        let g = FakeGitea::start().await;
        g.state.lock().unwrap().label_id("node:charlie");
        let infra = g.infra();
        let mut issue = new_issue("Disk full");
        issue.node = Some("charlie".into());
        issue.service = Some(ServiceName::parse("jellyfin").unwrap());
        let (summary, created_labels) = created(infra.file(issue).await.expect("file"));
        assert_eq!(summary.number, 1);
        assert_eq!(summary.state, "open");
        assert_eq!(summary.labels, ["node:charlie", "service:jellyfin"]);
        assert_eq!(summary.url, format!("{}/{REPO}/issues/1", g.base));
        assert_eq!(created_labels, ["service:jellyfin"]);
        let s = g.state.lock().unwrap();
        assert_eq!(s.labels.len(), 2);
        assert_eq!(
            s.posts(),
            [
                "POST /repos/infra/issues/labels",
                "POST /repos/infra/issues/issues"
            ]
        );
        assert!(s.issues[0].body.contains("Filed by `static-token`"));
    }

    #[tokio::test]
    async fn a_matching_open_issue_is_returned_as_a_duplicate() {
        let g = FakeGitea::start().await;
        g.state
            .lock()
            .unwrap()
            .seed(REPO, "Disk   FULL", &["node:charlie"], false);
        let infra = g.infra();

        let mut issue = new_issue("disk full");
        issue.node = Some("charlie".into());
        match infra.file(issue).await.expect("file") {
            FileOutcome::Duplicate(d) => {
                assert_eq!(d.number, 1);
                assert_eq!(d.labels, ["node:charlie"]);
            }
            FileOutcome::Created { issue, .. } => panic!("created {issue:?}"),
        }
        assert!(g.state.lock().unwrap().posts().is_empty());

        // Other labels: not a duplicate.
        let mut issue = new_issue("disk full");
        issue.node = Some("alpha".into());
        let (summary, _) = created(infra.file(issue).await.expect("file"));
        assert_eq!(summary.number, 2);

        // allow_duplicate files anyway.
        let mut issue = new_issue("disk full");
        issue.node = Some("charlie".into());
        issue.allow_duplicate = true;
        let (summary, created_labels) = created(infra.file(issue).await.expect("file"));
        assert_eq!(summary.number, 3);
        assert!(created_labels.is_empty());
    }

    #[tokio::test]
    async fn a_backlink_must_exist_and_be_of_its_kind() {
        let g = FakeGitea::start().await;
        let pr = g
            .state
            .lock()
            .unwrap()
            .seed("stonefish/homelab-ctrl", "fix", &[], true);
        let infra = g
            .infra()
            .with_backlink_repos(Some("stonefish/homelab-ctrl".into()))
            .unwrap();
        let link = |kind, number| {
            infra
                .parse_backlink(&BacklinkParams {
                    url: None,
                    kind: Some(kind),
                    repo: Some("stonefish/homelab-ctrl".into()),
                    number: Some(number),
                })
                .unwrap()
        };

        let mut issue = new_issue("follow-up");
        issue.backlink = Some(link(BacklinkKind::Pull, pr));
        let (summary, _) = created(infra.file(issue).await.expect("file"));
        assert_eq!(summary.title, "follow-up");
        {
            let s = g.state.lock().unwrap();
            let body = &s.issues.last().unwrap().body;
            assert!(
                body.contains(&format!(
                    "Originating pull request: {}/stonefish/homelab-ctrl/pulls/{pr}",
                    g.base
                )),
                "{body}"
            );
        }

        let mut issue = new_issue("follow-up 2");
        issue.backlink = Some(link(BacklinkKind::Issue, pr));
        match infra.file(issue).await {
            Err(FileError::Backlink(HlError::InvalidInput { message })) => {
                assert!(message.contains("is a pull request"), "{message}")
            }
            Err(other) => panic!("expected a kind mismatch, got {other:?}"),
            Ok(_) => panic!("expected a kind mismatch, got a filing"),
        }

        let mut issue = new_issue("follow-up 3");
        issue.backlink = Some(link(BacklinkKind::Pull, 99));
        let e = infra.file(issue).await.err().expect("missing backlink");
        assert_eq!(InfraError::from(e).envelope()["error"], "not_found");
        // Only the first filing created an issue.
        let issues = g
            .state
            .lock()
            .unwrap()
            .posts()
            .iter()
            .filter(|p| p.ends_with("/issues"))
            .count();
        assert_eq!(issues, 1);
    }

    #[tokio::test]
    async fn search_filters_by_state_and_excludes_pull_requests() {
        let g = FakeGitea::start().await;
        {
            let mut s = g.state.lock().unwrap();
            s.seed(REPO, "Disk full on charlie", &["node:charlie"], false);
            s.seed(REPO, "Disk full on alpha", &[], false);
            s.seed(REPO, "Disk full PR", &[], true);
            s.issues[1].state = "closed".into();
        }
        let infra = g.infra();
        let q = SearchQuery::parse("disk full").unwrap();
        let open = infra.search(&q, StateFilter::Open, 20).await.unwrap();
        assert_eq!(
            open.iter().map(|i| i.number).collect::<Vec<_>>(),
            [1],
            "{open:?}"
        );
        assert_eq!(open[0].labels, ["node:charlie"]);
        let all = infra.search(&q, StateFilter::All, 20).await.unwrap();
        assert_eq!(all.len(), 2);
        let closed = infra.search(&q, StateFilter::Closed, 20).await.unwrap();
        assert_eq!(closed[0].state, "closed");
        let limited = infra.search(&q, StateFilter::All, 1).await.unwrap();
        assert_eq!(limited.len(), 1);
    }

    #[tokio::test]
    async fn a_rejected_token_is_a_typed_unauthorized_error() {
        let g = FakeGitea::start().await;
        let infra = g.infra_with_token("wrong");
        let q = SearchQuery::parse("disk").unwrap();
        let e = match infra.search(&q, StateFilter::Open, 5).await.unwrap_err() {
            FileError::Gitea(g) => g,
            other => panic!("{other:?}"),
        };
        assert!(
            matches!(&e, GiteaError::Unauthorized { status: 401, method, path }
                if *method == Method::GET && path == "/repos/infra/issues/issues"),
            "{e:?}"
        );
        let body = gitea_err_json(&e);
        assert_eq!(body["error"], "gitea");
        assert_eq!(body["kind"], "unauthorized");
        assert_eq!(body["status"], 401);
        assert!(!body.to_string().contains("wrong"), "{body}");

        let e = infra.file(new_issue("x")).await.err().expect("refused");
        assert!(matches!(
            e,
            FileError::Gitea(GiteaError::Unauthorized { .. })
        ));
    }

    #[tokio::test]
    async fn an_unreachable_instance_keeps_its_cause() {
        // A port nothing listens on.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let infra = enabled(&base);
        let q = SearchQuery::parse("disk").unwrap();
        let e = match infra.search(&q, StateFilter::Open, 5).await.unwrap_err() {
            FileError::Gitea(g) => g,
            other => panic!("{other:?}"),
        };
        assert!(matches!(e, GiteaError::Unreachable { .. }), "{e:?}");
        assert!(std::error::Error::source(&e).is_some());
        assert_eq!(gitea_err_json(&e)["kind"], "unreachable");
    }

    fn file_params(title: &str) -> InfraIssueFileParams {
        InfraIssueFileParams {
            title: title.into(),
            body: "body".into(),
            node: None,
            service: None,
            backlink: None,
            allow_duplicate: false,
        }
    }

    #[test]
    fn nodes_resolve_to_the_inventorys_own_name() {
        let inv = Inventory::from_str(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    enabled: true\n",
        )
        .unwrap();
        assert_eq!(resolve_node(&inv, "charlie").unwrap(), "charlie");
        for bad in ["Charlie", "charlie ", "at*", ""] {
            assert!(
                matches!(resolve_node(&inv, bad), Err(HlError::UnknownNode { .. })),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_filing_is_validated_in_order_before_anything_is_sent() {
        let infra = enabled("https://git.example.org");
        let mut p = file_params("ok");
        p.node = Some("charlie".into());
        let draft = infra.check_file(&p).unwrap();
        assert_eq!(draft.node(), Some("charlie"));
        let issue = draft.into_issue(Some("charlie".into()), "cli:x".into(), "hlctrl");
        assert_eq!((issue.filed_by.as_str(), issue.via), ("cli:x", "hlctrl"));

        let kind = |p: InfraIssueFileParams| match infra.check_file(&p) {
            Err(InfraError::Invalid(e)) => e.kind,
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("accepted"),
        };
        // The first refused value is the one reported.
        let mut p = file_params(" bad");
        p.body = String::new();
        assert_eq!(kind(p), "title");
        let mut p = file_params("ok");
        p.body = String::new();
        p.service = Some("a b".into());
        assert_eq!(kind(p), "body");
        let mut p = file_params("ok");
        p.service = Some("a b".into());
        assert_eq!(kind(p), "service");
        let mut p = file_params("ok");
        p.node = Some("a b".into());
        assert_eq!(kind(p), "node");
    }

    #[tokio::test]
    async fn search_refuses_a_limit_out_of_range_without_a_request() {
        let g = FakeGitea::start().await;
        let infra = g.infra();
        let search = |limit| InfraIssueSearchParams {
            query: "disk".into(),
            state: StateFilter::Open,
            limit,
        };
        for limit in [0, MAX_SEARCH_LIMIT + 1] {
            let e = infra.search_issues(&search(Some(limit))).await.unwrap_err();
            let j = e.envelope();
            assert_eq!(j["error"], "invalid_input", "{j}");
            assert_eq!(
                j["message"],
                format!("limit must be 1 to {MAX_SEARCH_LIMIT}, got {limit}")
            );
        }
        assert!(g.state.lock().unwrap().requests.is_empty());
        // The default and the bounds are accepted.
        for limit in [None, Some(1), Some(MAX_SEARCH_LIMIT)] {
            let out = infra.search_issues(&search(limit)).await.unwrap();
            assert_eq!(out["repo"], REPO);
            assert!(out["issues"].is_array());
        }
    }

    #[test]
    fn errors_become_the_tools_envelopes_at_the_edge() {
        let j = InfraError::Unavailable { missing: vec![] }.envelope();
        assert_eq!(j["error"], "infra_issues_unavailable");
        assert!(j.get("missing").is_none(), "{j}");
        let m = j["message"].as_str().unwrap();
        for var in [URL_VAR, REPO_VAR, TOKEN_VAR] {
            assert!(m.contains(var), "{m}");
        }
        let j = InfraError::Unavailable {
            missing: vec![URL_VAR, TOKEN_VAR],
        }
        .envelope();
        assert_eq!(j["missing"], json!([URL_VAR, TOKEN_VAR]));
        assert!(
            j["message"]
                .as_str()
                .unwrap()
                .ends_with(&format!("not set: {URL_VAR}, {TOKEN_VAR}")),
            "{j}"
        );
        let invalid = InfraError::Invalid(invalid("title", "x", "why"));
        assert_eq!(invalid.envelope()["error"], "invalid_input");
        let missing = InfraError::from(FileError::Backlink(HlError::not_found("gone")));
        assert_eq!(missing.envelope()["error"], "not_found");
    }
}
