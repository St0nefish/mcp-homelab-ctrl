//! Semantic search over the changelog, through a private mcp-md-wiki instance
//! that indexes the state repository (`homelab_changelog_search`, `hlctrl
//! changelog search`).
//!
//! The wiki holds the changelog's Markdown as chunks. This module asks it one
//! stateless JSON-RPC `tools/call` (`search`, chunk granularity, restricted to
//! `changes/`), then resolves every returned file against the entries the
//! local clone holds ([`crate::changelog::changelog_list`]): the date,
//! summary, nodes and tags of a hit are the local entry's, the `snippet` and
//! `score` the wiki's. A hit the clone has no entry for (the wiki is ahead of
//! or behind the clone, or the file is not a changelog entry) is dropped.
//!
//! # Configuration
//!
//! [`URL_VAR`] and [`TOKEN_VAR`] (or `<TOKEN_VAR>_FILE`) in the environment,
//! all or nothing: with either unset the wiki is off ([`Setup::Disabled`],
//! naming what is missing) and the callers answer from the keyword fallback
//! ([`DegradedReason::NotConfigured`]). A value that is set but invalid is an
//! error, never a silent default.
//!
//! # Values are validated before any request
//!
//! A [`ChangelogSearchFilter`] is built by [`ChangelogSearchFilter::new`]: the
//! query is 1 to [`MAX_QUERY_CHARS`] characters, `limit` is
//! `1..=`[`MAX_LIMIT`] (default [`DEFAULT_LIMIT`]), `node` and `tag` are
//! non-blank, hold no wildcard (`*`, `?`, `[`) and no control character, and
//! `since` is a real `YYYY-MM-DD` date. A bad value is refused as
//! [`HlError::InvalidInput`]; nothing is stripped or replaced.
//!
//! `node`, `tag` and `since` are sent to the wiki as filters (`nodes` and
//! `tags` `any_of`, `date` `gte`); the wiki answers them only for fields its
//! schema declares `indexed`, and refuses the query as `bad_query` otherwise.
//!
//! `since` is sent as the date string itself, `{"date": {"gte": "YYYY-MM-DD"}}`,
//! so the wiki must accept a date string as a range bound on the indexed
//! `date` field (mcp-md-wiki 0.3.0 or newer gives it a datetime index). A wiki
//! that takes only numeric bounds answers a `since`
//! search `bad_query`, which stays an error: there is no keyword fallback for
//! it.
//!
//! # Errors
//!
//! A failure keeps its structure as [`HlError::Wiki`] (`kind`, HTTP `status`,
//! the wiki's message cut to 512 bytes, the cause as `source`); a connection
//! failure or timeout is [`HlError::Unreachable`] naming [`UNREACHABLE_NODE`].
//! Neither ever carries the wiki's URL or the token.
//!
//! A response body larger than [`MAX_RESPONSE_BYTES`] is refused as
//! `bad_response`, never parsed in part. The body may be plain JSON or one
//! server-sent `data:` event holding the JSON-RPC message.
//!
//! # The keyword fallback
//!
//! The wiki embeds every query, so it cannot answer while the embedding
//! service is down. A search the wiki fails with
//! [`WikiKind::EmbeddingUnavailable`] (its JSON-RPC internal error "Failed to
//! generate query embedding"), [`WikiKind::Server`] or
//! [`HlError::Unreachable`] is answered by [`keyword_search`] instead: a
//! term match over the controller's own clone of `changes/`, which needs no
//! wiki, with the same `node`, `tag` and `since` filters. The result is marked
//! [`Degraded`] and its hits carry no `score`. [`degrade_reason`] is the one
//! place that decides which failures degrade; a refused query, a wrong token,
//! a missing wiki, a rate limit or an unreadable answer stay errors.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use reqwest::header::{HeaderValue, InvalidHeaderValue};
use serde_json::{Value, json};

use crate::config::Config;
use crate::error::{HlError, Result, WikiKind, error_chain};
use crate::types::{
    ChangelogEntrySummary, ChangelogSearchHit, ChangelogSearchResult, Degraded, DegradedReason,
};

use super::{ChangelogFilter, changelog_list};

/// The wiki's base URL (`https://wiki.example.org`).
pub const URL_VAR: &str = "HOMELAB_MCP_WIKI_URL";
/// The wiki's bearer token (or `<VAR>_FILE`).
pub const TOKEN_VAR: &str = "HOMELAB_MCP_WIKI_TOKEN";
/// The `node` an [`HlError::Unreachable`] for the wiki names.
pub const UNREACHABLE_NODE: &str = "wiki";
/// The MCP endpoint, relative to the base URL.
pub const MCP_PATH: &str = "/mcp";
/// The wiki path every changelog entry lives under.
pub const PATH_PREFIX: &str = "changes/";

/// Longest query, in characters.
pub const MAX_QUERY_CHARS: usize = 4096;
/// Longest `node` or `tag` filter value, in characters.
pub const MAX_FILTER_CHARS: usize = 256;
/// Results returned when the caller names no limit.
pub const DEFAULT_LIMIT: usize = 10;
/// Most results a caller may ask for.
pub const MAX_LIMIT: usize = 50;
/// Chunks fetched per hit wanted: several chunks of one entry collapse into
/// one hit, so the wiki is asked for more than `limit`.
const OVERFETCH: usize = 3;
/// The wiki's own cap on `limit`.
const MAX_WIKI_LIMIT: usize = 100;
/// Longest snippet returned, in characters.
pub const MAX_SNIPPET_CHARS: usize = 800;
/// Largest response body read from the wiki, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Longest wiki message kept from an error body, in bytes.
const MAX_WIKI_MESSAGE: usize = 512;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn invalid(message: impl Into<String>) -> HlError {
    HlError::InvalidInput {
        message: message.into(),
    }
}

// ---------------------------------------------------------------------------
// The caller's values
// ---------------------------------------------------------------------------

/// A validated search: built only by [`Self::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogSearchFilter {
    query: String,
    node: Option<String>,
    tag: Option<String>,
    since: Option<String>,
    limit: usize,
}

impl ChangelogSearchFilter {
    /// Validate the caller's values. `limit` defaults to [`DEFAULT_LIMIT`].
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] naming the first value refused: a blank or
    /// over-long query, a limit outside `1..=`[`MAX_LIMIT`], a blank,
    /// over-long, wildcard or control-character `node` or `tag`, or a `since`
    /// that is not a real `YYYY-MM-DD` date.
    pub fn new(
        query: String,
        node: Option<String>,
        tag: Option<String>,
        since: Option<String>,
        limit: Option<usize>,
    ) -> Result<Self> {
        if query.trim().is_empty() {
            return Err(invalid("query must not be blank"));
        }
        if query.chars().count() > MAX_QUERY_CHARS {
            return Err(invalid(format!(
                "query is longer than {MAX_QUERY_CHARS} characters"
            )));
        }
        let limit = limit.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(invalid(format!("limit must be 1 to {MAX_LIMIT}")));
        }
        if let Some(n) = &node {
            check_filter_value("node", n)?;
        }
        if let Some(t) = &tag {
            check_filter_value("tag", t)?;
        }
        if let Some(s) = &since {
            check_date("since", s)?;
        }
        Ok(Self {
            query,
            node,
            tag,
            since,
            limit,
        })
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn node(&self) -> Option<&str> {
        self.node.as_deref()
    }

    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    pub fn since(&self) -> Option<&str> {
        self.since.as_deref()
    }

    pub fn limit(&self) -> usize {
        self.limit
    }
}

/// A `node` or `tag` filter value: matched exactly by the wiki, so a wildcard
/// is refused rather than expanded.
fn check_filter_value(kind: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(invalid(format!("{kind} must not be blank")));
    }
    // Sent verbatim and matched exactly: surrounding whitespace would match
    // nothing and read as "no hits".
    if value != value.trim() {
        return Err(invalid(format!(
            "{kind} has leading or trailing whitespace"
        )));
    }
    if value.chars().count() > MAX_FILTER_CHARS {
        return Err(invalid(format!(
            "{kind} is longer than {MAX_FILTER_CHARS} characters"
        )));
    }
    if value.contains(['*', '?', '[']) {
        return Err(invalid(format!(
            "{kind}: wildcards are not accepted; name one value"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid(format!("{kind} contains a control character")));
    }
    Ok(())
}

/// `value` must be a real calendar date written `YYYY-MM-DD`.
fn check_date(kind: &str, value: &str) -> Result<()> {
    let b = value.as_bytes();
    let shaped = b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        });
    if !shaped || jiff::civil::Date::strptime("%Y-%m-%d", value).is_err() {
        return Err(invalid(format!("{kind} must be a date written YYYY-MM-DD")));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Why a wiki setting was refused. No variant carries the URL's text (it
/// could hold credentials) or the token.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{URL_VAR} is not a usable base URL: {why}")]
    Url { why: String },
    #[error("{TOKEN_VAR} must not be blank")]
    EmptyToken,
    #[error("{TOKEN_VAR} is not a valid HTTP header value")]
    Token(#[source] InvalidHeaderValue),
    #[error("cannot build the wiki HTTP client")]
    Client(#[source] reqwest::Error),
}

/// Why [`WikiSearch::from_env`] failed.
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

/// The outcome of reading the configuration.
pub enum Setup {
    Enabled(WikiSearch),
    /// The search is off; `missing` names the unset variables (both when
    /// nothing is configured).
    Disabled {
        missing: Vec<&'static str>,
    },
}

/// A wiki client: one base URL, one bearer token, no redirects (the token
/// never follows one), bounded timeouts and body size.
pub struct WikiSearch {
    http: reqwest::Client,
    /// `<base>/mcp`.
    endpoint: String,
    /// `Bearer <token>`, marked sensitive.
    auth: HeaderValue,
    /// The largest body read ([`MAX_RESPONSE_BYTES`]).
    max_response_bytes: usize,
}

impl fmt::Debug for WikiSearch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WikiSearch")
            .field("auth", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn build_http(timeout: Duration) -> std::result::Result<reqwest::Client, ConfigError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(CONNECT_TIMEOUT.min(timeout))
        .user_agent(concat!("hlctrl/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(ConfigError::Client)
}

impl WikiSearch {
    /// A client for `base_url` (`http` or `https`, a host, no credentials,
    /// query or fragment; a trailing `/` is dropped) with `token`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for a URL or token refused, naming the rule and never
    /// the value.
    pub fn new(base_url: &str, token: String) -> std::result::Result<Self, ConfigError> {
        // Configured values: surrounding whitespace is noise.
        let base = crate::infra_issue::check_base_url(base_url.trim())
            .map_err(|why| ConfigError::Url { why })?;
        let token = token.trim();
        if token.is_empty() {
            return Err(ConfigError::EmptyToken);
        }
        let mut auth =
            HeaderValue::from_str(&format!("Bearer {token}")).map_err(ConfigError::Token)?;
        auth.set_sensitive(true);
        Ok(Self {
            http: build_http(REQUEST_TIMEOUT)?,
            endpoint: format!("{base}{MCP_PATH}"),
            auth,
            max_response_bytes: MAX_RESPONSE_BYTES,
        })
    }

    /// Read the configuration from the environment: [`URL_VAR`] and
    /// [`TOKEN_VAR`] (or `<TOKEN_VAR>_FILE`). Both set: enabled; either unset
    /// or blank: disabled, naming what is missing.
    ///
    /// # Errors
    ///
    /// [`SetupError::Token`] for an unusable token source,
    /// [`SetupError::Config`] for a set but invalid value.
    pub fn from_env() -> std::result::Result<Setup, SetupError> {
        Self::from_lookup(
            |v| std::env::var(v).ok(),
            oauth_resource_server::env::read_secret_file,
        )
    }

    /// [`Self::from_env`] with the variable lookup and the file reader
    /// injected.
    ///
    /// # Errors
    ///
    /// As [`Self::from_env`].
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        read_file: impl Fn(&str) -> std::io::Result<String>,
    ) -> std::result::Result<Setup, SetupError> {
        let token = oauth_resource_server::env::secret_from_lookup(TOKEN_VAR, &lookup, read_file)?;
        Ok(Self::from_parts(lookup(URL_VAR), token)?)
    }

    /// Build from the two configured values. Both set: enabled; either unset
    /// or blank: disabled, naming what is missing. A value that is set but
    /// invalid is an error.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for a set but invalid value.
    pub fn from_parts(
        url: Option<String>,
        token: Option<String>,
    ) -> std::result::Result<Setup, ConfigError> {
        let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let (url, token) = (clean(url), clean(token));
        let mut missing = Vec::new();
        if url.is_none() {
            missing.push(URL_VAR);
        }
        if token.is_none() {
            missing.push(TOKEN_VAR);
        }
        let (Some(url), Some(token)) = (url, token) else {
            return Ok(Setup::Disabled { missing });
        };
        Ok(Setup::Enabled(Self::new(&url, token)?))
    }

    /// This client with a smaller body cap, for the tests of an oversize
    /// answer.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// This client with another request timeout, for the tests of a wiki
    /// that does not answer.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Client`] when the HTTP client cannot be built.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_timeout(mut self, timeout: Duration) -> std::result::Result<Self, ConfigError> {
        self.http = build_http(timeout)?;
        Ok(self)
    }

    /// Search the changelog: the wiki's chunk hits, resolved against the
    /// entries of the local clone under `cfg`. See the module docs.
    ///
    /// # Errors
    ///
    /// [`HlError::Unreachable`] when the wiki was not reached or did not
    /// answer in time; [`HlError::Wiki`] for a failure status, a refused
    /// query or an unexpected body; an I/O error reading the local entries.
    pub async fn search(
        &self,
        cfg: &Config,
        filter: &ChangelogSearchFilter,
    ) -> Result<ChangelogSearchResult> {
        // Every entry, not a page of them: a wiki hit may be any of them.
        let local = changelog_list(cfg, &ChangelogFilter::default())?;
        match self.search_with_entries(filter, &local.entries).await {
            Err(e) => match degrade_reason(&e) {
                Some(reason) => {
                    tracing::warn!(error = %e, "changelog search: wiki failed, answering from the keyword fallback");
                    keyword_search(cfg, filter, reason)
                }
                None => Err(e),
            },
            ok => ok,
        }
    }

    /// [`Self::search`] against `entries`, the local changelog entries as
    /// [`changelog_list`](super::changelog_list) returns them (`file` is
    /// `changes/<name>`).
    ///
    /// # Errors
    ///
    /// As [`Self::search`], except for the local read.
    pub async fn search_with_entries(
        &self,
        filter: &ChangelogSearchFilter,
        entries: &[ChangelogEntrySummary],
    ) -> Result<ChangelogSearchResult> {
        let rows = self.fetch(filter).await?;
        Ok(resolve(rows, entries, filter.limit))
    }

    /// The files under `path_prefix` that best match `query`, best score
    /// first, one hit per file (its best chunk), from at most `chunks` of the
    /// wiki's chunk rows (capped at the wiki's limit of 100): the ranking
    /// alone, for a caller that resolves each path against records of its
    /// own (`homelab_proposal_search` over `proposals/`). `query` is sent as
    /// the wiki's query text; the caller passes words, never syntax. The
    /// changelog search does not go through this.
    ///
    /// # Errors
    ///
    /// As [`Self::search_with_entries`].
    pub async fn search_paths(
        &self,
        path_prefix: &str,
        query: &str,
        chunks: usize,
    ) -> Result<Vec<PathHit>> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {
                "query": query,
                "granularity": "chunk",
                "path_prefix": path_prefix,
                "limit": chunks.clamp(1, MAX_WIKI_LIMIT),
            }},
        });
        let rows = self.fetch_body(&body).await?;
        let mut hits: Vec<PathHit> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        for row in rows {
            match index.get(&row.file_path) {
                Some(&i) => {
                    if row.score > hits[i].score {
                        hits[i].score = row.score;
                    }
                }
                None => {
                    index.insert(row.file_path.clone(), hits.len());
                    hits.push(PathHit {
                        path: row.file_path,
                        score: row.score,
                    });
                }
            }
        }
        // Stable: equal scores keep the wiki's order.
        hits.sort_by(|a, b| b.score.total_cmp(&a.score));
        Ok(hits)
    }

    /// One `tools/call` to the wiki: its chunk rows, in its order.
    async fn fetch(&self, filter: &ChangelogSearchFilter) -> Result<Vec<Row>> {
        self.fetch_body(&request_body(filter)).await
    }

    /// One `tools/call` of `request` to the wiki: its chunk rows, in its order.
    async fn fetch_body(&self, request: &Value) -> Result<Vec<Row>> {
        let body = serde_json::to_vec(request).map_err(|e| {
            wiki_error(
                WikiKind::BadResponse,
                None,
                "cannot encode the search request",
                Some(Box::new(e)),
            )
        })?;
        let resp = self
            .http
            .post(&self.endpoint)
            .header(reqwest::header::AUTHORIZATION, self.auth.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .body(body)
            .send()
            .await
            .map_err(transport_error)?;
        let status = resp.status();
        let max = self.max_response_bytes;
        let declared_over = resp
            .content_length()
            .is_some_and(|n| usize::try_from(n).map_or(true, |n| n > max));
        let (bytes, complete) = if status.is_success() && declared_over {
            (Vec::new(), false)
        } else {
            read_bounded(resp, max).await?
        };
        if !status.is_success() {
            // An error body is only cut into a message: its head is enough.
            let text = String::from_utf8_lossy(&bytes);
            return Err(wiki_error(
                WikiKind::of_status(status.as_u16()),
                Some(status.as_u16()),
                wiki_message(&text),
                None,
            ));
        }
        if !complete {
            return Err(wiki_error(
                WikiKind::BadResponse,
                None,
                format!("the wiki's answer is larger than {max} bytes; lower the limit"),
                None,
            ));
        }
        parse_response(&bytes)
    }
}

/// The JSON-RPC request of `filter`: a stateless `tools/call` of the wiki's
/// `search` tool, chunk granularity, restricted to the changelog's path.
fn request_body(filter: &ChangelogSearchFilter) -> Value {
    let mut args = json!({
        "query": filter.query,
        "granularity": "chunk",
        "path_prefix": PATH_PREFIX,
        "limit": filter.limit.saturating_mul(OVERFETCH).min(MAX_WIKI_LIMIT),
    });
    let mut filters = serde_json::Map::new();
    if let Some(n) = &filter.node {
        filters.insert("nodes".into(), json!({"any_of": [n]}));
    }
    if let Some(t) = &filter.tag {
        filters.insert("tags".into(), json!({"any_of": [t]}));
    }
    if let Some(s) = &filter.since {
        filters.insert("date".into(), json!({"gte": s}));
    }
    if !filters.is_empty() {
        args["filters"] = Value::Object(filters);
    }
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "search", "arguments": args},
    })
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

fn wiki_error(
    kind: WikiKind,
    status: Option<u16>,
    message: impl Into<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
) -> HlError {
    HlError::Wiki {
        kind,
        status,
        message: cut(message.into()),
        source,
    }
}

fn bad_response(message: impl Into<String>) -> HlError {
    wiki_error(WikiKind::BadResponse, None, message, None)
}

/// `s` cut to at most [`MAX_WIKI_MESSAGE`] bytes, on a character boundary.
fn cut(mut s: String) -> String {
    if s.len() > MAX_WIKI_MESSAGE {
        let mut end = MAX_WIKI_MESSAGE;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// The wiki's text from an error body: a JSON-RPC `error.message`, a JSON
/// `error` or `message` string, else the body itself.
fn wiki_message(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.pointer("/error/message")
                .and_then(Value::as_str)
                .or_else(|| v.get("error").and_then(Value::as_str))
                .or_else(|| v.get("message").and_then(Value::as_str))
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.to_string())
}

/// A request that did not complete. Connection failures and timeouts are
/// [`HlError::Unreachable`]; anything else is a `bad_response`. The URL is
/// removed from the cause before it is kept.
fn transport_error(e: reqwest::Error) -> HlError {
    let e = e.without_url();
    if e.is_connect() || e.is_timeout() {
        HlError::unreachable(
            UNREACHABLE_NODE,
            format!("the wiki did not answer: {}", error_chain(&e)),
        )
    } else {
        wiki_error(
            WikiKind::BadResponse,
            None,
            "the request to the wiki failed",
            Some(Box::new(e)),
        )
    }
}

/// At most `max` bytes of `resp`'s body, and whether that is the whole body.
async fn read_bounded(mut resp: reqwest::Response, max: usize) -> Result<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(transport_error)? {
        if body.len() + chunk.len() > max {
            let room = max - body.len();
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, false));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, true))
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

/// One file of [`WikiSearch::search_paths`]: its wiki path, as the wiki
/// wrote it, and its best chunk's score.
#[derive(Debug, Clone, PartialEq)]
pub struct PathHit {
    pub path: String,
    pub score: f64,
}

/// One chunk row of the wiki's answer.
#[derive(Debug, Clone, PartialEq)]
struct Row {
    file_path: String,
    score: f64,
    text: String,
}

/// The JSON-RPC message in `body`: the body itself, or the server-sent event
/// whose `data:` is the response (it carries `result` or `error`); a
/// notification sent ahead of it is skipped. With no such event, the first
/// event that is a JSON object.
fn rpc_message(body: &[u8]) -> Result<Value> {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return Ok(v);
    }
    let text = String::from_utf8_lossy(body);
    let events: Vec<Value> = text
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str::<Value>(d.strip_prefix(' ').unwrap_or(d)).ok())
        .filter(Value::is_object)
        .collect();
    let is_response = |v: &Value| v.get("result").is_some() || v.get("error").is_some();
    let pick = events.iter().position(is_response).unwrap_or(0);
    events
        .into_iter()
        .nth(pick)
        .ok_or_else(|| bad_response("the wiki's answer is not a JSON-RPC message"))
}

/// A success body: the rows of the `search` result, in the wiki's order.
fn parse_response(body: &[u8]) -> Result<Vec<Row>> {
    let msg = rpc_message(body)?;
    if let Some(err) = msg.get("error") {
        let code = err.get("code").and_then(Value::as_i64);
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("the wiki answered a JSON-RPC error");
        // -32602 is "invalid params": the wiki refused the query (an
        // unindexed filter field is the usual cause).
        let kind = if code == Some(-32602) {
            WikiKind::BadQuery
        } else if code == Some(-32603) && message.contains("query embedding") {
            // The wiki's own text for a query it could not embed ("Failed to
            // generate query embedding"): the embedding service is down.
            WikiKind::EmbeddingUnavailable
        } else {
            WikiKind::Server
        };
        return Err(wiki_error(kind, None, message, None));
    }
    let result = msg
        .get("result")
        .filter(|r| r.is_object())
        .ok_or_else(|| bad_response("the wiki's answer has no result"))?;
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        let text = result
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("the wiki refused the search");
        return Err(wiki_error(WikiKind::BadQuery, None, text, None));
    }
    let payload = match result.get("structuredContent").filter(|v| v.is_object()) {
        Some(p) => p.clone(),
        None => {
            let text = result
                .pointer("/content/0/text")
                .and_then(Value::as_str)
                .ok_or_else(|| bad_response("the wiki's result holds no search results"))?;
            serde_json::from_str::<Value>(text).map_err(|e| {
                wiki_error(
                    WikiKind::BadResponse,
                    None,
                    "the wiki's result text is not JSON",
                    Some(Box::new(e)),
                )
            })?
        }
    };
    let rows = payload
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| bad_response("the wiki's result has no results list"))?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            Some(Row {
                file_path: r.get("file_path")?.as_str()?.to_string(),
                score: r.get("score").and_then(Value::as_f64).unwrap_or(0.0),
                text: r
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            })
        })
        .collect())
}

/// The id a wiki path has among the local entries: `changes/<name>`, whether
/// the wiki wrote the prefix or not.
fn entry_key(wiki_path: &str) -> String {
    let p = wiki_path.strip_prefix('/').unwrap_or(wiki_path);
    if p.starts_with(PATH_PREFIX) {
        p.to_string()
    } else {
        format!("{PATH_PREFIX}{p}")
    }
}

/// `s` cut to at most [`MAX_SNIPPET_CHARS`] characters; nothing else removed.
fn snippet(s: &str) -> String {
    s.chars().take(MAX_SNIPPET_CHARS).collect()
}

/// The hits for `rows`: one per file (its best-scoring chunk), only files
/// among `entries`, best score first, cut to `limit`.
fn resolve(
    rows: Vec<Row>,
    entries: &[ChangelogEntrySummary],
    limit: usize,
) -> ChangelogSearchResult {
    let local: HashMap<&str, &ChangelogEntrySummary> =
        entries.iter().map(|e| (e.file.as_str(), e)).collect();
    // Best chunk per file; the wiki's order breaks a tie.
    let mut best: Vec<(String, Row)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for row in rows {
        let key = entry_key(&row.file_path);
        match index.get(&key) {
            Some(&i) => {
                if row.score > best[i].1.score {
                    best[i].1 = row;
                }
            }
            None => {
                index.insert(key.clone(), best.len());
                best.push((key, row));
            }
        }
    }
    let mut hits: Vec<ChangelogSearchHit> = best
        .into_iter()
        .filter_map(|(key, row)| {
            let e = local.get(key.as_str())?;
            Some(ChangelogSearchHit {
                file: e.file.clone(),
                date: e.date.clone(),
                summary: e.summary.clone(),
                nodes: e.nodes.clone(),
                tags: e.tags.clone(),
                snippet: snippet(&row.text),
                score: Some(row.score),
            })
        })
        .collect();
    // Stable: equal scores keep the wiki's order.
    hits.sort_by(|a, b| {
        b.score
            .unwrap_or_default()
            .total_cmp(&a.score.unwrap_or_default())
    });
    hits.truncate(limit);
    ChangelogSearchResult {
        count: hits.len(),
        hits,
        degraded: None,
    }
}

// ---------------------------------------------------------------------------
// The keyword fallback
// ---------------------------------------------------------------------------

/// Words that carry no meaning in a question about the changelog. Dropped
/// from a query unless that would leave nothing.
const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "did", "do", "does", "for", "from", "how",
    "in", "is", "it", "of", "on", "or", "the", "to", "was", "were", "what", "when", "where", "why",
    "with",
];

/// Weight of a query term found in an entry's summary.
const WEIGHT_SUMMARY: u32 = 3;
/// Weight of a query term found in an entry's nodes or tags.
const WEIGHT_META: u32 = 2;
/// Weight of a query term found in an entry's body.
const WEIGHT_BODY: u32 = 1;
/// Characters of context kept before the first matching term of a snippet.
const SNIPPET_LEAD: usize = 100;

/// Which failures of the wiki the keyword fallback answers in place of an
/// error: the wiki could not embed the query, did not answer, or failed on
/// its side. A refused query, a wrong token, a missing wiki, a rate limit or
/// an unreadable answer are the caller's or the configuration's to fix, and
/// a degraded answer would hide them, so they stay errors.
pub fn degrade_reason(e: &HlError) -> Option<DegradedReason> {
    match e {
        HlError::Wiki {
            kind: WikiKind::EmbeddingUnavailable,
            ..
        } => Some(DegradedReason::EmbeddingUnavailable),
        HlError::Wiki {
            kind: WikiKind::Server,
            ..
        } => Some(DegradedReason::Server),
        HlError::Unreachable { node, .. } if node == UNREACHABLE_NODE => {
            Some(DegradedReason::Unreachable)
        }
        _ => None,
    }
}

/// The fixed notice for `reason`. Never the wiki's own text.
fn degraded_notice(reason: DegradedReason) -> Degraded {
    let why = match reason {
        DegradedReason::EmbeddingUnavailable => "the wiki could not embed the query",
        DegradedReason::Unreachable => "the wiki did not answer",
        DegradedReason::Server => "the wiki failed",
        DegradedReason::NotConfigured => {
            return Degraded {
                mode: "keyword".to_string(),
                reason,
                message: format!(
                    "no wiki is configured (set {URL_VAR} and {TOKEN_VAR} for a search ranked by meaning); \
                     these hits are a keyword match over the controller's changelog"
                ),
            };
        }
    };
    Degraded {
        mode: "keyword".to_string(),
        reason,
        message: format!(
            "{why}; these hits are a keyword match over the controller's changelog, not ranked by meaning"
        ),
    }
}

/// The distinct search terms of `query`: lowercase alphanumeric runs of two
/// or more characters, without stopwords. A query that leaves nothing that
/// way keeps every run of any length, on purpose: such a query may be an
/// exact short token, and an empty answer would be worse than a loose one.
fn query_terms(query: &str) -> Vec<String> {
    // Folded like the entry text ([`fold`]), so a term and the text it came
    // from always compare equal (`str::to_lowercase` would not for a final
    // sigma or `İ`).
    let lower: String = fold(query).into_iter().collect();
    let runs: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    fn distinct<'a>(runs: impl Iterator<Item = &'a str>) -> Vec<String> {
        let mut terms: Vec<String> = Vec::new();
        for t in runs {
            if !terms.iter().any(|x| x == t) {
                terms.push(t.to_string());
            }
        }
        terms
    }
    let kept = distinct(
        runs.iter()
            .copied()
            .filter(|t| t.chars().count() >= 2 && !STOPWORDS.contains(t)),
    );
    if kept.is_empty() {
        distinct(runs.iter().copied())
    } else {
        kept
    }
}

/// `text` as lowercase characters, one per original character so that an
/// index into it is an index into the original.
fn fold(text: &str) -> Vec<char> {
    text.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// The index of the first occurrence of `needle` in `hay`.
fn find_chars(hay: &[char], needle: &[char]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The keyword score of one entry and its snippet, or `None` when no term
/// matches anywhere.
fn score_entry(
    terms: &[Vec<char>],
    entry: &ChangelogEntrySummary,
    body: &str,
) -> Option<(u32, String)> {
    let summary = fold(&entry.summary);
    let meta = fold(&format!(
        "{} {}",
        entry.nodes.join(" "),
        entry.tags.join(" ")
    ));
    let body_chars: Vec<char> = body.chars().collect();
    let body_folded = fold(body);
    let mut score = 0;
    let mut first_in_body: Option<usize> = None;
    for t in terms {
        if find_chars(&summary, t).is_some() {
            score += WEIGHT_SUMMARY;
        }
        if find_chars(&meta, t).is_some() {
            score += WEIGHT_META;
        }
        if let Some(i) = find_chars(&body_folded, t) {
            score += WEIGHT_BODY;
            first_in_body = Some(first_in_body.map_or(i, |f| f.min(i)));
        }
    }
    if score == 0 {
        return None;
    }
    let snip = match first_in_body {
        Some(i) => body_chars
            .iter()
            .skip(i.saturating_sub(SNIPPET_LEAD))
            .take(MAX_SNIPPET_CHARS)
            .collect(),
        None => snippet(&entry.summary),
    };
    Some((score, snip))
}

/// The keyword fallback: a search of the controller's own changelog, with no
/// wiki. Entries are narrowed by `node`, `tag` and `since` exactly as the
/// wiki's filters would, scored by how many distinct query terms their
/// summary (x3), nodes and tags (x2) and body (x1) hold, and returned best
/// first (then newest first), cut to the limit. A hit carries no `score`, and
/// the result is marked [`Degraded`] with `reason`.
///
/// # Errors
///
/// An I/O error listing the entries.
pub fn keyword_search(
    cfg: &Config,
    filter: &ChangelogSearchFilter,
    reason: DegradedReason,
) -> Result<ChangelogSearchResult> {
    let listed = changelog_list(
        cfg,
        &ChangelogFilter {
            node: filter.node.clone(),
            tag: filter.tag.clone(),
            since: filter.since.clone(),
            ..ChangelogFilter::default()
        },
    )?;
    let terms: Vec<Vec<char>> = query_terms(&filter.query)
        .iter()
        .map(|t| t.chars().collect())
        .collect();
    let mut scored: Vec<(u32, ChangelogEntrySummary, String)> = Vec::new();
    for entry in listed.entries {
        let name = entry.file.strip_prefix(PATH_PREFIX).unwrap_or(&entry.file);
        let body = std::fs::read_to_string(cfg.changes_dir().join(name))
            .ok()
            .and_then(|c| super::frontmatter::parse(&c).ok())
            .and_then(|e| e.body)
            .unwrap_or_default();
        if let Some((score, snip)) = score_entry(&terms, &entry, &body) {
            scored.push((score, entry, snip));
        }
    }
    // `changelog_list` is newest first and the sort is stable, so equal
    // scores stay newest first.
    scored.sort_by_key(|a| std::cmp::Reverse(a.0));
    scored.truncate(filter.limit);
    let hits: Vec<ChangelogSearchHit> = scored
        .into_iter()
        .map(|(_, e, snip)| ChangelogSearchHit {
            file: e.file,
            date: e.date,
            summary: e.summary,
            nodes: e.nodes,
            tags: e.tags,
            snippet: snip,
            score: None,
        })
        .collect();
    Ok(ChangelogSearchResult {
        count: hits.len(),
        hits,
        degraded: Some(degraded_notice(reason)),
    })
}

// ---------------------------------------------------------------------------
// An in-process fake wiki, for the tests of this module, the server and the CLI
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "test-support"))]
pub mod fake {
    //! [`FakeWiki`]: serves the wiki's `search` tool at `POST /mcp` from
    //! scripted rows, as a JSON-RPC `tools/call` result, and records every
    //! request (any method or path, so a test can assert both). It requires
    //! the bearer token.

    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::Router;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use serde_json::{Value, json};

    pub const TOKEN: &str = "wiki-test-token";

    /// How the fake answers.
    #[derive(Debug, Clone)]
    pub enum Reply {
        /// A `search` result holding these `(file_path, score, text)` rows,
        /// cut to the request's `limit`.
        Search(Vec<(String, f64, String)>),
        /// This HTTP status with a short body.
        Status(u16),
        /// A 200 holding a JSON-RPC error with this code and message.
        JsonRpcError(i64, String),
        /// A 200 with this body (garbage, an unexpected shape, an event
        /// stream).
        Body(String),
        /// No answer for this long, then an empty `search` result (a client
        /// with a shorter timeout gives up first).
        Delay(Duration),
    }

    impl Default for Reply {
        fn default() -> Self {
            Reply::Search(Vec::new())
        }
    }

    /// The rows of [`Reply::Search`] from `(file_path, score, text)` tuples.
    pub fn rows(rows: &[(&str, f64, &str)]) -> Reply {
        Reply::Search(
            rows.iter()
                .map(|(p, s, t)| ((*p).to_string(), *s, (*t).to_string()))
                .collect(),
        )
    }

    /// One request, as received.
    #[derive(Debug, Clone)]
    pub struct Recorded {
        pub method: String,
        pub path: String,
        /// Header names lower-cased.
        pub headers: BTreeMap<String, String>,
        /// The body parsed as JSON; `Null` when it is not.
        pub body: Value,
    }

    impl Recorded {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .get(&name.to_ascii_lowercase())
                .map(String::as_str)
        }

        /// `params.arguments` of the `tools/call`.
        pub fn arguments(&self) -> &Value {
            &self.body["params"]["arguments"]
        }
    }

    #[derive(Debug, Default)]
    pub struct FakeState {
        pub reply: Reply,
        /// A request without `Bearer <token>` gets a 401.
        pub require_token: Option<String>,
        pub requests: Vec<Recorded>,
    }

    type Shared = Arc<Mutex<FakeState>>;

    fn search_result(rows: &[(String, f64, String)], limit: usize) -> Value {
        let results: Vec<Value> = rows
            .iter()
            .take(limit)
            .map(|(p, s, t)| json!({"file_path": p, "score": s, "text": t}))
            .collect();
        let structured = json!({"results": results});
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{"type": "text", "text": structured.to_string()}],
                "structuredContent": structured,
                "isError": false,
            },
        })
    }

    async fn handle(
        axum::extract::State(state): axum::extract::State<Shared>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let authorization = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let (reply, require_token) = {
            let mut s = state.lock().unwrap();
            s.requests.push(Recorded {
                method: method.to_string(),
                path: uri.path().to_string(),
                headers: headers
                    .iter()
                    .filter_map(|(k, v)| {
                        Some((
                            k.as_str().to_ascii_lowercase(),
                            v.to_str().ok()?.to_string(),
                        ))
                    })
                    .collect(),
                body: parsed.clone(),
            });
            (s.reply.clone(), s.require_token.clone())
        };
        if let Reply::Delay(d) = &reply {
            tokio::time::sleep(*d).await;
        }
        if let Some(t) = require_token
            && authorization.as_deref() != Some(&format!("Bearer {t}"))
        {
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
        if method != Method::POST || uri.path() != super::MCP_PATH {
            return (StatusCode::NOT_FOUND, "not found").into_response();
        }
        let limit = parsed["params"]["arguments"]["limit"]
            .as_u64()
            .map_or(usize::MAX, |n| n as usize);
        match reply {
            Reply::Search(rows) => axum::Json(search_result(&rows, limit)).into_response(),
            Reply::Delay(_) => axum::Json(search_result(&[], limit)).into_response(),
            Reply::Status(code) => {
                let code = StatusCode::from_u16(code).unwrap_or(StatusCode::IM_A_TEAPOT);
                (code, "the wiki says no").into_response()
            }
            Reply::JsonRpcError(code, message) => axum::Json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": code, "message": message},
            }))
            .into_response(),
            Reply::Body(body) => (StatusCode::OK, body).into_response(),
        }
    }

    /// A fake wiki, until dropped.
    pub struct FakeWiki {
        pub base: String,
        pub state: Shared,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    impl FakeWiki {
        /// Start a fake that requires [`TOKEN`].
        pub async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let base = format!("http://{}", listener.local_addr().expect("addr"));
            let state: Shared = Arc::new(Mutex::new(FakeState {
                require_token: Some(TOKEN.to_string()),
                ..FakeState::default()
            }));
            let app = Router::new()
                .fallback(handle)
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

        pub fn set_reply(&self, reply: Reply) {
            self.state.lock().unwrap().reply = reply;
        }

        pub fn requests(&self) -> Vec<Recorded> {
            self.state.lock().unwrap().requests.clone()
        }

        /// A client pointed at this fake, with [`TOKEN`].
        pub fn wiki(&self) -> super::WikiSearch {
            client(&self.base, TOKEN)
        }
    }

    /// A client for `base` with `token`.
    pub fn client(base: &str, token: &str) -> super::WikiSearch {
        super::WikiSearch::new(base, token.to_string()).expect("config")
    }

    /// A base URL nothing listens on, for as long as the returned value is
    /// held: a request is refused at connect and no parallel fake can take
    /// the port. Bind it to a name; see [`crate::test_port::RefusedPort`].
    pub fn refused_base() -> crate::test_port::RefusedPort {
        crate::test_port::RefusedPort::hold()
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{self, FakeWiki, Reply, TOKEN};
    use super::*;
    use crate::changelog::ChangelogEntry;

    fn local(
        file: &str,
        date: &str,
        summary: &str,
        nodes: &[&str],
        tags: &[&str],
    ) -> ChangelogEntrySummary {
        ChangelogEntrySummary {
            file: file.to_string(),
            date: date.to_string(),
            summary: summary.to_string(),
            nodes: nodes.iter().map(|s| s.to_string()).collect(),
            tags: tags.iter().map(|s| s.to_string()).collect(),
            issues: vec![],
        }
    }

    fn entries() -> Vec<ChangelogEntrySummary> {
        vec![
            local(
                "changes/2026-06-01-traefik.md",
                "2026-06-01",
                "Traefik 443 broke",
                &["alpha"],
                &["traefik"],
            ),
            local(
                "changes/2026-05-30-jellyfin.md",
                "2026-05-30",
                "Jellyfin upgrade",
                &[],
                &[],
            ),
        ]
    }

    fn filter(query: &str) -> ChangelogSearchFilter {
        ChangelogSearchFilter::new(query.to_string(), None, None, None, None).unwrap()
    }

    fn envelope(e: &HlError) -> String {
        crate::error::envelope(e).to_string()
    }

    // ── validation ────────────────────────────────────────────────────────

    #[test]
    fn validation_defaults_and_accepts_good_values() {
        let f = ChangelogSearchFilter::new(
            "traefik 443".into(),
            Some("alpha".into()),
            Some("traefik".into()),
            Some("2026-02-28".into()),
            None,
        )
        .unwrap();
        assert_eq!(f.limit(), DEFAULT_LIMIT);
        assert_eq!(f.query(), "traefik 443");
        assert_eq!(f.node(), Some("alpha"));
        assert_eq!(f.tag(), Some("traefik"));
        assert_eq!(f.since(), Some("2026-02-28"));
        assert!(ChangelogSearchFilter::new("q".into(), None, None, None, Some(50)).is_ok());
        assert!(ChangelogSearchFilter::new("q".into(), None, None, None, Some(1)).is_ok());
        // A query is data: its whitespace is kept.
        assert_eq!(filter("  spaced  ").query(), "  spaced  ");
    }

    #[test]
    fn validation_refuses_bad_values() {
        let bad = |q: &str, n: Option<&str>, t: Option<&str>, s: Option<&str>, l: Option<usize>| {
            let r = ChangelogSearchFilter::new(
                q.to_string(),
                n.map(str::to_string),
                t.map(str::to_string),
                s.map(str::to_string),
                l,
            );
            assert!(
                matches!(r, Err(HlError::InvalidInput { .. })),
                "{q:?} {n:?} {t:?} {s:?} {l:?}"
            );
        };
        bad("", None, None, None, None);
        bad("   \n", None, None, None, None);
        bad(&"x".repeat(MAX_QUERY_CHARS + 1), None, None, None, None);
        bad("q", None, None, None, Some(0));
        bad("q", None, None, None, Some(MAX_LIMIT + 1));
        for v in ["", "  ", " a", "a ", "a*", "a?", "a[b", "a\u{7}b", "a\nb"] {
            bad("q", Some(v), None, None, None);
            bad("q", None, Some(v), None, None);
        }
        bad(
            "q",
            Some(&"n".repeat(MAX_FILTER_CHARS + 1)),
            None,
            None,
            None,
        );
        for s in [
            "",
            "2026-13-01",
            "2026-02-30",
            "2026-1-5",
            "26-01-01",
            "2026/01/01",
            "2026-01-01T00:00",
            " 2026-01-01",
            "2026-01-0１",
        ] {
            bad("q", None, None, Some(s), None);
        }
        // The query at its limit is fine.
        assert!(
            ChangelogSearchFilter::new("x".repeat(MAX_QUERY_CHARS), None, None, None, None).is_ok()
        );
    }

    #[tokio::test]
    async fn an_invalid_filter_sends_no_request() {
        let fake = FakeWiki::start().await;
        let wiki = fake.wiki();
        // The filter cannot be built, so there is nothing to send.
        assert!(ChangelogSearchFilter::new("".into(), None, None, None, None).is_err());
        assert!(
            ChangelogSearchFilter::new("q".into(), Some("a*".into()), None, None, None).is_err()
        );
        assert!(
            ChangelogSearchFilter::new("q".into(), None, None, Some("nope".into()), None).is_err()
        );
        assert!(ChangelogSearchFilter::new("q".into(), None, None, None, Some(0)).is_err());
        drop(wiki);
        assert!(fake.requests().is_empty());
    }

    // ── the request ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn the_request_is_a_stateless_tools_call_with_bearer() {
        let fake = FakeWiki::start().await;
        fake.set_reply(fake::rows(&[("changes/2026-06-01-traefik.md", 0.9, "x")]));
        fake.wiki()
            .search_with_entries(&filter("traefik 443"), &entries())
            .await
            .unwrap();
        let reqs = fake.requests();
        assert_eq!(reqs.len(), 1);
        let r = &reqs[0];
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/mcp");
        assert_eq!(r.header("authorization"), Some(&*format!("Bearer {TOKEN}")));
        assert_eq!(r.header("content-type"), Some("application/json"));
        let accept = r.header("accept").unwrap();
        assert!(accept.contains("application/json"), "{accept}");
        assert!(accept.contains("text/event-stream"), "{accept}");
        assert_eq!(r.body["jsonrpc"], "2.0");
        assert_eq!(r.body["method"], "tools/call");
        assert_eq!(r.body["params"]["name"], "search");
        // Stateless: no initialize, no session header.
        assert!(r.header("mcp-session-id").is_none());
        let a = r.arguments();
        assert_eq!(a["query"], "traefik 443");
        assert_eq!(a["granularity"], "chunk");
        assert_eq!(a["path_prefix"], "changes/");
        assert_eq!(a["limit"], 30);
        assert!(a.get("filters").is_none(), "{a}");
    }

    #[tokio::test]
    async fn the_over_fetch_is_capped_at_the_wikis_limit() {
        let fake = FakeWiki::start().await;
        let f = ChangelogSearchFilter::new("q".into(), None, None, None, Some(50)).unwrap();
        fake.wiki()
            .search_with_entries(&f, &entries())
            .await
            .unwrap();
        assert_eq!(fake.requests()[0].arguments()["limit"], 100);
    }

    /// A path search names its own prefix, caps the chunks asked for at the
    /// wiki's limit, and answers one hit per file at its best score, best
    /// first; the changelog's request is not this one.
    #[tokio::test]
    async fn a_path_search_ranks_files_under_its_own_prefix() {
        let fake = FakeWiki::start().await;
        fake.set_reply(fake::rows(&[
            ("proposals/3.md", 0.4, "a"),
            ("proposals/9.md", 0.7, "b"),
            ("proposals/3.md", 0.9, "c"),
            ("proposals/5.md", 0.7, "d"),
        ]));
        let hits = fake
            .wiki()
            .search_paths("proposals/", "plex restart", 500)
            .await
            .unwrap();
        let got: Vec<(&str, f64)> = hits.iter().map(|h| (h.path.as_str(), h.score)).collect();
        assert_eq!(
            got,
            vec![
                ("proposals/3.md", 0.9),
                ("proposals/9.md", 0.7),
                ("proposals/5.md", 0.7)
            ]
        );
        let req = &fake.requests()[0];
        let args = req.arguments();
        assert_eq!(args["path_prefix"], "proposals/");
        assert_eq!(args["query"], "plex restart");
        assert_eq!(args["granularity"], "chunk");
        assert_eq!(args["limit"], 100);
        assert!(args.get("filters").is_none());
        assert_eq!(req.header("authorization"), Some("Bearer wiki-test-token"));

        // A wiki failure keeps its structure.
        fake.set_reply(Reply::Status(503));
        assert!(matches!(
            fake.wiki().search_paths("proposals/", "q", 10).await,
            Err(HlError::Wiki { .. })
        ));
    }

    #[tokio::test]
    async fn filters_are_sent_only_when_given() {
        let fake = FakeWiki::start().await;
        let wiki = fake.wiki();
        let all = ChangelogSearchFilter::new(
            "q".into(),
            Some("alpha".into()),
            Some("traefik".into()),
            Some("2026-05-01".into()),
            Some(5),
        )
        .unwrap();
        wiki.search_with_entries(&all, &entries()).await.unwrap();
        let only_node =
            ChangelogSearchFilter::new("q".into(), Some("alpha".into()), None, None, None).unwrap();
        wiki.search_with_entries(&only_node, &entries())
            .await
            .unwrap();
        let only_since =
            ChangelogSearchFilter::new("q".into(), None, None, Some("2026-05-01".into()), None)
                .unwrap();
        wiki.search_with_entries(&only_since, &entries())
            .await
            .unwrap();
        let reqs = fake.requests();
        assert_eq!(
            reqs[0].arguments()["filters"],
            json!({
                "nodes": {"any_of": ["alpha"]},
                "tags": {"any_of": ["traefik"]},
                "date": {"gte": "2026-05-01"},
            })
        );
        assert_eq!(reqs[0].arguments()["limit"], 15);
        assert_eq!(
            reqs[1].arguments()["filters"],
            json!({"nodes": {"any_of": ["alpha"]}})
        );
        assert_eq!(
            reqs[2].arguments()["filters"],
            json!({"date": {"gte": "2026-05-01"}})
        );
    }

    // ── resolving ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn dedupe_keeps_the_best_score_and_the_local_entry_fills_the_hit() {
        let fake = FakeWiki::start().await;
        fake.set_reply(fake::rows(&[
            ("changes/2026-05-30-jellyfin.md", 0.4, "jelly chunk"),
            ("changes/2026-06-01-traefik.md", 0.5, "weak traefik chunk"),
            ("changes/2026-06-01-traefik.md", 0.9, "strong traefik chunk"),
            (
                "changes/2026-06-01-traefik.md",
                0.7,
                "middling traefik chunk",
            ),
        ]));
        let r = fake
            .wiki()
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap();
        assert_eq!(r.count, 2);
        let h = &r.hits[0];
        assert_eq!(h.file, "changes/2026-06-01-traefik.md");
        assert_eq!(h.score, Some(0.9));
        assert_eq!(h.snippet, "strong traefik chunk");
        // Everything but the snippet and score is the local entry's.
        assert_eq!(h.date, "2026-06-01");
        assert_eq!(h.summary, "Traefik 443 broke");
        assert_eq!(h.nodes, vec!["alpha".to_string()]);
        assert_eq!(h.tags, vec!["traefik".to_string()]);
        assert_eq!(r.hits[1].file, "changes/2026-05-30-jellyfin.md");
        assert_eq!(r.hits[1].score, Some(0.4));
    }

    #[tokio::test]
    async fn hits_without_a_local_entry_are_dropped() {
        let fake = FakeWiki::start().await;
        fake.set_reply(fake::rows(&[
            ("changes/2026-06-09-not-pulled-yet.md", 0.99, "ahead"),
            ("notes/readme.md", 0.95, "not a changelog file"),
            ("changes/2026-05-30-jellyfin.md", 0.4, "jelly"),
        ]));
        let r = fake
            .wiki()
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap();
        assert_eq!(r.count, 1);
        assert_eq!(r.hits[0].file, "changes/2026-05-30-jellyfin.md");
    }

    #[tokio::test]
    async fn a_path_without_the_prefix_still_resolves() {
        let fake = FakeWiki::start().await;
        fake.set_reply(fake::rows(&[("2026-06-01-traefik.md", 0.8, "t")]));
        let r = fake
            .wiki()
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap();
        assert_eq!(r.hits[0].file, "changes/2026-06-01-traefik.md");
    }

    #[tokio::test]
    async fn hits_are_sorted_by_score_and_cut_to_the_limit() {
        let fake = FakeWiki::start().await;
        fake.set_reply(fake::rows(&[
            ("changes/2026-05-30-jellyfin.md", 0.4, "low"),
            ("changes/2026-06-01-traefik.md", 0.8, "high"),
        ]));
        let f = ChangelogSearchFilter::new("q".into(), None, None, None, Some(1)).unwrap();
        let r = fake
            .wiki()
            .search_with_entries(&f, &entries())
            .await
            .unwrap();
        assert_eq!(r.count, 1);
        assert_eq!(r.hits[0].file, "changes/2026-06-01-traefik.md");
    }

    #[tokio::test]
    async fn a_snippet_is_capped_and_keeps_its_whitespace() {
        let fake = FakeWiki::start().await;
        let long = format!("  lead\n{}", "é".repeat(MAX_SNIPPET_CHARS * 2));
        fake.set_reply(fake::rows(&[
            ("changes/2026-06-01-traefik.md", 0.8, &long),
            ("changes/2026-05-30-jellyfin.md", 0.7, "short \n"),
        ]));
        let r = fake
            .wiki()
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap();
        assert_eq!(r.hits[0].snippet.chars().count(), MAX_SNIPPET_CHARS);
        assert!(r.hits[0].snippet.starts_with("  lead\n"));
        assert_eq!(r.hits[1].snippet, "short \n");
    }

    #[tokio::test]
    async fn search_reads_every_local_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        std::fs::create_dir_all(&changes).unwrap();
        // More entries than the default limit, with the wanted one the oldest.
        for i in 0..30 {
            let e = ChangelogEntry {
                date: format!("2026-06-{:02}", i % 28 + 1),
                summary: format!("entry {i}"),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
            };
            std::fs::write(
                changes.join(format!("2026-06-01-1000{i:02}-e{i}.md")),
                super::super::frontmatter::render(&e),
            )
            .unwrap();
        }
        let old = ChangelogEntry {
            date: "2020-01-01".into(),
            summary: "the old one".into(),
            nodes: vec!["alpha".into()],
            tags: vec!["traefik".into()],
            issues: vec![],
            body: None,
        };
        std::fs::write(
            changes.join("2020-01-01-000000-old.md"),
            super::super::frontmatter::render(&old),
        )
        .unwrap();
        let cfg = Config::with_state_root(tmp.path());
        let fake = FakeWiki::start().await;
        fake.set_reply(fake::rows(&[(
            "changes/2020-01-01-000000-old.md",
            0.6,
            "old chunk",
        )]));
        let r = fake.wiki().search(&cfg, &filter("old")).await.unwrap();
        assert_eq!(r.count, 1);
        assert_eq!(r.hits[0].summary, "the old one");
        assert_eq!(r.hits[0].date, "2020-01-01");
        assert_eq!(r.hits[0].nodes, vec!["alpha".to_string()]);
    }

    // ── answers ───────────────────────────────────────────────────────────

    fn wiki_err(e: HlError) -> (WikiKind, Option<u16>, String) {
        match e {
            HlError::Wiki {
                kind,
                status,
                message,
                ..
            } => (kind, status, message),
            other => panic!("expected wiki, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn each_http_status_maps_to_its_kind() {
        let fake = FakeWiki::start().await;
        let wiki = fake.wiki();
        for (status, kind) in [
            (401, WikiKind::Unauthorized),
            (403, WikiKind::Unauthorized),
            (404, WikiKind::NotFound),
            (429, WikiKind::RateLimited),
            (400, WikiKind::BadQuery),
            (422, WikiKind::BadQuery),
            (500, WikiKind::Server),
            (503, WikiKind::Server),
            (302, WikiKind::BadResponse),
            (418, WikiKind::BadResponse),
        ] {
            fake.set_reply(Reply::Status(status));
            let e = wiki
                .search_with_entries(&filter("q"), &entries())
                .await
                .unwrap_err();
            let (k, s, _) = wiki_err(e);
            assert_eq!((k, s), (kind, Some(status)), "status {status}");
        }
    }

    #[tokio::test]
    async fn a_wrong_token_is_unauthorized() {
        let fake = FakeWiki::start().await;
        let wiki = fake::client(&fake.base, "not-the-token");
        let e = wiki
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap_err();
        let (k, s, _) = wiki_err(e);
        assert_eq!((k, s), (WikiKind::Unauthorized, Some(401)));
    }

    #[tokio::test]
    async fn json_rpc_errors_are_typed() {
        let fake = FakeWiki::start().await;
        let wiki = fake.wiki();
        fake.set_reply(Reply::JsonRpcError(
            -32602,
            "field `date` is not indexed".into(),
        ));
        let (k, s, m) = wiki_err(
            wiki.search_with_entries(&filter("q"), &entries())
                .await
                .unwrap_err(),
        );
        assert_eq!((k, s), (WikiKind::BadQuery, None));
        assert!(m.contains("not indexed"), "{m}");
        fake.set_reply(Reply::JsonRpcError(-32602, "bad granularity".into()));
        let (k, ..) = wiki_err(
            wiki.search_with_entries(&filter("q"), &entries())
                .await
                .unwrap_err(),
        );
        assert_eq!(k, WikiKind::BadQuery);
        fake.set_reply(Reply::JsonRpcError(-32603, "internal".into()));
        let (k, ..) = wiki_err(
            wiki.search_with_entries(&filter("q"), &entries())
                .await
                .unwrap_err(),
        );
        assert_eq!(k, WikiKind::Server);
        // The wiki's own text for a query it could not embed.
        fake.set_reply(Reply::JsonRpcError(
            -32603,
            "Failed to generate query embedding".into(),
        ));
        let (k, s, m) = wiki_err(
            wiki.search_with_entries(&filter("q"), &entries())
                .await
                .unwrap_err(),
        );
        assert_eq!((k, s), (WikiKind::EmbeddingUnavailable, None));
        assert!(m.contains("query embedding"), "{m}");
        // The same text under another code is not that failure.
        fake.set_reply(Reply::JsonRpcError(
            -32602,
            "Failed to generate query embedding".into(),
        ));
        let (k, ..) = wiki_err(
            wiki.search_with_entries(&filter("q"), &entries())
                .await
                .unwrap_err(),
        );
        assert_eq!(k, WikiKind::BadQuery);
    }

    #[tokio::test]
    async fn a_tool_error_result_is_a_bad_query() {
        let fake = FakeWiki::start().await;
        fake.set_reply(Reply::Body(
            json!({"jsonrpc": "2.0", "id": 1, "result": {
                "isError": true,
                "content": [{"type": "text", "text": "unknown filter field"}],
            }})
            .to_string(),
        ));
        let (k, _, m) = wiki_err(
            fake.wiki()
                .search_with_entries(&filter("q"), &entries())
                .await
                .unwrap_err(),
        );
        assert_eq!(k, WikiKind::BadQuery);
        assert!(m.contains("unknown filter field"), "{m}");
    }

    #[tokio::test]
    async fn the_result_text_is_parsed_when_there_is_no_structured_content() {
        let fake = FakeWiki::start().await;
        let text = json!({"results": [
            {"file_path": "changes/2026-06-01-traefik.md", "score": 0.7, "text": "from text"}
        ]})
        .to_string();
        fake.set_reply(Reply::Body(
            json!({"jsonrpc": "2.0", "id": 1, "result": {
                "content": [{"type": "text", "text": text}],
            }})
            .to_string(),
        ));
        let r = fake
            .wiki()
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap();
        assert_eq!(r.hits[0].snippet, "from text");
    }

    #[tokio::test]
    async fn an_event_stream_answer_is_read() {
        let fake = FakeWiki::start().await;
        let msg = json!({"jsonrpc": "2.0", "id": 1, "result": {
            "structuredContent": {"results": [
                {"file_path": "changes/2026-06-01-traefik.md", "score": 0.7, "text": "sse"}
            ]},
        }});
        fake.set_reply(Reply::Body(format!("event: message\ndata: {msg}\n\n")));
        let r = fake
            .wiki()
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap();
        assert_eq!(r.hits[0].snippet, "sse");
    }

    #[tokio::test]
    async fn a_notification_ahead_of_the_response_is_skipped() {
        let fake = FakeWiki::start().await;
        let note = json!({"jsonrpc": "2.0", "method": "notifications/message",
            "params": {"level": "info"}});
        let msg = json!({"jsonrpc": "2.0", "id": 1, "result": {
            "structuredContent": {"results": [
                {"file_path": "changes/2026-06-01-traefik.md", "score": 0.7, "text": "after note"}
            ]},
        }});
        fake.set_reply(Reply::Body(format!(
            "event: message\ndata: {note}\n\nevent: message\ndata: {msg}\n\n"
        )));
        let r = fake
            .wiki()
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap();
        assert_eq!(r.hits[0].snippet, "after note");
    }

    #[tokio::test]
    async fn unparsable_answers_are_bad_response() {
        let fake = FakeWiki::start().await;
        let wiki = fake.wiki();
        for body in [
            "<html>nope</html>",
            "",
            "{}",
            r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"hits":[]}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"not json"}]}}"#,
        ] {
            fake.set_reply(Reply::Body(body.to_string()));
            let (k, ..) = wiki_err(
                wiki.search_with_entries(&filter("q"), &entries())
                    .await
                    .unwrap_err(),
            );
            assert_eq!(k, WikiKind::BadResponse, "{body:?}");
        }
    }

    #[tokio::test]
    async fn an_oversize_body_is_refused() {
        let fake = FakeWiki::start().await;
        fake.set_reply(fake::rows(&[(
            "changes/2026-06-01-traefik.md",
            0.9,
            &"x".repeat(2000),
        )]));
        let wiki = fake.wiki().with_max_response_bytes(500);
        let (k, _, m) = wiki_err(
            wiki.search_with_entries(&filter("q"), &entries())
                .await
                .unwrap_err(),
        );
        assert_eq!(k, WikiKind::BadResponse);
        assert!(m.contains("larger than 500 bytes"), "{m}");
    }

    // ── transport ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_dead_port_is_unreachable_and_leaks_neither_url_nor_token() {
        let refused = fake::refused_base();
        let base = refused.base();
        let secret = "s3cret-wiki-token";
        let wiki = fake::client(&base, secret);
        let e = wiki
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap_err();
        match &e {
            HlError::Unreachable { node, .. } => assert_eq!(node, UNREACHABLE_NODE),
            other => panic!("expected unreachable, got {other:?}"),
        }
        let env = envelope(&e);
        let host = base.trim_start_matches("http://");
        for text in [&env, &e.to_string(), &format!("{e:?}")] {
            assert!(!text.contains(host), "{text}");
            assert!(!text.contains(secret), "{text}");
        }
        assert!(!format!("{wiki:?}").contains(secret));
    }

    #[tokio::test]
    async fn a_wiki_that_does_not_answer_is_unreachable() {
        let fake = FakeWiki::start().await;
        fake.set_reply(Reply::Delay(Duration::from_secs(3)));
        let wiki = fake
            .wiki()
            .with_timeout(Duration::from_millis(200))
            .unwrap();
        let e = wiki
            .search_with_entries(&filter("q"), &entries())
            .await
            .unwrap_err();
        assert!(
            matches!(&e, HlError::Unreachable { node, .. } if node == UNREACHABLE_NODE),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let fake = FakeWiki::start().await;
        fake.set_reply(Reply::Status(307));
        let (k, s, _) = wiki_err(
            fake.wiki()
                .search_with_entries(&filter("q"), &entries())
                .await
                .unwrap_err(),
        );
        assert_eq!((k, s), (WikiKind::BadResponse, Some(307)));
        assert_eq!(fake.requests().len(), 1);
    }

    // ── the keyword fallback ──────────────────────────────────────────────

    /// A state root holding these `(file name, entry)` changelog entries.
    fn seeded(items: &[(&str, ChangelogEntry)]) -> (tempfile::TempDir, Config) {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        std::fs::create_dir_all(&changes).unwrap();
        for (name, e) in items {
            std::fs::write(changes.join(name), super::super::frontmatter::render(e)).unwrap();
        }
        let cfg = Config::with_state_root(tmp.path());
        (tmp, cfg)
    }

    fn entry(
        date: &str,
        summary: &str,
        nodes: &[&str],
        tags: &[&str],
        body: Option<&str>,
    ) -> ChangelogEntry {
        ChangelogEntry {
            date: date.into(),
            summary: summary.into(),
            nodes: nodes.iter().map(|s| s.to_string()).collect(),
            tags: tags.iter().map(|s| s.to_string()).collect(),
            issues: vec![],
            body: body.map(str::to_string),
        }
    }

    fn corpus() -> (tempfile::TempDir, Config) {
        seeded(&[
            (
                "2026-06-01-traefik.md",
                entry(
                    "2026-06-01",
                    "Traefik 443 stopped answering",
                    &["alpha"],
                    &["traefik", "tls"],
                    Some("The TLS option change broke the websecure entrypoint."),
                ),
            ),
            (
                "2026-05-30-jellyfin.md",
                entry(
                    "2026-05-30",
                    "Jellyfin upgrade",
                    &["charlie"],
                    &["media"],
                    Some("Upgraded the image; traefik routes were untouched."),
                ),
            ),
            (
                "2026-04-02-backup.md",
                entry(
                    "2026-04-02",
                    "Nightly backup moved",
                    &["charlie"],
                    &[],
                    None,
                ),
            ),
        ])
    }

    fn kw(cfg: &Config, f: &ChangelogSearchFilter) -> ChangelogSearchResult {
        keyword_search(cfg, f, DegradedReason::EmbeddingUnavailable).unwrap()
    }

    #[test]
    fn query_terms_drop_stopwords_and_duplicates() {
        assert_eq!(
            query_terms("When did Traefik 443 break on alpha? traefik!"),
            vec!["traefik", "443", "break", "alpha"]
        );
        // Nothing but stopwords or one-letter runs: keep them all.
        assert_eq!(query_terms("what is the"), vec!["what", "is", "the"]);
        assert_eq!(query_terms("a"), vec!["a"]);
        assert!(query_terms("?!").is_empty());
    }

    #[test]
    fn keyword_search_ranks_by_weighted_term_coverage() {
        let (_t, cfg) = corpus();
        let r = kw(&cfg, &filter("traefik tls"));
        assert_eq!(r.count, 2);
        // Summary, tags and body of the first; only the body of the second.
        assert_eq!(r.hits[0].file, "changes/2026-06-01-traefik.md");
        assert_eq!(r.hits[1].file, "changes/2026-05-30-jellyfin.md");
        assert!(r.hits.iter().all(|h| h.score.is_none()));
        // The summary still names the entry, as the wiki's hits do.
        assert_eq!(r.hits[0].nodes, vec!["alpha".to_string()]);
        let d = r.degraded.expect("marked degraded");
        assert_eq!(d.mode, "keyword");
        assert_eq!(d.reason, DegradedReason::EmbeddingUnavailable);
    }

    #[test]
    fn keyword_search_snippet_is_the_body_around_the_match_or_the_summary() {
        let (_t, cfg) = corpus();
        let r = kw(&cfg, &filter("websecure"));
        assert_eq!(r.count, 1);
        assert!(r.hits[0].snippet.contains("websecure"), "{:?}", r.hits[0]);
        // A term found only in the summary: the summary is the snippet.
        let r = kw(&cfg, &filter("nightly"));
        assert_eq!(r.hits[0].snippet, "Nightly backup moved");
    }

    #[test]
    fn keyword_search_snippet_is_capped_and_keeps_its_whitespace() {
        let long = format!("needle  \n{}", "x".repeat(MAX_SNIPPET_CHARS * 2));
        let (_t, cfg) = seeded(&[(
            "2026-06-01-a.md",
            entry("2026-06-01", "an entry", &[], &[], Some(&long)),
        )]);
        let r = kw(&cfg, &filter("needle"));
        assert_eq!(r.hits[0].snippet.chars().count(), MAX_SNIPPET_CHARS);
        assert!(r.hits[0].snippet.starts_with("needle  \n"));
    }

    #[test]
    fn keyword_search_applies_node_tag_and_since() {
        let (_t, cfg) = corpus();
        let f = |n: Option<&str>, t: Option<&str>, s: Option<&str>| {
            ChangelogSearchFilter::new(
                "traefik backup".into(),
                n.map(str::to_string),
                t.map(str::to_string),
                s.map(str::to_string),
                None,
            )
            .unwrap()
        };
        assert_eq!(kw(&cfg, &f(None, None, None)).count, 3);
        let r = kw(&cfg, &f(Some("charlie"), None, None));
        assert_eq!(r.count, 2);
        assert!(
            r.hits
                .iter()
                .all(|h| h.nodes == vec!["charlie".to_string()])
        );
        let r = kw(&cfg, &f(None, Some("tls"), None));
        assert_eq!(r.count, 1);
        let r = kw(&cfg, &f(None, None, Some("2026-05-30")));
        assert_eq!(r.count, 2);
        assert!(r.hits.iter().all(|h| h.date.as_str() >= "2026-05-30"));
    }

    #[test]
    fn keyword_search_cuts_to_the_limit_newest_first_among_equals() {
        let items: Vec<(String, ChangelogEntry)> = (1..=5)
            .map(|d| {
                (
                    format!("2026-06-0{d}-e.md"),
                    entry(&format!("2026-06-0{d}"), "same words", &[], &[], None),
                )
            })
            .collect();
        let refs: Vec<(&str, ChangelogEntry)> =
            items.iter().map(|(n, e)| (n.as_str(), e.clone())).collect();
        let (_t, cfg) = seeded(&refs);
        let f = ChangelogSearchFilter::new("same words".into(), None, None, None, Some(2)).unwrap();
        let r = kw(&cfg, &f);
        assert_eq!(r.count, 2);
        assert_eq!(r.hits[0].date, "2026-06-05");
        assert_eq!(r.hits[1].date, "2026-06-04");
    }

    #[test]
    fn keyword_search_with_no_match_is_empty_but_still_degraded() {
        let (_t, cfg) = corpus();
        let r = kw(&cfg, &filter("kubernetes"));
        assert_eq!((r.count, r.hits.len()), (0, 0));
        assert!(r.degraded.is_some());
        // A query with no usable term matches nothing either.
        assert_eq!(kw(&cfg, &filter("?!")).count, 0);
    }

    #[test]
    fn an_unconfigured_wiki_notice_names_the_variables_to_set() {
        let (_t, cfg) = corpus();
        let r = keyword_search(&cfg, &filter("traefik"), DegradedReason::NotConfigured).unwrap();
        let d = r.degraded.expect("degraded");
        assert_eq!(d.reason, DegradedReason::NotConfigured);
        assert!(
            d.message.contains(URL_VAR) && d.message.contains(TOKEN_VAR),
            "{}",
            d.message
        );
        assert_eq!(r.count, 2);
        assert_eq!(
            serde_json::to_value(&d).unwrap()["reason"],
            "not_configured"
        );
    }

    #[test]
    fn keyword_search_matches_case_insensitively_across_unicode() {
        let (_t, cfg) = seeded(&[(
            "2026-06-01-a.md",
            entry("2026-06-01", "Café ÉTÉ", &[], &[], None),
        )]);
        assert_eq!(kw(&cfg, &filter("café")).count, 1);
        assert_eq!(kw(&cfg, &filter("été")).count, 1);
        // Characters whose whole-string and per-character lowercase differ:
        // a final capital sigma and a dotted capital I.
        let (_t, cfg) = seeded(&[(
            "2026-06-01-b.md",
            entry("2026-06-01", "ΟΔΟΣ and İstanbul", &[], &[], None),
        )]);
        assert_eq!(kw(&cfg, &filter("ΟΔΟΣ")).count, 1);
        assert_eq!(kw(&cfg, &filter("İstanbul")).count, 1);
    }

    #[test]
    fn degrade_reason_covers_only_wiki_availability_failures() {
        let wiki = |kind| wiki_error(kind, None, "m", None);
        assert_eq!(
            degrade_reason(&wiki(WikiKind::EmbeddingUnavailable)),
            Some(DegradedReason::EmbeddingUnavailable)
        );
        assert_eq!(
            degrade_reason(&wiki(WikiKind::Server)),
            Some(DegradedReason::Server)
        );
        assert_eq!(
            degrade_reason(&HlError::unreachable(UNREACHABLE_NODE, "down")),
            Some(DegradedReason::Unreachable)
        );
        for kind in [
            WikiKind::Unauthorized,
            WikiKind::NotFound,
            WikiKind::RateLimited,
            WikiKind::BadQuery,
            WikiKind::BadResponse,
        ] {
            assert_eq!(degrade_reason(&wiki(kind)), None, "{kind}");
        }
        // Another backend being down is not the wiki being down.
        assert_eq!(degrade_reason(&HlError::unreachable("loki", "down")), None);
        assert_eq!(
            degrade_reason(&HlError::InvalidInput {
                message: "x".into()
            }),
            None
        );
    }

    #[tokio::test]
    async fn search_falls_back_when_the_wiki_cannot_embed_the_query() {
        let (_t, cfg) = corpus();
        let fake = FakeWiki::start().await;
        fake.set_reply(Reply::JsonRpcError(
            -32603,
            "Failed to generate query embedding".into(),
        ));
        let r = fake.wiki().search(&cfg, &filter("traefik")).await.unwrap();
        assert_eq!(r.count, 2);
        let d = r.degraded.expect("degraded");
        assert_eq!(d.reason, DegradedReason::EmbeddingUnavailable);
        // The notice is fixed text: nothing of the wiki's message.
        assert!(!d.message.contains("Failed to generate"), "{}", d.message);
    }

    #[tokio::test]
    async fn search_falls_back_on_a_server_failure_and_a_dead_wiki() {
        let (_t, cfg) = corpus();
        let fake = FakeWiki::start().await;
        fake.set_reply(Reply::Status(503));
        let r = fake.wiki().search(&cfg, &filter("traefik")).await.unwrap();
        assert_eq!(r.degraded.unwrap().reason, DegradedReason::Server);

        let refused = fake::refused_base();
        let base = refused.base();
        let secret = "s3cret-wiki-token";
        let r = fake::client(&base, secret)
            .search(&cfg, &filter("traefik"))
            .await
            .unwrap();
        let d = r.degraded.unwrap();
        assert_eq!(d.reason, DegradedReason::Unreachable);
        let text = serde_json::to_string(&d).unwrap();
        assert!(!text.contains(base.trim_start_matches("http://")), "{text}");
        assert!(!text.contains(secret), "{text}");
    }

    #[tokio::test]
    async fn search_does_not_fall_back_on_a_caller_or_configuration_fault() {
        let (_t, cfg) = corpus();
        let fake = FakeWiki::start().await;
        let wiki = fake.wiki();
        for status in [400, 401, 404, 429, 302] {
            fake.set_reply(Reply::Status(status));
            let e = wiki.search(&cfg, &filter("traefik")).await.unwrap_err();
            assert!(matches!(e, HlError::Wiki { .. }), "status {status}: {e:?}");
        }
        fake.set_reply(Reply::JsonRpcError(-32602, "field not indexed".into()));
        let (k, ..) = wiki_err(wiki.search(&cfg, &filter("traefik")).await.unwrap_err());
        assert_eq!(k, WikiKind::BadQuery);
    }

    #[tokio::test]
    async fn a_working_wiki_answer_is_not_marked_degraded() {
        let (_t, cfg) = corpus();
        let fake = FakeWiki::start().await;
        fake.set_reply(fake::rows(&[("changes/2026-06-01-traefik.md", 0.7, "x")]));
        let r = fake.wiki().search(&cfg, &filter("traefik")).await.unwrap();
        assert!(r.degraded.is_none());
        assert_eq!(r.hits[0].score, Some(0.7));
        let v = serde_json::to_value(&r).unwrap();
        assert!(v.get("degraded").is_none(), "{v}");
    }

    // ── envelopes ─────────────────────────────────────────────────────────

    #[test]
    fn envelopes_carry_kind_status_and_message() {
        let e = wiki_error(WikiKind::RateLimited, Some(429), "slow down", None);
        let b = crate::error::envelope(&e);
        assert_eq!(b["error"], "wiki");
        assert_eq!(b["kind"], "rate_limited");
        assert_eq!(b["status"], 429);
        assert_eq!(b["message"], "slow down");
        let e = wiki_error(WikiKind::BadQuery, None, "no", None);
        assert!(crate::error::envelope(&e).get("status").is_none());
    }

    #[test]
    fn a_message_is_cut_on_a_character_boundary() {
        let e = wiki_error(WikiKind::Server, None, "é".repeat(600), None);
        match e {
            HlError::Wiki { message, .. } => {
                assert!(message.len() <= MAX_WIKI_MESSAGE);
                assert!(message.chars().all(|c| c == 'é'));
            }
            other => panic!("{other:?}"),
        }
    }

    // ── configuration ─────────────────────────────────────────────────────

    fn parts(url: Option<&str>, token: Option<&str>) -> std::result::Result<Setup, ConfigError> {
        WikiSearch::from_parts(url.map(str::to_string), token.map(str::to_string))
    }

    #[test]
    fn configuration_is_all_or_nothing() {
        match parts(None, None).unwrap() {
            Setup::Disabled { missing } => assert_eq!(missing, vec![URL_VAR, TOKEN_VAR]),
            Setup::Enabled(_) => panic!("enabled"),
        }
        match parts(Some("https://wiki.example.org"), None).unwrap() {
            Setup::Disabled { missing } => assert_eq!(missing, vec![TOKEN_VAR]),
            Setup::Enabled(_) => panic!("enabled"),
        }
        match parts(None, Some("t")).unwrap() {
            Setup::Disabled { missing } => assert_eq!(missing, vec![URL_VAR]),
            Setup::Enabled(_) => panic!("enabled"),
        }
        // Blank is unset.
        match parts(Some("  "), Some("\n")).unwrap() {
            Setup::Disabled { missing } => assert_eq!(missing, vec![URL_VAR, TOKEN_VAR]),
            Setup::Enabled(_) => panic!("enabled"),
        }
        match parts(Some(" https://wiki.example.org/ "), Some("t")).unwrap() {
            Setup::Enabled(w) => assert_eq!(w.endpoint, "https://wiki.example.org/mcp"),
            Setup::Disabled { .. } => panic!("disabled"),
        }
    }

    #[test]
    fn an_invalid_value_is_an_error_that_never_repeats_it() {
        for url in [
            "not a url",
            "ftp://wiki.example.org",
            "https://user:pw@wiki.example.org",
            "https://wiki.example.org/?q=1",
            "https://wiki.example.org/#f",
        ] {
            let e = match parts(Some(url), Some("t")) {
                Err(e) => e,
                Ok(_) => panic!("{url} accepted"),
            };
            assert!(matches!(e, ConfigError::Url { .. }), "{url}");
            assert!(!e.to_string().contains("pw"), "{e}");
        }
        let e = match parts(Some("https://wiki.example.org"), Some("bad\u{1}token")) {
            Err(e) => e,
            Ok(_) => panic!("accepted"),
        };
        assert!(matches!(e, ConfigError::Token(_)));
        assert!(!e.to_string().contains("bad"), "{e}");
    }

    /// A lookup over `pairs`, as the environment would answer it.
    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    fn no_file(_: &str) -> std::io::Result<String> {
        Err(std::io::Error::new(std::io::ErrorKind::NotFound, "none"))
    }

    #[test]
    fn the_token_comes_from_the_variable_or_its_file() {
        const URL: &str = "https://wiki.example.org";
        let file_var = format!("{TOKEN_VAR}_FILE");
        let enabled = |s: Setup| matches!(s, Setup::Enabled(_));
        assert!(enabled(
            WikiSearch::from_lookup(env(&[(URL_VAR, URL), (TOKEN_VAR, "tok")]), no_file).unwrap()
        ));
        // `_FILE`, whose content is trimmed.
        assert!(enabled(
            WikiSearch::from_lookup(
                env(&[(URL_VAR, URL), (&file_var, "/run/secrets/wiki")]),
                |p| {
                    assert_eq!(p, "/run/secrets/wiki");
                    Ok("file-token\n".to_string())
                }
            )
            .unwrap()
        ));
        // Both set is an error.
        let e = WikiSearch::from_lookup(
            env(&[
                (URL_VAR, URL),
                (TOKEN_VAR, "tok"),
                (&file_var, "/run/secrets/wiki"),
            ]),
            |_| Ok("x".into()),
        )
        .err()
        .expect("both set");
        assert!(matches!(e, SetupError::Token(_)), "{e}");
        // An unreadable file is an error, not a disabled search.
        assert!(
            WikiSearch::from_lookup(env(&[(URL_VAR, URL), (&file_var, "/nonexistent")]), no_file)
                .is_err()
        );
        // Neither set is disabled, naming both.
        match WikiSearch::from_lookup(env(&[]), no_file).unwrap() {
            Setup::Disabled { missing } => assert_eq!(missing, vec![URL_VAR, TOKEN_VAR]),
            Setup::Enabled(_) => panic!("enabled"),
        }
    }
}
