//! `homelab-ctl-mcp` — MCP server exposing the v1 `hl-core` tool surface.
//!
//! # Auth
//! Every request must carry `Authorization: Bearer <MCP_AUTH_TOKEN>`. The
//! token is read from the environment at startup; the server refuses to start
//! if the variable is absent.  A Tower middleware layer performs the check
//! before any request reaches the MCP service.
//!
//! # v2 placeholders
//! When `homelab_compose` (v2) is added, plug in:
//!
//! - a per-operation `auth_policy` table (OTP vs write-window vs open)
//! - a single-use OTP verifier (TOTP + consumed-set stored in the shared
//!   state struct)
//! - a sliding write-window `Arc<Mutex<Option<Instant>>>` that tracks when
//!   the last OTP was accepted and gates subsequent write ops without
//!   re-prompting within the window
//!
//! None of those fields are added here — they would be dead code under
//! `-D warnings` until the compose tool exists.

use std::sync::Arc;

use anyhow::{Context, bail};
use axum::{Router, http::StatusCode, middleware, response::IntoResponse};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::info;

use rmcp::{
    Json,
    handler::server::wrapper::Parameters,
    schemars,
    schemars::{JsonSchema, Schema, SchemaGenerator},
    tool, tool_router,
    transport::{
        StreamableHttpServerConfig, StreamableHttpService,
        streamable_http_server::session::local::LocalSessionManager,
    },
};

use hl_core::{
    HlError,
    changelog::{
        ChangelogAddParams, ChangelogFilter, changelog_add, changelog_list, changelog_show,
    },
    compose_read::{ComposeTarget, compose_read},
    config::Config,
    discovery,
    git::GitRepo,
    gitea::HttpGiteaClient,
    inventory::Inventory,
    logs::logs,
    ssh::{SshRunner, SystemSshRunner},
};

// ---------------------------------------------------------------------------
// Output wrapper
// ---------------------------------------------------------------------------

/// Newtype wrapping `serde_json::Value` with a JSON Schema that declares
/// `type: object` (required by the MCP spec for tool `outputSchema`).
/// All tool handlers return `Json<ToolOutput>`.
#[derive(serde::Serialize)]
struct ToolOutput(Value);

impl JsonSchema for ToolOutput {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ToolOutput".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        serde_json::json!({
            "type": "object",
            "additionalProperties": true
        })
        .try_into()
        .expect("static schema is valid")
    }
}

impl ToolOutput {
    fn ok(v: Value) -> Self {
        Self(v)
    }
    fn err(e: &HlError) -> Self {
        Self(err_json(e))
    }
}

// ---------------------------------------------------------------------------
// Shared server state
// ---------------------------------------------------------------------------

/// Shared state carried by every tool handler.
///
/// `Config` is cheaply cloneable (Arc-wrapped strings / PathBufs).
/// `SystemSshRunner` holds only ssh option data, also cheap to clone.
/// The struct itself must be `Clone` because rmcp clones the service struct
/// for each request.
#[derive(Clone)]
struct HomelabServer {
    cfg: Arc<Config>,
    runner: Arc<SystemSshRunner>,
}

impl HomelabServer {
    fn new(cfg: Config) -> Self {
        let runner = SystemSshRunner::new(cfg.ssh_opts());
        Self {
            cfg: Arc::new(cfg),
            runner: Arc::new(runner),
        }
    }
}

// ---------------------------------------------------------------------------
// Error helper
// ---------------------------------------------------------------------------

/// Map an [`HlError`] to a structured JSON error body matching TOOLS.md.
fn err_json(e: &HlError) -> Value {
    match e {
        HlError::NotFound { message } => json!({
            "error": "not_found",
            "message": message,
        }),
        HlError::Ambiguous {
            message,
            candidates,
        } => json!({
            "error": "ambiguous",
            "message": message,
            "candidates": candidates,
        }),
        HlError::Unreachable { node, message } => json!({
            "error": "unreachable",
            "node": node,
            "message": message,
        }),
        HlError::WriteLocked => json!({
            "error": "write_locked",
            "message": "write window is locked — obtain an OTP first",
        }),
        HlError::InvalidOtp => json!({
            "error": "invalid_otp",
            "message": "OTP rejected or already consumed",
        }),
        HlError::ReasonRequired => json!({
            "error": "reason_required",
            "message": "a reason must be supplied for this operation",
        }),
        HlError::Schema { field, message } => json!({
            "error": "schema",
            "field": field,
            "message": message,
        }),
        HlError::UnknownNode { node } => json!({
            "error": "unknown_node",
            "node": node,
        }),
        HlError::Locked { message } => json!({
            "error": "locked",
            "message": message,
        }),
        HlError::Gitea(msg) => json!({
            "error": "gitea",
            "message": msg,
        }),
        HlError::Git(msg) => json!({
            "error": "git",
            "message": msg,
        }),
        HlError::Config(msg) => json!({
            "error": "config",
            "message": msg,
        }),
        HlError::Ssh(ssh_err) => json!({
            "error": "ssh",
            "message": ssh_err.to_string(),
        }),
        HlError::Io(io_err) => json!({
            "error": "io",
            "message": io_err.to_string(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Input parameter structs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct WhichParams {
    /// Service name to locate.
    service: String,
    /// Restrict search to this node (optional).
    #[serde(default)]
    node: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct StatusParams {
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Filter containers whose name contains this substring (optional).
    #[serde(default, rename = "match")]
    match_name: Option<String>,
    /// Include stopped containers (passes -a to docker ps).
    #[serde(default)]
    all: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct NodesParams {
    /// Restrict to a single node by name (optional).
    #[serde(default)]
    node: Option<String>,
    /// Exclude disabled nodes when true.
    #[serde(default)]
    enabled_only: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct LogsParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Number of log lines to fetch (default 200).
    #[serde(default = "default_tail")]
    tail: u32,
    /// Only show logs since this duration/timestamp (docker logs --since format, optional).
    #[serde(default)]
    since: Option<String>,
}

fn default_tail() -> u32 {
    200
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ComposeReadParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Extract `services.<name>` block (optional, mutually exclusive with other targets).
    #[serde(default)]
    service_block: Option<String>,
    /// Extract `networks.<name>` block (optional).
    #[serde(default)]
    network: Option<String>,
    /// Extract `volumes.<name>` block (optional).
    #[serde(default)]
    volume: Option<String>,
    /// Extract any top-level YAML key block (optional).
    #[serde(default)]
    block: Option<String>,
    /// Extract line range "A-B" inclusive 1-indexed (optional).
    #[serde(default)]
    lines: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ChangelogListParams {
    /// Only entries for this node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Only entries with this tag (optional).
    #[serde(default)]
    tag: Option<String>,
    /// Only entries referencing this issue number (optional).
    #[serde(default)]
    issue: Option<u64>,
    /// Only entries with date >= YYYY-MM-DD (optional).
    #[serde(default)]
    since: Option<String>,
    /// Only entries whose summary contains this substring (optional).
    #[serde(default, rename = "match")]
    match_text: Option<String>,
    /// Cap results to at most N entries (optional).
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ChangelogShowParams {
    /// Slug (stem) or substring of the changelog entry filename.
    file: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ChangelogAddParams_ {
    /// One-line summary (required).
    summary: String,
    /// Node(s) affected (optional).
    #[serde(default)]
    nodes: Vec<String>,
    /// Tag(s) (optional).
    #[serde(default)]
    tags: Vec<String>,
    /// Issue number(s) (optional).
    #[serde(default)]
    issues: Vec<u64>,
    /// Markdown body text (optional).
    #[serde(default)]
    body: Option<String>,
    /// Override entry date YYYY-MM-DD (optional, defaults to today).
    #[serde(default)]
    date: Option<String>,
}

// ---------------------------------------------------------------------------
// Tool implementations
// ---------------------------------------------------------------------------

#[tool_router(server_handler)]
impl HomelabServer {
    #[tool(
        name = "homelab_which",
        description = "Discover which node a service runs on and return its container state."
    )]
    async fn homelab_which(&self, Parameters(p): Parameters<WhichParams>) -> Json<ToolOutput> {
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        match discovery::which(runner, &inv, &self.cfg, &p.service, p.node.as_deref()).await {
            Ok(v) => Json(ToolOutput::ok(
                serde_json::to_value(v).unwrap_or_else(|_| json!({})),
            )),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_status",
        description = "Query container status across nodes. Returns running/stopped containers per node."
    )]
    async fn homelab_status(&self, Parameters(p): Parameters<StatusParams>) -> Json<ToolOutput> {
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        let result = discovery::status(
            runner,
            &inv,
            &self.cfg,
            p.node.as_deref(),
            p.match_name.as_deref(),
            p.all,
        )
        .await;
        Json(ToolOutput::ok(
            serde_json::to_value(result).unwrap_or_else(|_| json!({})),
        ))
    }

    #[tool(
        name = "homelab_nodes",
        description = "List nodes from the inventory with their SSH, Docker, and role metadata."
    )]
    async fn homelab_nodes(&self, Parameters(p): Parameters<NodesParams>) -> Json<ToolOutput> {
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let mut result = inv.as_nodes_result(p.enabled_only);
        if let Some(ref name) = p.node {
            result.nodes.retain(|n| &n.name == name);
        }
        Json(ToolOutput::ok(
            serde_json::to_value(result).unwrap_or_else(|_| json!({})),
        ))
    }

    #[tool(
        name = "homelab_logs",
        description = "Fetch recent log lines from a service's container over SSH."
    )]
    async fn homelab_logs(&self, Parameters(p): Parameters<LogsParams>) -> Json<ToolOutput> {
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        match logs(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            p.tail,
            p.since.as_deref(),
        )
        .await
        {
            Ok(v) => Json(ToolOutput::ok(
                serde_json::to_value(v).unwrap_or_else(|_| json!({})),
            )),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_compose_read",
        description = "Read a service's compose file (or a portion of it) over SSH."
    )]
    async fn homelab_compose_read(
        &self,
        Parameters(p): Parameters<ComposeReadParams>,
    ) -> Json<ToolOutput> {
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let target =
            match build_compose_target(p.service_block, p.network, p.volume, p.block, p.lines) {
                Ok(t) => t,
                Err(e) => return Json(ToolOutput::err(&e)),
            };
        let runner: &dyn SshRunner = self.runner.as_ref();
        match compose_read(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            target,
        )
        .await
        {
            Ok(v) => Json(ToolOutput::ok(
                serde_json::to_value(v).unwrap_or_else(|_| json!({})),
            )),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_changelog_list",
        description = "List changelog entries, newest first, with optional filters."
    )]
    async fn homelab_changelog_list(
        &self,
        Parameters(p): Parameters<ChangelogListParams>,
    ) -> Json<ToolOutput> {
        let filter = ChangelogFilter {
            node: p.node,
            tag: p.tag,
            issue: p.issue,
            since: p.since,
            match_text: p.match_text,
            limit: p.limit,
        };
        match changelog_list(&self.cfg, &filter) {
            Ok(v) => Json(ToolOutput::ok(
                serde_json::to_value(v).unwrap_or_else(|_| json!({})),
            )),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_changelog_show",
        description = "Return the raw Markdown content of a single changelog entry by slug or substring."
    )]
    async fn homelab_changelog_show(
        &self,
        Parameters(p): Parameters<ChangelogShowParams>,
    ) -> Json<ToolOutput> {
        match changelog_show(&self.cfg, &p.file) {
            Ok(content) => Json(ToolOutput::ok(json!({ "content": content }))),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_changelog_add",
        description = "Write and land a new changelog entry via a Gitea PR. Requires GITEA_* env vars."
    )]
    async fn homelab_changelog_add(
        &self,
        Parameters(p): Parameters<ChangelogAddParams_>,
    ) -> Json<ToolOutput> {
        let gitea_cfg = match self.cfg.require_gitea() {
            Ok(g) => g.clone(),
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let git = GitRepo::new(&self.cfg.data_root);
        let gitea_client = match HttpGiteaClient::new(gitea_cfg) {
            Ok(c) => c,
            Err(e) => {
                return Json(ToolOutput::ok(json!({
                    "error": "gitea",
                    "message": e.to_string(),
                })));
            }
        };
        let params = ChangelogAddParams {
            summary: p.summary,
            nodes: p.nodes,
            tags: p.tags,
            issues: p.issues,
            body: p.body,
            date: p.date,
        };
        match changelog_add(&self.cfg, &inv, &git, &gitea_client, params).await {
            Ok(v) => Json(ToolOutput::ok(
                serde_json::to_value(v).unwrap_or_else(|_| json!({})),
            )),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }
}

// ---------------------------------------------------------------------------
// Compose target helper
// ---------------------------------------------------------------------------

fn build_compose_target(
    service_block: Option<String>,
    network: Option<String>,
    volume: Option<String>,
    block: Option<String>,
    lines: Option<String>,
) -> hl_core::Result<ComposeTarget> {
    if let Some(name) = service_block {
        return Ok(ComposeTarget::ServiceBlock(name));
    }
    if let Some(name) = network {
        return Ok(ComposeTarget::Network(name));
    }
    if let Some(name) = volume {
        return Ok(ComposeTarget::Volume(name));
    }
    if let Some(name) = block {
        return Ok(ComposeTarget::Block(name));
    }
    if let Some(range) = lines {
        let (a, b) = parse_line_range(&range)?;
        return Ok(ComposeTarget::Lines(a, b));
    }
    Ok(ComposeTarget::Whole)
}

fn parse_line_range(s: &str) -> hl_core::Result<(u32, u32)> {
    let parts: Vec<&str> = s.splitn(2, '-').collect();
    if parts.len() != 2 {
        return Err(HlError::Schema {
            field: "lines".into(),
            message: format!("must be A-B (e.g. 1-20); got: {s:?}"),
        });
    }
    let a: u32 = parts[0].parse().map_err(|_| HlError::Schema {
        field: "lines".into(),
        message: format!("invalid start line {:?}", parts[0]),
    })?;
    let b: u32 = parts[1].parse().map_err(|_| HlError::Schema {
        field: "lines".into(),
        message: format!("invalid end line {:?}", parts[1]),
    })?;
    Ok((a, b))
}

// ---------------------------------------------------------------------------
// Auth middleware
// ---------------------------------------------------------------------------

async fn auth_middleware(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
    token: Arc<String>,
) -> impl IntoResponse {
    let expected = format!("Bearer {token}");
    let auth_header = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    if auth_header != Some(expected.as_str()) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Tracing setup — reads RUST_LOG from env.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Load config.
    let cfg = Config::from_env().context("failed to load configuration from environment")?;

    // Require auth token — never start unauthenticated.
    let mcp_token = std::env::var("MCP_AUTH_TOKEN").unwrap_or_default();
    if mcp_token.is_empty() {
        bail!("MCP_AUTH_TOKEN is required but not set — refusing to start unauthenticated");
    }
    let mcp_token = Arc::new(mcp_token);

    // Bind address.
    let bind_addr = std::env::var("MCP_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string());

    // Build shared server state.
    let server = HomelabServer::new(cfg);

    // Count registered tools for logging.
    let tool_count = HomelabServer::tool_router().list_all().len();

    // Build the StreamableHttpService.
    // We use disable_allowed_hosts because we run behind a proxy/network and
    // want to accept connections from any Host header value; the bearer token
    // provides the actual auth gate.
    let session_manager = Arc::new(LocalSessionManager::default());
    let http_service = StreamableHttpService::new(
        move || Ok(server.clone()),
        session_manager,
        StreamableHttpServerConfig::default().disable_allowed_hosts(),
    );

    // Wrap with auth middleware.
    let token_for_middleware = mcp_token.clone();
    let app = Router::new()
        .fallback_service(http_service)
        .layer(middleware::from_fn(move |req, next| {
            let token = token_for_middleware.clone();
            auth_middleware(req, next, token)
        }));

    // Bind and serve.
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind to {bind_addr}"))?;

    info!(
        addr = %bind_addr,
        tools = tool_count,
        "homelab-ctl-mcp started",
    );

    axum::serve(listener, app).await.context("server error")?;

    Ok(())
}
