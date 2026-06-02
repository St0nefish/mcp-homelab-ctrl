use hl_core::{
    Config, CoreError,
    changelog::{self, AddEntry, ListFilters},
    exec::SshExecutor,
    ops,
    ops::compose_read::ComposeTarget,
};
use rmcp::{
    ErrorData as McpError, ServerHandler,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content, ServerCapabilities, ServerInfo},
    schemars, tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Parameter structs — one per tool, doc-comments become schema descriptions
// ---------------------------------------------------------------------------

/// Parameters for homelab_nodes
#[derive(Debug, Deserialize, JsonSchema)]
pub struct NodesParams {
    /// Filter to a single node by exact name. Optional.
    pub node: Option<String>,
    /// If true, return only enabled nodes (enabled: true in inventory). Default false.
    #[serde(default)]
    pub enabled_only: bool,
}

/// Parameters for homelab_which
#[derive(Debug, Deserialize, JsonSchema)]
pub struct WhichParams {
    /// Service name or substring to search for across all nodes.
    pub service: String,
    /// Restrict the search to a single node by name. Optional.
    pub node: Option<String>,
}

/// Parameters for homelab_status
#[derive(Debug, Deserialize, JsonSchema)]
pub struct StatusParams {
    /// Restrict to a single node. Optional.
    pub node: Option<String>,
    /// Filter containers by name substring. Optional.
    #[serde(rename = "match")]
    pub match_filter: Option<String>,
    /// Include stopped containers. Default false.
    #[serde(default)]
    pub all: bool,
}

/// Parameters for homelab_logs
#[derive(Debug, Deserialize, JsonSchema)]
pub struct LogsParams {
    /// Service name (required).
    pub service: String,
    /// Restrict to a single node. Optional.
    pub node: Option<String>,
    /// Number of tail lines. Default 200; hard-capped server-side.
    pub tail: Option<u32>,
    /// Show logs since duration, e.g. "10m" or "2h". Optional.
    pub since: Option<String>,
}

/// Parameters for homelab_compose_read
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ComposeReadParams {
    /// Service name (used to derive compose path). Required unless `path` is given.
    pub service: String,
    /// Restrict to a single node. Optional.
    pub node: Option<String>,
    /// Explicit compose file path on the node, overriding service-derived path. Optional.
    pub path: Option<String>,
    /// Named service block under `services:` to extract. Optional.
    pub service_block: Option<String>,
    /// Named network block under `networks:` to extract. Optional.
    pub network: Option<String>,
    /// Named volume block under `volumes:` to extract. Optional.
    pub volume: Option<String>,
    /// Top-level key to extract (e.g. `services`, `networks`, `volumes`). Optional.
    pub block: Option<String>,
    /// Raw line range to extract, e.g. `"40-60"`. Optional.
    pub lines: Option<String>,
}

/// Parameters for homelab_changelog_list
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChangelogListParams {
    /// Filter by node name. Optional.
    pub node: Option<String>,
    /// Filter by tag. Optional.
    pub tag: Option<String>,
    /// Filter by issue number. Optional.
    pub issue: Option<u64>,
    /// Show entries since this date (YYYY-MM-DD). Optional.
    pub since: Option<String>,
    /// Full-text filter on summary or body. Optional.
    #[serde(rename = "match")]
    pub match_text: Option<String>,
    /// Maximum number of entries to return. Optional.
    pub limit: Option<usize>,
}

/// Parameters for homelab_changelog_show
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChangelogShowParams {
    /// File path or entry id of the changelog entry to show.
    pub file: String,
}

/// Parameters for homelab_changelog_add
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChangelogAddParams {
    /// One-line summary of the change (required).
    pub summary: String,
    /// Node names affected by this change (validated against inventory). Optional.
    #[serde(default)]
    pub nodes: Vec<String>,
    /// Tags for categorisation. Optional.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Issue / PR numbers this change relates to. Optional.
    #[serde(default)]
    pub issues: Vec<u64>,
    /// Optional markdown body for additional context.
    pub body: Option<String>,
    /// Entry date (YYYY-MM-DD). Defaults to today.
    pub date: Option<String>,
}

// ---------------------------------------------------------------------------
// Server struct
// ---------------------------------------------------------------------------

/// The homelab-ctl MCP server — all 8 tools backed by hl-core functions.
#[derive(Debug, Clone)]
pub struct HomelabMcpServer {
    cfg: Config,
}

impl HomelabMcpServer {
    pub fn new(cfg: Config) -> Self {
        Self { cfg }
    }
}

// ---------------------------------------------------------------------------
// Tool implementations
// ---------------------------------------------------------------------------

#[tool_router]
impl HomelabMcpServer {
    /// Return nodes from the static inventory (no SSH required).
    ///
    /// Supports optional filtering by name or enabled status.
    #[tool(description = "Return nodes from the static inventory. No SSH required.")]
    async fn homelab_nodes(
        &self,
        params: Parameters<NodesParams>,
    ) -> Result<CallToolResult, McpError> {
        let Parameters(p) = params;
        let resp = hl_core::nodes(&self.cfg, p.node.as_deref(), p.enabled_only)
            .await
            .map_err(core_err_to_mcp)?;
        ok_json(&resp)
    }

    /// Locate a service across nodes by name or substring match.
    #[tool(description = "Locate a service across nodes by name or substring match.")]
    async fn homelab_which(
        &self,
        params: Parameters<WhichParams>,
    ) -> Result<CallToolResult, McpError> {
        let Parameters(p) = params;
        let exec = SshExecutor;
        let resp = ops::which::which(&exec, &self.cfg, &p.service, p.node.as_deref())
            .await
            .map_err(core_err_to_mcp)?;
        ok_json(&resp)
    }

    /// Multi-node container listing (docker ps on each node over SSH).
    #[tool(description = "Multi-node container listing via docker ps over SSH.")]
    async fn homelab_status(
        &self,
        params: Parameters<StatusParams>,
    ) -> Result<CallToolResult, McpError> {
        let Parameters(p) = params;
        let exec = SshExecutor;
        let resp = ops::status::status(
            &exec,
            &self.cfg,
            p.node.as_deref(),
            p.match_filter.as_deref(),
            p.all,
        )
        .await
        .map_err(core_err_to_mcp)?;
        ok_json(&resp)
    }

    /// Tail container logs for a service.
    #[tool(description = "Tail container logs for a service over SSH.")]
    async fn homelab_logs(
        &self,
        params: Parameters<LogsParams>,
    ) -> Result<CallToolResult, McpError> {
        let Parameters(p) = params;
        let exec = SshExecutor;
        let resp = ops::logs::logs(
            &exec,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            p.tail,
            p.since.as_deref(),
        )
        .await
        .map_err(core_err_to_mcp)?;
        ok_json(&resp)
    }

    /// Read a compose file from a node (refuses .env files).
    #[tool(description = "Read a compose file from a node. Refuses .env files.")]
    async fn homelab_compose_read(
        &self,
        params: Parameters<ComposeReadParams>,
    ) -> Result<CallToolResult, McpError> {
        let Parameters(p) = params;
        // At most one target selector may be specified.
        let selector_count = [
            p.service_block.is_some(),
            p.network.is_some(),
            p.volume.is_some(),
            p.block.is_some(),
            p.lines.is_some(),
        ]
        .iter()
        .filter(|&&x| x)
        .count();
        if selector_count > 1 {
            return Err(core_err_to_mcp(CoreError::Schema(
                "at most one of --service-block/--network/--volume/--block/--lines".into(),
            )));
        }
        let target: Option<ComposeTarget<'_>> = p
            .service_block
            .as_deref()
            .map(ComposeTarget::ServiceBlock)
            .or_else(|| p.network.as_deref().map(ComposeTarget::Network))
            .or_else(|| p.volume.as_deref().map(ComposeTarget::Volume))
            .or_else(|| p.block.as_deref().map(ComposeTarget::Block))
            .or_else(|| p.lines.as_deref().map(ComposeTarget::Lines));
        let exec = SshExecutor;
        let resp = ops::compose_read::compose_read(
            &exec,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            p.path.as_deref(),
            target,
        )
        .await
        .map_err(core_err_to_mcp)?;
        ok_json(&resp)
    }

    /// List changelog entries with optional filters.
    #[tool(description = "List changelog entries with optional filters.")]
    async fn homelab_changelog_list(
        &self,
        params: Parameters<ChangelogListParams>,
    ) -> Result<CallToolResult, McpError> {
        let Parameters(p) = params;
        let filters = ListFilters {
            node: p.node.as_deref(),
            tag: p.tag.as_deref(),
            issue: p.issue,
            since: p.since.as_deref(),
            match_text: p.match_text.as_deref(),
            limit: p.limit,
        };
        let resp = changelog::list(&self.cfg, filters)
            .await
            .map_err(core_err_to_mcp)?;
        ok_json(&resp)
    }

    /// Show a single changelog entry.
    #[tool(description = "Show a single changelog entry by file path or id.")]
    async fn homelab_changelog_show(
        &self,
        params: Parameters<ChangelogShowParams>,
    ) -> Result<CallToolResult, McpError> {
        let Parameters(p) = params;
        let resp = changelog::show(&self.cfg, &p.file)
            .await
            .map_err(core_err_to_mcp)?;
        ok_json(&resp)
    }

    /// Validate, write, commit, and land a changelog entry.
    #[tool(
        description = "Validate, write, commit, and land a changelog entry into the homelab-admin repo."
    )]
    async fn homelab_changelog_add(
        &self,
        params: Parameters<ChangelogAddParams>,
    ) -> Result<CallToolResult, McpError> {
        let Parameters(p) = params;
        let entry = AddEntry {
            summary: &p.summary,
            nodes: &p.nodes,
            tags: &p.tags,
            issues: &p.issues,
            body: p.body.as_deref(),
            date: p.date.as_deref(),
        };
        let resp = changelog::add(&self.cfg, entry)
            .await
            .map_err(core_err_to_mcp)?;
        ok_json(&resp)
    }
}

#[tool_handler]
impl ServerHandler for HomelabMcpServer {
    fn get_info(&self) -> ServerInfo {
        let mut info = ServerInfo::default();
        info.instructions = Some(
            "homelab-ctl MCP server — control plane for the homelab. \
             Provides node inventory, service discovery, status, logs, \
             compose inspection, and changelog management."
                .into(),
        );
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Serialize a value to a JSON `CallToolResult`.
fn ok_json<T: Serialize>(v: &T) -> Result<CallToolResult, McpError> {
    let s = serde_json::to_string_pretty(v).map_err(|e| McpError {
        code: rmcp::model::ErrorCode::INTERNAL_ERROR,
        message: format!("JSON serialization failed: {e}").into(),
        data: None,
    })?;
    Ok(CallToolResult::success(vec![Content::text(s)]))
}

/// Convert a `CoreError` into an MCP `ErrorData`.
///
/// `NotImplemented` returns a method-not-found-style error code with structured
/// data so agents can detect and surface it clearly.
fn core_err_to_mcp(e: CoreError) -> McpError {
    match &e {
        CoreError::NotImplemented(name) => McpError {
            code: rmcp::model::ErrorCode(-32601),
            message: format!("not_implemented: '{name}' is not yet available (Phase 2)").into(),
            data: Some(serde_json::json!({
                "error": "not_implemented",
                "tool": name,
                "message": "This tool will be available in Phase 2."
            })),
        },
        CoreError::NotFound(s) => mcp_err("not_found", s.clone()),
        CoreError::UnknownNode(s) => mcp_err("unknown_node", s.clone()),
        CoreError::Ambiguous { candidates } => mcp_err("ambiguous", candidates.join(", ")),
        CoreError::Unreachable { node } => mcp_err("unreachable", node.clone()),
        CoreError::Schema(s) => mcp_err("schema", s.clone()),
        _ => mcp_err("internal_error", e.to_string()),
    }
}

fn mcp_err(code: &str, msg: String) -> McpError {
    McpError {
        code: rmcp::model::ErrorCode::INTERNAL_ERROR,
        message: format!("{code}: {msg}").into(),
        data: Some(serde_json::json!({ "error": code, "message": msg })),
    }
}
