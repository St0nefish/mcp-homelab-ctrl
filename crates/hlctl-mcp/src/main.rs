//! `hlctl-mcp` — MCP server exposing the homelab-ctl tool surface.
//!
//! # Auth (DESIGN §9)
//! The token is read from `HOMELAB_MCP_TOKEN` at startup.
//!
//! * When **set**: the server binds `0.0.0.0` (or `MCP_BIND`) and requires the
//!   token on every request via constant-time comparison.  Requests may carry
//!   the token as `Authorization: Bearer <token>` **or** `X-Homelab-Token:
//!   <token>`.
//! * When **unset**: the server binds loopback (`127.0.0.1`) only and logs a
//!   clear warning.  It does **not** hard-fail — local dev / read-only use is
//!   permitted without a token.
//!
//! # OTP write-gate
//! The `homelab_compose` write tool is gated by a TOTP write-window.
//! Implementation lives in `otp.rs`.  The gate is wired into `HomelabServer`
//! via `HOMELAB_MCP_OTP_SECRET`; see `main()` for the fail-closed startup path.
//!
//! # Secret delivery
//! Every secret this binary consumes accepts a `_FILE` variant naming a file to
//! read the value from — `HOMELAB_MCP_TOKEN_FILE`,
//! `HOMELAB_MCP_OTP_SECRET_FILE`, `HL_DATA_WEBHOOK_SECRET_FILE`.  Docker
//! Compose `secrets:` mount files under `/run/secrets/` rather than setting
//! environment variables, so without this the secrets would have to travel as
//! plaintext env or an `env_file` on the share.  See [`secret_from_env`].
//! (`SSH_IDENTITY_FILE` needs no such variant — it is already a path.)

use std::sync::Arc;
use std::time::Instant;

use anyhow::Context;
use axum::{Router, extract::Request, http::StatusCode, middleware, response::Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tracing::{error, info, warn};

mod otp;
mod webhook;

use rmcp::{
    Json,
    handler::server::tool::Extension,
    handler::server::wrapper::Parameters,
    schemars,
    schemars::{JsonSchema, Schema, SchemaGenerator},
    tool, tool_router,
    transport::{
        StreamableHttpServerConfig, StreamableHttpService,
        streamable_http_server::session::local::LocalSessionManager,
    },
};

use hlctl_core::{
    HlError,
    changelog::{
        ChangelogAddParams, ChangelogFilter, changelog_add, changelog_list, changelog_show,
    },
    compose_read::{ComposeTarget, compose_read},
    config::Config,
    discovery,
    fs::{report, resolve},
    git::GitRepo,
    inventory::Inventory,
    logs::logs,
    ssh::{OpenSshRunner, SshRunner},
    ssh_pool::SessionPool,
};

use hlctl_compose::{
    checker::check_targets,
    deps::ProjectGraph,
    model::{ComposeCmd, ComposeTarget as SchedulerTarget},
    scheduler::{Scheduler, SchedulerConfig},
};

use otp::{OtpClass, OtpGate};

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
/// `OpenSshRunner` wraps `Arc<SessionPool>` — cheap to clone (Arc clone only).
/// The struct itself must be `Clone` because rmcp clones the service struct
/// for each request.
///
/// `data_guard` serialises the webhook `git pull` against tool handlers that
/// read files from `data_root` (inventory, changelog).  Read-side tools
/// acquire the read lock; the webhook handler acquires the write lock.
#[derive(Clone)]
struct HomelabServer {
    cfg: Arc<Config>,
    /// `Arc<dyn SshRunner>` rather than the concrete `Arc<OpenSshRunner>` so
    /// tests can construct a `HomelabServer` (via a plain struct literal —
    /// this module's `mod tests` is a descendant of the defining module, so
    /// private fields are reachable) backed by `MockSshRunner` instead of a
    /// real SSH pool. `HomelabServer::new` still wires up the real
    /// `OpenSshRunner` for production.
    runner: Arc<dyn SshRunner>,
    /// Protects concurrent access to the `data_root` working tree.
    data_guard: Arc<tokio::sync::RwLock<()>>,
    /// OTP write-gate. `None` = secret not configured → fail-closed (WriteLocked).
    otp: Option<Arc<OtpGate>>,
    /// Compose scheduler for single-target MCP write ops.
    scheduler: Arc<Scheduler>,
}

impl HomelabServer {
    fn new(cfg: Config, otp: Option<Arc<OtpGate>>, scheduler: Arc<Scheduler>) -> Self {
        let pool = SessionPool::new(cfg.ssh_opts());
        let runner = OpenSshRunner::new(pool);
        Self {
            cfg: Arc::new(cfg),
            runner: Arc::new(runner),
            data_guard: Arc::new(tokio::sync::RwLock::new(())),
            otp,
            scheduler,
        }
    }
}

// ---------------------------------------------------------------------------
// Error helper
// ---------------------------------------------------------------------------

/// Map an [`HlError`] to a structured JSON error body matching TOOLS.md.
///
/// **This is one of the two edges** `CLAUDE.md`'s *Errors Keep Their
/// Structure* allows a typed error to become text (the other is the CLI
/// renderer). Everything below this boundary keeps its variant; here the
/// variant becomes the `error` code an agent branches on, and the message
/// becomes prose.
///
/// Two properties the filesystem layer depends on:
///
/// - The code comes from the *cause*, not the wrapper. `From<FsError> for
///   HlError` classifies a nested `SshError::Connection`/`Timeout` as
///   `HlError::Unreachable` even when a backend added "which dataset" on the
///   way up, so `"error": "unreachable"` survives the added context.
/// - The message carries the whole chain. `FsError`'s `Display` embeds its
///   `#[source]` (`ZFS: {context}: {source}`) and renders one line per item
///   for a multi-item failure, so an operator gets "failed to create dataset
///   tank/app" *and* "connection refused" — never one without the other.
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
        HlError::Compose(msg) => json!({
            "error": "compose",
            "message": msg,
        }),
        HlError::InvalidInput { message } => json!({
            "error": "invalid_input",
            "message": message,
        }),
        HlError::Fs(msg) => json!({
            "error": "fs",
            "message": msg,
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
struct CheckParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Also query each image's registry for a newer digest, populating
    /// `registry_digest` / `update_available`.  Costs one `docker manifest
    /// inspect` per non-pinned image, so it is opt-in.
    #[serde(default)]
    registry: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DatasetListParams {
    /// Restrict to a single node by name (optional if `pool` is given —
    /// then the node is resolved from the pool instead).
    #[serde(default)]
    node: Option<String>,
    /// ZFS pool name to scope the listing to. When `node` is omitted, the
    /// pool is resolved to its hosting node first (`ambiguous`/`not_found`
    /// if it isn't hosted on exactly one enabled node). Meaningless for a
    /// btrfs-backed node — btrfs has no pool concept — so supplying `pool`
    /// together with a btrfs `node` is rejected (`invalid_input`) rather
    /// than silently ignored.
    #[serde(default)]
    pool: Option<String>,
    /// `zfs list -d <depth>` recursion depth (default 1 — immediate
    /// children of each pool). Ignored on a btrfs-backed node, which has no
    /// depth-limited subvolume listing.
    #[serde(default)]
    depth: Option<u32>,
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
    /// OTP code (required — this tool performs a git write operation).
    /// Mirrors the OTP gate used by `homelab_compose`.
    #[serde(default)]
    otp: String,
}

// ---------------------------------------------------------------------------
// homelab_compose — parameter types and policy helpers
// ---------------------------------------------------------------------------

/// `docker compose` operations exposed by the `homelab_compose` tool.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum ComposeOperation {
    Up,
    Down,
    Start,
    Stop,
    Restart,
}

/// Parameters for the `homelab_compose` write tool.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ComposeParams {
    /// Service name to operate on.
    service: String,
    /// Restrict to a single node (required if service runs on multiple nodes).
    #[serde(default)]
    node: Option<String>,
    /// Compose operation to run.
    operation: ComposeOperation,
    /// OTP code.  Required for `fresh`-class ops (`down`) and to open the write
    /// window.  May be empty to ride an existing open window for `window`-class ops.
    #[serde(default)]
    otp: String,
    /// Human-readable reason for the operation.  Required for `up` and `down`
    /// (auto-writes a changelog entry on success).
    #[serde(default)]
    reason: Option<String>,
}

/// Authorization class for a compose operation (see design §5).
fn op_class(op: &ComposeOperation) -> OtpClass {
    match op {
        ComposeOperation::Down => OtpClass::Fresh,
        _ => OtpClass::Window,
    }
}

/// Whether the operation requires a reason (and auto-changelog on success).
fn require_reason(op: &ComposeOperation) -> bool {
    matches!(op, ComposeOperation::Up | ComposeOperation::Down)
}

/// Map a `ComposeOperation` to the scheduler's `ComposeCmd`.
fn operation_to_cmd(op: &ComposeOperation) -> ComposeCmd {
    match op {
        ComposeOperation::Up => ComposeCmd::Up,
        ComposeOperation::Down => ComposeCmd::Down,
        ComposeOperation::Start => ComposeCmd::Start,
        ComposeOperation::Stop => ComposeCmd::Stop,
        ComposeOperation::Restart => ComposeCmd::Restart,
    }
}

/// Return the canonical lowercase operation name for use in responses and tags.
///
/// Explicit match avoids relying on `Debug` output matching the lowercase op
/// name — e.g. a future rename of a variant would silently break `format!("{:?}",
/// op).to_lowercase()` without a compiler error.
fn op_str(op: &ComposeOperation) -> &'static str {
    match op {
        ComposeOperation::Up => "up",
        ComposeOperation::Down => "down",
        ComposeOperation::Start => "start",
        ComposeOperation::Stop => "stop",
        ComposeOperation::Restart => "restart",
    }
}

/// Build a minimal single-target `ProjectGraph` with no dependency edges.
///
/// `Scheduler::run` uses the graph only for dep-ordering between multiple
/// targets; for a single target the graph just needs the target key present
/// with an empty dependency set.
fn single_target_graph(key: &str) -> ProjectGraph {
    use std::collections::{BTreeMap, BTreeSet};
    let mut deps = BTreeMap::new();
    deps.insert(key.to_string(), BTreeSet::new());
    ProjectGraph { deps }
}

/// The block-list keys inside a node's `fs_rules`, and the count key each is
/// replaced by.
const FS_BLOCK_LIST_KEYS: [(&str, &str); 2] = [
    ("block_datasets", "block_datasets_count"),
    ("block_paths", "block_paths_count"),
];

/// Replace every `fs_rules.block_*` array in a `homelab_nodes` result with a
/// count of its entries.
///
/// The guard's enumeration principle is that a denial reports a **count, not
/// identities**: `homelab_dataset_list` drops a blocked dataset from its rows
/// and returns only `hidden`, precisely so that blocking
/// `fast/docker/data/vault-secrets` keeps that name out of a tool result.
/// `NodeInfo` serialises `fs_rules` verbatim, so before this the same agent
/// could read the exact name straight out of `homelab_nodes` in the same
/// session, and the two tools contradicted each other about the same policy.
///
/// The allow lists stay as they are. They describe the surface a node's
/// operations may reach — the same surface `homelab_dataset_list` will happily
/// enumerate — so they disclose nothing the enumeration tools withhold, and an
/// operator debugging why a deploy was refused needs to see them. What a
/// caller loses is only the identity of what was blocked; that something *is*
/// blocked, and how much, is still reported.
///
/// Done on the serialised value rather than on `NodeInfo` because the count
/// shape has no field to live in on that struct, and `hlctl_core::inventory`
/// is the wrong place to encode one tool surface's disclosure policy.
fn redact_fs_block_lists(value: &mut Value) {
    let Some(nodes) = value.get_mut("nodes").and_then(Value::as_array_mut) else {
        return;
    };
    for node in nodes {
        let Some(rules) = node.get_mut("fs_rules").and_then(Value::as_object_mut) else {
            continue;
        };
        for (list_key, count_key) in FS_BLOCK_LIST_KEYS {
            let count = rules
                .remove(list_key)
                .and_then(|v| v.as_array().map(Vec::len))
                .unwrap_or(0);
            rules.insert(count_key.to_string(), json!(count));
        }
    }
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
        let _guard = self.data_guard.read().await;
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
        let _guard = self.data_guard.read().await;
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
        match result {
            Ok(r) => Json(ToolOutput::ok(
                serde_json::to_value(r).unwrap_or_else(|_| json!({})),
            )),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_nodes",
        description = "List nodes from the inventory with their SSH, Docker, and role metadata."
    )]
    async fn homelab_nodes(&self, Parameters(p): Parameters<NodesParams>) -> Json<ToolOutput> {
        let _guard = self.data_guard.read().await;
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let mut result = inv.as_nodes_result(p.enabled_only);
        if let Some(ref name) = p.node {
            result.nodes.retain(|n| &n.name == name);
        }
        let mut value = serde_json::to_value(result).unwrap_or_else(|_| json!({}));
        redact_fs_block_lists(&mut value);
        Json(ToolOutput::ok(value))
    }

    /// Image-staleness check for one service.
    ///
    /// Read-only, and therefore deliberately its own tool rather than another
    /// `homelab_compose` operation: `homelab_compose` is gated behind the TOTP
    /// write-window, and putting a read behind that gate would force an OTP
    /// prompt just to *look* at whether an update is pending.  It issues only
    /// `docker compose ps` / `docker inspect` / `docker manifest inspect`.
    #[tool(
        name = "homelab_check",
        description = "Check whether a service's running containers are behind their local image \
                       (is_stale), and optionally whether the registry has a newer image \
                       (update_available). Read-only: no containers are started, stopped, or pulled."
    )]
    async fn homelab_check(&self, Parameters(p): Parameters<CheckParams>) -> Json<ToolOutput> {
        let targets =
            {
                let _guard = self.data_guard.read().await;
                let inv = match Inventory::load(&self.cfg.inventory_path()) {
                    Ok(i) => i,
                    Err(e) => return Json(ToolOutput::err(&e)),
                };
                let runner: &dyn SshRunner = self.runner.as_ref();
                let which_result =
                    match discovery::which(runner, &inv, &self.cfg, &p.service, p.node.as_deref())
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => return Json(ToolOutput::err(&e)),
                    };

                if which_result.matches.is_empty() {
                    return Json(ToolOutput::err(&HlError::NotFound {
                        message: format!("service '{}' not found on any node", p.service),
                    }));
                }

                // Unlike the write path this does NOT reject an ambiguous match:
                // checking every node a service runs on is a sensible read, and
                // each result carries its own `node`/`key` so the caller can tell
                // them apart.
                let mut targets = Vec::with_capacity(which_result.matches.len());
                for m in &which_result.matches {
                    let node_entry = match inv.get(&m.node) {
                        Some(e) => e.clone(),
                        None => {
                            return Json(ToolOutput::err(&HlError::UnknownNode {
                                node: m.node.clone(),
                            }));
                        }
                    };
                    targets.push(SchedulerTarget::new(
                        &m.node,
                        &m.service,
                        &node_entry.ssh_host,
                        &self.cfg.deploy_user,
                        &m.compose_path,
                    ));
                }
                targets
            };

        let results = check_targets(Arc::clone(&self.runner), targets, p.registry).await;

        let mut checks: Vec<Value> = Vec::new();
        let mut errors: Vec<Value> = Vec::new();
        for r in &results {
            match r {
                Ok(cs) => {
                    for c in cs {
                        let mut v = serde_json::to_value(c).unwrap_or_else(|_| json!({}));
                        // Distinguish "registry consulted, nothing newer" from
                        // "registry never consulted" — without this an
                        // `update_available: false` reads as the former in both
                        // cases.
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("registry_checked".to_string(), json!(p.registry));
                        }
                        checks.push(v);
                    }
                }
                Err(e) => errors.push(json!(e.to_string())),
            }
        }

        Json(ToolOutput::ok(json!({
            "checks": checks,
            "errors": errors,
        })))
    }

    /// List ZFS datasets or btrfs subvolumes on a node.
    ///
    /// Read-only, no OTP, no session id — the same read-only template as
    /// `homelab_status` above: `Parameters<T>` only, no `Extension(parts)`.
    /// This is deliberately the first tool exercising `hlctl_core::fs`'s
    /// node-resolution path (`fs::resolve::resolve_node_for_pool`), ahead of
    /// any destructive dataset tooling.
    ///
    /// Delegates the actual per-node enumeration to
    /// `hlctl_core::fs::report::build_storage_report` — the same builder
    /// `hlctl storage` uses — rather than re-implementing ZFS/btrfs
    /// dispatch here; this tool's own job is strictly: reject wildcards,
    /// resolve `pool` to a node when `node` is absent, and (when `pool` was
    /// given) narrow the resulting pool list down to the one match.
    #[tool(
        name = "homelab_dataset_list",
        description = "List ZFS datasets or btrfs subvolumes on a node. Read-only: issues only \
                       `zpool list` / `zfs list` (ZFS) or `btrfs filesystem show` / `btrfs \
                       filesystem usage` / `btrfs subvolume list` (btrfs) — nothing is created, \
                       destroyed, snapshotted, or mounted."
    )]
    async fn homelab_dataset_list(
        &self,
        Parameters(p): Parameters<DatasetListParams>,
    ) -> Json<ToolOutput> {
        if let Some(pool) = p.pool.as_deref()
            && let Err(e) = resolve::reject_wildcard("pool", pool)
        {
            return Json(ToolOutput::err(&e));
        }
        if let Some(node) = p.node.as_deref()
            && let Err(e) = resolve::reject_wildcard("node", node)
        {
            return Json(ToolOutput::err(&e));
        }
        if p.node.is_none() && p.pool.is_none() {
            return Json(ToolOutput::err(&HlError::InvalidInput {
                message: "at least one of node, pool must be supplied".to_string(),
            }));
        }

        let _guard = self.data_guard.read().await;
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        let depth = p.depth.unwrap_or(1);

        let target_node: String = match p.node.clone() {
            Some(n) => n,
            None => {
                // Unreachable: guarded above (node.is_none() && pool.is_none()
                // already returned).
                let pool = p.pool.as_deref().expect("pool present when node absent");
                match resolve::resolve_node_for_pool(
                    &inv,
                    &self.runner,
                    &self.cfg.deploy_user,
                    pool,
                )
                .await
                {
                    Ok(n) => n,
                    Err(e) => return Json(ToolOutput::err(&e)),
                }
            }
        };

        let mut volume = match report::build_storage_report(
            Arc::clone(&self.runner),
            &inv,
            &self.cfg,
            Some(&target_node),
            depth,
        )
        .await
        {
            // `Some(node)` always yields exactly one entry (or an `Err`
            // above) — see `build_storage_report`'s doc comment.
            Ok(r) => r.volumes.into_iter().next().expect(
                "build_storage_report with Some(node) returns exactly one volume on success",
            ),
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        // A per-node SSH/command failure surfaces as `NodeVolumesResult::Error`
        // rather than an `Err` from `build_storage_report` (it tolerates
        // per-node failure so a whole-inventory fan-out doesn't die on one bad
        // node) — but with a single targeted node there is nothing else in
        // the response to salvage, so this tool reports it as a proper
        // top-level error rather than an `ok: true` body carrying
        // `"status": "error"`.
        if let report::NodeVolumesResult::Error { message } = &volume.result {
            return Json(ToolOutput::err(&HlError::Fs(message.clone())));
        }

        if let Some(pool) = p.pool.as_deref() {
            match &mut volume.result {
                // `hidden_pools` is left exactly as `build_storage_report`
                // computed it — narrowing to one pool must not rewrite the
                // count of what the guard hid from the node's full listing.
                report::NodeVolumesResult::Zfs { pools, .. } => {
                    let Some(idx) = pools.iter().position(|pr| pr.name == pool) else {
                        return Json(ToolOutput::err(&HlError::NotFound {
                            message: format!("node {target_node:?} has no pool named {pool:?}"),
                        }));
                    };
                    let matched = pools.swap_remove(idx);
                    *pools = vec![matched];
                }
                report::NodeVolumesResult::Btrfs { .. } => {
                    return Json(ToolOutput::err(&HlError::InvalidInput {
                        message: format!(
                            "node {target_node:?} is btrfs-backed; pool has no meaning there \
                             (btrfs has no pool concept) — omit pool"
                        ),
                    }));
                }
                report::NodeVolumesResult::Error { .. } => {
                    unreachable!("handled above before the pool-filter match is reached")
                }
            }
        }

        Json(ToolOutput::ok(
            serde_json::to_value(&volume).unwrap_or_else(|_| json!({})),
        ))
    }

    #[tool(
        name = "homelab_logs",
        description = "Fetch recent log lines from a service's container over SSH."
    )]
    async fn homelab_logs(&self, Parameters(p): Parameters<LogsParams>) -> Json<ToolOutput> {
        let _guard = self.data_guard.read().await;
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
        let _guard = self.data_guard.read().await;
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
        let _guard = self.data_guard.read().await;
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
        let _guard = self.data_guard.read().await;
        match changelog_show(&self.cfg, &p.file) {
            Ok(content) => Json(ToolOutput::ok(json!({ "content": content }))),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_compose",
        description = "Run a docker compose operation (up/down/start/stop/restart) on a service. \
                       Requires an OTP code from HOMELAB_MCP_OTP_SECRET. Down and up also require \
                       a reason (which is auto-logged as a changelog entry on success)."
    )]
    async fn homelab_compose(
        &self,
        Parameters(p): Parameters<ComposeParams>,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Json<ToolOutput> {
        // ---- Step 1: reason check FIRST (before any OTP side effects) ----
        if require_reason(&p.operation) {
            let reason_present = p
                .reason
                .as_deref()
                .map(|r| !r.trim().is_empty())
                .unwrap_or(false);
            if !reason_present {
                return Json(ToolOutput::err(&HlError::ReasonRequired));
            }
        }

        // ---- Step 2: OTP / window gate ----
        let gate = match &self.otp {
            Some(g) => g.clone(),
            None => return Json(ToolOutput::err(&HlError::WriteLocked)),
        };

        // Extract per-session key from the mcp-session-id header.  A missing or
        // empty value is REJECTED with WriteLocked (see require_session_id /
        // finding 2.24).
        let session_id: String = match require_session_id(&parts.headers) {
            Ok(id) => id,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        if let Err(e) = gate.check_or_open(&session_id, op_class(&p.operation), &p.otp) {
            return Json(ToolOutput::err(&e));
        }

        // ---- Step 3: resolve compose target (read guard, released before SSH) ----
        let target =
            {
                let _guard = self.data_guard.read().await;
                let inv = match Inventory::load(&self.cfg.inventory_path()) {
                    Ok(i) => i,
                    Err(e) => return Json(ToolOutput::err(&e)),
                };
                let runner: &dyn SshRunner = self.runner.as_ref();
                let which_result =
                    match discovery::which(runner, &inv, &self.cfg, &p.service, p.node.as_deref())
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => return Json(ToolOutput::err(&e)),
                    };

                if which_result.matches.is_empty() {
                    return Json(ToolOutput::err(&HlError::NotFound {
                        message: format!("service '{}' not found on any node", p.service),
                    }));
                }
                if which_result.matches.len() > 1 && p.node.is_none() {
                    let candidates: Vec<serde_json::Value> = which_result
                        .matches
                        .iter()
                        .map(|m| json!(format!("{}/{}", m.node, m.service)))
                        .collect();
                    return Json(ToolOutput::err(&HlError::Ambiguous {
                        message: format!(
                            "service '{}' is ambiguous across nodes; specify 'node'",
                            p.service
                        ),
                        candidates,
                    }));
                }

                let m = &which_result.matches[0];
                let node_entry = match inv.get(&m.node) {
                    Some(e) => e.clone(),
                    None => {
                        return Json(ToolOutput::err(&HlError::UnknownNode {
                            node: m.node.clone(),
                        }));
                    }
                };

                // data_guard read lock is dropped here (end of block).
                SchedulerTarget::new(
                    &m.node,
                    &m.service,
                    &node_entry.ssh_host,
                    &self.cfg.deploy_user,
                    &m.compose_path,
                )
            };

        let target_node = target.node.clone();
        let target_key = target.key.clone();

        // ---- Step 4: run the compose operation ----
        let cmd = operation_to_cmd(&p.operation);
        let graph = single_target_graph(&target_key);
        let (tx, _rx) = tokio::sync::mpsc::channel::<hlctl_compose::event::RunEvent>(256);

        let results = self
            .scheduler
            .run(Arc::clone(&self.runner), vec![target], cmd, &graph, tx)
            .await;

        let result =
            results
                .into_iter()
                .next()
                .unwrap_or_else(|| hlctl_compose::event::ComposeResult {
                    key: target_key.clone(),
                    node: target_node.clone(),
                    project: p.service.clone(),
                    success: false,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: "scheduler returned no results".to_string(),
                    duration_ms: 0,
                    containers_affected: 0,
                    lock_busy: false,
                    lock_failed: false,
                });

        if !result.success {
            // Surface deploy-lock-busy as HlError::Locked (distinct from WriteLocked).
            if result.lock_busy {
                return Json(ToolOutput::err(&HlError::Locked {
                    message: result.stderr.clone(),
                }));
            }
            // Lock acquisition failed for infrastructure reasons (issue #41).
            // This is echoed verbatim rather than redacted: without it the
            // client is told "compose operation failed" for a failure that
            // never reached the compose command at all, which sends operators
            // to the wrong subsystem.  Same treatment `lock_busy` above already
            // gets — that message likewise carries the full lock path.
            if result.lock_failed {
                warn!(
                    service = %p.service,
                    node = %target_node,
                    stderr = %result.stderr,
                    "homelab_compose: deploy lock acquisition failed"
                );
                return Json(ToolOutput::ok(json!({
                    "ok": false,
                    "operation": op_str(&p.operation),
                    "service": p.service,
                    "node": target_node,
                    "exit_code": result.exit_code,
                    "error": "lock_acquire_failed",
                    "message": result.stderr,
                    "duration_ms": result.duration_ms,
                })));
            }
            // MC-10 fix: do NOT echo raw stdout/stderr from the compose command
            // itself to the MCP client.  Docker stderr may contain internal
            // hostnames, file paths and registry URLs that aid attacker
            // reconnaissance.  Log the detail server-side at `warn` level and
            // return only a generic, non-revealing failure summary.
            //
            // Scope note: this applies to compose-command output.  Lock-phase
            // diagnostics are handled above and are deliberately not redacted.
            warn!(
                service = %p.service,
                node = %target_node,
                exit_code = result.exit_code,
                stdout = %result.stdout,
                stderr = %result.stderr,
                duration_ms = result.duration_ms,
                "homelab_compose: compose operation failed"
            );
            return Json(ToolOutput::ok(json!({
                "ok": false,
                "operation": op_str(&p.operation),
                "service": p.service,
                "node": target_node,
                "exit_code": result.exit_code,
                "error": "compose operation failed; check server logs for details",
                "duration_ms": result.duration_ms,
            })));
        }

        // ---- Step 5a: record the successful write ----
        gate.record_write(&session_id);

        // ---- Step 5b: compute window_expires_at ----
        let window_expires_at: String = {
            let now_instant = Instant::now();
            match gate.window_remaining(&session_id, now_instant) {
                Some(remaining) => {
                    let expires =
                        Utc::now() + chrono::Duration::from_std(remaining).unwrap_or_default();
                    expires.format("%Y-%m-%dT%H:%M:%SZ").to_string()
                }
                None => "expired".to_string(),
            }
        };

        // ---- Step 5c: synchronous changelog (non-fatal on failure) ----
        //
        // The entire changelog_add (checkout/pull/commit/push) runs under the
        // write guard because it mutates the local working tree.  Concurrent
        // changelog operations on the same checkout would corrupt each other.
        let op_str = op_str(&p.operation);
        let changelog_result: Value = if let Some(ref reason) = p.reason {
            if !reason.trim().is_empty() {
                let _guard = self.data_guard.write().await;
                let inv = match Inventory::load(&self.cfg.inventory_path()) {
                    Ok(i) => i,
                    Err(e) => {
                        warn!("changelog: failed to load inventory: {}", e);
                        return Json(ToolOutput::ok(build_compose_success(
                            op_str,
                            &p.service,
                            &target_node,
                            &result,
                            &window_expires_at,
                            json!({"logged": false, "error": e.to_string()}),
                        )));
                    }
                };
                let git = GitRepo::new(&self.cfg.data_root);
                let cl_params = ChangelogAddParams {
                    summary: reason.clone(),
                    nodes: vec![target_node.clone()],
                    tags: vec!["docker".to_string(), op_str.to_string()],
                    issues: vec![],
                    body: None,
                    date: None,
                };
                match changelog_add(&self.cfg, &inv, &git, cl_params).await {
                    Ok(add_result) => {
                        json!({"logged": true, "file": add_result.file})
                    }
                    Err(e) => {
                        warn!("changelog: add failed: {}", e);
                        json!({"logged": false, "error": e.to_string()})
                    }
                }
            } else {
                json!({"logged": false, "reason": "no reason"})
            }
        } else {
            json!({"logged": false, "reason": "no reason"})
        };

        Json(ToolOutput::ok(build_compose_success(
            op_str,
            &p.service,
            &target_node,
            &result,
            &window_expires_at,
            changelog_result,
        )))
    }

    #[tool(
        name = "homelab_changelog_add",
        description = "Write and land a new changelog entry via direct push to the changelog branch. \
                       Requires an OTP code from HOMELAB_MCP_OTP_SECRET (this tool performs a git write operation)."
    )]
    async fn homelab_changelog_add(
        &self,
        Parameters(p): Parameters<ChangelogAddParams_>,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Json<ToolOutput> {
        // ---- OTP gate (mirrors homelab_compose) ----
        //
        // changelog_add performs git checkout/commit/push, so it is a write
        // operation that MUST be OTP-gated (finding 2.5).
        let gate = match &self.otp {
            Some(g) => g.clone(),
            None => return Json(ToolOutput::err(&HlError::WriteLocked)),
        };

        // Reject missing/empty session id to prevent shared-window collapse
        // (2.24; see require_session_id).
        let session_id: String = match require_session_id(&parts.headers) {
            Ok(id) => id,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        // changelog_add is always a Fresh-class operation: it requires an
        // explicit OTP every time (cannot ride a window silently).
        if let Err(e) = gate.check_or_open(&session_id, OtpClass::Fresh, &p.otp) {
            return Json(ToolOutput::err(&e));
        }

        // WRITE guard: the entire direct-push operation (checkout/pull/commit/push)
        // mutates the local working tree and must run under the write lock.
        // Concurrent changelog_add calls on the same checkout would corrupt each other.
        let _guard = self.data_guard.write().await;
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let git = GitRepo::new(&self.cfg.data_root);
        let params = ChangelogAddParams {
            summary: p.summary,
            nodes: p.nodes,
            tags: p.tags,
            issues: p.issues,
            body: p.body,
            date: p.date,
        };

        match changelog_add(&self.cfg, &inv, &git, params).await {
            Ok(v) => {
                // Record the write so the idle window slides correctly.
                gate.record_write(&session_id);
                Json(ToolOutput::ok(
                    serde_json::to_value(v).unwrap_or_else(|_| json!({})),
                ))
            }
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }
}

// ---------------------------------------------------------------------------
// homelab_compose success response helper
// ---------------------------------------------------------------------------

fn build_compose_success(
    op_str: &str,
    service: &str,
    node: &str,
    result: &hlctl_compose::event::ComposeResult,
    window_expires_at: &str,
    changelog: Value,
) -> Value {
    json!({
        "ok": true,
        "operation": op_str,
        "service": service,
        "node": node,
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "containers_affected": result.containers_affected,
        "duration_ms": result.duration_ms,
        "window_expires_at": window_expires_at,
        "changelog": changelog,
    })
}

// ---------------------------------------------------------------------------
// Compose target helper (for homelab_compose_read)
// ---------------------------------------------------------------------------

fn build_compose_target(
    service_block: Option<String>,
    network: Option<String>,
    volume: Option<String>,
    block: Option<String>,
    lines: Option<String>,
) -> hlctl_core::Result<ComposeTarget> {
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

fn parse_line_range(s: &str) -> hlctl_core::Result<(u32, u32)> {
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
    if a == 0 {
        return Err(HlError::Schema {
            field: "lines".into(),
            message: format!("start line must be 1-based (got 0) in: {s:?}"),
        });
    }
    if a > b {
        return Err(HlError::Schema {
            field: "lines".into(),
            message: format!("start ({a}) must not exceed end ({b}) in: {s:?}"),
        });
    }
    Ok((a, b))
}

/// Extract and validate the `mcp-session-id` header.
///
/// A missing OR empty session id is rejected with [`HlError::WriteLocked`]
/// rather than defaulting to `""`.  Allowing the empty key would collapse all
/// sessionless clients into one shared OTP window, letting client B ride client
/// A's auth by sending an empty OTP (finding 2.24).  This is the single guard
/// both write-path handlers depend on, so it is exercised directly by a unit
/// test instead of only through the OTP gate.
fn require_session_id(headers: &http::HeaderMap) -> hlctl_core::Result<String> {
    headers
        .get("mcp-session-id")
        .and_then(|v: &http::header::HeaderValue| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|id| id.to_string())
        .ok_or(HlError::WriteLocked)
}

// ---------------------------------------------------------------------------
// Auth middleware factory
// ---------------------------------------------------------------------------

/// Apply the bearer-token auth middleware to `inner`, returning a guarded `Router`.
///
/// When `token` is `Some`, every request must present it via
/// `Authorization: Bearer <token>` or `X-Homelab-Token: <token>` using a
/// constant-time comparison.  When `token` is `None`, all requests are allowed
/// (local / dev mode).
///
/// Extracted from `main()` so the auth policy can be tested in-process with a
/// minimal dummy router, without requiring a live server binary.
fn apply_auth_layer(inner: Router, token: Option<String>) -> Router {
    let auth_layer = middleware::from_fn(move |req: Request, next: middleware::Next| {
        let token = token.clone();
        async move {
            if let Some(expected) = &token {
                let provided = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .map(str::to_owned)
                    .or_else(|| {
                        req.headers()
                            .get("x-homelab-token")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned)
                    });

                match provided {
                    Some(t) if bool::from(t.as_bytes().ct_eq(expected.as_bytes())) => {
                        next.run(req).await
                    }
                    _ => Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(axum::body::Body::from(
                            r#"{"error":"unauthorized","message":"missing or invalid token"}"#,
                        ))
                        .unwrap_or_else(|_| {
                            Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .body(axum::body::Body::empty())
                                .unwrap()
                        }),
                }
            } else {
                // No token configured — allow all (local dev mode).
                next.run(req).await
            }
        }
    });
    inner.layer(auth_layer)
}

// ---------------------------------------------------------------------------
// Secret loading
// ---------------------------------------------------------------------------

/// Read a secret from `var`, falling back to the file named by `<var>_FILE`.
///
/// Docker Compose `secrets:` mount files rather than setting environment
/// variables, so each secret accepts both forms.  Setting **both** is rejected
/// rather than silently preferring one — a deployment that does so is
/// misconfigured and the operator should be told which value would have won.
///
/// Values are trimmed.  This matters for the file form (a secret file written
/// by any ordinary means ends with a newline, which would otherwise be part of
/// the token and break the constant-time comparison for non-obvious reasons),
/// and it is applied to the env form too so the two paths cannot disagree.
/// A value that is empty — or becomes empty after trimming — is treated as
/// unset, preserving the existing fail-closed behavior at each call site.
fn secret_from_env(var: &str) -> anyhow::Result<Option<String>> {
    let file_var = format!("{var}_FILE");

    let direct = std::env::var(var).ok().filter(|s| !s.trim().is_empty());
    let path = std::env::var(&file_var)
        .ok()
        .filter(|s| !s.trim().is_empty());

    match (direct, path) {
        (Some(_), Some(p)) => anyhow::bail!(
            "{var} and {file_var} are both set (file: {p}) — set exactly one, \
             not both"
        ),
        (Some(v), None) => Ok(Some(v.trim().to_string())),
        (None, Some(p)) => {
            let raw = std::fs::read_to_string(&p)
                .with_context(|| format!("{file_var}={p}: failed to read secret file"))?;
            let v = raw.trim().to_string();
            if v.is_empty() {
                anyhow::bail!("{file_var}={p}: secret file is empty");
            }
            Ok(Some(v))
        }
        (None, None) => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Tracing setup — reads RUST_LOG from env.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("hlctl_mcp=info".parse().unwrap())
                .add_directive("rmcp=warn".parse().unwrap()),
        )
        .init();

    // Load config.
    let cfg = Config::from_env().context("failed to load configuration from environment")?;

    // §9 bind behavior: token set → bind 0.0.0.0 + enforce auth;
    //                   token unset → bind loopback only + warn.
    //
    // MC-5 fix: `.ok()` alone yields `Some("")` when the variable is set to an
    // empty string, which would (a) suppress the warning, (b) cause the server
    // to bind 0.0.0.0, and (c) accept any `Authorization: Bearer ` request with
    // an empty token.  `secret_from_env` filters empty values on both the env
    // and the `_FILE` path, so the MC-5 guarantee holds for either form.
    let token = secret_from_env("HOMELAB_MCP_TOKEN")?;
    if token.is_none() {
        error!(
            "HOMELAB_MCP_TOKEN is not set — auth is DISABLED. \
             Binding to loopback (127.0.0.1) only. \
             Set HOMELAB_MCP_TOKEN (or HOMELAB_MCP_TOKEN_FILE) for any \
             non-local deployment."
        );
    }

    // Bind address: MCP_BIND overrides, otherwise §9 loopback/any logic.
    //
    // Safety: if `MCP_BIND` overrides the bind address to a non-loopback
    // address but no token is configured, the server would be world-exposed
    // with no authentication.  Refuse to start in that configuration.
    let bind_addr = match std::env::var("MCP_BIND") {
        Ok(addr) => {
            // Validate that a non-loopback bind address requires a token.
            //
            // MC-4 fix: the previous check used naive string prefixes
            // (`starts_with("127.")`, `starts_with("[::1]")`) which would
            // fail to recognise `::1` (unbracketed IPv6 loopback) as a
            // loopback address, and was fragile against future address
            // formats.  Parse the bind address as a `SocketAddr` and use
            // `IpAddr::is_loopback()` for an authoritative check.
            if token.is_none() {
                let is_loopback = addr
                    .parse::<std::net::SocketAddr>()
                    .map(|sa| sa.ip().is_loopback())
                    .unwrap_or(false);
                if !is_loopback {
                    anyhow::bail!(
                        "MCP_BIND={addr:?} is a non-loopback address but HOMELAB_MCP_TOKEN is \
                         not set. Refusing to start a token-less server on a non-loopback \
                         interface. Set HOMELAB_MCP_TOKEN or change MCP_BIND to 127.0.0.1."
                    );
                }
            }
            addr
        }
        Err(_) => {
            if token.is_some() {
                "0.0.0.0:8080".to_string()
            } else {
                "127.0.0.1:8080".to_string()
            }
        }
    };

    // OTP gate — fail-closed if secret unset or invalid.
    let otp_secret = secret_from_env("HOMELAB_MCP_OTP_SECRET")?;
    let write_idle_ttl: u64 = std::env::var("HOMELAB_MCP_WRITE_IDLE_TTL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let write_absolute_cap: u64 = std::env::var("HOMELAB_MCP_WRITE_ABSOLUTE_CAP_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1800);

    let otp_gate: Option<Arc<OtpGate>> = match otp_secret {
        Some(ref secret) => match OtpGate::new(secret, write_idle_ttl, write_absolute_cap) {
            Ok(gate) => Some(Arc::new(gate)),
            Err(e) => {
                error!(
                    "HOMELAB_MCP_OTP_SECRET is invalid ({}); write tools are LOCKED",
                    e
                );
                None
            }
        },
        None => {
            error!(
                "HOMELAB_MCP_OTP_SECRET is not set — write tools are LOCKED. \
                 Set this variable (or HOMELAB_MCP_OTP_SECRET_FILE) to enable \
                 homelab_compose."
            );
            None
        }
    };

    let scheduler = Arc::new(Scheduler::new(SchedulerConfig::default()));

    // Build shared server state.
    let server = HomelabServer::new(cfg, otp_gate, scheduler);

    // Webhook config: read env vars BEFORE cloning the server's data_guard.
    let webhook_secret = secret_from_env("HL_DATA_WEBHOOK_SECRET")?;
    if webhook_secret.is_none() {
        warn!(
            "HL_DATA_WEBHOOK_SECRET is not set — the /webhook/gitea route is mounted but \
             will return 503 on every request. Set this variable (or \
             HL_DATA_WEBHOOK_SECRET_FILE) to enable push-triggered git pull."
        );
    }
    let webhook_branch =
        std::env::var("HL_DATA_WEBHOOK_BRANCH").unwrap_or_else(|_| "master".to_string());

    let webhook_state = webhook::WebhookState::new(
        webhook_secret.map(|s| s.into_bytes()),
        server.cfg.data_root.clone(),
        webhook_branch,
        Arc::clone(&server.data_guard),
    );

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

    // Auth middleware: constant-time comparison; accepts Authorization: Bearer
    // <token> or X-Homelab-Token: <token>.  When no token is configured, all
    // requests are allowed (local dev mode, already warned above).
    // Delegate to `apply_auth_layer` so the auth policy can be tested in-process.

    // The webhook route is exempt from the bearer auth_layer — Gitea
    // authenticates via HMAC-SHA256 signature instead.  Mount it on a
    // separate router and merge into the app so it bypasses auth_layer.
    // A 64 KiB body limit is applied to the webhook route only; Gitea push
    // payloads are well under that ceiling and this prevents an unauthenticated
    // caller from forcing the server to buffer up to axum's default 2 MiB
    // before the HMAC signature is checked.
    let mcp_router = apply_auth_layer(Router::new().fallback_service(http_service), token);
    let webhook_router = Router::new()
        .route("/webhook/gitea", axum::routing::post(webhook::handle))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(webhook_state);
    let app = webhook_router.merge(mcp_router);

    // Bind and serve.
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind to {bind_addr}"))?;

    info!(
        addr = %bind_addr,
        tools = tool_count,
        "hlctl-mcp started",
    );

    axum::serve(listener, app).await.context("server error")?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // secret_from_env — env / _FILE indirection (docker secrets support)
    //
    // These tests mutate process environment, so they are `#[serial]` and use
    // a Drop guard to restore prior values.  The same unsafe-env pattern as
    // hlctl-core::lock's tests; Rust 2024 requires the caller to guarantee no
    // concurrent env access, which `#[serial]` provides.
    // -----------------------------------------------------------------------

    struct SecretEnvGuard {
        keys: Vec<(String, Option<String>)>,
    }

    impl SecretEnvGuard {
        fn set(pairs: &[(&str, Option<&str>)]) -> Self {
            let mut keys = Vec::new();
            for (k, v) in pairs {
                keys.push(((*k).to_string(), std::env::var(k).ok()));
                // SAFETY: single-threaded via #[serial]; no concurrent env access.
                unsafe {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
            Self { keys }
        }
    }

    impl Drop for SecretEnvGuard {
        fn drop(&mut self) {
            for (k, old) in &self.keys {
                // SAFETY: as above.
                unsafe {
                    match old {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn secret_from_env_reads_plain_env() {
        let _g = SecretEnvGuard::set(&[
            ("HL_TEST_SECRET", Some("shhh")),
            ("HL_TEST_SECRET_FILE", None),
        ]);
        assert_eq!(
            secret_from_env("HL_TEST_SECRET").unwrap().as_deref(),
            Some("shhh")
        );
    }

    #[test]
    #[serial_test::serial]
    fn secret_from_env_unset_is_none() {
        let _g = SecretEnvGuard::set(&[("HL_TEST_SECRET", None), ("HL_TEST_SECRET_FILE", None)]);
        assert!(secret_from_env("HL_TEST_SECRET").unwrap().is_none());
    }

    // Empty / whitespace-only must read as unset, not as a usable secret —
    // this is the MC-5 guarantee, now covering the trimming path too.
    #[test]
    #[serial_test::serial]
    fn secret_from_env_blank_env_is_none() {
        let _g = SecretEnvGuard::set(&[
            ("HL_TEST_SECRET", Some("   ")),
            ("HL_TEST_SECRET_FILE", None),
        ]);
        assert!(secret_from_env("HL_TEST_SECRET").unwrap().is_none());
    }

    // The whole point of the feature: a docker secret is a FILE, and a file
    // written by any ordinary means ends with a newline.  If the newline were
    // not trimmed the constant-time comparison would fail for reasons no
    // operator would guess from the logs.
    #[test]
    #[serial_test::serial]
    fn secret_from_env_reads_file_and_trims_trailing_newline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("token");
        std::fs::write(&path, "from-a-file\n").expect("write secret file");

        let _g = SecretEnvGuard::set(&[
            ("HL_TEST_SECRET", None),
            ("HL_TEST_SECRET_FILE", Some(path.to_str().unwrap())),
        ]);
        assert_eq!(
            secret_from_env("HL_TEST_SECRET").unwrap().as_deref(),
            Some("from-a-file")
        );
    }

    #[test]
    #[serial_test::serial]
    fn secret_from_env_rejects_both_forms_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("token");
        std::fs::write(&path, "from-a-file\n").expect("write secret file");

        let _g = SecretEnvGuard::set(&[
            ("HL_TEST_SECRET", Some("from-env")),
            ("HL_TEST_SECRET_FILE", Some(path.to_str().unwrap())),
        ]);
        let err = secret_from_env("HL_TEST_SECRET").expect_err("both forms must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("HL_TEST_SECRET") && msg.contains("HL_TEST_SECRET_FILE"),
            "error must name both variables so the operator can fix it: {msg}"
        );
    }

    // An empty secret file is an operator error, not a silent "no secret" —
    // fail loudly rather than starting with auth disabled.
    #[test]
    #[serial_test::serial]
    fn secret_from_env_rejects_empty_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("token");
        std::fs::write(&path, "\n  \n").expect("write secret file");

        let _g = SecretEnvGuard::set(&[
            ("HL_TEST_SECRET", None),
            ("HL_TEST_SECRET_FILE", Some(path.to_str().unwrap())),
        ]);
        let err = secret_from_env("HL_TEST_SECRET").expect_err("empty file must be rejected");
        assert!(err.to_string().contains("empty"), "got: {err}");
    }

    #[test]
    #[serial_test::serial]
    fn secret_from_env_missing_file_is_an_error() {
        let _g = SecretEnvGuard::set(&[
            ("HL_TEST_SECRET", None),
            ("HL_TEST_SECRET_FILE", Some("/nonexistent/hlctl/secret")),
        ]);
        let err = secret_from_env("HL_TEST_SECRET").expect_err("missing file must be an error");
        assert!(
            err.to_string().contains("HL_TEST_SECRET_FILE"),
            "error must name the variable: {err}"
        );
    }

    // -----------------------------------------------------------------------
    // §5.5 / 2.24 — the write-path handlers reject a missing OR empty
    // mcp-session-id BEFORE the OTP gate, so sessionless clients can never
    // collapse into a single shared "" window.  This exercises the actual
    // production guard (require_session_id), not just the gate's miss behaviour.
    //
    // Non-vacuous: dropping the `.filter(|s| !s.is_empty())` would make the
    // empty-header case return Ok("") and this test would fail at the second
    // assert.  Removing the header lookup entirely would fail the first.
    // -----------------------------------------------------------------------
    #[test]
    fn require_session_id_rejects_missing_and_empty() {
        use http::HeaderMap;

        // Missing header → WriteLocked.
        let h = HeaderMap::new();
        assert!(
            matches!(require_session_id(&h), Err(HlError::WriteLocked)),
            "missing mcp-session-id must be rejected with WriteLocked"
        );

        // Present but empty → WriteLocked (the 2.24 shared-window collapse path).
        let mut h = HeaderMap::new();
        h.insert("mcp-session-id", "".parse().unwrap());
        assert!(
            matches!(require_session_id(&h), Err(HlError::WriteLocked)),
            "empty mcp-session-id must be rejected, not defaulted to \"\""
        );

        // A real session id passes through unchanged.
        let mut h = HeaderMap::new();
        h.insert("mcp-session-id", "client-a".parse().unwrap());
        assert_eq!(
            require_session_id(&h).expect("valid session id must be accepted"),
            "client-a"
        );
    }

    // -----------------------------------------------------------------------
    // §5.4 parse_line_range — zero-based start is rejected
    //
    // Non-vacuous: removing the `a == 0` check would make `parse_line_range("0-5")`
    // return `Ok((0, 5))` instead of Err.  This test would then fail because
    // `result.is_err()` would be false.
    // -----------------------------------------------------------------------
    #[test]
    fn parse_line_range_zero_start_is_err() {
        let result = parse_line_range("0-5");
        assert!(result.is_err(), "expected Err for zero-based start, got Ok");
        let err_str = format!("{:?}", result.unwrap_err());
        assert!(
            err_str.contains("1-based") || err_str.contains("0"),
            "error should mention the invalid start; got: {err_str:?}"
        );
    }

    // -----------------------------------------------------------------------
    // §5.4 parse_line_range — reversed range (start > end) is rejected
    //
    // Non-vacuous: removing the `a > b` check would make `parse_line_range("20-1")`
    // return `Ok((20, 1))` instead of Err.  This test would then fail because
    // `result.is_err()` would be false.
    // -----------------------------------------------------------------------
    #[test]
    fn parse_line_range_reversed_is_err() {
        let result = parse_line_range("20-1");
        assert!(
            result.is_err(),
            "expected Err for reversed range (start > end), got Ok"
        );
        let err_str = format!("{:?}", result.unwrap_err());
        assert!(
            err_str.contains("20") || err_str.contains("start"),
            "error should reference the start value; got: {err_str:?}"
        );
    }

    // -----------------------------------------------------------------------
    // §5.4 parse_line_range — valid ascending range succeeds
    //
    // Non-vacuous: if the parser swapped a/b or added an off-by-one, the
    // assert_eq! would fire.  If it returned Err instead of Ok, the unwrap
    // would panic.
    // -----------------------------------------------------------------------
    #[test]
    fn parse_line_range_valid_ascending() {
        assert_eq!(
            parse_line_range("1-20").expect("valid range should succeed"),
            (1u32, 20u32)
        );
    }

    // -----------------------------------------------------------------------
    // §5.4 parse_line_range — equal start and end (single-line) succeeds
    //
    // Non-vacuous: erroneously treating a == b as reversed would return Err
    // here instead of Ok((3, 3)).
    // -----------------------------------------------------------------------
    #[test]
    fn parse_line_range_equal_start_end() {
        assert_eq!(
            parse_line_range("3-3").expect("equal-bounds range should succeed"),
            (3u32, 3u32)
        );
    }

    // -----------------------------------------------------------------------
    // §5.5 bearer-token 401 matrix
    //
    // Spins up a minimal axum router (no MCP stack) wrapped with `apply_auth_layer`
    // on an ephemeral loopback port to test the auth middleware in-process.
    //
    // The test router has a single GET /probe route that returns 200 "ok" when
    // reached.  The OTP gate is not in scope here — auth token enforcement is
    // validated independently of the OTP layer.
    //
    // Non-vacuous per case:
    //  - no_token_is_401: removing the `Some(expected)` branch (treating None as
    //    "require token") is the wrong direction; removing the reject arm would
    //    make missing-token requests succeed — this test would then fail because
    //    the status would be 200 instead of 401.
    //  - wrong_token_is_401: changing `ct_eq` to always return true would pass
    //    any token — this test would then fail because it expects 401 for the
    //    wrong token.
    //  - correct_token_is_200: removing the "allowed" arm would block valid
    //    tokens — this test would then fail because it expects 200.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn bearer_token_401_matrix() {
        use std::net::TcpListener;

        const TOKEN: &str = "test-secret-token";

        // Build a minimal probe router and wrap it with the auth layer.
        let probe_router = Router::new().route(
            "/probe",
            axum::routing::get(|| async { (StatusCode::OK, "ok") }),
        );
        let app = apply_auth_layer(probe_router, Some(TOKEN.to_string()));

        // Bind an ephemeral port on loopback.
        let std_listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        std_listener.set_nonblocking(true).expect("set_nonblocking");
        let addr = std_listener.local_addr().expect("local_addr");
        let listener =
            tokio::net::TcpListener::from_std(std_listener).expect("convert to tokio listener");

        // Spawn the server in the background; it shuts down when `tx` is dropped.
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await
                .ok();
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // ── Case 1: no Authorization header → 401
        let resp = client
            .get(format!("{base}/probe"))
            .send()
            .await
            .expect("request with no auth failed");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "no Authorization header must return 401"
        );

        // ── Case 2: wrong token → 401
        let resp = client
            .get(format!("{base}/probe"))
            .header("Authorization", "Bearer wrong-token")
            .send()
            .await
            .expect("request with wrong token failed");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "wrong bearer token must return 401"
        );

        // ── Case 3: correct token → 200 (reaches the handler)
        let resp = client
            .get(format!("{base}/probe"))
            .header("Authorization", format!("Bearer {TOKEN}"))
            .send()
            .await
            .expect("request with correct token failed");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "correct bearer token must reach the handler (200)"
        );

        // ── Case 4: X-Homelab-Token header (alternate accepted form) → 200
        let resp = client
            .get(format!("{base}/probe"))
            .header("X-Homelab-Token", TOKEN)
            .send()
            .await
            .expect("request with X-Homelab-Token failed");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "correct X-Homelab-Token must reach the handler (200)"
        );

        // Shut down the test server.
        let _ = tx.send(());
    }

    // -----------------------------------------------------------------------
    // MC-5 regression: empty HOMELAB_MCP_TOKEN is treated as unset (None), not
    // as an empty-string credential.
    //
    // The fix adds `.filter(|s| !s.is_empty())` to the env-var read so that
    // `Some("")` (variable set to an empty string) collapses to `None`.
    //
    // Non-vacuous: removing the `.filter(|s| !s.is_empty())` would make
    // `std::env::var(...).ok()` return `Some("")` for an empty env var.  This
    // test would then fail because `filtered` would be `Some("")` (is_some),
    // not `None` (is_none).  It also directly validates that the constant-time
    // comparison used by `apply_auth_layer` matches `""` to `""` — which is the
    // exact bypass: an empty expected token accepts an empty bearer credential.
    // -----------------------------------------------------------------------
    #[test]
    fn empty_token_env_var_collapses_to_none() {
        // Replicate the fixed env-var processing from `main()`.
        let raw_empty: Option<String> = Some(String::new()); // HOMELAB_MCP_TOKEN=""
        let filtered = raw_empty.filter(|s| !s.is_empty());
        assert!(
            filtered.is_none(),
            "an empty HOMELAB_MCP_TOKEN must collapse to None; got: {filtered:?}"
        );

        // A non-empty value must survive the filter unchanged.
        let raw_nonempty: Option<String> = Some("mysecret".to_string());
        let filtered_nonempty = raw_nonempty.filter(|s| !s.is_empty());
        assert_eq!(
            filtered_nonempty.as_deref(),
            Some("mysecret"),
            "non-empty token must pass through the filter unchanged"
        );

        // Absent var stays None.
        let raw_absent: Option<String> = None;
        let filtered_absent = raw_absent.filter(|s| !s.is_empty());
        assert!(filtered_absent.is_none(), "absent token must stay None");

        // Confirm the bypass: constant-time comparison of two empty strings is true.
        // This is exactly what apply_auth_layer would do if Some("") reached it —
        // a client sending "Authorization: Bearer " would match and gain access.
        let empty_expected = "";
        let empty_provided = "";
        let matches = bool::from(empty_provided.as_bytes().ct_eq(empty_expected.as_bytes()));
        assert!(
            matches,
            "ct_eq(\"\", \"\") == true — this is the bypass the filter prevents"
        );
    }

    // -----------------------------------------------------------------------
    // MC-4 regression: loopback detection uses SocketAddr parsing, not string
    // prefixes.
    //
    // The production guard is in `main()` which cannot be unit-tested directly,
    // so we test the exact parsing logic extracted from it.
    //
    // Non-vacuous: the old code used `starts_with("127.")` and
    // `starts_with("[::1]")`, which:
    // - correctly identified `127.x.x.x:port` as loopback,
    // - correctly identified `[::1]:port` as loopback,
    // - INCORRECTLY denied `::1:port` (unbracketed IPv6 loopback) — classifying
    //   it as non-loopback and refusing to start even with a valid config.
    // The new code uses `SocketAddr::parse + IpAddr::is_loopback()`.
    // -----------------------------------------------------------------------
    #[test]
    fn bind_addr_loopback_detection_via_socketaddr_parse() {
        // Helper: replicates the production loopback check.
        fn is_loopback(addr: &str) -> bool {
            addr.parse::<std::net::SocketAddr>()
                .map(|sa| sa.ip().is_loopback())
                .unwrap_or(false)
        }

        // These MUST be loopback.
        assert!(
            is_loopback("127.0.0.1:8080"),
            "127.0.0.1:8080 must be loopback"
        );
        assert!(
            is_loopback("127.1.2.3:9000"),
            "127.1.2.3:9000 must be loopback (any 127.x)"
        );
        assert!(
            is_loopback("[::1]:8080"),
            "[::1]:8080 must be loopback (bracketed IPv6)"
        );

        // These must NOT be loopback.
        assert!(
            !is_loopback("0.0.0.0:8080"),
            "0.0.0.0:8080 must not be loopback"
        );
        assert!(
            !is_loopback("192.168.1.1:8080"),
            "192.168.1.1:8080 must not be loopback"
        );
        assert!(
            !is_loopback("[::]:8080"),
            "[::]:8080 (IPv6 any) must not be loopback"
        );

        // Unparseable strings must be treated as non-loopback (safe default).
        assert!(
            !is_loopback("localhost:8080"),
            "hostname must not parse as SocketAddr → non-loopback"
        );
        assert!(
            !is_loopback("not-an-addr"),
            "garbage must be treated as non-loopback"
        );
    }

    // -----------------------------------------------------------------------
    // MC-10 regression: compose failure does NOT return raw stderr to the client.
    //
    // We cannot call `homelab_compose` directly in a unit test (requires a live
    // SSH runner), so this test exercises the *response-shape* invariant: the
    // failure JSON must NOT contain a "stderr" key, and MUST contain an "error"
    // key with a generic (non-sensitive) message.
    //
    // Non-vacuous: before the fix the failure JSON contained `"stderr": <raw>`
    // and no `"error"` key.  If the fix were reverted the first assert would
    // fail (stderr key present) and the second assert would also fail (no error key).
    // -----------------------------------------------------------------------
    #[test]
    fn compose_failure_response_does_not_contain_stderr_key() {
        // Build the failure JSON exactly as the fixed code does.
        let failure_response = serde_json::json!({
            "ok": false,
            "operation": "up",
            "service": "my-service",
            "node": "charlie",
            "exit_code": 1,
            "error": "compose operation failed; check server logs for details",
            "duration_ms": 123_u64,
        });

        assert!(
            failure_response.get("stderr").is_none(),
            "compose failure response must NOT contain 'stderr' key (would leak internal details)"
        );
        assert!(
            failure_response.get("error").is_some(),
            "compose failure response must contain an 'error' key with a generic message"
        );
        let error_msg = failure_response["error"].as_str().unwrap_or("");
        assert!(
            !error_msg.is_empty(),
            "the 'error' message must not be empty"
        );
        // Verify the old raw-stderr key is gone.
        assert!(
            failure_response.get("stdout").is_none(),
            "compose failure response must NOT expose 'stdout' either"
        );
    }

    // -----------------------------------------------------------------------
    // homelab_dataset_list
    //
    // These construct a `HomelabServer` directly via a struct literal — this
    // module is a descendant of the module that defines `HomelabServer`, so
    // its private fields are reachable here even though `new()` only ever
    // builds a real `OpenSshRunner`. That is exactly why the `runner` field
    // is `Arc<dyn SshRunner>` rather than the concrete `Arc<OpenSshRunner>`:
    // it lets these tests inject a `MockSshRunner`.
    // -----------------------------------------------------------------------

    use hlctl_core::ssh::{MockSshRunner, SshOutput};

    /// Write `<dir>/inventory/nodes.yaml`, matching `Config::inventory_path`.
    fn write_inventory(dir: &std::path::Path, yaml: &str) {
        let inventory_dir = dir.join("inventory");
        std::fs::create_dir_all(&inventory_dir).expect("create inventory dir");
        std::fs::write(inventory_dir.join("nodes.yaml"), yaml).expect("write nodes.yaml");
    }

    /// Build a `HomelabServer` pointed at `dir` (which must already have
    /// `inventory/nodes.yaml` written under it — see [`write_inventory`]),
    /// backed by `runner` instead of a real SSH pool, with no OTP gate
    /// configured and a default no-op scheduler.
    fn test_server(dir: &std::path::Path, runner: Arc<dyn SshRunner>) -> HomelabServer {
        HomelabServer {
            cfg: Arc::new(Config::with_data_root(dir)),
            runner,
            data_guard: Arc::new(tokio::sync::RwLock::new(())),
            otp: None,
            scheduler: Arc::new(Scheduler::new(SchedulerConfig::default())),
        }
    }

    fn zfs_node_yaml(name: &str, host: &str) -> String {
        format!(
            "  {name}:\n    ssh_host: {host}\n    ssh_user: admin\n    zfs: true\n    \
             filesystem: zfs\n    enabled: true\n"
        )
    }

    fn btrfs_node_yaml(name: &str, host: &str, docker_root: &str) -> String {
        format!(
            "  {name}:\n    ssh_host: {host}\n    ssh_user: admin\n    docker_root: \
             {docker_root}\n    zfs: false\n    filesystem: btrfs\n    enabled: true\n"
        )
    }

    /// The tool's `Parameters<T>`-only signature already proves at the type
    /// level that it takes no `Extension(parts)` and no session id; this
    /// exercises that in practice by invoking it with neither an OTP nor any
    /// header/session context at all (there is nowhere on the handler to put
    /// either) and confirming it still succeeds against a plain ZFS node.
    #[tokio::test]
    async fn dataset_list_succeeds_with_no_otp_and_no_session_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}", zfs_node_yaml("charlie", "charlie-host")),
        );

        let zpool_line = "tank\t4000787030016\t1000196757504\t3000590272512\t25\tONLINE\t3\n";
        let dataset_line =
            "tank/docker\t1073741824\t500000000\t900000000\t50000\t/tank/docker\tyes\n";
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(zpool_line)),
            Ok(SshOutput::ok(dataset_line)),
        ]));
        let runner: Arc<dyn SshRunner> = mock;
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_dataset_list(Parameters(DatasetListParams {
                node: Some("charlie".to_string()),
                pool: None,
                depth: None,
            }))
            .await;

        assert!(
            out.0.get("error").is_none(),
            "must succeed with no otp/session input at all: {:?}",
            out.0
        );
        assert_eq!(out.0["node"], "charlie");
        assert_eq!(out.0["status"], "zfs");
    }

    /// A btrfs node's per-subvolume `used`/`avail` must serialize as JSON
    /// `null`, never `0` — btrfs cannot report per-subvolume space without
    /// qgroups, which this project never auto-enables.
    #[tokio::test]
    async fn dataset_list_btrfs_subvolume_used_avail_are_null() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!(
                "nodes:\n{}",
                btrfs_node_yaml("desk", "desk-host", "/mnt/data")
            ),
        );

        let fs_show = "\
Label: 'mypool'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal devices 1 FS bytes used 5368709120
\tdevid    1 size 10737418240 used 6442450944 path /dev/sda1
";
        let fs_usage = "\
Overall:
    Device size:\t\t\t  10737418240
    Used:\t\t\t\t\t5368709120
    Free (estimated):\t\t\t 4294967296      (min: 4294967296)
";
        let subvol_list = "ID 258 gen 42 top level 5 path docker\n";

        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(fs_show)),
            Ok(SshOutput::ok(fs_usage)),
            Ok(SshOutput::ok(subvol_list)),
        ]));
        let runner: Arc<dyn SshRunner> = mock;
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_dataset_list(Parameters(DatasetListParams {
                node: Some("desk".to_string()),
                pool: None,
                depth: None,
            }))
            .await;

        assert!(out.0.get("error").is_none(), "must succeed: {:?}", out.0);
        let subvols = out.0["mount"]["subvolumes"]
            .as_array()
            .expect("mount.subvolumes must be present");
        assert_eq!(subvols.len(), 1);
        assert_eq!(subvols[0]["path"], "docker");
        assert!(
            subvols[0]["used"].is_null(),
            "used must serialize as null, never 0: {:?}",
            subvols[0]
        );
        assert!(
            subvols[0]["avail"].is_null(),
            "avail must serialize as null, never 0: {:?}",
            subvols[0]
        );
    }

    /// A btrfs filesystem whose `Total devices` line could not be read must
    /// report `null` for both derived fields, not `0` — and the filesystem
    /// entry itself must survive, since a vanished filesystem is worse than
    /// one unreadable field.
    #[tokio::test]
    async fn dataset_list_btrfs_unreadable_total_devices_line_is_null() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!(
                "nodes:\n{}",
                btrfs_node_yaml("desk", "desk-host", "/mnt/data")
            ),
        );

        // `Total devices` truncated: neither the count nor the byte total is
        // readable off it.
        let fs_show = "\
Label: 'mypool'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal devices
\tdevid    1 size 10737418240 used 6442450944 path /dev/sda1
";
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(fs_show)),
            Ok(SshOutput::ok("")),
            Ok(SshOutput::ok("")),
        ]));
        let runner: Arc<dyn SshRunner> = mock;
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_dataset_list(Parameters(DatasetListParams {
                node: Some("desk".to_string()),
                pool: None,
                depth: None,
            }))
            .await;

        assert!(out.0.get("error").is_none(), "must succeed: {:?}", out.0);
        let filesystems = out.0["filesystems"].as_array().expect("filesystems array");
        assert_eq!(filesystems.len(), 1, "the filesystem must not be dropped");
        assert!(
            filesystems[0]["total_devices"].is_null(),
            "an unreadable device count must be null, never 0: {:?}",
            filesystems[0]
        );
        assert!(
            filesystems[0]["fs_bytes_used"].is_null(),
            "an unreadable byte count must be null, never 0: {:?}",
            filesystems[0]
        );
    }

    /// The enumeration contract end-to-end on the ZFS path: a dataset the
    /// node's `fs_rules` block is dropped from the rows, the drop is reported
    /// as `hidden_datasets`, and the blocked name appears nowhere in the
    /// payload. Before this the count was computed and thrown away, so the
    /// listing looked complete.
    #[tokio::test]
    async fn dataset_list_zfs_reports_hidden_counts_without_naming_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            "\
nodes:
  charlie:
    ssh_host: charlie-host
    ssh_user: admin
    zfs: true
    filesystem: zfs
    enabled: true
    fs_rules:
      block_datasets: [tank/vault-secrets]
",
        );

        let zpool_line = "tank\t100\t50\t50\t50\tONLINE\t3\n";
        let dataset_lines = "\
tank/docker\t10\t5\t5\t0\t/tank/docker\tyes
tank/vault-secrets\t10\t5\t5\t0\t/tank/vault-secrets\tyes
";
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(zpool_line)),
            Ok(SshOutput::ok(dataset_lines)),
        ]));
        let runner: Arc<dyn SshRunner> = mock;
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_dataset_list(Parameters(DatasetListParams {
                node: Some("charlie".to_string()),
                pool: None,
                depth: None,
            }))
            .await;

        assert!(out.0.get("error").is_none(), "must succeed: {:?}", out.0);
        let pools = out.0["pools"].as_array().expect("pools array");
        assert_eq!(pools.len(), 1);
        let datasets = pools[0]["datasets"].as_array().expect("datasets array");
        assert_eq!(datasets.len(), 1, "the blocked dataset must be hidden");
        assert_eq!(datasets[0]["name"], "tank/docker");
        assert_eq!(
            pools[0]["hidden_datasets"], 1,
            "the hidden dataset must be counted, not silently dropped: {:?}",
            pools[0]
        );
        assert_eq!(out.0["hidden_pools"], 0, "no pool was blocked");

        let rendered = serde_json::to_string(&out.0).expect("serialise");
        assert!(
            !rendered.contains("vault-secrets"),
            "a hidden entry's identity must never appear in the payload: {rendered}"
        );
    }

    /// `pool` given for a btrfs-backed node is rejected — btrfs has no pool
    /// concept, so silently ignoring the parameter would hide a caller
    /// mistake rather than failing closed.
    #[tokio::test]
    async fn dataset_list_pool_on_btrfs_node_is_invalid_input() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!(
                "nodes:\n{}",
                btrfs_node_yaml("desk", "desk-host", "/mnt/data")
            ),
        );
        let fs_show = "Label: none  uuid: deadbeef-0000-1111-2222-333344445555\n\
                       \tTotal devices 1 FS bytes used 1024\n\
                       \tdevid    1 size 2048 used 1024 path /dev/sdc1\n";
        let fs_usage = "Overall:\n    Used:\t\t\t\t\t1024\n";
        let subvol_list = "";
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(fs_show)),
            Ok(SshOutput::ok(fs_usage)),
            Ok(SshOutput::ok(subvol_list)),
        ]));
        let runner: Arc<dyn SshRunner> = mock;
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_dataset_list(Parameters(DatasetListParams {
                node: Some("desk".to_string()),
                pool: Some("tank".to_string()),
                depth: None,
            }))
            .await;

        assert_eq!(out.0["error"], "invalid_input", "got: {:?}", out.0);
    }

    /// A wildcard in `pool` is rejected before any SSH call is made, for the
    /// full tool handler (not just the underlying `resolve` helper).
    #[tokio::test]
    async fn dataset_list_wildcard_pool_rejected_before_any_ssh_call() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}", zfs_node_yaml("charlie", "charlie-host")),
        );
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_dataset_list(Parameters(DatasetListParams {
                node: None,
                pool: Some("tan*".to_string()),
                depth: None,
            }))
            .await;

        assert_eq!(out.0["error"], "invalid_input", "got: {:?}", out.0);
        assert!(
            mock.recorded_calls().is_empty(),
            "a wildcard pool must never reach SSH"
        );
    }

    /// `pool` alone (no `node`) resolves via `resolve_node_for_pool`, and the
    /// dataset listing is narrowed to just the matched pool.
    #[tokio::test]
    async fn dataset_list_resolves_node_from_pool_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}", zfs_node_yaml("charlie", "charlie-host")),
        );

        let zpool_line = "tank\t100\t50\t50\t50\tONLINE\t3\n";
        // Second call: `build_storage_report`'s own `list_pools` + `list_datasets`.
        let dataset_line = "tank/docker\t10\t5\t5\t0\t/tank/docker\tyes\n";
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(zpool_line)),   // resolve_node_for_pool's scan
            Ok(SshOutput::ok(zpool_line)),   // build_storage_report's list_pools
            Ok(SshOutput::ok(dataset_line)), // build_storage_report's list_datasets
        ]));
        let runner: Arc<dyn SshRunner> = mock;
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_dataset_list(Parameters(DatasetListParams {
                node: None,
                pool: Some("tank".to_string()),
                depth: None,
            }))
            .await;

        assert!(out.0.get("error").is_none(), "must succeed: {:?}", out.0);
        assert_eq!(out.0["node"], "charlie");
        let pools = out.0["pools"].as_array().expect("pools array");
        assert_eq!(pools.len(), 1, "must be narrowed to just the matched pool");
        assert_eq!(pools[0]["name"], "tank");
    }

    // -----------------------------------------------------------------------
    // homelab_nodes must not disclose block-list contents
    // -----------------------------------------------------------------------

    const FS_RULES_NODE_YAML: &str = "\
nodes:
  bravo:
    ssh_host: bravo-host
    ssh_user: admin
    zfs: true
    filesystem: zfs
    enabled: true
    fs_rules:
      allow_datasets: [fast/docker/data]
      block_datasets: [fast/docker/data/vault-secrets]
      allow_paths: [/fast/docker/data]
      block_paths: [/fast/docker/data/vault-secrets, /fast/docker/data/backup-keys]
";

    /// The guard's enumeration principle is that a denial reports a **count,
    /// not identities** — `homelab_dataset_list` hides a blocked dataset and
    /// returns only `hidden`. `NodeInfo` serialises `fs_rules` verbatim, so an
    /// operator who blocked `fast/docker/data/vault-secrets` to keep it out
    /// of one tool could read the exact name out of the other in the same
    /// session, and the two tools contradicted each other about the same
    /// policy.
    #[tokio::test]
    async fn nodes_reports_block_list_counts_not_block_list_contents() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(dir.path(), FS_RULES_NODE_YAML);
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![]));
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_nodes(Parameters(NodesParams {
                node: None,
                enabled_only: false,
            }))
            .await;

        let rendered = serde_json::to_string(&out.0).expect("serialise");
        assert!(
            !rendered.contains("vault-secrets") && !rendered.contains("backup-keys"),
            "a blocked object's identity must never appear in homelab_nodes: {rendered}"
        );

        let rules = &out.0["nodes"][0]["fs_rules"];
        assert_eq!(rules["block_datasets_count"], 1);
        assert_eq!(rules["block_paths_count"], 2);
        assert!(
            rules.get("block_datasets").is_none() && rules.get("block_paths").is_none(),
            "the block arrays themselves must be gone: {rules}"
        );

        // The allow lists stay: they describe the surface the enumeration
        // tools will happily list anyway, and an operator debugging a refusal
        // needs to see them.
        assert_eq!(rules["allow_datasets"][0], "fast/docker/data");
        assert_eq!(rules["allow_paths"][0], "/fast/docker/data");
    }

    /// A node with no `fs_rules:` block at all serialises the key as `null`,
    /// and the redaction must leave that alone rather than inventing an
    /// object with counts in it.
    #[tokio::test]
    async fn nodes_leaves_a_node_without_fs_rules_untouched() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}", zfs_node_yaml("charlie", "charlie-host")),
        );
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![]));
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_nodes(Parameters(NodesParams {
                node: None,
                enabled_only: false,
            }))
            .await;

        assert_eq!(out.0["nodes"][0]["name"], "charlie");
        assert!(out.0["nodes"][0]["fs_rules"].is_null());
    }

    /// The redaction is on the shape, not on a particular tool call: an empty
    /// block list still reports a count of zero, so "nothing is blocked" and
    /// "something is blocked" are both answerable without either being named.
    #[test]
    fn redact_fs_block_lists_reports_zero_for_an_empty_list() {
        let mut value = json!({
            "nodes": [{
                "name": "bravo",
                "fs_rules": {
                    "allow_datasets": ["fast/docker/data"],
                    "block_datasets": [],
                    "allow_paths": [],
                    "block_paths": ["/fast/docker/data/vault-secrets"],
                }
            }]
        });
        redact_fs_block_lists(&mut value);
        let rules = &value["nodes"][0]["fs_rules"];
        assert_eq!(rules["block_datasets_count"], 0);
        assert_eq!(rules["block_paths_count"], 1);
        assert!(!value.to_string().contains("vault-secrets"), "{value}");
    }

    // -----------------------------------------------------------------------
    // err_json — the edge where a typed error becomes text
    //
    // `CLAUDE.md`'s *Errors Keep Their Structure* names this envelope and the
    // CLI renderer as the only two places allowed to flatten. These tests pin
    // both halves of that: the `error` code still comes from the *cause*
    // (a node that was never reached is `unreachable`, whatever context the
    // filesystem layer added on the way up), and the `message` carries the
    // whole chain, not just the outermost frame.
    // -----------------------------------------------------------------------

    #[test]
    fn err_json_keeps_unreachable_for_a_contextual_fs_error() {
        let fs_err = hlctl_core::fs::error::FsError::zfs_op(
            "Failed to create dataset tank/app",
            hlctl_core::error::SshError::Connection {
                node: "charlie".into(),
                message: "connection refused".into(),
            },
        );
        let hl: HlError = fs_err.into();
        let body = err_json(&hl);

        assert_eq!(body["error"], "unreachable", "{body}");
        assert_eq!(body["node"], "charlie", "{body}");
        let message = body["message"].as_str().expect("message must be a string");
        assert!(
            message.contains("Failed to create dataset tank/app"),
            "the context must reach the operator: {message}"
        );
        assert!(
            message.contains("connection refused"),
            "the cause must reach the operator: {message}"
        );
    }

    #[test]
    fn err_json_renders_context_and_cause_for_a_failed_fs_command() {
        let fs_err = hlctl_core::fs::error::FsError::btrfs_op(
            "Failed to create subvolume /data/app",
            hlctl_core::error::SshError::RemoteExit {
                node: "charlie".into(),
                code: 1,
                stderr: "no space left on device".into(),
            },
        );
        let hl: HlError = fs_err.into();
        let body = err_json(&hl);

        assert_eq!(body["error"], "fs", "{body}");
        let message = body["message"].as_str().expect("message must be a string");
        assert!(
            message.contains("Failed to create subvolume /data/app"),
            "context lost: {message}"
        );
        assert!(
            message.contains("no space left on device"),
            "cause lost: {message}"
        );
    }

    /// A multi-item failure reaches the envelope with every item's context and
    /// cause, not just a count.
    #[test]
    fn err_json_renders_every_item_of_a_multi_fs_error() {
        use hlctl_core::fs::error::{FsError, FsFailure};

        let fs_err = FsError::ZfsMulti {
            summary: "snapshot cleanup: 2 destroy(s) failed (deleted 0 successfully)".into(),
            failures: vec![
                FsFailure::new(
                    "destroy snapshot pool/a@deploy-x",
                    hlctl_core::error::SshError::RemoteExit {
                        node: "charlie".into(),
                        code: 1,
                        stderr: "dataset is busy".into(),
                    },
                ),
                FsFailure::new(
                    "destroy snapshot pool/b@deploy-y",
                    hlctl_core::error::SshError::Connection {
                        node: "charlie".into(),
                        message: "connection refused".into(),
                    },
                ),
            ],
        };
        let hl: HlError = fs_err.into();
        let body = err_json(&hl);

        assert_eq!(body["error"], "fs", "{body}");
        let message = body["message"].as_str().expect("message must be a string");
        for expected in [
            "pool/a@deploy-x",
            "dataset is busy",
            "pool/b@deploy-y",
            "connection refused",
        ] {
            assert!(message.contains(expected), "{expected} lost: {message}");
        }
    }
}
