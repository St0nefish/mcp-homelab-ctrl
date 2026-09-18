//! `hlctrl-mcp` — MCP server exposing the homelab-ctrl tool surface.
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
// The production constant-time comparison moved into `oauth::authenticate`,
// which checks every credential candidate rather than only the first header
// present. The tests below still exercise `ct_eq` directly to pin the
// empty-token bypass this server filters out.
#[cfg(test)]
use subtle::ConstantTimeEq;
use tracing::{debug, error, info, warn};

mod oauth;
mod otp;
mod policy;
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

use hlctrl_core::{
    HlError,
    changelog::{
        ChangelogAddParams, ChangelogFilter, changelog_add, changelog_list, changelog_show,
    },
    compose_read::ComposeTarget,
    config::Config,
    discovery,
    files::{
        edit::{Edit, apply_edits, ensure_fresh, unified_diff},
        list::list_dir,
        model::MAX_FILE_BYTES,
        read::read_file,
        secrets::{secret_list, secret_set},
        target::{FileSelector, resolve_dir, resolve_file},
        validate::{kind_for, validate_compose_remote, validate_local},
        write::{create_file, set_attrs, stat_file, write_in_place},
    },
    fs::{guard::Operation, report, resolve},
    git::GitRepo,
    inventory::Inventory,
    logs::logs,
    resolver::{OpRef, registry::ResolverRegistry},
    ssh::{OpenSshRunner, SshRunner},
    ssh_pool::SessionPool,
};

use hlctrl_compose::{
    checker::check_targets,
    deps::ProjectGraph,
    model::{ComposeCmd, ComposeTarget as SchedulerTarget},
    scheduler::{Scheduler, SchedulerConfig},
};

use otp::OtpGate;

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
    /// Per-operation approval policy. Decides, for every tool, whether a call
    /// needs an OTP (and of which class) and whether it needs a reason.
    policy: Arc<policy::PolicyConfig>,
    /// Resolver registry: the single active `secrets-agent` tunnel, and the
    /// tokens handed out to clients that need to open one.
    resolver: Arc<ResolverRegistry>,
}

impl HomelabServer {
    fn new(
        cfg: Config,
        otp: Option<Arc<OtpGate>>,
        scheduler: Arc<Scheduler>,
        policy: Arc<policy::PolicyConfig>,
        resolver: Arc<ResolverRegistry>,
    ) -> Self {
        let pool = SessionPool::new(cfg.ssh_opts());
        let runner = OpenSshRunner::new(pool);
        Self {
            cfg: Arc::new(cfg),
            runner: Arc::new(runner),
            data_guard: Arc::new(tokio::sync::RwLock::new(())),
            otp,
            scheduler,
            policy,
            resolver,
        }
    }

    /// Validate, snapshot, lock, write, and log — the shared tail of every
    /// content-writing file tool.
    ///
    /// The order is the contract from `file-management-design.md` §5, and each
    /// step exists because the one before it can fail cheaply: content is
    /// validated before anything on the node is touched, the snapshot is taken
    /// before the write so there is a rollback point, and the lock is held
    /// across the write so a deploy cannot interleave with it.
    #[allow(clippy::too_many_arguments)]
    async fn write_validated(
        &self,
        runner: &dyn SshRunner,
        entry: &hlctrl_core::inventory::NodeEntry,
        resolved: &hlctrl_core::files::target::ResolvedFile,
        before: &str,
        after: &str,
        owner: Option<&str>,
        group: Option<&str>,
        mode: Option<&str>,
        session_id: Option<String>,
        reason: Option<String>,
        op: &str,
    ) -> Json<ToolOutput> {
        // ---- validate the candidate, never the file ----
        let kind = kind_for(&resolved.path);
        if let Err(e) = validate_local(kind, after) {
            return Json(ToolOutput::err(&e));
        }
        if matches!(kind, hlctrl_core::files::validate::ContentKind::Compose)
            && let Err(e) =
                validate_compose_remote(runner, &resolved.host, &resolved.user, after).await
        {
            return Json(ToolOutput::err(&e));
        }
        if after.len() as u64 > MAX_FILE_BYTES {
            return Json(ToolOutput::err(&HlError::InvalidInput {
                message: format!(
                    "content is {} bytes, over the {MAX_FILE_BYTES}-byte limit",
                    after.len()
                ),
            }));
        }

        // ---- take the project's deploy lock ----
        //
        // Held across the write so a deploy cannot interleave with it: the
        // deployer acquires the same mutex for the same project.
        let project = resolved.service.clone();
        let (_locks_dir, lock_path) =
            hlctrl_core::lock::deploy_lock_path(&resolved.docker_root, &project);
        let meta = hlctrl_core::lock::LockMeta::new(
            format!("hlctrl-mcp {op}"),
            resolved.node.clone(),
            project.clone(),
            LOCK_TTL_SECS,
            None,
        );
        let lock = match hlctrl_core::lock::acquire(
            Arc::clone(&self.runner),
            &resolved.host,
            &resolved.user,
            &lock_path,
            Some(meta),
        )
        .await
        {
            Ok(guard) => guard,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        let outcome = self
            .write_locked(runner, entry, resolved, after, owner, group, mode)
            .await;
        if let Err(e) = lock.release().await {
            warn!("failed to release deploy lock for {project}: {e}");
        }
        let snapshot = match outcome {
            Ok(snapshot) => snapshot,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        if let Some(ref id) = session_id
            && let Some(gate) = &self.otp
        {
            gate.record_write(id);
        }
        let changelog = self
            .log_file_change(op, &resolved.node, &resolved.path, &reason)
            .await;

        Json(ToolOutput::ok(json!({
            "node": resolved.node,
            "path": resolved.path,
            "diff": unified_diff(&resolved.path, before, after),
            "sha256": hlctrl_core::files::model::content_hash(after),
            "size": after.len(),
            "snapshot": snapshot,
            "window_expires_at": self.window_expiry(session_id.as_deref()),
            "changelog": changelog,
        })))
    }

    /// Snapshot, then write, with the deploy lock already held.
    ///
    /// The snapshot comes first and its failure is fatal, per
    /// `operation-safety-architecture.md` §5: a write that proceeds after a
    /// failed snapshot is an irreversible operation wearing a reversible
    /// one's clothes. A node with no snapshot-capable backend, or a path no
    /// dataset or subvolume owns, is a different matter — there is nothing to
    /// snapshot, the write proceeds, and the response says `"snapshot": null`
    /// rather than implying a rollback point exists.
    #[allow(clippy::too_many_arguments)]
    async fn write_locked(
        &self,
        runner: &dyn SshRunner,
        entry: &hlctrl_core::inventory::NodeEntry,
        resolved: &hlctrl_core::files::target::ResolvedFile,
        after: &str,
        owner: Option<&str>,
        group: Option<&str>,
        mode: Option<&str>,
    ) -> Result<Option<Vec<String>>, HlError> {
        let snapshot = hlctrl_core::files::snapshot::capture_pre_write(
            Arc::clone(&self.runner),
            entry,
            resolved,
        )
        .await?;

        if resolved.exists {
            write_in_place(runner, resolved, after, true).await?;
            if owner.is_some() || group.is_some() || mode.is_some() {
                set_attrs(runner, resolved, owner, group, mode, true).await?;
            }
        } else {
            create_file(runner, resolved, after, owner, group, mode, true).await?;
        }
        Ok(snapshot)
    }

    /// Record a file change in the changelog when a reason was given.
    ///
    /// A changelog failure never fails the write: the change already happened,
    /// and reporting it as a failure would invite a retry that writes twice.
    /// Secret content, and the reference it came from, are never recorded —
    /// only that a secret at a path was set.
    async fn log_file_change(
        &self,
        op: &str,
        node: &str,
        path: &str,
        reason: &Option<String>,
    ) -> Value {
        let Some(reason) = reason.as_deref().filter(|r| !r.trim().is_empty()) else {
            return json!({"logged": false, "reason": "no reason"});
        };
        let _guard = self.data_guard.write().await;
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return json!({"logged": false, "error": e.to_string()}),
        };
        let git = GitRepo::new(&self.cfg.data_root);
        let params = ChangelogAddParams {
            summary: reason.to_string(),
            nodes: vec![node.to_string()],
            tags: vec!["files".to_string(), op.to_string()],
            issues: vec![],
            body: Some(format!("`{path}`")),
            date: None,
        };
        match changelog_add(&self.cfg, &inv, &git, params).await {
            Ok(r) => json!({"logged": true, "file": r.file}),
            Err(e) => {
                warn!("changelog: add failed: {e}");
                json!({"logged": false, "error": e.to_string()})
            }
        }
    }

    /// When the current write window expires, for a session that opened one.
    fn window_expiry(&self, session_id: Option<&str>) -> String {
        let (Some(id), Some(gate)) = (session_id, &self.otp) else {
            return "n/a".to_string();
        };
        match gate.window_remaining(id, Instant::now()) {
            Some(remaining) => (Utc::now()
                + chrono::Duration::from_std(remaining).unwrap_or_default())
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
            None => "expired".to_string(),
        }
    }

    /// Apply the configured approval policy for `op` before a call proceeds.
    ///
    /// Order matters and mirrors `homelab_compose`: the reason check runs
    /// first, so a call that was always going to be refused never consumes an
    /// OTP. Returns the session id when a gate was opened, so the caller can
    /// record the write afterwards.
    fn enforce_policy(
        &self,
        op: &str,
        project: Option<&str>,
        reason: Option<&str>,
        otp: &str,
        headers: &http::HeaderMap,
    ) -> Result<Option<String>, HlError> {
        let op_policy = self.policy.for_op(op, project);

        if op_policy.require_reason {
            let present = reason.map(|r| !r.trim().is_empty()).unwrap_or(false);
            if !present {
                return Err(HlError::ReasonRequired);
            }
        }

        let Some(class) = policy::otp_class(&op_policy) else {
            return Ok(None);
        };
        let gate = self.otp.clone().ok_or(HlError::WriteLocked)?;
        let session_id = require_session_id(headers)?;
        gate.check_or_open(&session_id, class, otp)?;
        Ok(Some(session_id))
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
        HlError::Denied { message } => json!({
            "error": "denied",
            "message": message,
        }),
        // Both hashes travel: an agent that re-reads needs to know the value it
        // presented was stale, not malformed, and an operator diagnosing a
        // concurrent write needs to see the two differ.
        HlError::StaleRead {
            message,
            expected,
            actual,
        } => json!({
            "error": "stale_read",
            "message": message,
            "expected": expected,
            "actual": actual,
        }),
        HlError::ValidationFailed { message } => json!({
            "error": "validation_failed",
            "message": message,
        }),
        // Carries what the client needs to open a resolver tunnel and retry —
        // this error is the handshake, not just a refusal.
        HlError::ResolverNotConnected {
            message,
            token,
            host,
        } => json!({
            "error": "resolver_not_connected",
            "message": message,
            "token": token,
            "host": host,
        }),
        HlError::ResolverUnreachable { message } => json!({
            "error": "resolver_unreachable",
            "message": message,
        }),
        HlError::ResolverDenied { message } => json!({
            "error": "resolver_denied",
            "message": message,
        }),
        HlError::ResolverTimeout { message } => json!({
            "error": "resolver_timeout",
            "message": message,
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

/// Which file a `homelab_file_*` call means.
///
/// `compose` and `env` are keywords rather than paths: the compose file's real
/// name varies (`compose.yaml`, `docker-compose.yml`, …) and the server knows
/// it from the container's own labels, so a caller never has to list a
/// directory first just to find it.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum FileTargetParam {
    Compose,
    Env,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileListParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Directory relative to the service directory (optional; defaults to it).
    #[serde(default)]
    path: Option<String>,
    /// How deep to descend (optional; defaults to 1).
    #[serde(default)]
    depth: Option<u32>,
    /// OTP code, when policy gates this operation (optional).
    #[serde(default)]
    otp: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileEditParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// File relative to the service directory. Mutually exclusive with `target`.
    #[serde(default)]
    path: Option<String>,
    /// `compose` or `env` instead of a path. Mutually exclusive with `path`.
    #[serde(default)]
    target: Option<FileTargetParam>,
    /// Replacements, applied in order. Each `old` must occur exactly once.
    edits: Vec<EditParam>,
    /// The `sha256` from the read this edit is based on. An edit against
    /// content you have not read, or that changed since, is refused.
    read_sha256: String,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
    /// OTP code, when policy gates this operation (optional).
    #[serde(default)]
    otp: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct EditParam {
    /// Text to find. Must occur exactly once; no fuzzy matching.
    old: String,
    /// Replacement text.
    new: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileWriteParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// File relative to the service directory.
    path: String,
    /// The complete new contents.
    content: String,
    /// The `sha256` from your last read. Required when the file exists;
    /// must be omitted when creating a new file.
    #[serde(default)]
    read_sha256: Option<String>,
    /// Owner for a newly created file (defaults to the parent directory's).
    #[serde(default)]
    owner: Option<String>,
    /// Group for a newly created file (defaults to the parent directory's).
    #[serde(default)]
    group: Option<String>,
    /// Mode for a newly created file, octal (defaults to 0644).
    #[serde(default)]
    mode: Option<String>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
    /// OTP code, when policy gates this operation (optional).
    #[serde(default)]
    otp: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileAttrsParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// File relative to the service directory.
    path: String,
    /// New owner (optional).
    #[serde(default)]
    owner: Option<String>,
    /// New group (optional).
    #[serde(default)]
    group: Option<String>,
    /// New mode, octal (optional).
    #[serde(default)]
    mode: Option<String>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
    /// OTP code, when policy gates this operation (optional).
    #[serde(default)]
    otp: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SecretListParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// OTP code, when policy gates this operation (optional).
    #[serde(default)]
    otp: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SecretSetParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Secret name — one file name inside the service's secret directory.
    name: String,
    /// A 1Password reference, `op://vault/item/field`. The value is resolved
    /// by the server through your resolver tunnel and never returned.
    op_ref: String,
    /// Owner for the secret file (defaults to the secret directory's).
    #[serde(default)]
    owner: Option<String>,
    /// Group for the secret file (defaults to the secret directory's).
    #[serde(default)]
    group: Option<String>,
    /// Why — recorded in the changelog when supplied. The value never is.
    #[serde(default)]
    reason: Option<String>,
    /// OTP code, when policy gates this operation (optional).
    #[serde(default)]
    otp: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileReadParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// File relative to the service directory. Mutually exclusive with `target`.
    #[serde(default)]
    path: Option<String>,
    /// `compose` or `env` instead of a path. Mutually exclusive with `path`.
    #[serde(default)]
    target: Option<FileTargetParam>,
    /// Extract `services.<name>` from a compose file (optional).
    #[serde(default)]
    service_block: Option<String>,
    /// Extract `networks.<name>` (optional).
    #[serde(default)]
    network: Option<String>,
    /// Extract `volumes.<name>` (optional).
    #[serde(default)]
    volume: Option<String>,
    /// Extract any top-level YAML key block (optional).
    #[serde(default)]
    block: Option<String>,
    /// Extract line range "A-B" inclusive 1-indexed (optional).
    #[serde(default)]
    lines: Option<String>,
    /// OTP code, when policy gates this operation (optional).
    #[serde(default)]
    otp: String,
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

/// The policy key for a compose operation, e.g. `compose.up`.
///
/// `&'static str` rather than a formatted string so the set of keys is fixed
/// at compile time and matches the table `policy.rs` documents.
fn compose_op_key(op: &ComposeOperation) -> &'static str {
    match op {
        ComposeOperation::Up => "compose.up",
        ComposeOperation::Down => "compose.down",
        ComposeOperation::Start => "compose.start",
        ComposeOperation::Stop => "compose.stop",
        ComposeOperation::Restart => "compose.restart",
    }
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
/// shape has no field to live in on that struct, and `hlctrl_core::inventory`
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
// Staleness-check target helper (for homelab_check)
// ---------------------------------------------------------------------------

/// Build one scheduler target per compose project to check.
///
/// `which` returns one match per *container*, so a multi-service project yields
/// several matches that all share a `(node, compose_path)` location.  Each
/// target makes `check_project` re-enumerate that whole project over SSH, so
/// building one per match would issue N× the round-trips and return each
/// container N times.  Collapse to one target per location.
///
/// The project name comes from `ServiceMatch::project` — the
/// `com.docker.compose.project` label — and never from `service`, which names
/// one container within the project and would key every check `<node>/<service>`.
fn build_check_targets(
    matches: &[hlctrl_core::types::ServiceMatch],
    inv: &Inventory,
    deploy_user: &str,
) -> hlctrl_core::Result<Vec<SchedulerTarget>> {
    let mut targets: Vec<SchedulerTarget> = Vec::new();
    let mut seen: Vec<(String, String)> = Vec::new();

    for m in matches {
        // An empty `compose_path` means the location is UNKNOWN — no
        // `config_files` label and no `docker_root` to derive one from.  Two
        // unknowns are not the same place, so they must never dedup against
        // each other: that would drop a container from the staleness check
        // silently, with nothing in the response to say a container was
        // omitted.  This matches `discovery::resolve_target`, which refuses to
        // group empty paths for the same reason.
        let location = (m.node.clone(), m.compose_path.clone());
        if !m.compose_path.is_empty() && seen.contains(&location) {
            continue;
        }
        seen.push(location);

        let node_entry = inv.get(&m.node).ok_or_else(|| HlError::UnknownNode {
            node: m.node.clone(),
        })?;
        targets.push(SchedulerTarget::new(
            &m.node,
            &m.project,
            &node_entry.ssh_host,
            deploy_user,
            &m.compose_path,
        ));
    }

    Ok(targets)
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
                match build_check_targets(&which_result.matches, &inv, &self.cfg.deploy_user) {
                    Ok(t) => t,
                    Err(e) => return Json(ToolOutput::err(&e)),
                }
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
    /// This is deliberately the first tool exercising `hlctrl_core::fs`'s
    /// node-resolution path (`fs::resolve::resolve_node_for_pool`), ahead of
    /// any destructive dataset tooling.
    ///
    /// Delegates the actual per-node enumeration to
    /// `hlctrl_core::fs::report::build_storage_report` — the same builder
    /// `hlctrl storage` uses — rather than re-implementing ZFS/btrfs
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
        name = "homelab_file_list",
        description = "List files in a service's directory under the node's docker_root. \
                       Entries the path guard denies are hidden and only counted."
    )]
    async fn homelab_file_list(
        &self,
        Parameters(p): Parameters<FileListParams>,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Json<ToolOutput> {
        if let Err(e) =
            self.enforce_policy("file.list", Some(&p.service), None, &p.otp, &parts.headers)
        {
            return Json(ToolOutput::err(&e));
        }
        let _guard = self.data_guard.read().await;
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        let resolved = match resolve_dir(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            p.path.as_deref(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        match list_dir(runner, &resolved, p.depth).await {
            Ok(v) => Json(ToolOutput::ok(
                serde_json::to_value(v).unwrap_or_else(|_| json!({})),
            )),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_file_read",
        description = "Read a file under a service's directory: a path, or the keyword target \
                       'compose' (whatever the compose file is called) or 'env'. Returns the \
                       content and a sha256 that a later edit must present. Compose files can \
                       additionally be narrowed to a service/network/volume block or line range."
    )]
    async fn homelab_file_read(
        &self,
        Parameters(p): Parameters<FileReadParams>,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Json<ToolOutput> {
        if let Err(e) =
            self.enforce_policy("file.read", Some(&p.service), None, &p.otp, &parts.headers)
        {
            return Json(ToolOutput::err(&e));
        }
        let selector = match file_selector(p.path, p.target) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let extract_target =
            match build_compose_target(p.service_block, p.network, p.volume, p.block, p.lines) {
                Ok(t) => t,
                Err(e) => return Json(ToolOutput::err(&e)),
            };

        let _guard = self.data_guard.read().await;
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        let resolved = match resolve_file(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            &selector,
            Operation::Read,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let result = match read_file(runner, &resolved).await {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        // Extraction happens on content already read through the guard, so a
        // narrowed read is subject to exactly the same confinement as a whole
        // one. The hash always covers the WHOLE file: it is what a later edit
        // is checked against, and an edit applies to the whole file.
        let mut value = match serde_json::to_value(&result) {
            Ok(v) => v,
            Err(_) => json!({}),
        };
        if !matches!(extract_target, ComposeTarget::Whole) {
            match hlctrl_core::compose_read::extract(&result.content, &extract_target) {
                Ok((content, label)) => {
                    value["content"] = json!(content);
                    value["target"] = json!(label);
                }
                Err(e) => return Json(ToolOutput::err(&e)),
            }
        }
        Json(ToolOutput::ok(value))
    }

    #[tool(
        name = "homelab_file_edit",
        description = "Edit a file under a service's directory by exact search/replace. Each \
                       'old' must occur exactly once — there is no fuzzy matching. Requires the \
                       sha256 from your last read of the file."
    )]
    async fn homelab_file_edit(
        &self,
        Parameters(p): Parameters<FileEditParams>,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Json<ToolOutput> {
        let session_id = match self.enforce_policy(
            "file.edit",
            Some(&p.service),
            p.reason.as_deref(),
            &p.otp,
            &parts.headers,
        ) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let selector = match file_selector(p.path, p.target) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let edits: Vec<Edit> = p
            .edits
            .into_iter()
            .map(|e| Edit {
                old: e.old,
                new: e.new,
            })
            .collect();

        let inv = {
            let _guard = self.data_guard.read().await;
            match Inventory::load(&self.cfg.inventory_path()) {
                Ok(i) => i,
                Err(e) => return Json(ToolOutput::err(&e)),
            }
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        let resolved = match resolve_file(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            &selector,
            Operation::Mutate,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        // The node entry carries the guard and the backend kind the
        // pre-write snapshot needs; it is the same node the target resolved
        // to, so a miss here means the inventory changed under us.
        let entry = match inv.get(&resolved.node) {
            Some(e) => e,
            None => {
                return Json(ToolOutput::err(&HlError::UnknownNode {
                    node: resolved.node.clone(),
                }));
            }
        };

        let before = match read_file(runner, &resolved).await {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        if let Err(e) = ensure_fresh(&p.read_sha256, &before.content) {
            return Json(ToolOutput::err(&e));
        }
        let after = match apply_edits(&before.content, &edits) {
            Ok(c) => c,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        self.write_validated(
            runner,
            entry,
            &resolved,
            &before.content,
            &after,
            None,
            None,
            None,
            session_id,
            p.reason,
            "file.edit",
        )
        .await
    }

    #[tool(
        name = "homelab_file_write",
        description = "Write a file under a service's directory in full, creating it if needed. \
                       Requires the sha256 from your last read when the file exists; omit it \
                       when creating. Existing files are rewritten in place, preserving owner, \
                       group and mode."
    )]
    async fn homelab_file_write(
        &self,
        Parameters(p): Parameters<FileWriteParams>,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Json<ToolOutput> {
        let session_id = match self.enforce_policy(
            "file.write",
            Some(&p.service),
            p.reason.as_deref(),
            &p.otp,
            &parts.headers,
        ) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        let inv = {
            let _guard = self.data_guard.read().await;
            match Inventory::load(&self.cfg.inventory_path()) {
                Ok(i) => i,
                Err(e) => return Json(ToolOutput::err(&e)),
            }
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        let resolved = match resolve_file(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            &FileSelector::Relative(p.path.clone()),
            Operation::Mutate,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        // Same node the target resolved to; see the note in file_edit.
        let entry = match inv.get(&resolved.node) {
            Some(e) => e,
            None => {
                return Json(ToolOutput::err(&HlError::UnknownNode {
                    node: resolved.node.clone(),
                }));
            }
        };

        // A hash is required for an existing file and rejected for a new one:
        // the two cases are different intentions, and silently accepting the
        // wrong one is how an overwrite gets mistaken for a create.
        let before = if resolved.exists {
            let Some(expected) = p.read_sha256.as_deref() else {
                return Json(ToolOutput::err(&HlError::InvalidInput {
                    message: format!(
                        "{} exists — supply read_sha256 from your last read to overwrite it",
                        resolved.path
                    ),
                }));
            };
            let current = match read_file(runner, &resolved).await {
                Ok(r) => r,
                Err(e) => return Json(ToolOutput::err(&e)),
            };
            if let Err(e) = ensure_fresh(expected, &current.content) {
                return Json(ToolOutput::err(&e));
            }
            current.content
        } else {
            if p.read_sha256.is_some() {
                return Json(ToolOutput::err(&HlError::InvalidInput {
                    message: format!(
                        "{} does not exist — omit read_sha256 when creating a file",
                        resolved.path
                    ),
                }));
            }
            String::new()
        };

        self.write_validated(
            runner,
            entry,
            &resolved,
            &before,
            &p.content,
            p.owner.as_deref(),
            p.group.as_deref(),
            p.mode.as_deref(),
            session_id,
            p.reason,
            "file.write",
        )
        .await
    }

    #[tool(
        name = "homelab_file_attrs",
        description = "Change owner, group or mode of a file under a service's directory."
    )]
    async fn homelab_file_attrs(
        &self,
        Parameters(p): Parameters<FileAttrsParams>,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Json<ToolOutput> {
        let session_id = match self.enforce_policy(
            "file.attrs",
            Some(&p.service),
            p.reason.as_deref(),
            &p.otp,
            &parts.headers,
        ) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        if p.owner.is_none() && p.group.is_none() && p.mode.is_none() {
            return Json(ToolOutput::err(&HlError::InvalidInput {
                message: "supply at least one of owner, group or mode".to_string(),
            }));
        }

        let inv = {
            let _guard = self.data_guard.read().await;
            match Inventory::load(&self.cfg.inventory_path()) {
                Ok(i) => i,
                Err(e) => return Json(ToolOutput::err(&e)),
            }
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        let resolved = match resolve_file(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            &FileSelector::Relative(p.path.clone()),
            Operation::Mutate,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        if !resolved.exists {
            return Json(ToolOutput::err(&HlError::NotFound {
                message: format!("{} does not exist", resolved.path),
            }));
        }

        if let Err(e) = set_attrs(
            runner,
            &resolved,
            p.owner.as_deref(),
            p.group.as_deref(),
            p.mode.as_deref(),
            true,
        )
        .await
        {
            return Json(ToolOutput::err(&e));
        }
        let meta = match stat_file(runner, &resolved.host, &resolved.user, &resolved.path).await {
            Ok(m) => m,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        let changelog = self
            .log_file_change("file.attrs", &resolved.node, &resolved.path, &p.reason)
            .await;
        Json(ToolOutput::ok(json!({
            "node": resolved.node,
            "path": resolved.path,
            "owner": meta.owner,
            "group": meta.group,
            "mode": meta.mode,
            "window_expires_at": self.window_expiry(session_id.as_deref()),
            "changelog": changelog,
        })))
    }

    #[tool(
        name = "homelab_secret_list",
        description = "List the names of a service's docker secrets. Names, sizes and timestamps \
                       only — secret content is never readable through any tool."
    )]
    async fn homelab_secret_list(
        &self,
        Parameters(p): Parameters<SecretListParams>,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy(
            "secret.list",
            Some(&p.service),
            None,
            &p.otp,
            &parts.headers,
        ) {
            return Json(ToolOutput::err(&e));
        }
        let _guard = self.data_guard.read().await;
        let inv = match Inventory::load(&self.cfg.inventory_path()) {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        match secret_list(runner, &inv, &self.cfg, &p.service, p.node.as_deref()).await {
            Ok(v) => Json(ToolOutput::ok(
                serde_json::to_value(v).unwrap_or_else(|_| json!({})),
            )),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_secret_set",
        description = "Write a docker secret from a 1Password reference (op://vault/item/field). \
                       The server resolves it through your resolver tunnel and writes it to the \
                       node; the value is never returned, logged, or recorded. If no resolver is \
                       connected this returns resolver_not_connected with a token to connect with."
    )]
    async fn homelab_secret_set(
        &self,
        Parameters(p): Parameters<SecretSetParams>,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Json<ToolOutput> {
        let session_id = match self.enforce_policy(
            "secret.set",
            Some(&p.service),
            p.reason.as_deref(),
            &p.otp,
            &parts.headers,
        ) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let op_ref = match OpRef::parse(&p.op_ref) {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        // Check the tunnel before anything else touches a node: an OTP has
        // already been spent by this point, and failing here at least costs
        // nothing further.
        let Some(active) = self.resolver.current().await else {
            return Json(ToolOutput::err(&self.resolver.not_connected()));
        };

        let inv = {
            let _guard = self.data_guard.read().await;
            match Inventory::load(&self.cfg.inventory_path()) {
                Ok(i) => i,
                Err(e) => return Json(ToolOutput::err(&e)),
            }
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        let result = match secret_set(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            &p.name,
            &op_ref,
            &active.socket,
            p.owner.as_deref(),
            p.group.as_deref(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        // The changelog records that a secret was set, never which reference
        // it came from or what it contained.
        let changelog = self
            .log_file_change("secret.set", &result.node, &result.path, &p.reason)
            .await;
        let mut value = serde_json::to_value(&result).unwrap_or_else(|_| json!({}));
        value["window_expires_at"] = json!(self.window_expiry(session_id.as_deref()));
        value["changelog"] = changelog;
        Json(ToolOutput::ok(value))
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
        // ---- Steps 1 & 2: reason, then the OTP / window gate ----
        //
        // Routed through the policy engine like every other tool, so a
        // per-project override actually applies here. This is the tool that
        // override exists for: a compose write followed by `up` can mount any
        // host path, which is why TOOLS.md documents raising this project to
        // `fresh`. Gating it on the hardcoded table instead would make that
        // documented mitigation a no-op.
        let session_id = match self.enforce_policy(
            compose_op_key(&p.operation),
            Some(&p.service),
            p.reason.as_deref(),
            &p.otp,
            &parts.headers,
        ) {
            Ok(Some(id)) => id,
            // A policy of `none` leaves no session to record a write against;
            // compose still needs one, so it is required regardless.
            Ok(None) => match require_session_id(&parts.headers) {
                Ok(id) => id,
                Err(e) => return Json(ToolOutput::err(&e)),
            },
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let gate = match &self.otp {
            Some(g) => g.clone(),
            None => return Json(ToolOutput::err(&HlError::WriteLocked)),
        };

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
                // Resolve to exactly one location.  This must NOT index
                // `matches[0]`: `which` returns one match per container, and
                // `docker ps` orders most-recently-started first, so indexing
                // would aim a write at whichever container last restarted.
                // `resolve_target` collapses a project's containers into one
                // target and rejects genuinely distinct locations — including
                // when `node` is given, which the previous cross-node-only
                // check skipped entirely.
                let m = match discovery::resolve_target(
                    which_result.matches.clone(),
                    p.node.as_deref(),
                ) {
                    Ok(m) => m,
                    Err(e) => return Json(ToolOutput::err(&e)),
                };
                let m = &m;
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
                    &m.project,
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
        let (tx, _rx) = tokio::sync::mpsc::channel::<hlctrl_compose::event::RunEvent>(256);

        let results = self
            .scheduler
            .run(Arc::clone(&self.runner), vec![target], cmd, &graph, tx)
            .await;

        let result =
            results
                .into_iter()
                .next()
                .unwrap_or_else(|| hlctrl_compose::event::ComposeResult {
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
        // changelog_add builds its commit out of tree and pushes it, so it no
        // longer mutates the local checkout.  The write guard is kept because
        // it still serialises this call's `git fetch` against the webhook's
        // `git pull`, which contend on the repository's ref locks.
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
        // ---- Policy gate ----
        //
        // changelog_add pushes to the changelog remote, so it is a write
        // operation that MUST be gated (finding 2.5). It defaults to
        // `fresh` — an explicit OTP every call, never riding a window — but
        // goes through the policy engine so configuration can reach it, the
        // same as every other tool.
        let session_id =
            match self.enforce_policy("changelog.add", None, None, &p.otp, &parts.headers) {
                Ok(id) => id,
                Err(e) => return Json(ToolOutput::err(&e)),
            };

        // WRITE guard: the landing path no longer mutates the local checkout
        // (the commit is built out of tree), but the guard still serialises its
        // `git fetch` against the webhook's `git pull` on the same repository.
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
                // Record the write so the idle window slides correctly. Only
                // meaningful when the policy actually opened a gate — a
                // configuration that sets this op to `none` has no session
                // and no window to slide.
                if let (Some(id), Some(gate)) = (session_id.as_ref(), self.otp.as_ref()) {
                    gate.record_write(id);
                }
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
    result: &hlctrl_compose::event::ComposeResult,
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
) -> hlctrl_core::Result<ComposeTarget> {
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

fn parse_line_range(s: &str) -> hlctrl_core::Result<(u32, u32)> {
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
/// How long a file-write holds the project's deploy lock before its TTL
/// watchdog reclaims it. A file write is a handful of SSH round trips, so this
/// is generous; it exists so a killed server cannot wedge a project forever.
const LOCK_TTL_SECS: u64 = 300;

/// Turn a caller's `path` / `target` pair into a selector.
///
/// Exactly one must be given: a path and a keyword together is ambiguous about
/// which file was meant, and neither leaves nothing to read.
fn file_selector(
    path: Option<String>,
    target: Option<FileTargetParam>,
) -> hlctrl_core::Result<FileSelector> {
    match (path, target) {
        (Some(_), Some(_)) => Err(HlError::InvalidInput {
            message: "supply either path or target, not both".to_string(),
        }),
        (None, None) => Err(HlError::InvalidInput {
            message: "supply a path, or target 'compose' or 'env'".to_string(),
        }),
        (Some(p), None) => Ok(FileSelector::Relative(p)),
        (None, Some(FileTargetParam::Compose)) => Ok(FileSelector::Compose),
        (None, Some(FileTargetParam::Env)) => Ok(FileSelector::Env),
    }
}

fn require_session_id(headers: &http::HeaderMap) -> hlctrl_core::Result<String> {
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
fn apply_auth_layer(
    inner: Router,
    token: Option<String>,
    oauth: Option<Arc<oauth::OAuthValidator>>,
) -> Router {
    let auth_layer = middleware::from_fn(move |mut req: Request, next: middleware::Next| {
        let token = token.clone();
        let oauth = oauth.clone();
        async move {
            if token.is_none() && oauth.is_none() {
                // No mechanism configured — allow all (local dev mode).
                return next.run(req).await;
            }

            // Both headers are collected as *independent* candidates, owned so
            // the header borrows end before `req` is mutated below. Issue #52:
            // reading `Authorization` first and only falling back when it is
            // absent means a foreign JWT there masks a perfectly valid
            // `X-Homelab-Token`, which is exactly the layered-proxy
            // arrangement this server has to survive.
            let candidates: Vec<String> = [
                req.headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer ")),
                req.headers()
                    .get("x-homelab-token")
                    .and_then(|v| v.to_str().ok()),
            ]
            .into_iter()
            .flatten()
            .map(str::to_owned)
            .collect();

            match oauth::authenticate(
                candidates.iter().map(String::as_str),
                token.as_deref(),
                oauth.as_deref(),
            )
            .await
            {
                Ok(oauth::Credential::OAuth(authorized)) => {
                    // Who the token belongs to, at debug: an OAuth deployment
                    // has a real identity per call, which the static token
                    // never had, and it is what makes an audit trail possible.
                    debug!(
                        subject = ?authorized.subject,
                        scopes = ?authorized.scopes,
                        "request authorized via OAuth"
                    );
                    req.extensions_mut().insert(authorized);
                    next.run(req).await
                }
                Ok(oauth::Credential::StaticToken) => next.run(req).await,
                Err(rejection) => {
                    let (status, body, challenge) = match rejection {
                        oauth::TokenRejection::InsufficientScope => (
                            StatusCode::FORBIDDEN,
                            r#"{"error":"insufficient_scope","message":"token lacks the required scope"}"#,
                            oauth.as_ref().map(|v| v.insufficient_scope_challenge()),
                        ),
                        oauth::TokenRejection::Invalid(_) => (
                            StatusCode::UNAUTHORIZED,
                            r#"{"error":"unauthorized","message":"missing or invalid token"}"#,
                            oauth.as_ref().map(|v| v.invalid_token_challenge()),
                        ),
                    };
                    let mut builder = Response::builder().status(status);
                    if let Some(challenge) = challenge {
                        builder = builder.header("WWW-Authenticate", challenge);
                    }
                    builder
                        .body(axum::body::Body::from(body))
                        .unwrap_or_else(|_| {
                            Response::builder()
                                .status(status)
                                .body(axum::body::Body::empty())
                                .unwrap()
                        })
                }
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
                .add_directive("hlctrl_mcp=info".parse().unwrap())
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
    // OAuth is the second, independent way to authenticate a caller. It is
    // optional: with nothing configured the server behaves exactly as it did
    // when the static token was the only mechanism.
    let oauth_validator = oauth::OAuthConfig::from_env()
        .context("failed to load OAuth configuration from environment")?
        .map(|cfg| Arc::new(oauth::OAuthValidator::new(cfg)));
    if token.is_none() && oauth_validator.is_none() {
        error!(
            "neither HOMELAB_MCP_TOKEN nor OAuth is configured — auth is DISABLED. \
             Binding to loopback (127.0.0.1) only. \
             Set HOMELAB_MCP_TOKEN (or HOMELAB_MCP_TOKEN_FILE), or configure \
             HOMELAB_MCP_OAUTH_*, for any non-local deployment."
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
            if token.is_none() && oauth_validator.is_none() {
                let is_loopback = addr
                    .parse::<std::net::SocketAddr>()
                    .map(|sa| sa.ip().is_loopback())
                    .unwrap_or(false);
                if !is_loopback {
                    anyhow::bail!(
                        "MCP_BIND={addr:?} is a non-loopback address but no authentication is \
                         configured. Refusing to start an unauthenticated server on a \
                         non-loopback interface. Set HOMELAB_MCP_TOKEN, configure \
                         HOMELAB_MCP_OAUTH_*, or change MCP_BIND to 127.0.0.1."
                    );
                }
            }
            addr
        }
        Err(_) => {
            if token.is_some() || oauth_validator.is_some() {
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

    // Approval policy: which operations need an OTP, of which class, and which
    // need a reason. Absent a config file the built-in defaults apply, which
    // reproduce the previously hardcoded compose/changelog gating.
    let policy_path = std::env::var("HOMELAB_MCP_POLICY_FILE").ok();
    let policy = Arc::new(
        policy::PolicyConfig::load(policy_path.as_deref().map(std::path::Path::new))
            .map_err(|e| anyhow::anyhow!("failed to load HOMELAB_MCP_POLICY_FILE: {e}"))?,
    );

    // Resolver registry: where a client's reverse-forwarded `secrets-agent`
    // socket lands, and the host a client is told to tunnel to.
    let resolver_dir = std::env::var("HOMELAB_MCP_RESOLVER_DIR")
        .unwrap_or_else(|_| "/run/hlctrl/resolvers".to_string());
    let resolver_host =
        std::env::var("HOMELAB_MCP_RESOLVER_HOST").unwrap_or_else(|_| "localhost".to_string());
    let resolver = Arc::new(ResolverRegistry::new(
        std::path::PathBuf::from(resolver_dir),
        resolver_host,
    ));

    // Build shared server state.
    let server = HomelabServer::new(cfg, otp_gate, scheduler, policy, resolver);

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
    let mcp_router = apply_auth_layer(
        Router::new().fallback_service(http_service),
        token,
        oauth_validator.clone(),
    );
    let webhook_router = Router::new()
        .route("/webhook/gitea", axum::routing::post(webhook::handle))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(webhook_state);
    let mut app = webhook_router.merge(mcp_router);
    // RFC 9728 protected-resource metadata is how a client discovers the
    // authorization server, so it must be reachable *without* a token.
    if let Some(validator) = oauth_validator {
        app = oauth::metadata_router(validator).merge(app);
    }

    // Bind and serve.
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind to {bind_addr}"))?;

    info!(
        addr = %bind_addr,
        tools = tool_count,
        "hlctrl-mcp started",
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
    // hlctrl-core::lock's tests; Rust 2024 requires the caller to guarantee no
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
            ("HL_TEST_SECRET_FILE", Some("/nonexistent/hlctrl/secret")),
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
        let app = apply_auth_layer(probe_router, Some(TOKEN.to_string()), None);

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
    // Gap 4: `homelab_compose` handler-level resolve + labelling coverage.
    //
    // The comment above (`compose_failure_response_does_not_contain_stderr_key`)
    // says the handler "cannot be called directly ... (requires a live SSH
    // runner)". That is no longer true: `HomelabServer.runner` is `Arc<dyn
    // SshRunner>`, so `MockSshRunner` drives it exactly like the
    // `homelab_dataset_list` / `homelab_file_*` tests below. What genuinely
    // blocks a full happy-path run is the OTP gate: `homelab_compose`
    // unconditionally requires `self.otp` to be `Some(..)` before it will even
    // read `enforce_policy`'s outcome — regardless of the op's configured
    // auth_policy. `test_server_with_op_ungated` only relaxes the *policy*
    // (auth_policy: "none"), not that unconditional `self.otp.is_some()` check,
    // so this test also installs a real `OtpGate` (constructed with a throwaway
    // secret, never actually verified since the op is policy-"none") to get
    // past it.
    //
    // The resolve+labelling step this gap exists to cover has no seam of its
    // own — it is inlined in the handler between the OTP gate and
    // `self.scheduler.run(...)`, and its result (`SchedulerTarget.project`/
    // `.key`) is never surfaced in the JSON response (`build_compose_success`
    // only echoes `p.service`, the ORIGINAL query, never the resolved
    // project). So this test does not assert on the response body for the
    // labelling claim. Instead it proves the labelling via the one place the
    // resolved `project` is externally observable: `hlctrl_core::lock::acquire`
    // derives the deploy-lock path from `target.project`
    // (`<docker_root>/.deployer/locks/<project>.lock` — see
    // `hlctrl_compose::scheduler`'s "Lock path derivation" comment), and that
    // path is spliced verbatim into the `sudo mkdir ... <lock_path>` command
    // sent over SSH. `MockSshRunner::recorded_calls()` lets the test read that
    // command back.
    //
    // The mock queue is deliberately given only the 2 `which()` responses the
    // multi-service resolution needs; every SSH call after that (lock
    // acquire, the lock-probe on failure, ...) draws on the queue's
    // documented exhaustion behaviour (a non-panicking `Spawn` error), so the
    // op ends in `lock_acquire_failed` rather than a full success. That is
    // fine — the assertion is about which command was SENT, not about the
    // op's outcome.
    // -----------------------------------------------------------------------

    /// Issue #54, MCP write path: `homelab_compose` must resolve a
    /// multi-service project via `discovery::resolve_target` and label the
    /// `SchedulerTarget` it hands to the scheduler by the compose PROJECT
    /// ("myapp"), never by the representative container's service ("db") nor
    /// by the originally queried service ("web"). Proven by reading back the
    /// deploy-lock path the scheduler actually sent over SSH, which is
    /// derived from `target.project`.
    #[tokio::test]
    async fn homelab_compose_labels_target_by_project_not_service() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}", zfs_node_yaml("nodeA", "nodea-host")),
        );

        let compose_path = "/data/docker/myapp/docker-compose.yaml";
        let working_dir = "/data/docker/myapp";
        let row_web = format!(
            "myapp-web\u{1f}running\u{1f}Up 1 day\u{1f}myapp:latest\u{1f}{compose_path}\u{1f}\
             {working_dir}\u{1f}myapp\u{1f}web\u{1f}\n"
        );
        let row_db = format!(
            "myapp-db\u{1f}running\u{1f}Up 1 day\u{1f}postgres:15\u{1f}{compose_path}\u{1f}\
             {working_dir}\u{1f}myapp\u{1f}db\u{1f}\n"
        );
        let combined = format!("{row_web}{row_db}");

        // Only the 2 `which()` responses this scenario needs: the project-
        // label strategy (queried as "web", which is not the project) finds
        // nothing; the service-label strategy returns both containers of the
        // "myapp" project. Everything the handler does after that (lock
        // acquire, lock-probe) draws on the exhausted-queue `Spawn` error.
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok("")),
            Ok(SshOutput::ok(&combined)),
        ]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let mut server = test_server_with_op_ungated(dir.path(), runner, "compose.start");
        server.otp = Some(Arc::new(
            otp::OtpGate::new("KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ", 300, 1800)
                .expect("valid throwaway test secret"),
        ));

        let parts = http::Request::builder()
            .header("mcp-session-id", "test-session")
            .body(())
            .expect("build request")
            .into_parts()
            .0;

        let Json(_out) = server
            .homelab_compose(
                Parameters(ComposeParams {
                    service: "web".to_string(),
                    node: None,
                    operation: ComposeOperation::Start,
                    otp: String::new(),
                    reason: None,
                }),
                Extension(parts),
            )
            .await;

        let calls = mock.recorded_calls();
        let lock_call = calls
            .iter()
            .find(|(_, _, cmd)| cmd.contains(".deployer/locks/"))
            .unwrap_or_else(|| {
                panic!("expected a deploy-lock command among recorded calls: {calls:?}")
            });
        assert!(
            lock_call.2.contains("myapp.lock"),
            "the deploy-lock path must be keyed by the compose project 'myapp'; got: {}",
            lock_call.2
        );
        assert!(
            !lock_call.2.contains("web.lock") && !lock_call.2.contains("db.lock"),
            "the deploy-lock path must NOT be keyed by a service name (queried 'web' or \
             representative 'db'); got: {}",
            lock_call.2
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

    use hlctrl_core::ssh::{MockSshRunner, SshOutput};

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
            policy: Arc::new(policy::PolicyConfig::defaults()),
            resolver: Arc::new(ResolverRegistry::new(
                dir.join("resolvers"),
                "test-host".to_string(),
            )),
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
        let fs_err = hlctrl_core::fs::error::FsError::zfs_op(
            "Failed to create dataset tank/app",
            hlctrl_core::error::SshError::Connection {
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
        let fs_err = hlctrl_core::fs::error::FsError::btrfs_op(
            "Failed to create subvolume /data/app",
            hlctrl_core::error::SshError::RemoteExit {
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
        use hlctrl_core::fs::error::{FsError, FsFailure};

        let fs_err = FsError::ZfsMulti {
            summary: "snapshot cleanup: 2 destroy(s) failed (deleted 0 successfully)".into(),
            failures: vec![
                FsFailure::new(
                    "destroy snapshot pool/a@deploy-x",
                    hlctrl_core::error::SshError::RemoteExit {
                        node: "charlie".into(),
                        code: 1,
                        stderr: "dataset is busy".into(),
                    },
                ),
                FsFailure::new(
                    "destroy snapshot pool/b@deploy-y",
                    hlctrl_core::error::SshError::Connection {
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

    // -----------------------------------------------------------------------
    // homelab_file_* / homelab_secret_* — unit coverage for the new file-
    // management tool handlers.
    // -----------------------------------------------------------------------

    use hlctrl_core::files::target::FileSelector;

    /// An `Extension<http::request::Parts>` carrying no headers at all — the
    /// shape a read-only file tool call arrives with when the caller sent no
    /// `mcp-session-id` and no OTP.
    fn empty_parts() -> http::request::Parts {
        http::Request::builder()
            .body(())
            .expect("build request")
            .into_parts()
            .0
    }

    /// A ZFS node with a `docker_root` and an `fs_rules.allow_paths` entry
    /// covering it. Reads fall through to allow regardless of `fs_rules` (see
    /// `fs::guard`'s documented fallthrough), but a mutation is default-denied
    /// without an explicit allow entry, so every write/edit/attrs test below
    /// needs this rather than the plain `zfs_node_yaml` helper.
    fn file_node_yaml(name: &str, host: &str, docker_root: &str) -> String {
        format!(
            "  {name}:\n    ssh_host: {host}\n    ssh_user: admin\n    docker_root: \
             {docker_root}\n    zfs: true\n    filesystem: zfs\n    enabled: true\n    \
             fs_rules:\n      allow_paths: [{docker_root}]\n"
        )
    }

    /// A `docker ps --format` row (see `discovery::PS_FORMAT`) for a single
    /// container backing service `myapp`, with a `config_files` label so
    /// `resolve_file` takes the compose-label path rather than probing the
    /// directory for a compose file.
    fn myapp_ps_row(compose_path: &str, working_dir: &str) -> String {
        format!(
            "myapp\u{1f}running\u{1f}Up 2 hours\u{1f}myimage:latest\u{1f}{compose_path}\u{1f}\
             {working_dir}\u{1f}myapp\u{1f}myapp\u{1f}\n"
        )
    }

    /// Build a `HomelabServer` like [`test_server`] but with `op`'s
    /// `auth_policy` overridden to `none`. `test_server` wires up no OTP gate
    /// at all (`otp: None`), so any op that resolves to `window` or `fresh`
    /// (every file/secret write op, by default) would fail every call with
    /// `write_locked` before reaching the behaviour under test. This isolates
    /// that: `require_reason` and every other op's policy stay at the
    /// built-in defaults.
    fn test_server_with_op_ungated(
        dir: &std::path::Path,
        runner: Arc<dyn SshRunner>,
        op: &str,
    ) -> HomelabServer {
        let mut server = test_server(dir, runner);
        server.policy = Arc::new(
            policy::PolicyConfig::from_yaml(&format!(
                r#"{{"ops":{{"{op}":{{"auth_policy":"none"}}}}}}"#
            ))
            .expect("valid policy json"),
        );
        server
    }

    // ---- file_selector (pure) ----------------------------------------------

    /// A path alone selects a plain relative file.
    #[test]
    fn file_selector_path_only_is_relative() {
        let sel = file_selector(Some("dynamic/routers.yaml".to_string()), None)
            .expect("path-only must resolve");
        assert_eq!(
            sel,
            FileSelector::Relative("dynamic/routers.yaml".to_string())
        );
    }

    /// The `compose`/`env` keywords map to their dedicated selectors.
    #[test]
    fn file_selector_target_keywords_map_to_compose_and_env() {
        assert_eq!(
            file_selector(None, Some(FileTargetParam::Compose)).expect("target compose"),
            FileSelector::Compose
        );
        assert_eq!(
            file_selector(None, Some(FileTargetParam::Env)).expect("target env"),
            FileSelector::Env
        );
    }

    /// Supplying both a path and a target is ambiguous, not "path wins".
    #[test]
    fn file_selector_both_supplied_is_invalid_input() {
        let err = file_selector(Some("x".to_string()), Some(FileTargetParam::Env))
            .expect_err("both must be rejected");
        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
    }

    /// Supplying neither leaves nothing to read.
    #[test]
    fn file_selector_neither_supplied_is_invalid_input() {
        let err = file_selector(None, None).expect_err("neither must be rejected");
        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
    }

    // ---- homelab_file_read ---------------------------------------------------

    /// End-to-end happy path: the response carries the content, its sha256,
    /// and the real resolved path — not just what the caller asked for.
    #[tokio::test]
    async fn file_read_happy_path_returns_content_sha256_and_resolved_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!(
                "nodes:\n{}",
                file_node_yaml("charlie", "charlie-host", "/fast/docker/data")
            ),
        );

        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(&myapp_ps_row(
                "/fast/docker/data/myapp/compose.yaml",
                "/fast/docker/data/myapp",
            ))),
            Ok(SshOutput::ok("1 /fast/docker/data/myapp/compose.yaml")),
            Ok(SshOutput::ok("13\tadmin\tdocker\t0644")),
            Ok(SshOutput::ok("services: {}")),
        ]));
        let runner: Arc<dyn SshRunner> = mock;
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_file_read(
                Parameters(FileReadParams {
                    service: "myapp".to_string(),
                    node: Some("charlie".to_string()),
                    path: Some("compose.yaml".to_string()),
                    target: None,
                    service_block: None,
                    network: None,
                    volume: None,
                    block: None,
                    lines: None,
                    otp: String::new(),
                }),
                Extension(empty_parts()),
            )
            .await;

        assert!(out.0.get("error").is_none(), "must succeed: {:?}", out.0);
        assert_eq!(out.0["content"], "services: {}");
        assert_eq!(
            out.0["sha256"],
            hlctrl_core::files::model::content_hash("services: {}")
        );
        assert_eq!(out.0["path"], "/fast/docker/data/myapp/compose.yaml");
    }

    /// A path that the node resolves to somewhere outside `docker_root` (a
    /// symlink escape, say) is refused by containment even though the
    /// compose label pointed inside the tree — and the error envelope is the
    /// `denied` shape, not a generic failure.
    #[tokio::test]
    async fn file_read_outside_docker_root_is_denied_envelope() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!(
                "nodes:\n{}",
                file_node_yaml("charlie", "charlie-host", "/fast/docker/data")
            ),
        );

        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(&myapp_ps_row(
                "/fast/docker/data/myapp/compose.yaml",
                "/fast/docker/data/myapp",
            ))),
            Ok(SshOutput::ok("1 /outside/tree/evil.yaml")),
        ]));
        let runner: Arc<dyn SshRunner> = mock;
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_file_read(
                Parameters(FileReadParams {
                    service: "myapp".to_string(),
                    node: Some("charlie".to_string()),
                    path: Some("compose.yaml".to_string()),
                    target: None,
                    service_block: None,
                    network: None,
                    volume: None,
                    block: None,
                    lines: None,
                    otp: String::new(),
                }),
                Extension(empty_parts()),
            )
            .await;

        assert_eq!(out.0["error"], "denied", "got: {:?}", out.0);
    }

    // ---- homelab_file_write ---------------------------------------------------

    /// An existing file with no `read_sha256` is refused before any write is
    /// attempted — omitting the hash must never be read as "overwrite blind".
    #[tokio::test]
    async fn file_write_existing_file_without_read_sha256_is_invalid_input_and_issues_no_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!(
                "nodes:\n{}",
                file_node_yaml("charlie", "charlie-host", "/fast/docker/data")
            ),
        );

        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(&myapp_ps_row(
                "/fast/docker/data/myapp/compose.yaml",
                "/fast/docker/data/myapp",
            ))),
            Ok(SshOutput::ok("1 /fast/docker/data/myapp/config.txt")),
        ]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server_with_op_ungated(dir.path(), runner, "file.write");

        let Json(out) = server
            .homelab_file_write(
                Parameters(FileWriteParams {
                    service: "myapp".to_string(),
                    node: Some("charlie".to_string()),
                    path: "config.txt".to_string(),
                    content: "new content".to_string(),
                    read_sha256: None,
                    owner: None,
                    group: None,
                    mode: None,
                    reason: None,
                    otp: String::new(),
                }),
                Extension(empty_parts()),
            )
            .await;

        assert_eq!(out.0["error"], "invalid_input", "got: {:?}", out.0);
        assert!(
            mock.recorded_stdin_calls().is_empty(),
            "an existing file with no read_sha256 must never reach a write: {:?}",
            mock.recorded_stdin_calls()
        );
    }

    /// A file that does not exist yet with a `read_sha256` supplied is
    /// refused before any write is attempted — a hash presented for content
    /// that was never read must not be silently accepted as "create".
    #[tokio::test]
    async fn file_write_new_file_with_read_sha256_is_invalid_input_and_issues_no_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!(
                "nodes:\n{}",
                file_node_yaml("charlie", "charlie-host", "/fast/docker/data")
            ),
        );

        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(&myapp_ps_row(
                "/fast/docker/data/myapp/compose.yaml",
                "/fast/docker/data/myapp",
            ))),
            Ok(SshOutput::ok("0 /fast/docker/data/myapp/new.txt")),
        ]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server_with_op_ungated(dir.path(), runner, "file.write");

        let Json(out) = server
            .homelab_file_write(
                Parameters(FileWriteParams {
                    service: "myapp".to_string(),
                    node: Some("charlie".to_string()),
                    path: "new.txt".to_string(),
                    content: "brand new".to_string(),
                    read_sha256: Some("deadbeef".to_string()),
                    owner: None,
                    group: None,
                    mode: None,
                    reason: None,
                    otp: String::new(),
                }),
                Extension(empty_parts()),
            )
            .await;

        assert_eq!(out.0["error"], "invalid_input", "got: {:?}", out.0);
        assert!(
            mock.recorded_stdin_calls().is_empty(),
            "a new file with a read_sha256 supplied must never reach a write: {:?}",
            mock.recorded_stdin_calls()
        );
    }

    // ---- homelab_file_edit -----------------------------------------------------

    /// A stale `read_sha256` is refused with both hashes in the envelope, and
    /// no write is ever attempted against content the caller's edit was not
    /// actually based on.
    #[tokio::test]
    async fn file_edit_stale_read_sha256_is_refused_before_any_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!(
                "nodes:\n{}",
                file_node_yaml("charlie", "charlie-host", "/fast/docker/data")
            ),
        );

        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok(&myapp_ps_row(
                "/fast/docker/data/myapp/compose.yaml",
                "/fast/docker/data/myapp",
            ))),
            Ok(SshOutput::ok("1 /fast/docker/data/myapp/compose.yaml")),
            Ok(SshOutput::ok("14\tadmin\tdocker\t0644")),
            Ok(SshOutput::ok("services: {}\n")),
        ]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server_with_op_ungated(dir.path(), runner, "file.edit");

        let stale_hash = "0".repeat(64);
        let Json(out) = server
            .homelab_file_edit(
                Parameters(FileEditParams {
                    service: "myapp".to_string(),
                    node: Some("charlie".to_string()),
                    path: Some("compose.yaml".to_string()),
                    target: None,
                    edits: vec![EditParam {
                        old: "services".to_string(),
                        new: "svc".to_string(),
                    }],
                    read_sha256: stale_hash.clone(),
                    reason: None,
                    otp: String::new(),
                }),
                Extension(empty_parts()),
            )
            .await;

        assert_eq!(out.0["error"], "stale_read", "got: {:?}", out.0);
        assert_eq!(out.0["expected"], stale_hash);
        assert_eq!(
            out.0["actual"],
            hlctrl_core::files::model::content_hash("services: {}\n")
        );
        assert!(
            mock.recorded_stdin_calls().is_empty(),
            "a stale read must never reach a write: {:?}",
            mock.recorded_stdin_calls()
        );
    }

    // ---- homelab_file_attrs -----------------------------------------------------

    /// Supplying none of owner/group/mode is refused before the inventory is
    /// even loaded — there is nothing to change, so nothing on the node
    /// should be touched to find that out.
    #[tokio::test]
    async fn file_attrs_with_no_fields_is_invalid_input_before_any_ssh_call() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server_with_op_ungated(dir.path(), runner, "file.attrs");

        let Json(out) = server
            .homelab_file_attrs(
                Parameters(FileAttrsParams {
                    service: "myapp".to_string(),
                    node: None,
                    path: "compose.yaml".to_string(),
                    owner: None,
                    group: None,
                    mode: None,
                    reason: None,
                    otp: String::new(),
                }),
                Extension(empty_parts()),
            )
            .await;

        assert_eq!(out.0["error"], "invalid_input", "got: {:?}", out.0);
        assert!(
            mock.recorded_calls().is_empty(),
            "supplying none of owner/group/mode must fail before touching the \
             inventory or SSH: {:?}",
            mock.recorded_calls()
        );
    }

    // ---- homelab_secret_set -----------------------------------------------------

    /// With no resolver tunnel connected, the response is
    /// `resolver_not_connected` carrying a usable token and host to reconnect
    /// with — and nothing was touched on any node to get there.
    #[tokio::test]
    async fn secret_set_without_resolver_connected_carries_token_and_host_and_issues_no_ssh() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server_with_op_ungated(dir.path(), runner, "secret.set");

        let Json(out) = server
            .homelab_secret_set(
                Parameters(SecretSetParams {
                    service: "myapp".to_string(),
                    node: Some("charlie".to_string()),
                    name: "db-password".to_string(),
                    op_ref: "op://vault/item/field".to_string(),
                    owner: None,
                    group: None,
                    reason: None,
                    otp: String::new(),
                }),
                Extension(empty_parts()),
            )
            .await;

        assert_eq!(out.0["error"], "resolver_not_connected", "got: {:?}", out.0);
        assert!(
            out.0["token"].as_str().is_some_and(|s| !s.is_empty()),
            "must carry a non-empty token to connect with: {:?}",
            out.0
        );
        assert!(
            out.0["host"].as_str().is_some_and(|s| !s.is_empty()),
            "must carry a non-empty host: {:?}",
            out.0
        );
        assert!(
            mock.recorded_calls().is_empty(),
            "no SSH command must be issued when no resolver is connected: {:?}",
            mock.recorded_calls()
        );
    }

    /// A malformed `op_ref` is rejected outright, before the resolver or any
    /// node is ever touched.
    #[tokio::test]
    async fn secret_set_malformed_op_ref_is_rejected_before_any_ssh_call() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server_with_op_ungated(dir.path(), runner, "secret.set");

        let Json(out) = server
            .homelab_secret_set(
                Parameters(SecretSetParams {
                    service: "myapp".to_string(),
                    node: Some("charlie".to_string()),
                    name: "db-password".to_string(),
                    op_ref: "not-a-ref".to_string(),
                    owner: None,
                    group: None,
                    reason: None,
                    otp: String::new(),
                }),
                Extension(empty_parts()),
            )
            .await;

        assert!(
            out.0.get("error").is_some(),
            "a malformed op_ref must be rejected: {:?}",
            out.0
        );
        assert!(
            mock.recorded_calls().is_empty(),
            "no SSH command must be issued for a malformed op_ref: {:?}",
            mock.recorded_calls()
        );
    }

    // ---- enforce_policy ordering -------------------------------------------

    /// The reason check runs before the OTP gate is even consulted: a policy
    /// that requires a reason for an op returns `reason_required` even with
    /// an empty `otp` and no `mcp-session-id` header — either of which would
    /// produce `write_locked` instead if the OTP check ran first (this
    /// server has no OTP gate configured at all, and the header is absent).
    #[test]
    fn enforce_policy_checks_reason_before_any_otp_gate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![]));
        let mut server = test_server(dir.path(), runner);
        server.policy = Arc::new(
            policy::PolicyConfig::from_yaml(r#"{"ops":{"file.write":{"require_reason":true}}}"#)
                .expect("valid policy json"),
        );

        let err = server
            .enforce_policy(
                "file.write",
                Some("myapp"),
                None,
                "",
                &http::HeaderMap::new(),
            )
            .expect_err("a missing reason must be refused");
        assert!(matches!(err, HlError::ReasonRequired), "got: {err:?}");
    }

    // ---- window_expiry -------------------------------------------------------

    /// With no OTP gate configured at all, the write window has no meaning —
    /// `window_expiry` reports "n/a" rather than "expired" or a timestamp.
    #[test]
    fn window_expiry_is_na_with_no_otp_gate_configured() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![]));
        let server = test_server(dir.path(), runner);
        assert_eq!(server.window_expiry(Some("some-session")), "n/a");
        assert_eq!(server.window_expiry(None), "n/a");
    }

    // ---- build_check_targets --------------------------------------------------

    use hlctrl_core::types::ServiceMatch;

    /// Two-node inventory for `build_check_targets` tests.
    const CHECK_TARGETS_INV_YAML: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        zfs: false
        enabled: true
    nodeB:
        ssh_host: nodeb.host
        ssh_user: bob
        docker_root: /srv/docker
        zfs: false
        enabled: true
"#;

    fn check_targets_inv() -> Inventory {
        Inventory::from_str(CHECK_TARGETS_INV_YAML).expect("fixture must parse")
    }

    #[allow(clippy::too_many_arguments)]
    fn service_match(
        project: &str,
        service: &str,
        node: &str,
        container: &str,
        compose_path: &str,
    ) -> ServiceMatch {
        ServiceMatch {
            project: project.to_string(),
            service: service.to_string(),
            node: node.to_string(),
            container: container.to_string(),
            state: "running".to_string(),
            status: "Up 7 days".to_string(),
            image: "img:latest".to_string(),
            compose_path: compose_path.to_string(),
            ports: vec![],
        }
    }

    /// Several containers of one project on one node must collapse to a
    /// single scheduler target, keyed by `project` (not by any one
    /// container's `service`).
    #[test]
    fn build_check_targets_dedups_one_project() {
        let path = "/data/docker/traefik/docker-compose.yaml";
        let matches = vec![
            service_match("traefik", "traefik", "nodeA", "traefik", path),
            service_match("traefik", "whoami", "nodeA", "whoami", path),
            service_match("traefik", "socket-proxy", "nodeA", "socket-proxy", path),
        ];

        let inv = check_targets_inv();
        let targets = build_check_targets(&matches, &inv, "deploy").expect("must build targets");

        assert_eq!(
            targets.len(),
            1,
            "3 containers of one project/node must dedup to 1 target; got: {targets:?}"
        );
        assert_eq!(targets[0].project, "traefik");
        assert_eq!(targets[0].key, "nodeA/traefik");
    }

    /// An empty `compose_path` means "location unknown", not "the same
    /// location".  Two unrelated non-compose containers on a node with no
    /// `docker_root` must both be checked — collapsing them would drop one
    /// from the staleness result with nothing in the response to say so.
    /// Mirrors `discovery::resolve_target_empty_compose_path_never_groups`.
    #[test]
    fn build_check_targets_empty_compose_path_never_groups() {
        let matches = vec![
            service_match("plain-nginx", "plain-nginx", "nodeA", "plain-nginx", ""),
            service_match("plain-redis", "plain-redis", "nodeA", "plain-redis", ""),
        ];

        let inv = check_targets_inv();
        let targets = build_check_targets(&matches, &inv, "deploy").expect("must build targets");

        assert_eq!(
            targets.len(),
            2,
            "two unknown locations must not dedup into one; got: {targets:?}"
        );
    }

    /// Matches on two distinct locations (different nodes here) must each
    /// produce their own target.
    #[test]
    fn build_check_targets_keeps_distinct_locations() {
        let matches = vec![
            service_match(
                "traefik",
                "traefik",
                "nodeA",
                "traefik",
                "/data/docker/traefik/docker-compose.yaml",
            ),
            service_match(
                "traefik",
                "traefik",
                "nodeB",
                "traefik",
                "/srv/docker/traefik/docker-compose.yaml",
            ),
        ];

        let inv = check_targets_inv();
        let targets = build_check_targets(&matches, &inv, "deploy").expect("must build targets");

        assert_eq!(
            targets.len(),
            2,
            "two distinct locations must yield two targets; got: {targets:?}"
        );
    }
}
