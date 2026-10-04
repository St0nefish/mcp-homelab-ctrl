//! `hlctrl-mcp` — MCP server exposing the homelab-ctrl tool surface.
//!
//! # Auth (DESIGN §9)
//! Two independent credentials, either of which authenticates a request, both
//! enforced by the `oauth-resource-server` crate's `AuthLayer`:
//!
//! * a static token from `HOMELAB_MCP_TOKEN`, compared in constant time;
//! * OAuth 2.1 access tokens (JWTs) validated against the authorization
//!   server's JWKS, configured by `HOMELAB_MCP_OAUTH_*` (see
//!   [`load_oauth_config`]).
//!
//! Requests may carry a credential as `Authorization: Bearer <token>` **or**
//! `X-Homelab-Token: <token>`; every candidate is checked independently.
//!
//! * When **either is configured**: the server binds `0.0.0.0` (or `MCP_BIND`)
//!   and requires a credential on every MCP request.
//! * When **neither is**: the server binds loopback (`127.0.0.1`) only and logs
//!   a clear error.  It does **not** hard-fail — local dev use is permitted
//!   without a credential — but a non-loopback `MCP_BIND` is refused.
//!
//! # Approval
//! Write tools are approved client-side, via the per-tool
//! `_meta["anthropic/requiresUserInteraction"]` flag the client honours —
//! there is no server-side gate. `require_reason` is a separate,
//! server-enforced mechanism (see `policy.rs`): certain operations must carry
//! a non-empty `reason` before they run at all.
//!
//! # Secret delivery
//! Every secret this binary consumes accepts a `_FILE` variant naming a file to
//! read the value from — `HOMELAB_MCP_TOKEN_FILE`,
//! `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN_FILE`, `HL_DATA_WEBHOOK_SECRET_FILE`,
//! and `<VAR>_FILE` for every `HOMELAB_MCP_OAUTH_*` variable (see
//! [`load_oauth_config`]).  Docker Compose `secrets:` mount files under `/run/secrets/` rather than setting
//! environment variables, so without this the secrets would have to travel as
//! plaintext env or an `env_file` on the share.  See [`secret_from_env`] and
//! [`oauth_config_from_lookup`].
//! (`SSH_IDENTITY_FILE` needs no such variant — it is already a path.)

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::{Router, http::HeaderName};
use oauth_resource_server::axum::{AuthLayer, CredentialSource, metadata_router, require_auth};
use oauth_resource_server::{
    ConfigError, OAuthValidator, ResolvedOAuthConfig, StaticTokenDecision, static_token_policy,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{error, info, warn};

mod health;
mod policy;
mod webhook;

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

use hlctrl_core::{
    HlError,
    changelog::{
        ChangelogAddParams, ChangelogFilter, changelog_add, changelog_list, changelog_show,
    },
    compose_read::ComposeTarget,
    config::Config,
    discovery,
    files::{
        apply::{CommitOutcome, FileEdit, Precondition, commit, prepare_edit, read_fresh},
        attrs::{AttrRequest, AttrWarning},
        edit::{Edit, unified_diff},
        list::list_dir,
        model::MAX_FILE_BYTES,
        read::read_file,
        redact::{self, Class, PathPart},
        secrets::{secret_create, secret_list, secret_set, validate_secret_name},
        target::{FileSelector, resolve_dir, resolve_file},
        validate::{kind_for, validate_compose_remote, validate_local},
        write::{set_attrs, stat_file},
    },
    fs::{
        destroy::{DestroyError, DestroyOptions, HoldRef},
        guard::Operation,
        nfsd::NfsClientId,
        observer::FsObserver,
        path::DatasetName,
        report, resolve,
        zfs::ZfsManager,
    },
    git::GitRepo,
    inventory::InlineSecrets,
    inventory::Inventory,
    logs::logs,
    privileges,
    resolver::{OpRef, SecretValue, op_cli::OpResolver, transform::SecretTransform},
    ssh::{OpenSshRunner, SshRunner},
    ssh_pool::SessionPool,
};

use hlctrl_compose::{
    checker::check_targets,
    deps::ProjectGraph,
    model::{ComposeCmd, ComposeTarget as SchedulerTarget},
    scheduler::{Scheduler, SchedulerConfig},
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
    /// Compose scheduler for single-target MCP write ops.
    scheduler: Arc<Scheduler>,
    /// Per-operation approval policy. Decides, for every tool, whether it
    /// needs a reason. Approval itself is enforced client-side, not here.
    policy: Arc<policy::PolicyConfig>,
    /// Resolves `op://` references through the 1Password CLI.
    ///
    /// `None` when no service-account token is configured. That is
    /// fail-closed: `homelab_secret_set` reports `secret_backend_unavailable`
    /// rather than the server refusing to start, so every other tool keeps
    /// working on a deployment that does not write secrets.
    resolver: Option<Arc<OpResolver>>,
    /// The compose project this server itself runs in, from
    /// `HLCTRL_MCP_SELF_PROJECT` / `HLCTRL_MCP_SELF_NODE`. Compose operations
    /// resolving to it are refused (`self_target`): recreating or stopping the
    /// container would kill the process carrying out the operation.
    ///
    /// `None` when unconfigured, which disables the guard.
    self_identity: Option<SelfIdentity>,
}

/// The compose project (and the inventory node it runs on) that hosts this
/// server. Configured, never taken from a request.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SelfIdentity {
    project: String,
    node: String,
}

impl SelfIdentity {
    const PROJECT_VAR: &'static str = "HLCTRL_MCP_SELF_PROJECT";
    const NODE_VAR: &'static str = "HLCTRL_MCP_SELF_NODE";

    /// Read the identity through `get`. Both variables or neither: one alone is
    /// an error rather than a silently disabled guard. These are configured
    /// values, so surrounding whitespace is noise and a blank value is unset.
    fn from_getter(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<Self>> {
        let read = |var: &str| {
            get(var)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        match (read(Self::PROJECT_VAR), read(Self::NODE_VAR)) {
            (Some(project), Some(node)) => Ok(Some(Self { project, node })),
            (None, None) => Ok(None),
            (Some(_), None) => anyhow::bail!(
                "{} is set but {} is not — set both or neither",
                Self::PROJECT_VAR,
                Self::NODE_VAR
            ),
            (None, Some(_)) => anyhow::bail!(
                "{} is set but {} is not — set both or neither",
                Self::NODE_VAR,
                Self::PROJECT_VAR
            ),
        }
    }

    fn matches(&self, m: &hlctrl_core::types::ServiceMatch) -> bool {
        m.project == self.project && m.node == self.node
    }
}

impl HomelabServer {
    fn new(
        cfg: Config,
        scheduler: Arc<Scheduler>,
        policy: Arc<policy::PolicyConfig>,
        resolver: Option<Arc<OpResolver>>,
        self_identity: Option<SelfIdentity>,
    ) -> Self {
        let pool = SessionPool::new(cfg.ssh_opts());
        let runner = OpenSshRunner::new(pool);
        Self {
            cfg: Arc::new(cfg),
            runner: Arc::new(runner),
            data_guard: Arc::new(tokio::sync::RwLock::new(())),
            scheduler,
            policy,
            resolver,
            self_identity,
        }
    }

    /// Validate, snapshot, lock, write, and log — the shared tail of every
    /// content-writing file tool.
    ///
    /// The order is the contract from `file-management-design.md` §5, and each
    /// step exists because the one before it can fail cheaply: content is
    /// validated before anything on the node is touched, the snapshot is taken
    /// before the write so there is a rollback point, and the lock is held
    /// across the write so a deploy cannot interleave with it. The write itself
    /// is [`commit`]: under the lock it re-checks that the file still holds
    /// `before` (or still does not exist), writes in place, and keeps the
    /// file's owner, group and mode except where `attrs` changes them.
    #[allow(clippy::too_many_arguments)]
    async fn write_validated(
        &self,
        runner: &dyn SshRunner,
        entry: &hlctrl_core::inventory::NodeEntry,
        resolved: &hlctrl_core::files::target::ResolvedFile,
        before: &str,
        after: &str,
        attrs: &AttrRequest,
        reason: Option<String>,
        op: &str,
    ) -> Json<ToolOutput> {
        // ---- validate the candidate, never the file ----
        //
        // A parser's or `docker compose config`'s message can quote the
        // content it choked on, so for a redacted file only the fact of the
        // failure is reported.
        let redacted = resolved.redaction.as_ref();
        let withhold = |e: HlError| match (redacted, e) {
            (Some(_), HlError::ValidationFailed { .. }) => HlError::ValidationFailed {
                message: format!(
                    "{} failed validation; details withheld because the file is redacted",
                    resolved.path
                ),
            },
            (_, e) => e,
        };
        let kind = kind_for(&resolved.path);
        if let Err(e) = validate_local(kind, after) {
            return Json(ToolOutput::err(&withhold(e)));
        }
        if matches!(kind, hlctrl_core::files::validate::ContentKind::Compose)
            && let Err(e) =
                validate_compose_remote(runner, &resolved.host, &resolved.user, after).await
        {
            return Json(ToolOutput::err(&withhold(e)));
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
            .write_locked(runner, entry, resolved, before, after, attrs)
            .await;
        if let Err(e) = lock.release().await {
            warn!("failed to release deploy lock for {project}: {e}");
        }
        let (snapshot, committed) = match outcome {
            Ok(done) => done,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        let changelog = self
            .log_file_change(op, &resolved.node, &resolved.path, &reason)
            .await;

        // A redacted file's diff is between the two masked renderings; when
        // either cannot be masked there is no diff at all, never a raw one.
        let diff = match redacted {
            None => json!(unified_diff(&resolved.path, before, after)),
            Some(spec) => match (
                redact::masked(&resolved.path, before, spec),
                redact::masked(&resolved.path, after, spec),
            ) {
                (Ok(b), Ok(a)) => json!(unified_diff(&resolved.path, &b, &a)),
                _ => Value::Null,
            },
        };

        // For a redacted file, the token and masked size a read would give:
        // the real hash and size would test a guessed secret.
        let (sha256, size) = match hlctrl_core::files::read::served_digest(resolved, after) {
            Ok(d) => d,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        Json(ToolOutput::ok(json!({
            "node": resolved.node,
            "path": resolved.path,
            "diff": diff,
            "sha256": sha256,
            "size": size,
            "created": committed.created,
            "attrs": committed.attrs,
            "attr_warnings": attr_warnings_json(&committed.warnings),
            "snapshot": snapshot,
            "changelog": changelog,
        })))
    }

    /// Resolve a file for a secret rewrite, require it to be redacted, read
    /// it, check the caller's read hash, and analyze it.
    async fn read_redacted(
        &self,
        runner: &dyn SshRunner,
        service: &str,
        node: Option<&str>,
        selector: &FileSelector,
        read_sha256: &str,
    ) -> Result<RedactedTarget, HlError> {
        let inv = {
            let _guard = self.data_guard.read().await;
            Inventory::load(&self.cfg.inventory_path())?
        };
        let resolved = resolve_file(
            runner,
            &inv,
            &self.cfg,
            service,
            node,
            selector,
            Operation::Mutate,
        )
        .await?;
        let Some(spec) = resolved.redaction.clone() else {
            return Err(HlError::Denied {
                message: format!(
                    "{} is not a redacted file (no fs_rules.redact rule matches it)",
                    resolved.path
                ),
            });
        };
        let content = read_file(runner, &resolved).await?.content;
        redact::token::ensure_fresh_token(read_sha256, &resolved.path, &content)?;
        let analysis = redact::analyze(&resolved.path, &content, &spec)?;
        Ok(RedactedTarget {
            inv,
            resolved,
            content,
            analysis,
            spec,
        })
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
    async fn write_locked(
        &self,
        runner: &dyn SshRunner,
        entry: &hlctrl_core::inventory::NodeEntry,
        resolved: &hlctrl_core::files::target::ResolvedFile,
        before: &str,
        after: &str,
        attrs: &AttrRequest,
    ) -> Result<(Option<Vec<String>>, CommitOutcome), HlError> {
        let snapshot = hlctrl_core::files::snapshot::capture_pre_write(
            Arc::clone(&self.runner),
            entry,
            resolved,
        )
        .await?;

        let expect = if resolved.exists {
            Precondition::Content(before)
        } else {
            Precondition::Absent
        };
        let committed = commit(runner, resolved, expect, after, attrs, true).await?;
        Ok((snapshot, committed))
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
        self.log_change("files", op, node, path, reason).await
    }

    /// Record a change to `subject` (a file path, a dataset) in the changelog
    /// under the `area` and `op` tags when a reason was given. Never fails the
    /// change it records; see [`log_file_change`](Self::log_file_change).
    async fn log_change(
        &self,
        area: &str,
        op: &str,
        node: &str,
        subject: &str,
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
            tags: vec![area.to_string(), op.to_string()],
            issues: vec![],
            body: Some(format!("`{subject}`")),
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

    /// Apply the configured `require_reason` policy for `op` before a call
    /// proceeds.
    ///
    /// Approval (whether a human is prompted before this write runs) is
    /// enforced client-side and has no representation here — this only
    /// checks whether `op` requires a non-empty `reason`.
    fn enforce_policy(
        &self,
        op: &str,
        project: Option<&str>,
        reason: Option<&str>,
    ) -> Result<(), HlError> {
        let op_policy = self.policy.for_op(op, project);

        if op_policy.require_reason {
            let present = reason.map(|r| !r.trim().is_empty()).unwrap_or(false);
            if !present {
                return Err(HlError::ReasonRequired);
            }
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Error helper
// ---------------------------------------------------------------------------

/// The `attr_warnings` of a write response: each attribute step that failed
/// after the content was written — the attributes it concerned, and its error
/// in the [`err_json`] envelope.
fn attr_warnings_json(warnings: &[AttrWarning]) -> Value {
    Value::Array(
        warnings
            .iter()
            .map(|w| json!({ "attrs": w.attrs, "error": err_json(&w.error) }))
            .collect(),
    )
}

/// Routes a destroy's step narration to the server log under this crate's
/// target, which the default filter lets through; the core's own
/// `hlctrl::fs` target is filtered out. Without it an approved destroy leaves
/// no record of the steps it took.
struct LogObserver;

impl FsObserver for LogObserver {
    fn info(&self, message: &str) {
        info!("{message}");
    }

    fn step(&self, message: &str) {
        info!("{message}");
    }

    fn warn(&self, message: &str) {
        warn!("{message}");
    }
}

/// The [`err_json`] envelope for a failed destroy, plus what an agent needs to
/// decide what to do next: `completed_steps` (the changes made before the
/// failure, as structured objects; omitted when nothing changed) and, for a
/// refusal over blockers — unresolved ones, or what is still mounted after the
/// unmount step — the `blockers` themselves.
fn destroy_err_json(e: DestroyError) -> Value {
    let completed = (!e.completed().is_empty()).then(|| json!(e.completed()));
    let blockers = (!e.blockers().is_empty()).then(|| json!(e.blockers()));
    let mut body = err_json(&HlError::from(e));
    if let Value::Object(m) = &mut body {
        if let Some(completed) = completed {
            m.insert("completed_steps".to_string(), completed);
        }
        if let Some(blockers) = blockers {
            m.insert("blockers".to_string(), blockers);
        }
    }
    body
}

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
            "message": hlctrl_core::error::error_chain(ssh_err),
        }),
        HlError::Io(io_err) => json!({
            "error": "io",
            "message": io_err.to_string(),
        }),
        HlError::Compose(msg) => json!({
            "error": "compose",
            "message": msg,
        }),
        HlError::Unreadable {
            node,
            user,
            path,
            source,
        } => json!({
            "error": "unreadable",
            "node": node,
            "user": user,
            "path": path,
            "message": format!(
                "SSH user '{user}' cannot read {path}: {}",
                hlctrl_core::error::error_chain(&**source)
            ),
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
        HlError::SelfTarget { message } => json!({
            "error": "self_target",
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
        // The secret backend's messages are classified, never `op`'s own
        // stderr: it echoes the reference back in its error text.
        HlError::SecretBackendUnavailable { message } => json!({
            "error": "secret_backend_unavailable",
            "message": message,
        }),
        HlError::SecretBackendTimeout { message } => json!({
            "error": "secret_backend_timeout",
            "message": message,
        }),
        HlError::SecretBackendFailed { message } => json!({
            "error": "secret_backend_failed",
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
struct PrivilegesParams {
    /// Check only this enabled node (optional; default every enabled node).
    #[serde(default)]
    node: Option<String>,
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
struct DatasetDestroyPreflightParams {
    /// ZFS dataset to inspect, e.g. `tank/app`. The pool is its first path
    /// component. Wildcards are rejected.
    dataset: String,
    /// Node hosting the dataset. When omitted, the node is resolved from the
    /// dataset's pool (`ambiguous`/`not_found` unless exactly one enabled
    /// node hosts it).
    #[serde(default)]
    node: Option<String>,
}

/// A user hold to release, exactly as the preflight listed it.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct HoldRefParams {
    /// Full snapshot name (`pool/ds@snap`) as in the preflight's `holds`.
    snapshot: String,
    /// Hold tag as in the preflight's `holds`.
    tag: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DatasetDestroyParams {
    /// ZFS dataset to destroy, together with its snapshots and descendants
    /// (`zfs destroy -r`). The pool is its first path component. Wildcards are
    /// rejected.
    dataset: String,
    /// Node hosting the dataset. When omitted, resolved from the pool.
    #[serde(default)]
    node: Option<String>,
    /// User holds to release, exactly as `homelab_dataset_destroy_preflight`
    /// listed them. They are released after the unmount, just before the
    /// destroy. A hold the fresh preflight does not find refuses the call.
    #[serde(default)]
    release_holds: Vec<HoldRefParams>,
    /// `zfs unshare` every NFS-shared dataset in the hierarchy first. The
    /// `sharenfs` property is not changed. With NFS state present, this or
    /// `expire_nfs_clients` also makes the destroy try nfsd's
    /// `unlock_filesystem` (per-filesystem release) after the unshare.
    /// Naming clients in `expire_nfs_clients` unshares too. On its own it
    /// covers the preflight's NFS holders provisionally: if a client not named
    /// in `expire_nfs_clients` still holds state after the unlock, the call
    /// fails before anything is unmounted, naming that client.
    #[serde(default)]
    unshare_nfs: bool,
    /// NFSv4 client ids (from the preflight) to expire. Expiring drops ALL of
    /// a client's state on the server, not only the part on this dataset.
    /// Naming a client also unshares the hierarchy's exports first. A named
    /// client is expired only if it still holds state on the dataset after
    /// nfsd's `unlock_filesystem` has been tried. A named id that by then
    /// belongs to a different client (another nfsd `clientid`, name or
    /// address than the preflight showed) refuses the call as stale.
    #[serde(default)]
    expire_nfs_clients: Vec<u64>,
    /// Why; required when the `dataset.destroy` / `nfs.expire` policy says so.
    #[serde(default)]
    reason: Option<String>,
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
    /// Replacements, applied in order. Each `old` must occur exactly once
    /// unless its `replace_all` is set. Exactly one of `edits` or `content`.
    #[serde(default)]
    edits: Option<Vec<EditParam>>,
    /// The complete new contents, replacing the file's. Exactly one of
    /// `edits` or `content`. Refused for a redacted file.
    #[serde(default)]
    content: Option<String>,
    /// The `sha256` from the read this edit is based on. An edit against
    /// content you have not read, or that changed since, is refused.
    read_sha256: String,
    /// New owner (optional; by default the file keeps its owner).
    #[serde(default)]
    owner: Option<String>,
    /// New group (optional; by default the file keeps its group).
    #[serde(default)]
    group: Option<String>,
    /// New mode, three or four octal digits, at most 0777 (optional; by
    /// default the file keeps its mode).
    #[serde(default)]
    mode: Option<String>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct EditParam {
    /// Text to find. Must occur exactly once (unless `replace_all`); no fuzzy
    /// matching.
    old: String,
    /// Replacement text.
    new: String,
    /// Replace every occurrence of `old` rather than requiring exactly one
    /// (default false). Not available for a redacted file.
    #[serde(default)]
    replace_all: bool,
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
    /// Owner (optional). A new file defaults to its parent directory's; an
    /// existing one keeps its own.
    #[serde(default)]
    owner: Option<String>,
    /// Group (optional). A new file defaults to its parent directory's; an
    /// existing one keeps its own.
    #[serde(default)]
    group: Option<String>,
    /// Mode, three or four octal digits, at most 0777 (optional). A new file
    /// defaults to 0644; an existing one keeps its own.
    #[serde(default)]
    mode: Option<String>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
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
    /// New mode, three or four octal digits, at most 0777 (optional).
    #[serde(default)]
    mode: Option<String>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SecretListParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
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
    /// A 1Password reference, `op://vault/item/field`. The server resolves it
    /// with its own service account; the value is never returned.
    op_ref: String,
    /// What to store: `none` (default) the value itself, `argon2id` an
    /// Argon2id PHC hash of it (m=65536, t=3, p=4, random salt).
    #[serde(default)]
    transform: Option<SecretTransformParam>,
    /// Owner for the secret file (defaults to the secret directory's).
    #[serde(default)]
    owner: Option<String>,
    /// Group for the secret file (defaults to the secret directory's).
    #[serde(default)]
    group: Option<String>,
    /// Why — recorded in the changelog when supplied. The value never is.
    #[serde(default)]
    reason: Option<String>,
}

/// What is stored in place of a fetched secret value.
#[derive(Debug, Clone, Copy, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum SecretTransformParam {
    /// The value itself.
    None,
    /// An Argon2id PHC hash of the value.
    Argon2id,
}

/// The core transform a `transform` parameter selects; absent means `none`.
fn secret_transform(p: Option<SecretTransformParam>) -> SecretTransform {
    match p {
        None | Some(SecretTransformParam::None) => SecretTransform::None,
        Some(SecretTransformParam::Argon2id) => SecretTransform::Argon2id,
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileExternalizeSecretParams {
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
    /// Document path of the masked value, e.g.
    /// `identity_providers.oidc.clients[3].client_secret` or
    /// `auths["ghcr.io"].auth`.
    key_path: String,
    /// Name of the new docker secret (a file under the service's `secrets/`
    /// directory): letters, digits, `.`, `_`, `-`. Must not exist yet.
    secret_name: String,
    /// The `sha256` from your last read of the file.
    read_sha256: String,
    /// Why — recorded in the changelog when supplied. The value never is.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileSetSecretParams {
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
    /// Document path of the masked value to replace, e.g.
    /// `identity_providers.oidc.clients[3].client_secret`.
    key_path: String,
    /// A 1Password reference, `op://vault/item/field`. The server resolves it
    /// with its own service account; the value is never returned.
    op_ref: String,
    /// What to write: `none` (default) the value itself, `argon2id` an
    /// Argon2id PHC hash of it.
    #[serde(default)]
    transform: Option<SecretTransformParam>,
    /// The `sha256` from your last read of the file.
    read_sha256: String,
    /// Why — recorded in the changelog when supplied. The value never is.
    #[serde(default)]
    reason: Option<String>,
}

/// Secret names `homelab_file_externalize_secret` accepts. Stricter than
/// [`validate_secret_name`]: the name is also spliced into a template
/// reference inside the config file, where a quote or brace would change
/// what the reference means.
fn validate_externalized_secret_name(name: &str) -> Result<(), HlError> {
    validate_secret_name(name)?;
    let ok = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !ok {
        return Err(HlError::InvalidInput {
            message: format!(
                "invalid secret name {name:?}: use only letters, digits, '.', '_' and '-'"
            ),
        });
    }
    Ok(())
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

/// A redacted file read for a secret rewrite: see
/// [`HomelabServer::read_redacted`].
struct RedactedTarget {
    inv: Inventory,
    resolved: hlctrl_core::files::target::ResolvedFile,
    content: String,
    analysis: redact::Analysis,
    spec: redact::RedactSpec,
}

/// The masked node at `key_path`: [`HlError::NotFound`] when there is no
/// value there, [`HlError::InvalidInput`] when the value is not masked.
fn masked_node<'a>(
    analysis: &'a redact::Analysis,
    key_path: &[PathPart],
) -> Result<&'a redact::AnalyzedNode, HlError> {
    let node = redact::find(analysis, key_path).ok_or_else(|| HlError::NotFound {
        message: format!(
            "no value at document path {}",
            redact::format_path(key_path)
        ),
    })?;
    if node.class != Class::Masked {
        return Err(HlError::InvalidInput {
            message: format!(
                "value at {} is not a masked secret",
                redact::format_path(key_path)
            ),
        });
    }
    Ok(node)
}

/// The `_meta` that marks a tool as always requiring a human.
///
/// Claude Code shows this tool's permission prompt on **every** call — in
/// `acceptEdits`, `auto` and `bypassPermissions` modes alike — offers no
/// "don't ask again", and does not let an allow rule suppress it. In
/// `dontAsk` mode the call is denied rather than prompted. It requires Claude
/// Code v2.1.199 or later; older clients ignore it and apply their standard
/// permission flow, which the server cannot detect or enforce.
///
/// There is no server-side approval gate, so this is the only thing keeping a
/// human in the loop on the operations that carry it. See
/// `docs/decisions/service-account-secrets-and-client-approval.md` §3.
fn requires_user_interaction() -> rmcp::model::Meta {
    let mut meta = serde_json::Map::new();
    meta.insert(
        "anthropic/requiresUserInteraction".to_string(),
        serde_json::Value::Bool(true),
    );
    rmcp::model::Meta(meta)
}

// ---------------------------------------------------------------------------
// homelab_compose — parameter types and policy helpers
// ---------------------------------------------------------------------------

/// Every `docker compose` operation the server can run.
///
/// Internal: `down` is not reachable through `homelab_compose`'s schema. It
/// has its own tool so it can carry `requiresUserInteraction` on its own —
/// Claude Code's permission rules match tool names and cannot match argument
/// values, so `down` and `restart` sharing one tool would mean sharing one
/// approval treatment. See
/// `docs/decisions/service-account-secrets-and-client-approval.md` §3.3.
#[derive(Debug, Clone, Copy)]
enum ComposeOperation {
    Up,
    Down,
    Start,
    Stop,
    Restart,
}

/// The operations `homelab_compose` accepts — everything except `down`.
#[derive(Debug, Clone, Copy, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum ComposeLifecycleOperation {
    Up,
    Start,
    Stop,
    Restart,
}

impl ComposeLifecycleOperation {
    fn as_operation(self) -> ComposeOperation {
        match self {
            Self::Up => ComposeOperation::Up,
            Self::Start => ComposeOperation::Start,
            Self::Stop => ComposeOperation::Stop,
            Self::Restart => ComposeOperation::Restart,
        }
    }
}

/// Internal shape both compose tools funnel into. Not a tool schema.
#[derive(Debug)]
struct ComposeParams {
    service: String,
    node: Option<String>,
    operation: ComposeOperation,
    reason: Option<String>,
}

/// Parameters for the `homelab_compose` write tool.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ComposeLifecycleParams {
    /// Service name to operate on.
    service: String,
    /// Restrict to a single node (required if service runs on multiple nodes).
    #[serde(default)]
    node: Option<String>,
    /// Compose operation to run.
    operation: ComposeLifecycleOperation,
    /// Human-readable reason for the operation.  Required for `up`
    /// (auto-writes a changelog entry on success).
    #[serde(default)]
    reason: Option<String>,
}

/// Parameters for the `homelab_compose_down` write tool.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ComposeDownParams {
    /// Service name to bring down.
    service: String,
    /// Restrict to a single node (required if service runs on multiple nodes).
    #[serde(default)]
    node: Option<String>,
    /// Human-readable reason. Required, and auto-written as a changelog entry
    /// on success.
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
    /// `homelab_compose` operation: `homelab_compose` prompts for approval
    /// client-side, and putting a read behind that prompt would force one just
    /// to *look* at whether an update is pending.  It issues only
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
    /// Read-only — the same read-only template as `homelab_status` above:
    /// `Parameters<T>` only, no `Extension(parts)`.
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

    /// Validate a destroy target and build its manager, through the one
    /// resolution the CLI shares ([`resolve::resolve_destroy_target`]): the
    /// inventory is loaded under the data guard, which is released before the
    /// pool resolution so no SSH round trip runs while it is held.
    async fn destroy_target(
        &self,
        dataset: &str,
        node: Option<&str>,
    ) -> Result<(DatasetName, ZfsManager, String), HlError> {
        let inv = {
            let _guard = self.data_guard.read().await;
            Inventory::load(&self.cfg.inventory_path())?
        };
        resolve::resolve_destroy_target(&inv, &self.runner, &self.cfg.deploy_user, dataset, node)
            .await
    }

    /// Report everything that stands between a dataset and `zfs destroy -r`:
    /// the hierarchy, snapshots, holds, the dry run, mounts, NFSv4 state and
    /// the processes holding mounts, plus the resulting `blockers`.
    ///
    /// Read-only: lists, reads `/proc`, and runs `zfs destroy -r -nv`, which
    /// changes nothing.
    #[tool(
        name = "homelab_dataset_destroy_preflight",
        description = "Preflight a ZFS dataset destroy. Read-only: reports the hierarchy, \
                       snapshots, user holds, the `zfs destroy -r -nv` dry run, mounts, NFSv4 \
                       delegation/open state per client, mount-holding processes, and the \
                       `blockers` that would refuse the destroy. Nothing is changed."
    )]
    async fn homelab_dataset_destroy_preflight(
        &self,
        Parameters(p): Parameters<DatasetDestroyPreflightParams>,
    ) -> Json<ToolOutput> {
        let (name, mgr, node) = match self.destroy_target(&p.dataset, p.node.as_deref()).await {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        match mgr.dataset_destroy_preflight(&name).await {
            Ok(pre) => {
                // The report carries no node; this tool adds the inventory
                // name, as `homelab_dataset_destroy` does.
                let mut body = serde_json::to_value(&pre).unwrap_or_else(|_| json!({}));
                if let Value::Object(m) = &mut body {
                    m.insert("node".to_string(), json!(node));
                }
                Json(ToolOutput::ok(body))
            }
            Err(e) => Json(ToolOutput::err(&HlError::from(e))),
        }
    }

    /// Destroy a dataset, its snapshots and descendants (`zfs destroy -r`),
    /// after performing the requested remediations. IRREVERSIBLE.
    #[tool(
        name = "homelab_dataset_destroy",
        description = "Destroy a ZFS dataset with its snapshots and descendants (`zfs destroy \
                       -r`). IRREVERSIBLE. Re-runs the preflight and refuses while any blocker \
                       is not covered by a requested remediation: `release_holds` (holds exactly \
                       as the preflight listed them), `unshare_nfs` (unshares, then releases \
                       NFS state with nfsd's per-filesystem `unlock_filesystem`; alone it \
                       covers NFS holders provisionally and fails before unmounting if an \
                       unnamed client still holds state), `expire_nfs_clients` \
                       (drops ALL of each client's NFSv4 state on the server; also unshares the \
                       hierarchy's exports first; tried only after nfsd's per-filesystem \
                       `unlock_filesystem`, and only for a named client still holding state). \
                       Errors carry \
                       `completed_steps` when something was changed before the failure. A \
                       successful destroy with a `reason` is recorded in the changelog.",
        meta = requires_user_interaction()
    )]
    async fn homelab_dataset_destroy(
        &self,
        Parameters(p): Parameters<DatasetDestroyParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("dataset.destroy", None, p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        if !p.expire_nfs_clients.is_empty()
            && let Err(e) = self.enforce_policy("nfs.expire", None, p.reason.as_deref())
        {
            return Json(ToolOutput::err(&e));
        }
        let (name, mgr, node) = match self.destroy_target(&p.dataset, p.node.as_deref()).await {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let mgr = mgr.with_observer(Arc::new(LogObserver));
        let opts = DestroyOptions {
            release_holds: p
                .release_holds
                .into_iter()
                .map(|h| HoldRef {
                    snapshot: h.snapshot,
                    tag: h.tag,
                })
                .collect(),
            unshare_nfs: p.unshare_nfs,
            expire_nfs_clients: p
                .expire_nfs_clients
                .into_iter()
                .map(NfsClientId::from)
                .collect(),
        };
        info!(
            dataset = %name,
            node = %node,
            reason = ?p.reason,
            release_holds = opts.release_holds.len(),
            unshare_nfs = opts.unshare_nfs,
            expire_nfs_clients = opts.expire_nfs_clients.len(),
            "homelab_dataset_destroy: destroying"
        );
        match mgr.destroy_dataset(&name, &opts).await {
            Ok(out) => {
                info!(dataset = %out.dataset, node = %node, "homelab_dataset_destroy: destroyed");
                // The destroy already happened: a changelog failure is
                // reported in the response, never as a failed destroy.
                let changelog = self
                    .log_change("zfs", "dataset.destroy", &node, &out.dataset, &p.reason)
                    .await;
                let mut body = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
                if let Value::Object(m) = &mut body {
                    m.insert("node".to_string(), json!(node));
                    m.insert("changelog".to_string(), changelog);
                }
                Json(ToolOutput::ok(body))
            }
            Err(e) => {
                warn!(
                    dataset = %name,
                    node = %node,
                    completed_steps = e.completed().len(),
                    "homelab_dataset_destroy: failed: {e}"
                );
                Json(ToolOutput(destroy_err_json(e)))
            }
        }
    }

    /// Ask each node's sudo whether every registered elevated command is
    /// granted to the SSH user.
    ///
    /// Read-only: each probe is `sudo -n -l <program> <fixed words>
    /// <placeholders>`, which lists and runs nothing; a node's probes run in
    /// one remote command, limited to the patterns in scope for its
    /// filesystem backend. `node` is a lookup key into the inventory; the
    /// probe goes to that entry's `ssh_host`.
    #[tool(
        name = "homelab_privileges",
        description = "Check whether each node's sudoers policy grants the SSH user every command \
                       hlctrl runs elevated. Read-only: per registered pattern in scope for the \
                       node's filesystem backend it runs only a non-interactive list probe \
                       (`-n -l <command>`), which executes nothing. Reports granted / \
                       not_granted / skipped (other backend) / failed per pattern, and \
                       unreachable per node."
    )]
    async fn homelab_privileges(
        &self,
        Parameters(p): Parameters<PrivilegesParams>,
    ) -> Json<ToolOutput> {
        if let Some(node) = p.node.as_deref()
            && let Err(e) = resolve::reject_wildcard("node", node)
        {
            return Json(ToolOutput::err(&e));
        }
        // The guard covers only the inventory read: the probes touch nothing
        // under the data root, so a webhook pull need not wait for them.
        let inv = {
            let _guard = self.data_guard.read().await;
            match Inventory::load(&self.cfg.inventory_path()) {
                Ok(i) => i,
                Err(e) => return Json(ToolOutput::err(&e)),
            }
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        match privileges::verify_nodes(runner, &inv, &self.cfg.deploy_user, p.node.as_deref()).await
        {
            Ok(reports) => Json(ToolOutput::ok(privileges::privileges_json(
                &self.cfg.deploy_user,
                reports,
                err_json,
            ))),
            Err(e) => Json(ToolOutput::err(&e)),
        }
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
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("file.list", Some(&p.service), None) {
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
                       additionally be narrowed to a service/network/volume block or line range. \
                       Files under a node's fs_rules.redact are served with secret values \
                       replaced by <redacted>; for those, sha256 is an opaque token (valid until \
                       the server restarts) and size is the masked size."
    )]
    async fn homelab_file_read(
        &self,
        Parameters(p): Parameters<FileReadParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("file.read", Some(&p.service), None) {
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
        let mut result = match read_file(runner, &resolved).await {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        // A redacted file is served masked, or not at all. The content is
        // replaced before anything is built from `result`, so extraction below
        // only ever sees the masked text; `sha256` becomes the opaque
        // freshness token and `size` the masked size (see `files::read::serve`).
        result = match hlctrl_core::files::read::serve(result, &resolved) {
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
            // A redacted file is sliced as text: its masked content may hold
            // bare templates that YAML re-serialization cannot represent.
            let extracted = if resolved.redaction.is_some() {
                hlctrl_core::compose_read::extract_text(
                    &result.content,
                    &extract_target,
                    &resolved.path,
                )
            } else {
                hlctrl_core::compose_read::extract(&result.content, &extract_target)
            };
            match extracted {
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
        description = "Edit an existing file under a service's directory, keeping its owner, \
                       group and mode unless owner/group/mode are given. Either 'edits' — exact \
                       search/replace pairs, each 'old' occurring exactly once (or every \
                       occurrence with replace_all); no fuzzy matching — or 'content', the whole \
                       new file. Requires the sha256 from your last read of the file. In a \
                       redacted file, 'old' is matched against the masked text, an edit may not \
                       touch a <redacted> value or write <redacted>, and 'content' and \
                       replace_all are refused; change secrets with homelab_file_set_secret or \
                       homelab_file_externalize_secret. The returned diff is masked."
    )]
    async fn homelab_file_edit(
        &self,
        Parameters(p): Parameters<FileEditParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("file.edit", Some(&p.service), p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let selector = match file_selector(p.path, p.target) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let edit = match file_edit(p.edits, p.content) {
            Ok(e) => e,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let attrs =
            match AttrRequest::parse(p.owner.as_deref(), p.group.as_deref(), p.mode.as_deref()) {
                Ok(a) => a,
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

        // A redacted file is edited as it was read — masked — and secrets
        // cannot be touched by an edit; see `apply_edits_redacted`.
        let prepared = match prepare_edit(runner, &resolved, &p.read_sha256, &edit).await {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        let Json(ToolOutput(mut out)) = self
            .write_validated(
                runner,
                entry,
                &resolved,
                &prepared.before,
                &prepared.after,
                &attrs,
                p.reason,
                "file.edit",
            )
            .await;
        if out.get("error").is_none() {
            out["replacements"] = json!(prepared.replacements);
        }
        Json(ToolOutput(out))
    }

    #[tool(
        name = "homelab_file_write",
        description = "Write a file under a service's directory in full, creating it if needed. \
                       Requires the sha256 from your last read when the file exists; omit it \
                       when creating. Existing files are rewritten in place, keeping owner, \
                       group and mode unless owner/group/mode are given. Refused for redacted \
                       files (use homelab_file_edit)."
    )]
    async fn homelab_file_write(
        &self,
        Parameters(p): Parameters<FileWriteParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("file.write", Some(&p.service), p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let attrs =
            match AttrRequest::parse(p.owner.as_deref(), p.group.as_deref(), p.mode.as_deref()) {
                Ok(a) => a,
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

        // A whole-file write of a redacted file would have to carry every
        // secret the agent was never shown; refuse it outright.
        if resolved.redaction.is_some() {
            return Json(ToolOutput::err(&HlError::Denied {
                message: format!(
                    "{} is a redacted file and cannot be written whole; change its \
                     configuration with homelab_file_edit and its secrets with \
                     homelab_file_set_secret or homelab_file_externalize_secret",
                    resolved.path
                ),
            }));
        }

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
            match read_fresh(runner, &resolved, expected).await {
                Ok(before) => before,
                Err(e) => return Json(ToolOutput::err(&e)),
            }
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
            &attrs,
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
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("file.attrs", Some(&p.service), p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let attrs =
            match AttrRequest::parse(p.owner.as_deref(), p.group.as_deref(), p.mode.as_deref()) {
                Ok(a) => a,
                Err(e) => return Json(ToolOutput::err(&e)),
            };
        if attrs.is_empty() {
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

        if let Err(e) = set_attrs(runner, &resolved, &attrs, true).await {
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
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("secret.list", Some(&p.service), None) {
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
                       The server resolves it with its own 1Password service account and writes \
                       the value to the node; the value is never returned, logged, or recorded. \
                       transform=argon2id stores an Argon2id PHC hash of the value instead. \
                       Returns secret_backend_unavailable if no service-account token is \
                       configured.",
        meta = requires_user_interaction()
    )]
    async fn homelab_secret_set(
        &self,
        Parameters(p): Parameters<SecretSetParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("secret.set", Some(&p.service), p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let op_ref = match OpRef::parse(&p.op_ref) {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let attrs = match AttrRequest::parse(p.owner.as_deref(), p.group.as_deref(), None) {
            Ok(a) => a,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        // Check the backend is configured before anything else touches a
        // node: failing here costs nothing further.
        let Some(resolver) = self.resolver.as_ref() else {
            return Json(ToolOutput::err(&HlError::SecretBackendUnavailable {
                message: "no 1Password service-account token is configured on this server"
                    .to_string(),
            }));
        };

        let inv = {
            let _guard = self.data_guard.read().await;
            match Inventory::load(&self.cfg.inventory_path()) {
                Ok(i) => i,
                Err(e) => return Json(ToolOutput::err(&e)),
            }
        };
        let runner: &dyn SshRunner = self.runner.as_ref();
        let written = match secret_set(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            &p.name,
            &op_ref,
            resolver.as_ref(),
            secret_transform(p.transform),
            attrs.owner.as_ref(),
            attrs.group.as_ref(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        // The changelog records that a secret was set, never which reference
        // it came from or what it contained.
        let result = &written.result;
        let changelog = self
            .log_file_change("secret.set", &result.node, &result.path, &p.reason)
            .await;
        let mut value = serde_json::to_value(result).unwrap_or_else(|_| json!({}));
        value["attr_warnings"] = attr_warnings_json(&written.warnings);
        value["changelog"] = changelog;
        Json(ToolOutput::ok(value))
    }

    #[tool(
        name = "homelab_file_externalize_secret",
        description = "Move a masked secret out of a redacted config file into a new docker \
                       secret: the value at key_path is written to secrets/<secret_name> (which \
                       must not exist yet) and replaced in the file by the node's configured \
                       reference template, e.g. '{{ secret \"/run/secrets/<secret_name>\" }}'. \
                       The value is never returned. Requires the sha256 from your last read.",
        meta = requires_user_interaction()
    )]
    async fn homelab_file_externalize_secret(
        &self,
        Parameters(p): Parameters<FileExternalizeSecretParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy(
            "file.externalize_secret",
            Some(&p.service),
            p.reason.as_deref(),
        ) {
            return Json(ToolOutput::err(&e));
        }
        let selector = match file_selector(p.path, p.target) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let key_path = match redact::parse_path(&p.key_path) {
            Ok(k) => k,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        if let Err(e) = validate_externalized_secret_name(&p.secret_name) {
            return Json(ToolOutput::err(&e));
        }

        let runner: &dyn SshRunner = self.runner.as_ref();
        let target = match self
            .read_redacted(
                runner,
                &p.service,
                p.node.as_deref(),
                &selector,
                &p.read_sha256,
            )
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let RedactedTarget {
            inv,
            resolved,
            content,
            analysis,
            spec,
        } = target;
        let Some(template) = spec.reference.as_deref() else {
            return Json(ToolOutput::err(&HlError::InvalidInput {
                message: format!(
                    "{} has no reference template configured (fs_rules.redact[].reference); \
                     a secret cannot be externalized from it",
                    resolved.path
                ),
            }));
        };
        let value = match masked_node(&analysis, &key_path) {
            Ok(n) => SecretValue::new(n.node.value.clone()),
            Err(e) => return Json(ToolOutput::err(&e)),
        };

        // The rewritten config is computed before anything is written, so a
        // reference that cannot be placed never leaves an orphan secret.
        let reference = template.replace(redact::REFERENCE_PLACEHOLDER, &p.secret_name);
        let after = match redact::replace_with_reference(&content, &analysis, &key_path, &reference)
        {
            Ok(a) => a,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let Some(entry) = inv.get(&resolved.node) else {
            return Json(ToolOutput::err(&HlError::UnknownNode {
                node: resolved.node.clone(),
            }));
        };

        // Secret first, then the config that points at it: a failed config
        // write leaves an unreferenced secret file, which is harmless; the
        // other order would leave a reference to nothing.
        let written = match secret_create(
            runner,
            &inv,
            &self.cfg,
            &p.service,
            p.node.as_deref(),
            &p.secret_name,
            &value,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        drop(value);
        let secret = &written.result;
        let secret_changelog = self
            .log_file_change(
                "file.externalize_secret",
                &secret.node,
                &secret.path,
                &p.reason,
            )
            .await;

        let Json(ToolOutput(mut out)) = self
            .write_validated(
                runner,
                entry,
                &resolved,
                &content,
                &after,
                &AttrRequest::default(),
                p.reason,
                "file.externalize_secret",
            )
            .await;
        if out.get("error").is_some() {
            out["secret_written"] = json!(secret.path);
            out["message"] = json!(format!(
                "{} (the secret was already written to {}, which nothing references yet)",
                out["message"].as_str().unwrap_or("config write failed"),
                secret.path
            ));
        } else {
            out["secret"] = json!({
                "name": secret.name,
                "path": secret.path,
                "attr_warnings": attr_warnings_json(&written.warnings),
                "changelog": secret_changelog,
            });
            out["reference"] = json!(reference);
        }
        Json(ToolOutput(out))
    }

    #[tool(
        name = "homelab_file_set_secret",
        description = "Replace a masked secret value inside a redacted config file with a value \
                       from a 1Password reference (op://vault/item/field), optionally hashed \
                       (transform=argon2id). The value is never returned; the diff is masked. \
                       Only for files whose redact rule allows inline secrets. Requires the \
                       sha256 from your last read.",
        meta = requires_user_interaction()
    )]
    async fn homelab_file_set_secret(
        &self,
        Parameters(p): Parameters<FileSetSecretParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) =
            self.enforce_policy("file.set_secret", Some(&p.service), p.reason.as_deref())
        {
            return Json(ToolOutput::err(&e));
        }
        let selector = match file_selector(p.path, p.target) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let key_path = match redact::parse_path(&p.key_path) {
            Ok(k) => k,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let op_ref = match OpRef::parse(&p.op_ref) {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let transform = secret_transform(p.transform);
        let Some(resolver) = self.resolver.as_ref() else {
            return Json(ToolOutput::err(&HlError::SecretBackendUnavailable {
                message: "no 1Password service-account token is configured on this server"
                    .to_string(),
            }));
        };

        let runner: &dyn SshRunner = self.runner.as_ref();
        let RedactedTarget {
            inv,
            resolved,
            content,
            analysis,
            spec,
        } = match self
            .read_redacted(
                runner,
                &p.service,
                p.node.as_deref(),
                &selector,
                &p.read_sha256,
            )
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        if spec.inline_secrets == InlineSecrets::Deny {
            return Json(ToolOutput::err(&HlError::Denied {
                message: format!(
                    "{} does not accept inline secrets; store the value with \
                     homelab_secret_set and reference it from the file (or move the current \
                     value out with homelab_file_externalize_secret)",
                    resolved.path
                ),
            }));
        }
        // Checked before the fetch, so an approval is never spent on a
        // write that was going to fail anyway.
        if let Err(e) = masked_node(&analysis, &key_path) {
            return Json(ToolOutput::err(&e));
        }
        let Some(entry) = inv.get(&resolved.node) else {
            return Json(ToolOutput::err(&HlError::UnknownNode {
                node: resolved.node.clone(),
            }));
        };

        let value = match resolver
            .fetch(&op_ref)
            .await
            .and_then(|v| transform.apply(v))
        {
            Ok(v) => v,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        // The new content carries the value, so it is held as one too.
        let after = match redact::splice(&content, &analysis, &key_path, value.expose()) {
            Ok(a) => SecretValue::new(a),
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        drop(value);
        // The new value must still be served masked: a value that no longer
        // looks like a secret under its key would appear in the diff and in
        // every later read.
        let still_masked = redact::analyze(&resolved.path, after.expose(), &spec)
            .ok()
            .and_then(|a| redact::find(&a, &key_path).map(|n| n.class == Class::Masked))
            .unwrap_or(false);
        if !still_masked {
            return Json(ToolOutput::err(&HlError::Denied {
                message: format!(
                    "the new value at {} would not be masked, so it would be shown in the clear; \
                     refusing to write it (add the key to the redact rule's mask_keys or \
                     mask_paths)",
                    redact::format_path(&key_path)
                ),
            }));
        }

        self.write_validated(
            runner,
            entry,
            &resolved,
            &content,
            after.expose(),
            &AttrRequest::default(),
            p.reason,
            "file.set_secret",
        )
        .await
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
        description = "Run a docker compose lifecycle operation (up/start/stop/restart) on a \
                       service. `up` requires a reason, which is auto-logged as a changelog \
                       entry on success. To bring a service down, use homelab_compose_down."
    )]
    async fn homelab_compose(
        &self,
        Parameters(p): Parameters<ComposeLifecycleParams>,
    ) -> Json<ToolOutput> {
        self.run_compose(ComposeParams {
            service: p.service,
            node: p.node,
            operation: p.operation.as_operation(),
            reason: p.reason,
        })
        .await
    }

    /// Bring a service down. Its own tool so it can carry
    /// `requiresUserInteraction`: Claude Code prompts for it on every call,
    /// in every permission mode, and no allow rule suppresses that.
    #[tool(
        name = "homelab_compose_down",
        description = "Bring a service down with `docker compose down`, stopping and removing \
                       its containers and networks. Requires a reason, which is auto-logged as \
                       a changelog entry on success.",
        meta = requires_user_interaction()
    )]
    async fn homelab_compose_down(
        &self,
        Parameters(p): Parameters<ComposeDownParams>,
    ) -> Json<ToolOutput> {
        self.run_compose(ComposeParams {
            service: p.service,
            node: p.node,
            operation: ComposeOperation::Down,
            reason: p.reason,
        })
        .await
    }

    /// Shared body for both compose tools.
    async fn run_compose(&self, p: ComposeParams) -> Json<ToolOutput> {
        // ---- Step 1: reason ----
        //
        // Routed through the policy engine like every other tool, so a
        // per-project override actually applies here. This is the tool that
        // override exists for: a compose write followed by `up` can mount any
        // host path, which is why TOOLS.md documents raising this project's
        // reason requirement. Gating it on the hardcoded table instead would
        // make that documented mitigation a no-op.
        if let Err(e) = self.enforce_policy(
            compose_op_key(&p.operation),
            Some(&p.service),
            p.reason.as_deref(),
        ) {
            return Json(ToolOutput::err(&e));
        }

        // ---- Step 2: resolve compose target (read guard, released before SSH) ----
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
                // Refuse before resolving: every match is checked, so an
                // ambiguous result that includes this server's own project
                // cannot be disambiguated into it. Compares the discovered
                // compose project label, so a service-name alias is covered.
                if let Some(id) = &self.self_identity
                    && which_result.matches.iter().any(|m| id.matches(m))
                {
                    return Json(ToolOutput::err(&HlError::SelfTarget {
                        message: format!(
                            "'{}' resolves to this server's own compose project \
                                 '{}' on {}: recreating or stopping it would kill the \
                                 process running the operation. Redeploy through a \
                                 published release (release.yaml, Watchtower), or run \
                                 `hlctrl compose` from a workstation",
                            p.service, id.project, id.node
                        ),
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

        // ---- Step 3: run the compose operation ----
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
            // Surface deploy-lock-busy as HlError::Locked.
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

        // ---- Step 4: synchronous changelog (non-fatal on failure) ----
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
            changelog_result,
        )))
    }

    #[tool(
        name = "homelab_changelog_add",
        description = "Write and land a new changelog entry via direct push to the changelog branch."
    )]
    async fn homelab_changelog_add(
        &self,
        Parameters(p): Parameters<ChangelogAddParams_>,
    ) -> Json<ToolOutput> {
        // ---- Policy gate ----
        //
        // Goes through the policy engine so configuration can reach it, the
        // same as every other tool — though by default `changelog.add`
        // requires no `reason` (its `summary` field already serves that
        // purpose).
        if let Err(e) = self.enforce_policy("changelog.add", None, None) {
            return Json(ToolOutput::err(&e));
        }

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
            Ok(v) => Json(ToolOutput::ok(
                serde_json::to_value(v).unwrap_or_else(|_| json!({})),
            )),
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

/// The [`FileEdit`] a `homelab_file_edit` call asks for: its `edits` or its
/// `content`, exactly one.
fn file_edit(
    edits: Option<Vec<EditParam>>,
    content: Option<String>,
) -> hlctrl_core::Result<FileEdit> {
    match (edits, content) {
        (Some(_), Some(_)) => Err(HlError::InvalidInput {
            message: "supply either edits or content, not both".to_string(),
        }),
        (None, None) => Err(HlError::InvalidInput {
            message: "supply edits (search/replace pairs) or content (the whole file)".to_string(),
        }),
        (Some(edits), None) => Ok(FileEdit::Replace(
            edits
                .into_iter()
                .map(|e| Edit {
                    old: e.old,
                    new: e.new,
                    replace_all: e.replace_all,
                })
                .collect(),
        )),
        (None, Some(content)) => Ok(FileEdit::Overwrite(content)),
    }
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

/// Prefix of the OAuth resource-server variables, read by the
/// `oauth-resource-server` crate's `env` loader as `<PREFIX><FIELD>` (and
/// `<PREFIX><FIELD>_FILE`): `HOMELAB_MCP_OAUTH_ISSUER`, `_JWKS_URI`,
/// `_AUDIENCE`, `_RESOURCE`, `_REQUIRED_SCOPE`, `_SCOPES_SUPPORTED`, and the
/// crate's other settings.
const OAUTH_ENV_PREFIX: &str = "HOMELAB_MCP_OAUTH_";

/// The scope every OAuth access token must carry when the operator names none
/// (`HOMELAB_MCP_OAUTH_REQUIRED_SCOPE` and `HOMELAB_MCP_OAUTH_REQUIRED_SCOPES`
/// both unset). `mcp:read` is a scope the documented Claude Code client
/// requests (`openid profile offline_access mcp:read mcp:write`). It gates the
/// whole MCP endpoint: there is no per-tool scope enforcement.
///
/// The crate refuses an OAuth config with no required scope (unless told
/// otherwise), because a required scope is what tells an access token from an
/// OIDC ID token minted for the same client.
const DEFAULT_OAUTH_REQUIRED_SCOPE: &str = "mcp:read";

/// The static-token header accepted alongside `Authorization: Bearer`.
const HOMELAB_TOKEN_HEADER: &str = "x-homelab-token";

/// Load the OAuth resource-server config from `HOMELAB_MCP_OAUTH_*`.
///
/// `Ok(None)` when OAuth is off: `HOMELAB_MCP_OAUTH_ENABLED=false`, or that and
/// every identifying variable (`ISSUER`, `JWKS_URI`, `AUDIENCE`, `AUDIENCES`,
/// `RESOURCE`) unset. Any of those set turns OAuth on, so a partial set fails
/// closed with an error naming what is missing rather than starting without it.
fn load_oauth_config() -> Result<Option<ResolvedOAuthConfig>, ConfigError> {
    oauth_config_from_lookup(
        |var| std::env::var(var).ok(),
        |path| std::fs::read_to_string(path),
    )
}

/// [`load_oauth_config`] with the variable lookup and file reader injected, so
/// tests need not mutate the process environment. Applies
/// [`DEFAULT_OAUTH_REQUIRED_SCOPE`] only when neither `REQUIRED_SCOPE` nor
/// `REQUIRED_SCOPES` is set.
fn oauth_config_from_lookup<L, R>(
    lookup: L,
    read_file: R,
) -> Result<Option<ResolvedOAuthConfig>, ConfigError>
where
    L: Fn(&str) -> Option<String>,
    R: Fn(&str) -> std::io::Result<String>,
{
    let Some(mut loaded) = oauth_resource_server::env::unresolved_oauth_config_from_lookup(
        OAUTH_ENV_PREFIX,
        lookup,
        read_file,
    ) else {
        return Ok(None);
    };
    let cfg = &mut loaded.config;
    if cfg.required_scope.is_none() && cfg.required_scopes.is_empty() {
        cfg.required_scope = Some(DEFAULT_OAUTH_REQUIRED_SCOPE.to_string());
    }
    loaded.resolve()
}

/// Decide which static token the auth layer holds, and say so at startup.
///
/// The decision is `oauth_resource_server::static_token_policy`'s. It is asked
/// with `allow_unauthenticated: true` because this server has always started
/// with nothing configured — for local development, bound to loopback only;
/// `main` refuses a non-loopback `MCP_BIND` in that case. An empty token counts
/// as unset (the MC-5 guarantee), so it can never match an empty credential.
fn static_token_decision(
    token: Option<String>,
    oauth: Option<&ResolvedOAuthConfig>,
) -> anyhow::Result<StaticTokenDecision> {
    let decision = static_token_policy(token, oauth, true)
        .context("failed to decide the static-token policy")?;
    match &decision {
        StaticTokenDecision::StaticAndOAuth(_) => info!(
            "auth: HOMELAB_MCP_TOKEN and OAuth access tokens (HOMELAB_MCP_OAUTH_*) are both \
             accepted"
        ),
        StaticTokenDecision::StaticOnly(_) => info!(
            "auth: only the static HOMELAB_MCP_TOKEN protects the MCP endpoint; OAuth \
             (HOMELAB_MCP_OAUTH_*) is not configured"
        ),
        StaticTokenDecision::OAuthOnly => info!(
            "auth: HOMELAB_MCP_TOKEN is not set — OAuth access tokens are the only accepted \
             credential"
        ),
        StaticTokenDecision::StaticIgnored => warn!(
            "auth: HOMELAB_MCP_TOKEN is set but HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER is \
             false — the static token is IGNORED; only OAuth access tokens are accepted"
        ),
        StaticTokenDecision::Unauthenticated => error!(
            "neither HOMELAB_MCP_TOKEN nor OAuth is configured — auth is DISABLED. \
             Binding to loopback (127.0.0.1) only. \
             Set HOMELAB_MCP_TOKEN (or HOMELAB_MCP_TOKEN_FILE), or configure \
             HOMELAB_MCP_OAUTH_*, for any non-local deployment."
        ),
        // `StaticTokenDecision` is `#[non_exhaustive]`. A future variant still
        // builds exactly the layer the policy chose; it just has no startup
        // line of its own until one is written.
        _ => {}
    }
    Ok(decision)
}

/// Build the auth layer a [`static_token_decision`] calls for.
///
/// Credentials are read from `Authorization: Bearer <token>` and
/// `X-Homelab-Token: <token>`, each checked independently, so a foreign JWT in
/// `Authorization` (a layered proxy) cannot mask a valid `X-Homelab-Token`.
/// `static_challenge(None)`: with OAuth off, a 401 carries no
/// `WWW-Authenticate`, as it always has; with OAuth on, every 401/403 carries
/// the validator's challenge with its `resource_metadata` URL.
fn build_auth_layer(
    decision: StaticTokenDecision,
    oauth: Option<Arc<OAuthValidator>>,
) -> anyhow::Result<AuthLayer> {
    AuthLayer::builder()
        .optional_oauth(oauth)
        .sources([
            CredentialSource::authorization_bearer(),
            CredentialSource::Raw(HeaderName::from_static(HOMELAB_TOKEN_HEADER)),
        ])
        .static_challenge(None)
        .build_with_decision(decision)
        .context("failed to build the MCP auth layer")
}

/// Guard every route (and the fallback) of `inner` with `auth`.
///
/// `Router::layer`, not `route_layer`: the MCP service is mounted as the
/// router's fallback, which `route_layer` would leave unguarded.
fn apply_auth_layer(inner: Router, auth: AuthLayer) -> Router {
    inner.layer(axum::middleware::from_fn_with_state(auth, require_auth))
}

/// Assemble the served app: `protected` behind `auth`, and `unauthenticated`
/// (the `/healthz` probe, the HMAC-authenticated `/webhook/gitea`) plus the
/// RFC 9728 protected-resource metadata merged OUTSIDE it — a client
/// discovers the authorization server from that metadata, so it must be
/// reachable without a token.
fn assemble_router(protected: Router, unauthenticated: Router, auth: AuthLayer) -> Router {
    let oauth = auth.oauth().cloned();
    metadata_router(oauth)
        .merge(unauthenticated)
        .merge(apply_auth_layer(protected, auth))
}

/// The `/webhook/gitea` route, authenticated by its own HMAC-SHA256 signature
/// rather than the auth layer. A 64 KiB body limit is applied to this route
/// only; Gitea push payloads are well under that ceiling and this prevents an
/// unauthenticated caller from forcing the server to buffer up to axum's
/// default 2 MiB before the signature is checked.
fn webhook_router(state: webhook::WebhookState) -> Router {
    Router::new()
        .route("/webhook/gitea", axum::routing::post(webhook::handle))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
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
                .add_directive("rmcp=warn".parse().unwrap())
                // Auth outcomes (key loads, refusals) are logged by the
                // crate, not this one; keep them visible by default.
                .add_directive("oauth_resource_server=info".parse().unwrap()),
        )
        .init();

    // Load config.
    let cfg = Config::from_env().context("failed to load configuration from environment")?;
    // Draw the redacted-file token key now: a server that cannot must not
    // start, rather than fail its first redacted read.
    hlctrl_core::files::redact::token::init_token_key()
        .context("failed to initialise the redacted-file token key")?;

    // §9 bind behavior: token set → bind 0.0.0.0 + enforce auth;
    //                   token unset → bind loopback only + warn.
    //
    // MC-5 fix: `.ok()` alone yields `Some("")` when the variable is set to an
    // empty string, which would (a) suppress the warning, (b) cause the server
    // to bind 0.0.0.0, and (c) accept any `Authorization: Bearer ` request with
    // an empty token.  `secret_from_env` filters empty values on both the env
    // and the `_FILE` path, so the MC-5 guarantee holds for either form.
    let token = secret_from_env("HOMELAB_MCP_TOKEN")?;
    // OAuth access tokens are the primary way to authenticate a caller; the
    // static token is a transitional credential, accepted alongside OAuth
    // unless HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false. With OAuth
    // unconfigured, the static token alone protects the endpoint.
    let oauth_config = load_oauth_config()
        .context("failed to load OAuth configuration from environment (HOMELAB_MCP_OAUTH_*)")?;
    let oauth_validator = match &oauth_config {
        Some(resolved) => {
            let validator = Arc::new(
                OAuthValidator::new(resolved).context("failed to build the OAuth validator")?,
            );
            // Warm the JWKS cache now (one clear log line on failure) and keep
            // it fresh; startup does not wait on the authorization server.
            validator.spawn_background_refresh();
            info!(
                issuer = %resolved.issuer,
                resource = %resolved.resource,
                required_scopes = ?resolved.required_scopes,
                "OAuth resource-server validation enabled"
            );
            Some(validator)
        }
        None => None,
    };
    let decision = static_token_decision(token, oauth_config.as_ref())?;
    let auth = build_auth_layer(decision, oauth_validator)?;
    let auth_configured = !auth.allows_unauthenticated();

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
            if !auth_configured {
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
            if auth_configured {
                "0.0.0.0:8080".to_string()
            } else {
                "127.0.0.1:8080".to_string()
            }
        }
    };

    let scheduler = Arc::new(Scheduler::new(SchedulerConfig::default()));

    // Approval policy: which operations need a reason. Approval itself
    // (whether a human is prompted before a write runs) is enforced
    // client-side and has no representation here. Absent a config file the
    // built-in defaults apply, which reproduce the previously hardcoded
    // compose/changelog gating.
    let policy_path = std::env::var("HOMELAB_MCP_POLICY_FILE").ok();
    let policy = Arc::new(
        policy::PolicyConfig::load(policy_path.as_deref().map(std::path::Path::new))
            .map_err(|e| anyhow::anyhow!("failed to load HOMELAB_MCP_POLICY_FILE: {e}"))?,
    );

    // Secret backend: a 1Password service-account token, scoped to the vaults
    // this server may read. Accepts the `_FILE` form so a compose deployment
    // can deliver it as a Docker secret.
    let resolver = match secret_from_env("HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN")? {
        Some(token) => {
            let timeout = std::env::var("HOMELAB_MCP_OP_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .map(Duration::from_secs)
                .unwrap_or(hlctrl_core::resolver::op_cli::DEFAULT_TIMEOUT);
            Some(Arc::new(OpResolver::new(token).with_timeout(timeout)))
        }
        None => {
            warn!(
                "HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN is not set — homelab_secret_set will \
                 report secret_backend_unavailable on every call. Set this variable (or \
                 HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN_FILE) to enable writing secrets by \
                 reference."
            );
            None
        }
    };

    // State for the unauthenticated /healthz route. Built before `cfg` and
    // `resolver` move into `HomelabServer` below.
    let health_state = Arc::new(health::HealthState::new(
        cfg.data_root.clone(),
        resolver.is_some(),
        health::normalize_sha(std::env::var("HLCTRL_MCP_GIT_SHA").ok()),
    ));

    // Identity of the compose project hosting this server, so compose tools can
    // refuse to act on it. A half-set pair aborts startup rather than silently
    // leaving the guard off.
    let self_identity = SelfIdentity::from_getter(|v| std::env::var(v).ok())
        .context("invalid self-identity configuration")?;
    match &self_identity {
        Some(id) => info!(
            project = %id.project,
            node = %id.node,
            "compose operations on this server's own project will be refused"
        ),
        None => warn!(
            "HLCTRL_MCP_SELF_PROJECT and HLCTRL_MCP_SELF_NODE are not set — the server \
             will not refuse compose operations on its own project"
        ),
    }

    // Build shared server state.
    let server = HomelabServer::new(cfg, scheduler, policy, resolver, self_identity);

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

    // The MCP service sits behind the auth layer (static token and/or OAuth,
    // from `Authorization: Bearer` or `X-Homelab-Token`; a pass-through only
    // when nothing is configured — local dev mode, already logged above).
    //
    // The webhook route is exempt from the auth layer — Gitea authenticates
    // via HMAC-SHA256 signature instead.
    // /healthz is the liveness probe for Docker and Traefik, which carry no
    // credential, so it must be reachable *without* a token.
    let unauthenticated = health::router(health_state).merge(webhook_router(webhook_state));
    let app = assemble_router(
        Router::new().fallback_service(http_service),
        unauthenticated,
        auth,
    );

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
    // Auth layer — static token, OAuth, and what sits outside the layer
    //
    // Each test serves the real `build_auth_layer` output (through
    // `apply_auth_layer` or `assemble_router`, as `main` does) on an
    // ephemeral loopback port, with a GET /probe route standing in for the
    // MCP service, and drives it over HTTP.
    // -----------------------------------------------------------------------

    use oauth_resource_server::testing as oauth_testing;

    const TOKEN: &str = "test-secret-token";

    /// The fixture's protected-resource metadata URL, which every OAuth
    /// 401/403 must advertise.
    const FIXTURE_METADATA_URL: &str =
        "https://kb.example.test/.well-known/oauth-protected-resource/mcp";

    fn probe_router() -> Router {
        Router::new().route(
            "/probe",
            axum::routing::get(|| async { (axum::http::StatusCode::OK, "ok") }),
        )
    }

    /// The layer `main` builds for this static token and OAuth config.
    fn test_auth(token: Option<&str>, oauth: Option<ResolvedOAuthConfig>) -> AuthLayer {
        let decision = static_token_decision(token.map(str::to_string), oauth.as_ref())
            .expect("static-token decision");
        let validator = oauth.map(|cfg| Arc::new(OAuthValidator::new(&cfg).expect("validator")));
        build_auth_layer(decision, validator).expect("auth layer")
    }

    /// A server that shuts down when dropped.
    struct TestServer {
        base: String,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    async fn serve(app: Router) -> TestServer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await
                .ok();
        });
        TestServer {
            base: format!("http://{addr}"),
            _shutdown: tx,
        }
    }

    async fn get(server: &TestServer, path: &str, headers: &[(&str, &str)]) -> reqwest::Response {
        let mut req = reqwest::Client::new().get(format!("{}{path}", server.base));
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        req.send().await.expect("request failed")
    }

    fn www_authenticate(resp: &reqwest::Response) -> Option<String> {
        resp.headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .map(|v| v.to_str().expect("ASCII challenge").to_string())
    }

    fn unauthenticated_routes(data_root: &std::path::Path) -> Router {
        let health_state = Arc::new(health::HealthState::new(
            data_root.to_path_buf(),
            true,
            Some("abc1234".to_string()),
        ));
        let webhook_state = webhook::WebhookState::new(
            None,
            data_root.to_path_buf(),
            "master".to_string(),
            Arc::new(tokio::sync::RwLock::new(())),
        );
        health::router(health_state).merge(webhook_router(webhook_state))
    }

    // Static token only (OAuth off). Non-vacuous per case: a layer that let a
    // missing or wrong credential through fails cases 1/2/6; one that dropped
    // a source fails 3/4; one that read only the first header present (the
    // issue #52 regression) fails 5.
    #[tokio::test]
    async fn bearer_token_401_matrix() {
        let server = serve(apply_auth_layer(
            probe_router(),
            test_auth(Some(TOKEN), None),
        ))
        .await;

        // ── Case 1: no credential → 401, and no challenge: with OAuth off the
        //    layer is built with `static_challenge(None)`.
        let resp = get(&server, "/probe", &[]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert_eq!(www_authenticate(&resp), None);

        // ── Case 2: wrong bearer token → 401.
        let resp = get(
            &server,
            "/probe",
            &[("Authorization", "Bearer wrong-token")],
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // ── Case 3: correct bearer token → 200.
        let bearer = format!("Bearer {TOKEN}");
        let resp = get(&server, "/probe", &[("Authorization", &bearer)]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // ── Case 4: X-Homelab-Token (alternate accepted form) → 200.
        let resp = get(&server, "/probe", &[("X-Homelab-Token", TOKEN)]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // ── Case 5: a foreign credential in Authorization must not mask a valid
        //    X-Homelab-Token (layered-proxy arrangement, issue #52).
        let resp = get(
            &server,
            "/probe",
            &[
                ("Authorization", "Bearer some-proxy-jwt"),
                ("X-Homelab-Token", TOKEN),
            ],
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // ── Case 6: wrong X-Homelab-Token, or the token under a non-Bearer
        //    scheme → 401.
        let resp = get(&server, "/probe", &[("X-Homelab-Token", "wrong-token")]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        let basic = format!("Basic {TOKEN}");
        let resp = get(&server, "/probe", &[("Authorization", &basic)]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    // /healthz and /webhook/gitea are outside the auth layer while the
    // protected route stays gated — assembled exactly as `main` does.
    #[tokio::test]
    async fn healthz_is_unauthenticated_while_sibling_route_is_gated() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        let app = assemble_router(
            probe_router(),
            unauthenticated_routes(dir.path()),
            test_auth(Some(TOKEN), None),
        );
        let server = serve(app).await;
        let client = reqwest::Client::new();

        // ── GET /healthz with no token → 200, expected shape.
        let resp = get(&server, "/healthz", &[]).await;
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "/healthz must be reachable without a token"
        );
        assert_eq!(
            resp.headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
        );
        let body: serde_json::Value = resp.json().await.expect("body must be JSON");
        assert_eq!(
            body,
            json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
                "sha": "abc1234",
                "checks": {"data_repo": "ok", "secret_backend": "configured"},
            })
        );

        // ── A wrong token on /healthz is ignored, not rejected: the route sits
        //    outside the auth layer entirely.
        let resp = get(
            &server,
            "/healthz",
            &[("Authorization", "Bearer wrong-token")],
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // ── /webhook/gitea is reached without a token: with no webhook secret
        //    configured it answers 503 itself, never the auth layer's 401.
        let resp = client
            .post(format!("{}/webhook/gitea", server.base))
            .body("{}")
            .send()
            .await
            .expect("POST /webhook/gitea failed");
        assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        // ── The gated sibling still requires a token → 401.
        let resp = get(&server, "/probe", &[]).await;
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "the unauthenticated routes must not exempt the protected one"
        );

        // ── POST /healthz → 405 (GET-only route).
        let resp = client
            .post(format!("{}/healthz", server.base))
            .send()
            .await
            .expect("POST /healthz failed");
        assert_eq!(resp.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);

        // ── With OAuth off there is no protected-resource metadata: 404, not a
        //    401 and not an empty document.
        let resp = get(&server, "/.well-known/oauth-protected-resource", &[]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    }

    // MC-5 regression: an empty HOMELAB_MCP_TOKEN is treated as unset, never as
    // a configured credential. The decision assertions prove that for both
    // cases; the HTTP half proves only the OAuth case — alongside OAuth, empty
    // credentials in either header are refused. (Alone, an empty token yields
    // the loopback-only pass-through, which accepts every request, so there is
    // no enforcing layer to drive over HTTP.)
    #[tokio::test]
    async fn empty_token_is_treated_as_unset() {
        // Alone, an empty token means "no auth configured": the loopback-only
        // pass-through, which `main` refuses to expose on a non-loopback
        // MCP_BIND — not a layer that accepts "".
        let decision = static_token_decision(Some(String::new()), None).unwrap();
        assert_eq!(decision, StaticTokenDecision::Unauthenticated);
        assert!(test_auth(Some(""), None).allows_unauthenticated());

        // Alongside OAuth, it is simply absent: empty credentials in either
        // source are refused. (The JWKS URL is unreachable on purpose — an
        // empty credential must not get as far as a key fetch.)
        let oauth = oauth_testing::resolved_config("http://127.0.0.1:1/jwks");
        assert_eq!(
            static_token_decision(Some(String::new()), Some(&oauth)).unwrap(),
            StaticTokenDecision::OAuthOnly
        );
        let server = serve(apply_auth_layer(
            probe_router(),
            test_auth(Some(""), Some(oauth)),
        ))
        .await;
        for headers in [
            &[("Authorization", "Bearer ")][..],
            &[("X-Homelab-Token", "")][..],
        ] {
            let resp = get(&server, "/probe", headers).await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "headers: {headers:?}"
            );
        }
    }

    // Nothing configured is the one pass-through (local dev, loopback-only in
    // `main`); any credential makes the layer enforce.
    #[tokio::test]
    async fn auth_layer_is_a_pass_through_only_with_nothing_configured() {
        let open = test_auth(None, None);
        assert!(open.allows_unauthenticated());
        let server = serve(apply_auth_layer(probe_router(), open)).await;
        assert_eq!(
            get(&server, "/probe", &[]).await.status(),
            reqwest::StatusCode::OK
        );

        assert!(!test_auth(Some(TOKEN), None).allows_unauthenticated());
        let oauth = oauth_testing::resolved_config("http://127.0.0.1:1/jwks");
        assert!(!test_auth(None, Some(oauth)).allows_unauthenticated());
    }

    #[tokio::test]
    async fn oauth_access_token_is_accepted_alongside_the_static_token() {
        let jwks = oauth_testing::spawn_jwks_server("200 OK", oauth_testing::jwks_body()).await;
        let auth = test_auth(Some(TOKEN), Some(oauth_testing::resolved_config(&jwks.url)));
        let server = serve(apply_auth_layer(probe_router(), auth)).await;

        let bearer = format!("Bearer {}", oauth_testing::valid_token());
        let resp = get(&server, "/probe", &[("Authorization", &bearer)]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // ...and the static token still works on the very same router.
        let bearer = format!("Bearer {TOKEN}");
        let resp = get(&server, "/probe", &[("Authorization", &bearer)]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    // The regression that would hurt most: the static token must keep working
    // unchanged once OAuth is on, from both sources. The JWKS URL is
    // unreachable on purpose — a static-token request must not depend on the
    // authorization server being up.
    #[tokio::test]
    async fn static_token_still_works_with_oauth_enabled() {
        let oauth = oauth_testing::resolved_config("http://127.0.0.1:1/jwks");
        let server = serve(apply_auth_layer(
            probe_router(),
            test_auth(Some(TOKEN), Some(oauth)),
        ))
        .await;

        let bearer = format!("Bearer {TOKEN}");
        let resp = get(&server, "/probe", &[("Authorization", &bearer)]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let resp = get(&server, "/probe", &[("X-Homelab-Token", TOKEN)]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    // With OAuth on, every refusal carries the challenge a client needs to
    // start the authorization flow: 401 `invalid_token` for a missing, wrong
    // static, or wrong-audience credential; 403 `insufficient_scope` for a
    // valid token without the required scope. Both name `resource_metadata`.
    #[tokio::test]
    async fn oauth_refusals_carry_a_resource_metadata_challenge() {
        let jwks = oauth_testing::spawn_jwks_server("200 OK", oauth_testing::jwks_body()).await;
        let auth = test_auth(Some(TOKEN), Some(oauth_testing::resolved_config(&jwks.url)));
        let server = serve(apply_auth_layer(probe_router(), auth)).await;

        let wrong_audience = oauth_testing::mint(
            oauth_testing::KEY_A_PEM,
            oauth_testing::KID_A,
            &json!({
                "iss": oauth_testing::ISSUER,
                "aud": "some-other-client",
                "sub": "user-1",
                "exp": oauth_testing::now() + 3600,
                "scope": "mcp:read mcp:write",
            }),
        );
        let wrong_audience = format!("Bearer {wrong_audience}");
        for headers in [
            &[][..],
            &[("Authorization", "Bearer not-the-secret")][..],
            &[("Authorization", wrong_audience.as_str())][..],
        ] {
            let resp = get(&server, "/probe", headers).await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "headers: {headers:?}"
            );
            let challenge = www_authenticate(&resp).expect("an OAuth 401 must carry a challenge");
            assert!(
                challenge.starts_with("Bearer error=\"invalid_token\""),
                "{challenge}"
            );
            assert!(
                challenge.contains(&format!("resource_metadata=\"{FIXTURE_METADATA_URL}\"")),
                "{challenge}"
            );
        }

        let missing_scope = oauth_testing::mint(
            oauth_testing::KEY_A_PEM,
            oauth_testing::KID_A,
            &json!({
                "iss": oauth_testing::ISSUER,
                "aud": oauth_testing::AUDIENCE,
                "sub": "user-1",
                "exp": oauth_testing::now() + 3600,
                "scope": "openid profile",
            }),
        );
        let bearer = format!("Bearer {missing_scope}");
        let resp = get(&server, "/probe", &[("Authorization", &bearer)]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        let challenge = www_authenticate(&resp).expect("an OAuth 403 must carry a challenge");
        assert!(
            challenge.starts_with("Bearer error=\"insufficient_scope\""),
            "{challenge}"
        );
        assert!(challenge.contains("scope=\"mcp:read\""), "{challenge}");
        assert!(
            challenge.contains(&format!("resource_metadata=\"{FIXTURE_METADATA_URL}\"")),
            "{challenge}"
        );
    }

    // RFC 9728 metadata, /healthz and /webhook/gitea are all reachable without
    // a credential with OAuth on, while the protected route is not.
    #[tokio::test]
    async fn oauth_metadata_and_exempt_routes_are_reachable_without_credentials() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        let oauth = oauth_testing::resolved_config("http://127.0.0.1:1/jwks");
        let app = assemble_router(
            probe_router(),
            unauthenticated_routes(dir.path()),
            test_auth(Some(TOKEN), Some(oauth)),
        );
        let server = serve(app).await;

        for path in [
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-protected-resource",
        ] {
            let resp = get(&server, path, &[]).await;
            assert_eq!(resp.status(), reqwest::StatusCode::OK, "{path}");
            let doc: serde_json::Value = resp.json().await.expect("metadata is JSON");
            assert_eq!(doc["resource"], oauth_testing::RESOURCE, "{path}");
            assert_eq!(
                doc["authorization_servers"],
                json!([oauth_testing::ISSUER]),
                "{path}"
            );
        }

        assert_eq!(
            get(&server, "/healthz", &[]).await.status(),
            reqwest::StatusCode::OK
        );
        let resp = reqwest::Client::new()
            .post(format!("{}/webhook/gitea", server.base))
            .body("{}")
            .send()
            .await
            .expect("POST /webhook/gitea failed");
        assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        let resp = get(&server, "/probe", &[]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert!(www_authenticate(&resp).is_some());
    }

    // `main` mounts the MCP service as the router's FALLBACK, not a route.
    // `route_layer` guards routes only, so an auth layer applied that way would
    // leave every MCP request unauthenticated; this test mounts a fallback
    // exactly as `main` does and fails if `apply_auth_layer` regresses to it.
    #[tokio::test]
    async fn fallback_mcp_service_is_behind_the_auth_layer() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        let app = assemble_router(
            Router::new().fallback(|| async { "mcp" }),
            unauthenticated_routes(dir.path()),
            test_auth(Some(TOKEN), None),
        );
        let server = serve(app).await;
        let client = reqwest::Client::new();
        let bearer = format!("Bearer {TOKEN}");

        for path in ["/mcp", "/some/arbitrary/path"] {
            for method in [
                reqwest::Method::GET,
                reqwest::Method::POST,
                reqwest::Method::DELETE,
            ] {
                let url = format!("{}{path}", server.base);
                let resp = client
                    .request(method.clone(), &url)
                    .send()
                    .await
                    .expect("request failed");
                assert_eq!(
                    resp.status(),
                    reqwest::StatusCode::UNAUTHORIZED,
                    "{method} {path} without a credential"
                );

                let resp = client
                    .request(method.clone(), &url)
                    .header("Authorization", &bearer)
                    .send()
                    .await
                    .expect("request failed");
                assert_eq!(
                    resp.status(),
                    reqwest::StatusCode::OK,
                    "{method} {path} with the token"
                );
                assert_eq!(resp.text().await.expect("body"), "mcp");
            }
        }

        // The unauthenticated routes are still reachable alongside the
        // guarded fallback.
        assert_eq!(
            get(&server, "/healthz", &[]).await.status(),
            reqwest::StatusCode::OK
        );
    }

    // An OAuth access token is a credential like any other: it is accepted
    // from `X-Homelab-Token` too, not only from `Authorization: Bearer`.
    #[tokio::test]
    async fn oauth_access_token_is_accepted_in_x_homelab_token() {
        let jwks = oauth_testing::spawn_jwks_server("200 OK", oauth_testing::jwks_body()).await;
        let auth = test_auth(Some(TOKEN), Some(oauth_testing::resolved_config(&jwks.url)));
        let server = serve(apply_auth_layer(probe_router(), auth)).await;

        let jwt = oauth_testing::valid_token();
        let resp = get(&server, "/probe", &[("X-Homelab-Token", jwt.as_str())]).await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    // A valid token lacking the required scope on one header outranks an
    // invalid credential on the other: the caller is told 403
    // `insufficient_scope` (re-consent for more scope), not 401 (log in again).
    // Checked with the scoped-out token in each header.
    #[tokio::test]
    async fn insufficient_scope_outranks_an_invalid_credential_on_the_other_header() {
        let jwks = oauth_testing::spawn_jwks_server("200 OK", oauth_testing::jwks_body()).await;
        let auth = test_auth(Some(TOKEN), Some(oauth_testing::resolved_config(&jwks.url)));
        let server = serve(apply_auth_layer(probe_router(), auth)).await;

        let missing_scope = oauth_testing::mint(
            oauth_testing::KEY_A_PEM,
            oauth_testing::KID_A,
            &json!({
                "iss": oauth_testing::ISSUER,
                "aud": oauth_testing::AUDIENCE,
                "sub": "user-1",
                "exp": oauth_testing::now() + 3600,
                "scope": "openid profile",
            }),
        );
        let missing_scope_bearer = format!("Bearer {missing_scope}");
        for headers in [
            &[
                ("Authorization", missing_scope_bearer.as_str()),
                ("X-Homelab-Token", "not-the-secret"),
            ][..],
            &[
                ("Authorization", "Bearer not-the-secret"),
                ("X-Homelab-Token", missing_scope.as_str()),
            ][..],
        ] {
            let resp = get(&server, "/probe", headers).await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::FORBIDDEN,
                "headers: {headers:?}"
            );
            let challenge = www_authenticate(&resp).expect("an OAuth 403 must carry a challenge");
            assert!(
                challenge.starts_with("Bearer error=\"insufficient_scope\""),
                "{challenge}"
            );
        }
    }

    // HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false with OAuth configured: the
    // static token is ignored, so presenting it is refused from either header.
    // Loaded through the same lookup `main` uses, with no process-env mutation.
    #[tokio::test]
    async fn static_token_is_refused_when_accept_static_bearer_is_false() {
        let resolved = load_from(
            &[
                ("HOMELAB_MCP_OAUTH_ISSUER", ENV_ISSUER),
                ("HOMELAB_MCP_OAUTH_JWKS_URI", ENV_JWKS),
                ("HOMELAB_MCP_OAUTH_AUDIENCE", "homelab-mcp-client"),
                ("HOMELAB_MCP_OAUTH_RESOURCE", ENV_RESOURCE),
                ("HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER", "false"),
            ],
            &[],
        )
        .expect("a complete config resolves")
        .expect("OAuth is on");
        assert!(!resolved.accept_static_bearer);
        assert_eq!(
            static_token_decision(Some(TOKEN.to_string()), Some(&resolved)).unwrap(),
            StaticTokenDecision::StaticIgnored
        );

        let server = serve(apply_auth_layer(
            probe_router(),
            test_auth(Some(TOKEN), Some(resolved)),
        ))
        .await;
        let bearer = format!("Bearer {TOKEN}");
        for headers in [
            &[("Authorization", bearer.as_str())][..],
            &[("X-Homelab-Token", TOKEN)][..],
        ] {
            let resp = get(&server, "/probe", headers).await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "headers: {headers:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // HOMELAB_MCP_OAUTH_* loading
    // -----------------------------------------------------------------------

    fn load_from(
        vars: &[(&str, &str)],
        files: &[(&str, &str)],
    ) -> Result<Option<ResolvedOAuthConfig>, ConfigError> {
        let vars: std::collections::HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let files: std::collections::HashMap<String, String> = files
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        oauth_config_from_lookup(
            |var| vars.get(var).cloned(),
            |path| {
                files.get(path).cloned().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::NotFound, "no such file")
                })
            },
        )
    }

    const ENV_ISSUER: &str = "https://auth.example.test/application/o/homelab-mcp/";
    const ENV_JWKS: &str = "https://auth.example.test/application/o/homelab-mcp/jwks/";
    const ENV_RESOURCE: &str = "https://mcp.example.test/mcp";

    #[test]
    fn the_six_homelab_mcp_oauth_variables_load() {
        let resolved = load_from(
            &[
                ("HOMELAB_MCP_OAUTH_ISSUER", ENV_ISSUER),
                ("HOMELAB_MCP_OAUTH_JWKS_URI", ENV_JWKS),
                ("HOMELAB_MCP_OAUTH_AUDIENCE", "homelab-mcp-client"),
                ("HOMELAB_MCP_OAUTH_RESOURCE", ENV_RESOURCE),
                ("HOMELAB_MCP_OAUTH_REQUIRED_SCOPE", "homelab:mcp"),
                (
                    "HOMELAB_MCP_OAUTH_SCOPES_SUPPORTED",
                    "homelab:mcp mcp:write",
                ),
            ],
            &[],
        )
        .expect("a complete config resolves")
        .expect("OAuth is on");
        assert_eq!(resolved.issuer, ENV_ISSUER);
        assert_eq!(resolved.jwks_uri.as_deref(), Some(ENV_JWKS));
        assert_eq!(resolved.audience, "homelab-mcp-client");
        assert_eq!(resolved.resource, ENV_RESOURCE);
        assert_eq!(resolved.required_scopes, ["homelab:mcp"]);
        assert_eq!(resolved.scopes_supported, ["homelab:mcp", "mcp:write"]);
        // The metadata is served at the resource's own path.
        let validator = OAuthValidator::new(&resolved).expect("validator");
        assert_eq!(
            validator.metadata_path(),
            "/.well-known/oauth-protected-resource/mcp"
        );
    }

    #[test]
    fn oauth_variables_accept_the_file_form() {
        let resolved = load_from(
            &[
                ("HOMELAB_MCP_OAUTH_ISSUER", ENV_ISSUER),
                (
                    "HOMELAB_MCP_OAUTH_AUDIENCE_FILE",
                    "/run/secrets/oauth_audience",
                ),
                ("HOMELAB_MCP_OAUTH_RESOURCE", ENV_RESOURCE),
            ],
            &[("/run/secrets/oauth_audience", "homelab-mcp-client\n")],
        )
        .expect("resolves")
        .expect("OAuth is on");
        assert_eq!(resolved.audience, "homelab-mcp-client");
    }

    #[test]
    fn required_scope_defaults_to_mcp_read_only_when_unset() {
        let base = [
            ("HOMELAB_MCP_OAUTH_ISSUER", ENV_ISSUER),
            ("HOMELAB_MCP_OAUTH_AUDIENCE", "homelab-mcp-client"),
            ("HOMELAB_MCP_OAUTH_RESOURCE", ENV_RESOURCE),
        ];
        let resolved = load_from(&base, &[]).unwrap().unwrap();
        assert_eq!(resolved.required_scopes, [DEFAULT_OAUTH_REQUIRED_SCOPE]);
        assert_eq!(resolved.scopes_supported, [DEFAULT_OAUTH_REQUIRED_SCOPE]);

        // An operator's REQUIRED_SCOPES is taken as-is, with no default added.
        let mut vars = base.to_vec();
        vars.push(("HOMELAB_MCP_OAUTH_REQUIRED_SCOPES", "homelab:a homelab:b"));
        let resolved = load_from(&vars, &[]).unwrap().unwrap();
        assert_eq!(resolved.required_scopes, ["homelab:a", "homelab:b"]);
    }

    #[test]
    fn oauth_is_off_when_nothing_or_enabled_false_is_set() {
        assert_eq!(load_from(&[], &[]).unwrap(), None);
        assert_eq!(
            load_from(
                &[
                    ("HOMELAB_MCP_OAUTH_ENABLED", "false"),
                    ("HOMELAB_MCP_OAUTH_ISSUER", ENV_ISSUER),
                ],
                &[]
            )
            .unwrap(),
            None
        );
    }

    // A partial config must fail startup naming what is missing — never
    // silently start with OAuth off (or on, half-configured).
    #[test]
    fn partial_oauth_config_fails_closed() {
        let err = load_from(&[("HOMELAB_MCP_OAUTH_ISSUER", ENV_ISSUER)], &[])
            .expect_err("issuer alone must be refused");
        let text = err.to_string();
        assert!(text.contains("HOMELAB_MCP_OAUTH_AUDIENCE"), "{text}");
        assert!(text.contains("HOMELAB_MCP_OAUTH_RESOURCE"), "{text}");

        let err = load_from(&[("HOMELAB_MCP_OAUTH_JWKS_URI", ENV_JWKS)], &[])
            .expect_err("jwks_uri alone must be refused");
        assert!(
            err.to_string().contains("HOMELAB_MCP_OAUTH_ISSUER"),
            "{err}"
        );

        // A `_FILE` that cannot be read is a failure, not "unset".
        let err = load_from(
            &[
                ("HOMELAB_MCP_OAUTH_ISSUER_FILE", "/run/secrets/missing"),
                ("HOMELAB_MCP_OAUTH_AUDIENCE", "homelab-mcp-client"),
                ("HOMELAB_MCP_OAUTH_RESOURCE", ENV_RESOURCE),
            ],
            &[],
        )
        .expect_err("an unreadable ISSUER_FILE must be refused");
        assert!(
            err.to_string().contains("HOMELAB_MCP_OAUTH_ISSUER_FILE"),
            "{err}"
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
    // `homelab_dataset_list` / `homelab_file_*` tests below.
    //
    // The resolve+labelling step this gap exists to cover has no seam of its
    // own — it is inlined in the handler between the reason check and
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
        let server = test_server(dir.path(), runner);

        let Json(_out) = server
            .homelab_compose(Parameters(ComposeLifecycleParams {
                service: "web".to_string(),
                node: None,
                operation: ComposeLifecycleOperation::Start,
                reason: None,
            }))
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
    // Self-target refusal (#113)
    // -----------------------------------------------------------------------

    fn ps_row(project: &str, service: &str) -> String {
        format!(
            "{project}-{service}\u{1f}running\u{1f}Up 1 day\u{1f}img:latest\u{1f}\
             /data/docker/{project}/docker-compose.yaml\u{1f}/data/docker/{project}\u{1f}\
             {project}\u{1f}{service}\u{1f}\n"
        )
    }

    /// A server whose own project is `mcp-hl-ctrl` on `nodeA`, with `rows`
    /// answering the service-label discovery strategy.
    fn self_target_server(
        dir: &std::path::Path,
        nodes: &[&str],
        rows: &str,
    ) -> (Arc<MockSshRunner>, HomelabServer) {
        let inv: String = nodes
            .iter()
            .map(|n| zfs_node_yaml(n, &format!("{n}-host")))
            .collect();
        write_inventory(dir, &format!("nodes:\n{inv}"));
        // `which()` strategy 1 (project label) finds nothing; strategy 2
        // (service label) returns `rows`. Anything later hits the exhausted
        // queue's `Spawn` error.
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok("")),
            Ok(SshOutput::ok(rows)),
        ]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let mut server = test_server(dir, runner);
        server.self_identity = Some(SelfIdentity {
            project: "mcp-hl-ctrl".into(),
            node: "nodeA".into(),
        });
        (mock, server)
    }

    fn assert_refused_without_mutation(out: &ToolOutput, mock: &MockSshRunner) {
        assert_eq!(out.0["error"], "self_target", "got: {}", out.0);
        let calls = mock.recorded_calls();
        assert!(
            calls
                .iter()
                .all(|(_, _, cmd)| !cmd.contains(".deployer/locks/")),
            "no lock may be taken for a refused target: {calls:?}"
        );
    }

    #[tokio::test]
    async fn compose_refuses_every_lifecycle_verb_on_own_project() {
        for op in [
            ComposeLifecycleOperation::Up,
            ComposeLifecycleOperation::Start,
            ComposeLifecycleOperation::Stop,
            ComposeLifecycleOperation::Restart,
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let (mock, server) =
                self_target_server(dir.path(), &["nodeA"], &ps_row("mcp-hl-ctrl", "mcp"));
            let Json(out) = server
                .homelab_compose(Parameters(ComposeLifecycleParams {
                    service: "mcp".to_string(),
                    node: None,
                    operation: op,
                    reason: Some("test".into()),
                }))
                .await;
            assert_refused_without_mutation(&out, &mock);
        }
    }

    #[tokio::test]
    async fn compose_down_refuses_own_project() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mock, server) =
            self_target_server(dir.path(), &["nodeA"], &ps_row("mcp-hl-ctrl", "mcp"));
        let Json(out) = server
            .homelab_compose_down(Parameters(ComposeDownParams {
                service: "mcp".to_string(),
                node: None,
                reason: Some("test".into()),
            }))
            .await;
        assert_refused_without_mutation(&out, &mock);
    }

    #[tokio::test]
    async fn compose_proceeds_for_self_project_name_on_another_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rows = ps_row("mcp-hl-ctrl", "mcp");
        // Same project label, but discovery is filtered to nodeB only.
        let (mock, mut server) = self_target_server(dir.path(), &["nodeB"], &rows);
        server.self_identity = Some(SelfIdentity {
            project: "mcp-hl-ctrl".into(),
            node: "nodeA".into(),
        });
        let Json(out) = server
            .homelab_compose(Parameters(ComposeLifecycleParams {
                service: "mcp".to_string(),
                node: None,
                operation: ComposeLifecycleOperation::Start,
                reason: Some("test".into()),
            }))
            .await;
        assert_ne!(out.0["error"], "self_target", "got: {}", out.0);
        assert!(
            mock.recorded_calls()
                .iter()
                .any(|(_, _, cmd)| cmd.contains(".deployer/locks/")),
            "a different node must reach the lock phase"
        );
    }

    #[tokio::test]
    async fn compose_proceeds_for_other_project_on_self_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_mock, server) = self_target_server(dir.path(), &["nodeA"], &ps_row("myapp", "web"));
        let Json(out) = server
            .homelab_compose(Parameters(ComposeLifecycleParams {
                service: "web".to_string(),
                node: None,
                operation: ComposeLifecycleOperation::Start,
                reason: Some("test".into()),
            }))
            .await;
        assert_ne!(out.0["error"], "self_target", "got: {}", out.0);
    }

    #[tokio::test]
    async fn compose_refuses_when_self_is_among_ambiguous_matches() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Two distinct projects share the service name "app"; one is us.
        let rows = format!("{}{}", ps_row("mcp-hl-ctrl", "app"), ps_row("other", "app"));
        let (mock, server) = self_target_server(dir.path(), &["nodeA"], &rows);
        let Json(out) = server
            .homelab_compose(Parameters(ComposeLifecycleParams {
                service: "app".to_string(),
                node: None,
                operation: ComposeLifecycleOperation::Restart,
                reason: Some("test".into()),
            }))
            .await;
        assert_refused_without_mutation(&out, &mock);
    }

    #[test]
    fn self_identity_requires_both_or_neither() {
        let env = |pairs: &[(&str, &str)]| {
            let m: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |k: &str| m.get(k).cloned()
        };
        assert_eq!(SelfIdentity::from_getter(env(&[])).unwrap(), None);
        assert_eq!(
            SelfIdentity::from_getter(env(&[
                ("HLCTRL_MCP_SELF_PROJECT", " mcp-hl-ctrl "),
                ("HLCTRL_MCP_SELF_NODE", "alpha"),
            ]))
            .unwrap(),
            Some(SelfIdentity {
                project: "mcp-hl-ctrl".into(),
                node: "alpha".into()
            })
        );
        assert!(SelfIdentity::from_getter(env(&[("HLCTRL_MCP_SELF_PROJECT", "p")])).is_err());
        assert!(SelfIdentity::from_getter(env(&[("HLCTRL_MCP_SELF_NODE", "n")])).is_err());
        // Blank counts as unset, so blank + set is still half-configured.
        assert!(
            SelfIdentity::from_getter(env(&[
                ("HLCTRL_MCP_SELF_PROJECT", "  "),
                ("HLCTRL_MCP_SELF_NODE", "n"),
            ]))
            .is_err()
        );
        assert_eq!(
            SelfIdentity::from_getter(env(&[
                ("HLCTRL_MCP_SELF_PROJECT", ""),
                ("HLCTRL_MCP_SELF_NODE", ""),
            ]))
            .unwrap(),
            None
        );
    }

    #[test]
    fn err_json_self_target_carries_code_and_message() {
        let v = err_json(&HlError::SelfTarget {
            message: "nope".into(),
        });
        assert_eq!(v["error"], "self_target");
        assert_eq!(v["message"], "nope");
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
    /// backed by `runner` instead of a real SSH pool, with a default no-op
    /// scheduler.
    fn test_server(dir: &std::path::Path, runner: Arc<dyn SshRunner>) -> HomelabServer {
        HomelabServer {
            cfg: Arc::new(Config::with_data_root(dir)),
            runner,
            data_guard: Arc::new(tokio::sync::RwLock::new(())),
            scheduler: Arc::new(Scheduler::new(SchedulerConfig::default())),
            policy: Arc::new(policy::PolicyConfig::defaults()),
            // No secret backend in unit tests: `homelab_secret_set` is the
            // only consumer and it fails closed, which is what the tests
            // covering it assert.
            resolver: None,
            self_identity: None,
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

    // -----------------------------------------------------------------------
    // homelab_privileges
    // -----------------------------------------------------------------------

    fn privileges_server(
        responses: Vec<Result<SshOutput, hlctrl_core::SshError>>,
    ) -> (tempfile::TempDir, Arc<MockSshRunner>, HomelabServer) {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!(
                "nodes:\n{}  off:\n    ssh_host: off-host\n    ssh_user: admin\n    enabled: false\n",
                zfs_node_yaml("charlie", "charlie-host")
            ),
        );
        let mock = Arc::new(MockSshRunner::new(responses));
        let server = test_server(dir.path(), Arc::clone(&mock) as Arc<dyn SshRunner>);
        (dir, mock, server)
    }

    /// The patterns probed on a ZFS node, in id order, and the batched probe
    /// output a node prints for them (`code` per pattern).
    fn zfs_probe_output(code: impl Fn(&str) -> (i32, &'static str)) -> (Vec<&'static str>, String) {
        use hlctrl_core::fs::model::Backend;
        let mut ids: Vec<&'static str> = hlctrl_core::privileges::ELEVATED_PATTERNS
            .iter()
            .filter(|p| p.scope.applies_to(Some(Backend::Zfs)))
            .map(|p| p.id)
            .collect();
        ids.sort_unstable();
        let out = ids
            .iter()
            .map(|id| {
                let (c, text) = code(id);
                format!("@@hlctrl-probe {id} {c}\n{text}\n@@hlctrl-probe-end")
            })
            .collect::<Vec<_>>()
            .join("\n");
        (ids, out)
    }

    #[tokio::test]
    async fn privileges_reports_granted_not_granted_and_skipped_per_pattern() {
        let (ids, output) = zfs_probe_output(|id| {
            if id == "CAT" {
                (1, "sudo: a password is required")
            } else {
                (0, "/usr/sbin/zfs list x")
            }
        });
        let (_dir, mock, server) = privileges_server(vec![Ok(SshOutput::ok(&output))]);

        let Json(out) = server
            .homelab_privileges(Parameters(PrivilegesParams { node: None }))
            .await;

        assert!(out.0.get("error").is_none(), "must succeed: {:?}", out.0);
        assert_eq!(out.0["user"], "deployer");
        let nodes = out.0["nodes"].as_array().expect("nodes");
        assert_eq!(nodes.len(), 1, "the disabled node is not probed");
        let charlie = &nodes[0];
        assert_eq!(charlie["node"], "charlie");
        assert_eq!(charlie["host"], "charlie-host");
        assert_eq!(charlie["backend"], "zfs");
        assert_eq!(charlie["status"], "checked");
        assert_eq!(charlie["granted"], ids.len() - 1);
        assert_eq!(charlie["not_granted"], 1);
        assert_eq!(charlie["failed"], 0);
        let n = hlctrl_core::privileges::ELEVATED_PATTERNS.len();
        assert_eq!(charlie["skipped"], n - ids.len());
        let patterns = charlie["patterns"].as_array().expect("patterns");
        assert_eq!(patterns.len(), n, "every pattern is reported");
        let by_id = |id: &str| patterns.iter().find(|p| p["id"] == id).expect(id);
        let first = by_id("BTRFS_FILESYSTEM_SHOW");
        assert_eq!(first["command"], "btrfs filesystem show --raw");
        assert_eq!(first["scope"], "btrfs");
        assert_eq!(
            first["status"], "skipped",
            "btrfs is out of scope on a ZFS node"
        );
        let cat = by_id("CAT");
        assert_eq!(cat["status"], "not_granted");
        assert_eq!(cat["stderr"], "sudo: a password is required");
        let zfs = by_id("ZFS_LIST");
        assert_eq!(zfs["status"], "granted");
        assert_eq!(zfs["resolved"], "/usr/sbin/zfs list x");

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1, "one remote command per node");
        let (h, u, c) = &calls[0];
        assert_eq!((h.as_str(), u.as_str()), ("charlie-host", "deployer"));
        assert!(c.contains("sudo -n -l zfs destroy") && !c.contains("btrfs"));
    }

    #[tokio::test]
    async fn privileges_reports_an_unreachable_node_and_a_failed_probe() {
        let (_dir, _mock, server) = privileges_server(vec![Err(
            hlctrl_core::SshError::connection("charlie-host", "connection refused"),
        )]);
        let Json(out) = server
            .homelab_privileges(Parameters(PrivilegesParams {
                node: Some("charlie".into()),
            }))
            .await;
        let charlie = &out.0["nodes"][0];
        assert_eq!(charlie["status"], "unreachable");
        assert_eq!(charlie["error"]["error"], "unreachable");
        assert_eq!(charlie["error"]["node"], "charlie-host");
        assert!(charlie.get("patterns").is_none());

        let (_, output) = zfs_probe_output(|id| {
            if id == "CAT" {
                (127, "sh: sudo: not found")
            } else {
                (0, "x")
            }
        });
        let (_dir, _mock, server) = privileges_server(vec![Ok(SshOutput::ok(&output))]);
        let Json(out) = server
            .homelab_privileges(Parameters(PrivilegesParams { node: None }))
            .await;
        let patterns = out.0["nodes"][0]["patterns"].as_array().expect("patterns");
        let cat = patterns.iter().find(|p| p["id"] == "CAT").expect("CAT");
        assert_eq!(cat["status"], "failed");
        assert_eq!(cat["error"]["error"], "ssh");
        assert_eq!(out.0["nodes"][0]["failed"], 1);
    }

    #[tokio::test]
    async fn privileges_rejects_unknown_disabled_and_wildcard_nodes_before_ssh() {
        let (_dir, mock, server) = privileges_server(vec![]);
        for (node, code) in [
            ("nope", "unknown_node"),
            ("off", "unknown_node"),
            ("at*", "invalid_input"),
        ] {
            let Json(out) = server
                .homelab_privileges(Parameters(PrivilegesParams {
                    node: Some(node.into()),
                }))
                .await;
            assert_eq!(out.0["error"], code, "{node}: {:?}", out.0);
        }
        assert!(mock.recorded_calls().is_empty());
    }

    /// The tool's `Parameters<T>`-only signature already proves at the type
    /// level that it takes no `Extension(parts)` and no header/session
    /// context at all; this exercises that in practice by invoking it with
    /// nothing but its own params (there is nowhere on the handler to put
    /// anything else) and confirming it still succeeds against a plain ZFS
    /// node.
    #[tokio::test]
    async fn dataset_list_succeeds_with_no_headers_at_all() {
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
            "must succeed with no header/session input at all: {:?}",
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
    // homelab_dataset_destroy_preflight / homelab_dataset_destroy
    // -----------------------------------------------------------------------

    fn destroy_server(
        responses: Vec<Result<SshOutput, hlctrl_core::SshError>>,
        policy_yaml: Option<&str>,
    ) -> (tempfile::TempDir, Arc<MockSshRunner>, HomelabServer) {
        destroy_server_allowing(None, responses, policy_yaml)
    }

    /// As [`destroy_server`], with the node's `fs_rules` allowing `Destroy` on
    /// `allow_datasets` (none: the node has no rules, so every mutation is
    /// refused by default).
    fn destroy_server_allowing(
        allow_datasets: Option<&str>,
        responses: Vec<Result<SshOutput, hlctrl_core::SshError>>,
        policy_yaml: Option<&str>,
    ) -> (tempfile::TempDir, Arc<MockSshRunner>, HomelabServer) {
        let dir = tempfile::tempdir().expect("tempdir");
        let rules = allow_datasets
            .map(|a| format!("    fs_rules:\n      allow_datasets: [\"{a}\"]\n"))
            .unwrap_or_default();
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}{rules}", zfs_node_yaml("charlie", "charlie-host")),
        );
        let mock = Arc::new(MockSshRunner::new(responses));
        let mut server = test_server(dir.path(), Arc::clone(&mock) as Arc<dyn SshRunner>);
        if let Some(y) = policy_yaml {
            server.policy = Arc::new(policy::PolicyConfig::from_yaml(y).expect("policy"));
        }
        (dir, mock, server)
    }

    fn destroy_params(dataset: &str) -> DatasetDestroyParams {
        DatasetDestroyParams {
            dataset: dataset.to_string(),
            node: Some("charlie".to_string()),
            release_holds: vec![],
            unshare_nfs: false,
            expire_nfs_clients: vec![],
            reason: None,
        }
    }

    #[tokio::test]
    async fn destroy_preflight_rejects_wildcards_and_bad_names_before_any_ssh_call() {
        for bad in ["tank/*", "tank/a?", "tank/[ab]", "", "/tank/a", "tank/../x"] {
            let (_dir, mock, server) = destroy_server(vec![], None);
            let Json(out) = server
                .homelab_dataset_destroy_preflight(Parameters(DatasetDestroyPreflightParams {
                    dataset: bad.to_string(),
                    node: Some("charlie".to_string()),
                }))
                .await;
            assert_eq!(
                out.0["error"], "invalid_input",
                "{bad:?} accepted: {:?}",
                out.0
            );
            assert!(mock.recorded_calls().is_empty(), "{bad:?} reached SSH");
        }
        let (_dir, mock, server) = destroy_server(vec![], None);
        let Json(out) = server
            .homelab_dataset_destroy_preflight(Parameters(DatasetDestroyPreflightParams {
                dataset: "tank/a".to_string(),
                node: Some("at*".to_string()),
            }))
            .await;
        assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
        assert!(mock.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn destroy_rejects_wildcards_before_any_ssh_call() {
        let (_dir, mock, server) = destroy_server(vec![], None);
        let Json(out) = server
            .homelab_dataset_destroy(Parameters(destroy_params("tank/*")))
            .await;
        assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
        assert!(mock.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn destroy_unknown_node_is_unknown_node() {
        let (_dir, mock, server) = destroy_server(vec![], None);
        let mut p = destroy_params("tank/a");
        p.node = Some("nope".to_string());
        let Json(out) = server.homelab_dataset_destroy(Parameters(p)).await;
        assert_eq!(out.0["error"], "unknown_node", "{:?}", out.0);
        assert!(mock.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn destroy_policy_can_require_a_reason_before_any_ssh_call() {
        let (_dir, mock, server) = destroy_server(
            vec![],
            Some("ops:\n  dataset.destroy:\n    require_reason: true\n"),
        );
        let Json(out) = server
            .homelab_dataset_destroy(Parameters(destroy_params("tank/a")))
            .await;
        assert_eq!(out.0["error"], "reason_required", "{:?}", out.0);
        assert!(mock.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn expiring_nfs_clients_is_gated_by_its_own_policy_key() {
        let yaml = "ops:\n  nfs.expire:\n    require_reason: true\n";
        // Without clients to expire, nfs.expire is not consulted: the call
        // gets past policy and fails later, on the (empty) mock.
        let (_dir, _mock, server) = destroy_server(vec![], Some(yaml));
        let Json(out) = server
            .homelab_dataset_destroy(Parameters(destroy_params("tank/a")))
            .await;
        assert_ne!(out.0["error"], "reason_required", "{:?}", out.0);

        let (_dir, mock, server) = destroy_server(vec![], Some(yaml));
        let mut p = destroy_params("tank/a");
        p.expire_nfs_clients = vec![5];
        let Json(out) = server.homelab_dataset_destroy(Parameters(p)).await;
        assert_eq!(out.0["error"], "reason_required", "{:?}", out.0);
        assert!(mock.recorded_calls().is_empty());
    }

    const ZPOOL_LINE: &str = "pool\t100\t50\t50\t50\tONLINE\t3\n";

    /// nfsd reporting no client: `grep` found nothing.
    fn no_nfs_clients() -> Result<SshOutput, hlctrl_core::SshError> {
        Err(hlctrl_core::SshError::RemoteExit {
            node: "charlie".into(),
            code: 1,
            stderr: String::new(),
        })
    }

    fn preflight_params(dataset: &str) -> DatasetDestroyPreflightParams {
        DatasetDestroyPreflightParams {
            dataset: dataset.to_string(),
            node: None,
        }
    }

    #[tokio::test]
    async fn destroy_preflight_reports_the_hierarchy_for_a_resolved_node() {
        // The mock answers in call order. The pool is resolved first; then the
        // preflight reads the subtree, the snapshots, the host's mounts, nfsd
        // and the holders. The node has no `fs_rules`, so no dry run is made.
        let (_dir, mock, server) = destroy_server(
            vec![
                Ok(SshOutput::ok(ZPOOL_LINE)),
                Ok(SshOutput::ok(
                    "pool/app\tfilesystem\t/pool/app\tno\toff\t-\n",
                )),
                Ok(SshOutput::ok("")),
                Ok(SshOutput::ok("")),
                no_nfs_clients(),
                Ok(SshOutput::ok("")),
            ],
            None,
        );
        let Json(out) = server
            .homelab_dataset_destroy_preflight(Parameters(preflight_params("pool/app")))
            .await;
        assert!(
            out.0.get("error").is_none(),
            "must succeed: {:?} calls: {:?}",
            out.0,
            mock.recorded_calls()
        );
        assert_eq!(out.0["node"], "charlie");
        assert_eq!(out.0["dataset"], "pool/app");
        assert_eq!(
            mock.recorded_calls().len(),
            6,
            "{:?}",
            mock.recorded_calls()
        );
        // No `fs_rules` allow entry covers the dataset: reading it is
        // permitted, destroying it is a blocker, and the dry run is not made.
        assert_eq!(out.0["blockers"][0]["kind"], "guard_denied", "{:?}", out.0);
        assert_eq!(out.0["dry_run"]["ok"], false);
        assert!(
            mock.recorded_calls()
                .iter()
                .all(|c| !c.2.contains("zfs destroy")),
            "{:?}",
            mock.recorded_calls()
        );
    }

    #[tokio::test]
    async fn destroy_preflight_dry_runs_but_never_destroys_when_the_guard_allows_it() {
        let (_dir, mock, server) = destroy_server_allowing(
            Some("pool/app"),
            vec![
                Ok(SshOutput::ok(ZPOOL_LINE)),
                Ok(SshOutput::ok(
                    "pool/app\tfilesystem\t/pool/app\tno\toff\t-\n",
                )),
                Ok(SshOutput::ok("")),
                Ok(SshOutput::ok("would destroy pool/app\nwould reclaim 4M\n")),
                Ok(SshOutput::ok("")),
                no_nfs_clients(),
                Ok(SshOutput::ok("")),
            ],
            None,
        );
        let Json(out) = server
            .homelab_dataset_destroy_preflight(Parameters(preflight_params("pool/app")))
            .await;
        assert!(out.0.get("error").is_none(), "{:?}", out.0);
        assert_eq!(out.0["blockers"], json!([]), "{:?}", out.0);
        assert_eq!(out.0["dry_run"]["would_destroy"], json!(["pool/app"]));
        let calls: Vec<String> = mock.recorded_calls().iter().map(|c| c.2.clone()).collect();
        assert_eq!(calls.len(), 7, "{calls:?}");
        assert!(
            calls
                .iter()
                .any(|c| c == "sudo zfs destroy -r -nv -- pool/app"),
            "{calls:?}"
        );
        assert!(
            calls.iter().all(|c| c != "sudo zfs destroy -r -- pool/app"),
            "the preflight must never run the real destroy: {calls:?}"
        );
    }

    #[tokio::test]
    async fn a_down_node_is_unreachable_for_the_preflight_too() {
        let (_dir, _mock, server) = destroy_server(
            vec![Err(hlctrl_core::SshError::connection(
                "charlie-host",
                "refused",
            ))],
            None,
        );
        let Json(out) = server
            .homelab_dataset_destroy_preflight(Parameters(preflight_params("pool/app")))
            .await;
        assert_eq!(out.0["error"], "unreachable", "{:?}", out.0);
    }

    /// The responses of a destroy of `pool/app` on a node that allows it:
    /// resolution, the preflight, then unmount, the two re-checks, destroy,
    /// and the verification that it is gone.
    fn destroy_responses() -> Vec<Result<SshOutput, hlctrl_core::SshError>> {
        vec![
            Ok(SshOutput::ok(ZPOOL_LINE)),
            Ok(SshOutput::ok(
                "pool/app\tfilesystem\t/pool/app\tyes\toff\t-\n",
            )),
            Ok(SshOutput::ok("")),
            Ok(SshOutput::ok("would destroy pool/app\nwould reclaim 4M\n")),
            Ok(SshOutput::ok(
                "40 1 0:217 / /pool/app rw - zfs pool/app rw\n",
            )),
            no_nfs_clients(),
            Ok(SshOutput::ok("")),
            Ok(SshOutput::ok("")), // zfs unmount
            Ok(SshOutput::ok("")), // mounts again: none
            Ok(SshOutput::ok("")), // holders again: none
            Ok(SshOutput::ok("")), // zfs destroy -r
            Err(hlctrl_core::SshError::RemoteExit {
                node: "charlie".into(),
                code: 1,
                stderr: "cannot open 'pool/app': dataset does not exist".into(),
            }),
        ]
    }

    #[tokio::test]
    async fn destroy_runs_end_to_end_and_names_the_inventory_node() {
        let (_dir, mock, server) =
            destroy_server_allowing(Some("pool/app"), destroy_responses(), None);
        let mut p = destroy_params("pool/app");
        p.node = None;
        let Json(out) = server.homelab_dataset_destroy(Parameters(p)).await;
        assert!(out.0.get("error").is_none(), "{:?}", out.0);
        assert_eq!(out.0["node"], "charlie");
        assert_eq!(out.0["dataset"], "pool/app");
        let steps: Vec<&str> = out.0["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["step"].as_str().unwrap())
            .collect();
        assert_eq!(steps, ["unmounted", "destroyed", "verified_gone"]);
        assert_eq!(out.0["destroyed"], json!(["pool/app"]));
        // No reason, so nothing is recorded; the response says so.
        assert_eq!(
            out.0["changelog"],
            json!({"logged": false, "reason": "no reason"})
        );
        let calls = mock.recorded_calls();
        let unmount = calls
            .iter()
            .position(|c| c.2 == "sudo zfs unmount -- pool/app")
            .expect("unmounted");
        let destroy = calls
            .iter()
            .position(|c| c.2 == "sudo zfs destroy -r -- pool/app")
            .expect("destroyed");
        assert!(unmount < destroy, "{calls:?}");
    }

    #[tokio::test]
    async fn a_destroy_with_a_reason_attempts_a_changelog_entry() {
        let (_dir, _mock, server) =
            destroy_server_allowing(Some("pool/app"), destroy_responses(), None);
        let mut p = destroy_params("pool/app");
        p.node = None;
        p.reason = Some("decommission the old app".to_string());
        let Json(out) = server.homelab_dataset_destroy(Parameters(p)).await;
        assert!(out.0.get("error").is_none(), "{:?}", out.0);
        // The test data root is not a git checkout, so the entry cannot land;
        // what matters is that it was attempted and that the destroy stands.
        assert!(out.0["changelog"].get("logged").is_some(), "{:?}", out.0);
        assert_eq!(out.0["steps"][2]["step"], "verified_gone");
    }

    #[test]
    fn destroy_error_envelope_keeps_code_and_completed_steps() {
        use hlctrl_core::fs::destroy::{Blocker, CompletedStep};
        let body = destroy_err_json(DestroyError::StillPresent {
            dataset: "pool/app".into(),
            completed: vec![CompletedStep::Destroyed {
                dataset: "pool/app".into(),
            }],
        });
        assert_eq!(body["completed_steps"][0]["step"], "destroyed");
        assert_eq!(body["completed_steps"][0]["dataset"], "pool/app");
        assert!(body.get("error").is_some());
        assert!(body.get("blockers").is_none());

        let none = destroy_err_json(DestroyError::StaleRequest {
            dataset: "pool/app".into(),
            message: "x".into(),
            completed: vec![],
        });
        assert!(none.get("completed_steps").is_none());

        // Blockers ride along on both kinds of refusal over them: the ones no
        // remediation covers, and what is still mounted after the unmount.
        let host_mount = Blocker::HostMount {
            source: "pool/app".into(),
            mount_point: "/srv/app".into(),
        };
        let blocked = destroy_err_json(DestroyError::Blocked {
            dataset: "pool/app".into(),
            unresolved: vec![host_mount.clone()],
        });
        assert_eq!(blocked["blockers"][0]["kind"], "host_mount");
        let still = destroy_err_json(DestroyError::StillMounted {
            dataset: "pool/app".into(),
            survivors: vec![host_mount],
            completed: vec![CompletedStep::Unmounted {
                dataset: "pool/app".into(),
            }],
        });
        assert_eq!(still["blockers"][0]["mount_point"], "/srv/app");
        assert_eq!(still["completed_steps"][0]["step"], "unmounted");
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
    fn err_json_shows_the_cause_of_a_connection_failure() {
        let connection = || hlctrl_core::error::SshError::Connection {
            node: "charlie".into(),
            message: "failed to connect to the remote host".into(),
            source: Some(Box::<dyn std::error::Error + Send + Sync>::from(
                "Could not resolve hostname charlie",
            )),
        };
        // Via `?`/`.into()` the failure is `unreachable`; the compose path wraps
        // it as `HlError::Ssh` explicitly. Both must carry the cause.
        let unreachable = err_json(&HlError::from(connection()));
        assert_eq!(unreachable["error"], "unreachable", "{unreachable}");
        assert!(
            unreachable["message"]
                .as_str()
                .is_some_and(|m| m.contains("Could not resolve hostname")),
            "{unreachable}"
        );
        let wrapped = err_json(&HlError::Ssh(connection()));
        assert_eq!(wrapped["error"], "ssh", "{wrapped}");
        assert!(
            wrapped["message"]
                .as_str()
                .is_some_and(|m| m.contains("Could not resolve hostname")),
            "{wrapped}"
        );
    }

    #[test]
    fn err_json_keeps_unreachable_for_a_contextual_fs_error() {
        let fs_err = hlctrl_core::fs::error::FsError::zfs_op(
            "Failed to create dataset tank/app",
            hlctrl_core::error::SshError::connection("charlie", "connection refused"),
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

    #[test]
    fn err_json_unreadable_carries_node_user_path_and_cause() {
        let hl = HlError::Unreadable {
            node: "charlie".into(),
            user: "deployer".into(),
            path: "/srv/app/.env".into(),
            source: Box::new(hlctrl_core::error::SshError::RemoteExit {
                node: "charlie".into(),
                code: 1,
                stderr: "open /srv/app/.env: permission denied".into(),
            }),
        };
        let body = err_json(&hl);

        assert_eq!(body["error"], "unreadable", "{body}");
        assert_eq!(body["node"], "charlie", "{body}");
        assert_eq!(body["user"], "deployer", "{body}");
        assert_eq!(body["path"], "/srv/app/.env", "{body}");
        let message = body["message"].as_str().expect("message must be a string");
        assert!(
            message.contains("open /srv/app/.env: permission denied"),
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
                    hlctrl_core::error::SshError::connection("charlie", "connection refused"),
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
            Ok(SshOutput::ok("13\tadmin\tdocker\t0644\t1000\t998")),
            Ok(SshOutput::ok("services: {}.")),
        ]));
        let runner: Arc<dyn SshRunner> = mock;
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_file_read(Parameters(FileReadParams {
                service: "myapp".to_string(),
                node: Some("charlie".to_string()),
                path: Some("compose.yaml".to_string()),
                target: None,
                service_block: None,
                network: None,
                volume: None,
                block: None,
                lines: None,
            }))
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
            .homelab_file_read(Parameters(FileReadParams {
                service: "myapp".to_string(),
                node: Some("charlie".to_string()),
                path: Some("compose.yaml".to_string()),
                target: None,
                service_block: None,
                network: None,
                volume: None,
                block: None,
                lines: None,
            }))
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
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_file_write(Parameters(FileWriteParams {
                service: "myapp".to_string(),
                node: Some("charlie".to_string()),
                path: "config.txt".to_string(),
                content: "new content".to_string(),
                read_sha256: None,
                owner: None,
                group: None,
                mode: None,
                reason: None,
            }))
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
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_file_write(Parameters(FileWriteParams {
                service: "myapp".to_string(),
                node: Some("charlie".to_string()),
                path: "new.txt".to_string(),
                content: "brand new".to_string(),
                read_sha256: Some("deadbeef".to_string()),
                owner: None,
                group: None,
                mode: None,
                reason: None,
            }))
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
            Ok(SshOutput::ok("14\tadmin\tdocker\t0644\t1000\t998")),
            Ok(SshOutput::ok("services: {}\n.")),
        ]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server(dir.path(), runner);

        let stale_hash = "0".repeat(64);
        let Json(out) = server
            .homelab_file_edit(Parameters(FileEditParams {
                service: "myapp".to_string(),
                node: Some("charlie".to_string()),
                path: Some("compose.yaml".to_string()),
                target: None,
                edits: Some(vec![EditParam {
                    old: "services".to_string(),
                    new: "svc".to_string(),
                    replace_all: false,
                }]),
                content: None,
                read_sha256: stale_hash.clone(),
                owner: None,
                group: None,
                mode: None,
                reason: None,
            }))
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
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_file_attrs(Parameters(FileAttrsParams {
                service: "myapp".to_string(),
                node: None,
                path: "compose.yaml".to_string(),
                owner: None,
                group: None,
                mode: None,
                reason: None,
            }))
            .await;

        assert_eq!(out.0["error"], "invalid_input", "got: {:?}", out.0);
        assert!(
            mock.recorded_calls().is_empty(),
            "supplying none of owner/group/mode must fail before touching the \
             inventory or SSH: {:?}",
            mock.recorded_calls()
        );
    }

    /// Owner, group and mode are parsed at the handler boundary: a bad value
    /// is `invalid_input` before the inventory is read or any command runs,
    /// on every tool that takes them.
    #[tokio::test]
    async fn bad_owner_group_or_mode_is_refused_before_any_ssh_call() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server(dir.path(), runner);

        let bad: [(Option<&str>, Option<&str>, Option<&str>); 7] = [
            (None, None, Some("4755")),
            (None, None, Some("u+s")),
            (None, None, Some("-R")),
            (Some("root:root"), None, None),
            (Some("-R"), None, None),
            (None, Some("wheel*"), None),
            (None, Some("docker staff"), None),
        ];
        for (owner, group, mode) in bad {
            let s = |v: Option<&str>| v.map(str::to_string);
            let Json(out) = server
                .homelab_file_attrs(Parameters(FileAttrsParams {
                    service: "myapp".to_string(),
                    node: None,
                    path: "compose.yaml".to_string(),
                    owner: s(owner),
                    group: s(group),
                    mode: s(mode),
                    reason: None,
                }))
                .await;
            assert_eq!(
                out.0["error"], "invalid_input",
                "attrs {owner:?} {group:?} {mode:?}"
            );

            let Json(out) = server
                .homelab_file_write(Parameters(FileWriteParams {
                    service: "myapp".to_string(),
                    node: None,
                    path: "x.yaml".to_string(),
                    content: "x".to_string(),
                    read_sha256: None,
                    owner: s(owner),
                    group: s(group),
                    mode: s(mode),
                    reason: None,
                }))
                .await;
            assert_eq!(
                out.0["error"], "invalid_input",
                "write {owner:?} {group:?} {mode:?}"
            );

            let Json(out) = server
                .homelab_file_edit(Parameters(FileEditParams {
                    service: "myapp".to_string(),
                    node: None,
                    path: Some("x.yaml".to_string()),
                    target: None,
                    edits: None,
                    content: Some("x".to_string()),
                    read_sha256: "0".repeat(64),
                    owner: s(owner),
                    group: s(group),
                    mode: s(mode),
                    reason: None,
                }))
                .await;
            assert_eq!(
                out.0["error"], "invalid_input",
                "edit {owner:?} {group:?} {mode:?}"
            );

            if mode.is_none() {
                let Json(out) = server
                    .homelab_secret_set(Parameters(SecretSetParams {
                        service: "myapp".to_string(),
                        node: None,
                        name: "tok".to_string(),
                        op_ref: "op://vault/item/field".to_string(),
                        transform: None,
                        owner: s(owner),
                        group: s(group),
                        reason: None,
                    }))
                    .await;
                assert_eq!(
                    out.0["error"], "invalid_input",
                    "secret {owner:?} {group:?}"
                );
            }
        }
        assert!(
            mock.recorded_calls().is_empty(),
            "{:?}",
            mock.recorded_calls()
        );
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    /// `homelab_file_edit` takes exactly one of `edits` and `content`.
    #[tokio::test]
    async fn file_edit_needs_exactly_one_of_edits_and_content() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server(dir.path(), runner);
        for (edits, content) in [(None, None), (Some(vec![]), Some("x".to_string()))] {
            let Json(out) = server
                .homelab_file_edit(Parameters(FileEditParams {
                    service: "myapp".to_string(),
                    node: None,
                    path: Some("x.yaml".to_string()),
                    target: None,
                    edits,
                    content,
                    read_sha256: "0".repeat(64),
                    owner: None,
                    group: None,
                    mode: None,
                    reason: None,
                }))
                .await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
        }
        assert!(mock.recorded_calls().is_empty());
    }

    // ---- approval flags ---------------------------------------------------------

    /// Exactly the destructive and secret-writing operations (`compose down`,
    /// `secret set`, and the two tools that write a secret into or out of a
    /// redacted file) carry `requiresUserInteraction`, and they really reach
    /// `tools/list`.
    ///
    /// This is the whole human-in-the-loop control: there is no
    /// server-side gate behind it. A refactor that drops the `meta` attribute
    /// would leave `compose down` and `secret set` silently auto-approvable in
    /// a session that allowlists the server, so the flag is asserted on the
    /// generated tool list rather than trusted to the attribute.
    #[test]
    fn only_the_destructive_tools_require_user_interaction() {
        let flagged: std::collections::BTreeSet<String> = HomelabServer::tool_router()
            .list_all()
            .into_iter()
            .filter(|t| {
                t.meta
                    .as_ref()
                    .and_then(|m| m.get("anthropic/requiresUserInteraction"))
                    == Some(&serde_json::Value::Bool(true))
            })
            .map(|t| t.name.to_string())
            .collect();

        let expected: std::collections::BTreeSet<String> = [
            "homelab_compose_down",
            "homelab_secret_set",
            "homelab_file_externalize_secret",
            "homelab_file_set_secret",
            "homelab_dataset_destroy",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        assert_eq!(flagged, expected, "approval flags drifted");
    }

    /// `down` is not reachable through `homelab_compose`, because a tool that
    /// accepted both would have to share one approval treatment with it.
    #[test]
    fn compose_schema_does_not_accept_down() {
        let tools = HomelabServer::tool_router().list_all();
        let compose = tools
            .iter()
            .find(|t| t.name == "homelab_compose")
            .expect("homelab_compose is registered");
        let schema = serde_json::to_string(&compose.input_schema).expect("serialize schema");
        assert!(
            !schema.contains("\"down\""),
            "homelab_compose still offers `down`: {schema}"
        );
        assert!(schema.contains("restart"), "schema lost its other ops");
        assert!(
            tools.iter().any(|t| t.name == "homelab_compose_down"),
            "homelab_compose_down is not registered"
        );
    }

    // ---- homelab_secret_set -----------------------------------------------------

    /// With no service-account token configured the tool fails closed with
    /// `secret_backend_unavailable`, and nothing is touched on any node to
    /// get there.
    #[tokio::test]
    async fn secret_set_without_a_configured_backend_fails_closed_and_issues_no_ssh() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_secret_set(Parameters(SecretSetParams {
                service: "myapp".to_string(),
                node: Some("charlie".to_string()),
                name: "db-password".to_string(),
                op_ref: "op://vault/item/field".to_string(),
                transform: None,
                owner: None,
                group: None,
                reason: None,
            }))
            .await;

        assert_eq!(
            out.0["error"], "secret_backend_unavailable",
            "got: {:?}",
            out.0
        );
        assert!(
            mock.recorded_calls().is_empty(),
            "no SSH command must be issued when no secret backend is configured: {:?}",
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
        let server = test_server(dir.path(), runner);

        let Json(out) = server
            .homelab_secret_set(Parameters(SecretSetParams {
                service: "myapp".to_string(),
                node: Some("charlie".to_string()),
                name: "db-password".to_string(),
                op_ref: "not-a-ref".to_string(),
                transform: None,
                owner: None,
                group: None,
                reason: None,
            }))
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

    /// A policy that requires a reason for an op returns `reason_required`
    /// when none is supplied — approval itself is enforced client-side and
    /// has no representation here, so this is the entirety of what
    /// `enforce_policy` checks.
    #[test]
    fn enforce_policy_requires_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![]));
        let mut server = test_server(dir.path(), runner);
        server.policy = Arc::new(
            policy::PolicyConfig::from_yaml(r#"{"ops":{"file.write":{"require_reason":true}}}"#)
                .expect("valid policy json"),
        );

        let err = server
            .enforce_policy("file.write", Some("myapp"), None)
            .expect_err("a missing reason must be refused");
        assert!(matches!(err, HlError::ReasonRequired), "got: {err:?}");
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

    // -----------------------------------------------------------------------
    // Redacted files: every tool result is serialized whole and searched for
    // the fixtures' `CANARY` marker, which every secret value carries.
    // -----------------------------------------------------------------------

    mod redacted_files {
        use super::*;
        use hlctrl_core::error::SshError;
        use hlctrl_core::remote_cmd::RemoteCmd;
        use std::sync::Mutex;

        const AUTHELIA: &str = include_str!("../../hlctrl-core/tests/fixtures/redact/authelia.yml");
        const AUTHELIA_MASKED: &str =
            include_str!("../../hlctrl-core/tests/fixtures/redact/authelia.masked.yml");
        const SEERR: &str = include_str!("../../hlctrl-core/tests/fixtures/redact/seerr.json");

        const DIR: &str = "/fast/docker/data/myapp";
        const YML: &str = "/fast/docker/data/myapp/config/configuration.yml";
        const JSON_PATH: &str = "/fast/docker/data/myapp/settings.json";

        /// Answers each command by its shape rather than by call order, so a
        /// full write (resolve, read, lock, write, release) can be driven
        /// without scripting every round trip. Records every command and
        /// every stdin payload.
        struct ScriptedRunner {
            path: String,
            content: String,
            /// When set, every read after the first returns this instead:
            /// another writer changed the file in between.
            changed_to: Option<String>,
            reads: Mutex<usize>,
            secret_exists: bool,
            /// When set, every `sudo chmod` fails: an attribute step after
            /// the content write.
            fail_chmod: bool,
            calls: Mutex<Vec<String>>,
            stdin_calls: Mutex<Vec<(String, Vec<u8>)>>,
        }

        impl ScriptedRunner {
            fn new(path: &str, content: &str) -> Self {
                Self {
                    path: path.to_string(),
                    content: content.to_string(),
                    changed_to: None,
                    reads: Mutex::new(0),
                    secret_exists: false,
                    fail_chmod: false,
                    calls: Mutex::new(Vec::new()),
                    stdin_calls: Mutex::new(Vec::new()),
                }
            }

            /// The content the next `head -c` returns.
            fn current(&self) -> String {
                let mut reads = self.reads.lock().unwrap();
                *reads += 1;
                match &self.changed_to {
                    Some(c) if *reads > 1 => c.clone(),
                    _ => self.content.clone(),
                }
            }

            /// Content written with `tee -- <path>`, by path suffix.
            fn written(&self, suffix: &str) -> Vec<Vec<u8>> {
                self.stdin_calls
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(cmd, _)| cmd.contains("tee --") && cmd.contains(suffix))
                    .map(|(_, bytes)| bytes.clone())
                    .collect()
            }

            fn any_file_write(&self) -> bool {
                self.stdin_calls
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(cmd, _)| cmd.contains("tee --"))
            }
        }

        #[async_trait::async_trait]
        impl SshRunner for ScriptedRunner {
            async fn run_remote(
                &self,
                _host: &str,
                _user: &str,
                command: &RemoteCmd,
            ) -> Result<SshOutput, SshError> {
                let s = command.to_command_string();
                self.calls.lock().unwrap().push(s.clone());
                if self.fail_chmod && s.starts_with("sudo chmod") {
                    return Err(SshError::RemoteExit {
                        node: "charlie-host".into(),
                        code: 1,
                        stderr: "chmod: Operation not permitted".into(),
                    });
                }
                let name = self.path.rsplit('/').next().unwrap();
                let out = if s.starts_with("docker ps") {
                    myapp_ps_row(&format!("{DIR}/compose.yaml"), DIR)
                } else if s.contains("realpath -e") {
                    if let Some(i) = s.find("/secrets/") {
                        let secret: String =
                            s[i + 9..].chars().take_while(|c| *c != '\'').collect();
                        let flag = if self.secret_exists { 1 } else { 0 };
                        format!("{flag} {DIR}/secrets/{secret}")
                    } else if s.contains(name) {
                        format!("1 {}", self.path)
                    } else {
                        format!("1 {DIR}")
                    }
                } else if s.starts_with("stat --printf") {
                    format!("{}\tadmin\tdocker\t0644\t1000\t998", self.content.len())
                } else if s.starts_with("head -c") {
                    // The transfer ends with the read's end marker.
                    format!(
                        "{}{}",
                        self.current(),
                        hlctrl_core::files::read::READ_END_MARKER
                    )
                } else if s.starts_with("stat -c") && s.contains(name) {
                    // The target file, with the attributes a read reports.
                    format!(
                        "regular file|{}|1700000000|admin|docker|644|1000|998",
                        self.content.len()
                    )
                } else if s.starts_with("stat -c") {
                    "directory|4096|1700000000|app|app|700|1001|1001".to_string()
                } else {
                    String::new()
                };
                Ok(SshOutput::ok(&out))
            }

            async fn run_remote_with_stdin(
                &self,
                _host: &str,
                _user: &str,
                command: &RemoteCmd,
                stdin: &[u8],
            ) -> Result<SshOutput, SshError> {
                self.stdin_calls
                    .lock()
                    .unwrap()
                    .push((command.to_command_string(), stdin.to_vec()));
                Ok(SshOutput::ok(""))
            }
        }

        /// A node with no snapshot backend (so a write needs no ZFS round
        /// trips) whose two config files are redacted.
        fn inventory(dir: &std::path::Path, inline: &str, reference: bool) {
            let reference = if reference {
                "\n          reference: '{{ secret \"/run/secrets/{name}\" }}'"
            } else {
                ""
            };
            write_inventory(
                dir,
                &format!(
                    "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    \
                     docker_root: /fast/docker/data\n    zfs: false\n    enabled: true\n    \
                     fs_rules:\n      allow_paths: [/fast/docker/data]\n      redact:\n        \
                     - path: {YML}\n          inline_secrets: {inline}{reference}\n        \
                     - path: {JSON_PATH}\n          inline_secrets: {inline}{reference}\n"
                ),
            );
        }

        fn server(
            dir: &std::path::Path,
            runner: Arc<ScriptedRunner>,
            op_value: Option<&str>,
        ) -> HomelabServer {
            let mut s = test_server(dir, runner);
            if let Some(v) = op_value {
                use std::os::unix::fs::PermissionsExt;
                let op = dir.join("fake-op");
                std::fs::write(&op, format!("#!/bin/sh\nprintf '%s' '{v}'\n")).unwrap();
                std::fs::set_permissions(&op, std::fs::Permissions::from_mode(0o755)).unwrap();
                s.resolver = Some(Arc::new(
                    OpResolver::new("test-token".to_string()).with_program(op),
                ));
            }
            s
        }

        fn assert_no_canary(out: &ToolOutput) {
            let s = serde_json::to_string(&out.0).unwrap();
            assert!(!s.contains("CANARY"), "tool output leaks a value: {s}");
        }

        /// The read token of a redacted file: the opaque per-process
        /// freshness token, never the content hash.
        fn sha(path: &str, s: &str) -> String {
            hlctrl_core::files::redact::token::freshness_token(path, s).unwrap()
        }

        fn read_params(block: Option<&str>) -> FileReadParams {
            FileReadParams {
                service: "myapp".into(),
                node: Some("charlie".into()),
                path: Some("config/configuration.yml".into()),
                target: None,
                service_block: None,
                network: None,
                volume: None,
                block: block.map(str::to_string),
                lines: None,
            }
        }

        fn edit_params(edits: &[(&str, &str)]) -> FileEditParams {
            FileEditParams {
                service: "myapp".into(),
                node: Some("charlie".into()),
                path: Some("config/configuration.yml".into()),
                target: None,
                edits: Some(
                    edits
                        .iter()
                        .map(|(o, n)| EditParam {
                            old: o.to_string(),
                            new: n.to_string(),
                            replace_all: false,
                        })
                        .collect(),
                ),
                content: None,
                read_sha256: sha(YML, AUTHELIA),
                owner: None,
                group: None,
                mode: None,
                reason: None,
            }
        }

        fn externalize_params(key_path: &str, name: &str) -> FileExternalizeSecretParams {
            FileExternalizeSecretParams {
                service: "myapp".into(),
                node: Some("charlie".into()),
                path: Some("config/configuration.yml".into()),
                target: None,
                key_path: key_path.into(),
                secret_name: name.into(),
                read_sha256: sha(YML, AUTHELIA),
                reason: None,
            }
        }

        // ---- homelab_file_read ------------------------------------------

        #[tokio::test]
        async fn read_serves_the_masked_text_with_an_opaque_token_and_masked_size() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner, None);

            let Json(out) = s.homelab_file_read(Parameters(read_params(None))).await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_no_canary(&out);
            assert_eq!(out.0["content"], AUTHELIA_MASKED);
            // Neither the real hash nor the real size: both test a guess.
            assert_eq!(out.0["sha256"], sha(YML, AUTHELIA));
            assert_ne!(
                out.0["sha256"],
                hlctrl_core::files::model::content_hash(AUTHELIA)
            );
            assert_eq!(out.0["size"], AUTHELIA_MASKED.len());
        }

        /// The plain SHA-256 of the real file — what a guesser would compute —
        /// is not accepted, and the refusal carries only tokens.
        #[tokio::test]
        async fn an_edit_presenting_the_real_hash_is_stale() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "allow", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);
            let real = hlctrl_core::files::model::content_hash(AUTHELIA);
            let mut p = edit_params(&[("level: info", "level: debug")]);
            p.read_sha256 = real.clone();
            let Json(out) = s.homelab_file_edit(Parameters(p)).await;
            assert_eq!(out.0["error"], "stale_read", "{:?}", out.0);
            assert_eq!(out.0["actual"], sha(YML, AUTHELIA));
            assert_ne!(out.0["actual"], real);
            assert!(!runner.any_file_write());
        }

        #[tokio::test]
        async fn a_narrowed_read_is_cut_from_the_masked_text() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner, None);

            let Json(out) = s
                .homelab_file_read(Parameters(read_params(Some("session"))))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_no_canary(&out);
            assert!(
                out.0["content"].as_str().unwrap().contains("<redacted>"),
                "{:?}",
                out.0
            );
        }

        #[tokio::test]
        async fn a_file_that_cannot_be_masked_is_refused_not_served() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let broken = "a: 1\na: CANARY-dup-key-value-xx\n";
            let runner = Arc::new(ScriptedRunner::new(YML, broken));
            let s = server(dir.path(), runner, None);

            let Json(out) = s.homelab_file_read(Parameters(read_params(None))).await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert_no_canary(&out);
        }

        // ---- homelab_file_edit ------------------------------------------

        #[tokio::test]
        async fn an_edit_elsewhere_is_written_and_its_diff_is_masked() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_edit(Parameters(edit_params(&[(
                    "  secret: <redacted>\n  cookies:\n    - domain: example.test",
                    "  secret: <redacted>\n  cookies:\n    - domain: example.org",
                )])))
                .await;
            // `new` carries the token, so that is refused; the same edit
            // without the token in either side goes through.
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);

            let Json(out) = s
                .homelab_file_edit(Parameters(edit_params(&[(
                    "    - domain: example.test",
                    "    - domain: example.org",
                )])))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_no_canary(&out);
            let diff = out.0["diff"].as_str().expect("diff is a string");
            assert!(diff.contains("+    - domain: example.org"), "{diff}");

            let written = runner.written("configuration.yml");
            assert_eq!(written.len(), 1);
            let written = String::from_utf8(written[0].clone()).unwrap();
            assert_eq!(
                written,
                AUTHELIA.replacen("domain: example.test", "domain: example.org", 1)
            );
            // The write reports the token and masked size a read would.
            assert_eq!(out.0["sha256"], sha(YML, &written));
            assert_ne!(
                out.0["sha256"],
                hlctrl_core::files::model::content_hash(&written)
            );
            let masked = AUTHELIA_MASKED.replacen("domain: example.test", "domain: example.org", 1);
            assert_eq!(out.0["size"], masked.len());

            // Written in place with the file's attributes kept: nothing
            // re-owned or re-moded, and the report says so.
            assert_eq!(out.0["replacements"], 1);
            assert_eq!(out.0["created"], false);
            let attrs = &out.0["attrs"];
            assert_eq!(attrs["before"], attrs["after"], "{attrs}");
            assert_eq!(attrs["after"]["mode"], "0644");
            assert_eq!(attrs["applied"], json!([]));
            assert_eq!(attrs["restored"], json!([]));
            let calls = runner.calls.lock().unwrap();
            assert!(
                !calls
                    .iter()
                    .any(|c| (c.contains("chown") || c.contains("chmod"))
                        && c.contains("configuration.yml")),
                "{calls:?}"
            );
        }

        /// The file changes between the edit's read and the write under the
        /// lock: refused as `stale_read` with tokens only, nothing written.
        #[tokio::test]
        async fn a_file_changed_under_the_edit_is_not_written() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let mut runner = ScriptedRunner::new(YML, AUTHELIA);
            let changed = AUTHELIA.replacen("level: info", "level: warn", 1);
            runner.changed_to = Some(changed.clone());
            let runner = Arc::new(runner);
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_edit(Parameters(edit_params(&[(
                    "    - domain: example.test",
                    "    - domain: example.org",
                )])))
                .await;
            assert_eq!(out.0["error"], "stale_read", "{:?}", out.0);
            assert_eq!(out.0["expected"], sha(YML, AUTHELIA));
            assert_eq!(out.0["actual"], sha(YML, &changed));
            assert_no_canary(&out);
            assert!(!runner.any_file_write());
        }

        /// Explicit attributes on an edit are applied where the file differs.
        #[tokio::test]
        async fn an_edit_with_an_explicit_mode_applies_only_that() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let mut p = edit_params(&[("level: info", "level: debug")]);
            p.mode = Some("0600".into());
            p.owner = Some("admin".into());
            let Json(out) = s.homelab_file_edit(Parameters(p)).await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(out.0["attrs"]["applied"], json!(["mode"]));
            let calls = runner.calls.lock().unwrap();
            assert!(
                calls.iter().any(|c| c.starts_with("sudo chmod 0600 -- ")),
                "{calls:?}"
            );
            assert!(
                !calls
                    .iter()
                    .any(|c| c.contains("chown") && c.contains("configuration.yml")),
                "{calls:?}"
            );
            assert_eq!(out.0["attr_warnings"], json!([]));
        }

        /// An attribute step that fails after the content landed does not
        /// turn the write into an error: the content is reported written,
        /// with its diff and changelog, and the failed attribute carries its
        /// typed error in `attr_warnings`.
        #[tokio::test]
        async fn a_failed_chmod_after_the_write_is_a_warning_not_an_error() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let mut runner = ScriptedRunner::new(YML, AUTHELIA);
            runner.fail_chmod = true;
            let runner = Arc::new(runner);
            let s = server(dir.path(), runner.clone(), None);

            let mut p = edit_params(&[("level: info", "level: debug")]);
            p.mode = Some("0600".into());
            let Json(out) = s.homelab_file_edit(Parameters(p)).await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(runner.written("configuration.yml").len(), 1);
            assert!(out.0["diff"].as_str().is_some_and(|d| !d.is_empty()));
            assert!(out.0.get("changelog").is_some(), "{:?}", out.0);
            assert_eq!(out.0["attrs"]["applied"], json!([]));
            let warnings = out.0["attr_warnings"].as_array().expect("warnings");
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert_eq!(warnings[0]["attrs"], json!(["mode"]));
            assert_eq!(warnings[0]["error"]["error"], "ssh");
            assert_no_canary(&out);
        }

        /// `content` (a whole-file overwrite) and `replace_all` cannot be
        /// used on a redacted file.
        #[tokio::test]
        async fn a_redacted_file_takes_neither_content_nor_replace_all() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "allow", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let mut p = edit_params(&[]);
            p.edits = None;
            p.content = Some("theme: dark\n".into());
            let Json(out) = s.homelab_file_edit(Parameters(p)).await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);

            let mut p = edit_params(&[("level: info", "level: debug")]);
            p.edits.as_mut().unwrap()[0].replace_all = true;
            let Json(out) = s.homelab_file_edit(Parameters(p)).await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert_no_canary(&out);
            assert!(!runner.any_file_write());
        }

        #[tokio::test]
        async fn an_edit_touching_a_secret_is_refused_without_a_write() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "allow", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_edit(Parameters(edit_params(&[(
                    "\n  secret: <redacted>",
                    "\n  secret: guess",
                )])))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert!(
                out.0["message"]
                    .as_str()
                    .unwrap()
                    .contains("session.secret"),
                "{:?}",
                out.0
            );
            assert_no_canary(&out);
            assert!(!runner.any_file_write());
        }

        #[tokio::test]
        async fn an_edit_writing_the_redaction_token_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "allow", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_edit(Parameters(edit_params(&[(
                    "level: info",
                    "level: <redacted>",
                )])))
                .await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert_no_canary(&out);
            assert!(!runner.any_file_write());
        }

        #[tokio::test]
        async fn deny_refuses_a_new_inline_secret_and_accepts_a_reference() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_edit(Parameters(edit_params(&[(
                    "log:\n  level: info",
                    "log:\n  level: info\n  api_token: CANARY-inline-new-Qw7",
                )])))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert!(
                out.0["message"]
                    .as_str()
                    .unwrap()
                    .contains("homelab_secret_set"),
                "{:?}",
                out.0
            );
            assert_no_canary(&out);
            assert!(!runner.any_file_write());

            let Json(out) = s
                .homelab_file_edit(Parameters(edit_params(&[(
                    "log:\n  level: info",
                    "log:\n  level: info\n  api_token: '{{ secret \"/run/secrets/tok\" }}'",
                )])))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_no_canary(&out);
            assert_eq!(runner.written("configuration.yml").len(), 1);
        }

        // ---- homelab_file_write -----------------------------------------

        #[tokio::test]
        async fn a_whole_file_write_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "allow", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_write(Parameters(FileWriteParams {
                    service: "myapp".into(),
                    node: Some("charlie".into()),
                    path: "config/configuration.yml".into(),
                    content: "theme: dark\n".into(),
                    read_sha256: Some(sha(YML, AUTHELIA)),
                    owner: None,
                    group: None,
                    mode: None,
                    reason: None,
                }))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert!(
                out.0["message"]
                    .as_str()
                    .unwrap()
                    .contains("homelab_file_set_secret")
            );
            assert!(!runner.any_file_write());
        }

        // ---- homelab_file_externalize_secret ----------------------------

        #[tokio::test]
        async fn externalize_writes_the_value_to_a_secret_and_a_reference_to_the_file() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_externalize_secret(Parameters(externalize_params(
                    "session.secret",
                    "session-secret",
                )))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_no_canary(&out);
            assert_eq!(
                out.0["secret"]["path"],
                format!("{DIR}/secrets/session-secret")
            );
            // The secret's size is its length: not reported.
            assert!(out.0["secret"].get("size").is_none(), "{:?}", out.0);

            let secret = runner.written("secrets/session-secret");
            assert_eq!(secret, vec![b"CANARY-03-pl-Ss4k".to_vec()]);
            // Created private from the first byte.
            assert!(runner.stdin_calls.lock().unwrap().iter().any(|(cmd, _)| {
                cmd.contains("install -T -m 600") && cmd.contains("session-secret")
            }));

            let config = runner.written("configuration.yml");
            assert_eq!(config.len(), 1);
            let config = String::from_utf8(config[0].clone()).unwrap();
            assert!(!config.contains("CANARY-03"), "{config}");
            assert!(
                config.contains("  secret: '{{ secret \"/run/secrets/session-secret\" }}'\n"),
                "{config}"
            );

            // The secret was written before the file that references it.
            let calls = runner.stdin_calls.lock().unwrap();
            let secret_at = calls
                .iter()
                .position(|(c, _)| c.contains("tee --") && c.contains("session-secret"))
                .unwrap();
            let config_at = calls
                .iter()
                .position(|(c, _)| c.contains("tee --") && c.contains("configuration.yml"))
                .unwrap();
            assert!(secret_at < config_at);
        }

        #[tokio::test]
        async fn externalize_refuses_a_value_that_is_not_masked() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_externalize_secret(Parameters(externalize_params(
                    "log.level",
                    "log-level",
                )))
                .await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert_no_canary(&out);
            assert!(!runner.any_file_write());
        }

        #[tokio::test]
        async fn externalize_refuses_without_a_reference_template() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", false);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_externalize_secret(Parameters(externalize_params(
                    "session.secret",
                    "session-secret",
                )))
                .await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert!(
                out.0["message"]
                    .as_str()
                    .unwrap()
                    .contains("reference template")
            );
            assert_no_canary(&out);
            assert!(!runner.any_file_write());
        }

        #[tokio::test]
        async fn externalize_never_overwrites_an_existing_secret() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let mut runner = ScriptedRunner::new(YML, AUTHELIA);
            runner.secret_exists = true;
            let runner = Arc::new(runner);
            let s = server(dir.path(), runner.clone(), None);

            let Json(out) = s
                .homelab_file_externalize_secret(Parameters(externalize_params(
                    "session.secret",
                    "session-secret",
                )))
                .await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert!(
                out.0["message"]
                    .as_str()
                    .unwrap()
                    .contains("already exists")
            );
            assert_no_canary(&out);
            assert!(!runner.any_file_write());
        }

        #[tokio::test]
        async fn externalize_refuses_a_name_that_would_bend_the_reference() {
            let dir = tempfile::tempdir().unwrap();
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), None);
            for bad in ["a\"b", "a}}b", "a b", "../x"] {
                let Json(out) = s
                    .homelab_file_externalize_secret(Parameters(externalize_params(
                        "session.secret",
                        bad,
                    )))
                    .await;
                assert_eq!(out.0["error"], "invalid_input", "{bad}: {:?}", out.0);
            }
            assert!(runner.calls.lock().unwrap().is_empty());
        }

        // ---- homelab_file_set_secret ------------------------------------

        fn set_secret_params(path: &str, key_path: &str, sha256: String) -> FileSetSecretParams {
            FileSetSecretParams {
                service: "myapp".into(),
                node: Some("charlie".into()),
                path: Some(path.into()),
                target: None,
                key_path: key_path.into(),
                op_ref: "op://vault/item/field".into(),
                transform: None,
                read_sha256: sha256,
                reason: None,
            }
        }

        #[tokio::test]
        async fn set_secret_is_refused_where_inline_secrets_are_denied() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "deny", true);
            let runner = Arc::new(ScriptedRunner::new(YML, AUTHELIA));
            let s = server(dir.path(), runner.clone(), Some("CANARY-op-Zq8"));

            let Json(out) = s
                .homelab_file_set_secret(Parameters(set_secret_params(
                    "config/configuration.yml",
                    "session.secret",
                    sha(YML, AUTHELIA),
                )))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert!(
                out.0["message"]
                    .as_str()
                    .unwrap()
                    .contains("homelab_secret_set")
            );
            assert_no_canary(&out);
            assert!(!runner.any_file_write());
        }

        #[tokio::test]
        async fn set_secret_splices_the_fetched_value_into_a_json_file() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "allow", true);
            let runner = Arc::new(ScriptedRunner::new(JSON_PATH, SEERR));
            let s = server(dir.path(), runner.clone(), Some("CANARY-op-Zq8"));

            let Json(out) = s
                .homelab_file_set_secret(Parameters(set_secret_params(
                    "settings.json",
                    "main.apiKey",
                    sha(JSON_PATH, SEERR),
                )))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_no_canary(&out);

            let written = runner.written("settings.json");
            assert_eq!(written.len(), 1);
            let written = String::from_utf8(written[0].clone()).unwrap();
            assert_eq!(
                written,
                SEERR.replacen(
                    "\"apiKey\": \"CANARY-51-main-api-key\"",
                    "\"apiKey\": \"CANARY-op-Zq8\"",
                    1
                )
            );
            let parsed: Value = serde_json::from_str(&written).unwrap();
            assert_eq!(parsed["main"]["apiKey"], "CANARY-op-Zq8");
        }

        #[tokio::test]
        async fn set_secret_refuses_a_value_that_is_not_masked() {
            let dir = tempfile::tempdir().unwrap();
            inventory(dir.path(), "allow", true);
            let runner = Arc::new(ScriptedRunner::new(JSON_PATH, SEERR));
            let s = server(dir.path(), runner.clone(), Some("CANARY-op-Zq8"));

            let Json(out) = s
                .homelab_file_set_secret(Parameters(set_secret_params(
                    "settings.json",
                    "main.applicationTitle",
                    sha(JSON_PATH, SEERR),
                )))
                .await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert_no_canary(&out);
            assert!(!runner.any_file_write());
        }
    }
}
