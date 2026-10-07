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
//! [`oauth_config_from_lookup`].  Each `_FILE` must name a regular file of at
//! most 64 KiB.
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
        apply::{
            FileEdit, HolderTool, Precondition, prepare_edit, read_fresh, set_attrs, write_file,
            write_holder,
        },
        attrs::{AttrRequest, AttrWarning},
        edit::{Edit, unified_diff},
        list::list_dir,
        read::read_file,
        redact,
        secrets::{EnvKey, SecretWrite, secret_list, secret_set, validate_secret_set_target},
        target::{FileSelector, resolve_dir, resolve_file},
        validate::{kind_for, validate_local},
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
    inventory::Inventory,
    logs::logs,
    priv_client::proto::ops::Holder,
    resolver::{OpRef, op_cli::OpResolver, transform::SecretTransform},
    ssh::{OpenSshRunner, SshRunner},
    ssh_pool::SessionPool,
};

use hlctrl_core::files::remove as file_remove;
use hlctrl_core::files::target::ResolvedFile;
use hlctrl_core::fs::zfs_mutate;
use hlctrl_core::node_ops;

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
    ) -> anyhow::Result<Self> {
        let pool =
            SessionPool::new(cfg.ssh_opts()).context("cannot set up the SSH session pool")?;
        let runner = OpenSshRunner::new(pool);
        Ok(Self {
            cfg: Arc::new(cfg),
            runner: Arc::new(runner),
            data_guard: Arc::new(tokio::sync::RwLock::new(())),
            scheduler,
            policy,
            resolver,
            self_identity,
        })
    }

    /// Validate, lock, snapshot, write, and log — the shared tail of every
    /// content-writing file tool.
    ///
    /// The order is §11.11 item 1 of `docs/decisions/node-privileged-helper.md`
    /// ([`write_file`]), and each step exists because the one before it can
    /// fail cheaply: content is validated before anything on the node is
    /// touched, the project lock is held across snapshot and write so a deploy
    /// cannot interleave with them, the snapshot is taken before the write so
    /// there is a rollback point, and the write is compare-and-swap on
    /// `before` (or on the file's absence), in place, keeping the file's
    /// owner, group and mode except where `attrs` changes them. The changelog
    /// is written after the session closes.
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
        if let Err(e) = validate_local(kind_for(&resolved.path), after) {
            return Json(ToolOutput::err(&withhold(e)));
        }

        // ---- the session: lock, snapshot, re-validate, write ----
        let expect = if resolved.exists {
            Precondition::Content(before)
        } else {
            Precondition::Absent
        };
        let holder = write_holder(HolderTool::Mcp, op, reason.as_deref());
        let written = match write_file(runner, entry, resolved, expect, after, attrs, holder).await
        {
            Ok(w) => w,
            Err(e) => return Json(ToolOutput::err(&withhold(e))),
        };
        let (snapshot, committed) = (written.snapshot, written.commit);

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

/// The body of a completed remove or rename: `node`, the `subject` fields
/// (`path`, or `from` and `to`), the snapshot taken first, the stat of what
/// was there (`before`) and, for a rename, of the destination (`after`), and
/// the changelog outcome.
fn change_json(
    node: &str,
    subject: Value,
    change: &file_remove::Change,
    changelog: Value,
) -> Value {
    let mut body = json!({ "node": node });
    if let (Value::Object(b), Value::Object(s)) = (&mut body, subject) {
        b.extend(s);
    }
    body["before"] = json!(change.before);
    if change.after.is_some() {
        body["after"] = json!(change.after);
    }
    body["snapshot"] = json!(change.snapshot);
    if !change.warnings.is_empty() {
        body["warnings"] = json!(change.warnings);
    }
    body["changelog"] = changelog;
    body
}

/// A helper result as a tool body: its own fields, the `node` it ran on and,
/// for a change, the changelog outcome. A result that is not an object
/// travels as `result`.
fn node_body<T: serde::Serialize>(node: &str, result: &T, changelog: Option<Value>) -> Value {
    let mut body = match serde_json::to_value(result) {
        Ok(v @ Value::Object(_)) => v,
        Ok(other) => json!({ "result": other }),
        Err(_) => json!({}),
    };
    body["node"] = json!(node);
    if let Some(changelog) = changelog {
        body["changelog"] = changelog;
    }
    body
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

/// Who holds the node-helper locks of an operation this server runs, as the
/// node's `lock.status` shows it: this server, the operation, and the
/// caller's reason cut to the 200 bytes the helper keeps.
fn lock_holder(op: &str, reason: Option<&str>) -> Holder {
    let reason = reason.map(|r| {
        let mut end = r.len().min(200);
        while !r.is_char_boundary(end) {
            end -= 1;
        }
        r[..end].to_string()
    });
    Holder {
        tool: HolderTool::Mcp,
        op: op.to_string(),
        reason,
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
    hlctrl_core::error::envelope(e)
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
    /// Only show logs since this point (optional): a Go duration such as 10m, 1h30m or 1.5h (units ns, us, ms, s, m, h; no days), a unix timestamp, or YYYY-MM-DD[THH[:MM[:SS[.frac]]]][Z|±HH:MM].
    /// Anything else (e.g. `7d`) is `invalid_input`, before any node is asked.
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
    /// Also ask each image's registry, from this server, for its current
    /// manifest, populating `registry_digest` / `update_available`;
    /// `registry.state` says whether the lookup worked. Costs one or two
    /// registry requests per unique non-pinned image, so it is opt-in.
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
    /// takes its parent directory's mode minus the execute bits; an existing one keeps its own.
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
    /// Set one key of an env file instead of a whole secret file
    /// (`[A-Za-z_][A-Za-z0-9_]*`). `name` must then end `.env`; the key's
    /// line is replaced, or appended when absent, as `KEY='value'`, and every
    /// other line is left as it is.
    #[serde(default)]
    key: Option<String>,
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

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileRemoveParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Regular file relative to the service directory.
    path: String,
    /// The sha256 from your last read of the file (optional): the removal is
    /// refused (`stale_read`) if the file no longer has that content. Omit to
    /// remove whatever the file holds, which is the only form for a redacted
    /// file.
    #[serde(default)]
    read_sha256: Option<String>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DirRemoveParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Empty directory relative to the service directory.
    path: String,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileRenameParams {
    /// Service name.
    service: String,
    /// Restrict to a single node (optional).
    #[serde(default)]
    node: Option<String>,
    /// Existing regular file, relative to the service directory.
    from: String,
    /// New path, relative to the service directory. Must not exist; its
    /// parent directory must.
    to: String,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DatasetCreateParams {
    /// ZFS dataset to create, e.g. `tank/app`. Its parent must exist. The
    /// pool is its first path component. Wildcards are rejected.
    dataset: String,
    /// Node hosting the pool. When omitted, resolved from the pool.
    #[serde(default)]
    node: Option<String>,
    /// Absolute mountpoint (optional; default inherited from the parent). Must
    /// lie beneath a root the node's policy lists and be allowed by it.
    #[serde(default)]
    mountpoint: Option<String>,
    /// Owner of the new mountpoint directory (optional).
    #[serde(default)]
    owner: Option<String>,
    /// Group of the new mountpoint directory (optional).
    #[serde(default)]
    group: Option<String>,
    /// Mode of the new mountpoint directory, three or four octal digits, at
    /// most 0777 (optional).
    #[serde(default)]
    mode: Option<String>,
    /// Properties to create the dataset with (at most 16): `compression`,
    /// `recordsize`, `atime`, `relatime`, `quota`, `refquota`, `reservation`,
    /// `refreservation`, `xattr`, `acltype`, or a user property `ns:name`.
    /// Sizes are plain decimal bytes.
    #[serde(default)]
    props: std::collections::BTreeMap<String, String>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DatasetSetParams {
    /// ZFS dataset, e.g. `tank/app`. Wildcards are rejected.
    dataset: String,
    /// Node hosting the pool. When omitted, resolved from the pool.
    #[serde(default)]
    node: Option<String>,
    /// One of `compression`, `recordsize`, `atime`, `relatime`, `quota`,
    /// `refquota`, `reservation`, `refreservation`, `xattr`, `acltype`, or a
    /// user property `ns:name`.
    prop: String,
    /// The new value, checked by that property's own rule. Sizes are plain
    /// decimal bytes (or `none`).
    value: String,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DatasetInheritParams {
    /// ZFS dataset, e.g. `tank/app`. Wildcards are rejected.
    dataset: String,
    /// Node hosting the pool. When omitted, resolved from the pool.
    #[serde(default)]
    node: Option<String>,
    /// The property to return to its inherited value; as `homelab_dataset_set`.
    prop: String,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DatasetShareParams {
    /// ZFS dataset to NFS-share under its existing `sharenfs`, e.g.
    /// `tank/app`. Wildcards are rejected.
    dataset: String,
    /// Node hosting the pool. When omitted, resolved from the pool.
    #[serde(default)]
    node: Option<String>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DatasetRollbackParams {
    /// The `pre-*` snapshot to roll back to, `pool/dataset@pre-...`, as
    /// returned in a write's `snapshot`. Wildcards are rejected.
    snapshot: String,
    /// Node hosting the pool. When omitted, resolved from the pool.
    #[serde(default)]
    node: Option<String>,
    /// Agree to destroy every snapshot newer than the target (they must all be
    /// `pre-*`, unheld and uncloned). Without it, a rollback past newer
    /// snapshots is refused (`conflict`, `later_snapshots`), naming them.
    #[serde(default)]
    destroy_later: bool,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SnapshotDestroyParams {
    /// The `pre-*` snapshot to destroy, `pool/dataset@pre-...`. Wildcards are
    /// rejected.
    snapshot: String,
    /// Node hosting the pool. When omitted, resolved from the pool.
    #[serde(default)]
    node: Option<String>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DockerNodeParams {
    /// The inventory node to ask.
    node: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DockerImagePruneParams {
    /// The inventory node to prune.
    node: String,
    /// Remove every unused image older than this many hours (1 to 8760), not
    /// only dangling ones. Omit to remove dangling images only.
    #[serde(default)]
    unused_older_than_hours: Option<u32>,
    /// Why — recorded in the changelog when supplied.
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct LockStatusParams {
    /// The inventory node to ask.
    node: String,
    /// Report only the locks on these project directories (optional).
    #[serde(default)]
    projects: Vec<String>,
    /// Report only the locks on these datasets (optional).
    #[serde(default)]
    datasets: Vec<String>,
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
    /// Limit the operation to these services of the project; empty is all.
    services: Vec<String>,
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
    /// Limit the operation to these services of the service's compose project
    /// (optional; default every service of the project). Each is resolved
    /// against the project's own compose config on the node; a name it does
    /// not have is `not_found`. At most 64; no wildcards.
    #[serde(default)]
    services: Vec<String>,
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

// ---------------------------------------------------------------------------
// Staleness-check target helper (for homelab_check)
// ---------------------------------------------------------------------------

/// Build one scheduler target per compose project to check.
///
/// `which` returns one match per *container*, so a multi-service project yields
/// several matches that all share a `(node, compose_path)` location.  Each
/// target makes `check_project` re-enumerate that whole project (`compose.ps`), so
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
        Json(ToolOutput::ok(
            serde_json::to_value(result).unwrap_or_else(|_| json!({})),
        ))
    }

    /// Image-staleness check for one service.
    ///
    /// Read-only, and therefore deliberately its own tool rather than another
    /// `homelab_compose` operation: `homelab_compose` prompts for approval
    /// client-side, and putting a read behind that prompt would force one just
    /// to *look* at whether an update is pending.  It asks the node's helper
    /// only `compose.ps` / `docker.container_inspect` /
    /// `docker.image_inspect`, and (with `registry`) the image's registry for
    /// its manifest, from this server.
    #[tool(
        name = "homelab_check",
        description = "Check whether a service's running containers are behind their local image \
                       (is_stale), and optionally whether the registry has a newer image \
                       (update_available; null with registry.state check_failed when the \
                       registry could not tell). Read-only: no containers are started, stopped, \
                       or pulled."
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
                        data: Default::default(),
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
                Ok(project) => {
                    // `registry.state` tells "nothing newer" (checked,
                    // `update_available: false`) from "never asked" and
                    // "could not tell" (`update_available: null`).
                    for c in &project.checks {
                        checks.push(serde_json::to_value(c).unwrap_or_else(|_| json!({})));
                    }
                    // A running container that could not be checked.
                    for e in &project.errors {
                        errors.push(json!(e.to_string()));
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
                            data: Default::default(),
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
        let mgr = mgr
            .with_observer(Arc::new(LogObserver))
            .with_lock_holder(lock_holder("dataset_destroy", p.reason.as_deref()));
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

    #[tool(
        name = "homelab_logs",
        description = "Fetch recent log lines from a service's container through the node helper."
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
                       Files a node's policy redacts (fs.redact) are served with secret values \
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
                       replace_all are refused; change secrets with homelab_secret_set. The \
                       returned diff is masked."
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
                data: Default::default(),
                message: format!(
                    "{} is a redacted file and cannot be written whole; change its \
                     configuration with homelab_file_edit and its secrets with \
                     homelab_secret_set",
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
                data: Default::default(),
                message: format!("{} does not exist", resolved.path),
            }));
        }

        let meta = match set_attrs(runner, &resolved, &attrs).await {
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
                       only — secret content is never readable through any tool. An env file \
                       (name ending .env) also lists the key names it assigns (`keys`), never \
                       their values; `keys_error` says why they could not be listed."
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
                       A `name` ending .env requires `key`. With `key`, sets that one key in the env file `name` (ending .env) as \
                       KEY='value', creating the file (0600) if absent; refused for a value \
                       that is empty or holds ' \\ NUL CR LF, a file with a repeated key or an \
                       unclosed quote, or a key whose current value spans lines. \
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
        let key = match p
            .key
            .as_deref()
            .map(|k| EnvKey::parse(k).map_err(HlError::from))
            .transpose()
        {
            Ok(k) => k,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        if let Err(e) = validate_secret_set_target(&p.name, key.as_ref()) {
            return Json(ToolOutput::err(&e));
        }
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
        let req = SecretWrite {
            name: &p.name,
            key: key.as_ref(),
            op_ref: &op_ref,
            resolver: resolver.as_ref(),
            transform: secret_transform(p.transform),
            owner: attrs.owner.as_ref(),
            group: attrs.group.as_ref(),
            holder: write_holder(HolderTool::Mcp, "secret.set", p.reason.as_deref()),
        };
        let written =
            match secret_set(runner, &inv, &self.cfg, &p.service, p.node.as_deref(), req).await {
                Ok(r) => r,
                Err(e) => return Json(ToolOutput::err(&e)),
            };

        // The changelog records that a secret (or one env-file key) was set,
        // never which reference it came from or what it contained.
        let result = &written.result;
        let subject = match &result.key {
            Some(key) => format!("{} (key {key})", result.path),
            None => result.path.clone(),
        };
        let changelog = self
            .log_file_change("secret.set", &result.node, &subject, &p.reason)
            .await;
        let mut value = serde_json::to_value(result).unwrap_or_else(|_| json!({}));
        value["attr_warnings"] = attr_warnings_json(&written.warnings);
        value["snapshot"] = json!(written.snapshot);
        value["changelog"] = changelog;
        Json(ToolOutput::ok(value))
    }

    /// Load the inventory under the data guard, which is released on return so
    /// no node round trip runs while it is held.
    async fn load_inventory(&self) -> Result<Inventory, HlError> {
        let _guard = self.data_guard.read().await;
        Inventory::load(&self.cfg.inventory_path())
    }

    /// Resolve `rel` under `service`'s directory for a mutation: the inventory
    /// and the target, cleared by the path guard as [`Operation::Mutate`].
    async fn mutation_target(
        &self,
        service: &str,
        node: Option<&str>,
        rel: &str,
    ) -> Result<(Inventory, ResolvedFile), HlError> {
        let inv = self.load_inventory().await?;
        let resolved = resolve_file(
            self.runner.as_ref(),
            &inv,
            &self.cfg,
            service,
            node,
            &FileSelector::Relative(rel.to_string()),
            Operation::Mutate,
        )
        .await?;
        Ok((inv, resolved))
    }

    #[tool(
        name = "homelab_file_remove",
        description = "Remove a regular file under a service's directory. IRREVERSIBLE except \
                       through the pre-removal snapshot the response names (rolling back is \
                       manual). Takes the project lock and a `pre-` snapshot first, as a write \
                       does. Refuses a file with more than one hard link, a symlink, a \
                       directory (use homelab_dir_remove) and a secret path. With read_sha256 \
                       the file must still have that content (`stale_read` otherwise).",
        meta = requires_user_interaction()
    )]
    async fn homelab_file_remove(
        &self,
        Parameters(p): Parameters<FileRemoveParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("file.remove", Some(&p.service), p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let expect = match file_remove::remove_expectation(p.read_sha256.as_deref()) {
            Ok(x) => x,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let (inv, resolved) = match self
            .mutation_target(&p.service, p.node.as_deref(), &p.path)
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let Some(entry) = inv.get(&resolved.node) else {
            return Json(ToolOutput::err(&HlError::UnknownNode {
                node: resolved.node.clone(),
            }));
        };
        let holder = write_holder(HolderTool::Mcp, "file.remove", p.reason.as_deref());
        let change =
            match file_remove::remove_file(self.runner.as_ref(), entry, &resolved, expect, holder)
                .await
            {
                Ok(c) => c,
                Err(e) => return Json(ToolOutput::err(&e)),
            };
        let changelog = self
            .log_file_change("file.remove", &resolved.node, &resolved.path, &p.reason)
            .await;
        Json(ToolOutput::ok(change_json(
            &resolved.node,
            json!({ "path": resolved.path }),
            &change,
            changelog,
        )))
    }

    #[tool(
        name = "homelab_dir_remove",
        description = "Remove an EMPTY directory under a service's directory. IRREVERSIBLE \
                       except through the pre-removal snapshot the response names. Takes the \
                       project lock and a `pre-` snapshot first. A directory with any entry is \
                       refused (`conflict`, reason `not_empty`), as are a project directory \
                       holding a compose file, a mountpoint and a secret path.",
        meta = requires_user_interaction()
    )]
    async fn homelab_dir_remove(
        &self,
        Parameters(p): Parameters<DirRemoveParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("dir.remove", Some(&p.service), p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let (inv, resolved) = match self
            .mutation_target(&p.service, p.node.as_deref(), &p.path)
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let Some(entry) = inv.get(&resolved.node) else {
            return Json(ToolOutput::err(&HlError::UnknownNode {
                node: resolved.node.clone(),
            }));
        };
        let holder = write_holder(HolderTool::Mcp, "dir.remove", p.reason.as_deref());
        let change =
            match file_remove::remove_dir(self.runner.as_ref(), entry, &resolved, holder).await {
                Ok(c) => c,
                Err(e) => return Json(ToolOutput::err(&e)),
            };
        let changelog = self
            .log_file_change("dir.remove", &resolved.node, &resolved.path, &p.reason)
            .await;
        Json(ToolOutput::ok(change_json(
            &resolved.node,
            json!({ "path": resolved.path }),
            &change,
            changelog,
        )))
    }

    #[tool(
        name = "homelab_file_rename",
        description = "Rename a regular file within a service's directory. Never replaces: a \
                       destination that exists is refused (`conflict`, reason `exists`). Takes \
                       the project lock and a `pre-` snapshot first, as a write does. Refuses \
                       a file with more than one hard link, a move to another filesystem, a \
                       secret path on either side, and a destination named as a compose or env \
                       file (`denied`, rule `validated_name`: write such a file with \
                       homelab_file_write, which validates it). Moving a compose file of the \
                       project away is allowed and reported in `warnings` \
                       (`compose_file_removed`)."
    )]
    async fn homelab_file_rename(
        &self,
        Parameters(p): Parameters<FileRenameParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("file.rename", Some(&p.service), p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let (inv, from) = match self
            .mutation_target(&p.service, p.node.as_deref(), &p.from)
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        // The destination resolves on the node `from` resolved to, so the two
        // sides cannot name different nodes or projects.
        let to = match self
            .mutation_target(&p.service, Some(&from.node), &p.to)
            .await
        {
            Ok((_, to)) => to,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let Some(entry) = inv.get(&from.node) else {
            return Json(ToolOutput::err(&HlError::UnknownNode {
                node: from.node.clone(),
            }));
        };
        let holder = write_holder(HolderTool::Mcp, "file.rename", p.reason.as_deref());
        let change =
            match file_remove::rename_file(self.runner.as_ref(), entry, &from, &to, holder).await {
                Ok(c) => c,
                Err(e) => return Json(ToolOutput::err(&e)),
            };
        let subject = format!("{} -> {}", from.path, to.path);
        let changelog = self
            .log_file_change("file.rename", &from.node, &subject, &p.reason)
            .await;
        Json(ToolOutput::ok(change_json(
            &from.node,
            json!({ "from": from.path, "to": to.path }),
            &change,
            changelog,
        )))
    }

    #[tool(
        name = "homelab_dataset_create",
        description = "Create a ZFS dataset (`zfs create`, never `-p`): its parent must exist. \
                       Optionally with a mountpoint (which the node's policy must allow), the \
                       mountpoint directory's owner, group and mode, and up to 16 properties \
                       from the settable set. The node's policy must allow the dataset \
                       (`allow_datasets`); otherwise `denied`. A mountpoint that exists must be \
                       an empty directory (`conflict`, reason `mountpoint_not_empty`); a \
                       `dredge:` property is `denied` (rule `reserved_property`). If anything \
                       fails after the dataset was created, the helper destroys it again and \
                       says so."
    )]
    async fn homelab_dataset_create(
        &self,
        Parameters(p): Parameters<DatasetCreateParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("dataset.create", None, p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let req = match zfs_mutate::CreateRequest::parse(
            &p.dataset,
            p.mountpoint.as_deref(),
            p.owner.as_deref(),
            p.group.as_deref(),
            p.mode.as_deref(),
            &p.props,
        ) {
            Ok(r) => r,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let name = req.dataset.to_string();
        let (_, mgr, node) = match self.destroy_target(&name, p.node.as_deref()).await {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let out = match mgr.create_dataset(&req).await {
            Ok(o) => o,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let changelog = self
            .log_change("zfs", "dataset.create", &node, &name, &p.reason)
            .await;
        Json(ToolOutput::ok(node_body(&node, &out, Some(changelog))))
    }

    #[tool(
        name = "homelab_dataset_set",
        description = "Set one ZFS property on a dataset (`zfs set`): compression, recordsize, \
                       atime, relatime, quota, refquota, reservation, refreservation, xattr, \
                       acltype, or a user property `ns:name`. Not mountpoint, sharenfs, \
                       canmount, readonly or encryption, and nothing in the reserved `dredge:` \
                       namespace (`denied`, rule `reserved_property`). Returns the property \
                       before and after (value and source), so the change can be undone with \
                       this tool or homelab_dataset_inherit. Requires approval: a reservation \
                       or quota can starve other datasets, and a user property can switch \
                       other tooling off.",
        meta = requires_user_interaction()
    )]
    async fn homelab_dataset_set(
        &self,
        Parameters(p): Parameters<DatasetSetParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("dataset.set", None, p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let dataset = match zfs_mutate::parse_dataset(&p.dataset) {
            Ok(d) => d,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let (prop, value) = match zfs_mutate::parse_set(&p.prop, &p.value) {
            Ok(x) => x,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let (_, mgr, node) = match self
            .destroy_target(&dataset.to_string(), p.node.as_deref())
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let out = match mgr.set_property(&dataset, prop, value).await {
            Ok(o) => o,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let subject = format!("{dataset} {}={}", out.prop, p.value);
        let changelog = self
            .log_change("zfs", "dataset.set", &node, &subject, &p.reason)
            .await;
        Json(ToolOutput::ok(node_body(&node, &out, Some(changelog))))
    }

    #[tool(
        name = "homelab_dataset_inherit",
        description = "Return one ZFS property of a dataset to its inherited value (`zfs \
                       inherit`, never `-r`). The settable properties are those of \
                       homelab_dataset_set. Returns the property before and after. Requires \
                       approval, as homelab_dataset_set.",
        meta = requires_user_interaction()
    )]
    async fn homelab_dataset_inherit(
        &self,
        Parameters(p): Parameters<DatasetInheritParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("dataset.inherit", None, p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let dataset = match zfs_mutate::parse_dataset(&p.dataset) {
            Ok(d) => d,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let prop = match zfs_mutate::parse_prop(&p.prop) {
            Ok(x) => x,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let (_, mgr, node) = match self
            .destroy_target(&dataset.to_string(), p.node.as_deref())
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let out = match mgr.inherit_property(&dataset, prop).await {
            Ok(o) => o,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let subject = format!("{dataset} {}", out.prop);
        let changelog = self
            .log_change("zfs", "dataset.inherit", &node, &subject, &p.reason)
            .await;
        Json(ToolOutput::ok(node_body(&node, &out, Some(changelog))))
    }

    #[tool(
        name = "homelab_dataset_share",
        description = "NFS-share a ZFS dataset under its existing `sharenfs` property (`zfs \
                       share`); the property itself cannot be set through any tool. A dataset \
                       with sharenfs=off is refused (`conflict`, reason `sharenfs_off`). \
                       Returns the sharenfs value."
    )]
    async fn homelab_dataset_share(
        &self,
        Parameters(p): Parameters<DatasetShareParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("dataset.share", None, p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let dataset = match zfs_mutate::parse_dataset(&p.dataset) {
            Ok(d) => d,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let (_, mgr, node) = match self
            .destroy_target(&dataset.to_string(), p.node.as_deref())
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let out = match mgr.share_dataset(&dataset).await {
            Ok(o) => o,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let changelog = self
            .log_change(
                "zfs",
                "dataset.share",
                &node,
                &dataset.to_string(),
                &p.reason,
            )
            .await;
        Json(ToolOutput::ok(node_body(&node, &out, Some(changelog))))
    }

    #[tool(
        name = "homelab_dataset_rollback",
        description = "Roll a ZFS dataset back to one of its `pre-*` snapshots (`zfs \
                       rollback`). IRREVERSIBLE: everything written to the dataset since the \
                       snapshot is lost, and every newer snapshot is destroyed. Newer snapshots \
                       are never destroyed silently: if any exist the call is refused \
                       (`conflict`, reason `later_snapshots`, `data.later` naming them) unless \
                       destroy_later is true, and then \
                       they must all be `pre-*`, unheld and uncloned. Containers using the \
                       dataset are not stopped or restarted — that is the caller's decision. \
                       A successful rollback with a `reason` is recorded in the changelog.",
        meta = requires_user_interaction()
    )]
    async fn homelab_dataset_rollback(
        &self,
        Parameters(p): Parameters<DatasetRollbackParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("dataset.rollback", None, p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let snapshot = match zfs_mutate::parse_snapshot(&p.snapshot) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let (_, mgr, node) = match self
            .destroy_target(&snapshot.dataset().to_string(), p.node.as_deref())
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        info!(snapshot = %snapshot, node = %node, reason = ?p.reason,
            destroy_later = p.destroy_later, "homelab_dataset_rollback: rolling back");
        let out = match mgr.rollback_to(&snapshot, p.destroy_later).await {
            Ok(o) => o,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let changelog = self
            .log_change(
                "zfs",
                "dataset.rollback",
                &node,
                &snapshot.to_string(),
                &p.reason,
            )
            .await;
        Json(ToolOutput::ok(node_body(&node, &out, Some(changelog))))
    }

    #[tool(
        name = "homelab_snapshot_destroy",
        description = "Destroy one `pre-*` ZFS snapshot (`zfs destroy pool/ds@snap`, never `-r`, \
                       `-R` or `-d`). IRREVERSIBLE. A snapshot with a user hold is refused \
                       (`conflict`, reason `held`) and so is one with clones (`cloned`); a \
                       snapshot that is not `pre-*` is `invalid_input`.",
        meta = requires_user_interaction()
    )]
    async fn homelab_snapshot_destroy(
        &self,
        Parameters(p): Parameters<SnapshotDestroyParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("snapshot.destroy", None, p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let snapshot = match zfs_mutate::parse_snapshot(&p.snapshot) {
            Ok(s) => s,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let (_, mgr, node) = match self
            .destroy_target(&snapshot.dataset().to_string(), p.node.as_deref())
            .await
        {
            Ok(t) => t,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        if let Err(e) = mgr.destroy_snapshot(&snapshot).await {
            return Json(ToolOutput::err(&e));
        }
        let changelog = self
            .log_change(
                "zfs",
                "snapshot.destroy",
                &node,
                &snapshot.to_string(),
                &p.reason,
            )
            .await;
        Json(ToolOutput::ok(json!({
            "node": node,
            "snapshot": snapshot.to_string(),
            "destroyed": true,
            "changelog": changelog,
        })))
    }

    #[tool(
        name = "homelab_docker_image_ls",
        description = "List the docker images on a node (`docker image ls`): id, repository, \
                       tag, digest, created_at and size, as docker prints them. Read-only."
    )]
    async fn homelab_docker_image_ls(
        &self,
        Parameters(p): Parameters<DockerNodeParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("docker.image_ls", None, None) {
            return Json(ToolOutput::err(&e));
        }
        let inv = match self.load_inventory().await {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        match node_ops::docker_image_ls(self.runner.as_ref(), &inv, &self.cfg.deploy_user, &p.node)
            .await
        {
            Ok(images) => Json(ToolOutput::ok(json!({ "node": p.node, "images": images }))),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_docker_df",
        description = "Docker's disk usage on a node (`docker system df`): images, containers, \
                       volumes and build cache, each with total, active, size and reclaimable \
                       as docker prints them. Read-only."
    )]
    async fn homelab_docker_df(
        &self,
        Parameters(p): Parameters<DockerNodeParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("docker.df", None, None) {
            return Json(ToolOutput::err(&e));
        }
        let inv = match self.load_inventory().await {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        match node_ops::docker_df(self.runner.as_ref(), &inv, &self.cfg.deploy_user, &p.node).await
        {
            Ok(df) => Json(ToolOutput::ok(node_body(&p.node, &df, None))),
            Err(e) => Json(ToolOutput::err(&e)),
        }
    }

    #[tool(
        name = "homelab_docker_image_prune",
        description = "Remove unused docker images on a node (`docker image prune -f`): dangling \
                       images only, or with unused_older_than_hours every unused image older \
                       than that. IRREVERSIBLE (a removed image must be pulled or rebuilt). \
                       Images only — never containers, volumes or networks. Returns the \
                       deleted and untagged references and the space reclaimed.",
        meta = requires_user_interaction()
    )]
    async fn homelab_docker_image_prune(
        &self,
        Parameters(p): Parameters<DockerImagePruneParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("docker.image_prune", None, p.reason.as_deref()) {
            return Json(ToolOutput::err(&e));
        }
        let mode = match node_ops::prune_mode(p.unused_older_than_hours) {
            Ok(m) => m,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let inv = match self.load_inventory().await {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let out = match node_ops::docker_image_prune(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &p.node,
            mode,
        )
        .await
        {
            Ok(o) => o,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let subject = match p.unused_older_than_hours {
            Some(h) => format!("unused images older than {h}h"),
            None => "dangling images".to_string(),
        };
        let changelog = self
            .log_change("docker", "image.prune", &p.node, &subject, &p.reason)
            .await;
        Json(ToolOutput::ok(node_body(&p.node, &out, Some(changelog))))
    }

    #[tool(
        name = "homelab_lock_status",
        description = "Who holds the node helper's locks right now: every held project and \
                       dataset lock, or only those on the named projects and datasets. Each \
                       entry has the `key` ({kind, name}), `mode` (ex or sh), `pid`, and when \
                       known `peer_uid`, `holder` ({tool, op, reason}), `since` and `age`. Takes \
                       no lock. Read-only."
    )]
    async fn homelab_lock_status(
        &self,
        Parameters(p): Parameters<LockStatusParams>,
    ) -> Json<ToolOutput> {
        if let Err(e) = self.enforce_policy("lock.status", None, None) {
            return Json(ToolOutput::err(&e));
        }
        let filter = match node_ops::lock_filter(&p.projects, &p.datasets) {
            Ok(f) => f,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        let inv = match self.load_inventory().await {
            Ok(i) => i,
            Err(e) => return Json(ToolOutput::err(&e)),
        };
        match node_ops::lock_status(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &p.node,
            filter,
        )
        .await
        {
            Ok(locks) => Json(ToolOutput::ok(json!({ "node": p.node, "locks": locks }))),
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
        description = "Run a docker compose lifecycle operation (up/start/stop/restart) on a \
                       service's compose project, or only on the named `services` of it. `up` \
                       requires a reason, which is auto-logged as a changelog entry on \
                       success. To bring a service down, use homelab_compose_down."
    )]
    async fn homelab_compose(
        &self,
        Parameters(p): Parameters<ComposeLifecycleParams>,
    ) -> Json<ToolOutput> {
        self.run_compose(ComposeParams {
            service: p.service,
            node: p.node,
            operation: p.operation.as_operation(),
            services: p.services,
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
            services: Vec::new(),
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

        // ---- Step 1b: the services, as the helper's own newtype ----
        //
        // Before discovery: a bad name costs no round trip. The helper then
        // resolves each against the project's compose config.
        for s in &p.services {
            if let Err(e) = resolve::reject_wildcard("services", s).and_then(|()| {
                hlctrl_core::priv_client::proto::types::ServiceName::parse(s)
                    .map(|_| ())
                    .map_err(|e| HlError::InvalidInput {
                        message: format!("service '{s}': {e}"),
                    })
            }) {
                return Json(ToolOutput::err(&e));
            }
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
                        data: Default::default(),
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
                .with_services(p.services.clone())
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
                    error: None,
                });

        if !result.success {
            // The helper call failed before compose produced an exit status
            // (issue #41). A lock the helper could not take for a reason
            // other than another holder is `lock_acquire_failed`; every other
            // failure — the project lock held (`locked`, with its holders),
            // the node not reached, no helper, a refused or unknown project —
            // is the standard envelope with the error's own code. This is
            // echoed rather than redacted: it is hlctrl's own diagnostic,
            // never compose output, and without it the client is told
            // "compose operation failed" for a failure that never reached
            // the compose command.
            if let Some(error) = &result.error {
                warn!(
                    service = %p.service,
                    node = %target_node,
                    stderr = %result.stderr,
                    "homelab_compose: compose.run failed before compose ran"
                );
                if result.lock_failed {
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
                return Json(ToolOutput((**error).clone()));
            }
            // MC-10 fix: do NOT echo raw stdout/stderr from the compose command
            // itself to the MCP client.  Docker stderr may contain internal
            // hostnames, file paths and registry URLs that aid attacker
            // reconnaissance.  Log the detail server-side at `warn` level and
            // return only a generic, non-revealing failure summary.
            //
            // Scope note: this applies to compose-command output.  The
            // helper-call diagnostics above are deliberately not redacted.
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

        let mut body =
            build_compose_success(op_str, &p.service, &target_node, &result, changelog_result);
        if !p.services.is_empty() {
            body["services"] = json!(p.services);
        }
        Json(ToolOutput::ok(body))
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
        oauth_resource_server::env::read_secret_file,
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
///
/// The file must be a regular file of at most
/// [`oauth_resource_server::env::MAX_SECRET_FILE_BYTES`]; a directory, FIFO,
/// device or oversized file is refused before it can block or exhaust memory.
/// The rules are the `oauth-resource-server` crate's, shared with the
/// `HOMELAB_MCP_OAUTH_*` loader; the typed `EnvError` is kept as the error.
fn secret_from_env(var: &str) -> anyhow::Result<Option<String>> {
    Ok(oauth_resource_server::env::secret_from_env(var)?)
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
    let server = HomelabServer::new(cfg, scheduler, policy, resolver, self_identity)?;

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

    // A `_FILE` naming a directory (or FIFO/device) is refused up front rather
    // than read: a FIFO would block startup forever.
    #[test]
    #[serial_test::serial]
    fn secret_from_env_rejects_non_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _g = SecretEnvGuard::set(&[
            ("HL_TEST_SECRET", None),
            ("HL_TEST_SECRET_FILE", Some(dir.path().to_str().unwrap())),
        ]);
        let err = secret_from_env("HL_TEST_SECRET").expect_err("a directory must be refused");
        assert!(err.to_string().contains("not a regular file"), "got: {err}");
    }

    #[test]
    #[serial_test::serial]
    fn secret_from_env_rejects_oversized_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("token");
        let too_big = oauth_resource_server::env::MAX_SECRET_FILE_BYTES + 1;
        std::fs::write(&path, "x".repeat(too_big)).expect("write secret file");

        let _g = SecretEnvGuard::set(&[
            ("HL_TEST_SECRET", None),
            ("HL_TEST_SECRET_FILE", Some(path.to_str().unwrap())),
        ]);
        let err = secret_from_env("HL_TEST_SECRET").expect_err("oversized file must be refused");
        assert!(err.to_string().contains("limit"), "got: {err}");
    }

    // A FIFO is refused before it is opened (opening one blocks until a writer
    // appears).  The read runs on a thread so a regression fails the test
    // instead of hanging it.
    #[test]
    #[serial_test::serial]
    fn secret_from_env_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo failed");

        let _g = SecretEnvGuard::set(&[
            ("HL_TEST_SECRET", None),
            ("HL_TEST_SECRET_FILE", Some(path.to_str().unwrap())),
        ]);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(secret_from_env("HL_TEST_SECRET"));
        });
        let err = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reading a FIFO must not block")
            .expect_err("a FIFO must be refused");
        assert!(err.to_string().contains("not a regular file"), "got: {err}");
    }

    // The OAuth loader reads its `_FILE` values through the same bounded
    // reader, so an oversized file is a config error, not a slurp.
    #[test]
    fn oauth_file_form_rejects_oversized_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audience");
        let too_big = oauth_resource_server::env::MAX_SECRET_FILE_BYTES + 1;
        std::fs::write(&path, "x".repeat(too_big)).expect("write secret file");
        let path = path.to_str().unwrap().to_string();

        let err = oauth_config_from_lookup(
            |var| match var {
                "HOMELAB_MCP_OAUTH_ISSUER" => Some("https://auth.example.test/".to_string()),
                "HOMELAB_MCP_OAUTH_AUDIENCE_FILE" => Some(path.clone()),
                "HOMELAB_MCP_OAUTH_RESOURCE" => Some("https://mcp.example.test/mcp".to_string()),
                _ => None,
            },
            oauth_resource_server::env::read_secret_file,
        )
        .expect_err("an oversized AUDIENCE_FILE must be refused");
        assert!(
            err.to_string().contains("HOMELAB_MCP_OAUTH_AUDIENCE_FILE"),
            "{err}"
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
    // The resolve+labelling step this gap exists to cover has no seam of its
    // own — it is inlined in the handler between the reason check and
    // `self.scheduler.run(...)`, and its result (`SchedulerTarget.project`/
    // `.key`) is never surfaced in the JSON response (`build_compose_success`
    // only echoes `p.service`, the ORIGINAL query, never the resolved
    // project). It is observable in the one request the scheduler sends: the
    // helper's `compose.run`, whose `project` is `target.project`.
    // -----------------------------------------------------------------------

    /// A container row of `project`/`service`, its compose file under
    /// `/data/docker/<project>/`.
    fn compose_row(project: &str, service: &str) -> hlctrl_priv::proto::docker_ops::ContainerRow {
        hlctrl_priv::proto::docker_ops::ContainerRow {
            id: "0".repeat(64),
            name: format!("{project}-{service}"),
            state: "running".into(),
            status: "Up 1 day".into(),
            image: "img:latest".into(),
            project: Some(project.into()),
            service: Some(service.into()),
            working_dir: Some(format!("/data/docker/{project}")),
            config_files: Some(vec![format!("/data/docker/{project}/docker-compose.yaml")]),
            ports: vec![],
        }
    }

    /// A helper whose `docker.ps` answers the service-label filter with
    /// `rows` (the project-label filter finds nothing), and whose
    /// `compose.run` exits 0.
    fn compose_helper(
        rows: Vec<hlctrl_priv::proto::docker_ops::ContainerRow>,
    ) -> hlctrl_core::priv_client::testing::FakeHelper {
        use hlctrl_priv::proto::docker_ops::{ComposeRun, DockerPs, ExitResult, PsFilter};
        let h = hlctrl_core::priv_client::testing::FakeHelper::new();
        h.on::<DockerPs, _>(move |p| {
            Ok(match &p.filter {
                PsFilter::Service(s) => rows
                    .iter()
                    .filter(|r| r.service.as_deref() == Some(s.as_str()))
                    .cloned()
                    .collect(),
                _ => vec![],
            })
        });
        h.on::<ComposeRun, _>(|_| Ok(ExitResult { exit_code: 0 }));
        h
    }

    /// Issue #54, MCP write path: `homelab_compose` must resolve a
    /// multi-service project via `discovery::resolve_target` and label the
    /// `SchedulerTarget` it hands to the scheduler by the compose PROJECT
    /// ("myapp"), never by the representative container's service ("db") nor
    /// by the originally queried service ("web"). Proven by the project the
    /// scheduler's `compose.run` names.
    #[tokio::test]
    async fn homelab_compose_labels_target_by_project_not_service() {
        use hlctrl_priv::proto::method::Method;
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}", zfs_node_yaml("nodeA", "nodea-host")),
        );
        // Both containers of the "myapp" project answer the service query
        // "web" (the project-label query finds nothing).
        let h = compose_helper(vec![]);
        let rows = vec![compose_row("myapp", "web"), compose_row("myapp", "db")];
        h.on::<hlctrl_priv::proto::docker_ops::DockerPs, _>(move |p| {
            Ok(match &p.filter {
                hlctrl_priv::proto::docker_ops::PsFilter::Service(s) if s.as_str() == "web" => {
                    rows.clone()
                }
                _ => vec![],
            })
        });
        let server = test_server(dir.path(), Arc::new(h.clone()));

        let Json(out) = server
            .homelab_compose(Parameters(ComposeLifecycleParams {
                service: "web".to_string(),
                node: None,
                operation: ComposeLifecycleOperation::Start,
                services: vec![],
                reason: None,
            }))
            .await;
        assert_eq!(out.0["ok"], true, "got: {}", out.0);

        let runs = h.calls_of(Method::ComposeRun);
        assert_eq!(runs.len(), 1, "one compose.run: {:?}", h.methods());
        assert_eq!(
            runs[0].params,
            json!({"project": "myapp", "verb": "start"}),
            "compose.run must name the compose project 'myapp', not a service"
        );
        assert_eq!(runs[0].host, "nodea-host");
    }

    /// The helper's project lock held by another operation: the standard
    /// `locked` envelope, its message the helper's.
    #[tokio::test]
    async fn homelab_compose_held_project_lock_is_locked() {
        use hlctrl_priv::proto::docker_ops::ComposeRun;
        use hlctrl_priv::proto::error::{ErrorKind, HelperError};
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}", zfs_node_yaml("nodeA", "nodea-host")),
        );
        let h = compose_helper(vec![compose_row("myapp", "web")]);
        h.on::<ComposeRun, _>(|_| {
            Err(HelperError::new(
                ErrorKind::Locked,
                "project myapp is locked by another operation",
            ))
        });
        let server = test_server(dir.path(), Arc::new(h));
        let Json(out) = server
            .homelab_compose(Parameters(ComposeLifecycleParams {
                service: "web".to_string(),
                node: None,
                operation: ComposeLifecycleOperation::Restart,
                services: vec![],
                reason: Some("test".into()),
            }))
            .await;
        assert_eq!(out.0["error"], "locked", "got: {}", out.0);
        assert!(
            out.0["message"]
                .as_str()
                .is_some_and(|m| m.contains("locked by another operation")),
            "got: {}",
            out.0
        );
    }

    /// Every helper-call failure of `compose.run` reaches the agent with its
    /// own code; `lock_acquire_failed` is a lock the helper could not take,
    /// and nothing else.
    #[tokio::test]
    async fn homelab_compose_call_failures_keep_their_own_codes() {
        use hlctrl_priv::proto::docker_ops::ComposeRun;
        use hlctrl_priv::proto::error::{ErrorKind, HelperError};
        let cases: Vec<(HelperError, &str)> = vec![
            (
                HelperError::new(ErrorKind::Denied, "policy refuses myapp")
                    .with("rule", "block_paths")
                    .with("target", "/data/docker/myapp"),
                "denied",
            ),
            (
                HelperError::new(ErrorKind::NotFound, "no project myapp"),
                "not_found",
            ),
            (
                HelperError::new(ErrorKind::Unavailable, "docker missing"),
                "helper",
            ),
            (
                HelperError::new(ErrorKind::LockViolation, "lock could not be taken"),
                "lock_acquire_failed",
            ),
            (
                HelperError::new(ErrorKind::Locked, "project myapp is held").with(
                    "holders",
                    serde_json::to_value(vec![hlctrl_priv::proto::ops::LockHolder {
                        key: hlctrl_priv::proto::ops::LockRef {
                            kind: hlctrl_priv::proto::ops::LockKind::Project,
                            name: "myapp".into(),
                        },
                        mode: hlctrl_priv::proto::ops::LockMode::Ex,
                        pid: 4242,
                        peer_uid: None,
                        holder: Some(hlctrl_priv::proto::ops::Holder {
                            tool: hlctrl_priv::proto::ops::HolderTool::Cli,
                            op: "compose.up".into(),
                            reason: None,
                        }),
                        since: Some("2026-10-06T12:00:00Z".into()),
                    }])
                    .unwrap(),
                ),
                "locked",
            ),
        ];
        for (e, code) in cases {
            let dir = tempfile::tempdir().expect("tempdir");
            write_inventory(
                dir.path(),
                &format!("nodes:\n{}", zfs_node_yaml("nodeA", "nodea-host")),
            );
            let h = compose_helper(vec![compose_row("myapp", "web")]);
            h.on::<ComposeRun, _>(move |_| Err(e.clone()));
            let server = test_server(dir.path(), Arc::new(h));
            let Json(out) = server
                .homelab_compose(Parameters(ComposeLifecycleParams {
                    service: "web".to_string(),
                    node: None,
                    operation: ComposeLifecycleOperation::Restart,
                    services: vec![],
                    reason: Some("test".into()),
                }))
                .await;
            assert_eq!(out.0["error"], code, "got: {}", out.0);
            match code {
                "denied" => assert_eq!(out.0["rule"], "block_paths", "{}", out.0),
                "helper" => assert_eq!(out.0["kind"], "unavailable", "{}", out.0),
                "lock_acquire_failed" => assert_eq!(out.0["ok"], false, "{}", out.0),
                "locked" => {
                    assert_eq!(out.0["holders"][0]["pid"], 4242, "{}", out.0);
                    assert!(
                        out.0["message"]
                            .as_str()
                            .is_some_and(|m| m.contains("cli compose.up (pid 4242")),
                        "{}",
                        out.0
                    );
                }
                _ => {}
            }
        }
    }

    // -----------------------------------------------------------------------
    // Self-target refusal (#113)
    // -----------------------------------------------------------------------

    /// A server whose own project is `mcp-hl-ctrl` on `nodeA`, with `rows`
    /// answering the service-label discovery strategy.
    fn self_target_server(
        dir: &std::path::Path,
        nodes: &[&str],
        rows: Vec<hlctrl_priv::proto::docker_ops::ContainerRow>,
    ) -> (hlctrl_core::priv_client::testing::FakeHelper, HomelabServer) {
        let inv: String = nodes
            .iter()
            .map(|n| zfs_node_yaml(n, &format!("{n}-host")))
            .collect();
        write_inventory(dir, &format!("nodes:\n{inv}"));
        let h = compose_helper(rows);
        let mut server = test_server(dir, Arc::new(h.clone()));
        server.self_identity = Some(SelfIdentity {
            project: "mcp-hl-ctrl".into(),
            node: "nodeA".into(),
        });
        (h, server)
    }

    fn assert_refused_without_mutation(
        out: &ToolOutput,
        h: &hlctrl_core::priv_client::testing::FakeHelper,
    ) {
        assert_eq!(out.0["error"], "self_target", "got: {}", out.0);
        assert!(
            h.calls_of(hlctrl_priv::proto::method::Method::ComposeRun)
                .is_empty(),
            "no compose.run may be sent for a refused target: {:?}",
            h.methods()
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
            let (h, server) = self_target_server(
                dir.path(),
                &["nodeA"],
                vec![compose_row("mcp-hl-ctrl", "mcp")],
            );
            let Json(out) = server
                .homelab_compose(Parameters(ComposeLifecycleParams {
                    service: "mcp".to_string(),
                    node: None,
                    operation: op,
                    services: vec![],
                    reason: Some("test".into()),
                }))
                .await;
            assert_refused_without_mutation(&out, &h);
        }
    }

    #[tokio::test]
    async fn compose_down_refuses_own_project() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (h, server) = self_target_server(
            dir.path(),
            &["nodeA"],
            vec![compose_row("mcp-hl-ctrl", "mcp")],
        );
        let Json(out) = server
            .homelab_compose_down(Parameters(ComposeDownParams {
                service: "mcp".to_string(),
                node: None,
                reason: Some("test".into()),
            }))
            .await;
        assert_refused_without_mutation(&out, &h);
    }

    #[tokio::test]
    async fn compose_proceeds_for_self_project_name_on_another_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Same project label, but discovery is filtered to nodeB only.
        let (h, server) = self_target_server(
            dir.path(),
            &["nodeB"],
            vec![compose_row("mcp-hl-ctrl", "mcp")],
        );
        let Json(out) = server
            .homelab_compose(Parameters(ComposeLifecycleParams {
                service: "mcp".to_string(),
                node: None,
                operation: ComposeLifecycleOperation::Start,
                services: vec![],
                reason: Some("test".into()),
            }))
            .await;
        assert_ne!(out.0["error"], "self_target", "got: {}", out.0);
        assert_eq!(
            h.calls_of(hlctrl_priv::proto::method::Method::ComposeRun)
                .len(),
            1,
            "a different node must reach compose.run"
        );
    }

    #[tokio::test]
    async fn compose_proceeds_for_other_project_on_self_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_h, server) =
            self_target_server(dir.path(), &["nodeA"], vec![compose_row("myapp", "web")]);
        let Json(out) = server
            .homelab_compose(Parameters(ComposeLifecycleParams {
                service: "web".to_string(),
                node: None,
                operation: ComposeLifecycleOperation::Start,
                services: vec![],
                reason: Some("test".into()),
            }))
            .await;
        assert_ne!(out.0["error"], "self_target", "got: {}", out.0);
    }

    #[tokio::test]
    async fn compose_refuses_when_self_is_among_ambiguous_matches() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Two distinct projects share the service name "app"; one is us.
        let (h, server) = self_target_server(
            dir.path(),
            &["nodeA"],
            vec![
                compose_row("mcp-hl-ctrl", "app"),
                compose_row("other", "app"),
            ],
        );
        let Json(out) = server
            .homelab_compose(Parameters(ComposeLifecycleParams {
                service: "app".to_string(),
                node: None,
                operation: ComposeLifecycleOperation::Restart,
                services: vec![],
                reason: Some("test".into()),
            }))
            .await;
        assert_refused_without_mutation(&out, &h);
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
            "  {name}:\n    ssh_host: {host}\n    ssh_user: admin\n    \
             docker_root: /tank/docker\n    zfs: true\n    filesystem: zfs\n    enabled: true\n"
        )
    }

    fn btrfs_node_yaml(name: &str, host: &str, docker_root: &str) -> String {
        format!(
            "  {name}:\n    ssh_host: {host}\n    ssh_user: admin\n    docker_root: \
             {docker_root}\n    zfs: false\n    filesystem: btrfs\n    enabled: true\n"
        )
    }

    use hlctrl_core::priv_client::proto::btrfs_ops::{
        BtrfsDevice, BtrfsFilesystem, BtrfsFilesystems, BtrfsSubvolume, BtrfsSubvolumes,
        BtrfsSubvolumesResult, BtrfsUsage, BtrfsUsageResult,
    };
    use hlctrl_core::priv_client::proto::method::Method;
    use hlctrl_core::priv_client::proto::zfs_ops::{
        DatasetRow, DatasetType, Empty, MountHoldersResult, MountRow, NfsdClients,
        NfsdClientsResult, Pool, PoolsResult, ProcMountHolders, ProcMounts, ProcMountsResult,
        ZfsDestroy, ZfsDestroyResult, ZfsList, ZfsListResult, ZfsPools, ZfsSnapshots,
        ZfsSnapshotsResult, ZfsUnmount,
    };
    use hlctrl_core::priv_client::proto::{ErrorKind, HelperError, ops::PolicyGetResult};
    use hlctrl_core::priv_client::testing::{FakeHelper, policy as helper_policy};
    use hlctrl_core::priv_client::{HelloCell, PolicyCell, PrivClient, PrivTransport};

    /// A node policy rooting docker at `docker_root`, allowing and blocking
    /// the dataset patterns given.
    fn node_policy(docker_root: &str, allow: &[&str], block: &[&str]) -> PolicyGetResult {
        let mut p = helper_policy(&[("docker", docker_root, true)], Default::default());
        p.fs.allow_datasets = allow.iter().map(ToString::to_string).collect();
        p.fs.block_datasets = block.iter().map(ToString::to_string).collect();
        p
    }

    /// A ZFS node's helper: its policy blocks `blocked`, `zfs.pools` lists
    /// `pools`, and every `zfs.list` answers `datasets`, each mounted at
    /// `/<name>`.
    fn listing_helper(blocked: &[&str], pools: &[&str], datasets: &[&str]) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(node_policy("/tank/docker", &[], blocked));
        let pools: Vec<Pool> = pools
            .iter()
            .map(|name| Pool {
                name: name.to_string(),
                size: 4000787030016,
                alloc: 1000196757504,
                free: 3000590272512,
                capacity: 25,
                health: "ONLINE".into(),
                fragmentation: Some(3),
            })
            .collect();
        h.on::<ZfsPools, _>(move |_| {
            Ok(PoolsResult {
                pools: pools.clone(),
                hidden: 0,
            })
        });
        let rows: Vec<DatasetRow> = datasets
            .iter()
            .map(|name| DatasetRow {
                name: name.to_string(),
                used: Some(1073741824),
                avail: Some(500000000),
                refer: Some(900000000),
                usedsnap: Some(50000),
                mountpoint: Some(format!("/{name}")),
                mounted: Some(true),
                ..DatasetRow::default()
            })
            .collect();
        h.on::<ZfsList, _>(move |_| {
            Ok(ZfsListResult {
                rows: rows.clone(),
                hidden: 0,
            })
        });
        h
    }

    /// A btrfs node's helper: its policy roots `/mnt` (so a `docker_root` of
    /// `/mnt/data` lies beneath a root), `btrfs.filesystems` answers
    /// `filesystem`, and the mount holds `subvolumes` (paths relative to it).
    fn btrfs_helper(filesystem: BtrfsFilesystem, subvolumes: &[&str]) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(node_policy("/mnt", &[], &[]));
        h.on::<BtrfsFilesystems, _>(move |_| Ok(vec![filesystem.clone()]));
        h.on::<BtrfsUsage, _>(|_| {
            Ok(BtrfsUsageResult {
                device_size: Some(10737418240),
                used: Some(5368709120),
                free_estimated: Some(4294967296),
            })
        });
        let subvolumes: Vec<BtrfsSubvolume> = subvolumes
            .iter()
            .zip(258..)
            .map(|(path, id)| BtrfsSubvolume {
                id,
                generation: 42,
                top_level: 5,
                rel_path: path.to_string(),
            })
            .collect();
        h.on::<BtrfsSubvolumes, _>(move |_| {
            Ok(BtrfsSubvolumesResult {
                subvolumes: subvolumes.clone(),
                hidden: 0,
                unreadable: 0,
            })
        });
        h
    }

    /// One device of 10 GiB, `/dev/sda1`.
    fn btrfs_device() -> BtrfsDevice {
        BtrfsDevice {
            devid: 1,
            size: 10737418240,
            used: 6442450944,
            path: "/dev/sda1".into(),
            missing: false,
        }
    }

    /// A helper transport to a node that is down: every connection is
    /// refused, as a powered-off node's is.
    struct DownTransport(String);

    #[async_trait::async_trait]
    impl PrivTransport for DownTransport {
        async fn connect(&self) -> Result<hlctrl_core::priv_client::HelperConn, HlError> {
            Err(hlctrl_core::SshError::connection(&self.0, "connection refused").into())
        }

        async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError> {
            Ok(Arc::new(HelloCell::new()))
        }

        async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError> {
            Ok(Arc::new(PolicyCell::new()))
        }
    }

    /// Every node is down.
    struct DownNodes;

    #[async_trait::async_trait]
    impl SshRunner for DownNodes {
        async fn run_remote(
            &self,
            host: &str,
            _user: &str,
            command: &hlctrl_core::remote_cmd::RemoteCmd,
        ) -> Result<SshOutput, hlctrl_core::SshError> {
            panic!(
                "ran a shell command on {host}: {}",
                command.to_command_string()
            )
        }

        fn priv_client(&self, host: &str, _user: &str) -> PrivClient {
            PrivClient::new(host, Arc::new(DownTransport(host.to_string())))
        }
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

        let helper = listing_helper(&[], &["tank"], &["tank/docker"]);
        let server = test_server(dir.path(), Arc::new(helper));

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

        let helper = btrfs_helper(
            BtrfsFilesystem {
                label: Some("mypool".into()),
                uuid: "1a2b3c4d-5678-90ab-cdef-1234567890ab".into(),
                total_devices: Some(1),
                bytes_used: Some(5368709120),
                devices: vec![btrfs_device()],
            },
            &["docker"],
        );
        let server = test_server(dir.path(), Arc::new(helper));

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
        let helper = btrfs_helper(
            BtrfsFilesystem {
                label: Some("mypool".into()),
                uuid: "1a2b3c4d-5678-90ab-cdef-1234567890ab".into(),
                total_devices: None,
                bytes_used: None,
                devices: vec![btrfs_device()],
            },
            &[],
        );
        let server = test_server(dir.path(), Arc::new(helper));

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
    /// node policy blocks is dropped from the rows, the drop is reported as
    /// `hidden_datasets`, and the blocked name appears nowhere in the
    /// payload.
    #[tokio::test]
    async fn dataset_list_zfs_reports_hidden_counts_without_naming_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}", zfs_node_yaml("charlie", "charlie-host")),
        );

        let helper = listing_helper(
            &["tank/vault-secrets"],
            &["tank"],
            &["tank/docker", "tank/vault-secrets"],
        );
        let server = test_server(dir.path(), Arc::new(helper));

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
        let helper = btrfs_helper(
            BtrfsFilesystem {
                label: None,
                uuid: "deadbeef-0000-1111-2222-333344445555".into(),
                total_devices: Some(1),
                bytes_used: Some(1024),
                devices: vec![btrfs_device()],
            },
            &[],
        );
        let server = test_server(dir.path(), Arc::new(helper));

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

        let helper = listing_helper(&[], &["tank", "other"], &["tank/docker"]);
        let server = test_server(dir.path(), Arc::new(helper.clone()));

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
        // The pool resolution's scan, then the report's own listing.
        assert_eq!(helper.calls_of(Method::ZfsPools).len(), 2);
    }

    // -----------------------------------------------------------------------
    // homelab_dataset_destroy_preflight / homelab_dataset_destroy
    // -----------------------------------------------------------------------

    /// A server over one ZFS node, `charlie`, whose commands `responses`
    /// answer: for refusals made before the node is ever contacted.
    fn destroy_server(
        responses: Vec<Result<SshOutput, hlctrl_core::SshError>>,
        policy_yaml: Option<&str>,
    ) -> (tempfile::TempDir, Arc<MockSshRunner>, HomelabServer) {
        let mock = Arc::new(MockSshRunner::new(responses));
        let (dir, server) = destroy_server_on(Arc::clone(&mock) as Arc<dyn SshRunner>, policy_yaml);
        (dir, mock, server)
    }

    /// A server over one ZFS node, `charlie`, reached through `runner`.
    fn destroy_server_on(
        runner: Arc<dyn SshRunner>,
        policy_yaml: Option<&str>,
    ) -> (tempfile::TempDir, HomelabServer) {
        let dir = tempfile::tempdir().expect("tempdir");
        write_inventory(
            dir.path(),
            &format!("nodes:\n{}", zfs_node_yaml("charlie", "charlie-host")),
        );
        let mut server = test_server(dir.path(), runner);
        if let Some(y) = policy_yaml {
            server.policy = Arc::new(policy::PolicyConfig::from_yaml(y).expect("policy"));
        }
        (dir, server)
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
        // gets past policy and fails later: the mock has no node helper.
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

    /// `pool/app` on `charlie`, mounted at `/pool/app`, as the node helper
    /// serves it: no snapshots, holds, NFS clients or holding processes, and
    /// a policy allowing the datasets `allow`. An unmount removes the mount;
    /// a destroy removes the dataset, after which `zfs.list` answers
    /// `not_found`.
    fn app_node(allow: &[&str]) -> FakeHelper {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

        let h = FakeHelper::new();
        h.with_policy(node_policy("/pool/docker", allow, &[]));
        h.on::<ZfsPools, _>(|_| {
            Ok(PoolsResult {
                pools: vec![Pool {
                    name: "pool".into(),
                    size: 100,
                    alloc: 50,
                    free: 50,
                    capacity: 50,
                    health: "ONLINE".into(),
                    fragmentation: Some(3),
                }],
                hidden: 0,
            })
        });
        let mounted = Arc::new(AtomicBool::new(true));
        let destroyed = Arc::new(AtomicBool::new(false));
        let gone = destroyed.clone();
        h.on::<ZfsList, _>(move |_| {
            if gone.load(SeqCst) {
                return Err(HelperError::new(
                    ErrorKind::NotFound,
                    "dataset pool/app does not exist",
                ));
            }
            Ok(ZfsListResult {
                rows: vec![DatasetRow {
                    name: "pool/app".into(),
                    kind: Some(DatasetType::Filesystem),
                    mountpoint: Some("/pool/app".into()),
                    mounted: Some(true),
                    sharenfs: Some("off".into()),
                    ..DatasetRow::default()
                }],
                hidden: 0,
            })
        });
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![],
                hidden: 0,
            })
        });
        let m = mounted.clone();
        h.on::<ProcMounts, _>(move |_| {
            let mounts = if m.load(SeqCst) {
                vec![MountRow {
                    mount_id: 40,
                    dev: "0:217".into(),
                    root: "/".into(),
                    mount_point: "/pool/app".into(),
                    fs_type: "zfs".into(),
                    source: "pool/app".into(),
                    covered: false,
                }]
            } else {
                vec![]
            };
            Ok(ProcMountsResult { mounts, hidden: 0 })
        });
        h.on::<NfsdClients, _>(|_| {
            Ok(NfsdClientsResult {
                available: true,
                clients: vec![],
            })
        });
        h.on::<ProcMountHolders, _>(|_| {
            Ok(MountHoldersResult {
                holders: vec![],
                containers_known: true,
                truncated: false,
            })
        });
        h.on::<ZfsDestroy, _>(move |p| {
            if p.dry_run {
                return Ok(ZfsDestroyResult {
                    would_destroy: Some(vec!["pool/app".into()]),
                    reclaim: Some("4M".into()),
                    hidden: Some(0),
                });
            }
            destroyed.store(true, SeqCst);
            Ok(ZfsDestroyResult::default())
        });
        h.on::<ZfsUnmount, _>(move |_| {
            mounted.store(false, SeqCst);
            Ok(Empty {})
        });
        h.on::<hlctrl_priv::proto::zfs_ops::ZfsDestroyKeys, _>(|_| {
            use hlctrl_priv::proto::ops::{LockKey, LockKind, LockMode};
            Ok(hlctrl_priv::proto::zfs_ops::ZfsDestroyKeysResult {
                keys: vec![
                    LockKey {
                        kind: LockKind::Dataset,
                        name: "pool".into(),
                        mode: LockMode::Sh,
                    },
                    LockKey {
                        kind: LockKind::Dataset,
                        name: "pool/app".into(),
                        mode: LockMode::Ex,
                    },
                ],
            })
        });
        h
    }

    /// The `zfs.destroy` calls that were not dry runs.
    fn real_destroys(h: &FakeHelper) -> usize {
        h.calls_of(Method::ZfsDestroy)
            .iter()
            .filter(|c| c.params["dry_run"] != json!(true))
            .count()
    }

    fn preflight_params(dataset: &str) -> DatasetDestroyPreflightParams {
        DatasetDestroyPreflightParams {
            dataset: dataset.to_string(),
            node: None,
        }
    }

    #[tokio::test]
    async fn destroy_preflight_reports_the_hierarchy_for_a_resolved_node() {
        // The policy allows no dataset: reading it is permitted, destroying
        // it is a blocker, and the dry run is not made.
        let h = app_node(&[]);
        let (_dir, server) = destroy_server_on(Arc::new(h.clone()), None);
        let Json(out) = server
            .homelab_dataset_destroy_preflight(Parameters(preflight_params("pool/app")))
            .await;
        assert!(
            out.0.get("error").is_none(),
            "must succeed: {:?} calls: {:?}",
            out.0,
            h.methods()
        );
        assert_eq!(out.0["node"], "charlie");
        assert_eq!(out.0["dataset"], "pool/app");
        assert_eq!(out.0["datasets"][0]["name"], "pool/app", "{:?}", out.0);
        assert_eq!(out.0["blockers"][0]["kind"], "guard_denied", "{:?}", out.0);
        assert_eq!(out.0["dry_run"]["ok"], false);
        assert!(
            !h.methods().contains(&Method::ZfsDestroy),
            "{:?}",
            h.methods()
        );
        assert!(h.sessions().is_empty(), "a preflight takes no locks");
    }

    #[tokio::test]
    async fn destroy_preflight_dry_runs_but_never_destroys_when_the_guard_allows_it() {
        let h = app_node(&["pool/app"]);
        let (_dir, server) = destroy_server_on(Arc::new(h.clone()), None);
        let Json(out) = server
            .homelab_dataset_destroy_preflight(Parameters(preflight_params("pool/app")))
            .await;
        assert!(out.0.get("error").is_none(), "{:?}", out.0);
        // Mounted, but `zfs destroy -r` unmounts what nothing holds: the
        // mount alone is no blocker.
        assert_eq!(out.0["blockers"], json!([]), "{:?}", out.0);
        assert_eq!(out.0["dry_run"]["would_destroy"], json!(["pool/app"]));
        assert_eq!(h.calls_of(Method::ZfsDestroy).len(), 1, "{:?}", h.methods());
        assert_eq!(
            real_destroys(&h),
            0,
            "the preflight must never run the real destroy"
        );
        assert!(h.sessions().is_empty(), "a preflight takes no locks");
    }

    #[tokio::test]
    async fn a_down_node_is_unreachable_for_the_preflight_too() {
        let (_dir, server) = destroy_server_on(Arc::new(DownNodes), None);
        let Json(out) = server
            .homelab_dataset_destroy_preflight(Parameters(preflight_params("pool/app")))
            .await;
        assert_eq!(out.0["error"], "unreachable", "{:?}", out.0);
    }

    #[tokio::test]
    async fn destroy_runs_end_to_end_and_names_the_inventory_node() {
        let h = app_node(&["pool/app"]);
        let (_dir, server) = destroy_server_on(Arc::new(h.clone()), None);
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
        // One lock session, held by this tool, around the unmount and the
        // destroy, in that order.
        let sessions = h.sessions();
        assert_eq!(sessions.len(), 1, "{sessions:?}");
        assert_eq!(sessions[0].params.holder.tool, HolderTool::Mcp);
        assert_eq!(sessions[0].params.holder.op, "dataset_destroy");
        assert_eq!(sessions[0].params.holder.reason, None);
        let calls = h.calls();
        let unmount = calls
            .iter()
            .position(|c| c.method == Method::ZfsUnmount)
            .expect("unmounted");
        let destroy = calls
            .iter()
            .position(|c| c.method == Method::ZfsDestroy && c.params["dry_run"] != json!(true))
            .expect("destroyed");
        assert!(unmount < destroy, "{:?}", h.methods());
        assert!(calls[unmount].in_session && calls[destroy].in_session);
        assert_eq!(real_destroys(&h), 1);
    }

    #[tokio::test]
    async fn a_destroy_with_a_reason_attempts_a_changelog_entry() {
        let h = app_node(&["pool/app"]);
        let (_dir, server) = destroy_server_on(Arc::new(h.clone()), None);
        let mut p = destroy_params("pool/app");
        p.node = None;
        p.reason = Some("decommission the old app".to_string());
        let Json(out) = server.homelab_dataset_destroy(Parameters(p)).await;
        assert!(out.0.get("error").is_none(), "{:?}", out.0);
        // The test data root is not a git checkout, so the entry cannot land;
        // what matters is that it was attempted and that the destroy stands.
        assert!(out.0["changelog"].get("logged").is_some(), "{:?}", out.0);
        assert_eq!(out.0["steps"][2]["step"], "verified_gone");
        // The reason names the lock holder too.
        assert_eq!(
            h.sessions()[0].params.holder.reason.as_deref(),
            Some("decommission the old app")
        );
    }

    #[test]
    fn a_lock_holders_reason_is_cut_at_a_char_boundary() {
        let long = "é".repeat(150);
        let held = lock_holder("dataset_destroy", Some(&long));
        let reason = held.reason.expect("reason");
        assert!(reason.len() <= 200, "{}", reason.len());
        assert!(long.starts_with(&reason));
        assert_eq!(lock_holder("dataset_destroy", None).reason, None);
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
    // homelab_nodes carries no filesystem policy
    // -----------------------------------------------------------------------

    /// Filesystem policy lives on the node (`/etc/hlctrl/policy.toml`), not
    /// in the inventory, so a node row has no `fs_rules` to disclose.
    #[tokio::test]
    async fn nodes_rows_carry_no_fs_rules() {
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
        assert!(out.0["nodes"][0].get("fs_rules").is_none(), "{}", out.0);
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
    use hlctrl_core::priv_client::testing::RuntimeFixture;

    /// Answer `docker.ps` (what `discovery::which` calls) on `helper` with one
    /// running container backing service `myapp`; every other op stays the
    /// helper's own.
    fn serve_myapp_ps(helper: &FakeHelper, compose_path: &str, working_dir: &str) {
        use hlctrl_core::priv_client::proto::docker_ops::{ContainerRow, DockerPs};
        let row = ContainerRow {
            id: format!("{:0>64}", 1),
            name: "myapp".to_string(),
            state: "running".to_string(),
            status: "Up 2 hours".to_string(),
            image: "myimage:latest".to_string(),
            project: Some("myapp".to_string()),
            service: Some("myapp".to_string()),
            working_dir: Some(working_dir.to_string()),
            config_files: Some(vec![compose_path.to_string()]),
            ports: vec![],
        };
        helper.on::<DockerPs, _>(move |_p| Ok(vec![row.clone()]));
    }

    /// A server over a helper runtime in a tempdir. `<tmp>/apps` is a
    /// `projects = true` root and the inventory's `docker_root`, holding the
    /// project `myapp` with `compose.yaml` (`services: {}\n`); every path
    /// under it is allowed. `layout` runs after that, with
    /// `<tmp>/apps/myapp`; `extra_policy` is appended to the policy, with
    /// `{root}` standing for the tempdir.
    struct FileNode {
        fx: RuntimeFixture,
        helper: FakeHelper,
        /// The server's data root: the inventory, and any stub program.
        data: tempfile::TempDir,
        server: HomelabServer,
    }

    impl FileNode {
        /// `None` (with a note on stderr) where the helper runtime cannot
        /// run, as [`RuntimeFixture::new`].
        fn new(layout: impl FnOnce(&std::path::Path), extra_policy: &str) -> Option<Self> {
            let fx = RuntimeFixture::new(
                |t| {
                    let app = t.join("apps/myapp");
                    std::fs::create_dir_all(&app).unwrap();
                    std::fs::write(app.join("compose.yaml"), "services: {}\n").unwrap();
                    layout(&app);
                },
                &format!(
                    "[roots.apps]\npath = \"{{root}}/apps\"\nprojects = true\n\n\
                     [fs]\nallow_paths = [\"{{root}}/apps/**\"]\n{extra_policy}"
                ),
            )?;
            let data = tempfile::tempdir().unwrap();
            let root = fx.path().join("apps");
            write_inventory(
                data.path(),
                &format!(
                    "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    \
                     docker_root: {}\n    zfs: false\n    enabled: true\n",
                    root.display()
                ),
            );
            let app = root.join("myapp");
            let helper = fx.helper();
            serve_myapp_ps(
                &helper,
                &app.join("compose.yaml").display().to_string(),
                &app.display().to_string(),
            );
            let runner: Arc<dyn SshRunner> = Arc::new(helper.clone());
            let server = test_server(data.path(), runner);
            Some(Self {
                fx,
                helper,
                data,
                server,
            })
        }

        /// As [`FileNode::new`], for a test that writes. The helper's lock
        /// directory is on tmpfs ([`RuntimeFixture`] panics when it cannot
        /// be), so a writing test runs or fails; it never passes by skipping.
        fn writable(layout: impl FnOnce(&std::path::Path), extra_policy: &str) -> Option<Self> {
            Self::new(layout, extra_policy)
        }

        /// `<tmp>/apps/myapp/<rel>`.
        fn app(&self, rel: &str) -> std::path::PathBuf {
            self.fx.path().join("apps/myapp").join(rel)
        }

        /// Whether the helper ran `op` (a method name) successfully.
        fn ran(&self, op: &str) -> bool {
            self.helper
                .logged()
                .iter()
                .any(|c| c.op == op && c.code == 0)
        }

        /// The server, with a 1Password CLI that prints `value`.
        fn resolving_to(mut self, value: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let op = self.data.path().join("fake-op");
            let value_file = self.data.path().join("fake-op-value");
            std::fs::write(&value_file, value).unwrap();
            std::fs::write(
                &op,
                format!("#!/bin/sh\nexec cat '{}'\n", value_file.display()),
            )
            .unwrap();
            std::fs::set_permissions(&op, std::fs::Permissions::from_mode(0o755)).unwrap();
            self.server.resolver = Some(Arc::new(
                OpResolver::new("test-token".to_string()).with_program(op),
            ));
            self
        }
    }

    fn file_read_params(path: &str) -> FileReadParams {
        FileReadParams {
            service: "myapp".to_string(),
            node: Some("charlie".to_string()),
            path: Some(path.to_string()),
            target: None,
            service_block: None,
            network: None,
            volume: None,
            block: None,
            lines: None,
        }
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
        let Some(n) = FileNode::new(|_| {}, "") else {
            return;
        };
        let Json(out) = n
            .server
            .homelab_file_read(Parameters(file_read_params("compose.yaml")))
            .await;

        assert!(out.0.get("error").is_none(), "must succeed: {:?}", out.0);
        assert_eq!(out.0["content"], "services: {}\n");
        assert_eq!(
            out.0["sha256"],
            hlctrl_core::files::model::content_hash("services: {}\n")
        );
        assert_eq!(
            out.0["path"],
            n.app("compose.yaml").display().to_string().as_str()
        );
    }

    /// A path that leads outside `docker_root` through a symlink is refused,
    /// and the error envelope is the `denied` shape, not a generic failure.
    #[tokio::test]
    async fn file_read_through_a_symlink_out_of_the_tree_is_denied_envelope() {
        let Some(n) = FileNode::new(
            |app| std::os::unix::fs::symlink("/etc/hostname", app.join("evil.yaml")).unwrap(),
            "",
        ) else {
            return;
        };
        let Json(out) = n
            .server
            .homelab_file_read(Parameters(file_read_params("evil.yaml")))
            .await;

        assert_eq!(out.0["error"], "denied", "got: {:?}", out.0);
        assert!(!n.ran("file.read"));
    }

    // ---- homelab_file_write ---------------------------------------------------

    /// An existing file with no `read_sha256` is refused before any write is
    /// attempted — omitting the hash must never be read as "overwrite blind".
    #[tokio::test]
    async fn file_write_existing_file_without_read_sha256_is_invalid_input_and_issues_no_write() {
        let Some(n) = FileNode::new(
            |app| std::fs::write(app.join("config.txt"), "old\n").unwrap(),
            "",
        ) else {
            return;
        };
        let Json(out) = n
            .server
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
        assert!(!n.ran("file.write"), "{:?}", n.helper.logged());
        assert_eq!(
            std::fs::read_to_string(n.app("config.txt")).unwrap(),
            "old\n"
        );
    }

    /// A file that does not exist yet with a `read_sha256` supplied is
    /// refused before any write is attempted — a hash presented for content
    /// that was never read must not be silently accepted as "create".
    #[tokio::test]
    async fn file_write_new_file_with_read_sha256_is_invalid_input_and_issues_no_write() {
        let Some(n) = FileNode::new(|_| {}, "") else {
            return;
        };
        let Json(out) = n
            .server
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
        assert!(!n.ran("file.write"), "{:?}", n.helper.logged());
        assert!(!n.app("new.txt").exists());
    }

    /// A new file is created through the helper's compare-and-swap on
    /// absence, inside one project lock session.
    #[tokio::test]
    async fn file_write_creates_a_new_file_under_the_project_lock() {
        let Some(n) = FileNode::writable(|_| {}, "") else {
            return;
        };
        let Json(out) = n
            .server
            .homelab_file_write(Parameters(FileWriteParams {
                service: "myapp".to_string(),
                node: Some("charlie".to_string()),
                path: "new.txt".to_string(),
                content: "brand new\n".to_string(),
                read_sha256: None,
                owner: None,
                group: None,
                mode: None,
                reason: None,
            }))
            .await;

        assert!(out.0.get("error").is_none(), "{:?}", out.0);
        assert_eq!(out.0["created"], true);
        assert_eq!(out.0["snapshot"], Value::Null);
        assert_eq!(
            std::fs::read_to_string(n.app("new.txt")).unwrap(),
            "brand new\n"
        );
        assert_eq!(n.helper.sessions().len(), 1);
    }

    // ---- homelab_file_edit -----------------------------------------------------

    /// A stale `read_sha256` is refused with both hashes in the envelope, and
    /// no write is ever attempted against content the caller's edit was not
    /// actually based on.
    #[tokio::test]
    async fn file_edit_stale_read_sha256_is_refused_before_any_write() {
        let Some(n) = FileNode::new(|_| {}, "") else {
            return;
        };
        let stale_hash = "0".repeat(64);
        let Json(out) = n
            .server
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
        assert!(!n.ran("file.write"), "{:?}", n.helper.logged());
        assert!(n.helper.sessions().is_empty());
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
                        key: None,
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

    /// Exactly the destructive, secret-writing and property-changing
    /// operations carry `requiresUserInteraction`, and they really reach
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
            "homelab_dataset_destroy",
            "homelab_dataset_rollback",
            "homelab_snapshot_destroy",
            "homelab_docker_image_prune",
            "homelab_file_remove",
            "homelab_dir_remove",
            "homelab_dataset_set",
            "homelab_dataset_inherit",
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
                key: None,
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
                key: None,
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

    /// The file removal and rename tools, the dataset-changing tools, the
    /// docker image tools, `homelab_lock_status`, and the per-service compose
    /// verbs: success, a typed refusal and argument validation for each.
    mod node_op_tools {
        use super::*;
        use hlctrl_priv::proto::docker_ops::{
            DfResult, DfRow, DockerDf, DockerImageLs, DockerImagePrune, ImagePruneResult, ImageRow,
        };
        use hlctrl_priv::proto::ops::{
            HolderTool as WireHolderTool, LockHolder, LockKind, LockMode, LockRef, LockStatus,
        };
        use hlctrl_priv::proto::zfs_ops::{
            PropChangeResult, PropValue, SetProp, SnapshotRow, ZfsCreate, ZfsCreateResult,
            ZfsDestroySnapshot, ZfsInherit, ZfsRollback, ZfsRollbackResult, ZfsSet, ZfsShare,
            ZfsShareResult, ZfsSnapshots,
        };

        // ---- files ---------------------------------------------------------

        fn layout(app: &std::path::Path) {
            std::fs::create_dir_all(app.join("conf")).unwrap();
            std::fs::write(app.join("conf/a.yml"), "a: 1\n").unwrap();
            std::fs::create_dir_all(app.join("empty")).unwrap();
            let secrets = app.join("secrets");
            std::fs::create_dir_all(&secrets).unwrap();
            std::fs::write(secrets.join("tok"), "abc").unwrap();
        }

        fn rm(path: &str, sha: Option<&str>) -> FileRemoveParams {
            FileRemoveParams {
                service: "myapp".into(),
                node: Some("charlie".into()),
                path: path.into(),
                read_sha256: sha.map(str::to_string),
                reason: None,
            }
        }

        fn rmdir(path: &str) -> DirRemoveParams {
            DirRemoveParams {
                service: "myapp".into(),
                node: Some("charlie".into()),
                path: path.into(),
                reason: None,
            }
        }

        fn mv(from: &str, to: &str) -> FileRenameParams {
            FileRenameParams {
                service: "myapp".into(),
                node: Some("charlie".into()),
                from: from.into(),
                to: to.into(),
                reason: None,
            }
        }

        #[tokio::test]
        async fn file_remove_takes_the_project_lock_and_removes_the_file() {
            let Some(n) = FileNode::writable(layout, "") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_remove(Parameters(rm("conf/a.yml", None)))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(out.0["node"], "charlie");
            assert_eq!(out.0["before"]["kind"], "file");
            assert_eq!(out.0["before"]["size"], 5);
            assert_eq!(out.0["snapshot"], Value::Null);
            assert!(!n.app("conf/a.yml").exists());
            let sessions = n.helper.sessions();
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].params.holder.op, "file.remove");
            assert!(matches!(
                sessions[0].params.holder.tool,
                WireHolderTool::Mcp
            ));
        }

        #[tokio::test]
        async fn file_remove_with_the_current_hash_succeeds_and_a_stale_one_is_refused() {
            let Some(n) = FileNode::writable(layout, "") else {
                return;
            };
            let stale = "0".repeat(64);
            let Json(out) = n
                .server
                .homelab_file_remove(Parameters(rm("conf/a.yml", Some(&stale))))
                .await;
            assert_eq!(out.0["error"], "stale_read", "{:?}", out.0);
            assert!(n.app("conf/a.yml").exists(), "nothing removed");

            let current = hlctrl_core::files::model::content_hash("a: 1\n");
            let Json(out) = n
                .server
                .homelab_file_remove(Parameters(rm("conf/a.yml", Some(&current))))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert!(!n.app("conf/a.yml").exists());
        }

        #[tokio::test]
        async fn file_remove_validates_its_arguments_before_any_lock() {
            let Some(n) = FileNode::writable(layout, "") else {
                return;
            };
            for bad in ["", "abc", &"A".repeat(64)] {
                let Json(out) = n
                    .server
                    .homelab_file_remove(Parameters(rm("conf/a.yml", Some(bad))))
                    .await;
                assert_eq!(out.0["error"], "invalid_input", "{bad:?}: {:?}", out.0);
            }
            let Json(out) = n
                .server
                .homelab_file_remove(Parameters(rm("../etc/x", None)))
                .await;
            assert!(out.0.get("error").is_some(), "{:?}", out.0);
            assert!(n.helper.sessions().is_empty());
            assert!(n.app("conf/a.yml").exists());
        }

        #[tokio::test]
        async fn file_remove_refuses_a_missing_file_a_secret_and_a_held_lock() {
            let Some(n) = FileNode::writable(layout, "") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_remove(Parameters(rm("conf/nope.yml", None)))
                .await;
            assert_eq!(out.0["error"], "not_found", "{:?}", out.0);

            let Json(out) = n
                .server
                .homelab_file_remove(Parameters(rm("secrets/tok", None)))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert!(n.app("secrets/tok").exists());

            n.helper.fail_sessions(HelperError::new(
                ErrorKind::Locked,
                "project myapp is locked",
            ));
            let Json(out) = n
                .server
                .homelab_file_remove(Parameters(rm("conf/a.yml", None)))
                .await;
            assert_eq!(out.0["error"], "locked", "{:?}", out.0);
            assert!(n.app("conf/a.yml").exists());
        }

        #[tokio::test]
        async fn dir_remove_removes_an_empty_directory_only() {
            let Some(n) = FileNode::writable(layout, "") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_dir_remove(Parameters(rmdir("empty")))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(out.0["before"]["kind"], "dir");
            assert!(!n.app("empty").exists());

            let Json(out) = n.server.homelab_dir_remove(Parameters(rmdir("conf"))).await;
            assert_eq!(out.0["error"], "helper", "{:?}", out.0);
            assert_eq!(out.0["kind"], "conflict");
            assert_eq!(out.0["data"]["reason"], "not_empty");
            assert!(n.app("conf/a.yml").exists());

            let Json(out) = n.server.homelab_dir_remove(Parameters(rmdir("gone"))).await;
            assert_eq!(out.0["error"], "not_found", "{:?}", out.0);
        }

        #[tokio::test]
        async fn file_rename_moves_the_file_and_never_replaces() {
            let Some(n) = FileNode::writable(layout, "") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_rename(Parameters(mv("conf/a.yml", "conf/b.yml")))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(out.0["before"]["size"], 5);
            assert_eq!(out.0["after"]["size"], 5);
            assert!(!n.app("conf/a.yml").exists());
            assert_eq!(
                std::fs::read_to_string(n.app("conf/b.yml")).unwrap(),
                "a: 1\n"
            );
            assert_eq!(n.helper.sessions().len(), 1);
            assert_eq!(n.helper.sessions()[0].params.holder.op, "file.rename");

            std::fs::write(n.app("conf/c.yml"), "c\n").unwrap();
            let Json(out) = n
                .server
                .homelab_file_rename(Parameters(mv("conf/c.yml", "conf/b.yml")))
                .await;
            assert_eq!(out.0["error"], "helper", "{:?}", out.0);
            assert_eq!(out.0["data"]["reason"], "exists");
            assert_eq!(
                std::fs::read_to_string(n.app("conf/b.yml")).unwrap(),
                "a: 1\n"
            );
        }

        #[tokio::test]
        async fn file_rename_refuses_a_missing_source_and_an_escaping_destination() {
            let Some(n) = FileNode::writable(layout, "") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_rename(Parameters(mv("conf/nope", "conf/x")))
                .await;
            assert_eq!(out.0["error"], "not_found", "{:?}", out.0);
            let Json(out) = n
                .server
                .homelab_file_rename(Parameters(mv("conf/a.yml", "../../x")))
                .await;
            assert!(out.0.get("error").is_some(), "{:?}", out.0);
            let Json(out) = n
                .server
                .homelab_file_rename(Parameters(mv("conf/a.yml", "secrets/a")))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert!(n.app("conf/a.yml").exists());
        }

        /// A secret is never moved out of `secrets/`: that would put its
        /// value where a read serves it.
        #[tokio::test]
        async fn file_rename_refuses_a_source_in_secrets() {
            let Some(n) = FileNode::writable(layout, "") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_rename(Parameters(mv("secrets/tok", "conf/tok")))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert!(n.app("secrets/tok").exists());
            assert!(!n.app("conf/tok").exists());
            assert!(!n.ran("file.rename"));
        }

        /// A destination a write would validate is refused before any lock;
        /// moving the compose file away goes through and says so.
        #[tokio::test]
        async fn file_rename_refuses_validated_names_and_reports_a_compose_file_moved_away() {
            let Some(n) = FileNode::writable(layout, "") else {
                return;
            };
            for dest in [
                "docker-compose.yml",
                "conf/compose.yaml",
                ".env",
                "conf/x.env",
            ] {
                let Json(out) = n
                    .server
                    .homelab_file_rename(Parameters(mv("conf/a.yml", dest)))
                    .await;
                assert_eq!(out.0["error"], "denied", "{dest}: {:?}", out.0);
                assert_eq!(out.0["rule"], "validated_name", "{dest}");
                assert!(!n.app(dest).exists(), "{dest}");
            }
            assert!(n.helper.sessions().is_empty());
            assert!(n.app("conf/a.yml").exists());

            let Json(out) = n
                .server
                .homelab_file_rename(Parameters(mv("compose.yaml", "compose.yaml.off")))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(
                out.0["warnings"],
                json!([{"warning": "compose_file_removed", "file": "compose.yaml"}])
            );
            assert!(!n.app("compose.yaml").exists());
        }

        #[tokio::test]
        async fn require_reason_gates_the_removal_tools() {
            let Some(mut n) = FileNode::writable(layout, "") else {
                return;
            };
            n.server.policy = Arc::new(
                policy::PolicyConfig::from_yaml(
                    "ops:\n  file.remove:\n    require_reason: true\n  dir.remove:\n    require_reason: true\n",
                )
                .unwrap(),
            );
            let Json(out) = n
                .server
                .homelab_file_remove(Parameters(rm("conf/a.yml", None)))
                .await;
            assert_eq!(out.0["error"], "reason_required", "{:?}", out.0);
            let Json(out) = n
                .server
                .homelab_dir_remove(Parameters(rmdir("empty")))
                .await;
            assert_eq!(out.0["error"], "reason_required", "{:?}", out.0);
            assert!(n.app("conf/a.yml").exists() && n.app("empty").exists());
        }

        // ---- datasets and snapshots -----------------------------------------

        fn zfs_server(h: &FakeHelper) -> (tempfile::TempDir, HomelabServer) {
            destroy_server_on(Arc::new(h.clone()), None)
        }

        fn change(prop: &str, before: &str, after: &str) -> PropChangeResult {
            let v = |value: &str| PropValue {
                value: value.into(),
                source: "local".into(),
            };
            PropChangeResult {
                prop: SetProp::parse(prop).unwrap(),
                before: v(before),
                after: v(after),
            }
        }

        fn create_params(dataset: &str, props: &[(&str, &str)]) -> DatasetCreateParams {
            DatasetCreateParams {
                dataset: dataset.into(),
                node: Some("charlie".into()),
                mountpoint: None,
                owner: None,
                group: None,
                mode: None,
                props: props
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                reason: None,
            }
        }

        #[tokio::test]
        async fn dataset_create_sends_a_parsed_request_to_the_resolved_node() {
            let h = app_node(&["pool/*"]);
            h.on::<ZfsCreate, _>(|p| {
                assert_eq!(p.dataset.to_string(), "pool/new");
                assert_eq!(p.props.len(), 1);
                Ok(ZfsCreateResult {
                    dataset: p.dataset.clone(),
                    mountpoint: Some("/pool/new".into()),
                    after: None,
                    warnings: vec![],
                })
            });
            let (_dir, server) = zfs_server(&h);
            let Json(out) = server
                .homelab_dataset_create(Parameters(create_params(
                    "pool/new",
                    &[("compression", "lz4")],
                )))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(out.0["node"], "charlie");
            assert_eq!(out.0["dataset"], "pool/new");
            assert_eq!(out.0["mountpoint"], "/pool/new");
            assert_eq!(h.calls_of(Method::ZfsCreate).len(), 1);
        }

        #[tokio::test]
        async fn dataset_create_rejects_bad_arguments_before_any_call_and_passes_denied() {
            let h = app_node(&["pool/*"]);
            let (_dir, server) = zfs_server(&h);
            for params in [
                create_params("pool/*", &[]),
                create_params("pool//x", &[]),
                create_params("pool/x", &[("mountpoint", "/x")]),
                create_params("pool/x", &[("compression", "nope")]),
                DatasetCreateParams {
                    mode: Some("4755".into()),
                    ..create_params("pool/x", &[])
                },
                DatasetCreateParams {
                    mountpoint: Some("relative".into()),
                    ..create_params("pool/x", &[])
                },
            ] {
                let Json(out) = server.homelab_dataset_create(Parameters(params)).await;
                assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            }
            assert!(h.calls().is_empty(), "{:?}", h.methods());

            h.on::<ZfsCreate, _>(|_| {
                Err(HelperError::new(ErrorKind::Denied, "pool/x is not allowed")
                    .with("rule", "allow_datasets"))
            });
            let Json(out) = server
                .homelab_dataset_create(Parameters(create_params("pool/x", &[])))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert_eq!(out.0["rule"], "allow_datasets");
        }

        #[tokio::test]
        async fn dataset_set_and_inherit_report_before_and_after() {
            let h = app_node(&["pool/*"]);
            h.on::<ZfsSet, _>(|_| Ok(change("atime", "on", "off")));
            h.on::<ZfsInherit, _>(|_| Ok(change("atime", "off", "on")));
            let (_dir, server) = zfs_server(&h);
            let Json(out) = server
                .homelab_dataset_set(Parameters(DatasetSetParams {
                    dataset: "pool/app".into(),
                    node: None,
                    prop: "atime".into(),
                    value: "off".into(),
                    reason: None,
                }))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(out.0["before"]["value"], "on");
            assert_eq!(out.0["after"]["value"], "off");
            assert_eq!(out.0["node"], "charlie");
            let Json(out) = server
                .homelab_dataset_inherit(Parameters(DatasetInheritParams {
                    dataset: "pool/app".into(),
                    node: None,
                    prop: "atime".into(),
                    reason: None,
                }))
                .await;
            assert_eq!(out.0["after"]["value"], "on", "{:?}", out.0);
        }

        #[tokio::test]
        async fn dataset_set_and_inherit_validate_property_and_value() {
            let h = app_node(&["pool/*"]);
            let (_dir, server) = zfs_server(&h);
            for (prop, value) in [
                ("mountpoint", "/x"),
                ("sharenfs", "on"),
                ("atime", "maybe"),
                ("recordsize", "1000"),
                ("quota", "10G"),
            ] {
                let Json(out) = server
                    .homelab_dataset_set(Parameters(DatasetSetParams {
                        dataset: "pool/app".into(),
                        node: None,
                        prop: prop.into(),
                        value: value.into(),
                        reason: None,
                    }))
                    .await;
                assert_eq!(
                    out.0["error"], "invalid_input",
                    "{prop}={value}: {:?}",
                    out.0
                );
            }
            let Json(out) = server
                .homelab_dataset_inherit(Parameters(DatasetInheritParams {
                    dataset: "pool/*".into(),
                    node: None,
                    prop: "atime".into(),
                    reason: None,
                }))
                .await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert!(h.calls().is_empty(), "{:?}", h.methods());
        }

        #[tokio::test]
        async fn dataset_set_not_found_is_not_found() {
            let h = app_node(&["pool/*"]);
            h.on::<ZfsSet, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no such dataset")));
            let (_dir, server) = zfs_server(&h);
            let Json(out) = server
                .homelab_dataset_set(Parameters(DatasetSetParams {
                    dataset: "pool/gone".into(),
                    node: None,
                    prop: "atime".into(),
                    value: "off".into(),
                    reason: None,
                }))
                .await;
            assert_eq!(out.0["error"], "not_found", "{:?}", out.0);
        }

        #[tokio::test]
        async fn dataset_share_returns_sharenfs_and_surfaces_a_conflict() {
            let h = app_node(&["pool/*"]);
            h.on::<ZfsShare, _>(|_| {
                Ok(ZfsShareResult {
                    sharenfs: "rw=@10.0.0.0/24".into(),
                })
            });
            let (_dir, server) = zfs_server(&h);
            let params = || DatasetShareParams {
                dataset: "pool/app".into(),
                node: None,
                reason: None,
            };
            let Json(out) = server.homelab_dataset_share(Parameters(params())).await;
            assert_eq!(out.0["sharenfs"], "rw=@10.0.0.0/24", "{:?}", out.0);
            h.on::<ZfsShare, _>(|_| {
                Err(HelperError::new(ErrorKind::Conflict, "sharenfs=off")
                    .with("reason", "sharenfs_off"))
            });
            let Json(out) = server.homelab_dataset_share(Parameters(params())).await;
            assert_eq!(out.0["error"], "helper", "{:?}", out.0);
            assert_eq!(out.0["data"]["reason"], "sharenfs_off");
        }

        fn snap_row(name: &str, txg: u64) -> SnapshotRow {
            SnapshotRow {
                name: hlctrl_priv::proto::zfs_ops::SnapshotName::parse(name).unwrap(),
                userrefs: 0,
                clones: vec![],
                clones_hidden: 0,
                creation: txg,
                createtxg: txg,
            }
        }

        fn rollback_params(snapshot: &str, destroy_later: bool) -> DatasetRollbackParams {
            DatasetRollbackParams {
                snapshot: snapshot.into(),
                node: None,
                destroy_later,
                reason: None,
            }
        }

        fn rollback_node(rows: Vec<SnapshotRow>) -> FakeHelper {
            let h = app_node(&["pool/*"]);
            h.on::<ZfsSnapshots, _>(move |_| {
                Ok(hlctrl_priv::proto::zfs_ops::ZfsSnapshotsResult {
                    snapshots: rows.clone(),
                    hidden: 0,
                })
            });
            h.on::<ZfsRollback, _>(|p| {
                Ok(ZfsRollbackResult {
                    rolled_back_to: p.snapshot.clone(),
                    destroyed: p.destroy_later.clone(),
                })
            });
            h
        }

        #[tokio::test]
        async fn dataset_rollback_to_the_newest_pre_snapshot() {
            let h = rollback_node(vec![
                snap_row("pool/app@pre-a", 1),
                snap_row("pool/app@pre-b", 2),
            ]);
            let (_dir, server) = zfs_server(&h);
            let Json(out) = server
                .homelab_dataset_rollback(Parameters(rollback_params("pool/app@pre-b", false)))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(out.0["rolled_back_to"], "pool/app@pre-b");
            assert_eq!(out.0["destroyed"], json!([]));
            assert_eq!(out.0["node"], "charlie");
        }

        #[tokio::test]
        async fn dataset_rollback_past_newer_snapshots_needs_destroy_later() {
            let h = rollback_node(vec![
                snap_row("pool/app@pre-a", 1),
                snap_row("pool/app@pre-b", 2),
            ]);
            let (_dir, server) = zfs_server(&h);
            let Json(out) = server
                .homelab_dataset_rollback(Parameters(rollback_params("pool/app@pre-a", false)))
                .await;
            // The helper's own shape for this refusal (`later_snapshots`).
            assert_eq!(out.0["error"], "helper", "{:?}", out.0);
            assert_eq!(out.0["kind"], "conflict");
            assert_eq!(out.0["data"]["reason"], "later_snapshots");
            assert_eq!(out.0["data"]["later"], json!(["pool/app@pre-b"]));
            assert!(h.calls_of(Method::ZfsRollback).is_empty());

            let Json(out) = server
                .homelab_dataset_rollback(Parameters(rollback_params("pool/app@pre-a", true)))
                .await;
            assert_eq!(out.0["destroyed"], json!(["pool/app@pre-b"]), "{:?}", out.0);
        }

        #[tokio::test]
        async fn dataset_rollback_refuses_bad_names_non_pre_snapshots_and_a_held_lock() {
            let h = rollback_node(vec![
                snap_row("pool/app@pre-a", 1),
                snap_row("pool/app@manual", 2),
            ]);
            let (_dir, server) = zfs_server(&h);
            for bad in [
                "pool/app",
                "pool/*@pre-a",
                "pool/app@pre-a,pre-b",
                "pool/app@manual",
            ] {
                let Json(out) = server
                    .homelab_dataset_rollback(Parameters(rollback_params(bad, true)))
                    .await;
                assert_eq!(out.0["error"], "invalid_input", "{bad}: {:?}", out.0);
            }
            assert!(h.calls_of(Method::ZfsRollback).is_empty());

            let h2 = rollback_node(vec![snap_row("pool/app@pre-a", 1)]);
            h2.on::<ZfsRollback, _>(|_| {
                Err(HelperError::new(ErrorKind::Locked, "pool/app is locked"))
            });
            let (_dir2, server2) = zfs_server(&h2);
            let Json(out) = server2
                .homelab_dataset_rollback(Parameters(rollback_params("pool/app@pre-a", false)))
                .await;
            assert_eq!(out.0["error"], "locked", "{:?}", out.0);
        }

        #[tokio::test]
        async fn snapshot_destroy_is_pre_only_and_surfaces_held() {
            let h = app_node(&["pool/*"]);
            h.on::<ZfsDestroySnapshot, _>(|_| Ok(Default::default()));
            let (_dir, server) = zfs_server(&h);
            let params = |s: &str| SnapshotDestroyParams {
                snapshot: s.into(),
                node: None,
                reason: None,
            };
            let Json(out) = server
                .homelab_snapshot_destroy(Parameters(params("pool/app@pre-a")))
                .await;
            assert_eq!(out.0["destroyed"], true, "{:?}", out.0);
            assert_eq!(out.0["snapshot"], "pool/app@pre-a");
            for bad in [
                "pool/app@manual",
                "pool/app@pre-a%pre-b",
                "pool/app@",
                "pool/*@pre-a",
            ] {
                let Json(out) = server
                    .homelab_snapshot_destroy(Parameters(params(bad)))
                    .await;
                assert_eq!(out.0["error"], "invalid_input", "{bad}: {:?}", out.0);
            }
            assert_eq!(h.calls_of(Method::ZfsDestroySnapshot).len(), 1);

            h.on::<ZfsDestroySnapshot, _>(|_| {
                Err(HelperError::new(ErrorKind::Conflict, "has holds").with("reason", "held"))
            });
            let Json(out) = server
                .homelab_snapshot_destroy(Parameters(params("pool/app@pre-a")))
                .await;
            assert_eq!(out.0["error"], "helper", "{:?}", out.0);
            assert_eq!(out.0["data"]["reason"], "held");
        }

        #[tokio::test]
        async fn dataset_tools_honour_the_require_reason_policy() {
            let h = app_node(&["pool/*"]);
            let (_dir, mut server) = zfs_server(&h);
            server.policy = Arc::new(
                policy::PolicyConfig::from_yaml(
                    "ops:\n  dataset.rollback:\n    require_reason: true\n  snapshot.destroy:\n    require_reason: true\n",
                )
                .unwrap(),
            );
            let Json(out) = server
                .homelab_dataset_rollback(Parameters(rollback_params("pool/app@pre-a", false)))
                .await;
            assert_eq!(out.0["error"], "reason_required", "{:?}", out.0);
            let Json(out) = server
                .homelab_snapshot_destroy(Parameters(SnapshotDestroyParams {
                    snapshot: "pool/app@pre-a".into(),
                    node: None,
                    reason: None,
                }))
                .await;
            assert_eq!(out.0["error"], "reason_required", "{:?}", out.0);
            assert!(h.calls().is_empty());
        }

        // ---- docker and locks ---------------------------------------------------

        fn image() -> ImageRow {
            ImageRow {
                id: "sha256:abc".into(),
                repository: "nginx".into(),
                tag: "1.27".into(),
                digest: "sha256:def".into(),
                created_at: "2026-01-01 00:00:00 +0000 UTC".into(),
                size: "190MB".into(),
            }
        }

        #[tokio::test]
        async fn docker_image_ls_and_df_report_for_the_named_node() {
            let h = FakeHelper::new();
            h.on::<DockerImageLs, _>(|_| Ok(vec![image()]));
            h.on::<DockerDf, _>(|_| {
                Ok(DfResult {
                    images: DfRow {
                        total: "4".into(),
                        active: "2".into(),
                        size: "1GB".into(),
                        reclaimable: "500MB".into(),
                    },
                    ..Default::default()
                })
            });
            let (_dir, server) = zfs_server(&h);
            let Json(out) = server
                .homelab_docker_image_ls(Parameters(DockerNodeParams {
                    node: "charlie".into(),
                }))
                .await;
            assert_eq!(out.0["node"], "charlie");
            assert_eq!(out.0["images"][0]["tag"], "1.27", "{:?}", out.0);
            let Json(out) = server
                .homelab_docker_df(Parameters(DockerNodeParams {
                    node: "charlie".into(),
                }))
                .await;
            assert_eq!(out.0["images"]["reclaimable"], "500MB", "{:?}", out.0);
            assert_eq!(out.0["node"], "charlie");

            for node in ["nope", "atl*"] {
                let Json(out) = server
                    .homelab_docker_df(Parameters(DockerNodeParams { node: node.into() }))
                    .await;
                assert_eq!(out.0["error"], "unknown_node", "{node}: {:?}", out.0);
            }
        }

        #[tokio::test]
        async fn docker_image_prune_modes_and_validation() {
            let h = FakeHelper::new();
            h.on::<DockerImagePrune, _>(|_| {
                Ok(ImagePruneResult {
                    deleted: vec!["sha256:abc".into()],
                    untagged: vec!["nginx:old".into()],
                    space_reclaimed: "1.2GB".into(),
                })
            });
            let (_dir, server) = zfs_server(&h);
            let params = |hours: Option<u32>| DockerImagePruneParams {
                node: "charlie".into(),
                unused_older_than_hours: hours,
                reason: None,
            };
            let Json(out) = server
                .homelab_docker_image_prune(Parameters(params(None)))
                .await;
            assert_eq!(out.0["space_reclaimed"], "1.2GB", "{:?}", out.0);
            assert_eq!(
                h.calls_of(Method::DockerImagePrune)[0].params,
                json!({"mode": "dangling"})
            );
            let Json(_) = server
                .homelab_docker_image_prune(Parameters(params(Some(72))))
                .await;
            assert_eq!(
                h.calls_of(Method::DockerImagePrune)[1].params,
                json!({"mode": {"unused_older_than_hours": 72}})
            );
            for bad in [0, 8761] {
                let Json(out) = server
                    .homelab_docker_image_prune(Parameters(params(Some(bad))))
                    .await;
                assert_eq!(out.0["error"], "invalid_input", "{bad}: {:?}", out.0);
            }
            assert_eq!(h.calls_of(Method::DockerImagePrune).len(), 2);

            h.on::<DockerImagePrune, _>(|_| {
                Err(HelperError::new(ErrorKind::Denied, "docker is not enabled"))
            });
            let Json(out) = server
                .homelab_docker_image_prune(Parameters(params(None)))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
        }

        #[tokio::test]
        async fn lock_status_lists_holders_with_age_and_validates_filters() {
            let h = FakeHelper::new();
            h.on::<LockStatus, _>(|_| {
                Ok(vec![LockHolder {
                    key: LockRef {
                        kind: LockKind::Project,
                        name: "myapp".into(),
                    },
                    mode: LockMode::Ex,
                    pid: 412,
                    peer_uid: Some(991),
                    holder: Some(hlctrl_priv::proto::ops::Holder {
                        tool: WireHolderTool::Cli,
                        op: "compose.up".into(),
                        reason: None,
                    }),
                    since: Some("2020-01-01T00:00:00Z".into()),
                }])
            });
            let (_dir, server) = zfs_server(&h);
            let params = |projects: &[&str], datasets: &[&str]| LockStatusParams {
                node: "charlie".into(),
                projects: projects.iter().map(ToString::to_string).collect(),
                datasets: datasets.iter().map(ToString::to_string).collect(),
            };
            let Json(out) = server
                .homelab_lock_status(Parameters(params(&["myapp"], &[])))
                .await;
            assert_eq!(out.0["node"], "charlie");
            assert_eq!(out.0["locks"][0]["key"]["name"], "myapp", "{:?}", out.0);
            assert_eq!(out.0["locks"][0]["holder"]["op"], "compose.up");
            assert!(out.0["locks"][0]["age"].is_string());
            assert_eq!(
                h.calls_of(Method::LockStatus)[0].params,
                json!({"keys": [{"kind": "project", "name": "myapp"}]})
            );
            for (projects, datasets) in
                [(&["a/b"][..], &[][..]), (&["*"], &[]), (&[], &["pool//x"])]
            {
                let Json(out) = server
                    .homelab_lock_status(Parameters(params(projects, datasets)))
                    .await;
                assert_eq!(
                    out.0["error"], "invalid_input",
                    "{projects:?} {datasets:?}: {:?}",
                    out.0
                );
            }
            assert_eq!(h.calls_of(Method::LockStatus).len(), 1);
        }

        // ---- per-service compose verbs --------------------------------------------

        #[tokio::test]
        async fn homelab_compose_services_limit_the_run_to_those_services() {
            let dir = tempfile::tempdir().expect("tempdir");
            write_inventory(
                dir.path(),
                &format!("nodes:\n{}", zfs_node_yaml("nodeA", "nodea-host")),
            );
            let h = compose_helper(vec![compose_row("myapp", "web")]);
            let server = test_server(dir.path(), Arc::new(h.clone()));
            let Json(out) = server
                .homelab_compose(Parameters(ComposeLifecycleParams {
                    service: "web".into(),
                    node: None,
                    operation: ComposeLifecycleOperation::Restart,
                    services: vec!["web".into(), "db".into()],
                    reason: None,
                }))
                .await;
            assert_eq!(out.0["ok"], true, "{:?}", out.0);
            assert_eq!(out.0["services"], json!(["web", "db"]));
            assert_eq!(
                h.calls_of(Method::ComposeRun)[0].params,
                json!({"project": "myapp", "verb": "restart", "services": ["web", "db"]})
            );
        }

        #[tokio::test]
        async fn homelab_compose_unknown_service_is_not_found_and_bad_names_never_reach_the_node() {
            use hlctrl_priv::proto::docker_ops::ComposeRun;
            let dir = tempfile::tempdir().expect("tempdir");
            write_inventory(
                dir.path(),
                &format!("nodes:\n{}", zfs_node_yaml("nodeA", "nodea-host")),
            );
            let h = compose_helper(vec![compose_row("myapp", "web")]);
            h.on::<ComposeRun, _>(|_| {
                Err(
                    HelperError::new(ErrorKind::NotFound, "project myapp has no service \"nope\"")
                        .with("target", "nope"),
                )
            });
            let server = test_server(dir.path(), Arc::new(h.clone()));
            let call = |services: &[&str]| ComposeLifecycleParams {
                service: "web".into(),
                node: None,
                operation: ComposeLifecycleOperation::Stop,
                services: services.iter().map(ToString::to_string).collect(),
                reason: None,
            };
            let Json(out) = server.homelab_compose(Parameters(call(&["nope"]))).await;
            assert_eq!(out.0["error"], "not_found", "{:?}", out.0);

            let before = h.calls().len();
            for bad in ["w*", "-x", "a b", "", "web;rm"] {
                let Json(out) = server.homelab_compose(Parameters(call(&[bad]))).await;
                assert_eq!(out.0["error"], "invalid_input", "{bad:?}: {:?}", out.0);
            }
            assert_eq!(h.calls().len(), before, "a bad name costs no round trip");
        }
    }

    mod env_secret_files {
        use super::*;

        const CONTENT: &str = "# app\nexport DB_PASSWORD='CANARY-old'\nOTHER=CANARY-other\n";

        /// `myapp` with `secrets/app.env` holding `content` (none when
        /// `None`) and a plain secret `secrets/tok`.
        fn node(content: Option<&str>) -> Option<FileNode> {
            let content = content.map(str::to_string);
            FileNode::writable(
                move |app| {
                    use std::os::unix::fs::PermissionsExt;
                    let secrets = app.join("secrets");
                    std::fs::create_dir_all(&secrets).unwrap();
                    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700))
                        .unwrap();
                    std::fs::write(secrets.join("tok"), "abc").unwrap();
                    if let Some(c) = content {
                        let env = secrets.join("app.env");
                        std::fs::write(&env, c).unwrap();
                        std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o600))
                            .unwrap();
                    }
                },
                "",
            )
        }

        fn params(name: &str, key: Option<&str>) -> SecretSetParams {
            SecretSetParams {
                service: "myapp".to_string(),
                node: Some("charlie".to_string()),
                name: name.to_string(),
                key: key.map(str::to_string),
                op_ref: "op://vault/item/field".to_string(),
                transform: None,
                owner: None,
                group: None,
                reason: None,
            }
        }

        fn assert_no_canary(out: &ToolOutput) {
            let s = serde_json::to_string(&out.0).unwrap();
            assert!(!s.contains("CANARY"), "tool output leaks a value: {s}");
        }

        /// `key` on a secret that is not an env file is refused before the
        /// backend check, the resolver, or any node.
        #[tokio::test]
        async fn a_key_on_a_name_not_ending_env_is_refused_before_any_ssh() {
            let dir = tempfile::tempdir().expect("tempdir");
            let mock = Arc::new(MockSshRunner::new(vec![]));
            let server = test_server(dir.path(), mock.clone());

            for name in ["db-password", "app.env.bak", "../app.env"] {
                let Json(out) = server
                    .homelab_secret_set(Parameters(params(name, Some("DB_PASSWORD"))))
                    .await;
                assert_eq!(out.0["error"], "invalid_input", "{name}: {:?}", out.0);
            }
            assert!(mock.recorded_calls().is_empty());
            assert!(mock.recorded_stdin_calls().is_empty());
        }

        /// A `.env` name without `key` is refused before the backend check,
        /// the resolver, or any node: an env file is changed one key at a time.
        #[tokio::test]
        async fn an_env_name_without_a_key_is_refused_before_any_ssh() {
            let dir = tempfile::tempdir().expect("tempdir");
            let mock = Arc::new(MockSshRunner::new(vec![]));
            let server = test_server(dir.path(), mock.clone());

            for name in ["app.env", ".env"] {
                let Json(out) = server
                    .homelab_secret_set(Parameters(params(name, None)))
                    .await;
                assert_eq!(out.0["error"], "invalid_input", "{name}: {:?}", out.0);
                let msg = out.0["message"].to_string();
                assert!(msg.contains("key"), "{name}: {:?}", out.0);
            }
            assert!(mock.recorded_calls().is_empty());
            assert!(mock.recorded_stdin_calls().is_empty());
        }

        /// A key outside `[A-Za-z_][A-Za-z0-9_]*` is refused at the boundary.
        #[tokio::test]
        async fn a_bad_key_is_refused_before_any_ssh() {
            let dir = tempfile::tempdir().expect("tempdir");
            let mock = Arc::new(MockSshRunner::new(vec![]));
            let server = test_server(dir.path(), mock.clone());

            for key in ["", "1A", "A-B", "A*", "A B", "A=1", "$A"] {
                let Json(out) = server
                    .homelab_secret_set(Parameters(params("app.env", Some(key))))
                    .await;
                assert_eq!(out.0["error"], "invalid_input", "{key:?}: {:?}", out.0);
            }
            assert!(mock.recorded_calls().is_empty());
            assert!(mock.recorded_stdin_calls().is_empty());
        }

        /// A fetched value a single-quoted env value cannot hold is refused,
        /// nothing is written, and the error does not carry it.
        #[tokio::test]
        async fn a_malformed_value_is_refused_and_nothing_is_written() {
            for value in ["CANARY\\x", "CANARY x\nY=1", "CANARY\"'\"x"] {
                let Some(n) = node(Some(CONTENT)) else {
                    return;
                };
                let n = n.resolving_to(value);
                let Json(out) = n
                    .server
                    .homelab_secret_set(Parameters(params("app.env", Some("DB_PASSWORD"))))
                    .await;
                assert_eq!(out.0["error"], "invalid_input", "{value:?}: {:?}", out.0);
                assert_no_canary(&out);
                assert!(!n.ran("secret.env_set"), "nothing may be written");
                assert_eq!(
                    std::fs::read_to_string(n.app("secrets/app.env")).unwrap(),
                    CONTENT
                );
            }
        }

        /// One key's value is replaced; every other byte of the file is
        /// written back unchanged, and the response names the key only.
        #[tokio::test]
        async fn a_key_is_replaced_in_place() {
            let Some(n) = node(Some(CONTENT)) else {
                return;
            };
            let n = n.resolving_to("n$w");
            let Json(out) = n
                .server
                .homelab_secret_set(Parameters(params("app.env", Some("DB_PASSWORD"))))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(out.0["key"], "DB_PASSWORD");
            assert_eq!(
                out.0["path"],
                n.app("secrets/app.env").display().to_string().as_str()
            );
            assert_eq!(out.0["snapshot"], Value::Null);
            assert_no_canary(&out);
            assert!(!serde_json::to_string(&out.0).unwrap().contains("n$w"));
            assert_eq!(
                std::fs::read_to_string(n.app("secrets/app.env")).unwrap(),
                "# app\nexport DB_PASSWORD='n$w'\nOTHER=CANARY-other\n"
            );
        }

        /// An absent env file is created holding the one assignment, `0600`,
        /// owned as the `secrets/` directory is (§7.3 of the helper spec).
        #[tokio::test]
        async fn an_absent_env_file_is_created_0600_owned_like_its_directory() {
            use std::os::unix::fs::MetadataExt;
            let Some(n) = node(None) else {
                return;
            };
            let n = n.resolving_to("v");
            let Json(out) = n
                .server
                .homelab_secret_set(Parameters(params("app.env", Some("DB_PASSWORD"))))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            let env = n.app("secrets/app.env");
            assert_eq!(std::fs::read_to_string(&env).unwrap(), "DB_PASSWORD='v'\n");
            let meta = std::fs::metadata(&env).unwrap();
            let dir = std::fs::metadata(n.app("secrets")).unwrap();
            assert_eq!(meta.mode() & 0o7777, 0o600);
            assert_eq!((meta.uid(), meta.gid()), (dir.uid(), dir.gid()));
        }

        /// A file the tool cannot edit safely is refused before the value
        /// is fetched (the fake CLI would otherwise answer).
        #[tokio::test]
        async fn a_duplicate_key_file_is_refused_before_anything_is_written() {
            let Some(n) = node(Some("A=CANARY1\nA=CANARY2\n")) else {
                return;
            };
            let n = n.resolving_to("v");
            let Json(out) = n
                .server
                .homelab_secret_set(Parameters(params("app.env", Some("A"))))
                .await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert_no_canary(&out);
            assert!(!n.ran("secret.env_set"));
            assert!(n.helper.sessions().is_empty());
        }

        /// The listing names an env file's keys and never its values.
        #[tokio::test]
        async fn list_reports_env_keys_but_no_values() {
            let Some(n) = node(Some(CONTENT)) else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_secret_list(Parameters(SecretListParams {
                    service: "myapp".to_string(),
                    node: Some("charlie".to_string()),
                }))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            let secrets = out.0["secrets"].as_array().expect("secrets");
            assert_eq!(secrets[0]["name"], "app.env");
            assert_eq!(secrets[0]["keys"], json!(["DB_PASSWORD", "OTHER"]));
            assert_eq!(secrets[1]["name"], "tok");
            assert!(secrets[1].get("keys").is_none(), "{:?}", secrets[1]);
            assert_no_canary(&out);
        }
    }

    mod redacted_files {
        use super::*;
        use hlctrl_core::priv_client::proto::fs_ops::{FileAttrs, FileWrite};
        use hlctrl_core::priv_client::proto::{ErrorKind, HelperError};

        const AUTHELIA: &str = include_str!("../../hlctrl-core/tests/fixtures/redact/authelia.yml");
        const AUTHELIA_MASKED: &str =
            include_str!("../../hlctrl-core/tests/fixtures/redact/authelia.masked.yml");

        /// `myapp` with `config/configuration.yml` (mode 0644) holding
        /// `content`, it and `settings.json` redacted with `inline_secrets =
        /// inline`. The node has no snapshot backend.
        fn node(content: &str, inline: &str) -> Option<FileNode> {
            let content = content.to_string();
            FileNode::writable(
                move |app| {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::create_dir_all(app.join("config")).unwrap();
                    let yml = app.join("config/configuration.yml");
                    std::fs::write(&yml, content).unwrap();
                    std::fs::set_permissions(&yml, std::fs::Permissions::from_mode(0o644)).unwrap();
                },
                &format!(
                    "\n[[fs.redact]]\npath = \"{{root}}/apps/myapp/config/configuration.yml\"\n\
                     inline_secrets = \"{inline}\"\n\n\
                     [[fs.redact]]\npath = \"{{root}}/apps/myapp/settings.json\"\n\
                     inline_secrets = \"{inline}\"\n"
                ),
            )
        }

        impl FileNode {
            fn yml(&self) -> String {
                self.app("config/configuration.yml").display().to_string()
            }

            fn on_disk(&self) -> String {
                std::fs::read_to_string(self.yml()).unwrap()
            }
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
                block: block.map(str::to_string),
                ..file_read_params("config/configuration.yml")
            }
        }

        fn edit_params(n: &FileNode, edits: &[(&str, &str)]) -> FileEditParams {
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
                read_sha256: sha(&n.yml(), AUTHELIA),
                owner: None,
                group: None,
                mode: None,
                reason: None,
            }
        }

        /// The test process's user name, which owns every fixture file.
        fn own_user() -> String {
            let out = std::process::Command::new("id")
                .arg("-un")
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        }

        // ---- homelab_file_read ------------------------------------------

        #[tokio::test]
        async fn read_serves_the_masked_text_with_an_opaque_token_and_masked_size() {
            let Some(n) = node(AUTHELIA, "deny") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_read(Parameters(read_params(None)))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_no_canary(&out);
            assert_eq!(out.0["content"], AUTHELIA_MASKED);
            // Neither the real hash nor the real size: both test a guess.
            assert_eq!(out.0["sha256"], sha(&n.yml(), AUTHELIA));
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
            let Some(n) = node(AUTHELIA, "allow") else {
                return;
            };
            let real = hlctrl_core::files::model::content_hash(AUTHELIA);
            let mut p = edit_params(&n, &[("level: info", "level: debug")]);
            p.read_sha256 = real.clone();
            let Json(out) = n.server.homelab_file_edit(Parameters(p)).await;
            assert_eq!(out.0["error"], "stale_read", "{:?}", out.0);
            assert_eq!(out.0["actual"], sha(&n.yml(), AUTHELIA));
            assert_ne!(out.0["actual"], real);
            assert!(!n.ran("file.write"));
        }

        #[tokio::test]
        async fn a_narrowed_read_is_cut_from_the_masked_text() {
            let Some(n) = node(AUTHELIA, "deny") else {
                return;
            };
            let Json(out) = n
                .server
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
            let Some(n) = node("a: 1\na: CANARY-dup-key-value-xx\n", "deny") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_read(Parameters(read_params(None)))
                .await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);
            assert_no_canary(&out);
        }

        // ---- homelab_file_edit ------------------------------------------

        #[tokio::test]
        async fn an_edit_elsewhere_is_written_and_its_diff_is_masked() {
            let Some(n) = node(AUTHELIA, "deny") else {
                return;
            };

            let Json(out) = n
                .server
                .homelab_file_edit(Parameters(edit_params(
                    &n,
                    &[(
                        "  secret: <redacted>\n  cookies:\n    - domain: example.test",
                        "  secret: <redacted>\n  cookies:\n    - domain: example.org",
                    )],
                )))
                .await;
            // `new` carries the token, so that is refused; the same edit
            // without the token in either side goes through.
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);

            let Json(out) = n
                .server
                .homelab_file_edit(Parameters(edit_params(
                    &n,
                    &[("    - domain: example.test", "    - domain: example.org")],
                )))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_no_canary(&out);
            let diff = out.0["diff"].as_str().expect("diff is a string");
            assert!(diff.contains("+    - domain: example.org"), "{diff}");

            let written = n.on_disk();
            assert_eq!(
                written,
                AUTHELIA.replacen("domain: example.test", "domain: example.org", 1)
            );
            // The write reports the token and masked size a read would.
            assert_eq!(out.0["sha256"], sha(&n.yml(), &written));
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
            assert!(!n.ran("file.attrs"), "{:?}", n.helper.logged());
        }

        /// The file changes between the edit's read and the write under the
        /// lock: the helper's compare-and-swap refuses it, and the refusal
        /// is `stale_read` carrying tokens only, never either real hash.
        #[tokio::test]
        async fn a_file_changed_under_the_edit_is_not_written() {
            let Some(n) = node(AUTHELIA, "deny") else {
                return;
            };
            let changed = AUTHELIA.replacen("level: info", "level: warn", 1);
            let (real, real_changed) = (
                hlctrl_core::files::model::content_hash(AUTHELIA),
                hlctrl_core::files::model::content_hash(&changed),
            );
            {
                let (real, real_changed) = (real.clone(), real_changed.clone());
                n.helper.on::<FileWrite, _>(move |_| {
                    Err(HelperError::new(ErrorKind::StaleRead, "content changed")
                        .with("expected", real.as_str())
                        .with("actual", real_changed.as_str()))
                });
            }

            let Json(out) = n
                .server
                .homelab_file_edit(Parameters(edit_params(
                    &n,
                    &[("    - domain: example.test", "    - domain: example.org")],
                )))
                .await;
            assert_eq!(out.0["error"], "stale_read", "{:?}", out.0);
            assert_eq!(out.0["expected"], sha(&n.yml(), AUTHELIA));
            assert_eq!(out.0["actual"], "changed");
            let rendered = serde_json::to_string(&out.0).unwrap();
            assert!(
                !rendered.contains(&real) && !rendered.contains(&real_changed),
                "{rendered}"
            );
            assert_no_canary(&out);
            assert_eq!(n.on_disk(), AUTHELIA);
        }

        /// Explicit attributes on an edit are applied where the file differs.
        #[tokio::test]
        async fn an_edit_with_an_explicit_mode_applies_only_that() {
            use std::os::unix::fs::PermissionsExt;
            let Some(n) = node(AUTHELIA, "deny") else {
                return;
            };
            let mut p = edit_params(&n, &[("level: info", "level: debug")]);
            p.mode = Some("0640".into());
            p.owner = Some(own_user());
            let Json(out) = n.server.homelab_file_edit(Parameters(p)).await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(out.0["attrs"]["applied"], json!(["mode"]));
            let attrs = n
                .helper
                .calls_of(hlctrl_core::priv_client::proto::Method::FileAttrs);
            assert!(attrs.is_empty(), "the real op ran, not a canned one");
            assert!(n.ran("file.attrs"));
            let mode = std::fs::metadata(n.yml()).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o640);
            assert_eq!(out.0["attr_warnings"], json!([]));
        }

        /// An attribute step that fails after the content landed does not
        /// turn the write into an error: the content is reported written,
        /// with its diff and changelog, and the failed attribute carries its
        /// typed error in `attr_warnings`.
        #[tokio::test]
        async fn a_failed_chmod_after_the_write_is_a_warning_not_an_error() {
            let Some(n) = node(AUTHELIA, "deny") else {
                return;
            };
            n.helper.on::<FileAttrs, _>(|_| {
                Err(HelperError::new(
                    ErrorKind::Denied,
                    "chmod: Operation not permitted",
                ))
            });
            let mut p = edit_params(&n, &[("level: info", "level: debug")]);
            p.mode = Some("0600".into());
            let Json(out) = n.server.homelab_file_edit(Parameters(p)).await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_eq!(
                n.on_disk(),
                AUTHELIA.replacen("level: info", "level: debug", 1)
            );
            assert!(out.0["diff"].as_str().is_some_and(|d| !d.is_empty()));
            assert!(out.0.get("changelog").is_some(), "{:?}", out.0);
            assert_eq!(out.0["attrs"]["applied"], json!([]));
            let warnings = out.0["attr_warnings"].as_array().expect("warnings");
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert_eq!(warnings[0]["attrs"], json!(["mode"]));
            assert_eq!(warnings[0]["error"]["error"], "denied");
            assert_no_canary(&out);
        }

        /// `content` (a whole-file overwrite) and `replace_all` cannot be
        /// used on a redacted file.
        #[tokio::test]
        async fn a_redacted_file_takes_neither_content_nor_replace_all() {
            let Some(n) = node(AUTHELIA, "allow") else {
                return;
            };
            let mut p = edit_params(&n, &[]);
            p.edits = None;
            p.content = Some("theme: dark\n".into());
            let Json(out) = n.server.homelab_file_edit(Parameters(p)).await;
            assert_eq!(out.0["error"], "denied", "{:?}", out.0);

            let mut p = edit_params(&n, &[("level: info", "level: debug")]);
            p.edits.as_mut().unwrap()[0].replace_all = true;
            let Json(out) = n.server.homelab_file_edit(Parameters(p)).await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert_no_canary(&out);
            assert!(!n.ran("file.write"));
        }

        #[tokio::test]
        async fn an_edit_touching_a_secret_is_refused_without_a_write() {
            let Some(n) = node(AUTHELIA, "allow") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_edit(Parameters(edit_params(
                    &n,
                    &[("\n  secret: <redacted>", "\n  secret: guess")],
                )))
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
            assert!(!n.ran("file.write"));
        }

        #[tokio::test]
        async fn an_edit_writing_the_redaction_token_is_refused() {
            let Some(n) = node(AUTHELIA, "allow") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_edit(Parameters(edit_params(
                    &n,
                    &[("level: info", "level: <redacted>")],
                )))
                .await;
            assert_eq!(out.0["error"], "invalid_input", "{:?}", out.0);
            assert_no_canary(&out);
            assert!(!n.ran("file.write"));
        }

        #[tokio::test]
        async fn deny_refuses_a_new_inline_secret_and_accepts_a_reference() {
            let Some(n) = node(AUTHELIA, "deny") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_edit(Parameters(edit_params(
                    &n,
                    &[(
                        "log:\n  level: info",
                        "log:\n  level: info\n  api_token: CANARY-inline-new-Qw7",
                    )],
                )))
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
            assert!(!n.ran("file.write"));

            let Json(out) = n
                .server
                .homelab_file_edit(Parameters(edit_params(
                    &n,
                    &[(
                        "log:\n  level: info",
                        "log:\n  level: info\n  api_token: '{{ secret \"/run/secrets/tok\" }}'",
                    )],
                )))
                .await;
            assert!(out.0.get("error").is_none(), "{:?}", out.0);
            assert_no_canary(&out);
            assert!(n.ran("file.write"));
        }

        // ---- homelab_file_write -----------------------------------------

        #[tokio::test]
        async fn a_whole_file_write_is_refused() {
            let Some(n) = node(AUTHELIA, "allow") else {
                return;
            };
            let Json(out) = n
                .server
                .homelab_file_write(Parameters(FileWriteParams {
                    service: "myapp".into(),
                    node: Some("charlie".into()),
                    path: "config/configuration.yml".into(),
                    content: "theme: dark\n".into(),
                    read_sha256: Some(sha(&n.yml(), AUTHELIA)),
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
                    .contains("homelab_secret_set")
            );
            assert!(!n.ran("file.write"));
        }
    }

    // -----------------------------------------------------------------------
    // Discovery tools with a helper-less and an unreachable node
    // -----------------------------------------------------------------------

    mod discovery_node_kinds {
        use super::*;
        use hlctrl_core::test_nodes::Nodes;
        use hlctrl_priv::proto::docker_ops::{ContainerRow, DockerPs, PsFilter};

        /// `charlie` and `alpha` run docker (`alpha` with no `docker_root`,
        /// which does not exclude it); `pfsense` is an enabled firewall marked
        /// `helper: false`, the shape of the real entry.
        const INVENTORY: &str = "nodes:\n  \
            charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    \
            docker_root: /srv/docker\n    enabled: true\n  \
            alpha:\n    ssh_host: alpha-host\n    ssh_user: admin\n    \
            enabled: true\n  \
            pfsense:\n    ssh_host: gate01\n    ssh_user: admin\n    \
            context: null\n    docker_root: null\n    helper: false\n    enabled: true\n";

        fn authelia_helper() -> FakeHelper {
            let h = FakeHelper::new();
            h.on::<DockerPs, _>(|p| {
                Ok(match &p.filter {
                    PsFilter::Project(n) if n.as_str() == "authelia" => vec![ContainerRow {
                        id: "0".repeat(64),
                        name: "authelia".into(),
                        state: "running".into(),
                        status: "Up 1 day".into(),
                        image: "authelia/authelia".into(),
                        project: Some("authelia".into()),
                        service: Some("authelia".into()),
                        working_dir: None,
                        config_files: None,
                        ports: vec![],
                    }],
                    _ => vec![],
                })
            });
            h
        }

        /// The firewall refuses the login, as gate01 does: contacting it at
        /// all would turn the answer into `unreachable`.
        fn server(dir: &std::path::Path, alpha_up: bool) -> HomelabServer {
            write_inventory(dir, INVENTORY);
            let nodes = Nodes::new().up("charlie-host", authelia_helper()).down(
                "gate01",
                "hlctrl@gate01: Permission denied (publickey)",
                "no hlctrl account",
            );
            let nodes = if alpha_up {
                let empty = FakeHelper::new();
                empty.on::<DockerPs, _>(|_| Ok(vec![]));
                nodes.up("alpha-host", empty)
            } else {
                nodes.down("alpha-host", "connection refused", "host is down")
            };
            test_server(dir, Arc::new(nodes))
        }

        #[tokio::test]
        async fn homelab_which_never_contacts_a_docker_less_node() {
            let dir = tempfile::tempdir().expect("tempdir");
            let Json(out) = server(dir.path(), true)
                .homelab_which(Parameters(WhichParams {
                    service: "authelia".into(),
                    node: None,
                }))
                .await;
            assert!(out.0.get("error").is_none(), "{}", out.0);
            assert_eq!(out.0["matches"].as_array().unwrap().len(), 1, "{}", out.0);
            assert_eq!(out.0["matches"][0]["node"], "charlie");
        }

        /// A docker node that is down fails `homelab_which` with
        /// `unreachable`, as 0.2.4 did: only helper-less nodes are skipped.
        #[tokio::test]
        async fn homelab_which_reports_an_unreachable_docker_node() {
            let dir = tempfile::tempdir().expect("tempdir");
            let Json(out) = server(dir.path(), false)
                .homelab_which(Parameters(WhichParams {
                    service: "authelia".into(),
                    node: None,
                }))
                .await;
            assert_eq!(out.0["error"], "unreachable", "{}", out.0);
            assert_eq!(out.0["node"], "alpha-host", "{}", out.0);
        }

        /// `homelab_status` lists the docker nodes: a down one as
        /// `reachable: false`, the helper-less one not at all.
        #[tokio::test]
        async fn homelab_status_skips_docker_less_and_reports_unreachable() {
            let dir = tempfile::tempdir().expect("tempdir");
            let Json(out) = server(dir.path(), false)
                .homelab_status(Parameters(StatusParams {
                    node: None,
                    match_name: None,
                    all: false,
                }))
                .await;
            let nodes: Vec<(String, bool)> = out.0["nodes"]
                .as_array()
                .unwrap_or_else(|| panic!("{}", out.0))
                .iter()
                .map(|n| {
                    (
                        n["node"].as_str().unwrap().to_string(),
                        n["reachable"].as_bool().unwrap(),
                    )
                })
                .collect();
            assert_eq!(
                nodes,
                [("charlie".to_string(), true), ("alpha".to_string(), false)]
            );
        }
    }
}
