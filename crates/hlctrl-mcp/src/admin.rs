//! The administration tools: grants (`homelab_grant_*`; list and show carry
//! the status reports grants made, `grant_report.rs`) and the audit log
//! (`homelab_audit_list`). A grant has an expiry or none; one without lasts
//! until it is revoked, and `homelab_grant_extend` refuses it (`no_expiry`).
//!
//! Each is served only to an operator principal holding
//! [`GRANT_SCOPE`](crate::principal::GRANT_SCOPE), and only when the state
//! directory is configured: `call_tool` refuses everyone else before the tool
//! runs, and each handler checks the scope again itself. Their bodies live
//! here; `main.rs` registers them.
//!
//! No tool returns token material except `homelab_grant_create`, which
//! returns the new grant's token exactly once.
//!
//! `homelab_grant_schema` serves the spec schema built from the validating
//! code (`grants::schema`), and `homelab_grant_validate` runs a create or
//! update draft through the same checks as the write, writing nothing. An
//! update takes a whole spec or a patch the server applies to the stored
//! spec (`GrantSpec::patched`); both go through `update_draft`, which the
//! preview shares.
//!
//! Once `homelab_grant_update` or `homelab_grant_revoke` has committed, the
//! grant's live MCP sessions are sent `notifications/tools/list_changed`
//! (`sessions.rs`); the answer says how many took it (`sessions_notified`).

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use hlctrl_core::HlError;
use hlctrl_core::discovery;
use hlctrl_core::fs::model::Backend;
use hlctrl_core::fs::path::DatasetName;
use hlctrl_core::fs::resolve;
use hlctrl_core::inventory::{Inventory, NodeEntry};
use hlctrl_core::priv_client::proto::docker_ops::{ContainerName, PsFilter};
use hlctrl_core::priv_client::proto::types::ProjectName;
use rmcp::schemars;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::audit::{self, AuditLog, AuditQuery};
use crate::grant_report::{REPORTS_SHOWN, report_err_json};
use crate::grants::{
    self, Grant, GrantError, GrantId, GrantLabel, GrantPatch, GrantSpec, GrantStatus, GrantStore,
    InvalidGrant, NewGrant, SpecHash, SpecRefusal, Target,
};
use crate::principal::{self, GRANT_SCOPE, Principal};
use crate::{HomelabServer, err_json};

/// Longest lifetime a grant may be created with, or extended to from now.
pub const MAX_TTL_MINUTES: u32 = 7 * 24 * 60;
/// Longest revocation reason.
const MAX_REASON_CHARS: usize = 512;

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantCreateParams {
    /// Human-readable label, 1-128 characters, no control character, no
    /// leading or trailing whitespace.
    pub label: String,
    /// The grant spec: `{"allow": [{"ops": ["compose.restart"], "target":
    /// {"type": "project", "node": "box4", "project": "jellyfin"}}],
    /// "approval": {"homelab_compose": "not_required"}}`. Target types:
    /// project, root (`{"type": "root", "node": "box4", "root": "docker"}`:
    /// every project in that `projects: true` policy root, as for a project
    /// target, projects created later included), container, path, dataset
    /// (`{"type": "dataset", "node": "box4", "prefix":
    /// "pool3/test/devbox-a"}`: that dataset and its descendants), node,
    /// global. `docker.exec` takes a container, project or root target
    /// only, never a node; `compose.oneshot` a project or root target only.
    /// Every name is exact and must exist now.
    pub spec: serde_json::Map<String, Value>,
    /// Lifetime in minutes, 1 to 10080 (7 days). Give exactly one of
    /// `ttl_minutes` and `no_expiry: true`.
    #[serde(default)]
    pub ttl_minutes: Option<u32>,
    /// `true`: the grant has no expiry and lasts until it is revoked. Give
    /// exactly one of `ttl_minutes` and `no_expiry: true`.
    #[serde(default)]
    pub no_expiry: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantUpdateParams {
    /// Grant id (`grt_` + 16 hex digits). The grant must be active.
    pub id: String,
    /// The new spec, replacing the whole current one (allow rules and
    /// approval map); validated, and checked to name only what exists now,
    /// exactly as for homelab_grant_create. Give exactly one of `spec` and
    /// `patch`.
    #[serde(default)]
    pub spec: Option<serde_json::Map<String, Value>>,
    /// A change to the stored spec, applied by the server: `{"remove_rules":
    /// [target], "add_rules": [{"ops": [...], "target": {...}}],
    /// "remove_approval": [tool], "set_approval": {tool: "required" |
    /// "not_required"}}`, every field optional, applied in that order.
    /// Removing a target no rule names, or an override the spec does not
    /// set, is refused. The patched spec is checked as a whole spec. Give
    /// exactly one of `spec` and `patch`.
    #[serde(default)]
    pub patch: Option<serde_json::Map<String, Value>>,
    /// The `spec_hash` of the spec being replaced, as homelab_grant_show or
    /// homelab_grant_list returned it (64 lowercase hex digits). The update
    /// is refused with `spec_changed` when the grant's spec is no longer
    /// that one. Required with `spec`; optional with `patch`, which is then
    /// applied to the spec the server reads and checked against its hash.
    #[serde(default)]
    pub expected_spec_hash: Option<String>,
}

/// `homelab_grant_schema` takes no argument.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantSchemaParams {}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantValidateParams {
    /// A grant id (`grt_` + 16 hex digits): preview an update of that grant
    /// (give `spec` or `patch`). Omitted: preview a create (give `spec`).
    #[serde(default)]
    pub id: Option<String>,
    /// A whole spec, as for homelab_grant_create or homelab_grant_update.
    #[serde(default)]
    pub spec: Option<serde_json::Map<String, Value>>,
    /// A patch of the grant's stored spec, as for homelab_grant_update
    /// (needs `id`).
    #[serde(default)]
    pub patch: Option<serde_json::Map<String, Value>>,
    /// Update preview only: refused with `spec_changed` unless the grant's
    /// spec still has this hash.
    #[serde(default)]
    pub expected_spec_hash: Option<String>,
    /// Create preview only: a label, checked as homelab_grant_create checks
    /// it.
    #[serde(default)]
    pub label: Option<String>,
    /// Create preview only: a lifetime, checked as homelab_grant_create
    /// checks it (with `no_expiry`) when either is given.
    #[serde(default)]
    pub ttl_minutes: Option<u32>,
    /// Create preview only: see `ttl_minutes`.
    #[serde(default)]
    pub no_expiry: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantListParams {
    /// Include expired and revoked grants (default false).
    #[serde(default)]
    pub include_inactive: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantShowParams {
    /// Grant id (`grt_` + 16 hex digits).
    pub id: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantRevokeParams {
    /// Grant id (`grt_` + 16 hex digits).
    pub id: String,
    /// Why the grant is revoked (optional), at most 512 characters.
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantExtendParams {
    /// Grant id (`grt_` + 16 hex digits).
    pub id: String,
    /// Minutes to add to the current expiry, at least 1. The new expiry may
    /// be at most 10080 minutes (7 days) from now. A grant without an expiry
    /// cannot be extended (`no_expiry`).
    pub by_minutes: u32,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditListParams {
    /// Only rows of this principal: an operator name (`oauth:<sub>`,
    /// `static-token`, `unauthenticated`), a grant label, or a grant id.
    /// Exact match.
    #[serde(default)]
    pub principal: Option<String>,
    /// Only rows of this tool (exact match), e.g. `homelab_compose` or
    /// `sandbox-agent/log`.
    #[serde(default)]
    pub tool: Option<String>,
    /// Only rows at or after this RFC 3339 instant.
    #[serde(default)]
    pub since: Option<String>,
    /// Only rows older than this row id: the previous page's
    /// `next_before_id`.
    #[serde(default)]
    pub before_id: Option<i64>,
    /// Page size, 1 to 500 (default 100).
    #[serde(default)]
    pub limit: Option<u32>,
}

// ---------------------------------------------------------------------------
// Error envelopes
// ---------------------------------------------------------------------------

pub(crate) fn invalid_input(message: impl Into<String>) -> Value {
    err_json(&HlError::InvalidInput {
        message: message.into(),
    })
}

/// `message` followed by each `source` in the chain.
pub(crate) fn chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(s) = cur {
        out.push_str(": ");
        out.push_str(&s.to_string());
        cur = s.source();
    }
    out
}

/// The envelope of a failed grant operation; the edge where a
/// [`GrantError`] becomes text.
fn grant_err_json(e: &GrantError) -> Value {
    match e {
        GrantError::Invalid(i) => invalid_grant_json(i.to_string(), i.code(), i.index()),
        GrantError::ExpiryNotLater { .. }
        | GrantError::TokenMalformed
        | GrantError::TokenUnknown => invalid_input(e.to_string()),
        GrantError::NotFound { id } => json!({
            "error": "not_found",
            "id": id,
            "message": e.to_string(),
        }),
        GrantError::Revoked { id } => json!({
            "error": "grant_inactive",
            "id": id,
            "status": "revoked",
            "message": e.to_string(),
        }),
        GrantError::Expired { id } => json!({
            "error": "grant_inactive",
            "id": id,
            "status": "expired",
            "message": e.to_string(),
        }),
        GrantError::NoExpiry { id } => json!({
            "error": "no_expiry",
            "id": id,
            "message": e.to_string(),
        }),
        GrantError::SpecChanged { id, current } => json!({
            "error": "spec_changed",
            "id": id,
            "current_spec_hash": current,
            "message": e.to_string(),
        }),
        GrantError::Corrupt { .. } | GrantError::Random(_) | GrantError::Store(_) => json!({
            "error": "state_store_failed",
            "message": chain(e),
        }),
    }
}

/// An `invalid_input` envelope for a refused spec, patch or grant argument:
/// `code` is the refusal's own ([`grants::REFUSAL_CODES`]), `index` the
/// rule or patch entry it names, if any.
fn invalid_grant_json(message: String, code: &str, index: Option<usize>) -> Value {
    let mut v = invalid_input(message);
    v["code"] = json!(code);
    if let Some(i) = index {
        v["index"] = json!(i);
    }
    v
}

/// The envelope of a refused `spec` (or `patch`, by `field`).
fn spec_err_json(field: &str, e: &SpecRefusal) -> Value {
    invalid_grant_json(format!("{field}: {e}"), e.code(), e.index())
}

/// A grant argument (label, id) its newtype refused.
fn arg_err_json(e: &InvalidGrant) -> Value {
    invalid_grant_json(e.to_string(), e.code(), e.index())
}

/// A whole spec being created or replaced, from the tool's `spec` argument.
fn parse_spec(spec: serde_json::Map<String, Value>) -> Result<GrantSpec, Value> {
    GrantSpec::parse(Value::Object(spec)).map_err(|e| spec_err_json("spec", &e))
}

/// `base` with the tool's `patch` argument applied: a patch that does not
/// deserialize or cannot apply is refused as `patch: …`, a patched spec the
/// spec checks refuse as `spec: …`, exactly as the same whole spec would be.
fn apply_patch(
    base: &GrantSpec,
    patch: serde_json::Map<String, Value>,
) -> Result<GrantSpec, Value> {
    let patch = GrantPatch::parse(Value::Object(patch))
        .map_err(|e| spec_err_json("patch", &SpecRefusal::Malformed(e)))?;
    base.patched(patch).map_err(|e| {
        let field = if e.is_patch_refusal() {
            "patch"
        } else {
            "spec"
        };
        spec_err_json(field, &SpecRefusal::Invalid(e))
    })
}

pub(crate) fn state_unavailable() -> Value {
    json!({
        "error": "state_unavailable",
        "message": "HOMELAB_MCP_STATE_DIR is not set; grants, grant reports and the audit log \
                    are disabled",
    })
}

/// A grant as the tools show it: its stored fields (never token material)
/// and its status now.
fn grant_json(g: &Grant, now: DateTime<Utc>) -> Value {
    let mut v = serde_json::to_value(g).unwrap_or_else(|_| json!({}));
    v["status"] = json!(g.status(now));
    v
}

fn parse_id(id: &str) -> Result<GrantId, Value> {
    GrantId::parse(id).map_err(|e| arg_err_json(&e))
}

/// What an update (or its preview) is asked to write: exactly one of a
/// whole spec and a patch.
enum SpecChange {
    Spec(serde_json::Map<String, Value>),
    Patch(serde_json::Map<String, Value>),
}

impl SpecChange {
    fn of(
        spec: Option<serde_json::Map<String, Value>>,
        patch: Option<serde_json::Map<String, Value>>,
    ) -> Result<Self, Value> {
        match (spec, patch) {
            (Some(s), None) => Ok(Self::Spec(s)),
            (None, Some(p)) => Ok(Self::Patch(p)),
            (Some(_), Some(_)) => Err(invalid_input("give either spec or patch, not both")),
            (None, None) => Err(invalid_input("give spec or patch")),
        }
    }
}

/// [`HomelabServer::update_draft`]'s answer: the grant as read, the spec to
/// write and the hash the write is conditional on.
struct UpdateDraft {
    base: Grant,
    spec: GrantSpec,
    expected: SpecHash,
}

fn ttl(minutes: u32, what: &str) -> Result<Duration, Value> {
    if minutes == 0 || minutes > MAX_TTL_MINUTES {
        return Err(invalid_input(format!(
            "{what} must be 1 to {MAX_TTL_MINUTES} minutes, got {minutes}"
        )));
    }
    Ok(Duration::minutes(i64::from(minutes)))
}

/// The lifetime `homelab_grant_create` was asked for: `Some` for
/// `ttl_minutes`, `None` for `no_expiry: true`. Exactly one must be given;
/// neither or both is refused rather than defaulted.
fn lifetime(ttl_minutes: Option<u32>, no_expiry: bool) -> Result<Option<Duration>, Value> {
    match (ttl_minutes, no_expiry) {
        (Some(m), false) => ttl(m, "ttl_minutes").map(Some),
        (None, true) => Ok(None),
        (Some(_), true) => Err(invalid_input(
            "give either ttl_minutes or no_expiry: true, not both",
        )),
        (None, false) => Err(invalid_input(
            "give ttl_minutes, or no_expiry: true for a grant that lasts until it is revoked",
        )),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

impl HomelabServer {
    /// The caller, when it is an operator holding [`GRANT_SCOPE`].
    fn admin_caller() -> Result<Principal, Value> {
        let p = Self::caller().map_err(|e| err_json(&e))?;
        if !p.has_scope(GRANT_SCOPE) {
            return Err(err_json(&HlError::denied(format!(
                "administration tools need an operator OAuth token with scope {GRANT_SCOPE}"
            ))));
        }
        Ok(p)
    }

    fn grant_store(&self) -> Result<GrantStore, Value> {
        self.store
            .as_ref()
            .map(|s| GrantStore::new(Arc::clone(s)))
            .ok_or_else(state_unavailable)
    }

    /// The audit log; `None` without a state directory. The configured log
    /// (its limits and the per-grant rate windows every call shares) when it
    /// is over this server's store; one with the default limits otherwise.
    pub(crate) fn audit_log(&self) -> Option<AuditLog> {
        let store = self.store.as_ref()?;
        match &self.audit {
            Some(log) if log.uses(store) => Some(log.clone()),
            _ => Some(AuditLog::new(Arc::clone(store))),
        }
    }

    /// Check that everything `spec` names exists now: each node in the
    /// inventory, each project and container on its node (asked of the
    /// node's helper, compared exactly), the root of a root rule (in the
    /// node's policy as its helper reports it, and a `projects: true` root),
    /// the project of a path rule, and the dataset a dataset rule is scoped
    /// to (listed by its ZFS node's helper under exactly that name). A path
    /// itself is not checked: it is matched against what each call resolves.
    async fn verify_grant_targets(&self, spec: &GrantSpec) -> Result<(), HlError> {
        let inv = self.load_inventory().await?;
        for rule in spec.rules() {
            match &rule.target {
                Target::Global {} => {}
                Target::Node { node } => {
                    known_node(&inv, node.as_str())?;
                }
                Target::Project { node, project } => {
                    self.project_exists(&inv, node.as_str(), project.as_str())
                        .await?;
                }
                Target::Root { node, root } => {
                    let entry = helper_node(&inv, node.as_str(), "root")?;
                    let policy = self
                        .runner
                        .priv_client(&entry.ssh_host, &self.cfg.deploy_user)
                        .policy()
                        .await?;
                    match policy.roots().get(root.root_name()) {
                        None => {
                            return Err(HlError::not_found(format!(
                                "policy root '{root}' not found on node {node}"
                            )));
                        }
                        Some(r) if !r.projects => {
                            return Err(HlError::InvalidInput {
                                message: format!(
                                    "policy root '{root}' on node {node} is not a projects root \
                                     (projects: true); a root rule needs one"
                                ),
                            });
                        }
                        Some(_) => {}
                    }
                }
                Target::Container { node, container } => {
                    let entry = helper_node(&inv, node.as_str(), "container")?;
                    let name = ContainerName::parse(container.as_str()).map_err(|e| {
                        HlError::InvalidInput {
                            message: format!("container '{container}': {e}"),
                        }
                    })?;
                    let rows = discovery::ps_on_node(
                        self.runner.as_ref(),
                        &entry.ssh_host,
                        &self.cfg.deploy_user,
                        PsFilter::Name(name),
                        true,
                    )
                    .await?;
                    if !rows.iter().any(|r| r.name == container.as_str()) {
                        return Err(HlError::not_found(format!(
                            "container '{container}' not found on node {node}"
                        )));
                    }
                }
                Target::Dataset { node, prefix } => {
                    let entry = helper_node(&inv, node.as_str(), "dataset")?;
                    if resolve::backend_for_node(entry) != Some(Backend::Zfs) {
                        return Err(HlError::InvalidInput {
                            message: format!(
                                "node {node} is not a ZFS node; a dataset rule needs one"
                            ),
                        });
                    }
                    let name =
                        DatasetName::parse(prefix.as_str()).map_err(|e| HlError::InvalidInput {
                            message: format!("dataset prefix '{prefix}': {e}"),
                        })?;
                    let mgr = resolve::zfs_manager_for(
                        entry,
                        &self.runner,
                        &self.cfg.deploy_user,
                        crate::principal::current_caller_role(),
                    )
                    .await?;
                    resolve::lookup_dataset(&mgr, node.as_str(), &name).await?;
                }
                Target::Path { node, project, .. } => match project {
                    Some(project) => {
                        self.project_exists(&inv, node.as_str(), project.as_str())
                            .await?;
                    }
                    None => {
                        known_node(&inv, node.as_str())?;
                    }
                },
            }
        }
        Ok(())
    }

    async fn project_exists(
        &self,
        inv: &Inventory,
        node: &str,
        project: &str,
    ) -> Result<(), HlError> {
        let entry = helper_node(inv, node, "project")?;
        let name = ProjectName::parse(project).map_err(|e| HlError::InvalidInput {
            message: format!("project '{project}': {e}"),
        })?;
        let rows = discovery::ps_on_node(
            self.runner.as_ref(),
            &entry.ssh_host,
            &self.cfg.deploy_user,
            PsFilter::Project(name),
            true,
        )
        .await?;
        if rows
            .iter()
            .any(|r| discovery::resolved_project(r) == project)
        {
            Ok(())
        } else {
            Err(HlError::not_found(format!(
                "compose project '{project}' not found on node {node}"
            )))
        }
    }

    pub(crate) async fn grant_create(&self, p: GrantCreateParams) -> Result<Value, Value> {
        let caller = Self::admin_caller()?;
        let grants = self.grant_store()?;
        let label = GrantLabel::parse(&p.label).map_err(|e| arg_err_json(&e))?;
        let spec = parse_spec(p.spec)?;
        let lifetime = lifetime(p.ttl_minutes, p.no_expiry)?;
        self.verify_grant_targets(&spec)
            .await
            .map_err(|e| err_json(&e))?;
        let minted = grants
            .create(NewGrant {
                label,
                spec,
                expires_at: lifetime.map(|l| Utc::now() + l),
                created_by: caller.audit_name(),
            })
            .await
            .map_err(|e| grant_err_json(&e))?;
        let g = &minted.grant;
        audit::note_allowed(
            "grant.create",
            json!({"type": "grant", "id": g.id, "label": g.label,
                       "spec": g.spec, "expires_at": g.expires_at}),
        );
        Ok(json!({
            "grant": grant_json(g, Utc::now()),
            "token": minted.token.expose(),
            "endpoint": principal::GRANT_PATH,
            "note": "the token is shown only in this response; it cannot be retrieved again",
        }))
    }

    pub(crate) async fn grant_list(&self, p: GrantListParams) -> Result<Value, Value> {
        Self::admin_caller()?;
        let grants = self.grant_store()?;
        let listing = grants
            .list(p.include_inactive)
            .await
            .map_err(|e| grant_err_json(&e))?;
        // A row that no longer reads as a grant is named, never a reason
        // to hide the rest.
        for c in &listing.corrupt {
            tracing::warn!(grant = %c.id, error = %c.error, "grant row is corrupt");
        }
        let corrupt: Vec<&str> = listing.corrupt.iter().map(|c| c.id.as_str()).collect();
        let mut latest = self
            .report_log()
            .ok_or_else(state_unavailable)?
            .latest()
            .await
            .map_err(|e| report_err_json(&e))?;
        let now = Utc::now();
        let shown: Vec<Value> = listing
            .grants
            .iter()
            .map(|g| {
                let mut v = grant_json(g, now);
                v["latest_report"] = json!(latest.remove(g.id.as_str()));
                v
            })
            .collect();
        Ok(json!({ "grants": shown, "corrupt": corrupt }))
    }

    pub(crate) async fn grant_show(&self, p: GrantShowParams) -> Result<Value, Value> {
        Self::admin_caller()?;
        let grants = self.grant_store()?;
        let id = parse_id(&p.id)?;
        let g = grants.show(&id).await.map_err(|e| grant_err_json(&e))?;
        let reports = self
            .report_log()
            .ok_or_else(state_unavailable)?
            .recent(&id, REPORTS_SHOWN)
            .await
            .map_err(|e| report_err_json(&e))?;
        let mut v = grant_json(&g, Utc::now());
        v["reports"] = json!(reports);
        Ok(json!({ "grant": v }))
    }

    pub(crate) async fn grant_revoke(&self, p: GrantRevokeParams) -> Result<Value, Value> {
        let caller = Self::admin_caller()?;
        let grants = self.grant_store()?;
        let id = parse_id(&p.id)?;
        if let Some(r) = &p.reason
            && (r.chars().count() > MAX_REASON_CHARS || r.chars().any(char::is_control))
        {
            return Err(invalid_input(
                "reason must be at most 512 characters with no control character",
            ));
        }
        let g = grants
            .revoke(&id, &caller.audit_name(), p.reason.as_deref())
            .await
            .map_err(|e| grant_err_json(&e))?;
        audit::note_allowed("grant.revoke", json!({"type": "grant", "id": g.id}));
        let notified = self.sessions.notify_and_forget(&g.id).await;
        Ok(json!({
            "grant": grant_json(&g, Utc::now()),
            "sessions_notified": notified.sent,
        }))
    }

    pub(crate) async fn grant_extend(&self, p: GrantExtendParams) -> Result<Value, Value> {
        Self::admin_caller()?;
        let grants = self.grant_store()?;
        let id = parse_id(&p.id)?;
        let by = ttl(p.by_minutes, "by_minutes")?;
        let current = grants.show(&id).await.map_err(|e| grant_err_json(&e))?;
        let inactive = match current.status(Utc::now()) {
            GrantStatus::Active => None,
            GrantStatus::Revoked => Some(GrantError::Revoked { id: id.clone() }),
            GrantStatus::Expired => Some(GrantError::Expired { id: id.clone() }),
        };
        if let Some(e) = inactive {
            return Err(grant_err_json(&e));
        }
        let Some(current_expiry) = current.expires_at else {
            return Err(grant_err_json(&GrantError::NoExpiry { id }));
        };
        let expires_at = current_expiry + by;
        let ceiling = Utc::now() + Duration::minutes(i64::from(MAX_TTL_MINUTES));
        if expires_at > ceiling {
            return Err(invalid_input(format!(
                "the new expiry {expires_at} is more than {MAX_TTL_MINUTES} minutes from now"
            )));
        }
        let g = grants
            .extend(&id, expires_at)
            .await
            .map_err(|e| grant_err_json(&e))?;
        audit::note_allowed(
            "grant.extend",
            json!({"type": "grant", "id": g.id, "expires_at": g.expires_at}),
        );
        Ok(json!({ "grant": grant_json(&g, Utc::now()) }))
    }

    pub(crate) async fn grant_update(&self, p: GrantUpdateParams) -> Result<Value, Value> {
        Self::admin_caller()?;
        let grants = self.grant_store()?;
        let id = parse_id(&p.id)?;
        let draft = self
            .update_draft(
                &grants,
                &id,
                SpecChange::of(p.spec, p.patch)?,
                p.expected_spec_hash.as_deref(),
                true,
            )
            .await?;
        let changed = grants
            .update(&id, draft.spec, &draft.expected)
            .await
            .map_err(|e| grant_err_json(&e))?;
        let (before, after) = (&changed.before, &changed.after);
        audit::note_allowed(
            "grant.update",
            json!({"type": "grant", "id": after.id,
                       "before": {"spec": before.spec, "spec_hash": before.spec_hash},
                       "after": {"spec": after.spec, "spec_hash": after.spec_hash}}),
        );
        let notified = self.sessions.notify_tools_changed(&after.id).await;
        Ok(json!({
            "grant": grant_json(after, Utc::now()),
            "sessions_notified": notified.sent,
        }))
    }

    /// The spec an update of grant `id` would write, and the hash the
    /// write is conditional on: the path `homelab_grant_update` and its
    /// preview (`homelab_grant_validate`) share, so the preview cannot
    /// disagree with the write. The grant must exist and be active, and
    /// `expected` (required with a whole spec when `require_expected`)
    /// must be its spec's hash; a patch is applied to the stored spec, and
    /// without `expected` the write is conditional on the hash of the spec
    /// it was applied to. The result is checked to name only what exists
    /// now.
    async fn update_draft(
        &self,
        grants: &GrantStore,
        id: &GrantId,
        change: SpecChange,
        expected: Option<&str>,
        require_expected: bool,
    ) -> Result<UpdateDraft, Value> {
        let expected = expected
            .map(|h| {
                SpecHash::parse(h).map_err(|e| {
                    invalid_grant_json(format!("expected_spec_hash: {e}"), e.code(), None)
                })
            })
            .transpose()?;
        if require_expected && expected.is_none() && matches!(change, SpecChange::Spec(_)) {
            return Err(invalid_input(
                "expected_spec_hash is required with spec: pass the spec_hash \
                 homelab_grant_show returned",
            ));
        }
        let base = grants.show(id).await.map_err(|e| grant_err_json(&e))?;
        let inactive = match base.status(grants.now_utc()) {
            GrantStatus::Active => None,
            GrantStatus::Revoked => Some(GrantError::Revoked { id: id.clone() }),
            GrantStatus::Expired => Some(GrantError::Expired { id: id.clone() }),
        };
        if let Some(e) = inactive {
            return Err(grant_err_json(&e));
        }
        if let Some(want) = &expected
            && want.as_str() != base.spec_hash
        {
            return Err(grant_err_json(&GrantError::SpecChanged {
                id: id.clone(),
                current: base.spec_hash.clone(),
            }));
        }
        let spec = match change {
            SpecChange::Spec(s) => parse_spec(s)?,
            SpecChange::Patch(p) => apply_patch(&base.spec, p)?,
        };
        self.verify_grant_targets(&spec)
            .await
            .map_err(|e| err_json(&e))?;
        let expected = match expected {
            Some(h) => h,
            None => SpecHash::parse(&base.spec_hash).map_err(|e| arg_err_json(&e))?,
        };
        Ok(UpdateDraft {
            base,
            spec,
            expected,
        })
    }

    /// The tools carrying the approval flag by default: the compiled-in
    /// `_meta` of the tool router, before any grant's overrides.
    fn default_flagged_tools() -> std::collections::BTreeSet<String> {
        Self::tool_router()
            .list_all()
            .into_iter()
            .filter(|t| {
                t.meta
                    .as_ref()
                    .and_then(|m| m.0.get(crate::REQUIRES_USER_INTERACTION))
                    == Some(&Value::Bool(true))
            })
            .map(|t| t.name.to_string())
            .collect()
    }

    pub(crate) async fn grant_schema(&self, _p: GrantSchemaParams) -> Result<Value, Value> {
        Self::admin_caller()?;
        let flagged = Self::default_flagged_tools();
        Ok(grants::schema(
            |tool| flagged.contains(tool),
            MAX_TTL_MINUTES,
        ))
    }

    /// A dry run of `homelab_grant_create` (no `id`) or
    /// `homelab_grant_update` (`id`): the same checks, nothing written. A
    /// draft those tools would refuse is answered `{"ok": false, "refusal":
    /// <the envelope they would answer, with its code>}`; one they would
    /// accept, with the spec they would store and what it changes. Only a
    /// call this tool cannot read (no draft, or arguments for the other
    /// mode) is an error.
    pub(crate) async fn grant_validate(&self, p: GrantValidateParams) -> Result<Value, Value> {
        Self::admin_caller()?;
        let grants = self.grant_store()?;
        let change = SpecChange::of(p.spec, p.patch)?;
        let outcome = match &p.id {
            None => {
                let SpecChange::Spec(spec) = change else {
                    return Err(invalid_input("patch needs the id of the grant it patches"));
                };
                if p.expected_spec_hash.is_some() {
                    return Err(invalid_input(
                        "expected_spec_hash is for an update preview: give id too",
                    ));
                }
                self.create_draft(spec, p.label.as_deref(), p.ttl_minutes, p.no_expiry)
                    .await
                    .map(|spec| (None, spec))
            }
            Some(id) => {
                if p.label.is_some() || p.ttl_minutes.is_some() || p.no_expiry {
                    return Err(invalid_input(
                        "label, ttl_minutes and no_expiry are for a create preview: an update \
                         keeps the grant's own",
                    ));
                }
                let id = parse_id(id)?;
                self.update_draft(&grants, &id, change, p.expected_spec_hash.as_deref(), true)
                    .await
                    .map(|d| (Some(d.base), d.spec))
            }
        };
        Ok(match outcome {
            Err(mut refusal) => {
                if refusal.get("code").is_none() {
                    refusal["code"] = refusal["error"].clone();
                }
                json!({"ok": false, "refusal": refusal})
            }
            Ok((base, spec)) => {
                let diff = grants::diff_specs(base.as_ref().map(|g| &g.spec), &spec);
                let flagged = Self::default_flagged_tools();
                let advertised =
                    grants::advertised_changes(base.as_ref().map(|g| &g.spec), &spec, |tool| {
                        flagged.contains(tool)
                    });
                let mut v = json!({
                    "ok": true,
                    "mode": if base.is_some() { "update" } else { "create" },
                    "spec": spec,
                    "spec_hash": spec.hash(),
                    "added": diff.added,
                    "removed": diff.removed,
                    "approval_changes": diff.approval_changes,
                    "rule_approval_changes": diff.rule_approval_changes,
                    "advertised_approval_changes": advertised,
                    "description": grants::describe(&spec),
                });
                if let Some(b) = &base {
                    v["base_spec_hash"] = json!(b.spec_hash);
                }
                v
            }
        })
    }

    /// The checks `homelab_grant_create` makes of a draft, in its order:
    /// the label (when given), the spec, the lifetime (when either part is
    /// given), and that every name exists now.
    async fn create_draft(
        &self,
        spec: serde_json::Map<String, Value>,
        label: Option<&str>,
        ttl_minutes: Option<u32>,
        no_expiry: bool,
    ) -> Result<GrantSpec, Value> {
        if let Some(l) = label {
            GrantLabel::parse(l).map_err(|e| arg_err_json(&e))?;
        }
        let spec = parse_spec(spec)?;
        if ttl_minutes.is_some() || no_expiry {
            lifetime(ttl_minutes, no_expiry)?;
        }
        self.verify_grant_targets(&spec)
            .await
            .map_err(|e| err_json(&e))?;
        Ok(spec)
    }

    pub(crate) async fn audit_list(&self, p: AuditListParams) -> Result<Value, Value> {
        Self::admin_caller()?;
        let log = self.audit_log().ok_or_else(state_unavailable)?;
        let since = match &p.since {
            Some(s) => Some(
                DateTime::parse_from_rfc3339(s)
                    .map_err(|e| invalid_input(format!("since {s:?}: {e}")))?
                    .with_timezone(&Utc),
            ),
            None => None,
        };
        let limit = p.limit.unwrap_or(audit::DEFAULT_PAGE);
        if limit == 0 || limit > audit::MAX_PAGE {
            return Err(invalid_input(format!(
                "limit must be 1 to {}, got {limit}",
                audit::MAX_PAGE
            )));
        }
        let page = log
            .list(AuditQuery {
                principal: p.principal,
                tool: p.tool,
                since,
                before_id: p.before_id,
                limit,
            })
            .await
            .map_err(|e| {
                json!({
                    "error": "state_store_failed",
                    "message": chain(&e),
                })
            })?;
        Ok(serde_json::to_value(page).unwrap_or_else(|_| json!({})))
    }
}

/// The inventory entry of `node`, by its exact name.
fn known_node<'a>(inv: &'a Inventory, node: &str) -> Result<&'a NodeEntry, HlError> {
    inv.get(node).ok_or_else(|| HlError::UnknownNode {
        node: node.to_string(),
    })
}

/// The entry of `node` when it is enabled and has a helper, so that its
/// containers can be listed; `what` names what was to be looked up there.
fn helper_node<'a>(inv: &'a Inventory, node: &str, what: &str) -> Result<&'a NodeEntry, HlError> {
    let entry = known_node(inv, node)?;
    if !entry.enabled || !entry.has_helper() {
        return Err(HlError::not_found(format!(
            "node {node} is disabled or has no helper, so no {what} can be found on it"
        )));
    }
    Ok(entry)
}
