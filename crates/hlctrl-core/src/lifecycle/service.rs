//! The service lifecycles: add one compose service to an existing project
//! (`homelab_service_create` / `hlctrl service-create`), and the analysis a
//! removal shares: what a service references ([`references`]).
//!
//! A create is plan-then-execute like the project lifecycles
//! ([`super`]): [`plan`] does every read and every refusal, [`run`] asks the
//! one approval and runs the journaled steps, each of which checks its own
//! end state first, so re-running the same call finishes a partial run.
//!
//! **The plan.** The project is located ([`load_project`]: its compose file,
//! as the caller resolves it for a write; the file parsed; the project's
//! render as the caller). The service is rendered by the scaffold's own
//! renderer ([`super::scaffold::render_service`]: names, image tag policy,
//! healthcheck, ports on the node's `lan_ip`) and added to the file
//! textually ([`crate::files::yaml_edit`]): comments and layout stay, only
//! block style is edited, and the result must parse to the original plus
//! exactly the service and the declarations asked for, or nothing is
//! written (`lifecycle:edit_by_hand`). The candidate file is then rendered
//! by the node's compose as the caller: a tenant is refused what its role
//! may not run (`bind_denied`) and an error finding of the compose
//! standards; the admin gets the standards findings as warnings and is
//! asked about the items no baseline holds (the server's triggers).
//!
//! **The steps**, in order: each `data` entry's storage (`data:<name>`: a
//! child dataset of the project's dataset on ZFS, which inherits the
//! project's properties, then its sanoid section `sanoid:<name>` from the
//! node's template; a subvolume on btrfs; a directory on a directory node,
//! on a ZFS project that is not a dataset, and for `storage: dir`), its
//! seeded files (`seed:<name>`, through the validated file write path), the
//! compose file (`compose`: the gated write, under the project lock, after
//! a `pre-` snapshot, compare-and-swap on what the plan read), `up` of the
//! service when `start`, and `verify` (the project renders the service; a
//! started one has a running container).
//!
//! **Idempotence.** A service the file already defines exactly as asked is
//! skipped, any other definition under the name is `lifecycle:service_exists`.
//! A data directory that exists as asked, holding nothing or only the files
//! this call seeds (with the same content), is skipped; one holding
//! anything else is `lifecycle:data_exists`.

use std::collections::{BTreeMap, BTreeSet};

use hlctrl_priv::proto::docker_ops::{ComposeVerb, PsFilter, RenderItem, StandardsSources};
use hlctrl_priv::proto::fs_ops::{
    DirCreate, DirCreateParams, DirList, DirListParams, PathResolve, PathResolveParams,
};
use hlctrl_priv::proto::role::{CallerKind, Role};
use hlctrl_priv::proto::types::{Kind, PathRef, ProjectName, RelPath, ServiceName};
use hlctrl_priv::proto::zfs_ops::{ZfsResolvePath, ZfsResolvePathParams};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use serde_yaml_ng::Value as Yaml;

use super::ctx::LifecycleCtx;
use super::judge::ApprovalAsk;
use super::scaffold::{Layout, MountSource, NET_INTERNET, ScaffoldService, VolumeEntry};
use super::storage::Storage;
use super::{Journal, LeftItem, Lifecycle, PlannedStep, Run, StepEnd};
use crate::error::{HlError, Result};
use crate::files::attrs::AttrRequest;
use crate::files::target::{FileSelector, ResolvedFile, resolve_file};
use crate::files::validate::RenderCheck;
use crate::files::yaml_edit::{self, Change, Doc, Form, Mismatch, check_layout, render, spaces};
use crate::fs::guard::Operation;
use crate::fs::path::DatasetName;
use crate::fs::zfs_mutate::CreateRequest;
use crate::standards::{BASE_PATH_VAR, NET_PREFIX, RP_PREFIX};

/// The changelog and lock-holder op of a create.
pub const CREATE_OP: &str = "service.create";

/// The most `data` entries, seeded files per entry, and bytes per seeded
/// file one create takes.
pub const DATA_MAX: usize = 16;
pub const SEED_FILES_MAX: usize = 32;
pub const SEED_BYTES_MAX: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// The request
// ---------------------------------------------------------------------------

/// How a `data` entry is kept.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DataStorage {
    /// A plain directory in the project directory.
    #[default]
    Dir,
    /// Its own dataset, a child of the project's (ZFS); a subvolume on
    /// btrfs; a plain directory on a directory node (the reply says so).
    Dataset,
}

/// A file seeded into a `data` entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SeedFile {
    /// Relative to the data directory (`app.ini`, `conf/app.ini`); no `..`.
    pub path: String,
    /// The text, validated as the file tools validate its kind (YAML, JSON,
    /// TOML, `.env`) before it is written.
    pub content: String,
}

/// One directory of the service's data: `<project dir>/<name>`, bound into
/// the service at `mount`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DataSpec {
    /// One level, `[a-z0-9][a-z0-9_-]*` (not `secrets`).
    pub name: String,
    /// `dir` (default) or `dataset`.
    #[serde(default)]
    pub storage: DataStorage,
    /// The absolute path in the container.
    pub mount: String,
    #[serde(default)]
    pub read_only: bool,
    /// ZFS properties beyond the inherited ones (`dataset` on ZFS only), as
    /// `homelab_project_create` takes them.
    #[serde(default)]
    pub props: BTreeMap<String, String>,
    /// Files written into it before the service starts.
    #[serde(default)]
    pub files: Vec<SeedFile>,
}

/// A network declared under the project's top-level `networks`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkDef {
    /// Its key and docker name (`[a-z0-9][a-z0-9_-]*`).
    pub name: String,
    /// `internal: true`: no route out.
    #[serde(default)]
    pub internal: bool,
    /// `external: true`: made outside the project (it must exist).
    #[serde(default)]
    pub external: bool,
}

/// A named volume declared under the project's top-level `volumes`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VolumeDef {
    /// Its key (`[a-z0-9][a-z0-9_-]*`).
    pub name: String,
    /// `external: true`: made outside the project.
    #[serde(default)]
    pub external: bool,
}

/// A service create.
#[derive(Debug, Clone, Default)]
pub struct ServiceCreateReq {
    pub node: String,
    pub project: String,
    pub service: ScaffoldService,
    pub networks: Vec<NetworkDef>,
    pub volumes: Vec<VolumeDef>,
    pub data: Vec<DataSpec>,
    /// `compose up` the service once written.
    pub start: bool,
}

/// The body of a service create as a file holds it (`hlctrl service-create
/// --file`): the tool's `service`, `networks`, `volumes`, `data` and
/// `start`, in YAML or JSON.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDef {
    pub service: ScaffoldService,
    #[serde(default)]
    pub networks: Vec<NetworkDef>,
    #[serde(default)]
    pub volumes: Vec<VolumeDef>,
    #[serde(default)]
    pub data: Vec<DataSpec>,
    #[serde(default)]
    pub start: bool,
}

impl ServiceDef {
    /// `text` as YAML (JSON is YAML).
    ///
    /// # Errors
    ///
    /// `InvalidInput` naming what did not parse.
    pub fn parse(text: &str) -> Result<Self> {
        serde_yaml_ng::from_str(text).map_err(|e| HlError::InvalidInput {
            message: format!("the service definition does not parse: {e}"),
        })
    }

    /// The request for `project` on `node`.
    pub fn into_req(self, node: String, project: String) -> ServiceCreateReq {
        ServiceCreateReq {
            node,
            project,
            service: self.service,
            networks: self.networks,
            volumes: self.volumes,
            data: self.data,
            start: self.start,
        }
    }
}

// ---------------------------------------------------------------------------
// The project as it stands
// ---------------------------------------------------------------------------

/// A project's render, with the files as written: what [`references`]
/// reads.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderedProject {
    /// The project directory, absolute.
    pub dir: String,
    /// `docker compose config` (cut to the standards' keys).
    pub render: Value,
    /// Each compose file: its absolute path, its text, and the
    /// `${PROJECT_BASE_PATH}` it resolves.
    pub files: Vec<(String, String, Option<String>)>,
}

impl RenderedProject {
    /// From a render's standards sources.
    pub fn from_sources(s: &StandardsSources) -> Self {
        Self {
            dir: s.project_dir.clone(),
            render: s.render.clone(),
            files: s
                .files
                .iter()
                .map(|f| (f.path.clone(), f.text.clone(), f.base_path.clone()))
                .collect(),
        }
    }

    /// The rendered services, by name.
    pub fn services(&self) -> BTreeMap<String, Value> {
        self.render
            .get("services")
            .and_then(Value::as_object)
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    }

    fn section(&self, key: &str) -> serde_json::Map<String, Value> {
        self.render
            .get(key)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    }

    /// The parsed raw files.
    fn raw(&self) -> Vec<Yaml> {
        self.files
            .iter()
            .filter_map(|(_, t, _)| serde_yaml_ng::from_str::<Yaml>(t).ok())
            .collect()
    }
}

/// A project located for a service lifecycle: its main compose file as the
/// caller resolves it for a write, what the file holds now, and the
/// project's render as the caller.
pub struct ProjectCompose {
    pub node: String,
    pub project: ProjectName,
    pub resolved: ResolvedFile,
    /// The file's content now: what a write is compare-and-swapped on.
    pub text: String,
    pub parsed: Yaml,
    /// The project directory, absolute, and as the helper names it.
    pub dir: String,
    pub dir_ref: PathRef,
    pub rendered: RenderedProject,
    /// The project's render as it stands, judged for the caller.
    pub check: RenderCheck,
}

fn invalid(m: impl Into<String>) -> HlError {
    HlError::InvalidInput { message: m.into() }
}

/// A `denied` refusal with rule `lifecycle:<reason>`.
pub fn refusal(reason: &str, message: String) -> HlError {
    let mut data = crate::error::ErrorData::new();
    data.insert("rule".into(), format!("lifecycle:{reason}").into());
    data.insert("reason".into(), reason.into());
    HlError::Denied { message, data }
}

/// The refusal of a compose file the editor does not handle: edit it by
/// hand (rule `lifecycle:edit_by_hand`).
pub fn edit_by_hand(file: &str, why: impl std::fmt::Display) -> HlError {
    refusal(
        "edit_by_hand",
        format!(
            "{file} cannot be edited by this tool: {why}; edit it by hand (homelab_file_edit), \
             then re-run"
        ),
    )
}

/// The node `project` is on: `node` when given, else the one node
/// discovery finds it on.
///
/// # Errors
///
/// `not_found`, `ambiguous` (several nodes), the transport's.
pub async fn locate_node(
    ctx: &LifecycleCtx<'_>,
    project: &str,
    node: Option<&str>,
) -> Result<String> {
    if let Some(n) = node {
        ctx.entry(n)?;
        return Ok(n.to_string());
    }
    let found = crate::discovery::which_with(
        ctx.runner.as_ref(),
        ctx.inv,
        ctx.cfg,
        project,
        None,
        crate::discovery::NameMatch::Exact,
    )
    .await?;
    let m = crate::discovery::resolve_target(
        found
            .matches
            .into_iter()
            .filter(|m| m.project == project)
            .collect(),
        None,
    )?;
    Ok(m.node)
}

/// Parse `text` for an edit: anchors, aliases, several documents and tabs
/// are refused ("edit by hand").
fn parse_for_edit(path: &str, text: &str) -> Result<Yaml> {
    if let Some(at) = hlctrl_priv::yaml_guard::find_anchor_or_alias(text) {
        return Err(edit_by_hand(path, at));
    }
    check_layout(&Doc::new(text)).map_err(|why| edit_by_hand(path, why))?;
    serde_yaml_ng::from_str(text)
        .map_err(|e| edit_by_hand(path, format!("it does not parse ({e})")))
}

/// Locate `project` on `node` for a service lifecycle: its compose file
/// (resolved for a write as the caller), read and parsed, and the project
/// rendered as the caller.
///
/// # Errors
///
/// `not_found`, the resolution's refusals, `validation_failed` (the project
/// does not render), `lifecycle:edit_by_hand`.
pub async fn load_project(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    project: &str,
) -> Result<ProjectCompose> {
    let project = ProjectName::parse(project).map_err(|e| invalid(e.to_string()))?;
    let resolved = resolve_file(
        ctx.runner.as_ref(),
        ctx.inv,
        ctx.cfg,
        ctx.caller.clone(),
        project.as_str(),
        Some(node),
        &FileSelector::Compose,
        Operation::Mutate,
    )
    .await?;
    if resolved.project.as_ref() != Some(&project) {
        return Err(HlError::NotFound {
            message: format!(
                "{project} on {node} resolved to project {:?}; name the project itself",
                resolved.project.as_ref().map(ProjectName::as_str)
            ),
            data: Default::default(),
        });
    }
    let dir_ref = resolved.dir_ref.clone().ok_or_else(|| HlError::NotFound {
        message: format!("{project} on {node} has no directory in a policy root"),
        data: Default::default(),
    })?;
    let text = crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved)
        .await?
        .content;
    let parsed = parse_for_edit(&resolved.path, &text)?;
    let entry = ctx.entry(node)?;
    let check = crate::files::validate::dry_run(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        &project,
        ctx.role_for(&project),
        ctx.judge.report_shared(node).as_ref(),
    )
    .await?;
    let sources = check
        .standards
        .as_ref()
        .ok_or_else(|| HlError::ValidationFailed {
            message: format!("the helper of {node} reports no render of {project}"),
        })?;
    Ok(ProjectCompose {
        node: node.to_string(),
        rendered: RenderedProject::from_sources(sources),
        dir: resolved.service_dir.clone(),
        dir_ref,
        project,
        resolved,
        text,
        parsed,
        check,
    })
}

// ---------------------------------------------------------------------------
// References
// ---------------------------------------------------------------------------

/// Something a service references, and which other services reference it
/// too.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Reference {
    /// The key, name or path as the project names it.
    pub name: String,
    /// Its docker name (a network or volume), or the file it is read from
    /// (a secret or config).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Made outside the project (`external`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub external: bool,
    /// The other services that reference it too; `(project)` for a use
    /// outside every service (a top-level key).
    pub shared_with: Vec<String>,
}

impl Reference {
    /// Referenced by this service alone.
    pub fn exclusive(&self) -> bool {
        self.shared_with.is_empty()
    }
}

/// A bind mount of a service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BindRef {
    /// The host path, absolute.
    pub source: String,
    pub target: String,
    pub read_only: bool,
    /// The source relative to the project directory, when it lies beneath
    /// it (`data`, `data/sub`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_project: Option<String>,
    /// The other services whose binds are, contain or lie in this source.
    pub shared_with: Vec<String>,
}

/// Everything one service of a project references ([`references`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct References {
    pub service: String,
    /// Networks it joins, by key.
    pub networks: Vec<Reference>,
    /// Named volumes it mounts, by key.
    pub volumes: Vec<Reference>,
    pub binds: Vec<BindRef>,
    pub secrets: Vec<Reference>,
    pub configs: Vec<Reference>,
    /// Its `env_file`s, absolute.
    pub env_files: Vec<Reference>,
    /// The variables its definition interpolates (`${VAR}`, `$VAR`), which
    /// the project's `.env` may set.
    pub env_vars: Vec<Reference>,
    /// The services that `depends_on` it.
    pub dependents: Vec<String>,
}

/// What one service names, before sharing is worked out.
#[derive(Debug, Default)]
struct Named {
    networks: BTreeSet<String>,
    volumes: BTreeSet<String>,
    binds: Vec<(String, String, bool)>,
    secrets: BTreeSet<String>,
    configs: BTreeSet<String>,
    env_files: BTreeSet<String>,
    env_vars: BTreeSet<String>,
    depends_on: BTreeSet<String>,
}

/// The keys of a list or a mapping (`depends_on`, `networks`).
fn keys_of(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Value::Object(m) => m.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

/// The variable names `text` interpolates: `${NAME...}` and `$NAME`, not
/// `$$` (a literal dollar).
pub fn interpolated_vars(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let b = text.as_bytes();
    let mut i = 0;
    let name_at = |mut j: usize| {
        let start = j;
        while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
            j += 1;
        }
        (start, j)
    };
    while i < b.len() {
        if b[i] != b'$' {
            i += 1;
            continue;
        }
        match b.get(i + 1) {
            Some(b'$') => i += 2,
            Some(b'{') => {
                let (s, e) = name_at(i + 2);
                if e > s && !b[s].is_ascii_digit() {
                    out.insert(text[s..e].to_string());
                }
                i = e.max(i + 2);
            }
            Some(c) if c.is_ascii_alphabetic() || *c == b'_' => {
                let (s, e) = name_at(i + 1);
                out.insert(text[s..e].to_string());
                i = e;
            }
            _ => i += 1,
        }
    }
    out
}

fn yaml_text(v: &Yaml) -> String {
    serde_yaml_ng::to_string(v).unwrap_or_default()
}

/// A path a compose file names, absolute: `${PROJECT_BASE_PATH}` from the
/// file's resolved value, a relative one against the project directory.
fn absolute(p: &RenderedProject, base: Option<&str>, path: &str) -> String {
    let mut s = path.to_string();
    if let Some(b) = base {
        for var in [format!("${{{BASE_PATH_VAR}}}"), format!("${BASE_PATH_VAR}")] {
            s = s.replace(&var, b);
        }
    }
    if !s.starts_with('/') {
        let rel = s.trim_start_matches("./");
        s = if rel.is_empty() || rel == "." {
            p.dir.clone()
        } else {
            format!("{}/{rel}", p.dir)
        };
    }
    crate::fs::path::NormPath::parse(&s).map_or(s, |n| n.to_string())
}

fn named_of(p: &RenderedProject, service: &str, def: &Value, raw: &[Yaml]) -> Named {
    let mut n = Named::default();
    if def.get("network_mode").is_none() {
        match def.get("networks") {
            Some(v) => n.networks.extend(keys_of(v)),
            None => {
                n.networks.insert("default".into());
            }
        }
    }
    for v in def
        .get("volumes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("volume");
        let source = v.get("source").and_then(Value::as_str);
        let target = v
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let ro = v.get("read_only").and_then(Value::as_bool).unwrap_or(false);
        match (kind, source) {
            ("bind", Some(s)) => n.binds.push((absolute(p, None, s), target, ro)),
            ("volume", Some(s)) => {
                n.volumes.insert(s.to_string());
            }
            _ => {}
        }
    }
    match def.get("env_file") {
        Some(Value::String(s)) => {
            n.env_files.insert(absolute(p, None, s));
        }
        Some(Value::Array(a)) => {
            for x in a {
                let path = match x {
                    Value::String(s) => Some(s.as_str()),
                    Value::Object(o) => o.get("path").and_then(Value::as_str),
                    _ => None,
                };
                if let Some(s) = path {
                    n.env_files.insert(absolute(p, None, s));
                }
            }
        }
        _ => {}
    }
    if let Some(d) = def.get("depends_on") {
        n.depends_on.extend(keys_of(d));
    }
    for y in raw {
        let Some(svc) = y.get("services").and_then(|s| s.get(service)) else {
            continue;
        };
        n.env_vars.extend(interpolated_vars(&yaml_text(svc)));
        for (key, set) in [("secrets", &mut n.secrets), ("configs", &mut n.configs)] {
            for item in svc
                .get(key)
                .and_then(Yaml::as_sequence)
                .into_iter()
                .flatten()
            {
                let name = match item {
                    Yaml::String(s) => Some(s.clone()),
                    Yaml::Mapping(m) => m.get("source").and_then(Yaml::as_str).map(str::to_string),
                    _ => None,
                };
                if let Some(name) = name {
                    set.insert(name);
                }
            }
        }
    }
    n
}

/// The file a top-level secret or config (`section`) is read from.
fn source_file(p: &RenderedProject, section: &str, name: &str) -> Option<String> {
    p.files.iter().find_map(|(_, text, base)| {
        let y: Yaml = serde_yaml_ng::from_str(text).ok()?;
        let f = y
            .get(section)?
            .get(name)?
            .get("file")?
            .as_str()?
            .to_string();
        Some(absolute(p, base.as_deref(), &f))
    })
}

/// Whether one of two host paths is the other or lies beneath it.
fn overlaps(a: &str, b: &str) -> bool {
    let beneath =
        |x: &str, y: &str| x == y || x.starts_with(&format!("{}/", y.trim_end_matches('/')));
    beneath(a, b) || beneath(b, a)
}

/// What `service` of `project` references: its networks, named volumes,
/// binds, secrets, configs, env files, interpolated variables and the
/// services that depend on it, each with the other services that reference
/// it too (a removal keeps what is shared and takes what is not).
///
/// Networks, volumes, binds and env files are read from the render (what
/// compose decided); secrets, configs and variables from the files as
/// written (the render keeps neither). A variable interpolated outside
/// every service (a top-level key) is shared with `(project)`.
///
/// # Errors
///
/// [`HlError::NotFound`] when the render has no such service.
pub fn references(service: &str, project: &RenderedProject) -> Result<References> {
    let services = project.services();
    if !services.contains_key(service) {
        return Err(HlError::NotFound {
            message: format!("the project renders no service {service}"),
            data: Default::default(),
        });
    }
    let raw = project.raw();
    let all: BTreeMap<String, Named> = services
        .iter()
        .map(|(name, def)| (name.clone(), named_of(project, name, def, &raw)))
        .collect();
    // Variables used outside `services` (top-level networks, volumes,
    // `name:`, ...).
    let mut top_vars = BTreeSet::new();
    for y in &raw {
        if let Yaml::Mapping(m) = y {
            for (k, v) in m {
                if k.as_str() != Some("services") {
                    top_vars.extend(interpolated_vars(&yaml_text(v)));
                }
            }
        }
    }
    let own = &all[service];
    let others = |pick: &dyn Fn(&Named) -> bool| -> Vec<String> {
        all.iter()
            .filter(|(n, named)| n.as_str() != service && pick(named))
            .map(|(n, _)| n.clone())
            .collect()
    };
    let nets = project.section("networks");
    let vols = project.section("volumes");
    let docker_name = |section: &serde_json::Map<String, Value>, key: &str| {
        section
            .get(key)
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let external = |section: &serde_json::Map<String, Value>, key: &str| {
        section
            .get(key)
            .and_then(|d| d.get("external"))
            .is_some_and(|e| matches!(e, Value::Bool(true) | Value::Object(_)))
    };
    let networks = own
        .networks
        .iter()
        .map(|k| Reference {
            name: k.clone(),
            detail: docker_name(&nets, k),
            external: external(&nets, k),
            shared_with: others(&|n| n.networks.contains(k)),
        })
        .collect();
    let volumes = own
        .volumes
        .iter()
        .map(|k| Reference {
            name: k.clone(),
            detail: docker_name(&vols, k),
            external: external(&vols, k),
            shared_with: others(&|n| n.volumes.contains(k)),
        })
        .collect();
    let binds = own
        .binds
        .iter()
        .map(|(source, target, ro)| BindRef {
            in_project: crate::explore::relative_to(&project.dir, source).filter(|r| !r.is_empty()),
            source: source.clone(),
            target: target.clone(),
            read_only: *ro,
            shared_with: others(&|n| n.binds.iter().any(|(s, _, _)| overlaps(s, source))),
        })
        .collect();
    let file_refs =
        |set: &BTreeSet<String>, section: &str, pick: &dyn Fn(&Named) -> &BTreeSet<String>| {
            set.iter()
                .map(|k| Reference {
                    name: k.clone(),
                    detail: source_file(project, section, k),
                    external: false,
                    shared_with: others(&|n| pick(n).contains(k)),
                })
                .collect::<Vec<_>>()
        };
    let env_vars = own
        .env_vars
        .iter()
        .map(|k| {
            let mut shared_with = others(&|n| n.env_vars.contains(k));
            if top_vars.contains(k) {
                shared_with.push("(project)".into());
            }
            Reference {
                name: k.clone(),
                detail: None,
                external: false,
                shared_with,
            }
        })
        .collect();
    Ok(References {
        service: service.to_string(),
        networks,
        volumes,
        binds,
        secrets: file_refs(&own.secrets, "secrets", &|n| &n.secrets),
        configs: file_refs(&own.configs, "configs", &|n| &n.configs),
        env_files: own
            .env_files
            .iter()
            .map(|f| Reference {
                name: f.clone(),
                detail: None,
                external: false,
                shared_with: others(&|n| n.env_files.contains(f)),
            })
            .collect(),
        env_vars,
        dependents: others(&|n| n.depends_on.contains(service)),
    })
}

// ---------------------------------------------------------------------------
// The compose edit
// ---------------------------------------------------------------------------

/// One block a create adds under a top-level key: its key, its lines as
/// rendered at indent 0 with 2-space steps, and the value they parse to.
#[derive(Debug, Clone)]
struct Block {
    key: String,
    lines: Vec<String>,
    value: Yaml,
}

impl Block {
    /// The block of `key` from `lines` (indent 0, 2-space steps).
    fn new(key: &str, lines: Vec<String>, file: &str) -> Result<Self> {
        let text = lines.join("\n") + "\n";
        let parsed: Yaml = serde_yaml_ng::from_str(&text)
            .map_err(|e| edit_by_hand(file, format!("the new block does not parse ({e})")))?;
        let value = parsed
            .get(key)
            .cloned()
            .ok_or_else(|| edit_by_hand(file, "the new block names another key"))?;
        Ok(Self {
            key: key.to_string(),
            lines,
            value,
        })
    }

    /// The lines, re-indented: level `n` (2n spaces) at `base + n * step`.
    fn at(&self, base: usize, step: usize) -> Vec<String> {
        self.lines
            .iter()
            .map(|l| {
                let lead = l.len() - l.trim_start_matches(' ').len();
                format!("{}{}", spaces(base + (lead / 2) * step), &l[lead..])
            })
            .collect()
    }
}

/// The child keys of top-level `key`: its line and the indent and lines
/// of its children, or `None` when the file has no such key.
fn top_block(doc: &Doc<'_>, file: &str, key: &str) -> Result<Option<(usize, usize, Vec<usize>)>> {
    let top = doc.top_level();
    match doc.find_key(&top, 0, key) {
        None => Ok(None),
        Some((line, Form::Block)) => {
            let end = doc.block_end(line, 0);
            let (ind, lines) = doc.children(line, end).unwrap_or((0, Vec::new()));
            Ok(Some((line, ind, lines)))
        }
        Some(_) => Err(edit_by_hand(
            file,
            format!("the top-level `{key}` is not in block style"),
        )),
    }
}

/// The text of `before` with `service` added under `services` and each of
/// `decls` (`networks` or `volumes`, with their blocks) added under its
/// top-level key, and the value it must parse to.
fn edit(
    file: &str,
    before: &str,
    parsed: &Yaml,
    service: &Block,
    decls: &[(&str, Vec<Block>)],
) -> Result<String> {
    let doc = Doc::new(before);
    check_layout(&doc).map_err(|why| edit_by_hand(file, why))?;
    let Some((svcs, unit, svc_lines)) = top_block(&doc, file, "services")? else {
        return Err(edit_by_hand(
            file,
            "it has no top-level `services` key line",
        ));
    };
    let unit = if svc_lines.is_empty() { 2 } else { unit };
    if unit == 0 {
        return Err(edit_by_hand(file, "its services are not indented"));
    }
    // The file's step: the indent of a service's keys below its own.
    let step = svc_lines
        .first()
        .and_then(|&l| doc.children(l, doc.block_end(l, unit)))
        .map(|(i, _)| i.saturating_sub(unit))
        .filter(|s| *s > 0)
        .unwrap_or(unit);
    for &l in &svc_lines {
        if let Some(k) = yaml_edit::key_line(doc.body(l), unit)
            && k.form != Form::Block
            && k.key == service.key
        {
            return Err(edit_by_hand(
                file,
                format!("service {} is not in block style", k.key),
            ));
        }
    }
    let mut changes: Vec<Change> = vec![doc.append_to_block(svcs, service.at(unit, step), 0)];
    let mut expected = parsed.clone();
    let services = expected
        .get_mut("services")
        .and_then(Yaml::as_mapping_mut)
        .ok_or_else(|| edit_by_hand(file, "`services` is not a mapping"))?;
    services.insert(Yaml::String(service.key.clone()), service.value.clone());
    for (order, (key, blocks)) in decls.iter().enumerate() {
        if blocks.is_empty() {
            continue;
        }
        let order = u8::try_from(order + 1).unwrap_or(u8::MAX);
        let mut lines = Vec::new();
        match top_block(&doc, file, key)? {
            Some((line, ind, children)) => {
                let ind = if children.is_empty() { unit } else { ind };
                for b in blocks {
                    lines.extend(b.at(ind, step));
                }
                changes.push(doc.append_to_block(line, lines, order));
            }
            None => {
                lines.push(format!("{key}:"));
                for b in blocks {
                    lines.extend(b.at(unit, step));
                }
                changes.push(Change::insert(doc.len(), lines, order));
            }
        }
        let map = match expected.get_mut(*key) {
            Some(v @ Yaml::Null) => {
                *v = Yaml::Mapping(Default::default());
                v.as_mapping_mut()
            }
            Some(v) => v.as_mapping_mut(),
            None => {
                if let Yaml::Mapping(m) = &mut expected {
                    m.insert(
                        Yaml::String((*key).to_string()),
                        Yaml::Mapping(Default::default()),
                    );
                }
                expected.get_mut(*key).and_then(Yaml::as_mapping_mut)
            }
        }
        .ok_or_else(|| edit_by_hand(file, format!("the top-level `{key}` is not a mapping")))?;
        for b in blocks {
            map.insert(Yaml::String(b.key.clone()), b.value.clone());
        }
    }
    let after = render(&doc, changes);
    match yaml_edit::verify(&after, &expected) {
        Ok(()) => Ok(after),
        Err(Mismatch::Unparsable(e)) => Err(edit_by_hand(
            file,
            format!("the edited file would not parse ({e})"),
        )),
        Err(Mismatch::Differs) => Err(edit_by_hand(
            file,
            "the edit would change more than the service (an unusual layout)",
        )),
    }
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

/// How a `data` entry ends up kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DataKind {
    Dir,
    Dataset,
    Subvolume,
}

/// One planned file seed.
#[derive(Debug, Clone)]
pub struct SeedPlan {
    /// Relative to the project directory (`<data>/<path>`).
    pub rel: String,
    pub content: String,
    /// Already there with this content.
    pub present: bool,
}

/// One planned `data` entry.
#[derive(Debug, Clone)]
pub struct DataPlan {
    pub name: String,
    pub kind: DataKind,
    /// Absolute.
    pub abs: String,
    pub at: PathRef,
    /// The child dataset (ZFS `dataset` only).
    pub dataset: Option<DatasetName>,
    pub create: Option<CreateRequest>,
    /// It exists as asked, holding nothing this call would not write.
    pub exists: bool,
    pub mount: String,
    pub read_only: bool,
    pub seeds: Vec<SeedPlan>,
}

/// A planned create: what the steps act on.
pub struct ServiceCreatePlan {
    pub req: ServiceCreateReq,
    pub project: ProjectCompose,
    pub service: ServiceName,
    pub data: Vec<DataPlan>,
    /// The compose file after the edit; `None` when it already defines the
    /// service as asked.
    pub after: Option<String>,
    /// The candidate's render, judged for the caller (the current one when
    /// nothing is written).
    pub candidate: RenderCheck,
    /// The node's sanoid template, for a child dataset's section.
    pub template: Option<String>,
    pub steps: Vec<PlannedStep>,
    pub warnings: Vec<String>,
    pub ask: ApprovalAsk,
    /// The digest of what the call would do: its steps and the file it
    /// would write.
    pub digest: String,
}

impl ServiceCreatePlan {
    /// The datasets (ZFS) and subvolumes (btrfs, absolute) the call
    /// creates: what a grant's dataset rules must cover.
    pub fn new_storage(&self) -> Vec<String> {
        self.data
            .iter()
            .filter(|d| !d.exists)
            .filter_map(|d| match d.kind {
                DataKind::Dataset => d.dataset.as_ref().map(ToString::to_string),
                DataKind::Subvolume => Some(d.abs.clone()),
                DataKind::Dir => None,
            })
            .collect()
    }

    /// The plan as a journal of steps not run, with its warnings and digest.
    pub fn journal(&self) -> Journal {
        let mut j = Journal::planned(
            Lifecycle::ServiceCreate,
            &self.project.node,
            self.project.project.as_str(),
            &self.steps,
        );
        j.warnings = self.warnings.clone();
        j.plan_digest = Some(self.digest.clone());
        j
    }
}

/// The digest of a plan: `sha256:<hex>` of its step actions and the text it
/// writes, so a plan returned by a preflight can be told from a later one.
pub fn plan_digest(steps: &[PlannedStep], writes: &[&str]) -> String {
    let mut text = String::new();
    for s in steps {
        text.push_str(&s.id);
        text.push('\t');
        text.push_str(&s.action);
        text.push('\n');
    }
    for w in writes {
        text.push('\u{0}');
        text.push_str(w);
    }
    format!(
        "sha256:{}",
        hlctrl_priv::proto::stream::Sha256Hex::of(text.as_bytes())
    )
}

fn data_rel(name: &str, path: &str) -> Result<String> {
    let rel = format!("{name}/{path}");
    let parsed = RelPath::parse(&rel).map_err(|e| invalid(format!("data file {path:?}: {e}")))?;
    if path.starts_with('/')
        || path
            .split('/')
            .any(|c| c == ".." || c == "." || c.is_empty())
    {
        return Err(invalid(format!(
            "data file {path:?} must be relative to its directory, without `.`, `..` or `//`"
        )));
    }
    Ok(parsed.to_string())
}

/// What the plan reads about one `data` entry on the node.
async fn plan_data(
    ctx: &LifecycleCtx<'_>,
    p: &ProjectCompose,
    d: &DataSpec,
    project_ds: Option<&DatasetName>,
    storage: Storage,
    warnings: &mut Vec<String>,
) -> Result<DataPlan> {
    super::scaffold::plain("data", &d.name)?;
    if d.name == "secrets" {
        return Err(invalid(
            "data `secrets` is the project's secrets directory; name the data otherwise",
        ));
    }
    let mount = super::scaffold::abs_path("data mount", &d.mount)?;
    if d.files.len() > SEED_FILES_MAX {
        return Err(invalid(format!(
            "data {}: at most {SEED_FILES_MAX} files",
            d.name
        )));
    }
    let at = PathRef {
        root: p.dir_ref.root.clone(),
        rel: p
            .dir_ref
            .rel
            .join(&d.name)
            .map_err(|e| invalid(e.to_string()))?,
    };
    let abs = format!("{}/{}", p.dir, d.name);
    let kind = match (d.storage, storage, project_ds) {
        (DataStorage::Dir, _, _) => DataKind::Dir,
        (DataStorage::Dataset, Storage::Zfs, Some(_)) => DataKind::Dataset,
        (DataStorage::Dataset, Storage::Btrfs, _) => DataKind::Subvolume,
        (DataStorage::Dataset, Storage::Zfs, None) => {
            warnings.push(format!(
                "data {}: {} is not a dataset's mountpoint, so {abs} is a plain directory in \
                 the dataset that holds the project",
                d.name, p.dir
            ));
            DataKind::Dir
        }
        (DataStorage::Dataset, Storage::Directory, _) => {
            warnings.push(format!(
                "data {}: {} keeps its projects in plain directories, so {abs} is a plain \
                 directory (no snapshot is taken before a write)",
                d.name, p.node
            ));
            DataKind::Dir
        }
    };
    if !d.props.is_empty() && kind != DataKind::Dataset {
        return Err(invalid(format!(
            "data {}: props are ZFS dataset properties, and it is kept as a {}",
            d.name,
            match kind {
                DataKind::Subvolume => "btrfs subvolume",
                _ => "plain directory",
            }
        )));
    }
    let (dataset, create) = match (kind, project_ds) {
        (DataKind::Dataset, Some(parent)) => {
            let name = format!("{parent}/{}", d.name);
            let ds = DatasetName::parse(&name).map_err(|e| invalid(e.to_string()))?;
            let create =
                CreateRequest::parse(&name, None, None, None, None, &d.props, ctx.caller.clone())?;
            (Some(ds), Some(create))
        }
        _ => (None, None),
    };
    let client = ctx.client(&p.node)?;
    let role = ctx.role_for(&p.project);
    let here = client
        .call::<PathResolve>(&PathResolveParams {
            path: at.clone().into(),
            role: role.clone(),
        })
        .await?;
    let mut seeds = Vec::new();
    let mut seen = BTreeSet::new();
    for f in &d.files {
        let rel = data_rel(&d.name, &f.path)?;
        if f.content.len() > SEED_BYTES_MAX {
            return Err(invalid(format!(
                "data file {rel}: at most {SEED_BYTES_MAX} bytes"
            )));
        }
        if !seen.insert(rel.clone()) {
            return Err(invalid(format!("data file {rel} is given twice")));
        }
        crate::files::validate::validate_local(crate::files::validate::kind_for(&rel), &f.content)?;
        seeds.push(SeedPlan {
            rel,
            content: f.content.clone(),
            present: false,
        });
    }
    let mut exists = false;
    if here.exists {
        let is_it = match kind {
            DataKind::Dir => here.kind == Some(Kind::Dir),
            DataKind::Subvolume => super::storage::subvolume_uuid(ctx, &p.node, &at)
                .await
                .is_ok_and(|u| u.is_some()),
            DataKind::Dataset => match client
                .call::<ZfsResolvePath>(&ZfsResolvePathParams {
                    path: at.clone(),
                    role: role.clone(),
                })
                .await
            {
                Ok(r) => {
                    r.dataset.as_ref().map(ToString::to_string)
                        == dataset.as_ref().map(ToString::to_string)
                        && r.mountpoint.as_deref() == Some(abs.as_str())
                }
                Err(e) if matches!(e, HlError::Unreachable { .. }) => return Err(e),
                Err(_) => false,
            },
        };
        if !is_it {
            return Err(refusal(
                "data_exists",
                format!(
                    "{abs} exists and is not the {} data {} asks for; pick another name",
                    match kind {
                        DataKind::Dir => "directory",
                        DataKind::Dataset => "dataset",
                        DataKind::Subvolume => "btrfs subvolume",
                    },
                    d.name
                ),
            ));
        }
        let listed = client
            .call::<DirList>(&DirListParams {
                path: at.clone().into(),
                role: role.clone(),
                depth: Default::default(),
                only: Default::default(),
            })
            .await?;
        let tops: BTreeSet<String> = seeds
            .iter()
            .filter_map(|s| s.rel.split('/').nth(1).map(str::to_string))
            .collect();
        let foreign = listed.hidden > 0
            || listed.entries.iter().any(|e| {
                let name = e.rel.rsplit('/').next().unwrap_or_default();
                !(tops.contains(name) || (kind == DataKind::Subvolume && name == ".snapshots"))
            });
        if foreign {
            return Err(refusal(
                "data_exists",
                format!(
                    "{abs} exists and holds files this call does not write; pick another name, \
                     or bind it with `mounts`"
                ),
            ));
        }
        for s in &mut seeds {
            let resolved = seed_file(ctx, p, &s.rel).await?;
            if resolved.exists {
                let got = crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved)
                    .await?
                    .content;
                if got != s.content {
                    return Err(refusal(
                        "file_differs",
                        format!(
                            "{} exists with other content; edit it by hand",
                            resolved.path
                        ),
                    ));
                }
                s.present = true;
            }
        }
        exists = true;
    }
    Ok(DataPlan {
        name: d.name.clone(),
        kind,
        abs,
        at,
        dataset,
        create,
        exists,
        mount,
        read_only: d.read_only,
        seeds,
    })
}

/// `rel` (beneath the project directory) resolved for a write as the
/// caller.
async fn seed_file(ctx: &LifecycleCtx<'_>, p: &ProjectCompose, rel: &str) -> Result<ResolvedFile> {
    resolve_file(
        ctx.runner.as_ref(),
        ctx.inv,
        ctx.cfg,
        ctx.caller.clone(),
        p.project.as_str(),
        Some(&p.node),
        &FileSelector::Relative(rel.to_string()),
        Operation::Mutate,
    )
    .await
}

/// The top-level declarations of `parsed`'s `section`, by key.
fn declared(parsed: &Yaml, section: &str) -> BTreeMap<String, Yaml> {
    parsed
        .get(section)
        .and_then(Yaml::as_mapping)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| k.as_str().map(|k| (k.to_string(), v.clone())))
                .collect()
        })
        .unwrap_or_default()
}

/// The docker name a declaration gives its key.
fn docker_name_of(key: &str, def: &Yaml) -> String {
    def.get("name")
        .and_then(Yaml::as_str)
        .unwrap_or(key)
        .to_string()
}

fn network_block(file: &str, n: &NetworkDef) -> Result<Block> {
    super::scaffold::plain("network", &n.name)?;
    let mut lines = vec![format!("{}:", n.name), format!("  name: {}", n.name)];
    if n.internal {
        lines.push("  internal: true".into());
    }
    if n.external {
        lines.push("  external: true".into());
    }
    Block::new(&n.name, lines, file)
}

fn volume_block(file: &str, v: &VolumeDef) -> Result<Block> {
    super::scaffold::plain("volume", &v.name)?;
    let lines = if v.external {
        vec![
            format!("{}:", v.name),
            format!("  name: {}", v.name),
            "  external: true".into(),
        ]
    } else {
        vec![format!("{}: {{}}", v.name)]
    };
    Block::new(&v.name, lines, file)
}

/// Plan a create: every read and every refusal; nothing changes.
///
/// # Errors
///
/// `invalid_input` (the service definition, names, mounts, data,
/// networks), `denied` with rule `lifecycle:service_exists`,
/// `lifecycle:data_exists`, `lifecycle:file_differs`,
/// `lifecycle:edit_by_hand`, `lifecycle:healthcheck_required` or a
/// standards rule (a tenant), `not_found` (the project, an external network
/// that does not exist), `bind_denied` (a tenant's render refusals), the
/// reads'.
pub async fn plan(ctx: &LifecycleCtx<'_>, req: ServiceCreateReq) -> Result<ServiceCreatePlan> {
    let s = &req.service;
    super::scaffold::plain("service", &s.name)?;
    let service = ServiceName::parse(&s.name).map_err(|e| invalid(e.to_string()))?;
    if req.data.len() > DATA_MAX {
        return Err(invalid(format!("at most {DATA_MAX} data entries")));
    }
    let p = load_project(ctx, &req.node, &req.project).await?;
    let file = p.resolved.path.clone();
    let entry = ctx.entry(&p.node)?;
    let storage = Storage::of(entry);
    let mut warnings = Vec::new();

    // The project's dataset: the one mounted at its directory.
    let project_ds = if storage == Storage::Zfs {
        match ctx
            .client(&p.node)?
            .call::<ZfsResolvePath>(&ZfsResolvePathParams {
                path: p.dir_ref.clone(),
                role: ctx.role_for(&p.project),
            })
            .await
        {
            Ok(r) if r.mountpoint.as_deref() == Some(p.dir.as_str()) => r
                .dataset
                .map(|d| DatasetName::parse(&d.to_string()))
                .transpose()
                .map_err(|e| invalid(e.to_string()))?,
            Ok(_) => None,
            Err(e @ HlError::Unreachable { .. }) => return Err(e),
            Err(_) => None,
        }
    } else {
        None
    };

    // Data entries.
    let mut names = BTreeSet::new();
    let mut data = Vec::new();
    for d in &req.data {
        if !names.insert(d.name.as_str()) {
            return Err(invalid(format!("data {} is named twice", d.name)));
        }
        data.push(plan_data(ctx, &p, d, project_ds.as_ref(), storage, &mut warnings).await?);
    }

    // Networks: the project's, the call's, and the ones a flag implies.
    let declared_nets = declared(&p.parsed, "networks");
    let declared_vols = declared(&p.parsed, "volumes");
    let mut new_nets: Vec<NetworkDef> = Vec::new();
    for n in &req.networks {
        let b = network_block(&file, n)?;
        match declared_nets.get(&n.name) {
            Some(v) if *v == b.value => {}
            Some(_) => {
                return Err(invalid(format!(
                    "network {} is already declared, otherwise; join it with the service's \
                     `networks` and leave it out of `networks`",
                    n.name
                )));
            }
            None if new_nets.iter().any(|x| x.name == n.name) => {
                return Err(invalid(format!("network {} is declared twice", n.name)));
            }
            None => new_nets.push(n.clone()),
        }
    }
    if s.egress
        && !declared_nets.contains_key(NET_INTERNET)
        && !new_nets.iter().any(|n| n.name == NET_INTERNET)
    {
        new_nets.push(NetworkDef {
            name: NET_INTERNET.into(),
            internal: false,
            external: true,
        });
    }
    let known_net = |k: &str| declared_nets.contains_key(k) || new_nets.iter().any(|n| n.name == k);
    for n in &s.networks {
        if !known_net(n) {
            return Err(refusal(
                "unknown_network",
                format!(
                    "network {n} is neither declared in {file} nor in this call's `networks`; \
                     declare it there (`external: true` for one made outside the project)"
                ),
            ));
        }
    }
    let own_key = format!("{NET_PREFIX}{}", p.project);
    let own = declared_nets
        .iter()
        .find(|(k, v)| **k == own_key || docker_name_of(k, v) == own_key)
        .map(|(k, _)| k.clone());
    let rp: Vec<String> = declared_nets
        .iter()
        .filter(|(k, v)| docker_name_of(k, v).starts_with(RP_PREFIX))
        .map(|(k, _)| k.clone())
        .collect();
    let rp_net = match (s.routed, rp.as_slice()) {
        (false, _) => None,
        (true, [one]) => Some(one.clone()),
        (true, []) => None,
        (true, _) => {
            return Err(invalid(format!(
                "service {} is routed, and {file} declares several reverse-proxy networks ({}): \
                 join one with `networks` and set the traefik labels with `labels`",
                s.name,
                rp.join(", ")
            )));
        }
    };
    // External networks named by the call must exist (the admin reads the
    // node's networks; a tenant's render judges what it may join).
    if ctx.caller.kind() == CallerKind::Admin && new_nets.iter().any(|n| n.external) {
        let live = ctx
            .client(&p.node)?
            .docker_networks(&Role::Admin)
            .await?
            .networks;
        for n in new_nets.iter().filter(|n| n.external) {
            if !live.iter().any(|l| l.name == n.name) {
                return Err(HlError::NotFound {
                    message: format!(
                        "external network {} does not exist on {}; create it (the project \
                         that owns it, or homelab_project_route) first",
                        n.name, p.node
                    ),
                    data: Default::default(),
                });
            }
        }
    }
    // Named volumes.
    let mut new_vols: Vec<VolumeDef> = Vec::new();
    for v in &req.volumes {
        let b = volume_block(&file, v)?;
        match declared_vols.get(&v.name) {
            Some(d) if *d == b.value => {}
            Some(_) => {
                return Err(invalid(format!(
                    "volume {} is already declared, otherwise; mount it and leave it out of \
                     `volumes`",
                    v.name
                )));
            }
            None if new_vols.iter().any(|x| x.name == v.name) => {
                return Err(invalid(format!("volume {} is declared twice", v.name)));
            }
            None => new_vols.push(v.clone()),
        }
    }
    for m in &s.mounts {
        if let MountSource::Volume(v) = m.parsed_source()?
            && !declared_vols.contains_key(&v)
            && !new_vols.iter().any(|x| x.name == v)
        {
            return Err(invalid(format!(
                "volume {v} is neither declared in {file} nor in this call's `volumes`"
            )));
        }
    }

    // The service block.
    let base = p
        .rendered
        .files
        .iter()
        .find(|(path, _, _)| *path == file)
        .and_then(|(_, _, b)| b.clone());
    let source_of = |name: &str| {
        if base.as_deref() == Some(p.dir.as_str()) {
            format!("${{{BASE_PATH_VAR}}}/{name}")
        } else {
            format!("{}/{name}", p.dir)
        }
    };
    let mut known_services: Vec<String> = p.rendered.services().into_keys().collect();
    known_services.retain(|n| *n != s.name);
    let layout = Layout {
        own: own.as_deref(),
        rp_net: rp_net.as_deref(),
        lan_ip: entry.lan_ip,
        volumes: data
            .iter()
            .map(|d| VolumeEntry {
                kind: "bind",
                source: source_of(&d.name),
                target: d.mount.clone(),
                read_only: d.read_only,
            })
            .collect(),
        known_services,
    };
    let mut text = String::from("services:\n");
    super::scaffold::render_service(&mut text, s, &layout)?;
    let svc_lines: Vec<String> = text
        .lines()
        .skip(1)
        .map(|l| l.strip_prefix("  ").unwrap_or(l).to_string())
        .collect();
    let block = Block::new(&s.name, svc_lines, &file)?;

    // Already defined: as asked (a re-run), or otherwise (refused).
    let existing = p
        .parsed
        .get("services")
        .and_then(|v| v.get(s.name.as_str()))
        .cloned();
    let after = match existing {
        Some(v) if v == block.value && new_nets.is_empty() && new_vols.is_empty() => None,
        Some(_) => {
            return Err(refusal(
                "service_exists",
                format!(
                    "{file} already defines service {}; pick another name, or change it with \
                     homelab_file_edit",
                    s.name
                ),
            ));
        }
        None => {
            if p.rendered.services().contains_key(&s.name) {
                return Err(refusal(
                    "service_exists",
                    format!(
                        "project {} already has a service {} (from another of its compose \
                         files); pick another name",
                        p.project, s.name
                    ),
                ));
            }
            let nets = new_nets
                .iter()
                .map(|n| network_block(&file, n))
                .collect::<Result<Vec<_>>>()?;
            let vols = new_vols
                .iter()
                .map(|v| volume_block(&file, v))
                .collect::<Result<Vec<_>>>()?;
            Some(edit(
                &file,
                &p.text,
                &p.parsed,
                &block,
                &[("networks", nets), ("volumes", vols)],
            )?)
        }
    };

    // The candidate as the node renders it, judged for the caller.
    let report_shared = ctx.judge.report_shared(&p.node);
    let candidate = match &after {
        Some(a) => crate::files::validate::validate_compose_shared(
            ctx.runner.as_ref(),
            &p.resolved,
            a,
            report_shared.as_ref(),
        )
        .await?
        .ok_or_else(|| {
            invalid(format!(
                "{file} is not one of {}'s compose files",
                p.project
            ))
        })?,
        None => p.check.clone(),
    };
    if ctx.caller.kind() == CallerKind::Tenant && !candidate.refusals.is_empty() {
        return Err(crate::approval_gate::bind_denied(
            &p.node,
            candidate.refusals.clone(),
        ));
    }
    // The standards as the write gate judges them: a tenant is refused an
    // error finding; the admin is warned of what the call adds.
    let gate = ctx.judge.write_gate().with_standards(ctx.standards);
    if let Some(report) = gate
        .standards(ctx.runner.as_ref(), &p.resolved, entry.lan_ip, &candidate)
        .await?
    {
        let key = |f: &crate::standards::Finding| (f.rule, f.service.clone(), f.message.clone());
        let had: BTreeSet<_> = match gate
            .standards(ctx.runner.as_ref(), &p.resolved, entry.lan_ip, &p.check)
            .await
        {
            Ok(Some(r)) => r.findings.iter().map(key).collect(),
            _ => BTreeSet::new(),
        };
        for f in report
            .findings
            .iter()
            .filter(|f| f.excepted.is_none() && !had.contains(&key(f)))
        {
            warnings.push(format!("compose standards: {}", f.line_text()));
        }
    }

    // Steps.
    let node = p.node.clone();
    let configured = ctx.node_standards(&node).datasets.unwrap_or_default();
    let mut steps = Vec::new();
    let mut unlisted = Vec::new();
    let mut caller_props = Vec::new();
    for d in &data {
        steps.push(PlannedStep::new(
            &format!("data:{}", d.name),
            match (d.kind, &d.dataset) {
                (DataKind::Dataset, Some(ds)) => format!("create dataset {ds} at {}", d.abs),
                (DataKind::Subvolume, _) => format!("create btrfs subvolume {}", d.abs),
                _ => format!("create directory {}", d.abs),
            },
        ));
        if let (Some(ds), Some(create)) = (&d.dataset, &d.create) {
            steps.push(PlannedStep::new(
                &format!("sanoid:{}", d.name),
                match &configured.sanoid_template {
                    Some(t) => format!("sanoid section {ds} use_template {t}"),
                    None => "sanoid: no template configured".to_string(),
                },
            ));
            if !d.exists {
                let zfs = ctx.zfs(&node, CREATE_OP).await?;
                if !zfs.lists_dataset(ds) {
                    unlisted.push(ds.to_string());
                }
                caller_props.extend(create.relaxed_props());
            }
        }
        if !d.seeds.is_empty() {
            let paths: Vec<String> = d
                .seeds
                .iter()
                .map(|s| format!("{}/{}", p.dir, s.rel))
                .collect();
            steps.push(PlannedStep::new(
                &format!("seed:{}", d.name),
                format!("write {}", paths.join(", ")),
            ));
        }
    }
    let mut declares = Vec::new();
    if !new_nets.is_empty() {
        declares.push(format!(
            "networks {}",
            new_nets
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !new_vols.is_empty() {
        declares.push(format!(
            "volumes {}",
            new_vols
                .iter()
                .map(|v| v.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    steps.push(PlannedStep::new(
        "compose",
        if declares.is_empty() {
            format!("add service {} to {file}", s.name)
        } else {
            format!(
                "add service {} to {file}, declaring {}",
                s.name,
                declares.join(" and ")
            )
        },
    ));
    if req.start {
        steps.push(PlannedStep::new(
            "up",
            format!("compose up {} {} on {node}", p.project, s.name),
        ));
    }
    steps.push(PlannedStep::new(
        "verify",
        if req.start {
            format!(
                "check {} renders {} and its container runs",
                p.project, s.name
            )
        } else {
            format!("check {} renders {}", p.project, s.name)
        },
    ));
    let new_items: Vec<RenderItem> = if after.is_some() {
        let had: BTreeSet<_> = p
            .check
            .new_items()
            .map(crate::approval_gate::item_key)
            .collect();
        candidate
            .new_items()
            .filter(|i| {
                !had.contains(&crate::approval_gate::item_key(i))
                    || i.service.as_deref() == Some(s.name.as_str())
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let ask = ApprovalAsk {
        op: CREATE_OP.to_string(),
        node: node.clone(),
        project: p.project.to_string(),
        steps: steps.iter().map(|s| s.action.clone()).collect(),
        destructive: false,
        rp_change: None,
        unlisted_datasets: unlisted,
        props: caller_props,
        self_target: None,
        new_items,
        project_dir: Some(p.dir.clone()),
    };
    let mut writes: Vec<&str> = after.iter().map(String::as_str).collect();
    for d in &data {
        writes.extend(d.seeds.iter().map(|s| s.content.as_str()));
    }
    let digest = plan_digest(&steps, &writes);
    Ok(ServiceCreatePlan {
        template: configured.sanoid_template,
        req,
        project: p,
        service,
        data,
        after,
        candidate,
        steps,
        warnings,
        ask,
        digest,
    })
}

// ---------------------------------------------------------------------------
// The steps
// ---------------------------------------------------------------------------

/// Create the storage of `d`.
async fn create_data(
    ctx: &LifecycleCtx<'_>,
    plan: &ServiceCreatePlan,
    d: &DataPlan,
) -> Result<StepEnd> {
    if d.exists {
        return Ok(StepEnd::Skipped(format!("{} exists", d.abs)));
    }
    let node = plan.project.node.as_str();
    match (d.kind, &d.create) {
        (DataKind::Dataset, Some(create)) => {
            let zfs = ctx.zfs(node, CREATE_OP).await?;
            let r = zfs.create_dataset(create).await?;
            Ok(StepEnd::Done(serde_json::to_value(r).unwrap_or_default()))
        }
        (DataKind::Subvolume, _) => {
            super::storage::create(
                ctx,
                node,
                Storage::Btrfs,
                &d.at,
                &d.abs,
                &AttrRequest::default(),
            )
            .await
        }
        _ => {
            ctx.client(node)?
                .call::<DirCreate>(&DirCreateParams {
                    path: d.at.clone().into(),
                    owner: None,
                    group: None,
                    mode: None,
                    parents: false,
                    role: ctx.role_for(&plan.project.project),
                })
                .await?;
            Ok(StepEnd::Done(
                json!({"backend": "directory", "path": d.abs}),
            ))
        }
    }
}

/// Write `d`'s seeded files that are not there yet.
async fn seed(ctx: &LifecycleCtx<'_>, plan: &ServiceCreatePlan, d: &DataPlan) -> Result<StepEnd> {
    let p = &plan.project;
    let entry = ctx.entry(&p.node)?.clone();
    let mut written = Vec::new();
    for s in d.seeds.iter().filter(|s| !s.present) {
        // Parents first: a seed may sit in a subdirectory.
        if let Some((parent, _)) = s.rel.rsplit_once('/')
            && parent.contains('/')
        {
            ctx.client(&p.node)?
                .call::<DirCreate>(&DirCreateParams {
                    path: PathRef {
                        root: p.dir_ref.root.clone(),
                        rel: p
                            .dir_ref
                            .rel
                            .join_rel(parent)
                            .map_err(|e| invalid(e.to_string()))?,
                    }
                    .into(),
                    owner: None,
                    group: None,
                    mode: None,
                    parents: true,
                    role: ctx.role_for(&p.project),
                })
                .await?;
        }
        let resolved = seed_file(ctx, p, &s.rel).await?;
        if resolved.exists {
            let got = crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved)
                .await?
                .content;
            if got == s.content {
                continue;
            }
            return Err(refusal(
                "file_differs",
                format!(
                    "{} exists with other content; edit it by hand",
                    resolved.path
                ),
            ));
        }
        crate::files::change::write_whole(
            ctx.runner.as_ref(),
            &entry,
            &resolved,
            None,
            &s.content,
            &AttrRequest::default(),
            ctx.holder(CREATE_OP),
            ctx.judge.write_gate().with_standards(ctx.standards),
        )
        .await?;
        written.push(resolved.path);
    }
    if written.is_empty() {
        return Ok(StepEnd::Skipped("every file holds its content".into()));
    }
    Ok(StepEnd::Done(json!({"written": written})))
}

/// Ask the one approval and run the plan's steps.
///
/// # Errors
///
/// The approval's (nothing ran); [`HlError::Lifecycle`] for a step that
/// failed.
pub async fn run(ctx: &LifecycleCtx<'_>, plan: ServiceCreatePlan) -> Result<Journal> {
    ctx.judge.approve(&plan.ask).await?;
    let mut run = Run::new(plan.journal());
    let p = &plan.project;
    let node = p.node.as_str();
    for d in &plan.data {
        run.step(&format!("data:{}", d.name), create_data(ctx, &plan, d))
            .await;
        if let Some(ds) = &d.dataset {
            let mut nix = false;
            run.step(&format!("sanoid:{}", d.name), async {
                let (end, generated) = super::create::ensure_sanoid(
                    ctx,
                    node,
                    CREATE_OP,
                    ds,
                    plan.template.as_deref(),
                )
                .await?;
                nix = generated;
                Ok(end)
            })
            .await;
            if nix {
                run.left(LeftItem::new(
                    "sanoid",
                    node,
                    format!(
                        "add [{ds}] use_template = {} to the node's nix configuration",
                        plan.template.clone().unwrap_or_default()
                    ),
                    "NixOS generates sanoid.conf",
                ));
            }
        }
        if !d.seeds.is_empty() {
            run.step(&format!("seed:{}", d.name), seed(ctx, &plan, d))
                .await;
        }
    }
    run.step("compose", async {
        let Some(after) = &plan.after else {
            return Ok(StepEnd::Skipped(format!(
                "{} already defines {} as asked",
                p.resolved.path, plan.service
            )));
        };
        let entry = ctx.entry(node)?.clone();
        let change = crate::files::change::write_validated(
            ctx.runner.as_ref(),
            &entry,
            &p.resolved,
            &p.text,
            after,
            &AttrRequest::default(),
            ctx.holder(CREATE_OP),
            None,
            ctx.judge.write_gate().with_standards(ctx.standards),
        )
        .await?;
        let v = change.to_value(Value::Null);
        Ok(StepEnd::Done(json!({
            "path": p.resolved.path, "diff": v["diff"], "snapshot": v["snapshot"],
        })))
    })
    .await;
    if plan.req.start {
        run.step("up", async {
            ctx.judge
                .self_network(node, p.project.as_str(), "compose.up")
                .await?;
            let d = ctx
                .compose
                .run(
                    node,
                    &p.project,
                    ComposeVerb::Up,
                    std::slice::from_ref(&plan.service),
                )
                .await?;
            Ok(StepEnd::Done(d))
        })
        .await;
    }
    let mut post = Value::Null;
    run.step("verify", async {
        let v = post_state(ctx, &plan).await?;
        post = v.clone();
        Ok(StepEnd::Done(v))
    })
    .await;
    for w in &plan.warnings {
        run.warn(w.clone());
    }
    run.journal_mut().post_state = post;
    run.finish()
}

/// The project after the run: it renders the service, and (when started)
/// the service's containers and their state.
///
/// # Errors
///
/// [`HlError::Compose`] when the render lacks the service or a started one
/// runs no container; the reads'.
async fn post_state(ctx: &LifecycleCtx<'_>, plan: &ServiceCreatePlan) -> Result<Value> {
    let p = &plan.project;
    let entry = ctx.entry(&p.node)?;
    let check = crate::files::validate::dry_run(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        &p.project,
        ctx.role_for(&p.project),
        None,
    )
    .await?;
    let rendered = check
        .standards
        .as_ref()
        .map(RenderedProject::from_sources)
        .is_some_and(|r| r.services().contains_key(plan.service.as_str()));
    if !rendered {
        return Err(HlError::Compose(format!(
            "{} does not render service {} after the write",
            p.project, plan.service
        )));
    }
    let containers: Vec<Value> = crate::discovery::ps_on_node(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        PsFilter::Project(p.project.clone()),
        true,
    )
    .await?
    .into_iter()
    .filter(|c| {
        c.project.as_deref() == Some(p.project.as_str())
            && c.service.as_deref() == Some(plan.service.as_str())
    })
    .map(|c| json!({"name": c.name, "state": c.state}))
    .collect();
    if plan.req.start
        && !containers
            .iter()
            .any(|c| c["state"] == crate::discovery::STATE_RUNNING)
    {
        return Err(HlError::Compose(format!(
            "service {} of {} has no running container after the up",
            plan.service, p.project
        )));
    }
    Ok(json!({
        "service": plan.service.as_str(),
        "rendered": true,
        "containers": containers,
        "data": plan.data.iter().map(|d| json!({
            "name": d.name, "path": d.abs, "storage": d.kind, "dataset": d.dataset.as_ref().map(ToString::to_string),
            "mount": d.mount, "read_only": d.read_only,
        })).collect::<Vec<_>>(),
    }))
}

/// Plan, ask, run: the whole call.
///
/// # Errors
///
/// [`plan`]'s and the approval's (nothing ran); [`HlError::Lifecycle`].
pub async fn create(ctx: &LifecycleCtx<'_>, req: ServiceCreateReq) -> Result<Journal> {
    let p = plan(ctx, req).await?;
    run(ctx, p).await
}

/// The preflight alone: the plan as a journal, nothing run, with its
/// `plan_digest`.
///
/// # Errors
///
/// As [`plan`].
pub async fn preflight(ctx: &LifecycleCtx<'_>, req: ServiceCreateReq) -> Result<Journal> {
    Ok(plan(ctx, req).await?.journal())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn rendered(text: &str) -> RenderedProject {
        let y: Yaml = serde_yaml_ng::from_str(text).unwrap();
        RenderedProject {
            dir: "/srv/app".into(),
            render: serde_json::to_value(y).unwrap(),
            files: vec![(
                "/srv/app/compose.yaml".into(),
                text.into(),
                Some("/srv/app".into()),
            )],
        }
    }

    #[test]
    fn interpolated_vars_are_found_and_literal_dollars_are_not() {
        let v = interpolated_vars("a ${A} $B ${C:-x} $$D ${1} $ ${E?err}");
        assert_eq!(
            v.into_iter().collect::<Vec<_>>(),
            ["A", "B", "C", "E"].map(String::from)
        );
    }

    #[test]
    fn references_tell_what_is_shared_from_what_is_the_services_own() {
        let text = "name: app\nservices:\n  web:\n    image: x\n    networks: [front, back]\n    \
                    volumes:\n      - type: bind\n        source: /srv/app/data\n        target: /d\n      \
                    - type: volume\n        source: cache\n        target: /c\n    env_file: [/srv/app/web.env]\n    \
                    environment:\n      A: ${TOKEN}\n      B: ${SHARED}\n    secrets: [key]\n  \
                    db:\n    image: y\n    networks: [back]\n    depends_on: [web]\n    volumes:\n      \
                    - type: bind\n        source: /srv/app/data/db\n        target: /db\n    \
                    environment:\n      X: ${SHARED}\nnetworks:\n  front:\n    name: net-front\n  \
                    back:\n    name: net-back\n    external: true\nvolumes:\n  cache: {}\nsecrets:\n  \
                    key:\n    file: ${PROJECT_BASE_PATH}/secrets/key\n";
        let r = references("web", &rendered(text)).unwrap();
        let shared =
            |v: &[Reference], n: &str| v.iter().find(|r| r.name == n).unwrap().shared_with.clone();
        assert!(shared(&r.networks, "front").is_empty());
        assert_eq!(shared(&r.networks, "back"), ["db"]);
        assert!(
            r.networks
                .iter()
                .find(|n| n.name == "back")
                .unwrap()
                .external
        );
        assert_eq!(
            r.networks
                .iter()
                .find(|n| n.name == "front")
                .unwrap()
                .detail
                .as_deref(),
            Some("net-front")
        );
        assert!(shared(&r.volumes, "cache").is_empty());
        assert_eq!(r.binds[0].in_project.as_deref(), Some("data"));
        assert_eq!(r.binds[0].shared_with, ["db"], "db's bind lies inside it");
        assert_eq!(r.env_files[0].name, "/srv/app/web.env");
        assert!(shared(&r.env_vars, "TOKEN").is_empty());
        assert_eq!(shared(&r.env_vars, "SHARED"), ["db"]);
        assert_eq!(r.secrets[0].detail.as_deref(), Some("/srv/app/secrets/key"));
        assert_eq!(r.dependents, ["db"]);
        assert!(references("nope", &rendered(text)).is_err());
    }

    fn svc_block(name: &str) -> Block {
        Block::new(
            name,
            vec![
                format!("{name}:"),
                "  image: x".into(),
                "  networks:".into(),
                "    - a".into(),
            ],
            "f",
        )
        .unwrap()
    }

    #[test]
    fn the_edit_keeps_comments_and_follows_the_files_indent() {
        let before = "# head\nname: app\nservices:\n    web:   # the web\n        image: nginx\n\n\
                      # tail comment\nnetworks:\n    a:\n        name: a\n";
        let parsed: Yaml = serde_yaml_ng::from_str(before).unwrap();
        let net = Block::new("b", vec!["b:".into(), "  name: b".into()], "f").unwrap();
        let vol = Block::new("v", vec!["v: {}".into()], "f").unwrap();
        let after = edit(
            "f",
            before,
            &parsed,
            &svc_block("api"),
            &[("networks", vec![net]), ("volumes", vec![vol])],
        )
        .unwrap();
        assert!(after.starts_with("# head\nname: app\nservices:\n    web:   # the web\n"));
        assert!(
            after.contains("        image: nginx\n    api:\n        image: x\n        networks:\n            - a\n"),
            "{after}"
        );
        assert!(after.contains("# tail comment\n"), "{after}");
        assert!(
            after.contains("    a:\n        name: a\n    b:\n        name: b\n"),
            "{after}"
        );
        assert!(after.ends_with("volumes:\n    v: {}\n"), "{after}");
    }

    #[test]
    fn flow_style_anchors_and_tabs_are_edited_by_hand() {
        let refuse = |before: &str| {
            let parsed: Yaml = serde_yaml_ng::from_str(before).unwrap_or_default();
            let e = edit("f", before, &parsed, &svc_block("api"), &[]).unwrap_err();
            assert_eq!(
                crate::error::envelope(&e)["rule"],
                "lifecycle:edit_by_hand",
                "{before}"
            );
        };
        refuse("services: {web: {image: x}}\n");
        let parsed: Yaml =
            serde_yaml_ng::from_str("services:\n  web:\n    image: x\nnetworks: {a: {}}\n")
                .unwrap();
        let net = Block::new("b", vec!["b: {}".into()], "f").unwrap();
        let e = edit(
            "f",
            "services:\n  web:\n    image: x\nnetworks: {a: {}}\n",
            &parsed,
            &svc_block("api"),
            &[("networks", vec![net])],
        )
        .unwrap_err();
        assert_eq!(crate::error::envelope(&e)["rule"], "lifecycle:edit_by_hand");
        assert!(parse_for_edit("f", "x: &a 1\ny: *a\n").is_err());
        assert!(parse_for_edit("f", "a:\n\tb: 1\n").is_err());
    }
}
