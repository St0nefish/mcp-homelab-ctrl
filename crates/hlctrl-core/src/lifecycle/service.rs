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

use hlctrl_priv::proto::docker_ops::{
    ComposeVerb, ContainerRef, ContainerRemoveKind, ContainerRow, PsFilter, RenderItem,
    StandardsSources,
};
use hlctrl_priv::proto::fs_ops::{
    DirCreate, DirCreateParams, DirList, DirListParams, PathResolve, PathResolveParams,
};
use hlctrl_priv::proto::role::{CallerKind, Role};
use hlctrl_priv::proto::types::{Kind, PathRef, ProjectName, RelPath, ServiceName};
use hlctrl_priv::proto::zfs_ops::{ZfsResolvePath, ZfsResolvePathParams};
use hlctrl_priv::yaml::Value as Yaml;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::ctx::LifecycleCtx;
use super::judge::ApprovalAsk;
use super::network_users::{Need, UNCHECKED_FOR_TENANT, stopped_users};
use super::scaffold::{Layout, MountSource, NET_INTERNET, ScaffoldService, VolumeEntry};
use super::storage::Storage;
use super::{Journal, LeftItem, Lifecycle, PlannedStep, RemovalItem, Run, StepEnd};
use crate::error::{HlError, Result};
use crate::files::attrs::{AttrRequest, ProtoAttrs};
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
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub props: BTreeMap<String, String>,
    /// The owner of the directory, dataset or subvolume made (a name or a
    /// numeric id), as `homelab_project_create` takes it.
    #[serde(default)]
    pub owner: Option<String>,
    /// Its group (a name or a numeric id).
    #[serde(default)]
    pub group: Option<String>,
    /// Its mode, three or four octal digits (`0750`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Files written into it before the service starts.
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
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
    /// Write the service into its own include fragment
    /// (`<project dir>/<service>.compose.yaml`) and give the project's
    /// compose file the `include:` entry for it, instead of appending the
    /// service block to that file.
    pub fragment: bool,
}

/// The body of a service create as a file holds it (`hlctrl service-create
/// --file`): the tool's `service`, `networks`, `volumes`, `data`, `start`
/// and `fragment`, in YAML or JSON.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDef {
    pub service: ScaffoldService,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub networks: Vec<NetworkDef>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub volumes: Vec<VolumeDef>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub data: Vec<DataSpec>,
    #[serde(default)]
    pub start: bool,
    #[serde(default)]
    pub fragment: bool,
}

impl ServiceDef {
    /// `text` as YAML (JSON is YAML).
    ///
    /// # Errors
    ///
    /// `InvalidInput` naming what did not parse.
    pub fn parse(text: &str) -> Result<Self> {
        hlctrl_priv::yaml::from_str(text, hlctrl_priv::yaml::Profile::Config).map_err(|e| {
            HlError::InvalidInput {
                message: format!("the service definition does not parse: {e}"),
            }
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
            fragment: self.fragment,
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
            .filter_map(|(_, t, _)| hlctrl_priv::yaml::value(t).ok())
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

/// Parse `text` for an edit: anchors and aliases (as the parser sees them: a
/// `*` or `&` in a comment or a scalar is data), several documents and tabs
/// are refused ("edit by hand").
pub(crate) fn parse_for_edit(path: &str, text: &str) -> Result<Yaml> {
    if let Some(at) = hlctrl_priv::yaml::scan::anchor_or_alias(text) {
        return Err(edit_by_hand(path, at));
    }
    check_layout(&Doc::new(text)).map_err(|why| edit_by_hand(path, why))?;
    hlctrl_priv::yaml::value(text)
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
    read_project(ctx, node, project, true).await
}

/// [`load_project`], with the edit parse only when `edit` is set: without it
/// nothing is refused for its syntax and `parsed` is null. For a call that
/// may rewrite no file.
async fn read_project(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    project: &str,
    edit: bool,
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
    let parsed = if edit {
        parse_for_edit(&resolved.path, &text)?
    } else {
        Yaml::Null
    };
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
    hlctrl_priv::yaml::to_string(v).unwrap_or_default()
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
    // Lexical only: `.`/`..` segments and repeated slashes are resolved on
    // the text, no link is followed.
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let lexical = format!("/{}", parts.join("/"));
    crate::fs::path::NormPath::parse(&lexical).map_or(lexical, |n| n.to_string())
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
        let y: Yaml = hlctrl_priv::yaml::value(text).ok()?;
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
        let parsed: Yaml = hlctrl_priv::yaml::value(&text)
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
        indent_lines(&self.lines, base, step)
    }
}

/// `lines` re-indented: a line at level `n` (2n spaces) gets `base + n *
/// step` spaces. One place decides the step, so a block an update writes is
/// indented exactly as one a create writes.
pub(crate) fn indent_lines(lines: &[String], base: usize, step: usize) -> Vec<String> {
    lines
        .iter()
        .map(|l| {
            let lead = l.len() - l.trim_start_matches(' ').len();
            format!("{}{}", spaces(base + (lead / 2) * step), &l[lead..])
        })
        .collect()
}

/// The child keys of top-level `key`: its line and the indent and lines
/// of its children, or `None` when the file has no such key.
pub(crate) fn top_block(
    doc: &Doc<'_>,
    file: &str,
    key: &str,
) -> Result<Option<(usize, usize, Vec<usize>)>> {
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
    match yaml_edit::verify(doc.text(), &after, &expected) {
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
    /// The owner, group and mode of a directory or subvolume made (a
    /// dataset carries them in `create`).
    pub attrs: AttrRequest,
    /// `attrs` in the helper's terms, converted at plan time so a value the
    /// helper would refuse is refused before any step runs.
    pub proto_attrs: ProtoAttrs,
    /// It exists as asked, holding nothing this call would not write.
    pub exists: bool,
    pub mount: String,
    pub read_only: bool,
    pub seeds: Vec<SeedPlan>,
}

/// The planned write of a service's own include fragment
/// (`<service>.compose.yaml`), for a create with `fragment`.
#[derive(Debug, Clone)]
pub struct FragmentWrite {
    /// Relative to the project directory; what the `include:` entry names.
    pub rel: String,
    /// Absolute.
    pub abs: String,
    /// The file as the caller resolves it for a write.
    pub resolved: ResolvedFile,
    /// What it holds now; `None` when it is not there.
    pub before: Option<String>,
    pub after: String,
    /// It already holds `after`.
    pub present: bool,
}

/// A planned create: what the steps act on.
pub struct ServiceCreatePlan {
    pub req: ServiceCreateReq,
    pub project: ProjectCompose,
    pub service: ServiceName,
    pub data: Vec<DataPlan>,
    /// The compose file after the edit; `None` when it already defines the
    /// service as asked. With `fragment`, the file only gains the `include:`
    /// entry, and `None` means the entry is already there.
    pub after: Option<String>,
    /// The service's own fragment, for a create with `fragment`.
    pub fragment: Option<FragmentWrite>,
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

/// The project's dataset: the one mounted exactly at its directory (ZFS
/// only); `None` when the helper says the directory is not a dataset's
/// mountpoint.
///
/// # Errors
///
/// Any failure of the lookup (a refusal, an internal error, a node that
/// cannot be reached, a reply without the dataset's mount point): never read
/// as "no dataset", which would plan the data as plain directories.
async fn project_dataset(
    ctx: &LifecycleCtx<'_>,
    p: &ProjectCompose,
    storage: Storage,
) -> Result<Option<DatasetName>> {
    if storage != Storage::Zfs {
        return Ok(None);
    }
    let r = ctx
        .client(&p.node)?
        .call::<ZfsResolvePath>(&ZfsResolvePathParams {
            path: p.dir_ref.clone(),
            role: ctx.role_for(&p.project),
        })
        .await?;
    super::storage::own_dataset(&p.node, r, &p.dir)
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
    let attrs = AttrRequest::parse(d.owner.as_deref(), d.group.as_deref(), d.mode.as_deref())?;
    let proto_attrs = attrs.to_proto()?;
    let (dataset, create) = match (kind, project_ds) {
        (DataKind::Dataset, Some(parent)) => {
            let name = format!("{parent}/{}", d.name);
            let ds = DatasetName::parse(&name).map_err(|e| invalid(e.to_string()))?;
            let create = CreateRequest::parse(
                &name,
                None,
                d.owner.as_deref(),
                d.group.as_deref(),
                d.mode.as_deref(),
                &d.props,
                ctx.caller.clone(),
            )?;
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
            DataKind::Subvolume => {
                super::storage::is_subvolume(ctx, &p.node, &at, role.clone()).await?
            }
            // A failed lookup is the error, never "not the dataset".
            DataKind::Dataset => {
                let r = client
                    .call::<ZfsResolvePath>(&ZfsResolvePathParams {
                        path: at.clone(),
                        role: role.clone(),
                    })
                    .await?;
                let own = super::storage::own_dataset(&p.node, r, &abs)?;
                own.is_some()
                    && own.as_ref().map(ToString::to_string)
                        == dataset.as_ref().map(ToString::to_string)
            }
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
        attrs,
        proto_attrs,
        exists,
        mount,
        read_only: d.read_only,
        seeds,
    })
}

/// `rel` (beneath the project directory) resolved for a write as the
/// caller.
pub(crate) async fn seed_file(
    ctx: &LifecycleCtx<'_>,
    p: &ProjectCompose,
    rel: &str,
) -> Result<ResolvedFile> {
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

/// The file a fragment create writes a service into, relative to the
/// project directory.
pub const FRAGMENT_SUFFIX: &str = ".compose.yaml";

/// The top-level `networks` keys the rendered service block joins.
fn joined_nets(block: &Block) -> Vec<String> {
    block
        .value
        .get("networks")
        .and_then(Yaml::as_mapping)
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The block that declares `key` in a fragment exactly as `def` declares it
/// in the project's main file. The fragment then renders on its own, and
/// merging it into the main file changes nothing: a copy of a declaration is
/// the same declaration.
///
/// `source` is the main file's text, where `def` was read from as the
/// top-level `networks.<key>`. The value holds no tag, so a declaration
/// with a custom tag in it (`!reset`, `!override`, on the key or any node
/// beneath), or on the `networks` section itself (`networks: !override`, or
/// a tag on the `networks` key), is refused rather than copied without it.
fn copied_block(file: &str, key: &str, def: &Yaml, source: &str) -> Result<Block> {
    let section = format!("s{:?}", "networks");
    let prefix = [section.clone(), format!("s{key:?}")];
    let on_section = |path: &[String]| match path {
        [s] => *s == section,
        [s, q] => *s == section && q == "?",
        _ => false,
    };
    if let Some(site) = hlctrl_priv::yaml::scan::tag_sites(source)
        .into_iter()
        .find(|s| s.path.starts_with(&prefix) || on_section(&s.path))
    {
        return Err(edit_by_hand(
            file,
            format!(
                "the declaration of network {key} holds the tag {}, which a copy would drop",
                site.tag
            ),
        ));
    }
    let lines = match def {
        Yaml::Null => vec![format!("{key}: {{}}")],
        Yaml::Mapping(m) if m.is_empty() => vec![format!("{key}: {{}}")],
        Yaml::Mapping(_) => {
            let body = hlctrl_priv::yaml::to_string(def).map_err(|e| {
                edit_by_hand(
                    file,
                    format!("the declaration of {key} does not render ({e})"),
                )
            })?;
            let mut lines = vec![format!("{key}:")];
            lines.extend(body.lines().map(|l| format!("  {l}")));
            lines
        }
        _ => {
            return Err(edit_by_hand(
                file,
                format!("network {key} is not a mapping"),
            ));
        }
    };
    let b = Block::new(key, lines, file)?;
    if &b.value != def {
        return Err(edit_by_hand(
            file,
            format!("the copy of the {key} declaration is not what {file} holds"),
        ));
    }
    Ok(b)
}

/// The text of a service's own compose fragment: the service under
/// `services`, then each section's declarations under its own key. The
/// layout is the tool's own: 2-space steps, block style throughout.
fn fragment_text(service: &Block, decls: &[(&str, Vec<Block>)]) -> String {
    let mut text = String::from("services:\n");
    text.push_str(&service.at(2, 2).join("\n"));
    text.push('\n');
    for (key, blocks) in decls {
        if blocks.is_empty() {
            continue;
        }
        text.push_str(&format!("{key}:\n"));
        for b in blocks {
            text.push_str(&b.at(2, 2).join("\n"));
            text.push('\n');
        }
    }
    text
}

/// The text of `before` (parsed: `parsed`) with `item` added to its
/// top-level `include:` sequence, or with an `include:` key holding it when
/// the file has none.
fn add_include(file: &str, before: &str, parsed: &Yaml, item: &str) -> Result<String> {
    let doc = Doc::new(before);
    check_layout(&doc).map_err(|why| edit_by_hand(file, why))?;
    let top = doc.top_level();
    let change = match doc.find_key(&top, 0, "include") {
        None => Change::insert(
            doc.len(),
            vec!["include:".to_string(), format!("  - {item}")],
            0,
        ),
        Some((line, Form::Block)) => {
            let end = doc.block_end(line, 0);
            let (ind, children) = doc.children(line, end).unwrap_or((2, Vec::new()));
            let ind = if children.is_empty() { 2 } else { ind };
            doc.append_to_block(line, vec![format!("{}- {item}", spaces(ind))], 0)
        }
        Some((_, _)) => {
            return Err(edit_by_hand(
                file,
                "the top-level `include` is not in block style",
            ));
        }
    };
    let mut expected = parsed.clone();
    let seq = match expected.get_mut("include") {
        Some(v @ Yaml::Null) => {
            *v = Yaml::Sequence(Default::default());
            v.as_sequence_mut()
        }
        Some(v) => v.as_sequence_mut(),
        None => {
            if let Yaml::Mapping(m) = &mut expected {
                m.insert(
                    Yaml::String("include".to_string()),
                    Yaml::Sequence(Default::default()),
                );
            }
            expected.get_mut("include").and_then(Yaml::as_sequence_mut)
        }
    }
    .ok_or_else(|| edit_by_hand(file, "the top-level `include` is not a sequence"))?;
    seq.push(Yaml::String(item.to_string()));
    let after = render(&doc, vec![change]);
    match yaml_edit::verify(doc.text(), &after, &expected) {
        Ok(()) => Ok(after),
        Err(Mismatch::Unparsable(e)) => Err(edit_by_hand(
            file,
            format!("the edited file would not parse ({e})"),
        )),
        Err(Mismatch::Differs) => Err(edit_by_hand(
            file,
            "the edit would change more than the include entry (an unusual layout)",
        )),
    }
}

/// Whether `parsed`'s `include` already names `abs`.
fn already_included(parsed: &Yaml, file: &str, abs: &str) -> Result<bool> {
    let Some(items) = parsed.get("include").and_then(Yaml::as_sequence) else {
        return Ok(false);
    };
    for item in items {
        let path = include_path(file, item).ok_or_else(|| {
            edit_by_hand(file, "its `include` holds an item this tool cannot read")
        })?;
        if path == abs {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The fragment a `fragment` create writes: its text and what it holds now,
/// and whether the project's main file already includes it. Nothing is
/// written and nothing else is refused beyond the file that is already there
/// with other content.
async fn plan_fragment(
    ctx: &LifecycleCtx<'_>,
    p: &ProjectCompose,
    file: &str,
    rel: &str,
    block: &Block,
    (nets, vols): (&[Block], &[Block]),
    declared_nets: &BTreeMap<String, Yaml>,
) -> Result<(FragmentWrite, bool)> {
    let resolved = seed_file(ctx, p, rel).await?;
    let before = if resolved.exists {
        Some(
            crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved)
                .await?
                .content,
        )
    } else {
        None
    };
    // A project network the service joins that this call does not declare
    // itself is copied in, so the fragment renders on its own and merging it
    // into the main file changes nothing.
    let copied = joined_nets(block)
        .into_iter()
        .filter(|k| !nets.iter().any(|n| n.key == *k))
        .filter_map(|k| declared_nets.get(&k).cloned().map(|d| (k, d)))
        .map(|(k, d)| copied_block(&resolved.path, &k, &d, &p.text))
        .collect::<Result<Vec<_>>>()?;
    let mut frag_nets = nets.to_vec();
    frag_nets.extend(copied);
    let after = fragment_text(
        block,
        &[("networks", frag_nets), ("volumes", vols.to_vec())],
    );
    if let Some(held) = &before
        && held != &after
    {
        return Err(refusal(
            "file_differs",
            format!(
                "{} exists with other content; this call would write service {service} into it. \
                 Remove it, or edit it by hand",
                resolved.path,
                service = block.key
            ),
        ));
    }
    let present = before.as_deref() == Some(after.as_str());
    let included = already_included(&p.parsed, file, &resolved.path)?;
    Ok((
        FragmentWrite {
            rel: rel.to_string(),
            abs: resolved.path.clone(),
            resolved,
            before,
            after,
            present,
        },
        included,
    ))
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

    let project_ds = project_dataset(ctx, &p, storage).await?;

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
    let mut frag = None;
    // The main file with the service and this call's declarations added:
    // what is written without `fragment`, and the model compose reaches from
    // fragment plus `include:` with `fragment`.
    let mut merged: Option<String> = None;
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
            let nets = new_nets
                .iter()
                .map(|n| network_block(&file, n))
                .collect::<Result<Vec<_>>>()?;
            let vols = new_vols
                .iter()
                .map(|v| volume_block(&file, v))
                .collect::<Result<Vec<_>>>()?;
            if !req.fragment {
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
                let m = edit(
                    &file,
                    &p.text,
                    &p.parsed,
                    &block,
                    &[("networks", nets), ("volumes", vols)],
                )?;
                merged = Some(m.clone());
                Some(m)
            } else {
                let rel = format!("{}{FRAGMENT_SUFFIX}", s.name);
                let (f, included) =
                    plan_fragment(ctx, &p, &file, &rel, &block, (&nets, &vols), &declared_nets)
                        .await?;
                // The service is the project's already, from another of its
                // files, unless it is this fragment and the file includes it:
                // that is the same call run again.
                if !included && p.rendered.services().contains_key(&s.name) {
                    return Err(refusal(
                        "service_exists",
                        format!(
                            "project {} already has a service {} (from another of its compose \
                             files); pick another name",
                            p.project, s.name
                        ),
                    ));
                }
                let after = if included {
                    None
                } else {
                    let m = edit(
                        &file,
                        &p.text,
                        &p.parsed,
                        &block,
                        &[("networks", nets), ("volumes", vols)],
                    )?;
                    merged = Some(m);
                    Some(add_include(&file, &p.text, &p.parsed, &f.abs)?)
                };
                frag = Some(f);
                after
            }
        }
    };
    // What the node renders for the judgment. A fragment create writes the
    // service into the fragment, but compose merges that fragment into
    // exactly `merged` when it reads the `include:` entry, so the caller's
    // rules and the standards are judged on that model; the include layout
    // itself is checked again by the write gate and by `verify`. Nothing to
    // write means the project as it stands is the candidate.
    let rendered_as = match &frag {
        Some(f) if after.is_some() || !f.present => merged.clone(),
        Some(_) => None,
        None => after.clone(),
    };

    // The candidate as the node renders it, judged for the caller.
    let report_shared = ctx.judge.report_shared(&p.node);
    let candidate = match &rendered_as {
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
        return Err(crate::approval_gate::bind_denied_of(
            &p.resolved,
            candidate.refusals.clone(),
        ));
    }
    // The standards as the write gate judges them: a tenant is refused an
    // error finding; the admin is warned of what the call adds.
    let gate = ctx
        .judge
        .write_gate()
        .with_standards(ctx.standards)
        .with_file_rules(ctx.file_rules);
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
                caller_props.extend(create.relaxed_props(&zfs.ttl_property().await?));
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
    let declares = if declares.is_empty() {
        String::new()
    } else {
        format!(", declaring {}", declares.join(" and "))
    };
    match &frag {
        // The fragment first: one nothing includes is inert, a dangling
        // `include:` entry breaks every compose call on the project.
        Some(f) => {
            steps.push(PlannedStep::new(
                "fragment",
                format!("write {}{declares}", f.abs),
            ));
            steps.push(PlannedStep::new(
                "compose",
                format!("include {} in {file}", f.rel),
            ));
        }
        None => {
            steps.push(PlannedStep::new(
                "compose",
                format!("add service {} to {file}{declares}", s.name),
            ));
        }
    }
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
    let new_items: Vec<RenderItem> = if rendered_as.is_some() {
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
        service: None,
    };
    let mut writes: Vec<&str> = after.iter().map(String::as_str).collect();
    if let Some(f) = &frag {
        writes.push(&f.after);
    }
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
        fragment: frag,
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
            super::storage::create(ctx, node, Storage::Btrfs, &d.at, &d.abs, &d.attrs).await
        }
        _ => {
            let attrs = d.proto_attrs.clone();
            ctx.client(node)?
                .call::<DirCreate>(&DirCreateParams {
                    path: d.at.clone().into(),
                    owner: attrs.owner,
                    group: attrs.group,
                    mode: attrs.mode,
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
            ctx.judge
                .write_gate()
                .with_standards(ctx.standards)
                .with_file_rules(ctx.file_rules),
            crate::files::apply::MissingParents::Refuse,
        )
        .await?;
        written.push(resolved.path);
    }
    if written.is_empty() {
        return Ok(StepEnd::Skipped("every file holds its content".into()));
    }
    Ok(StepEnd::Done(json!({"written": written})))
}

/// Write the service's own compose fragment (`fragment: true`). It runs
/// before the main file takes the `include:` entry: a fragment nothing
/// includes is inert, a `include:` of a file that is not there is a project
/// that composes nothing.
async fn write_fragment(
    ctx: &LifecycleCtx<'_>,
    plan: &ServiceCreatePlan,
    f: &FragmentWrite,
) -> Result<StepEnd> {
    if f.present {
        return Ok(StepEnd::Skipped(format!(
            "{} already defines {} as asked",
            f.abs, plan.service
        )));
    }
    let entry = ctx.entry(&plan.project.node)?.clone();
    let change = crate::files::change::write_validated(
        ctx.runner.as_ref(),
        &entry,
        &f.resolved,
        f.before.as_deref().unwrap_or(""),
        &f.after,
        &AttrRequest::default(),
        ctx.holder(CREATE_OP),
        None,
        ctx.judge
            .write_gate()
            .with_standards(ctx.standards)
            .with_file_rules(ctx.file_rules),
        crate::files::apply::MissingParents::Refuse,
    )
    .await?;
    let v = change.to_value(Value::Null);
    Ok(StepEnd::Done(json!({
        "path": f.abs, "created": f.before.is_none(),
        "diff": v["diff"], "snapshot": v["snapshot"],
    })))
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
    if let Some(f) = &plan.fragment {
        run.step("fragment", write_fragment(ctx, &plan, f)).await;
    }
    run.step("compose", async {
        let Some(after) = &plan.after else {
            return Ok(StepEnd::Skipped(match &plan.fragment {
                Some(f) => format!("{} already includes {}", p.resolved.path, f.rel),
                None => format!(
                    "{} already defines {} as asked",
                    p.resolved.path, plan.service
                ),
            }));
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
            ctx.judge
                .write_gate()
                .with_standards(ctx.standards)
                .with_file_rules(ctx.file_rules),
            crate::files::apply::MissingParents::Refuse,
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

// ===========================================================================
// Removal
// ===========================================================================

/// The changelog and lock-holder op of a removal.
pub const REMOVE_OP: &str = "service.remove";

/// A service removal (`homelab_service_remove` / `hlctrl service-remove`).
#[derive(Debug, Clone)]
pub struct ServiceRemoveReq {
    pub node: String,
    pub project: String,
    pub service: String,
    /// Remove the service's own data too: the directories bound into it
    /// beneath the project directory, its child datasets or subvolumes and
    /// its named volumes. `false` keeps them (listed in `kept`).
    pub remove_data: bool,
    /// The digest a preflight returned: the call runs only the plan it
    /// names, `denied` (rule `lifecycle:plan_changed`) when the plan made
    /// now differs.
    pub plan_digest: Option<String>,
}

impl Default for ServiceRemoveReq {
    fn default() -> Self {
        Self {
            node: String::new(),
            project: String::new(),
            service: String::new(),
            remove_data: true,
            plan_digest: None,
        }
    }
}

/// How a path of the service is removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathAction {
    /// A directory and everything in it (`dir.remove_tree`, the admin's).
    Tree,
    /// An empty directory (`dir.remove`).
    EmptyDir,
    /// A regular file (`file.remove`).
    File,
}

/// One path a removal takes.
#[derive(Debug, Clone)]
pub struct PathRemoval {
    /// Relative to the project directory.
    pub rel: String,
    pub abs: String,
    pub action: PathAction,
}

/// A child dataset or subvolume a removal destroys.
#[derive(Debug, Clone)]
pub enum StorageRemoval {
    Dataset { dataset: DatasetName, abs: String },
    Subvolume { at: PathRef, abs: String },
}

/// One container of an orphan-only removal: its service is gone from the
/// project's render, so the helper's `docker.container_remove` takes it.
#[derive(Debug, Clone)]
pub struct OrphanRemoval {
    /// The container name, as `docker ps` lists it.
    pub name: String,
    /// The full id the plan read; the helper resolves the name again.
    pub id: String,
    /// Its state when the plan was made.
    pub state: String,
    /// It was running: the helper stops it first, which is what removing the
    /// service asks for.
    pub stop: bool,
}

/// One compose file the removal rewrites.
#[derive(Debug, Clone)]
pub struct FileWrite {
    pub resolved: ResolvedFile,
    /// What the plan read: the write is compare-and-swapped on it.
    pub before: String,
    pub after: String,
}

/// The `.env` keys a removal takes out.
#[derive(Debug, Clone)]
pub struct EnvEdit {
    pub resolved: ResolvedFile,
    pub before: String,
    pub after: String,
    pub keys: Vec<String>,
}

/// A planned removal: what the steps act on.
pub struct ServiceRemovePlan {
    pub req: ServiceRemoveReq,
    pub project: ProjectCompose,
    pub service: ServiceName,
    pub paths: Vec<PathRemoval>,
    /// Docker names.
    pub volumes: Vec<String>,
    pub networks: Vec<String>,
    pub stores: Vec<StorageRemoval>,
    /// In the order they are written: the files that define the service,
    /// then those that only declare what it used.
    pub writes: Vec<FileWrite>,
    /// Included fragments the removal empties: deleted after the file that
    /// includes them stops including them.
    pub deletes: Vec<ResolvedFile>,
    pub env: Option<EnvEdit>,
    /// The containers of an orphan-only removal: a service the render no
    /// longer defines, whose containers still carry its labels. Empty for a
    /// service the render defines; one step per container, and nothing else
    /// but `volumes` and `networks` is removed.
    pub orphans: Vec<OrphanRemoval>,
    pub removed: Vec<RemovalItem>,
    pub kept: Vec<RemovalItem>,
    pub left: Vec<LeftItem>,
    pub steps: Vec<PlannedStep>,
    pub warnings: Vec<String>,
    pub ask: ApprovalAsk,
    pub digest: String,
}

impl ServiceRemovePlan {
    /// The plan as a journal of steps not run, with what it removes, keeps
    /// and leaves, its warnings and its digest.
    pub fn journal(&self) -> Journal {
        let mut j = Journal::planned(
            Lifecycle::ServiceRemove,
            &self.project.node,
            self.project.project.as_str(),
            &self.steps,
        );
        j.warnings = self.warnings.clone();
        j.removed = self.removed.clone();
        j.kept = self.kept.clone();
        j.left_for_you = self.left.clone();
        j.plan_digest = Some(self.digest.clone());
        j
    }
}

/// `path` is `dir` or lies beneath it.
fn under(path: &str, dir: &str) -> bool {
    path == dir || path.starts_with(&format!("{}/", dir.trim_end_matches('/')))
}

/// What one compose file loses in a removal.
#[derive(Debug, Default, Clone)]
struct Removals {
    service: Option<String>,
    /// `(section, key)`: top-level declarations.
    decls: Vec<(String, String)>,
    /// Indexes into the file's `include` sequence.
    include: Vec<usize>,
}

impl Removals {
    fn is_empty(&self) -> bool {
        self.service.is_none() && self.decls.is_empty() && self.include.is_empty()
    }
}

/// The text of `before` (parsed: `parsed`) with `r` removed, and the value
/// it parses to; comments kept above a removed key are warned of.
fn remove_keys(
    file: &str,
    before: &str,
    parsed: &Yaml,
    r: &Removals,
) -> Result<(String, Yaml, Vec<String>)> {
    let doc = Doc::new(before);
    check_layout(&doc).map_err(|why| edit_by_hand(file, why))?;
    let mut expected = parsed.clone();
    let mut changes = Vec::new();
    let mut warnings = Vec::new();
    let mut by_section: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    if let Some(s) = &r.service {
        by_section.entry("services").or_default().push(s);
    }
    for (section, key) in &r.decls {
        by_section
            .entry(section.as_str())
            .or_default()
            .push(key.as_str());
    }
    let mut push = |(c, w): (Change, Option<String>)| {
        changes.push(c);
        warnings.extend(w);
    };
    for (section, keys) in by_section {
        let Some((line, ind, children)) = top_block(&doc, file, section)? else {
            return Err(edit_by_hand(
                file,
                format!("its top-level `{section}` is not on a line of its own"),
            ));
        };
        let map = expected
            .get_mut(section)
            .and_then(Yaml::as_mapping_mut)
            .ok_or_else(|| edit_by_hand(file, format!("`{section}` is not a mapping")))?;
        let mut lines = Vec::new();
        for k in keys {
            let (l, _) = doc.find_key(&children, ind, k).ok_or_else(|| {
                edit_by_hand(
                    file,
                    format!("`{section}.{k}` is not a key line of its own"),
                )
            })?;
            lines.push(l);
            map.remove(k);
        }
        if map.is_empty() {
            push(doc.remove_block(line));
            if let Yaml::Mapping(m) = &mut expected {
                m.remove(section);
            }
        } else {
            for l in lines {
                push(doc.remove_block(l));
            }
        }
    }
    if !r.include.is_empty() {
        let top = doc.top_level();
        let Some((line, Form::Block)) = doc.find_key(&top, 0, "include") else {
            return Err(edit_by_hand(file, "its `include` is not in block style"));
        };
        let end = doc.block_end(line, 0);
        let first = doc
            .first_content(line, end)
            .ok_or_else(|| edit_by_hand(file, "its `include` is empty"))?;
        let ind = doc.indent(first);
        let items: Vec<usize> = (first..end)
            .filter(|&i| !doc.noise(i) && doc.indent(i) == ind)
            .filter(|&i| {
                let b = &doc.body(i)[ind..];
                b == "-" || b.starts_with("- ")
            })
            .collect();
        let seq = expected
            .get_mut("include")
            .and_then(Yaml::as_sequence_mut)
            .ok_or_else(|| edit_by_hand(file, "its `include` is not a sequence"))?;
        if items.len() != seq.len() {
            return Err(edit_by_hand(
                file,
                "its `include` items are not one per line",
            ));
        }
        let mut idx = r.include.clone();
        idx.sort_unstable();
        idx.dedup();
        if idx.len() == seq.len() {
            push(doc.remove_block(line));
            if let Yaml::Mapping(m) = &mut expected {
                m.remove("include");
            }
        } else {
            for &i in idx.iter().rev() {
                seq.remove(i);
                push(doc.remove_item(items[i]));
            }
        }
    }
    let after = render(&doc, changes);
    // A file left with no key parses to null, not to an empty mapping.
    let emptied = expected.as_mapping().is_some_and(|m| m.is_empty())
        && hlctrl_priv::yaml::value(&after).is_ok_and(|v| v.is_null());
    match yaml_edit::verify(doc.text(), &after, &expected) {
        Ok(()) => Ok((after, expected, warnings)),
        Err(_) if emptied => Ok((after, expected, warnings)),
        Err(Mismatch::Unparsable(e)) => Err(edit_by_hand(
            file,
            format!("the edited file would not parse ({e})"),
        )),
        Err(Mismatch::Differs) => Err(edit_by_hand(
            file,
            "the edit would change more than the removal (an unusual layout)",
        )),
    }
}

/// Whether any service definition of `y` other than `except` references the
/// top-level declaration `section`.`key`: a `networks` key it joins, or a
/// named volume it mounts (in the mapping form or the short `source:target`
/// form).
fn decl_used(y: &Yaml, except: &str, section: &str, key: &str) -> bool {
    let Some(services) = y.get("services").and_then(Yaml::as_mapping) else {
        return false;
    };
    services.iter().any(|(name, def)| {
        name.as_str() != Some(except)
            && match section {
                "networks" => match def.get("networks") {
                    Some(Yaml::Mapping(m)) => m.iter().any(|(k, _)| k.as_str() == Some(key)),
                    Some(Yaml::Sequence(s)) => s.iter().any(|v| v.as_str() == Some(key)),
                    _ => false,
                },
                "volumes" => def
                    .get("volumes")
                    .and_then(Yaml::as_sequence)
                    .into_iter()
                    .flatten()
                    .any(|v| match v {
                        Yaml::Mapping(m) => m.get("source").and_then(Yaml::as_str) == Some(key),
                        Yaml::String(s) => s.split(':').next() == Some(key),
                        _ => false,
                    }),
                _ => false,
            }
    })
}

/// Whether a compose file holds nothing once edited: no key, or only
/// empty ones.
fn holds_nothing(y: &Yaml) -> bool {
    match y {
        Yaml::Null => true,
        Yaml::Mapping(m) => m.values().all(|v| match v {
            Yaml::Null => true,
            Yaml::Mapping(x) => x.is_empty(),
            Yaml::Sequence(x) => x.is_empty(),
            _ => false,
        }),
        _ => false,
    }
}

/// The path an `include` item names (a plain path, or `path:` holding
/// one), absolute against the including file's directory.
pub(super) fn include_path(including: &str, item: &Yaml) -> Option<String> {
    let raw = match item {
        Yaml::String(s) => s.clone(),
        Yaml::Mapping(m) => m.get("path")?.as_str()?.to_string(),
        _ => return None,
    };
    let abs = if raw.starts_with('/') {
        raw
    } else {
        let parent = including.rsplit_once('/').map_or("", |(d, _)| d);
        format!("{parent}/{}", raw.trim_start_matches("./"))
    };
    Some(crate::fs::path::NormPath::parse(&abs).map_or(abs, |n| n.to_string()))
}

/// The containers of `service` now: name and state.
pub(crate) async fn service_containers(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    project: &ProjectName,
    service: &str,
) -> Result<Vec<(String, String)>> {
    let entry = ctx.entry(node)?;
    Ok(crate::discovery::ps_on_node(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        PsFilter::Project(project.clone()),
        true,
    )
    .await?
    .into_iter()
    .filter(|c| {
        c.project.as_deref() == Some(project.as_str()) && c.service.as_deref() == Some(service)
    })
    .map(|c| (c.name, c.state))
    .collect())
}

/// `rel` beneath the project directory, as the helper names it.
fn rel_ref(p: &ProjectCompose, rel: &str) -> Result<PathRef> {
    Ok(PathRef {
        root: p.dir_ref.root.clone(),
        rel: p
            .dir_ref
            .rel
            .join_rel(rel)
            .map_err(|e| invalid(e.to_string()))?,
    })
}

/// A candidate path of the service, before it is classified.
struct Candidate {
    kind: &'static str,
    abs: String,
    /// Data (a bind), which `remove_data: false` keeps.
    data: bool,
}

fn joined(v: &[String]) -> String {
    v.join(", ")
}

/// Plan a removal: every read and every refusal; nothing changes.
///
/// A service the render does not define is not a refusal on its own: when
/// the project's containers still carry its labels the plan is their removal
/// (`plan_orphans`), and only when none does is it `not_found`.
///
/// # Errors
///
/// `not_found` (the project, the service and no container carrying it),
/// `denied` with rule
/// `lifecycle:last_service`, `lifecycle:service_has_dependents`,
/// `lifecycle:edit_by_hand`, `lifecycle:destroy_blocked`,
/// `lifecycle:plan_changed`; `bind_denied` (a tenant's render); the reads'.
pub async fn plan_remove(
    ctx: &LifecycleCtx<'_>,
    req: ServiceRemoveReq,
) -> Result<ServiceRemovePlan> {
    if req.service.contains(['*', '?', '[']) {
        return Err(invalid(format!(
            "service {:?}: wildcards are not expanded; name the service",
            req.service
        )));
    }
    let service = ServiceName::parse(&req.service).map_err(|e| invalid(e.to_string()))?;
    let s = service.as_str().to_string();
    let mut p = read_project(ctx, &req.node, &req.project, false).await?;
    let node = p.node.clone();
    let services = p.rendered.services();
    if !services.contains_key(&s) {
        return plan_orphans(ctx, req, p, service).await;
    }
    // Only now is a file about to be rewritten.
    p.parsed = parse_for_edit(&p.resolved.path, &p.text)?;
    if services.len() == 1 {
        return Err(refusal(
            "last_service",
            format!(
                "{s} is the only service of {}: removing it would leave a project with none; \
                 take the project off the node whole with homelab_project_teardown",
                p.project
            ),
        ));
    }
    let refs = references(&s, &p.rendered)?;
    let mut dependents = refs.dependents.clone();
    for (name, def) in &services {
        if *name == s {
            continue;
        }
        let mode = def.get("network_mode").and_then(Value::as_str);
        let from = def
            .get("volumes_from")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|v| v.split(':').next() == Some(s.as_str()));
        if mode == Some(format!("service:{s}").as_str()) || from {
            dependents.push(name.clone());
        }
    }
    dependents.sort();
    dependents.dedup();
    if !dependents.is_empty() {
        let mut data = crate::error::ErrorData::new();
        data.insert("rule".into(), "lifecycle:service_has_dependents".into());
        data.insert("reason".into(), "service_has_dependents".into());
        data.insert("dependents".into(), json!(dependents));
        return Err(HlError::Denied {
            message: format!(
                "service {s} of {} is needed by {} (depends_on, network_mode or volumes_from); \
                 remove those first, or drop the dependency with homelab_file_edit",
                p.project,
                joined(&dependents)
            ),
            data,
        });
    }

    let entry = ctx.entry(&node)?.clone();
    let storage = Storage::of(&entry);
    let tenant = ctx.caller.kind() == CallerKind::Tenant;
    let undo = match storage {
        Storage::Directory => "no undo: the node takes no snapshot",
        _ => "restorable from its pre- snapshot",
    };
    let project_ds = project_dataset(ctx, &p, storage).await?;
    let client = ctx.client(&node)?;
    let role = ctx.role_for(&p.project);
    let own: BTreeSet<String> = service_containers(ctx, &node, &p.project, &s)
        .await?
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    let raw: Vec<(String, Yaml)> = p
        .rendered
        .files
        .iter()
        .filter_map(|(path, t, _)| Some((path.clone(), hlctrl_priv::yaml::value(t).ok()?)))
        .collect();
    let declared = |section: &str, key: &str| {
        raw.iter()
            .any(|(_, y)| y.get(section).and_then(|m| m.get(key)).is_some())
    };

    let mut removed = Vec::new();
    let mut kept = Vec::new();
    let mut left = Vec::new();
    let mut warnings = Vec::new();
    let mut drop_decls: Vec<(String, String)> = Vec::new();

    // Networks: the project's own that only this service joins.
    let mut networks = Vec::new();
    let live_nets = if refs.networks.iter().any(|n| n.exclusive() && !n.external) {
        client.docker_networks(&Role::Admin).await?.networks
    } else {
        Vec::new()
    };
    let docker_name = |n: &Reference| {
        n.detail
            .clone()
            .unwrap_or_else(|| format!("{}_{}", p.project, n.name))
    };
    // The live rows list running members only. The service's own containers
    // go, but `compose rm` leaves its job containers, which count.
    let candidates: BTreeSet<String> = refs
        .networks
        .iter()
        .filter(|n| n.exclusive() && !n.external)
        .map(docker_name)
        .filter(|d| live_nets.iter().any(|r| r.name == *d))
        .collect();
    let leaving: BTreeSet<String> = own
        .iter()
        .filter(|c| !is_job_container(c, p.project.as_str(), &s))
        .cloned()
        .collect();
    let stopped = stopped_users(ctx, &node, &p.project, &candidates, &leaving).await?;
    for n in &refs.networks {
        let docker = docker_name(n);
        if !n.exclusive() {
            kept.push(
                RemovalItem::new("network", &n.name)
                    .detail(docker)
                    .shared(n.shared_with.clone()),
            );
            continue;
        }
        if n.external {
            left.push(LeftItem::new(
                "network",
                &node,
                format!("external network {docker}, which only {s} joined"),
                "it is made outside the project: remove it where it is made, if nothing else \
                 needs it",
            ));
            continue;
        }
        if let Some(row) = live_nets.iter().find(|r| r.name == docker) {
            let others: Vec<String> = row
                .members
                .iter()
                .map(|m| m.container.clone())
                .filter(|c| !own.contains(c))
                .collect();
            if !others.is_empty() {
                let why = if tenant {
                    "other containers are attached to it".to_string()
                } else {
                    format!("other containers are attached to it: {}", joined(&others))
                };
                kept.push(RemovalItem::new("network", &n.name).detail(docker).why(why));
                continue;
            }
            if row.compose_project() != Some(p.project.as_str()) {
                kept.push(
                    RemovalItem::new("network", &n.name)
                        .detail(docker)
                        .why("docker labels it with another project"),
                );
                continue;
            }
            match stopped.of(&docker) {
                Need::None => {}
                Need::By(by) => {
                    kept.push(
                        RemovalItem::new("network", &n.name)
                            .detail(docker)
                            .why(format!("stopped container {} needs it", joined(&by))),
                    );
                    continue;
                }
                Need::Unknown(why) => {
                    left.push(LeftItem::new(
                        "network",
                        &node,
                        format!("network {docker}, which only {s} joined"),
                        &format!("whether a stopped container needs it is not known: {why}"),
                    ));
                    continue;
                }
            }
            if tenant {
                warnings.push(format!("network {docker}: {UNCHECKED_FOR_TENANT}"));
            }
        }
        if declared("networks", &n.name) {
            drop_decls.push(("networks".into(), n.name.clone()));
        }
        removed.push(RemovalItem::new("network", &n.name).detail(docker.clone()));
        networks.push(docker);
    }

    // Named volumes.
    let mut volumes = Vec::new();
    for v in &refs.volumes {
        let docker = v
            .detail
            .clone()
            .unwrap_or_else(|| format!("{}_{}", p.project, v.name));
        if !v.exclusive() {
            kept.push(
                RemovalItem::new("volume", &v.name)
                    .detail(docker)
                    .shared(v.shared_with.clone()),
            );
        } else if v.external {
            left.push(LeftItem::new(
                "volume",
                &node,
                format!("external volume {docker}, which only {s} mounted"),
                "it is made outside the project: remove it with homelab_docker_volume_remove \
                 if nothing else needs it",
            ));
        } else if !req.remove_data {
            kept.push(
                RemovalItem::new("volume", &v.name)
                    .detail(docker)
                    .why("remove_data is false: the service's data stays"),
            );
        } else if tenant {
            left.push(LeftItem::new(
                "volume",
                &node,
                format!("docker volume {docker}, which only {s} mounted"),
                "a docker volume is the operator's to remove (no snapshot holds it): \
                 homelab_docker_volume_remove",
            ));
        } else {
            if declared("volumes", &v.name) {
                drop_decls.push(("volumes".into(), v.name.clone()));
            }
            removed.push(
                RemovalItem::new("volume", &v.name)
                    .detail(docker.clone())
                    .irreversible(true),
            );
            volumes.push(docker);
        }
    }

    // Anonymous volumes (a bare container path): docker names them, and
    // compose removes none of them here.
    for m in services
        .get(&s)
        .and_then(|d| d.get("volumes"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let anonymous = m.get("type").and_then(Value::as_str) == Some("volume")
            && m.get("source")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty);
        if let (true, Some(target)) = (anonymous, m.get("target").and_then(Value::as_str)) {
            left.push(LeftItem::new(
                "anonymous_volume",
                &node,
                format!("the anonymous volume at {target} in {s}"),
                "it stays until its container is removed, then shows as an orphan in \
                 homelab_docker_volumes: remove it there",
            ));
        }
    }

    // What the project and its other services still need: never removed.
    let dir = p.dir.clone();
    let secrets_dir = format!("{dir}/secrets");
    let mut protected: Vec<String> = p.rendered.files.iter().map(|f| f.0.clone()).collect();
    let dot_env = format!("{dir}/.env");
    protected.push(dot_env.clone());
    let raw_yaml: Vec<Yaml> = raw.iter().map(|(_, y)| y.clone()).collect();
    // Another service that reads `.env` whole (`env_file: .env`) needs
    // every key in it, whatever this service interpolates.
    let mut env_reader: Option<String> = None;
    for (name, def) in &services {
        if *name == s {
            continue;
        }
        let other = named_of(&p.rendered, name, def, &raw_yaml);
        if env_reader.is_none() && other.env_files.contains(&dot_env) {
            env_reader = Some(name.clone());
        }
        protected.extend(other.binds.into_iter().map(|b| b.0));
        protected.extend(other.env_files);
        for k in &other.secrets {
            protected.extend(source_file(&p.rendered, "secrets", k));
        }
        for k in &other.configs {
            protected.extend(source_file(&p.rendered, "configs", k));
        }
    }

    // The paths of the service.
    let mut candidates = Vec::new();
    for b in &refs.binds {
        if !b.shared_with.is_empty() {
            kept.push(RemovalItem::new("bind", &b.source).shared(b.shared_with.clone()));
        } else if b.in_project.is_none() {
            left.push(LeftItem::new(
                "bind",
                &node,
                format!("{} (bound into {s} at {})", b.source, b.target),
                "it lies outside the project directory: the removal changes nothing there",
            ));
        } else {
            candidates.push(Candidate {
                kind: "bind",
                abs: b.source.clone(),
                data: true,
            });
        }
    }
    for f in &refs.env_files {
        if !f.exclusive() {
            kept.push(RemovalItem::new("env_file", &f.name).shared(f.shared_with.clone()));
        } else {
            candidates.push(Candidate {
                kind: "env_file",
                abs: f.name.clone(),
                data: false,
            });
        }
    }
    for (section, kind, list) in [
        ("secrets", "secret", &refs.secrets),
        ("configs", "config", &refs.configs),
    ] {
        for r in list {
            if !r.exclusive() {
                kept.push(RemovalItem::new(kind, &r.name).shared(r.shared_with.clone()));
                continue;
            }
            if declared(section, &r.name) {
                drop_decls.push((section.into(), r.name.clone()));
                removed.push(
                    RemovalItem::new(kind, &r.name)
                        .detail(format!("its top-level `{section}` declaration")),
                );
            }
            let Some(file) = &r.detail else { continue };
            if kind == "secret" || under(file, &secrets_dir) {
                left.push(LeftItem::new(
                    "secret",
                    &node,
                    format!("{file} (secret {}, which only {s} used)", r.name),
                    "a secret file is removed with homelab_secret_delete, if nothing else \
                     needs it",
                ));
            } else {
                candidates.push(Candidate {
                    kind: "config_file",
                    abs: file.clone(),
                    data: false,
                });
            }
        }
    }

    let mut paths: Vec<PathRemoval> = Vec::new();
    let mut stores: Vec<StorageRemoval> = Vec::new();
    for c in candidates {
        if !under(&c.abs, &dir) || c.abs == dir {
            if c.abs != dir {
                left.push(LeftItem::new(
                    c.kind,
                    &node,
                    c.abs.clone(),
                    "it lies outside the project directory: the removal changes nothing there",
                ));
            } else {
                kept.push(
                    RemovalItem::new(c.kind, &c.abs).why("it is the project directory itself"),
                );
            }
            continue;
        }
        if under(&c.abs, &secrets_dir) {
            left.push(LeftItem::new(
                c.kind,
                &node,
                c.abs.clone(),
                "it lies in the project's secrets/: remove it with homelab_secret_delete",
            ));
            continue;
        }
        if protected.iter().any(|q| overlaps(&c.abs, q)) {
            kept.push(
                RemovalItem::new(c.kind, &c.abs)
                    .why("it is, holds or lies in a file or bind the project still needs"),
            );
            continue;
        }
        let rel = crate::explore::relative_to(&dir, &c.abs).unwrap_or_default();
        let at = rel_ref(&p, &rel)?;
        let here = client
            .call::<PathResolve>(&PathResolveParams {
                path: at.clone().into(),
                role: role.clone(),
            })
            .await?;
        if !here.exists {
            continue;
        }
        match here.kind {
            Some(Kind::Dir) => {
                if c.data && !req.remove_data {
                    kept.push(
                        RemovalItem::new("bind_dir", &c.abs)
                            .why("remove_data is false: the service's data stays"),
                    );
                    continue;
                }
                // A dataset or subvolume of its own?
                let mut store = None;
                if storage == Storage::Zfs {
                    // A failed lookup is the error: read as "a plain
                    // directory" it would plan a dataset's removal as a
                    // tree removal.
                    let r = client
                        .call::<ZfsResolvePath>(&ZfsResolvePathParams {
                            path: at.clone(),
                            role: role.clone(),
                        })
                        .await?;
                    if let Some(own) = super::storage::own_dataset(&node, r, &c.abs)? {
                        let ds = own.to_string();
                        let child = project_ds
                            .as_ref()
                            .is_some_and(|pd| ds.starts_with(&format!("{pd}/")));
                        if !child {
                            left.push(LeftItem::new(
                                "dataset",
                                &node,
                                format!("dataset {ds} at {}", c.abs),
                                "it is not a child dataset of the project's: destroy it \
                                 with homelab_dataset_destroy if nothing needs it",
                            ));
                            continue;
                        }
                        store = Some(StorageRemoval::Dataset {
                            dataset: own,
                            abs: c.abs.clone(),
                        });
                    }
                } else if storage == Storage::Btrfs
                    && super::storage::is_subvolume(ctx, &node, &at, role.clone()).await?
                {
                    store = Some(StorageRemoval::Subvolume {
                        at: at.clone(),
                        abs: c.abs.clone(),
                    });
                }
                if let Some(st) = store {
                    if tenant {
                        left.push(LeftItem::new(
                            "dataset",
                            &node,
                            format!("the {s} data at {}", c.abs),
                            "a dataset or subvolume is destroyed by the operator \
                             (homelab_dataset_destroy): a grant does not destroy storage",
                        ));
                        continue;
                    }
                    match &st {
                        StorageRemoval::Dataset { dataset, .. } => {
                            let zfs = ctx.zfs(&node, REMOVE_OP).await?;
                            let pre = zfs
                                .dataset_destroy_preflight(dataset)
                                .await
                                .map_err(HlError::from)?;
                            let mut binding: Vec<Value> = pre
                                .unresolved(&Default::default())
                                .into_iter()
                                .filter(|b| {
                                    !matches!(b, crate::fs::destroy::Blocker::ContainerHolder {
                                        container, ..
                                    } if own.contains(container))
                                })
                                .map(|b| serde_json::to_value(b).unwrap_or_default())
                                .collect();
                            binding.extend(
                                pre.datasets
                                    .iter()
                                    .skip(1)
                                    .map(|d| json!({"kind": "nested_dataset", "dataset": d.name})),
                            );
                            if !binding.is_empty() {
                                return Err(super::teardown::blocked(&c.abs, json!(binding)));
                            }
                            removed.push(
                                RemovalItem::new("dataset", &rel)
                                    .detail(dataset.to_string())
                                    .irreversible(true),
                            );
                        }
                        StorageRemoval::Subvolume { .. } => {
                            let binding =
                                super::storage::btrfs_blockers(ctx, &node, &c.abs, &own, false)
                                    .await?;
                            if !binding.is_empty() {
                                return Err(super::teardown::blocked(
                                    &c.abs,
                                    serde_json::to_value(&binding).unwrap_or_default(),
                                ));
                            }
                            removed.push(
                                RemovalItem::new("subvolume", &rel)
                                    .detail(c.abs.clone())
                                    .irreversible(true),
                            );
                        }
                    }
                    stores.push(st);
                    continue;
                }
                let action = if tenant {
                    let listed = client
                        .call::<DirList>(&DirListParams {
                            path: at.clone().into(),
                            role: role.clone(),
                            depth: Default::default(),
                            only: Default::default(),
                        })
                        .await?;
                    if !listed.entries.is_empty() || listed.hidden > 0 {
                        left.push(LeftItem::new(
                            "bind_dir",
                            &node,
                            c.abs.clone(),
                            "it is not empty: a grant removes files and empty directories one \
                             at a time (homelab_file_remove); the operator removes a whole tree",
                        ));
                        continue;
                    }
                    PathAction::EmptyDir
                } else {
                    // Judged as the removal will be: a nested mount, a
                    // hard-linked file or a bound refuses here, nothing done.
                    let resolved = seed_file(ctx, &p, &rel).await?;
                    crate::files::remove::preview_dir_tree(ctx.runner.as_ref(), &resolved).await?;
                    PathAction::Tree
                };
                removed.push(
                    RemovalItem::new("bind_dir", &rel)
                        .detail(c.abs.clone())
                        .irreversible(storage == Storage::Directory),
                );
                paths.push(PathRemoval {
                    rel,
                    abs: c.abs,
                    action,
                });
            }
            Some(Kind::File) => {
                if c.data && !req.remove_data {
                    kept.push(
                        RemovalItem::new("bind_file", &c.abs)
                            .why("remove_data is false: the service's data stays"),
                    );
                    continue;
                }
                let kind = if c.kind == "bind" {
                    "bind_file"
                } else {
                    c.kind
                };
                removed.push(
                    RemovalItem::new(kind, &rel)
                        .detail(c.abs.clone())
                        .irreversible(storage == Storage::Directory),
                );
                paths.push(PathRemoval {
                    rel,
                    abs: c.abs,
                    action: PathAction::File,
                });
            }
            _ => left.push(LeftItem::new(
                c.kind,
                &node,
                c.abs.clone(),
                "it is neither a regular file nor a directory",
            )),
        }
    }
    // A path inside another the removal takes goes with it.
    let outer: Vec<String> = paths
        .iter()
        .filter(|x| x.action != PathAction::File)
        .map(|x| x.abs.clone())
        .chain(stores.iter().map(|st| match st {
            StorageRemoval::Dataset { abs, .. } | StorageRemoval::Subvolume { abs, .. } => {
                abs.clone()
            }
        }))
        .collect();
    paths.retain(|x| !outer.iter().any(|o| *o != x.abs && under(&x.abs, o)));
    paths.sort_by(|a, b| a.abs.cmp(&b.abs));
    paths.dedup_by(|a, b| a.abs == b.abs);

    // The compose files: the service's block out of each that defines it,
    // the declarations only it used out of each that declares them, and an
    // included fragment left with nothing deleted with its `include` entry.
    let sources = p
        .check
        .standards
        .as_ref()
        .ok_or_else(|| HlError::ValidationFailed {
            message: format!("the helper of {node} reports no render of {}", p.project),
        })?;
    let files: Vec<(String, bool)> = sources
        .files
        .iter()
        .map(|f| (f.path.clone(), f.included))
        .collect();
    let mut specs: BTreeMap<String, Removals> = BTreeMap::new();
    for (path, y) in &raw {
        let mut r = Removals::default();
        if y.get("services").and_then(|v| v.get(s.as_str())).is_some() {
            r.service = Some(s.clone());
        }
        for (section, key) in &drop_decls {
            if y.get(section.as_str())
                .and_then(|m| m.get(key.as_str()))
                .is_some()
            {
                r.decls.push((section.clone(), key.clone()));
            }
        }
        // An included fragment that defines the service loses a declaration
        // it only copied from another of the project's compose files, that
        // nothing else in the fragment uses: the other file still declares
        // it, so the project renders the same without it, and the fragment
        // is then empty and goes with its `include` entry.
        if r.service.is_some() && files.iter().any(|(f, inc)| f == path && *inc) {
            for section in ["networks", "volumes"] {
                let keys = y
                    .get(section)
                    .and_then(Yaml::as_mapping)
                    .map(|m| {
                        m.keys()
                            .filter_map(Yaml::as_str)
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                for key in keys {
                    if r.decls.iter().any(|(sec, k)| sec == section && *k == key)
                        || decl_used(y, s.as_str(), section, &key)
                    {
                        continue;
                    }
                    let elsewhere = raw.iter().any(|(other, o)| {
                        other != path && o.get(section).and_then(|m| m.get(key.as_str())).is_some()
                    });
                    if elsewhere {
                        r.decls.push((section.to_string(), key));
                    }
                }
            }
        }
        if !r.is_empty() {
            specs.insert(path.clone(), r);
        }
    }
    if !specs.values().any(|r| r.service.is_some()) {
        return Err(edit_by_hand(
            &p.resolved.path,
            format!("no compose file of the project writes service {s} under `services`"),
        ));
    }
    // Each file to change, read for the write (as the caller resolves it).
    let mut bases: BTreeMap<String, (ResolvedFile, String, Yaml)> = BTreeMap::new();
    let base_of = async |path: &str| -> Result<(ResolvedFile, String, Yaml)> {
        if path == p.resolved.path {
            return Ok((p.resolved.clone(), p.text.clone(), p.parsed.clone()));
        }
        let Some(rel) = crate::explore::relative_to(&dir, path).filter(|r| !r.is_empty()) else {
            return Err(edit_by_hand(path, "it lies outside the project directory"));
        };
        let resolved = seed_file(ctx, &p, &rel).await?;
        let text = crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved)
            .await?
            .content;
        let parsed = parse_for_edit(path, &text)?;
        Ok((resolved, text, parsed))
    };
    for path in specs.keys() {
        bases.insert(path.clone(), base_of(path).await?);
    }
    // Pass 1: which included fragments end up holding nothing.
    let mut deleted: Vec<String> = Vec::new();
    for (path, r) in &specs {
        let included = files.iter().any(|(f, inc)| f == path && *inc);
        if !included {
            continue;
        }
        let (_, text, parsed) = &bases[path];
        let (_, expected, _) = remove_keys(path, text, parsed, r)?;
        if holds_nothing(&expected) {
            deleted.push(path.clone());
        }
    }
    for frag in &deleted {
        let mut found = false;
        for (path, y) in &raw {
            for (i, item) in y
                .get("include")
                .and_then(Yaml::as_sequence)
                .into_iter()
                .flatten()
                .enumerate()
            {
                if include_path(path, item).as_deref() == Some(frag.as_str()) {
                    specs.entry(path.clone()).or_default().include.push(i);
                    found = true;
                }
            }
        }
        if !found {
            return Err(edit_by_hand(
                frag,
                "removing the service empties it, and no compose file includes it by a plain \
                 path this tool can take out",
            ));
        }
    }
    for path in specs.keys() {
        if !bases.contains_key(path) {
            bases.insert(path.clone(), base_of(path).await?);
        }
    }
    // Pass 2: the edits.
    let mut first = Vec::new();
    let mut rest = Vec::new();
    for (path, r) in &specs {
        if deleted.contains(path) {
            continue;
        }
        let (resolved, text, parsed) = &bases[path];
        let (after, _, w) = remove_keys(path, text, parsed, r)?;
        warnings.extend(w.into_iter().map(|w| format!("{path}: {w}")));
        let write = FileWrite {
            resolved: resolved.clone(),
            before: text.clone(),
            after,
        };
        if r.service.is_some() {
            first.push(write);
        } else {
            rest.push(write);
        }
    }
    let writes: Vec<FileWrite> = first.into_iter().chain(rest).collect();
    let deletes: Vec<ResolvedFile> = deleted.iter().map(|d| bases[d].0.clone()).collect();
    for d in &deleted {
        removed.push(
            RemovalItem::new("fragment", d.as_str())
                .detail("an included compose file left with nothing, and its include entry"),
        );
    }

    // The candidate, rendered as the caller, when the main file is the one
    // compose would read it from (an edited fragment is checked by the
    // re-render after the write).
    let fragment_edited = writes
        .iter()
        .any(|w| files.iter().any(|(f, inc)| *inc && *f == w.resolved.path));
    if !fragment_edited && let Some(w) = writes.iter().find(|w| w.resolved.path == p.resolved.path)
    {
        let report_shared = ctx.judge.report_shared(&node);
        if let Some(candidate) = crate::files::validate::validate_compose_shared(
            ctx.runner.as_ref(),
            &p.resolved,
            &w.after,
            report_shared.as_ref(),
        )
        .await?
            && tenant
            && !candidate.refusals.is_empty()
        {
            return Err(crate::approval_gate::bind_denied_of(
                &p.resolved,
                candidate.refusals.clone(),
            ));
        }
    }

    // `.env` keys only this service interpolates.
    let mut env = None;
    let wanted: Vec<&Reference> = refs.env_vars.iter().collect();
    if !wanted.is_empty() {
        let resolved = seed_file(ctx, &p, ".env").await?;
        if resolved.exists {
            let read = if resolved.redaction.is_some() {
                None
            } else {
                match crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved).await {
                    Ok(r) => Some(r.content),
                    Err(HlError::Denied { .. }) => None,
                    Err(e) => return Err(e),
                }
            };
            let key_of = |line: &str| -> Option<String> {
                let body = crate::line::strip_line_ending(line);
                let body = body.strip_prefix("export ").unwrap_or(body);
                body.split_once('=').map(|(k, _)| k.to_string())
            };
            match read {
                None => {
                    let names: Vec<String> = wanted
                        .iter()
                        .filter(|r| r.exclusive() && r.name != BASE_PATH_VAR)
                        .map(|r| r.name.clone())
                        .collect();
                    if !names.is_empty() {
                        left.push(LeftItem::new(
                            "env_key",
                            &node,
                            format!("{} in {}", joined(&names), resolved.path),
                            "the file holds a secret value the file tools do not rewrite: \
                             remove the keys by hand if they are set there",
                        ));
                    }
                }
                Some(text) => {
                    let lines: Vec<&str> = text.split_inclusive('\n').collect();
                    let defined: BTreeSet<String> =
                        lines.iter().filter_map(|l| key_of(l)).collect();
                    let mut drop = BTreeSet::new();
                    for r in wanted.iter().filter(|r| defined.contains(&r.name)) {
                        let item =
                            RemovalItem::new("env_key", &r.name).detail(resolved.path.clone());
                        if r.name == BASE_PATH_VAR {
                            kept.push(item.why("the project's base path"));
                        } else if let Some(reader) = &env_reader {
                            kept.push(
                                item.why(format!("service {reader} reads .env via env_file")),
                            );
                        } else if r.name.starts_with("COMPOSE_") || r.name.starts_with("DOCKER_") {
                            kept.push(item.why("compose reads it"));
                        } else if !r.exclusive() {
                            kept.push(item.shared(r.shared_with.clone()));
                        } else if lines.iter().any(|l| {
                            key_of(l).as_deref() != Some(r.name.as_str())
                                && interpolated_vars(l).contains(&r.name)
                        }) {
                            kept.push(item.why("another .env entry interpolates it"));
                        } else {
                            removed.push(item);
                            drop.insert(r.name.clone());
                        }
                    }
                    if !drop.is_empty() {
                        let after: String = lines
                            .iter()
                            .filter(|l| !key_of(l).is_some_and(|k| drop.contains(&k)))
                            .copied()
                            .collect();
                        env = Some(EnvEdit {
                            resolved,
                            before: text.clone(),
                            after,
                            keys: drop.into_iter().collect(),
                        });
                    }
                }
            }
        }
    }

    // Steps, in the order that lets a re-run finish a partial one: the
    // containers, the data and what docker holds, while the compose file
    // still names the service (a re-run re-traces from it); then the
    // compose files; then `.env` (the compose files stop interpolating its
    // keys first).
    let project = p.project.as_str();
    let mut steps = vec![
        PlannedStep::new("stop", format!("compose stop {project} {s} on {node}")),
        PlannedStep::new(
            "rm",
            format!("compose rm {project} {s} on {node} (its containers)"),
        ),
    ];
    for x in &paths {
        steps.push(PlannedStep::new(
            &format!("path:{}", x.rel),
            match x.action {
                PathAction::Tree => {
                    format!("remove directory {} and everything in it ({undo})", x.abs)
                }
                PathAction::EmptyDir => format!("remove empty directory {}", x.abs),
                PathAction::File => format!("remove file {} ({undo})", x.abs),
            },
        ));
    }
    for v in &volumes {
        steps.push(volume_step(v));
    }
    for n in &networks {
        steps.push(network_step(n));
    }
    for st in &stores {
        match st {
            StorageRemoval::Dataset { dataset, abs } => {
                steps.push(PlannedStep::new(
                    &format!("dataset:{dataset}"),
                    format!(
                        "destroy dataset {dataset} at {abs} with its snapshots (IRREVERSIBLE, \
                         no undo: the project's pre- snapshot does not hold a child dataset)"
                    ),
                ));
                steps.push(PlannedStep::new(
                    &format!("sanoid:{dataset}"),
                    format!("remove the sanoid sections at or under {dataset}"),
                ));
            }
            StorageRemoval::Subvolume { abs, .. } => steps.push(PlannedStep::new(
                &format!("subvolume:{abs}"),
                format!(
                    "delete btrfs subvolume {abs} with its pre- snapshots (IRREVERSIBLE, no undo)"
                ),
            )),
        }
    }
    let mut what = vec![format!(
        "remove service {s} from {}",
        writes
            .iter()
            .filter(|w| specs
                .get(&w.resolved.path)
                .is_some_and(|r| r.service.is_some()))
            .map(|w| w.resolved.path.clone())
            .chain(deleted.iter().cloned())
            .collect::<Vec<_>>()
            .join(", ")
    )];
    let mut decls: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (section, key) in &drop_decls {
        decls.entry(section).or_default().push(key);
    }
    if !decls.is_empty() {
        what.push(format!(
            "drop the declarations it alone used ({})",
            decls
                .iter()
                .map(|(k, v)| format!("{k} {}", v.join(", ")))
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if !deleted.is_empty() {
        what.push(format!(
            "delete {} with its include entry",
            deleted.join(", ")
        ));
    }
    steps.push(PlannedStep::new("compose", what.join("; ")));
    if let Some(e) = &env {
        steps.push(PlannedStep::new(
            "env",
            format!("remove {} from {}", joined(&e.keys), e.resolved.path),
        ));
    }
    steps.push(PlannedStep::new(
        "verify",
        format!("check {project} renders no service {s} and no container of it is left"),
    ));
    removed.insert(
        0,
        RemovalItem::new("container", s.as_str())
            .detail(own.iter().cloned().collect::<Vec<_>>().join(", ")),
    );
    if removed[0].detail.as_deref() == Some("") {
        removed[0].detail = None;
    }

    let mut writes_text: Vec<&str> = writes.iter().map(|w| w.after.as_str()).collect();
    if let Some(e) = &env {
        writes_text.push(&e.after);
    }
    let digest = plan_digest(&steps, &writes_text);
    if let Some(want) = &req.plan_digest
        && *want != digest
    {
        return Err(plan_changed(&s, project, want, &digest));
    }
    let ask = ApprovalAsk {
        op: REMOVE_OP.to_string(),
        node: node.clone(),
        project: p.project.to_string(),
        steps: steps.iter().map(|s| s.action.clone()).collect(),
        destructive: true,
        rp_change: None,
        unlisted_datasets: Vec::new(),
        props: Vec::new(),
        self_target: None,
        new_items: Vec::new(),
        project_dir: Some(dir.clone()),
        service: Some(s.clone()),
    };
    Ok(ServiceRemovePlan {
        req,
        project: p,
        service,
        paths,
        volumes,
        networks,
        stores,
        writes,
        deletes,
        env,
        orphans: Vec::new(),
        removed,
        kept,
        left,
        steps,
        warnings,
        ask,
        digest,
    })
}

fn volume_step(v: &str) -> PlannedStep {
    PlannedStep::new(
        &format!("volume:{v}"),
        format!("remove docker volume {v} (IRREVERSIBLE, no undo: no snapshot holds a volume)"),
    )
}

fn network_step(n: &str) -> PlannedStep {
    PlannedStep::new(&format!("network:{n}"), format!("remove network {n}"))
}

/// The refusal of a plan that is not the one the caller's digest named.
fn plan_changed(service: &str, project: &str, want: &str, digest: &str) -> HlError {
    let mut data = crate::error::ErrorData::new();
    data.insert("rule".into(), "lifecycle:plan_changed".into());
    data.insert("reason".into(), "plan_changed".into());
    data.insert("plan_digest".into(), json!(digest));
    data.insert("expected".into(), json!(want));
    HlError::Denied {
        message: format!(
            "the removal of {service} from {project} is not the plan {want} named: the project \
             changed since that preflight; nothing was changed. Preflight again and review the \
             new plan"
        ),
        data,
    }
}

/// Whether `name` is the job container of `project`'s `service`: a compose
/// one-off named `<project>-<service>-job-<hex>`, the same name the node's
/// helper requires of `docker.container_remove` with kind `job`.
///
/// The name is parsed by the controller's one parser of that shape
/// ([`crate::node_ops::job_name`]), so the lifecycle's split and the job tools
/// cannot disagree about what a job is. The service label must agree with the
/// name's own, as the helper requires when it removes a job.
fn is_job_container(name: &str, project: &str, service: &str) -> bool {
    crate::node_ops::job_name(name, project).is_some_and(|j| j.service == service)
}

/// The project's containers that carry `service` as their compose service
/// label, running or not, split into the orphans a removal takes and the job
/// containers it leaves to the job tools.
///
/// The same listing the drift check and the discovery use (`docker.ps`,
/// filtered to the project): a container of another project that somehow
/// carries the name is not looked at.
async fn labelled_containers(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    project: &ProjectName,
    service: &str,
) -> Result<(Vec<ContainerRow>, Vec<ContainerRow>)> {
    let entry = ctx.entry(node)?;
    let rows = crate::discovery::ps_on_node(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        PsFilter::Project(project.clone()),
        true,
    )
    .await?
    .into_iter()
    .filter(|c| {
        c.project.as_deref() == Some(project.as_str()) && c.service.as_deref() == Some(service)
    })
    .collect::<Vec<_>>();
    Ok(rows
        .into_iter()
        .partition(|c| !is_job_container(&c.name, project.as_str(), service)))
}

/// Plan the removal of a service the project's render no longer defines:
/// the containers that still carry its labels, and the volumes and networks
/// only they used ([`super::orphan::resources`]; `remove_data` decides the
/// volumes). It rewrites no file, so the compose file's syntax is no bar.
///
/// No definition remains to trace from, so no bind, dataset, env key or file
/// is classified, and said so. Job containers (compose
/// one-offs of the same service label) are left out of the plan and listed
/// in `warnings`: the job tools remove those. The last-service rule and the
/// dependents check do not apply: an orphan is not one of the project's
/// services.
///
/// # Errors
///
/// `not_found` (no container of the project carries the label),
/// `lifecycle:plan_changed`; the reads'.
async fn plan_orphans(
    ctx: &LifecycleCtx<'_>,
    req: ServiceRemoveReq,
    p: ProjectCompose,
    service: ServiceName,
) -> Result<ServiceRemovePlan> {
    let s = service.as_str().to_string();
    let node = p.node.clone();
    let project = p.project.as_str().to_string();
    let (mut orphans, jobs) = labelled_containers(ctx, &node, &p.project, &s).await?;
    if orphans.is_empty() {
        let why = if jobs.is_empty() {
            format!(
                "and no container of the project carries the service label {s} \
                 (homelab_service_list lists its services, homelab_drift its orphans)"
            )
        } else {
            format!(
                "and the {} container(s) of the project that do carry it are job containers, \
                 which the job tools remove",
                jobs.len()
            )
        };
        return Err(HlError::NotFound {
            message: format!("project {project} on {node} renders no service {s} {why}"),
            data: Default::default(),
        });
    }
    // Deterministic: docker lists most-recently-started first.
    orphans.sort_by(|a, b| a.name.cmp(&b.name));

    let mut steps = Vec::new();
    let mut removed = Vec::new();
    let mut plan_orphans = Vec::new();
    for c in &orphans {
        let running = c.state == crate::discovery::STATE_RUNNING;
        let mut action = format!(
            "{} orphan container {} of service {s} on {node} (its service is gone from the \
             project's compose files; docker rm without -v, so its anonymous volumes stay)",
            if running { "stop and remove" } else { "remove" },
            c.name,
        );
        if running {
            action.push_str(
                ": it is running, so it is stopped first — that is what removing the service \
                 asks for",
            );
        }
        steps.push(PlannedStep::new(&format!("orphan_rm:{}", c.name), action));
        removed.push(
            RemovalItem::new("orphan_container", &c.name).detail(if running {
                "running: stopped first, then removed".to_string()
            } else {
                c.state.clone()
            }),
        );
        plan_orphans.push(OrphanRemoval {
            name: c.name.clone(),
            id: c.id.clone(),
            state: c.state.clone(),
            stop: running,
        });
    }
    let found = super::orphan::resources(ctx, &p, req.remove_data, &orphans).await?;
    for v in &found.volumes {
        steps.push(volume_step(v));
    }
    for n in &found.networks {
        steps.push(network_step(n));
    }
    steps.push(PlannedStep::new(
        "verify",
        format!("check no container of {project} carries the service label {s} any more"),
    ));
    removed.extend(found.removed);

    let mut left = vec![
        LeftItem::new(
            "anonymous_volume",
            &node,
            "the anonymous volumes of the removed containers",
            "anonymous volumes are not removed (docker rm is run without -v): once the \
             container is gone they show as orphans in homelab_docker_volumes",
        ),
        LeftItem::new(
            "data",
            &node,
            "the data the service used",
            "no service definition remains to say what it used, so no bind, dataset, env key \
             or file is removed",
        ),
    ];
    left.extend(found.left);
    let mut warnings = vec![format!(
        "the project's compose files no longer define {s}: remove_data decides only its docker \
         volumes, and no bind or dataset it used is traced"
    )];
    if !jobs.is_empty() {
        let names: Vec<String> = jobs.iter().map(|c| c.name.clone()).collect();
        warnings.push(format!(
            "{} job container(s) carry this label: {}; remove them with the job tools",
            jobs.len(),
            joined(&names)
        ));
    }

    // The digest covers the container set: a container that appeared, went
    // away or changed state since the preflight is a different plan.
    let set: Vec<String> = orphans
        .iter()
        .map(|c| format!("orphan\t{}\t{}\t{}", c.name, c.id, c.state))
        .collect();
    let set_refs: Vec<&str> = set.iter().map(String::as_str).collect();
    let digest = plan_digest(&steps, &set_refs);
    if let Some(want) = &req.plan_digest
        && *want != digest
    {
        return Err(plan_changed(&s, &project, want, &digest));
    }
    let ask = ApprovalAsk {
        op: REMOVE_OP.to_string(),
        node: node.clone(),
        project,
        steps: steps.iter().map(|s| s.action.clone()).collect(),
        destructive: true,
        rp_change: None,
        unlisted_datasets: Vec::new(),
        props: Vec::new(),
        self_target: None,
        new_items: Vec::new(),
        project_dir: Some(p.dir.clone()),
        service: Some(s),
    };
    Ok(ServiceRemovePlan {
        req,
        project: p,
        service,
        paths: Vec::new(),
        volumes: found.volumes,
        networks: found.networks,
        stores: Vec::new(),
        writes: Vec::new(),
        deletes: Vec::new(),
        env: None,
        orphans: plan_orphans,
        removed,
        kept: found.kept,
        left,
        steps,
        warnings,
        ask,
        digest,
    })
}

/// `compose stop` or `compose rm` of the service: skipped when it has no
/// container (or none running, for a stop). This call knows the service
/// from its compose file, so a service never brought up is not a failure:
/// `no_matching_containers` is skipped too.
async fn remove_verb(
    ctx: &LifecycleCtx<'_>,
    plan: &ServiceRemovePlan,
    verb: ComposeVerb,
) -> Result<StepEnd> {
    let p = &plan.project;
    let live = service_containers(ctx, &p.node, &p.project, plan.service.as_str()).await?;
    let wanted = match verb {
        ComposeVerb::Stop => live
            .iter()
            .any(|(_, st)| st == crate::discovery::STATE_RUNNING),
        _ => !live.is_empty(),
    };
    if !wanted {
        return Ok(StepEnd::Skipped(format!(
            "no {}container of {}",
            if verb == ComposeVerb::Stop {
                "running "
            } else {
                ""
            },
            plan.service
        )));
    }
    ctx.judge
        .self_network(&p.node, p.project.as_str(), "compose.down")
        .await?;
    match ctx
        .compose
        .run(
            &p.node,
            &p.project,
            verb,
            std::slice::from_ref(&plan.service),
        )
        .await
    {
        Ok(d) => Ok(StepEnd::Done(d)),
        Err(HlError::NoMatchingContainers { .. }) => Ok(StepEnd::Skipped(format!(
            "no container of {}",
            plan.service
        ))),
        Err(e) => Err(e),
    }
}

/// Remove one path, skipped when it is gone.
async fn remove_path(
    ctx: &LifecycleCtx<'_>,
    plan: &ServiceRemovePlan,
    x: &PathRemoval,
) -> Result<StepEnd> {
    let p = &plan.project;
    let resolved = seed_file(ctx, p, &x.rel).await?;
    if !resolved.exists {
        return Ok(StepEnd::Skipped(format!("{} does not exist", x.abs)));
    }
    let entry = ctx.entry(&p.node)?.clone();
    let runner = ctx.runner.as_ref();
    let holder = ctx.holder(REMOVE_OP);
    let (change, size) = match x.action {
        PathAction::Tree => {
            let (c, size) =
                crate::files::remove::remove_dir_tree(runner, &entry, &resolved, holder).await?;
            (c, Some(size))
        }
        PathAction::EmptyDir => (
            crate::files::remove::remove_dir(runner, &entry, &resolved, holder).await?,
            None,
        ),
        PathAction::File => (
            crate::files::remove::remove_file(
                runner,
                &entry,
                &resolved,
                hlctrl_priv::proto::types::RemoveExpect::Any,
                holder,
            )
            .await?,
            None,
        ),
    };
    Ok(StepEnd::Done(json!({
        "path": x.abs, "snapshot": change.snapshot, "removed": size,
    })))
}

/// The compose files written and the emptied fragments deleted.
async fn write_compose(ctx: &LifecycleCtx<'_>, plan: &ServiceRemovePlan) -> Result<StepEnd> {
    let p = &plan.project;
    let entry = ctx.entry(&p.node)?.clone();
    let mut written = Vec::new();
    for w in &plan.writes {
        let change = crate::files::change::write_validated(
            ctx.runner.as_ref(),
            &entry,
            &w.resolved,
            &w.before,
            &w.after,
            &AttrRequest::default(),
            ctx.holder(REMOVE_OP),
            None,
            ctx.judge
                .write_gate()
                .with_standards(ctx.standards)
                .with_file_rules(ctx.file_rules),
            crate::files::apply::MissingParents::Refuse,
        )
        .await?;
        let v = change.to_value(Value::Null);
        written
            .push(json!({"path": w.resolved.path, "diff": v["diff"], "snapshot": v["snapshot"]}));
    }
    let mut deleted = Vec::new();
    for d in &plan.deletes {
        let now = seed_file(
            ctx,
            p,
            &crate::explore::relative_to(&p.dir, &d.path).unwrap_or_default(),
        )
        .await?;
        if !now.exists {
            continue;
        }
        crate::files::remove::remove_file(
            ctx.runner.as_ref(),
            &entry,
            &now,
            hlctrl_priv::proto::types::RemoveExpect::Any,
            ctx.holder(REMOVE_OP),
        )
        .await?;
        deleted.push(d.path.clone());
    }
    Ok(StepEnd::Done(
        json!({"written": written, "deleted": deleted}),
    ))
}

/// Ask the one approval and run a removal's steps.
///
/// # Errors
///
/// The approval's (nothing ran); [`HlError::Lifecycle`] for a step that
/// failed.
pub async fn run_remove(ctx: &LifecycleCtx<'_>, plan: ServiceRemovePlan) -> Result<Journal> {
    ctx.judge.approve(&plan.ask).await?;
    let mut run = Run::new(plan.journal());
    if plan.orphans.is_empty() {
        run_service_steps(&mut run, ctx, &plan).await;
    } else {
        run_orphan_steps(&mut run, ctx, &plan).await;
    }
    let mut post = Value::Null;
    run.step("verify", async {
        let v = removal_post_state(ctx, &plan).await?;
        post = v.clone();
        Ok(StepEnd::Done(v))
    })
    .await;
    for r in post["residual"].as_array().into_iter().flatten() {
        let what = r.as_str().unwrap_or_default().to_string();
        run.warn(format!("planned for removal and still present: {what}"));
        run.left(LeftItem::new(
            "residual",
            plan.project.node.as_str(),
            what,
            "its step ended, and the node still has it: remove it by hand",
        ));
    }
    for w in &plan.warnings {
        run.warn(w.clone());
    }
    run.journal_mut().post_state = post;
    run.finish()
}

/// The volumes, then the networks, the plan names.
async fn remove_docker_objects(run: &mut Run, ctx: &LifecycleCtx<'_>, plan: &ServiceRemovePlan) {
    let p = &plan.project;
    let node = p.node.as_str();
    for v in &plan.volumes {
        run.step(&format!("volume:{v}"), async {
            let name = hlctrl_priv::proto::role::VolumeName::parse(v)
                .map_err(|e| invalid(e.to_string()))?;
            match ctx
                .client(node)?
                .docker_volume_remove(&name, Some(&p.project), &Role::Admin)
                .await
            {
                Ok(r) => Ok(StepEnd::Done(json!({"volume": r.name}))),
                Err(HlError::NotFound { .. }) => {
                    Ok(StepEnd::Skipped(format!("{v} does not exist")))
                }
                Err(e) => Err(e),
            }
        })
        .await;
    }
    for n in &plan.networks {
        run.step(
            &format!("network:{n}"),
            super::route::remove_network(ctx, node, n, &p.project, &BTreeSet::new()),
        )
        .await;
    }
}

/// The steps of a service the render defines: its containers, its data and
/// what docker holds, the compose files, then `.env`.
async fn run_service_steps(run: &mut Run, ctx: &LifecycleCtx<'_>, plan: &ServiceRemovePlan) {
    let p = &plan.project;
    let node = p.node.as_str();
    run.step("stop", remove_verb(ctx, plan, ComposeVerb::Stop))
        .await;
    run.step("rm", remove_verb(ctx, plan, ComposeVerb::Rm))
        .await;
    for x in &plan.paths {
        run.step(&format!("path:{}", x.rel), remove_path(ctx, plan, x))
            .await;
    }
    remove_docker_objects(run, ctx, plan).await;
    for st in &plan.stores {
        match st {
            StorageRemoval::Dataset { dataset, .. } => {
                run.step(&format!("dataset:{dataset}"), async {
                    let zfs = ctx.zfs(node, REMOVE_OP).await?;
                    match zfs
                        .destroy_dataset(dataset, &crate::fs::destroy::DestroyOptions::default())
                        .await
                    {
                        Ok(o) => Ok(StepEnd::Done(json!({"destroyed": o.destroyed}))),
                        Err(e) => match HlError::from(e) {
                            HlError::NotFound { .. } => {
                                Ok(StepEnd::Skipped(format!("{dataset} does not exist")))
                            }
                            e => Err(e),
                        },
                    }
                })
                .await;
                run.step(&format!("sanoid:{dataset}"), async {
                    let names =
                        super::scan::sanoid_sections(ctx, node, &dataset.to_string()).await?;
                    if names.is_empty() {
                        return Ok(StepEnd::Skipped("no section".into()));
                    }
                    let zfs = ctx.zfs(node, REMOVE_OP).await?;
                    let mut gone = Vec::new();
                    for name in names {
                        let d = hlctrl_priv::proto::zfs_ops::Dataset::parse(&name)
                            .map_err(|e| invalid(e.to_string()))?;
                        let sha = zfs.sanoid_get(&d).await?.sha256.to_string();
                        zfs.sanoid_remove(&d, &sha).await?;
                        gone.push(name);
                    }
                    Ok(StepEnd::Done(json!({"removed": gone})))
                })
                .await;
            }
            StorageRemoval::Subvolume { at, abs } => {
                let mut progress = super::storage::Progress::default();
                run.step(
                    &format!("subvolume:{abs}"),
                    super::storage::destroy(
                        ctx,
                        node,
                        Storage::Btrfs,
                        at,
                        abs,
                        REMOVE_OP,
                        &mut progress,
                    ),
                )
                .await;
            }
        }
    }
    run.step("compose", write_compose(ctx, plan)).await;
    if let Some(e) = &plan.env {
        run.step("env", async {
            let entry = ctx.entry(node)?.clone();
            let change = crate::files::change::write_validated(
                ctx.runner.as_ref(),
                &entry,
                &e.resolved,
                &e.before,
                &e.after,
                &AttrRequest::default(),
                ctx.holder(REMOVE_OP),
                None,
                ctx.judge
                    .write_gate()
                    .with_standards(ctx.standards)
                    .with_file_rules(ctx.file_rules),
                crate::files::apply::MissingParents::Refuse,
            )
            .await?;
            let v = change.to_value(Value::Null);
            Ok(StepEnd::Done(
                json!({"path": e.resolved.path, "keys": e.keys, "snapshot": v["snapshot"]}),
            ))
        })
        .await;
    }
}

/// The steps of an orphan-only removal: one per container, in the plan's
/// order, then its volumes and networks. A container the node no longer has is skipped, so a re-run of a
/// partial removal finishes it and a run whose containers all went away is
/// complete, not an error.
async fn run_orphan_steps(run: &mut Run, ctx: &LifecycleCtx<'_>, plan: &ServiceRemovePlan) {
    for o in &plan.orphans {
        run.step(
            &format!("orphan_rm:{}", o.name),
            remove_orphan(ctx, plan, o),
        )
        .await;
    }
    remove_docker_objects(run, ctx, plan).await;
}

/// Remove one orphan container through the node's helper. The helper
/// resolves the name itself and refuses anything that is not an orphan of
/// that project; a container that is already gone is skipped.
async fn remove_orphan(
    ctx: &LifecycleCtx<'_>,
    plan: &ServiceRemovePlan,
    o: &OrphanRemoval,
) -> Result<StepEnd> {
    let p = &plan.project;
    let container = ContainerRef::parse(&o.name).map_err(|e| invalid(e.to_string()))?;
    match ctx
        .client(&p.node)?
        .docker_container_remove(
            &container,
            ContainerRemoveKind::Orphan,
            o.stop,
            &ctx.role_for(&p.project),
        )
        .await
    {
        Ok(r) => Ok(StepEnd::Done(json!({
            "container": r.container, "id": r.id, "service": r.service,
        }))),
        Err(HlError::NotFound { .. }) => Ok(StepEnd::Skipped(format!("{} does not exist", o.name))),
        Err(e) => Err(e),
    }
}

/// The project after a removal: no service of that name in the render, no
/// container of it, and what the plan named that is still there.
///
/// # Errors
///
/// [`HlError::Compose`] when the render still has the service or a
/// container of it is left; the reads'.
async fn removal_post_state(ctx: &LifecycleCtx<'_>, plan: &ServiceRemovePlan) -> Result<Value> {
    let p = &plan.project;
    let node = p.node.as_str();
    let s = plan.service.as_str();
    if !plan.orphans.is_empty() {
        return orphan_post_state(ctx, plan).await;
    }
    let entry = ctx.entry(node)?;
    let check = crate::files::validate::dry_run(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        &p.project,
        ctx.role_for(&p.project),
        None,
    )
    .await?;
    let exists = check
        .standards
        .as_ref()
        .map(RenderedProject::from_sources)
        .is_some_and(|r| r.services().contains_key(s));
    let containers: Vec<String> = service_containers(ctx, node, &p.project, s)
        .await?
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    if exists || !containers.is_empty() {
        return Err(HlError::Compose(format!(
            "{} still {} after the removal",
            p.project,
            if exists {
                format!("renders service {s}")
            } else {
                format!("has containers of {s}: {}", joined(&containers))
            }
        )));
    }
    let client = ctx.client(node)?;
    let role = ctx.role_for(&p.project);
    let mut residual = Vec::new();
    let present = async |at: PathRef| -> Result<bool> {
        Ok(client
            .call::<PathResolve>(&PathResolveParams {
                path: at.into(),
                role: role.clone(),
            })
            .await?
            .exists)
    };
    for x in &plan.paths {
        if present(rel_ref(p, &x.rel)?).await? {
            residual.push(x.abs.clone());
        }
    }
    for st in &plan.stores {
        match st {
            StorageRemoval::Dataset { dataset, abs } => {
                let rel = crate::explore::relative_to(&p.dir, abs).unwrap_or_default();
                if present(rel_ref(p, &rel)?).await? {
                    // A lookup that fails leaves the removal unverified (the
                    // step's error), never "gone"; nothing there is gone.
                    match client
                        .call::<ZfsResolvePath>(&ZfsResolvePathParams {
                            path: rel_ref(p, &rel)?,
                            role: role.clone(),
                        })
                        .await
                    {
                        Ok(r)
                            if r.dataset.as_ref().map(ToString::to_string)
                                == Some(dataset.to_string()) =>
                        {
                            residual.push(dataset.to_string());
                        }
                        Ok(_) | Err(HlError::NotFound { .. }) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            StorageRemoval::Subvolume { at, abs } => {
                if present(at.clone()).await? {
                    residual.push(abs.clone());
                }
            }
        }
    }
    residual.extend(residual_docker_objects(ctx, plan).await?);
    Ok(json!({
        "service": s,
        "service_exists": false,
        "containers": containers,
        "residual": residual,
        "ok": residual.is_empty(),
    }))
}

/// The planned volumes and networks the node still has.
async fn residual_docker_objects(
    ctx: &LifecycleCtx<'_>,
    plan: &ServiceRemovePlan,
) -> Result<Vec<String>> {
    let client = ctx.client(&plan.project.node)?;
    let mut residual = Vec::new();
    if !plan.volumes.is_empty() {
        let live = client.docker_volume_ls(false, &Role::Admin).await?.volumes;
        residual.extend(
            plan.volumes
                .iter()
                .filter(|v| live.iter().any(|l| l.name == **v))
                .cloned(),
        );
    }
    if !plan.networks.is_empty() {
        let live = client.docker_networks(&Role::Admin).await?.networks;
        residual.extend(
            plan.networks
                .iter()
                .filter(|n| live.iter().any(|l| l.name == **n))
                .cloned(),
        );
    }
    Ok(residual)
}

/// The project after an orphan-only removal: no container of it carries the
/// service label any more, except the job containers the plan left to the
/// job tools, and which planned volumes and networks are still there.
///
/// # Errors
///
/// [`HlError::Compose`] when a container of the project still carries the
/// label; the reads'.
async fn orphan_post_state(ctx: &LifecycleCtx<'_>, plan: &ServiceRemovePlan) -> Result<Value> {
    let p = &plan.project;
    let s = plan.service.as_str();
    let (left, jobs) = labelled_containers(ctx, &p.node, &p.project, s).await?;
    if !left.is_empty() {
        let names: Vec<String> = left.iter().map(|c| c.name.clone()).collect();
        return Err(HlError::Compose(format!(
            "{} still has containers of {s}: {}",
            p.project,
            joined(&names)
        )));
    }
    let jobs: Vec<String> = jobs.iter().map(|c| c.name.clone()).collect();
    let residual = residual_docker_objects(ctx, plan).await?;
    Ok(json!({
        "service": s,
        "service_exists": false,
        "containers": [],
        "job_containers": jobs,
        "ok": residual.is_empty(),
        "residual": residual,
    }))
}

/// Plan, ask, run: the whole removal.
///
/// # Errors
///
/// [`plan_remove`]'s and the approval's (nothing ran);
/// [`HlError::Lifecycle`].
pub async fn remove(ctx: &LifecycleCtx<'_>, req: ServiceRemoveReq) -> Result<Journal> {
    let p = plan_remove(ctx, req).await?;
    run_remove(ctx, p).await
}

/// The removal's preflight alone: the plan as a journal, nothing run, with
/// its `plan_digest`.
///
/// # Errors
///
/// As [`plan_remove`].
pub async fn remove_preflight(ctx: &LifecycleCtx<'_>, req: ServiceRemoveReq) -> Result<Journal> {
    Ok(plan_remove(ctx, req).await?.journal())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn rendered(text: &str) -> RenderedProject {
        let y: Yaml = hlctrl_priv::yaml::value(text).unwrap();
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
        let parsed: Yaml = hlctrl_priv::yaml::value(before).unwrap();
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
            let parsed: Yaml = hlctrl_priv::yaml::value(before).unwrap_or_default();
            let e = edit("f", before, &parsed, &svc_block("api"), &[]).unwrap_err();
            assert_eq!(
                crate::error::envelope(&e)["rule"],
                "lifecycle:edit_by_hand",
                "{before}"
            );
        };
        refuse("services: {web: {image: x}}\n");
        let parsed: Yaml =
            hlctrl_priv::yaml::value("services:\n  web:\n    image: x\nnetworks: {a: {}}\n")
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
        // A `*` or `&` that is data is no anchor or alias.
        assert!(
            parse_for_edit(
                "f",
                "# the *arr stack\nservices:\n  a:\n    environment:\n      - S=0 */6 * * *\n      - R=contains(groups[*], 'x') && 'A'\n"
            )
            .is_ok()
        );
    }

    // ── YAML characterization: block text spliced into files ─────────────────

    fn yaml(text: &str) -> Yaml {
        hlctrl_priv::yaml::value(text).unwrap()
    }

    #[test]
    fn copied_block_of_a_networks_declaration_is_block_style_with_2_space_steps() {
        let def = yaml(
            "name: front\ndriver: bridge\nipam:\n  config:\n    - subnet: 10.0.0.0/24\n      gateway: 10.0.0.1\nlabels:\n  a: '1'\n  b: 'on'\ninternal: true\n",
        );
        let b = copied_block("f", "front", &def, "").unwrap();
        // characterized: sequences are not indented under their key, so a block
        // is "key:\n" + the serializer's own lines, each indented by two.
        assert_eq!(
            b.lines,
            [
                "front:",
                "  name: front",
                "  driver: bridge",
                "  ipam:",
                "    config:",
                "    - subnet: 10.0.0.0/24",
                // characterized: a dotted number, `1` and the
                // YAML 1.1 boolean `on` are double-quoted.
                "      gateway: \"10.0.0.1\"",
                "  labels:",
                "    a: \"1\"",
                "    b: \"on\"",
                "  internal: true",
            ]
        );
        assert_eq!(b.value, def);
    }

    #[test]
    fn copied_block_of_an_empty_declaration_is_an_empty_flow_mapping() {
        let def = yaml("n: {}\n").get("n").cloned().unwrap();
        let b = copied_block("f", "n", &def, "").unwrap();
        assert_eq!(b.lines, ["n: {}"]);
    }

    #[test]
    fn copied_block_of_a_null_declaration_is_refused() {
        // characterized: a null declaration (`n:` / `n: ~`) is rendered as `n: {}`,
        // which parses to an empty mapping, not null, so the copy check refuses it.
        for text in ["n:\n", "n: ~\n"] {
            let def = yaml(text).get("n").cloned().unwrap();
            assert!(def.is_null());
            let e = copied_block("f", "n", &def, "").unwrap_err();
            assert_eq!(
                crate::error::envelope(&e)["rule"],
                "lifecycle:edit_by_hand",
                "{text:?}"
            );
        }
    }

    #[test]
    fn copied_block_refuses_a_declaration_that_is_not_a_mapping() {
        for text in ["n: [a]\n", "n: 3\n", "n: text\n", "n: true\n"] {
            let def = yaml(text).get("n").cloned().unwrap();
            let e = copied_block("f", "n", &def, "").unwrap_err();
            assert_eq!(
                crate::error::envelope(&e)["rule"],
                "lifecycle:edit_by_hand",
                "{text:?}"
            );
        }
    }

    #[test]
    fn copied_block_round_trips_scalars_that_need_quoting() {
        let def = yaml(
            "a: 'on'\nb: 'yes'\nc: '0644'\nd: '1.0'\ne: 'null'\nf: 'true'\ng: ''\nh: 'a: b'\ni: ' x'\nj: 7\nk: 1.5\nl: false\nm: null\n",
        );
        let b = copied_block("f", "n", &def, "").unwrap();
        // characterized: every one is double-quoted, `on` and `yes` included.
        assert_eq!(
            b.lines,
            [
                "n:",
                "  a: \"on\"",
                "  b: \"yes\"",
                "  c: \"0644\"",
                "  d: \"1.0\"",
                "  e: \"null\"",
                "  f: \"true\"",
                "  g: \"\"",
                "  h: \"a: b\"",
                "  i: \" x\"",
                "  j: 7",
                "  k: 1.5",
                "  l: false",
                "  m: null",
            ]
        );
        assert_eq!(b.value, def);
    }

    #[test]
    fn copied_block_keeps_key_order_and_empty_collections() {
        let def = yaml("z: 1\na: {}\nm: []\nb:\n  y: {}\n");
        let b = copied_block("f", "n", &def, "").unwrap();
        // characterized: the key `y` (a YAML 1.1 boolean) is
        // quoted.
        assert_eq!(
            b.lines,
            [
                "n:",
                "  z: 1",
                "  a: {}",
                "  m: []",
                "  b:",
                "    \"y\": {}"
            ]
        );
        assert_eq!(b.value, def);
    }

    #[test]
    fn copied_block_refuses_a_declaration_holding_a_custom_tag() {
        for (source, tag) in [
            (
                "services: {}\nnetworks:\n  n:\n    labels: !reset {a: b}\n",
                "!reset",
            ),
            ("networks:\n  n: !override\n    name: n\n", "!override"),
            ("networks:\n  !reset n:\n    name: n\n", "!reset"),
            // a tag on the section itself, value or key, covers every
            // declaration in it
            ("networks: !override\n  n:\n    name: n\n", "!override"),
            ("!reset networks:\n  n:\n    name: n\n", "!reset"),
            // and one deeper under the copied key
            (
                "networks:\n  n:\n    ipam:\n      config: !reset\n        - subnet: 10.0.0.0/24\n",
                "!reset",
            ),
        ] {
            let def = yaml(source)["networks"]["n"].clone();
            let e = copied_block("f", "n", &def, source).unwrap_err();
            assert_eq!(
                crate::error::envelope(&e)["rule"],
                "lifecycle:edit_by_hand",
                "{source:?}"
            );
            assert!(e.to_string().contains(tag), "{e}");
        }
        // a tag elsewhere in the file does not stop the copy
        let source = "networks:\n  n:\n    name: n\n  m: !reset {}\nservices:\n  w:\n    labels: !reset []\n";
        let def = yaml(source)["networks"]["n"].clone();
        copied_block("f", "n", &def, source).unwrap();
    }

    #[test]
    fn copied_block_of_a_multiline_string_uses_a_literal_block() {
        let def = yaml("d: \"one\\ntwo\\n\"\n");
        let b = copied_block("f", "n", &def, "").unwrap();
        assert_eq!(b.lines, ["n:", "  d: |", "    one", "    two"]);
        assert_eq!(b.value, def);
    }

    #[test]
    fn yaml_text_of_a_service_definition_is_exact() {
        let def = yaml(
            "image: nginx:latest\nports:\n  - \"80:80\"\ncommand: [\"sh\", \"-c\", \"echo hi\"]\nenvironment:\n  A: b\n  N: 1\n  F: false\nhealthcheck:\n  test: [\"CMD\", \"true\"]\n  interval: 30s\ndeploy: {}\nlabels: []\nmode: \"0644\"\nenabled: \"true\"\nversion: \"1.0\"\nnote: \"null\"\n",
        );
        // characterized: double quotes, and the key `N` (a YAML
        // 1.1 boolean) is quoted.
        assert_eq!(
            yaml_text(&def),
            "image: nginx:latest\nports:\n- 80:80\ncommand:\n- sh\n- -c\n- echo hi\nenvironment:\n  A: b\n  \"N\": 1\n  F: false\nhealthcheck:\n  test:\n  - CMD\n  - \"true\"\n  interval: 30s\ndeploy: {}\nlabels: []\nmode: \"0644\"\nenabled: \"true\"\nversion: \"1.0\"\nnote: \"null\"\n"
        );
        assert_eq!(yaml(&yaml_text(&def)), def);
    }

    #[test]
    fn parse_for_edit_reads_what_it_can_and_names_the_rest() {
        // A file left with no key at all parses to null, not to an empty mapping.
        for text in ["", "---\n", "# only a comment\n", "\n\n"] {
            assert!(parse_for_edit("f", text).unwrap().is_null(), "{text:?}");
        }
        assert!(
            parse_for_edit("f", "{}\n")
                .unwrap()
                .as_mapping()
                .unwrap()
                .is_empty()
        );
        // A tag is not refused by the guard; the value holds the tagged
        // node without its tag.
        let y = parse_for_edit("f", "a: !custom x\nb: 1\n").unwrap();
        assert_eq!(y.get("a").and_then(Yaml::as_str), Some("x"));
        assert_eq!(y.get("b").and_then(Yaml::as_u64), Some(1));
        // The refusals all name the file and say to edit by hand.
        for text in [
            "a: [\n",
            "a: 1\na: 2\n",
            "a: 1\n---\nb: 2\n",
            "a:\n\tb: 1\n",
            "a: &x 1\nb: *x\n",
            "<<: {a: 1}\nb: *m\n",
        ] {
            let e = parse_for_edit("f", text).unwrap_err();
            assert_eq!(
                crate::error::envelope(&e)["rule"],
                "lifecycle:edit_by_hand",
                "{text:?}"
            );
        }
    }

    #[test]
    fn parse_for_edit_does_not_apply_merge_keys() {
        // characterized: a `<<` merge key is kept as an ordinary key, so an edit
        // plans against the file as written, not as compose reads it.
        let y = parse_for_edit("f", "a:\n  <<: {x: 1}\n  y: 2\n").unwrap();
        let a = y.get("a").unwrap().as_mapping().unwrap();
        assert_eq!(a.len(), 2);
        assert!(a.contains_key("<<"));
    }

    #[test]
    fn yaml_text_of_scalars_and_null() {
        assert_eq!(yaml_text(&Yaml::Null), "null\n");
        assert_eq!(yaml_text(&yaml("5")), "5\n");
        assert_eq!(yaml_text(&yaml("'a b'")), "a b\n");
        assert_eq!(yaml_text(&yaml("{}")), "{}\n");
    }

    #[test]
    fn a_fragment_text_is_the_service_then_each_declaration_block() {
        let svc = Block::new(
            "api",
            vec![
                "api:".into(),
                "  image: x".into(),
                "  networks:".into(),
                "    front:".into(),
                "  ports:".into(),
                "    - '80:80'".into(),
            ],
            "f",
        )
        .unwrap();
        let net = Block::new(
            "front",
            vec!["front:".into(), "  driver: bridge".into()],
            "f",
        )
        .unwrap();
        let vol = Block::new("data", vec!["data: {}".into()], "f").unwrap();
        assert_eq!(
            fragment_text(
                &svc,
                &[
                    ("networks", vec![net]),
                    ("volumes", vec![vol]),
                    ("secrets", vec![])
                ]
            ),
            "services:\n  api:\n    image: x\n    networks:\n      front:\n    ports:\n      - '80:80'\nnetworks:\n  front:\n    driver: bridge\nvolumes:\n  data: {}\n"
        );
    }

    #[test]
    fn a_block_whose_lines_do_not_parse_is_refused() {
        // characterized: Block::new parses its own text; a tab indent and a
        // bad flow collection are both parse errors, a different key is its own
        // refusal.
        for lines in [
            vec!["n:".to_string(), "\tx: 1".to_string()],
            vec!["n: [a".to_string()],
            vec!["other: 1".to_string()],
        ] {
            let e = Block::new("n", lines.clone(), "f").unwrap_err();
            assert_eq!(
                crate::error::envelope(&e)["rule"],
                "lifecycle:edit_by_hand",
                "{lines:?}"
            );
        }
    }

    #[test]
    fn service_def_parse_reads_json_and_yaml_alike() {
        let y = ServiceDef::parse(
            "service:\n  name: web\n  image: nginx\n  healthcheck: 'true'\nnetworks:\n  - {name: front, internal: true}\ndata:\n  - name: d\n    mount: /d\n    storage: dataset\nstart: true\n",
        )
        .unwrap();
        let j = ServiceDef::parse(
            "{\"service\": {\"name\": \"web\", \"image\": \"nginx\", \"healthcheck\": \"true\"}, \"networks\": [{\"name\": \"front\", \"internal\": true}], \"data\": [{\"name\": \"d\", \"mount\": \"/d\", \"storage\": \"dataset\"}], \"start\": true}",
        )
        .unwrap();
        assert_eq!(y.service, j.service);
        assert_eq!(y.service.name, "web");
        assert_eq!(y.networks, j.networks);
        assert!(y.networks[0].internal);
        assert_eq!(y.data, j.data);
        assert_eq!(y.data[0].storage, DataStorage::Dataset);
        assert!(y.start && j.start && !y.fragment);
    }

    #[test]
    fn service_def_bare_list_and_map_keys_load_as_the_default() {
        let d = ServiceDef::parse(
            "service:\n  name: web\n  image: nginx\n  healthcheck: 'true'\n  publish:\n  environment:\n  networks:\n  depends_on:\n  mounts:\n  labels:\nnetworks:\nvolumes:\ndata:\n  - name: d\n    mount: /d\n    props:\n    files:\n",
        )
        .unwrap();
        let s = &d.service;
        assert!(s.publish.is_empty() && s.environment.is_empty() && s.networks.is_empty());
        assert!(s.depends_on.is_empty() && s.mounts.is_empty() && s.labels.is_empty());
        assert!(d.networks.is_empty() && d.volumes.is_empty());
        assert!(d.data[0].props.is_empty() && d.data[0].files.is_empty());
        // a JSON null reads the same
        let j = ServiceDef::parse(
            "{\"service\": {\"name\": \"web\", \"image\": \"nginx\", \"healthcheck\": \"true\", \"labels\": null}, \"networks\": null}",
        )
        .unwrap();
        assert!(j.service.labels.is_empty() && j.networks.is_empty());
        // a null where an entry of a list is wanted is still refused
        assert!(
            ServiceDef::parse(
                "service: {name: web, image: nginx, healthcheck: 'true'}\nnetworks: [~]\n"
            )
            .is_err()
        );
    }

    #[test]
    fn service_def_scalars_read_as_their_spelling_in_string_fields() {
        // characterized: a bare number where a string is wanted keeps its text,
        // but a bare number or boolean where an untagged enum is wanted is refused
        // (an untagged enum sees the typed value, not its text).
        let d = ServiceDef::parse("service: {name: 8080, image: nginx, healthcheck: 'true'}\n")
            .unwrap();
        assert_eq!(d.service.name, "8080");
        let d = ServiceDef::parse(
            "service: {name: web, image: nginx, healthcheck: 'true'}\ndata:\n  - {name: d, mount: /d, props: {recordsize: 128K, copies: 2, atime: off}}\n",
        )
        .unwrap();
        assert_eq!(d.data[0].props["copies"], "2");
        assert_eq!(d.data[0].props["atime"], "off");
        for hc in ["5", "true", "{a: b}"] {
            assert!(
                ServiceDef::parse(&format!(
                    "service: {{name: web, image: nginx, healthcheck: {hc}}}\n"
                ))
                .is_err(),
                "healthcheck: {hc}"
            );
        }
        let d = ServiceDef::parse(
            "service: {name: web, image: nginx, healthcheck: [CMD, curl, 'x']}\n",
        )
        .unwrap();
        assert_eq!(
            d.service.healthcheck,
            Some(crate::lifecycle::scaffold::HealthcheckTest::Exec(vec![
                "CMD".into(),
                "curl".into(),
                "x".into()
            ]))
        );
    }

    #[test]
    fn service_def_booleans_are_strict() {
        for b in ["yes", "1", "on", "~"] {
            let r = ServiceDef::parse(&format!(
                "service: {{name: web, image: nginx, healthcheck: 'true'}}\nstart: {b}\n"
            ));
            // characterized: only `true` and `false` are booleans; a null is refused too.
            assert!(r.is_err(), "start: {b}");
        }
        // characterized: a typed boolean ignores quoting, so a quoted `'true'` is `true`.
        let d = ServiceDef::parse(
            "service: {name: web, image: nginx, healthcheck: 'true'}\nstart: 'true'\n",
        )
        .unwrap();
        assert!(d.start);
        let d = ServiceDef::parse(
            "service: {name: web, image: nginx, healthcheck: 'true'}\nstart: false\nfragment: true\n",
        )
        .unwrap();
        assert!(!d.start && d.fragment);
    }

    #[test]
    fn service_def_with_an_alias_or_a_merge_key() {
        let d = ServiceDef::parse("x: &s {name: web, image: nginx, healthcheck: 'true'}\n");
        // characterized: an unknown top-level key is refused (deny_unknown_fields).
        assert!(d.is_err());
        let d = ServiceDef::parse(
            "service: &s {name: web, image: nginx, healthcheck: 'true'}\nnetworks: []\n",
        )
        .unwrap();
        assert_eq!(d.service.name, "web");
        // A merge key is an unknown key of the service, not a merge.
        let e = ServiceDef::parse(
            "base: &b {image: nginx}\nservice:\n  <<: *b\n  name: web\n  healthcheck: 'true'\n",
        )
        .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    }

    #[test]
    fn service_def_parse_refuses_bad_input_with_a_named_message() {
        for text in [
            "",
            "- a\n- b\n",
            "just text\n",
            "service: [\n",
            "service:\n  name: web\n  image: nginx\n  bogus: 1\n",
            "service:\n  name: web\n  image: nginx\nbogus: 1\n",
        ] {
            let e = ServiceDef::parse(text).unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{text:?}: {e:?}");
        }
    }

    #[test]
    fn service_def_parse_message_names_an_unknown_or_missing_field() {
        let e = ServiceDef::parse("service:\n  name: web\n  image: nginx\nbogus: 1\n").unwrap_err();
        let m = e.to_string();
        assert!(m.contains("unknown field") || m.contains("bogus"), "{m}");
        let e = ServiceDef::parse("networks: []\n").unwrap_err();
        assert!(e.to_string().contains("missing field"), "{e}");
    }
}
