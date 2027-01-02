//! The explore reads: what a name or a path *is*, with enough detail to
//! make the next call without further exploration.
//!
//! - [`Explore::project_detail`]: one compose project as `homelab_which`
//!   (`detail`) and `hlctrl which --detail` report it: its directory, compose
//!   files, `.env`, storage (dataset, subvolume or plain directory), every
//!   service with its state, image, ports, networks, mounts, healthcheck and
//!   drift, the project's networks and volumes, and the calls that apply.
//! - [`Explore::classify_path`]: an absolute path on a node, classified as
//!   `project` (a project directory), `service_dir` (a directory a service
//!   binds, or inside one), `dataset` (a dataset's mountpoint), `directory`,
//!   `file` or `none`, with the project and services that own or use it and
//!   its owning dataset. The read to make before any destructive operation on
//!   a path.
//! - [`Explore::describe`]: the full definition of a project, a service, a
//!   docker network, a docker volume or a dataset (`homelab_describe`,
//!   `hlctrl describe`).
//!
//! Every read is made as the caller's role, so a tenant sees what its role
//! may read and nothing else; the edges confine a tenant to its projects
//! before calling (a path outside them is `none`, never asked about).
//!
//! **Storage identity consults no node policy.** Whether a path exists, what
//! it is, and the ZFS dataset or btrfs subvolume that holds it come from the
//! helper's `storage.identify` ([`identify`]), for any absolute path and any
//! caller: no policy root, `fs.allow_paths`, `fs.block_paths` or
//! `fs.block_datasets` entry decides the answer. Who may ask about which
//! path is decided here, before the call (a tenant only about its own
//! projects' directories and binds). A failed lookup is reported as one
//! (`storage_error`, a note, or the error), never as a plain directory.
//! Policy still applies where contents are read (the `.env` keys) and to
//! the helper's own compose reads (see `docs/TOOLS.md`).
//!
//! **Secrets.** No value of a service's `environment` is ever returned: the
//! keys are, as written in the compose files. The `.env` file is read for
//! its keys only. A string anywhere in a rendered service definition under a
//! key whose name says it holds a credential
//! ([`crate::files::secrets::key_names_a_secret`]), a `KEY=value` string
//! whose key does, and a free-text value (labels, command, entrypoint,
//! healthcheck) whose shape says it is one
//! ([`crate::files::secrets::value_looks_random`]) is [`REDACTED`]. The
//! helper's render is already scrubbed of the node's known secret values,
//! and a service definition is passed through `secret.scrub` once more
//! before it is returned; when that scrub cannot be made, the definition is
//! withheld (`definition: null`, `definition_withheld` says why).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use futures::future::join_all;
use futures::stream::StreamExt;
use hlctrl_priv::proto::docker_ops::{
    ComposeDiscover, ComposeDrift, ComposeLocate, ContainerRow, DiscoverParams, DriftParams,
    DriftStatus, NetworkRow, ProjectParams, PsFilter,
};
use hlctrl_priv::proto::fs_ops::{SecretScrub, SecretScrubParams};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::storage_ops::{
    StorageIdentify, StorageIdentifyParams, StorageIdentity, StorageKind as IdentityKind,
};
use hlctrl_priv::proto::types::{FsAbsPath, ProjectName};
use hlctrl_priv::proto::{ErrorKind, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::caller::CallerRole;
use crate::config::Config;
use crate::discovery;
use crate::error::{HlError, Result};
use crate::files::secrets::{key_names_a_secret, value_looks_random};
use crate::fs::capability::Filesystem;
use crate::fs::path::NormPath;
use crate::inventory::{Inventory, NodeEntry};
use crate::kube::KubeBinding;
use crate::lifecycle::service::RenderedProject;
use crate::node_policy::NodePolicy;
use crate::priv_client::PrivClient;
use crate::ssh::SshRunner;
use crate::types::{ServiceMatch, SkippedNode, WhichResult};

/// How many project renders a path classification runs at once, in the
/// projects' order.
const PATH_RENDERS: usize = 8;

/// The MCP tool that serves [`Explore::describe`]: its one name, which the
/// `next` calls name too.
pub const DESCRIBE_TOOL: &str = "homelab_describe";

/// The MCP tools that list a project's services, add one, change one and
/// take one out: their one name, which the `next` calls name too.
pub const SERVICE_LIST_TOOL: &str = "homelab_service_list";
pub const SERVICE_CREATE_TOOL: &str = "homelab_service_create";
pub const SERVICE_UPDATE_TOOL: &str = "homelab_service_update";
pub const SERVICE_REMOVE_TOOL: &str = "homelab_service_remove";

/// What replaces a value that is, or may be, a secret.
pub const REDACTED: &str = "<redacted>";

/// The most projects one detailed `which` describes; past it the result says
/// `detail_truncated` and the caller narrows the query.
pub const DETAIL_MAX: usize = 10;

/// The keys of a rendered service whose string values are free text, judged
/// by their shape as well as by their key: a credential pasted into a label
/// or a command line is caught there.
const FREE_TEXT_KEYS: &[&str] = &[
    "labels",
    "command",
    "entrypoint",
    "healthcheck",
    "annotations",
];

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// How a project's directory is kept on its node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageKind {
    /// A ZFS dataset is mounted exactly at the directory.
    Dataset,
    /// The directory is a btrfs subvolume.
    Subvolume,
    /// A plain directory (inside whatever dataset or subvolume holds it).
    Directory,
}

/// The dataset a path lives in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetRef {
    pub name: String,
    pub mountpoint: Option<String>,
    /// The path relative to `mountpoint` (empty at the mountpoint itself).
    pub relative_path: Option<String>,
    /// The path is the dataset's mountpoint.
    pub is_root: bool,
}

/// A call that applies to what was found: an MCP tool and the arguments
/// that make it act on this target. Only tools that exist are named.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NextCall {
    pub tool: String,
    pub args: Value,
    /// What the call does here.
    pub why: String,
}

fn next(tool: &str, args: Value, why: &str) -> NextCall {
    NextCall {
        tool: tool.to_string(),
        args,
        why: why.to_string(),
    }
}

/// One mount of a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mount {
    /// `bind`, `volume`, `tmpfs` (compose's `type`).
    #[serde(rename = "type")]
    pub kind: String,
    /// A bind's host path (absolute); a volume's docker name; absent for an
    /// anonymous volume or a tmpfs.
    pub source: Option<String>,
    pub target: String,
    pub read_only: bool,
}

/// One service of a project.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceSummary {
    pub name: String,
    /// The container's state (`running`, `exited`, ...), or `absent` when
    /// the service has no container.
    pub state: String,
    /// Its containers' names (empty when it has none).
    pub containers: Vec<String>,
    pub image: Option<String>,
    pub ports: Vec<String>,
    /// The docker names of the networks it joins.
    pub networks: Vec<String>,
    pub mounts: Vec<Mount>,
    /// Whether the compose definition has a `healthcheck` (`None`: the
    /// project did not render).
    pub healthcheck: Option<bool>,
    /// `current`, `stale` (an `up` would recreate it), `not_created`, or
    /// `None` when drift could not be read.
    pub drift: Option<String>,
}

/// A network or volume a project declares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declared {
    /// Its docker name.
    pub name: String,
    /// Its key in the compose file.
    pub key: String,
    /// Declared `external`: made outside the project.
    pub external: bool,
}

/// One compose project, as a detailed `which` reports it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectDetail {
    /// Always `project`.
    pub kind: String,
    pub node: String,
    pub project: String,
    /// Absolute: the `working_dir` label of the project's containers (the
    /// admin), else the directory the node's helper locates. `None` when
    /// neither names one (`project_dir_error` says why when one was located
    /// but could not be placed).
    pub project_dir: Option<String>,
    /// Absolute, in `-f` order: the containers' `config_files` label, or
    /// the files the helper located.
    pub compose_files: Vec<String>,
    /// Why a directory the node's helper located could not be named as an
    /// absolute path (the helper names it beneath a policy root, and the
    /// node policy that gives the root's path could not be read). The rest
    /// of the detail is still answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_dir_error: Option<String>,
    /// The project's `.env` (absolute) when it has one.
    pub env_file: Option<String>,
    /// How the project directory is kept, from the helper's
    /// `storage.identify` (no node policy consulted); `None` when it has no
    /// directory, nothing is there, or the lookup failed (see
    /// `storage_error`), which is not the same as a plain directory.
    pub storage: Option<StorageKind>,
    /// The ZFS dataset the project directory lives in. `is_root` is the
    /// helper's own judgement; a dataset mounted only through a bind of a
    /// sub-directory has `mountpoint: null` and `is_root: false`.
    pub dataset: Option<DatasetRef>,
    /// Why `storage` is `None` for a directory the project has: the lookup
    /// failed (the node's helper does not serve `storage.identify` and
    /// needs an update, or it failed the call), nothing is at the
    /// directory, or it is not a directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_error: Option<String>,
    /// Why compose did not render the project; the services are then those
    /// with a container only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub render_error: Option<String>,
    pub services: Vec<ServiceSummary>,
    pub networks: Vec<Declared>,
    pub volumes: Vec<Declared>,
    pub next: Vec<NextCall>,
}

/// One directory of a project a service binds: a `data` entry as
/// `homelab_service_create` makes it, or any bind beneath the project
/// directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataDir {
    /// The bind source, absolute.
    pub source: String,
    /// The source relative to the project directory (`config`, `data/db`).
    pub relative_path: String,
    pub target: String,
    pub read_only: bool,
    /// How it is kept: its own dataset, a subvolume, or a directory (the
    /// helper's `storage.identify`, no node policy consulted); `None` when
    /// it does not exist (yet), is not a directory, or its storage lookup
    /// failed (never `directory` for a failed lookup).
    pub storage: Option<StorageKind>,
    /// The dataset mounted at it (`storage: dataset`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
}

/// One service of `homelab_service_list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceRow {
    #[serde(flatten)]
    pub summary: ServiceSummary,
    /// Labelled `hlctrl.temporary: "true"` (`temporary` at create).
    pub temporary: bool,
    /// Its binds beneath the project directory.
    pub data: Vec<DataDir>,
}

/// The services of one project (`homelab_service_list`,
/// `hlctrl service-list`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceList {
    pub node: String,
    pub project: String,
    pub project_dir: Option<String>,
    /// As [`ProjectDetail::project_dir_error`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_dir_error: Option<String>,
    /// As [`ProjectDetail::storage`].
    pub storage: Option<StorageKind>,
    /// As [`ProjectDetail::storage_error`]: why the project directory's
    /// storage lookup failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub render_error: Option<String>,
    pub services: Vec<ServiceRow>,
    pub next: Vec<NextCall>,
}

/// What a path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    /// A compose project's directory.
    Project,
    /// A directory a service binds, or one inside it.
    ServiceDir,
    /// A dataset's mountpoint (the root of a mount of the dataset itself).
    Dataset,
    /// A btrfs subvolume.
    Subvolume,
    /// Any other directory: the helper identified its storage and it is
    /// neither a dataset's mountpoint nor a subvolume.
    Directory,
    /// A file, or another non-directory (a device, FIFO or socket). A
    /// symlink is followed to what it names.
    File,
    /// Nothing there, or what is there was not told: a tenant's path that
    /// only holds one of its binds (not asked about), or a node whose helper
    /// does not serve `storage.identify` (with a note; `exists: null`).
    None,
}

/// How a path relates to a bind source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// The path is the bind source.
    Same,
    /// The path is inside the bind source.
    Inside,
    /// The bind source is inside the path: removing the path removes it.
    Contains,
}

impl Relation {
    /// How `path` lies to the bind source `source`; `None` when they do not
    /// touch.
    pub(crate) fn of(source: &str, path: &str) -> Option<Self> {
        if source == path {
            Some(Relation::Same)
        } else if relative_to(source, path).is_some() {
            Some(Relation::Inside)
        } else if relative_to(path, source).is_some() {
            Some(Relation::Contains)
        } else {
            None
        }
    }
}

/// A service bind that touches a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub project: String,
    pub service: String,
    pub source: String,
    pub target: String,
    pub read_only: bool,
    pub relation: Relation,
}

/// An absolute path on a node, classified.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathInfo {
    pub kind: PathKind,
    pub node: Option<String>,
    pub path: String,
    /// `None` when the node was not asked (a tenant's path outside its
    /// projects) or could not answer (its helper does not serve
    /// `storage.identify`).
    pub exists: Option<bool>,
    /// The project whose directory holds the path.
    pub project: Option<String>,
    pub project_dir: Option<String>,
    /// The path relative to `project_dir` (empty at the directory itself).
    pub relative_path: Option<String>,
    /// The service binds the path is, is inside, or contains.
    pub bindings: Vec<Binding>,
    /// The k3s workloads that mount the path, a directory above it or
    /// something in it. Omitted when empty; `notes` says when k3s was not
    /// asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kubernetes: Vec<KubeBinding>,
    pub dataset: Option<DatasetRef>,
    /// What to know before acting on the path.
    pub notes: Vec<String>,
    pub next: Vec<NextCall>,
    /// The node's helper could not identify the path (it does not serve
    /// `storage.identify`): kept in a multi-node answer although its kind is
    /// `none`. Not part of the result shape (the note says it).
    #[serde(skip)]
    pub identity_unavailable: bool,
}

impl PathInfo {
    fn none(node: Option<&str>, path: &str, note: &str) -> Self {
        Self {
            kind: PathKind::None,
            node: node.map(str::to_string),
            path: path.to_string(),
            exists: None,
            project: None,
            project_dir: None,
            relative_path: None,
            bindings: Vec::new(),
            kubernetes: Vec::new(),
            dataset: None,
            notes: vec![note.to_string()],
            next: Vec::new(),
            identity_unavailable: false,
        }
    }
}

/// What `homelab_describe` describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DescribeKind {
    /// A compose project (`project`, or `name`).
    Project,
    /// One compose service (`name`; `project` when the name is not unique).
    Service,
    /// A docker network (`name`).
    Network,
    /// A docker volume (`name`).
    Volume,
    /// A ZFS dataset (`name`).
    Dataset,
}

impl DescribeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            DescribeKind::Project => "project",
            DescribeKind::Service => "service",
            DescribeKind::Network => "network",
            DescribeKind::Volume => "volume",
            DescribeKind::Dataset => "dataset",
        }
    }
}

/// A describe call, its node already resolved by the edge.
#[derive(Debug, Clone)]
pub struct DescribeReq {
    pub kind: DescribeKind,
    pub node: String,
    /// The project, for `project` and `service` (resolved by the edge), and
    /// for a tenant's `network` and `volume`, which must belong to it.
    pub project: Option<String>,
    /// The service, network, volume or dataset name.
    pub name: Option<String>,
}

/// Whether a `which` over `matches` is detailed when the caller did not say:
/// yes when they are one project on one node (a project-level query), no for
/// a broad search, to keep it small.
pub fn detail_default(matches: &[ServiceMatch]) -> bool {
    let projects: BTreeSet<(&str, &str)> = matches
        .iter()
        .map(|m| (m.node.as_str(), m.project.as_str()))
        .collect();
    projects.len() == 1
}

/// Whether a `which` query is a path: it starts with `/`.
pub fn is_path_query(query: &str) -> bool {
    query.starts_with('/')
}

/// The detailed part of a `which` result.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WhichDetail {
    /// Whether `projects` was filled.
    pub detail: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<ProjectDetail>,
    /// More than [`DETAIL_MAX`] projects matched: the rest are in
    /// `matches` only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub detail_truncated: bool,
    /// Per project, why its detail could not be read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detail_errors: Vec<Value>,
    /// A path query's answer, one per node asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<PathInfo>,
}

/// A `which` result with its detailed part: the container rows as
/// [`crate::discovery::which`] returns them, then `detail`, `projects` and
/// (for a path query) `paths`.
#[derive(Debug, Clone, Serialize)]
pub struct WhichReply {
    #[serde(flatten)]
    pub which: WhichResult,
    #[serde(flatten)]
    pub detail: WhichDetail,
}

// ---------------------------------------------------------------------------
// The reads
// ---------------------------------------------------------------------------

/// What every explore read needs.
pub struct Explore<'a> {
    pub runner: Arc<dyn SshRunner>,
    pub inv: &'a Inventory,
    pub cfg: &'a Config,
    pub caller: CallerRole,
    /// What of k3s the caller may look at. On a node outside it, or in other
    /// namespaces, a path's users are not listed, and the result says so.
    pub kubernetes: crate::kube::Scope,
}

/// Everything read about one project.
struct Facts {
    node: String,
    project: ProjectName,
    /// The node's helper located the project (`compose.locate`).
    located: bool,
    dir: Option<String>,
    files: Vec<String>,
    /// Why a located directory could not be named (see
    /// [`ProjectDetail::project_dir_error`]).
    dir_error: Option<String>,
    env_file: Option<String>,
    /// Why whether the project has a `.env` is not known.
    env_error: Option<String>,
    /// The render (`compose config --format json`, cut to the keys the
    /// standards read).
    render: Option<Value>,
    render_error: Option<String>,
    /// The compose files as written (path, text, and the
    /// `${PROJECT_BASE_PATH}` the file resolves), as the render read them.
    raw: Vec<(String, String, Option<String>)>,
    containers: Vec<ContainerRow>,
    drift: Option<BTreeMap<String, String>>,
    storage: Option<StorageKind>,
    dataset: Option<DatasetRef>,
    /// Why `storage` is `None` for the project's directory, when it is.
    storage_error: Option<String>,
}

/// How the helper's `storage.identify` answers `path` on the node `client`
/// reaches: whether it exists, what it is, and the ZFS dataset or btrfs
/// subvolume that holds it. No node policy is consulted, by the helper or
/// here, and no role is sent: the caller decides who may ask about which
/// path before calling.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a path that is not absolute and normalised;
/// the helper's failure kept whole (see [`lacks_identify`] for a helper
/// that predates the op); a transport failure as it came.
pub async fn identify(client: &PrivClient, path: &str) -> Result<StorageIdentity> {
    let path = FsAbsPath::parse(path).map_err(|e| invalid(format!("path: {e}")))?;
    client
        .call::<StorageIdentify>(&StorageIdentifyParams { path })
        .await
}

/// Whether `e` says the node's helper does not serve `storage.identify`: a
/// helper that predates the op answers `unsupported_operation`, and one
/// whose schema for it differs is refused by the client before sending
/// ([`HlError::HelperSchemaMismatch`]).
pub fn lacks_identify(e: &HlError) -> bool {
    match e {
        HlError::UnsupportedOperation { op, .. } => op == Method::StorageIdentify.as_str(),
        HlError::HelperSchemaMismatch { op, .. } => *op == Method::StorageIdentify,
        _ => false,
    }
}

/// What a failed [`identify`] says: for a helper that does not serve the op,
/// that it needs an update and how; otherwise the failure itself.
fn identify_error(node: &str, e: &HlError) -> String {
    if lacks_identify(e) {
        format!(
            "the node's helper does not serve storage.identify, so how the path is stored \
             is not known: update the helper (`hlctrl privileges --update --node {node}`): {e}"
        )
    } else {
        e.to_string()
    }
}

/// The dataset [`identify`] named for a path, as a [`DatasetRef`]:
/// `is_root` is the helper's own judgement, and the relative path is
/// computed against the canonical path when the helper gave one (the
/// mountpoint is canonical too).
fn dataset_ref(id: &StorageIdentity, asked: &str) -> Option<DatasetRef> {
    let z = id.zfs.as_ref()?;
    let at = id.resolved_path.as_deref().unwrap_or(asked);
    Some(DatasetRef {
        name: z.dataset.to_string(),
        mountpoint: z.mountpoint.clone(),
        relative_path: z.mountpoint.as_deref().and_then(|m| relative_to(m, at)),
        is_root: z.is_dataset_root,
    })
}

/// How a directory [`identify`] answered is kept: a dataset when it is the
/// root of a mount of its dataset, a subvolume when btrfs says it is one,
/// otherwise a plain directory (the helper's answer is definitive for any
/// filesystem). `None` when nothing is there or it is not a directory.
fn storage_kind(id: &StorageIdentity) -> Option<StorageKind> {
    if !id.exists || id.kind != Some(IdentityKind::Dir) {
        return None;
    }
    if id.zfs.as_ref().is_some_and(|z| z.is_dataset_root) {
        Some(StorageKind::Dataset)
    } else if id.btrfs.as_ref().is_some_and(|b| b.is_subvolume) {
        Some(StorageKind::Subvolume)
    } else {
        Some(StorageKind::Directory)
    }
}

/// The error of a `zfs.resolve_path` reply that names `dataset` as holding
/// `path` but gives no mount point for it: whether `path` is the dataset's
/// mountpoint cannot be told, so it is neither "the dataset" nor "a
/// directory inside it".
pub(crate) fn mountpoint_unknown(node: &str, dataset: &str, path: &str) -> HlError {
    HlError::Helper {
        node: node.to_string(),
        error: Box::new(hlctrl_priv::proto::HelperError::internal(format!(
            "the mount point of dataset {dataset} (which holds {path}) could not be determined: \
             the node's mount table names none for it"
        ))),
    }
}

/// Whether `e` is the helper's refusal (`denied`).
fn is_denied(e: &HlError) -> bool {
    matches!(e, HlError::Denied { .. })
}

fn invalid(m: impl Into<String>) -> HlError {
    HlError::InvalidInput { message: m.into() }
}

fn not_found(m: impl Into<String>) -> HlError {
    HlError::NotFound {
        message: m.into(),
        data: Default::default(),
    }
}

/// Whether `e` means "the node could not be asked": propagated, never
/// recorded as a detail error.
fn is_transport(e: &HlError) -> bool {
    matches!(e, HlError::Unreachable { .. })
}

fn is_absent(e: &HlError) -> bool {
    match e {
        HlError::NotFound { .. } => true,
        HlError::Helper { error, .. } => error.kind == ErrorKind::Unavailable,
        _ => false,
    }
}

/// `path` relative to `base`: empty at `base`, `None` when not beneath it.
pub fn relative_to(base: &str, path: &str) -> Option<String> {
    if path == base {
        return Some(String::new());
    }
    let b = base.trim_end_matches('/');
    if b.is_empty() {
        return path.strip_prefix('/').map(str::to_string);
    }
    path.strip_prefix(b)
        .and_then(|rest| rest.strip_prefix('/'))
        .map(str::to_string)
}

/// `s` as a normalised absolute path, or `None`.
fn abs_label(s: &str) -> Option<String> {
    s.starts_with('/')
        .then(|| NormPath::parse(s).ok())
        .flatten()
        .map(|p| p.to_string())
}

/// The project directory and compose files the compose labels of
/// `containers` (one project's) name: the first container with a usable
/// `working_dir` label, and its `config_files` that are absolute paths.
fn labelled_dir(containers: &[ContainerRow]) -> Option<(String, Vec<String>)> {
    containers.iter().find_map(|c| {
        let dir = abs_label(c.working_dir.as_deref()?)?;
        let files = c
            .config_files
            .iter()
            .flatten()
            .filter_map(|f| abs_label(f))
            .collect();
        Some((dir, files))
    })
}

/// Every project's directory as its containers' compose labels name it
/// (see [`labelled_dir`]), by project.
fn labelled_dirs(rows: &[ContainerRow]) -> BTreeMap<String, String> {
    let mut by_project: BTreeMap<&str, Vec<ContainerRow>> = BTreeMap::new();
    for r in rows {
        if let Some(p) = r.project.as_deref() {
            by_project.entry(p).or_default().push(r.clone());
        }
    }
    by_project
        .into_iter()
        .filter_map(|(p, cs)| labelled_dir(&cs).map(|(d, _)| (p.to_string(), d)))
        .collect()
}

impl Explore<'_> {
    fn entry(&self, node: &str) -> Result<&NodeEntry> {
        self.inv
            .get(node)
            .filter(|e| e.enabled && e.has_helper())
            .ok_or_else(|| HlError::UnknownNode {
                node: node.to_string(),
            })
    }

    fn client(&self, node: &str) -> Result<PrivClient> {
        let e = self.entry(node)?;
        Ok(self.runner.priv_client(&e.ssh_host, &self.cfg.deploy_user))
    }

    fn role(&self, project: &ProjectName) -> Role {
        self.caller.role_for([project])
    }

    fn is_tenant(&self) -> bool {
        matches!(self.caller, CallerRole::Tenant(_))
    }

    /// Whether the caller may be told `id`, the identity of a path the
    /// caller asked about beneath `dir` (one of its project directories).
    /// The admin may always. `storage.identify` follows symlinks and takes no
    /// role, so for a tenant the textual check that the path is beneath
    /// `dir` is not enough: the path must exist and its canonical path must
    /// still be beneath `dir`. A symlink the tenant planted that leads out of
    /// its project, a path whose canonical path is not given, and a path that
    /// does not exist (which a dangling symlink also reads as) are all
    /// withheld alike, so the answer says nothing about any target outside
    /// the project.
    fn may_see(&self, id: &StorageIdentity, dir: &str) -> bool {
        !self.is_tenant()
            || (id.exists
                && id
                    .resolved_path
                    .as_deref()
                    .is_some_and(|r| relative_to(dir, r).is_some()))
    }

    /// The data directories of the service whose `mounts` are `mounts`,
    /// when its project directory is `dir`: the binds beneath the project
    /// directory, each with how it is kept and the dataset it is (from
    /// [`identify`]; a failed lookup leaves that one's storage `None`).
    async fn data_dirs(
        &self,
        client: &PrivClient,
        dir: Option<&str>,
        mounts: &[Mount],
    ) -> Result<Vec<DataDir>> {
        let mut data = Vec::new();
        for m in mounts.iter().filter(|m| m.kind == "bind") {
            let (Some(dir), Some(src)) = (dir, &m.source) else {
                continue;
            };
            let Some(rel) = relative_to(dir, src).filter(|r| !r.is_empty()) else {
                continue;
            };
            // A failed lookup is unknown (`None`), never a directory; the
            // error text is not carried per data directory. A tenant's bind
            // that resolves out of its project is not told ([`Self::may_see`]).
            let (storage, dataset) = match identify(client, src).await {
                Ok(id) if !self.may_see(&id, dir) => (None, None),
                Ok(id) => {
                    let storage = storage_kind(&id);
                    let dataset = (storage == Some(StorageKind::Dataset))
                        .then(|| dataset_ref(&id, src).map(|d| d.name))
                        .flatten();
                    (storage, dataset)
                }
                Err(e) if is_transport(&e) => return Err(e),
                Err(_) => (None, None),
            };
            data.push(DataDir {
                source: src.clone(),
                relative_path: rel,
                target: m.target.clone(),
                read_only: m.read_only,
                storage,
                dataset,
            });
        }
        Ok(data)
    }

    /// Where the project's directory and compose files are, as absolute
    /// paths. The admin's source is the compose labels of its containers
    /// (`working_dir`, `config_files`), which need no node policy. A tenant's,
    /// and the source of a project without a labelled container, is the
    /// directory the helper located: the helper names it beneath a policy
    /// root, so naming it needs the root's path from the node policy. When
    /// that cannot be had, the directory is `None` and the third member says
    /// why; nothing is guessed.
    async fn place(
        &self,
        client: &PrivClient,
        containers: &[ContainerRow],
        located: Option<&hlctrl_priv::proto::docker_ops::LocateResult>,
    ) -> Result<(Option<String>, Vec<String>, Option<String>)> {
        if !matches!(self.caller, CallerRole::Tenant(_))
            && let Some((dir, files)) = labelled_dir(containers)
        {
            return Ok((Some(dir), files, None));
        }
        let Some(l) = located else {
            return Ok((None, Vec::new(), None));
        };
        let policy = match client.policy().await {
            Ok(p) => p,
            Err(e) if is_transport(&e) => return Err(e),
            Err(e) => {
                return Ok((
                    None,
                    Vec::new(),
                    Some(format!(
                        "the node's helper located the project at {} (beneath a policy root), \
                         and the node policy that gives the root's path could not be read: {e}",
                        l.dir
                    )),
                ));
            }
        };
        match policy.abs_path(&l.dir) {
            Some(d) => {
                let files = l.files.iter().map(|f| format!("{d}/{f}")).collect();
                Ok((Some(d), files, None))
            }
            None => Ok((
                None,
                Vec::new(),
                Some(format!(
                    "the node's helper located the project at {}, and the node policy names \
                     no root {}",
                    l.dir, l.dir.root
                )),
            )),
        }
    }

    async fn facts(&self, node: &str, project: &str) -> Result<Facts> {
        let project = ProjectName::parse(project).map_err(|e| invalid(e.to_string()))?;
        let entry = self.entry(node)?;
        let client = self.client(node)?;
        let role = self.role(&project);
        let containers: Vec<ContainerRow> = discovery::ps_on_node(
            self.runner.as_ref(),
            &entry.ssh_host,
            &self.cfg.deploy_user,
            PsFilter::Project(project.clone()),
            true,
        )
        .await?
        .into_iter()
        .filter(|r| r.project.as_deref() == Some(project.as_str()))
        .collect();
        // A project without a container needs the helper's answer; one with
        // containers is still described when the helper cannot locate it
        // (the render then says why).
        let (located, locate_error) = match client
            .call::<ComposeLocate>(&ProjectParams {
                project: project.clone(),
            })
            .await
        {
            Ok(l) => (Some(l), None),
            Err(e) if is_absent(&e) => (None, None),
            Err(e) if is_transport(&e) || containers.is_empty() => return Err(e),
            Err(e) => (None, Some(e)),
        };
        let (dir, files, dir_error) = self.place(&client, &containers, located.as_ref()).await?;
        // Whether the project has a `.env`; a failed lookup is kept, never
        // read as "no `.env`". A tenant's `.env` that resolves out of its
        // project is not shown, as a missing one is not ([`Self::may_see`]):
        // the two cannot be told apart, so nothing about a target leaks.
        let (env_file, env_error) = match &dir {
            Some(d) => {
                let env = format!("{d}/.env");
                match identify(&client, &env).await {
                    Ok(id) if !self.may_see(&id, d) => (None, None),
                    Ok(id) if id.exists && id.kind == Some(IdentityKind::File) => (Some(env), None),
                    Ok(_) => (None, None),
                    Err(e) if is_transport(&e) => return Err(e),
                    Err(e) => (
                        None,
                        Some(format!(
                            "whether the project has a .env could not be read: {}",
                            identify_error(node, &e)
                        )),
                    ),
                }
            }
            None => (None, None),
        };
        let (render, render_error, raw) = if located.is_some() {
            match crate::files::validate::dry_run(
                self.runner.as_ref(),
                &entry.ssh_host,
                &self.cfg.deploy_user,
                &project,
                role.clone(),
                None,
            )
            .await
            {
                Ok(rc) => match rc.standards {
                    Some(s) => (
                        Some(s.render),
                        None,
                        s.files
                            .into_iter()
                            .map(|f| (f.path, f.text, f.base_path))
                            .collect(),
                    ),
                    None => (
                        None,
                        Some("the node's helper reports no render".to_string()),
                        Vec::new(),
                    ),
                },
                Err(e) if is_transport(&e) => return Err(e),
                Err(e) => (None, Some(e.to_string()), Vec::new()),
            }
        } else {
            let why = match (&locate_error, &dir) {
                (Some(e), _) => format!("the node's helper could not locate the project: {e}"),
                // The directory is known from the containers' labels, but the
                // helper renders only a project it locates beneath its policy
                // roots.
                (None, Some(d)) => format!(
                    "the node's helper renders only projects beneath its policy roots, and \
                     it does not locate this one (its containers name {d})"
                ),
                (None, None) => "the node knows no directory for the project".to_string(),
            };
            (None, Some(why), Vec::new())
        };
        let drift = match client
            .call::<ComposeDrift>(&DriftParams {
                project: project.clone(),
                role: role.clone(),
            })
            .await
        {
            Ok(d) => {
                let mut m = BTreeMap::new();
                for c in d.containers {
                    let s = match c.status {
                        DriftStatus::Current => "current",
                        DriftStatus::Stale => "stale",
                        DriftStatus::OrphanService => "orphan_service",
                    };
                    // A stale replica marks the service stale.
                    let e = m.entry(c.service).or_insert_with(|| s.to_string());
                    if s == "stale" {
                        *e = s.to_string();
                    }
                }
                for s in d.not_created {
                    m.entry(s).or_insert_with(|| "not_created".to_string());
                }
                Some(m)
            }
            Err(e) if is_transport(&e) => return Err(e),
            Err(_) => None,
        };
        // A failed lookup leaves the storage unknown and says why; it is
        // never read as a plain directory.
        let (storage, dataset, storage_error) = match &dir {
            Some(d) => match identify(&client, d).await {
                Ok(id) if !id.exists => (
                    None,
                    None,
                    Some(format!("nothing exists at the project directory {d}")),
                ),
                Ok(id) if !self.may_see(&id, d) => (
                    None,
                    None,
                    Some("the project directory's storage is not told to this caller".to_string()),
                ),
                Ok(id) if id.kind != Some(IdentityKind::Dir) => (
                    None,
                    dataset_ref(&id, d),
                    Some(format!("the project directory {d} is not a directory")),
                ),
                Ok(id) => (storage_kind(&id), dataset_ref(&id, d), None),
                Err(e) if is_transport(&e) => return Err(e),
                Err(e) => (None, None, Some(identify_error(node, &e))),
            },
            None => (None, None, None),
        };
        Ok(Facts {
            node: node.to_string(),
            project,
            located: located.is_some(),
            dir,
            files,
            dir_error,
            env_file,
            env_error,
            render,
            render_error,
            raw,
            containers,
            drift,
            storage,
            dataset,
            storage_error,
        })
    }

    /// Project `project` on `node`, in detail.
    ///
    /// # Errors
    ///
    /// [`HlError::UnknownNode`]; [`HlError::InvalidInput`] for a name
    /// outside the project grammar; [`HlError::NotFound`] when the node
    /// neither locates nor has a container of the project; a transport
    /// failure as it came; the helper's failure to locate a project that has
    /// no container. A part that cannot be read (the directory's absolute
    /// path, the render, drift, the storage) is left empty and said so
    /// (`project_dir_error`, `render_error`, `storage_error`; `storage` is
    /// then `None`, not `directory`), never an error.
    pub async fn project_detail(&self, node: &str, project: &str) -> Result<ProjectDetail> {
        let f = self.facts(node, project).await?;
        if !f.located && f.containers.is_empty() {
            return Err(not_found(format!("project {project} on {node}")));
        }
        Ok(detail_of(&f))
    }

    /// The services of project `project` on `node`: each with its state,
    /// containers, image, drift and healthcheck as [`Self::project_detail`]
    /// reports them, whether it is marked temporary, and its data
    /// directories (its binds beneath the project directory, each with how
    /// it is kept).
    ///
    /// # Errors
    ///
    /// As [`Self::project_detail`].
    pub async fn service_list(&self, node: &str, project: &str) -> Result<ServiceList> {
        let f = self.facts(node, project).await?;
        if !f.located && f.containers.is_empty() {
            return Err(not_found(format!("project {project} on {node}")));
        }
        let detail = detail_of(&f);
        let services = render_services(&f);
        let client = self.client(node)?;
        let mut rows = Vec::new();
        for summary in detail.services {
            let temporary = is_temporary(services.get(&summary.name));
            let data = self
                .data_dirs(&client, f.dir.as_deref(), &summary.mounts)
                .await?;
            rows.push(ServiceRow {
                summary,
                temporary,
                data,
            });
        }
        let mut next_calls = vec![next(
            SERVICE_CREATE_TOOL,
            json!({"project": project, "node": node, "service": {"name": "<name>", "image": "<image>"},
                   "preflight": true}),
            "add a service with its data directories in one call (preflight first)",
        )];
        if let Some(s) = rows.first() {
            next_calls.push(next(
                DESCRIBE_TOOL,
                json!({"kind": "service", "project": project, "name": s.summary.name, "node": node}),
                "one service's full definition (each service by its name)",
            ));
            next_calls.push(next(
                SERVICE_UPDATE_TOOL,
                json!({"project": project, "node": node, "service": s.summary.name,
                       "image": "<image>", "preflight": true}),
                "change one service's image, command, environment or limits in one call \
                 (preflight first)",
            ));
            next_calls.push(next(
                SERVICE_REMOVE_TOOL,
                json!({"project": project, "node": node, "service": s.summary.name,
                       "preflight": true}),
                "take one service out with everything only it used (preflight first: the plan \
                 and its plan_digest)",
            ));
        }
        Ok(ServiceList {
            node: node.to_string(),
            project: f.project.to_string(),
            project_dir: f.dir.clone(),
            project_dir_error: f.dir_error.clone(),
            storage: f.storage,
            storage_error: f.storage_error.clone(),
            render_error: f.render_error.clone(),
            services: rows,
            next: next_calls,
        })
    }

    /// The detailed part of a `which` whose matches are `matches`: each
    /// distinct project (at most [`DETAIL_MAX`]), in detail. A project whose
    /// detail cannot be read (its node unreachable included) is recorded in
    /// `detail_errors`; the matches stand.
    pub async fn which_detail(&self, matches: &[ServiceMatch]) -> WhichDetail {
        let mut seen: Vec<(String, String)> = Vec::new();
        for m in matches {
            let k = (m.node.clone(), m.project.clone());
            if !seen.contains(&k) {
                seen.push(k);
            }
        }
        let truncated = seen.len() > DETAIL_MAX;
        seen.truncate(DETAIL_MAX);
        let mut out = WhichDetail {
            detail: true,
            detail_truncated: truncated,
            ..WhichDetail::default()
        };
        let reads = join_all(
            seen.iter()
                .map(|(node, project)| self.project_detail(node, project)),
        )
        .await;
        for ((node, project), r) in seen.iter().zip(reads) {
            match r {
                Ok(d) => out.projects.push(d),
                Err(e) => out.detail_errors.push(json!({
                    "node": node, "project": project, "error": crate::error::envelope(&e),
                })),
            }
        }
        out
    }

    /// A path query (`which` with a query starting `/`) over `nodes`, each
    /// with the projects a tenant may see there (`None`: the admin, every
    /// project). One [`PathInfo`] per node where something is at the path
    /// or a project or bind owns it; when there is none, one `none` entry.
    /// An unreachable node is `skipped`; when every node asked is, the
    /// search fails with that node's error.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a bad path, before any node is asked;
    /// as [`Self::classify_path`] otherwise.
    pub async fn which_path(
        &self,
        query: &str,
        nodes: &[(String, Option<BTreeSet<String>>)],
    ) -> Result<WhichReply> {
        let norm = parse_abs(query)?;
        let path = norm.to_string();
        let reads = join_all(
            nodes
                .iter()
                .map(|(n, scope)| self.classify_path(n, &path, scope.as_ref())),
        )
        .await;
        let mut paths = Vec::new();
        let mut skipped = Vec::new();
        let mut first = None;
        for ((node, _), r) in nodes.iter().zip(reads) {
            match r {
                Ok(p) => {
                    // A node that could not identify the path counts: its
                    // note says why, and "nothing there" would be a guess.
                    let something = p.kind != PathKind::None
                        || p.project.is_some()
                        || !p.bindings.is_empty()
                        || !p.kubernetes.is_empty()
                        || p.identity_unavailable;
                    if something || nodes.len() == 1 {
                        paths.push(p);
                    }
                }
                Err(e) if is_transport(&e) => {
                    skipped.push(SkippedNode {
                        node: node.clone(),
                        error: crate::error::error_chain(&e),
                    });
                    first.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        if paths.is_empty() {
            if let Some(e) = first {
                return Err(e);
            }
            paths.push(PathInfo::none(
                None,
                &path,
                "nothing at this path on any node asked",
            ));
        }
        Ok(WhichReply {
            which: WhichResult {
                query: query.to_string(),
                matches: Vec::new(),
                skipped,
                notes: Vec::new(),
                kubernetes: vec![],
            },
            detail: WhichDetail {
                detail: true,
                paths,
                ..WhichDetail::default()
            },
        })
    }

    /// Classify the absolute `path` on `node`. `projects` confines a tenant:
    /// only these projects are read, and a path neither inside one of their
    /// directories nor touching one of their binds is `none`, with nothing
    /// asked about it. `None` for the admin.
    ///
    /// Whether the path exists, what it is and the dataset or subvolume that
    /// holds it come from the helper's `storage.identify` ([`identify`]),
    /// which consults no node policy: a path outside every policy root, or on
    /// a block entry, is answered as any other. A tenant's path is identified
    /// only when it is inside one of its project directories, and the answer
    /// is kept only when the path exists and its canonical path (every
    /// symlink followed) is still inside that directory; otherwise, and for a
    /// path that only touches one of its binds, it is `none` with
    /// `exists: null` and a note that names no target. Only the admin is
    /// told the canonical path.
    ///
    /// A lookup that fails is never turned into an answer about storage: it
    /// is the error, except the tenant's `denied` (a note) and a helper that
    /// does not serve `storage.identify` (kind `none`, or `project` for a
    /// project directory, `exists: null`, with a note naming the update). A
    /// project in scope that cannot be read is the error when its directory
    /// holds the path; any other is skipped with a note (its binds are not
    /// shown, which never changes a storage answer), as is a project whose
    /// directory cannot be named.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a path that is not absolute, holds `..`
    /// or a wildcard; [`HlError::UnknownNode`]; a transport failure; any
    /// failure of a lookup as above.
    pub async fn classify_path(
        &self,
        node: &str,
        path: &str,
        projects: Option<&BTreeSet<String>>,
    ) -> Result<PathInfo> {
        let norm = parse_abs(path)?;
        let path = norm.to_string();
        let client = self.client(node)?;
        let tenant = projects.is_some();
        let in_scope = |p: &str| projects.is_none_or(|s| s.contains(p));
        let found = match client
            .call::<ComposeDiscover>(&DiscoverParams { root: None })
            .await
        {
            Ok(f) => f.projects,
            Err(e) if is_absent(&e) => Vec::new(),
            Err(e) => return Err(e),
        };
        // Projects whose binds are not shown, each said in `notes`. Binds
        // decide only `service_dir` and the relations, never the storage
        // kind (which comes from the path's own lookup below), so a skipped
        // project cannot make a storage answer wrong.
        let mut skipped_notes = Vec::new();
        // The project directories. The admin's are the containers' compose
        // labels where a project has one (no policy needed, and a project
        // outside every root is found too); a tenant's, and a project without
        // a container, the helper's (beneath a policy root, named with the
        // node policy's root path).
        let labelled = if tenant {
            BTreeMap::new()
        } else {
            let entry = self.entry(node)?;
            let rows = discovery::ps_on_node(
                self.runner.as_ref(),
                &entry.ssh_host,
                &self.cfg.deploy_user,
                PsFilter::All,
                true,
            )
            .await?;
            labelled_dirs(&rows)
        };
        let mut dirs: Vec<(String, String)> = labelled
            .iter()
            .map(|(p, d)| (p.clone(), d.clone()))
            .collect();
        let mut policy: Option<std::result::Result<Arc<NodePolicy>, String>> = None;
        for p in found.iter().filter(|p| in_scope(p.project.as_str())) {
            if labelled.contains_key(p.project.as_str()) {
                continue;
            }
            if policy.is_none() {
                policy = Some(match client.policy().await {
                    Ok(pol) => Ok(pol),
                    Err(e) if is_transport(&e) => return Err(e),
                    Err(e) => Err(e.to_string()),
                });
            }
            match policy
                .as_ref()
                .map(|r| r.as_ref().map(|pol| pol.abs_path(&p.dir)))
            {
                Some(Ok(Some(d))) => dirs.push((p.project.to_string(), d)),
                Some(Ok(None)) => skipped_notes.push(format!(
                    "project {} could not be placed: the node policy names no root {}",
                    p.project, p.dir.root
                )),
                Some(Err(e)) => skipped_notes.push(format!(
                    "project {} could not be placed: the helper names its directory {} beneath \
                     a policy root, and the node policy could not be read: {e}",
                    p.project, p.dir
                )),
                None => {}
            }
        }
        dirs.sort();
        dirs.dedup();
        // The project whose directory holds the path: the deepest.
        let owner = dirs
            .iter()
            .filter_map(|(p, d)| relative_to(d, &path).map(|rel| (p, d, rel)))
            .max_by_key(|(_, d, _)| d.len());
        // Every bind of every project in scope that touches the path.
        // The futures made first (a lazy map in the stream is not `Send`
        // for every lifetime), then run a few at a time, in order.
        let reads: Vec<_> = dirs.iter().map(|(p, _)| self.facts(node, p)).collect();
        let renders: Vec<_> = futures::stream::iter(reads)
            .buffered(PATH_RENDERS)
            .collect()
            .await;
        let mut bindings = Vec::new();
        for ((p, _), r) in dirs.iter().zip(renders) {
            let f = match r {
                Ok(f) => f,
                Err(e) if is_transport(&e) => return Err(e),
                // The project whose directory holds the path cannot be left
                // out: the answer would be about it.
                Err(e) if owner.as_ref().is_some_and(|(o, _, _)| *o == p) => return Err(e),
                Err(e) => {
                    skipped_notes.push(format!(
                        "project {p} could not be read: its bindings are not shown: {e}"
                    ));
                    continue;
                }
            };
            for (service, mounts) in render_mounts(&f) {
                for m in mounts.into_iter().filter(|m| m.kind == "bind") {
                    let Some(src) = &m.source else { continue };
                    let Some(relation) = Relation::of(src, &path) else {
                        continue;
                    };
                    bindings.push(Binding {
                        project: f.project.to_string(),
                        service: service.clone(),
                        source: src.clone(),
                        target: m.target.clone(),
                        read_only: m.read_only,
                        relation,
                    });
                }
            }
        }
        if tenant && owner.is_none() && bindings.is_empty() {
            let mut info = PathInfo::none(
                Some(node),
                &path,
                if skipped_notes.is_empty() {
                    "outside every project this caller may see"
                } else {
                    "outside every project this caller may see that could be read"
                },
            );
            info.notes.extend(skipped_notes);
            return Ok(info);
        }
        let mut notes = skipped_notes;
        let mut identity_unavailable = false;
        // `storage.identify` takes no role and follows symlinks: the
        // containment of a tenant is here. A tenant's path is asked about
        // only inside one of its project directories, and its answer is
        // kept only when the path's canonical path is still inside that
        // directory ([`Self::may_see`]). A bind source outside the project
        // is not enough: the render names whatever the tenant's compose file
        // says, judged or not.
        let identity = if tenant && owner.is_none() {
            notes.push(
                "the path touches a bind of a project this caller may see but is outside its \
                 project directories: only the binds are shown"
                    .to_string(),
            );
            None
        } else {
            match identify(&client, &path).await {
                Ok(id)
                    if owner
                        .as_ref()
                        .is_some_and(|(_, d, _)| !self.may_see(&id, d)) =>
                {
                    // Nothing about where it leads, or whether that exists.
                    notes.push(
                        "what is at the path is not told to this caller: nothing is there, or \
                         it leads outside the project directory"
                            .to_string(),
                    );
                    None
                }
                Ok(id) => Some(id),
                Err(e) if is_transport(&e) => return Err(e),
                Err(e) if lacks_identify(&e) => {
                    notes.push(identify_error(node, &e));
                    identity_unavailable = true;
                    None
                }
                // Only a tenant's `denied` is a note; any other failure, and
                // every failure for the admin, is the error.
                Err(e) if tenant && is_denied(&e) => {
                    notes.push(format!("the path could not be read: {e}"));
                    None
                }
                Err(e) => return Err(e),
            }
        };
        // k3s may use the path under either name, so both are looked for. A
        // failure is a note: what is known of the path still stands.
        let mut kubernetes = Vec::new();
        if self.entry(node)?.kubernetes {
            let scope = &self.kubernetes;
            if scope.role(node).is_some() {
                let resolved = identity.as_ref().and_then(|id| id.resolved_path.as_deref());
                let paths: Vec<&str> = std::iter::once(path.as_str()).chain(resolved).collect();
                let runner = self.runner.as_ref();
                match crate::kube::path_users(runner, self.inv, self.cfg, scope, node, &paths).await
                {
                    Ok((users, truncated)) => {
                        kubernetes = users;
                        if *scope != crate::kube::Scope::Admin {
                            notes.push(
                                "only this caller's k3s namespaces were checked: others may \
                                 use the path"
                                    .to_string(),
                            );
                        }
                        if truncated {
                            notes.push(crate::kube::TRUNCATED.to_string());
                        }
                    }
                    Err(e) => notes.push(format!(
                        "k3s was not checked, so its pods may use the path: {}",
                        crate::error::error_chain(&e)
                    )),
                }
            } else {
                notes.push(
                    "the node also runs k3s, which was not checked for this caller: its pods \
                     may use the path"
                        .to_string(),
                );
            }
        }
        let relations = || {
            let docker = bindings.iter().map(|b| b.relation);
            docker.chain(kubernetes.iter().map(|b| b.relation))
        };
        let bound = relations().any(|r| matches!(r, Relation::Same | Relation::Inside));
        let is_project_dir = owner.as_ref().is_some_and(|(_, _, rel)| rel.is_empty());
        let (kind, dataset, subvolume) = match &identity {
            // Not identified: a project directory is still one (it says
            // nothing about storage); anything else is not told.
            None => (
                if is_project_dir {
                    PathKind::Project
                } else {
                    PathKind::None
                },
                None,
                false,
            ),
            Some(id) if !id.exists => (PathKind::None, None, false),
            Some(id) => {
                let is_dir = id.kind == Some(IdentityKind::Dir);
                let dataset = dataset_ref(id, &path);
                let subvolume = is_dir && id.btrfs.as_ref().is_some_and(|b| b.is_subvolume);
                let kind = if is_project_dir {
                    PathKind::Project
                } else if is_dir && bound {
                    PathKind::ServiceDir
                } else if is_dir && dataset.as_ref().is_some_and(|d| d.is_root) {
                    PathKind::Dataset
                } else if subvolume {
                    PathKind::Subvolume
                } else if is_dir {
                    PathKind::Directory
                } else {
                    PathKind::File
                };
                (kind, dataset, subvolume)
            }
        };
        if identity.as_ref().is_some_and(|id| !id.exists) {
            notes.push("nothing exists at the path".to_string());
        }
        // The canonical path is the admin's only.
        if !tenant
            && let Some(r) = identity.as_ref().and_then(|id| id.resolved_path.as_deref())
            && r != path
        {
            notes.push(format!("the path resolves to {r} (a symlink is followed)"));
        }
        if relations().any(|r| r == Relation::Contains) {
            notes.push(
                "the path holds data a service binds: removing it removes that service's data"
                    .to_string(),
            );
        }
        if dataset.as_ref().is_some_and(|d| d.is_root) && kind != PathKind::Dataset {
            notes.push("the path is a dataset's mountpoint".to_string());
        }
        if subvolume && kind != PathKind::Subvolume {
            notes.push("the path is a btrfs subvolume".to_string());
        }
        let mut info = PathInfo {
            kind,
            node: Some(node.to_string()),
            path: path.clone(),
            exists: identity.as_ref().map(|id| id.exists),
            project: owner.as_ref().map(|(p, _, _)| (*p).clone()),
            project_dir: owner.as_ref().map(|(_, d, _)| (*d).clone()),
            relative_path: owner.as_ref().map(|(_, _, rel)| rel.clone()),
            bindings,
            kubernetes,
            dataset,
            notes,
            next: Vec::new(),
            identity_unavailable,
        };
        info.next = path_next(&info);
        Ok(info)
    }

    /// The full definition of what `req` names.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a missing or malformed name or a
    /// wildcard; [`HlError::NotFound`] when the node has no such thing (or,
    /// for a tenant, none of its projects has); [`HlError::UnknownNode`]; a
    /// transport failure.
    pub async fn describe(&self, req: &DescribeReq) -> Result<Value> {
        if let Some(n) = &req.name {
            crate::fs::resolve::reject_wildcard("name", n)?;
        }
        match req.kind {
            DescribeKind::Project => {
                let project = req
                    .project
                    .as_deref()
                    .or(req.name.as_deref())
                    .ok_or_else(|| invalid("kind project needs `project` (or `name`)"))?;
                self.describe_project(&req.node, project).await
            }
            DescribeKind::Service => {
                let project = req
                    .project
                    .as_deref()
                    .ok_or_else(|| invalid("kind service needs its `project`"))?;
                let name = req
                    .name
                    .as_deref()
                    .ok_or_else(|| invalid("kind service needs `name`"))?;
                self.describe_service(&req.node, project, name).await
            }
            DescribeKind::Network => {
                let name = need_name(req)?;
                self.describe_network(&req.node, req.project.as_deref(), name)
                    .await
            }
            DescribeKind::Volume => {
                let name = need_name(req)?;
                self.describe_volume(&req.node, req.project.as_deref(), name)
                    .await
            }
            DescribeKind::Dataset => {
                let name = need_name(req)?;
                self.describe_dataset(&req.node, name).await
            }
        }
    }

    async fn describe_project(&self, node: &str, project: &str) -> Result<Value> {
        let f = self.facts(node, project).await?;
        if !f.located && f.containers.is_empty() {
            return Err(not_found(format!("project {project} on {node}")));
        }
        let d = detail_of(&f);
        let mut v = serde_json::to_value(&d).unwrap_or_default();
        // The `.env`: its keys only.
        let (keys, keys_error) = match &f.env_file {
            Some(path) => match self.read_text(node, path).await {
                Ok(text) => (Some(env_keys(&text)), None),
                Err(e) if is_transport(&e) => return Err(e),
                Err(e) => (None, Some(e.to_string())),
            },
            // No `.env`, unless whether there is one is not known.
            None => match &f.env_error {
                Some(e) => (None, Some(e.clone())),
                None => (Some(Vec::new()), None),
            },
        };
        v["env_keys"] = json!(keys);
        if let Some(e) = keys_error {
            v["env_keys_error"] = json!(e);
        }
        // The baseline: a summary.
        let entry = self.entry(node)?;
        match crate::compose_baseline::baseline(
            self.runner.as_ref(),
            &entry.ssh_host,
            &self.cfg.deploy_user,
            &f.project,
            self.role(&f.project),
        )
        .await
        {
            Ok(b) => {
                let services: BTreeMap<&String, Value> = b
                    .services
                    .iter()
                    .map(|(s, sv)| {
                        (
                            s,
                            json!({
                                "items": sv.items.len(),
                                "elevated": sv.items.iter().filter(|i| i.elevated).count(),
                            }),
                        )
                    })
                    .collect();
                v["baseline"] = json!({
                    "exists": b.exists,
                    "project_items": b.project_items.len(),
                    "services": services,
                });
            }
            Err(e) if is_transport(&e) => return Err(e),
            Err(e) => {
                v["baseline"] = Value::Null;
                v["baseline_error"] = json!(e.to_string());
            }
        }
        Ok(v)
    }

    /// The text of the file at `path` (absolute), read as the caller.
    async fn read_text(&self, node: &str, path: &str) -> Result<String> {
        let client = self.client(node)?;
        let policy = client.policy().await?;
        let pref = policy.path_ref_str(path)?;
        let resolved = crate::files::target::resolve_root_file(
            self.runner.as_ref(),
            self.inv,
            self.cfg,
            self.caller.clone(),
            node,
            &pref.root,
            &crate::files::target::FileSelector::Relative(pref.rel.to_string()),
            crate::fs::guard::Operation::Read,
        )
        .await?;
        Ok(
            crate::files::read::read_file(self.runner.as_ref(), &resolved)
                .await?
                .content,
        )
    }

    async fn describe_service(&self, node: &str, project: &str, service: &str) -> Result<Value> {
        let f = self.facts(node, project).await?;
        let services = render_services(&f);
        let in_render = services.contains_key(service);
        let containers: Vec<&ContainerRow> = f
            .containers
            .iter()
            .filter(|c| c.service.as_deref() == Some(service))
            .collect();
        if !in_render && containers.is_empty() {
            return Err(not_found(format!(
                "service {service} of project {project} on {node}"
            )));
        }
        let detail = detail_of(&f);
        let summary = detail.services.iter().find(|s| s.name == service).cloned();
        // What each service references, for `shared_with`.
        let mounts = render_mounts(&f);
        let refs: BTreeMap<String, Refs> = services
            .keys()
            .map(|s| (s.clone(), refs_of(&f, s, mounts.get(s))))
            .collect();
        let mine = refs.get(service).cloned().unwrap_or_default();
        let shared = |pick: fn(&Refs) -> &BTreeSet<String>, item: &str| -> Vec<String> {
            refs.iter()
                .filter(|(s, r)| s.as_str() != service && pick(r).contains(item))
                .map(|(s, _)| s.clone())
                .collect()
        };
        let networks: Vec<Value> = mine
            .networks
            .iter()
            .map(|n| json!({"name": n, "shared_with": shared(|r| &r.networks, n)}))
            .collect();
        let my_mounts: Vec<Value> = mounts
            .get(service)
            .into_iter()
            .flatten()
            .map(|m| {
                let mut v = serde_json::to_value(m).unwrap_or_default();
                if let Some(src) = &m.source {
                    v["shared_with"] = json!(shared(|r| &r.sources, src));
                }
                v
            })
            .collect();
        let secrets: Vec<Value> = mine
            .secrets
            .iter()
            .map(|s| {
                json!({
                    "name": s,
                    "file": secret_file(&f, s),
                    "shared_with": shared(|r| &r.secrets, s),
                })
            })
            .collect();
        let env_files: Vec<Value> = mine
            .env_files
            .iter()
            .map(|p| json!({"path": p, "shared_with": shared(|r| &r.env_files, p)}))
            .collect();
        let (definition, withheld) = match services.get(service) {
            Some(def) => {
                let mut def = def.clone();
                if let Some(o) = def.as_object_mut() {
                    o.remove("environment");
                }
                redact(&mut def, false, false);
                match self.scrub_value(node, &f.project, &mut def).await {
                    Ok(()) => (Some(def), None),
                    Err(e) if is_transport(&e) => return Err(e),
                    Err(e) => (
                        None,
                        Some(format!("the secret scrub could not be made: {e}")),
                    ),
                }
            }
            None => (
                None,
                Some(
                    f.render_error
                        .clone()
                        .unwrap_or_else(|| "the render has no such service".to_string()),
                ),
            ),
        };
        let depends_on: Vec<String> = services
            .get(service)
            .and_then(|d| d.get("depends_on"))
            .map(keys_of)
            .unwrap_or_default();
        // What the service references (and who shares each), read the way
        // `homelab_service_remove` reads it: `null` when the project does not
        // render, has no directory, or the render has no such service.
        let references = match (&f.render, &f.dir) {
            (Some(render), Some(dir)) if in_render => {
                let rp = RenderedProject {
                    dir: dir.clone(),
                    render: render.clone(),
                    files: f
                        .raw
                        .iter()
                        .map(|(p, t, b)| (p.clone(), t.clone(), b.clone()))
                        .collect(),
                };
                crate::lifecycle::service::references(service, &rp).ok()
            }
            _ => None,
        };
        // Its data directories, as `service_list` reports them.
        let client = self.client(node)?;
        let data = self
            .data_dirs(
                &client,
                f.dir.as_deref(),
                mounts.get(service).map(Vec::as_slice).unwrap_or_default(),
            )
            .await?;
        // Whether the rendered definition is marked temporary.
        let temporary = is_temporary(services.get(service));
        // The service's baseline entry, read for the caller's role: `null`
        // with `baseline_error` when it cannot be read.
        let (baseline, baseline_error) = match crate::compose_baseline::baseline(
            self.runner.as_ref(),
            &self.entry(node)?.ssh_host,
            &self.cfg.deploy_user,
            &f.project,
            self.role(&f.project),
        )
        .await
        {
            Ok(b) => (
                json!({
                    "exists": b.exists,
                    "entry": b.services.get(service).cloned(),
                }),
                None,
            ),
            Err(e) if is_transport(&e) => return Err(e),
            Err(e) => (Value::Null, Some(e.to_string())),
        };
        let mut next_calls = vec![
            next(
                "homelab_logs",
                json!({"service": service, "node": node}),
                "read the service's container logs",
            ),
            next(
                "homelab_inspect",
                json!({"service": service, "node": node}),
                "inspect its container (state, mounts, networks, health)",
            ),
            next(
                "homelab_compose",
                json!({"service": f.project.as_str(), "node": node, "services": [service],
                       "operation": "restart"}),
                "act on this service alone (operation up, start, stop, restart, pull, rebuild)",
            ),
        ];
        if f.dir.is_some() {
            next_calls.push(next(
                "homelab_file_read",
                json!({"service": f.project.as_str(), "node": node, "target": "compose",
                       "service_block": service}),
                "read the service's block of the compose file as written",
            ));
        }
        let mut v = json!({
            "kind": "service",
            "node": node,
            "project": f.project.as_str(),
            "service": service,
            "project_dir": f.dir,
            "compose_files": f.files,
            "summary": summary,
            "definition": definition,
            "definition_withheld": withheld,
            "env_keys": service_env_keys(&f, service),
            "env_files": env_files,
            "secrets": secrets,
            "networks": networks,
            "mounts": my_mounts,
            "depends_on": depends_on,
            "dataset": f.dataset,
            "references": references,
            "data": data,
            "temporary": temporary,
            "baseline": baseline,
            "render_error": f.render_error,
            "next": next_calls,
        });
        if let Some(e) = baseline_error {
            v["baseline_error"] = json!(e);
        }
        Ok(v)
    }

    /// Every string of `v` through the helper's `secret.scrub` for
    /// `project`.
    async fn scrub_value(&self, node: &str, project: &ProjectName, v: &mut Value) -> Result<()> {
        let mut leaves: Vec<String> = Vec::new();
        collect_strings(v, &mut leaves);
        if leaves.is_empty() {
            return Ok(());
        }
        // Each leaf as its lines, so a multi-line value keeps its shape.
        let mut lines = Vec::new();
        let mut counts = Vec::with_capacity(leaves.len());
        for l in &leaves {
            let parts: Vec<&str> = l.split('\n').collect();
            counts.push(parts.len());
            lines.extend(parts.into_iter().map(str::to_string));
        }
        let total = lines.len();
        let r = self
            .client(node)?
            .call::<SecretScrub>(&SecretScrubParams {
                project: Some(project.clone()),
                container: None,
                lines,
                role: self.role(project),
            })
            .await?;
        if r.scrub_incomplete {
            return Err(HlError::ValidationFailed {
                message: "the node's secret set was incomplete".to_string(),
            });
        }
        if r.lines.len() != total {
            return Err(HlError::ValidationFailed {
                message: "the scrub answered a different number of lines".to_string(),
            });
        }
        let mut it = r.lines.into_iter();
        let scrubbed: Vec<String> = counts
            .iter()
            .map(|n| it.by_ref().take(*n).collect::<Vec<_>>().join("\n"))
            .collect();
        let mut it = scrubbed.into_iter();
        replace_strings(v, &mut it);
        Ok(())
    }

    async fn describe_network(
        &self,
        node: &str,
        project: Option<&str>,
        name: &str,
    ) -> Result<Value> {
        let tenant = matches!(self.caller, CallerRole::Tenant(_));
        let f = match project {
            Some(p) => Some(self.facts(node, p).await?),
            None if tenant => return Err(invalid("a grant names the network's `project`")),
            None => None,
        };
        // The services of the project that join it, from the render.
        let users: Vec<String> = f
            .as_ref()
            .map(|f| {
                render_services(f)
                    .keys()
                    .filter(|s| service_networks(f, s).iter().any(|n| n == name))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let declared = f
            .as_ref()
            .and_then(|f| declared(f, "networks").into_iter().find(|d| d.name == name));
        if tenant {
            let f = f.as_ref().expect("a tenant names a project");
            if declared.is_none() && users.is_empty() {
                return Err(not_found(format!(
                    "network {name} in project {}",
                    f.project
                )));
            }
            // A tenant has no live network read: what its compose says.
            return Ok(json!({
                "kind": "network",
                "node": node,
                "name": name,
                "project": f.project.as_str(),
                "live": false,
                "declared": declared,
                "services": users,
                "next": [next(DESCRIBE_TOOL,
                    json!({"kind": "project", "project": f.project.as_str(), "node": node}),
                    "the project that uses it")],
            }));
        }
        let nets = self.client(node)?.docker_networks(&Role::Admin).await?;
        let row: NetworkRow = nets
            .networks
            .into_iter()
            .find(|n| n.name == name)
            .ok_or_else(|| not_found(format!("network {name} on {node}")))?;
        if let Some(f) = &f
            && row.compose_project() != Some(f.project.as_str())
            && users.is_empty()
            && declared.is_none()
        {
            return Err(not_found(format!(
                "network {name} in project {}",
                f.project
            )));
        }
        let mut labels = row.labels.clone();
        for (k, v) in &mut labels {
            if key_names_a_secret(k) || value_looks_random(v) {
                *v = REDACTED.to_string();
            }
        }
        let owner = row.compose_project().map(str::to_string);
        let mut next_calls = Vec::new();
        if let Some(p) = &owner {
            next_calls.push(next(
                DESCRIBE_TOOL,
                json!({"kind": "project", "project": p, "node": node}),
                "the project that created it",
            ));
        }
        Ok(json!({
            "kind": "network",
            "node": node,
            "name": row.name,
            "id": row.id,
            "live": true,
            "driver": row.driver,
            "internal": row.internal,
            "subnets": row.subnets,
            "project": owner,
            "external": owner.is_none(),
            "labels": labels,
            "containers": row.members.iter().map(|m| json!({"container": m.container, "ipv4": m.ipv4})).collect::<Vec<_>>(),
            "containers_truncated": row.members_truncated,
            "declared": declared,
            "services": users,
            "next": next_calls,
        }))
    }

    async fn describe_volume(
        &self,
        node: &str,
        project: Option<&str>,
        name: &str,
    ) -> Result<Value> {
        let tenant = matches!(self.caller, CallerRole::Tenant(_));
        let f = match project {
            Some(p) => Some(self.facts(node, p).await?),
            None if tenant => return Err(invalid("a grant names the volume's `project`")),
            None => None,
        };
        let users: Vec<String> = f
            .as_ref()
            .map(|f| {
                render_mounts(f)
                    .into_iter()
                    .filter(|(_, ms)| {
                        ms.iter()
                            .any(|m| m.kind == "volume" && m.source.as_deref() == Some(name))
                    })
                    .map(|(s, _)| s)
                    .collect()
            })
            .unwrap_or_default();
        let declared = f
            .as_ref()
            .and_then(|f| declared(f, "volumes").into_iter().find(|d| d.name == name));
        let client = self.client(node)?;
        if tenant {
            let f = f.as_ref().expect("a tenant names a project");
            let rows = client
                .docker_volumes(&f.project, &self.role(&f.project))
                .await?;
            let row = rows.volumes.into_iter().find(|v| v.name == name);
            if row.is_none() && declared.is_none() && users.is_empty() {
                return Err(not_found(format!("volume {name} in project {}", f.project)));
            }
            return Ok(json!({
                "kind": "volume",
                "node": node,
                "name": name,
                "project": f.project.as_str(),
                "exists": row.is_some(),
                "driver": row.map(|r| r.driver),
                "declared": declared,
                "services": users,
                "next": [next(DESCRIBE_TOOL,
                    json!({"kind": "project", "project": f.project.as_str(), "node": node}),
                    "the project that uses it")],
            }));
        }
        let ls = client.docker_volume_ls(false, &Role::Admin).await?;
        let v = ls
            .volumes
            .into_iter()
            .find(|v| v.name == name)
            .ok_or_else(|| not_found(format!("volume {name} on {node}")))?;
        if let Some(f) = &f
            && v.project.as_deref() != Some(f.project.as_str())
            && users.is_empty()
            && declared.is_none()
        {
            return Err(not_found(format!("volume {name} in project {}", f.project)));
        }
        let mut next_calls = Vec::new();
        if let Some(p) = &v.project {
            next_calls.push(next(
                DESCRIBE_TOOL,
                json!({"kind": "project", "project": p, "node": node}),
                "the project that created it",
            ));
        }
        if v.orphan {
            next_calls.push(next(
                "homelab_docker_volume_remove",
                json!({"node": node, "name": v.name}),
                "no container mounts it: it can be removed (irreversible, asks approval)",
            ));
        }
        Ok(json!({
            "kind": "volume",
            "node": node,
            "name": v.name,
            "exists": true,
            "driver": v.driver,
            "project": v.project,
            "compose_volume": v.compose_volume,
            "containers": v.containers,
            "containers_truncated": v.containers_truncated,
            "orphan": v.orphan,
            "declared": declared,
            "services": users,
            "next": next_calls,
        }))
    }

    async fn describe_dataset(&self, node: &str, name: &str) -> Result<Value> {
        use crate::fs::traits::ZfsExtras;
        let entry = self.entry(node)?;
        if entry.filesystem != Filesystem::Zfs {
            return Err(HlError::unsupported(
                node,
                entry.filesystem,
                crate::fs::capability::Capability::StorageReport,
            ));
        }
        crate::fs::path::DatasetName::parse(name).map_err(|e| invalid(format!("name: {e}")))?;
        let client = self.client(node)?;
        let guard = client.policy().await.map(|p| p.guard().clone())?;
        let mgr = crate::fs::zfs::ZfsManager::new(
            Arc::clone(&self.runner),
            entry.ssh_host.clone(),
            self.cfg.deploy_user.clone(),
            self.caller.clone(),
        )
        .with_guard(guard);
        const PROPS: &[&str] = &[
            "type",
            "creation",
            "used",
            "available",
            "referenced",
            "compressratio",
            "mounted",
            "mountpoint",
            "origin",
            "quota",
            "refquota",
            "reservation",
            "recordsize",
            "compression",
            "atime",
            "readonly",
            "canmount",
            "sharenfs",
            "encryption",
            "usedbysnapshots",
        ];
        let props = mgr
            .get_properties(name, PROPS)
            .await
            .map_err(HlError::from)?;
        let props: BTreeMap<String, Value> = props
            .into_iter()
            .map(|(k, v)| (k, json!({"value": v.value, "source": v.source})))
            .collect();
        let snapshots = mgr.list_snapshots(name).await.map_err(HlError::from)?;
        let mountpoint = props
            .get("mountpoint")
            .and_then(|m| m["value"].as_str())
            .filter(|m| m.starts_with('/'))
            .map(str::to_string);
        // The projects that live in it.
        let policy = client.policy().await?;
        let mut projects = Vec::new();
        if let Some(mp) = &mountpoint
            && let Ok(found) = client
                .call::<ComposeDiscover>(&DiscoverParams { root: None })
                .await
        {
            for p in found.projects {
                if let Some(d) = policy.abs_path(&p.dir)
                    && relative_to(mp, &d).is_some()
                {
                    projects.push(json!({"project": p.project.as_str(), "project_dir": d}));
                }
            }
        }
        Ok(json!({
            "kind": "dataset",
            "node": node,
            "name": name,
            "mountpoint": mountpoint,
            "properties": props,
            "snapshots": snapshots.entries.len(),
            "projects": projects,
            "next": [
                next("homelab_snapshot_list", json!({"dataset": name, "node": node}),
                     "its snapshots"),
                next("homelab_dataset_list", json!({"node": node, "parent": name, "recursive": true}),
                     "its child datasets"),
                next("homelab_dataset_destroy_preflight", json!({"dataset": name, "node": node}),
                     "what would block destroying it (run before any destroy)"),
            ],
        }))
    }
}

fn need_name(req: &DescribeReq) -> Result<&str> {
    req.name
        .as_deref()
        .ok_or_else(|| invalid(format!("kind {} needs `name`", req.kind.as_str())))
}

fn parse_abs(path: &str) -> Result<NormPath> {
    crate::fs::resolve::reject_wildcard("path", path)?;
    if !path.starts_with('/') {
        return Err(invalid(format!("path {path:?} must be absolute")));
    }
    NormPath::parse(path).map_err(|e| invalid(format!("path: {e}")))
}

/// The node a describe of `kind` acts on when the call names none: the one
/// enabled helper node (for a dataset, the one ZFS node).
///
/// # Errors
///
/// [`HlError::InvalidInput`] naming the candidates when there is not
/// exactly one.
pub fn default_node(inv: &Inventory, kind: DescribeKind) -> Result<String> {
    let nodes: Vec<&str> = inv
        .helper_nodes()
        .filter(|(_, e)| kind != DescribeKind::Dataset || e.filesystem == Filesystem::Zfs)
        .map(|(n, _)| n)
        .collect();
    match nodes.as_slice() {
        [one] => Ok((*one).to_string()),
        _ => Err(invalid(format!(
            "kind {} needs `node` (one of: {})",
            kind.as_str(),
            nodes.join(", ")
        ))),
    }
}

// ---------------------------------------------------------------------------
// Reading a render
// ---------------------------------------------------------------------------

/// Whether a rendered service definition is marked temporary: the
/// [`crate::lifecycle::scaffold::TEMPORARY_LABEL`] label is `"true"`, in
/// object or list form.
fn is_temporary(def: Option<&Value>) -> bool {
    def.and_then(|d| d.get("labels")).is_some_and(|l| match l {
        Value::Object(m) => {
            m.get(crate::lifecycle::scaffold::TEMPORARY_LABEL)
                .and_then(Value::as_str)
                == Some("true")
        }
        Value::Array(a) => a.iter().any(|x| {
            x.as_str()
                == Some(&format!(
                    "{}=true",
                    crate::lifecycle::scaffold::TEMPORARY_LABEL
                ))
        }),
        _ => false,
    })
}

fn render_services(f: &Facts) -> BTreeMap<String, Value> {
    f.render
        .as_ref()
        .and_then(|r| r.get("services"))
        .and_then(Value::as_object)
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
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

/// The docker name of a project-level network or volume key.
fn docker_name(f: &Facts, section: &str, key: &str) -> String {
    f.render
        .as_ref()
        .and_then(|r| r.get(section))
        .and_then(|s| s.get(key))
        .and_then(|d| d.get("name"))
        .and_then(Value::as_str)
        .map_or_else(|| format!("{}_{key}", f.project), str::to_string)
}

/// The networks or volumes a project declares.
fn declared(f: &Facts, section: &str) -> Vec<Declared> {
    f.render
        .as_ref()
        .and_then(|r| r.get(section))
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, d)| Declared {
                    name: docker_name(f, section, k),
                    key: k.clone(),
                    external: d.get("external").is_some_and(|e| match e {
                        Value::Bool(b) => *b,
                        Value::Object(_) => true,
                        _ => false,
                    }),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The docker names of the networks `service` joins.
fn service_networks(f: &Facts, service: &str) -> Vec<String> {
    let services = render_services(f);
    let Some(def) = services.get(service) else {
        return Vec::new();
    };
    if def.get("network_mode").is_some() {
        return Vec::new();
    }
    match def.get("networks") {
        Some(n) => keys_of(n)
            .into_iter()
            .map(|k| docker_name(f, "networks", &k))
            .collect(),
        None => vec![docker_name(f, "networks", "default")],
    }
}

/// A bind source as an absolute path: relative ones against the project
/// directory.
fn absolute_source(f: &Facts, src: &str) -> String {
    // A render compose did not interpolate: the standards hold
    // `${PROJECT_BASE_PATH}` to the project directory.
    let src = match (&f.dir, src.split_once('/')) {
        (Some(d), Some((var, rest)))
            if var == format!("${{{}}}", crate::standards::BASE_PATH_VAR)
                || var == format!("${}", crate::standards::BASE_PATH_VAR) =>
        {
            &format!("{d}/{rest}")
        }
        _ => src,
    };
    if src.starts_with('/') {
        return NormPath::parse(src).map_or_else(|_| src.to_string(), |p| p.to_string());
    }
    match &f.dir {
        Some(d) => {
            let rel = src.trim_start_matches("./");
            let joined = if rel == "." || rel.is_empty() {
                d.clone()
            } else {
                format!("{d}/{rel}")
            };
            NormPath::parse(&joined).map_or(joined, |p| p.to_string())
        }
        None => src.to_string(),
    }
}

/// Every service's mounts, by service.
fn render_mounts(f: &Facts) -> BTreeMap<String, Vec<Mount>> {
    render_services(f)
        .iter()
        .map(|(s, def)| {
            let mounts = def
                .get("volumes")
                .and_then(Value::as_array)
                .map(|vs| vs.iter().filter_map(|v| mount_of(f, v)).collect())
                .unwrap_or_default();
            (s.clone(), mounts)
        })
        .collect()
}

fn mount_of(f: &Facts, v: &Value) -> Option<Mount> {
    match v {
        Value::Object(m) => {
            let kind = m.get("type").and_then(Value::as_str).unwrap_or("volume");
            let target = m.get("target").and_then(Value::as_str)?.to_string();
            let source = m.get("source").and_then(Value::as_str).map(|s| match kind {
                "bind" => absolute_source(f, s),
                "volume" => docker_name(f, "volumes", s),
                _ => s.to_string(),
            });
            Some(Mount {
                kind: kind.to_string(),
                source,
                target,
                read_only: m.get("read_only").and_then(Value::as_bool).unwrap_or(false),
            })
        }
        Value::String(s) => {
            let parts: Vec<&str> = s.split(':').collect();
            match parts.as_slice() {
                [target] => Some(Mount {
                    kind: "volume".into(),
                    source: None,
                    target: (*target).to_string(),
                    read_only: false,
                }),
                [src, target, rest @ ..] => {
                    let bind = src.starts_with('/') || src.starts_with('.') || src.starts_with('~');
                    Some(Mount {
                        kind: if bind { "bind" } else { "volume" }.into(),
                        source: Some(if bind {
                            absolute_source(f, src)
                        } else {
                            docker_name(f, "volumes", src)
                        }),
                        target: (*target).to_string(),
                        read_only: rest.iter().any(|m| m.split(',').any(|o| o == "ro")),
                    })
                }
                [] => None,
            }
        }
        _ => None,
    }
}

fn ports_of(def: &Value) -> Vec<String> {
    def.get("ports")
        .and_then(Value::as_array)
        .map(|ps| {
            ps.iter()
                .filter_map(|p| match p {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Object(m) => {
                        let target = m.get("target").map(scalar)?;
                        let proto = m.get("protocol").and_then(Value::as_str).unwrap_or("tcp");
                        let host = m.get("host_ip").and_then(Value::as_str);
                        Some(match m.get("published").map(scalar) {
                            Some(p) if !p.is_empty() => match host {
                                Some(h) => format!("{h}:{p}:{target}/{proto}"),
                                None => format!("{p}:{target}/{proto}"),
                            },
                            _ => format!("{target}/{proto}"),
                        })
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// What one service references.
#[derive(Debug, Clone, Default)]
struct Refs {
    networks: BTreeSet<String>,
    sources: BTreeSet<String>,
    secrets: BTreeSet<String>,
    env_files: BTreeSet<String>,
}

fn refs_of(f: &Facts, service: &str, mounts: Option<&Vec<Mount>>) -> Refs {
    let services = render_services(f);
    let def = services.get(service);
    let env_files = def
        .and_then(|d| d.get("env_file"))
        .map(|e| match e {
            Value::String(s) => vec![absolute_source(f, s)],
            Value::Array(a) => a
                .iter()
                .filter_map(|x| match x {
                    Value::String(s) => Some(absolute_source(f, s)),
                    Value::Object(o) => o
                        .get("path")
                        .and_then(Value::as_str)
                        .map(|s| absolute_source(f, s)),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default();
    Refs {
        networks: service_networks(f, service).into_iter().collect(),
        sources: mounts
            .into_iter()
            .flatten()
            .filter_map(|m| m.source.clone())
            .collect(),
        secrets: raw_service_values(f, service, "secrets")
            .iter()
            .flat_map(|v| match v {
                hlctrl_priv::yaml::Value::Sequence(s) => s
                    .iter()
                    .filter_map(|x| match x {
                        hlctrl_priv::yaml::Value::String(n) => Some(n.clone()),
                        hlctrl_priv::yaml::Value::Mapping(m) => {
                            m.get("source").and_then(|s| s.as_str()).map(str::to_string)
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect(),
        env_files: env_files.into_iter().collect(),
    }
}

/// The values of `services.<service>.<key>` in each compose file as written.
fn raw_service_values(f: &Facts, service: &str, key: &str) -> Vec<hlctrl_priv::yaml::Value> {
    f.raw
        .iter()
        .filter_map(|(_, text, _)| hlctrl_priv::yaml::value(text).ok())
        .filter_map(|y| {
            y.get("services")
                .and_then(|s| s.get(service))
                .and_then(|s| s.get(key))
                .cloned()
        })
        .collect()
}

/// The file a top-level secret is read from, as written.
fn secret_file(f: &Facts, name: &str) -> Option<String> {
    f.raw
        .iter()
        .filter_map(|(_, text, _)| hlctrl_priv::yaml::value(text).ok())
        .find_map(|y| {
            y.get("secrets")
                .and_then(|s| s.get(name))
                .and_then(|s| s.get("file"))
                .and_then(|s| s.as_str())
                .map(|s| absolute_source(f, s))
        })
}

/// The `environment` keys of `service` as written (never a value).
fn service_env_keys(f: &Facts, service: &str) -> Vec<String> {
    let mut keys = BTreeSet::new();
    for v in raw_service_values(f, service, "environment") {
        match v {
            hlctrl_priv::yaml::Value::Sequence(s) => {
                for x in s {
                    if let Some(e) = x.as_str() {
                        let k = e.split_once('=').map_or(e, |(k, _)| k);
                        keys.insert(k.to_string());
                    }
                }
            }
            hlctrl_priv::yaml::Value::Mapping(m) => {
                for k in m.keys() {
                    if let Some(k) = k.as_str() {
                        keys.insert(k.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    keys.into_iter().collect()
}

/// The keys a `.env` text assigns (`export ` and comments tolerated), in
/// order, each once. Values are never kept.
pub fn env_keys(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        if let Some((k, _)) = line.split_once('=') {
            let k = k.trim().to_string();
            if !k.is_empty() && !out.contains(&k) {
                out.push(k);
            }
        }
    }
    out
}

fn detail_of(f: &Facts) -> ProjectDetail {
    let services = render_services(f);
    let mounts = render_mounts(f);
    let mut names: BTreeSet<String> = services.keys().cloned().collect();
    for c in &f.containers {
        if let Some(s) = &c.service {
            names.insert(s.clone());
        }
    }
    let summaries: Vec<ServiceSummary> = names
        .iter()
        .map(|name| {
            let cs: Vec<&ContainerRow> = f
                .containers
                .iter()
                .filter(|c| c.service.as_deref() == Some(name.as_str()))
                .collect();
            let def = services.get(name);
            let state = if cs.is_empty() {
                discovery::STATE_ABSENT.to_string()
            } else if cs.iter().any(|c| c.state == discovery::STATE_RUNNING) {
                discovery::STATE_RUNNING.to_string()
            } else {
                cs[0].state.clone()
            };
            let ports = match def {
                Some(d) => ports_of(d),
                None => cs.iter().flat_map(|c| c.ports.clone()).collect(),
            };
            ServiceSummary {
                name: name.clone(),
                state,
                containers: cs.iter().map(|c| c.name.clone()).collect(),
                image: def
                    .and_then(|d| d.get("image"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| cs.first().map(|c| c.image.clone())),
                ports,
                networks: if def.is_some() {
                    service_networks(f, name)
                } else {
                    Vec::new()
                },
                mounts: mounts.get(name).cloned().unwrap_or_default(),
                healthcheck: if f.render.is_some() {
                    Some(def.is_some_and(|d| {
                        d.get("healthcheck")
                            .is_some_and(|h| h.get("disable") != Some(&Value::Bool(true)))
                    }))
                } else {
                    None
                },
                drift: f.drift.as_ref().and_then(|d| d.get(name).cloned()),
            }
        })
        .collect();
    let project = f.project.as_str();
    let node = f.node.as_str();
    let mut next_calls = vec![
        next(
            DESCRIBE_TOOL,
            json!({"kind": "project", "project": project, "node": node}),
            "the project's full definition: .env keys, baseline",
        ),
        next(
            "homelab_compose",
            json!({"service": project, "node": node, "operation": "up"}),
            "run the project (operation up, start, stop, restart, pull, rebuild; `services` for some)",
        ),
        next(
            "homelab_logs",
            json!({"service": project, "node": node}),
            "read its containers' logs",
        ),
    ];
    if let Some(s) = summaries.first() {
        next_calls.push(next(
            DESCRIBE_TOOL,
            json!({"kind": "service", "project": project, "name": s.name, "node": node}),
            "one service's full definition (each service by its name)",
        ));
    }
    if f.dir.is_some() {
        next_calls.push(next(
            "homelab_file_read",
            json!({"service": project, "node": node}),
            "list the project directory",
        ));
        next_calls.push(next(
            "homelab_file_read",
            json!({"service": project, "node": node, "target": "compose"}),
            "read the compose file before editing it",
        ));
    }
    if let Some(d) = &f.dataset {
        next_calls.push(next(
            "homelab_snapshot_list",
            json!({"dataset": d.name, "node": node}),
            "the snapshots of the project's dataset",
        ));
    }
    next_calls.push(next(
        SERVICE_LIST_TOOL,
        json!({"project": project, "node": node}),
        "its services with state, drift, the temporary marker and their data directories",
    ));
    next_calls.push(next(
        SERVICE_CREATE_TOOL,
        json!({"project": project, "node": node, "service": {"name": "<name>", "image": "<image>"},
               "preflight": true}),
        "add a service with its data directories in one call (preflight first)",
    ));
    next_calls.push(next(
        SERVICE_UPDATE_TOOL,
        json!({"project": project, "node": node, "service": "<name>", "image": "<image>",
               "preflight": true}),
        "change one service's image, command, environment or limits in one call (preflight \
         first)",
    ));
    next_calls.push(next(
        SERVICE_REMOVE_TOOL,
        json!({"project": project, "node": node, "service": "<name>", "preflight": true}),
        "take one service out with everything only it used (preflight first)",
    ));
    next_calls.push(next(
        "homelab_compose_remove",
        json!({"service": project, "node": node, "operation": "down"}),
        "take the project down (asks approval)",
    ));
    ProjectDetail {
        kind: "project".to_string(),
        node: f.node.clone(),
        project: project.to_string(),
        project_dir: f.dir.clone(),
        compose_files: f.files.clone(),
        project_dir_error: f.dir_error.clone(),
        env_file: f.env_file.clone(),
        storage: f.storage,
        dataset: f.dataset.clone(),
        storage_error: f.storage_error.clone(),
        render_error: f.render_error.clone(),
        services: summaries,
        networks: declared(f, "networks"),
        volumes: declared(f, "volumes"),
        next: next_calls,
    }
}

fn path_next(info: &PathInfo) -> Vec<NextCall> {
    let Some(node) = info.node.as_deref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match (&info.project, &info.relative_path) {
        (Some(p), Some(rel)) => {
            if info.kind == PathKind::Project {
                out.push(next(
                    "homelab_which",
                    json!({"service": p, "node": node}),
                    "the project in detail",
                ));
            }
            let path = if info.kind == PathKind::File {
                rel.clone()
            } else if rel.is_empty() {
                ".".to_string()
            } else {
                format!("{rel}/")
            };
            out.push(next(
                "homelab_file_read",
                json!({"service": p, "node": node, "path": path}),
                if info.kind == PathKind::File {
                    "read the file"
                } else {
                    "list the directory"
                },
            ));
        }
        _ if info.kind != PathKind::None => out.push(next(
            "homelab_file_read",
            json!({"node": node, "path": info.path}),
            "read it by its absolute path (an operator's form)",
        )),
        _ => {}
    }
    for b in &info.bindings {
        out.push(next(
            DESCRIBE_TOOL,
            json!({"kind": "service", "project": b.project, "name": b.service, "node": node}),
            "a service that binds it",
        ));
    }
    if let Some(d) = &info.dataset {
        out.push(next(
            DESCRIBE_TOOL,
            json!({"kind": "dataset", "name": d.name, "node": node}),
            "the dataset it lives in",
        ));
        out.push(next(
            "homelab_snapshot_list",
            json!({"dataset": d.name, "node": node}),
            "that dataset's snapshots (an undo point before a destructive change)",
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

/// Whether a free-text string is, or holds, a credential: a `KEY=value`
/// (or `--key=value`) whose key says so, or a value shaped like one.
fn looks_secret(s: &str) -> bool {
    if let Some((k, v)) = s.split_once('=') {
        let k = k.trim_start_matches('-');
        if !v.is_empty() && (key_names_a_secret(k) || value_looks_random(v)) {
            return true;
        }
    }
    value_looks_random(s)
}

/// Redact `v` in place: everything under a key that names a secret, and in
/// free text ([`FREE_TEXT_KEYS`]) every string [`looks_secret`] flags.
fn redact(v: &mut Value, secret_key: bool, free_text: bool) {
    match v {
        Value::String(s) => {
            if secret_key || (free_text && looks_secret(s)) {
                *s = REDACTED.to_string();
            }
        }
        Value::Array(a) => {
            for x in a {
                redact(x, secret_key, free_text);
            }
        }
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                redact(
                    x,
                    secret_key || key_names_a_secret(k),
                    free_text || FREE_TEXT_KEYS.contains(&k.as_str()),
                );
            }
        }
        Value::Null | Value::Bool(_) => {}
        Value::Number(_) => {
            if secret_key {
                *v = Value::String(REDACTED.to_string());
            }
        }
    }
}

fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        Value::Object(m) => m.values().for_each(|x| collect_strings(x, out)),
        _ => {}
    }
}

fn replace_strings(v: &mut Value, it: &mut impl Iterator<Item = String>) {
    match v {
        Value::String(s) => {
            if let Some(n) = it.next() {
                *s = n;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| replace_strings(x, it)),
        Value::Object(m) => m.values_mut().for_each(|x| replace_strings(x, it)),
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Text rendering (the CLI's table form)
// ---------------------------------------------------------------------------

/// A project's detail as lines for a terminal (unescaped: the caller
/// escapes).
pub fn render_project(d: &ProjectDetail) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "project {} on {}", d.project, d.node);
    if let Some(dir) = &d.project_dir {
        let storage = match (d.storage, &d.storage_error) {
            (Some(s), _) => format!(
                " ({})",
                serde_json::to_value(s)
                    .unwrap_or_default()
                    .as_str()
                    .unwrap_or("")
            ),
            // A failed lookup is unknown, not a plain directory.
            (None, Some(_)) => " (unknown)".to_string(),
            (None, None) => String::new(),
        };
        let _ = writeln!(out, "  dir: {dir}{storage}");
    }
    if let Some(ds) = &d.dataset {
        let _ = writeln!(out, "  dataset: {}", ds.name);
    }
    if let Some(e) = &d.project_dir_error {
        let _ = writeln!(out, "  dir error: {e}");
    }
    if let Some(e) = &d.storage_error {
        let _ = writeln!(out, "  storage error: {e}");
    }
    for f in &d.compose_files {
        let _ = writeln!(out, "  compose: {f}");
    }
    if let Some(e) = &d.env_file {
        let _ = writeln!(out, "  env: {e}");
    }
    if let Some(e) = &d.render_error {
        let _ = writeln!(out, "  render error: {e}");
    }
    for s in &d.services {
        let _ = writeln!(
            out,
            "  service {}: {}{}{}",
            s.name,
            s.state,
            s.image
                .as_deref()
                .map(|i| format!(", image {i}"))
                .unwrap_or_default(),
            s.drift
                .as_deref()
                .map(|x| format!(", drift {x}"))
                .unwrap_or_default()
        );
        if !s.networks.is_empty() {
            let _ = writeln!(out, "    networks: {}", s.networks.join(", "));
        }
        for m in &s.mounts {
            let _ = writeln!(
                out,
                "    {} {} -> {}{}",
                m.kind,
                m.source.as_deref().unwrap_or("(anonymous)"),
                m.target,
                if m.read_only { " (ro)" } else { "" }
            );
        }
        if !s.ports.is_empty() {
            let _ = writeln!(out, "    ports: {}", s.ports.join(", "));
        }
    }
    out
}

/// A path's classification as lines for a terminal (unescaped).
pub fn render_path(p: &PathInfo) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let kind = serde_json::to_value(p.kind).unwrap_or_default();
    let _ = writeln!(
        out,
        "{} on {}: {}",
        p.path,
        p.node.as_deref().unwrap_or("-"),
        kind.as_str().unwrap_or("")
    );
    if let (Some(proj), Some(rel)) = (&p.project, &p.relative_path) {
        let _ = writeln!(out, "  in project {proj} ({rel:?} below its directory)");
    }
    for b in &p.bindings {
        let rel = serde_json::to_value(b.relation).unwrap_or_default();
        let _ = writeln!(
            out,
            "  {} of {}/{}: bind {} -> {}",
            rel.as_str().unwrap_or(""),
            b.project,
            b.service,
            b.source,
            b.target
        );
    }
    if let Some(d) = &p.dataset {
        let _ = writeln!(
            out,
            "  dataset {}{}",
            d.name,
            if d.is_root { " (its mountpoint)" } else { "" }
        );
    }
    for n in &p.notes {
        let _ = writeln!(out, "  note: {n}");
    }
    out
}

#[cfg(test)]
mod tests;
