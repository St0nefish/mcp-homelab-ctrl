//! Target resolution: `(service, node?, selector)` to a concrete node and a
//! path on it, evaluated by the path guard.
//!
//! Every file operation goes through this module. It is the single place that
//! decides *which file on which node* a request means, and the single place
//! that answers "is this path allowed" on the controller — so a new operation
//! cannot acquire its own, subtly different, answer to either question.
//!
//! The node's helper is authoritative: it resolves the project directory
//! (`compose.locate`), refuses a symlink anywhere in a path, and re-checks
//! every path against its own policy and floor. The checks here are early
//! errors that name the caller's request, not the last line of defence:
//!
//! 1. **Resolution.** `compose.locate` names the project directory and its
//!    compose files; `path.resolve` reports whether the target exists and
//!    what it is. A symlink is refused, never followed.
//! 2. **Containment.** The path must sit under the policy root the project lives in (as `compose.locate` reports it),
//!    matched component-wise — `/pool1/docker/data` must not admit
//!    `/pool1/docker/data-old`.
//! 3. **The guard.** [`PathGuard::evaluate_for`] applies the hardcoded floor,
//!    the node policy's block entries (`/etc/hlctrl/policy.yaml`), and, for a
//!    tenant's mutation, default-deny. An admin's mutation needs no allow
//!    entry: one no `fs.allow_paths` entry covers ([`ResolvedFile::unlisted`])
//!    asks approval at the server (`write_unlisted_path`).
//!
//! Secret paths are refused for reads on top of all three; see
//! [`crate::files::secrets`].

use crate::caller::CallerRole;
use hlctrl_priv::proto::role::{CallerKind, Role};
use std::sync::Arc;

use hlctrl_priv::proto::ErrorKind;
use hlctrl_priv::proto::docker_ops::{
    ComposeDiscover, ComposeLocate, DiscoverParams, DiscoveredProject, ProjectParams,
};
use hlctrl_priv::proto::fs_ops::{PathResolve, PathResolveParams, PathResolveResult};
use hlctrl_priv::proto::ops::{Holder, LockKey, LockKind, LockMode};
use hlctrl_priv::proto::types::{
    FsAbsPath, FsPathRef, Kind, LockName, PathRef, ProjectName, RelPath, RootName,
};

use crate::config::Config;
use crate::discovery::{resolve_target, which};
use crate::error::{HlError, Result};
use crate::files::redact::RedactSpec;
use crate::files::validate::{ContentKind, kind_for};
use crate::fs::guard::{Decision, Operation, PathGuard, Target};
use crate::fs::path::NormPath;
use crate::inventory::Inventory;
use crate::node_policy::NodePolicy;
use crate::priv_client::{HelperCall, WriteConn};
use crate::ssh::SshRunner;
use crate::types::ServiceMatch;

/// What the caller named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileSelector {
    /// A path relative to the service's directory.
    Relative(String),
    /// The service's compose file, whatever it is called.
    Compose,
    /// The `.env` beside the compose file.
    Env,
}

/// How a file request names where its path is: relative to a service's
/// directory (found by discovery; its compose project's directory), relative
/// to a policy root of one named node, or (an admin's alone) absolute on one
/// named node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileAddress {
    /// A path relative to the service's project directory.
    Service {
        service: String,
        node: Option<String>,
    },
    /// A path relative to policy root `root` of node `node`. The root name
    /// is a lookup key into the node's policy, never trusted beyond that.
    Root { node: String, root: RootName },
    /// An absolute path on node `node`, with neither a service nor a root
    /// named: the admin's form for host files outside the roots (`/etc/...`).
    /// A path inside a root is resolved as that root's path; a tenant is
    /// refused (`denied`, rule [`ABS_PATH_RULE`]) before any node is asked.
    Absolute { node: String },
}

/// The rule id of a tenant's absolute path, the helper's own
/// (`hlctrl_priv::ops::ABS_PATH`).
pub const ABS_PATH_RULE: &str = "abs_path";

impl FileAddress {
    /// The address a request's `service`, `root` and `node` name: at most
    /// one of `service` and `root`, and `root` only with `node`. Neither,
    /// with `node`, is [`FileAddress::Absolute`]: the path must then be
    /// absolute, which resolution checks.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for both, for neither without `node`, for
    /// `root` without `node`, or a `root` that is not a well-formed root name
    /// ([`RootName`]).
    pub fn parse(service: Option<&str>, root: Option<&str>, node: Option<&str>) -> Result<Self> {
        match (service, root) {
            (Some(service), None) => Ok(Self::Service {
                service: service.to_string(),
                node: node.map(str::to_string),
            }),
            (None, Some(root)) => match node {
                Some(node) => Ok(Self::Root {
                    node: node.to_string(),
                    root: RootName::parse(root).map_err(invalid)?,
                }),
                None => Err(HlError::InvalidInput {
                    message: format!("`root` {root} needs `node`: a root name is per node"),
                }),
            },
            (Some(_), Some(_)) => Err(HlError::InvalidInput {
                message: "give either `service` or `root`, not both".to_string(),
            }),
            (None, None) => match node {
                Some(node) => Ok(Self::Absolute {
                    node: node.to_string(),
                }),
                None => Err(HlError::InvalidInput {
                    message: "give `service` (a path relative to its directory), `root` and \
                              `node` (a path relative to that policy root), or `node` alone (an \
                              absolute path on it)"
                        .to_string(),
                }),
            },
        }
    }

    /// The node the address names, when it names one.
    pub fn node(&self) -> Option<&str> {
        match self {
            Self::Service { node, .. } => node.as_deref(),
            Self::Root { node, .. } | Self::Absolute { node } => Some(node),
        }
    }
}

/// A request resolved to one file on one node, cleared by the guard.
#[derive(Debug, Clone)]
pub struct ResolvedFile {
    /// The service the caller named; for a root-addressed path, the
    /// enclosing project's name or, outside any project, the root's name;
    /// for a path outside every root, the node's name.
    /// The pre-write snapshot's slug.
    pub service: String,
    /// The compose project the path lies in, as the helper resolves it:
    /// the service's, or for a root-addressed path the project
    /// `compose.discover` reports enclosing it. `None` when the path lies in
    /// no project.
    pub project: Option<ProjectName>,
    /// Set when [`project`](Self::project) is `None` only because the node
    /// could not say which project encloses a root-addressed path: the
    /// helper's `unavailable` answer to `compose.discover`, kept whole. The
    /// path may then lie in a project; a caller that must rule one out
    /// (the server's own) cannot, and refuses. Always `None` for a path in no
    /// project that the node did answer for, and for a service-addressed one.
    pub project_unknown: Option<hlctrl_priv::proto::HelperError>,
    /// Set when [`project`](Self::project) is `None` only because several
    /// projects claim the path's directory equally: the distinct names of
    /// those claimants. Which one encloses the path is not known; a caller
    /// that must rule one out (the server's own) checks them all. Empty
    /// otherwise.
    pub project_claimants: Vec<ProjectName>,
    pub node: String,
    /// SSH host for `node`, from inventory.
    pub host: String,
    /// SSH login, from config (`deploy_user`).
    pub user: String,
    /// The project's directory on the node. Outside any project: the
    /// top-level directory under a projects root the path lies in, or the
    /// root itself; `/` for a path outside every root.
    pub service_dir: String,
    /// [`service_dir`](Self::service_dir) as the helper names it; `None` for
    /// a path outside every root, which has no root to name it by.
    pub dir_ref: Option<PathRef>,
    /// Whether [`dir_ref`](Self::dir_ref)'s root is a `projects` root: the
    /// helper locks a mutation's top-level directory there, and nowhere
    /// else.
    pub projects_root: bool,
    /// The project's compose files, relative to its directory, in `-f` order.
    pub compose_files: Vec<RelPath>,
    /// The file itself. For a file that does not exist yet, this is the
    /// parent plus the requested name; the parent exists unless
    /// [`parent_missing`](Self::parent_missing) is set.
    pub path: String,
    /// [`path`](Self::path) as the helper names it: by its root, or (a
    /// path outside every root, an admin's) absolute.
    pub path_ref: FsPathRef,
    pub exists: bool,
    /// Set only for a mutation of a path whose parent directory does not
    /// exist (the helper's `path.resolve` answered `not_found` for that
    /// path's parent): [`path`](Self::path) is then the lexical path the
    /// policy and floor checks cleared, [`exists`](Self::exists) is false,
    /// and a whole-file write creates the missing directories first
    /// ([`crate::files::apply::write_file_gated`]). A read or a listing of
    /// such a path is `not_found` instead.
    pub parent_missing: bool,
    /// The node's policy: its guard evaluates further paths (a listing
    /// filters its entries through it), and its roots name them.
    pub policy: Arc<NodePolicy>,
    /// The policy root the project lives in, for containment checks on
    /// further paths; `/` for a path outside every root.
    pub project_root: String,
    /// The redaction the node policy's `fs.redact` applies to this file, if
    /// any. Always `None` for the secret area, whose files are not served.
    pub redaction: Option<RedactSpec>,
    /// Who the file was resolved for: every helper request about it carries
    /// that caller's role.
    pub caller: CallerRole,
}

impl ResolvedFile {
    /// The wire role of a request about this file: the caller's, confined
    /// for a tenant to the file's project (to none outside a project).
    pub fn role(&self) -> Role {
        self.caller.role_for(self.project.as_ref())
    }

    /// The node's guard.
    pub fn guard(&self) -> &PathGuard {
        self.policy.guard()
    }

    /// The lock key a mutation under the project directory takes: EX on the
    /// directory's name, lowercased as the helper spells project keys (§9.2).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] when the directory name is not a valid lock
    /// name (the helper would refuse it too).
    pub fn project_lock(&self) -> Result<LockKey> {
        let dir = self.root_dir()?;
        let name = LockName::parse(dir.rel.first()).map_err(invalid)?;
        Ok(LockKey {
            kind: LockKind::Project,
            name: name.as_str().to_ascii_lowercase(),
            mode: LockMode::Ex,
        })
    }

    /// The compose project the path lies in.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a path in no project.
    pub fn project(&self) -> Result<&ProjectName> {
        self.project.as_ref().ok_or_else(|| HlError::InvalidInput {
            message: format!("{} lies in no compose project", self.path),
        })
    }

    /// The locks a mutation of this path holds: the project lock in a
    /// project, as the helper takes it under a projects root; the
    /// top-level directory's under a projects root outside any project; none
    /// in a root that holds no projects, where the helper takes none.
    ///
    /// # Errors
    ///
    /// As [`project_lock`](Self::project_lock).
    pub fn write_locks(&self) -> Result<Vec<LockKey>> {
        let in_top_dir = self.dir_ref.as_ref().is_some_and(|d| !d.rel.is_root());
        if self.project.is_some() || (self.projects_root && in_top_dir) {
            return Ok(vec![self.project_lock()?]);
        }
        Ok(Vec::new())
    }

    /// The absolute path, when the file lies outside every policy root: an
    /// admin's absolute address. Its writes ask approval
    /// (`write_unlisted_path`, as [`unlisted`](Self::unlisted) is true for
    /// it) and take no pre-write snapshot.
    pub fn outside_roots(&self) -> Option<&FsAbsPath> {
        match &self.path_ref {
            FsPathRef::Abs(a) => Some(a),
            FsPathRef::Root(_) => None,
        }
    }

    /// Whether this is an admin's path no `fs.allow_paths` entry covers: one
    /// outside every root, or one in a root (a data root, say) the entries
    /// leave out. The guard and the helper admit an admin's mutation of it,
    /// held to every block, the floor and the project rules; the server asks
    /// approval for it first (`write_unlisted_path`). Always false for a
    /// tenant, whose mutation of such a path is refused (`allow_paths`).
    pub fn unlisted(&self) -> bool {
        self.caller.kind() == CallerKind::Admin
            && !NormPath::parse(&self.path).is_ok_and(|p| self.guard().lists(Target::Path(&p)))
    }

    /// [`dir_ref`](Self::dir_ref), for the callers that need a root.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a path outside every root.
    pub fn root_dir(&self) -> Result<&PathRef> {
        self.dir_ref.as_ref().ok_or_else(|| HlError::InvalidInput {
            message: format!("{} lies outside every policy root", self.path),
        })
    }

    /// [`path_ref`](Self::path_ref) in the root form.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a path outside every root.
    pub fn root_path_ref(&self) -> Result<&PathRef> {
        self.path_ref
            .as_root()
            .ok_or_else(|| HlError::InvalidInput {
                message: format!("{} lies outside every policy root", self.path),
            })
    }

    /// The connection a mutation of this path runs on: a session holding
    /// [`write_locks`](Self::write_locks), or one connection per call when
    /// there are none.
    ///
    /// # Errors
    ///
    /// As [`WriteConn::open`]; [`HlError::Locked`] when a lock is not
    /// acquired within `wait_ms`.
    pub async fn write_conn(
        &self,
        runner: &dyn SshRunner,
        wait_ms: u32,
        holder: Holder,
    ) -> Result<WriteConn> {
        WriteConn::open(
            runner.priv_client(&self.host, &self.user),
            self.write_locks()?,
            wait_ms,
            holder,
        )
        .await
    }

    /// The file's path relative to the project directory, when it lies
    /// beneath it.
    pub fn rel_in_dir(&self) -> Option<RelPath> {
        let (path_ref, dir_ref) = (self.path_ref.as_root()?, self.dir_ref.as_ref()?);
        if path_ref.root != dir_ref.root {
            return None;
        }
        let rest = path_ref
            .rel
            .as_str()
            .strip_prefix(dir_ref.rel.as_str())?
            .strip_prefix('/')?;
        RelPath::parse(rest).ok()
    }

    /// The file's path relative to the project directory when it is one of
    /// the project's compose files: what `compose.config` takes a candidate
    /// for.
    pub fn compose_file(&self) -> Option<RelPath> {
        self.rel_in_dir()
            .filter(|rel| self.compose_files.contains(rel))
    }

    /// Where a pre-write snapshot is resolved from: the file itself when it
    /// exists, otherwise its parent (which [`resolve_file`] found to exist
    /// unless [`parent_missing`](Self::parent_missing) is set; a write then
    /// anchors on [`nearest_existing_ancestor`](Self::nearest_existing_ancestor)
    /// instead). `None` outside every root: no dataset the node policy knows
    /// holds the path, so nothing is snapshotted.
    pub fn snapshot_anchor(&self) -> Option<PathRef> {
        let (path_ref, dir_ref) = (self.path_ref.as_root()?, self.dir_ref.as_ref()?);
        if self.exists {
            return Some(path_ref.clone());
        }
        Some(match path_ref.rel.parent() {
            Some(rel) => PathRef {
                root: path_ref.root.clone(),
                rel,
            },
            None => dir_ref.clone(),
        })
    }

    /// The parent of this file's path, when it lies in a root: the directory
    /// a write creates when [`parent_missing`](Self::parent_missing) is set.
    pub fn parent_ref(&self) -> Option<PathRef> {
        let path_ref = self.path_ref.as_root()?;
        Some(PathRef {
            root: path_ref.root.clone(),
            rel: path_ref.rel.parent().unwrap_or_else(RelPath::root),
        })
    }

    /// The `not_found` of a change refused because this path's parent
    /// directory does not exist ([`parent_missing`](Self::parent_missing)):
    /// it names the parent, which `data.target` carries.
    pub fn missing_parent_error(&self) -> HlError {
        let parent = std::path::Path::new(&self.path)
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        HlError::NotFound {
            message: format!("parent directory {parent} does not exist"),
            data: serde_json::Map::from_iter([("target".to_string(), parent.into())]),
        }
    }

    /// The deepest ancestor of this file's path that exists, asked of the
    /// helper on `session` from the parent upward: what a missing parent's
    /// directories are created on, so the dataset a pre-write snapshot of
    /// them must be taken of. The file's own parent when it exists; the root
    /// at the top. `None` outside every root.
    ///
    /// # Errors
    ///
    /// The helper's refusal or failure of a `path.resolve` other than the
    /// missing-parent `not_found` that moves the walk up.
    pub async fn nearest_existing_ancestor(
        &self,
        session: &mut impl HelperCall,
    ) -> Result<Option<PathRef>> {
        let Some(mut at) = self.parent_ref() else {
            return Ok(None);
        };
        let up = |r: &PathRef| PathRef {
            root: r.root.clone(),
            rel: r.rel.parent().unwrap_or_else(RelPath::root),
        };
        loop {
            // The root exists: the helper opened it at start.
            if at.rel.is_root() {
                return Ok(Some(at));
            }
            let lexical = self
                .policy
                .abs_path(&at)
                .ok_or_else(|| HlError::InvalidInput {
                    message: format!(
                        "{} is in root {}, which the node's policy does not list",
                        self.path, at.root
                    ),
                })?;
            match session
                .call::<PathResolve>(&PathResolveParams {
                    role: self.role(),
                    path: at.clone().into(),
                })
                .await
            {
                // Created since the write resolved its path: it is there now.
                Ok(r) if r.exists => return Ok(Some(at)),
                // Absent with its parent present: the parent is the anchor.
                Ok(_) => return Ok(Some(up(&at))),
                Err(e) if is_missing_parent(&e, &lexical) => at = up(&at),
                Err(e) => return Err(e),
            }
        }
    }
}

/// Whether `e`, a `path.resolve` answer for the lexical absolute path
/// `lexical`, is the helper's `not_found` for that path's parent directory.
///
/// `path.resolve` answers a missing target with `exists: false`, so its
/// `not_found` is one of two: a root the node's policy does not name, whose
/// `data.target` is the root's name; or a parent directory that does not
/// exist, whose `data.target` is the requested path itself. The second is
/// told by that structured field, compared as normalized paths.
fn is_missing_parent(e: &HlError, lexical: &str) -> bool {
    let HlError::NotFound { data, .. } = e else {
        return false;
    };
    let Some(target) = data.get("target").and_then(serde_json::Value::as_str) else {
        return false;
    };
    match (NormPath::parse(target), NormPath::parse(lexical)) {
        (Ok(t), Ok(l)) => t == l,
        _ => false,
    }
}

/// `path.resolve` of `params.path`, whose lexical absolute path is
/// `lexical`. When `parent_may_be_missing` (a mutation outside the secret
/// area), a path whose parent directory does not exist resolves as absent
/// with its parent missing (the second value): the helper ran its policy and
/// floor checks on the path before it looked for the parent, and the
/// caller's [`check`] cleared the same lexical path. Otherwise the helper's
/// `not_found` stands.
async fn resolve_for(
    client: &crate::priv_client::PrivClient,
    params: &PathResolveParams,
    lexical: &str,
    parent_may_be_missing: bool,
) -> Result<(PathResolveResult, bool)> {
    match client.call::<PathResolve>(params).await {
        Ok(r) => Ok((r, false)),
        Err(e) if parent_may_be_missing && is_missing_parent(&e, lexical) => {
            let abs_path = NormPath::parse(lexical).map_err(invalid)?.to_string();
            Ok((
                PathResolveResult {
                    exists: false,
                    kind: None,
                    abs_path,
                },
                true,
            ))
        }
        Err(e) => Err(e),
    }
}

fn invalid(e: impl std::fmt::Display) -> HlError {
    HlError::InvalidInput {
        message: e.to_string(),
    }
}

/// Resolve `selector` for `service` and check it against `op`.
#[allow(
    clippy::too_many_arguments,
    reason = "the caller's role is one of the call's own inputs, beside the rest"
)]
pub async fn resolve_file(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    service: &str,
    node: Option<&str>,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    let matched = resolve_target(which(runner, inv, cfg, service, node).await?.matches, node)?;
    resolve_matched(runner, inv, cfg, caller, matched, selector, op, false).await
}

/// [`resolve_file`] from an already discovered service: `matched` is what
/// [`resolve_target`] chose, by whatever matching the caller asked
/// discovery for. Never the secret area.
pub async fn resolve_file_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    matched: ServiceMatch,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    resolve_matched(runner, inv, cfg, caller, matched, selector, op, false).await
}

/// [`resolve_dir`] from an already discovered service; see
/// [`resolve_file_matched`].
pub async fn resolve_dir_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    matched: ServiceMatch,
    rel: Option<&str>,
) -> Result<ResolvedFile> {
    resolve_file_matched(
        runner,
        inv,
        cfg,
        caller,
        matched,
        &dir_selector(rel),
        Operation::Enumerate,
    )
    .await
}

/// The body of [`resolve_file`], from the discovered container on.
///
/// `in_secret_area` selects which of the two path checks clears the resolved
/// path: [`check_path_in_secret_area`] rather than [`check_path`], so a path
/// inside a service's `secrets/` directory resolves instead of being
/// refused. It is crate-private precisely so the choice cannot be made by an
/// arbitrary caller: the public surface passes `false`, and only
/// [`crate::files::secrets`] may pass `true`.
#[allow(
    clippy::too_many_arguments,
    reason = "the caller's role is one of the call's own inputs, beside the rest"
)]
pub(crate) async fn resolve_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    matched: ServiceMatch,
    selector: &FileSelector,
    op: Operation,
    in_secret_area: bool,
) -> Result<ResolvedFile> {
    let entry = inv.get(&matched.node).ok_or_else(|| HlError::UnknownNode {
        node: matched.node.clone(),
    })?;
    let host = entry.ssh_host.clone();
    let user = cfg.deploy_user.clone();
    let client = runner.priv_client(&host, &user);
    let policy = client.policy().await?;

    // The project label is a lookup key: the helper resolves it against its
    // own enumeration and answers with its own directory and file list.
    let project = ProjectName::parse(&matched.project).map_err(invalid)?;
    let located = client
        .call::<ComposeLocate>(&ProjectParams {
            project: project.clone(),
        })
        .await?;
    let service_dir = policy
        .abs_path(&located.dir)
        .ok_or_else(|| HlError::NotFound {
            data: Default::default(),
            message: format!(
                "project {project} is in root {}, which node {}'s policy does not list",
                located.dir.root, matched.node
            ),
        })?;
    // Containment is the root the helper says the project lives in, not a node-wide
    // setting: a node has several projects roots and a project may be in any of them.
    let (project_root, projects_root) = policy
        .policy()
        .root(&located.dir.root)
        .map(|r| (r.path.to_string(), r.projects))
        .ok_or_else(|| {
            HlError::Config(format!(
                "node {} policy lost root {}",
                matched.node, located.dir.root
            ))
        })?;

    let requested = match selector {
        FileSelector::Relative(rel) => join_relative(&service_dir, rel)?,
        FileSelector::Env => format!("{service_dir}/.env"),
        FileSelector::Compose => match located.files.first() {
            Some(file) => format!("{service_dir}/{file}"),
            None => {
                return Err(HlError::NotFound {
                    data: Default::default(),
                    message: format!("project {project} has no compose file"),
                });
            }
        },
    };

    // Containment and the guard first, on the requested path: a path outside
    // the tree is refused before the node is asked about it.
    check(
        &policy,
        &project_root,
        projects_root,
        &requested,
        op,
        caller.kind(),
        in_secret_area,
    )?;
    let path_ref = policy.path_ref_str(&requested)?;
    let (resolved, parent_missing) = resolve_for(
        &client,
        &PathResolveParams {
            role: caller.role_for([&project]),
            path: path_ref.clone().into(),
        },
        &requested,
        // The secret area keeps its `not_found`: its tools never create
        // directories.
        op == Operation::Mutate && !in_secret_area,
    )
    .await?;
    if resolved.kind == Some(Kind::Symlink) {
        return Err(HlError::denied_by(
            "symlink",
            format!(
                "{} is a symbolic link; file tools never follow one, so name its target",
                resolved.abs_path
            ),
        ));
    }
    let path = resolved.abs_path;
    check(
        &policy,
        &project_root,
        projects_root,
        &path,
        op,
        caller.kind(),
        in_secret_area,
    )?;

    // The secret area is never served, masked or otherwise; only a path that
    // cleared `check_path` (and so `read_denied`) can carry a redaction.
    let redaction = if in_secret_area {
        None
    } else {
        NormPath::parse(&path)
            .ok()
            .and_then(|norm| policy.guard().redaction_for(&norm).cloned())
    };

    Ok(ResolvedFile {
        service: matched.service,
        project: Some(project),
        project_unknown: None,
        project_claimants: Vec::new(),
        node: matched.node,
        host,
        user,
        service_dir,
        dir_ref: Some(located.dir),
        projects_root,
        compose_files: located.files,
        path,
        path_ref: path_ref.into(),
        exists: resolved.exists,
        parent_missing,
        policy,
        project_root,
        redaction,
        caller,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "the caller's kind is one of the check's own inputs, beside the path's"
)]
fn check(
    policy: &NodePolicy,
    root_path: &str,
    projects: bool,
    path: &str,
    op: Operation,
    caller: CallerKind,
    in_secret_area: bool,
) -> Result<()> {
    if in_secret_area {
        check_path_in_secret_area(policy.guard(), root_path, path, op, caller)
    } else {
        check_path(policy.guard(), root_path, projects, path, op, caller)
    }
}

/// Resolve `selector` at `address` and check it against `op`: a service's
/// path through discovery ([`resolve_file`]), a root's through
/// [`resolve_root_file`].
pub async fn resolve_addressed(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    address: &FileAddress,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    match address {
        FileAddress::Service { service, node } => {
            resolve_file(
                runner,
                inv,
                cfg,
                caller,
                service,
                node.as_deref(),
                selector,
                op,
            )
            .await
        }
        FileAddress::Root { node, root } => {
            resolve_root_file(runner, inv, cfg, caller, node, root, selector, op).await
        }
        FileAddress::Absolute { node } => {
            resolve_absolute_file(runner, inv, cfg, caller, node, selector, op).await
        }
    }
}

/// Resolve `selector`, an absolute path on `node`, and check it against
/// `op`: the admin's form for host files outside the roots.
///
/// - A tenant is refused (`denied`, rule [`ABS_PATH_RULE`]) before any node
///   is asked.
/// - The path must be absolute in its one spelling ([`FsAbsPath`]); `""`
///   (what a listing of `/` leaves once its trailing `/` is taken) is `/`.
/// - A path at or beneath a policy root is that root's path: it resolves
///   through [`resolve_root_file`], with everything that implies (project,
///   lock, validation, pre-write snapshot).
/// - Any other path is checked early ([`check_outside_roots`]), resolved by
///   the helper with every symlink refused, and judged again on the path it
///   reports. It lies in no project, takes no lock and no snapshot.
pub async fn resolve_absolute_file(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    node: &str,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    let raw = match selector {
        FileSelector::Relative(p) => p.as_str(),
        FileSelector::Compose | FileSelector::Env => {
            return Err(HlError::InvalidInput {
                message: "the `compose` and `env` targets name a service's files; with `node` \
                          alone, give an absolute `path`"
                    .to_string(),
            });
        }
    };
    require_admin_for_absolute(caller.kind())?;
    let abs = parse_absolute(raw)?;
    let client = crate::node_ops::node_client(runner, inv, &cfg.deploy_user, node)?;
    let host = inv
        .get(node)
        .map(|e| e.ssh_host.clone())
        .ok_or_else(|| HlError::UnknownNode {
            node: node.to_string(),
        })?;
    let user = cfg.deploy_user.clone();
    let policy = client.policy().await?;

    let requested = abs.to_string();
    let norm = NormPath::parse(&requested).map_err(invalid)?;
    if let Some((root, rel)) = root_containing(&policy, &norm) {
        let rel = if rel.is_empty() {
            RelPath::ROOT.to_string()
        } else {
            rel
        };
        return resolve_root_file(
            runner,
            inv,
            cfg,
            caller,
            node,
            &root,
            &FileSelector::Relative(rel),
            op,
        )
        .await;
    }
    check_outside_roots(&policy, &requested, op)?;
    let (resolved, parent_missing) = resolve_for(
        &client,
        &PathResolveParams {
            role: caller.role_outside_projects(),
            path: FsPathRef::Abs(abs.clone()),
        },
        &requested,
        op == Operation::Mutate,
    )
    .await?;
    if resolved.kind == Some(Kind::Symlink) {
        return Err(HlError::denied_by(
            "symlink",
            format!(
                "{} is a symbolic link; file tools never follow one, so name its target",
                resolved.abs_path
            ),
        ));
    }
    let path = resolved.abs_path;
    check_outside_roots(&policy, &path, op)?;
    if op == Operation::Mutate && is_compose_name(abs.rel()) {
        return Err(HlError::denied_by(
            UNVALIDATED_COMPOSE_RULE,
            format!(
                "{path} is named as a compose file but lies in no compose project, so it \
                 could not be validated; write a project's compose file through its service"
            ),
        ));
    }
    let redaction = NormPath::parse(&path)
        .ok()
        .and_then(|norm| policy.guard().redaction_for(&norm).cloned());
    Ok(ResolvedFile {
        service: node.to_string(),
        project: None,
        project_unknown: None,
        project_claimants: Vec::new(),
        node: node.to_string(),
        host,
        user,
        service_dir: "/".to_string(),
        dir_ref: None,
        projects_root: false,
        compose_files: Vec::new(),
        path,
        path_ref: FsPathRef::Abs(abs),
        exists: resolved.exists,
        parent_missing,
        policy,
        project_root: "/".to_string(),
        redaction,
        caller,
    })
}

/// Refuse the absolute form to a tenant (`denied`, rule [`ABS_PATH_RULE`]),
/// as the helper does: it is an admin's form.
///
/// # Errors
///
/// [`HlError::Denied`] for a tenant.
pub fn require_admin_for_absolute(caller: CallerKind) -> Result<()> {
    match caller {
        CallerKind::Admin => Ok(()),
        CallerKind::Tenant => Err(HlError::denied_by(
            ABS_PATH_RULE,
            "an absolute path is an admin form; address the file by its service or root",
        )),
    }
}

/// A caller's absolute path in its one spelling. `""` is `/` (a listing of
/// `/` reaches here with its trailing `/` taken).
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a relative path or any other spelling.
pub fn parse_absolute(raw: &str) -> Result<FsAbsPath> {
    let raw = if raw.is_empty() { "/" } else { raw };
    FsAbsPath::parse(raw).map_err(|e| HlError::InvalidInput {
        message: format!(
            "{e}; with neither `service` nor `root`, `path` is an absolute path on `node`"
        ),
    })
}

/// The policy root `path` lies at or beneath, and the rest of the path
/// below it (empty for the root itself).
fn root_containing(policy: &NodePolicy, path: &NormPath) -> Option<(RootName, String)> {
    policy.roots().iter().find_map(|(name, root)| {
        let base = root.path.components();
        let comps = path.components();
        (comps.len() >= base.len() && comps[..base.len()] == *base)
            .then(|| (name.clone(), comps[base.len()..].join("/")))
    })
}

/// The early checks of an admin's path outside every root, before and after
/// the helper resolves it: the pseudo-filesystems (`pseudo_fs`), the secret
/// names (`secret_name`), a write inside a snapshot directory
/// (`snapshot_dir`), and the guard's outside-the-roots rule
/// ([`PathGuard::evaluate_for`] for an admin: every block, no allow entry
/// needed). A path inside a snapshot directory is also judged as each live
/// path it may be a copy of (`hlctrl_priv::floor::snapshot_live_paths`), with
/// that live path's own root, so a copy of a project's `secrets/` above the
/// roots is `secret_dir` as the live file is. The helper judges the same
/// rules again and is authoritative.
///
/// # Errors
///
/// [`HlError::Denied`] naming the rule (`data.rule`).
pub fn check_outside_roots(policy: &NodePolicy, path: &str, op: Operation) -> Result<()> {
    let norm = NormPath::parse(path).map_err(|e| HlError::InvalidInput {
        message: format!("invalid path {path}: {e}"),
    })?;
    if hlctrl_priv::floor::in_pseudo_fs(&norm) {
        return Err(HlError::denied_by(
            hlctrl_priv::floor::FloorRule::PseudoFs.id(),
            format!("{path} is under /proc, /sys or /dev, which no file tool reads or writes"),
        ));
    }
    if let Some((rule, reason)) =
        crate::files::secrets::read_denied("/", false, path, op, CallerKind::Admin)
    {
        return Err(HlError::denied_by(
            rule.id(),
            format!("{path} is a secret path ({reason})"),
        ));
    }
    for live in hlctrl_priv::floor::snapshot_live_paths(&norm) {
        let (root_path, projects) = live_root(policy, &live);
        let live_s = live.to_string();
        if let Some((rule, reason)) =
            crate::files::secrets::read_denied(&root_path, projects, &live_s, op, CallerKind::Admin)
        {
            return Err(HlError::denied_by(
                rule.id(),
                format!("{path} is a snapshot copy of {live_s}, a secret path ({reason})"),
            ));
        }
    }
    match policy
        .guard()
        .evaluate_for(Target::Path(&norm), op, CallerKind::Admin)
    {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => Err(HlError::denied_by(
            reason.path_rule_id(),
            reason.to_string(),
        )),
    }
}

/// The policy root `live` lies at or beneath, matched case-insensitively
/// (over-matching is the safe direction for a floor test), as `live`'s own
/// spelling of its path and whether it holds projects; `("/", false)` beneath
/// none.
fn live_root(policy: &NodePolicy, live: &NormPath) -> (String, bool) {
    let comps = live.components();
    policy
        .roots()
        .values()
        .find(|root| {
            let base = root.path.components();
            comps.len() >= base.len()
                && comps
                    .iter()
                    .zip(base)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
        .map_or_else(
            || ("/".to_string(), false),
            |root| {
                (
                    format!("/{}", comps[..root.path.depth()].join("/")),
                    root.projects,
                )
            },
        )
}

/// The denial rule of a compose file written outside any compose project.
pub const UNVALIDATED_COMPOSE_RULE: &str = "unvalidated_compose";

/// Resolve `selector`, a path relative to policy root `wanted` of `node`, and
/// check it against `op`: the same containment, guard, secret floor and
/// symlink refusal as a service's path, with the root itself as the base.
///
/// `wanted` is a lookup key: it must name a root the node's helper reports in
/// its policy, and the policy's own name and path are used from there on.
/// Only a relative path is taken (`..` and an absolute path are refused);
/// the `compose` and `env` keywords name a service's files and are refused.
/// The root itself may be read or listed; a tenant never mutates it
/// (`root_itself`). An admin's mutation of it is passed to the helper, which
/// changes its attributes (`file.attrs`, which `homelab_file_attrs` asks
/// approval for) and refuses every other op: no op can create, rename or
/// remove a root.
///
/// In a projects root the project enclosing the path, as `compose.discover`
/// reports it, is the path's project: its lock, its compose files (so a
/// write of one of them is validated as through its service) and its grant
/// rules apply. Outside any project the path has none; the top-level
/// directory under a projects root is still locked as the helper locks it,
/// and a compose file is refused for a mutation
/// ([`UNVALIDATED_COMPOSE_RULE`]): nothing could validate it.
#[allow(
    clippy::too_many_arguments,
    reason = "the caller's role is one of the call's own inputs, beside the rest"
)]
pub async fn resolve_root_file(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    node: &str,
    wanted: &RootName,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    let rel = match selector {
        FileSelector::Relative(rel) => rel,
        FileSelector::Compose | FileSelector::Env => {
            return Err(HlError::InvalidInput {
                message: "the `compose` and `env` targets name a service's files; with `root`, \
                          give a `path`"
                    .to_string(),
            });
        }
    };
    // An enabled node with a helper, as for a service's path.
    let client = crate::node_ops::node_client(runner, inv, &cfg.deploy_user, node)?;
    let host = inv
        .get(node)
        .map(|e| e.ssh_host.clone())
        .ok_or_else(|| HlError::UnknownNode {
            node: node.to_string(),
        })?;
    let user = cfg.deploy_user.clone();
    let policy = client.policy().await?;

    // The policy's own root, found by the caller's name.
    let (root_name, root_path, projects_root) = policy
        .roots()
        .iter()
        .find(|(name, _)| *name == wanted)
        .map(|(name, r)| (name.clone(), r.path.to_string(), r.projects))
        .ok_or_else(|| HlError::NotFound {
            data: Default::default(),
            message: format!("node {node}'s policy has no root {wanted}"),
        })?;

    let requested = join_relative(&root_path, rel)?;
    let itself = requested == root_path;
    if itself && op.is_mutating() && caller.kind() == CallerKind::Tenant {
        return Err(HlError::denied_by(
            "root_itself",
            format!("{root_path} is policy root {root_name} itself, which is never changed"),
        ));
    }
    check(
        &policy,
        &root_path,
        projects_root,
        &requested,
        op,
        caller.kind(),
        false,
    )?;
    let path_ref = if itself {
        PathRef {
            root: root_name.clone(),
            rel: RelPath::root(),
        }
    } else {
        policy.path_ref_str(&requested)?
    };
    if path_ref.root != root_name {
        return Err(HlError::Denied {
            data: Default::default(),
            message: format!("{requested} is not in root {root_name}"),
        });
    }
    let (resolved, parent_missing) = resolve_for(
        &client,
        // The enclosing project is not known yet: a tenant is confined to none.
        &PathResolveParams {
            role: caller.role_outside_projects(),
            path: path_ref.clone().into(),
        },
        &requested,
        op == Operation::Mutate,
    )
    .await?;
    if resolved.kind == Some(Kind::Symlink) {
        return Err(HlError::denied_by(
            "symlink",
            format!(
                "{} is a symbolic link; file tools never follow one, so name its target",
                resolved.abs_path
            ),
        ));
    }
    let path = resolved.abs_path;
    check(
        &policy,
        &root_path,
        projects_root,
        &path,
        op,
        caller.kind(),
        false,
    )?;

    let enclosing = if projects_root && !path_ref.rel.is_root() {
        enclosing_project(&client, &root_name, &path_ref.rel).await?
    } else {
        Enclosing::Absent
    };
    let (enclosing, project_unknown, project_claimants) = match enclosing {
        Enclosing::Project(p) => (Some(p), None, Vec::new()),
        Enclosing::Absent => (None, None, Vec::new()),
        Enclosing::Unknown(why) => (None, Some(*why), Vec::new()),
        Enclosing::Ambiguous(names) => (None, None, names),
    };
    let (project, service, dir_ref, compose_files) = match enclosing {
        Some(p) => (
            Some(p.project.clone()),
            p.project.to_string(),
            p.dir,
            p.files,
        ),
        None => {
            let dir = if projects_root && !path_ref.rel.is_root() {
                RelPath::parse(path_ref.rel.first()).map_err(invalid)?
            } else {
                RelPath::root()
            };
            let dir_ref = PathRef {
                root: root_name.clone(),
                rel: dir,
            };
            (None, root_name.to_string(), dir_ref, Vec::new())
        }
    };
    if project.is_none() && op == Operation::Mutate && is_compose_name(&path_ref.rel) {
        return Err(HlError::denied_by(
            UNVALIDATED_COMPOSE_RULE,
            format!(
                "{path} is named as a compose file but lies in no compose project, so it \
                 could not be validated; write a project's compose file through its service"
            ),
        ));
    }
    let service_dir = if dir_ref.rel.is_root() {
        root_path.clone()
    } else {
        format!("{root_path}/{}", dir_ref.rel)
    };
    let redaction = NormPath::parse(&path)
        .ok()
        .and_then(|norm| policy.guard().redaction_for(&norm).cloned());

    Ok(ResolvedFile {
        service,
        project,
        project_unknown,
        project_claimants,
        node: node.to_string(),
        host,
        user,
        service_dir,
        dir_ref: Some(dir_ref),
        projects_root,
        compose_files,
        path,
        path_ref: path_ref.into(),
        exists: resolved.exists,
        parent_missing,
        policy,
        project_root: root_path,
        redaction,
        caller,
    })
}

/// Whether `rel`'s last component is one of the names a compose project's
/// file is recognised by.
fn is_compose_name(rel: &RelPath) -> bool {
    matches!(kind_for(rel.as_str()), ContentKind::Compose)
}

/// The compose project in root `root` whose directory holds `rel` (or is
/// it), as `compose.discover` reports the root's projects: the deepest such
/// directory: [`Enclosing::Absent`] when there is none;
/// [`Enclosing::Ambiguous`] when two projects claim that one directory (which
/// project it is is not known, so it is in none, and the claimants are kept);
/// [`Enclosing::Unknown`] when the node cannot say (`unavailable`: no docker
/// to ask), so that a path in a project is not mistaken for one in none.
async fn enclosing_project(
    client: &crate::priv_client::PrivClient,
    root: &RootName,
    rel: &RelPath,
) -> Result<Enclosing> {
    let found = match client
        .call::<ComposeDiscover>(&DiscoverParams {
            root: Some(root.clone()),
        })
        .await
    {
        Ok(found) => found,
        Err(HlError::Helper { error, .. }) if error.kind == ErrorKind::Unavailable => {
            return Ok(Enclosing::Unknown(error));
        }
        Err(e) => return Err(e),
    };
    let target: Vec<&str> = rel.components().collect();
    let holds = |p: &DiscoveredProject| {
        let dir: Vec<&str> = p.dir.rel.components().collect();
        p.dir.root == *root && !p.dir.rel.is_root() && target.starts_with(&dir)
    };
    let depth = |p: &DiscoveredProject| p.dir.rel.components().count();
    let Some(deepest) = found.projects.iter().filter(|p| holds(p)).map(depth).max() else {
        return Ok(Enclosing::Absent);
    };
    let mut at: Vec<DiscoveredProject> = found
        .projects
        .into_iter()
        .filter(|p| holds(p) && depth(p) == deepest)
        .collect();
    let one = at.iter().all(|p| p.project == at[0].project);
    if !one {
        let mut names: Vec<ProjectName> = at.into_iter().map(|p| p.project).collect();
        names.sort();
        names.dedup();
        return Ok(Enclosing::Ambiguous(names));
    }
    Ok(match at.pop() {
        Some(p) => Enclosing::Project(p),
        None => Enclosing::Absent,
    })
}

/// What [`enclosing_project`] found.
enum Enclosing {
    /// The project whose directory holds the path.
    Project(DiscoveredProject),
    /// The node answered and no project holds it.
    Absent,
    /// The node answered and several projects claim the directory equally:
    /// their distinct names.
    Ambiguous(Vec<ProjectName>),
    /// The node could not answer: the helper's error.
    Unknown(Box<hlctrl_priv::proto::HelperError>),
}

/// Resolve a directory for listing. `rel` is relative to the service
/// directory; `None` is the service directory itself.
pub async fn resolve_dir(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    service: &str,
    node: Option<&str>,
    rel: Option<&str>,
) -> Result<ResolvedFile> {
    resolve_file(
        runner,
        inv,
        cfg,
        caller,
        service,
        node,
        &dir_selector(rel),
        Operation::Enumerate,
    )
    .await
}

/// The selector [`resolve_dir`] resolves: "." is the service directory
/// itself, through exactly the same path as any other relative request.
pub fn dir_selector(rel: Option<&str>) -> FileSelector {
    FileSelector::Relative(rel.unwrap_or(".").to_string())
}

/// Apply containment, the guard, and the secret-read floor to a resolved path
/// beneath the policy root at `root_path` (`projects`: whether that root
/// holds projects, which decides the `secret_dir` rule as in the helper), for
/// `op` by a `caller` of this kind: an admin's read is judged as the helper
/// judges it ([`PathGuard::evaluate_for`], [`crate::files::secrets::read_denied`]),
/// so it reads inside a snapshot directory and `docker/system`, and an
/// admin's mutation needs no allow entry ([`ResolvedFile::unlisted`]).
///
/// Public so a caller that has already resolved one path (a listing walking
/// its entries) can check further paths without re-resolving.
pub fn check_path(
    guard: &PathGuard,
    root_path: &str,
    projects: bool,
    path: &str,
    op: Operation,
    caller: CallerKind,
) -> Result<()> {
    let norm = NormPath::parse(path).map_err(|e| HlError::InvalidInput {
        message: format!("invalid path {path}: {e}"),
    })?;
    let root = NormPath::parse(root_path)
        .map_err(|e| HlError::Config(format!("invalid root path {root_path}: {e}")))?;

    if !is_under(&norm, &root) {
        return Err(HlError::Denied {
            data: Default::default(),
            message: format!("{path} is outside {root_path}"),
        });
    }

    if let Some((rule, reason)) =
        crate::files::secrets::read_denied(root_path, projects, path, op, caller)
    {
        return Err(HlError::denied_by(
            rule.id(),
            format!("{path} is a secret path ({reason})"),
        ));
    }

    check_contained(guard, &norm, op, caller)
}

/// Like [`check_path`], but without the secret floor — containment and the
/// guard still apply.
///
/// The only legitimate callers are the secret tools themselves
/// ([`crate::files::secrets`]): `secret_list`, which enumerates names inside
/// the secret directory and asks the helper for env files' key names,
/// `secret_set`, which writes a value the operator's resolver produced, and
/// `secret_generate` and `secret_copy`, whose values the helper draws or
/// reads and writes itself, so no value reaches the controller.
/// Everything else goes through [`check_path`], where a secret path is
/// refused for every operation.
///
/// This is a separate function rather than a `bool` parameter on purpose: a
/// flag is something a future caller can pass wrongly, and the bypass it
/// opens — writing plaintext straight into a service's `secrets/` directory,
/// around the `op://` reference the write-by-reference design exists to
/// require — is exactly the mistake worth making unrepresentable.
pub(crate) fn check_path_in_secret_area(
    guard: &PathGuard,
    root_path: &str,
    path: &str,
    op: Operation,
    caller: CallerKind,
) -> Result<()> {
    let norm = NormPath::parse(path).map_err(|e| HlError::InvalidInput {
        message: format!("invalid path {path}: {e}"),
    })?;
    let root = NormPath::parse(root_path)
        .map_err(|e| HlError::Config(format!("invalid root path {root_path}: {e}")))?;

    if !is_under(&norm, &root) {
        return Err(HlError::Denied {
            data: Default::default(),
            message: format!("{path} is outside {root_path}"),
        });
    }

    // The secret area skips the secret-directory floor, never the snapshot
    // one, which binds every mutation and a tenant's read.
    if let Some(reason) = crate::files::secrets::snapshot_path_denied(path)
        && hlctrl_priv::floor::refuses(hlctrl_priv::floor::FloorRule::SnapshotDir, op, caller)
    {
        return Err(HlError::denied_by(
            hlctrl_priv::floor::FloorRule::SnapshotDir.id(),
            format!("{path} is refused ({reason})"),
        ));
    }

    // No approval is asked on this path: an admin's mutation here still
    // needs an allow entry, as a tenant's does.
    let decision = if op.is_mutating() {
        guard.evaluate(Target::Path(&norm), op)
    } else {
        guard.evaluate_for(Target::Path(&norm), op, caller)
    };
    denied_unless(decision)
}

/// The guard evaluation of [`check_path`]: [`PathGuard::evaluate_for`], so an
/// admin's mutation of a path no allow entry covers passes here and asks
/// approval at the server ([`ResolvedFile::unlisted`]).
fn check_contained(
    guard: &PathGuard,
    norm: &NormPath,
    op: Operation,
    caller: CallerKind,
) -> Result<()> {
    denied_unless(guard.evaluate_for(Target::Path(norm), op, caller))
}

/// A guard decision as a result: a denial is `denied`, with its message.
fn denied_unless(decision: Decision) -> Result<()> {
    match decision {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => Err(HlError::Denied {
            data: Default::default(),
            message: reason.to_string(),
        }),
    }
}

/// Component-wise containment. String prefixes are wrong here: `/tank` must
/// not admit `/tankX`, and `/a/b` must not admit `/a/bc`.
fn is_under(path: &NormPath, root: &NormPath) -> bool {
    let (p, r) = (path.components(), root.components());
    p.len() >= r.len() && p[..r.len()] == *r
}

/// Join a caller-supplied relative path onto the service directory or root.
///
/// `..` is rejected rather than resolved — the same rule [`NormPath`] applies,
/// enforced here so the error names the caller's own input rather than a
/// joined path they never wrote.
fn join_relative(dir: &str, rel: &str) -> Result<String> {
    let rel = rel.trim_start_matches("./");
    if rel.starts_with('/') {
        return Err(HlError::InvalidInput {
            message: format!(
                "path must be relative (to the service directory, or to the root); an \
                 absolute path is given with `node` alone, and no `service` or `root`: {rel}"
            ),
        });
    }
    if rel.split('/').any(|c| c == "..") {
        return Err(HlError::InvalidInput {
            message: format!("path must not contain '..': {rel}"),
        });
    }
    if rel.is_empty() || rel == "." {
        return Ok(dir.to_string());
    }
    Ok(format!("{dir}/{rel}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::testing::{self, APPS, WORK, fixture};
    use crate::fs::guard::{Namespace, PathGuardBuilder};
    use crate::priv_client::testing::FakeHelper;
    use hlctrl_priv::proto::Method;

    fn guard_allowing(path: &str) -> PathGuard {
        PathGuardBuilder::new()
            .allow_literal(Namespace::Path, path)
            .expect("allow")
            .build()
    }

    // ---- resolution through the helper ------------------------------------

    /// The project directory and compose file come from the helper's
    /// `compose.locate`, and the path from its `path.resolve`.
    #[tokio::test]
    async fn the_compose_keyword_resolves_through_the_helper() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let r = testing::resolve(&h, &fx, &FileSelector::Compose, Operation::Read)
            .await
            .expect("resolves");
        let dir = format!("{}/{APPS}/myapp", fx.path().display());
        assert_eq!(r.service_dir, dir);
        assert_eq!(r.path, format!("{dir}/compose.yaml"));
        assert!(r.exists);
        assert_eq!(r.project.as_ref().unwrap().as_str(), "myapp");
        assert_eq!(
            r.compose_file().map(|f| f.to_string()),
            Some("compose.yaml".into())
        );
        assert_eq!(r.project_lock().unwrap().name, "myapp");
    }

    #[tokio::test]
    async fn a_new_file_resolves_absent_and_anchors_its_snapshot_on_the_parent() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let r = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative("conf/new.yml".into()),
            Operation::Mutate,
        )
        .await
        .expect("resolves");
        assert!(!r.exists);
        assert!(r.compose_file().is_none());
        assert_eq!(r.snapshot_anchor().unwrap().rel.as_str(), "myapp/conf");
        assert_eq!(r.rel_in_dir().unwrap().as_str(), "conf/new.yml");
    }

    /// A symlink is refused rather than followed: the helper would refuse to
    /// open it anyway, and the guard's verdict would be about another file.
    #[tokio::test]
    async fn a_symlink_is_refused() {
        let Some(fx) = fixture(|t| {
            std::os::unix::fs::symlink("/etc/passwd", t.join(APPS).join("myapp/link")).unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let err = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative("link".into()),
            Operation::Read,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
    }

    /// A missing parent directory is the helper's `not_found`.
    #[tokio::test]
    async fn a_missing_parent_is_not_found() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let err = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative("nope/x.yml".into()),
            Operation::Read,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
        let err = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative("nope/sub".into()),
            Operation::Enumerate,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
    }

    /// A mutation under a missing parent resolves, against the real
    /// `path.resolve`: absent, its parent missing, at the lexical path; the
    /// walk for its snapshot anchor stops at the deepest directory there is.
    #[tokio::test]
    async fn a_mutation_under_a_missing_parent_resolves_with_the_parent_missing() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let r = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative("conf/a/b/x.yml".into()),
            Operation::Mutate,
        )
        .await
        .expect("resolves");
        let dir = format!("{}/{APPS}/myapp", fx.path().display());
        assert!(!r.exists && r.parent_missing);
        assert_eq!(r.path, format!("{dir}/conf/a/b/x.yml"));
        assert_eq!(r.parent_ref().unwrap().rel.as_str(), "myapp/conf/a/b");
        let holder = crate::files::apply::write_holder(
            crate::files::apply::HolderTool::Mcp,
            "file.write",
            None,
        );
        let mut session = r.write_conn(&h, 1_000, holder).await.unwrap();
        let anchor = r.nearest_existing_ancestor(&mut session).await.unwrap();
        assert_eq!(anchor.unwrap().rel.as_str(), "myapp/conf");

        // An existing parent is not missing.
        let r = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative("conf/new.yml".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        assert!(!r.exists && !r.parent_missing);
    }

    /// Only the missing parent's `not_found` resolves: one whose target is
    /// another path (a root the policy does not name) stays an error.
    #[test]
    fn only_the_requested_paths_not_found_is_a_missing_parent() {
        let nf = |target: &str| HlError::NotFound {
            message: "m".into(),
            data: serde_json::Map::from_iter([("target".to_string(), target.into())]),
        };
        assert!(is_missing_parent(&nf("/srv/apps/x/y"), "/srv/apps/x/y"));
        assert!(!is_missing_parent(&nf("apps"), "/srv/apps/x/y"));
        assert!(!is_missing_parent(&nf("/srv/apps/x"), "/srv/apps/x/y"));
        assert!(!is_missing_parent(
            &HlError::NotFound {
                message: "m".into(),
                data: Default::default(),
            },
            "/srv/apps/x/y"
        ));
        assert!(!is_missing_parent(
            &HlError::denied_by("r", "m"),
            "/srv/apps/x/y"
        ));
    }

    /// A secret path is refused before the node is asked about it.
    #[tokio::test]
    async fn a_secret_path_is_refused_before_path_resolve() {
        let h = testing::canned_helper();
        let err = testing::resolve_canned(
            &h,
            &FileSelector::Relative("secrets/token".into()),
            Operation::Read,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
        assert!(h.calls_of(Method::PathResolve).is_empty());
    }

    // ---- root-addressed paths ----------------------------------------------

    #[test]
    fn a_file_address_is_at_most_one_of_service_and_root() {
        assert_eq!(
            FileAddress::parse(Some("web"), None, None).unwrap(),
            FileAddress::Service {
                service: "web".into(),
                node: None
            }
        );
        assert_eq!(
            FileAddress::parse(None, Some("work"), Some("box4")).unwrap(),
            FileAddress::Root {
                node: "box4".into(),
                root: RootName::parse("work").unwrap()
            }
        );
        for (service, root, node) in [
            (Some("web"), Some("work"), Some("box4")),
            // Neither, with no node: there is no node to take a path on.
            (None, None, None),
            (None, Some("work"), None),
            // A malformed root name is refused at parse, before any lookup.
            (None, Some("Work"), Some("box4")),
            (None, Some("../etc"), Some("box4")),
            (None, Some("w*"), Some("box4")),
        ] {
            let err = FileAddress::parse(service, root, node).unwrap_err();
            assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        }
    }

    /// The root form reaches only an enabled node with a helper, as the
    /// service form does: a disabled node is `unknown_node`, a node marked
    /// `helper: false` is `not_found` (`no_helper`), and neither is asked.
    #[tokio::test]
    async fn a_root_path_on_a_disabled_or_helperless_node_is_refused() {
        let h = testing::canned_helper();
        let root = RootName::parse("work").unwrap();
        for (flag, want_no_helper) in [("enabled: false", false), ("helper: false", true)] {
            let inv = Inventory::from_str(&format!(
                "nodes:\n    box4:\n        ssh_host: box4\n        ssh_user: admin\n        \
                 {flag}\n"
            ))
            .unwrap();
            let err = resolve_root_file(
                &h,
                &inv,
                &testing::cfg(),
                crate::caller::CallerRole::Admin,
                "box4",
                &root,
                &FileSelector::Relative("a.txt".into()),
                Operation::Read,
            )
            .await
            .unwrap_err();
            if want_no_helper {
                assert!(
                    matches!(&err, HlError::NotFound { data, .. } if data["reason"] == "no_helper"),
                    "{flag}: {err:?}"
                );
            } else {
                assert!(
                    matches!(err, HlError::UnknownNode { .. }),
                    "{flag}: {err:?}"
                );
            }
        }
        assert!(h.calls().is_empty(), "a refused node is never asked");
    }

    /// A nested path in a root that holds no projects: no project, no lock,
    /// the root itself as its directory.
    #[tokio::test]
    async fn a_nested_path_in_a_plain_root_resolves_with_no_project_and_no_lock() {
        let Some(fx) = testing::roots_fixture(|t| {
            std::fs::create_dir_all(t.join(WORK).join("runs/out")).unwrap();
            std::fs::write(t.join(WORK).join("runs/out/a.txt"), "x\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let r = testing::resolve_root(&h, "work", "runs/out/a.txt", Operation::Mutate)
            .await
            .expect("resolves");
        let root = format!("{}/{WORK}", fx.path().display());
        assert_eq!(r.path, format!("{root}/runs/out/a.txt"));
        assert_eq!(r.path_ref.rel().as_str(), "runs/out/a.txt");
        assert!(r.exists);
        assert_eq!(r.project, None);
        assert!(!r.projects_root);
        assert!(r.root_dir().unwrap().rel.is_root());
        assert_eq!(r.service_dir, root);
        assert_eq!(r.project_root, root);
        assert_eq!(r.service, "work");
        assert!(r.write_locks().unwrap().is_empty());
        assert!(r.compose_file().is_none());
        // Discovery is never asked about a root that holds no projects.
        assert!(h.calls_of(Method::ComposeDiscover).is_empty());
    }

    /// The root itself is read and listed by every caller, never mutated by
    /// a tenant; an admin's mutation resolves (the helper then admits
    /// `file.attrs` alone, and the server asks approval for it).
    #[tokio::test]
    async fn the_root_itself_is_read_only_for_a_tenant() {
        let Some(fx) = testing::roots_fixture(|_| {}) else {
            return;
        };
        let h = fx.helper();
        let tenant = || crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none());
        for caller in [crate::caller::CallerRole::Admin, tenant()] {
            let r = testing::resolve_root_as(&h, caller, "work", ".", Operation::Enumerate)
                .await
                .expect("the root lists");
            assert!(r.path_ref.rel().is_root());
            assert_eq!(r.path, format!("{}/{WORK}", fx.path().display()));
        }
        let err = testing::resolve_root_as(&h, tenant(), "work", "", Operation::Mutate)
            .await
            .unwrap_err();
        assert_eq!(rule_of(&err), Some("root_itself"), "{err:?}");
        let r = testing::resolve_root(&h, "work", "", Operation::Mutate)
            .await
            .expect("an admin's change of the root resolves");
        assert!(r.path_ref.rel().is_root());
    }

    /// A write under a plain root runs without a session: there is no lock
    /// to hold, and the helper serves each call on its own connection.
    #[tokio::test]
    async fn a_write_under_a_plain_root_runs_outside_any_session() {
        let Some(fx) = testing::roots_fixture(|t| {
            std::fs::create_dir_all(t.join(WORK).join("cfg")).unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let r = testing::resolve_root(&h, "work", "cfg/new.txt", Operation::Mutate)
            .await
            .expect("resolves");
        assert!(!r.exists);
        let entry = testing::inventory("/unused", None)
            .get("box4")
            .unwrap()
            .clone();
        let holder = crate::files::apply::write_holder(
            crate::files::apply::HolderTool::Mcp,
            "file.write",
            None,
        );
        crate::files::apply::write_file(
            &h,
            &entry,
            &r,
            crate::files::apply::Precondition::Absent,
            "hello\n",
            &crate::files::attrs::AttrRequest::default(),
            holder,
            crate::files::apply::MissingParents::Refuse,
        )
        .await
        .expect("written");
        assert_eq!(
            std::fs::read_to_string(fx.path().join(WORK).join("cfg/new.txt")).unwrap(),
            "hello\n"
        );
        assert!(h.calls_of(Method::LockSession).is_empty());
        assert!(h.calls_of(Method::FileWrite).iter().all(|c| !c.in_session));
    }

    /// The rule id of a controller `denied`, as the envelope would carry it.
    fn denied_rule(e: &HlError) -> Option<String> {
        match e {
            HlError::Denied { data, .. } => data
                .get("rule")
                .and_then(|r| r.as_str())
                .map(str::to_string),
            _ => None,
        }
    }

    /// An admin's path outside the roots keeps the rule id of whatever
    /// refuses it, and a snapshot copy above the roots is held to its live
    /// path's secret floor.
    #[test]
    fn a_refusal_outside_the_roots_names_its_rule_and_follows_snapshot_copies() {
        let policy = NodePolicy::from_result(
            "box4",
            crate::priv_client::testing::policy(
                &[
                    ("docker", "/srv/docker", true),
                    ("media", "/srv/media", false),
                ],
                hlctrl_priv::policy::schema::FsSection {
                    allow_paths: vec!["/srv/docker/**".into()],
                    block_paths: vec!["/etc/blocked/**".into()],
                    ..Default::default()
                },
            ),
        )
        .unwrap();
        let rule = |path: &str, op: Operation| {
            check_outside_roots(&policy, path, op)
                .err()
                .and_then(|e| denied_rule(&e))
        };
        assert_eq!(
            rule("/etc/blocked/x", Operation::Read).as_deref(),
            Some("block_paths")
        );
        assert_eq!(
            rule("/run/secrets/db", Operation::Read).as_deref(),
            Some("run_secrets")
        );
        assert_eq!(
            rule("/var/lib/docker/system/x", Operation::Mutate).as_deref(),
            Some("docker_system")
        );
        for copy in [
            "/.zfs/snapshot/s/srv/docker/app/secrets/db",
            "/srv/.zfs/snapshot/s/docker/app/secrets/db",
            "/.snapshots/3/snapshot/srv/docker/app/secrets/db",
        ] {
            assert_eq!(
                rule(copy, Operation::Read).as_deref(),
                Some("secret_dir"),
                "{copy}"
            );
        }
        // Not a projects root: no secrets directory there, live or copied.
        assert_eq!(
            rule("/.zfs/snapshot/s/srv/media/app/secrets/db", Operation::Read),
            None
        );
        assert_eq!(
            rule(
                "/.zfs/snapshot/s/srv/docker/app/compose.yml",
                Operation::Read
            ),
            None
        );
        assert_eq!(
            rule("/.zfs/snapshot/s/etc/blocked/x", Operation::Read).as_deref(),
            Some("block_paths")
        );
    }

    #[test]
    fn node_alone_is_the_absolute_form() {
        assert_eq!(
            FileAddress::parse(None, None, Some("box4")).unwrap(),
            FileAddress::Absolute {
                node: "box4".into()
            }
        );
        assert!(FileAddress::parse(None, None, None).is_err());
        assert!(matches!(
            FileAddress::parse(Some("web"), None, Some("box4")).unwrap(),
            FileAddress::Service { .. }
        ));
    }

    /// An admin's absolute path outside every root resolves beneath the
    /// host's `/`: no project, no lock, no snapshot, its own spelling.
    #[tokio::test]
    async fn an_admin_reads_and_writes_outside_the_roots_by_absolute_path() {
        let Some(fx) = testing::roots_fixture(|t| {
            std::fs::create_dir_all(t.join("host")).unwrap();
            std::fs::write(t.join("host/app.conf"), "x\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let admin = || crate::caller::CallerRole::Admin;
        let r = testing::resolve_abs_as(&h, admin(), "/etc/passwd", Operation::Read)
            .await
            .expect("an admin reads /etc");
        assert_eq!(r.path, "/etc/passwd");
        assert_eq!(r.outside_roots().unwrap().to_string(), "/etc/passwd");
        assert!(r.exists && r.project.is_none() && r.dir_ref.is_none());

        let conf = format!("{}/host/app.conf", fx.path().display());
        let r = testing::resolve_abs_as(&h, admin(), &conf, Operation::Mutate)
            .await
            .expect("an admin's write outside the roots resolves");
        assert!(r.outside_roots().is_some());
        assert!(r.write_locks().unwrap().is_empty());
        assert!(r.snapshot_anchor().is_none());
        assert!(r.rel_in_dir().is_none());
        let entry = testing::inventory("/unused", None)
            .get("box4")
            .unwrap()
            .clone();
        let holder = crate::files::apply::write_holder(
            crate::files::apply::HolderTool::Cli,
            "file.write",
            None,
        );
        let change = crate::files::apply::write_file(
            &h,
            &entry,
            &r,
            crate::files::apply::Precondition::Content("x\n"),
            "y\n",
            &crate::files::attrs::AttrRequest::default(),
            holder,
            crate::files::apply::MissingParents::Refuse,
        )
        .await
        .expect("written");
        assert!(change.snapshot.is_none(), "{change:?}");
        assert_eq!(
            std::fs::read_to_string(fx.path().join("host/app.conf")).unwrap(),
            "y\n"
        );

        // `/` lists; its trailing `/` taken, it reaches resolution as "".
        let r = testing::resolve_abs_as(&h, admin(), "", Operation::Enumerate)
            .await
            .expect("/ lists");
        assert_eq!(r.path, "/");
        let listed = crate::files::list::list_dir(&h, &r, None).await.unwrap();
        assert!(
            listed.entries.iter().any(|e| e.path == "/etc"),
            "{listed:?}"
        );
    }

    /// A path inside a root is that root's; a tenant, the pseudo-filesystems,
    /// a secret name and a spelling other than the one are refused.
    #[tokio::test]
    async fn the_absolute_form_maps_into_roots_and_refuses_what_the_helper_refuses() {
        let Some(fx) = testing::roots_fixture(|t| {
            std::fs::write(t.join(WORK).join("a.txt"), "a\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let admin = || crate::caller::CallerRole::Admin;
        let inside = format!("{}/{WORK}/a.txt", fx.path().display());
        let r = testing::resolve_abs_as(&h, admin(), &inside, Operation::Mutate)
            .await
            .expect("resolves as the root's path");
        assert!(r.outside_roots().is_none());
        assert_eq!(r.root_path_ref().unwrap().root.as_str(), "work");
        assert_eq!(r.path_ref.rel().as_str(), "a.txt");

        let tenant = crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none());
        let before = h.calls_of(Method::PathResolve).len();
        let err = testing::resolve_abs_as(&h, tenant, &inside, Operation::Read)
            .await
            .unwrap_err();
        assert_eq!(rule_of(&err), Some(ABS_PATH_RULE), "{err:?}");
        assert_eq!(
            h.calls_of(Method::PathResolve).len(),
            before,
            "no node asked"
        );

        for (path, rule) in [
            ("/proc/self/status", "pseudo_fs"),
            ("/dev/null", "pseudo_fs"),
            ("/srv/x/acme.json", "secret_name"),
            ("/run/secrets/db", "run_secrets"),
        ] {
            let err = testing::resolve_abs_as(&h, admin(), path, Operation::Read)
                .await
                .unwrap_err();
            // The guard's own refusal (`/run/secrets`) is `denied` without a
            // rule id; the floor's name theirs.
            assert!(matches!(err, HlError::Denied { .. }), "{path}: {err:?}");
            if rule != "run_secrets" {
                assert_eq!(rule_of(&err), Some(rule), "{path}: {err:?}");
            }
        }
        let err = testing::resolve_abs_as(&h, admin(), "/srv/.zfs/x", Operation::Mutate)
            .await
            .unwrap_err();
        assert_eq!(rule_of(&err), Some("snapshot_dir"), "{err:?}");
        for bad in ["etc/passwd", "/etc/", "/etc//passwd", "/etc/../x"] {
            let err = testing::resolve_abs_as(&h, admin(), bad, Operation::Read)
                .await
                .unwrap_err();
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{bad}: {err:?}"
            );
        }
        let err = testing::resolve_abs_as(&h, admin(), "/srv/x/compose.yaml", Operation::Mutate)
            .await
            .unwrap_err();
        assert!(
            matches!(err, HlError::NotFound { .. } | HlError::Denied { .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn a_root_path_refuses_traversal_absolute_paths_and_symlinks() {
        let Some(fx) = testing::roots_fixture(|t| {
            std::os::unix::fs::symlink("/etc/passwd", t.join(WORK).join("link")).unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        for rel in ["../apps/myapp/compose.yaml", "a/../../x", "/etc/passwd"] {
            let err = testing::resolve_root(&h, "work", rel, Operation::Read)
                .await
                .unwrap_err();
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{rel}: {err:?}"
            );
        }
        let err = testing::resolve_root(&h, "work", "link", Operation::Read)
            .await
            .unwrap_err();
        assert_eq!(rule_of(&err), Some("symlink"), "{err:?}");
    }

    /// The root name is a lookup key into the node's policy: a well-formed
    /// one the helper does not list is not found (a malformed one is refused
    /// at parse, [`FileAddress::parse`]), and the service keywords are
    /// refused with a root.
    #[tokio::test]
    async fn the_root_name_is_looked_up_in_the_policy() {
        let h = testing::canned_helper();
        let inv = testing::inventory(testing::CANNED_ROOT, None);
        let at = |root: &'static str, selector: FileSelector| {
            let (h, inv) = (&h, &inv);
            async move {
                resolve_root_file(
                    h,
                    inv,
                    &testing::cfg(),
                    crate::caller::CallerRole::Admin,
                    "box4",
                    &RootName::parse(root).unwrap(),
                    &selector,
                    Operation::Read,
                )
                .await
            }
        };
        let err = at("nope", FileSelector::Relative("x".into()))
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
        for keyword in [FileSelector::Compose, FileSelector::Env] {
            let err = at("apps", keyword).await.unwrap_err();
            assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        }
        assert!(h.calls_of(Method::PathResolve).is_empty());
    }

    /// A secret path is refused through a root as through a service.
    #[tokio::test]
    async fn a_secret_path_is_refused_through_a_root() {
        let h = testing::canned_helper();
        for rel in ["myapp/secrets/token", "other/acme.json"] {
            let err = testing::resolve_root(&h, "apps", rel, Operation::Read)
                .await
                .unwrap_err();
            assert!(matches!(err, HlError::Denied { .. }), "{rel}: {err:?}");
        }
        assert!(h.calls_of(Method::PathResolve).is_empty());
    }

    /// A canned helper whose `compose.discover` reports `projects`, each a
    /// project name and its directory under `apps`.
    fn discovering(projects: &[(&str, &str, &[&str])]) -> FakeHelper {
        use hlctrl_priv::proto::docker_ops::{DiscoverResult, ProjectSource};
        let h = testing::canned_helper();
        let projects: Vec<DiscoveredProject> = projects
            .iter()
            .map(|(name, dir, files)| DiscoveredProject {
                project: ProjectName::parse(name).unwrap(),
                root: RootName::parse("apps").unwrap(),
                dir: PathRef {
                    root: RootName::parse("apps").unwrap(),
                    rel: RelPath::parse(dir).unwrap(),
                },
                files: files.iter().map(|f| RelPath::parse(f).unwrap()).collect(),
                from: ProjectSource::Probe,
            })
            .collect();
        h.on::<ComposeDiscover, _>(move |_| {
            Ok::<_, hlctrl_priv::proto::HelperError>(DiscoverResult {
                projects: projects.clone(),
                skipped: vec![],
            })
        });
        h
    }

    /// In a projects root the enclosing project, deepest first, is the
    /// path's: its lock, its compose files and its name.
    #[tokio::test]
    async fn a_path_in_a_projects_root_takes_its_enclosing_project() {
        let h = discovering(&[
            ("grp", "grp", &["compose.yaml"]),
            ("inner", "grp/inner", &["compose.yaml"]),
        ]);
        let r = testing::resolve_root(&h, "apps", "grp/inner/compose.yaml", Operation::Mutate)
            .await
            .expect("resolves");
        assert_eq!(r.project.as_ref().unwrap().as_str(), "inner");
        assert_eq!(r.service, "inner");
        assert_eq!(r.root_dir().unwrap().rel.as_str(), "grp/inner");
        assert_eq!(r.service_dir, format!("{}/grp/inner", testing::CANNED_ROOT));
        // One of its compose files: a write is validated as through the
        // service.
        assert_eq!(
            r.compose_file().map(|f| f.to_string()),
            Some("compose.yaml".into())
        );
        // The helper's key: the top-level directory, which nested projects
        // share.
        assert_eq!(r.write_locks().unwrap()[0].name, "grp");
        let discover = h.calls_of(Method::ComposeDiscover);
        assert_eq!(discover.len(), 1);
        assert_eq!(discover[0].params["root"], "apps");
    }

    /// Outside any project in a projects root: no project, but the
    /// top-level directory is locked as the helper locks it, and a compose
    /// file is refused for a write since nothing could validate it.
    #[tokio::test]
    async fn a_path_in_no_project_locks_its_top_directory_and_refuses_a_compose_write() {
        let h = discovering(&[("myapp", "myapp", &["compose.yaml"])]);
        let r = testing::resolve_root(&h, "apps", "corpus/case-1/input.json", Operation::Mutate)
            .await
            .expect("resolves");
        assert_eq!(r.project, None);
        assert!(r.projects_root);
        assert_eq!(r.root_dir().unwrap().rel.as_str(), "corpus");
        assert_eq!(r.service, "apps");
        let locks = r.write_locks().unwrap();
        assert_eq!(locks.len(), 1);
        assert_eq!(locks[0].name, "corpus");
        // A sibling whose name only starts with a project's is not in it.
        let r = testing::resolve_root(&h, "apps", "myapp-old/x", Operation::Read)
            .await
            .expect("resolves");
        assert_eq!(r.project, None);

        for name in ["compose.yaml", "sub/docker-compose.yml"] {
            let err =
                testing::resolve_root(&h, "apps", &format!("corpus/{name}"), Operation::Mutate)
                    .await
                    .unwrap_err();
            assert_eq!(rule_of(&err), Some(UNVALIDATED_COMPOSE_RULE), "{err:?}");
            // Reading one is fine.
            testing::resolve_root(&h, "apps", &format!("corpus/{name}"), Operation::Read)
                .await
                .expect("a read is not refused");
        }
    }

    /// Two projects claiming one directory: which one the path is in is not
    /// known, so it is in none.
    #[tokio::test]
    async fn an_ambiguous_enclosing_project_is_no_project() {
        let h = discovering(&[("a", "shared", &[]), ("b", "shared", &[])]);
        let r = testing::resolve_root(&h, "apps", "shared/x.txt", Operation::Read)
            .await
            .expect("resolves");
        assert_eq!(r.project, None);
        assert_eq!(r.project_unknown, None);
        // The claimants are kept, distinct and in order, for a caller that
        // must rule one out.
        let names: Vec<&str> = r.project_claimants.iter().map(|p| p.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        // An unambiguous path has none.
        let h = discovering(&[("a", "solo", &[])]);
        let r = testing::resolve_root(&h, "apps", "solo/x.txt", Operation::Read)
            .await
            .expect("resolves");
        assert_eq!(r.project.as_ref().map(|p| p.as_str()), Some("a"));
        assert!(r.project_claimants.is_empty());
    }

    /// A node that cannot say which project encloses a path (`compose.discover`
    /// answers `unavailable`) leaves the project unknown, and says so: the
    /// path is not reported as lying in no project.
    #[tokio::test]
    async fn an_unavailable_discovery_leaves_the_enclosing_project_unknown() {
        use hlctrl_priv::proto::HelperError;
        let h = testing::canned_helper();
        h.on::<ComposeDiscover, _>(|_| {
            Err::<hlctrl_priv::proto::docker_ops::DiscoverResult, _>(HelperError::new(
                ErrorKind::Unavailable,
                "docker not found",
            ))
        });
        let r = testing::resolve_root(&h, "apps", "myapp/.env", Operation::Mutate)
            .await
            .expect("resolves");
        assert_eq!(r.project, None);
        let why = r.project_unknown.expect("the lookup failure is kept");
        assert_eq!(why.kind, ErrorKind::Unavailable);
        assert_eq!(why.message, "docker not found");
    }

    fn rule_of(e: &HlError) -> Option<&str> {
        match e {
            HlError::Denied { data, .. } => data.get("rule").and_then(|r| r.as_str()),
            _ => None,
        }
    }

    // ---- path checks -------------------------------------------------------

    /// A redact rule never lifts the secret floor: `check_path` (the gate
    /// `resolve_file` runs before it computes any redaction) still refuses.
    #[test]
    fn redact_rule_under_secrets_is_still_denied() {
        let path = "/pool1/docker/data/svc/secrets/token";
        let guard = PathGuardBuilder::new()
            .redact(
                path,
                RedactSpec::from_rule(&crate::inventory::RedactRule {
                    path: path.into(),
                    mask_keys: vec![],
                    mask_paths: vec![],
                    unmask_keys: vec![],
                    unmask_paths: vec![],
                    inline_secrets: Default::default(),
                })
                .unwrap(),
            )
            .unwrap()
            .build();
        let err = check_path(
            &guard,
            "/pool1/docker/data",
            true,
            path,
            Operation::Read,
            CallerKind::Tenant,
        )
        .expect_err("secret floor must win");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    /// A redacted file reached through a snapshot directory is a different
    /// path: for a tenant the floor refuses it for every operation, and in
    /// the secret area too.
    #[test]
    fn snapshot_paths_are_refused_to_a_tenant_for_every_operation() {
        let live = "/pool1/docker/data/authelia/config/configuration.yml";
        let guard = PathGuardBuilder::new()
            .allow_literal(Namespace::Path, "/pool1/docker/data")
            .expect("allow")
            .redact(
                live,
                RedactSpec::from_rule(&crate::inventory::RedactRule {
                    path: live.into(),
                    ..crate::inventory::RedactRule::default()
                })
                .unwrap(),
            )
            .unwrap()
            .build();
        for path in [
            "/pool1/docker/data/authelia/.zfs/snapshot/pre-x/config/configuration.yml",
            "/pool1/docker/data/authelia/.zfs",
            "/pool1/docker/data/authelia/config/.snapshots/3/snapshot/configuration.yml",
        ] {
            for op in [Operation::Read, Operation::Enumerate, Operation::Mutate] {
                let err = check_path(
                    &guard,
                    "/pool1/docker/data",
                    true,
                    path,
                    op,
                    CallerKind::Tenant,
                )
                .expect_err("snapshot path must be refused");
                assert!(matches!(err, HlError::Denied { .. }), "{path}: {err:?}");
            }
            let err = check_path_in_secret_area(
                &guard,
                "/pool1/docker/data",
                path,
                Operation::Mutate,
                CallerKind::Tenant,
            )
            .expect_err("snapshot path must be refused in the secret area too");
            assert!(matches!(err, HlError::Denied { .. }), "{path}: {err:?}");
        }
        check_path(
            &guard,
            "/pool1/docker/data",
            true,
            live,
            Operation::Read,
            CallerKind::Tenant,
        )
        .expect("live file");
    }

    /// An admin reads and lists inside a snapshot directory, as the helper
    /// admits: the redaction and the blocks of the live path follow the copy,
    /// the secret floors still refuse, and no write is admitted.
    #[test]
    fn an_admin_reads_snapshot_paths_and_writes_none() {
        let live = "/pool1/docker/data/authelia/config/configuration.yml";
        let guard = PathGuardBuilder::new()
            .allow_literal(Namespace::Path, "/pool1/docker/data")
            .expect("allow")
            .block_literal(Namespace::Path, "/pool1/docker/data/authelia/private")
            .expect("block")
            .redact(
                live,
                RedactSpec::from_rule(&crate::inventory::RedactRule {
                    path: live.into(),
                    ..crate::inventory::RedactRule::default()
                })
                .unwrap(),
            )
            .unwrap()
            .build();
        let root = "/pool1/docker/data";
        let copy = "/pool1/docker/data/authelia/.zfs/snapshot/pre-x/config/configuration.yml";
        for path in [
            copy,
            "/pool1/docker/data/authelia/.zfs",
            "/pool1/docker/data/authelia/config/.snapshots/3/snapshot/configuration.yml",
        ] {
            for op in [Operation::Read, Operation::Enumerate] {
                check_path(&guard, root, true, path, op, CallerKind::Admin)
                    .unwrap_or_else(|e| panic!("{path} {op}: {e:?}"));
            }
            let err = check_path(
                &guard,
                root,
                true,
                path,
                Operation::Mutate,
                CallerKind::Admin,
            )
            .expect_err("no write inside a snapshot");
            assert_eq!(rule_of(&err), Some("snapshot_dir"), "{path}: {err:?}");
            let err =
                check_path_in_secret_area(&guard, root, path, Operation::Mutate, CallerKind::Admin)
                    .expect_err("no write inside a snapshot, in the secret area either");
            assert_eq!(rule_of(&err), Some("snapshot_dir"), "{path}: {err:?}");
        }
        // The live path's redaction masks the copy.
        let norm = NormPath::parse(copy).unwrap();
        assert!(guard.redaction_for(&norm).is_some());
        // The live path's block covers the copy.
        let blocked = "/pool1/docker/data/authelia/.zfs/snapshot/pre-x/private/key.txt";
        let err = check_path(
            &guard,
            root,
            true,
            blocked,
            Operation::Read,
            CallerKind::Admin,
        )
        .expect_err("a block on the live path covers its copy");
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
        // A secret in a snapshot is still a secret.
        let err = check_path(
            &guard,
            root,
            true,
            "/pool1/docker/data/authelia/.zfs/snapshot/pre-x/secrets/jwt",
            Operation::Read,
            CallerKind::Admin,
        )
        .expect_err("secret_dir binds an admin");
        assert_eq!(rule_of(&err), Some("secret_dir"), "{err:?}");
    }

    /// dockerd's tree: an admin reads and lists it, a tenant does not, and
    /// no caller writes there. `/run/secrets` binds both.
    #[test]
    fn an_admin_reads_docker_state_and_writes_none() {
        let guard = guard_allowing("/pool1");
        let root = "/pool1";
        let state = "/pool1/docker/system/image/overlay2/repositories.json";
        for op in [Operation::Read, Operation::Enumerate] {
            check_path(&guard, root, false, state, op, CallerKind::Admin)
                .unwrap_or_else(|e| panic!("{op}: {e:?}"));
            let err = check_path(&guard, root, false, state, op, CallerKind::Tenant)
                .expect_err("a tenant never reads docker state");
            assert!(matches!(err, HlError::Denied { .. }), "{op}: {err:?}");
        }
        for caller in [CallerKind::Admin, CallerKind::Tenant] {
            let err = check_path(&guard, root, false, state, Operation::Mutate, caller)
                .expect_err("no write to docker state");
            assert!(matches!(err, HlError::Denied { .. }), "{caller:?}: {err:?}");
        }
        let guard = guard_allowing("/run");
        let err = check_path(
            &guard,
            "/run",
            false,
            "/run/secrets/db",
            Operation::Read,
            CallerKind::Admin,
        )
        .expect_err("run_secrets binds an admin");
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
    }

    /// A data root no allow entry covers: an admin's mutation passes the
    /// guard (the server asks `write_unlisted_path` for it), a block entry in
    /// it still refuses, a tenant is refused, and the secret area keeps the
    /// allow entry required.
    #[test]
    fn an_admin_mutates_an_unlisted_data_root_and_a_tenant_does_not() {
        let guard = PathGuardBuilder::new()
            .allow_literal(Namespace::Path, "/pool1/docker")
            .expect("allow")
            .block_literal(Namespace::Path, "/bulk/media/private")
            .expect("block")
            .build();
        let root = "/bulk/media";
        let film = "/bulk/media/films/a.mkv";
        assert!(!guard.lists(Target::Path(&NormPath::parse(film).unwrap())));
        assert!(guard.lists(Target::Path(&NormPath::parse("/pool1/docker/x").unwrap())));
        for op in [Operation::Mutate, Operation::Destroy] {
            check_path(&guard, root, false, film, op, CallerKind::Admin)
                .unwrap_or_else(|e| panic!("{op}: {e:?}"));
            let err = check_path(&guard, root, false, film, op, CallerKind::Tenant)
                .expect_err("a tenant needs an allow entry");
            assert!(matches!(err, HlError::Denied { .. }), "{op}: {err:?}");
            let err = check_path(
                &guard,
                root,
                false,
                "/bulk/media/private/x",
                op,
                CallerKind::Admin,
            )
            .expect_err("block_paths binds an admin");
            assert!(matches!(err, HlError::Denied { .. }), "{op}: {err:?}");
            let err = check_path_in_secret_area(&guard, root, film, op, CallerKind::Admin)
                .expect_err("the secret area asks nothing, so it needs an allow entry");
            assert!(matches!(err, HlError::Denied { .. }), "{op}: {err:?}");
        }
    }

    // ---- containment -------------------------------------------------------

    #[test]
    fn sibling_directory_is_not_contained() {
        // The bug this exists for: a string prefix admits `-old`.
        let guard = guard_allowing("/pool1/docker/data");
        let err = check_path(
            &guard,
            "/pool1/docker/data",
            true,
            "/pool1/docker/data-old/traefik/compose.yaml",
            Operation::Read,
            CallerKind::Tenant,
        )
        .expect_err("sibling must be refused");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    /// A node has several projects roots; containment is the project's own root, so
    /// the inventory `docker_root` (one of them) must not decide it.
    #[tokio::test]
    async fn a_project_outside_the_inventory_docker_root_resolves_in_its_own_root() {
        let h = testing::canned_helper();
        let inv = testing::inventory("/some/other/root", None);
        let r = resolve_matched(
            &h,
            &inv,
            &testing::cfg(),
            crate::caller::CallerRole::Admin,
            testing::matched(),
            &FileSelector::Relative(".hlctrl.yaml".into()),
            Operation::Mutate,
            false,
        )
        .await
        .expect("a project in another policy root resolves");
        assert_eq!(r.project_root, testing::CANNED_ROOT);
        assert_eq!(r.path, format!("{}/.hlctrl.yaml", r.service_dir));
        // The root still bounds it: a path outside that root is refused.
        let err = check_path(
            r.guard(),
            &r.project_root,
            true,
            "/etc/passwd",
            Operation::Read,
            CallerKind::Tenant,
        )
        .expect_err("outside the project's root");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    #[test]
    fn path_inside_docker_root_is_contained() {
        let guard = guard_allowing("/pool1/docker/data");
        check_path(
            &guard,
            "/pool1/docker/data",
            true,
            "/pool1/docker/data/traefik/dynamic/routers.yaml",
            Operation::Read,
            CallerKind::Tenant,
        )
        .expect("contained path is allowed");
    }

    #[test]
    fn escape_outside_root_is_refused() {
        let guard = guard_allowing("/pool1/docker/data");
        let err = check_path(
            &guard,
            "/pool1/docker/data",
            true,
            "/etc/passwd",
            Operation::Read,
            CallerKind::Tenant,
        )
        .expect_err("outside root must be refused");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    #[test]
    fn mutation_needs_an_allow_entry() {
        // Reads fall through to allow; mutations default-deny. A node whose
        // policy allows nothing must not be writable.
        let empty = PathGuard::new();
        let path = "/pool1/docker/data/traefik/compose.yaml";
        check_path(
            &empty,
            "/pool1/docker/data",
            true,
            path,
            Operation::Read,
            CallerKind::Tenant,
        )
        .expect("read falls through to allow");
        let err = check_path(
            &empty,
            "/pool1/docker/data",
            true,
            path,
            Operation::Mutate,
            CallerKind::Tenant,
        )
        .expect_err("mutation must be default-denied");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    /// The secret floor applies to writes, not only `Operation::Read`:
    /// otherwise a *write* could land plaintext straight in a
    /// service's `secrets/` directory — around the `op://` reference that
    /// `homelab_secret_set` exists to require — even though reading that same
    /// path was denied.
    #[test]
    fn secret_path_is_refused_for_writes_too_not_only_reads() {
        let guard = guard_allowing("/pool1/docker/data");
        for op in [Operation::Mutate, Operation::Read, Operation::Enumerate] {
            let err = check_path(
                &guard,
                "/pool1/docker/data",
                true,
                "/pool1/docker/data/authentik/secrets/postgres-password",
                op,
                CallerKind::Tenant,
            )
            .expect_err("a secret path must be refused for every operation");
            assert!(matches!(err, HlError::Denied { .. }), "{op:?}: {err:?}");
        }
    }

    /// Same hole, reached by filename rather than directory: planting an
    /// `acme.json` or `.htpasswd` beside a service's config must be refused
    /// as a write, not merely as a read.
    #[test]
    fn well_known_secret_filenames_are_refused_for_writes() {
        let guard = guard_allowing("/pool1/docker/data");
        for path in [
            "/pool1/docker/data/traefik/acme.json",
            "/pool1/docker/data/app/.htpasswd",
            "/pool1/docker/data/app/tls/store.p12",
        ] {
            let err = check_path(
                &guard,
                "/pool1/docker/data",
                true,
                path,
                Operation::Mutate,
                CallerKind::Tenant,
            )
            .expect_err("secret material must not be writable through the file tools");
            assert!(matches!(err, HlError::Denied { .. }), "{path}: {err:?}");
        }
    }

    /// The secret tools themselves must still reach that area — closing the
    /// bypass must not break `secret_list`/`secret_set`.
    #[test]
    fn the_secret_area_check_admits_what_check_path_refuses() {
        let guard = guard_allowing("/pool1/docker/data");
        let path = "/pool1/docker/data/authentik/secrets/postgres-password";
        check_path_in_secret_area(
            &guard,
            "/pool1/docker/data",
            path,
            Operation::Mutate,
            CallerKind::Tenant,
        )
        .expect("secret_set must still be able to write a secret");
        // Containment is not waived by the secret-area entry point.
        let err = check_path_in_secret_area(
            &guard,
            "/pool1/docker/data",
            "/etc/shadow",
            Operation::Mutate,
            CallerKind::Tenant,
        )
        .expect_err("containment still applies");
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
    }

    #[test]
    fn secret_path_is_refused_for_reads() {
        let guard = guard_allowing("/pool1/docker/data");
        let err = check_path(
            &guard,
            "/pool1/docker/data",
            true,
            "/pool1/docker/data/authentik/secrets/postgres-password",
            Operation::Read,
            CallerKind::Tenant,
        )
        .expect_err("secret read must be refused");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    // ---- relative joins ----------------------------------------------------

    #[test]
    fn parent_traversal_is_rejected_not_resolved() {
        let err = join_relative("/pool1/docker/data/traefik", "../authentik/.env")
            .expect_err("'..' must be rejected");
        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
    }

    #[test]
    fn absolute_relative_path_is_rejected() {
        let err = join_relative("/pool1/docker/data/traefik", "/etc/passwd")
            .expect_err("absolute path must be rejected");
        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
    }

    #[test]
    fn dot_resolves_to_the_service_directory() {
        let dir = "/pool1/docker/data/traefik";
        assert_eq!(join_relative(dir, ".").unwrap(), dir);
        assert_eq!(join_relative(dir, "").unwrap(), dir);
        assert_eq!(
            join_relative(dir, "./dynamic/routers.yaml").unwrap(),
            format!("{dir}/dynamic/routers.yaml")
        );
    }
}
