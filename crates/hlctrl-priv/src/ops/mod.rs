//! The op handlers of §11.2 (`meta.policy_get`, `policy.sync`), §11.4 (`path.*`, `dir.*`,
//! `file.*`), §11.5 (`secret.*`), §11.6 (`zfs.*`), §11.7 (`btrfs.*`), §11.8
//! (`proc.*`, `nfsd.*`), §11.9 (`docker.*`), §11.10 (`compose.*`) and §11.15 (`kube.*`).
//!
//! Every handler follows one shape: decode typed params (the dispatcher's
//! job), look the root up, check the policy and the floor on the real path
//! ([`check`]), take the §9.3 lock keys through the [`Locker`], then do the
//! work through `fsops`. Typed `FsOpError`s become `HelperError`s here
//! ([`helper_error`]) and nowhere lower.

pub mod btrfs;
pub mod caller;
pub mod compose;
pub mod dir_rename;
pub mod docker;
pub mod file;
pub mod host;
pub mod integrity;
pub mod kube;
pub mod meta;
pub mod path;
pub mod policy;
pub mod proc;
pub mod project;
pub mod remove_tree;
pub mod sanoid;
pub mod scrub;
pub mod secret;
pub mod storage;
pub mod system;
pub mod update;
pub mod zfs;

use std::sync::Arc;

use serde_json::Value;

use crate::exec::Programs;
use crate::floor::{FloorEffect, FloorRule, floor_binding};
use crate::fsops::FsOpError;
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::{RootFd, Roots};
use crate::fsops::stat::to_stat;
use crate::guard::{Decision, Operation, Target};
use crate::lock::{KeySet, LockTarget, Locker};
use crate::path::NormPath;
use crate::policy::Policy;
use crate::policy::load::Loaded;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::LockMode;
use crate::proto::role::Role;
use crate::proto::types::{FsAbsPath, FsPathRef, LockName, PathRef, RelPath, Stat};
use crate::server::{Dispatcher, PeerPolicy, PolicyLoadError, PolicySource, StaticPolicy};
use caller::{Caller, CallerKind};
use project::ProjectResolver;

/// Everything a handler needs, built once per process.
pub struct Runtime {
    pub policy: Policy,
    pub digest: String,
    /// The policy file this process loaded: what `helper.update` runs a
    /// staged release's `check-policy` against.
    pub policy_path: String,
    pub roots: Roots,
    pub accounts: AccountDb,
    pub projects: Box<dyn ProjectResolver>,
    pub locker: Locker,
    /// The programs this process resolved (§6.5), for every op that runs
    /// one through `exec`.
    pub programs: Arc<Programs>,
    /// Where each project's baseline record is kept
    /// ([`crate::baseline::store`]).
    pub baseline: crate::baseline::store::BaselineStore,
}

impl Runtime {
    /// The production runtime from a successful load.
    pub fn new(loaded: Loaded, locker: Locker, programs: Arc<Programs>) -> Self {
        Self {
            policy: loaded.policy,
            digest: loaded.digest,
            policy_path: loaded.path,
            roots: loaded.roots,
            accounts: AccountDb::system(),
            projects: Box::new(crate::compose::project::ComposeProjectResolver::new(
                programs.clone(),
            )),
            locker,
            programs,
            baseline: crate::baseline::store::BaselineStore::system(),
        }
    }

    /// The wire [`Stat`] of a raw stat.
    pub fn stat(&self, st: &rustix::fs::Stat) -> Stat {
        to_stat(st, &self.accounts)
    }
}

/// The policy the connection loop reads, backed by a loaded runtime.
pub struct RuntimePolicySource(pub Arc<Runtime>);

impl PolicySource for RuntimePolicySource {
    fn load(&self) -> Result<Box<dyn PeerPolicy>, PolicyLoadError> {
        Ok(Box::new(StaticPolicy {
            peer_uid: self.0.policy.peer_uid(),
            digest: self.0.digest.clone(),
        }))
    }
}

/// Register every op this module implements on a loaded policy.
/// `policy.sync` needs no loaded policy and is registered on its own
/// ([`policy::register`]).
pub fn register_all(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    meta::register(d, rt);
    path::register(d, rt);
    dir_rename::register(d, rt);
    remove_tree::register(d, rt);
    file::register(d, rt);
    secret::register(d, rt);
    scrub::register(d, rt);
    btrfs::register(d, rt);
    zfs::register(d, rt);
    proc::register(d, rt);
    docker::register(d, rt);
    compose::register(d, rt);
    update::register(d, rt);
    sanoid::register(d, rt);
    host::register(d, rt);
    storage::register(d, rt);
    system::register(d, rt);
    kube::register(d, rt);
}

// ---------------------------------------------------------------------------
// Errors at the boundary
// ---------------------------------------------------------------------------

/// `denied` with its rule id and target (§4.5).
pub fn denied(rule: &str, target: &str, message: impl Into<String>) -> HelperError {
    HelperError::new(ErrorKind::Denied, message)
        .with("rule", rule)
        .with("target", target)
}

fn conflict(reason: &str, message: String) -> HelperError {
    HelperError::new(ErrorKind::Conflict, message).with("reason", reason)
}

/// The one conversion from a typed filesystem error to the wire envelope.
pub fn helper_error(e: FsOpError, target: &str) -> HelperError {
    let msg = e.to_string();
    match e {
        FsOpError::Syscall { syscall, errno } => HelperError::new(ErrorKind::Io, msg)
            .with("errno", errno.raw_os_error())
            .with("syscall", syscall),
        FsOpError::Symlink => denied("symlink", target, msg),
        FsOpError::NotFound { .. } => {
            HelperError::new(ErrorKind::NotFound, msg).with("target", target)
        }
        FsOpError::WrongKind { .. } => conflict("kind", msg),
        FsOpError::Exists { .. } => conflict("exists", msg),
        FsOpError::NotEmpty => conflict("not_empty", msg),
        FsOpError::Busy => conflict("busy", msg),
        FsOpError::FileLocked => conflict("file_locked", msg),
        FsOpError::Hardlinked { .. } => conflict("hardlinked", msg),
        FsOpError::Mountpoint => conflict("mountpoint", msg),
        FsOpError::ProjectDir => conflict("project_dir", msg),
        FsOpError::CrossDevice => conflict("cross_device", msg),
        FsOpError::Changed => conflict("changed", msg),
        FsOpError::SetidTarget => denied("setid_target", target, msg),
        FsOpError::Setuid => denied("setuid", target, msg),
        FsOpError::DirOnlyBit => denied("dir_only_bit", target, msg),
        FsOpError::TooLarge { what, size, max } => HelperError::limit_exceeded(what, max, size),
        FsOpError::UnknownAccount { field, .. } => {
            HelperError::invalid_input(msg).with("field", field)
        }
        FsOpError::NotUtf8 | FsOpError::Env(_) => HelperError::invalid_input(msg),
        FsOpError::InvalidPath { .. } => HelperError::schema("path", msg),
        FsOpError::NoOpenat2 => {
            HelperError::new(ErrorKind::Unavailable, msg).with("feature", "openat2")
        }
        FsOpError::StaleRead { expected, actual } => HelperError::new(ErrorKind::StaleRead, msg)
            .with("expected", expected)
            .with("actual", actual),
    }
}

/// The wire envelope of a failed `/proc` scan. A failure reading one
/// process's entry names it: `data.pid`, `data.comm` (when it could be
/// read) and `data.entry` (`ns/mnt`, `mountinfo`, `cwd`, `root`, `exe`)
/// beside the cause's own fields.
pub fn scan_error(e: crate::zfs::holders::ScanError) -> HelperError {
    use crate::zfs::holders::ScanError;
    let msg = e.to_string();
    match e {
        ScanError::Fs(e) => helper_error(e, "/proc"),
        ScanError::Output(e) => e.into(),
        ScanError::Process {
            pid,
            comm,
            what,
            source,
        } => {
            let mut e = helper_error(source, "/proc")
                .with("pid", pid)
                .with("entry", what);
            if let Some(comm) = comm {
                e = e.with("comm", comm);
            }
            e.message = msg;
            e
        }
    }
}

// ---------------------------------------------------------------------------
// Policy and floor check (§6.1 step "Policy check", §8)
// ---------------------------------------------------------------------------

/// A path that passed the root lookup, the policy and the refuse-everything
/// floor rules that bind its caller. A write-only floor rule
/// ([`FloorEffect::WriteOnly`]) is carried for the op to apply its own
/// semantics to.
pub struct Checked<'a> {
    /// The root the path resolves beneath: a policy root, or the host's `/`
    /// for the admin's absolute form outside every root ([`Roots::host`]).
    ///
    /// [`Roots::host`]: crate::fsops::resolve::Roots::host
    pub root: &'a RootFd,
    /// The path beneath [`root`](Self::root): what every lookup opens.
    pub rel: RelPath,
    pub abs: NormPath,
    pub floor: Option<FloorRule>,
    /// The project whose directory the path lies in, when the root holds
    /// projects and the first component is a project name (§9.3).
    pub project: Option<LockTarget>,
}

impl Checked<'_> {
    /// Whether a read floor applies: content must not leave the helper.
    pub fn write_only(&self) -> bool {
        self.floor
            .is_some_and(|r| r.effect() == FloorEffect::WriteOnly)
    }

    /// The target as `denied.data.target` names it.
    pub fn target(&self) -> String {
        self.abs.to_string()
    }

    /// The §9.3 keys of a path mutation: EX on the project directory the
    /// path lies in, or none outside a projects root.
    pub fn mutation_keys(&self) -> KeySet {
        match &self.project {
            Some(t) => KeySet::new().with(t.clone(), LockMode::Ex),
            None => KeySet::new(),
        }
    }
}

/// Look `path.root` up, build the real path, evaluate the path policy
/// ([`path_decision`]) and the floor rules that bind `caller`
/// ([`floor_binding`]).
///
/// # Errors
///
/// `not_found` for an unknown root; `denied` with the rule id for a policy
/// block, the default deny, a refuse-everything floor rule, or a tenant's
/// mutation of the root itself (`root_itself`).
pub fn check<'a>(
    rt: &'a Runtime,
    path: &PathRef,
    op: Operation,
    caller: &Caller,
) -> Result<Checked<'a>, HelperError> {
    check_with(rt, path, op, caller, true)
}

/// [`check`], with `ancestors` saying whether a mutation of a directory
/// above one of the helper's own files is refused (`helper_integrity`):
/// `dir.create` clears it, since it leaves an existing directory untouched.
fn check_with<'a>(
    rt: &'a Runtime,
    path: &PathRef,
    op: Operation,
    caller: &Caller,
    ancestors: bool,
) -> Result<Checked<'a>, HelperError> {
    check_judged(rt, path, Judge::Op(op), caller, ancestors)
}

// ---------------------------------------------------------------------------
// Storage identity lookups
// ---------------------------------------------------------------------------

/// How the path policy judges a check: as the op it is ([`path_decision`]),
/// or as an admin's storage identity lookup ([`check_identity`]). Private,
/// and built as `Identity` only by [`check_identity`].
#[derive(Clone, Copy)]
enum Judge {
    Op(Operation),
    Identity,
}

impl Judge {
    /// The operation the floor and the lock rules see: an identity lookup is
    /// a read.
    fn op(self) -> Operation {
        match self {
            Judge::Op(op) => op,
            Judge::Identity => Operation::Read,
        }
    }

    fn decision(self, rt: &Runtime, abs: &NormPath, caller: CallerKind) -> Decision {
        match (self, caller) {
            (Judge::Identity, CallerKind::Admin) => rt
                .policy
                .path_rules()
                .evaluate_identity_admin(Target::Path(abs)),
            (Judge::Identity, CallerKind::Tenant) => {
                path_decision(rt, abs, Operation::Read, caller)
            }
            (Judge::Op(op), _) => path_decision(rt, abs, op, caller),
        }
    }
}

mod sealed {
    /// Seals [`super::IdentityLookup`] to the params of the ops listed there.
    pub trait Sealed {}
}

/// The path an identity lookup names, in the form its op takes.
pub enum IdentityPath<'p> {
    Root(&'p PathRef),
    Fs(&'p FsPathRef),
}

/// The params of an op that answers only what a path *is* (which dataset or
/// subvolume holds it, its mountpoint, its kind, size, mode and owner),
/// never what it contains: `zfs.resolve_path`, `btrfs.subvolume_show`,
/// `path.stat` and `path.resolve`. Sealed: another op joins only by a new
/// impl here, which is the review point.
pub trait IdentityLookup: sealed::Sealed {
    fn identity_path(&self) -> IdentityPath<'_>;
    fn identity_role(&self) -> &Role;
}

macro_rules! identity_lookup {
    ($($ty:ty => $form:ident),* $(,)?) => {$(
        impl sealed::Sealed for $ty {}
        impl IdentityLookup for $ty {
            fn identity_path(&self) -> IdentityPath<'_> {
                IdentityPath::$form(&self.path)
            }
            fn identity_role(&self) -> &Role {
                &self.role
            }
        }
    )*};
}

identity_lookup! {
    crate::proto::zfs_ops::ZfsResolvePathParams => Root,
    crate::proto::btrfs_ops::BtrfsSubvolumeShowParams => Root,
    crate::proto::fs_ops::PathStatParams => Fs,
    crate::proto::fs_ops::PathResolveParams => Fs,
}

/// [`check`] (or [`check_fs`]) for a storage identity lookup ([`IdentityLookup`]).
///
/// - A tenant is judged exactly as [`check`] judges its read: the closed
///   fallthrough, every configured block, the floor. Its containment is
///   unchanged.
/// - An admin is judged by
///   [`evaluate_identity_admin`](crate::guard::RuleSet::evaluate_identity_admin):
///   no `fs.block_paths` entry refuses the lookup, because what it returns
///   (which dataset or subvolume a path is on, its kind and mode) is an
///   identity fact the owner must always get, and right; a refused lookup
///   turns into a wrong answer upstream (a project on a dataset reported as
///   a plain directory). Content stays behind the blocks: `file.read`,
///   `dir.list` and every mutation are judged by [`check`].
///
/// Everything else is as [`check`]: the root lookup, symlink and escape
/// handling in the resolver, and the floor rules that bind the caller's read
/// (`pseudo_fs` and `run_secrets` for both; for a tenant also `snapshot_dir`,
/// `docker_system` and the helper's own files).
///
/// # Errors
///
/// As [`check`] and [`check_fs`].
pub fn check_identity<'a>(
    rt: &'a Runtime,
    params: &impl IdentityLookup,
) -> Result<Checked<'a>, HelperError> {
    let caller = Caller::of(params.identity_role());
    let path = params.identity_path();
    if caller.kind() != CallerKind::Admin {
        return match path {
            IdentityPath::Root(p) => check(rt, p, Operation::Read, &caller),
            IdentityPath::Fs(p) => check_fs(rt, p, Operation::Read, &caller),
        };
    }
    match path {
        IdentityPath::Root(p) => check_judged(rt, p, Judge::Identity, &caller, true),
        IdentityPath::Fs(FsPathRef::Root(p)) => check_judged(rt, p, Judge::Identity, &caller, true),
        IdentityPath::Fs(FsPathRef::Abs(a)) => {
            check_host_judged(rt, a, Judge::Identity, &caller, true)
        }
    }
}

/// [`check_with`], judged as `judge` says.
fn check_judged<'a>(
    rt: &'a Runtime,
    path: &PathRef,
    judge: Judge,
    caller: &Caller,
    ancestors: bool,
) -> Result<Checked<'a>, HelperError> {
    let op = judge.op();
    let root = rt.roots.get(&path.root).ok_or_else(|| {
        HelperError::new(
            ErrorKind::NotFound,
            format!("root {:?} is not in this node's policy", path.root),
        )
        .with("target", path.root.as_str())
    })?;
    // The root itself (`rel: "."`) is for reading only, for a tenant. An
    // admin may change its attributes; no op can create, rename or remove
    // it, because each of those locates its target in a parent beneath the
    // root, which the root has not (`locate`).
    if path.rel.is_root() && op.is_mutating() && caller.kind() == CallerKind::Tenant {
        return Err(denied(
            "root_itself",
            &root.path.to_string(),
            "a policy root itself is addressable by read-only ops only",
        ));
    }
    let abs = root
        .abs(&path.rel)
        .map_err(|e| helper_error(e, path.root.as_str()))?;
    check_abs_judged(rt, root, abs, &path.rel, judge, caller, ancestors)
}

/// The path policy's decision on `abs`, beneath a policy root or (an
/// admin's absolute form) the host root, for `op` by a `caller` of this kind.
///
/// - A tenant's op: `fs.allow_paths` minus `fs.block_paths` with the closed
///   fallthrough (§5.3). A tenant never reaches the host root ([`check_fs`]),
///   and is judged closed if it did.
/// - An admin's op:
///   [`evaluate_admin`](crate::guard::RuleSet::evaluate_admin), inside a root
///   or outside them: every block binds, no allow entry is needed. A read
///   is also spared the compiled-in blocks the floor lifts for it. A
///   mutation no allow entry covers is one the controller asks approval for
///   (`write_unlisted_path`) before it sends it. A storage identity lookup
///   is not judged here but by [`check_identity`].
pub fn path_decision(rt: &Runtime, abs: &NormPath, op: Operation, caller: CallerKind) -> Decision {
    let rules = rt.policy.path_rules();
    match caller {
        CallerKind::Admin => rules.evaluate_admin(Target::Path(abs), op),
        CallerKind::Tenant => rules.evaluate_closed(Target::Path(abs), op),
    }
}

/// The components of `abs` relative to the projects root it lies in, for
/// the floor's `secret_dir` test: `rel` itself beneath a projects root,
/// `None` beneath any other policy root. Beneath the host root (a listing
/// of an absolute path that descends into a root), the policy root `abs`
/// lies in decides, so a project's `secrets/` is floored whichever form
/// reached it.
pub fn project_rel_of(
    rt: &Runtime,
    root: &RootFd,
    abs: &NormPath,
    rel: &[String],
) -> Option<Vec<String>> {
    if root.host {
        return lexical_project_rel(rt, abs);
    }
    root.projects.then(|| rel.to_vec())
}

/// The components of `abs` below the projects root it lies at or beneath,
/// matched lexically and case-insensitively (over-matching is the safe
/// direction for a floor test), or `None` outside every projects root.
/// Nothing is parsed, so nothing can fail to: a path that names a projects
/// root's directory is judged as beneath it.
fn lexical_project_rel(rt: &Runtime, abs: &NormPath) -> Option<Vec<String>> {
    let c = abs.components();
    rt.roots
        .iter()
        .filter(|r| r.projects)
        .find(|r| {
            let base = r.path.components();
            c.len() >= base.len() && c.iter().zip(base).all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
        .map(|r| c[r.path.depth()..].to_vec())
}

/// The components of `abs` below the node's k3s manifests directory, as
/// [`lexical_project_rel`] matches them, for the floor's `secret_dir` test: a
/// `secrets` directory there is what a kustomization makes Secrets from. The
/// manifests directory stands as the first component, since it can have a
/// `secrets/` itself.
fn lexical_manifests_rel(rt: &Runtime, abs: &NormPath) -> Option<Vec<String>> {
    let base = rt.policy.kubernetes()?.manifests();
    let (c, depth) = (abs.components(), base.depth());
    let beneath = c.len() >= depth
        && c.iter()
            .zip(base.components())
            .all(|(a, b)| a.eq_ignore_ascii_case(b));
    (beneath && depth > 0).then(|| c[depth - 1..].to_vec())
}

/// The floor rule that judges `op` on `abs` for `caller`: the helper's own
/// files ([`integrity::HelperFiles::judge`]) and [`floor_binding`], the
/// stricter winning ([`crate::floor::stricter`]). `project_rel` is `abs`
/// relative to its projects root, as [`floor_binding`] takes it.
///
/// A path inside a snapshot directory is also judged as each live path it
/// may be a copy of ([`crate::floor::snapshot_live_paths`]), with that live
/// path's own projects root, so an admin reading
/// `/.zfs/snapshot/s/srv/docker/app/secrets/db` above the root `/srv/docker`
/// meets `secret_dir` exactly as the live file would. Every candidate is
/// judged and the strictest answer holds: a guess that names no real
/// original can only refuse more.
///
/// A `secrets/` in the node's k3s manifests directory is a `secret_dir` too,
/// whatever root the path was named by.
pub fn path_floor(
    rt: &Runtime,
    abs: &NormPath,
    project_rel: Option<&[&str]>,
    op: Operation,
    caller: CallerKind,
    ancestors: bool,
) -> Option<FloorRule> {
    let own = crate::floor::stricter(
        integrity::HelperFiles::of(rt).judge(abs, op, caller, ancestors),
        floor_binding(abs, project_rel, op, caller),
    );
    let judged = |acc, at: &NormPath, rel: Option<Vec<String>>| {
        let rel: Option<Vec<&str>> = rel.as_ref().map(|r| r.iter().map(String::as_str).collect());
        crate::floor::stricter(acc, floor_binding(at, rel.as_deref(), op, caller))
    };
    let own = judged(own, abs, lexical_manifests_rel(rt, abs));
    crate::floor::snapshot_live_paths(abs)
        .iter()
        .fold(own, |acc, live| {
            let acc = judged(acc, live, lexical_project_rel(rt, live));
            judged(acc, live, lexical_manifests_rel(rt, live))
        })
}

/// The rule id of a tenant's absolute path (`denied`).
pub const ABS_PATH: &str = "abs_path";

/// [`check`] for the target of a `path.*`, `dir.*` or `file.*` op, in
/// either form.
///
/// The absolute form is the admin's alone; a tenant is refused (`denied`,
/// rule `abs_path`) before anything is resolved. A path at or beneath a
/// policy root is judged exactly as its root form would be (the same policy,
/// floor, project and lock key), so the form cannot be used to step around a
/// root's rules. Any other path is resolved beneath the host's `/` with the
/// same resolver, and judged by
/// [`RuleSet::evaluate_admin`](crate::guard::RuleSet::evaluate_admin)
/// and the floor, both on the real path: the `pseudo_fs`, `snapshot_dir`,
/// `docker_system`, `run_secrets` and secret-name rules, and every
/// `fs.block_paths` entry, as for any path. (An admin's storage identity
/// lookup is judged by [`check_identity`] instead, where no configured block
/// applies.)
///
/// # Errors
///
/// As [`check`], plus `denied` (`abs_path`) for a tenant's absolute path.
pub fn check_fs<'a>(
    rt: &'a Runtime,
    path: &FsPathRef,
    op: Operation,
    caller: &Caller,
) -> Result<Checked<'a>, HelperError> {
    check_fs_with(rt, path, op, caller, true)
}

/// [`check_fs`], with `ancestors` as in [`check_with`].
pub fn check_fs_with<'a>(
    rt: &'a Runtime,
    path: &FsPathRef,
    op: Operation,
    caller: &Caller,
    ancestors: bool,
) -> Result<Checked<'a>, HelperError> {
    match path {
        FsPathRef::Root(p) => check_with(rt, p, op, caller, ancestors),
        FsPathRef::Abs(a) => check_host(rt, a, op, caller, ancestors),
    }
}

fn check_host<'a>(
    rt: &'a Runtime,
    path: &FsAbsPath,
    op: Operation,
    caller: &Caller,
    ancestors: bool,
) -> Result<Checked<'a>, HelperError> {
    check_host_judged(rt, path, Judge::Op(op), caller, ancestors)
}

/// [`check_host`], judged as `judge` says.
fn check_host_judged<'a>(
    rt: &'a Runtime,
    path: &FsAbsPath,
    judge: Judge,
    caller: &Caller,
    ancestors: bool,
) -> Result<Checked<'a>, HelperError> {
    if caller.kind() != CallerKind::Admin {
        return Err(denied(
            ABS_PATH,
            &path.to_string(),
            "an absolute path is an admin form; address the file by its root",
        ));
    }
    let host = rt.roots.host().map_err(|e| helper_error(e, "/"))?;
    let abs = host
        .abs(path.rel())
        .map_err(|e| helper_error(e, &path.to_string()))?;
    if let Some((root, rel)) = rt.roots.containing(&abs) {
        let at = PathRef {
            root: root.name.clone(),
            rel,
        };
        return check_judged(rt, &at, judge, caller, ancestors);
    }
    check_abs_judged(rt, host, abs, path.rel(), judge, caller, ancestors)
}

/// [`check`] for a path already joined to its root.
pub fn check_abs<'a>(
    rt: &'a Runtime,
    root: &'a RootFd,
    abs: NormPath,
    rel: &RelPath,
    op: Operation,
    caller: &Caller,
) -> Result<Checked<'a>, HelperError> {
    check_abs_with(rt, root, abs, rel, op, caller, true)
}

/// [`check_abs`], with `ancestors` as in [`check_with`].
pub fn check_abs_with<'a>(
    rt: &'a Runtime,
    root: &'a RootFd,
    abs: NormPath,
    rel: &RelPath,
    op: Operation,
    caller: &Caller,
    ancestors: bool,
) -> Result<Checked<'a>, HelperError> {
    check_abs_judged(rt, root, abs, rel, Judge::Op(op), caller, ancestors)
}

/// [`check_abs_with`], judged as `judge` says.
fn check_abs_judged<'a>(
    rt: &'a Runtime,
    root: &'a RootFd,
    abs: NormPath,
    rel: &RelPath,
    judge: Judge,
    caller: &Caller,
    ancestors: bool,
) -> Result<Checked<'a>, HelperError> {
    let op = judge.op();
    let rel_components: Vec<&str> = rel.components().collect();
    let rel_components = &rel_components[..];
    match judge.decision(rt, &abs, caller.kind()) {
        Decision::Allow => {}
        Decision::Deny(reason) => {
            return Err(denied(
                reason.path_rule_id(),
                &abs.to_string(),
                reason.to_string(),
            ));
        }
    }
    let project_rel = root.projects.then_some(rel_components);
    let floor = path_floor(rt, &abs, project_rel, op, caller.kind(), ancestors);
    if let Some(rule) = floor
        && rule.effect() == FloorEffect::Refuse
    {
        return Err(denied(
            rule.id(),
            &abs.to_string(),
            format!("{abs} is under the compiled-in floor ({rule})"),
        ));
    }
    // The lock key is the raw first component: every mutation under a
    // project directory takes that directory's EX lock, whatever its
    // spelling (§9.3). A component that is not a valid lock name is a schema
    // error, never a silently unlocked mutation.
    let project = match project_rel.and_then(|c| c.first()) {
        Some(first) => Some(LockTarget::project(
            &LockName::parse(first).map_err(|e| HelperError::schema("path", e.to_string()))?,
        )),
        None => None,
    };
    Ok(Checked {
        root,
        rel: rel.clone(),
        abs,
        floor,
        project,
    })
}

/// A schema refusal for a semantic rule serde cannot express.
pub fn schema(field: &str, message: impl Into<String>) -> HelperError {
    HelperError::schema(field, message)
}

/// Serialize a result for a handler that returns `Value`.
pub fn to_value<T: serde::Serialize>(v: &T) -> Result<Value, HelperError> {
    crate::proto::ops::result_value(v)
}
