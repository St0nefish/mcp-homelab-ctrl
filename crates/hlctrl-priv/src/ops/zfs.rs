//! The `zfs.*` op handlers (§11.6). `proc.*` and `nfsd.*` are in
//! [`super::proc`] and share [`ZfsEnv`].
//!
//! Every handler: decode typed params (the dispatcher), check each dataset
//! against the policy ([`dataset_check`]: `fs.allow_datasets` minus
//! `fs.block_datasets` for a mutation, the compiled-in `docker_system` floor
//! always; [`dataset_check_for`]: an admin's mutation needs no allow
//! entry), take the §9.3 keys, then run `zfs` through [`crate::zfs::args`]
//! and parse its output with [`crate::zfs::parse`].
//!
//! # Locks (§9.3, §9.4)
//!
//! | op | keys |
//! |---|---|
//! | `pools`, `list`, `snapshots`, `holds`, `diff`, `get`, `resolve_path` | none: a read inside a destroy session runs under the session's keys |
//! | `snapshot`, `hold` | SH `D` + SH ancestors |
//! | `create` | EX P (the project its mountpoint lies in, if any) + EX `D` + SH ancestors, re-checked after locking |
//! | `set`, `inherit`, `share`, `destroy_snapshot`, `release_hold` | EX `D` + SH ancestors |
//! | `rollback` | [`Locker::scope_rollback`](crate::lock::Locker::scope_rollback) |
//! | `destroy` dry run | SH `D` + SH ancestors |
//! | `destroy` | session only: [`Locker::session_only_destroy`](crate::lock::Locker::session_only_destroy) |
//! | `destroy_keys` | none: reports the set `destroy` requires |
//! | `rename` | session only: [`rename_keys`](crate::lock::rename_keys) |
//! | `rename_keys` | none: reports the set `rename` requires |
//! | `release`, `unshare`, `unmount` | session only: EX on the target dataset (so on every dataset of a destroy session's tree) and SH on its ancestors |

use super::caller::{Caller, CallerKind};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{Gid, Mode, Uid};
use serde_json::Value;

use super::{Runtime, check_abs, denied, helper_error, schema};
use crate::exec::{CaptureLimits, ExecError, LineFlow};
use crate::fsops::FsOpError;
use crate::fsops::attrs::{Requested, default_mode_for, new_object_attrs, validate_mode};
use crate::fsops::dir::read_entries;
use crate::fsops::resolve::{DIR_RDONLY, PATH_NOFOLLOW, RootFd, fstat, open_beneath, open_path};
use crate::fsops::stat::kind_of;
use crate::guard::{Decision, DenySource, Operation, Target};
use crate::lock::{KeySet, LockTarget, Locker, is_descendant};
use crate::path::{DatasetName, NormPath};
use crate::policy::is_at_or_beneath;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::LockMode;
use crate::proto::types::{Kind, RelPath};
use crate::proto::zfs_ops::{
    CREATE_PROPS_MAX, CreateWarning, DIFF_HIDDEN_MAX, DIFF_LIMIT_DEFAULT, DIFF_LIMIT_MAX,
    DIFF_PATH_BYTES_MAX, Dataset, DatasetParams, DiffEntry, Empty, GET_MAX, HOLDS_MAX, HoldRow,
    HoldTag, ListDepth, PoolsResult, PropChangeResult, PropName, PropValue, ReadProp, SetNative,
    SetProp, SnapshotName, SnapshotParams, SnapshotPrefix, SnapshotRow, TtlProperty, ZfsCreate,
    ZfsCreateParams, ZfsCreateResult, ZfsDestroy, ZfsDestroyKeys, ZfsDestroyKeysResult,
    ZfsDestroyParams, ZfsDestroyResult, ZfsDestroySnapshot, ZfsDiff, ZfsDiffParams, ZfsDiffResult,
    ZfsGet, ZfsGetParams, ZfsHold, ZfsHolds, ZfsHoldsParams, ZfsInherit, ZfsInheritParams, ZfsList,
    ZfsListParams, ZfsListResult, ZfsPools, ZfsRelease, ZfsReleaseHold, ZfsReleaseParams,
    ZfsResolvePath, ZfsResolvePathParams, ZfsResolvePathResult, ZfsRollback, ZfsRollbackParams,
    ZfsRollbackResult, ZfsSet, ZfsSetParams, ZfsShare, ZfsShareResult, ZfsSnapshot,
    ZfsSnapshotParams, ZfsSnapshotResult, ZfsSnapshots, ZfsSnapshotsParams, ZfsSnapshotsResult,
    ZfsUnmount, ZfsUnshare, ZfsUnshareResult,
};
use crate::proto::zfs_ops::{ZfsRename, ZfsRenameKeys, ZfsRenameParams, ZfsRenameResult};
use crate::server::{CallContext, Dispatcher};
use crate::zfs::args::{self, MountpointAssign, PropAssign, PropList};
use crate::zfs::holders::ContainerLookup;
use crate::zfs::mountinfo::{DevId, covered_flags};
use crate::zfs::procfs::{PROC, ProcRoot};
use crate::zfs::topology::{ZfsTopology, host_table, tree};
use crate::zfs::{
    self as z, Zfs, compact_utc, does_not_exist, failed_ending_with, failed_with_exactly, parse,
};

#[cfg(test)]
mod tests;

/// What the zfs, proc and nfsd handlers share: the runtime, where `/proc`
/// is, the container seam, the clock and the child bounds.
pub struct ZfsEnv {
    pub rt: Arc<Runtime>,
    /// `/proc` in production; a fixture directory in tests.
    pub proc_base: String,
    /// The directories `proc.mounts` looks for a mount's systemd unit file
    /// in ([`crate::zfs::mount_unit::UNIT_DIRS`] in production), absolute
    /// paths beneath the host's `/`.
    pub unit_dirs: Vec<String>,
    /// The running containers, for `proc.mount_holders` (S6's seam).
    pub containers: Arc<dyn ContainerLookup>,
    /// Seconds since the epoch, for pre-op snapshot names.
    pub now: fn() -> u64,
    pub limits: CaptureLimits,
    /// The most entries read from one projects root when computing the
    /// projects on a dataset (§9.3).
    pub project_dirs_max: usize,
}

fn system_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl ZfsEnv {
    /// The production environment: `/proc`, containers from docker
    /// (`docker::DockerContainers`), the system clock, the §4.4 bounds.
    pub fn system(rt: Arc<Runtime>) -> Self {
        Self {
            containers: Arc::new(crate::docker::DockerContainers::new(rt.programs.clone())),
            rt,
            proc_base: PROC.to_string(),
            unit_dirs: crate::zfs::mount_unit::UNIT_DIRS
                .iter()
                .map(|d| (*d).to_string())
                .collect(),
            now: system_now,
            limits: CaptureLimits::default(),
            project_dirs_max: crate::zfs::topology::PROJECT_DIRS_MAX,
        }
    }

    pub fn zfs(&self) -> Zfs<'_> {
        Zfs::with_limits(&self.rt.programs, self.limits)
    }

    /// `/proc`, opened for this call.
    ///
    /// # Errors
    ///
    /// `io`.
    pub fn proc(&self) -> Result<ProcRoot, HelperError> {
        ProcRoot::open(&self.proc_base).map_err(|e| helper_error(e, &self.proc_base))
    }
}

/// Register every `zfs.*` op with the production environment.
pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    register_with(d, &Arc::new(ZfsEnv::system(rt.clone())));
}

/// Register every `zfs.*` op with `env`.
pub fn register_with(d: &mut Dispatcher, env: &Arc<ZfsEnv>) {
    macro_rules! reg {
        ($op:ty, $f:expr) => {{
            let e = env.clone();
            d.register::<$op, _>(move |ctx, p| $f(&e, ctx, p));
        }};
        // An op whose rules differ by role (H5.5-H5.9): the handler is
        // given the caller the request's `role` names.
        (role $op:ty, $f:expr) => {{
            let e = env.clone();
            d.register::<$op, _>(move |ctx, p| {
                let caller = Caller::of(&p.role);
                $f(&e, ctx, p, &caller)
            });
        }};
    }
    reg!(ZfsPools, pools);
    reg!(ZfsList, list);
    reg!(ZfsSnapshots, snapshots);
    reg!(ZfsHolds, holds);
    reg!(ZfsDiff, diff);
    reg!(ZfsGet, get);
    reg!(ZfsResolvePath, resolve_path);
    // The ops below carry a `role`; only those marked `role` judge on it.
    // The rest hold the same rules for every caller (H5.1-H5.4, H5.10-H5.12).
    reg!(ZfsSnapshot, snapshot);
    reg!(ZfsHold, hold);
    reg!(role ZfsCreate, create);
    reg!(role ZfsSet, set);
    reg!(role ZfsInherit, inherit);
    reg!(ZfsShare, share);
    reg!(role ZfsRollback, rollback);
    reg!(role ZfsDestroySnapshot, destroy_snapshot);
    reg!(ZfsReleaseHold, release_hold);
    reg!(ZfsRelease, release);
    reg!(ZfsUnshare, unshare);
    reg!(ZfsUnmount, unmount);
    reg!(ZfsDestroy, destroy);
    reg!(ZfsDestroyKeys, destroy_keys);
    reg!(role ZfsRename, rename);
    reg!(role ZfsRenameKeys, rename_keys);
}

// ---------------------------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------------------------

/// A value the builder could not place: the caller's, refused whole.
pub(crate) fn argv<T>(r: Result<T, crate::exec::ArgvError>) -> Result<T, HelperError> {
    r.map_err(|e| HelperError::from(ExecError::from(e)))
}

/// `not_found` for a dataset or snapshot.
pub(crate) fn not_found(what: &str, name: &str) -> HelperError {
    HelperError::new(ErrorKind::NotFound, format!("{what} {name} does not exist"))
        .with("target", name)
}

/// `conflict` with its reason.
pub(crate) fn conflict(reason: &str, message: impl Into<String>) -> HelperError {
    HelperError::new(ErrorKind::Conflict, message).with("reason", reason)
}

fn deny_rule(
    source: DenySource,
    pattern: Option<&str>,
    namespace_block: &'static str,
) -> &'static str {
    match (source, pattern) {
        (DenySource::Hardcoded, Some(p)) => crate::floor::FloorRule::for_hard_block(p).id(),
        (DenySource::Hardcoded, None) => "hard_block",
        (DenySource::Block, _) => namespace_block,
        (DenySource::NotAllowed, _) => "allow_datasets",
    }
}

/// The dataset policy (§11.1) for the strictest caller. A mutation
/// (`Snapshot`, `Mutate`, `Destroy`) needs an allow entry and no block; a
/// read is refused only by a block or the floor. An op whose params carry a
/// `role` and whose admin form is relaxed uses [`dataset_check_for`].
///
/// # Errors
///
/// `denied` with rule `allow_datasets`, `block_datasets` or the floor id.
pub(crate) fn dataset_check(
    rt: &Runtime,
    d: &DatasetName,
    op: Operation,
) -> Result<(), HelperError> {
    let rules = rt.policy.dataset_rules();
    let decision = if op.is_mutating() {
        rules.evaluate_closed(Target::Dataset(d), op)
    } else {
        rules.evaluate(Target::Dataset(d), op)
    };
    match decision {
        Decision::Allow => Ok(()),
        Decision::Deny(r) => Err(denied(
            deny_rule(r.source, r.pattern.as_deref(), "block_datasets"),
            &d.to_string(),
            r.to_string(),
        )),
    }
}

/// The dataset policy (§11.1) for `caller`. A tenant's op, and any read, is
/// [`dataset_check`]. An admin's mutation needs no `fs.allow_datasets`
/// entry ([`RuleSet::evaluate_admin`](crate::guard::RuleSet::evaluate_admin)):
/// `fs.block_datasets` and the compiled-in `docker/system` floor still refuse
/// it, and the handler's own floor checks (a pool root, `helper_integrity`)
/// and rules (a tenant's `pre-` only) are unchanged. The controller asks the
/// owner before such a mutation of a dataset no allow entry covers: every
/// tool that reaches one is an `always` tool, or asks `write_unlisted_dataset`.
///
/// # Errors
///
/// As [`dataset_check`].
pub(crate) fn dataset_check_for(
    rt: &Runtime,
    d: &DatasetName,
    op: Operation,
    caller: &Caller,
) -> Result<(), HelperError> {
    if caller.kind() != CallerKind::Admin || !op.is_mutating() {
        return dataset_check(rt, d, op);
    }
    match rt
        .policy
        .dataset_rules()
        .evaluate_admin(Target::Dataset(d), op)
    {
        Decision::Allow => Ok(()),
        Decision::Deny(r) => Err(denied(
            deny_rule(r.source, r.pattern.as_deref(), "block_datasets"),
            &d.to_string(),
            r.to_string(),
        )),
    }
}

/// The dataset policy for a storage identity lookup (`zfs.resolve_path`:
/// which dataset a path is on). A tenant is judged as by [`dataset_check`]
/// for a read. An admin is judged by
/// [`RuleSet::evaluate_identity_admin`](crate::guard::RuleSet::evaluate_identity_admin):
/// no `fs.block_datasets` entry refuses it, nor the compiled-in
/// `docker/system` block an admin read is spared; the answer names the
/// dataset, never its content. Only `resolve_path` calls this.
///
/// # Errors
///
/// As [`dataset_check`], for a tenant.
fn identity_dataset_check(
    rt: &Runtime,
    d: &DatasetName,
    caller: &Caller,
) -> Result<(), HelperError> {
    if caller.kind() != CallerKind::Admin {
        return dataset_check(rt, d, Operation::Read);
    }
    match rt
        .policy
        .dataset_rules()
        .evaluate_identity_admin(Target::Dataset(d))
    {
        Decision::Allow => Ok(()),
        Decision::Deny(r) => Err(denied(
            deny_rule(r.source, r.pattern.as_deref(), "block_datasets"),
            &d.to_string(),
            r.to_string(),
        )),
    }
}

/// Whether setting or inheriting `prop` can change what is mounted where,
/// or who reaches it: the mount itself (`mountpoint`, `canmount`), whether
/// it can be written (`readonly`), or an export of it to the network
/// (`sharenfs`). Only these are refused on a tree mounted at the helper's
/// own files ([`refuse_helper_mounts`]); a tuning property (`compression`,
/// `atime`, a quota, ...) changes how the files are stored, not which files
/// the helper reads, so it is allowed on a ZFS-on-root `rpool`. The match is
/// exhaustive, so a new settable property is judged here when it is added.
const fn changes_mount(prop: &SetProp) -> bool {
    match prop {
        SetProp::Native(n) => match n {
            SetNative::Mountpoint
            | SetNative::Canmount
            | SetNative::Readonly
            | SetNative::Sharenfs => true,
            SetNative::Compression
            | SetNative::Recordsize
            | SetNative::Atime
            | SetNative::Relatime
            | SetNative::Quota
            | SetNative::Refquota
            | SetNative::Reservation
            | SetNative::Refreservation
            | SetNative::Xattr
            | SetNative::Acltype
            | SetNative::Snapdir
            | SetNative::Copies
            | SetNative::Sync
            | SetNative::Primarycache
            | SetNative::Volsize => false,
        },
        SetProp::User(_) => false,
    }
}

/// `denied` (`helper_integrity`) when any of `datasets` is, or would be,
/// mounted where the helper's own files are ([`HelperFiles::within_mount`]):
/// by its `mountpoint` property, or by a live mount of exactly it in the
/// host's mount table (a `legacy` mount among them). An op that changes what
/// such a dataset holds (a rollback, a destroy, an unmount, a change of a
/// property [`changes_mount`] names) would change the helper's binary,
/// policy, state or credentials outside the channels built for them, so it
/// is refused for every role, as a file op on the path itself is. A mount
/// point that cannot be read as a path is refused rather than skipped.
///
/// [`HelperFiles::within_mount`]: super::integrity::HelperFiles::within_mount
fn refuse_helper_mounts(
    env: &ZfsEnv,
    zfs: &Zfs<'_>,
    datasets: &[DatasetName],
) -> Result<(), HelperError> {
    let files = super::integrity::HelperFiles::of(&env.rt);
    let mut places: Vec<(DatasetName, String, bool)> =
        crate::zfs::topology::mount_props(zfs, datasets)?
            .into_iter()
            .filter(|(_, p)| p.mountpoint.starts_with('/'))
            .map(|(d, p)| (d, p.mountpoint, true))
            .collect();
    let proc = env.proc()?;
    for m in host_table(&proc)? {
        if let Some(d) = datasets.iter().find(|d| m.is_zfs_of(&d.to_string())) {
            places.push((d.clone(), m.mount_point.text.clone(), m.mount_point.exact));
        }
    }
    for (d, mp, exact) in places {
        let judged = if exact {
            NormPath::parse(&mp).ok()
        } else {
            None
        };
        if judged.is_none_or(|path| files.within_mount(&path)) {
            return Err(denied(
                crate::floor::FloorRule::HelperIntegrity.id(),
                &d.to_string(),
                format!(
                    "{d} is mounted at {mp}, which holds the helper's own files; they change \
                     only through the state repo and helper.update"
                ),
            )
            .with("mountpoint", mp));
        }
    }
    Ok(())
}

/// Whether the policy shows `d` to a read.
pub(crate) fn readable(rt: &Runtime, d: &DatasetName) -> bool {
    dataset_check(rt, d, Operation::Read).is_ok()
}

/// A listing row's name, as a dataset: a snapshot's dataset part.
fn dataset_of(name: &str) -> Option<DatasetName> {
    let ds = name.split(['@', '#']).next()?;
    DatasetName::parse(ds).ok()
}

/// The §9.3 keys of a dataset op: `mode` on `d`, SH on its ancestors.
fn keys(d: &DatasetName, mode: LockMode) -> KeySet {
    KeySet::dataset(d, mode)
}

/// Run `cmd` and map "does not exist" for `name` to `not_found`.
fn run_on(
    zfs: &Zfs<'_>,
    cmd: &crate::exec::Cmd<'_>,
    what: &str,
    name: &str,
) -> Result<crate::exec::Captured, HelperError> {
    let out = zfs.capture(cmd)?;
    if failed_with_exactly(&out, &does_not_exist(name)) {
        return Err(not_found(what, name));
    }
    Ok(out.success()?)
}

/// `zfs get` of `props` on `d`.
pub(crate) fn get_props(
    zfs: &Zfs<'_>,
    d: &DatasetName,
    props: Vec<PropName>,
) -> Result<BTreeMap<String, PropValue>, HelperError> {
    let list = PropList::new(props.clone()).ok_or_else(|| schema("props", "no property"))?;
    let cmd = argv(args::get(zfs.zfs()?, &list, d))?;
    let out = run_on(zfs, &cmd, "dataset", &d.to_string())?;
    Ok(parse::get(out.stdout_bytes(), &props)?)
}

fn get_one(zfs: &Zfs<'_>, d: &DatasetName, prop: PropName) -> Result<PropValue, HelperError> {
    let name = prop.as_str().to_string();
    get_props(zfs, d, vec![prop])?
        .remove(&name)
        .ok_or_else(|| HelperError::internal("zfs get lost a property"))
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

fn pools(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    _p: crate::proto::ops::NoParams,
) -> Result<PoolsResult, HelperError> {
    let zfs = env.zfs();
    let out = zfs.run(&args::pools(zfs.zpool()?))?;
    let mut hidden = 0;
    let pools = parse::pools(out.stdout_bytes())?
        .into_iter()
        .filter(|p| {
            let show = DatasetName::parse(&p.name).is_ok_and(|d| readable(&env.rt, &d));
            hidden += u32::from(!show);
            show
        })
        .collect();
    Ok(PoolsResult { pools, hidden })
}

fn list(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: ZfsListParams,
) -> Result<ZfsListResult, HelperError> {
    let root = p.root.name();
    dataset_check(&env.rt, root, Operation::Read)?;
    let zfs = env.zfs();
    let cmd = argv(args::list(zfs.zfs()?, root, p.depth, p.view))?;
    let out = run_on(&zfs, &cmd, "dataset", &root.to_string())?;
    let depth = match p.depth {
        ListDepth::Exact(n) => Some(n.get()),
        ListDepth::Recursive => None,
    };
    let mut hidden = 0;
    let mut rows = Vec::new();
    for (name, mut row) in parse::list(out.stdout_bytes(), root, depth, p.view)? {
        if !readable(&env.rt, &name) {
            hidden += 1;
            continue;
        }
        if let Some(o) = &row.origin
            && !dataset_of(o).is_some_and(|d| readable(&env.rt, &d))
        {
            row.origin = None;
            row.origin_hidden = true;
        }
        rows.push(row);
    }
    Ok(ZfsListResult { rows, hidden })
}

fn snapshots(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: ZfsSnapshotsParams,
) -> Result<ZfsSnapshotsResult, HelperError> {
    let root = p.root.name();
    dataset_check(&env.rt, root, Operation::Read)?;
    let zfs = env.zfs();
    let cmd = argv(args::snapshots_with_guid(zfs.zfs()?, root, p.recursive))?;
    let out = run_on(&zfs, &cmd, "dataset", &root.to_string())?;
    let mut hidden = 0;
    let mut snapshots = Vec::new();
    for s in parse::snapshots_with_guid(out.stdout_bytes(), root, p.recursive)? {
        if p.prefix == Some(SnapshotPrefix::Pre) && !s.name.is_pre() {
            continue;
        }
        if !readable(&env.rt, s.name.dataset()) {
            hidden += 1;
            continue;
        }
        let (shown, unseen): (Vec<_>, Vec<_>) = s.clones.iter().partition(|c| readable(&env.rt, c));
        snapshots.push(SnapshotRow {
            name: s.name,
            userrefs: s.userrefs,
            clones: shown.iter().map(ToString::to_string).collect(),
            clones_hidden: u32::try_from(unseen.len()).unwrap_or(u32::MAX),
            creation: s.creation,
            createtxg: s.createtxg,
            guid: s.guid,
        });
    }
    Ok(ZfsSnapshotsResult { snapshots, hidden })
}

/// `zfs holds` for `snaps`, which must all exist.
fn holds_of(zfs: &Zfs<'_>, snaps: &[SnapshotName]) -> Result<Vec<parse::Hold>, HelperError> {
    let cmd = argv(args::holds(zfs.zfs()?, snaps))?;
    let out = zfs.capture(&cmd)?;
    if let Some(missing) = snaps
        .iter()
        .find(|s| failed_with_exactly(&out, &does_not_exist(&s.to_string())))
    {
        return Err(not_found("snapshot", &missing.to_string()));
    }
    Ok(parse::holds(out.success()?.stdout_bytes(), snaps)?)
}

fn holds(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: ZfsHoldsParams,
) -> Result<Vec<HoldRow>, HelperError> {
    if p.snapshots.is_empty() || p.snapshots.len() > HOLDS_MAX {
        return Err(schema(
            "snapshots",
            format!(
                "{} snapshots; 1..={HOLDS_MAX} are allowed",
                p.snapshots.len()
            ),
        ));
    }
    for s in &p.snapshots {
        dataset_check(&env.rt, s.dataset(), Operation::Read)?;
    }
    Ok(holds_of(&env.zfs(), &p.snapshots)?
        .into_iter()
        .map(|h| HoldRow {
            snapshot: h.snapshot,
            tag: h.tag,
            timestamp: h.timestamp,
        })
        .collect())
}

// ---------------------------------------------------------------------------
// zfs.diff
// ---------------------------------------------------------------------------

/// A `zfs diff` path as the caller may see it: UTF-8, a valid absolute
/// path, at or beneath a policy root, allowed for reading by the path policy
/// for `caller` and outside every floor that hides content (`SnapshotDir`
/// refuses a tenant, the secret floors are write-only). `None` hides the row.
fn diff_visible(rt: &Runtime, raw: &[u8], caller: &Caller) -> Option<String> {
    let abs = NormPath::parse(std::str::from_utf8(raw).ok()?).ok()?;
    let (root, rel) = rt.roots.iter().find_map(|r| {
        is_at_or_beneath(&abs, &r.path).then(|| (r, abs.components()[r.path.depth()..].to_vec()))
    })?;
    let rel = if rel.is_empty() {
        RelPath::root()
    } else {
        RelPath::parse(&rel.join("/")).ok()?
    };
    let c = check_abs(rt, root, abs, &rel, Operation::Read, caller).ok()?;
    (!c.write_only()).then(|| c.target())
}

/// `from` and `to` as listed snapshots of `d`, `from` the older
/// (`createtxg`).
fn diff_pair(
    zfs: &Zfs<'_>,
    d: &DatasetName,
    from: &SnapshotName,
    to: &SnapshotName,
) -> Result<(), HelperError> {
    let cmd = argv(args::snapshots(zfs.zfs()?, d, false))?;
    let out = run_on(zfs, &cmd, "dataset", &d.to_string())?;
    let listed = parse::snapshots(out.stdout_bytes(), d, false)?;
    let txg = |s: &SnapshotName| {
        listed
            .iter()
            .find(|r| r.name == *s)
            .map(|r| r.createtxg)
            .ok_or_else(|| not_found("snapshot", &s.to_string()))
    };
    let (f, t) = (txg(from)?, txg(to)?);
    if f >= t {
        return Err(HelperError::invalid_input(format!(
            "{from} is not older than {to}: `from` must be the earlier snapshot"
        ))
        .with("field", "from"));
    }
    Ok(())
}

fn diff(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: ZfsDiffParams,
) -> Result<ZfsDiffResult, HelperError> {
    let d = p.dataset.name();
    for (field, s) in [("from", &p.from), ("to", &p.to)] {
        if s.dataset() != d {
            return Err(schema(field, format!("{s} is not a snapshot of {d}")));
        }
    }
    if p.from == p.to {
        return Err(schema("to", "`from` and `to` name the same snapshot"));
    }
    let limit = p.limit.unwrap_or(DIFF_LIMIT_DEFAULT);
    if limit == 0 || limit > DIFF_LIMIT_MAX {
        return Err(schema(
            "limit",
            format!("{limit} entries; 1..={DIFF_LIMIT_MAX} are allowed"),
        ));
    }
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    dataset_check(&env.rt, d, Operation::Read)?;
    let caller = Caller::of(&p.role);
    let zfs = env.zfs();
    diff_pair(&zfs, d, &p.from, &p.to)?;
    let cmd = argv(args::diff(zfs.zfs()?, &p.from, &p.to))?;
    let mut entries = Vec::new();
    let mut hidden = 0u64;
    let mut path_bytes = 0usize;
    let mut truncated = false;
    let mut bad: Option<z::OutputError> = None;
    let run = zfs.capture_lines(&cmd, &mut |line| {
        if line.is_empty() {
            return LineFlow::More;
        }
        let row = match parse::diff_row(line) {
            Ok(r) => r,
            Err(e) => {
                bad = Some(e);
                return LineFlow::Enough;
            }
        };
        let path = diff_visible(&env.rt, &row.path, &caller);
        let new_path = match &row.new_path {
            Some(n) => diff_visible(&env.rt, n, &caller).map(Some),
            None => Some(None),
        };
        let (Some(path), Some(new_path)) = (path, new_path) else {
            hidden += 1;
            // Hidden rows are read too: a diff the policy hides almost
            // entirely is bounded like one it shows.
            if hidden >= DIFF_HIDDEN_MAX {
                truncated = true;
                return LineFlow::Enough;
            }
            return LineFlow::More;
        };
        let size = path.len() + new_path.as_ref().map_or(0, String::len);
        if entries.len() >= limit || path_bytes + size > DIFF_PATH_BYTES_MAX {
            truncated = true;
            return LineFlow::Enough;
        }
        path_bytes += size;
        entries.push(DiffEntry {
            change: row.change,
            kind: row.kind,
            path,
            new_path,
            link_delta: row.link_delta,
        });
        LineFlow::More
    })?;
    // A row in a shape the parser does not know fails the whole call: no
    // partial reading becomes an answer.
    if let Some(e) = bad {
        return Err(e.into());
    }
    run.success()?;
    Ok(ZfsDiffResult {
        entries,
        truncated,
        hidden,
    })
}

fn get(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: ZfsGetParams,
) -> Result<BTreeMap<String, PropValue>, HelperError> {
    if p.props.is_empty() || p.props.len() > GET_MAX {
        return Err(schema(
            "props",
            format!("{} properties; 1..={GET_MAX} are allowed", p.props.len()),
        ));
    }
    if p.props.iter().collect::<BTreeSet<_>>().len() != p.props.len() {
        return Err(schema("props", "a property is named twice"));
    }
    let d = p.dataset.name();
    dataset_check(&env.rt, d, Operation::Read)?;
    get_props(&env.zfs(), d, p.props)
}

/// The root a mountpoint lies strictly beneath, and its path relative to
/// that root.
fn root_for<'a>(rt: &'a Runtime, mp: &NormPath) -> Option<(&'a RootFd, Vec<String>)> {
    rt.roots.iter().find_map(|r| {
        (is_at_or_beneath(mp, &r.path) && mp.depth() > r.path.depth())
            .then(|| (r, mp.components()[r.path.depth()..].to_vec()))
    })
}

fn resolve_path(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: ZfsResolvePathParams,
) -> Result<ZfsResolvePathResult, HelperError> {
    let c = super::check_identity(&env.rt, &p)?;
    let target = c.target();
    let (_fd, st) = open_path(c.root, &p.path.rel).map_err(|e| helper_error(e, &target))?;
    let dev = DevId::from_dev_t(st.st_dev);
    let proc = env.proc()?;
    let table = host_table(&proc)?;
    let covered = covered_flags(&table);
    let matches: Vec<(usize, &crate::zfs::mountinfo::MountEntry)> = table
        .iter()
        .enumerate()
        .filter(|(_, m)| m.fs_type == "zfs" && m.dev == dev)
        .collect();
    let sources: BTreeSet<&str> = matches
        .iter()
        .map(|(_, m)| m.source.text.as_str())
        .collect();
    let source = match sources.len() {
        0 => return Ok(ZfsResolvePathResult::default()),
        1 => *sources.iter().next().unwrap_or(&""),
        _ => {
            return Err(HelperError::internal(format!(
                "{target} is on device {dev}, which the mount table names as several datasets"
            )));
        }
    };
    if matches.iter().any(|(_, m)| !m.source.exact) {
        return Err(HelperError::internal("a ZFS mount source is not UTF-8"));
    }
    // A path inside `.zfs/snapshot/<s>` is on that snapshot's automount,
    // whose source is `<ds>@<s>`.
    let (dataset, snapshot) = if source.contains('@') {
        let s = SnapshotName::parse(source).map_err(|e| {
            HelperError::internal(format!("mount source {source:?} is not a snapshot: {e}"))
        })?;
        (Dataset::from(s.dataset().clone()), Some(s))
    } else {
        let ds = Dataset::parse(source).map_err(|e| {
            HelperError::internal(format!("mount source {source:?} is not a dataset: {e}"))
        })?;
        (ds, None)
    };
    identity_dataset_check(&env.rt, dataset.name(), &Caller::of(&p.role))?;
    let mountpoint = matches
        .iter()
        .filter(|(_, m)| m.root.text == "/" && m.mount_point.exact)
        .min_by_key(|(i, _)| covered[*i])
        .map(|(_, m)| m.mount_point.text.clone());
    Ok(ZfsResolvePathResult {
        dataset: Some(dataset),
        snapshot,
        mountpoint,
    })
}

// ---------------------------------------------------------------------------
// zfs.snapshot
// ---------------------------------------------------------------------------

/// `<ds>@pre-<slug>-<YYYYmmddTHHMMSS>` (§11.1), UTC.
pub(crate) fn preop_name(
    d: &DatasetName,
    slug: &crate::proto::types::PreOpSlug,
    secs: u64,
) -> Result<SnapshotName, HelperError> {
    SnapshotName::new(d, &format!("pre-{slug}-{}", compact_utc(secs)))
        .map_err(|e| schema("slug", e.to_string()))
}

/// Whether `d` sets or inherits the node's TTL property `ttl` (any source
/// but `-`). A failed read answers `false`, so the snapshot is stamped: a
/// policy TTL is safer than a snapshot whose expiry nobody chose, and the
/// read never fails the snapshot.
fn dataset_has_ttl(zfs: &Zfs<'_>, d: &DatasetName, ttl: &TtlProperty) -> bool {
    get_one(zfs, d, PropName::User(ttl.prop().clone())).is_ok_and(|v| v.source != "-")
}

fn snapshot(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsSnapshotParams,
) -> Result<ZfsSnapshotResult, HelperError> {
    let d = p.dataset.name();
    dataset_check_for(&env.rt, d, Operation::Snapshot, &Caller::of(&p.role))?;
    let name = preop_name(d, &p.slug, (env.now)())?;
    let _scope = env.rt.locker.scope(ctx, &keys(d, LockMode::Sh))?;
    let zfs = env.zfs();
    // A caller's `ttl` is always stamped, whatever the dataset has. Without
    // one, a TTL property the dataset sets or inherits is the operator's
    // override and the snapshot inherits it; otherwise the snapshot carries
    // its own expiry, from the policy.
    let prop = env.rt.policy.ttl_property();
    let stamp = match &p.ttl {
        Some(ttl) => Some(ttl),
        None => (!dataset_has_ttl(&zfs, d, prop)).then(|| env.rt.policy.pre_snapshot_ttl()),
    }
    .map(|ttl| args::TtlStamp { prop, ttl });
    let cmd = argv(args::snapshot(zfs.zfs()?, &name, stamp))?;
    let out = zfs.capture(&cmd)?;
    if failed_with_exactly(&out, &does_not_exist(&d.to_string())) {
        return Err(not_found("dataset", &d.to_string()));
    }
    if failed_with_exactly(
        &out,
        &format!("cannot create snapshot '{name}': dataset already exists"),
    ) {
        return Err(conflict("exists", format!("{name} already exists")));
    }
    out.success()?;
    if let Some(tag) = &p.hold {
        // The snapshot exists now whatever the hold does: a failed hold
        // keeps its own kind and says so, naming the unheld snapshot.
        if let Err(e) = run_hold(&zfs, &name, tag) {
            return Err(HelperError {
                message: format!("{name} was created but is not held: {}", e.message),
                ..e
            }
            .with("snapshot", name.to_string())
            .with("unheld", true));
        }
    }
    Ok(ZfsSnapshotResult { snapshot: name })
}

// ---------------------------------------------------------------------------
// zfs.hold, zfs.release_hold
// ---------------------------------------------------------------------------

/// `conflict` (`already_held`): `s` already carries a hold tagged `tag`.
fn already_held(s: &SnapshotName, tag: &HoldTag) -> HelperError {
    conflict(
        "already_held",
        format!("{s} already has a hold tagged {:?}", tag.as_str()),
    )
    .with("snapshot", s.to_string())
    .with("tag", tag.as_str())
}

/// `zfs hold -- <tag> <s>`, with zfs's answers for a missing snapshot and a
/// tag it already carries mapped to `not_found` and `conflict`.
fn run_hold(zfs: &Zfs<'_>, s: &SnapshotName, tag: &HoldTag) -> Result<(), HelperError> {
    let out = zfs.capture(&argv(args::hold(zfs.zfs()?, tag, s))?)?;
    let name = s.to_string();
    if failed_with_exactly(&out, &does_not_exist(&name)) {
        return Err(not_found("snapshot", &name));
    }
    if failed_with_exactly(
        &out,
        &format!("cannot hold snapshot '{name}': tag already exists on this dataset"),
    ) {
        return Err(already_held(s, tag));
    }
    out.success()?;
    Ok(())
}

/// Whether `s` carries a hold tagged `tag` (`not_found` when `s` does not
/// exist).
fn has_hold(zfs: &Zfs<'_>, s: &SnapshotName, tag: &HoldTag) -> Result<bool, HelperError> {
    Ok(holds_of(zfs, std::slice::from_ref(s))?
        .into_iter()
        .any(|h| h.snapshot == *s && h.tag == tag.as_str()))
}

fn hold(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsReleaseParams,
) -> Result<Empty, HelperError> {
    let s = &p.snapshot;
    let d = s.dataset();
    dataset_check_for(&env.rt, d, Operation::Snapshot, &Caller::of(&p.role))?;
    let _scope = env.rt.locker.scope(ctx, &keys(d, LockMode::Sh))?;
    let zfs = env.zfs();
    if has_hold(&zfs, s, &p.tag)? {
        return Err(already_held(s, &p.tag));
    }
    run_hold(&zfs, s, &p.tag)?;
    Ok(Empty {})
}

/// `not_found` for a hold tag `s` does not carry.
fn no_such_hold(s: &SnapshotName, tag: &HoldTag) -> HelperError {
    HelperError::new(
        ErrorKind::NotFound,
        format!("{s} has no hold tagged {:?}", tag.as_str()),
    )
    .with("target", s.to_string())
}

fn release_hold(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsReleaseParams,
) -> Result<Empty, HelperError> {
    let s = &p.snapshot;
    let d = s.dataset();
    dataset_check_for(&env.rt, d, Operation::Destroy, &Caller::of(&p.role))?;
    let _scope = env.rt.locker.scope(ctx, &keys(d, LockMode::Ex))?;
    let zfs = env.zfs();
    if !has_hold(&zfs, s, &p.tag)? {
        return Err(no_such_hold(s, &p.tag));
    }
    zfs.run(&argv(args::release(zfs.zfs()?, &p.tag, s))?)?;
    Ok(Empty {})
}

// ---------------------------------------------------------------------------
// zfs.create
// ---------------------------------------------------------------------------

/// Where the new dataset will be mounted, checked against the path policy
/// and walked for symlinks before anything is created.
struct PlannedMount<'a> {
    path: NormPath,
    root: &'a RootFd,
    rel: Vec<String>,
    /// The project directory the mountpoint lies in (§9.3), whose EX key the
    /// create holds.
    project: Option<LockTarget>,
}

/// Check a mountpoint (§11.6): strictly beneath a root, allowed for a
/// mutation by the path policy as `caller` is judged (a tenant needs an
/// `fs.allow_paths` entry, an admin none; a block binds both) and outside
/// the floor, with no symlink and no non-directory on its existing prefix
/// (`zfs` creates the missing part itself, as root, following links), and,
/// when it exists, an empty directory: a mount over a non-empty one hides
/// what is there (`conflict`, `mountpoint_not_empty`, `data.path`).
fn plan_mount<'a>(
    rt: &'a Runtime,
    mp: &str,
    caller: &Caller,
) -> Result<PlannedMount<'a>, HelperError> {
    let path = NormPath::parse(mp).map_err(|e| schema("mountpoint", e.to_string()))?;
    let (root, rel) = root_for(rt, &path).ok_or_else(|| {
        denied(
            "allow_paths",
            mp,
            format!("{mp} is not beneath a policy root"),
        )
    })?;
    let comps: Vec<&str> = rel.iter().map(String::as_str).collect();
    let rel_path =
        RelPath::parse(&comps.join("/")).map_err(|e| schema("mountpoint", e.to_string()))?;
    let project = check_abs(rt, root, path.clone(), &rel_path, Operation::Mutate, caller)?.project;
    for i in 1..=comps.len() {
        let prefix = comps[..i].join("/");
        match open_beneath(root.fd.as_fd(), &prefix, PATH_NOFOLLOW, "mountpoint") {
            Ok(fd) => {
                let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, mp))?;
                match kind_of(st.st_mode) {
                    Kind::Dir if i == comps.len() => refuse_non_empty(root, &prefix, mp)?,
                    Kind::Dir => {}
                    Kind::Symlink => return Err(helper_error(FsOpError::Symlink, mp)),
                    found => {
                        return Err(helper_error(
                            FsOpError::WrongKind {
                                what: "mountpoint component",
                                expected: "directory",
                                found,
                            },
                            mp,
                        ));
                    }
                }
            }
            Err(FsOpError::NotFound { .. }) => break,
            Err(e) => return Err(helper_error(e, mp)),
        }
    }
    Ok(PlannedMount {
        path,
        root,
        rel,
        project,
    })
}

/// `conflict` (`mountpoint_not_empty`) when the directory at `rel` beneath
/// `root` holds any entry.
fn refuse_non_empty(root: &RootFd, rel: &str, mp: &str) -> Result<(), HelperError> {
    let dir = open_beneath(root.fd.as_fd(), rel, DIR_RDONLY, "mountpoint")
        .map_err(|e| helper_error(e, mp))?;
    if read_entries(dir.as_fd(), 0)
        .map_err(|e| helper_error(e, mp))?
        .more
    {
        return Err(conflict(
            "mountpoint_not_empty",
            format!("{mp} is a directory that is not empty; a mount would hide what is in it"),
        )
        .with("path", mp));
    }
    Ok(())
}

/// The mountpoint a create of `d` under `parent` will have, planned: the
/// parent must be a filesystem; the mountpoint is `explicit`, or the one
/// `d` inherits; `None` when it would not be mounted.
fn target_mount<'a>(
    rt: &'a Runtime,
    zfs: &Zfs<'_>,
    parent: &DatasetName,
    d: &DatasetName,
    explicit: Option<&crate::proto::zfs_ops::MountpointPath>,
    caller: &Caller,
) -> Result<Option<PlannedMount<'a>>, HelperError> {
    let parent_props = get_props(
        zfs,
        parent,
        vec![
            PropName::Native(ReadProp::Type),
            PropName::Native(ReadProp::Mountpoint),
        ],
    )?;
    if parent_props.get("type").map(|v| v.value.as_str()) != Some("filesystem") {
        return Err(conflict(
            "kind",
            format!("{parent} is not a filesystem; a dataset cannot be created under it"),
        ));
    }
    let mp = match explicit {
        Some(m) => Some(m.as_str().to_string()),
        None => inherited_mountpoint(&parent_props, d),
    };
    mp.as_deref().map(|m| plan_mount(rt, m, caller)).transpose()
}

/// The mountpoint a new child of `parent` inherits: the parent's mounted
/// path plus the child's last component; `None` for `none`, `legacy`, or a
/// parent that is not mounted.
fn inherited_mountpoint(
    parent: &BTreeMap<String, PropValue>,
    child: &DatasetName,
) -> Option<String> {
    let mp = &parent.get("mountpoint")?.value;
    if !mp.starts_with('/') {
        return None;
    }
    let last = child.components().last()?;
    Some(if mp == "/" {
        format!("/{last}")
    } else {
        format!("{mp}/{last}")
    })
}

fn create(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsCreateParams,
    caller: &Caller,
) -> Result<ZfsCreateResult, HelperError> {
    let rt = &env.rt;
    let d = p.dataset.name();
    let Some(parent) = d.parent() else {
        return Err(denied(
            "pool_root",
            &d.to_string(),
            "a pool root cannot be created",
        ));
    };
    dataset_check_for(rt, d, Operation::Mutate, caller)?;
    // A create's properties take the caller's rule, as `zfs.set`'s do: an
    // admin's relaxations (H5.5-H5.7) reach a create, behind the approval its
    // tool asks. A mountpoint is given as `mountpoint`, planned there, for
    // every caller.
    let mountpoint_prop = SetProp::Native(SetNative::Mountpoint);
    if p.props.contains_key(&mountpoint_prop) {
        return Err(schema(
            "props",
            "mountpoint is given as the `mountpoint` argument, which is planned beneath a policy \
             root",
        ));
    }
    let ttl = rt.policy.ttl_property();
    for k in p.props.keys() {
        refuse_unsettable(k, d, caller, ttl)?;
    }
    if p.props.len() > CREATE_PROPS_MAX {
        return Err(schema(
            "props",
            format!("at most {CREATE_PROPS_MAX} properties"),
        ));
    }
    // `readonly=on` is set once the dataset is mounted and its mountpoint
    // directory has its owner and mode: a read-only mount takes neither.
    let readonly = SetProp::Native(SetNative::Readonly);
    let read_only_after = p.props.get(&readonly).is_some_and(|v| v == "on");
    // A dataset that is not to be mounted (`canmount` off or noauto) has no
    // mountpoint directory to finish.
    let canmount = SetProp::Native(SetNative::Canmount);
    let mounts = p.props.get(&canmount).is_none_or(|v| v == "on");
    let assigns = p
        .props
        .iter()
        .filter(|(k, _)| !(read_only_after && **k == readonly))
        .map(|(k, v)| {
            PropAssign::new_for(k.clone(), v, caller.kind(), ttl)
                .map_err(|rule| schema("props", format!("{k}: {rule}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let read_only_assign = if read_only_after {
        Some(
            PropAssign::new_for(readonly, "on", caller.kind(), ttl)
                .map_err(|rule| schema("props", format!("readonly: {rule}")))?,
        )
    } else {
        None
    };
    let target = d.to_string();
    if let Some(m) = p.mode {
        validate_mode(m.bits(), true).map_err(|e| helper_error(e, &target))?;
    }
    if let Some(o) = &p.owner {
        rt.accounts
            .resolve_owner(o)
            .map_err(|e| helper_error(e, &target))?;
    }
    if let Some(g) = &p.group {
        rt.accounts
            .resolve_group(g)
            .map_err(|e| helper_error(e, &target))?;
    }

    // EX `D` + SH ancestors, and EX on the project directory the mountpoint
    // lies in (§9.3): the mountpoint may be inherited from the parent, so
    // the keys are recomputed once they are held.
    let zfs = env.zfs();
    let mut compute = || -> Result<KeySet, HelperError> {
        let mut k = keys(d, LockMode::Ex);
        if let Some(project) = target_mount(rt, &zfs, &parent, d, p.mountpoint.as_ref(), caller)?
            .and_then(|m| m.project)
        {
            k.insert(project, LockMode::Ex);
        }
        Ok(k)
    };
    let _scope = rt.locker.scope_rechecked(ctx, &mut compute)?;
    // Planned again under the keys: the emptiness check holds against every
    // writer that takes the project key.
    let plan =
        target_mount(rt, &zfs, &parent, d, p.mountpoint.as_ref(), caller)?.filter(|_| mounts);
    let attrs_asked = p.owner.is_some() || p.group.is_some() || p.mode.is_some();
    if plan.is_none() && attrs_asked {
        return Err(conflict(
            "not_mounted",
            format!("{d} would not be mounted, so its owner and mode cannot be set"),
        ));
    }

    // Under EX `D` nothing else creates `d`; a dataset that exists now is
    // never ours to undo.
    if exists(&zfs, d)? {
        return Err(conflict("exists", format!("{d} already exists")));
    }
    let mp_assign = p.mountpoint.clone().map(MountpointAssign);
    let cmd = argv(args::create(zfs.zfs()?, &assigns, mp_assign.as_ref(), d))?;
    let out = zfs.capture(&cmd)?;
    if failed_with_exactly(
        &out,
        &format!("cannot create '{d}': dataset already exists"),
    ) {
        return Err(conflict("exists", format!("{d} already exists")));
    }
    if failed_with_exactly(&out, &format!("cannot create '{d}': parent does not exist")) {
        return Err(not_found("dataset", &parent.to_string()));
    }
    let mut warnings = Vec::new();
    let mut mount_needed = false;
    if failed_ending_with(&out, CREATED_NOT_SHARED) {
        warnings.push(CreateWarning::NotShared);
    } else if failed_ending_with(&out, CREATED_NOT_MOUNTED) {
        mount_needed = true;
    } else if let Err(e) = out.success() {
        // `zfs create` may fail after the dataset exists: then it is ours,
        // and is undone.
        let e = HelperError::from(e);
        return Err(match exists(&zfs, d) {
            Ok(true) => undo_create(&zfs, d, e),
            Ok(false) => e,
            Err(_) => e.with("undo", "failed"),
        });
    }

    let Some(plan) = plan else {
        set_read_only(&zfs, d, read_only_assign.as_ref()).map_err(|e| undo_create(&zfs, d, e))?;
        return Ok(ZfsCreateResult {
            dataset: p.dataset,
            mountpoint: None,
            after: None,
            warnings,
        });
    };
    let requested = Requested {
        owner: p.owner.as_ref(),
        group: p.group.as_ref(),
        mode: p.mode,
    };
    let finished = if mount_needed {
        mount_created(&zfs, d).and_then(|()| finish_mount(env, d, &plan, &requested))
    } else {
        finish_mount(env, d, &plan, &requested)
    }
    .and_then(|after| {
        set_read_only(&zfs, d, read_only_assign.as_ref())?;
        Ok(after)
    });
    match finished {
        Ok(after) => Ok(ZfsCreateResult {
            dataset: p.dataset,
            mountpoint: Some(plan.path.to_string()),
            after: Some(after),
            warnings,
        }),
        Err(e) => Err(undo_create(&zfs, d, e)),
    }
}

/// Set `readonly=on` on the dataset this create made, once it is finished.
/// The caller undoes the create when this fails.
fn set_read_only(
    zfs: &Zfs<'_>,
    d: &DatasetName,
    assign: Option<&PropAssign>,
) -> Result<(), HelperError> {
    let Some(assign) = assign else {
        return Ok(());
    };
    zfs.run(&argv(args::set(zfs.zfs()?, assign, d))?)?;
    Ok(())
}

/// `zfs create`'s exit-1 line for a dataset it made but could not share.
const CREATED_NOT_SHARED: &str = "filesystem successfully created, but not shared";
/// `zfs create`'s exit-1 line for a dataset it made but could not mount.
const CREATED_NOT_MOUNTED: &str = "filesystem successfully created, but not mounted";

/// Whether `d` exists.
fn exists(zfs: &Zfs<'_>, d: &DatasetName) -> Result<bool, HelperError> {
    match tree_root(zfs, d) {
        Ok(()) => Ok(true),
        Err(e) if e.kind == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// `zfs list -d 0` of `d`: `not_found` when it does not exist.
fn tree_root(zfs: &Zfs<'_>, d: &DatasetName) -> Result<(), HelperError> {
    let cmd = argv(args::list(
        zfs.zfs()?,
        d,
        ListDepth::Exact(crate::proto::zfs_ops::ZfsDepthN::ZERO),
        crate::proto::zfs_ops::ListView::Names,
    ))?;
    run_on(zfs, &cmd, "dataset", &d.to_string()).map(drop)
}

/// `zfs mount` of a dataset `zfs create` made but left unmounted.
fn mount_created(zfs: &Zfs<'_>, d: &DatasetName) -> Result<(), HelperError> {
    zfs.run(&argv(args::mount(zfs.zfs()?, d))?)?;
    Ok(())
}

/// Destroy the dataset this call created (it has no children or
/// snapshots), keeping `e` as the answer.
fn undo_create(zfs: &Zfs<'_>, d: &DatasetName, e: HelperError) -> HelperError {
    let undo = || -> Result<(), HelperError> {
        zfs.run_irreversible(&argv(args::destroy_created(zfs.zfs()?, d))?)?;
        Ok(())
    };
    if undo().is_ok() {
        e
    } else {
        e.with("undo", "failed")
    }
}

/// After `zfs create`: the new dataset must be mounted exactly at the
/// planned path, and the directory reached through the policy root must be
/// that mount; then `fchown` and `fchmod` it with the §7.3 directory
/// defaults (its parent directory as parent).
fn finish_mount(
    env: &ZfsEnv,
    d: &DatasetName,
    plan: &PlannedMount<'_>,
    requested: &Requested<'_>,
) -> Result<crate::proto::types::Stat, HelperError> {
    let rt = &env.rt;
    let mp = plan.path.to_string();
    let table = host_table(&env.proc()?)?;
    let ds = d.to_string();
    let mount = table
        .iter()
        .find(|m| m.is_zfs_of(&ds) && m.mount_point.exact && m.mount_point.text == mp)
        .ok_or_else(|| {
            conflict(
                "mountpoint",
                format!("{d} is not mounted at {mp} after it was created"),
            )
        })?;
    let rel = plan.rel.join("/");
    let parent_rel = plan.rel[..plan.rel.len() - 1].join("/");
    let parent: OwnedFd = open_beneath(
        plan.root.fd.as_fd(),
        if parent_rel.is_empty() {
            "."
        } else {
            &parent_rel
        },
        DIR_RDONLY,
        "mountpoint parent",
    )
    .map_err(|e| helper_error(e, &mp))?;
    let pst = fstat(parent.as_fd()).map_err(|e| helper_error(e, &mp))?;
    let dir = open_beneath(plan.root.fd.as_fd(), &rel, DIR_RDONLY, "mountpoint")
        .map_err(|e| helper_error(e, &mp))?;
    let st = fstat(dir.as_fd()).map_err(|e| helper_error(e, &mp))?;
    if DevId::from_dev_t(st.st_dev) != mount.dev {
        return Err(conflict(
            "mountpoint",
            format!("{mp} does not resolve to the new dataset's mount"),
        ));
    }
    let attrs = new_object_attrs(
        &pst,
        requested,
        true,
        default_mode_for(pst.st_mode, true),
        &rt.accounts,
    )
    .map_err(|e| helper_error(e, &mp))?;
    rustix::fs::fchown(
        &dir,
        Some(Uid::from_raw(attrs.uid)),
        Some(Gid::from_raw(attrs.gid)),
    )
    .map_err(|e| helper_error(FsOpError::syscall("fchown", e), &mp))?;
    rustix::fs::fchmod(&dir, Mode::from_raw_mode(attrs.mode))
        .map_err(|e| helper_error(FsOpError::syscall("fchmod", e), &mp))?;
    let after = fstat(dir.as_fd()).map_err(|e| helper_error(e, &mp))?;
    Ok(rt.stat(&after))
}

// ---------------------------------------------------------------------------
// zfs.set, zfs.inherit, zfs.share
// ---------------------------------------------------------------------------

/// Refuse a property `caller` may not name ([`SetProp::settable_by`]): for
/// a tenant, `denied` (`reserved_property`) for one in the namespace of the
/// node's TTL property `ttl` ([`TtlProperty::reserves`]), since a short TTL
/// makes the snapshot reaper destroy every `pre-` recovery point (§11.6),
/// and `schema` for an admin-only native property, as for any property the
/// helper cannot set. An admin may name every one (H5.5, H5.6); the tools
/// that reach these ops ask the owner's approval.
fn refuse_unsettable(
    prop: &SetProp,
    d: &DatasetName,
    caller: &Caller,
    ttl: &TtlProperty,
) -> Result<(), HelperError> {
    if prop.settable_by(caller.kind(), ttl) {
        return Ok(());
    }
    if ttl.reserves(prop) {
        return Err(denied(
            "reserved_property",
            &d.to_string(),
            format!(
                "{prop} is in the reserved `{}` namespace, which only an admin's zfs.set or \
                 zfs.inherit changes",
                ttl.namespace()
            ),
        )
        .with("prop", prop.as_str()));
    }
    Err(schema(
        "prop",
        format!("{prop} is not a settable property for this caller"),
    ))
}

/// The new mountpoint a `zfs.set` of `prop=value` on `d` moves `d` to,
/// planned (a policy root's path, empty, [`plan_mount`]); `None` when the
/// value is not a path or is where `d` is set to mount already.
fn set_mount_target<'a>(
    rt: &'a Runtime,
    zfs: &Zfs<'_>,
    d: &DatasetName,
    prop: &SetProp,
    value: &str,
    caller: &Caller,
) -> Result<Option<PlannedMount<'a>>, HelperError> {
    if *prop != SetProp::Native(SetNative::Mountpoint) || !value.starts_with('/') {
        return Ok(None);
    }
    if get_one(zfs, d, prop.read_name())?.value == value {
        return Ok(None);
    }
    plan_mount(rt, value, caller).map(Some)
}

/// The mountpoint a `zfs.inherit mountpoint` of `d` moves `d` to, planned;
/// `None` when `d` inherits it already (nothing moves) or it would not be
/// mounted. A pool root's inherited mountpoint is `/<pool>`.
fn inherit_mount_target<'a>(
    rt: &'a Runtime,
    zfs: &Zfs<'_>,
    d: &DatasetName,
    prop: &SetProp,
    caller: &Caller,
) -> Result<Option<PlannedMount<'a>>, HelperError> {
    if *prop != SetProp::Native(SetNative::Mountpoint) {
        return Ok(None);
    }
    let current = get_one(zfs, d, prop.read_name())?;
    if current.source == "default" || current.source.starts_with("inherited") {
        return Ok(None);
    }
    match d.parent() {
        Some(parent) => target_mount(rt, zfs, &parent, d, None, caller),
        None => plan_mount(rt, &format!("/{d}"), caller).map(Some),
    }
}

fn set(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsSetParams,
    caller: &Caller,
) -> Result<PropChangeResult, HelperError> {
    let d = p.dataset.name();
    dataset_check_for(&env.rt, d, Operation::Mutate, caller)?;
    let ttl = env.rt.policy.ttl_property();
    refuse_unsettable(&p.prop, d, caller, ttl)?;
    let assign = PropAssign::new_for(p.prop.clone(), &p.value, caller.kind(), ttl)
        .map_err(|rule| schema("value", format!("{}: {rule}", p.prop)))?;
    let zfs = env.zfs();
    // An inheritable property reaches every child that inherits it.
    if changes_mount(&p.prop) {
        refuse_helper_mounts(env, &zfs, &tree(&zfs, d)?)?;
    }
    let mut k = keys(d, LockMode::Ex);
    if let Some(project) =
        set_mount_target(&env.rt, &zfs, d, &p.prop, &p.value, caller)?.and_then(|m| m.project)
    {
        k.insert(project, LockMode::Ex);
    }
    let _scope = env.rt.locker.scope(ctx, &k)?;
    // Planned again under the keys: the emptiness check holds against every
    // writer that takes the project key.
    set_mount_target(&env.rt, &zfs, d, &p.prop, &p.value, caller)?;
    let before = get_one(&zfs, d, p.prop.read_name())?;
    zfs.run(&argv(args::set(zfs.zfs()?, &assign, d))?)?;
    let after = get_one(&zfs, d, p.prop.read_name())?;
    Ok(PropChangeResult {
        prop: p.prop,
        before,
        after,
    })
}

fn inherit(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsInheritParams,
    caller: &Caller,
) -> Result<PropChangeResult, HelperError> {
    let d = p.dataset.name();
    dataset_check_for(&env.rt, d, Operation::Mutate, caller)?;
    refuse_unsettable(&p.prop, d, caller, env.rt.policy.ttl_property())?;
    let zfs = env.zfs();
    if changes_mount(&p.prop) {
        refuse_helper_mounts(env, &zfs, &tree(&zfs, d)?)?;
    }
    let mut k = keys(d, LockMode::Ex);
    if let Some(project) =
        inherit_mount_target(&env.rt, &zfs, d, &p.prop, caller)?.and_then(|m| m.project)
    {
        k.insert(project, LockMode::Ex);
    }
    let _scope = env.rt.locker.scope(ctx, &k)?;
    inherit_mount_target(&env.rt, &zfs, d, &p.prop, caller)?;
    let before = get_one(&zfs, d, p.prop.read_name())?;
    zfs.run(&argv(args::inherit(zfs.zfs()?, &p.prop, d))?)?;
    let after = get_one(&zfs, d, p.prop.read_name())?;
    Ok(PropChangeResult {
        prop: p.prop,
        before,
        after,
    })
}

fn sharenfs(zfs: &Zfs<'_>, d: &DatasetName) -> Result<String, HelperError> {
    Ok(get_one(zfs, d, PropName::Native(ReadProp::Sharenfs))?.value)
}

fn share(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: DatasetParams,
) -> Result<ZfsShareResult, HelperError> {
    let d = p.dataset.name();
    dataset_check_for(&env.rt, d, Operation::Mutate, &Caller::of(&p.role))?;
    let _scope = env.rt.locker.scope(ctx, &keys(d, LockMode::Ex))?;
    let zfs = env.zfs();
    let value = sharenfs(&zfs, d)?;
    if value == "off" {
        return Err(conflict(
            "sharenfs_off",
            format!("{d} has sharenfs=off; there is nothing to share"),
        ));
    }
    zfs.run(&argv(args::share(zfs.zfs()?, d))?)?;
    Ok(ZfsShareResult { sharenfs: value })
}

// ---------------------------------------------------------------------------
// zfs.rollback, zfs.destroy_snapshot
// ---------------------------------------------------------------------------

pub(crate) fn topology<'a>(env: &'a ZfsEnv, proc: &'a ProcRoot) -> ZfsTopology<'a> {
    ZfsTopology {
        zfs: env.zfs(),
        roots: &env.rt.roots,
        proc,
        project_dirs_max: env.project_dirs_max,
    }
}

fn names(v: &[&SnapshotName]) -> Value {
    Value::from(v.iter().map(ToString::to_string).collect::<Vec<_>>())
}

/// Whether `caller` is held to `pre-*` snapshots in a rollback or a
/// snapshot destroy: a tenant is (H5.8, H5.9); an admin may name any
/// snapshot, behind the approval its tools ask.
fn pre_only(caller: &Caller) -> bool {
    match caller.kind() {
        CallerKind::Tenant => true,
        CallerKind::Admin => false,
    }
}

fn rollback(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsRollbackParams,
    caller: &Caller,
) -> Result<ZfsRollbackResult, HelperError> {
    let target = &p.snapshot;
    if pre_only(caller) && !target.is_pre() {
        return Err(schema(
            "snapshot",
            "only a pre-* snapshot can be rolled back to",
        ));
    }
    let d = target.dataset();
    let asked: BTreeSet<&SnapshotName> = p.destroy_later.iter().collect();
    if asked.len() != p.destroy_later.len() {
        return Err(schema("destroy_later", "a snapshot is listed twice"));
    }
    if let Some(other) = asked.iter().find(|s| s.dataset() != d) {
        return Err(schema(
            "destroy_later",
            format!("{other} is not a snapshot of {d}"),
        ));
    }
    dataset_check_for(&env.rt, d, Operation::Destroy, caller)?;
    refuse_helper_mounts(env, &env.zfs(), std::slice::from_ref(d))?;
    let proc = env.proc()?;
    let topo = topology(env, &proc);
    let _scope = env.rt.locker.scope_rollback(ctx, &topo, d)?;

    let zfs = env.zfs();
    let cmd = argv(args::snapshots(zfs.zfs()?, d, false))?;
    let out = run_on(&zfs, &cmd, "dataset", &d.to_string())?;
    let rows = parse::snapshots(out.stdout_bytes(), d, false)?;
    let at = rows
        .iter()
        .find(|r| r.name == *target)
        .ok_or_else(|| not_found("snapshot", &target.to_string()))?;
    let later: Vec<&parse::SnapRow> = rows.iter().filter(|r| r.createtxg > at.createtxg).collect();
    let later_names: BTreeSet<&SnapshotName> = later.iter().map(|r| &r.name).collect();
    if later_names != asked {
        let listed: Vec<&SnapshotName> = later_names.iter().copied().collect();
        return Err(conflict(
            "later_snapshots",
            format!(
                "{d} has {} snapshot(s) newer than {target}; destroy_later must list exactly them",
                later.len()
            ),
        )
        .with("later", names(&listed)));
    }
    for r in &later {
        if pre_only(caller) && !r.name.is_pre() {
            return Err(conflict(
                "later_not_pre",
                format!("{} is not a pre-* snapshot", r.name),
            )
            .with("snapshot", r.name.to_string()));
        }
        if r.userrefs > 0 {
            return Err(conflict("held", format!("{} has holds", r.name))
                .with("snapshot", r.name.to_string()));
        }
        if !r.clones.is_empty() {
            return Err(conflict("cloned", format!("{} has clones", r.name))
                .with("snapshot", r.name.to_string()));
        }
    }
    let destroy_later = !later.is_empty();
    if destroy_later {
        // `rollback -r` destroys newer bookmarks too, which a SnapshotName
        // cannot list: refuse rather than destroy them silently.
        let out = zfs.run(&argv(args::bookmarks(zfs.zfs()?, d))?)?;
        let newer: Vec<String> = parse::bookmarks(out.stdout_bytes(), d)?
            .into_iter()
            .filter(|(_, txg)| *txg > at.createtxg)
            .map(|(n, _)| n)
            .collect();
        if !newer.is_empty() {
            return Err(conflict(
                "later_bookmarks",
                format!("{d} has bookmarks newer than {target}, which rollback -r would destroy"),
            )
            .with("bookmarks", Value::from(newer)));
        }
    }
    zfs.run_irreversible(&argv(args::rollback(zfs.zfs()?, target, destroy_later))?)?;
    Ok(ZfsRollbackResult {
        rolled_back_to: target.clone(),
        destroyed: later.iter().map(|r| r.name.clone()).collect(),
    })
}

/// One snapshot's row, or `not_found`.
fn snapshot_row(zfs: &Zfs<'_>, s: &SnapshotName) -> Result<parse::SnapRow, HelperError> {
    let cmd = argv(args::snapshot_row(zfs.zfs()?, s))?;
    let out = run_on(zfs, &cmd, "snapshot", &s.to_string())?;
    let mut rows = parse::snapshots(out.stdout_bytes(), s.dataset(), false)?;
    match (rows.pop(), rows.is_empty()) {
        (Some(r), true) if r.name == *s => Ok(r),
        _ => Err(HelperError::from(z::OutputError::new(
            "zfs list -t snapshot",
            format!("listing {s} did not return exactly it"),
        ))),
    }
}

fn destroy_snapshot(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: SnapshotParams,
    caller: &Caller,
) -> Result<Empty, HelperError> {
    let s = &p.snapshot;
    if pre_only(caller) && !s.is_pre() {
        return Err(schema("snapshot", "only a pre-* snapshot can be destroyed"));
    }
    let d = s.dataset();
    dataset_check_for(&env.rt, d, Operation::Destroy, caller)?;
    let _scope = env.rt.locker.scope(ctx, &keys(d, LockMode::Ex))?;
    let zfs = env.zfs();
    let row = snapshot_row(&zfs, s)?;
    if row.userrefs > 0 {
        return Err(conflict(
            "held",
            format!("{s} has {} hold(s)", row.userrefs),
        ));
    }
    if !row.clones.is_empty() {
        return Err(conflict("cloned", format!("{s} has clones")));
    }
    zfs.run_irreversible(&argv(args::destroy_snapshot(zfs.zfs()?, s))?)?;
    Ok(Empty {})
}

// ---------------------------------------------------------------------------
// The destroy session: zfs.release, zfs.unshare, zfs.unmount, zfs.destroy
// ---------------------------------------------------------------------------

/// A session-only op on `d` (§9.4): the session must hold EX on `d` and SH
/// (or EX) on its ancestors — which a destroy session holds for every
/// dataset of its tree.
pub(crate) fn in_session(ctx: &mut CallContext<'_>, d: &DatasetName) -> Result<(), HelperError> {
    // The target first, so a refusal names the dataset the op acts on
    // rather than its pool.
    Locker::session_only(
        ctx,
        &KeySet::new().with(crate::lock::LockTarget::dataset(d), LockMode::Ex),
    )?;
    Locker::session_only(ctx, &keys(d, LockMode::Ex))
}

fn release(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsReleaseParams,
) -> Result<Empty, HelperError> {
    let s = &p.snapshot;
    let d = s.dataset();
    dataset_check_for(&env.rt, d, Operation::Destroy, &Caller::of(&p.role))?;
    in_session(ctx, d)?;
    let zfs = env.zfs();
    if !has_hold(&zfs, s, &p.tag)? {
        return Err(no_such_hold(s, &p.tag));
    }
    zfs.run(&argv(args::release(zfs.zfs()?, &p.tag, s))?)?;
    Ok(Empty {})
}

fn unshare(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: DatasetParams,
) -> Result<ZfsUnshareResult, HelperError> {
    let d = p.dataset.name();
    dataset_check_for(&env.rt, d, Operation::Destroy, &Caller::of(&p.role))?;
    in_session(ctx, d)?;
    let zfs = env.zfs();
    let previous = sharenfs(&zfs, d)?;
    let out = zfs.capture(&argv(args::unshare(zfs.zfs()?, d))?)?;
    if !failed_with_exactly(&out, &format!("cannot unshare '{d}': not currently shared")) {
        out.success()?;
    }
    Ok(ZfsUnshareResult {
        previous_sharenfs: previous,
    })
}

fn unmount(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: DatasetParams,
) -> Result<Empty, HelperError> {
    let d = p.dataset.name();
    dataset_check_for(&env.rt, d, Operation::Destroy, &Caller::of(&p.role))?;
    in_session(ctx, d)?;
    let zfs = env.zfs();
    refuse_helper_mounts(env, &zfs, &tree(&zfs, d)?)?;
    let out = zfs.capture(&argv(args::unmount(zfs.zfs()?, d))?)?;
    if failed_with_exactly(&out, &does_not_exist(&d.to_string())) {
        return Err(not_found("dataset", &d.to_string()));
    }
    if !failed_with_exactly(
        &out,
        &format!("cannot unmount '{d}': not currently mounted"),
    ) {
        out.success()?;
    }
    Ok(Empty {})
}

fn destroy(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsDestroyParams,
) -> Result<ZfsDestroyResult, HelperError> {
    let d = p.dataset.name();
    if d.depth() < 2 {
        return Err(denied(
            "pool_root",
            &d.to_string(),
            "a pool root is never destroyed",
        ));
    }
    let caller = Caller::of(&p.role);
    dataset_check_for(&env.rt, d, Operation::Destroy, &caller)?;
    let proc = env.proc()?;
    let topo = topology(env, &proc);
    let _scope = if p.dry_run {
        Some(env.rt.locker.scope(ctx, &keys(d, LockMode::Sh))?)
    } else {
        Locker::session_only_destroy(ctx, &topo, d)?;
        None
    };
    let zfs = env.zfs();

    // Every dataset `-r` reaches must be destroyable, hidden ones included.
    let members = tree(&zfs, d)?;
    for m in &members {
        dataset_check_for(&env.rt, m, Operation::Destroy, &caller)?;
    }
    refuse_helper_mounts(env, &zfs, &members)?;
    // A clone outside the tree makes `-r` fail part-way (after destroying
    // snapshots): refuse it up front.
    let cmd = argv(args::snapshots(zfs.zfs()?, d, true))?;
    let out = run_on(&zfs, &cmd, "dataset", &d.to_string())?;
    let snaps = parse::snapshots(out.stdout_bytes(), d, true)?;
    for s in &snaps {
        if let Some(c) = s.clones.iter().find(|c| *c != d && !is_descendant(c, d)) {
            let shown = if readable(&env.rt, c) {
                c.to_string()
            } else {
                "<hidden>".to_string()
            };
            return Err(conflict(
                "clone_outside",
                format!("{} has a clone outside {d} ({shown})", s.name),
            )
            .with("snapshot", s.name.to_string())
            .with("clone", shown));
        }
    }

    if !p.dry_run {
        // `-r` destroys children first and then fails EBUSY on a held
        // snapshot or a mounted dataset, leaving half a tree: refuse both
        // before anything is destroyed (§11.11 releases and unmounts first).
        destroy_preconditions(&proc, &members, &snaps)?;
        // Tripwire: what `-r` would destroy now, under the session, must be
        // exactly what was checked.
        let out = zfs.run(&argv(args::destroy_tree(zfs.zfs()?, d, true))?)?;
        let dry = parse::dry_run(out.stdout_bytes(), d)?;
        tripwire(&dry.would_destroy, &members, &snaps)?;
        zfs.run_irreversible(&argv(args::destroy_tree(zfs.zfs()?, d, false))?)?;
        return Ok(ZfsDestroyResult::default());
    }
    let out = zfs.run(&argv(args::destroy_tree(zfs.zfs()?, d, true))?)?;
    let dry = parse::dry_run(out.stdout_bytes(), d)?;
    let mut hidden = 0u32;
    let would_destroy = dry
        .would_destroy
        .into_iter()
        .filter(|n| {
            let show = dataset_of(n).is_some_and(|ds| readable(&env.rt, &ds));
            hidden += u32::from(!show);
            show
        })
        .collect();
    Ok(ZfsDestroyResult {
        would_destroy: Some(would_destroy),
        reclaim: dry.reclaim,
        hidden: Some(hidden),
    })
}

/// `zfs.destroy_keys`: the [`destroy_keys`](crate::lock::destroy_keys) set a
/// real `zfs.destroy` of `dataset` would require now. A read: it takes no
/// key, and the set is recomputed (and must still be held) at the destroy.
fn destroy_keys(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: DatasetParams,
) -> Result<ZfsDestroyKeysResult, HelperError> {
    let d = p.dataset.name();
    if d.depth() < 2 {
        return Err(denied(
            "pool_root",
            &d.to_string(),
            "a pool root is never destroyed",
        ));
    }
    dataset_check_for(&env.rt, d, Operation::Destroy, &Caller::of(&p.role))?;
    let proc = env.proc()?;
    let topo = topology(env, &proc);
    Ok(ZfsDestroyKeysResult {
        keys: crate::lock::destroy_keys(&topo, d)?.keys().to_wire(),
    })
}

/// Before a real `zfs destroy -r`: no snapshot of the tree is held and no
/// dataset of it (nor a snapshot automount) is mounted on the host.
fn destroy_preconditions(
    proc: &ProcRoot,
    members: &[DatasetName],
    snaps: &[parse::SnapRow],
) -> Result<(), HelperError> {
    if let Some(s) = snaps.iter().find(|s| s.userrefs > 0) {
        return Err(conflict(
            "held",
            format!(
                "{} has {} hold(s); release them before the destroy",
                s.name, s.userrefs
            ),
        )
        .with("snapshot", s.name.to_string()));
    }
    let table = host_table(proc)?;
    for m in members {
        let name = m.to_string();
        let snap_prefix = format!("{name}@");
        if let Some(e) = table.iter().find(|e| {
            e.fs_type == "zfs"
                && e.source.exact
                && (e.source.text == name || e.source.text.starts_with(&snap_prefix))
        }) {
            return Err(conflict(
                "mounted",
                format!(
                    "{} is mounted at {}; unmount it before the destroy",
                    e.source.text, e.mount_point.text
                ),
            )
            .with("dataset", name));
        }
    }
    Ok(())
}

/// Every name `zfs destroy -r -n -v` reports must be a checked member of
/// the tree, one of its listed snapshots, or a bookmark of a member.
///
/// New snapshots of member datasets alone (a snapshot cron firing between
/// the listing and the dry run) are `conflict` (`tree_changed`): the
/// caller re-runs the preflight. Any other unexpected name is `internal`
/// (`tripwire`).
fn tripwire(
    would_destroy: &[String],
    members: &[DatasetName],
    snaps: &[parse::SnapRow],
) -> Result<(), HelperError> {
    let datasets: BTreeSet<String> = members.iter().map(ToString::to_string).collect();
    let snapshots: BTreeSet<String> = snaps.iter().map(|s| s.name.to_string()).collect();
    let unexpected: Vec<&String> = would_destroy
        .iter()
        .filter(|n| {
            !(datasets.contains(*n)
                || snapshots.contains(*n)
                || n.split_once('#')
                    .is_some_and(|(ds, _)| datasets.contains(ds)))
        })
        .collect();
    if unexpected.is_empty() {
        return Ok(());
    }
    let new_snapshots = unexpected.iter().all(|n| {
        n.split_once('@')
            .is_some_and(|(ds, _)| datasets.contains(ds))
    });
    let listed = Value::from(unexpected.iter().map(|n| n.as_str()).collect::<Vec<_>>());
    if new_snapshots {
        return Err(conflict(
            "tree_changed",
            "snapshots appeared in the tree after it was checked; nothing was destroyed",
        )
        .with("snapshots", listed));
    }
    Err(HelperError::internal(format!(
        "zfs destroy -r would destroy {:?}, which was not checked; nothing was destroyed",
        unexpected[0]
    ))
    .with("reason", "tripwire")
    .with("names", listed))
}

// ---------------------------------------------------------------------------
// zfs.rename / zfs.rename_keys
// ---------------------------------------------------------------------------

/// What a rename of `from` to `to` was planned as: the tree it moves, the
/// mountpoint before, and where `to` will be mounted when that changes.
struct RenamePlan<'a> {
    members: Vec<DatasetName>,
    mountpoint_before: Option<String>,
    /// The planned new mountpoint of `to`, when it moves (an inherited
    /// mountpoint under a mounted parent); `None` when it stays where it is
    /// (`local`, `none`, `legacy`) or `to` will not be mounted.
    mount: Option<PlannedMount<'a>>,
}

impl RenamePlan<'_> {
    fn project(&self) -> Option<LockTarget> {
        self.mount.as_ref().and_then(|m| m.project.clone())
    }
}

/// The checks of a rename that need no lock: the caller, the two names,
/// the dataset policy on every dataset of the tree under both names, that
/// `from` exists and `to` and its tree do not, that `to`'s parent exists,
/// and where `to` will be mounted.
fn plan_rename<'a>(
    env: &'a ZfsEnv,
    zfs: &Zfs<'_>,
    from: &DatasetName,
    to: &DatasetName,
    caller: &Caller,
) -> Result<RenamePlan<'a>, HelperError> {
    let rt = &env.rt;
    if caller.kind() == CallerKind::Tenant {
        return Err(denied(
            super::compose::ADMIN_ONLY,
            &from.to_string(),
            "zfs.rename is the admin's",
        ));
    }
    for d in [from, to] {
        if d.depth() < 2 {
            return Err(denied(
                "pool_root",
                &d.to_string(),
                "a pool root is never renamed",
            ));
        }
    }
    if from.pool() != to.pool() {
        return Err(HelperError::invalid_input(format!(
            "{from} and {to} are in different pools; zfs renames within a pool"
        ))
        .with("field", "to"));
    }
    if from == to || is_descendant(to, from) || is_descendant(from, to) {
        return Err(HelperError::invalid_input(format!(
            "{to} is {from} itself, or above or beneath it"
        ))
        .with("field", "to"));
    }
    // The dataset policy for the admin (a tenant was refused above): every
    // block and the floor bind, and no `fs.allow_datasets` entry is needed
    // (the replica under `bulk/backup/syncoid`). The controller asks the
    // owner first: the rename tool is an `always` tool.
    dataset_check_for(rt, from, Operation::Mutate, caller)?;
    dataset_check_for(rt, to, Operation::Mutate, caller)?;
    let members = tree(zfs, from)?;
    for m in &members {
        dataset_check_for(rt, m, Operation::Mutate, caller)?;
        dataset_check_for(
            rt,
            &crate::lock::renamed(m, from, to)?,
            Operation::Mutate,
            caller,
        )?;
    }
    if exists(zfs, to)? {
        return Err(
            conflict("exists", format!("{to} already exists")).with("target", to.to_string())
        );
    }
    let Some(parent) = to.parent() else {
        return Err(HelperError::internal("a non-root dataset has no parent"));
    };
    if !exists(zfs, &parent)? {
        return Err(not_found("dataset", &parent.to_string()));
    }
    refuse_helper_mounts(env, zfs, &members)?;
    let before = get_one(zfs, from, PropName::Native(ReadProp::Mountpoint))?;
    let moves = before.value.starts_with('/') && before.source != "local";
    let mount = if moves {
        target_mount(rt, zfs, &parent, to, None, caller)?
    } else {
        None
    };
    Ok(RenamePlan {
        members,
        mountpoint_before: Some(before.value).filter(|v| v != "-"),
        mount,
    })
}

/// `conflict` (`held`) when the tree is in real use, by the destroy
/// preflight's rule ([`MountHolder::blocks_unmount`]): a process with its
/// cwd, root or executable on a dataset of the tree (the host's unmount
/// would fail busy), a namespace mount of it the host's unmount does not
/// remove (a container's `rprivate` bind: it would keep the old path alive
/// and the container writing there), or an overlay with a directory on it.
/// A walk cut at its bound refuses too, and so does a process that cannot be
/// inspected (the scan's own error, which names it).
///
/// A namespace that only has a propagated copy of the mount (a systemd
/// unit's private namespace, any slave of the host's tree, a peer copy at
/// the same place) does not block: `zfs rename` unmounts the tree in the
/// host's namespace, the kernel propagates that unmount to those copies,
/// and the mount at the new path propagates to them as the new parent's
/// propagation allows. A copy the rule assumes follows but that survives
/// (a locked mount in a less-privileged user namespace, a copy with
/// submounts of its own) stays mounted at the old path in that namespace,
/// on the same filesystem: no data is lost or forked, and
/// `proc.mount_holders` still names it.
///
/// [`MountHolder::blocks_unmount`]: crate::proto::zfs_ops::MountHolder::blocks_unmount
fn refuse_namespace_holders(
    env: &ZfsEnv,
    zfs: &Zfs<'_>,
    from: &DatasetName,
    members: &[DatasetName],
) -> Result<(), HelperError> {
    let anchors: Vec<String> = crate::zfs::topology::mount_props(zfs, members)?
        .into_values()
        .filter(|p| p.canmount != "off" && p.mountpoint.starts_with('/'))
        .map(|p| p.mountpoint)
        .collect();
    let containers = env.containers.containers()?;
    let proc = env.proc()?;
    let held = crate::zfs::holders::scan(
        &proc,
        from,
        &anchors,
        containers.as_deref(),
        crate::zfs::holders::OnRefusal::Fail,
    )
    .map_err(super::scan_error)?;
    if held.truncated {
        return Err(conflict(
            "held",
            format!(
                "the /proc walk was cut at its bound; {from} may be held, so it is not renamed"
            ),
        ));
    }
    let peers = held.host_peers.as_deref();
    let pids: Vec<u32> = held
        .holders
        .iter()
        .filter(|h| h.blocks_unmount(peers))
        .map(|h| h.pid)
        .collect();
    if !pids.is_empty() || !held.overlays.is_empty() {
        return Err(conflict(
            "held",
            format!(
                "{from} is in use by {} process(es) (an open cwd, root or executable on it, or \
                 a mount of it the host's unmount does not remove) and {} overlay(s); stop \
                 them (proc.mount_holders names them) before the rename",
                pids.len(),
                held.overlays.len()
            ),
        )
        .with("pids", pids));
    }
    Ok(())
}

/// `zfs.rename_keys`: the [`rename_keys`](crate::lock::rename_keys) set a
/// real `zfs.rename` of `from` to `to` requires its session to hold, as
/// planned now. A read: it takes no key.
fn rename_keys(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: ZfsRenameParams,
    caller: &Caller,
) -> Result<ZfsDestroyKeysResult, HelperError> {
    let (from, to) = (p.from.name(), p.to.name());
    let zfs = env.zfs();
    let plan = plan_rename(env, &zfs, from, to, caller)?;
    let proc = env.proc()?;
    let topo = topology(env, &proc);
    Ok(ZfsDestroyKeysResult {
        keys: crate::lock::rename_keys(&topo, from, to, plan.project())?
            .keys()
            .to_wire(),
    })
}

/// `zfs.rename`: `zfs rename -- <from> <to>`, in a session holding
/// [`rename_keys`](crate::lock::rename_keys).
fn rename(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ZfsRenameParams,
    caller: &Caller,
) -> Result<ZfsRenameResult, HelperError> {
    let (from, to) = (p.from.name(), p.to.name());
    let zfs = env.zfs();
    let plan = plan_rename(env, &zfs, from, to, caller)?;
    let proc = env.proc()?;
    let topo = topology(env, &proc);
    let keys = crate::lock::rename_keys(&topo, from, to, plan.project())?;
    Locker::session_only(ctx, keys.keys())?;
    // Planned again under the session: what was judged is what is renamed.
    let plan = plan_rename(env, &zfs, from, to, caller)?;
    if !keys
        .keys()
        .covers(crate::lock::rename_keys(&topo, from, to, plan.project())?.keys())
    {
        return Err(conflict(
            "changed",
            format!("the tree of {from} or the place of {to} changed; plan the rename again"),
        ));
    }
    refuse_namespace_holders(env, &zfs, from, &plan.members)?;
    let out = zfs.capture(&argv(args::rename(zfs.zfs()?, from, to))?)?;
    if failed_with_exactly(&out, &does_not_exist(&from.to_string())) {
        return Err(not_found("dataset", &from.to_string()));
    }
    if failed_with_exactly(
        &out,
        &format!("cannot rename to '{to}': dataset already exists"),
    ) {
        return Err(
            conflict("exists", format!("{to} already exists")).with("target", to.to_string())
        );
    }
    out.success()?;
    let after = get_one(&zfs, to, PropName::Native(ReadProp::Mountpoint))?;
    Ok(ZfsRenameResult {
        from: from.to_string(),
        to: to.to_string(),
        mountpoint_before: plan.mountpoint_before,
        mountpoint_after: Some(after.value).filter(|v| v != "-"),
    })
}
