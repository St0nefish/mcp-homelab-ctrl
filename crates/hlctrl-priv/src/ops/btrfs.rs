//! The `btrfs.*` ops (§11.7): the reads `btrfs.filesystems`, `btrfs.usage`,
//! `btrfs.subvolumes`, `btrfs.subvolume_show`, `btrfs.snapshots` and
//! `btrfs.destroy_preflight`; the pre-op `btrfs.snapshot`; and the subvolume
//! mutations `btrfs.subvolume_create`, `btrfs.subvolume_delete` and
//! `btrfs.snapshot_delete`.
//!
//! btrfs is the secondary backend. Every op is a fixed command shape with
//! typed holes:
//!
//! - every path is a [`PathRef`] resolved by the openat2 resolver and given
//!   to `btrfs` as `/proc/self/fd/N` (or `/proc/self/fd/N/<leaf>` for a new
//!   entry), after `--`; a caller's string never reaches argv;
//! - the snapshot's name is composed here
//!   (`pre-<slug>-<UTC YYYYmmddTHHMMSS>`) and is the only new entry, placed
//!   directly inside the `.snapshots` directory the helper opened;
//! - a delete names the subvolume as a leaf of the parent directory fd the
//!   helper opened, after comparing the id `btrfs subvolume show` read from
//!   the subvolume's own fd, and never recurses (`-R` is not representable);
//! - a delete first computes its blockers ([`destroy_check`]) under its own
//!   lock and refuses while there is one: nested subvolumes, the top level,
//!   the default subvolume, a mount of it in any namespace, a mount or
//!   overlay beneath it, a process on it, a project directory, a truncated
//!   scan. No argument waives one;
//! - creating and deleting needs the node policy's `btrfs.subvolumes`
//!   allow-list as well as the `fs` path rules;
//! - listed rows are filtered by policy ([`Operation::Enumerate`]);
//! - output is parsed by [`parse`], which strips nothing from the end of a
//!   row and refuses output it cannot read.

mod parse;
mod scan;

use super::caller::{Caller, CallerKind};
use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{Checked, Runtime, check, denied, helper_error};
use crate::exec::cmd::sealed;
use crate::exec::{
    ArgValue, ArgvError, CaptureLimits, Captured, Cmd, ExecError, Program, ResolvedProgram,
};
use crate::floor::FloorRule;
use crate::fsops::FsOpError;
use crate::fsops::resolve::{
    DIR_RDONLY, PATH_NOFOLLOW, fstat, locate, open_beneath, open_path, stat_name,
};
use crate::fsops::stat::kind_of;
use crate::guard::{Decision, DenySource, Operation, Target};
use crate::lock::KeySet;
use crate::path::NormPath;
use crate::proto::btrfs_ops::{
    BtrfsBlocker, BtrfsDeleteResult, BtrfsDestroyCheck, BtrfsDestroyPreflight,
    BtrfsDestroyPreflightParams, BtrfsFilesystem, BtrfsFilesystems, BtrfsSnapshot,
    BtrfsSnapshotDelete, BtrfsSnapshotDeleteParams, BtrfsSnapshotParams, BtrfsSnapshotResult,
    BtrfsSnapshotRow, BtrfsSnapshots, BtrfsSnapshotsResult, BtrfsSubvolumeCreate,
    BtrfsSubvolumeCreateResult, BtrfsSubvolumeDelete, BtrfsSubvolumeDeleteParams,
    BtrfsSubvolumeInfo, BtrfsSubvolumeParams, BtrfsSubvolumeShow, BtrfsSubvolumeShowParams,
    BtrfsSubvolumes, BtrfsSubvolumesParams, BtrfsSubvolumesResult, BtrfsUsage, BtrfsUsageParams,
    BtrfsUsageResult,
};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::types::{Kind, PathRef, PreOpSlug, RelPath};
use crate::server::Dispatcher;
use crate::zfs::holders::{ContainerLookup, OnRefusal};
use crate::zfs::procfs::ProcRoot;
use parse::{ParseError, Shown};

/// The name of the directory a subvolume keeps its pre-op snapshots in. It
/// must already exist as a real directory (§11.7).
pub const SNAPSHOT_DIR: &str = ".snapshots";

/// The most entries of a `.snapshots` directory one `btrfs.snapshots` reads.
pub const SNAPSHOT_ENTRIES_MAX: usize = 4096;

/// What the btrfs handlers share: the runtime, where `/proc` is, the
/// container seam and the process-walk bound.
pub struct BtrfsEnv {
    pub rt: Arc<Runtime>,
    /// `/proc` in production; a fixture directory in tests.
    pub proc_base: String,
    /// The running containers, to name a namespace that holds a subvolume.
    pub containers: Arc<dyn ContainerLookup>,
    pub max_pids: usize,
}

impl BtrfsEnv {
    /// The production environment: `/proc`, containers from docker, the
    /// holder scan's bound.
    pub fn system(rt: Arc<Runtime>) -> Self {
        Self {
            containers: Arc::new(crate::docker::DockerContainers::new(rt.programs.clone())),
            rt,
            proc_base: "/proc".to_string(),
            max_pids: crate::zfs::holders::MAX_PIDS,
        }
    }

    fn proc(&self) -> Result<ProcRoot, HelperError> {
        ProcRoot::open(&self.proc_base).map_err(|e| helper_error(e, &self.proc_base))
    }
}

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    register_with(d, &Arc::new(BtrfsEnv::system(rt.clone())));
}

/// Register every `btrfs.*` op with `env`.
pub fn register_with(d: &mut Dispatcher, env: &Arc<BtrfsEnv>) {
    let rt = &env.rt;
    let r = rt.clone();
    d.register::<BtrfsFilesystems, _>(move |_ctx, _p| filesystems(&r));
    let r = rt.clone();
    d.register::<BtrfsUsage, _>(move |_ctx, p| usage(&r, &p));
    let r = rt.clone();
    d.register::<BtrfsSubvolumes, _>(move |_ctx, p| subvolumes(&r, &p));
    let r = rt.clone();
    d.register::<BtrfsSubvolumeShow, _>(move |_ctx, p| subvolume_show(&r, &p));
    let r = rt.clone();
    d.register::<BtrfsSnapshot, _>(move |ctx, p| {
        // Refuse before locking when the op cannot run at all.
        r.programs.get(Program::Btrfs)?;
        let keys = snapshot_keys(&r, &p)?;
        let _scope = r.locker.scope(ctx, &keys)?;
        snapshot(&r, &p, unix_now())
    });
    let e = env.clone();
    d.register::<BtrfsSnapshots, _>(move |_ctx, p| snapshots(&e, &p));
    let e = env.clone();
    d.register::<BtrfsDestroyPreflight, _>(move |_ctx, p| destroy_preflight(&e, &p));
    let e = env.clone();
    d.register::<BtrfsSubvolumeCreate, _>(move |ctx, p| {
        e.rt.programs.get(Program::Btrfs)?;
        let keys =
            check(&e.rt, &p.subvolume, Operation::Mutate, &Caller::of(&p.role))?.mutation_keys();
        let _scope = e.rt.locker.scope(ctx, &keys)?;
        subvolume_create(&e, &p)
    });
    let e = env.clone();
    d.register::<BtrfsSubvolumeDelete, _>(move |ctx, p| {
        e.rt.programs.get(Program::Btrfs)?;
        let keys = check(
            &e.rt,
            &p.subvolume,
            Operation::Destroy,
            &Caller::of(&p.role),
        )?
        .mutation_keys();
        let _scope = e.rt.locker.scope(ctx, &keys)?;
        subvolume_delete(&e, &p)
    });
    let e = env.clone();
    d.register::<BtrfsSnapshotDelete, _>(move |ctx, p| {
        e.rt.programs.get(Program::Btrfs)?;
        let keys = snapshot_delete_keys(&e.rt, &p)?;
        let _scope = e.rt.locker.scope(ctx, &keys)?;
        snapshot_delete(&e, &p)
    });
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------------------
// Errors and small helpers
// ---------------------------------------------------------------------------

fn argv(e: ArgvError) -> HelperError {
    ExecError::Argv(e).into()
}

fn unreadable(e: ParseError) -> HelperError {
    HelperError::internal(e.to_string())
}

fn run(cmd: &Cmd<'_>) -> Result<Captured, HelperError> {
    Ok(cmd.capture(&CaptureLimits::default())?)
}

/// `rel` opened as an `O_PATH` fd, and what it is.
fn open_target(c: &Checked<'_>, rel: &RelPath) -> Result<(OwnedFd, Kind), HelperError> {
    let (fd, st) = open_path(c.root, rel).map_err(|e| helper_error(e, &c.target()))?;
    Ok((fd, kind_of(st.st_mode)))
}

/// A directory, or the refusal for what it is instead: a symlink is
/// `denied`, anything else `conflict` (`kind`).
fn require_dir(kind: Kind, what: &'static str, target: &str) -> Result<(), HelperError> {
    match kind {
        Kind::Dir => Ok(()),
        Kind::Symlink => Err(helper_error(FsOpError::Symlink, target)),
        found => Err(helper_error(
            FsOpError::WrongKind {
                what,
                expected: "directory",
                found,
            },
            target,
        )),
    }
}

// ---------------------------------------------------------------------------
// Argv shapes
// ---------------------------------------------------------------------------

/// `$BTRFS filesystem show --raw`.
fn filesystem_show_cmd(prog: &ResolvedProgram) -> Cmd<'_> {
    Cmd::new(prog).lits(&["filesystem", "show", "--raw"])
}

/// `$BTRFS filesystem usage --raw -- <fd:mount>`.
fn usage_cmd<'a>(prog: &'a ResolvedProgram, mount: BorrowedFd<'a>) -> Result<Cmd<'a>, ArgvError> {
    Cmd::new(prog)
        .lits(&["filesystem", "usage", "--raw", "--"])
        .fd_path(mount)
}

/// `$BTRFS subvolume list -- <fd:mount>`: the subvolume `mount` is, its
/// ancestors (paths from the filesystem's top level), every subvolume below it
/// at any depth (paths relative to it) and the filesystem's other subvolumes
/// (top-level paths). `-o` would stop at the direct children and miss a grandchild or the
/// snapshots inside a `.snapshots` subvolume. What is below `mount` is decided
/// by id, with [`parse::descendants`], never by reading the paths.
fn list_cmd<'a>(prog: &'a ResolvedProgram, mount: BorrowedFd<'a>) -> Result<Cmd<'a>, ArgvError> {
    Cmd::new(prog)
        .lits(&["subvolume", "list", "--"])
        .fd_path(mount)
}

/// `$BTRFS subvolume show -- <fd:path>`.
fn show_cmd<'a>(prog: &'a ResolvedProgram, path: BorrowedFd<'a>) -> Result<Cmd<'a>, ArgvError> {
    Cmd::new(prog)
        .lits(&["subvolume", "show", "--"])
        .fd_path(path)
}

/// `$BTRFS subvolume snapshot -r -- <fd:src> <fd:snapdir>/<leaf>`.
fn snapshot_cmd<'a>(
    prog: &'a ResolvedProgram,
    src: BorrowedFd<'a>,
    snapdir: BorrowedFd<'a>,
    leaf: &SnapshotLeaf,
) -> Result<Cmd<'a>, ArgvError> {
    Cmd::new(prog)
        .lits(&["subvolume", "snapshot", "-r", "--"])
        .fd_path(src)?
        .fd_child(snapdir, leaf)
}

/// The one new directory entry a snapshot makes: `pre-<slug>-<timestamp>`,
/// composed here from a validated slug and the clock.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotLeaf(String);

impl SnapshotLeaf {
    fn new(slug: &PreOpSlug, unix_secs: u64) -> Self {
        Self(format!("pre-{slug}-{}", utc_stamp(unix_secs)))
    }
}

impl sealed::Sealed for SnapshotLeaf {}
impl ArgValue for SnapshotLeaf {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Owned(OsString::from(&self.0))
    }
}

/// `YYYYmmddTHHMMSS` in UTC for `unix_secs` (the pre-op name's timestamp,
/// §11.1), by the proleptic-Gregorian day count.
fn utc_stamp(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(i64::MAX / 2);
    let rem = unix_secs % 86_400;
    // days since 1970-01-01 to a civil date (Hinnant's `civil_from_days`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

// ---------------------------------------------------------------------------
// btrfs.filesystems
// ---------------------------------------------------------------------------

/// Every btrfs filesystem the node knows. Takes no path, so there is nothing
/// for the path policy to evaluate. Run as root: unprivileged, the scan finds
/// nothing and exits 0.
pub fn filesystems(rt: &Runtime) -> Result<Vec<BtrfsFilesystem>, HelperError> {
    let prog = rt.programs.get(Program::Btrfs)?;
    let out = run(&filesystem_show_cmd(prog))?.success()?;
    parse::filesystem_show(out.stdout_bytes()).map_err(unreadable)
}

// ---------------------------------------------------------------------------
// btrfs.usage
// ---------------------------------------------------------------------------

/// Whole-filesystem accounting for the filesystem at `mount`. This is not
/// per-subvolume usage, which btrfs cannot report without qgroups.
pub fn usage(rt: &Runtime, p: &BtrfsUsageParams) -> Result<BtrfsUsageResult, HelperError> {
    let prog = rt.programs.get(Program::Btrfs)?;
    let c = check(rt, &p.mount, Operation::Read, &Caller::of(&p.role))?;
    let (fd, kind) = open_target(&c, &p.mount.rel)?;
    require_dir(kind, "the mount", &c.target())?;
    let out = run(&usage_cmd(prog, fd.as_fd()).map_err(argv)?)?.success()?;
    parse::filesystem_usage(out.stdout_bytes()).map_err(unreadable)
}

// ---------------------------------------------------------------------------
// btrfs.subvolume_show
// ---------------------------------------------------------------------------

/// Whether `btrfs subvolume show`'s stderr says the path is simply not a
/// subvolume (as opposed to any other failure).
fn says_not_a_subvolume(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("not a subvolume") || s.contains("not a btrfs subvolume")
}

/// `btrfs subvolume show` on an open directory: `None` when it is not a
/// subvolume.
fn show_fd(prog: &ResolvedProgram, fd: BorrowedFd<'_>) -> Result<Option<Shown>, HelperError> {
    let cap = run(&show_cmd(prog, fd).map_err(argv)?)?;
    if cap.failure().is_some() && says_not_a_subvolume(&cap.stderr().text) {
        return Ok(None);
    }
    let cap = cap.success()?;
    parse::subvolume_show(cap.stdout_bytes())
        .map(Some)
        .map_err(unreadable)
}

/// `btrfs subvolume show` on a directory the caller already opened: its
/// properties, or `None` when it is not a subvolume. The same reading
/// `btrfs.subvolume_show` makes, for `storage.identify`.
pub(crate) fn subvolume_info(
    prog: &ResolvedProgram,
    dir: BorrowedFd<'_>,
) -> Result<Option<BtrfsSubvolumeInfo>, HelperError> {
    Ok(show_fd(prog, dir)?.map(|s| s.info))
}

/// The properties of the subvolume at `path`, or `None` when it is not one.
pub fn subvolume_show(
    rt: &Runtime,
    p: &BtrfsSubvolumeShowParams,
) -> Result<Option<BtrfsSubvolumeInfo>, HelperError> {
    let prog = rt.programs.get(Program::Btrfs)?;
    let (root, target) = match super::check_identity(rt, p) {
        Ok(c) => (c.root, c.target()),
        // A pre-op snapshot lives under `.snapshots`, which the floor refuses
        // a tenant's path ops. Inspecting one is allowed: allow/block and the
        // hard blocks still apply, and only its properties are read. (An
        // admin's read is not floored there, so only a tenant gets here.)
        Err(e) if e.data_str("rule") == Some("snapshot_dir") => {
            let root = rt
                .roots
                .get(&p.path.root)
                .ok_or_else(|| HelperError::internal("root vanished during a check"))?;
            let abs = root
                .abs(&p.path.rel)
                .map_err(|e| helper_error(e, p.path.root.as_str()))?;
            policy_check(rt, &abs, Operation::Read, p.role.kind())?;
            (root, abs.to_string())
        }
        Err(e) => return Err(e),
    };
    let (fd, st) = open_path(root, &p.path.rel).map_err(|e| helper_error(e, &target))?;
    match kind_of(st.st_mode) {
        Kind::Dir => {}
        // A file or device is not a subvolume.
        Kind::Symlink => return Err(helper_error(FsOpError::Symlink, &target)),
        _ => return Ok(None),
    }
    Ok(show_fd(prog, fd.as_fd())?.map(|s| s.info))
}

// ---------------------------------------------------------------------------
// btrfs.subvolumes
// ---------------------------------------------------------------------------

/// The subvolumes below `mount` at any depth, with `rel_path` relative to it.
///
/// `btrfs subvolume list` on a subvolume root prints the subvolumes below it
/// with paths relative to it, which is the answer as it stands. Joined to the
/// mount, each path is what the policy sees: a row the policy refuses is
/// dropped and counted in `hidden`. `mount` must be a subvolume root, which a
/// mount point always is (`btrfs subvolume show` checks it).
pub fn subvolumes(
    rt: &Runtime,
    p: &BtrfsSubvolumesParams,
) -> Result<BtrfsSubvolumesResult, HelperError> {
    let prog = rt.programs.get(Program::Btrfs)?;
    let c = check(rt, &p.mount, Operation::Read, &Caller::of(&p.role))?;
    let target = c.target();
    let (fd, kind) = open_target(&c, &p.mount.rel)?;
    require_dir(kind, "the mount", &target)?;

    let (_, id) = show_subvolume(prog, fd.as_fd(), &target).map_err(|e| {
        if e.data_str("reason") == Some("not_a_subvolume") {
            helper_error(
                FsOpError::WrongKind {
                    what: "the mount",
                    expected: "subvolume root",
                    found: Kind::Dir,
                },
                &target,
            )
        } else {
            e
        }
    })?;
    let out = run(&list_cmd(prog, fd.as_fd()).map_err(argv)?)?.success()?;
    let (listed, skipped) = parse::subvolume_list(out.stdout_bytes()).map_err(unreadable)?;

    let mut result = BtrfsSubvolumesResult {
        unreadable: u32::try_from(skipped).unwrap_or(u32::MAX),
        ..BtrfsSubvolumesResult::default()
    };
    for row in parse::descendants(&listed, id) {
        let tail = row.path.as_str();
        if visible(rt, &c, &p.mount, tail, p.role.kind()) {
            result
                .subvolumes
                .push(parse::to_subvolume(row, tail.to_string()));
        } else {
            result.hidden = result.hidden.saturating_add(1);
        }
    }
    Ok(result)
}

/// Whether the policy lets `<mount>/<tail>` appear in `caller`'s listing. A name the
/// path grammar refuses is hidden: nothing is concluded from it.
///
/// Only the path rules ([`policy_check`]) apply,
/// not the `snapshot_dir` floor: a listing is names and ids, and listing the
/// snapshots in `.snapshots` is what `btrfs.subvolumes` is for. The floor
/// stays on every path an op opens.
fn visible(rt: &Runtime, c: &Checked<'_>, mount: &PathRef, tail: &str, caller: CallerKind) -> bool {
    let Ok(rel) = mount.rel.join_rel(tail) else {
        return false;
    };
    let Ok(abs) = c.root.abs(&rel) else {
        return false;
    };
    policy_check(rt, &abs, Operation::Enumerate, caller).is_ok()
}

/// The path rules as `caller` is judged by them ([`super::path_decision`]:
/// for a tenant `allow_paths` minus `block_paths` with the closed
/// fallthrough, §5.3; for an admin every block, no allow entry needed) and
/// the hard blocks, for a path this op derives from one it already checked.
/// The floor is not applied; see [`visible`] and [`snapshot`].
fn policy_check(
    rt: &Runtime,
    abs: &NormPath,
    op: Operation,
    caller: CallerKind,
) -> Result<(), HelperError> {
    match super::path_decision(rt, abs, op, caller) {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => {
            let rule = match (reason.source, reason.pattern.as_deref()) {
                (DenySource::Hardcoded, Some(pattern)) => FloorRule::for_hard_block(pattern).id(),
                (DenySource::Hardcoded, None) => "hard_block",
                (DenySource::Block, _) => "block_paths",
                (DenySource::NotAllowed, _) => "allow_paths",
            };
            Err(denied(rule, &abs.to_string(), reason.to_string()))
        }
    }
}

// ---------------------------------------------------------------------------
// btrfs.snapshot
// ---------------------------------------------------------------------------

/// The §9.3 keys of a snapshot: EX on the project the subvolume lies in, none
/// outside a projects root. The handler takes them with the lock scope (or
/// runs inside a session that holds them).
pub fn snapshot_keys(rt: &Runtime, p: &BtrfsSnapshotParams) -> Result<KeySet, HelperError> {
    Ok(check(rt, &p.subvolume, Operation::Snapshot, &Caller::of(&p.role))?.mutation_keys())
}

/// A read-only snapshot of the subvolume at `p.subvolume`, named
/// `pre-<slug>-<UTC timestamp of unix_secs>`, in its `.snapshots` directory.
///
/// The caller holds the [`snapshot_keys`]. The source and the new path must
/// both be allowed for snapshot; `.snapshots` must exist as a real directory
/// (not a symlink) and the name must not exist; the helper creates nothing
/// else. btrfs itself refuses a source that is not a subvolume.
pub fn snapshot(
    rt: &Runtime,
    p: &BtrfsSnapshotParams,
    unix_secs: u64,
) -> Result<BtrfsSnapshotResult, HelperError> {
    let prog = rt.programs.get(Program::Btrfs)?;
    let c = check(rt, &p.subvolume, Operation::Snapshot, &Caller::of(&p.role))?;
    let target = c.target();
    let (src, kind) = open_target(&c, &p.subvolume.rel)?;
    require_dir(kind, "the subvolume", &target)?;

    let leaf = SnapshotLeaf::new(&p.slug, unix_secs);
    let internal = |e: crate::proto::types::NameError| HelperError::internal(e.to_string());
    let dir_rel = p.subvolume.rel.join(SNAPSHOT_DIR).map_err(internal)?;
    let snap_rel = dir_rel.join(&leaf.0).map_err(internal)?;

    // The new path is itself a snapshot target: it must be allowed, and not
    // blocked, whatever the source's rule says. The `snapshot_dir` floor is
    // not applied to it: this op is what writes `.snapshots`, at a name it
    // composed, and the floor already refused a *source* inside one.
    let snap_abs = c
        .root
        .abs(&snap_rel)
        .map_err(|e| helper_error(e, &target))?;
    policy_check(rt, &snap_abs, Operation::Snapshot, p.role.kind())?;
    let dest_target = snap_abs.to_string();

    // Without `O_DIRECTORY`, so a symlink or a file is seen for what it is
    // (`denied` / `conflict`) instead of as `ENOTDIR`.
    let snapdir = open_beneath(
        c.root.fd.as_fd(),
        dir_rel.as_str(),
        PATH_NOFOLLOW,
        "snapshot directory",
    )
    .map_err(|e| helper_error(e, &dest_target))?;
    let st = fstat(snapdir.as_fd()).map_err(|e| helper_error(e, &dest_target))?;
    require_dir(kind_of(st.st_mode), "the snapshot directory", &dest_target)?;
    if stat_name(snapdir.as_fd(), &leaf.0)
        .map_err(|e| helper_error(e, &dest_target))?
        .is_some()
    {
        return Err(helper_error(
            FsOpError::Exists { what: "snapshot" },
            &dest_target,
        ));
    }

    let cmd = snapshot_cmd(prog, src.as_fd(), snapdir.as_fd(), &leaf).map_err(argv)?;
    run(&cmd)?.success()?;

    // The snapshot exists now; failing to describe it must not read as a
    // failure to take it.
    let after = open_path(c.root, &snap_rel)
        .ok()
        .map(|(_fd, st)| rt.stat(&st));
    Ok(BtrfsSnapshotResult {
        snapshot: PathRef {
            root: p.subvolume.root.clone(),
            rel: snap_rel,
        },
        before: None,
        after,
    })
}

// ---------------------------------------------------------------------------
// Shared by the subvolume ops
// ---------------------------------------------------------------------------

/// One new directory entry: a single path component the caller's `PathRef`
/// already validated.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Leaf(String);

impl sealed::Sealed for Leaf {}
impl ArgValue for Leaf {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Owned(OsString::from(&self.0))
    }
}

/// `$BTRFS subvolume create -- <fd:parent>/<leaf>`. Never `-p`: the parent
/// must exist.
fn create_cmd<'a>(
    prog: &'a ResolvedProgram,
    parent: BorrowedFd<'a>,
    leaf: &Leaf,
) -> Result<Cmd<'a>, ArgvError> {
    Cmd::new(prog)
        .lits(&["subvolume", "create", "--"])
        .fd_child(parent, leaf)
}

/// `$BTRFS subvolume get-default <fd:path>`. No `--`: btrfs-progs' `get-default`
/// does not parse options, so it takes `--` as the path. The operand is always
/// `/proc/self/fd/N`, which can never begin with a dash.
fn get_default_cmd<'a>(
    prog: &'a ResolvedProgram,
    path: BorrowedFd<'a>,
) -> Result<Cmd<'a>, ArgvError> {
    Cmd::new(prog)
        .lits(&["subvolume", "get-default"])
        .fd_path(path)
}

/// `$BTRFS subvolume delete --commit-after -- <fd:parent>/<leaf>`. The parent is
/// pinned by the fd and the leaf is one validated component; btrfs refuses a
/// leaf that is not a subvolume root. `--subvolid` is not used: btrfs-progs
/// wants its path operand to be a subvolume root (a plain parent such as
/// `.snapshots` fails with "Not a Btrfs subvolume"), and the subvolume being
/// deleted cannot be that anchor (the delete succeeds, then the commit fails
/// on the vanished path). The id the checks read is compared before the
/// delete, under the project lock. `-R` (recursive) has no builder.
fn delete_cmd<'a>(
    prog: &'a ResolvedProgram,
    parent: BorrowedFd<'a>,
    leaf: &Leaf,
) -> Result<Cmd<'a>, ArgvError> {
    Cmd::new(prog)
        .lits(&["subvolume", "delete", "--commit-after", "--"])
        .fd_child(parent, leaf)
}

fn conflict(reason: &str, target: &str, message: impl Into<String>) -> HelperError {
    HelperError::new(ErrorKind::Conflict, message)
        .with("reason", reason)
        .with("target", target)
}

/// The node policy's `btrfs.subvolumes` allow-list admits `op` on `abs`.
fn btrfs_allowed(rt: &Runtime, abs: &NormPath, op: Operation) -> Result<(), HelperError> {
    let target = abs.to_string();
    let Some(rules) = rt.policy.btrfs_subvolumes() else {
        return Err(denied(
            "btrfs_subvolumes",
            &target,
            "the node policy has no `btrfs` section: btrfs subvolumes are not created or \
             deleted on this node",
        ));
    };
    match rules.evaluate_closed(Target::Path(abs), op) {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => Err(denied(
            "btrfs_subvolumes",
            &target,
            format!("{abs} is not in the node policy's btrfs.subvolumes ({reason})"),
        )),
    }
}

/// `show_fd`, refusing what is not a subvolume (`conflict`,
/// `not_a_subvolume`) and a block without an id.
fn show_subvolume(
    prog: &ResolvedProgram,
    fd: BorrowedFd<'_>,
    target: &str,
) -> Result<(Shown, u64), HelperError> {
    let shown = show_fd(prog, fd)?.ok_or_else(|| {
        conflict(
            "not_a_subvolume",
            target,
            format!("{target} is not a btrfs subvolume"),
        )
    })?;
    let id = shown.info.subvolume_id.ok_or_else(|| {
        HelperError::internal(format!(
            "btrfs subvolume show printed no Subvolume ID for {target}"
        ))
    })?;
    Ok((shown, id))
}

fn is_read_only(info: &BtrfsSubvolumeInfo) -> bool {
    info.flags
        .as_deref()
        .is_some_and(|f| f.split([',', ' ']).any(|t| t == "readonly"))
}

/// The subvolume to check, as the delete ops opened it.
struct Subject<'a> {
    fd: BorrowedFd<'a>,
    st: &'a rustix::fs::Stat,
    shown: &'a Shown,
    id: u64,
    abs: &'a NormPath,
}

/// The blockers of deleting `s` ([`BtrfsDestroyCheck`]), `denial` (the
/// policy's refusal, for the preflight) first. The delete ops refuse while
/// any is found; the preflight reports them. A process that cannot be
/// inspected fails the check, unless `on_refusal` has it reported in
/// `uninspected`: the delete ops never do.
fn destroy_check(
    env: &BtrfsEnv,
    prog: &ResolvedProgram,
    s: &Subject<'_>,
    project_dir: Option<String>,
    denial: Option<BtrfsBlocker>,
    on_refusal: OnRefusal,
) -> Result<BtrfsDestroyCheck, HelperError> {
    let target = s.abs.to_string();
    let mut blockers: Vec<BtrfsBlocker> = denial.into_iter().collect();
    if s.id == TOP_LEVEL_ID {
        blockers.push(BtrfsBlocker::TopLevel);
    }
    let out = run(&get_default_cmd(prog, s.fd).map_err(argv)?)?.success()?;
    if parse::default_id(out.stdout_bytes()).map_err(unreadable)? == s.id {
        blockers.push(BtrfsBlocker::DefaultSubvolume);
    }

    // Every subvolume below it, from the filesystem-wide listing.
    let out = run(&list_cmd(prog, s.fd).map_err(argv)?)?.success()?;
    let (listed, skipped) = parse::subvolume_list(out.stdout_bytes()).map_err(unreadable)?;
    if skipped > 0 {
        // A row whose path cannot be read may be below it.
        return Err(HelperError::internal(format!(
            "btrfs subvolume list printed {skipped} row(s) that are not UTF-8; cannot tell \
             whether {target} has nested subvolumes"
        )));
    }
    let top = s.shown.fs_path.as_str();
    let mut snapshots = Vec::new();
    // By id: the listing also holds this subvolume and its ancestors.
    for row in parse::descendants(&listed, s.id) {
        let tail = row.path.as_str();
        if let Some(leaf) = tail.strip_prefix(".snapshots/")
            && !leaf.contains('/')
        {
            snapshots.push(leaf.to_string());
        }
        blockers.push(BtrfsBlocker::NestedSubvolume {
            path: tail.to_string(),
            subvolume_id: row.id,
        });
    }
    if let Some(project) = project_dir {
        blockers.push(BtrfsBlocker::ProjectDirectory { project });
    }

    // Mounts: the filesystem is the one the path is reached through.
    let proc = env.proc()?;
    let scan_err = super::scan_error;
    let table = crate::zfs::holders::read_table(&proc, "self/mountinfo")
        .map_err(scan_err)?
        .ok_or_else(|| HelperError::internal("the helper's mountinfo is unreadable"))?;
    let abs = s.abs.to_string();
    let via = scan::containing_mount(&table, &abs)
        .filter(|m| m.fs_type == "btrfs")
        .ok_or_else(|| {
            conflict(
                "not_btrfs",
                &target,
                format!("{target} is not reached through a btrfs mount"),
            )
        })?;
    let fs_root = format!("/{top}");
    let t = scan::Target {
        fs_dev: via.dev,
        fs_root: &fs_root,
        abs: &abs,
        st_dev: s.st.st_dev,
    };
    blockers.extend(scan::host_blockers(&table, &t));
    let containers = env.containers.containers()?;
    let (held, uninspected) =
        scan::process_blockers(&proc, &t, containers.as_deref(), on_refusal, env.max_pids)
            .map_err(scan_err)?;
    blockers.extend(held);
    snapshots.sort();
    Ok(BtrfsDestroyCheck {
        subvolume_id: s.id,
        uuid: s.shown.info.uuid.clone(),
        fs_path: s.shown.fs_path.clone(),
        snapshots,
        containers_known: containers.is_some(),
        blockers,
        uninspected,
    })
}

/// The id of the top level of every btrfs filesystem.
const TOP_LEVEL_ID: u64 = 5;

/// The project a path is the directory of: a projects root's first level
/// that holds a compose file, the rule `dir.remove` keeps for a plain
/// directory (§11.4). A teardown removes the project's compose files first,
/// so its subvolume can then be deleted; one that still holds one is a live
/// project. A directory that cannot be read counts as a project: that fails
/// closed.
fn project_dir_of(c: &Checked<'_>, rel: &RelPath) -> Option<String> {
    if !(c.root.projects && rel.depth() == 1) {
        return None;
    }
    let holds_compose = open_beneath(c.root.fd.as_fd(), rel.as_str(), DIR_RDONLY, "the subvolume")
        .and_then(|d| {
            crate::fsops::dir::has_entry_named(d.as_fd(), super::project::COMPOSE_FILENAMES)
        })
        .unwrap_or(true);
    holds_compose.then(|| rel.first().to_string())
}

/// A delete refused for its blockers: `conflict`, reason `blocked`, the
/// blockers in `data.blockers`.
fn blocked(target: &str, check: &BtrfsDestroyCheck) -> HelperError {
    conflict(
        "blocked",
        target,
        format!(
            "{target} cannot be deleted: {} blocker(s); see data.blockers",
            check.blockers.len()
        ),
    )
    .with(
        "blockers",
        serde_json::to_value(&check.blockers).unwrap_or_default(),
    )
}

/// After a delete: the name must be gone from `dir`.
fn verify_gone(dir: BorrowedFd<'_>, leaf: &str, target: &str) -> Result<(), HelperError> {
    match stat_name(dir, leaf).map_err(|e| helper_error(e, target))? {
        None => Ok(()),
        Some(_) => Err(HelperError::internal(format!(
            "btrfs subvolume delete succeeded, but {target} is still present"
        ))),
    }
}

// ---------------------------------------------------------------------------
// btrfs.subvolume_create
// ---------------------------------------------------------------------------

/// A new, empty subvolume at `p.subvolume`, with a `.snapshots` directory
/// (mode 0700) for its pre-op snapshots. The parent must exist and the name
/// must not; the name cannot be `.snapshots`. The caller holds the project
/// key, if any.
pub fn subvolume_create(
    env: &BtrfsEnv,
    p: &BtrfsSubvolumeParams,
) -> Result<BtrfsSubvolumeCreateResult, HelperError> {
    let rt = &env.rt;
    let prog = rt.programs.get(Program::Btrfs)?;
    let c = check(rt, &p.subvolume, Operation::Mutate, &Caller::of(&p.role))?;
    let target = c.target();
    btrfs_allowed(rt, &c.abs, Operation::Mutate)?;
    let name = p.subvolume.rel.file_name();
    if name == SNAPSHOT_DIR {
        return Err(HelperError::invalid_input(format!(
            "a subvolume cannot be called {SNAPSHOT_DIR}: that name holds pre-op snapshots"
        ))
        .with("target", target.as_str()));
    }
    let loc = locate(c.root, &p.subvolume.rel).map_err(|e| helper_error(e, &target))?;
    if loc.stat().map_err(|e| helper_error(e, &target))?.is_some() {
        return Err(helper_error(
            FsOpError::Exists { what: "subvolume" },
            &target,
        ));
    }
    let leaf = Leaf(name.to_string());
    run(&create_cmd(prog, loc.parent.as_fd(), &leaf).map_err(argv)?)?.success()?;

    // The subvolume exists now: what follows reports its failure as such.
    let created = |e: HelperError| e.with("created", true);
    let new = open_beneath(loc.parent.as_fd(), name, DIR_RDONLY, "the new subvolume")
        .map_err(|e| created(helper_error(e, &target)))?;
    rustix::fs::mkdirat(&new, SNAPSHOT_DIR, rustix::fs::Mode::from_raw_mode(0o700))
        .map_err(|e| created(helper_error(FsOpError::syscall("mkdirat", e), &target)))?;
    let shown = show_fd(prog, new.as_fd()).ok().flatten();
    let after = fstat(new.as_fd()).ok().map(|st| rt.stat(&st));
    let internal = |e: crate::proto::types::NameError| HelperError::internal(e.to_string());
    Ok(BtrfsSubvolumeCreateResult {
        subvolume: p.subvolume.clone(),
        subvolume_id: shown.as_ref().and_then(|s| s.info.subvolume_id),
        uuid: shown.map(|s| s.info.uuid),
        snapshot_dir: PathRef {
            root: p.subvolume.root.clone(),
            rel: p.subvolume.rel.join(SNAPSHOT_DIR).map_err(internal)?,
        },
        after,
    })
}

// ---------------------------------------------------------------------------
// btrfs.destroy_preflight and btrfs.subvolume_delete
// ---------------------------------------------------------------------------

/// The policy's refusal of `op` on `p`, as a blocker.
fn denial(rt: &Runtime, p: &PathRef, op: Operation, caller: &Caller) -> Option<BtrfsBlocker> {
    let refused = match check(rt, p, op, caller) {
        Ok(c) => btrfs_allowed(rt, &c.abs, op).err(),
        Err(e) => Some(e),
    };
    refused.map(|e| BtrfsBlocker::Denied {
        rule: e.data_str("rule").unwrap_or("denied").to_string(),
        reason: e.message,
    })
}

/// Everything that would refuse `btrfs.subvolume_delete` of `p.subvolume`.
/// Read-only, and taken without a lock.
pub fn destroy_preflight(
    env: &BtrfsEnv,
    p: &BtrfsDestroyPreflightParams,
) -> Result<BtrfsDestroyCheck, HelperError> {
    let rt = &env.rt;
    let prog = rt.programs.get(Program::Btrfs)?;
    let c = check(rt, &p.subvolume, Operation::Read, &Caller::of(&p.role))?;
    let target = c.target();
    let (fd, st) = open_path(c.root, &p.subvolume.rel).map_err(|e| helper_error(e, &target))?;
    require_dir(kind_of(st.st_mode), "the subvolume", &target)?;
    let (shown, id) = show_subvolume(prog, fd.as_fd(), &target)?;
    let s = Subject {
        fd: fd.as_fd(),
        st: &st,
        shown: &shown,
        id,
        abs: &c.abs,
    };
    destroy_check(
        env,
        prog,
        &s,
        project_dir_of(&c, &p.subvolume.rel),
        denial(rt, &p.subvolume, Operation::Destroy, &Caller::of(&p.role)),
        if p.report_uninspected {
            OnRefusal::Report
        } else {
            OnRefusal::Fail
        },
    )
}

/// Delete the subvolume at `p.subvolume`, whose id must be
/// `p.subvolume_id`, after [`destroy_check`] finds no blocker. The caller
/// holds the project key, if any.
pub fn subvolume_delete(
    env: &BtrfsEnv,
    p: &BtrfsSubvolumeDeleteParams,
) -> Result<BtrfsDeleteResult, HelperError> {
    let rt = &env.rt;
    let prog = rt.programs.get(Program::Btrfs)?;
    let c = check(rt, &p.subvolume, Operation::Destroy, &Caller::of(&p.role))?;
    let target = c.target();
    btrfs_allowed(rt, &c.abs, Operation::Destroy)?;
    let loc = locate(c.root, &p.subvolume.rel).map_err(|e| helper_error(e, &target))?;
    let fd = open_beneath(loc.parent.as_fd(), &loc.name, PATH_NOFOLLOW, "subvolume")
        .map_err(|e| helper_error(e, &target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &target))?;
    require_dir(kind_of(st.st_mode), "the subvolume", &target)?;
    let (shown, id) = show_subvolume(prog, fd.as_fd(), &target)?;
    if id != p.subvolume_id {
        return Err(conflict(
            "changed",
            &target,
            format!(
                "{target} is subvolume {id}, not the {} that was checked",
                p.subvolume_id
            ),
        )
        .with("expected", p.subvolume_id)
        .with("actual", id));
    }
    let s = Subject {
        fd: fd.as_fd(),
        st: &st,
        shown: &shown,
        id,
        abs: &c.abs,
    };
    let checked = destroy_check(
        env,
        prog,
        &s,
        project_dir_of(&c, &p.subvolume.rel),
        None,
        OnRefusal::Fail,
    )?;
    if !checked.blockers.is_empty() {
        return Err(blocked(&target, &checked));
    }
    let before = Some(rt.stat(&st));
    drop(fd);
    run(&delete_cmd(prog, loc.parent.as_fd(), &Leaf(loc.name.clone())).map_err(argv)?)?
        .success()?;
    verify_gone(loc.parent.as_fd(), &loc.name, &target)?;
    Ok(BtrfsDeleteResult {
        deleted: p.subvolume.clone(),
        subvolume_id: id,
        before,
    })
}

// ---------------------------------------------------------------------------
// btrfs.snapshots and btrfs.snapshot_delete
// ---------------------------------------------------------------------------

/// The read-only snapshots of the subvolume at `p.subvolume` in its
/// `.snapshots` directory ([`BtrfsSnapshotsResult`]).
pub fn snapshots(
    env: &BtrfsEnv,
    p: &BtrfsSubvolumeParams,
) -> Result<BtrfsSnapshotsResult, HelperError> {
    let rt = &env.rt;
    let prog = rt.programs.get(Program::Btrfs)?;
    let c = check(rt, &p.subvolume, Operation::Read, &Caller::of(&p.role))?;
    let target = c.target();
    let (fd, kind) = open_target(&c, &p.subvolume.rel)?;
    require_dir(kind, "the subvolume", &target)?;
    let (shown, _) = show_subvolume(prog, fd.as_fd(), &target)?;
    let internal = |e: crate::proto::types::NameError| HelperError::internal(e.to_string());
    let dir_rel = p.subvolume.rel.join(SNAPSHOT_DIR).map_err(internal)?;
    let snapdir = match open_beneath(
        c.root.fd.as_fd(),
        dir_rel.as_str(),
        PATH_NOFOLLOW,
        "snapshot directory",
    ) {
        Ok(fd) => fd,
        Err(FsOpError::NotFound { .. }) => return Ok(BtrfsSnapshotsResult::default()),
        Err(e) => return Err(helper_error(e, &target)),
    };
    let st = fstat(snapdir.as_fd()).map_err(|e| helper_error(e, &target))?;
    require_dir(kind_of(st.st_mode), "the snapshot directory", &target)?;
    let listing = crate::fsops::fixed::reopen(
        &snapdir,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
    )
    .and_then(|d| crate::fsops::dir::read_entries(d.as_fd(), SNAPSHOT_ENTRIES_MAX))
    .map_err(|e| helper_error(e, &target))?;

    let mut out = BtrfsSnapshotsResult {
        snapshot_dir: true,
        truncated: listing.more,
        ..BtrfsSnapshotsResult::default()
    };
    let bump = |n: &mut u32| *n = n.saturating_add(1);
    for entry in listing.entries {
        let Ok(name) = entry.name else {
            bump(&mut out.unreadable);
            continue;
        };
        let Ok(rel) = dir_rel.join(&name) else {
            bump(&mut out.unreadable);
            continue;
        };
        let visible =
            c.root.abs(&rel).ok().is_some_and(|abs| {
                policy_check(rt, &abs, Operation::Enumerate, p.role.kind()).is_ok()
            });
        if !visible {
            bump(&mut out.hidden);
            continue;
        }
        let Ok(leaf) = open_beneath(snapdir.as_fd(), &name, PATH_NOFOLLOW, "snapshot") else {
            // Gone since it was listed.
            continue;
        };
        let is_dir = fstat(leaf.as_fd()).is_ok_and(|st| kind_of(st.st_mode) == Kind::Dir);
        let row = if is_dir {
            show_fd(prog, leaf.as_fd())?
        } else {
            None
        };
        match row {
            Some(s)
                if is_read_only(&s.info)
                    && s.info.parent_uuid.as_deref() == Some(shown.info.uuid.as_str()) =>
            {
                match s.info.subvolume_id {
                    Some(id) => out.snapshots.push(BtrfsSnapshotRow {
                        name,
                        subvolume_id: id,
                        uuid: s.info.uuid,
                        creation_time: s.info.creation_time,
                    }),
                    None => bump(&mut out.other),
                }
            }
            _ => bump(&mut out.other),
        }
    }
    out.snapshots.sort_by_key(|r| r.subvolume_id);
    Ok(out)
}

/// The snapshot's parts: its `.snapshots` directory and its subvolume.
struct SnapshotPlace {
    subvolume: PathRef,
    dir_rel: RelPath,
    leaf: String,
}

/// `p.snapshot` as `<subvolume>/.snapshots/pre-…`, or `invalid_input`.
fn snapshot_place(p: &BtrfsSnapshotDeleteParams) -> Result<SnapshotPlace, HelperError> {
    let rel = &p.snapshot.rel;
    let refuse = |why: &str| {
        HelperError::invalid_input(format!(
            "{rel} is not a pre-op snapshot path (<subvolume>/{SNAPSHOT_DIR}/pre-…): {why}"
        ))
        .with("field", "snapshot")
    };
    let leaf = rel.file_name().to_string();
    let dir_rel = rel
        .parent()
        .filter(|d| d.file_name() == SNAPSHOT_DIR)
        .ok_or_else(|| refuse("its directory is not .snapshots"))?;
    if !leaf.starts_with("pre-") {
        return Err(refuse("only pre- snapshots can be deleted"));
    }
    Ok(SnapshotPlace {
        subvolume: PathRef {
            root: p.snapshot.root.clone(),
            rel: dir_rel.parent().unwrap_or_else(RelPath::root),
        },
        dir_rel,
        leaf,
    })
}

/// The §9.3 keys of a snapshot delete: EX on the project the snapshot's
/// subvolume lies in, none outside a projects root.
pub fn snapshot_delete_keys(
    rt: &Runtime,
    p: &BtrfsSnapshotDeleteParams,
) -> Result<KeySet, HelperError> {
    let place = snapshot_place(p)?;
    Ok(check(rt, &place.subvolume, Operation::Read, &Caller::of(&p.role))?.mutation_keys())
}

/// Delete the read-only `pre-` snapshot at `p.snapshot` after
/// [`destroy_check`] finds no blocker. It must be a snapshot of the
/// subvolume whose `.snapshots` directory holds it. The caller holds the
/// [`snapshot_delete_keys`].
pub fn snapshot_delete(
    env: &BtrfsEnv,
    p: &BtrfsSnapshotDeleteParams,
) -> Result<BtrfsDeleteResult, HelperError> {
    let rt = &env.rt;
    let prog = rt.programs.get(Program::Btrfs)?;
    let place = snapshot_place(p)?;
    // The subvolume is checked as a read (the floor refuses `.snapshots`
    // for path ops); the snapshot path itself must be allowed for destroy,
    // by the path rules and by `btrfs.subvolumes`.
    let c = check(rt, &place.subvolume, Operation::Read, &Caller::of(&p.role))?;
    let snap_abs = c
        .root
        .abs(&p.snapshot.rel)
        .map_err(|e| helper_error(e, &c.target()))?;
    let target = snap_abs.to_string();
    policy_check(rt, &snap_abs, Operation::Destroy, p.role.kind())?;
    btrfs_allowed(rt, &snap_abs, Operation::Destroy)?;

    let (sub_fd, sub_kind) = open_target(&c, &place.subvolume.rel)?;
    require_dir(sub_kind, "the subvolume", &c.target())?;
    let (sub_shown, _) = show_subvolume(prog, sub_fd.as_fd(), &c.target())?;
    drop(sub_fd);
    let snapdir = open_beneath(
        c.root.fd.as_fd(),
        place.dir_rel.as_str(),
        PATH_NOFOLLOW,
        "snapshot directory",
    )
    .map_err(|e| helper_error(e, &target))?;
    let dst = fstat(snapdir.as_fd()).map_err(|e| helper_error(e, &target))?;
    require_dir(kind_of(dst.st_mode), "the snapshot directory", &target)?;
    let fd = open_beneath(snapdir.as_fd(), &place.leaf, PATH_NOFOLLOW, "snapshot")
        .map_err(|e| helper_error(e, &target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &target))?;
    require_dir(kind_of(st.st_mode), "the snapshot", &target)?;
    let (shown, id) = show_subvolume(prog, fd.as_fd(), &target)?;
    if !is_read_only(&shown.info) {
        return Err(conflict(
            "not_read_only",
            &target,
            format!("{target} is a writable subvolume, not a read-only snapshot"),
        ));
    }
    if shown.info.parent_uuid.as_deref() != Some(sub_shown.info.uuid.as_str()) {
        return Err(conflict(
            "not_a_snapshot_of",
            &target,
            format!("{target} is not a snapshot of the subvolume whose .snapshots holds it"),
        ));
    }
    let s = Subject {
        fd: fd.as_fd(),
        st: &st,
        shown: &shown,
        id,
        abs: &snap_abs,
    };
    let checked = destroy_check(env, prog, &s, None, None, OnRefusal::Fail)?;
    if !checked.blockers.is_empty() {
        return Err(blocked(&target, &checked));
    }
    let before = Some(rt.stat(&st));
    drop(fd);
    run(&delete_cmd(prog, snapdir.as_fd(), &Leaf(place.leaf.clone())).map_err(argv)?)?.success()?;
    verify_gone(snapdir.as_fd(), &place.leaf, &target)?;
    Ok(BtrfsDeleteResult {
        deleted: p.snapshot.clone(),
        subvolume_id: id,
        before,
    })
}

#[cfg(test)]
mod lab;
#[cfg(test)]
mod tests;
