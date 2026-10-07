//! `btrfs.filesystems`, `btrfs.usage`, `btrfs.subvolumes`,
//! `btrfs.subvolume_show` and `btrfs.snapshot` (§11.7).
//!
//! btrfs is the secondary backend. The ops are the capabilities the
//! controller used over ssh (`fs/btrfs.rs`, `files/snapshot.rs`), as fixed
//! command shapes with typed holes:
//!
//! - every path is a [`PathRef`] resolved by the openat2 resolver and given
//!   to `btrfs` as `/proc/self/fd/N`, after `--`; a caller's string never
//!   reaches argv;
//! - the snapshot's name is composed here
//!   (`pre-<slug>-<UTC YYYYmmddTHHMMSS>`) and is the only new entry, placed
//!   directly inside the `.snapshots` directory the helper opened;
//! - listed rows are filtered by policy ([`Operation::Enumerate`]);
//! - output is parsed by [`parse`], which strips nothing from the end of a
//!   row and refuses output it cannot read.

mod parse;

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
use crate::fsops::resolve::{PATH_NOFOLLOW, fstat, open_beneath, open_path, stat_name};
use crate::fsops::stat::kind_of;
use crate::guard::{Decision, DenySource, Operation, Target};
use crate::lock::KeySet;
use crate::path::NormPath;
use crate::proto::btrfs_ops::{
    BtrfsFilesystem, BtrfsFilesystems, BtrfsSnapshot, BtrfsSnapshotParams, BtrfsSnapshotResult,
    BtrfsSubvolumeInfo, BtrfsSubvolumeShow, BtrfsSubvolumeShowParams, BtrfsSubvolumes,
    BtrfsSubvolumesParams, BtrfsSubvolumesResult, BtrfsUsage, BtrfsUsageParams, BtrfsUsageResult,
};
use crate::proto::error::HelperError;
use crate::proto::types::{Kind, PathRef, PreOpSlug, RelPath};
use crate::server::Dispatcher;
use parse::{ParseError, Shown};

/// The name of the directory a subvolume keeps its pre-op snapshots in. It
/// must already exist as a real directory (§11.7).
pub const SNAPSHOT_DIR: &str = ".snapshots";

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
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

/// `$BTRFS subvolume list -- <fd:mount>`: every subvolume of the filesystem
/// that holds `mount`. `-o` would stop at its direct children and miss a
/// grandchild, or the snapshots inside a `.snapshots` subvolume; the caller
/// keeps the rows below the mount.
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
    let c = check(rt, &p.mount, Operation::Read)?;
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

/// The properties of the subvolume at `path`, or `None` when it is not one.
pub fn subvolume_show(
    rt: &Runtime,
    p: &BtrfsSubvolumeShowParams,
) -> Result<Option<BtrfsSubvolumeInfo>, HelperError> {
    let prog = rt.programs.get(Program::Btrfs)?;
    let (root, target) = match check(rt, &p.path, Operation::Read) {
        Ok(c) => (c.root, c.target()),
        // A pre-op snapshot lives under `.snapshots`, which the floor refuses
        // for path ops. Inspecting one is allowed: allow/block and the hard
        // blocks still apply, and only its properties are read.
        Err(e) if e.data_str("rule") == Some("snapshot_dir") => {
            let root = rt
                .roots
                .get(&p.path.root)
                .ok_or_else(|| HelperError::internal("root vanished during a check"))?;
            let abs = root
                .abs(&p.path.rel)
                .map_err(|e| helper_error(e, p.path.root.as_str()))?;
            policy_check(rt, &abs, Operation::Read)?;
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
/// `btrfs subvolume list` prints every subvolume of the filesystem, with
/// paths from its top level, which is not where `mount` is unless it is the
/// top level itself. The mount's own top-level path comes from `btrfs
/// subvolume show` (its first row); the rows under it are the answer, and
/// each one's remainder is its path below the mount. That remainder, joined
/// to the mount, is what the policy sees: a row the policy refuses is dropped
/// and counted in `hidden`. `mount` must be a subvolume root, which a mount
/// point always is.
pub fn subvolumes(
    rt: &Runtime,
    p: &BtrfsSubvolumesParams,
) -> Result<BtrfsSubvolumesResult, HelperError> {
    let prog = rt.programs.get(Program::Btrfs)?;
    let c = check(rt, &p.mount, Operation::Read)?;
    let target = c.target();
    let (fd, kind) = open_target(&c, &p.mount.rel)?;
    require_dir(kind, "the mount", &target)?;

    let Some(shown) = show_fd(prog, fd.as_fd())? else {
        return Err(helper_error(
            FsOpError::WrongKind {
                what: "the mount",
                expected: "subvolume root",
                found: Kind::Dir,
            },
            &target,
        ));
    };
    let out = run(&list_cmd(prog, fd.as_fd()).map_err(argv)?)?.success()?;
    let (listed, skipped) = parse::subvolume_list(out.stdout_bytes()).map_err(unreadable)?;

    let top = shown.fs_path;
    let mut result = BtrfsSubvolumesResult {
        unreadable: u32::try_from(skipped).unwrap_or(u32::MAX),
        ..BtrfsSubvolumesResult::default()
    };
    for row in &listed {
        // Rows elsewhere in the filesystem are not this mount's. The mount
        // itself, or a path that merely shares its prefix, is not below it.
        let tail = if top.is_empty() {
            Some(row.path.as_str())
        } else {
            row.path
                .strip_prefix(top.as_str())
                .and_then(|r| r.strip_prefix('/'))
        };
        let Some(tail) = tail.filter(|t| !t.is_empty()) else {
            continue;
        };
        if visible(rt, &c, &p.mount, tail) {
            result
                .subvolumes
                .push(parse::to_subvolume(row, tail.to_string()));
        } else {
            result.hidden = result.hidden.saturating_add(1);
        }
    }
    Ok(result)
}

/// Whether the policy lets `<mount>/<tail>` appear in a listing. A name the
/// path grammar refuses is hidden: nothing is concluded from it.
///
/// Only `allow_paths`, `block_paths` and the compiled-in hard blocks apply,
/// not the `snapshot_dir` floor: a listing is names and ids, and listing the
/// snapshots in `.snapshots` is what `btrfs.subvolumes` is for. The floor
/// stays on every path an op opens.
fn visible(rt: &Runtime, c: &Checked<'_>, mount: &PathRef, tail: &str) -> bool {
    let Ok(rel) = mount.rel.join_rel(tail) else {
        return false;
    };
    let Ok(abs) = c.root.abs(&rel) else {
        return false;
    };
    policy_check(rt, &abs, Operation::Enumerate).is_ok()
}

/// `allow_paths` minus `block_paths` (closed fallthrough, §5.3) and the hard
/// blocks, for a path this op derives from one it already checked. The floor
/// is not applied; see [`visible`] and [`snapshot`].
fn policy_check(rt: &Runtime, abs: &NormPath, op: Operation) -> Result<(), HelperError> {
    match rt
        .policy
        .path_rules()
        .evaluate_closed(Target::Path(abs), op)
    {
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
    Ok(check(rt, &p.subvolume, Operation::Snapshot)?.mutation_keys())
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
    let c = check(rt, &p.subvolume, Operation::Snapshot)?;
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
    policy_check(rt, &snap_abs, Operation::Snapshot)?;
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

#[cfg(test)]
mod tests;
