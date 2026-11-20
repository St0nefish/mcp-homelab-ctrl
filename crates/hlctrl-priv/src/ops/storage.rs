//! `storage.identify`: how a path on the node is stored, in one call
//! ([`crate::proto::storage_ops`]).
//!
//! # Why this op takes no policy
//!
//! The answer is identity facts only (does the path exist, what it resolves
//! to, its kind, which ZFS dataset or btrfs subvolume holds it), never what
//! the path contains. The owner's rule is that such a read sees the whole
//! filesystem: the node policy's roots, `fs.allow_paths`, `fs.block_paths`
//! and `fs.block_datasets` govern writes and content reads, and none of them
//! may change, refuse or hide the storage answer, for the admin or for any
//! caller the controller asks on behalf of. Answering "plain directory" (or
//! nothing) for a path that is really a dataset or subvolume is the failure
//! this rules out: upstream it turns into a wrong lifecycle decision.
//!
//! That is structural here, not a convention: the handler is given a
//! [`StorageEnv`], which holds the program table, where `/proc` is and the
//! filesystem-type probe, and nothing else. It cannot reach the
//! [`Runtime`](super::Runtime)'s policy, its roots, a [`Caller`](super::caller::Caller),
//! the path guard or `dataset_check`. Scope (who may ask about which path)
//! is the controller's.
//!
//! What keeps it from disclosing anything else:
//!
//! - the path is opened `O_PATH` only ([`open_following`]): no read, no
//!   `getdents`, and the fd is never re-opened for I/O;
//! - the result is the typed [`StorageIdentity`] and nothing more: no
//!   listing, no content, no stat beyond the kind;
//! - the only program it runs is `btrfs subvolume show` on a directory on
//!   btrfs; it never runs `zfs`.
//!
//! # How the answer is decided
//!
//! 1. The path is opened following every symlink (`RESOLVE_IN_ROOT` from `/`,
//!    magic links refused). A missing path is `exists: false`, not an error.
//! 2. The canonical path is the kernel's name for the opened inode
//!    (`/proc/self/fd/N`), kept as bytes.
//! 3. The filesystem type is `fstatfs`'s `f_type` of that fd, which the
//!    kernel reports for the inode itself: ZFS, btrfs, or anything else.
//!    Anything else is the definitive "plain" answer (neither block).
//! 4. ZFS: the dataset is the source of the mount-table rows whose device is
//!    the inode's, as `zfs.resolve_path` reads them. No row, several
//!    different sources, a source that is not UTF-8, or a ZFS row for a
//!    device whose `f_type` is not ZFS is `internal`, never a default.
//!    `is_dataset_root` is true exactly when the canonical path's bytes are
//!    the mount point of a row of the dataset itself whose mount root is `/`.
//! 5. btrfs: `btrfs subvolume show` on the directory, as
//!    `btrfs.subvolume_show` runs it. Without a `btrfs` program the call is
//!    `unavailable`; a file is never a subvolume.

use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::sync::Arc;

use rustix::fs::Stat as RawStat;

use super::helper_error;
use crate::exec::{Program, Programs};
use crate::fsops::FsOpError;
use crate::fsops::fixed::fd_real_path;
use crate::fsops::resolve::{Followed, open_following};
use crate::fsops::stat::kind_of;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::storage_ops::{
    BtrfsIdentity, StorageIdentify, StorageIdentifyParams, StorageIdentity, StorageKind,
    ZfsIdentity,
};
use crate::proto::types::Kind;
use crate::proto::zfs_ops::{Dataset, SnapshotName};
use crate::server::Dispatcher;
use crate::zfs::holders::MOUNTINFO_MAX;
use crate::zfs::mountinfo::{self, DevId, MountEntry, covered_flags};
use crate::zfs::procfs::{PROC, ProcRoot};

#[cfg(test)]
mod tests;

/// `ZFS_SUPER_MAGIC` (OpenZFS `zfs_vfsops`).
pub const ZFS_SUPER_MAGIC: i128 = 0x2fc1_2fc1;
/// `BTRFS_SUPER_MAGIC` from `linux/magic.h`.
pub const BTRFS_SUPER_MAGIC: i128 = 0x9123_683e;

/// The filesystem type (`f_type`) of an opened inode.
pub type FsTypeOf = Arc<dyn Fn(BorrowedFd<'_>, &RawStat) -> Result<i128, FsOpError> + Send + Sync>;

/// Everything `storage.identify` may use, and deliberately nothing of the
/// policy ([module docs](self)).
pub struct StorageEnv {
    /// For `btrfs subvolume show`.
    pub programs: Arc<Programs>,
    /// `/proc` in production; a fixture directory in tests.
    pub proc_base: String,
    /// `fstatfs` in production; a fixture's answer in tests, whose files
    /// live on whatever filesystem the temp directory is.
    pub fs_type: FsTypeOf,
}

/// `fstatfs(fd).f_type`, as its filesystem magic ([`fs_magic`]).
fn fstatfs_type(fd: BorrowedFd<'_>, _st: &RawStat) -> Result<i128, FsOpError> {
    let fs = rustix::fs::fstatfs(fd).map_err(|e| FsOpError::syscall("fstatfs", e))?;
    Ok(fs_magic(i128::from(fs.f_type)))
}

/// A raw `f_type` as the unsigned 32-bit filesystem magic it carries. The
/// magics are 32-bit values, but `f_type`'s C type differs by architecture
/// (a signed 32-bit word on some, so `BTRFS_SUPER_MAGIC`, `0x9123683e`,
/// arrives negative and sign-extended); masking to the low 32 bits makes
/// every width and signedness compare equal to the constants.
pub fn fs_magic(f_type: i128) -> i128 {
    f_type & 0xffff_ffff
}

impl StorageEnv {
    /// The production environment: the node's programs, `/proc`, `fstatfs`.
    pub fn system(programs: Arc<Programs>) -> Self {
        Self {
            programs,
            proc_base: PROC.to_string(),
            fs_type: Arc::new(fstatfs_type),
        }
    }

    fn proc(&self) -> Result<ProcRoot, HelperError> {
        ProcRoot::open(&self.proc_base).map_err(|e| helper_error(e, &self.proc_base))
    }
}

/// Register `storage.identify` with the production environment. Only the
/// program table is taken from the runtime.
pub fn register(d: &mut Dispatcher, rt: &Arc<super::Runtime>) {
    register_with(d, &Arc::new(StorageEnv::system(rt.programs.clone())));
}

/// Register `storage.identify` with `env`.
pub fn register_with(d: &mut Dispatcher, env: &Arc<StorageEnv>) {
    let e = env.clone();
    d.register::<StorageIdentify, _>(move |_ctx, p| identify(&e, &p));
}

/// `storage.identify`: how `p.path` is stored. Takes no policy, no root and
/// no role, by the owner's rule that storage identity is visible for the
/// whole filesystem (see the [module docs](self) for why and for how each
/// fact is decided). Structurally read-only: no lock, no `Operation`, and
/// the path is only ever an `O_PATH` fd.
///
/// # Errors
///
/// `invalid_input` (`symlink_loop`) when the path cannot be followed (too
/// many symlinks, or a magic link); `unavailable` for a directory on btrfs
/// without a `btrfs` program; `internal` for an unreadable mount table, a
/// ZFS inode the mount table cannot name one dataset for, or a ZFS row
/// whose device `f_type` says is not ZFS; `command_failed` when `btrfs
/// subvolume show` fails other than "not a subvolume"; `io` for a failed
/// syscall.
pub fn identify(
    env: &StorageEnv,
    p: &StorageIdentifyParams,
) -> Result<StorageIdentity, HelperError> {
    let target = p.path.to_string();
    let (fd, st) = match open_following(p.path.rel()) {
        Ok(Followed::Found(fd, st)) => (fd, st),
        Ok(Followed::Missing) => return Ok(StorageIdentity::default()),
        Err(FsOpError::Symlink) => {
            return Err(HelperError::invalid_input(format!(
                "{target} cannot be followed: too many symbolic links, or a magic link"
            ))
            .with("reason", "symlink_loop")
            .with("target", target.as_str()));
        }
        Err(e) => return Err(helper_error(e, &target)),
    };
    let kind = match kind_of(st.st_mode) {
        Kind::Dir => StorageKind::Dir,
        Kind::File => StorageKind::File,
        Kind::Other => StorageKind::Other,
        // The open follows a final symlink, so this cannot be one.
        Kind::Symlink => {
            return Err(HelperError::internal(format!(
                "{target} is still a symlink after following it"
            )));
        }
    };
    let real = fd_real_path(&fd)
        .map_err(|e| {
            HelperError::internal(format!("cannot name the inode {target} resolves to: {e}"))
        })?
        .into_vec();
    let fs_type = (env.fs_type)(fd.as_fd(), &st).map_err(|e| helper_error(e, &target))?;
    let table = mount_table(&env.proc()?)?;
    let dev = DevId::from_dev_t(st.st_dev);
    let zfs_rows: Vec<(usize, &MountEntry)> = table
        .iter()
        .enumerate()
        .filter(|(_, m)| m.fs_type == "zfs" && m.dev == dev)
        .collect();
    let mut out = StorageIdentity {
        exists: true,
        resolved_path: String::from_utf8(real.clone()).ok(),
        kind: Some(kind),
        zfs: None,
        btrfs: None,
    };
    if fs_type == ZFS_SUPER_MAGIC {
        out.zfs = Some(zfs_identity(&table, &zfs_rows, &real, &target, dev)?);
        return Ok(out);
    }
    if !zfs_rows.is_empty() {
        return Err(HelperError::internal(format!(
            "the mount table names device {dev} of {target} as ZFS, but its filesystem type is {fs_type:#x}"
        )));
    }
    if fs_type == BTRFS_SUPER_MAGIC {
        let prog = env.programs.get(Program::Btrfs)?;
        out.btrfs = Some(match kind {
            StorageKind::Dir => {
                let subvolume = super::btrfs::subvolume_info(prog, fd.as_fd())?;
                BtrfsIdentity {
                    is_subvolume: subvolume.is_some(),
                    subvolume,
                }
            }
            StorageKind::File | StorageKind::Other => BtrfsIdentity {
                is_subvolume: false,
                subvolume: None,
            },
        });
    }
    Ok(out)
}

/// The helper's mount table, as `zfs::topology::host_table` reads it but
/// parsed with [`mountinfo::parse_bytes`]: a mount point that is not UTF-8
/// must not fail the answer, and this op compares mount points as bytes and
/// never hands an inexact one to the kernel.
///
/// # Errors
///
/// `io` for a failed read; `internal` for a missing or unparsable table.
fn mount_table(proc: &ProcRoot) -> Result<Vec<MountEntry>, HelperError> {
    let bytes = proc
        .read("self/mountinfo", MOUNTINFO_MAX)
        .map_err(|e| helper_error(e, "/proc/self/mountinfo"))?
        .ok_or_else(|| HelperError::internal("/proc/self/mountinfo is missing"))?;
    Ok(mountinfo::parse_bytes(&bytes)?)
}

/// The ZFS facts of an inode on device `dev`, from its mount-table rows
/// (`rows`, indices into `table`) and its canonical path's bytes.
fn zfs_identity(
    table: &[MountEntry],
    rows: &[(usize, &MountEntry)],
    real: &[u8],
    target: &str,
    dev: DevId,
) -> Result<ZfsIdentity, HelperError> {
    let internal = |m: String| HelperError::new(ErrorKind::Internal, m);
    let Some((_, first)) = rows.first() else {
        return Err(internal(format!(
            "{target} is on ZFS, but no mount-table entry has its device {dev}"
        )));
    };
    if rows.iter().any(|(_, m)| !m.source.exact) {
        return Err(internal("a ZFS mount source is not UTF-8".to_string()));
    }
    let source = first.source.text.as_str();
    if rows.iter().any(|(_, m)| m.source.text != source) {
        return Err(internal(format!(
            "{target} is on device {dev}, which the mount table names as several datasets"
        )));
    }
    // A path inside `.zfs/snapshot/<s>` is on that snapshot's automount,
    // whose source is `<ds>@<s>`.
    let (dataset, snapshot) = if source.contains('@') {
        let s = SnapshotName::parse(source)
            .map_err(|e| internal(format!("mount source {source:?} is not a snapshot: {e}")))?;
        (Dataset::from(s.dataset().clone()), Some(s))
    } else {
        let ds = Dataset::parse(source)
            .map_err(|e| internal(format!("mount source {source:?} is not a dataset: {e}")))?;
        (ds, None)
    };
    let whole = |m: &MountEntry| m.root.exact && m.root.text == "/";
    let covered = covered_flags(table);
    let mountpoint = rows
        .iter()
        .filter(|(_, m)| whole(m) && m.mount_point.exact)
        .min_by_key(|(i, _)| covered[*i])
        .map(|(_, m)| m.mount_point.text.clone());
    let is_dataset_root = snapshot.is_none()
        && rows
            .iter()
            .any(|(_, m)| whole(m) && m.mount_point_bytes == real);
    Ok(ZfsIdentity {
        dataset,
        snapshot,
        mountpoint,
        is_dataset_root,
    })
}
