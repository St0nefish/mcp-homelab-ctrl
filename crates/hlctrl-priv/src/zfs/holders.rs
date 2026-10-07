//! `proc.mount_holders` (§11.8): which processes keep a dataset busy, found
//! by a native, bounded `/proc` walk. The result names pids, `comm`s and
//! mount-namespace ids, never a path.
//!
//! For dataset `D`, a mount "of `D`" is a ZFS mount of `D`, a descendant, or
//! a snapshot of either. Per pid (at most [`MAX_PIDS`], in pid order):
//!
//! - its mount namespace is the inode of `/proc/<pid>/ns/mnt`;
//! - `cwd`, `root`, `exe`: the `st_dev` of each, when it is the device of a
//!   mount of `D` (in the host's table or the process's own), is a
//!   reference;
//! - `mount`: the process is in a namespace other than the helper's (the
//!   host's) whose own table (`/proc/<pid>/mountinfo`, read once per
//!   namespace) holds a mount of `D`. Docker's default `rprivate` bind keeps
//!   the superblock alive after the host unmounts it, so `zfs destroy` fails
//!   busy.
//!
//! A process with no reference is not reported. Classes: `container` when
//! the namespace is a running container's (its init pid's namespace),
//! `open_proc` when a `cwd`/`root`/`exe` reference exists, `ns_only`
//! otherwise.
//!
//! # Containers: the S6 seam
//!
//! Matching a namespace to a container needs the running containers' init
//! pids, which come from docker. The docker ops are segment S6's, so this
//! module takes them through [`ContainerLookup`]; until S6 registers a real
//! one, [`NoContainers`] answers "unknown" and the result says
//! `containers_known: false` (every holder is then `open_proc` or
//! `ns_only`).
//!
//! # Limits
//!
//! Open file descriptors and memory maps are not inspected. A host process
//! holding an open file makes `zfs unmount` fail, which aborts a destroy
//! before `zfs destroy -r`; the destroy flow treats the unmount as its own
//! step for that reason.

use std::collections::{BTreeMap, BTreeSet};

use super::OutputError;
use super::mountinfo::{self, DevId, MountEntry};
use super::procfs::ProcRoot;
use crate::fsops::FsOpError;
use crate::path::DatasetName;
use crate::proto::error::HelperError;
use crate::proto::zfs_ops::{
    ContainerId, HolderClass, HolderRef, MountHolder, MountHoldersResult, MountPropagation,
};

/// The most pids the walk visits; past it the result is `truncated`. Above
/// any realistic process count (the kernel's `PID_MAX_LIMIT` is 4 194 304,
/// but a node runs tens of thousands of tasks at most), so truncation means
/// something is wrong and the caller must not treat the list as complete.
pub const MAX_PIDS: usize = 1 << 20;

/// The most bytes of one mountinfo table read.
pub const MOUNTINFO_MAX: usize = 16 * 1024 * 1024;

/// A running container's init process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerInit {
    /// The full 64-hex id.
    pub id: String,
    pub name: String,
    pub pid: u32,
}

/// The running containers, for naming a namespace by its container. S6
/// provides the docker-backed implementation.
pub trait ContainerLookup: Send + Sync {
    /// The running containers' init pids, or `None` when they cannot be
    /// known on this node (no docker, or no implementation yet).
    ///
    /// # Errors
    ///
    /// Whatever asking docker failed with.
    fn containers(&self) -> Result<Option<Vec<ContainerInit>>, HelperError>;
}

/// No container knowledge: `containers_known: false`.
pub struct NoContainers;

impl ContainerLookup for NoContainers {
    fn containers(&self) -> Result<Option<Vec<ContainerInit>>, HelperError> {
        Ok(None)
    }
}

/// Why the walk failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScanError {
    #[error(transparent)]
    Fs(#[from] FsOpError),
    #[error(transparent)]
    Output(#[from] OutputError),
}

/// The devices of every mount of `dataset` (or within it) in `table`.
pub fn devices_within(table: &[MountEntry], dataset: &str) -> BTreeSet<DevId> {
    table
        .iter()
        .filter(|m| m.is_zfs_within(dataset))
        .map(|m| m.dev)
        .collect()
}

fn read_table(proc: &ProcRoot, rel: &str) -> Result<Option<Vec<MountEntry>>, ScanError> {
    match proc.read(rel, MOUNTINFO_MAX)? {
        None => Ok(None),
        Some(bytes) => Ok(Some(mountinfo::parse(&bytes)?)),
    }
}

/// The pids under `/proc`, ascending, and whether there were more than
/// `max_pids`.
fn pids(proc: &ProcRoot, max_pids: usize) -> Result<(Vec<u32>, bool), ScanError> {
    // /proc holds ~70 non-pid entries; read enough to see past the bound.
    let entries = proc
        .list(".", max_pids + 1024)?
        .ok_or(FsOpError::NotFound { what: "/proc" })?;
    let mut pids: Vec<u32> = entries
        .entries
        .iter()
        .filter_map(|e| e.name.as_ref().ok())
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|n| n.parse().ok())
        .collect();
    pids.sort_unstable();
    let truncated = entries.more || pids.len() > max_pids;
    pids.truncate(max_pids);
    Ok((pids, truncated))
}

/// [`scan_bounded`] at [`MAX_PIDS`].
///
/// # Errors
///
/// As [`scan_bounded`].
pub fn scan(
    proc: &ProcRoot,
    dataset: &DatasetName,
    containers: Option<&[ContainerInit]>,
) -> Result<MountHoldersResult, ScanError> {
    scan_bounded(proc, dataset, containers, MAX_PIDS)
}

/// What one mount namespace knows about the dataset.
struct NsView {
    /// The propagation of each mount of the dataset in the namespace; empty
    /// when it mounts none.
    mounts: Vec<MountPropagation>,
    devs: BTreeSet<DevId>,
}

/// Walk `/proc` for holders of `dataset`, visiting at most `max_pids` pids.
/// Past that the result has `truncated: true` and `holders` is incomplete:
/// a caller deciding whether a dataset is free must refuse, never proceed,
/// on a truncated scan.
///
/// # Errors
///
/// [`ScanError`] for a `/proc` read that failed for a reason other than the
/// process being gone, or a table that does not parse: an unreadable
/// namespace is never read as "no mount".
pub fn scan_bounded(
    proc: &ProcRoot,
    dataset: &DatasetName,
    containers: Option<&[ContainerInit]>,
    max_pids: usize,
) -> Result<MountHoldersResult, ScanError> {
    let ds = dataset.to_string();
    let host_table =
        read_table(proc, "self/mountinfo")?.ok_or(FsOpError::NotFound { what: "mountinfo" })?;
    let host_devs = devices_within(&host_table, &ds);
    let host_ns = proc
        .stat("self/ns/mnt")?
        .ok_or(FsOpError::NotFound { what: "ns/mnt" })?
        .st_ino;

    let mut by_ns: BTreeMap<u64, ContainerId> = BTreeMap::new();
    for c in containers.unwrap_or_default() {
        if let Some(st) = proc.stat(&format!("{}/ns/mnt", c.pid))? {
            by_ns.insert(
                st.st_ino,
                ContainerId {
                    id: c.id.clone(),
                    name: c.name.clone(),
                },
            );
        }
    }

    let (pids, truncated) = pids(proc, max_pids)?;
    let mut views: BTreeMap<u64, NsView> = BTreeMap::new();
    let mut holders = Vec::new();
    for pid in pids {
        let Some(ns) = proc.stat(&format!("{pid}/ns/mnt"))? else {
            continue;
        };
        let ns = ns.st_ino;
        if ns != host_ns && !views.contains_key(&ns) {
            // A process that exits here yields no table; the namespace's
            // next process is read instead.
            if let Some(table) = read_table(proc, &format!("{pid}/mountinfo"))? {
                let devs = devices_within(&table, &ds);
                let mounts = table
                    .iter()
                    .filter(|m| m.is_zfs_within(&ds))
                    .map(|m| MountPropagation::from_tags(m.optional.iter().map(String::as_str)))
                    .collect();
                views.insert(ns, NsView { mounts, devs });
            }
        }
        let view = views.get(&ns);
        let mut refs = Vec::new();
        for (name, r) in [
            ("cwd", HolderRef::Cwd),
            ("root", HolderRef::Root),
            ("exe", HolderRef::Exe),
        ] {
            if let Some(st) = proc.stat(&format!("{pid}/{name}"))? {
                let dev = DevId::from_dev_t(st.st_dev);
                if host_devs.contains(&dev) || view.is_some_and(|v| v.devs.contains(&dev)) {
                    refs.push(r);
                }
            }
        }
        let open = !refs.is_empty();
        let mut mounts = Vec::new();
        if ns != host_ns
            && let Some(v) = view.filter(|v| !v.mounts.is_empty())
        {
            refs.push(HolderRef::Mount);
            mounts.clone_from(&v.mounts);
        }
        if refs.is_empty() {
            continue;
        }
        let comm = proc
            .read(&format!("{pid}/comm"), 64)?
            .map(|b| String::from_utf8_lossy(crate::line::strip_line_ending_bytes(&b)).into_owned())
            .unwrap_or_default();
        let container = by_ns.get(&ns).cloned();
        let class = if container.is_some() {
            HolderClass::Container
        } else if open {
            HolderClass::OpenProc
        } else {
            HolderClass::NsOnly
        };
        holders.push(MountHolder {
            pid,
            comm,
            class,
            ns,
            container,
            refs,
            mounts,
        });
    }
    Ok(MountHoldersResult {
        holders,
        containers_known: containers.is_some(),
        truncated,
    })
}
