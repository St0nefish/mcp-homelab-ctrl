//! `proc.mount_holders` (§11.8): which processes and overlay mounts keep a
//! dataset busy, found by a native, bounded `/proc` walk. A process holder
//! names its pid, `comm` and mount-namespace id, never a path; an overlay
//! holder names its mount point and the directories it keeps on the
//! dataset.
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
//! Each such mount is reported with its propagation, its mount point and
//! root, and its parent mount's peer groups (`shared:N`, `master:N`), the
//! parent found by mountinfo's parent id in the same table. For a mount of
//! the host's own table that is in a peer group, `host_peers` reports the
//! group, mount point, root and the parent's group. The kernel propagates an
//! unmount by the parent's group, so a caller assumes a namespace mount goes
//! with the host's unmount only when its parent's group, mount point and
//! root equal a host peer's; a missing field matches nothing.
//!
//! A process with no reference is not reported. Classes: `container` when
//! the namespace is a running container's (its init pid's namespace),
//! `open_proc` when a `cwd`/`root`/`exe` reference exists, `ns_only`
//! otherwise.
//!
//! # Overlays
//!
//! An overlay mount whose `upperdir`, `workdir` or a lower or data layer
//! lies on the dataset keeps the dataset's filesystem busy: overlayfs takes
//! its own private reference to each layer when it is mounted, so the
//! dataset's mounts can all be unmounted and `zfs destroy` still fails busy.
//! Nothing ties such a mount to the dataset but those paths, so they are
//! matched by path, component-wise (`/pool/app-2` is not within
//! `/pool/app`), against the dataset's **anchors**:
//!
//! - the mount point of every mount of `D` in the host's table;
//! - the `mountpoint` property of every dataset of the tree that would be
//!   mounted there (`anchors`, from the caller): it holds after an unmount,
//!   when the mount table no longer names the dataset, and an overlay keeps
//!   the path it was given;
//! - for an overlay in another namespace's table, also that table's own
//!   mounts of `D`.
//!
//! The overlay's paths are the strings it was mounted with, in the view of
//! whoever mounted it; they are not translated between namespaces, only
//! checked against both views. A directory that is not a plain absolute
//! path (relative, with `.`/`..` or `//`, or not UTF-8) cannot be placed,
//! so it counts as on the dataset: that fails closed.
//!
//! One overlay filesystem (device) is reported once, from the host's table
//! when it is there. Its `containers` are the running containers whose
//! namespace's table has a mount of that device — a bind of the overlay, or
//! of a directory in it, into the container — or whose namespace it was
//! found in.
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
    ContainerId, HolderClass, HolderRef, HostPeer, MountHolder, MountHoldersResult,
    MountPropagation, OverlayDir, OverlayHolder,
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

pub(crate) fn read_table(proc: &ProcRoot, rel: &str) -> Result<Option<Vec<MountEntry>>, ScanError> {
    match proc.read(rel, MOUNTINFO_MAX)? {
        None => Ok(None),
        Some(bytes) => Ok(Some(mountinfo::parse(&bytes)?)),
    }
}

/// The pids under `/proc`, ascending, and whether there were more than
/// `max_pids`.
pub(crate) fn pids(proc: &ProcRoot, max_pids: usize) -> Result<(Vec<u32>, bool), ScanError> {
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
    anchors: &[String],
    containers: Option<&[ContainerInit]>,
) -> Result<MountHoldersResult, ScanError> {
    scan_bounded(proc, dataset, anchors, containers, MAX_PIDS)
}

/// What one mount namespace knows about the dataset.
struct NsView {
    /// The propagation of each mount of the dataset in the namespace; empty
    /// when it mounts none.
    mounts: Vec<MountPropagation>,
    devs: BTreeSet<DevId>,
    /// The device of every mount in the namespace's table, for naming the
    /// containers an overlay is bound into.
    all_devs: BTreeSet<DevId>,
}

/// `f` as a plain absolute path, `//`, `.` and a trailing `/` collapsed;
/// `None` when it cannot be placed: not exactly decoded, relative, or with a
/// `..` (which names a place only once resolved).
fn plain_path(f: &mountinfo::Field) -> Option<String> {
    if !f.exact || !f.text.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for c in f.text.split('/') {
        match c {
            "" | "." => {}
            ".." => return None,
            c => parts.push(c),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

/// A mount's parent: its propagation and, when they decoded exactly, its
/// mount point and root.
struct Parent {
    propagation: MountPropagation,
    placement: Option<(String, String)>,
}

/// `m`'s parent mount, looked up by id in `table`, the table `m` came from.
/// None when the parent is not in it.
fn parent_of(table: &[MountEntry], m: &MountEntry) -> Option<Parent> {
    table
        .iter()
        .find(|p| p.mount_id == m.parent_id)
        .map(|p| Parent {
            propagation: MountPropagation::from_tags(p.optional.iter().map(String::as_str)),
            placement: (p.mount_point.exact && p.root.exact)
                .then(|| (p.mount_point.text.clone(), p.root.text.clone())),
        })
}

/// A mount's propagation with its mount point and root, the last two only
/// when they decoded exactly, and its parent's peer groups (from `table`,
/// the table `m` is a row of).
fn propagation(table: &[MountEntry], m: &MountEntry) -> MountPropagation {
    let mut p = MountPropagation::from_tags(m.optional.iter().map(String::as_str));
    if m.mount_point.exact && m.root.exact {
        p.mount_point = Some(m.mount_point.text.clone());
        p.root = Some(m.root.text.clone());
    }
    if let Some(parent) = parent_of(table, m) {
        p.parent_shared = parent.propagation.shared;
        p.parent_master = parent.propagation.master;
        if let Some((mount_point, root)) = parent.placement {
            p.parent_mount_point = Some(mount_point);
            p.parent_root = Some(root);
        }
    }
    p
}

/// The mount points of `table`'s mounts of `dataset` (or within it).
fn mount_points_within(table: &[MountEntry], dataset: &str) -> Vec<String> {
    table
        .iter()
        .filter(|m| m.is_zfs_within(dataset))
        .map(|m| m.mount_point.text.clone())
        .collect()
}

/// `m`'s overlay directories that lie on the dataset: within an anchor, or
/// a path that cannot be placed (see the module docs). None when there is
/// no anchor at all: a tree with no mount and no mountpoint has no
/// directory to lie on.
fn overlay_dirs_within(m: &MountEntry, anchors: &[String]) -> Vec<OverlayDir> {
    if anchors.is_empty() {
        return Vec::new();
    }
    m.overlay
        .iter()
        .filter(|(_, f)| match plain_path(f) {
            None => true,
            Some(p) => anchors.iter().any(|a| mountinfo::path_at_or_below(&p, a)),
        })
        .map(|(option, f)| OverlayDir {
            option: *option,
            path: f.text.clone(),
        })
        .collect()
}

/// An overlay found on the dataset, before its containers are named.
struct FoundOverlay {
    dev: DevId,
    holder: OverlayHolder,
}

/// Walk `/proc` for holders of `dataset`, visiting at most `max_pids` pids.
/// Past that the result has `truncated: true` and `holders` is incomplete:
/// a caller deciding whether a dataset is free must refuse, never proceed,
/// on a truncated scan.
///
/// `anchors` are the `mountpoint` properties of the tree's datasets that
/// would be mounted (see the module docs, *Overlays*).
///
/// # Errors
///
/// [`ScanError`] for a `/proc` read that failed for a reason other than the
/// process being gone, or a table that does not parse: an unreadable
/// namespace is never read as "no mount".
pub fn scan_bounded(
    proc: &ProcRoot,
    dataset: &DatasetName,
    anchors: &[String],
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
    let host_peers: Vec<HostPeer> = host_table
        .iter()
        .filter(|m| m.is_zfs_within(&ds))
        .filter_map(|m| {
            // A path that is not exact UTF-8 cannot be matched: the peer is
            // left out, so a namespace mount cannot follow it.
            if !(m.mount_point.exact && m.root.exact) {
                return None;
            }
            let parent = parent_of(&host_table, m);
            let (parent_mount_point, parent_root) =
                match parent.as_ref().and_then(|p| p.placement.clone()) {
                    Some((mp, root)) => (Some(mp), Some(root)),
                    None => (None, None),
                };
            Some(HostPeer {
                shared: MountPropagation::from_tags(m.optional.iter().map(String::as_str)).shared?,
                mount_point: m.mount_point.text.clone(),
                root: m.root.text.clone(),
                parent_shared: parent.and_then(|p| p.propagation.shared),
                parent_mount_point,
                parent_root,
            })
        })
        .collect::<BTreeSet<HostPeer>>()
        .into_iter()
        .collect();
    let mut host_anchors = anchors.to_vec();
    host_anchors.extend(mount_points_within(&host_table, &ds));

    let mut overlays: Vec<FoundOverlay> = Vec::new();
    for m in host_table.iter().filter(|m| !m.overlay.is_empty()) {
        let dirs = overlay_dirs_within(m, &host_anchors);
        if !dirs.is_empty() && !overlays.iter().any(|o| o.dev == m.dev) {
            overlays.push(FoundOverlay {
                dev: m.dev,
                holder: OverlayHolder {
                    mount_point: m.mount_point.text.clone(),
                    ns: host_ns,
                    host: true,
                    dirs,
                    containers: Vec::new(),
                },
            });
        }
    }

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
                    .map(|m| propagation(&table, m))
                    .collect();
                let mut ns_anchors = host_anchors.clone();
                ns_anchors.extend(mount_points_within(&table, &ds));
                for m in table.iter().filter(|m| !m.overlay.is_empty()) {
                    if overlays.iter().any(|o| o.dev == m.dev) {
                        continue;
                    }
                    let dirs = overlay_dirs_within(m, &ns_anchors);
                    if !dirs.is_empty() {
                        overlays.push(FoundOverlay {
                            dev: m.dev,
                            holder: OverlayHolder {
                                mount_point: m.mount_point.text.clone(),
                                ns,
                                host: false,
                                dirs,
                                containers: Vec::new(),
                            },
                        });
                    }
                }
                let all_devs = table.iter().map(|m| m.dev).collect();
                views.insert(
                    ns,
                    NsView {
                        mounts,
                        devs,
                        all_devs,
                    },
                );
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

    // Name the containers each overlay is mounted in: those whose namespace
    // has a mount of its device, and the one it was found in.
    let overlays = overlays
        .into_iter()
        .map(|o| {
            let mut named: BTreeSet<ContainerId> = BTreeSet::new();
            for (ns, c) in &by_ns {
                let bound = views.get(ns).is_some_and(|v| v.all_devs.contains(&o.dev));
                if bound || (!o.holder.host && *ns == o.holder.ns) {
                    named.insert(c.clone());
                }
            }
            OverlayHolder {
                containers: named.into_iter().collect(),
                ..o.holder
            }
        })
        .collect();
    Ok(MountHoldersResult {
        holders,
        containers_known: containers.is_some(),
        truncated,
        overlays,
        host_peers: Some(host_peers),
    })
}
