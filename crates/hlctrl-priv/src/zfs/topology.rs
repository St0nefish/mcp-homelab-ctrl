//! The [`DatasetTopology`] the rollback and destroy key sets (§9.3) are
//! computed from, backed by `zfs list` and the project roots.
//!
//! - **Descendants** of `D`: `zfs list -Hp -t filesystem,volume -r -o name --
//!   D`, minus `D` itself. The parser refuses any row outside `D`'s tree,
//!   and the lock layer refuses again any "descendant" that is not one.
//! - **Projects on** a set of datasets: every directory directly under a
//!   `projects = true` root whose `st_dev` (an `fstatat` of the entry, which
//!   crosses into a mount on it) equals the device of a host mount of one of
//!   the datasets in `/proc/self/mountinfo`. The key is the directory's
//!   name as a `LockName`, which is what a path mutation under it locks;
//!   a name that is not one cannot be mutated through the helper at all and
//!   is skipped. A root holding more than [`PROJECT_DIRS_MAX`] entries (or
//!   the topology's `project_dirs_max`) is refused rather than half-read.
//!   Added to those: the projects named by each dataset's `mountpoint`
//!   property ([`projects_by_mountpoint`]), which do not depend on the
//!   dataset being mounted, so a destroy session that has already
//!   unmounted its tree still requires the projects on it.

use std::collections::BTreeSet;
use std::os::fd::AsFd;

use super::mountinfo::{self, DevId};
use super::procfs::ProcRoot;
use super::{Zfs, args, does_not_exist, failed_with_exactly, parse};
use crate::fsops::dir::read_entries;
use crate::fsops::resolve::{DIR_RDONLY, Roots, open_beneath, stat_name};
use crate::fsops::stat::kind_of;
use crate::lock::DatasetTopology;
use crate::ops::helper_error;
use crate::path::{DatasetName, NormPath};
use crate::policy::is_at_or_beneath;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::types::{Kind, LockName};
use crate::proto::zfs_ops::ListView;

/// The most entries read from one projects root.
pub const PROJECT_DIRS_MAX: usize = 16 * 1024;

/// zfs and the project roots, as one topology.
pub struct ZfsTopology<'a> {
    pub zfs: Zfs<'a>,
    pub roots: &'a Roots,
    pub proc: &'a ProcRoot,
    /// The most entries read from one projects root:
    /// [`PROJECT_DIRS_MAX`] in production.
    pub project_dirs_max: usize,
}

/// Every dataset in `d`'s tree, `d` first (`zfs list -r -o name`).
///
/// # Errors
///
/// `not_found` when `d` does not exist; `command_failed`; `internal` for
/// output outside the tree.
pub fn tree(zfs: &Zfs<'_>, d: &DatasetName) -> Result<Vec<DatasetName>, HelperError> {
    let cmd = args::list(
        zfs.zfs()?,
        d,
        crate::proto::zfs_ops::ListDepth::Recursive,
        ListView::Names,
    )
    .map_err(crate::exec::ExecError::from)?;
    let out = zfs.capture(&cmd)?;
    if failed_with_exactly(&out, &does_not_exist(&d.to_string())) {
        return Err(
            HelperError::new(ErrorKind::NotFound, format!("dataset {d} does not exist"))
                .with("target", d.to_string()),
        );
    }
    let out = out.success()?;
    Ok(parse::list(out.stdout_bytes(), d, None, ListView::Names)?
        .into_iter()
        .map(|(n, _)| n)
        .collect())
}

/// The devices of the host's ZFS mounts of exactly these datasets.
///
/// # Errors
///
/// `io` or `internal` when the mount table cannot be read or parsed.
pub fn host_devices(
    proc: &ProcRoot,
    datasets: &[DatasetName],
) -> Result<BTreeSet<DevId>, HelperError> {
    let table = host_table(proc)?;
    let names: Vec<String> = datasets.iter().map(ToString::to_string).collect();
    Ok(table
        .iter()
        .filter(|m| names.iter().any(|n| m.is_zfs_of(n)))
        .map(|m| m.dev)
        .collect())
}

/// The helper's (the host's) mount table.
///
/// # Errors
///
/// As [`host_devices`].
pub fn host_table(proc: &ProcRoot) -> Result<Vec<mountinfo::MountEntry>, HelperError> {
    let bytes = proc
        .read("self/mountinfo", super::holders::MOUNTINFO_MAX)
        .map_err(|e| helper_error(e, "/proc/self/mountinfo"))?
        .ok_or_else(|| HelperError::internal("/proc/self/mountinfo is missing"))?;
    Ok(mountinfo::parse(&bytes)?)
}

/// Every lockable directory directly under a projects root whose device is
/// one of `devs`.
///
/// # Errors
///
/// `io` for a root that cannot be read; `internal` for one with too many
/// entries.
pub fn project_dirs_on(
    roots: &Roots,
    devs: &BTreeSet<DevId>,
    max: usize,
) -> Result<Vec<LockName>, HelperError> {
    let mut out = Vec::new();
    if devs.is_empty() {
        return Ok(out);
    }
    for root in roots.iter().filter(|r| r.projects) {
        let target = root.path.to_string();
        let dir = open_beneath(root.fd.as_fd(), ".", DIR_RDONLY, "projects root")
            .map_err(|e| helper_error(e, &target))?;
        let entries = read_entries(dir.as_fd(), max).map_err(|e| helper_error(e, &target))?;
        if entries.more {
            return Err(HelperError::internal(format!(
                "{target} holds more than {max} entries; the projects on a dataset \
                 cannot be enumerated"
            ))
            .with("reason", "project_dirs_max"));
        }
        for e in &entries.entries {
            let Ok(name) = &e.name else { continue };
            let Ok(lock) = LockName::parse(name) else {
                continue;
            };
            let Some(st) = stat_name(dir.as_fd(), name).map_err(|e| helper_error(e, &target))?
            else {
                continue;
            };
            if kind_of(st.st_mode) == Kind::Dir && devs.contains(&DevId::from_dev_t(st.st_dev)) {
                out.push(lock);
            }
        }
    }
    Ok(out)
}

/// `zfs get mountpoint,canmount` of exactly `datasets`.
///
/// # Errors
///
/// `not_found` for a dataset that does not exist; `command_failed`;
/// `internal` for output in another shape.
pub fn mount_props(
    zfs: &Zfs<'_>,
    datasets: &[DatasetName],
) -> Result<std::collections::BTreeMap<DatasetName, parse::MountProps>, HelperError> {
    let cmd = args::mount_props(zfs.zfs()?, datasets).map_err(crate::exec::ExecError::from)?;
    let out = zfs.capture(&cmd)?;
    if let Some(d) = datasets
        .iter()
        .find(|d| failed_with_exactly(&out, &does_not_exist(&d.to_string())))
    {
        return Err(
            HelperError::new(ErrorKind::NotFound, format!("dataset {d} does not exist"))
                .with("target", d.to_string()),
        );
    }
    Ok(parse::mount_props(out.success()?.stdout_bytes(), datasets)?)
}

/// The projects on `datasets` by their `mountpoint` property, which holds
/// whether or not a dataset is mounted now (§9.3):
///
/// - a mountpoint strictly beneath a projects root, `<root>/<p>[/…]`, puts
///   project `p` on the dataset (a dataset per project, or one mounted
///   inside a project directory);
/// - a mountpoint at or above a projects root means the directories under
///   it are the dataset's own. A mounted dataset's are found by device
///   ([`project_dirs_on`]); an unmounted one's cannot be listed, so unless a
///   live mount lies between the mountpoint and the root (whatever is at the
///   root then is not this dataset's), the answer is `conflict`
///   (`projects_unknown`) rather than an empty set.
///
/// `canmount=off`, `none`, `legacy` and a volume's `-` put nothing on a
/// dataset by property (a legacy mount is seen by device).
///
/// # Errors
///
/// As [`mount_props`]; `conflict` (`projects_unknown`); `internal` for a
/// mountpoint that is not a normal absolute path.
pub fn projects_by_mountpoint(
    zfs: &Zfs<'_>,
    roots: &Roots,
    table: &[mountinfo::MountEntry],
    datasets: &[DatasetName],
) -> Result<BTreeSet<LockName>, HelperError> {
    let mut out = BTreeSet::new();
    if !roots.iter().any(|r| r.projects) || datasets.is_empty() {
        return Ok(out);
    }
    let live: Vec<NormPath> = table
        .iter()
        .filter(|m| m.mount_point.exact)
        .filter_map(|m| NormPath::parse(&m.mount_point.text).ok())
        .collect();
    for (d, props) in mount_props(zfs, datasets)? {
        if props.canmount == "off" || !props.mountpoint.starts_with('/') {
            continue;
        }
        let mp = NormPath::parse(&props.mountpoint).map_err(|e| {
            HelperError::internal(format!(
                "{d}'s mountpoint {:?} is not a normal path: {e}",
                props.mountpoint
            ))
        })?;
        let name = d.to_string();
        let mounted = table.iter().any(|m| m.is_zfs_of(&name));
        for root in roots.iter().filter(|r| r.projects) {
            if mp.depth() > root.path.depth() && is_at_or_beneath(&mp, &root.path) {
                if let Ok(lock) = LockName::parse(&mp.components()[root.path.depth()]) {
                    out.insert(lock);
                }
            } else if is_at_or_beneath(&root.path, &mp) && !mounted {
                let shadowed = live.iter().any(|p| {
                    p.depth() > mp.depth()
                        && is_at_or_beneath(p, &mp)
                        && is_at_or_beneath(&root.path, p)
                });
                if !shadowed {
                    return Err(HelperError::new(
                        ErrorKind::Conflict,
                        format!(
                            "{d} is not mounted and its mountpoint {mp} holds the projects root \
                             {}; the projects on it cannot be listed",
                            root.path
                        ),
                    )
                    .with("reason", "projects_unknown")
                    .with("dataset", name.clone())
                    .with("root", root.name.as_str()));
                }
            }
        }
    }
    Ok(out)
}

impl DatasetTopology for ZfsTopology<'_> {
    fn descendants(&self, d: &DatasetName) -> Result<Vec<DatasetName>, HelperError> {
        Ok(tree(&self.zfs, d)?.into_iter().filter(|n| n != d).collect())
    }

    /// The union of the live answer (device of each project directory
    /// against the datasets' current mounts) and the mount-independent one
    /// ([`projects_by_mountpoint`]), so a tree that is already unmounted
    /// still names its projects.
    fn projects_on(&self, datasets: &[DatasetName]) -> Result<Vec<LockName>, HelperError> {
        let table = host_table(self.proc)?;
        let names: Vec<String> = datasets.iter().map(ToString::to_string).collect();
        let devs: BTreeSet<DevId> = table
            .iter()
            .filter(|m| names.iter().any(|n| m.is_zfs_of(n)))
            .map(|m| m.dev)
            .collect();
        let mut out: BTreeSet<LockName> =
            project_dirs_on(self.roots, &devs, self.project_dirs_max)?
                .into_iter()
                .collect();
        out.extend(projects_by_mountpoint(
            &self.zfs, self.roots, &table, datasets,
        )?);
        Ok(out.into_iter().collect())
    }
}
