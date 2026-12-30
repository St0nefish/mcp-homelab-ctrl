//! What keeps a btrfs subvolume (or snapshot) in use, for its delete
//! checks: mounts of it in the helper's own table, mounts beneath it,
//! overlays with a directory on it, and other mount namespaces and processes
//! that hold it. A native, bounded `/proc` walk, as the ZFS holder scan
//! (`zfs::holders`) does.
//!
//! A mount "of the subvolume" is a btrfs mount of the same filesystem (the
//! mountinfo device, which is the filesystem's and not a subvolume's) whose
//! root lies at or below the subvolume's path from the top level. That
//! covers the subvolume mounted on its own (`subvol=`), a bind mount of it
//! or of a directory in it, and the subvolume being the mounted root the
//! path was reached through. A root that is not exact UTF-8 cannot be
//! placed, so it counts as on the subvolume: that fails closed.
//!
//! A process reference is a `cwd`, `root` or `exe` whose `st_dev` is the
//! subvolume's: btrfs gives every subvolume its own device number, so this
//! names the subvolume and nothing nested in it.

use std::collections::{BTreeMap, BTreeSet};

use crate::proto::btrfs_ops::BtrfsBlocker;
use crate::proto::zfs_ops::UninspectedProcess;
use crate::zfs::holders::{
    self, ContainerInit, Entry, Inspector, OnRefusal, ScanError, UNKNOWN_NS,
};
use crate::zfs::mountinfo::{DevId, Field, MountEntry, path_at_or_below};
use crate::zfs::procfs::ProcRoot;

/// What the scan looks for.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// The mountinfo device of the filesystem the subvolume is on.
    pub fs_dev: DevId,
    /// `/` and the subvolume's path from the top level (`/` for the top
    /// level itself), as mountinfo prints a btrfs mount's root.
    pub fs_root: &'a str,
    /// The subvolume's absolute path in the helper's namespace.
    pub abs: &'a str,
    /// The `st_dev` of the subvolume's root directory.
    pub st_dev: u64,
}

/// The mount of `table` that `abs` is reached through: the deepest mount
/// point at or above it, the last such row when mounts are stacked. `None`
/// when no exact mount point is (which only a broken table can give).
pub fn containing_mount<'t>(table: &'t [MountEntry], abs: &str) -> Option<&'t MountEntry> {
    table
        .iter()
        .enumerate()
        .filter(|(_, m)| m.mount_point.exact && path_at_or_below(abs, &m.mount_point.text))
        .max_by_key(|(i, m)| (m.mount_point.text.len(), *i))
        .map(|(_, m)| m)
}

/// `f` lies at or below `dir`, or cannot be placed.
fn at_or_below(f: &Field, dir: &str) -> bool {
    !f.exact || path_at_or_below(&f.text, dir)
}

/// A mount of the subvolume (see the module docs).
fn on_subvolume(m: &MountEntry, t: &Target<'_>) -> bool {
    m.fs_type == "btrfs" && m.dev == t.fs_dev && at_or_below(&m.root, t.fs_root)
}

/// An overlay with a directory at or below the subvolume's path.
fn overlay_on(m: &MountEntry, t: &Target<'_>) -> bool {
    m.overlay.iter().any(|(_, f)| at_or_below(f, t.abs))
}

/// The blockers of the helper's own mount table: mounts of the subvolume,
/// mounts at or beneath its path, overlays on it.
pub fn host_blockers(table: &[MountEntry], t: &Target<'_>) -> Vec<BtrfsBlocker> {
    let mut out = Vec::new();
    for m in table {
        if on_subvolume(m, t) {
            out.push(BtrfsBlocker::Mounted {
                mount_point: m.mount_point.text.clone(),
                root: m.root.text.clone(),
            });
        } else if at_or_below(&m.mount_point, t.abs) || overlay_on(m, t) {
            out.push(BtrfsBlocker::MountBeneath {
                mount_point: m.mount_point.text.clone(),
                fs_type: m.fs_type.clone(),
            });
        }
    }
    out
}

/// The other mount namespaces and the processes that hold the subvolume,
/// visiting at most `max_pids` pids (past that, [`BtrfsBlocker::ScanTruncated`]).
/// `containers` names a namespace by its container when known. The second
/// value names the processes an entry of which was refused
/// ([`OnRefusal::Report`]; `zfs::holders`, *Processes that cannot be
/// inspected*): any of them may hold the subvolume. More than its bound is
/// [`BtrfsBlocker::ScanTruncated`] too.
///
/// # Errors
///
/// [`ScanError`] for a `/proc` read that failed for a reason other than the
/// process being gone, or a table that does not parse.
pub fn process_blockers(
    proc: &ProcRoot,
    t: &Target<'_>,
    containers: Option<&[ContainerInit]>,
    on_refusal: OnRefusal,
    max_pids: usize,
) -> Result<(Vec<BtrfsBlocker>, Vec<UninspectedProcess>), ScanError> {
    let host_ns = proc
        .stat("self/ns/mnt")?
        .ok_or(crate::fsops::FsOpError::NotFound { what: "ns/mnt" })?
        .st_ino;
    let mut by_ns: BTreeMap<u64, String> = BTreeMap::new();
    // Read on its own: the walk reports a process it is refused itself.
    let mut inits = Inspector::new(proc, on_refusal);
    for c in containers.unwrap_or_default() {
        if let Entry::Read(ns) = inits.mnt_ns(c.pid)? {
            by_ns.insert(ns, c.name.clone());
        }
    }
    let (pids, truncated) = holders::pids(proc, max_pids)?;
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut out = Vec::new();
    let mut inspect = Inspector::new(proc, on_refusal);
    for pid in pids {
        let ns = match inspect.mnt_ns(pid)? {
            Entry::Read(ns) => ns,
            Entry::Gone => continue,
            Entry::Refused => UNKNOWN_NS,
        };
        let container = by_ns.get(&ns).cloned();
        // One namespace is read once, through the first of its processes
        // whose table can be read; an unknown one is each process's own.
        if ns != host_ns
            && !seen.contains(&ns)
            && let Entry::Read(table) = inspect.table(pid)?
        {
            if ns != UNKNOWN_NS {
                seen.insert(ns);
            }
            if table.iter().any(|m| on_subvolume(m, t) || overlay_on(m, t)) {
                out.push(BtrfsBlocker::NamespaceMount {
                    pid,
                    comm: inspect.comm(pid)?,
                    mnt_ns: ns,
                    container: container.clone(),
                });
            }
        }
        let mut open = false;
        for link in ["cwd", "root", "exe"] {
            if let Entry::Read(dev) = inspect.device(pid, link)?
                && dev == t.st_dev
            {
                open = true;
            }
        }
        if open {
            out.push(BtrfsBlocker::OpenReference {
                pid,
                comm: inspect.comm(pid)?,
                container,
            });
        }
    }
    let (uninspected, more_refused) = inspect.finish();
    if truncated || more_refused {
        out.push(BtrfsBlocker::ScanTruncated);
    }
    Ok((out, uninspected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zfs::mountinfo;

    fn table(s: &str) -> Vec<MountEntry> {
        mountinfo::parse(s.as_bytes()).unwrap()
    }

    // Fixture rows in the kernel's mountinfo format (not captured from a
    // live system): the filesystem is device 0:42, its top level holds
    // `@data`, and `@data/web` is a subvolume below it.
    const HOST: &str = "\
22 1 0:42 /@root / rw,relatime shared:1 - btrfs /dev/vdb rw,subvolid=256,subvol=/@root
30 22 0:42 /@data /srv/data rw,relatime shared:2 - btrfs /dev/vdb rw,subvolid=257,subvol=/@data
31 22 0:50 / /srv/other rw,relatime shared:3 - ext4 /dev/vdc rw
";

    fn target<'a>(fs_root: &'a str, abs: &'a str) -> Target<'a> {
        Target {
            fs_dev: DevId {
                major: 0,
                minor: 42,
            },
            fs_root,
            abs,
            st_dev: 1,
        }
    }

    #[test]
    fn the_containing_mount_is_the_deepest_mount_point_above_the_path() {
        let t = table(HOST);
        let m = containing_mount(&t, "/srv/data/web").unwrap();
        assert_eq!(m.mount_point.text, "/srv/data");
        assert_eq!(m.root.text, "/@data");
        // `/srv/data-2` is not beneath `/srv/data`.
        assert_eq!(
            containing_mount(&t, "/srv/data-2/x")
                .unwrap()
                .mount_point
                .text,
            "/"
        );
    }

    #[test]
    fn an_unmounted_subvolume_has_no_host_blockers() {
        let t = table(HOST);
        assert!(host_blockers(&t, &target("/@data/web", "/srv/data/web")).is_empty());
    }

    #[test]
    fn a_subvolume_that_is_a_mounted_root_or_bind_mounted_is_blocked() {
        let rows = format!(
            "{HOST}\
40 22 0:42 /@data/web /srv/web rw,relatime shared:4 - btrfs /dev/vdb rw,subvolid=258,subvol=/@data/web
41 22 0:42 /@data/web/files /mnt/files rw,relatime - btrfs /dev/vdb rw,subvolid=258,subvol=/@data/web
42 22 0:42 /@data/web-2 /mnt/web2 rw,relatime - btrfs /dev/vdb rw,subvolid=259,subvol=/@data/web-2
"
        );
        let t = table(&rows);
        let b = host_blockers(&t, &target("/@data/web", "/srv/data/web"));
        assert_eq!(
            b,
            [
                BtrfsBlocker::Mounted {
                    mount_point: "/srv/web".into(),
                    root: "/@data/web".into()
                },
                BtrfsBlocker::Mounted {
                    mount_point: "/mnt/files".into(),
                    root: "/@data/web/files".into()
                },
            ]
        );
    }

    #[test]
    fn a_mount_beneath_the_path_or_an_overlay_on_it_is_blocked() {
        let rows = format!(
            "{HOST}\
50 30 0:60 / /srv/data/web/cache rw - tmpfs tmpfs rw
51 22 0:61 / /var/lib/x rw - overlay overlay rw,lowerdir=/srv/data/web/l,upperdir=/srv/up,workdir=/srv/wd
"
        );
        let t = table(&rows);
        let b = host_blockers(&t, &target("/@data/web", "/srv/data/web"));
        assert_eq!(
            b,
            [
                BtrfsBlocker::MountBeneath {
                    mount_point: "/srv/data/web/cache".into(),
                    fs_type: "tmpfs".into()
                },
                BtrfsBlocker::MountBeneath {
                    mount_point: "/var/lib/x".into(),
                    fs_type: "overlay".into()
                },
            ]
        );
    }

    #[test]
    fn another_filesystem_with_the_same_root_is_not_the_subvolume() {
        let rows = format!(
            "{HOST}60 22 0:43 /@data/web /mnt/elsewhere rw - btrfs /dev/vdd rw,subvolid=258\n"
        );
        let t = table(&rows);
        assert!(host_blockers(&t, &target("/@data/web", "/srv/data/web")).is_empty());
    }
}
