//! `dir.rename` (§11.4): a project directory renamed to another name in the
//! same projects root, never replacing. The rename of a project whose
//! storage is a plain directory or a btrfs subvolume (a ZFS project is
//! renamed with `zfs.rename`).
//!
//! The shape is closed:
//!
//! - the admin's only (a tenant is `denied`, rule `admin_only`);
//! - both names are first-level entries of one `projects: true` root: a
//!   [`RelPath`](crate::proto::types::RelPath) of depth 1, so neither can be
//!   the root itself, `..`, or anything deeper; each is judged by the path
//!   policy, the floor and the helper's own files ([`check`]) like any
//!   mutation;
//! - the source is opened beneath its parent without following a link and
//!   must be a directory (a symlink is refused, never followed), and is the
//!   same inode under the lock;
//! - `renameat2(RENAME_NOREPLACE)` between the two parents the helper opened:
//!   an existing destination is `conflict` (`exists`), a move across
//!   filesystems `conflict` (`cross_device`), and nothing is ever replaced;
//! - refused while anything holds the directory ([`refuse_held`], `conflict`,
//!   reason `held`): a mount at or beneath it, the filesystem mounted again
//!   at or below it, an overlay with a directory in it, another mount
//!   namespace (a container's) with such a mount, or a host process whose
//!   cwd, root or executable is in it. The walk is bounded; a cut walk
//!   refuses too.
//!
//! The project keys of both names are taken EX.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::fs::RenameFlags;
use rustix::io::Errno;

use super::caller::{Caller, CallerKind};
use super::{Runtime, check, denied, helper_error, schema};
use crate::fsops::FsOpError;
use crate::fsops::resolve::{PATH_NOFOLLOW, fstat, locate};
use crate::fsops::stat::{kind_of, same_inode};
use crate::guard::Operation;
use crate::lock::KeySet;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::fs_ops::{DirRename, DirRenameParams};
use crate::proto::types::{Kind, Mutated};
use crate::server::{CallContext, Dispatcher};
use crate::zfs::holders::{self, ContainerLookup, ScanError};
use crate::zfs::mountinfo::{DevId, Field, MountEntry, path_at_or_below};
use crate::zfs::procfs::{PROC, ProcRoot};

/// What `dir.rename` reads besides the runtime: where `/proc` is, the
/// running containers (to name a namespace), and the walk's bound.
pub struct DirRenameEnv {
    pub rt: Arc<Runtime>,
    pub proc_base: String,
    pub containers: Arc<dyn ContainerLookup>,
    pub max_pids: usize,
}

impl DirRenameEnv {
    /// The production environment.
    pub fn system(rt: Arc<Runtime>) -> Self {
        Self {
            containers: Arc::new(crate::docker::DockerContainers::new(rt.programs.clone())),
            rt,
            proc_base: PROC.to_string(),
            max_pids: holders::MAX_PIDS,
        }
    }
}

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    register_with(d, Arc::new(DirRenameEnv::system(rt.clone())));
}

/// Register `dir.rename` with `env`.
pub fn register_with(d: &mut Dispatcher, env: Arc<DirRenameEnv>) {
    d.register::<DirRename, _>(move |ctx, p| rename(&env, ctx, p));
}

fn conflict(reason: &str, target: &str, message: impl Into<String>) -> HelperError {
    HelperError::new(ErrorKind::Conflict, message)
        .with("reason", reason)
        .with("target", target)
}

/// `dir.rename`.
pub fn rename(
    env: &DirRenameEnv,
    ctx: &mut CallContext<'_>,
    p: DirRenameParams,
) -> Result<Mutated, HelperError> {
    let rt = &env.rt;
    let caller = Caller::of(&p.role);
    if caller.kind() == CallerKind::Tenant {
        return Err(denied(
            super::compose::ADMIN_ONLY,
            &p.from.to_string(),
            "dir.rename is the admin's",
        ));
    }
    let from = check(rt, &p.from, Operation::Mutate, &caller)?;
    let to = check(rt, &p.to, Operation::Mutate, &caller)?;
    if !std::ptr::eq(from.root, to.root) {
        return Err(schema("to", "from and to must name the same root"));
    }
    if !from.root.projects {
        return Err(denied(
            "not_project_dir",
            &from.target(),
            "dir.rename renames a project directory: a first-level entry of a projects root",
        ));
    }
    for (field, c) in [("from", &from), ("to", &to)] {
        if c.rel.depth() != 1 {
            return Err(schema(
                field,
                "a project directory is a first-level entry of its projects root",
            ));
        }
    }
    if from.rel == to.rel {
        return Err(schema("to", "to names the directory itself"));
    }
    let from_target = from.target();
    let to_target = to.target();
    let src = locate(from.root, &from.rel).map_err(|e| helper_error(e, &from_target))?;
    let fd = src
        .open(PATH_NOFOLLOW, "the directory")
        .map_err(|e| helper_error(e, &from_target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &from_target))?;
    match kind_of(st.st_mode) {
        Kind::Dir => {}
        Kind::Symlink => return Err(helper_error(FsOpError::Symlink, &from_target)),
        found => {
            return Err(helper_error(
                FsOpError::WrongKind {
                    what: "the source",
                    expected: "directory",
                    found,
                },
                &from_target,
            ));
        }
    }
    let dst = locate(to.root, &to.rel).map_err(|e| helper_error(e, &to_target))?;
    let mut keys = KeySet::new();
    keys.extend(&from.mutation_keys());
    keys.extend(&to.mutation_keys());
    let _scope = rt.locker.scope(ctx, &keys)?;
    // Under the lock: the name must still be the directory checked.
    let now = src
        .stat()
        .map_err(|e| helper_error(e, &from_target))?
        .ok_or_else(|| {
            helper_error(
                FsOpError::NotFound {
                    what: "the directory",
                },
                &from_target,
            )
        })?;
    if !same_inode(&now, &st) {
        return Err(helper_error(FsOpError::Changed, &from_target));
    }
    drop(fd);
    refuse_held(env, &from_target)?;
    match rustix::fs::renameat_with(
        &src.parent,
        &src.name,
        &dst.parent,
        &dst.name,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {}
        Err(Errno::EXIST | Errno::NOTEMPTY) => {
            return Err(helper_error(
                FsOpError::Exists {
                    what: "the destination",
                },
                &to_target,
            ));
        }
        Err(Errno::XDEV) => return Err(helper_error(FsOpError::CrossDevice, &to_target)),
        Err(Errno::BUSY) => {
            return Err(conflict(
                "held",
                &from_target,
                format!("{from_target} is busy (a mount point, or in use)"),
            ));
        }
        Err(e) => return Err(helper_error(FsOpError::syscall("renameat2", e), &to_target)),
    }
    let after = dst
        .stat()
        .map_err(|e| helper_error(e, &to_target))?
        .map(|s| rt.stat(&s));
    Ok(Mutated {
        before: Some(rt.stat(&st)),
        after,
    })
}

/// The mount of `table` that `abs` is reached through: the deepest exact
/// mount point at or above it, the last such row when mounts are stacked.
fn containing_mount<'t>(table: &'t [MountEntry], abs: &str) -> Option<&'t MountEntry> {
    table
        .iter()
        .enumerate()
        .filter(|(_, m)| m.mount_point.exact && path_at_or_below(abs, &m.mount_point.text))
        .max_by_key(|(i, m)| (m.mount_point.text.len(), *i))
        .map(|(_, m)| m)
}

/// `f` lies at or below `dir`, or cannot be placed (which fails closed).
fn at_or_below(f: &Field, dir: &str) -> bool {
    !f.exact || path_at_or_below(&f.text, dir)
}

/// The path of `abs` within the filesystem `via` mounts, as mountinfo
/// prints a mount's root; `None` when `via`'s fields cannot be placed.
fn fs_path(via: &MountEntry, abs: &str) -> Option<String> {
    if !via.root.exact || !via.mount_point.exact {
        return None;
    }
    let rest = abs.strip_prefix(via.mount_point.text.as_str())?;
    // A path value: the separator left after the mount point is not data.
    let rest = rest.trim_start_matches('/');
    let root = via.root.text.as_str();
    Some(match (rest.is_empty(), root == "/") {
        (true, _) => root.to_string(),
        (false, true) => format!("/{rest}"),
        (false, false) => format!("{root}/{rest}"),
    })
}

/// What to look for.
struct Target<'a> {
    abs: &'a str,
    dev: DevId,
    fs_root: &'a str,
}

/// A mount of the directory or of something in it: the same filesystem
/// with its root at or below the directory, or an overlay with a layer in
/// it.
fn mounts_it(m: &MountEntry, t: &Target<'_>) -> bool {
    (m.dev == t.dev && at_or_below(&m.root, t.fs_root))
        || m.overlay.iter().any(|(_, f)| at_or_below(f, t.abs))
}

/// A `/proc` read of another process the helper may not make: only when it
/// is not root (a test run), where it says nothing about the node. As root
/// it fails the check.
fn tolerated(e: &FsOpError) -> bool {
    e.errno() == Some(Errno::ACCESS) && !rustix::process::geteuid().is_root()
}

fn comm(proc: &ProcRoot, pid: u32) -> String {
    proc.read(&format!("{pid}/comm"), 64)
        .ok()
        .flatten()
        .map(|b| String::from_utf8_lossy(crate::line::strip_line_ending_bytes(&b)).into_owned())
        .unwrap_or_default()
}

/// `conflict` (`held`) when anything holds the directory at `abs` (see the
/// module docs), naming each holder in `data.holders`.
fn refuse_held(env: &DirRenameEnv, abs: &str) -> Result<(), HelperError> {
    let scan_err = |e: ScanError| match e {
        ScanError::Fs(e) => helper_error(e, "/proc"),
        ScanError::Output(e) => e.into(),
    };
    let proc = ProcRoot::open(&env.proc_base).map_err(|e| helper_error(e, &env.proc_base))?;
    let table = holders::read_table(&proc, "self/mountinfo")
        .map_err(scan_err)?
        .ok_or_else(|| HelperError::internal("the helper's mountinfo is unreadable"))?;
    let via = containing_mount(&table, abs)
        .ok_or_else(|| HelperError::internal(format!("no mount holds {abs}")))?;
    let fs_root = fs_path(via, abs).ok_or_else(|| {
        conflict(
            "held",
            abs,
            format!("the mount {abs} is reached through cannot be placed; it is not renamed"),
        )
    })?;
    let t = Target {
        abs,
        dev: via.dev,
        fs_root: &fs_root,
    };
    let mut held: Vec<String> = Vec::new();
    for m in &table {
        if at_or_below(&m.mount_point, abs) {
            held.push(format!(
                "{} is mounted at {}",
                m.fs_type, m.mount_point.text
            ));
        } else if mounts_it(m, &t) {
            held.push(format!("it is mounted again at {}", m.mount_point.text));
        }
    }
    let fs = |e: FsOpError| helper_error(e, "/proc");
    let host_ns = proc
        .stat("self/ns/mnt")
        .map_err(fs)?
        .ok_or_else(|| HelperError::internal("the helper has no mount namespace"))?
        .st_ino;
    let mut by_ns: BTreeMap<u64, String> = BTreeMap::new();
    for c in env.containers.containers()?.unwrap_or_default() {
        if let Ok(Some(st)) = proc.stat(&format!("{}/ns/mnt", c.pid)) {
            by_ns.insert(st.st_ino, c.name.clone());
        }
    }
    let (pids, truncated) = holders::pids(&proc, env.max_pids).map_err(scan_err)?;
    if truncated {
        held.push("the /proc walk was cut at its bound".to_string());
    }
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    for pid in pids {
        let ns = match proc.stat(&format!("{pid}/ns/mnt")) {
            Ok(Some(st)) => st.st_ino,
            Ok(None) => continue,
            Err(e) if tolerated(&e) => continue,
            Err(e) => return Err(fs(e)),
        };
        if ns != host_ns {
            if seen.insert(ns) {
                match holders::read_table(&proc, &format!("{pid}/mountinfo")) {
                    Ok(Some(table)) if table.iter().any(|m| mounts_it(m, &t)) => {
                        let who = by_ns
                            .get(&ns)
                            .map_or_else(String::new, |c| format!(" (container {c})"));
                        held.push(format!(
                            "the mount namespace of pid {pid} ({}){who} mounts it",
                            comm(&proc, pid)
                        ));
                    }
                    Ok(_) => {}
                    Err(ScanError::Fs(e)) if tolerated(&e) => {}
                    Err(e) => return Err(scan_err(e)),
                }
            }
            continue;
        }
        for link in ["cwd", "root", "exe"] {
            match proc.read_link(&format!("{pid}/{link}")) {
                Ok(Some(target)) => {
                    if std::str::from_utf8(&target).is_ok_and(|s| path_at_or_below(s, abs)) {
                        held.push(format!(
                            "pid {pid} ({}) has its {link} in it",
                            comm(&proc, pid)
                        ));
                    }
                }
                Ok(None) => {}
                Err(e) if tolerated(&e) => {}
                Err(e) => return Err(fs(e)),
            }
        }
    }
    if held.is_empty() {
        return Ok(());
    }
    Err(conflict(
        "held",
        abs,
        format!(
            "{abs} is in use ({}); stop what holds it, then rename",
            held.join("; ")
        ),
    )
    .with("holders", held))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zfs::mountinfo;

    fn table(s: &str) -> Vec<MountEntry> {
        mountinfo::parse(s.as_bytes()).unwrap()
    }

    const TABLE: &str = "\
20 1 0:30 / / rw - ext4 /dev/vda1 rw\n\
30 20 0:40 /hl /srv/bt rw - btrfs /dev/vdc rw\n\
31 20 0:40 /hl/apps/web/data /mnt/webdata rw - btrfs /dev/vdc rw\n\
32 20 0:41 / /srv/bt/apps/media/cache rw - tmpfs tmpfs rw\n";

    #[test]
    fn the_filesystem_path_is_the_mount_root_joined_with_the_rest() {
        let t = table(TABLE);
        let via = containing_mount(&t, "/srv/bt/apps/web").unwrap();
        assert_eq!(via.mount_id, 30);
        assert_eq!(
            fs_path(via, "/srv/bt/apps/web").as_deref(),
            Some("/hl/apps/web")
        );
        let root = containing_mount(&t, "/srv/x").unwrap();
        assert_eq!(fs_path(root, "/srv/x").as_deref(), Some("/srv/x"));
        assert_eq!(fs_path(via, "/srv/bt").as_deref(), Some("/hl"));
    }

    #[test]
    fn a_bind_of_something_in_it_holds_it_and_a_sibling_does_not() {
        let t = table(TABLE);
        let web = Target {
            abs: "/srv/bt/apps/web",
            dev: t[1].dev,
            fs_root: "/hl/apps/web",
        };
        assert!(mounts_it(&t[2], &web), "a bind of web/data");
        assert!(!mounts_it(&t[1], &web), "the filesystem's own mount");
        let webapp = Target {
            abs: "/srv/bt/apps/webapp",
            dev: t[1].dev,
            fs_root: "/hl/apps/webapp",
        };
        assert!(!mounts_it(&t[2], &webapp), "a name sharing a prefix");
        assert!(at_or_below(&t[3].mount_point, "/srv/bt/apps/media"));
        assert!(!at_or_below(&t[3].mount_point, "/srv/bt/apps/med"));
    }
}
