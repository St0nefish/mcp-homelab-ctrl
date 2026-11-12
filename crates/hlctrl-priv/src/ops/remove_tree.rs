//! `dir.remove_tree` (§11.4): a directory and everything beneath it, the
//! admin's only (a tenant is `denied`, rule `admin_only`).
//!
//! Two phases, so that a refusal anywhere removes nothing:
//!
//! 1. **Judge.** The target is checked as `dir.remove` checks it (a
//!    directory, not a symlink, not a mountpoint, not a project directory
//!    holding a compose file, not a policy root). Then every entry beneath it
//!    is visited with `openat2` beneath its parent fd, never following a
//!    link, and judged on its own path: the path policy (`fs.block_paths`
//!    binds the admin too), every floor rule, the write-only ones included
//!    (a secret is deleted with `secret.delete`), and the helper's own
//!    files. An entry on another filesystem or reached through another
//!    mount (`st_dev` or the mount id differs from the target's) is a
//!    nested mount, dataset or subvolume (`conflict`, `mountpoint`); a
//!    regular file with more than one link is `conflict` (`hardlinked`); a
//!    policy root inside the tree is `denied` (`root_itself`). A symlink is
//!    judged as the link and unlinked as the link: its target is never
//!    reached. The walk is bounded by [`DIR_REMOVE_TREE_MAX_ENTRIES`] and
//!    [`DIR_REMOVE_TREE_MAX_DEPTH`]; past either it is `limit_exceeded`.
//!    Any refusal is the op's error: the first one, with `data.refused`
//!    counting all of them and `data.refusals` listing the first
//!    [`DIR_REMOVE_TREE_REFUSALS_SHOWN`] (`{target, kind, rule | reason,
//!    message}`).
//! 2. **Remove** (not on a dry run), under the project's EX lock, which is
//!    taken before phase 1: the tree is walked again and removed deepest
//!    first. Every entry must be one phase 1 judged (same inode, same
//!    mount); one that appeared since stops the removal (`conflict`,
//!    `changed`), leaving what was not yet removed.
//!
//! A dry run returns what phase 1 counted and removes nothing.

use std::collections::HashSet;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use serde_json::{Value, json};

use super::caller::{Caller, CallerKind};
use super::{Runtime, check_abs, check_fs, denied, helper_error};
use crate::fsops::FsOpError;
use crate::fsops::dir::{
    EntryStat, entry_stat, fd_entry_stat, has_entry_named, read_entries, remove_empty_dir, unlink,
};
use crate::fsops::resolve::{DIR_RDONLY, PATH_NOFOLLOW, RootFd, fstat, locate, open_beneath};
use crate::fsops::stat::kind_of;
use crate::guard::Operation;
use crate::path::NormPath;
use crate::proto::error::HelperError;
use crate::proto::fs_ops::{
    DIR_REMOVE_TREE_MAX_DEPTH, DIR_REMOVE_TREE_MAX_ENTRIES, DIR_REMOVE_TREE_REFUSALS_SHOWN,
    DirRemoveTree, DirRemoveTreeParams, DirRemoveTreeResult,
};
use crate::proto::types::{Kind, RelPath};
use crate::server::{CallContext, Dispatcher};

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<DirRemoveTree, _>(move |ctx, p| remove_tree(&r, ctx, p));
}

/// `dir.remove_tree`.
pub fn remove_tree(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: DirRemoveTreeParams,
) -> Result<DirRemoveTreeResult, HelperError> {
    let caller = Caller::of(&p.role);
    if caller.kind() == CallerKind::Tenant {
        return Err(denied(
            super::compose::ADMIN_ONLY,
            &p.path.to_string(),
            "dir.remove_tree is the admin's",
        ));
    }
    let c = check_fs(rt, &p.path, Operation::Mutate, &caller)?;
    let target = c.target();
    if c.rel.is_root() || is_policy_root(rt, &c.abs) {
        return Err(denied(
            "root_itself",
            &target,
            "a policy root itself is never removed",
        ));
    }
    if let Some(rule) = c.floor {
        return Err(denied(
            rule.id(),
            &target,
            format!("{target} is under the compiled-in floor ({rule})"),
        ));
    }
    let located = locate(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    let path_fd = located
        .open(PATH_NOFOLLOW, "the directory")
        .map_err(|e| helper_error(e, &target))?;
    let st = fstat(path_fd.as_fd()).map_err(|e| helper_error(e, &target))?;
    let kind = kind_of(st.st_mode);
    if kind != Kind::Dir {
        return Err(helper_error(
            if kind == Kind::Symlink {
                FsOpError::Symlink
            } else {
                FsOpError::WrongKind {
                    what: "the target",
                    expected: "directory",
                    found: kind,
                }
            },
            &target,
        ));
    }
    let top = fd_entry_stat(path_fd.as_fd()).map_err(|e| helper_error(e, &target))?;
    let parent = fd_entry_stat(located.parent.as_fd()).map_err(|e| helper_error(e, &target))?;
    if !parent.same_mount(&top) {
        return Err(helper_error(FsOpError::Mountpoint, &target));
    }
    let dir = located
        .open(DIR_RDONLY, "the directory")
        .map_err(|e| helper_error(e, &target))?;
    if has_entry_named(dir.as_fd(), super::project::COMPOSE_FILENAMES)
        .map_err(|e| helper_error(e, &target))?
    {
        return Err(helper_error(FsOpError::ProjectDir, &target));
    }
    // The lock is held across both phases, so the controller's own writes
    // cannot change the tree between the judging and the removal.
    let _scope = if p.dry_run {
        None
    } else {
        Some(rt.locker.scope(ctx, &c.mutation_keys())?)
    };

    let mut judge = Judge {
        rt,
        root: c.root,
        caller: &caller,
        top,
        entries: 0,
        bytes: 0,
        judged: HashSet::new(),
        refused: 0,
        refusals: Vec::new(),
    };
    judge.walk(&dir, &c.rel, 1)?;
    if let Some(first) = judge.refusals.first() {
        let shown: Vec<Value> = judge.refusals.iter().map(refusal_json).collect();
        let message = if judge.refused == 1 {
            format!("nothing removed: {}", first.message)
        } else {
            format!(
                "nothing removed: {} entries are refused, the first: {}",
                judge.refused, first.message
            )
        };
        let mut e = first.clone();
        e.message = message;
        return Err(e
            .with("refused", judge.refused)
            .with("refusals", Value::Array(shown)));
    }
    let result = DirRemoveTreeResult {
        entries: judge.entries,
        bytes: judge.bytes,
        removed: !p.dry_run,
        before: Some(rt.stat(&st)),
    };
    if p.dry_run {
        return Ok(result);
    }

    let mut remover = Remover {
        top,
        judged: &judge.judged,
    };
    remover.empty(&dir).map_err(|e| helper_error(e, &target))?;
    drop(dir);
    remove_empty_dir(&located.parent, &located.name).map_err(|e| helper_error(e, &target))?;
    Ok(result)
}

/// Whether `abs` is a policy root's own directory.
fn is_policy_root(rt: &Runtime, abs: &NormPath) -> bool {
    rt.roots.iter().any(|r| r.path == *abs)
}

/// One refusal as `data.refusals` lists it.
fn refusal_json(e: &HelperError) -> Value {
    let mut v = json!({
        "kind": e.kind.as_str(),
        "message": e.message,
    });
    for key in ["target", "rule", "reason", "limit"] {
        if let Some(x) = e.data.get(key) {
            v[key] = x.clone();
        }
    }
    v
}

/// Phase 1: judge and count every entry beneath the target.
struct Judge<'a> {
    rt: &'a Runtime,
    root: &'a RootFd,
    caller: &'a Caller,
    /// The target's own stat: every entry must share its filesystem and mount.
    top: EntryStat,
    entries: u64,
    bytes: u64,
    /// The inodes judged removable (all on the target's filesystem).
    judged: HashSet<u64>,
    refused: u64,
    refusals: Vec<HelperError>,
}

impl Judge<'_> {
    fn refuse(&mut self, e: HelperError) {
        self.refused += 1;
        if self.refusals.len() < DIR_REMOVE_TREE_REFUSALS_SHOWN {
            self.refusals.push(e);
        }
    }

    /// Judge the entries of `dir` (open `O_RDONLY | O_DIRECTORY`), which is
    /// `rel` beneath the root; its entries are at `level` below the target.
    /// `Err` is a hard stop (a limit, or an I/O error); a refusal is
    /// recorded and the walk goes on, not descending into what it refused.
    fn walk(&mut self, dir: &OwnedFd, rel: &RelPath, level: u32) -> Result<(), HelperError> {
        let dir_abs = self
            .root
            .abs(rel)
            .map_err(|e| helper_error(e, rel.as_str()))?;
        let dir_target = dir_abs.to_string();
        let budget = DIR_REMOVE_TREE_MAX_ENTRIES.saturating_sub(self.entries);
        let budget = usize::try_from(budget).unwrap_or(usize::MAX);
        let read = read_entries(dir.as_fd(), budget.saturating_add(1))
            .map_err(|e| helper_error(e, &dir_target))?;
        if read.entries.is_empty() {
            return Ok(());
        }
        if level > DIR_REMOVE_TREE_MAX_DEPTH {
            return Err(HelperError::limit_exceeded(
                "dir.remove_tree depth",
                u64::from(DIR_REMOVE_TREE_MAX_DEPTH),
                u64::from(level),
            )
            .with("target", dir_target));
        }
        for raw in read.entries {
            self.entries += 1;
            if self.entries > DIR_REMOVE_TREE_MAX_ENTRIES {
                return Err(HelperError::limit_exceeded(
                    "dir.remove_tree entries",
                    DIR_REMOVE_TREE_MAX_ENTRIES,
                    self.entries,
                ));
            }
            let name = match raw.name {
                Ok(n) => n,
                Err(bytes) => {
                    self.refuse(
                        HelperError::invalid_input(format!(
                            "an entry of {dir_target} has a name that is not UTF-8 ({:?}): \
                             it cannot be judged by its path",
                            String::from_utf8_lossy(&bytes)
                        ))
                        .with("target", dir_target.clone()),
                    );
                    continue;
                }
            };
            let joined = format!("{dir_target}/{name}");
            let entry_rel = match RelPath::parse(&format!("{rel}/{name}")) {
                Ok(r) => r,
                Err(e) => {
                    self.refuse(HelperError::schema("path", e.to_string()).with("target", joined));
                    continue;
                }
            };
            let entry_abs = match self.root.abs(&entry_rel) {
                Ok(a) => a,
                Err(e) => {
                    self.refuse(helper_error(e, &joined));
                    continue;
                }
            };
            let target = entry_abs.to_string();
            let Some(st) = entry_stat(dir.as_fd(), &name).map_err(|e| helper_error(e, &target))?
            else {
                // Removed since the directory was read: nothing to judge.
                self.entries -= 1;
                continue;
            };
            match check_abs(
                self.rt,
                self.root,
                entry_abs.clone(),
                &entry_rel,
                Operation::Mutate,
                self.caller,
            ) {
                Err(e) => {
                    self.refuse(e);
                    continue;
                }
                // A write-only floor rule (a secret) refuses here too: a
                // secret is deleted with `secret.delete`, never swept up.
                Ok(c) => {
                    if let Some(rule) = c.floor {
                        self.refuse(denied(
                            rule.id(),
                            &target,
                            format!("{target} is under the compiled-in floor ({rule})"),
                        ));
                        continue;
                    }
                }
            }
            if !st.same_mount(&self.top) {
                self.refuse(helper_error(FsOpError::Mountpoint, &target));
                continue;
            }
            match kind_of(st.mode) {
                Kind::Dir => {
                    if is_policy_root(self.rt, &entry_abs) {
                        self.refuse(denied(
                            "root_itself",
                            &target,
                            "a policy root itself is never removed",
                        ));
                        continue;
                    }
                    let child = match open_beneath(dir.as_fd(), &name, DIR_RDONLY, "directory") {
                        Ok(c) => c,
                        Err(e) => {
                            self.refuse(helper_error(e, &target));
                            continue;
                        }
                    };
                    self.walk(&child, &entry_rel, level + 1)?;
                }
                Kind::File if st.nlink > 1 => {
                    self.refuse(helper_error(
                        FsOpError::Hardlinked { nlink: st.nlink },
                        &target,
                    ));
                    continue;
                }
                _ => self.bytes = self.bytes.saturating_add(st.size),
            }
            self.judged.insert(st.ino);
        }
        if read.more {
            return Err(HelperError::limit_exceeded(
                "dir.remove_tree entries",
                DIR_REMOVE_TREE_MAX_ENTRIES,
                self.entries + 1,
            ));
        }
        Ok(())
    }
}

/// Phase 2: remove what phase 1 judged, deepest first.
struct Remover<'a> {
    top: EntryStat,
    judged: &'a HashSet<u64>,
}

impl Remover<'_> {
    /// Remove every entry of `dir` (open `O_RDONLY | O_DIRECTORY`), leaving
    /// it empty.
    fn empty(&mut self, dir: &OwnedFd) -> Result<(), FsOpError> {
        // Phase 1 bounded the tree; a directory that grew past the bound
        // since holds an entry phase 1 never judged.
        let max = usize::try_from(DIR_REMOVE_TREE_MAX_ENTRIES).unwrap_or(usize::MAX);
        let read = read_entries(dir.as_fd(), max)?;
        if read.more {
            return Err(FsOpError::Changed);
        }
        for raw in read.entries {
            let Ok(name) = raw.name else {
                return Err(FsOpError::Changed);
            };
            let Some(st) = entry_stat(dir.as_fd(), &name)? else {
                continue;
            };
            if !st.same_mount(&self.top) || !self.judged.contains(&st.ino) {
                return Err(FsOpError::Changed);
            }
            if kind_of(st.mode) == Kind::Dir {
                let child = open_beneath(dir.as_fd(), &name, DIR_RDONLY, "directory")?;
                // The open is beneath `dir` and refuses a link: the inode
                // opened must still be the one judged.
                let opened = fd_entry_stat(child.as_fd())?;
                if opened.ino != st.ino || !opened.same_mount(&self.top) {
                    return Err(FsOpError::Changed);
                }
                self.empty(&child)?;
                drop(child);
                match remove_empty_dir(dir, &name) {
                    Ok(()) | Err(FsOpError::NotFound { .. }) => {}
                    Err(e) => return Err(e),
                }
            } else {
                match unlink(dir, &name) {
                    Ok(()) | Err(FsOpError::NotFound { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }
}
