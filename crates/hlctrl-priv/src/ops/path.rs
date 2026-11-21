//! `path.resolve`, `path.stat`, `dir.list`, `dir.create`, `dir.remove`
//! (§11.4).

use super::caller::{Caller, CallerKind};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::Stat as RawStat;

use super::{
    Runtime, check_abs_with, check_fs, check_fs_with, check_identity, helper_error, path_decision,
    path_floor, project, project_rel_of,
};
use crate::floor::FloorEffect;
use crate::fsops::FsOpError;
use crate::fsops::accounts::NameTable;
use crate::fsops::attrs::{Requested, default_mode_for, new_object_attrs};
use crate::fsops::create::create_dir;
use crate::fsops::dir::{RawEntry, has_entry_named, read_entries, read_link, remove_empty_dir};
use crate::fsops::resolve::{
    DIR_RDONLY, Located, PATH_NOFOLLOW, fstat, locate, open_beneath, open_path, stat_name,
};
use crate::fsops::stat::{kind_of, mode_bits, mtime_ns};
use crate::guard::{Decision, Operation};
use crate::path::NormPath;
use crate::proto::error::HelperError;
use crate::proto::fs_ops::{
    DIR_LIST_MAX, DIR_LIST_WORK_MAX, DirCreate, DirCreateParams, DirCreateResult, DirEntry,
    DirList, DirListParams, DirListResult, DirRemove, DirRemoveParams, ListOnly, PathResolve,
    PathResolveParams, PathResolveResult, PathStat, PathStatParams,
};
use crate::proto::types::{Kind, Mutated, RelPath};
use crate::server::{CallContext, Dispatcher};

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<PathResolve, _>(move |_ctx, p| resolve(&r, p));
    let r = rt.clone();
    d.register::<PathStat, _>(move |_ctx, p| stat(&r, p));
    let r = rt.clone();
    d.register::<DirList, _>(move |_ctx, p| list(&r, p));
    let r = rt.clone();
    d.register::<DirCreate, _>(move |ctx, p| create(&r, ctx, p));
    let r = rt.clone();
    d.register::<DirRemove, _>(move |ctx, p| remove(&r, ctx, p));
}

/// `path.resolve`: the parent must exist; the target may not. A storage
/// identity lookup ([`check_identity`]): it answers whether the path exists
/// and its kind, never its content, so no configured block refuses an admin.
fn resolve(rt: &Runtime, p: PathResolveParams) -> Result<PathResolveResult, HelperError> {
    let c = check_identity(rt, &p)?;
    let target = c.target();
    let st = if c.rel.is_root() {
        // The root exists: it was opened at start.
        Some(
            open_path(c.root, &c.rel)
                .map_err(|e| helper_error(e, &target))?
                .1,
        )
    } else {
        let located = locate(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
        located.stat().map_err(|e| helper_error(e, &target))?
    };
    Ok(PathResolveResult {
        exists: st.is_some(),
        kind: st.map(|s| kind_of(s.st_mode)),
        abs_path: c.abs.to_string(),
    })
}

/// `path.stat`: metadata only, so allowed on a read-floored path. A storage
/// identity lookup ([`check_identity`]): no configured block refuses an
/// admin's.
fn stat(rt: &Runtime, p: PathStatParams) -> Result<crate::proto::types::Stat, HelperError> {
    let c = check_identity(rt, &p)?;
    let target = c.target();
    let (_fd, st) = open_path(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    Ok(rt.stat(&st))
}

// ---------------------------------------------------------------------------
// dir.list
// ---------------------------------------------------------------------------

struct Lister<'a> {
    rt: &'a Runtime,
    root: &'a crate::fsops::resolve::RootFd,
    /// Whom the listing serves: an admin's skips what the floor lifts for it.
    caller: CallerKind,
    /// The passwd and group files, read once for the whole listing.
    names: NameTable,
    only: ListOnly,
    max_depth: u32,
    entries: Vec<DirEntry>,
    hidden: u32,
    truncated: bool,
    /// Every entry visited, shown or not: the work bound (§4.4).
    visited: usize,
}

impl Lister<'_> {
    /// List `dir` (open `O_RDONLY | O_DIRECTORY`) at `abs`, whose entries are
    /// `rel_prefix/<name>` in the result. `rel_from_root` is the listed path
    /// relative to the root, for the floor's project test.
    fn walk(
        &mut self,
        dir: &OwnedFd,
        abs: &NormPath,
        rel_from_root: &[String],
        rel_prefix: &str,
        depth: u32,
    ) -> Result<(), FsOpError> {
        // Read no more than the remaining work budget (plus one, so an exact
        // fit is not reported as truncated): memory is bounded by the cap,
        // not by the directory.
        let budget = DIR_LIST_WORK_MAX.saturating_sub(self.visited) + 1;
        let read = read_entries(dir.as_fd(), budget)?;
        let mut raw = read.entries;
        // Byte order within a directory, children right after their parent:
        // the listing is deterministic for the caller that diffs two of them.
        raw.sort_by(|a, b| name_bytes(&a.name).cmp(name_bytes(&b.name)));
        for RawEntry { name, .. } in raw {
            if self.truncated {
                return Ok(());
            }
            self.visited += 1;
            if self.visited > DIR_LIST_WORK_MAX {
                self.truncated = true;
                return Ok(());
            }
            let Ok(name) = name else {
                // A name the protocol cannot carry is hidden, not mangled.
                self.hidden += 1;
                continue;
            };
            // A name the path grammar refuses (a control character, or one
            // that takes the joined path over its bounds) is hidden the same
            // way: nothing is concluded from it and nothing under it is
            // visited.
            let Ok(entry_abs) = NormPath::parse(&format!("{abs}/{name}")) else {
                self.hidden += 1;
                continue;
            };
            if entry_abs.to_string().len() > crate::proto::types::REL_PATH_MAX
                || entry_abs.components().len() > crate::path::MAX_COMPONENTS
            {
                self.hidden += 1;
                continue;
            }
            let Some(st) = stat_name(dir.as_fd(), &name)? else {
                // Raced away between getdents and stat.
                continue;
            };
            let mut entry_rel: Vec<String> = rel_from_root.to_vec();
            entry_rel.push(name.clone());
            // Policy: a blocked entry is counted, not shown; nothing under it
            // is visited.
            if let Decision::Deny(_) =
                path_decision(self.rt, &entry_abs, Operation::Enumerate, self.caller)
            {
                self.hidden += 1;
                continue;
            }
            let project_rel = project_rel_of(self.rt, self.root, &entry_abs, &entry_rel);
            let components: Option<Vec<&str>> = project_rel
                .as_ref()
                .map(|r| r.iter().map(String::as_str).collect());
            let floor = path_floor(
                self.rt,
                &entry_abs,
                components.as_deref(),
                Operation::Enumerate,
                self.caller,
                true,
            );
            let write_only = match floor.map(|f| f.effect()) {
                Some(FloorEffect::Refuse) => {
                    self.hidden += 1;
                    continue;
                }
                Some(FloorEffect::WriteOnly) => true,
                None => false,
            };
            let kind = kind_of(st.st_mode);
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let show = match self.only {
                ListOnly::Any => true,
                ListOnly::Files => kind == Kind::File,
            };
            if show {
                if self.entries.len() >= DIR_LIST_MAX {
                    self.truncated = true;
                    return Ok(());
                }
                self.entries
                    .push(self.entry(&rel, &st, kind, write_only, dir, &name)?);
            }
            if kind == Kind::Dir && depth < self.max_depth {
                // A symlink never gets here (kind would be Symlink), and the
                // open refuses one anyway.
                match open_beneath(dir.as_fd(), &name, DIR_RDONLY, "directory") {
                    Ok(child) => {
                        self.walk(&child, &entry_abs, &entry_rel, &rel, depth + 1)?;
                    }
                    // Removed or replaced since the stat: skip it.
                    Err(FsOpError::NotFound { .. } | FsOpError::Symlink) => {}
                    Err(FsOpError::WrongKind { .. }) => {}
                    Err(e) if e.errno() == Some(rustix::io::Errno::NOTDIR) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if read.more {
            // Entries past the budget were never read; they count as work
            // left undone.
            self.truncated = true;
        }
        Ok(())
    }

    fn entry(
        &self,
        rel: &str,
        st: &RawStat,
        kind: Kind,
        write_only: bool,
        dir: &OwnedFd,
        name: &str,
    ) -> Result<DirEntry, FsOpError> {
        let mut e = DirEntry {
            rel: rel.to_string(),
            kind,
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime_ns: mtime_ns(st),
            uid: None,
            gid: None,
            owner: None,
            group: None,
            mode: None,
            nlink: None,
            symlink_target: None,
        };
        if !write_only {
            e.uid = Some(st.st_uid);
            e.gid = Some(st.st_gid);
            e.owner = self.names.name_of_uid(st.st_uid);
            e.group = self.names.name_of_gid(st.st_gid);
            e.mode = Some(mode_bits(st.st_mode));
            e.nlink = Some(crate::fsops::stat::nlink(st));
            if kind == Kind::Symlink {
                e.symlink_target = read_link(dir.as_fd(), name).ok();
            }
        }
        Ok(e)
    }
}

fn list(rt: &Runtime, p: DirListParams) -> Result<DirListResult, HelperError> {
    let caller = Caller::of(&p.role);
    let c = check_fs(rt, &p.path, Operation::Read, &caller)?;
    let target = c.target();
    let dir =
        open_beneath(c.root.fd.as_fd(), c.rel.as_str(), DIR_RDONLY, "directory").map_err(|e| {
            match e.errno() {
                Some(rustix::io::Errno::NOTDIR) => helper_error(
                    FsOpError::WrongKind {
                        what: "the target",
                        expected: "directory",
                        found: Kind::Other,
                    },
                    &target,
                ),
                _ => helper_error(e, &target),
            }
        })?;
    let rel_from_root: Vec<String> = c.rel.components().map(str::to_string).collect();
    let mut lister = Lister {
        rt,
        root: c.root,
        caller: caller.kind(),
        names: rt.accounts.names(),
        only: p.only,
        max_depth: p.depth.get(),
        entries: Vec::new(),
        hidden: 0,
        truncated: false,
        visited: 0,
    };
    lister
        .walk(&dir, &c.abs, &rel_from_root, "", 1)
        .map_err(|e| helper_error(e, &target))?;
    Ok(DirListResult {
        entries: lister.entries,
        hidden: lister.hidden,
        truncated: lister.truncated,
    })
}

// ---------------------------------------------------------------------------
// dir.create
// ---------------------------------------------------------------------------

fn create(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: DirCreateParams,
) -> Result<DirCreateResult, HelperError> {
    let caller = Caller::of(&p.role);
    // An existing directory is left untouched, so a directory above the
    // helper's own files may be named (`helper_integrity`); the files
    // themselves still may not.
    let c = check_fs_with(rt, &p.path, Operation::Mutate, &caller, false)?;
    let target = c.target();
    let requested = Requested {
        owner: p.owner.as_ref(),
        group: p.group.as_ref(),
        mode: p.mode,
    };
    if let Some(m) = p.mode {
        crate::fsops::attrs::validate_mode(m.bits(), true).map_err(|e| helper_error(e, &target))?;
    }
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;

    // The components to create: with `parents`, every missing prefix; without,
    // just the last, whose parent must exist.
    let mut created = Vec::new();
    let mut before = None;
    let mut after = None;
    let steps: Vec<RelPath> = if p.parents {
        prefixes(&c.rel)?
    } else {
        vec![c.rel.clone()]
    };
    let last = steps.len().saturating_sub(1);
    for (i, rel) in steps.iter().enumerate() {
        let is_last = i == last;
        // Every prefix is checked against the policy and the floor too: a
        // parent component is a path this op creates.
        let abs = c.root.abs(rel).map_err(|e| helper_error(e, &target))?;
        let step = check_abs_with(rt, c.root, abs, rel, Operation::Mutate, &caller, false)?;
        let step_target = step.target();
        let located = locate(c.root, rel).map_err(|e| helper_error(e, &step_target))?;
        if let Some(st) = located.stat().map_err(|e| helper_error(e, &step_target))? {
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
                    &step_target,
                ));
            }
            if is_last {
                // Existing: untouched, no chown, no chmod (§7.5).
                before = Some(rt.stat(&st));
                after = before.clone();
            }
            continue;
        }
        let parent = located
            .parent_stat()
            .map_err(|e| helper_error(e, &step_target))?;
        let none = Requested::default();
        let attrs = new_object_attrs(
            &parent,
            if is_last { &requested } else { &none },
            true,
            default_mode_for(parent.st_mode, true),
            &rt.accounts,
        )
        .map_err(|e| helper_error(e, &step_target))?;
        let st = create_dir(&located, attrs).map_err(|e| helper_error(e, &step_target))?;
        created.push(rel.clone());
        if is_last {
            after = Some(rt.stat(&st));
        }
    }
    Ok(DirCreateResult {
        created,
        before,
        after,
    })
}

fn name_bytes(name: &Result<String, Vec<u8>>) -> &[u8] {
    match name {
        Ok(s) => s.as_bytes(),
        Err(b) => b,
    }
}

/// Every prefix of `rel`, shortest first, ending with `rel` itself.
fn prefixes(rel: &RelPath) -> Result<Vec<RelPath>, HelperError> {
    let mut out = Vec::new();
    let mut acc = String::new();
    for c in rel.components() {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(c);
        // A prefix of a valid RelPath is a valid RelPath; the error arm is
        // unreachable, and still not a panic.
        out.push(RelPath::parse(&acc).map_err(|e| HelperError::schema("path", e.to_string()))?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// dir.remove
// ---------------------------------------------------------------------------

fn remove(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: DirRemoveParams,
) -> Result<Mutated, HelperError> {
    let c = check_fs(rt, &p.path, Operation::Mutate, &Caller::of(&p.role))?;
    let target = c.target();
    let located = locate(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    let dir = located
        .open(PATH_NOFOLLOW, "the directory")
        .map_err(|e| helper_error(e, &target))?;
    let st = fstat(dir.as_fd()).map_err(|e| helper_error(e, &target))?;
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
    let parent = located
        .parent_stat()
        .map_err(|e| helper_error(e, &target))?;
    if parent.st_dev != st.st_dev {
        return Err(helper_error(FsOpError::Mountpoint, &target));
    }
    refuse_project_dir(&located, &target)?;
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    remove_empty_dir(&located.parent, &located.name).map_err(|e| helper_error(e, &target))?;
    Ok(Mutated {
        before: Some(rt.stat(&st)),
        after: None,
    })
}

/// A directory holding a compose file is a project directory; it is not
/// removed by `dir.remove` (§11.4).
fn refuse_project_dir(located: &Located, target: &str) -> Result<(), HelperError> {
    let rd = located
        .open(DIR_RDONLY, "the directory")
        .map_err(|e| helper_error(e, target))?;
    let is_project = has_entry_named(rd.as_fd(), project::COMPOSE_FILENAMES)
        .map_err(|e| helper_error(e, target))?;
    if is_project {
        return Err(helper_error(FsOpError::ProjectDir, target));
    }
    Ok(())
}
