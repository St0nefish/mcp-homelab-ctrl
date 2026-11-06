//! The host filesystem as the bind check sees it (§10.3).
//!
//! A host path from a compose file is a path on the node, not beneath a
//! policy root, so it cannot go through the root resolver. It is walked
//! here instead, one component at a time from `/`, each step an
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`
//! of a single name opened `O_PATH | O_NOFOLLOW`, so the kernel never follows
//! a link on the helper's behalf.
//!
//! A symlink component is a violation unless **only root could have made or
//! replaced it**: the link is owned by root and every directory from `/` to
//! it is owned by root and not group- or other-writable (the §6.5 trust
//! rule, with no sticky exception). Such a link (`/var/run → /run`) is
//! followed by reading it and continuing the walk on its target, so the
//! path the policy judges is the real one. A link anywhere else — inside a
//! user-owned project directory, or in a tree a container can write — is
//! refused: dockerd and compose would follow it, and whoever can write
//! there could aim it anywhere.
//!
//! The walk stops at the deepest existing prefix; the rest is appended
//! lexically (dockerd creates a missing bind source as a directory).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{FileType, OFlags};

use crate::floor::SECRETS_DIR;
use crate::fsops::FsOpError;
use crate::fsops::dir::{read_entries, read_link};
use crate::fsops::resolve::{PATH_NOFOLLOW, fstat, open_beneath};
use crate::fsops::stat::kind_of;
use crate::path::NormPath;
use crate::proto::types::Kind;

/// The most symlinks one walk follows.
pub const MAX_LINKS: usize = 8;
/// The most directory entries a `secrets/` scan visits.
pub const SCAN_BUDGET: usize = 10_000;
/// The deepest a `secrets/` scan descends.
pub const SCAN_DEPTH: usize = 16;
/// Directories queued (each an open fd) at once; more is `TooLarge`.
pub const SCAN_FDS_MAX: usize = 256;

/// A host path, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canonical {
    /// The real path: every symlink followed was trusted, and the
    /// non-existent tail is appended as written.
    pub real: NormPath,
    /// The whole path exists.
    pub exists: bool,
    /// What the final component is, when it exists.
    pub kind: Option<Kind>,
    /// A trusted symlink was followed on the way.
    pub via_symlink: bool,
}

/// Why a host path could not be judged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostFsError {
    /// An untrusted symlink, or more than [`MAX_LINKS`].
    #[error("{at} is a symlink the helper does not follow")]
    Symlink { at: String },
    /// A syscall failed.
    #[error("{0}")]
    Io(String),
}

impl From<FsOpError> for HostFsError {
    fn from(e: FsOpError) -> Self {
        match e {
            FsOpError::Symlink => HostFsError::Symlink {
                at: String::from("(path)"),
            },
            other => HostFsError::Io(other.to_string()),
        }
    }
}

/// The result of scanning a directory tree for project `secrets/`
/// directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scan {
    Clean,
    /// The first `<projects root>/<dir>/secrets` found.
    Found(String),
    /// The scan needed more than [`SCAN_BUDGET`] entries or [`SCAN_DEPTH`]
    /// levels: the tree cannot be shown free of `secrets/` directories.
    TooLarge,
}

/// Whether `child` (components) is a projects root, an ancestor of one, or a
/// top-level directory `<root>/<dir>`: where a `secrets/` scan descends
/// from above a root. Beneath a top-level directory it descends everywhere
/// ([`is_below_root`]), within [`SCAN_BUDGET`] and [`SCAN_DEPTH`].
fn toward_projects(child: &[String], roots: &[NormPath]) -> bool {
    roots.iter().any(|r| {
        let r = r.components();
        r.starts_with(child) || (child.len() == r.len() + 1 && child.starts_with(r))
    })
}

/// Whether `dir` (components) lies strictly beneath a projects root: inside a
/// top-level directory, at any depth. A project can be anywhere there, so a
/// `secrets/` directory anywhere there is a project's.
fn is_below_root(dir: &[String], roots: &[NormPath]) -> bool {
    roots.iter().any(|r| {
        let r = r.components();
        dir.len() > r.len() && dir.starts_with(r)
    })
}

/// What the bind check needs from the filesystem. The production
/// implementation is [`RealHostFs`]; tests supply a table.
pub trait HostFs {
    /// Resolve `path` per the module rules.
    ///
    /// # Errors
    ///
    /// [`HostFsError`].
    fn canonicalize(&self, path: &NormPath) -> Result<Canonical, HostFsError>;

    /// Whether `dir` holds a `secrets` entry (any case).
    ///
    /// # Errors
    ///
    /// [`HostFsError`].
    fn has_secrets_dir(&self, dir: &NormPath) -> Result<bool, HostFsError>;

    /// Scan the directory `dir` for a `<root>/<dir>/secrets` entry (any
    /// case) of any root in `roots`. Only the directories on the way to a
    /// project directory are read; a symlink is never followed.
    ///
    /// # Errors
    ///
    /// [`HostFsError`].
    fn scan_secrets_dirs(&self, dir: &NormPath, roots: &[NormPath]) -> Result<Scan, HostFsError>;
}

/// The node's own filesystem.
pub struct RealHostFs;

/// Whether a directory's stat makes it trusted: root-owned, not group- or
/// other-writable.
fn trusted_dir(st: &rustix::fs::Stat) -> bool {
    st.st_uid == 0 && st.st_mode & 0o022 == 0
}

struct Walked {
    canonical: Canonical,
    /// The final component's `O_PATH` fd, when it exists.
    fd: Option<OwnedFd>,
}

fn open_slash() -> Result<OwnedFd, HostFsError> {
    crate::fsops::fixed::open_nofollow("/", OFlags::PATH | OFlags::DIRECTORY)
        .map_err(|e| HostFsError::Io(format!("open /: {e}")))
}

/// The path of `real` followed by `tail`.
fn make(real: &[String], tail: &[String]) -> Result<NormPath, HostFsError> {
    let mut s = String::new();
    for c in real.iter().chain(tail) {
        s.push('/');
        s.push_str(c);
    }
    if s.is_empty() {
        s.push('/');
    }
    NormPath::parse(&s).map_err(|e| HostFsError::Io(e.to_string()))
}

fn walk(path: &NormPath) -> Result<Walked, HostFsError> {
    let slash = open_slash()?;
    let slash_trusted = trusted_dir(&fstat(slash.as_fd())?);
    let mut todo: std::collections::VecDeque<String> = path.components().iter().cloned().collect();
    let mut real: Vec<String> = Vec::new();
    // `dirs[i]` is the directory `real[..i]`; `trust[i]` whether it and
    // every directory above it is trusted.
    let mut dirs: Vec<OwnedFd> = vec![slash];
    let mut trust: Vec<bool> = vec![slash_trusted];
    let mut links = 0usize;
    let mut via_symlink = false;
    while let Some(c) = todo.pop_front() {
        if c == ".." {
            if real.pop().is_some() {
                dirs.pop();
                trust.pop();
            }
            continue;
        }
        if c.is_empty() || c == "." {
            continue;
        }
        let parent = dirs
            .last()
            .map(AsFd::as_fd)
            .ok_or_else(|| HostFsError::Io("walk lost its root".into()))?;
        let fd = match open_beneath(parent, &c, PATH_NOFOLLOW, "host path") {
            Ok(fd) => fd,
            Err(FsOpError::NotFound { .. }) => {
                return missing(&real, c, todo, via_symlink);
            }
            Err(FsOpError::Syscall { errno, .. }) if errno == rustix::io::Errno::NOTDIR => {
                return missing(&real, c, todo, via_symlink);
            }
            Err(e) => return Err(e.into()),
        };
        let st = fstat(fd.as_fd())?;
        let kind = kind_of(st.st_mode);
        if kind == Kind::Symlink {
            let at = make(&real, std::slice::from_ref(&c))?.to_string();
            let parent_trusted = trust.last().copied().unwrap_or(false);
            if !(parent_trusted && st.st_uid == 0) || links >= MAX_LINKS {
                return Err(HostFsError::Symlink { at });
            }
            links += 1;
            via_symlink = true;
            let target = read_link(parent, &c).map_err(HostFsError::from)?;
            if target.starts_with('/') {
                real.clear();
                dirs.truncate(1);
                trust.truncate(1);
            }
            for t in target.rsplit('/') {
                todo.push_front(t.to_string());
            }
            continue;
        }
        real.push(c);
        if kind == Kind::Dir {
            let t = trust.last().copied().unwrap_or(false) && trusted_dir(&st);
            dirs.push(fd);
            trust.push(t);
            continue;
        }
        if !todo.is_empty() {
            // A file in the middle of the path: nothing below it exists.
            let rest: Vec<String> = todo.into_iter().collect();
            return Ok(Walked {
                canonical: Canonical {
                    real: make(&real, &rest)?,
                    exists: false,
                    kind: None,
                    via_symlink,
                },
                fd: None,
            });
        }
        return Ok(Walked {
            canonical: Canonical {
                real: make(&real, &[])?,
                exists: true,
                kind: Some(kind),
                via_symlink,
            },
            fd: Some(fd),
        });
    }
    let fd = dirs.pop();
    Ok(Walked {
        canonical: Canonical {
            real: make(&real, &[])?,
            exists: true,
            kind: Some(Kind::Dir),
            via_symlink,
        },
        fd,
    })
}

fn missing(
    real: &[String],
    c: String,
    todo: std::collections::VecDeque<String>,
    via_symlink: bool,
) -> Result<Walked, HostFsError> {
    // `..` in a tail that does not exist is resolved lexically.
    let mut tail: Vec<String> = Vec::new();
    for t in std::iter::once(c).chain(todo) {
        match t.as_str() {
            "" | "." => {}
            ".." => {
                tail.pop();
            }
            _ => tail.push(t),
        }
    }
    Ok(Walked {
        canonical: Canonical {
            real: make(real, &tail)?,
            exists: false,
            kind: None,
            via_symlink,
        },
        fd: None,
    })
}

fn reopen_dir(fd: BorrowedFd<'_>) -> Result<OwnedFd, HostFsError> {
    crate::fsops::fixed::reopen(&fd, OFlags::RDONLY | OFlags::DIRECTORY).map_err(HostFsError::from)
}

impl HostFs for RealHostFs {
    fn canonicalize(&self, path: &NormPath) -> Result<Canonical, HostFsError> {
        walk(path).map(|w| w.canonical)
    }

    fn has_secrets_dir(&self, dir: &NormPath) -> Result<bool, HostFsError> {
        let w = walk(dir)?;
        let Some(fd) = w.fd.filter(|_| w.canonical.kind == Some(Kind::Dir)) else {
            return Ok(false);
        };
        let rd = reopen_dir(fd.as_fd())?;
        let entries = read_entries(rd.as_fd(), usize::MAX).map_err(HostFsError::from)?;
        Ok(entries.entries.iter().any(|e| {
            e.name
                .as_ref()
                .is_ok_and(|n| n.eq_ignore_ascii_case(SECRETS_DIR))
        }))
    }

    fn scan_secrets_dirs(&self, dir: &NormPath, roots: &[NormPath]) -> Result<Scan, HostFsError> {
        let w = walk(dir)?;
        let Some(fd) = w.fd.filter(|_| w.canonical.kind == Some(Kind::Dir)) else {
            return Ok(Scan::Clean);
        };
        let mut budget = SCAN_BUDGET;
        let mut stack: Vec<(OwnedFd, Vec<String>, usize)> =
            vec![(fd, w.canonical.real.components().to_vec(), 0)];
        while let Some((dfd, at, depth)) = stack.pop() {
            let rd = reopen_dir(dfd.as_fd())?;
            let entries = read_entries(rd.as_fd(), budget).map_err(HostFsError::from)?;
            if entries.more {
                return Ok(Scan::TooLarge);
            }
            budget -= entries.entries.len();
            let below_root = is_below_root(&at, roots);
            for e in entries.entries {
                // A name that is not UTF-8 is neither `secrets` nor on the
                // way to a (UTF-8) projects root.
                let Ok(name) = e.name else {
                    continue;
                };
                // Anywhere below a top-level directory: a project can lie at
                // any depth, so a `secrets/` at any depth is a project's.
                if below_root && name.eq_ignore_ascii_case(SECRETS_DIR) {
                    return Ok(Scan::Found(format!("/{}/{name}", at.join("/"))));
                }
                let mut child = at.clone();
                child.push(name.clone());
                if !below_root && !toward_projects(&child, roots) {
                    continue;
                }
                let is_dir = match e.file_type {
                    FileType::Directory => true,
                    FileType::Unknown => crate::fsops::resolve::stat_name(dfd.as_fd(), &name)
                        .map_err(HostFsError::from)?
                        .is_some_and(|st| kind_of(st.st_mode) == Kind::Dir),
                    _ => false,
                };
                if is_dir {
                    if depth + 1 > SCAN_DEPTH || stack.len() >= SCAN_FDS_MAX {
                        return Ok(Scan::TooLarge);
                    }
                    let fd = open_beneath(dfd.as_fd(), &name, PATH_NOFOLLOW, "directory")
                        .map_err(HostFsError::from)?;
                    stack.push((fd, child, depth + 1));
                }
            }
        }
        Ok(Scan::Clean)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "test fixtures are built with plain paths in a tempdir"
    )]

    use super::*;

    fn np(p: &std::path::Path) -> NormPath {
        NormPath::parse(p.to_str().unwrap()).unwrap()
    }

    #[test]
    fn walk_reports_existence_and_the_missing_tail() {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        std::fs::create_dir(root.join("a")).unwrap();
        std::fs::write(root.join("a/f"), b"x").unwrap();
        let c = RealHostFs.canonicalize(&np(&root.join("a/f"))).unwrap();
        assert!(c.exists);
        assert_eq!(c.kind, Some(Kind::File));
        let m = RealHostFs
            .canonicalize(&np(&root.join("a/missing/x")))
            .unwrap();
        assert!(!m.exists);
        assert_eq!(m.real, np(&root.join("a/missing/x")));
        let under_file = RealHostFs.canonicalize(&np(&root.join("a/f/x"))).unwrap();
        assert!(!under_file.exists);
    }

    /// A symlink in a directory the test user owns is untrusted.
    #[test]
    fn a_user_owned_symlink_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        std::os::unix::fs::symlink("/etc", root.join("l")).unwrap();
        let e = RealHostFs
            .canonicalize(&np(&root.join("l/passwd")))
            .unwrap_err();
        assert!(matches!(e, HostFsError::Symlink { .. }), "{e:?}");
    }

    /// `/` itself and system directories walk cleanly.
    #[test]
    fn system_paths_walk() {
        let c = RealHostFs
            .canonicalize(&NormPath::parse("/").unwrap())
            .unwrap();
        assert_eq!(c.real.to_string(), "/");
        let c = RealHostFs
            .canonicalize(&NormPath::parse("/proc").unwrap())
            .unwrap();
        assert!(c.exists);
    }

    /// A root-owned link in root-owned directories is followed, and the
    /// real path judged: `/bin → usr/bin` on a merged-/usr system. Skipped
    /// where `/bin` is a plain directory.
    #[test]
    fn a_trusted_symlink_is_followed() {
        let Ok(meta) = std::fs::symlink_metadata("/bin") else {
            return;
        };
        if !meta.file_type().is_symlink() {
            crate::test_require::skip("/bin is not a symlink here");
            return;
        }
        let want = std::fs::canonicalize("/bin/sh").unwrap();
        let c = RealHostFs
            .canonicalize(&NormPath::parse("/bin/sh").unwrap())
            .unwrap();
        assert!(c.via_symlink);
        assert!(c.exists);
        // `sh` itself may be a further root-owned link (`dash`): the walk
        // follows it too, so the real path is the kernel's.
        assert_eq!(c.real.to_string(), want.to_str().unwrap());
    }

    /// The scan stops at its entry budget and its depth, on a real tree.
    #[test]
    fn the_scan_is_bounded_by_budget_and_depth() {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        // More project directories than the budget.
        let wide = root.join("wide/docker");
        std::fs::create_dir_all(&wide).unwrap();
        for i in 0..=SCAN_BUDGET {
            std::fs::create_dir(wide.join(format!("p{i}"))).unwrap();
        }
        let roots = [np(&wide)];
        assert_eq!(
            RealHostFs
                .scan_secrets_dirs(&np(&root.join("wide")), &roots)
                .unwrap(),
            Scan::TooLarge
        );
        // A projects root deeper than the depth limit below the scan.
        let mut deep = root.join("deep");
        for i in 0..=SCAN_DEPTH {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(deep.join("docker/p")).unwrap();
        let roots = [np(&deep.join("docker"))];
        assert_eq!(
            RealHostFs
                .scan_secrets_dirs(&np(&root.join("deep")), &roots)
                .unwrap(),
            Scan::TooLarge
        );
        // The same tree from just above the root is shallow enough.
        assert_eq!(
            RealHostFs.scan_secrets_dirs(&np(&deep), &roots).unwrap(),
            Scan::Clean
        );
    }

    #[test]
    fn scans_find_project_secrets_dirs() {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let roots = [np(&root.join("docker"))];
        // Secret-named files and a `secrets` outside every projects root are
        // not what the scan looks for.
        std::fs::create_dir_all(root.join("docker/web/data")).unwrap();
        std::fs::create_dir_all(root.join("other/secrets")).unwrap();
        std::fs::write(root.join("docker/web/data/acme.json"), b"x").unwrap();
        let scan = |p: &str| {
            RealHostFs
                .scan_secrets_dirs(&np(&root.join(p)), &roots)
                .unwrap()
        };
        assert_eq!(scan(""), Scan::Clean);
        assert_eq!(scan("docker"), Scan::Clean);
        std::fs::create_dir(root.join("docker/db")).unwrap();
        std::fs::create_dir(root.join("docker/db/Secrets")).unwrap();
        assert!(matches!(scan(""), Scan::Found(f) if f.ends_with("docker/db/Secrets")));
        assert!(matches!(scan("docker"), Scan::Found(_)));
        assert_eq!(scan("docker/web/data"), Scan::Clean);
        // A project can lie at any depth: a `secrets` below the top-level
        // directory is found wherever it is.
        std::fs::create_dir(root.join("docker/web/data/secrets")).unwrap();
        assert!(
            matches!(scan("docker/web"), Scan::Found(f) if f.ends_with("docker/web/data/secrets"))
        );
        assert!(matches!(scan("docker/web/data"), Scan::Found(_)));
        assert!(!RealHostFs.has_secrets_dir(&np(&root.join("p"))).unwrap());
        std::fs::create_dir(root.join("p")).unwrap();
        assert!(!RealHostFs.has_secrets_dir(&np(&root.join("p"))).unwrap());
        std::fs::create_dir(root.join("p/Secrets")).unwrap();
        assert!(RealHostFs.has_secrets_dir(&np(&root.join("p"))).unwrap());
    }
}
