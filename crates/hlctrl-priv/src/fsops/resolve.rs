//! The resolver (§6.1): every target is reached from a root dirfd with
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.
//!
//! No `RESOLVE_NO_XDEV`: datasets under a root are separate mounts and the
//! resolver must cross them. `ELOOP` — any symlink component — is
//! [`FsOpError::Symlink`]. A regular file is first opened `O_PATH` and
//! `fstat`ed, and only then re-opened for I/O through `/proc/self/fd/N`
//! ([`super::fixed::reopen`]), so a FIFO or device node is never opened for
//! I/O.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::OnceLock;

use rustix::fs::{AtFlags, Mode, OFlags, ResolveFlags, Stat as RawStat};
use rustix::io::Errno;

use super::FsOpError;
use crate::path::NormPath;
use crate::policy::Policy;
use crate::proto::types::{RelPath, RootName};

/// The resolve flags of every lookup beneath a root.
pub const BENEATH: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// The flags a root is opened with: `O_PATH | O_DIRECTORY | O_CLOEXEC`.
const ROOT_OFLAGS: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);

/// `O_PATH | O_NOFOLLOW | O_CLOEXEC`: the first-step open of any target.
pub const PATH_NOFOLLOW: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`: a directory to read or
/// to `*at` from where an `O_PATH` fd would not do (`fchown`, `getdents`).
pub const DIR_RDONLY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// How many times a lookup is retried on `EAGAIN`, which `RESOLVE_BENEATH`
/// returns when a rename raced the walk.
const RACE_RETRIES: u32 = 8;

/// One opened policy root.
#[derive(Debug)]
pub struct RootFd {
    pub name: RootName,
    pub fd: OwnedFd,
    pub path: NormPath,
    pub projects: bool,
    /// The host's `/`, which the admin's absolute path form resolves
    /// beneath ([`Roots::host`]); never a policy root.
    pub host: bool,
}

impl RootFd {
    /// The real absolute path of `rel` beneath this root (§6.1).
    ///
    /// # Errors
    ///
    /// [`FsOpError::InvalidPath`] when the join is over `PATH_MAX` or has
    /// more components than a path may hold; a root and a rel path are each
    /// bounded, their sum is not.
    pub fn abs(&self, rel: &RelPath) -> Result<NormPath, FsOpError> {
        if rel.is_root() {
            return Ok(self.path.clone());
        }
        let root = self.path.to_string();
        let len = root.len() + 1 + rel.as_str().len();
        if len > crate::proto::types::REL_PATH_MAX {
            return Err(FsOpError::InvalidPath {
                detail: format!("{len} bytes joined to the root, max 4096"),
            });
        }
        NormPath::parse(&format!("{root}/{rel}")).map_err(|e| FsOpError::InvalidPath {
            detail: e.to_string(),
        })
    }
}

/// Every policy root, opened once at process start, and the host's `/`,
/// opened on first use.
#[derive(Debug, Default)]
pub struct Roots {
    roots: BTreeMap<RootName, RootFd>,
    host: OnceLock<RootFd>,
}

/// The display name of the host root ([`Roots::host`]). It is never looked
/// up: a request names the host root only through the absolute form.
const HOST_ROOT_NAME: &str = "host";

impl Roots {
    /// Open each root of `policy` from `/` with `RESOLVE_NO_SYMLINKS |
    /// RESOLVE_NO_MAGICLINKS` (§6.1).
    ///
    /// # Errors
    ///
    /// The first root that does not open as a directory without a symlink
    /// component, named; or [`FsOpError::NoOpenat2`].
    pub fn open(policy: &Policy) -> Result<Self, (RootName, FsOpError)> {
        let mut roots = Self::default();
        for (name, root) in policy.roots() {
            roots.add(name.clone(), &root.path, root.projects)?;
        }
        Ok(roots)
    }

    /// Open one root. Tests build their roots in a tempdir with this.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    pub fn add(
        &mut self,
        name: RootName,
        path: &NormPath,
        projects: bool,
    ) -> Result<(), (RootName, FsOpError)> {
        let fd = open_root(path).map_err(|e| (name.clone(), e))?;
        self.roots.insert(
            name.clone(),
            RootFd {
                name,
                fd,
                path: path.clone(),
                projects,
                host: false,
            },
        );
        Ok(())
    }

    pub fn get(&self, name: &RootName) -> Option<&RootFd> {
        self.roots.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &RootFd> {
        self.roots.values()
    }

    /// The policy root `abs` lies at or beneath, with the path relative to
    /// it. Roots never overlap (§5.4), so there is at most one. Lexical: the
    /// caller resolves the path afterwards with every symlink refused, so the
    /// lexical path is the real one.
    pub fn containing(&self, abs: &NormPath) -> Option<(&RootFd, RelPath)> {
        let root = self
            .roots
            .values()
            .find(|r| abs.components().starts_with(r.path.components()))?;
        let rest = &abs.components()[root.path.depth()..];
        let rel = if rest.is_empty() {
            RelPath::root()
        } else {
            RelPath::parse(&rest.join("/")).ok()?
        };
        Some((root, rel))
    }

    /// The host's `/` as a root, for the admin's absolute path form: every
    /// lookup beneath it is the same `openat2(RESOLVE_BENEATH |
    /// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` a policy root's is, so
    /// a symlink anywhere in the path is refused and nothing is followed.
    /// Opened (with [`open_root`]'s flags) on first use and kept.
    ///
    /// # Errors
    ///
    /// As [`open_root`].
    pub fn host(&self) -> Result<&RootFd, FsOpError> {
        if let Some(h) = self.host.get() {
            return Ok(h);
        }
        let path = NormPath::parse("/").map_err(|e| FsOpError::InvalidPath {
            detail: e.to_string(),
        })?;
        let fd = open_root(&path)?;
        let name = RootName::parse(HOST_ROOT_NAME).map_err(|e| FsOpError::InvalidPath {
            detail: e.to_string(),
        })?;
        Ok(self.host.get_or_init(|| RootFd {
            name,
            fd,
            path,
            projects: false,
            host: true,
        }))
    }
}

/// Open an absolute, already-normalized directory path with no symlink in
/// any component. This is the one absolute-path `openat2`, and it carries no
/// `RESOLVE_BENEATH` because it starts at `/`.
fn open_root(path: &NormPath) -> Result<OwnedFd, FsOpError> {
    let flags = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    match rustix::fs::openat2(
        rustix::fs::CWD,
        path.to_string(),
        ROOT_OFLAGS,
        Mode::empty(),
        flags,
    ) {
        Ok(fd) => Ok(fd),
        Err(e) => Err(classify_open(e, "root")),
    }
}

/// Open the directory at an absolute, normalized `path` for reading and
/// `*at` calls, refusing a symlink in any component. For the one directory a
/// policy section names outside the roots (the `sanoid` section).
///
/// # Errors
///
/// [`FsOpError::Symlink`], [`FsOpError::NotFound`], [`FsOpError::WrongKind`]
/// (not a directory), [`FsOpError::NoOpenat2`], or the open's syscall error.
pub fn open_dir_nosymlink(path: &NormPath) -> Result<OwnedFd, FsOpError> {
    let fd = open_root(path)?;
    super::fixed::reopen(&fd, OFlags::RDONLY | OFlags::DIRECTORY)
}

fn classify_open(e: Errno, what: &'static str) -> FsOpError {
    match e {
        Errno::LOOP => FsOpError::Symlink,
        Errno::NOENT => FsOpError::NotFound { what },
        Errno::NOSYS => FsOpError::NoOpenat2,
        other => FsOpError::syscall("openat2", other),
    }
}

/// `openat2(dir, rel, flags, BENEATH)`: open `rel` beneath `dir`, refusing
/// every symlink.
///
/// # Errors
///
/// [`FsOpError::Symlink`] for `ELOOP`, [`FsOpError::NotFound`] for `ENOENT`,
/// [`FsOpError::NoOpenat2`] for `ENOSYS`, [`FsOpError::Syscall`] otherwise.
/// A final-component symlink opened with `O_PATH | O_NOFOLLOW` succeeds and
/// yields an fd to the link itself, per `openat2(2)`.
pub fn open_beneath(
    dir: BorrowedFd<'_>,
    rel: &str,
    flags: OFlags,
    what: &'static str,
) -> Result<OwnedFd, FsOpError> {
    let mut attempts = 0;
    loop {
        match rustix::fs::openat2(dir, rel, flags | OFlags::CLOEXEC, Mode::empty(), BENEATH) {
            Ok(fd) => return Ok(fd),
            Err(Errno::AGAIN) if attempts < RACE_RETRIES => attempts += 1,
            Err(e) => return Err(classify_open(e, what)),
        }
    }
}

/// `fstat`.
pub fn fstat(fd: BorrowedFd<'_>) -> Result<RawStat, FsOpError> {
    rustix::fs::fstat(fd).map_err(|e| FsOpError::syscall("fstat", e))
}

/// `fstatat(dir, name, AT_SYMLINK_NOFOLLOW)` for one component; `Ok(None)`
/// when it does not exist.
pub fn stat_name(dir: BorrowedFd<'_>, name: &str) -> Result<Option<RawStat>, FsOpError> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(st)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(FsOpError::syscall("fstatat", e)),
    }
}

/// A target located by its parent directory and final component: what every
/// create, unlink, link and rename works on.
#[derive(Debug)]
pub struct Located {
    /// The parent, opened `O_PATH | O_DIRECTORY` beneath the root.
    pub parent: OwnedFd,
    /// The final component of the rel path.
    pub name: String,
    /// The real path of the target.
    pub abs: NormPath,
}

impl Located {
    /// Open the target itself beneath its parent.
    pub fn open(&self, flags: OFlags, what: &'static str) -> Result<OwnedFd, FsOpError> {
        open_beneath(self.parent.as_fd(), &self.name, flags, what)
    }

    /// The target's stat without following a final symlink, or `None`.
    pub fn stat(&self) -> Result<Option<RawStat>, FsOpError> {
        stat_name(self.parent.as_fd(), &self.name)
    }

    /// The parent's own stat.
    pub fn parent_stat(&self) -> Result<RawStat, FsOpError> {
        fstat(self.parent.as_fd())
    }

    /// The parent re-opened `O_RDONLY | O_DIRECTORY`, for calls that refuse an
    /// `O_PATH` fd (`openat(O_TMPFILE)`, `getdents`, `fsync`).
    pub fn parent_rdonly(&self) -> Result<OwnedFd, FsOpError> {
        super::fixed::reopen(&self.parent, OFlags::RDONLY | OFlags::DIRECTORY)
    }
}

/// Locate `rel` beneath `root`: open its parent directory (`O_PATH`), which
/// must exist, and keep the final component (§7.4 step 1).
///
/// # Errors
///
/// [`FsOpError::NotFound`] (`what = "parent directory"`) when the parent is
/// missing; [`FsOpError::Symlink`] for a symlink anywhere in the parent
/// path; [`FsOpError::WrongKind`] when the parent is not a directory.
pub fn locate(root: &RootFd, rel: &RelPath) -> Result<Located, FsOpError> {
    // The root itself has no parent beneath the root: nothing created,
    // unlinked, linked or renamed can be it.
    if rel.is_root() {
        return Err(FsOpError::InvalidPath {
            detail: "the root itself has no parent to locate it in".to_string(),
        });
    }
    let parent = match rel.parent() {
        Some(p) => {
            // `O_PATH | O_NOFOLLOW` without `O_DIRECTORY`, so a final
            // symlink or file is seen for what it is rather than as ENOTDIR.
            let fd = open_beneath(
                root.fd.as_fd(),
                p.as_str(),
                PATH_NOFOLLOW,
                "parent directory",
            )?;
            let st = fstat(fd.as_fd())?;
            match super::stat::kind_of(st.st_mode) {
                crate::proto::types::Kind::Dir => fd,
                crate::proto::types::Kind::Symlink => return Err(FsOpError::Symlink),
                found => {
                    return Err(FsOpError::WrongKind {
                        what: "parent",
                        expected: "directory",
                        found,
                    });
                }
            }
        }
        None => rustix::fs::openat2(
            root.fd.as_fd(),
            ".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            BENEATH,
        )
        .map_err(|e| classify_open(e, "root"))?,
    };
    Ok(Located {
        parent,
        name: rel.file_name().to_string(),
        abs: root.abs(rel)?,
    })
}

/// What [`open_following`] found.
#[derive(Debug)]
pub enum Followed {
    /// The inode the path names after every symlink, as an `O_PATH` fd
    /// (which reads nothing and lists nothing), and its stat.
    Found(OwnedFd, RawStat),
    /// No such path: a component is missing (a dangling symlink included)
    /// or is not a directory.
    Missing,
}

/// Open the absolute path `/<rel>` the way the kernel's own lookup would,
/// **following** every symlink, for a storage identity read: `openat2(/,
/// rel, O_PATH | O_CLOEXEC, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` from a
/// fresh `O_PATH` fd of `/`, tried with `O_DIRECTORY` first so a final
/// automount point is mounted before it is answered for. `RESOLVE_IN_ROOT` from `/` resolves an absolute
/// link target and `..` exactly as an ordinary lookup does; magic links
/// (`/proc/<pid>/fd/*`, `/proc/<pid>/root`) are refused. The result is an
/// `O_PATH` fd, which no read or `getdents` accepts and which is never
/// re-opened here, so nothing reached through it can disclose content.
///
/// This and [`open_following_in`] are the only lookups in the crate that
/// follow symlinks. Every other target is resolved with every symlink refused
/// ([`open_beneath`]).
///
/// # Errors
///
/// [`FsOpError::Symlink`] for `ELOOP` (too many links, or a magic link),
/// [`FsOpError::NoOpenat2`], or the open's or `fstat`'s syscall error.
pub fn open_following(rel: &RelPath) -> Result<Followed, FsOpError> {
    let root = open_root(&NormPath::parse("/").map_err(|e| FsOpError::InvalidPath {
        detail: e.to_string(),
    })?)?;
    open_following_in(root.as_fd(), rel)
}

/// [`open_following`] from the directory `root` instead of `/`: `openat2(root,
/// rel, O_PATH | O_CLOEXEC, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`, with
/// the same `O_DIRECTORY`-first order. `root` is the root of the lookup: an
/// absolute link target and a `..` at the top resolve against it and never
/// leave it (the fd of `/` gives [`open_following`]'s ordinary lookup). The
/// result is an `O_PATH` fd, which only `fstat` and the `*at` calls on its
/// entries accept.
///
/// # Errors
///
/// As [`open_following`].
pub fn open_following_in(root: BorrowedFd<'_>, rel: &RelPath) -> Result<Followed, FsOpError> {
    let open = |oflags: OFlags| {
        let mut attempts = 0;
        loop {
            match rustix::fs::openat2(
                root,
                rel.as_str(),
                oflags | OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
            ) {
                Err(Errno::AGAIN) if attempts < RACE_RETRIES => attempts += 1,
                r => return r,
            }
        }
    };
    // A final component that is an automount point (`.zfs/snapshot/<s>`) is
    // mounted by a lookup with a directory or open intent, and an `O_PATH`
    // open carries no open intent; so a directory is opened `O_DIRECTORY`
    // first, which mounts it and answers for what is mounted there. Only a
    // target that is not a directory falls back to the plain open.
    let fd = match open(OFlags::DIRECTORY) {
        Ok(fd) => fd,
        Err(Errno::NOTDIR) => match open(OFlags::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NOTDIR) => return Ok(Followed::Missing),
            Err(e) => return Err(classify_open(e, "target")),
        },
        Err(Errno::NOENT) => return Ok(Followed::Missing),
        Err(e) => return Err(classify_open(e, "target")),
    };
    let st = fstat(fd.as_fd())?;
    Ok(Followed::Found(fd, st))
}

/// Open `rel` beneath `root` as an `O_PATH | O_NOFOLLOW` fd and `fstat` it:
/// the first step for every existing target.
///
/// # Errors
///
/// As [`open_beneath`].
pub fn open_path(root: &RootFd, rel: &RelPath) -> Result<(OwnedFd, RawStat), FsOpError> {
    let fd = open_beneath(root.fd.as_fd(), rel.as_str(), PATH_NOFOLLOW, "target")?;
    let st = fstat(fd.as_fd())?;
    Ok((fd, st))
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]
mod follow_tests {
    use super::*;
    use rustix::fs::FileType;

    fn rel(s: &str) -> RelPath {
        RelPath::parse(s).unwrap()
    }

    fn kind(f: &Followed) -> Option<FileType> {
        match f {
            Followed::Found(_, st) => Some(FileType::from_raw_mode(st.st_mode)),
            Followed::Missing => None,
        }
    }

    fn root_of(dir: &std::path::Path) -> std::fs::File {
        std::fs::File::open(dir).unwrap()
    }

    /// From a directory fd, symlinks are followed within it: relative, and
    /// absolute (against that directory, not the real `/`).
    #[test]
    fn open_following_in_follows_links_within_the_given_root() {
        let td = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(td.path().join("a/real")).unwrap();
        std::fs::write(td.path().join("a/real/file"), "x").unwrap();
        std::os::unix::fs::symlink("real", td.path().join("a/rel-link")).unwrap();
        std::os::unix::fs::symlink("/a/real", td.path().join("abs-link")).unwrap();
        let root = root_of(td.path());
        for path in ["a/rel-link", "abs-link", "a/real"] {
            let f = open_following_in(root.as_fd(), &rel(path)).unwrap();
            assert_eq!(kind(&f), Some(FileType::Directory), "{path}");
        }
        let f = open_following_in(root.as_fd(), &rel("abs-link/file")).unwrap();
        assert_eq!(kind(&f), Some(FileType::RegularFile));
        // The same inode as the direct path.
        let (Followed::Found(_, via), Followed::Found(_, direct)) = (
            open_following_in(root.as_fd(), &rel("abs-link")).unwrap(),
            open_following_in(root.as_fd(), &rel("a/real")).unwrap(),
        ) else {
            panic!("both exist");
        };
        assert_eq!((via.st_dev, via.st_ino), (direct.st_dev, direct.st_ino));
    }

    /// An absolute target and a `..` above the top stay in the given root.
    #[test]
    fn open_following_in_clamps_absolute_targets_and_dotdot_to_the_root() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(base.path().join("outside")).unwrap();
        // `/outside` is the root's, which does not have it yet; and from
        // `root/etc` three `..` pass the top, which holds the line there.
        std::os::unix::fs::symlink("/outside", root.join("abs")).unwrap();
        std::os::unix::fs::symlink("../../../outside", root.join("etc/up")).unwrap();
        let fd = root_of(&root);
        assert!(matches!(
            open_following_in(fd.as_fd(), &rel("abs")).unwrap(),
            Followed::Missing
        ));
        assert!(matches!(
            open_following_in(fd.as_fd(), &rel("etc/up")).unwrap(),
            Followed::Missing
        ));
        std::fs::create_dir_all(root.join("outside")).unwrap();
        for p in ["abs", "etc/up"] {
            let f = open_following_in(fd.as_fd(), &rel(p)).unwrap();
            assert_eq!(kind(&f), Some(FileType::Directory), "{p}");
        }
    }

    /// A dangling link is missing; a loop and a magic link are `Symlink`.
    #[test]
    fn open_following_in_reports_dangling_loops_and_magic_links() {
        let td = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("nowhere", td.path().join("dangling")).unwrap();
        std::os::unix::fs::symlink("b", td.path().join("a")).unwrap();
        std::os::unix::fs::symlink("a", td.path().join("b")).unwrap();
        let root = root_of(td.path());
        assert!(matches!(
            open_following_in(root.as_fd(), &rel("dangling")).unwrap(),
            Followed::Missing
        ));
        assert!(matches!(
            open_following_in(root.as_fd(), &rel("a")),
            Err(FsOpError::Symlink)
        ));
        // A component that is a file is not a directory: missing.
        std::fs::write(td.path().join("file"), "x").unwrap();
        assert!(matches!(
            open_following_in(root.as_fd(), &rel("file/below")).unwrap(),
            Followed::Missing
        ));
        // Magic links are refused, whatever the root.
        let real_root = root_of(std::path::Path::new("/"));
        assert!(matches!(
            open_following_in(real_root.as_fd(), &rel("proc/self/exe")),
            Err(FsOpError::Symlink)
        ));
    }

    /// `open_following` is `open_following_in` from `/`: the same inode for
    /// a real path, through a link or not.
    #[test]
    fn open_following_is_the_lookup_from_the_real_root() {
        let td = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(td.path().join("d")).unwrap();
        std::os::unix::fs::symlink("d", td.path().join("l")).unwrap();
        let abs = td.path().display().to_string();
        let abs = abs.trim_start_matches('/');
        let a = open_following(&rel(&format!("{abs}/l"))).unwrap();
        let b = open_following(&rel(&format!("{abs}/d"))).unwrap();
        let (Followed::Found(_, a), Followed::Found(_, b)) = (a, b) else {
            panic!("both exist");
        };
        assert_eq!((a.st_dev, a.st_ino), (b.st_dev, b.st_ino));
        assert!(matches!(
            open_following(&rel(&format!("{abs}/nope"))).unwrap(),
            Followed::Missing
        ));
    }
}
