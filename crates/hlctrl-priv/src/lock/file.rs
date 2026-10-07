//! Lock files (§9.1) and `flock` polling (§9.2).
//!
//! Every filesystem call here goes through `rustix` on a directory fd; no
//! path-taking `std::fs` call is used (§6.4). The directories themselves are
//! validated once at startup (§5.4 item 6, the policy loader's job).

use std::io::Read as _;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use super::key::LockTarget;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::{LockKind, LockMode};
use crate::proto::stream::Sha256Hex;

/// Where lock files and holder records live. Injectable so tests use a
/// private directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockDirs {
    pub locks: PathBuf,
    pub holders: PathBuf,
}

impl LockDirs {
    /// `/run/hlctrl-priv/locks` and `/run/hlctrl-priv/holders` (§9.1).
    pub fn system() -> Self {
        Self::new("/run/hlctrl-priv/locks", "/run/hlctrl-priv/holders")
    }

    pub fn new(locks: impl Into<PathBuf>, holders: impl Into<PathBuf>) -> Self {
        Self {
            locks: locks.into(),
            holders: holders.into(),
        }
    }

    /// The lock directory's own requirement (§9.1): it opens, refusing a
    /// symlink, and it is on tmpfs. Every acquisition and `lock.status`
    /// re-checks it; the startup checks of §5.4 can call it to refuse early.
    ///
    /// # Errors
    ///
    /// `io` when it cannot be opened; `internal` with `data.reason =
    /// "locks_not_tmpfs"` when it is not on tmpfs.
    pub fn check(&self) -> Result<(), HelperError> {
        open_locks_dir(&self.locks).map(drop)
    }
}

/// How often a busy key is retried (§9.2).
pub const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The longest `wait_ms` (§9.2, §11.3).
pub const MAX_WAIT_MS: u32 = 30_000;

/// The longest file name a lock file may have (`NAME_MAX`).
const NAME_MAX: usize = 255;
const SUFFIX: &str = ".lock";
const HASHED: &str = "sha256-";

/// `io` for a failed syscall: `data.errno` and `data.syscall` (§4.5).
pub(crate) fn io_error(syscall: &str, what: &str, e: Errno) -> HelperError {
    HelperError::new(ErrorKind::Io, format!("{syscall} {what}: {e}"))
        .with("errno", e.raw_os_error())
        .with("syscall", syscall)
}

fn kind_prefix(kind: LockKind) -> &'static str {
    match kind {
        LockKind::Project => "project-",
        LockKind::Dataset => "dataset-",
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2)
        .map(|p| Some((digit(p[0])? << 4) | digit(p[1])?))
        .collect()
}

/// The lock file's name: `<kind>-<hex(name)>.lock` (§9.1), or, when that
/// would exceed `NAME_MAX` (a dataset name over 121 bytes),
/// `<kind>-sha256-<hex(sha256(name))>.lock`. A hashed file holds the name
/// as its content, so `lock.status` can name it. The two forms cannot
/// collide: `sha256-` is not hex.
pub fn file_name(target: &LockTarget) -> String {
    let prefix = kind_prefix(target.kind());
    let plain = format!("{prefix}{}{SUFFIX}", hex(target.name().as_bytes()));
    if plain.len() <= NAME_MAX {
        plain
    } else {
        format!(
            "{prefix}{HASHED}{}{SUFFIX}",
            Sha256Hex::of(target.name().as_bytes())
        )
    }
}

/// What a lock-directory entry's name says about it.
pub(crate) enum ParsedName {
    /// The name is in the file name.
    Plain(LockTarget),
    /// The name is the file's content, whose sha256 is this.
    Hashed { kind: LockKind, sha256: String },
}

/// Read a lock file's name back. Anything not produced by [`file_name`]
/// is `None`.
pub(crate) fn parse_file_name(name: &str) -> Option<ParsedName> {
    let stem = name.strip_suffix(SUFFIX)?;
    let (kind, rest) = if let Some(r) = stem.strip_prefix(kind_prefix(LockKind::Project)) {
        (LockKind::Project, r)
    } else {
        (
            LockKind::Dataset,
            stem.strip_prefix(kind_prefix(LockKind::Dataset))?,
        )
    };
    if let Some(h) = rest.strip_prefix(HASHED) {
        Sha256Hex::parse(h).ok()?;
        return Some(ParsedName::Hashed {
            kind,
            sha256: h.to_string(),
        });
    }
    let raw = String::from_utf8(unhex(rest)?).ok()?;
    let t = LockTarget::parse(kind, &raw, "name").ok()?;
    // One spelling per name: re-encoding must give the same file name.
    (file_name(&t) == name).then_some(ParsedName::Plain(t))
}

/// Open a directory this module owns, refusing a symlink as the last
/// component.
#[allow(
    clippy::disallowed_methods,
    reason = "a fixed runtime directory from LockDirs, never a caller path (§6.4)"
)]
pub(crate) fn open_dir(path: &Path) -> Result<OwnedFd, HelperError> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_error("open", &path.display().to_string(), e))
}

/// `TMPFS_MAGIC` from `linux/magic.h`.
const TMPFS_MAGIC: i128 = 0x0102_1994;

/// Open the lock directory, refusing one that is not on tmpfs (§9.1).
///
/// `lock.status` matches `/proc/locks` entries to lock files by device and
/// inode. `/proc/locks` prints the superblock's device; `stat` reports the
/// same number on tmpfs, but not on btrfs (a per-subvolume anonymous device)
/// or overlayfs. Refusing anything else keeps that match exact.
pub(crate) fn open_locks_dir(path: &Path) -> Result<OwnedFd, HelperError> {
    let fd = open_dir(path)?;
    let fs = rustix::fs::fstatfs(&fd)
        .map_err(|e| io_error("fstatfs", &path.display().to_string(), e))?;
    if i128::from(fs.f_type) != TMPFS_MAGIC {
        return Err(HelperError::internal(format!(
            "lock directory {} is not on tmpfs",
            path.display()
        ))
        .with("reason", "locks_not_tmpfs"));
    }
    Ok(fd)
}

/// Open (creating if needed) `target`'s lock file under `dir`:
/// `O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC`, mode 0600 (§9.1). A hashed file
/// gets its name written as content when it is new.
pub(crate) fn open_lock_file(dir: &OwnedFd, target: &LockTarget) -> Result<OwnedFd, HelperError> {
    let name = file_name(target);
    let fd = rustix::fs::openat(
        dir,
        name.as_str(),
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| io_error("openat", &name, e))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| io_error("fstat", &name, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(HelperError::new(
            ErrorKind::Io,
            format!("lock file {name} is not a regular file"),
        )
        .with("syscall", "fstat"));
    }
    if name.contains(HASHED) && st.st_size == 0 {
        // Every writer writes the same bytes at offset 0, so a race between
        // two creators is harmless.
        let bytes = target.name().as_bytes();
        let n = rustix::io::pwrite(&fd, bytes, 0).map_err(|e| io_error("pwrite", &name, e))?;
        if n != bytes.len() {
            return Err(HelperError::new(
                ErrorKind::Io,
                format!("short write naming lock file {name}"),
            )
            .with("syscall", "pwrite"));
        }
    }
    Ok(fd)
}

/// The name a hashed lock file records, if it matches its digest.
pub(crate) fn read_hashed_name(
    dir: &OwnedFd,
    file: &str,
    kind: LockKind,
    sha256: &str,
) -> Option<LockTarget> {
    let fd = rustix::fs::openat(
        dir,
        file,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(1024)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || Sha256Hex::of(&buf).to_string() != sha256 {
        return None;
    }
    let t = LockTarget::parse(kind, std::str::from_utf8(&buf).ok()?, "name").ok()?;
    // Round trip: only a name too long for the plain form is ever hashed,
    // and it must hash to exactly this file.
    (file_name(&t) == file).then_some(t)
}

/// `(major, minor, inode)` of a lock-directory entry, not following a
/// symlink; `None` for anything but a regular file.
pub(crate) fn dev_ino(dir: &OwnedFd, file: &str) -> Option<(u32, u32, u64)> {
    let st = rustix::fs::statat(dir, file, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    Some((
        rustix::fs::major(st.st_dev),
        rustix::fs::minor(st.st_dev),
        st.st_ino,
    ))
}

/// Why one key was not taken.
pub(crate) enum TakeError {
    /// Still busy at the deadline.
    Busy,
    Failed(HelperError),
}

/// `flock(fd, mode | LOCK_NB)`, retried every [`POLL_INTERVAL`] until
/// `deadline`. A deadline already past still makes one attempt.
pub(crate) fn flock_until(
    fd: impl AsFd,
    mode: LockMode,
    deadline: Instant,
) -> Result<(), TakeError> {
    let op = match mode {
        LockMode::Ex => FlockOperation::NonBlockingLockExclusive,
        LockMode::Sh => FlockOperation::NonBlockingLockShared,
    };
    loop {
        match rustix::fs::flock(&fd, op) {
            Ok(()) => return Ok(()),
            Err(Errno::INTR) => {}
            Err(Errno::WOULDBLOCK) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(TakeError::Busy);
                }
                std::thread::sleep(left.min(POLL_INTERVAL));
            }
            Err(e) => return Err(TakeError::Failed(io_error("flock", "lock file", e))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::DatasetName;
    use crate::proto::types::LockName;

    #[test]
    fn plain_names_round_trip() {
        for t in [
            LockTarget::project(&LockName::parse("web-1").unwrap()),
            LockTarget::project(&LockName::parse("Alpha-Site").unwrap()),
            LockTarget::dataset(&DatasetName::parse("tank/my data/x:y").unwrap()),
        ] {
            let f = file_name(&t);
            assert!(f.len() <= NAME_MAX);
            match parse_file_name(&f) {
                Some(ParsedName::Plain(back)) => assert_eq!(back, t),
                _ => panic!("{f} did not parse"),
            }
        }
        assert_eq!(
            file_name(&LockTarget::project(&LockName::parse("ab").unwrap())),
            "project-6162.lock"
        );
    }

    #[test]
    fn long_dataset_names_are_hashed() {
        let long = format!("tank/{}", "a".repeat(200));
        let t = LockTarget::dataset(&DatasetName::parse(&long).unwrap());
        let f = file_name(&t);
        assert!(f.starts_with("dataset-sha256-"), "{f}");
        assert!(f.len() <= NAME_MAX);
        assert!(matches!(
            parse_file_name(&f),
            Some(ParsedName::Hashed {
                kind: LockKind::Dataset,
                ..
            })
        ));
        // The boundary: 121 bytes stays plain.
        let edge = format!("tank/{}", "b".repeat(116));
        assert_eq!(edge.len(), 121);
        let f = file_name(&LockTarget::dataset(&DatasetName::parse(&edge).unwrap()));
        assert!(!f.contains(HASHED));
        assert_eq!(f.len(), NAME_MAX);
    }

    #[test]
    fn foreign_names_do_not_parse() {
        for n in [
            "project-.lock",
            "project-6.lock",
            "project-2e2e.lock",   // "..": not a path component
            "project-612f62.lock", // "a/b": not a path component
            "project-6162.LOCK",
            "project-6162",
            "other-6162.lock",
            "dataset-2f74616e6b.lock", // "/tank"
            "dataset-sha256-xyz.lock",
            ".holder.tmp",
        ] {
            assert!(parse_file_name(n).is_none(), "{n}");
        }
    }
}
