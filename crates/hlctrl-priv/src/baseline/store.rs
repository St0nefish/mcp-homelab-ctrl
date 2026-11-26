//! Where the helper keeps each project's baseline [`Record`]: one file per
//! project, `<dir>/<project>.json`, in a directory only root can reach
//! ([`BASELINE_DIR`]; [`BaselineStore::at`] relocates it for tests).
//!
//! - **The directory** is opened from `/` with `openat2` and
//!   `RESOLVE_NO_SYMLINKS` (no symlink in any component) and must be owned by
//!   the helper's uid and not writable by group or others, as the `sanoid`
//!   ops check theirs; otherwise every read and write is `denied`
//!   (`baseline_dir_untrusted`). A write creates it (and its missing parents)
//!   at 0700; a read of a missing one finds no record.
//! - **A write** is atomic: a temp file is created beside the record
//!   (`O_CREAT|O_EXCL|O_NOFOLLOW`, 0600), written, `fsync`ed and renamed over
//!   it, then the directory is `fsync`ed. A reader sees the old record or the
//!   new one, never part of one.
//! - **Locking:** a write takes an [`ExclusiveProjectLock`], which only a
//!   lock scope holding the project's key in EX can make; a read takes a
//!   [`ProjectLock`] (either mode). [`BaselineStore::read_snapshot`] reads
//!   without one, for a caller that only judges with the record and never
//!   writes it back.
//! - **Format:** [`RECORD_VERSION`], at most [`MAX_RECORD_BYTES`]. A record
//!   that is too large, of another version, not a regular file or that does
//!   not parse is [`Stored::Unreadable`]: a tenant's run is refused with it
//!   (`baseline_unreadable`), an admin run overwrites it.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;

use super::{RECORD_VERSION, Record};
use crate::compose::project::Project;
use crate::fsops::FsOpError;
use crate::fsops::edit::read_bounded;
use crate::fsops::resolve::{fstat, open_dir_nosymlink};
use crate::lock::{ExclusiveProjectLock, LockTarget, ProjectLock};
use crate::ops::{denied, helper_error};
use crate::path::NormPath;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::types::{LockName, ProjectName};

/// The production directory. Provisioned by
/// `packaging/systemd/hlctrl-priv.tmpfiles.conf`, created by the first write
/// when missing.
pub const BASELINE_DIR: &str = "/var/lib/hlctrl-priv/baseline";

/// The largest record read or written.
pub const MAX_RECORD_BYTES: u64 = 1024 * 1024;

/// One project, as the store names it: its project name (the file) and its
/// directory's lock name (the key a token must hold).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineKey {
    name: ProjectName,
    dir: LockName,
}

impl BaselineKey {
    pub fn new(name: ProjectName, dir: LockName) -> Self {
        Self { name, dir }
    }

    pub fn of(p: &Project) -> Self {
        Self::new(p.name.clone(), p.dir_name.clone())
    }

    pub fn name(&self) -> &ProjectName {
        &self.name
    }

    pub fn dir(&self) -> &LockName {
        &self.dir
    }

    fn file(&self) -> String {
        format!("{}.json", self.name.as_str())
    }
}

/// What the store holds for a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    Missing,
    Record(Record),
    /// A file that is no record this helper reads, and why.
    Unreadable(String),
}

impl Stored {
    /// The record, for a tenant: an unreadable one refuses the call
    /// (`conflict`, reason `baseline_unreadable`).
    ///
    /// # Errors
    ///
    /// As described.
    pub fn for_tenant(self, project: &ProjectName) -> Result<Option<Record>, HelperError> {
        match self {
            Stored::Missing => Ok(None),
            Stored::Record(r) => Ok(Some(r)),
            Stored::Unreadable(why) => Err(unreadable(project, &why)),
        }
    }

    /// The record, for an admin run, which overwrites an unreadable one.
    pub fn for_admin(self) -> Option<Record> {
        match self {
            Stored::Record(r) => Some(r),
            Stored::Missing | Stored::Unreadable(_) => None,
        }
    }
}

/// `conflict` with reason `baseline_unreadable`.
pub fn unreadable(project: &ProjectName, why: &str) -> HelperError {
    HelperError::new(
        ErrorKind::Conflict,
        format!(
            "the baseline record of project {project} cannot be read ({why}); an admin run of \
             the project rewrites it"
        ),
    )
    .with("reason", "baseline_unreadable")
    .with("target", project.as_str())
}

/// The baseline records of this node.
#[derive(Debug, Clone)]
pub struct BaselineStore {
    dir: NormPath,
}

/// Distinguishes the temp files of one process.
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl BaselineStore {
    /// The store at [`BASELINE_DIR`].
    pub fn system() -> Self {
        Self::at(BASELINE_DIR).expect("BASELINE_DIR is an absolute normalized path")
    }

    /// A store at another absolute directory (tests).
    ///
    /// # Errors
    ///
    /// When `dir` is not an absolute normalized path.
    pub fn at(dir: impl AsRef<std::path::Path>) -> Result<Self, HelperError> {
        let text = dir.as_ref().to_string_lossy().into_owned();
        let dir = NormPath::parse(&text)
            .map_err(|e| HelperError::internal(format!("baseline directory {text:?}: {e}")))?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &NormPath {
        &self.dir
    }

    fn target(&self) -> String {
        self.dir.to_string()
    }

    fn untrusted(&self, why: &str) -> HelperError {
        let target = self.target();
        denied(
            "baseline_dir_untrusted",
            &target,
            format!(
                "{target} {why}; it must be a directory reached without a symlink, owned by \
                 the helper's user and not writable by group or others"
            ),
        )
    }

    /// The directory, opened and checked; `None` when it does not exist and
    /// `create` is not set.
    fn open_dir(&self, create: bool) -> Result<Option<OwnedFd>, HelperError> {
        let fd = match open_dir_nosymlink(&self.dir) {
            Ok(fd) => fd,
            Err(FsOpError::NotFound { .. }) if create => {
                create_dir(&self.dir).map_err(|e| self.dir_error(e))?;
                open_dir_nosymlink(&self.dir).map_err(|e| self.dir_error(e))?
            }
            Err(FsOpError::NotFound { .. }) => return Ok(None),
            Err(e) => return Err(self.dir_error(e)),
        };
        let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &self.target()))?;
        if st.st_uid != rustix::process::geteuid().as_raw() {
            return Err(self.untrusted(&format!("is owned by uid {}", st.st_uid)));
        }
        if st.st_mode & 0o022 != 0 {
            return Err(self.untrusted(&format!("has mode {:04o}", st.st_mode & 0o7777)));
        }
        Ok(Some(fd))
    }

    fn dir_error(&self, e: FsOpError) -> HelperError {
        match e {
            FsOpError::Symlink => self.untrusted("has a symlink in its path"),
            FsOpError::WrongKind { .. }
            | FsOpError::Syscall {
                errno: Errno::NOTDIR,
                ..
            } => self.untrusted("is not a directory"),
            other => helper_error(other, &self.target()),
        }
    }

    fn check_key(&self, lock: &ProjectLock<'_>, key: &BaselineKey) -> Result<(), HelperError> {
        if *lock.target() == LockTarget::project(key.dir()) {
            Ok(())
        } else {
            Err(HelperError::internal(format!(
                "the baseline of project {} was reached under another project's lock",
                key.name()
            )))
        }
    }

    /// The record of `key`'s project, under its lock.
    ///
    /// # Errors
    ///
    /// `denied` (`baseline_dir_untrusted`); `io`; `internal` when `lock`
    /// is another project's.
    pub fn read(&self, lock: &ProjectLock<'_>, key: &BaselineKey) -> Result<Stored, HelperError> {
        self.check_key(lock, key)?;
        self.read_snapshot(key)
    }

    /// [`read`](Self::read) without the project's lock: the last record
    /// written whole (writes are atomic), possibly one behind a run in
    /// progress. Only for a caller that never writes the record back.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn read_snapshot(&self, key: &BaselineKey) -> Result<Stored, HelperError> {
        let Some(dir) = self.open_dir(false)? else {
            return Ok(Stored::Missing);
        };
        let file = key.file();
        let target = format!("{}/{file}", self.dir);
        let fd = match rustix::fs::openat(
            &dir,
            file.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(Stored::Missing),
            Err(Errno::LOOP) => return Ok(Stored::Unreadable("it is a symlink".into())),
            Err(e) => return Err(helper_error(FsOpError::syscall("openat", e), &target)),
        };
        let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &target))?;
        if (st.st_mode & 0o170_000) != 0o100_000 {
            return Ok(Stored::Unreadable("it is not a regular file".into()));
        }
        let bytes = match read_bounded(fd.as_fd(), "baseline record", MAX_RECORD_BYTES) {
            Ok(b) => b,
            Err(FsOpError::TooLarge { .. }) => {
                return Ok(Stored::Unreadable(format!(
                    "it is over {MAX_RECORD_BYTES} bytes"
                )));
            }
            Err(e) => return Err(helper_error(e, &target)),
        };
        Ok(parse_record(&bytes, key.name()))
    }

    /// Replace `key`'s record with `record`, atomically, under the
    /// project's EX lock.
    ///
    /// # Errors
    ///
    /// `denied` (`baseline_dir_untrusted`); `limit_exceeded` for a record
    /// over [`MAX_RECORD_BYTES`]; `io`; `internal` when `lock` is another
    /// project's or `record` names another project.
    pub fn write(
        &self,
        lock: &ExclusiveProjectLock<'_>,
        key: &BaselineKey,
        record: &Record,
    ) -> Result<(), HelperError> {
        self.check_key(lock.shared(), key)?;
        if record.project != key.name().as_str() || record.version != RECORD_VERSION {
            return Err(HelperError::internal(format!(
                "a baseline record of project {:?} version {} cannot be written as project {}",
                record.project,
                record.version,
                key.name()
            )));
        }
        let mut bytes =
            serde_json::to_vec(record).map_err(|e| HelperError::internal(e.to_string()))?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(HelperError::new(
                ErrorKind::LimitExceeded,
                format!(
                    "the baseline record of project {} would be {} bytes, over {MAX_RECORD_BYTES}",
                    key.name(),
                    bytes.len()
                ),
            )
            .with("limit", MAX_RECORD_BYTES)
            .with("value", bytes.len()));
        }
        let dir = self
            .open_dir(true)?
            .ok_or_else(|| HelperError::internal("the baseline directory was not created"))?;
        let file = key.file();
        let target = format!("{}/{file}", self.dir);
        let tmp = format!(
            ".{file}.{}.{}.tmp",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let result = write_tmp(dir.as_fd(), &tmp, &bytes).and_then(|()| {
            rustix::fs::renameat(&dir, tmp.as_str(), &dir, file.as_str())
                .map_err(|e| FsOpError::syscall("renameat", e))
        });
        if let Err(e) = result {
            let _ = rustix::fs::unlinkat(&dir, tmp.as_str(), AtFlags::empty());
            return Err(helper_error(e, &target));
        }
        rustix::fs::fsync(&dir).map_err(|e| helper_error(FsOpError::syscall("fsync", e), &target))
    }

    /// Delete `key`'s record file (whatever it holds, readable or not), then
    /// `fsync` the directory, under the project's EX lock. `true` when a
    /// file was removed, `false` when there was none (a repeat, or a project
    /// that never had one). Locates nothing: the record is named by the
    /// project and the lock by `key`'s directory name alone.
    ///
    /// # Errors
    ///
    /// `denied` (`baseline_dir_untrusted`); `io`; `internal` when `lock` is
    /// another project's.
    pub fn remove(
        &self,
        lock: &ExclusiveProjectLock<'_>,
        key: &BaselineKey,
    ) -> Result<bool, HelperError> {
        self.check_key(lock.shared(), key)?;
        let Some(dir) = self.open_dir(false)? else {
            return Ok(false);
        };
        let file = key.file();
        let target = format!("{}/{file}", self.dir);
        match rustix::fs::unlinkat(&dir, file.as_str(), AtFlags::empty()) {
            Ok(()) => {}
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => return Err(helper_error(FsOpError::syscall("unlinkat", e), &target)),
        }
        rustix::fs::fsync(&dir)
            .map_err(|e| helper_error(FsOpError::syscall("fsync", e), &target))?;
        Ok(true)
    }
}

/// Create, write and `fsync` the temp file `name` in `dir` at 0600.
fn write_tmp(dir: BorrowedFd<'_>, name: &str, bytes: &[u8]) -> Result<(), FsOpError> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| FsOpError::syscall("openat", e))?;
    // The mode given at creation is masked by the umask; 0600 exactly.
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600))
        .map_err(|e| FsOpError::syscall("fchmod", e))?;
    let mut rest = bytes;
    while !rest.is_empty() {
        match rustix::io::write(&fd, rest) {
            Ok(0) => return Err(FsOpError::syscall("write", Errno::IO)),
            Ok(n) => rest = &rest[n..],
            Err(Errno::INTR) => {}
            Err(e) => return Err(FsOpError::syscall("write", e)),
        }
    }
    rustix::fs::fsync(&fd).map_err(|e| FsOpError::syscall("fsync", e))
}

/// Create `path` at 0700, and each missing parent, each reached from `/`
/// without a symlink.
fn create_dir(path: &NormPath) -> Result<(), FsOpError> {
    let Some(parent) = path.parent() else {
        return Err(FsOpError::NotFound { what: "/" });
    };
    let name = path.file_name().unwrap_or_default().to_string();
    let pfd = match open_dir_nosymlink(&parent) {
        Ok(fd) => fd,
        Err(FsOpError::NotFound { .. }) => {
            create_dir(&parent)?;
            open_dir_nosymlink(&parent)?
        }
        Err(e) => return Err(e),
    };
    match rustix::fs::mkdirat(&pfd, name.as_str(), Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => Ok(()),
        Err(e) => Err(FsOpError::syscall("mkdirat", e)),
    }
}

/// A record's bytes, read: its `version` first, then the record itself.
fn parse_record(bytes: &[u8], project: &ProjectName) -> Stored {
    let doc: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => return Stored::Unreadable(format!("it is not JSON: {e}")),
    };
    match doc.get("version").and_then(serde_json::Value::as_u64) {
        Some(v) if v == u64::from(RECORD_VERSION) => {}
        Some(v) => return Stored::Unreadable(format!("its version is {v}, not {RECORD_VERSION}")),
        None => return Stored::Unreadable("it has no version".into()),
    }
    match serde_json::from_value::<Record>(doc) {
        Ok(r) if r.project == project.as_str() => Stored::Record(r),
        Ok(r) => Stored::Unreadable(format!("it names project {:?}", r.project)),
        Err(e) => Stored::Unreadable(format!("it does not parse: {e}")),
    }
}

#[cfg(test)]
mod tests;
