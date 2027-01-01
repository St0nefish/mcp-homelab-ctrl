//! What the helper applied for each application: one file per application in
//! a directory only root can reach, `<dir>/<app>.json`, a list of objects. It
//! is how an object the manifests no longer hold is known to be this
//! application's; an object someone else made is never on it.

use std::collections::BTreeSet;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;

use crate::fsops::FsOpError;
use crate::fsops::dir::read_entries;
use crate::fsops::edit::read_bounded;
use crate::fsops::resolve::{fstat, open_dir_nosymlink};
use crate::fsops::scratch::{open_dir, write_file};
use crate::ops::{denied, helper_error};
use crate::path::NormPath;
use crate::proto::error::HelperError;
use crate::proto::kube_write::{KubeApp, ObjectRef};

const MAX_BYTES: u64 = 1024 * 1024;
/// The most records read at once.
const APPS_MAX: usize = 1000;

/// The records beneath the helper's state directory `state`.
pub struct Records {
    state: String,
}

const DIR: &str = "kube";

impl Records {
    pub fn new(state: impl Into<String>) -> Self {
        Self {
            state: state.into(),
        }
    }

    /// The directory, made when `create`; `None` when it is not there.
    fn dir(&self, create: bool) -> Result<Option<OwnedFd>, HelperError> {
        let target = format!("{}/{DIR}", self.state);
        let path = NormPath::parse(&self.state)
            .map_err(|e| HelperError::internal(format!("the state directory: {e}")))?;
        let state = match open_dir_nosymlink(&path) {
            Ok(d) => d,
            Err(FsOpError::NotFound { .. }) if !create => return Ok(None),
            Err(e) => return Err(helper_error(e, &target)),
        };
        if create {
            match rustix::fs::mkdirat(&state, DIR, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(helper_error(FsOpError::syscall("mkdirat", e), &target)),
            }
        } else if matches!(
            rustix::fs::statat(&state, DIR, AtFlags::SYMLINK_NOFOLLOW),
            Err(Errno::NOENT)
        ) {
            return Ok(None);
        }
        let dir = open_dir(state.as_fd(), DIR)?;
        let st = fstat(dir.as_fd()).map_err(|e| helper_error(e, &target))?;
        if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o022 != 0 {
            return Err(denied(
                "kube_dir_untrusted",
                &target,
                format!("{target} must be root's, and writable by nobody else"),
            ));
        }
        Ok(Some(dir))
    }

    /// The directory itself, made when missing: root's alone, and on disk,
    /// for a file too large for memory.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn scratch(&self) -> Result<OwnedFd, HelperError> {
        self.dir(true)?
            .ok_or_else(|| HelperError::internal("the record directory was not created"))
    }

    /// What was applied for `app`; nothing when no apply was recorded.
    ///
    /// # Errors
    ///
    /// The directory's or the file's; `internal` for a record that does not
    /// parse, since treating it as empty would forget what to prune.
    pub fn read(&self, app: &KubeApp) -> Result<BTreeSet<ObjectRef>, HelperError> {
        let file = format!("{}.json", app.as_str());
        let Some(dir) = self.dir(false)? else {
            return Ok(BTreeSet::new());
        };
        let fd = match rustix::fs::openat(
            &dir,
            file.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(BTreeSet::new()),
            Err(e) => return Err(helper_error(FsOpError::syscall("openat", e), &file)),
        };
        let bytes = read_bounded(fd.as_fd(), "kube record", MAX_BYTES)
            .map_err(|e| helper_error(e, &file))?;
        serde_json::from_slice(&bytes).map_err(|e| {
            HelperError::internal(format!(
                "the record of what was applied for {} does not parse: {e}",
                app.as_str()
            ))
        })
    }

    /// What was applied for every application but `app`.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn of_others(&self, app: &KubeApp) -> Result<BTreeSet<ObjectRef>, HelperError> {
        let Some(dir) = self.dir(false)? else {
            return Ok(BTreeSet::new());
        };
        let listed = read_entries(dir.as_fd(), APPS_MAX).map_err(|e| helper_error(e, DIR))?;
        let mut out = BTreeSet::new();
        for e in listed.entries {
            let other = e
                .name
                .ok()
                .and_then(|n| n.strip_suffix(".json").and_then(|n| KubeApp::parse(n).ok()));
            if let Some(other) = other.filter(|o| o != app) {
                out.extend(self.read(&other)?);
            }
        }
        Ok(out)
    }

    /// The key of this node's plan digests, made at the first use: a digest
    /// leaves the helper, and one of a Secret's content alone could be
    /// guessed at.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn key(&self) -> Result<[u8; 32], HelperError> {
        // No application's record: a name does not start with a `.`.
        const FILE: &str = ".digest-key";
        let dir = self
            .dir(true)?
            .ok_or_else(|| HelperError::internal("the record directory was not created"))?;
        let read = || -> Result<Option<[u8; 32]>, HelperError> {
            match rustix::fs::openat(
                &dir,
                FILE,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            ) {
                Ok(fd) => Ok(read_bounded(fd.as_fd(), FILE, 32)
                    .map_err(|e| helper_error(e, FILE))?
                    .try_into()
                    .ok()),
                Err(Errno::NOENT) => Ok(None),
                Err(e) => Err(helper_error(FsOpError::syscall("openat", e), FILE)),
            }
        };
        if let Some(k) = read()? {
            return Ok(k);
        }
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).map_err(|e| HelperError::internal(format!("getrandom: {e}")))?;
        // One cut short by a crash: the caller holds the lock.
        let _ = rustix::fs::unlinkat(&dir, FILE, AtFlags::empty());
        write_file(dir.as_fd(), FILE, &k)?;
        Ok(k)
    }

    /// Replace the record of `app`, whole or not at all.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn write(&self, app: &KubeApp, objects: &BTreeSet<ObjectRef>) -> Result<(), HelperError> {
        let file = format!("{}.json", app.as_str());
        let tmp = format!(".{file}.tmp");
        let dir = self
            .dir(true)?
            .ok_or_else(|| HelperError::internal("the record directory was not created"))?;
        let bytes =
            serde_json::to_vec(objects).map_err(|e| HelperError::internal(e.to_string()))?;
        let io = |call: &'static str| {
            let file = file.clone();
            move |e| helper_error(FsOpError::syscall(call, e), &file)
        };
        // One an interrupted write left: the caller holds the lock.
        let _ = rustix::fs::unlinkat(&dir, tmp.as_str(), AtFlags::empty());
        write_file(dir.as_fd(), &tmp, &bytes)?;
        rustix::fs::renameat(&dir, tmp.as_str(), &dir, file.as_str()).map_err(io("renameat"))?;
        rustix::fs::fsync(&dir).map_err(io("fsync"))
    }
}
