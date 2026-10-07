//! `/proc`, reached from one directory fd (§6.4: `/proc/self/*`,
//! `/proc/<pid>/*` and `/proc/fs/nfsd/*` are fixed paths).
//!
//! [`ProcRoot::open`] is the one path-taking call: it opens the base
//! (`/proc` in production, a tempdir in tests) through `fsops::fixed`.
//! Everything else is an `*at` call on that fd with a relative name this
//! module or its caller composed from fixed words and numbers (a pid, a
//! client id) — never a caller string.

use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{AtFlags, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::fsops::FsOpError;
use crate::fsops::dir::{Entries, read_entries};
use crate::fsops::fixed;

/// The production base.
pub const PROC: &str = "/proc";

/// `/proc` as a directory fd.
#[derive(Debug)]
pub struct ProcRoot {
    fd: OwnedFd,
}

/// `ENOENT` and `ESRCH`: the file, or the process, is gone.
fn gone(e: Errno) -> bool {
    matches!(e, Errno::NOENT | Errno::SRCH)
}

impl ProcRoot {
    /// Open `base` (`/proc`, or a test's stand-in).
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`].
    pub fn open(base: &str) -> Result<Self, FsOpError> {
        fixed::open_nofollow(base, OFlags::PATH | OFlags::DIRECTORY)
            .map(|fd| Self { fd })
            .map_err(|e| FsOpError::syscall("open(/proc)", e))
    }

    fn open_at(&self, rel: &str, flags: OFlags) -> Result<Option<OwnedFd>, FsOpError> {
        match rustix::fs::openat(
            self.fd.as_fd(),
            rel,
            flags | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(fd)),
            Err(e) if gone(e) => Ok(None),
            Err(e) => Err(FsOpError::syscall("openat(/proc)", e)),
        }
    }

    /// Read `rel` whole, up to `max` bytes; `None` when it (or its process)
    /// is gone.
    ///
    /// # Errors
    ///
    /// [`FsOpError::TooLarge`] past `max`; [`FsOpError::Syscall`].
    pub fn read(&self, rel: &str, max: usize) -> Result<Option<Vec<u8>>, FsOpError> {
        let Some(fd) = self.open_at(rel, OFlags::RDONLY)? else {
            return Ok(None);
        };
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match rustix::io::read(&fd, &mut buf) {
                Ok(0) => return Ok(Some(out)),
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() > max {
                        return Err(FsOpError::TooLarge {
                            what: "proc_file",
                            size: out.len() as u64,
                            max: max as u64,
                        });
                    }
                }
                Err(Errno::INTR) => {}
                Err(e) if gone(e) => return Ok(None),
                Err(e) => return Err(FsOpError::syscall("read(/proc)", e)),
            }
        }
    }

    /// `stat` `rel`, following a final (magic) link: `<pid>/cwd` is the
    /// directory the process is in. `None` when gone.
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`] (`EACCES` included).
    pub fn stat(&self, rel: &str) -> Result<Option<Stat>, FsOpError> {
        match rustix::fs::statat(self.fd.as_fd(), rel, AtFlags::empty()) {
            Ok(st) => Ok(Some(st)),
            Err(e) if gone(e) => Ok(None),
            Err(e) => Err(FsOpError::syscall("stat(/proc)", e)),
        }
    }

    /// At most `max` entries of the directory `rel`; `None` when it does not
    /// exist.
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`].
    pub fn list(&self, rel: &str, max: usize) -> Result<Option<Entries>, FsOpError> {
        let Some(fd) = self.open_at(rel, OFlags::RDONLY | OFlags::DIRECTORY)? else {
            return Ok(None);
        };
        read_entries(fd.as_fd(), max).map(Some)
    }

    /// Write `bytes` to `rel` in one `write`; `None` when the file does not
    /// exist. A short write is an error: the kernel files written here parse
    /// one write as one command.
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`].
    pub fn write(&self, rel: &str, bytes: &[u8]) -> Result<Option<()>, FsOpError> {
        let Some(fd) = self.open_at(rel, OFlags::WRONLY)? else {
            return Ok(None);
        };
        loop {
            match rustix::io::write(&fd, bytes) {
                Ok(n) if n == bytes.len() => return Ok(Some(())),
                Ok(_) => return Err(FsOpError::syscall("write(/proc)", Errno::IO)),
                Err(Errno::INTR) => {}
                Err(e) => return Err(FsOpError::syscall("write(/proc)", e)),
            }
        }
    }
}
