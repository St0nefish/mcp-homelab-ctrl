//! A private directory for the files of one program run, gone when the run is.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, Dir, Mode, OFlags};

use super::resolve::DIR_RDONLY;
use crate::proto::error::{ErrorKind, HelperError};

fn io(syscall: &'static str) -> impl Fn(rustix::io::Errno) -> HelperError {
    move |e| {
        HelperError::new(
            ErrorKind::Io,
            format!("{syscall} in the scratch directory: {e}"),
        )
        .with("errno", e.raw_os_error())
        .with("syscall", syscall)
    }
}

/// A fresh mode-0700 directory `<prefix>-<16 hex>` in the helper's runtime
/// directory. Removed, with everything in it, on drop.
pub struct Scratch {
    base: OwnedFd,
    name: String,
    pub dir: OwnedFd,
}

impl Scratch {
    /// Removes what an earlier run of the same `prefix` left behind first
    /// ([`sweep_stale`]), so the caller holds the lock that keeps any other
    /// run of it out.
    ///
    /// # Errors
    ///
    /// `internal` when the base directory is not private to the helper; `io`
    /// otherwise.
    pub fn create(base_path: &Path, prefix: &'static str) -> Result<Self, HelperError> {
        let base_str = base_path
            .to_str()
            .ok_or_else(|| HelperError::internal("the runtime directory is not UTF-8"))?;
        let base = super::fixed::open_nofollow(base_str, OFlags::RDONLY | OFlags::DIRECTORY)
            .map_err(io("open"))?;
        let st = rustix::fs::fstat(&base).map_err(io("fstat"))?;
        if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o077 != 0 {
            return Err(
                HelperError::internal(format!("{base_str} is not private to the helper"))
                    .with("reason", "runtime_dir"),
            );
        }
        sweep_stale(&base, prefix);
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|e| HelperError::internal(format!("getrandom: {e}")))?;
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let name = format!("{prefix}-{hex}");
        make_dir(base.as_fd(), &name)?;
        let dir = match open_dir(base.as_fd(), &name) {
            Ok(d) => d,
            Err(e) => {
                let _ = rustix::fs::unlinkat(&base, name.as_str(), AtFlags::REMOVEDIR);
                return Err(e);
            }
        };
        // From here `Drop` cleans up.
        Ok(Self { base, name, dir })
    }
}

/// Make the directory `name` in `dir`, for the helper alone.
///
/// # Errors
///
/// `io`.
pub fn make_dir(dir: BorrowedFd<'_>, name: &str) -> Result<(), HelperError> {
    rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(0o700)).map_err(io("mkdirat"))
}

/// Open the directory `name` of `dir` for reading.
///
/// # Errors
///
/// `io`.
pub fn open_dir(dir: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, HelperError> {
    rustix::fs::openat(dir, name, DIR_RDONLY, Mode::empty()).map_err(io("openat"))
}

/// Write a new file `name` in `dir`, for the helper alone.
///
/// # Errors
///
/// `io`.
pub fn write_file(dir: BorrowedFd<'_>, name: &str, bytes: &[u8]) -> Result<(), HelperError> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(io("openat"))?;
    let mut off = 0;
    while off < bytes.len() {
        off += rustix::io::write(&fd, &bytes[off..]).map_err(io("write"))?;
    }
    Ok(())
}

/// Remove every entry of `dir`, recursing into subdirectories, using only
/// `*at` calls on fds.
fn empty_dir(dir: &OwnedFd) {
    let Ok(read) = rustix::fs::openat(dir, ".", DIR_RDONLY, Mode::empty()) else {
        return;
    };
    let Ok(entries) = Dir::read_from(&read) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        if entry.file_type() == rustix::fs::FileType::Directory {
            if let Ok(sub) = rustix::fs::openat(dir, name, DIR_RDONLY, Mode::empty()) {
                empty_dir(&sub);
            }
            let _ = rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR);
        } else {
            let _ = rustix::fs::unlinkat(dir, name, AtFlags::empty());
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        empty_dir(&self.dir);
        let _ = rustix::fs::unlinkat(&self.base, self.name.as_str(), AtFlags::REMOVEDIR);
    }
}

/// Remove scratch directories an earlier run left behind (a helper killed
/// with SIGKILL never ran [`Scratch`]'s `Drop`). Only a real directory named
/// `<prefix>-<16 hex digits>` and owned by the helper's user is touched, opened
/// without following a symlink; everything is best effort. The caller holds
/// the lock of `prefix`, so no live scratch directory can be among them.
fn sweep_stale(base: &OwnedFd, prefix: &str) {
    let Ok(read) = rustix::fs::openat(base, ".", DIR_RDONLY, Mode::empty()) else {
        return;
    };
    let Ok(entries) = Dir::read_from(&read) else {
        return;
    };
    let me = rustix::process::geteuid().as_raw();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(text) = name.to_str() else { continue };
        let stale = text
            .strip_prefix(prefix)
            .and_then(|t| t.strip_prefix('-'))
            .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        if !stale || entry.file_type() != rustix::fs::FileType::Directory {
            continue;
        }
        let Ok(dir) = rustix::fs::openat(base, name, DIR_RDONLY, Mode::empty()) else {
            continue;
        };
        if rustix::fs::fstat(&dir).is_ok_and(|st| st.st_uid == me) {
            empty_dir(&dir);
            let _ = rustix::fs::unlinkat(base, name, AtFlags::REMOVEDIR);
        }
    }
}
