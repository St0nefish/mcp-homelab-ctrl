//! Reading a verified file and editing it in place (§7.6).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{OFlags, Stat as RawStat};
use rustix::io::Errno;

use super::FsOpError;
use super::fixed;
use super::resolve::fstat;
use super::stat::{kind_of, same_inode};
use crate::proto::stream::Sha256Hex;
use crate::proto::types::Kind;

/// The most a file the helper reads whole may hold: 1 MiB (`MAX_FILE_BYTES`).
/// It is the content sniff's bound, so every whole read can be judged.
pub const MAX_FILE_BYTES: u64 = crate::floor::SNIFF_MAX_BYTES;

/// How long [`Verified::lock_exclusive`] sleeps between attempts.
const FILE_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// The longest a compare-and-write waits for another writer of the same file.
pub const FILE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Read `fd` from offset 0, refusing content over `max` bytes. The file is
/// read up to `max + 1` bytes so growth past the bound is detected, never
/// truncated.
///
/// # Errors
///
/// [`FsOpError::TooLarge`]; [`FsOpError::Syscall`] for a failed read.
pub fn read_bounded(
    fd: BorrowedFd<'_>,
    what: &'static str,
    max: u64,
) -> Result<Vec<u8>, FsOpError> {
    let mut buf = Vec::new();
    let mut offset: u64 = 0;
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = match rustix::io::pread(fd, &mut chunk[..], offset) {
            Ok(r) => r,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(FsOpError::syscall("pread", e)),
        };
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
        offset += n as u64;
        if buf.len() as u64 > max {
            return Err(FsOpError::TooLarge {
                what,
                size: buf.len() as u64,
                max,
            });
        }
    }
}

/// Write `content` at offset 0, truncate to its length, `fsync`. Writing
/// before truncating avoids a window in which the file is empty.
pub fn write_in_place(fd: BorrowedFd<'_>, content: &[u8]) -> Result<(), FsOpError> {
    let mut offset: u64 = 0;
    let mut rest = content;
    while !rest.is_empty() {
        match rustix::io::pwrite(fd, rest, offset) {
            Ok(0) => return Err(FsOpError::syscall("pwrite", Errno::IO)),
            Ok(n) => {
                rest = &rest[n..];
                offset += n as u64;
            }
            Err(Errno::INTR) => {}
            Err(e) => return Err(FsOpError::syscall("pwrite", e)),
        }
    }
    rustix::fs::ftruncate(fd, content.len() as u64)
        .map_err(|e| FsOpError::syscall("ftruncate", e))?;
    rustix::fs::fsync(fd).map_err(|e| FsOpError::syscall("fsync", e))
}

/// A regular file verified for mutation (§6.3, §7.6 step 1): opened
/// `O_PATH`, `fstat`ed, `nlink == 1`.
#[derive(Debug)]
pub struct Verified {
    pub path_fd: OwnedFd,
    pub st: RawStat,
}

impl Verified {
    /// Check an `O_PATH` fd and its stat: a regular file with one link.
    ///
    /// # Errors
    ///
    /// [`FsOpError::Symlink`] for a symlink, [`FsOpError::WrongKind`] for
    /// anything else that is not a regular file, [`FsOpError::Hardlinked`].
    pub fn regular(path_fd: OwnedFd, st: RawStat, what: &'static str) -> Result<Self, FsOpError> {
        match kind_of(st.st_mode) {
            Kind::File => {}
            Kind::Symlink => return Err(FsOpError::Symlink),
            found => {
                return Err(FsOpError::WrongKind {
                    what,
                    expected: "regular file",
                    found,
                });
            }
        }
        if st.st_nlink > 1 {
            return Err(FsOpError::Hardlinked {
                nlink: super::stat::nlink(&st),
            });
        }
        Ok(Self { path_fd, st })
    }

    /// Refuse a setuid or setgid target (§7.6 step 1).
    pub fn refuse_setid(&self) -> Result<(), FsOpError> {
        if self.st.st_mode & 0o6000 != 0 {
            return Err(FsOpError::SetidTarget);
        }
        Ok(())
    }

    /// Re-open for I/O through `/proc/self/fd/N`, and check the inode is
    /// still the one that was verified.
    pub fn reopen(&self, flags: OFlags) -> Result<OwnedFd, FsOpError> {
        let fd = fixed::reopen(&self.path_fd, flags | OFlags::NOCTTY)?;
        let st = fstat(fd.as_fd())?;
        if !same_inode(&st, &self.st) {
            return Err(FsOpError::Changed);
        }
        Ok(fd)
    }

    /// Take an exclusive `flock` on the file, waiting at most `wait` for
    /// another holder, and keep it until the returned fd is dropped. Hold it
    /// across a compare-and-write (or compare-and-remove) so a second writer
    /// with the same expected hash waits, then finds the changed content and
    /// reads `stale_read`. The lock is advisory and per open file description,
    /// so it orders helper processes (every connection is its own process)
    /// and threads alike.
    ///
    /// # Errors
    ///
    /// [`FsOpError::FileLocked`] when another holder outlasted `wait`;
    /// [`FsOpError::Changed`] and [`FsOpError::Syscall`] from the reopen and
    /// the lock call.
    pub fn lock_exclusive(&self, wait: std::time::Duration) -> Result<OwnedFd, FsOpError> {
        let fd = self.reopen(OFlags::RDONLY)?;
        let deadline = std::time::Instant::now() + wait;
        loop {
            match rustix::fs::flock(&fd, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(fd),
                Err(Errno::INTR) => {}
                Err(Errno::WOULDBLOCK) => {
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        return Err(FsOpError::FileLocked);
                    }
                    std::thread::sleep(left.min(FILE_LOCK_POLL));
                }
                Err(e) => return Err(FsOpError::syscall("flock", e)),
            }
        }
    }

    /// The whole content, bounded by [`MAX_FILE_BYTES`], and its sha256.
    pub fn read_all(&self, what: &'static str) -> Result<(Vec<u8>, Sha256Hex), FsOpError> {
        let fd = self.reopen(OFlags::RDONLY)?;
        let bytes = read_bounded(fd.as_fd(), what, MAX_FILE_BYTES)?;
        let sha = Sha256Hex::of(&bytes);
        Ok((bytes, sha))
    }

    /// Replace the content in place (§7.6 steps 2–6): ownership, mode, ACLs
    /// and xattrs are never touched, and the inode must be unchanged
    /// afterwards.
    pub fn write(&self, content: &[u8]) -> Result<RawStat, FsOpError> {
        let fd = self.reopen(OFlags::RDWR)?;
        write_in_place(fd.as_fd(), content)?;
        let after = fstat(fd.as_fd())?;
        if !same_inode(&after, &self.st) {
            return Err(FsOpError::Changed);
        }
        Ok(after)
    }
}
