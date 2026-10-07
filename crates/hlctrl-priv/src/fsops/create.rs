//! Creating files and directories (§7.4, §7.5).
//!
//! A file appears complete, with its final ids and mode, or not at all:
//! `O_TMPFILE` → write → `fchown` → `fchmod` → `fsync` → `linkat`, with the
//! named-temp-file fallback for filesystems without `O_TMPFILE`. Any failure
//! before the link leaves nothing behind. There are no warnings: a failed
//! `fchown` is an error.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{AtFlags, Gid, Mode, OFlags, RenameFlags, Stat as RawStat, Uid};
use rustix::io::Errno;

use super::FsOpError;
use super::attrs::NewAttrs;
use super::fixed;
use super::resolve::{DIR_RDONLY, Located, open_beneath, stat_name};

/// Write all of `content` to `fd`.
fn write_all(fd: BorrowedFd<'_>, mut content: &[u8]) -> Result<(), FsOpError> {
    while !content.is_empty() {
        match rustix::io::write(fd, content) {
            Ok(0) => return Err(FsOpError::syscall("write", Errno::IO)),
            Ok(n) => content = &content[n..],
            Err(Errno::INTR) => {}
            Err(e) => return Err(FsOpError::syscall("write", e)),
        }
    }
    Ok(())
}

/// `fchown` then `fchmod` (chmod last, because chown can clear mode bits),
/// then `fsync`.
fn apply_attrs_and_sync(fd: BorrowedFd<'_>, attrs: NewAttrs) -> Result<(), FsOpError> {
    rustix::fs::fchown(
        fd,
        Some(Uid::from_raw(attrs.uid)),
        Some(Gid::from_raw(attrs.gid)),
    )
    .map_err(|e| FsOpError::syscall("fchown", e))?;
    rustix::fs::fchmod(fd, Mode::from_raw_mode(attrs.mode))
        .map_err(|e| FsOpError::syscall("fchmod", e))?;
    rustix::fs::fsync(fd).map_err(|e| FsOpError::syscall("fsync", e))
}

fn fsync_dir(dir: BorrowedFd<'_>) -> Result<(), FsOpError> {
    rustix::fs::fsync(dir).map_err(|e| FsOpError::syscall("fsync", e))
}

/// Create the file `target` names with `content` and `attrs` (§7.4).
///
/// # Errors
///
/// [`FsOpError::Exists`] when the name exists: the link never clobbers, and
/// the caller reports `stale_read`. Any other failure leaves nothing behind.
pub fn create_file(
    target: &Located,
    content: &[u8],
    attrs: NewAttrs,
) -> Result<RawStat, FsOpError> {
    let dir = target.parent_rdonly()?;
    match rustix::fs::openat(
        &dir,
        ".",
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => create_via_tmpfile(&dir, fd, target, content, attrs),
        Err(Errno::OPNOTSUPP | Errno::ISDIR | Errno::INVAL) => {
            create_via_named_temp(&dir, target, content, attrs)
        }
        Err(e) => Err(FsOpError::syscall("openat(O_TMPFILE)", e)),
    }
}

fn create_via_tmpfile(
    dir: &OwnedFd,
    fd: OwnedFd,
    target: &Located,
    content: &[u8],
    attrs: NewAttrs,
) -> Result<RawStat, FsOpError> {
    write_all(fd.as_fd(), content)?;
    apply_attrs_and_sync(fd.as_fd(), attrs)?;
    // Step 5: link the anonymous inode under its name. `AT_EMPTY_PATH` needs
    // `CAP_DAC_READ_SEARCH`, which root has; without it the kernel answers
    // `ENOENT`, and the magic-link form is the documented equivalent.
    let linked = match rustix::fs::linkat(&fd, "", dir, &target.name, AtFlags::EMPTY_PATH) {
        Err(Errno::NOENT) => fixed::link_via_proc(&fd, dir, &target.name),
        other => other,
    };
    match linked {
        Ok(()) => {}
        Err(Errno::EXIST) => return Err(FsOpError::Exists { what: "the file" }),
        Err(e) => return Err(FsOpError::syscall("linkat", e)),
    }
    fsync_dir(dir.as_fd())?;
    stat_name(dir.as_fd(), &target.name)?.ok_or(FsOpError::Changed)
}

/// `.hlctrl-priv.<16 hex random>.tmp`.
fn temp_name() -> Result<String, FsOpError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| FsOpError::syscall("getrandom", Errno::IO))?;
    let mut hex = String::with_capacity(16);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(format!(".hlctrl-priv.{hex}.tmp"))
}

fn create_via_named_temp(
    dir: &OwnedFd,
    target: &Located,
    content: &[u8],
    attrs: NewAttrs,
) -> Result<RawStat, FsOpError> {
    let tmp = temp_name()?;
    let fd = rustix::fs::openat(
        dir,
        &tmp,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| FsOpError::syscall("openat(O_CREAT|O_EXCL)", e))?;
    let result = (|| {
        write_all(fd.as_fd(), content)?;
        apply_attrs_and_sync(fd.as_fd(), attrs)?;
        match rustix::fs::renameat_with(dir, &tmp, dir, &target.name, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(()),
            Err(Errno::EXIST) => Err(FsOpError::Exists { what: "the file" }),
            // The filesystem lacks RENAME_NOREPLACE: link, then unlink the
            // temp name. `linkat` never replaces either.
            Err(Errno::INVAL) => {
                match rustix::fs::linkat(dir, &tmp, dir, &target.name, AtFlags::empty()) {
                    Ok(()) => Ok(()),
                    Err(Errno::EXIST) => Err(FsOpError::Exists { what: "the file" }),
                    Err(e) => Err(FsOpError::syscall("linkat", e)),
                }
            }
            Err(e) => Err(FsOpError::syscall("renameat2", e)),
        }
    })();
    // Whatever happened, the temp name must not survive. After a successful
    // rename it is already gone (`ENOENT` is fine); after the link fallback
    // it must go.
    let _ = rustix::fs::unlinkat(dir, &tmp, AtFlags::empty());
    result?;
    fsync_dir(dir.as_fd())?;
    stat_name(dir.as_fd(), &target.name)?.ok_or(FsOpError::Changed)
}

/// Create the directory `target` names with `attrs` (§7.5).
///
/// # Errors
///
/// [`FsOpError::Exists`] for `EEXIST`. On any failure after the `mkdirat`,
/// the new directory is removed again.
pub fn create_dir(target: &Located, attrs: NewAttrs) -> Result<RawStat, FsOpError> {
    let dir = target.parent_rdonly()?;
    match rustix::fs::mkdirat(&dir, &target.name, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(Errno::EXIST) => {
            return Err(FsOpError::Exists {
                what: "the directory",
            });
        }
        Err(e) => return Err(FsOpError::syscall("mkdirat", e)),
    }
    let result = (|| {
        let new = open_beneath(dir.as_fd(), &target.name, DIR_RDONLY, "the new directory")?;
        rustix::fs::fchown(
            &new,
            Some(Uid::from_raw(attrs.uid)),
            Some(Gid::from_raw(attrs.gid)),
        )
        .map_err(|e| FsOpError::syscall("fchown", e))?;
        rustix::fs::fchmod(&new, Mode::from_raw_mode(attrs.mode))
            .map_err(|e| FsOpError::syscall("fchmod", e))?;
        fsync_dir(dir.as_fd())?;
        super::resolve::fstat(new.as_fd())
    })();
    if result.is_err() {
        let _ = rustix::fs::unlinkat(&dir, &target.name, AtFlags::REMOVEDIR);
    }
    result
}
