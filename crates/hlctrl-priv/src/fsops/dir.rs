//! Directory reading (`getdents64` on a resolved fd).

use std::os::fd::{AsFd, BorrowedFd};

use rustix::fs::{AtFlags, Dir, FileType};
use rustix::io::Errno;

use super::FsOpError;

/// One raw directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEntry {
    /// The name, when it is UTF-8. A name that is not cannot travel in the
    /// protocol, and the caller counts it rather than mangling it.
    pub name: Result<String, Vec<u8>>,
    /// `d_type`, which may be `Unknown`; the caller `fstatat`s anyway.
    pub file_type: FileType,
}

/// The first entries of a directory, and whether it held more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entries {
    pub entries: Vec<RawEntry>,
    /// Reading stopped at `max` with at least one entry unread.
    pub more: bool,
}

/// At most `max` entries of `dir` but `.` and `..`, in directory order.
/// Reading stops once `max` are held, so a directory of millions of entries
/// costs the caller's bound, not the directory's size. `dir` must be open
/// `O_RDONLY | O_DIRECTORY` (an `O_PATH` fd cannot be read).
///
/// # Errors
///
/// [`FsOpError::Syscall`].
pub fn read_entries(dir: BorrowedFd<'_>, max: usize) -> Result<Entries, FsOpError> {
    let iter = Dir::read_from(dir).map_err(|e| FsOpError::syscall("getdents64", e))?;
    let mut entries = Vec::new();
    for entry in iter {
        let entry = entry.map_err(|e| FsOpError::syscall("getdents64", e))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if entries.len() >= max {
            return Ok(Entries {
                entries,
                more: true,
            });
        }
        entries.push(RawEntry {
            name: std::str::from_utf8(bytes)
                .map(str::to_string)
                .map_err(|_| bytes.to_vec()),
            file_type: entry.file_type(),
        });
    }
    Ok(Entries {
        entries,
        more: false,
    })
}

/// Whether `dir` holds an entry with one of `names`, streaming: nothing is
/// collected, however large the directory.
///
/// # Errors
///
/// [`FsOpError::Syscall`].
pub fn has_entry_named(dir: BorrowedFd<'_>, names: &[&str]) -> Result<bool, FsOpError> {
    let iter = Dir::read_from(dir).map_err(|e| FsOpError::syscall("getdents64", e))?;
    for entry in iter {
        let entry = entry.map_err(|e| FsOpError::syscall("getdents64", e))?;
        if names
            .iter()
            .any(|n| n.as_bytes() == entry.file_name().to_bytes())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `readlinkat(dir, name)`, as text. A target that is not UTF-8 is
/// reported lossily: it is informational and never followed.
pub fn read_link(dir: BorrowedFd<'_>, name: &str) -> Result<String, FsOpError> {
    let target = rustix::fs::readlinkat(dir, name, Vec::new())
        .map_err(|e| FsOpError::syscall("readlinkat", e))?;
    Ok(String::from_utf8_lossy(target.to_bytes()).into_owned())
}

/// `unlinkat(dir, name, AT_REMOVEDIR)`: remove an empty directory.
///
/// # Errors
///
/// [`FsOpError::NotEmpty`] for `ENOTEMPTY` / `EEXIST`, [`FsOpError::Busy`]
/// for `EBUSY`, [`FsOpError::NotFound`] for `ENOENT`.
pub fn remove_empty_dir(dir: &impl AsFd, name: &str) -> Result<(), FsOpError> {
    match rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
        Ok(()) => Ok(()),
        Err(Errno::NOTEMPTY | Errno::EXIST) => Err(FsOpError::NotEmpty),
        Err(Errno::BUSY) => Err(FsOpError::Busy),
        Err(Errno::NOENT) => Err(FsOpError::NotFound {
            what: "the directory",
        }),
        Err(e) => Err(FsOpError::syscall("unlinkat", e)),
    }
}

/// `unlinkat(dir, name, 0)`: remove a non-directory.
pub fn unlink(dir: &impl AsFd, name: &str) -> Result<(), FsOpError> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => Ok(()),
        Err(Errno::NOENT) => Err(FsOpError::NotFound { what: "the file" }),
        Err(e) => Err(FsOpError::syscall("unlinkat", e)),
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]
mod tests {
    use super::*;

    fn fixture(n: usize) -> (tempfile::TempDir, std::fs::File) {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..n {
            std::fs::write(dir.path().join(format!("f{i}")), b"").unwrap();
        }
        let fd = std::fs::File::open(dir.path()).unwrap();
        (dir, fd)
    }

    #[test]
    fn reading_stops_at_the_bound_and_reports_more() {
        let (_dir, fd) = fixture(10);
        let got = read_entries(fd.as_fd(), 3).unwrap();
        assert_eq!(got.entries.len(), 3);
        assert!(got.more);
        let got = read_entries(fd.as_fd(), 10).unwrap();
        assert_eq!(got.entries.len(), 10);
        assert!(!got.more, "exactly the bound is not `more`");
        let got = read_entries(fd.as_fd(), 100).unwrap();
        assert_eq!(got.entries.len(), 10);
        assert!(!got.more);
        assert!(got.entries.iter().all(|e| e.name.is_ok()));
    }

    #[test]
    fn has_entry_named_streams() {
        let (dir, fd) = fixture(5);
        assert!(!has_entry_named(fd.as_fd(), &["compose.yml", "x"]).unwrap());
        std::fs::write(dir.path().join("compose.yml"), b"").unwrap();
        assert!(has_entry_named(fd.as_fd(), &["compose.yml"]).unwrap());
        assert!(!has_entry_named(fd.as_fd(), &["compose.yaml"]).unwrap());
    }
}
