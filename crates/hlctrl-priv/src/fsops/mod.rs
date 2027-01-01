//! Filesystem operations (§6, §7): the only code in the helper that names an
//! inode to the kernel.
//!
//! Every target is reached from a policy root's dirfd with
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`
//! ([`resolve`]); every mutation is an `*at` call on an fd that resolution
//! produced. The crate's `clippy.toml` bans every path-taking call, and
//! [`fixed`] is the one module allowed to make them, for the fixed paths of
//! §6.4 only.
//!
//! Errors are typed ([`FsOpError`]) with the failing syscall's `Errno` as a
//! `#[source]`; the `ops` layer turns them into `HelperError`s at the wire
//! boundary and nowhere else.

pub mod accounts;
pub mod attrs;
pub mod create;
pub mod dir;
pub mod edit;
pub mod fixed;
pub mod layers;
pub mod resolve;
pub mod scratch;
pub mod stat;

use rustix::io::Errno;

use crate::env::EnvEditError;
use crate::proto::types::Kind;

/// Why a filesystem operation failed. Each variant maps to exactly one wire
/// kind (see `ops::helper_error`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FsOpError {
    /// A syscall failed for a reason no other variant classifies.
    #[error("{syscall} failed: {errno}")]
    Syscall {
        syscall: &'static str,
        #[source]
        errno: Errno,
    },
    /// A path component, or the target itself where that matters, is a
    /// symlink (§6.2).
    #[error("a path component is a symlink")]
    Symlink,
    #[error("{what} does not exist")]
    NotFound { what: &'static str },
    #[error("{what} is a {found:?}, not a {expected}")]
    WrongKind {
        what: &'static str,
        expected: &'static str,
        found: Kind,
    },
    #[error("{what} already exists")]
    Exists { what: &'static str },
    #[error("the directory is not empty")]
    NotEmpty,
    #[error("the directory is busy")]
    Busy,
    /// Another writer held the file's compare-and-write lock for the whole wait.
    #[error("the file is locked by another writer")]
    FileLocked,
    /// A non-directory with `st_nlink > 1` (§6.3).
    #[error("the file has {nlink} links; mutations need exactly one")]
    Hardlinked { nlink: u64 },
    #[error("the directory is a mountpoint")]
    Mountpoint,
    #[error("the directory holds a compose file")]
    ProjectDir,
    #[error("source and destination are on different filesystems")]
    CrossDevice,
    /// The target's identity changed between the check and the operation.
    #[error("the target changed during the operation")]
    Changed,
    /// Writing a setuid or setgid file in place would keep the bit (§7.6).
    #[error("the target has setuid or setgid set")]
    SetidTarget,
    #[error("setuid is never allowed")]
    Setuid,
    #[error("setgid and sticky are allowed on directories only")]
    DirOnlyBit,
    #[error("{what} is {size} bytes, over the limit of {max}")]
    TooLarge {
        what: &'static str,
        size: u64,
        max: u64,
    },
    #[error("unknown {field} {name:?}")]
    UnknownAccount { field: &'static str, name: String },
    #[error("the content is not valid UTF-8")]
    NotUtf8,
    /// A root joined to a rel path is not a valid absolute path: too long or
    /// too many components in total (§6.1).
    #[error("the path is not valid: {detail}")]
    InvalidPath { detail: String },
    /// `openat2` returned `ENOSYS`: the kernel predates 5.6 (§6.1).
    #[error("the kernel does not support openat2")]
    NoOpenat2,
    /// The CAS precondition failed (§7.6). `actual` is `absent` or a sha256.
    #[error("the target is not as expected ({expected} vs {actual})")]
    StaleRead { expected: String, actual: String },
    #[error(transparent)]
    Env(#[from] EnvEditError),
}

impl FsOpError {
    /// Wrap a syscall failure.
    pub fn syscall(syscall: &'static str, errno: Errno) -> Self {
        FsOpError::Syscall { syscall, errno }
    }

    /// The `Errno` behind a [`FsOpError::Syscall`], if that is what this is.
    pub fn errno(&self) -> Option<Errno> {
        match self {
            FsOpError::Syscall { errno, .. } => Some(*errno),
            _ => None,
        }
    }
}
