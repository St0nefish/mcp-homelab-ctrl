//! A temp directory that is on tmpfs, for fixtures that hold the helper's lock
//! directories: the lock layer refuses any other filesystem (§9.1).
//!
//! Included by path (`#[path = ".../tests/support/tmpfs.rs"] mod ...`) from the
//! library's unit tests and from the integration tests that need it, so the
//! rule lives here once. Cargo does not build this file on its own: only
//! `tests/*.rs` and `tests/*/main.rs` are test targets.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use tempfile::TempDir;

/// `TMPFS_MAGIC` from `linux/magic.h`.
const TMPFS_MAGIC: i128 = 0x0102_1994;

/// The tmpfs a host without a tmpfs temp directory falls back to.
const SHM: &str = "/dev/shm";

fn on_tmpfs(path: &Path) -> bool {
    rustix::fs::statfs(path).is_ok_and(|s| i128::from(s.f_type) == TMPFS_MAGIC)
}

/// A fresh temp directory on tmpfs when the host has one: the system temp
/// directory (`TMPDIR`) if it is tmpfs, else `/dev/shm`. On a host with
/// neither, the system temp directory, and the callers' own tmpfs check skips
/// the test, as before.
///
/// A box whose `/tmp` is on disk (a ZFS or overlay root) would otherwise skip
/// every lock-dependent test, or fail the ones that do not guard, unless the
/// developer sets `TMPDIR` by hand.
///
/// The directory is private (mode 0700): the helper uses the parent of its lock
/// directories for private scratch space and refuses one that others can enter,
/// as it does `/run/hlctrl-priv`.
#[allow(dead_code, reason = "each including test target uses a subset")]
pub fn tmpfs_tempdir() -> TempDir {
    let dir = if !on_tmpfs(&std::env::temp_dir()) && on_tmpfs(Path::new(SHM)) {
        tempfile::tempdir_in(SHM).unwrap_or_else(|_| tempfile::tempdir().unwrap())
    } else {
        tempfile::tempdir().unwrap()
    };
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}
