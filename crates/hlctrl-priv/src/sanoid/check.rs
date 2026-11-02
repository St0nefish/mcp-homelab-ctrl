//! Validating a candidate `sanoid.conf` with `sanoid` itself (§11.11).
//!
//! sanoid has no configuration-check flag: it reads and checks its whole
//! configuration (`init`) on every run, and dies on a file it cannot parse or
//! a key it does not know. The check therefore runs sanoid in the one mode
//! that changes nothing:
//!
//! ```text
//! sanoid --configdir <scratch> --cache-dir <scratch>/cache --run-dir <scratch>/run
//!        --take-snapshots --readonly
//! ```
//!
//! `--readonly` makes `--take-snapshots` print what it would do: no snapshot
//! is taken and no `pre_snapshot_script` or `post_snapshot_script` runs. The
//! scratch directory holds the candidate and a copy of the real
//! `sanoid.defaults.conf`, and takes sanoid's own cache and lock files, so
//! the node's `/var/cache/sanoid` and `/var/run/sanoid` are not touched. An
//! action flag is required on top of the directory options: with only
//! `--configdir`, `--cache-dir` and `--run-dir` sanoid falls back to
//! `--cron --verbose`, which takes and prunes snapshots.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, Dir, Mode, OFlags};

use crate::exec::cmd::{ArgValue, sealed};
use crate::exec::{CaptureLimits, Cmd, ExecError, Program, Programs};
use crate::fsops::resolve::DIR_RDONLY;
use crate::proto::error::{ErrorKind, HelperError};

/// The candidate file name inside the scratch directory (what sanoid reads).
pub const CONF: &str = "sanoid.conf";
/// The defaults file name inside the scratch directory (what sanoid reads).
pub const DEFAULTS: &str = "sanoid.defaults.conf";

/// A subdirectory of the scratch directory that sanoid creates itself.
#[derive(Debug, Clone, Copy)]
enum Sub {
    Cache,
    Run,
}

impl sealed::Sealed for Sub {}
impl ArgValue for Sub {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(match self {
            Sub::Cache => "cache",
            Sub::Run => "run",
        }))
    }
}

fn io(syscall: &'static str) -> impl Fn(rustix::io::Errno) -> HelperError {
    move |e| {
        HelperError::new(
            ErrorKind::Io,
            format!("{syscall} in the sanoid scratch directory: {e}"),
        )
        .with("errno", e.raw_os_error())
        .with("syscall", syscall)
    }
}

/// A fresh mode-0700 directory beside the lock directory, holding the
/// candidate configuration, the defaults, and whatever sanoid writes while
/// it runs. Removed, with everything in it, on drop.
pub struct Scratch {
    base: OwnedFd,
    name: String,
    pub dir: OwnedFd,
}

impl Scratch {
    /// # Errors
    ///
    /// `internal` when the base directory is not private to the helper; `io`
    /// otherwise.
    pub fn create(
        base_path: &Path,
        candidate: &[u8],
        defaults: &[u8],
    ) -> Result<Self, HelperError> {
        let base_str = base_path
            .to_str()
            .ok_or_else(|| HelperError::internal("the runtime directory is not UTF-8"))?;
        let base = crate::fsops::fixed::open_nofollow(base_str, OFlags::RDONLY | OFlags::DIRECTORY)
            .map_err(io("open"))?;
        let st = rustix::fs::fstat(&base).map_err(io("fstat"))?;
        if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o077 != 0 {
            return Err(
                HelperError::internal(format!("{base_str} is not private to the helper"))
                    .with("reason", "runtime_dir"),
            );
        }
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|e| HelperError::internal(format!("getrandom: {e}")))?;
        let name = format!(
            "sanoid-{}",
            rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        rustix::fs::mkdirat(&base, name.as_str(), Mode::from_raw_mode(0o700))
            .map_err(io("mkdirat"))?;
        let dir = match rustix::fs::openat(&base, name.as_str(), DIR_RDONLY, Mode::empty()) {
            Ok(d) => d,
            Err(e) => {
                let _ = rustix::fs::unlinkat(&base, name.as_str(), AtFlags::REMOVEDIR);
                return Err(io("openat")(e));
            }
        };
        // From here `Drop` cleans up.
        let me = Self { base, name, dir };
        for (n, bytes) in [(CONF, candidate), (DEFAULTS, defaults)] {
            let fd = rustix::fs::openat(
                &me.dir,
                n,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(io("openat"))?;
            let mut off = 0;
            while off < bytes.len() {
                off += rustix::io::write(&fd, &bytes[off..]).map_err(io("write"))?;
            }
        }
        Ok(me)
    }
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

/// The check command over `scratch` (see the module docs).
///
/// # Errors
///
/// `unavailable` when `sanoid` is not installed on this node.
pub fn command<'a>(programs: &'a Programs, scratch: &'a Scratch) -> Result<Cmd<'a>, HelperError> {
    let sanoid = programs.get(Program::Sanoid).map_err(HelperError::from)?;
    let fd = scratch.dir.as_fd();
    let build = || -> Result<Cmd<'a>, crate::exec::ArgvError> {
        Ok(Cmd::new(sanoid)
            .lit("--configdir")
            .fd_path(fd)?
            .lit("--cache-dir")
            .fd_child(fd, &Sub::Cache)?
            .lit("--run-dir")
            .fd_child(fd, &Sub::Run)?
            .lit("--take-snapshots")
            .lit("--readonly"))
    };
    build().map_err(|e| HelperError::from(ExecError::from(e)))
}

/// Run sanoid over the candidate in `scratch`.
///
/// # Errors
///
/// `unavailable` without `sanoid`; `validation_failed` (`data.reason =
/// "sanoid_check"`) when sanoid exits non-zero, carrying its exit code, its
/// stderr excerpt and the argv; the usual child errors otherwise.
pub fn run(
    programs: &Programs,
    scratch: &Scratch,
    limits: &CaptureLimits,
) -> Result<(), HelperError> {
    let cmd = command(programs, scratch)?;
    let out = cmd.capture(limits).map_err(HelperError::from)?;
    if out.status().success() {
        return Ok(());
    }
    let mut e = HelperError::new(
        ErrorKind::ValidationFailed,
        format!(
            "sanoid rejected the candidate configuration ({}); nothing was written",
            out.status()
        ),
    )
    .with("reason", "sanoid_check")
    .with("argv", cmd.summary().0)
    .with("output", out.stderr().text.clone());
    e = match out.status().code() {
        Some(c) => e.with("exit_code", c),
        None => e,
    };
    if out.stderr().truncated {
        e = e.with("output_truncated", true);
    }
    Err(e)
}

#[cfg(test)]
mod tests;
