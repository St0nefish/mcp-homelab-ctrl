//! Validating a candidate `sanoid.conf` with `sanoid` itself (§11.12).
//!
//! sanoid has no configuration-check flag (none through 2.3.0; there is no
//! `--configcheck`): it reads and checks its whole configuration (`init`) on
//! every run, and dies on a file it cannot parse, a key it does not know or
//! a `sanoid.defaults.conf` older than it needs. The check therefore runs
//! sanoid with no action at all, so that `init` is all it does:
//!
//! ```text
//! sanoid --configdir <scratch> --cache-dir <scratch>/cache --run-dir <scratch>/run
//!        --readonly
//! ```
//!
//! sanoid falls back to `--cron --verbose` (take and prune) when fewer than
//! four options are set, counting its three directory defaults; `--readonly`
//! is the fourth, and holds on its own too: it takes no snapshot and runs no
//! `pre_snapshot_script` or `post_snapshot_script` even in a mode that would.
//! With no action flag sanoid lists no snapshot. That listing (a `zfs get` of
//! every snapshot under every configured dataset, which `--take-snapshots`
//! needs) is what makes a full pass slow on a node with many snapshots, slow
//! enough to outlast the helper's child timeout. What `init` still asks zfs is
//! the child datasets of each `recursive` section (`zfs list -t
//! filesystem,volume -r`), which reads no snapshot. The scratch directory
//! holds the candidate and a copy of the real `sanoid.defaults.conf`, and
//! takes sanoid's own cache and lock files, so the node's `/var/cache/sanoid`
//! and `/var/run/sanoid` are not touched.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, Dir, Mode, OFlags};

use crate::exec::cmd::{ArgValue, sealed};
use crate::exec::{CaptureLimits, Captured, Cmd, ExecError, Program, Programs};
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
        sweep_stale(&base);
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

/// The oldest sanoid that takes `--cache-dir` and `--run-dir` (added in
/// 2.1.0), which the check needs to keep sanoid out of the node's own cache
/// and run directories.
pub const MIN_VERSION: (u32, u32, u32) = (2, 1, 0);

/// [`MIN_VERSION`] as written in messages.
pub const MIN_VERSION_TEXT: &str = "2.1.0";

/// The version sanoid prints for `--version` (Getopt::Long's `auto_version`:
/// `<script> version <x.y.z>`). The first row holding the word `version`
/// followed by a number is read; rows are split with `str::lines()`, words
/// with `split_whitespace`.
pub fn parse_version(stdout: &str) -> Option<(u32, u32, u32)> {
    for row in stdout.lines() {
        let mut words = row.split_whitespace();
        while let Some(w) = words.next() {
            if w != "version" {
                continue;
            }
            let Some(num) = words.next() else { break };
            let mut parts = num.split('.');
            let mut next = || -> Option<u32> {
                let p = parts.next()?;
                let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
                digits.parse().ok()
            };
            if let (Some(a), Some(b), Some(c)) = (next(), next(), next()) {
                return Some((a, b, c));
            }
            break;
        }
    }
    None
}

/// Refuse a sanoid older than [`MIN_VERSION`], or one whose version cannot be
/// read, before a candidate is checked with it.
///
/// # Errors
///
/// `unavailable` (`data.reason` is `sanoid_too_old` or
/// `sanoid_version_unknown`, `data.minimum` the least version, `data.found`
/// the version read) for either; `unavailable` without `sanoid`; the usual
/// child errors otherwise.
pub fn require_version(programs: &Programs, limits: &CaptureLimits) -> Result<(), HelperError> {
    let sanoid = programs.get(Program::Sanoid).map_err(HelperError::from)?;
    let cmd = Cmd::new(sanoid).lit("--version");
    let unknown = |detail: String| {
        HelperError::new(
            ErrorKind::Unavailable,
            format!(
                "could not tell which version of sanoid this node has ({detail}); the sanoid ops \
                 need sanoid {MIN_VERSION_TEXT} or newer"
            ),
        )
        .with("feature", "sanoid")
        .with("reason", "sanoid_version_unknown")
        .with("minimum", MIN_VERSION_TEXT)
    };
    let out = match cmd.capture(limits).and_then(Captured::success) {
        Ok(c) => c,
        Err(e @ ExecError::Failed { .. }) => return Err(unknown(e.to_string())),
        Err(e) => return Err(HelperError::from(e)),
    };
    let text = String::from_utf8_lossy(out.stdout_bytes());
    let Some((a, b, c)) = parse_version(&text) else {
        return Err(unknown(
            "unrecognised `sanoid --version` output".to_string(),
        ));
    };
    if (a, b, c) < MIN_VERSION {
        return Err(HelperError::new(
            ErrorKind::Unavailable,
            format!(
                "sanoid {a}.{b}.{c} is too old: the sanoid ops need {MIN_VERSION_TEXT} or newer \
                 (--cache-dir and --run-dir)"
            ),
        )
        .with("feature", "sanoid")
        .with("reason", "sanoid_too_old")
        .with("minimum", MIN_VERSION_TEXT)
        .with("found", format!("{a}.{b}.{c}")));
    }
    Ok(())
}

/// Remove scratch directories an earlier run left behind (a helper killed
/// with SIGKILL never ran [`Scratch`]'s `Drop`). Only a real directory named
/// `sanoid-<16 hex digits>` and owned by the helper's user is touched, opened
/// without following a symlink; everything is best effort. The caller holds
/// the `.sanoid` lock, so no live scratch directory can be among them.
fn sweep_stale(base: &OwnedFd) {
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
            .strip_prefix("sanoid-")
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
            .lit("--readonly"))
    };
    build().map_err(|e| HelperError::from(ExecError::from(e)))
}

/// Run sanoid over the candidate in `scratch`.
///
/// # Errors
///
/// `unavailable` without `sanoid`; `command_failed` (`data.reason =
/// "sanoid_check"`, with the program, the argv, `exit_code` or `signal`, and
/// sanoid's stderr excerpt in `data.stderr`) when sanoid exits non-zero; the
/// usual child errors otherwise.
pub fn run(
    programs: &Programs,
    scratch: &Scratch,
    limits: &CaptureLimits,
) -> Result<(), HelperError> {
    let cmd = command(programs, scratch)?;
    match cmd.capture(limits).and_then(Captured::success) {
        Ok(_) => Ok(()),
        Err(e @ ExecError::Failed { .. }) => {
            let status = e.to_string();
            let mut h = HelperError::from(e).with("reason", "sanoid_check");
            h.message = format!(
                "sanoid rejected the candidate configuration ({status}); nothing was written"
            );
            Err(h)
        }
        Err(e) => Err(HelperError::from(e)),
    }
}

#[cfg(test)]
mod tests;
