//! The ZFS, `/proc` and nfsd layer under the `zfs.*`, `proc.*` and `nfsd.*`
//! ops (§11.6, §11.8).
//!
//! - [`args`] — every `zfs` / `zpool` argv, built through `exec::Cmd` from
//!   static fragments and typed values only. Each builder is a pure
//!   function, so the exact argv of every op is unit-tested. No builder can
//!   emit `-R`, `-f`, `create -p` or `destroy -d`; only the destroy and
//!   rollback builders emit `-r`; `-F` appears only in `diff` (classify).
//! - [`parse`] — the `-H -p` tab-separated row parsers. Rows are split by
//!   `str::lines()` and fields by `\t`, never trimmed (the `line` rule), and
//!   any unexpected shape fails the whole parse ([`OutputError`]).
//! - [`mountinfo`] — `/proc/<pid>/mountinfo`, escapes decoded.
//! - [`mount_unit`] — the systemd mount unit of a mount point.
//! - [`procfs`] — `/proc` reached from one directory fd.
//! - [`nfsd`] — `/proc/fs/nfsd/clients/<id>/{info,states}`.
//! - [`holders`] — the native `/proc` walk behind `proc.mount_holders`.
//! - [`topology`] — the [`DatasetTopology`](crate::lock::DatasetTopology)
//!   the rollback and destroy key sets are computed from (§9.3).

pub mod args;
pub mod holders;
pub mod mount_unit;
pub mod mountinfo;
pub mod nfsd;
pub mod parse;
pub mod procfs;
pub mod topology;

/// A stand-in `/proc` entry the test's own uid is refused.
#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]
pub(crate) mod test_support {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    /// Make every access to `base/rel` fail `EACCES` for an unprivileged
    /// uid: `rel` becomes a link into a directory without search permission.
    pub(crate) fn refuse(base: &Path, rel: &str) {
        let shut = base.join("refused");
        if !shut.exists() {
            std::fs::create_dir(&shut).unwrap();
            // Readable, so the tempdir can still be removed.
            std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let at = base.join(rel);
        if at.symlink_metadata().is_ok() {
            std::fs::remove_file(&at).unwrap();
        }
        std::os::unix::fs::symlink(shut.join("x"), at).unwrap();
    }
}

use crate::exec::{
    CaptureLimits, Captured, ChildStatus, Cmd, ExecError, LineFlow, LinesRun, Program, Programs,
};
use crate::proto::error::{ErrorKind, HelperError};

/// A child's output, or a `/proc` file, was not in the shape the parser
/// knows. The helper fails closed: nothing is concluded from a partial
/// reading.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unexpected {source_name} output: {detail}")]
pub struct OutputError {
    /// What produced it (`zfs list`, `mountinfo`, …).
    pub source_name: &'static str,
    pub detail: String,
}

impl OutputError {
    pub fn new(source_name: &'static str, detail: String) -> Self {
        Self {
            source_name,
            detail,
        }
    }
}

impl From<OutputError> for HelperError {
    fn from(e: OutputError) -> Self {
        let source = e.source_name;
        HelperError::new(ErrorKind::Internal, e.to_string())
            .with("reason", "unexpected_output")
            .with("source", source)
    }
}

/// The programs this layer runs, and how long each may take.
#[derive(Clone, Copy)]
pub struct Zfs<'p> {
    programs: &'p Programs,
    limits: CaptureLimits,
}

impl<'p> Zfs<'p> {
    pub fn new(programs: &'p Programs) -> Self {
        Self {
            programs,
            limits: CaptureLimits::default(),
        }
    }

    /// The same, with other capture bounds (tests).
    pub fn with_limits(programs: &'p Programs, limits: CaptureLimits) -> Self {
        Self { programs, limits }
    }

    /// A `zfs` command with an empty argv.
    ///
    /// # Errors
    ///
    /// [`ExecError::Unavailable`] when `zfs` did not resolve.
    pub fn zfs(&self) -> Result<Cmd<'p>, ExecError> {
        Ok(Cmd::new(self.programs.get(Program::Zfs)?))
    }

    /// A `zpool` command with an empty argv.
    ///
    /// # Errors
    ///
    /// [`ExecError::Unavailable`].
    pub fn zpool(&self) -> Result<Cmd<'p>, ExecError> {
        Ok(Cmd::new(self.programs.get(Program::Zpool)?))
    }

    /// Run `cmd` to completion. A non-zero exit is not an error here.
    ///
    /// # Errors
    ///
    /// As [`Cmd::capture`].
    pub fn capture(&self, cmd: &Cmd<'_>) -> Result<Captured, ExecError> {
        cmd.capture(&self.limits)
    }

    /// Run `cmd`, its stdout to `on_line` a line at a time, which may stop
    /// it ([`Cmd::capture_lines`]). A non-zero exit is not an error here.
    ///
    /// # Errors
    ///
    /// As [`Cmd::capture_lines`].
    pub fn capture_lines(
        &self,
        cmd: &Cmd<'_>,
        on_line: &mut dyn FnMut(&[u8]) -> LineFlow,
    ) -> Result<LinesRun, ExecError> {
        cmd.capture_lines(&self.limits, on_line)
    }

    /// Run `cmd`; a non-zero exit is `command_failed`.
    ///
    /// # Errors
    ///
    /// As [`Cmd::capture`], plus [`ExecError::Failed`].
    pub fn run(&self, cmd: &Cmd<'_>) -> Result<Captured, ExecError> {
        self.capture(cmd)?.success()
    }

    /// Run an irreversible step (`zfs destroy`, `zfs rollback`) under
    /// [`IRREVERSIBLE_TIMEOUT`] instead of the read deadline: killing one
    /// half-way can leave a tree half destroyed or half rolled back. The
    /// output caps still apply, and the peer hanging up does not stop it.
    ///
    /// # Errors
    ///
    /// As [`run`](Self::run).
    pub fn run_irreversible(&self, cmd: &Cmd<'_>) -> Result<Captured, ExecError> {
        let limits = CaptureLimits {
            timeout: IRREVERSIBLE_TIMEOUT.max(self.limits.timeout),
            ..self.limits
        };
        cmd.capture(&limits)?.success()
    }
}

/// How long an irreversible `zfs` step may run before it is killed: long
/// enough that only a hung kernel reaches it (a large `destroy -r` on a busy
/// pool takes minutes, not hours).
pub const IRREVERSIBLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12 * 3600);

/// Whether a run failed with exit status 1 and exactly the one stderr line
/// `expected`. Exact, never a substring: a dataset name may contain spaces,
/// and so carry the phrase another error is recognised by.
pub fn failed_with_exactly(c: &Captured, expected: &str) -> bool {
    c.status() == ChildStatus::Exited(1)
        && !c.stderr().truncated
        && c.stderr().text.lines().eq(std::iter::once(expected))
}

/// Whether a run failed with exit status 1 and its last non-empty stderr
/// line is exactly `expected`. For a summary line `zfs` prints after the
/// libzfs error that caused it (`zfs create`'s `filesystem successfully
/// created, but not mounted` follows `cannot mount '<mp>': …`). The line
/// is compared whole, never by substring.
pub fn failed_ending_with(c: &Captured, expected: &str) -> bool {
    c.status() == ChildStatus::Exited(1)
        && !c.stderr().truncated
        && c.stderr().text.lines().rfind(|l| !l.is_empty()) == Some(expected)
}

/// `zfs`'s answer for a name that does not exist.
pub fn does_not_exist(name: &str) -> String {
    format!("cannot open '{name}': dataset does not exist")
}

/// `UTC` `YYYYmmddTHHMMSS` for seconds since the epoch: the timestamp of a
/// pre-op snapshot name (§11.1, `pre-<slug>-<YYYYmmddTHHMMSS>`).
pub fn compact_utc(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days, for days since 1970-01-01.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_utc_formats_the_snapshot_timestamp() {
        assert_eq!(compact_utc(0), "19700101T000000");
        // 2026-10-06T12:34:56Z
        assert_eq!(compact_utc(1_791_290_096), "20261006T123456");
        // A leap day.
        assert_eq!(compact_utc(951_782_400), "20000229T000000");
    }
}
