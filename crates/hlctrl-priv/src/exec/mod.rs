//! Child processes (§3.5, §6.5): the one module that runs a program.
//!
//! Every op that runs `zfs`, `zpool`, `btrfs` or `docker` goes through
//! here:
//!
//! 1. [`Programs`] — resolved once per process from compiled-in candidate
//!    paths ([`Program::candidates`]), each verified root-owned and not
//!    writable along its whole real path. Never `PATH`, the policy or a
//!    request. `meta.hello`'s `features` come from it.
//! 2. [`Cmd`] — the argv, from static fragments and typed
//!    [`ArgValue`]s only, with `--` discipline; paths as `/proc/self/fd/N`
//!    for helper-resolved fds.
//! 3. A run mode:
//!    - [`Cmd::capture`] — bounded stdout/stderr under a timeout, for the
//!      non-streaming ops; [`Captured::success`] maps a failure to
//!      [`ExecError::Failed`];
//!    - [`Cmd::capture_lines`] — as `capture`, with stdout handed line by
//!      line to a consumer that can stop the child once it has enough
//!      (`zfs.diff`): memory is bounded by one line, not the whole output;
//!    - [`Cmd::stream`] — stdout to stream 1 and stderr to stream 2, live,
//!      through [`CallContext::write_output`] (`docker.logs`,
//!      `compose.run`);
//!    - [`Cmd::interactive`] — as `stream`, with stream 0 from the client
//!      piped to the child's stdin as it arrives (`docker.exec`);
//!    - [`Cmd::capture_stdin`] — as `capture`, with the child's stdin fed
//!      from bytes the op holds (`docker.copy_in`'s upload);
//!    - [`Cmd::capture_head`] — as `capture`, stopping the child once a fixed
//!      number of stdout bytes has arrived (`docker.copy_in`'s probe).
//!
//! # The child
//!
//! Every child (`spawn`):
//!
//! - runs the resolved path with a cleared environment
//!   ([`cmd::base_env`] plus op-chosen [`EnvExtra`]s);
//! - has stdin `/dev/null` unless a run mode feeds it a pipe;
//! - has cwd `/`, or a resolved directory via `fchdir` ([`Cmd::cwd`]);
//! - has the host's network, or none at all ([`Cmd::no_network`]);
//! - leads a new process group, which is what a timeout, an output cap or
//!   a vanished peer kills (`SIGTERM`, then `SIGKILL` after
//!   [`RunOptions::kill_grace`]);
//! - inherits fds 0–2 and exactly the fds its argv names: every other fd,
//!   lock fds included, is marked close-on-exec between fork and exec
//!   (`close_range(3, ~0, CLOSE_RANGE_CLOEXEC)`, or a per-fd loop on
//!   kernels before 5.11), then `FD_CLOEXEC` is cleared on the kept fds.
//!
//! A run returns only after the child is reaped and its group killed, so
//! a caller that releases locks afterwards releases them after the child is
//! gone (§3.5).
//!
//! [`CallContext::write_output`]: crate::server::CallContext::write_output

pub mod cmd;
pub mod program;
mod run;
pub mod scrub;
mod spawn;

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use std::time::Duration;

use rustix::io::Errno;

pub use cmd::{ArgValue, ArgvError, ArgvSummary, Cmd, EnvExtra};
pub use program::{
    Program, Programs, ResolveError, ResolvedProgram, StagingTrust, detect_platform,
};
pub use run::{
    CaptureLimits, Captured, LineFilter, LineFlow, LinesRun, RunOptions, STDERR_LINE_MAX,
};

use crate::proto::error::{ErrorKind, HelperError};

/// Captured stdout cap for a non-streaming child (§4.4).
pub const CHILD_STDOUT_MAX: usize = 4 * 1024 * 1024;
/// Captured stderr cap for a non-streaming child (§4.4).
pub const CHILD_STDERR_MAX: usize = 64 * 1024;
/// The stderr excerpt a `command_failed` carries (§4.5).
pub const STDERR_EXCERPT_MAX: usize = 8 * 1024;
/// The default run time of a captured child.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a child gets between `SIGTERM` and `SIGKILL` (§3.5).
pub const KILL_GRACE: Duration = Duration::from_secs(10);

/// How a child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildStatus {
    Exited(i32),
    Signaled(i32),
}

impl ChildStatus {
    pub fn success(self) -> bool {
        self == ChildStatus::Exited(0)
    }

    /// The exit code, when the child exited.
    pub fn code(self) -> Option<i32> {
        match self {
            ChildStatus::Exited(c) => Some(c),
            ChildStatus::Signaled(_) => None,
        }
    }

    /// The shell convention for a final `{exit_code}`: the code, or
    /// `128 + signal`.
    pub fn exit_code(self) -> i32 {
        match self {
            ChildStatus::Exited(c) => c,
            ChildStatus::Signaled(s) => 128 + s,
        }
    }
}

impl std::fmt::Display for ChildStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChildStatus::Exited(c) => write!(f, "exited with status {c}"),
            ChildStatus::Signaled(s) => write!(f, "was killed by signal {s}"),
        }
    }
}

/// Which captured output stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutStream {
    Stdout,
    Stderr,
}

impl OutStream {
    pub const fn as_str(self) -> &'static str {
        match self {
            OutStream::Stdout => "stdout",
            OutStream::Stderr => "stderr",
        }
    }

    /// The `limit_exceeded.data.limit` name.
    const fn limit_name(self) -> &'static str {
        match self {
            OutStream::Stdout => "child_stdout",
            OutStream::Stderr => "child_stderr",
        }
    }
}

/// A bounded, redacted, lossily-decoded tail of a child's stderr.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StderrExcerpt {
    pub text: String,
    /// Earlier bytes were dropped.
    pub truncated: bool,
}

impl StderrExcerpt {
    /// The last [`STDERR_EXCERPT_MAX`] bytes of `stderr`, with every
    /// occurrence of a sensitive value replaced by `<redacted>`.
    pub fn of(stderr: &[u8], sensitive: &[&[u8]]) -> Self {
        let masked = mask(stderr, sensitive);
        let truncated = masked.len() > STDERR_EXCERPT_MAX;
        let tail = &masked[masked.len().saturating_sub(STDERR_EXCERPT_MAX)..];
        Self {
            text: String::from_utf8_lossy(tail).into_owned(),
            truncated,
        }
    }
}

fn mask(bytes: &[u8], sensitive: &[&[u8]]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for s in sensitive.iter().filter(|s| !s.is_empty()) {
        let mut res = Vec::with_capacity(out.len());
        let mut i = 0;
        while i < out.len() {
            if out[i..].starts_with(s) {
                res.extend_from_slice(cmd::REDACTED.as_bytes());
                i += s.len();
            } else {
                res.push(out[i]);
                i += 1;
            }
        }
        out = res;
    }
    out
}

/// Why running a child failed. The structure is kept to the wire boundary
/// ([`From<ExecError> for HelperError`]); no variant holds a sensitive argv
/// element or the child's stdout.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ExecError {
    /// The program has no usable binary on this node (§6.5).
    #[error("{program} is not available on this node: {reason}")]
    Unavailable {
        program: Program,
        #[source]
        reason: ResolveError,
    },
    /// A value could not become an argv element.
    #[error(transparent)]
    Argv(#[from] ArgvError),
    /// fork/exec failed.
    #[error("cannot start {program}: {errno}")]
    Spawn {
        program: Program,
        argv: ArgvSummary,
        #[source]
        errno: Errno,
    },
    /// A syscall of the run loop failed (poll, read, pidfd_open, wait).
    #[error("{syscall} failed while running {program}: {errno}")]
    Io {
        program: Program,
        syscall: &'static str,
        #[source]
        errno: Errno,
    },
    /// The child outlived its timeout; its group was killed.
    #[error("{program} ran past its {timeout:?} limit and was killed")]
    Timeout {
        program: Program,
        argv: ArgvSummary,
        timeout: Duration,
        /// How the killed child ended, when it could be reaped.
        status: Option<ChildStatus>,
    },
    /// The child wrote more than the cap; its group was killed.
    #[error("{program} wrote more than {max} bytes to {} and was killed", .stream.as_str())]
    OutputLimit {
        program: Program,
        argv: ArgvSummary,
        stream: OutStream,
        max: usize,
        value: usize,
        /// How the killed child ended, when it could be reaped.
        status: Option<ChildStatus>,
    },
    /// The child ran and failed.
    #[error("{program} {status}")]
    Failed {
        program: Program,
        argv: ArgvSummary,
        status: ChildStatus,
        stderr: StderrExcerpt,
    },
    /// The client went away (EOF, `EPIPE`, a stalled write) while the child
    /// ran; its group was terminated (§3.5).
    #[error("the peer went away while {program} was running")]
    PeerGone { program: Program },
    /// The client broke the input stream of an interactive child (a limit,
    /// a malformed or foreign line); the child was terminated. The error is
    /// the protocol's own.
    #[error("input stream for {program}: {error}")]
    Input {
        program: Program,
        #[source]
        error: HelperError,
    },
}

impl ExecError {
    pub fn program(&self) -> Option<Program> {
        match self {
            ExecError::Argv(_) => None,
            ExecError::Unavailable { program, .. }
            | ExecError::Spawn { program, .. }
            | ExecError::Io { program, .. }
            | ExecError::Timeout { program, .. }
            | ExecError::OutputLimit { program, .. }
            | ExecError::Failed { program, .. }
            | ExecError::PeerGone { program }
            | ExecError::Input { program, .. } => Some(*program),
        }
    }
}

fn argv_value(a: &ArgvSummary) -> serde_json::Value {
    serde_json::Value::from(a.0.clone())
}

impl From<ExecError> for HelperError {
    /// The one conversion of a child failure to the wire envelope (§4.5).
    fn from(e: ExecError) -> Self {
        let message = e.to_string();
        match e {
            ExecError::Unavailable { program, .. } => {
                HelperError::new(ErrorKind::Unavailable, message)
                    .with("feature", program.feature())
                    .with("program", program.as_str())
            }
            // A value the newtypes admitted but argv position refuses: the
            // caller's value, refused whole (§11.1).
            ExecError::Argv(_) => HelperError::schema("params", message),
            ExecError::Spawn {
                program,
                argv,
                errno,
            } => HelperError::new(ErrorKind::Io, message)
                .with("errno", errno.raw_os_error())
                .with("syscall", "execve")
                .with("program", program.as_str())
                .with("argv", argv_value(&argv)),
            ExecError::Io {
                program,
                syscall,
                errno,
            } => HelperError::new(ErrorKind::Io, message)
                .with("errno", errno.raw_os_error())
                .with("syscall", syscall)
                .with("program", program.as_str()),
            ExecError::Timeout {
                program,
                argv,
                timeout,
                ..
            } => {
                let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                HelperError::limit_exceeded("child_timeout_ms", ms, ms)
                    .with("program", program.as_str())
                    .with("argv", argv_value(&argv))
            }
            ExecError::OutputLimit {
                program,
                argv,
                stream,
                max,
                value,
                ..
            } => HelperError::limit_exceeded(stream.limit_name(), max as u64, value as u64)
                .with("program", program.as_str())
                .with("argv", argv_value(&argv)),
            ExecError::Failed {
                program,
                argv,
                status,
                stderr,
            } => {
                let e = HelperError::new(ErrorKind::CommandFailed, message)
                    .with("program", program.as_str())
                    .with("argv", argv_value(&argv))
                    .with("stderr", stderr.text);
                let e = match status {
                    ChildStatus::Exited(c) => e.with("exit_code", c),
                    ChildStatus::Signaled(s) => e.with("signal", s),
                };
                if stderr.truncated {
                    e.with("stderr_truncated", true)
                } else {
                    e
                }
            }
            ExecError::PeerGone { program } => HelperError::new(ErrorKind::Io, message)
                .with("program", program.as_str())
                .with("syscall", "write"),
            ExecError::Input { error, .. } => error,
        }
    }
}
