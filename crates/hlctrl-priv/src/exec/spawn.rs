//! fork and exec: the crate's one `Command::new` (§6.5).
//!
//! [`spawn`] starts a [`Cmd`] with the child set-up the module docs
//! describe, and [`Running`] owns the child until it is reaped: its pipes,
//! a pidfd to poll for its exit, and the process group to kill.

#![allow(
    clippy::disallowed_methods,
    reason = "§6.5: this file is the crate's one site that spawns a child"
)]

use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal};

use super::cmd::Cmd;
use super::{ChildStatus, ExecError, Program};

/// Whether the child's stdin is `/dev/null` or a pipe the run loop feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StdinMode {
    Null,
    Piped,
}

/// A started child. Dropping it kills the group and reaps the child, so no
/// path out of a run loop leaves a child behind.
pub(super) struct Running {
    program: Program,
    child: Child,
    pid: Pid,
    pub(super) pidfd: OwnedFd,
    pub(super) stdin: Option<OwnedFd>,
    pub(super) stdout: Option<OwnedFd>,
    pub(super) stderr: Option<OwnedFd>,
    status: Option<ChildStatus>,
}

/// `close_range(first, last, CLOSE_RANGE_CLOEXEC)`.
fn close_range_cloexec(first: libc::c_uint, last: libc::c_uint) -> Result<(), Errno> {
    // SAFETY: a plain syscall on integers; marking fds close-on-exec frees
    // nothing.
    let r = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            last,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::NOSYS))
    }
}

static CLOSE_RANGE: OnceLock<Result<(), Errno>> = OnceLock::new();

/// Whether the kernel has `close_range(CLOSE_RANGE_CLOEXEC)` (Linux 5.11).
/// Probed once per process, at start ([`super::Programs::probe`]), on a
/// range above every possible fd, so the probe touches nothing. Without it
/// no child is started: there is no fallback (§6.5).
pub(super) fn close_range_support() -> Result<(), Errno> {
    *CLOSE_RANGE.get_or_init(|| close_range_cloexec(libc::c_uint::MAX - 1, libc::c_uint::MAX))
}

/// Refuse to spawn without `close_range`.
fn require_close_range(probe: Result<(), Errno>, program: Program) -> Result<(), ExecError> {
    probe.map_err(|errno| ExecError::Io {
        program,
        syscall: "close_range",
        errno,
    })
}

/// What runs in the child between fork and exec. Async-signal-safe only:
/// raw syscalls on integers, no allocation. Any failure fails the spawn.
fn child_setup(
    keep: &[RawFd],
    cwd: Option<RawFd>,
    file_size_max: Option<u64>,
    no_network: bool,
) -> std::io::Result<()> {
    if no_network {
        // SAFETY: a plain syscall on an integer, in a child of one thread.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if let Some(max) = file_size_max {
        let limit = |v: libc::rlim_t| libc::rlimit {
            rlim_cur: v,
            rlim_max: v,
        };
        let fsize = limit(libc::rlim_t::try_from(max).unwrap_or(libc::rlim_t::MAX));
        let core = limit(0);
        // SAFETY: setrlimit reads a struct on this stack; async-signal-safe.
        unsafe {
            if libc::setrlimit(libc::RLIMIT_FSIZE, &raw const fsize) != 0
                || libc::setrlimit(libc::RLIMIT_CORE, &raw const core) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    // SAFETY: plain syscalls on fds this process owns; nothing here touches
    // memory beyond the captured slice.
    unsafe {
        if let Some(dir) = cwd
            && libc::fchdir(dir) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    // Everything above stdio becomes close-on-exec: lock fds, the socket's
    // duplicates, other resolved fds. std's own exec-error pipe is already
    // CLOEXEC and keeps working until the exec.
    close_range_cloexec(3, libc::c_uint::MAX).map_err(std::io::Error::from)?;
    // SAFETY: as above.
    unsafe {
        for &fd in keep {
            if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// A poll timeout.
pub(super) fn timespec(d: Duration) -> rustix::event::Timespec {
    rustix::event::Timespec {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(d.subsec_nanos()),
    }
}

fn set_nonblocking(fd: &OwnedFd) -> Result<(), Errno> {
    rustix::io::ioctl_fionbio(fd, true)
}

/// Start `cmd`.
///
/// # Errors
///
/// [`ExecError::Spawn`] when fork/exec fails; [`ExecError::Io`] when the
/// pidfd or pipe set-up fails (the child is then killed and reaped).
pub(super) fn spawn(cmd: &Cmd<'_>, stdin: StdinMode) -> Result<Running, ExecError> {
    let program = cmd.program();
    require_close_range(close_range_support(), program)?;
    // The checked binary itself: its O_PATH fd, kept open across the exec
    // (a `#!` script's interpreter opens it again by this name). argv[0] is
    // its canonical path, as a plain exec would give it.
    let exe = cmd.program.fd();
    let mut c = Command::new(format!("/proc/self/fd/{}", exe.as_raw_fd()));
    c.arg0(cmd.program.path());
    c.args(cmd.argv());
    c.env_clear();
    for (k, v) in cmd.environment() {
        c.env(k, v);
    }
    c.stdin(match stdin {
        StdinMode::Null => Stdio::null(),
        StdinMode::Piped => Stdio::piped(),
    });
    c.stdout(Stdio::piped());
    c.stderr(Stdio::piped());
    c.process_group(0);
    let cwd = cmd.cwd.map(|d| d.as_raw_fd());
    let file_size_max = cmd.file_size_max;
    // Only root may: a test that runs as somebody else has the network.
    let no_network = cmd.no_network && rustix::process::geteuid().is_root();
    if cwd.is_none() {
        c.current_dir("/");
    }
    let mut keep: Vec<RawFd> = cmd.keep_fds.iter().map(AsRawFd::as_raw_fd).collect();
    keep.push(exe.as_raw_fd());
    // SAFETY: `child_setup` is async-signal-safe (see there).
    unsafe {
        c.pre_exec(move || child_setup(&keep, cwd, file_size_max, no_network));
    }
    let mut child = c.spawn().map_err(|e| ExecError::Spawn {
        program,
        argv: cmd.summary(),
        errno: Errno::from_io_error(&e).unwrap_or(Errno::IO),
    })?;

    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap_or(0))
        .ok_or(Errno::SRCH)
        .and_then(|pid| rustix::process::pidfd_open(pid, PidfdFlags::empty()).map(|fd| (pid, fd)));
    let (pid, pidfd) = match pid {
        Ok(pair) => pair,
        Err(errno) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ExecError::Io {
                program,
                syscall: "pidfd_open",
                errno,
            });
        }
    };
    let running = Running {
        program,
        pid,
        pidfd,
        stdin: child.stdin.take().map(OwnedFd::from),
        stdout: child.stdout.take().map(OwnedFd::from),
        stderr: child.stderr.take().map(OwnedFd::from),
        child,
        status: None,
    };
    let nonblocking = [&running.stdin, &running.stdout, &running.stderr]
        .into_iter()
        .flatten()
        .try_for_each(set_nonblocking);
    match nonblocking {
        Ok(()) => Ok(running),
        // Dropping `running` kills the group and reaps the child.
        Err(errno) => Err(ExecError::Io {
            program,
            syscall: "ioctl(FIONBIO)",
            errno,
        }),
    }
}

impl Running {
    pub(super) fn program(&self) -> Program {
        self.program
    }

    /// Signal the whole group. The group's id stays reserved until the
    /// leader is reaped, so this never reaches an unrelated process.
    pub(super) fn kill_group(&mut self, sig: Signal) {
        if self.status.is_none() {
            let _ = rustix::process::kill_process_group(self.pid, sig);
        }
    }

    /// Whether the leader has exited (it is not reaped yet).
    pub(super) fn exited_by(&self, deadline: Instant) -> bool {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ts = timespec(left);
            let mut fds = [PollFd::new(&self.pidfd, PollFlags::IN)];
            match rustix::event::poll(&mut fds, Some(&ts)) {
                Ok(0) => return false,
                Ok(_) => return true,
                Err(Errno::INTR) => {}
                Err(_) => return false,
            }
        }
    }

    /// `SIGTERM` to the group, up to `grace` for the leader to exit, then
    /// `SIGKILL` to whatever is left of the group, then reap (§3.5).
    pub(super) fn terminate(&mut self, grace: Duration) -> Option<ChildStatus> {
        if self.status.is_none() {
            self.kill_group(Signal::TERM);
            let _ = self.exited_by(Instant::now() + grace);
            self.kill_group(Signal::KILL);
        }
        self.reap().ok()
    }

    /// Kill what is left of the group, then wait for the leader. Idempotent.
    pub(super) fn reap(&mut self) -> Result<ChildStatus, ExecError> {
        if let Some(s) = self.status {
            return Ok(s);
        }
        // Leftover group members (a grandchild holding a pipe) go with the
        // leader; the group id is still reserved by the unreaped leader.
        self.kill_group(Signal::KILL);
        let st = loop {
            match self.child.wait() {
                Ok(st) => break st,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(ExecError::Io {
                        program: self.program,
                        syscall: "waitid",
                        errno: Errno::from_io_error(&e).unwrap_or(Errno::IO),
                    });
                }
            }
        };
        let status = match (st.code(), st.signal()) {
            (Some(c), _) => ChildStatus::Exited(c),
            (None, Some(s)) => ChildStatus::Signaled(s),
            (None, None) => ChildStatus::Signaled(0),
        };
        self.status = Some(status);
        Ok(status)
    }

    #[cfg(test)]
    pub(super) fn pid_raw(&self) -> i32 {
        self.pid.as_raw_nonzero().get()
    }

    pub(super) fn pidfd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.pidfd.as_fd()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.status.is_none() {
            self.kill_group(Signal::KILL);
            let _ = self.reap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_kernel_has_close_range() {
        assert_eq!(close_range_support(), Ok(()));
    }

    /// No fallback: without `close_range` a spawn is refused, typed.
    #[test]
    fn spawning_without_close_range_is_refused() {
        let e = require_close_range(Err(Errno::NOSYS), Program::Docker).unwrap_err();
        assert!(matches!(
            e,
            ExecError::Io {
                syscall: "close_range",
                errno: Errno::NOSYS,
                ..
            }
        ));
        assert!(require_close_range(Ok(()), Program::Docker).is_ok());
    }
}
