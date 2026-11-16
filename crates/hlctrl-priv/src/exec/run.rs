//! The run modes: capture, capture fed from a buffer, capture to a head,
//! stream out, interactive.
//!
//! One poll loop serves them all. It watches the child's stdout and stderr,
//! its pidfd, and (streaming modes) the client socket, and feeds the child's
//! stdin (an interactive child, or one whose input is the op's own buffer). It never returns before the child
//! is reaped.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;

use super::cmd::Cmd;
use super::scrub::{Scrubber, SecretSet};
use super::spawn::{Running, StdinMode, spawn, timespec};
use super::{
    CHILD_STDERR_MAX, CHILD_STDOUT_MAX, ChildStatus, DEFAULT_TIMEOUT, ExecError, KILL_GRACE,
    OutStream, StderrExcerpt,
};
use crate::proto::frame::limits;
use crate::proto::stream::{STREAM_ERR, STREAM_OUT};
use crate::server::{CallContext, LiveInput};

/// Bounds of a captured run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureLimits {
    /// Most stdout bytes kept; one more is `limit_exceeded` (§4.4).
    pub stdout_max: usize,
    /// Most stderr bytes kept; one more is `limit_exceeded` (§4.4).
    pub stderr_max: usize,
    /// The child is killed after this long.
    pub timeout: Duration,
    /// `SIGTERM` to `SIGKILL`, when the child is killed.
    pub kill_grace: Duration,
    /// After the child exits, how long to keep reading pipes a leftover
    /// group member holds open before killing the group.
    pub drain_grace: Duration,
}

impl Default for CaptureLimits {
    /// §4.4: 4 MiB stdout, 64 KiB stderr; a 120 s run.
    fn default() -> Self {
        Self {
            stdout_max: CHILD_STDOUT_MAX,
            stderr_max: CHILD_STDERR_MAX,
            timeout: DEFAULT_TIMEOUT,
            kill_grace: KILL_GRACE,
            drain_grace: Duration::from_secs(2),
        }
    }
}

/// Options of a streaming run.
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// Kill the child after this long (`docker.exec`'s `timeout_secs`);
    /// `None` runs until it exits or the peer goes (`docker.logs --follow`).
    /// It bounds the child's run, not the drain after it exits.
    pub timeout: Option<Duration>,
    /// `SIGTERM` to `SIGKILL` (§3.5: 10 s).
    pub kill_grace: Duration,
    /// As [`CaptureLimits::drain_grace`].
    pub drain_grace: Duration,
    /// [`Cmd::stream`] only: stream 2 is split into lines (`\n`), and each
    /// goes through this before it is sent (compose's stderr redaction,
    /// §11.10). A line longer than [`STDERR_LINE_MAX`] is cut there and its
    /// rest dropped.
    pub stderr_lines: Option<LineFilter>,
    /// Streaming modes only: the most bytes streams 1 and 2 may carry
    /// together. Exactly this many are sent; the byte past it kills the
    /// group, and the run ends in [`ExecError::OutputLimit`] naming the
    /// stream that crossed it (`docker.exec`'s `max_output_bytes`). `None`
    /// streams without a cap.
    pub output_max: Option<usize>,
    /// Streaming modes only: values replaced by [`REDACTION_TOKEN`] in
    /// streams 1 and 2 before they are counted against `output_max` and
    /// sent (the secret scrub, §8.2). `None` forwards the bytes as
    /// they are.
    ///
    /// [`REDACTION_TOKEN`]: super::scrub::REDACTION_TOKEN
    pub scrub: Option<Arc<SecretSet>>,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            timeout: None,
            kill_grace: KILL_GRACE,
            drain_grace: Duration::from_secs(2),
            stderr_lines: None,
            output_max: None,
            scrub: None,
        }
    }
}

/// The longest stderr line a [`LineFilter`] sees whole.
pub const STDERR_LINE_MAX: usize = 8 * 1024;

/// A per-line rewrite of a streamed stderr (without its `\n`).
#[derive(Clone, Copy)]
pub struct LineFilter(pub fn(&str) -> String);

impl std::fmt::Debug for LineFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LineFilter")
    }
}

impl PartialEq for LineFilter {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::fn_addr_eq(self.0, other.0)
    }
}

impl Eq for LineFilter {}

/// What a streaming run may still send ([`RunOptions::output_max`]).
#[derive(Debug)]
struct Budget {
    max: Option<usize>,
    sent: usize,
    /// Stdout's and stderr's scrub state ([`RunOptions::scrub`]).
    scrub: Option<[Scrubber; 2]>,
}

impl Budget {
    fn new(max: Option<usize>, scrub: Option<Arc<SecretSet>>) -> Self {
        Self {
            max,
            sent: 0,
            scrub: scrub.map(|set| [Scrubber::new(set.clone()), Scrubber::new(set)]),
        }
    }

    /// Charge `len` bytes: how many of them may be sent, and the overrun
    /// (`max`, total offered) when they do not all fit.
    fn charge(&mut self, len: usize) -> (usize, Option<(usize, usize)>) {
        let value = self.sent.saturating_add(len);
        match self.max {
            Some(max) if value > max => {
                let fit = max - self.sent;
                self.sent = max;
                (fit, Some((max, value)))
            }
            _ => {
                self.sent = value;
                (len, None)
            }
        }
    }
}

/// Scrub `bytes` of `which` ([`RunOptions::scrub`]), then send what is left
/// within `budget`.
fn send_capped(
    ctx: &mut CallContext<'_>,
    budget: &mut Budget,
    which: OutStream,
    bytes: &[u8],
) -> Result<(), Stop> {
    let scrubbed;
    let bytes = match &mut budget.scrub {
        Some(scrubbers) => {
            scrubbed = scrubbers[which as usize].push(bytes);
            if scrubbed.is_empty() {
                return Ok(());
            }
            &scrubbed[..]
        }
        None => bytes,
    };
    send_raw(ctx, budget, which, bytes)
}

/// The bytes each scrubber held back at the end of a run that ended on its
/// own: no value can complete any more, so they are ordinary output. A run
/// that was killed drops them (they are at most the start of a value).
fn flush_scrub(ctx: &mut CallContext<'_>, budget: &mut Budget) -> Result<(), Stop> {
    let Some(scrubbers) = &mut budget.scrub else {
        return Ok(());
    };
    let rest = [scrubbers[0].finish(), scrubbers[1].finish()];
    for (which, bytes) in [OutStream::Stdout, OutStream::Stderr].into_iter().zip(rest) {
        if !bytes.is_empty() {
            send_raw(ctx, budget, which, &bytes)?;
        }
    }
    Ok(())
}

/// Send `bytes` on `stream`, within `budget`.
fn send_raw(
    ctx: &mut CallContext<'_>,
    budget: &mut Budget,
    which: OutStream,
    bytes: &[u8],
) -> Result<(), Stop> {
    let stream = match which {
        OutStream::Stdout => STREAM_OUT,
        OutStream::Stderr => STREAM_ERR,
    };
    let (fit, over) = budget.charge(bytes.len());
    if fit > 0 {
        ctx.write_output(stream, &bytes[..fit])
            .map_err(|_| Stop::PeerGone)?;
    }
    match over {
        Some((max, value)) => Err(Stop::Output {
            stream: which,
            max,
            value,
        }),
        None => Ok(()),
    }
}

/// The stderr of a filtered stream, split into lines.
struct Lines {
    filter: LineFilter,
    buf: Vec<u8>,
    /// The current line passed [`STDERR_LINE_MAX`]: drop until `\n`.
    cut: bool,
}

impl Lines {
    fn emit(&mut self, out: &mut Vec<u8>) {
        let line = String::from_utf8_lossy(&self.buf);
        out.extend_from_slice((self.filter.0)(&line).as_bytes());
        self.buf.clear();
    }

    /// The filtered output for `bytes`: every completed line.
    fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for &b in bytes {
            if b == b'\n' {
                if !self.cut {
                    self.emit(&mut out);
                    out.push(b'\n');
                }
                self.cut = false;
                continue;
            }
            if self.cut {
                continue;
            }
            self.buf.push(b);
            if self.buf.len() >= STDERR_LINE_MAX {
                self.emit(&mut out);
                out.push(b'\n');
                self.cut = true;
            }
        }
        out
    }

    /// The filtered unterminated last line, if any.
    fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.cut && !self.buf.is_empty() {
            self.emit(&mut out);
        }
        out
    }
}

/// A captured run: how the child ended and what it wrote. Not an error by
/// itself: [`success`](Self::success) maps a failure, or the op inspects
/// [`status`](Self::status) and [`stderr`](Self::stderr) for an expected
/// failure (`not_found`, …).
///
/// The output is reachable only through accessors that name the use:
/// stdout as bytes **to parse** ([`stdout_bytes`](Self::stdout_bytes)),
/// never to forward; stderr only as the masked, bounded excerpt — the raw
/// stderr is not kept. `Debug` shows sizes, not content.
#[derive(Clone)]
pub struct Captured {
    status: ChildStatus,
    stdout: Vec<u8>,
    stderr: StderrExcerpt,
    failure: Option<Box<ExecError>>,
}

impl std::fmt::Debug for Captured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Captured")
            .field("status", &self.status)
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.text.len())
            .finish_non_exhaustive()
    }
}

impl Captured {
    /// How the child ended.
    pub fn status(&self) -> ChildStatus {
        self.status
    }

    /// Stdout, for the op to parse into its typed result. Rows are split
    /// with `str::lines()` / the `line` rule and never trimmed.
    pub fn stdout_bytes(&self) -> &[u8] {
        &self.stdout
    }

    /// The tail of stderr ([`STDERR_EXCERPT_MAX`](super::STDERR_EXCERPT_MAX)),
    /// sensitive argv values masked: for matching an expected failure.
    pub fn stderr(&self) -> &StderrExcerpt {
        &self.stderr
    }

    /// `self` if the child exited 0.
    ///
    /// # Errors
    ///
    /// [`ExecError::Failed`] with the program, the redacted argv, the exit
    /// code or signal, and a redacted stderr excerpt.
    pub fn success(self) -> Result<Self, ExecError> {
        match self.failure {
            None => Ok(self),
            Some(e) => Err(*e),
        }
    }

    /// The failure [`success`](Self::success) would return, for an op that
    /// handles some exit codes itself and reports the rest.
    pub fn failure(&self) -> Option<&ExecError> {
        self.failure.as_deref()
    }
}

/// What a [`Cmd::capture_lines`] consumer wants after a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineFlow {
    /// Keep reading.
    More,
    /// Stop: the child's group is killed and reaped, and the run is not a
    /// failure.
    Enough,
}

/// A run whose stdout went to a line consumer ([`Cmd::capture_lines`]).
/// Like [`Captured`], minus the stdout: the consumer saw it.
#[derive(Debug, Clone)]
pub struct LinesRun {
    status: ChildStatus,
    stderr: StderrExcerpt,
    failure: Option<Box<ExecError>>,
    stopped: bool,
}

impl LinesRun {
    /// How the child ended (killed, when [`stopped`](Self::stopped)).
    pub fn status(&self) -> ChildStatus {
        self.status
    }

    /// As [`Captured::stderr`].
    pub fn stderr(&self) -> &StderrExcerpt {
        &self.stderr
    }

    /// The consumer answered [`LineFlow::Enough`]: the child was stopped
    /// before it finished, on purpose.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// `self` if the child exited 0 or was stopped by the consumer.
    ///
    /// # Errors
    ///
    /// As [`Captured::success`].
    pub fn success(self) -> Result<Self, ExecError> {
        match self.failure {
            None => Ok(self),
            Some(e) => Err(*e),
        }
    }
}

/// Where output goes, and where input comes from.
enum Mode<'c, 'a> {
    Capture {
        limits: CaptureLimits,
        out: Vec<u8>,
        err: Vec<u8>,
    },
    /// Stdout split into lines for a consumer; stderr captured.
    Lines {
        limits: CaptureLimits,
        on_line: &'c mut dyn FnMut(&[u8]) -> LineFlow,
        /// The line read so far (bounded by `limits.stdout_max`).
        partial: Vec<u8>,
        err: Vec<u8>,
        stopped: bool,
    },
    Stream {
        ctx: &'c mut CallContext<'a>,
        /// The client sent bytes early (left for the server to diagnose
        /// after the response): the socket is then watched for a hang-up
        /// only (`POLLRDHUP`), not for readability.
        early: bool,
        /// [`RunOptions::stderr_lines`], with its line buffer.
        err_lines: Option<Lines>,
        budget: Budget,
    },
    Interactive {
        ctx: &'c mut CallContext<'a>,
        /// Input received and not yet written to the child.
        pending: Vec<u8>,
        /// `stream.end` arrived: close the child's stdin once `pending` is
        /// written.
        ended: bool,
        budget: Budget,
    },
    /// Capture whose stdin is a pipe fed from a buffer the op holds, and
    /// whose stdout may stop at a head (`docker.copy_in`).
    Fed {
        limits: CaptureLimits,
        out: Vec<u8>,
        err: Vec<u8>,
        /// Bytes not yet written to the child's stdin. The stdin closes when
        /// this is empty: the op's input is exactly this buffer.
        pending: Vec<u8>,
        /// Stop the child once this many stdout bytes have been read.
        head: Option<usize>,
        /// `head` was reached: the child was stopped on purpose.
        stopped: bool,
    },
}

/// Stop reading the socket while this much input waits for the child.
const INPUT_HIGH_WATER: usize = 1024 * 1024;

/// What ended the loop early.
enum Stop {
    /// A line consumer has what it needs ([`LineFlow::Enough`]).
    Enough,
    Timeout,
    Output {
        stream: OutStream,
        max: usize,
        value: usize,
    },
    PeerGone,
    Input(crate::proto::error::HelperError),
    Io {
        syscall: &'static str,
        errno: Errno,
    },
}

impl<'a> Cmd<'a> {
    /// Run with stdin `/dev/null`, collecting stdout and stderr up to
    /// `limits`, under its timeout.
    ///
    /// # Errors
    ///
    /// [`ExecError::Spawn`], [`ExecError::Io`]; [`ExecError::Timeout`] and
    /// [`ExecError::OutputLimit`] after the group was killed. A non-zero
    /// exit is **not** an error here: see [`Captured::success`].
    pub fn capture(&self, limits: &CaptureLimits) -> Result<Captured, ExecError> {
        let running = spawn(self, StdinMode::Null)?;
        let mut mode = Mode::Capture {
            limits: *limits,
            out: Vec::new(),
            err: Vec::new(),
        };
        let status = drive(
            self,
            running,
            &mut mode,
            Some(limits.timeout),
            limits.kill_grace,
            limits.drain_grace,
        )?;
        let Mode::Capture { out, err, .. } = mode else {
            unreachable!("the mode is not changed by the loop")
        };
        let excerpt = StderrExcerpt::of(&err, &self.sensitive_values());
        drop(err);
        let failure = (!status.success()).then(|| {
            Box::new(ExecError::Failed {
                program: self.program(),
                argv: self.summary(),
                status,
                stderr: excerpt.clone(),
            })
        });
        Ok(Captured {
            status,
            stdout: out,
            stderr: excerpt,
            failure,
        })
    }

    /// As [`capture`](Self::capture), with the child's stdin a pipe fed from
    /// `stdin` and closed once it has been written. The input is the op's own
    /// bytes, not the client's (`docker.copy_in`'s upload).
    ///
    /// # Errors
    ///
    /// As [`capture`](Self::capture).
    pub fn capture_stdin(
        &self,
        limits: &CaptureLimits,
        stdin: &[u8],
    ) -> Result<Captured, ExecError> {
        self.fed(limits, stdin.to_vec(), None)
    }

    /// As [`capture`](Self::capture), but stdout is read only up to `head`
    /// bytes: the child is stopped the moment they have arrived, and that stop
    /// is not a failure ([`Captured::success`] answers `Ok`). Whatever the
    /// child would have written past the head is dropped, which is the point:
    /// a probe that needs one header must not buffer the file behind it.
    ///
    /// `limits.stdout_max` has to be at least `head` plus one chunk, or a
    /// single read of the child's output crosses it before the head does.
    ///
    /// # Errors
    ///
    /// As [`capture`](Self::capture).
    pub fn capture_head(&self, limits: &CaptureLimits, head: usize) -> Result<Captured, ExecError> {
        self.fed(limits, Vec::new(), Some(head))
    }

    /// The two modes that differ from [`capture`](Self::capture) only in
    /// where stdin comes from and where stdout stops.
    fn fed(
        &self,
        limits: &CaptureLimits,
        pending: Vec<u8>,
        head: Option<usize>,
    ) -> Result<Captured, ExecError> {
        let mut running = spawn(self, StdinMode::Piped)?;
        if pending.is_empty() {
            // Nothing to feed: the child sees EOF at once rather than at the
            // first turn of the loop, so a child that waits for its input to
            // end is never held there.
            running.stdin = None;
        }
        let mut mode = Mode::Fed {
            limits: *limits,
            out: Vec::new(),
            err: Vec::new(),
            pending,
            head,
            stopped: false,
        };
        let status = drive(
            self,
            running,
            &mut mode,
            Some(limits.timeout),
            limits.kill_grace,
            limits.drain_grace,
        )?;
        let Mode::Fed {
            out, err, stopped, ..
        } = mode
        else {
            unreachable!("the mode is not changed by the loop")
        };
        let excerpt = StderrExcerpt::of(&err, &self.sensitive_values());
        drop(err);
        // A child stopped at its head ended non-zero because this code
        // stopped it: the head, not the status, is that run's answer.
        let failure = (!status.success() && !stopped).then(|| {
            Box::new(ExecError::Failed {
                program: self.program(),
                argv: self.summary(),
                status,
                stderr: excerpt.clone(),
            })
        });
        Ok(Captured {
            status,
            stdout: out,
            stderr: excerpt,
            failure,
        })
    }

    /// As [`capture`](Self::capture), but stdout is never held whole: each
    /// line (split on `\n`, one line ending stripped by the
    /// [`line`](crate::line) rule; an unterminated last line included) goes
    /// to `on_line` as it arrives. `on_line` answering [`LineFlow::Enough`]
    /// kills the child's group, reaps it, and ends the run without a
    /// failure ([`LinesRun::stopped`]). Memory is bounded by one line:
    /// a line longer than `limits.stdout_max` is `OutputLimit`.
    ///
    /// # Errors
    ///
    /// As [`capture`](Self::capture).
    pub fn capture_lines(
        &self,
        limits: &CaptureLimits,
        on_line: &mut dyn FnMut(&[u8]) -> LineFlow,
    ) -> Result<LinesRun, ExecError> {
        let running = spawn(self, StdinMode::Null)?;
        let mut mode = Mode::Lines {
            limits: *limits,
            on_line,
            partial: Vec::new(),
            err: Vec::new(),
            stopped: false,
        };
        let status = drive(
            self,
            running,
            &mut mode,
            Some(limits.timeout),
            limits.kill_grace,
            limits.drain_grace,
        )?;
        let Mode::Lines {
            on_line,
            partial,
            err,
            mut stopped,
            ..
        } = mode
        else {
            unreachable!("the mode is not changed by the loop")
        };
        // Only a stop during the run excuses a non-zero end: the group was
        // killed on the consumer's word.
        let killed = stopped;
        if !stopped && !partial.is_empty() {
            stopped = on_line(&partial) == LineFlow::Enough;
        }
        let excerpt = StderrExcerpt::of(&err, &self.sensitive_values());
        drop(err);
        let failure = (!status.success() && !killed).then(|| {
            Box::new(ExecError::Failed {
                program: self.program(),
                argv: self.summary(),
                status,
                stderr: excerpt.clone(),
            })
        });
        Ok(LinesRun {
            status,
            stderr: excerpt,
            failure,
            stopped,
        })
    }

    /// Run with stdin `/dev/null`, forwarding stdout as stream 1 and stderr
    /// as stream 2 as it arrives, in raw chunks of at most 64 KiB (§4.3).
    /// The client is the backpressure: a slow reader blocks the loop, which
    /// blocks the child's pipe. Returns how the child ended; the op builds
    /// its final `{exit_code}` from it.
    ///
    /// # Errors
    ///
    /// [`ExecError::PeerGone`] when the client hung up or a write stalled
    /// past `WRITE_STALL` (§4.4), after the group was terminated;
    /// [`ExecError::Timeout`]; [`ExecError::Spawn`], [`ExecError::Io`].
    pub fn stream(
        &self,
        ctx: &mut CallContext<'_>,
        opts: &RunOptions,
    ) -> Result<ChildStatus, ExecError> {
        let running = spawn(self, StdinMode::Null)?;
        let mut mode = Mode::Stream {
            ctx,
            early: false,
            err_lines: opts.stderr_lines.map(|filter| Lines {
                filter,
                buf: Vec::new(),
                cut: false,
            }),
            budget: Budget::new(opts.output_max, opts.scrub.clone()),
        };
        let status = drive(
            self,
            running,
            &mut mode,
            opts.timeout,
            opts.kill_grace,
            opts.drain_grace,
        )?;
        if let Mode::Stream {
            ctx,
            err_lines,
            budget,
            ..
        } = &mut mode
        {
            let rest = err_lines.as_mut().map(Lines::finish).unwrap_or_default();
            let sent = send_capped(ctx, budget, OutStream::Stderr, &rest)
                .and_then(|()| flush_scrub(ctx, budget));
            match sent {
                Ok(()) => {}
                Err(Stop::Output { stream, max, value }) => {
                    // The child has already been reaped: nothing to kill.
                    return Err(ExecError::OutputLimit {
                        program: self.program(),
                        argv: self.summary(),
                        stream,
                        max,
                        value,
                        status: Some(status),
                    });
                }
                Err(_) => {
                    return Err(ExecError::PeerGone {
                        program: self.program(),
                    });
                }
            }
        }
        Ok(status)
    }

    /// As [`stream`](Self::stream), with the child's stdin a pipe fed from
    /// the call's stream 0 as each chunk arrives, interleaved with output
    /// (`docker.exec`, §10.5). Opens the live input on `ctx`
    /// ([`CallContext::open_live_input`]) with `max_input` as the stream's
    /// total limit; `stream.end` closes the child's stdin. Input that
    /// arrives after the child closed its stdin is read and discarded.
    ///
    /// # Errors
    ///
    /// As [`stream`](Self::stream), plus [`ExecError::Input`] when the
    /// client breaks the input stream (the protocol error is kept).
    pub fn interactive(
        &self,
        ctx: &mut CallContext<'_>,
        opts: &RunOptions,
        max_input: u64,
    ) -> Result<ChildStatus, ExecError> {
        ctx.open_live_input(max_input);
        let running = spawn(self, StdinMode::Piped)?;
        let mut mode = Mode::Interactive {
            ctx,
            pending: Vec::new(),
            ended: false,
            budget: Budget::new(opts.output_max, opts.scrub.clone()),
        };
        let status = drive(
            self,
            running,
            &mut mode,
            opts.timeout,
            opts.kill_grace,
            opts.drain_grace,
        )?;
        if let Mode::Interactive { ctx, budget, .. } = &mut mode {
            match flush_scrub(ctx, budget) {
                Ok(()) => {}
                Err(Stop::Output { stream, max, value }) => {
                    return Err(ExecError::OutputLimit {
                        program: self.program(),
                        argv: self.summary(),
                        stream,
                        max,
                        value,
                        status: Some(status),
                    });
                }
                Err(_) => {
                    return Err(ExecError::PeerGone {
                        program: self.program(),
                    });
                }
            }
        }
        Ok(status)
    }
}

fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Read once from a nonblocking pipe. `Ok(None)` is EOF.
fn read_some(fd: &OwnedFd, buf: &mut [u8]) -> Result<Option<usize>, Errno> {
    loop {
        match rustix::io::read(fd, &mut *buf) {
            Ok(0) => return Ok(None),
            Ok(n) => return Ok(Some(n)),
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => return Ok(Some(0)),
            Err(e) => return Err(e),
        }
    }
}

/// The poll loop. Returns the reaped child's status, or the early stop as
/// an [`ExecError`] after terminating and reaping the child.
fn drive(
    cmd: &Cmd<'_>,
    mut running: Running,
    mode: &mut Mode<'_, '_>,
    timeout: Option<Duration>,
    kill_grace: Duration,
    drain_grace: Duration,
) -> Result<ChildStatus, ExecError> {
    let program = running.program();
    let deadline = timeout.map(|t| Instant::now() + t);
    let stop = match pump(&mut running, mode, deadline, drain_grace) {
        Ok(()) => return running.reap(),
        Err(stop) => stop,
    };
    let status = running.terminate(kill_grace);
    Err(match stop {
        // Not an error: the consumer stopped the run. `reap` is idempotent;
        // it returns the status `terminate` collected, or why it could not.
        Stop::Enough => return running.reap(),
        Stop::Timeout => ExecError::Timeout {
            program,
            argv: cmd.summary(),
            timeout: timeout.unwrap_or_default(),
            status,
        },
        Stop::Output { stream, max, value } => ExecError::OutputLimit {
            program,
            argv: cmd.summary(),
            stream,
            max,
            value,
            status,
        },
        Stop::PeerGone => ExecError::PeerGone { program },
        Stop::Input(error) => ExecError::Input { program, error },
        Stop::Io { syscall, errno } => ExecError::Io {
            program,
            syscall,
            errno,
        },
    })
}

/// Move bytes until the child has exited and its pipes are drained (or the
/// drain grace ran out). Leaves the child unreaped.
fn pump(
    running: &mut Running,
    mode: &mut Mode<'_, '_>,
    deadline: Option<Instant>,
    drain_grace: Duration,
) -> Result<(), Stop> {
    let mut buf = vec![0u8; limits::STREAM_CHUNK];
    let mut exited_at: Option<Instant> = None;
    loop {
        let out_open = running.stdout.is_some();
        let err_open = running.stderr.is_some();
        if exited_at.is_some() && !out_open && !err_open {
            finish_input(mode);
            return Ok(());
        }
        let now = Instant::now();
        // The deadline bounds the child's run, not the drain: once it has
        // exited, its pipes are read to EOF within the drain grace.
        let deadline = deadline.filter(|_| exited_at.is_none());
        if deadline.is_some_and(|d| now >= d) {
            return Err(Stop::Timeout);
        }
        let drain_end = exited_at.map(|t| t + drain_grace);
        if drain_end.is_some_and(|d| now >= d) {
            // A leftover group member holds a pipe; the reap kills it.
            finish_input(mode);
            return Ok(());
        }

        // Which sources to watch this round.
        let (watch_socket, want_stdin) = match mode {
            Mode::Capture { .. } | Mode::Lines { .. } => (false, false),
            Mode::Stream { .. } => (exited_at.is_none(), false),
            Mode::Fed { pending, .. } => (false, !pending.is_empty() && running.stdin.is_some()),
            Mode::Interactive { pending, .. } => (
                exited_at.is_none() && pending.len() < INPUT_HIGH_WATER,
                !pending.is_empty() && running.stdin.is_some(),
            ),
        };
        // Interactive input waits on the socket with a 1 s tick, so a
        // started line that never completes is still noticed.
        let tick = matches!(mode, Mode::Interactive { .. }).then(|| now + Duration::from_secs(1));
        let wake = earliest(earliest(deadline, drain_end), tick);

        let (out_ev, err_ev, pid_ev, sock_ev, in_ev) = {
            let mut fds: Vec<PollFd<'_>> = Vec::with_capacity(5);
            let mut idx = [usize::MAX; 5];
            if let Some(fd) = &running.stdout {
                idx[0] = fds.len();
                fds.push(PollFd::new(fd, PollFlags::IN));
            }
            if let Some(fd) = &running.stderr {
                idx[1] = fds.len();
                fds.push(PollFd::new(fd, PollFlags::IN));
            }
            if exited_at.is_none() {
                idx[2] = fds.len();
                fds.push(PollFd::from_borrowed_fd(running.pidfd(), PollFlags::IN));
            }
            let hangup = PollFlags::RDHUP | PollFlags::HUP;
            let sock: Option<(BorrowedFd<'_>, PollFlags)> = match mode {
                Mode::Stream { ctx, early, .. } if watch_socket => Some((
                    ctx.peer_read_fd(),
                    if *early {
                        hangup
                    } else {
                        hangup | PollFlags::IN
                    },
                )),
                Mode::Interactive { ctx, .. } if watch_socket => {
                    Some((ctx.peer_read_fd(), PollFlags::IN))
                }
                _ => None,
            };
            if let Some((s, flags)) = sock {
                idx[3] = fds.len();
                fds.push(PollFd::from_borrowed_fd(s, flags));
            }
            if want_stdin && let Some(fd) = &running.stdin {
                idx[4] = fds.len();
                fds.push(PollFd::new(fd, PollFlags::OUT));
            }
            let ts = wake.map(|w| timespec(w.saturating_duration_since(Instant::now())));
            match rustix::event::poll(&mut fds, ts.as_ref()) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(errno) => {
                    return Err(Stop::Io {
                        syscall: "poll",
                        errno,
                    });
                }
            }
            let ev = |i: usize| {
                if i == usize::MAX {
                    PollFlags::empty()
                } else {
                    fds[i].revents()
                }
            };
            (ev(idx[0]), ev(idx[1]), ev(idx[2]), ev(idx[3]), ev(idx[4]))
        };
        let any = |f: PollFlags| !f.is_empty();

        if any(out_ev) {
            pipe_out(running, mode, OutStream::Stdout, &mut buf)?;
        }
        if any(err_ev) {
            pipe_out(running, mode, OutStream::Stderr, &mut buf)?;
        }
        if any(sock_ev) {
            socket_in(mode, sock_ev)?;
        } else if let Mode::Interactive { .. } = mode
            && exited_at.is_none()
        {
            // The tick: notice a stalled partial line.
            live_drain(mode, false)?;
        }
        feed_stdin(running, mode, any(in_ev))?;
        if any(pid_ev) {
            exited_at = Some(Instant::now());
            // The child cannot read any more input.
            running.stdin = None;
        }
    }
}

/// Read one chunk from a child pipe and deliver it.
fn pipe_out(
    running: &mut Running,
    mode: &mut Mode<'_, '_>,
    which: OutStream,
    buf: &mut [u8],
) -> Result<(), Stop> {
    let slot = match which {
        OutStream::Stdout => &mut running.stdout,
        OutStream::Stderr => &mut running.stderr,
    };
    let Some(fd) = slot.as_ref() else {
        return Ok(());
    };
    let n = match read_some(fd, buf) {
        Ok(None) => {
            *slot = None;
            return Ok(());
        }
        Ok(Some(n)) => n,
        Err(errno) => {
            return Err(Stop::Io {
                syscall: "read",
                errno,
            });
        }
    };
    if n == 0 {
        return Ok(());
    }
    let bytes = &buf[..n];
    match mode {
        Mode::Capture { limits, out, err } => {
            let (sink, max) = match which {
                OutStream::Stdout => (out, limits.stdout_max),
                OutStream::Stderr => (err, limits.stderr_max),
            };
            let value = sink.len() + n;
            if value > max {
                return Err(Stop::Output {
                    stream: which,
                    max,
                    value,
                });
            }
            sink.extend_from_slice(bytes);
            Ok(())
        }
        Mode::Fed {
            limits,
            out,
            err,
            head,
            stopped,
            ..
        } => {
            let (sink, max) = match which {
                OutStream::Stdout => (out, limits.stdout_max),
                OutStream::Stderr => (err, limits.stderr_max),
            };
            let value = sink.len() + n;
            if value > max {
                return Err(Stop::Output {
                    stream: which,
                    max,
                    value,
                });
            }
            sink.extend_from_slice(bytes);
            if which == OutStream::Stdout && head.is_some_and(|h| sink.len() >= h) {
                *stopped = true;
                return Err(Stop::Enough);
            }
            Ok(())
        }
        Mode::Lines {
            limits, err: sink, ..
        } if which == OutStream::Stderr => {
            let max = limits.stderr_max;
            let value = sink.len() + n;
            if value > max {
                return Err(Stop::Output {
                    stream: which,
                    max,
                    value,
                });
            }
            sink.extend_from_slice(bytes);
            Ok(())
        }
        Mode::Lines {
            limits,
            on_line,
            partial,
            stopped,
            ..
        } => {
            for piece in bytes.split_inclusive(|b| *b == b'\n') {
                partial.extend_from_slice(piece);
                if partial.len() > limits.stdout_max {
                    return Err(Stop::Output {
                        stream: which,
                        max: limits.stdout_max,
                        value: partial.len(),
                    });
                }
                if partial.last() != Some(&b'\n') {
                    continue;
                }
                let flow = on_line(crate::line::strip_line_ending_bytes(partial));
                partial.clear();
                if flow == LineFlow::Enough {
                    *stopped = true;
                    return Err(Stop::Enough);
                }
            }
            Ok(())
        }
        Mode::Stream {
            ctx,
            err_lines: Some(lines),
            budget,
            ..
        } if which == OutStream::Stderr => {
            let out = lines.push(bytes);
            if out.is_empty() {
                return Ok(());
            }
            send_capped(ctx, budget, which, &out)
        }
        Mode::Stream { ctx, budget, .. } | Mode::Interactive { ctx, budget, .. } => {
            send_capped(ctx, budget, which, bytes)
        }
    }
}

/// The socket reported `events`.
fn socket_in(mode: &mut Mode<'_, '_>, events: PollFlags) -> Result<(), Stop> {
    match mode {
        Mode::Capture { .. } | Mode::Lines { .. } | Mode::Fed { .. } => Ok(()),
        Mode::Stream { ctx, early, .. } => {
            // A hang-up ends the run even with early bytes unread: a quiet
            // `docker logs --follow` must not outlive its client.
            if events.intersects(PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR)
                || ctx.peer_hung_up()
            {
                return Err(Stop::PeerGone);
            }
            // The client sent something early; the server answers it after
            // the response. Keep watching for a hang-up only.
            *early = true;
            Ok(())
        }
        Mode::Interactive { .. } => live_drain(mode, true),
    }
}

/// Take every buffered live input event (after one read, with `read`).
fn live_drain(mode: &mut Mode<'_, '_>, read: bool) -> Result<(), Stop> {
    let Mode::Interactive {
        ctx,
        pending,
        ended,
        ..
    } = mode
    else {
        return Ok(());
    };
    let mut read = read;
    loop {
        match ctx.next_live_input(read) {
            Ok(LiveInput::Data(bytes)) => pending.extend_from_slice(&bytes),
            Ok(LiveInput::End) => *ended = true,
            Ok(LiveInput::Pending) => return Ok(()),
            Err(e) if ctx.peer_hung_up() => {
                let _ = e;
                return Err(Stop::PeerGone);
            }
            Err(e) => return Err(Stop::Input(e)),
        }
        read = false;
    }
}

/// Write pending input to the child's stdin; close it after `stream.end`.
fn feed_stdin(running: &mut Running, mode: &mut Mode<'_, '_>, writable: bool) -> Result<(), Stop> {
    let (pending, close_when_done) = match mode {
        Mode::Interactive { pending, ended, .. } => (pending, *ended),
        // The op's buffer is the child's whole input: once it is written,
        // stdin closes and the child sees EOF.
        Mode::Fed { pending, .. } => (pending, true),
        _ => return Ok(()),
    };
    if running.stdin.is_none() {
        // The child closed its stdin or exited: input is discarded.
        pending.clear();
        return Ok(());
    }
    if writable && !pending.is_empty() {
        let fd = running.stdin.as_ref().map(AsFd::as_fd);
        if let Some(fd) = fd {
            match rustix::io::write(fd, pending) {
                Ok(n) => {
                    pending.drain(..n);
                }
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(Errno::PIPE) => {
                    running.stdin = None;
                    pending.clear();
                }
                Err(errno) => {
                    return Err(Stop::Io {
                        syscall: "write",
                        errno,
                    });
                }
            }
        }
    }
    if close_when_done && pending.is_empty() {
        running.stdin = None;
    }
    Ok(())
}

/// The child is done: in interactive mode, take whatever input the client
/// already sent (a `stream.end` in flight keeps the connection usable).
fn finish_input(mode: &mut Mode<'_, '_>) {
    if let Mode::Interactive { ctx, .. } = mode {
        if ctx.live_input_ended() {
            return;
        }
        let mut fds = [PollFd::from_borrowed_fd(ctx.peer_read_fd(), PollFlags::IN)];
        let ready = matches!(
            rustix::event::poll(&mut fds, Some(&timespec(Duration::ZERO))),
            Ok(n) if n > 0
        );
        let _ = live_drain(mode, ready);
    }
}
