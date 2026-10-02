//! Async SSH runner for homelab-ctrl.
//!
//! Mirrors the option set from homelab-deployer's sync `SshClient` but uses
//! `tokio::process` and the `SshRunner` trait so callers are testable offline
//! via `MockSshRunner`.
//!
//! [`OpenSshRunner`] is backed by a [`SessionPool`] using the `openssh`
//! crate's native-mux feature.
//!
//! [`SessionPool`]: crate::ssh_pool::SessionPool

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::sync::mpsc::Sender;

use crate::error::{SshError, error_chain};
use crate::line::{strip_line_ending, strip_line_ending_bytes};
use crate::remote_cmd::RemoteCmd;
use crate::ssh_pool::SessionPool;

/// Default per-command execution timeout.
///
/// If a remote command does not complete within this window the slot is freed
/// and `SshError::Timeout` is returned.  Callers that need a different bound
/// should wrap `run_remote` in their own `tokio::time::timeout`.
///
/// 5 minutes is generous enough for slow `docker compose pull` operations but
/// still short enough to prevent a single hung node from blocking the pool
/// slot for the entire process lifetime (CE-5).
const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(300);

/// Default per-host concurrent-channel cap.
///
/// OpenSSH's stock `MaxSessions` (the number of channels a single connection
/// may multiplex) defaults to 10.  The deployer fans out concurrent channels
/// over one master connection per host (compose checker manifest probes,
/// scheduler node concurrency, health checks), and exceeding `MaxSessions`
/// surfaces as "open failed: administratively prohibited" / connection resets.
///
/// Capping ourselves at 8 keeps the tool comfortably below the stock limit so
/// it self-throttles **in code** regardless of any per-node sshd tuning — an
/// operator never has to remember to raise `MaxSessions` on a new node.  Tune
/// via `SSH_MAX_CHANNELS_PER_HOST` for nodes deliberately configured higher (or
/// lower).
pub const DEFAULT_MAX_CHANNELS_PER_HOST: usize = 8;

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// Configuration knobs forwarded to the `ssh` binary.
#[derive(Debug, Clone)]
pub struct SshOpts {
    /// SSH port (`-p`). `None` uses the ssh default (22).
    pub port: Option<u16>,
    /// Optional path to an identity file (`-i`).
    pub identity_file: Option<PathBuf>,
    /// `ConnectTimeout` in seconds (default 30).
    pub connect_timeout: u32,
    /// `ServerAliveInterval` in seconds (default 15).
    pub server_alive_interval: u32,
    /// `ServerAliveCountMax` (default 3).
    pub server_alive_count_max: u32,
    /// `ControlPersist` in seconds (default 60).
    pub control_persist: u32,
    /// When `false`, adds `-o StrictHostKeyChecking=accept-new` (default true).
    pub strict_host_checking: bool,
    /// Path to the `known_hosts` file (`-o UserKnownHostsFile`).  `None` leaves
    /// OpenSSH's default resolution (`~/.ssh/known_hosts`) in place.
    ///
    /// Set via `SSH_KNOWN_HOSTS_FILE`.  Exists so the trust store can live on a
    /// persistent path: in the release images `$HOME/.ssh` is the container's
    /// writable layer, which is discarded on every image update (DESIGN §6.6).
    pub known_hosts_file: Option<PathBuf>,
    /// Per-command execution timeout.  `None` uses [`DEFAULT_COMMAND_TIMEOUT`]
    /// (5 minutes).  Set to `Some(Duration::MAX)` to disable entirely.
    ///
    /// Applied to each `run_remote` / `run_remote_streaming` call.  A hung
    /// remote command that exceeds this budget returns `SshError::Timeout` and
    /// frees the pool slot (CE-5).
    pub command_timeout: Option<Duration>,
    /// Maximum concurrent channels multiplexed over a single host's master
    /// connection.  Defaults to [`DEFAULT_MAX_CHANNELS_PER_HOST`] (8), keeping
    /// the tool below OpenSSH's stock `MaxSessions` (10) so it never trips
    /// channel-open failures without per-node sshd tuning.  A value of `0` is
    /// treated as 1 (at least one channel must be allowed).
    pub max_channels_per_host: usize,
}

impl Default for SshOpts {
    fn default() -> Self {
        Self {
            port: None,
            identity_file: None,
            connect_timeout: 30,
            server_alive_interval: 15,
            server_alive_count_max: 3,
            control_persist: 60,
            strict_host_checking: true,
            known_hosts_file: None,
            command_timeout: None,
            max_channels_per_host: DEFAULT_MAX_CHANNELS_PER_HOST,
        }
    }
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// Captured output from a remote SSH command.
#[derive(Debug, Clone)]
pub struct SshOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

impl SshOutput {
    /// Convenience constructor for terse test setup.
    pub fn ok(stdout: &str) -> Self {
        Self {
            stdout: stdout.to_owned(),
            stderr: String::new(),
            exit_code: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// SshLine
// ---------------------------------------------------------------------------

/// One newline-delimited line of output from a streaming remote command.
///
/// The trailing newline is stripped. Ordering is preserved *within* a stream
/// but NOT guaranteed *across* stdout and stderr (separate OS pipes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshLine {
    Stdout(String),
    Stderr(String),
}

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

/// Transport layer: run a [`RemoteCmd`] on a node and return its output.
///
/// Every method takes a `&RemoteCmd`, never a `&str`.  That is the structural
/// half of the *Remote Command Construction* rules in `CLAUDE.md`: a command
/// string can only reach the wire by way of the builder, so shell quoting is
/// not something a call site can forget to do.  Passing a bare string does not
/// compile:
///
/// ```compile_fail
/// use hlctrl_core::ssh::{MockSshRunner, SshRunner};
///
/// let runner = MockSshRunner::new(vec![]);
/// // error[E0308]: expected `&RemoteCmd`, found `&str`
/// let _ = runner.run_remote("node", "deploy", "rm -rf /");
/// ```
#[async_trait::async_trait]
pub trait SshRunner: Send + Sync {
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &RemoteCmd,
    ) -> std::result::Result<SshOutput, SshError>;

    /// Run `command` on `host` as `user`, streaming each output line to `tx`
    /// as it arrives, and returning the same `SshOutput` that `run_remote`
    /// would (the full accumulated stdout/stderr + exit code).
    ///
    /// The default impl runs buffered then replays the captured output as
    /// lines, so mock/test runners get streaming semantics for free.
    /// `OpenSshRunner` overrides it with true real-time line streaming.
    async fn run_remote_streaming(
        &self,
        host: &str,
        user: &str,
        command: &RemoteCmd,
        tx: tokio::sync::mpsc::Sender<SshLine>,
    ) -> std::result::Result<SshOutput, SshError> {
        let out = self.run_remote(host, user, command).await?;
        for line in out.stdout.lines() {
            if tx.send(SshLine::Stdout(line.to_string())).await.is_err() {
                break;
            }
        }
        for line in out.stderr.lines() {
            if tx.send(SshLine::Stderr(line.to_string())).await.is_err() {
                break;
            }
        }
        Ok(out)
    }

    /// Run `command` on `host` as `user`, piping `stdin` bytes to the remote
    /// process's standard input, and returning the captured output.
    ///
    /// Used for atomic remote file writes via `install -m <mode> /dev/stdin
    /// <path>`.  The default implementation returns an error so that existing
    /// impls that don't need stdin piping still compile without changes.
    async fn run_remote_with_stdin(
        &self,
        host: &str,
        user: &str,
        command: &RemoteCmd,
        stdin: &[u8],
    ) -> std::result::Result<SshOutput, SshError> {
        let _ = (host, user, command, stdin);
        Err(SshError::Spawn {
            node: host.to_string(),
            reason: "run_remote_with_stdin not supported by this runner".into(),
        })
    }

    /// Return the ControlMaster socket path for a specific `(user, host)` pair,
    /// so that subprocesses (rsync, git) can reuse the multiplexed connection.
    ///
    /// The default returns `None` (used by `MockSshRunner`).
    /// `OpenSshRunner` overrides this to delegate to [`SessionPool::control_socket_for`].
    ///
    /// [`SessionPool::control_socket_for`]: crate::ssh_pool::SessionPool::control_socket_for
    fn control_socket_for(&self, _user: &str, _host: &str) -> Option<PathBuf> {
        None
    }
}

// ---------------------------------------------------------------------------
// pump_child — testable core for concurrent streaming
// ---------------------------------------------------------------------------

/// Pump a single async byte-stream, splitting on `'\n'`, sending each line
/// via `tx` with true backpressure, and accumulating all output into a
/// `String`.
///
/// This is the inner primitive shared by [`pump_child`] and
/// [`pump_streams`] (the backend-agnostic variant used by
/// [`OpenSshRunner`]).
///
/// - `make_line` maps a `String` to the appropriate `SshLine` variant.
/// - `sending` is a per-pipe flag; when `tx.send` returns `Err` (receiver
///   gone) it is set to `false` and further sends are skipped — but draining
///   and accumulation continue to EOF so the child process can finish.
///
/// Returns `Ok(accumulated_text)` on a clean EOF, or
/// `Err(SshError::Spawn)` if the underlying pipe returns an I/O error
/// (distinguishing a real read failure from a genuine EOF).
async fn pump_stream<R>(
    reader: R,
    host: &str,
    tx: &Sender<SshLine>,
    make_line: fn(String) -> SshLine,
    sending: &mut bool,
) -> std::result::Result<String, SshError>
where
    R: AsyncRead + Unpin,
{
    let mut reader = BufReader::new(reader);
    let mut buf: Vec<u8> = Vec::new();
    let mut accumulated = String::new();

    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) => break, // genuine EOF — clean exit
            Ok(_) => {
                // For the emitted SshLine, strip the trailing line ending so
                // callers receive clean display lines.  Same rule as the
                // buffered path applies to a whole stream — one shared
                // definition, in the byte representation this loop has.
                let display_bytes = strip_line_ending_bytes(&buf);
                let display_line = String::from_utf8_lossy(display_bytes).into_owned();

                // For accumulation, append the chunk **verbatim** — line
                // endings, trailing spaces and all.  `accumulated` is then a
                // byte-exact reconstruction of the raw stream (chunks split on
                // `\n`, which can never fall inside a multi-byte UTF-8
                // sequence, so per-chunk `from_utf8_lossy` matches a
                // whole-stream one).  `pump_streams` then applies exactly the
                // same final trim as `classify_output`, which is what makes the
                // streaming and buffered paths agree byte-for-byte.
                accumulated.push_str(&String::from_utf8_lossy(&buf));

                if *sending {
                    // send().await gives TRUE backpressure: it awaits when the
                    // channel is full, and only returns Err when the receiver is
                    // permanently dropped.
                    if tx.send(make_line(display_line)).await.is_err() {
                        *sending = false; // receiver gone — drain only from here on
                    }
                }
            }
            // A real I/O error on the pipe: propagate as SshError rather than
            // silently treating it as EOF and returning partial output as success.
            Err(e) => {
                return Err(SshError::Spawn {
                    node: host.to_string(),
                    reason: format!("pipe read error: {e}"),
                });
            }
        }
    }
    Ok(accumulated)
}

/// Drain stdout and stderr of `child` concurrently, sending each line to `tx`
/// and accumulating output for `SshOutput`.
///
/// # Correctness notes
///
/// - **Concurrent reads**: stdout and stderr are read via `tokio::join!` so
///   neither pipe can deadlock waiting for the other to drain.
/// - **Non-UTF-8**: uses `read_until(b'\n')` + `String::from_utf8_lossy` so
///   invalid bytes are replaced with U+FFFD rather than aborting the stream.
/// - **Backpressure**: `tx.send(...).await` is used, so when the channel is
///   full the pump awaits rather than dropping lines. Only when the receiver is
///   permanently dropped (`send` returns `Err`) is the per-pipe `sending` flag
///   cleared. The two pipes use independent flags so a closed/full condition on
///   one pipe never silences the other.
/// - **Receiver dropped**: if `tx.send` returns `Err` (receiver gone), the
///   per-pipe `sending` flag is cleared and further sends are skipped, but pipe
///   draining and accumulation continue uninterrupted. The remote command runs
///   to completion.
/// - **Trailing-newline parity**: the accumulated strings are verbatim
///   reconstructions of the raw streams, and exactly one trailing line ending
///   (`\n`, or a `\r\n` pair) is stripped before they are passed to the
///   classifier — byte-for-byte what the buffered `run_remote` path does via
///   [`crate::line::strip_line_ending`].  Trailing spaces, tabs and blank
///   lines survive on both paths.  Emitted `SshLine`s are separately stripped
///   of their own trailing `\n` / `\r\n`, by the same rule's byte twin
///   [`crate::line::strip_line_ending_bytes`], so callers get clean display
///   lines.
/// - **kill_on_drop**: the caller should set this on the `Child` before passing
///   it here; cancellation of the `pump_child` future will then SIGKILL the
///   subprocess automatically.
///
/// Uses `classify_output` semantics: `Some(0)`→Ok, `Some(n)`→RemoteExit,
/// `None`→Signaled.  No `255→Connection` branch.
#[cfg(test)]
async fn pump_child(
    mut child: tokio::process::Child,
    host: &str,
    tx: Sender<SshLine>,
) -> std::result::Result<SshOutput, SshError> {
    let stdout_pipe = child.stdout.take().expect("stdout was piped");
    let stderr_pipe = child.stderr.take().expect("stderr was piped");

    pump_streams(
        stdout_pipe,
        stderr_pipe,
        host,
        tx,
        |h, code, stdout, stderr| match code {
            Some(0) => Ok(SshOutput {
                stdout,
                stderr,
                exit_code: 0,
            }),
            Some(n) => Err(SshError::RemoteExit {
                node: h.to_string(),
                code: n,
                stderr,
            }),
            None => Err(SshError::Signaled {
                node: h.to_string(),
            }),
        },
        async move { child.wait().await.ok().and_then(|s| s.code()) },
    )
    .await
}

/// Backend-agnostic streaming pump.
///
/// Accepts any pair of `AsyncRead + Unpin` streams (tokio process pipes OR
/// openssh `ChildStdout`/`ChildStderr`) and a future that resolves to the exit
/// code (`Option<i32>`).
///
/// Used by [`pump_child`] (test helper) and `OpenSshRunner::run_remote_streaming`.
async fn pump_streams<SO, SE, WaitFut, Classify>(
    stdout_pipe: SO,
    stderr_pipe: SE,
    host: &str,
    tx: Sender<SshLine>,
    classify: Classify,
    wait: WaitFut,
) -> std::result::Result<SshOutput, SshError>
where
    SO: AsyncRead + Unpin,
    SE: AsyncRead + Unpin,
    WaitFut: std::future::Future<Output = Option<i32>>,
    Classify: FnOnce(&str, Option<i32>, String, String) -> std::result::Result<SshOutput, SshError>,
{
    // Each pipe gets its own independent sending flag so that a Closed event
    // on one pipe does not silence the other.
    let mut sending_out = true;
    let mut sending_err = true;

    // Run both pumps concurrently.  &tx is shared immutably by both branches;
    // &mut sending_out / &mut sending_err are distinct variables so concurrent
    // &mut borrows inside join! are fine.
    //
    // We use join! (not try_join!) so that BOTH pipes always drain to EOF or
    // error regardless of what the other pipe does.  Stopping one pump early
    // while the other is still running can deadlock the child (it blocks on a
    // full pipe that nobody is reading).
    let (stdout_result, stderr_result) = tokio::join!(
        pump_stream(stdout_pipe, host, &tx, SshLine::Stdout, &mut sending_out),
        pump_stream(stderr_pipe, host, &tx, SshLine::Stderr, &mut sending_err),
    );

    // Wait for the child only after both pipes have reached EOF (or error), so
    // we never block `wait()` while unread pipe data could stall the child.
    let code = wait.await;

    // Surface any pipe I/O error now that both pumps have finished and the
    // child has exited.  Prefer stdout error, then stderr error.
    let stdout_acc = stdout_result?;
    let stderr_acc = stderr_result?;

    // Strip the trailing line ending — and only that — to match
    // `classify_output`'s semantics exactly.  The accumulations are verbatim
    // copies of the raw streams, so this yields byte-identical `SshOutput`
    // fields to the buffered `run_remote` path.
    let stdout = strip_line_ending(&stdout_acc).to_string();
    let stderr = strip_line_ending(&stderr_acc).to_string();

    classify(host, code, stdout, stderr)
}

// ---------------------------------------------------------------------------
// OpenSshRunner — openssh native-mux backend (Pass 2)
// ---------------------------------------------------------------------------

/// Build a `Connection` failure from a transport error, keeping its cause.
///
/// `Display` on an `openssh::Error` is only the outer text ("failed to connect
/// to the remote host"); the ssh stderr that says *why* sits in `source()`. It
/// is carried as the `Connection`'s `#[source]` so the edges can show it. The
/// classifier only borrows the `openssh::Error`, so the cause is rebuilt
/// rather than moved: its text is the cause's whole chain, and an `io::Error`
/// keeps its [`ErrorKind`](std::io::ErrorKind) (openssh sets it from ssh's
/// stderr — refused, timed out, permission denied), so a caller can downcast
/// the source to learn *how* the connection failed without grepping text.
fn connection_error(host: &str, e: &(dyn std::error::Error + 'static)) -> SshError {
    SshError::Connection {
        node: host.to_string(),
        message: e.to_string(),
        source: e.source().map(owned_cause),
    }
}

/// An owned, `Send + Sync` stand-in for a borrowed transport cause. See
/// [`connection_error`].
fn owned_cause(
    cause: &(dyn std::error::Error + 'static),
) -> Box<dyn std::error::Error + Send + Sync> {
    let text = error_chain(cause);
    match cause.downcast_ref::<std::io::Error>() {
        Some(io) => Box::new(std::io::Error::new(io.kind(), text)),
        None => text.into(),
    }
}

/// Classifies an `openssh::Error` into an [`SshError`].
///
/// Variant mapping (native-mux feature):
///
/// | `openssh::Error` variant     | `SshError` variant     |
/// |------------------------------|------------------------|
/// | `Connect`, `Master`          | `Connection`           |
/// | `Disconnected`               | `Connection`           |
/// | `SshMux` (native-mux)        | `Connection`           |
/// | `RemoteProcessTerminated`    | `Signaled`             |
/// | `ChildIo`                    | `Spawn`                |
/// | everything else              | `Spawn`                |
///
/// # Unit-test note
/// `openssh::Error` variants wrap `std::io::Error` and are `#[non_exhaustive]`
/// with private constructors — they **cannot be constructed in unit tests**.
/// This classifier is validated by the CI VM integration job (real charlie node)
/// rather than offline unit tests.
pub fn classify_openssh_error(host: &str, e: &openssh::Error) -> SshError {
    match e {
        // Transport / mux-level failures — the connection itself is broken.
        openssh::Error::Connect(_) | openssh::Error::Master(_) | openssh::Error::Disconnected => {
            connection_error(host, e)
        }
        // native-mux: failed to speak the mux protocol.
        openssh::Error::SshMux(_) => connection_error(host, e),
        // The remote process was killed by a signal (no exit code).
        openssh::Error::RemoteProcessTerminated => SshError::Signaled {
            node: host.to_string(),
        },
        // Pipe I/O error.
        openssh::Error::ChildIo(_) => SshError::Spawn {
            node: host.to_string(),
            reason: format!("child I/O error: {}", error_chain(e)),
        },
        // Everything else (Remote, InvalidCommand, Cleanup, Ssh [process-mux]).
        _ => SshError::Spawn {
            node: host.to_string(),
            reason: format!("ssh error: {}", error_chain(e)),
        },
    }
}

/// Classifies a `std::process::Output` (from `OwningCommand::output()`) into
/// an `Ok(SshOutput)` or an `Err(SshError)`.
///
/// # Exit-code rules — the 255-disambiguation fix
///
/// Because `native-mux` separates transport failures (surfaced as
/// `openssh::Error` *before* any exit code) from remote-process exits (returned
/// as `Ok(output)` with a concrete code), **exit code 255 unambiguously means
/// the remote process exited 255** — not a connection error.  There is
/// therefore **no `255 → Connection` branch** here.
///
/// | `output.status.code()` | Result                                   |
/// |------------------------|------------------------------------------|
/// | `Some(0)`              | `Ok(SshOutput { exit_code: 0, … })`      |
/// | `Some(n)` (any n ≠ 0) | `Err(SshError::RemoteExit { code: n })` |
/// | `None` (signal)        | `Err(SshError::Signaled)`                |
pub fn classify_output(
    host: &str,
    output: std::process::Output,
) -> std::result::Result<SshOutput, SshError> {
    let stdout = strip_line_ending(&String::from_utf8_lossy(&output.stdout)).to_string();
    let stderr = strip_line_ending(&String::from_utf8_lossy(&output.stderr)).to_string();
    match output.status.code() {
        Some(0) => Ok(SshOutput {
            stdout,
            stderr,
            exit_code: 0,
        }),
        Some(n) => Err(SshError::RemoteExit {
            node: host.to_string(),
            code: n,
            stderr,
        }),
        None => Err(SshError::Signaled {
            node: host.to_string(),
        }),
    }
}

/// SSH runner backed by the `openssh` crate's native-mux feature.
///
/// Shares a [`SessionPool`] so that all calls within a deploy reuse the same
/// multiplexed TCP connection per `(user, host, port)` tuple.
///
/// # Session borrowing strategy
///
/// `get_or_connect` returns an `Arc<Session>` with the per-slot lock already
/// dropped.  Multiple concurrent callers to the same host each receive a clone
/// of the same `Arc<Session>` and run commands concurrently over the native-mux
/// channel — the slot lock is never held during command execution.
pub struct OpenSshRunner {
    pool: Arc<SessionPool>,
    /// Per-command execution timeout (CE-5).
    command_timeout: Duration,
}

impl OpenSshRunner {
    /// Create a new runner wrapping `pool`.
    ///
    /// The per-command timeout is taken from `pool`'s `SshOpts::command_timeout`;
    /// if unset, [`DEFAULT_COMMAND_TIMEOUT`] (5 minutes) is used.
    pub fn new(pool: Arc<SessionPool>) -> Self {
        let command_timeout = pool
            .opts()
            .command_timeout
            .unwrap_or(DEFAULT_COMMAND_TIMEOUT);
        Self {
            pool,
            command_timeout,
        }
    }
}

#[async_trait::async_trait]
impl SshRunner for OpenSshRunner {
    /// Run `command` on `host` as `user` via the multiplexed session.
    ///
    /// Uses `session.shell(command).output()` so that `command` is wrapped
    /// in `sh -c` — callers pass full shell pipelines.
    ///
    /// `get_or_connect` returns an `Arc<Session>` with the per-slot lock
    /// already dropped, so concurrent same-host commands run over the
    /// native-mux channel without serialisation (CE-1/CE-2 fix preserved,
    /// throughput regression from previous design eliminated).  A per-command
    /// timeout (CE-5) returns `SshError::Timeout` if the command hangs.
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &RemoteCmd,
    ) -> std::result::Result<SshOutput, SshError> {
        let command = command.to_command_string();
        // get_or_connect acquires the slot lock only for connect/health-check,
        // then drops it and returns Arc<Session>.  The lock is NOT held here.
        let session = self
            .pool
            .get_or_connect(user, host)
            .await
            .map_err(|e| classify_openssh_error(host, &e))?;

        // Bound concurrent channels per host below sshd's MaxSessions.  Held
        // until the command completes (function return); dropping frees a slot.
        let _channel = self.pool.acquire_channel(user, host).await;

        // Arc<Session> derefs to &Session — session.shell(...) works directly.
        // CE-5: wrap command execution in a per-command timeout.
        let result =
            tokio::time::timeout(self.command_timeout, session.shell(&command).output()).await;

        // session (Arc<Session>) + _channel permit dropped here.

        match result {
            Err(_elapsed) => Err(SshError::Timeout {
                node: host.to_string(),
            }),
            Ok(Err(e)) => Err(classify_openssh_error(host, &e)),
            Ok(Ok(output)) => classify_output(host, output),
        }
    }

    /// Stream `command` output to `tx` in real time via the multiplexed session.
    ///
    /// `get_or_connect` now returns an `Arc<Session>` directly (slot lock
    /// already dropped), so there is no take-and-put-back dance and no guard
    /// held during streaming.  The `Arc<Session>` is passed to `arc_command`
    /// so the `Child` keeps the session alive for the duration of the stream.
    /// A per-command timeout (CE-5) cancels if the command hangs.
    async fn run_remote_streaming(
        &self,
        host: &str,
        user: &str,
        command: &RemoteCmd,
        tx: tokio::sync::mpsc::Sender<SshLine>,
    ) -> std::result::Result<SshOutput, SshError> {
        use openssh::Stdio as OStdio;

        let command = command.to_command_string();

        // get_or_connect returns Arc<Session> with the slot lock already dropped.
        // No guard is held from this point forward.
        let arc_sess = self
            .pool
            .get_or_connect(user, host)
            .await
            .map_err(|e| classify_openssh_error(host, &e))?;

        // Bound concurrent channels per host below sshd's MaxSessions.  Held
        // for the full stream lifetime — the function awaits pump_fut to
        // completion before returning, so the permit is not freed early.
        let _channel = self.pool.acquire_channel(user, host).await;

        // arc_sess is Arc<Session> — pass a clone to arc_command so the Child
        // holds a reference to the session independently of our local Arc.
        let spawn_result = arc_sess
            .clone()
            .arc_command("sh")
            .arg("-c")
            .arg(&command)
            .stdout(OStdio::piped())
            .stderr(OStdio::piped())
            .stdin(OStdio::null())
            .spawn()
            .await;

        let mut child = match spawn_result {
            Ok(c) => c,
            Err(e) => return Err(classify_openssh_error(host, &e)),
        };

        let stdout_pipe = child.stdout().take().expect("stdout was piped");
        let stderr_pipe = child.stderr().take().expect("stderr was piped");

        // CE-5: wrap streaming in a per-command timeout.
        let host_owned = host.to_string();
        let pump_fut = pump_streams(
            stdout_pipe,
            stderr_pipe,
            &host_owned,
            tx,
            |h, code, stdout, stderr| match code {
                Some(0) => Ok(SshOutput {
                    stdout,
                    stderr,
                    exit_code: 0,
                }),
                Some(n) => Err(SshError::RemoteExit {
                    node: h.to_string(),
                    code: n,
                    stderr,
                }),
                None => Err(SshError::Signaled {
                    node: h.to_string(),
                }),
            },
            async move {
                match child.wait_with_output().await {
                    Ok(o) => o.status.code(),
                    Err(_) => None,
                }
            },
        );

        // arc_sess (our local clone) and the child's internal clone are both
        // dropped after this block — no guard, no put-back needed.
        match tokio::time::timeout(self.command_timeout, pump_fut).await {
            Err(_elapsed) => Err(SshError::Timeout { node: host_owned }),
            Ok(r) => r,
        }
    }

    /// Pipe `stdin` bytes to `command` over the multiplexed session.
    ///
    /// Uses `arc_command` + a writer task (deadlock-prevention: concurrent
    /// stdin write and stdout/stderr drain).  `get_or_connect` returns
    /// `Arc<Session>` with the slot lock already dropped — no guard is held
    /// during command execution.  A per-command timeout (CE-5) applies.
    async fn run_remote_with_stdin(
        &self,
        host: &str,
        user: &str,
        command: &RemoteCmd,
        stdin: &[u8],
    ) -> std::result::Result<SshOutput, SshError> {
        use openssh::Stdio as OStdio;

        let command = command.to_command_string();

        // get_or_connect returns Arc<Session> with the slot lock already dropped.
        let arc_sess = self
            .pool
            .get_or_connect(user, host)
            .await
            .map_err(|e| classify_openssh_error(host, &e))?;

        // Bound concurrent channels per host below sshd's MaxSessions.  Held
        // until the command completes (function return).
        let _channel = self.pool.acquire_channel(user, host).await;

        let stdin_bytes = stdin.to_vec();

        let spawn_result = arc_sess
            .clone()
            .arc_command("sh")
            .arg("-c")
            .arg(command)
            .stdout(OStdio::piped())
            .stderr(OStdio::piped())
            .stdin(OStdio::piped())
            .spawn()
            .await;

        let mut child = match spawn_result {
            Ok(c) => c,
            Err(e) => return Err(classify_openssh_error(host, &e)),
        };

        // Take stdin handle before the writer task runs.
        let mut child_stdin = child.stdin().take().ok_or_else(|| SshError::Spawn {
            node: host.to_string(),
            reason: "failed to open stdin pipe".into(),
        })?;

        // Write stdin on a separate task to prevent the large-write deadlock
        // (same writer-task deadlock-prevention pattern as the buffered path).
        let write_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            child_stdin.write_all(&stdin_bytes).await?;
            child_stdin.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        // CE-5: timeout on the wait-with-output call.
        let wait_result =
            tokio::time::timeout(self.command_timeout, child.wait_with_output()).await;

        if let Ok(Err(e)) = write_task.await {
            tracing::warn!("stdin write to openssh subprocess failed: {e}");
        }

        // arc_sess dropped here — no guard, no put-back needed.

        match wait_result {
            Err(_elapsed) => Err(SshError::Timeout {
                node: host.to_string(),
            }),
            Ok(Err(e)) => Err(SshError::Spawn {
                node: host.to_string(),
                reason: format!("failed to wait for ssh command: {e}"),
            }),
            Ok(Ok(output)) => classify_output(host, output),
        }
    }

    /// Return the ControlMaster socket path for `(user, host)` subprocess reuse.
    ///
    /// Delegates to [`SessionPool::control_socket_for`] so that rsync and git
    /// subprocesses can reuse the pooled multiplexed connection instead of
    /// opening a fresh TCP connection.
    fn control_socket_for(&self, user: &str, host: &str) -> Option<PathBuf> {
        self.pool.control_socket_for(user, host)
    }
}

// NOTE: OpenSshRunner intentionally has NO Drop impl.
//
// The previous `Drop` impl spawned a detached `pool.close_all()` task.  That
// raced with any in-flight SSH commands still using pooled sessions — most
// critically the deploy-lock release (`LockGuard::release`), which must complete
// before the session is torn down.  On the pooled-openssh layer the detached
// close_all could cancel the release SSH command, leaving the lock stranded.
//
// openssh's own `Session::drop` sends an exit to the mux master and cleans up
// the control socket, so explicit close_all is redundant.  Dropping the
// `SessionPool` (via dropping the `Arc<SessionPool>` here) drops all `Session`
// values, which triggers their own cleanup.  No explicit teardown is needed.
//
// `SessionPool::close_all` is kept as a public method for callers that need
// an explicit, ordered teardown (e.g. tests); it is just not called from Drop.

// ---------------------------------------------------------------------------
// shell_quote
// ---------------------------------------------------------------------------

/// Shell-quote `s` for safe inclusion in a shell command string.
///
/// Returns `Err(SshError::Quote)` if `s` cannot be safely quoted (e.g. it
/// contains a null byte).
pub fn shell_quote(s: &str) -> std::result::Result<String, SshError> {
    shlex::try_quote(s)
        .map(|cow| cow.into_owned())
        .map_err(|_| SshError::Quote(format!("cannot quote: {s:?}")))
}

// ---------------------------------------------------------------------------
// MockSshRunner
// ---------------------------------------------------------------------------

/// A canned-response SSH runner for offline unit tests.
///
/// Responses are popped in order from the front of the queue.  If the queue
/// is exhausted a `Command` error is returned (instead of panicking) so that
/// tests remain deterministic even when an unexpected call is made.
///
/// Both `run_remote` and `run_remote_with_stdin` pop from the same queue so
/// tests can set up a single ordered sequence of responses.  Use
/// `recorded_stdin_calls()` to assert on commands that used stdin piping.
///
/// Every recorded command is checked with
/// [`privileges::assert_registered`](crate::privileges::assert_registered):
/// a test that drives a code path emitting an undeclared `sudo` invocation
/// panics, so the registry cannot drift from what the code runs.
pub struct MockSshRunner {
    responses: Mutex<VecDeque<std::result::Result<SshOutput, SshError>>>,
    /// All `run_remote` calls: `(host, user, command)`.
    calls: Mutex<Vec<(String, String, String)>>,
    /// All `run_remote_with_stdin` calls: `(host, user, command, stdin_bytes)`.
    #[allow(clippy::type_complexity)]
    stdin_calls: Mutex<Vec<(String, String, String, Vec<u8>)>>,
}

impl MockSshRunner {
    pub fn new(responses: Vec<std::result::Result<SshOutput, SshError>>) -> Self {
        Self {
            responses: Mutex::new(VecDeque::from(responses)),
            calls: Mutex::new(Vec::new()),
            stdin_calls: Mutex::new(Vec::new()),
        }
    }

    /// Return all recorded `(host, user, command)` tuples in call order
    /// (from `run_remote` only).  `command` is the rendered
    /// [`RemoteCmd`] — exactly the string the remote `sh -c` would receive —
    /// so assertions on exact command strings are unaffected by the builder.
    pub fn recorded_calls(&self) -> Vec<(String, String, String)> {
        self.calls.lock().unwrap().clone()
    }

    /// Return all recorded `(host, user, command, stdin_bytes)` tuples in call
    /// order (from `run_remote_with_stdin` only).
    pub fn recorded_stdin_calls(&self) -> Vec<(String, String, String, Vec<u8>)> {
        self.stdin_calls.lock().unwrap().clone()
    }

    /// Pop one response from the shared queue.
    fn pop_response(&self) -> std::result::Result<SshOutput, SshError> {
        let mut queue = self.responses.lock().unwrap();
        queue.pop_front().unwrap_or_else(|| {
            Err(SshError::Spawn {
                node: "mock".to_string(),
                reason: "MockSshRunner: response queue exhausted".to_string(),
            })
        })
    }
}

#[async_trait::async_trait]
impl SshRunner for MockSshRunner {
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &RemoteCmd,
    ) -> std::result::Result<SshOutput, SshError> {
        crate::privileges::assert_registered(&command.to_command_string());
        self.calls.lock().unwrap().push((
            host.to_string(),
            user.to_string(),
            command.to_command_string(),
        ));

        self.pop_response()
    }

    async fn run_remote_with_stdin(
        &self,
        host: &str,
        user: &str,
        command: &RemoteCmd,
        stdin: &[u8],
    ) -> std::result::Result<SshOutput, SshError> {
        crate::privileges::assert_registered(&command.to_command_string());
        self.stdin_calls.lock().unwrap().push((
            host.to_string(),
            user.to_string(),
            command.to_command_string(),
            stdin.to_vec(),
        ));

        self.pop_response()
    }
}

// ---------------------------------------------------------------------------
// LocalShRunner (tests)
// ---------------------------------------------------------------------------

/// Runs each command under the local `sh -c` and captures it through
/// [`classify_output`], the transport's own capture path — so a test sees
/// exactly the bytes the real transport would hand a parser, line-ending
/// strip included. Unit tests only, against files in a temp directory; it
/// refuses (panics on) any command that runs the elevation program, so a test
/// can never elevate on the machine running it.
#[cfg(test)]
pub(crate) struct LocalShRunner;

#[cfg(test)]
impl LocalShRunner {
    fn run(
        host: &str,
        command: &RemoteCmd,
        stdin: &[u8],
    ) -> std::result::Result<SshOutput, SshError> {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let rendered = command.to_command_string();
        assert!(
            crate::privileges::elevation_invocation(&rendered, 0).is_none(),
            "LocalShRunner would run an elevated command on this machine: {rendered:?}"
        );
        let spawn_err = |e: std::io::Error| SshError::Spawn {
            node: host.to_string(),
            reason: e.to_string(),
        };
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(command.to_command_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(spawn_err)?;
        let mut pipe = child.stdin.take().expect("piped stdin");
        pipe.write_all(stdin).map_err(spawn_err)?;
        drop(pipe);
        classify_output(host, child.wait_with_output().map_err(spawn_err)?)
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl SshRunner for LocalShRunner {
    async fn run_remote(
        &self,
        host: &str,
        _user: &str,
        command: &RemoteCmd,
    ) -> std::result::Result<SshOutput, SshError> {
        Self::run(host, command, &[])
    }

    async fn run_remote_with_stdin(
        &self,
        host: &str,
        _user: &str,
        command: &RemoteCmd,
        stdin: &[u8],
    ) -> std::result::Result<SshOutput, SshError> {
        Self::run(host, command, stdin)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::process::Stdio;
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    /// A one-token command, for tests that only care about the recorded text.
    fn cmd(program: &str) -> RemoteCmd {
        RemoteCmd::new(program).expect("test program must be quotable")
    }

    /// `echo <word>`, for tests that assert on the rendered command string.
    fn echo(word: &str) -> RemoteCmd {
        cmd("echo").arg(word).expect("test arg must be quotable")
    }

    // --- connection failures keep their cause ---

    /// Stands in for `openssh::Error::Connect`: short outer text, real cause in
    /// `source()` (openssh errors cannot be built offline).
    #[derive(Debug)]
    struct Outer(std::io::Error);

    impl std::fmt::Display for Outer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("failed to connect to the remote host")
        }
    }

    impl std::error::Error for Outer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn connection_error_keeps_the_underlying_cause() {
        let outer = Outer(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "ssh: Could not resolve hostname charlie: Name or service not known",
        ));
        let e = connection_error("charlie", &outer);
        match &e {
            SshError::Connection { node, message, .. } => {
                assert_eq!(node, "charlie");
                assert_eq!(message, "failed to connect to the remote host");
            }
            other => panic!("expected Connection; got: {other:?}"),
        }
        let shown = error_chain(&e);
        assert!(
            shown.contains("Could not resolve hostname charlie"),
            "{shown}"
        );
        // The io::Error's kind survives, so a caller need not grep the text.
        use std::error::Error as _;
        let kind = e
            .source()
            .and_then(|s| s.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind);
        assert_eq!(kind, Some(std::io::ErrorKind::ConnectionAborted));
    }

    // --- SshOpts defaults ---

    #[test]
    fn ssh_opts_default_leaves_known_hosts_unpinned() {
        // Default must not pin a path: ssh_pool only calls
        // user_known_hosts_file when this is Some, so None preserves
        // OpenSSH's own ~/.ssh/known_hosts resolution.
        assert!(SshOpts::default().known_hosts_file.is_none());
    }

    // --- shell_quote ---

    #[test]
    fn shell_quote_string_with_space() {
        let result = shell_quote("a b").expect("should succeed");
        assert_eq!(result, "'a b'");
    }

    #[test]
    fn shell_quote_plain_string() {
        let result = shell_quote("plain").expect("should succeed");
        assert_eq!(result, "plain");
    }

    #[test]
    fn shell_quote_null_byte_returns_err() {
        let result = shell_quote("value\0null");
        assert!(
            result.is_err(),
            "null byte must produce Err; got: {result:?}"
        );
    }

    // §5.3 shell_quote exhaustiveness (proptest bash round-trip)
    //
    // For any String containing no null byte, shell_quote must produce a value
    // that is safe in a single-quoted bash context: bash must print back exactly
    // the original string.
    //
    // This test FAILS if shell_quote ever produces output that bash interprets
    // differently from the original string — for example if an embedded single
    // quote is not escaped, or if a special character leaks outside the quoting.

    #[cfg(test)]
    mod prop_shell_quote {
        use proptest::prelude::*;

        use super::super::shell_quote;

        // Strategy: arbitrary String with no null byte.
        // We use a regex that covers printable ASCII + some Unicode ranges.
        // Excluding \x00 (null) since shell_quote rejects it by design.
        fn no_null_string() -> impl Strategy<Value = String> {
            // Generate arbitrary strings from full Unicode minus null byte.
            any::<String>().prop_filter("no null byte", |s| !s.contains('\0'))
        }

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                cases: 256,
                ..Default::default()
            })]

            #[test]
            fn shell_quote_bash_roundtrip(s in no_null_string()) {
                let quoted = shell_quote(&s).expect("shell_quote must succeed for non-null strings");

                // Run bash and ask it to printf %s the quoted value.
                // bash -c 'printf %s <quoted>' must output exactly s.
                let script = format!("printf %s {quoted}");
                let output = std::process::Command::new("bash")
                    .arg("-c")
                    .arg(&script)
                    .output()
                    .expect("bash must be available");

                let got = String::from_utf8_lossy(&output.stdout);
                prop_assert!(
                    got.as_ref() == s.as_str(),
                    "bash round-trip failed: s={:?} quoted={:?} bash_output={:?}",
                    s,
                    quoted,
                    got
                );
            }
        }
    }

    // --- MockSshRunner ---

    #[tokio::test]
    async fn mock_pops_responses_in_order() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("first")),
            Ok(SshOutput::ok("second")),
            Err(SshError::RemoteExit {
                node: "h".into(),
                code: 1,
                stderr: "bad".into(),
            }),
        ]);

        let r1 = mock.run_remote("h", "u", &cmd("cmd1")).await.unwrap();
        assert_eq!(r1.stdout, "first");

        let r2 = mock.run_remote("h", "u", &cmd("cmd2")).await.unwrap();
        assert_eq!(r2.stdout, "second");

        let r3 = mock.run_remote("h", "u", &cmd("cmd3")).await;
        assert!(r3.is_err());
    }

    #[tokio::test]
    async fn mock_records_calls() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok("ok")), Ok(SshOutput::ok("ok"))]);

        mock.run_remote("host1", "alice", &echo("1")).await.unwrap();
        mock.run_remote("host2", "bob", &echo("2")).await.unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], ("host1".into(), "alice".into(), "echo 1".into()));
        assert_eq!(calls[1], ("host2".into(), "bob".into(), "echo 2".into()));
    }

    /// `recorded_calls` reports the command exactly as the remote `sh -c`
    /// would receive it, so tests that assert on command strings are
    /// unaffected by the builder sitting in front of the transport.
    #[tokio::test]
    async fn mock_records_the_rendered_command_string() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);

        let command = crate::fs::btrfs::BTRFS_SUBVOLUME_DELETE
            .cmd()
            .arg("/data/my app.old")
            .unwrap();
        mock.run_remote("host", "deploy", &command).await.unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(
            calls[0].2, "sudo btrfs subvolume delete '/data/my app.old'",
            "recorded command must be the rendered RemoteCmd"
        );
    }

    /// A hostile value cannot escape its operand position: the metacharacters
    /// land inside one quoted token instead of becoming shell syntax.
    #[tokio::test]
    async fn mock_records_a_hostile_value_as_one_quoted_token() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);

        let command = RemoteCmd::new("cat").unwrap().arg(".; rm -rf /").unwrap();
        mock.run_remote("host", "deploy", &command).await.unwrap();

        assert_eq!(mock.recorded_calls()[0].2, "cat '.; rm -rf /'");
    }

    #[tokio::test]
    async fn mock_exhausted_returns_command_error() {
        let mock = MockSshRunner::new(vec![]);
        let result = mock.run_remote("h", "u", &cmd("cmd")).await;
        assert!(
            result.is_err(),
            "exhausted mock must return Err; got: {result:?}"
        );
        match result.unwrap_err() {
            SshError::Spawn { .. } => {}
            other => panic!("expected Spawn error; got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn mock_via_trait_object() {
        // Verify the trait can be used as a dyn reference (object safety).
        let mock: Box<dyn SshRunner> = Box::new(MockSshRunner::new(vec![Ok(SshOutput::ok("hi"))]));
        let out = mock.run_remote("host", "user", &echo("hi")).await.unwrap();
        assert_eq!(out.stdout, "hi");
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn ssh_output_ok_helper() {
        let o = SshOutput::ok("hello");
        assert_eq!(o.stdout, "hello");
        assert_eq!(o.stderr, "");
        assert_eq!(o.exit_code, 0);
    }

    // -----------------------------------------------------------------------
    // Streaming — default impl (MockSshRunner replay)
    // -----------------------------------------------------------------------

    /// The default `run_remote_streaming` replays stdout lines then stderr
    /// lines in order and returns the correct `SshOutput`.
    #[tokio::test]
    async fn streaming_mock_replay_yields_lines_in_order() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: "line1\nline2\nline3".to_string(),
            stderr: "err1\nerr2".to_string(),
            exit_code: 0,
        })]);

        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let out = mock
            .run_remote_streaming("h", "u", &cmd("cmd"), tx)
            .await
            .expect("should succeed");

        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, "line1\nline2\nline3");
        assert_eq!(out.stderr, "err1\nerr2");

        // Collect all streamed lines.
        rx.close();
        let mut lines = Vec::new();
        while let Some(l) = rx.recv().await {
            lines.push(l);
        }

        assert_eq!(
            lines,
            vec![
                SshLine::Stdout("line1".to_string()),
                SshLine::Stdout("line2".to_string()),
                SshLine::Stdout("line3".to_string()),
                SshLine::Stderr("err1".to_string()),
                SshLine::Stderr("err2".to_string()),
            ]
        );
    }

    // -----------------------------------------------------------------------
    // Streaming — pump_child (real subprocess, no network)
    // -----------------------------------------------------------------------

    /// Spawn a real `sh` child and wrap it in pump_child for offline testing.
    async fn spawn_sh(script: &str) -> (tokio::process::Child, String) {
        let child = tokio::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("sh not available");
        (child, "localhost".to_string())
    }

    /// Happy path: stdout + stderr lines in per-stream order, exit 0.
    #[tokio::test]
    async fn pump_child_happy_path() {
        let (child, host) = spawn_sh("printf 'l1\\nl2\\n'; printf 'e1\\ne2\\n' 1>&2; exit 0").await;

        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let result = timeout(Duration::from_secs(5), pump_child(child, &host, tx))
            .await
            .expect("timed out")
            .expect("should succeed");

        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, "l1\nl2");
        assert_eq!(result.stderr, "e1\ne2");

        rx.close();
        let mut stdout_lines = Vec::new();
        let mut stderr_lines = Vec::new();
        while let Some(l) = rx.recv().await {
            match l {
                SshLine::Stdout(s) => stdout_lines.push(s),
                SshLine::Stderr(s) => stderr_lines.push(s),
            }
        }
        // Per-stream ordering must be preserved.
        assert_eq!(stdout_lines, vec!["l1", "l2"]);
        assert_eq!(stderr_lines, vec!["e1", "e2"]);
    }

    /// A line with no trailing newline must still be yielded.
    #[tokio::test]
    async fn pump_child_last_line_without_newline() {
        let (child, host) = spawn_sh("printf 'no-newline'").await;

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let result = timeout(Duration::from_secs(5), pump_child(child, &host, tx))
            .await
            .expect("timed out")
            .expect("should succeed");

        assert_eq!(result.stdout, "no-newline");

        rx.close();
        let lines: Vec<_> = {
            let mut v = Vec::new();
            while let Some(l) = rx.recv().await {
                v.push(l);
            }
            v
        };
        assert_eq!(lines, vec![SshLine::Stdout("no-newline".to_string())]);
    }

    /// The streaming path must not over-trim either: it accumulates the raw
    /// stream and applies the same single-line-ending strip as
    /// `classify_output`.  Regression for the transport-layer trailing-space
    /// cut, which `pump_streams` reproduced via its own `.trim_end()`.
    #[tokio::test]
    async fn pump_child_preserves_trailing_whitespace() {
        let (child, host) =
            spawn_sh("printf 'mountpoint\\t/testpool/spaced mount \\n'; printf 'err  \\n' 1>&2")
                .await;

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let result = timeout(Duration::from_secs(5), pump_child(child, &host, tx))
            .await
            .expect("timed out")
            .expect("should succeed");

        assert_eq!(
            result.stdout, "mountpoint\t/testpool/spaced mount ",
            "streaming accumulation must keep the trailing space"
        );
        assert_eq!(result.stdout.as_bytes().last(), Some(&0x20));
        assert_eq!(result.stderr, "err  ");

        rx.close();
        while rx.recv().await.is_some() {}
    }

    /// Streaming and buffered paths must produce byte-identical `stdout` for
    /// the same raw bytes — including trailing blank lines and CRLF.
    #[tokio::test]
    async fn pump_child_matches_classify_output_byte_for_byte() {
        for (script, raw) in [
            ("printf 'a \\n\\n'", "a \n\n"),
            ("printf 'a\\r\\n'", "a\r\n"),
            ("printf 'a\\tb\\t\\n'", "a\tb\t\n"),
            ("printf ''", ""),
            ("printf '\\n'", "\n"),
            ("printf 'a\\r\\n\\r\\n'", "a\r\n\r\n"),
        ] {
            let (child, host) = spawn_sh(script).await;
            let (tx, mut rx) = tokio::sync::mpsc::channel(16);
            let streamed = timeout(Duration::from_secs(5), pump_child(child, &host, tx))
                .await
                .expect("timed out")
                .expect("should succeed");
            rx.close();
            while rx.recv().await.is_some() {}

            let buffered = classify_output("localhost", make_output(Some(0), raw, ""))
                .expect("exit 0 must be Ok");

            assert_eq!(
                streamed.stdout, buffered.stdout,
                "streaming/buffered divergence for {script:?}"
            );
        }
    }

    /// Non-zero exit code → `SshError::RemoteExit` with correct `code`.
    #[tokio::test]
    async fn pump_child_nonzero_exit_is_remote_exit_error() {
        let (child, host) = spawn_sh("printf 'out\\n'; printf 'err\\n' 1>&2; exit 3").await;

        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let result = timeout(Duration::from_secs(5), pump_child(child, &host, tx))
            .await
            .expect("timed out");

        match result {
            Err(SshError::RemoteExit { code, .. }) => assert_eq!(code, 3),
            other => panic!("expected RemoteExit(3); got: {other:?}"),
        }
    }

    /// Exit 255 → `SshError::RemoteExit { code: 255 }` — NOT Connection.
    ///
    /// With native-mux, transport failures surface as `openssh::Error` before
    /// any exit code.  Exit code 255 is therefore unambiguously a remote
    /// process that exited with status 255.  pump_child uses the same
    /// classify_output semantics.
    #[tokio::test]
    async fn pump_child_exit_255_is_remote_exit_not_connection() {
        let (child, host) = spawn_sh("exit 255").await;

        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let result = timeout(Duration::from_secs(5), pump_child(child, &host, tx))
            .await
            .expect("timed out");

        match result {
            Err(SshError::RemoteExit { code, node, .. }) => {
                assert_eq!(code, 255, "exit 255 must map to RemoteExit(255)");
                assert_eq!(node, host);
            }
            Err(SshError::Connection { .. }) => {
                panic!(
                    "exit 255 must NOT map to Connection — no 255→Connection heuristic in native-mux"
                )
            }
            other => panic!("expected RemoteExit(255); got: {other:?}"),
        }
    }

    /// Dropping the receiver must NOT abort the command: pump_child must drain
    /// to completion and return the real exit status.
    #[tokio::test]
    async fn pump_child_receiver_dropped_drains_to_completion() {
        let (child, host) = spawn_sh("printf 'x\\n'; exit 7").await;

        // Drop the receiver immediately.
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);

        let result = timeout(Duration::from_secs(5), pump_child(child, &host, tx))
            .await
            .expect("timed out (child hung after receiver drop)");

        match result {
            Err(SshError::RemoteExit { code, .. }) => {
                assert_eq!(code, 7, "expected code 7 from real exit");
            }
            other => panic!("expected RemoteExit(7); got: {other:?}"),
        }
    }

    /// Large interleaved output must not deadlock.
    #[tokio::test]
    async fn pump_child_large_interleaved_no_deadlock() {
        // 200 lines to stdout, 200 lines to stderr — both pipes must drain
        // concurrently or the child will stall waiting for a reader.
        let script = r#"
            for i in $(seq 1 200); do
                echo "stdout-$i"
                echo "stderr-$i" 1>&2
            done
        "#;
        let (child, host) = spawn_sh(script).await;

        let (tx, mut rx) = tokio::sync::mpsc::channel(512);
        let result = timeout(Duration::from_secs(10), pump_child(child, &host, tx))
            .await
            .expect("timed out — likely deadlock in sequential pipe reads")
            .expect("should succeed");

        assert_eq!(result.exit_code, 0);

        rx.close();
        let mut out_count = 0usize;
        let mut err_count = 0usize;
        while let Some(l) = rx.recv().await {
            match l {
                SshLine::Stdout(_) => out_count += 1,
                SshLine::Stderr(_) => err_count += 1,
            }
        }
        assert_eq!(out_count, 200, "expected 200 stdout lines; got {out_count}");
        assert_eq!(err_count, 200, "expected 200 stderr lines; got {err_count}");
    }

    /// Non-UTF-8 bytes must not kill the stream — lossy decoding survives.
    #[tokio::test]
    async fn pump_child_non_utf8_survives() {
        // \xff\xff are invalid UTF-8; the stream must continue and exit 0.
        let (child, host) = spawn_sh(r#"printf '\xff\xffbad\n good\n'"#).await;

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let result = timeout(Duration::from_secs(5), pump_child(child, &host, tx))
            .await
            .expect("timed out")
            .expect("non-UTF-8 must not abort the stream");

        assert_eq!(result.exit_code, 0);

        rx.close();
        let lines: Vec<_> = {
            let mut v = Vec::new();
            while let Some(l) = rx.recv().await {
                if let SshLine::Stdout(s) = l {
                    v.push(s);
                }
            }
            v
        };
        // At least two lines must have been yielded.
        assert_eq!(lines.len(), 2, "expected 2 lines; got: {lines:?}");
        // The second line must be the clean ASCII one.
        assert_eq!(lines[1], " good");
    }

    /// Backpressure: a slow consumer with a capacity-1 channel must receive
    /// ALL lines in order.  With the old `try_send` code the first `Full` error
    /// would have permanently latched `sending=false` and dropped all subsequent
    /// lines.  The fixed `send().await` version blocks until the consumer makes
    /// room, so no lines are lost.
    ///
    /// A 5 ms sleep between each `recv()` keeps the channel full most of the
    /// time, exercising the wait path on every iteration.
    #[tokio::test]
    async fn pump_child_backpressure_no_lines_dropped() {
        const N: usize = 30;
        let script = "for i in $(seq 1 30); do echo \"line$i\"; done";
        let (child, host) = spawn_sh(script).await;

        // Tiny channel: capacity 1 forces backpressure on every line.
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);

        // Run pump_child in a separate task so the slow consumer (below) can
        // run concurrently.
        let pump_handle = tokio::spawn(async move { pump_child(child, &host, tx).await });

        // Slow consumer: collect all lines, sleeping between each recv to keep
        // the channel saturated and force the sender to await repeatedly.
        let consumer_handle = tokio::spawn(async move {
            let mut lines = Vec::new();
            while let Some(l) = rx.recv().await {
                lines.push(l);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            lines
        });

        // Both must complete within a generous timeout.
        let (pump_result, lines) = timeout(Duration::from_secs(10), async {
            let r = pump_handle.await.expect("pump task panicked");
            let l = consumer_handle.await.expect("consumer task panicked");
            (r, l)
        })
        .await
        .expect("timed out — backpressure likely caused a hang or lines were dropped");

        // pump_child must succeed with exit code 0.
        let out = pump_result.expect("pump_child returned an error");
        assert_eq!(
            out.exit_code, 0,
            "expected exit 0; got: {:?}",
            out.exit_code
        );

        // All N stdout lines must have arrived, in order, with no drops.
        let stdout_lines: Vec<String> = lines
            .into_iter()
            .filter_map(|l| {
                if let SshLine::Stdout(s) = l {
                    Some(s)
                } else {
                    None
                }
            })
            .collect();

        assert_eq!(
            stdout_lines.len(),
            N,
            "expected {N} stdout lines; got {} — lines dropped under backpressure: {stdout_lines:?}",
            stdout_lines.len()
        );

        for (i, line) in stdout_lines.iter().enumerate() {
            let expected = format!("line{}", i + 1);
            assert_eq!(
                line, &expected,
                "line {i} out of order or wrong: got {line:?}, expected {expected:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // classify_output — the 255-disambiguation unit tests (Step 5)
    // -----------------------------------------------------------------------
    //
    // These tests are the primary offline proof that the native-mux backend
    // correctly distinguishes a remote process exiting 255 from a connection
    // failure.  The openssh crate surfaces transport errors as openssh::Error
    // (classified by classify_openssh_error, validated by CI VM) rather than
    // as exit codes, so exit code 255 in classify_output is always a genuine
    // remote exit — never a connection failure.

    fn make_output(code: Option<i32>, stdout: &str, stderr: &str) -> std::process::Output {
        use std::os::unix::process::ExitStatusExt;
        let status = match code {
            Some(n) => std::process::ExitStatus::from_raw(n << 8),
            None => std::process::ExitStatus::from_raw(0x0b00), // signal 11 (SIGSEGV), no exit code
        };
        std::process::Output {
            status,
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    /// Exit 0 → `Ok(SshOutput)` with correct fields.
    #[test]
    fn classify_output_exit_0_is_ok() {
        let out = make_output(Some(0), "hello\n", "");
        let result = classify_output("myhost", out);
        let ssh_out = result.expect("exit 0 must be Ok");
        assert_eq!(ssh_out.exit_code, 0);
        assert_eq!(ssh_out.stdout, "hello");
        assert_eq!(ssh_out.stderr, "");
    }

    /// Exit 1 → `SshError::RemoteExit { code: 1 }`.
    #[test]
    fn classify_output_nonzero_exit_is_remote_exit() {
        let out = make_output(Some(1), "", "fail\n");
        let result = classify_output("myhost", out);
        match result {
            Err(SshError::RemoteExit { node, code, stderr }) => {
                assert_eq!(node, "myhost");
                assert_eq!(code, 1);
                assert_eq!(stderr, "fail");
            }
            other => panic!("expected RemoteExit(1); got: {other:?}"),
        }
    }

    /// Exit 255 → `SshError::RemoteExit { code: 255 }` — NOT Connection.
    ///
    /// This is the central 255-disambiguation assertion.  With native-mux,
    /// transport failures are signalled as `openssh::Error` variants (handled
    /// by `classify_openssh_error`), so a 255 exit code here is unambiguously
    /// a remote process that exited with status 255.
    #[test]
    fn classify_output_exit_255_is_remote_exit_not_connection() {
        let out = make_output(Some(255), "", "");
        let result = classify_output("myhost", out);
        match result {
            Err(SshError::RemoteExit { code, node, .. }) => {
                assert_eq!(
                    code, 255,
                    "exit 255 must map to RemoteExit(255), not Connection"
                );
                assert_eq!(node, "myhost");
            }
            Err(SshError::Connection { .. }) => {
                panic!("exit 255 must NOT map to Connection in the openssh backend")
            }
            other => panic!("expected RemoteExit(255); got: {other:?}"),
        }
    }

    /// Exit `None` (signal, no status) → `SshError::Signaled`.
    #[test]
    fn classify_output_none_exit_is_signaled() {
        // Build an output where status.code() returns None.
        // On Unix, a process killed by a signal has no exit code.
        // ExitStatus::from_raw with a signal value (low byte set) gives code() == None.
        use std::os::unix::process::ExitStatusExt;
        let status = std::process::ExitStatus::from_raw(9); // killed by SIGKILL, no exit code
        let out = std::process::Output {
            status,
            stdout: vec![],
            stderr: vec![],
        };
        // Verify our assumption: status.code() should be None for a signal.
        // (from_raw(9) = signal 9, not a normal exit — code() returns None)
        if out.status.code().is_some() {
            // If the platform doesn't give us None here, skip the assertion
            // (the test would be testing the wrong thing).  This branch should
            // not be reached on Linux.
            eprintln!("WARN: ExitStatus::from_raw(9).code() returned Some — skipping None test");
            return;
        }
        let result = classify_output("myhost", out);
        match result {
            Err(SshError::Signaled { node }) => {
                assert_eq!(node, "myhost");
            }
            other => panic!("expected Signaled; got: {other:?}"),
        }
    }

    /// Arbitrary non-zero codes (42, 127, 1) all map to `RemoteExit`.
    #[test]
    fn classify_output_various_nonzero_codes_are_remote_exit() {
        for code in [1, 2, 42, 127, 128, 254, 255] {
            let out = make_output(Some(code), "", "stderr msg\n");
            let result = classify_output("host", out);
            match result {
                Err(SshError::RemoteExit {
                    code: got_code,
                    node,
                    ..
                }) => {
                    assert_eq!(
                        got_code, code,
                        "code {code} should map to RemoteExit({code})"
                    );
                    assert_eq!(node, "host");
                }
                other => panic!("code {code}: expected RemoteExit; got: {other:?}"),
            }
        }
    }

    // -----------------------------------------------------------------------
    // classify_output — trailing-whitespace preservation
    // -----------------------------------------------------------------------
    //
    // `classify_output` runs at the transport layer, underneath every parser in
    // the workspace.  It used to call `.trim_end()`, which removed *all*
    // trailing whitespace from every remote command's output.  That destroyed
    // data no downstream parser could recover: a ZFS `mountpoint` of
    // `/testpool/spaced mount ` (trailing space preserved by ZFS itself) came
    // back as `/testpool/spaced mount`.  It must now strip exactly one trailing
    // line ending and nothing more.

    /// The line ending goes; a trailing space does not.
    ///
    /// This is the exact byte sequence the VM suite observed for
    /// `zfs get -Hp -o property,value mountpoint testpool/spacedmount`.
    #[test]
    fn classify_output_preserves_trailing_space_strips_line_ending() {
        let raw = "mountpoint\t/testpool/spaced mount \n";
        let out = make_output(Some(0), raw, "");
        let ssh_out = classify_output("h", out).expect("exit 0 must be Ok");

        assert_eq!(
            ssh_out.stdout, "mountpoint\t/testpool/spaced mount ",
            "the trailing space is ZFS data and must survive the transport"
        );
        let bytes = ssh_out.stdout.as_bytes();
        assert_eq!(
            bytes.last(),
            Some(&0x20),
            "last byte must still be 0x20 (space); got {:02x?}",
            &bytes[bytes.len().saturating_sub(6)..]
        );
        assert!(
            !ssh_out.stdout.ends_with('\n'),
            "the trailing newline must still be stripped"
        );
    }

    /// A `\r\n` pair is stripped as a unit — no stray `\r` left behind.
    #[test]
    fn classify_output_strips_crlf_as_a_unit() {
        let out = make_output(Some(0), "value \r\n", "");
        let ssh_out = classify_output("h", out).expect("exit 0 must be Ok");
        assert_eq!(
            ssh_out.stdout, "value ",
            "\\r\\n must go together, leaving the trailing space"
        );
    }

    /// A bare trailing `\r` with no `\n` is data, not a line ending.
    #[test]
    fn classify_output_keeps_lone_trailing_cr() {
        let out = make_output(Some(0), "value\r", "");
        let ssh_out = classify_output("h", out).expect("exit 0 must be Ok");
        assert_eq!(ssh_out.stdout, "value\r");
    }

    /// A trailing tab survives.
    #[test]
    fn classify_output_preserves_trailing_tab() {
        let out = make_output(Some(0), "a\tb\t\n", "");
        let ssh_out = classify_output("h", out).expect("exit 0 must be Ok");
        assert_eq!(ssh_out.stdout, "a\tb\t");
        assert_eq!(ssh_out.stdout.as_bytes().last(), Some(&0x09));
    }

    /// Only ONE line ending is removed: genuine trailing blank lines survive.
    #[test]
    fn classify_output_preserves_trailing_blank_lines() {
        let out = make_output(Some(0), "output\n\n", "");
        let ssh_out = classify_output("h", out).expect("exit 0 must be Ok");
        assert_eq!(
            ssh_out.stdout, "output\n",
            "only the final newline is an artifact; the blank line is output"
        );
    }

    /// Genuinely empty output stays empty (and does not panic on the strip).
    #[test]
    fn classify_output_empty_output_stays_empty() {
        let out = make_output(Some(0), "", "");
        let ssh_out = classify_output("h", out).expect("exit 0 must be Ok");
        assert_eq!(ssh_out.stdout, "");
        assert_eq!(ssh_out.stderr, "");
    }

    /// A lone newline — a command that printed nothing but a line ending —
    /// collapses to empty, so `is_empty()` callers are unaffected.
    #[test]
    fn classify_output_lone_newline_becomes_empty() {
        let out = make_output(Some(0), "\n", "");
        let ssh_out = classify_output("h", out).expect("exit 0 must be Ok");
        assert_eq!(ssh_out.stdout, "");
    }

    /// stderr gets identical treatment to stdout: the line ending goes, the
    /// whitespace before it stays.  stderr is carried verbatim into
    /// `SshError::RemoteExit` and renderers `.trim()` it themselves.
    #[test]
    fn classify_output_stderr_gets_identical_treatment() {
        let out = make_output(Some(0), "", "  warning:  \n");
        let ssh_out = classify_output("h", out).expect("exit 0 must be Ok");
        assert_eq!(ssh_out.stderr, "  warning:  ");

        let err_out = make_output(Some(1), "", "boom  \n");
        match classify_output("h", err_out) {
            Err(SshError::RemoteExit { stderr, .. }) => assert_eq!(stderr, "boom  "),
            other => panic!("expected RemoteExit; got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // pump_stream — I/O error propagation (regression for the "silent EOF"
    // finding: a read Err must not be treated as EOF and return partial output)
    // -----------------------------------------------------------------------

    /// A minimal `AsyncRead` that yields some bytes then returns a hard I/O error.
    ///
    /// Used to exercise the `Err(_)` arm in `pump_stream` without spawning a
    /// real subprocess.
    struct ErrorAfterBytes {
        /// Bytes still to emit before the error fires.
        remaining: &'static [u8],
        /// Whether the error has already been fired (subsequent reads return EOF
        /// so the BufReader terminates cleanly after propagation).
        errored: bool,
    }

    impl ErrorAfterBytes {
        fn new(data: &'static [u8]) -> Self {
            Self {
                remaining: data,
                errored: false,
            }
        }
    }

    impl tokio::io::AsyncRead for ErrorAfterBytes {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.errored {
                // After the error, act as EOF so BufReader doesn't spin.
                return std::task::Poll::Ready(Ok(()));
            }
            if self.remaining.is_empty() {
                // All data written: now fire the I/O error.
                self.errored = true;
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "injected pipe error",
                )));
            }
            // Write as many bytes as the buffer can take.
            let n = self.remaining.len().min(buf.remaining());
            buf.put_slice(&self.remaining[..n]);
            self.remaining = &self.remaining[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// `pump_stream` must return `Err` (not `Ok` with partial output) when the
    /// underlying reader yields an I/O error after emitting some bytes.
    #[tokio::test]
    async fn pump_stream_io_error_propagates_not_silent_eof() {
        // The reader will emit "partial line\n" then return BrokenPipe.
        let reader = ErrorAfterBytes::new(b"partial line\n");
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut sending = true;

        let result = pump_stream(reader, "testhost", &tx, SshLine::Stdout, &mut sending).await;

        assert!(
            result.is_err(),
            "pump_stream must return Err on a pipe I/O error, not Ok with partial output; got: {result:?}"
        );
        match result.unwrap_err() {
            SshError::Spawn { node, reason } => {
                assert_eq!(node, "testhost");
                assert!(
                    reason.contains("pipe read error"),
                    "reason should mention pipe read error; got: {reason:?}"
                );
            }
            other => panic!("expected Spawn error from I/O failure; got: {other:?}"),
        }
    }

    /// A clean EOF (`Ok(0)`) must still return `Ok` — the fix must not break
    /// the normal success path.
    #[tokio::test]
    async fn pump_stream_clean_eof_returns_ok() {
        // Use tokio::io::duplex to create an in-process pipe.  Writing all
        // bytes then dropping the writer gives a clean EOF on the read side.
        let (mut writer, async_reader) = tokio::io::duplex(128);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            writer.write_all(b"line1\nline2\n").await.ok();
            // writer drop closes the read side
        });

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut sending = true;

        let result =
            pump_stream(async_reader, "testhost", &tx, SshLine::Stdout, &mut sending).await;

        assert!(
            result.is_ok(),
            "pump_stream must return Ok on clean EOF; got: {result:?}"
        );
        // `pump_stream` accumulates the raw stream verbatim, line endings
        // included; the single trailing-line-ending strip happens once in
        // `pump_streams`, so it matches `classify_output` exactly.
        assert_eq!(result.unwrap(), "line1\nline2\n");

        rx.close();
        let mut lines = Vec::new();
        while let Some(l) = rx.recv().await {
            lines.push(l);
        }
        assert_eq!(
            lines,
            vec![
                SshLine::Stdout("line1".to_string()),
                SshLine::Stdout("line2".to_string()),
            ]
        );
    }

    // -----------------------------------------------------------------------
    // classify_openssh_error — documented as CI-validated, not unit-tested
    // -----------------------------------------------------------------------
    //
    // `openssh::Error` variants have private constructors and are
    // `#[non_exhaustive]`, making them impossible to construct in unit tests
    // without a live SSH connection.  The classify_openssh_error function is
    // therefore validated exclusively by the CI VM integration job
    // (real charlie node) rather than offline unit tests.
}
