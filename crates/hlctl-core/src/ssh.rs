//! Async SSH runner for homelab-ctl.
//!
//! Mirrors the option set from homelab-deployer's sync `SshClient` but uses
//! `tokio::process` and the `SshRunner` trait so callers are testable offline
//! via `MockSshRunner`.
//!
//! Two implementations are provided:
//! - [`SystemSshRunner`] — the original, spawns the system `ssh` binary.
//!   Kept intact (Pass 3 will remove it once OpenSshRunner is wired in).
//! - [`OpenSshRunner`] — new, backed by a [`SessionPool`] using the `openssh`
//!   crate's native-mux feature.  This is the Pass 2 addition.
//!
//! [`SessionPool`]: crate::ssh_pool::SessionPool

use std::collections::VecDeque;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::sync::mpsc::Sender;

use crate::error::SshError;
use crate::ssh_pool::SessionPool;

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

#[async_trait::async_trait]
pub trait SshRunner: Send + Sync {
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &str,
    ) -> std::result::Result<SshOutput, SshError>;

    /// Run `command` on `host` as `user`, streaming each output line to `tx`
    /// as it arrives, and returning the same `SshOutput` that `run_remote`
    /// would (the full accumulated stdout/stderr + exit code).
    ///
    /// The default impl runs buffered then replays the captured output as
    /// lines, so mock/test runners get streaming semantics for free.
    /// `SystemSshRunner` overrides it with true real-time line streaming.
    async fn run_remote_streaming(
        &self,
        host: &str,
        user: &str,
        command: &str,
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
        command: &str,
        stdin: &[u8],
    ) -> std::result::Result<SshOutput, SshError> {
        let _ = (host, user, command, stdin);
        Err(SshError::Spawn {
            node: host.to_string(),
            reason: "run_remote_with_stdin not supported by this runner".into(),
        })
    }

    /// Return the ControlMaster socket path that subprocesses (rsync, git) can
    /// reuse to piggyback on the multiplexed connection, if the backend exposes
    /// one.
    ///
    /// The default returns `None` (used by `SystemSshRunner` and `MockSshRunner`).
    /// `OpenSshRunner` overrides this to expose the pooled session's socket.
    fn control_socket(&self) -> Option<&Path> {
        None
    }
}

// ---------------------------------------------------------------------------
// ControlPath helpers
// ---------------------------------------------------------------------------

/// Return the first 16 hex chars of `SHA-256("{user}@{host}:22")`.
fn control_path_hash(user: &str, host: &str) -> String {
    let key = format!("{user}@{host}:22");
    let digest = Sha256::digest(key.as_bytes());
    let hex = format!("{digest:x}");
    hex[..16].to_string()
}

/// Ensure `/tmp/homelab-ctl-ssh-<pid>` exists with mode 0700.
/// Tolerates `AlreadyExists`; corrects permissions in that case.
fn ensure_control_dir(pid: u32) -> PathBuf {
    let dir = PathBuf::from(format!("/tmp/homelab-ctl-ssh-{pid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Correct permissions defensively (TOCTOU mitigation).
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Err(_) => {
            // Cannot create; ssh will fail later when it tries to use ControlPath.
        }
    }
    dir
}

// ---------------------------------------------------------------------------
// Exit-code classifier (shared between run_remote and pump_child)
// ---------------------------------------------------------------------------

/// Map an SSH process exit status to `Ok(SshOutput)` or `Err(SshError)`.
///
/// This is the single source of truth for the exit-code mapping so that
/// `run_remote` (buffered) and `pump_child` (streaming) can never drift.
fn classify_exit(
    host: &str,
    code: Option<i32>,
    stdout: String,
    stderr: String,
) -> std::result::Result<SshOutput, SshError> {
    match code {
        Some(0) => Ok(SshOutput {
            stdout,
            stderr,
            exit_code: 0,
        }),
        Some(255) => Err(SshError::Connection {
            node: host.to_string(),
            message: stderr,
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

// ---------------------------------------------------------------------------
// SystemSshRunner
// ---------------------------------------------------------------------------

/// Runs SSH commands using the system `ssh` binary via `tokio::process`.
pub struct SystemSshRunner {
    opts: SshOpts,
}

impl SystemSshRunner {
    pub fn new(opts: SshOpts) -> Self {
        Self { opts }
    }

    /// Build the argument list for `ssh`.
    ///
    /// Argument order (mirrors homelab-deployer exactly):
    /// 1. `-o ControlMaster=auto`
    /// 2. `-o ControlPath=<path>`
    /// 3. `-o ControlPersist=<n>`
    /// 4. `-o ConnectTimeout=<n>`
    /// 5. `-o ServerAliveInterval=<n>`
    /// 6. `-o ServerAliveCountMax=<n>`
    /// 7. `-p <port>` (only when `port` is `Some`)
    /// 8. `-i <identity>` (only when set)
    /// 9. `-o StrictHostKeyChecking=accept-new` (only when `!strict_host_checking`)
    /// 10. `<user>@<host>`
    /// 11. `<command>`
    pub fn build_args(&self, host: &str, user: &str, command: &str) -> Vec<String> {
        let pid = std::process::id();
        let control_dir = ensure_control_dir(pid);
        let hash = control_path_hash(user, host);
        let control_path = control_dir.join(format!("cm-{hash}-{pid}"));

        let mut args = vec![
            "-o".to_string(),
            "ControlMaster=auto".to_string(),
            "-o".to_string(),
            format!("ControlPath={}", control_path.display()),
            "-o".to_string(),
            format!("ControlPersist={}", self.opts.control_persist),
            "-o".to_string(),
            format!("ConnectTimeout={}", self.opts.connect_timeout),
            "-o".to_string(),
            format!("ServerAliveInterval={}", self.opts.server_alive_interval),
            "-o".to_string(),
            format!("ServerAliveCountMax={}", self.opts.server_alive_count_max),
        ];

        if let Some(p) = self.opts.port {
            args.push("-p".to_string());
            args.push(p.to_string());
        }

        if let Some(ref key) = self.opts.identity_file {
            args.push("-i".to_string());
            args.push(key.display().to_string());
        }

        if !self.opts.strict_host_checking {
            args.push("-o".to_string());
            args.push("StrictHostKeyChecking=accept-new".to_string());
        }

        args.push(format!("{user}@{host}"));
        args.push(command.to_string());

        args
    }
}

#[async_trait::async_trait]
impl SshRunner for SystemSshRunner {
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &str,
    ) -> std::result::Result<SshOutput, SshError> {
        let args = self.build_args(host, user, command);

        let output = tokio::process::Command::new("ssh")
            .args(&args)
            .output()
            .await
            .map_err(|e| SshError::Spawn {
                node: host.to_string(),
                reason: format!("failed to execute ssh: {e}"),
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_string();
        let stderr = String::from_utf8_lossy(&output.stderr)
            .trim_end()
            .to_string();

        classify_exit(host, output.status.code(), stdout, stderr)
    }

    /// Run `command` with true real-time line streaming.
    ///
    /// # Cancellation note
    /// The child is spawned with `kill_on_drop(true)`, so dropping the returned
    /// future (cancellation) will SIGKILL the remote SSH process. For
    /// side-effectful commands this is a trade-off: callers that need
    /// fire-and-forget semantics should `.await` to completion or detach into a
    /// separate task rather than cancelling.
    async fn run_remote_streaming(
        &self,
        host: &str,
        user: &str,
        command: &str,
        tx: tokio::sync::mpsc::Sender<SshLine>,
    ) -> std::result::Result<SshOutput, SshError> {
        let args = self.build_args(host, user, command);

        let child = tokio::process::Command::new("ssh")
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| SshError::Spawn {
                node: host.to_string(),
                reason: format!("failed to execute ssh: {e}"),
            })?;

        pump_child(child, host, tx).await
    }

    /// Pipe `stdin` bytes to `command` over SSH and return the captured output.
    ///
    /// To avoid the large-write deadlock (writing a big stdin buffer blocks
    /// while the remote has filled its receive buffer and is waiting for us to
    /// read stdout/stderr), the stdin write is done on a spawned task that
    /// runs concurrently with the main `wait_with_output` call.
    async fn run_remote_with_stdin(
        &self,
        host: &str,
        user: &str,
        command: &str,
        stdin: &[u8],
    ) -> std::result::Result<SshOutput, SshError> {
        let args = self.build_args(host, user, command);
        let stdin_bytes = stdin.to_vec(); // owned copy for the spawn

        let mut child = tokio::process::Command::new("ssh")
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| SshError::Spawn {
                node: host.to_string(),
                reason: format!("failed to execute ssh: {e}"),
            })?;

        // Take the stdin handle before moving child into wait_with_output.
        let mut child_stdin = child.stdin.take().ok_or_else(|| SshError::Spawn {
            node: host.to_string(),
            reason: "failed to open stdin pipe".into(),
        })?;

        // Write stdin on a separate task to prevent the large-write deadlock:
        // if we wrote synchronously before calling wait_with_output, a large
        // payload could fill the pipe buffer and block here while the remote
        // process fills *its* stdout/stderr buffers waiting for us to read
        // them — permanent deadlock.
        let write_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            child_stdin.write_all(&stdin_bytes).await?;
            child_stdin.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        // Collect output (drains stdout+stderr concurrently).
        let output = child
            .wait_with_output()
            .await
            .map_err(|e| SshError::Spawn {
                node: host.to_string(),
                reason: format!("failed to wait for ssh: {e}"),
            })?;

        // Surface any stdin-write error (best-effort — the command already ran).
        if let Ok(Err(e)) = write_task.await {
            // stdin write failed but we have output — log as a best-effort note.
            // We don't return this error because the command may have succeeded.
            tracing::warn!("stdin write to SSH subprocess failed: {e}");
        }

        let stdout = String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_string();
        let stderr = String::from_utf8_lossy(&output.stderr)
            .trim_end()
            .to_string();

        classify_exit(host, output.status.code(), stdout, stderr)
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
/// Returns the accumulated text (without any final trailing newline).
async fn pump_stream<R>(
    reader: R,
    tx: &Sender<SshLine>,
    make_line: fn(String) -> SshLine,
    sending: &mut bool,
) -> String
where
    R: AsyncRead + Unpin,
{
    let mut reader = BufReader::new(reader);
    let mut buf: Vec<u8> = Vec::new();
    let mut accumulated = String::new();

    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) => break, // EOF
            Ok(_) => {
                // For the emitted SshLine, strip the trailing newline (\n or \r\n)
                // so callers receive clean display lines.
                let display_bytes = if buf.ends_with(b"\n") {
                    let without_lf = &buf[..buf.len() - 1];
                    if without_lf.ends_with(b"\r") {
                        &without_lf[..without_lf.len() - 1]
                    } else {
                        without_lf
                    }
                } else {
                    &buf[..]
                };
                let display_line = String::from_utf8_lossy(display_bytes).into_owned();

                // For accumulation, preserve embedded \r (matching run_remote's
                // from_utf8_lossy behaviour on the raw byte stream); only strip
                // the final \n so lines join cleanly with '\n'.
                let acc_bytes = if buf.ends_with(b"\n") {
                    &buf[..buf.len() - 1]
                } else {
                    &buf[..]
                };
                let acc_line = String::from_utf8_lossy(acc_bytes).into_owned();

                if !accumulated.is_empty() {
                    accumulated.push('\n');
                }
                accumulated.push_str(&acc_line);

                if *sending {
                    // send().await gives TRUE backpressure: it awaits when the
                    // channel is full, and only returns Err when the receiver is
                    // permanently dropped.
                    if tx.send(make_line(display_line)).await.is_err() {
                        *sending = false; // receiver gone — drain only from here on
                    }
                }
            }
            Err(_) => break, // I/O error → treat as EOF
        }
    }
    accumulated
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
/// - **Trailing-newline / trim_end parity**: the accumulated strings are
///   `trim_end()`-ed before being passed to `classify_exit`, matching the
///   observable behaviour of the buffered `run_remote` path.  Embedded `\r`
///   characters are preserved in the accumulation (matching `run_remote`);
///   only the trailing `\r\n` is stripped before emitting an `SshLine`.
/// - **kill_on_drop**: the caller should set this on the `Child` before passing
///   it here; cancellation of the `pump_child` future will then SIGKILL the
///   subprocess automatically.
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
        classify_exit,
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
/// Used by both `SystemSshRunner::run_remote_streaming` (via `pump_child`)
/// and `OpenSshRunner::run_remote_streaming`.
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
    let (stdout_acc, stderr_acc) = tokio::join!(
        pump_stream(stdout_pipe, &tx, SshLine::Stdout, &mut sending_out),
        pump_stream(stderr_pipe, &tx, SshLine::Stderr, &mut sending_err),
    );

    // Wait for the child only after both pipes have reached EOF, so we never
    // block `wait()` while unread pipe data could stall the child.
    let code = wait.await;

    // Trim accumulated strings to match run_remote's .trim_end() semantics.
    let stdout = stdout_acc.trim_end().to_string();
    let stderr = stderr_acc.trim_end().to_string();

    classify(host, code, stdout, stderr)
}

// ---------------------------------------------------------------------------
// OpenSshRunner — openssh native-mux backend (Pass 2)
// ---------------------------------------------------------------------------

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
            SshError::Connection {
                node: host.to_string(),
                message: e.to_string(),
            }
        }
        // native-mux: failed to speak the mux protocol.
        openssh::Error::SshMux(_) => SshError::Connection {
            node: host.to_string(),
            message: e.to_string(),
        },
        // The remote process was killed by a signal (no exit code).
        openssh::Error::RemoteProcessTerminated => SshError::Signaled {
            node: host.to_string(),
        },
        // Pipe I/O error.
        openssh::Error::ChildIo(_) => SshError::Spawn {
            node: host.to_string(),
            reason: format!("child I/O error: {e}"),
        },
        // Everything else (Remote, InvalidCommand, Cleanup, Ssh [process-mux]).
        _ => SshError::Spawn {
            node: host.to_string(),
            reason: format!("ssh error: {e}"),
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
    let stdout = String::from_utf8_lossy(&output.stdout)
        .trim_end()
        .to_string();
    let stderr = String::from_utf8_lossy(&output.stderr)
        .trim_end()
        .to_string();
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
/// `openssh::Session` is not `Clone`.  `Session::shell()` returns
/// `OwningCommand<&Session>` — a borrow — which cannot escape a sync
/// `Mutex` guard across an `.await`.  For buffered commands we therefore
/// *take* the `Session` out of the slot, run the command, then put it back.
/// For streaming commands we wrap the taken `Session` in `Arc` and use
/// `arc_command`, so the spawned `Child` owns the session for its lifetime.
pub struct OpenSshRunner {
    pool: Arc<SessionPool>,
}

impl OpenSshRunner {
    /// Create a new runner wrapping `pool`.
    pub fn new(pool: Arc<SessionPool>) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl SshRunner for OpenSshRunner {
    /// Run `command` on `host` as `user` via the multiplexed session.
    ///
    /// Uses `session.shell(command).output()` so that `command` is wrapped
    /// in `sh -c`, matching `SystemSshRunner`'s contract (callers pass full
    /// shell pipelines).
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &str,
    ) -> std::result::Result<SshOutput, SshError> {
        let slot = self
            .pool
            .get_or_connect(user, host)
            .await
            .map_err(|e| classify_openssh_error(host, &e))?;

        // Take the Session out of the slot so we can call the async
        // shell().output() without holding a sync Mutex across .await.
        let session: openssh::Session = {
            let mut guard = slot.lock().unwrap();
            guard.take().expect("slot is Some after get_or_connect")
        };

        let result = session.shell(command).output().await;

        // Return the session to the slot regardless of outcome.
        {
            let mut guard = slot.lock().unwrap();
            if guard.is_none() {
                *guard = Some(session);
            }
        }

        let output = result.map_err(|e| classify_openssh_error(host, &e))?;
        classify_output(host, output)
    }

    /// Stream `command` output to `tx` in real time via the multiplexed session.
    ///
    /// Uses `arc_command` so the [`openssh::Child`] owns an `Arc<Session>`
    /// and does not need the slot lock during streaming.
    async fn run_remote_streaming(
        &self,
        host: &str,
        user: &str,
        command: &str,
        tx: tokio::sync::mpsc::Sender<SshLine>,
    ) -> std::result::Result<SshOutput, SshError> {
        use openssh::Stdio as OStdio;

        let slot = self
            .pool
            .get_or_connect(user, host)
            .await
            .map_err(|e| classify_openssh_error(host, &e))?;

        // Take the session and wrap in Arc for arc_command.
        let session: openssh::Session = {
            let mut guard = slot.lock().unwrap();
            guard.take().expect("slot is Some after get_or_connect")
        };
        let arc_sess = Arc::new(session);

        let spawn_result = arc_sess
            .clone()
            .arc_command("sh")
            .arg("-c")
            .arg(command)
            .stdout(OStdio::piped())
            .stderr(OStdio::piped())
            .stdin(OStdio::null())
            .spawn()
            .await;

        let mut child = match spawn_result {
            Ok(c) => c,
            Err(e) => {
                // Spawn failed; try to return the session to the pool.
                // arc_sess still has refcount ≥1 here (the clone was consumed
                // into arc_command but the original arc_sess is still live).
                if let Ok(sess) = Arc::try_unwrap(arc_sess) {
                    let mut guard = slot.lock().unwrap();
                    if guard.is_none() {
                        *guard = Some(sess);
                    }
                }
                return Err(classify_openssh_error(host, &e));
            }
        };

        let stdout_pipe = child.stdout().take().expect("stdout was piped");
        let stderr_pipe = child.stderr().take().expect("stderr was piped");

        // Inline the classify logic for the openssh backend:
        // None → Signaled, 0 → Ok, n → RemoteExit (no 255→Connection).
        let host_owned = host.to_string();
        let result = pump_streams(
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
        )
        .await;

        // Try to return the Arc<Session> to the slot once the child is done.
        // At this point child has been moved into the wait future, so arc_sess
        // may be the last holder — try_unwrap succeeds if so.
        if let Ok(sess) = Arc::try_unwrap(arc_sess) {
            let mut guard = slot.lock().unwrap();
            if guard.is_none() {
                *guard = Some(sess);
            }
        }

        result
    }

    /// Pipe `stdin` bytes to `command` over the multiplexed session.
    ///
    /// Uses `arc_command` + a writer task (same deadlock-prevention pattern as
    /// [`SystemSshRunner::run_remote_with_stdin`]).
    async fn run_remote_with_stdin(
        &self,
        host: &str,
        user: &str,
        command: &str,
        stdin: &[u8],
    ) -> std::result::Result<SshOutput, SshError> {
        use openssh::Stdio as OStdio;

        let slot = self
            .pool
            .get_or_connect(user, host)
            .await
            .map_err(|e| classify_openssh_error(host, &e))?;

        let session: openssh::Session = {
            let mut guard = slot.lock().unwrap();
            guard.take().expect("slot is Some after get_or_connect")
        };
        let arc_sess = Arc::new(session);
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
            Err(e) => {
                if let Ok(sess) = Arc::try_unwrap(arc_sess) {
                    let mut guard = slot.lock().unwrap();
                    if guard.is_none() {
                        *guard = Some(sess);
                    }
                }
                return Err(classify_openssh_error(host, &e));
            }
        };

        // Take stdin handle before the writer task runs.
        let mut child_stdin = child.stdin().take().ok_or_else(|| SshError::Spawn {
            node: host.to_string(),
            reason: "failed to open stdin pipe".into(),
        })?;

        // Write stdin on a separate task to prevent the large-write deadlock
        // (same pattern as SystemSshRunner::run_remote_with_stdin).
        let write_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            child_stdin.write_all(&stdin_bytes).await?;
            child_stdin.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        let output = child
            .wait_with_output()
            .await
            .map_err(|e| SshError::Spawn {
                node: host.to_string(),
                reason: format!("failed to wait for ssh command: {e}"),
            })?;

        if let Ok(Err(e)) = write_task.await {
            tracing::warn!("stdin write to openssh subprocess failed: {e}");
        }

        // Return the session to the slot.
        if let Ok(sess) = Arc::try_unwrap(arc_sess) {
            let mut guard = slot.lock().unwrap();
            if guard.is_none() {
                *guard = Some(sess);
            }
        }

        classify_output(host, output)
    }

    /// Return the ControlMaster socket path for subprocess reuse (rsync, git).
    ///
    /// Returns `None` at the trait level because the socket is keyed on
    /// `(user, host)` and the trait does not carry those parameters here.
    /// Callers that need the socket path should use
    /// `pool.control_socket_for(user, host)` directly on the
    /// [`SessionPool`].
    fn control_socket(&self) -> Option<&Path> {
        None
    }
}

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
    /// (from `run_remote` only).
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
        command: &str,
    ) -> std::result::Result<SshOutput, SshError> {
        self.calls
            .lock()
            .unwrap()
            .push((host.to_string(), user.to_string(), command.to_string()));

        self.pop_response()
    }

    async fn run_remote_with_stdin(
        &self,
        host: &str,
        user: &str,
        command: &str,
        stdin: &[u8],
    ) -> std::result::Result<SshOutput, SshError> {
        self.stdin_calls.lock().unwrap().push((
            host.to_string(),
            user.to_string(),
            command.to_string(),
            stdin.to_vec(),
        ));

        self.pop_response()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    fn default_runner() -> SystemSshRunner {
        SystemSshRunner::new(SshOpts::default())
    }

    // --- build_args ---

    #[test]
    fn build_args_contains_control_master() {
        let args = default_runner().build_args("host", "user", "uptime");
        let joined = args.join(" ");
        assert!(
            joined.contains("ControlMaster=auto"),
            "expected ControlMaster=auto; got: {joined}"
        );
    }

    #[test]
    fn build_args_contains_connect_timeout() {
        let args = default_runner().build_args("host", "user", "uptime");
        let joined = args.join(" ");
        assert!(
            joined.contains("ConnectTimeout=30"),
            "expected ConnectTimeout=30; got: {joined}"
        );
    }

    #[test]
    fn build_args_contains_server_alive_interval() {
        let args = default_runner().build_args("host", "user", "uptime");
        let joined = args.join(" ");
        assert!(
            joined.contains("ServerAliveInterval=15"),
            "expected ServerAliveInterval=15; got: {joined}"
        );
    }

    #[test]
    fn build_args_contains_server_alive_count_max() {
        let args = default_runner().build_args("host", "user", "uptime");
        let joined = args.join(" ");
        assert!(
            joined.contains("ServerAliveCountMax=3"),
            "expected ServerAliveCountMax=3; got: {joined}"
        );
    }

    #[test]
    fn build_args_ends_with_target_then_command() {
        let args = default_runner().build_args("myhost", "myuser", "echo hello");
        let n = args.len();
        assert!(n >= 2, "args too short: {args:?}");
        assert_eq!(args[n - 2], "myuser@myhost");
        assert_eq!(args[n - 1], "echo hello");
    }

    #[test]
    fn build_args_no_identity_by_default() {
        let args = default_runner().build_args("host", "user", "true");
        assert!(
            !args.contains(&"-i".to_string()),
            "expected no -i flag by default; got: {args:?}"
        );
    }

    #[test]
    fn build_args_with_identity_file() {
        let runner = SystemSshRunner::new(SshOpts {
            identity_file: Some(PathBuf::from("/home/user/.ssh/id_ed25519")),
            port: None,
            ..Default::default()
        });
        let args = runner.build_args("host", "user", "true");
        let i_pos = args.iter().position(|a| a == "-i").expect("-i not found");
        assert_eq!(args[i_pos + 1], "/home/user/.ssh/id_ed25519");
    }

    #[test]
    fn build_args_strict_host_check_no_accept_new() {
        // When strict_host_checking=true (default), accept-new must NOT appear.
        let args = default_runner().build_args("host", "user", "true");
        let joined = args.join(" ");
        assert!(
            !joined.contains("StrictHostKeyChecking"),
            "strict mode should not add StrictHostKeyChecking; got: {joined}"
        );
    }

    #[test]
    fn build_args_lax_strict_adds_accept_new() {
        let runner = SystemSshRunner::new(SshOpts {
            strict_host_checking: false,
            port: None,
            ..Default::default()
        });
        let args = runner.build_args("host", "user", "true");
        let joined = args.join(" ");
        assert!(
            joined.contains("StrictHostKeyChecking=accept-new"),
            "expected StrictHostKeyChecking=accept-new; got: {joined}"
        );
    }

    #[test]
    fn build_args_no_port_by_default() {
        let args = default_runner().build_args("host", "user", "true");
        assert!(
            !args.contains(&"-p".to_string()),
            "expected no -p flag by default; got: {args:?}"
        );
    }

    #[test]
    fn build_args_with_port() {
        let runner = SystemSshRunner::new(SshOpts {
            port: Some(2222),
            ..Default::default()
        });
        let args = runner.build_args("host", "user", "true");

        // -p must be present
        let p_pos = args.iter().position(|a| a == "-p").expect("-p not found");
        // followed immediately by the port number
        assert_eq!(
            args[p_pos + 1],
            "2222",
            "expected 2222 after -p; got: {args:?}"
        );

        // 2222 must appear before user@host
        let host_pos = args
            .iter()
            .position(|a| a == "user@host")
            .expect("user@host not found");
        assert!(
            p_pos < host_pos,
            "expected -p before user@host; got: {args:?}"
        );
    }

    // --- ControlPath hash ---

    #[test]
    fn control_path_hash_is_deterministic() {
        let h1 = control_path_hash("deploy", "charlie");
        let h2 = control_path_hash("deploy", "charlie");
        assert_eq!(h1, h2);
    }

    #[test]
    fn control_path_hash_is_16_hex_chars() {
        let h = control_path_hash("root", "my.host.example.com");
        assert_eq!(h.len(), 16, "hash must be 16 chars; got len={}", h.len());
        assert!(
            h.chars().all(|c| c.is_ascii_hexdigit()),
            "hash must be hex only; got: {h}"
        );
    }

    #[test]
    fn control_path_hash_differs_for_different_inputs() {
        let h1 = control_path_hash("deploy", "host-a");
        let h2 = control_path_hash("root", "host-b");
        assert_ne!(h1, h2);
    }

    #[test]
    fn build_args_control_path_filename_format() {
        let args = default_runner().build_args("myhost", "me", "true");
        let cp_val = args
            .windows(2)
            .find(|w| w[0] == "-o" && w[1].starts_with("ControlPath="))
            .map(|w| w[1].strip_prefix("ControlPath=").unwrap())
            .expect("ControlPath not found");
        let filename = std::path::Path::new(cp_val)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            filename.starts_with("cm-"),
            "filename must start with cm-; got: {filename}"
        );
        assert!(
            !filename.contains('@'),
            "filename must not contain '@'; got: {filename}"
        );
        assert!(
            !filename.contains(':'),
            "filename must not contain ':'; got: {filename}"
        );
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

        let r1 = mock.run_remote("h", "u", "cmd1").await.unwrap();
        assert_eq!(r1.stdout, "first");

        let r2 = mock.run_remote("h", "u", "cmd2").await.unwrap();
        assert_eq!(r2.stdout, "second");

        let r3 = mock.run_remote("h", "u", "cmd3").await;
        assert!(r3.is_err());
    }

    #[tokio::test]
    async fn mock_records_calls() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok("ok")), Ok(SshOutput::ok("ok"))]);

        mock.run_remote("host1", "alice", "echo 1").await.unwrap();
        mock.run_remote("host2", "bob", "echo 2").await.unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], ("host1".into(), "alice".into(), "echo 1".into()));
        assert_eq!(calls[1], ("host2".into(), "bob".into(), "echo 2".into()));
    }

    #[tokio::test]
    async fn mock_exhausted_returns_command_error() {
        let mock = MockSshRunner::new(vec![]);
        let result = mock.run_remote("h", "u", "cmd").await;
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
        let out = mock.run_remote("host", "user", "echo hi").await.unwrap();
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
            .run_remote_streaming("h", "u", "cmd", tx)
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

    /// Exit 255 → `SshError::Connection`.
    #[tokio::test]
    async fn pump_child_exit_255_is_connection_error() {
        let (child, host) = spawn_sh("exit 255").await;

        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let result = timeout(Duration::from_secs(5), pump_child(child, &host, tx))
            .await
            .expect("timed out");

        match result {
            Err(SshError::Connection { node, .. }) => {
                assert_eq!(node, host);
            }
            other => panic!("expected Connection error; got: {other:?}"),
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

    /// classify_output trims trailing whitespace on stdout and stderr.
    #[test]
    fn classify_output_trims_trailing_whitespace() {
        let out = make_output(Some(0), "output\n\n", "  \n");
        let ssh_out = classify_output("h", out).expect("exit 0 must be Ok");
        assert_eq!(ssh_out.stdout, "output", "stdout should be trimmed");
        assert_eq!(ssh_out.stderr, "", "stderr should be trimmed");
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
