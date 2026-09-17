//! SSH dispatch of `docker compose` commands, streaming output as `RunEvent`.
//!
//! This module replaces the vendored `docker --context` dispatch from
//! the legacy docker-compose-controller `docker.rs` with SSH-first execution.
//! The JSON-progress parsing logic is ported directly; the execution mechanism
//! is replaced with `SshRunner::run_remote_streaming`.

use std::collections::HashSet;
use std::time::Instant;

use tokio::sync::mpsc;

use hlctrl_core::error::{HlError, Result, SshError};
use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::{SshLine, SshRunner};

use crate::event::{ComposeResult, RunEvent};
use crate::model::{ComposeCmd, ComposeTarget};

// ---------------------------------------------------------------------------
// Docker progress / warning wire types
// (ported from the legacy docker-compose-controller docker.rs)
// ---------------------------------------------------------------------------

/// One JSON record emitted by `docker compose --progress json` on stdout.
#[derive(serde::Deserialize)]
struct DockerProgress {
    id: String,
    #[serde(default)]
    parent_id: Option<String>,
    status: String,
    text: String,
    #[serde(default)]
    current: Option<u64>,
    #[serde(default)]
    total: Option<u64>,
    // Buildkit can emit floats (e.g. 45.6) or out-of-range ints (e.g. 250).
    // Accept f64 here so serde never drops the whole record on such values;
    // the conversion to Option<u8> happens at the RunEvent::Progress site below.
    #[serde(default)]
    percent: Option<f64>,
}

/// A warning / informational record emitted by `docker compose --progress json`
/// on stderr (or occasionally stdout, depending on the compose version).
#[derive(serde::Deserialize)]
struct DockerWarning {
    #[allow(dead_code)]
    level: String,
    msg: String,
}

// ---------------------------------------------------------------------------
// Command builder (pure / unit-testable)
// ---------------------------------------------------------------------------

/// Build the remote shell command string for one compose operation.
///
/// Format:
/// ```text
/// docker compose --progress json -f <quoted-compose-path> <cmd-args...>
/// ```
///
/// Returns `Err(HlError::Ssh(SshError::Quote(..)))` if `compose_path` contains
/// a character that cannot be safely shell-quoted (e.g. a NUL byte).
pub fn build_command(target: &ComposeTarget, cmd: ComposeCmd) -> Result<RemoteCmd> {
    let mut out = RemoteCmd::new("docker")?
        .push_literal("compose --progress json -f")
        .arg(&target.compose_path)?;
    // `ComposeCmd::args` yields `&'static str` operation tokens, so they go
    // through `push_literal`: the caller picks the enum variant, never the
    // command text.
    for op_arg in cmd.args() {
        out = out.push_literal(op_arg);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Line parser
// ---------------------------------------------------------------------------

/// Parse a single line from the SSH output stream and return the appropriate
/// `RunEvent`, or `None` for empty/dropped lines.  The caller is responsible
/// for inserting the parsed `id` into `seen_ids` when the returned event is a
/// `RunEvent::Progress` (the id is embedded in the event).
///
/// Rules (mirroring the reference `send_parsed_line` in docker.rs):
/// 1. Try `DockerProgress` JSON → `RunEvent::Progress`.
/// 2. On parse failure for stdout: try `DockerWarning` JSON → `RunEvent::Output`
///    with the `msg` field as the line text.
/// 3. If neither parses and the line is non-empty → `RunEvent::Output`.
/// 4. Empty lines are dropped (returns `None`).
fn parse_line(key: &str, line: &str, is_stderr: bool) -> Option<RunEvent> {
    if line.is_empty() {
        return None;
    }

    if !is_stderr {
        if let Ok(p) = serde_json::from_str::<DockerProgress>(line) {
            return Some(RunEvent::Progress {
                key: key.to_string(),
                id: p.id,
                parent_id: p.parent_id,
                status: p.status,
                text: p.text,
                current: p.current,
                total: p.total,
                percent: p.percent.map(|v| v.clamp(0.0, 100.0).round() as u8),
            });
        }
        // Fall through to DockerWarning / plain Output below.
        if let Ok(w) = serde_json::from_str::<DockerWarning>(line) {
            return Some(RunEvent::Output {
                key: key.to_string(),
                line: w.msg,
                is_stderr: false,
            });
        }
    } else {
        // Stderr: try DockerWarning first, then plain Output.
        if let Ok(w) = serde_json::from_str::<DockerWarning>(line) {
            return Some(RunEvent::Output {
                key: key.to_string(),
                line: w.msg,
                is_stderr: true,
            });
        }
    }

    // Fallback: emit the raw line as Output.
    Some(RunEvent::Output {
        key: key.to_string(),
        line: line.to_string(),
        is_stderr,
    })
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Run one compose op against one target over SSH, streaming parsed `RunEvent`s
/// to `tx` as output arrives, and returning the terminal `ComposeResult`.
///
/// Emits `Output` and `Progress` events during the run; does NOT emit
/// `Started`/`Completed` (the scheduler owns those).
///
/// # Exit-code contract
///
/// | SSH result                         | Return value                          |
/// |------------------------------------|---------------------------------------|
/// | `Ok(SshOutput{exit_code: 0})`      | `Ok(ComposeResult{success:true, ..})`  |
/// | `Err(SshError::RemoteExit{code,stderr})`     | `Ok(ComposeResult{success:false, exit_code:code, ..})` |
/// | `Err(SshError::Connection{..})`    | `Err(HlError::Ssh(SshError::Connection{..}))` |
/// | `Err(SshError::Quote(..))`         | `Err(HlError::Ssh(SshError::Quote(..)))` (before SSH) |
///
/// A non-zero compose exit is NOT propagated as an error — the operation ran
/// successfully over the wire; the compose command itself failed. The scheduler
/// inspects `ComposeResult::success` to decide what to do next.
pub async fn run_compose_streaming(
    runner: &dyn SshRunner,
    target: &ComposeTarget,
    cmd: ComposeCmd,
    tx: mpsc::Sender<RunEvent>,
) -> Result<ComposeResult> {
    let command = build_command(target, cmd)?;
    let start = Instant::now();

    // Internal channel for streaming SSH lines.
    let (line_tx, mut line_rx) = mpsc::channel::<SshLine>(256);

    // Spawn the SSH runner as a separate task so we can drain the line channel
    // concurrently.  This is necessary to prevent the bounded channel from
    // blocking the runner when the consumer is slow.
    let key = target.key.clone();
    let ssh_host = target.ssh_host.clone();
    let ssh_user = target.ssh_user.clone();

    // We run `run_remote_streaming` via tokio::join! so both the SSH future and
    // the line-drain loop run concurrently (cooperative multitasking on a single
    // thread).  This prevents a deadlock where the bounded SshLine channel fills
    // up and the runner awaits a send while we also await the runner.
    //
    // The drain future sends each parsed RunEvent to the caller's `tx` INLINE
    // as lines arrive — this is what makes the stream live.  Because `tx.send().await`
    // yields cooperatively, the ssh_fut continues to make progress between sends.
    // Backpressure chain: slow caller rx → tx.send().await blocks drain → SshLine
    // channel(256) fills → run_remote_streaming's pump blocks → remote pipe pressure.
    let ssh_fut = runner.run_remote_streaming(&ssh_host, &ssh_user, &command, line_tx);

    let drain_fut = async {
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut tx_alive = true;
        while let Some(ssh_line) = line_rx.recv().await {
            let (raw_line, is_stderr) = match ssh_line {
                SshLine::Stdout(l) => (l, false),
                SshLine::Stderr(l) => (l, true),
            };
            if let Some(ev) = parse_line(&key, &raw_line, is_stderr) {
                // Track distinct progress IDs for containers_affected.
                if let RunEvent::Progress { ref id, .. } = ev {
                    seen_ids.insert(id.clone());
                }
                // Send inline: yields to let ssh_fut progress; only stop sending
                // if the caller's receiver has gone away, but keep draining so the
                // remote op completes regardless.
                if tx_alive && tx.send(ev).await.is_err() {
                    tx_alive = false;
                }
            }
        }
        seen_ids
    };

    let (ssh_result, seen_ids) = tokio::join!(ssh_fut, drain_fut);

    let duration_ms = start.elapsed().as_millis() as u64;

    // Map the SSH result to a ComposeResult, distinguishing compose failures
    // (non-zero exit ≠ 255) from connection failures (exit 255 / spawn error).
    match ssh_result {
        Ok(out) => {
            // Clean exit (exit_code == 0 is the only Ok path from classify_output).
            Ok(ComposeResult {
                key: target.key.clone(),
                node: target.node.clone(),
                project: target.project.clone(),
                success: out.exit_code == 0,
                exit_code: out.exit_code,
                stdout: out.stdout,
                stderr: out.stderr,
                duration_ms,
                // NOTE: best-effort approximation — count of distinct progress `id`s
                // seen during streaming.  This mirrors the JSON-mode logic in the
                // reference docker.rs (parse_affected_containers_json) but without
                // filtering on terminal status text because the SSHOutput.stdout
                // is already exhausted by the line channel. Over SSH we lose the
                // ability to re-parse the buffer, so we count all distinct ids.
                // This may over-count for multi-layer pulls but is consistent with
                // the live-streaming discipline.
                containers_affected: seen_ids.len(),
                lock_busy: false,
                lock_failed: false,
            })
        }
        Err(SshError::RemoteExit { code, stderr, .. }) => {
            // Compose exited non-zero (exit 1..254): a successful SSH dispatch
            // that ran a failing compose op.  Return Ok with success=false so
            // the scheduler can decide what to do.
            Ok(ComposeResult {
                key: target.key.clone(),
                node: target.node.clone(),
                project: target.project.clone(),
                success: false,
                exit_code: code,
                stdout: String::new(), // stdout already consumed by the streaming channel
                stderr,
                duration_ms,
                containers_affected: seen_ids.len(),
                lock_busy: false,
                lock_failed: false,
            })
        }
        Err(e @ SshError::Connection { .. })
        | Err(e @ SshError::Signaled { .. })
        | Err(e @ SshError::Spawn { .. })
        | Err(e @ SshError::Timeout { .. })
        | Err(e @ SshError::Quote(_)) => {
            // Transport-level or spawn failure — propagate as HlError::Ssh.
            Err(HlError::Ssh(e))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::ssh::{MockSshRunner, SshOutput};

    /// Build a test target with predictable fields.
    fn make_target() -> ComposeTarget {
        ComposeTarget::new(
            "charlie",
            "myapp",
            "charlie.lan",
            "deploy",
            "/opt/myapp/docker-compose.yml",
        )
    }

    // -----------------------------------------------------------------------
    // 7. build_command — pure unit test (no runner needed)
    // -----------------------------------------------------------------------

    #[test]
    fn build_command_contains_docker_compose_progress_json() {
        let target = make_target();
        let cmd = build_command(&target, ComposeCmd::Up).unwrap().build();
        assert!(
            cmd.contains("docker compose --progress json"),
            "expected 'docker compose --progress json'; got: {cmd}"
        );
    }

    #[test]
    fn build_command_contains_quoted_compose_path() {
        let target = make_target();
        let cmd = build_command(&target, ComposeCmd::Up).unwrap().build();
        // Plain path with no special chars should appear unquoted.
        assert!(
            cmd.contains("/opt/myapp/docker-compose.yml"),
            "expected compose path; got: {cmd}"
        );
    }

    #[test]
    fn build_command_contains_op_args_up() {
        let target = make_target();
        let cmd = build_command(&target, ComposeCmd::Up).unwrap().build();
        assert!(
            cmd.ends_with("up -d"),
            "expected 'up -d' at end; got: {cmd}"
        );
    }

    #[test]
    fn build_command_contains_op_args_pull() {
        let target = make_target();
        let cmd = build_command(&target, ComposeCmd::Pull).unwrap().build();
        assert!(cmd.ends_with("pull"), "expected 'pull' at end; got: {cmd}");
    }

    #[test]
    fn build_command_path_with_spaces_is_quoted() {
        let target = ComposeTarget::new("n", "p", "h", "u", "/opt/my app/docker-compose.yml");
        let cmd = build_command(&target, ComposeCmd::Stop).unwrap().build();
        assert!(
            cmd.contains("'/opt/my app/docker-compose.yml'"),
            "path with space must be single-quoted; got: {cmd}"
        );
    }

    #[test]
    fn build_command_null_byte_path_returns_err() {
        let target = ComposeTarget::new("n", "p", "h", "u", "/opt/bad\0path");
        let result = build_command(&target, ComposeCmd::Up);
        assert!(
            result.is_err(),
            "null byte in path must produce Err; got: {result:?}"
        );
    }

    #[test]
    fn build_command_rmi_has_all_args() {
        let target = make_target();
        let cmd = build_command(&target, ComposeCmd::Rmi).unwrap().build();
        assert!(
            cmd.ends_with("down --rmi all"),
            "expected 'down --rmi all' at end; got: {cmd}"
        );
    }

    // -----------------------------------------------------------------------
    // Streaming tests — MockSshRunner (offline)
    // -----------------------------------------------------------------------

    /// Build a realistic `docker compose --progress json` stdout payload mixing
    /// JSON progress records and plain text.
    fn mock_stdout() -> String {
        let lines = [
            // Plain text (non-JSON) — should emit Output{is_stderr:false}
            "Compose up starting...",
            // DockerProgress JSON records
            r#"{"id":"sha256:abc","parent_id":null,"status":"Pulling","text":"Pulling image","current":512,"total":1024,"percent":50}"#,
            r#"{"id":"sha256:def","parent_id":"sha256:abc","status":"Done","text":"Pulled","current":null,"total":null,"percent":null}"#,
            // Another plain text line
            "Network created",
            // Progress with optional fields
            r#"{"id":"container-1","status":"Started","text":"Started","current":null,"total":null,"percent":null}"#,
        ];
        lines.join("\n")
    }

    /// Drain a RunEvent receiver until it is empty, returning all events.
    async fn drain(mut rx: mpsc::Receiver<RunEvent>) -> Vec<RunEvent> {
        rx.close();
        let mut events = Vec::new();
        while let Some(e) = rx.recv().await {
            events.push(e);
        }
        events
    }

    // 1. Progress JSON parsed → RunEvent::Progress with correct fields
    #[tokio::test]
    async fn test_progress_json_parsed() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: mock_stdout(),
            stderr: String::new(),
            exit_code: 0,
        })]);
        let target = make_target();
        let (tx, rx) = mpsc::channel(64);
        let _ = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx)
            .await
            .unwrap();
        let events = drain(rx).await;

        let progress_events: Vec<_> = events
            .iter()
            .filter_map(|e| {
                if let RunEvent::Progress {
                    id,
                    parent_id,
                    status,
                    text,
                    current,
                    total,
                    percent,
                    ..
                } = e
                {
                    Some((id, parent_id, status, text, current, total, percent))
                } else {
                    None
                }
            })
            .collect();

        assert_eq!(
            progress_events.len(),
            3,
            "expected 3 Progress events; got: {progress_events:?}"
        );

        // First progress record: sha256:abc
        let (id, parent_id, status, text, current, total, percent) = progress_events[0];
        assert_eq!(id, "sha256:abc");
        assert_eq!(*parent_id, None);
        assert_eq!(status, "Pulling");
        assert_eq!(text, "Pulling image");
        assert_eq!(*current, Some(512));
        assert_eq!(*total, Some(1024));
        assert_eq!(*percent, Some(50));

        // Second progress record: sha256:def (child)
        let (id2, parent_id2, status2, text2, ..) = progress_events[1];
        assert_eq!(id2, "sha256:def");
        assert_eq!(*parent_id2, Some("sha256:abc".to_string()));
        assert_eq!(status2, "Done");
        assert_eq!(text2, "Pulled");
    }

    // 2. Non-JSON stdout line → RunEvent::Output{is_stderr:false}
    #[tokio::test]
    async fn test_non_json_stdout_line_is_output() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: "plain text line\nsecond line".to_string(),
            stderr: String::new(),
            exit_code: 0,
        })]);
        let target = make_target();
        let (tx, rx) = mpsc::channel(64);
        let _ = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx)
            .await
            .unwrap();
        let events = drain(rx).await;

        let output_events: Vec<_> = events
            .iter()
            .filter_map(|e| {
                if let RunEvent::Output {
                    line, is_stderr, ..
                } = e
                {
                    Some((line.as_str(), *is_stderr))
                } else {
                    None
                }
            })
            .collect();

        assert_eq!(output_events.len(), 2, "expected 2 Output events");
        assert_eq!(output_events[0], ("plain text line", false));
        assert_eq!(output_events[1], ("second line", false));
    }

    // 3. Stderr line → RunEvent::Output{is_stderr:true}
    #[tokio::test]
    async fn test_stderr_line_is_output_is_stderr_true() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: String::new(),
            stderr: "error: something went wrong".to_string(),
            exit_code: 0,
        })]);
        let target = make_target();
        let (tx, rx) = mpsc::channel(64);
        let _ = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx)
            .await
            .unwrap();
        let events = drain(rx).await;

        let stderr_events: Vec<_> = events
            .iter()
            .filter_map(|e| {
                if let RunEvent::Output {
                    line, is_stderr, ..
                } = e
                {
                    Some((line.as_str(), *is_stderr))
                } else {
                    None
                }
            })
            .collect();

        assert_eq!(stderr_events.len(), 1);
        assert_eq!(stderr_events[0], ("error: something went wrong", true));
    }

    // 4. Exit 0 → ComposeResult{success:true, exit_code:0} with key/node/project
    #[tokio::test]
    async fn test_exit_zero_success() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        })]);
        let target = make_target();
        let (tx, _rx) = mpsc::channel(64);
        let result = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx)
            .await
            .unwrap();

        assert!(result.success, "expected success=true");
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.key, "charlie/myapp");
        assert_eq!(result.node, "charlie");
        assert_eq!(result.project, "myapp");
    }

    // 5. Non-zero compose exit → returns Ok(ComposeResult{success:false, exit_code:1}), NOT an Err
    //
    // MockSshRunner's run_remote_streaming uses the default trait impl which calls
    // run_remote.  run_remote pops from the response queue.  If the queue contains
    // Err(SshError::RemoteExit{code:1,..}), run_remote returns that Err, and the
    // default streaming impl propagates it through.  So run_compose_streaming must
    // handle Err(SshError::RemoteExit) → Ok(ComposeResult{success:false}).
    #[tokio::test]
    async fn test_nonzero_exit_returns_ok_result_not_err() {
        let mock = MockSshRunner::new(vec![Err(SshError::RemoteExit {
            node: "charlie.lan".to_string(),
            code: 1,
            stderr: "compose error output".to_string(),
        })]);
        let target = make_target();
        let (tx, _rx) = mpsc::channel(64);
        let result = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx).await;

        assert!(
            result.is_ok(),
            "non-zero compose exit must return Ok, not Err; got: {result:?}"
        );
        let r = result.unwrap();
        assert!(!r.success, "success must be false");
        assert_eq!(r.exit_code, 1);
        assert_eq!(r.stderr, "compose error output");
    }

    // 5b. Test with exit_code != 0 also via Ok(SshOutput{exit_code:N}) path
    // NOTE: MockSshRunner → classify_output maps Ok(SshOutput) only for exit_code==0
    // (all other codes come back as Err from classify_output inside run_remote).
    // This test validates the Err(SshError::RemoteExit) recovery path with code:2.
    #[tokio::test]
    async fn test_nonzero_exit_code_2_returns_ok_result() {
        let mock = MockSshRunner::new(vec![Err(SshError::RemoteExit {
            node: "charlie.lan".to_string(),
            code: 2,
            stderr: "service failed to start".to_string(),
        })]);
        let target = make_target();
        let (tx, _rx) = mpsc::channel(64);
        let result = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx).await;

        assert!(result.is_ok());
        let r = result.unwrap();
        assert!(!r.success);
        assert_eq!(r.exit_code, 2);
    }

    // 6. Connection error → run_compose_streaming returns Err
    #[tokio::test]
    async fn test_connection_error_returns_err() {
        let mock = MockSshRunner::new(vec![Err(SshError::Connection {
            node: "charlie.lan".to_string(),
            message: "Connection refused".to_string(),
        })]);
        let target = make_target();
        let (tx, _rx) = mpsc::channel(64);
        let result = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx).await;

        assert!(
            result.is_err(),
            "connection error must propagate as Err; got: {result:?}"
        );
        match result.unwrap_err() {
            HlError::Ssh(SshError::Connection { node, .. }) => {
                assert_eq!(node, "charlie.lan");
            }
            other => panic!("expected HlError::Ssh(Connection); got: {other:?}"),
        }
    }

    // 6b. Quote error (from build_command) also returns Err
    #[tokio::test]
    async fn test_quote_error_in_path_returns_err() {
        let target = ComposeTarget::new("n", "p", "h", "u", "/opt/bad\0path");
        let mock = MockSshRunner::new(vec![]);
        let (tx, _rx) = mpsc::channel(64);
        let result = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx).await;
        assert!(
            result.is_err(),
            "null byte in path must produce Err; got: {result:?}"
        );
    }

    // Bonus: DockerWarning JSON on stderr → RunEvent::Output with msg field
    #[tokio::test]
    async fn test_docker_warning_on_stderr_uses_msg_field() {
        let warning_json = r#"{"level":"warning","msg":"image platform mismatch"}"#;
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: String::new(),
            stderr: warning_json.to_string(),
            exit_code: 0,
        })]);
        let target = make_target();
        let (tx, rx) = mpsc::channel(64);
        let _ = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx)
            .await
            .unwrap();
        let events = drain(rx).await;

        assert_eq!(events.len(), 1);
        match &events[0] {
            RunEvent::Output {
                line, is_stderr, ..
            } => {
                assert_eq!(line, "image platform mismatch");
                assert!(*is_stderr, "warning on stderr should have is_stderr=true");
            }
            other => panic!("expected Output event; got: {other:?}"),
        }
    }

    // Bonus: DockerWarning JSON on stdout → RunEvent::Output{is_stderr:false}
    #[tokio::test]
    async fn test_docker_warning_on_stdout_uses_msg_field() {
        let warning_json = r#"{"level":"info","msg":"using legacy compose format"}"#;
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: warning_json.to_string(),
            stderr: String::new(),
            exit_code: 0,
        })]);
        let target = make_target();
        let (tx, rx) = mpsc::channel(64);
        let _ = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx)
            .await
            .unwrap();
        let events = drain(rx).await;

        assert_eq!(events.len(), 1);
        match &events[0] {
            RunEvent::Output {
                line, is_stderr, ..
            } => {
                assert_eq!(line, "using legacy compose format");
                assert!(!is_stderr);
            }
            other => panic!("expected Output event; got: {other:?}"),
        }
    }

    // Bonus: mixed output produces events in stdout-then-stderr order
    // (MockSshRunner's default replay emits stdout lines first, then stderr lines)
    #[tokio::test]
    async fn test_mixed_output_correct_event_types() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: mock_stdout(),
            stderr: "a stderr warning line".to_string(),
            exit_code: 0,
        })]);
        let target = make_target();
        let (tx, rx) = mpsc::channel(64);
        let result = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx)
            .await
            .unwrap();
        let events = drain(rx).await;

        let progress_count = events
            .iter()
            .filter(|e| matches!(e, RunEvent::Progress { .. }))
            .count();
        let stdout_output_count = events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    RunEvent::Output {
                        is_stderr: false,
                        ..
                    }
                )
            })
            .count();
        let stderr_output_count = events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    RunEvent::Output {
                        is_stderr: true,
                        ..
                    }
                )
            })
            .count();

        assert_eq!(progress_count, 3, "expected 3 Progress events");
        assert_eq!(
            stdout_output_count, 2,
            "expected 2 non-stderr Output events"
        );
        assert_eq!(stderr_output_count, 1, "expected 1 stderr Output event");
        assert!(result.success);
        assert_eq!(result.exit_code, 0);
    }

    // -----------------------------------------------------------------------
    // DockerProgress.percent — float / OOR / clamping regression tests
    //
    // These tests exercise parse_line directly rather than the full streaming
    // stack to keep them fast and deterministic.
    // -----------------------------------------------------------------------

    /// Helper: call parse_line with a JSON progress record and extract the
    /// resulting percent value from RunEvent::Progress.  Panics if the line
    /// was dropped (returned None) or produced an Output event instead.
    fn parse_progress_percent(json: &str) -> Option<u8> {
        match parse_line("k", json, false) {
            Some(RunEvent::Progress { percent, .. }) => percent,
            Some(other) => panic!("expected Progress event; got: {other:?}"),
            None => panic!("parse_line returned None — progress record was dropped"),
        }
    }

    // Float percent (e.g. 45.6) is accepted and rounded to the nearest integer.
    // Rust's `f64::round()` uses round-half-away-from-zero, so 45.6 → 46.
    #[test]
    fn progress_float_percent_parses_and_rounds() {
        let json = r#"{"id":"x","status":"Pulling","text":"t","percent":45.6}"#;
        let got = parse_progress_percent(json);
        assert_eq!(got, Some(46), "45.6 should round to 46; got: {got:?}");
    }

    // Out-of-range value (250) clamps to 100.
    #[test]
    fn progress_oor_percent_clamps_to_100() {
        let json = r#"{"id":"x","status":"Pulling","text":"t","percent":250}"#;
        let got = parse_progress_percent(json);
        assert_eq!(got, Some(100), "250 should clamp to 100; got: {got:?}");
    }

    // A plain integer (30) is still accepted and passes through as-is.
    #[test]
    fn progress_integer_percent_unchanged() {
        let json = r#"{"id":"x","status":"Pulling","text":"t","percent":30}"#;
        let got = parse_progress_percent(json);
        assert_eq!(
            got,
            Some(30),
            "integer 30 should yield Some(30); got: {got:?}"
        );
    }

    // Missing percent field yields None (not a parse failure).
    #[test]
    fn progress_missing_percent_yields_none() {
        let json = r#"{"id":"x","status":"Done","text":"t"}"#;
        let got = parse_progress_percent(json);
        assert_eq!(got, None, "absent percent should yield None; got: {got:?}");
    }

    // Explicit null percent yields None (not a parse failure).
    #[test]
    fn progress_null_percent_yields_none() {
        let json = r#"{"id":"x","status":"Done","text":"t","percent":null}"#;
        let got = parse_progress_percent(json);
        assert_eq!(got, None, "null percent should yield None; got: {got:?}");
    }

    // A float that would previously cause serde to fail the whole record
    // (because u8 can't represent 45.6) must NOT fall through to a plain
    // Output event — it must remain a Progress event.
    #[test]
    fn progress_float_percent_does_not_produce_output_event() {
        let json = r#"{"id":"x","status":"Pulling","text":"t","percent":45.6}"#;
        match parse_line("k", json, false) {
            Some(RunEvent::Progress { .. }) => {} // correct
            Some(RunEvent::Output { .. }) => panic!(
                "float percent must NOT fall through to Output; the whole record was being dropped"
            ),
            other => panic!("unexpected result: {other:?}"),
        }
    }

    // Edge: percent exactly 0 passes through as Some(0).
    #[test]
    fn progress_zero_percent() {
        let json = r#"{"id":"x","status":"Waiting","text":"t","percent":0}"#;
        assert_eq!(parse_progress_percent(json), Some(0));
    }

    // Edge: percent exactly 100 passes through as Some(100).
    #[test]
    fn progress_hundred_percent() {
        let json = r#"{"id":"x","status":"Complete","text":"t","percent":100}"#;
        assert_eq!(parse_progress_percent(json), Some(100));
    }

    // Edge: negative value clamps to 0.
    #[test]
    fn progress_negative_percent_clamps_to_zero() {
        let json = r#"{"id":"x","status":"Waiting","text":"t","percent":-5}"#;
        let got = parse_progress_percent(json);
        assert_eq!(got, Some(0), "-5 should clamp to 0; got: {got:?}");
    }

    // containers_affected counts distinct progress ids seen
    #[tokio::test]
    async fn test_containers_affected_counts_distinct_progress_ids() {
        // Two distinct progress IDs: sha256:abc and container-1
        // sha256:def has parent_id set to sha256:abc but is still a separate ID
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: mock_stdout(),
            stderr: String::new(),
            exit_code: 0,
        })]);
        let target = make_target();
        let (tx, _rx) = mpsc::channel(64);
        let result = run_compose_streaming(&mock, &target, ComposeCmd::Up, tx)
            .await
            .unwrap();
        // mock_stdout has 3 progress records with ids: sha256:abc, sha256:def, container-1
        assert_eq!(result.containers_affected, 3);
    }

    // -----------------------------------------------------------------------
    // Liveness test — verifies events stream BEFORE the op completes
    //
    // This test FAILS on the old buffered code (collect into Vec, forward after
    // join!) because in that code the caller's rx receives zero events until
    // run_compose_streaming returns.  With the fixed inline-send drain the first
    // event is observable while the SSH future is still running.
    // -----------------------------------------------------------------------

    /// A test-only SshRunner that emits lines with deliberate delays to prove
    /// that events flow to the caller *before* the operation completes.
    ///
    /// It sends `LIVENESS_LINE_COUNT` Stdout lines with a sleep between each
    /// one, then waits an extra `LIVENESS_TAIL_DELAY_MS` before returning —
    /// ensuring that "first event received" is clearly separated from "op done".
    struct LivenessRunner;

    const LIVENESS_LINE_COUNT: usize = 3;
    const LIVENESS_INTER_LINE_MS: u64 = 30;
    const LIVENESS_TAIL_DELAY_MS: u64 = 150;

    #[async_trait::async_trait]
    impl hlctrl_core::ssh::SshRunner for LivenessRunner {
        async fn run_remote(
            &self,
            _host: &str,
            _user: &str,
            _command: &RemoteCmd,
        ) -> std::result::Result<hlctrl_core::ssh::SshOutput, hlctrl_core::error::SshError>
        {
            // Never called — run_remote_streaming is overridden below.
            Ok(hlctrl_core::ssh::SshOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            })
        }

        async fn run_remote_streaming(
            &self,
            _host: &str,
            _user: &str,
            _command: &RemoteCmd,
            tx: tokio::sync::mpsc::Sender<hlctrl_core::ssh::SshLine>,
        ) -> std::result::Result<hlctrl_core::ssh::SshOutput, hlctrl_core::error::SshError>
        {
            // Emit LIVENESS_LINE_COUNT plain-text lines with inter-line sleeps so
            // the drain loop has something to forward to the caller's rx while
            // this future is still in progress.
            for i in 0..LIVENESS_LINE_COUNT {
                let line = format!("liveness-line-{i}");
                // Ignore send errors (caller's rx may have been dropped).
                let _ = tx.send(hlctrl_core::ssh::SshLine::Stdout(line)).await;
                tokio::time::sleep(std::time::Duration::from_millis(LIVENESS_INTER_LINE_MS)).await;
            }
            // Extra delay after the last line before returning — this is the
            // "operation still running" window the test assertion checks.
            tokio::time::sleep(std::time::Duration::from_millis(LIVENESS_TAIL_DELAY_MS)).await;
            Ok(hlctrl_core::ssh::SshOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            })
        }
    }

    /// Assert that the FIRST RunEvent arrives on the caller's rx BEFORE
    /// run_compose_streaming completes.
    ///
    /// Old (buffered) behaviour: drain collects into Vec; post-join loop sends
    /// to tx only after join! resolves → first event only arrives after completion
    /// → `tokio::select!` below would pick `compose_done` first → test panics.
    ///
    /// Fixed (inline-send) behaviour: drain sends each event inline as lines
    /// arrive → first event arrives while the ssh future still sleeps
    /// → `tokio::select!` picks `first_event` first → test passes.
    #[tokio::test]
    async fn test_liveness_first_event_arrives_before_completion() {
        use std::time::Duration;
        use tokio::time::timeout;

        let runner = LivenessRunner;
        let target = make_target();

        // Channel with capacity > LIVENESS_LINE_COUNT so backpressure doesn't
        // interfere with the timing assertion.
        let (tx, mut rx) = mpsc::channel::<RunEvent>(16);

        // Run the streaming op as a separate task so we can race it against rx.
        let compose_handle = tokio::spawn(async move {
            run_compose_streaming(&runner, &target, ComposeCmd::Up, tx).await
        });

        // --- Phase 1: assert first event arrives before compose_handle finishes ---
        //
        // Total time the liveness runner takes: LIVENESS_LINE_COUNT *
        // LIVENESS_INTER_LINE_MS + LIVENESS_TAIL_DELAY_MS.
        // The first line is sent before the first inter-line sleep, so the first
        // event should arrive within a few ms of the runner starting.
        // We give ourselves a generous 2 s deadline to rule out any CI slowness.
        let total_runner_ms =
            (LIVENESS_LINE_COUNT as u64) * LIVENESS_INTER_LINE_MS + LIVENESS_TAIL_DELAY_MS;
        let deadline = Duration::from_millis(total_runner_ms * 3 + 2000);

        // We want to see the first event arrive WHILE the task is still running.
        // Use a flag to check whether the task finished before the first event.
        let first_event = timeout(deadline, rx.recv())
            .await
            .expect("timed out waiting for first RunEvent — likely buffered (old code)")
            .expect("channel closed before first event");

        // Confirm the first event is one of our liveness lines.
        match &first_event {
            RunEvent::Output {
                line, is_stderr, ..
            } => {
                assert!(
                    line.starts_with("liveness-line-"),
                    "unexpected first event line: {line:?}"
                );
                assert!(!is_stderr, "liveness lines must be stdout");
            }
            other => panic!("expected Output event; got: {other:?}"),
        }

        // The compose handle should NOT yet be done — it still has the tail delay
        // to sleep through.  If it's already finished here that means events were
        // buffered (i.e. the inline-send fix is missing/reverted).
        assert!(
            !compose_handle.is_finished(),
            "compose_handle finished BEFORE first event was received — \
             this means events are being buffered (old code path). \
             The inline-send fix must forward events while the SSH op is still running."
        );

        // --- Phase 2: drain remaining events and verify overall correctness ---
        let mut all_events = vec![first_event];
        while let Some(ev) = rx.recv().await {
            all_events.push(ev);
        }

        // All LIVENESS_LINE_COUNT lines must ultimately arrive.
        assert_eq!(
            all_events.len(),
            LIVENESS_LINE_COUNT,
            "expected {LIVENESS_LINE_COUNT} events total; got {}",
            all_events.len()
        );

        // The compose task must complete successfully.
        let compose_result = timeout(Duration::from_secs(5), compose_handle)
            .await
            .expect("compose task timed out")
            .expect("compose task panicked")
            .expect("run_compose_streaming returned Err");

        assert!(compose_result.success, "expected success=true");
        assert_eq!(compose_result.exit_code, 0);
    }
}
