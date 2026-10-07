//! Dispatch of one compose operation through the node's helper, streaming
//! output as `RunEvent`.
//!
//! The helper op `compose.run` (§11.10 of
//! `docs/decisions/node-privileged-helper.md`) locates the project, takes its
//! project lock, and runs `docker compose --progress json` with the verb's
//! fixed words. Its stdout and stderr come back as streams 1 and 2, then
//! `{exit_code}`. The JSON-progress parsing below is the controller's.

use std::collections::HashSet;
use std::time::Instant;

use tokio::sync::mpsc;

use hlctrl_core::error::{HlError, Result};
use hlctrl_core::ssh::SshRunner;
use hlctrl_core::stream_lines::{LineSink, StreamLine};
use hlctrl_priv::proto::docker_ops::{ComposeRun, RunParams};
use hlctrl_priv::proto::types::{ProjectName, ServiceName};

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
// Request builder (pure / unit-testable)
// ---------------------------------------------------------------------------

/// The `compose.run` request for one operation: the target's project, the
/// command's verb, and the target's services (every service of the project
/// when it names none).
///
/// Returns `Err(HlError::InvalidInput)` when the project name or a service
/// name is outside the helper's grammar, or when services are named for a
/// verb that takes none (`down`, `rmi`); nothing is sent.
pub fn run_params(target: &ComposeTarget, cmd: ComposeCmd) -> Result<RunParams> {
    let project = ProjectName::parse(&target.project).map_err(|e| HlError::InvalidInput {
        message: format!("project '{}': {e}", target.project),
    })?;
    let verb = cmd.verb();
    let services = if target.services.is_empty() {
        None
    } else if !verb.takes_services() {
        return Err(HlError::InvalidInput {
            message: format!(
                "services cannot be named for {}: it acts on the whole project",
                verb.words().join(" ")
            ),
        });
    } else {
        Some(
            target
                .services
                .iter()
                .map(|s| {
                    ServiceName::parse(s).map_err(|e| HlError::InvalidInput {
                        message: format!("service '{s}': {e}"),
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        )
    };
    Ok(RunParams {
        project,
        verb,
        services,
    })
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

/// Run one compose op against one target through its node's helper,
/// streaming parsed `RunEvent`s to `tx` as output arrives, and returning the
/// terminal `ComposeResult`.
///
/// Emits `Output` and `Progress` events during the run; does NOT emit
/// `Started`/`Completed` (the scheduler owns those).
///
/// # Exit-code contract
///
/// | `compose.run` outcome              | Return value                          |
/// |------------------------------------|---------------------------------------|
/// | `{exit_code: 0}`                   | `Ok(ComposeResult{success:true, ..})` |
/// | `{exit_code: n}`, `n != 0`         | `Ok(ComposeResult{success:false, exit_code:n, ..})` |
/// | the project lock is held           | `Err(HlError::Locked{..})`            |
/// | node unreachable, helper refusal   | `Err(..)`, the error as it is         |
/// | project outside the name grammar   | `Err(HlError::InvalidInput)`, nothing sent |
///
/// A non-zero compose exit is NOT propagated as an error — the operation ran;
/// the compose command itself failed. The scheduler inspects
/// `ComposeResult::success` to decide what to do next.
pub async fn run_compose_streaming(
    runner: &dyn SshRunner,
    target: &ComposeTarget,
    cmd: ComposeCmd,
    tx: mpsc::Sender<RunEvent>,
) -> Result<ComposeResult> {
    let params = run_params(target, cmd)?;
    let client = runner.priv_client(&target.ssh_host, &target.ssh_user);
    let start = Instant::now();

    // The helper call and the line drain run together: each line is parsed
    // and sent to the caller as it completes, while the call still runs.
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<StreamLine>();
    let call_fut = async move {
        let mut sink = LineSink::new(line_tx);
        let r = client
            .call_streaming::<ComposeRun>(&params, None, &mut sink)
            .await;
        // A last line without a line ending is still a line; dropping the
        // sink then ends the drain.
        sink.finish();
        r
    };

    let key = target.key.clone();
    let drain_fut = async {
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut stdout: Vec<String> = Vec::new();
        let mut stderr: Vec<String> = Vec::new();
        let mut tx_alive = true;
        while let Some(StreamLine { line, is_stderr }) = line_rx.recv().await {
            if let Some(ev) = parse_line(&key, &line, is_stderr) {
                // Track distinct progress IDs for containers_affected.
                if let RunEvent::Progress { ref id, .. } = ev {
                    seen_ids.insert(id.clone());
                }
                // Only stop sending if the caller's receiver has gone away;
                // keep draining so the remote op completes regardless.
                if tx_alive && tx.send(ev).await.is_err() {
                    tx_alive = false;
                }
            }
            if is_stderr {
                stderr.push(line);
            } else {
                stdout.push(line);
            }
        }
        (seen_ids, stdout, stderr)
    };

    let (call_result, (seen_ids, stdout, stderr)) = tokio::join!(call_fut, drain_fut);
    let exit = call_result?;
    let duration_ms = start.elapsed().as_millis() as u64;

    Ok(ComposeResult {
        key: target.key.clone(),
        node: target.node.clone(),
        project: target.project.clone(),
        success: exit.exit_code == 0,
        exit_code: exit.exit_code,
        stdout: stdout.join("\n"),
        stderr: stderr.join("\n"),
        duration_ms,
        // NOTE: best-effort approximation — count of distinct progress `id`s
        // seen during streaming. This may over-count for multi-layer pulls
        // but is consistent with the live-streaming discipline.
        containers_affected: seen_ids.len(),
        lock_busy: false,
        lock_failed: false,
        error: None,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::priv_client::testing::FakeHelper;
    use hlctrl_core::test_nodes::Nodes;
    use hlctrl_priv::proto::docker_ops::{ComposeVerb, ExitResult};
    use hlctrl_priv::proto::error::{ErrorKind, HelperError};
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::stream::{STREAM_ERR, STREAM_OUT};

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

    /// A helper answering `compose.run` by writing `out` to stream 1 and
    /// `err` to stream 2, then exiting with `code`.
    fn helper(out: &'static str, err: &'static str, code: i32) -> FakeHelper {
        let h = FakeHelper::new();
        h.on_ctx::<ComposeRun, _>(move |ctx, _p| {
            if !out.is_empty() {
                ctx.write_output(STREAM_OUT, out.as_bytes())?;
            }
            if !err.is_empty() {
                ctx.write_output(STREAM_ERR, err.as_bytes())?;
            }
            Ok(ExitResult { exit_code: code })
        });
        h
    }

    // -----------------------------------------------------------------------
    // run_params — pure unit tests (no helper needed)
    // -----------------------------------------------------------------------

    #[test]
    fn run_params_carry_project_and_verb() {
        let p = run_params(&make_target(), ComposeCmd::Up).unwrap();
        assert_eq!(p.project.as_str(), "myapp");
        assert_eq!(p.verb, ComposeVerb::Up);
        assert_eq!(p.services, None);
    }

    #[test]
    fn run_params_carry_the_named_services() {
        let t = make_target().with_services(vec!["web".into(), "db".into()]);
        let p = run_params(&t, ComposeCmd::Restart).unwrap();
        let names: Vec<&str> = p
            .services
            .as_ref()
            .unwrap()
            .iter()
            .map(|s| s.as_str())
            .collect();
        assert_eq!(names, ["web", "db"]);
    }

    #[test]
    fn run_params_refuses_bad_service_names_and_verbs_that_take_none() {
        for bad in ["", "-x", "a b", "web;rm", "w*"] {
            let t = make_target().with_services(vec![bad.into()]);
            let r = run_params(&t, ComposeCmd::Up);
            assert!(
                matches!(r, Err(HlError::InvalidInput { .. })),
                "{bad:?}: {r:?}"
            );
        }
        for cmd in [ComposeCmd::Down, ComposeCmd::Rmi] {
            let t = make_target().with_services(vec!["web".into()]);
            let r = run_params(&t, cmd);
            assert!(
                matches!(r, Err(HlError::InvalidInput { .. })),
                "{cmd:?}: {r:?}"
            );
        }
    }

    #[test]
    fn run_params_rmi_is_the_rmi_verb() {
        let p = run_params(&make_target(), ComposeCmd::Rmi).unwrap();
        assert_eq!(p.verb, ComposeVerb::Rmi);
        assert_eq!(p.verb.words(), ["down", "--rmi", "all"]);
    }

    #[test]
    fn run_params_project_outside_the_grammar_is_invalid_input() {
        for bad in ["My App", "-x", "a;b", "", "bad\0name"] {
            let t = ComposeTarget::new("n", bad, "h", "u", "/p");
            let r = run_params(&t, ComposeCmd::Up);
            assert!(
                matches!(r, Err(HlError::InvalidInput { .. })),
                "{bad:?}: {r:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Streaming tests — in-process helper
    // -----------------------------------------------------------------------

    /// A realistic `docker compose --progress json` stdout payload mixing
    /// JSON progress records and plain text.
    const MOCK_STDOUT: &str = concat!(
        // Plain text (non-JSON) — should emit Output{is_stderr:false}
        "Compose up starting...\n",
        // DockerProgress JSON records
        r#"{"id":"sha256:abc","parent_id":null,"status":"Pulling","text":"Pulling image","current":512,"total":1024,"percent":50}"#,
        "\n",
        r#"{"id":"sha256:def","parent_id":"sha256:abc","status":"Done","text":"Pulled","current":null,"total":null,"percent":null}"#,
        "\n",
        // Another plain text line
        "Network created\n",
        // Progress with optional fields
        r#"{"id":"container-1","status":"Started","text":"Started","current":null,"total":null,"percent":null}"#,
    );

    /// Drain a RunEvent receiver until it is empty, returning all events.
    async fn drain(mut rx: mpsc::Receiver<RunEvent>) -> Vec<RunEvent> {
        rx.close();
        let mut events = Vec::new();
        while let Some(e) = rx.recv().await {
            events.push(e);
        }
        events
    }

    async fn run(h: &FakeHelper, cmd: ComposeCmd) -> (Result<ComposeResult>, Vec<RunEvent>) {
        let (tx, rx) = mpsc::channel(64);
        let r = run_compose_streaming(h, &make_target(), cmd, tx).await;
        (r, drain(rx).await)
    }

    #[tokio::test]
    async fn the_request_names_the_project_and_verb() {
        let h = helper("", "", 0);
        run(&h, ComposeCmd::Rebuild).await.0.unwrap();
        let calls = h.calls_of(Method::ComposeRun);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].host, "charlie.lan");
        assert_eq!(
            calls[0].params,
            serde_json::json!({"project": "myapp", "verb": "rebuild"})
        );
    }

    // 1. Progress JSON parsed → RunEvent::Progress with correct fields
    #[tokio::test]
    async fn test_progress_json_parsed() {
        let (r, events) = run(&helper(MOCK_STDOUT, "", 0), ComposeCmd::Up).await;
        r.unwrap();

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

    fn outputs(events: &[RunEvent]) -> Vec<(&str, bool)> {
        events
            .iter()
            .filter_map(|e| match e {
                RunEvent::Output {
                    line, is_stderr, ..
                } => Some((line.as_str(), *is_stderr)),
                _ => None,
            })
            .collect()
    }

    // 2. Non-JSON stdout line → RunEvent::Output{is_stderr:false}
    #[tokio::test]
    async fn test_non_json_stdout_line_is_output() {
        let (r, events) = run(
            &helper("plain text line\nsecond line", "", 0),
            ComposeCmd::Up,
        )
        .await;
        r.unwrap();
        assert_eq!(
            outputs(&events),
            [("plain text line", false), ("second line", false)]
        );
    }

    // 3. Stderr line → RunEvent::Output{is_stderr:true}
    #[tokio::test]
    async fn test_stderr_line_is_output_is_stderr_true() {
        let (r, events) = run(
            &helper("", "error: something went wrong", 0),
            ComposeCmd::Up,
        )
        .await;
        r.unwrap();
        assert_eq!(outputs(&events), [("error: something went wrong", true)]);
    }

    /// A line's own trailing whitespace is data: only the line ending goes.
    #[tokio::test]
    async fn only_the_line_ending_is_removed() {
        let (r, events) = run(&helper("a \t\r\nb\r\r\n", "", 0), ComposeCmd::Up).await;
        r.unwrap();
        assert_eq!(outputs(&events), [("a \t", false), ("b\r", false)]);
    }

    // 4. Exit 0 → ComposeResult{success:true, exit_code:0} with key/node/project
    #[tokio::test]
    async fn test_exit_zero_success() {
        let (r, _) = run(&helper("", "", 0), ComposeCmd::Up).await;
        let result = r.unwrap();
        assert!(result.success, "expected success=true");
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.key, "charlie/myapp");
        assert_eq!(result.node, "charlie");
        assert_eq!(result.project, "myapp");
    }

    // 5. Non-zero compose exit → Ok(ComposeResult{success:false, exit_code:1}), NOT an Err
    #[tokio::test]
    async fn test_nonzero_exit_returns_ok_result_not_err() {
        let (r, _) = run(&helper("", "compose error output\n", 1), ComposeCmd::Up).await;
        let r = r.expect("non-zero compose exit must return Ok, not Err");
        assert!(!r.success, "success must be false");
        assert_eq!(r.exit_code, 1);
        assert_eq!(r.stderr, "compose error output");
    }

    #[tokio::test]
    async fn test_nonzero_exit_code_2_returns_ok_result() {
        let (r, _) = run(&helper("", "service failed to start", 2), ComposeCmd::Up).await;
        let r = r.unwrap();
        assert!(!r.success);
        assert_eq!(r.exit_code, 2);
    }

    // 6. Unreachable node → Err(Unreachable)
    #[tokio::test]
    async fn test_unreachable_node_returns_err() {
        let nodes = Nodes::new().down("charlie.lan", "Connection refused", "refused");
        let (tx, _rx) = mpsc::channel(64);
        let result = run_compose_streaming(&nodes, &make_target(), ComposeCmd::Up, tx).await;
        assert!(
            matches!(result, Err(HlError::Unreachable { .. })),
            "unreachable node must propagate as Err; got: {result:?}"
        );
    }

    /// The helper's project lock held by another operation: `Locked`, as the
    /// helper reported it.
    #[tokio::test]
    async fn a_held_project_lock_is_locked() {
        let h = FakeHelper::new();
        h.on::<ComposeRun, _>(|_| {
            Err(HelperError::new(
                ErrorKind::Locked,
                "project lock myapp is held",
            ))
        });
        let (r, _) = run(&h, ComposeCmd::Up).await;
        match r {
            Err(HlError::Locked { message, .. }) => assert!(message.contains("held"), "{message}"),
            other => panic!("expected Locked; got: {other:?}"),
        }
    }

    // 6b. A project outside the grammar is refused before any call
    #[tokio::test]
    async fn test_invalid_project_returns_err_without_a_call() {
        let h = helper("", "", 0);
        let target = ComposeTarget::new("n", "Bad Project", "h", "u", "/p");
        let (tx, _rx) = mpsc::channel(64);
        let result = run_compose_streaming(&h, &target, ComposeCmd::Up, tx).await;
        assert!(
            matches!(result, Err(HlError::InvalidInput { .. })),
            "{result:?}"
        );
        assert!(h.calls().is_empty());
    }

    // Bonus: DockerWarning JSON on stderr → RunEvent::Output with msg field
    #[tokio::test]
    async fn test_docker_warning_on_stderr_uses_msg_field() {
        let (r, events) = run(
            &helper(
                "",
                r#"{"level":"warning","msg":"image platform mismatch"}"#,
                0,
            ),
            ComposeCmd::Up,
        )
        .await;
        r.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(outputs(&events), [("image platform mismatch", true)]);
    }

    // Bonus: DockerWarning JSON on stdout → RunEvent::Output{is_stderr:false}
    #[tokio::test]
    async fn test_docker_warning_on_stdout_uses_msg_field() {
        let (r, events) = run(
            &helper(
                r#"{"level":"info","msg":"using legacy compose format"}"#,
                "",
                0,
            ),
            ComposeCmd::Up,
        )
        .await;
        r.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(outputs(&events), [("using legacy compose format", false)]);
    }

    // Bonus: mixed output produces the right event types
    #[tokio::test]
    async fn test_mixed_output_correct_event_types() {
        let (r, events) = run(
            &helper(MOCK_STDOUT, "a stderr warning line", 0),
            ComposeCmd::Up,
        )
        .await;
        let result = r.unwrap();

        let progress_count = events
            .iter()
            .filter(|e| matches!(e, RunEvent::Progress { .. }))
            .count();
        let outs = outputs(&events);
        let stdout_output_count = outs.iter().filter(|(_, e)| !e).count();
        let stderr_output_count = outs.iter().filter(|(_, e)| *e).count();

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
        let (r, _) = run(&helper(MOCK_STDOUT, "", 0), ComposeCmd::Up).await;
        // MOCK_STDOUT has 3 progress records with ids: sha256:abc, sha256:def, container-1
        assert_eq!(r.unwrap().containers_affected, 3);
    }

    // -----------------------------------------------------------------------
    // Liveness test — verifies events stream BEFORE the op completes
    //
    // This fails on buffered code (collect, forward after the call returns):
    // the caller's rx would receive zero events until run_compose_streaming
    // returns.
    // -----------------------------------------------------------------------

    const LIVENESS_LINE_COUNT: usize = 3;
    const LIVENESS_INTER_LINE_MS: u64 = 30;
    const LIVENESS_TAIL_DELAY_MS: u64 = 150;

    /// A helper that writes lines with deliberate delays, then waits before
    /// answering, so "first event received" is clearly separated from "op
    /// done".
    fn liveness_helper() -> FakeHelper {
        let h = FakeHelper::new();
        h.on_ctx::<ComposeRun, _>(|ctx, _p| {
            for i in 0..LIVENESS_LINE_COUNT {
                ctx.write_output(STREAM_OUT, format!("liveness-line-{i}\n").as_bytes())?;
                std::thread::sleep(std::time::Duration::from_millis(LIVENESS_INTER_LINE_MS));
            }
            std::thread::sleep(std::time::Duration::from_millis(LIVENESS_TAIL_DELAY_MS));
            Ok(ExitResult { exit_code: 0 })
        });
        h
    }

    #[tokio::test]
    async fn test_liveness_first_event_arrives_before_completion() {
        use std::time::Duration;
        use tokio::time::timeout;

        let runner = liveness_helper();
        let target = make_target();
        let (tx, mut rx) = mpsc::channel::<RunEvent>(16);

        let compose_handle = tokio::spawn(async move {
            run_compose_streaming(&runner, &target, ComposeCmd::Up, tx).await
        });

        let total_runner_ms =
            (LIVENESS_LINE_COUNT as u64) * LIVENESS_INTER_LINE_MS + LIVENESS_TAIL_DELAY_MS;
        let deadline = Duration::from_millis(total_runner_ms * 3 + 2000);

        let first_event = timeout(deadline, rx.recv())
            .await
            .expect("timed out waiting for first RunEvent — likely buffered")
            .expect("channel closed before first event");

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

        assert!(
            !compose_handle.is_finished(),
            "compose_handle finished BEFORE first event was received — \
             events are being buffered instead of forwarded while the op runs"
        );

        let mut all_events = vec![first_event];
        while let Some(ev) = rx.recv().await {
            all_events.push(ev);
        }
        assert_eq!(all_events.len(), LIVENESS_LINE_COUNT);

        let compose_result = timeout(Duration::from_secs(5), compose_handle)
            .await
            .expect("compose task timed out")
            .expect("compose task panicked")
            .expect("run_compose_streaming returned Err");

        assert!(compose_result.success, "expected success=true");
        assert_eq!(compose_result.exit_code, 0);
    }
}
