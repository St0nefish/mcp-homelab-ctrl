//! Dispatch of one compose operation through the node's helper, streaming
//! output as `RunEvent`.
//!
//! The helper op `compose.run` (§11.10 of
//! `docs/node-privileged-helper.md`) locates the project, takes its
//! project lock, and runs `docker compose --progress json` with the verb's
//! fixed words. Its stdout and stderr come back as streams 1 and 2, then
//! `{exit_code}`. A `rebuild` with build options is preceded by the op
//! `compose.build`, which runs `docker compose build` the same way. The
//! JSON-progress parsing below is the controller's.

use std::collections::VecDeque;
use std::time::Instant;

use tokio::sync::mpsc;

use hlctrl_core::error::{HlError, Result};
use hlctrl_core::files::apply::write_holder;
use hlctrl_core::priv_client::{PrivClient, PrivSession, StreamSink};
use hlctrl_core::ssh::SshRunner;
use hlctrl_core::stream_lines::{LineSink, StreamLine};
use hlctrl_priv::proto::Op;
use hlctrl_priv::proto::docker_ops::{
    BuildParams, ComposeBuild, ComposeLocate, ComposeRun, ComposeVerb, ProjectParams,
    RMI_WITHOUT_PROFILES, RunParams,
};
use hlctrl_priv::proto::ops::{LockKey, LockKind, LockMode};
use hlctrl_priv::proto::types::{LockName, ProjectName, ServiceName};

use crate::event::{
    ComposeResult, ComposeStage, ContainerOutcome, ImageStatus, OUTPUT_TAIL_LINES, RunEvent,
};
use crate::model::{BuildOpts, ComposeCmd, ComposeTarget};
use crate::outcome::{OutcomeFold, attach_state, image_status, require_matching_containers};
use crate::scheduler::call_failure;

// ---------------------------------------------------------------------------
// Docker progress / warning wire types
// ---------------------------------------------------------------------------

/// One JSON record emitted by `docker compose --progress json`. Compose
/// writes these to stderr; both streams are parsed.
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
/// on either stream (stderr, or stdout depending on the compose version).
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
/// verb that takes none (`down`, `rmi`) or none for one that needs them
/// (`kill`); nothing is sent.
pub fn run_params(target: &ComposeTarget, cmd: ComposeCmd) -> Result<RunParams> {
    let project = ProjectName::parse(&target.project).map_err(|e| HlError::InvalidInput {
        message: format!("project '{}': {e}", target.project),
    })?;
    let verb = cmd.verb();
    crate::model::require_services(cmd, &target.services)?;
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
        crate::model::check_services(&target.services)?;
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
    if target.force_recreate && !matches!(verb, ComposeVerb::Up | ComposeVerb::Rebuild) {
        return Err(HlError::InvalidInput {
            message: "`force_recreate` is valid for up and rebuild only".to_string(),
        });
    }
    Ok(RunParams {
        role: target.caller.role_for([&project]),
        project,
        verb,
        services,
        force_recreate: target.force_recreate.then_some(true),
    })
}
// ---------------------------------------------------------------------------
// Line parser
// ---------------------------------------------------------------------------

/// Parse a single line from the helper's output stream and return the
/// appropriate `RunEvent`, or `None` for empty/dropped lines.  The caller
/// folds a returned `RunEvent::Progress` into the per-container outcomes.
///
/// Rules, the same for stdout and stderr:
/// 1. Try `DockerProgress` JSON → `RunEvent::Progress`.
/// 2. On parse failure: try `DockerWarning` JSON → `RunEvent::Output` with the
///    `msg` field as the line text.
/// 3. If neither parses and the line is non-empty → `RunEvent::Output`.
/// 4. Empty lines are dropped (returns `None`).
fn parse_line(key: &str, line: &str, is_stderr: bool) -> Option<RunEvent> {
    if line.is_empty() {
        return None;
    }

    // Compose writes its `--progress json` records to stderr (stdout stays
    // empty for most verbs), so both streams are tried.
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
            is_stderr,
        });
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

/// The `compose.build` request that precedes a `rebuild` with build options:
/// the target's project and services and the options. `None` for every
/// command that has no separate build (a `rebuild` without options included).
///
/// # Errors
///
/// As [`run_params`] for the names.
pub fn build_params(target: &ComposeTarget, cmd: ComposeCmd) -> Result<Option<BuildParams>> {
    let opts = cmd.build_opts();
    if !opts.any() {
        return Ok(None);
    }
    let run = run_params(target, cmd)?;
    Ok(Some(BuildParams {
        project: run.project,
        services: run.services,
        no_cache: opts.no_cache,
        pull: opts.pull,
        role: run.role,
    }))
}

/// The last [`OUTPUT_TAIL_LINES`] lines of one stream, and how many older
/// ones were dropped.
#[derive(Default)]
struct Tail {
    lines: VecDeque<String>,
    dropped: u64,
}

impl Tail {
    fn push(&mut self, line: String) {
        if self.lines.len() == OUTPUT_TAIL_LINES {
            self.lines.pop_front();
            self.dropped += 1;
        }
        self.lines.push_back(line);
    }

    fn text(&self) -> String {
        self.lines
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// What a run keeps of its output for the terminal result.
#[derive(Default)]
struct Tails {
    stdout: Tail,
    stderr: Tail,
    /// [`ComposeResult::without_profiles`].
    without_profiles: bool,
}

/// Where a streaming helper call is made: on the node's pooled client (the
/// helper takes and drops the project lock inside the op), or inside a
/// session that already holds it.
enum Conn<'a> {
    Client(&'a PrivClient),
    Session(&'a mut PrivSession),
}

impl Conn<'_> {
    async fn call_streaming<O: Op>(
        &mut self,
        params: &O::Params,
        sink: &mut dyn StreamSink,
    ) -> Result<O::Result> {
        match self {
            Conn::Client(c) => c.call_streaming::<O>(params, None, sink).await,
            Conn::Session(s) => s.call_streaming::<O>(params, None, sink).await,
        }
    }
}

/// One streaming helper call: each output line is parsed and sent to `tx` as
/// it completes while the call still runs, folded into `fold` when given (a
/// build's progress is not a container's), and kept in `tails`.
async fn stream_op<O: Op>(
    conn: &mut Conn<'_>,
    params: &O::Params,
    key: &str,
    tx: &mpsc::Sender<RunEvent>,
    mut fold: Option<&mut OutcomeFold>,
    tails: &mut Tails,
) -> Result<O::Result> {
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<StreamLine>();
    let call_fut = async move {
        let mut sink = LineSink::new(line_tx);
        let r = conn.call_streaming::<O>(params, &mut sink).await;
        // A last line without a line ending is still a line; dropping the
        // sink then ends the drain.
        sink.finish();
        r
    };
    let drain_fut = async {
        let mut tx_alive = true;
        while let Some(StreamLine {
            line, is_stderr, ..
        }) = line_rx.recv().await
        {
            if let Some(ev) = parse_line(key, &line, is_stderr) {
                if let (
                    Some(fold),
                    RunEvent::Progress {
                        id, status, text, ..
                    },
                ) = (fold.as_deref_mut(), &ev)
                {
                    fold.record(id, status, text);
                }
                // Only stop sending if the caller's receiver has gone away;
                // keep draining so the remote op completes regardless.
                if tx_alive && tx.send(ev).await.is_err() {
                    tx_alive = false;
                }
            }
            if is_stderr {
                tails.without_profiles |= line == RMI_WITHOUT_PROFILES;
                tails.stderr.push(line);
            } else {
                tails.stdout.push(line);
            }
        }
    };
    let (call_result, ()) = tokio::join!(call_fut, drain_fut);
    call_result
}

/// Run one compose op against one target through its node's helper,
/// streaming parsed `RunEvent`s to `tx` as output arrives, and returning the
/// terminal `ComposeResult`.
///
/// Emits `Output` and `Progress` events during the run; does NOT emit
/// `Started`/`Completed` (the scheduler owns those).
///
/// A `rebuild` with build options is two helper calls on the one event
/// stream: `compose.build`, then `compose.run`. Both are made inside one
/// `lock.session` holding the project's EX lock ([`BUILD_LOCK_WAIT_MS`], the
/// wait an op's own lock takes), so no file edit or other compose op lands
/// between the build and the `up`. A build that exits non-zero or fails to
/// run ends the operation: the `up` is not sent, and the result has
/// `stage: build`. Otherwise the result is the `up`'s, with `stage: up`. Any
/// other run is one `compose.run` call, which takes and drops the lock itself.
///
/// The result keeps the last [`OUTPUT_TAIL_LINES`] lines of each of stdout
/// and stderr (`dropped_lines` counts the rest); the event stream carries
/// every line.
///
/// # Result contract
///
/// | Outcome                            | Return value                          |
/// |------------------------------------|---------------------------------------|
/// | `{exit_code: 0}`                   | `Ok(ComposeResult{success:true, ..})` |
/// | `{exit_code: n}`, `n != 0`         | `Ok(ComposeResult{success:false, exit_code:n, ..})` |
/// | a helper call failed (the project lock held, node unreachable, a refusal) | `Ok(ComposeResult{success:false, ..})` with `error` (the typed envelope), `lock_busy` / `lock_failed` and, for a two-step run, the `stage`; `stdout` and `dropped_lines` keep what was streamed |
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
    let build = build_params(target, cmd)?;
    let client = runner.priv_client(&target.ssh_host, &target.ssh_user);
    let start = Instant::now();
    let key = target.key.as_str();
    let mut tails = Tails::default();

    // The build step, inside the session that holds the project lock for the
    // `up` as well. The stage is reported only for a run that has one.
    let two_step = build.is_some();
    let mut session = None;
    if let Some(bp) = &build {
        let mut s = match open_build_session(&client, target, &params.project).await {
            Ok(s) => s,
            Err(e) => {
                return Ok(failed(target, start, e, Some(ComposeStage::Build), &tails));
            }
        };
        let built =
            stream_op::<ComposeBuild>(&mut Conn::Session(&mut s), bp, key, &tx, None, &mut tails)
                .await;
        match built {
            Err(e) => return Ok(failed(target, start, e, Some(ComposeStage::Build), &tails)),
            Ok(exit) if exit.exit_code != 0 => {
                return Ok(finished(
                    target,
                    start,
                    exit.exit_code,
                    &tails,
                    Some(ComposeStage::Build),
                    Vec::new(),
                    None,
                ));
            }
            Ok(_) => {}
        }
        session = Some(s);
    }

    let stage = two_step.then_some(ComposeStage::Up);
    let mut fold = OutcomeFold::default();
    let mut conn = match session.as_mut() {
        Some(s) => Conn::Session(s),
        None => Conn::Client(&client),
    };
    let ran =
        stream_op::<ComposeRun>(&mut conn, &params, key, &tx, Some(&mut fold), &mut tails).await;
    // The lock is released with the `up`, before the state reads below.
    drop(session);
    let exit = match ran {
        Ok(exit) => exit,
        Err(e) => return Ok(failed(target, start, e, stage, &tails)),
    };
    let mut containers = fold.finish();
    if exit.exit_code == 0
        && let Err(e) = require_matching_containers(runner, target, cmd, &containers).await
    {
        return Ok(failed(target, start, e, stage, &tails));
    }
    attach_state(runner, target, &mut containers).await;
    // A pull changes images, not containers: say which containers `up -d`
    // would now put on a new image.
    let image_status = match cmd {
        ComposeCmd::Pull => Some(image_status(runner, target).await),
        _ => None,
    };
    Ok(finished(
        target,
        start,
        exit.exit_code,
        &tails,
        stage,
        containers,
        image_status,
    ))
}

/// Build `target`'s images and start nothing (`compose.build` alone). The
/// result is as [`run_compose_streaming`]'s, its `stage` `build`.
///
/// # Errors
///
/// As [`run_params`] for the names.
pub async fn build_only(
    runner: &dyn SshRunner,
    target: &ComposeTarget,
    opts: BuildOpts,
    tx: mpsc::Sender<RunEvent>,
) -> Result<ComposeResult> {
    let run = run_params(target, ComposeCmd::Rebuild(opts))?;
    let params = BuildParams {
        project: run.project,
        services: run.services,
        no_cache: opts.no_cache,
        pull: opts.pull,
        role: run.role,
    };
    let client = runner.priv_client(&target.ssh_host, &target.ssh_user);
    let start = Instant::now();
    let mut tails = Tails::default();
    let mut conn = Conn::Client(&client);
    let ran =
        stream_op::<ComposeBuild>(&mut conn, &params, &target.key, &tx, None, &mut tails).await;
    let stage = Some(ComposeStage::Build);
    Ok(match ran {
        Ok(exit) => finished(
            target,
            start,
            exit.exit_code,
            &tails,
            stage,
            Vec::new(),
            None,
        ),
        Err(e) => failed(target, start, e, stage, &tails),
    })
}

/// How long the session of a two-step run waits for the project lock: 30
/// seconds, the protocol's maximum `wait_ms` and the wait the helper gives an
/// op's own lock (`lock::OP_WAIT`, which is that maximum), so a busy project
/// fails as `locked` after the same time whether the run is one step or two.
pub const BUILD_LOCK_WAIT_MS: u32 = 30_000;

/// Open the session a two-step run makes both its calls in: EX on the
/// project's lock, which the helper reuses for each op's own lock instead of
/// taking it again. The key is the project's top-level directory, as the
/// helper locates it (`compose.locate`), never the caller's string. A busy
/// project is `HlError::Locked`.
async fn open_build_session(
    client: &PrivClient,
    target: &ComposeTarget,
    project: &ProjectName,
) -> Result<PrivSession> {
    let located = client
        .call::<ComposeLocate>(&ProjectParams {
            project: project.clone(),
        })
        .await?;
    let name = LockName::parse(located.dir.rel.first()).map_err(|e| HlError::InvalidInput {
        message: format!("project '{}': lock name: {e}", target.project),
    })?;
    let holder = write_holder(target.holder_tool, "compose.rebuild", None);
    client
        .session(
            vec![LockKey {
                kind: LockKind::Project,
                name: name.as_str().to_ascii_lowercase(),
                mode: LockMode::Ex,
            }],
            BUILD_LOCK_WAIT_MS,
            holder,
        )
        .await
}

/// The result of a run whose helper call failed: the typed error in
/// `error`, and what was streamed before it kept in `stdout` and
/// `dropped_lines` (`stderr` stays hlctrl's own diagnostic, never compose
/// output). A tenant's content refusal (`bind_denied`) says what the call
/// consulted ([`hlctrl_core::consulted::annotate`]).
fn failed(
    target: &ComposeTarget,
    start: Instant,
    mut e: HlError,
    stage: Option<ComposeStage>,
    tails: &Tails,
) -> ComposeResult {
    hlctrl_core::consulted::annotate(&mut e, &target.caller, &target.node, &target.project);
    ComposeResult {
        stdout: tails.stdout.text(),
        duration_ms: start.elapsed().as_millis() as u64,
        dropped_lines: tails.stdout.dropped + tails.stderr.dropped,
        without_profiles: tails.without_profiles,
        ..call_failure(target, &e, stage)
    }
}

/// The terminal result of a run whose last helper call returned `exit_code`.
fn finished(
    target: &ComposeTarget,
    start: Instant,
    exit_code: i32,
    tails: &Tails,
    stage: Option<ComposeStage>,
    containers: Vec<ContainerOutcome>,
    image_status: Option<ImageStatus>,
) -> ComposeResult {
    ComposeResult {
        key: target.key.clone(),
        node: target.node.clone(),
        project: target.project.clone(),
        success: exit_code == 0,
        exit_code,
        stdout: tails.stdout.text(),
        stderr: tails.stderr.text(),
        duration_ms: start.elapsed().as_millis() as u64,
        containers,
        image_status,
        lock_busy: false,
        lock_failed: false,
        stage,
        dropped_lines: tails.stdout.dropped + tails.stderr.dropped,
        without_profiles: tails.without_profiles,
        error: None,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Completion, ContainerAction};
    use hlctrl_core::priv_client::testing::FakeHelper;
    use hlctrl_core::test_nodes::Nodes;
    use hlctrl_priv::proto::docker_ops::{ComposeVerb, ExitResult, LocateResult, ProjectSource};
    use hlctrl_priv::proto::error::{ErrorKind, HelperError};
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::stream::{STREAM_ERR, STREAM_OUT};
    use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};

    /// Build a test target with predictable fields.
    fn make_target() -> ComposeTarget {
        ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "deploy",
            "/opt/myapp/docker-compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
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
            Ok(ExitResult {
                exit_code: code,
                redactions: 0,
            })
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
    fn run_params_refuses_more_services_than_the_helper_takes() {
        use hlctrl_priv::proto::docker_ops::RUN_SERVICES_MAX;
        let names = |n: usize| (0..n).map(|i| format!("svc{i}")).collect::<Vec<_>>();
        let t = make_target().with_services(names(RUN_SERVICES_MAX));
        assert!(run_params(&t, ComposeCmd::Up).is_ok());
        let t = make_target().with_services(names(RUN_SERVICES_MAX + 1));
        let r = run_params(&t, ComposeCmd::Up);
        assert!(matches!(r, Err(HlError::InvalidInput { .. })), "{r:?}");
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
            let t = ComposeTarget::new(
                "n",
                bad,
                "h",
                "u",
                "/p",
                hlctrl_core::caller::CallerRole::Admin,
            );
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
        run(&h, ComposeCmd::Rebuild(Default::default()))
            .await
            .0
            .unwrap();
        let calls = h.calls_of(Method::ComposeRun);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].host, "box4.lan");
        assert_eq!(
            calls[0].params,
            serde_json::json!({"role": "admin", "project": "myapp", "verb": "rebuild"})
        );
    }

    // -----------------------------------------------------------------------
    // rebuild with build options: compose.build, then compose.run
    // -----------------------------------------------------------------------

    use crate::model::BuildOpts;

    const BOTH: BuildOpts = BuildOpts {
        no_cache: true,
        pull: true,
    };

    /// A helper answering `compose.build` with `build_code` and
    /// `compose.run` with `run_code`, each writing a line naming itself.
    fn two_step_helper(build_code: i32, run_code: i32) -> FakeHelper {
        let h = FakeHelper::new();
        h.on::<ComposeLocate, _>(|_| {
            Ok(LocateResult {
                dir: PathRef {
                    root: RootName::parse("apps").unwrap(),
                    rel: RelPath::parse("myapp").unwrap(),
                },
                files: vec![RelPath::parse("compose.yaml").unwrap()],
                from: ProjectSource::Probe,
            })
        });
        h.on_ctx::<ComposeBuild, _>(move |ctx, _p| {
            ctx.write_output(STREAM_ERR, b"build output\n")?;
            Ok(ExitResult {
                exit_code: build_code,
                redactions: 0,
            })
        });
        h.on_ctx::<ComposeRun, _>(move |ctx, _p| {
            ctx.write_output(STREAM_ERR, b"up output\n")?;
            Ok(ExitResult {
                exit_code: run_code,
                redactions: 0,
            })
        });
        h
    }

    #[tokio::test]
    async fn rebuild_without_options_is_one_compose_run_and_no_stage() {
        let h = two_step_helper(0, 0);
        let (r, _) = run(&h, ComposeCmd::Rebuild(BuildOpts::default())).await;
        let r = r.unwrap();
        assert_eq!(h.methods(), [Method::ComposeRun]);
        assert_eq!(r.stage, None);
        assert_eq!(
            h.calls_of(Method::ComposeRun)[0].params,
            serde_json::json!({"role": "admin", "project": "myapp", "verb": "rebuild"})
        );
    }

    #[tokio::test]
    async fn rebuild_with_options_builds_then_runs_on_one_event_stream() {
        let h = two_step_helper(0, 0);
        let t = make_target().with_services(vec!["web".into()]);
        let (tx, rx) = mpsc::channel(64);
        let r = run_compose_streaming(&h, &t, ComposeCmd::Rebuild(BOTH), tx)
            .await
            .unwrap();
        assert_eq!(
            h.methods(),
            [
                Method::ComposeLocate,
                Method::ComposeBuild,
                Method::ComposeRun
            ]
        );
        assert_eq!(
            h.calls_of(Method::ComposeBuild)[0].params,
            serde_json::json!({"role": "admin",
                "project": "myapp", "services": ["web"], "no_cache": true, "pull": true
            })
        );
        // The run carries no options: its params are master's shape.
        assert_eq!(
            h.calls_of(Method::ComposeRun)[0].params,
            serde_json::json!({"role": "admin", "project": "myapp", "verb": "rebuild", "services": ["web"]})
        );
        assert!(r.success);
        assert_eq!(r.stage, Some(ComposeStage::Up));
        let lines: Vec<String> = drain(rx)
            .await
            .into_iter()
            .filter_map(|e| match e {
                RunEvent::Output { line, .. } => Some(line),
                _ => None,
            })
            .collect();
        assert_eq!(lines, ["build output", "up output"]);
    }

    #[tokio::test]
    async fn only_the_set_option_is_sent_to_the_build() {
        let h = two_step_helper(0, 0);
        let opts = BuildOpts {
            no_cache: false,
            pull: true,
        };
        run(&h, ComposeCmd::Rebuild(opts)).await.0.unwrap();
        assert_eq!(
            h.calls_of(Method::ComposeBuild)[0].params,
            serde_json::json!({"role": "admin", "project": "myapp", "pull": true})
        );
        assert!(
            build_params(&make_target(), ComposeCmd::Up)
                .unwrap()
                .is_none()
        );
        assert!(
            build_params(&make_target(), ComposeCmd::Rebuild(BuildOpts::default()))
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_failed_build_stops_before_the_up_and_reports_stage_build() {
        let h = two_step_helper(3, 0);
        let (r, _) = run(&h, ComposeCmd::Rebuild(BOTH)).await;
        let r = r.unwrap();
        assert_eq!(
            h.methods(),
            [Method::ComposeLocate, Method::ComposeBuild],
            "compose.run never sent"
        );
        assert!(!r.success);
        assert_eq!(r.exit_code, 3);
        assert_eq!(r.stage, Some(ComposeStage::Build));
        assert_eq!(r.stderr, "build output");
        assert!(r.containers.is_empty() && r.error.is_none());
    }

    #[tokio::test]
    async fn a_failed_up_after_a_good_build_reports_stage_up() {
        let h = two_step_helper(0, 5);
        let (r, _) = run(&h, ComposeCmd::Rebuild(BOTH)).await;
        let r = r.unwrap();
        assert_eq!(
            h.methods(),
            [
                Method::ComposeLocate,
                Method::ComposeBuild,
                Method::ComposeRun
            ]
        );
        assert!(!r.success);
        assert_eq!(r.exit_code, 5);
        assert_eq!(r.stage, Some(ComposeStage::Up));
        assert_eq!(r.stderr, "build output\nup output");
    }

    /// A helper that predates `compose.build` answers
    /// `unsupported_operation`: the run ends at the build stage with the typed
    /// error, and the `up` is not sent.
    #[tokio::test]
    async fn a_build_the_helper_cannot_run_is_a_build_stage_error() {
        let h = two_step_helper(0, 0);
        h.on::<ComposeBuild, _>(|_| {
            Err(HelperError::new(
                ErrorKind::UnsupportedOperation,
                "compose.build is not served",
            ))
        });
        let (r, _) = run(&h, ComposeCmd::Rebuild(BOTH)).await;
        let r = r.unwrap();
        assert_eq!(h.methods(), [Method::ComposeLocate, Method::ComposeBuild]);
        assert!(!r.success);
        assert_eq!(r.stage, Some(ComposeStage::Build));
        let e = r.error.expect("the call's error");
        assert_eq!(e["error"], "unsupported_operation", "{e}");
        // The envelope tells the caller to update the node's helper.
        assert_eq!(e["hints"][0]["rule"], "compose.build", "{e}");
        assert!(
            e["hints"][0]["text"]
                .as_str()
                .unwrap()
                .contains("homelab_helper_update"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn the_result_keeps_the_last_lines_of_each_stream_and_counts_the_rest() {
        let total = OUTPUT_TAIL_LINES + 500;
        let h = FakeHelper::new();
        h.on_ctx::<ComposeRun, _>(move |ctx, _p| {
            let out: String = (0..total).map(|i| format!("o{i}\n")).collect();
            ctx.write_output(STREAM_OUT, out.as_bytes())?;
            ctx.write_output(STREAM_ERR, b"e0\ne1\n")?;
            Ok(ExitResult {
                exit_code: 1,
                redactions: 0,
            })
        });
        let (tx, rx) = mpsc::channel(total + 16);
        let r = run_compose_streaming(&h, &make_target(), ComposeCmd::Up, tx)
            .await
            .unwrap();
        let kept: Vec<&str> = r.stdout.lines().collect();
        assert_eq!(kept.len(), OUTPUT_TAIL_LINES);
        assert_eq!(kept[0], "o500");
        assert_eq!(kept[OUTPUT_TAIL_LINES - 1], format!("o{}", total - 1));
        assert_eq!(r.stderr, "e0\ne1");
        assert_eq!(r.dropped_lines, 500);
        // The event stream carries every line.
        let events = drain(rx).await;
        assert_eq!(events.len(), total + 2);
    }

    #[tokio::test]
    async fn a_run_that_dropped_nothing_says_nothing() {
        let (r, _) = run(&helper("a\n", "b\n", 0), ComposeCmd::Up).await;
        let r = r.unwrap();
        assert_eq!(r.dropped_lines, 0);
        let v = serde_json::to_value(&r).unwrap();
        assert!(v.get("dropped_lines").is_none() && v.get("stage").is_none());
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
        assert_eq!(result.key, "box4/myapp");
        assert_eq!(result.node, "box4");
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

    // 6. Unreachable node → a failed result carrying the typed `unreachable` error
    #[tokio::test]
    async fn test_unreachable_node_is_a_failed_result_with_the_typed_error() {
        let nodes = Nodes::new().down("box4.lan", "Connection refused", "refused");
        let (tx, _rx) = mpsc::channel(64);
        let r = run_compose_streaming(&nodes, &make_target(), ComposeCmd::Up, tx)
            .await
            .expect("a call failure is a result");
        assert!(!r.success);
        assert_eq!(r.stage, None);
        let e = r.error.expect("the call's error");
        assert_eq!(e["error"], "unreachable", "{e}");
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
        let r = r.expect("a call failure is a result");
        assert!(!r.success && r.lock_busy && !r.lock_failed);
        assert_eq!(r.stage, None);
        let e = r.error.expect("the call's error");
        assert_eq!(e["error"], "locked", "{e}");
        assert!(e["message"].as_str().unwrap().contains("held"), "{e}");
    }

    /// A tenant's run the helper refuses (`bind_denied`) says what its call
    /// consulted (`data.allowance`); an admin's refusal does not.
    #[tokio::test]
    async fn a_tenant_bind_denied_run_says_what_it_consulted() {
        let refusing = || {
            let h = FakeHelper::new();
            h.on::<ComposeRun, _>(|_| {
                Err(
                    HelperError::new(ErrorKind::BindDenied, "the compose check refuses: x").with(
                        "violations",
                        serde_json::json!([
                        {"kind": "bind", "path": "/x", "rule": "not_allowed",
                         "lift": "allowance:binds"}]),
                    ),
                )
            });
            h
        };
        let h = refusing();
        let mut target = make_target();
        target.caller =
            hlctrl_core::caller::CallerRole::Tenant(hlctrl_core::caller::TenantAllowance::none());
        let (tx, _rx) = mpsc::channel(64);
        let r = run_compose_streaming(&h, &target, ComposeCmd::Up, tx)
            .await
            .expect("a call failure is a result");
        let e = r.error.expect("the call's error");
        assert_eq!(e["kind"], "bind_denied", "{e}");
        assert_eq!(
            e["data"]["allowance"]["text"],
            "allowance: empty (no rule with a compose allowance covers box4/myapp)",
            "{e}"
        );
        let h = refusing();
        let (r, _) = run(&h, ComposeCmd::Up).await;
        let e = r.unwrap().error.expect("the call's error");
        assert!(e["data"].get("allowance").is_none(), "{e}");
    }

    /// A two-step run on a busy project fails as `locked` when the session
    /// cannot take the lock, at the build stage, and runs nothing.
    #[tokio::test]
    async fn a_busy_project_fails_a_two_step_run_as_locked_before_the_build() {
        let h = two_step_helper(0, 0);
        h.fail_sessions(HelperError::new(
            ErrorKind::Locked,
            "project lock myapp is held",
        ));
        let (r, _) = run(&h, ComposeCmd::Rebuild(BOTH)).await;
        let r = r.expect("a call failure is a result");
        assert!(!r.success && r.lock_busy);
        assert_eq!(r.stage, Some(ComposeStage::Build));
        let e = r.error.expect("the call's error");
        assert_eq!(e["error"], "locked", "{e}");
        assert_eq!(h.methods(), [Method::ComposeLocate]);
        assert_eq!(h.sessions().len(), 1);
    }

    /// Both steps of a two-step run are made inside the one session that
    /// holds the project's EX lock, waiting as long as an op's own lock does;
    /// a run of one step opens no session.
    #[tokio::test]
    async fn a_two_step_run_makes_both_calls_in_one_session_holding_the_lock() {
        let h = two_step_helper(0, 0);
        let (r, _) = run(&h, ComposeCmd::Rebuild(BOTH)).await;
        assert!(r.unwrap().success);
        let sessions = h.sessions();
        assert_eq!(sessions.len(), 1);
        let p = &sessions[0].params;
        assert_eq!(p.keys.len(), 1);
        assert_eq!(p.keys[0].name, "myapp");
        assert_eq!(p.keys[0].kind, hlctrl_priv::proto::ops::LockKind::Project);
        assert_eq!(p.keys[0].mode, hlctrl_priv::proto::ops::LockMode::Ex);
        assert_eq!(p.wait_ms, BUILD_LOCK_WAIT_MS);
        assert_eq!(p.holder.op, "compose.rebuild");
        assert_eq!(p.holder.tool, hlctrl_priv::proto::ops::HolderTool::Cli);
        let in_session = |m| h.calls_of(m)[0].in_session;
        assert!(in_session(Method::ComposeBuild));
        assert!(in_session(Method::ComposeRun));
        assert!(!in_session(Method::ComposeLocate), "the lookup is outside");

        let h = two_step_helper(0, 0);
        run(&h, ComposeCmd::Up).await.0.unwrap();
        assert!(h.sessions().is_empty());
        assert!(!h.calls_of(Method::ComposeRun)[0].in_session);
    }

    /// The lock is the project's top-level directory as the helper locates
    /// it, lowercased, not the compose project name.
    #[tokio::test]
    async fn the_session_locks_the_directory_the_helper_names() {
        let h = two_step_helper(0, 0);
        h.on::<ComposeLocate, _>(|_| {
            Ok(LocateResult {
                dir: PathRef {
                    root: RootName::parse("apps").unwrap(),
                    rel: RelPath::parse("Stacks/other").unwrap(),
                },
                files: vec![RelPath::parse("compose.yaml").unwrap()],
                from: ProjectSource::Probe,
            })
        });
        run(&h, ComposeCmd::Rebuild(BOTH)).await.0.unwrap();
        assert_eq!(h.sessions()[0].params.keys[0].name, "stacks");
    }

    /// A call that fails after output was streamed keeps the stdout it
    /// collected beside the typed error.
    #[tokio::test]
    async fn a_failed_call_keeps_the_stdout_already_streamed() {
        let h = FakeHelper::new();
        h.on_ctx::<ComposeRun, _>(|ctx, _p| {
            ctx.write_output(STREAM_OUT, b"partial\n")?;
            Err(HelperError::new(ErrorKind::LimitExceeded, "too long"))
        });
        let (r, _) = run(&h, ComposeCmd::Up).await;
        let r = r.unwrap();
        assert!(!r.success);
        assert_eq!(r.stdout, "partial");
        assert!(r.error.is_some());
    }

    // 6b. A project outside the grammar is refused before any call
    #[tokio::test]
    async fn test_invalid_project_returns_err_without_a_call() {
        let h = helper("", "", 0);
        let target = ComposeTarget::new(
            "n",
            "Bad Project",
            "h",
            "u",
            "/p",
            hlctrl_core::caller::CallerRole::Admin,
        );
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

    // A float percent (`u8` cannot represent 45.6) must not make serde fail
    // the whole record and fall through to a plain Output event — it must
    // remain a Progress event.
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

    // -----------------------------------------------------------------------
    // Per-container outcomes. The progress fixtures are `docker compose
    // --progress json` output captured from a real compose run, which writes
    // them to stderr; stdout stays empty.
    // -----------------------------------------------------------------------

    const RESTART_ERR: &str = concat!(
        r#"{"id":"Container myapp-web-1","status":"Working","text":"Restarting"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Done","text":"Started"}"#,
        "\n",
    );

    const UP_RECREATE_ERR: &str = concat!(
        r#"{"id":"Container myapp-db-1","status":"Done","text":"Running"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Working","text":"Recreate"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Done","text":"Recreated"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Working","text":"Starting"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Done","text":"Started"}"#,
        "\n",
    );

    const UP_FAILED_ERR: &str = concat!(
        r#"{"id":"Network myapp_default","status":"Working","text":"Creating"}"#,
        "\n",
        r#"{"id":"Network myapp_default","status":"Done","text":"Created"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Working","text":"Creating"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Done","text":"Created"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Working","text":"Starting"}"#,
        "\n",
        r#"{"error":true,"message":"Error response from daemon: exec: \"/nonexistent\": no such file"}"#,
        "\n",
    );

    const DOWN_ERR: &str = concat!(
        r#"{"id":"Container myapp-web-1","status":"Working","text":"Stopping"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Done","text":"Stopped"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Working","text":"Removing"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Done","text":"Removed"}"#,
        "\n",
        r#"{"id":"Network myapp_default","status":"Working","text":"Removing"}"#,
        "\n",
        r#"{"id":"Network myapp_default","status":"Done","text":"Removed"}"#,
        "\n",
    );

    const PULL_ERR: &str = concat!(
        r#"{"id":"Image alpine","status":"Working","text":"Pulling"}"#,
        "\n",
        r#"{"id":"7b229517ed22","parent_id":"Image alpine","status":"Working","text":"Pulling fs layer","details":"0B"}"#,
        "\n",
        r#"{"id":"7b229517ed22","parent_id":"Image alpine","status":"Done","text":"Pull complete","details":"0B","percent":100}"#,
        "\n",
        r#"{"id":"Image alpine","status":"Done","text":"Pulled"}"#,
        "\n",
    );

    fn row(name: &str, service: &str) -> hlctrl_priv::proto::docker_ops::ContainerRow {
        hlctrl_priv::proto::docker_ops::ContainerRow {
            id: "0".repeat(64),
            name: name.to_string(),
            state: "running".into(),
            status: "Up 1 second".into(),
            image: "img:latest".into(),
            project: Some("myapp".into()),
            service: Some(service.into()),
            working_dir: None,
            config_files: None,
            ports: vec![],
        }
    }

    fn detail(
        name: &str,
        status: &str,
        exit_code: i64,
        health: Option<&str>,
    ) -> hlctrl_priv::proto::docker_ops::ContainerDetail {
        use hlctrl_priv::proto::docker_ops::{ContainerDetail, DetailHealth, DetailState};
        ContainerDetail {
            env_withheld: 0,
            id: "0".repeat(64),
            name: name.into(),
            image_ref: "img:latest".into(),
            state: DetailState {
                status: status.into(),
                exit_code,
                restart_count: 0,
                started_at: "2026-10-27T14:02:11Z".into(),
                finished_at: "0001-01-01T00:00:00Z".into(),
                oom_killed: false,
                error: String::new(),
            },
            health: health.map(|h| DetailHealth {
                status: h.into(),
                failing_streak: 0,
                log: vec![],
            }),
            env: vec![],
            mounts: vec![],
            networks: vec![],
            labels: Default::default(),
            restart_policy: "no".into(),
            truncated: false,
            redactions: 0,
            scrub_incomplete: false,
        }
    }

    /// Answer `docker.ps` with the containers `(name, service, status, exit
    /// code, health)` and `docker.container_detail` with their state.
    fn with_containers(
        h: FakeHelper,
        containers: Vec<(
            &'static str,
            &'static str,
            &'static str,
            i64,
            Option<&'static str>,
        )>,
    ) -> FakeHelper {
        use hlctrl_priv::proto::docker_ops::{DockerContainerDetail, DockerPs};
        let rows: Vec<_> = containers.iter().map(|c| row(c.0, c.1)).collect();
        h.on::<DockerPs, _>(move |_| Ok(rows.clone()));
        h.on::<DockerContainerDetail, _>(move |p| {
            containers
                .iter()
                .find(|c| c.0 == p.container.as_str())
                .map(|c| detail(c.0, c.2, c.3, c.4))
                .ok_or_else(|| HelperError::new(ErrorKind::NotFound, "no such container"))
        });
        h
    }

    #[tokio::test]
    async fn restart_progress_on_stderr_reports_the_container_and_its_state() {
        let h = with_containers(
            helper("", RESTART_ERR, 0),
            vec![("myapp-web-1", "web", "running", 0, Some("starting"))],
        );
        let (r, events) = run(&h, ComposeCmd::Restart).await;
        let r = r.unwrap();

        assert_eq!(r.containers.len(), 1, "{:?}", r.containers);
        let c = &r.containers[0];
        assert_eq!(c.name, "myapp-web-1");
        assert_eq!(c.service.as_deref(), Some("web"));
        assert_eq!(c.action, ContainerAction::Restarted);
        assert_eq!(c.completion, Completion::Done);
        assert_eq!(c.reported, ["Restarting", "Started"]);
        let s = c.state.as_ref().expect("state is read after the run");
        assert_eq!((s.status.as_str(), s.exit_code), ("running", 0));
        assert_eq!(s.health.as_deref(), Some("starting"));
        assert!(c.state_error.is_none());
        assert_eq!(r.containers_changed(), 1);

        // The stderr records are Progress events, not raw stderr Output.
        let progress = events
            .iter()
            .filter(|e| matches!(e, RunEvent::Progress { .. }))
            .count();
        assert_eq!(progress, 2);
        assert!(outputs(&events).is_empty());
    }

    #[tokio::test]
    async fn up_distinguishes_a_recreated_container_from_one_left_running() {
        let h = with_containers(
            helper("", UP_RECREATE_ERR, 0),
            vec![
                ("myapp-db-1", "db", "running", 0, None),
                ("myapp-web-1", "web", "running", 0, None),
            ],
        );
        let r = run(&h, ComposeCmd::Up).await.0.unwrap();

        let by_name = |n: &str| r.containers.iter().find(|c| c.name == n).unwrap();
        assert_eq!(by_name("myapp-db-1").action, ContainerAction::Unchanged);
        assert_eq!(by_name("myapp-web-1").action, ContainerAction::Recreated);
        assert_eq!(r.containers_changed(), 1);
        assert_eq!(r.containers[0].name, "myapp-db-1", "compose's order");
    }

    #[tokio::test]
    async fn a_failed_start_is_incomplete_and_its_state_is_reported() {
        let h = with_containers(
            helper("", UP_FAILED_ERR, 1),
            vec![("myapp-web-1", "web", "created", 0, None)],
        );
        let (r, events) = run(&h, ComposeCmd::Up).await;
        let r = r.unwrap();

        assert!(!r.success);
        assert_eq!(r.containers.len(), 1, "the network is not a container");
        let c = &r.containers[0];
        assert_eq!(c.action, ContainerAction::Created);
        assert_eq!(c.completion, Completion::Incomplete);
        assert_eq!(c.state.as_ref().unwrap().status, "created");
        // The error record has no id: raw output, not Progress.
        assert!(
            outputs(&events)
                .iter()
                .any(|(l, _)| l.contains("no such file"))
        );
    }

    /// `docker compose kill --progress json` on one service.
    const KILL_ERR: &str = concat!(
        r#"{"id":"Container myapp-web-1","status":"Working","text":"Killing"}"#,
        "\n",
        r#"{"id":"Container myapp-web-1","status":"Done","text":"Killed"}"#,
        "\n",
    );

    #[tokio::test]
    async fn a_kill_sends_its_signal_for_the_named_services_and_reports_the_state_after() {
        use hlctrl_priv::proto::docker_ops::Signal;
        let h = with_containers(
            helper("", KILL_ERR, 0),
            vec![("myapp-web-1", "web", "exited", 137, None)],
        );
        let (tx, rx) = mpsc::channel(64);
        let t = make_target().with_services(vec!["web".into()]);
        let r = run_compose_streaming(&h, &t, ComposeCmd::Kill(Signal::Kill), tx)
            .await
            .unwrap();
        drain(rx).await;
        assert_eq!(
            h.calls_of(Method::ComposeRun)[0].params,
            serde_json::json!({"role": "admin", "project": "myapp", "verb": {"kill": "KILL"}, "services": ["web"]})
        );
        assert_eq!(r.containers.len(), 1);
        let c = &r.containers[0];
        assert_eq!(c.action, ContainerAction::Killed);
        assert_eq!(c.completion, Completion::Done);
        let s = c.state.as_ref().expect("state is read after the kill");
        assert_eq!((s.status.as_str(), s.exit_code), ("exited", 137));
        assert_eq!(r.containers_changed(), 1);
    }

    #[test]
    fn run_params_refuses_a_kill_of_the_whole_project() {
        use hlctrl_priv::proto::docker_ops::Signal;
        let r = run_params(&make_target(), ComposeCmd::Kill(Signal::Term));
        assert!(matches!(r, Err(HlError::InvalidInput { .. })), "{r:?}");
        let t = make_target().with_services(vec!["web".into()]);
        let p = run_params(&t, ComposeCmd::Kill(Signal::Term)).unwrap();
        assert_eq!(p.verb, ComposeVerb::Kill(Signal::Term));
        assert_eq!(p.verb.words(), ["kill", "-s", "SIGTERM"]);
    }

    #[tokio::test]
    async fn a_removed_container_has_no_state_and_is_never_asked_about() {
        let h = with_containers(helper("", DOWN_ERR, 0), vec![]);
        let r = run(&h, ComposeCmd::Down).await.0.unwrap();

        assert_eq!(r.containers.len(), 1);
        assert_eq!(r.containers[0].action, ContainerAction::Removed);
        assert!(r.containers[0].state.is_none());
        assert!(r.containers[0].state_error.is_none());
        // The name compose printed is a key into the helper's own listing; a
        // container it does not list is never sent to `docker.container_detail`.
        assert!(h.calls_of(Method::DockerContainerDetail).is_empty());
    }

    #[tokio::test]
    async fn a_pull_reports_no_containers_and_reads_no_state() {
        let h = with_containers(helper("", PULL_ERR, 0), vec![]);
        let r = run(&h, ComposeCmd::Pull).await.0.unwrap();

        assert!(r.containers.is_empty(), "{:?}", r.containers);
        assert!(h.calls_of(Method::DockerPs).is_empty());
    }

    #[tokio::test]
    async fn a_failed_state_lookup_is_recorded_and_does_not_fail_the_run() {
        use hlctrl_priv::proto::docker_ops::DockerPs;
        let h = helper("", RESTART_ERR, 0);
        h.on::<DockerPs, _>(|_| Err(HelperError::new(ErrorKind::Denied, "refused")));
        let r = run(&h, ComposeCmd::Restart).await.0.unwrap();

        assert!(r.success);
        let c = &r.containers[0];
        assert_eq!(c.action, ContainerAction::Restarted);
        assert!(c.state.is_none());
        let e = c.state_error.as_ref().expect("the lookup failure");
        assert_eq!(e["error"], "denied");
    }

    /// A helper for project `myapp` listing `rows` (name, service, state);
    /// each container's image is `img:<service>`. A container runs the image
    /// id `running[name]`, an image reference is the local image
    /// `local[ref]`; a name or reference missing from its map fails its
    /// inspect (`not_found`). `compose.run` writes the pull's progress.
    fn pull_helper(
        rows: &[(&'static str, &'static str, &'static str)],
        running: &[(&'static str, &'static str)],
        local: &[(&'static str, &'static str)],
    ) -> FakeHelper {
        use hlctrl_priv::proto::docker_ops::{
            ComposePs, ComposePsRow, ContainerInspect, DockerContainerInspect, DockerImageInspect,
            ImageInspect,
        };
        let ps: Vec<ComposePsRow> = rows
            .iter()
            .map(|(name, service, state)| ComposePsRow {
                name: name.to_string(),
                service: service.to_string(),
                state: state.to_string(),
                image: format!("img:{service}"),
            })
            .collect();
        let running: std::collections::HashMap<_, _> = running.iter().copied().collect();
        let local: std::collections::HashMap<_, _> = local.iter().copied().collect();
        let h = helper("", PULL_ERR, 0);
        h.on::<ComposePs, _>(move |_| Ok(ps.clone()));
        h.on::<DockerContainerInspect, _>(move |p| {
            let name = p.container.as_str().to_string();
            let image_id = running
                .get(name.as_str())
                .ok_or_else(|| HelperError::new(ErrorKind::NotFound, "no such container"))?;
            Ok(ContainerInspect {
                id: "0".repeat(64),
                name,
                image_id: image_id.to_string(),
                image_ref: String::new(),
                state: "running".into(),
                pid: 1,
                privileged: false,
                unjudged_mounts: vec![],
                labels: Default::default(),
            })
        });
        h.on::<DockerImageInspect, _>(move |p| {
            let id = local
                .get(p.image.as_str())
                .ok_or_else(|| HelperError::new(ErrorKind::NotFound, "no such image"))?;
            Ok(ImageInspect {
                id: id.to_string(),
                repo_digests: vec![],
                os: "linux".into(),
                arch: "amd64".into(),
                variant: None,
                healthcheck: None,
            })
        });
        h
    }

    #[tokio::test]
    async fn a_pull_says_which_running_containers_up_would_put_on_a_new_image() {
        let h = pull_helper(
            &[
                ("myapp-web-1", "web", "running"),
                ("myapp-db-1", "db", "running"),
                ("myapp-job-1", "job", "exited"),
            ],
            &[("myapp-web-1", "sha256:old"), ("myapp-db-1", "sha256:same")],
            &[("img:web", "sha256:new"), ("img:db", "sha256:same")],
        );
        let r = run(&h, ComposeCmd::Pull).await.0.unwrap();

        assert!(r.success);
        assert!(r.containers.is_empty(), "a pull changes no container");
        let s = r.image_status.expect("a pull reports image status");
        assert!(s.error.is_none());
        let got: Vec<_> = s
            .containers
            .iter()
            .map(|c| (c.name.as_str(), c.service.as_str(), c.stale))
            .collect();
        // Sorted by name; the exited container is not listed.
        assert_eq!(
            got,
            [
                ("myapp-db-1", "db", Some(false)),
                ("myapp-web-1", "web", Some(true)),
            ]
        );
    }

    #[tokio::test]
    async fn a_pull_of_named_services_reports_only_those() {
        let h = pull_helper(
            &[
                ("myapp-web-1", "web", "running"),
                ("myapp-db-1", "db", "running"),
            ],
            &[("myapp-web-1", "sha256:old"), ("myapp-db-1", "sha256:old")],
            &[("img:web", "sha256:new"), ("img:db", "sha256:new")],
        );
        let (tx, rx) = mpsc::channel(64);
        let target = make_target().with_services(vec!["web".into()]);
        let r = run_compose_streaming(&h, &target, ComposeCmd::Pull, tx)
            .await
            .unwrap();
        drop(rx);

        let s = r.image_status.unwrap();
        assert_eq!(s.containers.len(), 1);
        assert_eq!(s.containers[0].service, "web");
        assert_eq!(s.containers[0].stale, Some(true));
    }

    #[tokio::test]
    async fn a_container_that_cannot_be_checked_is_listed_with_its_error() {
        // `myapp-db-1` has no image entry, so its image inspect fails.
        let h = pull_helper(
            &[
                ("myapp-web-1", "web", "running"),
                ("myapp-db-1", "db", "running"),
            ],
            &[("myapp-web-1", "sha256:old"), ("myapp-db-1", "sha256:x")],
            &[("img:web", "sha256:new")],
        );
        let r = run(&h, ComposeCmd::Pull).await.0.unwrap();

        assert!(r.success);
        let s = r.image_status.unwrap();
        assert_eq!(s.containers.len(), 2);
        let db = &s.containers[0];
        assert_eq!((db.name.as_str(), db.stale), ("myapp-db-1", None));
        assert_eq!(db.error.as_ref().unwrap()["error"], "not_found");
        assert_eq!(
            s.containers[1].stale,
            Some(true),
            "the rest are still checked"
        );
    }

    #[tokio::test]
    async fn a_failed_listing_is_recorded_and_does_not_fail_the_pull() {
        use hlctrl_priv::proto::docker_ops::ComposePs;
        let h = helper("", PULL_ERR, 0);
        h.on::<ComposePs, _>(|_| Err(HelperError::new(ErrorKind::Denied, "refused")));
        let r = run(&h, ComposeCmd::Pull).await.0.unwrap();

        assert!(r.success);
        let s = r.image_status.unwrap();
        assert!(s.containers.is_empty());
        assert_eq!(s.error.as_ref().unwrap()["error"], "denied");
    }

    #[tokio::test]
    async fn other_verbs_report_no_image_status_and_read_no_images() {
        let h = pull_helper(
            &[("myapp-web-1", "web", "running")],
            &[("myapp-web-1", "sha256:old")],
            &[("img:web", "sha256:new")],
        );
        let r = run(&h, ComposeCmd::Up).await.0.unwrap();

        assert!(r.image_status.is_none());
        assert!(h.calls_of(Method::ComposePs).is_empty());
        assert!(h.calls_of(Method::DockerContainerInspect).is_empty());
        assert!(h.calls_of(Method::DockerImageInspect).is_empty());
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
            Ok(ExitResult {
                exit_code: 0,
                redactions: 0,
            })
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

    // -----------------------------------------------------------------------
    // force_recreate, and a named service with no container
    // -----------------------------------------------------------------------

    #[test]
    fn force_recreate_travels_for_up_and_rebuild_only() {
        let t = make_target().with_force_recreate(true);
        for cmd in [ComposeCmd::Up, ComposeCmd::Rebuild(BuildOpts::default())] {
            let p = run_params(&t, cmd).unwrap();
            assert_eq!(p.force_recreate, Some(true));
            assert_eq!(serde_json::to_value(&p).unwrap()["force_recreate"], true);
        }
        let p = run_params(&make_target(), ComposeCmd::Up).unwrap();
        assert_eq!(p.force_recreate, None);
        assert!(
            serde_json::to_value(&p)
                .unwrap()
                .get("force_recreate")
                .is_none()
        );
        for cmd in [
            ComposeCmd::Pull,
            ComposeCmd::Start,
            ComposeCmd::Stop,
            ComposeCmd::Down,
            ComposeCmd::Restart,
            ComposeCmd::Rm,
            ComposeCmd::Rmi,
        ] {
            let r = run_params(&t, cmd);
            assert!(matches!(r, Err(HlError::InvalidInput { .. })), "{cmd:?}");
        }
    }

    #[tokio::test]
    async fn force_recreate_reaches_the_helper_request() {
        let h = helper("", "", 0);
        let t = make_target()
            .with_services(vec!["web".into()])
            .with_force_recreate(true);
        let (tx, _rx) = mpsc::channel(64);
        run_compose_streaming(&h, &t, ComposeCmd::Up, tx)
            .await
            .unwrap();
        assert_eq!(
            h.calls_of(Method::ComposeRun)[0].params,
            serde_json::json!({
                "role": "admin", "project": "myapp", "verb": "up",
                "services": ["web"], "force_recreate": true
            })
        );
    }

    async fn run_named(h: &FakeHelper, cmd: ComposeCmd, services: &[&str]) -> ComposeResult {
        let t = make_target().with_services(services.iter().map(|s| s.to_string()).collect());
        let (tx, _rx) = mpsc::channel(64);
        run_compose_streaming(h, &t, cmd, tx).await.unwrap()
    }

    #[tokio::test]
    async fn naming_services_with_no_container_is_not_a_success() {
        for cmd in [
            ComposeCmd::Rm,
            ComposeCmd::Stop,
            ComposeCmd::Start,
            ComposeCmd::Restart,
        ] {
            let h = with_containers(helper("", "", 0), vec![]);
            let r = run_named(&h, cmd, &["ghost"]).await;
            assert!(!r.success, "{cmd:?}");
            let e = r.error.as_deref().expect("error");
            assert_eq!(e["error"], "no_matching_containers", "{e}");
            assert_eq!(e["reason"], "no_matching_containers");
            assert_eq!(e["services"], serde_json::json!(["ghost"]));
        }
    }

    #[tokio::test]
    async fn no_container_activity_is_a_success_when_a_named_service_has_a_container() {
        // `stop` of a service that is already stopped reports nothing.
        let h = with_containers(
            helper("", "", 0),
            vec![("myapp-web-1", "web", "exited", 0, None)],
        );
        let r = run_named(&h, ComposeCmd::Stop, &["web"]).await;
        assert!(r.success && r.error.is_none(), "{r:?}");
    }

    #[tokio::test]
    async fn whole_project_runs_and_up_never_report_no_match() {
        for cmd in [ComposeCmd::Rm, ComposeCmd::Down, ComposeCmd::Stop] {
            let h = with_containers(helper("", "", 0), vec![]);
            let (r, _) = run(&h, cmd).await;
            let r = r.unwrap();
            assert!(r.success && r.error.is_none(), "{cmd:?}: {r:?}");
        }
        let h = with_containers(helper("", "", 0), vec![]);
        let r = run_named(&h, ComposeCmd::Up, &["web"]).await;
        assert!(r.success, "{r:?}");
    }
}
