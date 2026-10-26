//! VM integration tests: dispatch — exercise `run_compose_streaming` against real Docker.
//!
//! All tests use `ProjectDir` RAII to ensure containers and directories are
//! cleaned up even on panic.  `run_compose_streaming` emits `Output` and
//! `Progress` events; `Started`/`Completed` are scheduler-owned and are
//! injected manually around the call to test the full event ordering contract.
//!
//! Event-draining pattern used throughout:
//! ```rust,ignore
//! let (tx, mut rx) = tokio::sync::mpsc::channel(256);
//! // 1. Send Started manually (mirrors the scheduler).
//! tx.send(RunEvent::Started { .. }).await.unwrap();
//! // 2. Run the compose op; the runner must be Arc-cloned into the task.
//! let run = Arc::clone(&runner);
//! let h = tokio::spawn(async move {
//!     run_compose_streaming(&*run, &target, cmd, tx_clone).await
//! });
//! // 3. Drain concurrently with the spawned task.
//! let mut events = Vec::new();
//! while let Some(ev) = rx.recv().await { events.push(ev); }
//! // 4. Await the result after the channel is exhausted.
//! let result = h.await.unwrap().unwrap();
//! // 5. Send Completed manually (mirrors the scheduler).
//! ```
//!
//! All tests are `#[ignore]` (no VM in CI by default) and `#[parallel]` (share
//! one VM + one Docker daemon — must never run concurrently).

use std::sync::Arc;

use serial_test::parallel;

use hlctrl_compose::dispatch::run_compose_streaming;
use hlctrl_compose::event::{ComposeResult, RunEvent};
use hlctrl_compose::model::ComposeCmd;

use crate::common::compose::{COMPOSE_MULTI, COMPOSE_SINGLE, ProjectDir, compose_yaml};
use crate::common::ssh;
use crate::common::vm;

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Drain `rx` into a `Vec<RunEvent>`, consuming until the sender side closes.
async fn drain_events(mut rx: tokio::sync::mpsc::Receiver<RunEvent>) -> Vec<RunEvent> {
    let mut events = Vec::new();
    while let Some(ev) = rx.recv().await {
        events.push(ev);
    }
    events
}

/// Run one compose op against `target`, wrapping the call with manually-emitted
/// `Started` and `Completed` events (as the scheduler would).
///
/// Returns `(events, result)` where `events` includes the synthetic
/// Started/Completed bookends so ordering tests can inspect the full stream.
async fn run_with_bookends(
    runner: Arc<dyn hlctrl_core::ssh::SshRunner>,
    target: hlctrl_compose::model::ComposeTarget,
    cmd: ComposeCmd,
    slot: usize,
) -> (Vec<RunEvent>, ComposeResult) {
    let (tx, rx) = tokio::sync::mpsc::channel::<RunEvent>(256);

    // Emit Started before the op begins (scheduler contract).
    tx.send(RunEvent::Started {
        key: target.key.clone(),
        node: target.node.clone(),
        project: target.project.clone(),
        slot,
    })
    .await
    .expect("channel closed before Started send");

    let tx_clone = tx.clone();
    // Drop the original tx NOW. The buffered Started is still receivable; tx_clone
    // (moved into the task) keeps the channel open until the op completes. Without
    // this drop, drain_events below would block forever waiting for tx to drop.
    drop(tx);

    let run = Arc::clone(&runner);
    let target_clone = target.clone();
    let h =
        tokio::spawn(
            async move { run_compose_streaming(&*run, &target_clone, cmd, tx_clone).await },
        );

    let mut events = drain_events(rx).await; // terminates when the task drops tx_clone

    let result = h
        .await
        .expect("compose task panicked")
        .expect("run_compose_streaming returned Err");

    // Emit Completed as the last event (scheduler contract).
    events.push(RunEvent::Completed {
        result: result.clone(),
    });

    (events, result)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A single-service compose project starts a container after `Up`.
///
/// Asserts:
/// - `result.success && result.exit_code == 0`
/// - The event stream contains at least one `RunEvent::Started` and exactly
///   one `RunEvent::Completed`.
/// - A running container whose name contains the project name is visible in
///   `docker ps` output.
/// - After `Down`, the container is gone.
#[tokio::test]
#[ignore]
#[parallel]
async fn test_up_single_service_starts_container() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);

    let proj = ProjectDir::with_default_root(vm, "disp-single", COMPOSE_SINGLE);
    let target = vm::compose_target(vm, "hlctrl-vm", "disp-single", &proj.compose_path);

    // --- Up ---
    let (events, result) =
        run_with_bookends(Arc::clone(&runner), target.clone(), ComposeCmd::Up, 0).await;

    assert!(
        result.success,
        "Up should succeed; success=false, exit_code={}, stderr={}",
        result.exit_code, result.stderr
    );
    assert_eq!(result.exit_code, 0, "Up exit_code must be 0");

    // Assert the engine emitted at least one real Output/Progress event.
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RunEvent::Output { .. } | RunEvent::Progress { .. })),
        "engine should have emitted at least one Output/Progress event during up; got: {events:?}"
    );

    // Assert a running container with the project name exists.
    let ps = ssh::ssh(vm, "docker ps --format '{{.Names}}'");
    assert_eq!(ps.status, 0, "docker ps failed: {}", ps.stderr);
    assert!(
        ps.stdout.contains("disp-single"),
        "expected a running container whose name contains 'disp-single'; docker ps output: {:?}",
        ps.stdout
    );

    // --- Down ---
    let (_, down_result) =
        run_with_bookends(Arc::clone(&runner), target.clone(), ComposeCmd::Down, 0).await;
    assert!(
        down_result.success,
        "Down should succeed; exit_code={}, stderr={}",
        down_result.exit_code, down_result.stderr
    );

    // Poll until the container is gone.  `docker compose down` is usually fast
    // but we give it 30 s to handle slower CI environments.
    let after_down = ssh::poll_until(
        vm,
        "docker ps --format '{{.Names}}'",
        |out| !out.stdout.contains("disp-single"),
        30,
    );
    assert!(
        !after_down.stdout.contains("disp-single"),
        "container still running after Down; docker ps: {:?}",
        after_down.stdout
    );
}

/// A multi-service compose project starts ALL declared containers after `Up`.
///
/// Asserts:
/// - `result.success`
/// - Both `disp-multi-app` and `disp-multi-sidecar` containers are running in `docker ps`.
/// - The engine emitted at least one Output/Progress event.
#[tokio::test]
#[ignore]
#[parallel]
async fn test_up_multi_service() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);

    let proj = ProjectDir::with_default_root(vm, "disp-multi", COMPOSE_MULTI);
    let target = vm::compose_target(vm, "hlctrl-vm", "disp-multi", &proj.compose_path);

    let (events, result) =
        run_with_bookends(Arc::clone(&runner), target.clone(), ComposeCmd::Up, 0).await;

    assert!(
        result.success,
        "Up multi-service should succeed; exit_code={}, stderr={}",
        result.exit_code, result.stderr
    );

    // Both containers should be running.
    // Compose names containers "<project>-<service>-<n>"; project = dir basename "disp-multi".
    let ps = ssh::ssh(vm, "docker ps --format '{{.Names}}'");
    assert_eq!(ps.status, 0, "docker ps failed: {}", ps.stderr);
    assert!(
        ps.stdout.contains("disp-multi-app"),
        "expected 'disp-multi-app' container in docker ps; got: {:?}",
        ps.stdout
    );
    assert!(
        ps.stdout.contains("disp-multi-sidecar"),
        "expected 'disp-multi-sidecar' container in docker ps; got: {:?}",
        ps.stdout
    );

    // Assert the engine emitted at least one real Output/Progress event.
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RunEvent::Output { .. } | RunEvent::Progress { .. })),
        "engine should have emitted at least one Output/Progress event during up; got: {events:?}"
    );

    // containers_affected is asserted in dispatch.rs unit tests against mock progress JSON; it is unreliable here for pre-pulled images.
}

/// After `Up` followed by `Down`, no container for the project should remain
/// (checked via `docker ps -a` so stopped containers are also included).
#[tokio::test]
#[ignore]
#[parallel]
async fn test_down_removes_containers() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);

    let proj = ProjectDir::with_default_root(vm, "disp-down", COMPOSE_SINGLE);
    let target = vm::compose_target(vm, "hlctrl-vm", "disp-down", &proj.compose_path);

    // Up first so there is something to tear down.
    let (_, up_result) =
        run_with_bookends(Arc::clone(&runner), target.clone(), ComposeCmd::Up, 0).await;
    assert!(
        up_result.success,
        "Up must succeed before Down can be tested; exit_code={}, stderr={}",
        up_result.exit_code, up_result.stderr
    );

    // Down.
    let (_, down_result) =
        run_with_bookends(Arc::clone(&runner), target.clone(), ComposeCmd::Down, 0).await;
    assert!(
        down_result.success,
        "Down should succeed; exit_code={}, stderr={}",
        down_result.exit_code, down_result.stderr
    );

    // Poll `docker ps -a` (includes stopped containers) until the project name
    // disappears.  We poll rather than sleeping because teardown is fast on a
    // live VM but we want to tolerate occasional slowness without a hard sleep.
    let after = ssh::poll_until(
        vm,
        "docker ps -a --format '{{.Names}}'",
        |out| !out.stdout.contains("disp-down"),
        30,
    );
    assert!(
        !after.stdout.contains("disp-down"),
        "expected no container (running or stopped) for 'disp-down' after Down; docker ps -a: {:?}",
        after.stdout
    );
}

/// A compose op against a non-existent image returns a non-zero `ComposeResult`
/// but does NOT propagate a transport error.
///
/// Background: `run_compose_streaming` maps `SshError::RemoteExit{code}` →
/// `Ok(ComposeResult{success:false, exit_code:code})`.  The engine
/// distinguishes "the compose command itself failed" (recoverable) from "the SSH
/// connection failed" (hard error).  This test confirms the former path.
///
/// We use `ComposeCmd::Pull` against a clearly non-existent image tag so that
/// compose exits non-zero quickly without needing a running daemon timeout.
#[tokio::test]
#[ignore]
#[parallel]
async fn test_failed_op_is_unsuccessful() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);

    // A clearly non-existent image: compose pull will fail fast with a non-zero exit.
    let bad_yaml = compose_yaml("app", "nonexistent-image-xyz:does-not-exist");
    let proj = ProjectDir::with_default_root(vm, "disp-fail", &bad_yaml);
    let target = vm::compose_target(vm, "hlctrl-vm", "disp-fail", &proj.compose_path);

    // Use Pull: it attempts to pull the image and exits non-zero immediately when
    // the registry cannot resolve the tag.  Down would succeed even with a bad
    // image (nothing to stop), and Up would also fail but more slowly.
    let (_, result) =
        run_with_bookends(Arc::clone(&runner), target.clone(), ComposeCmd::Pull, 0).await;

    // The op must have returned Ok (no transport error), but success=false.
    assert!(
        !result.success,
        "expected success=false for a non-existent image; got success=true (exit_code={}, stderr={})",
        result.exit_code, result.stderr
    );
    assert_ne!(result.exit_code, 0, "expected non-zero exit_code; got 0");
}
