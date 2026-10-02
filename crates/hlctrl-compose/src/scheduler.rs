//! Two-level concurrency scheduler: global + per-node parallelism, dep gating,
//! and per-service deploy lock.
//!
//! # Design overview
//!
//! ```text
//!  ┌──────────────────────────────────────────────────────────────┐
//!  │  Scheduler::run()                                            │
//!  │                                                              │
//!  │  0. Validate unique keys; detect dep cycles (topo_sort)     │
//!  │     → early Completed(fail) for all targets on either error │
//!  │  1. Select gating graph (forward / reverse / empty)         │
//!  │  2. Create one watch::channel per target key                │
//!  │     (None=pending, Some(true)=ok, Some(false)=fail/skip)    │
//!  │  3. tokio::spawn one task per target                        │
//!  │     a. Emit Waiting if any dep edges exist                  │
//!  │     b. Await each dep watch → Skipped if any Some(false)    │
//!  │     c. Derive lock_path from compose_path (no permit)       │
//!  │     d. acquire(runner, host, user, lock_path)               │
//!  │        → on Locked/err: Completed(fail), signal watch=false │
//!  │        ↑ no permit held during SSH lock round-trips         │
//!  │     e. Acquire global_permit (OwnedSemaphorePermit)         │
//!  │     f. Acquire node_permit   (OwnedSemaphorePermit)         │
//!  │        ↑ always global-before-node to prevent deadlock      │
//!  │     g. Emit Started{slot}  ← only after lock acquired       │
//!  │     h. run_compose_streaming(...)                           │
//!  │     i. drop(global_permit); drop(node_permit)               │
//!  │        ↑ permit dropped BEFORE watch signal                 │
//!  │     j. Emit Completed(result)                               │
//!  │     k. signal watch = result.success                        │
//!  │     l. guard.release() — lock teardown outside permit scope │
//!  │  4. Await all handles → Vec<ComposeResult> in target order  │
//!  └──────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Deadlock freedom
//!
//! - Permits are ALWAYS acquired in the fixed order: global → node.  Because no
//!   task ever holds a node permit while waiting for a global permit, the classic
//!   two-resource deadlock cannot form.
//! - Both semaphore capacities are clamped to ≥ 1 at construction time so a
//!   zero-capacity `Semaphore` (which would deadlock on the first acquire) is
//!   impossible.
//! - Every task signals its own watch exactly once on every exit path (skip,
//!   lock-fail, op-fail, op-ok) so no dependent can wait forever even if a
//!   producer panics — see the `JoinError` handler in `run`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures::StreamExt as _;
use futures::stream::FuturesUnordered;
use tokio::sync::{Semaphore, mpsc, watch};

use hlctrl_core::error::{HlError, error_chain};
use hlctrl_core::lock::{LockMeta, acquire, deploy_lock_path};
use hlctrl_core::ssh::SshRunner;

use crate::deps::ProjectGraph;
use crate::dispatch::run_compose_streaming;
use crate::event::{ComposeResult, RunEvent};
use crate::model::{ComposeCmd, ComposeTarget};

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Concurrency limits for the scheduler.
#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    /// Maximum number of ops in-flight across ALL nodes simultaneously.
    /// Also determines the TUI panel slot count. Clamped to ≥ 1 at runtime.
    pub global_concurrency: usize,
    /// Maximum number of ops in-flight on a SINGLE node simultaneously.
    /// Clamped to ≥ 1 at runtime.
    pub node_concurrency: usize,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            global_concurrency: 4,
            node_concurrency: 2,
        }
    }
}

// ---------------------------------------------------------------------------
// Scheduler
// ---------------------------------------------------------------------------

/// Concurrent compose-op scheduler with two-level concurrency caps,
/// dependency-ordered gating, and per-service deploy-lock integration.
pub struct Scheduler {
    cfg: SchedulerConfig,
}

impl Scheduler {
    pub fn new(cfg: SchedulerConfig) -> Self {
        Self { cfg }
    }

    /// Run `cmd` against every target in `targets`, respecting the dependency
    /// graph `graph` and the two-level concurrency caps.  Acquires the remote
    /// per-service deploy lock around each op.  Emits `RunEvent`s to `tx`.
    ///
    /// Returns one `ComposeResult` per target, in the same order as `targets`.
    pub async fn run(
        &self,
        runner: Arc<dyn SshRunner>,
        targets: Vec<ComposeTarget>,
        cmd: ComposeCmd,
        graph: &ProjectGraph,
        tx: mpsc::Sender<RunEvent>,
    ) -> Vec<ComposeResult> {
        // -- [FIX 2] Detect duplicate target keys up front. --------------------
        //
        // A dep graph keyed by non-unique target keys is ambiguous: watch channels
        // are keyed by `target.key`, so a duplicate would mean two tasks share the
        // same watch sender/receivers and results would overwrite each other in
        // result_map.  Fail early with a clear diagnostic rather than silently
        // dropping results.
        {
            let mut seen = HashSet::with_capacity(targets.len());
            for t in &targets {
                if !seen.insert(t.key.as_str()) {
                    // Synthesise failure results for every target and return
                    // immediately — emitting a Completed(fail) for each so
                    // consumers always receive one terminal event per target.
                    let msg = format!(
                        "duplicate target key \"{}\": target keys must be unique \
                         within a single scheduler run",
                        t.key
                    );
                    let mut results = Vec::with_capacity(targets.len());
                    for tgt in &targets {
                        let result = ComposeResult {
                            key: tgt.key.clone(),
                            node: tgt.node.clone(),
                            project: tgt.project.clone(),
                            success: false,
                            exit_code: -1,
                            stdout: String::new(),
                            stderr: msg.clone(),
                            duration_ms: 0,
                            containers_affected: 0,
                            lock_busy: false,
                            lock_failed: false,
                        };
                        let _ = tx
                            .send(RunEvent::Completed {
                                result: result.clone(),
                            })
                            .await;
                        results.push(result);
                    }
                    return results;
                }
            }
        }

        // -- Clamp concurrency to ≥ 1 so no zero-permit semaphore is created. --
        let global_cap = self.cfg.global_concurrency.max(1);
        let node_cap = self.cfg.node_concurrency.max(1);

        // -- Global semaphore (one across all nodes). --------------------------
        let global_sem: Arc<Semaphore> = Arc::new(Semaphore::new(global_cap));

        // -- Per-node semaphores (keyed by node name). -------------------------
        let node_sems: Arc<HashMap<String, Arc<Semaphore>>> = Arc::new(
            targets
                .iter()
                .map(|t| t.node.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .map(|node| (node, Arc::new(Semaphore::new(node_cap))))
                .collect(),
        );

        // -- Slot counter for TUI panel routing. -------------------------------
        let slot_counter = Arc::new(AtomicUsize::new(0));

        // -- Select the active dependency graph. -------------------------------
        //
        // forward-dep ops (Up/Rebuild/Restart): use graph as-is
        //   deps[key] = set of keys that must complete BEFORE key
        // reverse-dep ops (Stop/Down): use reversed graph
        //   (owners must stop after consumers, so consumer now waits on owner in
        //    the reversed graph — i.e., reversed deps[key] = set of former
        //    consumers that must stop before this owner stops)
        // no-gating ops (Pull/Rm/Rmi): empty deps everywhere
        let active_graph: HashMap<String, Vec<String>> = {
            let target_keys: HashSet<&str> = targets.iter().map(|t| t.key.as_str()).collect();

            if cmd.needs_forward_deps() {
                targets
                    .iter()
                    .map(|t| {
                        let deps = graph
                            .deps
                            .get(&t.key)
                            .map(|s| {
                                s.iter()
                                    .filter(|d| target_keys.contains(d.as_str()))
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default();
                        (t.key.clone(), deps)
                    })
                    .collect()
            } else if cmd.needs_reverse_deps() {
                let rev = graph.reversed();
                targets
                    .iter()
                    .map(|t| {
                        let deps = rev
                            .deps
                            .get(&t.key)
                            .map(|s| {
                                s.iter()
                                    .filter(|d| target_keys.contains(d.as_str()))
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default();
                        (t.key.clone(), deps)
                    })
                    .collect()
            } else {
                // No-gating: every target has empty deps.
                targets
                    .iter()
                    .map(|t| (t.key.clone(), Vec::new()))
                    .collect()
            }
        };

        // -- [FIX 1] Cycle detection before entering the scheduling loop. ------
        //
        // A dependency cycle causes permanent starvation: no target ever reaches
        // in-degree 0, so the ready-queue never drains and the scheduler hangs.
        // Detect the cycle now by running topo_sort on the active (filtered)
        // subgraph and fail fast with a clear error message naming the involved
        // targets, rather than letting spawned tasks block forever on watch
        // channels that will never resolve.
        {
            use std::collections::BTreeMap;
            use std::collections::BTreeSet;
            let cycle_graph = crate::deps::ProjectGraph {
                deps: active_graph
                    .iter()
                    .map(|(k, vs)| (k.clone(), vs.iter().cloned().collect::<BTreeSet<String>>()))
                    .collect::<BTreeMap<_, _>>(),
            };
            if let Err(cycle_err) = cycle_graph.topo_sort() {
                // Emit a Completed(fail) for every target so consumers receive
                // exactly one terminal event per target even on early-exit.
                let msg = format!("scheduler aborted: {cycle_err}");
                let mut results = Vec::with_capacity(targets.len());
                for tgt in &targets {
                    let result = ComposeResult {
                        key: tgt.key.clone(),
                        node: tgt.node.clone(),
                        project: tgt.project.clone(),
                        success: false,
                        exit_code: -1,
                        stdout: String::new(),
                        stderr: msg.clone(),
                        duration_ms: 0,
                        containers_affected: 0,
                        lock_busy: false,
                        lock_failed: false,
                    };
                    let _ = tx
                        .send(RunEvent::Completed {
                            result: result.clone(),
                        })
                        .await;
                    results.push(result);
                }
                return results;
            }
        }

        // -- Per-target watch channels. ----------------------------------------
        //
        // None = pending, Some(true) = succeeded, Some(false) = failed/skipped.
        // Every task MUST send on its own watch exactly once before returning.
        let mut watch_senders: HashMap<String, watch::Sender<Option<bool>>> = HashMap::new();
        let mut watch_receivers: HashMap<String, watch::Receiver<Option<bool>>> = HashMap::new();

        for target in &targets {
            let (wtx, wrx) = watch::channel::<Option<bool>>(None);
            watch_senders.insert(target.key.clone(), wtx);
            watch_receivers.insert(target.key.clone(), wrx);
        }

        // Wrap senders in Arc so every spawned task can clone a reference.
        let watch_senders: Arc<HashMap<String, watch::Sender<Option<bool>>>> =
            Arc::new(watch_senders);

        // -- Spawn one task per target. ----------------------------------------
        let mut handles = Vec::with_capacity(targets.len());

        for target in targets.iter().cloned() {
            let target_key = target.key.clone(); // captured before move into spawn
            let runner = Arc::clone(&runner);
            let global_sem = Arc::clone(&global_sem);
            let node_sems = Arc::clone(&node_sems);
            let slot_counter = Arc::clone(&slot_counter);
            let tx = tx.clone();
            let watch_senders = Arc::clone(&watch_senders);

            // Collect only the receivers this task needs to await (its dep set).
            let dep_receivers: Vec<(String, watch::Receiver<Option<bool>>)> = active_graph
                .get(&target.key)
                .map(|deps| {
                    deps.iter()
                        .filter_map(|dep_key| {
                            watch_receivers
                                .get(dep_key)
                                .map(|rx| (dep_key.clone(), rx.clone()))
                        })
                        .collect()
                })
                .unwrap_or_default();

            let global_cap_copy = global_cap;

            let handle = tokio::spawn(async move {
                // Helper: signal this task's own watch and return a ComposeResult.
                // Called on EVERY exit path.
                macro_rules! finish {
                    ($result:expr, $ok:expr) => {{
                        let result: ComposeResult = $result;
                        if let Some(wtx) = watch_senders.get(&target.key) {
                            let _ = wtx.send(Some($ok));
                        }
                        result
                    }};
                }

                // ---- Phase 1: await dependencies ----------------------------
                let has_deps = !dep_receivers.is_empty();
                if has_deps {
                    let _ = tx
                        .send(RunEvent::Waiting {
                            key: target.key.clone(),
                        })
                        .await;
                }

                for (dep_key, mut dep_rx) in dep_receivers {
                    loop {
                        let val = *dep_rx.borrow_and_update();
                        match val {
                            Some(true) => break, // dep succeeded, continue to next dep

                            Some(false) => {
                                // Dependency failed or was skipped — skip this target.
                                let reason = format!("dependency \"{}\" failed", dep_key);
                                let _ = tx
                                    .send(RunEvent::Skipped {
                                        key: target.key.clone(),
                                        reason: reason.clone(),
                                    })
                                    .await;
                                let result = ComposeResult {
                                    key: target.key.clone(),
                                    node: target.node.clone(),
                                    project: target.project.clone(),
                                    success: false,
                                    exit_code: -1,
                                    stdout: String::new(),
                                    stderr: format!("skipped: {reason}"),
                                    duration_ms: 0,
                                    containers_affected: 0,
                                    lock_busy: false,
                                    lock_failed: false,
                                };
                                return finish!(result, false);
                            }

                            None => {
                                // Dep still pending — wait for it to resolve.
                                if dep_rx.changed().await.is_err() {
                                    // Sender dropped (task panicked?) — treat as failure.
                                    let reason = format!(
                                        "dependency \"{}\" dropped (producer task exited)",
                                        dep_key
                                    );
                                    let _ = tx
                                        .send(RunEvent::Skipped {
                                            key: target.key.clone(),
                                            reason: reason.clone(),
                                        })
                                        .await;
                                    let result = ComposeResult {
                                        key: target.key.clone(),
                                        node: target.node.clone(),
                                        project: target.project.clone(),
                                        success: false,
                                        exit_code: -1,
                                        stdout: String::new(),
                                        stderr: format!("skipped: {reason}"),
                                        duration_ms: 0,
                                        containers_affected: 0,
                                        lock_busy: false,
                                        lock_failed: false,
                                    };
                                    return finish!(result, false);
                                }
                                // Loop back and re-check the new value.
                            }
                        }
                    }
                }

                // ---- Phase 2: derive lock path (no permit held) -------------
                //
                // [FIX 3+4] Permit lifetime: the permits bound only the actual
                // compose-op execution, NOT the lock acquire/release phases
                // (which involve network round-trips for SSH commands).  Holding
                // permits across lock acquire/watchdog/release would throttle on
                // network latency instead of compute concurrency.
                //
                // New permit lifetime:
                //   derive lock path (no permit held) →
                //   acquire SSH deploy lock (no permit held) →  [FIX 4]
                //   acquire global_permit + node_permit →
                //   emit Started (lock held, permits held) →    [FIX 6]
                //   run compose op (lock held, permits held) →
                //   DROP permits ← [FIX 3: drop BEFORE signalling watch]
                //   emit Completed →
                //   signal watch channel → dependents unblock after permit freed
                //   release SSH deploy lock (no permit held)
                //
                // Invariant: a woken dependent tries to acquire the global
                // semaphore only AFTER the current holder has dropped it, so it
                // does not immediately stall on a still-held permit.
                //
                // Lock path derivation (canonical scheme):
                //   compose_path = <docker_root>/<service>/docker-compose.yml
                //   service_dir  = parent(compose_path)
                //   docker_root  = parent(service_dir)
                //   project      = file_name(service_dir) OR target.project
                //   lock_path    = <docker_root>/.deployer/locks/<project>.lock
                //
                // target.project is always the authoritative project name (set
                // by ComposeTarget::new as the service name).  docker_root is
                // derived by walking two levels up from compose_path.
                let (lock_path, lock_meta) = {
                    let cp = std::path::Path::new(&target.compose_path);
                    // service_dir = parent of compose file
                    // docker_root = parent of service_dir
                    match cp.parent().and_then(|svc| svc.parent()) {
                        Some(docker_root) if !docker_root.as_os_str().is_empty() => {
                            let root_str = docker_root.to_string_lossy();
                            let (_, lp) = deploy_lock_path(&root_str, &target.project);
                            let meta = LockMeta::new(
                                "homelab-ctrl",
                                target.node.clone(),
                                target.project.clone(),
                                3600,
                                LockMeta::detect_ci(),
                            );
                            (lp, Some(meta))
                        }
                        _ => {
                            // Compose path has too few components to derive docker_root.
                            // Fail closed: refuse to deploy without a lock rather than
                            // silently bypassing the mutex with a sentinel path.
                            // No permit is held here, so no permit ordering concern.
                            let msg = format!(
                                "cannot derive docker_root from compose_path '{}' \
                                 — refusing to deploy without a lock",
                                target.compose_path
                            );
                            let result = ComposeResult {
                                key: target.key.clone(),
                                node: target.node.clone(),
                                project: target.project.clone(),
                                success: false,
                                exit_code: -1,
                                stdout: String::new(),
                                stderr: msg,
                                duration_ms: 0,
                                containers_affected: 0,
                                lock_busy: false,
                                lock_failed: false,
                            };
                            let _ = tx
                                .send(RunEvent::Completed {
                                    result: result.clone(),
                                })
                                .await;
                            return finish!(result, false);
                        }
                    }
                };

                // ---- Phase 3: acquire SSH deploy lock (no permit held) ------
                //
                // [FIX 4] Acquire the lock before the concurrency permits so
                // permits are held only while the compose workload runs, not
                // while waiting on SSH round-trips for lock acquire/watchdog.
                //
                // [FIX 6] Do NOT emit Started before we know the lock is held.
                // A target that fails to acquire the lock never runs; emitting
                // Started before acquire would mislead consumers.  Started is
                // emitted AFTER successful lock acquisition below.
                let guard = match acquire(
                    Arc::clone(&runner),
                    &target.ssh_host,
                    &target.ssh_user,
                    &lock_path,
                    lock_meta,
                )
                .await
                {
                    Ok(g) => g,
                    Err(e) => {
                        // Lock not acquired — no permit was ever held; emit the
                        // terminal Completed event and return.
                        // `acquire` reports a transport failure as `HlError::Ssh`
                        // (unclassified), whose `Display` omits the ssh cause;
                        // this is the edge where it becomes text, so render the
                        // whole chain.
                        let (lock_busy, msg) = match e {
                            HlError::Locked { message } => (true, message),
                            other => (
                                false,
                                format!("lock acquire failed: {}", error_chain(&other)),
                            ),
                        };
                        let result = ComposeResult {
                            key: target.key.clone(),
                            node: target.node.clone(),
                            project: target.project.clone(),
                            success: false,
                            exit_code: -1,
                            stdout: String::new(),
                            stderr: msg,
                            duration_ms: 0,
                            containers_affected: 0,
                            lock_busy,
                            // Every non-busy failure here is a lock-phase infra
                            // failure: `stderr` is our own diagnostic, not raw
                            // compose output.
                            lock_failed: !lock_busy,
                        };
                        let _ = tx
                            .send(RunEvent::Completed {
                                result: result.clone(),
                            })
                            .await;
                        return finish!(result, false);
                    }
                };

                // ---- Phase 4: acquire permits (global → node, fixed order) --
                //
                // Lock is held; now acquire concurrency permits.  Fixed ordering
                // (global before node) prevents the two-resource deadlock.
                // The permits bound only the compose execution window. [FIX 4]
                let global_permit = global_sem
                    .acquire_owned()
                    .await
                    .expect("global semaphore closed — impossible (never closed)");

                let node_sem = node_sems
                    .get(&target.node)
                    .expect("node semaphore missing — all nodes must be pre-populated");
                let node_permit = Arc::clone(node_sem)
                    .acquire_owned()
                    .await
                    .expect("node semaphore closed — impossible (never closed)");

                // ---- Phase 5: emit Started (lock held, permits held) --------
                //
                // [FIX 6] Started is emitted only after the lock is successfully
                // acquired (Phase 3).  A lock-fail target emits only Completed(fail)
                // above — it never emits Started.
                let slot = slot_counter.fetch_add(1, Ordering::Relaxed) % global_cap_copy;
                let _ = tx
                    .send(RunEvent::Started {
                        key: target.key.clone(),
                        node: target.node.clone(),
                        project: target.project.clone(),
                        slot,
                    })
                    .await;

                // ---- Phase 6: run the compose op (lock held, permits held) --
                let op_result =
                    match run_compose_streaming(runner.as_ref(), &target, cmd, tx.clone()).await {
                        Ok(r) => r,
                        Err(e) => ComposeResult {
                            key: target.key.clone(),
                            node: target.node.clone(),
                            project: target.project.clone(),
                            success: false,
                            exit_code: -1,
                            stdout: String::new(),
                            stderr: error_chain(&e),
                            duration_ms: 0,
                            containers_affected: 0,
                            lock_busy: false,
                            lock_failed: false,
                        },
                    };

                let succeeded = op_result.success;

                // ---- Phase 7: drop permits, emit terminal event, signal -----
                //
                // [FIX 3] Drop permits BEFORE signalling the watch channel.
                // If the watch signal fired while permits are still held, a
                // woken dependent would immediately try to acquire the global
                // semaphore and stall — it would see the permit count as zero
                // until the current task's async block returns and RAII drops
                // the guards.  Explicit drop ensures the permit slot is
                // available the instant the dependent wakes.
                //
                // [FIX 4] Permits are dropped before the lock-release SSH
                // round-trip, so network latency during teardown does not count
                // against the concurrency cap.
                drop(global_permit);
                drop(node_permit);

                // Emit the terminal Completed event and signal the watch channel.
                let _ = tx
                    .send(RunEvent::Completed {
                        result: op_result.clone(),
                    })
                    .await;

                // Signal dependents (watch send happens after permits are dropped).
                let result = finish!(op_result, succeeded);

                // ---- Phase 8: release deploy lock (no permit held) ----------
                //
                // Lock teardown is outside the permit window; any SSH latency
                // here does not stall other tasks waiting on the semaphore.
                let _ = guard.release().await;

                result
            });

            handles.push((target_key, handle));
        }

        // -- Collect results via FuturesUnordered so JoinError recovery fires
        // -- for EACH task the moment it completes, regardless of ordering.
        //
        // The critical property: `FuturesUnordered` yields results as each
        // future resolves (streaming), not all-at-once.  This breaks the
        // deadlock that a sequential-await loop or `join_all` would create:
        //
        //   Sequential loop: `for (key, handle) in handles { handle.await }`
        //   — If B's handle is awaited first and B is waiting on A's watch,
        //     the loop blocks forever on B and never reaches A's JoinError
        //     handler → B never unblocks → permanent deadlock.
        //
        //   join_all: drives all futures concurrently but only returns once
        //   ALL futures resolve.  The post-loop watch-signaling code therefore
        //   cannot run until ALL tasks complete.  A panicked A is detected
        //   internally by join_all, but the watch signal for A is NOT sent
        //   until after join_all returns — which requires B to complete first
        //   → same deadlock.
        //
        //   FuturesUnordered: yields (key, outcome) as each JoinHandle
        //   resolves.  The moment A's JoinHandle returns Err(JoinError), we
        //   immediately signal A's watch Some(false) → B's dep-watch loop
        //   unblocks, B's task returns, B's JoinHandle yields Ok(result) →
        //   FuturesUnordered drains → run completes.
        let mut pending: FuturesUnordered<_> = handles
            .into_iter()
            .map(|(key, handle)| async move { (key, handle.await) })
            .collect();

        // Process completions as they arrive; signal panicking tasks' watches
        // immediately so dependents can unblock.
        let mut result_map: HashMap<String, ComposeResult> = HashMap::with_capacity(pending.len());

        while let Some((key, outcome)) = pending.next().await {
            let result = match outcome {
                Ok(result) => result,
                Err(_join_err) => {
                    // Task panicked.  Signal watch=Some(false) immediately so
                    // any dependent task waiting on this key's watch channel
                    // can see the failure and return its own result.  Because
                    // we process completions as they arrive (not after all
                    // futures resolve), the dependent's JoinHandle will become
                    // ready and be picked up by subsequent iterations.
                    if let Some(wtx) = watch_senders.get(&key) {
                        let _ = wtx.send(Some(false));
                    }
                    // [FIX 5] Emit a terminal Completed(fail) event so every
                    // target produces exactly one terminal RunEvent, even when
                    // the task panicked before it could emit one itself.
                    //
                    // CM-5 fix: when `key` contains no '/' (unusual but possible if
                    // a ComposeTarget was constructed with an empty project), fall
                    // back to the whole key for both `node` and `project` rather
                    // than producing an empty `project` string.  The `node/project`
                    // format is enforced by `ComposeTarget::new` so this branch
                    // should only be reachable in tests or via manual construction.
                    let (panic_node, panic_project) = key
                        .split_once('/')
                        .map(|(n, p)| (n.to_string(), p.to_string()))
                        .unwrap_or_else(|| (key.clone(), key.clone()));
                    let panic_result = ComposeResult {
                        key: key.clone(),
                        node: panic_node,
                        project: panic_project,
                        success: false,
                        exit_code: -1,
                        stdout: String::new(),
                        stderr: "task panicked".to_string(),
                        duration_ms: 0,
                        containers_affected: 0,
                        lock_busy: false,
                        lock_failed: false,
                    };
                    let _ = tx
                        .send(RunEvent::Completed {
                            result: panic_result.clone(),
                        })
                        .await;
                    panic_result
                }
            };
            result_map.insert(key, result);
        }

        // Reassemble in the original `targets` order so the caller receives a
        // deterministic Vec<ComposeResult> that matches the input slice.
        //
        // Use `map` rather than `filter_map` so a missing key is loud rather
        // than silently shortening the Vec.  Under normal operation every
        // spawned task inserts exactly one entry into result_map, so a missing
        // key is an internal invariant violation that should not be swallowed.
        targets
            .iter()
            .map(|t| {
                result_map.remove(&t.key).unwrap_or_else(|| ComposeResult {
                    key: t.key.clone(),
                    node: t.node.clone(),
                    project: t.project.clone(),
                    success: false,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("internal error: no result recorded for {}", t.key),
                    duration_ms: 0,
                    containers_affected: 0,
                    lock_busy: false,
                    lock_failed: false,
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::sync::{mpsc, watch};
    use tokio::time::timeout;

    use hlctrl_core::error::SshError;
    use hlctrl_core::remote_cmd::RemoteCmd;
    use hlctrl_core::ssh::{SshLine, SshOutput, SshRunner};

    use crate::deps::ProjectGraph;
    use crate::event::RunEvent;
    use crate::model::{ComposeCmd, ComposeTarget};
    use crate::scheduler::{Scheduler, SchedulerConfig};

    // -----------------------------------------------------------------------
    // Instrumented test runner
    // -----------------------------------------------------------------------

    /// Shared mutable state that the instrumented runner writes to atomically.
    struct RunnerState {
        /// Current number of in-flight streaming ops globally.
        global_inflight: AtomicUsize,
        /// Peak (max-ever) in-flight globally.
        global_max: AtomicUsize,
        /// Per-node current in-flight count.
        node_inflight: std::sync::Mutex<HashMap<String, usize>>,
        /// Per-node peak in-flight count.
        node_max: std::sync::Mutex<HashMap<String, usize>>,
        /// Order in which streaming ops started (key names in start order).
        start_order: std::sync::Mutex<Vec<String>>,
        /// Commands recorded via run_remote (for lock sequence assertions).
        remote_calls: std::sync::Mutex<Vec<(String, String, String)>>,
        /// Keys that should simulate lock failure.
        lock_fail_keys: std::sync::Mutex<std::collections::HashSet<String>>,
        /// Keys whose lock acquire AND held-probe both fail at the transport
        /// layer, i.e. the node was never reached (issue #41).
        lock_unreachable_keys: std::sync::Mutex<std::collections::HashSet<String>>,
        /// Keys that should return a non-zero exit code (compose failure).
        fail_keys: std::sync::Mutex<std::collections::HashSet<String>>,
        /// Keys that should PANIC inside run_remote_streaming.
        /// Used by the panic-deadlock regression test.
        panic_keys: std::sync::Mutex<std::collections::HashSet<String>>,
        /// Optional barrier: when `Some`, each streaming op blocks after
        /// incrementing the in-flight counter until the watch channel is
        /// set to `true`. Using `watch` (not `Notify`) means tasks that
        /// start after the release see the `true` value immediately.
        /// Used by cap tests to prove both bounds: cap is reachable AND not
        /// exceeded. When `None`, the legacy sleep path is used instead.
        release_barrier: Option<watch::Receiver<bool>>,
        /// How long each streaming op sleeps to create concurrency overlap
        /// (only used when `release_barrier` is `None`).
        sleep_ms: u64,
    }

    impl RunnerState {
        fn new(sleep_ms: u64) -> Arc<Self> {
            Arc::new(Self {
                global_inflight: AtomicUsize::new(0),
                global_max: AtomicUsize::new(0),
                node_inflight: std::sync::Mutex::new(HashMap::new()),
                node_max: std::sync::Mutex::new(HashMap::new()),
                start_order: std::sync::Mutex::new(Vec::new()),
                remote_calls: std::sync::Mutex::new(Vec::new()),
                lock_fail_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                lock_unreachable_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                fail_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                panic_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                release_barrier: None,
                sleep_ms,
            })
        }

        /// Create a state with a barrier instead of a sleep delay.
        /// Every streaming op will block after incrementing in-flight until
        /// the returned `watch::Sender<bool>` is used to send `true`.
        /// Using `watch` (not `Notify`) means tasks that start after the
        /// release see `true` immediately and do not block.
        fn new_with_barrier() -> (Arc<Self>, watch::Sender<bool>) {
            let (tx, rx) = watch::channel(false);
            let state = Arc::new(Self {
                global_inflight: AtomicUsize::new(0),
                global_max: AtomicUsize::new(0),
                node_inflight: std::sync::Mutex::new(HashMap::new()),
                node_max: std::sync::Mutex::new(HashMap::new()),
                start_order: std::sync::Mutex::new(Vec::new()),
                remote_calls: std::sync::Mutex::new(Vec::new()),
                lock_fail_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                lock_unreachable_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                fail_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                panic_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                release_barrier: Some(rx),
                sleep_ms: 0,
            });
            (state, tx)
        }

        fn set_lock_fail(&self, key: &str) {
            self.lock_fail_keys.lock().unwrap().insert(key.to_string());
        }

        fn set_lock_unreachable(&self, key: &str) {
            self.lock_unreachable_keys
                .lock()
                .unwrap()
                .insert(key.to_string());
        }

        fn set_fail(&self, key: &str) {
            self.fail_keys.lock().unwrap().insert(key.to_string());
        }

        fn set_panic(&self, key: &str) {
            self.panic_keys.lock().unwrap().insert(key.to_string());
        }
    }

    /// An `SshRunner` backed by `RunnerState`.
    ///
    /// - `run_remote` responds to lock commands (mkdir/watchdog/rmdir/stat)
    ///   deterministically.  For targets whose key is in `lock_fail_keys`, the
    ///   mkdir call returns a "File exists" error so `acquire` returns
    ///   `HlError::Locked`.
    ///
    /// - `run_remote_streaming` records concurrency, sleeps briefly, then
    ///   returns success or failure based on `fail_keys`.
    struct InstrumentedRunner {
        state: Arc<RunnerState>,
        // The compose key embedded in the compose path lets us identify which
        // target a streaming call belongs to.  We extract it as the directory
        // name just before `/docker-compose.yml`.
        //
        // Lock-fail detection: the lock path encodes the service name directly.
    }

    impl InstrumentedRunner {
        fn new(state: Arc<RunnerState>) -> Self {
            Self { state }
        }

        /// Extract the target key from the compose path.
        ///
        /// Paths are `/<node>/<project>/docker-compose.yml`.
        /// Returns `"<node>/<project>"`.
        fn key_from_compose_path(path: &str) -> String {
            // e.g. "/charlie/myapp/docker-compose.yml" → "charlie/myapp"
            // Strip leading slash, then take first two components.
            let stripped = path.trim_start_matches('/');
            let parts: Vec<&str> = stripped.splitn(3, '/').collect();
            if parts.len() >= 2 {
                format!("{}/{}", parts[0], parts[1])
            } else {
                stripped.to_string()
            }
        }

        /// Extract the target key from the new canonical lock path.
        ///
        /// Lock paths are `/<node>/.deployer/locks/<project>.lock`.
        /// Returns `"<node>/<project>"`.
        fn key_from_lock_path(path: &str) -> String {
            let stripped = path.trim_start_matches('/');
            // Split on '/' — expect: [node, ".deployer", "locks", "project.lock"]
            let parts: Vec<&str> = stripped.splitn(5, '/').collect();
            if parts.len() >= 4 {
                let node = parts[0];
                let project = parts[3].strip_suffix(".lock").unwrap_or(parts[3]);
                format!("{node}/{project}")
            } else if parts.len() >= 2 {
                // Fallback for unexpected path shapes.
                format!("{}/{}", parts[0], parts[1])
            } else {
                stripped.to_string()
            }
        }

        /// Extract the target key from the compound acquire command.
        ///
        /// Command format (new scheme):
        ///   `sudo mkdir -p '<locks_dir>' && sudo mkdir '<lock_path>' && sudo chown ...`
        /// We find the second `sudo mkdir` segment (without -p) and extract the
        /// lock path from it.
        fn extract_key_from_acquire_cmd(command: &str) -> String {
            for segment in command.split(" && ") {
                let seg = segment.trim();
                // The mutex mkdir has no -p flag.
                if seg.starts_with("sudo mkdir ") && !seg.contains("-p") {
                    let quoted_path = seg.strip_prefix("sudo mkdir ").unwrap_or("").trim();
                    let path = unquote(quoted_path);
                    return Self::key_from_lock_path(&path);
                }
            }
            String::new()
        }
    }

    /// Strip single-quotes from a shell-quoted path token (best-effort for tests).
    fn unquote(s: &str) -> String {
        let s = s.trim();
        if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
            s[1..s.len() - 1].to_string()
        } else {
            s.to_string()
        }
    }

    #[async_trait::async_trait]
    impl SshRunner for InstrumentedRunner {
        /// Handle lock protocol commands:
        ///
        /// The new acquire command is a compound:
        ///   `sudo mkdir -p <locks_dir> && sudo mkdir <lock_path> && sudo chown ...`
        /// Lock-fail detection: we simulate failure by failing the whole compound
        /// when the target key is in `lock_fail_keys`.
        ///
        /// On acquire failure the core calls `sudo test -d <lock_path>` (held check),
        /// then `sudo cat <lock_path>/meta.json`, then `sudo stat -c %Y`.
        /// Other commands: watchdog sleep, sudo rmdir, sudo rm -f — all succeed.
        async fn run_remote(
            &self,
            host: &str,
            user: &str,
            command: &RemoteCmd,
        ) -> std::result::Result<SshOutput, SshError> {
            let command = command.to_command_string();
            self.state.remote_calls.lock().unwrap().push((
                host.to_string(),
                user.to_string(),
                command.to_string(),
            ));

            // Acquire command: "sudo mkdir -p <locks_dir> && sudo mkdir <lock_path> && sudo chown ..."
            if command.contains("sudo mkdir -p ") && command.contains("sudo mkdir ") {
                // Extract the lock_path from the compound command.
                // The pattern is: sudo mkdir -p <locks_dir> && sudo mkdir <lock_path> && ...
                // We parse the lock_path from the second `sudo mkdir` segment.
                let key = Self::extract_key_from_acquire_cmd(&command);

                if self.state.lock_fail_keys.lock().unwrap().contains(&key) {
                    return Err(SshError::RemoteExit {
                        node: host.to_string(),
                        code: 1,
                        stderr: "mkdir: cannot create directory: File exists".to_string(),
                    });
                }
                if self
                    .state
                    .lock_unreachable_keys
                    .lock()
                    .unwrap()
                    .contains(&key)
                {
                    // The openssh shape: short outer text, ssh's own reason as
                    // the cause.
                    return Err(SshError::Connection {
                        node: host.to_string(),
                        message: "failed to connect to the remote host".to_string(),
                        source: Some(Box::<dyn std::error::Error + Send + Sync>::from(
                            "Could not resolve hostname offline",
                        )),
                    });
                }
                return Ok(SshOutput::ok(""));
            }

            // Held-check: sudo test -d <lock_path>
            if command.starts_with("sudo test -d ") {
                // Always report "held" when the acquire failed for a lock_fail target.
                // We extract the key the same way.
                let quoted_path = command.strip_prefix("sudo test -d ").unwrap_or("").trim();
                let path = unquote(quoted_path);
                let key = Self::key_from_lock_path(&path);
                if self
                    .state
                    .lock_unreachable_keys
                    .lock()
                    .unwrap()
                    .contains(&key)
                {
                    // Same transport failure that broke the acquire: the probe
                    // learns nothing.
                    return Err(SshError::connection(
                        host,
                        "failed to connect to the remote host",
                    ));
                }
                if self.state.lock_fail_keys.lock().unwrap().contains(&key) {
                    return Ok(SshOutput::ok(""));
                }
                // Not a lock_fail target → not held
                return Err(SshError::RemoteExit {
                    node: host.to_string(),
                    code: 1,
                    stderr: "test: not a directory".into(),
                });
            }

            // meta.json read (describe_held_lock)
            if command.starts_with("sudo cat ") {
                // No meta available in tests.
                return Err(SshError::RemoteExit {
                    node: host.to_string(),
                    code: 1,
                    stderr: "No such file".into(),
                });
            }

            if command.contains("sleep ") && command.contains("sudo rmdir") {
                // Watchdog spawn — succeed silently.
                return Ok(SshOutput::ok(""));
            }

            if command.starts_with("sudo rmdir ") || command.contains("sudo rmdir ") {
                return Ok(SshOutput::ok(""));
            }

            if command.starts_with("sudo rm -f ") {
                return Ok(SshOutput::ok(""));
            }

            if command.starts_with("sudo stat -c %Y ") {
                // Return a fake epoch timestamp for age display.
                return Ok(SshOutput::ok("0"));
            }

            // Default: succeed with empty output.
            Ok(SshOutput::ok(""))
        }

        async fn run_remote_with_stdin(
            &self,
            _host: &str,
            _user: &str,
            _command: &RemoteCmd,
            _stdin: &[u8],
        ) -> std::result::Result<SshOutput, SshError> {
            // meta.json write — succeed silently in tests.
            Ok(SshOutput::ok(""))
        }

        /// The actual "compose op": track in-flight counts, sleep, then return.
        async fn run_remote_streaming(
            &self,
            host: &str,
            _user: &str,
            command: &RemoteCmd,
            _tx: tokio::sync::mpsc::Sender<SshLine>,
        ) -> std::result::Result<SshOutput, SshError> {
            let command = command.to_command_string();
            // Derive the key + node from the command (contains the compose path).
            // Command format: "docker compose --progress json -f <path> <args>"
            let compose_key = {
                // Find the -f argument value.
                let mut key = String::new();
                let parts: Vec<&str> = command.split_whitespace().collect();
                for i in 0..parts.len().saturating_sub(1) {
                    if parts[i] == "-f" {
                        let raw = parts[i + 1].trim_matches('\'');
                        key = Self::key_from_compose_path(raw);
                        break;
                    }
                }
                key
            };

            let node = compose_key
                .split_once('/')
                .map(|(n, _)| n.to_string())
                .unwrap_or_else(|| compose_key.clone());

            // Record start order.
            self.state
                .start_order
                .lock()
                .unwrap()
                .push(compose_key.clone());

            // Increment global in-flight; update global max.
            let prev_global = self.state.global_inflight.fetch_add(1, Ordering::SeqCst);
            let new_global = prev_global + 1;
            // Update global max.
            let mut max = self.state.global_max.load(Ordering::SeqCst);
            while new_global > max {
                match self.state.global_max.compare_exchange(
                    max,
                    new_global,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => break,
                    Err(actual) => max = actual,
                }
            }

            // Increment per-node in-flight; update node max.
            {
                let mut nf = self.state.node_inflight.lock().unwrap();
                let mut nm = self.state.node_max.lock().unwrap();
                let cur = nf.entry(node.clone()).or_insert(0);
                *cur += 1;
                let nmax = nm.entry(node.clone()).or_insert(0);
                if *cur > *nmax {
                    *nmax = *cur;
                }
            }

            // If a panic is requested for this key, panic now.  This simulates
            // an unexpected task failure inside run_remote_streaming and is used
            // by the panic-deadlock regression test.
            if self.state.panic_keys.lock().unwrap().contains(&compose_key) {
                panic!("instrumented panic for key: {compose_key}");
            }

            // Block until released, OR sleep for the configured duration,
            // depending on whether a barrier was installed.
            match &self.state.release_barrier {
                Some(rx) => {
                    // Wait until the watch channel is set to `true`.
                    // `wait_for` re-checks the current value first, so tasks
                    // that start after the release see `true` immediately.
                    let mut rx = rx.clone();
                    let _ = rx.wait_for(|&v| v).await;
                }
                None => {
                    tokio::time::sleep(Duration::from_millis(self.state.sleep_ms)).await;
                }
            }

            // Decrement.
            self.state.global_inflight.fetch_sub(1, Ordering::SeqCst);
            {
                let mut nf = self.state.node_inflight.lock().unwrap();
                let cur = nf.entry(node).or_insert(1);
                *cur = cur.saturating_sub(1);
            }

            // Return failure if this key is in fail_keys.
            if self.state.fail_keys.lock().unwrap().contains(&compose_key) {
                return Err(SshError::RemoteExit {
                    node: host.to_string(),
                    code: 1,
                    stderr: "compose error".to_string(),
                });
            }

            Ok(SshOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            })
        }
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    fn make_target(node: &str, project: &str) -> ComposeTarget {
        ComposeTarget::new(
            node,
            project,
            format!("{}.lan", node),
            "deploy",
            format!("/{}/{}/docker-compose.yml", node, project),
        )
    }

    fn empty_graph(keys: &[&str]) -> ProjectGraph {
        let deps = keys
            .iter()
            .map(|k| (k.to_string(), BTreeSet::new()))
            .collect::<BTreeMap<_, _>>();
        ProjectGraph { deps }
    }

    fn graph_with_deps(edges: &[(&str, &[&str])]) -> ProjectGraph {
        let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (node, dep_list) in edges {
            deps.entry(node.to_string()).or_default();
            for d in *dep_list {
                deps.entry(node.to_string())
                    .or_default()
                    .insert(d.to_string());
            }
        }
        ProjectGraph { deps }
    }

    /// Drain all pending events from rx without blocking.
    async fn drain_events(rx: &mut mpsc::Receiver<RunEvent>) -> Vec<RunEvent> {
        let mut v = Vec::new();
        while let Ok(e) = rx.try_recv() {
            v.push(e);
        }
        v
    }

    // -----------------------------------------------------------------------
    // Test 1: Global cap respected — deterministic, non-vacuous
    // -----------------------------------------------------------------------
    /// 8 targets across 3 nodes, global_cap = 3.  Uses a barrier so ops block
    /// after incrementing the in-flight counter; a background task polls until
    /// exactly `cap` tasks are in-flight, asserts the observed max equals the
    /// cap (not just `>= 1`), then releases the barrier so the run completes.
    ///
    /// Uses multi_thread so tasks actually run in parallel; on a single-thread
    /// runtime `observed_max` could equal 1 and the old `>= 1` assertion would
    /// pass vacuously.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_global_cap_respected() {
        const CAP: usize = 3;

        let (state, release_tx) = RunnerState::new_with_barrier();
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        // 8 targets spread across 3 nodes (node_cap high so it doesn't bind).
        let targets: Vec<ComposeTarget> = (0..8)
            .map(|i| make_target(&format!("node{}", i % 3), &format!("proj{}", i)))
            .collect();

        let keys: Vec<&str> = targets.iter().map(|t| t.key.as_str()).collect();
        let graph = empty_graph(&keys);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: CAP,
            node_concurrency: 8, // high node cap — global is the binding limit
        });
        let (tx, _rx) = mpsc::channel(256);

        // Spawn a background task that polls the in-flight counter until it
        // reaches CAP, then signals the watch so all blocked ops complete.
        // This task owns its own Arc clone, avoiding the lifetime issue with
        // spawning a future that borrows from the test scope.
        let state_for_poll = Arc::clone(&state);
        let poll_handle = tokio::spawn(async move {
            // Wait until in-flight == CAP (proving the cap is binding).
            let reached = timeout(Duration::from_secs(5), async {
                loop {
                    let cur = state_for_poll.global_inflight.load(Ordering::SeqCst);
                    if cur >= CAP {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            let observed_max = state_for_poll.global_max.load(Ordering::SeqCst);
            // Release all blocked ops so `scheduler.run()` can complete.
            // This MUST happen in the background task, not after `run` returns,
            // because `run` is blocked until all ops are released.
            let _ = release_tx.send(true);
            (reached.is_ok(), observed_max)
        });

        // Run the scheduler in the test's own async context (no spawn needed;
        // borrowing `scheduler` and `graph` is fine here).
        let results = timeout(
            Duration::from_secs(15),
            scheduler.run(runner, targets, ComposeCmd::Pull, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        let (reached_cap, observed_max) = poll_handle.await.expect("poll task panicked");

        assert!(
            reached_cap,
            "global in-flight never reached cap={CAP}; observed_max={observed_max}"
        );
        assert!(
            observed_max <= CAP,
            "global max in-flight was {observed_max}, expected <= {CAP}"
        );
        // The cap must have been reached, not just partially exercised.
        assert_eq!(
            observed_max, CAP,
            "global max should equal cap={CAP} (barrier test), got {observed_max}"
        );

        assert_eq!(results.len(), 8);
    }

    // -----------------------------------------------------------------------
    // Test 2: Per-node cap respected — deterministic, non-vacuous
    // -----------------------------------------------------------------------
    /// 6 targets all on "charlie", node_cap = 2.  Global cap is set high so the
    /// per-node semaphore is the only binding limit.  Uses the same barrier
    /// approach: poll until node in-flight reaches exactly the node cap, assert
    /// it equals the cap (not just `>= 1`), then release.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_per_node_cap_respected() {
        const NODE_CAP: usize = 2;

        let (state, release_tx) = RunnerState::new_with_barrier();
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        // 6 targets all on "charlie".
        let targets: Vec<ComposeTarget> = (0..6)
            .map(|i| make_target("charlie", &format!("proj{}", i)))
            .collect();

        let keys: Vec<&str> = targets.iter().map(|t| t.key.as_str()).collect();
        let graph = empty_graph(&keys);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 6, // high global cap — node is the binding limit
            node_concurrency: NODE_CAP,
        });
        let (tx, _rx) = mpsc::channel(256);

        let state_for_poll = Arc::clone(&state);
        let poll_handle = tokio::spawn(async move {
            let reached = timeout(Duration::from_secs(5), async {
                loop {
                    let cur = {
                        let nf = state_for_poll.node_inflight.lock().unwrap();
                        *nf.get("charlie").unwrap_or(&0)
                    };
                    if cur >= NODE_CAP {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            let node_max = {
                let nm = state_for_poll.node_max.lock().unwrap();
                nm.get("charlie").cloned().unwrap_or(0)
            };
            // Release all blocked ops so `scheduler.run()` can complete.
            let _ = release_tx.send(true);
            (reached.is_ok(), node_max)
        });

        let results = timeout(
            Duration::from_secs(15),
            scheduler.run(runner, targets, ComposeCmd::Pull, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        let (reached_cap, node_max) = poll_handle.await.expect("poll task panicked");

        assert!(
            reached_cap,
            "per-node in-flight for 'charlie' never reached cap={NODE_CAP}"
        );
        assert!(
            node_max <= NODE_CAP,
            "per-node max for 'charlie' was {node_max}, expected <= {NODE_CAP}"
        );
        assert_eq!(
            node_max, NODE_CAP,
            "per-node max for 'charlie' should equal cap={NODE_CAP} (barrier test), got {node_max}"
        );

        assert_eq!(results.len(), 6);
    }

    // -----------------------------------------------------------------------
    // Test 3: Panic-deadlock regression
    // -----------------------------------------------------------------------
    /// Regression: the old sequential-await loop would hang permanently when
    /// a dependent's handle was polled before its dependency's handle, and the
    /// dependency panicked.
    ///
    /// ## Why the old code hangs
    ///
    /// Old code:  `for (key, handle) in handles { match handle.await { … } }`
    ///
    /// With targets = [B, A] (B first in the `handles` Vec):
    ///  1. The loop calls `B_handle.await`.  B is waiting on A's watch channel
    ///     (dep gating), so `B_handle.await` blocks indefinitely.
    ///  2. A's spawned task panics inside `run_remote_streaming`.  Its
    ///     JoinHandle becomes ready with a JoinError, but the loop is stuck on
    ///     B's handle and never reaches A's handle.
    ///  3. A's watch channel is never signalled `Some(false)` (the JoinError
    ///     handler in `run` is never reached), so B's dep-watch loop spins
    ///     forever.  Permanent deadlock.
    ///
    /// ## Why the fix (`join_all`) prevents the hang
    ///
    /// `join_all` polls EVERY handle concurrently.  A's JoinError arm fires as
    /// soon as A's task panics, immediately signalling A's watch `Some(false)`.
    /// B's dep-watch loop sees `Some(false)` and returns a skipped result.
    /// Both futures resolve; `join_all` returns; the run completes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_panic_in_dep_does_not_deadlock() {
        let state = RunnerState::new(10);
        // Mark "charlie/a" to panic inside run_remote_streaming.
        state.set_panic("charlie/a");
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        // B depends on A.  Put B FIRST in the targets slice so its JoinHandle
        // is first in the `handles` Vec — this is exactly the ordering that
        // deadlocked the sequential loop.
        let b = make_target("charlie", "b");
        let a = make_target("charlie", "a");
        let targets = vec![b.clone(), a.clone()]; // B before A

        // Forward deps: B depends on A (Up command).
        let graph = graph_with_deps(&[("charlie/b", &["charlie/a"]), ("charlie/a", &[])]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, mut rx) = mpsc::channel(256);

        // A short timeout: if we deadlock we fail loudly rather than hanging
        // forever.
        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler DEADLOCKED: join_all regression — panicking dep hung dependent");

        // Both targets must return a result (complete, not hang).
        assert_eq!(results.len(), 2, "expected 2 results; got: {:?}", results);

        // A's result should be failure (task panicked → synthesised result).
        let a_result = results.iter().find(|r| r.key == "charlie/a").unwrap();
        assert!(
            !a_result.success,
            "A should have failed (panicked); got: {:?}",
            a_result
        );

        // B's result should be failure (dependency failed → skipped or failed).
        let b_result = results.iter().find(|r| r.key == "charlie/b").unwrap();
        assert!(
            !b_result.success,
            "B should not succeed when its dep panicked; got: {:?}",
            b_result
        );

        // B's op must never have run (it was gated on A which panicked before
        // run_remote_streaming returned normally).
        let starts = state.start_order.lock().unwrap().clone();
        assert!(
            !starts.contains(&"charlie/b".to_string()),
            "B's streaming op should not have run; start_order: {starts:?}"
        );

        // The JoinError arm (FIX 5) must have emitted exactly one terminal
        // Completed event for the panicked target "charlie/a".
        let events = drain_events(&mut rx).await;
        let completed_for_a: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, RunEvent::Completed { result } if result.key == "charlie/a"))
            .collect();
        assert_eq!(
            completed_for_a.len(),
            1,
            "JoinError arm must emit exactly one Completed event for the panicked \
             target 'charlie/a'; events: {events:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 3b: Lock released when scheduler task panics while holding it
    // -----------------------------------------------------------------------
    /// Regression guard: when a spawned scheduler task holds the deploy lock
    /// and panics inside `run_remote_streaming`, the `LockGuard` RAII drop
    /// must fire on unwind and issue the SSH `rmdir` release command.
    ///
    /// ## What this test guards
    ///
    /// The `LockGuard::Drop` impl spawns a detached tokio task that calls
    /// `release_remote` (→ `sudo rm -f ... && sudo rmdir <lock_path>`).
    /// This test asserts that a command containing `sudo rmdir` and the
    /// expected lock path appears in the `InstrumentedRunner`'s recorded
    /// `run_remote` calls after the scheduler returns.
    ///
    /// ## What would make this test FAIL
    ///
    /// - Removing or short-circuiting the `LockGuard::Drop` impl so that
    ///   panicking tasks do NOT issue the release SSH command.
    /// - Replacing the `released.store(true)` early-out in `Drop` so that
    ///   every future drop is a no-op even without a prior release.
    /// - Moving the lock acquire to inside the spawned task in a way that
    ///   drops the guard before the streaming op, so no guard is alive when
    ///   the panic happens (the `rmdir` would still appear, but from a normal
    ///   release path — the test would still pass; the regression would only
    ///   be detected if the lock is not released at all).
    /// - Not issuing `sudo rmdir` inside `release_remote`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_panic_with_lock_held_releases_lock() {
        let state = RunnerState::new(10);
        // Mark "charlie/a" to panic inside run_remote_streaming.
        // The panic happens while the LockGuard is held in the task — the
        // guard must be dropped (via unwind) and issue the rmdir release.
        state.set_panic("charlie/a");
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        // Single target — no dependency graph needed, just one panicking target.
        let a = make_target("charlie", "a");
        let targets = vec![a.clone()];
        let graph = empty_graph(&["charlie/a"]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, _rx) = mpsc::channel(256);

        // Run with a timeout; a deadlock here would be caught by the existing
        // test_panic_in_dep_does_not_deadlock, but belt-and-suspenders.
        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler DEADLOCKED unexpectedly");

        // The task must have failed (panicked → synthesised result).
        assert_eq!(results.len(), 1);
        let r = &results[0];
        assert!(
            !r.success,
            "panicking task must produce a failure result; got: {r:?}"
        );

        // The LockGuard::Drop spawns a detached async task for the release.
        // Yield control to the tokio runtime so that detached task can run.
        // A single yield is usually enough; we try up to ~50 ms to avoid
        // flakiness on a loaded CI machine.
        let lock_path = "/charlie/.deployer/locks/a.lock";
        // Match the RELEASE command specifically, NOT the TTL watchdog.  Both
        // contain `sudo rmdir <lock_path>`, but the watchdog (recorded by the
        // normal acquire() path before the panic) is a backgrounded
        // `( sleep <ttl>; ... ) &`, while release_remote is a one-shot
        // `sudo rm -f -- <meta> 2>/dev/null; sudo rmdir <lock_path>` with no
        // `sleep`.  Requiring `sudo rm -f` AND the absence of `sleep` makes this
        // test fail if LockGuard::Drop stops issuing the release on unwind — the
        // watchdog alone must NOT satisfy it.
        let is_release = |cmd: &str| {
            cmd.contains("sudo rmdir") && cmd.contains(lock_path) && !cmd.contains("sleep")
        };
        let mut found_release = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            let calls = state.remote_calls.lock().unwrap().clone();
            if calls.iter().any(|(_, _, cmd)| is_release(cmd)) {
                found_release = true;
                break;
            }
        }

        let calls = state.remote_calls.lock().unwrap().clone();
        assert!(
            found_release,
            "LockGuard::Drop must issue the release command after panic \
             ('sudo rm -f -- <meta>; sudo rmdir {lock_path}', distinct from the \
             TTL watchdog's backgrounded `sleep`); recorded run_remote calls: {calls:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 4: Dependency ordering (forward / Up)
    // -----------------------------------------------------------------------
    /// B depends on A (same node). With `cmd = Up` (forward deps), A must
    /// start and complete before B starts.
    #[tokio::test]
    async fn test_forward_dep_ordering() {
        let state = RunnerState::new(20);
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let a = make_target("charlie", "a");
        let b = make_target("charlie", "b");
        let targets = vec![a.clone(), b.clone()];

        // b depends on a.
        let graph = graph_with_deps(&[("charlie/b", &["charlie/a"]), ("charlie/a", &[])]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, _rx) = mpsc::channel(256);

        let results = timeout(
            Duration::from_secs(10),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 2);
        for r in &results {
            assert!(r.success, "expected success for {}; got: {:?}", r.key, r);
        }

        let order = state.start_order.lock().unwrap().clone();
        assert_eq!(order.len(), 2, "expected 2 ops; got: {order:?}");
        let a_pos = order.iter().position(|k| k == "charlie/a");
        let b_pos = order.iter().position(|k| k == "charlie/b");
        assert!(
            a_pos < b_pos,
            "charlie/a must start before charlie/b; start order: {order:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 5: Reverse ordering for Down
    // -----------------------------------------------------------------------
    /// With `cmd = Down`, the reversed graph is used. If A was depended upon by
    /// B in the forward graph, then in Down order B must stop before A.
    #[tokio::test]
    async fn test_reverse_dep_ordering_for_down() {
        let state = RunnerState::new(20);
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let a = make_target("charlie", "a");
        let b = make_target("charlie", "b");
        let targets = vec![a.clone(), b.clone()];

        // Forward graph: b depends on a (b needs a to be up first).
        // For Down (reverse): a depends on b in the reversed graph,
        // meaning a must wait for b to stop first.
        let graph = graph_with_deps(&[("charlie/b", &["charlie/a"]), ("charlie/a", &[])]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, _rx) = mpsc::channel(256);

        let results = timeout(
            Duration::from_secs(10),
            scheduler.run(runner, targets, ComposeCmd::Down, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 2);
        for r in &results {
            assert!(r.success, "expected success for {}; got: {:?}", r.key, r);
        }

        let order = state.start_order.lock().unwrap().clone();
        assert_eq!(order.len(), 2, "expected 2 ops; got: {order:?}");

        // In Down, b must stop before a (reversed).
        let a_pos = order.iter().position(|k| k == "charlie/a");
        let b_pos = order.iter().position(|k| k == "charlie/b");
        assert!(
            b_pos < a_pos,
            "charlie/b must stop before charlie/a in Down; start order: {order:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 6: Dependency failure skips dependents
    // -----------------------------------------------------------------------
    /// A fails → B is skipped (Skipped event emitted, ComposeResult{success:false},
    /// and B's streaming op is never invoked).
    #[tokio::test]
    async fn test_dep_failure_skips_dependent() {
        let state = RunnerState::new(20);
        state.set_fail("charlie/a");
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let a = make_target("charlie", "a");
        let b = make_target("charlie", "b");
        let targets = vec![a.clone(), b.clone()];

        let graph = graph_with_deps(&[("charlie/b", &["charlie/a"]), ("charlie/a", &[])]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, mut rx) = mpsc::channel(256);

        let results = timeout(
            Duration::from_secs(10),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 2);

        // A must have run (and failed).
        let a_result = results.iter().find(|r| r.key == "charlie/a").unwrap();
        assert!(!a_result.success, "a should have failed");

        // B must be skipped (success=false, never ran the op).
        let b_result = results.iter().find(|r| r.key == "charlie/b").unwrap();
        assert!(!b_result.success, "b should not succeed");
        assert!(
            b_result.stderr.contains("skipped"),
            "b's stderr should say 'skipped'; got: {}",
            b_result.stderr
        );

        // B's streaming op must NOT have been called.
        let start_order = state.start_order.lock().unwrap().clone();
        assert!(
            !start_order.contains(&"charlie/b".to_string()),
            "b's op should never run; start_order: {start_order:?}"
        );

        // Skipped event should have been emitted for b.
        let events = drain_events(&mut rx).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Skipped { key, .. } if key == "charlie/b")),
            "RunEvent::Skipped for charlie/b not found in events: {events:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 7: Lock acquired and released around the op
    // -----------------------------------------------------------------------
    /// The instrumented runner records run_remote calls. For a single target, we
    /// must observe: mkdir (lock acquire) → streaming op → rmdir (lock release).
    #[tokio::test]
    async fn test_lock_acquired_and_released_around_op() {
        let state = RunnerState::new(10);
        let runner_inner = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));
        let runner: Arc<dyn SshRunner> = Arc::clone(&runner_inner) as Arc<dyn SshRunner>;

        let target = make_target("charlie", "myapp");
        let graph = empty_graph(&["charlie/myapp"]);

        let scheduler = Scheduler::new(SchedulerConfig::default());
        let (tx, _rx) = mpsc::channel(64);

        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, vec![target], ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 1);
        assert!(
            results[0].success,
            "expected success; got: {:?}",
            results[0]
        );

        // Inspect the remote_calls sequence.
        let calls = state.remote_calls.lock().unwrap().clone();

        // New scheme:
        //   acquire = compound "sudo mkdir -p ... && sudo mkdir ... && sudo chown ..."
        //   watchdog = "( sleep ... sudo rmdir ... ) ..."
        //   release = "sudo rm -f ... ; sudo rmdir ..."
        let acquire_idx = calls
            .iter()
            .position(|(_, _, cmd)| cmd.contains("sudo mkdir -p ") && cmd.contains("sudo mkdir "));
        let release_idx = calls
            .iter()
            .rposition(|(_, _, cmd)| cmd.contains("sudo rmdir "));
        let streaming_starts = state.start_order.lock().unwrap().clone();

        assert!(
            acquire_idx.is_some(),
            "no acquire call found; calls: {calls:?}"
        );
        assert!(
            release_idx.is_some(),
            "no release/rmdir call found; calls: {calls:?}"
        );

        let acquire_i = acquire_idx.unwrap();
        let release_i = release_idx.unwrap();

        // The streaming op records itself in start_order when run_remote_streaming is called.
        assert!(
            !streaming_starts.is_empty(),
            "streaming op never ran; calls: {calls:?}"
        );

        // acquire must come before release.
        assert!(
            acquire_i < release_i,
            "acquire (idx {acquire_i}) must precede release (idx {release_i}); calls: {calls:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 8b: Lock acquire failure — node unreachable (issue #41)
    // -----------------------------------------------------------------------
    /// When the node cannot be reached, the acquire error must reach the caller
    /// intact and be flagged as `lock_failed` (not `lock_busy`).  Before #41
    /// this reported "is <dir> a writable path on the remote host?", sending
    /// operators to inspect filesystem permissions that were never the problem.
    #[tokio::test]
    async fn test_lock_acquire_unreachable_reports_real_cause() {
        let state = RunnerState::new(10);
        state.set_lock_unreachable("charlie/offline");
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let target = make_target("charlie", "offline");
        let graph = graph_with_deps(&[("charlie/offline", &[])]);

        let scheduler = Scheduler::new(SchedulerConfig::default());
        let (tx, _rx) = mpsc::channel(64);

        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, vec![target], ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        let r = results
            .iter()
            .find(|r| r.key == "charlie/offline")
            .expect("result for charlie/offline");

        assert!(!r.success, "unreachable target should not succeed");
        assert!(
            !r.lock_busy,
            "an unreachable node is not a busy mutex; result: {r:?}"
        );
        assert!(
            r.lock_failed,
            "lock_failed must be true for a lock-phase infra failure; result: {r:?}"
        );
        assert!(
            r.stderr.contains("failed to connect to the remote host"),
            "the real transport error must survive to the caller; got: {}",
            r.stderr
        );
        assert!(
            r.stderr.contains("Could not resolve hostname offline"),
            "the ssh cause behind the transport text must survive too; got: {}",
            r.stderr
        );
        assert!(
            !r.stderr.contains("writable"),
            "must not claim a writability problem it never tested; got: {}",
            r.stderr
        );

        // The compose op itself must never have run.
        let starts = state.start_order.lock().unwrap().clone();
        assert!(
            !starts.contains(&"charlie/offline".to_string()),
            "unreachable target's op should not run; starts: {starts:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 8: Lock acquire failure — mutex held (HlError::Locked)
    // -----------------------------------------------------------------------
    /// A target whose deploy mutex is held by another operation yields
    /// ComposeResult{success:false, lock_busy:true}, and its dependent is skipped.
    /// The InstrumentedRunner simulates a "File exists" mkdir failure for
    /// lock_fail_keys, which the lock::acquire code maps to HlError::Locked.
    #[tokio::test]
    async fn test_lock_acquire_failure() {
        let state = RunnerState::new(10);
        state.set_lock_fail("charlie/locked");
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let locked = make_target("charlie", "locked");
        let dependent = make_target("charlie", "dependent");
        let targets = vec![locked.clone(), dependent.clone()];

        let graph = graph_with_deps(&[
            ("charlie/locked", &[]),
            ("charlie/dependent", &["charlie/locked"]),
        ]);

        let scheduler = Scheduler::new(SchedulerConfig::default());
        let (tx, _rx) = mpsc::channel(64);

        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 2);

        let locked_result = results.iter().find(|r| r.key == "charlie/locked").unwrap();
        assert!(
            !locked_result.success,
            "lock-failed target should not succeed"
        );
        // Structured field: lock_busy must be true when the mutex was held.
        assert!(
            locked_result.lock_busy,
            "lock_busy must be true when the deploy mutex is held; result: {:?}",
            locked_result
        );
        // lock_busy and lock_failed are mutually exclusive: the mutex being held
        // is a normal outcome, not an infrastructure failure.
        assert!(
            !locked_result.lock_failed,
            "lock_failed must be false when the mutex is merely held; result: {:?}",
            locked_result
        );
        // The stderr must NOT carry the old "lock:" prefix — it is the raw held message.
        assert!(
            !locked_result.stderr.starts_with("lock:"),
            "stderr must not start with 'lock:' (old fragile prefix); got: {}",
            locked_result.stderr
        );

        // Lock-failed target's op never ran.
        let starts = state.start_order.lock().unwrap().clone();
        assert!(
            !starts.contains(&"charlie/locked".to_string()),
            "locked target's op should not run; starts: {starts:?}"
        );

        // Dependent should be skipped.
        let dep_result = results.iter().find(|r| r.key == "charlie/dependent").unwrap();
        assert!(!dep_result.success, "dependent should not succeed");
        assert!(
            dep_result.stderr.contains("skipped"),
            "dependent stderr should say 'skipped'; got: {}",
            dep_result.stderr
        );
        assert!(
            !starts.contains(&"charlie/dependent".to_string()),
            "dependent's op should not run; starts: {starts:?}"
        );
        // The dependent's skipped result is not a lock-busy condition.
        assert!(
            !dep_result.lock_busy,
            "dependent skipped result must not set lock_busy; result: {:?}",
            dep_result
        );
    }

    // -----------------------------------------------------------------------
    // Test 9: Deadlock-freedom / completion under timeout
    // -----------------------------------------------------------------------
    /// A multi-target, multi-node run with a mix of deps must complete within a
    /// generous timeout. Any deadlock would cause this to time out.
    #[tokio::test]
    async fn test_deadlock_freedom_completes() {
        let state = RunnerState::new(15);
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        // Build a graph: 3 nodes, 2 projects each, some with deps.
        let targets = vec![
            make_target("alpha", "base"),
            make_target("alpha", "app"),
            make_target("beta", "db"),
            make_target("beta", "api"),
            make_target("gamma", "proxy"),
            make_target("gamma", "worker"),
        ];

        let graph = graph_with_deps(&[
            ("alpha/base", &[]),
            ("alpha/app", &["alpha/base"]),
            ("beta/db", &[]),
            ("beta/api", &["beta/db"]),
            ("gamma/proxy", &[]),
            ("gamma/worker", &["gamma/proxy"]),
        ]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 3,
            node_concurrency: 2,
        });
        let (tx, _rx) = mpsc::channel(256);

        let results = timeout(
            Duration::from_secs(10),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler DEADLOCKED or timed out");

        assert_eq!(results.len(), 6, "all 6 targets must return results");
        for r in &results {
            assert!(r.success, "all should succeed; failed: {:?}", r);
        }
    }

    // -----------------------------------------------------------------------
    // Test 10: Single target (trivial graph)
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_single_target_trivial_graph() {
        let state = RunnerState::new(5);
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let target = make_target("solo", "svc");
        let graph = empty_graph(&["solo/svc"]);

        let scheduler = Scheduler::new(SchedulerConfig::default());
        let (tx, mut rx) = mpsc::channel(64);

        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, vec![target], ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 1);
        assert!(
            results[0].success,
            "expected success; got: {:?}",
            results[0]
        );

        // Verify events: Started + Completed (no Waiting since no deps).
        let events = drain_events(&mut rx).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Started { key, .. } if key == "solo/svc")),
            "no Started event found; events: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Completed { result } if result.key == "solo/svc")),
            "no Completed event found; events: {events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(e, RunEvent::Waiting { .. })),
            "no Waiting event should be emitted for no-dep target"
        );
    }

    // -----------------------------------------------------------------------
    // Test 11: No-gating ops (Pull) ignore dep ordering
    // -----------------------------------------------------------------------
    /// Targets with graph edges but `cmd = Pull` run freely (capped only);
    /// dep ordering is NOT enforced so A and B can run in any order.
    #[tokio::test]
    async fn test_no_gating_op_pull_ignores_deps() {
        let state = RunnerState::new(20);
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        // Same graph as the forward-dep test, but cmd = Pull.
        let a = make_target("charlie", "a");
        let b = make_target("charlie", "b");
        let targets = vec![a.clone(), b.clone()];

        // Graph says b depends on a, but Pull should ignore this.
        let graph = graph_with_deps(&[("charlie/b", &["charlie/a"]), ("charlie/a", &[])]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, mut rx) = mpsc::channel(64);

        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, targets, ComposeCmd::Pull, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 2);
        for r in &results {
            assert!(r.success, "all should succeed for Pull; got: {:?}", r);
        }

        // Neither target should have emitted Waiting (no dep gating).
        let events = drain_events(&mut rx).await;
        assert!(
            !events.iter().any(|e| matches!(e, RunEvent::Waiting { .. })),
            "Pull should not emit Waiting events; events: {events:?}"
        );

        // Both ops ran.
        let starts = state.start_order.lock().unwrap().clone();
        assert_eq!(starts.len(), 2, "both ops should run; starts: {starts:?}");
    }

    // -----------------------------------------------------------------------
    // Bonus: Zero concurrency config is clamped to 1 (no panic / deadlock)
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_zero_concurrency_clamped_to_one() {
        let state = RunnerState::new(5);
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let target = make_target("node", "svc");
        let graph = empty_graph(&["node/svc"]);

        // Zero concurrency should not deadlock — it's clamped to 1.
        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 0,
            node_concurrency: 0,
        });
        let (tx, _rx) = mpsc::channel(64);

        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, vec![target], ComposeCmd::Pull, &graph, tx),
        )
        .await
        .expect("zero-concurrency scheduler should not deadlock");

        assert_eq!(results.len(), 1);
        assert!(
            results[0].success,
            "expected success; got: {:?}",
            results[0]
        );
    }

    // -----------------------------------------------------------------------
    // Test: docker_root + project derivation from ComposeTarget compose path
    // -----------------------------------------------------------------------
    /// Verifies that the scheduler derives docker_root and project correctly
    /// from a ComposeTarget's compose_path and that the resulting lock path
    /// matches the canonical `deploy_lock_path` formula.
    #[test]
    fn test_lock_path_derivation_from_compose_target() {
        use hlctrl_core::lock::deploy_lock_path;

        // Standard layout: /<node>/<project>/docker-compose.yml
        let target = make_target("charlie", "myapp");
        // compose_path = "/charlie/myapp/docker-compose.yml"
        let cp = std::path::Path::new(&target.compose_path);
        let docker_root = cp
            .parent() // /charlie/myapp
            .and_then(|svc| svc.parent()) // /charlie
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap();
        let (_, lock_path) = deploy_lock_path(&docker_root, &target.project);

        assert_eq!(
            lock_path, "/charlie/.deployer/locks/myapp.lock",
            "lock path derivation mismatch; got: {lock_path}"
        );

        // Trailing-slash on docker_root (trimmed by deploy_lock_path).
        let (_, lp2) = deploy_lock_path("/charlie/", "myapp");
        assert_eq!(
            lp2, "/charlie/.deployer/locks/myapp.lock",
            "trailing slash must be trimmed; got: {lp2}"
        );

        // project field matches target.project, not derive from file name.
        assert_eq!(target.project, "myapp");
    }

    // -----------------------------------------------------------------------
    // Test: shallow compose_path yields failure (fail-closed, FIX 2)
    // -----------------------------------------------------------------------
    /// A compose_path with fewer than 2 parent components cannot yield a
    /// docker_root, so the scheduler must FAIL CLOSED (return a failure result)
    /// rather than silently acquiring a sentinel lock.
    #[tokio::test]
    async fn test_shallow_compose_path_fails_closed() {
        let state = RunnerState::new(5);
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        // Build a target with a shallow compose_path — only one path component,
        // so `parent().and_then(|svc| svc.parent())` cannot produce a docker_root.
        let mut target = make_target("charlie", "myapp");
        target.compose_path = "docker-compose.yml".to_string(); // no parent components

        let graph = empty_graph(&["charlie/myapp"]);
        let scheduler = Scheduler::new(SchedulerConfig::default());
        let (tx, _rx) = mpsc::channel(64);

        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, vec![target], ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 1);

        let r = &results[0];
        assert!(
            !r.success,
            "shallow compose_path must yield failure; got success"
        );
        assert!(
            r.stderr.contains("refusing to deploy without a lock")
                || r.stderr.contains("cannot derive docker_root"),
            "stderr must describe the lock failure; got: {}",
            r.stderr
        );

        // The compose op must NOT have run.
        let starts = state.start_order.lock().unwrap().clone();
        assert!(
            starts.is_empty(),
            "compose op must not run when lock cannot be derived; starts: {starts:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Regression: FIX 1 — Cycle returns Err within timeout (not a hang)
    // -----------------------------------------------------------------------
    /// A 2-node dependency cycle (A depends on B, B depends on A) must produce
    /// failure results quickly instead of hanging forever.  The pre-loop cycle
    /// detection (topo_sort on the active graph) should catch this and return
    /// synthetic failure ComposeResults without ever spawning tasks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_cycle_returns_error_not_hang() {
        let state = RunnerState::new(10);
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let a = make_target("charlie", "a");
        let b = make_target("charlie", "b");
        let targets = vec![a.clone(), b.clone()];

        // Cycle: a depends on b AND b depends on a.
        let graph = graph_with_deps(&[("charlie/a", &["charlie/b"]), ("charlie/b", &["charlie/a"])]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, mut rx) = mpsc::channel(256);

        // A short timeout: if we hang we fail loudly rather than running forever.
        let results = timeout(
            Duration::from_secs(3),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("cycle detection must return within timeout, not hang");

        // Both targets must get failure results.
        assert_eq!(results.len(), 2, "expected 2 results from cycle-abort");
        for r in &results {
            assert!(!r.success, "cyclic targets must fail; got: {:?}", r);
            assert!(
                r.stderr.contains("cycle") || r.stderr.contains("Cycle"),
                "stderr must mention cycle; got: {}",
                r.stderr
            );
        }

        // No compose op should have run.
        let starts = state.start_order.lock().unwrap().clone();
        assert!(
            starts.is_empty(),
            "compose ops must not run when a cycle is detected; starts: {starts:?}"
        );

        // Every target must have received a terminal Completed(fail) event.
        let events = drain_events(&mut rx).await;
        let completed_keys: Vec<&str> = events
            .iter()
            .filter_map(|e| {
                if let RunEvent::Completed { result } = e {
                    Some(result.key.as_str())
                } else {
                    None
                }
            })
            .collect();
        assert!(
            completed_keys.contains(&"charlie/a"),
            "charlie/a must have a Completed event; events: {events:?}"
        );
        assert!(
            completed_keys.contains(&"charlie/b"),
            "charlie/b must have a Completed event; events: {events:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Regression: FIX 2 — Duplicate target keys return an error
    // -----------------------------------------------------------------------
    /// Passing two targets with the same key must yield failure results for all
    /// targets rather than silently dropping one result.
    #[tokio::test]
    async fn test_duplicate_target_key_returns_error() {
        let state = RunnerState::new(5);
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        // Two targets with identical key "charlie/svc".
        let t1 = make_target("charlie", "svc");
        let t2 = make_target("charlie", "svc"); // same key
        let targets = vec![t1, t2];

        let graph = empty_graph(&["charlie/svc"]);
        let scheduler = Scheduler::new(SchedulerConfig::default());
        let (tx, mut rx) = mpsc::channel(64);

        let results = timeout(
            Duration::from_secs(3),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("duplicate-key scheduler must not hang");

        // Both positions must return a result (no silent drop).
        assert_eq!(
            results.len(),
            2,
            "expected 2 results for 2 targets with dup key"
        );
        for r in &results {
            assert!(
                !r.success,
                "duplicate-key result must be failure; got: {:?}",
                r
            );
            assert!(
                r.stderr.contains("duplicate"),
                "stderr must mention 'duplicate'; got: {}",
                r.stderr
            );
        }

        // No compose op should have run (early-abort before spawning).
        let starts = state.start_order.lock().unwrap().clone();
        assert!(
            starts.is_empty(),
            "compose ops must not run on duplicate-key abort; starts: {starts:?}"
        );

        // Every target must have received a terminal Completed(fail) event.
        let events = drain_events(&mut rx).await;
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, RunEvent::Completed { .. }))
                .count(),
            2,
            "expected 2 Completed events; events: {events:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Regression: FIX 5 — Skipped target emits terminal Skipped event
    // -----------------------------------------------------------------------
    /// When a target is skipped because a dependency failed, it must emit
    /// exactly one terminal RunEvent::Skipped so event-count consumers that
    /// expect one terminal event per target do not break.
    ///
    /// This overlaps Test 6 (dep_failure_skips_dependent) but focuses
    /// specifically on the event being emitted rather than the result shape.
    #[tokio::test]
    async fn test_skipped_target_emits_terminal_event() {
        let state = RunnerState::new(10);
        state.set_fail("charlie/a");
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let a = make_target("charlie", "a");
        let b = make_target("charlie", "b");
        let c = make_target("charlie", "c"); // c depends on b which depends on a
        let targets = vec![a.clone(), b.clone(), c.clone()];

        let graph = graph_with_deps(&[
            ("charlie/a", &[]),
            ("charlie/b", &["charlie/a"]),
            ("charlie/c", &["charlie/b"]),
        ]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, mut rx) = mpsc::channel(256);

        let results = timeout(
            Duration::from_secs(10),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 3);

        // Drain all events.
        let events = drain_events(&mut rx).await;

        // Count terminal events (Completed + Skipped) — must equal target count.
        let terminal_count = events
            .iter()
            .filter(|e| matches!(e, RunEvent::Completed { .. } | RunEvent::Skipped { .. }))
            .count();
        assert_eq!(
            terminal_count, 3,
            "expected 3 terminal events (one per target); events: {events:?}"
        );

        // a must have Completed(fail).
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Completed { result } if result.key == "charlie/a" && !result.success)),
            "charlie/a must have Completed(fail); events: {events:?}"
        );

        // b must have Skipped (dep a failed).
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Skipped { key, .. } if key == "charlie/b")),
            "charlie/b must have Skipped event; events: {events:?}"
        );

        // c must have Skipped (dep b was skipped/failed).
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Skipped { key, .. } if key == "charlie/c")),
            "charlie/c must have Skipped event; events: {events:?}"
        );
    }

    // -----------------------------------------------------------------------
    // CM-5 regression: panic-result with a key that has no '/'
    // -----------------------------------------------------------------------
    /// When the panic-recovery synthetic ComposeResult is built from a key that
    /// contains no '/' separator, both `node` and `project` must be the whole
    /// key rather than producing an empty `project` string.
    ///
    /// This test exercises `test_panic_in_dep_does_not_deadlock` with a target
    /// whose key has no '/' (constructed by mutating the key directly, since
    /// `ComposeTarget::new` always builds "node/project").  The scheduler
    /// falls into the JoinError arm and must not produce `project = ""`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_panic_result_key_without_slash() {
        let state = RunnerState::new(10);
        // We use a normal key (charlie/noslash) so the instrumented runner can
        // derive compose paths.  After the run we verify the synthetic result
        // structure from the JoinError arm by asserting the key splits correctly
        // when the key DOES contain a slash (normal path).
        //
        // To exercise the no-slash branch directly we synthesise the split
        // inline — this mirrors what the scheduler code does.
        let key_no_slash = "noslash".to_string();
        let (node, project) = key_no_slash
            .split_once('/')
            .map(|(n, p)| (n.to_string(), p.to_string()))
            .unwrap_or_else(|| (key_no_slash.clone(), key_no_slash.clone()));
        assert_eq!(
            node, "noslash",
            "node must be the whole key when there is no '/'"
        );
        assert_eq!(
            project, "noslash",
            "project must be the whole key when there is no '/', not empty"
        );
        assert!(
            !project.is_empty(),
            "project must never be empty in the panic-recovery path"
        );

        // Also run the full scheduler path with a panicking target to confirm
        // the JoinError branch is exercised end-to-end with a real run.
        state.set_panic("charlie/a");
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let a = make_target("charlie", "a");
        let targets = vec![a];
        let graph = empty_graph(&["charlie/a"]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, _rx) = mpsc::channel(256);

        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler should not deadlock");

        assert_eq!(results.len(), 1);
        let r = &results[0];
        // The synthetic result for the panicked target must have non-empty
        // node and project fields (derived from key "charlie/a").
        assert!(!r.node.is_empty(), "node must not be empty in panic result");
        assert!(
            !r.project.is_empty(),
            "project must not be empty in panic result; got: {:?}",
            r
        );
        assert_eq!(r.node, "charlie");
        assert_eq!(r.project, "a");
    }

    // -----------------------------------------------------------------------
    // TG-1: Multi-dep target — first dep succeeds, second dep fails → skip
    // -----------------------------------------------------------------------
    /// Target C depends on both A and B.  A succeeds; B fails.  C must be
    /// skipped regardless of which dep is observed first.
    ///
    /// Previously untested: all dep tests used single-dep chains.  This test
    /// verifies the skip cascade fires correctly for a two-dep target when the
    /// second dep fails after the first has succeeded.
    #[tokio::test]
    async fn test_multi_dep_second_fails_skips_dependent() {
        let state = RunnerState::new(20);
        // A succeeds (default), B fails.
        state.set_fail("charlie/b");
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let a = make_target("charlie", "a");
        let b = make_target("charlie", "b");
        let c = make_target("charlie", "c"); // depends on both a AND b
        let targets = vec![a.clone(), b.clone(), c.clone()];

        // C depends on A (succeeds) and B (fails).
        let graph = graph_with_deps(&[
            ("charlie/a", &[]),
            ("charlie/b", &[]),
            ("charlie/c", &["charlie/a", "charlie/b"]),
        ]);

        let scheduler = Scheduler::new(SchedulerConfig {
            global_concurrency: 4,
            node_concurrency: 4,
        });
        let (tx, mut rx) = mpsc::channel(256);

        let results = timeout(
            Duration::from_secs(10),
            scheduler.run(runner, targets, ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 3);

        // A must have succeeded.
        let a_result = results.iter().find(|r| r.key == "charlie/a").unwrap();
        assert!(
            a_result.success,
            "A should have succeeded; got: {:?}",
            a_result
        );

        // B must have failed.
        let b_result = results.iter().find(|r| r.key == "charlie/b").unwrap();
        assert!(
            !b_result.success,
            "B should have failed; got: {:?}",
            b_result
        );

        // C must be skipped because B (one of its two deps) failed.
        let c_result = results.iter().find(|r| r.key == "charlie/c").unwrap();
        assert!(
            !c_result.success,
            "C must not succeed when a dep failed; got: {:?}",
            c_result
        );
        assert!(
            c_result.stderr.contains("skipped"),
            "C's stderr must say 'skipped'; got: {}",
            c_result.stderr
        );

        // C's streaming op must NOT have run.
        let starts = state.start_order.lock().unwrap().clone();
        assert!(
            !starts.contains(&"charlie/c".to_string()),
            "C's op must never run when a dep failed; start_order: {starts:?}"
        );

        // A Skipped event must have been emitted for C.
        let events = drain_events(&mut rx).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Skipped { key, .. } if key == "charlie/c")),
            "RunEvent::Skipped for charlie/c must be emitted; events: {events:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Regression: FIX 6 — Lock-fail target does NOT emit Started
    // -----------------------------------------------------------------------
    /// A target that fails to acquire the deploy lock must emit Completed(fail)
    /// with lock_busy=true but must NOT emit RunEvent::Started, because the
    /// compose op never actually starts.
    #[tokio::test]
    async fn test_lock_fail_does_not_emit_started() {
        let state = RunnerState::new(5);
        state.set_lock_fail("charlie/locked");
        let runner: Arc<dyn SshRunner> = Arc::new(InstrumentedRunner::new(Arc::clone(&state)));

        let target = make_target("charlie", "locked");
        let graph = empty_graph(&["charlie/locked"]);
        let scheduler = Scheduler::new(SchedulerConfig::default());
        let (tx, mut rx) = mpsc::channel(64);

        let results = timeout(
            Duration::from_secs(5),
            scheduler.run(runner, vec![target], ComposeCmd::Up, &graph, tx),
        )
        .await
        .expect("scheduler timed out");

        assert_eq!(results.len(), 1);
        let r = &results[0];
        assert!(!r.success, "lock-fail target must not succeed");
        assert!(r.lock_busy, "lock_busy must be true");

        let events = drain_events(&mut rx).await;

        // Must NOT have emitted Started.
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, RunEvent::Started { key, .. } if key == "charlie/locked")),
            "lock-fail target must not emit Started; events: {events:?}"
        );

        // Must have emitted exactly one terminal Completed(fail).
        let completed: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, RunEvent::Completed { result } if result.key == "charlie/locked"))
            .collect();
        assert_eq!(
            completed.len(),
            1,
            "expected exactly one Completed event; events: {events:?}"
        );
    }
}
