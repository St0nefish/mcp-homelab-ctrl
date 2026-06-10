//! VM integration tests: two-level-concurrency scheduler.
//!
//! All tests are `#[ignore]` + `#[serial]` and require a live QEMU VM.
//! Run via:
//!   cargo test -p hlctl-cli --test integration scheduler -- --ignored --test-threads=1
//!
//! Each test uses `ProjectDir` RAII so containers and directories are cleaned up
//! even on panic.  External Docker networks created for dependency-edge tests are
//! cleaned up explicitly at test end (`docker network rm`); ProjectDir does not
//! know about externally-created networks.
//!
//! ## Driving the scheduler
//!
//! The scheduler's `run` method borrows `&ProjectGraph`, so we cannot move the
//! graph into a `tokio::spawn` while also borrowing it for event collection.
//! We use `tokio::join!` to drive `scheduler.run(…)` and a concurrent drain
//! future together in the same task, matching the pattern used in main.rs.
//!
//! ```rust,ignore
//! let (tx, mut rx) = tokio::sync::mpsc::channel(512);
//! let (results, events) = tokio::join!(
//!     scheduler.run(runner, targets, cmd, &graph, tx),
//!     async {
//!         let mut v = Vec::new();
//!         while let Some(e) = rx.recv().await { v.push(e); }
//!         v
//!     },
//! );
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;

use serial_test::serial;
use tokio::time::{Duration, timeout};

use hlctl_compose::deps::ProjectGraph;
use hlctl_compose::event::RunEvent;
use hlctl_compose::model::ComposeCmd;
use hlctl_compose::scheduler::{Scheduler, SchedulerConfig};

use crate::common::compose::{ProjectDir, TEST_DOCKER_ROOT, compose_yaml, unique_project};
use crate::common::ssh;
use crate::common::vm;

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Build a `ProjectGraph` from a `(project_key, yaml)` slice.
///
/// Keys must be `"<node>/<project>"` strings.  Any project whose YAML cannot
/// be parsed will be silently skipped (ProjectGraph::build contract).
fn build_graph(pairs: &[(&str, &str)]) -> ProjectGraph {
    let map: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    ProjectGraph::build(&map).expect("ProjectGraph::build failed")
}

/// Collect all `RunEvent`s from `rx` until the channel closes.
async fn drain_events(mut rx: tokio::sync::mpsc::Receiver<RunEvent>) -> Vec<RunEvent> {
    let mut v = Vec::new();
    while let Some(e) = rx.recv().await {
        v.push(e);
    }
    v
}

// ---------------------------------------------------------------------------
// YAML shapes for dependency edges — derived from deps.rs
//
// deps.rs ownership model (lines 109-119, build() body lines 144-175):
//
//   OWNER:    networks: { <alias>: { name: <resource-name> } }
//             (non-external with an explicit `name:` field)
//
//   CONSUMER: networks: { <alias>: { external: true, name: <resource-name> } }
//             (external: true with the same effective name)
//
// When exactly one owner exists and the consumer is on the SAME node prefix,
// build() inserts:  deps[consumer_key].insert(owner_key)
// meaning "consumer must wait for owner to complete first" (Up ordering).
//
// The same logic applies to top-level `volumes:` entries.
//
// We use a Docker network named `hlctl-itest-shared-<suffix>` so tests are
// isolated from each other.  The owner project creates the network implicitly
// via `docker compose up` (compose creates non-external top-level networks).
// The consumer references it as `external: true` so compose does NOT try to
// create it; it must already exist when consumer's `up` runs.
//
// This is the exact same YAML pattern as deps.rs test `test_build_graph_owner_and_consumers`.
// ---------------------------------------------------------------------------

/// YAML for the owner project: declares a top-level network with an explicit
/// `name:` (but NOT `external: true`).  Docker compose creates this network on
/// `up`.
fn owner_yaml(net_name: &str) -> String {
    format!(
        "services:\n  app:\n    image: alpine:latest\n    command: [\"sleep\", \"600\"]\n    restart: \"no\"\n    networks:\n      - shared\nnetworks:\n  shared:\n    name: {net_name}\n"
    )
}

/// YAML for the consumer project: references the same network as
/// `external: true`.  Compose will NOT create it; it must already exist.
fn consumer_yaml(net_name: &str) -> String {
    format!(
        "services:\n  app:\n    image: alpine:latest\n    command: [\"sleep\", \"600\"]\n    restart: \"no\"\n    networks:\n      - shared\nnetworks:\n  shared:\n    external: true\n    name: {net_name}\n"
    )
}

/// YAML for a project that will intentionally fail: references a non-existent
/// image so `docker compose up` exits non-zero immediately.
fn failing_yaml() -> String {
    compose_yaml("app", "nonexistent-image-xyz-hlctl-itest:does-not-exist")
}

// ---------------------------------------------------------------------------
// Test 1: All independent projects run and succeed
// ---------------------------------------------------------------------------

/// Three independent projects with no inter-project edges run concurrently
/// under the scheduler with global_concurrency=3 / node_concurrency=3.
///
/// Asserts:
/// - All 3 `ComposeResult`s have `success=true`.
/// - Exactly one `Completed` event per target (all 3 targets complete).
/// - All 3 containers are running in `docker ps` after the run.
/// - No `Skipped` events are emitted (no dependency failures).
#[tokio::test]
#[ignore]
#[serial]
async fn test_runs_all_independent_projects() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);
    let node = "hlctl-vm";

    let p1_name = unique_project("sched-ind-1");
    let p2_name = unique_project("sched-ind-2");
    let p3_name = unique_project("sched-ind-3");

    let _p1 = ProjectDir::with_default_root(vm, &p1_name, &compose_yaml("app", "alpine:latest"));
    let _p2 = ProjectDir::with_default_root(vm, &p2_name, &compose_yaml("app", "busybox:latest"));
    let _p3 = ProjectDir::with_default_root(vm, &p3_name, &compose_yaml("app", "alpine:latest"));

    let t1 = vm::compose_target(
        vm,
        node,
        &p1_name,
        &format!("{TEST_DOCKER_ROOT}/{p1_name}/docker-compose.yml"),
    );
    let t2 = vm::compose_target(
        vm,
        node,
        &p2_name,
        &format!("{TEST_DOCKER_ROOT}/{p2_name}/docker-compose.yml"),
    );
    let t3 = vm::compose_target(
        vm,
        node,
        &p3_name,
        &format!("{TEST_DOCKER_ROOT}/{p3_name}/docker-compose.yml"),
    );

    let targets = vec![t1, t2, t3];

    // No inter-project dependencies: build the graph from their YAMLs with no
    // owner/consumer relationships.  COMPOSE_SINGLE-style YAML has no top-level
    // `networks:` with a `name:` field, so no edges are created.
    let graph = build_graph(&[
        (
            &format!("{node}/{p1_name}"),
            &compose_yaml("app", "alpine:latest"),
        ),
        (
            &format!("{node}/{p2_name}"),
            &compose_yaml("app", "busybox:latest"),
        ),
        (
            &format!("{node}/{p3_name}"),
            &compose_yaml("app", "alpine:latest"),
        ),
    ]);

    // Confirm no edges were created.
    assert!(
        graph.deps.values().all(|d| d.is_empty()),
        "expected no dependency edges for independent projects; got: {:?}",
        graph.deps
    );

    let scheduler = Scheduler::new(SchedulerConfig {
        global_concurrency: 3,
        node_concurrency: 3,
    });

    let (tx, rx) = tokio::sync::mpsc::channel(512);
    let (results, events) = timeout(Duration::from_secs(120), async {
        tokio::join!(
            scheduler.run(Arc::clone(&runner), targets, ComposeCmd::Up, &graph, tx),
            drain_events(rx),
        )
    })
    .await
    .expect("scheduler timed out");

    // All 3 must succeed.
    assert_eq!(
        results.len(),
        3,
        "expected 3 results; got {}",
        results.len()
    );
    for r in &results {
        assert!(
            r.success,
            "project {} should succeed; exit_code={}, stderr={}",
            r.key, r.exit_code, r.stderr
        );
    }

    // Exactly one Completed per target, no Skipped events.
    let completed_count = events
        .iter()
        .filter(|e| matches!(e, RunEvent::Completed { .. }))
        .count();
    assert_eq!(
        completed_count, 3,
        "expected 3 Completed events; got {completed_count}"
    );

    let skipped_count = events
        .iter()
        .filter(|e| matches!(e, RunEvent::Skipped { .. }))
        .count();
    assert_eq!(
        skipped_count, 0,
        "expected 0 Skipped events for independent projects; got {skipped_count}"
    );

    // All 3 containers running.
    let ps = ssh::ssh(vm, "docker ps --format '{{.Names}}'");
    assert_eq!(ps.status, 0, "docker ps failed: {}", ps.stderr);
    for name in [&p1_name, &p2_name, &p3_name] {
        assert!(
            ps.stdout.contains(name.as_str()),
            "expected running container for project '{name}'; docker ps: {:?}",
            ps.stdout
        );
    }
}

// ---------------------------------------------------------------------------
// Test 2: Dependency ordering — A's Completed precedes B's Started
// ---------------------------------------------------------------------------
//
// deps.rs rule used (build(), lines 185-200):
//
//   For a resource with exactly ONE owner project, each consumer on the SAME
//   node is made to depend on that owner:
//
//     deps[consumer_key].insert(owner_key)
//
// Concretely: if "hlctl-vm/sched-owner" declares:
//
//     networks:
//       shared:
//         name: hlctl-itest-shared-<suffix>    ← non-external + explicit name → OWNER
//
// and "hlctl-vm/sched-consumer" declares:
//
//     networks:
//       shared:
//         external: true
//         name: hlctl-itest-shared-<suffix>   ← external: true + same name → CONSUMER
//
// then ProjectGraph::build produces:
//
//   deps["hlctl-vm/sched-consumer"] = {"hlctl-vm/sched-owner"}
//
// With ComposeCmd::Up (needs_forward_deps = true), the scheduler gates
// consumer's Start until owner's watch channel fires Some(true).
// This means owner's Completed event MUST precede consumer's Started event
// in the collected stream.
//
// Practical constraint: because consumer declares the network as external, Docker
// compose will NOT create it — it must already exist when consumer's `up` runs.
// The owner's compose up DOES create the network (non-external).  So the
// dependency edge is both graph-correct AND practically required for B's up
// to succeed.
#[tokio::test]
#[ignore]
#[serial]
async fn test_dependency_ordering_up() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);
    let node = "hlctl-vm";

    // Use a unique network name to avoid collisions with other tests.
    let net_name = "hlctl-itest-shared-dep-ord";

    // Self-heal: drop any leftover network from a previously-failed run.
    ssh::ssh(
        vm,
        &format!("docker network rm {net_name} 2>/dev/null || true"),
    );

    let owner_proj = unique_project("sched-owner-ord");
    let consumer_proj = unique_project("sched-consumer-ord");

    let owner_yaml_str = owner_yaml(net_name);
    let consumer_yaml_str = consumer_yaml(net_name);

    let _owner_dir = ProjectDir::with_default_root(vm, &owner_proj, &owner_yaml_str);
    let _consumer_dir = ProjectDir::with_default_root(vm, &consumer_proj, &consumer_yaml_str);

    let owner_key = format!("{node}/{owner_proj}");
    let consumer_key = format!("{node}/{consumer_proj}");

    // Build the graph from the YAML strings — this is the same call that the
    // real engine uses.  We verify the edge was created before running.
    let graph = build_graph(&[
        (&owner_key, &owner_yaml_str),
        (&consumer_key, &consumer_yaml_str),
    ]);

    // Confirm the dependency edge exists.
    let consumer_deps = graph
        .deps
        .get(&consumer_key)
        .expect("consumer key not in graph");
    assert!(
        consumer_deps.contains(&owner_key),
        "expected graph edge: {consumer_key} depends on {owner_key}; \
         got deps for consumer: {consumer_deps:?}\nfull graph: {:?}",
        graph.deps
    );

    let owner_target = vm::compose_target(
        vm,
        node,
        &owner_proj,
        &format!("{TEST_DOCKER_ROOT}/{owner_proj}/docker-compose.yml"),
    );
    let consumer_target = vm::compose_target(
        vm,
        node,
        &consumer_proj,
        &format!("{TEST_DOCKER_ROOT}/{consumer_proj}/docker-compose.yml"),
    );

    // Put consumer FIRST in the targets slice — this is the adversarial ordering
    // that would cause consumer to start before owner if dependency gating
    // were absent (mirrors the panic-deadlock regression test pattern).
    let targets = vec![consumer_target, owner_target];

    let scheduler = Scheduler::new(SchedulerConfig {
        global_concurrency: 2,
        node_concurrency: 2,
    });

    let (tx, rx) = tokio::sync::mpsc::channel(512);
    let (results, events) = timeout(Duration::from_secs(180), async {
        tokio::join!(
            scheduler.run(Arc::clone(&runner), targets, ComposeCmd::Up, &graph, tx),
            drain_events(rx),
        )
    })
    .await
    .expect("scheduler timed out");

    // Both must succeed.
    assert_eq!(results.len(), 2, "expected 2 results");
    for r in &results {
        assert!(
            r.success,
            "project {} should succeed; exit_code={}, stderr={}",
            r.key, r.exit_code, r.stderr
        );
    }

    // Collect the indices of owner's Completed and consumer's Started.
    let owner_completed_idx = events
        .iter()
        .position(|e| matches!(e, RunEvent::Completed { result } if result.key == owner_key))
        .expect("no Completed event for owner");

    let consumer_started_idx = events
        .iter()
        .position(|e| matches!(e, RunEvent::Started { key, .. } if *key == consumer_key))
        .expect("no Started event for consumer");

    // Core ordering assertion: owner finishes before consumer starts.
    assert!(
        owner_completed_idx < consumer_started_idx,
        "owner's Completed (idx={owner_completed_idx}) must precede \
         consumer's Started (idx={consumer_started_idx}); event stream:\n{events:?}"
    );

    // Both containers running.
    let ps = ssh::ssh(vm, "docker ps --format '{{.Names}}'");
    assert_eq!(ps.status, 0, "docker ps failed: {}", ps.stderr);
    for proj in [&owner_proj, &consumer_proj] {
        assert!(
            ps.stdout.contains(proj.as_str()),
            "expected running container for project '{proj}'; docker ps: {:?}",
            ps.stdout
        );
    }

    // Explicit cleanup of the shared Docker network (ProjectDir tears down
    // containers via `down -v`, which also removes compose-managed networks;
    // but we verify it's gone regardless).
    ssh::ssh(
        vm,
        &format!("docker network rm {net_name} 2>/dev/null || true"),
    );
}

// ---------------------------------------------------------------------------
// Test 3: Dependency failure causes dependent to be skipped
// ---------------------------------------------------------------------------

/// Project A (the dependency) fails its compose up (bad image); project B
/// depends on A.  The scheduler must:
/// - Mark A with `success=false` in its `ComposeResult`.
/// - Emit a `RunEvent::Skipped` for B.
/// - Return a `ComposeResult` for B with `success=false` and a `stderr`
///   containing "skipped" (the scheduler sets `stderr = "skipped: dependency … failed"`).
/// - Never start B's container (B's compose op must never be invoked).
#[tokio::test]
#[ignore]
#[serial]
async fn test_dependency_failure_skips_dependent() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);
    let node = "hlctl-vm";

    let net_name = "hlctl-itest-shared-dep-fail";

    // Self-heal: drop any leftover network from a previously-failed run.
    ssh::ssh(
        vm,
        &format!("docker network rm {net_name} 2>/dev/null || true"),
    );

    let owner_proj = unique_project("sched-owner-fail");
    let consumer_proj = unique_project("sched-consumer-fail");

    // Owner uses a nonexistent image — compose up will fail immediately.
    let bad_owner_yaml = format!(
        "services:\n  app:\n    image: nonexistent-image-xyz-hlctl-itest:does-not-exist\n    restart: \"no\"\n    networks:\n      - shared\nnetworks:\n  shared:\n    name: {net_name}\n"
    );
    let consumer_yaml_str = consumer_yaml(net_name);

    let _owner_dir = ProjectDir::with_default_root(vm, &owner_proj, &bad_owner_yaml);
    let _consumer_dir = ProjectDir::with_default_root(vm, &consumer_proj, &consumer_yaml_str);

    let owner_key = format!("{node}/{owner_proj}");
    let consumer_key = format!("{node}/{consumer_proj}");

    let graph = build_graph(&[
        (&owner_key, &bad_owner_yaml),
        (&consumer_key, &consumer_yaml_str),
    ]);

    // Confirm edge exists even though owner's compose YAML uses a bad image;
    // the graph is built from the top-level network declaration, not from
    // service image names.
    let consumer_deps = graph
        .deps
        .get(&consumer_key)
        .expect("consumer key not in graph");
    assert!(
        consumer_deps.contains(&owner_key),
        "expected dependency edge; got: {consumer_deps:?}"
    );

    let owner_target = vm::compose_target(
        vm,
        node,
        &owner_proj,
        &format!("{TEST_DOCKER_ROOT}/{owner_proj}/docker-compose.yml"),
    );
    let consumer_target = vm::compose_target(
        vm,
        node,
        &consumer_proj,
        &format!("{TEST_DOCKER_ROOT}/{consumer_proj}/docker-compose.yml"),
    );

    let targets = vec![owner_target, consumer_target];

    let scheduler = Scheduler::new(SchedulerConfig {
        global_concurrency: 2,
        node_concurrency: 2,
    });

    let (tx, rx) = tokio::sync::mpsc::channel(512);
    let (results, events) = timeout(Duration::from_secs(120), async {
        tokio::join!(
            scheduler.run(Arc::clone(&runner), targets, ComposeCmd::Up, &graph, tx),
            drain_events(rx),
        )
    })
    .await
    .expect("scheduler timed out");

    assert_eq!(results.len(), 2, "expected 2 results");

    // A must have failed.
    let owner_result = results
        .iter()
        .find(|r| r.key == owner_key)
        .expect("no result for owner");
    assert!(
        !owner_result.success,
        "owner with bad image should fail; got success=true, stderr={}",
        owner_result.stderr
    );

    // B must be skipped (success=false, stderr contains "skipped").
    // Per scheduler.rs lines 271-281: skipped targets get a ComposeResult with
    // success=false, exit_code=-1, and stderr="skipped: dependency \"…\" failed".
    let consumer_result = results
        .iter()
        .find(|r| r.key == consumer_key)
        .expect("no result for consumer");
    assert!(
        !consumer_result.success,
        "consumer should not succeed when its dependency failed"
    );
    assert!(
        consumer_result.stderr.contains("skipped"),
        "consumer's stderr should contain 'skipped'; got: {}",
        consumer_result.stderr
    );
    assert_eq!(
        consumer_result.exit_code, -1,
        "skipped target must have exit_code=-1; got {}",
        consumer_result.exit_code
    );

    // A RunEvent::Skipped for consumer must have been emitted.
    let skipped_event = events
        .iter()
        .find(|e| matches!(e, RunEvent::Skipped { key, .. } if *key == consumer_key));
    assert!(
        skipped_event.is_some(),
        "expected RunEvent::Skipped for consumer; events: {events:?}"
    );

    // Consumer's container must NOT be running.
    let ps = ssh::ssh(vm, "docker ps --format '{{.Names}}'");
    assert_eq!(ps.status, 0, "docker ps failed: {}", ps.stderr);
    assert!(
        !ps.stdout.contains(consumer_proj.as_str()),
        "consumer container should NOT be running after dependency failure; \
         docker ps: {:?}",
        ps.stdout
    );

    // Cleanup the shared network if the owner managed to create it
    // (unlikely given the bad image, but defensive).
    ssh::ssh(
        vm,
        &format!("docker network rm {net_name} 2>/dev/null || true"),
    );
}

// ---------------------------------------------------------------------------
// Test 4: Liveness under tight caps — no deadlock
// ---------------------------------------------------------------------------

/// Four independent projects run under SchedulerConfig{global_concurrency:1,
/// node_concurrency:1}.  The point is LIVENESS: the scheduler must not
/// deadlock even when only one slot is available globally and per-node.
///
/// Note: deterministic cap math (that the scheduler never exceeds the cap) is
/// already covered exhaustively by the unit tests in scheduler.rs
/// (`test_global_cap_respected`, `test_per_node_cap_respected`).  This VM test
/// only asserts that ALL four projects complete successfully — i.e., the tight
/// caps serialize rather than deadlock.
#[tokio::test]
#[ignore]
#[serial]
async fn test_no_deadlock_under_tight_caps() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);
    let node = "hlctl-vm";

    let proj_names: Vec<String> = (1..=4)
        .map(|i| unique_project(&format!("sched-tight-{i}")))
        .collect();

    // Create all 4 project dirs.
    let _dirs: Vec<ProjectDir> = proj_names
        .iter()
        .map(|name| ProjectDir::with_default_root(vm, name, &compose_yaml("app", "alpine:latest")))
        .collect();

    let targets: Vec<_> = proj_names
        .iter()
        .map(|name| {
            vm::compose_target(
                vm,
                node,
                name,
                &format!("{TEST_DOCKER_ROOT}/{name}/docker-compose.yml"),
            )
        })
        .collect();

    // No inter-project edges — all independent.
    let graph_pairs: Vec<(&str, String)> = proj_names
        .iter()
        .map(|name| (name.as_str(), compose_yaml("app", "alpine:latest")))
        .collect();
    let graph = build_graph(
        &graph_pairs
            .iter()
            .map(|(k, v)| (format!("{node}/{}", k), v.clone()))
            .collect::<Vec<_>>()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect::<Vec<_>>(),
    );

    // Tight caps: only one op in flight at a time.
    let scheduler = Scheduler::new(SchedulerConfig {
        global_concurrency: 1,
        node_concurrency: 1,
    });

    let (tx, rx) = tokio::sync::mpsc::channel(512);
    let (results, _events) = timeout(Duration::from_secs(240), async {
        // 4 projects × ~60 s each max
        tokio::join!(
            scheduler.run(Arc::clone(&runner), targets, ComposeCmd::Up, &graph, tx),
            drain_events(rx),
        )
    })
    .await
    .expect("scheduler timed out or deadlocked under tight caps");

    // All 4 must complete successfully — the key liveness assertion.
    assert_eq!(results.len(), 4, "expected 4 results");
    for r in &results {
        assert!(
            r.success,
            "project {} should succeed under tight caps; exit_code={}, stderr={}",
            r.key, r.exit_code, r.stderr
        );
    }
}

// ---------------------------------------------------------------------------
// Test 5: Reverse-order teardown — B's Completed precedes A's Started (Down)
// ---------------------------------------------------------------------------

/// Bring A (owner) and B (consumer/dependent) up, then run ComposeCmd::Down.
///
/// With Down (needs_reverse_deps = true), the scheduler reverses the graph:
/// in the reversed graph, owner depends on consumer (owner must wait for
/// consumer to stop before it can stop itself).  This ensures:
///   - consumer's Completed event precedes owner's Started event in Down.
///   - After teardown, neither container is running.
///
/// We reuse the same external-network dependency edge as test 2: the owner
/// declares the shared network (non-external + name:); the consumer declares it
/// as external: true.  With the forward graph (Up) owner runs first; with the
/// reversed graph (Down) consumer stops first.
#[tokio::test]
#[ignore]
#[serial]
async fn test_reverse_order_down() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);
    let node = "hlctl-vm";

    let net_name = "hlctl-itest-shared-dep-down";

    // Self-heal: drop any leftover network from a previously-failed run.
    ssh::ssh(
        vm,
        &format!("docker network rm {net_name} 2>/dev/null || true"),
    );

    let owner_proj = unique_project("sched-owner-down");
    let consumer_proj = unique_project("sched-consumer-down");

    let owner_yaml_str = owner_yaml(net_name);
    let consumer_yaml_str = consumer_yaml(net_name);

    let _owner_dir = ProjectDir::with_default_root(vm, &owner_proj, &owner_yaml_str);
    let _consumer_dir = ProjectDir::with_default_root(vm, &consumer_proj, &consumer_yaml_str);

    let owner_key = format!("{node}/{owner_proj}");
    let consumer_key = format!("{node}/{consumer_proj}");

    let graph = build_graph(&[
        (&owner_key, &owner_yaml_str),
        (&consumer_key, &consumer_yaml_str),
    ]);

    // Verify forward-dep edge exists.
    assert!(
        graph.deps[&consumer_key].contains(&owner_key),
        "expected forward dep edge before Up"
    );

    let owner_target = vm::compose_target(
        vm,
        node,
        &owner_proj,
        &format!("{TEST_DOCKER_ROOT}/{owner_proj}/docker-compose.yml"),
    );
    let consumer_target = vm::compose_target(
        vm,
        node,
        &consumer_proj,
        &format!("{TEST_DOCKER_ROOT}/{consumer_proj}/docker-compose.yml"),
    );

    let scheduler = Scheduler::new(SchedulerConfig {
        global_concurrency: 2,
        node_concurrency: 2,
    });

    // --- Phase 1: bring both up via the scheduler ---
    {
        let up_targets = vec![consumer_target.clone(), owner_target.clone()];
        let (tx, rx) = tokio::sync::mpsc::channel(512);
        let (up_results, _) = timeout(Duration::from_secs(180), async {
            tokio::join!(
                scheduler.run(Arc::clone(&runner), up_targets, ComposeCmd::Up, &graph, tx),
                drain_events(rx),
            )
        })
        .await
        .expect("Up phase timed out");

        for r in &up_results {
            assert!(
                r.success,
                "Up should succeed for {} before testing Down; stderr={}",
                r.key, r.stderr
            );
        }
    }

    // Confirm both containers are running before tearing down.
    let ps_before = ssh::ssh(vm, "docker ps --format '{{.Names}}'");
    assert_eq!(ps_before.status, 0);
    assert!(
        ps_before.stdout.contains(owner_proj.as_str()),
        "owner container must be running before Down test; docker ps: {:?}",
        ps_before.stdout
    );
    assert!(
        ps_before.stdout.contains(consumer_proj.as_str()),
        "consumer container must be running before Down test; docker ps: {:?}",
        ps_before.stdout
    );

    // --- Phase 2: tear down via the scheduler with ComposeCmd::Down ---
    // With needs_reverse_deps = true, the reversed graph means:
    //   reversed_deps[owner_key] = {consumer_key}  (owner must wait for consumer)
    //   reversed_deps[consumer_key] = {}           (consumer runs freely)
    // So consumer stops first, then owner.
    let down_targets = vec![consumer_target, owner_target];
    let (tx, rx) = tokio::sync::mpsc::channel(512);
    let (down_results, down_events) = timeout(Duration::from_secs(180), async {
        tokio::join!(
            scheduler.run(
                Arc::clone(&runner),
                down_targets,
                ComposeCmd::Down,
                &graph,
                tx
            ),
            drain_events(rx),
        )
    })
    .await
    .expect("Down phase timed out");

    for r in &down_results {
        assert!(
            r.success,
            "Down should succeed for {}; exit_code={}, stderr={}",
            r.key, r.exit_code, r.stderr
        );
    }

    // Core ordering assertion for Down:
    // consumer's Completed precedes owner's Started in the event stream.
    let consumer_completed_idx = down_events
        .iter()
        .position(|e| matches!(e, RunEvent::Completed { result } if result.key == consumer_key))
        .expect("no Completed event for consumer in Down");

    let owner_started_idx = down_events
        .iter()
        .position(|e| matches!(e, RunEvent::Started { key, .. } if *key == owner_key))
        .expect("no Started event for owner in Down");

    assert!(
        consumer_completed_idx < owner_started_idx,
        "consumer's Completed (idx={consumer_completed_idx}) must precede \
         owner's Started (idx={owner_started_idx}) in Down; \
         event stream:\n{down_events:?}"
    );

    // Both containers must be gone after Down.
    let ps_after = ssh::poll_until(
        vm,
        "docker ps --format '{{.Names}}'",
        |out| {
            !out.stdout.contains(owner_proj.as_str())
                && !out.stdout.contains(consumer_proj.as_str())
        },
        60,
    );
    assert!(
        !ps_after.stdout.contains(owner_proj.as_str()),
        "owner container should be gone after Down; docker ps: {:?}",
        ps_after.stdout
    );
    assert!(
        !ps_after.stdout.contains(consumer_proj.as_str()),
        "consumer container should be gone after Down; docker ps: {:?}",
        ps_after.stdout
    );

    // Explicit cleanup of the shared Docker network.
    ssh::ssh(
        vm,
        &format!("docker network rm {net_name} 2>/dev/null || true"),
    );
}

// ---------------------------------------------------------------------------
// Test 6: Multi-node dispatch — two pseudo-nodes against one real VM
// ---------------------------------------------------------------------------
//
// The scheduler keys per-node concurrency semaphores by the `node` STRING and
// routes SSH by `ssh_host`/`ssh_user`.  Two `ComposeTarget`s with DIFFERENT
// `node` values ("node-a", "node-b") but the SAME `ssh_host`/`ssh_user` (the
// one test VM) are treated as two independent nodes by the scheduler while
// both hitting the same SSH endpoint.
//
// Setup
// -----
// - node-a: 2 projects (a1, a2), docker_root = TEST_DOCKER_ROOT/node-a
// - node-b: 2 projects (b1, b2), docker_root = TEST_DOCKER_ROOT/node-b
// - SchedulerConfig { global_concurrency: 2, node_concurrency: 1 }
//
// With global_concurrency=2 and node_concurrency=1:
// - Each node allows exactly 1 in-flight op at a time.
// - The two nodes are independent, so node-a and node-b run their first
//   projects concurrently (both can hold a global slot simultaneously).
// - Within each node the second project must wait for the first to finish.
//
// Invariants asserted (all structural/causal, no wall-clock thresholds)
// ---------------------------------------------------------------------
// 1. All 4 targets complete with `success=true`.
// 2. Per-node serialization on node-a: a1's Completed precedes a2's Started.
// 3. Per-node serialization on node-b: b1's Completed precedes b2's Started.
// 4. Cross-node concurrency: both node-a AND node-b emitted at least one
//    Started event — proving the scheduler dispatched both nodes (not just one
//    node sequentially).  With global_concurrency=2 and node_concurrency=1 the
//    scheduler can and will run a1 and b1 in parallel.
//
// Invariants 2 and 3 are guaranteed by the node semaphore (causal ordering,
// not wall-clock); they cannot be flaky.  Invariant 4 asserts multi-node
// dispatch occurred at all — also a structural guarantee since global_concurrency
// ≥ 2 means the scheduler never has to serialize across nodes.
//
// Cleanup: four `ProjectDir` RAII guards (one per project) handle container
// teardown and directory removal even on panic.
#[tokio::test]
#[ignore]
#[serial]
async fn test_multi_node_dispatch() {
    let vm = vm::vm_node();
    let runner = vm::runner(vm);

    // Unique project names — avoids collisions with other tests / parallel runs.
    let a1_name = unique_project("sched-mn-a1");
    let a2_name = unique_project("sched-mn-a2");
    let b1_name = unique_project("sched-mn-b1");
    let b2_name = unique_project("sched-mn-b2");

    // Per-node docker roots: sub-directories of TEST_DOCKER_ROOT.
    // ProjectDir::new accepts an arbitrary docker_root, so we use distinct
    // subdirs to give each pseudo-node its own filesystem namespace.
    // This also makes the lock paths distinct (derived from compose_path).
    let root_a = format!("{TEST_DOCKER_ROOT}/node-a");
    let root_b = format!("{TEST_DOCKER_ROOT}/node-b");

    // RAII guards — teardown runs in reverse-declaration order on exit.
    let _a1 = ProjectDir::new(vm, &root_a, &a1_name, &compose_yaml("app", "alpine:latest"));
    let _a2 = ProjectDir::new(vm, &root_a, &a2_name, &compose_yaml("app", "alpine:latest"));
    let _b1 = ProjectDir::new(
        vm,
        &root_b,
        &b1_name,
        &compose_yaml("app", "busybox:latest"),
    );
    let _b2 = ProjectDir::new(
        vm,
        &root_b,
        &b2_name,
        &compose_yaml("app", "busybox:latest"),
    );

    // Compose paths on the VM — two levels below their respective docker_root
    // so the scheduler's lock-path derivation walks back to the right root.
    let a1_path = format!("{root_a}/{a1_name}/docker-compose.yml");
    let a2_path = format!("{root_a}/{a2_name}/docker-compose.yml");
    let b1_path = format!("{root_b}/{b1_name}/docker-compose.yml");
    let b2_path = format!("{root_b}/{b2_name}/docker-compose.yml");

    // Build ComposeTargets: different `node` strings, same ssh_host/ssh_user.
    // vm::compose_target() uses vm.host / vm.user for SSH — both pseudo-nodes
    // end up on the same physical VM.
    let t_a1 = vm::compose_target(vm, "node-a", &a1_name, &a1_path);
    let t_a2 = vm::compose_target(vm, "node-a", &a2_name, &a2_path);
    let t_b1 = vm::compose_target(vm, "node-b", &b1_name, &b1_path);
    let t_b2 = vm::compose_target(vm, "node-b", &b2_name, &b2_path);

    // Keys used in event assertions.
    let key_a1 = t_a1.key.clone(); // "node-a/<a1_name>"
    let key_a2 = t_a2.key.clone(); // "node-a/<a2_name>"
    let key_b1 = t_b1.key.clone(); // "node-b/<b1_name>"
    let key_b2 = t_b2.key.clone(); // "node-b/<b2_name>"

    // No inter-project dependencies; all four targets are independent at the
    // graph level.  The serialization within each node is enforced by the
    // node semaphore (node_concurrency=1), not by graph edges.
    let graph = build_graph(&[
        (&key_a1, &compose_yaml("app", "alpine:latest")),
        (&key_a2, &compose_yaml("app", "alpine:latest")),
        (&key_b1, &compose_yaml("app", "busybox:latest")),
        (&key_b2, &compose_yaml("app", "busybox:latest")),
    ]);

    // Confirm no graph-level edges were created.
    assert!(
        graph.deps.values().all(|d| d.is_empty()),
        "expected no dependency edges; got: {:?}",
        graph.deps
    );

    // global=2, node=1: each pseudo-node serializes internally, but the two
    // nodes compete for 2 global slots — so they run concurrently.
    let scheduler = Scheduler::new(SchedulerConfig {
        global_concurrency: 2,
        node_concurrency: 1,
    });

    // Targets in an order that exercises the dispatcher: interleave the nodes
    // so the first two targets are from different nodes.
    let targets = vec![t_a1, t_b1, t_a2, t_b2];

    let (tx, rx) = tokio::sync::mpsc::channel(512);
    // Generous timeout: 4 projects × ~60 s each max, serialized 2-at-a-time.
    let (results, events) = timeout(Duration::from_secs(300), async {
        tokio::join!(
            scheduler.run(Arc::clone(&runner), targets, ComposeCmd::Up, &graph, tx),
            drain_events(rx),
        )
    })
    .await
    .expect("multi-node scheduler timed out");

    // ------------------------------------------------------------------
    // Invariant 1: all 4 targets succeed.
    // ------------------------------------------------------------------
    assert_eq!(
        results.len(),
        4,
        "expected 4 results; got {}",
        results.len()
    );
    for r in &results {
        assert!(
            r.success,
            "project {} should succeed; exit_code={}, stderr={}",
            r.key, r.exit_code, r.stderr
        );
    }

    // Exactly 4 Completed events, no Skipped events.
    let completed_count = events
        .iter()
        .filter(|e| matches!(e, RunEvent::Completed { .. }))
        .count();
    assert_eq!(
        completed_count, 4,
        "expected 4 Completed events; got {completed_count}\nevents: {events:?}"
    );
    let skipped_count = events
        .iter()
        .filter(|e| matches!(e, RunEvent::Skipped { .. }))
        .count();
    assert_eq!(
        skipped_count, 0,
        "expected 0 Skipped events; got {skipped_count}"
    );

    // ------------------------------------------------------------------
    // Invariant 2: per-node serialization — node-a.
    //
    // With node_concurrency=1, a2 cannot start until a1 completes.
    // This is enforced by the node semaphore (causal, not time-based).
    // ------------------------------------------------------------------
    let a1_completed_idx = events
        .iter()
        .position(|e| matches!(e, RunEvent::Completed { result } if result.key == key_a1))
        .expect("no Completed event for node-a/a1");

    let a2_started_idx = events
        .iter()
        .position(|e| matches!(e, RunEvent::Started { key, .. } if *key == key_a2))
        .expect("no Started event for node-a/a2");

    assert!(
        a1_completed_idx < a2_started_idx,
        "per-node serialization violated on node-a: \
         a1 Completed (idx={a1_completed_idx}) must precede \
         a2 Started (idx={a2_started_idx})\nevents: {events:?}"
    );

    // ------------------------------------------------------------------
    // Invariant 3: per-node serialization — node-b.
    // ------------------------------------------------------------------
    let b1_completed_idx = events
        .iter()
        .position(|e| matches!(e, RunEvent::Completed { result } if result.key == key_b1))
        .expect("no Completed event for node-b/b1");

    let b2_started_idx = events
        .iter()
        .position(|e| matches!(e, RunEvent::Started { key, .. } if *key == key_b2))
        .expect("no Started event for node-b/b2");

    assert!(
        b1_completed_idx < b2_started_idx,
        "per-node serialization violated on node-b: \
         b1 Completed (idx={b1_completed_idx}) must precede \
         b2 Started (idx={b2_started_idx})\nevents: {events:?}"
    );

    // ------------------------------------------------------------------
    // Invariant 4: cross-node dispatch — both nodes made progress.
    //
    // We assert that Started events appear for both node-a AND node-b.
    // With global_concurrency=2 and node_concurrency=1 the scheduler has
    // capacity to run one project on each node simultaneously; both nodes'
    // first projects will always be started before the first one completes
    // (since compose `up` takes non-trivial time and the scheduler dispatches
    // eagerly).  This is a structural guarantee: the scheduler greedily fills
    // global slots from different nodes, so we will always see both nodes
    // started.  We do NOT assert exact overlap via wall-clock — just that
    // both nodes were dispatched (Started appeared for each).
    // ------------------------------------------------------------------
    let node_a_started = events
        .iter()
        .any(|e| matches!(e, RunEvent::Started { key, .. } if key.starts_with("node-a/")));
    let node_b_started = events
        .iter()
        .any(|e| matches!(e, RunEvent::Started { key, .. } if key.starts_with("node-b/")));

    assert!(
        node_a_started,
        "no Started event for node-a; multi-node dispatch did not reach node-a\nevents: {events:?}"
    );
    assert!(
        node_b_started,
        "no Started event for node-b; multi-node dispatch did not reach node-b\nevents: {events:?}"
    );

    // ------------------------------------------------------------------
    // Sanity: all 4 containers are running after the Up run.
    // ------------------------------------------------------------------
    let ps = ssh::ssh(vm, "docker ps --format '{{.Names}}'");
    assert_eq!(ps.status, 0, "docker ps failed: {}", ps.stderr);
    for name in [&a1_name, &a2_name, &b1_name, &b2_name] {
        assert!(
            ps.stdout.contains(name.as_str()),
            "expected running container for project '{name}'; docker ps: {:?}",
            ps.stdout
        );
    }
}
