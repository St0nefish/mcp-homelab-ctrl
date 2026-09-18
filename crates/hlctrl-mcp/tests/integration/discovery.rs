//! VM-backed integration tests for the discovery multi-service-collapse fix
//! (issue #54): `discovery::which` returns one match per container, and
//! `discovery::resolve_target` / `build_check_targets` group those matches by
//! `(node, compose_path)` LOCATION rather than by container identity.
//!
//! # Prerequisite
//! A live VM with Docker.  All tests are `#[ignore]`-gated:
//!
//! ```text
//! cargo test -p hlctrl-mcp --test integration -- --ignored --test-threads=1
//! ```
//!
//! # What this file covers
//! - `test_compose_restart_multi_service_project_by_name_e2e` — the WRITE
//!   path (`homelab_compose`): a two-service project whose PROJECT name
//!   differs from both of its SERVICE names is discoverable and operable by
//!   the project name, and a restart against it reaches every container in
//!   the project rather than an arbitrary single one.
//! - `test_check_two_unknown_location_containers_never_collapse_e2e` — the
//!   READ path (`homelab_check`): two containers with no compose labels and
//!   no `docker_root` fallback (so `compose_path` is `""` for both) must
//!   produce two independent result entries, never one — proving the
//!   empty-`compose_path` guard in `build_check_targets` holds against a real
//!   `docker ps`, not just the mocked matches the unit tests construct.
//!
//! # Node-identity alignment
//!
//! See `compose_ops.rs`'s module docs for the general `docker_root` /
//! `config_files` label story. The second test here deliberately breaks that
//! story: its containers carry NO compose labels and its inventory carries NO
//! `docker_root`, so `compose_path` resolves to `""` — that is the exact
//! condition the test exists to exercise.

use std::collections::BTreeSet;

use serde_json::json;
use serial_test::serial;
use tempfile::TempDir;

use crate::common::compose::{COMPOSE_MULTI, ProjectDir, TEST_DOCKER_ROOT};
use crate::common::mcp::{
    McpClient, mint_otp, start_server_for_vm, start_server_for_vm_no_docker_root,
};
use crate::common::ssh;
use crate::common::vm::{self, VmNode};

// ---------------------------------------------------------------------------
// Test A: mutating compose op on a multi-service project, queried by project
// ---------------------------------------------------------------------------

const NODE_NAME: &str = "vm-node";

/// Project name for Test A. Deliberately distinct from BOTH service names in
/// `COMPOSE_MULTI` ("app", "sidecar") — see the test doc comment.
const PROJECT_NAME: &str = "stack";

/// Full end-to-end test: bring up a two-service project named differently
/// from its services → `homelab_which` resolves the project query to two
/// per-container matches → `homelab_compose` restarts the whole project via
/// one target → both containers are running afterwards.
///
/// # Why the project name must differ from both service names
///
/// `docker compose` derives the project name from the basename of the
/// directory containing the compose file when no `-p` / `COMPOSE_PROJECT_NAME`
/// / `name:` override is given — so writing `COMPOSE_MULTI` (services "app"
/// and "sidecar") under a directory named "stack" makes the compose PROJECT
/// "stack", distinct from either SERVICE. Before the fix, `homelab_compose`
/// indexed `matches[0]` — whichever container `docker ps` happened to list
/// first — and labelled the `SchedulerTarget` by that container's *service*
/// name ("app" or "sidecar"), not by the project. Querying by "stack" here
/// only works at all because `discovery::which`'s
/// `label=com.docker.compose.project=stack` strategy matches BOTH
/// containers, and `discovery::resolve_target` then collapses them to one
/// target labelled by the project.
///
/// # What the response can and cannot prove
///
/// `build_compose_success` (`crates/hlctrl-mcp/src/main.rs`) only carries
/// `service` (echoes the original query, not the resolved
/// `SchedulerTarget.project`) and `node` as identity fields — the resolved
/// project/key is not surfaced in the JSON response at all (see the unit test
/// `homelab_compose_labels_target_by_project_not_service` in that file, which
/// proves the label via the deploy-lock path instead, using a mocked SSH
/// runner). This test does not invent a `project` field that is not there.
/// What it DOES prove live, over real HTTP and a real VM, is: (a) the
/// discovery half — `homelab_which` resolves the project-name query to two
/// matches, both carrying `project == "stack"` and distinct `service`
/// values — and (b) the write half completes successfully and reaches every
/// container in the project, which is only possible if resolution picked one
/// location covering both containers rather than erroring as ambiguous or
/// silently targeting only one service.
///
/// Requires `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
#[tokio::test]
#[ignore]
#[serial(vm)]
async fn test_compose_restart_multi_service_project_by_name_e2e() {
    let vm = vm::vm_node();

    // Clean up any leftover containers from a previous crashed run before
    // `ProjectDir` writes a fresh compose file — mirrors `ProjectDir::drop`'s
    // own force-remove-by-prefix step.
    ssh::ssh(
        vm,
        &format!(
            "docker ps -aq --filter name={PROJECT_NAME} | xargs -r docker rm -f 2>/dev/null || true"
        ),
    );

    // RAII: tears down containers + directory on drop, even on panic.
    let proj = ProjectDir::with_default_root(vm, PROJECT_NAME, COMPOSE_MULTI);

    ssh::ssh_check(
        vm,
        &format!("docker compose -f {} up -d", proj.compose_path),
    );

    // Confirm both containers are up before we do anything else.
    let up_ps = ssh::poll_until(
        vm,
        "docker ps --format '{{.Names}}'",
        |out| out.stdout.contains("stack-app") && out.stdout.contains("stack-sidecar"),
        30,
    );
    assert!(
        up_ps.stdout.contains("stack-app") && up_ps.stdout.contains("stack-sidecar"),
        "both project containers must be running before the test proceeds; docker ps: {:?}",
        up_ps.stdout
    );

    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, TEST_DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);
    let session_id = client.initialize();

    // ---- Sanity: discovery half ----
    // Querying by the PROJECT name must return one match per container, both
    // carrying `project == "stack"` and distinct `service` values — pinning
    // the discovery half of the fix in this same live test.
    let which_response = client.call_tool(
        "homelab_which",
        json!({ "service": PROJECT_NAME, "node": NODE_NAME }),
        &session_id,
    );
    let which_result = McpClient::extract_tool_result(&which_response)
        .expect("homelab_which response did not contain parseable JSON content");
    let matches = which_result
        .get("matches")
        .and_then(|v| v.as_array())
        .expect("homelab_which result missing matches array")
        .clone();
    assert_eq!(
        matches.len(),
        2,
        "querying the project name must return one match per container; got: {matches:#?}"
    );
    for m in &matches {
        assert_eq!(
            m.get("project").and_then(|v| v.as_str()),
            Some(PROJECT_NAME),
            "every match must carry project == {PROJECT_NAME:?}; got: {m:#?}"
        );
    }
    let services: BTreeSet<&str> = matches
        .iter()
        .filter_map(|m| m.get("service").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(
        services,
        BTreeSet::from(["app", "sidecar"]),
        "the two matches must carry distinct service names; got: {services:?}"
    );

    // ---- Act: write path ----
    let otp = mint_otp();
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": PROJECT_NAME,
            "node": NODE_NAME,
            "operation": "restart",
            "otp": otp,
            "reason": "integration test: multi-service project restart by project name",
        }),
        &session_id,
    );
    let result = McpClient::extract_tool_result(&response)
        .expect("homelab_compose response did not contain parseable JSON content");

    assert_eq!(
        result.get("ok").and_then(|v| v.as_bool()),
        Some(true),
        "homelab_compose restart of a multi-service project must return ok:true; got: {result:#}"
    );
    assert_eq!(
        result.get("operation").and_then(|v| v.as_str()),
        Some("restart"),
    );
    // Echoes the query — which here IS the project name, not a service name.
    assert_eq!(
        result.get("service").and_then(|v| v.as_str()),
        Some(PROJECT_NAME),
    );
    assert_eq!(result.get("node").and_then(|v| v.as_str()), Some(NODE_NAME),);

    // ---- Assert: BOTH containers of the project are running afterwards ----
    // A project-level restart must reach every service, not just the
    // representative container `resolve_target` happened to pick.
    let after_ps = ssh::poll_until(
        vm,
        "docker ps --format '{{.Names}}'",
        |out| out.stdout.contains("stack-app") && out.stdout.contains("stack-sidecar"),
        30,
    );
    assert!(
        after_ps.stdout.contains("stack-app"),
        "expected 'stack-app' container running after restart; docker ps: {:?}",
        after_ps.stdout
    );
    assert!(
        after_ps.stdout.contains("stack-sidecar"),
        "expected 'stack-sidecar' container running after restart; docker ps: {:?}",
        after_ps.stdout
    );

    // `proj`'s `Drop` tears down the containers and directory here.
}

// ---------------------------------------------------------------------------
// Test B: two unknown-location containers must not collapse in homelab_check
// ---------------------------------------------------------------------------

const PLAIN_NODE_NAME: &str = "vm-node-plain";
const PLAIN_QUERY: &str = "plain";
const PLAIN_CONTAINERS: [&str; 2] = ["plainalpha", "plainbeta"];

/// RAII guard for two orphan (non-compose) containers.
///
/// Force-removes both containers on `Drop`, even on panic — the same
/// discipline `ProjectDir` uses, adapted for containers that were never
/// started by `docker compose` and so have no project directory to clean up.
struct PlainContainers {
    vm: &'static VmNode,
    names: [&'static str; 2],
}

impl PlainContainers {
    /// Remove any leftover containers from a previous crashed run, then start
    /// fresh ones with `docker run -d ... sleep 600` — deliberately NOT via
    /// compose, so they carry no `com.docker.compose.*` labels at all.
    fn start(vm: &'static VmNode, names: [&'static str; 2]) -> Self {
        for name in names {
            ssh::ssh(vm, &format!("docker rm -f {name} 2>/dev/null || true"));
            ssh::ssh_check(
                vm,
                &format!("docker run -d --name {name} alpine:latest sleep 600"),
            );
        }
        Self { vm, names }
    }
}

impl Drop for PlainContainers {
    fn drop(&mut self) {
        for name in self.names {
            ssh::ssh(self.vm, &format!("docker rm -f {name} 2>/dev/null || true"));
        }
    }
}

/// Full end-to-end test: two plain (non-compose) containers whose names share
/// no substring with anything else on the VM → `homelab_which`'s fuzzy
/// substring fallback matches both by name, each resolving to an empty
/// `compose_path` (no `config_files` label, no `docker_root` fallback) →
/// `homelab_check` must build ONE target per match, never collapse the two
/// empty-location matches into one.
///
/// # Why the checks are expected to be errors, not successes
///
/// `docker compose -f '' ps` has no compose file to read and is expected to
/// fail for each of these containers — that is fine, and expected: the point
/// of this test is that TWO targets were built and TWO results came back, not
/// that either check succeeds. `ContainerCheck`'s failure path
/// (`hlctrl_compose::checker::check_project`) surfaces as a plain stringified
/// `HlError`, produced before any per-container attribution happens (the
/// failure is in listing containers for the compose file, which never
/// succeeds), so the error text itself does not name either container. What
/// IS verifiable, and is the actual invariant `build_check_targets`'s
/// empty-path guard exists for, is the COUNT: two matches with unknown
/// locations must produce two `checks`+`errors` entries, never one.
///
/// Requires `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
#[tokio::test]
#[ignore]
#[serial(vm)]
async fn test_check_two_unknown_location_containers_never_collapse_e2e() {
    let vm = vm::vm_node();

    let _containers = PlainContainers::start(vm, PLAIN_CONTAINERS);

    let tmp = TempDir::new().expect("failed to create temp dir");
    // No `docker_root` on this node: with no `config_files` label (these
    // containers were never touched by `docker compose`) AND no
    // `docker_root` fallback, `PsRow::compose_path` returns `""` for both —
    // the exact condition the empty-`compose_path` guard exists for.
    let server = start_server_for_vm_no_docker_root(&tmp, vm, PLAIN_NODE_NAME);
    let client = McpClient::new(&server.base_url);
    let session_id = client.initialize();

    // ---- Sanity: discovery finds both containers by name substring ----
    let which_response = client.call_tool(
        "homelab_which",
        json!({ "service": PLAIN_QUERY, "node": PLAIN_NODE_NAME }),
        &session_id,
    );
    let which_result = McpClient::extract_tool_result(&which_response)
        .expect("homelab_which response did not contain parseable JSON content");
    let matches = which_result
        .get("matches")
        .and_then(|v| v.as_array())
        .expect("homelab_which result missing matches array")
        .clone();
    let match_containers: BTreeSet<&str> = matches
        .iter()
        .filter_map(|m| m.get("container").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(
        match_containers,
        BTreeSet::from(PLAIN_CONTAINERS),
        "homelab_which must find both orphan containers by name; got: {matches:#?}"
    );
    for m in &matches {
        assert_eq!(
            m.get("compose_path").and_then(|v| v.as_str()),
            Some(""),
            "an orphan container with no docker_root fallback must resolve to an empty \
             compose_path; got: {m:#?}"
        );
    }

    // ---- Act: read path ----
    let response = client.call_tool(
        "homelab_check",
        json!({ "service": PLAIN_QUERY, "node": PLAIN_NODE_NAME }),
        &session_id,
    );
    let result = McpClient::extract_tool_result(&response)
        .expect("homelab_check response did not contain parseable JSON content");

    let checks = result
        .get("checks")
        .and_then(|v| v.as_array())
        .expect("homelab_check result missing checks array");
    let errors = result
        .get("errors")
        .and_then(|v| v.as_array())
        .expect("homelab_check result missing errors array");

    eprintln!("[test] checks: {checks:#?}");
    eprintln!("[test] errors: {errors:#?}");

    // The invariant under test: `build_check_targets` must build ONE target
    // per empty-compose_path match — never collapse two unknown locations
    // into one the way it would if it dedup'd on `(node, "")` like a normal
    // location. Two matches went in; two results must come out, regardless
    // of whether each individual check succeeded.
    assert_eq!(
        checks.len() + errors.len(),
        matches.len(),
        "two containers with unknown (empty) compose_path must never collapse into fewer \
         check targets than there were matches; checks={checks:#?} errors={errors:#?}"
    );
    assert_eq!(
        checks.len() + errors.len(),
        2,
        "expected exactly two containers to be checked; checks={checks:#?} errors={errors:#?}"
    );
}
