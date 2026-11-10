//! End-to-end tests for `homelab_compose` over the MCP HTTP API.
//!
//! # Prerequisite
//! A live VM with Docker.  All tests are `#[ignore]`-gated:
//!
//! ```text
//! cargo test -p hlctrl-mcp --test integration -- --ignored --test-threads=1
//! ```
//!
//! # Test flow
//! 1. **Setup**: seed `mcp-testapp` into the helper's `itest` projects root on
//!    the VM over SSH and `docker compose up -d` it.
//! 2. **Act**: start `hlctrl-mcp` against a temp `HL_STATE_REPO`; call
//!    `homelab_compose` with `operation: restart`.
//! 3. **Assert**: tool response has `ok: true`; SSH confirms the container
//!    restarted (new `StartedAt` timestamp).
//!
//! # Node-identity note
//!
//! `discovery::which` reads the `com.docker.compose.project.config_files`
//! Docker label.  For containers started by `docker compose up`, this label is
//! always present and contains the absolute path of the compose file, e.g.
//! `/srv/hlctrl-compose-itest/mcp-testapp/docker-compose.yml`.
//!
//! The inventory `docker_root` is therefore NOT consulted for compose_path
//! resolution in the happy path.  If the label were absent (e.g. a manually
//! started container), `docker_root` + project name would be used as fallback.

use serde_json::json;
use serial_test::serial;
use tempfile::TempDir;

use crate::common::compose::{ProjectDir, TEST_DOCKER_ROOT};
use crate::common::mcp::{McpClient, start_server_for_vm};
use crate::common::ssh::{ssh, ssh_check};

/// The node name used in the MCP inventory.
const NODE_NAME: &str = "vm-node";

/// The service / project name — the fixture's project directory name.
const SERVICE_NAME: &str = "mcp-testapp";

/// The project directory on the VM, directly inside the helper's `itest`
/// projects root (`TEST_DOCKER_ROOT`).
const DEPLOY_PATH: &str = "/srv/hlctrl-compose-itest/mcp-testapp";

/// The docker_root for the inventory: the projects root.
const DOCKER_ROOT: &str = TEST_DOCKER_ROOT;

/// Container name as given in the compose file.
const CONTAINER_NAME: &str = "mcp-testapp-web";

/// The fixture project's compose file.
const FIXTURE_COMPOSE: &str = include_str!("fixtures/mcp-testapp/docker-compose.yml");

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

/// Seed `mcp-testapp` into the projects root and start it.
///
/// The project directory is written over SSH as the login user (it owns the
/// root) and `docker compose up -d` runs from there. The returned guard tears
/// the containers and the directory down on drop, panic included.
fn seed_mcp_testapp(vm: &'static crate::common::vm::VmNode) -> ProjectDir {
    let proj = ProjectDir::new(vm, DOCKER_ROOT, SERVICE_NAME, FIXTURE_COMPOSE);
    assert_eq!(proj.root, DEPLOY_PATH);
    ssh_check(
        vm,
        &format!("docker compose -f {} up -d", proj.compose_path),
    );
    proj
}

/// Remove the mcp-testapp container and project directory (cleanup).
fn cleanup_mcp_testapp(vm: &crate::common::vm::VmNode) {
    ssh(
        vm,
        &format!(
            "docker rm -f {CONTAINER_NAME} 2>/dev/null || true; \
             rm -rf {DEPLOY_PATH} 2>/dev/null || true"
        ),
    );
}

// ---------------------------------------------------------------------------
// E2E test: successful restart
// ---------------------------------------------------------------------------

/// Full end-to-end test: setup → MCP restart → verify container restarted.
///
/// Requires `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
#[test]
#[ignore]
#[serial(vm)]
fn test_compose_restart_e2e() {
    let vm = crate::common::vm::vm_node();

    // Clean up any leftover state from a previous run.
    cleanup_mcp_testapp(vm);

    // Step 1: seed and start the fixture so the container is running.
    let _proj = seed_mcp_testapp(vm);

    // Confirm the container is running before we do anything.
    let status = ssh(
        vm,
        &format!("docker inspect -f '{{{{.State.Running}}}}' {CONTAINER_NAME}"),
    );
    assert!(
        status.stdout.trim() == "true",
        "Container {CONTAINER_NAME} is not running after setup: {}",
        status.stdout
    );

    // Record the StartedAt timestamp before the restart so we can verify it changed.
    let before = ssh(
        vm,
        &format!("docker inspect -f '{{{{.State.StartedAt}}}}' {CONTAINER_NAME}"),
    );
    let started_before = before.stdout.trim().to_string();
    assert!(
        !started_before.is_empty(),
        "Could not read StartedAt before restart"
    );
    eprintln!("[test] container StartedAt before: {started_before}");

    // Step 2: start hlctrl-mcp pointed at a temp inventory.
    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);

    // MCP initialize — obtain session ID.
    let session_id = client.initialize();
    eprintln!("[test] session_id: {session_id}");

    // Step 3: call homelab_compose restart.
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "restart",
            "reason": "integration test restart"
        }),
        &session_id,
    );

    eprintln!("[test] tool response: {response:#}");

    // The MCP response wraps the tool output in result.content[0].text.
    let result = McpClient::extract_tool_result(&response)
        .expect("tool response did not contain parseable JSON content");

    assert_eq!(
        result.get("ok").and_then(|v| v.as_bool()),
        Some(true),
        "homelab_compose restart must return ok:true; got: {result:#}"
    );
    assert_eq!(
        result.get("operation").and_then(|v| v.as_str()),
        Some("restart"),
        "operation field must be 'restart'"
    );
    assert_eq!(
        result.get("service").and_then(|v| v.as_str()),
        Some(SERVICE_NAME),
    );

    // Step 4: verify via SSH that the container actually restarted.
    // Poll until StartedAt changes (the container may take a moment to cycle).
    let after = crate::common::ssh::poll_until(
        vm,
        &format!("docker inspect -f '{{{{.State.StartedAt}}}}' {CONTAINER_NAME}"),
        |out| out.stdout.trim() != started_before,
        30,
    );
    let started_after = after.stdout.trim().to_string();
    eprintln!("[test] container StartedAt after: {started_after}");

    assert_ne!(
        started_after, started_before,
        "Container StartedAt did not change — restart may not have occurred"
    );

    // Container must still be running after the restart.
    let running = ssh(
        vm,
        &format!("docker inspect -f '{{{{.State.Running}}}}' {CONTAINER_NAME}"),
    );
    assert_eq!(
        running.stdout.trim(),
        "true",
        "Container {CONTAINER_NAME} is not running after restart"
    );

    // Cleanup.
    cleanup_mcp_testapp(vm);
}

// ---------------------------------------------------------------------------
// E2E test: successful up
// ---------------------------------------------------------------------------

/// Full end-to-end test: setup → stop container → MCP up → verify container running.
///
/// `up` requires a `reason`.
///
/// # Why `docker compose stop` and not `docker compose down`
///
/// `discovery::which` resolves a service by running `docker ps -a --filter
/// label=com.docker.compose.project=<service>` (and sibling strategies) over
/// SSH.  `docker compose down` **removes** the containers entirely, so they
/// vanish from `docker ps -a` and `which` returns an empty match set → the
/// server replies `{"error":"not_found"}` before it can even attempt the `up`.
///
/// `docker compose stop` only **stops** the containers; they remain visible in
/// `docker ps -a` (with state "exited"), so `which` can still resolve the
/// service and the MCP server can run `docker compose up` against it.  This
/// is the valid "stopped but not removed" scenario that `up` is designed to
/// handle, and it exactly mirrors how `test_compose_stop_e2e` leaves things.
///
/// Requires `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
#[test]
#[ignore]
#[serial(vm)]
fn test_compose_up_e2e() {
    let vm = crate::common::vm::vm_node();

    // Clean up any leftover state.
    cleanup_mcp_testapp(vm);

    // Step 1: seed and start the fixture.
    let _proj = seed_mcp_testapp(vm);

    // Stop (do NOT remove) the container so we have something to "up".
    //
    // `docker compose stop` leaves the container in `docker ps -a` with state
    // "exited".  This keeps it resolvable by `discovery::which` (which uses
    // `docker ps -a --filter label=...`), so the MCP server can find it and
    // run `docker compose up` against it.  Using `docker compose down` here
    // would remove the containers entirely, causing `which` to return
    // not_found before the compose command ever runs.
    let stop = ssh(
        vm,
        &format!("cd {DEPLOY_PATH} && docker compose stop --timeout 10"),
    );
    assert!(
        stop.status == 0,
        "pre-test docker compose stop failed: {}",
        stop.stderr
    );

    // Confirm the container is NOT running (not in `docker ps` running list).
    let absent = ssh(
        vm,
        &format!("docker ps --filter name={CONTAINER_NAME} --format '{{{{.Names}}}}'"),
    );
    assert!(
        !absent.stdout.contains(CONTAINER_NAME),
        "Container {CONTAINER_NAME} should be stopped before the up test, but docker ps shows: {}",
        absent.stdout
    );

    // Confirm it IS still present in `docker ps -a` (stopped, not removed) —
    // this is what makes it resolvable by `discovery::which`.
    let exists = ssh(
        vm,
        &format!("docker ps -a --filter name={CONTAINER_NAME} --format '{{{{.Names}}}}'"),
    );
    assert!(
        exists.stdout.contains(CONTAINER_NAME),
        "Container {CONTAINER_NAME} must be in `docker ps -a` (stopped) before the up test; got: {}",
        exists.stdout
    );
    eprintln!("[test] container confirmed stopped (exited) but still present before up");

    // Step 2: start hlctrl-mcp pointed at a temp inventory.
    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);

    let session_id = client.initialize();
    eprintln!("[test] session_id: {session_id}");

    // Step 3: call homelab_compose up.
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "up",
            "reason": "integration test up"
        }),
        &session_id,
    );

    eprintln!("[test] tool response: {response:#}");

    let result = McpClient::extract_tool_result(&response)
        .expect("tool response did not contain parseable JSON content");

    assert_eq!(
        result.get("ok").and_then(|v| v.as_bool()),
        Some(true),
        "homelab_compose up must return ok:true; got: {result:#}"
    );
    assert_eq!(
        result.get("operation").and_then(|v| v.as_str()),
        Some("up"),
        "operation field must be 'up'"
    );
    assert_eq!(
        result.get("service").and_then(|v| v.as_str()),
        Some(SERVICE_NAME),
    );

    // Step 4: SSH-verify the container is now running.
    // Poll because docker compose up is async — the container may take a moment to appear.
    let running = crate::common::ssh::poll_until(
        vm,
        &format!("docker ps --filter name={CONTAINER_NAME} --format '{{{{.Names}}}}'"),
        |out| out.stdout.contains(CONTAINER_NAME),
        30,
    );
    assert!(
        running.stdout.contains(CONTAINER_NAME),
        "Container {CONTAINER_NAME} must appear in `docker ps` after MCP up; got: {}",
        running.stdout
    );
    eprintln!("[test] container confirmed running after up");

    // Cleanup.
    cleanup_mcp_testapp(vm);
}

// ---------------------------------------------------------------------------
// E2E test: successful down
// ---------------------------------------------------------------------------

/// Full end-to-end test: seed (container running) → MCP down → verify container stopped.
///
/// `down` also requires a `reason`.
///
/// Requires `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
#[test]
#[ignore]
#[serial(vm)]
fn test_compose_down_e2e() {
    let vm = crate::common::vm::vm_node();

    // Clean up any leftover state.
    cleanup_mcp_testapp(vm);

    // Step 1: seed and start the fixture so the container is running.
    let _proj = seed_mcp_testapp(vm);

    // Confirm the container is running before the down call.
    let running = ssh(
        vm,
        &format!("docker inspect -f '{{{{.State.Running}}}}' {CONTAINER_NAME}"),
    );
    assert!(
        running.stdout.trim() == "true",
        "Container {CONTAINER_NAME} is not running after setup: {}",
        running.stdout
    );
    eprintln!("[test] container confirmed running before down");

    // Step 2: start hlctrl-mcp pointed at a temp inventory.
    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);

    let session_id = client.initialize();
    eprintln!("[test] session_id: {session_id}");

    // Step 3: call homelab_compose_remove with operation `down`. It is
    // apart from `homelab_compose` so it can carry `requiresUserInteraction`
    // independently of the lifecycle ops; `homelab_compose`'s schema does
    // not accept `down`.
    let response = client.call_tool(
        "homelab_compose_remove",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "down",
            "reason": "integration test down"
        }),
        &session_id,
    );

    eprintln!("[test] tool response: {response:#}");
    // `down` is an `always` operation: the server asked the owner once (the
    // client's form elicitation, approved) before it ran.
    assert_eq!(client.asked().len(), 1, "asked once: {response:#}");

    let result = McpClient::extract_tool_result(&response)
        .expect("tool response did not contain parseable JSON content");

    assert_eq!(
        result.get("ok").and_then(|v| v.as_bool()),
        Some(true),
        "homelab_compose_remove down must return ok:true; got: {result:#}"
    );
    assert_eq!(
        result.get("operation").and_then(|v| v.as_str()),
        Some("down"),
        "operation field must be 'down'"
    );
    assert_eq!(
        result.get("service").and_then(|v| v.as_str()),
        Some(SERVICE_NAME),
    );

    // Step 4: SSH-verify the container is no longer in `docker ps` (running list).
    // Poll to allow docker compose down to complete.
    let stopped = crate::common::ssh::poll_until(
        vm,
        &format!("docker ps --filter name={CONTAINER_NAME} --format '{{{{.Names}}}}'"),
        |out| !out.stdout.contains(CONTAINER_NAME),
        30,
    );
    assert!(
        !stopped.stdout.contains(CONTAINER_NAME),
        "Container {CONTAINER_NAME} must NOT appear in `docker ps` after MCP down; got: {}",
        stopped.stdout
    );
    eprintln!("[test] container confirmed absent from docker ps after down");

    // Cleanup.
    cleanup_mcp_testapp(vm);
}

// ---------------------------------------------------------------------------
// E2E test: successful stop
// ---------------------------------------------------------------------------

/// Full end-to-end test: seed (container running) → MCP stop → verify container stopped.
///
/// `stop` is a Window-class op.  Unlike `down`, it stops the container but does
/// NOT remove it — the container remains in `docker ps -a` but not in `docker ps`.
///
/// Requires `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
#[test]
#[ignore]
#[serial(vm)]
fn test_compose_stop_e2e() {
    let vm = crate::common::vm::vm_node();

    // Clean up any leftover state.
    cleanup_mcp_testapp(vm);

    // Step 1: seed and start the fixture so the container is running.
    let _proj = seed_mcp_testapp(vm);

    // Confirm the container is running before stop.
    let running = ssh(
        vm,
        &format!("docker inspect -f '{{{{.State.Running}}}}' {CONTAINER_NAME}"),
    );
    assert!(
        running.stdout.trim() == "true",
        "Container {CONTAINER_NAME} is not running after setup: {}",
        running.stdout
    );
    eprintln!("[test] container confirmed running before stop");

    // Step 2: start hlctrl-mcp pointed at a temp inventory.
    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);

    let session_id = client.initialize();
    eprintln!("[test] session_id: {session_id}");

    // Step 3: call homelab_compose stop.
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "stop",
            "reason": "integration test stop"
        }),
        &session_id,
    );

    eprintln!("[test] tool response: {response:#}");

    let result = McpClient::extract_tool_result(&response)
        .expect("tool response did not contain parseable JSON content");

    assert_eq!(
        result.get("ok").and_then(|v| v.as_bool()),
        Some(true),
        "homelab_compose stop must return ok:true; got: {result:#}"
    );
    assert_eq!(
        result.get("operation").and_then(|v| v.as_str()),
        Some("stop"),
        "operation field must be 'stop'"
    );
    assert_eq!(
        result.get("service").and_then(|v| v.as_str()),
        Some(SERVICE_NAME),
    );

    // Step 4a: SSH-verify the container does NOT appear in `docker ps` (running only).
    // Poll to allow docker compose stop to complete.
    let not_running = crate::common::ssh::poll_until(
        vm,
        &format!("docker ps --filter name={CONTAINER_NAME} --format '{{{{.Names}}}}'"),
        |out| !out.stdout.contains(CONTAINER_NAME),
        30,
    );
    assert!(
        !not_running.stdout.contains(CONTAINER_NAME),
        "Container {CONTAINER_NAME} must NOT appear in `docker ps` (running) after MCP stop; got: {}",
        not_running.stdout
    );
    eprintln!("[test] container absent from running list after stop");

    // Step 4b: container must still exist in `docker ps -a` (stopped, not removed).
    let exists = ssh(
        vm,
        &format!("docker ps -a --filter name={CONTAINER_NAME} --format '{{{{.Names}}}}'"),
    );
    assert!(
        exists.stdout.contains(CONTAINER_NAME),
        "Container {CONTAINER_NAME} must still appear in `docker ps -a` after stop \
         (stop does not remove the container); got: {}",
        exists.stdout
    );
    eprintln!("[test] container still present in docker ps -a after stop (correct)");

    // Cleanup.
    cleanup_mcp_testapp(vm);
}
