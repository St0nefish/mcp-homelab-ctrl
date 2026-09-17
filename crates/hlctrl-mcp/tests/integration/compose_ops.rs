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
//! 1. **Setup**: deploy `mcp-testapp` to the VM using `hlctrl-deploy` with the
//!    directory-backend fixture (no ZFS needed).
//! 2. **Act**: start `hlctrl-mcp` against a temp `HL_DATA_REPO`; call
//!    `homelab_compose` with `operation: restart` and a fresh OTP.
//! 3. **Assert**: tool response has `ok: true`; SSH confirms the container
//!    restarted (new `StartedAt` timestamp).
//!
//! # Negative gates (OTP semantics — no live VM needed for logic, but run
//!   over real HTTP to validate the server's error handling end-to-end):
//! - Empty OTP → `write_locked`
//! - Wrong OTP  → `invalid_otp`
//! - Replayed OTP → `invalid_otp` on second use
//!
//! # Node-identity note
//!
//! `discovery::which` reads the `com.docker.compose.project.config_files`
//! Docker label.  For containers started by `docker compose up` (which
//! `hlctrl-deploy` uses), this label is always present and contains the
//! absolute path of the compose file, e.g.
//! `/tmp/test-mcp-deploy/mcp-testapp/docker-compose.yml`.
//!
//! The inventory `docker_root` is therefore NOT consulted for compose_path
//! resolution in the happy path.  If the label were absent (e.g. a manually
//! started container), `docker_root` + project name would be used as fallback.

use serde_json::json;
use serial_test::serial;
use tempfile::TempDir;

use crate::common::deploy::hlctrl_deploy_bin;
use crate::common::mcp::{McpClient, mint_otp, start_server_for_vm};
use crate::common::ssh::ssh;

/// The node name used in the MCP inventory — must match the fixture node.
const NODE_NAME: &str = "vm-node";

/// The service / project name — matches the fixture `mcp-testapp`.
const SERVICE_NAME: &str = "mcp-testapp";

/// The deploy path on the VM (matches `deploy.json` → `path`).
/// The parent `/tmp/test-mcp-deploy` is the `docker_root` for the inventory.
const DEPLOY_PATH: &str = "/tmp/test-mcp-deploy/mcp-testapp";

/// The docker_root for the inventory (parent of the deploy path).
const DOCKER_ROOT: &str = "/tmp/test-mcp-deploy";

/// Container name as given in the compose file.
const CONTAINER_NAME: &str = "mcp-testapp-web";

// ---------------------------------------------------------------------------
// Deploy helper
// ---------------------------------------------------------------------------

/// Deploy `mcp-testapp` to the VM using `hlctrl-deploy`.
///
/// Uses the `mcp-testapp` fixture under `tests/integration/fixtures/`.
/// The fixture uses the directory backend (no ZFS) so it works on any VM.
///
/// `vm` provides `--host`, `--port`, and `--ssh-key`.
fn deploy_mcp_testapp(vm: &crate::common::vm::VmNode) {
    // Resolve the fixtures base. In the CI container the test binary is built on
    // the runner (so CARGO_MANIFEST_DIR bakes a build-host path that does not
    // exist inside the container), and the workspace is mounted at a different
    // prefix. HLCTRL_MCP_FIXTURES_DIR overrides the base in that environment,
    // mirroring HLCTRL_FIXTURES_DIR for the hlctrl-deploy suite.
    let fixtures_base = std::env::var("HLCTRL_MCP_FIXTURES_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/integration/fixtures")
        });
    let fixtures_dir = fixtures_base.join("mcp-testapp");

    let port_str = vm.port.to_string();
    let key = vm.ssh_key_path.to_str().unwrap();

    // Ensure the deploy base directory exists on the VM.
    let mkdir = ssh(
        vm,
        &format!("sudo mkdir -p {DOCKER_ROOT} && sudo chown deployer:deployer {DOCKER_ROOT}"),
    );
    assert!(
        mkdir.status == 0,
        "failed to create deploy base dir on VM: {}",
        mkdir.stderr
    );

    let out = std::process::Command::new(hlctrl_deploy_bin())
        .args([
            "deploy",
            "project",
            NODE_NAME,
            SERVICE_NAME,
            "--base-dir",
            fixtures_dir.to_str().expect("fixture path is valid UTF-8"),
            "--host",
            &vm.host,
            "--port",
            &port_str,
            "--ssh-key",
            key,
            "--no-strict-host-check",
        ])
        .output()
        .expect("failed to spawn hlctrl-deploy");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        out.status.success(),
        "hlctrl-deploy failed (exit {}):\nstdout: {stdout}\nstderr: {stderr}",
        out.status.code().unwrap_or(-1),
    );
}

/// Remove the mcp-testapp container and deploy directory (cleanup).
fn cleanup_mcp_testapp(vm: &crate::common::vm::VmNode) {
    ssh(
        vm,
        &format!(
            "docker rm -f {CONTAINER_NAME} 2>/dev/null || true; \
             sudo rm -rf {DEPLOY_PATH} 2>/dev/null || true"
        ),
    );
}

// ---------------------------------------------------------------------------
// E2E test: successful restart
// ---------------------------------------------------------------------------

/// Full end-to-end test: deploy → MCP restart → verify container restarted.
///
/// Requires `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
#[test]
#[ignore]
#[serial(vm)]
fn test_compose_restart_e2e() {
    let vm = crate::common::vm::vm_node();

    // Clean up any leftover state from a previous run.
    cleanup_mcp_testapp(vm);

    // Step 1: deploy the fixture so the container is running.
    deploy_mcp_testapp(vm);

    // Confirm the container is running before we do anything.
    let status = ssh(
        vm,
        &format!("docker inspect -f '{{{{.State.Running}}}}' {CONTAINER_NAME}"),
    );
    assert!(
        status.stdout.trim() == "true",
        "Container {CONTAINER_NAME} is not running after deploy: {}",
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

    // Step 3: mint a fresh OTP and call homelab_compose restart.
    let otp = mint_otp();
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "restart",
            "otp": otp,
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

/// Full end-to-end test: deploy → stop container → MCP up → verify container running.
///
/// `up` is a Window-class op that also requires a `reason`.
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

    // Step 1: deploy the fixture (deploy brings the container up).
    deploy_mcp_testapp(vm);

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

    // Step 3: mint a fresh OTP and call homelab_compose up.
    let otp = mint_otp();
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "up",
            "otp": otp,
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

/// Full end-to-end test: deploy (container running) → MCP down → verify container stopped.
///
/// `down` is a Fresh-class op: it requires a valid OTP on every call (cannot
/// ride an existing open window).  It also requires a `reason`.
///
/// Requires `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
#[test]
#[ignore]
#[serial(vm)]
fn test_compose_down_e2e() {
    let vm = crate::common::vm::vm_node();

    // Clean up any leftover state.
    cleanup_mcp_testapp(vm);

    // Step 1: deploy the fixture so the container is running.
    deploy_mcp_testapp(vm);

    // Confirm the container is running before the down call.
    let running = ssh(
        vm,
        &format!("docker inspect -f '{{{{.State.Running}}}}' {CONTAINER_NAME}"),
    );
    assert!(
        running.stdout.trim() == "true",
        "Container {CONTAINER_NAME} is not running after deploy: {}",
        running.stdout
    );
    eprintln!("[test] container confirmed running before down");

    // Step 2: start hlctrl-mcp pointed at a temp inventory.
    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);

    let session_id = client.initialize();
    eprintln!("[test] session_id: {session_id}");

    // Step 3: mint a fresh OTP and call homelab_compose down.
    // `down` is OtpClass::Fresh — it requires an explicit OTP on every call.
    let otp = mint_otp();
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "down",
            "otp": otp,
            "reason": "integration test down"
        }),
        &session_id,
    );

    eprintln!("[test] tool response: {response:#}");

    let result = McpClient::extract_tool_result(&response)
        .expect("tool response did not contain parseable JSON content");

    assert_eq!(
        result.get("ok").and_then(|v| v.as_bool()),
        Some(true),
        "homelab_compose down must return ok:true; got: {result:#}"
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

/// Full end-to-end test: deploy (container running) → MCP stop → verify container stopped.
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

    // Step 1: deploy the fixture so the container is running.
    deploy_mcp_testapp(vm);

    // Confirm the container is running before stop.
    let running = ssh(
        vm,
        &format!("docker inspect -f '{{{{.State.Running}}}}' {CONTAINER_NAME}"),
    );
    assert!(
        running.stdout.trim() == "true",
        "Container {CONTAINER_NAME} is not running after deploy: {}",
        running.stdout
    );
    eprintln!("[test] container confirmed running before stop");

    // Step 2: start hlctrl-mcp pointed at a temp inventory.
    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);

    let session_id = client.initialize();
    eprintln!("[test] session_id: {session_id}");

    // Step 3: mint a fresh OTP and call homelab_compose stop.
    // `stop` is OtpClass::Window — a single OTP opens the window for this session.
    let otp = mint_otp();
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "stop",
            "otp": otp,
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

// ---------------------------------------------------------------------------
// Negative gate: empty OTP returns write_locked
// ---------------------------------------------------------------------------

/// Calling `homelab_compose` with an empty OTP and no open window must return
/// `write_locked`.
///
/// This validates the OTP gate end-to-end over real HTTP.
#[test]
#[ignore]
#[serial(vm)]
fn test_compose_empty_otp_returns_write_locked() {
    let vm = crate::common::vm::vm_node();

    cleanup_mcp_testapp(vm);
    deploy_mcp_testapp(vm);

    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);
    let session_id = client.initialize();

    // Empty OTP — no window open yet.
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "restart",
            "otp": "",
        }),
        &session_id,
    );

    let result = McpClient::extract_tool_result(&response)
        .expect("tool response did not contain parseable JSON content");

    assert_eq!(
        result.get("error").and_then(|v| v.as_str()),
        Some("write_locked"),
        "empty OTP must return write_locked; got: {result:#}"
    );

    cleanup_mcp_testapp(vm);
}

// ---------------------------------------------------------------------------
// Negative gate: wrong OTP returns invalid_otp
// ---------------------------------------------------------------------------

/// Calling `homelab_compose` with a syntactically valid but incorrect OTP
/// code must return `invalid_otp`.
#[test]
#[ignore]
#[serial(vm)]
fn test_compose_wrong_otp_returns_invalid_otp() {
    let vm = crate::common::vm::vm_node();

    cleanup_mcp_testapp(vm);
    deploy_mcp_testapp(vm);

    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);
    let session_id = client.initialize();

    // "000000" is almost certainly wrong (1 in 1 000 000 chance of collision
    // at an arbitrary timestamp).
    let response = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "restart",
            "otp": "000000",
        }),
        &session_id,
    );

    let result = McpClient::extract_tool_result(&response)
        .expect("tool response did not contain parseable JSON content");

    assert_eq!(
        result.get("error").and_then(|v| v.as_str()),
        Some("invalid_otp"),
        "wrong OTP must return invalid_otp; got: {result:#}"
    );

    cleanup_mcp_testapp(vm);
}

// ---------------------------------------------------------------------------
// Negative gate: replayed OTP returns invalid_otp on second use
// ---------------------------------------------------------------------------

/// Using the same OTP code twice must return `invalid_otp` on the second use.
///
/// The first use succeeds (opens the write window); the second use of the SAME
/// code must be rejected by the consumed-set even though the window is open.
///
/// Note: `restart` is a Window-class op (not Fresh), so the second call can
/// ride the open window without an OTP (empty string).  To test replay
/// specifically, we use the same code string again — the consumed-set must
/// reject it regardless of the open window.
#[test]
#[ignore]
#[serial(vm)]
fn test_compose_replayed_otp_returns_invalid_otp() {
    let vm = crate::common::vm::vm_node();

    cleanup_mcp_testapp(vm);
    deploy_mcp_testapp(vm);

    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);
    let session_id = client.initialize();

    // First use — must succeed and open the window.
    let otp = mint_otp();
    let first = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "restart",
            "otp": otp,
        }),
        &session_id,
    );
    let first_result = McpClient::extract_tool_result(&first)
        .expect("first call did not contain parseable JSON content");
    assert_eq!(
        first_result.get("ok").and_then(|v| v.as_bool()),
        Some(true),
        "first use of OTP must succeed; got: {first_result:#}"
    );

    // Second use of the SAME code — must return invalid_otp.
    // We use a different session so the window-ride path (empty OTP) is not
    // taken; we are explicitly testing the consumed-set rejection.
    let second_session = client.initialize();
    let second = client.call_tool(
        "homelab_compose",
        json!({
            "service": SERVICE_NAME,
            "node": NODE_NAME,
            "operation": "restart",
            "otp": otp,  // same code as before
        }),
        &second_session,
    );
    let second_result = McpClient::extract_tool_result(&second)
        .expect("second call did not contain parseable JSON content");
    assert_eq!(
        second_result.get("error").and_then(|v| v.as_str()),
        Some("invalid_otp"),
        "replayed OTP must return invalid_otp; got: {second_result:#}"
    );

    cleanup_mcp_testapp(vm);
}
