//! VM integration tests: cli — exercise the compiled `hlctrl` binary end-to-end.
//!
//! These tests launch the ACTUAL `hlctrl` binary as a subprocess against the
//! test VM, exercising the full path:
//!   clap parsing → Config::from_env → Inventory::load → build_targets
//!   → Scheduler → exit code
//!
//! All tests are `#[ignore]` + `#[serial]`.  Run via:
//!   cargo test -p hlctrl-cli --test integration cli -- --ignored --test-threads=1
//!
//! ## How the binary is pointed at the VM
//!
//! 1. A temp directory is created under `std::env::temp_dir()` and structured as:
//!    `<temp>/inventory/nodes.yaml`  — a one-node inventory pointing at the VM.
//!
//! 2. The subprocess gets env vars:
//!    - `HL_STATE_REPO`          → the temp dir  (Config::state_root)
//!    - `HL_CONFIG_REPO`         → the temp dir  (Config::config_root: the inventory)
//!    - `SSH_IDENTITY_FILE`     → VM_GUEST_SSH_KEY
//!    - `SSH_PORT`              → VM_GUEST_PORT
//!    - `HL_SSH_USER`           → the helper account (`VM_HELPER_USER`, default `hlctrl`)
//!    - `SSH_STRICT_HOST_CHECKING` is left unset (defaults to false / accept-new)
//!
//! 3. The node in nodes.yaml is named `hlctrl-vm` with `ssh_host` of the VM and
//!    `ssh_user` the helper account.
//!
//! 4. `ProjectDir` RAII seeds compose projects flat under `TEST_DOCKER_ROOT` (the
//!    helper policy's `itest` projects root) and tears them down on Drop.
//!
//! The node also holds the helper suite's fixture projects, so `--node` runs are
//! always narrowed with `--include 'hlctrl-vm/<this test's prefix>-*'`: a test
//! only ever acts on projects it created.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serial_test::serial;

use crate::common::compose::{ProjectDir, TEST_DOCKER_ROOT, compose_yaml, unique_project};
use crate::common::helper::helper_user;
use crate::common::ssh;
use crate::common::vm;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Logical node name used in nodes.yaml and on the CLI (`--node hlctrl-vm`).
const TEST_NODE_NAME: &str = "hlctrl-vm";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Path to the compiled `hlctrl` binary.
///
/// Resolution order:
/// 1. `HLCTRL_BIN` environment variable — CI override pointing at the pre-built
///    binary copied into the shared volume (`/workspace/target/debug/hlctrl`).
///    Without this, `env!("CARGO_BIN_EXE_hlctrl")` bakes the build-host path,
///    which does not exist inside the ci-test container.
/// 2. `env!("CARGO_BIN_EXE_hlctrl")` — compile-time path, valid for local
///    `cargo test` runs on the same host that built the binary.
fn hl_bin() -> String {
    if let Ok(p) = std::env::var("HLCTRL_BIN") {
        return p;
    }
    env!("CARGO_BIN_EXE_hlctrl").to_string()
}

/// Build a temporary state-root directory that contains `inventory/nodes.yaml`
/// pointing at the test VM.
///
/// Returns the local path used as `HL_STATE_REPO`; `tag` makes it unique per
/// test. The caller is responsible for removing it when done.
fn make_state_root(tag: &str) -> PathBuf {
    let vm = vm::vm_node();

    // Unique temp dir per test to avoid cross-test interference.
    let temp_root = std::env::temp_dir().join(format!("hlctrl-cli-itest-{}", tag));

    // Clean any leftovers from a previous failed run.
    let _ = fs::remove_dir_all(&temp_root);

    let inventory_dir = temp_root.join("inventory");
    fs::create_dir_all(&inventory_dir)
        .unwrap_or_else(|e| panic!("failed to create inventory dir {:?}: {e}", inventory_dir));

    // The inventory schema (from inventory.rs):
    //   nodes:
    //     <name>:
    //       ssh_host: ...
    //       ssh_user: ...
    //       context: <optional>
    //       docker_root: <optional, unused: projects come from the node's helper>
    //       roles: []
    //       enabled: true
    //
    // `context` and `docker_root` are Option<String>; `zfs` is required bool.
    let nodes_yaml = format!(
        "nodes:\n  {node}:\n    ssh_host: {host}\n    ssh_user: {user}\n    context: null\n    docker_root: {dr}\n    roles: []\n    enabled: true\n",
        node = TEST_NODE_NAME,
        host = vm.host,
        user = helper_user(),
        dr = TEST_DOCKER_ROOT,
    );

    let nodes_path = inventory_dir.join("nodes.yaml");
    fs::write(&nodes_path, &nodes_yaml)
        .unwrap_or_else(|e| panic!("failed to write nodes.yaml to {:?}: {e}", nodes_path));

    temp_root
}

/// Build a `std::process::Command` for `hlctrl` pre-configured with the env vars
/// that point it at the test VM through the given temp state-root.
///
/// Sets:
///   - `HL_STATE_REPO`      → the temp state root
///   - `HL_CONFIG_REPO`     → the same directory (it holds the inventory)
///   - `SSH_IDENTITY_FILE` → `vm.ssh_key_path`
///   - `SSH_PORT`          → `vm.port`
///   - `HL_SSH_USER`       → the helper account
///
/// `SSH_STRICT_HOST_CHECKING` is intentionally NOT set so the default
/// (false → `StrictHostKeyChecking=accept-new`) applies (DESIGN §9).
fn hl_cmd(state_root: &PathBuf) -> Command {
    let vm = vm::vm_node();
    let mut cmd = Command::new(hl_bin());
    cmd.env("HL_STATE_REPO", state_root)
        .env("HL_CONFIG_REPO", state_root)
        .env("SSH_IDENTITY_FILE", vm.ssh_key_path.to_str().unwrap())
        .env("SSH_PORT", vm.port.to_string())
        .env("HL_SSH_USER", helper_user());
    cmd
}

// ---------------------------------------------------------------------------
// Test 1: compose up --node brings up projects
// ---------------------------------------------------------------------------

/// Seed two compose projects in the projects root, run
/// `hlctrl compose up --node hlctrl-vm --include 'hlctrl-vm/cli-up-*' --no-tui`, assert exit 0 and containers
/// running; then `down --node` to clean up.
#[test]
#[ignore]
#[serial]
fn test_cli_compose_up_node_brings_up_projects() {
    let vm = vm::vm_node();

    let state_root = make_state_root(&unique_project("cli-up"));
    let only_mine = format!("{TEST_NODE_NAME}/cli-up-*");

    // Seed two compose projects on the VM.
    let proj_a = unique_project("cli-up-a");
    let proj_b = unique_project("cli-up-b");

    let _dir_a = ProjectDir::new(
        vm,
        TEST_DOCKER_ROOT,
        &proj_a,
        crate::common::compose::COMPOSE_SINGLE,
    );
    let _dir_b = ProjectDir::new(
        vm,
        TEST_DOCKER_ROOT,
        &proj_b,
        crate::common::compose::COMPOSE_SINGLE,
    );

    // Run `hlctrl compose up --node hlctrl-vm --no-tui`.
    let output = hl_cmd(&state_root)
        .args([
            "compose",
            "up",
            "--node",
            TEST_NODE_NAME,
            "--include",
            &only_mine,
            "--no-tui",
        ])
        .output()
        .expect("failed to spawn hlctrl");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "hlctrl compose up exited non-zero ({})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );

    // Allow Docker a moment to finish starting containers, then verify.
    let ps_out = ssh::poll_until(
        vm,
        "docker ps --format '{{.Names}}'",
        |o| {
            let names = &o.stdout;
            names.contains(&proj_a) && names.contains(&proj_b)
        },
        30,
    );

    assert!(
        ps_out.stdout.contains(&proj_a),
        "container for project '{proj_a}' not found in docker ps after compose up.\ndocker ps:\n{}\nhlctrl stdout:\n{stdout}\nhlctrl stderr:\n{stderr}",
        ps_out.stdout
    );
    assert!(
        ps_out.stdout.contains(&proj_b),
        "container for project '{proj_b}' not found in docker ps after compose up.\ndocker ps:\n{}\nhlctrl stdout:\n{stdout}\nhlctrl stderr:\n{stderr}",
        ps_out.stdout
    );

    // Clean up: run `hlctrl compose down --node hlctrl-vm --no-tui`.
    let down_output = hl_cmd(&state_root)
        .args([
            "compose",
            "down",
            "--node",
            TEST_NODE_NAME,
            "--include",
            &only_mine,
            "--no-tui",
            "--yes",
        ])
        .output()
        .expect("failed to spawn hlctrl for down");

    let down_stdout = String::from_utf8_lossy(&down_output.stdout);
    let down_stderr = String::from_utf8_lossy(&down_output.stderr);

    assert!(
        down_output.status.success(),
        "hlctrl compose down exited non-zero ({})\nstdout:\n{down_stdout}\nstderr:\n{down_stderr}",
        down_output.status
    );

    // ProjectDir RAII will also call `docker compose down` on Drop, but that is
    // idempotent — the explicit down above is the assertion-bearing call.

    let _ = fs::remove_dir_all(&state_root);
}

// ---------------------------------------------------------------------------
// Test 2: compose down stops projects
// ---------------------------------------------------------------------------

/// With projects already running, run `hlctrl compose down --node hlctrl-vm --no-tui`;
/// assert exit 0 and containers gone (via poll_until).
#[test]
#[ignore]
#[serial]
fn test_cli_compose_down_node_stops_projects() {
    let vm = vm::vm_node();

    let state_root = make_state_root(&unique_project("cli-down"));
    let only_mine = format!("{TEST_NODE_NAME}/cli-down-*");

    let proj = unique_project("cli-down-p");
    let _dir = ProjectDir::new(
        vm,
        TEST_DOCKER_ROOT,
        &proj,
        crate::common::compose::COMPOSE_SINGLE,
    );

    // Bring the project up first via `hlctrl compose up --no-tui`.
    let up_output = hl_cmd(&state_root)
        .args([
            "compose",
            "up",
            "--node",
            TEST_NODE_NAME,
            "--include",
            &only_mine,
            "--no-tui",
        ])
        .output()
        .expect("failed to spawn hlctrl for up");

    let up_stdout = String::from_utf8_lossy(&up_output.stdout);
    let up_stderr = String::from_utf8_lossy(&up_output.stderr);

    assert!(
        up_output.status.success(),
        "setup: hlctrl compose up exited non-zero ({})\nstdout:\n{up_stdout}\nstderr:\n{up_stderr}",
        up_output.status
    );

    // Confirm containers are running before bringing them down.
    let before = ssh::ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        before.stdout.contains(&proj),
        "setup: container '{proj}' not running before down test.\ndocker ps:\n{}",
        before.stdout
    );

    // Now run `hlctrl compose down --node hlctrl-vm --no-tui`.
    let down_output = hl_cmd(&state_root)
        .args([
            "compose",
            "down",
            "--node",
            TEST_NODE_NAME,
            "--include",
            &only_mine,
            "--no-tui",
            "--yes",
        ])
        .output()
        .expect("failed to spawn hlctrl for down");

    let down_stdout = String::from_utf8_lossy(&down_output.stdout);
    let down_stderr = String::from_utf8_lossy(&down_output.stderr);

    assert!(
        down_output.status.success(),
        "hlctrl compose down exited non-zero ({})\nstdout:\n{down_stdout}\nstderr:\n{down_stderr}",
        down_output.status
    );

    // Poll until the container is gone (or timeout).
    let after = ssh::poll_until(
        vm,
        "docker ps --format '{{.Names}}'",
        |o| !o.stdout.contains(&proj),
        30,
    );

    assert!(
        !after.stdout.contains(&proj),
        "container '{proj}' still running after hlctrl compose down.\ndocker ps:\n{}\nhlctrl stdout:\n{down_stdout}\nhlctrl stderr:\n{down_stderr}",
        after.stdout
    );

    let _ = fs::remove_dir_all(&state_root);
}

// ---------------------------------------------------------------------------
// Test 3: non-zero exit code on failure
// ---------------------------------------------------------------------------

/// Seed a project whose compose file references a nonexistent image.
/// Run `hlctrl compose up --node hlctrl-vm --no-tui` and assert the process exits
/// NON-zero.  The CLI calls `process::exit(1)` when any op fails (see main.rs).
#[test]
#[ignore]
#[serial]
fn test_cli_exit_code_nonzero_on_failure() {
    let vm = vm::vm_node();

    let state_root = make_state_root(&unique_project("cli-fail"));
    let only_mine = format!("{TEST_NODE_NAME}/cli-fail-*");

    // A compose file referencing a nonexistent image tag — docker pull will fail.
    let bad_yaml = compose_yaml("app", "registry.invalid.example/no-such-image:nonexistent");
    let proj = unique_project("cli-fail-p");
    let _dir = ProjectDir::new(vm, TEST_DOCKER_ROOT, &proj, &bad_yaml);

    let output = hl_cmd(&state_root)
        .args([
            "compose",
            "up",
            "--node",
            TEST_NODE_NAME,
            "--include",
            &only_mine,
            "--no-tui",
        ])
        .output()
        .expect("failed to spawn hlctrl");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !output.status.success(),
        "expected hlctrl compose up to exit non-zero for bad image, but exit was 0.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let _ = fs::remove_dir_all(&state_root);
}

// ---------------------------------------------------------------------------
// Test 4: JSON output shape
// ---------------------------------------------------------------------------

/// Run `hlctrl compose up --node hlctrl-vm --json`, capture stdout, and verify:
/// - Exit code 0 (projects succeed).
/// - stdout contains at least one valid NDJSON line.
/// - At least one line has `"event":"started"` or `"event":"completed"` (the
///   tags produced by `RunEvent` serialization).
/// - At least one `completed` event has `"success":true`.
///
/// `--json` implies `--no-tui` (see main.rs: `use_json = json_mode || matches!(out, Json)`).
#[test]
#[ignore]
#[serial]
fn test_cli_json_output_shape() {
    let vm = vm::vm_node();

    let state_root = make_state_root(&unique_project("cli-json"));
    let only_mine = format!("{TEST_NODE_NAME}/cli-json-*");

    let proj = unique_project("cli-json-p");
    let _dir = ProjectDir::new(
        vm,
        TEST_DOCKER_ROOT,
        &proj,
        crate::common::compose::COMPOSE_SINGLE,
    );

    let output = hl_cmd(&state_root)
        .args([
            "compose",
            "up",
            "--node",
            TEST_NODE_NAME,
            "--include",
            &only_mine,
            "--json",
        ])
        .output()
        .expect("failed to spawn hlctrl");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "hlctrl compose up --json exited non-zero ({})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );

    // Parse each non-empty line as JSON.
    let lines: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line).unwrap_or_else(|e| {
                panic!(
                    "stdout line is not valid JSON: {e}\nline: {line}\nfull stdout:\n{stdout}\nstderr:\n{stderr}"
                )
            })
        })
        .collect();

    assert!(
        !lines.is_empty(),
        "expected at least one NDJSON line in stdout, got none.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // Verify that at least one event has a recognised `event` tag.
    let known_events = [
        "started",
        "waiting",
        "skipped",
        "output",
        "progress",
        "completed",
    ];
    let has_known_event = lines.iter().any(|v| {
        v.get("event")
            .and_then(|e| e.as_str())
            .map(|tag| known_events.contains(&tag))
            .unwrap_or(false)
    });
    assert!(
        has_known_event,
        "no event with a recognised 'event' tag found in NDJSON output.\nlines: {lines:?}\nfull stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // Verify that at least one `completed` event reports `success: true`.
    let has_success = lines.iter().any(|v| {
        v.get("event").and_then(|e| e.as_str()) == Some("completed")
            && v.get("result")
                .and_then(|r| r.get("success"))
                .and_then(|s| s.as_bool())
                .unwrap_or(false)
    });
    assert!(
        has_success,
        "no completed event with success:true found in NDJSON output.\nlines: {lines:?}\nfull stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // Clean up containers.
    let _ = hl_cmd(&state_root)
        .args([
            "compose",
            "down",
            "--node",
            TEST_NODE_NAME,
            "--include",
            &only_mine,
            "--no-tui",
            "--yes",
        ])
        .output();

    let _ = fs::remove_dir_all(&state_root);
}
