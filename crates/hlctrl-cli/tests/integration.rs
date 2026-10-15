//! Integration tests for the `hlctrl` binary.
//!
//! These tests require a live homelab environment (real SSH connectivity), the
//! `homelab-state` repository (changelog) and the `homelab-ctrl-config`
//! repository (inventory). They are all marked `#[ignore]` and must be run
//! explicitly:
//!
//! ```text
//! HL_STATE_REPO=/path/to/homelab-state HL_CONFIG_REPO=/path/to/homelab-ctrl-config \
//!   cargo test -p hlctrl-cli --test integration -- --ignored
//! ```
//!
//! Environment variables used:
//! - `HL_STATE_REPO` — path to the `homelab-state` working tree (required; tests are skipped if absent)
//! - `HL_CONFIG_REPO` — path to the `homelab-ctrl-config` working tree (the inventory; passed through to `hlctrl`)
//! - `HL_TEST_SERVICE` — service name for `which`/`status` probes (default: `traefik`)
//! - `HL_SSH_USER` — SSH login user (default: `hlctrl`)

use std::process::Command;

/// Return the path to the compiled `hlctrl` binary.
fn hl_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hlctrl")
}

/// Return the value of `HL_STATE_REPO`, or `None` if it or `HL_CONFIG_REPO` is
/// unset. `hlctrl` inherits `HL_CONFIG_REPO`; without it the CLI would clone the
/// real config repo over the network into the user's data directory.
fn state_repo() -> Option<String> {
    std::env::var("HL_CONFIG_REPO").ok()?;
    std::env::var("HL_STATE_REPO").ok()
}

/// Return the test service name (default `traefik`).
fn test_service() -> String {
    std::env::var("HL_TEST_SERVICE").unwrap_or_else(|_| "traefik".to_string())
}

/// Build a `Command` for `hlctrl` with `HL_STATE_REPO` set.
fn hl_cmd(state_repo: &str) -> Command {
    let mut cmd = Command::new(hl_bin());
    cmd.env("HL_STATE_REPO", state_repo);
    cmd
}

// ---------------------------------------------------------------------------
// nodes — inventory listing
// ---------------------------------------------------------------------------

/// Run `hlctrl --output json nodes`, verify exit 0 and a non-empty `nodes` array.
///
/// Requires: `HL_STATE_REPO` set to a valid `homelab-state` clone.
#[test]
#[ignore]
fn nodes_lists_inventory() {
    let repo = match state_repo() {
        Some(r) => r,
        None => {
            eprintln!("HL_STATE_REPO not set — skipping nodes_lists_inventory");
            return;
        }
    };

    let output = hl_cmd(&repo)
        .args(["--output", "json", "nodes"])
        .output()
        .expect("failed to spawn hlctrl");

    assert!(
        output.status.success(),
        "hlctrl nodes exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON");

    let nodes = json
        .get("nodes")
        .and_then(|n| n.as_array())
        .expect("JSON must have a 'nodes' array");

    assert!(
        !nodes.is_empty(),
        "inventory must contain at least one node"
    );

    // Each node must have at minimum a 'name' and 'ssh_host'.
    for n in nodes {
        assert!(n.get("name").is_some(), "node missing 'name': {n}");
        assert!(n.get("ssh_host").is_some(), "node missing 'ssh_host': {n}");
    }
}

// ---------------------------------------------------------------------------
// which — service discovery
// ---------------------------------------------------------------------------

/// Run `hlctrl which <SVC>` against a live inventory node.
///
/// Requires:
/// - `HL_STATE_REPO` — inventory with real nodes
/// - `HL_TEST_SERVICE` — name of a service known to be running (default: `traefik`)
/// - Live SSH connectivity to at least one node
#[test]
#[ignore]
fn which_finds_service() {
    let repo = match state_repo() {
        Some(r) => r,
        None => {
            eprintln!("HL_STATE_REPO not set — skipping which_finds_service");
            return;
        }
    };
    let service = test_service();

    let output = hl_cmd(&repo)
        .args(["--output", "json", "which", &service])
        .output()
        .expect("failed to spawn hlctrl");

    assert!(
        output.status.success(),
        "hlctrl which {service} exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON");

    assert_eq!(
        json.get("query").and_then(|q| q.as_str()),
        Some(service.as_str()),
        "query field must match the requested service"
    );

    let matches = json
        .get("matches")
        .and_then(|m| m.as_array())
        .expect("JSON must have a 'matches' array");

    assert!(
        !matches.is_empty(),
        "which must find at least one match for service '{service}'"
    );
}

// ---------------------------------------------------------------------------
// status — node reachability
// ---------------------------------------------------------------------------

/// Run `hlctrl --output json status` and verify at least one node reports `reachable: true`.
///
/// Requires:
/// - `HL_STATE_REPO` — inventory with real nodes
/// - Live SSH connectivity to at least one node
#[test]
#[ignore]
fn status_reaches_a_node() {
    let repo = match state_repo() {
        Some(r) => r,
        None => {
            eprintln!("HL_STATE_REPO not set — skipping status_reaches_a_node");
            return;
        }
    };

    let output = hl_cmd(&repo)
        .args(["--output", "json", "status"])
        .output()
        .expect("failed to spawn hlctrl");

    assert!(
        output.status.success(),
        "hlctrl status exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON");

    let nodes = json
        .get("nodes")
        .and_then(|n| n.as_array())
        .expect("JSON must have a 'nodes' array");

    let reachable_count = nodes
        .iter()
        .filter(|n| {
            n.get("reachable")
                .and_then(|r| r.as_bool())
                .unwrap_or(false)
        })
        .count();

    assert!(
        reachable_count > 0,
        "at least one node must be reachable; got nodes: {nodes:?}"
    );
}

// ---------------------------------------------------------------------------
// changelog validate — structural correctness of changes/
// ---------------------------------------------------------------------------

/// Run `hlctrl changelog validate` against the real `changes/` directory.
///
/// Requires:
/// - `HL_STATE_REPO` pointing at a valid `homelab-state` clone with a `changes/`
///   directory containing well-formed entries.
#[test]
#[ignore]
fn changelog_validate_passes() {
    let repo = match state_repo() {
        Some(r) => r,
        None => {
            eprintln!("HL_STATE_REPO not set — skipping changelog_validate_passes");
            return;
        }
    };

    let output = hl_cmd(&repo)
        .args(["changelog", "validate"])
        .output()
        .expect("failed to spawn hlctrl");

    assert!(
        output.status.success(),
        "hlctrl changelog validate exited non-zero.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
