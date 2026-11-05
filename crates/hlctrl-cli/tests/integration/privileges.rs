//! VM integration test: `hlctrl privileges --check` against the guest's
//! helper (§12.4 of `docs/decisions/node-privileged-helper.md`).
//!
//! The binary runs with a one-node inventory naming the VM and connects as
//! `hlctrl` (the `HL_SSH_USER` default), so it takes the same route the
//! controller does: a pooled SSH session and a session channel per call,
//! whose forced command relays to `/run/hlctrl-priv.sock`.
//!
//! `#[ignore]` + `#[serial]`. Run via:
//!   cargo test -p hlctrl-cli --test integration privileges -- --ignored --test-threads=1

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;
use serial_test::serial;

use crate::common::{helper, vm};

const NODE: &str = "hlctrl-vm";

fn hl_bin() -> String {
    std::env::var("HLCTRL_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_hlctrl").to_string())
}

/// A directory, used as both the state and the config root, whose
/// `inventory/nodes.yaml` names the VM as `NODE`, at `host`.
fn state_root(tag: &str, host: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("hlctrl-cli-privileges-{tag}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("inventory")).expect("inventory dir");
    let yaml = format!(
        "nodes:\n  {NODE}:\n    ssh_host: {host}\n    ssh_user: {user}\n    context: null\n    docker_root: null\n    filesystem: zfs\n    roles: []\n    enabled: true\n",
        user = helper::helper_user(),
    );
    std::fs::write(root.join("inventory/nodes.yaml"), yaml).expect("nodes.yaml");
    root
}

fn privileges_check(root: &PathBuf) -> std::process::Output {
    let vm = vm::vm_node();
    Command::new(hl_bin())
        .env("HL_STATE_REPO", root)
        .env("HL_CONFIG_REPO", root)
        .env("HL_SSH_USER", helper::helper_user())
        .env("SSH_IDENTITY_FILE", &vm.ssh_key_path)
        .env("SSH_PORT", vm.port.to_string())
        .args(["-o", "json", "privileges", "--check", "--node", NODE])
        .output()
        .expect("run hlctrl")
}

/// The check reaches the guest's helper and reports its version, protocol,
/// op count and the digest of the policy file the guest holds; it exits 0.
#[test]
#[ignore]
#[serial]
fn test_privileges_check_reports_the_guest_helper() {
    let vm = vm::vm_node();
    let root = state_root("ok", &vm.host);
    let out = privileges_check(&root);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "privileges --check failed: {}\nstdout: {stdout}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    assert_eq!(v["user"], helper::helper_user());
    let node = &v["nodes"][0];
    assert_eq!(node["node"], NODE, "{v}");
    assert_eq!(node["status"], "ok", "{v}");
    assert_eq!(node["helper_version"], env!("CARGO_PKG_VERSION"), "{v}");
    assert_eq!(
        node["protocol"]["min"],
        hlctrl_priv::proto::version::PROTOCOL,
        "{v}"
    );
    assert!(node["ops"].as_u64().unwrap_or(0) > 0, "{v}");
    let policy = helper::guest_sha256("/etc/hlctrl/policy.yaml");
    assert_eq!(node["policy_digest"], format!("sha256:{policy}"), "{v}");
    let _ = std::fs::remove_dir_all(&root);
}

/// A node that cannot be reached fails the check (non-zero exit) and says
/// so per node.
#[test]
#[ignore]
#[serial]
fn test_privileges_check_fails_for_an_unreachable_node() {
    let root = state_root("unreachable", "no-such-host.invalid");
    let out = privileges_check(&root);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "must fail: {stdout}");
    let v: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    assert_eq!(v["nodes"][0]["status"], "unreachable", "{v}");
    let _ = std::fs::remove_dir_all(&root);
}
