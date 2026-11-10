//! VM suite: the dataset and snapshot tools on a node declared `filesystem:
//! btrfs`.
//!
//! What the VM needs (the shared helper VM provides each; see
//! `integration/helper/guest-setup.sh` and `integration/helper/policy.yaml`):
//!
//! - a btrfs data disk mounted at `/testbtrfs`, with the subvolume
//!   `/testbtrfs/hl` the policy's `bt` root names;
//! - the policy's `btrfs.subvolumes` listing `/testbtrfs/hl/itest`, so
//!   subvolumes may be created and deleted beneath it, and that directory
//!   existing (root-owned);
//! - btrfs-progs new enough for `btrfs subvolume delete --subvolid` (5.7 or
//!   later is the expected floor, not yet confirmed by this suite).
//!
//! The tests prove, over real HTTP against a real helper and a real btrfs
//! filesystem, what the unit tests can only assume from fixture output:
//!
//! - a subvolume is created with its root-owned 0700 `.snapshots`;
//! - a `pre-` snapshot is taken, listed and destroyed by path;
//! - the destroy is refused while a snapshot (a nested subvolume), a bind
//!   mount of it or a process whose cwd is in it stands, and succeeds once
//!   none does (this checks that mountinfo names the filesystem's device and
//!   that a subvolume has its own `st_dev`);
//! - the ZFS-only tools are not served on a btrfs-only fleet (the typed
//!   `unsupported` answer is for a mixed fleet, a unit test in `hlctrl-mcp`);
//!
//! `#[ignore]`d like every VM suite; it was written without a run against
//! the VM, so its first run is also the first check of those assumptions.

use serde_json::{Value, json};
use serial_test::serial;
use tempfile::TempDir;

use crate::common::helper::{guest_root, guest_root_ok, helper_user};
use crate::common::mcp::{McpClient, McpServer};
use crate::common::vm;

const NODE_NAME: &str = "vm-btrfs";
const PARENT: &str = "/testbtrfs/hl/itest";
const SUBVOLUME: &str = "/testbtrfs/hl/itest/web";

/// Remove what an earlier, interrupted run left: snapshots first (they are
/// nested subvolumes), then the subvolume.
fn clean() {
    let _ = guest_root("umount /mnt/itest-web 2>/dev/null; rmdir /mnt/itest-web 2>/dev/null");
    let _ = guest_root(&format!(
        "for s in {SUBVOLUME}/.snapshots/pre-*; do [ -e \"$s\" ] && btrfs subvolume delete \"$s\"; done; \
         btrfs subvolume show {SUBVOLUME} >/dev/null 2>&1 && btrfs subvolume delete {SUBVOLUME}; true"
    ));
    guest_root_ok(&format!("install -d -o root -g root -m 0755 {PARENT}"));
}

fn call(client: &McpClient, session: &str, tool: &str, args: Value) -> Value {
    let raw = client.call_tool(tool, args, session);
    McpClient::extract_tool_result(&raw).unwrap_or_else(|| panic!("{tool}: no result: {raw}"))
}

fn blocker_kinds(pre: &Value) -> Vec<String> {
    pre["blockers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|b| b["kind"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
#[ignore]
#[serial(vm)]
fn test_btrfs_subvolume_lifecycle_e2e() {
    let vm = vm::vm_node();
    clean();

    let tmp = TempDir::new().expect("failed to create temp dir");
    let inventory = tmp.path().join("inventory");
    std::fs::create_dir_all(&inventory).expect("inventory dir");
    std::fs::write(
        inventory.join("nodes.yaml"),
        format!(
            "nodes:\n  {NODE_NAME}:\n    ssh_host: {}\n    ssh_user: {}\n    docker_root: \
             /testbtrfs/hl\n    filesystem: btrfs\n    enabled: true\n",
            vm.host,
            helper_user()
        ),
    )
    .expect("nodes.yaml");
    let server = McpServer::start(tmp.path(), vm, 30);
    let client = McpClient::new(&server.base_url);
    let session = client.initialize();
    let node = json!(NODE_NAME);

    // The fleet is this one btrfs node, so a tool no node can serve is not
    // offered at all (`tools/list`), and calling it is `tool not found`; the
    // typed `unsupported` answer is for a mixed fleet (a unit test).
    let served = client.list_tools(&session);
    for tool in [
        "homelab_dataset_create",
        "homelab_dataset_destroy",
        "homelab_dataset_destroy_preflight",
        "homelab_dataset_list",
        "homelab_snapshot_create",
        "homelab_snapshot_destroy",
        "homelab_snapshot_list",
    ] {
        assert!(
            served.iter().any(|t| t == tool),
            "{tool} is served: {served:?}"
        );
    }
    for tool in [
        "homelab_dataset_set",
        "homelab_dataset_rollback",
        "homelab_dataset_diff",
        "homelab_dataset_share",
        "homelab_sanoid_get",
        "homelab_sanoid_set",
        "homelab_sanoid_remove",
    ] {
        assert!(
            !served.iter().any(|t| t == tool),
            "{tool} is hidden: {served:?}"
        );
    }
    let hidden = client.call_tool(
        "homelab_dataset_set",
        json!({"dataset": SUBVOLUME, "node": node, "prop": "compression", "value": "zstd"}),
        &session,
    );
    assert_eq!(hidden["error"]["message"], "tool not found", "{hidden}");

    // Create.
    let created = call(
        &client,
        &session,
        "homelab_dataset_create",
        json!({"dataset": SUBVOLUME, "node": node, "reason": "btrfs itest"}),
    );
    assert!(created.get("error").is_none(), "{created}");
    assert_eq!(created["snapshot_dir"], format!("{SUBVOLUME}/.snapshots"));
    guest_root_ok(&format!("btrfs subvolume show {SUBVOLUME}"));
    assert_eq!(
        guest_root_ok(&format!("stat -c '%U %a' {SUBVOLUME}/.snapshots")),
        "root 700\n"
    );

    // Snapshot, list.
    let taken = call(
        &client,
        &session,
        "homelab_snapshot_create",
        json!({"dataset": SUBVOLUME, "slug": "itest", "node": node}),
    );
    assert!(taken.get("error").is_none(), "{taken}");
    let snapshot = taken["snapshot"]
        .as_str()
        .expect("snapshot path")
        .to_string();
    assert!(
        snapshot.starts_with(&format!("{SUBVOLUME}/.snapshots/pre-itest-")),
        "{snapshot}"
    );
    let listed = call(
        &client,
        &session,
        "homelab_snapshot_list",
        json!({"dataset": SUBVOLUME, "node": node}),
    );
    assert_eq!(listed["snapshots"][0]["name"], json!(snapshot), "{listed}");

    // The snapshot is a nested subvolume: the destroy is refused.
    let pre = call(
        &client,
        &session,
        "homelab_dataset_destroy_preflight",
        json!({"dataset": SUBVOLUME, "node": node}),
    );
    assert!(
        blocker_kinds(&pre).contains(&"nested_subvolume".to_string()),
        "{pre}"
    );
    // An `always` tool: the server asks the owner (the client's form
    // elicitation, approved) before the handler runs and refuses.
    let asked = client.asked().len();
    let refused = call(
        &client,
        &session,
        "homelab_dataset_destroy",
        json!({"dataset": SUBVOLUME, "node": node}),
    );
    assert_eq!(client.asked().len(), asked + 1, "asked once: {refused}");
    assert_eq!(refused["kind"], "conflict", "{refused}");
    assert!(refused.to_string().contains("blocked"), "{refused}");

    let gone = call(
        &client,
        &session,
        "homelab_snapshot_destroy",
        json!({"snapshot": snapshot, "node": node}),
    );
    assert_eq!(gone["destroyed"], true, "{gone}");

    // A bind mount of it, then a process inside it: each blocks.
    guest_root_ok(&format!(
        "mkdir -p /mnt/itest-web && mount --bind {SUBVOLUME} /mnt/itest-web"
    ));
    let pre = call(
        &client,
        &session,
        "homelab_dataset_destroy_preflight",
        json!({"dataset": SUBVOLUME, "node": node}),
    );
    assert!(
        blocker_kinds(&pre).contains(&"mounted".to_string()),
        "{pre}"
    );
    guest_root_ok("umount /mnt/itest-web && rmdir /mnt/itest-web");

    guest_root_ok(&format!(
        "cd {SUBVOLUME} && (setsid sleep 300 >/dev/null 2>&1 &)"
    ));
    let pre = call(
        &client,
        &session,
        "homelab_dataset_destroy_preflight",
        json!({"dataset": SUBVOLUME, "node": node}),
    );
    let _ = guest_root(
        "pkill -x -f 'sleep 300'; while pgrep -x -f 'sleep 300' >/dev/null; do sleep 0.1; done",
    );
    assert!(
        blocker_kinds(&pre).contains(&"open_reference".to_string()),
        "{pre}"
    );

    // Nothing blocks it now: destroyed.
    let pre = call(
        &client,
        &session,
        "homelab_dataset_destroy_preflight",
        json!({"dataset": SUBVOLUME, "node": node}),
    );
    assert_eq!(pre["blockers"], json!([]), "{pre}");
    let destroyed = call(
        &client,
        &session,
        "homelab_dataset_destroy",
        json!({"dataset": SUBVOLUME, "node": node, "reason": "btrfs itest"}),
    );
    assert_eq!(destroyed["destroyed"], true, "{destroyed}");
    assert_ne!(
        guest_root(&format!("btrfs subvolume show {SUBVOLUME}")).status,
        0,
        "the subvolume is gone"
    );
    drop(server);
}
