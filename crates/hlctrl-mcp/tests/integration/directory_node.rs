//! VM suite: the controller on a node declared `filesystem: directory`.
//!
//! The VM is the same guest as the other suites; only the inventory changes.
//! Its compose projects root (`TEST_DOCKER_ROOT`) is on the guest's root
//! filesystem, and the inventory declares the node `directory` (here by
//! leaving `filesystem` out), so no snapshot is attempted whatever the disk
//! underneath is. The tests prove, over real HTTP against a real helper:
//!
//! - an all-directory fleet is served no dataset, snapshot or sanoid tool,
//!   and a call to one is "tool not found";
//! - a file write still succeeds, with `snapshot: null` and the
//!   `no_snapshot_backend` warning;
//! - in a mixed fleet (a second inventory entry for the same guest declared
//!   `filesystem: zfs`) the storage tools are served, and a call naming the
//!   directory node is `unsupported` before its helper is asked.
//!
//! `#[ignore]`d like every VM suite: `./integration/vm-local-test.sh
//! directory_node` boots the VM and runs them (CI runs them in `ci-slow`).

use serde_json::json;
use serial_test::serial;
use tempfile::TempDir;

use crate::common::compose::{COMPOSE_SINGLE, ProjectDir, TEST_DOCKER_ROOT};
use crate::common::mcp::{McpClient, McpServer, start_server_for_vm, write_inventory_with};
use crate::common::ssh;
use crate::common::vm;

const NODE_NAME: &str = "vm-node";
const PROJECT_NAME: &str = "dirnode";

/// The storage tools of the catalogue (`ops::ToolOps::fs_need`), by name.
fn is_storage_tool(name: &str) -> bool {
    name.starts_with("homelab_dataset_")
        || name.starts_with("homelab_snapshot_")
        || name.starts_with("homelab_sanoid_")
}

#[test]
#[ignore]
#[serial(vm)]
fn test_directory_node_hides_storage_tools_and_writes_without_a_snapshot_e2e() {
    let vm = vm::vm_node();
    let proj = ProjectDir::with_default_root(vm, PROJECT_NAME, COMPOSE_SINGLE);
    ssh::ssh_check(
        vm,
        &format!("docker compose -f {} up -d", proj.compose_path),
    );

    let tmp = TempDir::new().expect("failed to create temp dir");
    let server = start_server_for_vm(&tmp, vm, NODE_NAME, TEST_DOCKER_ROOT);
    let client = McpClient::new(&server.base_url);
    let session = client.initialize();

    let tools = client.list_tools(&session);
    assert!(tools.iter().any(|t| t == "homelab_file_write"), "{tools:?}");
    let storage: Vec<&String> = tools.iter().filter(|t| is_storage_tool(t)).collect();
    assert!(
        storage.is_empty(),
        "served on a directory fleet: {storage:?}"
    );

    let hidden = client.call_tool(
        "homelab_snapshot_list",
        json!({ "dataset": "tank/app", "node": NODE_NAME }),
        &session,
    );
    assert!(
        hidden.get("error").is_some(),
        "a hidden tool is not found: {hidden}"
    );

    let wrote = client.call_tool(
        "homelab_file_write",
        json!({
            "service": PROJECT_NAME,
            "node": NODE_NAME,
            "path": "notes.txt",
            "kind": "file",
            "content": "written on a directory node\n",
        }),
        &session,
    );
    let wrote = McpClient::extract_tool_result(&wrote).expect("file_write result");
    assert!(wrote.get("error").is_none(), "{wrote}");
    assert_eq!(wrote["snapshot"], serde_json::Value::Null, "{wrote}");
    assert_eq!(
        wrote["warnings"],
        json!([{"warning": "no_snapshot_backend", "filesystem": "directory"}]),
        "{wrote}"
    );
    drop(server);
    drop(proj);
}

#[test]
#[ignore]
#[serial(vm)]
fn test_mixed_fleet_serves_storage_tools_and_refuses_the_directory_node_e2e() {
    let vm = vm::vm_node();
    let tmp = TempDir::new().expect("failed to create temp dir");
    // The same guest a second time, declared ZFS: enough for the fleet to
    // serve the storage tools. Nothing is asked of it.
    let zfs_twin = format!(
        "  vm-zfs:\n    ssh_host: {}\n    ssh_user: {}\n    filesystem: zfs\n",
        vm.host,
        crate::common::helper::helper_user()
    );
    write_inventory_with(tmp.path(), vm, NODE_NAME, TEST_DOCKER_ROOT, &zfs_twin);
    let server = McpServer::start(tmp.path(), vm, 30);
    let client = McpClient::new(&server.base_url);
    let session = client.initialize();

    let tools = client.list_tools(&session);
    assert!(
        tools.iter().any(|t| t == "homelab_snapshot_list"),
        "{tools:?}"
    );

    let refused = client.call_tool(
        "homelab_snapshot_list",
        json!({ "dataset": "tank/app", "node": NODE_NAME }),
        &session,
    );
    let refused = McpClient::extract_tool_result(&refused).expect("snapshot_list result");
    assert_eq!(refused["error"], "unsupported", "{refused}");
    assert_eq!(refused["node"], NODE_NAME);
    assert_eq!(refused["filesystem"], "directory");
    assert_eq!(refused["capability"], "snapshots");
}
