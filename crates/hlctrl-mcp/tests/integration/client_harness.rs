//! The suite's own MCP client against the real `hlctrl-mcp` binary, with no
//! VM: the client's `server/discover`, `tools/list` and approval retry are
//! checked here, where `cargo test` runs them, because the VM suites (which
//! all use that client) are `#[ignore]`d.
//!
//! The server is started with a node that nothing listens on: none of these
//! calls reaches it (a list needs none, and a declined call stops at the
//! gate).

use std::path::PathBuf;

use serde_json::json;
use tempfile::TempDir;

use crate::common::mcp::{McpClient, McpServer, write_inventory};
use crate::common::vm::VmNode;

const NODE_NAME: &str = "no-node";

fn unreachable_node() -> VmNode {
    VmNode {
        host: "127.0.0.1".into(),
        user: "deployer".into(),
        port: 1,
        ssh_key_path: PathBuf::from("/nonexistent"),
        has_zfs_disk: false,
        has_btrfs_disk: false,
    }
}

/// The client discovers the server, lists its tools, and answers the ask of a
/// gated call by retrying it: declined, the call ends at the gate with the
/// summary it was shown recorded; approved, it is retried past the gate (and
/// reaches the unreachable node, which is not what this test is about).
#[test]
fn the_client_discovers_lists_and_answers_an_ask() {
    let vm = unreachable_node();
    let tmp = TempDir::new().expect("tempdir");
    write_inventory(tmp.path(), &vm, NODE_NAME, "/srv/none");
    let server = McpServer::start(tmp.path(), &vm, 30);
    let client = McpClient::new(&server.base_url);

    client.discover();
    let tools = client.list_tools();
    assert!(tools.iter().any(|t| t == "homelab_compose"), "{tools:?}");

    let args = json!({"node": NODE_NAME, "reason": "harness"});
    client.set_approve(false);
    let declined = client.call_tool("homelab_docker_image_prune", args.clone());
    let body = McpClient::extract_tool_result(&declined).expect("a tool result");
    assert_eq!(body["error"], "approval_declined", "{declined}");
    assert_eq!(client.asked().len(), 1, "one ask was answered");

    client.set_approve(true);
    let approved = client.call_tool("homelab_docker_image_prune", args);
    let body = McpClient::extract_tool_result(&approved).expect("a tool result");
    assert_ne!(body["error"], "approval_declined", "{approved}");
    assert_eq!(client.asked().len(), 2, "the second call was asked too");
}
