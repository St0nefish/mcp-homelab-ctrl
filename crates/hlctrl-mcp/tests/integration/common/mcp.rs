//! MCP server lifecycle helpers: inventory writing, server spawning, and an
//! HTTP client.
//!
//! # Node-identity alignment
//!
//! `discovery::which` in `hlctrl-core` resolves a service name → `compose_path`
//! by reading the running container's `com.docker.compose.project.config_files`
//! Docker label.  This label is always set by `docker compose up` to the
//! absolute path of the compose file on the VM (e.g.
//! `/srv/hlctrl-compose-itest/mcp-testapp/docker-compose.yml`).
//!
//! Therefore:
//! - The inventory `docker_root` field is only used as a FALLBACK when the
//!   label is absent (non-compose containers).
//! - The inventory `ssh_host` MUST match the VM's address exactly as given to
//!   `discovery::which`.
//! - The server connects to the node as the helper account
//!   ([`helper_user`], `hlctrl` by default), the inventory's `ssh_user` and
//!   `HL_SSH_USER`; the login user is for guest setup only.
//! - The global `SSH_PORT` env var on the MCP server sets the port for ALL
//!   nodes; since the test VM uses a non-standard port, this env var must be
//!   set to `VM_GUEST_PORT` when starting the server.
//!
//! # Free-port allocation
//!
//! [`find_free_port`] binds a TCP socket on 127.0.0.1:0 and immediately drops
//! it.  There is a small TOCTOU window before the server binds the same port,
//! but it is acceptably small for a loopback-only test harness.

use std::fs;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use reqwest::blocking::Client;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::helper::helper_user;
use super::vm::VmNode;

// ---------------------------------------------------------------------------
// Inventory helpers
// ---------------------------------------------------------------------------

/// Write a minimal `inventory/nodes.yaml` into `config_root` for a single node.
///
/// The inventory has exactly one enabled node named `node_name`, with:
/// - `ssh_host` = `vm.host` (the VM's IP/hostname as discovery::which will SSH to)
/// - `docker_root` = `docker_root` (not used by compose_path resolution for
///   containers with config_files label, but set for documentation / fallback)
/// - `ssh_user` = the helper account
/// - `enabled` = true
/// - no `filesystem` (a `directory` node: no snapshots, no datasets)
///
/// Creates `<config_root>/inventory/` if it does not exist.
pub fn write_inventory(config_root: &Path, vm: &VmNode, node_name: &str, docker_root: &str) {
    write_inventory_with(config_root, vm, node_name, docker_root, "");
}

/// [`write_inventory`], with `extra` appended under `nodes:` (further node
/// entries, each indented two spaces).
pub fn write_inventory_with(
    config_root: &Path,
    vm: &VmNode,
    node_name: &str,
    docker_root: &str,
    extra: &str,
) {
    let inventory_dir = config_root.join("inventory");
    fs::create_dir_all(&inventory_dir).expect("failed to create inventory dir");

    let yaml = format!(
        r#"nodes:
  {node_name}:
    ssh_host: {ssh_host}
    ssh_user: {ssh_user}
    docker_root: {docker_root}
    enabled: true
{extra}"#,
        node_name = node_name,
        ssh_host = vm.host,
        ssh_user = helper_user(),
        docker_root = docker_root,
    );

    let path = inventory_dir.join("nodes.yaml");
    fs::write(&path, yaml).expect("failed to write nodes.yaml");
}

/// Write a minimal `inventory/nodes.yaml` into `config_root` for a single node
/// that has **no `docker_root`** set at all.
///
/// Sibling to [`write_inventory`] rather than a parameter on it: this exists
/// specifically for tests that need `PsRow::compose_path` to fall through to
/// `""` for a container with no `com.docker.compose.project.config_files`
/// label (the empty-`compose_path` collapse guard in `build_check_targets` /
/// `discovery::resolve_target`), which requires the `docker_root` fallback to
/// be entirely absent (`None`), not merely unused.
///
/// Creates `<config_root>/inventory/` if it does not exist.
pub fn write_inventory_no_docker_root(config_root: &Path, vm: &VmNode, node_name: &str) {
    let inventory_dir = config_root.join("inventory");
    fs::create_dir_all(&inventory_dir).expect("failed to create inventory dir");

    let yaml = format!(
        r#"nodes:
  {node_name}:
    ssh_host: {ssh_host}
    ssh_user: {ssh_user}
    enabled: true
"#,
        node_name = node_name,
        ssh_host = vm.host,
        ssh_user = helper_user(),
    );

    let path = inventory_dir.join("nodes.yaml");
    fs::write(&path, yaml).expect("failed to write nodes.yaml");
}

// ---------------------------------------------------------------------------
// Free-port allocation
// ---------------------------------------------------------------------------

/// Bind to 127.0.0.1:0 to obtain a free port, then release the socket.
///
/// The returned port is available for the caller to bind immediately after,
/// with a small TOCTOU window that is acceptable for loopback-only test use.
pub fn find_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind ephemeral port");
    listener
        .local_addr()
        .expect("failed to read local addr")
        .port()
}

// ---------------------------------------------------------------------------
// Server handle
// ---------------------------------------------------------------------------

/// RAII handle for the `hlctrl-mcp` child process.
///
/// Kills the child process on drop.  stdout/stderr are forwarded to a
/// background thread so the pipe buffer never fills (which would deadlock the
/// server).
pub struct McpServer {
    child: Child,
    pub port: u16,
    pub base_url: String,
}

impl McpServer {
    /// Spawn `hlctrl-mcp` and wait until its HTTP port accepts connections.
    ///
    /// Environment:
    /// - `HL_CONFIG_REPO` → `config_root` (contains `inventory/nodes.yaml`; an
    ///   empty `server.yaml` is created if absent)
    /// - `HL_STATE_REPO` → `<config_root>/.state`, which does not exist: the
    ///   suite writes no changelog (the server must not share one directory
    ///   between the two clones)
    /// - `HL_SSH_USER` → the helper account
    /// - `SSH_IDENTITY_FILE` → `vm.ssh_key_path`
    /// - `SSH_PORT` → `vm.port` (global port override — test VM uses non-22)
    /// - `MCP_BIND` → `127.0.0.1:<free_port>` (loopback-only; no token → auth disabled)
    /// - `RUST_LOG` → `hlctrl_mcp=debug,rmcp=warn` (useful in CI failure dumps)
    ///
    /// Polls until the port accepts a TCP connection (up to `timeout_secs`).
    ///
    /// # Panics
    /// Panics if the binary cannot be spawned or the port is not ready in time.
    pub fn start(config_root: &Path, vm: &VmNode, timeout_secs: u64) -> Self {
        let port = find_free_port();
        let bind_addr = format!("127.0.0.1:{port}");
        let base_url = format!("http://{bind_addr}");

        // Binary path: prefer HLCTRL_MCP_BIN (runtime override for CI container
        // where the workspace is mounted at a path different from the compile-time
        // CARGO_BIN_EXE path), fall back to CARGO_BIN_EXE_hlctrl-mcp for normal
        // `cargo test` runs on the build host.
        let mcp_bin = std::env::var("HLCTRL_MCP_BIN")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_hlctrl-mcp").to_owned());

        // Provide `server.yaml` so the suite runs on a loaded file rather than
        // the absent-file defaults; an empty file is the default policy.
        let server_config = config_root.join("server.yaml");
        if !server_config.exists() {
            fs::write(&server_config, "").expect("failed to write server.yaml");
        }

        let mut child = Command::new(&mcp_bin)
            .env("HL_CONFIG_REPO", config_root)
            .env("HL_STATE_REPO", config_root.join(".state"))
            .env("HL_SSH_USER", helper_user())
            .env("SSH_IDENTITY_FILE", &vm.ssh_key_path)
            .env("SSH_PORT", vm.port.to_string())
            .env("MCP_BIND", &bind_addr)
            // No HOMELAB_MCP_TOKEN → loopback bind, auth disabled (as designed).
            .env("RUST_LOG", "hlctrl_mcp=debug,rmcp=warn")
            // Forward stdout/stderr to pipes so we can drain them in background
            // threads (avoids pipe-full deadlock).
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn hlctrl-mcp binary ({mcp_bin}): {e}"));

        // Drain stdout in background.
        if let Some(stdout) = child.stdout.take() {
            thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    eprintln!("[hlctrl-mcp stdout] {line}");
                }
            });
        }

        // Drain stderr in background.
        if let Some(stderr) = child.stderr.take() {
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    eprintln!("[hlctrl-mcp stderr] {line}");
                }
            });
        }

        // Poll until the server accepts TCP connections.
        let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            if std::time::Instant::now() >= deadline {
                panic!("hlctrl-mcp did not become ready on {bind_addr} within {timeout_secs}s");
            }
            match std::net::TcpStream::connect(&bind_addr) {
                Ok(_) => break,
                Err(_) => thread::sleep(Duration::from_millis(100)),
            }
        }

        eprintln!("[mcp harness] server ready at {base_url}");

        McpServer {
            child,
            port,
            base_url,
        }
    }
}

impl Drop for McpServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// HTTP MCP client
// ---------------------------------------------------------------------------

/// A minimal blocking MCP client for the Streamable HTTP transport.
///
/// The MCP Streamable HTTP transport uses:
/// - POST `/` with `Content-Type: application/json` for `initialize`.
///   The response includes `Mcp-Session-Id` header.
/// - POST `/` with the same session header for subsequent requests
///   (notifications, `tools/call`, etc.).
/// # Tests using this client must be `#[test]`, never `#[tokio::test]`
///
/// [`reqwest::blocking::Client`] owns an internal tokio runtime. Dropping a
/// runtime from inside an async context panics with "Cannot drop a runtime in
/// a context where blocking is not allowed", so an `McpClient` created in a
/// `#[tokio::test]` body panics at teardown — *after* the assertions pass,
/// which is why it reads as a mysterious failure in an otherwise green test.
///
/// Every test here drives the server over HTTP and needs no async of its own,
/// so a plain `#[test]` is both sufficient and required.
pub struct McpClient {
    client: Client,
    base_url: String,
}

impl McpClient {
    /// Construct a new client targeting `base_url` (e.g. `http://127.0.0.1:PORT`).
    pub fn new(base_url: &str) -> Self {
        McpClient {
            client: Client::builder()
                .timeout(Duration::from_secs(60))
                .build()
                .expect("failed to build reqwest client"),
            base_url: base_url.to_string(),
        }
    }

    /// Send an MCP `initialize` request and return the session ID.
    ///
    /// The MCP Streamable HTTP transport issues `initialize` as a standard
    /// JSON-RPC POST to `/`.  The server allocates a session and returns its
    /// ID in the `Mcp-Session-Id` response header.
    pub fn initialize(&self) -> String {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {
                    "name": "hlctrl-mcp-integration-test",
                    "version": "0.1.0"
                }
            }
        });

        let resp = self
            .client
            .post(format!("{}/", self.base_url))
            .header("Content-Type", "application/json")
            // The MCP Streamable-HTTP transport requires the client to accept
            // BOTH JSON and SSE; rmcp returns 406 (and allocates no session)
            // otherwise. The server replies with an SSE stream (text/event-stream).
            .header("Accept", "application/json, text/event-stream")
            .json(&body)
            .send()
            .expect("initialize POST failed");

        let session_id = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        // Consume the body (required to release the connection).
        let _body: Value = resp.json().unwrap_or(json!({}));

        assert!(
            !session_id.is_empty(),
            "initialize response did not include Mcp-Session-Id header"
        );

        session_id
    }

    /// Call a tool via `tools/call` JSON-RPC and return the response body.
    ///
    /// Sends a standard JSON-RPC `tools/call` request to `/` with the
    /// `Mcp-Session-Id` header set.  Returns the full response JSON.
    pub fn call_tool(&self, tool_name: &str, arguments: Value, session_id: &str) -> Value {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        });

        let resp = self
            .client
            .post(format!("{}/", self.base_url))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("Mcp-Session-Id", session_id)
            .json(&body)
            .send()
            .expect("tools/call POST failed");

        // rmcp answers a tools/call over Streamable-HTTP with an SSE stream
        // (text/event-stream), not a bare JSON body, so parse the JSON-RPC
        // payload out of the `data:` frame.
        let text = resp.text().expect("tools/call response body read failed");
        sse_extract_json(&text)
    }

    /// The names of the tools `tools/list` serves this session.
    pub fn list_tools(&self, session_id: &str) -> Vec<String> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list",
            "params": {}
        });
        let resp = self
            .client
            .post(format!("{}/", self.base_url))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("Mcp-Session-Id", session_id)
            .json(&body)
            .send()
            .expect("tools/list POST failed");
        let text = resp.text().expect("tools/list response body read failed");
        sse_extract_json(&text)["result"]["tools"]
            .as_array()
            .expect("tools/list result has tools")
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_string))
            .collect()
    }

    /// Extract the tool result content from a `tools/call` JSON-RPC response.
    ///
    /// MCP returns results under `result.content[0].text` (text content items).
    /// Parses the embedded JSON string and returns it as a `Value`.
    ///
    /// Returns `None` if the response has no content or content is not a text item.
    pub fn extract_tool_result(response: &Value) -> Option<Value> {
        let text = response
            .get("result")?
            .get("content")?
            .get(0)?
            .get("text")?
            .as_str()?;
        serde_json::from_str(text).ok()
    }
}

/// Extract the JSON-RPC payload from a Streamable-HTTP SSE response body.
///
/// rmcp frames the response as `text/event-stream`: an initial keep-alive event
/// (`data:` empty, `id:`, `retry:`) is followed by the real payload on a
/// `data: {json}` line. Scan for the first `data:` line whose contents parse as
/// JSON and return it.
fn sse_extract_json(body: &str) -> Value {
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.trim_start();
            if payload.is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(payload) {
                return v;
            }
        }
    }
    panic!("no JSON `data:` payload found in SSE response body:\n{body}");
}

// ---------------------------------------------------------------------------
// Convenience: start server with inventory already written
// ---------------------------------------------------------------------------

/// Write inventory into `tmp` and start `hlctrl-mcp`.
///
/// `node_name` is the name of the node in the inventory (e.g. `"vm-node"`).
/// `docker_root` is the projects root the tests seed (`TEST_DOCKER_ROOT`).
///
/// Returns the started server and the temp dir (keep it alive for server lifetime).
pub fn start_server_for_vm(
    tmp: &TempDir,
    vm: &VmNode,
    node_name: &str,
    docker_root: &str,
) -> McpServer {
    write_inventory(tmp.path(), vm, node_name, docker_root);
    McpServer::start(tmp.path(), vm, 30)
}

/// Sibling to [`start_server_for_vm`] for a node with **no `docker_root`**.
///
/// See [`write_inventory_no_docker_root`] for why this needs its own
/// inventory writer rather than an `Option<&str>` parameter on the existing
/// one: every other test relies on `docker_root` being present (even if
/// unused), so this is
/// additive rather than a change to `start_server_for_vm`'s behaviour.
pub fn start_server_for_vm_no_docker_root(
    tmp: &TempDir,
    vm: &VmNode,
    node_name: &str,
) -> McpServer {
    write_inventory_no_docker_root(tmp.path(), vm, node_name);
    McpServer::start(tmp.path(), vm, 30)
}
