//! MCP server lifecycle helpers: inventory writing, server spawning, HTTP client,
//! and TOTP minting.
//!
//! # Node-identity alignment
//!
//! `discovery::which` in `hlctrl-core` resolves a service name → `compose_path`
//! by reading the running container's `com.docker.compose.project.config_files`
//! Docker label.  This label is always set by `docker compose up` to the
//! absolute path of the compose file on the VM (e.g.
//! `/tmp/test-deploy/mcp-testapp/docker-compose.yml`).
//!
//! Therefore:
//! - The inventory `docker_root` field is only used as a FALLBACK when the
//!   label is absent (non-compose containers).  For hlctrl-deploy-managed
//!   services it is never consulted during the compose_path resolution.
//! - The inventory `ssh_host` MUST match the VM's address exactly as given to
//!   `discovery::which`.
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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::blocking::Client;
use serde_json::{Value, json};
use tempfile::TempDir;
use totp_rs::{Algorithm, Secret, TOTP};

use super::vm::VmNode;

// ---------------------------------------------------------------------------
// Test TOTP secret
// ---------------------------------------------------------------------------

/// Base32-encoded TOTP secret used by the test MCP server and the test TOTP
/// minter.  Must be the same value passed as `HOMELAB_MCP_OTP_SECRET`.
///
/// This is a test-only, non-secret value — it is intentionally hard-coded so
/// the harness is hermetic and reproducible.
pub const TEST_OTP_SECRET: &str = "KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ";

// ---------------------------------------------------------------------------
// Inventory helpers
// ---------------------------------------------------------------------------

/// Write a minimal `inventory/nodes.yaml` into `data_root` for a single node.
///
/// The inventory has exactly one enabled node named `node_name`, with:
/// - `ssh_host` = `vm.host` (the VM's IP/hostname as discovery::which will SSH to)
/// - `docker_root` = `docker_root` (not used by compose_path resolution for
///   containers with config_files label, but set for documentation / fallback)
/// - `ssh_user` = `vm.user`
/// - `enabled` = true
/// - `zfs` = false (directory-backend test fixture)
///
/// Creates `<data_root>/inventory/` if it does not exist.
pub fn write_inventory(data_root: &Path, vm: &VmNode, node_name: &str, docker_root: &str) {
    let inventory_dir = data_root.join("inventory");
    fs::create_dir_all(&inventory_dir).expect("failed to create inventory dir");

    let yaml = format!(
        r#"nodes:
  {node_name}:
    ssh_host: {ssh_host}
    ssh_user: {ssh_user}
    docker_root: {docker_root}
    zfs: false
    enabled: true
"#,
        node_name = node_name,
        ssh_host = vm.host,
        ssh_user = vm.user,
        docker_root = docker_root,
    );

    let path = inventory_dir.join("nodes.yaml");
    fs::write(&path, yaml).expect("failed to write nodes.yaml");
}

/// Write a minimal `inventory/nodes.yaml` into `data_root` for a single node
/// that has **no `docker_root`** set at all.
///
/// Sibling to [`write_inventory`] rather than a parameter on it: this exists
/// specifically for tests that need `PsRow::compose_path` to fall through to
/// `""` for a container with no `com.docker.compose.project.config_files`
/// label (the empty-`compose_path` collapse guard in `build_check_targets` /
/// `discovery::resolve_target`), which requires the `docker_root` fallback to
/// be entirely absent (`None`), not merely unused.
///
/// Creates `<data_root>/inventory/` if it does not exist.
pub fn write_inventory_no_docker_root(data_root: &Path, vm: &VmNode, node_name: &str) {
    let inventory_dir = data_root.join("inventory");
    fs::create_dir_all(&inventory_dir).expect("failed to create inventory dir");

    let yaml = format!(
        r#"nodes:
  {node_name}:
    ssh_host: {ssh_host}
    ssh_user: {ssh_user}
    zfs: false
    enabled: true
"#,
        node_name = node_name,
        ssh_host = vm.host,
        ssh_user = vm.user,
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
    /// - `HL_DATA_REPO` → `data_root` (contains `inventory/nodes.yaml`)
    /// - `HL_SSH_USER` → `vm.user`
    /// - `SSH_IDENTITY_FILE` → `vm.ssh_key_path`
    /// - `SSH_PORT` → `vm.port` (global port override — test VM uses non-22)
    /// - `HOMELAB_MCP_OTP_SECRET` → `TEST_OTP_SECRET`
    /// - `MCP_BIND` → `127.0.0.1:<free_port>` (loopback-only; no token → auth disabled)
    /// - `RUST_LOG` → `hlctrl_mcp=debug,rmcp=warn` (useful in CI failure dumps)
    ///
    /// Polls until the port accepts a TCP connection (up to `timeout_secs`).
    ///
    /// # Panics
    /// Panics if the binary cannot be spawned or the port is not ready in time.
    pub fn start(data_root: &Path, vm: &VmNode, timeout_secs: u64) -> Self {
        let port = find_free_port();
        let bind_addr = format!("127.0.0.1:{port}");
        let base_url = format!("http://{bind_addr}");

        // Binary path: prefer HLCTRL_MCP_BIN (runtime override for CI container
        // where the workspace is mounted at a path different from the compile-time
        // CARGO_BIN_EXE path), fall back to CARGO_BIN_EXE_hlctrl-mcp for normal
        // `cargo test` runs on the build host.
        let mcp_bin = std::env::var("HLCTRL_MCP_BIN")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_hlctrl-mcp").to_owned());

        let mut child = Command::new(&mcp_bin)
            .env("HL_DATA_REPO", data_root)
            .env("HL_SSH_USER", &vm.user)
            .env("SSH_IDENTITY_FILE", &vm.ssh_key_path)
            .env("SSH_PORT", vm.port.to_string())
            .env("HOMELAB_MCP_OTP_SECRET", TEST_OTP_SECRET)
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
// TOTP minter
// ---------------------------------------------------------------------------

/// Mint a valid TOTP code from `TEST_OTP_SECRET` at the current wall-clock time.
///
/// Uses the same parameters as `OtpGate::new` in `otp.rs`:
/// - `Algorithm::SHA1`, 6 digits, skew=1, step=30s
/// - Secret decoded from base32 via `Secret::Encoded`
///
/// The returned code is valid for ~30s (±1 step skew window = up to ~90s
/// depending on timing relative to the step boundary).
pub fn mint_otp() -> String {
    let totp = build_totp();
    let unix_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs();
    totp.generate(unix_now)
}

/// Mint a TOTP code at a specific Unix timestamp (for deterministic tests).
pub fn mint_otp_at(unix_ts: u64) -> String {
    build_totp().generate(unix_ts)
}

fn build_totp() -> TOTP {
    let secret_bytes = Secret::Encoded(TEST_OTP_SECRET.to_string())
        .to_bytes()
        .expect("TEST_OTP_SECRET is not valid base32");
    TOTP::new(Algorithm::SHA1, 6, 1, 30, secret_bytes).expect("failed to construct test TOTP")
}

// ---------------------------------------------------------------------------
// Convenience: start server with inventory already written
// ---------------------------------------------------------------------------

/// Write inventory into `tmp` and start `hlctrl-mcp`.
///
/// `node_name` is the name of the node in the inventory (e.g. `"vm-node"`).
/// `docker_root` is set to the directory where hlctrl-deploy pushes projects
/// (e.g. `/tmp/test-deploy` for the `dir-basic` fixture).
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
/// unused) for its fixture's `--host`/`--ssh-key` alignment story, so this is
/// additive rather than a change to `start_server_for_vm`'s behaviour.
pub fn start_server_for_vm_no_docker_root(
    tmp: &TempDir,
    vm: &VmNode,
    node_name: &str,
) -> McpServer {
    write_inventory_no_docker_root(tmp.path(), vm, node_name);
    McpServer::start(tmp.path(), vm, 30)
}
