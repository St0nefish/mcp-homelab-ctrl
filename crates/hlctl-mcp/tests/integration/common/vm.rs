//! VM node singleton: reads env vars, waits for SSH, and validates infrastructure.
//!
//! The `OnceLock` singleton ensures infrastructure validation happens exactly
//! once per test binary run, not once per test.  All tests call `vm_node()`
//! and get the same `&'static VmNode`.
//!
//! Unlike the `hlctl-deploy` VM (which needs ZFS/btrfs disks), this VM only
//! needs Docker — it is the target for MCP-driven compose operations.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use super::ssh;

/// Connection parameters for the test VM guest.
pub struct VmNode {
    /// Hostname or IP of the guest (value of `VM_GUEST_ADDR`).
    pub host: String,
    /// SSH login user inside the VM (value of `VM_GUEST_USER`, default `deploy`).
    pub user: String,
    /// SSH port on the guest (value of `VM_GUEST_PORT`).
    pub port: u16,
    /// Path to the private key authorised in the VM (value of `VM_GUEST_SSH_KEY`).
    pub ssh_key_path: PathBuf,
}

/// Global VM node — initialised once on first call.
static VM_NODE: OnceLock<VmNode> = OnceLock::new();

/// Return a reference to the shared `VmNode`.
///
/// On the first call:
/// 1. Reads `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
/// 2. Drops any stale known_hosts entry so the engine's `accept-new` doesn't fail.
/// 3. Waits up to 60 s for SSH to become available.
/// 4. Validates that Docker is running on the VM.
///
/// # Panics
/// Panics when required env vars are missing, the SSH key does not exist, or
/// SSH/Docker does not become available within the timeout.
pub fn vm_node() -> &'static VmNode {
    VM_NODE.get_or_init(|| {
        let host = std::env::var("VM_GUEST_ADDR")
            .expect("VM_GUEST_ADDR not set — run via the VM test script or set env manually");
        let port: u16 = std::env::var("VM_GUEST_PORT")
            .expect("VM_GUEST_PORT not set")
            .parse()
            .expect("VM_GUEST_PORT is not a valid port number");
        let user = std::env::var("VM_GUEST_USER").unwrap_or_else(|_| "deploy".to_string());
        let ssh_key_path =
            PathBuf::from(std::env::var("VM_GUEST_SSH_KEY").expect("VM_GUEST_SSH_KEY not set"));

        assert!(
            ssh_key_path.exists(),
            "SSH key not found at {}: set VM_GUEST_SSH_KEY correctly",
            ssh_key_path.display()
        );

        // Drop any stale known_hosts entry so accept-new doesn't fail on a
        // re-imaged VM reusing the same host:port.
        let _ = std::process::Command::new("ssh-keygen")
            .args(["-R", &format!("[{}]:{}", host, port)])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();

        eprintln!("\n{}", "=".repeat(60));
        eprintln!("VALIDATING VM INFRASTRUCTURE (hlctl-mcp)");
        eprintln!("{}", "=".repeat(60));

        let node = VmNode {
            host: host.clone(),
            user: user.clone(),
            port,
            ssh_key_path: ssh_key_path.clone(),
        };

        wait_for_ssh(&node, 60);
        validate_docker(&node);

        eprintln!("\n{}", "=".repeat(60));
        eprintln!("VM INFRASTRUCTURE READY");
        eprintln!("{}\n", "=".repeat(60));

        node
    })
}

/// Block until `ssh echo ready` succeeds on the VM, or panic after `timeout_secs`.
pub fn wait_for_ssh(vm: &VmNode, timeout_secs: u64) {
    eprintln!(
        "\n[1/2] Waiting for SSH at {}:{} (timeout: {}s)...",
        vm.host, vm.port, timeout_secs
    );

    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);

    while start.elapsed() < timeout {
        let out = ssh::ssh(vm, "echo ready");
        if out.status == 0 && out.stdout.contains("ready") {
            let elapsed = start.elapsed().as_secs();
            eprintln!("  OK (SSH ready after {elapsed}s)");
            return;
        }
        thread::sleep(Duration::from_secs(2));
    }

    panic!(
        "SSH failed to become available on {}:{} after {}s",
        vm.host, vm.port, timeout_secs
    );
}

/// Verify Docker is running on the VM.  Panics if Docker is unavailable.
fn validate_docker(vm: &VmNode) {
    eprintln!("\n[2/2] Checking Docker daemon on VM...");
    let out = ssh::ssh(vm, "docker info --format '{{.ServerVersion}}'");
    assert!(
        out.status == 0 && !out.stdout.trim().is_empty(),
        "Docker daemon not reachable on VM (exit {}): {}",
        out.status,
        out.stderr
    );
    eprintln!("  OK (Docker {})", out.stdout.trim());
}
