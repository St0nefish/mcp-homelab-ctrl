use std::path::PathBuf;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use super::ssh;

/// Connection info for the test VM.
pub struct VmNode {
    pub host: String,
    pub user: String,
    pub port: u16,
    pub ssh_key_path: PathBuf,
}

/// Global VM node, initialized once per test binary run.
static VM_NODE: OnceLock<VmNode> = OnceLock::new();

/// Get a reference to the shared VM node. Initializes on first call:
/// reads env vars, waits for SSH, and validates infrastructure.
///
/// # Panics
/// Panics if required environment variables are missing, SSH is unreachable,
/// or infrastructure validation fails.
pub fn vm_node() -> &'static VmNode {
    VM_NODE.get_or_init(|| {
        let host = std::env::var("VM_GUEST_ADDR")
            .expect("VM_GUEST_ADDR not set. Run via 'make test-integration'.");
        let port: u16 = std::env::var("VM_GUEST_PORT")
            .expect("VM_GUEST_PORT not set")
            .parse()
            .expect("VM_GUEST_PORT is not a valid port number");
        let user = std::env::var("VM_GUEST_USER").expect("VM_GUEST_USER not set");
        let ssh_key_path =
            PathBuf::from(std::env::var("VM_GUEST_SSH_KEY").expect("VM_GUEST_SSH_KEY not set"));

        assert!(
            ssh_key_path.exists(),
            "SSH key not found: {}",
            ssh_key_path.display()
        );

        let node = VmNode {
            host,
            user,
            port,
            ssh_key_path,
        };

        eprintln!("\n{}", "=".repeat(60));
        eprintln!("VALIDATING VM INFRASTRUCTURE");
        eprintln!("{}", "=".repeat(60));

        wait_for_ssh(&node, 60);
        validate_infrastructure(&node);

        eprintln!("\n{}", "=".repeat(60));
        eprintln!("VM INFRASTRUCTURE READY");
        eprintln!("{}\n", "=".repeat(60));

        node
    })
}

/// Block until SSH responds on the VM, or panic after `timeout_secs`.
fn wait_for_ssh(vm: &VmNode, timeout_secs: u64) {
    eprintln!(
        "\n[1/5] Waiting for SSH at {}:{} (timeout: {}s)...",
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

/// Quick checks that Docker, ZFS disk, and btrfs disk are present.
fn validate_infrastructure(vm: &VmNode) {
    // Docker
    eprintln!("\n[2/5] Checking Docker on VM...");
    let out = ssh::ssh(vm, "docker info --format '{{.ServerVersion}}'");
    assert!(
        out.status == 0,
        "Docker not available on VM: {}",
        out.stderr
    );
    eprintln!("  OK (Docker {})", out.stdout.trim());

    // ZFS disk
    eprintln!("\n[3/5] Checking ZFS disk /dev/vdb...");
    let out = ssh::ssh(vm, "ls /dev/vdb");
    assert!(
        out.status == 0 && out.stdout.contains("/dev/vdb"),
        "ZFS disk /dev/vdb not available"
    );
    eprintln!("  OK");

    // btrfs disk
    eprintln!("\n[4/5] Checking btrfs disk /dev/vdc...");
    let out = ssh::ssh(vm, "ls /dev/vdc && which mkfs.btrfs");
    assert!(
        out.status == 0 && out.stdout.contains("/dev/vdc"),
        "btrfs disk /dev/vdc not available"
    );
    eprintln!("  OK");

    // ZFS tools
    eprintln!("\n[5/5] Checking ZFS tools...");
    let out = ssh::ssh(vm, "which zpool && which zfs");
    assert!(out.status == 0, "ZFS tools not installed: {}", out.stderr);
    eprintln!("  OK");
}
