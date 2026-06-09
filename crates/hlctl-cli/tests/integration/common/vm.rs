//! VM node singleton: reads env vars, waits for SSH, validates Docker.
//!
//! The `OnceLock` singleton ensures infrastructure validation happens exactly
//! once per test binary run, not once per test.  All tests call `vm_node()`
//! and get the same `&'static VmNode`.
//!
//! Also provides `runner()` — an `OpenSshRunner` wired to the VM's port and
//! identity key — for driving hlctl-compose engine calls in tests.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use hlctl_compose::model::ComposeTarget;
use hlctl_core::ssh::{OpenSshRunner, SshOpts, SshRunner};
use hlctl_core::ssh_pool::SessionPool;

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
/// 2. Waits up to 60 s for SSH to become available.
/// 3. Validates that Docker and the compose v2 plugin are ready for the deploy user.
///
/// # Panics
/// Panics when required env vars are missing, the SSH key does not exist,
/// SSH does not become available within the timeout, or Docker validation fails.
pub fn vm_node() -> &'static VmNode {
    VM_NODE.get_or_init(|| {
        let host = std::env::var("VM_GUEST_ADDR")
            .expect("VM_GUEST_ADDR not set — run via 'vm-local-test.sh' or set env manually");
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

        let node = VmNode {
            host,
            user,
            port,
            ssh_key_path,
        };

        // The engine's OpenSshRunner uses KnownHosts::Add against the real known_hosts.
        // A re-imaged VM reusing this host:port would present a new key that Add
        // will NOT override, breaking every engine test. Drop any stale entry so the
        // current key is re-learned. (The raw ssh() helper uses /dev/null and is immune.)
        let _ = std::process::Command::new("ssh-keygen")
            .args(["-R", &format!("[{}]:{}", node.host, node.port)])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();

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

/// Block until `ssh echo ready` succeeds on the VM, or panic after `timeout_secs`.
pub fn wait_for_ssh(vm: &VmNode, timeout_secs: u64) {
    eprintln!(
        "\n[1/3] Waiting for SSH at {}:{} (timeout: {}s)...",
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

/// Validate that Docker daemon and the compose v2 plugin are usable by the
/// `deploy` user without sudo.
///
/// ZFS / btrfs disk checks are intentionally absent: the hlctl-compose VM is a
/// Docker-only guest with a single root disk.  Those disks and tools are not
/// provisioned and are not required by any test scenario.
fn validate_infrastructure(vm: &VmNode) {
    // Step 2 of 3: Docker daemon
    eprintln!("\n[2/3] Checking Docker daemon on VM...");
    let out = ssh::ssh(vm, "docker info --format '{{.ServerVersion}}'");
    assert!(
        out.status == 0 && !out.stdout.trim().is_empty(),
        "Docker daemon not reachable on VM (exit {}): {}",
        out.status,
        out.stderr
    );
    eprintln!("  OK (Docker {})", out.stdout.trim());

    // Step 3 of 3: docker compose v2 plugin
    // We verify the plugin is available WITHOUT sudo so tests can run as the
    // `deploy` user (who is in the `docker` group) without privilege escalation.
    eprintln!("\n[3/3] Checking 'docker compose version' (v2 plugin, no sudo)...");
    let out = ssh::ssh(vm, "docker compose version");
    assert!(
        out.status == 0,
        "docker compose v2 plugin not available for the deploy user (exit {}): {}",
        out.status,
        out.stderr
    );
    eprintln!("  OK ({})", out.stdout.trim());
}

// ---------------------------------------------------------------------------
// Engine runner factory
// ---------------------------------------------------------------------------

/// Build an `OpenSshRunner` pre-configured for the test VM.
///
/// This is what integration tests use to drive `hlctl-compose` against the VM —
/// it uses the VM's SSH port and identity key so the engine under test reaches
/// the same guest as the raw `ssh()` helpers.
///
/// ```rust,ignore
/// let vm  = vm_node();
/// let run = runner(vm);
/// let result = run_compose_streaming(&*run, &target, ComposeCmd::Up, tx).await;
/// ```
pub fn runner(vm: &VmNode) -> Arc<dyn SshRunner> {
    let pool = SessionPool::new(SshOpts {
        port: Some(vm.port),
        identity_file: Some(vm.ssh_key_path.clone()),
        strict_host_checking: false,
        // Use defaults for timeouts / keepalive / control-persist; the
        // individual test run is short-lived so the defaults are fine.
        ..Default::default()
    });
    Arc::new(OpenSshRunner::new(pool))
}

// ---------------------------------------------------------------------------
// Compose target convenience
// ---------------------------------------------------------------------------

/// Build a `ComposeTarget` pointing at a project on the test VM.
///
/// `node`         — logical node name (e.g. `"hlctl-vm"`, used in the key)
/// `project`      — compose project name (directory under `docker_root`)
/// `compose_path` — absolute path to `docker-compose.yml` ON the guest
///
/// `ssh_host` and `ssh_user` are taken from `vm` so the engine uses the same
/// address the test harness uses for raw `ssh()` calls.
pub fn compose_target(vm: &VmNode, node: &str, project: &str, compose_path: &str) -> ComposeTarget {
    ComposeTarget::new(node, project, &vm.host, &vm.user, compose_path)
}
