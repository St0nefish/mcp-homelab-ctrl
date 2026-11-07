//! VM node singleton: reads env vars, waits for SSH, and validates infrastructure.
//!
//! The `OnceLock` singleton ensures infrastructure validation happens exactly
//! once per test binary run, not once per test.  All tests call `vm_node()`
//! and get the same `&'static VmNode`.
//!
//! This is the SUPERSET harness: it includes storage-disk fields from the
//! deploy harness AND the engine runner/target helpers from the cli harness.
//! The 5-step infrastructure validation (Docker + /dev/vdb + /dev/vdc + ZFS
//! tools) runs unconditionally; `has_zfs_disk` / `has_btrfs_disk` record
//! presence so storage-specific tests can skip via `require_zfs_disk()` /
//! `require_btrfs_disk()`.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use hlctrl_compose::model::ComposeTarget;
use hlctrl_core::ssh::{OpenSshRunner, SshOpts, SshRunner};
use hlctrl_core::ssh_pool::SessionPool;

use crate::ssh;

/// Connection parameters for the test VM guest.
pub struct VmNode {
    /// Hostname or IP of the guest (value of `VM_GUEST_ADDR`).
    pub host: String,
    /// SSH login user inside the VM (value of `VM_GUEST_USER`, default `deployer`).
    pub user: String,
    /// SSH port on the guest (value of `VM_GUEST_PORT`).
    pub port: u16,
    /// Path to the private key authorised in the VM (value of `VM_GUEST_SSH_KEY`).
    pub ssh_key_path: PathBuf,
    /// Whether the VM has the ZFS block device (/dev/vdb) present.
    pub has_zfs_disk: bool,
    /// Whether the VM has the btrfs block device (/dev/vdc) present.
    pub has_btrfs_disk: bool,
}

/// Global VM node — initialised once on first call.
static VM_NODE: OnceLock<VmNode> = OnceLock::new();

/// Return a reference to the shared `VmNode`.
///
/// On the first call:
/// 1. Reads `VM_GUEST_ADDR`, `VM_GUEST_PORT`, `VM_GUEST_USER`, `VM_GUEST_SSH_KEY`.
/// 2. Drops any stale known_hosts entry so the engine's `accept-new` doesn't fail.
/// 3. Waits up to 60 s for SSH to become available.
/// 4. Runs the 5-step infrastructure validation (Docker + /dev/vdb + /dev/vdc + ZFS tools).
///
/// Infrastructure checks for disks and ZFS tools are non-fatal: the `has_*`
/// fields on `VmNode` record their presence so storage-specific tests can skip
/// or assert via `require_zfs_disk()` / `require_btrfs_disk()`.
///
/// # Panics
/// Panics when required env vars are missing, the SSH key does not exist, or
/// SSH does not become available within the timeout.
pub fn vm_node() -> &'static VmNode {
    VM_NODE.get_or_init(|| {
        let host = std::env::var("VM_GUEST_ADDR")
            .expect("VM_GUEST_ADDR not set — run via the VM test script or set env manually");
        let port: u16 = std::env::var("VM_GUEST_PORT")
            .expect("VM_GUEST_PORT not set")
            .parse()
            .expect("VM_GUEST_PORT is not a valid port number");
        let user = std::env::var("VM_GUEST_USER").unwrap_or_else(|_| "deployer".to_string());
        let ssh_key_path =
            PathBuf::from(std::env::var("VM_GUEST_SSH_KEY").expect("VM_GUEST_SSH_KEY not set"));

        assert!(
            ssh_key_path.exists(),
            "SSH key not found at {}: set VM_GUEST_SSH_KEY correctly",
            ssh_key_path.display()
        );

        // The engine's OpenSshRunner uses KnownHosts::Add against the real known_hosts.
        // A re-imaged VM reusing the same host:port would present a different key that
        // Add will NOT override (it only adds, never replaces).  Drop any stale
        // entry so the current key is re-learned.  The raw ssh() helper uses /dev/null
        // and is immune to this — this is only needed for the OpenSshRunner path.
        let _ = std::process::Command::new("ssh-keygen")
            .args(["-R", &format!("[{}]:{}", host, port)])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();

        eprintln!("\n{}", "=".repeat(60));
        eprintln!("VALIDATING VM INFRASTRUCTURE (hlctrl-test-harness)");
        eprintln!("{}", "=".repeat(60));

        let partial = VmNode {
            host: host.clone(),
            user: user.clone(),
            port,
            ssh_key_path: ssh_key_path.clone(),
            // Filled in by validate_infrastructure below.
            has_zfs_disk: false,
            has_btrfs_disk: false,
        };

        wait_for_ssh(&partial, 60);
        let (has_zfs_disk, has_btrfs_disk) = validate_infrastructure(&partial);

        eprintln!("\n{}", "=".repeat(60));
        eprintln!("VM INFRASTRUCTURE READY");
        eprintln!("{}\n", "=".repeat(60));

        VmNode {
            host,
            user,
            port,
            ssh_key_path,
            has_zfs_disk,
            has_btrfs_disk,
        }
    })
}

/// Block until `ssh echo ready` succeeds on the VM, or panic after `timeout_secs`.
pub fn wait_for_ssh(vm: &VmNode, timeout_secs: u64) {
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

/// Run the 5-step infrastructure check.
///
/// Returns `(has_zfs_disk, has_btrfs_disk)`.  Docker is required (panics if
/// absent).  Disk/tool checks are recorded but not fatal so individual test
/// modules can use `require_zfs_disk()` / `require_btrfs_disk()` to skip.
fn validate_infrastructure(vm: &VmNode) -> (bool, bool) {
    // Step 2: Docker daemon
    eprintln!("\n[2/5] Checking Docker daemon on VM...");
    let out = ssh::ssh(vm, "docker info --format '{{.ServerVersion}}'");
    assert!(
        out.status == 0 && !out.stdout.trim().is_empty(),
        "Docker daemon not reachable on VM (exit {}): {}",
        out.status,
        out.stderr
    );
    eprintln!("  OK (Docker {})", out.stdout.trim());

    // Step 3: ZFS disk /dev/vdb
    eprintln!("\n[3/5] Checking ZFS disk /dev/vdb...");
    let zfs_disk_out = ssh::ssh(vm, "ls /dev/vdb 2>/dev/null");
    let has_zfs_disk = zfs_disk_out.status == 0 && zfs_disk_out.stdout.contains("/dev/vdb");
    if has_zfs_disk {
        eprintln!("  OK (/dev/vdb present)");
    } else {
        eprintln!("  ABSENT — ZFS storage tests will be skipped");
    }

    // Step 4: btrfs disk /dev/vdc
    eprintln!("\n[4/5] Checking btrfs disk /dev/vdc...");
    let btrfs_disk_out = ssh::ssh(
        vm,
        "ls /dev/vdc 2>/dev/null && which mkfs.btrfs 2>/dev/null",
    );
    let has_btrfs_disk = btrfs_disk_out.status == 0 && btrfs_disk_out.stdout.contains("/dev/vdc");
    if has_btrfs_disk {
        eprintln!("  OK (/dev/vdc present, mkfs.btrfs found)");
    } else {
        eprintln!("  ABSENT — btrfs storage tests will be skipped");
    }

    // Step 5: ZFS tools
    eprintln!("\n[5/5] Checking ZFS tools (bulk/zfs binaries)...");
    let zfs_tools_out = ssh::ssh(vm, "which zpool 2>/dev/null && which zfs 2>/dev/null");
    if zfs_tools_out.status == 0 {
        eprintln!("  OK (zpool and zfs available)");
    } else {
        eprintln!("  ABSENT — ZFS tool tests will be skipped");
    }

    (has_zfs_disk, has_btrfs_disk)
}

// ---------------------------------------------------------------------------
// Skip helpers for storage tests
// ---------------------------------------------------------------------------

/// Fail loudly if /dev/vdb (ZFS disk) is absent from the VM.
///
/// Call this at the top of any test that requires a ZFS pool on /dev/vdb.
/// Because Rust's test harness has no native skip mechanism, a missing disk
/// causes a panic (reported as FAILED), NOT a silent pass.  The eprintln!
/// ensures the reason is visible in `cargo test` output even with --nocapture
/// off, so the FAILED entry is clearly a capability skip rather than a real
/// regression.
///
/// If this test is expected to show FAILED on a single-disk VM, that is
/// correct behaviour — the test should not silently pass without doing its work.
pub fn require_zfs_disk(vm: &VmNode) {
    if !vm.has_zfs_disk {
        eprintln!(
            "\n!!! SKIPPING TEST: /dev/vdb (ZFS disk) not present on VM — \
             boot a two-disk VM image (see Wave 9c docs).  \
             This test will be reported as FAILED by the test harness. !!!\n"
        );
        panic!(
            "SKIP: Test requires /dev/vdb (ZFS disk) on the VM — \
             boot a two-disk VM image (see Wave 9c docs)"
        );
    }
}

/// Fail loudly if /dev/vdc (btrfs disk) is absent from the VM.
///
/// Call this at the top of any test that requires a formatted btrfs volume.
/// See `require_zfs_disk` doc comment for the skip-vs-fail rationale.
pub fn require_btrfs_disk(vm: &VmNode) {
    if !vm.has_btrfs_disk {
        eprintln!(
            "\n!!! SKIPPING TEST: /dev/vdc (btrfs disk) not present on VM — \
             boot a two-disk VM image (see Wave 9c docs).  \
             This test will be reported as FAILED by the test harness. !!!\n"
        );
        panic!(
            "SKIP: Test requires /dev/vdc (btrfs disk) and mkfs.btrfs on the VM — \
             boot a two-disk VM image (see Wave 9c docs)"
        );
    }
}

// ---------------------------------------------------------------------------
// Engine runner factory
// ---------------------------------------------------------------------------

/// Build an `OpenSshRunner` pre-configured for the test VM.
///
/// This is what integration tests use to drive `hlctrl-compose` against the VM —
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
    })
    .expect("SSH control directory");
    Arc::new(OpenSshRunner::new(pool))
}

// ---------------------------------------------------------------------------
// Compose target convenience
// ---------------------------------------------------------------------------

/// Build a `ComposeTarget` pointing at a project on the test VM.
///
/// `node`         — logical node name (e.g. `"hlctrl-vm"`, used in the key)
/// `project`      — compose project name (directory under `TEST_DOCKER_ROOT`)
/// `compose_path` — absolute path to `docker-compose.yml` ON the guest
///
/// The engine connects to `vm.host` as the helper account (`helper_user()`),
/// not as the login user the raw `ssh()` helpers use for setup. It runs as
/// the admin, as the CLI does.
pub fn compose_target(vm: &VmNode, node: &str, project: &str, compose_path: &str) -> ComposeTarget {
    ComposeTarget::new(
        node,
        project,
        &vm.host,
        crate::helper::helper_user(),
        compose_path,
        hlctrl_core::caller::CallerRole::Admin,
    )
}
