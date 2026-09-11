//! Empirical privilege measurements for the filesystem enumeration commands.
//!
//! `docs/filesystem-privileges.md` is the input to the infra-repo issues that
//! will grant elevation on real nodes.  Most of it is reasoned from the CLI
//! tools' documented privilege models rather than measured, and one claim —
//! §1.1, "btrfs enumeration DOES require elevation" — carries an explicit
//! "asserted from the btrfs CLI's privilege model, not confirmed against a
//! live node" caveat.  This module turns those claims into assertions against
//! the real thing.
//!
//! Two different jobs live here and they are deliberately not mixed:
//!
//! - [`zfs_reads_succeed_without_sudo`] and [`dev_zfs_is_world_accessible`]
//!   **pin a verified fact**.  Both were confirmed by hand on a production ZFS
//!   node (charlie) as the `deployer` identity before this test existed; the
//!   test exists so a packaging change that tightens `/dev/zfs` — or an
//!   OpenZFS change that starts gating read ioctls — fails CI instead of a
//!   deploy.
//! - [`btrfs_enumeration_requires_elevation`] **asserts a documented
//!   expectation that has never been measured**.  It is written to assert what
//!   §1.1 claims, and its failure message reports exactly which commands
//!   actually worked unprivileged.  A green run confirms the doc; a red run
//!   says the doc is wrong and names the commands that need no grant.  Do not
//!   "fix" a red run by relaxing the assertion — the observation is the
//!   deliverable, and it narrows the elevation grant the infra issue asks for.
//!
//! Every test here runs as the guest's ordinary SSH login user with **no**
//! `sudo`, and asserts up front that that user is not root — without that
//! check the whole module would measure nothing.  `sudo` appears only in
//! fixture setup and in the deliberate privileged control probes.

use serial_test::serial;

use crate::common::fixtures::{
    BtrfsMount, BtrfsSubvolume, TEST_BTRFS_MOUNT, TEST_POOL, ZfsDataset, ZfsPool, ZfsSnapshot,
    shell_quote,
};
use crate::common::ssh::{ssh, ssh_check};
use crate::common::vm::{VmNode, require_btrfs_disk, require_zfs_disk, vm_node};

// ---------------------------------------------------------------------------
// Probe plumbing
// ---------------------------------------------------------------------------

/// One command run on the guest, with everything needed to explain the result.
struct Probe {
    label: &'static str,
    cmd: String,
    status: i32,
    stdout: String,
    stderr: String,
}

impl Probe {
    fn succeeded(&self) -> bool {
        self.status == 0
    }

    /// A single report line: verdict, exit status, command, and first stderr
    /// line.  The report is the point of these tests — a bare `assert!` that
    /// says "expected true, got false" would throw away the measurement.
    fn report_line(&self) -> String {
        let verdict = if self.succeeded() {
            "SUCCEEDED unprivileged"
        } else {
            "FAILED (needs elevation)"
        };
        let detail = if self.succeeded() {
            self.stdout.lines().next().unwrap_or("<no stdout>").trim()
        } else {
            self.stderr.lines().next().unwrap_or("<no stderr>").trim()
        };
        format!(
            "  {:<26} rc={:<4} {verdict}\n      cmd: {}\n      out: {detail}",
            self.label, self.status, self.cmd
        )
    }
}

fn probe(vm: &VmNode, label: &'static str, cmd: &str) -> Probe {
    let out = ssh(vm, cmd);
    Probe {
        label,
        cmd: cmd.to_string(),
        status: out.status,
        stdout: out.stdout,
        stderr: out.stderr,
    }
}

fn render(probes: &[Probe]) -> String {
    probes
        .iter()
        .map(Probe::report_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Assert the SSH login user is not root, and return its `id` line.
///
/// Every measurement in this module is meaningless if the login user is root:
/// a root shell would make the unprivileged probes succeed for the wrong
/// reason and quietly convert these tests into tautologies.
fn assert_unprivileged_identity(vm: &VmNode) -> String {
    let uid = ssh_check(vm, "id -u").stdout.trim().to_string();
    let identity = ssh_check(vm, "id").stdout.trim().to_string();
    assert_ne!(
        uid, "0",
        "the guest SSH user is root ({identity}) — every privilege measurement in this \
         module would be vacuous.  Set VM_GUEST_USER to an unprivileged account."
    );
    identity
}

// ---------------------------------------------------------------------------
// 1. ZFS reads need no elevation  (pins a VERIFIED fact)
// ---------------------------------------------------------------------------

/// `zpool list`, `zfs list`, `zfs get` and `zfs holds` all succeed for an
/// unprivileged user.
///
/// The four commands are written exactly as `ZfsExtras` emits them
/// (`crates/hlctl-core/src/fs/zfs_extras.rs`), flags and column list included,
/// so this measures the invocations the code actually makes rather than a
/// simplified stand-in.
///
/// **Status: verified.** All four were confirmed by hand on charlie as the
/// `deployer` identity (uid 1002, not in `sudo`) before this test was written.
/// A failure here means the guest's OpenZFS packaging gates reads differently
/// from charlie's — which is exactly the per-node variation
/// `docs/filesystem-privileges.md` §1 warns about, and a reason to check a new
/// node before adding it, not a reason to add `sudo` to the read path.
#[test]
#[ignore]
#[serial(zfs)]
fn zfs_reads_succeed_without_sudo() {
    let vm = vm_node();
    require_zfs_disk(vm);
    let identity = assert_unprivileged_identity(vm);

    let pool = ZfsPool::new(vm, TEST_POOL);
    let dataset_name = format!("{}/readprobe", pool.name);
    let dataset = ZfsDataset::new(vm, &dataset_name, &[]);
    let snapshot_name = format!("{}@readprobe", dataset.name);
    let _snapshot = ZfsSnapshot::new(vm, &snapshot_name);

    let probes = vec![
        probe(
            vm,
            "zpool list",
            "zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation",
        ),
        probe(
            vm,
            "zfs list",
            &format!(
                "zfs list -Hp -t filesystem -d 1 \
                 -o name,used,avail,refer,usedsnap,mountpoint,mounted {}",
                shell_quote(&pool.name)
            ),
        ),
        probe(
            vm,
            "zfs get",
            &format!(
                "zfs get -Hp -o property,value mountpoint {}",
                shell_quote(&dataset.name)
            ),
        ),
        probe(
            vm,
            "zfs holds",
            &format!("zfs holds -H {}", shell_quote(&snapshot_name)),
        ),
    ];

    let report = render(&probes);
    eprintln!("\nunprivileged ZFS read probes as {identity}:\n{report}\n");

    let failed: Vec<&str> = probes
        .iter()
        .filter(|p| !p.succeeded())
        .map(|p| p.label)
        .collect();

    assert!(
        failed.is_empty(),
        "ZFS reads that docs/filesystem-privileges.md §1 records as needing NO elevation \
         failed for the unprivileged user {identity}: {failed:?}\n\n{report}\n\n\
         This is a per-node property of the OpenZFS packaging, not a code bug — check \
         `ls -l /dev/zfs` on the guest (see dev_zfs_is_world_accessible).  If the guest \
         genuinely gates ZFS reads, §1's \"no permission changes whatsoever\" conclusion \
         does not hold fleet-wide and the doc must say so."
    );
}

/// `/dev/zfs` is world readable **and** writable.
///
/// This is the mechanism behind the test above: libzfs opens `/dev/zfs` and
/// issues ioctls, and only operations carrying their own privilege check are
/// gated.  Some OpenZFS packagings ship the node `root:root 0660`, which makes
/// even a read-only `zfs list` fail for a non-root user.  Asserting the mode
/// directly means a packaging change that tightens it fails CI rather than a
/// deploy.
///
/// **Status: verified.** `crw-rw-rw- root root` on charlie.
#[test]
#[ignore]
#[serial(zfs)]
fn dev_zfs_is_world_accessible() {
    let vm = vm_node();
    require_zfs_disk(vm);

    let out = ssh(vm, "ls -l /dev/zfs");
    assert!(
        out.status == 0,
        "`ls -l /dev/zfs` failed (exit {}): {}\n\
         The device node is how every unprivileged ZFS read reaches the kernel; if it is \
         absent the ZFS module is not loaded on this guest.",
        out.status,
        out.stderr.trim()
    );

    let line = out.stdout.lines().next().unwrap_or("").trim().to_string();
    let mode: String = line.chars().take(10).collect();
    assert!(
        mode.len() == 10,
        "could not read a mode string out of `ls -l /dev/zfs`: {line:?}"
    );
    assert!(
        mode.starts_with('c'),
        "/dev/zfs is not a character device: {line:?}"
    );

    let other = &mode[7..10];
    assert!(
        other.starts_with("rw"),
        "/dev/zfs is {mode} — the world (other) triad is {other:?}, not `rw-`.\n\
         Full listing: {line}\n\n\
         docs/filesystem-privileges.md §1 records `crw-rw-rw-` (verified on charlie) as the \
         mechanism that makes unprivileged `zpool list` / `zfs list` / `zfs get` / \
         `zfs holds` work.  A tightened mode means read-only ZFS enumeration now needs an \
         elevation grant on this node class, which is a change to the requirements the \
         infra-repo issue is built from — update §1 rather than silencing this test."
    );
}

// ---------------------------------------------------------------------------
// 2. btrfs enumeration  (asserts a DOCUMENTED expectation, never measured)
// ---------------------------------------------------------------------------

/// The four btrfs enumeration commands all fail for an unprivileged user.
///
/// **Status: unmeasured expectation.** `docs/filesystem-privileges.md` §1.1
/// claims these require root and flags the claim as "asserted from the btrfs
/// CLI's privilege model, not confirmed against a live node".  This test
/// encodes the claim; the guest decides whether it survives.
///
/// The commands are written exactly as `BtrfsExtras` emits them
/// (`crates/hlctl-core/src/fs/btrfs.rs`) minus the `sudo` prefix, so a
/// succeeding probe means that specific emitted invocation needs no grant.
///
/// Two controls keep a red run interpretable:
///
/// - a plain `ls` of the mount must succeed unprivileged, proving the mount
///   exists and is readable — so a btrfs failure is an ioctl privilege
///   failure, not a broken fixture;
/// - the same four commands must succeed *with* `sudo`, proving the fixture's
///   filesystem and subvolume are real.
///
/// The mount and subvolume are additionally `chown`ed to the login user by the
/// fixtures, which is the most permissive case: if an unprivileged **owner**
/// still cannot enumerate, ownership is not a route around the grant.
#[test]
#[ignore]
#[serial(btrfs)]
fn btrfs_enumeration_requires_elevation() {
    let vm = vm_node();
    require_btrfs_disk(vm);
    let identity = assert_unprivileged_identity(vm);

    // `btrfs subvolume show` gained an unprivileged path
    // (BTRFS_IOC_INO_LOOKUP_USER) in Linux 4.18, so any result below is
    // specific to this kernel and btrfs-progs pair.  A finding is only
    // actionable next to the versions that produced it.
    let versions = format!(
        "kernel {} / btrfs-progs {}",
        ssh(vm, "uname -r").stdout.trim(),
        ssh(vm, "btrfs --version 2>&1 | head -1").stdout.trim()
    );

    let mount = BtrfsMount::new(vm, TEST_BTRFS_MOUNT);
    let subvol_path = format!("{}/deployments", mount.path);
    let subvolume = BtrfsSubvolume::new(vm, &subvol_path);

    // Control 1: ordinary directory reads work unprivileged, so anything that
    // fails below fails on a btrfs ioctl and not on the mount itself.
    let control = probe(vm, "ls (control)", &format!("ls -la {}", mount.path));
    assert!(
        control.succeeded(),
        "control probe failed — the btrfs mount is not readable by {identity}, so nothing \
         below measures a btrfs privilege boundary:\n{}",
        control.report_line()
    );

    let commands: Vec<(&'static str, String)> = vec![
        (
            "btrfs filesystem show",
            "btrfs filesystem show --raw".to_string(),
        ),
        (
            "btrfs filesystem usage",
            format!("btrfs filesystem usage --raw {}", shell_quote(&mount.path)),
        ),
        (
            "btrfs subvolume list",
            format!("btrfs subvolume list -o {}", shell_quote(&mount.path)),
        ),
        (
            "btrfs subvolume show",
            format!("btrfs subvolume show {}", shell_quote(&subvolume.path)),
        ),
    ];

    let unprivileged: Vec<Probe> = commands
        .iter()
        .map(|(label, cmd)| probe(vm, label, cmd))
        .collect();

    // Control 2: with sudo, all four must work — otherwise the fixture, not
    // the privilege boundary, is what the unprivileged run measured.
    let privileged: Vec<Probe> = commands
        .iter()
        .map(|(label, cmd)| probe(vm, label, &format!("sudo {cmd}")))
        .collect();

    let unprivileged_report = render(&unprivileged);
    let privileged_report = render(&privileged);
    eprintln!(
        "\nbtrfs enumeration as {identity} on {versions} (no sudo):\n{unprivileged_report}\
         \n\nsame commands with sudo:\n{privileged_report}\n"
    );

    let broken_controls: Vec<&str> = privileged
        .iter()
        .filter(|p| !p.succeeded())
        .map(|p| p.label)
        .collect();
    assert!(
        broken_controls.is_empty(),
        "these btrfs commands failed even WITH sudo: {broken_controls:?} — the fixture is \
         broken, so the unprivileged results below measure nothing.\n\n\
         with sudo:\n{privileged_report}\n\nwithout sudo:\n{unprivileged_report}"
    );

    let worked_unprivileged: Vec<&str> = unprivileged
        .iter()
        .filter(|p| p.succeeded())
        .map(|p| p.label)
        .collect();

    assert!(
        worked_unprivileged.is_empty(),
        "MEASUREMENT DISAGREES WITH THE DOC.\n\n\
         docs/filesystem-privileges.md §1.1 states that btrfs enumeration requires root, \
         flagged there as \"asserted from the btrfs CLI's privilege model, not confirmed \
         against a live node\".  On this guest the following succeeded for the \
         unprivileged user {identity}, with no elevation: {worked_unprivileged:?}\n\n\
         full unprivileged results:\n{unprivileged_report}\n\n\
         This is a RESULT, not a regression.  Act on it:\n\
         1. Update §1.1 to say which commands measurably need root and which do not.\n\
         2. Narrow the elevation grant the infra-repo issue asks for to only the \
         commands that failed above.\n\
         3. Drop the `sudo` prefix in crates/hlctl-core/src/fs/btrfs.rs for the \
         invocations that turned out unprivileged, matching what \
         crates/hlctl-core/src/fs/zfs_extras.rs already does for ZFS.\n\
         4. Change this assertion to pin the measured split.\n\n\
         Note the kernel dependency: `btrfs subvolume show` gained an unprivileged path \
         (BTRFS_IOC_INO_LOOKUP_USER) in Linux 4.18, so this result is specific to \
         {versions} — record that alongside the finding."
    );
}
