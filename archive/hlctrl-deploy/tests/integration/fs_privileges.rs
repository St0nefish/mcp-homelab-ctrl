//! Empirical privilege measurements for the filesystem enumeration commands.
//!
//! `docs/filesystem-privileges.md` is the input to the infra-repo issues that
//! will grant elevation on real nodes.  Most of it is reasoned from the CLI
//! tools' documented privilege models rather than measured; this module turns
//! the claims that matter into assertions against the real thing.
//!
//! Every test here now **pins a verified fact** — but they were verified in
//! different places, and that is worth keeping straight:
//!
//! - [`zfs_reads_succeed_without_sudo`] and [`dev_zfs_is_world_accessible`]
//!   were confirmed by hand on a production ZFS node (charlie) as the `deployer`
//!   identity before these tests existed; they exist so a packaging change
//!   that tightens `/dev/zfs` — or an OpenZFS change that starts gating read
//!   ioctls — fails CI instead of a deploy.
//! - [`btrfs_enumeration_privileges_match_the_measured_split`] was verified by
//!   this suite itself, on the guest, on its first release-pipeline run.  The
//!   measurement contradicted §1.1's then-unmeasured claim that all four btrfs
//!   enumeration commands require root: the two *filesystem*-level commands
//!   need nothing, only the two *subvolume* ioctls are gated.  §1.1 and the
//!   `sudo` prefixes in `crates/hlctrl-core/src/fs/btrfs.rs` were corrected to
//!   match, and the test now pins the split in both directions.  Do not "fix"
//!   a red run by relaxing the assertion — the observation is the deliverable,
//!   and it is what sizes the elevation grant the infra issue asks for.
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

/// What an empty stdout means for a given command.
///
/// Empty output is not one thing. For most commands here the fixture
/// guarantees there is something to report, so silence means the command could
/// not see it. For others silence *is* the answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Empty {
    /// A legitimate result: the command ran, and the correct answer was
    /// "nothing". `zfs holds -H` on a snapshot carrying no holds prints
    /// nothing and exits 0, and that is a successful read.
    IsAnAnswer,
    /// Not a usable result. The fixture guarantees this command has something
    /// to report, so empty output means it could not reach it — even though it
    /// exited 0. `btrfs filesystem show` on a guest that has a btrfs
    /// filesystem is this case: it enumerates by scanning block devices, and a
    /// caller that cannot open them finds nothing and reports success.
    MeansBlind,
}

/// One command run on the guest, with everything needed to explain the result.
struct Probe {
    label: &'static str,
    cmd: String,
    status: i32,
    stdout: String,
    stderr: String,
    /// How to read empty stdout for this particular command — see [`Empty`].
    empty: Empty,
}

impl Probe {
    /// Whether the command actually produced the information it was asked for.
    ///
    /// **An exit code alone does not answer this.** `btrfs filesystem show`
    /// enumerates by scanning block devices; run by a user who cannot open
    /// them it finds nothing, prints nothing, and exits **0** — a clean
    /// success that carries no data. Reading that rc as "works unprivileged"
    /// is what dropped `sudo` from `BtrfsExtras::filesystem_show` and left the
    /// production parser receiving an empty string in every real run.
    ///
    /// So for a command whose fixture guarantees output, a probe counts as
    /// usable only when it exits 0 **and** returns something.
    ///
    /// That requirement is **per command**, carried by [`Empty`], not global.
    /// Applying it everywhere is equally wrong in the other direction:
    /// `zfs holds -H` on a snapshot with no holds prints nothing and exits 0,
    /// and "there are no holds" is the correct answer, not a blind read. A
    /// blanket non-empty rule failed that probe and reported an unprivileged
    /// ZFS read as needing elevation.
    ///
    /// [`Self::exited_clean`] keeps the weaker exit-code-only reading, so a
    /// report can distinguish the two.
    fn succeeded(&self) -> bool {
        self.exited_clean() && (self.empty == Empty::IsAnAnswer || !self.stdout.trim().is_empty())
    }

    /// Exit status only — deliberately *not* a success signal on its own.
    fn exited_clean(&self) -> bool {
        self.status == 0
    }

    /// A single report line: verdict, exit status, command, and first stderr
    /// line.  The report is the point of these tests — a bare `assert!` that
    /// says "expected true, got false" would throw away the measurement.
    fn report_line(&self) -> String {
        let verdict = if self.succeeded() {
            "SUCCEEDED unprivileged"
        } else if self.exited_clean() {
            // The trap: a clean exit carrying no data. Called out explicitly
            // so it can never again be skimmed as a success.
            "EXITED 0 WITH NO OUTPUT (not usable)"
        } else {
            "FAILED (needs elevation)"
        };
        let detail = if self.succeeded() {
            self.stdout
                .lines()
                .next()
                .unwrap_or("<no stdout — and that is a valid answer here>")
                .trim()
        } else if self.exited_clean() {
            "<no stdout> — exit 0 is not evidence this command worked"
        } else {
            self.stderr.lines().next().unwrap_or("<no stderr>").trim()
        };
        format!(
            "  {:<26} rc={:<4} {verdict}\n      cmd: {}\n      out: {detail}",
            self.label, self.status, self.cmd
        )
    }
}

fn probe(vm: &VmNode, label: &'static str, cmd: &str, empty: Empty) -> Probe {
    let out = ssh(vm, cmd);
    Probe {
        label,
        cmd: cmd.to_string(),
        status: out.status,
        stdout: out.stdout,
        stderr: out.stderr,
        empty,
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
/// (`crates/hlctrl-core/src/fs/zfs_extras.rs`), flags and column list included,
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
        // The fixtures above create the pool, dataset and snapshot, so the
        // first three commands have something concrete to report and silence
        // from any of them would mean a blind read.
        probe(
            vm,
            "zpool list",
            "zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation",
            Empty::MeansBlind,
        ),
        probe(
            vm,
            "zfs list",
            &format!(
                "zfs list -Hp -t filesystem -d 1 \
                 -o name,used,avail,refer,usedsnap,mountpoint,mounted {}",
                shell_quote(&pool.name)
            ),
            Empty::MeansBlind,
        ),
        probe(
            vm,
            "zfs get",
            &format!(
                "zfs get -Hp -o property,value mountpoint {}",
                shell_quote(&dataset.name)
            ),
            Empty::MeansBlind,
        ),
        // `zfs holds` is the exception: nothing here places a hold on the
        // snapshot, so the correct answer is an empty list. Requiring output
        // would assert that an unprivileged read failed when it succeeded.
        probe(
            vm,
            "zfs holds",
            &format!("zfs holds -H {}", shell_quote(&snapshot_name)),
            Empty::IsAnAnswer,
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
// 2. btrfs enumeration  (pins a MEASURED split)
// ---------------------------------------------------------------------------

/// `btrfs filesystem usage` needs no elevation.  The other three do, though
/// only two of them say so.
///
/// **Status: verified.**  Measured on the VM guest — kernel
/// `6.8.0-137-generic`, btrfs-progs `v6.6.3` — as uid 1001 `deployer` (groups
/// `deployer docker`, not in `sudo`):
///
/// ```text
/// btrfs filesystem show  --raw           rc=0   EXITED 0 WITH NO OUTPUT
/// btrfs filesystem usage --raw <mount>   rc=0   SUCCEEDED unprivileged
/// btrfs subvolume list -o <mount>        rc=1   FAILED (needs elevation)
/// btrfs subvolume show <path>            rc=1   FAILED (needs elevation)
/// ```
///
/// All four produce their data with `sudo`.
///
/// **`filesystem show` is the reason this suite asserts on output and not on
/// exit status.**  It enumerates by scanning block devices; a caller that
/// cannot open them finds nothing, prints nothing, and exits 0.  Read as an
/// exit code that is indistinguishable from success, and it was read that way
/// once: `sudo` was dropped from `BtrfsExtras::filesystem_show`, and the
/// production parser then received an empty string on every real run while
/// this suite still reported the command as passing.  A probe now counts as
/// usable only when it exits 0 *and* returns something.
///
/// The split is a **per-version property** of the kernel / btrfs-progs pair,
/// not a fixed property of btrfs: `btrfs subvolume show` gained an
/// unprivileged path (`BTRFS_IOC_INO_LOOKUP_USER`) in Linux 4.18, so a later
/// pair could move a command in either direction.  So this test pins the split
/// in **both** directions — a command that starts needing root, and one that
/// stops needing it, each fail CI and are named in the report.  When it moves,
/// two places change together: `docs/filesystem-privileges.md` §1.1 and the
/// `sudo` prefixes in `crates/hlctrl-core/src/fs/btrfs.rs`.
///
/// The commands are written exactly as `BtrfsExtras` emits them
/// (`crates/hlctrl-core/src/fs/btrfs.rs`) minus any `sudo` prefix, so a probe
/// measures the invocation the production code actually makes.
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
fn btrfs_enumeration_privileges_match_the_measured_split() {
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
    let control = probe(
        vm,
        "ls (control)",
        &format!("ls -la {}", mount.path),
        // `ls -la` always emits at least `.` and `..`, so silence here is a
        // failed read rather than an empty directory.
        Empty::MeansBlind,
    );
    assert!(
        control.succeeded(),
        "control probe failed — the btrfs mount is not readable by {identity}, so nothing \
         below measures a btrfs privilege boundary:\n{}",
        control.report_line()
    );

    // `needs_elevation` is the MEASURED expectation, not a guess: `true` for
    // everything except `filesystem usage`. The flag is also what
    // `crates/hlctrl-core/src/fs/btrfs.rs` encodes as the presence or absence
    // of a `sudo` prefix on the same invocation, so the two must be changed
    // together.
    //
    // `filesystem show` is `true` on the strength of its *output*, not its
    // exit status — unprivileged it exits 0 and prints nothing. Every command
    // here is probed as `Empty::MeansBlind`, because the fixtures above create
    // the filesystem and subvolume each one reports on, so silence from any of
    // them is a failed read. That is what lets this row be expressed at all;
    // under an exit-code-only reading it was `false`, and that is how the
    // `sudo` prefix came to be dropped from the production call.
    let commands: Vec<(&'static str, String, bool)> = vec![
        (
            "btrfs filesystem show",
            "btrfs filesystem show --raw".to_string(),
            true,
        ),
        (
            "btrfs filesystem usage",
            format!("btrfs filesystem usage --raw {}", shell_quote(&mount.path)),
            false,
        ),
        (
            "btrfs subvolume list",
            format!("btrfs subvolume list -o {}", shell_quote(&mount.path)),
            true,
        ),
        (
            "btrfs subvolume show",
            format!("btrfs subvolume show {}", shell_quote(&subvolume.path)),
            true,
        ),
    ];

    let unprivileged: Vec<Probe> = commands
        .iter()
        .map(|(label, cmd, _)| probe(vm, label, cmd, Empty::MeansBlind))
        .collect();

    // Control 2: with sudo, all four must work — otherwise the fixture, not
    // the privilege boundary, is what the unprivileged run measured.
    let privileged: Vec<Probe> = commands
        .iter()
        .map(|(label, cmd, _)| probe(vm, label, &format!("sudo {cmd}"), Empty::MeansBlind))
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

    // A command measured as needing NO elevation that now fails: the grant has
    // to widen, and btrfs.rs has to grow a `sudo` prefix for it.
    let newly_gated: Vec<&str> = commands
        .iter()
        .zip(&unprivileged)
        .filter(|((_, _, needs_elevation), p)| !*needs_elevation && !p.succeeded())
        .map(|((label, _, _), _)| *label)
        .collect();

    // A command measured as needing elevation that now works without it: the
    // grant can narrow, and btrfs.rs can drop a `sudo` prefix.
    let newly_open: Vec<&str> = commands
        .iter()
        .zip(&unprivileged)
        .filter(|((_, _, needs_elevation), p)| *needs_elevation && p.succeeded())
        .map(|((label, _, _), _)| *label)
        .collect();

    assert!(
        newly_gated.is_empty() && newly_open.is_empty(),
        "THE MEASURED btrfs PRIVILEGE SPLIT HAS MOVED.\n\n\
         docs/filesystem-privileges.md §1.1 records, as verified on kernel \
         6.8.0-137-generic / btrfs-progs v6.6.3, that `btrfs filesystem show` and \
         `btrfs filesystem usage` succeed unprivileged while `btrfs subvolume list` and \
         `btrfs subvolume show` need elevation.  On this guest ({versions}), as \
         {identity}, that is no longer what happens:\n\n\
         commands that needed NO elevation and now FAIL without it: {newly_gated:?}\n\
         commands that needed elevation and now SUCCEED without it: {newly_open:?}\n\n\
         full unprivileged results:\n{unprivileged_report}\n\n\
         with sudo (all four must pass, and did):\n{privileged_report}\n\n\
         This is a RESULT, not a regression.  Act on it, changing both places \
         together:\n\
         1. Update §1.1's measured table — the commands, the verdicts, and the \
         kernel / btrfs-progs versions that produced them.\n\
         2. Add or drop the `sudo` prefix in crates/hlctrl-core/src/fs/btrfs.rs for each \
         command that moved, and fix the unit tests asserting those command strings.\n\
         3. Widen or narrow the elevation grant the infra-repo issue asks for to match.\n\
         4. Update the `needs_elevation` flags in this test's command table.\n\n\
         Note the kernel dependency: `btrfs subvolume show` gained an unprivileged path \
         (BTRFS_IOC_INO_LOOKUP_USER) in Linux 4.18, so this split is specific to the \
         kernel / btrfs-progs pair and is expected to move — record {versions} alongside \
         whatever you write down."
    );
}
