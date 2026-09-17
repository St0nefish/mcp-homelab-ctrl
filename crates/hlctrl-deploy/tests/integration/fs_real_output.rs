//! The production parsers, run against real `zfs`/`btrfs` output on the guest.
//!
//! `hlctrl-core`'s filesystem parsers are covered exclusively by unit tests that
//! feed them inline string literals — strings a human typed from memory of what
//! the tools print.  Nothing has ever checked a column order, a flag spelling,
//! or a field count against a real OpenZFS / btrfs-progs build.  These tests
//! close that gap by driving `ZfsExtras` / `BtrfsExtras` over a real
//! `OpenSshRunner` against the VM guest, so the exact command the production
//! code emits runs against the real tool and the real output goes through the
//! real parser.
//!
//! Three groups:
//!
//! 1. **Format agreement** — [`real_zfs_output_parses_through_the_production_parsers`]
//!    and [`real_btrfs_output_parses_through_the_production_parsers`].  A
//!    column-order or field-count difference between Ubuntu 24.04's tooling and
//!    the parsers' assumptions surfaces here as `FsError::Parse`.
//! 2. **Trailing-space round trips** — four tests that create a name genuinely
//!    ending in a space and assert it survives enumeration byte-for-byte.  Seven
//!    parse sites were fixed because `line.trim()` ate exactly that space, and in
//!    one case that made retention destroy a *different, existing* snapshot.
//!    The hazard was never confined to the parsers, though: the **transport**
//!    trimmed too.  `classify_output` in `hlctrl-core/src/ssh.rs` ran
//!    `.trim_end()` over every remote command's stdout and stderr, cutting
//!    trailing whitespace off the final line before any parser was reached — so
//!    a clean parser could not save a value whose significant byte was the last
//!    one in the output.  It now strips exactly one trailing line ending.  That
//!    is why the failures these tests found were specifically the *last-field,
//!    last-row* cases; the same name sitting anywhere but the end of stdout came
//!    through fine.
//!    Those fixes are asserted today only against literals; these assert them
//!    against names a real filesystem actually holds.  If the filesystem refuses
//!    such a name, the test reports that and stops — "the hazard is unreachable
//!    in practice" is itself a result worth recording.
//! 3. **`zfs destroy -n` shape** — [`zfs_destroy_dry_run_output_shape`].  The
//!    destroy preflight in `docs/operation-safety-architecture.md` §6 is designed
//!    around parsing this output, and no code has seen it yet.
//!
//! All ZFS work is confined to `testpool/` and all btrfs work to `/testbtrfs/`;
//! the fixtures assert that scope before issuing anything destructive.

use hlctrl_core::fs::btrfs::BtrfsManager;
use hlctrl_core::fs::traits::{BtrfsExtras, ZfsExtras};
use hlctrl_core::fs::zfs::ZfsManager;
use hlctrl_core::fs::zfs_extras::Mountpoint;
use serial_test::serial;

use crate::common::fixtures::{
    BtrfsMount, BtrfsSubvolume, TEST_BTRFS_MOUNT, TEST_POOL, ZfsDataset, ZfsHold, ZfsPool,
    ZfsSnapshot, shell_quote,
};
use crate::common::ssh::{ssh, ssh_check};
use crate::common::vm::{VmNode, require_btrfs_disk, require_zfs_disk, runner, vm_node};

// ---------------------------------------------------------------------------
// Plumbing
// ---------------------------------------------------------------------------

/// A current-thread-free runtime for driving the async `hlctrl-core` API from a
/// synchronous `#[test]`.
///
/// Sync tests, not `#[tokio::test]`, because `#[serial]` and the `#[ignore]`
/// VM gating are what the rest of this suite is built on — see
/// `lifecycle_tests.rs`, which does the same.
fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().expect("tokio runtime")
}

/// A `ZfsManager` wired to the guest over a real `OpenSshRunner`.
///
/// No `DatasetConfig`s and no guard configuration: these tests only ever call
/// read/enumeration methods, and the default `PathGuard` permits reads while
/// refusing every mutating operation — which is the right posture for a test
/// whose mutations all go through the `sudo` fixtures instead.
fn zfs_manager(vm: &'static VmNode) -> ZfsManager {
    ZfsManager::new(
        runner(vm),
        vm.host.clone(),
        vm.user.clone(),
        Vec::new(),
        None,
    )
}

/// A `BtrfsManager` wired to the guest over a real `OpenSshRunner`.
fn btrfs_manager(vm: &'static VmNode) -> BtrfsManager {
    BtrfsManager::new(
        runner(vm),
        vm.host.clone(),
        vm.user.clone(),
        Vec::new(),
        None,
    )
}

/// Print a boxed "the hazard could not be reached" result.
///
/// Used when the filesystem itself refuses a name ending in a space.  That
/// outcome is not a test failure — it means the trailing-space fixes are
/// belt-and-braces on this filesystem rather than load-bearing — but it must be
/// visible in the CI log rather than inferred from a green run.
fn report_unreachable_hazard(subject: &str, refusal: &str) {
    let bar = "=".repeat(72);
    eprintln!(
        "\n{bar}\nMEASURED RESULT: {subject}\n\n\
         The filesystem refused to create the name, so the trailing-space hazard is \
         UNREACHABLE on this guest and the corresponding parse-site fixes are \
         belt-and-braces rather than load-bearing.  Record this in \
         docs/filesystem-privileges.md / the parse-site comments rather than deleting \
         the fixes: another filesystem, kernel, or `zfs`/`btrfs-progs` version may \
         accept it.\n\n\
         Read the refusal carefully.  The name tests create the SPACE-FREE twin first, \
         so an \"already exists\" refusal does not mean the name was rejected — it \
         means the tool NORMALISED the trailing space away and resolved to the twin, \
         which is the same silent substitution the parse-site fixes guard against, just \
         happening one layer lower.  Report that as a distinct finding.\n\n\
         refusal: {refusal}\n{bar}\n"
    );
}

/// The guest's tooling versions, for the CI log.
///
/// A format finding is only actionable if the version that produced it is
/// recorded next to it.
fn log_tool_versions(vm: &VmNode) {
    let zfs = ssh(vm, "zfs --version 2>&1 | head -2");
    let btrfs = ssh(vm, "btrfs --version 2>&1 | head -1");
    let kernel = ssh(vm, "uname -r");
    eprintln!(
        "\nguest tooling:\n  kernel: {}\n  zfs:    {}\n  btrfs:  {}\n",
        kernel.stdout.trim(),
        zfs.stdout.trim().replace('\n', " / "),
        btrfs.stdout.trim()
    );
}

/// Render captured output so a trailing space cannot be lost in the reading.
///
/// The two trailing-space round-trip tests below can fail in a way that a
/// parsed result alone cannot explain — `parsed paths: ["deploy-1",
/// "deploy-1"]` says the space is gone, not *where* it went.  A bare
/// `eprintln!` of the raw output does not settle it either: a terminal, a log
/// viewer and every CI renderer swallow a space before a newline.
///
/// So each line is printed three ways — Rust debug escaping (`"deploy-1 "` is
/// visibly distinct from `"deploy-1"`), the line's byte length, and the hex of
/// its final bytes.  A trailing `0x20` is then unmissable in a CI log.
fn escaped(label: &str, text: &str) -> String {
    if text.is_empty() {
        return format!("    {label}: <empty>");
    }
    let mut out = format!("    {label} ({} bytes total):", text.len());
    for line in text.lines() {
        let tail: Vec<String> = line
            .as_bytes()
            .iter()
            .rev()
            .take(6)
            .rev()
            .map(|b| format!("{b:02x}"))
            .collect();
        out.push_str(&format!(
            "\n      {line:?}  len={}  last bytes: [{}]",
            line.len(),
            tail.join(" ")
        ));
    }
    out
}

/// Run one command over raw SSH and render its exit status, stdout and stderr
/// with [`escaped`].
///
/// Deliberately raw SSH rather than the `hlctrl-core` managers: the point is to
/// see the bytes *before* any parser touches them, so that a red run can say
/// whether the filesystem or the parser dropped a character.
fn byte_probe(vm: &VmNode, label: &str, cmd: &str) -> String {
    let out = ssh(vm, cmd);
    format!(
        "  [{label}]\n    $ {cmd}\n    exit: {}\n{}\n{}",
        out.status,
        escaped("stdout", &out.stdout),
        escaped("stderr", &out.stderr)
    )
}

// ---------------------------------------------------------------------------
// 1. Format agreement
// ---------------------------------------------------------------------------

/// Every ZFS enumeration the production code emits parses against real output.
///
/// This covers `zpool list -Hp`, `zfs list -Hp` (filesystem and snapshot
/// forms), `zfs get -Hp`, `zfs holds -H`, and the `-o name,mountpoint`
/// resolution listing.  A wrong column order, a renamed property, or a
/// humanised value where `-p` was expected all fail loudly as
/// `FsError::Parse` — which is the entire point: the unit tests can only ever
/// confirm the parsers agree with the literals someone typed next to them.
#[test]
#[ignore]
#[serial(zfs)]
fn real_zfs_output_parses_through_the_production_parsers() {
    let vm = vm_node();
    require_zfs_disk(vm);
    log_tool_versions(vm);

    let pool = ZfsPool::new(vm, TEST_POOL);
    let dataset_name = format!("{}/parsecheck", pool.name);
    let dataset = ZfsDataset::new(vm, &dataset_name, &[("compression", "lz4")]);
    let snapshot_name = format!("{}@parsecheck", dataset.name);
    let _snapshot = ZfsSnapshot::new(vm, &snapshot_name);
    let hold = ZfsHold::try_new(vm, "hlctrl-test", &snapshot_name);

    let zfs = zfs_manager(vm);
    rt().block_on(async {
        // --- zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation
        let pools = zfs
            .list_pools()
            .await
            .unwrap_or_else(|e| panic!("list_pools failed against real `zpool list`: {e}"));
        let entry = pools
            .entries
            .iter()
            .find(|p| p.name == pool.name)
            .unwrap_or_else(|| {
                panic!(
                    "`{}` missing from parsed `zpool list` output: {:?}",
                    pool.name, pools
                )
            });
        assert!(
            entry.size > 0,
            "parsed pool size is 0 — the `size` column is not where the parser expects: {entry:?}"
        );
        assert!(
            entry.alloc + entry.free > 0,
            "parsed alloc/free are both 0 — column order suspect: {entry:?}"
        );
        assert_eq!(
            entry.health, "ONLINE",
            "the `health` column did not land where the parser expects: {entry:?}"
        );
        assert!(
            entry.capacity.is_some(),
            "`capacity` parsed as not-applicable for a healthy pool — with `-p` it should be \
             a bare integer percentage: {entry:?}"
        );

        // --- zfs list -Hp -t filesystem -d 1 -o name,used,avail,refer,usedsnap,mountpoint,mounted
        let datasets = zfs
            .list_datasets(&pool.name, 1)
            .await
            .unwrap_or_else(|e| panic!("list_datasets failed against real `zfs list`: {e}"));
        let child = datasets
            .entries
            .iter()
            .find(|d| d.name == dataset.name)
            .unwrap_or_else(|| {
                panic!(
                    "`{}` missing from parsed `zfs list` output: {:?}",
                    dataset.name, datasets
                )
            });
        assert_eq!(
            child.mountpoint,
            Mountpoint::Path(format!("/{}", dataset.name)),
            "the `mountpoint` column did not land where the parser expects: {child:?}"
        );
        assert!(
            child.mounted,
            "a freshly created dataset parsed as not mounted — the `mounted` column is \
             expected last and to read `yes`: {child:?}"
        );
        assert!(
            child.avail.is_some(),
            "`avail` parsed as not-applicable for a filesystem: {child:?}"
        );

        // --- zfs list -Hp -t snapshot -o name,used,refer,creation -s creation
        let snapshots = zfs
            .list_snapshots(&dataset.name)
            .await
            .unwrap_or_else(|e| panic!("list_snapshots failed against real `zfs list`: {e}"));
        let snap = snapshots
            .entries
            .iter()
            .find(|s| s.name == snapshot_name)
            .unwrap_or_else(|| {
                panic!("`{snapshot_name}` missing from parsed snapshot list: {snapshots:?}")
            });
        assert!(
            snap.creation > 1_600_000_000,
            "`creation` did not parse as a plausible epoch second — with `-p` it must be a \
             bare integer, not a formatted date: {snap:?}"
        );

        // --- zfs get -Hp -o property,value
        let props = zfs
            .get_properties(&dataset.name, &["mountpoint", "compression", "creation"])
            .await
            .unwrap_or_else(|e| panic!("get_properties failed against real `zfs get`: {e}"));
        let expected_mountpoint = format!("/{}", dataset.name);
        assert_eq!(
            props.get("mountpoint").map(String::as_str),
            Some(expected_mountpoint.as_str()),
            "`zfs get -Hp -o property,value` did not yield the expected property/value \
             column order: {props:?}"
        );
        assert_eq!(
            props.get("compression").map(String::as_str),
            Some("lz4"),
            "property set at creation did not read back: {props:?}"
        );

        // --- zfs holds -H  (tag is field 1, not field 0)
        match &hold {
            Ok(_) => {
                let holds = zfs
                    .list_holds(&snapshot_name)
                    .await
                    .unwrap_or_else(|e| panic!("list_holds failed against real `zfs holds`: {e}"));
                assert_eq!(
                    holds.len(),
                    1,
                    "expected exactly the one hold this test placed: {holds:?}"
                );
                assert_eq!(
                    holds[0].tag, "hlctrl-test",
                    "`zfs holds -H` tag did not land in field 1 — the parser takes \
                     fields[1] as the tag and fields[2] as the timestamp: {holds:?}"
                );
                assert!(
                    !holds[0].timestamp.is_empty(),
                    "`zfs holds -H` timestamp column (field 2) was empty: {holds:?}"
                );
            }
            Err(e) => {
                // `zfs hold` needs elevation; if the fixture could not place
                // one, say so rather than asserting on an empty list.
                eprintln!(
                    "\nNOTE: could not place a `zfs hold` on the guest, so the \
                     `zfs holds -H` column assertions were skipped: {e}\n"
                );
                let holds = zfs
                    .list_holds(&snapshot_name)
                    .await
                    .unwrap_or_else(|e| panic!("list_holds failed against real `zfs holds`: {e}"));
                assert!(
                    holds.is_empty(),
                    "no hold was placed but `zfs holds` parsed some: {holds:?}"
                );
            }
        }

        // --- zfs list -Hp -o name,mountpoint  (mountpoint is the LAST field)
        let resolved = zfs
            .resolve_volume_for_path(&format!("/{}", dataset.name))
            .await
            .unwrap_or_else(|e| panic!("resolve_volume_for_path failed: {e}"));
        assert_eq!(
            resolved.volume.as_deref(),
            Some(dataset.name.as_str()),
            "longest-mountpoint-prefix resolution did not find the dataset that owns its \
             own mountpoint: {resolved:?}"
        );
    });
}

/// Every btrfs enumeration the production code emits parses against real output.
///
/// These run with `sudo`, exactly as `BtrfsExtras` emits them, so this test is
/// independent of the open privilege question in `fs_privileges.rs`.
#[test]
#[ignore]
#[serial(btrfs)]
fn real_btrfs_output_parses_through_the_production_parsers() {
    let vm = vm_node();
    require_btrfs_disk(vm);
    log_tool_versions(vm);

    let mount = BtrfsMount::new(vm, TEST_BTRFS_MOUNT);
    let subvol_path = format!("{}/deployments", mount.path);
    let subvolume = BtrfsSubvolume::new(vm, &subvol_path);

    let btrfs = btrfs_manager(vm);
    rt().block_on(async {
        // --- btrfs filesystem show --raw
        let show = btrfs
            .filesystem_show()
            .await
            .unwrap_or_else(|e| panic!("filesystem_show failed against real btrfs: {e}"));
        let fs = show
            .filesystems
            .iter()
            .find(|fs| fs.devices.iter().any(|d| d.path.ends_with("vdc")))
            .unwrap_or_else(|| {
                panic!(
                    "no parsed filesystem lists /dev/vdc among its devices — the `devid N \
                     size S used U path P` row did not parse as expected: {show:?}"
                )
            });
        assert!(
            !fs.uuid.is_empty(),
            "the `Label: ... uuid: ...` header did not yield a UUID: {fs:?}"
        );
        assert_eq!(
            fs.unreadable_device_rows, 0,
            "a `devid` row was seen but could not be read — its token layout differs from \
             what the parser expects: {fs:?}"
        );
        assert_eq!(
            fs.total_devices,
            Some(1),
            "the `Total devices N FS bytes used M` line did not parse: {fs:?}"
        );
        assert!(
            fs.fs_bytes_used.is_some(),
            "`FS bytes used` did not parse — with --raw it must be a bare integer: {fs:?}"
        );
        assert!(
            fs.device_size_total().is_some_and(|s| s > 0),
            "device size total is unknown or zero despite a complete device list: {fs:?}"
        );

        // --- btrfs filesystem usage --raw <mount>  (the `Overall:` block)
        let usage = btrfs
            .filesystem_usage(&mount.path)
            .await
            .unwrap_or_else(|e| panic!("filesystem_usage failed against real btrfs: {e}"))
            .expect("the mount is not guard-denied, so usage must be Some");
        assert!(
            usage.device_size.is_some_and(|s| s > 0),
            "`Device size` did not parse out of the Overall: block — with --raw it must be \
             a bare integer: {usage:?}"
        );
        assert!(
            usage.used.is_some(),
            "`Used` did not parse out of the Overall: block: {usage:?}"
        );
        assert!(
            usage.free_estimated.is_some(),
            "`Free (estimated)` did not parse — the parser matches that exact key: {usage:?}"
        );
        assert!(
            usage.data_ratio.is_some(),
            "`Data ratio` did not parse as a float: {usage:?}"
        );

        // --- btrfs subvolume list -o <mount>
        let subvolumes = btrfs
            .list_subvolumes(&mount.path)
            .await
            .unwrap_or_else(|e| panic!("list_subvolumes failed against real btrfs: {e}"));
        let entry = subvolumes
            .entries
            .iter()
            .find(|e| e.path == "deployments")
            .unwrap_or_else(|| {
                panic!(
                    "`deployments` missing from parsed `btrfs subvolume list -o` output — \
                     the `ID N gen G top level T path P` row did not parse as expected: \
                     {subvolumes:?}"
                )
            });
        assert!(
            entry.id > 0 && entry.generation > 0 && entry.top_level > 0,
            "an ID/gen/top-level token parsed as 0 — token positions are suspect: {entry:?}"
        );
        assert_eq!(
            subvolumes.hidden, 0,
            "the default guard permits reads, so nothing should have been hidden: \
             {subvolumes:?}"
        );

        // --- btrfs subvolume show <path>
        let info = btrfs
            .subvolume_show(&subvolume.path)
            .await
            .unwrap_or_else(|e| panic!("subvolume_show failed against real btrfs: {e}"))
            .expect("the path is not guard-denied, so show must be Some");
        assert_eq!(
            info.name.as_deref(),
            Some("deployments"),
            "the `Name:` key did not parse: {info:?}"
        );
        assert!(
            info.uuid.is_some(),
            "the `UUID:` key did not parse: {info:?}"
        );
        assert!(
            info.subvolume_id.is_some_and(|id| id > 0),
            "the `Subvolume ID:` key did not parse as a positive integer: {info:?}"
        );
        assert!(
            info.generation.is_some(),
            "the `Generation:` key did not parse: {info:?}"
        );
    });
}

// ---------------------------------------------------------------------------
// 2. Trailing-space round trips
// ---------------------------------------------------------------------------

/// A dataset whose name genuinely ends in a space survives `zfs list` parsing.
///
/// OpenZFS's own `valid_char()` admits a space, so such a dataset is a real
/// object that can exist on a real node.  The seven fixed parse sites replaced
/// `line.trim()` with a `\r`-only trim precisely so a name like this is not
/// silently rewritten into a *different* existing name.
///
/// If `zfs create` refuses the name, that is reported and the test stops — see
/// [`report_unreachable_hazard`].
#[test]
#[ignore]
#[serial(zfs)]
fn a_trailing_space_in_a_zfs_dataset_name_survives_enumeration() {
    let vm = vm_node();
    require_zfs_disk(vm);

    let pool = ZfsPool::new(vm, TEST_POOL);
    // `mountpoint=none` keeps the space out of the directory tree: the name is
    // what is under test, not the mount.
    let spaced = format!("{}/trailing ", pool.name);
    let sibling = format!("{}/trailing", pool.name);

    // The trimmed form is created FIRST and deliberately: trimming the spaced
    // name yields exactly this dataset, so a regressed parser does not merely
    // lose a space, it reports an object that is genuinely a different one.
    let _sibling = ZfsDataset::new(vm, &sibling, &[("mountpoint", "none")]);

    let dataset = match ZfsDataset::try_new(vm, &spaced, &[("mountpoint", "none")]) {
        Ok(dataset) => dataset,
        Err(refusal) => {
            report_unreachable_hazard("a ZFS dataset name ending in a space", &refusal);
            return;
        }
    };

    let zfs = zfs_manager(vm);
    rt().block_on(async {
        let datasets = zfs
            .list_datasets(&pool.name, 1)
            .await
            .unwrap_or_else(|e| panic!("list_datasets failed: {e}"));
        let names: Vec<&str> = datasets.entries.iter().map(|d| d.name.as_str()).collect();

        assert!(
            names.contains(&dataset.name.as_str()),
            "the dataset named {:?} did not survive `zfs list` parsing with its trailing \
             space intact.\nparsed names: {names:?}\n\n\
             A parse site that trims the whole line rewrites this name into {sibling:?}, \
             which is a DIFFERENT dataset that also exists here — that substitution is \
             what `hlctrl_core::line`'s contract exists to prevent: the row's last field \
             runs to end-of-line, so its trailing space is part of the name.",
            dataset.name
        );
        assert!(
            names.contains(&sibling.as_str()),
            "the control dataset {sibling:?} is missing, so the assertion above proves \
             nothing: {names:?}"
        );
    });
}

/// A snapshot whose name ends in a space survives `zfs list -t snapshot`.
///
/// This is the retention path's shape: `cleanup` lists snapshots and destroys
/// the oldest beyond the keep count, so a name rewritten by a trim selects a
/// different, existing snapshot for destruction.
#[test]
#[ignore]
#[serial(zfs)]
fn a_trailing_space_in_a_zfs_snapshot_name_survives_enumeration() {
    let vm = vm_node();
    require_zfs_disk(vm);

    let pool = ZfsPool::new(vm, TEST_POOL);
    let dataset_name = format!("{}/snaphost", pool.name);
    let dataset = ZfsDataset::new(vm, &dataset_name, &[]);

    let trimmed = format!("{}@deploy-1", dataset.name);
    let spaced = format!("{}@deploy-1 ", dataset.name);

    // Again the trimmed twin exists, so a regression names a real other object.
    let _trimmed = ZfsSnapshot::new(vm, &trimmed);

    let snapshot = match ZfsSnapshot::try_new(vm, &spaced) {
        Ok(snapshot) => snapshot,
        Err(refusal) => {
            report_unreachable_hazard("a ZFS snapshot name ending in a space", &refusal);
            return;
        }
    };

    let zfs = zfs_manager(vm);
    rt().block_on(async {
        let snapshots = zfs
            .list_snapshots(&dataset.name)
            .await
            .unwrap_or_else(|e| panic!("list_snapshots failed: {e}"));
        let names: Vec<&str> = snapshots.entries.iter().map(|s| s.name.as_str()).collect();

        assert!(
            names.contains(&snapshot.name.as_str()),
            "the snapshot named {:?} did not survive `zfs list -t snapshot` parsing with \
             its trailing space intact.\nparsed names: {names:?}\n\n\
             Trimming rewrites it into {trimmed:?}, a DIFFERENT snapshot that exists here \
             — retention selecting by parsed name would then destroy the wrong one.",
            snapshot.name
        );
        assert!(
            names.contains(&trimmed.as_str()),
            "the control snapshot {trimmed:?} is missing, so the assertion above proves \
             nothing: {names:?}"
        );
    });
}

/// A mountpoint ending in a space survives the parses where it is the **last**
/// field of the row.
///
/// This is the sharpest form of the hazard: in `zfs get -Hp -o property,value`
/// and in `zfs list -Hp -o name,mountpoint` the value runs to end-of-line, so
/// `line.trim()` eats a trailing space that belongs to the path.  A mountpoint
/// silently shortened by one character resolves a path to the wrong dataset.
#[test]
#[ignore]
#[serial(zfs)]
fn a_trailing_space_in_a_zfs_mountpoint_survives_the_last_field_parse() {
    let vm = vm_node();
    require_zfs_disk(vm);

    let pool = ZfsPool::new(vm, TEST_POOL);
    let dataset_name = format!("{}/spacedmount", pool.name);
    let mountpoint = format!("/{}/spaced mount ", pool.name);

    let dataset = ZfsDataset::new(vm, &dataset_name, &[]);

    // Set the mountpoint separately so a refusal is attributable to the
    // mountpoint value rather than to dataset creation.
    let set = ssh(
        vm,
        &format!(
            "sudo zfs set mountpoint={} {}",
            shell_quote(&mountpoint),
            shell_quote(&dataset.name)
        ),
    );
    if set.status != 0 {
        report_unreachable_hazard(
            "a ZFS mountpoint ending in a space",
            &format!("exit {}: {}", set.status, set.stderr.trim()),
        );
        return;
    }

    // ── Evidence, captured before any assertion ──────────────────────────
    //
    // This test has failed with `zfs set mountpoint='/testpool/spaced mount '`
    // succeeding and the value coming back as `/testpool/spaced mount`: the
    // interior space survived, the trailing one did not.  `get_properties` was
    // never the suspect — it strips nothing, and `str::lines()` removes the
    // row's line ending and nothing else.  The cut
    // was one layer lower, in the SSH transport: `classify_output` ran
    // `.trim_end()` over the whole of stdout, so the final line's trailing
    // space was gone before any parser ran.  That is fixed; the transport now
    // strips a single trailing line ending and nothing else.
    //
    // The evidence below is kept because a parsed value alone still cannot
    // distinguish "`zfs set` normalised the property" from "something in our
    // pipeline lost the byte".  So capture both sides:
    //
    //   (a) the raw bytes `zfs get` prints, in the exact invocation the
    //       production parser consumes, plus an `od -c` rendering that cannot
    //       hide a trailing 0x20;
    //   (b) the `zfs list -Hp -o name,mountpoint` row path resolution matches
    //       against;
    //   (c) the directory entry ZFS created for the mountpoint, read with
    //       `find -printf` outside ZFS tooling entirely.
    //
    // Raw output HAS the space, parsed value lacks it  => our pipeline dropped
    //                                                     it — transport first
    //                                                     (`classify_output`),
    //                                                     then the parser.
    // Raw output LACKS it, `zfs set` still exited 0    => ZFS normalised the
    //                                                     property on write.
    let pool_root = format!("/{}", pool.name);
    let evidence = format!(
        "the mountpoint this test asked for: {mountpoint:?}\n\n\
         {}\n\n{}\n\n{}\n\n{}\n\n{}",
        byte_probe(
            vm,
            "zfs get -Hp -o property,value (what the production parser consumes)",
            &format!(
                "zfs get -Hp -o property,value mountpoint {}",
                shell_quote(&dataset.name)
            ),
        ),
        byte_probe(
            vm,
            "zfs get -Hp -o value (the value alone)",
            &format!(
                "zfs get -Hp -o value mountpoint {}",
                shell_quote(&dataset.name)
            ),
        ),
        byte_probe(
            vm,
            "zfs get -Hp -o value | od -c (byte-level, cannot hide a trailing space)",
            &format!(
                "zfs get -Hp -o value mountpoint {} | od -c",
                shell_quote(&dataset.name)
            ),
        ),
        byte_probe(
            vm,
            "zfs list -Hp -o name,mountpoint (what path resolution matches against)",
            &format!(
                "zfs list -Hp -o name,mountpoint {}",
                shell_quote(&dataset.name)
            ),
        ),
        byte_probe(
            vm,
            "find -printf (the directory entry itself, bracketed; no ZFS tooling involved)",
            &format!(
                "sudo find {} -maxdepth 1 -mindepth 1 -printf '[%f]\\n'",
                shell_quote(&pool_root)
            ),
        ),
    );
    eprintln!("\ntrailing-space evidence for the ZFS mountpoint:\n{evidence}\n");

    let zfs = zfs_manager(vm);
    rt().block_on(async {
        // `zfs get -Hp -o property,value` — value is the last field.
        let props = zfs
            .get_properties(&dataset.name, &["mountpoint"])
            .await
            .unwrap_or_else(|e| panic!("get_properties failed: {e}"));
        assert_eq!(
            props.get("mountpoint").map(String::as_str),
            Some(mountpoint.as_str()),
            "`zfs get` lost the mountpoint's trailing space: {props:?}\n\
             The value is the last field of the row and runs to end-of-line, so trimming \
             the line eats a character that belongs to the path.\n\n\
             Compare the parsed value above against the raw bytes below.  If the raw \
             `zfs get` stdout ends in `20` (a space) then the parser dropped it and the \
             bug is in hlctrl-core; if it does not, `zfs set` normalised the property on \
             write and the hazard is unreachable through ZFS properties — record that in \
             docs/filesystem-privileges.md rather than changing the parser.\n\n\
             {evidence}"
        );

        // `zfs list -Hp -o name,mountpoint` — mountpoint is the last field, and
        // this listing is what path resolution matches against.
        let resolved = zfs
            .resolve_volume_for_path(&mountpoint)
            .await
            .unwrap_or_else(|e| panic!("resolve_volume_for_path failed: {e}"));
        assert_eq!(
            resolved.volume.as_deref(),
            Some(dataset.name.as_str()),
            "path resolution did not find the dataset mounted at {mountpoint:?}: \
             {resolved:?}\n\
             A trimmed mountpoint column makes the stored path one character short, so \
             the component-wise prefix match fails — or matches a different dataset.\n\n\
             The `zfs list -Hp -o name,mountpoint` probe below is the exact row this \
             resolution reads; its last bytes say whether the space ever reached the \
             parser.\n\n{evidence}"
        );
    });

    // The mountpoint directory is created outside the dataset's own subtree, so
    // remove it explicitly rather than leaning on `zpool destroy`.
    assert!(
        mountpoint.starts_with(&format!("/{TEST_POOL}/")),
        "refusing to rmdir {mountpoint:?}: outside the test pool's mount tree"
    );
    ssh(
        vm,
        &format!(
            "sudo zfs set mountpoint=none {}",
            shell_quote(&dataset.name)
        ),
    );
    ssh(vm, &format!("sudo rmdir {}", shell_quote(&mountpoint)));
}

/// A btrfs subvolume whose name ends in a space survives `btrfs subvolume list`.
///
/// The subvolume path is the last field of a `subvolume list` row and runs to
/// end-of-line; the same is true of the `" path "` split the retention listing
/// in `crates/hlctrl-core/src/fs/btrfs.rs` uses.  That is the parse site where a
/// trim made snapshot retention name the wrong subvolume for deletion.
#[test]
#[ignore]
#[serial(btrfs)]
fn a_trailing_space_in_a_btrfs_subvolume_path_survives_enumeration() {
    let vm = vm_node();
    require_btrfs_disk(vm);

    let mount = BtrfsMount::new(vm, TEST_BTRFS_MOUNT);
    let trimmed_path = format!("{}/deploy-1", mount.path);
    let spaced_path = format!("{}/deploy-1 ", mount.path);

    // The trimmed twin exists, so a regression selects a real other subvolume.
    let _trimmed = BtrfsSubvolume::new(vm, &trimmed_path);

    let subvolume = match BtrfsSubvolume::try_new(vm, &spaced_path) {
        Ok(subvolume) => subvolume,
        Err(refusal) => {
            report_unreachable_hazard("a btrfs subvolume name ending in a space", &refusal);
            return;
        }
    };

    // ── Evidence, captured before any assertion ──────────────────────────
    //
    // This test has failed with BOTH creates succeeding — no early return via
    // `report_unreachable_hazard` — and `parsed paths: ["deploy-1",
    // "deploy-1"]`.  The parser is not the suspect: `parse_subvolume_list_line`
    // strips nothing — `str::lines()` removes the row's line ending and
    // nothing else — and its unit test
    // `subvolume_list_line_preserves_a_trailing_space_in_the_path` passes.
    //
    // "The space is absent from the row btrfs emitted" does NOT follow from
    // that, and the earlier reading of this failure which assumed it was
    // wrong.  A third cause sat between the two: the SSH transport.
    // `classify_output` ran `.trim_end()` over the whole of stdout, so the
    // trailing space of the *last row* was cut before `list_subvolumes` split
    // the output into lines.  `subvolume list -o` orders by subvolume id, and
    // `deploy-1 ` is created after its trimmed twin, so it is the last row —
    // exactly the position the transport trimmed.  That trim is now gone.
    //
    // The probes below still distinguish the remaining causes:
    //
    //   (a) the raw bytes `btrfs subvolume list -o` printed — run with `sudo`,
    //       because the subvolume ioctls need it (docs/filesystem-privileges.md
    //       §1.1);
    //   (b) what the directory actually holds, read with `find -printf` and
    //       `ls -1b` — no btrfs tooling in the path at all.
    //
    // (a) has the space, (b) has it  => our pipeline dropped it; fix
    //                                   hlctrl-core — check the transport
    //                                   (`classify_output`) as well as the
    //                                   parser, and note whether the row was
    //                                   the last one in stdout.
    // (a) lacks it, (b) has it       => `subvolume list` renders the name
    //                                   without its trailing space; the name on
    //                                   disk is fine and enumeration is lossy.
    // (a) lacks it, (b) lacks it     => `subvolume create` normalised the name;
    //                                   the hazard is unreachable on this
    //                                   btrfs-progs, which is itself a result.
    let evidence = format!(
        "the subvolume this test asked for: {:?} (twin: {trimmed_path:?})\n\n{}\n\n{}\n\n{}",
        subvolume.path,
        byte_probe(
            vm,
            "btrfs subvolume list -o (the rows the production parser consumes)",
            &format!("sudo btrfs subvolume list -o {}", shell_quote(&mount.path)),
        ),
        byte_probe(
            vm,
            "find -printf (directory entries, bracketed; a trailing space sits before `]`)",
            &format!(
                "sudo find {} -maxdepth 1 -mindepth 1 -printf '[%f]\\n'",
                shell_quote(&mount.path)
            ),
        ),
        byte_probe(
            vm,
            "ls -1b (same entries, with whitespace backslash-escaped by ls itself)",
            &format!("sudo ls -1b {}", shell_quote(&mount.path)),
        ),
    );
    eprintln!("\ntrailing-space evidence for the btrfs subvolume:\n{evidence}\n");

    let btrfs = btrfs_manager(vm);
    rt().block_on(async {
        let subvolumes = btrfs
            .list_subvolumes(&mount.path)
            .await
            .unwrap_or_else(|e| panic!("list_subvolumes failed: {e}"));
        let paths: Vec<&str> = subvolumes.entries.iter().map(|e| e.path.as_str()).collect();

        assert!(
            paths.contains(&"deploy-1 "),
            "the subvolume created at {:?} did not survive `btrfs subvolume list -o` \
             parsing with its trailing space intact.\nparsed paths: {paths:?}\n\n\
             The path is the last field of the row and runs to end-of-line; trimming it \
             yields `deploy-1`, which is a DIFFERENT subvolume that exists here.  The \
             same split feeds snapshot retention, where the substitution deletes the \
             wrong subvolume.\n\n\
             Read the evidence below before concluding anything.  Compare the last bytes \
             of the `subvolume list` row against the bracketed `find -printf` entry: if \
             the raw row ends in `20` the parser dropped the space, if the row lacks it \
             but the directory entry has it then `btrfs subvolume list` renders it away, \
             and if neither has it then `btrfs subvolume create` normalised the name and \
             the hazard is unreachable on this btrfs-progs.\n\n{evidence}",
            subvolume.path
        );
        assert!(
            paths.contains(&"deploy-1"),
            "the control subvolume `deploy-1` is missing, so the assertion above proves \
             nothing: {paths:?}\n\n{evidence}"
        );
        assert_eq!(
            subvolumes.hidden, 0,
            "the default guard permits reads; nothing should have been hidden: \
             {subvolumes:?}"
        );
    });
}

// ---------------------------------------------------------------------------
// 3. `zfs destroy -n` output shape
// ---------------------------------------------------------------------------

/// What `zfs destroy -n` actually prints, and that it really is a dry run.
///
/// The destroy preflight (`docs/operation-safety-architecture.md` §6) is
/// specified to return "a `zfs destroy -n` dry-run" among the facts the
/// operator approves against, and its `PlanHash` is computed over that resolved
/// plan.  No code has yet seen real output, so this test pins the three
/// properties such a parser depends on:
///
/// 1. `-nv` exits 0 and names the target in its output;
/// 2. the target still exists afterwards — `-n` must not destroy anything;
/// 3. a nonexistent target exits non-zero, so "would succeed" and "no such
///    dataset" are distinguishable without parsing prose.
///
/// Two further observations are **printed, not asserted**, because no document
/// yet states an expectation for them: which stream carries the text, and
/// whether an unprivileged user can run the dry run at all.  The second matters
/// — preflight is specified as read-only and ungated — and whatever this run
/// reports should be written into `docs/filesystem-privileges.md` as a measured
/// fact before the preflight is built.
#[test]
#[ignore]
#[serial(zfs)]
fn zfs_destroy_dry_run_output_shape() {
    let vm = vm_node();
    require_zfs_disk(vm);
    log_tool_versions(vm);

    let pool = ZfsPool::new(vm, TEST_POOL);
    let dataset_name = format!("{}/destroyprobe", pool.name);
    let dataset = ZfsDataset::new(vm, &dataset_name, &[]);
    let snapshot_name = format!("{}@dryrun", dataset.name);

    // Give the snapshot something to hold so any "would reclaim" line is
    // non-trivial: write, snapshot, then delete.
    ssh_check(
        vm,
        &format!("sudo dd if=/dev/urandom of=/{dataset_name}/filler bs=1M count=4 status=none"),
    );
    let _snapshot = ZfsSnapshot::new(vm, &snapshot_name);
    ssh_check(vm, &format!("sudo rm -f /{dataset_name}/filler"));

    let quoted_snapshot = shell_quote(&snapshot_name);
    let quoted_dataset = shell_quote(&dataset.name);

    let verbose = ssh(vm, &format!("sudo zfs destroy -nv {quoted_snapshot}"));
    let quiet = ssh(vm, &format!("sudo zfs destroy -n {quoted_snapshot}"));
    let recursive = ssh(vm, &format!("sudo zfs destroy -nvr {quoted_dataset}"));
    let missing = ssh(
        vm,
        &format!(
            "sudo zfs destroy -nv {}",
            shell_quote(&format!("{}/no-such-dataset", pool.name))
        ),
    );
    let unprivileged = ssh(vm, &format!("zfs destroy -nv {quoted_snapshot}"));

    let render = |label: &str, out: &crate::common::ssh::SshOutput| {
        format!(
            "--- {label}\n  rc: {}\n  stdout: {:?}\n  stderr: {:?}",
            out.status,
            out.stdout.trim_end(),
            out.stderr.trim_end()
        )
    };
    let observations = format!(
        "{}\n{}\n{}\n{}\n{}",
        render("sudo zfs destroy -nv <snapshot>", &verbose),
        render("sudo zfs destroy -n  <snapshot>", &quiet),
        render("sudo zfs destroy -nvr <dataset>", &recursive),
        render("sudo zfs destroy -nv <missing>", &missing),
        render("     zfs destroy -nv <snapshot>  (no sudo)", &unprivileged),
    );
    eprintln!("\n`zfs destroy -n` observed output shape:\n{observations}\n");

    let verbose_all = format!("{}{}", verbose.stdout, verbose.stderr);
    assert!(
        verbose.status == 0,
        "`zfs destroy -nv` on an existing snapshot exited {}; the preflight treats a \
         non-zero dry run as \"this destroy would fail\", so this changes what the gate \
         reports.\n\n{observations}",
        verbose.status
    );
    assert!(
        verbose_all.contains(&snapshot_name),
        "`zfs destroy -nv` output does not name the target snapshot, so a preflight \
         cannot confirm the dry run described the object it resolved.\n\n{observations}"
    );
    assert!(
        verbose_all.contains("would destroy"),
        "`zfs destroy -nv` output does not contain the expected `would destroy` phrasing. \
         Whatever it printed above is what the preflight parser must be written against — \
         update docs/operation-safety-architecture.md §6 and this assertion together.\n\n\
         {observations}"
    );
    assert!(
        !verbose.stdout.trim().is_empty(),
        "`zfs destroy -nv` wrote nothing to stdout; its text went to stderr instead. The \
         preflight must then capture stderr, which is a design detail worth recording \
         rather than discovering at runtime.\n\n{observations}"
    );

    let recursive_all = format!("{}{}", recursive.stdout, recursive.stderr);
    assert!(
        recursive.status == 0 && recursive_all.contains(&dataset.name),
        "`zfs destroy -nvr <dataset>` did not report on the dataset it was given — the \
         recursive form is what a dataset-level destroy preflight would use.\n\n\
         {observations}"
    );
    assert!(
        recursive_all.contains(&snapshot_name),
        "`zfs destroy -nvr <dataset>` did not enumerate the child snapshot it would also \
         destroy; the preflight's blast-radius report depends on that enumeration.\n\n\
         {observations}"
    );

    assert!(
        missing.status != 0,
        "`zfs destroy -nv` on a nonexistent dataset exited 0 — the preflight could then \
         not tell \"would succeed\" from \"no such dataset\" by exit status.\n\n\
         {observations}"
    );

    // The whole point of `-n`: nothing was destroyed.
    let survivors = ssh_check(
        vm,
        &format!("sudo zfs list -H -o name -t all -r {quoted_dataset}"),
    );
    assert!(
        survivors.stdout.contains(&dataset.name),
        "the dataset did not survive the dry runs: {:?}",
        survivors.stdout
    );
    assert!(
        survivors.stdout.contains(&snapshot_name),
        "the snapshot did not survive the dry runs — `-n` destroyed something: {:?}",
        survivors.stdout
    );
}
