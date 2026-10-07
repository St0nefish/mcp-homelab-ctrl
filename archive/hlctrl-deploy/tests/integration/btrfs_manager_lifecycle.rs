//! The production `BtrfsManager` snapshot lifecycle, driven end to end
//! against a real btrfs filesystem.
//!
//! `btrfs.rs` (this suite's other btrfs module) proves the underlying shell
//! operations work by issuing them directly over raw SSH — that measures
//! btrfs-progs itself, not this crate's code. `fs_real_output.rs` measures
//! this crate's *read-only* enumeration (`filesystem_show`,
//! `filesystem_usage`, `list_subvolumes`, `subvolume_show`) against real
//! output. Neither exercises `BtrfsManager::prepare`, `::snapshot`,
//! `::cleanup`, `::list_snapshots_for_prefix`, or the rollback swap
//! (`rollback_one`) — every assertion about those methods anywhere in the
//! workspace today is a `MockSshRunner` unit test in
//! `crates/hlctrl-core/src/fs/btrfs.rs` fed inline string literals. This file
//! drives the real methods over a real `OpenSshRunner` against the VM guest,
//! so the exact commands the manager builds run against real `btrfs-progs`
//! and the exact output it reads back is real.
//!
//! ## What is, and is not, asserted about snapshot naming
//!
//! `docs/operation-safety-architecture.md` §9.3 documents a
//! `pre-<slug>-<YYYYmmdd-HHMMSS>` naming contract that `fs-dredge`'s
//! allow-list is anchored to. §11 of that same document records **prefix
//! unification as an open, unimplemented decision**: the prefix a real
//! snapshot gets is caller-supplied
//! (`SnapshotRetentionConfig::prefix` defaults to `"deploy"`, not `"pre"` —
//! `crates/hlctrl-core/src/fs/spec.rs`), and §12 records "no `dredge:ttl`
//! reaper" as not implemented at all. Asserting a fixed `pre-` prefix here
//! would encode that open decision as though it were already resolved, which
//! is exactly the kind of guess this task was told not to write into a test.
//! [`real_btrfs_manager_prepare_snapshot_list_cleanup_lifecycle`] therefore
//! measures and prints the *shape* the code actually emits — including
//! whether its timestamp is dash-separated the way §9.3's prose describes,
//! or `T`-separated the way `Utc::now().format("%Y%m%dT%H%M%S")` in
//! `crates/hlctrl-core/src/fs/btrfs.rs` actually emits — without asserting a
//! verdict on the mismatch either way.
//!
//! ## Backend asymmetry: no `NotSupported` stub exists for this to test
//!
//! btrfs's missing user-properties/holds surface does not degrade through
//! `FsError::NotSupported` at runtime. `crates/hlctrl-core/src/fs/traits.rs`
//! and `.../fs/btrfs.rs` (the `BtrfsExtras` doc comment, just above `impl
//! BtrfsExtras for BtrfsManager`) say so explicitly: `BtrfsExtras` simply
//! never declares `get_properties` or `list_holds` — "there is no stub
//! method that would just return `NotSupported`". There is therefore no
//! error path to measure at the VM. What *is* checkable against a live
//! instance is the trait-narrowing contract those absent methods rely on:
//! [`real_btrfs_manager_narrows_to_btrfs_extras_and_not_zfs_extras`] wires a
//! real `BtrfsManager` to the guest and checks `as_zfs()` is `None` and
//! `as_btrfs()` is `Some` — the same fact `fs::traits`'s own unit tests pin
//! against a `MockSshRunner`, reproduced here so the claim does not rest on
//! the mock alone.

use hlctrl_core::fs::btrfs::BtrfsManager;
use hlctrl_core::fs::guard::{Namespace, PathGuard};
use hlctrl_core::fs::spec::{SnapshotRetentionConfig, SubvolumeConfig};
use hlctrl_core::fs::traits::{BtrfsExtras, FsBase, StorageManager};
use serial_test::serial;

use crate::common::fixtures::{BtrfsMount, TEST_BTRFS_MOUNT};
use crate::common::ssh::ssh_check;
use crate::common::vm::{VmNode, require_btrfs_disk, runner, vm_node};

/// A current-thread-free runtime for driving the async `hlctrl-core` API from
/// a synchronous `#[test]` — see `fs_real_output.rs`'s identical helper.
fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().expect("tokio runtime")
}

/// A `BtrfsManager` for one real subvolume at `path`, permitted to mutate
/// exactly that subtree and nothing else.
///
/// `BtrfsManager::new`'s default guard permits reads and refuses every
/// mutation, which is right for `fs_real_output.rs`'s enumeration-only
/// managers but wrong here: `prepare`, `snapshot`, `cleanup` and `rollback`
/// all evaluate `Operation::Mutate`/`Operation::Snapshot`/`Operation::Destroy`
/// against the subvolume, so this manager needs an explicit allow.
fn lifecycle_manager(vm: &'static VmNode, path: &str, prefix: &str, keep: u32) -> BtrfsManager {
    let guard = PathGuard::builder()
        .allow_literal(Namespace::Path, path)
        .unwrap_or_else(|e| panic!("guard could not admit {path:?}: {e}"))
        .build();

    BtrfsManager::new(
        runner(vm),
        vm.host.clone(),
        vm.user.clone(),
        vec![SubvolumeConfig {
            path: path.to_string(),
            owner: "deployer".to_string(),
            group: "deployer".to_string(),
        }],
        Some(SnapshotRetentionConfig {
            keep,
            prefix: prefix.to_string(),
        }),
    )
    .with_guard(guard)
}

/// Render a raw `.snapshots` listing so a claim about what the manager parsed
/// can be checked against what btrfs actually printed.
fn raw_snapshot_listing(vm: &VmNode, subvol_path: &str) -> String {
    let out = ssh_check(
        vm,
        &format!("sudo btrfs subvolume list -o {subvol_path}/.snapshots 2>&1"),
    );
    format!(
        "$ sudo btrfs subvolume list -o {subvol_path}/.snapshots\n{}",
        out.stdout
    )
}

// ---------------------------------------------------------------------------
// prepare / snapshot / list / cleanup, through the production manager
// ---------------------------------------------------------------------------

/// `BtrfsManager::prepare`, `::snapshot`, `::list_snapshots_for_prefix` and
/// `::cleanup` driven end to end against a real subvolume.
///
/// This is the first time any of these methods has run against real
/// `btrfs-progs` rather than a `MockSshRunner`.
#[test]
#[ignore]
#[serial(btrfs)]
fn real_btrfs_manager_prepare_snapshot_list_cleanup_lifecycle() {
    let vm = vm_node();
    require_btrfs_disk(vm);

    let mount = BtrfsMount::new(vm, TEST_BTRFS_MOUNT);
    let subvol_path = format!("{}/manager-lifecycle", mount.path);

    let btrfs = lifecycle_manager(vm, &subvol_path, "deploy", 1);

    rt().block_on(async {
        // --- prepare(): production subvolume creation, not a raw-SSH fixture ---
        btrfs
            .prepare()
            .await
            .unwrap_or_else(|e| panic!("prepare() failed against real btrfs: {e}"));

        let exists = ssh_check(vm, &format!("sudo btrfs subvolume show {subvol_path}"));
        assert_eq!(
            exists.status, 0,
            "prepare() claimed success but `btrfs subvolume show` disagrees: {}",
            exists.stderr
        );
        let snapshots_dir = ssh_check(vm, &format!("stat -c %F {subvol_path}/.snapshots"));
        assert!(
            snapshots_dir.stdout.contains("directory"),
            "prepare() did not create {subvol_path}/.snapshots: exit {} stdout {:?} stderr {:?}",
            snapshots_dir.status,
            snapshots_dir.stdout,
            snapshots_dir.stderr
        );

        // prepare() must also be idempotent against a subvolume it just created.
        btrfs.prepare().await.unwrap_or_else(|e| {
            panic!("second prepare() call against an existing subvolume failed: {e}")
        });

        // --- snapshot(): three real snapshots, distinguished by file content ---
        ssh_check(vm, &format!("echo v1 > {subvol_path}/marker"));
        let ids_1 = btrfs
            .snapshot("deploy", "b1")
            .await
            .unwrap_or_else(|e| panic!("snapshot(\"deploy\", \"b1\") failed: {e}"));
        ssh_check(vm, &format!("echo v2 > {subvol_path}/marker"));
        let ids_2 = btrfs
            .snapshot("deploy", "b2")
            .await
            .unwrap_or_else(|e| panic!("snapshot(\"deploy\", \"b2\") failed: {e}"));
        ssh_check(vm, &format!("echo v3 > {subvol_path}/marker"));
        let ids_3 = btrfs
            .snapshot("deploy", "b3")
            .await
            .unwrap_or_else(|e| panic!("snapshot(\"deploy\", \"b3\") failed: {e}"));

        for (label, ids) in [("b1", &ids_1), ("b2", &ids_2), ("b3", &ids_3)] {
            assert_eq!(
                ids.len(),
                1,
                "snapshot(\"deploy\", {label:?}) should snapshot exactly the one \
                 configured subvolume: {ids:?}"
            );
        }

        // MEASURED, printed rather than pass/failed either way: the naming
        // shape a real snapshot actually gets, and how it compares to §9.3's
        // documented (and, per §11, not-yet-implemented) dredge contract.
        // See this file's module doc.
        let emitted_name = ids_1[0].name().to_string();
        let trailing_stamp = emitted_name.rsplit('-').next().unwrap_or("");
        eprintln!(
            "\nreal btrfs snapshot name: {emitted_name:?}\n\
             trailing timestamp token: {trailing_stamp:?}  \
             (dash-separated date/time, as §9.3's prose describes: {})\n\
             raw listing after all three snapshots:\n{}\n",
            trailing_stamp.contains('-') && !trailing_stamp.contains('T'),
            raw_snapshot_listing(vm, &subvol_path)
        );
        assert!(
            emitted_name.starts_with("deploy-b1-"),
            "unexpected snapshot name shape from real BtrfsManager::snapshot(): \
             {emitted_name:?}"
        );

        // --- list_snapshots_for_prefix(): read the production parser's own output back ---
        let listed = btrfs
            .list_snapshots_for_prefix("deploy")
            .await
            .unwrap_or_else(|e| panic!("list_snapshots_for_prefix failed: {e}"));
        assert_eq!(
            listed.len(),
            3,
            "expected all three real snapshots back from list_snapshots_for_prefix: \
             {listed:?}\n\n{}",
            raw_snapshot_listing(vm, &subvol_path)
        );
        let listed_names: Vec<String> = listed.iter().map(|id| id.name().to_string()).collect();
        for label in ["b1", "b2", "b3"] {
            assert!(
                listed_names
                    .iter()
                    .any(|n| n.contains(&format!("-{label}-"))),
                "snapshot for build {label:?} missing from list_snapshots_for_prefix: \
                 {listed_names:?}"
            );
        }

        // --- cleanup(): keep=1, so exactly 2 of the 3 real snapshots must go ---
        let deleted = btrfs
            .cleanup("deploy", 1)
            .await
            .unwrap_or_else(|e| panic!("cleanup(\"deploy\", 1) failed: {e}"));
        assert_eq!(
            deleted,
            2,
            "cleanup(\"deploy\", keep=1) should delete exactly 2 of the 3 real \
             snapshots it just measured: {}",
            raw_snapshot_listing(vm, &subvol_path)
        );

        let remaining = btrfs
            .list_snapshots_for_prefix("deploy")
            .await
            .unwrap_or_else(|e| panic!("list_snapshots_for_prefix after cleanup failed: {e}"));
        assert_eq!(
            remaining.len(),
            1,
            "exactly one real snapshot should survive cleanup(keep=1): {remaining:?}\n\n{}",
            raw_snapshot_listing(vm, &subvol_path)
        );
        assert!(
            remaining[0].name().contains("-b3-"),
            "cleanup should have kept the newest real snapshot (b3); kept instead: {:?}",
            remaining[0].name()
        );
    });
}

// ---------------------------------------------------------------------------
// rollback: the safety-critical three-step swap, against real data
// ---------------------------------------------------------------------------

/// `BtrfsManager::rollback`'s three-step swap
/// (`btrfs subvolume snapshot` → `mv live .old` → `mv staging live`) restores
/// file content on a real subvolume, and its step 4 cleans up the `.old`
/// artifact.
///
/// `rollback_one`'s own doc comment calls this sequence "safety-critical" and
/// preserved "byte for byte" from the legacy deployer, but every existing
/// test of it — `btrfs.rs`'s `test_rollback_restores_data` and
/// `crates/hlctrl-core/src/fs/btrfs.rs`'s unit tests — either drives the swap
/// with raw shell commands standing in for the production code, or drives the
/// production code against a `MockSshRunner`. Neither has run the real
/// `BtrfsManager::rollback` against a real filesystem before this test.
#[test]
#[ignore]
#[serial(btrfs)]
fn real_btrfs_manager_rollback_restores_data_and_cleans_up_the_old_artifact() {
    let vm = vm_node();
    require_btrfs_disk(vm);

    let mount = BtrfsMount::new(vm, TEST_BTRFS_MOUNT);
    let subvol_path = format!("{}/manager-rollback", mount.path);

    let btrfs = lifecycle_manager(vm, &subvol_path, "deploy", 5);

    rt().block_on(async {
        btrfs
            .prepare()
            .await
            .unwrap_or_else(|e| panic!("prepare() failed: {e}"));

        ssh_check(vm, &format!("echo original > {subvol_path}/marker"));
        let ids = btrfs
            .snapshot("deploy", "before")
            .await
            .unwrap_or_else(|e| panic!("snapshot() failed: {e}"));
        assert_eq!(ids.len(), 1, "expected exactly one snapshot: {ids:?}");

        ssh_check(vm, &format!("echo modified > {subvol_path}/marker"));
        let modified = ssh_check(vm, &format!("cat {subvol_path}/marker"));
        assert_eq!(
            modified.stdout.trim(),
            "modified",
            "setup failed: marker was not actually modified before rollback"
        );

        btrfs
            .rollback(&ids)
            .await
            .unwrap_or_else(|e| panic!("rollback() failed against real btrfs: {e}"));

        let restored = ssh_check(vm, &format!("cat {subvol_path}/marker"));
        assert_eq!(
            restored.stdout.trim(),
            "original",
            "rollback() reported success but the file was not actually restored"
        );

        // Step 4 of rollback_one is BEST-EFFORT cleanup of `{subvol}.old` — a
        // failure there is only warned, never returned from rollback(), so
        // this is checked as its own reported fact rather than folded into
        // the assertion above.
        let old_path = format!("{subvol_path}.old");
        let old_gone = ssh_check(vm, &format!("test -e {old_path}; echo $?"));
        eprintln!(
            "\npost-rollback `.old` artifact at {old_path:?}: {}\n",
            if old_gone.stdout.trim() == "1" {
                "cleaned up, as rollback_one's step 4 promises"
            } else {
                "STILL PRESENT — step 4's best-effort cleanup did not run or failed; \
                 rollback() still returned Ok(()) because step 4 is deliberately \
                 non-fatal"
            }
        );
        assert_eq!(
            old_gone.stdout.trim(),
            "1",
            "rollback_one's step-4 cleanup of {old_path} did not run: the artifact is \
             still present. This is the FIRST real-filesystem measurement of that \
             cleanup step — if this fails, either fix the cleanup or record in \
             docs/operation-safety-architecture.md that `.old` survival after a \
             successful rollback is expected."
        );
    });
}

// ---------------------------------------------------------------------------
// Backend asymmetry: trait narrowing on a live-wired manager
// ---------------------------------------------------------------------------

/// A real, guest-wired `BtrfsManager` narrows to `BtrfsExtras` and not to
/// `ZfsExtras`.
///
/// See this file's module doc for why this — not a `FsError::NotSupported`
/// probe — is the honest test of the "btrfs has no user properties, no
/// holds" asymmetry: the trait family encodes the gap as an absent method,
/// not a runtime error, so there is no error path to measure. What *is* real
/// to check is that a live instance (not just the `MockSshRunner` fixtures in
/// `fs/traits.rs`'s own unit tests) narrows the way the `FsBase` impl for
/// `BtrfsManager` says it does.
#[test]
#[ignore]
#[serial(btrfs)]
fn real_btrfs_manager_narrows_to_btrfs_extras_and_not_zfs_extras() {
    let vm = vm_node();
    require_btrfs_disk(vm);

    let _mount = BtrfsMount::new(vm, TEST_BTRFS_MOUNT);
    let btrfs = BtrfsManager::new(
        runner(vm),
        vm.host.clone(),
        vm.user.clone(),
        Vec::new(),
        None,
    );

    // Prove the instance is really wired to the guest, not just a value that
    // happens to type-check: run one real read through it before trusting the
    // narrowing check below.
    rt().block_on(async {
        btrfs.filesystem_show().await.unwrap_or_else(|e| {
            panic!(
                "filesystem_show() failed on the narrowing check's own instance — \
                 it is not really wired to the guest: {e}"
            )
        });
    });

    let base: &dyn FsBase = &btrfs;
    assert!(
        base.as_zfs().is_none(),
        "a live BtrfsManager narrowed to Some(ZfsExtras) — btrfs has no ZFS-only \
         surface (user properties, holds); this must stay None"
    );
    assert!(
        base.as_btrfs().is_some(),
        "a live BtrfsManager failed to narrow to its own BtrfsExtras surface"
    );
}
