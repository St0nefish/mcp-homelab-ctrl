//! The object-safe filesystem manager trait family.
//!
//! Chunk c6 of the filesystem foundation build (see
//! `docs/operation-safety-architecture.md`) splits the single relocated
//! `StorageManager` trait into a layered family:
//!
//! - [`FsBase`] — universal supertrait every backend implements. Carries
//!   narrowing accessors (`as_snapshots`, `as_zfs`, `as_btrfs`) that default
//!   to `None`, plus `supports_snapshots()`, which defaults to
//!   `as_snapshots().is_some()`.
//! - [`FsSnapshots`] — the mutating surface (`prepare`, `snapshot`,
//!   `rollback`, `cleanup`, `snapshot_prefix`, `list_snapshots_for_prefix`).
//!   Implemented by every backend that can meaningfully be prepared/rolled
//!   back, including the directory (no-snapshot) backend — it still needs
//!   `prepare()` to create directories and `rollback()` to report
//!   `NotSupported`, it just never narrows to itself via `as_snapshots()`.
//! - [`ZfsExtras`] / [`BtrfsExtras`] — the backend-specific enumeration and
//!   property-read surfaces. They are deliberately **not** parallel: btrfs
//!   has no user properties, no holds and no dry-run destroy (see
//!   `docs/operation-safety-architecture.md` §9.2), so `BtrfsExtras` simply
//!   does not declare those methods. Absence is the honest encoding of a
//!   capability gap; there is no common supertrait forcing parity and no
//!   stub method returning `NotSupported`.
//!
//! **Object safety is load-bearing.** Callers hold `Box<dyn FsSnapshots>`
//! (`hlctrl-deploy`'s `deployment.rs` and `cli.rs`, via
//! `create_storage_manager`), so none of these traits may ever grow an
//! associated type, a generic method, or a method taking `Self` by value.
//!
//! ## The `StorageManager` bridge
//!
//! `hlctrl_core::fs::zfs::ZfsManager` and `hlctrl_core::fs::btrfs::BtrfsManager`
//! still implement the original, unsplit [`StorageManager`] trait below — its
//! shape is exactly the [`FsSnapshots`] surface plus `supports_snapshots`.
//! This module keeps `StorageManager` as-is and blanket-impls [`FsSnapshots`]
//! for every `T: StorageManager + FsBase`, delegating one-to-one, so those
//! backends are usable as `Box<dyn FsSnapshots>` without restating the
//! snapshot surface.
//!
//! **[`FsBase`] is deliberately *not* blanket-implemented.** It used to be
//! (`impl<T: StorageManager> FsBase for T`), and that is precisely what
//! blocked the backend-specific narrowing this module exists for: with the
//! blanket in place, `ZfsManager`'s `FsBase` impl was fixed by that single
//! generic impl — always the default `as_zfs() -> None` — and a second, more
//! specific `impl FsBase for ZfsManager` overriding it was a coherence
//! violation (E0119). Rust has no stable specialization, so the only way for
//! `as_zfs()`/`as_btrfs()` to answer `Some` for the right backend is for each
//! backend to write its own `FsBase` impl. `ZfsManager` and `BtrfsManager`
//! now do, in `fs::zfs` and `fs::btrfs` respectively; each narrows to itself
//! as `FsSnapshots` and to exactly one of the two extras traits. Their
//! `StorageManager` impls — including the byte-for-byte-preserved rollback
//! sequences — were not touched.
//!
//! `hlctrl-deploy`'s `DirectoryStorageManager` does not go through this
//! bridge: it implements `FsBase` and `FsSnapshots` directly (see
//! `crates/hlctrl-deploy/src/storage/directory.rs`), leaving `as_snapshots()`
//! at its default `None` so `supports_snapshots()` is `false` — it has no
//! real snapshot/rollback capability even though it must still implement the
//! `FsSnapshots` method surface to be prepared and cleaned up uniformly.
//!
//! ## Snapshot identifiers
//!
//! Chunk c10 replaced the `String` snapshot ids on `snapshot`, `rollback` and
//! `list_snapshots_for_prefix` with [`SnapshotId`], which carries a backend
//! tag and can only be built through a guard-evaluating parse. It is opaque
//! (no `Deref`, no `AsRef<str>`, no public field), so an id cannot decay back
//! into an unvalidated string on its way to a command. `SnapshotId` is a
//! plain data type, so none of these signatures stops being object-safe.

use std::collections::HashMap;

use async_trait::async_trait;

use crate::fs::btrfs_extras::{FilesystemShow, FilesystemUsage, SubvolumeInfo, SubvolumeList};
use crate::fs::error::FsError;
use crate::fs::model::SnapshotId;
use crate::fs::zfs_extras::{DatasetList, HoldInfo, PoolList, SnapshotList, VolumeResolution};

/// Universal trait every filesystem backend implements.
///
/// The narrowing accessors let a caller holding only a `&dyn FsBase` (or a
/// `Box<dyn FsSnapshots>`, since `FsSnapshots: FsBase`) probe for richer
/// capabilities without downcasting. All three default to `None` — a bare
/// backend that implements only `FsBase` supports nothing beyond existing.
pub trait FsBase: Send + Sync {
    /// Narrow to the mutating snapshot/rollback surface, if this backend
    /// genuinely supports it.
    fn as_snapshots(&self) -> Option<&dyn FsSnapshots> {
        None
    }

    /// Narrow to ZFS-specific extras, if this backend is ZFS-backed.
    fn as_zfs(&self) -> Option<&dyn ZfsExtras> {
        None
    }

    /// Narrow to btrfs-specific extras, if this backend is btrfs-backed.
    fn as_btrfs(&self) -> Option<&dyn BtrfsExtras> {
        None
    }

    /// Whether this backend supports real snapshot/rollback semantics.
    ///
    /// Defaults to `as_snapshots().is_some()` so a backend need only
    /// override the narrowing accessor to get a correct answer here.
    fn supports_snapshots(&self) -> bool {
        self.as_snapshots().is_some()
    }
}

/// The mutating storage surface: prepare, snapshot, rollback, cleanup.
///
/// This is the trait `create_storage_manager` returns as `Box<dyn
/// FsSnapshots>`. All I/O methods are `async`; `snapshot_prefix` stays
/// non-async because it performs no I/O and is used in hot-path
/// conditionals.
#[async_trait]
pub trait FsSnapshots: FsBase {
    async fn prepare(&self) -> Result<(), FsError>;
    async fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<SnapshotId>, FsError>;
    /// Roll back to the given set of snapshots.
    ///
    /// All snapshots are attempted; errors are collected and returned as a
    /// single `Err` that names which datasets succeeded and which failed.
    /// Neither ZFS nor btrfs has an atomic multi-dataset rollback primitive —
    /// collecting all results is the practical bound rather than stopping on
    /// first failure.
    async fn rollback(&self, snapshot_ids: &[SnapshotId]) -> Result<(), FsError>;
    async fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, FsError>;
    fn snapshot_prefix(&self) -> &str;
    /// List snapshot identifiers for the given prefix, oldest-first.
    ///
    /// Returns `Err` on SSH/infrastructure failures so callers can distinguish
    /// a real communication error from a legitimate "zero snapshots" result.
    async fn list_snapshots_for_prefix(&self, prefix: &str) -> Result<Vec<SnapshotId>, FsError>;
}

/// ZFS-specific enumeration and property reads.
///
/// The type [`FsBase::as_zfs`] narrows to. Every method here is a **read**:
/// none emits `sudo`, and none emits `-r`. The implementation lives in
/// `fs::zfs_extras`; see that module for the guard semantics summarised on
/// each method below.
///
/// This surface is intentionally wider than [`BtrfsExtras`] — it is the
/// reference model of `docs/operation-safety-architecture.md` §9, and btrfs
/// implements what it can rather than being bent toward a false middle.
#[async_trait]
pub trait ZfsExtras: FsBase {
    /// `zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation`.
    ///
    /// Empty stdout (no pools) is an empty [`PoolList`], not an error. Each
    /// row is guard-filtered with `Operation::Enumerate` semantics — a denied
    /// pool is hidden and counted in [`PoolList::hidden`], never an error.
    async fn list_pools(&self) -> Result<PoolList, FsError>;

    /// `zfs list -Hp -t filesystem -d <depth> -o
    /// name,used,avail,refer,usedsnap,mountpoint,mounted <root>`.
    ///
    /// A missing `root` is an empty [`DatasetList`]; transport failures are
    /// `Err`. Each entry is guard-filtered with `Operation::Enumerate`
    /// semantics — a denied dataset is hidden and counted in
    /// [`DatasetList::hidden`], never an error.
    async fn list_datasets(&self, root: &str, depth: u32) -> Result<DatasetList, FsError>;

    /// `zfs list -Hp -t snapshot -o name,used,refer,creation -s creation
    /// <dataset>`.
    ///
    /// A missing dataset (or one with no snapshots) is an empty
    /// [`SnapshotList`]. A snapshot whose owning dataset the guard denies is
    /// hidden and counted in [`SnapshotList::hidden`], never an error.
    async fn list_snapshots(&self, dataset: &str) -> Result<SnapshotList, FsError>;

    /// `zfs get -Hp -o property,value <keys> <target>`.
    ///
    /// `target` may be a pool, a dataset or a snapshot. The guard is
    /// evaluated once, up front, with `Operation::Read`: the caller named
    /// one specific object, so a denial is `Err`, never a silently-empty
    /// map. A missing target is [`FsError::NotFound`].
    ///
    /// btrfs has no user properties at all, which is why this method exists
    /// only here.
    async fn get_properties(
        &self,
        target: &str,
        keys: &[&str],
    ) -> Result<HashMap<String, String>, FsError>;

    /// `zfs holds -H <snapshot>`.
    ///
    /// Guard-evaluated up front with `Operation::Read`. A missing snapshot
    /// is [`FsError::NotFound`]; an existing snapshot with no holds is
    /// `Ok(vec![])`.
    ///
    /// btrfs has no hold primitive, which is why this method exists only
    /// here.
    async fn list_holds(&self, snapshot: &str) -> Result<Vec<HoldInfo>, FsError>;

    /// Longest-mountpoint-prefix resolution of a path to its dataset, via
    /// `zfs list -Hp -o name,mountpoint`.
    ///
    /// [`VolumeResolution::volume`] is `None` when no dataset's mountpoint is
    /// a component-wise prefix of `path`; [`VolumeResolution::hidden`] counts
    /// the candidate datasets the guard denied while resolving, so a `None`
    /// answer can be told apart from one computed off a complete listing.
    async fn resolve_volume_for_path(&self, path: &str) -> Result<VolumeResolution, FsError>;
}

/// Btrfs-specific enumeration.
///
/// The type [`FsBase::as_btrfs`] narrows to. Deliberately **narrower** than
/// [`ZfsExtras`]: btrfs has no user properties, no holds and no dry-run
/// destroy (`docs/operation-safety-architecture.md` §9.2), so there is no
/// `get_properties` or `list_holds` here. The absence *is* the capability
/// report — a stub returning [`FsError::NotSupported`] would make the two
/// backends look interchangeable when they are not.
///
/// Per-subvolume `used`/`avail` are likewise always absent rather than
/// guessed: they need qgroups, which are never auto-enabled.
#[async_trait]
pub trait BtrfsExtras: FsBase {
    /// `btrfs filesystem show --raw` — every btrfs filesystem on the node.
    ///
    /// Takes no path argument, so there is nothing for the guard to
    /// evaluate.
    async fn filesystem_show(&self) -> Result<FilesystemShow, FsError>;

    /// `btrfs filesystem usage --raw <mount>` — whole-filesystem space
    /// accounting, which is a different thing from per-subvolume usage.
    ///
    /// A guard-denied mount is skipped (`Ok(None)`), never an error.
    async fn filesystem_usage(&self, mount: &str) -> Result<Option<FilesystemUsage>, FsError>;

    /// `btrfs subvolume list -o <mount>` — direct children of `mount`.
    ///
    /// A denied `mount` yields an empty, fully-hidden list; each listed
    /// entry is then guard-evaluated individually and a denied entry is
    /// dropped and counted in [`SubvolumeList::hidden`].
    async fn list_subvolumes(&self, mount: &str) -> Result<SubvolumeList, FsError>;

    /// `btrfs subvolume show <path>` — the key/value block for one
    /// subvolume.
    ///
    /// A guard-denied path is skipped (`Ok(None)`), never an error.
    async fn subvolume_show(&self, path: &str) -> Result<Option<SubvolumeInfo>, FsError>;
}

/// The original, unsplit storage/snapshot trait.
///
/// Kept only so `hlctrl_core::fs::zfs::ZfsManager` and
/// `hlctrl_core::fs::btrfs::BtrfsManager` (owned by other chunks) need no
/// changes here. New code should implement [`FsBase`]/[`FsSnapshots`]
/// directly instead — see the module-level docs.
#[async_trait]
pub trait StorageManager: Send + Sync {
    async fn prepare(&self) -> Result<(), FsError>;
    async fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<SnapshotId>, FsError>;
    async fn rollback(&self, snapshot_ids: &[SnapshotId]) -> Result<(), FsError>;
    async fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, FsError>;
    fn supports_snapshots(&self) -> bool;
    fn snapshot_prefix(&self) -> &str;
    async fn list_snapshots_for_prefix(&self, prefix: &str) -> Result<Vec<SnapshotId>, FsError>;
}

/// Bridge: every `StorageManager` that is also an [`FsBase`] is an
/// [`FsSnapshots`], by direct delegation.
///
/// The `+ FsBase` bound is what lets each backend write its own `FsBase`
/// impl (and so its own `as_zfs`/`as_btrfs`) instead of inheriting a blanket
/// one — see the module docs.
#[async_trait]
impl<T: StorageManager + FsBase> FsSnapshots for T {
    async fn prepare(&self) -> Result<(), FsError> {
        StorageManager::prepare(self).await
    }

    async fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<SnapshotId>, FsError> {
        StorageManager::snapshot(self, prefix, build_id).await
    }

    async fn rollback(&self, snapshot_ids: &[SnapshotId]) -> Result<(), FsError> {
        StorageManager::rollback(self, snapshot_ids).await
    }

    async fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, FsError> {
        StorageManager::cleanup(self, prefix, keep).await
    }

    fn snapshot_prefix(&self) -> &str {
        StorageManager::snapshot_prefix(self)
    }

    async fn list_snapshots_for_prefix(&self, prefix: &str) -> Result<Vec<SnapshotId>, FsError> {
        StorageManager::list_snapshots_for_prefix(self, prefix).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::fs::btrfs::BtrfsManager;
    use crate::fs::guard::PathGuard;
    use crate::fs::model::Backend;
    use crate::fs::zfs::ZfsManager;
    use crate::ssh::{MockSshRunner, SshOutput, SshRunner};

    // ---- StorageManager (legacy) object safety, preserved ----

    struct Noop;

    #[async_trait]
    impl StorageManager for Noop {
        async fn prepare(&self) -> Result<(), FsError> {
            Ok(())
        }
        async fn snapshot(
            &self,
            _prefix: &str,
            _build_id: &str,
        ) -> Result<Vec<SnapshotId>, FsError> {
            Ok(Vec::new())
        }
        async fn rollback(&self, _snapshot_ids: &[SnapshotId]) -> Result<(), FsError> {
            Ok(())
        }
        async fn cleanup(&self, _prefix: &str, _keep: u32) -> Result<u32, FsError> {
            Ok(0)
        }
        fn supports_snapshots(&self) -> bool {
            false
        }
        fn snapshot_prefix(&self) -> &str {
            ""
        }
        async fn list_snapshots_for_prefix(
            &self,
            _prefix: &str,
        ) -> Result<Vec<SnapshotId>, FsError> {
            Ok(Vec::new())
        }
    }

    /// The `StorageManager` → `FsSnapshots` bridge now requires the type to
    /// bring its own `FsBase` impl, which is exactly what buys `ZfsManager`
    /// and `BtrfsManager` the ability to override `as_zfs`/`as_btrfs`.
    impl FsBase for Noop {
        fn as_snapshots(&self) -> Option<&dyn FsSnapshots> {
            Some(self)
        }
    }

    #[test]
    fn storage_manager_is_object_safe() {
        let boxed: Box<dyn StorageManager> = Box::new(Noop);
        assert!(!boxed.supports_snapshots());
        assert_eq!(boxed.snapshot_prefix(), "");
    }

    #[test]
    fn storage_manager_trait_object_is_send_sync() {
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<dyn StorageManager>();
        assert_send_sync::<Box<dyn StorageManager>>();
    }

    #[tokio::test]
    async fn storage_manager_trait_object_dispatches_async_methods() {
        let boxed: Box<dyn StorageManager> = Box::new(Noop);
        boxed.prepare().await.unwrap();
        assert!(boxed.snapshot("deploy", "build1").await.unwrap().is_empty());
        boxed.rollback(&[]).await.unwrap();
        assert_eq!(boxed.cleanup("deploy", 1).await.unwrap(), 0);
        assert!(
            boxed
                .list_snapshots_for_prefix("deploy")
                .await
                .unwrap()
                .is_empty()
        );
    }

    // ---- New trait family: object safety ----

    #[test]
    fn fs_base_and_fs_snapshots_are_object_safe() {
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<dyn FsBase>();
        assert_send_sync::<dyn FsSnapshots>();
        assert_send_sync::<Box<dyn FsSnapshots>>();
        assert_send_sync::<dyn ZfsExtras>();
        assert_send_sync::<dyn BtrfsExtras>();
    }

    /// The bridge must make an existing `StorageManager` impl usable as
    /// `Box<dyn FsSnapshots>` with no restatement of the snapshot surface —
    /// this is exactly the shape `create_storage_manager` needs for
    /// `ZfsManager` and `BtrfsManager`, whose `StorageManager` impls are
    /// untouched.
    #[tokio::test]
    async fn storage_manager_bridges_to_fs_snapshots_unmodified() {
        let boxed: Box<dyn FsSnapshots> = Box::new(Noop);
        assert!(boxed.supports_snapshots(), "Noop narrows to Some");
        assert_eq!(boxed.snapshot_prefix(), "");
        boxed.prepare().await.unwrap();
        assert!(boxed.snapshot("deploy", "build1").await.unwrap().is_empty());
        boxed.rollback(&[]).await.unwrap();
        assert_eq!(boxed.cleanup("deploy", 1).await.unwrap(), 0);
    }

    // ---- New trait family: narrowing accessors & supports_snapshots ----

    /// Stands in for the directory backend's shape: implements `FsBase` with
    /// every accessor left at its default (`None`), and `FsSnapshots`
    /// directly (not via the `StorageManager` bridge) for the methods it
    /// still needs to be prepared/cleaned up uniformly.
    struct NoSnapshotBackend;

    impl FsBase for NoSnapshotBackend {}

    #[async_trait]
    impl FsSnapshots for NoSnapshotBackend {
        async fn prepare(&self) -> Result<(), FsError> {
            Ok(())
        }
        async fn snapshot(
            &self,
            _prefix: &str,
            _build_id: &str,
        ) -> Result<Vec<SnapshotId>, FsError> {
            Ok(Vec::new())
        }
        async fn rollback(&self, _snapshot_ids: &[SnapshotId]) -> Result<(), FsError> {
            Err(FsError::NotSupported("no rollback capability".into()))
        }
        async fn cleanup(&self, _prefix: &str, _keep: u32) -> Result<u32, FsError> {
            Ok(0)
        }
        fn snapshot_prefix(&self) -> &str {
            ""
        }
        async fn list_snapshots_for_prefix(
            &self,
            _prefix: &str,
        ) -> Result<Vec<SnapshotId>, FsError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn backend_without_snapshots_reports_unsupported() {
        let backend = NoSnapshotBackend;
        assert!(!backend.supports_snapshots());
        assert!(backend.as_snapshots().is_none());
        assert!(backend.as_zfs().is_none());
        assert!(backend.as_btrfs().is_none());
    }

    /// Stands in for a snapshot-capable backend (ZFS/btrfs shape): overrides
    /// `as_snapshots` to narrow to itself.
    struct SnapshotCapableBackend;

    impl FsBase for SnapshotCapableBackend {
        fn as_snapshots(&self) -> Option<&dyn FsSnapshots> {
            Some(self)
        }
    }

    #[async_trait]
    impl FsSnapshots for SnapshotCapableBackend {
        async fn prepare(&self) -> Result<(), FsError> {
            Ok(())
        }
        async fn snapshot(
            &self,
            _prefix: &str,
            _build_id: &str,
        ) -> Result<Vec<SnapshotId>, FsError> {
            Ok(vec![
                SnapshotId::parse(Backend::Zfs, "tank/app@snap-1", &PathGuard::new()).unwrap(),
            ])
        }
        async fn rollback(&self, _snapshot_ids: &[SnapshotId]) -> Result<(), FsError> {
            Ok(())
        }
        async fn cleanup(&self, _prefix: &str, _keep: u32) -> Result<u32, FsError> {
            Ok(1)
        }
        fn snapshot_prefix(&self) -> &str {
            "deploy"
        }
        async fn list_snapshots_for_prefix(
            &self,
            _prefix: &str,
        ) -> Result<Vec<SnapshotId>, FsError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn backend_with_snapshots_reports_supported() {
        let backend = SnapshotCapableBackend;
        assert!(backend.supports_snapshots());
        assert!(backend.as_snapshots().is_some());
        // Narrowing to snapshots must not also narrow to zfs/btrfs extras —
        // those are independent accessors this backend never overrides.
        assert!(backend.as_zfs().is_none());
        assert!(backend.as_btrfs().is_none());
    }

    // ---- Real backends: narrowing to the extras traits ----
    //
    // These use `ZfsManager`/`BtrfsManager` rather than fakes on purpose:
    // the whole point of dropping the blanket `impl<T: StorageManager>
    // FsBase for T` was to let *those two* types answer `as_zfs`/`as_btrfs`
    // with `Some`. A fake would prove nothing about them.

    fn zfs_manager(runner: Arc<MockSshRunner>) -> ZfsManager {
        ZfsManager::new(runner as Arc<dyn SshRunner>, "host", "deploy", vec![], None)
    }

    fn btrfs_manager(runner: Arc<MockSshRunner>) -> BtrfsManager {
        BtrfsManager::new(runner as Arc<dyn SshRunner>, "host", "deploy", vec![], None)
    }

    #[test]
    fn zfs_manager_behind_fs_base_narrows_to_zfs_only() {
        let mgr = zfs_manager(Arc::new(MockSshRunner::new(vec![])));
        let base: &dyn FsBase = &mgr;

        assert!(
            base.as_zfs().is_some(),
            "ZfsManager must narrow to ZfsExtras"
        );
        assert!(
            base.as_btrfs().is_none(),
            "ZfsManager must not narrow to BtrfsExtras"
        );
        assert!(base.as_snapshots().is_some());
        assert!(base.supports_snapshots());
    }

    #[test]
    fn btrfs_manager_behind_fs_base_narrows_to_btrfs_only() {
        let mgr = btrfs_manager(Arc::new(MockSshRunner::new(vec![])));
        let base: &dyn FsBase = &mgr;

        assert!(
            base.as_btrfs().is_some(),
            "BtrfsManager must narrow to BtrfsExtras"
        );
        assert!(
            base.as_zfs().is_none(),
            "BtrfsManager must not narrow to ZfsExtras"
        );
        assert!(base.as_snapshots().is_some());
        assert!(base.supports_snapshots());
    }

    /// The narrowed `&dyn FsBase` must reach the extras surface through a
    /// `Box<dyn FsSnapshots>` too — that is the type
    /// `create_storage_manager` hands out.
    #[test]
    fn boxed_fs_snapshots_still_narrows_to_the_right_extras() {
        let zfs: Box<dyn FsSnapshots> = Box::new(zfs_manager(Arc::new(MockSshRunner::new(vec![]))));
        assert!(zfs.as_zfs().is_some());
        assert!(zfs.as_btrfs().is_none());

        let btrfs: Box<dyn FsSnapshots> =
            Box::new(btrfs_manager(Arc::new(MockSshRunner::new(vec![]))));
        assert!(btrfs.as_btrfs().is_some());
        assert!(btrfs.as_zfs().is_none());
    }

    /// Exercise an enumeration *through* the narrowed trait object, not the
    /// inherent method — the trait path is what callers holding a `&dyn
    /// FsBase` will use, and it must emit the same command.
    #[tokio::test]
    async fn enumeration_dispatches_through_the_narrowed_zfs_trait_object() {
        let runner = Arc::new(MockSshRunner::new(vec![Ok(SshOutput::ok(""))]));
        let mgr = zfs_manager(Arc::clone(&runner));
        let base: &dyn FsBase = &mgr;

        let zfs = base.as_zfs().expect("narrows to ZfsExtras");
        assert!(zfs.list_pools().await.unwrap().entries.is_empty());

        let commands: Vec<String> = runner
            .recorded_calls()
            .into_iter()
            .map(|(_, _, cmd)| cmd)
            .collect();
        assert_eq!(
            commands,
            ["zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation"]
        );
    }

    #[tokio::test]
    async fn enumeration_dispatches_through_the_narrowed_btrfs_trait_object() {
        let runner = Arc::new(MockSshRunner::new(vec![Ok(SshOutput::ok(""))]));
        let mgr = btrfs_manager(Arc::clone(&runner));
        let base: &dyn FsBase = &mgr;

        let btrfs = base.as_btrfs().expect("narrows to BtrfsExtras");
        assert!(
            btrfs
                .filesystem_show()
                .await
                .unwrap()
                .filesystems
                .is_empty()
        );

        let commands: Vec<String> = runner
            .recorded_calls()
            .into_iter()
            .map(|(_, _, cmd)| cmd)
            .collect();
        assert_eq!(commands, ["sudo btrfs filesystem show --raw"]);
    }
}
