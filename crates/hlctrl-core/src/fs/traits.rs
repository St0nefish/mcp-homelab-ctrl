//! The object-safe filesystem backend trait family.
//!
//! - [`FsBase`] — universal supertrait every backend implements. Carries
//!   narrowing accessors (`as_zfs`, `as_btrfs`) that default to `None`.
//! - [`ZfsExtras`] / [`BtrfsExtras`] — the backend-specific enumeration and
//!   property-read surfaces. They are deliberately **not** parallel: btrfs
//!   has no user properties, no holds and no dry-run destroy (see
//!   `docs/operation-safety-architecture.md` §9.2), so `BtrfsExtras` simply
//!   does not declare those methods. Absence is the honest encoding of a
//!   capability gap; there is no common supertrait forcing parity and no
//!   stub method returning `NotSupported`.
//!
//! **Object safety is load-bearing.** Callers hold these traits behind
//! `&dyn`/`Box<dyn>`, so none of them may ever grow an associated type, a
//! generic method, or a method taking `Self` by value.
//!
//! [`FsBase`] is deliberately *not* blanket-implemented: each backend writes
//! its own impl so that `as_zfs()` / `as_btrfs()` answer `Some` for exactly
//! the right backend.

use std::collections::HashMap;

use async_trait::async_trait;

use crate::fs::btrfs_extras::{FilesystemShow, FilesystemUsage, SubvolumeInfo, SubvolumeList};
use crate::fs::error::FsError;
use crate::fs::zfs_extras::{DatasetList, HoldInfo, PoolList, SnapshotList, VolumeResolution};

/// Universal trait every filesystem backend implements.
///
/// The narrowing accessors let a caller holding only a `&dyn FsBase` probe for
/// richer capabilities without downcasting. Both default to `None` — a bare
/// backend that implements only `FsBase` supports nothing beyond existing.
pub trait FsBase: Send + Sync {
    /// Narrow to ZFS-specific extras, if this backend is ZFS-backed.
    fn as_zfs(&self) -> Option<&dyn ZfsExtras> {
        None
    }

    /// Narrow to btrfs-specific extras, if this backend is btrfs-backed.
    fn as_btrfs(&self) -> Option<&dyn BtrfsExtras> {
        None
    }
}
/// ZFS-specific enumeration and property reads.
///
/// The type [`FsBase::as_zfs`] narrows to. Every method here is a **read**:
/// each is a read-only typed call to the node-side `hlctrl-priv` helper. The implementation lives in
/// `fs::zfs_extras`; see that module for the guard semantics summarised on
/// each method below.
///
/// This surface is intentionally wider than [`BtrfsExtras`] — it is the
/// reference model of `docs/operation-safety-architecture.md` §9, and btrfs
/// implements what it can rather than being bent toward a false middle.
#[async_trait]
pub trait ZfsExtras: FsBase {
    /// The node's pools (`zfs.pools`).
    ///
    /// No pools is an empty [`PoolList`], not an error. Each row is
    /// policy-filtered with `Operation::Enumerate` semantics — a denied pool
    /// is hidden and counted in [`PoolList::hidden`], never an error.
    async fn list_pools(&self) -> Result<PoolList, FsError>;

    /// `root`'s filesystems to `depth` (`zfs.list`, `report` view; past 16,
    /// the whole tree).
    ///
    /// A missing `root` is an empty [`DatasetList`]; transport failures are
    /// `Err`. Each entry is policy-filtered with `Operation::Enumerate`
    /// semantics — a denied dataset is hidden and counted in
    /// [`DatasetList::hidden`], never an error.
    async fn list_datasets(&self, root: &str, depth: u32) -> Result<DatasetList, FsError>;

    /// `dataset`'s own snapshots, in creation order (`zfs.snapshots`).
    ///
    /// A missing dataset (or one with no snapshots) is an empty
    /// [`SnapshotList`]. A snapshot whose owning dataset the policy denies is
    /// hidden and counted in [`SnapshotList::hidden`], never an error.
    async fn list_snapshots(&self, dataset: &str) -> Result<SnapshotList, FsError>;

    /// The named properties of the dataset `target` (`zfs.get`): native ones
    /// on the helper's read allow-list, and user properties, each with its
    /// value and source.
    ///
    /// The guard is evaluated once, up front, with `Operation::Read`: the
    /// caller named one specific object, so a denial is `Err`, never a
    /// silently-empty map. A missing dataset is `not_found`; a snapshot
    /// target or an empty `keys` is [`FsError::NotSupported`].
    ///
    /// btrfs has no user properties at all, which is why this method exists
    /// only here.
    async fn get_properties(
        &self,
        target: &str,
        keys: &[&str],
    ) -> Result<HashMap<String, hlctrl_priv::proto::zfs_ops::PropValue>, FsError>;

    /// The user holds on `snapshot` (`zfs.holds`).
    ///
    /// Guard-evaluated up front with `Operation::Read`. A missing snapshot
    /// is `not_found`; an existing snapshot with no holds is `Ok(vec![])`.
    ///
    /// btrfs has no hold primitive, which is why this method exists only
    /// here.
    async fn list_holds(&self, snapshot: &str) -> Result<Vec<HoldInfo>, FsError>;

    /// The user holds on each of `snapshots` (`zfs.holds`), batched at the
    /// helper's per-call limit, keyed by snapshot name.
    ///
    /// Every snapshot is guard-evaluated up front with `Operation::Read`, as
    /// [`ZfsExtras::list_holds`] does. A snapshot with no holds has no key.
    async fn list_holds_many(
        &self,
        snapshots: &[String],
    ) -> Result<HashMap<String, Vec<HoldInfo>>, FsError>;

    /// The dataset whose filesystem `path` is on (`zfs.resolve_path`, by the
    /// path's device in the node's mount table). `path` must lie beneath one
    /// of the node's roots.
    ///
    /// [`VolumeResolution::volume`] is `None` when the path is not on a ZFS
    /// filesystem; a dataset the guard denies is [`FsError::Denied`].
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
    /// subvolume; `Ok(None)` only when the path is not a subvolume.
    ///
    /// A denied path, or one beneath no policy root, is an error
    /// ([`FsError::Denied`] or the helper's refusal), never `Ok(None)`.
    async fn subvolume_show(&self, path: &str) -> Result<Option<SubvolumeInfo>, FsError>;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::fs::btrfs::BtrfsManager;
    use crate::fs::zfs::ZfsManager;
    use crate::ssh::{MockSshRunner, SshRunner};

    #[test]
    fn the_trait_family_is_object_safe() {
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<dyn FsBase>();
        assert_send_sync::<dyn ZfsExtras>();
        assert_send_sync::<dyn BtrfsExtras>();
    }

    struct Bare;

    impl FsBase for Bare {}

    #[test]
    fn a_bare_backend_narrows_to_nothing() {
        let backend = Bare;
        assert!(backend.as_zfs().is_none());
        assert!(backend.as_btrfs().is_none());
    }

    fn zfs_manager(runner: Arc<MockSshRunner>) -> ZfsManager {
        ZfsManager::new(
            runner as Arc<dyn SshRunner>,
            "host",
            "deploy",
            crate::caller::CallerRole::Admin,
        )
    }

    fn btrfs_manager(runner: Arc<MockSshRunner>) -> BtrfsManager {
        BtrfsManager::new(
            runner as Arc<dyn SshRunner>,
            "host",
            "deploy",
            crate::caller::CallerRole::Admin,
        )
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
    }

    /// Exercise an enumeration *through* the narrowed trait object, not the
    /// inherent method — the trait path is what callers holding a `&dyn
    /// FsBase` will use, and it must make the same helper call.
    #[tokio::test]
    async fn enumeration_dispatches_through_the_narrowed_zfs_trait_object() {
        use crate::priv_client::testing::FakeHelper;
        use hlctrl_priv::proto::method::Method;
        use hlctrl_priv::proto::zfs_ops::{PoolsResult, ZfsPools};

        let h = FakeHelper::new();
        h.on::<ZfsPools, _>(|_| {
            Ok(PoolsResult {
                pools: vec![],
                hidden: 0,
            })
        });
        let mgr = ZfsManager::new(
            Arc::new(h.clone()),
            "host",
            "deploy",
            crate::caller::CallerRole::Admin,
        );
        let base: &dyn FsBase = &mgr;

        let zfs = base.as_zfs().expect("narrows to ZfsExtras");
        assert!(zfs.list_pools().await.unwrap().entries.is_empty());
        assert_eq!(h.methods(), vec![Method::ZfsPools]);
    }

    #[tokio::test]
    async fn enumeration_dispatches_through_the_narrowed_btrfs_trait_object() {
        use crate::priv_client::testing::FakeHelper;
        use hlctrl_priv::proto::btrfs_ops::BtrfsFilesystems;
        use hlctrl_priv::proto::method::Method;

        let h = FakeHelper::new();
        h.on::<BtrfsFilesystems, _>(|_| Ok(vec![]));
        let mgr = BtrfsManager::new(
            Arc::new(h.clone()),
            "host",
            "deploy",
            crate::caller::CallerRole::Admin,
        );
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
        assert_eq!(h.methods(), vec![Method::BtrfsFilesystems]);
    }
}
