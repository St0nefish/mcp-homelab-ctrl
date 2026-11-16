//! What a node's storage can do: the inventory's declared [`Filesystem`],
//! the [`Capability`] set derived from it, and the fleet-wide union of those
//! sets ([`FleetCaps`]).
//!
//! The inventory is the source of truth. A node declares `filesystem: zfs |
//! btrfs | directory` (absent means `directory`); an unknown value fails the
//! load. What each filesystem supports is one exhaustive table,
//! [`Filesystem::supports`], with no wildcard arm: adding a filesystem or a
//! capability forces every row to be decided.
//!
//! - **zfs** — every capability.
//! - **btrfs** — the pre-write `pre-` snapshot, the read-only storage
//!   report, datasets (subvolume create, destroy and its preflight) and
//!   snapshots (list, take, destroy `pre-*`). Not properties, quotas,
//!   rollback, diff, NFS share, retention or owning-dataset lookup, which are `unsupported` there
//!   (`docs/decisions/filesystem-capabilities.md` says why for each).
//! - **directory** — a plain directory tree on any filesystem (ext4, xfs, or
//!   a CoW filesystem whose features are not used). Nothing in this table:
//!   no snapshot is taken before a write, there are no datasets, and no
//!   storage report.
//!
//! Everything that is not storage — compose, files, docker, logs, secrets,
//! the changelog — works on every filesystem and is not a capability.
//!
//! The helper's `meta.hello` [`Features`] say which binaries a node has
//! installed, not where its project roots live, so they never decide a
//! node's filesystem; [`features_mismatch`] turns a disagreement into a
//! warning.

use std::collections::BTreeSet;
use std::fmt;

use hlctrl_priv::proto::ops::Features;
use serde::{Deserialize, Serialize};

use crate::fs::model::Backend;
use crate::inventory::Inventory;

/// The storage a node's project roots live on, as its inventory entry
/// declares it (`filesystem:`). A closed set: any other value fails the
/// inventory load.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Filesystem {
    /// ZFS datasets.
    Zfs,
    /// btrfs subvolumes.
    Btrfs,
    /// Plain directories on any filesystem: no snapshots, no datasets.
    #[default]
    Directory,
}

impl Filesystem {
    /// Every filesystem, in declaration order.
    pub const ALL: [Filesystem; 3] = [Filesystem::Zfs, Filesystem::Btrfs, Filesystem::Directory];

    /// The copy-on-write backend whose handles serve this filesystem, if any.
    pub const fn backend(self) -> Option<Backend> {
        match self {
            Filesystem::Zfs => Some(Backend::Zfs),
            Filesystem::Btrfs => Some(Backend::Btrfs),
            Filesystem::Directory => None,
        }
    }

    /// Whether a node on this filesystem can serve `capability`.
    ///
    /// Exhaustive on both sides with no wildcard: a new filesystem or a new
    /// capability does not compile until every pair is decided.
    pub const fn supports(self, capability: Capability) -> bool {
        use Capability as C;
        match self {
            Filesystem::Zfs => match capability {
                C::PreWriteSnapshot
                | C::StorageReport
                | C::Datasets
                | C::Properties
                | C::Snapshots
                | C::Rollback
                | C::Diff
                | C::Quotas
                | C::Share
                | C::Retention
                | C::OwningDataset => true,
            },
            Filesystem::Btrfs => match capability {
                C::PreWriteSnapshot | C::StorageReport | C::Datasets | C::Snapshots => true,
                C::Properties
                | C::Rollback
                | C::Diff
                | C::Quotas
                | C::Share
                | C::Retention
                | C::OwningDataset => false,
            },
            Filesystem::Directory => match capability {
                C::PreWriteSnapshot
                | C::StorageReport
                | C::Datasets
                | C::Properties
                | C::Snapshots
                | C::Rollback
                | C::Diff
                | C::Quotas
                | C::Share
                | C::Retention
                | C::OwningDataset => false,
            },
        }
    }

    /// The capabilities this filesystem supports, in [`Capability::ALL`]
    /// order.
    pub fn capabilities(self) -> Vec<Capability> {
        Capability::ALL
            .into_iter()
            .filter(|c| self.supports(*c))
            .collect()
    }

    /// The inventory spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Filesystem::Zfs => "zfs",
            Filesystem::Btrfs => "btrfs",
            Filesystem::Directory => "directory",
        }
    }
}

impl fmt::Display for Filesystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One storage feature a node may or may not serve. See the module docs for
/// which filesystem serves which.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// A `pre-` snapshot before every file write, remove, rename and secret
    /// set.
    PreWriteSnapshot,
    /// The read-only storage report (`homelab_dataset_list`, `hlctrl storage`).
    StorageReport,
    /// Dataset (btrfs: subvolume) create, destroy and its preflight.
    Datasets,
    /// Dataset property set and inherit.
    Properties,
    /// Snapshot list, create, destroy; on ZFS also hold and release.
    Snapshots,
    /// Rolling a dataset back to a snapshot.
    Rollback,
    /// What changed between two snapshots.
    Diff,
    /// A size limit on one dataset.
    Quotas,
    /// An NFS share of a dataset.
    Share,
    /// Snapshot retention policy (sanoid).
    Retention,
    /// Which dataset owns a path (`homelab_dataset_for_path`).
    OwningDataset,
}

impl Capability {
    /// Every capability, in declaration order.
    pub const ALL: [Capability; 11] = [
        Capability::PreWriteSnapshot,
        Capability::StorageReport,
        Capability::Datasets,
        Capability::Properties,
        Capability::Snapshots,
        Capability::Rollback,
        Capability::Diff,
        Capability::Quotas,
        Capability::Share,
        Capability::Retention,
        Capability::OwningDataset,
    ];

    /// The wire spelling (`snake_case`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Capability::PreWriteSnapshot => "pre_write_snapshot",
            Capability::StorageReport => "storage_report",
            Capability::Datasets => "datasets",
            Capability::Properties => "properties",
            Capability::Snapshots => "snapshots",
            Capability::Rollback => "rollback",
            Capability::Diff => "diff",
            Capability::Quotas => "quotas",
            Capability::Share => "share",
            Capability::Retention => "retention",
            Capability::OwningDataset => "owning_dataset",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The capabilities at least one enabled node of an inventory serves: what
/// the fleet as a whole can do. A tool that needs a capability no node has
/// is not served at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FleetCaps {
    caps: BTreeSet<Capability>,
}

impl FleetCaps {
    /// The union of the capabilities of `inv`'s enabled nodes.
    pub fn from_inventory(inv: &Inventory) -> Self {
        Self::from_filesystems(inv.enabled_nodes().map(|(_, e)| e.filesystem))
    }

    /// The union of the capabilities of `filesystems`.
    pub fn from_filesystems(filesystems: impl IntoIterator<Item = Filesystem>) -> Self {
        Self {
            caps: filesystems
                .into_iter()
                .flat_map(Filesystem::capabilities)
                .collect(),
        }
    }

    /// Every capability: what a server assumes before it has read an
    /// inventory, so that nothing is hidden on a guess.
    pub fn all() -> Self {
        Self {
            caps: Capability::ALL.into_iter().collect(),
        }
    }

    /// Whether some enabled node serves `capability`.
    pub fn has(&self, capability: Capability) -> bool {
        self.caps.contains(&capability)
    }
}

/// A warning when `declared` and the helper's `meta.hello` features
/// disagree: the inventory names a backend whose tools the helper does not
/// have, or a directory node's helper has a CoW tool installed.
///
/// A warning, never a decision: [`Features`] say which binaries are
/// installed, not where the node's project roots live. A node with `zfs`
/// installed may keep its projects on ext4, and a node declared `zfs` whose
/// helper lacks the binary answers every ZFS op `unavailable`.
pub fn features_mismatch(declared: Filesystem, features: &Features) -> Option<String> {
    match declared {
        Filesystem::Zfs if !features.zfs => Some(
            "the inventory declares `filesystem: zfs`, but the helper reports no zfs/pool4 \
             binary: every ZFS operation on this node will be `unavailable`"
                .to_string(),
        ),
        Filesystem::Btrfs if !features.btrfs => Some(
            "the inventory declares `filesystem: btrfs`, but the helper reports no btrfs \
             binary: pre-write snapshots will fail and refuse every file write"
                .to_string(),
        ),
        Filesystem::Directory if features.zfs || features.btrfs => Some(format!(
            "the inventory declares `filesystem: directory` (no snapshots), but the helper \
             reports {} installed: if the project roots live on it, declare it in the \
             inventory to get pre-write snapshots",
            match (features.zfs, features.btrfs) {
                (true, true) => "zfs and btrfs",
                (true, false) => "zfs",
                _ => "btrfs",
            }
        )),
        Filesystem::Zfs | Filesystem::Btrfs | Filesystem::Directory => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_spells_and_serializes_lowercase() {
        for (fs, s) in [
            (Filesystem::Zfs, "zfs"),
            (Filesystem::Btrfs, "btrfs"),
            (Filesystem::Directory, "directory"),
        ] {
            assert_eq!(fs.to_string(), s);
            assert_eq!(serde_json::to_value(fs).unwrap(), s);
            assert_eq!(
                hlctrl_priv::yaml::from_str::<Filesystem>(s, hlctrl_priv::yaml::Profile::Config)
                    .unwrap(),
                fs
            );
        }
        assert!(
            hlctrl_priv::yaml::from_str::<Filesystem>("zsf", hlctrl_priv::yaml::Profile::Config)
                .is_err()
        );
        assert!(
            hlctrl_priv::yaml::from_str::<Filesystem>("plain", hlctrl_priv::yaml::Profile::Config)
                .is_err()
        );
        assert_eq!(Filesystem::default(), Filesystem::Directory);
    }

    #[test]
    fn filesystem_reads_a_quoted_or_bare_name_and_refuses_every_other_scalar() {
        let read = |s: &str| {
            hlctrl_priv::yaml::from_str::<Filesystem>(s, hlctrl_priv::yaml::Profile::Config)
        };
        for ok in ["zfs", "'zfs'", "\"btrfs\"", "directory"] {
            assert!(read(ok).is_ok(), "{ok}");
        }
        for bad in [
            // characterized: a custom tag on an enum's name is read as a variant
            // tag, not dropped (it is dropped on a plain string).
            "!custom zfs",
            "",
            "~",
            "null",
            "1",
            "true",
            "1.5",
            "ZFS",
            "'zfs '",
            "' zfs'",
            "[zfs]",
            "{zfs: 1}",
            "- zfs",
            "zfs: 1",
            "zfs\nbtrfs",
            "zfs\n---\nbtrfs",
        ] {
            assert!(read(bad).is_err(), "{bad:?} must not read");
        }
    }

    #[test]
    fn capability_wire_names_match_serde() {
        for c in Capability::ALL {
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
    }

    #[test]
    fn zfs_supports_everything() {
        assert_eq!(Filesystem::Zfs.capabilities(), Capability::ALL.to_vec());
    }

    #[test]
    fn btrfs_supports_subvolumes_and_snapshots_and_nothing_zfs_only() {
        assert_eq!(
            Filesystem::Btrfs.capabilities(),
            [
                Capability::PreWriteSnapshot,
                Capability::StorageReport,
                Capability::Datasets,
                Capability::Snapshots,
            ]
        );
    }

    #[test]
    fn directory_supports_nothing() {
        assert!(Filesystem::Directory.capabilities().is_empty());
    }

    #[test]
    fn backend_follows_the_filesystem() {
        assert_eq!(Filesystem::Zfs.backend(), Some(Backend::Zfs));
        assert_eq!(Filesystem::Btrfs.backend(), Some(Backend::Btrfs));
        assert_eq!(Filesystem::Directory.backend(), None);
        // A filesystem with a pre-write snapshot has a backend to take it.
        for fs in Filesystem::ALL {
            assert_eq!(
                fs.supports(Capability::PreWriteSnapshot),
                fs.backend().is_some(),
                "{fs}"
            );
        }
    }

    #[test]
    fn fleet_caps_is_the_union_of_the_enabled_nodes() {
        let directory = FleetCaps::from_filesystems([Filesystem::Directory]);
        assert!(Capability::ALL.into_iter().all(|c| !directory.has(c)));

        let btrfs = FleetCaps::from_filesystems([Filesystem::Directory, Filesystem::Btrfs]);
        assert!(btrfs.has(Capability::StorageReport));
        assert!(btrfs.has(Capability::Datasets));
        assert!(!btrfs.has(Capability::Properties));
        assert!(!btrfs.has(Capability::Rollback));

        let mixed = FleetCaps::from_filesystems(Filesystem::ALL);
        assert_eq!(mixed, FleetCaps::all());
    }

    #[test]
    fn fleet_caps_ignores_disabled_nodes() {
        let inv = Inventory::from_str(
            "nodes:\n  a:\n    ssh_host: a\n    ssh_user: u\n  \
             b:\n    ssh_host: b\n    ssh_user: u\n    filesystem: zfs\n    enabled: false\n",
        )
        .unwrap();
        assert_eq!(FleetCaps::from_inventory(&inv), FleetCaps::default());
    }

    #[test]
    fn features_mismatch_warns_only_on_disagreement() {
        let f = |zfs, btrfs| Features {
            zfs,
            btrfs,
            docker: true,
            nfsd_unlock: false,
        };
        assert!(features_mismatch(Filesystem::Zfs, &f(true, false)).is_none());
        assert!(features_mismatch(Filesystem::Btrfs, &f(false, true)).is_none());
        assert!(features_mismatch(Filesystem::Directory, &f(false, false)).is_none());
        assert!(
            features_mismatch(Filesystem::Zfs, &f(false, true))
                .unwrap()
                .contains("unavailable")
        );
        assert!(features_mismatch(Filesystem::Btrfs, &f(true, false)).is_some());
        let w = features_mismatch(Filesystem::Directory, &f(true, false)).unwrap();
        assert!(w.contains("zfs"), "{w}");
    }
}
