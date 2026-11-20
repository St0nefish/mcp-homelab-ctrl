//! `storage.identify`: how a path on the node is stored. It answers whether
//! the path exists, what it resolves to, its kind, and which ZFS dataset
//! or btrfs subvolume holds it, in one call.
//!
//! The op reads identity facts only, never contents, and takes no policy:
//! no root, no `fs.allow_paths`, no `fs.block_paths` or
//! `fs.block_datasets` entry and no caller role decides its answer (the
//! handler, `ops::storage`, cannot reach them). Who may ask about which
//! path is the controller's decision, made before the call.

use serde::{Deserialize, Serialize};

use super::btrfs_ops::BtrfsSubvolumeInfo;
use super::method::Method;
use super::ops::Op;
use super::types::FsAbsPath;
use super::zfs_ops::{Dataset, SnapshotName};

/// `storage.identify`.
pub struct StorageIdentify;

impl Op for StorageIdentify {
    const METHOD: Method = Method::StorageIdentify;
    type Params = StorageIdentifyParams;
    type Result = StorageIdentity;
}

/// An absolute, normalised path on the node. There is no `role`: nothing
/// about the caller changes the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct StorageIdentifyParams {
    pub path: FsAbsPath,
}

/// What the path is, once every symlink is followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum StorageKind {
    Dir,
    File,
    /// A device node, FIFO or socket.
    Other,
}

/// How the path is stored.
///
/// - `exists: false`: the path, or the target of a symlink in it, does not
///   exist (or a component is not a directory). Nothing else is set.
/// - `exists: true` with neither `zfs` nor `btrfs`: the path is on another
///   filesystem (ext4, xfs, tmpfs, overlay, ...). That is the definitive
///   "plain directory or file" answer, decided from the filesystem's own
///   type, not from a missing match.
/// - `zfs` set: the path is on a ZFS mount; `btrfs` set: on btrfs.
///
/// A path the helper cannot answer definitively is an error, never one of
/// these shapes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct StorageIdentity {
    pub exists: bool,
    /// The canonical path, every symlink followed, as the kernel names the
    /// inode. Absent when the path does not exist, or when the canonical
    /// path is not UTF-8 (the other facts are still answered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<StorageKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zfs: Option<ZfsIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btrfs: Option<BtrfsIdentity>,
}

/// The ZFS dataset a path is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsIdentity {
    pub dataset: Dataset,
    /// Set when the path is inside `<mountpoint>/.zfs/snapshot/<s>`: the
    /// snapshot `<dataset>@<s>` it reads from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotName>,
    /// Where the dataset itself is mounted (a mount-table entry of it whose
    /// mount root is `/`, the least covered first). Absent when it is mounted
    /// only through a bind of a sub-directory, or its mount point is not
    /// UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint: Option<String>,
    /// True exactly when the canonical path is the mount point of a mount of
    /// the dataset itself (not a snapshot) whose mount root is `/`, compared
    /// as the kernel's bytes. A sub-directory, a bind of a sub-directory and
    /// a path inside a snapshot are all `false`.
    pub is_dataset_root: bool,
}

/// The btrfs facts of a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsIdentity {
    /// Whether the path is the root of a subvolume (`btrfs subvolume show`
    /// recognises it). A file is never one.
    pub is_subvolume: bool,
    /// What `btrfs subvolume show` reports, when it is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subvolume: Option<BtrfsSubvolumeInfo>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_must_be_absolute_and_normalised() {
        let ok: StorageIdentifyParams =
            serde_json::from_value(serde_json::json!({"path": "/srv/app"})).unwrap();
        assert_eq!(ok.path.to_string(), "/srv/app");
        for bad in [
            "srv/app",
            "",
            "/srv/../etc",
            "/srv/./app",
            "/srv//app",
            "/srv/app/",
            "/srv/a\u{0}b",
            ".",
        ] {
            assert!(
                serde_json::from_value::<StorageIdentifyParams>(serde_json::json!({"path": bad}))
                    .is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn no_role_and_no_other_member_is_taken() {
        for extra in [
            serde_json::json!({"path": "/srv", "role": "admin"}),
            serde_json::json!({"path": "/srv", "root": "apps"}),
        ] {
            assert!(serde_json::from_value::<StorageIdentifyParams>(extra).is_err());
        }
    }
}
