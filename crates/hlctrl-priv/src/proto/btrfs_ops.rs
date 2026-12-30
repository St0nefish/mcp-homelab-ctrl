//! Typed params and results of the `btrfs.*` ops (§11.7).

use serde::{Deserialize, Serialize};

use super::method::Method;
use super::ops::{NoParams, Op};
use super::role::Role;
use super::types::{Mutated, PathRef, PreOpSlug};
use super::zfs_ops::UninspectedProcess;

/// `btrfs.filesystems`: every btrfs filesystem the node knows.
pub struct BtrfsFilesystems;

impl Op for BtrfsFilesystems {
    const METHOD: Method = Method::BtrfsFilesystems;
    type Params = NoParams;
    type Result = Vec<BtrfsFilesystem>;
}

/// One filesystem of `btrfs filesystem show --raw`. A field the output did
/// not give (or gave in a form that is not a plain integer) is absent, never
/// a guessed zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsFilesystem {
    /// Absent for `Label: none`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_devices: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_used: Option<u64>,
    pub devices: Vec<BtrfsDevice>,
}

/// One device row, in exact bytes (`--raw`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsDevice {
    pub devid: u64,
    pub size: u64,
    pub used: u64,
    pub path: String,
    /// The row carried btrfs's `MISSING` marker: the device is not present.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missing: bool,
}

/// `btrfs.usage`.
pub struct BtrfsUsage;

impl Op for BtrfsUsage {
    const METHOD: Method = Method::BtrfsUsage;
    type Params = BtrfsUsageParams;
    type Result = BtrfsUsageResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BtrfsUsageParams {
    pub mount: PathRef,
    /// Who the request is made for.
    pub role: Role,
}

/// The `Overall:` section of `btrfs filesystem usage --raw`, in bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsUsageResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_estimated: Option<u64>,
}

/// `btrfs.subvolumes`.
pub struct BtrfsSubvolumes;

impl Op for BtrfsSubvolumes {
    const METHOD: Method = Method::BtrfsSubvolumes;
    type Params = BtrfsSubvolumesParams;
    type Result = BtrfsSubvolumesResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BtrfsSubvolumesParams {
    pub mount: PathRef,
    /// Who the request is made for: a row is listed when this caller may
    /// see its path.
    pub role: Role,
}

/// The subvolumes below the mount, and what the listing left out.
///
/// `hidden` counts rows the path policy dropped (their names are not given).
/// `unreadable` counts rows of `btrfs subvolume list`
/// whose path is not UTF-8: they cannot be carried, and since their place
/// cannot be read they are not attributed to the mount.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsSubvolumesResult {
    pub subvolumes: Vec<BtrfsSubvolume>,
    pub hidden: u32,
    pub unreadable: u32,
}

/// One subvolume below the mount. `rel_path` is relative to the mount (the
/// same spelling as a `PathRef.rel` joined to the mount's own `rel`), not to
/// the filesystem's top level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsSubvolume {
    pub id: u64,
    #[serde(rename = "gen")]
    pub generation: u64,
    pub top_level: u64,
    pub rel_path: String,
}

/// `btrfs.subvolume_show`.
pub struct BtrfsSubvolumeShow;

impl Op for BtrfsSubvolumeShow {
    const METHOD: Method = Method::BtrfsSubvolumeShow;
    type Params = BtrfsSubvolumeShowParams;
    /// `None` (`null`) when the path is not a subvolume.
    type Result = Option<BtrfsSubvolumeInfo>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BtrfsSubvolumeShowParams {
    pub path: PathRef,
    /// Who the request is made for.
    pub role: Role,
}

/// The key/value block of `btrfs subvolume show`. A `-` value is absent.
///
/// `parent_uuid` records the source of a snapshot; it is not a ZFS clone
/// origin and implies no destroy-order dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsSubvolumeInfo {
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subvolume_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_level_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<String>,
}

/// `btrfs.snapshot`.
pub struct BtrfsSnapshot;

impl Op for BtrfsSnapshot {
    const METHOD: Method = Method::BtrfsSnapshot;
    type Params = BtrfsSnapshotParams;
    type Result = BtrfsSnapshotResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BtrfsSnapshotParams {
    pub subvolume: PathRef,
    pub slug: PreOpSlug,
    /// Who the request is made for.
    pub role: Role,
}

/// `snapshot` is `<subvolume>/.snapshots/pre-<slug>-<UTC YYYYmmddTHHMMSS>`.
/// `before` is absent (a create); `after` is the new snapshot's stat.
///
/// `before` and `after` are [`Mutated`]'s fields written out rather than
/// `#[serde(flatten)]`ed: a flattened struct is decoded through serde's
/// buffered content, which cannot hold [`Stat`](super::types::Stat)'s `i128`
/// `mtime_ns`, so the client could not read this result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsSnapshotResult {
    pub snapshot: PathRef,
    pub before: Option<super::types::Stat>,
    pub after: Option<super::types::Stat>,
}

impl BtrfsSnapshotResult {
    /// The stats as the [`Mutated`] every other mutation returns.
    pub fn mutated(&self) -> Mutated {
        Mutated {
            before: self.before.clone(),
            after: self.after.clone(),
        }
    }
}

/// `btrfs.subvolume_create`: a new, empty subvolume (and its `.snapshots`
/// directory).
pub struct BtrfsSubvolumeCreate;

impl Op for BtrfsSubvolumeCreate {
    const METHOD: Method = Method::BtrfsSubvolumeCreate;
    type Params = BtrfsSubvolumeParams;
    type Result = BtrfsSubvolumeCreateResult;
}

/// One subvolume, by its path beneath a policy root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BtrfsSubvolumeParams {
    pub subvolume: PathRef,
    /// Who the request is made for.
    pub role: Role,
}

/// The new subvolume. `subvolume_id` and `uuid` are what `btrfs subvolume
/// show` reported for it afterwards (absent when that read failed: the
/// subvolume exists either way). `after` is its root directory's stat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsSubvolumeCreateResult {
    pub subvolume: PathRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subvolume_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// The `.snapshots` directory the pre-op snapshots go in, created with
    /// the subvolume (mode 0700, root-owned).
    pub snapshot_dir: PathRef,
    pub after: Option<super::types::Stat>,
}

/// `btrfs.snapshots`: the read-only snapshots of one subvolume in its
/// `.snapshots` directory.
pub struct BtrfsSnapshots;

impl Op for BtrfsSnapshots {
    const METHOD: Method = Method::BtrfsSnapshots;
    type Params = BtrfsSubvolumeParams;
    type Result = BtrfsSnapshotsResult;
}

/// The snapshots of a subvolume, in creation order (ascending subvolume id).
///
/// A row is an entry of `<subvolume>/.snapshots` that `btrfs subvolume
/// show` reports as a read-only subvolume whose `Parent UUID` is the
/// subvolume's own UUID. `other` counts the entries that are not (a plain
/// directory, a file, a writable subvolume, a snapshot of something else);
/// `hidden` the entries the path policy does not show; `unreadable` the
/// names that are not UTF-8. `snapshot_dir` is false when the subvolume has
/// no `.snapshots` directory (and so no snapshots this tooling took).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsSnapshotsResult {
    pub snapshot_dir: bool,
    pub snapshots: Vec<BtrfsSnapshotRow>,
    pub other: u32,
    pub hidden: u32,
    pub unreadable: u32,
    /// The directory held more entries than one call reads.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// One snapshot of a subvolume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsSnapshotRow {
    /// The entry's name in `.snapshots` (every byte of it).
    pub name: String,
    pub subvolume_id: u64,
    pub uuid: String,
    /// `Creation time` as `btrfs subvolume show` prints it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_time: Option<String>,
}

/// `btrfs.destroy_preflight`: everything that would refuse a
/// `btrfs.subvolume_delete` of the subvolume. Read-only.
pub struct BtrfsDestroyPreflight;

impl Op for BtrfsDestroyPreflight {
    const METHOD: Method = Method::BtrfsDestroyPreflight;
    type Params = BtrfsDestroyPreflightParams;
    type Result = BtrfsDestroyCheck;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BtrfsDestroyPreflightParams {
    pub subvolume: PathRef,
    /// Report a process the kernel refuses to have inspected in
    /// `uninspected` and go on. Unset, such a process fails the call, as it
    /// always fails a delete.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub report_uninspected: bool,
    /// Who the request is made for.
    pub role: Role,
}

/// What stands between a subvolume (or a snapshot) and its deletion. The
/// delete ops compute the same value again, under their lock, and refuse
/// while `blockers` is not empty: no request argument can waive one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsDestroyCheck {
    pub subvolume_id: u64,
    pub uuid: String,
    /// The path from the filesystem's top level, as `btrfs subvolume show`
    /// prints it (no leading `/`).
    pub fs_path: String,
    /// The `pre-` snapshots in its `.snapshots` directory (by name). Each is
    /// also a `nested_subvolume` blocker: they go first, one by one.
    pub snapshots: Vec<String>,
    /// Whether the running containers could be named: false leaves a
    /// container's holder reported as a plain process.
    pub containers_known: bool,
    pub blockers: Vec<BtrfsBlocker>,
    /// The processes that could not be inspected, in pid order: each may
    /// hold the subvolume, and a delete is refused while one runs. At most
    /// `holders::UNINSPECTED_MAX`; past that `blockers` has
    /// `scan_truncated`. Filled only for a preflight with
    /// `report_uninspected`; without it one fails the call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninspected: Vec<UninspectedProcess>,
}

/// One reason a subvolume or snapshot cannot be deleted. None has a
/// remediation in the tool: each is something to stop, unmount or delete
/// first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BtrfsBlocker {
    /// The path policy, the compiled-in floor or the `btrfs.subvolumes`
    /// allow-list refuses the delete.
    Denied { rule: String, reason: String },
    /// The filesystem's top level (id 5): it cannot be deleted.
    TopLevel,
    /// The filesystem's default subvolume (`btrfs subvolume get-default`):
    /// btrfs refuses it, and it is what a plain mount mounts.
    DefaultSubvolume,
    /// A subvolume below it (a snapshot in `.snapshots` included). A delete
    /// never recurses: delete the nested ones first. `path` is relative to
    /// the subvolume.
    NestedSubvolume { path: String, subvolume_id: u64 },
    /// A mount in the helper's (host) namespace of the subvolume or of a
    /// directory in it: the subvolume is a mounted root, or is bind-mounted
    /// somewhere. `root` is the mount's root within the filesystem.
    Mounted { mount_point: String, root: String },
    /// Something is mounted at or beneath the subvolume's path.
    MountBeneath {
        mount_point: String,
        fs_type: String,
    },
    /// Another mount namespace (a container's, typically) mounts the
    /// subvolume or a directory in it: a bind mount keeps it in use after
    /// the host's mounts are gone. `mnt_ns` is 0 when the process's `ns/mnt`
    /// was refused.
    NamespaceMount {
        pid: u32,
        comm: String,
        mnt_ns: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        container: Option<String>,
    },
    /// A process has its working directory, root or executable on it.
    OpenReference {
        pid: u32,
        comm: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        container: Option<String>,
    },
    /// The subvolume is a compose project's directory: a first-level entry
    /// of a projects root that holds a compose file.
    ProjectDirectory { project: String },
    /// The process walk stopped at its bound: holders may be missing, so
    /// nothing is concluded from it.
    ScanTruncated,
}

/// `btrfs.subvolume_delete`: delete one subvolume, never recursively.
pub struct BtrfsSubvolumeDelete;

impl Op for BtrfsSubvolumeDelete {
    const METHOD: Method = Method::BtrfsSubvolumeDelete;
    type Params = BtrfsSubvolumeDeleteParams;
    type Result = BtrfsDeleteResult;
}

/// `subvolume_id` is the id the caller's preflight read: the helper compares it with
/// the subvolume at the path before deleting, and refuses (`conflict`, reason `changed`) when the path no
/// longer names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BtrfsSubvolumeDeleteParams {
    pub subvolume: PathRef,
    pub subvolume_id: u64,
    /// Who the request is made for.
    pub role: Role,
}

/// A deleted subvolume or snapshot. btrfs removes the directory at once and
/// frees the data in the background (`btrfs subvolume sync` waits for it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BtrfsDeleteResult {
    pub deleted: PathRef,
    pub subvolume_id: u64,
    pub before: Option<super::types::Stat>,
}

/// `btrfs.snapshot_delete`: delete one read-only `pre-` snapshot of a
/// subvolume (`<subvolume>/.snapshots/pre-…`).
pub struct BtrfsSnapshotDelete;

impl Op for BtrfsSnapshotDelete {
    const METHOD: Method = Method::BtrfsSnapshotDelete;
    type Params = BtrfsSnapshotDeleteParams;
    type Result = BtrfsDeleteResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BtrfsSnapshotDeleteParams {
    pub snapshot: PathRef,
    /// Who the request is made for.
    pub role: Role,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ops::parse_params;

    fn params<P: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<P, String> {
        let serde_json::Value::Object(m) = v else {
            panic!("object")
        };
        parse_params::<P>(Some(m)).map_err(|e| e.message)
    }

    #[test]
    fn slug_grammar_is_enforced_on_decode() {
        let ok = |s: &str| {
            params::<BtrfsSnapshotParams>(
                serde_json::json!({"subvolume": {"root": "data", "rel": "a"}, "slug": s, "role": "admin"}),
            )
        };
        assert!(ok("deploy-web_1.2").is_ok());
        for bad in ["", "-x", ".", "..", "a b", "a/b", "a@b", &"x".repeat(65)] {
            assert!(ok(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn params_refuse_unknown_members_and_bad_paths() {
        assert!(
            params::<BtrfsUsageParams>(
                serde_json::json!({"mount": {"root": "data", "rel": "a"}, "x": 1})
            )
            .is_err()
        );
        assert!(
            params::<BtrfsUsageParams>(
                serde_json::json!({"mount": {"root": "data", "rel": "../a"}})
            )
            .is_err()
        );
    }

    #[test]
    fn the_policy_root_itself_cannot_be_named() {
        // `PathRef.rel` is never empty, so a mount or subvolume is always at
        // least one component below its root.
        let root = serde_json::json!({"root": "data", "rel": ""});
        assert!(params::<BtrfsSubvolumesParams>(serde_json::json!({"mount": root})).is_err());
        assert!(params::<BtrfsUsageParams>(serde_json::json!({"mount": root})).is_err());
        assert!(params::<BtrfsSubvolumeShowParams>(serde_json::json!({"path": root})).is_err());
        assert!(
            params::<BtrfsSnapshotParams>(
                serde_json::json!({"subvolume": root, "slug": "x", "role": "admin"})
            )
            .is_err()
        );
    }

    #[test]
    fn gen_is_the_wire_name() {
        let v = serde_json::to_value(BtrfsSubvolume {
            id: 1,
            generation: 2,
            top_level: 5,
            rel_path: "a".into(),
        })
        .unwrap();
        assert_eq!(v["gen"], 2);
        assert!(v.get("generation").is_none());
    }
}
