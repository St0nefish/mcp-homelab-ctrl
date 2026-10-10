//! Typed params and results of the `btrfs.*` ops (§11.7).

use serde::{Deserialize, Serialize};

use super::method::Method;
use super::ops::{NoParams, Op};
use super::types::{Mutated, PathRef, PreOpSlug};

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
}

/// The subvolumes below the mount, and what the listing left out.
///
/// `hidden` counts rows the path policy dropped (their names are not given).
/// `unreadable` counts rows of the filesystem-wide `btrfs subvolume list`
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
                serde_json::json!({"subvolume": {"root": "data", "rel": "a"}, "slug": s}),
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
            params::<BtrfsSnapshotParams>(serde_json::json!({"subvolume": root, "slug": "x"}))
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
