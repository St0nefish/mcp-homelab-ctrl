//! Plain-data storage specification structs.
//!
//! These describe *what* a project wants from ZFS/btrfs-backed storage — a
//! dataset name and mountpoint, a subvolume path, a snapshot retention
//! policy — with no behaviour attached. They were originally defined (and
//! validated) directly in `hlctrl-deploy`'s `config` module, scoped to that
//! crate's per-project `deploy.json`. They live here now so the rest of
//! `hlctrl-core`'s filesystem layer (guard, path, model, traits, backends)
//! can share the same vocabulary without depending on `hlctrl-deploy`.
//!
//! Field names are unchanged from the originals so existing `deploy.json`
//! files and JSON fixtures continue to parse identically.
//!
//! **Validation stayed behind.** The original `validate()` methods on these
//! structs returned `hlctrl_deploy::error::DeployError`, a type this crate
//! does not (and must not) depend on. `hlctrl-deploy::config` re-exports
//! these structs and supplies `DeployError`-returning validation via free
//! functions there instead — see `hlctrl-deploy/src/config.rs`.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Free-form ZFS dataset property map, e.g. `{"compression": "lz4"}`.
pub type ZfsProperties = HashMap<String, String>;

fn default_owner_root() -> String {
    "root".to_string()
}

fn default_snapshot_keep() -> u32 {
    5
}

/// The deploy rollback anchor's prefix.
///
/// Deliberately **not** unified with the pre-operation prefix
/// ([`crate::fs::preop::PRE_OP_SNAPSHOT_PREFIX`]): the two mark snapshots with
/// different lifetimes. A `deploy-` snapshot is a long-lived rollback point,
/// rotated by count and keyed on by `hlctrl-deploy`'s foreign-prefix rollback
/// guard; a `pre-` snapshot is ephemeral and reaped by `fs-dredge` on a TTL.
/// Giving them one prefix would let dredge reap deploy's rollback points and
/// render that guard inert.
fn default_snapshot_prefix() -> String {
    "deploy".to_string()
}

/// Snapshot retention policy: how many rotating snapshots to keep and what
/// prefix to tag them with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRetentionConfig {
    #[serde(default = "default_snapshot_keep")]
    pub keep: u32,
    #[serde(default = "default_snapshot_prefix")]
    pub prefix: String,
}

impl Default for SnapshotRetentionConfig {
    fn default() -> Self {
        Self {
            keep: 5,
            prefix: "deploy".to_string(),
        }
    }
}

/// A single ZFS dataset a project wants provisioned and mounted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetConfig {
    pub name: String,
    pub mountpoint: String,
    #[serde(default = "default_owner_root")]
    pub owner: String,
    #[serde(default = "default_owner_root")]
    pub group: String,
    #[serde(default)]
    pub properties: ZfsProperties,
}

/// A single btrfs subvolume a project wants provisioned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubvolumeConfig {
    pub path: String,
    #[serde(default = "default_owner_root")]
    pub owner: String,
    #[serde(default = "default_owner_root")]
    pub group: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_retention_default_matches_original_values() {
        let config = SnapshotRetentionConfig::default();
        assert_eq!(config.keep, 5);
        assert_eq!(config.prefix, "deploy");
    }

    #[test]
    fn snapshot_retention_round_trips_through_json() {
        let json = r#"{"keep":10,"prefix":"auto"}"#;
        let parsed: SnapshotRetentionConfig = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.keep, 10);
        assert_eq!(parsed.prefix, "auto");
        let reserialized = serde_json::to_string(&parsed).unwrap();
        let reparsed: SnapshotRetentionConfig = serde_json::from_str(&reserialized).unwrap();
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn snapshot_retention_applies_defaults() {
        let parsed: SnapshotRetentionConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, SnapshotRetentionConfig::default());
    }

    #[test]
    fn snapshot_retention_rejects_unknown_field() {
        let err = serde_json::from_str::<SnapshotRetentionConfig>(r#"{"keeps":1}"#).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn dataset_config_round_trips_through_json() {
        let json = r#"{
            "name": "tank/apps/myapp",
            "mountpoint": "/opt/myapp",
            "owner": "deploy",
            "group": "deploy",
            "properties": {"compression": "lz4"}
        }"#;
        let parsed: DatasetConfig = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.name, "tank/apps/myapp");
        assert_eq!(parsed.mountpoint, "/opt/myapp");
        assert_eq!(parsed.owner, "deploy");
        assert_eq!(parsed.group, "deploy");
        assert_eq!(
            parsed.properties.get("compression").map(String::as_str),
            Some("lz4")
        );
        let reserialized = serde_json::to_string(&parsed).unwrap();
        let reparsed: DatasetConfig = serde_json::from_str(&reserialized).unwrap();
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn dataset_config_applies_owner_group_defaults() {
        let json = r#"{"name": "tank/apps/myapp", "mountpoint": "/opt/myapp"}"#;
        let parsed: DatasetConfig = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.owner, "root");
        assert_eq!(parsed.group, "root");
        assert!(parsed.properties.is_empty());
    }

    #[test]
    fn subvolume_config_round_trips_through_json() {
        let json = r#"{"path": "/mnt/data/myapp", "owner": "deploy", "group": "deploy"}"#;
        let parsed: SubvolumeConfig = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.path, "/mnt/data/myapp");
        assert_eq!(parsed.owner, "deploy");
        assert_eq!(parsed.group, "deploy");
        let reserialized = serde_json::to_string(&parsed).unwrap();
        let reparsed: SubvolumeConfig = serde_json::from_str(&reserialized).unwrap();
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn subvolume_config_applies_owner_group_defaults() {
        let json = r#"{"path": "/mnt/data/myapp"}"#;
        let parsed: SubvolumeConfig = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.owner, "root");
        assert_eq!(parsed.group, "root");
    }

    #[test]
    fn subvolume_config_rejects_unknown_field() {
        let err =
            serde_json::from_str::<SubvolumeConfig>(r#"{"path": "/x", "bogus": 1}"#).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }
}
