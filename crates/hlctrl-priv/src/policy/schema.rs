//! The policy file's shape (§5.2), as serde types.
//!
//! `deny_unknown_fields` is on **every** table: an unknown key fails the load,
//! because a dropped block entry would fail open. These types are also the
//! wire shape of `meta.policy_get`, so the controller reads exactly what the
//! node validated.
//!
//! Field-level grammar (names) is validated on decode by the newtypes in
//! [`crate::proto::types`]; cross-field rules (forbidden roots, overlaps,
//! patterns) are [`super::Policy::from_file`]'s.
//!
//! The keys that held per-project allowlists (`exec_into_privileged`,
//! `bind`, `compose.grants`, `compose.networks`) are [`Retired`]: they load
//! and are ignored with a [`PolicyWarning`].

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::proto::types::RootName;

/// The one policy version this build reads.
pub const POLICY_VERSION: u32 = 1;

/// The serde default of the `docker` module's mount `RW` fields.
#[cfg(feature = "server")]
pub(crate) fn default_true() -> bool {
    true
}

/// `/etc/hlctrl/policy.yaml`, parsed but not yet validated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    /// Must be [`POLICY_VERSION`].
    pub version: u32,
    /// The `hlctrl` account's uid; not 0.
    pub peer_uid: u32,
    /// `exec_into_privileged`: retired ([`Retired`]).
    #[serde(rename = "exec_into_privileged", default, skip_serializing)]
    #[cfg_attr(test, schemars(skip))]
    pub retired_exec: Option<Retired>,
    #[serde(default)]
    pub roots: BTreeMap<RootName, RootEntry>,
    #[serde(default)]
    pub fs: FsSection,
    /// `bind`: retired ([`Retired`]).
    #[serde(rename = "bind", default, skip_serializing)]
    #[cfg_attr(test, schemars(skip))]
    pub retired_bind: Option<Retired>,
    /// `compose` (§10.10): the node's compose facts (the pull budget).
    #[serde(default, skip_serializing_if = "ComposeSection::is_empty")]
    pub compose: ComposeSection,
    /// `helper.update` (§11.2): where signed releases of the helper are
    /// fetched from, and the key they must be signed with. Absent, the op is
    /// `unavailable`. Not part of `meta.policy_get`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateSection>,
    /// How the helper stamps the pre-op snapshots `zfs.snapshot` takes.
    /// Absent, the built-in defaults. Not part of `meta.policy_get`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshots: Option<SnapshotsSection>,
    /// `sanoid.*` (§11.12): the node's opt-in to the sanoid configuration
    /// ops, and where its `sanoid.conf` lives. Absent, every `sanoid.*` op is
    /// refused. Not part of `meta.policy_get`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanoid: Option<SanoidSection>,
    /// `btrfs` (§11.7): where the btrfs subvolume ops may create and delete.
    /// Absent, `btrfs.subvolume_create`, `btrfs.subvolume_delete` and
    /// `btrfs.snapshot_delete` are refused (`denied`, rule
    /// `btrfs_subvolumes`); the reads and the pre-op `btrfs.snapshot` are not
    /// affected. Not part of `meta.policy_get`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btrfs: Option<BtrfsSection>,
}

/// `btrfs`: the opt-in of the btrfs subvolume ops.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BtrfsSection {
    /// Path subtrees (allow grammar, each at or beneath a root) in which a
    /// subvolume may be created or deleted and a `pre-` snapshot deleted.
    /// The `fs` path rules apply as well; this list only narrows them.
    #[serde(default)]
    pub subvolumes: Vec<String>,
}

/// `sanoid`: the opt-in of the `sanoid.*` ops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SanoidSection {
    /// Absolute, normalized path of the node's `sanoid.conf`: a regular file
    /// named exactly `sanoid.conf` (sanoid reads `<configdir>/sanoid.conf`),
    /// in a directory that also holds `sanoid.defaults.conf`.
    pub config: String,
}

/// `snapshots`: the pre-op snapshot stamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SnapshotsSection {
    /// The `dredge:ttl` each pre-op ZFS snapshot is created with when the
    /// request names no `ttl` and its dataset sets or inherits none
    /// ([`super::SnapshotTtl`]: `<n><unit>`,
    /// unit one of `s m h d w y`).
    /// Absent, [`super::DEFAULT_PRE_SNAPSHOT_TTL`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_ttl: Option<String>,
}

/// `update`: the release source of `helper.update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpdateSection {
    /// The generic package base, `https://<host>/api/packages/<owner>/generic`:
    /// `https` only, no userinfo, query, fragment or trailing `/`.
    pub registry_url: String,
    /// Standard base64 of the raw 32-byte Ed25519 public key every release
    /// must be signed with.
    pub public_key: String,
    #[serde(default)]
    pub channel: UpdateChannel,
}

/// Which releases `helper.update` installs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    /// The released `hlctrl-priv/<version>` packages.
    #[default]
    Release,
}

/// `roots.<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RootEntry {
    /// Absolute, normalized; an existing directory with no symlink
    /// component; not forbidden (§5.4).
    pub path: String,
    /// Compose projects live at `<path>/<project>/`.
    #[serde(default)]
    pub projects: bool,
}

/// `fs`: today's `FsRules` shape. Absent or empty, nothing is readable or
/// writable (§5.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FsSection {
    /// Path subtrees reads and writes are allowed in (allow grammar). Each
    /// must lie at or beneath a root.
    #[serde(default)]
    pub allow_paths: Vec<String>,
    /// Path subtrees refused regardless (block grammar).
    #[serde(default)]
    pub block_paths: Vec<String>,
    /// Dataset subtrees mutations are allowed on (allow grammar).
    #[serde(default)]
    pub allow_datasets: Vec<String>,
    /// Dataset subtrees refused regardless (block grammar).
    #[serde(default)]
    pub block_datasets: Vec<String>,
    /// Files the controller serves masked. The helper validates the path
    /// pattern; the glob fields are the controller's (`RedactSpec`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redact: Vec<RedactRule>,
}

/// Whether a redacted file may carry inline secret values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum InlineSecrets {
    #[default]
    Allow,
    Deny,
}

/// One `fs.redact` entry: the same fields and semantics as today's
/// `RedactRule`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RedactRule {
    /// Path pattern, allow grammar, matched against the file exactly.
    pub path: String,
    #[serde(default)]
    pub mask_keys: Vec<String>,
    #[serde(default)]
    pub mask_paths: Vec<String>,
    #[serde(default)]
    pub unmask_keys: Vec<String>,
    #[serde(default)]
    pub unmask_paths: Vec<String>,
    #[serde(default)]
    pub inline_secrets: InlineSecrets,
}

/// `compose` (§10.10): the node's compose facts. Absent or empty, the
/// defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ComposeSection {
    /// `compose.pull_budget_secs`: the longest, in seconds, all the image
    /// pulls of one compose operation may take together. Absent, 15
    /// minutes; at least 1 and at most 7200 (two hours), else the load
    /// fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_budget_secs: Option<u64>,
    /// `compose.grants`: retired ([`Retired`]).
    #[serde(rename = "grants", default, skip_serializing)]
    #[cfg_attr(test, schemars(skip))]
    pub retired_grants: Option<Retired>,
    /// `compose.networks`: retired ([`Retired`]).
    #[serde(rename = "networks", default, skip_serializing)]
    #[cfg_attr(test, schemars(skip))]
    pub retired_networks: Option<Retired>,
}

impl ComposeSection {
    /// Nothing that is read is set (a retired key does not count).
    pub fn is_empty(&self) -> bool {
        self.pull_budget_secs.is_none()
    }
}

/// A key this release no longer reads: it loads, whatever its value, and is
/// ignored with a [`PolicyWarning`]. Never serialized. Every other unknown
/// key still fails the load.
///
/// The retired keys are the per-project allowlists node policy used to
/// hold. Node policy cannot tell the owner from a grant token, so it holds
/// only the node's own facts and the floor every caller shares; what a
/// tenant may use outside its project is its grant's allowance (and the
/// server's `shared` set), and an admin needs no entry at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Retired;

impl<'de> Deserialize<'de> for Retired {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        serde::de::IgnoredAny::deserialize(d)?;
        Ok(Retired)
    }
}

/// A warning about a policy that loaded: a retired key it still sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PolicyWarning {
    /// The key, dotted (`bind`, `compose.grants`).
    pub key: String,
    /// What is ignored, and where it is configured now.
    pub message: String,
}

impl fmt::Display for PolicyWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.key, self.message)
    }
}

impl PolicyFile {
    /// One warning per retired key the file sets, in file-schema order.
    pub fn retired_warnings(&self) -> Vec<PolicyWarning> {
        let warn = |key: &str, message: &str| PolicyWarning {
            key: key.to_string(),
            message: message.to_string(),
        };
        let mut out = Vec::new();
        if self.retired_exec.is_some() {
            out.push(warn(
                "exec_into_privileged",
                "retired and ignored: an admin may exec into a privileged container; a \
                 tenant needs `exec_privileged` in its grant's allowance",
            ));
        }
        if self.retired_bind.is_some() {
            out.push(warn(
                "bind",
                "retired and ignored: an admin's binds need no node policy; a tenant's host \
                 paths outside its project come from its grant's allowance (`binds`, \
                 `bind_classes`, `devices`, `socket_proxy`, `secret_mounts`) or the server's \
                 `shared` set",
            ));
        }
        if self.compose.retired_grants.is_some() {
            out.push(warn(
                "compose.grants",
                "retired and ignored: an admin needs no grant; a tenant's capabilities, \
                 volumes, networks and image pin come from its grant's allowance \
                 (`privileged`, `cap_add`, `volumes`, `networks`, `image`, ...)",
            ));
        }
        if self.compose.retired_networks.is_some() {
            out.push(warn(
                "compose.networks",
                "retired and ignored: an admin attaches to any network; a tenant's shared \
                 networks come from `server.yaml` `shared.nodes.<node>.networks` or its \
                 grant's `networks`",
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every retired key loads, whatever its value, warns once, and is never
    /// written back.
    #[test]
    fn retired_keys_load_with_warnings() {
        let file: PolicyFile = serde_json::from_value(serde_json::json!({
            "version": 1, "peer_uid": 1000,
            "exec_into_privileged": false,
            "bind": {"allow": ["/srv"], "profiles": {"x": {"sources": ["/y"]}}},
            "compose": {"grants": {"a/b": {"privileged": true}}, "networks": ["lan"],
                        "pull_budget_secs": 60}
        }))
        .unwrap();
        let keys: Vec<String> = file.retired_warnings().into_iter().map(|w| w.key).collect();
        assert_eq!(
            keys,
            [
                "exec_into_privileged",
                "bind",
                "compose.grants",
                "compose.networks"
            ]
        );
        let back = serde_json::to_value(&file).unwrap();
        assert!(back.get("bind").is_none() && back.get("exec_into_privileged").is_none());
        assert_eq!(back["compose"], serde_json::json!({"pull_budget_secs": 60}));
        let plain: PolicyFile =
            serde_json::from_value(serde_json::json!({"version": 1, "peer_uid": 1000})).unwrap();
        assert!(plain.retired_warnings().is_empty());
    }

    #[test]
    fn unknown_keys_fail_everywhere() {
        let bad: Result<FsSection, _> = serde_json::from_value(serde_json::json!({
            "allow_paths": [], "alow_paths": ["/x"]
        }));
        assert!(bad.is_err());
        let bad: Result<ComposeSection, _> =
            serde_json::from_value(serde_json::json!({"global": {}}));
        assert!(bad.is_err());
        // A retired section's sibling that never existed still fails.
        let bad: Result<PolicyFile, _> = serde_json::from_value(serde_json::json!({
            "version": 1, "peer_uid": 1000, "binds": {}
        }));
        assert!(bad.is_err());
    }
}
