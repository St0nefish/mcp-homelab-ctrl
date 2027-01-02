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
//! `bind`, `compose.grants`, `compose.networks`) are unknown keys like any
//! other: a policy that sets one fails the load, and [`retired_key`] names
//! where its content is configured now.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::proto::types::RootName;

/// The one policy version this build reads.
pub const POLICY_VERSION: u32 = 1;

/// A serde default of `true`, for the helper's docker parsers.
#[cfg(feature = "server")]
pub(crate) fn default_true() -> bool {
    true
}

// A null value (a bare `key:`, or `~`) for a table or list is its default,
// as an absent key is: `roots:` with every entry commented out is no roots.
use crate::yaml::null_default;

/// `/etc/hlctrl/policy.yaml`, parsed but not yet validated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    /// Must be [`POLICY_VERSION`].
    pub version: u32,
    /// The `hlctrl` account's uid; not 0.
    pub peer_uid: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub roots: BTreeMap<RootName, RootEntry>,
    #[serde(default, deserialize_with = "null_default")]
    pub fs: FsSection,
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
    /// `kube.*` (§11.15): the node's opt-in to the reads of its k3s. Absent,
    /// every `kube.*` op is `unavailable`. Not part of `meta.policy_get`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<KubernetesSection>,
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
    #[serde(default, deserialize_with = "null_default")]
    pub subvolumes: Vec<String>,
}

/// `kubernetes`: the opt-in of the `kube.*` ops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubernetesSection {
    /// Absolute, normalized path of the directory that holds one kustomize
    /// directory per application. The values under each one's `secrets/` are
    /// scrubbed from what the `kube.*` ops return.
    pub manifests: String,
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SnapshotsSection {
    /// The retention TTL each pre-op ZFS snapshot is created with when the
    /// request names no `ttl` and its dataset sets or inherits none
    /// ([`super::SnapshotTtl`]: `<n><unit>`,
    /// unit one of `s m h d w y`).
    /// Absent, [`super::DEFAULT_PRE_SNAPSHOT_TTL`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_ttl: Option<String>,
    /// The ZFS user property the node's snapshot reaper reads a `pre-`
    /// snapshot's retention TTL from (`ns:name`, [`super::TtlProperty`]); its
    /// namespace is reserved to the admin. Absent,
    /// [`super::DEFAULT_TTL_PROPERTY`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_property: Option<String>,
}

/// `update`: the release source of `helper.update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpdateSection {
    /// The releases download base, the URL a release tag and asset name are
    /// appended to: on GitHub `https://github.com/<owner>/<repo>/releases/download`.
    /// `https` only, no userinfo, query, fragment or trailing `/`.
    pub releases_url: String,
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
    /// The published `v<version>` releases.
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

/// `fs`: the `FsRules` shape. Absent or empty, nothing is readable or
/// writable (§5.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FsSection {
    /// Path subtrees reads and writes are allowed in (allow grammar). Each
    /// must lie at or beneath a root.
    #[serde(default, deserialize_with = "null_default")]
    pub allow_paths: Vec<String>,
    /// Path subtrees refused regardless (block grammar).
    #[serde(default, deserialize_with = "null_default")]
    pub block_paths: Vec<String>,
    /// Dataset subtrees mutations are allowed on (allow grammar).
    #[serde(default, deserialize_with = "null_default")]
    pub allow_datasets: Vec<String>,
    /// Dataset subtrees refused regardless (block grammar).
    #[serde(default, deserialize_with = "null_default")]
    pub block_datasets: Vec<String>,
    /// Files the controller serves masked. The helper validates the path
    /// pattern; the glob fields are the controller's (`RedactSpec`).
    #[serde(
        default,
        deserialize_with = "null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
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

/// One `fs.redact` entry: the same fields and semantics as
/// `RedactRule`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RedactRule {
    /// Path pattern, allow grammar, matched against the file exactly.
    pub path: String,
    #[serde(default, deserialize_with = "null_default")]
    pub mask_keys: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub mask_paths: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub unmask_keys: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub unmask_paths: Vec<String>,
    #[serde(default)]
    pub inline_secrets: InlineSecrets,
}

/// The keys that held the per-project allowlists node policy no longer
/// has, dotted (`bind`, `compose.grants`), each with where its content is
/// configured now. Node policy cannot tell the owner from a grant token, so
/// it holds only the node's own facts and the floor every caller shares;
/// what a tenant may use outside its project is its grant's allowance (and
/// the server's `shared` set), and an admin needs no entry at all.
///
/// They are not part of the schema: a policy that sets one fails the load
/// like any unknown key. The loader only uses this table to say so.
pub const RETIRED_KEYS: &[(&str, &str)] = &[
    (
        "exec_into_privileged",
        "an admin may exec into a privileged container; a tenant needs \
         `exec_privileged: true` on its grant's allow rule",
    ),
    (
        "bind",
        "an admin's binds need no node policy; a tenant's host paths outside its \
         project go in its grant's compose allowance (`binds`, `bind_classes`, \
         `devices`, `secret_mounts`) or the `server.yaml` `shared` \
         section",
    ),
    (
        "compose.grants",
        "an admin needs no grant; a tenant's capabilities, volumes and networks go in \
         its grant's compose allowance (`privileged`, `cap_add`, `volumes`, \
         `networks`, ...)",
    ),
    (
        "compose.networks",
        "an admin attaches to any network; a tenant's shared networks go in the \
         `server.yaml` `shared` section (`shared.nodes.<node>.networks`) or its \
         grant's compose allowance (`networks`)",
    ),
    (
        "compose.pull_budget_secs",
        "the helper pulls no image of its own accord and pins none (no image is \
         held to a digest); run `pull` before `up` to fetch the newest image",
    ),
    (
        "update.registry_url",
        "`update.releases_url` names where releases are downloaded from: the GitHub \
         releases download base, `https://github.com/<owner>/<repo>/releases/download`",
    ),
];

/// Where the content of retired key `key` (dotted) is configured now, when
/// it is one of [`RETIRED_KEYS`].
pub fn retired_key(key: &str) -> Option<&'static str> {
    RETIRED_KEYS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, moved)| *moved)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every retired key is an unknown key: the typed parse refuses it.
    #[test]
    fn retired_keys_are_unknown() {
        for v in [
            serde_json::json!({"version": 1, "peer_uid": 1000, "exec_into_privileged": false}),
            serde_json::json!({"version": 1, "peer_uid": 1000, "bind": {"allow": ["/srv"]}}),
            serde_json::json!({"version": 1, "peer_uid": 1000, "compose": {"grants": {}}}),
            serde_json::json!({"version": 1, "peer_uid": 1000, "compose": {"networks": []}}),
            serde_json::json!({"version": 1, "peer_uid": 1000, "compose": {"pull_budget_secs": 60}}),
            serde_json::json!({"version": 1, "peer_uid": 1000, "update": {"registry_url": "https://g/x", "public_key": "x"}}),
        ] {
            assert!(
                serde_json::from_value::<PolicyFile>(v.clone()).is_err(),
                "{v}"
            );
        }
        for (key, _) in RETIRED_KEYS {
            assert!(retired_key(key).is_some());
        }
        assert!(retired_key("compose.pull_budget_secs").is_some());
        assert!(retired_key("compose").is_none());
    }

    #[test]
    fn unknown_keys_fail_everywhere() {
        let bad: Result<FsSection, _> = serde_json::from_value(serde_json::json!({
            "allow_paths": [], "alow_paths": ["/x"]
        }));
        assert!(bad.is_err());
        // A retired section's sibling that never existed still fails.
        let bad: Result<PolicyFile, _> = serde_json::from_value(serde_json::json!({
            "version": 1, "peer_uid": 1000, "binds": {}
        }));
        assert!(bad.is_err());
    }
}
