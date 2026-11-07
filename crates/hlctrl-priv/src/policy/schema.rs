//! The policy file's shape (§5.2), as serde types.
//!
//! `deny_unknown_fields` is on **every** table: an unknown key fails the load,
//! because a dropped block entry would fail open. These types are also the
//! wire shape of `meta.policy_get`, so the controller reads exactly what the
//! node validated.
//!
//! Field-level grammar (names, grant keys) is validated on decode by the
//! newtypes in [`crate::proto::types`]; cross-field rules (forbidden roots,
//! overlaps, undefined profiles, patterns) are [`super::Policy::from_file`]'s.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::proto::types::{NameError, ProfileName, ProjectName, RootName, ServiceName};

/// The one policy version this build reads.
pub const POLICY_VERSION: u32 = 1;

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
    /// §10.6; default true.
    #[serde(default = "default_true")]
    pub exec_into_privileged: bool,
    #[serde(default)]
    pub roots: BTreeMap<RootName, RootEntry>,
    #[serde(default)]
    pub fs: FsSection,
    #[serde(default)]
    pub bind: BindSection,
    /// `compose` (§10.10): what a service's compose definition may set
    /// beyond an ordinary container. Absent, nothing.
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

/// `bind` (§10.3). Absent, only project-local host paths are allowed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BindSection {
    /// Subtrees any project may bind (not devices). Each passes the
    /// forbidden-path test of a root.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Profiles applied to every project.
    #[serde(default)]
    pub global_profiles: Vec<ProfileName>,
    #[serde(default)]
    pub profiles: BTreeMap<ProfileName, BindProfile>,
    /// `"project"` or `"project/service"` → profiles.
    #[serde(default)]
    pub grants: BTreeMap<GrantKey, Vec<ProfileName>>,
    /// Compiled-in bind classes enabled on this node, by name
    /// ([`super::classes::BindClass`]); every project and service gets them.
    /// An unknown name fails the load.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<String>,
    /// `"project"` or `"project/service"`: the vetted docker-socket proxies
    /// allowed a write tier (§10.3). A read-tier proxy needs no entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_proxies: Vec<GrantKey>,
}

/// `bind.profiles.<name>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BindProfile {
    /// Host-path entries under `/dev`.
    #[serde(default)]
    pub devices: Vec<String>,
    /// Host-path entries for every other kind.
    #[serde(default)]
    pub sources: Vec<String>,
    /// A `volume_bind` of a source must be `read_only: true`.
    #[serde(default)]
    pub read_only: bool,
    /// A source this profile admits may contain `secrets/` directories and
    /// other projects' directories (a backup service reading whole pools).
    /// Read-only or read-write as `read_only` says: read-write lets the
    /// service write anywhere under the source. May be granted only to
    /// `project/service` keys, never in `global_profiles`.
    #[serde(default)]
    pub contains_secrets: bool,
    /// The sources are docker's own image or container state (beneath
    /// `.../docker/system/{image,containers}`), which the `docker_system`
    /// floor otherwise refuses. Requires `read_only`, no `devices`, and may
    /// be granted only to `project/service` keys.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub docker_state: bool,
}

/// `compose` (§10.10). Absent or empty, no service may set any of the
/// container capabilities the compose content check polices.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ComposeSection {
    /// `"project/service"` → what that one service may set. A bare
    /// `project` key fails the load.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grants: BTreeMap<GrantKey, CapGrant>,
    /// `compose.pull_budget_secs`: the longest, in seconds, all the image
    /// pulls of one compose operation may take together. Absent, 15
    /// minutes; at least 1 and at most 7200 (two hours), else the load
    /// fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_budget_secs: Option<u64>,
    /// Existing networks, by docker name, every service on the node may
    /// attach to, admitted exactly as a grant's
    /// [`networks`](CapGrant::networks) entry admits one (a shared proxy or
    /// egress network). Not `host`, `none` or `default`, else the load fails.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
}

impl ComposeSection {
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty() && self.pull_budget_secs.is_none() && self.networks.is_empty()
    }
}

/// `compose.grants.<project/service>`: an enumeration of allowances, each
/// off unless set. There is no flag that allows everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CapGrant {
    /// When set, the grant applies only while the service's rendered
    /// `image` is exactly this string and it has no `build` section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// `privileged: true`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub privileged: bool,
    /// `cap_add` entries, each a capability name without `CAP_`, upper case
    /// (`NET_ADMIN`); `ALL` is refused (grant `privileged`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cap_add: Vec<String>,
    /// `network_mode: host`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_network: bool,
    /// `pid: host`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_pid: bool,
    /// `ipc: host`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_ipc: bool,
    /// `uts: host`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_uts: bool,
    /// `cgroup: host`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_cgroup: bool,
    /// `userns_mode: host`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_userns: bool,
    /// A `security_opt` entry that disables confinement (`*unconfined*`,
    /// `label=disable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unconfined: bool,
    /// `device_cgroup_rules`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub device_cgroup_rules: bool,
    /// Any device request: `gpus`, `deploy.resources.reservations.devices`
    /// (GPUs and other CDI devices) and CDI names in `devices`, whatever
    /// they name or count, and a `runtime` other than `runc`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gpu: bool,
    /// The named devices the service may request, each an exact CDI device
    /// name (`vendor.com/class=name`, e.g. `nvidia.com/gpu=0`): a CDI name
    /// in `devices`, or a `device_ids` entry of a `gpus` or
    /// `deploy.resources.reservations.devices` request with no `count`
    /// (driver `cdi`: the id itself; driver `nvidia` or none:
    /// `nvidia.com/gpu=<id>`). Host device nodes (`/dev/...`) are
    /// `bind.profiles.<name>.devices`, not this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    /// `group_add` entries, each a group name or numeric id, matched
    /// exactly. A YAML integer (`44`) reads as its decimal text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_add: Vec<String>,
    /// Named volumes, by docker name, the service may mount although they
    /// are not its project's own: external, created by hand (no compose
    /// project label) or labelled with another project.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<String>,
    /// Existing networks, by docker name, the service may attach to although
    /// they are not its project's own (external, created by hand or
    /// labelled with another project) or although their driver or options
    /// are not a plain bridge's (`macvlan`, a named host bridge, ...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// `annotations`: OCI annotations, which a runtime other than runc can
    /// act on (CDI device injection included).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub annotations: bool,
    /// A `logging` driver that sends the log off the node (`syslog`, `gelf`,
    /// `fluentd`, a plugin, ...), or a logging option outside the local
    /// drivers' harmless ones (an address, a socket path).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub logging: bool,
    /// A negative `oom_score_adj` or `oom_kill_disable: true`: the container
    /// is spared by the OOM killer, so the host kills other processes first.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub oom: bool,
}

/// A `bind.grants` key: a project, or a service of one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub enum GrantKey {
    Project(ProjectName),
    Service(ProjectName, ServiceName),
}

impl GrantKey {
    /// Parse `project` or `project/service`.
    ///
    /// # Errors
    ///
    /// [`NameError`] from either name's grammar, or for a second `/`.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        match s.split_once('/') {
            None => Ok(GrantKey::Project(ProjectName::parse(s)?)),
            Some((project, service)) => Ok(GrantKey::Service(
                ProjectName::parse(project)?,
                ServiceName::parse(service)?,
            )),
        }
    }

    /// The project the key names.
    pub fn project(&self) -> &ProjectName {
        match self {
            GrantKey::Project(p) | GrantKey::Service(p, _) => p,
        }
    }
}

impl TryFrom<String> for GrantKey {
    type Error = NameError;
    fn try_from(s: String) -> Result<Self, NameError> {
        Self::parse(&s)
    }
}

impl From<GrantKey> for String {
    fn from(k: GrantKey) -> String {
        k.to_string()
    }
}

impl fmt::Display for GrantKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrantKey::Project(p) => write!(f, "{p}"),
            GrantKey::Service(p, s) => write!(f, "{p}/{s}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_keys() {
        assert_eq!(
            GrantKey::parse("monitoring").unwrap(),
            GrantKey::Project(ProjectName::parse("monitoring").unwrap())
        );
        let k = GrantKey::parse("scrutiny/Scrutiny.1").unwrap();
        assert!(matches!(k, GrantKey::Service(..)));
        assert_eq!(k.to_string(), "scrutiny/Scrutiny.1");
        for bad in ["", "A/b", "a/b/c", "a/", "/b"] {
            assert!(GrantKey::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unknown_keys_fail_everywhere() {
        let bad: Result<FsSection, _> = serde_json::from_value(serde_json::json!({
            "allow_paths": [], "alow_paths": ["/x"]
        }));
        assert!(bad.is_err());
        let bad: Result<BindProfile, _> =
            serde_json::from_value(serde_json::json!({"source": ["/x"]}));
        assert!(bad.is_err());
        let bad: Result<CapGrant, _> = serde_json::from_value(serde_json::json!({"all": true}));
        assert!(bad.is_err());
        let bad: Result<ComposeSection, _> =
            serde_json::from_value(serde_json::json!({"global": {}}));
        assert!(bad.is_err());
    }
}
