//! Static node inventory — loads and queries `inventory/nodes.yaml`.
//!
//! The YAML top-level key is `nodes:`, a map of name → [`NodeEntry`].
//! Fields `context` and `docker_root` are nullable (firewall/switch nodes set
//! them to `null`).  `enabled` defaults to `true` when absent, and so does
//! `helper`: a node without the `hlctrl-priv` helper (a firewall) sets
//! `helper: false` and is never contacted by a docker or helper scan.

use std::path::Path;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::error::{HlError, Result};
pub use crate::fs::capability::Filesystem;
use crate::node_policy::NODE_POLICY_PATH;
use crate::types::{NodeInfo, NodesResult};

// ---------------------------------------------------------------------------
// Default helpers
// ---------------------------------------------------------------------------

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Public structs
// ---------------------------------------------------------------------------

/// The redact rule and its inline-secrets switch: one definition, the node
/// policy's (`fs.redact`, §5.2 of `docs/node-privileged-helper.md`).
pub use hlctrl_priv::policy::schema::{InlineSecrets, RedactRule};

/// A single node entry as stored in `nodes.yaml`.
///
/// Unknown keys are **tolerated**, deliberately: the real `nodes.yaml` lives
/// in another repository and carries fields this tool has no opinion about,
/// so `deny_unknown_fields` here would make an inventory this code can read
/// perfectly well fail to load. These keys are refused: `fs_rules`, which
/// moved to the node policy ([`NODE_POLICY_PATH`]), a key spelled close to it,
/// and the boolean `zfs`, which `filesystem` replaced — see the hand-written
/// [`Deserialize`] below. A `filesystem` value outside `zfs | btrfs |
/// directory` fails the load too: read as "no snapshots", a typo would turn
/// off the node's pre-write snapshots without a word.
#[derive(Debug, Clone, Serialize)]
pub struct NodeEntry {
    /// Docker context name, or `null` for non-docker nodes (e.g. firewall).
    #[serde(default)]
    pub context: Option<String>,
    /// Primary SSH hostname.
    pub ssh_host: String,
    /// Human SSH user (not the deploy/connection user).
    pub ssh_user: String,
    /// Additional hostnames/IPs for this node (allowlist use).
    #[serde(default)]
    pub ssh_aliases: Vec<String>,
    /// Absolute path to docker data root, or `null` for non-docker nodes.
    #[serde(default)]
    pub docker_root: Option<String>,
    /// What the node's project roots live on: `zfs`, `btrfs` or
    /// `directory` (any other filesystem, with no snapshots or datasets).
    /// Defaults to `directory` when absent; any other value fails the load.
    /// This declaration is the only source: nothing detects it at runtime
    /// (the helper's `meta.hello` features are only cross-checked against
    /// it, [`crate::fs::capability::features_mismatch`]). What it lets the
    /// node do is [`Filesystem::supports`].
    #[serde(default)]
    pub filesystem: Filesystem,
    /// High-level workload classifications.
    #[serde(default)]
    pub roles: Vec<String>,
    /// When `false`, this node is excluded from tooling and allowlists.
    /// Defaults to `true` when the field is absent.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Whether the node runs the `hlctrl-priv` helper, and with it docker.
    /// Defaults to `true`; set `helper: false` on a node hlctrl reaches
    /// through no helper (a firewall). Such a node is never contacted by a
    /// docker, compose or helper scan. Independent of `docker_root`, which is
    /// optional on a docker node and only feeds the compose-path fallback.
    #[serde(default = "default_true")]
    pub helper: bool,
    /// The node's LAN address: what the compose standards expect a
    /// published port to bind (rule `standards:port_bind`). Optional, no
    /// default: absent, a port's address is not compared with it (a port
    /// on every interface is still a finding). Must parse as an IPv4 or
    /// IPv6 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_ip: Option<std::net::IpAddr>,
    /// The node runs k3s, and its helper may read it (the node policy's
    /// `kubernetes` section). Defaults to `false`. Docker is asked all the
    /// same: a node may run both.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kubernetes: bool,
}

/// The `fs_rules` key with its separators stripped — what [`normalize_key`]
/// reduces a candidate to before measuring the distance.
const FS_RULES_KEY: &str = "fsrules";

/// How far a normalised key may sit from [`FS_RULES_KEY`] and still be read as
/// a misspelling of it.
///
/// Two edits covers what an operator actually types: a dropped or doubled
/// letter (`fs_rule`, `fs_ruless`), a transposition (`fs_rlues`), a wrong
/// vowel (`fs_rulez`), and the separator and case variants normalisation has
/// already folded away (`fsRules`, `fs-rules`). Three would start reaching
/// unrelated short words.
const FS_RULES_MAX_DISTANCE: usize = 2;

/// Lowercase and drop the separators, so `fs-rules`, `fsRules` and `FS_RULES`
/// all reduce to the same string and cost no edits.
fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Levenshtein distance, iterative two-row form.
fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Whether an unknown node key looks like a misspelling of `fs_rules`.
///
/// Only keys serde did **not** consume reach here, so the correctly spelled
/// key is never a candidate and distance zero — `fsrules`, `fs-rules`,
/// `FS_RULES` — is a misspelling like any other.
///
/// [`NodeEntry`] tolerates unknown keys on purpose. `fs_rules` itself is
/// refused because the rules moved to the node policy, and a misspelling of it
/// is refused for the same reason: an operator who wrote either believes a
/// block entry applies, and none does.
///
/// The check is deliberately narrow: only a near-miss of this one key is an
/// error, so an inventory carrying genuinely unrelated fields still loads.
/// Its limits follow from that. It cannot catch a misspelling further than
/// [`FS_RULES_MAX_DISTANCE`] edits away (`filesystem_rules`, `rules_fs`), it
/// says nothing about a key the operator invented for some *other* subsystem,
/// and it would refuse a real future key that happened to land within two
/// edits of `fsrules` — which is a hard error with a message naming the
/// remedy, not a silent misreading, and is the direction to fail in.
fn is_fs_rules_typo(key: &str) -> bool {
    edit_distance(&normalize_key(key), FS_RULES_KEY) <= FS_RULES_MAX_DISTANCE
}

/// Deserialization shape for [`NodeEntry`]: the known fields, plus whatever
/// else the entry carried.
///
/// Kept separate from `NodeEntry` so the tolerated-unknowns map exists only
/// during the parse — `NodeEntry` itself neither stores nor re-emits it, and
/// its `Serialize` stays the derived one, so the wire format is unchanged.
#[derive(Deserialize)]
struct NodeEntryDe {
    #[serde(default)]
    context: Option<String>,
    ssh_host: String,
    ssh_user: String,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    ssh_aliases: Vec<String>,
    #[serde(default)]
    docker_root: Option<String>,
    /// Read as a string first, so an unknown value gets an error naming the
    /// accepted ones ([`parse_filesystem`]).
    #[serde(default)]
    filesystem: Option<String>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    roles: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    helper: bool,
    #[serde(default)]
    lan_ip: Option<String>,
    #[serde(default)]
    kubernetes: bool,
    /// Every key above that is not one of the above. Tolerated, except for
    /// `fs_rules` and a near-miss of it (see [`is_fs_rules_typo`]) and the
    /// legacy `zfs` boolean.
    #[serde(flatten)]
    unknown: std::collections::BTreeMap<String, serde::de::IgnoredAny>,
}

impl<'de> Deserialize<'de> for NodeEntry {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let de = NodeEntryDe::deserialize(deserializer)?;
        if de.unknown.contains_key("fs_rules") {
            return Err(serde::de::Error::custom(format!(
                "`fs_rules` is no longer read from nodes.yaml. To fix: (1) remove the \
                 `fs_rules` key from this node in nodes.yaml; (2) put its rules in \
                 {NODE_POLICY_PATH} on the node itself, in the `fs:` mapping \
                 (`allow_paths`, `block_paths`, `allow_datasets`, `block_datasets`, \
                 `redact`). The controller reads them from the node's helper."
            )));
        }
        if let Some(key) = de.unknown.keys().find(|k| is_fs_rules_typo(k)) {
            return Err(serde::de::Error::custom(format!(
                "unknown key {key:?} looks like a misspelling of `fs_rules`, which is no \
                 longer read from nodes.yaml: a node's filesystem rules live in its node \
                 policy, {NODE_POLICY_PATH}. Remove the key, or rename it so it is not a \
                 near-miss."
            )));
        }
        if de.unknown.contains_key(LEGACY_ZFS_KEY) {
            return Err(serde::de::Error::custom(format!(
                "the `{LEGACY_ZFS_KEY}` key is no longer read from nodes.yaml. To fix: remove \
                 it and declare what the node's project roots live on with \
                 `filesystem: {FILESYSTEM_VALUES}` (absent means `directory`: no snapshots, \
                 no datasets)."
            )));
        }
        let filesystem = de
            .filesystem
            .as_deref()
            .map(parse_filesystem)
            .transpose()
            .map_err(serde::de::Error::custom)?
            .unwrap_or_default();
        let lan_ip = de
            .lan_ip
            .as_deref()
            .map(|v| {
                v.parse::<std::net::IpAddr>().map_err(|_| {
                    format!("lan_ip {v:?} is not an IP address (write the node's LAN address, e.g. 192.168.1.10)")
                })
            })
            .transpose()
            .map_err(serde::de::Error::custom)?;
        check_ssh_field("ssh_host", &de.ssh_host, &['@', '/'], true)
            .map_err(serde::de::Error::custom)?;
        check_ssh_field("ssh_user", &de.ssh_user, &['@', '/', ':'], false)
            .map_err(serde::de::Error::custom)?;
        Ok(NodeEntry {
            context: de.context,
            ssh_host: de.ssh_host,
            ssh_user: de.ssh_user,
            ssh_aliases: de.ssh_aliases,
            docker_root: de.docker_root,
            filesystem,
            roles: de.roles,
            enabled: de.enabled,
            helper: de.helper,
            lan_ip,
            kubernetes: de.kubernetes,
        })
    }
}

/// Refuse an `ssh_host` or `ssh_user` that ssh could read as something other
/// than a plain host name or login.
///
/// The host is the last argument of the ssh command line, with no `--` before
/// it: a leading `-` would be read as an option, and `user@`, `:port` or an
/// `ssh://` prefix inside it would override the configured user and port. Each
/// is refused (`forbidden` lists the characters, besides whitespace, control
/// characters and a leading `-`, that the field may not contain), never
/// stripped. A host may carry `:` (an IPv6 address, bracketed or not) and `%`
/// (a zone id); a login may not carry `:`.
fn check_ssh_field(
    field: &str,
    value: &str,
    forbidden: &[char],
    is_host: bool,
) -> std::result::Result<(), String> {
    let bad = |why: &str| {
        Err(format!(
            "{field} {value:?} is not accepted: {why}. Use a plain {} \
             (host name, IP address or ssh_config alias) with no `user@`, `ssh://` \
             or option text.",
            if is_host { "host" } else { "login" }
        ))
    };
    if value.is_empty() {
        return bad("it is empty");
    }
    if value.starts_with('-') {
        return bad("it starts with `-`");
    }
    if value.contains("://") {
        return bad("it contains `://`");
    }
    if let Some(c) = value
        .chars()
        .find(|c| c.is_whitespace() || c.is_control() || forbidden.contains(c))
    {
        return bad(&format!("it contains {c:?}"));
    }
    Ok(())
}

/// The boolean key `filesystem` replaced.
const LEGACY_ZFS_KEY: &str = "zfs";

/// The accepted `filesystem` values, as an error message lists them.
const FILESYSTEM_VALUES: &str = "zfs | btrfs | directory";

/// `value` as a [`Filesystem`], or the error naming the accepted values.
///
/// A configured value compared exactly, never trimmed or lowercased, so what
/// loads is what the operator wrote.
fn parse_filesystem(value: &str) -> std::result::Result<Filesystem, String> {
    Filesystem::ALL
        .into_iter()
        .find(|fs| fs.as_str() == value)
        .ok_or_else(|| {
            format!(
                "unknown filesystem {value:?}: expected one of {FILESYSTEM_VALUES} (`directory` \
                 for any filesystem whose snapshots and datasets are not used, such as ext4 \
                 or xfs)"
            )
        })
}

// ---------------------------------------------------------------------------
// File-level wrapper (private — only used for deserialization)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct InventoryFile {
    /// A bare `nodes:` is an empty inventory.
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    nodes: IndexMap<String, NodeEntry>,
}

impl NodeEntry {
    /// The node carries the `hlctrl-priv` helper (and runs docker): its
    /// `helper` is not `false`. A node without one (a firewall) is never
    /// contacted by a docker, compose or helper scan.
    pub fn has_helper(&self) -> bool {
        self.helper
    }
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

/// In-memory representation of the `nodes.yaml` inventory.
pub struct Inventory {
    nodes: IndexMap<String, NodeEntry>,
}

impl Inventory {
    /// Parse inventory from a YAML string.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self> {
        let file: InventoryFile =
            hlctrl_priv::yaml::from_str(s, hlctrl_priv::yaml::Profile::Config)
                .map_err(|e| HlError::Config(format!("nodes.yaml: {e}")))?;
        Ok(Self { nodes: file.nodes })
    }

    /// Load inventory from a file on disk.
    pub fn load(path: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(path)?;
        Self::from_str(&s)
    }

    // -----------------------------------------------------------------------
    // Accessors
    // -----------------------------------------------------------------------

    /// Look up a node by name.
    pub fn get(&self, name: &str) -> Option<&NodeEntry> {
        self.nodes.get(name)
    }

    /// Iterate over all nodes regardless of `enabled` status.
    pub fn all_nodes(&self) -> impl Iterator<Item = (&str, &NodeEntry)> {
        self.nodes.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Iterate over enabled nodes only.
    pub fn enabled_nodes(&self) -> impl Iterator<Item = (&str, &NodeEntry)> {
        self.nodes
            .iter()
            .filter(|(_, v)| v.enabled)
            .map(|(k, v)| (k.as_str(), v))
    }

    /// Iterate over the enabled nodes that carry the `hlctrl-priv` helper:
    /// those not marked `helper: false`. A multi-node docker or helper scan
    /// targets exactly this set and never contacts a helper-less node such as
    /// a firewall. A docker node without a `docker_root` is included.
    pub fn helper_nodes(&self) -> impl Iterator<Item = (&str, &NodeEntry)> {
        self.enabled_nodes().filter(|(_, v)| v.has_helper())
    }

    /// Iterate over node names in file order (for changelog validation, etc.).
    pub fn node_keys(&self) -> impl Iterator<Item = &str> {
        self.nodes.keys().map(|k| k.as_str())
    }

    /// Return `true` when a node with the given name exists (any `enabled` state).
    pub fn contains(&self, name: &str) -> bool {
        self.nodes.contains_key(name)
    }

    /// Build a [`NodesResult`] suitable for returning from an MCP tool.
    ///
    /// When `enabled_only` is `true`, disabled nodes are excluded.
    pub fn as_nodes_result(&self, enabled_only: bool) -> NodesResult {
        let nodes = self
            .nodes
            .iter()
            .filter(|(_, e)| !enabled_only || e.enabled)
            .map(|(name, e)| NodeInfo {
                name: name.clone(),
                context: e.context.clone(),
                ssh_host: e.ssh_host.clone(),
                ssh_user: e.ssh_user.clone(),
                ssh_aliases: e.ssh_aliases.clone(),
                docker_root: e.docker_root.clone(),
                filesystem: e.filesystem,
                capabilities: e.filesystem.capabilities(),
                roles: e.roles.clone(),
                enabled: e.enabled,
                kubernetes: e.kubernetes,
            })
            .collect();
        NodesResult { nodes }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Hermetic fixture that mirrors the real nodes.yaml schema:
    ///  - `normal`:   context + docker_root set, enabled explicitly true, filesystem set
    ///  - `disabled`: context null, docker_root null, enabled false, filesystem absent
    ///  - `implicit`: enabled field absent (should default to true), filesystem absent
    const FIXTURE: &str = r#"
nodes:
    normal:
        context: normal-ctx
        ssh_host: normal.host
        ssh_user: alice
        ssh_aliases: [10.0.0.1, normal-alias]
        docker_root: /data/docker
        filesystem: zfs
        roles: [media, auth]
        enabled: true

    disabled:
        context: null
        ssh_host: disabled.host
        ssh_user: bob
        ssh_aliases: []
        docker_root: null
        roles: [edge-firewall]
        enabled: false

    implicit:
        context: implicit-ctx
        ssh_host: implicit.host
        ssh_user: carol
        ssh_aliases: [192.168.1.50]
        docker_root: /mnt/docker
        roles: [monitoring]
"#;

    fn load_fixture() -> Inventory {
        Inventory::from_str(FIXTURE).expect("fixture must parse")
    }

    #[test]
    fn parse_succeeds() {
        let _ = load_fixture();
    }

    /// `lan_ip` is optional with no default, and must be an address.
    #[test]
    fn lan_ip_is_an_address_or_absent() {
        let inv = Inventory::from_str(
            "nodes:\n  a:\n    ssh_host: a\n    ssh_user: u\n    lan_ip: 198.18.1.10\n  \
             b:\n    ssh_host: b\n    ssh_user: u\n",
        )
        .unwrap();
        assert_eq!(
            inv.get("a").unwrap().lan_ip,
            Some("198.18.1.10".parse().unwrap())
        );
        assert_eq!(inv.get("b").unwrap().lan_ip, None);
        let Err(e) = Inventory::from_str(
            "nodes:\n  a:\n    ssh_host: a\n    ssh_user: u\n    lan_ip: charlie.lan\n",
        ) else {
            panic!("a host name is not an address")
        };
        assert!(e.to_string().contains("lan_ip"), "{e}");
    }

    #[test]
    fn node_keys_in_file_order() {
        let inv = load_fixture();
        let keys: Vec<&str> = inv.node_keys().collect();
        assert_eq!(keys, vec!["normal", "disabled", "implicit"]);
    }

    #[test]
    fn enabled_nodes_excludes_disabled_includes_default_true() {
        let inv = load_fixture();
        let enabled: Vec<&str> = inv.enabled_nodes().map(|(k, _)| k).collect();
        assert!(enabled.contains(&"normal"), "normal should be enabled");
        assert!(
            enabled.contains(&"implicit"),
            "implicit should be enabled (default true)"
        );
        assert!(!enabled.contains(&"disabled"), "disabled must be excluded");
        assert_eq!(enabled.len(), 2);
    }

    /// `helper_nodes` is the enabled nodes not marked `helper: false`: a
    /// firewall marked so is not among them, a docker node without a
    /// `docker_root` is, and `helper` defaults to `true`.
    #[test]
    fn helper_nodes_excludes_only_nodes_marked_without_a_helper() {
        let inv = Inventory::from_str(
            "nodes:\n  docker:\n    ssh_host: d\n    ssh_user: u\n    docker_root: /srv/docker\n  \
             plain:\n    ssh_host: p\n    ssh_user: u\n  \
             firewall:\n    ssh_host: f\n    ssh_user: u\n    context: null\n    \
             docker_root: null\n    helper: false\n    enabled: true\n  \
             off:\n    ssh_host: o\n    ssh_user: u\n    docker_root: /srv/docker\n    enabled: false\n",
        )
        .expect("parses");
        let names: Vec<&str> = inv.helper_nodes().map(|(k, _)| k).collect();
        assert_eq!(names, ["docker", "plain"]);
        assert!(inv.get("plain").unwrap().has_helper(), "defaults to true");
        assert!(!inv.get("firewall").unwrap().has_helper());
    }

    #[test]
    fn nullable_fields_parse_as_none() {
        let inv = load_fixture();
        let d = inv.get("disabled").expect("disabled must exist");
        assert!(d.context.is_none(), "context null → None");
        assert!(d.docker_root.is_none(), "docker_root null → None");
    }

    #[test]
    fn non_null_fields_parse_as_some() {
        let inv = load_fixture();
        let n = inv.get("normal").expect("normal must exist");
        assert_eq!(n.context.as_deref(), Some("normal-ctx"));
        assert_eq!(n.docker_root.as_deref(), Some("/data/docker"));
    }

    #[test]
    fn default_enabled_true_when_absent() {
        let inv = load_fixture();
        let i = inv.get("implicit").expect("implicit must exist");
        assert!(i.enabled, "enabled should default to true when absent");
    }

    #[test]
    fn as_nodes_result_enabled_only_count() {
        let inv = load_fixture();
        let result = inv.as_nodes_result(true);
        assert_eq!(result.nodes.len(), 2, "enabled_only should return 2 nodes");
    }

    #[test]
    fn as_nodes_result_all_count() {
        let inv = load_fixture();
        let result = inv.as_nodes_result(false);
        assert_eq!(result.nodes.len(), 3, "all nodes should return 3");
    }

    #[test]
    fn contains_known_and_unknown() {
        let inv = load_fixture();
        assert!(inv.contains("normal"));
        assert!(inv.contains("disabled"));
        assert!(!inv.contains("nonexistent"));
    }

    #[test]
    fn ssh_aliases_roundtrip() {
        let inv = load_fixture();
        let n = inv.get("normal").expect("normal must exist");
        assert_eq!(n.ssh_aliases, vec!["10.0.0.1", "normal-alias"]);
    }

    #[test]
    fn roles_parsed() {
        let inv = load_fixture();
        let n = inv.get("normal").expect("normal must exist");
        assert_eq!(n.roles, vec!["media", "auth"]);
    }

    // -----------------------------------------------------------------------
    // filesystem: zfs | btrfs | directory
    // -----------------------------------------------------------------------

    fn node_with(extra: &str) -> std::result::Result<Inventory, HlError> {
        Inventory::from_str(&format!(
            "nodes:\n    host-a:\n        ssh_host: host-a.example.org\n        \
             ssh_user: jane\n{extra}"
        ))
    }

    /// Absent means `directory`: a node that declares nothing gets no
    /// snapshots and no datasets, and says so.
    #[test]
    fn filesystem_absent_is_directory() {
        let inv = load_fixture();
        assert_eq!(
            inv.get("disabled").unwrap().filesystem,
            Filesystem::Directory
        );
        assert_eq!(
            inv.get("implicit").unwrap().filesystem,
            Filesystem::Directory
        );
        assert_eq!(inv.get("normal").unwrap().filesystem, Filesystem::Zfs);
    }

    #[test]
    fn every_filesystem_value_parses() {
        for fs in Filesystem::ALL {
            let inv = node_with(&format!("        filesystem: {fs}\n")).expect("parses");
            assert_eq!(inv.get("host-a").unwrap().filesystem, fs);
        }
    }

    fn inv_with_target(host: &str, user: &str) -> std::result::Result<Inventory, HlError> {
        // Serialized as a document, so control characters reach the check as
        // themselves rather than as a YAML syntax error.
        let doc = serde_json::json!({"nodes": {"n": {"ssh_host": host, "ssh_user": user}}});
        Inventory::from_str(&hlctrl_priv::yaml::to_string(&doc).unwrap())
    }

    #[test]
    fn ssh_host_and_user_that_ssh_could_misread_are_refused() {
        for host in [
            "ssh://root@h:2222",
            "root@h",
            "-oProxyCommand=x",
            "-h",
            "h h",
            "h\th",
            "h\nh",
            "h\u{1b}[0m",
            "h\u{7f}",
            "h\u{85}",
            "h/x",
            "",
        ] {
            let Err(err) = inv_with_target(host, "jane") else {
                panic!("host {host:?} must not load");
            };
            assert!(matches!(err, HlError::Config(_)), "{host:?}: {err:?}");
            assert!(err.to_string().contains("ssh_host"), "{host:?}: {err}");
        }
        for user in ["-l", "a@b", "a b", "a\tb", "a:b", "a\u{1b}", "a/b", ""] {
            let Err(err) = inv_with_target("h.example.org", user) else {
                panic!("user {user:?} must not load");
            };
            assert!(matches!(err, HlError::Config(_)), "{user:?}: {err:?}");
            assert!(err.to_string().contains("ssh_user"), "{user:?}: {err}");
        }
    }

    #[test]
    fn ordinary_ssh_targets_load() {
        for host in [
            "nas.lan.example.org",
            "10.0.0.5",
            "::1",
            "[fe80::1]",
            "fe80::1%eth0",
            "my-alias_1",
        ] {
            inv_with_target(host, "deploy-user_1").unwrap_or_else(|e| panic!("{host}: {e}"));
        }
    }

    /// A typo is a load error naming the accepted values, never a silent
    /// `directory` that would turn the node's pre-write snapshots off.
    #[test]
    fn an_unknown_filesystem_is_a_load_error() {
        for bad in ["zsf", "ZFS", "ext4", "xfs", "plain", " zfs", ""] {
            let Err(err) = node_with(&format!("        filesystem: {bad:?}\n")) else {
                panic!("{bad:?} must not load");
            };
            let rendered = err.to_string();
            assert!(
                rendered.contains("zfs | btrfs | directory"),
                "{bad:?}: {rendered}"
            );
        }
    }

    /// The legacy boolean is refused with what replaces it, whatever its
    /// value: `zfs: false` beside `filesystem: zfs` would otherwise read as
    /// a contradiction nothing resolves.
    #[test]
    fn the_legacy_zfs_key_is_a_load_error_pointing_at_filesystem() {
        for extra in [
            "        zfs: true\n",
            "        zfs: false\n",
            "        zfs: true\n        filesystem: zfs\n",
        ] {
            let Err(err) = node_with(extra) else {
                panic!("{extra:?} must not load");
            };
            let rendered = err.to_string();
            assert!(rendered.contains("`zfs` key"), "{rendered}");
            assert!(
                rendered.contains("filesystem: zfs | btrfs | directory"),
                "{rendered}"
            );
        }
    }

    /// `homelab_nodes` carries the resolved filesystem and what it can do.
    #[test]
    fn as_nodes_result_carries_filesystem_and_capabilities() {
        use crate::fs::capability::Capability;
        let result = load_fixture().as_nodes_result(false);
        let by = |name: &str| result.nodes.iter().find(|n| n.name == name).unwrap();
        assert_eq!(by("normal").filesystem, Filesystem::Zfs);
        assert_eq!(by("normal").capabilities, Capability::ALL.to_vec());
        assert_eq!(by("disabled").filesystem, Filesystem::Directory);
        assert!(by("disabled").capabilities.is_empty());
    }

    // -----------------------------------------------------------------------
    // fs_rules moved to the node policy
    // -----------------------------------------------------------------------

    /// A `nodes.yaml` that still carries `fs_rules` fails to load, naming
    /// where the rules live now: silently ignoring it would leave an operator
    /// believing a block entry still applies.
    #[test]
    fn an_fs_rules_key_is_refused_with_its_new_home() {
        let yaml = r#"
nodes:
    bravo:
        ssh_host: bravo.lan
        ssh_user: ops
        fs_rules:
            block_datasets: [pool1/docker/data/hl-ctrl]
"#;
        let Err(err) = Inventory::from_str(yaml) else {
            panic!("fs_rules must not be silently tolerated");
        };
        let rendered = err.to_string();
        assert!(rendered.contains("fs_rules"), "{rendered}");
        assert!(rendered.contains(NODE_POLICY_PATH), "{rendered}");
        // Exactly what to do: remove the key, and where the rules go.
        assert!(rendered.contains("remove the `fs_rules` key"), "{rendered}");
        assert!(
            rendered.contains(&format!("in {NODE_POLICY_PATH} on the node itself")),
            "{rendered}"
        );
        assert!(rendered.contains("`fs:` mapping"), "{rendered}");
    }

    /// The real `nodes.yaml` has no `fs_rules:` block; it keeps parsing.
    #[test]
    fn a_node_without_fs_rules_parses() {
        let yaml = "nodes:\n    plain:\n        ssh_host: plain.lan\n        ssh_user: ops\n";
        Inventory::from_str(yaml).expect("must parse");
    }

    /// An unknown key on the node itself, or at the file level, stays
    /// tolerated so an inventory carrying fields this tool does not know
    /// about still loads.
    #[test]
    fn unknown_keys_are_still_tolerated() {
        let yaml = r#"
nodes:
    bravo:
        ssh_host: bravo.lan
        ssh_user: ops
        some_future_field: 42
        rack: b3
        notes: {owner: alice, since: 2019}
"#;
        Inventory::from_str(yaml).expect("must parse");
    }

    /// A near-miss of the key is refused too, so a misspelt block is not
    /// silently ignored either.
    #[test]
    fn a_typo_in_the_fs_rules_key_is_a_parse_error() {
        for key in [
            "fs_rule",
            "fs_ruless",
            "fsrules",
            "fs-rules",
            "fsRules",
            "fs_rlues",
            "fs_rulez",
            "FS_RULES",
        ] {
            let yaml = format!(
                "nodes:\n    bravo:\n        ssh_host: bravo.lan\n        ssh_user: ops\n        \
                 {key}:\n            block_datasets: [pool1/secrets]\n"
            );
            let Err(err) = Inventory::from_str(&yaml) else {
                panic!("{key:?} must not be silently tolerated");
            };
            let rendered = err.to_string();
            assert!(rendered.contains(key), "{key:?}: {rendered}");
            assert!(rendered.contains("fs_rules"), "{key:?}: {rendered}");
            assert!(rendered.contains(NODE_POLICY_PATH), "{key:?}: {rendered}");
        }
    }

    /// The check is narrow on purpose: only a near-miss of this one key is an
    /// error, so unrelated keys an external `nodes.yaml` carries still load.
    #[test]
    fn unrelated_keys_are_not_read_as_fs_rules_typos() {
        for key in [
            "roles",
            "filesystem",
            "docker_root",
            "rack",
            "notes",
            "firewall",
            "some_future_field",
            "fs_quota",
            "zfs_pools",
        ] {
            assert!(!is_fs_rules_typo(key), "{key:?} must not be flagged");
        }
    }

    /// Normalisation folds case and separators, so those variants cost no
    /// edits and the two-edit budget is spent on real misspellings.
    #[test]
    fn key_normalisation_folds_case_and_separators() {
        for key in ["fs_rules", "fs-rules", "FS_RULES", "fsRules", "fs rules"] {
            assert_eq!(normalize_key(key), FS_RULES_KEY, "{key:?}");
        }
    }

    // -----------------------------------------------------------------------
    // YAML characterization
    // -----------------------------------------------------------------------

    const MIN_NODE: &str = "nodes:\n    n:\n        ssh_host: h.lan\n        ssh_user: ops\n";

    #[test]
    fn an_empty_or_nodes_less_file_is_a_config_error() {
        for text in ["", "---\n", "# only a comment\n", "other: 1\n"] {
            let Err(err) = Inventory::from_str(text) else {
                panic!("{text:?} must not load");
            };
            assert!(matches!(err, HlError::Config(_)), "{text:?}: {err:?}");
            assert!(err.to_string().starts_with("config: nodes.yaml:"), "{err}");
        }
        // An empty mapping of nodes is a valid, empty inventory.
        let inv = Inventory::from_str("nodes: {}\n").unwrap();
        assert_eq!(inv.node_keys().count(), 0);
        // characterized: a bare `nodes:` (an empty value) is read as an empty
        // mapping.
        let inv = Inventory::from_str("nodes:\n").unwrap();
        assert_eq!(inv.node_keys().count(), 0);
        // characterized: an explicit `~` or `null` is the same null, so an empty
        // inventory too.
        for text in ["nodes: ~\n", "nodes: null\n"] {
            let inv = Inventory::from_str(text).unwrap();
            assert_eq!(inv.node_keys().count(), 0, "{text:?}");
        }
    }

    #[test]
    fn a_bare_list_key_of_a_node_loads_as_the_default() {
        let inv = Inventory::from_str(
            "nodes:\n  a:\n    ssh_host: h\n    ssh_user: u\n    ssh_aliases:\n    roles:\n",
        )
        .unwrap();
        let n = inv.nodes.get("a").unwrap();
        assert!(n.ssh_aliases.is_empty() && n.roles.is_empty());
    }

    #[test]
    fn a_document_that_is_not_a_mapping_is_a_config_error() {
        for text in [
            "- a\n- b\n",
            "just text\n",
            "42\n",
            "nodes: [a]\n",
            "nodes: x\n",
            "nodes: {\n",
        ] {
            let Err(err) = Inventory::from_str(text) else {
                panic!("{text:?} must not load");
            };
            assert!(matches!(err, HlError::Config(_)), "{text:?}: {err:?}");
        }
    }

    #[test]
    fn unknown_top_level_keys_are_tolerated_whatever_their_shape() {
        let yaml = format!(
            "version: 3\nnotes: [a, b]\nmeta: {{x: !custom 1, y: null}}\n{MIN_NODE}trailer: 0x1F\n"
        );
        let inv = Inventory::from_str(&yaml).unwrap();
        assert!(inv.contains("n"));
    }

    #[test]
    fn unknown_node_keys_of_every_shape_are_tolerated() {
        let yaml = "nodes:\n    n:\n        ssh_host: h.lan\n        ssh_user: ops\n        a: 1\n        b: [1, two, {c: d}]\n        c: null\n        e: 0x1F\n        f: 1e3\n        g: 'quoted'\n        h: |\n            multi\n            line\n        <<x: y\n";
        let inv = Inventory::from_str(yaml).unwrap();
        assert_eq!(inv.get("n").unwrap().ssh_host, "h.lan");
    }

    #[test]
    fn an_unknown_node_key_that_overflows_an_integer_is_tolerated() {
        // characterized: the unknown-key map keeps only the keys (their values are
        // skipped), so an integer past u64/i64 there is tolerated like any other
        // unknown value, as at the file level.
        let yaml = "nodes:\n    n:\n        ssh_host: h.lan\n        ssh_user: ops\n        big: 18446744073709551616\n";
        assert!(Inventory::from_str(yaml).is_ok());
        let ok = format!("{MIN_NODE}top: 18446744073709551616\n");
        assert!(Inventory::from_str(&ok).is_ok());
    }

    #[test]
    fn a_merge_key_in_a_node_is_refused() {
        // characterized: nodes.yaml is read as a configuration file, where a merge
        // key `<<` is refused as such.
        for yaml in [
            "x-defaults: &d\n    ssh_host: h.lan\n    ssh_user: ops\nnodes:\n    n:\n        <<: *d\n",
            "x-defaults: &d\n    ssh_user: other\nnodes:\n    n:\n        <<: *d\n        ssh_host: h.lan\n        ssh_user: ops\n",
        ] {
            let Err(err) = Inventory::from_str(yaml) else {
                panic!("{yaml:?} must not load");
            };
            assert!(matches!(err, HlError::Config(_)), "{err:?}");
            assert!(err.to_string().contains("merge key"), "{err}");
        }
    }

    #[test]
    fn an_alias_of_a_whole_node_is_a_copy() {
        let yaml = "nodes:\n    a: &n\n        ssh_host: h.lan\n        ssh_user: ops\n    b: *n\n";
        let inv = Inventory::from_str(yaml).unwrap();
        assert_eq!(inv.get("b").unwrap().ssh_host, "h.lan");
    }

    #[test]
    fn node_order_is_the_files_order() {
        let yaml = "nodes:\n    zeta: {ssh_host: z, ssh_user: u}\n    alpha: {ssh_host: a, ssh_user: u}\n    mid: {ssh_host: m, ssh_user: u}\n";
        let inv = Inventory::from_str(yaml).unwrap();
        assert_eq!(
            inv.node_keys().collect::<Vec<_>>(),
            ["zeta", "alpha", "mid"]
        );
    }

    #[test]
    fn a_duplicate_field_or_node_is_a_config_error() {
        let Err(err) = Inventory::from_str(
            "nodes:\n    n:\n        ssh_host: a\n        ssh_host: b\n        ssh_user: u\n",
        ) else {
            panic!("a repeated field must not load");
        };
        assert!(matches!(err, HlError::Config(_)), "{err:?}");
        // characterized: a repeated node name is refused too.
        let Err(err) = Inventory::from_str(
            "nodes:\n    n: {ssh_host: a, ssh_user: u}\n    m: {ssh_host: m, ssh_user: u}\n    n: {ssh_host: b, ssh_user: u}\n",
        ) else {
            panic!("a repeated node must not load");
        };
        assert!(matches!(err, HlError::Config(_)), "{err:?}");
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    #[test]
    fn a_missing_required_field_is_named() {
        for (yaml, field) in [
            ("nodes:\n    n:\n        ssh_user: u\n", "ssh_host"),
            ("nodes:\n    n:\n        ssh_host: h\n", "ssh_user"),
        ] {
            let Err(err) = Inventory::from_str(yaml) else {
                panic!("{yaml:?} must not load");
            };
            assert!(err.to_string().contains("missing field"), "{err}");
            assert!(err.to_string().contains(field), "{err}");
        }
    }

    #[test]
    fn a_null_node_entry_is_a_config_error() {
        for yaml in [
            "nodes:\n    n:\n",
            "nodes:\n    n: ~\n",
            "nodes:\n    n: x\n",
            "nodes:\n    n: [a]\n",
        ] {
            let Err(err) = Inventory::from_str(yaml) else {
                panic!("{yaml:?} must not load");
            };
            assert!(matches!(err, HlError::Config(_)), "{yaml:?}: {err:?}");
        }
    }

    #[test]
    fn scalars_where_a_string_is_wanted_read_as_their_spelling() {
        // characterized: a `String` field takes the plain scalar's own text, so
        // numbers and booleans become strings; an `Option` field reads `null`
        // as absent.
        let yaml = "nodes:\n    n:\n        ssh_host: 10.0.0.5\n        ssh_user: 1234\n        context: null\n        docker_root: ~\n        roles: [1, true, on]\n        ssh_aliases: [1.5]\n";
        let inv = Inventory::from_str(yaml).unwrap();
        let n = inv.get("n").unwrap();
        assert_eq!(n.ssh_host, "10.0.0.5");
        assert_eq!(n.ssh_user, "1234");
        assert_eq!(n.context, None);
        assert_eq!(n.docker_root, None);
        assert_eq!(n.roles, ["1", "true", "on"]);
        assert_eq!(n.ssh_aliases, ["1.5"]);
        // characterized: a null in a list of strings is refused.
        for list in ["roles: [a, null]", "ssh_aliases: [~]"] {
            let yaml = format!(
                "nodes:\n    n:\n        ssh_host: h\n        ssh_user: u\n        {list}\n"
            );
            assert!(Inventory::from_str(&yaml).is_err(), "{list}");
        }
        // A quoted null is the string.
        let yaml =
            "nodes:\n    n:\n        ssh_host: h\n        ssh_user: u\n        context: 'null'\n";
        assert_eq!(
            Inventory::from_str(yaml)
                .unwrap()
                .get("n")
                .unwrap()
                .context
                .as_deref(),
            Some("null")
        );
        // characterized: a null where a required string is wanted is refused.
        let yaml = "nodes:\n    n:\n        ssh_host: ~\n        ssh_user: u\n";
        let Err(err) = Inventory::from_str(yaml) else {
            panic!("a null ssh_host must not load");
        };
        assert!(matches!(err, HlError::Config(_)), "{err:?}");
    }

    #[test]
    fn booleans_are_strict_yaml_12() {
        for (text, want) in [("true", true), ("false", false)] {
            let inv = node_with(&format!("        enabled: {text}\n")).unwrap();
            assert_eq!(inv.get("host-a").unwrap().enabled, want);
        }
        // characterized: `yes`/`no`/`on`/`off` are strings, not booleans, so
        // they are refused.
        for text in ["yes", "no", "on", "off", "1", "~"] {
            assert!(
                node_with(&format!("        enabled: {text}\n")).is_err(),
                "enabled: {text}"
            );
        }
        // characterized: a typed boolean ignores quoting, so a quoted `'true'` is `true`.
        let inv = node_with("        enabled: 'true'\n").unwrap();
        assert!(inv.get("host-a").unwrap().enabled);
    }

    #[test]
    fn a_list_where_a_string_is_wanted_is_refused() {
        for extra in [
            "        roles: x\n",
            "        ssh_aliases: {a: b}\n",
            "        docker_root: [a]\n",
            "        context: {a: b}\n",
            "        helper: maybe\n",
        ] {
            assert!(node_with(extra).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn control_characters_in_quoted_scalars_reach_the_ssh_check() {
        // Escapes in a double-quoted scalar decode to the character, which the
        // ssh_host/ssh_user check then refuses by name.
        for esc in [
            "\\x1b", "\\u0085", "\\u2028", "\\u2029", "\\x07", "\\x7f", "\\t", "\\n", "\\0",
        ] {
            let yaml =
                format!("nodes:\n    n:\n        ssh_host: \"h{esc}h\"\n        ssh_user: u\n");
            let Err(err) = Inventory::from_str(&yaml) else {
                panic!("host with {esc} must not load");
            };
            assert!(matches!(err, HlError::Config(_)), "{esc}: {err:?}");
            assert!(err.to_string().contains("ssh_host"), "{esc}: {err}");
            let yaml =
                format!("nodes:\n    n:\n        ssh_host: h\n        ssh_user: \"u{esc}u\"\n");
            let Err(err) = Inventory::from_str(&yaml) else {
                panic!("user with {esc} must not load");
            };
            assert!(err.to_string().contains("ssh_user"), "{esc}: {err}");
        }
    }

    #[test]
    fn raw_control_characters_in_the_text_never_load() {
        // A raw (unescaped) control character in a scalar is refused by the
        // parser or by the ssh check; either way the file does not load.
        for ch in [
            "\u{1}", "\u{7}", "\u{1b}", "\u{7f}", "\u{85}", "\u{2028}", "\u{2029}",
        ] {
            let yaml =
                format!("nodes:\n    n:\n        ssh_host: \"h{ch}h\"\n        ssh_user: u\n");
            let Err(err) = Inventory::from_str(&yaml) else {
                panic!("raw {ch:?} must not load");
            };
            assert!(matches!(err, HlError::Config(_)), "{ch:?}: {err:?}");
        }
    }

    #[test]
    fn the_filesystem_value_is_read_through_a_string() {
        // characterized: a bare number or boolean is its own text, so it is an
        // unknown filesystem rather than a type error.
        for bad in ["1", "true"] {
            let Err(err) = node_with(&format!("        filesystem: {bad}\n")) else {
                panic!("{bad} must not load");
            };
            assert!(
                err.to_string().contains("zfs | btrfs | directory"),
                "{bad}: {err}"
            );
        }
        // characterized: an unquoted null is the absent value, so the default.
        for null in ["~", "null", ""] {
            let inv = node_with(&format!("        filesystem: {null}\n")).unwrap();
            assert_eq!(
                inv.get("host-a").unwrap().filesystem,
                Filesystem::Directory,
                "{null:?}"
            );
        }
    }

    #[test]
    fn a_custom_tag_is_ignored() {
        // characterized: a custom tag on a known field is dropped (the plain value
        // is read).
        let inv = node_with("        roles: !custom [a]\n").unwrap();
        assert_eq!(inv.get("host-a").unwrap().roles, ["a"]);
        // characterized: on a key that falls into the tolerated-unknowns map it is
        // tolerated too.
        assert!(node_with("        future: !custom x\n").is_ok());
    }

    #[test]
    fn edit_distance_is_symmetric_and_zero_on_equality() {
        assert_eq!(edit_distance("fsrules", "fsrules"), 0);
        assert_eq!(edit_distance("fsrules", "fsrule"), 1);
        assert_eq!(edit_distance("fsrule", "fsrules"), 1);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("abc", ""), 3);
    }
}
