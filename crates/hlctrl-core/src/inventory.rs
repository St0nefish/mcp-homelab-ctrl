//! Static node inventory — loads and queries `inventory/nodes.yaml`.
//!
//! The YAML top-level key is `nodes:`, a map of name → [`NodeEntry`].
//! Fields `context` and `docker_root` are nullable (firewall/switch nodes set
//! them to `null`).  `enabled` defaults to `true` when absent.

use std::path::Path;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::error::{HlError, Result};
use crate::files::redact::RedactSpec;
use crate::fs::guard::{Namespace, PathGuard};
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

/// A node's filesystem allow/block entries, as stored under its `fs_rules:`
/// key in `nodes.yaml`.
///
/// This is the configuration source for [`crate::fs::guard::PathGuard`]: an
/// allow entry admits the dataset or path it names *and every descendant*, and
/// a block entry refuses one and every descendant regardless of what allows
/// it — any block covering a target denies it. See the guard's module docs for
/// the full model.
///
/// ```yaml
/// nodes:
///   bravo:
///     ssh_host: bravo.lan
///     ssh_user: deploy
///     fs_rules:
///       allow_datasets: [fast/docker/data]
///       block_datasets: [fast/docker/data/hl-ctrl]
///       allow_paths:    [/fast/docker/data]
///       block_paths:    [/fast/docker/data/hl-ctrl]
/// ```
///
/// The whole block is optional — a `nodes.yaml` without it parses, and the
/// node then gets the unconfigured guard: reads broad, every mutating
/// operation refused.
///
/// `deny_unknown_fields` is on **this** struct and no other. A typo inside the
/// block is a hard parse error rather than a silently dropped rule, because
/// the two directions fail differently: a dropped `allow_datasets` fails
/// closed and is noticed the first time an operation is refused, while a
/// dropped `block_datasets` fails open and is noticed by nobody.
///
/// Strictness on this struct alone would still leave the key that *names* it
/// unguarded — `fs_rule:` deserialises no worse than an unrelated field, and
/// the node ends up with no entries. [`NodeEntry`]'s `Deserialize` closes
/// that: an unknown key spelled close to `fs_rules` is an error too. See
/// [`is_fs_rules_typo`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FsRules {
    /// Dataset subtrees this node may mutate.
    #[serde(default)]
    pub allow_datasets: Vec<String>,
    /// Dataset subtrees refused regardless of an allowing ancestor. Like
    /// `block_paths`, accepts in-component `*` / `?` (`**/*-old`).
    #[serde(default)]
    pub block_datasets: Vec<String>,
    /// Absolute-path subtrees this node may mutate. Wildcards match whole
    /// components only; an in-component `*` (`/srv/*.env`) fails the guard
    /// build.
    #[serde(default)]
    pub allow_paths: Vec<String>,
    /// Absolute-path subtrees refused regardless of an allowing ancestor.
    /// Accepts in-component wildcards — `*` for any run of characters, `?`
    /// for one — still matched one component at a time, so
    /// `/**/*.env` blocks every `.env`-suffixed file (and `.env` itself) at
    /// any depth. See [`crate::fs::guard::Pattern::parse_block`].
    #[serde(default)]
    pub block_paths: Vec<String>,
    /// Files served with secret values masked rather than refused. See
    /// [`RedactRule`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redact: Vec<RedactRule>,
}

/// Whether a redacted file may carry inline secret values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InlineSecrets {
    /// Inline secrets are masked on read and accepted on write.
    #[default]
    Allow,
    /// A write that would leave an inline secret in the file is refused.
    Deny,
}

/// One `fs_rules.redact` entry: a file (or glob of files) to serve masked.
///
/// `deny_unknown_fields` for the same reason as [`FsRules`]: a typo in
/// `unmask_keys` must not silently widen or narrow what is masked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RedactRule {
    /// Path pattern, same syntax as `allow_paths`: wildcards match whole
    /// components only.
    pub path: String,
    /// Key globs to mask, additive to the built-in set; matched against the
    /// leaf key and every ancestor key.
    #[serde(default)]
    pub mask_keys: Vec<String>,
    /// Dotted-path globs to mask, e.g. `radarr[*].apiKey`.
    #[serde(default)]
    pub mask_paths: Vec<String>,
    /// Key globs whose built-in secret-name match is ignored, as a leaf or
    /// as an ancestor. Never lifts the value test.
    #[serde(default)]
    pub unmask_keys: Vec<String>,
    /// Dotted-path globs (same syntax as `mask_paths`) naming subtrees whose
    /// built-in secret-name matches are ignored: a node at or under a match
    /// is not masked for its keys. Never lifts the value test, `mask_keys`
    /// or `mask_paths`.
    #[serde(default)]
    pub unmask_paths: Vec<String>,
    #[serde(default)]
    pub inline_secrets: InlineSecrets,
    /// Reference template; must contain `{name}` exactly once.
    #[serde(default)]
    pub reference: Option<String>,
}

impl FsRules {
    /// Whether the block carries no entries at all.
    pub fn is_empty(&self) -> bool {
        self.allow_datasets.is_empty()
            && self.block_datasets.is_empty()
            && self.allow_paths.is_empty()
            && self.block_paths.is_empty()
            && self.redact.is_empty()
    }

    /// Compile these entries into a [`PathGuard`].
    ///
    /// # Errors
    ///
    /// [`HlError::Config`] when an entry is not a valid pattern for its
    /// namespace. A malformed entry fails the build rather than being dropped;
    /// see the struct docs for why silence is not an option here.
    pub fn build_guard(&self) -> Result<PathGuard> {
        let bad = |e: crate::fs::guard::PatternError| HlError::Config(format!("fs_rules: {e}"));
        let mut builder = PathGuard::builder()
            .allow_all(Namespace::Dataset, &self.allow_datasets)
            .map_err(bad)?
            .block_all(Namespace::Dataset, &self.block_datasets)
            .map_err(bad)?
            .allow_all(Namespace::Path, &self.allow_paths)
            .map_err(bad)?
            .block_all(Namespace::Path, &self.block_paths)
            .map_err(bad)?;
        for rule in &self.redact {
            let spec = RedactSpec::from_rule(rule).map_err(|e| {
                HlError::Config(format!("fs_rules: redact rule {:?}: {e}", rule.path))
            })?;
            builder = builder.redact(&rule.path, spec).map_err(bad)?;
        }
        Ok(builder.build())
    }
}

/// A single node entry as stored in `nodes.yaml`.
///
/// Unknown keys are **tolerated**, deliberately: the real `nodes.yaml` lives
/// in another repository and carries fields this tool has no opinion about,
/// so `deny_unknown_fields` here would make an inventory this code can read
/// perfectly well fail to load. The one exception is a key spelled close to
/// `fs_rules` — see the hand-written [`Deserialize`] below.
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
    /// Whether the docker root lives on ZFS.  Defaults to `false` when absent.
    #[serde(default)]
    pub zfs: bool,
    /// Filesystem backend for storage operations: "zfs", "btrfs", or other.
    /// Optional; inventory is advisory — runtime detection takes precedence.
    /// Defaults to `None` when absent.
    #[serde(default)]
    pub filesystem: Option<String>,
    /// High-level workload classifications.
    #[serde(default)]
    pub roles: Vec<String>,
    /// When `false`, this node is excluded from tooling and allowlists.
    /// Defaults to `true` when the field is absent.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Filesystem allow/block entries for this node's path guard. Absent means
    /// no entries: reads broad, every mutating operation refused.
    #[serde(default)]
    pub fs_rules: FsRules,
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
/// [`NodeEntry`] tolerates unknown keys on purpose, which leaves exactly one
/// gap: `deny_unknown_fields` on [`FsRules`] catches a typo *inside* the
/// block, but a typo in the key that opens it means the block is never reached
/// at all — `fs_rules` defaults to empty and the subtree the operator meant to
/// hide is enumerated normally. That is the fail-open direction, and it is the
/// same failure `deny_unknown_fields` was added to prevent, one level up.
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
    #[serde(default)]
    ssh_aliases: Vec<String>,
    #[serde(default)]
    docker_root: Option<String>,
    #[serde(default)]
    zfs: bool,
    #[serde(default)]
    filesystem: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    fs_rules: FsRules,
    /// Every key above that is not one of the above. Tolerated, except for a
    /// near-miss of `fs_rules`; see [`is_fs_rules_typo`].
    #[serde(flatten)]
    unknown: std::collections::BTreeMap<String, serde_yaml_ng::Value>,
}

impl<'de> Deserialize<'de> for NodeEntry {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let de = NodeEntryDe::deserialize(deserializer)?;
        if let Some(key) = de.unknown.keys().find(|k| is_fs_rules_typo(k)) {
            return Err(serde::de::Error::custom(format!(
                "unknown key {key:?} looks like a misspelling of `fs_rules`; a filesystem rule \
                 block under the wrong key would be silently ignored, leaving the subtree it \
                 names reachable. Fix the spelling, or rename the key so it is not a near-miss."
            )));
        }
        Ok(NodeEntry {
            context: de.context,
            ssh_host: de.ssh_host,
            ssh_user: de.ssh_user,
            ssh_aliases: de.ssh_aliases,
            docker_root: de.docker_root,
            zfs: de.zfs,
            filesystem: de.filesystem,
            roles: de.roles,
            enabled: de.enabled,
            fs_rules: de.fs_rules,
        })
    }
}

impl NodeEntry {
    /// The [`PathGuard`] this node's filesystem operations run under.
    ///
    /// # Errors
    ///
    /// [`HlError::Config`] when an entry in [`fs_rules`](Self::fs_rules) is not
    /// a valid pattern for its namespace.
    pub fn path_guard(&self) -> Result<PathGuard> {
        self.fs_rules.build_guard()
    }
}

// ---------------------------------------------------------------------------
// File-level wrapper (private — only used for deserialization)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct InventoryFile {
    nodes: IndexMap<String, NodeEntry>,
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
            serde_yaml_ng::from_str(s).map_err(|e| HlError::Config(format!("nodes.yaml: {e}")))?;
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
                zfs: e.zfs,
                filesystem: e.filesystem.clone(),
                roles: e.roles.clone(),
                enabled: e.enabled,
                fs_rules: (!e.fs_rules.is_empty()).then(|| e.fs_rules.clone()),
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
        zfs: true
        filesystem: zfs
        roles: [media, auth]
        enabled: true

    disabled:
        context: null
        ssh_host: disabled.host
        ssh_user: bob
        ssh_aliases: []
        docker_root: null
        zfs: false
        roles: [edge-firewall]
        enabled: false

    implicit:
        context: implicit-ctx
        ssh_host: implicit.host
        ssh_user: carol
        ssh_aliases: [192.168.1.50]
        docker_root: /mnt/docker
        zfs: false
        roles: [monitoring]
"#;

    fn load_fixture() -> Inventory {
        Inventory::from_str(FIXTURE).expect("fixture must parse")
    }

    #[test]
    fn parse_succeeds() {
        let _ = load_fixture();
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

    #[test]
    fn zfs_field() {
        let inv = load_fixture();
        assert!(inv.get("normal").unwrap().zfs);
        assert!(!inv.get("disabled").unwrap().zfs);
        assert!(!inv.get("implicit").unwrap().zfs);
    }

    /// Omitting `zfs` from a node entry must not be a hard deserialize error;
    /// the field should default to `false` via `#[serde(default)]`.
    #[test]
    fn zfs_defaults_to_false_when_absent() {
        let yaml = r#"
nodes:
    no-zfs-field:
        ssh_host: nozfs.host
        ssh_user: dave
"#;
        let inv = Inventory::from_str(yaml).expect("must parse without zfs field");
        let node = inv.get("no-zfs-field").expect("node must exist");
        assert!(!node.zfs, "zfs must default to false when omitted");
    }

    /// Backward compatibility: YAML without the new `filesystem` field must parse.
    #[test]
    fn filesystem_absent_defaults_to_none() {
        let inv = load_fixture();
        // disabled and implicit nodes don't have filesystem field
        let disabled = inv.get("disabled").expect("disabled must exist");
        assert!(
            disabled.filesystem.is_none(),
            "filesystem must default to None when omitted"
        );

        let implicit = inv.get("implicit").expect("implicit must exist");
        assert!(
            implicit.filesystem.is_none(),
            "filesystem must default to None when omitted"
        );
    }

    /// Forward compatibility: YAML with the new `filesystem` field parses correctly.
    #[test]
    fn filesystem_present_when_specified() {
        let inv = load_fixture();
        let normal = inv.get("normal").expect("normal must exist");
        assert_eq!(
            normal.filesystem.as_deref(),
            Some("zfs"),
            "filesystem must be set when specified in YAML"
        );
    }

    /// NodeEntry to NodeInfo mapping must carry the filesystem field.
    #[test]
    fn as_nodes_result_carries_filesystem_field() {
        let inv = load_fixture();
        let result = inv.as_nodes_result(false);

        // Find the normal node in the result
        let normal = result
            .nodes
            .iter()
            .find(|n| n.name == "normal")
            .expect("normal must be in result");
        assert_eq!(
            normal.filesystem.as_deref(),
            Some("zfs"),
            "filesystem field must be carried to NodeInfo"
        );

        // Check that disabled node has None for filesystem
        let disabled = result
            .nodes
            .iter()
            .find(|n| n.name == "disabled")
            .expect("disabled must be in result");
        assert!(
            disabled.filesystem.is_none(),
            "filesystem must be None in NodeInfo when absent in NodeEntry"
        );
    }

    /// YAML without filesystem field must parse (backward compatibility).
    #[test]
    fn yaml_without_filesystem_field_parses() {
        let yaml = r#"
nodes:
    backward-compat-node:
        ssh_host: compat.host
        ssh_user: eve
"#;
        let inv = Inventory::from_str(yaml).expect("must parse without filesystem field");
        let node = inv.get("backward-compat-node").expect("node must exist");
        assert!(
            node.filesystem.is_none(),
            "filesystem must be None when field is absent"
        );
    }

    /// YAML with filesystem field must parse (forward compatibility).
    #[test]
    fn yaml_with_filesystem_field_parses() {
        let yaml = r#"
nodes:
    btrfs-node:
        ssh_host: btrfs.host
        ssh_user: frank
        filesystem: btrfs
"#;
        let inv = Inventory::from_str(yaml).expect("must parse with filesystem field");
        let node = inv.get("btrfs-node").expect("node must exist");
        assert_eq!(
            node.filesystem.as_deref(),
            Some("btrfs"),
            "filesystem must be parsed correctly"
        );
    }

    /// Existing zfs: bool field must continue to work independently of filesystem.
    #[test]
    fn zfs_bool_field_independent_of_filesystem() {
        let yaml = r#"
nodes:
    zfs-true-explicit-fs:
        ssh_host: zfs.host
        ssh_user: grace
        zfs: true
        filesystem: zfs

    zfs-true-no-fs:
        ssh_host: zfs2.host
        ssh_user: helen
        zfs: true

    zfs-false-with-fs:
        ssh_host: btrfs.host
        ssh_user: ivan
        zfs: false
        filesystem: btrfs
"#;
        let inv = Inventory::from_str(yaml).expect("must parse");

        // Both nodes with zfs: true should have zfs field set, regardless of filesystem
        let zfs_explicit = inv.get("zfs-true-explicit-fs").expect("node must exist");
        assert!(zfs_explicit.zfs, "zfs field should be true");
        assert_eq!(zfs_explicit.filesystem.as_deref(), Some("zfs"));

        let zfs_no_fs = inv.get("zfs-true-no-fs").expect("node must exist");
        assert!(zfs_no_fs.zfs, "zfs field should be true");
        assert!(zfs_no_fs.filesystem.is_none(), "filesystem may be absent");

        // Node with zfs: false and filesystem: btrfs
        let btrfs_node = inv.get("zfs-false-with-fs").expect("node must exist");
        assert!(!btrfs_node.zfs, "zfs field should be false");
        assert_eq!(btrfs_node.filesystem.as_deref(), Some("btrfs"));
    }

    // -----------------------------------------------------------------------
    // fs_rules
    // -----------------------------------------------------------------------

    const RULES_FIXTURE: &str = r#"
nodes:
    bravo:
        ssh_host: bravo.lan
        ssh_user: logan
        fs_rules:
            allow_datasets: [fast/docker/data]
            block_datasets: [fast/docker/data/hl-ctrl]
            allow_paths: [/fast/docker/data]
            block_paths: [/fast/docker/data/hl-ctrl]

    plain:
        ssh_host: plain.lan
        ssh_user: logan
"#;

    /// The real `nodes.yaml` lives in another repo and has no `fs_rules:`
    /// block; it must keep parsing, and the node must end up with no entries.
    #[test]
    fn fs_rules_block_is_optional() {
        let inv = Inventory::from_str(RULES_FIXTURE).expect("must parse");
        let plain = inv.get("plain").expect("node must exist");
        assert!(plain.fs_rules.is_empty());
    }

    #[test]
    fn fs_rules_parse_into_all_four_lists() {
        let inv = Inventory::from_str(RULES_FIXTURE).expect("must parse");
        let rules = &inv.get("bravo").expect("node must exist").fs_rules;
        assert_eq!(rules.allow_datasets, ["fast/docker/data"]);
        assert_eq!(rules.block_datasets, ["fast/docker/data/hl-ctrl"]);
        assert_eq!(rules.allow_paths, ["/fast/docker/data"]);
        assert_eq!(rules.block_paths, ["/fast/docker/data/hl-ctrl"]);
        assert!(!rules.is_empty());
    }

    /// A typo inside the block is a hard error, not a silently dropped rule.
    /// A dropped allow fails closed and is noticed; a dropped block fails open
    /// and is not.
    #[test]
    fn a_typo_inside_fs_rules_is_a_parse_error() {
        let yaml = r#"
nodes:
    bravo:
        ssh_host: bravo.lan
        ssh_user: logan
        fs_rules:
            blocK_datasets: [fast/docker/data/hl-ctrl]
"#;
        let Err(err) = Inventory::from_str(yaml) else {
            panic!("a typo inside fs_rules must not be silently dropped");
        };
        assert!(err.to_string().contains("blocK_datasets"), "{err}");
    }

    const REDACT_YAML: &str = r#"
nodes:
    alpha:
        ssh_host: alpha.lan
        ssh_user: logan
        fs_rules:
            redact:
                - path: /store/docker/data/authelia/config/configuration.yml
                  mask_keys: ["key"]
                  mask_paths: ["radarr[*].apiKey", "auths.*.auth"]
                  unmask_keys: ["client_id"]
                  unmask_paths: ["authentication_backend.file.password"]
                  inline_secrets: deny
                  reference: '{{ secret "/run/secrets/{name}" }}'
"#;

    #[test]
    fn redact_only_fs_rules_is_not_empty_and_is_mirrored() {
        let inv = Inventory::from_str(REDACT_YAML).expect("must parse");
        let rules = &inv.get("alpha").unwrap().fs_rules;
        assert!(!rules.is_empty());
        let rule = &rules.redact[0];
        assert_eq!(rule.mask_keys, ["key"]);
        assert_eq!(rule.mask_paths.len(), 2);
        assert_eq!(rule.unmask_keys, ["client_id"]);
        assert_eq!(rule.unmask_paths, ["authentication_backend.file.password"]);
        assert_eq!(rule.inline_secrets, InlineSecrets::Deny);
        assert!(rule.reference.as_deref().unwrap().contains("{name}"));
        let result = inv.as_nodes_result(false);
        assert!(result.nodes[0].fs_rules.is_some());
        inv.get("alpha").unwrap().path_guard().expect("compiles");
    }

    #[test]
    fn redact_defaults_to_allow_inline_secrets() {
        let yaml = "nodes:\n  a:\n    ssh_host: h\n    ssh_user: u\n    fs_rules:\n      redact:\n        - path: /x/y\n";
        let inv = Inventory::from_str(yaml).expect("must parse");
        let rule = &inv.get("a").unwrap().fs_rules.redact[0];
        assert_eq!(rule.inline_secrets, InlineSecrets::Allow);
        assert!(rule.reference.is_none());
    }

    #[test]
    fn unknown_field_in_a_redact_rule_is_rejected() {
        let yaml = REDACT_YAML.replace("unmask_keys", "unmask_key");
        let Err(err) = Inventory::from_str(&yaml) else {
            panic!("typo in a redact rule must not be dropped");
        };
        assert!(err.to_string().contains("unmask_key"), "{err}");
    }

    #[test]
    fn invalid_redact_rules_fail_the_guard_build() {
        let base = || RedactRule {
            path: "/x/y".into(),
            mask_keys: vec![],
            mask_paths: vec![],
            unmask_keys: vec![],
            unmask_paths: vec![],
            inline_secrets: InlineSecrets::Allow,
            reference: None,
        };
        let build = |r: RedactRule| {
            FsRules {
                redact: vec![r],
                ..Default::default()
            }
            .build_guard()
        };
        assert!(build(base()).is_ok());
        for bad in [
            RedactRule {
                reference: Some("no placeholder".into()),
                ..base()
            },
            RedactRule {
                reference: Some("{name}{name}".into()),
                ..base()
            },
            RedactRule {
                mask_keys: vec!["".into()],
                ..base()
            },
            RedactRule {
                unmask_keys: vec!["".into()],
                ..base()
            },
            RedactRule {
                mask_paths: vec!["a..b".into()],
                ..base()
            },
            RedactRule {
                unmask_paths: vec!["a..b".into()],
                ..base()
            },
            RedactRule {
                // A reference the classifier would not read back as one.
                reference: Some("{{ secret \"/run/{name}\" | default \"x\" }}".into()),
                ..base()
            },
            RedactRule {
                path: "relative/path".into(),
                ..base()
            },
        ] {
            let err = build(bad.clone()).expect_err(&format!("{bad:?} must fail"));
            assert!(matches!(err, HlError::Config(_)), "{err:?}");
            assert!(err.to_string().contains("fs_rules"), "{err}");
        }
    }

    /// …and only inside the block. An unknown key on the node itself, or at
    /// the file level, stays tolerated so an inventory carrying fields this
    /// tool does not know about still loads.
    #[test]
    fn unknown_keys_outside_fs_rules_are_still_tolerated() {
        let yaml = r#"
nodes:
    bravo:
        ssh_host: bravo.lan
        ssh_user: logan
        some_future_field: 42
        rack: b3
        notes: {owner: logan, since: 2019}
"#;
        Inventory::from_str(yaml).expect("must parse");
    }

    /// …with one exception. `deny_unknown_fields` on `FsRules` catches a typo
    /// *inside* the block; a typo in the key that opens it means the block is
    /// never reached, `fs_rules` defaults to empty, and the subtree the
    /// operator meant to hide is enumerated normally — the same fail-open
    /// direction, one level up.
    #[test]
    fn a_typo_in_the_fs_rules_key_itself_is_a_parse_error() {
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
                "nodes:\n    bravo:\n        ssh_host: bravo.lan\n        ssh_user: logan\n        \
                 {key}:\n            block_datasets: [fast/secrets]\n"
            );
            let Err(err) = Inventory::from_str(&yaml) else {
                panic!("{key:?} must not be silently tolerated");
            };
            let rendered = err.to_string();
            assert!(rendered.contains(key), "{key:?}: {rendered}");
            assert!(rendered.contains("fs_rules"), "{key:?}: {rendered}");
        }
    }

    /// The correct spelling still parses — the near-miss check must not
    /// swallow the key it is protecting.
    /// The check runs only over keys serde did *not* consume, so the correctly
    /// spelled key never reaches it and the fixture using it still parses.
    #[test]
    fn the_correctly_spelled_key_still_parses() {
        let inv = Inventory::from_str(RULES_FIXTURE).expect("must parse");
        assert!(
            !inv.get("bravo")
                .expect("node must exist")
                .fs_rules
                .is_empty()
        );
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

    #[test]
    fn edit_distance_is_symmetric_and_zero_on_equality() {
        assert_eq!(edit_distance("fsrules", "fsrules"), 0);
        assert_eq!(edit_distance("fsrules", "fsrule"), 1);
        assert_eq!(edit_distance("fsrule", "fsrules"), 1);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("abc", ""), 3);
    }

    #[test]
    fn fs_rules_build_the_guard_they_describe() {
        use crate::fs::guard::{Operation, Target};
        use crate::fs::path::DatasetName;

        let inv = Inventory::from_str(RULES_FIXTURE).expect("must parse");
        let guard = inv
            .get("bravo")
            .expect("node must exist")
            .path_guard()
            .expect("entries must compile");

        let allowed = DatasetName::parse("fast/docker/data/media/movies").unwrap();
        let blocked = DatasetName::parse("fast/docker/data/hl-ctrl/db").unwrap();
        let elsewhere = DatasetName::parse("fast/other").unwrap();

        assert!(
            guard
                .evaluate(Target::Dataset(&allowed), Operation::Destroy)
                .is_allowed()
        );
        assert!(
            !guard
                .evaluate(Target::Dataset(&blocked), Operation::Destroy)
                .is_allowed()
        );
        assert!(
            !guard
                .evaluate(Target::Dataset(&elsewhere), Operation::Destroy)
                .is_allowed()
        );
    }

    /// A malformed entry fails the build rather than being dropped.
    #[test]
    fn a_malformed_fs_rules_entry_fails_the_guard_build() {
        let rules = FsRules {
            allow_datasets: vec!["/fast/absolute-is-a-path-not-a-dataset".to_string()],
            ..Default::default()
        };
        let err = rules.build_guard().expect_err("must not compile");
        assert!(err.to_string().contains("fs_rules"), "{err}");
    }

    /// An in-component glob is a block-only feature: it builds and blocks in
    /// `block_paths`, and fails the build in `allow_paths`.
    #[test]
    fn an_in_component_glob_builds_as_a_block_and_fails_as_an_allow() {
        use crate::fs::guard::{Operation, Target};
        use crate::fs::path::NormPath;

        let guard = FsRules {
            allow_paths: vec!["/srv".to_string()],
            block_paths: vec!["/**/*.env".to_string()],
            ..Default::default()
        }
        .build_guard()
        .expect("a block glob must compile");
        let target = NormPath::parse("/srv/app/db.env").unwrap();
        assert!(
            !guard
                .evaluate(Target::Path(&target), Operation::Mutate)
                .is_allowed()
        );

        let err = FsRules {
            allow_paths: vec!["/**/*.env".to_string()],
            ..Default::default()
        }
        .build_guard()
        .expect_err("an allow glob must not compile");
        assert!(err.to_string().contains("fs_rules"), "{err}");
    }

    /// The mirror into `NodeInfo` carries the block only when there is one.
    #[test]
    fn nodes_result_mirrors_fs_rules() {
        let inv = Inventory::from_str(RULES_FIXTURE).expect("must parse");
        let result = inv.as_nodes_result(false);
        let bravo = result.nodes.iter().find(|n| n.name == "bravo").unwrap();
        let plain = result.nodes.iter().find(|n| n.name == "plain").unwrap();
        assert_eq!(
            bravo.fs_rules.as_ref().map(|r| r.allow_datasets.clone()),
            Some(vec!["fast/docker/data".to_string()])
        );
        assert!(plain.fs_rules.is_none());
    }
}
