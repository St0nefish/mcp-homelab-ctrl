//! Static node inventory — loads and queries `inventory/nodes.yaml`.
//!
//! The YAML top-level key is `nodes:`, a map of name → [`NodeEntry`].
//! Fields `context` and `docker_root` are nullable (firewall/switch nodes set
//! them to `null`).  `enabled` defaults to `true` when absent.

use std::path::Path;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::error::{HlError, Result};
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

/// A single node entry as stored in `nodes.yaml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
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
    /// High-level workload classifications.
    #[serde(default)]
    pub roles: Vec<String>,
    /// When `false`, this node is excluded from tooling and allowlists.
    /// Defaults to `true` when the field is absent.
    #[serde(default = "default_true")]
    pub enabled: bool,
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
                roles: e.roles.clone(),
                enabled: e.enabled,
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
    ///  - `normal`:   context + docker_root set, enabled explicitly true
    ///  - `disabled`: context null, docker_root null, enabled false
    ///  - `implicit`: enabled field absent (should default to true)
    const FIXTURE: &str = r#"
nodes:
    normal:
        context: normal-ctx
        ssh_host: normal.host
        ssh_user: alice
        ssh_aliases: [10.0.0.1, normal-alias]
        docker_root: /data/docker
        zfs: true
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
}
