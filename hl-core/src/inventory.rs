use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;

use crate::error::{CoreError, Result};
use crate::model::Node;

/// The on-disk shape of `nodes.yaml`: `{ nodes: { <name>: <NodeEntry> } }`.
#[derive(Debug, Deserialize)]
struct NodesFile {
    nodes: HashMap<String, NodeEntry>,
}

/// The per-node value in the YAML map (name comes from the key, not this struct).
#[derive(Debug, Deserialize)]
struct NodeEntry {
    context: Option<String>,
    ssh_host: String,
    ssh_user: String,
    #[serde(default)]
    ssh_aliases: Vec<String>,
    docker_root: Option<String>,
    #[serde(default)]
    zfs: bool,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

fn default_enabled() -> bool {
    true
}

/// Load all nodes from the inventory file at `path`.
///
/// Node names are injected from the YAML map keys into [`Node::name`].
/// Declaration order is not guaranteed (HashMap).
pub fn load(path: impl AsRef<Path>) -> Result<Vec<Node>> {
    let content = std::fs::read_to_string(path.as_ref()).map_err(CoreError::Io)?;
    load_from_str(&content)
}

/// Parse nodes from a YAML string (used by tests with inline fixtures).
pub fn load_from_str(yaml: &str) -> Result<Vec<Node>> {
    let file: NodesFile = serde_yaml_ng::from_str(yaml)?;
    let nodes = file
        .nodes
        .into_iter()
        .map(|(name, e)| Node {
            name,
            context: e.context,
            ssh_host: e.ssh_host,
            ssh_user: e.ssh_user,
            ssh_aliases: e.ssh_aliases,
            docker_root: e.docker_root,
            zfs: e.zfs,
            roles: e.roles,
            enabled: e.enabled,
        })
        .collect();
    Ok(nodes)
}

/// Filter a node list to only enabled entries.
pub fn enabled_only(nodes: Vec<Node>) -> Vec<Node> {
    nodes.into_iter().filter(|n| n.enabled).collect()
}

/// Find a single node by name (exact match).
///
/// Returns `Err(NotFound)` if no match, `Ok(node)` on exact match.
pub fn find_one(nodes: &[Node], name: &str) -> Result<Node> {
    nodes
        .iter()
        .find(|n| n.name == name)
        .cloned()
        .ok_or_else(|| CoreError::NotFound(format!("node '{name}'")))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim subset from `../homelab-admin/inventory/nodes.yaml`.
    const FIXTURE: &str = r#"
nodes:
    charlie:
        context: charlie
        ssh_host: charlie
        ssh_user: stonefish
        ssh_aliases: []
        docker_root: /fast/docker/data
        zfs: true
        roles: [media, ai-inference, gpu-compute, automation, dev-ci]
        enabled: true

    alpha:
        context: alpha
        ssh_host: alpha
        ssh_user: stonefish
        ssh_aliases: []
        docker_root: /store/docker/data
        zfs: true
        roles: [control-plane, auth, monitoring, automation, home-automation, networking]
        enabled: true

    delta:
        context: delta
        ssh_host: delta.local.example.org
        ssh_user: stonefish
        ssh_aliases: [192.0.2.185, 192.0.2.91]
        docker_root: /delta/docker/data
        zfs: false
        roles: [vps, keystone-cloud, shared-infra]
        enabled: true

    pfsense:
        context: null
        ssh_host: gate01
        ssh_user: stonefish
        ssh_aliases: [198.18.0.1, 198.18.2.1]
        docker_root: null
        zfs: false
        roles: [edge-firewall, dns, dhcp, reverse-proxy-tls, wireguard-server]
        enabled: false
"#;

    #[test]
    fn parses_fixture() {
        let nodes = load_from_str(FIXTURE).expect("should parse");
        assert_eq!(nodes.len(), 4);
    }

    #[test]
    fn charlie_fields() {
        let nodes = load_from_str(FIXTURE).expect("should parse");
        let charlie = nodes.iter().find(|n| n.name == "charlie").expect("charlie");
        assert_eq!(charlie.ssh_host, "charlie");
        assert_eq!(charlie.ssh_user, "stonefish");
        assert_eq!(charlie.docker_root.as_deref(), Some("/fast/docker/data"));
        assert!(charlie.zfs);
        assert!(charlie.enabled);
        assert!(charlie.context.as_deref() == Some("charlie"));
        assert!(charlie.roles.contains(&"media".to_string()));
        assert!(charlie.roles.contains(&"ai-inference".to_string()));
    }

    #[test]
    fn pfsense_nulls_and_disabled() {
        let nodes = load_from_str(FIXTURE).expect("should parse");
        let pf = nodes.iter().find(|n| n.name == "pfsense").expect("pfsense");
        assert!(pf.context.is_none(), "pfsense context should be null");
        assert!(
            pf.docker_root.is_none(),
            "pfsense docker_root should be null"
        );
        assert!(!pf.zfs);
        assert!(!pf.enabled);
        assert_eq!(pf.ssh_host, "gate01");
        assert_eq!(pf.ssh_aliases.len(), 2);
    }

    #[test]
    fn enabled_only_filter() {
        let nodes = load_from_str(FIXTURE).expect("should parse");
        let enabled = enabled_only(nodes);
        // charlie, alpha, delta are enabled=true; pfsense is enabled=false
        assert_eq!(enabled.len(), 3);
        assert!(enabled.iter().all(|n| n.enabled));
        assert!(enabled.iter().all(|n| n.name != "pfsense"));
    }

    #[test]
    fn find_one_ok_and_missing() {
        let nodes = load_from_str(FIXTURE).expect("should parse");
        let charlie = find_one(&nodes, "charlie");
        assert!(charlie.is_ok());
        let missing = find_one(&nodes, "nonexistent");
        assert!(matches!(missing, Err(CoreError::NotFound(_))));
    }
}
