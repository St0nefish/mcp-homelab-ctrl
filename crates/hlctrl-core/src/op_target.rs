//! What an operation acts on, once its arguments have been resolved.
//!
//! A caller names a service, a path relative to it, a dataset or a node; the
//! resolution layer (discovery, `files::target`, `fs::resolve`, including
//! `fs::resolve::lookup_dataset` for a dataset) turns that into
//! something this codebase enumerated itself. An [`OpTarget`] is that result,
//! in the one shape an authorization decision is made against: the MCP
//! server's grant check compares it, never the caller's string, with what a
//! grant allows, and records it in the audit log. It never travels back to a
//! refused grant: [`crate::HlError::ForbiddenByGrant`] carries no target.

use std::fmt;

use serde::Serialize;

/// A resolved operation target. Every name is the resolved one: the inventory
/// node name, the compose project label, the container name `docker ps`
/// reported, the path the node's helper resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OpTarget {
    /// A compose project on a node.
    Project { node: String, project: String },
    /// One container on a node, and the compose project it belongs to.
    Container {
        node: String,
        project: String,
        container: String,
    },
    /// A file or directory on a node, inside a compose project's directory.
    Path {
        node: String,
        project: String,
        path: String,
    },
    /// A ZFS dataset on a node, as the node's helper listed it (for a
    /// snapshot op, the snapshot's dataset; for a create, the parent the
    /// helper listed joined with the new name's last component).
    Dataset { node: String, dataset: String },
    /// A path on a node that a dataset create would mount the new dataset
    /// at: the caller's absolute mountpoint, in the normal form the helper
    /// accepts. Belongs to no compose project.
    Mountpoint { node: String, path: String },
    /// An inventory node as a whole.
    Node { node: String },
    /// Nothing node-side (the changelog).
    Global,
}

impl OpTarget {
    /// The node the target is on; `None` for [`OpTarget::Global`].
    pub fn node(&self) -> Option<&str> {
        match self {
            OpTarget::Project { node, .. }
            | OpTarget::Container { node, .. }
            | OpTarget::Path { node, .. }
            | OpTarget::Dataset { node, .. }
            | OpTarget::Mountpoint { node, .. }
            | OpTarget::Node { node } => Some(node),
            OpTarget::Global => None,
        }
    }
}

impl fmt::Display for OpTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpTarget::Project { node, project } => write!(f, "project {project} on {node}"),
            OpTarget::Container {
                node,
                project,
                container,
            } => write!(f, "container {container} (project {project}) on {node}"),
            OpTarget::Path {
                node,
                project,
                path,
            } => write!(f, "path {path} (project {project}) on {node}"),
            OpTarget::Dataset { node, dataset } => write!(f, "dataset {dataset} on {node}"),
            OpTarget::Mountpoint { node, path } => write!(f, "mountpoint {path} on {node}"),
            OpTarget::Node { node } => write!(f, "node {node}"),
            OpTarget::Global => f.write_str("the global scope"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn serializes_with_its_kind() {
        assert_eq!(
            serde_json::to_value(OpTarget::Project {
                node: "charlie".into(),
                project: "jellyfin".into()
            })
            .unwrap(),
            json!({"kind": "project", "node": "charlie", "project": "jellyfin"})
        );
        assert_eq!(
            serde_json::to_value(OpTarget::Global).unwrap(),
            json!({"kind": "global"})
        );
        let dataset = OpTarget::Dataset {
            node: "charlie".into(),
            dataset: "scratch/test/devbox-a".into(),
        };
        assert_eq!(
            serde_json::to_value(&dataset).unwrap(),
            json!({"kind": "dataset", "node": "charlie", "dataset": "scratch/test/devbox-a"})
        );
        assert_eq!(dataset.node(), Some("charlie"));
        assert_eq!(dataset.to_string(), "dataset scratch/test/devbox-a on charlie");
    }

    #[test]
    fn node_is_reported_for_every_node_side_kind() {
        assert_eq!(
            OpTarget::Node {
                node: "charlie".into()
            }
            .node(),
            Some("charlie")
        );
        assert_eq!(OpTarget::Global.node(), None);
        let mp = OpTarget::Mountpoint {
            node: "charlie".into(),
            path: "/srv/data".into(),
        };
        assert_eq!(mp.node(), Some("charlie"));
        assert_eq!(
            serde_json::to_value(&mp).unwrap(),
            serde_json::json!({"kind": "mountpoint", "node": "charlie", "path": "/srv/data"})
        );
    }
}
