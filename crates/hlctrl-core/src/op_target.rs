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
///
/// `root`, on the project-scoped variants, is the node policy root the
/// node's helper reports the project in (`compose.discover`,
/// `compose.locate`), never one guessed from a path. `None` when it was not
/// asked for or the helper named none; a grant's `root` rule covers nothing
/// whose root is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OpTarget {
    /// A compose project on a node.
    Project {
        node: String,
        project: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        root: Option<String>,
    },
    /// One container on a node, and the compose project it belongs to.
    Container {
        node: String,
        project: String,
        container: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        root: Option<String>,
    },
    /// One container of a pod of a node's k3s. Only a namespace rule allows
    /// one: a namespace is not a compose project, whatever its name.
    Pod {
        node: String,
        namespace: String,
        pod: String,
        container: String,
    },
    /// What a k3s operation changes in one namespace: a workload, a job, or
    /// an application's objects there.
    Namespace {
        node: String,
        namespace: String,
        object: String,
    },
    /// A file or directory on a node: inside a compose project's directory,
    /// or (`project` `None`, reached through a policy root) in none.
    Path {
        node: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        project: Option<String>,
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        root: Option<String>,
        /// The path relative to `root`, as the helper resolved it
        /// (`PathRef.rel`); `None` when no root is known. What decides a
        /// grant's project rule naming a root for a path in no project yet
        /// (its directory's name is the first component). Not part of the
        /// recorded shape: `path` already says where it is.
        #[serde(skip)]
        rel_in_root: Option<String>,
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
            | OpTarget::Pod { node, .. }
            | OpTarget::Namespace { node, .. }
            | OpTarget::Path { node, .. }
            | OpTarget::Dataset { node, .. }
            | OpTarget::Mountpoint { node, .. }
            | OpTarget::Node { node } => Some(node),
            OpTarget::Global => None,
        }
    }
}

/// ` in root <root>` when `root` is known, else nothing.
fn in_root(root: &Option<String>) -> String {
    root.as_deref()
        .map(|r| format!(" in root {r}"))
        .unwrap_or_default()
}

impl fmt::Display for OpTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpTarget::Project {
                node,
                project,
                root,
            } => write!(f, "project {project}{} on {node}", in_root(root)),
            OpTarget::Container {
                node,
                project,
                container,
                root,
            } => write!(
                f,
                "container {container} (project {project}{}) on {node}",
                in_root(root)
            ),
            OpTarget::Pod {
                node,
                namespace,
                pod,
                container,
            } => write!(
                f,
                "container {container} of pod {namespace}/{pod} (k3s) on {node}"
            ),
            OpTarget::Namespace {
                node,
                namespace,
                object,
            } => write!(f, "{object} in k3s namespace {namespace} on {node}"),
            OpTarget::Path {
                node,
                project: Some(project),
                path,
                root,
                ..
            } => write!(
                f,
                "path {path} (project {project}{}) on {node}",
                in_root(root)
            ),
            OpTarget::Path {
                node,
                project: None,
                path,
                root: Some(root),
                ..
            } => write!(f, "path {path} (root {root}) on {node}"),
            OpTarget::Path {
                node,
                project: None,
                path,
                root: None,
                ..
            } => write!(f, "path {path} on {node}"),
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
    fn serializes_with_its_type() {
        assert_eq!(
            serde_json::to_value(OpTarget::Project {
                node: "box4".into(),
                project: "jellyfin".into(),
                root: None,
            })
            .unwrap(),
            json!({"type": "project", "node": "box4", "project": "jellyfin"})
        );
        assert_eq!(
            serde_json::to_value(OpTarget::Global).unwrap(),
            json!({"type": "global"})
        );
        let dataset = OpTarget::Dataset {
            node: "box4".into(),
            dataset: "pool3/test/devbox-a".into(),
        };
        assert_eq!(
            serde_json::to_value(&dataset).unwrap(),
            json!({"type": "dataset", "node": "box4", "dataset": "pool3/test/devbox-a"})
        );
        assert_eq!(dataset.node(), Some("box4"));
        assert_eq!(dataset.to_string(), "dataset pool3/test/devbox-a on box4");
    }

    #[test]
    fn a_known_root_is_serialized_and_shown() {
        let c = OpTarget::Container {
            node: "box4".into(),
            project: "web".into(),
            container: "web-app-1".into(),
            root: Some("docker".into()),
        };
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            json!({"type": "container", "node": "box4", "project": "web",
                   "container": "web-app-1", "root": "docker"})
        );
        assert_eq!(
            c.to_string(),
            "container web-app-1 (project web in root docker) on box4"
        );
        let p = OpTarget::Path {
            node: "box4".into(),
            project: Some("web".into()),
            path: "/srv/docker/web/compose.yaml".into(),
            root: None,
            rel_in_root: None,
        };
        assert_eq!(
            p.to_string(),
            "path /srv/docker/web/compose.yaml (project web) on box4"
        );
        let project = OpTarget::Project {
            node: "box4".into(),
            project: "web".into(),
            root: Some("docker".into()),
        };
        assert_eq!(project.to_string(), "project web in root docker on box4");
    }

    /// A path in no project, reached through a policy root, names no
    /// project in its JSON and says its root.
    #[test]
    fn a_path_in_no_project_has_no_project_field() {
        let p = OpTarget::Path {
            node: "box4".into(),
            project: None,
            path: "/srv/work/runs/out.txt".into(),
            root: Some("work".into()),
            rel_in_root: Some("runs/out.txt".into()),
        };
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            json!({"type": "path", "node": "box4", "path": "/srv/work/runs/out.txt",
                   "root": "work"})
        );
        assert_eq!(
            p.to_string(),
            "path /srv/work/runs/out.txt (root work) on box4"
        );
        assert_eq!(p.node(), Some("box4"));
    }

    #[test]
    fn node_is_reported_for_every_node_side_kind() {
        assert_eq!(
            OpTarget::Node {
                node: "box4".into()
            }
            .node(),
            Some("box4")
        );
        assert_eq!(OpTarget::Global.node(), None);
        let mp = OpTarget::Mountpoint {
            node: "box4".into(),
            path: "/srv/data".into(),
        };
        assert_eq!(mp.node(), Some("box4"));
        assert_eq!(
            serde_json::to_value(&mp).unwrap(),
            serde_json::json!({"type": "mountpoint", "node": "box4", "path": "/srv/data"})
        );
    }
}
