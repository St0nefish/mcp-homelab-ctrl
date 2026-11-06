//! Dependency graph for compose projects and topological ordering.
//!
//! Ported from the legacy docker-compose-controller `deps.rs` with one
//! adaptation: keys here are `"<node>/<project>"`.  External networks and
//! volumes are node-local resources, so an ownership edge between two projects
//! is only valid when they share the **same node prefix** (everything before
//! the first `/`).  Cross-node projects may coincidentally use the same
//! resource name, but they refer to distinct on-node resources and must NOT
//! be ordered relative to each other.
//!
//! `depends_on` inside a single compose file is intra-project (handled by
//! `docker compose` itself) and does not create cross-project edges here;
//! dcc's behaviour is preserved faithfully.
//!
//! This module performs **no I/O**.  Callers fetch remote compose YAML text
//! over SSH and pass it in as a `BTreeMap<String, String>`.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use hlctrl_core::display_escape::escape_line;
use hlctrl_core::error::{HlError, Result};

// ---------------------------------------------------------------------------
// Resource kind — used to namespace the owner/consumer maps so a network named
// "data" and a volume named "data" are never confused for the same resource.
// ---------------------------------------------------------------------------

/// Distinguishes network resources from volume resources so that identically-
/// named networks and volumes do not collide in the owner/consumer lookup maps.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ResourceKind {
    Network,
    Volume,
}

/// Namespaced resource key: `(kind, effective_name)`.
type ResourceKey = (ResourceKind, String);

// ---------------------------------------------------------------------------
// Serde types for compose YAML
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
struct ComposeFile {
    #[serde(default)]
    networks: BTreeMap<String, Option<NetworkDef>>,
    #[serde(default)]
    volumes: BTreeMap<String, Option<VolumeDef>>,
    // services field retained for schema compatibility / forward-compat;
    // service-level depends_on is intra-project, not processed here.
    #[serde(default)]
    #[allow(dead_code)]
    services: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize, Default)]
struct NetworkDef {
    #[serde(default)]
    external: ExternalFlag,
    name: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct VolumeDef {
    #[serde(default)]
    external: ExternalFlag,
    name: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(untagged)]
enum ExternalFlag {
    #[default]
    Missing,
    Bool(bool),
    #[allow(dead_code)]
    Map(BTreeMap<String, serde_yaml_ng::Value>),
}

impl ExternalFlag {
    fn is_external(&self) -> bool {
        match self {
            ExternalFlag::Missing => false,
            ExternalFlag::Bool(b) => *b,
            ExternalFlag::Map(_) => true,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Resolve the effective external name for a network/volume.
/// If `name` is explicitly set, use that; otherwise fall back to the key.
fn external_name(key: &str, name: &Option<String>) -> String {
    name.clone().unwrap_or_else(|| key.to_string())
}

/// Extract the node prefix from a `"<node>/<project>"` key.
/// Returns `""` for keys that have no `/`.
fn node_of(key: &str) -> &str {
    key.split_once('/').map(|(n, _)| n).unwrap_or("")
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Dependency graph between projects: consumer → set of projects it must
/// wait for (owners).
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectGraph {
    /// `project_key → set of project_keys that must start before it`.
    pub deps: BTreeMap<String, BTreeSet<String>>,
}

/// The warning for a project whose compose YAML does not parse. The key and
/// the parser's message carry text from the node, so both are escaped for the
/// terminal (`display_escape`).
fn yaml_skip_warning(key: &str, error: &str) -> String {
    format!(
        "Warning: skipping {}: failed to parse compose YAML: {}",
        escape_line(key),
        escape_line(error)
    )
}

impl ProjectGraph {
    /// Build a dependency graph from a map of `project_key → raw YAML text`.
    ///
    /// Keys must be in `"<node>/<project>"` form.
    ///
    /// **Ownership model** (identical to dcc):
    /// - A project **owns** a resource when it declares it non-externally (no
    ///   `external: true`); the effective name is the explicit `name:` value if
    ///   present, otherwise the resource's map key.
    /// - A project **consumes** a resource when it declares it with
    ///   `external: true` (e.g. `networks: { X: { external: true, name: X } }`).
    /// - If exactly one owner exists and there are 1+ consumers → each consumer
    ///   depends on the owner (owner must start first).
    /// - If all are external → externally managed, no edge.
    /// - If multiple owners → warning printed, no edge (ambiguous).
    ///
    /// **Same-node guard**: external network/volume names are node-local.  An
    /// ownership edge is only emitted when the owner and consumer share the
    /// same node prefix (the substring before the first `/`).  Projects on
    /// different nodes that happen to use the same resource name are independent.
    ///
    /// Parse errors for individual projects produce a warning to stderr and
    /// that project is skipped (its key still appears in the graph with no deps).
    pub fn build(projects: &BTreeMap<String, String>) -> Result<Self> {
        // (kind, effective_name) → set of owner project keys.
        // Keyed by ResourceKey (kind + name) to prevent a network named "x" and
        // a volume named "x" from being treated as the same resource.
        let mut resource_owners: BTreeMap<ResourceKey, BTreeSet<String>> = BTreeMap::new();
        // (kind, effective_name) → set of consumer project keys.
        let mut resource_consumers: BTreeMap<ResourceKey, BTreeSet<String>> = BTreeMap::new();

        let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for (key, yaml) in projects {
            deps.entry(key.clone()).or_default();

            let compose: ComposeFile = match serde_yaml_ng::from_str(yaml) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{}", yaml_skip_warning(key, &e.to_string()));
                    continue;
                }
            };

            // Process top-level networks.
            for (net_key, net_def) in &compose.networks {
                let def = net_def.as_ref();
                let is_ext = def.is_some_and(|d| d.external.is_external());
                // Use the explicit `name:` when present; otherwise fall back to
                // the map key.  This matches compose's own defaulting behaviour:
                // a resource declared without `name:` is reachable on the node
                // under the key name (possibly with a project prefix in newer
                // compose versions, but for ownership-tracking purposes the key
                // is the best stable identifier we have).
                let name = external_name(net_key, &def.and_then(|d| d.name.clone()));
                let rkey = (ResourceKind::Network, name);

                if is_ext {
                    resource_consumers
                        .entry(rkey)
                        .or_default()
                        .insert(key.clone());
                } else {
                    // Non-external → this project owns/creates the resource.
                    // Previously the code required `name.is_some()` here, which
                    // silently dropped owners that omitted the `name:` field.
                    // We now include them under their effective (key-derived) name.
                    resource_owners.entry(rkey).or_default().insert(key.clone());
                }
            }

            // Process top-level volumes.
            for (vol_key, vol_def) in &compose.volumes {
                let def = vol_def.as_ref();
                let is_ext = def.is_some_and(|d| d.external.is_external());
                let name = external_name(vol_key, &def.and_then(|d| d.name.clone()));
                let rkey = (ResourceKind::Volume, name);

                if is_ext {
                    resource_consumers
                        .entry(rkey)
                        .or_default()
                        .insert(key.clone());
                } else {
                    resource_owners.entry(rkey).or_default().insert(key.clone());
                }
            }
        }

        // Build edges: for each resource, consider owners and consumers on the
        // same node independently.  Within a single node the rule is:
        //   - Exactly one owner + 1+ consumers → each consumer depends on the owner.
        //   - Multiple owners on the same node → ambiguous; warn and skip edges
        //     for *that node only* (other nodes are unaffected).
        //   - All external (no owner on this node) → externally managed, no edge.
        //
        // **Same-node guard**: external network/volume names are node-local.  An
        // ownership edge is only emitted when the owner and consumer share the
        // same node prefix (the substring before the first `/`).  Projects on
        // different nodes that happen to use the same resource name are independent.
        for ((kind, resource_name), owners) in &resource_owners {
            let consumers = match resource_consumers.get(&(kind.clone(), resource_name.clone())) {
                Some(c) => c,
                None => continue, // no consumer for this resource; no edges needed
            };

            // Group owners by node so we can evaluate ambiguity per-node rather
            // than globally.  A multi-owner conflict on node A must not suppress
            // valid edges on node B where only one owner exists.
            let mut owners_by_node: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
            for owner in owners {
                owners_by_node
                    .entry(node_of(owner))
                    .or_default()
                    .push(owner);
            }

            for consumer in consumers {
                let consumer_node = node_of(consumer);
                let node_owners = match owners_by_node.get(consumer_node) {
                    Some(o) => o,
                    None => continue, // no owner on this node; no edge
                };

                match node_owners.as_slice() {
                    [] => {
                        // Unreachable: owners_by_node only contains non-empty vecs.
                    }
                    [single_owner] => {
                        if *single_owner != consumer {
                            // Same-node guard: only add the edge when both projects
                            // live on the same node.  Cross-node projects sharing a
                            // resource name refer to distinct on-node resources.
                            deps.entry(consumer.clone())
                                .or_default()
                                .insert((*single_owner).clone());
                        }
                    }
                    multiple => {
                        // Multiple owners on the same node → genuinely ambiguous.
                        // Warn but do NOT discard edges on other nodes.
                        let kind_str = match kind {
                            ResourceKind::Network => "network",
                            ResourceKind::Volume => "volume",
                        };
                        eprintln!(
                            "Warning: multiple projects on node \"{}\" own \
                             {kind_str} \"{}\": {}; \
                             skipping dependency ordering for consumers on that node",
                            escape_line(consumer_node),
                            escape_line(resource_name),
                            escape_line(
                                &multiple
                                    .iter()
                                    .map(|s| s.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        );
                    }
                }
            }
        }

        Ok(ProjectGraph { deps })
    }

    /// Topological sort using Kahn's algorithm with deterministic (BTreeSet)
    /// ordering.  Returns projects in dependency-first order (dependencies
    /// before the projects that require them).
    ///
    /// Returns `Err(HlError::Compose)` if a cycle is detected.
    pub fn topo_sort(&self) -> Result<Vec<String>> {
        // in_degree[node] = number of *prerequisites* (incoming edges) that
        // node still has.  A node with in_degree == 0 has all its dependencies
        // satisfied and is ready to emit.
        //
        // Invariant: in_degree[node] is initialised to `self.deps[node].len()`
        // (the number of projects that *node* must wait for) and is decremented
        // each time one of those prerequisites is emitted from the queue.
        // If, after exhausting the queue, any node still has in_degree > 0,
        // it participates in a cycle.
        let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
        // forward[dep] = set of projects that list `dep` as a prerequisite.
        // Used to efficiently decrement in_degree when `dep` is emitted.
        let mut forward: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        // Populate in_degree and forward in one pass over self.deps.
        // For each (node, deps) entry:
        //   - Ensure node is present (in_degree 0 if not yet seen).
        //   - For each dep in deps: ensure dep is present; record that node
        //     waits for dep (forward map); count one more incoming edge on node.
        for (node, deps) in &self.deps {
            in_degree.entry(node.clone()).or_insert(0);
            for dep in deps {
                in_degree.entry(dep.clone()).or_insert(0);
                forward.entry(dep.clone()).or_default().insert(node.clone());
            }
            // Add deps.len() to node's in_degree.  `or_insert(0)` is a no-op
            // here because we already ensured node is present above, so this
            // purely increments the existing counter.
            *in_degree.entry(node.clone()).or_insert(0) += deps.len();
        }

        debug_assert!(
            in_degree
                .iter()
                .all(|(node, &deg)| deg == self.deps.get(node).map_or(0, |d| d.len())),
            "in_degree invariant violated: each node's initial in_degree must equal \
             the number of its prerequisites listed in self.deps"
        );

        // Seed the queue with all nodes that have no pending dependencies.
        let mut queue: BTreeSet<String> = in_degree
            .iter()
            .filter(|(_, deg)| **deg == 0)
            .map(|(k, _)| k.clone())
            .collect();

        let mut result = Vec::new();

        while let Some(node) = queue.iter().next().cloned() {
            queue.remove(&node);
            result.push(node.clone());

            if let Some(dependents) = forward.get(&node) {
                for dep in dependents {
                    if let Some(deg) = in_degree.get_mut(dep) {
                        *deg -= 1;
                        if *deg == 0 {
                            queue.insert(dep.clone());
                        }
                    }
                }
            }
        }

        if result.len() != in_degree.len() {
            let remaining: Vec<String> = in_degree
                .iter()
                .filter(|(_, deg)| **deg > 0)
                .map(|(k, _)| k.clone())
                .collect();
            return Err(HlError::Compose(format!(
                "Dependency cycle detected among projects: {}",
                remaining.join(", ")
            )));
        }

        Ok(result)
    }

    /// Return a new graph with all edges reversed.
    ///
    /// Used for stop/down ordering: consumers must stop before owners.
    pub fn reversed(&self) -> Self {
        let mut rev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        // Ensure every node appears in the reversed graph even if it has no
        // outgoing edges in the original.
        for key in self.deps.keys() {
            rev.entry(key.clone()).or_default();
        }
        for (project, deps) in &self.deps {
            for dep in deps {
                rev.entry(dep.clone()).or_default().insert(project.clone());
            }
        }
        ProjectGraph { deps: rev }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// Build a `BTreeMap<String, String>` from `(key, yaml)` pairs.
    fn projects(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    // -----------------------------------------------------------------------
    // YAML parsing — unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_external_network_flag_true() {
        let yaml = r#"
networks:
  backend:
    external: true
"#;
        let compose: ComposeFile = serde_yaml_ng::from_str(yaml).unwrap();
        let def = compose.networks["backend"].as_ref().unwrap();
        assert!(def.external.is_external());
    }

    #[test]
    fn test_parse_non_external_network_with_name() {
        let yaml = r#"
networks:
  backend:
    name: shared-net
"#;
        let compose: ComposeFile = serde_yaml_ng::from_str(yaml).unwrap();
        let def = compose.networks["backend"].as_ref().unwrap();
        assert!(!def.external.is_external());
        assert_eq!(def.name.as_deref(), Some("shared-net"));
    }

    #[test]
    fn test_parse_external_network_with_custom_name() {
        let yaml = r#"
networks:
  local-alias:
    external: true
    name: real-network-name
"#;
        let compose: ComposeFile = serde_yaml_ng::from_str(yaml).unwrap();
        let def = compose.networks["local-alias"].as_ref().unwrap();
        assert!(def.external.is_external());
        assert_eq!(external_name("local-alias", &def.name), "real-network-name");
    }

    #[test]
    fn test_external_name_fallback_to_key() {
        assert_eq!(external_name("mynet", &None), "mynet");
    }

    #[test]
    fn test_external_name_uses_explicit_name() {
        assert_eq!(external_name("alias", &Some("real".to_string())), "real");
    }

    #[test]
    fn test_parse_external_volume_flag_true() {
        let yaml = r#"
volumes:
  pgdata:
    external: true
"#;
        let compose: ComposeFile = serde_yaml_ng::from_str(yaml).unwrap();
        let def = compose.volumes["pgdata"].as_ref().unwrap();
        assert!(def.external.is_external());
    }

    #[test]
    fn test_parse_volume_with_name_non_external() {
        let yaml = r#"
volumes:
  pgdata:
    name: shared-pgdata
"#;
        let compose: ComposeFile = serde_yaml_ng::from_str(yaml).unwrap();
        let def = compose.volumes["pgdata"].as_ref().unwrap();
        assert!(!def.external.is_external());
        assert_eq!(def.name.as_deref(), Some("shared-pgdata"));
    }

    #[test]
    fn test_empty_compose_file() {
        let compose: ComposeFile = serde_yaml_ng::from_str("{}").unwrap();
        assert!(compose.networks.is_empty());
        assert!(compose.volumes.is_empty());
    }

    // -----------------------------------------------------------------------
    // node_of helper
    // -----------------------------------------------------------------------

    #[test]
    fn test_node_of_with_slash() {
        assert_eq!(node_of("charlie/myapp"), "charlie");
    }

    #[test]
    fn test_node_of_no_slash() {
        assert_eq!(node_of("standalone"), "");
    }

    // -----------------------------------------------------------------------
    // ProjectGraph::build — ownership / consumer edges
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_graph_owner_and_consumers() {
        // "charlie/infra" owns "shared-net"; "charlie/app-a" and "charlie/app-b" consume it.
        let ps = projects(&[
            (
                "charlie/infra",
                r#"
networks:
  backend:
    name: shared-net
"#,
            ),
            (
                "charlie/app-a",
                r#"
networks:
  backend:
    external: true
    name: shared-net
"#,
            ),
            (
                "charlie/app-b",
                r#"
networks:
  backend:
    external: true
    name: shared-net
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        assert_eq!(
            graph.deps["charlie/app-a"],
            BTreeSet::from(["charlie/infra".to_string()])
        );
        assert_eq!(
            graph.deps["charlie/app-b"],
            BTreeSet::from(["charlie/infra".to_string()])
        );
        assert!(graph.deps["charlie/infra"].is_empty());
    }

    #[test]
    fn test_build_graph_all_external_no_edges() {
        // Both projects consume the resource externally — no owner, no edge.
        let ps = projects(&[
            (
                "charlie/app-a",
                r#"
networks:
  shared:
    external: true
"#,
            ),
            (
                "charlie/app-b",
                r#"
networks:
  shared:
    external: true
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        assert!(graph.deps["charlie/app-a"].is_empty());
        assert!(graph.deps["charlie/app-b"].is_empty());
    }

    #[test]
    fn test_build_graph_volume_ownership() {
        let ps = projects(&[
            (
                "charlie/db",
                r#"
volumes:
  pgdata:
    name: shared-pgdata
"#,
            ),
            (
                "charlie/backup",
                r#"
volumes:
  pgdata:
    external: true
    name: shared-pgdata
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        assert_eq!(
            graph.deps["charlie/backup"],
            BTreeSet::from(["charlie/db".to_string()])
        );
        assert!(graph.deps["charlie/db"].is_empty());
    }

    #[test]
    fn test_build_graph_no_deps_no_edges() {
        let ps = projects(&[
            ("charlie/alpha", "networks: {}\nvolumes: {}"),
            ("charlie/beta", "networks: {}\nvolumes: {}"),
        ]);
        let graph = ProjectGraph::build(&ps).unwrap();
        assert!(graph.deps["charlie/alpha"].is_empty());
        assert!(graph.deps["charlie/beta"].is_empty());
    }

    #[test]
    fn test_build_graph_multiple_owners_no_edge() {
        // Two owners → ambiguous → no edge added (warning printed).
        let ps = projects(&[
            (
                "charlie/infra-a",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "charlie/infra-b",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "charlie/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        // No edge from app to either infra because ownership is ambiguous.
        assert!(graph.deps["charlie/app"].is_empty());
    }

    #[test]
    fn test_build_graph_external_name_resolution() {
        // Owner uses one local alias; consumer uses a different local alias;
        // both resolve to "real-network-name" → edge should be created.
        let ps = projects(&[
            (
                "charlie/owner",
                r#"
networks:
  local-name:
    name: real-network-name
"#,
            ),
            (
                "charlie/consumer",
                r#"
networks:
  other-name:
    external: true
    name: real-network-name
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        assert_eq!(
            graph.deps["charlie/consumer"],
            BTreeSet::from(["charlie/owner".to_string()])
        );
    }

    #[test]
    fn test_build_graph_parse_error_skips_project() {
        let ps = projects(&[
            ("charlie/good", "networks: {}\n"),
            ("charlie/bad", "{{{{not valid yaml"),
        ]);
        // Should not panic; "bad" is skipped with a warning.
        let graph = ProjectGraph::build(&ps).unwrap();
        assert!(graph.deps.contains_key("charlie/good"));
        // "bad" key still present with empty deps (inserted by the pre-parse initialisation).
        assert!(graph.deps.contains_key("charlie/bad"));
        assert!(graph.deps["charlie/bad"].is_empty());
    }

    // -----------------------------------------------------------------------
    // Same-node guard — cross-node projects must NOT get edges
    // -----------------------------------------------------------------------

    #[test]
    fn test_cross_node_same_network_name_no_edge() {
        // "charlie/infra" owns "shared-net" on charlie.
        // "node3/app" consumes a resource also named "shared-net" — but on a
        // different node.  These are distinct on-node resources; no edge.
        let ps = projects(&[
            (
                "charlie/infra",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "node3/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        assert!(
            graph.deps["node3/app"].is_empty(),
            "cross-node consumer must NOT depend on a different node's owner; \
             got: {:?}",
            graph.deps["node3/app"]
        );
        assert!(graph.deps["charlie/infra"].is_empty());
    }

    #[test]
    fn test_cross_node_same_volume_name_no_edge() {
        let ps = projects(&[
            (
                "charlie/db",
                r#"
volumes:
  data:
    name: pg-data
"#,
            ),
            (
                "node3/backup",
                r#"
volumes:
  data:
    external: true
    name: pg-data
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        assert!(
            graph.deps["node3/backup"].is_empty(),
            "cross-node volume consumer must NOT depend on a different node's owner; \
             got: {:?}",
            graph.deps["node3/backup"]
        );
    }

    #[test]
    fn test_same_node_edge_but_not_cross_node_with_same_name() {
        // "charlie/infra" owns "shared-net".
        // "charlie/app" consumes "shared-net" on the SAME node → edge expected.
        // "node3/app" consumes "shared-net" on a DIFFERENT node → no edge.
        let ps = projects(&[
            (
                "charlie/infra",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "charlie/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
            (
                "node3/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        // Same-node: charlie/app must depend on charlie/infra.
        assert_eq!(
            graph.deps["charlie/app"],
            BTreeSet::from(["charlie/infra".to_string()])
        );
        // Cross-node: node3/app must NOT depend on charlie/infra.
        assert!(
            graph.deps["node3/app"].is_empty(),
            "node3/app must not depend on charlie/infra; got: {:?}",
            graph.deps["node3/app"]
        );
    }

    // -----------------------------------------------------------------------
    // topo_sort
    // -----------------------------------------------------------------------

    #[test]
    fn test_topo_sort_linear() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "charlie/a".to_string(),
                    BTreeSet::from(["charlie/b".to_string()]),
                ),
                (
                    "charlie/b".to_string(),
                    BTreeSet::from(["charlie/c".to_string()]),
                ),
                ("charlie/c".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = graph.topo_sort().unwrap();
        assert_eq!(sorted, vec!["charlie/c", "charlie/b", "charlie/a"]);
    }

    #[test]
    fn test_topo_sort_diamond() {
        // a depends on b and c; both b and c depend on d.
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "charlie/a".to_string(),
                    BTreeSet::from(["charlie/b".to_string(), "charlie/c".to_string()]),
                ),
                (
                    "charlie/b".to_string(),
                    BTreeSet::from(["charlie/d".to_string()]),
                ),
                (
                    "charlie/c".to_string(),
                    BTreeSet::from(["charlie/d".to_string()]),
                ),
                ("charlie/d".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = graph.topo_sort().unwrap();
        // d must come first, then b and c (alphabetical), then a.
        assert_eq!(sorted, vec!["charlie/d", "charlie/b", "charlie/c", "charlie/a"]);
    }

    #[test]
    fn test_topo_sort_no_deps() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                ("charlie/a".to_string(), BTreeSet::new()),
                ("charlie/b".to_string(), BTreeSet::new()),
                ("charlie/c".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = graph.topo_sort().unwrap();
        assert_eq!(sorted, vec!["charlie/a", "charlie/b", "charlie/c"]);
    }

    #[test]
    fn test_topo_sort_single_node() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([("charlie/only".to_string(), BTreeSet::new())]),
        };
        let sorted = graph.topo_sort().unwrap();
        assert_eq!(sorted, vec!["charlie/only"]);
    }

    #[test]
    fn test_topo_sort_empty_graph() {
        let graph = ProjectGraph {
            deps: BTreeMap::new(),
        };
        let sorted = graph.topo_sort().unwrap();
        assert!(sorted.is_empty());
    }

    #[test]
    fn test_topo_sort_cycle_detected() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "charlie/a".to_string(),
                    BTreeSet::from(["charlie/b".to_string()]),
                ),
                (
                    "charlie/b".to_string(),
                    BTreeSet::from(["charlie/a".to_string()]),
                ),
            ]),
        };
        let result = graph.topo_sort();
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.to_lowercase().contains("cycle"),
            "expected 'cycle' in error: {err}"
        );
    }

    #[test]
    fn test_topo_sort_cycle_error_is_compose_variant() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "charlie/x".to_string(),
                    BTreeSet::from(["charlie/y".to_string()]),
                ),
                (
                    "charlie/y".to_string(),
                    BTreeSet::from(["charlie/x".to_string()]),
                ),
            ]),
        };
        match graph.topo_sort().unwrap_err() {
            HlError::Compose(_) => {} // correct
            other => panic!("expected HlError::Compose; got: {other:?}"),
        }
    }

    #[test]
    fn test_topo_sort_three_level_chain() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "charlie/web".to_string(),
                    BTreeSet::from(["charlie/api".to_string()]),
                ),
                (
                    "charlie/api".to_string(),
                    BTreeSet::from(["charlie/db".to_string()]),
                ),
                ("charlie/db".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = graph.topo_sort().unwrap();
        // db before api before web.
        let db_pos = sorted.iter().position(|s| s == "charlie/db").unwrap();
        let api_pos = sorted.iter().position(|s| s == "charlie/api").unwrap();
        let web_pos = sorted.iter().position(|s| s == "charlie/web").unwrap();
        assert!(db_pos < api_pos);
        assert!(api_pos < web_pos);
    }

    // -----------------------------------------------------------------------
    // reversed()
    // -----------------------------------------------------------------------

    #[test]
    fn test_graph_reversed_simple() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "charlie/app".to_string(),
                    BTreeSet::from(["charlie/infra".to_string()]),
                ),
                ("charlie/infra".to_string(), BTreeSet::new()),
            ]),
        };
        let rev = graph.reversed();
        assert!(rev.deps["charlie/app"].is_empty());
        assert_eq!(
            rev.deps["charlie/infra"],
            BTreeSet::from(["charlie/app".to_string()])
        );
    }

    #[test]
    fn test_graph_reversed_complex() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "charlie/a".to_string(),
                    BTreeSet::from(["charlie/c".to_string()]),
                ),
                (
                    "charlie/b".to_string(),
                    BTreeSet::from(["charlie/c".to_string()]),
                ),
                ("charlie/c".to_string(), BTreeSet::new()),
            ]),
        };
        let rev = graph.reversed();
        assert!(rev.deps["charlie/a"].is_empty());
        assert!(rev.deps["charlie/b"].is_empty());
        assert_eq!(
            rev.deps["charlie/c"],
            BTreeSet::from(["charlie/a".to_string(), "charlie/b".to_string()])
        );
    }

    #[test]
    fn test_graph_reversed_preserves_all_nodes() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "charlie/app".to_string(),
                    BTreeSet::from(["charlie/db".to_string()]),
                ),
                ("charlie/db".to_string(), BTreeSet::new()),
            ]),
        };
        let rev = graph.reversed();
        // Both nodes must be present in the reversed graph.
        assert!(rev.deps.contains_key("charlie/app"));
        assert!(rev.deps.contains_key("charlie/db"));
    }

    #[test]
    fn test_graph_reversed_double_reverse_is_identity() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "charlie/a".to_string(),
                    BTreeSet::from(["charlie/b".to_string()]),
                ),
                ("charlie/b".to_string(), BTreeSet::new()),
            ]),
        };
        assert_eq!(graph.reversed().reversed(), graph);
    }

    // -----------------------------------------------------------------------
    // Integration: build + topo_sort
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_and_topo_sort_owner_before_consumer() {
        let ps = projects(&[
            (
                "charlie/infra",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "charlie/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        let sorted = graph.topo_sort().unwrap();
        let infra_pos = sorted.iter().position(|s| s == "charlie/infra").unwrap();
        let app_pos = sorted.iter().position(|s| s == "charlie/app").unwrap();
        assert!(
            infra_pos < app_pos,
            "infra must come before app in topo order; got: {sorted:?}"
        );
    }

    #[test]
    fn test_build_and_topo_sort_reversed_consumer_before_owner() {
        let ps = projects(&[
            (
                "charlie/infra",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "charlie/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        let rev = graph.reversed();
        let sorted = rev.topo_sort().unwrap();
        let infra_pos = sorted.iter().position(|s| s == "charlie/infra").unwrap();
        let app_pos = sorted.iter().position(|s| s == "charlie/app").unwrap();
        assert!(
            app_pos < infra_pos,
            "reversed: app must come before infra; got: {sorted:?}"
        );
    }

    #[test]
    fn test_build_three_projects_sharing_network_all_external_no_edges() {
        // All three just consume an externally-managed network — no owner,
        // so no ordering edges.
        let ps = projects(&[
            (
                "charlie/alpha",
                r#"
networks:
  mesh:
    external: true
"#,
            ),
            (
                "charlie/beta",
                r#"
networks:
  mesh:
    external: true
"#,
            ),
            (
                "charlie/gamma",
                r#"
networks:
  mesh:
    external: true
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        for key in ["charlie/alpha", "charlie/beta", "charlie/gamma"] {
            assert!(graph.deps[key].is_empty(), "{key} should have no deps");
        }
    }

    #[test]
    fn test_build_mixed_networks_and_volumes() {
        let ps = projects(&[
            (
                "charlie/infra",
                r#"
networks:
  net:
    name: shared-net
volumes:
  vol:
    name: shared-vol
"#,
            ),
            (
                "charlie/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
volumes:
  vol:
    external: true
    name: shared-vol
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        // app depends on infra (via both network AND volume — but still one edge).
        assert_eq!(
            graph.deps["charlie/app"],
            BTreeSet::from(["charlie/infra".to_string()])
        );
    }

    // -----------------------------------------------------------------------
    // Bug fix regressions
    // -----------------------------------------------------------------------

    // Fix 1: NET/VOLUME NAMESPACE COLLISION
    // A network named "x" and a volume named "x" must NOT produce a false edge
    // between their respective owners/consumers.
    #[test]
    fn test_network_and_volume_same_name_no_false_edge() {
        // charlie/net-owner  owns   network "x"
        // charlie/vol-owner  owns   volume  "x"
        // charlie/net-consumer consumes network "x"  → should depend on net-owner only
        // charlie/vol-consumer consumes volume  "x"  → should depend on vol-owner only
        let ps = projects(&[
            (
                "charlie/net-owner",
                r#"
networks:
  x:
    name: x
"#,
            ),
            (
                "charlie/vol-owner",
                r#"
volumes:
  x:
    name: x
"#,
            ),
            (
                "charlie/net-consumer",
                r#"
networks:
  x:
    external: true
    name: x
"#,
            ),
            (
                "charlie/vol-consumer",
                r#"
volumes:
  x:
    external: true
    name: x
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();

        // net-consumer depends only on net-owner, not vol-owner.
        assert_eq!(
            graph.deps["charlie/net-consumer"],
            BTreeSet::from(["charlie/net-owner".to_string()]),
            "net-consumer must only depend on net-owner, not vol-owner"
        );
        // vol-consumer depends only on vol-owner, not net-owner.
        assert_eq!(
            graph.deps["charlie/vol-consumer"],
            BTreeSet::from(["charlie/vol-owner".to_string()]),
            "vol-consumer must only depend on vol-owner, not net-owner"
        );
        // Owners have no deps.
        assert!(graph.deps["charlie/net-owner"].is_empty());
        assert!(graph.deps["charlie/vol-owner"].is_empty());
        // No edge between net-owner and vol-owner.
        assert!(!graph.deps["charlie/vol-owner"].contains("charlie/net-owner"));
        assert!(!graph.deps["charlie/net-owner"].contains("charlie/vol-owner"));
    }

    // Specifically: project A owns network "x", project B owns volume "x" → NO
    // edge between A and B in either direction.
    #[test]
    fn test_network_owner_and_volume_owner_same_name_no_edge() {
        let ps = projects(&[
            (
                "charlie/a",
                r#"
networks:
  shared:
    name: x
"#,
            ),
            (
                "charlie/b",
                r#"
volumes:
  shared:
    name: x
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        // Neither project should depend on the other.
        assert!(
            graph.deps["charlie/a"].is_empty(),
            "network owner must not depend on volume owner; got: {:?}",
            graph.deps["charlie/a"]
        );
        assert!(
            graph.deps["charlie/b"].is_empty(),
            "volume owner must not depend on network owner; got: {:?}",
            graph.deps["charlie/b"]
        );
    }

    // Fix 2: NO-`name:` OWNER DROP
    // A non-external resource without an explicit `name:` should still register
    // as an owner under its key-derived effective name.
    #[test]
    fn test_owner_without_explicit_name_still_registers() {
        // charlie/infra declares network "backend" WITHOUT a `name:` field.
        // Its effective name is the key "backend".
        // charlie/app consumes it via `external: true` and no `name:` either
        // (so effective name is also "backend").
        let ps = projects(&[
            (
                "charlie/infra",
                r#"
networks:
  backend: {}
"#,
            ),
            (
                "charlie/app",
                r#"
networks:
  backend:
    external: true
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        // infra owns the network (no name: field, but key "backend" is the
        // effective name for both sides), so app should depend on infra.
        assert_eq!(
            graph.deps["charlie/app"],
            BTreeSet::from(["charlie/infra".to_string()]),
            "consumer must depend on owner even when owner has no explicit name: field; \
             got: {:?}",
            graph.deps["charlie/app"]
        );
        assert!(graph.deps["charlie/infra"].is_empty());
    }

    #[test]
    fn test_volume_owner_without_explicit_name_still_registers() {
        let ps = projects(&[
            (
                "charlie/db",
                r#"
volumes:
  pgdata: {}
"#,
            ),
            (
                "charlie/backup",
                r#"
volumes:
  pgdata:
    external: true
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        assert_eq!(
            graph.deps["charlie/backup"],
            BTreeSet::from(["charlie/db".to_string()]),
            "volume consumer must depend on owner without explicit name:; \
             got: {:?}",
            graph.deps["charlie/backup"]
        );
        assert!(graph.deps["charlie/db"].is_empty());
    }

    // Fix 3: MULTI-OWNER WARNING SUPPRESSES VALID EDGES
    // When two projects on different nodes both "own" the same resource name,
    // a consumer on node B should still get a valid edge to the node-B owner;
    // the ambiguity on node A must not suppress the valid edge on node B.
    #[test]
    fn test_multi_owner_different_nodes_preserves_valid_edges() {
        // charlie/infra-a  owns network "shared-net" on node charlie.
        // node3/infra-b owns network "shared-net" on node node3.
        // From a global view there are two "owners", but within each node
        // there is exactly one owner, so:
        //   charlie/app    (consumer, node charlie)  → must depend on charlie/infra-a
        //   node3/app   (consumer, node node3) → must depend on node3/infra-b
        let ps = projects(&[
            (
                "charlie/infra-a",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "node3/infra-b",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "charlie/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
            (
                "node3/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        // Each consumer depends on its own node's owner.
        assert_eq!(
            graph.deps["charlie/app"],
            BTreeSet::from(["charlie/infra-a".to_string()]),
            "charlie/app must depend on charlie/infra-a; got: {:?}",
            graph.deps["charlie/app"]
        );
        assert_eq!(
            graph.deps["node3/app"],
            BTreeSet::from(["node3/infra-b".to_string()]),
            "node3/app must depend on node3/infra-b; got: {:?}",
            graph.deps["node3/app"]
        );
    }

    // When there are two owners on the SAME node, the consumer on that node
    // must still get no edge (ambiguous), but this must not affect other nodes.
    #[test]
    fn test_multi_owner_same_node_no_edge_other_node_unaffected() {
        // charlie has two owners → consumer on charlie gets no edge (ambiguous).
        // node3 has one owner → consumer on node3 gets a valid edge.
        let ps = projects(&[
            (
                "charlie/infra-a",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "charlie/infra-b",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "node3/infra-c",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "charlie/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
            (
                "node3/app",
                r#"
networks:
  net:
    external: true
    name: shared-net
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        // charlie/app: two owners on same node → ambiguous → no edge.
        assert!(
            graph.deps["charlie/app"].is_empty(),
            "charlie/app must have no edge when two owners exist on the same node; \
             got: {:?}",
            graph.deps["charlie/app"]
        );
        // node3/app: exactly one owner on node3 → valid edge.
        assert_eq!(
            graph.deps["node3/app"],
            BTreeSet::from(["node3/infra-c".to_string()]),
            "node3/app must depend on node3/infra-c even when another node has \
             multiple owners; got: {:?}",
            graph.deps["node3/app"]
        );
    }

    #[test]
    fn yaml_skip_warning_escapes_node_derived_text() {
        let w = yaml_skip_warning("n/p\u{1b}[2J", "bad \u{1b}]52;c;aGk=\u{7} here");
        assert!(!w.chars().any(char::is_control), "{w:?}");
        assert!(w.contains("n/p\\u{1b}[2J"), "{w}");
    }
}
