//! Dependency graph for compose projects and topological ordering.
//!
//! Keys are `"<node>/<project>"`.  External networks and
//! volumes are node-local resources, so an ownership edge between two projects
//! is only valid when they share the **same node prefix** (everything before
//! the first `/`).  Cross-node projects may coincidentally use the same
//! resource name, but they refer to distinct on-node resources and must NOT
//! be ordered relative to each other.
//!
//! `depends_on` inside a single compose file is intra-project (handled by
//! `docker compose` itself) and does not create cross-project edges here.
//!
//! This module performs **no I/O**.  Callers fetch remote compose YAML text
//! over SSH and pass it in as a `BTreeMap<String, String>`.

use std::collections::{BTreeMap, BTreeSet};

use hlctrl_priv::yaml::{Profile, Value as Yaml};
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

/// One compose file, read as compose reads it: merge keys (`<<`) are applied,
/// so a definition that merges `external: true` in is external.
#[derive(Debug, Deserialize, Default)]
struct ComposeFile {
    // A bare `networks:` (null) is no networks, as an absent key is.
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    networks: BTreeMap<String, Option<NetworkDef>>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    volumes: BTreeMap<String, Option<VolumeDef>>,
    // services field retained for schema compatibility / forward-compat;
    // service-level depends_on is intra-project, not processed here.
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    #[allow(dead_code)]
    services: BTreeMap<String, Yaml>,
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
    Map(BTreeMap<String, Yaml>),
}

impl ComposeFile {
    /// Read one compose file ([`Profile::DocumentMerged`]). An empty file
    /// (nothing, comments, a bare `---`) is an empty compose file; a null
    /// document is not a mapping, and is refused.
    fn parse(yaml: &str) -> std::result::Result<Self, hlctrl_priv::yaml::Error> {
        match hlctrl_priv::yaml::from_str(yaml, Profile::DocumentMerged) {
            Err(hlctrl_priv::yaml::Error::Empty) => Ok(Self::default()),
            other => other,
        }
    }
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
    /// **Ownership model**:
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

            let compose = match ComposeFile::parse(yaml) {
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
                    // Owners that omit the `name:` field are included under their
                    // effective (key-derived) name; requiring `name.is_some()`
                    // here would silently drop them.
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
        let compose = ComposeFile::parse(yaml).unwrap();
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
        let compose = ComposeFile::parse(yaml).unwrap();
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
        let compose = ComposeFile::parse(yaml).unwrap();
        let def = compose.networks["local-alias"].as_ref().unwrap();
        assert!(def.external.is_external());
        assert_eq!(external_name("local-alias", &def.name), "real-network-name");
    }

    /// Whether `app` waits for the owner of the network `shared`.
    fn waits_for_owner(app: &str) -> bool {
        let map = projects(&[
            ("node1/owner", "networks:\n  shared: {}\n"),
            ("node1/app", app),
        ]);
        let graph = ProjectGraph::build(&map).unwrap();
        graph.deps["node1/app"].contains("node1/owner")
    }

    #[test]
    fn a_tagged_null_keeps_a_project_in_the_order() {
        for app in [
            "networks: {default: !reset null, shared: {external: true}}\n",
            "networks: {default: !reset , shared: {external: true}}\n",
            "networks:\n  default: !reset\n  shared:\n    external: true\n",
            "networks: {shared: {external: true}}\nvolumes: !reset\n",
            "networks: {shared: {external: true}}\nservices: !reset null\n",
            "networks: {shared: {external: true, name: !reset null}}\n",
        ] {
            assert!(waits_for_owner(app), "{app:?}");
        }
        assert!(!waits_for_owner("networks: !reset\n"));
    }

    #[test]
    fn an_integer_past_64_bits_keeps_a_project_in_the_order() {
        for big in [
            "18446744073709551616",
            "-9223372036854775809",
            "0xffffffffffffffffffffffffffffffffffffffff",
        ] {
            for rest in [
                format!("services: {{web: {{environment: {{ID: {big}}}}}}}\n"),
                format!("services: {{web: {{args: [{big}]}}}}\n"),
                format!("x-id: {big}\n"),
                format!("volumes: {{v: {{driver_opts: {{size: {big}}}}}}}\n"),
            ] {
                let app = format!("networks: {{shared: {{external: true}}}}\n{rest}");
                assert!(waits_for_owner(&app), "{app:?}");
            }
        }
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
        let compose = ComposeFile::parse(yaml).unwrap();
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
        let compose = ComposeFile::parse(yaml).unwrap();
        let def = compose.volumes["pgdata"].as_ref().unwrap();
        assert!(!def.external.is_external());
        assert_eq!(def.name.as_deref(), Some("shared-pgdata"));
    }

    #[test]
    fn test_empty_compose_file() {
        let compose = ComposeFile::parse("{}").unwrap();
        assert!(compose.networks.is_empty());
        assert!(compose.volumes.is_empty());
    }

    // -----------------------------------------------------------------------
    // node_of helper
    // -----------------------------------------------------------------------

    #[test]
    fn test_node_of_with_slash() {
        assert_eq!(node_of("box4/myapp"), "box4");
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
        // "box4/infra" owns "shared-net"; "box4/app-a" and "box4/app-b" consume it.
        let ps = projects(&[
            (
                "box4/infra",
                r#"
networks:
  backend:
    name: shared-net
"#,
            ),
            (
                "box4/app-a",
                r#"
networks:
  backend:
    external: true
    name: shared-net
"#,
            ),
            (
                "box4/app-b",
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
            graph.deps["box4/app-a"],
            BTreeSet::from(["box4/infra".to_string()])
        );
        assert_eq!(
            graph.deps["box4/app-b"],
            BTreeSet::from(["box4/infra".to_string()])
        );
        assert!(graph.deps["box4/infra"].is_empty());
    }

    #[test]
    fn test_build_graph_all_external_no_edges() {
        // Both projects consume the resource externally — no owner, no edge.
        let ps = projects(&[
            (
                "box4/app-a",
                r#"
networks:
  shared:
    external: true
"#,
            ),
            (
                "box4/app-b",
                r#"
networks:
  shared:
    external: true
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        assert!(graph.deps["box4/app-a"].is_empty());
        assert!(graph.deps["box4/app-b"].is_empty());
    }

    #[test]
    fn test_build_graph_volume_ownership() {
        let ps = projects(&[
            (
                "box4/db",
                r#"
volumes:
  pgdata:
    name: shared-pgdata
"#,
            ),
            (
                "box4/backup",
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
            graph.deps["box4/backup"],
            BTreeSet::from(["box4/db".to_string()])
        );
        assert!(graph.deps["box4/db"].is_empty());
    }

    #[test]
    fn test_build_graph_no_deps_no_edges() {
        let ps = projects(&[
            ("box4/alpha", "networks: {}\nvolumes: {}"),
            ("box4/beta", "networks: {}\nvolumes: {}"),
        ]);
        let graph = ProjectGraph::build(&ps).unwrap();
        assert!(graph.deps["box4/alpha"].is_empty());
        assert!(graph.deps["box4/beta"].is_empty());
    }

    #[test]
    fn test_build_graph_multiple_owners_no_edge() {
        // Two owners → ambiguous → no edge added (warning printed).
        let ps = projects(&[
            (
                "box4/infra-a",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "box4/infra-b",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "box4/app",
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
        assert!(graph.deps["box4/app"].is_empty());
    }

    #[test]
    fn test_build_graph_external_name_resolution() {
        // Owner uses one local alias; consumer uses a different local alias;
        // both resolve to "real-network-name" → edge should be created.
        let ps = projects(&[
            (
                "box4/owner",
                r#"
networks:
  local-name:
    name: real-network-name
"#,
            ),
            (
                "box4/consumer",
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
            graph.deps["box4/consumer"],
            BTreeSet::from(["box4/owner".to_string()])
        );
    }

    #[test]
    fn test_build_graph_parse_error_skips_project() {
        let ps = projects(&[
            ("box4/good", "networks: {}\n"),
            ("box4/bad", "{{{{not valid yaml"),
        ]);
        // Should not panic; "bad" is skipped with a warning.
        let graph = ProjectGraph::build(&ps).unwrap();
        assert!(graph.deps.contains_key("box4/good"));
        // "bad" key still present with empty deps (inserted by the pre-parse initialisation).
        assert!(graph.deps.contains_key("box4/bad"));
        assert!(graph.deps["box4/bad"].is_empty());
    }

    // -----------------------------------------------------------------------
    // Same-node guard — cross-node projects must NOT get edges
    // -----------------------------------------------------------------------

    #[test]
    fn test_cross_node_same_network_name_no_edge() {
        // "box4/infra" owns "shared-net" on box4.
        // "node3/app" consumes a resource also named "shared-net" — but on a
        // different node.  These are distinct on-node resources; no edge.
        let ps = projects(&[
            (
                "box4/infra",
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
        assert!(graph.deps["box4/infra"].is_empty());
    }

    #[test]
    fn test_cross_node_same_volume_name_no_edge() {
        let ps = projects(&[
            (
                "box4/db",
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
        // "box4/infra" owns "shared-net".
        // "box4/app" consumes "shared-net" on the SAME node → edge expected.
        // "node3/app" consumes "shared-net" on a DIFFERENT node → no edge.
        let ps = projects(&[
            (
                "box4/infra",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "box4/app",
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
        // Same-node: box4/app must depend on box4/infra.
        assert_eq!(
            graph.deps["box4/app"],
            BTreeSet::from(["box4/infra".to_string()])
        );
        // Cross-node: node3/app must NOT depend on box4/infra.
        assert!(
            graph.deps["node3/app"].is_empty(),
            "node3/app must not depend on box4/infra; got: {:?}",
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
                ("box4/a".to_string(), BTreeSet::from(["box4/b".to_string()])),
                ("box4/b".to_string(), BTreeSet::from(["box4/c".to_string()])),
                ("box4/c".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = graph.topo_sort().unwrap();
        assert_eq!(sorted, vec!["box4/c", "box4/b", "box4/a"]);
    }

    #[test]
    fn test_topo_sort_diamond() {
        // a depends on b and c; both b and c depend on d.
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "box4/a".to_string(),
                    BTreeSet::from(["box4/b".to_string(), "box4/c".to_string()]),
                ),
                ("box4/b".to_string(), BTreeSet::from(["box4/d".to_string()])),
                ("box4/c".to_string(), BTreeSet::from(["box4/d".to_string()])),
                ("box4/d".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = graph.topo_sort().unwrap();
        // d must come first, then b and c (alphabetical), then a.
        assert_eq!(sorted, vec!["box4/d", "box4/b", "box4/c", "box4/a"]);
    }

    #[test]
    fn test_topo_sort_no_deps() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                ("box4/a".to_string(), BTreeSet::new()),
                ("box4/b".to_string(), BTreeSet::new()),
                ("box4/c".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = graph.topo_sort().unwrap();
        assert_eq!(sorted, vec!["box4/a", "box4/b", "box4/c"]);
    }

    #[test]
    fn test_topo_sort_single_node() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([("box4/only".to_string(), BTreeSet::new())]),
        };
        let sorted = graph.topo_sort().unwrap();
        assert_eq!(sorted, vec!["box4/only"]);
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
                ("box4/a".to_string(), BTreeSet::from(["box4/b".to_string()])),
                ("box4/b".to_string(), BTreeSet::from(["box4/a".to_string()])),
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
                ("box4/x".to_string(), BTreeSet::from(["box4/y".to_string()])),
                ("box4/y".to_string(), BTreeSet::from(["box4/x".to_string()])),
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
                    "box4/web".to_string(),
                    BTreeSet::from(["box4/api".to_string()]),
                ),
                (
                    "box4/api".to_string(),
                    BTreeSet::from(["box4/db".to_string()]),
                ),
                ("box4/db".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = graph.topo_sort().unwrap();
        // db before api before web.
        let db_pos = sorted.iter().position(|s| s == "box4/db").unwrap();
        let api_pos = sorted.iter().position(|s| s == "box4/api").unwrap();
        let web_pos = sorted.iter().position(|s| s == "box4/web").unwrap();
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
                    "box4/app".to_string(),
                    BTreeSet::from(["box4/infra".to_string()]),
                ),
                ("box4/infra".to_string(), BTreeSet::new()),
            ]),
        };
        let rev = graph.reversed();
        assert!(rev.deps["box4/app"].is_empty());
        assert_eq!(
            rev.deps["box4/infra"],
            BTreeSet::from(["box4/app".to_string()])
        );
    }

    #[test]
    fn test_graph_reversed_complex() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                ("box4/a".to_string(), BTreeSet::from(["box4/c".to_string()])),
                ("box4/b".to_string(), BTreeSet::from(["box4/c".to_string()])),
                ("box4/c".to_string(), BTreeSet::new()),
            ]),
        };
        let rev = graph.reversed();
        assert!(rev.deps["box4/a"].is_empty());
        assert!(rev.deps["box4/b"].is_empty());
        assert_eq!(
            rev.deps["box4/c"],
            BTreeSet::from(["box4/a".to_string(), "box4/b".to_string()])
        );
    }

    #[test]
    fn test_graph_reversed_preserves_all_nodes() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "box4/app".to_string(),
                    BTreeSet::from(["box4/db".to_string()]),
                ),
                ("box4/db".to_string(), BTreeSet::new()),
            ]),
        };
        let rev = graph.reversed();
        // Both nodes must be present in the reversed graph.
        assert!(rev.deps.contains_key("box4/app"));
        assert!(rev.deps.contains_key("box4/db"));
    }

    #[test]
    fn test_graph_reversed_double_reverse_is_identity() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                ("box4/a".to_string(), BTreeSet::from(["box4/b".to_string()])),
                ("box4/b".to_string(), BTreeSet::new()),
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
                "box4/infra",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "box4/app",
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
        let infra_pos = sorted.iter().position(|s| s == "box4/infra").unwrap();
        let app_pos = sorted.iter().position(|s| s == "box4/app").unwrap();
        assert!(
            infra_pos < app_pos,
            "infra must come before app in topo order; got: {sorted:?}"
        );
    }

    #[test]
    fn test_build_and_topo_sort_reversed_consumer_before_owner() {
        let ps = projects(&[
            (
                "box4/infra",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "box4/app",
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
        let infra_pos = sorted.iter().position(|s| s == "box4/infra").unwrap();
        let app_pos = sorted.iter().position(|s| s == "box4/app").unwrap();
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
                "box4/alpha",
                r#"
networks:
  mesh:
    external: true
"#,
            ),
            (
                "box4/beta",
                r#"
networks:
  mesh:
    external: true
"#,
            ),
            (
                "box4/gamma",
                r#"
networks:
  mesh:
    external: true
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        for key in ["box4/alpha", "box4/beta", "box4/gamma"] {
            assert!(graph.deps[key].is_empty(), "{key} should have no deps");
        }
    }

    #[test]
    fn test_build_mixed_networks_and_volumes() {
        let ps = projects(&[
            (
                "box4/infra",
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
                "box4/app",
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
            graph.deps["box4/app"],
            BTreeSet::from(["box4/infra".to_string()])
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
        // box4/net-owner  owns   network "x"
        // box4/vol-owner  owns   volume  "x"
        // box4/net-consumer consumes network "x"  → should depend on net-owner only
        // box4/vol-consumer consumes volume  "x"  → should depend on vol-owner only
        let ps = projects(&[
            (
                "box4/net-owner",
                r#"
networks:
  x:
    name: x
"#,
            ),
            (
                "box4/vol-owner",
                r#"
volumes:
  x:
    name: x
"#,
            ),
            (
                "box4/net-consumer",
                r#"
networks:
  x:
    external: true
    name: x
"#,
            ),
            (
                "box4/vol-consumer",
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
            graph.deps["box4/net-consumer"],
            BTreeSet::from(["box4/net-owner".to_string()]),
            "net-consumer must only depend on net-owner, not vol-owner"
        );
        // vol-consumer depends only on vol-owner, not net-owner.
        assert_eq!(
            graph.deps["box4/vol-consumer"],
            BTreeSet::from(["box4/vol-owner".to_string()]),
            "vol-consumer must only depend on vol-owner, not net-owner"
        );
        // Owners have no deps.
        assert!(graph.deps["box4/net-owner"].is_empty());
        assert!(graph.deps["box4/vol-owner"].is_empty());
        // No edge between net-owner and vol-owner.
        assert!(!graph.deps["box4/vol-owner"].contains("box4/net-owner"));
        assert!(!graph.deps["box4/net-owner"].contains("box4/vol-owner"));
    }

    // Specifically: project A owns network "x", project B owns volume "x" → NO
    // edge between A and B in either direction.
    #[test]
    fn test_network_owner_and_volume_owner_same_name_no_edge() {
        let ps = projects(&[
            (
                "box4/a",
                r#"
networks:
  shared:
    name: x
"#,
            ),
            (
                "box4/b",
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
            graph.deps["box4/a"].is_empty(),
            "network owner must not depend on volume owner; got: {:?}",
            graph.deps["box4/a"]
        );
        assert!(
            graph.deps["box4/b"].is_empty(),
            "volume owner must not depend on network owner; got: {:?}",
            graph.deps["box4/b"]
        );
    }

    // Fix 2: NO-`name:` OWNER DROP
    // A non-external resource without an explicit `name:` should still register
    // as an owner under its key-derived effective name.
    #[test]
    fn test_owner_without_explicit_name_still_registers() {
        // box4/infra declares network "backend" WITHOUT a `name:` field.
        // Its effective name is the key "backend".
        // box4/app consumes it via `external: true` and no `name:` either
        // (so effective name is also "backend").
        let ps = projects(&[
            (
                "box4/infra",
                r#"
networks:
  backend: {}
"#,
            ),
            (
                "box4/app",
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
            graph.deps["box4/app"],
            BTreeSet::from(["box4/infra".to_string()]),
            "consumer must depend on owner even when owner has no explicit name: field; \
             got: {:?}",
            graph.deps["box4/app"]
        );
        assert!(graph.deps["box4/infra"].is_empty());
    }

    #[test]
    fn test_volume_owner_without_explicit_name_still_registers() {
        let ps = projects(&[
            (
                "box4/db",
                r#"
volumes:
  pgdata: {}
"#,
            ),
            (
                "box4/backup",
                r#"
volumes:
  pgdata:
    external: true
"#,
            ),
        ]);

        let graph = ProjectGraph::build(&ps).unwrap();
        assert_eq!(
            graph.deps["box4/backup"],
            BTreeSet::from(["box4/db".to_string()]),
            "volume consumer must depend on owner without explicit name:; \
             got: {:?}",
            graph.deps["box4/backup"]
        );
        assert!(graph.deps["box4/db"].is_empty());
    }

    // Fix 3: MULTI-OWNER WARNING SUPPRESSES VALID EDGES
    // When two projects on different nodes both "own" the same resource name,
    // a consumer on node B should still get a valid edge to the node-B owner;
    // the ambiguity on node A must not suppress the valid edge on node B.
    #[test]
    fn test_multi_owner_different_nodes_preserves_valid_edges() {
        // box4/infra-a  owns network "shared-net" on node box4.
        // node3/infra-b owns network "shared-net" on node node3.
        // From a global view there are two "owners", but within each node
        // there is exactly one owner, so:
        //   box4/app    (consumer, node box4)  → must depend on box4/infra-a
        //   node3/app   (consumer, node node3) → must depend on node3/infra-b
        let ps = projects(&[
            (
                "box4/infra-a",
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
                "box4/app",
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
            graph.deps["box4/app"],
            BTreeSet::from(["box4/infra-a".to_string()]),
            "box4/app must depend on box4/infra-a; got: {:?}",
            graph.deps["box4/app"]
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
        // box4 has two owners → consumer on box4 gets no edge (ambiguous).
        // node3 has one owner → consumer on node3 gets a valid edge.
        let ps = projects(&[
            (
                "box4/infra-a",
                r#"
networks:
  net:
    name: shared-net
"#,
            ),
            (
                "box4/infra-b",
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
                "box4/app",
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
        // box4/app: two owners on same node → ambiguous → no edge.
        assert!(
            graph.deps["box4/app"].is_empty(),
            "box4/app must have no edge when two owners exist on the same node; \
             got: {:?}",
            graph.deps["box4/app"]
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

    // -----------------------------------------------------------------------
    // Characterization of the compose YAML loader (issue #347): pins what
    // `ComposeFile` and `ProjectGraph::build` read today, so a change of YAML
    // parser keeps the same behaviour.
    // -----------------------------------------------------------------------

    fn load(yaml: &str) -> std::result::Result<ComposeFile, String> {
        ComposeFile::parse(yaml).map_err(|e| e.to_string())
    }

    #[test]
    fn characterize_empty_documents_are_an_empty_compose_file() {
        for yaml in [
            "",
            "  \n",
            "# only a comment\n",
            "---\n",
            "{}",
            "services:\n",
        ] {
            let c = load(yaml).unwrap_or_else(|e| panic!("{yaml:?}: {e}"));
            assert!(c.networks.is_empty() && c.volumes.is_empty() && c.services.is_empty());
        }
    }

    #[test]
    fn characterize_a_document_that_is_not_a_map_is_refused() {
        // characterized: a bare `~` is refused (unit), unlike the empty document.
        // characterized: worded `expected mapping`
        for yaml in ["~\n", "foo", "- a\n"] {
            let e = load(yaml).expect_err(yaml);
            assert!(e.contains("expected mapping"), "{yaml:?}: {e}");
        }
        // characterized: worded `expected mapping`
        for yaml in ["services: [a]\n", "services: foo\n"] {
            let e = load(yaml).expect_err(yaml);
            assert!(e.contains("expected mapping"), "{yaml:?}: {e}");
        }
    }

    #[test]
    fn characterize_services_map_keeps_every_body() {
        let c = load("services:\n  web:\n    image: x\n  db:\n    image: y\n").unwrap();
        assert_eq!(c.services.keys().collect::<Vec<_>>(), ["db", "web"]);
        // Null service bodies are kept as null values, not dropped or refused.
        let c = load("services:\n  web:\n  db: ~\n").unwrap();
        assert_eq!(c.services.keys().collect::<Vec<_>>(), ["db", "web"]);
        assert!(c.services.values().all(Yaml::is_null));
    }

    #[test]
    fn characterize_non_string_service_names_are_read_as_text() {
        // characterized: an int, bool or float key is accepted and becomes
        // the key's source text.
        for (yaml, name) in [
            ("services:\n  1:\n    image: x\n", "1"),
            ("services:\n  true:\n    image: x\n", "true"),
            ("services:\n  1.5:\n    image: x\n", "1.5"),
        ] {
            let c = load(yaml).unwrap_or_else(|e| panic!("{yaml:?}: {e}"));
            assert_eq!(c.services.keys().collect::<Vec<_>>(), [name], "{yaml:?}");
        }
        // characterized: a null key is refused
        let e = load("services:\n  ~:\n    image: x\n").expect_err("null key");
        assert!(e.contains("null is not allowed"), "{e}");
        let c = load("networks:\n  1: {}\n").unwrap();
        assert!(c.networks.contains_key("1"));
        // A sequence as a key is refused.
        // characterized: worded `expected string scalar`
        let e = load("services:\n  ? [a]\n  : image: x\n").expect_err("sequence key");
        assert!(e.contains("expected string scalar"), "{e}");
    }

    #[test]
    fn characterize_duplicate_keys_are_refused() {
        // characterized: a repeated map key is refused in every mapping, typed
        // ones included; the project is skipped with a warning
        for yaml in [
            "services:\n  web: {a: 1}\n  web: {b: 2}\n",
            "networks:\n  a:\n    external: true\n  a: {}\n",
        ] {
            let e = load(yaml).expect_err(yaml);
            assert!(e.contains("duplicate"), "{yaml:?}: {e}");
        }
    }

    #[test]
    fn characterize_anchors_and_aliases_resolve() {
        let c = load("x-common: &c\n  external: true\nnetworks:\n  backend: *c\n").unwrap();
        assert!(
            c.networks["backend"]
                .as_ref()
                .unwrap()
                .external
                .is_external()
        );
        assert!(load("networks:\n  a: *missing\n").is_err());
    }

    #[test]
    fn characterize_merge_keys_are_applied() {
        // characterized: `<<: *anchor` is expanded, as compose expands it, so the
        // merged `external: true` is seen
        let c =
            load("x-c: &c\n  external: true\n  name: shared\nnetworks:\n  backend:\n    <<: *c\n")
                .unwrap();
        let def = c.networks["backend"].as_ref().unwrap();
        assert!(def.external.is_external());
        assert_eq!(def.name.as_deref(), Some("shared"));
        let c = load("x-c: &c {image: x}\nservices:\n  web:\n    <<: *c\n").unwrap();
        assert!(c.services["web"].get("<<").is_none());
        assert_eq!(c.services["web"]["image"], Yaml::String("x".into()));
        // a local key beats the merged one
        let c = load(
            "x-c: &c\n  external: true\nnetworks:\n  backend:\n    <<: *c\n    external: false\n",
        )
        .unwrap();
        assert!(
            !c.networks["backend"]
                .as_ref()
                .unwrap()
                .external
                .is_external()
        );
        // a merge of anything but a mapping is refused
        assert!(load("networks:\n  a:\n    <<: 5\n").is_err());
    }

    #[test]
    fn characterize_external_flag_shapes() {
        // A map is external; a null or absent value is not.
        let c = load("networks:\n  a:\n    external:\n      name: foo\n").unwrap();
        assert!(c.networks["a"].as_ref().unwrap().external.is_external());
        let c = load("networks:\n  a:\n    external:\n").unwrap();
        assert!(!c.networks["a"].as_ref().unwrap().external.is_external());
        // characterized: a quoted "true", the YAML 1.1 word `yes`, an int
        // and a sequence match no variant: the file is refused.
        for v in ["\"true\"", "yes", "1", "[a]"] {
            let e = load(&format!("networks:\n  a:\n    external: {v}\n")).expect_err(v);
            assert!(e.contains("ExternalFlag"), "{v}: {e}");
        }
    }

    #[test]
    fn characterize_network_bodies_and_names() {
        let c = load("networks:\n  a:\n  b: ~\n").unwrap();
        assert!(c.networks["a"].is_none() && c.networks["b"].is_none());
        // A scalar `name` that is not text is read as its text; null is none.
        let c = load("networks:\n  a:\n    name: 5\n").unwrap();
        assert_eq!(c.networks["a"].as_ref().unwrap().name.as_deref(), Some("5"));
        let c = load("networks:\n  a:\n    name:\n").unwrap();
        assert_eq!(c.networks["a"].as_ref().unwrap().name, None);
        // Unknown fields and top-level keys are ignored.
        let c = load("version: '3'\nname: x\nnetworks:\n  a:\n    driver: bridge\n    foo: 1\n")
            .unwrap();
        assert_eq!(c.networks.len(), 1);
    }

    #[test]
    fn characterize_tags_bom_and_unreadable_documents() {
        let c = load("services:\n  web: !foo {a: 1}\n").unwrap();
        assert_eq!(c.services.len(), 1);
        assert!(load("\u{feff}networks: {}\n").is_ok());
        // Two documents, tab indentation and a syntax error are refused.
        for bad in [
            "services: {}\n---\nnetworks: {}\n",
            "services:\n\tweb: {}\n",
            "services: [\n",
        ] {
            assert!(load(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn characterize_build_reads_the_loader_through_the_graph() {
        let g = ProjectGraph::build(&projects(&[
            ("n/owner", "networks:\n  shared:\n    name: shared\n"),
            (
                "n/consumer",
                "x-c: &c\n  external: true\n  name: shared\nnetworks:\n  shared: *c\n",
            ),
            ("n/empty", ""),
            ("n/null", "~\n"),
            ("n/two-docs", "networks: {}\n---\nnetworks: {}\n"),
        ]))
        .unwrap();
        // characterized: empty YAML parses; `~` and two documents are skipped
        // with a warning; every key stays in the graph.
        assert_eq!(g.deps.len(), 5);
        assert!(g.deps["n/empty"].is_empty());
        assert!(g.deps["n/null"].is_empty());
        assert!(g.deps["n/two-docs"].is_empty());
        // The alias is resolved, so the consumer waits for the owner.
        assert_eq!(
            g.deps["n/consumer"],
            BTreeSet::from(["n/owner".to_string()])
        );
        // characterized: a merge key is applied, so a project that merges the
        // external flag in consumes the network and waits for its owner
        let g = ProjectGraph::build(&projects(&[
            ("n/owner", "networks:\n  shared:\n    name: shared\n"),
            (
                "n/merged",
                "x-c: &c\n  external: true\nnetworks:\n  shared:\n    <<: *c\n    name: shared\n",
            ),
        ]))
        .unwrap();
        assert_eq!(g.deps["n/merged"], BTreeSet::from(["n/owner".to_string()]));
    }
}
