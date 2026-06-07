use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::config::Config;
use crate::filter::filter_projects;

#[derive(Debug, Deserialize, Default)]
struct ComposeFile {
    #[serde(default)]
    services: BTreeMap<String, ServiceDef>,
    #[serde(default)]
    networks: BTreeMap<String, Option<NetworkDef>>,
    #[serde(default)]
    volumes: BTreeMap<String, Option<VolumeDef>>,
}

#[derive(Debug, Deserialize, Default)]
struct ServiceDef {
    #[serde(default)]
    depends_on: Option<DependsOn>,
    #[serde(default)]
    #[allow(dead_code)]
    networks: Option<ServiceNetworks>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DependsOn {
    List(Vec<String>),
    Map(BTreeMap<String, serde_yaml::Value>),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
#[allow(dead_code)]
enum ServiceNetworks {
    List(Vec<String>),
    Map(BTreeMap<String, serde_yaml::Value>),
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
    Map(BTreeMap<String, serde_yaml::Value>),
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

impl DependsOn {
    fn service_names(&self) -> Vec<String> {
        match self {
            DependsOn::List(v) => v.clone(),
            DependsOn::Map(m) => m.keys().cloned().collect(),
        }
    }
}

#[cfg(test)]
impl ServiceNetworks {
    fn network_names(&self) -> Vec<String> {
        match self {
            ServiceNetworks::List(v) => v.clone(),
            ServiceNetworks::Map(m) => m.keys().cloned().collect(),
        }
    }
}

fn parse_compose_file(path: &Path) -> Result<ComposeFile> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    let compose: ComposeFile = serde_yaml::from_str(&content)
        .with_context(|| format!("Failed to parse {}", path.display()))?;
    Ok(compose)
}

/// Resolve the effective external name for a network/volume.
/// If `name` is set, use that; otherwise fall back to the key.
fn external_name(key: &str, name: &Option<String>) -> String {
    name.clone().unwrap_or_else(|| key.to_string())
}

/// Service dependency info for a single service.
#[derive(Debug, PartialEq)]
pub struct ServiceInfo {
    pub name: String,
    pub depends_on: Vec<String>,
}

/// Dependency info for a single project.
#[derive(Debug, PartialEq)]
pub struct ProjectDeps {
    pub key: String,
    pub services: Vec<ServiceInfo>,
}

/// Cross-project shared resource.
#[derive(Debug, PartialEq)]
pub struct SharedResource {
    pub kind: ResourceKind,
    pub name: String,
    pub projects: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum ResourceKind {
    Network,
    Volume,
}

/// Result of analyzing dependencies across projects.
#[derive(Debug)]
pub struct DepsResult {
    pub project_deps: Vec<ProjectDeps>,
    pub shared_resources: Vec<SharedResource>,
}

/// Dependency graph between projects: project → set of projects it must wait for.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectGraph {
    pub deps: BTreeMap<String, BTreeSet<String>>,
}

impl ProjectGraph {
    /// Flip all edges: if A depends on B, reversed graph has B depends on A.
    /// Used for stop/down ordering (consumers before owners).
    pub fn reversed(&self) -> ProjectGraph {
        let mut rev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        // Ensure all nodes exist in the reversed graph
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

/// Build a project dependency graph based on shared resource ownership.
///
/// Ownership model:
/// - Owner: defines a named network/volume without `external: true`
/// - Consumer: references it with `external: true` and matching name
/// - If exactly one owner and 1+ consumers → owner must start before consumers
/// - If all external → externally managed, no edge
/// - If multiple owners → warn, no edge
pub fn build_project_graph(
    base_path: &Path,
    config: &Config,
    include: &[String],
    exclude: &[String],
) -> Result<ProjectGraph> {
    let filtered = filter_projects(&config.projects, include, exclude);

    // resource_name → set of owner project keys
    let mut resource_owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // resource_name → set of consumer project keys (external: true)
    let mut resource_consumers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (key, project) in &filtered {
        deps.entry(key.to_string()).or_default();

        let compose_path = base_path.join(&project.path).join(&project.compose_name);
        let compose = match parse_compose_file(&compose_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Warning: skipping {}: {}", key, e);
                continue;
            }
        };

        // Process networks
        for (net_key, net_def) in &compose.networks {
            let def = net_def.as_ref();
            let is_ext = def.is_some_and(|d| d.external.is_external());
            let name = external_name(net_key, &def.and_then(|d| d.name.clone()));

            if is_ext {
                resource_consumers
                    .entry(name)
                    .or_default()
                    .insert(key.to_string());
            } else if def.is_some() && def.unwrap().name.is_some() {
                // Non-external with an explicit name → this project owns the resource
                resource_owners
                    .entry(name)
                    .or_default()
                    .insert(key.to_string());
            }
        }

        // Process volumes
        for (vol_key, vol_def) in &compose.volumes {
            let def = vol_def.as_ref();
            let is_ext = def.is_some_and(|d| d.external.is_external());
            let name = external_name(vol_key, &def.and_then(|d| d.name.clone()));

            if is_ext {
                resource_consumers
                    .entry(name)
                    .or_default()
                    .insert(key.to_string());
            } else if def.is_some() && def.unwrap().name.is_some() {
                resource_owners
                    .entry(name)
                    .or_default()
                    .insert(key.to_string());
            }
        }
    }

    // Build edges: for each resource with exactly one owner and 1+ consumers,
    // each consumer depends on the owner.
    for (resource_name, owners) in &resource_owners {
        if owners.len() == 1 {
            let owner = owners.iter().next().unwrap();
            if let Some(consumers) = resource_consumers.get(resource_name) {
                for consumer in consumers {
                    if consumer != owner {
                        deps.entry(consumer.clone())
                            .or_default()
                            .insert(owner.clone());
                    }
                }
            }
        } else {
            eprintln!(
                "Warning: multiple projects own resource \"{}\": {}; skipping dependency ordering",
                resource_name,
                owners.iter().cloned().collect::<Vec<_>>().join(", ")
            );
        }
    }

    Ok(ProjectGraph { deps })
}

/// Topological sort using Kahn's algorithm with deterministic (BTreeSet) ordering.
/// Returns projects in dependency order (dependencies first).
/// Returns Err if a cycle is detected.
pub fn topo_sort(graph: &ProjectGraph) -> Result<Vec<String>> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut forward: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    // Initialize all nodes
    for (node, deps) in &graph.deps {
        in_degree.entry(node.clone()).or_insert(0);
        for dep in deps {
            in_degree.entry(dep.clone()).or_insert(0);
            forward.entry(dep.clone()).or_default().insert(node.clone());
        }
        *in_degree.entry(node.clone()).or_insert(0) += deps.len();
    }

    // Collect nodes with no incoming edges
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
        anyhow::bail!(
            "Dependency cycle detected among projects: {}",
            remaining.join(", ")
        );
    }

    Ok(result)
}

/// Analyze dependencies for filtered projects. Returns structured data.
pub fn analyze_deps(
    base_path: &Path,
    config: &Config,
    include: &[String],
    exclude: &[String],
) -> Result<Option<DepsResult>> {
    let filtered = filter_projects(&config.projects, include, exclude);

    if filtered.is_empty() {
        return Ok(None);
    }

    let mut project_deps = Vec::new();
    let mut shared_networks: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut shared_volumes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (key, project) in &filtered {
        let compose_path = base_path.join(&project.path).join(&project.compose_name);
        let compose = match parse_compose_file(&compose_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Warning: skipping {}: {}", key, e);
                continue;
            }
        };

        let services: Vec<ServiceInfo> = compose
            .services
            .iter()
            .map(|(svc_name, svc_def)| {
                let deps = svc_def
                    .depends_on
                    .as_ref()
                    .map(|d| d.service_names())
                    .unwrap_or_default();
                ServiceInfo {
                    name: svc_name.clone(),
                    depends_on: deps,
                }
            })
            .collect();

        project_deps.push(ProjectDeps {
            key: key.to_string(),
            services,
        });

        // Collect external networks
        for (net_key, net_def) in &compose.networks {
            let def = net_def.as_ref();
            let is_ext = def.is_some_and(|d| d.external.is_external());
            if is_ext {
                let name = external_name(net_key, &def.and_then(|d| d.name.clone()));
                shared_networks
                    .entry(name)
                    .or_default()
                    .insert(key.to_string());
            }
        }

        // Collect external volumes
        for (vol_key, vol_def) in &compose.volumes {
            let def = vol_def.as_ref();
            let is_ext = def.is_some_and(|d| d.external.is_external());
            if is_ext {
                let name = external_name(vol_key, &def.and_then(|d| d.name.clone()));
                shared_volumes
                    .entry(name)
                    .or_default()
                    .insert(key.to_string());
            }
        }
    }

    // Build shared resources (only those used by 2+ projects)
    let mut shared_resources = Vec::new();
    for (name, projects) in shared_networks {
        if projects.len() > 1 {
            shared_resources.push(SharedResource {
                kind: ResourceKind::Network,
                name,
                projects: projects.into_iter().collect(),
            });
        }
    }
    for (name, projects) in shared_volumes {
        if projects.len() > 1 {
            shared_resources.push(SharedResource {
                kind: ResourceKind::Volume,
                name,
                projects: projects.into_iter().collect(),
            });
        }
    }

    Ok(Some(DepsResult {
        project_deps,
        shared_resources,
    }))
}

/// Print dependency analysis results to stdout.
fn print_deps(result: &DepsResult) {
    let mut first = true;
    for project in &result.project_deps {
        if !first {
            println!();
        }
        first = false;

        println!("PROJECT: {}", project.key);
        println!("  Services:");

        for svc in &project.services {
            if svc.depends_on.is_empty() {
                println!("    {}", svc.name);
            } else {
                println!(
                    "    {} → depends on: {}",
                    svc.name,
                    svc.depends_on.join(", ")
                );
            }
        }
    }

    if !result.shared_resources.is_empty() {
        println!("\nCross-project dependencies:");
        for resource in &result.shared_resources {
            let kind = match resource.kind {
                ResourceKind::Network => "Network",
                ResourceKind::Volume => "Volume",
            };
            println!("  {} \"{}\":", kind, resource.name);
            println!("    {}", resource.projects.join(", "));
        }
    }
}

/// Analyze and display project dependencies.
pub fn show_deps(
    base_path: &Path,
    config: &Config,
    include: &[String],
    exclude: &[String],
) -> Result<()> {
    match analyze_deps(base_path, config, include, exclude)? {
        Some(result) => {
            print_deps(&result);
        }
        None => {
            println!("No projects found matching filters.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Project;
    use tempfile::TempDir;

    // --- Unit tests for YAML parsing ---

    #[test]
    fn test_parse_depends_on_short_form() {
        let yaml = r#"
services:
  web:
    depends_on:
      - db
      - redis
  db: {}
  redis: {}
"#;
        let compose: ComposeFile = serde_yaml::from_str(yaml).unwrap();
        let web = &compose.services["web"];
        let deps = web.depends_on.as_ref().unwrap().service_names();
        assert_eq!(deps, vec!["db", "redis"]);
    }

    #[test]
    fn test_parse_depends_on_long_form() {
        let yaml = r#"
services:
  web:
    depends_on:
      db:
        condition: service_healthy
      redis:
        condition: service_started
  db: {}
  redis: {}
"#;
        let compose: ComposeFile = serde_yaml::from_str(yaml).unwrap();
        let web = &compose.services["web"];
        let deps = web.depends_on.as_ref().unwrap().service_names();
        assert_eq!(deps, vec!["db", "redis"]);
    }

    #[test]
    fn test_parse_external_networks() {
        let yaml = r#"
services:
  web: {}
networks:
  backend:
    external: true
  frontend:
    external: true
    name: my-frontend
  internal: {}
"#;
        let compose: ComposeFile = serde_yaml::from_str(yaml).unwrap();
        let backend = compose.networks["backend"].as_ref().unwrap();
        assert!(backend.external.is_external());
        assert_eq!(external_name("backend", &backend.name), "backend");

        let frontend = compose.networks["frontend"].as_ref().unwrap();
        assert!(frontend.external.is_external());
        assert_eq!(external_name("frontend", &frontend.name), "my-frontend");

        // "internal: {}" deserializes with default (non-external) values
        let internal = compose.networks["internal"].as_ref().unwrap();
        assert!(!internal.external.is_external());
    }

    #[test]
    fn test_parse_external_volumes() {
        let yaml = r#"
services:
  db: {}
volumes:
  pgdata:
    external: true
  local-vol: {}
"#;
        let compose: ComposeFile = serde_yaml::from_str(yaml).unwrap();
        let pgdata = compose.volumes["pgdata"].as_ref().unwrap();
        assert!(pgdata.external.is_external());

        let local_vol = compose.volumes["local-vol"].as_ref().unwrap();
        assert!(!local_vol.external.is_external());
    }

    #[test]
    fn test_service_networks_list_form() {
        let yaml = r#"
services:
  web:
    networks:
      - frontend
      - backend
"#;
        let compose: ComposeFile = serde_yaml::from_str(yaml).unwrap();
        let web = &compose.services["web"];
        let nets = web.networks.as_ref().unwrap().network_names();
        assert_eq!(nets, vec!["frontend", "backend"]);
    }

    #[test]
    fn test_service_networks_map_form() {
        let yaml = r#"
services:
  web:
    networks:
      frontend:
        aliases:
          - web-frontend
      backend: {}
"#;
        let compose: ComposeFile = serde_yaml::from_str(yaml).unwrap();
        let web = &compose.services["web"];
        let nets = web.networks.as_ref().unwrap().network_names();
        assert_eq!(nets, vec!["backend", "frontend"]);
    }

    #[test]
    fn test_empty_compose_file() {
        let yaml = "{}";
        let compose: ComposeFile = serde_yaml::from_str(yaml).unwrap();
        assert!(compose.services.is_empty());
        assert!(compose.networks.is_empty());
        assert!(compose.volumes.is_empty());
    }

    // --- Helpers for integration tests ---

    /// Create a Config with projects pointing at subdirectories under `base_path`.
    fn make_config(_base_path: &Path, projects: Vec<(&str, &str, &str)>) -> Config {
        let mut project_map = BTreeMap::new();
        for (key, path, compose_name) in projects {
            project_map.insert(
                key.to_string(),
                Project {
                    path: path.to_string(),
                    compose_name: compose_name.to_string(),
                    exclude: false,
                },
            );
        }
        Config {
            last_scan: "2024-01-01T00:00:00Z".to_string(),
            version: "2.0.0".to_string(),
            projects: project_map,
            layout: crate::config::LayoutConfig::default(),
        }
    }

    /// Write a compose YAML file at base_path/subdir/compose_name.
    fn write_compose(base_path: &Path, subdir: &str, compose_name: &str, content: &str) {
        let dir = base_path.join(subdir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(compose_name), content).unwrap();
    }

    // --- Integration tests using TempDir fixtures ---

    #[test]
    fn test_analyze_single_project_service_deps() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "web",
            "docker-compose.yml",
            r#"
services:
  nginx:
    depends_on:
      - app
  app:
    depends_on:
      - db
      - redis
  db: {}
  redis: {}
"#,
        );

        let config = make_config(tmp.path(), vec![("web", "web", "docker-compose.yml")]);

        let result = analyze_deps(tmp.path(), &config, &[], &[])
            .unwrap()
            .unwrap();
        assert_eq!(result.project_deps.len(), 1);

        let project = &result.project_deps[0];
        assert_eq!(project.key, "web");
        assert_eq!(project.services.len(), 4);

        // Services are in BTreeMap order (alphabetical)
        assert_eq!(project.services[0].name, "app");
        assert_eq!(project.services[0].depends_on, vec!["db", "redis"]);
        assert_eq!(project.services[1].name, "db");
        assert!(project.services[1].depends_on.is_empty());
        assert_eq!(project.services[2].name, "nginx");
        assert_eq!(project.services[2].depends_on, vec!["app"]);
        assert_eq!(project.services[3].name, "redis");
        assert!(project.services[3].depends_on.is_empty());

        assert!(result.shared_resources.is_empty());
    }

    #[test]
    fn test_analyze_cross_project_shared_network() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "web-app",
            "docker-compose.yml",
            r#"
services:
  nginx: {}
networks:
  shared-backend:
    external: true
"#,
        );
        write_compose(
            tmp.path(),
            "monitoring",
            "docker-compose.yml",
            r#"
services:
  grafana: {}
networks:
  shared-backend:
    external: true
"#,
        );

        let config = make_config(
            tmp.path(),
            vec![
                ("monitoring", "monitoring", "docker-compose.yml"),
                ("web-app", "web-app", "docker-compose.yml"),
            ],
        );

        let result = analyze_deps(tmp.path(), &config, &[], &[])
            .unwrap()
            .unwrap();
        assert_eq!(result.project_deps.len(), 2);
        assert_eq!(result.shared_resources.len(), 1);

        let shared = &result.shared_resources[0];
        assert_eq!(shared.kind, ResourceKind::Network);
        assert_eq!(shared.name, "shared-backend");
        assert_eq!(shared.projects, vec!["monitoring", "web-app"]);
    }

    #[test]
    fn test_analyze_cross_project_shared_volume() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "web-app",
            "docker-compose.yml",
            r#"
services:
  app: {}
volumes:
  postgres-data:
    external: true
"#,
        );
        write_compose(
            tmp.path(),
            "backup",
            "docker-compose.yml",
            r#"
services:
  backup-agent: {}
volumes:
  postgres-data:
    external: true
"#,
        );

        let config = make_config(
            tmp.path(),
            vec![
                ("backup", "backup", "docker-compose.yml"),
                ("web-app", "web-app", "docker-compose.yml"),
            ],
        );

        let result = analyze_deps(tmp.path(), &config, &[], &[])
            .unwrap()
            .unwrap();
        assert_eq!(result.shared_resources.len(), 1);

        let shared = &result.shared_resources[0];
        assert_eq!(shared.kind, ResourceKind::Volume);
        assert_eq!(shared.name, "postgres-data");
        assert_eq!(shared.projects, vec!["backup", "web-app"]);
    }

    #[test]
    fn test_analyze_no_shared_when_only_one_project_uses_external() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "web-app",
            "docker-compose.yml",
            r#"
services:
  app: {}
networks:
  my-net:
    external: true
"#,
        );
        write_compose(
            tmp.path(),
            "api",
            "docker-compose.yml",
            r#"
services:
  api: {}
networks:
  internal-net: {}
"#,
        );

        let config = make_config(
            tmp.path(),
            vec![
                ("api", "api", "docker-compose.yml"),
                ("web-app", "web-app", "docker-compose.yml"),
            ],
        );

        let result = analyze_deps(tmp.path(), &config, &[], &[])
            .unwrap()
            .unwrap();
        assert!(result.shared_resources.is_empty());
    }

    #[test]
    fn test_analyze_with_include_filter() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "web-app",
            "docker-compose.yml",
            r#"
services:
  app: {}
"#,
        );
        write_compose(
            tmp.path(),
            "api",
            "docker-compose.yml",
            r#"
services:
  api: {}
"#,
        );

        let config = make_config(
            tmp.path(),
            vec![
                ("api", "api", "docker-compose.yml"),
                ("web-app", "web-app", "docker-compose.yml"),
            ],
        );

        let include = vec!["web-*".to_string()];
        let result = analyze_deps(tmp.path(), &config, &include, &[])
            .unwrap()
            .unwrap();
        assert_eq!(result.project_deps.len(), 1);
        assert_eq!(result.project_deps[0].key, "web-app");
    }

    #[test]
    fn test_analyze_empty_filters_returns_none() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "web-app",
            "docker-compose.yml",
            "services:\n  app: {}\n",
        );

        let config = make_config(
            tmp.path(),
            vec![("web-app", "web-app", "docker-compose.yml")],
        );

        // Exclude everything
        let exclude = vec!["*".to_string()];
        let result = analyze_deps(tmp.path(), &config, &[], &exclude).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_analyze_skips_missing_compose_file() {
        let tmp = TempDir::new().unwrap();
        // Don't create the compose file — project dir doesn't exist
        let config = make_config(tmp.path(), vec![("ghost", "ghost", "docker-compose.yml")]);

        let result = analyze_deps(tmp.path(), &config, &[], &[])
            .unwrap()
            .unwrap();
        // Project is skipped (warning printed to stderr), so no deps collected
        assert!(result.project_deps.is_empty());
    }

    #[test]
    fn test_analyze_external_network_with_custom_name() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "app-a",
            "docker-compose.yml",
            r#"
services:
  svc: {}
networks:
  local-alias:
    external: true
    name: real-network-name
"#,
        );
        write_compose(
            tmp.path(),
            "app-b",
            "docker-compose.yml",
            r#"
services:
  svc: {}
networks:
  different-alias:
    external: true
    name: real-network-name
"#,
        );

        let config = make_config(
            tmp.path(),
            vec![
                ("app-a", "app-a", "docker-compose.yml"),
                ("app-b", "app-b", "docker-compose.yml"),
            ],
        );

        let result = analyze_deps(tmp.path(), &config, &[], &[])
            .unwrap()
            .unwrap();
        assert_eq!(result.shared_resources.len(), 1);
        // Matched by external name, not local alias
        assert_eq!(result.shared_resources[0].name, "real-network-name");
        assert_eq!(result.shared_resources[0].projects, vec!["app-a", "app-b"]);
    }

    #[test]
    fn test_analyze_mixed_networks_and_volumes() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "app-a",
            "docker-compose.yml",
            r#"
services:
  web:
    depends_on:
      - db
  db: {}
networks:
  shared-net:
    external: true
volumes:
  shared-vol:
    external: true
"#,
        );
        write_compose(
            tmp.path(),
            "app-b",
            "docker-compose.yml",
            r#"
services:
  worker: {}
networks:
  shared-net:
    external: true
volumes:
  shared-vol:
    external: true
"#,
        );

        let config = make_config(
            tmp.path(),
            vec![
                ("app-a", "app-a", "docker-compose.yml"),
                ("app-b", "app-b", "docker-compose.yml"),
            ],
        );

        let result = analyze_deps(tmp.path(), &config, &[], &[])
            .unwrap()
            .unwrap();

        // Check service deps
        assert_eq!(result.project_deps.len(), 2);
        let app_a = &result.project_deps[0];
        assert_eq!(app_a.key, "app-a");
        let db_svc = app_a.services.iter().find(|s| s.name == "db").unwrap();
        assert!(db_svc.depends_on.is_empty());
        let web_svc = app_a.services.iter().find(|s| s.name == "web").unwrap();
        assert_eq!(web_svc.depends_on, vec!["db"]);

        // Check shared resources: one network + one volume
        assert_eq!(result.shared_resources.len(), 2);
        let net = result
            .shared_resources
            .iter()
            .find(|r| r.kind == ResourceKind::Network)
            .unwrap();
        assert_eq!(net.name, "shared-net");
        let vol = result
            .shared_resources
            .iter()
            .find(|r| r.kind == ResourceKind::Volume)
            .unwrap();
        assert_eq!(vol.name, "shared-vol");
    }

    #[test]
    fn test_analyze_depends_on_long_form_from_file() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "myapp",
            "compose.yaml",
            r#"
services:
  web:
    depends_on:
      db:
        condition: service_healthy
      cache:
        condition: service_started
  db: {}
  cache: {}
"#,
        );

        let config = make_config(tmp.path(), vec![("myapp", "myapp", "compose.yaml")]);

        let result = analyze_deps(tmp.path(), &config, &[], &[])
            .unwrap()
            .unwrap();
        let project = &result.project_deps[0];
        let web = project.services.iter().find(|s| s.name == "web").unwrap();
        assert_eq!(web.depends_on, vec!["cache", "db"]);
    }

    // --- ProjectGraph tests ---

    #[test]
    fn test_build_graph_owner_and_consumers() {
        let tmp = TempDir::new().unwrap();
        // infra owns "shared-net" (non-external, with name)
        write_compose(
            tmp.path(),
            "infra",
            "docker-compose.yml",
            r#"
services:
  proxy: {}
networks:
  backend:
    name: shared-net
"#,
        );
        // app-a is a consumer (external: true)
        write_compose(
            tmp.path(),
            "app-a",
            "docker-compose.yml",
            r#"
services:
  web: {}
networks:
  backend:
    external: true
    name: shared-net
"#,
        );
        // app-b is also a consumer
        write_compose(
            tmp.path(),
            "app-b",
            "docker-compose.yml",
            r#"
services:
  api: {}
networks:
  backend:
    external: true
    name: shared-net
"#,
        );

        let config = make_config(
            tmp.path(),
            vec![
                ("app-a", "app-a", "docker-compose.yml"),
                ("app-b", "app-b", "docker-compose.yml"),
                ("infra", "infra", "docker-compose.yml"),
            ],
        );

        let graph = build_project_graph(tmp.path(), &config, &[], &[]).unwrap();
        // app-a and app-b should depend on infra
        assert_eq!(graph.deps["app-a"], BTreeSet::from(["infra".to_string()]));
        assert_eq!(graph.deps["app-b"], BTreeSet::from(["infra".to_string()]));
        assert!(graph.deps["infra"].is_empty());
    }

    #[test]
    fn test_build_graph_all_external_no_edges() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "app-a",
            "docker-compose.yml",
            r#"
services:
  web: {}
networks:
  shared:
    external: true
"#,
        );
        write_compose(
            tmp.path(),
            "app-b",
            "docker-compose.yml",
            r#"
services:
  api: {}
networks:
  shared:
    external: true
"#,
        );

        let config = make_config(
            tmp.path(),
            vec![
                ("app-a", "app-a", "docker-compose.yml"),
                ("app-b", "app-b", "docker-compose.yml"),
            ],
        );

        let graph = build_project_graph(tmp.path(), &config, &[], &[]).unwrap();
        assert!(graph.deps["app-a"].is_empty());
        assert!(graph.deps["app-b"].is_empty());
    }

    #[test]
    fn test_build_graph_volume_ownership() {
        let tmp = TempDir::new().unwrap();
        write_compose(
            tmp.path(),
            "db",
            "docker-compose.yml",
            r#"
services:
  postgres: {}
volumes:
  pgdata:
    name: shared-pgdata
"#,
        );
        write_compose(
            tmp.path(),
            "backup",
            "docker-compose.yml",
            r#"
services:
  agent: {}
volumes:
  pgdata:
    external: true
    name: shared-pgdata
"#,
        );

        let config = make_config(
            tmp.path(),
            vec![
                ("backup", "backup", "docker-compose.yml"),
                ("db", "db", "docker-compose.yml"),
            ],
        );

        let graph = build_project_graph(tmp.path(), &config, &[], &[]).unwrap();
        assert_eq!(graph.deps["backup"], BTreeSet::from(["db".to_string()]));
        assert!(graph.deps["db"].is_empty());
    }

    #[test]
    fn test_topo_sort_linear() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                ("a".to_string(), BTreeSet::from(["b".to_string()])),
                ("b".to_string(), BTreeSet::from(["c".to_string()])),
                ("c".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = topo_sort(&graph).unwrap();
        assert_eq!(sorted, vec!["c", "b", "a"]);
    }

    #[test]
    fn test_topo_sort_diamond() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                (
                    "a".to_string(),
                    BTreeSet::from(["b".to_string(), "c".to_string()]),
                ),
                ("b".to_string(), BTreeSet::from(["d".to_string()])),
                ("c".to_string(), BTreeSet::from(["d".to_string()])),
                ("d".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = topo_sort(&graph).unwrap();
        // d must come first, then b and c (alphabetical), then a
        assert_eq!(sorted, vec!["d", "b", "c", "a"]);
    }

    #[test]
    fn test_topo_sort_no_deps() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                ("a".to_string(), BTreeSet::new()),
                ("b".to_string(), BTreeSet::new()),
                ("c".to_string(), BTreeSet::new()),
            ]),
        };
        let sorted = topo_sort(&graph).unwrap();
        assert_eq!(sorted, vec!["a", "b", "c"]);
    }

    #[test]
    fn test_topo_sort_cycle_detected() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                ("a".to_string(), BTreeSet::from(["b".to_string()])),
                ("b".to_string(), BTreeSet::from(["a".to_string()])),
            ]),
        };
        let result = topo_sort(&graph);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("cycle"), "error should mention cycle: {}", err);
    }

    #[test]
    fn test_graph_reversed() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                ("app".to_string(), BTreeSet::from(["infra".to_string()])),
                ("infra".to_string(), BTreeSet::new()),
            ]),
        };
        let rev = graph.reversed();
        assert!(rev.deps["app"].is_empty());
        assert_eq!(rev.deps["infra"], BTreeSet::from(["app".to_string()]));
    }

    #[test]
    fn test_graph_reversed_complex() {
        let graph = ProjectGraph {
            deps: BTreeMap::from([
                ("a".to_string(), BTreeSet::from(["c".to_string()])),
                ("b".to_string(), BTreeSet::from(["c".to_string()])),
                ("c".to_string(), BTreeSet::new()),
            ]),
        };
        let rev = graph.reversed();
        assert!(rev.deps["a"].is_empty());
        assert!(rev.deps["b"].is_empty());
        assert_eq!(
            rev.deps["c"],
            BTreeSet::from(["a".to_string(), "b".to_string()])
        );
    }

    #[test]
    fn test_analyze_three_projects_sharing_network() {
        let tmp = TempDir::new().unwrap();
        for name in &["alpha", "beta", "gamma"] {
            write_compose(
                tmp.path(),
                name,
                "docker-compose.yml",
                r#"
services:
  svc: {}
networks:
  mesh:
    external: true
"#,
            );
        }

        let config = make_config(
            tmp.path(),
            vec![
                ("alpha", "alpha", "docker-compose.yml"),
                ("beta", "beta", "docker-compose.yml"),
                ("gamma", "gamma", "docker-compose.yml"),
            ],
        );

        let result = analyze_deps(tmp.path(), &config, &[], &[])
            .unwrap()
            .unwrap();
        assert_eq!(result.shared_resources.len(), 1);
        assert_eq!(
            result.shared_resources[0].projects,
            vec!["alpha", "beta", "gamma"]
        );
    }
}
