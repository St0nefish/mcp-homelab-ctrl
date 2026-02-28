use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn default_columns() -> usize {
    2
}

fn default_rows() -> usize {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayoutConfig {
    #[serde(default = "default_columns")]
    pub columns: usize,
    #[serde(default = "default_rows")]
    pub rows: usize,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            columns: default_columns(),
            rows: default_rows(),
        }
    }
}

impl LayoutConfig {
    pub fn panes(&self) -> usize {
        self.columns * self.rows
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Config {
    pub last_scan: String,
    pub version: String,
    pub projects: BTreeMap<String, Project>,
    #[serde(default)]
    pub layout: LayoutConfig,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Project {
    pub path: String,
    pub compose_name: String,
    #[serde(default)]
    pub exclude: bool,
}

impl Config {
    pub fn config_path(base_path: &Path) -> PathBuf {
        base_path.join(".dcc-config.json")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse {}", path.display()))
    }

    pub fn save(&self, base_path: &Path) -> Result<()> {
        let path = Self::config_path(base_path);
        let content = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, content)
            .with_context(|| format!("Failed to write {}", path.display()))?;
        Ok(())
    }

    pub fn active_projects(&self) -> Vec<(&String, &Project)> {
        self.projects.iter().filter(|(_, p)| !p.exclude).collect()
    }
}

/// Find config file, preferring .dcc-config.json over legacy .dctl-config.json
pub fn find_config(base_path: &Path) -> Option<PathBuf> {
    let dcc = base_path.join(".dcc-config.json");
    if dcc.exists() {
        return Some(dcc);
    }
    let dctl = base_path.join(".dctl-config.json");
    if dctl.exists() {
        return Some(dctl);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_config() -> Config {
        let mut projects = BTreeMap::new();
        projects.insert(
            "web-app".to_string(),
            Project {
                path: "web/app".to_string(),
                compose_name: "docker-compose.yml".to_string(),
                exclude: false,
            },
        );
        projects.insert(
            "db-main".to_string(),
            Project {
                path: "db/main".to_string(),
                compose_name: "compose.yml".to_string(),
                exclude: true,
            },
        );
        projects.insert(
            "cache".to_string(),
            Project {
                path: "cache".to_string(),
                compose_name: "docker-compose.yml".to_string(),
                exclude: false,
            },
        );
        Config {
            last_scan: "2024-01-15T10:30:00Z".to_string(),
            version: "2.0.0".to_string(),
            projects,
            layout: LayoutConfig::default(),
        }
    }

    #[test]
    fn test_config_path() {
        let path = Config::config_path(Path::new("/data/docker"));
        assert_eq!(path, PathBuf::from("/data/docker/.dcc-config.json"));
    }

    #[test]
    fn test_active_projects_excludes_flagged() {
        let config = make_config();
        let active = config.active_projects();
        assert_eq!(active.len(), 2);
        assert!(active.iter().all(|(_, p)| !p.exclude));
        let keys: Vec<&str> = active.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"web-app"));
        assert!(keys.contains(&"cache"));
        assert!(!keys.contains(&"db-main"));
    }

    #[test]
    fn test_save_and_load_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let config = make_config();
        config.save(tmp.path()).unwrap();

        let loaded = Config::load(&Config::config_path(tmp.path())).unwrap();
        assert_eq!(loaded.version, "2.0.0");
        assert_eq!(loaded.projects.len(), 3);
        assert_eq!(loaded.projects["web-app"].path, "web/app");
        assert!(loaded.projects["db-main"].exclude);
    }

    #[test]
    fn test_load_nonexistent_file_errors() {
        let result = Config::load(Path::new("/nonexistent/path/config.json"));
        assert!(result.is_err());
    }

    #[test]
    fn test_load_invalid_json_errors() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("bad.json");
        std::fs::write(&path, "not valid json{{{").unwrap();
        let result = Config::load(&path);
        assert!(result.is_err());
    }

    #[test]
    fn test_project_exclude_defaults_false() {
        let json = r#"{"path": "test", "compose_name": "docker-compose.yml"}"#;
        let project: Project = serde_json::from_str(json).unwrap();
        assert!(!project.exclude);
    }

    #[test]
    fn test_find_config_prefers_dcc() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join(".dcc-config.json"), "{}").unwrap();
        std::fs::write(tmp.path().join(".dctl-config.json"), "{}").unwrap();

        let found = find_config(tmp.path()).unwrap();
        assert!(found.ends_with(".dcc-config.json"));
    }

    #[test]
    fn test_find_config_falls_back_to_legacy() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join(".dctl-config.json"), "{}").unwrap();

        let found = find_config(tmp.path()).unwrap();
        assert!(found.ends_with(".dctl-config.json"));
    }

    #[test]
    fn test_find_config_returns_none() {
        let tmp = TempDir::new().unwrap();
        assert!(find_config(tmp.path()).is_none());
    }

    #[test]
    fn test_layout_config_defaults() {
        let layout = LayoutConfig::default();
        assert_eq!(layout.columns, 2);
        assert_eq!(layout.rows, 1);
        assert_eq!(layout.panes(), 2);
    }

    #[test]
    fn test_layout_config_panes() {
        let layout = LayoutConfig {
            columns: 3,
            rows: 2,
        };
        assert_eq!(layout.panes(), 6);
    }

    #[test]
    fn test_config_without_layout_deserializes() {
        let json = r#"{
            "last_scan": "2024-01-15T10:30:00Z",
            "version": "2.0.0",
            "projects": {}
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert_eq!(config.layout.columns, 2);
        assert_eq!(config.layout.rows, 1);
    }

    #[test]
    fn test_config_with_layout_deserializes() {
        let json = r#"{
            "last_scan": "2024-01-15T10:30:00Z",
            "version": "2.0.0",
            "projects": {},
            "layout": {"columns": 3, "rows": 2}
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert_eq!(config.layout.columns, 3);
        assert_eq!(config.layout.rows, 2);
    }
}
