use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;

use crate::error::{ConfigError, DeployerError};

pub type ZfsProperties = HashMap<String, String>;

#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotRetentionConfig {
    #[serde(default = "default_keep")]
    pub keep: u32,
    #[serde(default = "default_prefix")]
    pub prefix: String,
}

fn default_keep() -> u32 {
    5
}
fn default_prefix() -> String {
    "deploy".to_string()
}

impl Default for SnapshotRetentionConfig {
    fn default() -> Self {
        Self {
            keep: 5,
            prefix: "deploy".to_string(),
        }
    }
}

impl SnapshotRetentionConfig {
    pub fn validate(&self) -> Result<(), DeployerError> {
        if self.keep < 1 {
            return Err(ConfigError::Validation("keep must be at least 1".into()).into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct GlobalConfig {
    pub snapshots: Option<SnapshotRetentionConfig>,
}

impl GlobalConfig {
    pub fn from_file(path: &Path) -> Result<Self, DeployerError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::NotFound(format!("{}: {e}", path.display())))?;
        let config: Self =
            serde_json::from_str(&content).map_err(|e| ConfigError::Parse(e.to_string()))?;
        Ok(config)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct NodeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub host: String,
    pub user: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub snapshots: Option<SnapshotRetentionConfig>,
}

fn default_true() -> bool {
    true
}
fn default_port() -> u16 {
    22
}

impl NodeConfig {
    pub fn from_file(path: &Path) -> Result<Self, DeployerError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::NotFound(format!("{}: {e}", path.display())))?;
        let config: Self =
            serde_json::from_str(&content).map_err(|e| ConfigError::Parse(e.to_string()))?;
        Ok(config)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatasetConfig {
    pub name: String,
    pub mountpoint: String,
    #[serde(default = "default_root")]
    pub owner: String,
    #[serde(default = "default_root")]
    pub group: String,
    #[serde(default)]
    pub properties: ZfsProperties,
}

fn default_root() -> String {
    "root".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubvolumeConfig {
    pub path: String,
    #[serde(default = "default_root")]
    pub owner: String,
    #[serde(default = "default_root")]
    pub group: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DirectoryConfig {
    pub path: String,
    #[serde(default = "default_root")]
    pub owner: String,
    #[serde(default = "default_root")]
    pub group: String,
    #[serde(default = "default_mode")]
    pub mode: String,
}

fn default_mode() -> String {
    "755".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct FilePermissionConfig {
    pub path: String,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub mode: Option<String>,
}

// Healthcheck config types

#[derive(Debug, Clone, Deserialize)]
pub struct DockerHealthcheck {
    #[serde(default = "default_timeout_60")]
    pub timeout: u64,
    #[serde(default = "default_interval_2")]
    pub interval: u64,
}

fn default_timeout_60() -> u64 {
    60
}
fn default_interval_2() -> u64 {
    2
}

#[derive(Debug, Clone, Deserialize)]
pub struct ContainerHealthcheck {
    pub image: String,
    pub command: String,
    pub network: Option<String>,
    #[serde(default = "default_timeout_30")]
    pub timeout: u64,
    #[serde(default = "default_retries_1")]
    pub retries: u32,
    #[serde(default = "default_interval_2")]
    pub interval: u64,
    #[serde(default)]
    pub start_period: u64,
}

fn default_timeout_30() -> u64 {
    30
}
fn default_retries_1() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommandHealthcheck {
    pub command: String,
    #[serde(default = "default_timeout_30")]
    pub timeout: u64,
    #[serde(default = "default_retries_1")]
    pub retries: u32,
    #[serde(default = "default_interval_2")]
    pub interval: u64,
    #[serde(default)]
    pub start_period: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommandSshHealthcheck {
    pub command: String,
    #[serde(default = "default_timeout_30")]
    pub timeout: u64,
    #[serde(default = "default_retries_1")]
    pub retries: u32,
    #[serde(default = "default_interval_2")]
    pub interval: u64,
    #[serde(default)]
    pub start_period: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum HealthcheckConfig {
    Docker(DockerHealthcheck),
    Container(ContainerHealthcheck),
    Command(CommandHealthcheck),
    CommandSsh(CommandSshHealthcheck),
}

#[derive(Debug, Clone, Deserialize)]
pub struct ZfsConfig {
    #[serde(default)]
    pub datasets: Vec<DatasetConfig>,
    #[serde(default)]
    pub snapshots: SnapshotRetentionConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BtrfsConfig {
    #[serde(default)]
    pub subvolumes: Vec<SubvolumeConfig>,
    #[serde(default)]
    pub snapshots: SnapshotRetentionConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DirectoriesConfig {
    #[serde(default)]
    pub paths: Vec<DirectoryConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub sync_only: bool,
    #[serde(default = "default_true")]
    pub pull: bool,
    pub path: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub services: Vec<String>,
    pub zfs: Option<ZfsConfig>,
    pub btrfs: Option<BtrfsConfig>,
    pub directories: Option<DirectoriesConfig>,
    #[serde(default)]
    pub files: Vec<FilePermissionConfig>,
    pub healthcheck: Option<HealthcheckConfig>,
}

fn default_priority() -> i32 {
    1
}

impl ProjectConfig {
    pub fn from_file(path: &Path) -> Result<Self, DeployerError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::NotFound(format!("{}: {e}", path.display())))?;
        let config: Self =
            serde_json::from_str(&content).map_err(|e| ConfigError::Parse(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), DeployerError> {
        if self.priority < 0 {
            return Err(ConfigError::Validation("Priority must be non-negative".into()).into());
        }
        Ok(())
    }

    pub fn get_default_ownership(&self) -> Result<(&str, &str), DeployerError> {
        if let Some(ref zfs) = self.zfs {
            if let Some(ds) = zfs.datasets.first() {
                return Ok((&ds.owner, &ds.group));
            }
        }
        if let Some(ref btrfs) = self.btrfs {
            if let Some(sv) = btrfs.subvolumes.first() {
                return Ok((&sv.owner, &sv.group));
            }
        }
        if let Some(ref dirs) = self.directories {
            if let Some(d) = dirs.paths.first() {
                return Ok((&d.owner, &d.group));
            }
        }
        Err(ConfigError::Validation(
            "No storage configuration found. Configure zfs.datasets, btrfs.subvolumes, or directories.paths to specify ownership.".into()
        ).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_basic_project_config() {
        let json = r#"{
            "enabled": true,
            "path": "/opt/homelab/deployments/test-app-basic",
            "directories": {
                "paths": [
                    { "path": "/opt/homelab/deployments/test-app-basic", "owner": "deploy", "group": "deploy" }
                ]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.enabled);
        assert_eq!(config.path, "/opt/homelab/deployments/test-app-basic");
        assert!(config.zfs.is_none());
        assert!(config.btrfs.is_none());
        assert!(config.directories.is_some());
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "deploy");
        assert_eq!(group, "deploy");
    }

    #[test]
    fn test_parse_docker_healthcheck() {
        let json = r#"{
            "enabled": true,
            "path": "/opt/test",
            "directories": { "paths": [{ "path": "/opt/test", "owner": "root", "group": "root" }] },
            "healthcheck": {
                "type": "docker",
                "timeout": 30,
                "interval": 2
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Docker(hc) => {
                assert_eq!(hc.timeout, 30);
                assert_eq!(hc.interval, 2);
            }
            _ => panic!("Expected Docker healthcheck"),
        }
    }

    #[test]
    fn test_parse_container_healthcheck() {
        let json = r#"{
            "enabled": true,
            "path": "/tmp/test",
            "directories": { "paths": [{ "path": "/tmp/test", "owner": "deploy", "group": "deploy" }] },
            "healthcheck": {
                "type": "container",
                "image": "curlimages/curl:8.11.0",
                "command": "curl -sf http://app:8080/health",
                "network": "app_default",
                "timeout": 30,
                "retries": 3,
                "interval": 2,
                "start_period": 5
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Container(hc) => {
                assert_eq!(hc.image, "curlimages/curl:8.11.0");
                assert_eq!(hc.retries, 3);
                assert_eq!(hc.start_period, 5);
                assert_eq!(hc.network.as_deref(), Some("app_default"));
            }
            _ => panic!("Expected Container healthcheck"),
        }
    }

    #[test]
    fn test_parse_command_ssh_healthcheck() {
        let json = r#"{
            "enabled": true,
            "path": "/opt/test",
            "directories": { "paths": [{ "path": "/opt/test", "owner": "deploy", "group": "deploy" }] },
            "healthcheck": {
                "type": "command-ssh",
                "command": "curl -sf http://localhost:8082/",
                "timeout": 30
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::CommandSsh(hc) => {
                assert_eq!(hc.command, "curl -sf http://localhost:8082/");
                assert_eq!(hc.timeout, 30);
                assert_eq!(hc.retries, 1); // default
            }
            _ => panic!("Expected CommandSsh healthcheck"),
        }
    }

    #[test]
    fn test_parse_zfs_config() {
        let json = r#"{
            "enabled": true,
            "pull": false,
            "path": "/testpool/zfs-webapp",
            "priority": 1,
            "zfs": {
                "datasets": [
                    {
                        "name": "testpool/zfs-webapp",
                        "mountpoint": "/testpool/zfs-webapp",
                        "owner": "deploy",
                        "group": "deploy",
                        "properties": { "compression": "lz4" }
                    },
                    {
                        "name": "testpool/zfs-webapp/redis-data",
                        "mountpoint": "/testpool/zfs-webapp/redis-data",
                        "owner": "999",
                        "group": "999",
                        "properties": { "compression": "lz4", "recordsize": "16K" }
                    }
                ],
                "snapshots": { "keep": 3, "prefix": "deploy" }
            },
            "healthcheck": { "type": "docker", "timeout": 15, "interval": 1 }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let zfs = config.zfs.as_ref().unwrap();
        assert_eq!(zfs.datasets.len(), 2);
        assert_eq!(zfs.datasets[0].name, "testpool/zfs-webapp");
        assert_eq!(zfs.datasets[1].properties["recordsize"], "16K");
        assert_eq!(zfs.snapshots.keep, 3);
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "deploy");
        assert_eq!(group, "deploy");
    }

    #[test]
    fn test_parse_btrfs_config() {
        let json = r#"{
            "enabled": true,
            "pull": false,
            "path": "/testbtrfs/btrfs-webapp",
            "btrfs": {
                "subvolumes": [
                    { "path": "/testbtrfs/btrfs-webapp", "owner": "deploy", "group": "deploy" },
                    { "path": "/testbtrfs/btrfs-webapp/redis-data", "owner": "999", "group": "999" }
                ],
                "snapshots": { "keep": 3, "prefix": "deploy" }
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let btrfs = config.btrfs.as_ref().unwrap();
        assert_eq!(btrfs.subvolumes.len(), 2);
        assert_eq!(btrfs.snapshots.keep, 3);
    }

    #[test]
    fn test_parse_node_config() {
        let json = r#"{ "host": "test-node", "user": "deploy", "port": 22 }"#;
        let config: NodeConfig = serde_json::from_str(json).unwrap();
        assert!(config.enabled);
        assert_eq!(config.host, "test-node");
        assert_eq!(config.user, "deploy");
        assert_eq!(config.port, 22);
    }

    #[test]
    fn test_parse_disabled_project() {
        let json = r#"{
            "enabled": false,
            "path": "/opt/homelab/deployments/test-app-disabled",
            "directories": {
                "paths": [{ "path": "/opt/homelab/deployments/test-app-disabled", "owner": "deploy", "group": "deploy" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(!config.enabled);
    }

    #[test]
    fn test_default_snapshot_config() {
        let config = SnapshotRetentionConfig::default();
        assert_eq!(config.keep, 5);
        assert_eq!(config.prefix, "deploy");
    }

    #[test]
    fn test_global_config_default() {
        let json = r#"{}"#;
        let config: GlobalConfig = serde_json::from_str(json).unwrap();
        assert!(config.snapshots.is_none());
    }

    #[test]
    fn test_global_config_with_snapshots() {
        let json = r#"{ "snapshots": { "keep": 10, "prefix": "auto" } }"#;
        let config: GlobalConfig = serde_json::from_str(json).unwrap();
        let snap = config.snapshots.unwrap();
        assert_eq!(snap.keep, 10);
        assert_eq!(snap.prefix, "auto");
    }

    #[test]
    fn test_parse_fixture_files() {
        // Parse real fixture files to verify compatibility
        let fixtures = [
            "tests/fixtures/nodes/test-node/test-app-basic/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-broken/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-disabled/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-healthcheck-ssh/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-healthcheck/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-priority/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-with-env/deploy.json",
        ];

        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for fixture in &fixtures {
            let path = base.join(fixture);
            if path.exists() {
                let content = std::fs::read_to_string(&path).unwrap();
                let _config: ProjectConfig = serde_json::from_str(&content)
                    .unwrap_or_else(|e| panic!("Failed to parse {fixture}: {e}"));
            }
        }
    }

    #[test]
    fn test_parse_node_fixture() {
        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let path = base.join("tests/fixtures/nodes/test-node/deploy.json");
        if path.exists() {
            let content = std::fs::read_to_string(&path).unwrap();
            let _config: NodeConfig = serde_json::from_str(&content).unwrap();
        }
    }

    #[test]
    fn test_file_permission_config() {
        let json = r#"{
            "enabled": true,
            "path": "/opt/test",
            "directories": { "paths": [{ "path": "/opt/test", "owner": "root", "group": "root" }] },
            "files": [
                { "path": "docker-compose.yml", "mode": "644" },
                { "path": "secrets/db.env", "owner": "app", "group": "app", "mode": "600" }
            ]
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.files.len(), 2);
        assert_eq!(config.files[0].path, "docker-compose.yml");
        assert_eq!(config.files[0].mode.as_deref(), Some("644"));
        assert!(config.files[0].owner.is_none());
        assert_eq!(config.files[1].owner.as_deref(), Some("app"));
    }

    #[test]
    fn test_project_config_defaults() {
        let json = r#"{
            "path": "/opt/test",
            "directories": { "paths": [{ "path": "/opt/test", "owner": "root", "group": "root" }] }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.enabled);
        assert!(!config.sync_only);
        assert!(config.pull);
        assert_eq!(config.priority, 1);
        assert!(config.services.is_empty());
        assert!(config.files.is_empty());
        assert!(config.healthcheck.is_none());
    }

    // --- Priority validation ---

    #[test]
    fn test_priority_zero_is_valid() {
        let json = r#"{ "path": "/opt/test", "priority": 0 }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_priority_negative_is_invalid() {
        let json = r#"{ "path": "/opt/test", "priority": -1 }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_priority_large_positive_is_valid() {
        let json = r#"{ "path": "/opt/test", "priority": 1000 }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_ok());
    }

    // --- get_default_ownership ---

    #[test]
    fn test_ownership_from_zfs() {
        let json = r#"{
            "path": "/pool/app",
            "zfs": {
                "datasets": [{ "name": "pool/app", "mountpoint": "/pool/app", "owner": "zfsuser", "group": "zfsgrp" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "zfsuser");
        assert_eq!(group, "zfsgrp");
    }

    #[test]
    fn test_ownership_from_btrfs() {
        let json = r#"{
            "path": "/btrfs/app",
            "btrfs": {
                "subvolumes": [{ "path": "/btrfs/app", "owner": "btrfsuser", "group": "btrfsgrp" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "btrfsuser");
        assert_eq!(group, "btrfsgrp");
    }

    #[test]
    fn test_ownership_from_directories() {
        let json = r#"{
            "path": "/opt/app",
            "directories": {
                "paths": [{ "path": "/opt/app", "owner": "diruser", "group": "dirgrp" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "diruser");
        assert_eq!(group, "dirgrp");
    }

    #[test]
    fn test_ownership_no_storage_returns_err() {
        let json = r#"{ "path": "/opt/app" }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.get_default_ownership().is_err());
    }

    #[test]
    fn test_ownership_zfs_takes_precedence_over_btrfs() {
        let json = r#"{
            "path": "/pool/app",
            "zfs": {
                "datasets": [{ "name": "pool/app", "mountpoint": "/pool/app", "owner": "zfsuser", "group": "zfsgrp" }]
            },
            "btrfs": {
                "subvolumes": [{ "path": "/btrfs/app", "owner": "btrfsuser", "group": "btrfsgrp" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "zfsuser");
        assert_eq!(group, "zfsgrp");
    }

    // --- SnapshotRetentionConfig validation ---

    #[test]
    fn test_snapshot_keep_zero_fails_validation() {
        let config = SnapshotRetentionConfig {
            keep: 0,
            prefix: "deploy".to_string(),
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_snapshot_keep_one_passes_validation() {
        let config = SnapshotRetentionConfig {
            keep: 1,
            prefix: "deploy".to_string(),
        };
        assert!(config.validate().is_ok());
    }

    // --- Healthcheck discriminator ---

    #[test]
    fn test_healthcheck_discriminator_docker() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "docker", "timeout": 10, "interval": 1 }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Docker(hc) => {
                assert_eq!(hc.timeout, 10);
                assert_eq!(hc.interval, 1);
            }
            _ => panic!("Expected Docker variant"),
        }
    }

    #[test]
    fn test_healthcheck_discriminator_container() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": {
                "type": "container",
                "image": "alpine:latest",
                "command": "wget -q http://localhost/health"
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Container(hc) => {
                assert_eq!(hc.image, "alpine:latest");
                assert_eq!(hc.command, "wget -q http://localhost/health");
            }
            _ => panic!("Expected Container variant"),
        }
    }

    #[test]
    fn test_healthcheck_discriminator_command() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "command", "command": "true" }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Command(hc) => {
                assert_eq!(hc.command, "true");
            }
            _ => panic!("Expected Command variant"),
        }
    }

    #[test]
    fn test_healthcheck_discriminator_command_ssh() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "command-ssh", "command": "systemctl is-active myapp" }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::CommandSsh(hc) => {
                assert_eq!(hc.command, "systemctl is-active myapp");
            }
            _ => panic!("Expected CommandSsh variant"),
        }
    }

    // --- NodeConfig ---

    #[test]
    fn test_node_config_default_port() {
        let json = r#"{ "host": "myhost", "user": "admin" }"#;
        let config: NodeConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.port, 22);
    }

    #[test]
    fn test_node_config_disabled() {
        let json = r#"{ "host": "myhost", "user": "admin", "enabled": false }"#;
        let config: NodeConfig = serde_json::from_str(json).unwrap();
        assert!(!config.enabled);
    }

    #[test]
    fn test_node_config_with_snapshots() {
        let json = r#"{
            "host": "myhost",
            "user": "admin",
            "snapshots": { "keep": 7, "prefix": "weekly" }
        }"#;
        let config: NodeConfig = serde_json::from_str(json).unwrap();
        let snap = config.snapshots.as_ref().unwrap();
        assert_eq!(snap.keep, 7);
        assert_eq!(snap.prefix, "weekly");
    }

    // --- ProjectConfig ---

    #[test]
    fn test_project_config_services_list() {
        let json = r#"{
            "path": "/opt/test",
            "services": ["web", "worker"]
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.services, vec!["web", "worker"]);
    }

    #[test]
    fn test_project_config_sync_only() {
        let json = r#"{ "path": "/opt/test", "sync_only": true }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.sync_only);
    }

    #[test]
    fn test_project_config_pull_false() {
        let json = r#"{ "path": "/opt/test", "pull": false }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(!config.pull);
    }

    #[test]
    fn test_command_healthcheck_defaults() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "command", "command": "ping" }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Command(hc) => {
                assert_eq!(hc.retries, 1);
                assert_eq!(hc.interval, 2);
                assert_eq!(hc.start_period, 0);
            }
            _ => panic!("Expected Command variant"),
        }
    }
}
