use chrono::Utc;

use crate::config::{DatasetConfig, SnapshotRetentionConfig};
use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

use super::StorageManager;

pub struct ZfsManager<'a> {
    ssh: &'a SshClient,
    datasets: Vec<DatasetConfig>,
    snapshots: SnapshotRetentionConfig,
}

impl<'a> ZfsManager<'a> {
    pub fn new(
        ssh: &'a SshClient,
        datasets: Vec<DatasetConfig>,
        snapshots: Option<SnapshotRetentionConfig>,
    ) -> Self {
        Self {
            ssh,
            datasets,
            snapshots: snapshots.unwrap_or_default(),
        }
    }

    fn dataset_exists(&self, name: &str) -> Result<bool, DeployerError> {
        let quoted = shlex::try_quote(name).unwrap_or(std::borrow::Cow::Borrowed(name));
        let cmd = format!("sudo zfs list -H -o name {quoted} 2>/dev/null");
        match self.ssh.run_remote(&cmd, true, false) {
            Ok(_) => Ok(true),
            Err(DeployerError::Ssh(crate::error::SshError::Connection { .. })) => Err(
                DeployerError::Zfs(format!("SSH connection failed to {}", self.ssh.target())),
            ),
            Err(_) => Ok(false),
        }
    }

    fn prepare_single_dataset(&self, dataset: &DatasetConfig) -> Result<(), DeployerError> {
        output::log_info(&format!(
            "  Dataset: {} -> {}",
            dataset.name, dataset.mountpoint
        ));

        if self.dataset_exists(&dataset.name)? {
            output::log_info("    Dataset already exists, validating...");
        } else {
            let mut cmd_parts = vec!["sudo".to_string(), "zfs".to_string(), "create".to_string()];
            let mp_quoted = shlex::try_quote(&dataset.mountpoint)
                .unwrap_or(std::borrow::Cow::Borrowed(&dataset.mountpoint));
            cmd_parts.push("-o".to_string());
            cmd_parts.push(format!("mountpoint={mp_quoted}"));

            for (key, value) in &dataset.properties {
                let k = shlex::try_quote(key).unwrap_or(std::borrow::Cow::Borrowed(key));
                let v = shlex::try_quote(value).unwrap_or(std::borrow::Cow::Borrowed(value));
                cmd_parts.push("-o".to_string());
                cmd_parts.push(format!("{k}={v}"));
            }

            let name_quoted = shlex::try_quote(&dataset.name)
                .unwrap_or(std::borrow::Cow::Borrowed(&dataset.name));
            cmd_parts.push(name_quoted.into_owned());

            output::log_info("    Creating dataset...");
            self.ssh.run_remote(&cmd_parts.join(" "), true, true)?;
            output::log_info("    Dataset created");

            // Set ownership
            let owner_q = shlex::try_quote(&dataset.owner)
                .unwrap_or(std::borrow::Cow::Borrowed(&dataset.owner));
            let group_q = shlex::try_quote(&dataset.group)
                .unwrap_or(std::borrow::Cow::Borrowed(&dataset.group));
            let chown_cmd = format!("sudo chown {owner_q}:{group_q} {mp_quoted}");
            self.ssh.run_remote(&chown_cmd, true, true)?;
            output::log_info(&format!(
                "    Ownership set: {}:{}",
                dataset.owner, dataset.group
            ));
        }

        self.validate_dataset(dataset)?;
        output::log_info("    Validated");
        Ok(())
    }

    fn validate_dataset(&self, dataset: &DatasetConfig) -> Result<(), DeployerError> {
        let name_quoted =
            shlex::try_quote(&dataset.name).unwrap_or(std::borrow::Cow::Borrowed(&dataset.name));

        if !self.dataset_exists(&dataset.name)? {
            return Err(DeployerError::Zfs(format!(
                "Dataset {} does not exist after creation!",
                dataset.name
            )));
        }

        // Get properties
        let prop_names: Vec<&str> = std::iter::once("mountpoint")
            .chain(dataset.properties.keys().map(|k| k.as_str()))
            .collect();
        let prop_csv = prop_names.join(",");
        let cmd = format!("sudo zfs get -H -o property,value {prop_csv} {name_quoted}");

        let mut properties = std::collections::HashMap::new();
        if let Ok(output) = self.ssh.run_remote(&cmd, true, true) {
            for line in output.lines() {
                if let Some((prop, value)) = line.split_once('\t') {
                    properties.insert(prop.to_string(), value.to_string());
                }
            }
        }

        // Check mountpoint
        if let Some(actual_mp) = properties.remove("mountpoint") {
            if actual_mp != dataset.mountpoint {
                return Err(DeployerError::Zfs(format!(
                    "Dataset {} mountpoint mismatch!\n  Actual: {}\n  Config: {}\nData would be written to the wrong location.",
                    dataset.name, actual_mp, dataset.mountpoint
                )));
            }
        }

        // Check properties (warnings only)
        for (prop, expected) in &dataset.properties {
            if let Some(actual) = properties.get(prop) {
                if actual != expected {
                    output::log_warn(&format!(
                        "    Property mismatch: {prop}={actual} (config: {expected})"
                    ));
                }
            }
        }

        // Check ownership
        let mp_quoted = shlex::try_quote(&dataset.mountpoint)
            .unwrap_or(std::borrow::Cow::Borrowed(&dataset.mountpoint));
        let stat_cmd = format!("stat -c '%U\\t%G' {mp_quoted} 2>/dev/null");
        if let Ok(output) = self.ssh.run_remote(&stat_cmd, true, true) {
            let parts: Vec<&str> = output.trim().split('\t').collect();
            if parts.len() == 2 {
                if parts[0] != dataset.owner {
                    output::log_warn(&format!(
                        "    Owner mismatch: {} (config: {})",
                        parts[0], dataset.owner
                    ));
                }
                if parts[1] != dataset.group {
                    output::log_warn(&format!(
                        "    Group mismatch: {} (config: {})",
                        parts[1], dataset.group
                    ));
                }
            }
        }

        Ok(())
    }

    fn list_snapshots(&self, dataset: &str, prefix: &str) -> Vec<String> {
        let name_quoted = shlex::try_quote(dataset).unwrap_or(std::borrow::Cow::Borrowed(dataset));
        let cmd =
            format!("sudo zfs list -t snapshot -H -o name -s creation {name_quoted} 2>/dev/null");

        let output = match self.ssh.run_remote(&cmd, true, true) {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };

        output
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.is_empty() {
                    return None;
                }
                if let Some((_ds, suffix)) = line.split_once('@') {
                    if suffix.starts_with(&format!("{prefix}-")) {
                        return Some(line.to_string());
                    }
                }
                None
            })
            .collect()
    }
}

impl StorageManager for ZfsManager<'_> {
    fn prepare(&self) -> Result<(), DeployerError> {
        if self.datasets.is_empty() {
            return Ok(());
        }

        output::log_info(&format!(
            "Preparing {} ZFS dataset(s)...",
            self.datasets.len()
        ));

        for dataset in &self.datasets {
            self.prepare_single_dataset(dataset)?;
        }

        output::log_step("ZFS datasets prepared");
        Ok(())
    }

    fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<String>, DeployerError> {
        if self.datasets.is_empty() {
            return Ok(Vec::new());
        }

        let timestamp = Utc::now().format("%Y%m%dT%H%M%S");
        let build_id_safe = if build_id.is_empty() {
            "unknown"
        } else {
            build_id
        };
        let snapshot_suffix = format!("{prefix}-{build_id_safe}-{timestamp}");

        let mut created = Vec::new();
        output::log_step(&format!("Creating ZFS snapshots ({snapshot_suffix})..."));

        for dataset in &self.datasets {
            if !self.dataset_exists(&dataset.name)? {
                output::log_warn(&format!(
                    "  Dataset {} does not exist, skipping snapshot",
                    dataset.name
                ));
                continue;
            }

            let snapshot_name = format!("{}@{}", dataset.name, snapshot_suffix);
            let name_quoted = shlex::try_quote(&snapshot_name)
                .unwrap_or(std::borrow::Cow::Borrowed(&snapshot_name));
            let cmd = format!("sudo zfs snapshot {name_quoted}");

            self.ssh.run_remote(&cmd, true, true).map_err(|e| {
                DeployerError::Zfs(format!("Failed to create snapshot {snapshot_name}: {e}"))
            })?;

            created.push(snapshot_name.clone());
            output::log_info(&format!("  {snapshot_name}"));
        }

        Ok(created)
    }

    fn rollback(&self, snapshot_id: &str) -> Result<(), DeployerError> {
        output::log_step(&format!("Rolling back to snapshot {snapshot_id}..."));
        let name_quoted =
            shlex::try_quote(snapshot_id).unwrap_or(std::borrow::Cow::Borrowed(snapshot_id));
        let cmd = format!("sudo zfs rollback -r {name_quoted}");

        self.ssh
            .run_remote(&cmd, true, true)
            .map_err(|e| DeployerError::Zfs(format!("Failed to rollback to {snapshot_id}: {e}")))?;

        output::log_info(&format!("  Rolled back to {snapshot_id}"));
        Ok(())
    }

    fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, DeployerError> {
        if self.datasets.is_empty() {
            return Ok(0);
        }

        let mut deleted = 0u32;
        for dataset in &self.datasets {
            let snapshots = self.list_snapshots(&dataset.name, prefix);
            let keep_usize = keep as usize;
            let to_delete = if snapshots.len() > keep_usize {
                &snapshots[..snapshots.len() - keep_usize]
            } else {
                &[]
            };

            for snapshot in to_delete {
                let name_quoted =
                    shlex::try_quote(snapshot).unwrap_or(std::borrow::Cow::Borrowed(snapshot));
                let cmd = format!("sudo zfs destroy {name_quoted}");
                match self.ssh.run_remote(&cmd, true, true) {
                    Ok(_) => {
                        output::log_info(&format!("  Cleaned up old snapshot: {snapshot}"));
                        deleted += 1;
                    }
                    Err(_) => {
                        output::log_warn(&format!("  Failed to delete snapshot: {snapshot}"));
                    }
                }
            }
        }

        Ok(deleted)
    }

    fn supports_snapshots(&self) -> bool {
        true
    }

    fn snapshot_prefix(&self) -> &str {
        &self.snapshots.prefix
    }
}
