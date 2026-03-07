use chrono::Utc;

use crate::config::{SnapshotRetentionConfig, SubvolumeConfig};
use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

use super::StorageManager;

pub struct BtrfsManager<'a> {
    ssh: &'a SshClient,
    subvolumes: Vec<SubvolumeConfig>,
    snapshots: SnapshotRetentionConfig,
}

impl<'a> BtrfsManager<'a> {
    pub fn new(
        ssh: &'a SshClient,
        subvolumes: Vec<SubvolumeConfig>,
        snapshots: Option<SnapshotRetentionConfig>,
    ) -> Self {
        Self {
            ssh,
            subvolumes,
            snapshots: snapshots.unwrap_or_default(),
        }
    }

    fn subvolume_exists(&self, path: &str) -> Result<bool, DeployerError> {
        let path_quoted = shlex::try_quote(path).unwrap_or(std::borrow::Cow::Borrowed(path));
        let cmd = format!("sudo btrfs subvolume show {path_quoted} 2>/dev/null");
        match self.ssh.run_remote(&cmd, true, false) {
            Ok(_) => Ok(true),
            Err(DeployerError::Ssh(crate::error::SshError::Connection { .. })) => Err(
                DeployerError::Btrfs(format!("SSH connection failed to {}", self.ssh.target())),
            ),
            Err(_) => Ok(false),
        }
    }

    fn prepare_single_subvolume(&self, subvolume: &SubvolumeConfig) -> Result<(), DeployerError> {
        output::log_info(&format!("  Subvolume: {}", subvolume.path));

        let path_quoted = shlex::try_quote(&subvolume.path)
            .unwrap_or(std::borrow::Cow::Borrowed(&subvolume.path));

        if self.subvolume_exists(&subvolume.path)? {
            output::log_info("    Subvolume already exists, validating...");
        } else {
            // Create parent directory
            if let Some(parent) = subvolume.path.rsplit_once('/') {
                let parent_quoted =
                    shlex::try_quote(parent.0).unwrap_or(std::borrow::Cow::Borrowed(parent.0));
                self.ssh
                    .run_remote(&format!("sudo mkdir -p {parent_quoted}"), true, true)?;
            }

            // Create subvolume
            output::log_info("    Creating subvolume...");
            self.ssh.run_remote(
                &format!("sudo btrfs subvolume create {path_quoted}"),
                true,
                true,
            )?;
            output::log_info("    Subvolume created");

            // Set ownership
            let owner_q = shlex::try_quote(&subvolume.owner)
                .unwrap_or(std::borrow::Cow::Borrowed(&subvolume.owner));
            let group_q = shlex::try_quote(&subvolume.group)
                .unwrap_or(std::borrow::Cow::Borrowed(&subvolume.group));
            self.ssh.run_remote(
                &format!("sudo chown {owner_q}:{group_q} {path_quoted}"),
                true,
                true,
            )?;
            output::log_info(&format!(
                "    Ownership set: {}:{}",
                subvolume.owner, subvolume.group
            ));

            // Create .snapshots directory
            let snapshots_dir = format!("{}/.snapshots", subvolume.path);
            let snap_quoted = shlex::try_quote(&snapshots_dir)
                .unwrap_or(std::borrow::Cow::Borrowed(&snapshots_dir));
            self.ssh
                .run_remote(&format!("sudo mkdir -p {snap_quoted}"), true, true)?;
            self.ssh.run_remote(
                &format!("sudo chown {owner_q}:{group_q} {snap_quoted}"),
                true,
                true,
            )?;
        }

        self.validate_subvolume(subvolume)?;
        output::log_info("    Validated");
        Ok(())
    }

    fn validate_subvolume(&self, subvolume: &SubvolumeConfig) -> Result<(), DeployerError> {
        if !self.subvolume_exists(&subvolume.path)? {
            return Err(DeployerError::Btrfs(format!(
                "Subvolume {} does not exist after creation!",
                subvolume.path
            )));
        }

        let path_quoted = shlex::try_quote(&subvolume.path)
            .unwrap_or(std::borrow::Cow::Borrowed(&subvolume.path));
        let cmd = format!("stat -c '%U\\t%G' {path_quoted} 2>/dev/null");
        if let Ok(output) = self.ssh.run_remote(&cmd, true, true) {
            let parts: Vec<&str> = output.trim().split('\t').collect();
            if parts.len() == 2 {
                if parts[0] != subvolume.owner {
                    output::log_warn(&format!(
                        "    Owner mismatch: {} (config: {})",
                        parts[0], subvolume.owner
                    ));
                }
                if parts[1] != subvolume.group {
                    output::log_warn(&format!(
                        "    Group mismatch: {} (config: {})",
                        parts[1], subvolume.group
                    ));
                }
            }
        }

        Ok(())
    }

    fn list_snapshots(&self, subvolume_path: &str, prefix: &str) -> Vec<String> {
        let snapshots_dir = format!("{subvolume_path}/.snapshots");
        let snap_quoted =
            shlex::try_quote(&snapshots_dir).unwrap_or(std::borrow::Cow::Borrowed(&snapshots_dir));
        let cmd = format!("ls -1t {snap_quoted} 2>/dev/null | grep '^{prefix}-' || true");

        let output = match self.ssh.run_remote(&cmd, true, true) {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };

        let mut snapshots: Vec<String> = output
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                if !line.is_empty() && line.starts_with(&format!("{prefix}-")) {
                    Some(format!("{snapshots_dir}/{line}"))
                } else {
                    None
                }
            })
            .collect();

        // Reverse to get oldest first (ls -1t gives newest first)
        snapshots.reverse();
        snapshots
    }
}

impl StorageManager for BtrfsManager<'_> {
    fn prepare(&self) -> Result<(), DeployerError> {
        if self.subvolumes.is_empty() {
            return Ok(());
        }

        output::log_info(&format!(
            "Preparing {} Btrfs subvolume(s)...",
            self.subvolumes.len()
        ));

        for subvolume in &self.subvolumes {
            self.prepare_single_subvolume(subvolume)?;
        }

        output::log_step("Btrfs subvolumes prepared");
        Ok(())
    }

    fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<String>, DeployerError> {
        if self.subvolumes.is_empty() {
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
        output::log_step(&format!("Creating Btrfs snapshots ({snapshot_suffix})..."));

        for subvolume in &self.subvolumes {
            if !self.subvolume_exists(&subvolume.path)? {
                output::log_warn(&format!(
                    "  Subvolume {} does not exist, skipping snapshot",
                    subvolume.path
                ));
                continue;
            }

            let snapshot_path = format!("{}/.snapshots/{}", subvolume.path, snapshot_suffix);
            let src_quoted = shlex::try_quote(&subvolume.path)
                .unwrap_or(std::borrow::Cow::Borrowed(&subvolume.path));
            let dst_quoted = shlex::try_quote(&snapshot_path)
                .unwrap_or(std::borrow::Cow::Borrowed(&snapshot_path));
            let cmd = format!("sudo btrfs subvolume snapshot -r {src_quoted} {dst_quoted}");

            self.ssh.run_remote(&cmd, true, true).map_err(|e| {
                DeployerError::Btrfs(format!("Failed to create snapshot {snapshot_path}: {e}"))
            })?;

            created.push(snapshot_path.clone());
            output::log_info(&format!("  {snapshot_path}"));
        }

        Ok(created)
    }

    fn rollback(&self, snapshot_id: &str) -> Result<(), DeployerError> {
        // Extract subvolume path: /data/myapp/.snapshots/deploy-xxx -> /data/myapp
        let parts: Vec<&str> = snapshot_id.rsplitn(2, "/.snapshots/").collect();
        if parts.len() != 2 {
            return Err(DeployerError::Btrfs(format!(
                "Invalid snapshot path format: {snapshot_id}"
            )));
        }

        let subvolume_path = parts[1];
        let snapshot_name = parts[0];
        output::log_step(&format!("Rolling back {subvolume_path} to snapshot..."));

        let subvol_quoted =
            shlex::try_quote(subvolume_path).unwrap_or(std::borrow::Cow::Borrowed(subvolume_path));
        let old_subvol = format!("{subvolume_path}.old");
        let old_quoted =
            shlex::try_quote(&old_subvol).unwrap_or(std::borrow::Cow::Borrowed(&old_subvol));
        let moved_snapshot_path = format!("{old_subvol}/.snapshots/{snapshot_name}");
        let moved_snap_quoted = shlex::try_quote(&moved_snapshot_path)
            .unwrap_or(std::borrow::Cow::Borrowed(&moved_snapshot_path));

        // Step 1: Move current subvolume out of the way
        self.ssh
            .run_remote(&format!("sudo mv {subvol_quoted} {old_quoted}"), true, true)?;

        // Step 2: Create writable snapshot from the readonly snapshot
        self.ssh.run_remote(
            &format!("sudo btrfs subvolume snapshot {moved_snap_quoted} {subvol_quoted}"),
            true,
            true,
        )?;

        // Step 3: Delete old subvolume (including nested snapshots)
        let old_snapshots_dir = format!("{old_subvol}/.snapshots");
        let old_snapshots_quoted = shlex::try_quote(&old_snapshots_dir)
            .unwrap_or(std::borrow::Cow::Borrowed(&old_snapshots_dir));
        let _ = self.ssh.run_remote(
            &format!(
                "sudo find {old_snapshots_quoted} -mindepth 1 -maxdepth 1 -type d -exec btrfs subvolume delete {{}} \\; 2>/dev/null || true"
            ),
            true,
            true,
        );
        let _ = self.ssh.run_remote(
            &format!("sudo btrfs subvolume delete {old_quoted}"),
            true,
            true,
        );

        output::log_info(&format!("  Rolled back to {snapshot_id}"));
        Ok(())
    }

    fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, DeployerError> {
        if self.subvolumes.is_empty() {
            return Ok(0);
        }

        let mut deleted = 0u32;
        for subvolume in &self.subvolumes {
            let snapshots = self.list_snapshots(&subvolume.path, prefix);
            let keep_usize = keep as usize;
            let to_delete = if snapshots.len() > keep_usize {
                &snapshots[..snapshots.len() - keep_usize]
            } else {
                &[]
            };

            for snapshot in to_delete {
                let snap_quoted =
                    shlex::try_quote(snapshot).unwrap_or(std::borrow::Cow::Borrowed(snapshot));
                let cmd = format!("sudo btrfs subvolume delete {snap_quoted}");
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
