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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SubvolumeConfig;
    use crate::test_utils::{mock_ssh_client, MockResponse};

    fn ok(stdout: &str) -> MockResponse {
        MockResponse {
            stdout: stdout.to_string(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    fn fail(code: i32) -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: code,
        }
    }

    fn subvol() -> SubvolumeConfig {
        SubvolumeConfig {
            path: "/data/myapp".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        }
    }

    // --- subvolume_exists ---

    #[test]
    fn test_subvolume_exists_true_on_exit_0() {
        let (ssh, _) = mock_ssh_client(vec![ok("")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        assert!(mgr.subvolume_exists("/data/myapp").unwrap());
    }

    #[test]
    fn test_subvolume_exists_false_on_exit_1() {
        let (ssh, _) = mock_ssh_client(vec![fail(1)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        assert!(!mgr.subvolume_exists("/data/myapp").unwrap());
    }

    #[test]
    fn test_subvolume_exists_false_on_exit_255() {
        // check=false means exit 255 produces SshError::Command, caught by wildcard => false
        let (ssh, _) = mock_ssh_client(vec![fail(255)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        assert!(!mgr.subvolume_exists("/data/myapp").unwrap());
    }

    // --- prepare ---

    #[test]
    fn test_prepare_empty_subvolumes_no_commands() {
        let (ssh, calls) = mock_ssh_client(vec![]);
        let mgr = BtrfsManager::new(&ssh, vec![], None);
        mgr.prepare().unwrap();
        assert_eq!(calls.lock().unwrap().len(), 0);
    }

    #[test]
    fn test_prepare_creates_when_missing() {
        // 1: subvolume_exists → exit 1 (doesn't exist)
        // 2: mkdir -p /data (parent) → exit 0
        // 3: btrfs subvolume create → exit 0
        // 4: chown → exit 0
        // 5: mkdir -p .snapshots → exit 0
        // 6: chown .snapshots → exit 0
        // 7: validate subvolume_exists → exit 0
        // 8: validate stat → exit 0 "deploy\tdeploy"
        let (ssh, calls) = mock_ssh_client(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.prepare().unwrap();
        assert_eq!(calls.lock().unwrap().len(), 8);
    }

    #[test]
    fn test_prepare_skips_existing_subvolume() {
        // 1: subvolume_exists → exit 0 (exists, skip creation)
        // 2: validate subvolume_exists → exit 0
        // 3: validate stat → exit 0
        let (ssh, calls) = mock_ssh_client(vec![ok(""), ok(""), ok("deploy\tdeploy")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.prepare().unwrap();
        assert_eq!(calls.lock().unwrap().len(), 3);
    }

    #[test]
    fn test_prepare_sets_ownership_on_creation() {
        let (ssh, calls) = mock_ssh_client(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.prepare().unwrap();
        let recorded = calls.lock().unwrap();
        // Call index 3 (0-based) is the chown command
        let chown_cmd = recorded[3].last().unwrap();
        assert!(
            chown_cmd.contains("chown"),
            "expected chown in 4th call: {chown_cmd}"
        );
        assert!(
            chown_cmd.contains("deploy:deploy"),
            "expected deploy:deploy in chown: {chown_cmd}"
        );
    }

    #[test]
    fn test_prepare_creates_snapshots_directory() {
        let (ssh, calls) = mock_ssh_client(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.prepare().unwrap();
        let recorded = calls.lock().unwrap();
        // Call index 4 is mkdir -p .snapshots
        let snapshots_mkdir = recorded[4].last().unwrap();
        assert!(
            snapshots_mkdir.contains(".snapshots"),
            "expected .snapshots in mkdir call: {snapshots_mkdir}"
        );
    }

    // --- validate_subvolume ---

    #[test]
    fn test_validate_subvolume_returns_ok_when_exists() {
        // validate calls subvolume_exists (exit 0) then stat (exit 0 with matching owner/group)
        let (ssh, _) = mock_ssh_client(vec![ok(""), ok("deploy\tdeploy")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        assert!(mgr.validate_subvolume(&subvol()).is_ok());
    }

    #[test]
    fn test_validate_subvolume_owner_mismatch_warns_but_ok() {
        // subvolume_exists → exit 0, stat returns "root\troot" (mismatch), still Ok
        let (ssh, _) = mock_ssh_client(vec![ok(""), ok("root\troot")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        assert!(mgr.validate_subvolume(&subvol()).is_ok());
    }

    // --- snapshot ---

    #[test]
    fn test_snapshot_empty_subvolumes_returns_empty_vec() {
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = BtrfsManager::new(&ssh, vec![], None);
        let result = mgr.snapshot("deploy", "abc123").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_snapshot_command_contains_readonly_flag() {
        // subvolume_exists → exit 0, then snapshot cmd → exit 0
        let (ssh, calls) = mock_ssh_client(vec![ok(""), ok("")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.snapshot("deploy", "abc123").unwrap();
        let recorded = calls.lock().unwrap();
        let snap_cmd = recorded[1].last().unwrap();
        assert!(
            snap_cmd.contains("btrfs subvolume snapshot -r"),
            "expected 'btrfs subvolume snapshot -r' in: {snap_cmd}"
        );
    }

    #[test]
    fn test_snapshot_skips_nonexistent_subvolume() {
        // subvolume_exists → exit 1 (doesn't exist), should skip and return empty vec
        let (ssh, _) = mock_ssh_client(vec![fail(1)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result = mgr.snapshot("deploy", "abc123").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_snapshot_returns_created_paths() {
        // subvolume_exists → exit 0, snapshot → exit 0
        let (ssh, _) = mock_ssh_client(vec![ok(""), ok("")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result = mgr.snapshot("deploy", "abc123").unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0].starts_with("/data/myapp/.snapshots/deploy-abc123-"),
            "unexpected snapshot path: {}",
            result[0]
        );
    }

    // --- rollback ---

    #[test]
    fn test_rollback_invalid_path_format_returns_error() {
        let (ssh, _) = mock_ssh_client(vec![]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result = mgr.rollback("/data/myapp/deploy-abc123");
        assert!(result.is_err());
        match result.unwrap_err() {
            DeployerError::Btrfs(msg) => {
                assert!(
                    msg.contains("Invalid snapshot path format"),
                    "unexpected: {msg}"
                )
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    #[test]
    fn test_rollback_correct_sequence() {
        // Step 1: mv current → .old (exit 0)
        // Step 2: btrfs subvolume snapshot .old/.snapshots/name → current (exit 0)
        // Step 3: find+delete nested snapshots (exit 0, result ignored)
        // Step 4: btrfs subvolume delete .old (exit 0, result ignored)
        let (ssh, calls) = mock_ssh_client(vec![ok(""), ok(""), ok(""), ok("")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.rollback("/data/myapp/.snapshots/deploy-abc123-20240101T000000")
            .unwrap();
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 4);
    }

    #[test]
    fn test_rollback_mv_command_structure() {
        let (ssh, calls) = mock_ssh_client(vec![ok(""), ok(""), ok(""), ok("")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.rollback("/data/myapp/.snapshots/deploy-abc123-20240101T000000")
            .unwrap();
        let recorded = calls.lock().unwrap();
        let mv_cmd = recorded[0].last().unwrap();
        assert!(mv_cmd.contains("mv"), "first call should be mv: {mv_cmd}");
        assert!(
            mv_cmd.contains("/data/myapp"),
            "mv should reference /data/myapp: {mv_cmd}"
        );
        assert!(
            mv_cmd.contains("/data/myapp.old"),
            "mv should target /data/myapp.old: {mv_cmd}"
        );
    }

    // --- list_snapshots ---

    #[test]
    fn test_list_snapshots_prefix_filtering_and_oldest_first() {
        // ls -1t returns newest first: deploy-c, deploy-b, deploy-a, other-x
        // after filtering by prefix "deploy" and reversing: deploy-a, deploy-b, deploy-c
        let ls_output = "deploy-c-20240103T000000\ndeploy-b-20240102T000000\ndeploy-a-20240101T000000\nother-x-20240101T000000\n";
        let (ssh, _) = mock_ssh_client(vec![ok(ls_output)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let snaps = mgr.list_snapshots("/data/myapp", "deploy");
        assert_eq!(snaps.len(), 3);
        assert!(snaps[0].ends_with("deploy-a-20240101T000000"));
        assert!(snaps[1].ends_with("deploy-b-20240102T000000"));
        assert!(snaps[2].ends_with("deploy-c-20240103T000000"));
    }

    #[test]
    fn test_list_snapshots_returns_empty_on_error() {
        let (ssh, _) = mock_ssh_client(vec![fail(1)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let snaps = mgr.list_snapshots("/data/myapp", "deploy");
        assert!(snaps.is_empty());
    }

    // --- cleanup ---

    #[test]
    fn test_cleanup_deletes_oldest_over_keep_limit() {
        // list_snapshots returns 3 oldest-first; keep=2, so delete the oldest 1
        // The ls output (newest first) gives 3 entries; after reverse oldest-first:
        //   [a, b, c] → delete [a], keep [b, c]
        let ls_output =
            "deploy-c-20240103T000000\ndeploy-b-20240102T000000\ndeploy-a-20240101T000000\n";
        let (ssh, calls) = mock_ssh_client(vec![
            ok(ls_output), // list_snapshots
            ok(""),        // btrfs subvolume delete (oldest)
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let deleted = mgr.cleanup("deploy", 2).unwrap();
        assert_eq!(deleted, 1);
        let recorded = calls.lock().unwrap();
        // Second call should be btrfs subvolume delete of the oldest snapshot
        let del_cmd = recorded[1].last().unwrap();
        assert!(
            del_cmd.contains("btrfs subvolume delete"),
            "expected btrfs subvolume delete: {del_cmd}"
        );
        assert!(
            del_cmd.contains("deploy-a-20240101T000000"),
            "expected oldest snapshot in delete cmd: {del_cmd}"
        );
    }

    #[test]
    fn test_cleanup_keeps_all_when_under_limit() {
        // 2 snapshots, keep=3 → no deletions
        let ls_output = "deploy-b-20240102T000000\ndeploy-a-20240101T000000\n";
        let (ssh, calls) = mock_ssh_client(vec![ok(ls_output)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let deleted = mgr.cleanup("deploy", 3).unwrap();
        assert_eq!(deleted, 0);
        // Only 1 call (list_snapshots), no delete calls
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_cleanup_empty_subvolumes_returns_zero() {
        let (ssh, calls) = mock_ssh_client(vec![]);
        let mgr = BtrfsManager::new(&ssh, vec![], None);
        let deleted = mgr.cleanup("deploy", 5).unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(calls.lock().unwrap().len(), 0);
    }
}
