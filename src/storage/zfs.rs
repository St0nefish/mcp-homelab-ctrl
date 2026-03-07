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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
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

    fn dataset(name: &str, mountpoint: &str) -> DatasetConfig {
        DatasetConfig {
            name: name.into(),
            mountpoint: mountpoint.into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: HashMap::new(),
        }
    }

    fn dataset_with_props(
        name: &str,
        mountpoint: &str,
        props: HashMap<String, String>,
    ) -> DatasetConfig {
        DatasetConfig {
            name: name.into(),
            mountpoint: mountpoint.into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: props,
        }
    }

    // ── dataset_exists ────────────────────────────────────────────────────────

    #[test]
    fn dataset_exists_returns_true_on_exit_0() {
        let (ssh, _) = mock_ssh_client(vec![ok("pool/test\n")]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        assert!(mgr.dataset_exists("pool/test").unwrap());
    }

    #[test]
    fn dataset_exists_returns_false_on_exit_1() {
        // check=false → SshError::Command → caught by Err(_) arm → Ok(false)
        let (ssh, _) = mock_ssh_client(vec![fail(1)]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        assert!(!mgr.dataset_exists("pool/test").unwrap());
    }

    #[test]
    fn dataset_exists_returns_false_on_exit_255() {
        // check=false → SshError::Command (not Connection) → caught by Err(_) → Ok(false)
        let (ssh, _) = mock_ssh_client(vec![fail(255)]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        assert!(!mgr.dataset_exists("pool/test").unwrap());
    }

    // ── prepare ───────────────────────────────────────────────────────────────

    #[test]
    fn prepare_empty_datasets_ok_no_ssh_calls() {
        let (ssh, calls) = mock_ssh_client(vec![]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        mgr.prepare().unwrap();
        assert_eq!(calls.lock().unwrap().len(), 0);
    }

    #[test]
    fn prepare_creates_dataset_when_missing() {
        // Call sequence for one dataset that doesn't exist yet:
        // 1. dataset_exists (zfs list, check=false) → exit 1 → false
        // 2. zfs create ... (check=true) → exit 0
        // 3. chown (check=true) → exit 0
        // 4. validate: dataset_exists (zfs list, check=false) → exit 0 → true
        // 5. validate: zfs get (check=true) → exit 0, returns mountpoint
        // 6. validate: stat (check=true) → exit 0, returns owner/group
        let (ssh, calls) = mock_ssh_client(vec![
            fail(1),                        // 1. dataset_exists → doesn't exist
            ok(""),                         // 2. zfs create
            ok(""),                         // 3. chown
            ok("pool/test\n"),              // 4. validate: dataset_exists
            ok("mountpoint\t/pool/test\n"), // 5. validate: zfs get
            ok("deploy\tdeploy\n"),         // 6. validate: stat
        ]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        mgr.prepare().unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 6);
        // call 2 should be `zfs create`
        let create_cmd = recorded[1].last().unwrap();
        assert!(
            create_cmd.contains("zfs create"),
            "expected 'zfs create' in: {create_cmd}"
        );
        assert!(
            create_cmd.contains("mountpoint=/pool/test"),
            "expected mountpoint in create cmd: {create_cmd}"
        );
    }

    #[test]
    fn prepare_skips_create_when_dataset_exists() {
        // 1. dataset_exists → exit 0 → already exists, skip create
        // 2. validate: dataset_exists → exit 0
        // 3. validate: zfs get → exit 0
        // 4. validate: stat → exit 0
        let (ssh, calls) = mock_ssh_client(vec![
            ok("pool/test\n"),              // 1. dataset_exists → exists
            ok("pool/test\n"),              // 2. validate dataset_exists
            ok("mountpoint\t/pool/test\n"), // 3. validate zfs get
            ok("deploy\tdeploy\n"),         // 4. validate stat
        ]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        mgr.prepare().unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 4);
        // The first call should be `zfs list` (dataset_exists), not `zfs create`
        let first_cmd = recorded[0].last().unwrap();
        assert!(
            first_cmd.contains("zfs list"),
            "first call should be zfs list, got: {first_cmd}"
        );
    }

    #[test]
    fn prepare_create_command_includes_mountpoint_property() {
        let (ssh, calls) = mock_ssh_client(vec![
            fail(1),
            ok(""),
            ok(""),
            ok("pool/data\n"),
            ok("mountpoint\t/mnt/data\n"),
            ok("deploy\tdeploy\n"),
        ]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/data", "/mnt/data")], None);
        mgr.prepare().unwrap();

        let recorded = calls.lock().unwrap();
        let create_cmd = recorded[1].last().unwrap();
        assert!(
            create_cmd.contains("-o") && create_cmd.contains("mountpoint=/mnt/data"),
            "create cmd missing mountpoint property: {create_cmd}"
        );
    }

    #[test]
    fn prepare_create_command_includes_custom_properties() {
        let mut props = HashMap::new();
        props.insert("recordsize".to_string(), "16K".to_string());
        let ds = dataset_with_props("pool/db", "/pool/db", props);

        let (ssh, calls) = mock_ssh_client(vec![
            fail(1),
            ok(""),
            ok(""),
            ok("pool/db\n"),
            ok("mountpoint\t/pool/db\nrecordsize\t16K\n"),
            ok("deploy\tdeploy\n"),
        ]);
        let mgr = ZfsManager::new(&ssh, vec![ds], None);
        mgr.prepare().unwrap();

        let recorded = calls.lock().unwrap();
        let create_cmd = recorded[1].last().unwrap();
        assert!(
            create_cmd.contains("recordsize=16K"),
            "create cmd missing custom property: {create_cmd}"
        );
    }

    // ── validate_dataset (tested via prepare) ────────────────────────────────

    #[test]
    fn validate_dataset_mountpoint_mismatch_returns_error() {
        // Dataset already exists; validate finds wrong mountpoint → hard error
        let (ssh, _) = mock_ssh_client(vec![
            ok("pool/test\n"),               // dataset_exists → exists
            ok("pool/test\n"),               // validate: dataset_exists
            ok("mountpoint\t/wrong/path\n"), // validate: zfs get → wrong mountpoint
        ]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        let result = mgr.prepare();
        assert!(result.is_err(), "expected Err due to mountpoint mismatch");
        let err = result.unwrap_err();
        assert!(
            matches!(err, DeployerError::Zfs(_)),
            "expected DeployerError::Zfs, got {err:?}"
        );
    }

    #[test]
    fn validate_dataset_property_mismatch_only_warns_returns_ok() {
        // Dataset exists; mountpoint matches; custom property differs → warn only, no error
        let mut props = HashMap::new();
        props.insert("recordsize".to_string(), "16K".to_string());
        let ds = dataset_with_props("pool/test", "/pool/test", props);

        let (ssh, _) = mock_ssh_client(vec![
            ok("pool/test\n"),                                // dataset_exists
            ok("pool/test\n"),                                // validate dataset_exists
            ok("mountpoint\t/pool/test\nrecordsize\t128K\n"), // zfs get: wrong recordsize
            ok("deploy\tdeploy\n"),                           // stat
        ]);
        let mgr = ZfsManager::new(&ssh, vec![ds], None);
        let result = mgr.prepare();
        assert!(
            result.is_ok(),
            "property mismatch should only warn, not error: {result:?}"
        );
    }

    // ── snapshot ─────────────────────────────────────────────────────────────

    #[test]
    fn snapshot_empty_datasets_returns_empty_vec() {
        let (ssh, calls) = mock_ssh_client(vec![]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.snapshot("deploy", "abc123").unwrap();
        assert!(result.is_empty());
        assert_eq!(calls.lock().unwrap().len(), 0);
    }

    #[test]
    fn snapshot_skips_nonexistent_dataset() {
        // dataset_exists → exit 1 → skip
        let (ssh, _) = mock_ssh_client(vec![fail(1)]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        let result = mgr.snapshot("deploy", "abc123").unwrap();
        assert!(result.is_empty(), "expected empty vec when dataset missing");
    }

    #[test]
    fn snapshot_returns_created_snapshot_names() {
        // dataset_exists → exit 0; zfs snapshot → exit 0
        let (ssh, _) = mock_ssh_client(vec![ok("pool/test\n"), ok("")]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        let result = mgr.snapshot("deploy", "abc123").unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0].starts_with("pool/test@"),
            "snapshot name should start with 'pool/test@': {}",
            result[0]
        );
        assert!(
            result[0].contains("deploy-abc123-"),
            "snapshot name should contain prefix-buildid: {}",
            result[0]
        );
    }

    #[test]
    fn snapshot_command_contains_zfs_snapshot() {
        let (ssh, calls) = mock_ssh_client(vec![ok("pool/test\n"), ok("")]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        mgr.snapshot("deploy", "abc123").unwrap();

        let recorded = calls.lock().unwrap();
        // Second call is the actual snapshot command
        let snap_cmd = recorded[1].last().unwrap();
        assert!(
            snap_cmd.contains("zfs snapshot"),
            "expected 'zfs snapshot' in: {snap_cmd}"
        );
    }

    #[test]
    fn snapshot_empty_build_id_uses_unknown() {
        let (ssh, _) = mock_ssh_client(vec![ok("pool/test\n"), ok("")]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        let result = mgr.snapshot("deploy", "").unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0].contains("unknown"),
            "expected 'unknown' in snapshot name when build_id is empty: {}",
            result[0]
        );
    }

    // ── rollback ─────────────────────────────────────────────────────────────

    #[test]
    fn rollback_uses_correct_command_format() {
        let (ssh, calls) = mock_ssh_client(vec![ok("")]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        mgr.rollback("pool/test@deploy-abc-20240101T000000")
            .unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let cmd = recorded[0].last().unwrap();
        assert!(
            cmd.contains("zfs rollback -r"),
            "expected 'zfs rollback -r' in: {cmd}"
        );
        assert!(
            cmd.contains("pool/test@deploy-abc-20240101T000000"),
            "expected snapshot name in cmd: {cmd}"
        );
    }

    #[test]
    fn rollback_propagates_error_on_failure() {
        let (ssh, _) = mock_ssh_client(vec![fail(1)]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.rollback("pool/test@snap");
        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), DeployerError::Zfs(_)),
            "expected DeployerError::Zfs"
        );
    }

    // ── list_snapshots ────────────────────────────────────────────────────────

    #[test]
    fn list_snapshots_filters_by_prefix() {
        let output = "pool/test@deploy-abc-20240101T000000\fast/test@deploy-def-20240102T000000\n";
        let (ssh, _) = mock_ssh_client(vec![ok(output)]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.list_snapshots("pool/test", "deploy");
        assert_eq!(result.len(), 2);
        assert!(result[0].contains("deploy-abc"));
        assert!(result[1].contains("deploy-def"));
    }

    #[test]
    fn list_snapshots_returns_empty_on_ssh_error() {
        let (ssh, _) = mock_ssh_client(vec![fail(1)]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.list_snapshots("pool/test", "deploy");
        assert!(result.is_empty(), "expected empty vec on error");
    }

    #[test]
    fn list_snapshots_excludes_wrong_prefix() {
        // "backup-" snapshots should not appear when filtering for "deploy"
        let output = "pool/test@deploy-abc-20240101T000000\fast/test@backup-xyz-20240101T000000\n";
        let (ssh, _) = mock_ssh_client(vec![ok(output)]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.list_snapshots("pool/test", "deploy");
        assert_eq!(
            result.len(),
            1,
            "only 'deploy-' snapshot should be included"
        );
        assert!(result[0].contains("deploy-abc"));
    }

    #[test]
    fn list_snapshots_preserves_oldest_first_ordering() {
        // ZFS returns snapshots oldest-first with -s creation; verify order is preserved
        let output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let (ssh, _) = mock_ssh_client(vec![ok(output)]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.list_snapshots("pool/test", "deploy");
        assert_eq!(result.len(), 3);
        assert!(result[0].contains("aaa"), "oldest should be first");
        assert!(result[1].contains("bbb"));
        assert!(result[2].contains("ccc"), "newest should be last");
    }

    // ── cleanup ───────────────────────────────────────────────────────────────

    #[test]
    fn cleanup_empty_datasets_returns_zero() {
        let (ssh, calls) = mock_ssh_client(vec![]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let deleted = mgr.cleanup("deploy", 5).unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(calls.lock().unwrap().len(), 0);
    }

    #[test]
    fn cleanup_keeps_all_when_under_limit() {
        // list_snapshots returns 2 snapshots, keep=3 → nothing deleted
        let list_output =
            "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\n";
        let (ssh, calls) = mock_ssh_client(vec![ok(list_output)]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        let deleted = mgr.cleanup("deploy", 3).unwrap();
        assert_eq!(deleted, 0);
        // Only 1 call: the list_snapshots command. No destroy calls.
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn cleanup_deletes_oldest_over_keep_limit() {
        // list_snapshots returns 3 snapshots, keep=2 → delete 1 (oldest)
        let list_output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let (ssh, calls) = mock_ssh_client(vec![
            ok(list_output), // list_snapshots
            ok(""),          // zfs destroy (oldest)
        ]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        let deleted = mgr.cleanup("deploy", 2).unwrap();
        assert_eq!(deleted, 1);

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let destroy_cmd = recorded[1].last().unwrap();
        assert!(
            destroy_cmd.contains("zfs destroy"),
            "expected 'zfs destroy' in: {destroy_cmd}"
        );
        assert!(
            destroy_cmd.contains("deploy-aaa"),
            "should delete the oldest snapshot: {destroy_cmd}"
        );
    }
}
