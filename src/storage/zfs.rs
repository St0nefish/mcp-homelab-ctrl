use chrono::Utc;

use crate::config::{DatasetConfig, SnapshotRetentionConfig};
use crate::error::{DeployerError, SshError};
use crate::output;
use crate::ssh::{shell_quote, SshClient};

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
        let quoted = shell_quote(name)?;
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
            let mp_quoted = shell_quote(&dataset.mountpoint)?;
            cmd_parts.push("-o".to_string());
            cmd_parts.push(format!("mountpoint={mp_quoted}"));

            for (key, value) in &dataset.properties {
                let k = shell_quote(key)?;
                let v = shell_quote(value)?;
                cmd_parts.push("-o".to_string());
                cmd_parts.push(format!("{k}={v}"));
            }

            let name_quoted = shell_quote(&dataset.name)?;
            cmd_parts.push(name_quoted);

            output::log_info("    Creating dataset...");
            self.ssh.run_remote(&cmd_parts.join(" "), true, true)?;
            output::log_info("    Dataset created");

            // Set ownership
            let owner_q = shell_quote(&dataset.owner)?;
            let group_q = shell_quote(&dataset.group)?;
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
        let name_quoted = shell_quote(&dataset.name)?;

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

        // Fix 3: hard-error on empty/unparseable `zfs get` output
        let get_output = self.ssh.run_remote(&cmd, true, true).map_err(|e| {
            DeployerError::Zfs(format!(
                "Failed to get properties for dataset {}: {e}",
                dataset.name
            ))
        })?;

        let mut properties = std::collections::HashMap::new();
        for line in get_output.lines() {
            if let Some((prop, value)) = line.split_once('\t') {
                properties.insert(prop.to_string(), value.to_string());
            }
        }

        if properties.is_empty() {
            return Err(DeployerError::Zfs(format!(
                "Dataset {}: `zfs get` returned no parseable output — cannot verify dataset properties",
                dataset.name
            )));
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
        let mp_quoted = shell_quote(&dataset.mountpoint)?;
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

    /// Perform a single ZFS dataset rollback with pre-check safety guard.
    ///
    /// Before issuing `zfs rollback -r`, enumerate snapshots that would be
    /// destroyed (those newer than the target). Refuse if any have a foreign prefix.
    ///
    /// #149: the pre-check SSH call matches the `dataset_exists` pattern: an SSH
    /// connection error propagates as `Err` (aborting the rollback), while a
    /// non-zero exit (dataset has no snapshots yet) is treated as empty output.
    fn rollback_one(&self, snapshot_id: &str) -> Result<(), DeployerError> {
        output::log_step(&format!("Rolling back to snapshot {snapshot_id}..."));

        let (dataset, target_snap_suffix) = snapshot_id.split_once('@').ok_or_else(|| {
            DeployerError::Zfs(format!(
                "Invalid snapshot identifier (missing '@'): {snapshot_id}"
            ))
        })?;

        let prefix = &self.snapshots.prefix;

        // List snapshots for the exact target dataset only (oldest-first via -s creation).
        // Do NOT use -r: that would recurse into child datasets and include their snapshots,
        // which are irrelevant to `zfs rollback -r` (which only destroys intermediate
        // snapshots of the same dataset, never child-dataset snapshots).
        //
        // #149: match the `dataset_exists` pattern — propagate connection errors; treat
        // non-zero exit (no snapshots on that dataset yet) as empty output.
        let name_quoted = shell_quote(dataset)?;
        let list_cmd = format!("sudo zfs list -t snapshot -H -o name -s creation {name_quoted}");
        let list_output = match self.ssh.run_remote(&list_cmd, true, true) {
            Ok(out) => out,
            Err(DeployerError::Ssh(SshError::Connection { .. })) => {
                return Err(DeployerError::Zfs(format!(
                    "SSH connection failed during rollback pre-check for {dataset}: \
                     aborting rollback to avoid split-state"
                )));
            }
            Err(_) => {
                // Non-zero exit typically means the dataset has no snapshots yet.
                String::new()
            }
        };

        // Filter to exact target dataset in case ZFS returns unrelated lines.
        let target_dataset_prefix = format!("{dataset}@");
        let all_snapshots: Vec<&str> = list_output
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && l.starts_with(target_dataset_prefix.as_str()))
            .collect();

        // Find snapshots that appear *after* the target — these are the ones `-r` will destroy.
        let newer_snapshots: Vec<&str> = all_snapshots
            .iter()
            .skip_while(|&&s| s != snapshot_id)
            .skip(1) // skip the target itself
            .copied()
            .collect();

        if !newer_snapshots.is_empty() {
            let expected_prefix = format!("{prefix}-");
            let foreign: Vec<&str> = newer_snapshots
                .iter()
                .copied()
                .filter(|&s| {
                    s.split_once('@')
                        .map(|(_, sfx)| !sfx.starts_with(&expected_prefix))
                        .unwrap_or(true)
                })
                .collect();

            if !foreign.is_empty() {
                return Err(DeployerError::Zfs(format!(
                    "Rollback to {snapshot_id} refused: `zfs rollback -r` would destroy \
                     snapshot(s) with a foreign prefix (not '{prefix}-'): {}",
                    foreign.join(", ")
                )));
            }

            output::log_warn(&format!(
                "  rollback -r will destroy {} snapshot(s): {}",
                newer_snapshots.len(),
                newer_snapshots.join(", ")
            ));
        }

        // Validate target snapshot suffix uses our prefix (sanity check).
        let expected_prefix = format!("{prefix}-");
        if !target_snap_suffix.starts_with(&expected_prefix) {
            output::log_warn(&format!(
                "  Rolling back to snapshot with non-standard prefix: {snapshot_id}"
            ));
        }

        let snap_quoted = shell_quote(snapshot_id)?;
        let cmd = format!("sudo zfs rollback -r {snap_quoted}");

        self.ssh
            .run_remote(&cmd, true, true)
            .map_err(|e| DeployerError::Zfs(format!("Failed to rollback to {snapshot_id}: {e}")))?;

        output::log_info(&format!("  Rolled back to {snapshot_id}"));
        Ok(())
    }

    fn list_snapshots(&self, dataset: &str, prefix: &str) -> Vec<String> {
        let name_quoted = shell_quote(dataset).unwrap_or_else(|_| dataset.to_owned());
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

        output::log_step(&format!("Creating ZFS snapshots ({snapshot_suffix})..."));

        // Fix 4: collect existing datasets first, then issue a single atomic snapshot command.
        let mut snapshot_args: Vec<String> = Vec::new();
        for dataset in &self.datasets {
            if !self.dataset_exists(&dataset.name)? {
                output::log_warn(&format!(
                    "  Dataset {} does not exist, skipping snapshot",
                    dataset.name
                ));
                continue;
            }
            snapshot_args.push(format!("{}@{}", dataset.name, snapshot_suffix));
        }

        if snapshot_args.is_empty() {
            return Ok(Vec::new());
        }

        // Build a single `zfs snapshot ds1@name ds2@name ...` command so all datasets
        // are snapshotted atomically (crash-consistent).
        let quoted_args: Vec<String> = snapshot_args
            .iter()
            .map(|s| shell_quote(s))
            .collect::<Result<Vec<_>, _>>()?;
        let cmd = format!("sudo zfs snapshot {}", quoted_args.join(" "));

        self.ssh.run_remote(&cmd, true, true).map_err(|e| {
            DeployerError::Zfs(format!(
                "Failed to create snapshots [{}]: {e}",
                snapshot_args.join(", ")
            ))
        })?;

        for name in &snapshot_args {
            output::log_info(&format!("  {name}"));
        }

        Ok(snapshot_args)
    }

    fn rollback(&self, snapshot_ids: &[String]) -> Result<(), DeployerError> {
        // #92: Accept a slice so all datasets are handled in one call.  ZFS has no
        // atomic multi-dataset rollback primitive; we collect all results and report
        // which datasets succeeded and which failed rather than stopping on first error.
        let mut succeeded: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        for snapshot_id in snapshot_ids {
            match self.rollback_one(snapshot_id) {
                Ok(()) => succeeded.push(snapshot_id.clone()),
                Err(e) => {
                    let detail = format!("{snapshot_id}: {e}");
                    output::log_warn(&format!("  ZFS rollback failed for {detail}"));
                    errors.push(detail);
                }
            }
        }

        if errors.is_empty() {
            return Ok(());
        }

        let succeeded_msg = if succeeded.is_empty() {
            "none".to_string()
        } else {
            succeeded.join(", ")
        };
        Err(DeployerError::Zfs(format!(
            "ZFS rollback partial failure — succeeded: [{}]; failed: [{}]",
            succeeded_msg,
            errors.join("; ")
        )))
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
                let name_quoted = shell_quote(snapshot)?;
                let cmd = format!("sudo zfs destroy {name_quoted}");
                // Fix 2: capture stderr/exit-code from failed destroy and surface it as a
                // structured WARN naming both the snapshot and the ZFS error message.
                match self.ssh.run_remote(&cmd, true, true) {
                    Ok(_) => {
                        output::log_info(&format!("  Cleaned up old snapshot: {snapshot}"));
                        deleted += 1;
                    }
                    Err(DeployerError::Ssh(crate::error::SshError::Command {
                        stderr,
                        returncode,
                        ..
                    })) => {
                        output::log_warn(&format!(
                            "  Failed to destroy snapshot {snapshot} \
                             (exit {returncode}): {stderr}"
                        ));
                    }
                    Err(e) => {
                        output::log_warn(&format!("  Failed to destroy snapshot {snapshot}: {e}"));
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

    fn list_snapshots_for_prefix(&self, prefix: &str) -> Vec<String> {
        self.datasets
            .iter()
            .flat_map(|ds| self.list_snapshots(&ds.name, prefix))
            .collect()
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
        // Fix 1: rollback now issues a `zfs list -t snapshot` pre-check before the actual
        // rollback. With no newer snapshots listed, it proceeds straight to `zfs rollback -r`.
        // call 1: zfs list -t snapshot (pre-check) → empty output (no newer snapshots)
        // call 2: zfs rollback -r
        let (ssh, calls) = mock_ssh_client(vec![
            ok(""), // pre-check list — no snapshots → no newer ones to worry about
            ok(""), // zfs rollback -r
        ]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        mgr.rollback(&["pool/test@deploy-abc-20240101T000000".to_string()])
            .unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        // The actual rollback command is the second call
        let cmd = recorded[1].last().unwrap();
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
        // Fix 1: first call is pre-check list (uses unwrap_or_default, always ok),
        // second call is zfs rollback -r which fails.
        let (ssh, _) = mock_ssh_client(vec![
            ok(""),  // pre-check list → no newer snapshots
            fail(1), // zfs rollback -r fails
        ]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.rollback(&["pool/test@deploy-snap-20240101T000000".to_string()]);
        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), DeployerError::Zfs(_)),
            "expected DeployerError::Zfs"
        );
    }

    #[test]
    fn rollback_precheck_ssh_connection_error_aborts_rollback() {
        // #149: exit code 255 on the pre-check list command (classify_error=true) is
        // classified as SshError::Connection and must propagate as Err rather than
        // being swallowed by the old unwrap_or_default() call.
        // Only one response loaded — if the rollback command were issued, the mock
        // would panic on the second call.
        let (ssh, calls) = mock_ssh_client(vec![
            fail(255), // pre-check: SSH connection lost → SshError::Connection
        ]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.rollback(&["pool/test@deploy-abc-20240101T000000".to_string()]);
        assert!(
            result.is_err(),
            "SSH connection error on pre-check must abort rollback"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("SSH connection") || err_msg.contains("connection"),
            "error should mention SSH connection failure: {err_msg}"
        );
        // Only the pre-check list was issued; no rollback command.
        assert_eq!(
            calls.lock().unwrap().len(),
            1,
            "rollback command must NOT be issued after connection failure"
        );
    }

    #[test]
    fn rollback_multi_snapshot_partial_failure_names_both_succeeded_and_failed() {
        // #92: with three datasets, the second snapshot fails; the returned error
        // must name both the succeeded dataset and the failed one.
        // Call sequence:
        //   snap1: pre-check list → ok, zfs rollback -r → ok   (succeeds)
        //   snap2: pre-check list → ok, zfs rollback -r → fail  (fails)
        //   snap3: pre-check list → ok, zfs rollback -r → ok   (succeeds)
        let (ssh, _) = mock_ssh_client(vec![
            ok(""),  // snap1 pre-check
            ok(""),  // snap1 rollback → ok
            ok(""),  // snap2 pre-check
            fail(1), // snap2 rollback → fails
            ok(""),  // snap3 pre-check
            ok(""),  // snap3 rollback → ok
        ]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.rollback(&[
            "pool/ds1@deploy-abc-20240101T000000".to_string(),
            "pool/ds2@deploy-abc-20240101T000000".to_string(),
            "pool/ds3@deploy-abc-20240101T000000".to_string(),
        ]);
        assert!(result.is_err(), "partial failure must return Err");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("pool/ds2"),
            "error must name the failed dataset: {err_msg}"
        );
        assert!(
            err_msg.contains("pool/ds1") || err_msg.contains("succeeded"),
            "error must name succeeded datasets: {err_msg}"
        );
        assert!(
            err_msg.contains("partial failure"),
            "error should indicate partial failure: {err_msg}"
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

    // ── Fix 1: rollback -r safety ─────────────────────────────────────────────

    #[test]
    fn rollback_same_prefix_newer_snapshots_logs_warn_and_proceeds() {
        // Case 1: newer snapshots exist but all share our prefix → log WARN, proceed.
        let list_output = "pool/ds@deploy-old-20240101T000000\fast/ds@deploy-abc-20240102T000000\fast/ds@deploy-new-20240103T000000\n";
        let (ssh, calls) = mock_ssh_client(vec![
            ok(list_output), // pre-check: list all snapshots
            ok(""),          // zfs rollback -r
        ]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        // Target is the middle snapshot; the newest one will be destroyed by -r.
        let result = mgr.rollback(&["pool/ds@deploy-abc-20240102T000000".to_string()]);
        assert!(
            result.is_ok(),
            "same-prefix newer snapshots should allow rollback: {result:?}"
        );
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let rollback_cmd = recorded[1].last().unwrap();
        assert!(
            rollback_cmd.contains("zfs rollback -r"),
            "expected rollback command: {rollback_cmd}"
        );
    }

    #[test]
    fn rollback_foreign_prefix_newer_snapshot_returns_err_no_rollback_issued() {
        // Case 2: a newer snapshot has a foreign prefix → Err, no `zfs rollback` issued.
        let list_output =
            "pool/ds@deploy-abc-20240101T000000\fast/ds@backup-xyz-20240102T000000\n";
        let (ssh, calls) = mock_ssh_client(vec![
            ok(list_output), // pre-check: list all snapshots
                             // No second response — rollback must NOT be issued.
        ]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        let result = mgr.rollback(&["pool/ds@deploy-abc-20240101T000000".to_string()]);
        assert!(
            result.is_err(),
            "foreign-prefix newer snapshot must cause refusal"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("backup-xyz-20240102T000000"),
            "error should name the foreign snapshot: {err_msg}"
        );
        // Only the pre-check list call; no rollback command issued.
        let recorded = calls.lock().unwrap();
        assert_eq!(
            recorded.len(),
            1,
            "zfs rollback must NOT be issued when foreign snapshot found"
        );
        let list_cmd = recorded[0].last().unwrap();
        assert!(
            list_cmd.contains("zfs list"),
            "first call should be the list pre-check: {list_cmd}"
        );
    }

    // ── Issue #74: pre-check must ignore child-dataset snapshots ─────────────

    #[test]
    fn rollback_precheck_ignores_child_dataset_snapshots() {
        // Scenario: pool/app has one snapshot (our target). A child dataset
        // pool/app/uploads has a newer snapshot with a foreign prefix. Without the
        // fix the old -r flag would include pool/app/uploads@backup-daily-... in
        // the pre-check output, trip the foreign-prefix guard, and refuse a
        // perfectly valid rollback.
        //
        // With the fix: no -r on the list command, and we filter by `pool/app@`
        // prefix, so child-dataset lines are excluded even if a buggy ZFS leaks
        // them into the output.
        //
        // The mock output deliberately contains a child-dataset snapshot to verify
        // the filter is in place.
        let list_output = concat!(
            "pool/app@deploy-abc-20240101T000000\n",
            // child dataset snapshot with foreign prefix — must be ignored:
            "pool/app/uploads@backup-daily-20240102T000000\n",
        );
        let (ssh, calls) = mock_ssh_client(vec![
            ok(list_output), // pre-check (no -r, but mock simulates old leaky output)
            ok(""),          // zfs rollback -r
        ]);
        let mgr = ZfsManager::new(&ssh, vec![], None);
        // Target is the only pool/app snapshot; the child line must not block it.
        let result = mgr.rollback(&["pool/app@deploy-abc-20240101T000000".to_string()]);
        assert!(
            result.is_ok(),
            "child-dataset foreign-prefix snapshot must not block rollback: {result:?}"
        );
        let recorded = calls.lock().unwrap();
        // pre-check list + rollback = 2 calls
        assert_eq!(
            recorded.len(),
            2,
            "expected 2 calls (pre-check + rollback): got {}",
            recorded.len()
        );
        // Verify the list command does NOT contain -r
        let list_cmd = recorded[0].last().unwrap();
        assert!(
            !list_cmd.contains(" -r ") && !list_cmd.ends_with(" -r"),
            "pre-check list command must not use -r flag: {list_cmd}"
        );
        let rollback_cmd = recorded[1].last().unwrap();
        assert!(
            rollback_cmd.contains("zfs rollback -r"),
            "rollback command should still use -r: {rollback_cmd}"
        );
    }

    // ── Fix 2: cleanup destroy failure surfacing ──────────────────────────────

    fn fail_with_stderr(code: i32, stderr: &str) -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: stderr.to_string(),
            exit_code: code,
        }
    }

    #[test]
    fn cleanup_destroy_failure_counts_only_successes() {
        // 3 snapshots, keep=1 → 2 to delete. First destroy fails, second succeeds.
        // Result should be 1 (only the successful deletion).
        let list_output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let (ssh, _) = mock_ssh_client(vec![
            ok(list_output),                        // list_snapshots
            fail_with_stderr(1, "dataset is busy"), // destroy aaa → fails
            ok(""),                                 // destroy bbb → succeeds
        ]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        let result = mgr.cleanup("deploy", 1);
        assert!(
            result.is_ok(),
            "cleanup must not return Err on failed destroy"
        );
        let deleted = result.unwrap();
        assert_eq!(deleted, 1, "only the successful deletion should be counted");
    }

    #[test]
    fn cleanup_destroy_happy_path_counts_all() {
        // 3 snapshots, keep=1, both destroys succeed → count = 2.
        let list_output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let (ssh, _) = mock_ssh_client(vec![
            ok(list_output), // list_snapshots
            ok(""),          // destroy aaa
            ok(""),          // destroy bbb
        ]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        let deleted = mgr.cleanup("deploy", 1).unwrap();
        assert_eq!(deleted, 2, "both successful deletions should be counted");
    }

    // ── Fix 3: validate_dataset hard-errors on empty zfs get output ───────────

    #[test]
    fn validate_dataset_empty_zfs_get_output_returns_err() {
        // Dataset exists but `zfs get` returns empty stdout → hard error.
        let (ssh, _) = mock_ssh_client(vec![
            ok("pool/test\n"), // dataset_exists (prepare_single_dataset)
            ok("pool/test\n"), // validate: dataset_exists
            ok(""),            // validate: zfs get → empty output
        ]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/test", "/pool/test")], None);
        let result = mgr.prepare();
        assert!(
            result.is_err(),
            "empty `zfs get` output must be a hard error"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("no parseable output") || err_msg.contains("zfs get"),
            "error message should mention the zfs get failure: {err_msg}"
        );
    }

    // ── Fix 4: atomic multi-dataset snapshot ─────────────────────────────────

    #[test]
    fn snapshot_multiple_datasets_issues_single_command() {
        // Two datasets, both exist → single `zfs snapshot ds1@name ds2@name` call.
        // Call sequence:
        //   1. dataset_exists for pool/a → ok
        //   2. dataset_exists for pool/b → ok
        //   3. single zfs snapshot command → ok
        let (ssh, calls) = mock_ssh_client(vec![
            ok("pool/a\n"), // dataset_exists pool/a
            ok("pool/b\n"), // dataset_exists pool/b
            ok(""),         // single zfs snapshot pool/a@... pool/b@...
        ]);
        let mgr = ZfsManager::new(
            &ssh,
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
            None,
        );
        let result = mgr.snapshot("deploy", "build1").unwrap();
        assert_eq!(result.len(), 2, "should return 2 snapshot names");
        assert!(
            result[0].starts_with("pool/a@"),
            "first name: {}",
            result[0]
        );
        assert!(
            result[1].starts_with("pool/b@"),
            "second name: {}",
            result[1]
        );

        let recorded = calls.lock().unwrap();
        // 2 dataset_exists + 1 snapshot command = 3 total
        assert_eq!(
            recorded.len(),
            3,
            "expected 3 calls: 2 exists-checks + 1 snapshot"
        );
        let snap_cmd = recorded[2].last().unwrap();
        assert!(
            snap_cmd.contains("zfs snapshot"),
            "expected 'zfs snapshot' in: {snap_cmd}"
        );
        // Both dataset@name args must be present in the SAME command.
        assert!(
            snap_cmd.contains("pool/a@") && snap_cmd.contains("pool/b@"),
            "both datasets must appear in the single snapshot command: {snap_cmd}"
        );
    }

    #[test]
    fn snapshot_single_dataset_still_works_with_single_command() {
        // Single dataset → still issues one `zfs snapshot` call (one-element invocation).
        let (ssh, calls) = mock_ssh_client(vec![
            ok("pool/a\n"), // dataset_exists
            ok(""),         // zfs snapshot
        ]);
        let mgr = ZfsManager::new(&ssh, vec![dataset("pool/a", "/pool/a")], None);
        let result = mgr.snapshot("deploy", "abc").unwrap();
        assert_eq!(result.len(), 1);
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let snap_cmd = recorded[1].last().unwrap();
        assert!(
            snap_cmd.contains("zfs snapshot") && snap_cmd.contains("pool/a@"),
            "single-dataset snapshot must still work: {snap_cmd}"
        );
    }

    #[test]
    fn snapshot_one_dataset_exists_one_missing_only_snapshots_existing() {
        // #157 R1#8: two datasets configured; first exists, second does not.
        // Only the existing dataset must appear in the snapshot command; the result
        // vec must contain exactly one snapshot name (for pool/a).
        // Call sequence:
        //   1. dataset_exists pool/a → exit 0 (exists)
        //   2. dataset_exists pool/b → exit 1 (missing)
        //   3. zfs snapshot pool/a@... (only pool/a)
        let (ssh, calls) = mock_ssh_client(vec![
            ok("pool/a\n"), // dataset_exists pool/a → exists
            fail(1),        // dataset_exists pool/b → missing
            ok(""),         // zfs snapshot pool/a@...
        ]);
        let mgr = ZfsManager::new(
            &ssh,
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
            None,
        );
        let result = mgr.snapshot("deploy", "build1").unwrap();
        assert_eq!(
            result.len(),
            1,
            "only the existing dataset should be snapshotted"
        );
        assert!(
            result[0].starts_with("pool/a@"),
            "snapshot name should be for pool/a: {}",
            result[0]
        );

        let recorded = calls.lock().unwrap();
        // 2 dataset_exists checks + 1 snapshot command = 3 calls
        assert_eq!(
            recorded.len(),
            3,
            "expected 2 exists-checks + 1 snapshot command: got {}",
            recorded.len()
        );
        let snap_cmd = recorded[2].last().unwrap();
        assert!(
            snap_cmd.contains("pool/a@"),
            "snapshot command must include pool/a: {snap_cmd}"
        );
        assert!(
            !snap_cmd.contains("pool/b@"),
            "snapshot command must NOT include missing pool/b: {snap_cmd}"
        );
    }
}
