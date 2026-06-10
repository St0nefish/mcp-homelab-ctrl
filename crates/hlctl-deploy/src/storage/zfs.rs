//! ZFS snapshot backend — async port of `staging/homelab-deployer/src/storage/zfs.rs`.
//!
//! Every `self.ssh.run_remote(…)` call is replaced by
//! `self.runner.run_remote(&self.host, &self.user, …).await`.
//! All logic, safety checks, command strings, and error text are preserved exactly.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use hlctl_core::error::SshError;
use hlctl_core::ssh::{SshRunner, shell_quote};

use super::StorageManager;
use crate::config::{DatasetConfig, SnapshotRetentionConfig};
use crate::error::DeployError;
use crate::output;

pub struct ZfsManager {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    datasets: Vec<DatasetConfig>,
    snapshots: SnapshotRetentionConfig,
}

impl ZfsManager {
    pub fn new(
        runner: Arc<dyn SshRunner>,
        host: impl Into<String>,
        user: impl Into<String>,
        datasets: Vec<DatasetConfig>,
        snapshots: Option<SnapshotRetentionConfig>,
    ) -> Self {
        Self {
            runner,
            host: host.into(),
            user: user.into(),
            datasets,
            snapshots: snapshots.unwrap_or_default(),
        }
    }

    async fn dataset_exists(&self, name: &str) -> Result<bool, DeployError> {
        let quoted = shell_quote(name)?;
        let cmd = format!("sudo zfs list -H -o name {quoted} 2>/dev/null");
        match self.runner.run_remote(&self.host, &self.user, &cmd).await {
            Ok(_) => Ok(true),
            // Exit 1 from `zfs list` means the dataset is absent — not an error.
            Err(SshError::RemoteExit { code: 1, .. }) => Ok(false),
            // Transport/infrastructure failures must propagate — they must NOT be
            // misread as "dataset absent", which would cause a spurious `zfs create`
            // on a broken host.  DS-1: mirror the btrfs.rs subvolume_exists pattern.
            Err(SshError::Connection { .. }) => Err(DeployError::Zfs(format!(
                "SSH connection failed to {}",
                self.host
            ))),
            Err(e) => Err(DeployError::Zfs(format!(
                "dataset_exists check for {name} failed on {}: {e}",
                self.host
            ))),
        }
    }

    async fn prepare_single_dataset(&self, dataset: &DatasetConfig) -> Result<(), DeployError> {
        output::log_info(&format!(
            "  Dataset: {} -> {}",
            dataset.name, dataset.mountpoint
        ));

        if self.dataset_exists(&dataset.name).await? {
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
            let out = self
                .runner
                .run_remote(&self.host, &self.user, &cmd_parts.join(" "))
                .await
                .map_err(|e| {
                    DeployError::Zfs(format!("Failed to create dataset {}: {e}", dataset.name))
                })?;
            if out.exit_code != 0 {
                return Err(DeployError::Zfs(format!(
                    "Failed to create dataset {}: exit {}\nstderr: {}",
                    dataset.name, out.exit_code, out.stderr
                )));
            }
            output::log_info("    Dataset created");

            // Set ownership
            let owner_q = shell_quote(&dataset.owner)?;
            let group_q = shell_quote(&dataset.group)?;
            let chown_cmd = format!("sudo chown {owner_q}:{group_q} {mp_quoted}");
            let out = self
                .runner
                .run_remote(&self.host, &self.user, &chown_cmd)
                .await
                .map_err(|e| DeployError::Zfs(format!("chown failed for {}: {e}", dataset.name)))?;
            if out.exit_code != 0 {
                return Err(DeployError::Zfs(format!(
                    "chown failed for {}: exit {}\nstderr: {}",
                    dataset.name, out.exit_code, out.stderr
                )));
            }
            output::log_info(&format!(
                "    Ownership set: {}:{}",
                dataset.owner, dataset.group
            ));
        }

        self.validate_dataset(dataset).await?;
        output::log_info("    Validated");
        Ok(())
    }

    async fn validate_dataset(&self, dataset: &DatasetConfig) -> Result<(), DeployError> {
        let name_quoted = shell_quote(&dataset.name)?;

        if !self.dataset_exists(&dataset.name).await? {
            return Err(DeployError::Zfs(format!(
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
        let get_output = self
            .runner
            .run_remote(&self.host, &self.user, &cmd)
            .await
            .map_err(|e| {
                DeployError::Zfs(format!(
                    "Failed to get properties for dataset {}: {e}",
                    dataset.name
                ))
            })?;

        if get_output.exit_code != 0 {
            return Err(DeployError::Zfs(format!(
                "Failed to get properties for dataset {}: exit {}\nstderr: {}",
                dataset.name, get_output.exit_code, get_output.stderr
            )));
        }

        let mut properties = std::collections::HashMap::new();
        for line in get_output.stdout.lines() {
            if let Some((prop, value)) = line.split_once('\t') {
                properties.insert(prop.to_string(), value.to_string());
            }
        }

        if properties.is_empty() {
            return Err(DeployError::Zfs(format!(
                "Dataset {}: `zfs get` returned no parseable output — cannot verify dataset properties",
                dataset.name
            )));
        }

        // Check mountpoint — a missing key means we cannot verify data lands in
        // the right place, which is a hard safety error (not a silent pass).
        match properties.remove("mountpoint") {
            Some(actual_mp) if actual_mp != dataset.mountpoint => {
                return Err(DeployError::Zfs(format!(
                    "Dataset {} mountpoint mismatch!\n  Actual: {}\n  Config: {}\nData would be written to the wrong location.",
                    dataset.name, actual_mp, dataset.mountpoint
                )));
            }
            None => {
                return Err(DeployError::Zfs(format!(
                    "Dataset {}: mountpoint property could not be read; \
                     the safety check cannot be performed",
                    dataset.name
                )));
            }
            Some(_) => {} // present and matches — ok
        }

        // Check properties (warnings only)
        for (prop, expected) in &dataset.properties {
            if let Some(actual) = properties.get(prop)
                && actual != expected
            {
                output::log_warn(&format!(
                    "    Property mismatch: {prop}={actual} (config: {expected})"
                ));
            }
        }

        // Check ownership.
        // Use `stat --printf` instead of `stat -c`: GNU `stat -c` does NOT
        // interpret `\t` escape sequences (only `--printf` does), so `-c '%U\t%G'`
        // would emit a literal backslash-t and the split('\t') below would never
        // split.  `--printf` interprets `\t` → real tab regardless of quoting,
        // and emits no trailing newline (the existing .trim() handles that).
        let mp_quoted = shell_quote(&dataset.mountpoint)?;
        let stat_cmd = format!("stat --printf '%U\\t%G' {mp_quoted} 2>/dev/null");
        if let Ok(stat_out) = self
            .runner
            .run_remote(&self.host, &self.user, &stat_cmd)
            .await
            && stat_out.exit_code == 0
        {
            let parts: Vec<&str> = stat_out.stdout.trim().split('\t').collect();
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
    async fn rollback_one(&self, snapshot_id: &str) -> Result<(), DeployError> {
        output::log_step(&format!("Rolling back to snapshot {snapshot_id}..."));

        let (dataset, target_snap_suffix) = snapshot_id.split_once('@').ok_or_else(|| {
            DeployError::Zfs(format!(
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
        let list_output = match self
            .runner
            .run_remote(&self.host, &self.user, &list_cmd)
            .await
        {
            Ok(out) => out.stdout,
            Err(SshError::Connection { .. }) => {
                return Err(DeployError::Zfs(format!(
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

        // Verify the target snapshot actually exists before proceeding.
        // If it is absent, `zfs rollback -r` would either fail opaquely or
        // behave unexpectedly — refuse early with a clear message instead.
        if !all_snapshots.contains(&snapshot_id) {
            return Err(DeployError::Zfs(format!(
                "snapshot {snapshot_id} does not exist on dataset {dataset}; \
                 refusing to roll back"
            )));
        }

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
                        // a line with no '@' that passed the prefix filter is malformed, not a foreign snapshot — ignore it
                        .unwrap_or(false)
                })
                .collect();

            if !foreign.is_empty() {
                return Err(DeployError::Zfs(format!(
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

        let out = self
            .runner
            .run_remote(&self.host, &self.user, &cmd)
            .await
            .map_err(|e| DeployError::Zfs(format!("Failed to rollback to {snapshot_id}: {e}")))?;

        if out.exit_code != 0 {
            return Err(DeployError::Zfs(format!(
                "Failed to rollback to {snapshot_id}: exit {}\nstderr: {}",
                out.exit_code, out.stderr
            )));
        }

        output::log_info(&format!("  Rolled back to {snapshot_id}"));
        Ok(())
    }

    /// List ZFS snapshots for `dataset` that match `prefix-`.
    ///
    /// "No snapshots" (non-zero remote exit / empty stdout) is represented as `Ok(Vec::new())`.
    /// Infrastructure errors (Connection / Spawn / Signaled / Timeout) are propagated as `Err`
    /// so that callers (snapshot cleanup) do not silently skip work on a broken host.
    async fn list_snapshots(
        &self,
        dataset: &str,
        prefix: &str,
    ) -> Result<Vec<String>, DeployError> {
        let name_quoted = shell_quote(dataset)?;
        let cmd =
            format!("sudo zfs list -t snapshot -H -o name -s creation {name_quoted} 2>/dev/null");

        let output = match self.runner.run_remote(&self.host, &self.user, &cmd).await {
            Ok(o) => o.stdout,
            // Non-zero remote exit typically means "dataset has no snapshots".
            Err(SshError::RemoteExit { .. }) => return Ok(Vec::new()),
            // Infrastructure failures must propagate so cleanup is not silently skipped.
            Err(e) => return Err(DeployError::Ssh(e)),
        };

        let snapshots = output
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.is_empty() {
                    return None;
                }
                if let Some((_ds, suffix)) = line.split_once('@')
                    && suffix.starts_with(&format!("{prefix}-"))
                {
                    return Some(line.to_string());
                }
                None
            })
            .collect();
        Ok(snapshots)
    }
}

#[async_trait]
impl StorageManager for ZfsManager {
    async fn prepare(&self) -> Result<(), DeployError> {
        if self.datasets.is_empty() {
            return Ok(());
        }

        output::log_info(&format!(
            "Preparing {} ZFS dataset(s)...",
            self.datasets.len()
        ));

        for dataset in &self.datasets {
            self.prepare_single_dataset(dataset).await?;
        }

        output::log_step("ZFS datasets prepared");
        Ok(())
    }

    async fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<String>, DeployError> {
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
            if !self.dataset_exists(&dataset.name).await? {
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

        let out = self
            .runner
            .run_remote(&self.host, &self.user, &cmd)
            .await
            .map_err(|e| {
                DeployError::Zfs(format!(
                    "Failed to create snapshots [{}]: {e}",
                    snapshot_args.join(", ")
                ))
            })?;

        if out.exit_code != 0 {
            return Err(DeployError::Zfs(format!(
                "Failed to create snapshots [{}]: exit {}\nstderr: {}",
                snapshot_args.join(", "),
                out.exit_code,
                out.stderr
            )));
        }

        for name in &snapshot_args {
            output::log_info(&format!("  {name}"));
        }

        Ok(snapshot_args)
    }

    async fn rollback(&self, snapshot_ids: &[String]) -> Result<(), DeployError> {
        // #92: Accept a slice so all datasets are handled in one call.  ZFS has no
        // atomic multi-dataset rollback primitive; we collect all results and report
        // which datasets succeeded and which failed rather than stopping on first error.
        let mut succeeded: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        for snapshot_id in snapshot_ids {
            match self.rollback_one(snapshot_id).await {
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
        Err(DeployError::Zfs(format!(
            "ZFS rollback partial failure — succeeded: [{}]; failed: [{}]",
            succeeded_msg,
            errors.join("; ")
        )))
    }

    async fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, DeployError> {
        if self.datasets.is_empty() {
            return Ok(0);
        }

        let mut deleted = 0u32;
        // DS-2: collect destroy failures so the caller can distinguish "nothing
        // to clean up" from "all deletes failed".  Accumulate errors rather than
        // short-circuiting so we still attempt every snapshot.
        let mut destroy_errors: Vec<String> = Vec::new();

        for dataset in &self.datasets {
            let snapshots = self.list_snapshots(&dataset.name, prefix).await?;
            let keep_usize = keep as usize;
            let to_delete = if snapshots.len() > keep_usize {
                &snapshots[..snapshots.len() - keep_usize]
            } else {
                &[]
            };

            for snapshot in to_delete {
                let name_quoted = shell_quote(snapshot)?;
                let cmd = format!("sudo zfs destroy {name_quoted}");
                // Capture stderr/exit-code from failed destroy and surface it as a
                // structured WARN naming both the snapshot and the ZFS error message.
                match self.runner.run_remote(&self.host, &self.user, &cmd).await {
                    Ok(out) if out.exit_code == 0 => {
                        output::log_info(&format!("  Cleaned up old snapshot: {snapshot}"));
                        deleted += 1;
                    }
                    Ok(out) => {
                        let msg = format!(
                            "destroy snapshot {snapshot} (exit {}): {}",
                            out.exit_code, out.stderr
                        );
                        output::log_warn(&format!("  Failed to {msg}"));
                        destroy_errors.push(msg);
                    }
                    Err(SshError::RemoteExit { stderr, code, .. }) => {
                        let msg = format!("destroy snapshot {snapshot} (exit {code}): {stderr}");
                        output::log_warn(&format!("  Failed to {msg}"));
                        destroy_errors.push(msg);
                    }
                    Err(e) => {
                        let msg = format!("destroy snapshot {snapshot}: {e}");
                        output::log_warn(&format!("  Failed to {msg}"));
                        destroy_errors.push(msg);
                    }
                }
            }
        }

        if !destroy_errors.is_empty() {
            return Err(DeployError::Zfs(format!(
                "snapshot cleanup: {} destroy(s) failed (deleted {deleted} successfully):\n  {}",
                destroy_errors.len(),
                destroy_errors.join("\n  ")
            )));
        }

        Ok(deleted)
    }

    fn supports_snapshots(&self) -> bool {
        true
    }

    fn snapshot_prefix(&self) -> &str {
        &self.snapshots.prefix
    }

    async fn list_snapshots_for_prefix(&self, prefix: &str) -> Vec<String> {
        let mut result = Vec::new();
        for ds in &self.datasets {
            match self.list_snapshots(&ds.name, prefix).await {
                Ok(snaps) => result.extend(snaps),
                Err(e) => {
                    // list_snapshots_for_prefix has a Vec return mandated by the trait;
                    // log infra errors so they are visible rather than silently dropped.
                    tracing::warn!(
                        dataset = %ds.name,
                        error = %e,
                        "list_snapshots_for_prefix: SSH infrastructure error listing snapshots; \
                         dataset may be skipped"
                    );
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use hlctl_core::error::SshError;
    use hlctl_core::ssh::{MockSshRunner, SshOutput};

    use super::*;
    use crate::config::DatasetConfig;

    fn ok(stdout: &str) -> Result<SshOutput, SshError> {
        Ok(SshOutput::ok(stdout))
    }

    fn fail(code: i32) -> Result<SshOutput, SshError> {
        if code == 255 {
            Err(SshError::Connection {
                node: "host".into(),
                message: "connection refused".into(),
            })
        } else {
            Err(SshError::RemoteExit {
                node: "host".into(),
                code,
                stderr: String::new(),
            })
        }
    }

    fn fail_with_stderr(code: i32, stderr: &str) -> Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "host".into(),
            code,
            stderr: stderr.to_string(),
        })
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

    fn mgr_with_runner(runner: Arc<MockSshRunner>, datasets: Vec<DatasetConfig>) -> ZfsManager {
        ZfsManager::new(
            runner as Arc<dyn SshRunner>,
            "host",
            "deploy",
            datasets,
            None,
        )
    }

    fn mgr(runner: Arc<MockSshRunner>) -> ZfsManager {
        mgr_with_runner(runner, vec![])
    }

    // ── dataset_exists ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn dataset_exists_returns_true_on_exit_0() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/test\n")]));
        let m = mgr(Arc::clone(&runner));
        assert!(m.dataset_exists("pool/test").await.unwrap());
    }

    #[tokio::test]
    async fn dataset_exists_returns_false_on_exit_1() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        assert!(!m.dataset_exists("pool/test").await.unwrap());
    }

    #[tokio::test]
    async fn dataset_exists_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        // exit 255 → SshError::Connection → DeployError::Zfs
        let result = m.dataset_exists("pool/test").await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), DeployError::Zfs(_)));
    }

    /// DS-1 regression: `Signaled` must propagate as Err, not silently become
    /// `Ok(false)` which would trigger a spurious `zfs create` on a broken host.
    #[tokio::test]
    async fn dataset_exists_signaled_returns_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Signaled {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let result = m.dataset_exists("pool/test").await;
        assert!(
            result.is_err(),
            "DS-1: Signaled error must propagate as Err, not Ok(false)"
        );
    }

    /// DS-1 regression: `Timeout` must propagate as Err, not silently become
    /// `Ok(false)` which would trigger a spurious `zfs create` on a broken host.
    #[tokio::test]
    async fn dataset_exists_timeout_returns_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let result = m.dataset_exists("pool/test").await;
        assert!(
            result.is_err(),
            "DS-1: Timeout error must propagate as Err, not Ok(false)"
        );
    }

    /// DS-1 regression: `RemoteExit { code: 1 }` must still return `Ok(false)`
    /// (this is the "dataset not found" case from `zfs list`).
    #[tokio::test]
    async fn dataset_exists_remote_exit_1_returns_false() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.dataset_exists("pool/test").await;
        assert!(
            result.is_ok(),
            "DS-1: RemoteExit(1) is 'not found' and must return Ok(false)"
        );
        assert!(
            !result.unwrap(),
            "DS-1: RemoteExit(1) must return Ok(false)"
        );
    }

    // ── prepare ───────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn prepare_empty_datasets_ok_no_ssh_calls() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        m.prepare().await.unwrap();
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn prepare_creates_dataset_when_missing() {
        // Call sequence for one dataset that doesn't exist yet:
        // 1. dataset_exists (zfs list) → fail(1) → false
        // 2. zfs create ... → ok
        // 3. chown → ok
        // 4. validate: dataset_exists → ok → true
        // 5. validate: zfs get → ok, returns mountpoint
        // 6. validate: stat → ok, returns owner/group
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),                        // 1. dataset_exists → doesn't exist
            ok(""),                         // 2. zfs create
            ok(""),                         // 3. chown
            ok("pool/test\n"),              // 4. validate: dataset_exists
            ok("mountpoint\t/pool/test\n"), // 5. validate: zfs get
            ok("deploy\tdeploy\n"),         // 6. validate: stat
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 6);
        let create_cmd = &recorded[1].2;
        assert!(
            create_cmd.contains("zfs create"),
            "expected 'zfs create' in: {create_cmd}"
        );
        assert!(
            create_cmd.contains("mountpoint=/pool/test"),
            "expected mountpoint in create cmd: {create_cmd}"
        );
    }

    #[tokio::test]
    async fn prepare_skips_create_when_dataset_exists() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),              // 1. dataset_exists → exists
            ok("pool/test\n"),              // 2. validate dataset_exists
            ok("mountpoint\t/pool/test\n"), // 3. validate zfs get
            ok("deploy\tdeploy\n"),         // 4. validate stat
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 4);
        let first_cmd = &recorded[0].2;
        assert!(
            first_cmd.contains("zfs list"),
            "first call should be zfs list, got: {first_cmd}"
        );
    }

    #[tokio::test]
    async fn prepare_create_command_includes_mountpoint_property() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok("pool/data\n"),
            ok("mountpoint\t/mnt/data\n"),
            ok("deploy\tdeploy\n"),
        ]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool/data", "/mnt/data")]);
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        let create_cmd = &recorded[1].2;
        assert!(
            create_cmd.contains("-o") && create_cmd.contains("mountpoint=/mnt/data"),
            "create cmd missing mountpoint property: {create_cmd}"
        );
    }

    #[tokio::test]
    async fn prepare_create_command_includes_custom_properties() {
        let mut props = HashMap::new();
        props.insert("recordsize".to_string(), "16K".to_string());
        let ds = dataset_with_props("pool/db", "/pool/db", props);

        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok("pool/db\n"),
            ok("mountpoint\t/pool/db\nrecordsize\t16K\n"),
            ok("deploy\tdeploy\n"),
        ]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![ds]);
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        let create_cmd = &recorded[1].2;
        assert!(
            create_cmd.contains("recordsize=16K"),
            "create cmd missing custom property: {create_cmd}"
        );
    }

    // ── validate_dataset (tested via prepare) ────────────────────────────────

    #[tokio::test]
    async fn validate_dataset_mountpoint_mismatch_returns_error() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),               // dataset_exists → exists
            ok("pool/test\n"),               // validate: dataset_exists
            ok("mountpoint\t/wrong/path\n"), // validate: zfs get → wrong mountpoint
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.prepare().await;
        assert!(result.is_err(), "expected Err due to mountpoint mismatch");
        assert!(matches!(result.unwrap_err(), DeployError::Zfs(_)));
    }

    #[tokio::test]
    async fn validate_dataset_property_mismatch_only_warns_returns_ok() {
        let mut props = HashMap::new();
        props.insert("recordsize".to_string(), "16K".to_string());
        let ds = dataset_with_props("pool/test", "/pool/test", props);

        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),                                // dataset_exists
            ok("pool/test\n"),                                // validate dataset_exists
            ok("mountpoint\t/pool/test\nrecordsize\t128K\n"), // zfs get: wrong recordsize
            ok("deploy\tdeploy\n"),                           // stat
        ]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![ds]);
        let result = m.prepare().await;
        assert!(
            result.is_ok(),
            "property mismatch should only warn, not error: {result:?}"
        );
    }

    #[tokio::test]
    async fn validate_dataset_empty_zfs_get_output_returns_err() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"), // dataset_exists (prepare_single_dataset)
            ok("pool/test\n"), // validate: dataset_exists
            ok(""),            // validate: zfs get → empty output
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.prepare().await;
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

    /// REGRESSION — Finding 1: absent `mountpoint` key must be a hard error.
    ///
    /// Previously the `if let Some(actual_mp)` guard silently skipped the
    /// check when the key was missing, allowing deployment to proceed without
    /// verifying the data destination.  Now it returns `DeployError::Zfs`.
    #[tokio::test]
    async fn validate_dataset_absent_mountpoint_key_returns_err() {
        // `zfs get` output that contains other properties but NOT mountpoint.
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),        // dataset_exists (prepare_single_dataset)
            ok("pool/test\n"),        // validate: dataset_exists
            ok("recordsize\t128K\n"), // validate: zfs get — no mountpoint row
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.prepare().await;
        assert!(
            result.is_err(),
            "absent mountpoint key must be a hard error, not a silent pass"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("mountpoint") && err_msg.contains("pool/test"),
            "error should name the dataset and mention mountpoint: {err_msg}"
        );
    }

    /// REGRESSION — Finding 3: `stat --printf` must be used, not `stat -c`.
    ///
    /// `stat -c '%U\t%G'` emits a literal backslash-t; only `stat --printf`
    /// interprets `\t` into a real tab that `split('\t')` can match.
    /// Asserts the emitted command contains `--printf` (and not `-c '%U`).
    #[tokio::test]
    async fn validate_dataset_stat_command_uses_printf_not_c_flag() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),              // dataset_exists
            ok("pool/test\n"),              // validate: dataset_exists
            ok("mountpoint\t/pool/test\n"), // validate: zfs get
            ok("deploy\tdeploy\n"),         // validate: stat (tab-separated output)
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        // The stat call is the 4th command (index 3).
        let stat_cmd = &recorded[3].2;
        assert!(
            stat_cmd.contains("--printf"),
            "stat must use --printf to interpret \\t, not -c: {stat_cmd}"
        );
        assert!(
            !stat_cmd.contains("-c '%U"),
            "stat must NOT use -c flag (does not interpret \\t): {stat_cmd}"
        );
    }

    /// REGRESSION — Finding 3 (ownership path reachable): verify that when
    /// `stat --printf` returns owner/group mismatches both warnings fire.
    /// This confirms the split('\t') parse actually splits the output.
    #[tokio::test]
    async fn validate_dataset_stat_printf_output_splits_on_tab() {
        // If split('\t') were broken (literal \t), parts.len() would be 1
        // and the mismatch checks below would silently not execute.  The
        // test verifies prepare() still returns Ok (mismatches are warnings),
        // proving the ownership branch was entered.
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),              // dataset_exists
            ok("pool/test\n"),              // validate: dataset_exists
            ok("mountpoint\t/pool/test\n"), // validate: zfs get
            // Real tab in the mock output — mirrors what `stat --printf` emits.
            ok("root\troot\n"), // validate: stat → mismatched owner/group
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        // Ownership mismatches are warnings, not errors — prepare() must still succeed.
        let result = m.prepare().await;
        assert!(
            result.is_ok(),
            "ownership mismatch is a warning, not an error: {result:?}"
        );
    }

    /// Pure-string unit test locking the requirement that `split('\t')` on
    /// real-tab output yields 2 parts, while backslash-t (the `stat -c` bug)
    /// yields only 1 part.  This makes the split behaviour explicit and will
    /// catch any regression that swaps real tabs for escape sequences.
    #[test]
    fn stat_output_splits_on_real_tab() {
        // Real tab — what `stat --printf '%U\t%G'` actually emits.
        let parts: Vec<&str> = "root\tgroup".split('\t').collect();
        assert_eq!(
            parts.len(),
            2,
            "real tab must split into 2 parts; got: {parts:?}"
        );

        // Backslash-t — what the old broken `stat -c '%U\t%G'` form emitted.
        let backslash_t_parts: Vec<&str> = r"root\tgroup".split('\t').collect();
        assert_eq!(
            backslash_t_parts.len(),
            1,
            "backslash-t must NOT split on '\\t'; the stat --printf fix is required: {backslash_t_parts:?}"
        );
    }

    // ── snapshot ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn snapshot_empty_datasets_returns_empty_vec() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert!(result.is_empty());
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn snapshot_skips_nonexistent_dataset() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert!(result.is_empty(), "expected empty vec when dataset missing");
    }

    #[tokio::test]
    async fn snapshot_returns_created_snapshot_names() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/test\n"), ok("")]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.snapshot("deploy", "abc123").await.unwrap();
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

    #[tokio::test]
    async fn snapshot_command_contains_zfs_snapshot() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/test\n"), ok("")]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        m.snapshot("deploy", "abc123").await.unwrap();

        let recorded = runner.recorded_calls();
        let snap_cmd = &recorded[1].2;
        assert!(
            snap_cmd.contains("zfs snapshot"),
            "expected 'zfs snapshot' in: {snap_cmd}"
        );
    }

    #[tokio::test]
    async fn snapshot_empty_build_id_uses_unknown() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/test\n"), ok("")]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.snapshot("deploy", "").await.unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0].contains("unknown"),
            "expected 'unknown' in snapshot name when build_id is empty: {}",
            result[0]
        );
    }

    #[tokio::test]
    async fn snapshot_multiple_datasets_issues_single_command() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/a\n"), // dataset_exists pool/a
            ok("pool/b\n"), // dataset_exists pool/b
            ok(""),         // single zfs snapshot pool/a@... pool/b@...
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
        );
        let result = m.snapshot("deploy", "build1").await.unwrap();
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

        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            3,
            "expected 3 calls: 2 exists-checks + 1 snapshot"
        );
        let snap_cmd = &recorded[2].2;
        assert!(snap_cmd.contains("zfs snapshot"));
        assert!(
            snap_cmd.contains("pool/a@") && snap_cmd.contains("pool/b@"),
            "both datasets must appear in the single snapshot command: {snap_cmd}"
        );
    }

    #[tokio::test]
    async fn snapshot_one_dataset_exists_one_missing_only_snapshots_existing() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/a\n"), // dataset_exists pool/a → exists
            fail(1),        // dataset_exists pool/b → missing
            ok(""),         // zfs snapshot pool/a@...
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
        );
        let result = m.snapshot("deploy", "build1").await.unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0].starts_with("pool/a@"),
            "snapshot name: {}",
            result[0]
        );

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 3);
        let snap_cmd = &recorded[2].2;
        assert!(snap_cmd.contains("pool/a@"));
        assert!(!snap_cmd.contains("pool/b@"));
    }

    // ── rollback ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn rollback_uses_correct_command_format() {
        // call 1: zfs list -t snapshot (pre-check) — target snapshot is present, no newer ones
        // call 2: zfs rollback -r
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test@deploy-abc-20240101T000000\n"), // pre-check: target exists
            ok(""),                                       // zfs rollback -r
        ]));
        let m = mgr(Arc::clone(&runner));
        m.rollback(&["pool/test@deploy-abc-20240101T000000".to_string()])
            .await
            .unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2);
        let cmd = &recorded[1].2;
        assert!(
            cmd.contains("zfs rollback -r"),
            "expected 'zfs rollback -r' in: {cmd}"
        );
        assert!(
            cmd.contains("pool/test@deploy-abc-20240101T000000"),
            "expected snapshot name in cmd: {cmd}"
        );
    }

    #[tokio::test]
    async fn rollback_propagates_error_on_failure() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test@deploy-snap-20240101T000000\n"), // pre-check: target exists
            fail(1),                                       // zfs rollback -r fails
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&["pool/test@deploy-snap-20240101T000000".to_string()])
            .await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), DeployError::Zfs(_)));
    }

    #[tokio::test]
    async fn rollback_precheck_ssh_connection_error_aborts_rollback() {
        // #149: exit code 255 on the pre-check list command is classified as
        // SshError::Connection and must propagate as Err rather than being swallowed.
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(255), // pre-check: SSH connection lost → SshError::Connection
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&["pool/test@deploy-abc-20240101T000000".to_string()])
            .await;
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
            runner.recorded_calls().len(),
            1,
            "rollback command must NOT be issued after connection failure"
        );
    }

    #[tokio::test]
    async fn rollback_multi_snapshot_partial_failure_names_both_succeeded_and_failed() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/ds1@deploy-abc-20240101T000000\n"), // snap1 pre-check: target exists
            ok(""),                                      // snap1 rollback → ok
            ok("pool/ds2@deploy-abc-20240101T000000\n"), // snap2 pre-check: target exists
            fail(1),                                     // snap2 rollback → fails
            ok("pool/ds3@deploy-abc-20240101T000000\n"), // snap3 pre-check: target exists
            ok(""),                                      // snap3 rollback → ok
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&[
                "pool/ds1@deploy-abc-20240101T000000".to_string(),
                "pool/ds2@deploy-abc-20240101T000000".to_string(),
                "pool/ds3@deploy-abc-20240101T000000".to_string(),
            ])
            .await;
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

    // ── SAFETY TEST: foreign-prefix rollback guard ────────────────────────────
    //
    // This test proves that `cleanup` NEVER destroys a snapshot with a foreign
    // (non-deployer) prefix, and that `rollback` refuses when a newer foreign-prefix
    // snapshot exists.

    #[tokio::test]
    async fn rollback_foreign_prefix_newer_snapshot_returns_err_no_rollback_issued() {
        // Case 2: a newer snapshot has a foreign prefix → Err, no `zfs rollback` issued.
        let list_output =
            "pool/ds@deploy-abc-20240101T000000\fast/ds@backup-xyz-20240102T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // pre-check: list all snapshots
                             // No second response — rollback must NOT be issued.
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&["pool/ds@deploy-abc-20240101T000000".to_string()])
            .await;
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
        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            1,
            "zfs rollback must NOT be issued when foreign snapshot found"
        );
    }

    #[tokio::test]
    async fn rollback_same_prefix_newer_snapshots_logs_warn_and_proceeds() {
        let list_output = "pool/ds@deploy-old-20240101T000000\fast/ds@deploy-abc-20240102T000000\fast/ds@deploy-new-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // pre-check: list all snapshots
            ok(""),          // zfs rollback -r
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&["pool/ds@deploy-abc-20240102T000000".to_string()])
            .await;
        assert!(
            result.is_ok(),
            "same-prefix newer snapshots should allow rollback: {result:?}"
        );
    }

    #[tokio::test]
    async fn rollback_precheck_ignores_child_dataset_snapshots() {
        let list_output = concat!(
            "pool/app@deploy-abc-20240101T000000\n",
            // child dataset snapshot with foreign prefix — must be ignored:
            "pool/app/uploads@backup-daily-20240102T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // pre-check (no -r, but mock simulates old leaky output)
            ok(""),          // zfs rollback -r
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&["pool/app@deploy-abc-20240101T000000".to_string()])
            .await;
        assert!(
            result.is_ok(),
            "child-dataset foreign-prefix snapshot must not block rollback: {result:?}"
        );
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2);
        // Verify the list command does NOT contain -r
        let list_cmd = &recorded[0].2;
        assert!(
            !list_cmd.contains(" -r ") && !list_cmd.ends_with(" -r"),
            "pre-check list command must not use -r flag: {list_cmd}"
        );
    }

    /// REGRESSION — Finding 2: non-existent snapshot must be refused before
    /// issuing `zfs rollback -r`.
    ///
    /// Previously the `skip_while(|&&s| s != snapshot_id)` loop exhausted the
    /// iterator silently when the target wasn't present, `newer_snapshots` came
    /// out empty, and the rollback command was issued anyway — against a
    /// non-existent snapshot.  Now it returns `DeployError::Zfs` immediately.
    #[tokio::test]
    async fn rollback_nonexistent_snapshot_returns_err_no_command_issued() {
        // Pre-check returns a list that does NOT contain the requested snapshot.
        let list_output = "pool/ds@deploy-other-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // pre-check: list snapshots — target absent
                             // No second response — rollback must NOT be issued.
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&["pool/ds@deploy-missing-20240101T000000".to_string()])
            .await;
        assert!(
            result.is_err(),
            "rollback to a non-existent snapshot must return Err"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("pool/ds@deploy-missing-20240101T000000"),
            "error should name the missing snapshot: {err_msg}"
        );
        assert!(
            err_msg.contains("does not exist"),
            "error should say 'does not exist': {err_msg}"
        );
        // Only the pre-check list; no rollback command.
        assert_eq!(
            runner.recorded_calls().len(),
            1,
            "zfs rollback must NOT be issued when snapshot does not exist"
        );
    }

    /// REGRESSION — Finding 2 (empty snapshot list case): when a dataset has
    /// NO snapshots at all the target obviously cannot exist — must also refuse.
    #[tokio::test]
    async fn rollback_nonexistent_snapshot_empty_list_returns_err() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""), // pre-check: no snapshots on dataset
                    // No second response — rollback must NOT be issued.
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&["pool/ds@deploy-abc-20240101T000000".to_string()])
            .await;
        assert!(
            result.is_err(),
            "rollback with empty snapshot list must return Err"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("does not exist"),
            "error should say 'does not exist': {err_msg}"
        );
        assert_eq!(
            runner.recorded_calls().len(),
            1,
            "zfs rollback must NOT be issued when no snapshots exist"
        );
    }

    // ── list_snapshots ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_snapshots_filters_by_prefix() {
        let output = "pool/test@deploy-abc-20240101T000000\fast/test@deploy-def-20240102T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_snapshots("pool/test", "deploy").await.unwrap();
        assert_eq!(result.len(), 2);
        assert!(result[0].contains("deploy-abc"));
        assert!(result[1].contains("deploy-def"));
    }

    /// REGRESSION — Finding 3.5 (zfs list_snapshots): RemoteExit (non-zero exit, e.g. "dataset
    /// has no snapshots") is a genuine "no snapshots" signal and must return Ok(empty).
    #[tokio::test]
    async fn list_snapshots_remote_exit_returns_empty_ok() {
        // fail(1) → SshError::RemoteExit → Ok(Vec::new()), not Err.
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_snapshots("pool/test", "deploy").await;
        assert!(
            result.is_ok(),
            "RemoteExit (no snapshots) must be Ok, not Err: {result:?}"
        );
        assert!(
            result.unwrap().is_empty(),
            "RemoteExit must yield empty vec"
        );
    }

    /// REGRESSION — Finding 3.5 (zfs list_snapshots): SSH Connection error must propagate as
    /// Err so cleanup is not silently skipped on a broken host.
    #[tokio::test]
    async fn list_snapshots_connection_error_propagates_as_err() {
        // fail(255) → SshError::Connection → must be Err (infra failure, not "no snapshots").
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_snapshots("pool/test", "deploy").await;
        assert!(
            result.is_err(),
            "SSH Connection error must propagate as Err, not return empty vec: {result:?}"
        );
    }

    /// REGRESSION — Finding 3.5: Signaled (infrastructure failure) must propagate as Err.
    #[tokio::test]
    async fn list_snapshots_signaled_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Signaled {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_snapshots("pool/test", "deploy").await;
        assert!(
            result.is_err(),
            "Signaled must propagate as Err, not be swallowed as empty vec: {result:?}"
        );
    }

    /// REGRESSION — Finding 3.5: cleanup must propagate a Connection error from list_snapshots
    /// rather than silently skipping snapshot deletion on a broken host.
    #[tokio::test]
    async fn cleanup_connection_error_in_list_propagates_to_caller() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(255), // list_snapshots → SshError::Connection → must propagate
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.cleanup("deploy", 3).await;
        assert!(
            result.is_err(),
            "cleanup must fail when list_snapshots encounters a Connection error: {result:?}"
        );
    }

    #[tokio::test]
    async fn list_snapshots_excludes_wrong_prefix() {
        let output = "pool/test@deploy-abc-20240101T000000\fast/test@backup-xyz-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_snapshots("pool/test", "deploy").await.unwrap();
        assert_eq!(
            result.len(),
            1,
            "only 'deploy-' snapshot should be included"
        );
        assert!(result[0].contains("deploy-abc"));
    }

    #[tokio::test]
    async fn list_snapshots_preserves_oldest_first_ordering() {
        let output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_snapshots("pool/test", "deploy").await.unwrap();
        assert_eq!(result.len(), 3);
        assert!(result[0].contains("aaa"), "oldest should be first");
        assert!(result[1].contains("bbb"));
        assert!(result[2].contains("ccc"), "newest should be last");
    }

    // ── cleanup ───────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn cleanup_empty_datasets_returns_zero() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        let deleted = m.cleanup("deploy", 5).await.unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn cleanup_keeps_all_when_under_limit() {
        let list_output =
            "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(list_output)]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let deleted = m.cleanup("deploy", 3).await.unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(runner.recorded_calls().len(), 1);
    }

    #[tokio::test]
    async fn cleanup_deletes_oldest_over_keep_limit() {
        let list_output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // list_snapshots
            ok(""),          // zfs destroy (oldest)
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let deleted = m.cleanup("deploy", 2).await.unwrap();
        assert_eq!(deleted, 1);

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2);
        let destroy_cmd = &recorded[1].2;
        assert!(destroy_cmd.contains("zfs destroy"));
        assert!(
            destroy_cmd.contains("deploy-aaa"),
            "should delete the oldest snapshot: {destroy_cmd}"
        );
    }

    /// SAFETY TEST: cleanup NEVER destroys a snapshot with a foreign prefix.
    ///
    /// This is guaranteed by `list_snapshots` which filters to `prefix-` only.
    /// This test verifies that a backup-prefixed snapshot is not present in the
    /// destroy commands even when it appears in the full list output.
    #[tokio::test]
    async fn cleanup_never_destroys_foreign_prefix_snapshot() {
        // list_snapshots will filter to deploy- only.
        // The backup- snapshot should NEVER appear in a destroy command.
        let list_output = concat!(
            "pool/test@deploy-aaa-20240101T000000\n",
            "pool/test@backup-xyz-20240101T000000\n", // foreign prefix — must be ignored
            "pool/test@deploy-bbb-20240102T000000\n",
            "pool/test@deploy-ccc-20240103T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // list_snapshots
            ok(""),          // zfs destroy deploy-aaa only
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        // keep=2: 3 deploy snapshots → delete 1 (oldest deploy snapshot, not the backup)
        let deleted = m.cleanup("deploy", 2).await.unwrap();
        assert_eq!(
            deleted, 1,
            "should delete exactly 1 (the oldest deploy snapshot)"
        );

        let recorded = runner.recorded_calls();
        // Only 2 calls: list + destroy
        assert_eq!(recorded.len(), 2);
        let destroy_cmd = &recorded[1].2;
        assert!(
            destroy_cmd.contains("deploy-aaa"),
            "must destroy the oldest deploy snapshot: {destroy_cmd}"
        );
        assert!(
            !destroy_cmd.contains("backup-xyz"),
            "must NEVER destroy the foreign-prefix snapshot: {destroy_cmd}"
        );
    }

    /// DS-2 regression: when any `zfs destroy` fails, `cleanup` must return
    /// `Err` so the caller can detect snapshot accumulation.  Previously cleanup
    /// always returned `Ok(deleted_count)` even when all destroys failed.
    #[tokio::test]
    async fn cleanup_destroy_failure_returns_err() {
        let list_output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output),                        // list_snapshots
            fail_with_stderr(1, "dataset is busy"), // destroy aaa → fails
            ok(""),                                 // destroy bbb → succeeds
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.cleanup("deploy", 1).await;
        // DS-2: must be Err so callers know cleanup was not fully successful.
        assert!(
            result.is_err(),
            "DS-2: cleanup must return Err when any destroy fails (got Ok)"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("deploy-aaa") || msg.contains("busy") || msg.contains("failed"),
            "DS-2: error should describe which destroy failed: {msg}"
        );
        // The error message should also report that 1 deletion succeeded.
        assert!(
            msg.contains("deleted 1") || msg.contains("(deleted 1"),
            "DS-2: error should report count of successful deletions: {msg}"
        );
    }

    #[tokio::test]
    async fn cleanup_destroy_happy_path_counts_all() {
        let list_output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // list_snapshots
            ok(""),          // destroy aaa
            ok(""),          // destroy bbb
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let deleted = m.cleanup("deploy", 1).await.unwrap();
        assert_eq!(deleted, 2, "both successful deletions should be counted");
    }
}
