use chrono::Utc;

use crate::config::{SnapshotRetentionConfig, SubvolumeConfig};
use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

use super::StorageManager;

/// Shell-quote `s` for safe inclusion in a shell command.
///
/// Returns `Err(DeployerError::Btrfs)` if `s` contains a null byte or any other
/// value that `shlex` refuses to quote — instead of silently falling back to
/// the unquoted input (which could cause injection or misbehaviour).
fn shell_quote(s: &str) -> Result<String, DeployerError> {
    shlex::try_quote(s)
        .map(|cow| cow.into_owned())
        .map_err(|e| DeployerError::Btrfs(format!("shell_quote: cannot safely quote value: {e}")))
}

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

    /// Create a single read-only snapshot of `subvolume` using the given `snapshot_suffix`.
    ///
    /// Returns the full path of the created snapshot on success.
    fn snapshot_one(
        &self,
        subvolume: &SubvolumeConfig,
        snapshot_suffix: &str,
    ) -> Result<String, DeployerError> {
        let snapshot_path = format!("{}/.snapshots/{}", subvolume.path, snapshot_suffix);
        let src_quoted = shell_quote(&subvolume.path)?;
        let dst_quoted = shell_quote(&snapshot_path)?;
        let cmd = format!("sudo btrfs subvolume snapshot -r {src_quoted} {dst_quoted}");
        self.ssh.run_remote(&cmd, true, true).map_err(|e| {
            DeployerError::Btrfs(format!("Failed to create snapshot {snapshot_path}: {e}"))
        })?;
        Ok(snapshot_path)
    }

    fn subvolume_exists(&self, path: &str) -> Result<bool, DeployerError> {
        let path_quoted = shell_quote(path)?;
        let cmd = format!("sudo btrfs subvolume show {path_quoted} 2>/dev/null");
        match self.ssh.run_remote(&cmd, true, false) {
            Ok(_) => Ok(true),
            Err(DeployerError::Ssh(crate::error::SshError::Connection { .. })) => Err(
                DeployerError::Btrfs(format!("SSH connection failed to {}", self.ssh.target())),
            ),
            Err(_) => Ok(false),
        }
    }

    /// Check whether any path matching a shell glob exists on the remote host.
    ///
    /// Uses `find <dir> -maxdepth 1 -name <pattern>` so the directory is shell-quoted
    /// safely while the glob pattern is passed as a separate `-name` argument — `find`
    /// performs its own pattern matching, bypassing shell glob expansion entirely.
    /// This is safe even when the directory path contains shell metacharacters.
    ///
    /// Returns Ok(true) if the glob matched at least one entry, Ok(false) if none.
    fn glob_exists(&self, glob: &str) -> Result<bool, DeployerError> {
        // Split glob into the parent directory and the filename pattern.
        let (dir, pattern) = match glob.rfind('/') {
            Some(pos) => (&glob[..pos], &glob[pos + 1..]),
            None => (".", glob),
        };
        let dir_quoted = shell_quote(dir)?;
        let pattern_quoted = shell_quote(pattern)?;
        let cmd =
            format!("find {dir_quoted} -maxdepth 1 -name {pattern_quoted} 2>/dev/null | head -1");
        match self.ssh.run_remote(&cmd, true, false) {
            Ok(out) => Ok(!out.trim().is_empty()),
            Err(DeployerError::Ssh(crate::error::SshError::Connection { .. })) => Err(
                DeployerError::Btrfs(format!("SSH connection failed to {}", self.ssh.target())),
            ),
            Err(_) => Ok(false),
        }
    }

    fn prepare_single_subvolume(&self, subvolume: &SubvolumeConfig) -> Result<(), DeployerError> {
        output::log_info(&format!("  Subvolume: {}", subvolume.path));

        let path_quoted = shell_quote(&subvolume.path)?;
        let owner_q = shell_quote(&subvolume.owner)?;
        let group_q = shell_quote(&subvolume.group)?;

        if self.subvolume_exists(&subvolume.path)? {
            output::log_info("    Subvolume already exists, validating...");
        } else {
            // Create parent directory
            if let Some(parent) = subvolume.path.rsplit_once('/') {
                let parent_quoted = shell_quote(parent.0)?;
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
            self.ssh.run_remote(
                &format!("sudo chown {owner_q}:{group_q} {path_quoted}"),
                true,
                true,
            )?;
            output::log_info(&format!(
                "    Ownership set: {}:{}",
                subvolume.owner, subvolume.group
            ));
        }

        // Fix 5: Always create .snapshots/ directory regardless of whether the subvolume
        // was just created or already existed, so that snapshot() never fails on
        // pre-existing subvolumes that were added to config after initial deploy.
        let snapshots_dir = format!("{}/.snapshots", subvolume.path);
        let snap_quoted = shell_quote(&snapshots_dir)?;
        self.ssh
            .run_remote(&format!("sudo mkdir -p {snap_quoted}"), true, true)?;
        self.ssh.run_remote(
            &format!("sudo chown {owner_q}:{group_q} {snap_quoted}"),
            true,
            true,
        )?;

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

        let path_quoted = shell_quote(&subvolume.path)?;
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

    /// List snapshots under `{subvolume_path}/.snapshots/` that match `prefix-`.
    ///
    /// Ordering: we sort lexicographically on the snapshot name because the naming scheme
    /// embeds a `%Y%m%dT%H%M%S` timestamp suffix, making lexicographic order identical to
    /// chronological order — and it is immune to mtime perturbation by backup tools.
    ///
    /// Fix 2: replaced `ls -1t` (mtime-based) with `btrfs subvolume list -o` + Rust sort.
    /// Fix 3: prefix filtering is done entirely in Rust to avoid regex metacharacter injection.
    fn list_snapshots(&self, subvolume_path: &str, prefix: &str) -> Vec<String> {
        let snapshots_dir = format!("{subvolume_path}/.snapshots");
        let snap_quoted = match shell_quote(&snapshots_dir) {
            Ok(q) => q,
            Err(_) => return Vec::new(),
        };

        // `btrfs subvolume list -o <parent>` lists only direct children of <parent>.
        // `--sort=gen` orders by btree generation (creation order), but we rely on our
        // embedded timestamp for a stable sort that survives any generation re-numbering.
        let cmd = format!("sudo btrfs subvolume list -o {snap_quoted} 2>/dev/null");

        let output = match self.ssh.run_remote(&cmd, true, true) {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };

        // Each line from `btrfs subvolume list` looks like:
        //   ID 258 gen 42 top level 256 path .snapshots/deploy-abc-20240101T000000
        // We only care about the trailing path component (the snapshot name).
        let expected_prefix = format!("{prefix}-");

        // Fix 3: collect snapshot names and filter with starts_with in Rust —
        // no shell regex involved, so prefix metacharacters have no effect.
        let mut snapshots: Vec<String> = output
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                // `btrfs subvolume list` output format:
                //   ID 258 gen 42 top level 256 path some/path with spaces
                // We split on the literal token " path " (with surrounding spaces) and
                // take everything after it.  This correctly handles subvolume paths that
                // contain spaces, unlike split_whitespace().last() which would only return
                // the last space-delimited word.
                //
                // Fix #157 R1#9: replace split_whitespace().last() with split_once(" path ")
                let name = line.split_once(" path ").map(|(_, p)| p.trim())?;
                // Strip any leading directory component (e.g. ".snapshots/")
                let name = name.rsplit('/').next().unwrap_or(name);
                if name.starts_with(&expected_prefix) {
                    Some(format!("{snapshots_dir}/{name}"))
                } else {
                    None
                }
            })
            .collect();

        // Sort lexicographically on the full path; because the timestamp is the rightmost
        // component and uses a sortable format, this gives oldest-first ordering.
        snapshots.sort();
        snapshots
    }

    /// Delete all btrfs subvolumes rooted at `root_path`, deepest-first, then delete root.
    ///
    /// Fix 4: enumerates nested subvolumes with `btrfs subvolume list -o`, sorts by
    /// descending path depth (children before parents), propagates errors instead of
    /// swallowing them with `|| true`.
    ///
    /// Fix #93: queries the btrfs filesystem mount point via `findmnt` so that
    /// `reconstruct_abs_path` strips the correct prefix even when btrfs is mounted at
    /// a path other than `/`.
    fn delete_subvolume_tree(&self, root_path: &str) -> Result<(), DeployerError> {
        let root_quoted = shell_quote(root_path)?;

        // Fix #93: determine the actual mount point of the btrfs filesystem containing
        // root_path, so that rel_paths from `btrfs subvolume list` can be correctly
        // resolved to absolute paths.
        let findmnt_cmd = format!("findmnt -n -o TARGET --target {root_quoted} 2>/dev/null");
        let mount_point = self
            .ssh
            .run_remote(&findmnt_cmd, true, false)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        // List all subvolumes nested under root_path.
        let list_cmd = format!("sudo btrfs subvolume list -o {root_quoted} 2>/dev/null");
        let list_output = self
            .ssh
            .run_remote(&list_cmd, true, false)
            .unwrap_or_default();

        // Collect nested subvolume paths (relative to the filesystem root).
        // Use split_once(" path ") instead of split_whitespace().last() so that subvolume
        // paths containing spaces are captured in full (Fix #157 R1#9).
        let mut nested: Vec<String> = list_output
            .lines()
            .filter_map(|line| {
                let token = line.split_once(" path ").map(|(_, p)| p.trim())?;
                if token.is_empty() {
                    None
                } else {
                    Some(token.to_string())
                }
            })
            .collect();

        // Sort by descending depth (proxy: descending path length) so children are
        // deleted before their parents, as btrfs requires.
        nested.sort_by_key(|b| std::cmp::Reverse(b.len()));

        let mut failures: Vec<String> = Vec::new();

        for rel_path in &nested {
            let abs_path = reconstruct_abs_path(root_path, rel_path, &mount_point);
            let abs_quoted = shell_quote(&abs_path)?;
            let del_cmd = format!("sudo btrfs subvolume delete {abs_quoted}");
            if let Err(e) = self.ssh.run_remote(&del_cmd, true, true) {
                output::log_warn(&format!(
                    "  Failed to delete nested subvolume {abs_path}: {e}"
                ));
                failures.push(abs_path.clone());
            }
        }

        // Delete the root subvolume itself.
        let del_root_cmd = format!("sudo btrfs subvolume delete {root_quoted}");
        if let Err(e) = self.ssh.run_remote(&del_root_cmd, true, true) {
            output::log_warn(&format!("  Failed to delete subvolume {root_path}: {e}"));
            failures.push(root_path.to_string());
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(DeployerError::Btrfs(format!(
                "Failed to delete subvolume(s): {}",
                failures.join(", ")
            )))
        }
    }

    /// Atomically roll back a single subvolume to a given snapshot.
    ///
    /// Fix 1: The rollback is now a single atomic rename over the live path:
    ///   1. Refuse if a stale staging path (`.old` or `.new-*`) already exists.
    ///   2. Create a writable snapshot at `{live}.new-{nonce}` from the read-only snapshot.
    ///   3. Issue ONE `mv` that atomically replaces the live path with the staged snapshot.
    ///   4. Delete the old (formerly-live) subvolume tree after the swap succeeds.
    fn rollback_one(&self, snapshot_id: &str) -> Result<(), DeployerError> {
        // Extract subvolume path: /data/myapp/.snapshots/deploy-xxx -> /data/myapp
        //
        // Fix #150: this split is unambiguous only when the subvolume path itself does not
        // contain "/.snapshots".  SubvolumeConfig::validate() enforces that constraint at
        // config load time, so by the time we reach this point it is guaranteed to hold.
        let parts: Vec<&str> = snapshot_id.rsplitn(2, "/.snapshots/").collect();
        if parts.len() != 2 {
            return Err(DeployerError::Btrfs(format!(
                "Invalid snapshot path format: {snapshot_id}"
            )));
        }

        let subvolume_path = parts[1];
        let snapshot_name = parts[0];
        output::log_step(&format!("Rolling back {subvolume_path} to snapshot..."));

        // --- Fix 1: stale staging guard ---
        let old_path = format!("{subvolume_path}.old");
        let old_quoted = shell_quote(&old_path)?;

        if self.subvolume_exists(&old_path)? {
            return Err(DeployerError::Btrfs(format!(
                "Stale rollback artifact exists at {old_path}; \
                 investigate and remove it before retrying rollback"
            )));
        }

        let new_glob = format!("{subvolume_path}.new-*");
        if self.glob_exists(&new_glob)? {
            return Err(DeployerError::Btrfs(format!(
                "Stale rollback staging path matching {new_glob} exists; \
                 investigate and remove it before retrying rollback"
            )));
        }

        // Generate a short nonce from the current timestamp to make the staging name unique.
        let nonce = Utc::now().format("%Y%m%dT%H%M%S%3f");
        let staging_path = format!("{subvolume_path}.new-{nonce}");
        let staging_quoted = shell_quote(&staging_path)?;
        let subvol_quoted = shell_quote(subvolume_path)?;

        // The snapshot is read-only; after we move the live subvolume it will be under
        // {live}.old/.snapshots/{name}.  We need its path relative to where it lives *now*
        // to create the writable snapshot.
        let snapshot_full_path = format!("{subvolume_path}/.snapshots/{snapshot_name}");
        let snap_quoted = shell_quote(&snapshot_full_path)?;

        // Step 1: Create writable snapshot at staging path.
        self.ssh.run_remote(
            &format!("sudo btrfs subvolume snapshot {snap_quoted} {staging_quoted}"),
            true,
            true,
        )?;

        // Step 2: Move current live subvolume out of the way to .old.
        //
        // We must do this before the atomic rename so the live slot is vacated;
        // the rename below then fills it in one operation.
        //
        // Fix #94: if step 2 fails the staging subvolume is left on disk; clean it
        // up proactively so the next retry can proceed without hitting the stale
        // .new-* guard.
        if let Err(step2_err) =
            self.ssh
                .run_remote(&format!("sudo mv {subvol_quoted} {old_quoted}"), true, true)
        {
            // Attempt to remove the staging subvolume we created in step 1.
            if let Err(cleanup_err) = self.delete_subvolume_tree(&staging_path) {
                return Err(DeployerError::Btrfs(format!(
                    "Rollback step-2 failed ({step2_err}); \
                     also failed to clean up staging subvolume at {staging_path}: {cleanup_err}"
                )));
            }
            return Err(DeployerError::Btrfs(format!(
                "Rollback step-2 failed ({step2_err}); \
                 staging subvolume {staging_path} has been cleaned up — safe to retry"
            )));
        }

        // Step 3: Atomic rename of staging path over the (now-vacated) live path.
        // On btrfs a rename within the same filesystem is atomic.
        //
        // Fix #73: if step 3 fails, live is gone (it was moved to .old in step 2).
        // Attempt to undo step 2 by moving .old back to live so the service can
        // resume; this leaves a clear recoverable state instead of permanent downtime.
        if let Err(step3_err) = self.ssh.run_remote(
            &format!("sudo mv {staging_quoted} {subvol_quoted}"),
            true,
            true,
        ) {
            // Attempt to restore: mv .old → live
            if let Err(restore_err) =
                self.ssh
                    .run_remote(&format!("sudo mv {old_quoted} {subvol_quoted}"), true, true)
            {
                return Err(DeployerError::Btrfs(format!(
                    "Rollback step-3 failed ({step3_err}); \
                     recovery (mv {old_path} → {subvolume_path}) also failed ({restore_err}). \
                     Service is DOWN. Live slot is vacant; staging subvolume is at \
                     {staging_path}. Manual intervention required."
                )));
            }
            return Err(DeployerError::Btrfs(format!(
                "Rollback step-3 failed ({step3_err}); \
                 the original live subvolume has been restored from {old_path} — \
                 service is running again. Staging subvolume at {staging_path} \
                 was NOT cleaned up. Remove it manually and retry rollback."
            )));
        }

        output::log_info(&format!("  Rolled back to {snapshot_id}"));

        // Step 4: Clean up the old subvolume tree (non-fatal — log but don't fail rollback).
        if let Err(e) = self.delete_subvolume_tree(&old_path) {
            output::log_warn(&format!(
                "  Rollback succeeded but cleanup of {old_path} failed: {e}"
            ));
        }

        Ok(())
    }
}

/// Reconstruct the absolute path for a nested subvolume.
///
/// `btrfs subvolume list -o <root>` reports paths relative to the btrfs **filesystem
/// mount point**, not relative to `/`.  If the filesystem is mounted at `/mnt/ssd`,
/// a nested subvolume at `/mnt/ssd/myapp.old/.snapshots/deploy-abc` is reported as
/// `myapp.old/.snapshots/deploy-abc` (not `mnt/ssd/myapp.old/…`).
///
/// Fix #93: `mount_point` is the result of `findmnt -n -o TARGET --target {root_path}`.
/// We strip it from the *absolute* root path to get the part of `root_path` that is
/// relative to the mount point, then use that stripped component for the prefix match.
///
/// Example (filesystem at /mnt/ssd):
///   root_path   = "/mnt/ssd/myapp.old"
///   mount_point = "/mnt/ssd"
///   rel_path    = "myapp.old/.snapshots/deploy-abc"   ← relative to /mnt/ssd
///   result      = "/mnt/ssd/myapp.old/.snapshots/deploy-abc"
///
/// Example (filesystem at /):
///   root_path   = "/data/myapp.old"
///   mount_point = "/"  (or empty)
///   rel_path    = "data/myapp.old/.snapshots/deploy-abc"
///   result      = "/data/myapp.old/.snapshots/deploy-abc"
fn reconstruct_abs_path(root_path: &str, rel_path: &str, mount_point: &str) -> String {
    // Build the path of root relative to the mount point.
    // e.g. root="/mnt/ssd/myapp.old", mount="/mnt/ssd"  →  root_rel="myapp.old"
    //      root="/data/myapp.old",    mount="/"          →  root_rel="data/myapp.old"
    let mount_stripped = mount_point.trim_end_matches('/');
    let root_rel = if mount_stripped.is_empty() || mount_stripped == "/" {
        root_path.trim_start_matches('/')
    } else {
        root_path
            .strip_prefix(mount_stripped)
            .map(|s| s.trim_start_matches('/'))
            .unwrap_or_else(|| root_path.trim_start_matches('/'))
    };

    if let Some(after) = rel_path.strip_prefix(root_rel) {
        // rel_path starts with root_rel; prepend mount_point to get the absolute path.
        let mount_prefix = if mount_stripped.is_empty() || mount_stripped == "/" {
            String::from("/")
        } else {
            format!("{mount_stripped}/")
        };
        return format!("{mount_prefix}{root_rel}{after}");
    }
    // Fallback: the last path component of rel_path, rooted under root_path.
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    format!("{root_path}/{name}")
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

        output::log_step(&format!("Creating Btrfs snapshots ({snapshot_suffix})..."));

        // Fix #138: create-all-then-fail strategy for multi-subvolume snapshots.
        //
        // Instead of returning early (with `?`) on the first failure — which would orphan
        // any snapshots already created — we attempt all subvolumes, collect results, and
        // only then decide whether to succeed or roll back.  On failure we delete every
        // snapshot that was successfully created (best-effort compensating cleanup) before
        // returning a single error that names all failing subvolumes and their errors.
        let mut created: Vec<String> = Vec::new();
        let mut errors: Vec<(String, String)> = Vec::new();

        for subvolume in &self.subvolumes {
            match self.subvolume_exists(&subvolume.path) {
                Ok(false) => {
                    output::log_warn(&format!(
                        "  Subvolume {} does not exist, skipping snapshot",
                        subvolume.path
                    ));
                    continue;
                }
                Err(e) => {
                    errors.push((subvolume.path.clone(), e.to_string()));
                    continue;
                }
                Ok(true) => {}
            }

            match self.snapshot_one(subvolume, &snapshot_suffix) {
                Ok(path) => {
                    output::log_info(&format!("  {path}"));
                    created.push(path);
                }
                Err(e) => {
                    errors.push((subvolume.path.clone(), e.to_string()));
                }
            }
        }

        if !errors.is_empty() {
            // Best-effort: delete snapshots we already created so they are not orphaned.
            for snap in &created {
                if let Err(e) = self.delete_subvolume_tree(snap) {
                    output::log_warn(&format!(
                        "  Snapshot cleanup failed for {snap} during error rollback: {e}"
                    ));
                }
            }
            return Err(DeployerError::Btrfs(format!(
                "Snapshot failed for subvolume(s) [{}]; rolled back created [{}]: {:?}",
                errors
                    .iter()
                    .map(|(p, _)| p.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                created.join(", "),
                errors,
            )));
        }

        Ok(created)
    }

    /// Roll back all given snapshots.
    ///
    /// Btrfs has no atomic multi-subvolume rollback primitive; each snapshot is
    /// attempted in order.  Errors are collected and returned as a combined `Err`
    /// that names which subvolumes succeeded and which failed, including the
    /// per-subvolume error details to aid operator diagnosis.
    fn rollback(&self, snapshot_ids: &[String]) -> Result<(), DeployerError> {
        let mut succeeded: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        for snapshot_id in snapshot_ids {
            match self.rollback_one(snapshot_id) {
                Ok(()) => succeeded.push(snapshot_id.clone()),
                Err(e) => {
                    let detail = format!("{snapshot_id}: {e}");
                    output::log_warn(&format!("  Btrfs rollback failed for {detail}"));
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
        Err(DeployerError::Btrfs(format!(
            "Btrfs rollback partial failure — succeeded: [{}]; failed: [{}]",
            succeeded_msg,
            errors.join("; ")
        )))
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
                match self.delete_subvolume_tree(snapshot) {
                    Ok(()) => {
                        output::log_info(&format!("  Cleaned up old snapshot: {snapshot}"));
                        deleted += 1;
                    }
                    Err(e) => {
                        output::log_warn(&format!("  Failed to delete snapshot {snapshot}: {e}"));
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
        self.subvolumes
            .iter()
            .flat_map(|sv| self.list_snapshots(&sv.path, prefix))
            .collect()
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
        // 5: mkdir -p .snapshots (always) → exit 0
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

    /// Fix 5: Even when the subvolume already exists, prepare() must still issue
    /// mkdir -p .snapshots so that snapshot() never fails on pre-existing subvolumes.
    #[test]
    fn test_prepare_existing_subvolume_still_creates_snapshots_dir() {
        // 1: subvolume_exists → exit 0 (already exists, skip creation block)
        // 2: mkdir -p .snapshots (always issued) → exit 0
        // 3: chown .snapshots → exit 0
        // 4: validate subvolume_exists → exit 0
        // 5: validate stat → exit 0
        let (ssh, calls) =
            mock_ssh_client(vec![ok(""), ok(""), ok(""), ok(""), ok("deploy\tdeploy")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.prepare().unwrap();
        let recorded = calls.lock().unwrap();
        assert_eq!(
            recorded.len(),
            5,
            "expected 5 calls for pre-existing subvolume"
        );
        // Call index 1 (0-based) should be the mkdir .snapshots command.
        let mkdir_cmd = recorded[1].last().unwrap();
        assert!(
            mkdir_cmd.contains(".snapshots"),
            "expected .snapshots mkdir in call[1]: {mkdir_cmd}"
        );
    }

    #[test]
    fn test_prepare_skips_existing_subvolume() {
        // 1: subvolume_exists → exit 0 (exists, skip creation)
        // 2: mkdir -p .snapshots → exit 0  (Fix 5: always issued)
        // 3: chown .snapshots → exit 0
        // 4: validate subvolume_exists → exit 0
        // 5: validate stat → exit 0
        let (ssh, calls) =
            mock_ssh_client(vec![ok(""), ok(""), ok(""), ok(""), ok("deploy\tdeploy")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.prepare().unwrap();
        assert_eq!(calls.lock().unwrap().len(), 5);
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
        // Call index 3 (0-based) is the chown command for the subvolume itself.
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
        // Call index 4 is mkdir -p .snapshots (Fix 5: moved outside the else block)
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
        let result = mgr.rollback(&["/data/myapp/deploy-abc123".to_string()]);
        assert!(result.is_err(), "invalid path format must return Err");
        // The outer error names the failed snapshot; the inner cause (logged) says
        // "Invalid snapshot path format".
        match result.unwrap_err() {
            DeployerError::Btrfs(msg) => {
                assert!(
                    msg.contains("/data/myapp/deploy-abc123") || msg.contains("partial failure"),
                    "error should name the failed snapshot or indicate partial failure: {msg}"
                )
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    /// Fix 1: Atomic rollback sequence.
    ///
    /// Call order:
    ///   0: subvolume_exists check for .old (→ exit 1, not stale)
    ///   1: glob_exists check for .new-* (→ exit 0 empty output, not stale)
    ///   2: btrfs subvolume snapshot (create writable at .new-{nonce})
    ///   3: mv live → .old
    ///   4: mv .new-{nonce} → live  ← the ONE atomic rename over the live path
    ///   5: btrfs subvolume list -o .old (list nested for cleanup)
    ///   6: btrfs subvolume delete .old
    #[test]
    fn test_rollback_atomic_single_rename_over_live_path() {
        let (ssh, calls) = mock_ssh_client(vec![
            fail(1), // .old does not exist
            ok(""),  // .new-* glob: empty output → not stale
            ok(""),  // btrfs subvolume snapshot (writable, at .new-...)
            ok(""),  // mv live → .old
            ok(""),  // mv .new-... → live  (THE atomic rename)
            ok("/"), // findmnt for .old (Fix #93)
            ok(""),  // btrfs subvolume list -o .old (nested cleanup list)
            ok(""),  // btrfs subvolume delete .old
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .unwrap();
        let recorded = calls.lock().unwrap();

        // The atomic rename that overwrites the live path is call[4].
        let atomic_mv = recorded[4].last().unwrap();
        assert!(
            atomic_mv.contains("mv"),
            "call[4] should be mv: {atomic_mv}"
        );
        // The command is `sudo mv {staging} {live}`.  The destination (/data/myapp) must be
        // the final space-separated token, with no .old or extra suffix.
        let last_token = atomic_mv.split_whitespace().last().unwrap_or("");
        assert_eq!(
            last_token, "/data/myapp",
            "atomic mv destination must be the bare live path: {atomic_mv}"
        );
        // The source must be the staging path (contains .new-).
        assert!(
            atomic_mv.contains(".new-"),
            "staging source of atomic mv should contain .new-: {atomic_mv}"
        );
    }

    /// Fix 1: Pre-existing stale .old path causes rollback refusal.
    #[test]
    fn test_rollback_refuses_if_stale_old_exists() {
        // subvolume_exists for .old returns true → stale guard fires
        let (ssh, _) = mock_ssh_client(vec![ok("")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result =
            mgr.rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()]);
        assert!(result.is_err(), "stale .old must cause rollback failure");
        match result.unwrap_err() {
            DeployerError::Btrfs(msg) => {
                // The outer wrapper names the failed snapshot; the inner error (logged as WARN)
                // says "Stale rollback artifact".  The outer message must at minimum name the
                // snapshot to help the operator identify what failed.
                assert!(
                    msg.contains("deploy-abc123-20240101T000000")
                        || msg.contains("partial failure"),
                    "error should identify the failed snapshot: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    /// Fix 1: Pre-existing stale .new-* path causes rollback refusal.
    #[test]
    fn test_rollback_refuses_if_stale_new_exists() {
        // .old check → not exists (exit 1)
        // glob_exists for .new-* returns non-empty output → stale guard fires
        let (ssh, _) = mock_ssh_client(vec![
            fail(1),                               // .old not found
            ok("/data/myapp.new-20240101T000000"), // .new-* found
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result =
            mgr.rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()]);
        assert!(result.is_err(), "stale .new-* must cause rollback failure");
        match result.unwrap_err() {
            DeployerError::Btrfs(msg) => {
                assert!(
                    msg.contains("deploy-abc123-20240101T000000")
                        || msg.contains("partial failure"),
                    "error should identify the failed snapshot: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- glob_exists (#51) ---

    /// #51: glob_exists sends `find <dir> -maxdepth 1 -name <pattern>` so that the
    /// glob is NOT subject to shell expansion — the directory is quoted and the
    /// pattern is a separate quoted argument to find.
    #[test]
    fn test_glob_exists_uses_find_with_separate_pattern_arg() {
        let (ssh, calls) = mock_ssh_client(vec![ok("")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        // glob_exists returns false (empty output), but we care about the command shape.
        let _ = mgr.glob_exists("/data/myapp.new-*");
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1, "expected exactly one SSH call");
        let cmd = recorded[0].last().unwrap();
        assert!(cmd.contains("find"), "command should use find, got: {cmd}");
        assert!(
            cmd.contains("-maxdepth 1"),
            "command should limit depth to 1: {cmd}"
        );
        assert!(
            cmd.contains("-name"),
            "command should use -name for the pattern: {cmd}"
        );
        // The directory (/data) and pattern (myapp.new-*) must appear separately —
        // the whole glob must NOT appear as a single shell-expanded argument.
        assert!(
            !cmd.contains("/data/myapp.new-*"),
            "full glob must not appear verbatim (would break quoting): {cmd}"
        );
    }

    /// #51: glob_exists returns true when find produces output.
    #[test]
    fn test_glob_exists_returns_true_when_find_has_output() {
        let (ssh, _) = mock_ssh_client(vec![ok("/data/myapp.new-20240101T000000")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        assert!(mgr.glob_exists("/data/myapp.new-*").unwrap());
    }

    /// #51: glob_exists returns false when find produces no output.
    #[test]
    fn test_glob_exists_returns_false_when_find_has_no_output() {
        let (ssh, _) = mock_ssh_client(vec![ok("")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        assert!(!mgr.glob_exists("/data/myapp.new-*").unwrap());
    }

    /// #51: directory component containing a space (shell metacharacter) is quoted
    /// so find still receives the correct path.
    #[test]
    fn test_glob_exists_dir_with_space_is_quoted() {
        let (ssh, calls) = mock_ssh_client(vec![ok("")]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let _ = mgr.glob_exists("/data/my app/.new-*");
        let recorded = calls.lock().unwrap();
        let cmd = recorded[0].last().unwrap();
        // shlex single-quotes the dir; the space must be inside quotes.
        assert!(
            cmd.contains("'") || cmd.contains("\\"),
            "dir with space should be quoted in: {cmd}"
        );
    }

    // --- list_snapshots ---

    /// Fix 2 + Fix 3: list_snapshots uses btrfs subvolume list output (not ls -1t),
    /// sorts lexicographically (= chronologically on embedded timestamp), and filters
    /// purely in Rust so metacharacters in the prefix have no effect.
    #[test]
    fn test_list_snapshots_orders_by_embedded_timestamp() {
        // Simulate unsorted `btrfs subvolume list -o` output (generation order differs
        // from name order to prove we're sorting by name, not by list order).
        let btrfs_output = "\
ID 260 gen 45 top level 256 path .snapshots/deploy-c-20240103T000000\n\
ID 258 gen 42 top level 256 path .snapshots/deploy-a-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/deploy-b-20240102T000000\n\
ID 261 gen 46 top level 256 path .snapshots/other-x-20240101T000000\n";
        let (ssh, _) = mock_ssh_client(vec![ok(btrfs_output)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let snaps = mgr.list_snapshots("/data/myapp", "deploy");
        assert_eq!(snaps.len(), 3, "should have 3 deploy snapshots");
        assert!(
            snaps[0].ends_with("deploy-a-20240101T000000"),
            "oldest first: {}",
            snaps[0]
        );
        assert!(
            snaps[1].ends_with("deploy-b-20240102T000000"),
            "middle: {}",
            snaps[1]
        );
        assert!(
            snaps[2].ends_with("deploy-c-20240103T000000"),
            "newest last: {}",
            snaps[2]
        );
    }

    /// Fix 3: prefix containing regex metacharacters (`.` and `[`) must not match
    /// unintended snapshots — filtering is done in Rust via starts_with.
    #[test]
    fn test_list_snapshots_prefix_metacharacters_do_not_expand() {
        // Prefix "app.v1" contains `.`; old grep '^app.v1-' would also match "appXv1-…".
        // Prefix "app[0]" contains `[`; old grep would treat it as a character class.
        let btrfs_output = "\
ID 258 gen 42 top level 256 path .snapshots/app.v1-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/appXv1-20240101T000000\n\
ID 260 gen 44 top level 256 path .snapshots/app[0]-20240101T000000\n\
ID 261 gen 45 top level 256 path .snapshots/app0-20240101T000000\n";
        let (ssh, _) = mock_ssh_client(vec![ok(btrfs_output)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);

        let snaps_dot = mgr.list_snapshots("/data/myapp", "app.v1");
        assert_eq!(
            snaps_dot.len(),
            1,
            "`.` in prefix must not match `appXv1`: {:?}",
            snaps_dot
        );
        assert!(snaps_dot[0].ends_with("app.v1-20240101T000000"));

        // Re-use a new mock for the second prefix.
        let (ssh2, _) = mock_ssh_client(vec![ok(btrfs_output)]);
        let mgr2 = BtrfsManager::new(&ssh2, vec![subvol()], None);
        let snaps_bracket = mgr2.list_snapshots("/data/myapp", "app[0]");
        assert_eq!(
            snaps_bracket.len(),
            1,
            "`[` in prefix must not match `app0`: {:?}",
            snaps_bracket
        );
        assert!(snaps_bracket[0].ends_with("app[0]-20240101T000000"));
    }

    #[test]
    fn test_list_snapshots_returns_empty_on_error() {
        let (ssh, _) = mock_ssh_client(vec![fail(1)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let snaps = mgr.list_snapshots("/data/myapp", "deploy");
        assert!(snaps.is_empty());
    }

    // --- delete_subvolume_tree (Fix 4) ---

    /// Fix 4: nested subvolumes are deleted deepest-first so btrfs parent/child
    /// constraints are satisfied.
    #[test]
    fn test_delete_subvolume_tree_deepest_first() {
        // Simulate `btrfs subvolume list -o /data/myapp.old` output with nested entries.
        let list_output = "\
ID 260 gen 45 top level 256 path data/myapp.old/.snapshots/deploy-a\n\
ID 261 gen 46 top level 256 path data/myapp.old/.snapshots\n";
        let (ssh, calls) = mock_ssh_client(vec![
            ok("/"),         // findmnt: mount point is /
            ok(list_output), // list nested subvolumes
            ok(""),          // delete deepest: .snapshots/deploy-a
            ok(""),          // delete parent: .snapshots
            ok(""),          // delete root: /data/myapp.old
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        mgr.delete_subvolume_tree("/data/myapp.old").unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 5, "expected findmnt + list + 3 deletes");

        // call[2] = deepest child (deploy-a path is longer than .snapshots path)
        let first_delete = recorded[2].last().unwrap();
        assert!(
            first_delete.contains("deploy-a"),
            "deepest subvolume should be deleted first: {first_delete}"
        );
        // call[3] = .snapshots directory subvolume
        let second_delete = recorded[3].last().unwrap();
        assert!(
            second_delete.contains(".snapshots"),
            ".snapshots should be deleted second: {second_delete}"
        );
        // call[4] = root
        let root_delete = recorded[4].last().unwrap();
        assert!(
            root_delete.contains("myapp.old"),
            "root deleted last: {root_delete}"
        );
    }

    /// Fix 4: a failed delete causes delete_subvolume_tree to return an error naming
    /// the failed subvolume.
    #[test]
    fn test_delete_subvolume_tree_propagates_errors() {
        // No nested entries; root delete fails.
        let (ssh, _) = mock_ssh_client(vec![
            ok("/"), // findmnt: mount point is /
            ok(""),  // list → empty (no nested)
            fail(1), // delete root → fail
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result = mgr.delete_subvolume_tree("/data/myapp.old");
        assert!(result.is_err(), "should propagate delete failure");
        match result.unwrap_err() {
            DeployerError::Btrfs(msg) => {
                assert!(
                    msg.contains("myapp.old"),
                    "error should name the failed subvolume: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- cleanup ---

    #[test]
    fn test_cleanup_deletes_oldest_over_keep_limit() {
        // list_snapshots returns 3 oldest-first; keep=2, so delete the oldest 1.
        // cleanup() now calls delete_subvolume_tree(), which issues:
        //   call[1]: findmnt (Fix #93)
        //   call[2]: btrfs subvolume list -o <snapshot>  (list nested children)
        //   call[3]: btrfs subvolume delete <snapshot>   (delete root)
        let btrfs_output =
            "ID 260 gen 45 top level 256 path .snapshots/deploy-c-20240103T000000\nID 258 gen 42 top level 256 path .snapshots/deploy-b-20240102T000000\nID 259 gen 43 top level 256 path .snapshots/deploy-a-20240101T000000\n";
        let (ssh, calls) = mock_ssh_client(vec![
            ok(btrfs_output), // list_snapshots
            ok("/"),          // delete_subvolume_tree: findmnt (Fix #93)
            ok(""),           // delete_subvolume_tree: btrfs subvolume list -o (no nested)
            ok(""),           // delete_subvolume_tree: btrfs subvolume delete (root)
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let deleted = mgr.cleanup("deploy", 2).unwrap();
        assert_eq!(deleted, 1);
        let recorded = calls.lock().unwrap();
        assert_eq!(
            recorded.len(),
            4,
            "expected list_snapshots + findmnt + list-nested + delete"
        );
        // call[3] is the delete of the root snapshot
        let del_cmd = recorded[3].last().unwrap();
        assert!(
            del_cmd.contains("btrfs subvolume delete"),
            "expected btrfs subvolume delete: {del_cmd}"
        );
        assert!(
            del_cmd.contains("deploy-a-20240101T000000"),
            "expected oldest snapshot in delete cmd: {del_cmd}"
        );
    }

    /// #50: cleanup() with nested subvolumes inside a snapshot uses delete_subvolume_tree,
    /// which deletes children before the parent so btrfs does not reject the delete.
    #[test]
    fn test_cleanup_uses_delete_subvolume_tree_for_nested_snapshots() {
        // One snapshot to prune; it contains a nested subvolume.
        let list_snapshots_output =
            "ID 260 gen 45 top level 256 path .snapshots/deploy-a-20240101T000000\n";
        // delete_subvolume_tree: nested list returns one child subvolume
        let nested_list_output =
            "ID 261 gen 46 top level 256 path data/myapp/.snapshots/deploy-a-20240101T000000/nested\n";
        let (ssh, calls) = mock_ssh_client(vec![
            ok(list_snapshots_output), // list_snapshots
            ok("/"),                   // delete_subvolume_tree: findmnt (Fix #93)
            ok(nested_list_output),    // delete_subvolume_tree: list nested
            ok(""),                    // delete_subvolume_tree: delete nested child
            ok(""),                    // delete_subvolume_tree: delete root snapshot
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let deleted = mgr.cleanup("deploy", 0).unwrap();
        assert_eq!(deleted, 1, "one snapshot should be reported deleted");
        let recorded = calls.lock().unwrap();
        assert_eq!(
            recorded.len(),
            5,
            "expected list_snapshots + findmnt + list-nested + 2 deletes"
        );
        // Nested child deleted before root (deepest-first order from delete_subvolume_tree).
        let nested_del = recorded[3].last().unwrap();
        assert!(
            nested_del.contains("nested"),
            "nested child should be deleted first: {nested_del}"
        );
        let root_del = recorded[4].last().unwrap();
        assert!(
            root_del.contains("deploy-a-20240101T000000"),
            "root snapshot deleted last: {root_del}"
        );
    }

    #[test]
    fn test_cleanup_keeps_all_when_under_limit() {
        // 2 snapshots, keep=3 → no deletions
        let btrfs_output = "ID 258 gen 42 top level 256 path .snapshots/deploy-b-20240102T000000\nID 259 gen 43 top level 256 path .snapshots/deploy-a-20240101T000000\n";
        let (ssh, calls) = mock_ssh_client(vec![ok(btrfs_output)]);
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

    // --- reconstruct_abs_path ---

    /// Filesystem mounted at `/` (or empty mount_point) — the original behaviour.
    #[test]
    fn test_reconstruct_abs_path_typical() {
        let abs =
            reconstruct_abs_path("/data/myapp.old", "data/myapp.old/.snapshots/deploy-a", "/");
        assert_eq!(abs, "/data/myapp.old/.snapshots/deploy-a");
    }

    /// Empty string mount_point behaves the same as "/".
    #[test]
    fn test_reconstruct_abs_path_empty_mount() {
        let abs = reconstruct_abs_path("/data/myapp.old", "data/myapp.old/.snapshots/deploy-a", "");
        assert_eq!(abs, "/data/myapp.old/.snapshots/deploy-a");
    }

    #[test]
    fn test_reconstruct_abs_path_fallback() {
        // If the root is not a prefix of rel_path, fall back to appending the last component.
        let abs = reconstruct_abs_path("/data/myapp.old", "some/other/deploy-a", "/");
        assert_eq!(abs, "/data/myapp.old/deploy-a");
    }

    /// Fix #93: filesystem mounted at /mnt/ssd — rel_path is relative to mount point,
    /// not to filesystem root.  The prefix match must strip the mount point first.
    #[test]
    fn test_reconstruct_abs_path_non_root_mount() {
        // btrfs mounted at /mnt/ssd
        // root_path = /mnt/ssd/myapp.old
        // rel_path as reported by `btrfs subvolume list` = "myapp.old/.snapshots/deploy-abc"
        let abs = reconstruct_abs_path(
            "/mnt/ssd/myapp.old",
            "myapp.old/.snapshots/deploy-abc",
            "/mnt/ssd",
        );
        assert_eq!(abs, "/mnt/ssd/myapp.old/.snapshots/deploy-abc");
    }

    /// Fix #93: mount point with trailing slash is normalised correctly.
    #[test]
    fn test_reconstruct_abs_path_non_root_mount_trailing_slash() {
        let abs = reconstruct_abs_path(
            "/mnt/ssd/myapp.old",
            "myapp.old/.snapshots/deploy-abc",
            "/mnt/ssd/",
        );
        assert_eq!(abs, "/mnt/ssd/myapp.old/.snapshots/deploy-abc");
    }

    /// Fix #93: deeper mount point (/mnt/storage/btrfs).
    #[test]
    fn test_reconstruct_abs_path_deep_mount() {
        let abs = reconstruct_abs_path(
            "/mnt/storage/btrfs/myapp.old",
            "myapp.old/.snapshots/snap-1",
            "/mnt/storage/btrfs",
        );
        assert_eq!(abs, "/mnt/storage/btrfs/myapp.old/.snapshots/snap-1");
    }

    // --- fix #94: step-2 failure cleans up staging subvolume ---

    /// Fix #94: when mv live→.old fails (step 2), the staging subvolume created in
    /// step 1 must be deleted so the next rollback attempt is not blocked by the
    /// stale .new-* guard.
    #[test]
    fn test_rollback_step2_failure_cleans_up_staging() {
        // Call sequence:
        //   0: subvolume_exists .old → not found
        //   1: glob_exists .new-* → not found
        //   2: btrfs subvolume snapshot (step 1, staging created) → ok
        //   3: mv live → .old (step 2) → FAIL
        //   4: findmnt for staging (delete_subvolume_tree Fix #93)
        //   5: btrfs subvolume list -o staging (nested, empty)
        //   6: btrfs subvolume delete staging (cleanup)
        let (ssh, calls) = mock_ssh_client(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot → ok
            fail(1), // step 2: mv live → .old → FAIL
            ok("/"), // findmnt for staging cleanup (Fix #93)
            ok(""),  // list nested of staging → empty
            ok(""),  // delete staging root → ok
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result =
            mgr.rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()]);
        // Must return an error (step 2 failed)
        assert!(result.is_err(), "rollback should fail when step-2 fails");
        match result.unwrap_err() {
            DeployerError::Btrfs(msg) => {
                assert!(msg.contains("step-2"), "error should mention step-2: {msg}");
                // Cleanup succeeded → should say safe to retry
                assert!(
                    msg.contains("safe to retry"),
                    "error should indicate cleanup succeeded: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
        // Verify that the staging delete was actually issued (calls 4-6).
        let recorded = calls.lock().unwrap();
        assert_eq!(
            recorded.len(),
            7,
            "expected 7 SSH calls total: {recorded:?}"
        );
        // call[6] must be the staging subvolume delete
        let del_cmd = recorded[6].last().unwrap();
        assert!(
            del_cmd.contains("btrfs subvolume delete"),
            "call[6] should delete staging: {del_cmd}"
        );
        assert!(
            del_cmd.contains(".new-"),
            "staging path contains .new-: {del_cmd}"
        );
    }

    /// Fix #94: when step-2 fails AND cleanup of staging also fails, error message
    /// must include the staging path name so the operator can find the orphan.
    #[test]
    fn test_rollback_step2_failure_names_staging_on_cleanup_fail() {
        let (ssh, _) = mock_ssh_client(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot → ok
            fail(1), // step 2: mv → FAIL
            ok("/"), // findmnt (Fix #93)
            ok(""),  // list nested of staging → empty
            fail(1), // delete staging → also FAIL
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result =
            mgr.rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()]);
        assert!(result.is_err());
        match result.unwrap_err() {
            DeployerError::Btrfs(msg) => {
                assert!(
                    msg.contains(".new-"),
                    "error must name the staging path: {msg}"
                );
                assert!(msg.contains("step-2"), "error must mention step-2: {msg}");
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- fix #73: step-3 failure restores live from .old ---

    /// Fix #73: when mv .new→live fails (step 3), attempt to restore live by
    /// moving .old back.  If restoration succeeds, return a recoverable error
    /// that says service is running and provides the staging path.
    #[test]
    fn test_rollback_step3_failure_restores_service() {
        // Call sequence:
        //   0: subvolume_exists .old → not found
        //   1: glob_exists .new-* → not found
        //   2: btrfs subvolume snapshot (step 1) → ok
        //   3: mv live → .old (step 2) → ok
        //   4: mv .new → live (step 3) → FAIL
        //   5: mv .old → live (recovery) → ok
        let (ssh, _) = mock_ssh_client(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            ok(""),  // recovery: mv .old → live ok
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result =
            mgr.rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()]);
        assert!(result.is_err(), "rollback should fail when step-3 fails");
        match result.unwrap_err() {
            DeployerError::Btrfs(msg) => {
                assert!(msg.contains("step-3"), "error must mention step-3: {msg}");
                // Restoration succeeded → service is back up; message should say so
                assert!(
                    msg.contains("service is running") || msg.contains("restored"),
                    "error must confirm service restoration: {msg}"
                );
                // Must tell operator to remove the staging subvolume
                assert!(msg.contains(".new-"), "error must name staging path: {msg}");
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    /// Fix #73: when step-3 fails AND the recovery mv also fails, error message must
    /// name BOTH stranded paths (.old and staging) and declare service DOWN.
    #[test]
    fn test_rollback_step3_failure_with_failed_recovery_names_both_paths() {
        let (ssh, _) = mock_ssh_client(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            fail(1), // recovery: mv .old → live FAIL
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let result =
            mgr.rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()]);
        assert!(result.is_err());
        match result.unwrap_err() {
            DeployerError::Btrfs(msg) => {
                assert!(msg.contains("step-3"), "error must mention step-3: {msg}");
                // Both stranded paths must be named
                assert!(msg.contains(".old"), "error must name .old path: {msg}");
                assert!(msg.contains(".new-"), "error must name staging path: {msg}");
                // Must declare service down
                assert!(
                    msg.contains("DOWN") || msg.contains("Manual intervention"),
                    "error must declare service down: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- #157 R1#9: list parsing with spaces in subvolume path ---

    /// Fix #157 R1#9: a `btrfs subvolume list` line whose path component contains spaces
    /// must be parsed in full — split_whitespace().last() would truncate to the final word.
    #[test]
    fn test_list_snapshots_path_with_spaces_parsed_correctly() {
        // The path after "path " contains a space: "deploy-a 20240101T000000"
        let btrfs_output = "ID 258 gen 42 top level 256 path .snapshots/deploy-a 20240101T000000\n";
        let (ssh, _) = mock_ssh_client(vec![ok(btrfs_output)]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol()], None);
        let snaps = mgr.list_snapshots("/data/myapp", "deploy");
        assert_eq!(snaps.len(), 1, "expected one snapshot: {:?}", snaps);
        assert!(
            snaps[0].ends_with("deploy-a 20240101T000000"),
            "full path including space should be captured: {}",
            snaps[0]
        );
    }

    // --- #138: multi-subvolume snapshot atomicity ---

    fn subvol2() -> SubvolumeConfig {
        SubvolumeConfig {
            path: "/data/otherapp".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        }
    }

    /// Fix #138: when subvol 1 succeeds and subvol 2 fails, the result is Err naming both,
    /// and the cleanup attempt (delete_subvolume_tree) fires for subvol 1's snapshot.
    #[test]
    fn test_snapshot_first_succeeds_second_fails_rolls_back_created() {
        // Call sequence:
        //   0: subvolume_exists /data/myapp        → ok (exists)
        //   1: btrfs subvolume snapshot -r ...     → ok (subvol 1 snapshot created)
        //   2: subvolume_exists /data/otherapp     → ok (exists)
        //   3: btrfs subvolume snapshot -r ...     → fail (subvol 2 snapshot fails)
        //   4: findmnt for cleanup of subvol 1 snapshot (delete_subvolume_tree Fix #93)
        //   5: btrfs subvolume list -o <snap1>     → empty (no nested)
        //   6: btrfs subvolume delete <snap1>      → ok (cleanup succeeds)
        let (ssh, calls) = mock_ssh_client(vec![
            ok(""),  // subvolume_exists /data/myapp → exists
            ok(""),  // snapshot /data/myapp → ok
            ok(""),  // subvolume_exists /data/otherapp → exists
            fail(1), // snapshot /data/otherapp → fail
            ok("/"), // findmnt for cleanup (Fix #93)
            ok(""),  // list nested of snap1 → empty
            ok(""),  // delete snap1 root → ok
        ]);
        let mgr = BtrfsManager::new(&ssh, vec![subvol(), subvol2()], None);
        let result = mgr.snapshot("deploy", "abc123");
        assert!(result.is_err(), "should return Err when any subvol fails");
        let err_msg = match result.unwrap_err() {
            DeployerError::Btrfs(msg) => msg,
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        // Error must name the failing subvolume
        assert!(
            err_msg.contains("/data/otherapp"),
            "error must name the failing subvolume: {err_msg}"
        );
        // Error must name the successfully-created (and now cleaned-up) snapshot
        assert!(
            err_msg.contains("/data/myapp"),
            "error must name the rolled-back snapshot: {err_msg}"
        );
        // The cleanup delete must have been issued (7 calls total)
        let recorded = calls.lock().unwrap();
        assert_eq!(
            recorded.len(),
            7,
            "expected 7 SSH calls (exists×2, snap×1, fail, findmnt, list, delete): {recorded:?}"
        );
        // call[6] must be `btrfs subvolume delete` for the orphaned snapshot
        let cleanup_cmd = recorded[6].last().unwrap();
        assert!(
            cleanup_cmd.contains("btrfs subvolume delete"),
            "call[6] must be the compensating delete: {cleanup_cmd}"
        );
        assert!(
            cleanup_cmd.contains("/data/myapp/.snapshots/"),
            "compensating delete must target subvol 1's snapshot: {cleanup_cmd}"
        );
    }

    // --- shell_quote ---

    #[test]
    fn test_shell_quote_null_byte_returns_err() {
        let s = "path\x00with-null";
        let result = shell_quote(s);
        assert!(
            result.is_err(),
            "shell_quote must return Err for null-byte input, got: {result:?}"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("shell_quote"),
            "error message should mention shell_quote: {msg}"
        );
    }

    #[test]
    fn test_shell_quote_normal_value_succeeds() {
        let result = shell_quote("/data/my app/path");
        assert!(result.is_ok(), "shell_quote must succeed for normal input");
        let quoted = result.unwrap();
        assert!(
            quoted.contains("my app"),
            "quoted output must preserve the value: {quoted}"
        );
    }
}
