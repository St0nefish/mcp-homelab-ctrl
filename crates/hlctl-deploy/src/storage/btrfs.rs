//! Btrfs snapshot backend — async port of `staging/homelab-deployer/src/storage/btrfs.rs`.
//!
//! THE ROLLBACK SEQUENCE IS PRESERVED BYTE-FOR-BYTE.  Do not reorder steps.
//! The atomic-swap logic in `rollback_one` is safety-critical; any reordering
//! can leave the service live path in a corrupt or absent state.
//!
//! Every `self.ssh.run_remote(…)` call is replaced by
//! `self.runner.run_remote(&self.host, &self.user, …).await`.
//! All logic, safety checks, command strings, and error text are preserved exactly.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use hlctl_core::error::SshError;
use hlctl_core::ssh::SshRunner;

use super::StorageManager;
use crate::config::{SnapshotRetentionConfig, SubvolumeConfig};
use crate::error::DeployError;
use crate::output;

/// Shell-quote `s` for safe inclusion in a shell command.
///
/// Returns `Err(DeployError::Btrfs)` if `s` contains a null byte or any other
/// value that `shlex` refuses to quote — instead of silently falling back to
/// the unquoted input (which could cause injection or misbehaviour).
fn shell_quote(s: &str) -> Result<String, DeployError> {
    shlex::try_quote(s)
        .map(|cow| cow.into_owned())
        .map_err(|e| DeployError::Btrfs(format!("shell_quote: cannot safely quote value: {e}")))
}

pub struct BtrfsManager {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    subvolumes: Vec<SubvolumeConfig>,
    snapshots: SnapshotRetentionConfig,
}

impl BtrfsManager {
    pub fn new(
        runner: Arc<dyn SshRunner>,
        host: impl Into<String>,
        user: impl Into<String>,
        subvolumes: Vec<SubvolumeConfig>,
        snapshots: Option<SnapshotRetentionConfig>,
    ) -> Self {
        Self {
            runner,
            host: host.into(),
            user: user.into(),
            subvolumes,
            snapshots: snapshots.unwrap_or_default(),
        }
    }

    /// Create a single read-only snapshot of `subvolume` using the given `snapshot_suffix`.
    ///
    /// Returns the full path of the created snapshot on success.
    async fn snapshot_one(
        &self,
        subvolume: &SubvolumeConfig,
        snapshot_suffix: &str,
    ) -> Result<String, DeployError> {
        let snapshot_path = format!("{}/.snapshots/{}", subvolume.path, snapshot_suffix);
        let src_quoted = shell_quote(&subvolume.path)?;
        let dst_quoted = shell_quote(&snapshot_path)?;
        let cmd = format!("sudo btrfs subvolume snapshot -r {src_quoted} {dst_quoted}");
        let out = self
            .runner
            .run_remote(&self.host, &self.user, &cmd)
            .await
            .map_err(|e| {
                DeployError::Btrfs(format!("Failed to create snapshot {snapshot_path}: {e}"))
            })?;
        if out.exit_code != 0 {
            return Err(DeployError::Btrfs(format!(
                "Failed to create snapshot {snapshot_path}: exit {}\nstderr: {}",
                out.exit_code, out.stderr
            )));
        }
        Ok(snapshot_path)
    }

    async fn subvolume_exists(&self, path: &str) -> Result<bool, DeployError> {
        let path_quoted = shell_quote(path)?;
        let cmd = format!("sudo btrfs subvolume show {path_quoted} 2>/dev/null");
        match self.runner.run_remote(&self.host, &self.user, &cmd).await {
            Ok(_) => Ok(true),
            // A non-zero remote exit is the expected "not found" signal from
            // `btrfs subvolume show`; treat it as "does not exist".
            Err(SshError::RemoteExit { .. }) => Ok(false),
            // Infrastructure failures (connection lost, signal, timeout, spawn,
            // quote) are NOT a "not found" — propagate them so callers do not
            // silently attempt a create on a broken host.
            Err(e) => Err(DeployError::from(e)),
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
    async fn glob_exists(&self, glob: &str) -> Result<bool, DeployError> {
        // Split glob into the parent directory and the filename pattern.
        let (dir, pattern) = match glob.rfind('/') {
            Some(pos) => (&glob[..pos], &glob[pos + 1..]),
            None => (".", glob),
        };
        let dir_quoted = shell_quote(dir)?;
        let pattern_quoted = shell_quote(pattern)?;
        let cmd =
            format!("find {dir_quoted} -maxdepth 1 -name {pattern_quoted} 2>/dev/null | head -1");
        match self.runner.run_remote(&self.host, &self.user, &cmd).await {
            // `find` exits 0 even when nothing matches (empty stdout), so any
            // non-Ok result here is a genuine infrastructure failure, never an
            // expected "not found".  Propagate it rather than reporting the
            // stale-staging guard as clear on a broken host.
            Ok(out) => Ok(!out.stdout.trim().is_empty()),
            Err(e) => Err(DeployError::from(e)),
        }
    }

    async fn prepare_single_subvolume(
        &self,
        subvolume: &SubvolumeConfig,
    ) -> Result<(), DeployError> {
        output::log_info(&format!("  Subvolume: {}", subvolume.path));

        let path_quoted = shell_quote(&subvolume.path)?;
        let owner_q = shell_quote(&subvolume.owner)?;
        let group_q = shell_quote(&subvolume.group)?;

        if self.subvolume_exists(&subvolume.path).await? {
            output::log_info("    Subvolume already exists, validating...");
        } else {
            // Create parent directory
            if let Some(parent) = subvolume.path.rsplit_once('/') {
                let parent_quoted = shell_quote(parent.0)?;
                let out = self
                    .runner
                    .run_remote(
                        &self.host,
                        &self.user,
                        &format!("sudo mkdir -p {parent_quoted}"),
                    )
                    .await
                    .map_err(|e| {
                        DeployError::Btrfs(format!(
                            "Failed to create parent dir for {}: {e}",
                            subvolume.path
                        ))
                    })?;
                if out.exit_code != 0 {
                    return Err(DeployError::Btrfs(format!(
                        "Failed to create parent dir for {}: exit {}\nstderr: {}",
                        subvolume.path, out.exit_code, out.stderr
                    )));
                }
            }

            // Create subvolume
            output::log_info("    Creating subvolume...");
            let out = self
                .runner
                .run_remote(
                    &self.host,
                    &self.user,
                    &format!("sudo btrfs subvolume create {path_quoted}"),
                )
                .await
                .map_err(|e| {
                    DeployError::Btrfs(format!(
                        "Failed to create subvolume {}: {e}",
                        subvolume.path
                    ))
                })?;
            if out.exit_code != 0 {
                return Err(DeployError::Btrfs(format!(
                    "Failed to create subvolume {}: exit {}\nstderr: {}",
                    subvolume.path, out.exit_code, out.stderr
                )));
            }
            output::log_info("    Subvolume created");

            // Set ownership
            let out = self
                .runner
                .run_remote(
                    &self.host,
                    &self.user,
                    &format!("sudo chown {owner_q}:{group_q} {path_quoted}"),
                )
                .await
                .map_err(|e| {
                    DeployError::Btrfs(format!("chown failed for {}: {e}", subvolume.path))
                })?;
            if out.exit_code != 0 {
                return Err(DeployError::Btrfs(format!(
                    "chown failed for {}: exit {}\nstderr: {}",
                    subvolume.path, out.exit_code, out.stderr
                )));
            }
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
        let out = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &format!("sudo mkdir -p {snap_quoted}"),
            )
            .await
            .map_err(|e| {
                DeployError::Btrfs(format!(
                    "mkdir -p .snapshots failed for {}: {e}",
                    subvolume.path
                ))
            })?;
        if out.exit_code != 0 {
            return Err(DeployError::Btrfs(format!(
                "mkdir -p .snapshots failed for {}: exit {}\nstderr: {}",
                subvolume.path, out.exit_code, out.stderr
            )));
        }
        let out = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &format!("sudo chown {owner_q}:{group_q} {snap_quoted}"),
            )
            .await
            .map_err(|e| {
                DeployError::Btrfs(format!(
                    "chown .snapshots failed for {}: {e}",
                    subvolume.path
                ))
            })?;
        if out.exit_code != 0 {
            return Err(DeployError::Btrfs(format!(
                "chown .snapshots failed for {}: exit {}\nstderr: {}",
                subvolume.path, out.exit_code, out.stderr
            )));
        }

        self.validate_subvolume(subvolume).await?;
        output::log_info("    Validated");
        Ok(())
    }

    async fn validate_subvolume(&self, subvolume: &SubvolumeConfig) -> Result<(), DeployError> {
        if !self.subvolume_exists(&subvolume.path).await? {
            return Err(DeployError::Btrfs(format!(
                "Subvolume {} does not exist after creation!",
                subvolume.path
            )));
        }

        let path_quoted = shell_quote(&subvolume.path)?;
        // Use `--printf` instead of `-c` so GNU stat emits a literal tab rather
        // than the two-character sequence `\t` that `-c` would produce when the
        // format string is passed through the shell.  No trailing newline is
        // added by `--printf`, so `.trim()` is still required.
        let cmd = format!("stat --printf '%U\\t%G' {path_quoted} 2>/dev/null");
        if let Ok(stat_out) = self.runner.run_remote(&self.host, &self.user, &cmd).await
            && stat_out.exit_code == 0
        {
            let parts: Vec<&str> = stat_out.stdout.trim().split('\t').collect();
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
    async fn list_snapshots(
        &self,
        subvolume_path: &str,
        prefix: &str,
    ) -> Result<Vec<String>, DeployError> {
        let snapshots_dir = format!("{subvolume_path}/.snapshots");
        let snap_quoted = shell_quote(&snapshots_dir)?;

        // `btrfs subvolume list -o <parent>` lists only direct children of <parent>.
        // `--sort=gen` orders by btree generation (creation order), but we rely on our
        // embedded timestamp for a stable sort that survives any generation re-numbering.
        let cmd = format!("sudo btrfs subvolume list -o {snap_quoted} 2>/dev/null");

        let output = match self.runner.run_remote(&self.host, &self.user, &cmd).await {
            Ok(o) => o.stdout,
            // A non-zero remote exit typically means "no .snapshots dir / no snapshots".
            Err(SshError::RemoteExit { .. }) => return Ok(Vec::new()),
            // Infrastructure failures must propagate so cleanup is not silently skipped.
            Err(e) => return Err(DeployError::Ssh(e)),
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
        Ok(snapshots)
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
    async fn delete_subvolume_tree(&self, root_path: &str) -> Result<(), DeployError> {
        let root_quoted = shell_quote(root_path)?;

        // Fix #93: determine the actual mount point of the btrfs filesystem containing
        // root_path, so that rel_paths from `btrfs subvolume list` can be correctly
        // resolved to absolute paths.
        //
        // Theme 3.5 fix: distinguish a genuine "not a mountpoint" (RemoteExit) from
        // an SSH/transport failure (Connection, Signaled, Spawn, Timeout, Quote).
        // An infrastructure error must NOT be silently coerced to an empty mount point
        // because that would cause reconstruct_abs_path to operate on the wrong path,
        // potentially deleting the wrong subvolume.
        let findmnt_cmd = format!("findmnt -n -o TARGET --target {root_quoted} 2>/dev/null");
        let mount_point = match self
            .runner
            .run_remote(&self.host, &self.user, &findmnt_cmd)
            .await
        {
            Ok(out) => out.stdout.trim().to_string(),
            // A non-zero remote exit means "path is not a mountpoint" → use empty
            // string so reconstruct_abs_path falls back to the / mount-point logic.
            Err(SshError::RemoteExit { .. }) => String::new(),
            // Infrastructure failures must propagate — a connection drop here must
            // not silently turn into a wrong-path delete.
            Err(e) => return Err(DeployError::Ssh(e)),
        };

        // List all subvolumes nested under root_path.
        //
        // Theme 3.5 fix: an infrastructure error here must NOT be swallowed into an
        // empty string — that would silently skip nested-subvolume deletes and cause
        // the root `btrfs subvolume delete` to fail with ENOTEMPTY, or worse skip
        // all nested deletes on a broken/unreachable host.
        let list_cmd = format!("sudo btrfs subvolume list -o {root_quoted} 2>/dev/null");
        let list_output = match self
            .runner
            .run_remote(&self.host, &self.user, &list_cmd)
            .await
        {
            Ok(out) => out.stdout,
            // A non-zero remote exit means "no nested subvolumes" → empty output,
            // same as list_snapshots.
            Err(SshError::RemoteExit { .. }) => String::new(),
            // Infrastructure failures must propagate so nested-subvolume cleanup
            // is not silently skipped.
            Err(e) => return Err(DeployError::Ssh(e)),
        };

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

        // Sort by descending component count (depth) so children are deleted before
        // their parents, as btrfs requires.  Using path length as the sort key is
        // incorrect: a shallow subvol with a long name (e.g. "data/myapp.old/a-very-long-name",
        // depth 3) sorts before a deeper one (e.g. "data/myapp.old/x/y", depth 4) when the
        // long name exceeds the deeper path in raw byte length, causing a non-empty-parent
        // delete to fail.  Component count is the correct proxy for depth.
        nested.sort_by_key(|b| std::cmp::Reverse(b.split('/').count()));

        let mut failures: Vec<String> = Vec::new();

        for rel_path in &nested {
            // DS-3: use the fallible wrapper so a prefix-mismatch returns Err
            // rather than deleting a wrong path derived from only the last component.
            let abs_path = match try_reconstruct_abs_path(root_path, rel_path, &mount_point) {
                Ok(p) => p,
                Err(e) => {
                    output::log_warn(&format!("  {e}"));
                    failures.push(format!("path reconstruction failed for {rel_path}: {e}"));
                    continue;
                }
            };
            let abs_quoted = shell_quote(&abs_path)?;
            let del_cmd = format!("sudo btrfs subvolume delete {abs_quoted}");
            match self
                .runner
                .run_remote(&self.host, &self.user, &del_cmd)
                .await
            {
                Ok(out) if out.exit_code == 0 => {}
                Ok(out) => {
                    output::log_warn(&format!(
                        "  Failed to delete nested subvolume {abs_path}: exit {}\nstderr: {}",
                        out.exit_code, out.stderr
                    ));
                    failures.push(abs_path.clone());
                }
                Err(e) => {
                    output::log_warn(&format!(
                        "  Failed to delete nested subvolume {abs_path}: {e}"
                    ));
                    failures.push(abs_path.clone());
                }
            }
        }

        // Delete the root subvolume itself.
        let del_root_cmd = format!("sudo btrfs subvolume delete {root_quoted}");
        match self
            .runner
            .run_remote(&self.host, &self.user, &del_root_cmd)
            .await
        {
            Ok(out) if out.exit_code == 0 => {}
            Ok(out) => {
                output::log_warn(&format!(
                    "  Failed to delete subvolume {root_path}: exit {}\nstderr: {}",
                    out.exit_code, out.stderr
                ));
                failures.push(root_path.to_string());
            }
            Err(e) => {
                output::log_warn(&format!("  Failed to delete subvolume {root_path}: {e}"));
                failures.push(root_path.to_string());
            }
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(DeployError::Btrfs(format!(
                "Failed to delete subvolume(s): {}",
                failures.join(", ")
            )))
        }
    }

    /// Atomically roll back a single subvolume to a given snapshot.
    ///
    /// THE ROLLBACK STEP ORDER IS SAFETY-CRITICAL — DO NOT REORDER.
    ///
    /// Fix 1: The rollback is now a single atomic rename over the live path:
    ///   1. Refuse if a stale staging path (`.old` or `.new-*`) already exists.
    ///   2. Create a writable snapshot at `{live}.new-{nonce}` from the read-only snapshot.
    ///   3. Move current live subvolume to `.old`  (`mv live → .old`).
    ///   4. Atomically rename staging over the (now-vacated) live path (`mv .new-{nonce} → live`).
    ///   5. Delete the old (formerly-live) subvolume tree after the swap succeeds.
    async fn rollback_one(&self, snapshot_id: &str) -> Result<(), DeployError> {
        // Extract subvolume path: /data/myapp/.snapshots/deploy-xxx -> /data/myapp
        //
        // Fix #150: this split is unambiguous only when the subvolume path itself does not
        // contain "/.snapshots".  SubvolumeConfig::validate() enforces that constraint at
        // config load time, so by the time we reach this point it is guaranteed to hold.
        let parts: Vec<&str> = snapshot_id.rsplitn(2, "/.snapshots/").collect();
        if parts.len() != 2 {
            return Err(DeployError::Btrfs(format!(
                "Invalid snapshot path format: {snapshot_id}"
            )));
        }

        let subvolume_path = parts[1];
        let snapshot_name = parts[0];
        output::log_step(&format!("Rolling back {subvolume_path} to snapshot..."));

        // --- Fix 1: stale staging guard ---
        let old_path = format!("{subvolume_path}.old");
        let old_quoted = shell_quote(&old_path)?;

        if self.subvolume_exists(&old_path).await? {
            return Err(DeployError::Btrfs(format!(
                "Stale rollback artifact exists at {old_path}; \
                 investigate and remove it before retrying rollback"
            )));
        }

        let new_glob = format!("{subvolume_path}.new-*");
        if self.glob_exists(&new_glob).await? {
            return Err(DeployError::Btrfs(format!(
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
        let out = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &format!("sudo btrfs subvolume snapshot {snap_quoted} {staging_quoted}"),
            )
            .await
            .map_err(|e| DeployError::Btrfs(format!("Rollback step-1 failed ({e})")))?;
        if out.exit_code != 0 {
            return Err(DeployError::Btrfs(format!(
                "Rollback step-1 failed (exit {}): {}",
                out.exit_code, out.stderr
            )));
        }

        // Step 2: Move current live subvolume out of the way to .old.
        //
        // We must do this before the atomic rename so the live slot is vacated;
        // the rename below then fills it in one operation.
        //
        // Fix #94: if step 2 fails the staging subvolume is left on disk; clean it
        // up proactively so the next retry can proceed without hitting the stale
        // .new-* guard.
        let step2_result = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &format!("sudo mv {subvol_quoted} {old_quoted}"),
            )
            .await;

        let step2_ok = matches!(&step2_result, Ok(out) if out.exit_code == 0);

        if !step2_ok {
            let step2_err = match step2_result {
                Ok(out) => format!("exit {}: {}", out.exit_code, out.stderr),
                Err(e) => e.to_string(),
            };
            // Attempt to remove the staging subvolume we created in step 1.
            if let Err(cleanup_err) = self.delete_subvolume_tree(&staging_path).await {
                return Err(DeployError::Btrfs(format!(
                    "Rollback step-2 failed ({step2_err}); \
                     also failed to clean up staging subvolume at {staging_path}: {cleanup_err}"
                )));
            }
            return Err(DeployError::Btrfs(format!(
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
        let step3_result = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &format!("sudo mv {staging_quoted} {subvol_quoted}"),
            )
            .await;

        let step3_ok = matches!(&step3_result, Ok(out) if out.exit_code == 0);

        if !step3_ok {
            let step3_err = match step3_result {
                Ok(out) => format!("exit {}: {}", out.exit_code, out.stderr),
                Err(e) => e.to_string(),
            };
            // Attempt to restore: mv .old → live
            let restore_result = self
                .runner
                .run_remote(
                    &self.host,
                    &self.user,
                    &format!("sudo mv {old_quoted} {subvol_quoted}"),
                )
                .await;

            let restore_ok = matches!(&restore_result, Ok(out) if out.exit_code == 0);

            if !restore_ok {
                let restore_err = match restore_result {
                    Ok(out) => format!("exit {}: {}", out.exit_code, out.stderr),
                    Err(e) => e.to_string(),
                };
                return Err(DeployError::Btrfs(format!(
                    "Rollback step-3 failed ({step3_err}); \
                     recovery (mv {old_path} → {subvolume_path}) also failed ({restore_err}). \
                     Service is DOWN. Live slot is vacant; staging subvolume is at \
                     {staging_path}. Manual intervention required."
                )));
            }
            // Service has been restored (live ← .old).  Best-effort: clean up the
            // staging subvolume so that the stale-.new-* guard does not block the
            // next retry.  Mirror the step-2 cleanup strategy: fold any cleanup
            // failure into the returned error rather than masking it.
            let staging_cleanup_note = match self.delete_subvolume_tree(&staging_path).await {
                Ok(()) => {
                    format!("Staging subvolume at {staging_path} was cleaned up — safe to retry.")
                }
                Err(cleanup_err) => format!(
                    "Staging subvolume at {staging_path} could NOT be cleaned up \
                     ({cleanup_err}) — remove it manually before retrying rollback."
                ),
            };
            return Err(DeployError::Btrfs(format!(
                "Rollback step-3 failed ({step3_err}); \
                 the original live subvolume has been restored from {old_path} — \
                 service is running again. {staging_cleanup_note}"
            )));
        }

        output::log_info(&format!("  Rolled back to {snapshot_id}"));

        // Step 4: Clean up the old subvolume tree (non-fatal — log but don't fail rollback).
        if let Err(e) = self.delete_subvolume_tree(&old_path).await {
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
/// Returns `Err` when `rel_path` does not begin with the expected `root_rel` prefix.
/// DS-3: using only the last path component as a fallback produces a wrong absolute
/// path for nested subvolumes and can cause the wrong subvolume to be deleted.
///
/// Example (filesystem at /mnt/ssd):
///   root_path   = "/mnt/ssd/myapp.old"
///   mount_point = "/mnt/ssd"
///   rel_path    = "myapp.old/.snapshots/deploy-abc"   ← relative to /mnt/ssd
///   result      = Ok("/mnt/ssd/myapp.old/.snapshots/deploy-abc")
///
/// Example (filesystem at /):
///   root_path   = "/data/myapp.old"
///   mount_point = "/"  (or empty)
///   rel_path    = "data/myapp.old/.snapshots/deploy-abc"
///   result      = Ok("/data/myapp.old/.snapshots/deploy-abc")
fn try_reconstruct_abs_path(
    root_path: &str,
    rel_path: &str,
    mount_point: &str,
) -> Result<String, DeployError> {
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
        return Ok(format!("{mount_prefix}{root_rel}{after}"));
    }

    // DS-3 fix: reject rather than guessing from the last path component.
    Err(DeployError::Btrfs(format!(
        "cannot reconstruct absolute path for subvolume: \
         rel_path {rel_path:?} does not start with expected prefix {root_rel:?} \
         (root_path={root_path:?}, mount_point={mount_point:?}); \
         skipping to avoid deleting the wrong subvolume"
    )))
}

#[async_trait]
impl StorageManager for BtrfsManager {
    async fn prepare(&self) -> Result<(), DeployError> {
        if self.subvolumes.is_empty() {
            return Ok(());
        }

        output::log_info(&format!(
            "Preparing {} Btrfs subvolume(s)...",
            self.subvolumes.len()
        ));

        for subvolume in &self.subvolumes {
            self.prepare_single_subvolume(subvolume).await?;
        }

        output::log_step("Btrfs subvolumes prepared");
        Ok(())
    }

    async fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<String>, DeployError> {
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
            match self.subvolume_exists(&subvolume.path).await {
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

            match self.snapshot_one(subvolume, &snapshot_suffix).await {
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
                if let Err(e) = self.delete_subvolume_tree(snap).await {
                    output::log_warn(&format!(
                        "  Snapshot cleanup failed for {snap} during error rollback: {e}"
                    ));
                }
            }
            return Err(DeployError::Btrfs(format!(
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
    async fn rollback(&self, snapshot_ids: &[String]) -> Result<(), DeployError> {
        let mut succeeded: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        for snapshot_id in snapshot_ids {
            match self.rollback_one(snapshot_id).await {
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
        Err(DeployError::Btrfs(format!(
            "Btrfs rollback partial failure — succeeded: [{}]; failed: [{}]",
            succeeded_msg,
            errors.join("; ")
        )))
    }

    async fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, DeployError> {
        if self.subvolumes.is_empty() {
            return Ok(0);
        }

        let mut deleted = 0u32;
        // Collect per-snapshot delete failures so they are surfaced as an aggregated
        // error rather than silently swallowed (finding 3.5 — btrfs cleanup).
        let mut delete_failures: Vec<String> = Vec::new();

        for subvolume in &self.subvolumes {
            // Propagate infra errors: a connection failure must abort cleanup, not be
            // silently read as "no snapshots" (which would skip cleanup entirely).
            let snapshots = self.list_snapshots(&subvolume.path, prefix).await?;
            let keep_usize = keep as usize;
            let to_delete = if snapshots.len() > keep_usize {
                &snapshots[..snapshots.len() - keep_usize]
            } else {
                &[]
            };

            for snapshot in to_delete {
                match self.delete_subvolume_tree(snapshot).await {
                    Ok(()) => {
                        output::log_info(&format!("  Cleaned up old snapshot: {snapshot}"));
                        deleted += 1;
                    }
                    Err(e) => {
                        let msg = format!("{snapshot}: {e}");
                        output::log_warn(&format!("  Failed to delete snapshot {msg}"));
                        delete_failures.push(msg);
                    }
                }
            }
        }

        if !delete_failures.is_empty() {
            return Err(DeployError::Btrfs(format!(
                "Btrfs cleanup: {} snapshot deletion(s) failed (deleted {} successfully): [{}]",
                delete_failures.len(),
                deleted,
                delete_failures.join("; ")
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
        for sv in &self.subvolumes {
            match self.list_snapshots(&sv.path, prefix).await {
                Ok(snaps) => result.extend(snaps),
                Err(e) => {
                    // list_snapshots_for_prefix has a Vec return mandated by the trait;
                    // log infra errors so they are visible rather than silently dropped.
                    tracing::warn!(
                        subvolume = %sv.path,
                        error = %e,
                        "list_snapshots_for_prefix: SSH infrastructure error listing snapshots; \
                         subvolume may be skipped"
                    );
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctl_core::error::SshError;
    use hlctl_core::ssh::{MockSshRunner, SshOutput};

    use super::*;
    use crate::config::SubvolumeConfig;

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

    fn subvol() -> SubvolumeConfig {
        SubvolumeConfig {
            path: "/data/myapp".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        }
    }

    fn subvol2() -> SubvolumeConfig {
        SubvolumeConfig {
            path: "/data/otherapp".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        }
    }

    fn mgr(runner: Arc<MockSshRunner>, subvolumes: Vec<SubvolumeConfig>) -> BtrfsManager {
        BtrfsManager::new(
            runner as Arc<dyn SshRunner>,
            "host",
            "deploy",
            subvolumes,
            None,
        )
    }

    // --- subvolume_exists ---

    #[tokio::test]
    async fn test_subvolume_exists_true_on_exit_0() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.subvolume_exists("/data/myapp").await.unwrap());
    }

    #[tokio::test]
    async fn test_subvolume_exists_false_on_exit_1() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(!m.subvolume_exists("/data/myapp").await.unwrap());
    }

    #[tokio::test]
    async fn test_subvolume_exists_false_on_exit_255() {
        // exit 255 → SshError::Connection → Err (not false)
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        // Connection error propagates as Err
        assert!(m.subvolume_exists("/data/myapp").await.is_err());
    }

    // --- prepare ---

    #[tokio::test]
    async fn test_prepare_empty_subvolumes_no_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![]);
        m.prepare().await.unwrap();
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn test_prepare_creates_when_missing() {
        // 1: subvolume_exists → exit 1 (doesn't exist)
        // 2: mkdir -p /data (parent) → exit 0
        // 3: btrfs subvolume create → exit 0
        // 4: chown → exit 0
        // 5: mkdir -p .snapshots (always) → exit 0
        // 6: chown .snapshots → exit 0
        // 7: validate subvolume_exists → exit 0
        // 8: validate stat → exit 0 "deploy\tdeploy"
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        assert_eq!(runner.recorded_calls().len(), 8);
    }

    /// Fix 5: Even when the subvolume already exists, prepare() must still issue
    /// mkdir -p .snapshots so that snapshot() never fails on pre-existing subvolumes.
    #[tokio::test]
    async fn test_prepare_existing_subvolume_still_creates_snapshots_dir() {
        // 1: subvolume_exists → exit 0 (already exists, skip creation block)
        // 2: mkdir -p .snapshots (always issued) → exit 0
        // 3: chown .snapshots → exit 0
        // 4: validate subvolume_exists → exit 0
        // 5: validate stat → exit 0
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            5,
            "expected 5 calls for pre-existing subvolume"
        );
        let mkdir_cmd = &recorded[1].2;
        assert!(
            mkdir_cmd.contains(".snapshots"),
            "expected .snapshots mkdir in call[1]: {mkdir_cmd}"
        );
    }

    #[tokio::test]
    async fn test_prepare_skips_existing_subvolume() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        assert_eq!(runner.recorded_calls().len(), 5);
    }

    #[tokio::test]
    async fn test_prepare_sets_ownership_on_creation() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        let chown_cmd = &recorded[3].2;
        assert!(
            chown_cmd.contains("chown"),
            "expected chown in 4th call: {chown_cmd}"
        );
        assert!(
            chown_cmd.contains("deploy:deploy"),
            "expected deploy:deploy in chown: {chown_cmd}"
        );
    }

    #[tokio::test]
    async fn test_prepare_creates_snapshots_directory() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        let snapshots_mkdir = &recorded[4].2;
        assert!(
            snapshots_mkdir.contains(".snapshots"),
            "expected .snapshots in mkdir call: {snapshots_mkdir}"
        );
    }

    // --- validate_subvolume ---

    #[tokio::test]
    async fn test_validate_subvolume_returns_ok_when_exists() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("deploy\tdeploy")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.validate_subvolume(&subvol()).await.is_ok());
    }

    #[tokio::test]
    async fn test_validate_subvolume_owner_mismatch_warns_but_ok() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("root\troot")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.validate_subvolume(&subvol()).await.is_ok());
    }

    // --- snapshot ---

    #[tokio::test]
    async fn test_snapshot_empty_subvolumes_returns_empty_vec() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_snapshot_command_contains_readonly_flag() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.snapshot("deploy", "abc123").await.unwrap();
        let recorded = runner.recorded_calls();
        let snap_cmd = &recorded[1].2;
        assert!(
            snap_cmd.contains("btrfs subvolume snapshot -r"),
            "expected 'btrfs subvolume snapshot -r' in: {snap_cmd}"
        );
    }

    #[tokio::test]
    async fn test_snapshot_skips_nonexistent_subvolume() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_snapshot_returns_created_paths() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0].starts_with("/data/myapp/.snapshots/deploy-abc123-"),
            "unexpected snapshot path: {}",
            result[0]
        );
    }

    // --- rollback (atomic sequence) ---

    #[tokio::test]
    async fn test_rollback_invalid_path_format_returns_error() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.rollback(&["/data/myapp/deploy-abc123".to_string()]).await;
        assert!(result.is_err(), "invalid path format must return Err");
        match result.unwrap_err() {
            DeployError::Btrfs(msg) => {
                assert!(
                    msg.contains("/data/myapp/deploy-abc123") || msg.contains("partial failure"),
                    "error should name the failed snapshot or indicate partial failure: {msg}"
                )
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    /// BTRFS ROLLBACK ORDER TEST — proves the 4-step atomic-swap sequence fires in
    /// the correct order (stale-guard, step-1 snapshot, step-2 mv live→.old,
    /// step-3 mv .new→live, step-4 cleanup .old).
    ///
    /// Call order:
    ///   0: subvolume_exists check for .old (→ exit 1, not stale)
    ///   1: glob_exists check for .new-* (→ exit 0 empty output, not stale)
    ///   2: btrfs subvolume snapshot (create writable at .new-{nonce})   [step 1]
    ///   3: mv live → .old                                                [step 2]
    ///   4: mv .new-{nonce} → live  ← THE atomic rename over live path   [step 3]
    ///   5: findmnt for .old (delete_subvolume_tree Fix #93)              [step 4 setup]
    ///   6: btrfs subvolume list -o .old (list nested for cleanup)        [step 4 setup]
    ///   7: btrfs subvolume delete .old                                   [step 4]
    #[tokio::test]
    async fn test_rollback_atomic_step_ordering() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1), // .old does not exist
            ok(""),  // .new-* glob: empty output → not stale
            ok(""),  // step 1: btrfs subvolume snapshot (writable, at .new-...)
            ok(""),  // step 2: mv live → .old
            ok(""),  // step 3: mv .new-... → live  (THE atomic rename)
            ok("/"), // step 4 setup: findmnt for .old (Fix #93)
            ok(""),  // step 4 setup: btrfs subvolume list -o .old (nested cleanup list)
            ok(""),  // step 4: btrfs subvolume delete .old
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .await
            .unwrap();
        let recorded = runner.recorded_calls();

        // Verify the 8-call sequence
        assert_eq!(
            recorded.len(),
            8,
            "expected 8 calls for full rollback sequence"
        );

        // call[0]: stale .old guard (subvolume_exists)
        let stale_old_check = &recorded[0].2;
        assert!(
            stale_old_check.contains("btrfs subvolume show"),
            "call[0] must be stale .old check: {stale_old_check}"
        );
        assert!(
            stale_old_check.contains(".old"),
            "call[0] must reference .old: {stale_old_check}"
        );

        // call[1]: stale .new-* guard (glob_exists using find)
        let stale_new_check = &recorded[1].2;
        assert!(
            stale_new_check.contains("find"),
            "call[1] must use find for .new-* glob: {stale_new_check}"
        );

        // call[2]: step 1 — create writable snapshot at staging (.new-{nonce})
        let step1 = &recorded[2].2;
        assert!(
            step1.contains("btrfs subvolume snapshot"),
            "call[2] must be btrfs subvolume snapshot (step 1): {step1}"
        );
        assert!(
            !step1.contains("-r "),
            "step-1 snapshot must be writable (no -r flag): {step1}"
        );
        assert!(
            step1.contains(".new-"),
            "step-1 destination must be the staging (.new-) path: {step1}"
        );

        // call[3]: step 2 — mv live → .old
        let step2 = &recorded[3].2;
        assert!(step2.contains("mv"), "call[3] must be mv (step 2): {step2}");
        // destination is .old
        assert!(
            step2.ends_with(".old") || step2.contains(".old"),
            "call[3] mv destination must be .old: {step2}"
        );

        // call[4]: step 3 — atomic mv .new-{nonce} → live (the live slot is re-filled here)
        let step3 = &recorded[4].2;
        assert!(step3.contains("mv"), "call[4] must be mv (step 3): {step3}");
        let last_token = step3.split_whitespace().last().unwrap_or("");
        assert_eq!(
            last_token, "/data/myapp",
            "atomic mv destination (step 3) must be the bare live path: {step3}"
        );
        assert!(
            step3.contains(".new-"),
            "step-3 source must be the staging (.new-) path: {step3}"
        );

        // call[5]: findmnt for .old path (part of delete_subvolume_tree)
        let findmnt = &recorded[5].2;
        assert!(
            findmnt.contains("findmnt"),
            "call[5] must be findmnt: {findmnt}"
        );

        // call[6]: list nested subvolumes of .old
        let list_nested = &recorded[6].2;
        assert!(
            list_nested.contains("btrfs subvolume list"),
            "call[6] must be btrfs subvolume list: {list_nested}"
        );

        // call[7]: delete .old
        let delete_old = &recorded[7].2;
        assert!(
            delete_old.contains("btrfs subvolume delete"),
            "call[7] must be btrfs subvolume delete: {delete_old}"
        );
        assert!(
            delete_old.contains(".old"),
            "call[7] must delete .old: {delete_old}"
        );
    }

    /// Fix 1: Pre-existing stale .old path causes rollback refusal.
    #[tokio::test]
    async fn test_rollback_refuses_if_stale_old_exists() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .await;
        assert!(result.is_err(), "stale .old must cause rollback failure");
        match result.unwrap_err() {
            DeployError::Btrfs(msg) => {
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
    #[tokio::test]
    async fn test_rollback_refuses_if_stale_new_exists() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),                               // .old not found
            ok("/data/myapp.new-20240101T000000"), // .new-* found
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .await;
        assert!(result.is_err(), "stale .new-* must cause rollback failure");
        match result.unwrap_err() {
            DeployError::Btrfs(msg) => {
                assert!(
                    msg.contains("deploy-abc123-20240101T000000")
                        || msg.contains("partial failure"),
                    "error should identify the failed snapshot: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- glob_exists ---

    #[tokio::test]
    async fn test_glob_exists_uses_find_with_separate_pattern_arg() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let _ = m.glob_exists("/data/myapp.new-*").await;
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 1);
        let cmd = &recorded[0].2;
        assert!(cmd.contains("find"), "command should use find, got: {cmd}");
        assert!(
            cmd.contains("-maxdepth 1"),
            "command should limit depth: {cmd}"
        );
        assert!(cmd.contains("-name"), "command should use -name: {cmd}");
        assert!(
            !cmd.contains("/data/myapp.new-*"),
            "full glob must not appear verbatim: {cmd}"
        );
    }

    #[tokio::test]
    async fn test_glob_exists_returns_true_when_find_has_output() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "/data/myapp.new-20240101T000000",
        )]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.glob_exists("/data/myapp.new-*").await.unwrap());
    }

    #[tokio::test]
    async fn test_glob_exists_returns_false_when_find_has_no_output() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(!m.glob_exists("/data/myapp.new-*").await.unwrap());
    }

    /// THEME 3.x: non-Connection infra errors from run_remote now propagate as
    /// Err — previously RemoteExit was swallowed as Ok(false) (the bug).
    #[tokio::test]
    async fn test_glob_exists_remote_exit_propagates_as_err() {
        // exit code 1 → SshError::RemoteExit → must be Err, NOT Ok(false)
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.glob_exists("/data/myapp.new-*").await;
        assert!(
            result.is_err(),
            "RemoteExit from run_remote must propagate as Err (was previously swallowed as Ok(false)): {result:?}"
        );
    }

    /// Connection error (exit 255 → SshError::Connection) must also propagate as Err.
    #[tokio::test]
    async fn test_glob_exists_connection_error_propagates_as_err() {
        // exit code 255 → SshError::Connection → must be Err
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.glob_exists("/data/myapp.new-*").await;
        assert!(
            result.is_err(),
            "Connection error from run_remote must propagate as Err: {result:?}"
        );
    }

    /// Signaled (infra failure) → Err, not Ok(false).
    #[tokio::test]
    async fn test_glob_exists_signaled_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Signaled {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.glob_exists("/data/myapp.new-*").await;
        assert!(
            result.is_err(),
            "Signaled must propagate as Err, not be swallowed as Ok(false): {result:?}"
        );
    }

    // --- list_snapshots ---

    #[tokio::test]
    async fn test_list_snapshots_orders_by_embedded_timestamp() {
        let btrfs_output = "\
ID 260 gen 45 top level 256 path .snapshots/deploy-c-20240103T000000\n\
ID 258 gen 42 top level 256 path .snapshots/deploy-a-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/deploy-b-20240102T000000\n\
ID 261 gen 46 top level 256 path .snapshots/other-x-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snaps = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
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

    #[tokio::test]
    async fn test_list_snapshots_prefix_metacharacters_do_not_expand() {
        let btrfs_output = "\
ID 258 gen 42 top level 256 path .snapshots/app.v1-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/appXv1-20240101T000000\n\
ID 260 gen 44 top level 256 path .snapshots/app[0]-20240101T000000\n\
ID 261 gen 45 top level 256 path .snapshots/app0-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snaps_dot = m.list_snapshots("/data/myapp", "app.v1").await.unwrap();
        assert_eq!(
            snaps_dot.len(),
            1,
            "`.` must not match `appXv1`: {:?}",
            snaps_dot
        );
        assert!(snaps_dot[0].ends_with("app.v1-20240101T000000"));

        let runner2 = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m2 = mgr(Arc::clone(&runner2), vec![subvol()]);
        let snaps_bracket = m2.list_snapshots("/data/myapp", "app[0]").await.unwrap();
        assert_eq!(
            snaps_bracket.len(),
            1,
            "`[` must not match `app0`: {:?}",
            snaps_bracket
        );
        assert!(snaps_bracket[0].ends_with("app[0]-20240101T000000"));
    }

    #[tokio::test]
    async fn test_list_snapshots_remote_exit_returns_empty_ok() {
        // A non-zero remote exit means "no .snapshots / no snapshots" → Ok(empty).
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snaps = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
        assert!(snaps.is_empty());
    }

    #[tokio::test]
    async fn test_list_snapshots_connection_error_propagates_as_err() {
        // An SSH infrastructure failure must propagate so cleanup is not silently
        // skipped (treating an unreachable host as "no snapshots").
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(
            m.list_snapshots("/data/myapp", "deploy").await.is_err(),
            "a connection error must propagate, not be swallowed as empty"
        );
    }

    #[tokio::test]
    async fn test_cleanup_connection_error_in_list_propagates_to_caller() {
        // cleanup must abort (Err) when list_snapshots hits an infra error, rather
        // than silently treating the host as snapshot-free and returning Ok(0).
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.cleanup("deploy", 3).await.is_err());
    }

    #[tokio::test]
    async fn test_list_snapshots_path_with_spaces_parsed_correctly() {
        let btrfs_output = "ID 258 gen 42 top level 256 path .snapshots/deploy-a 20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snaps = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
        assert_eq!(snaps.len(), 1, "expected one snapshot: {:?}", snaps);
        assert!(
            snaps[0].ends_with("deploy-a 20240101T000000"),
            "full path including space should be captured: {}",
            snaps[0]
        );
    }

    // --- delete_subvolume_tree ---

    #[tokio::test]
    async fn test_delete_subvolume_tree_deepest_first() {
        let list_output = "\
ID 260 gen 45 top level 256 path data/myapp.old/.snapshots/deploy-a\n\
ID 261 gen 46 top level 256 path data/myapp.old/.snapshots\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"),         // findmnt: mount point is /
            ok(list_output), // list nested subvolumes
            ok(""),          // delete deepest: .snapshots/deploy-a
            ok(""),          // delete parent: .snapshots
            ok(""),          // delete root: /data/myapp.old
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.delete_subvolume_tree("/data/myapp.old").await.unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 5, "expected findmnt + list + 3 deletes");

        let first_delete = &recorded[2].2;
        assert!(
            first_delete.contains("deploy-a"),
            "deepest subvolume should be deleted first: {first_delete}"
        );
        let second_delete = &recorded[3].2;
        assert!(
            second_delete.contains(".snapshots"),
            ".snapshots should be deleted second: {second_delete}"
        );
        let root_delete = &recorded[4].2;
        assert!(
            root_delete.contains("myapp.old"),
            "root deleted last: {root_delete}"
        );
    }

    #[tokio::test]
    async fn test_delete_subvolume_tree_propagates_errors() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"), // findmnt: mount point is /
            ok(""),  // list → empty (no nested)
            fail(1), // delete root → fail
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.delete_subvolume_tree("/data/myapp.old").await;
        assert!(result.is_err(), "should propagate delete failure");
        match result.unwrap_err() {
            DeployError::Btrfs(msg) => {
                assert!(
                    msg.contains("myapp.old"),
                    "error should name the failed subvolume: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- delete_subvolume_tree: Theme 3.5 SSH error propagation ---

    /// Theme 3.5: a connection/transport error from `findmnt` must propagate as Err
    /// rather than being coerced to an empty mount point.  An empty mount point would
    /// cause reconstruct_abs_path to produce a wrong absolute path, potentially
    /// deleting the wrong subvolume.
    #[tokio::test]
    async fn test_delete_subvolume_tree_findmnt_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![
            // findmnt → SSH connection failure (not just a non-zero exit)
            Err(SshError::Connection {
                node: "host".into(),
                message: "connection refused".into(),
            }),
            // btrfs subvolume list and all deletes must NOT be reached
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.delete_subvolume_tree("/data/myapp.old").await;
        assert!(
            result.is_err(),
            "findmnt connection error must propagate as Err, not proceed with wrong mount point: {result:?}"
        );
        // Only the findmnt call should have been issued — delete must not proceed.
        assert_eq!(
            runner.recorded_calls().len(),
            1,
            "only findmnt should be called before error propagation"
        );
    }

    /// Theme 3.5: a connection/transport error from `btrfs subvolume list -o` must
    /// propagate as Err rather than being coerced to empty output.  Empty output
    /// would silently skip all nested-subvolume deletes, causing the root
    /// `btrfs subvolume delete` to fail with ENOTEMPTY.
    #[tokio::test]
    async fn test_delete_subvolume_tree_list_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"), // findmnt → ok (mount point is /)
            // btrfs subvolume list -o → SSH connection failure
            Err(SshError::Connection {
                node: "host".into(),
                message: "connection refused".into(),
            }),
            // delete root must NOT be reached
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.delete_subvolume_tree("/data/myapp.old").await;
        assert!(
            result.is_err(),
            "subvolume list connection error must propagate as Err, not proceed with skipped nested deletes: {result:?}"
        );
        // findmnt + list = 2 calls; the delete must not be reached.
        assert_eq!(
            runner.recorded_calls().len(),
            2,
            "only findmnt + list should be called before error propagation"
        );
    }

    /// Theme 3.5: a genuine RemoteExit (non-zero exit) from either `findmnt` or
    /// `btrfs subvolume list` is the legitimate "nothing found" case and must NOT
    /// block the delete — it should produce the same result as an empty response.
    #[tokio::test]
    async fn test_delete_subvolume_tree_remote_exit_treated_as_empty() {
        let runner = Arc::new(MockSshRunner::new(vec![
            // findmnt RemoteExit → treated as empty mount point (legitimate)
            Err(SshError::RemoteExit {
                node: "host".into(),
                code: 1,
                stderr: String::new(),
            }),
            // btrfs subvolume list RemoteExit → treated as no nested subvolumes
            Err(SshError::RemoteExit {
                node: "host".into(),
                code: 1,
                stderr: String::new(),
            }),
            // delete root → ok
            ok(""),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        // Must succeed: RemoteExit on findmnt/list is the "nothing found" path.
        m.delete_subvolume_tree("/data/myapp.old").await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            3,
            "expected findmnt + list + root delete = 3 calls"
        );
        let del_cmd = &recorded[2].2;
        assert!(
            del_cmd.contains("btrfs subvolume delete"),
            "call[2] must be the root subvolume delete: {del_cmd}"
        );
        assert!(
            del_cmd.contains("myapp.old"),
            "delete must target the root path: {del_cmd}"
        );
    }

    // --- cleanup ---

    #[tokio::test]
    async fn test_cleanup_deletes_oldest_over_keep_limit() {
        // The input is intentionally out-of-order (c, b, a by path but gen 45/42/43)
        // to exercise `list_snapshots`'s sort, which must sort by timestamp suffix so
        // that the oldest snapshot (deploy-a-20240101T000000) is correctly identified
        // and deleted, regardless of the order returned by `btrfs subvolume list`.
        let btrfs_output = "ID 260 gen 45 top level 256 path .snapshots/deploy-c-20240103T000000\nID 258 gen 42 top level 256 path .snapshots/deploy-b-20240102T000000\nID 259 gen 43 top level 256 path .snapshots/deploy-a-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(btrfs_output), // list_snapshots
            ok("/"),          // delete_subvolume_tree: findmnt (Fix #93)
            ok(""),           // delete_subvolume_tree: btrfs subvolume list -o (no nested)
            ok(""),           // delete_subvolume_tree: btrfs subvolume delete (root)
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let deleted = m.cleanup("deploy", 2).await.unwrap();
        assert_eq!(deleted, 1);
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 4);
        let del_cmd = &recorded[3].2;
        assert!(del_cmd.contains("btrfs subvolume delete"));
        assert!(
            del_cmd.contains("deploy-a-20240101T000000"),
            "expected oldest snapshot in delete cmd: {del_cmd}"
        );
    }

    #[tokio::test]
    async fn test_cleanup_keeps_all_when_under_limit() {
        let btrfs_output = "ID 258 gen 42 top level 256 path .snapshots/deploy-b-20240102T000000\nID 259 gen 43 top level 256 path .snapshots/deploy-a-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let deleted = m.cleanup("deploy", 3).await.unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(runner.recorded_calls().len(), 1);
    }

    #[tokio::test]
    async fn test_cleanup_empty_subvolumes_returns_zero() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let deleted = m.cleanup("deploy", 5).await.unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn test_cleanup_uses_delete_subvolume_tree_for_nested_snapshots() {
        let list_snapshots_output =
            "ID 260 gen 45 top level 256 path .snapshots/deploy-a-20240101T000000\n";
        let nested_list_output = "ID 261 gen 46 top level 256 path data/myapp/.snapshots/deploy-a-20240101T000000/nested\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_snapshots_output), // list_snapshots
            ok("/"),                   // delete_subvolume_tree: findmnt (Fix #93)
            ok(nested_list_output),    // delete_subvolume_tree: list nested
            ok(""),                    // delete_subvolume_tree: delete nested child
            ok(""),                    // delete_subvolume_tree: delete root snapshot
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let deleted = m.cleanup("deploy", 0).await.unwrap();
        assert_eq!(deleted, 1);
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 5);
        let nested_del = &recorded[3].2;
        assert!(
            nested_del.contains("nested"),
            "nested child deleted first: {nested_del}"
        );
        let root_del = &recorded[4].2;
        assert!(
            root_del.contains("deploy-a-20240101T000000"),
            "root deleted last: {root_del}"
        );
    }

    /// REGRESSION — Finding 3.5 (btrfs cleanup): a persistent delete failure must
    /// surface as an aggregated error rather than being silently ignored, preventing
    /// unbounded snapshot accumulation.
    ///
    /// Three snapshots with keep=1 → 2 deletions attempted.
    /// First delete fails; second succeeds.  cleanup() must return Err naming the
    /// failed snapshot and report the count of successful deletions.
    #[tokio::test]
    async fn test_cleanup_delete_failure_returns_aggregated_error() {
        let btrfs_output = "\
ID 258 gen 42 top level 256 path .snapshots/deploy-a-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/deploy-b-20240102T000000\n\
ID 260 gen 44 top level 256 path .snapshots/deploy-c-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(btrfs_output), // list_snapshots
            ok("/"),          // delete snap-a: findmnt
            ok(""),           // delete snap-a: list nested → empty
            // delete snap-a root → FAIL (e.g. subvolume is busy)
            Err(SshError::RemoteExit {
                node: "host".into(),
                code: 1,
                stderr: "ERROR: cannot delete 'deploy-a-20240101T000000': Device or resource busy"
                    .into(),
            }),
            ok("/"), // delete snap-b: findmnt
            ok(""),  // delete snap-b: list nested → empty
            ok(""),  // delete snap-b root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.cleanup("deploy", 1).await;
        assert!(
            result.is_err(),
            "cleanup must return Err when any snapshot deletion fails: {result:?}"
        );
        let err_msg = match result.unwrap_err() {
            DeployError::Btrfs(msg) => msg,
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("deploy-a-20240101T000000"),
            "error must name the failed snapshot: {err_msg}"
        );
        // snap-b succeeded → 1 deletion counted before error is returned
        assert!(
            err_msg.contains("deleted 1") || err_msg.contains("(deleted 1"),
            "error should report 1 successful deletion: {err_msg}"
        );
    }

    /// REGRESSION — Finding 3.5: when ALL deletions fail, cleanup must still return Err
    /// naming every failed snapshot (no silent accumulation).
    #[tokio::test]
    async fn test_cleanup_all_deletes_fail_returns_aggregated_error() {
        let btrfs_output = "\
ID 258 gen 42 top level 256 path .snapshots/deploy-a-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/deploy-b-20240102T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(btrfs_output), // list_snapshots (keep=0 → both to delete)
            ok("/"),          // delete snap-a: findmnt
            ok(""),           // delete snap-a: list nested → empty
            fail(1),          // delete snap-a root → FAIL
            ok("/"),          // delete snap-b: findmnt
            ok(""),           // delete snap-b: list nested → empty
            fail(1),          // delete snap-b root → FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.cleanup("deploy", 0).await;
        assert!(
            result.is_err(),
            "cleanup must return Err when all deletions fail: {result:?}"
        );
        let err_msg = match result.unwrap_err() {
            DeployError::Btrfs(msg) => msg,
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("deploy-a-20240101T000000"),
            "error must name first failed snapshot: {err_msg}"
        );
        assert!(
            err_msg.contains("deploy-b-20240102T000000"),
            "error must name second failed snapshot: {err_msg}"
        );
    }

    // --- reconstruct_abs_path (now try_reconstruct_abs_path) ---

    #[test]
    fn test_reconstruct_abs_path_typical() {
        let abs =
            try_reconstruct_abs_path("/data/myapp.old", "data/myapp.old/.snapshots/deploy-a", "/")
                .unwrap();
        assert_eq!(abs, "/data/myapp.old/.snapshots/deploy-a");
    }

    #[test]
    fn test_reconstruct_abs_path_empty_mount() {
        let abs =
            try_reconstruct_abs_path("/data/myapp.old", "data/myapp.old/.snapshots/deploy-a", "")
                .unwrap();
        assert_eq!(abs, "/data/myapp.old/.snapshots/deploy-a");
    }

    /// DS-3 regression: when the prefix strip fails, `try_reconstruct_abs_path`
    /// must return Err rather than silently using the last path component.
    /// The old code would have returned `/data/myapp.old/deploy-a` (wrong for
    /// a nested subvolume like `some/other/deploy-a`).
    #[test]
    fn test_reconstruct_abs_path_fallback_returns_err() {
        let result = try_reconstruct_abs_path("/data/myapp.old", "some/other/deploy-a", "/");
        assert!(
            result.is_err(),
            "prefix mismatch must return Err to avoid deleting the wrong subvolume"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("does not start with"),
            "error must explain the prefix mismatch: {msg}"
        );
    }

    /// DS-3 regression: nested subvolume whose path does NOT share the expected
    /// root_rel prefix must not produce a dangerously wrong absolute path.
    #[test]
    fn test_reconstruct_abs_path_nested_prefix_mismatch_is_err() {
        // Scenario: btrfs is mounted at /mnt/ssd, root_path is /mnt/ssd/myapp.old
        // (root_rel = "myapp.old"), but btrfs lists a subvol from a different tree:
        // "otherapp/nested/data".  The old fallback would have produced
        // "/mnt/ssd/myapp.old/data" — wrong directory, potential data loss.
        let result =
            try_reconstruct_abs_path("/mnt/ssd/myapp.old", "otherapp/nested/data", "/mnt/ssd");
        assert!(
            result.is_err(),
            "nested prefix mismatch must Err not silently produce wrong path"
        );
    }

    #[test]
    fn test_reconstruct_abs_path_non_root_mount() {
        let abs = try_reconstruct_abs_path(
            "/mnt/ssd/myapp.old",
            "myapp.old/.snapshots/deploy-abc",
            "/mnt/ssd",
        )
        .unwrap();
        assert_eq!(abs, "/mnt/ssd/myapp.old/.snapshots/deploy-abc");
    }

    #[test]
    fn test_reconstruct_abs_path_non_root_mount_trailing_slash() {
        let abs = try_reconstruct_abs_path(
            "/mnt/ssd/myapp.old",
            "myapp.old/.snapshots/deploy-abc",
            "/mnt/ssd/",
        )
        .unwrap();
        assert_eq!(abs, "/mnt/ssd/myapp.old/.snapshots/deploy-abc");
    }

    #[test]
    fn test_reconstruct_abs_path_deep_mount() {
        let abs = try_reconstruct_abs_path(
            "/mnt/storage/btrfs/myapp.old",
            "myapp.old/.snapshots/snap-1",
            "/mnt/storage/btrfs",
        )
        .unwrap();
        assert_eq!(abs, "/mnt/storage/btrfs/myapp.old/.snapshots/snap-1");
    }

    // --- fix #94: step-2 failure cleans up staging subvolume ---

    #[tokio::test]
    async fn test_rollback_step2_failure_cleans_up_staging() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot → ok
            fail(1), // step 2: mv live → .old → FAIL
            ok("/"), // findmnt for staging cleanup (Fix #93)
            ok(""),  // list nested of staging → empty
            ok(""),  // delete staging root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .await;
        assert!(result.is_err(), "rollback should fail when step-2 fails");
        match result.unwrap_err() {
            DeployError::Btrfs(msg) => {
                assert!(msg.contains("step-2"), "error should mention step-2: {msg}");
                assert!(
                    msg.contains("safe to retry"),
                    "error should indicate cleanup succeeded: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            7,
            "expected 7 SSH calls total: {recorded:?}"
        );
        let del_cmd = &recorded[6].2;
        assert!(
            del_cmd.contains("btrfs subvolume delete"),
            "call[6] should delete staging"
        );
        assert!(
            del_cmd.contains(".new-"),
            "staging path contains .new-: {del_cmd}"
        );
    }

    #[tokio::test]
    async fn test_rollback_step2_failure_names_staging_on_cleanup_fail() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot → ok
            fail(1), // step 2: mv → FAIL
            ok("/"), // findmnt (Fix #93)
            ok(""),  // list nested of staging → empty
            fail(1), // delete staging → also FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            DeployError::Btrfs(msg) => {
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

    #[tokio::test]
    async fn test_rollback_step3_failure_restores_service() {
        // After step-3 fails and the restore succeeds, FINDING 2.16 adds a best-effort
        // staging cleanup (3 extra calls: findmnt, list, delete-staging).
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            ok(""),  // recovery: mv .old → live ok
            ok("/"), // staging cleanup: findmnt (FINDING 2.16)
            ok(""),  // staging cleanup: list nested → empty
            ok(""),  // staging cleanup: delete staging root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .await;
        assert!(result.is_err(), "rollback should fail when step-3 fails");
        match result.unwrap_err() {
            DeployError::Btrfs(msg) => {
                assert!(msg.contains("step-3"), "error must mention step-3: {msg}");
                assert!(
                    msg.contains("service is running") || msg.contains("restored"),
                    "error must confirm service restoration: {msg}"
                );
                // Staging was cleaned up successfully, so error says "safe to retry".
                assert!(
                    msg.contains("safe to retry"),
                    "error must say safe to retry when staging cleanup succeeded: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_rollback_step3_failure_with_failed_recovery_names_both_paths() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            fail(1), // recovery: mv .old → live FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            DeployError::Btrfs(msg) => {
                assert!(msg.contains("step-3"), "error must mention step-3: {msg}");
                assert!(msg.contains(".old"), "error must name .old path: {msg}");
                assert!(msg.contains(".new-"), "error must name staging path: {msg}");
                assert!(
                    msg.contains("DOWN") || msg.contains("Manual intervention"),
                    "error must declare service down: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- #138: multi-subvolume snapshot atomicity ---

    #[tokio::test]
    async fn test_snapshot_first_succeeds_second_fails_rolls_back_created() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // subvolume_exists /data/myapp → exists
            ok(""),  // snapshot /data/myapp → ok
            ok(""),  // subvolume_exists /data/otherapp → exists
            fail(1), // snapshot /data/otherapp → fail
            ok("/"), // findmnt for cleanup (Fix #93)
            ok(""),  // list nested of snap1 → empty
            ok(""),  // delete snap1 root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol(), subvol2()]);
        let result = m.snapshot("deploy", "abc123").await;
        assert!(result.is_err(), "should return Err when any subvol fails");
        let err_msg = match result.unwrap_err() {
            DeployError::Btrfs(msg) => msg,
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("/data/otherapp"),
            "error must name the failing subvolume: {err_msg}"
        );
        assert!(
            err_msg.contains("/data/myapp"),
            "error must name the rolled-back snapshot: {err_msg}"
        );
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 7, "expected 7 SSH calls: {recorded:?}");
        let cleanup_cmd = &recorded[6].2;
        assert!(
            cleanup_cmd.contains("btrfs subvolume delete"),
            "call[6] must be the compensating delete: {cleanup_cmd}"
        );
        assert!(
            cleanup_cmd.contains("/data/myapp/.snapshots/"),
            "compensating delete must target subvol 1's snapshot: {cleanup_cmd}"
        );
    }

    // --- FINDING 2.15: delete_subvolume_tree depth-sort regression ---

    /// Regression for FINDING 2.15: when path length and component depth disagree,
    /// the deeper path must still be deleted first.
    ///
    /// `data/myapp.old/a-subvol-with-a-long-name` — depth 3, length 41
    /// `data/myapp.old/x/y`                        — depth 4, length 20
    ///
    /// Sorting by length would put the depth-3 path first (length 41 > 20),
    /// causing a non-empty-parent delete to fail.  Sorting by component count
    /// puts depth-4 first (correct).
    #[test]
    fn test_delete_subvolume_tree_sort_depth_beats_length() {
        // Paths where byte-length ordering and depth ordering disagree.
        let mut paths = vec![
            "data/myapp.old/a-subvol-with-a-long-name".to_string(), // depth 3, len 41
            "data/myapp.old/x/y".to_string(),                       // depth 4, len 20
        ];
        paths.sort_by_key(|b| std::cmp::Reverse(b.split('/').count()));
        assert_eq!(
            paths[0], "data/myapp.old/x/y",
            "depth-4 path must sort first: {:?}",
            paths
        );
        assert_eq!(
            paths[1], "data/myapp.old/a-subvol-with-a-long-name",
            "depth-3 path must sort second: {:?}",
            paths
        );
    }

    /// Same regression via the full `delete_subvolume_tree` code path,
    /// asserting the emitted delete command order via `recorded_calls`.
    #[tokio::test]
    async fn test_delete_subvolume_tree_depth_order_emits_deeper_first() {
        // The long-name path (depth 3) is listed before the short deep path
        // (depth 4) by `btrfs subvolume list` output, which is the triggering
        // order for the bug.
        let list_output = "\
ID 260 gen 45 top level 256 path data/myapp.old/a-subvol-with-a-long-name\n\
ID 261 gen 46 top level 256 path data/myapp.old/x/y\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"),         // findmnt: mount point is /
            ok(list_output), // list nested subvolumes
            ok(""),          // delete depth-4 first: data/myapp.old/x/y
            ok(""),          // delete depth-3 next: data/myapp.old/a-subvol-with-a-long-name
            ok(""),          // delete root: /data/myapp.old
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.delete_subvolume_tree("/data/myapp.old").await.unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 5, "expected 5 calls");

        let first_delete = &recorded[2].2;
        assert!(
            first_delete.contains("myapp.old/x/y"),
            "depth-4 path ('x/y') must be deleted first: {first_delete}"
        );
        let second_delete = &recorded[3].2;
        assert!(
            second_delete.contains("a-subvol-with-a-long-name"),
            "depth-3 long-name path must be deleted second: {second_delete}"
        );
    }

    // --- FINDING 2.16: rollback step-3 failure cleans up staging ---

    /// Regression for FINDING 2.16: when step-3 fails but live was restored from
    /// .old, the staging subvolume must be cleaned up (best-effort) so the stale
    /// .new-* guard does not block the next retry.
    #[tokio::test]
    async fn test_rollback_step3_failure_attempts_staging_cleanup() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            ok(""),  // recovery: mv .old → live ok
            ok("/"), // findmnt for staging cleanup (Fix #93)
            ok(""),  // list nested of staging → empty
            ok(""),  // delete staging root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .await;
        assert!(result.is_err(), "rollback must fail when step-3 fails");

        let recorded = runner.recorded_calls();
        // 9 calls: stale-old, stale-new, step1, step2, step3, restore, findmnt, list, delete-staging
        assert_eq!(
            recorded.len(),
            9,
            "expected 9 SSH calls including staging cleanup: {recorded:?}"
        );

        // The staging delete must target a .new- path.
        let del_staging = &recorded[8].2;
        assert!(
            del_staging.contains("btrfs subvolume delete"),
            "call[8] must be btrfs subvolume delete: {del_staging}"
        );
        assert!(
            del_staging.contains(".new-"),
            "call[8] must delete the staging .new- path: {del_staging}"
        );

        // The error message must confirm staging was cleaned up (safe to retry).
        let err_msg = match result.unwrap_err() {
            DeployError::Btrfs(msg) => msg,
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("safe to retry"),
            "error must say safe to retry when staging cleanup succeeded: {err_msg}"
        );
        assert!(
            err_msg.contains("step-3"),
            "error must mention step-3: {err_msg}"
        );
    }

    /// When the step-3 best-effort staging cleanup itself fails, the error must
    /// mention the original step-3 failure and instruct manual intervention.
    #[tokio::test]
    async fn test_rollback_step3_failure_staging_cleanup_fail_reflected_in_error() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1), // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            ok(""),  // recovery: mv .old → live ok
            ok("/"), // findmnt for staging cleanup
            ok(""),  // list nested of staging → empty
            fail(1), // delete staging root → FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&["/data/myapp/.snapshots/deploy-abc123-20240101T000000".to_string()])
            .await;
        assert!(result.is_err());
        let err_msg = match result.unwrap_err() {
            DeployError::Btrfs(msg) => msg,
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("step-3"),
            "error must mention step-3: {err_msg}"
        );
        assert!(
            err_msg.contains("manually"),
            "error must instruct manual intervention for staging: {err_msg}"
        );
        assert!(
            err_msg.contains(".new-"),
            "error must name the staging path: {err_msg}"
        );
    }

    // --- THEME 3.5: subvolume_exists infra-error propagation ---

    /// RemoteExit (non-zero remote exit) → Ok(false): genuine "not found" path.
    #[tokio::test]
    async fn test_subvolume_exists_remote_exit_is_not_found() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::RemoteExit {
            node: "host".into(),
            code: 1,
            stderr: String::new(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.subvolume_exists("/data/myapp").await;
        assert!(
            result.is_ok(),
            "RemoteExit must map to Ok(false), not Err: {result:?}"
        );
        assert!(!result.unwrap(), "RemoteExit must map to Ok(false)");
    }

    /// Signaled (infrastructure failure) → Err, not Ok(false).
    #[tokio::test]
    async fn test_subvolume_exists_signaled_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Signaled {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.subvolume_exists("/data/myapp").await;
        assert!(
            result.is_err(),
            "Signaled must propagate as Err, not be swallowed as Ok(false): {result:?}"
        );
    }

    /// Spawn (infrastructure failure) → Err, not Ok(false).
    #[tokio::test]
    async fn test_subvolume_exists_spawn_error_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Spawn {
            node: "host".into(),
            reason: "ssh binary not found".into(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.subvolume_exists("/data/myapp").await;
        assert!(
            result.is_err(),
            "Spawn error must propagate as Err: {result:?}"
        );
    }

    /// Timeout (infrastructure failure) → Err, not Ok(false).
    #[tokio::test]
    async fn test_subvolume_exists_timeout_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.subvolume_exists("/data/myapp").await;
        assert!(result.is_err(), "Timeout must propagate as Err: {result:?}");
    }

    // --- THEME 3.6: stat --printf emits real tab ---

    /// Confirm that `validate_subvolume` emits `stat --printf` (not `stat -c`) so
    /// GNU stat writes a literal tab rather than the two-character sequence `\t`.
    #[tokio::test]
    async fn test_validate_subvolume_stat_uses_printf() {
        // Call 0: subvolume_exists (btrfs subvolume show) → exists
        // Call 1: stat --printf → owner\tgroup
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("deploy\tdeploy")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.validate_subvolume(&subvol()).await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2, "expected 2 calls");
        let stat_cmd = &recorded[1].2;
        assert!(
            stat_cmd.contains("--printf"),
            "stat command must use --printf, not -c: {stat_cmd}"
        );
        assert!(
            !stat_cmd.contains("stat -c"),
            "stat command must not use -c format flag: {stat_cmd}"
        );
    }

    // --- shell_quote ---

    #[test]
    fn test_shell_quote_null_byte_returns_err() {
        let s = "path\x00with-null";
        let result = shell_quote(s);
        assert!(
            result.is_err(),
            "shell_quote must return Err for null-byte input"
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
