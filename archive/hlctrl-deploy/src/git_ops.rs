//! Async git operations for the deploy engine.
//!
//! All six core functions use `tokio::process::Command` so they can be
//! awaited without blocking the runtime thread.  `WorkingTreeGuard` (RAII
//! restore-on-drop) is also defined here; its `Drop` impl uses the blocking
//! `std::process::Command` — a local `git checkout` completes in milliseconds
//! and does not touch the network, so a brief synchronous subprocess in Drop
//! is acceptable and much simpler than spawning an async task from a
//! destructor.
//!
//! # Whitespace
//!
//! A local subprocess is a transport in the sense of
//! [`hlctrl_core::line`]: nothing strips its output before this module does,
//! so these functions occupy the same position `classify_output` occupies for
//! SSH. They therefore remove **one** line ending with
//! [`strip_line_ending`] and nothing else. Whole-output values (a SHA) are
//! stripped once here; row values (a pathname from `--name-only`) are left to
//! `str::lines()`, which applies the same rule per row. Neither is trimmed
//! afterwards — a pathname's last byte may legitimately be a space, and git
//! does not quote one.

use std::path::Path;

use hlctrl_core::line::strip_line_ending;
use tokio::process::Command;

use crate::error::DeployError;
use crate::output;

/// Validate that `sha` is a full 40-character lowercase hex SHA-1.
///
/// Returns `Ok(())` when valid, or a [`DeployError::Git`] whose message
/// names the value so callers can surface it in user-facing errors.
pub fn validate_sha(sha: &str) -> Result<(), DeployError> {
    let valid = sha.len() == 40 && sha.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    if valid {
        Ok(())
    } else {
        Err(DeployError::Git(format!(
            "invalid SHA-1 (must be 40 lowercase hex chars): {sha:?}"
        )))
    }
}

/// Returns `true` when the tree under `path` differs between `from_sha` and
/// `to_sha`, `false` when it is identical.
pub async fn tree_changed(
    path: &str,
    from_sha: &str,
    to_sha: &str,
    cwd: Option<&Path>,
) -> Result<bool, DeployError> {
    validate_sha(from_sha)?;
    validate_sha(to_sha)?;
    let mut cmd = Command::new("git");
    cmd.args(["diff", "--quiet", from_sha, to_sha, "--", path]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    match cmd.output().await {
        Ok(output) => match output.status.code() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            Some(code) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Err(DeployError::Git(format!(
                    "git diff failed with exit code {code}: {stderr}"
                )))
            }
            None => Err(DeployError::Git("git diff killed by signal".into())),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(DeployError::Git("git command not found".into()))
        }
        Err(e) => Err(DeployError::Git(format!("git diff failed: {e}"))),
    }
}

/// Resolve `HEAD` in the current working directory (or `cwd` if provided).
pub async fn get_current_sha(cwd: Option<&Path>) -> Result<String, DeployError> {
    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", "HEAD"]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .await
        .map_err(|e| DeployError::Git(format!("Failed to run git: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployError::Git(format!(
            "Failed to get current SHA: {stderr}"
        )));
    }

    Ok(strip_line_ending(&String::from_utf8_lossy(&output.stdout)).to_string())
}

/// Resolve the parent of `sha` (`sha^`).
///
/// Returns `Ok(None)` for an initial commit (no parent); returns `Err` for
/// other failures (not in a git repo, IO error, etc.).
pub async fn get_parent_sha(sha: &str, cwd: Option<&Path>) -> Result<Option<String>, DeployError> {
    validate_sha(sha)?;
    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", &format!("{sha}^")]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .await
        .map_err(|e| DeployError::Git(format!("Failed to run git: {e}")))?;

    if output.status.success() {
        Ok(Some(
            strip_line_ending(&String::from_utf8_lossy(&output.stdout)).to_string(),
        ))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Exit 128 with "unknown revision" or "bad revision" means the commit
        // has no parent (initial commit) — that is Ok(None).
        // Any other failure (not a repo, corrupted objects, etc.) is a real
        // error that must not be swallowed.
        if stderr.contains("unknown revision") || stderr.contains("bad revision") {
            Ok(None)
        } else {
            Err(DeployError::Git(format!("git rev-parse failed: {stderr}")))
        }
    }
}

/// Return the list of files changed between `from_sha` and `to_sha`.
///
/// One pathname per row, each row taken verbatim from `str::lines()`. git
/// only C-quotes a pathname containing control or non-ASCII bytes, so a name
/// ending in a space arrives unquoted and that space is part of the name —
/// the rows are not trimmed.
pub async fn get_changed_files(
    from_sha: &str,
    to_sha: &str,
    cwd: Option<&Path>,
) -> Result<Vec<String>, DeployError> {
    validate_sha(from_sha)?;
    validate_sha(to_sha)?;
    let mut cmd = Command::new("git");
    cmd.args(["diff", "--name-only", from_sha, to_sha]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .await
        .map_err(|e| DeployError::Git(format!("git diff --name-only failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployError::Git(format!(
            "git diff --name-only failed: {stderr}"
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect())
}

/// Restore `path` in the working tree to its state at `sha`.
///
/// Equivalent to `git checkout <sha> -- <path>`.
pub async fn checkout_path(sha: &str, path: &str, cwd: Option<&Path>) -> Result<(), DeployError> {
    validate_sha(sha)?;
    let mut cmd = Command::new("git");
    cmd.args(["checkout", sha, "--", path]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .await
        .map_err(|e| DeployError::Git(format!("git checkout failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployError::Git(format!("git checkout failed: {stderr}")));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// WorkingTreeGuard
// ---------------------------------------------------------------------------

/// RAII guard that restores `path` in the git working tree to `restore_sha`
/// when dropped.
///
/// This ensures that even if a rollback procedure returns early (error or
/// panic), the working tree is left at the original SHA rather than stranded
/// at the rollback target.
///
/// # Drop semantics
///
/// The `Drop` impl uses `std::process::Command` (synchronous) rather than
/// `tokio::process::Command` (async).  This is intentional: a local
/// `git checkout` completes in milliseconds and involves no network I/O,
/// so a brief blocking subprocess in `Drop` is safe and far simpler than
/// bridging an async future from a destructor.  The alternative —
/// `tokio::runtime::Handle::current().block_on(...)` — would panic when
/// called from a context where the runtime is already shutting down.
///
/// # DS-6 — Tokio worker-thread blocking
///
/// When `Drop` fires inside a Tokio async task the synchronous subprocess
/// briefly occupies a worker thread.  Because this is a purely **local**
/// `git checkout` (no network I/O, no remote SSH) the latency is bounded
/// to a few milliseconds even on large repos, making the impact negligible
/// in practice.
///
/// The decision to keep synchronous `std::process::Command` in `Drop` is
/// deliberate:
/// - `tokio::task::spawn_blocking` cannot be awaited from `Drop`.
/// - `Handle::try_current().block_on(...)` panics when the runtime is
///   shutting down (e.g., if the guard is held across a task boundary).
/// - The blocking window is short and bounded — no remote I/O, no network.
///
/// If the checkout ever becomes slow enough to matter (e.g., very large
/// monorepo on a slow disk), the correct fix is to perform the restore
/// explicitly **before** dropping the guard (call `std::mem::forget(guard)`
/// after an awaited async checkout), rather than attempting async-in-drop.
pub struct WorkingTreeGuard<'a> {
    pub restore_sha: String,
    pub path: String,
    pub cwd: &'a Path,
}

impl<'a> WorkingTreeGuard<'a> {
    pub fn new(restore_sha: &str, path: &str, cwd: &'a Path) -> Self {
        Self {
            restore_sha: restore_sha.to_string(),
            path: path.to_string(),
            cwd,
        }
    }
}

impl Drop for WorkingTreeGuard<'_> {
    fn drop(&mut self) {
        // SYNC: local `git checkout` is fast (no network), so std::process here
        // is fine — see struct-level doc comment.
        let result = validate_sha(&self.restore_sha).and_then(|()| {
            let output = std::process::Command::new("git")
                .args(["checkout", &self.restore_sha, "--", &self.path])
                .current_dir(self.cwd)
                .output()
                .map_err(|e| DeployError::Git(format!("git checkout failed: {e}")))?;
            if output.status.success() {
                Ok(())
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Err(DeployError::Git(format!("git checkout failed: {stderr}")))
            }
        });
        if let Err(e) = result {
            output::log_warn(&format!(
                "WorkingTreeGuard: failed to restore working tree to {}: {e}",
                &self.restore_sha[..8.min(self.restore_sha.len())]
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_repo() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();

        let run = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(path)
                .output()
                .unwrap()
        };

        run(&["init"]);
        run(&["config", "user.email", "test@test.com"]);
        run(&["config", "user.name", "Test"]);

        std::fs::write(path.join("file.txt"), "initial content").unwrap();
        run(&["add", "file.txt"]);
        run(&["commit", "-m", "initial"]);

        let output = run(&["rev-parse", "HEAD"]);
        let sha = String::from_utf8_lossy(&output.stdout).trim().to_string();

        (dir, sha)
    }

    fn make_second_commit(dir: &tempfile::TempDir) -> String {
        let path = dir.path();
        std::fs::write(path.join("file.txt"), "changed content").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(path)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "second"])
            .current_dir(path)
            .output()
            .unwrap();
        let output = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    // --- get_current_sha ---

    #[tokio::test]
    async fn get_current_sha_returns_40_char_hex() {
        let (dir, _) = make_test_repo();
        let sha = get_current_sha(Some(dir.path())).await.unwrap();
        assert_eq!(sha.len(), 40);
        assert!(sha.chars().all(|c| c.is_ascii_hexdigit()), "not hex: {sha}");
    }

    #[tokio::test]
    async fn get_current_sha_matches_committed_sha() {
        let (dir, expected_sha) = make_test_repo();
        let sha = get_current_sha(Some(dir.path())).await.unwrap();
        assert_eq!(sha, expected_sha);
    }

    #[tokio::test]
    async fn get_current_sha_fails_outside_repo() {
        let dir = tempfile::tempdir().unwrap();
        let result = get_current_sha(Some(dir.path())).await;
        assert!(result.is_err(), "expected error outside git repo");
    }

    // --- get_parent_sha ---

    #[tokio::test]
    async fn get_parent_sha_returns_parent_for_second_commit() {
        let (dir, sha1) = make_test_repo();
        let sha2 = make_second_commit(&dir);
        let parent = get_parent_sha(&sha2, Some(dir.path())).await.unwrap();
        assert_eq!(parent, Some(sha1));
    }

    #[tokio::test]
    async fn get_parent_sha_returns_none_for_initial_commit() {
        let (dir, sha1) = make_test_repo();
        let parent = get_parent_sha(&sha1, Some(dir.path())).await.unwrap();
        assert_eq!(parent, None);
    }

    #[tokio::test]
    async fn get_parent_sha_returns_err_on_non_git_repo_error() {
        let non_repo = tempfile::tempdir().unwrap();
        let fake_sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        let result = get_parent_sha(fake_sha, Some(non_repo.path())).await;
        assert!(
            result.is_err(),
            "expected Err when git is run outside a repository, got: {result:?}"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("git rev-parse failed"),
            "error message should mention failure: {msg}"
        );
    }

    // --- tree_changed ---

    #[tokio::test]
    async fn tree_changed_true_when_files_differ() {
        let (dir, sha1) = make_test_repo();
        let sha2 = make_second_commit(&dir);
        let changed = tree_changed("file.txt", &sha1, &sha2, Some(dir.path()))
            .await
            .unwrap();
        assert!(changed, "expected tree_changed to be true");
    }

    #[tokio::test]
    async fn tree_changed_false_for_same_sha() {
        let (dir, sha1) = make_test_repo();
        let changed = tree_changed("file.txt", &sha1, &sha1, Some(dir.path()))
            .await
            .unwrap();
        assert!(!changed, "expected tree_changed to be false for same SHA");
    }

    #[tokio::test]
    async fn tree_changed_fails_on_bad_sha() {
        let (dir, _) = make_test_repo();
        let result =
            tree_changed("file.txt", "invalid_sha", "invalid_sha2", Some(dir.path())).await;
        assert!(result.is_err(), "expected error for invalid SHA");
    }

    #[tokio::test]
    async fn tree_changed_subpath_specific_detection() {
        let (dir, sha1) = make_test_repo();
        let path = dir.path();

        std::fs::create_dir_all(path.join("subdir")).unwrap();
        std::fs::write(path.join("subdir/file.txt"), "sub content").unwrap();
        std::fs::create_dir_all(path.join("otherdir")).unwrap();
        std::fs::write(path.join("otherdir/file.txt"), "other content").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(path)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "add subdirs"])
            .current_dir(path)
            .output()
            .unwrap();
        let output = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let sha_base = String::from_utf8_lossy(&output.stdout).trim().to_string();

        std::fs::write(path.join("subdir/file.txt"), "modified sub content").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(path)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "modify subdir"])
            .current_dir(path)
            .output()
            .unwrap();
        let output = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let sha_new = String::from_utf8_lossy(&output.stdout).trim().to_string();

        let subdir_changed = tree_changed("subdir", &sha_base, &sha_new, Some(path))
            .await
            .unwrap();
        assert!(subdir_changed, "expected subdir to be changed");

        let otherdir_changed = tree_changed("otherdir", &sha_base, &sha_new, Some(path))
            .await
            .unwrap();
        assert!(!otherdir_changed, "expected otherdir to be unchanged");

        let _ = sha1;
    }

    // --- get_changed_files ---

    #[tokio::test]
    async fn get_changed_files_returns_file_list() {
        let (dir, sha1) = make_test_repo();
        let sha2 = make_second_commit(&dir);
        let files = get_changed_files(&sha1, &sha2, Some(dir.path()))
            .await
            .unwrap();
        assert!(
            files.contains(&"file.txt".to_string()),
            "expected file.txt in changed files, got: {files:?}"
        );
    }

    /// git C-quotes a pathname only for control or non-ASCII bytes, so a name
    /// ending in a space arrives as its own last row, space included. Trimming
    /// the output would rename it to a path that may also exist, and the
    /// per-path deploy filters would then answer about the wrong file.
    #[tokio::test]
    async fn get_changed_files_preserves_trailing_space_in_pathname() {
        let (dir, sha1) = make_test_repo();
        let path = dir.path();

        // Sorts last, so its trailing space is the final byte of the output —
        // exactly the byte a whole-output trim removes.
        let odd_name = "zz-endspace ";
        std::fs::write(path.join(odd_name), "x").unwrap();
        std::process::Command::new("git")
            .args(["add", "-A"])
            .current_dir(path)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "add odd name"])
            .current_dir(path)
            .output()
            .unwrap();
        let output = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let sha2 = String::from_utf8_lossy(&output.stdout).trim().to_string();

        let files = get_changed_files(&sha1, &sha2, Some(path)).await.unwrap();
        assert!(
            files.contains(&odd_name.to_string()),
            "trailing space was stripped from the pathname, got: {files:?}"
        );
    }

    #[tokio::test]
    async fn get_changed_files_empty_for_same_sha() {
        let (dir, sha1) = make_test_repo();
        let files = get_changed_files(&sha1, &sha1, Some(dir.path()))
            .await
            .unwrap();
        assert!(files.is_empty(), "expected no changed files for same SHA");
    }

    #[tokio::test]
    async fn get_changed_files_fails_on_bad_sha() {
        let (dir, _) = make_test_repo();
        let result = get_changed_files("invalid_sha", "also_invalid", Some(dir.path())).await;
        assert!(result.is_err(), "expected error for invalid SHA");
    }

    #[tokio::test]
    async fn get_changed_files_rejects_invalid_sha_before_subprocess() {
        let bad_shas: &[&str] = &[
            "not-a-sha",
            "abc",
            "",
            "../etc/passwd/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "$(id)aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for sha in bad_shas {
            let result =
                get_changed_files(sha, "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2", None).await;
            assert!(result.is_err(), "expected Err for sha {sha:?}");
            match result.unwrap_err() {
                DeployError::Git(_) => {}
                e => panic!("expected Git variant for sha {sha:?}, got: {e}"),
            }
        }
    }

    // --- checkout_path ---

    #[tokio::test]
    async fn checkout_path_restores_old_file_content() {
        let (dir, sha1) = make_test_repo();
        let _sha2 = make_second_commit(&dir);
        let path = dir.path();

        checkout_path(&sha1, "file.txt", Some(path)).await.unwrap();

        let content = std::fs::read_to_string(path.join("file.txt")).unwrap();
        assert_eq!(content, "initial content");
    }

    #[tokio::test]
    async fn checkout_path_fails_on_bad_sha() {
        let (dir, _) = make_test_repo();
        let result = checkout_path("invalid_sha", "file.txt", Some(dir.path())).await;
        assert!(result.is_err(), "expected error for invalid SHA");
    }

    #[tokio::test]
    async fn checkout_path_rejects_invalid_sha_before_subprocess() {
        let bad_shas = [
            "not-a-sha",
            "abc",
            "",
            "$(rm -rf /)aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for sha in &bad_shas {
            let result = checkout_path(sha, "file.txt", None).await;
            assert!(result.is_err(), "expected Err for sha {sha:?}");
            match result.unwrap_err() {
                DeployError::Git(_) => {}
                e => panic!("expected Git variant for sha {sha:?}, got: {e}"),
            }
        }
    }

    // --- tree_changed SHA validation ---

    #[tokio::test]
    async fn tree_changed_rejects_invalid_sha_before_subprocess() {
        let valid = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        let bad_shas = [
            "not-a-sha",
            "abc",
            "",
            ";evil aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for sha in &bad_shas {
            let result = tree_changed(".", sha, valid, None).await;
            assert!(result.is_err(), "from_sha {sha:?} should fail");
            let result = tree_changed(".", valid, sha, None).await;
            assert!(result.is_err(), "to_sha {sha:?} should fail");
            let result = tree_changed(".", sha, sha, None).await;
            assert!(result.is_err(), "both invalid {sha:?} should fail");
        }
    }

    // --- get_parent_sha SHA validation ---

    #[tokio::test]
    async fn get_parent_sha_rejects_invalid_sha_before_subprocess() {
        let bad_shas = [
            "not-a-sha",
            "abc",
            "",
            "$(evil)aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for sha in &bad_shas {
            let result = get_parent_sha(sha, None).await;
            assert!(result.is_err(), "expected Err for sha {sha:?}");
            match result.unwrap_err() {
                DeployError::Git(_) => {}
                e => panic!("expected Git variant for sha {sha:?}, got: {e}"),
            }
        }
    }

    // --- validate_sha ---

    #[test]
    fn validate_sha_accepts_valid_40_char_hex() {
        assert!(validate_sha("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2").is_ok());
        assert!(validate_sha("0000000000000000000000000000000000000000").is_ok());
        assert!(validate_sha("ffffffffffffffffffffffffffffffffffffffff").is_ok());
    }

    #[test]
    fn validate_sha_rejects_too_short() {
        let result = validate_sha("abc123");
        assert!(result.is_err(), "expected error for short SHA");
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("abc123"), "error should name the bad value");
    }

    #[test]
    fn validate_sha_rejects_too_long() {
        let long = "a".repeat(41);
        let result = validate_sha(&long);
        assert!(result.is_err(), "expected error for long SHA");
    }

    #[test]
    fn validate_sha_rejects_uppercase() {
        let result = validate_sha("A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2");
        assert!(result.is_err(), "expected error for uppercase SHA");
    }

    #[test]
    fn validate_sha_rejects_non_hex_chars() {
        let result = validate_sha("g1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2");
        assert!(result.is_err(), "expected error for non-hex character");
    }

    #[test]
    fn validate_sha_rejects_empty_string() {
        let result = validate_sha("");
        assert!(result.is_err(), "expected error for empty string");
    }

    // --- cwd handling ---

    #[tokio::test]
    async fn explicit_cwd_works() {
        let (dir, sha) = make_test_repo();
        let result = get_current_sha(Some(dir.path())).await.unwrap();
        assert_eq!(result, sha);
    }

    #[tokio::test]
    async fn none_cwd_uses_process_cwd() {
        let result = get_current_sha(None).await;
        match result {
            Ok(sha) => {
                assert_eq!(sha.len(), 40);
                assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));
            }
            Err(DeployError::Git(_)) => { /* acceptable: process cwd is not a git repo */ }
            Err(e) => panic!("unexpected error variant: {e}"),
        }
    }
}
