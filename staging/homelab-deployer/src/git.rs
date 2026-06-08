use std::path::Path;
use std::process::Command;

use crate::error::DeployerError;

/// Validate that `sha` is a full 40-character lowercase hex SHA-1.
///
/// Returns `Ok(())` when valid, or a [`DeployerError::Git`] whose message
/// names the value so callers can surface it in user-facing errors.
pub fn validate_sha(sha: &str) -> Result<(), DeployerError> {
    let valid = sha.len() == 40 && sha.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    if valid {
        Ok(())
    } else {
        Err(DeployerError::Git(format!(
            "invalid SHA-1 (must be 40 lowercase hex chars): {sha:?}"
        )))
    }
}

pub fn tree_changed(
    path: &str,
    from_sha: &str,
    to_sha: &str,
    cwd: Option<&Path>,
) -> Result<bool, DeployerError> {
    // Reject invalid SHAs before spawning any subprocess.
    validate_sha(from_sha)?;
    validate_sha(to_sha)?;
    let mut cmd = Command::new("git");
    cmd.args(["diff", "--quiet", from_sha, to_sha, "--", path]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    match cmd.output() {
        Ok(output) => match output.status.code() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            Some(code) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Err(DeployerError::Git(format!(
                    "git diff failed with exit code {code}: {stderr}"
                )))
            }
            None => Err(DeployerError::Git("git diff killed by signal".into())),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(DeployerError::Git("git command not found".into()))
        }
        Err(e) => Err(DeployerError::Git(format!("git diff failed: {e}"))),
    }
}

pub fn get_current_sha(cwd: Option<&Path>) -> Result<String, DeployerError> {
    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", "HEAD"]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .map_err(|e| DeployerError::Git(format!("Failed to run git: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployerError::Git(format!(
            "Failed to get current SHA: {stderr}"
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn get_parent_sha(sha: &str, cwd: Option<&Path>) -> Result<Option<String>, DeployerError> {
    // Reject invalid SHAs before spawning any subprocess.
    validate_sha(sha)?;
    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", &format!("{sha}^")]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .map_err(|e| DeployerError::Git(format!("Failed to run git: {e}")))?;

    if output.status.success() {
        Ok(Some(
            String::from_utf8_lossy(&output.stdout).trim().to_string(),
        ))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Exit 128 with "unknown revision" or "bad revision" in stderr means
        // the commit has no parent (e.g. initial commit) — that is Ok(None).
        // Any other failure (network issues, corrupted repo, etc.) is a real
        // error that we must not swallow.
        if stderr.contains("unknown revision") || stderr.contains("bad revision") {
            Ok(None)
        } else {
            Err(DeployerError::Git(format!(
                "git rev-parse failed: {stderr}"
            )))
        }
    }
}

pub fn get_changed_files(
    from_sha: &str,
    to_sha: &str,
    cwd: Option<&Path>,
) -> Result<Vec<String>, DeployerError> {
    // Reject invalid SHAs before spawning any subprocess.
    validate_sha(from_sha)?;
    validate_sha(to_sha)?;
    let mut cmd = Command::new("git");
    cmd.args(["diff", "--name-only", from_sha, to_sha]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .map_err(|e| DeployerError::Git(format!("git diff --name-only failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployerError::Git(format!(
            "git diff --name-only failed: {stderr}"
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .trim()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect())
}

pub fn checkout_path(sha: &str, path: &str, cwd: Option<&Path>) -> Result<(), DeployerError> {
    // Reject invalid SHAs before spawning any subprocess.
    validate_sha(sha)?;
    let mut cmd = Command::new("git");
    cmd.args(["checkout", sha, "--", path]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .map_err(|e| DeployerError::Git(format!("git checkout failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployerError::Git(format!("git checkout failed: {stderr}")));
    }

    Ok(())
}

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

    #[test]
    fn get_current_sha_returns_40_char_hex() {
        let (dir, _) = make_test_repo();
        let sha = get_current_sha(Some(dir.path())).unwrap();
        assert_eq!(sha.len(), 40);
        assert!(sha.chars().all(|c| c.is_ascii_hexdigit()), "not hex: {sha}");
    }

    #[test]
    fn get_current_sha_matches_committed_sha() {
        let (dir, expected_sha) = make_test_repo();
        let sha = get_current_sha(Some(dir.path())).unwrap();
        assert_eq!(sha, expected_sha);
    }

    #[test]
    fn get_current_sha_fails_outside_repo() {
        let dir = tempfile::tempdir().unwrap();
        let result = get_current_sha(Some(dir.path()));
        assert!(result.is_err(), "expected error outside git repo");
    }

    // --- get_parent_sha ---

    #[test]
    fn get_parent_sha_returns_parent_for_second_commit() {
        let (dir, sha1) = make_test_repo();
        let sha2 = make_second_commit(&dir);
        let parent = get_parent_sha(&sha2, Some(dir.path())).unwrap();
        assert_eq!(parent, Some(sha1));
    }

    #[test]
    fn get_parent_sha_returns_none_for_initial_commit() {
        let (dir, sha1) = make_test_repo();
        let parent = get_parent_sha(&sha1, Some(dir.path())).unwrap();
        assert_eq!(parent, None);
    }

    /// #154 — get_parent_sha must return Err on a non-"unknown revision" git
    /// failure (e.g. running outside a git repository), not Ok(None).
    #[test]
    fn get_parent_sha_returns_err_on_non_git_repo_error() {
        // A temporary directory with no .git/ yields:
        //   "fatal: not a git repository …"
        // which does NOT contain "unknown revision" or "bad revision", so the
        // improved implementation must surface it as Err rather than swallowing
        // it silently as Ok(None).
        let non_repo = tempfile::tempdir().unwrap();
        // Use a syntactically valid (but fake) SHA so git attempts the lookup.
        let fake_sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        let result = get_parent_sha(fake_sha, Some(non_repo.path()));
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

    #[test]
    fn tree_changed_true_when_files_differ() {
        let (dir, sha1) = make_test_repo();
        let sha2 = make_second_commit(&dir);
        let changed = tree_changed("file.txt", &sha1, &sha2, Some(dir.path())).unwrap();
        assert!(changed, "expected tree_changed to be true");
    }

    #[test]
    fn tree_changed_false_for_same_sha() {
        let (dir, sha1) = make_test_repo();
        let changed = tree_changed("file.txt", &sha1, &sha1, Some(dir.path())).unwrap();
        assert!(!changed, "expected tree_changed to be false for same SHA");
    }

    #[test]
    fn tree_changed_fails_on_bad_sha() {
        let (dir, _) = make_test_repo();
        let result = tree_changed("file.txt", "invalid_sha", "invalid_sha2", Some(dir.path()));
        assert!(result.is_err(), "expected error for invalid SHA");
    }

    #[test]
    fn tree_changed_subpath_specific_detection() {
        let (dir, sha1) = make_test_repo();
        let path = dir.path();

        // Create a subdir file and commit it as sha1 baseline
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

        // Now change only subdir/file.txt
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

        // subdir should show as changed
        let subdir_changed = tree_changed("subdir", &sha_base, &sha_new, Some(path)).unwrap();
        assert!(subdir_changed, "expected subdir to be changed");

        // otherdir should NOT show as changed
        let otherdir_changed = tree_changed("otherdir", &sha_base, &sha_new, Some(path)).unwrap();
        assert!(!otherdir_changed, "expected otherdir to be unchanged");

        // Keep sha1 in scope so it's not dropped early
        let _ = sha1;
    }

    // --- get_changed_files ---

    #[test]
    fn get_changed_files_returns_file_list() {
        let (dir, sha1) = make_test_repo();
        let sha2 = make_second_commit(&dir);
        let files = get_changed_files(&sha1, &sha2, Some(dir.path())).unwrap();
        assert!(
            files.contains(&"file.txt".to_string()),
            "expected file.txt in changed files, got: {files:?}"
        );
    }

    #[test]
    fn get_changed_files_empty_for_same_sha() {
        let (dir, sha1) = make_test_repo();
        let files = get_changed_files(&sha1, &sha1, Some(dir.path())).unwrap();
        assert!(files.is_empty(), "expected no changed files for same SHA");
    }

    #[test]
    fn get_changed_files_fails_on_bad_sha() {
        let (dir, _) = make_test_repo();
        let result = get_changed_files("invalid_sha", "also_invalid", Some(dir.path()));
        assert!(result.is_err(), "expected error for invalid SHA");
    }

    /// #157 R4#7 — get_changed_files validates SHA before spawning subprocess.
    /// Metacharacters, short strings, and empty inputs must all return Git Err.
    #[test]
    fn get_changed_files_rejects_invalid_sha_before_subprocess() {
        let bad_shas: &[&str] = &[
            "not-a-sha",
            "abc",
            "",
            "../etc/passwd/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "$(id)aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for sha in bad_shas {
            let result = get_changed_files(sha, "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2", None);
            assert!(result.is_err(), "expected Err for sha {sha:?}");
            match result.unwrap_err() {
                DeployerError::Git(_) => {}
                e => panic!("expected Git variant for sha {sha:?}, got: {e}"),
            }
        }
    }

    // --- checkout_path ---

    #[test]
    fn checkout_path_restores_old_file_content() {
        let (dir, sha1) = make_test_repo();
        let _sha2 = make_second_commit(&dir);
        let path = dir.path();

        // After second commit, file.txt has "changed content"
        // Checkout the old SHA for file.txt
        checkout_path(&sha1, "file.txt", Some(path)).unwrap();

        let content = std::fs::read_to_string(path.join("file.txt")).unwrap();
        assert_eq!(content, "initial content");
    }

    #[test]
    fn checkout_path_fails_on_bad_sha() {
        let (dir, _) = make_test_repo();
        let result = checkout_path("invalid_sha", "file.txt", Some(dir.path()));
        assert!(result.is_err(), "expected error for invalid SHA");
    }

    /// #157 R4#7 — checkout_path validates SHA before spawning subprocess.
    #[test]
    fn checkout_path_rejects_invalid_sha_before_subprocess() {
        let bad_shas = [
            "not-a-sha",
            "abc",
            "",
            "$(rm -rf /)aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for sha in &bad_shas {
            let result = checkout_path(sha, "file.txt", None);
            assert!(result.is_err(), "expected Err for sha {sha:?}");
            match result.unwrap_err() {
                DeployerError::Git(_) => {}
                e => panic!("expected Git variant for sha {sha:?}, got: {e}"),
            }
        }
    }

    /// #157 R4#7 — tree_changed validates both SHAs before spawning subprocess.
    #[test]
    fn tree_changed_rejects_invalid_sha_before_subprocess() {
        let valid = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        let bad_shas = [
            "not-a-sha",
            "abc",
            "",
            ";evil aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for sha in &bad_shas {
            // Invalid from_sha
            let result = tree_changed(".", sha, valid, None);
            assert!(result.is_err(), "from_sha {sha:?} should fail");
            // Invalid to_sha
            let result = tree_changed(".", valid, sha, None);
            assert!(result.is_err(), "to_sha {sha:?} should fail");
            // Both invalid
            let result = tree_changed(".", sha, sha, None);
            assert!(result.is_err(), "both invalid {sha:?} should fail");
        }
    }

    /// #157 R4#7 — get_parent_sha validates SHA before spawning subprocess.
    #[test]
    fn get_parent_sha_rejects_invalid_sha_before_subprocess() {
        let bad_shas = [
            "not-a-sha",
            "abc",
            "",
            "$(evil)aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for sha in &bad_shas {
            let result = get_parent_sha(sha, None);
            assert!(result.is_err(), "expected Err for sha {sha:?}");
            match result.unwrap_err() {
                DeployerError::Git(_) => {}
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

    #[test]
    fn explicit_cwd_works() {
        let (dir, sha) = make_test_repo();
        // Pass Some(path) explicitly — this should succeed and return the correct SHA
        let result = get_current_sha(Some(dir.path())).unwrap();
        assert_eq!(result, sha);
    }

    #[test]
    fn none_cwd_uses_process_cwd() {
        // The test process cwd may or may not be a git repo.
        // We just verify the function runs without panicking and either
        // succeeds (returns a SHA) or fails gracefully with a DeployerError.
        let result = get_current_sha(None);
        match result {
            Ok(sha) => {
                assert_eq!(sha.len(), 40);
                assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));
            }
            Err(DeployerError::Git(_)) => { /* acceptable: process cwd is not a git repo */ }
            Err(e) => panic!("unexpected error variant: {e}"),
        }
    }
}
