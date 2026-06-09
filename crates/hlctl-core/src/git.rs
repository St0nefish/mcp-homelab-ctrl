//! Local git operations on the data-repo working tree.
//!
//! All operations shell out to the system `git` binary via `tokio::process::Command`
//! using `git -C <dir> ...` so the struct can be constructed for any directory
//! without changing the process working directory.

use std::path::PathBuf;

use crate::error::{HlError, Result};

/// A handle to a local git repository rooted at `dir`.
#[derive(Debug, Clone)]
pub struct GitRepo {
    dir: PathBuf,
}

impl GitRepo {
    /// Create a new `GitRepo` pointing at `dir`.  The directory is not
    /// validated here — errors surface on the first git operation.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Run `git -C <dir> <args...>`, returning trimmed stdout on success.
    ///
    /// On non-zero exit, returns `HlError::Git` with the trimmed stderr.
    ///
    /// `kill_on_drop(true)` ensures that if the owning future is cancelled (e.g.
    /// a webhook pull wrapped in a `tokio::time::timeout`), the child git process
    /// is sent SIGKILL rather than being orphaned.  Without this flag, a dropped
    /// future detaches the child from the async runtime and the process
    /// accumulates silently, eventually exhausting process-table slots under
    /// sustained webhook load.
    async fn run_git(&self, args: &[&str]) -> Result<String> {
        let output = tokio::process::Command::new("git")
            .kill_on_drop(true)
            .arg("-C")
            .arg(&self.dir)
            .args(args)
            .output()
            .await
            .map_err(|e| HlError::Git(format!("failed to spawn git: {e}")))?;

        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(HlError::Git(format!("git {args:?} failed: {stderr}")))
        }
    }

    /// `git pull --ff-only` — fast-forward the current branch from remote.
    pub async fn pull(&self) -> Result<()> {
        self.run_git(&["pull", "--ff-only"]).await?;
        Ok(())
    }

    /// `git checkout -b <name>` — create and switch to a new branch.
    pub async fn checkout_new_branch(&self, name: &str) -> Result<()> {
        self.run_git(&["checkout", "-b", name]).await?;
        Ok(())
    }

    /// `git checkout <name>` — switch to an existing branch or ref.
    pub async fn checkout(&self, name: &str) -> Result<()> {
        self.run_git(&["checkout", name]).await?;
        Ok(())
    }

    /// `git add <pathspec>` — stage changes matching `pathspec`.
    pub async fn add(&self, pathspec: &str) -> Result<()> {
        self.run_git(&["add", pathspec]).await?;
        Ok(())
    }

    /// `git commit -m <message>` — record staged changes with `message`.
    pub async fn commit(&self, message: &str) -> Result<()> {
        self.run_git(&["commit", "-m", message]).await?;
        Ok(())
    }

    /// `git push -u origin <branch>` — push `branch` and set its upstream.
    pub async fn push(&self, branch: &str) -> Result<()> {
        self.run_git(&["push", "-u", "origin", branch]).await?;
        Ok(())
    }

    /// Returns the name of the current branch via `git rev-parse --abbrev-ref HEAD`.
    pub async fn current_branch(&self) -> Result<String> {
        self.run_git(&["rev-parse", "--abbrev-ref", "HEAD"]).await
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: run a bare `std::process::Command` inside a temp dir.
    fn git_sync(dir: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git command failed to spawn");
        assert!(status.success(), "git {args:?} exited non-zero");
    }

    /// Initialize a minimal git repo with one commit so that operations like
    /// `current_branch` have something to return.
    fn init_repo(dir: &std::path::Path) {
        git_sync(dir, &["init"]);
        git_sync(dir, &["config", "user.email", "test@example.com"]);
        git_sync(dir, &["config", "user.name", "Test User"]);
        // Create an initial commit so HEAD points to a real branch.
        std::fs::write(dir.join("README.md"), "hello").expect("write failed");
        git_sync(dir, &["add", "README.md"]);
        git_sync(dir, &["commit", "-m", "init"]);
    }

    #[test]
    fn construction_does_not_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let _repo = GitRepo::new(tmp.path());
    }

    #[tokio::test]
    async fn current_branch_returns_non_empty_string() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());

        let repo = GitRepo::new(tmp.path());
        let branch = repo
            .current_branch()
            .await
            .expect("current_branch should succeed on an initialized repo");

        assert!(!branch.is_empty(), "branch name must not be empty");
    }

    #[tokio::test]
    async fn add_commit_changes_current_branch_head() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());

        let repo = GitRepo::new(tmp.path());

        // Write a new file, stage and commit it.
        std::fs::write(tmp.path().join("changelog.md"), "entry").unwrap();
        repo.add("changelog.md").await.expect("add should succeed");
        repo.commit("add changelog entry")
            .await
            .expect("commit should succeed");

        // After commit, current_branch should still resolve cleanly.
        let branch = repo.current_branch().await.expect("current_branch ok");
        assert!(!branch.is_empty());
    }

    #[tokio::test]
    async fn checkout_new_branch_and_back() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());

        let repo = GitRepo::new(tmp.path());
        let original = repo.current_branch().await.unwrap();

        repo.checkout_new_branch("feature/test")
            .await
            .expect("checkout_new_branch should succeed");

        let new_branch = repo.current_branch().await.unwrap();
        assert_eq!(new_branch, "feature/test");

        // Switch back.
        repo.checkout(&original)
            .await
            .expect("checkout should succeed");
        let back = repo.current_branch().await.unwrap();
        assert_eq!(back, original);
    }

    #[tokio::test]
    async fn run_git_returns_error_on_bad_dir() {
        let repo = GitRepo::new("/tmp/nonexistent-hlctl-core-test-dir-xyz");
        let result = repo.current_branch().await;
        assert!(result.is_err(), "should fail on non-git directory");
        if let Err(HlError::Git(msg)) = result {
            assert!(!msg.is_empty(), "error message should not be empty: {msg}");
        } else {
            panic!("expected HlError::Git");
        }
    }
}
