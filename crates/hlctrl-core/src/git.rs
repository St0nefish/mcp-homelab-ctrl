//! Local git operations on the data-repo working tree.
//!
//! All operations shell out to the system `git` binary via `tokio::process::Command`
//! using `git -C <dir> ...` so the struct can be constructed for any directory
//! without changing the process working directory.

use std::path::PathBuf;

use crate::error::{HlError, Result};
use crate::line::strip_line_ending;

// ---------------------------------------------------------------------------
// Push failure classification
// ---------------------------------------------------------------------------

/// Classification of a git push failure for the direct-push changelog landing.
#[derive(Debug, PartialEq, Eq)]
pub enum PushFailureKind {
    /// The remote rejected the push via a pre-receive hook.  This is a
    /// **permanent** server-side decision (e.g. markdown schema validation) —
    /// do NOT retry.
    HookRejected,
    /// The remote has newer commits that were not in the local branch when the
    /// push was attempted (a concurrent push landed first).  **Retryable** via
    /// `git pull --rebase`.
    NonFastForward,
    /// Some other push error (network failure, auth, etc.).
    Other,
}

/// Classify the stderr produced by a failing `git push` into a
/// [`PushFailureKind`].
///
/// # Pattern rationale
/// - **Hook rejection**: git appends `(pre-receive hook declined)` to the
///   `[remote rejected]` line, and sometimes prints the hook's own output
///   under a `remote:` prefix.  Both substrings are matched.
/// - **Non-fast-forward**: git prints `[rejected]` (not `[remote rejected]`)
///   with `(fetch first)` or `(non-fast-forward)` when the remote simply has
///   newer commits.  Hint text also mentions "updates were rejected".
pub fn classify_push_stderr(stderr: &str) -> PushFailureKind {
    let lower = stderr.to_ascii_lowercase();

    // Pre-receive hook — permanent.  Checked first: "pre-receive hook declined"
    // is unambiguous regardless of the "[remote rejected]" prefix.
    if lower.contains("pre-receive hook declined") || lower.contains("pre-receive hook") {
        return PushFailureKind::HookRejected;
    }

    // "[remote rejected]" without NFF indicators = server policy / hook.
    // Note: "[rejected]" (without "remote") is the NFF form; "[remote rejected]"
    // is the hook/policy form.
    if lower.contains("[remote rejected]") {
        return PushFailureKind::HookRejected;
    }

    // Non-fast-forward — retryable.
    if lower.contains("fetch first")
        || lower.contains("non-fast-forward")
        || lower.contains("updates were rejected")
    {
        return PushFailureKind::NonFastForward;
    }

    PushFailureKind::Other
}

// ---------------------------------------------------------------------------
// CE-4: Git argument injection guard
// ---------------------------------------------------------------------------

/// Validate a git ref/branch name or pathspec against flag injection.
///
/// git interprets exec arguments that start with `-` as option flags, not
/// refs.  A config-supplied branch name like `--force` would silently alter
/// the git command's behaviour (e.g. `git checkout --force`).
///
/// Rules enforced:
/// - Must not be empty.
/// - Must not start with `-` (would be parsed as a git option flag).
/// - Must not contain `..` (ambiguous range / path traversal in refs).
///
/// Returns `Err(HlError::InvalidInput)` on violation so callers can surface
/// a clear message instead of silently running an unintended git operation.
pub fn validate_git_ref(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(HlError::InvalidInput {
            message: "git ref/branch name must not be empty".into(),
        });
    }
    if name.starts_with('-') {
        return Err(HlError::InvalidInput {
            message: format!(
                "git ref/branch name {name:?} starts with '-' and would be \
                 interpreted as a git option flag (CE-4 flag injection guard)"
            ),
        });
    }
    if name.contains("..") {
        return Err(HlError::InvalidInput {
            message: format!(
                "git ref/branch name {name:?} contains '..' which is ambiguous \
                 in git ref syntax and may enable path traversal"
            ),
        });
    }
    Ok(())
}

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

    /// Run `git -C <dir> <args...>`, returning stdout on success with its
    /// trailing line ending removed.
    ///
    /// On non-zero exit, returns `HlError::Git` with stderr, its trailing line
    /// ending likewise removed.
    ///
    /// This is a local subprocess, not the SSH transport, so nothing upstream
    /// has stripped its output yet — `git`'s stdout gets the same one-line-ending
    /// minimum via [`strip_line_ending`] that `classify_output` applies to a
    /// remote command, rather than a `.trim()` that would eat whitespace `git`
    /// meant to print (e.g. inside a commit message echoed back in an error).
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
            let stdout = String::from_utf8_lossy(&output.stdout);
            Ok(strip_line_ending(&stdout).to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr = strip_line_ending(&stderr);
            Err(HlError::Git(format!("git {args:?} failed: {stderr}")))
        }
    }

    /// `git pull --ff-only` — fast-forward the current branch from remote.
    pub async fn pull(&self) -> Result<()> {
        self.run_git(&["pull", "--ff-only"]).await?;
        Ok(())
    }

    /// `git pull --rebase` — rebase the current branch on top of the remote.
    ///
    /// Used by the changelog direct-push retry path when a concurrent push
    /// lands first (non-fast-forward).
    pub async fn pull_rebase(&self) -> Result<()> {
        self.run_git(&["pull", "--rebase"]).await?;
        Ok(())
    }

    /// `git fetch origin <branch>` — fetch the named branch from origin.
    ///
    /// `branch` is validated by [`validate_git_ref`] to reject flag injection.
    /// Used before `reset_hard origin/<branch>` to ensure the local FETCH_HEAD
    /// and remote-tracking refs are up-to-date before the hard reset.
    pub async fn fetch(&self, branch: &str) -> Result<()> {
        validate_git_ref(branch)?;
        self.run_git(&["fetch", "origin", branch]).await?;
        Ok(())
    }

    /// `git reset --hard <refspec>` — hard-reset the working tree and index to
    /// `refspec`.
    ///
    /// `refspec` is validated by [`validate_git_ref`] to reject flag injection.
    /// Used as a rollback when a changelog push fails terminally to ensure the
    /// checkout is not left with an unpushed commit ahead of origin.
    pub async fn reset_hard(&self, refspec: &str) -> Result<()> {
        validate_git_ref(refspec)?;
        self.run_git(&["reset", "--hard", refspec]).await?;
        Ok(())
    }

    /// `git checkout -b <name>` — create and switch to a new branch.
    ///
    /// `name` is validated by [`validate_git_ref`] to reject flag injection
    /// (CE-4): a name starting with `-` would be parsed as a git option flag.
    ///
    /// Note: `--` is NOT used here because `git checkout -b -- <name>` treats
    /// the name as a pathspec/starting-point, not a branch name.  The
    /// `validate_git_ref` check (rejects leading `-` and `..`) is the guard.
    pub async fn checkout_new_branch(&self, name: &str) -> Result<()> {
        validate_git_ref(name)?;
        self.run_git(&["checkout", "-b", name]).await?;
        Ok(())
    }

    /// `git checkout <name>` — switch to an existing branch or ref.
    ///
    /// `name` is validated by [`validate_git_ref`] to reject flag injection
    /// (CE-4).
    ///
    /// Note: `--` is NOT used here because `git checkout -- <name>` treats
    /// the name as a pathspec (file restore), not a branch name.  The
    /// `validate_git_ref` check is the guard.
    pub async fn checkout(&self, name: &str) -> Result<()> {
        validate_git_ref(name)?;
        self.run_git(&["checkout", name]).await?;
        Ok(())
    }

    /// `git add <pathspec>` — stage changes matching `pathspec`.
    ///
    /// `pathspec` is validated by [`validate_git_ref`] to reject flag
    /// injection (CE-4): `--all`, `-A`, etc. would be parsed as git options.
    /// The `--` separator is used to ensure the argument is treated as a
    /// pathspec even if it starts with a non-`-` character that git might
    /// otherwise misinterpret.
    pub async fn add(&self, pathspec: &str) -> Result<()> {
        validate_git_ref(pathspec)?;
        // `--` separates options from pathspecs; safe for `git add`.
        self.run_git(&["add", "--", pathspec]).await?;
        Ok(())
    }

    /// `git commit -m <message>` — record staged changes with `message`.
    pub async fn commit(&self, message: &str) -> Result<()> {
        self.run_git(&["commit", "-m", message]).await?;
        Ok(())
    }

    /// `git push -u origin <branch>` — push `branch` and set its upstream.
    ///
    /// `branch` is validated by [`validate_git_ref`] to reject flag injection
    /// (CE-4): `--delete`, `--force`, etc. would alter push semantics.
    pub async fn push(&self, branch: &str) -> Result<()> {
        validate_git_ref(branch)?;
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

    /// `run_git` is a local subprocess, not the SSH transport — nothing
    /// upstream has stripped its output, so it must apply the same
    /// one-line-ending minimum itself rather than `.trim()`'s full sweep.
    /// A git config value is stored verbatim (unlike a commit message, which
    /// git's own cleanup would strip), so a trailing space here is real data
    /// that a `.trim()` would have silently eaten.
    #[tokio::test]
    async fn run_git_stdout_keeps_trailing_space_strips_only_line_ending() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        git_sync(tmp.path(), &["config", "test.value", "foo "]);

        let value = repo
            .run_git(&["config", "--get", "test.value"])
            .await
            .expect("git config --get should succeed");
        assert_eq!(
            value, "foo ",
            "trailing space in a config value is data, not a line-ending artifact"
        );
    }

    #[tokio::test]
    async fn run_git_returns_error_on_bad_dir() {
        let repo = GitRepo::new("/tmp/nonexistent-hlctrl-core-test-dir-xyz");
        let result = repo.current_branch().await;
        assert!(result.is_err(), "should fail on non-git directory");
        if let Err(HlError::Git(msg)) = result {
            assert!(!msg.is_empty(), "error message should not be empty: {msg}");
        } else {
            panic!("expected HlError::Git");
        }
    }

    // -----------------------------------------------------------------------
    // CE-4 regression: git flag injection guard (validate_git_ref)
    //
    // These tests confirm that branch/pathspec arguments starting with '-'
    // are rejected BEFORE they reach the git binary.  Under the old code,
    // a name like "--force" would be passed verbatim to git and alter command
    // behaviour silently.
    // -----------------------------------------------------------------------

    /// `validate_git_ref` must reject names starting with `-`.
    #[test]
    fn validate_git_ref_rejects_flag_like_names() {
        let bad_names = ["--force", "-f", "--delete", "--all", "--detach", "-b", "--"];
        for name in bad_names {
            let result = validate_git_ref(name);
            assert!(
                result.is_err(),
                "validate_git_ref must reject {name:?} (starts with '-'); got Ok"
            );
            match result.unwrap_err() {
                HlError::InvalidInput { message } => {
                    assert!(
                        message.contains("CE-4") || message.contains("flag"),
                        "error message should mention injection guard; got: {message}"
                    );
                }
                other => panic!("expected InvalidInput for {name:?}; got: {other:?}"),
            }
        }
    }

    /// `validate_git_ref` must reject names containing `..`.
    #[test]
    fn validate_git_ref_rejects_dotdot() {
        let bad_names = ["main..feature", "a..b", "../etc", "foo/.."];
        for name in bad_names {
            let result = validate_git_ref(name);
            assert!(
                result.is_err(),
                "validate_git_ref must reject {name:?} (contains '..'); got Ok"
            );
        }
    }

    /// `validate_git_ref` must reject empty strings.
    #[test]
    fn validate_git_ref_rejects_empty() {
        let result = validate_git_ref("");
        assert!(
            result.is_err(),
            "validate_git_ref must reject empty string; got Ok"
        );
    }

    /// `validate_git_ref` must accept valid branch names.
    #[test]
    fn validate_git_ref_accepts_valid_refs() {
        let good_names = [
            "main",
            "master",
            "feature/my-branch",
            "release-1.0",
            "v2.3.4",
            "changelog/2026-06",
            "HEAD",
            "origin/main",
        ];
        for name in good_names {
            let result = validate_git_ref(name);
            assert!(
                result.is_ok(),
                "validate_git_ref must accept {name:?}; got: {result:?}"
            );
        }
    }

    /// CE-4 end-to-end: `checkout` with a flag-like name must return
    /// `HlError::InvalidInput` before spawning git, NOT silently pass the
    /// flag to the git binary.
    ///
    /// Under the old code, `checkout("--force")` would run
    /// `git -C <dir> checkout --force` which silently force-discards local
    /// changes.  With the fix it returns Err immediately.
    #[tokio::test]
    async fn checkout_rejects_flag_injection() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let flag_names = ["--force", "-f", "--detach", "--orphan"];
        for name in flag_names {
            let result = repo.checkout(name).await;
            assert!(
                result.is_err(),
                "checkout({name:?}) must return Err (flag injection); got Ok"
            );
            match result.unwrap_err() {
                HlError::InvalidInput { .. } => {}
                other => panic!("expected InvalidInput for checkout({name:?}); got: {other:?}"),
            }
        }
    }

    /// CE-4 end-to-end: `push` with a flag-like branch name must return Err.
    #[tokio::test]
    async fn push_rejects_flag_injection() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let result = repo.push("--delete").await;
        assert!(
            result.is_err(),
            "push(\"--delete\") must return Err (flag injection); got Ok"
        );
        match result.unwrap_err() {
            HlError::InvalidInput { .. } => {}
            other => panic!("expected InvalidInput for push(\"--delete\"); got: {other:?}"),
        }
    }

    /// CE-4 end-to-end: `add` with a flag-like pathspec must return Err.
    #[tokio::test]
    async fn add_rejects_flag_injection() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        for name in ["--all", "-A", "--update"] {
            let result = repo.add(name).await;
            assert!(
                result.is_err(),
                "add({name:?}) must return Err (flag injection); got Ok"
            );
        }
    }

    /// CE-4 end-to-end: `checkout_new_branch` with a flag-like name must return Err.
    #[tokio::test]
    async fn checkout_new_branch_rejects_flag_injection() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let result = repo.checkout_new_branch("--orphan").await;
        assert!(
            result.is_err(),
            "checkout_new_branch(\"--orphan\") must return Err; got Ok"
        );
    }

    // -----------------------------------------------------------------------
    // classify_push_stderr tests
    // -----------------------------------------------------------------------

    #[test]
    fn classify_push_pre_receive_hook_declined() {
        let stderr = "To file:///repo.git\n ! [remote rejected] master -> master (pre-receive hook declined)\nerror: failed to push some refs";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::HookRejected,
            "should classify pre-receive hook as HookRejected"
        );
    }

    #[test]
    fn classify_push_remote_rejected_without_nff() {
        let stderr = "To file:///repo.git\n ! [remote rejected] master -> master (deny push)\nerror: failed to push some refs";
        assert_eq!(classify_push_stderr(stderr), PushFailureKind::HookRejected);
    }

    #[test]
    fn classify_push_non_fast_forward_fetch_first() {
        let stderr = "To file:///repo.git\n ! [rejected]        master -> master (fetch first)\nerror: failed to push some refs\nhint: Updates were rejected";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::NonFastForward,
            "should classify fetch-first as NonFastForward"
        );
    }

    #[test]
    fn classify_push_non_fast_forward_explicit() {
        let stderr = "To file:///repo.git\n ! [rejected]        master -> master (non-fast-forward)\nerror: failed to push some refs";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::NonFastForward
        );
    }

    #[test]
    fn classify_push_updates_were_rejected() {
        let stderr = "error: failed to push some refs\nhint: Updates were rejected because the remote contains work";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::NonFastForward
        );
    }

    #[test]
    fn classify_push_other_error() {
        let stderr = "fatal: unable to access 'https://git.example.com/': Could not resolve host: git.example.com";
        // Network error — classified as Other (not retried via rebase).
        assert_eq!(classify_push_stderr(stderr), PushFailureKind::Other);
    }

    #[test]
    fn classify_push_case_insensitive() {
        // Classification should be case-insensitive.
        let stderr = "REMOTE REJECTED: PRE-RECEIVE HOOK DECLINED";
        assert_eq!(classify_push_stderr(stderr), PushFailureKind::HookRejected);
    }

    // -----------------------------------------------------------------------
    // reset_hard tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn reset_hard_removes_committed_file() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        // Record HEAD before our new commit.
        let original_head = repo
            .run_git(&["rev-parse", "HEAD"])
            .await
            .expect("rev-parse HEAD");

        // Commit a new file.
        let new_file = tmp.path().join("new.md");
        std::fs::write(&new_file, "content").unwrap();
        repo.add("new.md").await.expect("add");
        repo.commit("add new.md").await.expect("commit");

        assert!(new_file.exists(), "file should exist after commit");

        // Reset back to the original HEAD.
        repo.reset_hard(&original_head)
            .await
            .expect("reset_hard should succeed");

        // The committed file must have been removed from the working tree.
        assert!(
            !new_file.exists(),
            "file should be gone after reset_hard to pre-commit HEAD"
        );
    }

    #[tokio::test]
    async fn reset_hard_rejects_flag_injection() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let result = repo.reset_hard("--hard").await;
        assert!(
            result.is_err(),
            "reset_hard(\"--hard\") must reject flag injection"
        );
        match result.unwrap_err() {
            HlError::InvalidInput { .. } => {}
            other => panic!("expected InvalidInput, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn fetch_updates_remote_tracking_ref() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare.git");
        let work = tmp.path().join("work");
        let other = tmp.path().join("other");

        std::fs::create_dir_all(&bare).unwrap();
        git_sync(&bare, &["init", "--bare"]);
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "work"]);
        git_sync(&work, &["config", "user.email", "test@example.com"]);
        git_sync(&work, &["config", "user.name", "Test User"]);
        std::fs::write(work.join("README.md"), "hello").unwrap();
        git_sync(&work, &["add", "README.md"]);
        git_sync(&work, &["commit", "-m", "init"]);
        git_sync(&work, &["push", "-u", "origin", "master"]);

        // A second clone pushes a new commit.
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "other"]);
        git_sync(&other, &["config", "user.email", "other@example.com"]);
        git_sync(&other, &["config", "user.name", "Other"]);
        std::fs::write(other.join("new.txt"), "new").unwrap();
        git_sync(&other, &["add", "new.txt"]);
        git_sync(&other, &["commit", "-m", "other: add new.txt"]);
        git_sync(&other, &["push", "origin", "master"]);

        // work's remote-tracking ref is stale; fetch should update it.
        let repo = GitRepo::new(&work);
        repo.fetch("master").await.expect("fetch should succeed");

        // After fetch, origin/master in work should include the new commit.
        let log = std::process::Command::new("git")
            .args([
                "-C",
                work.to_str().unwrap(),
                "log",
                "--oneline",
                "origin/master",
            ])
            .output()
            .unwrap();
        let log_str = String::from_utf8_lossy(&log.stdout);
        assert!(
            log_str.contains("other: add new.txt"),
            "origin/master should include the new commit after fetch: {log_str}"
        );
    }

    #[tokio::test]
    async fn fetch_rejects_flag_injection() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let result = repo.fetch("--all").await;
        assert!(
            result.is_err(),
            "fetch(\"--all\") must reject flag injection"
        );
        match result.unwrap_err() {
            HlError::InvalidInput { .. } => {}
            other => panic!("expected InvalidInput, got: {other:?}"),
        }
    }
}
