//! Colocated remote deploy mutex for homelab-ctl v2 write operations.
//!
//! Uses an atomic `mkdir` over SSH so the lock is safe against races on a
//! single remote host.  Both homelab-ctl and homelab-deployer (after its
//! migration) agree on the path contract implemented by [`lock_path`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{HlError, Result, SshError};
use crate::ssh::{SshRunner, shell_quote};

// ---------------------------------------------------------------------------
// Path contract
// ---------------------------------------------------------------------------

/// The cross-tool lock path contract.
///
/// Both homelab-ctl and (after its rework) homelab-deployer MUST agree on
/// this exact format.  A trailing slash on `docker_root` is trimmed so that
/// paths are always canonical (`/store/docker/data/svc/.deploy-lock`, not
/// `//svc/.deploy-lock`).
pub fn lock_path(docker_root: &str, service: &str) -> String {
    format!(
        "{}/{}/.deploy-lock",
        docker_root.trim_end_matches('/'),
        service
    )
}

// ---------------------------------------------------------------------------
// LockGuard
// ---------------------------------------------------------------------------

/// RAII guard that holds a `mkdir`-based lock on the remote host.
///
/// Acquire via [`acquire`].  Release explicitly with [`LockGuard::release`]
/// (preferred) or implicitly via [`Drop`].
///
/// If the process is killed before either path fires, a remote TTL watchdog
/// (spawned at acquire time) removes the lock after 3 600 s as a backstop.
pub struct LockGuard {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    lock_path: String,
    released: AtomicBool,
}

impl std::fmt::Debug for LockGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockGuard")
            .field("host", &self.host)
            .field("user", &self.user)
            .field("lock_path", &self.lock_path)
            .field("released", &self.released.load(Ordering::Relaxed))
            .finish()
    }
}

// ---------------------------------------------------------------------------
// acquire
// ---------------------------------------------------------------------------

/// Attempt to acquire the remote deploy lock at `lock_path`.
///
/// Steps:
/// 1. `mkdir <lock_path>` — atomic; EEXIST means the lock is held.
/// 2. On failure, best-effort `stat -c %Y` to surface the lock age.
/// 3. On success, spawn a remote TTL watchdog (see module docs).
pub async fn acquire(
    runner: Arc<dyn SshRunner>,
    host: &str,
    user: &str,
    path: &str,
) -> Result<LockGuard> {
    let quoted = shell_quote(path)?; // SshError -> HlError via From

    // ---- Step 1: atomic mkdir -------------------------------------------------
    let mkdir_cmd = format!("mkdir {quoted}");
    match runner.run_remote(host, user, &mkdir_cmd).await {
        Ok(_) => {
            // Lock acquired.  Spawn TTL watchdog (best-effort; ignore errors).
            //
            // The `</dev/null >/dev/null 2>&1` redirects are REQUIRED.  Without
            // them the background subshell inherits the SSH channel's open
            // stdout/stderr pipe ends and holds them open for the full `sleep
            // 3600`; sshd then waits for EOF before closing the channel, causing
            // `run_remote` (and the deploy) to hang for an hour.
            let watchdog =
                format!("( sleep 3600; rmdir {quoted} 2>/dev/null ) </dev/null >/dev/null 2>&1 &");
            let _ = runner.run_remote(host, user, &watchdog).await;

            Ok(LockGuard {
                runner,
                host: host.to_owned(),
                user: user.to_owned(),
                lock_path: path.to_owned(),
                released: AtomicBool::new(false),
            })
        }

        Err(_mkdir_err) => {
            // ---- Step 2: best-effort stat for age info -------------------------
            let age_suffix = fetch_lock_age(runner.as_ref(), host, user, path, &quoted).await;
            Err(HlError::Locked {
                message: format!("deploy lock held at {path}{age_suffix}"),
            })
        }
    }
}

/// Return `", created <age>"` if stat succeeds, else `""`.
async fn fetch_lock_age(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    _path: &str,
    quoted: &str,
) -> String {
    let stat_cmd = format!("stat -c %Y {quoted}");
    match runner.run_remote(host, user, &stat_cmd).await {
        Ok(out) => {
            let mtime: u64 = match out.stdout.trim().parse() {
                Ok(v) => v,
                Err(_) => return String::new(),
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let age_secs = now.saturating_sub(mtime);
            format!(", created {}", format_age(age_secs))
        }
        Err(_) => String::new(),
    }
}

/// Human-readable age string (mirrors deployer's `format_lock_age`).
fn format_age(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else {
        format!("{}h ago", secs / 3600)
    }
}

// ---------------------------------------------------------------------------
// LockGuard impl
// ---------------------------------------------------------------------------

impl LockGuard {
    /// Explicitly release the lock.
    ///
    /// If the `rmdir` call fails the error is swallowed and the guard is still
    /// marked released — the failure is non-fatal because the remote TTL
    /// watchdog will clean up within an hour.
    pub async fn release(&self) -> Result<()> {
        if self.released.swap(true, Ordering::SeqCst) {
            return Ok(()); // already released
        }
        // Best-effort rmdir; ignore errors (watchdog backstops).
        let _ = rmdir_remote(
            self.runner.as_ref(),
            &self.host,
            &self.user,
            &self.lock_path,
        )
        .await;
        Ok(())
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        if self.released.load(Ordering::SeqCst) {
            return; // already released via release()
        }
        // Mark released so re-entrant drop (e.g. panic unwind) is a no-op.
        self.released.store(true, Ordering::SeqCst);

        // If we have a Tokio runtime, spawn a detached task for the rmdir.
        // If there is no runtime (guard dropped in a sync context) we skip
        // cleanup here — the remote TTL watchdog (spawned at acquire time)
        // will remove the lock directory within 3 600 s as a backstop.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let runner = Arc::clone(&self.runner);
            let host = self.host.clone();
            let user = self.user.clone();
            let path = self.lock_path.clone();
            handle.spawn(async move {
                let _ = rmdir_remote(runner.as_ref(), &host, &user, &path).await;
            });
        }
        // else: watchdog backstops; no panic.
    }
}

// ---------------------------------------------------------------------------
// Private helper
// ---------------------------------------------------------------------------

/// Issue `rmdir <path>` over SSH.  Returns the `SshError` on failure.
async fn rmdir_remote(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    path: &str,
) -> std::result::Result<(), SshError> {
    let quoted = shell_quote(path)?;
    let cmd = format!("rmdir {quoted}");
    runner.run_remote(host, user, &cmd).await.map(|_| ())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::{MockSshRunner, SshOutput};

    /// Helper: wrap a `MockSshRunner` in an `Arc<dyn SshRunner>` while keeping
    /// a typed handle for `recorded_calls()`.
    fn make_mock(
        responses: Vec<std::result::Result<SshOutput, SshError>>,
    ) -> (Arc<MockSshRunner>, Arc<dyn SshRunner>) {
        let inner = Arc::new(MockSshRunner::new(responses));
        let runner: Arc<dyn SshRunner> = Arc::clone(&inner) as Arc<dyn SshRunner>;
        (inner, runner)
    }

    // ---- lock_path ------------------------------------------------------------

    #[test]
    fn lock_path_trailing_slash_trimmed() {
        let result = lock_path("/store/docker/data/", "daedalus");
        assert_eq!(result, "/store/docker/data/daedalus/.deploy-lock");
    }

    #[test]
    fn lock_path_no_trailing_slash() {
        let result = lock_path("/store/docker/data", "daedalus");
        assert_eq!(result, "/store/docker/data/daedalus/.deploy-lock");
    }

    // ---- acquire success ------------------------------------------------------

    #[tokio::test]
    async fn acquire_success_issues_mkdir_then_watchdog() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // mkdir succeeds
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // release rmdir
        ]);

        let path = "/store/docker/data/mysvc/.deploy-lock";
        let guard = acquire(Arc::clone(&runner), "myhost", "deploy", path)
            .await
            .expect("acquire should succeed");

        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            2,
            "expected mkdir + watchdog calls; got {calls:?}"
        );

        // First call: mkdir
        let (_, _, mkdir_cmd) = &calls[0];
        assert!(
            mkdir_cmd.starts_with("mkdir "),
            "first call must be mkdir; got: {mkdir_cmd}"
        );

        // Second call: watchdog — must contain sleep 3600, rmdir, and all redirects
        let (_, _, watchdog_cmd) = &calls[1];
        assert!(
            watchdog_cmd.contains("sleep 3600"),
            "watchdog must contain 'sleep 3600'; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("rmdir"),
            "watchdog must contain 'rmdir'; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("</dev/null"),
            "watchdog must contain '</dev/null'; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains(">/dev/null"),
            "watchdog must contain '>/dev/null'; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("2>&1"),
            "watchdog must contain '2>&1'; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.ends_with('&'),
            "watchdog must be backgrounded with '&'; got: {watchdog_cmd}"
        );

        // Explicit release issues rmdir
        guard.release().await.expect("release should succeed");
        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            3,
            "expected mkdir + watchdog + rmdir; got {calls:?}"
        );
        let (_, _, release_cmd) = &calls[2];
        assert!(
            release_cmd.starts_with("rmdir "),
            "release must issue rmdir; got: {release_cmd}"
        );
    }

    // ---- acquire when held ----------------------------------------------------

    #[tokio::test]
    async fn acquire_when_held_returns_locked_error() {
        // mkdir fails (lock held), stat returns an epoch timestamp
        let (_mock, runner) = make_mock(vec![
            Err(SshError::Command {
                message: "mkdir: cannot create directory: File exists".into(),
                returncode: 1,
                stderr: String::new(),
            }),
            Ok(SshOutput::ok("1700000000")), // stat mtime
        ]);

        let path = "/store/docker/data/mysvc/.deploy-lock";
        let result = acquire(Arc::clone(&runner), "myhost", "deploy", path).await;
        assert!(result.is_err(), "acquire should fail when lock is held");

        match result.unwrap_err() {
            HlError::Locked { message } => {
                assert!(
                    message.contains(path),
                    "Locked message must contain the lock path; got: {message}"
                );
            }
            other => panic!("expected HlError::Locked; got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn acquire_when_held_stat_fails_still_returns_locked() {
        // mkdir fails, stat also fails — message should still contain the path
        let (_mock, runner) = make_mock(vec![
            Err(SshError::Command {
                message: "File exists".into(),
                returncode: 1,
                stderr: String::new(),
            }),
            Err(SshError::Command {
                message: "stat: no such file".into(),
                returncode: 1,
                stderr: String::new(),
            }),
        ]);

        let path = "/store/docker/data/mysvc/.deploy-lock";
        let result = acquire(Arc::clone(&runner), "myhost", "deploy", path).await;
        assert!(result.is_err(), "should fail when lock is held");

        match result.unwrap_err() {
            HlError::Locked { message } => {
                assert!(
                    message.contains(path),
                    "message must contain path; got: {message}"
                );
            }
            other => panic!("expected HlError::Locked; got: {other:?}"),
        }
    }

    // ---- release --------------------------------------------------------------

    #[tokio::test]
    async fn release_idempotent() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // mkdir
            Ok(SshOutput::ok("")), // watchdog
            Ok(SshOutput::ok("")), // first release rmdir
                                   // second release must be a no-op — no more responses queued
        ]);

        let path = "/store/docker/data/svc/.deploy-lock";
        let guard = acquire(Arc::clone(&runner), "host", "user", path)
            .await
            .unwrap();

        guard.release().await.unwrap();
        guard.release().await.unwrap(); // second call must be no-op

        let calls = mock.recorded_calls();
        // mkdir + watchdog + one rmdir = 3; no fourth call
        assert_eq!(
            calls.len(),
            3,
            "second release() must be no-op; got calls: {calls:?}"
        );
    }

    // ---- format_age -----------------------------------------------------------

    #[test]
    fn format_age_seconds() {
        assert_eq!(format_age(45), "45s ago");
    }

    #[test]
    fn format_age_minutes() {
        assert_eq!(format_age(90), "1m ago");
    }

    #[test]
    fn format_age_hours() {
        assert_eq!(format_age(7200), "2h ago");
    }

    // ---- Drop behaviour note --------------------------------------------------
    // Drop's async-spawn path is not tested deterministically here.
    // `release()` covers the rmdir logic; Drop's detached spawn delegates to
    // the same `rmdir_remote` helper.  The remote TTL watchdog backstops any
    // case where neither fires (SIGKILL, sync-context drop, runtime gone).
}
