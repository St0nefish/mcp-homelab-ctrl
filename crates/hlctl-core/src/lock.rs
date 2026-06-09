//! Centralized remote deploy mutex for homelab-ctl v2 write operations.
//!
//! Uses an atomic `mkdir` over SSH so the lock is safe against races on a
//! single remote host.  The lock lives OUTSIDE the service directory at
//! `<docker_root>/.deployer/locks/<project>.lock` so that ZFS/btrfs dataset
//! creation during deploy cannot stomp it.
//!
//! Both homelab-ctl and homelab-deployer agree on this exact path contract;
//! it is implemented by [`deploy_lock_path`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{HlError, Result, SshError};
use crate::ssh::{SshRunner, shell_quote};

// ---------------------------------------------------------------------------
// Path contract
// ---------------------------------------------------------------------------

/// The cross-tool lock path contract.
///
/// Both homelab-ctl and homelab-deployer MUST agree on this exact format.
/// A trailing slash on `docker_root` is trimmed so that paths are always
/// canonical.
///
/// Returns `(locks_dir, lock_path)`:
/// - `locks_dir` = `<docker_root>/.deployer/locks`
/// - `lock_path` = `<docker_root>/.deployer/locks/<project>.lock`
pub fn deploy_lock_path(docker_root: &str, project: &str) -> (String, String) {
    let root = docker_root.trim_end_matches('/');
    let locks_dir = format!("{root}/.deployer/locks");
    let lock_path = format!("{locks_dir}/{project}.lock");
    (locks_dir, lock_path)
}

// ---------------------------------------------------------------------------
// Metadata types
// ---------------------------------------------------------------------------

/// CI provenance recorded in the lock so a stranded lock can be validated
/// against the forge ("is that run still going?").  All fields optional so
/// the shape degrades gracefully when only some env is present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiLockInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
}

/// Structured metadata written into the lock's `meta.json` on acquire.
///
/// This is an on-disk contract shared with homelab-deployer. The deserialize
/// side intentionally does NOT use `deny_unknown_fields` so the sibling tool
/// can add fields without breaking this reader; `schema_version` guards
/// incompatible changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockMeta {
    pub schema_version: u32,
    pub holder_tool: String,
    pub node: String,
    pub project: String,
    pub host: String,
    pub pid: u32,
    /// RFC 3339 / ISO 8601 UTC timestamp, e.g. `"2026-06-06T18:22:00Z"`.
    pub acquired_at: String,
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci: Option<CiLockInfo>,
}

impl LockMeta {
    /// Build metadata for a lock acquired *now* by this process.
    pub fn new(
        holder_tool: impl Into<String>,
        node: impl Into<String>,
        project: impl Into<String>,
        ttl_secs: u64,
        ci: Option<CiLockInfo>,
    ) -> Self {
        Self {
            schema_version: 1,
            holder_tool: holder_tool.into(),
            node: node.into(),
            project: project.into(),
            host: lock_holder_host(),
            pid: std::process::id(),
            acquired_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            ttl_secs,
            ci,
        }
    }

    /// Age of the lock in seconds, derived from `acquired_at`. `None` when the
    /// timestamp cannot be parsed.
    pub fn age_secs(&self) -> Option<u64> {
        let acquired = chrono::DateTime::parse_from_rfc3339(&self.acquired_at).ok()?;
        let secs = chrono::Utc::now()
            .signed_duration_since(acquired.with_timezone(&chrono::Utc))
            .num_seconds();
        Some(secs.max(0) as u64)
    }

    /// True when the lock is older than its TTL — the time-based orphan signal.
    pub fn is_stale(&self) -> bool {
        self.age_secs().map(|a| a > self.ttl_secs).unwrap_or(false)
    }

    /// Detect CI provenance from the environment.  Returns `None` when not
    /// running under CI (neither `GITHUB_RUN_ID` nor `GITHUB_RUN_NUMBER` set).
    pub fn detect_ci() -> Option<CiLockInfo> {
        let run_id = std::env::var("GITHUB_RUN_ID")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let run_number = std::env::var("GITHUB_RUN_NUMBER")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());

        if run_id.is_none() && run_number.is_none() {
            return None;
        }

        let gitea_owner = std::env::var("GITEA_OWNER").ok().filter(|s| !s.is_empty());
        let gitea_repo = std::env::var("GITEA_REPO").ok().filter(|s| !s.is_empty());
        let github_repo = std::env::var("GITHUB_REPOSITORY")
            .ok()
            .filter(|s| !s.is_empty());

        let mut owner = gitea_owner;
        let mut repo = gitea_repo;
        if (owner.is_none() || repo.is_none())
            && let Some((o, r)) = github_repo.as_deref().and_then(|s| s.split_once('/'))
        {
            owner.get_or_insert_with(|| o.to_string());
            repo.get_or_insert_with(|| r.to_string());
        }

        Some(CiLockInfo {
            run_id,
            run_number,
            owner,
            repo,
        })
    }
}

/// Best-effort hostname of the machine holding the lock (informational only).
/// Tries `$HOSTNAME` env var, then the `hostname` command, then `"unknown"`.
fn lock_holder_host() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        let h = h.trim().to_string();
        if !h.is_empty() {
            return h;
        }
    }
    if let Ok(out) = std::process::Command::new("hostname").output()
        && out.status.success()
    {
        let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !h.is_empty() {
            return h;
        }
    }
    "unknown".to_string()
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
/// (spawned at acquire time) removes the lock after `ttl_secs` as a backstop.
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
/// 1. `sudo mkdir -p <locks_dir> && sudo mkdir <lock_path> && sudo chown ...`
///    — atomic; EEXIST on the non-`-p` mkdir means the lock is held.
/// 2. On success, optionally write `meta.json` via stdin (best-effort — lock
///    is valid without it).
/// 3. On success, spawn a remote TTL watchdog.
/// 4. On failure, distinguish "held" from "infra failure"; surface lock holder
///    info from `meta.json` or mtime.
pub async fn acquire(
    runner: Arc<dyn SshRunner>,
    host: &str,
    user: &str,
    lock_path: &str,
    meta: Option<LockMeta>,
) -> Result<LockGuard> {
    let quoted = shell_quote(lock_path)?;

    // Derive locks_dir = parent of lock_path.
    let locks_dir = std::path::Path::new(lock_path)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ".".to_string());
    let parent_quoted = shell_quote(&locks_dir)?;

    // ---- Step 1: atomic acquire -----------------------------------------------
    //
    // sudo mkdir -p <locks_dir>  — idempotent, creates parent chain
    // sudo mkdir <lock_path>     — the mutex (fails with EEXIST if held)
    // sudo chown "$user:$group"  — so release/meta-write work without sudo
    let acquire_cmd = format!(
        "sudo mkdir -p {parent_quoted} && sudo mkdir {quoted} && \
         sudo chown \"$(id -un):$(id -gn)\" {quoted}"
    );

    match runner.run_remote(host, user, &acquire_cmd).await {
        Ok(_) => {
            // Lock acquired.

            // ---- Step 2: write meta.json (best-effort) -----------------------
            let ttl = meta.as_ref().map(|m| m.ttl_secs).unwrap_or(3600);

            if let Some(ref m) = meta {
                match serde_json::to_vec_pretty(m) {
                    Ok(json_bytes) => {
                        let meta_path = format!("{lock_path}/meta.json");
                        let meta_quoted = match shell_quote(&meta_path) {
                            Ok(q) => q,
                            Err(e) => {
                                tracing::warn!(
                                    "deploy lock acquired but meta.json path cannot be quoted: {e}"
                                );
                                String::new()
                            }
                        };
                        if !meta_quoted.is_empty() {
                            let install_cmd =
                                format!("sudo install -m 644 /dev/stdin {meta_quoted}");
                            if let Err(e) = runner
                                .run_remote_with_stdin(host, user, &install_cmd, &json_bytes)
                                .await
                            {
                                tracing::warn!(
                                    "deploy lock acquired but writing lock metadata failed: {e} \
                                     (lock still held)"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Failed to serialize deploy lock metadata: {e}");
                    }
                }
            }

            // ---- Step 3: TTL watchdog -----------------------------------------
            //
            // The `</dev/null >/dev/null 2>&1` redirects are REQUIRED.  Without
            // them the background subshell inherits the SSH channel's open
            // stdout/stderr pipe ends and holds them open for the full `sleep`;
            // sshd then waits for EOF before closing the channel, causing
            // `run_remote` (and the deploy) to hang for the full TTL.
            let meta_path = format!("{lock_path}/meta.json");
            let meta_path_quoted = shell_quote(&meta_path).unwrap_or_default();
            let watchdog = if meta_path_quoted.is_empty() {
                format!(
                    "( sleep {ttl}; sudo rmdir {quoted} 2>/dev/null \
                     ) </dev/null >/dev/null 2>&1 &"
                )
            } else {
                format!(
                    "( sleep {ttl}; sudo rm -f -- {meta_path_quoted} 2>/dev/null; \
                     sudo rmdir {quoted} 2>/dev/null ) </dev/null >/dev/null 2>&1 &"
                )
            };
            let _ = runner.run_remote(host, user, &watchdog).await;

            Ok(LockGuard {
                runner,
                host: host.to_owned(),
                user: user.to_owned(),
                lock_path: lock_path.to_owned(),
                released: AtomicBool::new(false),
            })
        }

        Err(_acquire_err) => {
            // ---- Step 4: surface who holds the lock --------------------------
            //
            // Distinguish "held (EEXIST)" from infra failure via sudo test -d.
            let held = runner
                .run_remote(host, user, &format!("sudo test -d {quoted}"))
                .await
                .is_ok();

            if held {
                let detail = describe_held_lock(runner.as_ref(), host, user, lock_path).await;
                Err(HlError::Locked {
                    message: format!("deploy lock held at {lock_path}{detail}"),
                })
            } else {
                Err(HlError::Ssh(SshError::Spawn {
                    node: host.to_string(),
                    reason: format!(
                        "Failed to acquire deploy lock: could not create {lock_path} \
                         (is {locks_dir} a writable path on the remote host?)"
                    ),
                }))
            }
        }
    }
}

/// Build the suffix describing who holds the lock, for the "lock held" message.
/// Prefers structured metadata from `meta.json`; falls back to the directory
/// mtime via `stat`.
async fn describe_held_lock(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    lock_path: &str,
) -> String {
    // Try meta.json first.
    let meta_path = format!("{lock_path}/meta.json");
    if let Ok(meta_quoted) = shell_quote(&meta_path)
        && let Ok(out) = runner
            .run_remote(host, user, &format!("sudo cat {meta_quoted}"))
            .await
        && let Ok(meta) = serde_json::from_str::<LockMeta>(&out.stdout)
    {
        let mut parts = vec![format!("held by {}", meta.holder_tool)];
        if let Some(ci) = &meta.ci
            && let Some(rn) = &ci.run_number
        {
            parts.push(format!("CI run #{rn}"));
        }
        // Best-effort age from acquired_at.
        if let Ok(acquired) = chrono::DateTime::parse_from_rfc3339(&meta.acquired_at) {
            let age = chrono::Utc::now()
                .signed_duration_since(acquired.with_timezone(&chrono::Utc))
                .num_seconds()
                .max(0) as u64;
            parts.push(format_age(age));
        }
        return format!(", {}", parts.join(", "));
    }

    // Fall back to mtime via stat.
    fetch_lock_age(runner, host, user, lock_path).await
}

/// Return `", created <age>"` if stat succeeds, else `""`.
async fn fetch_lock_age(runner: &dyn SshRunner, host: &str, user: &str, lock_path: &str) -> String {
    let quoted = match shell_quote(lock_path) {
        Ok(q) => q,
        Err(_) => return String::new(),
    };
    let stat_cmd = format!("sudo stat -c %Y {quoted}");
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

/// Human-readable age string.
///
/// Thresholds: < 48 h → "Nh Mm ago" (0 h → "N minutes ago"),
/// else → "Nd Hh ago". Zero seconds is rendered as "0 minutes ago".
/// Matches the deployer's `format_lock_age` exactly for UX parity.
fn format_age(secs: u64) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;

    if secs < 48 * HOUR {
        let hours = secs / HOUR;
        let mins = (secs % HOUR) / MINUTE;
        if hours == 0 {
            let label = if mins == 1 { "minute" } else { "minutes" };
            format!("{mins} {label} ago")
        } else {
            format!("{hours}h {mins}m ago")
        }
    } else {
        let days = secs / DAY;
        let hours = (secs % DAY) / HOUR;
        format!("{days}d {hours}h ago")
    }
}

// ---------------------------------------------------------------------------
// LockGuard impl
// ---------------------------------------------------------------------------

impl LockGuard {
    /// Explicitly release the lock.
    ///
    /// Removes `meta.json` first (so `rmdir` finds an empty directory), then
    /// removes the lock directory.  If the `rmdir` call fails the error is
    /// swallowed and the guard is still marked released — the remote TTL
    /// watchdog will clean up within `ttl_secs`.
    pub async fn release(&self) -> Result<()> {
        if self.released.swap(true, Ordering::SeqCst) {
            return Ok(()); // already released
        }
        let _ = release_remote(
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

        // If we have a Tokio runtime, spawn a detached task for the release.
        // If there is no runtime (guard dropped in a sync context) we skip
        // cleanup here — the remote TTL watchdog backstops.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let runner = Arc::clone(&self.runner);
            let host = self.host.clone();
            let user = self.user.clone();
            let path = self.lock_path.clone();
            handle.spawn(async move {
                let _ = release_remote(runner.as_ref(), &host, &user, &path).await;
            });
        }
        // else: watchdog backstops; no panic.
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Remove `meta.json` then `rmdir` the lock directory over SSH.
async fn release_remote(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    lock_path: &str,
) -> std::result::Result<(), SshError> {
    let quoted = shell_quote(lock_path)?;
    let meta_path = format!("{lock_path}/meta.json");
    let cmd = match shell_quote(&meta_path) {
        Ok(meta_quoted) => {
            format!("sudo rm -f -- {meta_quoted} 2>/dev/null; sudo rmdir {quoted}")
        }
        Err(_) => format!("sudo rmdir {quoted}"),
    };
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

    // ---- deploy_lock_path -----------------------------------------------------

    #[test]
    fn deploy_lock_path_basic() {
        let (locks_dir, lock_path) = deploy_lock_path("/store/docker/data", "daedalus");
        assert_eq!(locks_dir, "/store/docker/data/.deployer/locks");
        assert_eq!(
            lock_path,
            "/store/docker/data/.deployer/locks/daedalus.lock"
        );
    }

    #[test]
    fn deploy_lock_path_trailing_slash_trimmed() {
        let (locks_dir, lock_path) = deploy_lock_path("/store/docker/data/", "daedalus");
        assert_eq!(locks_dir, "/store/docker/data/.deployer/locks");
        assert_eq!(
            lock_path,
            "/store/docker/data/.deployer/locks/daedalus.lock"
        );
    }

    #[test]
    fn deploy_lock_path_no_trailing_slash() {
        let (locks_dir, lock_path) = deploy_lock_path("/store/docker/data", "svc");
        assert_eq!(locks_dir, "/store/docker/data/.deployer/locks");
        assert_eq!(lock_path, "/store/docker/data/.deployer/locks/svc.lock");
    }

    // ---- LockMeta serde round-trip --------------------------------------------

    #[test]
    fn lock_meta_serde_round_trip() {
        let meta = LockMeta {
            schema_version: 1,
            holder_tool: "homelab-ctl".to_string(),
            node: "charlie".to_string(),
            project: "myapp".to_string(),
            host: "workstation".to_string(),
            pid: 12345,
            acquired_at: "2026-06-07T12:00:00Z".to_string(),
            ttl_secs: 3600,
            ci: Some(CiLockInfo {
                run_id: Some(42),
                run_number: Some(7),
                owner: Some("homelab".to_string()),
                repo: Some("homelab-ctl".to_string()),
            }),
        };

        let json = serde_json::to_string(&meta).expect("serialize");
        let back: LockMeta = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(meta, back);
    }

    #[test]
    fn lock_meta_serde_no_ci() {
        let meta = LockMeta {
            schema_version: 1,
            holder_tool: "homelab-ctl".to_string(),
            node: "charlie".to_string(),
            project: "myapp".to_string(),
            host: "workstation".to_string(),
            pid: 1,
            acquired_at: "2026-06-07T12:00:00Z".to_string(),
            ttl_secs: 3600,
            ci: None,
        };

        let json = serde_json::to_string(&meta).expect("serialize");
        // ci field must not appear when None (skip_serializing_if)
        assert!(
            !json.contains("\"ci\""),
            "ci field must be absent when None"
        );
        let back: LockMeta = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(meta, back);
    }

    // ---- detect_ci ------------------------------------------------------------

    // Tests that mutate the process-global CI env vars must run serially: cargo
    // runs tests multithreaded, so without this they race on GITHUB_RUN_ID
    // (one test clears it while another sets it). Hold this for the whole test
    // body; the env guards drop (restoring env) before the mutex is released.
    static CI_ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn detect_ci_none_when_no_env() {
        let _env = CI_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        // GITHUB_RUN_ID / GITHUB_RUN_NUMBER may be set in the CI environment;
        // clear them for the duration of this test (serialized via CI_ENV_MUTEX).
        let _g1 = unsafe_env_guard("GITHUB_RUN_ID", None);
        let _g2 = unsafe_env_guard("GITHUB_RUN_NUMBER", None);
        let result = LockMeta::detect_ci();
        assert!(
            result.is_none(),
            "expected None when no CI env; got: {result:?}"
        );
    }

    #[test]
    fn detect_ci_some_when_run_id_set() {
        let _env = CI_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _g1 = unsafe_env_guard("GITHUB_RUN_ID", Some("123"));
        let _g2 = unsafe_env_guard("GITHUB_RUN_NUMBER", None);
        let _g3 = unsafe_env_guard("GITEA_OWNER", None);
        let _g4 = unsafe_env_guard("GITEA_REPO", None);
        let _g5 = unsafe_env_guard("GITHUB_REPOSITORY", None);
        let result = LockMeta::detect_ci();
        assert!(result.is_some(), "expected Some when GITHUB_RUN_ID set");
        let ci = result.unwrap();
        assert_eq!(ci.run_id, Some(123));
        assert!(ci.run_number.is_none());
    }

    // ---- acquire success ------------------------------------------------------

    #[tokio::test]
    async fn acquire_success_issues_acquire_cmd_then_watchdog() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire (mkdir -p + mkdir + chown)
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // release
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let guard = acquire(Arc::clone(&runner), "myhost", "deploy", &lock_path, None)
            .await
            .expect("acquire should succeed");

        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            2,
            "expected acquire + watchdog calls; got {calls:?}"
        );

        // First call: acquire cmd contains sudo mkdir -p and sudo mkdir
        let (_, _, acquire_cmd) = &calls[0];
        assert!(
            acquire_cmd.contains("sudo mkdir -p"),
            "acquire cmd must contain 'sudo mkdir -p'; got: {acquire_cmd}"
        );
        assert!(
            acquire_cmd.contains("sudo mkdir "),
            "acquire cmd must contain 'sudo mkdir'; got: {acquire_cmd}"
        );
        assert!(
            acquire_cmd.contains("sudo chown"),
            "acquire cmd must contain 'sudo chown'; got: {acquire_cmd}"
        );

        // Second call: watchdog
        let (_, _, watchdog_cmd) = &calls[1];
        assert!(
            watchdog_cmd.contains("sleep 3600"),
            "watchdog must contain 'sleep 3600'; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("sudo rmdir"),
            "watchdog must contain 'sudo rmdir'; got: {watchdog_cmd}"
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
            watchdog_cmd.ends_with('&'),
            "watchdog must be backgrounded; got: {watchdog_cmd}"
        );

        // Explicit release
        guard.release().await.expect("release should succeed");
        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 3, "expected acquire + watchdog + release");
    }

    // ---- acquire with meta ----------------------------------------------------

    #[tokio::test]
    async fn acquire_with_meta_calls_run_remote_with_stdin() {
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // acquire
            Ok(SshOutput::ok("")), // meta.json write (run_remote_with_stdin)
            Ok(SshOutput::ok("")), // watchdog
            Ok(SshOutput::ok("")), // release
        ]));
        let runner: Arc<dyn SshRunner> = Arc::clone(&mock) as Arc<dyn SshRunner>;

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let meta = LockMeta::new("homelab-ctl", "charlie", "mysvc", 3600, None);

        let guard = acquire(
            Arc::clone(&runner),
            "myhost",
            "deploy",
            &lock_path,
            Some(meta),
        )
        .await
        .expect("acquire with meta should succeed");

        let stdin_calls = mock.recorded_stdin_calls();
        assert_eq!(
            stdin_calls.len(),
            1,
            "expected one run_remote_with_stdin call; got: {stdin_calls:?}"
        );
        let (_, _, cmd, stdin_bytes) = &stdin_calls[0];
        assert!(
            cmd.contains("sudo install"),
            "meta write cmd must use sudo install; got: {cmd}"
        );
        assert!(
            cmd.contains("meta.json"),
            "meta write cmd must reference meta.json; got: {cmd}"
        );
        // Stdin must be valid JSON with holder_tool
        let parsed: serde_json::Value =
            serde_json::from_slice(stdin_bytes).expect("stdin must be valid JSON");
        assert_eq!(
            parsed["holder_tool"].as_str(),
            Some("homelab-ctl"),
            "holder_tool mismatch"
        );

        guard.release().await.expect("release should succeed");
    }

    // ---- acquire when held ----------------------------------------------------

    #[tokio::test]
    async fn acquire_when_held_returns_locked_error() {
        // acquire fails → test -d succeeds (held) → cat meta.json fails → stat
        let (_mock, runner) = make_mock(vec![
            Err(SshError::RemoteExit {
                node: "myhost".into(),
                code: 1,
                stderr: "mkdir: cannot create directory: File exists".into(),
            }),
            // sudo test -d (is it held?) → Ok (yes)
            Ok(SshOutput::ok("")),
            // sudo cat meta.json → fails (no meta)
            Err(SshError::RemoteExit {
                node: "myhost".into(),
                code: 1,
                stderr: "No such file".into(),
            }),
            // sudo stat (fallback age)
            Ok(SshOutput::ok("1700000000")),
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let result = acquire(Arc::clone(&runner), "myhost", "deploy", &lock_path, None).await;
        assert!(result.is_err(), "acquire should fail when lock is held");

        match result.unwrap_err() {
            HlError::Locked { message } => {
                assert!(
                    message.contains(&lock_path),
                    "Locked message must contain the lock path; got: {message}"
                );
            }
            other => panic!("expected HlError::Locked; got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn acquire_when_held_with_meta_json_surfaces_holder_tool() {
        let meta = LockMeta {
            schema_version: 1,
            holder_tool: "homelab-deployer".to_string(),
            node: "charlie".to_string(),
            project: "mysvc".to_string(),
            host: "ci-runner".to_string(),
            pid: 999,
            acquired_at: "2026-06-07T12:00:00Z".to_string(),
            ttl_secs: 3600,
            ci: None,
        };
        let meta_json = serde_json::to_string(&meta).unwrap();

        let (_mock, runner) = make_mock(vec![
            Err(SshError::RemoteExit {
                node: "myhost".into(),
                code: 1,
                stderr: "File exists".into(),
            }),
            // sudo test -d → held
            Ok(SshOutput::ok("")),
            // sudo cat meta.json → the JSON
            Ok(SshOutput::ok(&meta_json)),
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let result = acquire(Arc::clone(&runner), "myhost", "deploy", &lock_path, None).await;

        match result.unwrap_err() {
            HlError::Locked { message } => {
                assert!(
                    message.contains("homelab-deployer"),
                    "Locked message must surface holder_tool; got: {message}"
                );
            }
            other => panic!("expected HlError::Locked; got: {other:?}"),
        }
    }

    // ---- release idempotent ---------------------------------------------------

    #[tokio::test]
    async fn release_idempotent() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire
            Ok(SshOutput::ok("")), // watchdog
            Ok(SshOutput::ok("")), // first release
                                   // second release must be a no-op
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "svc");
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, None)
            .await
            .unwrap();

        guard.release().await.unwrap();
        guard.release().await.unwrap(); // second call must be no-op

        let calls = mock.recorded_calls();
        // acquire + watchdog + one release = 3; no fourth call
        assert_eq!(
            calls.len(),
            3,
            "second release() must be no-op; got calls: {calls:?}"
        );
    }

    // ---- watchdog TTL from meta -----------------------------------------------

    #[tokio::test]
    async fn acquire_watchdog_uses_meta_ttl() {
        let (mock, _runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire
            Ok(SshOutput::ok("")), // meta write (run_remote_with_stdin)
            Ok(SshOutput::ok("")), // watchdog
            Ok(SshOutput::ok("")), // release
        ]);
        let runner_dyn: Arc<dyn SshRunner> = Arc::clone(&mock) as Arc<dyn SshRunner>;

        let (_, lock_path) = deploy_lock_path("/tmp/test", "proj");
        let meta = LockMeta::new("homelab-ctl", "node1", "proj", 7200, None);

        let guard = acquire(
            Arc::clone(&runner_dyn),
            "host",
            "user",
            &lock_path,
            Some(meta),
        )
        .await
        .unwrap();

        let calls = mock.recorded_calls();
        // Find the watchdog call (not the stdin one)
        let watchdog = calls
            .iter()
            .find(|(_, _, cmd)| cmd.contains("sleep"))
            .map(|(_, _, cmd)| cmd.as_str());
        assert!(
            watchdog.is_some(),
            "watchdog call not found; calls: {calls:?}"
        );
        assert!(
            watchdog.unwrap().contains("sleep 7200"),
            "watchdog should use meta.ttl_secs=7200; got: {}",
            watchdog.unwrap()
        );

        guard.release().await.unwrap();
    }

    // ---- format_age -----------------------------------------------------------

    #[test]
    fn format_age_zero() {
        assert_eq!(format_age(0), "0 minutes ago");
    }

    #[test]
    fn format_age_seconds_under_minute() {
        assert_eq!(format_age(45), "0 minutes ago");
    }

    #[test]
    fn format_age_one_minute() {
        assert_eq!(format_age(60), "1 minute ago");
    }

    #[test]
    fn format_age_two_minutes() {
        assert_eq!(format_age(120), "2 minutes ago");
    }

    #[test]
    fn format_age_hours() {
        assert_eq!(format_age(7200), "2h 0m ago");
    }

    #[test]
    fn format_age_hours_and_minutes() {
        assert_eq!(format_age(3690), "1h 1m ago");
    }

    #[test]
    fn format_age_days() {
        // 2 days + 1 hour = 2 * 86400 + 3600 = 176400 secs
        assert_eq!(format_age(176_400), "2d 1h ago");
    }

    // ---- env guard helper (unsafe but scoped to single-threaded tests) --------

    struct EnvGuard {
        key: &'static str,
        old: Option<String>,
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: tests that use this guard must not run in parallel
            // (they are plain `#[test]`, not `#[tokio::test]`).  The unsafe
            // is required by Rust 2024 to document that the caller is responsible
            // for not racing concurrent reads/writes of the environment.
            unsafe {
                match &self.old {
                    Some(v) => std::env::set_var(self.key, v),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    fn unsafe_env_guard(key: &'static str, val: Option<&str>) -> EnvGuard {
        let old = std::env::var(key).ok();
        // SAFETY: single-threaded test context; no concurrent env access.
        unsafe {
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        EnvGuard { key, old }
    }

    // ---- cross-tool interop round-trip (FIX 8) --------------------------------

    /// Guard that the deployer's numeric CI fields deserialize correctly.
    ///
    /// Construct a JSON string exactly as homelab-deployer writes it (CI fields
    /// as JSON numbers, not strings), parse it, and assert the values round-trip.
    #[test]
    fn lock_meta_cross_tool_round_trip_deployer_format() {
        // JSON produced by homelab-deployer (run_id and run_number are numbers).
        let deployer_json = r#"{"schema_version":1,"holder_tool":"homelab-deploy","node":"n","project":"p","host":"h","pid":123,"acquired_at":"2024-01-01T00:00:00+00:00","ttl_secs":3600,"ci":{"run_id":987,"run_number":42,"owner":"o","repo":"r"}}"#;

        let meta: LockMeta =
            serde_json::from_str(deployer_json).expect("must deserialize deployer JSON");

        let ci = meta.ci.as_ref().expect("ci must be Some");
        assert_eq!(
            ci.run_id,
            Some(987),
            "run_id must deserialize as u64 987; got: {:?}",
            ci.run_id
        );
        assert_eq!(
            ci.run_number,
            Some(42),
            "run_number must deserialize as u64 42; got: {:?}",
            ci.run_number
        );
        assert_eq!(ci.owner.as_deref(), Some("o"));
        assert_eq!(ci.repo.as_deref(), Some("r"));

        // Also verify that a LockMeta serialized by hlctl re-parses correctly
        // (hlctl → JSON → hlctl round-trip).
        let hlctl_meta = LockMeta {
            schema_version: 1,
            holder_tool: "homelab-ctl".to_string(),
            node: "charlie".to_string(),
            project: "myapp".to_string(),
            host: "workstation".to_string(),
            pid: 42,
            acquired_at: "2024-01-01T00:00:00Z".to_string(),
            ttl_secs: 3600,
            ci: Some(CiLockInfo {
                run_id: Some(987),
                run_number: Some(42),
                owner: Some("org".to_string()),
                repo: Some("repo".to_string()),
            }),
        };
        let json = serde_json::to_string(&hlctl_meta).expect("serialize");
        let back: LockMeta = serde_json::from_str(&json).expect("deserialize hlctl json");
        assert_eq!(hlctl_meta, back, "hlctl round-trip must be lossless");

        // CI fields must be serialized as JSON numbers (not strings).
        let v: serde_json::Value = serde_json::from_str(&json).expect("parse as Value");
        assert!(
            v["ci"]["run_id"].is_number(),
            "run_id must be a JSON number; got: {}",
            v["ci"]["run_id"]
        );
        assert!(
            v["ci"]["run_number"].is_number(),
            "run_number must be a JSON number; got: {}",
            v["ci"]["run_number"]
        );
    }
}
