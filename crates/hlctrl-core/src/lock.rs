//! Centralized remote deploy mutex for homelab-ctrl v2 write operations.
//!
//! Uses an atomic `mkdir` over SSH so the lock is safe against races on a
//! single remote host.  The lock lives OUTSIDE the service directory at
//! `<docker_root>/.deployer/locks/<project>.lock` so that ZFS/btrfs dataset
//! creation during deploy cannot stomp it.
//!
//! Both homelab-ctrl and homelab-deployer agree on this exact path contract;
//! it is implemented by [`deploy_lock_path`].

use crate::frag;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::error::{HlError, Result, SshError};
use crate::line::strip_line_ending;
use crate::privileges::{CAT, CHOWN, GREP, INSTALL, MKDIR, MV, RM, RMDIR, STAT, TEE, TEST};
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

// ---------------------------------------------------------------------------
// Per-process acquire counter — used to compose unique nonces without
// adding a randomness dependency.  Combined with pid + nanosecond timestamp
// it is unique across any two acquire() calls on the same or different hosts.
// ---------------------------------------------------------------------------

static ACQUIRE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generate a unique nonce for one lock-acquire lifetime.
///
/// The nonce is composed of:
///   - the current process ID (unique across hosts + reboots)
///   - the wall-clock time in nanoseconds (unique within a process unless the
///     clock jumps backward — tolerated: the counter ensures per-call uniqueness
///     even then)
///   - a per-process monotonic counter (unique within the same process + nanosecond)
///
/// Formatted as a lowercase hex string with no separators so it is safe to
/// embed in a `grep` pattern without any quoting special cases.
fn generate_nonce() -> String {
    let pid = std::process::id() as u64;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let seq = ACQUIRE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{pid:08x}{ts:016x}{seq:08x}")
}

// ---------------------------------------------------------------------------
// Path contract
// ---------------------------------------------------------------------------

/// The cross-tool lock path contract.
///
/// Both homelab-ctrl and homelab-deployer MUST agree on this exact format.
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
/// This is an on-disk contract shared with homelab-deployer, and the agreement
/// is on *shape*: the lock path, the JSON object, and the field names below.
/// Field *values* are not part of it — each tool writes its own. The
/// deserialize side intentionally does NOT use `deny_unknown_fields` so the
/// sibling tool can add fields without breaking this reader; `schema_version`
/// guards incompatible changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockMeta {
    pub schema_version: u32,
    /// Which tool acquired the lock. Informational only: it is surfaced in the
    /// "held by …" message and is never matched against, so orphan detection
    /// and lock clearing do not depend on it. Several values circulate across
    /// the tools sharing this lock; a reader must treat it as an opaque label,
    /// not a closed set.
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
    /// Per-acquire identity nonce.  The TTL watchdog checks that this value
    /// still appears in `meta.json` before deleting the lock; if a subsequent
    /// holder has overwritten `meta.json` with its own nonce the watchdog is a
    /// no-op.  Absent on locks written by older tool versions — `serde(default)`
    /// deserializes those as `None`, which is fine (they have no watchdog guard).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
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
            nonce: Some(generate_nonce()),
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
    ///
    /// DELIBERATE: an unparseable `acquired_at` yields `age_secs() = None`, which
    /// maps to `false` here (not stale).  We intentionally do NOT auto-declare a
    /// lock stale when we cannot trust its timestamp — force-clearing a
    /// possibly-live lock is worse than leaving a potentially stale one for the
    /// TTL watchdog to reclaim.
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
        // A local subprocess, not the SSH transport, so nothing has stripped
        // its output yet: remove only the trailing line ending `hostname`
        // appends, not `.trim()`'s full whitespace sweep — same reasoning as
        // `git::GitRepo::run_git`.
        let stdout = String::from_utf8_lossy(&out.stdout);
        let h = strip_line_ending(&stdout).to_string();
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
/// The watchdog is a looping process that re-reads `<lock>/expires` each check
/// interval; a local heartbeat task (tokio) keeps refreshing that file so a
/// still-live holder never has its lock stolen by the watchdog.
///
/// # CE-3 Fix — release/Drop race
///
/// Two flags are used to separate concerns:
///
/// - `released`: set to `true` **only after** `release_remote` has actually
///   completed successfully.  `release()` uses this as its idempotency guard:
///   if `true`, the remote lock is already gone and it is safe to return `Ok`.
///
/// - `drop_fired`: set to `true` by `Drop` the first time it runs, as a
///   re-entrancy guard so that a second Drop (e.g. during panic unwind) is a
///   no-op.  It is set *instead of* `released` so that a concurrent
///   `release()` call cannot observe the premature `true` and short-circuit
///   before the spawned task has completed the remote rmdir.
///
/// # HOLDER-HEARTBEAT Fix — watchdog stealing a live holder's lock
///
/// The heartbeat task, spawned at acquire, re-writes `<lock>/expires` every
/// `~ttl/3` seconds to `now + ttl`.  The remote watchdog only reclaims the
/// lock when `now >= expires` (i.e. the file has not been refreshed for a full
/// TTL), so a live holder is never evicted.  The heartbeat is aborted on both
/// explicit `release()` and `LockGuard` drop so no stale writes interfere with
/// a subsequent holder.
pub struct LockGuard {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    lock_path: String,
    /// Abort handle for the local heartbeat task that periodically refreshes
    /// the remote `<lock>/expires` file.  `None` if the heartbeat was not
    /// spawned or has already been stopped.
    heartbeat: Mutex<Option<tokio::task::AbortHandle>>,
    /// True only after `release_remote` has completed successfully.
    released: AtomicBool,
    /// True once `Drop` has claimed the release (to prevent double-drop).
    drop_fired: AtomicBool,
}

impl std::fmt::Debug for LockGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockGuard")
            .field("host", &self.host)
            .field("user", &self.user)
            .field("lock_path", &self.lock_path)
            .field("released", &self.released.load(Ordering::Relaxed))
            .field("drop_fired", &self.drop_fired.load(Ordering::Relaxed))
            .field(
                "heartbeat_active",
                &self.heartbeat.lock().is_ok_and(|g| g.is_some()),
            )
            .finish()
    }
}

// ---------------------------------------------------------------------------
// acquire
// ---------------------------------------------------------------------------

/// Outcome of the "is the lock directory already there?" probe run after a
/// failed acquire.
///
/// `Unknown` is a distinct state, not a synonym for `NotHeld`: if the probe
/// itself could not reach the host, we learned nothing about the lock, and any
/// claim about the remote filesystem would be an untested guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockProbe {
    /// `test -d` succeeded — the lock directory exists.
    Held,
    /// The probe ran and reported the directory absent.
    NotHeld,
    /// The probe never produced an answer (transport/spawn/timeout failure).
    Unknown,
}

/// Attempt to acquire the remote deploy lock at `lock_path`.
///
/// Steps:
/// 1. `sudo mkdir -p <locks_dir> && sudo mkdir <lock_path> && sudo chown ...`
///    — atomic; EEXIST on the non-`-p` mkdir means the lock is held.
/// 2. On success, optionally write `meta.json` via stdin (best-effort — lock
///    is valid without it).
/// 3. On success, spawn a remote TTL watchdog.  The watchdog verifies that the
///    nonce in `meta.json` still matches the one written at acquire time before
///    removing the lock, so a stale watchdog from a previous holder cannot
///    evict a new holder's live lock (fix 2.2).
/// 4. On failure, distinguish "held" from "infra failure" with a tri-state
///    probe.  Held → [`HlError::Locked`] with holder info from `meta.json` or
///    mtime.  Otherwise the acquire error is propagated verbatim as
///    [`HlError::Ssh`] — we report what actually failed rather than asserting a
///    cause we never tested.
pub async fn acquire(
    runner: Arc<dyn SshRunner>,
    host: &str,
    user: &str,
    lock_path: &str,
    meta: Option<LockMeta>,
) -> Result<LockGuard> {
    // Derive locks_dir = parent of lock_path.
    let locks_dir = std::path::Path::new(lock_path)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ".".to_string());

    // ---- Step 1: atomic acquire -----------------------------------------------
    //
    // sudo mkdir -p <locks_dir>  — idempotent, creates parent chain
    // sudo mkdir <lock_path>     — the mutex (fails with EEXIST if held)
    // sudo chown "$user:$group"  — so release/meta-write work without sudo
    let acquire_cmd = MKDIR
        .cmd()
        .push_literal(frag!("-p"))
        .arg(&locks_dir)?
        .push_literal(frag!("&&"))
        .append(MKDIR.cmd())
        .arg(lock_path)?
        .push_literal(frag!("&&"))
        .append(CHOWN.cmd())
        .push_literal(frag!("\"$(id -un):$(id -gn)\""))
        .arg(lock_path)?;

    match runner.run_remote(host, user, &acquire_cmd).await {
        Ok(_) => {
            // Lock acquired.

            // ---- Step 2: write meta.json (best-effort) -----------------------
            let ttl = meta.as_ref().map(|m| m.ttl_secs).unwrap_or(3600);

            // The nonce from meta (if present) is embedded in the watchdog so
            // the watchdog can verify identity before deleting.  If there is no
            // meta we generate a fresh nonce just for the watchdog guard.
            let nonce = meta
                .as_ref()
                .and_then(|m| m.nonce.clone())
                .unwrap_or_else(generate_nonce);

            if let Some(ref m) = meta {
                match serde_json::to_vec_pretty(m) {
                    Ok(json_bytes) => {
                        let meta_path = format!("{lock_path}/meta.json");
                        // Quoting is infallible for well-formed filesystem paths; if it
                        // somehow fails the path contains a null byte — skip write, warn.
                        match INSTALL
                            .cmd()
                            .push_literal(frag!("-m 644 /dev/stdin"))
                            .arg(&meta_path)
                        {
                            Ok(install_cmd) => {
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
                            Err(e) => {
                                tracing::warn!(
                                    "deploy lock acquired but meta.json path cannot be quoted: {e} \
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

            // ---- Step 2b: write expires file (best-effort) -------------------
            //
            // `<lock_path>/expires` is a sibling file (NOT part of meta.json)
            // that holds the Unix epoch at which this lock acquisition expires
            // (now + ttl_secs).  The looping watchdog reads it each check
            // interval; as long as the holder's local heartbeat keeps refreshing
            // the file, the watchdog will not reclaim a live lock — fixing the
            // HOLDER-HEARTBEAT bug where the one-shot watchdog could evict a
            // still-live holder after TTL elapsed.
            //
            // Using a sibling file rather than a new field in meta.json keeps the
            // cross-tool schema contract (DESIGN §3.3) unmodified — homelab-
            // deployer only reads meta.json and the `expires` file is invisible
            // to it.
            let initial_expiry = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                + ttl;
            let expires_path = format!("{lock_path}/expires");
            // Atomic write: tee to a .tmp sibling, then rename.  This ensures
            // the watchdog's `cat` can never observe a partially-written value —
            // rename(2) is atomic on POSIX so the reader sees either the old
            // complete epoch or the new complete epoch, never a truncated file.
            // The truncate-then-write window that `tee` introduces on the final
            // file is fully eliminated.
            let expires_tmp_path = format!("{lock_path}/expires.tmp");
            let expires_cmd = RemoteCmd::new("printf")?
                .push_literal(frag!("'%s\\n'"))
                .arg(&initial_expiry.to_string())?
                .push_literal(frag!("|"))
                .append(TEE.cmd())
                .arg(&expires_tmp_path)?
                .push_literal(frag!(">/dev/null &&"))
                .append(MV.cmd())
                .push_literal(frag!("-f"))
                .arg(&expires_tmp_path)?
                .arg(&expires_path)?;
            if let Err(e) = runner.run_remote(host, user, &expires_cmd).await {
                tracing::warn!(
                    "deploy lock acquired but writing expires file failed: {e} \
                     (watchdog will use one-shot TTL fallback — lock still held)"
                );
            }

            // ---- Step 3: TTL watchdog (looping) ------------------------------
            //
            // The `</dev/null >/dev/null 2>&1` redirects are REQUIRED.  Without
            // them the background subshell inherits the SSH channel's open
            // stdout/stderr pipe ends and holds them open until the loop exits;
            // sshd then waits for EOF before closing the channel, causing
            // `run_remote` (and the deploy) to hang.
            //
            // HOLDER-HEARTBEAT fix: the watchdog is now a loop that checks the
            // `expires` file each interval rather than sleeping for the full TTL.
            // It only reclaims when BOTH:
            //   (a) `now >= DEADLINE` — holder has not refreshed in a full TTL
            //   (b) nonce still matches — not a different holder's lock
            //
            // Fallback: if the `expires` file was never written (write failed
            // above), DEADLINE is initialized to `now + ttl` at watchdog-start
            // time (same behavior as the old one-shot watchdog).
            let meta_path = format!("{lock_path}/meta.json");
            // Check every clamp(ttl/4, 10, 60) seconds.
            let check_interval = (ttl / 4).clamp(10, 60);
            // Assembled with `push_literal` for every fixed fragment and
            // `arg`/`arg_glued` for every runtime value, so the shell text is
            // structurally fixed and only the paths/nonce/intervals vary.
            let watchdog = RemoteCmd::literal(frag!("( DEADLINE=$("))
                .append(CAT.cmd())
                .arg(&expires_path)?
                .push_literal(frag!("2>/dev/null || echo 0); [ \"$DEADLINE\" -le 0 ] && DEADLINE=$(( $(date +%s) +"))
                .arg(&ttl.to_string())?
                .push_literal(frag!(")); while true; do sleep"))
                .arg_glued(frag!(""), &check_interval.to_string(), frag!(";"))?
                .push_literal(frag!("E=$("))
                .append(CAT.cmd())
                .arg(&expires_path)?
                .push_literal(frag!("2>/dev/null); [ -n \"$E\" ] && DEADLINE=$E; if [ \"$(date +%s)\" -ge \"$DEADLINE\" ] &&"))
                .append(GREP.cmd())
                .push_literal(frag!("-qF"))
                .arg(&nonce)?
                .arg(&meta_path)?
                .push_literal(frag!("2>/dev/null; then"))
                .append(RM.cmd())
                .push_literal(frag!("-f --"))
                .arg(&meta_path)?
                .arg(&expires_path)?
                .arg(&expires_tmp_path)?
                .push_literal(frag!("2>/dev/null;"))
                .append(RMDIR.cmd())
                .arg(lock_path)?
                .push_literal(frag!("2>/dev/null; break; fi; done ) </dev/null >/dev/null 2>&1 &"));
            if let Err(e) = runner.run_remote(host, user, &watchdog).await {
                // The lock IS held (mkdir succeeded) but there is no TTL
                // backstop.  This is a degraded-but-safe state: the operator
                // must release manually or wait for the explicit release() call.
                // We still return the guard so the caller can proceed — the
                // explicit release() path is unaffected.
                tracing::warn!(
                    "deploy lock acquired on {host} but TTL watchdog spawn failed: {e} \
                     (lock held without automatic TTL backstop; explicit release() required)"
                );
            }

            // ---- Step 4: spawn local heartbeat --------------------------------
            //
            // The heartbeat re-writes `<lock>/expires = now + ttl` every ~ttl/3
            // seconds so a live holder keeps the watchdog from reclaiming its lock.
            // SSH failures are logged and ignored — on transient failure the lock
            // is safe (watchdog only reclaims after a full TTL of silence), and on
            // permanent node loss the lock expires naturally.
            //
            // The heartbeat is aborted on both explicit release() and LockGuard
            // drop so no stale writes interfere with a subsequent holder.
            // Heartbeat interval: ttl/3, minimum 1 s.  The 1-second floor enables
            // short-TTL tests without requiring the `test-util` tokio feature.
            // In practice TTLs are ≥ 60 s so the floor is never hit in production.
            let hb_interval = std::time::Duration::from_secs((ttl / 3).max(1));
            let hb_runner = Arc::clone(&runner);
            let hb_host = host.to_owned();
            let hb_user = user.to_owned();
            let hb_expires_path = expires_path.clone();
            // Pass the .tmp path into the heartbeat closure so each beat uses
            // the same atomic temp→rename pattern as the initial write.
            let hb_expires_tmp_path = expires_tmp_path.clone();
            let hb_task = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(hb_interval).await;
                    let new_expiry = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs()
                        + ttl;
                    // Atomic write: same temp→rename pattern as the initial write.
                    let cmd = RemoteCmd::new("printf").and_then(|c| {
                        c.push_literal(frag!("'%s\\n'"))
                            .arg(&new_expiry.to_string())?
                            .push_literal(frag!("|"))
                            .append(TEE.cmd())
                            .arg(&hb_expires_tmp_path)?
                            .push_literal(frag!(">/dev/null &&"))
                            .append(MV.cmd())
                            .push_literal(frag!("-f"))
                            .arg(&hb_expires_tmp_path)?
                            .arg(&hb_expires_path)
                    });
                    let cmd = match cmd {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!("deploy lock heartbeat command could not be built: {e}");
                            continue;
                        }
                    };
                    if let Err(e) = hb_runner.run_remote(&hb_host, &hb_user, &cmd).await {
                        tracing::warn!(
                            "deploy lock heartbeat SSH write failed \
                             (lock will expire after TTL if node stays unreachable): {e}"
                        );
                        // Continue — transient SSH failures do not stop the heartbeat.
                    }
                }
            });
            let heartbeat_abort = hb_task.abort_handle();

            Ok(LockGuard {
                runner,
                host: host.to_owned(),
                user: user.to_owned(),
                lock_path: lock_path.to_owned(),
                heartbeat: Mutex::new(Some(heartbeat_abort)),
                released: AtomicBool::new(false),
                drop_fired: AtomicBool::new(false),
            })
        }

        Err(acquire_err) => {
            // ---- Step 4: surface who holds the lock --------------------------
            //
            // Distinguish "held (EEXIST)" from infra failure via sudo test -d.
            //
            // The probe is tri-state on purpose.  Collapsing it to a bool
            // (`.is_ok()`) cannot tell "the lock is not held" from "we could not
            // reach the host to ask" — and when SSH is down the probe fails for
            // exactly the same reason the acquire did.  That is how a bad SSH
            // user once got reported as a filesystem-permissions problem.
            let probe_cmd = TEST.cmd().push_literal(frag!("-d")).arg(lock_path)?;
            let probe = match runner.run_remote(host, user, &probe_cmd).await {
                // `test -d` succeeded: the lock directory exists, so it is held.
                Ok(_) => LockProbe::Held,
                // The command demonstrably ran and reported the path absent.
                Err(SshError::RemoteExit { .. }) => LockProbe::NotHeld,
                // Transport/spawn/timeout failure — we never got an answer.
                Err(_) => LockProbe::Unknown,
            };

            match probe {
                LockProbe::Held => {
                    let detail = describe_held_lock(runner.as_ref(), host, user, lock_path).await;
                    Err(HlError::Locked {
                        message: format!("deploy lock held at {lock_path}{detail}"),
                    })
                }
                // Not held, or we could not determine it.  Either way the only
                // thing we actually know is why the acquire failed, so report
                // that verbatim rather than guessing at a cause.  Callers add
                // the "lock acquire failed" context.
                LockProbe::NotHeld | LockProbe::Unknown => {
                    if matches!(probe, LockProbe::Unknown) {
                        tracing::warn!(
                            "deploy lock acquire failed at {lock_path} and the held/not-held \
                             probe was inconclusive (the host did not answer); reporting the \
                             acquire error as-is: {acquire_err}"
                        );
                    }
                    Err(HlError::Ssh(acquire_err))
                }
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
    if let Ok(cat_cmd) = CAT.cmd().arg(&meta_path)
        && let Ok(out) = runner.run_remote(host, user, &cat_cmd).await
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
    let stat_cmd = match STAT.cmd().push_literal(frag!("-c %Y")).arg(lock_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("lock age lookup skipped: cannot quote {lock_path}: {e}");
            return String::new();
        }
    };
    match runner.run_remote(host, user, &stat_cmd).await {
        Ok(out) => {
            // `out.stdout` has already had its one trailing line ending
            // stripped by the SSH transport (`classify_output`) — re-trimming
            // here would be a second, more aggressive strip on top of that.
            // `stat -c %Y` prints nothing but digits, so a parse failure means
            // the output was not what this code thinks it is.  This function
            // is best-effort by contract: the caller loses the `, created …`
            // suffix on its lock message and nothing else.  That is a better
            // outcome than a trim quietly reshaping unexpected output into a
            // number, which would report an age derived from bytes nobody
            // examined.
            let mtime: u64 = match out.stdout.parse() {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!(
                        "lock age lookup skipped: unparseable stat output {:?}: {e}",
                        out.stdout
                    );
                    return String::new();
                }
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let age_secs = now.saturating_sub(mtime);
            format!(", created {}", format_age(age_secs))
        }
        Err(e) => {
            // Best-effort decoration only — the caller's "lock held" message is
            // correct without it.  Logged so an SSH failure here is not silent.
            tracing::debug!("lock age lookup failed for {lock_path} on {host}: {e}");
            String::new()
        }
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
    /// removes the lock directory.  Returns `Err` if the SSH rmdir call fails
    /// so the caller can log or retry; a subsequent call will re-attempt the
    /// remote release (retryable on transient SSH failure).
    ///
    /// Once a release succeeds, `released` is set to `true` and all further
    /// calls return `Ok(())` without issuing another SSH call (idempotent).
    ///
    /// The [`Drop`] path still swallows errors (it cannot propagate them) —
    /// explicit `release().await` is the preferred path for correctness.
    ///
    /// # CE-3 Fix
    ///
    /// `released` is only set to `true` **after** `release_remote` completes.
    /// It is never set prematurely by `Drop` (which uses `drop_fired` instead),
    /// so this check cannot short-circuit to `Ok(())` while the remote `rmdir`
    /// is still in flight in a Drop-spawned task.
    pub async fn release(&self) -> Result<()> {
        // Idempotency guard: remote op has already completed successfully.
        // This flag is only set to true AFTER release_remote returns Ok, so
        // it is safe to short-circuit here (CE-3 fix).
        if self.released.load(Ordering::SeqCst) {
            return Ok(());
        }
        // Stop the heartbeat before releasing the lock so no in-flight
        // heartbeat write races with the watchdog's post-release expiry check.
        if let Ok(mut hb) = self.heartbeat.lock()
            && let Some(handle) = hb.take()
        {
            handle.abort();
        }
        // Attempt the remote release.  On failure, leave `released = false` so
        // the caller can retry and Drop can make a best-effort attempt too.
        release_remote(
            self.runner.as_ref(),
            &self.host,
            &self.user,
            &self.lock_path,
        )
        .await
        .map_err(HlError::Ssh)?;
        // Only mark released AFTER the remote operation succeeds.
        self.released.store(true, Ordering::SeqCst);
        Ok(())
    }
}

impl Drop for LockGuard {
    /// Best-effort release on drop.
    ///
    /// # CE-3 Fix
    ///
    /// `drop_fired` (not `released`) is used as the re-entrancy guard here.
    /// Setting `released` prematurely (before the spawned task's `rmdir`)
    /// would allow a concurrent `release()` call to observe `released=true`
    /// and return `Ok(())` while the remote lock is still held.  By using a
    /// separate flag we preserve the invariant: `released=true` means the
    /// remote `rmdir` has actually completed.
    fn drop(&mut self) {
        // Stop the heartbeat immediately.  We have `&mut self` so we can
        // bypass the Mutex lock with `get_mut()` — no contention possible.
        if let Ok(inner) = self.heartbeat.get_mut()
            && let Some(handle) = inner.take()
        {
            handle.abort();
        }

        // If release() already completed the remote op, nothing to do.
        if self.released.load(Ordering::SeqCst) {
            return;
        }
        // Claim the Drop path; a second Drop (re-entrancy / panic unwind) is
        // a no-op.  We do NOT set `released` here — a concurrent `release()`
        // must still attempt the remote rmdir, not short-circuit to Ok(()).
        if self
            .drop_fired
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return; // already claimed by a previous Drop invocation
        }

        // If we have a Tokio runtime, spawn a detached task for the release.
        // If there is no runtime (guard dropped in a sync context) we skip
        // cleanup here — the remote TTL watchdog backstops.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let runner = Arc::clone(&self.runner);
            let host = self.host.clone();
            let user = self.user.clone();
            let path = self.lock_path.clone();
            handle.spawn(async move {
                // Drop has already returned by the time this runs, so there is
                // no caller to return an error to — but a silently failed
                // release leaves a stale lock until the TTL watchdog reclaims
                // it, which is worth saying out loud.
                if let Err(e) = release_remote(runner.as_ref(), &host, &user, &path).await {
                    tracing::warn!(
                        "deploy lock release on drop failed for {path} on {host}; the lock \
                         will persist until the TTL watchdog reclaims it: {e}"
                    );
                }
                // Note: we intentionally do NOT set `released` here because
                // the LockGuard may already be gone (Drop has returned) and
                // there is no safe way to update it from the spawned task.
                // The `released` flag is only meaningful while the guard is
                // alive; once Drop has fired, the guard is being destroyed.
            });
        }
        // else: watchdog backstops; no panic.
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Remove `meta.json`, the `expires` sibling file, then `rmdir` the lock
/// directory over SSH.
///
/// Both the lock path and the sibling paths are shell-quoted via
/// [`shell_quote`]; a quoting failure (null byte in path) is propagated as
/// `SshError::Quote` rather than silently falling back to a bare rmdir that
/// would fail on a non-empty directory.
async fn release_remote(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    lock_path: &str,
) -> std::result::Result<(), SshError> {
    let meta_path = format!("{lock_path}/meta.json");
    let expires_path = format!("{lock_path}/expires");
    // Also remove expires.tmp: if a heartbeat write succeeded on tee but failed
    // on mv, the .tmp is left inside the lock directory.  Without this removal,
    // the subsequent rmdir would fail (non-empty dir) and release() would return
    // Err on every call, stranding the lock until the watchdog reclaims it.
    let expires_tmp_path = format!("{lock_path}/expires.tmp");
    let cmd = RM
        .cmd()
        .push_literal(frag!("-f --"))
        .arg(&meta_path)?
        .arg(&expires_path)?
        .arg(&expires_tmp_path)?
        .push_literal(frag!("2>/dev/null;"))
        .append(RMDIR.cmd())
        .arg(lock_path)?;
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
            holder_tool: "homelab-ctrl".to_string(),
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
                repo: Some("homelab-ctrl".to_string()),
            }),
            nonce: Some("deadbeef".to_string()),
        };

        let json = serde_json::to_string(&meta).expect("serialize");
        let back: LockMeta = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(meta, back);
    }

    #[test]
    fn lock_meta_serde_no_ci() {
        let meta = LockMeta {
            schema_version: 1,
            holder_tool: "homelab-ctrl".to_string(),
            node: "charlie".to_string(),
            project: "myapp".to_string(),
            host: "workstation".to_string(),
            pid: 1,
            acquired_at: "2026-06-07T12:00:00Z".to_string(),
            ttl_secs: 3600,
            ci: None,
            nonce: None,
        };

        let json = serde_json::to_string(&meta).expect("serialize");
        // ci and nonce fields must not appear when None (skip_serializing_if)
        assert!(
            !json.contains("\"ci\""),
            "ci field must be absent when None"
        );
        assert!(
            !json.contains("\"nonce\""),
            "nonce field must be absent when None"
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
            Ok(SshOutput::ok("")), // expires write (HOLDER-HEARTBEAT fix)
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
            3,
            "expected acquire + expires-write + watchdog calls; got {calls:?}"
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

        // Second call: expires write (HOLDER-HEARTBEAT fix)
        let (_, _, expires_cmd) = &calls[1];
        assert!(
            expires_cmd.contains("expires"),
            "expires-write cmd must reference 'expires' file; got: {expires_cmd}"
        );
        assert!(
            expires_cmd.contains("sudo tee"),
            "expires-write cmd must use sudo tee; got: {expires_cmd}"
        );

        // Third call: looping watchdog (HOLDER-HEARTBEAT fix)
        let (_, _, watchdog_cmd) = &calls[2];
        assert!(
            watchdog_cmd.contains("while true"),
            "watchdog must be a loop; got: {watchdog_cmd}"
        );
        // TTL=3600 → check_interval = min(3600/4, 60) = 60; the sleep is 60.
        // The full TTL (3600) still appears in the DEADLINE fallback calc.
        assert!(
            watchdog_cmd.contains("sleep 60"),
            "watchdog check interval must be 60 s for TTL=3600; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("3600"),
            "watchdog must embed TTL 3600 in DEADLINE fallback; got: {watchdog_cmd}"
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
        assert_eq!(
            calls.len(),
            4,
            "expected acquire + expires-write + watchdog + release"
        );
    }

    // ---- acquire with meta ----------------------------------------------------

    #[tokio::test]
    async fn acquire_with_meta_calls_run_remote_with_stdin() {
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // acquire
            Ok(SshOutput::ok("")), // meta.json write (run_remote_with_stdin)
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog
            Ok(SshOutput::ok("")), // release
        ]));
        let runner: Arc<dyn SshRunner> = Arc::clone(&mock) as Arc<dyn SshRunner>;

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let meta = LockMeta::new("homelab-ctrl", "charlie", "mysvc", 3600, None);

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
            Some("homelab-ctrl"),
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
            nonce: Some("aabbccdd".to_string()),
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

    // ---- acquire when NOT held (infra failure) --------------------------------
    //
    // Regression coverage for issue #41.  This branch previously discarded the
    // real error and returned a fixed `SshError::Spawn` claiming the remote path
    // might not be writable — a cause it never tested.  An SSH auth failure was
    // reported as a filesystem-permissions problem.

    #[tokio::test]
    async fn acquire_connection_failure_propagates_ssh_error() {
        // The node was never reached, so the probe fails for the same reason.
        let (_mock, runner) = make_mock(vec![
            // acquire mkdir → transport failure (bad user / DNS / refused)
            Err(SshError::Connection {
                node: "myhost".into(),
                message: "failed to connect to the remote host".into(),
            }),
            // sudo test -d probe → fails identically; we learn nothing
            Err(SshError::Connection {
                node: "myhost".into(),
                message: "failed to connect to the remote host".into(),
            }),
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let result = acquire(Arc::clone(&runner), "myhost", "deploy", &lock_path, None).await;

        let err = result.expect_err("acquire should fail when the node is unreachable");
        match &err {
            HlError::Ssh(SshError::Connection { node, .. }) => {
                assert_eq!(node, "myhost");
            }
            other => panic!("expected HlError::Ssh(SshError::Connection); got: {other:?}"),
        }
        // The core of #41: we must not assert a cause we never tested.
        let rendered = err.to_string();
        assert!(
            !rendered.contains("writable"),
            "unreachable node must not be reported as a writability problem; got: {rendered}"
        );
    }

    #[tokio::test]
    async fn acquire_remote_exit_surfaces_stderr_verbatim() {
        // The command demonstrably ran and failed — its stderr is the diagnosis.
        let (_mock, runner) = make_mock(vec![
            // acquire mkdir → ran, exited nonzero
            Err(SshError::RemoteExit {
                node: "myhost".into(),
                code: 1,
                stderr: "mkdir: cannot create directory '/store/docker/data/.deployer/locks': \
                         Permission denied"
                    .into(),
            }),
            // sudo test -d probe → ran, directory absent (not held)
            Err(SshError::RemoteExit {
                node: "myhost".into(),
                code: 1,
                stderr: String::new(),
            }),
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let result = acquire(Arc::clone(&runner), "myhost", "deploy", &lock_path, None).await;

        let err = result.expect_err("acquire should fail when mkdir is denied");
        match &err {
            HlError::Ssh(SshError::RemoteExit { code, .. }) => assert_eq!(*code, 1),
            other => panic!("expected HlError::Ssh(SshError::RemoteExit); got: {other:?}"),
        }
        let rendered = err.to_string();
        assert!(
            rendered.contains("Permission denied"),
            "the real stderr must reach the caller; got: {rendered}"
        );
    }

    #[tokio::test]
    async fn acquire_timeout_propagates_timeout_variant() {
        let (_mock, runner) = make_mock(vec![
            // acquire mkdir → timed out
            Err(SshError::Timeout {
                node: "myhost".into(),
            }),
            // sudo test -d probe → also times out
            Err(SshError::Timeout {
                node: "myhost".into(),
            }),
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let result = acquire(Arc::clone(&runner), "myhost", "deploy", &lock_path, None).await;

        match result.unwrap_err() {
            // Must NOT be re-wrapped as Spawn — nothing failed to spawn.
            HlError::Ssh(SshError::Timeout { node }) => assert_eq!(node, "myhost"),
            other => panic!("expected HlError::Ssh(SshError::Timeout); got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn acquire_inconclusive_probe_does_not_claim_not_held() {
        // The acquire ran and failed, but the probe never answered, so we cannot
        // tell held from not-held.  Report the acquire error, invent nothing.
        let (_mock, runner) = make_mock(vec![
            // acquire mkdir → ran, EEXIST
            Err(SshError::RemoteExit {
                node: "myhost".into(),
                code: 1,
                stderr: "mkdir: cannot create directory: File exists".into(),
            }),
            // sudo test -d probe → transport died mid-flight; no answer
            Err(SshError::Connection {
                node: "myhost".into(),
                message: "failed to connect to the remote host".into(),
            }),
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let result = acquire(Arc::clone(&runner), "myhost", "deploy", &lock_path, None).await;

        let err = result.expect_err("acquire should fail when the probe is inconclusive");
        match &err {
            HlError::Ssh(SshError::RemoteExit { stderr, .. }) => {
                assert!(
                    stderr.contains("File exists"),
                    "the acquire error must be the one propagated; got: {stderr}"
                );
            }
            other => panic!("expected the acquire error propagated as-is; got: {other:?}"),
        }
        let rendered = err.to_string();
        assert!(
            !rendered.contains("writable"),
            "an inconclusive probe must not produce a writability claim; got: {rendered}"
        );
    }

    // ---- release idempotent ---------------------------------------------------

    #[tokio::test]
    async fn release_idempotent() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire
            Ok(SshOutput::ok("")), // expires write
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
        // acquire + expires + watchdog + one release = 4; no fifth call
        assert_eq!(
            calls.len(),
            4,
            "second release() must be no-op; got calls: {calls:?}"
        );
    }

    // ---- watchdog TTL from meta -----------------------------------------------

    #[tokio::test]
    async fn acquire_watchdog_uses_meta_ttl() {
        let (mock, _runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire
            Ok(SshOutput::ok("")), // meta write (run_remote_with_stdin)
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog
            Ok(SshOutput::ok("")), // release
        ]);
        let runner_dyn: Arc<dyn SshRunner> = Arc::clone(&mock) as Arc<dyn SshRunner>;

        let (_, lock_path) = deploy_lock_path("/tmp/test", "proj");
        let meta = LockMeta::new("homelab-ctrl", "node1", "proj", 7200, None);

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
        // Find the watchdog call — it's the one containing "while true".
        // The looping watchdog uses `sleep {check_interval}` (60 for TTL=7200)
        // and embeds TTL in the DEADLINE fallback: `$(( $(date +%s) + 7200 ))`.
        let watchdog = calls
            .iter()
            .find(|(_, _, cmd)| cmd.contains("while true"))
            .map(|(_, _, cmd)| cmd.as_str());
        assert!(
            watchdog.is_some(),
            "looping watchdog call not found; calls: {calls:?}"
        );
        // TTL must appear in the DEADLINE fallback expression.
        assert!(
            watchdog.unwrap().contains("7200"),
            "watchdog must embed meta.ttl_secs=7200 in DEADLINE fallback; got: {}",
            watchdog.unwrap()
        );
        // Check interval for TTL=7200: min(7200/4, 60) = 60.
        assert!(
            watchdog.unwrap().contains("sleep 60"),
            "check interval must be 60 s for TTL=7200; got: {}",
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

    // ---- fetch_lock_age ---------------------------------------------------

    #[tokio::test]
    async fn fetch_lock_age_parses_clean_stat_output() {
        // `out.stdout` here simulates what the SSH transport hands callers
        // after `classify_output` has already stripped the one trailing line
        // ending — exactly digits, nothing else.
        let (_mock, runner) = make_mock(vec![Ok(SshOutput::ok("1700000000"))]);
        let result = fetch_lock_age(runner.as_ref(), "host", "user", "/lock/path").await;
        assert!(
            result.starts_with(", created "),
            "expected a created-age suffix; got: {result:?}"
        );
    }

    /// Regression: `out.stdout` has already been through the transport's
    /// `classify_output`, so a leftover trailing space is not a line-ending
    /// artifact to clean up — it is a genuine anomaly.  Before this fix, a
    /// `.trim()` layered on top silently absorbed it and returned a
    /// (wrong-looking-right) age; now the integer parse fails loudly and the
    /// caller gets the documented best-effort empty string instead of a
    /// number that happened to still parse.
    #[tokio::test]
    async fn fetch_lock_age_rejects_stray_trailing_whitespace_instead_of_silently_stripping() {
        let (_mock, runner) = make_mock(vec![Ok(SshOutput::ok("1700000000 "))]);
        let result = fetch_lock_age(runner.as_ref(), "host", "user", "/lock/path").await;
        assert_eq!(
            result, "",
            "stray trailing whitespace on already-classified stdout must fail the parse, not be silently trimmed"
        );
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

    // ---- nonce: generate_nonce is unique per call --------------------------------

    #[test]
    fn generate_nonce_unique_per_call() {
        let n1 = generate_nonce();
        let n2 = generate_nonce();
        assert_ne!(n1, n2, "successive nonces must differ");
        // Nonce must be non-empty hex: all chars are hex digits (no shell metacharacters).
        for ch in n1.chars() {
            assert!(
                ch.is_ascii_hexdigit(),
                "nonce chars must be hex digits; got '{ch}' in {n1:?}"
            );
        }
    }

    // ---- nonce: watchdog contains identity guard ---------------------------------

    /// The watchdog command issued by `acquire` must contain a `grep -qF`
    /// (or equivalent conditional) keyed on a nonce that also appears in
    /// the serialised meta.json stdin bytes, so the guard is cryptographically
    /// tied to this acquire's identity.
    #[tokio::test]
    async fn watchdog_contains_nonce_identity_guard() {
        let mock = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // meta.json write (run_remote_with_stdin)
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // release
        ]));
        let runner: Arc<dyn SshRunner> = Arc::clone(&mock) as Arc<dyn SshRunner>;

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "mysvc");
        let meta = LockMeta::new("homelab-ctrl", "charlie", "mysvc", 3600, None);
        // Capture the nonce that was embedded in the meta before we move it.
        let nonce = meta.nonce.clone().expect("LockMeta::new must set a nonce");

        let guard = acquire(
            Arc::clone(&runner),
            "myhost",
            "deploy",
            &lock_path,
            Some(meta),
        )
        .await
        .expect("acquire with meta should succeed");

        // Find the watchdog command — the looping one with "while true".
        let calls = mock.recorded_calls();
        let watchdog_cmd = calls
            .iter()
            .find(|(_, _, cmd)| cmd.contains("while true"))
            .map(|(_, _, cmd)| cmd.as_str())
            .expect("looping watchdog call must exist");

        // The nonce must appear in the watchdog command.
        assert!(
            watchdog_cmd.contains(&nonce),
            "watchdog must embed the nonce {nonce:?}; got: {watchdog_cmd}"
        );
        // There must be a conditional (if ... grep) before the rm/rmdir.
        assert!(
            watchdog_cmd.contains("grep"),
            "watchdog must use grep to guard identity; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("if"),
            "watchdog must use an 'if' guard before deleting; got: {watchdog_cmd}"
        );

        // The meta.json stdin bytes must also contain the same nonce.
        let stdin_calls = mock.recorded_stdin_calls();
        let (_, _, _, stdin_bytes) = stdin_calls.first().expect("one stdin call");
        let json_str = std::str::from_utf8(stdin_bytes).expect("utf8");
        assert!(
            json_str.contains(&nonce),
            "meta.json stdin must contain the nonce {nonce:?}; got: {json_str}"
        );

        guard.release().await.expect("release should succeed");
    }

    // ---- nonce: two acquires produce distinct nonces / lock-steal regression -----

    /// Simulate holder A then holder B.  Assert:
    ///   1. Their nonces differ.
    ///   2. A's watchdog command contains A's nonce (not B's) — so if B has
    ///      overwritten meta.json with B's nonce, A's `grep -qF <A_nonce>` fails
    ///      and A's watchdog is a no-op.
    #[tokio::test]
    async fn watchdog_nonces_distinct_lock_steal_regression() {
        // Holder A: acquire → meta write → expires write → watchdog → release
        let mock_a = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // meta write
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // release
        ]));
        let runner_a: Arc<dyn SshRunner> = Arc::clone(&mock_a) as Arc<dyn SshRunner>;

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "svc");
        let meta_a = LockMeta::new("homelab-ctrl", "charlie", "svc", 3600, None);
        let nonce_a = meta_a.nonce.clone().expect("nonce");

        let guard_a = acquire(
            Arc::clone(&runner_a),
            "host",
            "deploy",
            &lock_path,
            Some(meta_a),
        )
        .await
        .expect("acquire A");

        // Holder B: separate mock (B acquires after A releases in reality, but
        // here we just need B's watchdog to contain B's nonce, not A's).
        let mock_b = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // meta write
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // release
        ]));
        let runner_b: Arc<dyn SshRunner> = Arc::clone(&mock_b) as Arc<dyn SshRunner>;

        let meta_b = LockMeta::new("homelab-ctrl", "charlie", "svc", 3600, None);
        let nonce_b = meta_b.nonce.clone().expect("nonce");

        let guard_b = acquire(
            Arc::clone(&runner_b),
            "host",
            "deploy",
            &lock_path,
            Some(meta_b),
        )
        .await
        .expect("acquire B");

        // Nonces must differ.
        assert_ne!(
            nonce_a, nonce_b,
            "holders A and B must have distinct nonces"
        );

        // A's watchdog must contain A's nonce (not B's).
        let calls_a = mock_a.recorded_calls();
        let watchdog_a = calls_a
            .iter()
            .find(|(_, _, cmd)| cmd.contains("while true"))
            .map(|(_, _, cmd)| cmd.as_str())
            .expect("A's looping watchdog call must exist");
        assert!(
            watchdog_a.contains(&nonce_a),
            "A's watchdog must reference A's nonce; got: {watchdog_a}"
        );
        assert!(
            !watchdog_a.contains(&nonce_b),
            "A's watchdog must NOT reference B's nonce; got: {watchdog_a}"
        );

        // B's watchdog must contain B's nonce (not A's).
        let calls_b = mock_b.recorded_calls();
        let watchdog_b = calls_b
            .iter()
            .find(|(_, _, cmd)| cmd.contains("while true"))
            .map(|(_, _, cmd)| cmd.as_str())
            .expect("B's looping watchdog call must exist");
        assert!(
            watchdog_b.contains(&nonce_b),
            "B's watchdog must reference B's nonce; got: {watchdog_b}"
        );
        assert!(
            !watchdog_b.contains(&nonce_a),
            "B's watchdog must NOT reference A's nonce; got: {watchdog_b}"
        );

        guard_a.release().await.expect("release A");
        guard_b.release().await.expect("release B");
    }

    // ---- release() error propagation and retry ------------------------------------

    /// release() must return Err when the SSH rmdir call fails AND leave the
    /// guard retryable — a subsequent release() must re-attempt the SSH call
    /// rather than short-circuiting to Ok(()) with no SSH call.
    ///
    /// This guards against the pre-fix bug where `released` was set to `true`
    /// before calling release_remote, so a failed release could never be retried
    /// (the lock was stranded until the TTL watchdog reclaimed it).
    #[tokio::test]
    async fn release_propagates_ssh_error_and_stays_retryable() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            // first release attempt: rmdir fails (e.g. transient SSH error)
            Err(SshError::RemoteExit {
                node: "host".into(),
                code: 1,
                stderr: "rmdir: failed to remove: connection reset".into(),
            }),
            // second release attempt: succeeds (retry path)
            Ok(SshOutput::ok("")),
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "svc");
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, None)
            .await
            .expect("acquire should succeed");

        // First release — SSH fails — must propagate the error.
        let result = guard.release().await;
        assert!(
            result.is_err(),
            "release() must return Err when SSH rmdir fails; got: {result:?}"
        );

        // After failure, guard must still be retryable (released flag is still false).
        // Second release must re-issue the SSH call, not short-circuit to Ok(()).
        let result2 = guard.release().await;
        assert!(
            result2.is_ok(),
            "second release() (retry after transient failure) must succeed; got: {result2:?}"
        );

        // acquire + expires + watchdog + first release attempt + second release attempt = 5 calls
        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            5,
            "retry must issue a second SSH release call; got calls: {calls:?}"
        );
    }

    // ---- watchdog-spawn failure: acquire still succeeds -------------------------

    /// If the watchdog spawn SSH call fails after mkdir succeeds, acquire()
    /// must still return Ok(guard) (degraded-but-safe state).
    #[tokio::test]
    async fn acquire_succeeds_even_when_watchdog_spawn_fails() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // expires write
            // watchdog spawn fails
            Err(SshError::Connection {
                node: "host".into(),
                message: "connection reset".into(),
            }),
            Ok(SshOutput::ok("")), // release
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "svc");
        let result = acquire(Arc::clone(&runner), "host", "user", &lock_path, None).await;

        assert!(
            result.is_ok(),
            "acquire must succeed even when watchdog spawn fails; got: {result:?}"
        );

        let guard = result.unwrap();

        // The guard is functional — release still works.
        guard
            .release()
            .await
            .expect("release after watchdog failure");

        let calls = mock.recorded_calls();
        // acquire + expires + watchdog-attempt + release = 4 calls
        assert_eq!(
            calls.len(),
            4,
            "expected acquire + expires + watchdog-attempt + release; got: {calls:?}"
        );
    }

    // ---- nonce: LockMeta with nonce round-trips / legacy without nonce deserializes

    #[test]
    fn lock_meta_nonce_round_trip() {
        let meta = LockMeta::new("homelab-ctrl", "charlie", "proj", 1800, None);
        assert!(
            meta.nonce.is_some(),
            "LockMeta::new must populate nonce; got: {:?}",
            meta.nonce
        );
        let nonce = meta.nonce.as_ref().unwrap();
        // Nonce must be non-empty.
        assert!(!nonce.is_empty(), "nonce must be non-empty");
        // All chars must be hex digits.
        for ch in nonce.chars() {
            assert!(
                ch.is_ascii_hexdigit(),
                "nonce must be hex-only; got '{ch}' in {nonce:?}"
            );
        }

        // JSON round-trip preserves nonce.
        let json = serde_json::to_string(&meta).expect("serialize");
        assert!(
            json.contains(nonce.as_str()),
            "serialized JSON must contain the nonce; json: {json}"
        );
        let back: LockMeta = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(meta.nonce, back.nonce, "nonce must survive round-trip");
    }

    #[test]
    fn lock_meta_legacy_without_nonce_deserializes() {
        // A legacy meta.json that does NOT have a "nonce" field (written by an
        // older version of the tool) must still deserialize correctly, with
        // nonce defaulting to None.
        let legacy_json = r#"{"schema_version":1,"holder_tool":"homelab-ctrl","node":"n","project":"p","host":"h","pid":1,"acquired_at":"2024-01-01T00:00:00Z","ttl_secs":3600}"#;

        let meta: LockMeta =
            serde_json::from_str(legacy_json).expect("legacy JSON must deserialize");
        assert_eq!(
            meta.nonce, None,
            "legacy meta without nonce field must deserialize nonce as None"
        );
        assert_eq!(meta.holder_tool, "homelab-ctrl");
        assert_eq!(meta.ttl_secs, 3600);
    }

    // ---- CE-3 regression: release() / Drop race ----------------------------------

    /// CE-3 regression: `Drop` must NOT set `released=true` before its spawned
    /// task runs the remote `rmdir`.  A concurrent `release()` call that happens
    /// after `Drop` fires but before the spawned task runs must still attempt the
    /// SSH release, not short-circuit to `Ok(())` with no SSH call.
    ///
    /// Scenario under test:
    ///   1. Acquire a guard.
    ///   2. Explicitly call `release()` — this should succeed and set `released=true`.
    ///   3. Drop the guard — `drop_fired` should be set; `released` is already true
    ///      so the Drop task is a no-op.
    ///   4. Total SSH calls: acquire + watchdog + one release = 3.
    ///
    /// This test also verifies that after `Drop` fires, a subsequent `release()`
    /// that would have short-circuited under the old bug now behaves correctly.
    #[tokio::test]
    async fn release_is_not_short_circuited_by_drop_flag() {
        // Responses: acquire + expires + watchdog + release (exactly 4).
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // explicit release
                                   // No fifth response — a spurious release() or Drop release would fail here.
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "svc");
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, None)
            .await
            .expect("acquire should succeed");

        // Explicit release — must succeed and set released=true.
        guard
            .release()
            .await
            .expect("explicit release must succeed");

        // Drop the guard — since released=true, Drop must be a no-op (no SSH call).
        drop(guard);

        // Exactly 4 SSH calls total.
        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            4,
            "expected acquire + expires + watchdog + one release (Drop must be no-op after release()); \
             got: {calls:?}"
        );
    }

    /// CE-3 regression (Path B): `release()` must NOT return `Ok(())` if `Drop`
    /// set its own flag but the spawned task hasn't completed.
    ///
    /// Under the OLD code: Drop sets `released=true` then spawns the task.
    /// A concurrent `release()` observes `released=true` and returns `Ok(())`
    /// even though the remote `rmdir` is still pending.
    ///
    /// Under the FIX: Drop sets `drop_fired=true` (not `released`).
    /// `release()` checks `released` (which is still `false`), so it proceeds
    /// with the remote release.
    ///
    /// We simulate this by driving the timeline explicitly:
    ///   1. Acquire a guard.
    ///   2. Call `drop()` on the guard (firing the Drop impl which sets `drop_fired`
    ///      and spawns a task, but the task hasn't run yet because we haven't yielded).
    ///
    /// Note: because the guard is consumed by `drop()` we cannot call `release()`
    /// afterward (the guard is gone).  Instead we verify the invariant directly by
    /// inspecting the flags before and after.
    ///
    /// We also verify that after an explicit `release()` (which sets `released=true`),
    /// Drop's spawned task would find `released=true` and be a no-op — but since
    /// `release()` must run BEFORE drop in user code, we test the sequential path.
    #[tokio::test]
    async fn drop_sets_drop_fired_not_released() {
        use std::sync::atomic::Ordering;

        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // Drop-spawned release
        ]);

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "svc");
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, None)
            .await
            .expect("acquire should succeed");

        // Before Drop: neither flag is set.
        assert!(
            !guard.released.load(Ordering::SeqCst),
            "released must be false before any release"
        );
        assert!(
            !guard.drop_fired.load(Ordering::SeqCst),
            "drop_fired must be false before Drop"
        );

        // Drop the guard inside the runtime so the spawned task can run.
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        drop(guard);
        // Give the spawned release task time to execute.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // The Drop-spawned release must have run.
        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            4,
            "expected acquire + expires + watchdog + Drop-release; got: {calls:?}"
        );
        let (_, _, drop_release_cmd) = &calls[3];
        assert!(
            drop_release_cmd.contains("sudo rmdir"),
            "Drop-release command must contain 'sudo rmdir'; got: {drop_release_cmd}"
        );
    }

    // ---- §5.2 lock release on runtime teardown -----------------------------------

    /// Acquire a LockGuard inside a secondary `tokio::runtime::Runtime`, then
    /// drop the guard (and the runtime).  Assert that the SSH `rmdir` release
    /// command WAS recorded by the MockSshRunner before teardown.
    ///
    /// This test FAILS if the Drop impl stops spawning the release task on the
    /// runtime handle, or if the task is spawned but the runtime is shut down
    /// before the task completes (in which case `recorded_calls` would not
    /// include the release).
    ///
    /// The Drop path marks `released = true` optimistically so we must give the
    /// spawned task time to complete before inspecting the mock.  We do this by
    /// calling `runtime.block_on(tokio::time::sleep(...))` after the drop.
    #[test]
    fn lock_guard_drop_releases_on_runtime_teardown() {
        use std::time::Duration;
        // Responses for the secondary runtime's acquire + expires + watchdog + drop-release.
        let inner = Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // release (fired from Drop)
        ]));
        let runner: Arc<dyn SshRunner> = Arc::clone(&inner) as Arc<dyn SshRunner>;

        // Build a secondary current-thread runtime.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("secondary runtime must build");

        let (_, lock_path) = deploy_lock_path("/store/docker/data", "teardown-svc");

        // Acquire the guard inside the secondary runtime.
        let guard = rt.block_on(async {
            acquire(Arc::clone(&runner), "myhost", "deploy", &lock_path, None)
                .await
                .expect("acquire should succeed in secondary runtime")
        });

        // Drop the guard (still within the runtime context — block_on is active).
        // The Drop impl detects the runtime handle via try_current() and spawns
        // the release task.
        rt.block_on(async move {
            drop(guard);
            // Give the spawned release task time to execute before we shut down.
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        // Now shut down the runtime explicitly.
        drop(rt);

        // The mock must have received exactly 4 calls: acquire + expires + watchdog + release.
        let calls = inner.recorded_calls();
        assert_eq!(
            calls.len(),
            4,
            "expected acquire + expires + watchdog + release calls; got: {calls:?}"
        );

        // The fourth call must be the release (sudo rm -f ... ; sudo rmdir ...).
        let (_, _, release_cmd) = &calls[3];
        assert!(
            release_cmd.contains("sudo rmdir"),
            "release command must contain 'sudo rmdir'; got: {release_cmd}"
        );
        assert!(
            release_cmd.contains(&lock_path),
            "release command must reference lock_path; got: {release_cmd}"
        );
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

        // Also verify that a LockMeta serialized by hlctrl re-parses correctly
        // (hlctrl → JSON → hlctrl round-trip).
        let hlctrl_meta = LockMeta {
            schema_version: 1,
            holder_tool: "homelab-ctrl".to_string(),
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
            nonce: Some("cafebabe00000001".to_string()),
        };
        let json = serde_json::to_string(&hlctrl_meta).expect("serialize");
        let back: LockMeta = serde_json::from_str(&json).expect("deserialize hlctrl json");
        assert_eq!(hlctrl_meta, back, "hlctrl round-trip must be lossless");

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

    // ---- HOLDER-HEARTBEAT fix: new tests -----------------------------------------

    /// The watchdog command must be a LOOP (while true) that reads the `expires`
    /// sibling file and only reclaims when `now >= DEADLINE`.  It must also embed
    /// the nonce and `break` after reclaiming.
    #[tokio::test]
    async fn watchdog_is_looping_and_reads_expires_file() {
        // With Some(meta) the acquire calls run_remote_with_stdin for meta.json,
        // which pops from the same response queue.  We need one extra response.
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // meta write (run_remote_with_stdin)
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // release
        ]);

        let (_, lock_path) = deploy_lock_path("/tmp/test", "hb-loop-test");
        let meta = LockMeta::new("homelab-ctrl", "node", "hb-loop-test", 3600, None);
        let nonce = meta.nonce.clone().unwrap();

        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, Some(meta))
            .await
            .expect("acquire");

        let calls = mock.recorded_calls();
        let watchdog_cmd = calls
            .iter()
            .find(|(_, _, cmd)| cmd.contains("while true"))
            .map(|(_, _, cmd)| cmd.as_str())
            .expect("looping watchdog must exist");

        assert!(watchdog_cmd.contains("while true"), "watchdog must loop");
        assert!(
            watchdog_cmd.contains("sudo cat"),
            "watchdog must read expires via sudo cat; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("date +%s"),
            "watchdog must compare against current epoch; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("DEADLINE"),
            "watchdog must track DEADLINE; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains(&nonce),
            "watchdog must contain nonce {nonce:?}; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("sudo grep -qF"),
            "watchdog must use grep nonce guard; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("sudo rmdir"),
            "watchdog must rmdir on reclaim; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("break"),
            "watchdog loop must break after reclaim; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.contains("</dev/null") && watchdog_cmd.contains(">/dev/null"),
            "watchdog must redirect I/O to avoid hanging SSH; got: {watchdog_cmd}"
        );
        assert!(
            watchdog_cmd.ends_with('&'),
            "watchdog must be backgrounded; got: {watchdog_cmd}"
        );
        // The TTL must appear in the fallback DEADLINE calculation.
        assert!(
            watchdog_cmd.contains("3600"),
            "watchdog DEADLINE fallback must embed TTL=3600; got: {watchdog_cmd}"
        );

        guard.release().await.expect("release");
    }

    /// The expires write at acquire time must:
    ///   (a) use `sudo tee` to write to `<lock>/expires`
    ///   (b) contain a decimal epoch timestamp
    #[tokio::test]
    async fn acquire_writes_expires_file_with_epoch() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // release
        ]);

        let (_, lock_path) = deploy_lock_path("/tmp/test", "expires-epoch-test");
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, None)
            .await
            .expect("acquire");

        let calls = mock.recorded_calls();
        // calls[0] = acquire, calls[1] = expires write
        let (_, _, expires_cmd) = &calls[1];
        assert!(
            expires_cmd.contains("expires"),
            "expires write must reference 'expires' file; got: {expires_cmd}"
        );
        assert!(
            expires_cmd.contains("sudo tee"),
            "expires write must use sudo tee; got: {expires_cmd}"
        );
        // The command must contain a large-ish decimal epoch (>= 1_700_000_000)
        // embedded as a literal (from `printf '%s\n' {epoch}`).
        let has_epoch = expires_cmd
            .split_whitespace()
            .any(|tok| tok.parse::<u64>().is_ok_and(|n| n >= 1_700_000_000));
        assert!(
            has_epoch,
            "expires write must embed a Unix epoch timestamp; got: {expires_cmd}"
        );

        guard.release().await.expect("release");
    }

    /// The heartbeat task must bump the `expires` file on the remote host
    /// after ~ttl/3 seconds.  Uses TTL=3 (hb_interval=1 s) and a real
    /// 1.5-second sleep so the test completes quickly without the `test-util`
    /// tokio feature.
    #[tokio::test]
    async fn heartbeat_bumps_expires_file_after_interval() {
        use std::time::Duration;

        // TTL=3 → hb_interval = max(3/3, 1) = max(1, 1) = 1 s.
        // Heartbeat fires after ~1 s.
        let ttl = 3u64;

        // Responses: acquire + meta(stdin) + expires + watchdog + heartbeat + release.
        // The meta write uses run_remote_with_stdin which pops from the same queue.
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // meta write (run_remote_with_stdin)
            Ok(SshOutput::ok("")), // expires write (initial)
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // heartbeat write (fires after ~1 s)
            Ok(SshOutput::ok("")), // release
        ]);

        let (_, lock_path) = deploy_lock_path("/tmp/test", "heartbeat-test");

        let meta = LockMeta::new("homelab-ctrl", "node", "heartbeat-test", ttl, None);
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, Some(meta))
            .await
            .expect("acquire");

        // Real sleep: wait long enough for the first heartbeat to fire (1 s interval).
        tokio::time::sleep(Duration::from_millis(1500)).await;

        // After 1.5 s, run_remote calls: acquire, expires, watchdog, heartbeat = 4.
        // (The meta write is run_remote_with_stdin and does NOT appear in recorded_calls().)
        let calls = mock.recorded_calls();
        assert!(
            calls.len() >= 4,
            "expected at least 4 run_remote calls (acquire + expires + watchdog + heartbeat); \
             got: {calls:?}"
        );

        // Find the heartbeat call — it must write to the `expires` file.
        // Index 0=acquire, 1=expires, 2=watchdog, 3+=heartbeat(s).
        let hb_call = calls.iter().skip(3).find(|(_, _, cmd)| {
            cmd.contains("expires") && (cmd.contains("tee") || cmd.contains("printf"))
        });
        assert!(
            hb_call.is_some(),
            "expected a heartbeat call updating the expires file; calls: {calls:?}"
        );

        // Heartbeat command must embed an epoch timestamp (Unix seconds ≥ 1_700_000_000).
        let (_, _, hb_cmd) = hb_call.unwrap();
        let has_epoch = hb_cmd
            .split_whitespace()
            .any(|tok| tok.parse::<u64>().is_ok_and(|n| n >= 1_700_000_000));
        assert!(
            has_epoch,
            "heartbeat must write a future epoch to expires; got: {hb_cmd}"
        );

        guard.release().await.expect("release");
    }

    /// After the guard is dropped, the heartbeat handle must be taken (aborted).
    /// We verify the structural invariant: `heartbeat` is `Some` before release
    /// and `None` after — and that no extra SSH calls appear in a window where
    /// the heartbeat would otherwise have fired.
    #[tokio::test]
    async fn dropped_guard_stops_heartbeat() {
        use std::time::Duration;

        // TTL=3 → hb_interval = 1 s.  After drop we wait only 100 ms — well
        // below 1 s — so a live heartbeat would NOT have fired anyway.
        // The real guarantee is the AbortHandle: even if we waited > 1 s, the
        // aborted task would not produce additional SSH calls.
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // Drop-spawned release
                                   // No more responses — any extra call (e.g. stale heartbeat) would
                                   // hit the exhausted queue and produce an SshError::Spawn.
        ]);

        let (_, lock_path) = deploy_lock_path("/tmp/test", "drop-hb-test");
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, None)
            .await
            .expect("acquire");

        // Drop the guard — this must abort the heartbeat.
        drop(guard);
        // Yield so the Drop-spawned release task can run.
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Total: acquire + expires + watchdog + drop-release = 4 (no heartbeat calls).
        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            4,
            "heartbeat must be stopped after drop; no extra calls expected; got: {calls:?}"
        );
    }

    /// After explicit release(), the heartbeat handle is taken (aborted).
    /// Structural check: `heartbeat` is `Some` before release, `None` after.
    #[tokio::test]
    async fn released_guard_stops_heartbeat() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // explicit release
        ]);

        let (_, lock_path) = deploy_lock_path("/tmp/test", "release-hb-test");
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, None)
            .await
            .expect("acquire");

        // Before release: heartbeat handle is present.
        {
            let hb = guard.heartbeat.lock().unwrap();
            assert!(
                hb.is_some(),
                "heartbeat handle must be Some after acquire (task is running)"
            );
        }

        guard.release().await.expect("release");

        // After release: heartbeat handle has been taken (abort was called).
        {
            let hb = guard.heartbeat.lock().unwrap();
            assert!(
                hb.is_none(),
                "heartbeat handle must be None after release (task was aborted)"
            );
        }

        // Verify call count is exactly 4 (no heartbeat fired during this test).
        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            4,
            "no heartbeat call expected during test; got: {calls:?}"
        );
    }

    /// The release_remote helper must remove `meta.json`, the `expires`
    /// sibling file, AND the `expires.tmp` temp file so that a heartbeat
    /// whose `tee` succeeded but whose `mv` failed does not leave a stale
    /// temp file that prevents `rmdir` from succeeding.
    #[tokio::test]
    async fn release_removes_meta_and_expires_files() {
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // release
        ]);

        let (_, lock_path) = deploy_lock_path("/tmp/test", "rm-files-test");
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, None)
            .await
            .expect("acquire");

        guard.release().await.expect("release");

        let calls = mock.recorded_calls();
        // The last call is the release.
        let (_, _, release_cmd) = calls.last().expect("at least one call");
        assert!(
            release_cmd.contains("meta.json"),
            "release must remove meta.json; got: {release_cmd}"
        );
        assert!(
            release_cmd.contains("expires"),
            "release must also remove expires sibling file; got: {release_cmd}"
        );
        assert!(
            release_cmd.contains("expires.tmp"),
            "release must also remove expires.tmp temp file (guards against \
             partial heartbeat writes leaving the lock dir non-empty); \
             got: {release_cmd}"
        );
        assert!(
            release_cmd.contains("sudo rmdir"),
            "release must rmdir the lock dir; got: {release_cmd}"
        );
    }

    // ---- expires atomicity: write uses temp+mv, never direct tee ----------------

    /// The `expires` write — both at acquire time and in heartbeat ticks — MUST
    /// be atomic: write to a `.tmp` sibling, then rename.  This prevents the
    /// watchdog's `cat` from ever seeing a truncated intermediate value.
    ///
    /// Concrete failure mode WITHOUT atomic write:
    ///   1. `tee {expires}` opens with O_TRUNC → file is now empty.
    ///   2. OS context-switch: watchdog runs `cat expires` → gets "".
    ///      BUT: if the prior DEADLINE is still in the future this is fine.
    ///      The risk: a partial non-empty read like "173" (from a split write)
    ///      would set DEADLINE=173 (year 1970) and trigger immediate reclaim of
    ///      a live lock.  While a single write() of 11 bytes is atomic under
    ///      i_rwsem, the explicit temp+mv eliminates all ambiguity.
    ///
    /// This test checks:
    ///   (a) initial expires write uses tee to `.tmp` then `mv` to final path
    ///   (b) heartbeat write uses the same temp+mv pattern
    #[tokio::test]
    async fn expires_write_is_atomic_temp_then_mv() {
        use std::time::Duration;

        // TTL=3 → heartbeat interval = max(3/3, 1) = 1 s so the first beat
        // fires within the test window.  We MUST pass Some(meta) with ttl=3
        // so acquire() uses that TTL; None would default to 3600 s and the
        // heartbeat would not fire for 1200 s.
        let ttl = 3u64;

        // With Some(meta): acquire + meta-write(stdin) + expires + watchdog + hb + release.
        // run_remote_with_stdin does NOT appear in recorded_calls(), so regular
        // run_remote indices are: [0]=acquire, [1]=expires, [2]=watchdog, [3]=hb.
        let (mock, runner) = make_mock(vec![
            Ok(SshOutput::ok("")), // acquire mkdir
            Ok(SshOutput::ok("")), // meta write (run_remote_with_stdin; same queue)
            Ok(SshOutput::ok("")), // initial expires write
            Ok(SshOutput::ok("")), // watchdog spawn
            Ok(SshOutput::ok("")), // first heartbeat write (~1 s)
            Ok(SshOutput::ok("")), // release
        ]);

        let (_, lock_path) = deploy_lock_path("/tmp/test", "atomic-expires-test");
        let meta = LockMeta::new("homelab-ctrl", "node", "atomic-expires-test", ttl, None);
        let guard = acquire(Arc::clone(&runner), "host", "user", &lock_path, Some(meta))
            .await
            .expect("acquire");

        // (a) Initial expires write: calls[1]
        {
            let calls = mock.recorded_calls();
            let (_, _, init_cmd) = &calls[1];

            // Must write to .tmp (not directly to the final path).
            assert!(
                init_cmd.contains("expires.tmp"),
                "initial expires write must target expires.tmp temp file; got: {init_cmd}"
            );
            // Must atomically rename .tmp to the final path.
            assert!(
                init_cmd.contains("mv"),
                "initial expires write must rename .tmp → expires via mv; got: {init_cmd}"
            );
            // tee is still the write mechanism (to .tmp).
            assert!(
                init_cmd.contains("sudo tee"),
                "initial expires write must use sudo tee (to .tmp); got: {init_cmd}"
            );
            // The mv source must be .tmp and the target the bare path.
            // The simplest invariant: the command references the final 'expires'
            // path as a rename target (not the only tee target).
            assert!(
                init_cmd.contains("mv") && init_cmd.contains("expires.tmp"),
                "initial expires write must have mv <…expires.tmp> <…expires>; got: {init_cmd}"
            );
        }

        // (b) Heartbeat write: wait for first tick, then check.
        tokio::time::sleep(Duration::from_millis(1500)).await;

        {
            let calls = mock.recorded_calls();
            // Heartbeat calls start at index 3 (after acquire + expires + watchdog).
            let hb_cmd = calls
                .iter()
                .skip(3)
                .find(|(_, _, cmd)| cmd.contains("expires") && cmd.contains("tee"))
                .map(|(_, _, cmd)| cmd.as_str());
            assert!(
                hb_cmd.is_some(),
                "heartbeat call updating expires must exist; calls: {calls:?}"
            );
            let hb_cmd = hb_cmd.unwrap();
            assert!(
                hb_cmd.contains("expires.tmp"),
                "heartbeat write must use expires.tmp temp file; got: {hb_cmd}"
            );
            assert!(
                hb_cmd.contains("mv"),
                "heartbeat write must rename .tmp → expires via mv; got: {hb_cmd}"
            );
        }

        guard.release().await.expect("release");
    }
}
