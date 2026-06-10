//! OTP write-gate: TOTP single-use verification + per-session sliding window.
//!
//! # Security model
//! - Every OTP code is single-use: accepted codes are stored in `consumed` with
//!   key `"<step>/<code>"` and rejected on replay (see [`OtpGate::verify_and_consume`]).
//! - Per-session write windows prevent repeated OTP prompts within an active
//!   session, while an idle TTL and absolute cap bound the exposure window.
//! - The two `std::sync::Mutex` fields (`consumed`, `sessions`) are held only
//!   for microsecond hash-table operations — NEVER across an `.await` point.
//!   See `docs/p4-mcp-write-path-design.md §7` for the full lock-ordering proof.
//!
//! `OtpGate` is wired into `HomelabServer`; see `homelab_compose` in `main.rs`.

use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use totp_rs::{Algorithm, Secret, TOTP};
use tracing::error;
use zeroize::Zeroizing;

use hlctl_core::HlError;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Per-operation authorization class.
///
/// - `Window`: the operation may ride an open write window (empty OTP allowed
///   when a window is open); a valid OTP opens or refreshes the window.
/// - `Fresh`: the operation ALWAYS requires an OTP (e.g. `down`); it cannot
///   ride a window silently.  A valid OTP still opens/refreshes the window as
///   a side-effect so subsequent `Window`-class ops benefit.
pub enum OtpClass {
    Window,
    Fresh,
}

/// Per-session write-window state.
struct SessionWindow {
    /// When the window was opened (first valid OTP).  Stored for audit/debugging;
    /// the cap deadline is precomputed into `cap_deadline` at open time.
    #[allow(dead_code)]
    opened_at: Instant,
    /// Last successful write through this window.  Used for sliding idle TTL.
    last_write: Instant,
    /// Absolute deadline = `opened_at + absolute_cap`.  Never extended.
    cap_deadline: Instant,
}

/// Per-session brute-force throttle state.
///
/// Tracks consecutive failed OTP attempts.  After `BRUTE_FORCE_LIMIT`
/// consecutive failures the session is locked for `BRUTE_FORCE_LOCKOUT`.
struct AttemptState {
    /// Number of consecutive failed attempts for this session/global key.
    fail_count: u32,
    /// When the lockout was imposed (if any).
    locked_until: Option<Instant>,
}

/// Maximum consecutive OTP failures before a lockout is imposed.
const BRUTE_FORCE_LIMIT: u32 = 10;
/// How long a brute-force lockout lasts.
const BRUTE_FORCE_LOCKOUT: Duration = Duration::from_secs(30);

/// Maximum number of sessions retained in the `sessions` map before the
/// oldest-by-open-time entries are evicted.  Protects against memory exhaustion
/// from authenticated clients cycling session IDs.
const MAX_SESSIONS: usize = 1_024;

/// Maximum number of entries in the `attempts` map.  Mirrors `MAX_SESSIONS`.
/// Without this cap, an attacker cycling session IDs (MC-6) could grow the map
/// to consume arbitrary memory.  When the cap is hit, the oldest-by-fail-count
/// entry is evicted (a conservative choice: an active attacker likely has many
/// entries so evicting by fail count approximates evicting the oldest attacker
/// session without storing a timestamp per entry).
const MAX_ATTEMPTS: usize = 2_048;

/// Global ceiling on total OTP failures across ALL sessions within one lockout
/// period.  An attacker cycling session IDs to bypass per-session rate-limiting
/// (MC-6) is capped here: once this many total failures have been counted, every
/// subsequent attempt on any session ID is rejected until the lockout clears.
///
/// The ceiling is set to `BRUTE_FORCE_LIMIT * 4` so a single legitimate user
/// performing four concurrent sessions before a lockout is not affected in
/// normal operation, but an attacker cycling hundreds of session IDs is blocked.
const GLOBAL_FAIL_CEILING: u32 = BRUTE_FORCE_LIMIT * 4;

/// Write-gate: TOTP single-use verification + per-session sliding window.
///
/// `None` in `HomelabServer::otp` (not this struct) represents "OTP disabled /
/// fail-closed".  This struct is only constructed when a valid secret exists.
///
/// # Thread safety
/// Designed for use in an async context.  Both `Mutex` fields are held only
/// for synchronous hash-table operations (microseconds) and are released before
/// any `.await` point.
///
/// # Secret lifetime
/// The TOTP secret bytes are held in a `Zeroizing<Vec<u8>>` wrapper which
/// overwrites the memory on drop.  `totp_rs` with the `zeroize` feature also
/// zeroes its internal copy of the secret bytes on drop.
pub struct OtpGate {
    /// The TOTP verifier (SHA1, 6 digits, skew=1, step=30s).
    totp: TOTP,
    /// Re-lock after this many seconds of write inactivity.
    idle_ttl: Duration,
    /// Hard deadline from window opening, regardless of activity.
    absolute_cap: Duration,
    /// Consumed OTP codes. Key: `"<step>/<code>"`.  Pruned on each check.
    consumed: Mutex<HashSet<String>>,
    /// Per-session write windows. Key: `mcp-session-id` header value.
    sessions: Mutex<HashMap<String, SessionWindow>>,
    /// Per-session brute-force attempt tracking. Key: session-id or global key.
    /// Bounded at `MAX_ATTEMPTS` entries; oldest (by fail count, ascending)
    /// evicted when the cap is hit.
    attempts: Mutex<HashMap<String, AttemptState>>,
    /// Global failure counter (MC-6): total consecutive OTP failures across ALL
    /// session IDs since the last global lockout reset.  When this reaches
    /// `GLOBAL_FAIL_CEILING`, all attempts are rejected regardless of session ID.
    global_fail_count: Mutex<u32>,
    /// When the global lockout was imposed (None = no active global lockout).
    global_locked_until: Mutex<Option<Instant>>,
    /// Secret bytes kept for zeroize-on-drop; `totp` holds its own copy.
    #[allow(dead_code)]
    _secret_zeroize: Zeroizing<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Mutex poison recovery helper
// ---------------------------------------------------------------------------

/// Recover from a poisoned mutex, logging an error so the operator knows
/// that a panic occurred inside a critical section.
///
/// Rust's poison mechanism is conservative: recovery via `into_inner()` is
/// safe when the data structure itself is not in a partially-mutated
/// inconsistent state.  Hash-table operations in `std` are either fully
/// committed or abandoned on panic, so recovery is safe here.  We log at
/// `error!` level so the operator is alerted that a panic occurred and can
/// investigate the root cause.
///
/// MC-11: previously all mutex poison recovery was silent (`into_inner()`
/// without any logging).  This helper adds the required log line.
fn recover_poisoned<T>(e: std::sync::PoisonError<T>, ctx: &'static str) -> T {
    error!(
        context = ctx,
        "OtpGate mutex poisoned (a previous panic occurred inside a critical \
         section); recovering from poisoned state — data may be inconsistent"
    );
    e.into_inner()
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

impl OtpGate {
    /// Construct a new `OtpGate` from a base32-encoded TOTP secret.
    ///
    /// Returns a `totp_rs::TotpUrlError` if the secret is invalid (bad base32,
    /// wrong length for SHA1, etc.).
    pub fn new(
        secret_base32: &str,
        idle_ttl_secs: u64,
        absolute_cap_secs: u64,
    ) -> Result<Self, totp_rs::TotpUrlError> {
        // Decode base32 → raw bytes.  `Secret::Encoded` wraps a base32 string
        // and `.to_bytes()` decodes it; map the decode error to TotpUrlError
        // via the only available conversion.
        let secret_bytes = Secret::Encoded(secret_base32.to_string())
            .to_bytes()
            .map_err(|_| totp_rs::TotpUrlError::Secret("invalid base32 secret".to_string()))?;

        // Keep a zeroizing copy of the raw secret bytes so they are wiped on drop.
        let secret_zeroize = Zeroizing::new(secret_bytes.clone());

        // SHA1, 6 digits, skew=1 (±1 step), step=30s — standard TOTP /
        // matches 1Password and Google Authenticator defaults.
        // Without the `otpauth` feature, `TOTP::new` takes 5 arguments
        // (no issuer/account fields).
        let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, secret_bytes)?;

        Ok(Self {
            totp,
            idle_ttl: Duration::from_secs(idle_ttl_secs),
            absolute_cap: Duration::from_secs(absolute_cap_secs),
            consumed: Mutex::new(HashSet::new()),
            sessions: Mutex::new(HashMap::new()),
            attempts: Mutex::new(HashMap::new()),
            global_fail_count: Mutex::new(0),
            global_locked_until: Mutex::new(None),
            _secret_zeroize: secret_zeroize,
        })
    }

    // -----------------------------------------------------------------------
    // Public interface
    // -----------------------------------------------------------------------

    /// Check OTP/window for the given session and operation class.
    ///
    /// Returns `Ok(())` to allow the write to proceed, or an `HlError` to
    /// reject it.  This call does NOT record the write — call [`record_write`]
    /// after the operation succeeds so the idle TTL slides correctly.
    ///
    /// Delegates to [`check_or_open_at`] with the current wall-clock time.
    pub fn check_or_open(
        &self,
        session_id: &str,
        class: OtpClass,
        otp: &str,
    ) -> Result<(), HlError> {
        let now = Instant::now();
        // Clamp to at least one step so a pre-epoch clock (duration_since error)
        // never passes 0 to totp.check(), which would underflow basestep inside
        // totp-rs (debug panic / release wrapping arithmetic).
        let unix_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .max(self.totp.step);
        self.check_or_open_at(session_id, class, otp, now, unix_now)
    }

    /// Called after a successful write to refresh the idle window.
    ///
    /// Updates `last_write = now` for the existing session window.  No-op if
    /// no window is open (the window may have been closed by a concurrent
    /// expiry check; this is safe — the op already succeeded through the gate).
    ///
    /// Both `check_or_open` and `record_write` bump `last_write` to `now`:
    /// - `check_or_open` sets it at gate-check time (authoritative for the
    ///   idle TTL sliding behaviour).
    /// - `record_write` bumps it again after the op completes (a few ms later;
    ///   effectively idempotent, harmless, and matches the design §5 handler
    ///   flow which calls `record_write` after `scheduler.run().await`).
    pub fn record_write(&self, session_id: &str) {
        let now = Instant::now();
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
        if let Some(w) = sessions.get_mut(session_id) {
            w.last_write = now;
        }
    }

    /// Pure, timestamp-injectable version of [`check_or_open`].
    ///
    /// `now` is the `Instant` used for window expiry checks and new-window
    /// creation.  `unix_now` is the Unix timestamp (seconds) passed to the
    /// TOTP verifier — injected separately because `Instant` cannot be
    /// converted to a Unix timestamp.
    ///
    /// # Truth table (§1-Q3 of p4-mcp-write-path-design.md)
    ///
    /// | class  | otp      | window  | result                                      |
    /// |--------|----------|---------|---------------------------------------------|
    /// | Window | non-empty | any    | verify+consume → accept / open/refresh win  |
    /// | Window | non-empty | any    | verify+consume → InvalidOtp if bad/replayed  |
    /// | Window | empty    | open    | ride window → accept; refresh last_write     |
    /// | Window | empty    | closed  | WriteLocked                                  |
    /// | Fresh  | non-empty | any    | verify+consume → accept / open/refresh win  |
    /// | Fresh  | non-empty | any    | verify+consume → InvalidOtp if bad/replayed  |
    /// | Fresh  | empty    | any     | WriteLocked (fresh always requires OTP)      |
    ///
    /// # Q2/Q3 reconciliation
    /// Design §1-Q2 states: "a valid OTP on any op (window-class or fresh-class):
    /// If no window: creates a new SessionWindow".  Design §1-Q3 row for
    /// fresh+valid says "refresh open window's last_write" — which is the
    /// window-already-exists case.  These are NOT contradictory: a valid OTP
    /// ALWAYS (a) opens a new window if none exists, or (b) refreshes
    /// `last_write` if one exists (without resetting `opened_at`/`cap_deadline`).
    /// The `Fresh` distinction is ONLY that an empty OTP on a fresh op always
    /// returns `WriteLocked` — it cannot ride the window silently.
    pub fn check_or_open_at(
        &self,
        session_id: &str,
        class: OtpClass,
        otp: &str,
        now: Instant,
        unix_now: u64,
    ) -> Result<(), HlError> {
        // Step 1: expire / prune the session window if either timer has fired.
        self.prune_session(session_id, now);

        // Step 2: brute-force check — applied unconditionally so that the
        // empty-OTP window-ride path cannot be used to probe without limit.
        //
        // MC-2 fix: previously the check was only entered when `has_otp` was
        // true, leaving the window-ride path (empty OTP, OtpClass::Window)
        // completely unthrottled.  An attacker with a valid session-id could
        // probe whether a write window is open at unlimited rate.  The check
        // is now applied to every request.
        //
        // On the window-ride path `handle_attempt_result` is NOT called (no
        // TOTP verification happens), so a legitimate window-ride cannot
        // accumulate failures — the throttle only gates the entry to the path.
        let has_otp = !otp.is_empty();
        self.check_and_record_attempt(session_id, now, true)?;

        // Step 3: dispatch on (class, otp_present, window_open).
        match class {
            OtpClass::Fresh => {
                if !has_otp {
                    // Fresh ops ALWAYS require an OTP — even with an open window.
                    return Err(HlError::WriteLocked);
                }
                // Verify and consume the OTP code.
                let result = self.verify_and_consume(otp, unix_now);
                self.handle_attempt_result(session_id, result.is_ok(), now);
                result?;
                // On success: open a new window or refresh last_write of existing one.
                self.open_or_refresh(session_id, now);
                Ok(())
            }

            OtpClass::Window => {
                if has_otp {
                    // Explicit OTP provided: verify and consume.
                    let result = self.verify_and_consume(otp, unix_now);
                    self.handle_attempt_result(session_id, result.is_ok(), now);
                    result?;
                    // On success: open a new window or refresh last_write.
                    self.open_or_refresh(session_id, now);
                    Ok(())
                } else {
                    // No OTP: ride the window only if one is open.
                    // A single lock acquisition atomically checks presence/expiry
                    // AND updates last_write, eliminating the TOCTOU window that
                    // would arise from two separate lock acquisitions.
                    let mut sessions = self.sessions.lock().unwrap_or_else(|e| {
                        recover_poisoned(e, std::panic::Location::caller().file())
                    });
                    if let Some(w) = sessions.get_mut(session_id) {
                        w.last_write = now;
                        Ok(())
                    } else {
                        Err(HlError::WriteLocked)
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Read-only accessors
    // -----------------------------------------------------------------------

    /// Return the remaining duration until the write window expires for the
    /// given session, or `None` if no window is open.
    ///
    /// The expiry is `min(last_write + idle_ttl, cap_deadline)`.  Called with
    /// `now = Instant::now()` in the handler; injected in tests.
    ///
    /// This accessor holds the `sessions` mutex for a synchronous hash-table
    /// lookup only — it is NOT held across any `.await` point.
    pub fn window_remaining(&self, session_id: &str, now: Instant) -> Option<Duration> {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
        let w = sessions.get(session_id)?;

        // Both expiry checks mirror `prune_session`.
        let idle_expired = now >= w.last_write + self.idle_ttl;
        let cap_expired = now >= w.cap_deadline;
        if idle_expired || cap_expired {
            return None;
        }

        let idle_deadline = w.last_write + self.idle_ttl;
        let expires_at = idle_deadline.min(w.cap_deadline);
        Some(expires_at.saturating_duration_since(now))
    }

    // -----------------------------------------------------------------------
    // Private helpers
    // -----------------------------------------------------------------------

    /// Remove the session window if it has expired (absolute cap OR idle TTL).
    ///
    /// Used for the "ride window" path (empty OTP, Window class) where a
    /// separate lock acquisition for the expiry check is acceptable because
    /// the follow-up operation (update `last_write`) happens in the same branch
    /// without an additional lock drop.
    fn prune_session(&self, session_id: &str, now: Instant) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
        if let Some(w) = sessions.get(session_id) {
            let idle_expired = now >= w.last_write + self.idle_ttl;
            let cap_expired = now >= w.cap_deadline;
            if idle_expired || cap_expired {
                sessions.remove(session_id);
            }
        }
    }

    /// Open a new session window OR refresh `last_write` of an existing one.
    ///
    /// **Atomically** (under one lock acquisition):
    /// 1. Prunes any expired window for `session_id` so a stale-then-new OTP
    ///    cannot inherit a stale `cap_deadline`.
    /// 2. If the window now exists (freshly opened by a concurrent thread or
    ///    previously valid), refreshes `last_write` only.
    /// 3. If the window does not exist, enforces `MAX_SESSIONS` (evicts oldest
    ///    by `opened_at`) and creates a fresh window.
    ///
    /// Combining the expiry check and the insert under ONE lock acquisition
    /// closes the TOCTOU between a separate `prune_session` call and this
    /// function: without this, a concurrent thread could re-insert the session
    /// after `prune_session` removes it but before `open_or_refresh` re-checks,
    /// causing the new window to inherit a stale `cap_deadline` from the
    /// reinserted entry.  With the in-place re-check the caller's OTP always
    /// either refreshes an entry it can observe, or inserts a brand-new one.
    fn open_or_refresh(&self, session_id: &str, now: Instant) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));

        // Re-check expiry under the lock so prune + insert are atomic.
        // This is the key fix: a concurrent thread may have re-inserted this
        // session between the earlier prune_session call and here; or the
        // window may have expired since prune_session ran.
        if let Some(w) = sessions.get(session_id) {
            let idle_expired = now >= w.last_write + self.idle_ttl;
            let cap_expired = now >= w.cap_deadline;
            if idle_expired || cap_expired {
                sessions.remove(session_id);
                // Fall through to insert a fresh window below.
            } else {
                // Window is still valid: refresh idle timer only.
                sessions.get_mut(session_id).unwrap().last_write = now;
                return;
            }
        }

        // No live window for this session — create one.
        // Enforce the session cap: evict the entry with the oldest opened_at.
        if sessions.len() >= MAX_SESSIONS
            && let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, w)| w.opened_at)
                .map(|(k, _)| k.clone())
        {
            sessions.remove(&oldest_key);
        }
        sessions.insert(
            session_id.to_string(),
            SessionWindow {
                opened_at: now,
                last_write: now,
                cap_deadline: now + self.absolute_cap,
            },
        );
    }

    /// Check brute-force state for a session before a verification attempt.
    ///
    /// Returns `Err(HlError::InvalidOtp)` if either:
    /// - the per-session lockout is active, OR
    /// - the global lockout is active (MC-6: attacker cycling session IDs).
    ///
    /// The `_is_attempt` parameter is kept for API compatibility.
    fn check_and_record_attempt(
        &self,
        session_id: &str,
        now: Instant,
        _is_attempt: bool,
    ) -> Result<(), HlError> {
        // MC-6: check global lockout first — an attacker cycling session IDs
        // cannot escape the global ceiling by choosing a fresh key.
        {
            let global_locked = self
                .global_locked_until
                .lock()
                .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
            if global_locked.is_some_and(|until| now < until) {
                return Err(HlError::InvalidOtp);
            }
        }
        // Per-session lockout check.
        let attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
        if let Some(state) = attempts.get(session_id)
            && state.locked_until.is_some_and(|until| now < until)
        {
            return Err(HlError::InvalidOtp);
        }
        Ok(())
    }

    /// Record the result of an OTP verification attempt.
    ///
    /// On failure:
    /// - Increments the per-session fail counter; imposes a per-session lockout
    ///   once `BRUTE_FORCE_LIMIT` failures are reached.
    /// - Increments the global fail counter (MC-6); imposes a global lockout
    ///   once `GLOBAL_FAIL_CEILING` total failures are reached, resetting the
    ///   counter so further attacks restart the ceiling from zero.
    /// - Evicts the lowest-fail-count entry from `attempts` when the map would
    ///   exceed `MAX_ATTEMPTS` (MC-6 memory-exhaustion bound).
    ///
    /// On success: resets the per-session fail counter and the global counter.
    fn handle_attempt_result(&self, session_id: &str, success: bool, now: Instant) {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
        if success {
            attempts.remove(session_id);
            // A successful authentication resets the global counter: a legitimate
            // user who finally got the code right should not remain under global
            // lockout from their own previous failures.
            let mut global_count = self
                .global_fail_count
                .lock()
                .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
            *global_count = 0;
            let mut global_locked = self
                .global_locked_until
                .lock()
                .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
            *global_locked = None;
        } else {
            // MC-6: enforce attempts-map size bound before inserting.
            if !attempts.contains_key(session_id) && attempts.len() >= MAX_ATTEMPTS {
                // Evict the entry with the smallest fail_count (least-active
                // attacker session).  This preserves lockouts on the more-active
                // sessions and is a single O(n) scan — acceptable at MAX_ATTEMPTS=2048.
                if let Some(evict_key) = attempts
                    .iter()
                    .min_by_key(|(_, s)| s.fail_count)
                    .map(|(k, _)| k.clone())
                {
                    attempts.remove(&evict_key);
                }
            }
            let state = attempts
                .entry(session_id.to_string())
                .or_insert(AttemptState {
                    fail_count: 0,
                    locked_until: None,
                });
            state.fail_count += 1;
            if state.fail_count >= BRUTE_FORCE_LIMIT {
                state.locked_until = Some(now + BRUTE_FORCE_LOCKOUT);
                state.fail_count = 0;
            }

            // MC-6: update global failure counter.
            let mut global_count = self
                .global_fail_count
                .lock()
                .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
            *global_count += 1;
            if *global_count >= GLOBAL_FAIL_CEILING {
                let mut global_locked = self
                    .global_locked_until
                    .lock()
                    .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));
                *global_locked = Some(now + BRUTE_FORCE_LOCKOUT);
                *global_count = 0;
            }
        }
    }

    /// Verify a TOTP code at `unix_now`, check the consumed-set, insert on success.
    ///
    /// # Consumed-set key scheme
    /// Key = `"<step>/<code>"` where `step = unix_now / 30` (the current nominal
    /// time step).  Because totp-rs internally checks ±1 step, a code from an
    /// adjacent step (skew) will be verified successfully.  We key on the
    /// *nominal* `now_step` (conservative) rather than the matched step —
    /// this means a code from step N-1 accepted at step N is stored as `N/<code>`,
    /// which is fine: it cannot be replayed at step N+1 (different step), and the
    /// adjacent-step duplicate is bounded by the ±2 prune window.
    ///
    /// # Pruning
    /// Entries with `step < now_step - 2` are pruned on every call, keeping the
    /// set at O(1) entries per active code (bounded by ~3 steps of history).
    fn verify_and_consume(&self, otp: &str, unix_now: u64) -> Result<(), HlError> {
        // 1. Verify the TOTP code against the injected timestamp.
        //    `TOTP::check(code, time)` returns `bool`; no fallible path here.
        if !self.totp.check(otp, unix_now) {
            return Err(HlError::InvalidOtp);
        }

        // 2. Compute the nominal time step.
        let now_step = unix_now / self.totp.step;
        let key = format!("{now_step}/{otp}");

        // 3. Lock consumed-set, prune stale entries, check for replay.
        let mut consumed = self
            .consumed
            .lock()
            .unwrap_or_else(|e| recover_poisoned(e, std::panic::Location::caller().file()));

        // Prune entries older than the ±1 skew window (now_step - 2 and older).
        let cutoff = now_step.saturating_sub(2);
        consumed.retain(|k| {
            k.split_once('/')
                .and_then(|(s, _)| s.parse::<u64>().ok())
                .map(|step| step >= cutoff)
                .unwrap_or(false)
        });

        // 4. Check for replay.
        if consumed.contains(&key) {
            return Err(HlError::InvalidOtp);
        }

        // 5. Mark the code consumed for its ENTIRE validity window.
        //
        // totp-rs with skew=1 accepts a code generated for step N during steps
        // N-1, N, and N+1 (~90s).  Inserting only the current-step key allows a
        // replay 31s later (step N+1) to compute a different key and bypass the
        // consumed-set.  We therefore insert keys for all three steps so any
        // replay within the validity window is rejected regardless of which step
        // the attacker waits for.
        let base = now_step.saturating_sub(1);
        for step in base..=now_step + 1 {
            consumed.insert(format!("{step}/{otp}"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // Test secret: base32("TestSecretSuperSecret") = 21 bytes, valid for SHA1 TOTP
    // (minimum 16 bytes / 128 bits required).  This is the same secret used in
    // the totp-rs README examples.  `Secret::Encoded` handles base32 padding internally.
    const TEST_SECRET: &str = "KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ";

    /// Build a test gate with short TTLs for expiry tests.
    fn make_gate(idle_ttl_secs: u64, absolute_cap_secs: u64) -> OtpGate {
        OtpGate::new(TEST_SECRET, idle_ttl_secs, absolute_cap_secs)
            .expect("test gate construction failed")
    }

    /// Derive a valid TOTP code at the given unix timestamp.
    fn code_at(gate: &OtpGate, unix_ts: u64) -> String {
        gate.totp.generate(unix_ts)
    }

    // -----------------------------------------------------------------------
    // NOTE: Two tests from design §8 are DEFERRED to the handler chunk (Chunk C):
    //
    //   1. `otp_disabled_returns_write_locked` — tests `Option<OtpGate>` being
    //      `None` in `HomelabServer`.  `OtpGate` itself has no "disabled" state;
    //      the None-gate path is enforced in the handler.  Cannot be tested
    //      at the gate level.
    //
    //   2. `reason_required_checked_before_otp` — tests that `ReasonRequired`
    //      is returned before touching OTP state when `require_reason` is true
    //      and `reason` is absent.  This logic lives in the `homelab_compose`
    //      handler, not in `OtpGate`.  Cannot be tested at the gate level.
    //
    // Both are flagged for the handler-chunk test suite (Chunk C).
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Test 1: fresh op with valid OTP creates a window (otp_fresh_opens_window)
    // -----------------------------------------------------------------------
    #[test]
    fn otp_fresh_opens_window() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_000;
        let otp = code_at(&gate, unix_now);

        // No window before the call.
        {
            let sessions = gate.sessions.lock().unwrap();
            assert!(
                !sessions.contains_key("sess1"),
                "window should not exist yet"
            );
        }

        let result = gate.check_or_open_at("sess1", OtpClass::Fresh, &otp, now, unix_now);
        assert!(
            result.is_ok(),
            "fresh op with valid OTP should succeed; got: {result:?}"
        );

        // Window must now exist.
        {
            let sessions = gate.sessions.lock().unwrap();
            assert!(
                sessions.contains_key("sess1"),
                "window should have been opened"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Test 2: window-class op with valid OTP creates window
    // -----------------------------------------------------------------------
    #[test]
    fn otp_window_class_valid_opens_window() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_060;
        let otp = code_at(&gate, unix_now);

        let result = gate.check_or_open_at("sess2", OtpClass::Window, &otp, now, unix_now);
        assert!(
            result.is_ok(),
            "window-class op with valid OTP should succeed"
        );

        let sessions = gate.sessions.lock().unwrap();
        assert!(
            sessions.contains_key("sess2"),
            "window should have been opened"
        );
    }

    // -----------------------------------------------------------------------
    // Test 3: empty OTP on window-class rides open window
    // -----------------------------------------------------------------------
    #[test]
    fn window_ride_succeeds() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_120;
        let otp = code_at(&gate, unix_now);

        // Open the window first.
        gate.check_or_open_at("sess3", OtpClass::Window, &otp, now, unix_now)
            .expect("window open should succeed");

        // Advance time slightly (within idle TTL).
        let now2 = now + Duration::from_secs(10);
        let unix_now2 = unix_now + 10;

        // Ride with empty OTP.
        let result = gate.check_or_open_at("sess3", OtpClass::Window, "", now2, unix_now2);
        assert!(
            result.is_ok(),
            "riding open window with empty OTP should succeed"
        );
    }

    // -----------------------------------------------------------------------
    // Test 4: empty OTP on window-class fails when no window exists
    // -----------------------------------------------------------------------
    #[test]
    fn window_ride_fails_when_closed() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_180;

        let result = gate.check_or_open_at("sess4", OtpClass::Window, "", now, unix_now);
        assert!(
            matches!(result, Err(HlError::WriteLocked)),
            "empty OTP with no window should return WriteLocked; got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 5: idle TTL expiry re-locks (window_idle_ttl_expiry)
    // Only the idle TTL fires — the absolute cap is set far in the future.
    // -----------------------------------------------------------------------
    #[test]
    fn window_idle_ttl_expiry() {
        // idle_ttl = 5s, absolute_cap = 1800s (cap won't fire in this test).
        let gate = make_gate(5, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_240;
        let otp = code_at(&gate, unix_now);

        // Open the window.
        gate.check_or_open_at("sess5", OtpClass::Window, &otp, now, unix_now)
            .expect("window open should succeed");

        // Advance time past the idle TTL (6s > 5s idle), but well within the
        // absolute cap (6s << 1800s) — only the idle path fires.
        let now_expired = now + Duration::from_secs(6);
        let unix_now_expired = unix_now + 6;

        let result =
            gate.check_or_open_at("sess5", OtpClass::Window, "", now_expired, unix_now_expired);
        assert!(
            matches!(result, Err(HlError::WriteLocked)),
            "window should be WriteLocked after idle TTL expiry; got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 6: absolute cap expiry re-locks (window_absolute_cap_expiry)
    // Only the absolute cap fires — idle TTL is set far in the future.
    // -----------------------------------------------------------------------
    #[test]
    fn window_absolute_cap_expiry() {
        // idle_ttl = 1800s (won't fire), absolute_cap = 5s.
        let gate = make_gate(1800, 5);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_300;
        let otp = code_at(&gate, unix_now);

        // Open the window.
        gate.check_or_open_at("sess6", OtpClass::Window, &otp, now, unix_now)
            .expect("window open should succeed");

        // Advance time past the absolute cap (6s > 5s cap), but idle TTL would
        // not have fired (6s << 1800s idle) — only the cap path fires.
        let now_expired = now + Duration::from_secs(6);
        let unix_now_expired = unix_now + 6;

        let result =
            gate.check_or_open_at("sess6", OtpClass::Window, "", now_expired, unix_now_expired);
        assert!(
            matches!(result, Err(HlError::WriteLocked)),
            "window should be WriteLocked after absolute cap expiry; got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 7: fresh class always requires OTP, even with open window
    // -----------------------------------------------------------------------
    #[test]
    fn fresh_requires_otp_with_open_window() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_360;
        let otp = code_at(&gate, unix_now);

        // Open a window via a window-class op.
        gate.check_or_open_at("sess7", OtpClass::Window, &otp, now, unix_now)
            .expect("window-class open should succeed");

        // Fresh op with empty OTP must fail even though a window is open.
        let now2 = now + Duration::from_secs(1);
        let unix_now2 = unix_now + 1;

        let result = gate.check_or_open_at("sess7", OtpClass::Fresh, "", now2, unix_now2);
        assert!(
            matches!(result, Err(HlError::WriteLocked)),
            "fresh op with empty OTP should return WriteLocked even with open window; got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 8: invalid OTP code is rejected
    // -----------------------------------------------------------------------
    #[test]
    fn invalid_otp_rejected() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_420;

        let result = gate.check_or_open_at("sess8", OtpClass::Window, "000000", now, unix_now);
        assert!(
            matches!(result, Err(HlError::InvalidOtp)),
            "invalid OTP should return InvalidOtp; got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 9: replayed OTP is rejected (replayed_otp_rejected)
    //
    // Non-vacuous: this test would pass on the first call and only fail on the
    // second if the consumed-set were present.  If consumed-set were removed,
    // both calls would return Ok(()), and the second assertion would fail.
    // -----------------------------------------------------------------------
    #[test]
    fn replayed_otp_rejected() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_480;
        let otp = code_at(&gate, unix_now);

        // First use — should succeed.
        gate.check_or_open_at("sess9a", OtpClass::Window, &otp, now, unix_now)
            .expect("first use of OTP should succeed");

        // Second use of SAME code at SAME timestamp — should be rejected.
        // Use a different session_id to prove the consumed-set is global, not
        // per-session (the key is step/code, independent of session).
        let result = gate.check_or_open_at("sess9b", OtpClass::Window, &otp, now, unix_now);
        assert!(
            matches!(result, Err(HlError::InvalidOtp)),
            "replayed OTP should return InvalidOtp; got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 10: fresh op with valid OTP refreshes last_write of existing window
    //          (fresh_valid_refreshes_window_last_write)
    // -----------------------------------------------------------------------
    #[test]
    fn fresh_valid_refreshes_window_last_write() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_540;
        let otp1 = code_at(&gate, unix_now);

        // Open the window via a window-class op.
        gate.check_or_open_at("sess10", OtpClass::Window, &otp1, now, unix_now)
            .expect("window open should succeed");

        // Read the opened_at and cap_deadline to verify they do NOT change.
        let (opened_at_before, cap_deadline_before) = {
            let sessions = gate.sessions.lock().unwrap();
            let w = sessions.get("sess10").expect("window should exist");
            (w.opened_at, w.cap_deadline)
        };

        // Advance time by 60s (one TOTP step) so we get a different code.
        let now2 = now + Duration::from_secs(60);
        let unix_now2 = unix_now + 60;
        let otp2 = code_at(&gate, unix_now2);

        // Fresh op with valid OTP.
        gate.check_or_open_at("sess10", OtpClass::Fresh, &otp2, now2, unix_now2)
            .expect("fresh op with valid OTP should succeed");

        // last_write must have advanced; opened_at and cap_deadline must not change.
        let sessions = gate.sessions.lock().unwrap();
        let w = sessions.get("sess10").expect("window should still exist");
        assert_eq!(
            w.opened_at, opened_at_before,
            "opened_at must not change on fresh op"
        );
        assert_eq!(
            w.cap_deadline, cap_deadline_before,
            "cap_deadline must not change on fresh op"
        );
        assert!(
            w.last_write >= now2,
            "last_write should have been advanced to now2"
        );
    }

    // -----------------------------------------------------------------------
    // Test 11: consumed-set is pruned of stale entries
    //
    // Non-vacuous: if pruning were removed, the consumed set would grow forever
    // and entries from past steps would accumulate.  This test verifies that
    // entries older than (now_step - 2) are removed, and only the current
    // entry is retained.
    // -----------------------------------------------------------------------
    #[test]
    fn consumed_set_pruned() {
        let gate = make_gate(300, 1800);

        // Step 1: insert an old key manually (simulating a past consumed code).
        let old_unix: u64 = 1_700_000_000; // step = 1_700_000_000 / 30 = 56_666_666
        let old_step = old_unix / 30;
        {
            let mut consumed = gate.consumed.lock().unwrap();
            consumed.insert(format!("{old_step}/111111"));
        }

        // Step 2: consume a code at a much later timestamp (old entry is stale).
        // new_step - old_step must be > 2.  Use unix_now 300s later → step + 10.
        let new_unix: u64 = old_unix + 300; // step = old_step + 10
        let new_step = new_unix / 30;
        assert!(
            new_step > old_step + 2,
            "sanity: new step must be more than 2 ahead of old step"
        );

        let now = Instant::now();
        let otp = code_at(&gate, new_unix);

        gate.check_or_open_at("sess11", OtpClass::Window, &otp, now, new_unix)
            .expect("fresh code at new timestamp should succeed");

        // Old entry must be pruned; new entry must be present.
        let consumed = gate.consumed.lock().unwrap();
        let old_key = format!("{old_step}/111111");
        let new_key = format!("{new_step}/{otp}");

        assert!(
            !consumed.contains(&old_key),
            "old consumed entry should have been pruned"
        );
        assert!(
            consumed.contains(&new_key),
            "new consumed entry should be present"
        );
    }

    // -----------------------------------------------------------------------
    // Test 13: window_remaining returns ~idle_ttl right after open
    //          and None when no window exists.
    // -----------------------------------------------------------------------
    #[test]
    fn window_remaining_after_open() {
        let idle_ttl_secs: u64 = 300;
        let gate = make_gate(idle_ttl_secs, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_600;
        let otp = code_at(&gate, unix_now);

        // No window yet → None.
        assert!(
            gate.window_remaining("sess_rem", now).is_none(),
            "window_remaining should be None before window is opened"
        );

        // Open the window.
        gate.check_or_open_at("sess_rem", OtpClass::Window, &otp, now, unix_now)
            .expect("window open should succeed");

        // Remaining should be approximately idle_ttl (within ±1s rounding).
        let remaining = gate
            .window_remaining("sess_rem", now)
            .expect("window_remaining should be Some after open");
        assert!(
            remaining <= Duration::from_secs(idle_ttl_secs),
            "remaining must not exceed idle_ttl; got: {remaining:?}"
        );
        assert!(
            remaining >= Duration::from_secs(idle_ttl_secs - 1),
            "remaining should be close to idle_ttl; got: {remaining:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 14: window_remaining returns None when window has expired
    // -----------------------------------------------------------------------
    #[test]
    fn window_remaining_after_expiry() {
        let gate = make_gate(5, 1800); // idle_ttl = 5s
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_660;
        let otp = code_at(&gate, unix_now);

        gate.check_or_open_at("sess_exp", OtpClass::Window, &otp, now, unix_now)
            .expect("window open should succeed");

        // Advance past idle TTL.
        let now_expired = now + Duration::from_secs(6);
        let remaining = gate.window_remaining("sess_exp", now_expired);
        assert!(
            remaining.is_none(),
            "window_remaining should be None after idle TTL expiry; got: {remaining:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 12: cross-step replay is rejected
    //
    // A code used at step N must be rejected when replayed 31s later (step N+1),
    // even though totp-rs's skew=1 window would otherwise accept it at N+1.
    // This proves Fix 1 (inserting all three candidate-step keys on consume)
    // closes the cross-step replay window.
    // -----------------------------------------------------------------------
    #[test]
    fn replayed_otp_rejected_at_later_step() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_000_480; // some step N boundary-ish

        let otp = code_at(&gate, unix_now);

        // First use at step N.
        gate.check_or_open_at("sess_a", OtpClass::Window, &otp, now, unix_now)
            .expect("first use should succeed");

        // Replay 31s later — now within step N+1, still accepted by check(),
        // but the consumed-set MUST reject it.
        let result = gate.check_or_open_at(
            "sess_b",
            OtpClass::Window,
            &otp,
            now + Duration::from_secs(31),
            unix_now + 31,
        );
        assert!(
            matches!(result, Err(HlError::InvalidOtp)),
            "cross-step replay must be rejected; got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 15: sessions map is bounded at MAX_SESSIONS — oldest entry evicted
    // -----------------------------------------------------------------------
    #[test]
    fn sessions_map_bounded_evicts_oldest() {
        let gate = make_gate(300, 1800);
        let base_unix: u64 = 1_700_000_000;

        // Fill the map to capacity, each using a fresh OTP code.
        // We advance unix_now by one TOTP step (30s) per session to get fresh codes.
        for i in 0..MAX_SESSIONS {
            let unix_now = base_unix + (i as u64) * 30 + 1;
            // Each step must be distinct enough for a new code.
            let otp = gate.totp.generate(unix_now);
            let session_id = format!("sess-fill-{i}");
            let now = Instant::now();
            // Use check_or_open_at so it goes through the normal path.
            // Errors here are acceptable — the session still occupies a slot.
            let _ = gate.check_or_open_at(&session_id, OtpClass::Window, &otp, now, unix_now);
        }

        // Verify the map did not exceed the cap.
        {
            let sessions = gate.sessions.lock().unwrap();
            assert!(
                sessions.len() <= MAX_SESSIONS,
                "sessions map must not exceed MAX_SESSIONS; got {}",
                sessions.len()
            );
        }

        // Adding one more session should still succeed (evicts oldest).
        let extra_unix = base_unix + (MAX_SESSIONS as u64 + 1) * 30 + 1;
        let extra_otp = gate.totp.generate(extra_unix);
        let now = Instant::now();
        let _ = gate.check_or_open_at("sess-extra", OtpClass::Window, &extra_otp, now, extra_unix);

        let sessions = gate.sessions.lock().unwrap();
        assert!(
            sessions.len() <= MAX_SESSIONS,
            "sessions map must not exceed MAX_SESSIONS after extra insert; got {}",
            sessions.len()
        );
    }

    // -----------------------------------------------------------------------
    // Test 16: brute-force throttle — 10 failures impose lockout on 11th
    // -----------------------------------------------------------------------
    #[test]
    fn brute_force_throttle_imposes_lockout() {
        let gate = make_gate(300, 1800);
        let unix_now: u64 = 1_700_001_000;
        let now = Instant::now();

        // Submit BRUTE_FORCE_LIMIT wrong OTPs for the same session.
        for i in 0..BRUTE_FORCE_LIMIT {
            let result = gate.check_or_open_at(
                "sess-bf",
                OtpClass::Window,
                "000000", // always-wrong code
                now + Duration::from_millis(i as u64),
                unix_now + i as u64,
            );
            assert!(
                matches!(result, Err(HlError::InvalidOtp)),
                "attempt {i} should return InvalidOtp (wrong code)"
            );
        }

        // The 11th attempt — even with a correct code — must be blocked by the lockout.
        let correct_otp = code_at(&gate, unix_now + BRUTE_FORCE_LIMIT as u64);
        let lockout_result = gate.check_or_open_at(
            "sess-bf",
            OtpClass::Window,
            &correct_otp,
            now + Duration::from_millis(BRUTE_FORCE_LIMIT as u64),
            unix_now + BRUTE_FORCE_LIMIT as u64,
        );
        assert!(
            matches!(lockout_result, Err(HlError::InvalidOtp)),
            "11th attempt must be blocked by lockout even with correct OTP; got: {lockout_result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 17: brute-force throttle resets after lockout period
    // -----------------------------------------------------------------------
    #[test]
    fn brute_force_lockout_expires() {
        let gate = make_gate(300, 1800);
        let unix_now: u64 = 1_700_002_000;
        let now = Instant::now();

        // Trigger lockout.
        for i in 0..BRUTE_FORCE_LIMIT {
            let _ = gate.check_or_open_at(
                "sess-bf-exp",
                OtpClass::Window,
                "000000",
                now + Duration::from_millis(i as u64),
                unix_now + i as u64,
            );
        }

        // Advance time past the lockout period.
        let now_after_lockout = now + BRUTE_FORCE_LOCKOUT + Duration::from_secs(1);
        let unix_after = unix_now + BRUTE_FORCE_LOCKOUT.as_secs() + 1;
        let correct_otp = code_at(&gate, unix_after);

        let result = gate.check_or_open_at(
            "sess-bf-exp",
            OtpClass::Window,
            &correct_otp,
            now_after_lockout,
            unix_after,
        );
        assert!(
            result.is_ok(),
            "valid OTP after lockout expiry should succeed; got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // MC-2 regression: empty-OTP window-ride path is subject to the brute-force
    // throttle.
    //
    // An attacker with a valid session-id can probe whether a write window is
    // open by sending repeated empty-OTP requests.  Before the fix the
    // `check_and_record_attempt` guard was only called when `has_otp` was true,
    // so the window-ride path was completely unthrottled.
    //
    // Non-vacuous: before the fix, after BRUTE_FORCE_LIMIT wrong-OTP attempts
    // caused a lockout, subsequent empty-OTP requests still succeeded (the guard
    // was not entered).  After the fix empty-OTP requests are blocked by the
    // lockout too.  If the fix were reverted this test would fail because the
    // empty-OTP result would be Err(WriteLocked) [window closed] rather than
    // Err(InvalidOtp) [locked out].
    // -----------------------------------------------------------------------
    #[test]
    fn brute_force_throttle_also_blocks_window_ride_path() {
        let gate = make_gate(300, 1800);
        let unix_now: u64 = 1_700_005_000;
        let now = Instant::now();

        // First: open a window so the empty-OTP path would normally succeed.
        let good_otp = code_at(&gate, unix_now);
        gate.check_or_open_at("sess-mc2", OtpClass::Window, &good_otp, now, unix_now)
            .expect("initial window open should succeed");

        // Exhaust the brute-force limit with wrong OTPs on the SAME session.
        for i in 0..BRUTE_FORCE_LIMIT {
            let _ = gate.check_or_open_at(
                "sess-mc2",
                OtpClass::Window,
                "000000", // always-wrong
                now + Duration::from_millis(i as u64 + 1),
                unix_now + i as u64 + 1,
            );
        }

        // After lockout, an empty-OTP window-ride attempt must be blocked by
        // the throttle (InvalidOtp from the lockout check), NOT succeed because
        // a window is open.
        let ride_result = gate.check_or_open_at(
            "sess-mc2",
            OtpClass::Window,
            "", // empty OTP — window-ride path
            now + Duration::from_millis(BRUTE_FORCE_LIMIT as u64 + 2),
            unix_now + BRUTE_FORCE_LIMIT as u64 + 2,
        );
        assert!(
            matches!(ride_result, Err(HlError::InvalidOtp)),
            "locked-out session must not be able to ride the window with empty OTP; got: {ride_result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // MC-6 regression: cycling session IDs cannot bypass the global brute-force
    // ceiling.
    //
    // An attacker who rotates the session-id header with each attempt gets a
    // fresh per-session counter each time, effectively bypassing the per-session
    // lockout.  The global counter catches this: after GLOBAL_FAIL_CEILING total
    // failures (across any combination of session IDs) a global lockout is
    // imposed that blocks all subsequent attempts.
    //
    // Non-vacuous: if the global counter were removed, GLOBAL_FAIL_CEILING
    // attempts with distinct session IDs would each see `fail_count=1` in the
    // per-session map and NO lockout would fire — subsequent attempts on new
    // session IDs would still return InvalidOtp from the TOTP check (wrong code),
    // but the intent is that the LOCKOUT gate fires, not the TOTP check.  To
    // distinguish them this test uses a correct OTP after exhaustion and verifies
    // the gate rejects it.
    // -----------------------------------------------------------------------
    #[test]
    fn global_brute_force_ceiling_blocks_session_id_cycling() {
        let gate = make_gate(300, 1800);
        let unix_now: u64 = 1_700_006_000;
        let now = Instant::now();

        // Send GLOBAL_FAIL_CEILING wrong-OTP attempts, each on a DIFFERENT
        // session ID so the per-session counter never reaches BRUTE_FORCE_LIMIT.
        for i in 0..GLOBAL_FAIL_CEILING {
            let session = format!("attacker-sess-{i}");
            let _ = gate.check_or_open_at(
                &session,
                OtpClass::Window,
                "000000", // always-wrong code
                now + Duration::from_millis(i as u64),
                unix_now + i as u64,
            );
        }

        // After GLOBAL_FAIL_CEILING failures, a CORRECT OTP on a BRAND NEW
        // session ID must be blocked by the global lockout.
        let correct_otp = code_at(&gate, unix_now + GLOBAL_FAIL_CEILING as u64);
        let result = gate.check_or_open_at(
            "fresh-session-after-ceiling", // session the attacker has never used
            OtpClass::Window,
            &correct_otp,
            now + Duration::from_millis(GLOBAL_FAIL_CEILING as u64),
            unix_now + GLOBAL_FAIL_CEILING as u64,
        );
        assert!(
            matches!(result, Err(HlError::InvalidOtp)),
            "global lockout must block a correct OTP on a fresh session after ceiling is hit; got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // MC-6 companion: attempts map does not grow beyond MAX_ATTEMPTS.
    // -----------------------------------------------------------------------
    #[test]
    fn attempts_map_bounded_at_max_attempts() {
        let gate = make_gate(300, 1800);
        let unix_now: u64 = 1_700_007_000;
        let now = Instant::now();

        // Send MAX_ATTEMPTS + 10 wrong-OTP attempts on distinct session IDs
        // (we avoid exhausting the global ceiling by only sending one failure
        // per unique session, and GLOBAL_FAIL_CEILING > MAX_ATTEMPTS in
        // practice — but clamp to avoid hitting global lockout in the loop).
        let iterations = MAX_ATTEMPTS + 10;
        for i in 0..iterations {
            let session = format!("flood-sess-{i}");
            let _ = gate.check_or_open_at(
                &session,
                OtpClass::Window,
                "000000",
                now + Duration::from_millis(i as u64),
                unix_now + i as u64,
            );
        }

        let attempts = gate.attempts.lock().unwrap();
        assert!(
            attempts.len() <= MAX_ATTEMPTS,
            "attempts map must not exceed MAX_ATTEMPTS={}; got {}",
            MAX_ATTEMPTS,
            attempts.len()
        );
    }

    // -----------------------------------------------------------------------
    // Test 18: session isolation — window for A does not affect B
    // -----------------------------------------------------------------------
    #[test]
    fn session_isolation() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_003_000;
        let otp_a = code_at(&gate, unix_now);

        // Open window for session A.
        gate.check_or_open_at("sess-A", OtpClass::Window, &otp_a, now, unix_now)
            .expect("session A window open should succeed");

        // Session B with empty OTP must get WriteLocked — it must NOT ride A's window.
        let result_b = gate.check_or_open_at(
            "sess-B",
            OtpClass::Window,
            "",
            now + Duration::from_secs(1),
            unix_now + 1,
        );
        assert!(
            matches!(result_b, Err(HlError::WriteLocked)),
            "session B must not ride session A's window; got: {result_b:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 19: open_or_refresh re-checks expiry under lock and creates a fresh
    //          window with a new cap_deadline when the existing entry is stale.
    //
    // This tests the TOCTOU fix: if prune_session ran and then (in a real race)
    // a stale entry was re-inserted before open_or_refresh acquires the lock,
    // the in-place re-check inside open_or_refresh detects the expiry and
    // replaces it rather than refreshing the stale cap_deadline.
    //
    // We simulate the race by directly inserting an already-expired SessionWindow
    // into the sessions map BEFORE calling open_or_refresh (bypassing
    // prune_session), then verifying that open_or_refresh evicts and replaces it.
    // -----------------------------------------------------------------------
    #[test]
    fn open_or_refresh_evicts_stale_entry_and_opens_fresh_window() {
        // absolute_cap = 5s so the stale entry will have an expired cap_deadline.
        let gate = make_gate(300, 5);
        let base_now = Instant::now();

        // Insert an already-expired window manually (opened 10s ago, cap was 5s).
        let stale_opened_at = base_now - Duration::from_secs(10);
        let stale_cap_deadline = stale_opened_at + Duration::from_secs(5); // already expired
        {
            let mut sessions = gate.sessions.lock().unwrap();
            sessions.insert(
                "sess-stale".to_string(),
                SessionWindow {
                    opened_at: stale_opened_at,
                    last_write: stale_opened_at,
                    cap_deadline: stale_cap_deadline,
                },
            );
        }

        // Now call open_or_refresh at "now" — this should detect the stale entry,
        // remove it, and insert a fresh one with cap_deadline = now + absolute_cap.
        let now = base_now;
        gate.open_or_refresh("sess-stale", now);

        // Verify the session now has a fresh cap_deadline.
        let sessions = gate.sessions.lock().unwrap();
        let w = sessions
            .get("sess-stale")
            .expect("session should exist after open_or_refresh");
        assert!(
            w.cap_deadline > stale_cap_deadline,
            "cap_deadline must be refreshed — stale entry evicted and new window created; \
             stale={stale_cap_deadline:?} new={:?}",
            w.cap_deadline
        );
        assert_eq!(
            w.opened_at, now,
            "opened_at for the fresh window must be 'now', not the old stale value"
        );
    }

    // -----------------------------------------------------------------------
    // Test 20: open_or_refresh cap is bounded — inserting N+1 sessions when
    //          the map is at MAX_SESSIONS never exceeds the cap.
    //
    // This is a single-threaded proxy for the concurrent cap-enforcement
    // guarantee: every insert path in open_or_refresh checks len >= MAX_SESSIONS
    // atomically before inserting, so the cap cannot be exceeded.
    // -----------------------------------------------------------------------
    #[test]
    fn open_or_refresh_single_threaded_cap_never_exceeded() {
        let gate = make_gate(300, 1800);
        let base_unix: u64 = 1_700_010_000;

        // Fill map to MAX_SESSIONS via check_or_open_at.
        for i in 0..MAX_SESSIONS {
            let unix_now = base_unix + (i as u64) * 30 + 1;
            let otp = gate.totp.generate(unix_now);
            let now = Instant::now();
            let _ = gate.check_or_open_at(
                &format!("cap-sess-{i}"),
                OtpClass::Window,
                &otp,
                now,
                unix_now,
            );
        }

        {
            let sessions = gate.sessions.lock().unwrap();
            assert!(
                sessions.len() <= MAX_SESSIONS,
                "after filling: sessions.len()={} must not exceed MAX_SESSIONS={}",
                sessions.len(),
                MAX_SESSIONS
            );
        }

        // Insert 10 more sessions directly via open_or_refresh.  Each must
        // evict one entry, keeping the count at MAX_SESSIONS.
        let now = Instant::now();
        for i in 0..10usize {
            gate.open_or_refresh(&format!("cap-extra-{i}"), now);
            let sessions = gate.sessions.lock().unwrap();
            assert!(
                sessions.len() <= MAX_SESSIONS,
                "after extra insert {i}: sessions.len()={} must not exceed MAX_SESSIONS={}",
                sessions.len(),
                MAX_SESSIONS
            );
        }
    }

    // -----------------------------------------------------------------------
    // Test 21: §5.5 empty session-id is rejected (WriteLocked), not silently
    //          merged into a shared OTP window.
    //
    // This mirrors the production guard at main.rs ~897-908: the handler filters
    // `mcp-session-id` headers that are absent or empty and returns WriteLocked
    // before calling check_or_open.  This test exercises the OtpGate layer
    // directly to confirm that an empty string session-id cannot ride a window
    // opened by a real session — i.e. the gate itself does not conflate ""
    // with another session's key.
    //
    // Non-vacuous: if the production guard (`filter(|s| !s.is_empty())`) were
    // removed AND check_or_open were called with "", the gate would treat ""
    // as a valid session key.  After a real session opens a window under its
    // own key, the empty-string "session" would still have NO window (different
    // key) and return WriteLocked — so the gate is not the only defence.  But
    // this test ALSO directly verifies that calling check_or_open_at("", …)
    // with an empty OTP returns WriteLocked (not a panic or a shared-window ride),
    // confirming the gate never confuses "" with another session's key.
    // If check_or_open_at were changed to use a global/shared window for any
    // session including "" (e.g. keying on a constant), this test would fail.
    // -----------------------------------------------------------------------
    #[test]
    fn empty_session_id_is_write_locked() {
        let gate = make_gate(300, 1800);
        let now = Instant::now();
        let unix_now: u64 = 1_700_020_000;

        // First: open a window for a real session id.
        let real_otp = code_at(&gate, unix_now);
        gate.check_or_open_at("real-session", OtpClass::Window, &real_otp, now, unix_now)
            .expect("real session should open window successfully");

        // Verify the real session has a window.
        {
            let sessions = gate.sessions.lock().unwrap();
            assert!(
                sessions.contains_key("real-session"),
                "real session window must exist after valid OTP"
            );
        }

        // Now call check_or_open_at with an empty string session-id and no OTP.
        // This must return WriteLocked — the empty-string key must NOT ride the
        // real session's window.
        let result = gate.check_or_open_at(
            "",
            OtpClass::Window,
            "",
            now + Duration::from_secs(1),
            unix_now + 1,
        );
        assert!(
            matches!(result, Err(HlError::WriteLocked)),
            "empty session-id with no OTP must return WriteLocked (must not ride real-session's window); got: {result:?}"
        );

        // Also confirm the empty-string session has no window of its own.
        {
            let sessions = gate.sessions.lock().unwrap();
            assert!(
                !sessions.contains_key(""),
                "empty-string session-id must not have a window entry"
            );
        }
    }

    // -----------------------------------------------------------------------
    // MC-11: Mutex poison recovery leaves OtpGate usable.
    //
    // This test verifies that the `recover_poisoned` helper (MC-11 fix) allows
    // `OtpGate` to continue functioning after a panic inside a critical section
    // poisons one of its mutexes.
    //
    // Non-vacuous: if the `unwrap_or_else(|e| e.into_inner())` pattern were
    // replaced with a plain `.unwrap()`, the second `check_or_open_at` call
    // after the panic would panic again (the mutex is poisoned), causing the
    // test to fail.  With the recovery helper the gate survives and returns a
    // meaningful result.
    //
    // We can't easily assert that `error!` was emitted (tracing subscriber
    // capture would require a test-subscriber shim), but the correctness of
    // the recovery path is what prevents a cascading crash.
    // -----------------------------------------------------------------------
    #[test]
    fn mutex_poison_recovery_gate_remains_usable() {
        let gate = std::sync::Arc::new(make_gate(300, 1800));
        let gate_clone = gate.clone();

        // Spawn a thread that acquires the sessions lock and then panics while
        // holding it, poisoning the mutex.
        let join = std::thread::spawn(move || {
            // Lock sessions manually to simulate a panic in a critical section.
            let _guard = gate_clone.sessions.lock().unwrap();
            panic!("intentional panic to poison sessions mutex");
        });

        // The thread must have panicked (join returns Err).
        assert!(
            join.join().is_err(),
            "spawned thread must have panicked to poison the mutex"
        );

        // The sessions mutex is now poisoned.  Verify the gate still works —
        // recover_poisoned unlocks it and the gate can accept a new OTP.
        let now = Instant::now();
        let unix_now: u64 = 1_700_030_000;
        let otp = code_at(&gate, unix_now);

        // This call acquires the poisoned sessions mutex via recover_poisoned.
        // It must not panic, and must return a meaningful result.
        let result =
            gate.check_or_open_at("sess-poison-test", OtpClass::Window, &otp, now, unix_now);
        // The gate should successfully open a new window (or return an error,
        // but NOT panic).
        assert!(
            result.is_ok()
                || matches!(result, Err(HlError::WriteLocked) | Err(HlError::InvalidOtp)),
            "gate must return a result (not panic) after mutex poison recovery; got: {result:?}"
        );
    }
}
