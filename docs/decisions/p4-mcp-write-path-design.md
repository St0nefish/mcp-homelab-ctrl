# P4: `hlctrl-mcp` Write Path — Implementation Design

**Status:** Historical decision record — implemented. This was the pre-implementation
design for the OTP write-gate (`OtpGate`) and the `homelab_compose` write tool. Both are
now shipped as designed: `crates/hlctrl-mcp/src/otp.rs` implements `OtpGate` (per-session
sliding window + absolute cap, single-use TOTP consumed-set) and `crates/hlctrl-mcp/src/
main.rs` implements the `homelab_compose` tool and its OTP/reason gating exactly per the
truth table in §1 Q3. The HMAC-verified webhook puller this document assumes is also
shipped, in `crates/hlctrl-mcp/src/webhook.rs`. Kept for the design rationale (OTP window
semantics, lock-ordering analysis, consumed-set mechanics) still worth citing, not as a
contract for future work. The one piece explicitly out of scope here — triggering deploys
in-process via the `hlctrl-deploy` lib — was never picked up; see `docs/decisions/unification-plan.md`
P4 for that open item.
**Original scope:** OTP write-gate (`OtpGate` module) + `homelab_compose` write tool
**Out of scope (separate follow-ons):** in-process deploy-lib trigger; `docker/mcp` image
**Spec sources:** `docs/DESIGN.md` §5.3, §6.2, §6.3, §9; `docs/TOOLS.md` §Write tool, §Configuration

---

## 1. Open Questions — Resolved

### Q1. Per-session vs global write-window

**Finding:** rmcp 1.7.0 (`transport-streamable-http-server`) does expose the session ID
to tool handlers, but only indirectly: the HTTP request parts are injected into
`RequestContext.extensions` as `http::request::Parts` (documented in the doc comment on `StreamableHttpService` in
`rmcp/src/transport/streamable_http_server/tower.rs`). The `Mcp-Session-Id` header
is readable inside a `#[tool]` method by extracting `Extension<http::request::Parts>`:

```rust
#[tool(...)]
async fn my_tool(
    &self,
    Extension(parts): Extension<http::request::Parts>,
) -> Json<ToolOutput> {
    let session_id: Option<&str> = parts
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok());
    // ...
}
```

`SessionId = Arc<str>` (defined in `rmcp/src/transport/common/server_side_http.rs`).
The `LocalSessionManager` assigns one UUID-string per `initialize` handshake and the
client includes it in every subsequent request header.

**Decision: use per-session window (DESIGN §6.3 spec is cleanly implementable).**

A global window is NOT a fallback we need — the session ID is always present on
well-formed requests from Claude Code or any `mcp-session-id`-capable client.
For requests with a missing header (malformed/direct HTTP callers), treat the missing
session ID as a distinct empty-string key; this is a misconfigured client, not
a normal path, but it is safe — the window state is isolated per key regardless.

**Data structure:**

```rust
// In OtpGate:
sessions: Arc<Mutex<HashMap<String, SessionWindow>>>,  // key = session_id header value

struct SessionWindow {
    /// When the window was opened (first valid OTP). Used to enforce absolute cap.
    opened_at: Instant,
    /// Last successful write through this window. Used for sliding idle TTL.
    last_write: Instant,
    /// The absolute cap deadline (= opened_at + absolute_cap_secs).
    cap_deadline: Instant,
}
```

Pruning: on every `check_or_open` call, the gate sweeps entries where
`last_write + idle_ttl < now`. Additional sweep on `close_expired` (called at the
start of every write call; a background task is NOT needed — the call-site sweep
is sufficient at homelab request rates).

**Security note on global-window fallback (not chosen):** a global window would mean
any authenticated connection can ride any window another connection opened — a meaningful
downgrade. The per-session design avoids this at no implementation cost.

---

### Q2. Write-window timers — both defined, absolute cap default

Two timers per DESIGN.md §6.3 (spec text: "sliding idle TTL" and "absolute cap"):

| Timer | Env var | Default | Semantics |
|---|---|---|---|
| `idle_ttl` | `HOMELAB_MCP_WRITE_IDLE_TTL_SECS` | `300` (5 min) | Re-lock after this many seconds of write inactivity |
| `absolute_cap` | `HOMELAB_MCP_WRITE_ABSOLUTE_CAP_SECS` | `1800` (30 min) | Hard deadline from window opening, regardless of activity |

**Recommendation:** `absolute_cap` as a separate env var (not a fixed multiple of idle_ttl).
Rationale: the spec specifies `~5 min` and `~30 min` as independent defaults; a 6x
relationship is not stable across operator tuning (someone might set idle_ttl to 10 min
and expect the cap to stay at 30 min).

**Re-lock logic:** whichever fires first re-locks. On every write call:

```text
now = Instant::now()
if now >= window.cap_deadline:  → expired (absolute cap)
if now >= window.last_write + idle_ttl:  → expired (idle)
→ remove session from map → caller must supply fresh OTP
```

A valid OTP on any op (window-class or fresh-class):

- If no window: creates a new `SessionWindow { opened_at: now, last_write: now, cap_deadline: now + absolute_cap }`
- If window exists and not expired: **for window-class ops only**, updates `last_write = now` (refreshes idle TTL). For fresh-class ops, the window is NOT re-opened from the expired state — but a valid OTP always refreshes an EXISTING window's `last_write`.

---

### Q3. `fresh` vs `window` policy — truth table

Inputs:

- `op_class ∈ {window, fresh}` (per-op auth_policy; default table per TOOLS.md)
- `otp_arg`: non-empty string vs empty/absent
- `window_state`: open (not expired) vs closed/expired/none

| op_class | otp_arg | window_state | Check reason? | OTP action | Outcome |
|---|---|---|---|---|---|
| `window` | non-empty | any | yes if required | verify+consume | **accept** if valid; open/refresh window |
| `window` | non-empty | any | yes if required | verify+consume | **InvalidOtp** if invalid/replayed |
| `window` | empty | open | yes if required | — | **accept** (ride window); refresh idle TTL |
| `window` | empty | closed | yes if required | — | **WriteLocked** |
| `fresh` | non-empty | any | yes if required | verify+consume | **accept** if valid; refresh open window's last_write |
| `fresh` | non-empty | any | yes if required | verify+consume | **InvalidOtp** if invalid/replayed |
| `fresh` | empty | any | — | — | **WriteLocked** (fresh always requires OTP) |
| any | — | — | reason missing | — | **ReasonRequired** (checked BEFORE OTP gate) |

**Reason check precedes OTP check** — if `require_reason` is set and `reason` is absent,
return `ReasonRequired` without touching OTP state (fail-fast, no side effects).

**OTP-disabled (no secret configured):**
All write calls return `WriteLocked` immediately (DESIGN §decisions: unset OTP secret
→ fail-closed; startup `error!` logged once).

**`window`-class op riding an open window (empty OTP):** `last_write` is refreshed.
This is the "each successful write refreshes the window" from DESIGN §6.3.

**`fresh`-class op with valid OTP + open window:** the existing window's `last_write`
is updated (so subsequent window-class ops still benefit), but the `opened_at` and
`cap_deadline` are NOT reset — a valid fresh-op OTP does not extend the absolute cap
of an already-open window.

---

### Q4. Consumed-set / single-use mechanics

**Key:** `(time_step: u64, code: String)` where `time_step = unix_timestamp / step_secs`
(totp-rs default step = 30s).

**Flow:**

1. Call `totp.check_current(code)` (totp-rs; verifies with ±1 step tolerance by default).
   - If invalid: return `InvalidOtp`.
2. Determine accepted step: iterate `[now_step-1, now_step, now_step+1]` and find which
   step produces `code` (re-derive from `totp.generate(step * step_secs)`). Use `now_step`
   as the key (conservative: accept only the time step that totp-rs would accept).
   - Simpler approach: key = `(now_step_with_skew, code)` where skew = whichever of the
     3 candidate steps matched. Since the code uniquely identifies the step once verified,
     the key is simply `code` — but two different steps can (rarely) produce the same 6-digit
     code. Use `(step, code)` for correctness.
   - **Practical key:** `format!("{}/{}", matched_step, code)` stored as a `HashSet<String>`.
3. Check consumed-set: if key is already in set → return `InvalidOtp`.
4. Insert key into consumed-set.
5. Proceed with write operation.

**Skew:** totp-rs `check_current` uses ±1 step (configurable). Match that: the consumed-set
should store keys for steps `[now_step-1, now_step, now_step+1]` — but only for actually-consumed
codes (insert on use, not pre-populate).

**Pruning:** on each OTP check, remove entries where `step < now_step - 2` (older than the
maximum skew window). This bounds the set at ~3 entries per consumed code, negligible size.

```rust
// Pruning in OtpGate::check_and_consume():
let cutoff = now_step.saturating_sub(2);
self.consumed.retain(|key| {
    key.split_once('/').and_then(|(s, _)| s.parse::<u64>().ok())
        .map(|step| step >= cutoff)
        .unwrap_or(false)
});
```

**totp-rs API note:** use `TOTP::new(...)` with `Algorithm::SHA1`, digits=6, step=30 (standard
TOTP; matches 1Password's generator). `check_current(code, timestamp)` takes a `u64` Unix
timestamp. Inject timestamp for tests.

---

### Q5. `homelab_compose` tool schema

**Name:** `homelab_compose`

**Input params struct:**

```rust
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ComposeParams {
    /// Service name to operate on.
    service: String,
    /// Restrict to a single node (required if service is ambiguous across nodes).
    #[serde(default)]
    node: Option<String>,
    /// Compose operation to run.
    operation: ComposeOperation,
    /// OTP code. Required for `fresh`-class ops (down) and to open the write window.
    /// May be empty to ride an existing open window for `window`-class ops.
    #[serde(default)]
    otp: String,
    /// Human-readable reason for the operation. Required for `up` and `down`
    /// (auto-writes a changelog entry on success).
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum ComposeOperation {
    Up,
    Down,
    Start,
    Stop,
    Restart,
}
```

**Operation → ComposeCmd mapping:**

```text
Up      → ComposeCmd::Up      (pull=true by default via Rebuild, but see note)
Down    → ComposeCmd::Down
Start   → ComposeCmd::Restart (compose start = restart stopped containers)
Stop    → ComposeCmd::Stop
Restart → ComposeCmd::Restart
```

Note on `up` + pull: TOOLS.md specifies `pull: bool, default true on up` and `build: bool,
default false`. These parameters are deferred — for the initial implementation, `Up` maps to
`ComposeCmd::Up` (which is `docker compose up -d`). If the operator wants pull-on-up, they
use `ComposeCmd::Rebuild` or handle it at the compose file level. The `pull`/`build` booleans
can be added in a follow-on once the tool is wired. The initial schema omits them to reduce
scope.

**Target resolution (reusing existing discovery path):**

```text
1. Load Inventory from data_root (with data_guard.read())
2. Call discovery::which(runner, &inv, &cfg, &p.service, p.node.as_deref())
   — same as homelab_which handler (`main.rs::homelab_which`)
3. If matches.len() == 0 → return NotFound
4. If matches.len() > 1 && p.node.is_none() → return Ambiguous { candidates: [...] }
5. m = matches[0]
6. Construct ComposeTarget::new(m.node, m.service, node_entry.ssh_host,
                                cfg.deploy_user, m.compose_path)
   — node_entry obtained from inv.get(&m.node)
   — ssh_user = cfg.deploy_user (same as all other SSH calls; DESIGN §3.2)
```

**Full handler flow:**

```text
1. reason check: if require_reason(op) && reason.is_none() → ReasonRequired
2. session_id: from Extension<http::request::Parts> header "mcp-session-id"
3. OTP/window check: otp_gate.check_or_open(&session_id, op_class, &p.otp)?
   → Err(WriteLocked) or Err(InvalidOtp) propagated as tool error
4. (data_guard.read()) → resolve target via discovery::which
5. Release data_guard before compose call
6. Build ComposeTarget, empty ProjectGraph (single target, no dep graph)
7. let (tx, mut rx) = mpsc::channel::<RunEvent>(256)
8. let results = scheduler.run(Arc::clone(&runner), vec![target], cmd, &graph, tx).await
   — Scheduler::run is the synchronous await (see Q6)
9. let result = results.into_iter().next().unwrap_or(failed_sentinel)
10. if result.success:
    a. otp_gate.record_write(&session_id)  // refresh last_write
    b. if reason.is_some(): spawn changelog_add in background (failure logged, not returned)
    c. return success JSON with window_expires_at
11. else: return compose error JSON (surface result.stderr, exit_code)
```

**Success response shape:**

```json
{
  "ok": true,
  "operation": "up",
  "service": "webapp",
  "node": "box1",
  "exit_code": 0,
  "stdout": "...",
  "containers_affected": 2,
  "duration_ms": 4821,
  "window_expires_at": "2026-06-08T11:35:00Z",
  "changelog": { "logged": true, "file": "...", "url": "..." }
}
```

`window_expires_at` = `min(window.last_write + idle_ttl, window.cap_deadline)` after
the write succeeds and `last_write` is updated.

**Error response shape (existing `err_json` mapping):**

- `WriteLocked`: existing `HlError::WriteLocked`
- `InvalidOtp`: existing `HlError::InvalidOtp`
- `ReasonRequired`: existing `HlError::ReasonRequired`
- `Locked` (deploy mutex held): existing `HlError::Locked` — surfaces the scheduler's
  lock-held error directly to the client. The OTP gate is NOT re-locked (the window
  stays open; the op just couldn't run because the deploy lock was busy).
- `NotFound`, `Ambiguous`, `Unreachable`: existing variants, same as read tools.

---

### Q6. Response latency / blocking

**Decision: synchronous await on `Scheduler::run`.**

Rationale:

- Consistent with all other tool handlers in this server (no jobs/polling).
- TOOLS.md does not mention job IDs or async polling.
- MCP 1.x supports long-running tool calls — the client holds the connection.
  `compose up` is typically 5-30s; MCP clients are expected to tolerate this.
- An async job-id approach would require persistent state, a separate status poll tool,
  and cleanup logic — none of which are specified or necessary.
- `Scheduler::run` already streams `RunEvent`s internally; the MCP side just doesn't
  surface them to the client (no SSE progress stream in the tool response). This is
  acceptable for v2; a streaming progress tool is a deferred follow-on.

**Drain the RunEvent channel:** after `scheduler.run()` returns, the channel sender is
dropped. The receiver should be drained and discarded (the events are embedded in
`ComposeResult` already via `stdout`/`stderr`). Alternatively, pass a `mpsc::channel`
and let `scheduler.run` drain it; do not collect events (just drop the receiver after
run returns). This avoids buffering potentially large stdout in memory twice.

---

### Q7. Append-only deploy-history / changelog

**Finding:** TOOLS.md §Write tool specifies auto-changelog on success when `reason` is
supplied ("`reason` as summary ... via the `homelab_changelog_add` path"). `up` and `down`
have `require_reason: yes` (TOOLS.md §Configuration). This IS specified.

**Design:**

- After a successful compose op with `reason` set, invoke `homelab_changelog_add` logic.
- Fields: `summary = reason`, `nodes = [target.node]`, `tags = ["docker", operation_str]`,
  `issues = []`, `body = None`, `date = today`.
- This calls `changelog_stage` + `changelog_land` — the same path as the
  `homelab_changelog_add` tool handler in `main.rs`.
- A changelog failure does NOT fail the compose op (op already happened); log `warn!`
  and include `{ "logged": false, "error": "..." }` in the response.
- The `data_guard` write lock must be acquired for `changelog_stage`, but NOT during the
  SSH compose call (see data-guard interaction note below).
- If `GITEA_*` is not configured, the changelog write silently fails (logged as `warn!`);
  this matches the existing `require_gitea()` behavior.

**No separate "append-only log" outside of changelog** — the spec does not describe a
separate deploy-history store. The changelog IS the log.

---

## 2. New module: `crates/hlctrl-mcp/src/otp.rs`

### OtpGate struct

```rust
/// Write-gate: TOTP single-use verification + per-session sliding window.
///
/// `None` when `HOMELAB_MCP_OTP_SECRET` is unset (fail-closed: every write
/// returns `WriteLocked`).
pub struct OtpGate {
    totp: totp_rs::TOTP,
    idle_ttl: Duration,
    absolute_cap: Duration,
    /// Consumed OTP codes. Key: "<step>/<code>".  Pruned on each check.
    consumed: Mutex<HashSet<String>>,
    /// Per-session write windows. Key: session ID header value.
    sessions: Mutex<HashMap<String, SessionWindow>>,
}

struct SessionWindow {
    opened_at: Instant,
    last_write: Instant,
    cap_deadline: Instant,
}

pub enum OtpClass { Window, Fresh }
```

### Public interface

```rust
impl OtpGate {
    pub fn new(
        secret_base32: &str,
        idle_ttl_secs: u64,
        absolute_cap_secs: u64,
    ) -> Result<Self, totp_rs::TotpUrlError>;

    /// Check OTP/window. Returns Ok(()) to proceed, Err(HlError) to reject.
    /// Does NOT record the write (call record_write after the op succeeds).
    pub fn check_or_open(
        &self,
        session_id: &str,
        class: OtpClass,
        otp: &str,
    ) -> Result<(), HlError>;

    /// Called after a successful write to refresh the idle window.
    pub fn record_write(&self, session_id: &str);

    /// Pure function for testing: inject current timestamp.
    pub fn check_or_open_at(
        &self,
        session_id: &str,
        class: OtpClass,
        otp: &str,
        now: Instant,
        unix_now: u64,  // for TOTP verification
    ) -> Result<(), HlError>;
}
```

`check_or_open` delegates to `check_or_open_at(session_id, class, otp, Instant::now(),
SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs())`.

The `_at` variant is the testable pure-ish function (mirrors `verify_and_decide` in webhook.rs).

### Internal helper: `verify_and_consume`

```rust
/// Verify TOTP code at `unix_now`, check consumed-set, insert on success.
/// Prunes stale consumed-set entries.
fn verify_and_consume(
    &self,
    otp: &str,
    unix_now: u64,
) -> Result<(), HlError>;
```

Steps (per Q4 above):

1. `self.totp.check_current(otp, unix_now)` — returns `bool`.
2. If false: `Err(HlError::InvalidOtp)`.
3. Determine `step = unix_now / self.totp.step` (use the current step; ±1 is totp-rs's
   internal skew; the consumed key uses the nominal current step to bound the set).
4. key = `format!("{}/{}", step, otp)`.
5. Lock `consumed`. Prune entries with `step < now_step - 2`. Check if key present.
6. If present: `Err(HlError::InvalidOtp)`.
7. Insert key. Return `Ok(())`.

---

## 3. `HomelabServer` — new fields

```rust
#[derive(Clone)]
struct HomelabServer {
    cfg: Arc<Config>,
    runner: Arc<SystemSshRunner>,
    data_guard: Arc<tokio::sync::RwLock<()>>,
    /// Write-gate. None = OTP secret not configured → fail-closed (WriteLocked).
    otp: Option<Arc<OtpGate>>,
    /// hlctrl-compose scheduler for single-target MCP writes.
    scheduler: Arc<Scheduler>,
}
```

`scheduler` is constructed in `main()` with `SchedulerConfig { global_concurrency: 4, node_concurrency: 2 }` (the defaults; these could be env-var overridden in a follow-on).

---

## 4. `main()` wiring additions

Immediately after `HOMELAB_MCP_TOKEN` setup, add:

```rust
// OTP gate — fail-closed if secret unset.
let otp_secret = std::env::var("HOMELAB_MCP_OTP_SECRET").ok();
let write_idle_ttl: u64 = std::env::var("HOMELAB_MCP_WRITE_IDLE_TTL_SECS")
    .ok().and_then(|s| s.parse().ok()).unwrap_or(300);
let write_absolute_cap: u64 = std::env::var("HOMELAB_MCP_WRITE_ABSOLUTE_CAP_SECS")
    .ok().and_then(|s| s.parse().ok()).unwrap_or(1800);

let otp_gate: Option<Arc<OtpGate>> = match otp_secret {
    Some(ref secret) if !secret.trim().is_empty() => {
        match OtpGate::new(secret, write_idle_ttl, write_absolute_cap) {
            Ok(gate) => Some(Arc::new(gate)),
            Err(e) => {
                error!("HOMELAB_MCP_OTP_SECRET is invalid ({}); write tools are LOCKED", e);
                None  // fail-closed
            }
        }
    }
    _ => {
        error!(
            "HOMELAB_MCP_OTP_SECRET is not set — write tools are LOCKED. \
             Set this variable to enable homelab_compose."
        );
        None
    }
};

let scheduler = Arc::new(Scheduler::new(SchedulerConfig::default()));
```

Then `HomelabServer::new` takes both.

---

## 5. Per-operation policy table (hardcoded, not runtime configurable yet)

Per TOOLS.md §Configuration. Expressed as two match statements in the handler:

```rust
fn op_class(op: &ComposeOperation) -> OtpClass {
    match op {
        ComposeOperation::Down => OtpClass::Fresh,
        _ => OtpClass::Window,
    }
}

fn require_reason(op: &ComposeOperation) -> bool {
    matches!(op, ComposeOperation::Up | ComposeOperation::Down)
}
```

---

## 6. Cargo dependencies (new additions to `hlctrl-mcp/Cargo.toml`)

```toml
[dependencies]
hlctrl-compose = { path = "../hlctrl-compose" }
totp-rs = { version = "5", features = ["gen_secret", "otpauth"] }
```

`totp-rs` 5.x is the specified OTP crate. The `gen_secret` feature is not strictly
required (we verify, we don't generate) but `otpauth` enables URI parsing as a bonus.
Minimal feature set: just the default features are sufficient for
`TOTP::new(Algorithm::SHA1, 6, 1, 30, secret_bytes)` + `check_current(code, ts)`.

---

## 7. Data-guard interaction note

The `OtpGate` state (`consumed` set, `sessions` map) is **independent of `data_guard`**.

Lock-ordering hazard analysis:

- The compose tool acquires `data_guard.read()` briefly to load inventory and run
  `discovery::which`, then **releases** it before calling `scheduler.run`.

- The `OtpGate` mutexes (`consumed`, `sessions`) are `std::sync::Mutex` (sync, not
  async) and are held for microseconds only — hash table operations, no I/O.

- The `OtpGate` mutexes are **never held across an `.await` point**. The pattern:

  ```rust
  let result = gate.check_or_open(session_id, class, otp)?;  // lock acquired+released
  // .await points (SSH, scheduler) happen AFTER, not inside, OtpGate methods
  scheduler.run(...).await  // no OtpGate lock held here
  gate.record_write(session_id);  // lock acquired+released, sync, after .await
  ```

- `record_write` is called after `scheduler.run().await` — the OtpGate lock is
  acquired sync (no async required; it's a HashMap insert).

- No cycle is possible: `data_guard` (async RwLock) is never held when entering
  OtpGate; OtpGate mutexes are never held when entering `data_guard`.

The compose tool does NOT touch `data_root` for the compose operation itself (SSH-first:
DESIGN §3.1). It only touches `data_root` to load inventory (read-guard for a few ms)
and for the optional post-op changelog write (write-guard, after compose succeeds).

**Lock acquisition order for the full handler (time-ordered, no overlaps):**

```text
1. OtpGate::check_or_open  (sync Mutex, microseconds)  → released
2. data_guard.read()        (async RwLock, inventory load)  → released
3. scheduler.run().await    (no locks held, SSH I/O)
4. OtpGate::record_write   (sync Mutex, microseconds)  → released
5. data_guard.write()       (async RwLock, changelog_stage, if reason set)  → released
6. changelog_land().await   (no locks, Gitea HTTP)
```

---

## 8. Test plan

### Unit tests — `crates/hlctrl-mcp/src/otp.rs` (or `otp/tests.rs`)

All tests use `check_or_open_at(session, class, otp, now_instant, unix_now)` with an
injected timestamp (no wall-clock dependency).

| Test | What it asserts |
|---|---|
| `otp_fresh_opens_window` | Valid OTP on `fresh`-class op creates a session window |
| `otp_window_class_valid_opens_window` | Valid OTP on `window`-class op creates window |
| `window_ride_succeeds` | Empty OTP on `window`-class op succeeds when window is open |
| `window_ride_fails_when_closed` | Empty OTP → `WriteLocked` when no window exists |
| `window_idle_ttl_expiry` | Empty OTP → `WriteLocked` after `now > last_write + idle_ttl` |
| `window_absolute_cap_expiry` | Empty OTP → `WriteLocked` after `now > cap_deadline` |
| `fresh_requires_otp_with_open_window` | Empty OTP on `fresh`-class → `WriteLocked` even with open window |
| `invalid_otp_rejected` | Non-matching code → `InvalidOtp` |
| `replayed_otp_rejected` | Same code submitted twice → `InvalidOtp` on second call |
| `otp_disabled_returns_write_locked` | `OtpGate = None` in handler → `WriteLocked` |
| `reason_required_checked_before_otp` | `reason=None` on up/down → `ReasonRequired` without OTP state side-effects |
| `fresh_valid_refreshes_window_last_write` | Valid OTP on `fresh`-class updates `last_write` of existing window |
| `consumed_set_pruned` | After OTP consumed, old step entries removed; current step present |

**TOTP injection:** derive a known TOTP code from the test secret at a specific unix
timestamp using `totp.generate_current()` or `totp.generate(unix_ts)`. Store the secret
as a test constant in base32.

### Integration tests (flag for separate test harness)

- `homelab_compose_up_integration`: requires SSH to a real node; calls `Scheduler::run`
  with a real `SystemSshRunner`. Not unit-testable. Tag with `#[ignore]`.
- Changelog auto-write: requires Gitea config. Tag `#[ignore]`.

### What does NOT need integration tests

- OTP gate logic (fully unit-testable via the `_at` injection interface)
- Session window state machine (unit-testable)
- Target resolution (reuses existing `discovery::which` which has its own tests in `hlctrl-core`)
- Scheduler (already comprehensively tested in `hlctrl-compose/src/scheduler.rs` tests)

---

## 9. Chunking / wave proposal

Chunks are ordered by dependency. Parallelism where noted.

### Chunk A — Cargo deps + crate setup (Haiku tier)

**Deps:** (none)
**Work:**

- Add `hlctrl-compose` and `totp-rs` to `crates/hlctrl-mcp/Cargo.toml`
- Add `mod otp;` stub to `main.rs`
- Verify workspace compiles

**Model:** Haiku (mechanical edits)

---

### Chunk B — `OtpGate` module + unit tests (Sonnet tier)

**Deps:** A
**Work:**

- `crates/hlctrl-mcp/src/otp.rs`: `OtpGate`, `SessionWindow`, `OtpClass`
- Implement `new`, `check_or_open`, `check_or_open_at`, `record_write`,
  `verify_and_consume`
- Full unit test suite (all 13 cases in §8)

**Model:** Sonnet (bounded, spec is clear)
**Review:** Opus — security-sensitive code; replay prevention and window logic

---

### Chunk C — `homelab_compose` handler (Sonnet tier)

**Deps:** B
**Work:**

- `ComposeParams` / `ComposeOperation` structs in `main.rs` (or `compose.rs` module)
- `homelab_compose` `#[tool]` method on `HomelabServer`
- `op_class()` / `require_reason()` helpers
- Target resolution (reuse `discovery::which` pattern from existing handlers)
- `scheduler.run` call with empty `ProjectGraph` (single target)
- Response JSON construction including `window_expires_at`
- Background changelog spawn

**Model:** Sonnet
**Parallel with:** nothing (depends on B; A is prerequisite)

---

### Chunk D — `main.rs` wiring + config + fail-closed (Haiku tier)

**Deps:** B, C
**Work:**

- `HOMELAB_MCP_OTP_SECRET`, `HOMELAB_MCP_WRITE_IDLE_TTL_SECS`,
  `HOMELAB_MCP_WRITE_ABSOLUTE_CAP_SECS` env reads in `main()`
- `HomelabServer` new fields: `otp`, `scheduler`
- Fail-closed startup path + `error!` logging
- Module-level doc update (remove the `# v2 placeholders` section of the module doc comment in `main.rs`)

**Model:** Haiku (mostly mechanical wiring, pattern established)

---

### Chunk E — End-to-end review (Opus tier)

**Deps:** A, B, C, D
**Work:**

- Review: OTP gate security (consumed-set correctness, window boundary conditions)
- Review: lock-ordering hazard check (data_guard vs OtpGate mutexes)
- Review: error mapping completeness (all HlError variants surface correctly)
- Review: session ID extraction correctness from rmcp Extension<Parts>

**Model:** Opus (security + correctness review)

---

### Sequencing

```text
A → B → C → D → E
         ↑
    (opus review at B is a gate before C proceeds)
```

B is the highest-risk chunk and should be Opus-reviewed before C is written.
A and B can start immediately. C starts after B is reviewed.

---

## 10. Decisions requiring orchestrator / user confirmation before implementation

1. **`start` operation mapping:** TOOLS.md lists `start` as a `window`-class op but
   `ComposeCmd` does not have a `Start` variant — only `Restart`. Mapping `start` to
   `ComposeCmd::Restart` is the proposed approach (both restart stopped containers;
   `docker compose restart` is the standard lifecycle verb). Confirm or add a
   `ComposeCmd::Start` in hlctrl-compose.

2. **`pull`/`build` flags on `Up`:** TOOLS.md specifies `pull: bool, default true on up`
   and `build: bool, default false` as args. This design defers them for simplicity
   (always `ComposeCmd::Up` = `up -d`). Confirm that deferring is acceptable for v2, or
   add `pull`/`build` params now.

3. **Scheduler configuration via env vars:** the scheduler is constructed with
   `SchedulerConfig::default()` (global=4, node=2). These are appropriate for multi-target
   CLI usage; for single-target MCP calls they are irrelevant. No env vars are proposed.
   Confirm no per-instance tuning is needed.

4. **`hlctrl-compose` added to `hlctrl-mcp` Cargo deps:** currently absent. Confirm this is
   the intended approach (vs. re-exporting types through hlctrl-core). Given DESIGN.md §2
   architecture (both binaries depend on shared libs), adding hlctrl-compose to hlctrl-mcp
   is the obvious path.

5. **Changelog failure behavior:** the design fires the changelog write in a background task
   (spawned, not awaited) so a Gitea failure does not surface an error to the client after
   a successful compose op. Confirm this is the desired behavior vs. returning a warning in
   the response synchronously.

---

## 11. Spec citations

| Design decision | Source |
|---|---|
| Single-use TOTP + consumed-set | DESIGN.md §6.2 |
| Sliding window + absolute cap, per-session scope | DESIGN.md §6.3, TOOLS.md §Configuration |
| `down` = `fresh`, others = `window` | TOOLS.md §Configuration (auth_policy column) |
| `up` and `down` require reason | TOOLS.md §Configuration (require_reason column) |
| Reason → auto-changelog | TOOLS.md §homelab_compose (auto-changelog section) |
| Changelog failure non-fatal | TOOLS.md §homelab_compose ("does not fail the op") |
| Scheduler acquires deploy lock internally | hlctrl-compose/src/scheduler.rs::Scheduler::run |
| OTP disabled → WriteLocked (fail-closed) | DESIGN.md decision table §decisions item "Write credential" |
| Session ID via `mcp-session-id` header | rmcp-1.7.0/src/transport/streamable_http_server/tower.rs (`StreamableHttpService` doc comment) |
| `window_expires_at` in response | TOOLS.md §homelab_compose (Returns section) |
| Unambiguous target required for writes | TOOLS.md §Conventions (target resolution) |
