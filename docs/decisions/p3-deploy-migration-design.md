# P3 Deploy Migration Design: `hlctrl-deploy`

> Image pinning described below was removed per the owner's image policy (AGENTS.md, Image Tags).

**Status:** Historical decision record. This document was the pre-implementation design
gate for absorbing the legacy `homelab-deployer` (~57k LOC, sync) into the async workspace
crate `crates/hlctrl-deploy` (lib + bin). **The work it describes is complete** — the
`StorageManager` trait (ZFS/btrfs/directory backends), the 14-step async `deploy_inner`
pipeline, per-node concurrency via `node_deployment.rs`, and the `hlctrl-core::lock`
lock-unification it specifies all exist in the tree as designed. It is kept for the design
rationale still worth citing (e.g. the per-node concurrency default of 1, justified by
ZFS/btrfs snapshot operations being node-global — see §6.2), not as a contract for future
work. The `staging/` vendored copies referenced throughout have since been removed; paths
like `staging/homelab-deployer/...` are historical records of where source files were
ported from.

---

## 1. Executive Summary

P3 absorbs `staging/homelab-deployer` (~57 k LOC, sync Rust) into a new workspace crate `crates/hlctrl-deploy` (lib + binary `hlctrl-deploy`). The crate takes a **tokio-async** architecture throughout: every blocking sync call (`std::thread::sleep`, `std::process::Command`, `reqwest::blocking`) is replaced with its async equivalent. The 14-step `Deployer::deploy_inner` pipeline (`deployment.rs::deploy_inner`) is converted to an `async fn` but remains internally sequential per project — only the outer node loop gains parallelism.

Multi-project parallelism is introduced by routing `NodeDeployer::deploy_all` through `hlctrl-compose`'s existing two-level-concurrency scheduler (`crates/hlctrl-compose/src/scheduler.rs`) rather than its current plain `for` loop (`node_deployment.rs::deploy_all`). Each project becomes a scheduler task; global and per-node concurrency caps apply. The 14 inner steps stay ordered within a task.

The remote deploy lock is **upgraded** from `hlctrl-core::lock`'s colocated scheme (`<docker_root>/<svc>/.deploy-lock`) to the deployer's canonical scheme (`<docker_root>/.deployer/locks/<project>.lock`), along with structured `LockMeta` JSON, a TTL watchdog, and Gitea-validated `clear-lock` resolution. The P2 integration tests in `crates/hlctrl-cli/tests/integration/lock.rs` must be updated to use the new path formula.

Infra reuse verdict: SSH command execution reuses `hlctrl-core::SshRunner`; the file-push layer (rsync, `write_remote_file`, `prepare_directory`) is ported into `hlctrl-deploy` as a thin `SshPush` module wrapping `&Arc<dyn SshRunner>`. Docker pull/up reuses `hlctrl-compose::dispatch::run_compose_streaming`; inspection/digest/rollback is ported into `hlctrl-deploy::docker_ops`. Gitea deploy-ops and git utilities are ported into `hlctrl-deploy` (orthogonal to core's PR-lifecycle gitea). Deploy-specific subsystems (healthcheck, storage, env_merger, validation, report, progress, output) port wholesale with mechanical sync→async conversion.

The deployer integration test harness is rewritten from `docker exec deployer-container homelab-deploy …` to directly invoking the `hlctrl-deploy` binary via `CARGO_BIN_EXE_hlctrl_deploy`, mirroring the existing `hlctrl-cli` harness. Storage tests require a VM image with two extra disks (ZFS on vdb, btrfs on vdc); a new packer variant extends the current single-disk image. The `docker/deploy/` image packages the statically-linked `hlctrl-deploy` binary on Alpine, mirroring the legacy `homelab-deployer/Dockerfile`.

Config/inventory convergence (`node.json`, `deploy.json`, `global.json`, `RunConfig`) is **deferred to P5**. P3 preserves the deployer's config model as-is, ported into `hlctrl-deploy::config`. The only cross-crate config seam in P3 is that `docker_root` (from the project's `path` field) flows to the lock path formula.

---

## 2. Target `hlctrl-deploy` Crate Layout

### 2.1 Directory tree

```text
crates/hlctrl-deploy/
├── Cargo.toml
├── src/
│   ├── lib.rs               # pub mod declarations; re-exports for hlctrl-mcp reuse
│   ├── error.rs             # DeployError (thiserror), From<HlError>, From<SshError>
│   ├── config.rs            # NodeConfig, ProjectConfig, GlobalConfig (from deployer's config.rs)
│   ├── run_config.rs        # RunConfig, DeployTarget (Clone, async-safe; GiteaClient stays Arc<dyn>)
│   │
│   ├── lock.rs              # REPLACED: re-exports hlctrl_core::lock::{acquire,LockGuard,LockMeta,…}
│   │                        # + deploy_lock_path() path formula (the canonical scheme)
│   │
│   ├── ssh_push.rs          # SshPush wrapper: rsync, write_remote_file, prepare_directory,
│   │                        #   apply_ownership, apply_permissions, run_remote_raw
│   │
│   ├── docker_ops.rs        # Container/image inspection, health, digests, deploy_with_digests
│   │                        # (wraps Arc<dyn SshRunner>; pull/up delegated to hlctrl-compose)
│   │
│   ├── gitea_deploy.rs      # DeployGiteaClient trait + HttpDeployGiteaClient:
│   │                        #   get_statuses, set_status, set_aggregate_status,
│   │                        #   find_last_successful_sha, actions_run_status
│   │
│   ├── git_ops.rs           # validate_sha, tree_changed, get_current_sha, get_parent_sha,
│   │                        #   get_changed_files, checkout_path, WorkingTreeGuard
│   │                        # (tokio::process::Command; no hlctrl-core::git overlap)
│   │
│   ├── healthcheck/
│   │   ├── mod.rs           # Healthcheck trait (async_trait), HealthcheckResult, factory
│   │   ├── docker_hc.rs
│   │   ├── sidecar_hc.rs    # SidecarHealthcheckRunner; SidecarGuard — see §5
│   │   ├── command_host_hc.rs
│   │   └── command_container_hc.rs
│   │
│   ├── storage/
│   │   ├── mod.rs           # StorageManager trait (async_trait), factory
│   │   ├── zfs.rs
│   │   ├── btrfs.rs
│   │   └── directory.rs
│   │
│   ├── env_merger.rs        # global/node/project .env merging, PROJECT_BASE_PATH injection
│   ├── validation.rs        # local `docker compose config` validation
│   ├── report.rs            # DeployReport, HealthcheckReport, JSON+HTML emit
│   ├── progress.rs          # HeartbeatGuard (ported; tokio::time::interval instead of thread)
│   ├── output.rs            # log_step/log_info/log_warn/log_error/log_success (kept; see §6)
│   │
│   ├── deployment.rs        # Deployer (per-project async pipeline, 14 steps)
│   ├── node_deployment.rs   # NodeDeployer (multi-project, drives scheduler)
│   └── util.rs              # misc (validate_identifier, etc.)
│
└── src/bin/
    └── hlctrl_deploy.rs      # thin: clap parse → hlctrl_deploy::cli::run()
```

`lib.rs` contains the public API surface consumed by `hlctrl-mcp` in P4: primarily `NodeDeployer::deploy_all` and `Deployer::deploy`, plus `RunConfig`, `DeployTarget`, config types, and the `DeployError` type.

### 2.2 Module ownership

| Module | Owns | Source |
|---|---|---|
| `lock.rs` | re-exports + path formula | Upgraded `hlctrl-core::lock` |
| `ssh_push.rs` | rsync, write_remote_file, prepare_dir | Port from `staging/.../ssh.rs` |
| `docker_ops.rs` | inspect, health, digests, rollback-override | Port from `staging/.../docker.rs` |
| `gitea_deploy.rs` | 5 deploy Gitea ops + trait | Port from `staging/.../gitea.rs` |
| `git_ops.rs` | 6 git fns + WorkingTreeGuard | Port from `staging/.../git.rs` |
| `healthcheck/` | 4 impl + trait + factory | Port from `staging/.../healthcheck/` |
| `storage/` | ZFS, btrfs, dir + trait | Port from `staging/.../storage/` |
| `deployment.rs` | 14-step async pipeline | Port+async from `staging/.../deployment.rs` |
| `node_deployment.rs` | NodeDeployer, scheduler integration | Port+async from `staging/.../node_deployment.rs` |

### 2.3 Dependency graph

```text
hlctrl-core  ◄──────────────────  hlctrl-compose
     ▲                                  ▲
     │                                  │
     └──────────────── hlctrl-deploy ────┘
                            ▲
                            │
              hlctrl-mcp (P4), hlctrl-cli (optional future)
```

`hlctrl-deploy` depends on:

- `hlctrl-core` (SshRunner, SshOpts, SshOutput, SshLine, HlError, SshError, `lock::acquire`)
- `hlctrl-compose` (dispatch::run_compose_streaming, scheduler::Scheduler, scheduler::SchedulerConfig, event::RunEvent, model::ComposeCmd/ComposeTarget)
- `tokio` (full), `serde`/`serde_json`, `reqwest` (async), `chrono`, `shlex`, `async-trait`, `thiserror`, `clap` (for the bin)

`hlctrl-deploy` does NOT depend on `hlctrl-tui` or `hlctrl-cli`.

### 2.4 Lib/bin split

The `lib` crate (`hlctrl_deploy`) exposes everything except `clap` parsing. The binary `src/bin/hlctrl_deploy.rs` is thin: parse args, build `RunConfig`, call `hlctrl_deploy::cli::run()` where `cli` is a non-public module of the lib. This allows `hlctrl-mcp` (P4) to call `NodeDeployer::deploy_all` in-process with no subprocess overhead.

---

## 3. Lock Unification and Rework Options

### 3.1 Canonical scheme (settled)

The deployer's lock is canonical. Path formula (`deployment.rs::deploy_lock_paths`):

```text
<docker_root>/.deployer/locks/<project>.lock
```

where `docker_root = parent(deploy_path)`. Lock directory created by `sudo mkdir -p <locks_dir> && sudo mkdir <lock_path>` (atomic mutex). `meta.json` written inside the lock. TTL watchdog: `(sleep TTL; sudo rm -f meta.json; sudo rmdir lock_path) </dev/null >/dev/null 2>&1 &`.

### 3.1a Issue #5 coverage — `hlctrl` already acquires the lock (P2)

**Important context the rest of this section depends on:** the homelab-ctrl half of issue #5
("acquire/respect the colocated shared mutex for every compose op homelab-ctrl runs") is
**already wired** by P2. `crates/hlctrl-compose/src/scheduler.rs` imports
`hlctrl_core::lock::acquire`, and the scheduler's Phase 4 (`scheduler.rs::Scheduler::run`) acquires a
per-service lock around every compose op, failing the op with `Completed(fail)` on
`Locked`/error and releasing on guard drop. What is **not** yet done, and what Wave 1 must
finish:

1. The scheduler computes the lock path with the **old colocated scheme**
   (`<parent-dir-of-compose-file>/.deploy-lock`, `scheduler.rs::Scheduler::run`) — the scheme proven
   non-viable (dataset creation stomps it). It must move to the canonical
   `deploy_lock_path()` formula.
2. The scheduler writes **no metadata** — it must write a `LockMeta` with
   `holder_tool = "homelab-ctrl"` (host + pid + acquired_at) so a deployer/CLI op that hits
   the lock can report "held by homelab-ctrl since T" rather than an opaque conflict.
3. Orphan **reporting** on the read side (interpret a held lock's `meta.json`) — the CLI
   surface for this can land here or in P4 alongside the MCP write-gate; flagged in §7.

**Consequence:** Wave 1's scope and file list (§10) MUST include
`crates/hlctrl-compose/src/scheduler.rs` — not just `hlctrl-core::lock`, `ssh.rs`, and the P2
lock tests. Upgrading the core lock without updating the scheduler's path computation would
leave `hlctrl` acquiring at a stale path that no longer matches the deployer's, silently
breaking the cross-tool mutex that is the entire point of issue #5.

### 3.2 What changes in `hlctrl-core::lock`

Current state (`crates/hlctrl-core/src/lock.rs`):

- Path formula: `<docker_root>/<svc>/.deploy-lock` (colocated — **wrong**)
- No `LockMeta` / `meta.json`
- Plain `mkdir` (no `sudo mkdir -p` for parent, no `chown`)
- Watchdog: `(sleep 3600; rmdir …)` — no `rm -f meta.json` first
- No `clear-lock` logic

Required changes:

1. **`lock_path()` → `deploy_lock_path()`**: Change formula to `<docker_root>/.deployer/locks/<project>.lock`. The function signature changes to `fn deploy_lock_path(docker_root: &str, project: &str) -> (String, String)` returning `(locks_dir, lock_path)` (matching `deployment.rs::deploy_lock_paths`).

2. **Add `LockMeta` type**: Port `DeployLockMetadata` + `CiLockInfo` from `deployment.rs` as `pub struct LockMeta` / `pub struct CiLockInfo` into `hlctrl-core::lock`. Both tools reference this type.

3. **Upgrade `acquire()`**:
   - `sudo mkdir -p <locks_dir> && sudo mkdir <lock_path> && sudo chown "$(id -un):$(id -gn)" <lock_path>`
   - Write `meta.json` via `write_remote_file` equivalent (stdin-piped `install`) — see §4 on the stdin gap
   - Watchdog adds `sudo rm -f meta.json` before `sudo rmdir`
   - Error classification: distinguish "EEXIST = held" from "permission/infra failure"

4. **Upgrade `LockGuard::release()`**: Remove meta.json first (`sudo rm -f …/meta.json; sudo rmdir …`)

5. **Add `clear_lock()` free function**: Port `clear_remote_lock` + `lock_is_orphaned` from `cli.rs`. Takes `&dyn SshRunner`, `&str lock_path`, `bool force`, `Option<&dyn DeployGiteaClient>`. `DeployGiteaClient` is defined in `hlctrl-deploy::gitea_deploy` — to avoid a circular dep, factor the `actions_run_status` check into a closure/callback or a minimal trait in `hlctrl-core::lock` (e.g., `pub trait LockValidator { fn run_is_active(&self, owner: &str, repo: &str, run_number: u64) -> bool; }`).

6. **`meta.json` write capability**: See §4 — the stdin/file-write gap in `SshRunner` is the blocking sub-problem.

### 3.3 P2 lock test reconciliation

`crates/hlctrl-cli/tests/integration/lock.rs` currently tests:

- `lock_path(TEST_DOCKER_ROOT, "svc")` → `<docker_root>/svc/.deploy-lock` (wrong path)
- `acquire()` uses plain `mkdir` (no sudo, no parent creation)
- Tests call `ssh(vm, "mkdir -p {TEST_DOCKER_ROOT}/locktest-N")` to create the parent

**Required changes to these tests:**

- `test_lock_path_contract`: Update expected path from `<root>/svc/.deploy-lock` to `<root>/.deployer/locks/svc.lock`
- All VM tests: remove the manual `mkdir -p` setup (new acquire creates parent with `sudo mkdir -p`)
- All VM tests: update cleanup — need to remove meta.json before rmdir, or use `rm -rf <lock_path>` instead
- `test_acquire_then_release`: after release, verify `<lock_path>` AND `<lock_path>/meta.json` are gone
- Consider adding a `test_lock_meta_written` test verifying `meta.json` contents on acquire

These are **medium-effort** changes: the test logic is sound; only the path formula and setup/teardown need updating.

### 3.4 Rework options

**Option A — Minimal port: keep `LockMeta` in `hlctrl-deploy` only.**
`hlctrl-core::lock` gets the path formula change and the sudo acquire/release upgrade, but `LockMeta` stays in `hlctrl-deploy`. `hlctrl-core::lock::acquire` does not write meta.json — the caller (`deployment.rs`) writes it via `SshPush::write_remote_file` after acquire returns.

- Pro: No stdin-write capability required in core. No circular-dep problem for `clear_lock`.
- Con: `LockMeta` is not shared — `hlctrl` CLI and `hlctrl-mcp` cannot read/parse stranded locks without depending on `hlctrl-deploy`.
- **Recommendation: Reject.** Stranded-lock introspection from `hlctrl` is a real use case (issue #5).

**Option B — `LockMeta` in `hlctrl-core`, meta-write in `hlctrl-deploy`. (Recommended)**
`hlctrl-core::lock` defines `LockMeta` + `CiLockInfo` as pub types and provides `deploy_lock_path()`. `acquire()` returns a `(LockGuard, locks_dir)` pair; the caller (`Deployer::deploy_inner`) writes `meta.json` via `SshPush::write_remote_file` as a best-effort step immediately after acquire. `clear_lock()` lives in `hlctrl-deploy::lock` (re-exported from the module), not in core, so `DeployGiteaClient` dependency is local.

- Pro: `LockMeta` shared across crates. No stdin gap in core. No circular dep. `hlctrl` can `use hlctrl_core::lock::LockMeta` to print lock state.
- Con: meta-write is a separate SSH round-trip after acquire (lock is valid without it; watchdog uses rmdir not meta.json).
- **Recommendation: Adopt.** This is the clearest boundary.

**Option C — Fused acquire+meta in one SSH round-trip (issue #5 goal).**
Single SSH command: `sudo mkdir -p {parent} && sudo mkdir {lock} && sudo chown … && printf '%s' {json} | sudo install -m 644 /dev/stdin {lock}/meta.json`. Requires the JSON to be shell-safe or base64-encoded inline. Eliminates the acquire-then-write race window (lock held without meta between two SSH calls).

- Pro: Atomic from the remote's perspective. Reduces round-trips.
- Con: Requires embedding JSON in a shell command (nontrivial quoting). Complicates `hlctrl-core::lock::acquire`'s signature (must take `LockMeta`). Couples core to `chrono`/`serde_json` for the meta.
- **Recommendation: Defer to a follow-up PR after P3 stabilizes.** The two-round-trip window (acquire → write meta) is harmless in practice: the lock directory is the mutex; meta absence only degrades `clear-lock` to `--force`-only mode.

**Option D — Configurable locks directory.**
Add a `locks_dir: Option<String>` field to `RunConfig` (default: `<docker_root>/.deployer/locks`). Allows non-root deployments where `sudo` is unavailable to place locks elsewhere.

- Pro: Flexibility for restricted environments.
- Con: Adds a config surface that could diverge between tools (tool A uses default, tool B overrides → they don't see each other's locks). Path contract must be documented.
- **Recommendation: Add as a `HLCTRL_DEPLOY_LOCKS_DIR` env override with the canonical default, documented in the deploy-lock doc (since folded into the `hlctrl-core::lock` module docs). Do not add to `RunConfig` in P3** — keep the contract simple.

### 3.5 `.deploy-lock` vs `.deploy.lock` naming

The deployer creates `<project>.lock` (with a dot, e.g., `myapp.lock`). The old colocated scheme used `.deploy-lock` (no project in name). After P3 the canonical form is `<project>.lock` under `<docker_root>/.deployer/locks/`. The old `hlctrl-core::lock_path()` function referencing `.deploy-lock` is removed entirely.

---

## 4. Infra Reuse vs Port — Mechanics

### 4.1 SSH push layer

**Decision: Port into `hlctrl-deploy::ssh_push.rs`; do NOT extend `hlctrl-core::SshRunner`.**

Rationale: `SshRunner` is a thin command-execution trait. The push operations (rsync, atomic file write via stdin, ownership, prepare_dir) are deploy-specific. Adding them to core would bloat the trait and couple core to rsync semantics. The push module wraps `Arc<dyn SshRunner>` for command execution and spawns `tokio::process::Command` for rsync (which is a local process, not routed through SshRunner).

**The stdin/file-write gap**: `hlctrl-core::SshRunner::run_remote` takes a command string; it does not support piping stdin content to a remote process. The deployer's `write_remote_file` (`ssh.rs::write_remote_file`) uses `install -m <mode> /dev/stdin <path>` with stdin fed from the local process. Options:

- **Option A (Recommended)**: Add `run_remote_with_stdin(host, user, cmd, stdin_bytes: &[u8])` to `SshRunner` trait with a default no-stdin implementation that returns Err. `SystemSshRunner` overrides it by writing to the process's stdin pipe. `MockSshRunner` captures stdin for assertions. This is the cleanest seam — the trait expresses the capability.
- Option B: `ssh_push.rs` spawns its own `ssh` subprocess with stdin piped, bypassing `SshRunner`. Simpler initially but untestable via mock.
- **Recommendation**: Option A. Add `run_remote_with_stdin` to the `SshRunner` trait in `hlctrl-core`. The signature: `async fn run_remote_with_stdin(&self, host: &str, user: &str, command: &str, stdin: &[u8]) -> Result<SshOutput, SshError>`. Default impl returns `Err(SshError::Command { message: "stdin not supported".into(), … })` so existing impls don't break. `SystemSshRunner` provides the real impl (spawn ssh, write stdin, wait).

**`SshPush` module shape (sketch):**

```rust
pub struct SshPush {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    port: Option<u16>,
    identity_file: Option<PathBuf>,
    // ssh ControlMaster opts forwarded to rsync -e
}

impl SshPush {
    pub async fn rsync(&self, src: &Path, dst: &Path, opts: RsyncOpts) -> Result<(), DeployError>;
    pub async fn write_remote_file(&self, content: &[u8], remote_path: &str, mode: u32) -> Result<(), DeployError>;
    pub async fn prepare_directory(&self, path: &str, owner: &str, group: &str) -> Result<(), DeployError>;
    pub async fn apply_ownership(&self, path: &str, owner: &str, group: &str, recursive: bool) -> Result<(), DeployError>;
}
```

`rsync()` spawns `tokio::process::Command::new("rsync")` locally — it's a local process that connects to remote via SSH; it does not go through `SshRunner`. The `--rsync-path=sudo rsync`, `--chown`, `--chmod`, ControlMaster args are forwarded via `-e "ssh …"` (matching `ssh.rs::rsync`). The `write_remote_file` method uses `run_remote_with_stdin` on the underlying runner.

### 4.2 Docker ops

`hlctrl-compose::dispatch::run_compose_streaming` owns pull and up. `hlctrl-deploy::docker_ops` owns everything else:

```rust
pub struct DockerOps {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    compose_dir: String,
}

impl DockerOps {
    pub async fn get_container_health_infos(&self) -> Vec<ContainerHealthInfo>;
    pub async fn get_image_digests(&self, services: &[String]) -> Vec<ImageDigest>;
    pub async fn deploy_with_digests(&self, digests: &[ImageDigest], services: &[String]) -> Result<(), DeployError>;
    // get_container_states, get_image_states — used by status/list subcommands
}
```

`get_container_health_infos` (`docker.rs::get_container_health_infos`) uses chunked `docker inspect` (chunk size 20, per `docker.rs::INSPECT_CHUNK_SIZE`) — preserve this ARG_MAX guard.

`deploy_with_digests` (`docker.rs::deploy_with_digests`) writes a `docker-compose.override.yml` with pinned image hashes via `SshPush::write_remote_file`, then calls `run_compose_streaming(ComposeCmd::Up)`. It does NOT call `run_compose_streaming` directly because it needs to inject `SshPush`; design: `deploy_with_digests` takes a `&SshPush` parameter and calls the streaming dispatch function from `hlctrl-compose` directly.

### 4.3 Gitea deploy ops

Port `staging/homelab-deployer/src/gitea.rs` to `hlctrl-deploy::gitea_deploy.rs`. Key types:

```rust
#[async_trait]
pub trait DeployGiteaClient: Send + Sync {
    async fn get_statuses(&self, sha: &str) -> Result<HashMap<String, CommitStatus>, DeployError>;
    async fn set_status(&self, sha: &str, context: &str, state: StatusState, desc: &str) -> Result<(), DeployError>;
    async fn set_aggregate_status(&self, sha: &str, state: StatusState) -> Result<(), DeployError>;
    async fn find_last_successful_sha(&self, context: &str) -> Result<Option<String>, DeployError>;
    async fn actions_run_status(&self, owner: &str, repo: &str, run_number: u64) -> Result<Option<ActionsRunStatus>, DeployError>;
}
```

`reqwest::Client` replaces `reqwest::blocking::Client`. `GiteaConfig` ports unchanged. `RunConfig::gitea_client` becomes `Option<Arc<dyn DeployGiteaClient>>`. This is orthogonal to `hlctrl-core::gitea::GiteaOps` (PR lifecycle) — no merger.

### 4.4 Git ops

Port `staging/homelab-deployer/src/git.rs` to `hlctrl-deploy::git_ops.rs`. All 6 functions use `tokio::process::Command` instead of `std::process::Command`. `WorkingTreeGuard` (RAII `git checkout` restore for git-based rollback, `deployment.rs::WorkingTreeGuard`) moves here. No overlap with `hlctrl-core::git` (which handles SSH-side git; these are local operations on the deploy repo).

---

## 5. Deploy Subsystems — Port Plans

### 5.1 Healthcheck async port

`Healthcheck` trait gains `#[async_trait]`:

```rust
#[async_trait]
pub trait Healthcheck: Send + Sync {
    async fn check(&self) -> Result<HealthcheckResult, DeployError>;
}
```

`std::thread::sleep(polling_interval)` → `tokio::time::sleep(polling_interval).await`.

All four implementations are mechanical conversions: replace `SshClient::run_remote` with `SshRunner::run_remote`, replace blocking sleep with async sleep.

**SidecarGuard::Drop fix**: `SidecarGuard` (`sidecar_hc.rs::SidecarGuard`) runs `docker rm -f <container>` in `Drop`. This is synchronous SSH — cannot be `async fn drop`. Options:

- **Option A (Recommended)**: Convert `SidecarGuard` to an explicit `async fn cleanup(&self)` method. `SidecarHealthcheckRunner::check()` wraps the sidecar lifecycle in a `scopeguard`-style pattern using `tokio::spawn` + `oneshot` channel, or better: explicit `let guard = SidecarGuard::new(…); let result = run_check(&guard).await; guard.cleanup().await; result`. The `Drop` implementation is removed.
- Option B: Keep `Drop`, use `tokio::task::spawn_blocking` inside Drop to run a sync SSH call. Requires the blocking SSH client to remain available, which conflicts with the async-only architecture.
- Option C: Keep `Drop`, use `Handle::try_current().spawn(async { … })` (same pattern as `hlctrl-core::lock::LockGuard::Drop`). Viable but leaves a non-deterministic cleanup window.
- **Recommendation: Option A.** The sidecar lifecycle is entirely contained in `SidecarHealthcheckRunner::check()` — there is no caller that drops without calling check first. Remove the Drop impl entirely; make cleanup explicit. This is the safest correctness choice for a container that must be cleaned up before the deploy result is reported.

Assessed difficulty: **moderate**. The RAII refactor requires tracing all call sites of `SidecarHealthcheckRunner` and ensuring cleanup fires on every code path (success, failure, panic via `tokio::select!` cancel-safety patterns).

### 5.2 Storage async port

`StorageManager` trait gains `#[async_trait]`. All methods become `async fn`. All `SshClient::run_remote` → `SshRunner::run_remote`. No `std::thread::sleep` in storage modules — purely command-driven. Factory `create_storage_manager` returns `Option<Box<dyn StorageManager + Send + Sync>>`.

ZFS (`zfs.rs`, 1275 LOC) and btrfs (`btrfs.rs`, 1688 LOC) are mechanical. The btrfs multi-step atomic rollback swap sequence (in-place rename dance) is fully expressed as sequential SSH commands — the async conversion is syntactic only.

`StorageManager` is `Send + Sync` under parallelism because each project instantiates its own manager over its own deploy path. No shared mutable state.

Assessed difficulty: **easy-to-moderate** (pure mechanical conversion, no logic changes).

### 5.3 env_merger, validation, report, progress, output

| Module | Change |
|---|---|
| `env_merger.rs` (788 LOC) | Pure local filesystem → no async needed (kept sync; wrapped in `spawn_blocking` at call site if needed, but merging local .env files is fast) |
| `validation.rs` (463 LOC) | `std::process::Command` → `tokio::process::Command` (local `docker compose config`) |
| `report.rs` (768 LOC) | Local filesystem writes → `tokio::fs` (or keep sync; reports are end-of-deploy) |
| `progress.rs` | `HeartbeatGuard` thread → `tokio::time::interval` in a spawned task; `JoinHandle<()>` replaces `thread::JoinHandle<()>` |
| `output.rs` | Keep as-is (direct `eprintln!`/`colored` calls; these are fast and safe from async context) |

---

## 6. Orchestration and Concurrency

### 6.1 Async `deploy_inner` pipeline

The 14-step pipeline becomes a single `async fn deploy_inner(&self, …) -> Result<DeployReport, DeployError>`. Steps remain sequential within a project (each step's result gates the next). The `&mut HealthcheckReport` threading is replaced by an owned `HealthcheckReport` built locally and returned in the `DeployReport`. `Arc<Mutex<_>>` is not needed because each project task owns its own deployer instance.

Lock acquire (step 0) becomes:

```rust
let (locks_dir, lock_path) = deploy_lock_path(&docker_root, &self.project);
let lock_meta = LockMeta::now(&self.node, &self.project, detect_ci_lock_info());
let _guard = hlctrl_core::lock::acquire(Arc::clone(&self.runner), &self.host, &self.user, &lock_path).await?;
self.ssh_push.write_remote_file(lock_meta_json.as_bytes(), &meta_path, 0o644).await
    .unwrap_or_else(|e| log_warn(…)); // best-effort
```

### 6.2 Node/project parallelism via the scheduler

`NodeDeployer::deploy_all` builds a `Vec<ComposeTarget>` where each element's `compose_path` is the project's `docker-compose.yml` path on the remote node. The scheduler is then invoked — but with a critical difference from the `hlctrl compose` use case: **deploy is not just compose up**. Each deploy task is the full 14-step pipeline, not a single `run_compose_streaming` call.

**Design decision**: `hlctrl-compose::Scheduler` is too tightly coupled to `run_compose_streaming` — it calls that function directly (`scheduler.rs::Scheduler::run`). For deploy, each task must invoke `deploy_inner` (14 steps).

**Recommended approach**: Extract the scheduler's concurrency skeleton (global + node semaphores, dep-graph gating, `watch` channels, `RunEvent` emission) into a reusable `ConcurrencyEngine` or accept a `Fn(ComposeTarget) -> impl Future` callback parameter. Two concrete options:

- **Option A (Recommended): Duplicate/specialize the scheduler for deploy.** `hlctrl-deploy::node_deployment` implements its own scheduler loop — same global+node semaphore pattern, same dep-graph gating — but calls `Deployer::deploy_inner` instead of `run_compose_streaming`. ~150 LOC of scheduler skeleton. No changes to `hlctrl-compose`. After P3 stabilizes, refactor the common skeleton into `hlctrl-compose::engine` (P5 cleanup).
- Option B: Parameterize `hlctrl-compose::Scheduler` with a `dispatch: Fn(ComposeTarget, tx: Sender<RunEvent>) -> BoxFuture`. More elegant but changes a stable crate mid-P3, adding risk.

**Parallelism model:**

| Scope | Concurrency | Notes |
|---|---|---|
| Cross-node | global semaphore (default 4) | Same as compose scheduler |
| Per-node | node semaphore (default 1 for deploy) | Default 1: ZFS/btrfs snapshot operations conflict on same node |
| Within project | Sequential (14 steps) | Lock held throughout; rollback requires sequential ordering |

Per-node concurrency for deploy defaults to **1** (conservative) because: (a) snapshot operations on ZFS/btrfs are node-global (a dataset rollback on one project can conflict with a snapshot of another), (b) the deployer's current behavior is sequential. This can be increased by operator config. The `SchedulerConfig` equivalent for deploy lives in `RunConfig::node_concurrency: Option<usize>` (default 1).

**Priority groups** (`node_deployment.rs::group_by_priority`): Priority-grouped sequential execution is preserved at the group level. Within a priority group, projects run in parallel (up to node_concurrency). Across groups, higher-priority groups complete before lower ones start. This maps to the dependency-graph gating: all projects in group N block on all projects in group N-1.

### 6.3 Progress emission decision

**Decision: Keep `output::log_*` direct eprintln calls for P3. Do NOT convert to `RunEvent`.**

Rationale: The deployer's output model is fundamentally different from `hlctrl compose` — it produces structured deploy reports (JSON+HTML), not a streaming TUI. Converting the 14-step pipeline's per-step output to `RunEvent` would require either (a) defining new event variants for deploy phases, or (b) mapping deploy steps to compose events (which doesn't fit). The TUI was built for compose operations, not deploy pipelines. In P4, when `hlctrl-mcp` drives deploy in-process, the output can be captured via a channel if needed. For P3, direct output is correct and lower-risk.

`HeartbeatGuard` (progress ticker) is converted from `thread::spawn` to `tokio::spawn`, but still prints to stderr directly.

### 6.4 State ownership under parallelism

| State | Owner | Notes |
|---|---|---|
| `RunConfig` | Shared `Arc<RunConfig>` | Immutable after construction; Clone is removed |
| `SshPush` / `Arc<dyn SshRunner>` | Per-project `Deployer` | Each project constructs its own; no shared mutable state |
| `Arc<dyn DeployGiteaClient>` | Shared (in Arc, via RunConfig) | All async methods take &self; reqwest::Client is Send+Sync |
| `HealthcheckReport` | Per-project local | Built by value in deploy_inner, returned in DeployReport |
| Deploy reports | Written to disk by each project | Unique filename per project+timestamp; no coordination needed |

### 6.5 Rollback under parallelism

Both rollback paths are safe under parallelism because each project holds its own lock throughout deploy_inner (lock is not released until the pipeline exits). ZFS rollback operates on per-project datasets. Git rollback uses `WorkingTreeGuard` which acquires a file-based lock on the local working tree — under parallelism, only one project may perform git-based rollback at a time. **Add a `tokio::sync::Mutex` protecting git rollback** in `NodeDeployer` to serialize git-based rollback across concurrent projects on the same node. Storage-based rollback (`execute_rollback`) requires no additional locking — ZFS/btrfs snapshot operations are per-dataset.

---

## 7. CLI Surface

### 7.1 `hlctrl-deploy` subcommands (keep)

| Subcommand | Keep | Notes |
|---|---|---|
| `deploy project <node> <project>` | Yes | Core use case |
| `deploy node <node>` | Yes | Core use case |
| `validate <node> <project>` | Yes | Useful in CI |
| `clear-lock <node> <project>` | Yes | Operational necessity |
| `rollback <node> <project>` | Yes | Emergency path |
| `status <node>` | Yes | Ops convenience |
| `list-deployments <node>` | Yes | Ops convenience |
| `setup-ssh` | **Conditional keep** | Needed for CI SSH key provisioning; flag for possible removal — integration tests must verify or skip |
| `unlock-secrets` | **Keep** | git-crypt unlock in CI; no Rust equivalent |

### 7.2 What folds into `hlctrl`

Nothing folds into `hlctrl` in P3. The `hlctrl` binary targets operators managing running services; `hlctrl-deploy` targets CI/CD pipelines deploying them. Their config models diverge (P5 convergence). Post-P5, `hlctrl deploy` as a subcommand pointing at `hlctrl-deploy`'s lib is possible but out of scope.

### 7.3 Naming

Binary name: `hlctrl-deploy` (matching the crate name). The current `homelab-deploy` name is replaced everywhere. The Docker image entry point changes from `homelab-deploy` to `hlctrl-deploy`.

---

## 8. Tests Adoption

### 8.1 Rewrite of `common/deploy.rs`

Current: `docker exec deployer-test-{ns} homelab-deploy …` (`staging/.../tests/integration/common/deploy.rs::run_deploy_project_with_args`).

New (model on `crates/hlctrl-cli/tests/integration/cli.rs::hl_bin`):

```rust
fn hlctrl_deploy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hlctrl_deploy")
}

pub fn run_deploy_project(fixture_dir: &Path, vm: &VmNode, node: &str, project: &str) -> CmdOutput {
    run_deploy_project_with_args(fixture_dir, vm, node, project, &[])
}

pub fn run_deploy_project_with_args(…, extra_args: &[&str]) -> CmdOutput {
    let mut cmd = Command::new(hlctrl_deploy_bin());
    cmd.arg("deploy").arg("project").arg(node).arg(project)
       .arg("--base-dir").arg(fixture_dir)
       .arg("--host").arg(&vm.host)
       .arg("--port").arg(vm.port.to_string())
       .arg("--ssh-key").arg(&vm.ssh_key_path)
       .arg("--no-strict-host-check");
    cmd.args(extra_args);
    cmd.output().expect("failed to run hlctrl-deploy")
}
```

The `Cargo.toml` for `hlctrl-deploy` declares `[[bin]] name = "hlctrl-deploy"`. The test crate's `Cargo.toml` adds `hlctrl-deploy` as a dev-dependency with `path = "../../hlctrl-deploy"` so `CARGO_BIN_EXE_hlctrl_deploy` resolves. This matches the pattern in `crates/hlctrl-cli/tests/integration/cli.rs`.

No Docker daemon needed on the CI runner for the test harness. No deployer container to start/stop per test. Startup overhead eliminated.

### 8.2 Multi-disk VM image

The current hlctrl-cli VM base image (`base-ubuntu-docker-*.qcow2`) has a single root disk (Docker only). The deployer tests require:

- `vdb`: ZFS pool device (for `test_zfs_available`, ZFS lifecycle tests, 9 ZFS tests)
- `vdc`: btrfs device (for `test_btrfs_available`, btrfs tests, 8 btrfs tests)

**Plan:**

1. Create a new packer variant `tests/integration/packer/deploy-base.pkr.hcl` that extends the existing base image with:
   - `zfsutils-linux` (Ubuntu) or `zfs` (Alpine) package
   - `btrfs-progs` package
   - A new QEMU launch script variant that adds `-drive file=…vdb.qcow2,…` and `-drive file=…vdc.qcow2,…`
   - Cloud-init: disk initialization script that creates a raw ZFS pool on vdb and formats vdc as btrfs (deferred to test setup)
2. The VM launch script (`vm-test.sh`) gains `--storage-mode` flag: `deploy` creates two overlay disks (vdb/vdc), `compose` uses the existing single-disk profile.
3. Tests that do NOT need storage (`smoke`, `cli`, healthcheck types, `status_list_rollback`) run against the single-disk image. Tests that need storage (`zfs.rs`, `btrfs.rs`, `deployment.rs`, `multi_backend.rs`) require the two-disk image.
4. In CI: split into two test jobs — `integration-tests-base` (single-disk) and `integration-tests-storage` (two-disk). The two-disk job gate is the storage tests; it can be slower without blocking smoke/CLI feedback.

RAII fixtures `ZfsPool` / `BtrfsMount` / `DirBase` transfer directly from the deployer's `tests/integration/common/fixtures.rs` to `crates/hlctrl-deploy/tests/integration/common/fixtures.rs` (near-identical to the existing `hlctrl-cli` `ProjectDir` pattern).

### 8.3 Harness merge

| Source | Destination | Changes |
|---|---|---|
| `staging/.../tests/integration/common/vm.rs` | `crates/hlctrl-deploy/tests/integration/common/vm.rs` | Identical to hlctrl-cli's; merge or symlink |
| `staging/.../tests/integration/common/ssh.rs` | `crates/hlctrl-deploy/tests/integration/common/ssh.rs` | Identical |
| `staging/.../tests/integration/common/deploy.rs` | REWRITTEN | See §8.1 |
| `staging/.../tests/integration/common/fixtures.rs` | `…/common/fixtures.rs` | Port RAII fixture types |
| `staging/.../tests/integration/fixtures/` (17 dirs) | `crates/hlctrl-deploy/tests/integration/fixtures/` | Copy verbatim |
| VM scripts (`vm-test.sh`, `vm-build-base.sh`, etc.) | New `tests/integration/` dir with deploy variants | Extend for two-disk |

### 8.4 Test module mapping

| Module | Tests | VM needed | Storage needed | Status |
|---|---|---|---|---|
| `smoke.rs` | 4 | Yes | No | Keep; update for new binary |
| `cli.rs` | 7 | Yes | No | Keep; update invocation; flag `setup-ssh` test if subcommand removed |
| `deployment.rs` | 1 (big ZFS lifecycle) | Yes | ZFS only | Keep; critical path test |
| `lifecycle_tests.rs` | 3-4 | Yes | No | Keep |
| `multi_backend.rs` | 11 | Yes | ZFS+btrfs | Keep |
| `healthcheck_types.rs` | 5 | Yes | No | Keep |
| `zfs.rs` | 9 | Yes | ZFS | Keep |
| `btrfs.rs` | 8 | Yes | btrfs | Keep |
| `error_scenarios.rs` | 6 | Yes | No | Keep; review for removed subcommands |
| `status_list_rollback.rs` | 5 | Yes | No | Flag: `status`, `list-deployments`, `rollback` CLI wording may change |

### 8.5 Flagged tests of removed/changed behavior

- **`setup-ssh` test in `cli.rs`**: Flag for review. If `setup-ssh` is kept, update binary name. If removed, `#[ignore]` with a comment.
- **`status_list_rollback.rs`**: Output format will change (new binary name, possibly reformatted output). Tests asserting on stderr/stdout strings will need updating. Do not assume exact output format carries over.
- **`report-dir latest.json / latest.html`** (referenced in `deployment.rs` integration test): Verify report-dir semantics are preserved in `hlctrl-deploy`. Flag if the `--report-dir` flag or file naming changes.
- **Git rollback graceful-skip test**: The `execute_git_rollback` path that returns `DeployerError::RollbackNotConfigured` when Gitea env vars are absent — verify this error variant and its behavior is preserved after async migration.

---

## 9. `docker/deploy/` Image

### 9.1 Build context shape

```text
docker/deploy/
├── Dockerfile
└── (no source — binary copied from cargo output)
```

The image build context contains only the Dockerfile. The binary is copied in during `docker build` from the Cargo release output. This matches the `docker/mcp/` pattern in the workspace.

### 9.2 Dockerfile design

```dockerfile
FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev pkgconfig openssl-dev openssl-libs-static perl clang mold
ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"
WORKDIR /build
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release -p hlctrl-deploy && \
    cp target/release/hlctrl-deploy /usr/local/bin/hlctrl-deploy

FROM alpine:3.21
# Fix /var/run symlink (Gitea Actions act compatibility)
RUN rm -f /var/run && mkdir -p /var/run && chmod 755 /var/run
RUN apk add --no-cache openssh-client rsync git git-crypt curl ca-certificates docker-cli docker-cli-compose
RUN mkdir -p /root/.ssh && chmod 700 /root/.ssh
COPY --from=builder /usr/local/bin/hlctrl-deploy /usr/local/bin/hlctrl-deploy
WORKDIR /workspace
ARG HLCTRL_DEPLOY_GIT_SHA=unknown
ENV HLCTRL_DEPLOY_GIT_SHA=${HLCTRL_DEPLOY_GIT_SHA}
CMD ["hlctrl-deploy", "--help"]
```

Differences from `staging/homelab-deployer/Dockerfile`:

- Binary name: `hlctrl-deploy` (was `homelab-deploy`)
- Build source: full workspace COPY (workspace build), not single-crate COPY
- Cache mount ID: `hlctrl-deploy-target` (was `homelab-deployer-target`)
- Build arg: `HLCTRL_DEPLOY_GIT_SHA` (was `HOMELAB_DEPLOY_GIT_SHA`)
- No separate `build.rs` COPY step (build.rs stays in `crates/hlctrl-deploy/`)

The runtime Alpine layer is identical: same packages (`openssh-client rsync git git-crypt curl ca-certificates docker-cli docker-cli-compose`), same `/var/run` fix, same `/root/.ssh` dir.

---

## 10. Wave Decomposition

### Wave 0 — Scaffold (no logic)

**Scope**: Create `crates/hlctrl-deploy/` skeleton: `Cargo.toml`, `src/lib.rs` (empty pub mods), `src/bin/hlctrl_deploy.rs` (stubbed main). Add to workspace `members`. Verify `cargo build --workspace` compiles.
**Files**: `Cargo.toml` (workspace), `crates/hlctrl-deploy/Cargo.toml`, `crates/hlctrl-deploy/src/lib.rs`, `crates/hlctrl-deploy/src/bin/hlctrl_deploy.rs`
**Dependencies**: None
**Tests**: `cargo build --workspace` green
**Model**: Haiku
**Opus review**: No

### Wave 1 — Lock unification in `hlctrl-core` + scheduler rewire (completes issue #5 homelab-ctrl half)

**Scope**: Upgrade `hlctrl-core::lock` to the canonical scheme (`deploy_lock_path()`, `LockMeta`/`CiLockInfo` types, sudo acquire/release, meta-aware watchdog). Add `run_remote_with_stdin` to `SshRunner` trait (Option A from §4.1). **Rewire `hlctrl-compose::scheduler` (Phase 4, `scheduler.rs::Scheduler::run`) onto the new `deploy_lock_path()` formula and have it write `LockMeta { holder_tool: "homelab-ctrl", host, pid, acquired_at }` on acquire** (see §3.1a — this is what actually completes issue #5's "acquire/respect + write homelab-ctrl as holder" deliverable). Update `crates/hlctrl-cli/tests/integration/lock.rs` to the new path formula + add a meta-written assertion.
**Files**: `crates/hlctrl-core/src/lock.rs`, `crates/hlctrl-core/src/ssh.rs`, **`crates/hlctrl-compose/src/scheduler.rs`**, `crates/hlctrl-cli/tests/integration/lock.rs`
**Dependencies**: Wave 0
**Tests**: `cargo test -p hlctrl-core` (unit); `cargo test -p hlctrl-compose` (scheduler unit — lock-path computation); `cargo test -p hlctrl-cli --test integration lock -- --ignored` (VM); re-run the P2 scheduler VM tests (`--test integration scheduler`) to confirm the rewire didn't regress dep-gating
**Model**: Sonnet (impl), with the scheduler lock-path change paired
**Opus review**: Yes — lock correctness is the cross-crate, cross-repo contract (deployer ⇄ homelab-ctrl)

### Wave 2 — Port config, run_config, error, util

**Scope**: Port `config.rs`, `run_config.rs`, `error.rs`, `util.rs`, `output.rs` from staging into `hlctrl-deploy`. All are pure value types / sync fn; minimal async changes.
**Files**: `crates/hlctrl-deploy/src/{config,run_config,error,util,output}.rs`
**Dependencies**: Wave 0
**Tests**: `cargo test -p hlctrl-deploy` (unit tests for config parsing, error Display)
**Model**: Haiku
**Opus review**: No

### Wave 3 — Port infra: gitea_deploy, git_ops, env_merger, validation

**Scope**: Port `gitea.rs → gitea_deploy.rs` (async reqwest), `git.rs → git_ops.rs` (tokio::process), `env_merger.rs`, `validation.rs`. Write unit tests with mocks/tempfiles.
**Files**: `crates/hlctrl-deploy/src/{gitea_deploy,git_ops,env_merger,validation}.rs`
**Dependencies**: Wave 2
**Tests**: `cargo test -p hlctrl-deploy` (unit; wiremock for gitea; tempfile for env_merger)
**Model**: Sonnet
**Opus review**: No

### Wave 4 — Port ssh_push + docker_ops

**Scope**: `ssh_push.rs` (rsync + write_remote_file using new `run_remote_with_stdin`, prepare_directory, ownership). `docker_ops.rs` (container inspection, health, digests, deploy_with_digests). Both wrap `Arc<dyn SshRunner>`.
**Files**: `crates/hlctrl-deploy/src/{ssh_push,docker_ops}.rs`
**Dependencies**: Wave 1 (run_remote_with_stdin), Wave 2
**Tests**: `cargo test -p hlctrl-deploy` (unit; mock runner); VM smoke tests if available
**Model**: Sonnet
**Opus review**: No

### Wave 5 — Port healthcheck (incl. SidecarGuard fix) + storage

**Scope**: `healthcheck/` (async_trait, SidecarGuard → explicit cleanup). `storage/` (zfs, btrfs, directory, mod — mechanical async).
**Files**: `crates/hlctrl-deploy/src/healthcheck/{mod,docker_hc,sidecar_hc,command_host_hc,command_container_hc}.rs`, `crates/hlctrl-deploy/src/storage/{mod,zfs,btrfs,directory}.rs`
**Dependencies**: Wave 4
**Tests**: Unit tests; VM storage tests (requires two-disk image — see §8.2)
**Model**: Sonnet (healthcheck), Haiku (storage mechanical)
**Opus review**: Yes — SidecarGuard Drop fix requires careful review

### Wave 6 — Port report, progress; deploy_inner async pipeline

**Scope**: `report.rs`, `progress.rs` (tokio spawn). `deployment.rs` — full 14-step async pipeline with upgraded lock acquire, meta write, both rollback paths. Git rollback mutex.
**Files**: `crates/hlctrl-deploy/src/{report,progress,deployment}.rs`
**Dependencies**: Waves 1-5
**Tests**: `cargo test -p hlctrl-deploy` (unit with mock runner, mock storage, mock healthcheck); VM deployment lifecycle test
**Model**: Sonnet (report/progress), Opus (deployment.rs — 14-step async migration + rollback)
**Opus review**: Yes — most complex file in the migration

### Wave 7 — NodeDeployer + scheduler integration

**Scope**: `node_deployment.rs` — async NodeDeployer, own scheduler loop (Option A from §6.2), global+node semaphores, priority-group gating, Gitea aggregate status, shared-env git diff check, git-rollback mutex.
**Files**: `crates/hlctrl-deploy/src/node_deployment.rs`
**Dependencies**: Wave 6
**Tests**: Unit tests with mock deployers; VM multi-project test (lifecycle_tests, multi_backend subset)
**Model**: Opus — concurrency skeleton, dep gating, priority groups
**Opus review**: Yes

### Wave 8 — CLI wiring + bin

**Scope**: `cli.rs` (clap subcommands), `src/bin/hlctrl_deploy.rs`. All subcommands from §7.1. `clear-lock` implementation using upgraded `hlctrl-core::lock::clear_lock()`.
**Files**: `crates/hlctrl-deploy/src/cli.rs`, `crates/hlctrl-deploy/src/bin/hlctrl_deploy.rs`
**Dependencies**: Waves 2-7
**Tests**: `cargo test -p hlctrl-deploy` (unit CLI parsing); VM CLI tests (smoke, cli modules)
**Model**: Sonnet
**Opus review**: No

### Wave 9 — Integration test harness + VM image

**Scope**: Write `crates/hlctrl-deploy/tests/integration/` harness. Rewrite `common/deploy.rs` (§8.1). Port `common/{vm,ssh,fixtures}.rs`. Transfer 17 fixture dirs. Write new packer variant for two-disk VM image. Split CI jobs.
**Files**: `crates/hlctrl-deploy/tests/integration/common/*.rs`, fixture dirs, `tests/integration/packer/deploy-base.pkr.hcl`, CI yaml
**Dependencies**: Wave 8
**Tests**: All 61 integration tests (single-disk first, then two-disk)
**Model**: Sonnet (harness), Haiku (fixture transfer)
**Opus review**: No

### Wave 10 — Docker image + final review

**Scope**: `docker/deploy/Dockerfile`. Wire `make`/CI build. End-to-end image smoke test.
**Files**: `docker/deploy/Dockerfile`, CI yaml
**Dependencies**: Wave 9
**Tests**: `docker build` succeeds; `hlctrl-deploy --help` in container
**Model**: Haiku
**Opus review**: No

---

## 11. Checkpoint Boundaries

**Checkpoint 1 — Core lock upgraded (after Wave 1)**
Green = `cargo test -p hlctrl-core` passes; VM lock tests with new path pass; `cargo build --workspace` clean.
Review focus: lock path formula, meta.json schema, P2 test reconciliation.

**Checkpoint 2 — Infra layer compiles clean (after Wave 4)**
Green = `cargo build -p hlctrl-deploy` with all infra modules; unit tests for gitea_deploy, git_ops, ssh_push, docker_ops pass; mock runner tests pass.
Review focus: async trait signatures, SshRunner extension, reqwest client construction.

**Checkpoint 3 — Deploy pipeline functional (after Wave 6)**
Green = `cargo test -p hlctrl-deploy` unit suite passes; VM single-project deploy lifecycle test passes (ZFS backend).
Review focus: 14-step pipeline correctness, rollback paths, lock acquire+meta+release sequence.

**Checkpoint 4 — Parallel node deploy functional (after Wave 7)**
Green = multi-project deploy with node_concurrency=1 passes all existing multi_backend tests; node_concurrency=2 smoke passes without deadlock.
Review focus: semaphore ordering, priority-group gating, Gitea aggregate status, git-rollback mutex.

**Checkpoint 5 — Full test suite green (after Wave 9)**
Green = all 61 integration tests pass (single-disk and two-disk); `docker build docker/deploy/` succeeds; CI pipeline runs end-to-end.
Review focus: test harness completeness, fixture parity, removed-behavior flags.

---

## 12. Risk Register

| Rank | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| 1 | **Async migration correctness in `deploy_inner`** (14-step pipeline, rollback paths, error propagation under cancellation) | High | Critical | Opus review of `deployment.rs`; unit test every step with mock runner; VM lifecycle test before Wave 7 |
| 2 | **Lock reconciliation breaks P2 VM tests** (path formula change, sudo require-ments on test VM, meta.json cleanup) | High | High | Wave 1 dedicates a VM test run to lock tests before any deploy code changes; update lock tests in-wave |
| 3 | **Parallel deploy correctness** (semaphore deadlock, ZFS snapshot conflicts under concurrency, Gitea status races) | Medium | Critical | Default node_concurrency=1; Opus review Wave 7; FuturesUnordered pattern from compose scheduler; VM multi-backend test at concurrency=2 |
| 4 | **SidecarGuard async Drop** (cleanup fires on panic/cancel) | Medium | Medium | Explicit cleanup (Option A); cancel-safety review in Opus pass Wave 5; test with simulated healthcheck failure |
| 5 | **Multi-disk VM image** (new packer variant, btrfs kernel module availability, ZFS pool setup in CI) | Medium | Medium | Build deploy-base image early (Wave 9 pre-work); test locally before CI; fallback: run storage tests in a separate optional CI job |
| 6 | **`run_remote_with_stdin` in `SshRunner`** (SSH stdin piping, ControlMaster interaction, deadlock on large writes) | Medium | Medium | Test with large files (>65 KB); use `write_all` + `shutdown` pattern; mock captures bytes for unit tests |
| 7 | **ARG_MAX docker inspect chunking** (`docker_ops.rs::INSPECT_CHUNK_SIZE`, chunk size 20) | Low | Medium | Port the existing chunk logic directly; add unit test asserting chunking at boundary |
| 8 | **Git rollback race under parallelism** (two projects on same node both fail and attempt git checkout restore) | Low | High | Serialize git rollback via `tokio::sync::Mutex` in `NodeDeployer` (§6.5); document in code |
| 9 | **reqwest::blocking → async regression** (Gitea API response parsing, retry behavior, timeout handling) | Low | Medium | Port unit tests with wiremock; identical response shapes; no retry logic in current blocking client |
| 10 | **`validate_compose` local docker daemon requirement** (validation calls local `docker compose config` — CI runner may not have Docker) | Low | Low | Keep validation optional (already gated by `--strict` flag); document as CI requirement |

---

## Critical Files for Implementation

> **Note:** These paths referenced a worktree (`enhancement-deploy-lock-mutex`) and the
> vendored `staging/` copies used during design; both have since been removed. The ported
> equivalents now live in `crates/hlctrl-deploy/src/`.

- `crates/hlctrl-core/src/lock.rs`
- `crates/hlctrl-deploy/src/deployment.rs` (ported from the legacy homelab-deployer `deployment.rs`)
- `crates/hlctrl-core/src/ssh.rs`
- `crates/hlctrl-compose/src/scheduler.rs`
- `crates/hlctrl-deploy/tests/integration/common/` (ported from the legacy homelab-deployer test harness)

---

## Concise Summary for Handoff

**Crate layout**: `crates/hlctrl-deploy/` with a `lib` (reusable by hlctrl-mcp in P4) and a `bin`. The lib exports 13 modules: error, config, run_config, lock (re-export), ssh_push, docker_ops, gitea_deploy, git_ops, healthcheck/, storage/, env_merger, validation, report, progress, output, deployment, node_deployment. The deploy-specific config model (node.json / deploy.json / global.json / RunConfig) ports as-is; P5 convergence deferred.

**3 biggest design decisions:**

1. **Scheduler duplication for deploy (Wave 7)**: Rather than parameterize `hlctrl-compose::Scheduler` with a dispatch callback, `NodeDeployer` implements its own ~150-LOC concurrency skeleton. Rationale: `deploy_inner` is a 14-step pipeline that is architecturally unlike a single `run_compose_streaming` call; coupling them would add fragility to a stable crate mid-migration. After P3, factor common skeleton in P5 cleanup.

2. **`output::log_*` kept as direct eprintln (not RunEvent)**: Deploy output does not feed the TUI; it goes to CI logs and structured deploy reports. Converting to RunEvent events would require new event variants, a new consumer, and adds no operator value in P3. Direct output is lower risk and matches operator expectations.

3. **`run_remote_with_stdin` added to `SshRunner` trait**: The atomic `write_remote_file` (piped stdin → `install -m …`) requires SSH stdin piping, which `SshRunner::run_remote` does not support. Rather than bypass the trait with a bespoke subprocess in `ssh_push.rs`, the trait is extended with a default impl that returns Err and a `SystemSshRunner` override that implements the real pipe. This keeps `write_remote_file` testable via `MockSshRunner`.

**Recommended lock rework option**: Option B — `LockMeta` + `CiLockInfo` defined in `hlctrl-core::lock` (shared across all tools); meta-write performed by `Deployer::deploy_inner` via `SshPush::write_remote_file` as a best-effort step after acquire returns; `clear_lock()` lives in `hlctrl-deploy` (avoiding circular dep on `DeployGiteaClient`). The two-round-trip window between acquire and meta-write is benign — the directory is the mutex; meta absence only degrades stranded-lock resolution to `--force` mode.

**Waves / checkpoints**: 10 waves, 5 checkpoints. Waves 1, 6, and 7 require Opus review. Waves 0-4 can be parallelized across agents after Wave 1 completes.

**Top 3 risks**: (1) Async migration correctness in the 14-step `deploy_inner` pipeline (rollback paths are load-bearing; cancel safety under tokio); (2) Lock reconciliation breaking P2 VM tests (path formula change + sudo requirements are VM-environment-sensitive); (3) Parallel deploy correctness under concurrency=2+ (ZFS snapshot conflicts, semaphore ordering, Gitea status race conditions).

**Doc path**: `docs/decisions/p3-deploy-migration-design.md`
