> **Historical artifact.** Records the initial multi-agent deep code review
> (~124 findings across every crate) conducted on 2026-06-09. It is a
> point-in-time snapshot, not a current assessment — the findings below drove
> the remediation campaign in `docs/decisions/remediation-campaign.md`, and
> `docs/decisions/deep-code-review-v2.md` re-verified the outcome the same
> day. Do not use this document to judge the current state of the code; see
> that verification pass, and the codebase itself, instead.

# homelab-ctrl Deep Code Review

**Review date:** 2026-06-09  
**Branch:** master  
**Reviewed units:** core-ssh, core-lock, core-gitea-discovery, core-config, core-changelog, compose-scheduler, compose-deps, compose-dispatch, compose-checker-discovery, deploy-orchestration, deploy-node, deploy-gitea, deploy-push, deploy-config, deploy-cli, deploy-env-merger, deploy-docker-ops, deploy-storage-zfs, deploy-storage-btrfs, deploy-healthcheck-docker, deploy-healthcheck-command, deploy-misc, mcp-server, mcp-otp, mcp-webhook, tui-app, tui-render, cli  

---

## 1. Executive Summary

The workspace compiles cleanly and its unit tests pass, but the unification from three separate projects has left a cluster of correctness and safety bugs at the seams. The code quality within individual crates is generally good — shell quoting, error typing, and test coverage are above average for a homelab project — but the stitching between layers is where the risk concentrates.

**The six most serious risks, in order of blast radius:**

1. **ZFS/btrfs rollback executes with containers live.** Both the CLI manual rollback and the automated post-deploy rollback call `zfs rollback -r` (or btrfs subvolume rename) against a live, mounted dataset without first stopping containers. On ZFS this is an `EBUSY` that aborts the rollback mid-flight; on btrfs it silently creates a split-view between the container's stale open file descriptors and the newly swapped filesystem tree. The recovery tool is unsafe to use as-is.

2. **Deploy lock can be silently stolen by a TTL watchdog.** The remote watchdog `( sleep {ttl}; rm -f meta.json; rmdir lock_path )` has no identity check. After holder A releases, holder B acquires, and A's watchdog fires at T=ttl, it deletes B's lock without any error, allowing a concurrent third deployer to acquire simultaneously with B. With a 3600 s TTL, the window is almost an hour.

3. **Unquoted service names in SSH shell commands — remote code execution.** `services_arg()` joins service names from `deploy.json` with spaces and no shell quoting, then concatenates the result into `docker compose pull` and `up` commands sent over SSH. A service name containing shell metacharacters executes arbitrary commands on managed nodes. Validation covers node/project identifiers but not the services list.

4. **`PROJECT_BASE_PATH` injection precedes project section — silently overridable.** The canonical deploy-path value is injected as the third section in the merged `.env`, but the project's own `env` file is appended as the fourth. Since docker compose uses last-definition-wins semantics, any `PROJECT_BASE_PATH=…` line in project.env silently replaces the injected value, breaking all bind-mount and volume paths that depend on it.

5. **MCP `homelab_changelog_add` has no OTP gate.** Git mutations (branch creation, commit, push, Gitea PR open) are protected only by the static bearer token. The `homelab_compose` write tool correctly requires an OTP; the changelog tool does not.

6. **TUI keyboard input starved during deploys / terminal-close causes infinite spin.** The `biased` select in `next_event` always services the docker-event channel first; Ctrl-C and `q` are silently dropped for the entire duration of a deploy. A separate bug means that when the terminal is closed the loop never exits, holding raw mode and blocking the shell indefinitely.

---

## 2. Confirmed Critical & High-Severity Defects

### 2.1 ZFS / btrfs rollback with live containers

**Files:**  

- `crates/hlctrl-deploy/src/deployment.rs::execute_rollback` (auto-rollback)  
- `crates/hlctrl-deploy/src/cli.rs::run` (manual rollback)  
- `crates/hlctrl-deploy/src/storage/zfs.rs::rollback_one` (`zfs rollback -r`)  
- `crates/hlctrl-deploy/src/storage/btrfs.rs::rollback_one` (subvolume rename)

**What breaks:** `execute_rollback` calls `sm.rollback(snapshots)` with no preceding `docker compose stop` or `down`. On ZFS the `zfs rollback -r` command fails with `EBUSY` when containers hold the dataset mounted; the rollback aborts, leaving the stack in a degraded state. On btrfs the rename sequence succeeds atomically while containers retain stale file descriptors into the old (now `.old`) subvolume tree — a silent split-view corruption. Neither path restarts containers afterward in the error case.

**Blast radius:** Every post-deploy healthcheck failure triggers auto-rollback (deployment.rs::deploy_inner); every manual `hlctrl rollback` invocation hits the CLI path. Any project using ZFS or btrfs storage is affected.

**Fix direction:** Issue `docker compose stop` (or `down`) against `deploy_path` before calling `sm.rollback()`. Restart with `docker compose up -d` whether rollback succeeds or fails, so the stack does not stay down on a rollback error.

---

### 2.2 TTL watchdog silently deletes a subsequent holder's lock

**File:** `crates/hlctrl-core/src/lock.rs::acquire`

**What breaks:** The watchdog shell fragment `( sleep {ttl}; sudo rm -f meta.json; sudo rmdir lock_path ) 2>/dev/null` fires at a fixed offset from when holder A acquired the lock, not from when holder A released it. If A releases at T=60 and B acquires at T=61, A's watchdog fires at T=3600 and deletes B's `meta.json` then `rmdir`s the now-empty directory. B's lock is gone while B is actively deploying. A third process can acquire concurrently, violating mutual exclusion.

**Blast radius:** Any two sequential deploys on the same node within one TTL window. With `ttl_secs=3600` (the hard-coded default at `scheduler.rs::run`) and any realistic first-holder duration, every subsequent holder in that hour is at risk.

**Fix direction:** Include the acquiring process's identity (e.g., a random nonce written into `meta.json` at acquire time) in the watchdog, and check identity before deleting: `if [ \"$(cat meta.json | jq -r .nonce)\" = \"{nonce}\" ]; then rm -f meta.json && rmdir ...; fi`.

---

### 2.3 Unquoted service names in SSH shell commands

**Files:**  

- `crates/hlctrl-deploy/src/deployment.rs` (`deploy_fast`, `execute_git_rollback_with_client`, `services_arg`)

**What breaks:** `services_arg()` produces `format!(" {}", services.join(" "))` — no shell quoting. This string is concatenated directly into SSH commands like `cd {dir} && docker compose pull{services_arg}`. A service name of `; rm -rf /` in `deploy.json` executes arbitrary shell on the remote node.

**Blast radius:** Anyone with write access to `deploy.json` (or the CI pipeline that produces it) can execute arbitrary commands on all managed nodes. `ProjectConfig::validate()` does not iterate `self.services`; `validate_identifier()` is never called on service names.

**Fix direction:** Apply `shell_quote()` to each service name individually, or apply `validate_identifier()` in `ProjectConfig::validate()` to reject names containing anything other than `[A-Za-z0-9_-]`.

---

### 2.4 `PROJECT_BASE_PATH` injection overridable by project env file

**File:** `crates/hlctrl-deploy/src/env_merger.rs::merge_env`

**What breaks:** `merge_env` appends sections in order: global → node → `PROJECT_BASE_PATH` injection → project env. Docker compose uses last-definition-wins. Any `PROJECT_BASE_PATH=…` line in `project.env` (section 4) silently replaces the canonical value injected in section 3. All bind-mounts, volume paths, and any construct that reads `PROJECT_BASE_PATH` from the compose file will use the wrong (operator-supplied) value, with no error.

**Blast radius:** Every deploy that uses project-level env files and any project whose `project.env` (accidentally or intentionally) defines `PROJECT_BASE_PATH`.

**Fix direction:** Move the `PROJECT_BASE_PATH` injection to after the project section (push it last), or strip any `PROJECT_BASE_PATH` key from all input env sections before merging.

---

### 2.5 MCP `homelab_changelog_add` has no OTP gate

**File:** `crates/hlctrl-mcp/src/main.rs::homelab_changelog_add`

**What breaks:** The handler performs `git checkout`, `git add`, `git commit`, `git push`, and opens a Gitea PR with zero OTP authorization. The only gate is the static bearer token. `homelab_compose` correctly requires an OTP; the changelog tool does not. Any session with a valid bearer token can inject arbitrary changelog entries and open PRs against the data repository.

**Blast radius:** Data repository pollution, Gitea PR queue pollution, potential git state divergence if concurrent writes race `git.checkout(&base)`.

**Fix direction:** Add an `otp: Option<String>` field to `ChangelogAddParams_` and gate the handler via `self.otp_gate.check_or_open(...)`, mirroring the OTP gate in the `homelab_compose` handler.

---

### 2.6 TUI biased select starves keyboard / terminal-close infinite loop

**Files:**  

- `crates/hlctrl-tui/src/event.rs::next_event` (biased select)  
- `crates/hlctrl-tui/src/event.rs::next_event` (terminal-close → Tick)  
- `crates/hlctrl-tui/src/lib.rs::run_tui` (loop never breaks on Tick)

**What breaks (starvation):** `tokio::select! { biased; ... }` checks the docker-event arm first every iteration. During `docker compose pull` / `up` the channel is continuously non-empty, so the keyboard arm never runs. `q`, `Ctrl-C`, and all mouse input are silently dropped for the entire deploy duration (potentially minutes). The only escape is `SIGKILL` from another terminal.

**What breaks (infinite spin):** When `input_stream.next()` returns `None` (terminal closed, SIGHUP) or `Some(Err(_))`, both cases fall through to `_ => None` and `next_event` returns `AppEvent::Tick`. `AppEvent::Tick` is a no-op in `run_tui`. The loop has no other break condition, so the process spins indefinitely at near-zero latency, holding raw-mode terminal and blocking the shell prompt.

**Fix direction (starvation):** Remove `biased` to allow Tokio's default fair scheduling, or drain the docker channel in a bounded batch (≤N events per tick) before yielding to the keyboard arm.

**Fix direction (infinite spin):** In `next_event`, explicitly match `None` and `Some(Err(_))` from `input_stream.next()` and return a new `AppEvent::Quit` variant. Handle `AppEvent::Quit` in `run_tui` by breaking the loop.

---

### 2.7 Git rollback uses wrong config (current instead of rollback) for file sync

**File:** `crates/hlctrl-deploy/src/deployment.rs::execute_git_rollback_with_client`

**What breaks:** `execute_git_rollback_with_client` loads `rollback_project_config` from the checked-out historical commit, then calls `self.sync_files_with_config(&self.project_config, rollback_deploy_path)` — passing the current (broken) config instead of the rollback config. `sync_files_with_config` reads `config.get_default_ownership()` and `config.files` from whichever config is passed. If `self.project_config` has no storage backend, `get_default_ownership()` returns `Err` and propagates via `?`, aborting the rollback even though `rollback_project_config` has valid ownership. If the two configs have different ownership, the rolled-back files get wrong permissions.

**Blast radius:** Any project where the broken "current" deploy config differs from the historical rollback config — which is precisely the scenario where rollback is needed.

**Fix direction:** Change the `sync_files_with_config` call to pass `&rollback_project_config` instead of `&self.project_config`.

---

### 2.8 SSH ControlPath hash ignores configured port — wrong connection reused

**File:** `crates/hlctrl-core/src/ssh.rs::control_path_hash`

**What breaks:** `control_path_hash` always formats the key as `"{user}@{host}:22"` regardless of `SshOpts::port`. Two `SystemSshRunner` instances targeting the same user+host with different ports produce identical ControlPath socket filenames. If a port-22 ControlMaster socket is alive within its `ControlPersist` window (default 60 s), a runner configured for port 2222 will multiplex its commands over the existing port-22 TCP connection — routing commands to the wrong node.

**Blast radius:** Any deployment where two nodes share the same SSH username and hostname alias but use different ports. `NodeConfig` supports a configurable `port: u16` field, so this is a realistic multi-node configuration.

**Fix direction:** Include the effective port in the hash key: `format!("{user}@{host}:{}", self.opts.port.unwrap_or(22))`.

---

### 2.9 `setup-ssh` TOFU path silently succeeds when ssh-keyscan returns empty output

**File:** `crates/hlctrl-deploy/src/cli.rs::run`

**What breaks:** `ssh-keyscan` exits 0 when the host is unreachable (timeout, DNS failure), producing empty stdout. The TOFU branch (no `--expected-fingerprint`) checks only `!scan_result.status.success()` and then appends `scan_result.stdout` (empty bytes) to `known_hosts`, printing "SSH configured for: {node}" unconditionally. The resulting `known_hosts` has no new entry; every subsequent SSH deployment to that node fails with "Host key verification failed".

**Blast radius:** Any first-time `setup-ssh` run against an unreachable host silently produces a broken SSH configuration that only surfaces at deploy time.

**Fix direction:** After the exit-code check, assert `!scan_result.stdout.is_empty()` before writing to `known_hosts`; return an actionable error if empty.

---

### 2.10 `process::exit(1)` abandons in-flight lock-release task

**File:** `crates/hlctrl-cli/src/main.rs::run_compose_cmd`

**What breaks:** When a scheduler task panics, `LockGuard::drop()` spawns a detached async SSH release task via `tokio::runtime::Handle::spawn()`. The scheduler's `FuturesUnordered` catches the `JoinError` and returns a failed `ComposeResult`. `run_compose_cmd` then calls `process::exit(1)` immediately, tearing down the Tokio runtime before the detached release task issues its SSH call. The remote lock directory (`<docker_root>/.deployer/locks/<project>.lock`) is never removed.

**Blast radius:** Any scheduler-task panic after lock acquisition leaves the node locked for up to 3600 s. The TTL watchdog is the only remaining cleanup — but if the watchdog spawn also failed silently (see 2.2), the lock is permanent.

**Fix direction:** Replace `process::exit(1)` at each call site with `return Err(anyhow!(...))` and let `main()` call `std::process::exit(code)` after the async runtime has fully drained.

---

### 2.11 `FilePermissionConfig` skips owner/group charset validation — colon injection

**File:** `crates/hlctrl-deploy/src/config.rs::FilePermissionConfig`

**What breaks:** Every sibling struct (`DatasetConfig`, `SubvolumeConfig`, `DirectoryConfig`) calls `is_valid_unix_username()` on owner/group fields. `FilePermissionConfig::validate()` does not. A config like `{ "owner": "root:backdoor" }` passes validation; the colon is not a shell metacharacter so `shlex::try_quote` does not escape it, and the resulting `chown root:backdoor file` silently applies the wrong group.

**Fix direction:** Add `is_valid_unix_username()` checks for `owner` and `group` in `FilePermissionConfig::validate()`, matching the pattern in `DatasetConfig` and `DirectoryConfig`.

---

### 2.12 `homelab_changelog_add` path traversal in `changelog_show`

**File:** `crates/hlctrl-core/src/changelog/mod.rs::changelog_show`

**What breaks:** The direct-lookup path constructs `changes_dir.join(format!("{query}.md"))` without canonicalizing or checking for `..` components. A query of `../secrets/token` resolves to `<data_root>/secrets/token.md`, making any file under `data_root` readable by an authenticated MCP client.

**Fix direction:** Validate that `query` contains no path separator (`/`) or `..` components before constructing the path, or canonicalize the result and assert it has `changes_dir` as a prefix.

---

### 2.13 Missing/null `status` in Actions API response causes stale lock to be treated as live

**File:** `crates/hlctrl-deploy/src/gitea_deploy.rs::actions_run_status_impl`

**What breaks (adjusted to medium by verifier):** When the Actions API returns a run whose `status` field is null or a non-string JSON value, `unwrap_or("")` produces `""`. `is_active()` returns `!"".eq_ignore_ascii_case("completed")` = `true`, so the run is declared live and the orphan lock is never cleared. The operator cannot retry without `--force`.

**Fix direction:** Treat a missing or non-string `status` as an unknown/terminal state and return `Ok(None)` (not found) or a distinct `Unknown` variant that the caller can map to "treat as orphaned after TTL".

---

### 2.14 Non-idempotent POST retries in `create_pr` / `merge_pr`

**File:** `crates/hlctrl-core/src/gitea.rs::create_pr`

**What breaks:** `send_with_retry` retries on transport errors and 5xx. Both `create_pr` and `merge_pr` are non-idempotent POSTs wrapped in this loop. If the server creates the PR but the response is lost, the retry gets a 409 Conflict (4xx → no further retry) and the caller receives `Err` while a real, orphaned PR exists in Gitea.

**Fix direction:** For `create_pr`, perform a pre-flight `get_pr_by_head_base` on 4xx responses to check whether the resource was already created. For `merge_pr`, treat 405/422 responses as potential "already merged/queued" success cases.

---

### 2.15 `delete_subvolume_tree` sorts by string length instead of path depth

**File:** `crates/hlctrl-deploy/src/storage/btrfs.rs::delete_subvolume_tree`

**What breaks:** `sort_by_key(|b| Reverse(b.len()))` is used to ensure children are deleted before parents. This fails when a shallower subvolume has a longer path string than a deeper one (e.g., `data/myapp.old/a-subvol-with-a-long-name` at depth 3 vs. `data/myapp.old/x/y` at depth 4). The shallower path sorts first and `btrfs subvolume delete` fails with a non-empty directory, leaving the entire tree on disk.

**Fix direction:** Change the sort key to `b.split('/').count()` (component count), which correctly represents btrfs subvolume tree depth.

---

### 2.16 btrfs rollback leaves stale staging subvolume, blocking all retries

**File:** `crates/hlctrl-deploy/src/storage/btrfs.rs::rollback_one`

**What breaks:** When step-3 of `rollback_one` (rename staging→live) fails but the live subvolume is successfully restored from `.old`, the error path returns without deleting the staging subvolume at `{path}.new-{nonce}`. On every subsequent retry, the stale-path guard in `rollback_one` detects the orphaned staging path and returns a hard error, requiring manual SSH intervention to delete the btrfs subvolume before rollback can be attempted again.

**Fix direction:** Add a best-effort `delete_subvolume_tree(&staging_path)` call in the step-3 failure recovery path, mirroring the step-2 cleanup in `rollback_one`.

---

### 2.17 Docker compose stderr silently dropped — dead error-handling code

**File:** `crates/hlctrl-deploy/src/docker_ops.rs::run_compose`

**What breaks:** `classify_exit` in `hlctrl-core` maps every non-zero exit code to `Err(SshError::Command{...})`, so `run_remote` never returns `Ok` with a non-zero exit code. The three `if out.exit_code != 0` guards in `docker_ops.rs` are unreachable dead code. When `docker compose` fails, the error propagates as `DeployError::Ssh(e.to_string())`. `SshError::Command`'s `#[error]` template is `"command failed (exit {returncode}): {message}"` — the `stderr` field is not in the template and is permanently discarded. Operators see `"command failed (exit 1): ssh command exited 1"` with zero actionable information about what docker actually reported.

**Fix direction:** After the `?` propagation, the `SshError::Command { stderr, .. }` variant must be explicitly matched to incorporate `stderr` into the `DeployError`. The dead `if out.exit_code != 0` blocks should be removed and replaced with error construction in the `From<SshError>` impl or at the call site.

---

### 2.18 `docker-compose.yml` hardcoded in rollback up command

**File:** `crates/hlctrl-deploy/src/docker_ops.rs::build_override_up_cmd`

**What breaks:** `build_override_up_cmd` always generates `-f docker-compose.yml -f <override> up -d`. Any stack using `compose.yml`, `compose.yaml`, or `docker-compose.yaml` (the Docker v2-recommended names) will either error with "no such file" or silently pick up a stale file during rollback.

**Fix direction:** Thread the actual compose filename through `DockerOps` as a field (derivable from the `compose_path` already tracked by the discovery layer), and substitute it for the hardcoded literal.

---

### 2.19 Per-probe healthcheck timeout not enforced — hung remote holds up entire deploy

**File:**  

- `crates/hlctrl-deploy/src/healthcheck/command_container_hc.rs::check`  
- `crates/hlctrl-deploy/src/healthcheck/command_host_hc.rs::check`

**What breaks:** The deadline check fires only at the top of each loop iteration. Once inside the loop, `run_remote` is awaited with no `tokio::time::timeout` wrapper. If `docker compose exec` blocks because the container never exits (zombie, wedged), the operator-configured `timeout` setting is completely ignored. With retries=5 and SSH's `ServerAliveInterval`×`ServerAliveCountMax` = 45 s, a single hung probe can stall the deploy pipeline for 225 s.

**Fix direction:** Wrap each `run_remote` call with `tokio::time::timeout(deadline - Instant::now(), ...)`. Return `Unhealthy` with a timeout message if the per-probe timeout fires.

---

### 2.20 Webhook `git pull` holds write lock indefinitely — MCP-wide DoS

**File:** `crates/hlctrl-mcp/src/webhook.rs::handle`

**What breaks:** The webhook handler acquires `data_guard.write()` and then calls `repo.pull().await`, which shells out to `git pull --ff-only` with no `tokio::time::timeout`. All concurrent MCP read tools (`homelab_which`, `homelab_status`, etc.) block on `data_guard.read()` for the entire duration of the git subprocess. A stalled remote (slow Gitea, network partition) makes the MCP server completely unresponsive.

**Fix direction:** Wrap `repo.pull().await` with `tokio::time::timeout(Duration::from_secs(30), ...)`. Release the write lock immediately on timeout; return HTTP 503 to Gitea so it retries.

---

### 2.21 Webhook replay attacks not prevented

**File:** `crates/hlctrl-mcp/src/webhook.rs::verify_and_decide`

**What breaks:** The HMAC covers the body but there is no timestamp window check, nonce, or `X-Gitea-Delivery` UUID tracking. A captured valid webhook delivery can be replayed indefinitely. Each replay acquires the exclusive write lock and runs `git pull`, serializing all MCP reads. Combined with finding 2.20 (unbounded git pull), a replay attack with a slow upstream is a reliable DoS.

**Fix direction:** Maintain an in-memory `HashSet<String>` of recently seen `X-Gitea-Delivery` UUIDs (bounded by a 5-minute window), rejecting duplicates with 200 (idempotent success). This mirrors the OTP consumed-set pattern already in `otp.rs`.

---

### 2.22 UTF-8 byte-slice panic in TUI log line truncation

**File:** `crates/hlctrl-tui/src/ui.rs::draw_project_table`

**What breaks:** `&l.text[..27]` slices on byte index after checking `l.text.len() > 30` (also a byte count). Any multi-byte UTF-8 codepoint (emoji, accented character, CJK) straddling byte 27 causes a panic inside the ratatui `draw()` call. Container startup messages routinely include non-ASCII text. The panic kills the TUI process with no recovery.

**Fix direction:** Use `l.text.char_indices().nth(27).map(|(i, _)| &l.text[..i]).unwrap_or(&l.text)` for character-safe truncation, or use a Unicode-aware `truncate` helper.

---

### 2.23 False-positive healthy result when container starts then crashes before first full poll

**File:** `crates/hlctrl-deploy/src/healthcheck/docker_hc.rs::check`

**What breaks:** Once `ever_seen_any_containers` is `true`, a subsequent poll returning an empty container list falls through to `with_healthcheck.is_empty() => true` and returns `healthy: true` with "No containers with healthcheck found". A container that starts (setting `ever_seen_any_containers`), enters `starting` state, then crashes and is auto-removed before becoming healthy will cause the deploy to be falsely declared successful.

**Blast radius:** Deployments of containers with `restart: 'no'` policy, OOM-killed containers, or any service that exits non-zero before its healthcheck passes.

**Fix direction:** Track whether any container was ever observed in a non-healthy terminal state. If `ever_seen_any_containers` is true but the current poll is empty and no container ever reached `healthy`, return `healthy: false` with the last-seen unhealthy list.

---

### 2.24 MCP missing-session-id collapses all sessionless clients into one shared OTP window

**File:** `crates/hlctrl-mcp/src/main.rs::homelab_compose`

**What breaks:** When `mcp-session-id` is absent, `session_id` falls back to `""`. All sessionless clients share the same OTP window. If client A opens a write window with a valid OTP (no session header), client B (also no session header) can immediately ride that window with an empty OTP — bypassing the OTP requirement.

**Fix direction:** Treat a missing `mcp-session-id` header as an error (return 400) or generate and return a server-assigned session ID. Do not allow `""` as a session key in the OTP gate map.

---

### Ruled Out

- **build_all_snapshot_ids cross-dataset mismatch** (deploy-cli, originally "high"): **Refuted by verifier.** The ZFS `snapshot()` command issues one atomic SSH command with all dataset names, so every dataset always receives the same timestamp suffix. Cross-dataset suffix remapping is always valid for normally-created snapshots.

---

## 3. Cross-Cutting Themes

### 3.1 Shell-argument escaping applied inconsistently

`shell_quote()` / `shlex::try_quote()` is applied to directory paths and hostnames in most places, but **service names** (`deployment.rs::services_arg`), **owner/group in FilePermissionConfig** (`config.rs::FilePermissionConfig`), and fallback paths in healthcheck handlers (`docker_hc.rs::get_health_statuses`, `command_container_hc.rs::check`) all miss quoting or validation. The pattern of quoting every field except the last one added to a struct is a recurring unification seam defect.

### 3.2 Lock-release-on-error gaps at async task boundaries

Three independent paths can leave the remote deploy lock stranded:

- Watchdog-steal on sequential deploys within one TTL window (`lock.rs::acquire`)
- Silent watchdog-spawn failure after successful mkdir (`lock.rs::acquire`)
- `process::exit(1)` abandoning the detached Drop-spawned release task (`main.rs::run_compose_cmd`)

The root problem is that lock release relies on async RAII whose `Drop` impl races the Tokio runtime shutdown. The fix requires synchronous (or at least awaited) lock release before any process termination.

### 3.3 Destructive operations without pre-conditions

Three separate destructive operations proceed without verifying required preconditions:

- ZFS/btrfs rollback without container stop (`deployment.rs::execute_rollback`, `cli.rs::run`)
- `zfs rollback -r` against a potentially non-existent snapshot (`zfs.rs::rollback_one`)
- btrfs staging subvolume left on disk after step-3 failure (`btrfs.rs::rollback_one`)

All three were present in the predecessor `homelab-deployer` project and were carried over in the unification without gaining guards.

### 3.4 Error flattening destroys structural information

`From<HlError> for DeployError` and `From<SshError> for DeployError` both call `e.to_string()` and wrap in a flat `String` variant (`error.rs::DeployError`). `HlError::Locked`, `HlError::Unreachable`, `SshError::Connection`, and `SshError::Command` are all folded into the same `DeployError::Deployment(String)` or `DeployError::Ssh(String)`. This prevents any caller from distinguishing "remote lock held" from "SSH failed" from "docker command failed" — defeating retry-on-lock-contention logic and producing diagnostic-free error messages (see deploy-docker-ops finding 2.17).

### 3.5 Silent swallowing of infrastructure errors as "not found" or "empty"

Multiple error-handling paths collapse infrastructure failures into benign-looking results:

- `discovery.rs::which`: all SSH errors return `Ok(WhichResult { matches: [] })` → "service not found"
- `zfs.rs::list_snapshots`: SSH errors in `list_snapshots` return `Vec::new()` → cleanup skipped
- `btrfs.rs::subvolume_exists`: all SSH errors in `subvolume_exists` return `Ok(false)` → unconditional create attempted
- `discovery.rs::discover_projects_on_node` (compose): `find 2>/dev/null || true` turns missing `docker_root` into empty project list

### 3.6 `stat -c` format string bug duplicated across crates

Both `crates/hlctrl-deploy/src/ssh_push.rs::prepare_directory` and `crates/hlctrl-deploy/src/storage/zfs.rs::validate_dataset` use `'%U\\t%G...'` with a Rust double-backslash that produces a literal `\t` in the shell command. GNU `stat -c` does not interpret `\t` as a tab; only `--printf` does. Both ownership-validation code paths are silently unreachable in production, masking configuration drift. The unit tests in both files accidentally pass because they mock the SSH response with a real tab character, not the `stat` command output.

### 3.7 `validate_sha` triplicated with divergent implementations

`validate_sha` exists independently in `run_config.rs::validate_sha`, `git_ops.rs::validate_sha`, and `gitea_deploy.rs::validate_sha` with slightly different implementations (char-based vs. byte-based). A change to accept SHA-256 must be applied in three places.

---

## 4. Medium / Low Findings (Condensed by Crate)

### hlctrl-core

| Severity | Finding | Location |
|----------|---------|----------|
| Medium | `pump_stream` silently treats pipe I/O errors as EOF — partial output returned as success | `ssh.rs::pump_stream` |
| Medium | Exit code 255 unconditionally classified as connection failure; remote commands that legitimately exit 255 cause spurious "node unreachable" aborts | `ssh.rs::classify_exit` |
| Medium | Watchdog spawn failure silently discarded — no TTL backstop, no log warning | `lock.rs::acquire` |
| Medium | `release()` returns `Ok(())` even when SSH rmdir failed; `released` flag set before the SSH call | `lock.rs::release` |
| Medium | `GiteaConfig` derives `Debug` with raw token; sister crate already has a redacted custom impl | `gitea.rs::GiteaConfig` |
| Medium | `which()` collapses all SSH errors to `NotFound`; total SSH outage looks like "service not found" | `discovery.rs::which` |
| Medium | Changelog `render()` omits backslash escaping in YAML double-quoted strings — any backslash in summary/tags causes a hard parse error | `changelog/frontmatter.rs::render` |
| Medium | `validate_entry()` does not reject embedded newlines in summary — broken YAML on render | `changelog/validate.rs::validate_entry` |
| Medium | `changelog_stage()` writes entry file before git checkout/pull — orphan file on subsequent git failure | `changelog/mod.rs::changelog_stage` |
| Medium | `compose_read` does not split `config_files` label on commas — multi-override stacks fail; `.env` guard is order-dependent and bypassable | `compose_read.rs::compose_read` |
| Low | Fallback watchdog omits `rm -f meta.json` — rmdir will fail silently if meta.json was written | `lock.rs::acquire` |
| Low | `SSH_IDENTITY_FILE=""` silently accepted; error deferred to first SSH call | `config.rs::from_getter` |
| Low | `zfs: bool` in `NodeEntry` has no `#[serde(default)]` — omitting the field is a hard parse error | `inventory.rs::NodeEntry` |
| Low | `Lines` extraction label uses unclamped `b` when end is clamped to file length | `compose_read.rs::extract` |

### hlctrl-compose

| Severity | Finding | Location |
|----------|---------|----------|
| Medium | Duplicate target keys silently drop results and produce a shorter-than-expected result `Vec` | `scheduler.rs::run` |
| Medium | Watch signal fires before semaphore permits are dropped — dependent tasks unblock then immediately stall on still-held permit | `scheduler.rs::run` |
| Medium | Skipped targets never emit `RunEvent::Completed` — event-count consumers break | `scheduler.rs::run` |
| Medium | Semaphore permits held during SSH lock acquire/watchdog/release — throughput cap includes network latency | `scheduler.rs::run` |
| Medium | Cycle in dep graph causes permanent starvation, not an error; `topo_sort()` is available but not called | `scheduler.rs::run` |
| Medium | Networks and volumes share a single resource namespace — false dependency edges when names collide | `deps.rs::build` |
| Medium | Owner detection silently drops projects declaring resources without explicit `name:` field | `deps.rs::build` |
| Medium | Multiple-owner warning suppresses all edges including valid same-node edges | `deps.rs::build` |
| Medium | `DockerProgress.percent` typed as `u8` — float or out-of-range value from docker/buildkit silently drops entire progress line | `dispatch.rs::DockerProgress` |
| Medium | `RunEvent::Started` emitted before deploy lock is acquired — consumer sees "started" for an op that never runs | `scheduler.rs::run` |
| Medium | Compute update available reports false update when registry returns empty digest | `checker.rs::compute_update_available` |
| Medium | Checker processes stopped/exited containers as if running — spurious stale alerts | `checker.rs::check_project` |
| Medium | `discover_projects_on_node` silently returns empty list when `docker_root` does not exist | `discovery.rs::discover_projects_on_node` |
| Low | `topo_sort` in-degree comment is misleading; correct by construction via `BTreeSet` but fragile | `deps.rs::topo_sort` |
| Low | All-invalid include glob patterns silently discard every target with no warning | `filter.rs::filter_targets` |
| Low | Multi-arch ARM manifest matching ignores `variant` (v6/v7/v8) — wrong digest on 32-bit ARM | `checker.rs::get_registry_config_digest` |

### hlctrl-deploy

| Severity | Finding | Location |
|----------|---------|----------|
| Medium | `stat -c` format string bug (`\\t` vs real tab) makes ownership validation dead code in `ssh_push.rs` | `ssh_push.rs::prepare_directory` |
| Medium | rsync invoked without `--delete` — stale remote files accumulate indefinitely | `ssh_push.rs::build_rsync_args` |
| Medium | rsync SSH subprocess missing `BatchMode=yes`; hangs on unknown host in CI when `strict_host_checking=true` | `ssh_push.rs::build_rsync_args` |
| Medium | Double Gitea status write for not-attempted projects on abort | `node_deployment.rs::deploy_all` |
| Medium | `for_ci` resolves `git rev-parse HEAD` from process CWD, not `base_dir` — SHA mismatch when `--base-dir` differs | `run_config.rs::for_ci` |
| Medium | `stat -c` format string bug duplicated in ZFS module — dataset ownership validation dead code | `storage/zfs.rs::validate_dataset` |
| Medium | Mountpoint validation silently passes when `zfs get` output lacks `mountpoint` key | `storage/zfs.rs::validate_dataset` |
| Medium | `rollback_one` issues `zfs rollback -r` against a non-existent snapshot without pre-check | `storage/zfs.rs::rollback_one` |
| Medium | `subvolume_exists` conflates all SSH errors with "not found" | `storage/btrfs.rs::subvolume_exists` |
| Medium | `from_file` double-wraps validation error prefix — garbled error messages | `config.rs::from_file` |
| Medium | `NodeConfig.user` not validated against unix-username charset | `config.rs::NodeConfig::validate` |
| Medium | ZFS/btrfs snapshots accumulate without bound for projects without a healthcheck | `deployment.rs::deploy_inner` |
| Medium | `shlex::try_quote` failure in healthcheck handlers falls back to unquoted string | `healthcheck/docker_hc.rs::get_health_statuses`, `command_container_hc.rs::check` |
| Medium | Non-atomic `latest.json`/`latest.html` writes corrupt files under concurrent deploys | `report.rs::write_to_dir` |
| Medium | `From<HlError>`/`From<SshError>` erase structural variant information into flat strings | `error.rs::DeployError` |
| Medium | Concurrent `deploy_with_digests` calls share PID-based override filename — race on same `compose_dir` | `docker_ops.rs::deploy_with_digests` |
| Medium | `get_image_digests` lacks chunking unlike `get_container_health_infos` | `docker_ops.rs::get_image_digests` |
| Medium | TOFU path overall timeout measured from before `start_period` sleep — misleading "timeout" vs "retries exhausted" message | `healthcheck/command_host_hc.rs::check` |
| Medium | `get_statuses_impl` pagination uses filtered count, not raw page count — prematurely stops on any empty-context status | `gitea_deploy.rs::get_statuses_impl` |
| Medium | Non-ASCII/control-character token causes `expect` panic at client construction | `gitea_deploy.rs::new` |
| Low | `validate_sha` triplicated with slightly different implementations | `run_config.rs::validate_sha`, `git_ops.rs::validate_sha`, `gitea_deploy.rs::validate_sha` |
| Low | `latent unwrap()` on `previous_sha`/`current_sha` in `should_skip_deploy` | `node_deployment.rs::should_skip_deploy` |
| Low | `resolve_gitea_client()` constructs new HTTP client (fresh connection pool) on every call in non-CLI paths | `run_config.rs::resolve_gitea_client` |
| Low | ZFS `list_snapshots` swallows SSH connection errors — cleanup skipped silently | `storage/zfs.rs::list_snapshots` |
| Low | btrfs `cleanup` swallows per-snapshot delete failures — unbounded accumulation on persistent errors | `storage/btrfs.rs::cleanup` |
| Low | git-crypt key bytes not zeroed before deallocation | `cli.rs::run` |
| Low | Container-action summary uses inconsistent casing (`"removed"` vs `"Created"`) | `deployment.rs::compute_container_actions` |
| Low | `HealthcheckReport.overall_passed` stale-field API trap | `report.rs::HealthcheckReport` |
| Low | `validate_compose` emits empty error on non-zero exit with keyword-free stderr | `validation.rs::validate_compose` |
| Low | Concurrent tests mutate process-wide `NO_COLOR` env var without synchronization — UB | `output.rs::tests` |
| Low | `rollback_one` default snapshot selection uses unordered multi-dataset list; `.last()` may not be globally newest | `cli.rs::run` |
| Low | `unsafe std::env::remove_var` called on live tokio runtime thread | `cli.rs::run` |

### hlctrl-mcp

| Severity | Finding | Location |
|----------|---------|----------|
| Medium | TOTP secret bytes not zeroed on drop (`zeroize` feature disabled) | `otp.rs::OtpGate` |
| Medium | `sessions` HashMap grows unbounded — authenticated attacker can exhaust memory with rotating session IDs | `otp.rs::OtpGate` |
| Medium | `MCP_BIND` override decouples bind address from no-token safety logic — world-exposed no-auth server possible | `main.rs::main` |
| Medium | `git pull --ff-only` failure returns 500 with no distinction between network error and diverged history | `webhook.rs::handle` |
| Medium | Mutex-poison via `expect()` causes permanent OTP-gate outage without restart | `otp.rs::OtpGate` |
| Medium | SSRF / request-hijack via `owner`/`repo` from remote `meta.json` — validated medium by verifier | `gitea_deploy.rs::actions_run_status_impl` |
| Low | No brute-force rate limiting on OTP verification (validated medium by verifier; behind bearer-token prerequisite) | `otp.rs::verify_and_consume` |
| Low | TOCTOU between `prune_session` and `open_or_refresh` — absolute cap slightly extensible in rare race | `otp.rs::check_or_open_at` |

### hlctrl-tui

| Severity | Finding | Location |
|----------|---------|----------|
| Medium | Scroll position `usize→u16` truncation wraps viewport for logs exceeding 65535 lines | `ui.rs::draw_single_log_pane` |
| Medium | Mouse click on summary table uses visual row without accounting for scroll offset | `event.rs::handle_mouse` |
| Low | Info popup "Slot X of N" shows project count instead of scheduler concurrency cap | `lib.rs::run_tui` |
| Low | `pane_project_index` is O(pane²) — quadratic per frame for large grid layouts | `app.rs::pane_project_index` |
| Low | `App::event_rx` is dead code; `run_tui` uses a separate receiver passed directly to `next_event` | `app.rs::App` |

---

## 5. Testing Implications

This section maps the highest-risk untested behaviors to concrete test types, ranked by payoff (risk × difficulty-to-catch-otherwise).

---

### 5.1 Real-SSH / VM Integration Harness (Highest Payoff)

These cannot be tested with mock runners — they require actual SSH subprocess execution or a real btrfs/ZFS filesystem.

## Priority 1: Destructive-op pre-condition enforcement

- Test that `cli.rs` rollback issues `docker compose stop` before `zfs rollback -r` / btrfs rename. Requires a VM with Docker + ZFS or btrfs, running containers with open file handles.
- Test that `zfs rollback -r` on a mounted live dataset fails with `EBUSY` when containers are running and succeeds after stop.
- Harness: a lightweight LXC/VM with ZFS-on-Linux, a `docker compose up -d` of a write-active container, and an automated rollback trigger.

**Priority 2: `stat -c` format string bug**

- Test that `prepare_directory` in `ssh_push.rs` returns `false` (existing) when the directory pre-exists. Currently every deploy runs unnecessary `chown`/`chmod`.
- Test that ZFS ownership validation in `zfs.rs::validate_dataset` actually fires a mismatch warning.
- Harness: real `stat` on a remote node; verifying the command string received over SSH contains an actual tab character, not `\t`.

## Priority 3: ControlPath port collision

- Test that two `SystemSshRunner` instances targeting the same user+host but different ports produce distinct ControlPath socket paths.
- Harness: two `sshd` instances on different ports; verify connection routing.

**Priority 4: rsync `--delete` absence**

- Test that deleting a file from the local source tree and re-running rsync leaves the file absent on the remote.
- Harness: a real rsync-capable remote with a controlled directory tree.

---

### 5.2 Fault-Injection Tests (High Payoff)

## Lock correctness under sequential quick-release

- `lock.rs`: Acquire, release at T=5, acquire again. Simulate TTL-watchdog firing at T=3600. Assert second holder's lock is not deleted.
- Approach: mock the remote shell to capture the watchdog command; verify it includes an identity/nonce check.

## Lock release on Tokio runtime teardown

- Spawn a scheduler task that panics after acquiring the lock. Call `process::exit` equivalent. Assert the SSH `rmdir` release command was issued before exit.
- Approach: inject a mock SSH runner that records calls; wrap the process exit path to drain the runtime first.

## Watchdog spawn failure after successful mkdir

- Return `Ok` for the mkdir SSH call and `Err` for the watchdog call. Assert that a `tracing::warn!` is emitted and the function still returns `Ok(guard)`.

## Healthcheck hung remote

- Provide a `MockSshRunner` whose `run_remote` future never resolves (`std::future::pending!()`). Assert that `check()` returns `Unhealthy` within `timeout + epsilon`.
- This requires wrapping the `run_remote` call site in `tokio::time::timeout`.

**Partial `env_merger` project.env override**

- Call `merge_env` with a `project_env` containing `PROJECT_BASE_PATH=/evil`. Assert the final merged string has the canonical value as the *last* definition.

## Webhook git pull stall

- Inject a `GitRepo` mock whose `pull()` future never resolves. Assert that `homelab_which` (a read tool) returns a response within 5 s rather than blocking.

## Scheduler task panic with lock held

- Spawn a scheduler task that acquires the lock then panics. Verify the remote lock is released (SSH rmdir observed) before the scheduler returns.

---

### 5.3 Property / Fuzz Tests (Medium Payoff)

**Command construction safety (`services_arg`)**

- Property test: for any string in `services`, `services_arg()` applied to it and injected into the SSH command does not produce a shell-interpretable side effect.
- Use `proptest` with `[^A-Za-z0-9_-]` characters to find injection vectors.
- Currently all tests use safe alphanumeric names.

**`env_merger` round-trip**

- Property test: for any triple of (global, node, project) env content, the merged output parsed by a standard dotenv parser yields all keys from all three sections, with project > node > global precedence, except that `PROJECT_BASE_PATH` is always the canonical value.

**YAML `render()`/`parse()` round-trip**

- Fuzz the `summary`, `nodes`, and `tags` fields with arbitrary strings (backslashes, Unicode, control characters). Assert `parse(render(entry)) == entry` for all valid inputs and that `render()` never produces malformed YAML.

## Shell-quoting exhaustiveness

- Property test: `shell_quote(s)` is always safe to embed in a bash command — for any `s`, `bash -c "echo {shell_quote(s)}"` outputs exactly `s`.

---

### 5.4 Unit Tests for Specific Gaps (Medium Payoff, Low Effort)

These are straightforward assertions that are simply missing:

| Test | File | What to Assert |
|------|------|----------------|
| `build_args_port22_and_port2222_differ_controlpath` | `ssh.rs` | ControlPath values are different for same user+host, different ports |
| `control_path_hash_uses_port` | `ssh.rs` | Hash includes the effective port, not hardcoded `:22` |
| `GiteaConfig_debug_redacts_token` | `gitea.rs` | `format!("{:?}", cfg)` does not contain the raw token |
| `release_propagates_ssh_error` | `lock.rs` | `guard.release()` returns `Err` when SSH rmdir fails |
| `compute_update_available_false_when_registry_empty` | `checker.rs` | `compute_update_available("sha256:abc", "")` returns `false` |
| `deps_no_cross_type_collision_between_net_and_vol` | `deps.rs` | Network named "data" and volume named "data" do not produce a dependency edge |
| `FilePermissionConfig_rejects_colon_in_owner` | `config.rs` | `validate()` returns `Err` for `owner = "root:backdoor"` |
| `parse_line_range_rejects_zero_start_and_reversed` | `main.rs` | `parse_line_range("0-5")` and `"20-1"` return `Err` |
| `changelog_render_round_trips_backslash` | `frontmatter.rs` | `parse(render(entry))` where `summary` contains `\` succeeds |
| `setup_ssh_tofu_fails_on_empty_keyscan_output` | `cli.rs` | Returns `Err` when `ssh-keyscan` exits 0 with empty stdout |
| `changelog_show_rejects_path_traversal` | `changelog/mod.rs` | `changelog_show("../secrets/token")` returns `Err` |
| `sessionless_clients_do_not_share_otp_window` | `main.rs` | Second request with no session-id and empty OTP is rejected even if first opened a window |
| `draw_project_table_non_ascii_log_line` | `ui.rs` | No panic when `OutputLine.text` contains a multi-byte codepoint at positions 25-29 |
| `scheduler_cycle_returns_error_not_starvation` | `scheduler.rs` | `topo_sort` error is surfaced before tasks are spawned |
| `skipped_target_emits_completed_event` | `scheduler.rs` | A dep-skipped target emits both `RunEvent::Skipped` and `RunEvent::Completed` |
| `btrfs_delete_subtree_deeper_path_shorter_string` | `btrfs.rs` | Deletion order respects path depth when a shallower path has a longer string |
| `btrfs_rollback_step3_failure_cleans_staging` | `btrfs.rs` | After step-3 failure, `.new-{nonce}` staging subvolume is removed |

---

### 5.5 Security Tests (High Payoff for MCP Surface)

## OTP brute-force rate limiting

- Call `check_or_open_at` 1000 times in rapid succession with wrong OTPs. This currently succeeds every time. Once rate limiting is added, assert the 11th attempt is rejected or delayed.

## MCP authorization matrix

- Parametric test: for each tool handler, assert:
  - No bearer token → 401
  - Valid bearer, no OTP (for write tools) → `WriteLocked`
  - Valid bearer, valid OTP, `homelab_changelog_add` → currently passes without OTP (the bug); after fix, should require OTP
  - Replay of a used OTP → `InvalidOtp`

## Session isolation

- Assert that opening a write window for session "A" does not affect session "B".
- Assert that `""` (no session header) is rejected, not silently merged.

**`meta.json` owner/repo injection**

- Construct a `LockMeta` with `owner = "x"` and `repo = "../../../../../../etc/passwd"`. Assert `actions_run_status_impl` uses `validate_identifier()` before URL construction, or that the resulting URL is rejected.

---

### 5.6 Concurrency Tests (Medium Payoff)

- **Concurrent `write_to_dir`:** Spawn N concurrent `deploy()` calls writing to the same `report_dir`. Assert `latest.json` and `latest.html` are internally consistent (both belong to the same deploy) after all tasks complete.
- **Concurrent `deploy_with_digests` on same `compose_dir`:** Two tasks with different digests and same directory. Assert neither task uses the other's override YAML.
- **OTP session map growth:** Create 10,000 unique session windows. Advance mock clock past idle TTL. Assert that calling `check_or_open_at` for a new session triggers a global sweep that bounds `sessions.len()`.

---

### 5.7 Priority Matrix

| Rank | Test Type | Defects Covered | Effort |
|------|-----------|-----------------|--------|
| 1 | VM integration: rollback pre-conditions | 2.1, 2.15, 2.16 | High |
| 2 | Fault-injection: lock release on crash/exit | 2.2, 2.10 | Medium |
| 3 | Unit: shell quoting + proptest | 2.3, 3.1 | Low |
| 4 | Unit: env merger PROJECT_BASE_PATH | 2.4 | Low |
| 5 | Unit: MCP authz matrix + session isolation | 2.5, 2.24 | Low |
| 6 | Fault-injection: healthcheck hung remote | 2.19 | Medium |
| 7 | Unit: TUI UTF-8 truncation | 2.22 | Low |
| 8 | Integration: webhook replay + git stall | 2.20, 2.21 | Medium |
| 9 | Integration: stat format string (SSH round-trip) | 3.6 | Medium |
| 10 | Unit: targeted gap tests (table above) | Multiple | Low |
