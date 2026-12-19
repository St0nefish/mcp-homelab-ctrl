# Deep Code Review v2 — Post-Campaign Verification

> **Historical artifact.** Records a re-verification pass, dated 2026-06-09,
> of the 7-wave remediation campaign that followed
> `docs/decisions/deep-code-review.md` (same day). It reports 36 of 42
> tracked findings fixed and lists the
> residual/new defects that drove the campaign's Wave 8. It is a point-in-time
> snapshot, not a current assessment: the codebase has moved on considerably
> since (Wave 8, a `#42` test-harness pass, and an undocumented later
> review cycle — Waves A–E, landed 2026-06-10 — fixed most of what this
> document lists as open). Do not use it to judge the current state of the
> code.

**Date:** 2026-06-09
**Scope:** homelab-ctrl — verification of 7-wave remediation campaign (24 confirmed defects + cross-cutting themes + med/low tail)

---

## 1. Campaign Verification Summary

**6 prior defects are NOT fully fixed.** The campaign closed 36 of 42 tracked items. The headline is: the campaign was substantially successful but left one high-severity regression, two high-severity incomplete fixes, and three lower-severity incomplete fixes open.

| # | Area | Defect | Status | Evidence of Remaining Issue |
|---|------|--------|--------|----------------------------|
| 1 | deploy-pushval | 2.4 — PROJECT_BASE_PATH overridable by project .env | **REGRESSED** | `env_merger.rs::merge_env` — project env file is the last section appended; own doc comment confirms later sections override earlier ones; no filtering of `PROJECT_BASE_PATH` from project content was added |
| 2 | deploy-docker-health | 2.19 — sidecar run_probe_loop missing per-probe timeout | **PARTIAL** | `sidecar_hc.rs::run_probe_loop` calls `run_remote` bare with no `tokio::time::timeout`; `command_host_hc.rs::check` and `command_container_hc.rs::check` were fixed, sidecar was not |
| 3 | deploy-orchestration | 2.9 — setup-ssh TOFU empty stdout written to known_hosts | **PARTIAL** | `cli.rs::run` checks exit code only; `cli.rs::run` writes stdout to known_hosts with no emptiness guard on the TOFU path; `--expected-fingerprint` path is correct |
| 4 | deploy-pushval | rsync BatchMode=yes absent | **PARTIAL** | `ssh_push.rs::build_rsync_args` — keepalive options added but `BatchMode=yes` absent; no `--delete` flag added either |
| 5 | core-ssh-lock | 3.2 — lock release marks released before SSH call | **PARTIAL** | `lock.rs::release` — `released.swap(true)` fires before `release_remote`; transient SSH failure leaves lock stranded with no retry path |
| 6 | core-gitea-data | 2.13 — is_stale() treats bad timestamp as not-stale | **PARTIAL** | `lock.rs::is_stale` — `.unwrap_or(false)` means corrupted/null `acquired_at` is treated as live lock; safe-fail direction is `.unwrap_or(true)` |

All other 36 tracked defects are confirmed **fixed** with code-level evidence and regression tests.

---

## 2. New / Residual Confirmed Defects

These 4 findings are adversarially verified (`isReal=true`). They are candidates for Wave 8.

### High Severity

#### 2-N1: Sidecar `run_probe_loop` missing per-probe `tokio::time::timeout`

- **File:** `crates/hlctrl-deploy/src/healthcheck/sidecar_hc.rs::run_probe_loop`
- **Severity:** High
- **Category:** Incomplete fix (defect 2.19 fix not ported to sidecar runner)
- **Trigger:** Any `docker run` in a sidecar probe that blocks — image pull stall, Docker daemon hang mid-exec, or network partition after SSH connection is established. The deadline check in `run_probe_loop` only fires at loop-top; if `run_remote` never returns, the overall healthcheck deadline is silently exceeded and the deploy waits indefinitely.
- **Context:** `command_host_hc.rs::check` and `command_container_hc.rs::check` correctly wrap their `run_remote` calls in `tokio::time::timeout(remaining, ...)`. Sidecar is the sole outlier.

#### 2-N2: `PROJECT_BASE_PATH` overridable by project `.env` (defect 2.4 still live)

- **File:** `crates/hlctrl-deploy/src/env_merger.rs::merge_env`
- **Severity:** High
- **Category:** Incomplete fix / regression
- **Trigger:** A project `.env` file containing `PROJECT_BASE_PATH=/attacker/path`. The merged env file appends the project section last; when sourced by a shell the project value overrides the canonically-injected value, redirecting all path-dependent remote operations (chown, chmod, docker-compose working directory) to an arbitrary location. No filtering of `PROJECT_BASE_PATH` from project env content exists.

#### 2-N3: `run_home_tui` terminal-close infinite spin (2.6b regression twin)

- **File:** `crates/hlctrl-tui/src/lib.rs::run_home_tui`
- **Severity:** High
- **Category:** Incomplete fix (2.6b applied only to `run_tui`, not `run_home_tui`)
- **Trigger:** Closing the terminal window (SIGHUP/EOF) while the home picker is displayed. `input_stream.next()` resolves to `None`; the `if let Ok(Some(Ok(Event::Key(..))))` guard does not match, `app.quit` is never set, and the loop spins at near-zero latency in raw mode. The same path fires for `Ok(Some(Err(_)))`. `run_tui` was fixed via `event::next_event()` / `is_terminal_close()`; `run_home_tui`'s hand-rolled loop was not updated.

### Medium Severity

#### 2-N4: Orphan git subprocess on webhook pull timeout (no `kill_on_drop`)

- **File:** `crates/hlctrl-core/src/git.rs::run_git`
- **Severity:** Medium
- **Category:** Regression from campaign (2.20 fix released the write lock but not the subprocess)
- **Trigger:** An attacker with a valid `HL_DATA_WEBHOOK_SECRET` sends push deliveries with distinct UUIDs toward a network endpoint that stalls. Each delivery acquires the write lock, spawns `git pull`, and on 30-second timeout the lock releases (correct) but the git subprocess continues as an orphan (incorrect). `Command::kill_on_drop` defaults to `false`; `tokio`'s `ChildDropGuard` will not kill the process on future cancellation. Repeated stalling deliveries accumulate orphan processes up to OS limits. Other callers in the codebase correctly use `kill_on_drop(true)`.

---

## 3. Unverified Medium / Low Observations

The following findings were reported with high analytical confidence but were not individually adversarially verified. They are candidates for triage, not confirmed defects.

### Medium

| Area | Title | File:Line | Note |
|------|-------|-----------|------|
| deploy-storage | `delete_subvolume_tree` swallows `findmnt` SSH error → wrong nested paths | `btrfs.rs::delete_subvolume_tree` | `.unwrap_or_default()` on SSH result; wrong mount point causes downstream `btrfs subvolume delete` failures |
| deploy-storage | `delete_subvolume_tree` swallows `btrfs subvolume list` SSH error → skips nested deletes | `btrfs.rs::delete_subvolume_tree` | `.map(o.stdout).unwrap_or_default()` on SSH result; root delete then fails with ENOTEMPTY |
| deploy-orchestration | Rollback CLI: `docker compose up` exit code unchecked — false success | `cli.rs::run` | `Ok(_)` match accepts non-zero exit codes; equivalent paths in `deployment.rs::execute_rollback` and `deployment.rs::execute_git_rollback_with_client` check correctly |
| deploy-pushval | rsync missing `--delete` — stale remote files never pruned | `ssh_push.rs::build_rsync_args` | Successive deploys accumulate stale files, configs, obsolete overrides on remote |
| deploy-pushval | rsync standalone SSH transport missing `BatchMode=yes` | `ssh_push.rs::build_rsync_args` | Hangs indefinitely on password prompt when key-based auth not configured (carry-over from partial fix) |
| core-ssh-lock | `release()` marks lock released before SSH call — no retry on transient failure | `lock.rs::release` | Already in section 1 as partial; medium-severity residual |
| core-gitea-data | `is_stale()` treats unparseable `acquired_at` as not-stale | `lock.rs::is_stale` | Already in section 1 as partial; safe-fail direction is `.unwrap_or(true)` |
| compose-model | `ComposeCmd::Rmi` omits reverse dependency ordering | `model.rs::needs_reverse_deps` | `Rmi` = `docker compose down --rmi all`; `needs_reverse_deps()` returns false; parallel Rmi can cause ENOTEMPTY on shared networks/volumes |
| deploy-docker-health | `docker_hc` filter edge case: non-target containers disappear without fast-exit | `docker_hc.rs::check` | Low-impact (eventually times out correctly); behavior differs from documented crash-before-healthy fast-exit |

### Low

| Area | Title | File:Line | Note |
|------|-------|-----------|------|
| deploy-storage | `btrfs rollback_one`: misleading comment on `snapshot_full_path` (logic correct) | `btrfs.rs::rollback_one` | Documentation hazard only; current behavior is correct |
| deploy-pushval | `report.rs` writes timestamped files non-atomically | `report.rs::write_to_dir` | Orphaned `.json` without `.html` on kill between writes; `latest.*` symlinks are atomic |
| deploy-docker-health | Sidecar last-attempt message rewrite fragile literal match | `sidecar_hc.rs::check` | `strip_prefix` on literal string; no panic, but garbled operator message on timing race |
| core-ssh-lock | `get_or_connect` dead-code `if dead { }` branch always false | `ssh_pool.rs::get_or_connect` | `guard.is_none()` always false in that branch; acknowledged in comment |
| core-ssh-lock | `run_remote_streaming` leaks session when `Arc::try_unwrap` fails | `ssh.rs::run_remote_streaming` | Spurious reconnects; functionally recoverable |
| core-gitea-data | `validate_identifier` + `Regex::new` double-check redundant, allocates per-call | `gitea.rs::validate_identifier` | Performance only; no correctness impact |
| core-gitea-data | `frontmatter` parse: hardcoded `+4` offset assumes LF-only line endings | `frontmatter.rs::parse` | Generated files always LF; externally authored CRLF files get stray `\r` in body |
| compose-scheduler | `Skipped` targets do not emit `RunEvent::Completed` | `scheduler.rs::run` | Future consumers counting only `Completed` receive fewer events than target count |
| compose-model | `parse_find_output` `strip_prefix` false-matches sibling directories sharing path prefix | `discovery.rs::parse_find_output` | Accidentally saved by filename guard; fix is to strip with trailing `/` |
| tui | `event.rs` redundant double-call to `as_mouse()` inside select arm | `event.rs::next_event` | Not a correctness bug; easy to fix with `if let Some(mouse)` pattern |
| mcp | Replay protection bypassed when `X-Gitea-Delivery` header absent | `webhook.rs::verify_and_decide` | Requires capturing a real HMAC-valid delivery and stripping the header; low practical risk |

---

## 4. Verdict

**Wave 8 is warranted.** The campaign achieved a strong majority of its goals — 36 of 42 tracked items are closed with code evidence and regression tests — but three high-severity issues remain open: `PROJECT_BASE_PATH` is still overridable by a project's own `.env` file (a security regression the campaign explicitly targeted and marked fixed), the sidecar health-checker can block a deploy indefinitely on a hung `docker run` (an incomplete port of the 2.19 timeout fix), and `run_home_tui` will spin at 100% CPU in raw terminal mode on SIGHUP (an incomplete port of the 2.6b terminal-close fix). Beyond the carryover partial fixes, two new high-severity confirmed defects were discovered: the same `PROJECT_BASE_PATH` regression (already counted above) and the orphan git subprocess accumulation under adversarial webhook replay. The unverified tail contains two additional medium-severity items with high analytical confidence — `ComposeCmd::Rmi` running in parallel without reverse-dependency ordering can corrupt shared Docker networks/volumes, and the rollback CLI silently reports success when `docker compose up` exits non-zero — both of which are plausibly reachable in normal operations. The codebase is not production-ready at the security and reliability bar the original campaign set. A focused Wave 8 should prioritize: (1) `env_merger.rs` PROJECT_BASE_PATH stripping, (2) `sidecar_hc.rs` timeout wrapper, (3) `run_home_tui` terminal-close exit, (4) `git.rs` `kill_on_drop(true)`, (5) `Rmi` reverse-dep ordering, and (6) rollback CLI exit-code check. The remaining low/medium tail items (lock release retry, `is_stale` safe-fail direction, rsync `--delete`/`BatchMode`, `btrfs` SSH error swallowing) should be scheduled for Wave 8 or a follow-on hardening pass, as they represent correctness and reliability gaps below the immediate security bar.
