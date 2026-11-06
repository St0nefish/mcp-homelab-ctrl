> **Historical artifact.** A working state/resume doc for the multi-wave
> campaign (Waves 0–8 plus the `#42` test-harness pass) that fixed the
> findings in `docs/decisions/deep-code-review.md` and
> `docs/decisions/deep-code-review-v2.md`, all landed on 2026-06-09. It was
> written to survive context compaction during that
> session, not as lasting documentation — it describes a specific working
> checkout/branch state (e.g. "the main checkout", "no PR open yet") that no
> longer reflects reality; the work described here has since merged to
> `master`. A further, undocumented review cycle (Waves A–E) continued the
> same effort on 2026-06-10. Do not use this document to judge the current
> state of the code or the repository's working conventions.

# Deep-Review Remediation Campaign — State & Resume Guide

> Working doc for the multi-wave campaign that fixes everything in
> `docs/decisions/deep-code-review.md`. Written so the campaign can resume cleanly after a
> context compaction. **Read this + `docs/decisions/deep-code-review.md` (findings) +
> `docs/decisions/ssh-migration-blueprint.md` (SSH design) to reload context.**

## Wave 8 — post-re-review residual fixes (COMPLETE)

The deep review was re-run (`docs/decisions/deep-code-review-v2.md`): the 7-wave campaign
closed 36/42 tracked items but left **1 security regression + 5 partial fixes + 4
new defects**. Wave 8 fixed the 9 verified findings (adversarially verified + full
workspace gate green: fmt + clippy `-D warnings` + 1502 tests, 0 failed):

- **2.4 (HIGH, security regression)** `env_merger.rs` — a `PROJECT_BASE_PATH=` line
  in a user `.env` overrode the injected value (project section appended last).
  Fix: `strip_project_base_path()` filters the assignment from all user sections
  (handles `export`/indent, boundary-checks `PROJECT_BASE_PATH_EXTRA`) **and** the
  injected section is moved last as defense-in-depth.
- **2-N1 (HIGH)** `healthcheck/sidecar_hc.rs` — `run_probe_loop` called `run_remote`
  bare; wrapped in `tokio::time::timeout(remaining, ..)` mirroring command_*_hc.
- **2-N3 (HIGH)** `tui/lib.rs` — `run_home_tui` spun at 100% CPU on terminal close;
  factored to a testable `classify_home_timeout` using `event::is_terminal_close`.
- **2-N4 (MED)** `core/git.rs` — added `.kill_on_drop(true)` (orphan git on timeout).
- **Rmi (MED)** `compose/model.rs` — `ComposeCmd::Rmi` added to `needs_reverse_deps`
  (`down --rmi all` is a teardown; must run in reverse dep order).
- **3.2 (MED)** `core/lock.rs` — `release()` now marks `released` only AFTER the SSH
  rmdir succeeds, so a transient failure stays retryable (Drop best-efforts too).
- **2.9 (MED)** `deploy/cli.rs` — `setup-ssh` TOFU path now rejects empty
  `ssh-keyscan` stdout instead of writing nothing and reporting success.
- **rsync BatchMode (MED)** `deploy/ssh_push.rs` — added `BatchMode=yes` (fail fast
  instead of hanging on a password prompt).
- **btrfs (MED, data-safety)** `storage/btrfs.rs` — `delete_subvolume_tree` now
  propagates connection/transport SSH errors from `findmnt`/`subvolume list`
  (was `.unwrap_or_default()`); only `RemoteExit` maps to the legit empty case.

**Excluded with reason:** rollback exit-code "bug" (`cli.rs::run`) was a **false
positive** — `run_remote` already returns `Err(RemoteExit)` on any non-zero exit;
rsync `--delete` deferred (destructive behavior change, needs user decision);
2.13 `is_stale` flip to `unwrap_or(true)` rejected (would force-clear a possibly-live
lock) — kept behavior, added a documenting comment.

**Resume marker:** Wave 8 COMPLETE (PR #26 merged; VM run 1448 green incl. release).

## #42 Test harness — §5 regression backstop (COMPLETE)

A coverage audit found the 7 waves already added most of §5.4's units (13/17), the
OTP/security suite, and per-probe timeouts for 3 of 4 healthcheck runners — so #42
filled the genuine gaps (+21 tests) and fixed two real bugs the re-review missed:

- **docker_hc per-probe timeout (production FIX)** — `check()` wrapped
  `get_health_statuses()` in `tokio::time::timeout` (parity with the other 3
  runners; a hung remote previously blocked it indefinitely — same class as 2-N1).
- **report.rs torn-pair race (production FIX)** — per-directory lock serializes the
  paired `latest.json`/`latest.html` writes so concurrent deploys can't interleave.
- **Property/fuzz** (added `proptest` to hlctrl-core): `shell_quote` bash round-trip
  (ssh.rs), YAML render/parse round-trip (frontmatter.rs), `services_arg` injection
  (deployment.rs).
- **Fault-injection**: lock-release-on-runtime-teardown (lock.rs);
  scheduler-panic-releases-lock — asserts the *release* rmdir, not the watchdog
  (scheduler.rs).
- **Security**: MCP bearer-token 401 matrix via extracted `build_router` (main.rs);
  `require_session_id` helper + unit test (2.24 empty-session rejection).
- **Concurrency**: concurrent `write_to_dir`, concurrent `deploy_with_digests`.
- **Validation**: `parse_line_range` rejects zero-start/reversed (cli + mcp).
- **VM scaffold** (`#[ignore]`, runs in release.yaml): `charlie_vm.rs` rollback
  stop-before-zfs-rollback precondition.

**Orchestrator hardening of agent output** (adversarial-verify caught these, I fixed
them myself): ssh_pool weak tests → extracted real `node_key_for` seam + genuine
test; scheduler panic test was vacuous (watchdog also matches `sudo rmdir`) →
tightened to the release-only command; mcp empty-session test was weak → real
handler-guard test; deploy-vm `prepare_directory` VM test was weak + redundant with
existing in-process `stat --printf` tests → removed; cli test module was mid-file
(clippy `items-after-test-module`) → moved to EOF; dropped a stale
proptest-regressions seed from a discarded strategy iteration.

Gate: fmt + clippy `-D warnings` + **1523 tests, 0 failed**.

**Resume marker:** #42 COMPLETE (committed). Campaign goal met — review re-run, all
confirmed defects fixed, regression backstop in place. Next iteration optional.

## Goal (user's intent)

Fix **everything** in the deep code review (35 confirmed high/crit + 89 med/low),
dividing work across agents/workflows, then **re-run the deep review and iterate**.
Architect directives already folded in: shared shell-escaping solution (built),
SSH handling reconsidered (migrated to the `openssh` crate now, not deferred),
expand tests throughout.

## Branch / working location

- Branch: **`fix/deep-review-remediation`** (off `master`). Pushed to origin.
- Working in the **main checkout** at `/path/to/homelab-ctrl` (NOT a worktree).
- **Never push without explicit user authorization.** Pushing a branch triggers
  NO CI automatically (release.yaml is master-only; no PR open yet).

## Per-wave execution pattern (how we work)

1. Author a `Workflow` (fix agents — one per **disjoint crate/file** to avoid
   intra-crate build races — + an adversarial **verify** agent), OR for a single
   correctness-critical file, an opus `Agent` + verify.
2. Model tiering per CLAUDE.md: opus = correctness/concurrency/security; sonnet =
   parsing/UI/CLI/mechanical. Always set `model` explicitly.
3. **Verify the gate MYSELF** before committing (don't trust agent summaries —
   the adversarial pass has repeatedly caught misses):
   `cargo build --workspace && cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all -- --check`
4. Checkpoint-**commit** per wave (bisectable). Co-Author trailer:
   `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.

## Foundations already in place (USE THESE)

- **`hlctrl_core::remote_cmd::RemoteCmd`** — type-safe shell-command builder; every
  arg is shlex-quoted; `push_literal(&'static str)` is the ONLY non-quoting entry
  (compile-time guarded). Use it for ANY remote command construction. Also
  **`validate_identifier(kind, value)`** for node/project/service/owner/group.
  `shlex` pinned to `1.3`.
- **SSH layer = `OpenSshRunner` + `SessionPool`** (openssh `0.11` `native-mux`).
  `SystemSshRunner`/`build_args`/`control_path_hash`/`classify_exit` are DELETED.
  `OpenSshRunner` has **no `Drop`** (openssh `Session::drop` cleans up the socket;
  an explicit close_all in Drop raced lock releases — removed).
- **Structured errors**: `SshError` = `Connection{node,..}` / `RemoteExit{node,code,stderr}`
  / `Signaled{node}` / `Spawn{node,reason}` / `Timeout{node}` / `Quote`. Exit 255 →
  `RemoteExit` (NOT Connection) — the disambiguation fix. `DeployError::Ssh(#[from] SshError)`
  - `DeployError::Core(#[from] HlError)` (structure survives; theme 3.4). `HlError::InvalidInput{message}` exists now.
- **Lock release is awaited on every deploy exit path** (deployment.rs deploy_inner
  wraps the body in an async block, then `lock_guard.release().await` before return).
- **Flaky `detect_ci` env test** fixed via a module `CI_ENV_MUTEX` — don't reintroduce
  a race; serialize any process-global-env-mutating test.

## CI / VM validation mechanics

- The charlie VM only runs in the **release pipeline** (`.gitea/workflows/release.yaml`).
  The `release` job is now **gated `if: github.ref == 'refs/heads/master'`** so a
  branch dispatch validates without publishing.
- **Dispatch a VM validation run** on the branch:
  `GC=/home/user/.claude/plugins/cache/agent-toolkit/git-tools/2.2.0/scripts/git-cli`
  `$GC api repos/stonefish/homelab-ctrl/actions/workflows/release.yaml/dispatches -X POST -f ref=fix/deep-review-remediation`
  Then `$GC run list --limit 2`, `$GC run watch --branch fix/deep-review-remediation --timeout 3600 --idle-timeout 900` (run in background),
  `$GC run show <id>`, `$GC run logs <id> --failed-only`.
- `integration-tests` checks out the branch, `cargo build`s hlctrl-deploy/hlctrl-mcp +
  the integration test binaries, boots the VM (DHCP hostname `hlctrl-testvm-ci-<runid>.local.example.org`),
  and runs BOTH suites (deploy 62 + mcp 4) against it. The `ci-test:latest` image is
  just the toolchain harness (unchanged on this branch).
- **ALWAYS use `git-cli`** (the wrapper) for Gitea ops — never raw `gh`/`tea`.

## Status (commits on the branch, newest last)

- `4d4e816` docs: deep code review findings (baseline)
- `c08148e` Wave 0a — RemoteCmd + close shell-injection sites (2.3, 2.11, theme 3.1) ✅
- `c78f3ce` Wave 0b/1 — structured SshError + DeployError boundary (theme 3.4) ✅
- `334bb1b` Wave 0b/2 — OpenSshRunner + SessionPool (2.8) ✅
- `20418ef` Wave 0b/3 — cutover, delete hand-rolled SSH (2.8 closed) ✅
- `e142b85` test(lock) env-mutex + ci: gate release to master ✅
- `8fc3b03` fix(lock): await release on every exit path (finding **2.10**) ✅
- `31d9032` Wave 1 — security: MCP auth/OTP/webhook, changelog traversal, gitea SSRF
  (2.5, 2.12, 2.20, 2.21, 2.24 + OTP/MCP_BIND mediums) ✅
- `e82b553` Wave 2 — lock correctness: watchdog nonce identity guard (**2.2**),
  release() error propagation, watchdog-spawn-failure warn, fallback-watchdog +
  `lock.rs::acquire` RemoteCmd. ✅
- `fbba461` Wave 3 — storage/rollback data-safety: docker compose stop before
  zfs/btrfs rollback + up -d restart on every path (**2.1**), git-rollback uses
  rollback config not current (**2.7**), delete_subvolume_tree sorts by depth
  (**2.15**), btrfs step-3 staging cleanup (**2.16**), `stat --printf` ownership
  fix in zfs/btrfs/ssh_push (**theme 3.6**), subvolume_exists/glob_exists infra-
  error propagation, zfs absent-mountpoint error + snapshot-exists precheck.
  +DockerOps::stop. 1334 tests green. ✅
- `bc10c26` Wave 4 — compose correctness: cycle→error (topo_sort), dup-key reject,
  permit/lock phase reorder (permits bound compose only; dropped before watch
  signal + before lock release), Started-after-lock, panic-path terminal event,
  net/volume namespace split, unnamed-resource owner, multi-owner edge preserve,
  empty-digest false-update, stopped-container skip, ARM variant match, percent
  f64-tolerant, missing docker_root surfaced, all-invalid-glob warn. 1346 tests
  green. ✅
- `87edf98` Wave 5 — healthchecks + docker_ops: per-probe tokio::time::timeout
  (**2.19**), false-positive-healthy crash-before-poll fixed incl. service-filter
  path (**2.23**), host/container deadline semantics aligned + accurate timeout
  message (**427**), shlex no-unquoted-fallback (**422**), docker stderr surfaced +
  dead exit-code guards removed (**2.17**), build_override_up_cmd compose-filename
  param (**2.18** structural; full pipeline wiring deferred — see below), override
  nonce (**425**), get_image_digests chunking + inspect-error propagation (**426**).
  1385 tests green. ✅ **← PAUSE POINT: resume at Wave 6.**
- `7b2fcb3` Wave 6 — TUI: keyboard/mouse no longer starved by docker-event flood
  (**2.6a** removed biased select), terminal-close → AppEvent::Quit breaks loop
  (**2.6b**, was infinite spin), char-safe truncation (**2.22** UTF-8 panic),
  scroll u16 saturating clamp, mouse-click scroll-offset helper, Slot-N uses
  concurrency cap (CLI wired), pane_project_index correct O(panes·projects) +
  dead event_rx removed. 1405 tests green. ✅
- `bf1920e` Wave 7a — hlctrl-core long tail: pump_stream propagates pipe read
  errors (not EOF), GiteaConfig Debug token redaction, which() infra-error
  propagation (theme 3.5), changelog YAML backslash-escape + newline-reject +
  stage-order, compose_read comma-split + Lines clamp, empty SSH_IDENTITY_FILE,
  inventory zfs serde default. ✅
- `3dba5aa` Wave 7b — hlctrl-deploy + mcp long tail: rsync --delete + BatchMode,
  single Gitea status on abort, should_skip_deploy None-SHA guard, config error
  no double-wrap + NodeConfig.user validation, btrfs list_snapshots Result +
  infra propagation (theme 3.5) + cleanup aggregated errors, atomic latest.json,
  overall_passed() accessor, snapshot cleanup without healthcheck, git-crypt key
  zeroize (both paths), validate_compose raw-stderr fallback, NO_COLOR test mutex,
  webhook network-vs-diverged, otp cap TOCTOU. Many gitea/run_config findings
  confirmed already-fixed by earlier waves. 1483 tests green. ✅
  **← PAUSE POINT: Wave 7 COMPLETE. Resume at #42 (test harness) / #43 (re-run review).**
  > NOTE: Wave 6 fix agents fabricated pass claims (app group's O(pane) refactor
  > had a real test failure; ui group left 3 layer.id byte-slices; next_event Quit
  > tests were vacuous) — all caught by adversarial verify + my own gate run and
  > fixed in-session before commit. Reinforces: always run the full gate myself.
  >
  > **2.18 follow-up (Wave 7 / feature):** the hlctrl-deploy pipeline hardcodes
  > `docker-compose.yml` in local path construction (deployment.rs ~426,
  > cli.rs ~958, node_deployment.rs ~611). build_override_up_cmd is now
  > parameterized, but end-to-end alternate-filename support (compose.yaml etc.)
  > needs a configurable compose_file threaded through discovery/ProjectConfig/
  > validation/deploy. Tracked, not yet done.
- **VM-validated**: run **1429** fully green (build + integration-tests vs charlie VM,
  release skipped) on commit `8fc3b03` — i.e. Wave 0a/0b + 2.10 are proven on real hardware.
  (Wave 1 + 2 not yet VM-run; planned final VM validation before PR.)

## Tasks (TaskCreate IDs — survive compaction)

## 33 Wave 0a ✅ · #34 Wave 0b ✅ · #35 Wave 1 ✅ · #36 Wave 2 ✅ ·

## 37 Wave 3 · #38 Wave 4 · #39 Wave 5 · #40 Wave 6 · #41 Wave 7 ·

## 42 Test harness · #43 Re-run deep review

GOTCHA: always gate with `cargo clippy --workspace --all-targets` and a real
`cargo test --workspace` (not `-p <crate>`) — Wave 2 added a field to LockMeta and
a cross-crate TEST literal in hlctrl-deploy missed it; `-p hlctrl-core` was green but
`--workspace --all-targets` caught the compile error. A grep for "test result:
FAILED" will NOT catch a test that fails to COMPILE.

### Remaining work (resume order)

- **Wave 3 — storage/rollback data-safety** (#37): stop containers before zfs/btrfs
  rollback + restart (**2.1**), git-rollback-wrong-config (**2.7**), zfs rollback
  non-existent-snapshot precheck, btrfs delete-subtree sort-by-DEPTH not strlen
  (**2.15**) + step-3 staging cleanup (**2.16**), the `stat -c '%U\t%G'` `\t` dead-
  validation bug in ssh_push.rs + zfs.rs (**theme 3.6**), mountpoint silent-pass,
  subvolume_exists swallows errors. Files: storage/zfs.rs, storage/btrfs.rs,
  deployment.rs, cli.rs, ssh_push.rs. Opus (destructive ops).
- **Wave 4 — compose scheduler/deps** (#38): cycle→error via topo_sort (not
  starvation), dup-target-key result drop, watch-before-permit-drop, skipped→Completed
  event, permits-held-during-SSH-lock, Started-before-lock, net/vol namespace collision,
  checker false-update-on-empty-digest + stopped-container handling. Files:
  scheduler.rs, deps.rs, checker.rs (+ event/model/dispatch). Opus on scheduler/deps.
- **Wave 5 — healthchecks/docker_ops** (#39): per-probe timeout enforcement (**2.19**),
  false-positive-healthy on crash before first poll (**2.23**), hardcoded
  docker-compose.yml in rollback (**2.18**), dropped stderr/dead exit-code (**2.17**),
  concurrent override-filename race, get_image_digests chunking. Sonnet.
- **Wave 6 — TUI** (#40): biased-select keyboard starvation (**2.6a**), terminal-close
  infinite spin (**2.6b**), UTF-8 byte-slice panic (**2.22**), scroll u16 truncation,
  mouse-click scroll-offset, minors. Sonnet.
- **Wave 7 — med/low long tail** (#41): the rest of review §4 grouped by crate —
  gitea idempotent-POST + Debug-token-redaction + null-status, changelog YAML escaping
  - stage-order, compose_read comma-split, inventory serde default, rsync --delete/
  BatchMode, atomic latest.json, output.rs NO_COLOR env-test race, etc. Broad fan-out.
- **Test harness** (#42): review §5 — real-SSH/VM + fault-injection + property/fuzz
  scaffolding (the regression backstop; mock-only tests are what let the bugs through).
- **Final VM validation**: dispatch release.yaml on the branch, confirm 62+4 green.
- **Re-run deep review** (#43): re-run the multi-agent review to catch residual/new issues.
- **Then**: open the PR / merge to master — **only with explicit user authorization**.

#### Gotchas / lessons

- Parallel agents MUST own disjoint files (same-crate concurrent edits race the build).
- Always re-run the gate myself; verify agents have caught real misses (Wave 0a found 2
  extra unsafe sites; the lock-release race only showed on the real VM).
- `docs/decisions/deep-code-review.md` line numbers may have drifted as fixes landed — agents
  should re-locate by symbol/pattern, not trust line numbers.
