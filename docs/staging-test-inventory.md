# Inherited test assets (staging/) — adoption manifest

Captured during **P0 (0c)** right after vendoring `homelab-deployer` and
`docker-compose-controller` into `staging/` via `git subtree`. This is the map for
P2/P3: **adopt these test assets rather than rewrite them.** Paths are relative to the
repo root and will move as the absorption proceeds.

## `staging/homelab-deployer/` — the high-value test suite

Heavily tested: **~1,057 inline unit-test annotations across 27 source files** plus
**61 `#[ignore]`d VM-backed integration tests across 10 files**. This is the suite the
plan calls out to preserve, especially around the deploy lock, SSH, and gitea client.

### Integration tests (`tests/integration/`) — one `[[test]]` binary `integration`

All `#[ignore]` + `#[serial]` (need a live QEMU VM with ZFS+Btrfs+Docker):

- `main.rs` — mod-decl entry point
- `smoke.rs` (4) — SSH reachability, ZFS/Btrfs/Docker availability
- `cli.rs` (7) — validate-compose, dry-run, SSH keyscan/fingerprint, deploy-node dry-run + abort/skip
- `deployment.rs` (1) — `test_deployment_lifecycle_zfs` full E2E ZFS lifecycle
- `multi_backend.rs` (11) — ZFS/Btrfs/dir deploys, webapp layouts, env cascade, service filter, disabled project, SSH healthcheck
- `btrfs.rs` (8) / `zfs.rs` (10) — subvolume/dataset create/validate/nested, snapshots, rollback, retention
- `lifecycle_tests.rs` (4) — git rollback, btrfs rollback, SSH-healthcheck-failure→rollback, priority ordering
- `error_scenarios.rs` (6) — permission denied, healthcheck timeout, rsync failure, SSH refused, malformed JSON, partial compose start
- `healthcheck_types.rs` (5) — sidecar, command-container, per-service healthcheck list
- `status_list_rollback.rs` (5) — status/list/rollback subcommands E2E

**Common helpers** (`tests/integration/common/`): `vm.rs` (`VmNode` singleton, `wait_for_ssh`,
`validate_infrastructure`), `ssh.rs` (`ssh()/ssh_check()/poll_until()`), `deploy.rs`
(`run_deploy_project/_node/_cmd` container wrappers), `fixtures.rs` (RAII `ZfsPool`/`BtrfsMount`/`DirBase`).

### Inline unit tests — notable concentrations

| File | ~count | Coverage |
|---|---|---|
| `src/config.rs` | 187 | config + healthcheck discriminators, snapshot validation, fixture round-trip |
| `src/cli.rs` | 93 | arg parsing, subcommand dispatch |
| `src/deployment.rs` | 71 | healthcheck timeout, error messages |
| `src/ssh.rs` | 63 (+2 proptest) | client creation, run success/fail, rsync opts, control-dir perms, error classification, shell-quoting |
| `src/docker.rs` | 59 | docker command wrapping |
| `src/gitea.rs` | 50 | **deploy-lock HTTP protocol** — wiremock create/close/skip-when-locked, query-param validation |
| `src/storage/{btrfs,zfs,directory}.rs` | 46/35/12 | subvolume/dataset/snapshot/rollback/retention |
| `src/env_merger.rs` | 42 (+proptest) | env-file cascade merge |
| `src/healthcheck/*` | ~94 total | docker/sidecar/command-host/command-container polling |
| `src/node_deployment.rs` | 27 | `group_by_priority` bucketing/ordering |
| `src/git.rs` | 27 | fetch/checkout/rollback |

### Fixtures

- **Unit** `tests/fixtures/` — `global.env` + `nodes/test-node/` with 7 `test-app-*` projects
  (basic, broken, disabled, healthcheck, healthcheck-ssh, priority, with-env), each `deploy.json` + compose.
- **Integration** `tests/integration/fixtures/` — scenario dirs: `multi-backend/`, `error-scenarios/`,
  `lifecycle_tests` (`*-rollback`/`*-broken`), `priority-ordering/`, `node-abort/`,
  `project-v{1,2,2-broken}/`, `zfs-retention/`, `malformed-json/`.
- **VM provisioning** `tests/integration/cloud-init/` (`meta-data.yaml`, `user-data.yaml.j2`).

### Harness / infra

- **dev-deps:** `proptest`, `assert_cmd`, `predicates`, `wiremock`, `tokio` (rt+macros), `serial_test`.
- **helper:** `src/test_utils.rs` — `MockCommandRunner`/`MockResponse`, `mock_ssh_client()` (exported).
- **VM scripts:** `tests/integration/vm-test.sh`, `vm-local-*.sh`, `qemu/launch-vm.sh`+`wait-for-ssh.sh`,
  `packer/base-image.pkr.hcl` (+ provision/cleanup), `ci-test-image/Dockerfile`, `run-integration-tests.sh`.
- **CI:** `ci.yaml` PR gate = clippy + `test --lib` + `--test integration --no-run` + jq/PyYAML fixture
  validation; `release.yaml` boots the QEMU VM and runs `--test integration --ignored` in the ci-test image.

### Highest-value for the deploy-lock work (this branch's origin)

- `src/gitea.rs` (50) — the **only** tests exercising the deploy-lock HTTP protocol (wiremock-backed,
  serialized via a static Mutex). Directly relevant to lock unification (P3).
- `src/ssh.rs` (63 + proptest) — error classification (exit-255), option-string injection safety,
  rsync sudo+chown, control-socket path hashing, host-key modes.
- VM-backed deploy-flow: `lifecycle_tests.rs`, `deployment.rs`, `multi_backend.rs`, `status_list_rollback.rs`.

## `staging/docker-compose-controller/` — unit-only

**~276 inline unit-test annotations across 16 files; no `tests/` dir, no `#[ignore]`d tests.**

| File | ~count | Coverage |
|---|---|---|
| `src/tui/mod.rs` | 46 | TUI state machine: progress, selection nav, focus cycle, scroll/page, event handling |
| `src/tui/event.rs` | 29 | event parsing/dispatch |
| `src/cli.rs` | 28 | arg parsing |
| `src/deps.rs` | 27 | **compose dep graph** — `depends_on` short/long, external nets/volumes, cross-project shared resources, include-filter, missing-file |
| `src/tui/home.rs` | 26 | home pane state |
| `src/checker.rs` | 21 | image staleness — digest compare, stale/current/pinned, registry-error |
| `src/docker.rs` | 16 | docker command construction |
| `src/runner.rs` | 14 | compose runner lifecycle |
| `src/discovery.rs` | 8 | compose-file discovery — filename priority, depth limits, sort, ignore-dirs |
| `src/{filter,json,config,user_config,notify,tui/widgets}.rs` | ~46 | filter logic, JSON output, config, notifications, widgets |

- **Fixtures:** `testbed/` — 6 `busybox` compose files (app-api, app-web, infra-cache, infra-db,
  standalone, worker) simulating a multi-project stack; manual dev harness, **not** wired into `cargo test`.
- **dev-deps:** `tempfile` only.
- **CI:** `ci.yaml` = `cargo check/clippy/test --locked` on `rust-latest`, version-bump gate, auto-merge/tag/publish.
- **Highest-value:** `src/deps.rs` (27) + `src/discovery.rs` (8) — the compose graph logic feeding
  `runner.rs`, central to P2's `hlctl-compose` scheduler; `src/tui/mod.rs` (46) for `hlctl-tui`.
