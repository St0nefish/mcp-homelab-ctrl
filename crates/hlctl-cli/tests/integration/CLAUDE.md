# hlctl-cli VM integration tests — Claude notes

## What lives here

- `cli.rs` — the **CLI binary smoke suite**: subprocess tests that run the real
  `hlctl` binary to verify the things only observable end-to-end (exit codes,
  TUI/NDJSON/headless output-mode selection, arg-parse → backend wiring). These
  are the only tests in this crate that exercise the `hlctl` binary itself.
- `main.rs` — the integration test target entry. Re-exports the shared harness
  as `common`: `pub mod common { pub use hlctl_test_harness::{vm, ssh, compose}; }`.
- `common/mod.rs` — thin re-export of the shared harness.

The compose/core **engine** integration tests that used to live here
(`scheduler`, `dispatch`, `discovery`, `lock`, `smoke`) were re-homed to
`crates/hlctl-compose/tests/integration/` and `crates/hlctl-core/tests/integration/`
— they test those engines, not the CLI.

## The VM harness is shared and lives elsewhere

This crate no longer has its own VM harness. There is ONE harness:

- **Shared Rust harness:** `crates/hlctl-test-harness` (`vm`, `ssh`, `compose`
  modules) — dev-dependency of every integration suite.
- **VM lifecycle + CI driver:** top-level `integration/` (`vm-test.sh`, packer,
  cloud-init, `docker-compose.vm-test.yml`). That VM image has **ZFS (vdb),
  btrfs (vdc), and Docker**, and runs all five suites (deploy, mcp, compose,
  core, cli) in the `ci-test` container — see `.gitea/workflows/release.yaml`.

## Running

All tests are `#[ignore]` + `#[serial]` (need a live VM). The runner sets
`VM_GUEST_*` (and `HLCTL_BIN` for `cli.rs`). Locally:

```bash
integration/vm-test.sh --boot
integration/vm-test.sh --wait-ssh
# then, with VM_GUEST_* exported (see integration/vm-test.sh run_test_local):
HLCTL_BIN=target/debug/hlctl cargo test -p hlctl-cli --test integration -- --ignored --test-threads=1 --nocapture
integration/vm-test.sh --stop
```

Or `integration/vm-test.sh` with no args for the full local boot→test→teardown cycle.

## Note

`tests/integration.rs` (the `live_homelab` target) is a SEPARATE suite that runs
against the real homelab via `HL_DATA_REPO` — not the CI VM. Don't confuse the two.
