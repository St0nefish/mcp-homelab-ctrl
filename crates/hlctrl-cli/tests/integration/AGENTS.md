# hlctrl-cli VM integration tests — agent notes

## What lives here

- `cli.rs` — the **CLI binary smoke suite**: subprocess tests that run the real
  `hlctrl` binary to verify the things only observable end-to-end (exit codes,
  TUI/NDJSON/headless output-mode selection, arg-parse → backend wiring). These
  are the only tests in this crate that exercise the `hlctrl` binary itself.
- `privileges.rs` — `hlctrl privileges --check` against the guest's node helper.
- `main.rs` — the integration test target entry. Re-exports the shared harness
  as `common`: `pub mod common { pub use hlctrl_test_harness::{compose, helper, ssh, vm}; }`.
- `common/mod.rs` — thin re-export of the shared harness.

The compose-engine suites are in `crates/hlctrl-compose/tests/integration/`;
the node-helper suite and the connect-error tests are in
`crates/hlctrl-core/tests/integration/`. They test those engines, not the CLI.

## The VM harness is shared and lives elsewhere

This crate has no VM harness of its own. There is ONE harness:

- **Shared Rust harness:** `crates/hlctrl-test-harness` (`vm`, `ssh`, `compose`, `helper`
  modules) — dev-dependency of every integration suite.
- **VM lifecycle + CI driver:** top-level `integration/` (`vm-test.sh`, packer,
  cloud-init, `docker-compose.vm-test.yml`). That VM image has **ZFS (vdb),
  btrfs (vdc), and Docker**, is provisioned with the node helper, and runs the four suites (core, mcp, compose,
  cli) in the `ci-test` container — CI's slow tier runs them on the maintainer's KVM host (`.github/scripts/vm-suite.sh`); run them yourself with `integration/vm-local-test.sh` on a KVM host.

## Running

All tests are `#[ignore]` + `#[serial]` (need a live VM). The runner sets
`VM_GUEST_*` (and `HLCTRL_BIN` for `cli.rs`). Locally:

```bash
integration/vm-test.sh --boot
integration/vm-test.sh --wait-ssh
# then, with VM_GUEST_* exported (see integration/vm-test.sh run_test_local):
HLCTRL_BIN=target/debug/hlctrl cargo test -p hlctrl-cli --test integration -- --ignored --test-threads=1 --nocapture
integration/vm-test.sh --stop
```

Or `integration/vm-test.sh` with no args for the full local boot→test→teardown cycle.

## Note

`tests/integration.rs` (the `live_homelab` target) is a SEPARATE suite that runs
against a real deployment (a state repo in `HL_STATE_REPO` and reachable nodes; optional
`HL_TEST_SERVICE`), not the VM. Its tests are `#[ignore]`d and skip without `HL_STATE_REPO`.
Don't confuse the two.
