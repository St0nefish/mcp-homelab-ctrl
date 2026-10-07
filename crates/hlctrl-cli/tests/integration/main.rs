//! VM integration test entry point for the hlctrl CLI binary.
//!
//! These tests require a live QEMU VM with Docker.  They are ALL marked
//! `#[ignore]` and must be run explicitly via the shell harness:
//!
//! ```text
//! ./tests/integration/vm-local-test.sh
//! # or directly:
//! cargo test -p hlctrl-cli --test integration -- --ignored --test-threads=1
//! ```
//!
//! The engine itself connects to the node helper as `VM_HELPER_USER` (default
//! `hlctrl`); projects live in the helper policy's `itest` root.
//!
//! Required environment variables (set by `vm-test.sh` / `vm-local-test.sh`):
//! - `VM_GUEST_ADDR`    — IP or hostname of the QEMU guest
//! - `VM_GUEST_PORT`    — SSH port on the guest
//! - `VM_GUEST_USER`    — SSH login user for guest setup (default: `deployer`)
//! - `VM_GUEST_SSH_KEY` — path to the private key for VM access
//!
//! Every test is additionally `#[serial]` (single global group): they all share
//! one VM and one Docker daemon, so they must never run concurrently even if the
//! thread count is raised.

// Suppress dead_code warnings for helper functions that are defined in `common`
// but only consumed by a subset of the test modules.  Without this, `-D warnings`
// would fail during --no-run compilation.
#![allow(dead_code)]

pub mod common {
    pub use hlctrl_test_harness::{compose, helper, ssh, vm};
}

mod cli;
mod privileges;
