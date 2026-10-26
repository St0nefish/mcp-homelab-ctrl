//! VM integration test entry point for the hlctrl-compose engine.
//!
//! These tests require a live QEMU VM with Docker.  They are ALL marked
//! `#[ignore]` and must be run explicitly:
//!
//! ```text
//! cargo test -p hlctrl-compose --test integration -- --ignored --test-threads=1
//! ```
//!
//! The engine itself connects to the node helper as `VM_HELPER_USER` (default
//! `hlctrl`); projects live in the helper policy's `itest` root.
//!
//! Required environment variables:
//! - `VM_GUEST_ADDR`    — IP or hostname of the QEMU guest
//! - `VM_GUEST_PORT`    — SSH port on the guest
//! - `VM_GUEST_USER`    — SSH login user for guest setup (default: `deployer`)
//! - `VM_GUEST_SSH_KEY` — path to the private key for VM access
//!
//! Every test is `#[ignore]` and either `#[serial]` or `#[parallel]` (`serial_test`, the
//! default group). The scheduler and dispatch tests are `#[parallel]`: each one works only on
//! its own uniquely named projects, containers and networks (no name is a substring of
//! another, which `ProjectDir`'s `docker ps --filter name=` cleanup relies on), and they
//! assert on those alone, never on the guest as a whole. They run together, up to
//! `--test-threads`, but never alongside a `#[serial]` test (the discovery and smoke tests,
//! which look at the shared projects root). A new test that touches guest-wide state, or
//! whose names overlap another's, must be `#[serial]`.

// Suppress dead_code warnings for helper functions that are defined in `common`
// but only consumed by a subset of the test modules.  Without this, `-D warnings`
// would fail during --no-run compilation.
#![allow(dead_code)]

pub mod common {
    pub use hlctrl_test_harness::{compose, ssh, vm};
}

mod discovery;
mod dispatch;
mod scheduler;
mod smoke;
