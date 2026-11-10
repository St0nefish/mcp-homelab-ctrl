//! VM integration test entry point for hlctrl-core.
//!
//! These tests require a live QEMU VM with Docker.  They are ALL marked
//! `#[ignore]` and must be run explicitly:
//!
//! ```text
//! cargo test -p hlctrl-core --test integration -- --ignored --test-threads=1
//! ```
//!
//! Required environment variables:
//! - `VM_GUEST_ADDR`    — IP or hostname of the QEMU guest
//! - `VM_GUEST_PORT`    — SSH port on the guest
//! - `VM_GUEST_USER`    — SSH login user (default: `deployer`)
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

mod connect_errors;
mod helper_adversarial;
mod helper_baseline;
mod helper_happy;
mod helper_lifecycle;
mod helper_util;
