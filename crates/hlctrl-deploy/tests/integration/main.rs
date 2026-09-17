//! Integration test entry point for the `hlctrl-deploy` binary.
//!
//! These tests require a live QEMU VM with Docker, ZFS, and btrfs.
//! All tests are `#[ignore]`-gated and must be run explicitly:
//!
//! ```text
//! cargo test -p hlctrl-deploy --test integration -- --ignored --test-threads=1
//! ```
//!
//! Required environment variables:
//! - `VM_GUEST_ADDR`    — IP or hostname of the QEMU guest
//! - `VM_GUEST_PORT`    — SSH port on the guest
//! - `VM_GUEST_USER`    — SSH login user (default: `deployer`)
//! - `VM_GUEST_SSH_KEY` — path to the private key for VM access
//!
//! Every test is `#[serial]` (single global group) because they share one VM
//! and one Docker daemon / ZFS pool.

pub mod common;

mod charlie_vm;
mod cli;
mod smoke;

// Wave 9b: ported integration test modules
mod btrfs;
mod btrfs_manager_lifecycle;
mod deployment;
mod error_scenarios;
mod healthcheck_types;
mod lifecycle_tests;
mod multi_backend;
mod status_list_rollback;
mod zfs;

// Empirical filesystem measurements: what `zfs`/`btrfs` actually permit an
// unprivileged user to do, and whether real tool output matches the parsers in
// `hlctrl_core::fs`.  These answer questions `docs/filesystem-privileges.md`
// asserts from documentation rather than measurement.
mod fs_privileges;
mod fs_real_output;
