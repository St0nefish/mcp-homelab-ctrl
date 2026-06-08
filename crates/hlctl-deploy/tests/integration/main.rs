//! Integration test entry point for the `hlctl-deploy` binary.
//!
//! These tests require a live QEMU VM with Docker, ZFS, and btrfs.
//! All tests are `#[ignore]`-gated and must be run explicitly:
//!
//! ```text
//! cargo test -p hlctl-deploy --test integration -- --ignored --test-threads=1
//! ```
//!
//! Required environment variables:
//! - `VM_GUEST_ADDR`    — IP or hostname of the QEMU guest
//! - `VM_GUEST_PORT`    — SSH port on the guest
//! - `VM_GUEST_USER`    — SSH login user (default: `deploy`)
//! - `VM_GUEST_SSH_KEY` — path to the private key for VM access
//!
//! Every test is `#[serial]` (single global group) because they share one VM
//! and one Docker daemon / ZFS pool.

// Suppress dead_code warnings for helpers defined in `common` that are only
// used by a subset of modules (Wave 9b will add more callers).
#![allow(dead_code)]

pub mod common;

mod cli;
mod smoke;

// Wave 9b: ported integration test modules
mod btrfs;
mod deployment;
mod error_scenarios;
mod healthcheck_types;
mod lifecycle_tests;
mod multi_backend;
mod status_list_rollback;
mod zfs;
