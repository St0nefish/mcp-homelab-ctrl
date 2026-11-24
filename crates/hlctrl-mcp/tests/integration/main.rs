//! Integration test entry point for the `hlctrl-mcp` server.
//!
//! These tests require a live QEMU VM with Docker.  All tests are `#[ignore]`-
//! gated and must be run explicitly:
//!
//! ```text
//! cargo test -p hlctrl-mcp --test integration -- --ignored --test-threads=1
//! ```
//!
//! Required environment variables:
//! - `VM_GUEST_ADDR`    — IP or hostname of the QEMU guest
//! - `VM_GUEST_PORT`    — SSH port on the guest
//! - `VM_GUEST_USER`    — SSH login user for guest setup (default: `deployer`)
//! - `VM_GUEST_SSH_KEY` — path to the private key for VM access
//! - `VM_HELPER_USER`   — account the server connects as (default: `hlctrl`)
//!
//! Every test is `#[serial]` (single global group) because they share one VM
//! and one Docker daemon.
//!
//! # Architecture
//!
//! The harness:
//! 1. Seeds a minimal compose project into the node helper's `itest` projects
//!    root (`/srv/hlctrl-compose-itest`) over SSH and starts it.
//! 2. Starts the `hlctrl-mcp` binary pointed at a temp `HL_STATE_REPO` whose
//!    `inventory/nodes.yaml` names the VM as the only node.
//! 3. Drives the MCP HTTP API (`server/discover`, `tools/list`, `tools/call`) over
//!    loopback.
//! 4. Asserts effects via SSH.
//!
//! # Node-identity alignment
//!
//! `discovery::which` resolves a service name to a `compose_path` by reading
//! the `com.docker.compose.project.config_files` Docker label from the running
//! container.  This label is always set by `docker compose` to the absolute path
//! of the compose file on the VM.  The MCP inventory's `docker_root` field is
//! used only as a FALLBACK when that label is absent; for containers started by
//! `docker compose up` the label is always present, so the harness only needs
//! `ssh_host` correct in the inventory.

pub mod common;

mod btrfs_node;
mod client_harness;
mod compose_ops;
mod directory_node;
mod discovery;
