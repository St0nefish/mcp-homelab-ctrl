//! Shared VM integration-test harness for all hlctrl crates.
//!
//! This crate is `publish = false` and is only used as a `[dev-dependencies]`
//! entry across the workspace.  It provides these modules:
//!
//! - [`vm`]      — VM node singleton + infrastructure validation + engine helpers
//! - [`ssh`]     — raw SSH helpers (SshOutput, ssh, ssh_check, poll_until)
//! - [`compose`] — RAII ProjectDir + compose YAML constants and helpers
//! - [`helper`]  — the node helper in the VM: client, raw connection, guest checks

pub mod compose;
pub mod helper;
pub mod ssh;
pub mod vm;
