pub mod error;
pub mod types;

// Wave 2 — core infrastructure
pub mod config;
pub mod git;
pub mod gitea;
pub mod inventory;
pub mod ssh;

pub use error::{HlError, Result, SshError};
