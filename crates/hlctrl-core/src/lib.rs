pub mod error;
pub mod types;

// Wave 2 — core infrastructure
pub mod config;
pub mod git;
pub mod inventory;
pub mod line;
pub mod output;
pub mod privileges;
pub mod remote_cmd;
pub mod ssh;
pub mod ssh_pool;

// Wave 3 — feature modules
pub mod changelog;
pub mod compose_read;
pub mod discovery;
pub mod files;
pub mod fs;
pub mod lock;
pub mod logs;
pub mod resolver;

pub use error::{HlError, Result, SshError};
pub use remote_cmd::{RemoteCmd, validate_identifier};
