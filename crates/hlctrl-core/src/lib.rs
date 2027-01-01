pub mod error;
pub mod types;

// Wave 2 — core infrastructure
pub mod config;
pub mod display_escape;
pub mod git;
pub mod inventory;
pub mod line;
pub mod node_policy;
pub mod output;
pub mod priv_client;
pub mod remote_cmd;
pub mod ssh;
pub mod ssh_pool;
pub mod state;
pub mod stream_lines;
#[cfg(any(test, feature = "test-support"))]
pub mod test_nodes;
#[cfg(any(test, feature = "test-support"))]
pub mod test_port;

// Wave 3 — feature modules
pub mod approval_gate;
pub mod baseline_history;
pub mod caller;
pub mod changelog;
pub mod compose_baseline;
pub mod compose_read;
pub mod consulted;
pub mod discovery;
pub mod explore;
pub mod file_rules;
pub mod files;
pub mod fs;
pub mod helper_update;
pub mod hints;
pub mod infra_issue;
pub mod inspect;
pub mod kube;
pub mod lifecycle;
pub mod logs;
pub mod loki;
pub mod node_ops;
pub mod op_target;
pub mod proposal_index;
pub mod resolver;
pub mod self_network;
pub mod standards;
pub mod usage;
pub mod verify;

pub use error::{HlError, Result, SshError, WikiKind};
pub use remote_cmd::{RemoteCmd, validate_identifier};
