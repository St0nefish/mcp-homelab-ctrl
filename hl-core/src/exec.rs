use std::collections::HashMap;

use openssh::{KnownHosts, SessionBuilder};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::model::Node;

/// Output of a remote command execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

/// Trait for executing commands on a node over SSH (or a mock for tests).
///
/// Implementors must be `Send + Sync` because they are used in async contexts.
///
/// # Safety note
/// `argv` is a bounded slice passed as separate arguments to the remote
/// command — **never shell-interpolated**. This is enforced by using
/// `openssh::Command::args()` instead of a shell string.
pub trait NodeExecutor: Send + Sync {
    /// Run `argv` on `node` and return the captured output.
    fn run<'a>(
        &'a self,
        node: &'a Node,
        argv: &'a [&'a str],
        ssh_user_override: Option<&'a str>,
    ) -> impl std::future::Future<Output = Result<CommandOutput>> + Send + 'a;
}

// ---------------------------------------------------------------------------
// SSH executor (production)
// ---------------------------------------------------------------------------

/// Executes commands on remote nodes over SSH using the system's OpenSSH.
///
/// Connects as `<ssh_user_override ?? node.ssh_user>@<node.ssh_host>` and
/// runs the given argv as a remote command without shell interpolation.
pub struct SshExecutor;

impl NodeExecutor for SshExecutor {
    async fn run<'a>(
        &'a self,
        node: &'a Node,
        argv: &'a [&'a str],
        ssh_user_override: Option<&'a str>,
    ) -> Result<CommandOutput> {
        let user = ssh_user_override.unwrap_or(&node.ssh_user);
        let destination = format!("{user}@{}", node.ssh_host);

        let session = SessionBuilder::default()
            .known_hosts_check(KnownHosts::Accept)
            .connect_mux(&destination)
            .await
            .map_err(|e| CoreError::SshConnect {
                host: node.ssh_host.clone(),
                source: e,
            })?;

        let (program, rest) = argv
            .split_first()
            .ok_or_else(|| CoreError::Schema("empty argv".into()))?;

        let output = session
            .command(*program)
            .args(rest)
            .output()
            .await
            .map_err(|_e| CoreError::Unreachable {
                node: node.name.clone(),
            })?;

        let _ = session.close().await;

        Ok(CommandOutput {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            status: output.status.code().unwrap_or(-1),
        })
    }
}

// ---------------------------------------------------------------------------
// Mock executor (tests / Phase 2 development)
// ---------------------------------------------------------------------------

/// A test executor that returns canned outputs keyed by `(node_name, argv_joined)`.
pub struct MockExecutor {
    responses: HashMap<(String, String), CommandOutput>,
    default: CommandOutput,
}

impl MockExecutor {
    pub fn new() -> Self {
        Self {
            responses: HashMap::new(),
            default: CommandOutput {
                stdout: String::new(),
                stderr: "mock: no response configured".into(),
                status: 1,
            },
        }
    }

    /// Register a canned response for a given (node, argv-joined) pair.
    pub fn with_response(
        mut self,
        node: impl Into<String>,
        argv: impl Into<String>,
        output: CommandOutput,
    ) -> Self {
        self.responses.insert((node.into(), argv.into()), output);
        self
    }
}

impl Default for MockExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeExecutor for MockExecutor {
    async fn run<'a>(
        &'a self,
        node: &'a Node,
        argv: &'a [&'a str],
        _ssh_user_override: Option<&'a str>,
    ) -> Result<CommandOutput> {
        let key = (node.name.clone(), argv.join(" "));
        Ok(self
            .responses
            .get(&key)
            .cloned()
            .unwrap_or_else(|| self.default.clone()))
    }
}
