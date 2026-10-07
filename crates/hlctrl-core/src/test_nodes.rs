//! Several nodes for tests: each host answered by its own in-process helper
//! ([`FakeHelper`]), or down.
//!
//! [`Nodes`] is an [`SshRunner`] that routes [`priv_client`] by host: a host
//! with a helper gets that helper's client, a host marked down gets a client
//! whose every call fails the way an unreachable node does
//! (`SshError::Connection`, so `HlError::Unreachable`). Its `run_remote*`
//! methods panic, as [`FakeHelper`]'s do.
//!
//! Available to this crate's unit tests, and to other crates through the
//! `test-support` feature.
//!
//! [`priv_client`]: SshRunner::priv_client

#![allow(clippy::missing_panics_doc)]

use std::collections::HashMap;
use std::sync::Arc;

use crate::error::{HlError, SshError};
use crate::priv_client::testing::FakeHelper;
use crate::priv_client::{HelloCell, PolicyCell, PrivClient, PrivTransport};
use crate::remote_cmd::RemoteCmd;
use crate::ssh::{SshOutput, SshRunner};

enum Node {
    Up(FakeHelper),
    Down { message: String, cause: String },
}

/// A set of hosts, each with its own helper or down. A host not added has
/// no route to a helper (`helper_unavailable`).
#[derive(Default)]
pub struct Nodes {
    nodes: HashMap<String, Node>,
}

impl Nodes {
    pub fn new() -> Self {
        Self::default()
    }

    /// `host` is answered by `helper`.
    #[must_use]
    pub fn up(mut self, host: &str, helper: FakeHelper) -> Self {
        self.nodes.insert(host.to_string(), Node::Up(helper));
        self
    }

    /// `host` is unreachable: every call fails with an `SshError::Connection`
    /// carrying `message`, whose cause reads `cause`.
    #[must_use]
    pub fn down(mut self, host: &str, message: &str, cause: &str) -> Self {
        self.nodes.insert(
            host.to_string(),
            Node::Down {
                message: message.to_string(),
                cause: cause.to_string(),
            },
        );
        self
    }

    /// The helper answering `host`.
    pub fn helper(&self, host: &str) -> Option<&FakeHelper> {
        match self.nodes.get(host) {
            Some(Node::Up(h)) => Some(h),
            _ => None,
        }
    }
}

/// A transport to a node that cannot be reached.
pub struct DownTransport {
    host: String,
    message: String,
    cause: String,
}

impl DownTransport {
    pub fn new(host: &str, message: &str, cause: &str) -> Self {
        Self {
            host: host.to_string(),
            message: message.to_string(),
            cause: cause.to_string(),
        }
    }
}

#[async_trait::async_trait]
impl PrivTransport for DownTransport {
    async fn connect(&self) -> Result<crate::priv_client::HelperConn, HlError> {
        Err(SshError::Connection {
            node: self.host.clone(),
            message: self.message.clone(),
            source: Some(Box::<dyn std::error::Error + Send + Sync>::from(
                self.cause.clone(),
            )),
        }
        .into())
    }

    async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError> {
        Ok(Arc::new(HelloCell::new()))
    }

    async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError> {
        Ok(Arc::new(PolicyCell::new()))
    }
}

#[async_trait::async_trait]
impl SshRunner for Nodes {
    async fn run_remote(
        &self,
        host: &str,
        _user: &str,
        command: &RemoteCmd,
    ) -> Result<SshOutput, SshError> {
        panic!(
            "ctrl code ran a shell command on {host}: {}; every node operation goes through the helper",
            command.to_command_string()
        )
    }

    fn priv_client(&self, host: &str, user: &str) -> PrivClient {
        match self.nodes.get(host) {
            Some(Node::Up(h)) => h.priv_client(host, user),
            Some(Node::Down { message, cause }) => {
                PrivClient::new(host, Arc::new(DownTransport::new(host, message, cause)))
            }
            None => PrivClient::new(host, Arc::new(crate::priv_client::NoHelper::new(host))),
        }
    }
}
