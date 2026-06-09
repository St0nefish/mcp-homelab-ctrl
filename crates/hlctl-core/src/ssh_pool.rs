//! Session pool stub — Pass 1 (struct + method signatures only).
//!
//! Full implementation (two-level lock, check()/reconnect, close_all) is Wave 0b Pass 2.
//! Bodies are `unimplemented!()` so the module compiles and the public API is settled.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use openssh::Session;

use crate::ssh::SshOpts;

// ---------------------------------------------------------------------------
// NodeKey
// ---------------------------------------------------------------------------

/// Identity of a remote SSH endpoint.  Port is included so that two targets
/// on the same host but different ports cannot share a session (fix 2.8).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NodeKey {
    pub user: String,
    pub host: String,
    pub port: u16,
}

// ---------------------------------------------------------------------------
// Internal slot
// ---------------------------------------------------------------------------

type PooledSession = Arc<Mutex<Option<Session>>>;

// ---------------------------------------------------------------------------
// SessionPool
// ---------------------------------------------------------------------------

/// Multiplexed SSH session pool — one live `openssh::Session` per `NodeKey`.
///
/// Lazily connects on first use.  `get_or_connect` holds the map lock only
/// long enough to insert/find a slot, then locks only the individual slot for
/// the (potentially slow) TCP connect — so concurrent connects to different
/// nodes do not serialize.
pub struct SessionPool {
    _opts: SshOpts,
    _sessions: Mutex<HashMap<NodeKey, PooledSession>>,
}

impl SessionPool {
    /// Create a new, empty session pool backed by `opts`.
    pub fn new(_opts: SshOpts) -> Arc<Self> {
        unimplemented!("SessionPool::new — implemented in Pass 2")
    }

    /// Return the live session for `(user, host)`, connecting if necessary.
    ///
    /// Uses port from `self._opts`, or 22 if not set.
    /// After retrieving a cached session, calls `session.check().await`; on
    /// error the slot is replaced with a fresh connection.
    pub async fn get_or_connect(
        &self,
        _user: &str,
        _host: &str,
    ) -> Result<Arc<Mutex<Option<Session>>>, openssh::Error> {
        unimplemented!("SessionPool::get_or_connect — implemented in Pass 2")
    }

    /// Close all open sessions (best-effort; errors are logged, not propagated).
    pub async fn close_all(&self) {
        unimplemented!("SessionPool::close_all — implemented in Pass 2")
    }

    /// Return the ControlMaster socket path for a given node, if a session exists.
    pub fn control_socket(&self, _user: &str, _host: &str) -> Option<&Path> {
        unimplemented!("SessionPool::control_socket — implemented in Pass 2")
    }
}
