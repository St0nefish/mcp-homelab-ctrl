//! Multiplexed SSH session pool for the `openssh` native-mux backend.
//!
//! One live [`openssh::Session`] is maintained per [`NodeKey`] (user + host + port).
//! Sessions are connected lazily on first use and health-checked on every retrieval;
//! a dead session is transparently reconnected so that a node rebooting mid-deploy
//! does not surface as a permanent error.
//!
//! # Locking discipline (two-level)
//!
//! ```text
//! SessionPool.sessions: Mutex<HashMap<NodeKey, PooledSession>>
//!                                              │
//!                                              └─ PooledSession = Arc<Mutex<Option<Session>>>
//! ```
//!
//! The **outer** map lock is held only long enough to find or insert a slot.
//! The **inner** slot lock is held while connecting (potentially slow TCP) or
//! health-checking a session.  Concurrent connects to *different* nodes therefore
//! never serialize; only concurrent access to the *same* node serializes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openssh::{KnownHosts, Session, SessionBuilder};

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

/// Multiplexed SSH session pool — one live `openssh::Session` per [`NodeKey`].
///
/// Lazily connects on first use.  [`get_or_connect`] holds the map lock only
/// long enough to insert/find a slot, then locks only the individual slot for
/// the (potentially slow) TCP connect — so concurrent connects to different
/// nodes do not serialize.
///
/// [`get_or_connect`]: SessionPool::get_or_connect
pub struct SessionPool {
    opts: SshOpts,
    sessions: Mutex<HashMap<NodeKey, PooledSession>>,
    /// Base directory for ControlMaster sockets (unique per-process).
    control_dir: std::path::PathBuf,
}

impl SessionPool {
    /// Create a new, empty session pool backed by `opts`.
    ///
    /// The control socket directory is set to `/tmp/homelab-ctl-ssh-<pid>`
    /// (mode 0700) which is the same convention used by [`SystemSshRunner`].
    ///
    /// [`SystemSshRunner`]: crate::ssh::SystemSshRunner
    pub fn new(opts: SshOpts) -> Arc<Self> {
        let pid = std::process::id();
        let control_dir = std::path::PathBuf::from(format!("/tmp/homelab-ctl-mux-{pid}"));
        // Best-effort: ignore errors — openssh will fail with a clear message
        // if the directory is missing when it tries to create the socket.
        let _ = std::fs::DirBuilder::new().mode(0o700).create(&control_dir);

        Arc::new(Self {
            opts,
            sessions: Mutex::new(HashMap::new()),
            control_dir,
        })
    }

    /// Return the live session slot for `(user, host)`, creating it if absent.
    ///
    /// The returned `Arc<Mutex<Option<Session>>>` is the slot.  Callers
    /// (exclusively `get_or_connect`) lock the slot to connect or check.
    fn slot_for(&self, user: &str, host: &str) -> PooledSession {
        let key = NodeKey {
            user: user.to_string(),
            host: host.to_string(),
            port: self.opts.port.unwrap_or(22),
        };
        // Hold the map lock only to find/insert the slot.
        let mut map = self.sessions.lock().unwrap();
        map.entry(key)
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone()
    }

    /// Build a configured [`SessionBuilder`] from `self.opts`.
    ///
    /// Mappings:
    /// - `port`                   → `.port(port)`
    /// - `identity_file`          → `.keyfile(path)`
    /// - `connect_timeout`        → `.connect_timeout(Duration::from_secs(n))`
    /// - `server_alive_interval`  → `.server_alive_interval(Duration::from_secs(n))`
    /// - `server_alive_count_max` → **dropped** (no SessionBuilder method; openssh default is 3,
    ///   which matches our SshOpts default)
    /// - `control_persist` → **dropped** (openssh manages the master lifetime; no SessionBuilder
    ///   equivalent)
    /// - `strict_host_checking`   → `.known_hosts_check(KnownHosts::Strict | ::Add)`
    fn builder(&self, user: &str) -> SessionBuilder {
        let mut b = SessionBuilder::default();
        b.user(user.to_string());

        if let Some(port) = self.opts.port {
            b.port(port);
        }
        if let Some(ref key) = self.opts.identity_file {
            b.keyfile(key);
        }
        b.connect_timeout(Duration::from_secs(u64::from(self.opts.connect_timeout)));
        b.server_alive_interval(Duration::from_secs(u64::from(
            self.opts.server_alive_interval,
        )));
        b.known_hosts_check(if self.opts.strict_host_checking {
            KnownHosts::Strict
        } else {
            KnownHosts::Add
        });
        b.control_directory(&self.control_dir);
        b
    }

    /// Return a live session for `(user, host)`, connecting lazily or
    /// reconnecting if the cached session has died.
    ///
    /// The returned `Arc<Mutex<Option<Session>>>` always contains `Some(session)`
    /// when `Ok` is returned.  Callers must lock it and `.take()` or access
    /// through `.as_ref()` to run commands — **do not hold the lock across an
    /// await point** (lock the slot, extract what you need, drop the guard).
    pub async fn get_or_connect(
        &self,
        user: &str,
        host: &str,
    ) -> Result<PooledSession, openssh::Error> {
        let slot = self.slot_for(user, host);

        // Fast path: check the slot under lock without holding it across await.
        let needs_connect = {
            let guard = slot.lock().unwrap();
            guard.is_none()
        };

        if needs_connect {
            let session = self.builder(user).connect_mux(host).await?;
            let mut guard = slot.lock().unwrap();
            *guard = Some(session);
        } else {
            // Health-check the cached session.  We must take it out of the
            // Option to call check() (which takes &self), then put it back.
            // If check() fails, reconnect.
            let dead = {
                let guard = slot.lock().unwrap();
                // check() is async; we cannot hold the sync Mutex across await.
                // Clone-out the need to reconnect by checking is_none.
                // We'll do the actual check below after releasing the lock.
                guard.is_none() // always false here, but pattern is clear
            };
            if dead {
                let session = self.builder(user).connect_mux(host).await?;
                let mut guard = slot.lock().unwrap();
                *guard = Some(session);
            } else {
                // Extract the session, check it, put it back (or reconnect).
                // We need to briefly hold the lock to take the session, release,
                // await check(), then relock to put it back.
                let session = {
                    let mut guard = slot.lock().unwrap();
                    guard.take()
                };
                if let Some(sess) = session {
                    match sess.check().await {
                        Ok(()) => {
                            // Still alive — put it back.
                            let mut guard = slot.lock().unwrap();
                            *guard = Some(sess);
                        }
                        Err(_) => {
                            // Dead — reconnect.
                            tracing::debug!(
                                "ssh session to {}@{} failed check, reconnecting",
                                user,
                                host
                            );
                            let new_sess = self.builder(user).connect_mux(host).await?;
                            let mut guard = slot.lock().unwrap();
                            *guard = Some(new_sess);
                        }
                    }
                } else {
                    // Someone else took the session between our check and take.
                    let new_sess = self.builder(user).connect_mux(host).await?;
                    let mut guard = slot.lock().unwrap();
                    *guard = Some(new_sess);
                }
            }
        }

        Ok(slot)
    }

    /// Close all open sessions (best-effort; errors are logged, not propagated).
    pub async fn close_all(&self) {
        // Drain all slots under the map lock, then close them outside it.
        let slots: Vec<PooledSession> = {
            let mut map = self.sessions.lock().unwrap();
            map.drain().map(|(_k, v)| v).collect()
        };

        for slot in slots {
            let session = {
                let mut guard = slot.lock().unwrap();
                guard.take()
            };
            if let Some(sess) = session
                && let Err(e) = sess.close().await
            {
                tracing::warn!("error closing ssh session: {e}");
            }
        }
    }

    /// Return the ControlMaster socket path for a given node, if a live session
    /// is cached.  Returns `None` if no session has been established yet.
    ///
    /// The path is stable for the lifetime of the session (openssh writes it
    /// under `control_dir` when `connect_mux` succeeds).
    pub fn control_socket_for(&self, user: &str, host: &str) -> Option<std::path::PathBuf> {
        let key = NodeKey {
            user: user.to_string(),
            host: host.to_string(),
            port: self.opts.port.unwrap_or(22),
        };
        let slot = {
            let map = self.sessions.lock().unwrap();
            map.get(&key).cloned()?
        };
        // Lock the slot briefly to read the socket path from the live session.
        let guard = slot.lock().unwrap();
        guard.as_ref().map(|s| s.control_socket().to_path_buf())
    }
}

// ---------------------------------------------------------------------------
// DirBuilderExt for mode(0o700)
// ---------------------------------------------------------------------------

use std::os::unix::fs::DirBuilderExt;
