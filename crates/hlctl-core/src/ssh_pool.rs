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
    /// The control socket directory is set to `/tmp/homelab-ctl-mux-<pid>`
    /// (mode 0700, created best-effort).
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

    /// Build the pool map key for `(user, host)` at this pool's effective port.
    ///
    /// The single place the `(user, host, port)` identity is derived, so the
    /// pool slot and the ControlMaster socket can never disagree about which
    /// port a node lives on.  An unset `opts.port` resolves to the SSH default
    /// (22); two pools targeting the same host on different ports therefore key
    /// to distinct slots and never share a control socket.
    fn node_key_for(&self, user: &str, host: &str) -> NodeKey {
        NodeKey {
            user: user.to_string(),
            host: host.to_string(),
            port: self.opts.port.unwrap_or(22),
        }
    }

    /// Return the live session slot for `(user, host)`, creating it if absent.
    ///
    /// The returned `Arc<Mutex<Option<Session>>>` is the slot.  Callers
    /// (exclusively `get_or_connect`) lock the slot to connect or check.
    fn slot_for(&self, user: &str, host: &str) -> PooledSession {
        let key = self.node_key_for(user, host);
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
        let key = self.node_key_for(user, host);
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    // §5.4 ControlPath port collision
    //
    // Two pools (or NodeKeys) for the same user+host but different ports MUST
    // produce distinct map keys so their control sockets never collide.
    //
    // These tests FAIL if NodeKey stops including the port in its Hash/Eq
    // implementation (e.g. if the port field were removed or the derive dropped).
    // They also fail if slot_for hardcodes port=22 regardless of opts.port.

    #[test]
    fn node_key_port_22_vs_2222_differ() {
        let key22 = NodeKey {
            user: "deploy".to_string(),
            host: "charlie.lan".to_string(),
            port: 22,
        };
        let key2222 = NodeKey {
            user: "deploy".to_string(),
            host: "charlie.lan".to_string(),
            port: 2222,
        };

        // Same user+host but different port must produce different keys.
        assert_ne!(
            key22, key2222,
            "NodeKey(port=22) must differ from NodeKey(port=2222) for same user+host"
        );

        // Verify the HashMap sees them as distinct entries (hash collision test).
        let mut map: HashMap<NodeKey, &str> = HashMap::new();
        map.insert(key22.clone(), "session-22");
        map.insert(key2222.clone(), "session-2222");
        assert_eq!(
            map.len(),
            2,
            "HashMap must hold separate entries for port 22 and port 2222"
        );
        assert_eq!(map[&key22], "session-22");
        assert_eq!(map[&key2222], "session-2222");
    }

    #[test]
    fn pool_node_key_for_threads_effective_port_through() {
        // Exercise the REAL production seam: node_key_for is the single place
        // slot_for and control_socket_for derive their map key, so testing it
        // guards the actual call sites.  SessionPool::new does no network I/O.
        //
        // This FAILS if node_key_for hardcodes the port (e.g. `port: 22`
        // instead of `self.opts.port.unwrap_or(22)`): the custom-port pool's
        // key would collapse onto port 22 and the assert_ne! below would trip —
        // which is precisely the ControlPath-collision regression (§5.4 / 2.8).

        let pool22 = SessionPool::new(SshOpts {
            port: Some(22),
            ..SshOpts::default()
        });
        let pool2222 = SessionPool::new(SshOpts {
            port: Some(2222),
            ..SshOpts::default()
        });
        let pool_default = SessionPool::new(SshOpts {
            port: None,
            ..SshOpts::default()
        });

        let key22 = pool22.node_key_for("deploy", "charlie.lan");
        let key2222 = pool2222.node_key_for("deploy", "charlie.lan");
        let key_default = pool_default.node_key_for("deploy", "charlie.lan");

        // The custom port must survive into the key (not be coerced to 22).
        assert_eq!(
            key2222.port, 2222,
            "node_key_for must thread opts.port through"
        );
        // Same user+host on different ports must key to distinct slots.
        assert_ne!(
            key22, key2222,
            "pool(port=22) and pool(port=2222) must produce distinct NodeKeys \
             so their control sockets cannot collide"
        );
        // An unset port resolves to the SSH default (22), matching an explicit 22.
        assert_eq!(
            key_default, key22,
            "unset opts.port must default to 22, the same key as an explicit port 22"
        );
    }
}
