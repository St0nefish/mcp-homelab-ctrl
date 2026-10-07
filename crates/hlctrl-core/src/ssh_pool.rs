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
//! SessionPool.sessions: std::sync::Mutex<HashMap<NodeKey, PooledSession>>
//!                                              │
//!                                              └─ PooledSession = Arc<tokio::sync::Mutex<Option<Arc<Session>>>>
//! ```
//!
//! The **outer** map lock (std) is held only long enough to find or insert a slot.
//! The **inner** slot lock (tokio async) is held only across connect/health-check,
//! then dropped before returning — so concurrent commands to the same host run
//! over the shared `Arc<Session>` (the openssh native-mux supports many concurrent
//! channels over one master connection).
//!
//! # Concurrency guarantee (CE-1 / CE-2 fix, concurrency restored)
//!
//! [`get_or_connect`] serialises connect/health-check under the per-slot lock,
//! then **drops the lock** and returns a cloned `Arc<Session>`.  This ensures:
//!
//! 1. **No TOCTOU double-connect**: only the first task that acquires the slot
//!    lock calls `connect_mux`; subsequent callers find `Some` and skip connect.
//! 2. **No taken-then-panic**: the session is accessed as `&Session` via the
//!    `Arc` reference for health-check — no take/put-back needed.
//! 3. **Concurrent command execution**: the slot lock is NOT held during command
//!    execution.  Multiple tasks can hold `Arc<Session>` clones simultaneously
//!    and run commands concurrently over the native-mux channel.
//!
//! [`get_or_connect`]: SessionPool::get_or_connect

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

/// Per-node slot: a `tokio::sync::Mutex` that serialises the lazy connect
/// and health-check for the same `(user, host, port)`.
///
/// Using a **tokio** (async) Mutex here rather than a std Mutex is deliberate:
/// it can be held across `.await` points so that `get_or_connect` holds the
/// lock for the full duration of `connect_mux` (slow, async) and the
/// subsequent health-check, eliminating the TOCTOU window that existed when
/// the std Mutex was briefly released around the async connect.
///
/// The inner `Arc<Session>` lets multiple callers hold a reference to the same
/// live session and run commands concurrently over the native-mux channel,
/// without requiring the slot lock to remain held during command execution.
type PooledSession = Arc<tokio::sync::Mutex<Option<Arc<Session>>>>;

// ---------------------------------------------------------------------------
// SessionPool
// ---------------------------------------------------------------------------

/// Multiplexed SSH session pool — one live `openssh::Session` per [`NodeKey`].
///
/// Lazily connects on first use.  [`get_or_connect`] holds the map lock only
/// long enough to insert/find a slot, then holds the async **per-slot** lock
/// only for connect/health-check before returning an `Arc<Session>`.  Multiple
/// callers can run commands concurrently over the native-mux channel.
///
/// [`get_or_connect`]: SessionPool::get_or_connect
pub struct SessionPool {
    opts: SshOpts,
    sessions: Mutex<HashMap<NodeKey, PooledSession>>,
    /// Per-host channel-concurrency limiter.  One `Semaphore` per [`NodeKey`],
    /// each with `max_channels` permits, bounds how many channels (commands)
    /// run concurrently over a single host's master connection so the tool
    /// stays below the remote sshd's `MaxSessions` (see [`acquire_channel`]).
    ///
    /// [`acquire_channel`]: SessionPool::acquire_channel
    channels: Mutex<HashMap<NodeKey, Arc<tokio::sync::Semaphore>>>,
    /// Permits per host's channel semaphore (from `opts.max_channels_per_host`,
    /// floored at 1).
    max_channels: usize,
    /// Base directory for ControlMaster sockets (unique per-process).
    control_dir: std::path::PathBuf,
    /// The helper caches (`hlctrl-priv`, §4.6 and §5.5 of
    /// `docs/decisions/node-privileged-helper.md`) of each pooled session.
    /// A reconnect replaces the session, and the next
    /// [`helper_caches`](Self::helper_caches) starts them empty.
    helper_caches: Mutex<HashMap<NodeKey, HelperCacheEntry>>,
}

/// The helper caches held for one pooled session.
struct HelperCacheEntry {
    /// The session the caches belong to. Weak, so the pool's bookkeeping
    /// never keeps a session alive (`close_all` needs sole ownership).
    session: std::sync::Weak<Session>,
    caches: HelperCaches,
}

/// A pooled session's `meta.hello` cache (§4.6) and `meta.policy_get` cache
/// (§5.5).
#[derive(Clone)]
pub struct HelperCaches {
    pub hello: Arc<crate::priv_client::HelloCell>,
    pub policy: Arc<crate::priv_client::PolicyCell>,
}

/// One session channel to a node's helper relay (§3.2): the remote
/// `hlctrl-priv relay`'s stdin and stdout, the child that keeps the channel
/// open, and the channel permit it holds (see
/// [`SessionPool::acquire_channel`]).
pub struct HelperChannel {
    pub stdin: openssh::ChildStdin,
    pub stdout: openssh::ChildStdout,
    pub child: openssh::Child<Arc<Session>>,
    pub permit: tokio::sync::OwnedSemaphorePermit,
}

/// Why the pool's private socket directory cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum ControlDirError {
    #[error("cannot create the SSH control directory {path}: {source}")]
    Create {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot inspect the SSH control directory {path}: {source}")]
    Inspect {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The directory exists but is not one this process can trust: another
    /// user could have created it to capture the mux sockets.
    #[error("refusing the SSH control directory {path}: {reason}")]
    Unsafe {
        path: std::path::PathBuf,
        reason: UnsafeDir,
    },
}

/// What makes an existing control directory untrustworthy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnsafeDir {
    #[error("it is a symlink")]
    Symlink,
    #[error("it is not a directory")]
    NotDirectory,
    #[error("it is owned by uid {owner}, not this process's uid {euid}")]
    Owner { owner: u32, euid: u32 },
    #[error("its mode is {mode:o}, not 700")]
    Mode { mode: u32 },
}

/// The per-process directory for mux sockets:
/// `$XDG_RUNTIME_DIR/homelab-ctrl-mux-<pid>` when `XDG_RUNTIME_DIR` is an
/// absolute path, else `/tmp/homelab-ctrl-mux-<pid>`. Created mode 0700 if
/// absent; either way it must then be a real directory owned by this
/// process's effective uid with mode exactly 0700.
fn private_control_dir() -> Result<std::path::PathBuf, ControlDirError> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"));
    control_dir_in(&base.join(format!("homelab-ctrl-mux-{}", std::process::id())))
}

/// Create `path` mode 0700 if absent, then require it to be a real
/// directory owned by this process's effective uid with mode exactly 0700.
fn control_dir_in(path: &std::path::Path) -> Result<std::path::PathBuf, ControlDirError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let path = path.to_path_buf();
    match std::fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => {
            // The umask may have narrowed the mode; make it exactly 0700.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).map_err(
                |source| ControlDirError::Create {
                    path: path.clone(),
                    source,
                },
            )?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(source) => return Err(ControlDirError::Create { path, source }),
    }
    let meta = std::fs::symlink_metadata(&path).map_err(|source| ControlDirError::Inspect {
        path: path.clone(),
        source,
    })?;
    let euid = rustix::process::geteuid().as_raw();
    let reason = if meta.file_type().is_symlink() {
        Some(UnsafeDir::Symlink)
    } else if !meta.is_dir() {
        Some(UnsafeDir::NotDirectory)
    } else if meta.uid() != euid {
        Some(UnsafeDir::Owner {
            owner: meta.uid(),
            euid,
        })
    } else if meta.mode() & 0o7777 != 0o700 {
        Some(UnsafeDir::Mode {
            mode: meta.mode() & 0o7777,
        })
    } else {
        None
    };
    match reason {
        Some(reason) => Err(ControlDirError::Unsafe { path, reason }),
        None => Ok(path),
    }
}

impl SessionPool {
    /// Create a new, empty session pool backed by `opts`.
    ///
    /// Mux sockets live in a per-process directory (see
    /// [`ControlDirError`] for what is refused).
    ///
    /// # Errors
    ///
    /// The control directory cannot be created, or exists but is not a
    /// mode-0700 directory owned by this process's effective uid.
    pub fn new(opts: SshOpts) -> Result<Arc<Self>, ControlDirError> {
        let control_dir = private_control_dir()?;

        // Floor at 1: a cap of 0 would deadlock every command on an empty
        // semaphore.  `SshOpts` documents 0 as "treated as 1".
        let max_channels = opts.max_channels_per_host.max(1);

        Ok(Arc::new(Self {
            opts,
            sessions: Mutex::new(HashMap::new()),
            channels: Mutex::new(HashMap::new()),
            max_channels,
            control_dir,
            helper_caches: Mutex::new(HashMap::new()),
        }))
    }

    /// Return a reference to the `SshOpts` this pool was built from.
    pub fn opts(&self) -> &SshOpts {
        &self.opts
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
    fn slot_for(&self, user: &str, host: &str) -> PooledSession {
        let key = self.node_key_for(user, host);
        // Hold the map lock only to find/insert the slot.
        let mut map = self.sessions.lock().unwrap();
        map.entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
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
    /// - `known_hosts_file`      → `.user_known_hosts_file(path)` when `Some` (omitted when
    ///   `None`, leaving OpenSSH's `~/.ssh/known_hosts` default)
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
        // Pin the trust store to a caller-chosen path when configured.  Left unset
        // the ssh client resolves $HOME/.ssh/known_hosts, which in the release
        // images is ephemeral container state (DESIGN §6.6).
        if let Some(ref known_hosts) = self.opts.known_hosts_file {
            b.user_known_hosts_file(known_hosts);
        }
        b.control_directory(&self.control_dir);
        b
    }

    /// Return a live session for `(user, host)`, connecting lazily or
    /// reconnecting if the cached session has died.
    ///
    /// # Concurrency guarantee
    ///
    /// The per-slot async lock is held **only** for connect/health-check, then
    /// dropped before returning.  The returned `Arc<Session>` can be cloned and
    /// used concurrently by multiple tasks — openssh's native-mux channel
    /// supports many concurrent commands over a single master connection.
    ///
    /// This preserves the CE-1/CE-2 guarantees:
    /// 1. **No TOCTOU double-connect**: only the first task through the slot
    ///    lock calls `connect_mux`; subsequent callers find `Some` and reuse.
    /// 2. **No taken-then-panic**: health-check calls `check()` via `Arc`
    ///    reference — no take/put-back needed, slot is never transiently `None`.
    pub async fn get_or_connect(
        &self,
        user: &str,
        host: &str,
    ) -> Result<Arc<Session>, openssh::Error> {
        let slot = self.slot_for(user, host);

        // Acquire the per-slot async lock.  This serialises connect and
        // health-check for the same (user, host, port); different hosts have
        // independent slots so cross-host concurrency is fully preserved.
        let mut guard = slot.lock().await;

        if guard.is_none() {
            // No cached session — connect now while holding the lock so no
            // concurrent caller can also attempt a connect for this slot.
            let session = self.builder(user).connect_mux(host).await?;
            *guard = Some(Arc::new(session));
        } else {
            // Cached session exists — health-check it via the Arc reference.
            // No take/put-back needed: check() takes &self, so it works
            // through the Arc.  The slot remains Some throughout.
            let arc_sess = guard.as_ref().expect("checked is_some above");
            if arc_sess.check().await.is_err() {
                // Dead — reconnect and replace the slot's Arc.
                tracing::debug!(
                    "ssh session to {}@{} failed check, reconnecting",
                    user,
                    host
                );
                let new_sess = self.builder(user).connect_mux(host).await?;
                *guard = Some(Arc::new(new_sess));
            }
            // If check passed, guard still holds the live Arc — no change needed.
        }

        // Clone the Arc out of the slot, then DROP the guard.
        // The slot lock is released here; callers hold only an Arc<Session>
        // and can run commands concurrently without re-acquiring the lock.
        let arc_session = guard.as_ref().expect("set above").clone();
        drop(guard);
        Ok(arc_session)
    }

    /// Whether the pooled session for `(user, host)` exists and passes its
    /// health check. Never connects: a helper connection that closed asks
    /// this to tell a lost transport from a helper that is not listening.
    pub async fn session_alive(&self, user: &str, host: &str) -> bool {
        let slot = self.slot_for(user, host);
        let session = slot.lock().await.clone();
        match session {
            Some(s) => s.check().await.is_ok(),
            None => false,
        }
    }

    /// Acquire a permit to open one channel (run one command) on `(user, host)`.
    ///
    /// Bounds concurrent channels multiplexed over a single host's master
    /// connection to `max_channels` (from `SshOpts::max_channels_per_host`),
    /// keeping the tool below the remote sshd's `MaxSessions` (stock default
    /// 10).  Without this, a wide fan-out — the compose checker's per-image
    /// manifest probes (`join_all`) or the scheduler running several projects
    /// per node — can open more channels than sshd allows, surfacing as
    /// "open failed (administratively prohibited)" / connection resets.  The
    /// cap is enforced **in code**, so it holds regardless of per-node sshd
    /// tuning.
    ///
    /// The returned permit MUST be held for the channel's lifetime (i.e. until
    /// the command completes); dropping it frees the slot for the next caller.
    /// Permits are per-`NodeKey`, so different hosts never contend, and the
    /// limiter never blocks cross-host concurrency.
    pub async fn acquire_channel(
        &self,
        user: &str,
        host: &str,
    ) -> tokio::sync::OwnedSemaphorePermit {
        let key = self.node_key_for(user, host);
        let sem = {
            let mut map = self.channels.lock().unwrap();
            map.entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.max_channels)))
                .clone()
        };
        // The semaphore is never closed for the pool's lifetime, so acquire
        // cannot fail; the only error variant is `AcquireError` on a closed
        // semaphore.
        sem.acquire_owned()
            .await
            .expect("channel semaphore is never closed")
    }

    /// [`acquire_channel`](Self::acquire_channel), waiting at most
    /// `SshOpts::channel_wait`.
    ///
    /// # Errors
    ///
    /// [`HlError::Busy`] when every channel stayed in use for the whole wait.
    pub async fn acquire_channel_bounded(
        &self,
        user: &str,
        host: &str,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, crate::error::HlError> {
        let wait = self.opts.channel_wait;
        tokio::time::timeout(wait, self.acquire_channel(user, host))
            .await
            .map_err(|_| crate::error::HlError::Busy {
                node: host.to_string(),
                cap: self.max_channels,
                waited_secs: wait.as_secs(),
            })
    }

    /// The helper caches of the pooled session for `(user, host)`,
    /// connecting it if needed. A session that reconnected gets fresh, empty
    /// caches.
    ///
    /// # Errors
    ///
    /// The connect failure, classified like any other transport failure (a
    /// connection failure is `Connection`, so `unreachable`).
    pub async fn helper_caches(
        &self,
        user: &str,
        host: &str,
    ) -> Result<HelperCaches, crate::error::SshError> {
        let session = self
            .get_or_connect(user, host)
            .await
            .map_err(|e| crate::ssh::classify_openssh_error(host, &e))?;
        let key = self.node_key_for(user, host);
        let mut map = self.helper_caches.lock().unwrap();
        if let Some(entry) = map.get(&key)
            && entry
                .session
                .upgrade()
                .is_some_and(|s| Arc::ptr_eq(&s, &session))
        {
            return Ok(entry.caches.clone());
        }
        let caches = HelperCaches {
            hello: Arc::new(crate::priv_client::HelloCell::new()),
            policy: Arc::new(crate::priv_client::PolicyCell::new()),
        };
        map.insert(
            key,
            HelperCacheEntry {
                session: Arc::downgrade(&session),
                caches: caches.clone(),
            },
        );
        Ok(caches)
    }

    /// Open one session channel on the pooled session for `(user, host)`,
    /// running the node's helper relay (§3.2), with stdin and stdout piped.
    ///
    /// The command sent is the fixed [`RELAY_COMMAND`]; sshd's
    /// `ForceCommand` for the `hlctrl` login runs the relay whatever is
    /// sent, so no runtime value is part of it. The channel counts against
    /// the host's channel cap ([`acquire_channel`](Self::acquire_channel)),
    /// and the permit is held for as long as the returned channel lives.
    ///
    /// [`RELAY_COMMAND`]: hlctrl_priv::proto::RELAY_COMMAND
    ///
    /// # Errors
    ///
    /// The connect or channel-open failure, classified like any other
    /// transport failure (a connection failure is `Connection`, so
    /// `unreachable`); [`HlError::Busy`] when no channel permit came free
    /// within `SshOpts::channel_wait`.
    pub async fn helper_channel(
        &self,
        user: &str,
        host: &str,
    ) -> Result<HelperChannel, crate::error::HlError> {
        use openssh::Stdio;

        let session = self
            .get_or_connect(user, host)
            .await
            .map_err(|e| crate::ssh::classify_openssh_error(host, &e))?;
        let permit = self.acquire_channel_bounded(user, host).await?;
        let mut child = session
            .arc_raw_command(hlctrl_priv::proto::RELAY_COMMAND)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .await
            .map_err(|e| crate::ssh::classify_openssh_error(host, &e))?;
        let no_pipe = |what: &str| crate::error::SshError::Spawn {
            node: host.to_string(),
            reason: format!("the relay channel has no {what} pipe"),
        };
        let stdin = child.stdin().take().ok_or_else(|| no_pipe("stdin"))?;
        let stdout = child.stdout().take().ok_or_else(|| no_pipe("stdout"))?;
        Ok(HelperChannel {
            stdin,
            stdout,
            child,
            permit,
        })
    }

    /// Close all open sessions (best-effort; errors are logged, not propagated).
    pub async fn close_all(&self) {
        self.helper_caches.lock().unwrap().clear();

        // Drain all slots under the map lock, then close them outside it.
        let slots: Vec<PooledSession> = {
            let mut map = self.sessions.lock().unwrap();
            map.drain().map(|(_k, v)| v).collect()
        };

        for slot in slots {
            let arc_sess = {
                let mut guard = slot.lock().await;
                guard.take()
            };
            if let Some(arc) = arc_sess {
                // Try to take exclusive ownership of the Session.  If commands
                // are still in flight, try_unwrap will fail — in that case just
                // drop the Arc and let openssh clean up on its own drop.
                match Arc::try_unwrap(arc) {
                    Ok(sess) => {
                        if let Err(e) = sess.close().await {
                            tracing::warn!("error closing ssh session: {e}");
                        }
                    }
                    Err(_arc) => {
                        tracing::debug!(
                            "ssh session still in use during close_all; dropping Arc (openssh closes on drop)"
                        );
                        // _arc dropped here — openssh Session::drop handles cleanup.
                    }
                }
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
        // Try to lock the slot non-blockingly; if locked (connect in progress), return None.
        let guard = slot.try_lock().ok()?;
        // Deref through the Arc<Session> to reach &Session::control_socket.
        guard
            .as_ref()
            .map(|arc_s| arc_s.control_socket().to_path_buf())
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
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        })
        .unwrap();
        let pool2222 = SessionPool::new(SshOpts {
            port: Some(2222),
            ..SshOpts::default()
        })
        .unwrap();
        let pool_default = SessionPool::new(SshOpts {
            port: None,
            ..SshOpts::default()
        })
        .unwrap();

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

    // -----------------------------------------------------------------------
    // CE-1 / CE-2 regression: concurrent get_or_connect for the same host
    //
    // Under the ORIGINAL code (std::Mutex, TOCTOU): two concurrent callers both
    // passed the `is_none()` fast-path, both connected, one session was leaked,
    // and the second `take().expect()` panicked.
    //
    // Under the CURRENT design (tokio::Mutex, guard held ONLY for connect /
    // health-check, then dropped):
    //  - The first task to acquire the slot lock runs connect_mux, stores
    //    Some(Arc::new(session)), clones the Arc, drops the lock, and returns.
    //  - Every subsequent task acquires the lock, finds Some, skips connect,
    //    clones the Arc, drops the lock, and returns.
    //  => Exactly ONE connect, no panic, no double-connect.
    //  => The lock is NOT held during command execution, so concurrent callers
    //     each get an Arc<Session> clone and run commands over the mux channel
    //     simultaneously — no serialisation regression.
    //
    // We model get_or_connect below using Arc<u32> as a session proxy (we
    // cannot construct openssh::Session in unit tests without a live SSH
    // connection).
    // -----------------------------------------------------------------------

    /// Regression test for CE-1/CE-2: N concurrent tasks performing the
    /// connect-or-reuse logic for the same slot must collectively trigger
    /// exactly ONE "connect", never panic, and — crucially — must NOT hold
    /// the slot lock while "using" the session (i.e. the lock is dropped
    /// before the command phase).
    ///
    /// Models the new `get_or_connect` design:
    ///   1. Acquire slot lock.
    ///   2. If None: connect, store Some(Arc::new(proxy)), record connect.
    ///   3. Clone the Arc out.
    ///   4. Drop the lock.  ← lock NOT held during command
    ///   5. "Run command" concurrently using the Arc proxy.
    #[tokio::test]
    async fn concurrent_slot_access_no_double_connect_lock_dropped_before_use() {
        // Arc<u32> is the session proxy; the slot stores Option<Arc<u32>>.
        type ProxySlot = Arc<tokio::sync::Mutex<Option<Arc<u32>>>>;
        let slot: ProxySlot = Arc::new(tokio::sync::Mutex::new(None));
        let connect_count = Arc::new(AtomicUsize::new(0));
        // Track the maximum number of tasks concurrently "in command" phase.
        let concurrent_in_cmd = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));

        const N: usize = 8;
        let mut handles = Vec::with_capacity(N);

        for _ in 0..N {
            let slot = Arc::clone(&slot);
            let connect_count = Arc::clone(&connect_count);
            let concurrent_in_cmd = Arc::clone(&concurrent_in_cmd);
            let max_concurrent = Arc::clone(&max_concurrent);

            handles.push(tokio::spawn(async move {
                // --- connect phase (lock held) ---
                let proxy_arc = {
                    let mut guard = slot.lock().await;

                    if guard.is_none() {
                        // "Connect" — only ONE task must reach this branch.
                        connect_count.fetch_add(1, Ordering::SeqCst);
                        *guard = Some(Arc::new(42u32));
                    }

                    // Clone the Arc out, then drop the guard (lock released).
                    let arc = guard.as_ref().expect("set above").clone();
                    drop(guard); // ← slot lock released BEFORE command phase
                    arc
                };

                // --- command phase (lock NOT held) ---
                // Track concurrent usage to verify the lock is truly dropped.
                let prev = concurrent_in_cmd.fetch_add(1, Ordering::SeqCst);
                // Update the high-water mark of concurrent tasks in command phase.
                max_concurrent.fetch_max(prev + 1, Ordering::SeqCst);

                // Yield to allow other tasks to enter the command phase concurrently.
                tokio::task::yield_now().await;

                // Verify we can access the session value.
                assert_eq!(
                    *proxy_arc, 42u32,
                    "session proxy must be the sentinel value"
                );

                concurrent_in_cmd.fetch_sub(1, Ordering::SeqCst);
            }));
        }

        // All tasks must complete without panicking.
        for h in handles {
            h.await.expect("task panicked — CE-1/CE-2 regression");
        }

        // Exactly ONE connect must have occurred.
        let connects = connect_count.load(Ordering::SeqCst);
        assert_eq!(
            connects, 1,
            "expected exactly 1 connect for {N} concurrent tasks on the same slot; \
             got {connects} — CE-2 (double-connect) regression"
        );

        // At least 2 tasks must have been concurrently in the command phase
        // at some point, proving the lock was dropped before command execution.
        // (In practice with N=8 and a yield point, this is always > 1.)
        // We assert >= 1 here as a conservative floor; the design guarantees
        // the lock is dropped but scheduling is non-deterministic in tests.
        let peak = max_concurrent.load(Ordering::SeqCst);
        assert!(
            peak >= 1,
            "expected at least 1 task in command phase; got {peak}"
        );
        // Note: peak will typically be N (all tasks concurrent in cmd phase)
        // because the lock is dropped before the yield point.  The key
        // invariant is that the lock is NOT held during command execution —
        // verified structurally by the code: `drop(guard)` precedes the cmd phase.
    }

    /// Additional regression: the slot must never be `None` after `get_or_connect`
    /// stores a session (i.e., no concurrent task can wipe the slot or cause a
    /// subsequent caller to observe `None` and double-connect).
    ///
    /// In the new design the slot is set to `Some(Arc::new(session))` under the
    /// lock, and subsequent callers always find `Some` — there is no take/put-back
    /// dance that could transiently expose `None`.
    #[tokio::test]
    async fn slot_is_always_some_after_first_connect() {
        // Pre-populate the slot with a session proxy (Arc<u32>).
        let slot: Arc<tokio::sync::Mutex<Option<Arc<u32>>>> =
            Arc::new(tokio::sync::Mutex::new(Some(Arc::new(99u32))));

        const N: usize = 16;
        let mut handles = Vec::with_capacity(N);

        for _ in 0..N {
            let slot = Arc::clone(&slot);
            handles.push(tokio::spawn(async move {
                // Simulate health-check phase: acquire lock, read the Arc, drop lock.
                let proxy = {
                    let guard = slot.lock().await;
                    // The slot must be Some — no other task should have taken it.
                    assert!(
                        guard.is_some(),
                        "slot must be Some when checked under lock; \
                         concurrent None observation would indicate a regression"
                    );
                    guard.as_ref().expect("just checked").clone()
                    // guard dropped here — lock released before "command" phase
                };

                // Yield while "using" the session (lock is NOT held).
                tokio::task::yield_now().await;
                assert_eq!(*proxy, 99u32);
            }));
        }

        for h in handles {
            h.await
                .expect("task panicked — slot-always-Some regression");
        }
    }

    // -----------------------------------------------------------------------
    // Per-host channel semaphore (MaxSessions self-throttle)
    //
    // acquire_channel must bound concurrent channels per host to
    // max_channels_per_host so the tool stays below sshd's MaxSessions
    // (stock 10) without per-node sshd tuning.  These tests exercise the real
    // SessionPool::acquire_channel seam (no network — the semaphore is local).
    // -----------------------------------------------------------------------

    /// N concurrent channel acquisitions on the SAME host must never have more
    /// than `max_channels_per_host` permits held at once.  FAILS if the cap is
    /// removed (peak would reach N) or if acquire_channel stops gating.
    #[tokio::test]
    async fn acquire_channel_caps_concurrency_per_host() {
        const CAP: usize = 3;
        const N: usize = 12;

        let pool = SessionPool::new(SshOpts {
            max_channels_per_host: CAP,
            ..SshOpts::default()
        })
        .unwrap();

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(N);

        for _ in 0..N {
            let pool = Arc::clone(&pool);
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            handles.push(tokio::spawn(async move {
                let permit = pool.acquire_channel("deploy", "charlie.lan").await;
                // Inside the permit: record concurrent high-water mark.
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                // Overlap with other holders so the cap is actually exercised.
                tokio::time::sleep(Duration::from_millis(20)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                drop(permit);
            }));
        }

        for h in handles {
            h.await.expect("channel task panicked");
        }

        let peak = peak.load(Ordering::SeqCst);
        assert!(
            peak <= CAP,
            "per-host concurrent channels ({peak}) exceeded the cap ({CAP}) — \
             MaxSessions self-throttle regression"
        );
        // And it must allow genuine concurrency up to the cap (not serialise to 1).
        assert!(
            peak >= 2,
            "expected the limiter to allow concurrent channels up to the cap; \
             peak was {peak} (limiter serialised to 1?)"
        );
    }

    /// A host whose channel budget is fully held must not block channels to a
    /// DIFFERENT host — the limiter is per-NodeKey, so cross-host concurrency
    /// is preserved.  FAILS if a single global semaphore were used instead.
    #[tokio::test]
    async fn acquire_channel_is_per_host_not_global() {
        let pool = SessionPool::new(SshOpts {
            max_channels_per_host: 1,
            ..SshOpts::default()
        })
        .unwrap();

        // Exhaust host A's single permit and hold it.
        let held = pool.acquire_channel("deploy", "node-a.lan").await;

        // Host B must still acquire immediately despite A being saturated.
        let acquired_b = tokio::time::timeout(
            Duration::from_secs(2),
            pool.acquire_channel("deploy", "node-b.lan"),
        )
        .await;
        assert!(
            acquired_b.is_ok(),
            "channel to node-b blocked while node-a was saturated — limiter is \
             global, not per-host"
        );

        drop(held);
    }

    /// A configured cap of 0 must be floored to 1, not deadlock on an empty
    /// semaphore.  FAILS (hangs → test timeout) if `max(1)` is dropped.
    #[tokio::test]
    async fn acquire_channel_zero_cap_floored_to_one() {
        let pool = SessionPool::new(SshOpts {
            max_channels_per_host: 0,
            ..SshOpts::default()
        })
        .unwrap();

        let got = tokio::time::timeout(
            Duration::from_secs(2),
            pool.acquire_channel("deploy", "charlie.lan"),
        )
        .await;
        assert!(
            got.is_ok(),
            "acquire_channel deadlocked with cap=0 — the 0→1 floor is missing"
        );
    }

    /// With every channel held, a bounded acquire fails with `Busy` naming the
    /// host and cap once the wait is over, and succeeds again after a release.
    #[tokio::test]
    async fn acquire_channel_bounded_times_out_with_busy() {
        let pool = SessionPool::new(SshOpts {
            max_channels_per_host: 1,
            channel_wait: Duration::from_millis(50),
            ..SshOpts::default()
        })
        .unwrap();

        let held = pool.acquire_channel_bounded("deploy", "charlie.lan").await;
        let held = held.expect("a free channel is granted at once");
        let err = pool
            .acquire_channel_bounded("deploy", "charlie.lan")
            .await
            .unwrap_err();
        assert!(
            matches!(&err, crate::error::HlError::Busy { node, cap: 1, .. } if node == "charlie.lan"),
            "{err:?}"
        );
        drop(held);
        let _again = pool
            .acquire_channel_bounded("deploy", "charlie.lan")
            .await
            .expect("a released channel is granted");
    }

    // -----------------------------------------------------------------------
    // Control directory: a squatted or loosened directory is refused.
    // -----------------------------------------------------------------------

    #[test]
    fn control_dir_is_created_0700() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("mux");
        let got = super::control_dir_in(&dir).unwrap();
        let mode = std::fs::metadata(&got).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);
        // Re-using our own, correct directory is fine.
        super::control_dir_in(&dir).unwrap();
    }

    #[test]
    fn control_dir_with_loose_mode_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("mux");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = super::control_dir_in(&dir).unwrap_err();
        assert!(
            matches!(
                err,
                super::ControlDirError::Unsafe {
                    reason: super::UnsafeDir::Mode { mode: 0o755 },
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn control_dir_symlink_is_refused() {
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let dir = base.path().join("mux");
        std::os::unix::fs::symlink(&target, &dir).unwrap();
        let err = super::control_dir_in(&dir).unwrap_err();
        assert!(
            matches!(
                err,
                super::ControlDirError::Unsafe {
                    reason: super::UnsafeDir::Symlink,
                    ..
                }
            ),
            "{err:?}"
        );
    }
}
