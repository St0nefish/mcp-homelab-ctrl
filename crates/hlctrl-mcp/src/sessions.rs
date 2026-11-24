//! The live MCP sessions of each grant, so that a change to what a grant may
//! see reaches the agents holding it as `notifications/tools/list_changed`.
//!
//! A session is recorded when a grant principal lists or calls tools on
//! `/mcp/grant` ([`GrantSessions::record`]), keyed by the grant's id and the
//! request's `Mcp-Session-Id`; a request without a session id (stateless
//! transport) is not recorded, since its peer ends with the request.
//! A 2026-07-28 client has no session: it holds a `subscriptions/listen`
//! request open, and that request's sink is recorded for as long as it lasts
//! ([`GrantSessions::subscribe`], [`OperatorSessions::subscribe`]), notified
//! and bounded like a session.
//! Operator sessions are recorded apart ([`OperatorSessions`]), for the one
//! change that alters an operator's tool list: the `approval` section of
//! `server.yaml`, which decides which tools carry the approval flag and
//! whether `homelab_approve` is listed.
//!
//! After `homelab_grant_update` or `homelab_grant_revoke` commits, the admin
//! handler calls [`GrantSessions::notify_tools_changed`] (or
//! [`GrantSessions::notify_and_forget`], which also drops the grant's entry,
//! for a revocation). Each recorded peer of that grant is sent the
//! notification; a peer whose transport is closed, whose send fails or does
//! not finish within [`NOTIFY_TIMEOUT`] is dropped. Peers of other grants are
//! not touched.
//!
//! The registry is bounded: at most [`MAX_SESSIONS_PER_GRANT`] sessions per
//! grant (the oldest recorded one is dropped to admit a new one), and every
//! [`record`](GrantSessions::record) first drops the peers of every grant
//! whose transport has closed. The lock is a plain mutex that is never held
//! across an `.await`: peers are cloned out, sent to with the lock released,
//! and the failures pruned under a second, short lock.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::http::request::Parts;
use rmcp::RoleServer;
use rmcp::service::{Peer, RequestContext, SubscriptionSink};
use rmcp::transport::common::http_header::HEADER_SESSION_ID;
use tracing::{debug, warn};

use crate::grants::GrantId;

/// Most sessions recorded for one grant.
pub const MAX_SESSIONS_PER_GRANT: usize = 16;
/// How long one peer may take to accept a notification before it is dropped.
pub const NOTIFY_TIMEOUT: Duration = Duration::from_secs(2);

/// What a recorded entry is notified through: the peer of an MCP session, or
/// the sink of one open `subscriptions/listen` request.
#[derive(Clone)]
enum Target {
    Peer(Peer<RoleServer>),
    Sink(SubscriptionSink),
}

impl Target {
    /// Whether it is a session's peer. Only a peer is forgotten for a
    /// notification it could not take: a sink stays valid until its `listen`
    /// request ends, which its [`Registration`] records, and a client that
    /// cannot be told stays subscribed. To make room the oldest peer goes
    /// first, and the oldest sink only when every entry is one.
    fn is_peer(&self) -> bool {
        matches!(self, Target::Peer(_))
    }

    /// Whether its transport is known to be closed. A sink is recorded only
    /// while its `listen` request is open ([`Registration`] removes it), so it
    /// is never known closed here.
    fn closed(&self) -> bool {
        match self {
            Target::Peer(peer) => peer.is_transport_closed(),
            Target::Sink(_) => false,
        }
    }

    /// Send `notifications/tools/list_changed`; whether it was accepted within
    /// [`NOTIFY_TIMEOUT`].
    async fn notify_tools_changed(&self) -> bool {
        if self.closed() {
            return false;
        }
        match self {
            Target::Peer(peer) => {
                tokio::time::timeout(NOTIFY_TIMEOUT, peer.notify_tool_list_changed())
                    .await
                    .is_ok_and(|r| r.is_ok())
            }
            Target::Sink(sink) => {
                tokio::time::timeout(NOTIFY_TIMEOUT, sink.notify_tool_list_changed())
                    .await
                    .is_ok_and(|r| r.is_ok())
            }
        }
    }
}

/// One recorded session of a grant, or one open subscription of it (named
/// `listen-<n>`).
struct Entry {
    session: String,
    target: Target,
}

/// The ids of recorded subscriptions: one per `subscriptions/listen` request.
fn next_listen_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("listen-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// A recorded subscription: dropping it (the `listen` request ended, however
/// it ended) removes the entry.
#[must_use = "dropping a Registration removes the subscription"]
pub struct Registration {
    forget: Option<Box<dyn FnOnce() + Send>>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(forget) = self.forget.take() {
            forget();
        }
    }
}

/// Grant id to the live sessions of that grant. Cheap to clone; every clone
/// shares one registry.
#[derive(Clone, Default)]
pub struct GrantSessions {
    inner: Arc<Mutex<HashMap<GrantId, Vec<Entry>>>>,
}

/// What one notification round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Notified {
    /// Peers that accepted the notification.
    pub sent: usize,
    /// Peers dropped: transport closed, send failed or timed out.
    pub pruned: usize,
}

/// The `Mcp-Session-Id` of the HTTP request a context came from; `None` for
/// a request that carries none (the stateless transport).
pub fn session_id(ctx: &RequestContext<RoleServer>) -> Option<&str> {
    ctx.extensions
        .get::<Parts>()?
        .headers
        .get(HEADER_SESSION_ID)?
        .to_str()
        .ok()
}

impl GrantSessions {
    fn lock(&self) -> MutexGuard<'_, HashMap<GrantId, Vec<Entry>>> {
        // A panic while holding this lock leaves only a list of peers behind,
        // which is still coherent; keep serving rather than poison every
        // later request.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Record `peer` as session `session` of `grant`. The same session
    /// recorded again replaces its peer and counts as the newest. Peers whose
    /// transport has closed are dropped first, for every grant; when the
    /// grant already holds [`MAX_SESSIONS_PER_GRANT`] sessions, the oldest is
    /// dropped.
    pub fn record(&self, grant: &GrantId, session: &str, peer: &Peer<RoleServer>) {
        self.insert(grant, session, Target::Peer(peer.clone()));
    }

    /// Record the open `subscriptions/listen` request `sink` as a session of
    /// `grant`, bounded like one. The entry lasts as long as the returned
    /// [`Registration`].
    pub fn subscribe(&self, grant: &GrantId, sink: &SubscriptionSink) -> Registration {
        let id = next_listen_id();
        self.insert(grant, &id, Target::Sink(sink.clone()));
        let (this, grant) = (self.clone(), grant.clone());
        Registration {
            forget: Some(Box::new(move || {
                let mut map = this.lock();
                if let Some(entries) = map.get_mut(&grant) {
                    entries.retain(|e| e.session != id);
                    if entries.is_empty() {
                        map.remove(&grant);
                    }
                }
            })),
        }
    }

    fn insert(&self, grant: &GrantId, session: &str, target: Target) {
        let mut map = self.lock();
        map.retain(|_, entries| {
            entries.retain(|e| !e.target.closed());
            !entries.is_empty()
        });
        let entries = map.entry(grant.clone()).or_default();
        entries.retain(|e| e.session != session);
        if entries.len() >= MAX_SESSIONS_PER_GRANT {
            let at = entries.iter().position(|e| e.target.is_peer()).unwrap_or(0);
            let dropped = entries.remove(at);
            debug!(grant = %grant, session = %dropped.session,
                   "grant session registry full; dropped the oldest session");
        }
        entries.push(Entry {
            session: session.to_string(),
            target,
        });
    }

    /// Sessions recorded for `grant`, whatever the state of their transport.
    #[cfg(test)]
    pub fn count(&self, grant: &GrantId) -> usize {
        self.lock().get(grant).map_or(0, Vec::len)
    }

    /// Sessions recorded for `grant` whose transport is still open.
    #[cfg(test)]
    pub fn open_count(&self, grant: &GrantId) -> usize {
        self.lock().get(grant).map_or(0, |entries| {
            entries.iter().filter(|e| !e.target.closed()).count()
        })
    }

    /// Send `notifications/tools/list_changed` to every recorded session of
    /// `grant`, and drop each one that could not take it.
    pub async fn notify_tools_changed(&self, grant: &GrantId) -> Notified {
        let targets: Vec<(String, Target)> = self
            .lock()
            .get(grant)
            .map(|entries| {
                entries
                    .iter()
                    .map(|e| (e.session.clone(), e.target.clone()))
                    .collect()
            })
            .unwrap_or_default();
        if targets.is_empty() {
            return Notified::default();
        }

        let mut sends = tokio::task::JoinSet::new();
        for (session, target) in targets {
            sends.spawn(async move { (session, target.notify_tools_changed().await) });
        }
        let mut result = Notified::default();
        let mut failed = Vec::new();
        while let Some(joined) = sends.join_next().await {
            match joined {
                Ok((_, true)) => result.sent += 1,
                Ok((session, false)) => failed.push(session),
                Err(e) => warn!(grant = %grant, error = %e, "notification task failed"),
            }
        }
        result.pruned = failed.len();
        if !failed.is_empty() {
            let mut map = self.lock();
            if let Some(entries) = map.get_mut(grant) {
                entries.retain(|e| !e.target.is_peer() || !failed.contains(&e.session));
                if entries.is_empty() {
                    map.remove(grant);
                }
            }
            debug!(grant = %grant, pruned = failed.len(), "dropped dead grant sessions");
        }
        result
    }

    /// [`notify_tools_changed`](Self::notify_tools_changed) for every grant
    /// with a recorded session: for a change that alters every caller's tool
    /// list (the fleet's storage capabilities), not one grant's rules.
    pub async fn notify_all_tools_changed(&self) -> Notified {
        let grants: Vec<GrantId> = self.lock().keys().cloned().collect();
        let mut total = Notified::default();
        for grant in grants {
            let n = self.notify_tools_changed(&grant).await;
            total.sent += n.sent;
            total.pruned += n.pruned;
        }
        total
    }

    /// [`notify_tools_changed`](Self::notify_tools_changed), then forget the
    /// grant's sessions: for a grant that no longer admits any request.
    pub async fn notify_and_forget(&self, grant: &GrantId) -> Notified {
        let notified = self.notify_tools_changed(grant).await;
        self.lock().remove(grant);
        notified
    }
}

/// Most operator sessions recorded; the oldest is dropped to admit a new one.
pub const MAX_OPERATOR_SESSIONS: usize = 64;

/// The live MCP sessions of operator principals, notified when a reload of
/// `server.yaml` changes its `approval` section. Bounded and pruned like
/// [`GrantSessions`]. Cheap to clone; every clone shares one registry.
#[derive(Clone, Default)]
pub struct OperatorSessions {
    inner: Arc<Mutex<Vec<Entry>>>,
}

impl OperatorSessions {
    fn lock(&self) -> MutexGuard<'_, Vec<Entry>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Record `peer` as session `session`; closed transports are dropped
    /// first, and the oldest session when the registry is full.
    pub fn record(&self, session: &str, peer: &Peer<RoleServer>) {
        self.insert(session, Target::Peer(peer.clone()));
    }

    /// Record the open `subscriptions/listen` request `sink` as a session,
    /// bounded like one. The entry lasts as long as the returned
    /// [`Registration`].
    pub fn subscribe(&self, sink: &SubscriptionSink) -> Registration {
        let id = next_listen_id();
        self.insert(&id, Target::Sink(sink.clone()));
        let this = self.clone();
        Registration {
            forget: Some(Box::new(move || {
                this.lock().retain(|e| e.session != id);
            })),
        }
    }

    fn insert(&self, session: &str, target: Target) {
        let mut entries = self.lock();
        entries.retain(|e| !e.target.closed() && e.session != session);
        if entries.len() >= MAX_OPERATOR_SESSIONS {
            let at = entries.iter().position(|e| e.target.is_peer()).unwrap_or(0);
            entries.remove(at);
        }
        entries.push(Entry {
            session: session.to_string(),
            target,
        });
    }

    /// Sessions recorded, whatever the state of their transport.
    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    /// Send `notifications/tools/list_changed` to every recorded operator
    /// session, and drop each one that could not take it.
    pub async fn notify_tools_changed(&self) -> Notified {
        let targets: Vec<(String, Target)> = self
            .lock()
            .iter()
            .map(|e| (e.session.clone(), e.target.clone()))
            .collect();
        let mut result = Notified::default();
        let mut failed = Vec::new();
        for (session, target) in targets {
            if target.notify_tools_changed().await {
                result.sent += 1;
            } else {
                failed.push(session);
            }
        }
        result.pruned = failed.len();
        if !failed.is_empty() {
            self.lock()
                .retain(|e| !e.target.is_peer() || !failed.contains(&e.session));
        }
        result
    }
}
