//! The open `subscriptions/listen` requests of each grant and of the
//! operators, so that a change to what a caller may see reaches the agents
//! holding it as `notifications/tools/list_changed`.
//!
//! The server holds no MCP session: a client that wants to hear of a list
//! change holds a `subscriptions/listen` request open, and that request's sink
//! is recorded for as long as it lasts ([`GrantSessions::subscribe`] for a
//! grant principal, keyed by the grant's id; [`OperatorSessions::subscribe`]
//! for an operator). Operator subscriptions are recorded apart, for the one
//! change that alters an operator's tool list: the `approval` section of
//! `server.yaml`, which decides which tools carry the approval flag and
//! whether `homelab_approve` is listed.
//!
//! After `homelab_grant_update` or `homelab_grant_revoke` commits, the admin
//! handler calls [`GrantSessions::notify_tools_changed`] (or
//! [`GrantSessions::notify_and_forget`], which also drops the grant's
//! entries, for a revocation). Each recorded subscription of that grant is
//! sent the notification, and none of any other grant is touched. A sink
//! that cannot take it within [`NOTIFY_TIMEOUT`] is reported `failed` but
//! stays recorded: it is valid until its request ends, which its
//! [`Registration`] records, and a client that is slow once stays subscribed.
//!
//! The registry is bounded: at most [`MAX_SESSIONS_PER_GRANT`] subscriptions
//! per grant and [`MAX_OPERATOR_SESSIONS`] for the operators; the oldest is
//! dropped to admit a new one. The lock is a plain mutex that is never held
//! across an `.await`: sinks are cloned out and sent to with the lock
//! released.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rmcp::service::SubscriptionSink;
use tracing::debug;

use crate::grants::GrantId;

/// Most subscriptions recorded for one grant.
pub const MAX_SESSIONS_PER_GRANT: usize = 16;
/// How long one sink may take to accept a notification before it is
/// reported failed.
pub const NOTIFY_TIMEOUT: Duration = Duration::from_secs(2);

/// Send `notifications/tools/list_changed` on `sink`; whether it was accepted
/// within [`NOTIFY_TIMEOUT`].
async fn notify_tools_changed(sink: &SubscriptionSink) -> bool {
    tokio::time::timeout(NOTIFY_TIMEOUT, sink.notify_tool_list_changed())
        .await
        .is_ok_and(|r| r.is_ok())
}

/// One open subscription (named `listen-<n>`).
struct Entry {
    id: String,
    sink: SubscriptionSink,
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

/// Grant id to the open subscriptions of that grant. Cheap to clone; every
/// clone shares one registry.
#[derive(Clone, Default)]
pub struct GrantSessions {
    inner: Arc<Mutex<HashMap<GrantId, Vec<Entry>>>>,
}

/// What one notification round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Notified {
    /// Subscriptions that accepted the notification.
    pub sent: usize,
    /// Subscriptions that did not take it in time (they stay recorded).
    pub failed: usize,
}

impl GrantSessions {
    fn lock(&self) -> MutexGuard<'_, HashMap<GrantId, Vec<Entry>>> {
        // A panic while holding this lock leaves only a list of sinks behind,
        // which is still coherent; keep serving rather than poison every
        // later request.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Record the open `subscriptions/listen` request `sink` for `grant`.
    /// When the grant already holds [`MAX_SESSIONS_PER_GRANT`], the oldest
    /// is dropped. The entry lasts as long as the returned [`Registration`].
    pub fn subscribe(&self, grant: &GrantId, sink: &SubscriptionSink) -> Registration {
        let id = next_listen_id();
        {
            let mut map = self.lock();
            let entries = map.entry(grant.clone()).or_default();
            if entries.len() >= MAX_SESSIONS_PER_GRANT {
                let dropped = entries.remove(0);
                debug!(grant = %grant, subscription = %dropped.id,
                       "grant subscription registry full; dropped the oldest");
            }
            entries.push(Entry {
                id: id.clone(),
                sink: sink.clone(),
            });
        }
        let (this, grant) = (self.clone(), grant.clone());
        Registration {
            forget: Some(Box::new(move || {
                let mut map = this.lock();
                if let Some(entries) = map.get_mut(&grant) {
                    entries.retain(|e| e.id != id);
                    if entries.is_empty() {
                        map.remove(&grant);
                    }
                }
            })),
        }
    }

    /// Subscriptions recorded for `grant`.
    #[cfg(test)]
    pub fn count(&self, grant: &GrantId) -> usize {
        self.lock().get(grant).map_or(0, Vec::len)
    }

    /// Send `notifications/tools/list_changed` to every subscription of
    /// `grant`.
    pub async fn notify_tools_changed(&self, grant: &GrantId) -> Notified {
        let sinks: Vec<SubscriptionSink> = self
            .lock()
            .get(grant)
            .map(|entries| entries.iter().map(|e| e.sink.clone()).collect())
            .unwrap_or_default();
        if sinks.is_empty() {
            return Notified::default();
        }
        let mut sends = tokio::task::JoinSet::new();
        for sink in sinks {
            sends.spawn(async move { notify_tools_changed(&sink).await });
        }
        let mut result = Notified::default();
        while let Some(joined) = sends.join_next().await {
            match joined {
                Ok(true) => result.sent += 1,
                Ok(false) | Err(_) => result.failed += 1,
            }
        }
        result
    }

    /// [`notify_tools_changed`](Self::notify_tools_changed) for every grant
    /// with a subscription: for a change that alters every caller's tool
    /// list (the fleet's storage capabilities), not one grant's rules.
    pub async fn notify_all_tools_changed(&self) -> Notified {
        let grants: Vec<GrantId> = self.lock().keys().cloned().collect();
        let mut total = Notified::default();
        for grant in grants {
            let n = self.notify_tools_changed(&grant).await;
            total.sent += n.sent;
            total.failed += n.failed;
        }
        total
    }

    /// [`notify_tools_changed`](Self::notify_tools_changed), then forget the
    /// grant's subscriptions: for a grant that no longer admits any request.
    pub async fn notify_and_forget(&self, grant: &GrantId) -> Notified {
        let notified = self.notify_tools_changed(grant).await;
        self.lock().remove(grant);
        notified
    }
}

/// Most operator subscriptions recorded; the oldest is dropped to admit a
/// new one.
pub const MAX_OPERATOR_SESSIONS: usize = 64;

/// The open subscriptions of operator principals, notified when a reload of
/// `server.yaml` changes its `approval` section. Bounded like
/// [`GrantSessions`]. Cheap to clone; every clone shares one registry.
#[derive(Clone, Default)]
pub struct OperatorSessions {
    inner: Arc<Mutex<Vec<Entry>>>,
}

impl OperatorSessions {
    fn lock(&self) -> MutexGuard<'_, Vec<Entry>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Record the open `subscriptions/listen` request `sink`, dropping the
    /// oldest when the registry is full. The entry lasts as long as the
    /// returned [`Registration`].
    pub fn subscribe(&self, sink: &SubscriptionSink) -> Registration {
        let id = next_listen_id();
        {
            let mut entries = self.lock();
            if entries.len() >= MAX_OPERATOR_SESSIONS {
                entries.remove(0);
            }
            entries.push(Entry {
                id: id.clone(),
                sink: sink.clone(),
            });
        }
        let this = self.clone();
        Registration {
            forget: Some(Box::new(move || {
                this.lock().retain(|e| e.id != id);
            })),
        }
    }

    /// Subscriptions recorded.
    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    /// Send `notifications/tools/list_changed` to every operator
    /// subscription.
    pub async fn notify_tools_changed(&self) -> Notified {
        let sinks: Vec<SubscriptionSink> = self.lock().iter().map(|e| e.sink.clone()).collect();
        let mut sends = tokio::task::JoinSet::new();
        for sink in sinks {
            sends.spawn(async move { notify_tools_changed(&sink).await });
        }
        let mut result = Notified::default();
        while let Some(joined) = sends.join_next().await {
            match joined {
                Ok(true) => result.sent += 1,
                Ok(false) | Err(_) => result.failed += 1,
            }
        }
        result
    }
}
