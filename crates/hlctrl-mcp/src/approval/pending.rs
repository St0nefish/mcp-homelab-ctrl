//! The calls the `approve_tool` gate holds until `homelab_approve` runs
//! them: in memory, each under a random 128-bit id, for the `pending_ttl` in
//! force when it was held, bound to the caller and the MCP session it came
//! from, and taken once. A restart loses them; the call is then redone.
//!
//! Expired entries are swept on every access and handed back, so the server
//! writes an `expired` audit row for each.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rmcp::model::CallToolRequestParams;

/// Most calls held for one caller at once.
pub const MAX_PER_CALLER: usize = 64;

/// Who held a call: the audit name (with the OAuth subject), and the OAuth
/// client.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallerKey {
    pub audit_name: String,
    pub client_id: Option<String>,
}

/// One held call.
#[derive(Debug, Clone)]
pub struct Pending {
    pub id: String,
    /// The call as received, replayed by `homelab_approve`.
    pub request: CallToolRequestParams,
    pub caller: CallerKey,
    /// The `Mcp-Session-Id` it came on; `None` without one.
    pub session: Option<String>,
    /// [`super::ApprovalRequest::digest`] of what it asked.
    pub digest: String,
    pub summary: String,
    pub tool: String,
    pub reasons: Vec<&'static str>,
    created: Instant,
    ttl: Duration,
}

impl Pending {
    fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.created) >= self.ttl
    }
}

/// What [`PendingStore::hold`] is given.
pub struct Hold {
    pub request: CallToolRequestParams,
    pub caller: CallerKey,
    pub session: Option<String>,
    pub digest: String,
    pub summary: String,
    pub tool: String,
    pub reasons: Vec<&'static str>,
    pub ttl: Duration,
}

/// Why [`PendingStore::take`] gave nothing.
#[derive(Debug, Clone)]
pub enum TakeError {
    /// No such id: never held, already taken, or lost to a restart.
    Unknown,
    /// Held, and its time ran out (removed).
    Expired(Box<Pending>),
    /// Held for another caller or session, or the summary differs (kept).
    Mismatch(&'static str),
}

/// Why [`PendingStore::hold`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooMany;

/// The held calls. Cheap to clone; clones share the store.
#[derive(Clone, Default)]
pub struct PendingStore {
    inner: Arc<Mutex<HashMap<String, Pending>>>,
}

fn new_id() -> String {
    let mut bytes = [0u8; 16];
    // The OS random source failing leaves no safe id to issue.
    getrandom::fill(&mut bytes).expect("the OS random source");
    hex::encode(bytes)
}

impl PendingStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pending>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sweep(map: &mut HashMap<String, Pending>, now: Instant) -> Vec<Pending> {
        let gone: Vec<String> = map
            .iter()
            .filter(|(_, p)| p.expired(now))
            .map(|(id, _)| id.clone())
            .collect();
        gone.into_iter().filter_map(|id| map.remove(&id)).collect()
    }

    /// Hold `h`; its id, and the entries the sweep removed as expired. More
    /// than [`MAX_PER_CALLER`] for one caller is refused.
    pub fn hold(&self, h: Hold) -> (Result<Pending, TooMany>, Vec<Pending>) {
        self.hold_at(h, Instant::now())
    }

    fn hold_at(&self, h: Hold, now: Instant) -> (Result<Pending, TooMany>, Vec<Pending>) {
        let mut map = self.lock();
        let expired = Self::sweep(&mut map, now);
        if map.values().filter(|p| p.caller == h.caller).count() >= MAX_PER_CALLER {
            return (Err(TooMany), expired);
        }
        let p = Pending {
            id: new_id(),
            request: h.request,
            caller: h.caller,
            session: h.session,
            digest: h.digest,
            summary: h.summary,
            tool: h.tool,
            reasons: h.reasons,
            created: now,
            ttl: h.ttl,
        };
        map.insert(p.id.clone(), p.clone());
        (Ok(p), expired)
    }

    /// Take the call held under `id`, for `caller` on `session`, approved
    /// with `summary`; and the entries the sweep removed as expired. A
    /// mismatch leaves the entry held: a caller cannot use up another's.
    pub fn take(
        &self,
        id: &str,
        caller: &CallerKey,
        session: Option<&str>,
        summary: &str,
    ) -> (Result<Pending, TakeError>, Vec<Pending>) {
        self.take_at(id, caller, session, summary, Instant::now())
    }

    fn take_at(
        &self,
        id: &str,
        caller: &CallerKey,
        session: Option<&str>,
        summary: &str,
        now: Instant,
    ) -> (Result<Pending, TakeError>, Vec<Pending>) {
        let mut map = self.lock();
        let mut expired = Self::sweep(&mut map, now);
        if let Some(i) = expired.iter().position(|p| p.id == id) {
            let p = expired.remove(i);
            return (Err(TakeError::Expired(Box::new(p))), expired);
        }
        let Some(p) = map.get(id) else {
            return (Err(TakeError::Unknown), expired);
        };
        let why = if &p.caller != caller {
            Some("the call was held for another caller")
        } else if p.session.as_deref() != session {
            Some("the call was held in another MCP session")
        } else if p.summary != summary {
            Some("the summary differs from the one the server built")
        } else {
            None
        };
        if let Some(why) = why {
            return (Err(TakeError::Mismatch(why)), expired);
        }
        let p = map.remove(id).expect("present");
        (Ok(p), expired)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> CallerKey {
        CallerKey {
            audit_name: "oauth:me".into(),
            client_id: Some("cc".into()),
        }
    }

    fn hold(caller: CallerKey, ttl: Duration) -> Hold {
        Hold {
            request: CallToolRequestParams::new("homelab_dataset_destroy"),
            caller,
            session: Some("s1".into()),
            digest: "d".into(),
            summary: "the summary".into(),
            tool: "homelab_dataset_destroy".into(),
            reasons: vec!["always_tool"],
            ttl,
        }
    }

    #[test]
    fn ids_are_random_hex_and_taken_once() {
        let s = PendingStore::default();
        let (a, _) = s.hold(hold(me(), Duration::from_secs(60)));
        let a = a.unwrap();
        let (b, _) = s.hold(hold(me(), Duration::from_secs(60)));
        assert_ne!(a.id, b.unwrap().id);
        assert_eq!(a.id.len(), 32);
        assert!(a.id.bytes().all(|c| c.is_ascii_hexdigit()));
        let (got, _) = s.take(&a.id, &me(), Some("s1"), "the summary");
        assert_eq!(got.unwrap().id, a.id);
        let (again, _) = s.take(&a.id, &me(), Some("s1"), "the summary");
        assert!(matches!(again, Err(TakeError::Unknown)));
    }

    #[test]
    fn a_mismatch_is_refused_and_keeps_the_entry() {
        let s = PendingStore::default();
        let (p, _) = s.hold(hold(me(), Duration::from_secs(60)));
        let id = p.unwrap().id;
        let other = CallerKey {
            audit_name: "oauth:other".into(),
            ..me()
        };
        let other_client = CallerKey {
            client_id: Some("x".into()),
            ..me()
        };
        for (caller, session, summary, why) in [
            (&other, Some("s1"), "the summary", "another caller"),
            (&other_client, Some("s1"), "the summary", "another caller"),
            (&me(), Some("s2"), "the summary", "another MCP session"),
            (&me(), None, "the summary", "another MCP session"),
            (&me(), Some("s1"), "the summary ", "summary differs"),
            (&me(), Some("s1"), "The summary", "summary differs"),
        ] {
            let (r, _) = s.take(&id, caller, session, summary);
            match r {
                Err(TakeError::Mismatch(w)) => assert!(w.contains(why), "{w}"),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(s.len(), 1);
        assert!(s.take(&id, &me(), Some("s1"), "the summary").0.is_ok());
    }

    #[test]
    fn an_entry_expires_after_its_own_ttl() {
        let s = PendingStore::default();
        let t0 = Instant::now();
        let (short, _) = s.hold_at(hold(me(), Duration::from_secs(30)), t0);
        let (long, _) = s.hold_at(hold(me(), Duration::from_secs(300)), t0);
        let (short, long) = (short.unwrap(), long.unwrap());
        let later = t0 + Duration::from_secs(31);
        let (r, swept) = s.take_at(&short.id, &me(), Some("s1"), "the summary", later);
        assert!(matches!(r, Err(TakeError::Expired(p)) if p.id == short.id));
        assert!(swept.is_empty(), "the taken one is reported as the error");
        assert!(
            s.take_at(&long.id, &me(), Some("s1"), "the summary", later)
                .0
                .is_ok()
        );
        // The sweep reports the expired entries it removed.
        let (old, _) = s.hold_at(hold(me(), Duration::from_secs(30)), t0);
        let (_, swept) = s.hold_at(hold(me(), Duration::from_secs(30)), later);
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0].id, old.unwrap().id);
    }

    #[test]
    fn a_caller_holds_at_most_the_cap() {
        let s = PendingStore::default();
        for _ in 0..MAX_PER_CALLER {
            assert!(s.hold(hold(me(), Duration::from_secs(60))).0.is_ok());
        }
        assert_eq!(
            s.hold(hold(me(), Duration::from_secs(60))).0.unwrap_err(),
            TooMany
        );
        let other = CallerKey {
            audit_name: "static-token".into(),
            client_id: None,
        };
        assert!(s.hold(hold(other, Duration::from_secs(60))).0.is_ok());
    }
}
