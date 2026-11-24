//! The calls the `approve_tool` gate holds until `homelab_approve` runs
//! them, and the asks an elicitation answers by retry (an
//! `InputRequiredResult`, whose `requestState` is the id): in memory, each
//! under a random 128-bit id, for the `pending_ttl` in force when it was
//! held, bound to the caller (the OAuth subject and client: the server holds
//! no MCP session) and to the gate that made it, and taken once. A restart
//! loses them; the call is then redone.
//!
//! A `homelab_approve` whose summary differs, from the caller the call was
//! held for, leaves the call held for [`MAX_MISMATCHES`] such
//! answers (each told the stored summary, to retry with verbatim); the next
//! one discards it. An altered summary is never accepted.
//!
//! Expired entries are swept on every access and handed back, so the server
//! writes an `expired` audit row for each.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rmcp::model::CallToolRequestParams;

use super::config::GateKind;

/// Most calls held for one caller at once.
pub const MAX_PER_CALLER: usize = 64;

/// Summary mismatches a held call survives; the next one discards it.
pub const MAX_MISMATCHES: u32 = 2;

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
    /// The gate that asked: `approve_tool` holds are run by `homelab_approve`,
    /// `elicitation` holds by the retry that answers the ask. Neither path
    /// takes the other's.
    pub gate: GateKind,
    /// [`super::ApprovalRequest::digest`] of what it asked.
    pub digest: String,
    pub summary: String,
    pub tool: String,
    pub reasons: Vec<&'static str>,
    /// Summary mismatches answered so far.
    mismatches: u32,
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
    /// The gate that asked: only its own path takes the hold.
    pub gate: GateKind,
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
    /// Held for another caller (kept, and nothing of it told).
    Mismatch(&'static str),
    /// The right caller, another summary: kept, with `left`
    /// more mismatches to go; `stored` is the summary the server built.
    SummaryMismatch { stored: String, left: u32 },
    /// A summary mismatch past [`MAX_MISMATCHES`]: the call was discarded.
    Discarded(Box<Pending>),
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
            gate: h.gate,
            digest: h.digest,
            summary: h.summary,
            tool: h.tool,
            reasons: h.reasons,
            mismatches: 0,
            created: now,
            ttl: h.ttl,
        };
        map.insert(p.id.clone(), p.clone());
        (Ok(p), expired)
    }

    /// Take the call held under `id`, for `caller`, approved with
    /// `summary`; and the entries the sweep removed as expired. A caller
    /// mismatch leaves the entry held and untouched: a caller cannot use up
    /// another's. A summary mismatch counts against the entry, which past
    /// [`MAX_MISMATCHES`] is discarded.
    pub fn take(
        &self,
        id: &str,
        caller: &CallerKey,
        summary: &str,
    ) -> (Result<Pending, TakeError>, Vec<Pending>) {
        self.take_at(id, caller, summary, Instant::now())
    }

    fn take_at(
        &self,
        id: &str,
        caller: &CallerKey,
        summary: &str,
        now: Instant,
    ) -> (Result<Pending, TakeError>, Vec<Pending>) {
        let mut map = self.lock();
        let mut expired = Self::sweep(&mut map, now);
        if let Some(i) = expired.iter().position(|p| p.id == id) {
            let p = expired.remove(i);
            return (Err(TakeError::Expired(Box::new(p))), expired);
        }
        // A hold another gate made is not this path's to take: as if unheld,
        // and left for its own.
        let Some(p) = map.get_mut(id).filter(|p| p.gate == GateKind::ApproveTool) else {
            return (Err(TakeError::Unknown), expired);
        };
        if &p.caller != caller {
            let why = "the call was held for another caller";
            return (Err(TakeError::Mismatch(why)), expired);
        }
        if p.summary != summary {
            p.mismatches += 1;
            if p.mismatches > MAX_MISMATCHES {
                let p = map.remove(id).expect("present");
                return (Err(TakeError::Discarded(Box::new(p))), expired);
            }
            let err = TakeError::SummaryMismatch {
                stored: p.summary.clone(),
                left: MAX_MISMATCHES - p.mismatches,
            };
            return (Err(err), expired);
        }
        let p = map.remove(id).expect("present");
        (Ok(p), expired)
    }

    /// Take the ask held under `id` for `caller`, as the retry of an
    /// elicitation answers it; and the entries the sweep removed as
    /// expired. The retry carries no summary (the human answered the form
    /// that showed it), so none is compared: the call it re-sends is. A
    /// caller mismatch leaves the entry held and untouched.
    pub fn take_answered(
        &self,
        id: &str,
        caller: &CallerKey,
    ) -> (Result<Pending, TakeError>, Vec<Pending>) {
        self.take_answered_at(id, caller, Instant::now())
    }

    fn take_answered_at(
        &self,
        id: &str,
        caller: &CallerKey,
        now: Instant,
    ) -> (Result<Pending, TakeError>, Vec<Pending>) {
        let mut map = self.lock();
        let mut expired = Self::sweep(&mut map, now);
        if let Some(i) = expired.iter().position(|p| p.id == id) {
            let p = expired.remove(i);
            return (Err(TakeError::Expired(Box::new(p))), expired);
        }
        match map.get(id) {
            // A hold another gate made is not this path's to take: as if
            // unheld, and left for its own. Otherwise an `approve_tool` hold,
            // whose only guard is the client's prompt on `homelab_approve`,
            // could be released by a retry that forges the answer.
            None => (Err(TakeError::Unknown), expired),
            Some(p) if p.gate != GateKind::Elicitation => (Err(TakeError::Unknown), expired),
            Some(p) if &p.caller != caller => {
                let why = "the call was held for another caller";
                (Err(TakeError::Mismatch(why)), expired)
            }
            Some(_) => (Ok(map.remove(id).expect("present")), expired),
        }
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
            gate: GateKind::ApproveTool,
            digest: "d".into(),
            summary: "the summary".into(),
            tool: "homelab_dataset_destroy".into(),
            reasons: vec!["always_tool"],
            ttl,
        }
    }

    /// A hold of the elicitation gate: answered by a retry, not by
    /// `homelab_approve`.
    fn ask(caller: CallerKey, ttl: Duration) -> Hold {
        Hold {
            gate: GateKind::Elicitation,
            ..hold(caller, ttl)
        }
    }

    /// Neither path takes the other gate's hold, and a refused take leaves
    /// it held for its own: a retry that forges an answer cannot release an
    /// `approve_tool` hold (whose guard is the client's prompt on
    /// `homelab_approve`), and `homelab_approve` cannot run an ask.
    #[test]
    fn a_hold_is_taken_only_by_its_own_gates_path() {
        let s = PendingStore::default();
        let approve = s.hold(hold(me(), Duration::from_secs(60))).0.unwrap().id;
        let elicit = s.hold(ask(me(), Duration::from_secs(60))).0.unwrap().id;
        for _ in 0..=MAX_MISMATCHES {
            assert!(matches!(
                s.take_answered(&approve, &me()).0,
                Err(TakeError::Unknown)
            ));
            assert!(matches!(
                s.take(&elicit, &me(), "the summary").0,
                Err(TakeError::Unknown)
            ));
        }
        assert_eq!(s.len(), 2, "nothing was used up");
        assert!(s.take(&approve, &me(), "the summary").0.is_ok());
        assert!(s.take_answered(&elicit, &me()).0.is_ok());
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
        let (got, _) = s.take(&a.id, &me(), "the summary");
        assert_eq!(got.unwrap().id, a.id);
        let (again, _) = s.take(&a.id, &me(), "the summary");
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
        // Another caller, any number of times: kept, untold.
        for _ in 0..=MAX_MISMATCHES {
            for caller in [&other, &other_client] {
                let (r, _) = s.take(&id, caller, "the summary");
                match r {
                    Err(TakeError::Mismatch(w)) => assert!(w.contains("another caller"), "{w}"),
                    other => panic!("{other:?}"),
                }
            }
        }
        // A differing summary: told the stored one, kept.
        for (summary, left) in [("the summary ", 1), ("The summary", 0)] {
            let (r, _) = s.take(&id, &me(), summary);
            match r {
                Err(TakeError::SummaryMismatch { stored, left: l }) => {
                    assert_eq!((stored.as_str(), l), ("the summary", left));
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(s.len(), 1);
        assert!(s.take(&id, &me(), "the summary").0.is_ok());
    }

    #[test]
    fn an_answered_ask_is_taken_once_by_its_caller() {
        let s = PendingStore::default();
        let (p, _) = s.hold(ask(me(), Duration::from_secs(60)));
        let id = p.unwrap().id;
        let other = CallerKey {
            audit_name: "oauth:other".into(),
            ..me()
        };
        // Another caller cannot use it up, however often it tries.
        for _ in 0..=MAX_MISMATCHES {
            assert!(matches!(
                s.take_answered(&id, &other).0,
                Err(TakeError::Mismatch(_))
            ));
        }
        assert_eq!(s.len(), 1);
        assert_eq!(s.take_answered(&id, &me()).0.unwrap().id, id);
        assert!(matches!(
            s.take_answered(&id, &me()).0,
            Err(TakeError::Unknown)
        ));
    }

    #[test]
    fn an_answered_ask_expires_after_its_ttl() {
        let s = PendingStore::default();
        let t0 = Instant::now();
        let (p, _) = s.hold_at(ask(me(), Duration::from_secs(30)), t0);
        let id = p.unwrap().id;
        let (r, swept) = s.take_answered_at(&id, &me(), t0 + Duration::from_secs(31));
        assert!(matches!(r, Err(TakeError::Expired(p)) if p.id == id));
        assert!(swept.is_empty());
    }

    #[test]
    fn a_third_summary_mismatch_discards_the_call() {
        let s = PendingStore::default();
        let (p, _) = s.hold(hold(me(), Duration::from_secs(60)));
        let id = p.unwrap().id;
        for _ in 0..MAX_MISMATCHES {
            let (r, _) = s.take(&id, &me(), "x");
            assert!(matches!(r, Err(TakeError::SummaryMismatch { .. })), "{r:?}");
        }
        let (r, _) = s.take(&id, &me(), "x");
        assert!(matches!(r, Err(TakeError::Discarded(p)) if p.id == id));
        assert_eq!(s.len(), 0);
        let (r, _) = s.take(&id, &me(), "the summary");
        assert!(
            matches!(r, Err(TakeError::Unknown)),
            "even with the right text"
        );
    }

    #[test]
    fn an_entry_expires_after_its_own_ttl() {
        let s = PendingStore::default();
        let t0 = Instant::now();
        let (short, _) = s.hold_at(hold(me(), Duration::from_secs(30)), t0);
        let (long, _) = s.hold_at(hold(me(), Duration::from_secs(300)), t0);
        let (short, long) = (short.unwrap(), long.unwrap());
        let later = t0 + Duration::from_secs(31);
        let (r, swept) = s.take_at(&short.id, &me(), "the summary", later);
        assert!(matches!(r, Err(TakeError::Expired(p)) if p.id == short.id));
        assert!(swept.is_empty(), "the taken one is reported as the error");
        assert!(s.take_at(&long.id, &me(), "the summary", later).0.is_ok());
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
