//! Tests of what settles a proposal besides the owner's decision, and of
//! the search over finished ones: the denial cool-off, resolving, the flap
//! guard, the log and the index document.

use std::time::Duration;

use serde_json::json;

use super::tests::{Fixture, GRANT, OTHER, proposal, step};
use super::*;

const HOUR: Duration = Duration::from_secs(3600);

fn rules() -> CreateRules {
    CreateRules {
        rate_cap: 100,
        deny_cooloff: Duration::from_secs(24 * 3600),
        flap_window: Duration::from_secs(15 * 60),
    }
}

fn grant() -> GrantId {
    GrantId::parse(GRANT).unwrap()
}

impl Fixture {
    async fn settle(&self, id: i64, from: ProposalState, to: ProposalState) {
        self.proposals
            .transition(id, from, to, Settle::default())
            .await
            .unwrap();
    }

    /// Proposal `id` taken from `pending` to `state` the legal way.
    async fn drive(&self, id: i64, state: ProposalState) {
        use ProposalState::*;
        let path = match state {
            Pending => vec![],
            Approved => vec![Approved],
            Executing => vec![Approved, Executing],
            Done | Failed => vec![Approved, Executing, state],
            Interrupted => vec![Approved, Interrupted],
            Denied | Expired | Superseded | Resolved => vec![state],
        };
        let mut at = Pending;
        for to in path {
            self.settle(id, at, to).await;
            at = to;
        }
    }

    async fn indexed(&self, id: i64) -> bool {
        self.store
            .call(move |c| {
                Ok::<_, StoreError>(
                    c.query_row(
                        "SELECT count(*) FROM proposal_search WHERE rowid = ?1",
                        [id],
                        |r| r.get::<_, i64>(0),
                    )? == 1,
                )
            })
            .await
            .unwrap()
    }

    /// Whether proposal `id` is queued for the wiki index.
    async fn queued(&self, id: i64) -> bool {
        self.proposals.index_state(id).await.unwrap().unwrap().0 == "pending"
    }

    async fn kinds(&self, id: i64) -> Vec<String> {
        self.proposals
            .get(id)
            .await
            .unwrap()
            .unwrap()
            .log
            .into_iter()
            .map(|e| e.kind)
            .collect()
    }

    async fn created(&self, source: &str, key: &str, grant: &str, rules: CreateRules) -> Created {
        self.proposals
            .create(proposal(source, Some(key), grant), rules)
            .await
            .unwrap()
    }
}

/// The bundled SQLite has FTS5 (a missing one would fail the migration).
#[tokio::test]
async fn the_search_index_is_an_fts5_table() {
    let f = Fixture::new().await;
    let sql: String = f
        .store
        .call(|c| {
            Ok::<_, StoreError>(c.query_row(
                "SELECT sql FROM sqlite_master WHERE name = 'proposal_search'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(sql.to_lowercase().contains("fts5"), "{sql}");
}

// ---------------------------------------------------------------------------
// Cool-off
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_denied_op_is_refused_in_its_cooloff_and_other_steps_are_not() {
    let f = Fixture::new().await;
    let first = f.created("triage", "web-oom", GRANT, rules()).await.id;
    f.proposals
        .transition(
            first,
            ProposalState::Pending,
            ProposalState::Denied,
            Settle {
                decided_by: Some("owner".into()),
                deny_reason: Some("it is the disk, not the process".into()),
                ..Settle::default()
            },
        )
        .await
        .unwrap();
    let denied_at = f.proposals.now();
    f.advance(3600);

    let err = f
        .proposals
        .create(proposal("triage", Some("web-oom"), GRANT), rules())
        .await
        .unwrap_err();
    match err {
        ProposalError::DeniedRecently {
            id,
            deny_reason,
            decided_at,
        } => {
            assert_eq!(id, first);
            assert_eq!(
                deny_reason.as_deref(),
                Some("it is the disk, not the process")
            );
            assert_eq!(decided_at, denied_at);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(f.proposals.list(Default::default()).await.unwrap().len(), 1);

    // Another step sequence for the same key is a new proposal: other tool,
    // other arguments, other digest, an extra step.
    let mut other_tool = proposal("triage", Some("web-oom"), GRANT);
    other_tool.steps = vec![step("homelab_compose_remove", "d1")];
    let mut other_args = proposal("triage", Some("web-oom"), GRANT);
    other_args.steps[0].args = json!({"service": "db"});
    let mut other_digest = proposal("triage", Some("web-oom"), GRANT);
    other_digest.steps[0].digest = "d-other".into();
    let mut longer = proposal("triage", Some("web-oom"), GRANT);
    longer.steps.push(step("homelab_logs", "d2"));
    for p in [other_tool, other_args, other_digest, longer] {
        let c = f.proposals.create(p, rules()).await.unwrap();
        assert!(!c.deduplicated && !c.reopened);
        f.settle(c.id, ProposalState::Pending, ProposalState::Expired)
            .await;
    }
    // Another key, another source and another grant are not held.
    f.created("triage", "other-key", GRANT, rules()).await;
    f.created("elsewhere", "web-oom", GRANT, rules()).await;
    let other_grant = f.created("triage", "web-oom", OTHER, rules()).await.id;
    f.settle(other_grant, ProposalState::Pending, ProposalState::Expired)
        .await;

    // The same op after the cool-off.
    f.advance(24 * 3600);
    let again = f.created("triage", "web-oom", GRANT, rules()).await;
    assert!(!again.deduplicated);
    assert!(again.id > first);
}

/// A denial counts only while it is a denial and only inside the window.
#[tokio::test]
async fn only_a_denial_holds_the_cooloff() {
    let f = Fixture::new().await;
    let id = f.created("triage", "k", GRANT, rules()).await.id;
    f.settle(id, ProposalState::Pending, ProposalState::Expired)
        .await;
    // Expired is not denied: the same op is proposed again.
    let id = f.created("triage", "k", GRANT, rules()).await.id;
    f.settle(id, ProposalState::Pending, ProposalState::Superseded)
        .await;
    f.created("triage", "k", GRANT, rules()).await;
    // A zero cool-off never refuses (the bare rate cap).
    let mut p = proposal("triage", Some("z"), GRANT);
    p.steps = vec![step("t", "d")];
    let z = f.proposals.create(p.clone(), 50).await.unwrap().id;
    f.proposals
        .transition(
            z,
            ProposalState::Pending,
            ProposalState::Denied,
            Settle {
                decided_by: Some("owner".into()),
                ..Settle::default()
            },
        )
        .await
        .unwrap();
    f.proposals.create(p, 50).await.unwrap();
}

// ---------------------------------------------------------------------------
// Resolve
// ---------------------------------------------------------------------------

#[tokio::test]
async fn resolve_settles_the_pending_proposal_of_the_calling_grant_only() {
    let f = Fixture::new().await;
    let mine = f.created("triage", "k", GRANT, rules()).await.id;
    let theirs = f.created("triage", "j", OTHER, rules()).await.id;
    let res = f
        .proposals
        .resolve(
            &grant(),
            "triage",
            "k",
            "whoami is running again",
            Some(json!({"status": "resolved"})),
        )
        .await
        .unwrap();
    assert_eq!(res.resolved, [mine]);
    assert!(res.running.is_empty());
    let p = f.proposals.get(mine).await.unwrap().unwrap();
    assert_eq!(p.state, ProposalState::Resolved);
    assert_eq!(
        p.result.as_ref().unwrap()["reason"],
        "whoami is running again"
    );
    assert_eq!(p.result.as_ref().unwrap()["evidence"]["status"], "resolved");
    assert_eq!(f.kinds(mine).await, ["created", "resolved"]);
    assert!(f.indexed(mine).await);

    // Another grant's proposal is not touched, even with its source and key
    // named by this grant.
    let res = f
        .proposals
        .resolve(&grant(), "triage", "j", "nope", None)
        .await
        .unwrap();
    assert_eq!(
        res,
        Resolution {
            resolved: vec![],
            running: vec![]
        }
    );
    assert_eq!(f.state(theirs).await, ProposalState::Pending);
    // Nothing found is not an error, and a final proposal is not resolved.
    let res = f
        .proposals
        .resolve(&grant(), "triage", "k", "again", None)
        .await
        .unwrap();
    assert_eq!(res.resolved, Vec::<i64>::new());
    assert_eq!(f.state(mine).await, ProposalState::Resolved);
}

/// An approved or executing proposal runs to completion; its result says
/// the condition had cleared, whichever way the run ends.
#[tokio::test]
async fn a_proposal_being_run_is_left_to_finish_with_a_note() {
    let f = Fixture::new().await;
    for (key, end, via_sweep) in [
        ("a", ProposalState::Done, false),
        ("b", ProposalState::Failed, false),
        ("c", ProposalState::Interrupted, true),
    ] {
        let id = f.created("triage", key, GRANT, rules()).await.id;
        f.drive(id, ProposalState::Executing).await;
        let res = f
            .proposals
            .resolve(&grant(), "triage", key, "it recovered", None)
            .await
            .unwrap();
        assert_eq!(res.resolved, Vec::<i64>::new());
        assert_eq!(res.running, [id]);
        assert_eq!(f.state(id).await, ProposalState::Executing);
        let mid = f.proposals.get(id).await.unwrap().unwrap();
        assert_eq!(
            mid.condition_cleared.as_ref().unwrap().reason,
            "it recovered"
        );

        if via_sweep {
            f.proposals.mark_interrupted_on_startup().await.unwrap();
        } else {
            f.proposals
                .transition(
                    id,
                    ProposalState::Executing,
                    end,
                    Settle {
                        result: Some(json!({"outcome": end.as_str()})),
                        ..Settle::default()
                    },
                )
                .await
                .unwrap();
        }
        let done = f.proposals.get(id).await.unwrap().unwrap();
        assert_eq!(done.state, end);
        let result = done.result.unwrap();
        assert_eq!(
            result["condition_cleared"]["reason"], "it recovered",
            "{key}"
        );
        assert!(result["condition_cleared"]["at"].is_string());
        assert!(f.kinds(id).await.contains(&"condition_cleared".to_string()));
    }
    // A run whose condition never cleared has no note.
    let id = f.created("triage", "plain", GRANT, rules()).await.id;
    f.drive(id, ProposalState::Done).await;
    let p = f.proposals.get(id).await.unwrap().unwrap();
    assert!(p.condition_cleared.is_none());
}

// ---------------------------------------------------------------------------
// Flap guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_same_op_within_the_flap_window_reopens_the_resolved_proposal() {
    let f = Fixture::new().await;
    let id = f.created("triage", "k", GRANT, rules()).await.id;
    f.proposals
        .resolve(&grant(), "triage", "k", "cleared", None)
        .await
        .unwrap();
    assert!(f.indexed(id).await);
    f.advance(5 * 60);
    let mut again = proposal("triage", Some("k"), GRANT);
    again.rationale = "it is back".into();
    again.priority = 80;
    again.evidence = Some(json!({"alert": "firing"}));
    let c = f.proposals.create(again, rules()).await.unwrap();
    assert_eq!(
        c,
        Created {
            id,
            deduplicated: false,
            steps_changed: false,
            reopened: true
        }
    );
    let p = f.proposals.get(id).await.unwrap().unwrap();
    assert_eq!(p.state, ProposalState::Pending);
    assert_eq!(p.rationale, "it is back");
    assert_eq!(p.priority, 80);
    assert_eq!(p.evidence, Some(json!({"alert": "firing"})));
    assert_eq!(p.result, None);
    assert_eq!(p.created_at, f.proposals.now(), "its wait starts again");
    // The history is kept, and it is a pending proposal again: no index
    // document, and a repeat updates it.
    assert_eq!(f.kinds(id).await, ["created", "resolved", "reopened"]);
    let reopened = &p.log[2];
    assert_eq!(reopened.detail.as_ref().unwrap()["from"], "resolved");
    assert!(!f.indexed(id).await);
    assert_eq!(f.proposals.list(Default::default()).await.unwrap().len(), 1);
    let c = f.created("triage", "k", GRANT, rules()).await;
    assert!(c.deduplicated && !c.reopened);
    // It can be resolved and reopened again; the log keeps all of it.
    f.proposals
        .resolve(&grant(), "triage", "k", "cleared again", None)
        .await
        .unwrap();
    f.advance(60);
    assert!(f.created("triage", "k", GRANT, rules()).await.reopened);
    assert_eq!(
        f.kinds(id).await,
        ["created", "resolved", "reopened", "resolved", "reopened"]
    );
}

#[tokio::test]
async fn nothing_reopens_outside_the_window_or_for_other_steps_or_another_grant() {
    let f = Fixture::new().await;
    // Outside the window.
    let old = f.created("triage", "late", GRANT, rules()).await.id;
    f.proposals
        .resolve(&grant(), "triage", "late", "cleared", None)
        .await
        .unwrap();
    f.advance(15 * 60 + 1);
    let c = f.created("triage", "late", GRANT, rules()).await;
    assert!(!c.reopened);
    assert_ne!(c.id, old);
    assert_eq!(f.state(old).await, ProposalState::Resolved);

    // Other steps.
    let first = f.created("triage", "steps", GRANT, rules()).await.id;
    f.proposals
        .resolve(&grant(), "triage", "steps", "cleared", None)
        .await
        .unwrap();
    let mut other = proposal("triage", Some("steps"), GRANT);
    other.steps[0].digest = "d-other".into();
    let c = f.proposals.create(other, rules()).await.unwrap();
    assert!(!c.reopened);
    assert_ne!(c.id, first);
    assert_eq!(f.state(first).await, ProposalState::Resolved);

    // Another grant never reopens this grant's proposal.
    let mine = f.created("triage", "mine", GRANT, rules()).await.id;
    f.proposals
        .resolve(&grant(), "triage", "mine", "cleared", None)
        .await
        .unwrap();
    let c = f.created("triage", "mine", OTHER, rules()).await;
    assert!(!c.reopened);
    assert_ne!(c.id, mine);

    // Only a resolved proposal reopens: a superseded one is a new proposal.
    let sup = f.created("triage", "sup", GRANT, rules()).await.id;
    f.settle(sup, ProposalState::Pending, ProposalState::Superseded)
        .await;
    let c = f.created("triage", "sup", GRANT, rules()).await;
    assert!(!c.reopened);
    assert_ne!(c.id, sup);

    // No flap window (a bare rate cap): never.
    let id = f.created("triage", "off", GRANT, rules()).await.id;
    f.proposals
        .resolve(&grant(), "triage", "off", "cleared", None)
        .await
        .unwrap();
    let c = f
        .proposals
        .create(proposal("triage", Some("off"), GRANT), 100)
        .await
        .unwrap();
    assert!(!c.reopened);
    assert_ne!(c.id, id);
}

#[tokio::test]
async fn a_reopening_counts_against_the_rate_cap() {
    let f = Fixture::new().await;
    let capped = CreateRules {
        rate_cap: 2,
        ..rules()
    };
    f.created("triage", "a", GRANT, capped).await;
    f.proposals
        .resolve(&grant(), "triage", "a", "cleared", None)
        .await
        .unwrap();
    // Two creations in the window now: a reopening is refused as a third.
    f.created("triage", "b", GRANT, capped).await;
    f.advance(60);
    let err = f
        .proposals
        .create(proposal("triage", Some("a"), GRANT), capped)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ProposalError::RateLimited { cap: 2, .. }),
        "{err:?}"
    );
    // An hour on, the creations have left the window (and the flap window
    // has passed, so this is a new proposal).
    f.advance(HOUR.as_secs() as i64);
    assert!(
        f.proposals
            .create(proposal("triage", Some("a"), GRANT), capped)
            .await
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// Log
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_change_of_state_is_logged_in_order_with_who_and_why() {
    let f = Fixture::new().await;
    let id = f.created("triage", "k", GRANT, rules()).await.id;
    f.proposals
        .transition(
            id,
            ProposalState::Pending,
            ProposalState::Approved,
            Settle {
                decided_by: Some("owner".into()),
                ..Settle::default()
            },
        )
        .await
        .unwrap();
    f.settle(id, ProposalState::Approved, ProposalState::Executing)
        .await;
    f.proposals
        .transition(
            id,
            ProposalState::Executing,
            ProposalState::Failed,
            Settle {
                failed_step: Some(1),
                ..Settle::default()
            },
        )
        .await
        .unwrap();
    let log = f.proposals.get(id).await.unwrap().unwrap().log;
    let kinds: Vec<&str> = log.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["created", "approved", "executing", "failed"]);
    assert_eq!(log[1].detail.as_ref().unwrap()["decided_by"], "owner");
    assert_eq!(log[1].detail.as_ref().unwrap()["from"], "pending");
    assert_eq!(log[3].detail.as_ref().unwrap()["failed_step"], 1);
    // A refused or raced transition writes nothing.
    assert!(
        f.proposals
            .transition(
                id,
                ProposalState::Pending,
                ProposalState::Denied,
                Settle::default()
            )
            .await
            .is_err()
    );
    assert_eq!(f.kinds(id).await.len(), 4);
    // The log goes with the list, too.
    let listed = f.proposals.list(Default::default()).await.unwrap();
    assert_eq!(listed[0].log.len(), 4);
}

// ---------------------------------------------------------------------------
// Index and search
// ---------------------------------------------------------------------------

/// Every way into a final state writes the index document, and no way into
/// a live state does.
#[tokio::test]
async fn the_index_document_is_written_on_every_transition_into_a_final_state() {
    use ProposalState::*;
    let f = Fixture::new().await;
    let mut n = 0;
    let mut reached = BTreeSet::new();
    for from in ProposalState::ALL {
        for to in ProposalState::ALL {
            if !from.can_become(to) {
                continue;
            }
            n += 1;
            let id = f
                .created("triage", &format!("k{n}"), GRANT, rules())
                .await
                .id;
            // Reach `from` by the legal path.
            match from {
                Pending => {}
                Approved => f.settle(id, Pending, Approved).await,
                Executing => {
                    f.settle(id, Pending, Approved).await;
                    f.settle(id, Approved, Executing).await;
                }
                other => panic!("{other} is not a state to move from"),
            }
            assert!(!f.indexed(id).await, "{from} is live");
            assert!(!f.queued(id).await, "{from} is live");
            f.proposals
                .transition(
                    id,
                    from,
                    to,
                    Settle {
                        decided_by: matches!(to, Approved | Denied).then(|| "owner".into()),
                        ..Settle::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(f.indexed(id).await, to.is_final(), "{from} -> {to}");
            assert_eq!(f.queued(id).await, to.is_final(), "{from} -> {to}");
            if to.is_final() {
                reached.insert(to.as_str());
            }
        }
    }
    // Every final state was reached by some transition above.
    let finals: BTreeSet<&str> = ProposalState::ALL
        .into_iter()
        .filter(|s| s.is_final())
        .map(ProposalState::as_str)
        .collect();
    assert_eq!(reached, finals);
    assert!(n > 0);

    // The paths that are not `transition`.
    let expiring = f.created("triage", "expiring", GRANT, rules()).await.id;
    f.advance(7200);
    let expired = f.proposals.expire_due(HOUR).await.unwrap();
    assert!(expired.contains(&expiring), "{expired:?}");
    assert!(f.indexed(expiring).await);
    assert!(f.queued(expiring).await);

    let gone = f.created("sync", "gone", GRANT, rules()).await.id;
    let kept = f.created("sync", "kept", GRANT, rules()).await.id;
    f.proposals
        .supersede_missing(&grant(), "sync", &["kept".to_string()])
        .await
        .unwrap();
    assert!(f.indexed(gone).await && f.queued(gone).await);
    assert!(!f.indexed(kept).await && !f.queued(kept).await);

    let resolved = f.created("res", "k", GRANT, rules()).await.id;
    f.proposals
        .resolve(&grant(), "res", "k", "cleared", None)
        .await
        .unwrap();
    assert!(f.indexed(resolved).await && f.queued(resolved).await);

    let held = f.created("held", "k", GRANT, rules()).await.id;
    f.drive(held, Executing).await;
    assert!(!f.indexed(held).await && !f.queued(held).await);
    f.proposals.mark_interrupted_on_startup().await.unwrap();
    assert!(f.indexed(held).await && f.queued(held).await);
}

async fn finished(f: &Fixture, key: &str, rationale: &str, to: ProposalState) -> i64 {
    let mut p = proposal("triage", Some(key), GRANT);
    p.rationale = rationale.into();
    let id = f.proposals.create(p, 100).await.unwrap().id;
    f.drive(id, to).await;
    id
}

#[tokio::test]
async fn search_ranks_finished_proposals_and_skips_live_ones() {
    let f = Fixture::new().await;
    let best = finished(
        &f,
        "box4/socket-proxy/unhealthy",
        "socket-proxy unhealthy after dockerd restart: restart the proxy",
        ProposalState::Done,
    )
    .await;
    let weaker = finished(
        &f,
        "box4/plex/slow",
        "plex is slow, restart it",
        ProposalState::Done,
    )
    .await;
    let denied = f
        .proposals
        .create(
            {
                let mut p = proposal("triage", Some("box4/db/oom"), GRANT);
                p.rationale = "the proxy is out of memory".into();
                p
            },
            100,
        )
        .await
        .unwrap()
        .id;
    f.proposals
        .transition(
            denied,
            ProposalState::Pending,
            ProposalState::Denied,
            Settle {
                decided_by: Some("owner".into()),
                deny_reason: Some("raise the limit instead".into()),
                ..Settle::default()
            },
        )
        .await
        .unwrap();
    // Live ones match the words and are not found.
    let live = finished(
        &f,
        "live",
        "socket-proxy unhealthy",
        ProposalState::Executing,
    )
    .await;
    let pending = f.created("triage", "pending-one", GRANT, rules()).await.id;

    let hits = f
        .proposals
        .search("socket-proxy unhealthy dockerd", None, 10)
        .await
        .unwrap();
    let ids: Vec<i64> = hits.iter().map(|h| h.id).collect();
    assert_eq!(ids[0], best, "{ids:?}");
    assert!(!ids.contains(&live) && !ids.contains(&pending), "{ids:?}");
    assert_eq!(hits[0].rank, 1);
    assert!(hits.windows(2).all(|w| w[0].score >= w[1].score));
    assert_eq!(hits[0].state, ProposalState::Done);
    assert_eq!(hits[0].decision, "approved");
    assert_eq!(
        hits[0].dedupe_key.as_deref(),
        Some("box4/socket-proxy/unhealthy")
    );

    // Stemming, the key and the deny reason are searched.
    let hits = f.proposals.search("restarted", None, 10).await.unwrap();
    assert!(hits.iter().any(|h| h.id == weaker), "{hits:?}");
    let hits = f.proposals.search("raise limit", None, 10).await.unwrap();
    assert_eq!(hits[0].id, denied);
    assert_eq!(hits[0].decision, "denied");
    assert_eq!(hits[0].approver.as_deref(), Some("owner"));
    assert_eq!(
        hits[0].deny_reason.as_deref(),
        Some("raise the limit instead")
    );
    let hits = f.proposals.search("plex", None, 10).await.unwrap();
    assert_eq!(hits[0].id, weaker);
    // Limits.
    assert_eq!(
        f.proposals
            .search("proxy plex", None, 1)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        f.proposals
            .search("zzzunknown", None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    // A hit's rationale is cut.
    let long = finished(
        &f,
        "long",
        &format!("longword {}", "x ".repeat(2000)),
        ProposalState::Done,
    )
    .await;
    let hit = f.proposals.search("longword", None, 5).await.unwrap();
    assert_eq!(hit[0].id, long);
    assert!(hit[0].rationale.chars().count() <= HIT_RATIONALE_CHARS);
}

#[tokio::test]
async fn search_is_scoped_to_one_grant_when_given_and_covers_a_resolved_one() {
    let f = Fixture::new().await;
    let mine = finished(&f, "m", "disk almost full on tank", ProposalState::Done).await;
    let theirs = f
        .proposals
        .create(
            {
                let mut p = proposal("triage", Some("t"), OTHER);
                p.rationale = "disk almost full on backup".into();
                p
            },
            100,
        )
        .await
        .unwrap()
        .id;
    f.drive(theirs, ProposalState::Done).await;
    let ids = |hits: Vec<SearchHit>| hits.into_iter().map(|h| h.id).collect::<BTreeSet<_>>();
    assert_eq!(
        ids(f
            .proposals
            .search("disk", Some(&grant()), 10)
            .await
            .unwrap()),
        BTreeSet::from([mine])
    );
    assert_eq!(
        ids(f.proposals.search("disk", None, 10).await.unwrap()),
        BTreeSet::from([mine, theirs])
    );
    // A resolved proposal is found by its reason.
    let r = f.created("triage", "gone", GRANT, rules()).await.id;
    f.proposals
        .resolve(
            &grant(),
            "triage",
            "gone",
            "snapshot pruning finished",
            None,
        )
        .await
        .unwrap();
    let hits = f
        .proposals
        .search("pruning", Some(&grant()), 10)
        .await
        .unwrap();
    assert_eq!(hits[0].id, r);
    assert_eq!(hits[0].decision, "none");
    assert_eq!(hits[0].state, ProposalState::Resolved);
    // A reopened one is live again and not found.
    f.advance(60);
    assert!(f.created("triage", "gone", GRANT, rules()).await.reopened);
    assert!(
        f.proposals
            .search("pruning", Some(&grant()), 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn indexed_text_has_no_control_or_invisible_characters_and_is_bounded() {
    let f = Fixture::new().await;
    let mut p = proposal("triage", Some("dirty"), GRANT);
    p.rationale = "line one\nline\ttwo\u{200b}zero\u{202e}rtl".into();
    p.evidence = Some(json!({"log": format!("{}\u{1b}[31mred", "e".repeat(DOC_FIELD_CHARS * 3))}));
    let id = f.proposals.create(p, 100).await.unwrap().id;
    f.drive(id, ProposalState::Done).await;
    let (rationale, evidence): (String, String) = f
        .store
        .call(move |c| {
            Ok::<_, StoreError>(c.query_row(
                "SELECT rationale, evidence FROM proposal_search WHERE rowid = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(rationale, "line one line two zero rtl");
    assert!(!evidence.chars().any(|c| c.is_control()), "{evidence:?}");
    assert!(
        evidence.chars().count() <= DOC_FIELD_CHARS,
        "{}",
        evidence.len()
    );
}

/// A query is words: nothing in it is search syntax.
#[tokio::test]
async fn hostile_search_text_is_inert() {
    let f = Fixture::new().await;
    let a = finished(&f, "a", "restart the proxy", ProposalState::Done).await;
    let b = finished(&f, "b", "disk full", ProposalState::Done).await;
    for q in [
        r#"""#,
        r#""unterminated"#,
        "*",
        "proxy*",
        "NEAR(proxy disk)",
        "NEAR(",
        "proxy OR",
        "OR OR OR",
        "AND NOT proxy",
        "(proxy",
        "proxy)",
        "rationale:proxy",
        "{rationale source}: proxy",
        "^proxy",
        "proxy -disk",
        "proxy + disk",
        "'; DROP TABLE proposals; --",
        "\u{0}proxy",
    ] {
        // Never an FTS or SQL error.
        match f.proposals.search(q, None, 10).await {
            Ok(_) => {}
            Err(ProposalError::BadQuery(_)) => {}
            Err(e) => panic!("{q:?}: {e:?}"),
        }
    }
    // Operators and column filters are plain words: `NOT disk` does not
    // exclude `disk`, and `rationale:proxy` is two words.
    let ids = |hits: Vec<SearchHit>| hits.into_iter().map(|h| h.id).collect::<BTreeSet<_>>();
    assert_eq!(
        ids(f
            .proposals
            .search("proxy NOT disk", None, 10)
            .await
            .unwrap()),
        BTreeSet::from([a, b])
    );
    assert_eq!(
        ids(f
            .proposals
            .search("rationale:proxy", None, 10)
            .await
            .unwrap()),
        BTreeSet::from([a])
    );
    // A prefix star does not widen a word.
    assert!(
        f.proposals
            .search("prox*", None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    // The table survived.
    assert_eq!(f.proposals.list(Default::default()).await.unwrap().len(), 2);

    // Bounds: no word, too long.
    for q in ["", "  ", "*()\"", "\n"] {
        assert!(
            matches!(
                f.proposals.search(q, None, 10).await,
                Err(ProposalError::BadQuery(_))
            ),
            "{q:?}"
        );
    }
    assert!(matches!(
        f.proposals
            .search(&"a ".repeat(MAX_QUERY_CHARS), None, 10)
            .await,
        Err(ProposalError::BadQuery(_))
    ));
    // The limit is clamped, never refused or unbounded.
    assert_eq!(f.proposals.search("proxy", None, 0).await.unwrap().len(), 1);
    assert!(
        f.proposals
            .search("proxy disk", None, u32::MAX)
            .await
            .unwrap()
            .len()
            <= MAX_SEARCH as usize
    );
}

#[test]
fn a_match_expression_is_quoted_words_only() {
    assert_eq!(
        match_expression("socket-proxy NEAR(a) rationale:x*").unwrap(),
        r#""socket" OR "proxy" OR "NEAR" OR "a" OR "rationale" OR "x""#
    );
    // Repeats once, capped in count and in length.
    assert_eq!(match_expression("a a A").unwrap(), r#""a" OR "A""#);
    let many = (0..40)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        match_expression(&many).unwrap().matches(" OR ").count(),
        MAX_QUERY_TOKENS - 1
    );
    let long = "z".repeat(500);
    assert_eq!(
        match_expression(&long).unwrap().len(),
        MAX_QUERY_TOKEN_CHARS + 2
    );
    assert!(match_expression("é ü 日本").is_ok());
    assert_eq!(match_expression("a\"b").unwrap(), r#""a" OR "b""#);
}

/// A step's `reason` is worded afresh by every agent run: it does not make
/// another op, for the cool-off or the flap guard.
#[tokio::test]
async fn rewording_a_reason_is_still_the_same_op() {
    fn worded(reason: &str, changelog: Option<bool>) -> NewProposal {
        let mut p = proposal("triage", Some("k"), GRANT);
        let mut args = json!({"service": "web", "reason": reason});
        if let Some(c) = changelog {
            args["changelog"] = json!(c);
        }
        p.steps[0].args = args;
        p
    }
    let f = Fixture::new().await;
    // Denied, then reworded: refused.
    let first = f
        .proposals
        .create(worded("restart it", None), rules())
        .await
        .unwrap()
        .id;
    f.proposals
        .transition(
            first,
            ProposalState::Pending,
            ProposalState::Denied,
            Settle {
                decided_by: Some("owner".into()),
                ..Settle::default()
            },
        )
        .await
        .unwrap();
    let err = f
        .proposals
        .create(
            worded("the healthcheck is failing again", Some(true)),
            rules(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ProposalError::DeniedRecently { id, .. } if id == first),
        "{err:?}"
    );
    // Another argument that is not wording is another op.
    let mut other = worded("restart it", None);
    other.steps[0].args["service"] = json!("db");
    f.proposals.create(other, rules()).await.unwrap();

    // Resolved, then reworded: reopened.
    let mut a = proposal("triage", Some("flap2"), GRANT);
    a.steps[0].args = json!({"service": "web", "reason": "one wording"});
    let id = f.proposals.create(a, rules()).await.unwrap().id;
    f.proposals
        .resolve(&grant(), "triage", "flap2", "cleared", None)
        .await
        .unwrap();
    let mut b = proposal("triage", Some("flap2"), GRANT);
    b.steps[0].args = json!({"service": "web", "reason": "another wording"});
    let c = f.proposals.create(b, rules()).await.unwrap();
    assert!(c.reopened && c.id == id, "{c:?}");
}
