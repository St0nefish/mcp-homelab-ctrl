//! The wiki index queue against a local bare repo as the state remote.

use std::time::Duration;

use super::*;
use crate::grants::GrantId;
use crate::proposals::tests::{Fixture, GRANT, proposal};
use crate::proposals::{CreateRules, ProposalState, Settle};

fn run_git(dir: &std::path::Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("git spawns");
    assert!(status.success(), "git {args:?} failed");
}

/// A bare remote with one config file, and the clone the server writes
/// through.
struct Remote {
    _tmp: tempfile::TempDir,
    bare: std::path::PathBuf,
    clone: std::path::PathBuf,
}

impl Remote {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("state.git");
        std::fs::create_dir_all(&bare).unwrap();
        run_git(&bare, &["init", "--bare", "-q", "-b", "master"]);
        let admin = tmp.path().join("admin");
        run_git(
            tmp.path(),
            &["clone", "-q", bare.to_str().unwrap(), "admin"],
        );
        run_git(&admin, &["config", "user.email", "admin@example.com"]);
        run_git(&admin, &["config", "user.name", "Admin"]);
        run_git(&admin, &["checkout", "-q", "-b", "master"]);
        std::fs::write(admin.join("server.yaml"), "approval: {}\n").unwrap();
        run_git(&admin, &["add", "-A"]);
        run_git(&admin, &["commit", "-q", "-m", "init"]);
        run_git(&admin, &["push", "-q", "-u", "origin", "master"]);
        let clone = tmp.path().join("tools");
        run_git(
            tmp.path(),
            &["clone", "-q", bare.to_str().unwrap(), "tools"],
        );
        run_git(&clone, &["config", "user.email", "tools@example.com"]);
        run_git(&clone, &["config", "user.name", "Tools"]);
        Self {
            _tmp: tmp,
            bare,
            clone,
        }
    }

    fn file(&self, path: &str) -> Option<String> {
        let out = std::process::Command::new("git")
            .args(["show", &format!("master:{path}")])
            .current_dir(&self.bare)
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap())
    }
}

fn indexer(f: &Fixture, r: &Remote, guard: Arc<RwLock<()>>) -> ProposalIndexer {
    ProposalIndexer::new(
        f.proposals.clone(),
        GitRepo::new(&r.clone),
        "master",
        guard,
        Arc::new(Notify::new()),
    )
}

/// Proposal `key`, made and then denied by the owner.
async fn denied(f: &Fixture, key: &str) -> i64 {
    let id = f.make(Some(key)).await;
    f.proposals
        .transition(
            id,
            ProposalState::Pending,
            ProposalState::Denied,
            Settle {
                decided_by: Some("owner".into()),
                deny_reason: Some("not now".into()),
                ..Settle::default()
            },
        )
        .await
        .unwrap();
    id
}

async fn queue(f: &Fixture, id: i64) -> (String, i64) {
    f.proposals.index_state(id).await.unwrap().unwrap()
}

/// A round writes every due document, marks each done, and a second round
/// finds nothing; an open proposal is never written.
#[tokio::test]
async fn a_round_writes_the_due_documents_and_marks_them_done() {
    let f = Fixture::new().await;
    let r = Remote::new();
    let a = denied(&f, "a").await;
    let b = denied(&f, "b").await;
    let open = f.make(Some("open")).await;
    assert_eq!(queue(&f, a).await.0, "pending");
    assert_eq!(queue(&f, open).await.0, "none");

    let ix = indexer(&f, &r, Arc::new(RwLock::new(())));
    let d = ix.drain_once().await.unwrap();
    assert_eq!((d.committed, d.unchanged, d.outage), (2, 0, false), "{d:?}");
    for id in [a, b] {
        assert_eq!(queue(&f, id).await.0, "done");
        let doc = r.file(&format!("proposals/{id}.md")).unwrap();
        assert!(doc.contains("state: \"denied\""), "{doc}");
        assert!(doc.contains("Deny reason: not now"), "{doc}");
    }
    assert!(r.file(&format!("proposals/{open}.md")).is_none());
    assert_eq!(ix.drain_once().await.unwrap(), Drained::default());
}

/// An unreachable remote stops the round and leaves every row queued; once
/// it is back the next round writes them.
#[tokio::test]
async fn an_outage_leaves_the_queue_and_a_later_round_drains_it() {
    let f = Fixture::new().await;
    let r = Remote::new();
    let a = denied(&f, "a").await;
    let b = denied(&f, "b").await;
    let moved = r.bare.with_extension("moved");
    std::fs::rename(&r.bare, &moved).unwrap();
    let ix = indexer(&f, &r, Arc::new(RwLock::new(())));
    let d = ix.drain_once().await.unwrap();
    assert!(d.outage && !d.more, "{d:?}");
    assert_eq!(d.committed, 0);
    for id in [a, b] {
        assert_eq!(queue(&f, id).await.0, "pending");
    }
    std::fs::rename(&moved, &r.bare).unwrap();
    let d = ix.drain_once().await.unwrap();
    assert_eq!(d.committed, 2, "{d:?}");
    assert_eq!(queue(&f, a).await.0, "done");
}

/// A document the remote refuses (its pre-receive hook) is deferred, not
/// retried at once; it is due again after the hook's retry delay.
#[tokio::test]
async fn a_refused_document_is_deferred_and_due_again_later() {
    let f = Fixture::new().await;
    let r = Remote::new();
    run_git(
        &r.bare,
        &[
            "config",
            "core.hooksPath",
            r.bare.join("hooks").to_str().unwrap(),
        ],
    );
    let hook = r.bare.join("hooks/pre-receive");
    std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let a = denied(&f, "a").await;
    let b = denied(&f, "b").await;
    let ix = indexer(&f, &r, Arc::new(RwLock::new(())));
    let d = ix.drain_once().await.unwrap();
    // Each row is tried: one refused row does not hold up the next.
    assert_eq!((d.deferred, d.outage), (2, false), "{d:?}");
    assert_eq!(ix.drain_once().await.unwrap(), Drained::default());
    std::fs::remove_file(&hook).unwrap();
    f.advance(secs(HOOK_RETRY) + 1);
    let d = ix.drain_once().await.unwrap();
    assert_eq!(d.committed, 2, "{d:?}");
    for id in [a, b] {
        assert_eq!(queue(&f, id).await.0, "done");
    }
}

/// A row queued again while its earlier document was being written is not
/// marked done by that write: the mark names the generation it rendered.
#[tokio::test]
async fn a_newer_ending_is_not_marked_done_by_an_older_write() {
    let f = Fixture::new().await;
    let rules = CreateRules {
        rate_cap: 100,
        deny_cooloff: Duration::ZERO,
        flap_window: Duration::from_secs(15 * 60),
    };
    let grant = GrantId::parse(GRANT).unwrap();
    let id = f
        .proposals
        .create(proposal("triage", Some("k"), GRANT), rules)
        .await
        .unwrap()
        .id;
    f.proposals
        .resolve(&grant, "triage", "k", "cleared", None)
        .await
        .unwrap();
    let (state, first) = queue(&f, id).await;
    assert_eq!(state, "pending");

    // It reopens: queued again, at a newer generation, so its document is
    // rewritten as the open proposal it is.
    let again = f
        .proposals
        .create(proposal("triage", Some("k"), GRANT), rules)
        .await
        .unwrap();
    assert!(again.reopened && again.id == id);
    let (state, reopened) = queue(&f, id).await;
    assert_eq!(state, "pending");
    assert!(reopened > first);
    assert_eq!(
        f.proposals.index_due(i64::MAX, 10).await.unwrap(),
        vec![(id, reopened)]
    );

    // It ends again: queued at a newer generation still.
    f.proposals
        .resolve(&grant, "triage", "k", "cleared again", None)
        .await
        .unwrap();
    let (state, second) = queue(&f, id).await;
    assert_eq!(state, "pending");
    assert!(second > reopened);
    assert!(!f.proposals.mark_indexed(id, first).await.unwrap());
    assert!(!f.proposals.mark_indexed(id, reopened).await.unwrap());
    assert_eq!(queue(&f, id).await.0, "pending");
    assert!(f.proposals.mark_indexed(id, second).await.unwrap());
    assert_eq!(queue(&f, id).await.0, "done");
}

/// A failed write is deferred only at the generation it rendered: one that
/// failed after its proposal was queued again leaves the requeue's schedule
/// (due now, no failed attempts) alone.
#[tokio::test]
async fn a_stale_deferral_leaves_a_requeued_proposal_alone() {
    let f = Fixture::new().await;
    let rules = CreateRules {
        rate_cap: 100,
        deny_cooloff: Duration::ZERO,
        flap_window: Duration::from_secs(15 * 60),
    };
    let grant = GrantId::parse(GRANT).unwrap();
    let id = f
        .proposals
        .create(proposal("triage", Some("k"), GRANT), rules)
        .await
        .unwrap()
        .id;
    f.proposals
        .resolve(&grant, "triage", "k", "cleared", None)
        .await
        .unwrap();
    let (_, first) = queue(&f, id).await;
    f.proposals
        .create(proposal("triage", Some("k"), GRANT), rules)
        .await
        .unwrap();
    f.proposals
        .resolve(&grant, "triage", "k", "cleared again", None)
        .await
        .unwrap();
    let (_, second) = queue(&f, id).await;
    assert!(second > first);

    let base = Duration::from_secs(60);
    let cap = Duration::from_secs(3600);
    // The write of the old generation fails late: the requeue is untouched,
    // still due now.
    f.proposals
        .defer_index(id, first, 1000, base, cap)
        .await
        .unwrap();
    assert_eq!(
        f.proposals.index_due(0, 10).await.unwrap(),
        vec![(id, second)]
    );
    // Its attempts are untouched too: the first failure of the new
    // generation waits the base delay, and puts it off.
    let wait = f
        .proposals
        .defer_index(id, second, 1000, base, cap)
        .await
        .unwrap();
    assert_eq!(wait, 60);
    assert!(f.proposals.index_due(1000, 10).await.unwrap().is_empty());
    assert_eq!(
        f.proposals.index_due(1060, 10).await.unwrap(),
        vec![(id, second)]
    );
}

/// A store built without the index (no state clone) queues nothing.
#[tokio::test]
async fn without_the_index_nothing_is_queued() {
    let f = Fixture::new().await;
    let off = f.proposals.clone().with_index(None);
    assert!(!off.indexing());
    let id = f.make(Some("k")).await;
    off.transition(
        id,
        ProposalState::Pending,
        ProposalState::Expired,
        Settle::default(),
    )
    .await
    .unwrap();
    assert_eq!(queue(&f, id).await, ("none".to_string(), 0));
    assert!(
        f.proposals
            .index_due(i64::MAX, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A decision never waits for the index: with the clone's write guard held
/// (a fetch hung on a dead remote) a transition still completes at once,
/// and it wakes the drain.
#[tokio::test]
async fn a_transition_never_waits_for_the_index() {
    let f = Fixture::new().await;
    let nudge = Arc::new(Notify::new());
    let store = f.proposals.clone().with_index(Some(Arc::clone(&nudge)));
    let guard = Arc::new(RwLock::new(()));
    let _held = guard.write().await;
    let id = f.make(Some("k")).await;
    tokio::time::timeout(
        Duration::from_secs(5),
        store.transition(
            id,
            ProposalState::Pending,
            ProposalState::Denied,
            Settle {
                decided_by: Some("owner".into()),
                ..Settle::default()
            },
        ),
    )
    .await
    .expect("the transition is not held up")
    .unwrap();
    assert_eq!(queue(&f, id).await.0, "pending");
    tokio::time::timeout(Duration::from_secs(5), nudge.notified())
        .await
        .expect("the drain was woken");
}

/// A proposal reopened after its document was written has the document
/// rewritten as the pending proposal it is, and rewritten final once it ends
/// again; with the index off a reopening queues nothing.
#[tokio::test]
async fn a_reopened_proposal_rewrites_its_document() {
    let f = Fixture::new().await;
    let r = Remote::new();
    let rules = CreateRules {
        rate_cap: 100,
        deny_cooloff: Duration::ZERO,
        flap_window: Duration::from_secs(15 * 60),
    };
    let grant = GrantId::parse(GRANT).unwrap();
    let id = f
        .proposals
        .create(proposal("triage", Some("k"), GRANT), rules)
        .await
        .unwrap()
        .id;
    f.proposals
        .resolve(&grant, "triage", "k", "cleared", None)
        .await
        .unwrap();
    let ix = indexer(&f, &r, Arc::new(RwLock::new(())));
    assert_eq!(ix.drain_once().await.unwrap().committed, 1);
    let path = format!("proposals/{id}.md");
    assert!(r.file(&path).unwrap().contains("state: \"resolved\""));

    let again = f
        .proposals
        .create(proposal("triage", Some("k"), GRANT), rules)
        .await
        .unwrap();
    assert!(again.reopened);
    assert_eq!(ix.drain_once().await.unwrap().committed, 1);
    assert_eq!(queue(&f, id).await.0, "done");
    let doc = r.file(&path).unwrap();
    assert!(doc.contains("state: \"pending\""), "{doc}");
    // A search keeps final proposals only: the open one is not a hit.
    assert!(
        f.proposals
            .hits_by_ids(vec![(id, 1.0)], None, 10)
            .await
            .unwrap()
            .is_empty()
    );

    f.proposals
        .resolve(&grant, "triage", "k", "cleared again", None)
        .await
        .unwrap();
    assert_eq!(ix.drain_once().await.unwrap().committed, 1);
    assert!(r.file(&path).unwrap().contains("state: \"resolved\""));

    // The index off: a reopening queues nothing.
    let off = f.proposals.clone().with_index(None);
    let other = off
        .create(proposal("triage", Some("k2"), GRANT), rules)
        .await
        .unwrap()
        .id;
    off.resolve(&grant, "triage", "k2", "cleared", None)
        .await
        .unwrap();
    assert!(
        off.create(proposal("triage", Some("k2"), GRANT), rules)
            .await
            .unwrap()
            .reopened
    );
    assert_eq!(queue(&f, other).await.0, "none");
}

/// A document whose commit fails for a reason of its own (here a local git
/// failure, not the remote's transport) is deferred and the round goes on:
/// it is not an outage, so it blocks no later row. Its delay grows with
/// each failure in a row, and it lands once the cause is gone.
#[tokio::test]
async fn a_failing_document_does_not_block_the_queue() {
    let f = Fixture::new().await;
    let r = Remote::new();
    run_git(&r.clone, &["config", "user.name", ""]);
    let a = denied(&f, "a").await;
    let b = denied(&f, "b").await;
    let ix = indexer(&f, &r, Arc::new(RwLock::new(())));
    let d = ix.drain_once().await.unwrap();
    assert_eq!((d.deferred, d.outage), (2, false), "{d:?}");
    assert_eq!(ix.drain_once().await.unwrap(), Drained::default());
    // Due again after the first delay, deferred longer the second time.
    f.advance(secs(ROW_RETRY) + 1);
    let d = ix.drain_once().await.unwrap();
    assert_eq!(d.deferred, 2, "{d:?}");
    f.advance(secs(ROW_RETRY) + 1);
    assert_eq!(ix.drain_once().await.unwrap(), Drained::default());
    run_git(&r.clone, &["config", "user.name", "Tools"]);
    f.advance(secs(ROW_RETRY) + 1);
    let d = ix.drain_once().await.unwrap();
    assert_eq!(d.committed, 2, "{d:?}");
    for id in [a, b] {
        assert_eq!(queue(&f, id).await.0, "done");
    }
}

/// The retry delay doubles per failure in a row, up to its cap.
#[test]
fn the_retry_delay_doubles_to_its_cap() {
    use crate::proposals::retry_delay;
    let base = Duration::from_secs(10);
    let cap = Duration::from_secs(60);
    let got: Vec<i64> = (0..6).map(|n| retry_delay(base, cap, n)).collect();
    assert_eq!(got, vec![10, 20, 40, 60, 60, 60]);
    assert_eq!(retry_delay(base, cap, i64::MAX), 60);
    assert_eq!(retry_delay(base, cap, -1), 10);
}

/// A wake-up during a backoff runs the drain at once when the outage is a
/// tick old, else after the rest of that tick; never later than the backoff.
#[test]
fn a_wake_up_cuts_a_backoff_short_after_a_tick() {
    let long = Duration::from_secs(3600);
    assert_eq!(backoff_after_nudge(TICK, long), Duration::ZERO);
    assert_eq!(backoff_after_nudge(TICK * 5, long), Duration::ZERO);
    let early = Duration::from_secs(1);
    assert_eq!(backoff_after_nudge(early, long), TICK - early);
    assert_eq!(
        backoff_after_nudge(early, Duration::from_secs(2)),
        Duration::from_secs(2)
    );
}

/// The document is built from the stored proposal: its names from the
/// resolved targets and the step arguments, its decision and its result.
#[tokio::test]
async fn the_document_is_the_stored_proposal() {
    let f = Fixture::new().await;
    let id = denied(&f, "k").await;
    let p = f.proposals.get(id).await.unwrap().unwrap();
    let d = doc_of(&p);
    assert_eq!(d.id, id);
    assert_eq!(d.state, "denied");
    assert_eq!(d.grant, GRANT);
    assert_eq!(d.nodes, vec!["box4"]);
    assert_eq!(d.projects, vec!["web"]);
    assert_eq!(d.services, vec!["web"]);
    assert_eq!(d.decision.by.as_deref(), Some("owner"));
    assert_eq!(d.decision.deny_reason.as_deref(), Some("not now"));
    assert_eq!(d.evidence.as_deref(), Some(r#"{"log":"oom"}"#));
    assert_eq!(d.steps.len(), 1);
    assert_eq!(d.steps[0].tool, "homelab_compose");
    let text = proposal_index::render(&d);
    assert!(text.contains(&format!("id: {id}\n")), "{text}");
}
