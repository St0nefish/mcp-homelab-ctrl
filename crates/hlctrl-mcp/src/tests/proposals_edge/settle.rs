//! What settles a proposal besides the owner's decision, at the MCP edge:
//! the denial cool-off, `homelab_proposal_sync`, `homelab_proposal_resolve`,
//! the flap guard and `homelab_proposal_search`.

use super::*;
use crate::proposals::executor::{ProposalEvent, ProposalEvents};
use crate::proposals::{Proposal, ProposalState, Settle};

const OWNER: &str = "owner@example.org";
const KEY: &str = "nodeA/jellyfin/unhealthy";

impl Fixture {
    async fn sync(&self, who: &Principal, args: Value) -> Value {
        let Json(out) = principal::scope(
            who.clone(),
            self.server
                .homelab_proposal_sync(Parameters(serde_json::from_value(args).expect("args"))),
        )
        .await;
        out.0
    }

    pub(super) async fn resolve(&self, who: &Principal, args: Value) -> Value {
        let Json(out) = principal::scope(
            who.clone(),
            self.server
                .homelab_proposal_resolve(Parameters(serde_json::from_value(args).expect("args"))),
        )
        .await;
        out.0
    }

    async fn search(&self, who: &Principal, args: Value) -> Value {
        let Json(out) = principal::scope(
            who.clone(),
            self.server
                .homelab_proposal_search(Parameters(serde_json::from_value(args).expect("args"))),
        )
        .await;
        out.0
    }

    /// A proposal of `step` under `key` (and `source`, when given) by `who`.
    async fn keyed(&self, who: &Principal, key: &str, source: Option<&str>, step: Value) -> Value {
        let mut p = proposal(json!([step]));
        p["dedupe_key"] = json!(key);
        if let Some(s) = source {
            p["source"] = json!(s);
        }
        self.propose(who, p).await
    }

    fn store(&self) -> crate::proposals::ProposalStore {
        self.server.proposal_store().unwrap()
    }

    async fn move_to(&self, id: i64, from: ProposalState, to: ProposalState, settle: Settle) {
        self.store().transition(id, from, to, settle).await.unwrap();
    }

    /// Make every settled proposal `secs` older (its decision and its last
    /// change), as if the clock had run on.
    async fn age(&self, secs: i64) {
        self.server
            .store
            .as_ref()
            .unwrap()
            .call(move |c| {
                c.execute(
                    "UPDATE proposals SET decided_at = decided_at - ?1, \
                     updated_at = updated_at - ?1",
                    [secs],
                )?;
                Ok::<_, store::StoreError>(())
            })
            .await
            .unwrap();
    }
}

fn up_step() -> Value {
    json!({"tool": "homelab_compose",
           "args": {"service": PROJECT, "operation": "up", "reason": "bring it back"}})
}

fn id_of(out: &Value) -> i64 {
    out["proposal_id"]
        .as_i64()
        .unwrap_or_else(|| panic!("{out}"))
}

fn ids(v: &Value) -> Vec<i64> {
    v.as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .map(|i| i.as_i64().unwrap())
        .collect()
}

#[tokio::test]
async fn a_denied_op_is_refused_for_the_cooloff_and_a_different_one_is_not() {
    let f = fixture().await;
    let first = id_of(&f.keyed(&f.grant, KEY, None, restart_step()).await);
    f.executor_deny(first, "this is the disk, not the process")
        .await;

    // The same op: refused, with what the proposer needs to propose another.
    let again = f.keyed(&f.grant, KEY, None, restart_step()).await;
    assert_eq!(again["error"], "denied_recently", "{again}");
    assert_eq!(again["proposal_id"], first, "{again}");
    assert_eq!(
        again["deny_reason"], "this is the disk, not the process",
        "{again}"
    );
    assert!(again["decided_at"].is_string(), "{again}");
    assert_eq!(f.stored().await.len(), 1, "nothing was stored");

    // Another op for the same key is a proposal like any other.
    let other = f.keyed(&f.grant, KEY, None, up_step()).await;
    assert!(other.get("error").is_none(), "{other}");
    assert_eq!(other["deduped"], false, "{other}");
    let other = id_of(&other);
    assert_ne!(other, first);

    // Another key is not held by the denial, nor is another grant.
    let k2 = f.keyed(&f.grant, "another/key", None, restart_step()).await;
    assert!(k2.get("error").is_none(), "{k2}");
    let o = f.keyed(&f.other, KEY, None, restart_step()).await;
    assert!(o.get("error").is_none(), "{o}");

    // After the cool-off (24h by default) the same op is proposed again.
    f.move_to(
        other,
        ProposalState::Pending,
        ProposalState::Expired,
        Settle::default(),
    )
    .await;
    f.age(25 * 3600).await;
    let late = f.keyed(&f.grant, KEY, None, restart_step()).await;
    assert!(late.get("error").is_none(), "{late}");
    assert_eq!(late["reopened"], false, "{late}");
}

impl Fixture {
    async fn executor_deny(&self, id: i64, why: &str) {
        self.server
            .proposal_executor()
            .unwrap()
            .deny(id, OWNER, Some(why))
            .await
            .unwrap();
    }
}

/// The cool-off is the policy's: `deny_cooloff` set shorter ends sooner.
#[tokio::test]
async fn the_cooloff_is_the_configured_one() {
    let f = fixture_with("proposals:\n  deny_cooloff: 1h\n").await;
    let first = id_of(&f.keyed(&f.grant, KEY, None, restart_step()).await);
    f.executor_deny(first, "no").await;
    let refused = f.keyed(&f.grant, KEY, None, restart_step()).await;
    assert_eq!(refused["error"], "denied_recently", "{refused}");
    f.age(2 * 3600).await;
    let ok = f.keyed(&f.grant, KEY, None, restart_step()).await;
    assert!(ok.get("error").is_none(), "{ok}");
}

#[tokio::test]
async fn sync_supersedes_only_this_grants_pending_proposals_missing_from_the_list() {
    let f = fixture().await;
    let src = Some("alerts");
    let keep = id_of(&f.keyed(&f.grant, "keep", src, restart_step()).await);
    let gone = id_of(&f.keyed(&f.grant, "gone", src, restart_step()).await);
    let running = id_of(&f.keyed(&f.grant, "running", src, restart_step()).await);
    f.move_to(
        running,
        ProposalState::Pending,
        ProposalState::Approved,
        Settle {
            decided_by: Some(OWNER.into()),
            ..Settle::default()
        },
    )
    .await;
    // Another grant, the same source label, a key the list lacks.
    let theirs = id_of(&f.keyed(&f.other, "theirs", src, restart_step()).await);
    // Another source of this grant.
    let elsewhere = id_of(
        &f.keyed(&f.grant, "gone", Some("backups"), restart_step())
            .await,
    );
    // A proposal without a key is not the source's list to settle.
    let keyless = id_of(&f.propose(&f.grant, proposal(json!([restart_step()]))).await);

    let out = f
        .sync(
            &f.grant,
            json!({"source": "alerts", "keys": ["keep", "never-proposed"]}),
        )
        .await;
    assert_eq!(ids(&out["superseded"]), [gone], "{out}");
    let fr = &f;
    let state = |id| async move { fr.read(id).await.state };
    assert_eq!(state(keep).await, ProposalState::Pending);
    assert_eq!(state(gone).await, ProposalState::Superseded);
    assert_eq!(state(running).await, ProposalState::Approved);
    assert_eq!(state(theirs).await, ProposalState::Pending);
    assert_eq!(state(elsewhere).await, ProposalState::Pending);
    assert_eq!(state(keyless).await, ProposalState::Pending);

    // The other grant's own sync settles its own, and never this grant's.
    let out = f
        .sync(&f.other, json!({"source": "alerts", "keys": []}))
        .await;
    assert_eq!(ids(&out["superseded"]), [theirs], "{out}");
    assert_eq!(state(keep).await, ProposalState::Pending);

    // The source defaults to the grant's label ("courier alerts"): the
    // keyless and the other-source proposals are not in it.
    let out = f.sync(&f.grant, json!({"keys": []})).await;
    assert_eq!(ids(&out["superseded"]), Vec::<i64>::new(), "{out}");
}

#[tokio::test]
async fn sync_is_bounded_and_for_grants_only() {
    let f = fixture().await;
    let too_many: Vec<String> = (0..=crate::proposals::tools::MAX_SYNC_KEYS)
        .map(|i| format!("k{i}"))
        .collect();
    let out = f.sync(&f.grant, json!({"keys": too_many})).await;
    assert_eq!(out["error"], "invalid_input", "{out}");
    for bad in [json!(["has space"]), json!([""]), json!(["x".repeat(201)])] {
        let out = f.sync(&f.grant, json!({"keys": bad})).await;
        assert_eq!(out["error"], "invalid_input", "{out}");
    }
    let out = f.sync(&operator(), json!({"keys": []})).await;
    assert_eq!(out["error"], "not_a_grant", "{out}");
    let out = f
        .resolve(&operator(), json!({"dedupe_key": "k", "reason": "r"}))
        .await;
    assert_eq!(out["error"], "not_a_grant", "{out}");
}

/// A grant whose rules do not list the op is refused it.
#[tokio::test]
async fn the_new_ops_are_each_granted_on_their_own() {
    let f = fixture().await;
    let db = f.server.store.clone().unwrap();
    for (op, tool) in [
        ("proposal.sync", "sync"),
        ("proposal.resolve", "resolve"),
        ("proposal.search", "search"),
    ] {
        // Everything but `op`.
        let ops: Vec<&str> = [
            "proposal.create",
            "proposal.list",
            "proposal.read",
            "proposal.sync",
            "proposal.resolve",
            "proposal.search",
        ]
        .into_iter()
        .filter(|o| *o != op)
        .collect();
        let g = mint(
            &db,
            &format!("without-{tool}"),
            json!({"allow": [{"ops": ops, "target": {"type": "global"}}]}),
        )
        .await;
        let out = match tool {
            "sync" => f.sync(&g, json!({"keys": []})).await,
            "resolve" => {
                f.resolve(&g, json!({"dedupe_key": "k", "reason": "r"}))
                    .await
            }
            _ => f.search(&g, json!({"query": "x"})).await,
        };
        assert_eq!(out["error"], "forbidden_by_grant", "{tool}: {out}");
        assert_eq!(out["op"], op, "{tool}: {out}");
    }
}

#[tokio::test]
async fn resolve_settles_pending_only_and_reports_the_running() {
    use std::sync::Mutex;
    #[derive(Default)]
    struct Heard(Mutex<Vec<(ProposalEvent, i64, Option<String>)>>);
    impl ProposalEvents for Heard {
        fn notify(&self, event: ProposalEvent, p: &Proposal) {
            let reason = p
                .result
                .as_ref()
                .and_then(|r| r["reason"].as_str())
                .map(str::to_string);
            self.0.lock().unwrap().push((event, p.id, reason));
        }
    }
    let mut f = fixture().await;
    let heard = Arc::new(Heard::default());
    f.server.proposal_events = heard.clone();

    let pending = id_of(&f.keyed(&f.grant, "pend", None, restart_step()).await);
    let running = id_of(&f.keyed(&f.grant, "run", None, restart_step()).await);
    f.move_to(
        running,
        ProposalState::Pending,
        ProposalState::Approved,
        Settle {
            decided_by: Some(OWNER.into()),
            ..Settle::default()
        },
    )
    .await;

    let out = f
        .resolve(
            &f.grant,
            json!({"dedupe_key": "pend", "reason": "jellyfin is healthy again since 14:08",
                   "evidence": {"status": "resolved"}}),
        )
        .await;
    assert_eq!(ids(&out["resolved"]), [pending], "{out}");
    assert_eq!(ids(&out["running"]), Vec::<i64>::new(), "{out}");
    let p = f.read(pending).await;
    assert_eq!(p.state, ProposalState::Resolved);
    assert_eq!(
        p.result.as_ref().unwrap()["reason"],
        "jellyfin is healthy again since 14:08"
    );
    // Another grant's proposal of the same source and key (the key is free
    // again) is not touched by this grant's resolve.
    let theirs = id_of(
        &f.keyed(&f.other, "pend", Some("courier alerts"), restart_step())
            .await,
    );
    let out = f
        .resolve(
            &f.grant,
            json!({"source": "courier alerts", "dedupe_key": "pend", "reason": "x"}),
        )
        .await;
    assert_eq!(ids(&out["resolved"]), Vec::<i64>::new(), "{out}");
    assert_eq!(f.read(theirs).await.state, ProposalState::Pending);

    // A proposal being run is left to finish, and says so.
    let out = f
        .resolve(
            &f.grant,
            json!({"dedupe_key": "run", "reason": "it recovered"}),
        )
        .await;
    assert_eq!(ids(&out["resolved"]), Vec::<i64>::new(), "{out}");
    assert_eq!(ids(&out["running"]), [running], "{out}");
    assert_eq!(f.read(running).await.state, ProposalState::Approved);
    f.move_to(
        running,
        ProposalState::Approved,
        ProposalState::Executing,
        Settle::default(),
    )
    .await;
    f.move_to(
        running,
        ProposalState::Executing,
        ProposalState::Done,
        Settle {
            result: Some(json!({"outcome": "done"})),
            ..Settle::default()
        },
    )
    .await;
    let done = f.read(running).await;
    assert_eq!(done.state, ProposalState::Done);
    let result = done.result.unwrap();
    assert_eq!(result["outcome"], "done");
    assert_eq!(result["condition_cleared"]["reason"], "it recovered");

    // Nothing to resolve is an empty answer; bad values are refused.
    let out = f
        .resolve(&f.grant, json!({"dedupe_key": "nothing", "reason": "r"}))
        .await;
    assert_eq!(ids(&out["resolved"]), Vec::<i64>::new(), "{out}");
    for args in [
        json!({"dedupe_key": "has space", "reason": "r"}),
        json!({"dedupe_key": "k", "reason": ""}),
        json!({"dedupe_key": "k", "reason": "x".repeat(1001)}),
        json!({"dedupe_key": "k", "reason": "esc\u{1b}[0m"}),
        json!({"dedupe_key": "k", "reason": "r", "evidence": "e".repeat(70_000)}),
    ] {
        let out = f.resolve(&f.grant, args.clone()).await;
        assert_eq!(out["error"], "invalid_input", "{args}: {out}");
    }

    // Matrix hears of the resolution only (not of the one being run), and
    // the call is not announced to the grant by a callback: Resolved is the
    // Matrix event.
    let heard = heard.0.lock().unwrap().clone();
    let resolved: Vec<_> = heard
        .iter()
        .filter(|(e, ..)| *e == ProposalEvent::Resolved)
        .collect();
    assert_eq!(resolved.len(), 1, "{heard:?}");
    assert_eq!(resolved[0].1, pending);
    assert_eq!(
        resolved[0].2.as_deref(),
        Some("jellyfin is healthy again since 14:08")
    );
}

#[tokio::test]
async fn the_same_op_again_within_the_flap_window_reopens_the_proposal() {
    use std::sync::Mutex;
    #[derive(Default)]
    struct Heard(Mutex<Vec<(ProposalEvent, ProposalState)>>);
    impl ProposalEvents for Heard {
        fn notify(&self, event: ProposalEvent, p: &Proposal) {
            self.0.lock().unwrap().push((event, p.state));
        }
    }
    let mut f = fixture().await;
    let heard = Arc::new(Heard::default());
    f.server.proposal_events = heard.clone();

    let id = id_of(&f.keyed(&f.grant, KEY, None, restart_step()).await);
    let out = f
        .resolve(&f.grant, json!({"dedupe_key": KEY, "reason": "healthy"}))
        .await;
    assert_eq!(ids(&out["resolved"]), [id], "{out}");

    let mut again = proposal(json!([restart_step()]));
    again["dedupe_key"] = json!(KEY);
    again["rationale"] = json!("it is failing again");
    again["priority"] = json!(77);
    let out = f.propose(&f.grant, again).await;
    assert_eq!(out["proposal_id"], id, "{out}");
    assert_eq!(out["reopened"], true, "{out}");
    assert_eq!(out["deduped"], false, "{out}");
    assert_eq!(out["state"], "pending", "{out}");
    let p = f.read(id).await;
    assert_eq!(p.state, ProposalState::Pending);
    assert_eq!(p.rationale, "it is failing again");
    assert_eq!(p.priority, 77);
    let kinds: Vec<&str> = p.log.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["created", "resolved", "reopened"]);
    assert_eq!(f.stored().await.len(), 1, "no second proposal");
    // The dashboard-facing reads carry the log.
    let got = f.get(&f.grant, &json!(id)).await;
    assert_eq!(got["proposal"]["log"][2]["kind"], "reopened", "{got}");

    // The owner hears of a reopening as a new notice, and of the
    // resolution.
    assert_eq!(
        *heard.0.lock().unwrap(),
        [
            (ProposalEvent::Created, ProposalState::Pending),
            (ProposalEvent::Resolved, ProposalState::Resolved),
            (ProposalEvent::Reopened, ProposalState::Pending),
        ]
    );

    // Resolved, but then outside the window (15m by default): a new one.
    f.resolve(&f.grant, json!({"dedupe_key": KEY, "reason": "healthy"}))
        .await;
    f.age(16 * 60).await;
    let late = f.keyed(&f.grant, KEY, None, restart_step()).await;
    assert_eq!(late["reopened"], false, "{late}");
    let late = id_of(&late);
    assert_ne!(late, id);

    // Resolved inside the window but for other steps: a new one.
    f.resolve(&f.grant, json!({"dedupe_key": KEY, "reason": "healthy"}))
        .await;
    let other = f.keyed(&f.grant, KEY, None, up_step()).await;
    assert_eq!(other["reopened"], false, "{other}");
    assert_ne!(id_of(&other), late);
}

#[tokio::test]
async fn the_flap_window_is_the_configured_one_and_the_rate_cap_still_applies() {
    // A zero-ish window cannot be set (30s is the floor); an hour is.
    let f = fixture_with("proposals:\n  flap_window: 2h\n  rate_cap: 2\n").await;
    let id = id_of(&f.keyed(&f.grant, KEY, None, restart_step()).await);
    f.resolve(&f.grant, json!({"dedupe_key": KEY, "reason": "healthy"}))
        .await;
    f.age(3600).await;
    let b = f.keyed(&f.grant, "second", None, restart_step()).await;
    assert!(b.get("error").is_none(), "{b}");
    // Two creations in the hour: the reopening is refused by the cap.
    let refused = f.keyed(&f.grant, KEY, None, restart_step()).await;
    assert_eq!(refused["error"], "proposal_rate_limited", "{refused}");
    assert_eq!(f.read(id).await.state, ProposalState::Resolved);
}

/// A finished proposal of `step` under `key`, with `rationale`, decided by
/// `deny` (denied with that reason) or approved and `Done`.
async fn finished(
    f: &Fixture,
    who: &Principal,
    key: &str,
    rationale: &str,
    deny: Option<&str>,
) -> i64 {
    let mut p = proposal(json!([restart_step()]));
    p["dedupe_key"] = json!(key);
    p["rationale"] = json!(rationale);
    let id = id_of(&f.propose(who, p).await);
    match deny {
        Some(why) => f.executor_deny(id, why).await,
        None => {
            f.move_to(
                id,
                ProposalState::Pending,
                ProposalState::Approved,
                Settle {
                    decided_by: Some(OWNER.into()),
                    ..Settle::default()
                },
            )
            .await;
            f.move_to(
                id,
                ProposalState::Approved,
                ProposalState::Executing,
                Settle::default(),
            )
            .await;
            f.move_to(
                id,
                ProposalState::Executing,
                ProposalState::Done,
                Settle {
                    result: Some(json!({"outcome": "done"})),
                    ..Settle::default()
                },
            )
            .await;
        }
    }
    id
}

#[tokio::test]
async fn search_returns_finished_proposals_of_the_callers_grant_ranked() {
    let f = fixture().await;
    let best = finished(
        &f,
        &f.grant,
        "box4/socket-proxy/unhealthy",
        "socket-proxy unhealthy after dockerd restart: restart the proxy",
        None,
    )
    .await;
    let denied = finished(
        &f,
        &f.grant,
        "box4/db/oom",
        "the proxy ran out of memory",
        Some("raise the limit instead"),
    )
    .await;
    let theirs = finished(
        &f,
        &f.other,
        "box9/socket-proxy/unhealthy",
        "socket-proxy unhealthy on another box",
        None,
    )
    .await;
    // A pending one matches the words and is not found.
    let mut live = proposal(json!([restart_step()]));
    live["dedupe_key"] = json!("live");
    live["rationale"] = json!("socket-proxy unhealthy right now");
    let live = id_of(&f.propose(&f.grant, live).await);

    let out = f
        .search(&f.grant, json!({"query": "socket-proxy unhealthy dockerd"}))
        .await;
    assert!(out.get("error").is_none(), "{out}");
    let hits = out["hits"].as_array().unwrap();
    let found: Vec<i64> = hits.iter().map(|h| h["id"].as_i64().unwrap()).collect();
    assert_eq!(found[0], best, "{out}");
    assert!(!found.contains(&theirs), "another grant's: {out}");
    assert!(!found.contains(&live), "a pending one: {out}");
    assert_eq!(out["count"], hits.len());
    let h = &hits[0];
    assert_eq!(h["rank"], 1);
    assert_eq!(h["state"], "done");
    assert_eq!(h["decision"], "approved");
    assert_eq!(h["approver"], OWNER);
    assert_eq!(h["source"], "courier alerts");
    assert_eq!(h["dedupe_key"], "box4/socket-proxy/unhealthy");
    assert!(h["result"].as_str().unwrap().contains("done"), "{h}");
    assert!(
        h["created_at"].is_string() && h["updated_at"].is_string(),
        "{h}"
    );
    assert!(h["score"].as_f64().unwrap() > 0.0, "{h}");

    // A denial is found by its reason, with the reason.
    let out = f
        .search(&f.grant, json!({"query": "raise the limit"}))
        .await;
    assert_eq!(out["hits"][0]["id"], denied, "{out}");
    assert_eq!(out["hits"][0]["decision"], "denied", "{out}");
    assert_eq!(
        out["hits"][0]["deny_reason"], "raise the limit instead",
        "{out}"
    );

    // An operator searches every grant's.
    let all = f
        .search(&operator(), json!({"query": "socket-proxy unhealthy"}))
        .await;
    let found: Vec<i64> = all["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_i64().unwrap())
        .collect();
    assert!(found.contains(&best) && found.contains(&theirs), "{all}");
    assert!(!found.contains(&live), "{all}");

    // The limit is bounded.
    let one = f
        .search(&operator(), json!({"query": "proxy unhealthy", "limit": 1}))
        .await;
    assert_eq!(one["count"], 1, "{one}");
    for limit in [0, 51] {
        let out = f
            .search(&f.grant, json!({"query": "proxy", "limit": limit}))
            .await;
        assert_eq!(out["error"], "invalid_input", "{limit}: {out}");
    }
}

#[tokio::test]
async fn search_text_is_words_and_what_is_indexed_is_cleaned() {
    let f = fixture().await;
    let id = finished(
        &f,
        &f.grant,
        "k",
        "restart jellyfin\tafter the\u{200b}update\u{202e}",
        None,
    )
    .await;
    let out = f
        .search(&f.grant, json!({"query": "jellyfin update"}))
        .await;
    assert_eq!(out["hits"][0]["id"], id, "{out}");
    // The index holds no control or invisible character.
    let text: String = f
        .server
        .store
        .as_ref()
        .unwrap()
        .call(move |c| {
            Ok::<_, store::StoreError>(c.query_row(
                "SELECT rationale FROM proposal_search WHERE rowid = ?1",
                [id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(
        !text
            .chars()
            .any(|c| c.is_control() || ('\u{200b}'..='\u{200f}').contains(&c) || c == '\u{202e}'),
        "{text:?}"
    );

    for q in [
        "\"",
        "*",
        "jellyfin*",
        "NEAR(jellyfin update)",
        "NEAR(",
        "jellyfin OR",
        "OR OR",
        ")",
        "(jellyfin",
        "rationale:jellyfin",
        "{source rationale}: jellyfin",
        "\"unterminated",
        "x' OR 1=1 --",
    ] {
        let out = f.search(&f.grant, json!({"query": q})).await;
        let err = out["error"].as_str();
        assert!(matches!(err, None | Some("invalid_input")), "{q:?}: {out}");
    }
    // Syntax is words, not syntax: a column filter does not narrow.
    let out = f
        .search(&f.grant, json!({"query": "source:nothing jellyfin"}))
        .await;
    assert_eq!(out["hits"][0]["id"], id, "{out}");
    // No word, or too long a query, is refused.
    for q in [String::new(), "***".into(), "w ".repeat(300)] {
        let out = f.search(&f.grant, json!({"query": q})).await;
        assert_eq!(out["error"], "invalid_input", "{out}");
    }
}

/// Without a wiki the search is the local index's, marked degraded.
#[tokio::test]
async fn without_a_wiki_the_search_is_local_and_degraded() {
    let f = fixture().await;
    let id = finished(&f, &f.grant, "k", "restart jellyfin", None).await;
    let out = f.search(&f.grant, json!({"query": "jellyfin"})).await;
    assert_eq!(out["source"], "local", "{out}");
    assert_eq!(out["degraded"]["mode"], "local", "{out}");
    assert_eq!(out["degraded"]["reason"], "not_configured", "{out}");
    assert_eq!(out["hits"][0]["id"], id, "{out}");
}

/// With a wiki the wiki ranks and the store answers: each hit is resolved
/// by the id in its path against the local rows, scoped to the caller and
/// to finished proposals; a document with no row, any other path and a
/// malformed id are dropped; the score is the wiki's; only the query's
/// words are sent, and the wiki is asked for its maximum.
#[tokio::test]
async fn with_a_wiki_hits_are_ranked_by_it_and_resolved_locally() {
    use hlctrl_core::changelog::search::fake as wiki_fake;
    let mut f = fixture().await;
    let mine = finished(&f, &f.grant, "a", "restart the proxy", None).await;
    let denied = finished(&f, &f.grant, "b", "the proxy oom", Some("no")).await;
    let theirs = finished(&f, &f.other, "c", "restart their proxy", None).await;
    let mut live = proposal(json!([restart_step()]));
    live["dedupe_key"] = json!("live");
    let live = id_of(&f.propose(&f.grant, live).await);
    let wiki = wiki_fake::FakeWiki::start().await;
    let p = |id: i64| format!("proposals/{id}.md");
    let rows = [
        (p(theirs), 0.95, "x".to_string()),
        (p(live), 0.94, "x".to_string()),
        ("proposals/999999.md".to_string(), 0.93, "x".to_string()),
        (format!("proposals/0{mine}.md"), 0.92, "x".to_string()),
        ("changes/2026-01-01-x.md".to_string(), 0.91, "x".to_string()),
        (p(denied), 0.5, "the wiki's own text".to_string()),
        (p(mine), 0.8, "x".to_string()),
        (p(mine), 0.3, "x".to_string()),
    ];
    wiki.set_reply(wiki_fake::Reply::Search(rows.to_vec()));
    f.server.wiki = authz::WikiSlot::on(wiki.wiki());
    // The index is on, as on a server with a state clone.
    f.server.proposal_index = Some(Arc::new(tokio::sync::Notify::new()));

    let out = f
        .search(
            &f.grant,
            json!({"query": "NEAR(\"proxy\" OR restart*) rationale:x"}),
        )
        .await;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["source"], "wiki", "{out}");
    assert!(out.get("degraded").is_none(), "{out}");
    let hits = out["hits"].as_array().unwrap();
    let found: Vec<i64> = hits.iter().map(|h| h["id"].as_i64().unwrap()).collect();
    assert_eq!(found, vec![mine, denied], "{out}");
    assert_eq!(hits[0]["rank"], 1);
    assert_eq!(hits[0]["score"], 0.8);
    assert_eq!(hits[1]["rank"], 2);
    assert_eq!(hits[1]["decision"], "denied");
    assert_eq!(hits[1]["deny_reason"], "no");
    // Nothing of the document is returned: the rationale is the row's.
    assert_eq!(hits[1]["rationale"], "the proxy oom");
    assert!(!out.to_string().contains("the wiki's own text"), "{out}");

    let req = &wiki.requests()[0];
    let args = req.arguments();
    assert_eq!(args["path_prefix"], "proposals/");
    assert_eq!(args["limit"], 100);
    assert_eq!(args["query"], "NEAR proxy OR restart rationale x");

    // An operator sees every grant's, still only finished ones.
    let out = f.search(&operator(), json!({"query": "proxy"})).await;
    let found: Vec<i64> = out["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_i64().unwrap())
        .collect();
    assert_eq!(found, vec![theirs, mine, denied], "{out}");

    // The limit cuts the resolved hits.
    let out = f
        .search(&operator(), json!({"query": "proxy", "limit": 1}))
        .await;
    assert_eq!(out["count"], 1, "{out}");
    assert_eq!(out["hits"][0]["id"], theirs, "{out}");

    // A query with no word sends nothing.
    let before = wiki.requests().len();
    let out = f.search(&f.grant, json!({"query": "*** ()"})).await;
    assert_eq!(out["error"], "invalid_input", "{out}");
    assert_eq!(wiki.requests().len(), before);
}

/// A wiki whose ranking holds none of the caller's proposals (another
/// grant's documents filled it) or misses one not yet written still finds
/// the caller's own: the local index fills the hits behind the wiki's,
/// de-duplicated by id, `source` `wiki+local`.
#[tokio::test]
async fn the_local_index_fills_what_the_wiki_ranking_misses() {
    use hlctrl_core::changelog::search::fake as wiki_fake;
    let mut f = fixture().await;
    let mut mine = Vec::new();
    for k in ["a1", "a2", "a3"] {
        mine.push(finished(&f, &f.grant, k, "restart the proxy", None).await);
    }
    let mut theirs = Vec::new();
    for k in ["b1", "b2", "b3", "b4", "b5"] {
        theirs.push(finished(&f, &f.other, k, "restart their proxy", None).await);
    }
    let wiki = wiki_fake::FakeWiki::start().await;
    f.server.wiki = authz::WikiSlot::on(wiki.wiki());
    f.server.proposal_index = Some(Arc::new(tokio::sync::Notify::new()));
    let rows = |ids: &[i64]| -> Vec<(String, f64, String)> {
        ids.iter()
            .enumerate()
            .map(|(i, id)| {
                (
                    format!("proposals/{id}.md"),
                    0.9 - i as f64 / 100.0,
                    "x".into(),
                )
            })
            .collect()
    };

    // Crowded out: the wiki ranks only the other grant's documents.
    wiki.set_reply(wiki_fake::Reply::Search(rows(&theirs)));
    let out = f.search(&f.grant, json!({"query": "proxy"})).await;
    assert_eq!(out["source"], "wiki+local", "{out}");
    assert_eq!(out["wiki_hits"], 0, "{out}");
    let mut found: Vec<i64> = out["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_i64().unwrap())
        .collect();
    found.sort_unstable();
    assert_eq!(found, mine, "{out}");
    assert!(out.get("degraded").is_none(), "{out}");

    // Not yet written: the wiki holds one of the caller's documents; the
    // others follow it, each once, ranked after it.
    wiki.set_reply(wiki_fake::Reply::Search(rows(&[mine[1], theirs[0]])));
    let out = f.search(&f.grant, json!({"query": "proxy"})).await;
    assert_eq!(out["source"], "wiki+local", "{out}");
    assert_eq!(out["wiki_hits"], 1, "{out}");
    let hits = out["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 3, "{out}");
    assert_eq!(hits[0]["id"], mine[1], "{out}");
    let ranks: Vec<u64> = hits.iter().map(|h| h["rank"].as_u64().unwrap()).collect();
    assert_eq!(ranks, vec![1, 2, 3], "{out}");

    // Enough of the wiki's own: the local index adds nothing.
    let out = f
        .search(&f.grant, json!({"query": "proxy", "limit": 1}))
        .await;
    assert_eq!(out["source"], "wiki", "{out}");
    assert_eq!(out["hits"][0]["id"], mine[1], "{out}");
}

/// A wiki that answered keeps its hits when the local fill-in then fails
/// (here, its FTS table is gone): they are returned alone, `source` `wiki`.
#[tokio::test]
async fn a_failing_local_fill_in_keeps_the_wiki_hits() {
    use hlctrl_core::changelog::search::fake as wiki_fake;
    let mut f = fixture().await;
    let mine = finished(&f, &f.grant, "a", "restart the proxy", None).await;
    let wiki = wiki_fake::FakeWiki::start().await;
    wiki.set_reply(wiki_fake::rows(&[(
        &format!("proposals/{mine}.md"),
        0.9,
        "x",
    )]));
    f.server.wiki = authz::WikiSlot::on(wiki.wiki());
    f.server.proposal_index = Some(Arc::new(tokio::sync::Notify::new()));
    f.server
        .store
        .as_ref()
        .unwrap()
        .call(|c| {
            c.execute_batch("DROP TABLE proposal_search")?;
            Ok::<_, store::StoreError>(())
        })
        .await
        .unwrap();

    // Short of the limit, so the fill-in runs, and fails.
    let out = f.search(&f.grant, json!({"query": "proxy"})).await;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["source"], "wiki", "{out}");
    assert_eq!(out["wiki_hits"], 1, "{out}");
    assert_eq!(out["hits"][0]["id"], mine, "{out}");
}

/// A wiki on a server whose index is off (no state clone, so no documents of
/// its own in the wiki) is not asked: the local index answers, `index_off`.
#[tokio::test]
async fn with_the_index_off_the_wiki_is_not_asked() {
    use hlctrl_core::changelog::search::fake as wiki_fake;
    let mut f = fixture().await;
    let id = finished(&f, &f.grant, "k", "restart jellyfin", None).await;
    let wiki = wiki_fake::FakeWiki::start().await;
    wiki.set_reply(wiki_fake::rows(&[(
        &format!("proposals/{id}.md"),
        0.9,
        "x",
    )]));
    f.server.wiki = authz::WikiSlot::on(wiki.wiki());
    assert!(f.server.proposal_index.is_none());
    let out = f.search(&f.grant, json!({"query": "jellyfin"})).await;
    assert_eq!(out["source"], "local", "{out}");
    assert_eq!(out["degraded"]["reason"], "index_off", "{out}");
    assert_eq!(out["hits"][0]["id"], id, "{out}");
    assert!(wiki.requests().is_empty(), "the wiki was asked");
}

/// A wiki that does not answer, or answers a failure, leaves the search to
/// the local index, marked degraded with the reason.
#[tokio::test]
async fn a_failing_wiki_falls_back_to_the_local_index() {
    use hlctrl_core::changelog::search::fake as wiki_fake;
    let mut f = fixture().await;
    f.server.proposal_index = Some(Arc::new(tokio::sync::Notify::new()));
    let id = finished(&f, &f.grant, "k", "restart jellyfin", None).await;

    let refused = wiki_fake::refused_base();
    f.server.wiki = authz::WikiSlot::on(wiki_fake::client(&refused.base(), wiki_fake::TOKEN));
    let out = f.search(&f.grant, json!({"query": "jellyfin"})).await;
    assert_eq!(out["source"], "local", "{out}");
    assert_eq!(out["degraded"]["reason"], "unreachable", "{out}");
    assert_eq!(out["hits"][0]["id"], id, "{out}");

    let wiki = wiki_fake::FakeWiki::start().await;
    for (reply, reason) in [
        (wiki_fake::Reply::Status(503), "server"),
        (wiki_fake::Reply::Status(401), "wiki_error"),
        (
            wiki_fake::Reply::JsonRpcError(-32603, "Failed to generate query embedding".into()),
            "embedding_unavailable",
        ),
        (wiki_fake::Reply::Body("not json".into()), "wiki_error"),
    ] {
        wiki.set_reply(reply);
        f.server.wiki = authz::WikiSlot::on(wiki.wiki());
        let out = f.search(&f.grant, json!({"query": "jellyfin"})).await;
        assert_eq!(out["source"], "local", "{out}");
        assert_eq!(out["degraded"]["reason"], reason, "{out}");
        assert_eq!(out["hits"][0]["id"], id, "{out}");
        // The notice is fixed text, never the wiki's.
        assert!(
            !out["degraded"]["message"]
                .as_str()
                .unwrap()
                .contains("says no"),
            "{out}"
        );
    }
}

#[tokio::test]
async fn the_new_tools_are_listed_with_proposals_and_only_then() {
    let on = fixture().await;
    for t in [
        "homelab_proposal_sync",
        "homelab_proposal_resolve",
        "homelab_proposal_search",
    ] {
        assert!(proposals::tools::TOOLS.contains(&t), "{t}");
        assert!(on.server.tool_visibility(&on.grant, t).is_ok(), "{t}");
        let off = fixture_with("proposals:\n  enabled: false\n").await;
        assert!(off.server.tool_visibility(&off.grant, t).is_err(), "{t}");
    }
    // A grant not holding the op does not see the tool.
    let db = on.server.store.clone().unwrap();
    let g = mint(
        &db,
        "propose-only",
        json!({"allow": [{"ops": ["proposal.create"], "target": {"type": "global"}}]}),
    )
    .await;
    assert!(
        on.server
            .tool_visibility(&g, "homelab_proposal_search")
            .is_err()
    );
    assert!(on.server.tool_visibility(&g, "homelab_propose").is_ok());
}

/// The agent words each step's `reason` afresh on every run: a reworded one
/// is the same op for the cool-off and the flap guard.
#[tokio::test]
async fn a_reworded_reason_does_not_dodge_the_cooloff_or_the_flap_guard() {
    let reworded = |reason: &str| {
        json!({"tool": "homelab_compose",
               "args": {"service": PROJECT, "operation": "restart", "reason": reason}})
    };
    let f = fixture().await;
    let first = id_of(
        &f.keyed(&f.grant, KEY, None, reworded("plex is wedged"))
            .await,
    );
    f.executor_deny(first, "no").await;
    let again = f
        .keyed(
            &f.grant,
            KEY,
            None,
            reworded("jellyfin healthcheck failing for 10 minutes"),
        )
        .await;
    assert_eq!(again["error"], "denied_recently", "{again}");
    assert_eq!(again["proposal_id"], first, "{again}");

    let id = id_of(
        &f.keyed(&f.grant, "flapping", None, reworded("first words"))
            .await,
    );
    f.resolve(
        &f.grant,
        json!({"dedupe_key": "flapping", "reason": "healthy"}),
    )
    .await;
    let back = f
        .keyed(&f.grant, "flapping", None, reworded("other words"))
        .await;
    assert_eq!(back["reopened"], true, "{back}");
    assert_eq!(back["proposal_id"], id, "{back}");
}
