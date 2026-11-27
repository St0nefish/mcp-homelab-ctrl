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
