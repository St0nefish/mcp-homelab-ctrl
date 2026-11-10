//! The baseline tools at the MCP edge (`homelab_compose_baseline_set`, `_add`,
//! `_remove`), over the canned helper: the one approval and what it shows,
//! that a decline runs nothing, what a grant is refused, and the structured
//! changes each answers with.

use approval::elicit::Answer;
use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{BaselineChange, BaselineItemView};
use hlctrl_priv::proto::method::Method;

use super::*;

fn args<T: serde::de::DeserializeOwned>(v: Value) -> Parameters<T> {
    Parameters(serde_json::from_value(v).expect("tool arguments"))
}

fn view(item: Item) -> BaselineItemView {
    BaselineItemView {
        elevated: matches!(item, Item::Privileged),
        item,
    }
}

/// A change to service `web` of `myapp`.
fn web_change(added: Vec<Item>, removed: Vec<Item>, repinned: bool) -> BaselineChange {
    BaselineChange {
        project: hlctrl_priv::proto::types::ProjectName::parse("myapp").unwrap(),
        service: Some("web".into()),
        added: added.into_iter().map(view).collect(),
        removed: removed.into_iter().map(view).collect(),
        repinned,
    }
}

fn cap(name: &str) -> Item {
    Item::Cap { name: name.into() }
}

fn set_args() -> Value {
    json!({"service": "web", "reason": "re-pin after the env change"})
}

/// The calls of `method` whose `dry_run` is `dry`.
fn calls(h: &hlctrl_core::priv_client::testing::FakeHelper, m: Method, dry: bool) -> usize {
    h.calls_of(m)
        .iter()
        .filter(|c| (c.params.get("dry_run") == Some(&json!(true))) == dry)
        .count()
}

/// A set previews with the helper, asks once with what joins and leaves the
/// baseline (the elevated item marked), then makes the change and answers
/// with the structured changes, the node and the reason.
#[tokio::test]
async fn set_previews_asks_once_and_reports_the_changes() {
    let (_d, server, h) = compose_server_fixture();
    h.with_baseline_set(vec![web_change(
        vec![Item::Privileged, cap("NET_RAW")],
        vec![cap("SYS_NICE")],
        true,
    )]);
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_set",
        &[Answer::Approved],
        server.homelab_compose_baseline_set(args(set_args())),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["node"], "nodeA");
    assert_eq!(out["project"], "myapp");
    assert_eq!(out["changed"], true);
    let c = &out["changes"][0];
    assert_eq!(c["node"], "nodeA");
    assert_eq!(c["project"], "myapp");
    assert_eq!(c["service"], "web");
    assert_eq!(c["reason"], "re-pin after the env change");
    assert_eq!(c["added"][0]["item"]["kind"], "privileged");
    assert_eq!(c["added"][0]["elevated"], true);
    assert_eq!(c["removed"][0]["item"]["name"], "SYS_NICE");
    assert_eq!(c["repinned"], true);

    // One preview, one change, one question.
    assert_eq!(calls(&h, Method::ComposeBaselineSet, true), 1);
    assert_eq!(calls(&h, Method::ComposeBaselineSet, false), 1);
    for c in h.calls_of(Method::ComposeBaselineSet) {
        assert_eq!(c.params["role"], "admin");
        assert_eq!(c.params["project"], "myapp");
        assert_eq!(c.params["service"], "web");
    }
    assert_eq!(asked.len(), 1, "{asked:?}");
    let s = &asked[0];
    let first = s.lines().next().unwrap();
    assert_eq!(
        first,
        "Set the baseline of service web of myapp from its current definition on nodeA"
    );
    assert!(s.contains("ELEVATED: privileged"), "{s}");
    assert!(s.contains("REMOVES: cap name=SYS_NICE"), "{s}");
    assert!(
        s.contains("  service web:\n    - privileged  [ELEVATED"),
        "{s}"
    );
    assert!(s.contains("    - cap name=NET_RAW"), "{s}");
    assert!(s.contains("Baseline items removed (service web):"), "{s}");
    assert!(s.contains("to its definition as it is now"), "{s}");
    assert!(
        s.contains("Tool: homelab_compose_baseline_set (compose.baseline_set)"),
        "{s}"
    );
}

/// A decline runs nothing: the helper saw the preview and never the change,
/// and nothing is logged.
#[tokio::test]
async fn a_declined_change_runs_nothing() {
    for tool in ["set", "add", "remove"] {
        let (_d, server, h) = compose_server_fixture();
        h.with_baseline_set(vec![web_change(vec![cap("NET_RAW")], vec![], false)]);
        h.with_baseline_add();
        h.with_baseline_remove();
        let item = json!({"kind": "cap", "name": "NET_RAW"});
        let (name, Json(out), asked) = match tool {
            "set" => {
                let (o, a) = in_asking_session(
                    "homelab_compose_baseline_set",
                    &[Answer::Declined],
                    server.homelab_compose_baseline_set(args(set_args())),
                )
                .await;
                ("homelab_compose_baseline_set", o, a)
            }
            "add" => {
                let (o, a) = in_asking_session(
                    "homelab_compose_baseline_add",
                    &[Answer::Declined],
                    server.homelab_compose_baseline_add(args(
                        json!({"service": "web", "item": item}),
                    )),
                )
                .await;
                ("homelab_compose_baseline_add", o, a)
            }
            _ => {
                let (o, a) = in_asking_session(
                    "homelab_compose_baseline_remove",
                    &[Answer::Declined],
                    server.homelab_compose_baseline_remove(args(
                        json!({"service": "web", "item": item}),
                    )),
                )
                .await;
                ("homelab_compose_baseline_remove", o, a)
            }
        };
        assert_eq!(out.0["error"], "approval_declined", "{name}: {}", out.0);
        assert_eq!(asked.len(), 1, "{name}");
        for m in [
            Method::ComposeBaselineSet,
            Method::ComposeBaselineAdd,
            Method::ComposeBaselineRemove,
        ] {
            assert_eq!(calls(&h, m, false), 0, "{name}: {m:?} made no change");
        }
    }
}

/// A change that would change nothing asks nothing and says so.
#[tokio::test]
async fn a_change_that_changes_nothing_asks_nothing() {
    let (_d, server, h) = compose_server_fixture();
    h.with_baseline_set(vec![]);
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_set",
        &[],
        server.homelab_compose_baseline_set(args(set_args())),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(out.0["changed"], false);
    assert_eq!(out.0["changes"], json!([]));
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(calls(&h, Method::ComposeBaselineSet, false), 0);
}

/// A remove asks with the item listed (elevated marked) and the removal in
/// the headline; the item is sent exactly as the view reports it, for the
/// service the call names.
#[tokio::test]
async fn remove_asks_with_the_item_and_sends_it_exactly() {
    let (_d, server, h) = compose_server_fixture();
    h.with_baseline_remove();
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_remove",
        &[Answer::Approved],
        server.homelab_compose_baseline_remove(args(json!({
            "service": "web", "compose_service": "web", "item": {"kind": "privileged"},
            "reason": "no longer needed"}))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(
        out["changes"][0]["removed"][0]["item"]["kind"],
        "privileged"
    );
    assert_eq!(out["changes"][0]["reason"], "no longer needed");
    let s = &asked[0];
    assert_eq!(
        s.lines().next().unwrap(),
        "Remove from the baseline of service web of myapp on nodeA"
    );
    assert!(s.contains("REMOVES: privileged"), "{s}");
    assert!(s.contains("Baseline items removed (service web):"), "{s}");
    assert!(s.contains("[ELEVATED: root-equivalent on the node]"), "{s}");
    let sent = h.calls_of(Method::ComposeBaselineRemove);
    assert_eq!(sent.len(), 2, "preview and change");
    assert_eq!(sent[1].params["item"], json!({"kind": "privileged"}));
    assert_eq!(sent[1].params["service"], "web");
}

/// An add lists the item as new baseline content, elevated marked; a project
/// item is sent with no service.
#[tokio::test]
async fn add_lists_the_item_and_a_project_item_has_no_service() {
    let (_d, server, h) = compose_server_fixture();
    h.with_baseline_add();
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_add",
        &[Answer::Approved],
        server.homelab_compose_baseline_add(args(json!({
            "service": "web", "item": {"kind": "privileged"}}))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(
        asked[0].lines().next().unwrap(),
        "Add to the baseline of service web of myapp on nodeA"
    );
    assert!(asked[0].contains("ELEVATED: privileged"), "{}", asked[0]);

    let (Json(out), _) = in_asking_session(
        "homelab_compose_baseline_add",
        &[Answer::Approved],
        server.homelab_compose_baseline_add(args(json!({
            "service": "web", "item": {"kind": "include", "path": "/srv/x.yml"}}))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    let sent = h.calls_of(Method::ComposeBaselineAdd);
    assert_eq!(sent[0].params["items"][0]["service"], "web");
    assert_eq!(sent[2].params["items"][0].get("service"), None);
    assert_eq!(out.0["changes"][0].get("service"), None);
}

/// A malformed item is refused before the helper hears of it, and a member
/// the item's kind does not take is refused, not dropped.
#[tokio::test]
async fn a_malformed_item_is_refused_before_anything_is_sent() {
    let (_d, server, h) = compose_server_fixture();
    h.with_baseline_add();
    h.with_baseline_remove();
    for item in [
        json!({"kind": "cap"}),
        json!({"kind": "cap", "name": "NET_RAW", "rw": true}),
        json!({"kind": "nope"}),
        json!("privileged"),
    ] {
        let (Json(out), asked) = in_asking_session(
            "homelab_compose_baseline_remove",
            &[Answer::Approved],
            server.homelab_compose_baseline_remove(args(json!({"service": "web", "item": item}))),
        )
        .await;
        assert_eq!(out.0["error"], "invalid_input", "{item}: {}", out.0);
        assert!(asked.is_empty());
    }
    let (Json(out), _) = in_asking_session(
        "homelab_compose_baseline_add",
        &[Answer::Approved],
        server.homelab_compose_baseline_add(args(json!({
            "service": "web", "compose_service": "bad name!", "item": {"kind": "privileged"}}))),
    )
    .await;
    assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
    assert!(h.calls_of(Method::ComposeBaselineAdd).is_empty());
    assert!(h.calls_of(Method::ComposeBaselineRemove).is_empty());
}

/// A grant is refused all three without a call, even one that lists the ops
/// (no rule can: they are ungrantable), and none of them is listed for it.
#[tokio::test]
async fn a_grant_is_refused_and_cannot_be_given_these_tools() {
    let (_d, server, h) = compose_server_fixture();
    h.with_baseline_add();
    h.with_baseline_remove();
    h.with_baseline_set(vec![]);
    let g = grant_with(json!({"allow": [{
        "ops": ["compose.baseline"],
        "target": {"type": "project", "node": "nodeA", "project": "myapp"}}]}));
    let Json(out) = principal::scope(
        g.clone(),
        server.homelab_compose_baseline_set(args(set_args())),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    let Json(out) = principal::scope(
        g.clone(),
        server.homelab_compose_baseline_add(args(json!({
            "service": "web", "item": {"kind": "privileged"}}))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    let Json(out) = principal::scope(
        g,
        server.homelab_compose_baseline_remove(args(json!({
            "service": "web", "item": {"kind": "privileged"}}))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    for m in [
        Method::ComposeBaselineSet,
        Method::ComposeBaselineAdd,
        Method::ComposeBaselineRemove,
    ] {
        assert!(h.calls_of(m).is_empty(), "{m:?}");
    }
    for (tool, op) in [
        ("homelab_compose_baseline_set", "compose.baseline_set"),
        ("homelab_compose_baseline_add", "compose.baseline_add"),
        ("homelab_compose_baseline_remove", "compose.baseline_remove"),
    ] {
        let spec = json!({"allow": [{"ops": [op],
            "target": {"type": "project", "node": "nodeA", "project": "myapp"}}]});
        assert!(
            serde_json::from_value::<grants::GrantSpec>(spec.clone())
                .ok()
                .is_none_or(|s| !ops::grant_sees(tool, &s)),
            "{tool}"
        );
        assert!(!ops::for_tool(tool).unwrap().grantable, "{tool}");
    }
}
