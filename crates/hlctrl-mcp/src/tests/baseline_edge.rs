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
        seeded: false,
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

/// A change adding more items than one approval can show is refused before
/// the owner is asked (not after he approved a list cut short), runs nothing,
/// and says so in one line without a run of spaces.
#[tokio::test]
async fn a_change_the_approval_cannot_show_whole_is_refused_before_it_asks() {
    let (_d, server, h) = compose_server_fixture();
    let caps: Vec<Item> = (0..60)
        .map(|n| cap(&format!("CAP_{n:03}_{}", "Y".repeat(80))))
        .collect();
    h.with_baseline_set(vec![web_change(caps, vec![], false)]);
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_set",
        &[Answer::Approved],
        server.homelab_compose_baseline_set(args(set_args())),
    )
    .await;
    assert_eq!(out.0["error"], "approval_unavailable", "{}", out.0);
    assert_eq!(out.0["reason"], "too_many_items", "{}", out.0);
    assert!(asked.is_empty(), "the owner was asked: {asked:?}");
    let msg = out.0["message"].as_str().unwrap();
    assert!(!msg.contains("  "), "{msg:?}");
    assert!(msg.contains("nothing ran"), "{msg}");
    assert_eq!(calls(&h, Method::ComposeBaselineSet, false), 0, "applied");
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

/// A change that creates the record shows the owner the seed it records, marked,
/// before anything else it does: the seeded items become the tenant's ceiling.
#[tokio::test]
async fn the_approval_lists_the_seed_of_a_record_the_change_creates() {
    let (_d, server, h) = compose_server_fixture();
    h.with_baseline_set(vec![
        BaselineChange {
            seeded: true,
            ..web_change(vec![cap("SYS_NICE")], vec![], false)
        },
        web_change(vec![cap("NET_RAW")], vec![], false),
    ]);
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_set",
        &[Answer::Approved],
        server.homelab_compose_baseline_set(args(set_args())),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(out.0["changes"][0]["seeded"], true, "{}", out.0);
    let s = &asked[0];
    // The seed is a second entry for the same service: the target still names
    // the service the call changes.
    assert_eq!(
        s.lines().next().unwrap(),
        "Set the baseline of service web of myapp from its current definition on nodeA",
        "{s}"
    );
    assert!(
        s.contains("    - cap name=SYS_NICE  [seeded from the running containers]"),
        "{s}"
    );
    assert!(s.contains("    - cap name=NET_RAW\n"), "{s}");
}

/// A change the approval cannot show whole is refused before anything is asked
/// even where no call scope says which gate the session has (the check fails
/// closed there, on the default session), not left to `no_call` or to an
/// approval of a list cut short.
#[tokio::test]
async fn the_fit_check_runs_outside_a_call_scope() {
    let (_d, server, _h) = compose_server_fixture();
    let caps: Vec<Item> = (0..60)
        .map(|n| cap(&format!("CAP_{n:03}_{}", "Y".repeat(80))))
        .collect();
    let principal = Principal::Operator {
        credential: principal::OperatorCredential::Unauthenticated,
        sub: None,
        client_id: None,
    };
    let err = server
        .approve_baseline_change(
            &principal,
            "homelab_compose_baseline_set",
            "compose.baseline_set",
            "nodeA",
            Some("web"),
            &[web_change(caps, vec![], false)],
        )
        .await
        .expect_err("refused");
    assert!(
        matches!(
            err,
            HlError::ApprovalUnavailable {
                reason: "too_many_items",
                ..
            }
        ),
        "{err:?}"
    );
}

/// What the owner approved is what is applied: the change is asked of the
/// helper with the plan of the preview as `expect`, and when the helper finds
/// the project changed since (it computes another plan) the call fails with the
/// helper's `conflict` (reason `changed`), the owner having been asked once
/// and nothing written.
#[tokio::test]
async fn the_change_is_applied_only_as_it_was_previewed() {
    use hlctrl_priv::proto::docker_ops::{BaselineChangeResult, ComposeBaselineSet};
    use hlctrl_priv::proto::{ErrorKind, HelperError};
    let (_d, server, h) = compose_server_fixture();
    let changes = vec![web_change(vec![cap("NET_RAW")], vec![], false)];
    // The files change between the preview and the change: the plan the
    // helper computes for the change is another.
    h.on::<ComposeBaselineSet, _>(move |p| {
        if p.dry_run {
            return Ok(BaselineChangeResult {
                created: false,
                changes: changes.clone(),
                plan: "plan-as-previewed".into(),
            });
        }
        match p.expect.as_deref() {
            Some("plan-as-previewed") => Err(HelperError::new(
                ErrorKind::Conflict,
                "the baseline change is not the one that was approved",
            )
            .with("reason", "changed")),
            other => Ok(BaselineChangeResult {
                created: false,
                changes: vec![],
                plan: format!("applied with {other:?}"),
            }),
        }
    });
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_set",
        &[Answer::Approved],
        server.homelab_compose_baseline_set(args(set_args())),
    )
    .await;
    assert_eq!(asked.len(), 1, "{asked:?}");
    let sent = h.calls_of(Method::ComposeBaselineSet);
    assert_eq!(sent.len(), 2, "preview and change");
    assert_eq!(sent[0].params["dry_run"], true);
    assert_eq!(sent[0].params.get("expect"), None);
    assert_eq!(sent[1].params.get("dry_run"), None);
    assert_eq!(sent[1].params["expect"], "plan-as-previewed");
    assert_eq!(out.0["error"], "helper", "{}", out.0);
    assert_eq!(out.0["kind"], "conflict", "{}", out.0);
    assert_eq!(out.0["data"]["reason"], "changed", "{}", out.0);
    assert!(out.0.get("changes").is_none(), "{}", out.0);
}

/// A project item (a network definition) takes no `compose_service`: both
/// `add` and `remove` refuse the combination before the helper hears of it,
/// and name the argument.
#[tokio::test]
async fn a_project_item_with_a_compose_service_is_refused() {
    let (_d, server, h) = compose_server_fixture();
    h.with_baseline_add();
    h.with_baseline_remove();
    let item = json!({"kind": "include", "path": "/srv/x.yml"});
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_add",
        &[Answer::Approved],
        server.homelab_compose_baseline_add(args(json!({
            "service": "web", "compose_service": "web", "item": item}))),
    )
    .await;
    assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
    assert!(
        out.0["message"]
            .as_str()
            .unwrap()
            .contains("compose_service")
    );
    assert!(asked.is_empty());
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_remove",
        &[Answer::Approved],
        server.homelab_compose_baseline_remove(args(json!({
            "service": "web", "compose_service": "web", "item": item}))),
    )
    .await;
    assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
    assert!(asked.is_empty());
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

// ---------------------------------------------------------------------------
// The history in git: every change copies the node's record to
// `baseline/<node>/<project>.json` of the state repo, best effort.
// ---------------------------------------------------------------------------

use hlctrl_priv::proto::docker_ops::{
    BaselineOrigin, BaselineServiceView, BaselineView, ComposeBaseline,
};
use hlctrl_priv::proto::fs_ops::{SecretScrub, SecretScrubResult};
use std::sync::Mutex as StdMutex;

fn run_git(dir: &std::path::Path, args: &[&str]) {
    let st = std::process::Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .expect("git runs");
    assert!(st.success(), "git {args:?} failed");
}

/// A server whose state root is a clone of a bare `state.git` holding the
/// inventory, over a helper that serves a `myapp` record (the one in
/// `record`, which a test changes to change the node) and an identity scrub.
struct HistoryFixture {
    dir: tempfile::TempDir,
    server: HomelabServer,
    helper: hlctrl_core::priv_client::testing::FakeHelper,
    record: Arc<StdMutex<BaselineView>>,
}

impl HistoryFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let bare = dir.path().join("state.git");
        std::fs::create_dir_all(&bare).unwrap();
        run_git(&bare, &["init", "--bare", "-q", "-b", "master"]);
        let seed = dir.path().join("seed");
        run_git(dir.path(), &["clone", "-q", bare.to_str().unwrap(), "seed"]);
        run_git(&seed, &["checkout", "-q", "-b", "master"]);
        write_inventory(
            &seed,
            &format!("nodes:\n{}", zfs_node_yaml("nodeA", "nodea-host")),
        );
        run_git(&seed, &["add", "-A"]);
        run_git(&seed, &["commit", "-q", "-m", "inventory"]);
        run_git(&seed, &["push", "-q", "-u", "origin", "master"]);
        let clone = dir.path().join("state");
        run_git(
            dir.path(),
            &["clone", "-q", bare.to_str().unwrap(), "state"],
        );
        run_git(&clone, &["config", "user.name", "tools"]);
        run_git(&clone, &["config", "user.email", "tools@t"]);
        // A global `core.hooksPath` would shadow the bare repo's own hooks.
        run_git(
            &bare,
            &[
                "config",
                "core.hooksPath",
                bare.join("hooks").to_str().unwrap(),
            ],
        );

        let h = compose_helper(vec![compose_row("myapp", "web")]);
        h.on::<hlctrl_priv::proto::docker_ops::ComposeLocate, _>(|_| {
            use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};
            Ok(hlctrl_priv::proto::docker_ops::LocateResult {
                dir: PathRef {
                    root: RootName::parse("apps").unwrap(),
                    rel: RelPath::parse("myapp").unwrap(),
                },
                files: vec![RelPath::parse("compose.yaml").unwrap()],
                from: hlctrl_priv::proto::docker_ops::ProjectSource::Probe,
            })
        });
        let record = Arc::new(StdMutex::new(record_with(&[cap("NET_RAW")])));
        let r = record.clone();
        h.on::<ComposeBaseline, _>(move |_| Ok(r.lock().unwrap().clone()));
        h.on::<SecretScrub, _>(|p| {
            Ok(SecretScrubResult {
                lines: p.lines,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
        h.on::<hlctrl_priv::proto::docker_ops::ComposeDiscover, _>(|_| {
            use hlctrl_priv::proto::docker_ops::{
                DiscoverResult, DiscoveredProject, ProjectSource,
            };
            use hlctrl_priv::proto::types::{PathRef, ProjectName, RelPath, RootName};
            Ok(DiscoverResult {
                projects: vec![DiscoveredProject {
                    project: ProjectName::parse("myapp").unwrap(),
                    root: RootName::parse("apps").unwrap(),
                    dir: PathRef {
                        root: RootName::parse("apps").unwrap(),
                        rel: RelPath::parse("myapp").unwrap(),
                    },
                    files: vec![RelPath::parse("compose.yaml").unwrap()],
                    from: ProjectSource::Probe,
                }],
                skipped: vec![],
            })
        });
        let server = test_server(&clone, Arc::new(h.clone()));
        Self {
            dir,
            server,
            helper: h,
            record,
        }
    }

    fn bare(&self) -> std::path::PathBuf {
        self.dir.path().join("state.git")
    }

    /// The text of `path` on the remote's `master`.
    fn remote_file(&self, path: &str) -> Option<String> {
        let out = std::process::Command::new("git")
            .args(["show", &format!("master:{path}")])
            .current_dir(self.bare())
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap())
    }

    /// The newest commit's message on the remote's `master`.
    fn last_message(&self) -> String {
        let out = std::process::Command::new("git")
            .args(["log", "-1", "--format=%B", "master"])
            .current_dir(self.bare())
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }
}

/// The record `myapp` has with `items` under service `web`.
fn record_with(items: &[Item]) -> BaselineView {
    BaselineView {
        exists: true,
        origin: BaselineOrigin::AdminRun,
        updated: None,
        project_items: vec![],
        services: [(
            "web".to_string(),
            BaselineServiceView {
                definition_digest: None,
                built: false,
                items: items.iter().cloned().map(view).collect(),
            },
        )]
        .into(),
    }
}

const RECORD_PATH: &str = "baseline/nodeA/myapp.json";

/// Each baseline tool copies the record to git once its change is made
/// and says so in `history`: committed, with the reason and the tool in the
/// commit; a change that changes nothing writes no history.
#[tokio::test]
async fn each_baseline_tool_commits_the_record_to_git() {
    let f = HistoryFixture::new();
    f.helper.with_baseline_add();
    f.helper.with_baseline_remove();
    f.helper
        .with_baseline_set(vec![web_change(vec![cap("NET_RAW")], vec![], false)]);

    let (Json(out), _) = in_asking_session(
        "homelab_compose_baseline_set",
        &[Answer::Approved],
        f.server.homelab_compose_baseline_set(args(set_args())),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(out.0["history"]["status"], "committed", "{}", out.0);
    assert_eq!(out.0["history"]["path"], RECORD_PATH);
    let text = f.remote_file(RECORD_PATH).expect("the record is in git");
    assert!(text.contains("NET_RAW") && text.ends_with("}\n"), "{text}");
    let msg = f.last_message();
    assert!(
        msg.starts_with("baseline(nodeA/myapp): record created"),
        "{msg}"
    );
    assert!(
        msg.contains("reason: re-pin after the env change\n"),
        "{msg}"
    );
    assert!(
        msg.contains("tool: homelab_compose_baseline_set\n"),
        "{msg}"
    );

    // An add, the node now holding one more item.
    *f.record.lock().unwrap() = record_with(&[cap("NET_RAW"), cap("SYS_NICE")]);
    let (Json(out), _) = in_asking_session(
        "homelab_compose_baseline_add",
        &[Answer::Approved],
        f.server.homelab_compose_baseline_add(args(json!({
            "service": "web", "item": {"kind": "cap", "name": "SYS_NICE"},
            "reason": "needs nice"}))),
    )
    .await;
    assert_eq!(out.0["history"]["status"], "committed", "{}", out.0);
    let msg = f.last_message();
    assert!(
        msg.starts_with("baseline(nodeA/myapp): +1 -0 items"),
        "{msg}"
    );
    assert!(
        msg.contains("tool: homelab_compose_baseline_add\n"),
        "{msg}"
    );
    assert!(f.remote_file(RECORD_PATH).unwrap().contains("SYS_NICE"));

    // A remove.
    *f.record.lock().unwrap() = record_with(&[cap("SYS_NICE")]);
    let (Json(out), _) = in_asking_session(
        "homelab_compose_baseline_remove",
        &[Answer::Approved],
        f.server.homelab_compose_baseline_remove(args(json!({
            "service": "web", "item": {"kind": "cap", "name": "NET_RAW"}}))),
    )
    .await;
    assert_eq!(out.0["history"]["status"], "committed", "{}", out.0);
    let msg = f.last_message();
    assert!(
        msg.starts_with("baseline(nodeA/myapp): +0 -1 items"),
        "{msg}"
    );
    assert!(msg.contains("reason: (none given)\n"), "{msg}");
    assert!(!f.remote_file(RECORD_PATH).unwrap().contains("NET_RAW"));

    // Nothing changed: no history is written or reported.
    f.helper.with_baseline_set(vec![]);
    let (Json(out), _) = in_asking_session(
        "homelab_compose_baseline_set",
        &[],
        f.server.homelab_compose_baseline_set(args(set_args())),
    )
    .await;
    assert_eq!(out.0["changed"], false);
    assert!(out.0.get("history").is_none(), "{}", out.0);
}

/// A push the remote refuses leaves the change in place: the result is a
/// success with `history.status` `pending` and the failure's code, and the
/// reconcile commits it once the remote accepts.
#[tokio::test]
async fn a_refused_push_leaves_the_change_standing_and_the_reconcile_catches_up() {
    let f = HistoryFixture::new();
    f.helper
        .with_baseline_set(vec![web_change(vec![cap("NET_RAW")], vec![], false)]);
    let hook = f.bare().join("hooks/pre-receive");
    std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (Json(out), _) = in_asking_session(
        "homelab_compose_baseline_set",
        &[Answer::Approved],
        f.server.homelab_compose_baseline_set(args(set_args())),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(out.0["changed"], true, "the change was made: {}", out.0);
    assert_eq!(out.0["history"]["status"], "pending", "{}", out.0);
    assert_eq!(out.0["history"]["kind"], "schema", "{}", out.0);
    assert!(out.0["history"]["reason"].is_string());
    assert_eq!(calls(&f.helper, Method::ComposeBaselineSet, false), 1);
    assert!(f.remote_file(RECORD_PATH).is_none());

    std::fs::remove_file(&hook).unwrap();
    let report = f
        .server
        .reconcile_baseline_history("test")
        .await
        .expect("the reconcile ran");
    assert_eq!(report.counts().0, 1, "{report:?}");
    assert!(f.remote_file(RECORD_PATH).is_some());
    assert!(f.last_message().contains("reason: reconcile\n"));
}

/// An admin's `up` writes the history on its own (the helper's run recorded
/// the render; nothing was approved), and a tenant's does not.
#[tokio::test]
async fn an_admins_up_writes_the_history_and_a_grants_does_not() {
    let f = HistoryFixture::new();
    let Json(out) = f
        .server
        .homelab_compose(compose_params(
            ComposeLifecycleOperation::Up,
            &[],
            Some("deploy"),
        ))
        .await;
    assert_eq!(out.0["ok"], true, "{}", out.0);
    assert!(out.0.get("baseline").is_none(), "nothing was approved");
    assert_eq!(out.0["history"]["status"], "committed", "{}", out.0);
    let msg = f.last_message();
    assert!(
        msg.contains("reason: deploy\ntool: homelab_compose\n"),
        "{msg}"
    );

    // The same record again: unchanged, no commit.
    let Json(out) = f
        .server
        .homelab_compose(compose_params(ComposeLifecycleOperation::Up, &[], None))
        .await;
    assert_eq!(out.0["history"]["status"], "unchanged", "{}", out.0);

    // Verbs that deploy nothing write none.
    let Json(out) = f
        .server
        .homelab_compose(compose_params(
            ComposeLifecycleOperation::Restart,
            &["web"],
            None,
        ))
        .await;
    assert!(out.0.get("history").is_none(), "{}", out.0);

    // A grant's up leaves the record to the reconcile.
    *f.record.lock().unwrap() = record_with(&[cap("NET_RAW"), cap("SYS_NICE")]);
    let g = grant_with(json!({"allow": [{"ops": ["compose.up"],
        "target": {"type": "project", "node": "nodeA", "project": "myapp"}}]}));
    let Json(out) = principal::scope(
        g,
        f.server
            .homelab_compose(compose_params(ComposeLifecycleOperation::Up, &[], None)),
    )
    .await;
    assert!(out.0.get("history").is_none(), "{}", out.0);
    assert!(!f.remote_file(RECORD_PATH).unwrap().contains("SYS_NICE"));
}

/// The startup reconcile runs in a task of its own: the call returns before
/// the work (here held back by a gate standing for the first pull and the node
/// reconciles), and once released it copies every node's records to git.
#[tokio::test]
async fn the_startup_reconcile_runs_in_the_background_after_the_pull() {
    let f = HistoryFixture::new();
    let gate = Arc::new(tokio::sync::Notify::new());
    let held = gate.clone();
    let task = spawn_startup_tasks(f.server.clone(), async move {
        held.notified().await;
    });
    tokio::task::yield_now().await;
    assert!(!task.is_finished(), "startup does not wait for it");
    assert!(
        f.remote_file(RECORD_PATH).is_none(),
        "nothing before the pull"
    );

    gate.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(30), task)
        .await
        .expect("the task finishes")
        .expect("the task does not panic");
    assert!(f.remote_file(RECORD_PATH).is_some());
    assert!(f.last_message().contains("origin: server start\n"));
}

/// The node knows the project `myapp` only: `compose.locate` finds no other
/// (a torn-down project's directory is gone), whatever name is asked.
fn only_myapp_exists(h: &hlctrl_core::priv_client::testing::FakeHelper) {
    use hlctrl_priv::proto::docker_ops::{ComposeLocate, LocateResult, ProjectSource};
    use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};
    h.on::<ComposeLocate, _>(|p| {
        if p.project.as_str() != "myapp" {
            return Err(hlctrl_priv::proto::HelperError::new(
                hlctrl_priv::proto::ErrorKind::NotFound,
                "no such project",
            ));
        }
        Ok(LocateResult {
            dir: PathRef {
                root: RootName::parse("apps").unwrap(),
                rel: RelPath::parse("myapp").unwrap(),
            },
            files: vec![RelPath::parse("compose.yaml").unwrap()],
            from: ProjectSource::Probe,
        })
    });
}

// ---------------------------------------------------------------------------
// `homelab_compose_baseline_remove` without an item: the record of a project
// that no longer exists is forgotten, on the node and in the history.
// ---------------------------------------------------------------------------

/// With `item` omitted and a `node`, a project nothing matches (a torn-down
/// one) has its whole record forgotten as the operator: the helper is asked
/// as the admin with the project's own name and no directory (it proves the
/// project absent and locks under the name), nobody is asked, and the reply
/// carries `removed`, `history` and the changelog outcome.
#[tokio::test]
async fn an_operator_forgets_the_record_of_a_project_that_is_gone() {
    let (_d, server, h) = compose_server_fixture();
    only_myapp_exists(&h);
    h.with_baseline_forget();
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_remove",
        &[],
        server.homelab_compose_baseline_remove(args(json!({
            "service": "oldproj", "node": "nodeA", "reason": "torn down"}))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["node"], "nodeA");
    assert_eq!(out["project"], "oldproj");
    assert_eq!(out["removed"], true);
    assert!(out["history"]["status"].is_string(), "{out}");
    assert!(out.get("changelog").is_some(), "{out}");
    assert!(asked.is_empty(), "{asked:?}");
    let sent = h.calls_of(Method::ComposeBaselineForget);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].params["project"], "oldproj");
    assert_eq!(sent[0].params["role"], "admin");
    assert_eq!(sent[0].params.get("dir"), None);
    for m in [Method::ComposeBaselineRemove, Method::ComposeBaselineSet] {
        assert!(h.calls_of(m).is_empty(), "{m:?}");
    }

    // A repeat: the helper found no record.
    let (Json(out), _) = in_asking_session(
        "homelab_compose_baseline_remove",
        &[],
        server.homelab_compose_baseline_remove(args(json!({
            "service": "oldproj", "node": "nodeA"}))),
    )
    .await;
    assert_eq!(out.0["removed"], false, "{}", out.0);
}

/// The arguments are checked: an item for a project that is gone is
/// `invalid_input` (nothing to drop it from), none for one that exists is
/// too, no `node` leaves the locator's `not_found`, and a `compose_service`
/// without an item is refused. The helper hears of none of them.
#[tokio::test]
async fn the_orphan_form_refuses_what_does_not_fit() {
    let (_d, server, h) = compose_server_fixture();
    only_myapp_exists(&h);
    h.with_baseline_forget();
    h.with_baseline_remove();
    let cases = [
        (
            json!({"service": "oldproj", "node": "nodeA",
                   "item": {"kind": "privileged"}}),
            "invalid_input",
            "omit item",
        ),
        (
            json!({"service": "myapp", "node": "nodeA"}),
            "invalid_input",
            "exists on nodeA",
        ),
        (json!({"service": "oldproj"}), "not_found", ""),
        (
            json!({"service": "oldproj", "node": "nodeA", "compose_service": "web"}),
            "invalid_input",
            "compose_service",
        ),
        (
            json!({"service": "OldProj", "node": "nodeA"}),
            "invalid_input",
            "no project name",
        ),
    ];
    for (a, error, text) in cases {
        let (Json(out), asked) = in_asking_session(
            "homelab_compose_baseline_remove",
            &[Answer::Approved],
            server.homelab_compose_baseline_remove(args(a.clone())),
        )
        .await;
        assert_eq!(out.0["error"], error, "{a}: {}", out.0);
        assert!(
            out.0["message"].as_str().unwrap_or_default().contains(text),
            "{a}: {}",
            out.0
        );
        assert!(asked.is_empty(), "{a}: {asked:?}");
    }
    assert!(h.calls_of(Method::ComposeBaselineForget).is_empty());
    assert!(h.calls_of(Method::ComposeBaselineRemove).is_empty());
}

/// The "is the project gone" probe matches the project label exactly: a gone
/// project named like another project's service (`web`, a service of
/// `myapp`) is gone, so its record is forgotten.
#[tokio::test]
async fn a_gone_project_named_like_another_projects_service_is_forgotten() {
    let (_d, server, h) = compose_server_fixture();
    only_myapp_exists(&h);
    h.with_baseline_forget();
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_remove",
        &[],
        server.homelab_compose_baseline_remove(args(json!({
            "service": "web", "node": "nodeA", "reason": "torn down"}))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["project"], "web", "{out}");
    assert_eq!(out["removed"], true, "{out}");
    assert!(asked.is_empty(), "{asked:?}");
    let sent = h.calls_of(Method::ComposeBaselineForget);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].params["project"], "web");
}

/// A node that cannot be asked is `unreachable`: the project is not
/// concluded gone, and nothing is forgotten.
#[tokio::test]
async fn an_unreachable_node_is_not_a_gone_project() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_inventory(
        dir.path(),
        &format!("nodes:\n{}", zfs_node_yaml("nodeA", "nodea-host")),
    );
    let h = hlctrl_core::priv_client::testing::FakeHelper::new();
    h.with_baseline_forget();
    let runner = hlctrl_core::test_nodes::Nodes::new()
        .up("other-host", h.clone())
        .down("nodea-host", "no route", "no route to host");
    let server = test_server(dir.path(), Arc::new(runner));
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_remove",
        &[],
        server.homelab_compose_baseline_remove(args(json!({
            "service": "oldproj", "node": "nodeA"}))),
    )
    .await;
    assert_eq!(out.0["error"], "unreachable", "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    assert!(h.calls_of(Method::ComposeBaselineForget).is_empty());
}

/// A grant never gains it: the item-less form is `forbidden_by_grant` like
/// the rest, whatever it lists, and the helper is not called.
#[tokio::test]
async fn a_grant_cannot_forget_a_record() {
    let (_d, server, h) = compose_server_fixture();
    only_myapp_exists(&h);
    h.with_baseline_forget();
    let g = grant_with(json!({"allow": [{
        "ops": ["compose.baseline"],
        "target": {"type": "project", "node": "nodeA", "project": "oldproj"}}]}));
    let Json(out) = principal::scope(
        g,
        server.homelab_compose_baseline_remove(args(json!({
            "service": "oldproj", "node": "nodeA"}))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert!(h.calls_of(Method::ComposeBaselineForget).is_empty());
}

/// The history copy goes with the record: after the node's record is
/// forgotten the file is removed from the state repo, with the call's reason
/// and tool in the commit.
#[tokio::test]
async fn forgetting_a_record_removes_its_copy_from_git() {
    let f = HistoryFixture::new();
    only_myapp_exists(&f.helper);
    f.helper.with_baseline_forget();
    let ghost = hlctrl_priv::proto::types::ProjectName::parse("oldproj").unwrap();
    let kept = f
        .server
        .baseline_history(
            "nodeA",
            "nodea-host",
            &ghost,
            "homelab_compose_baseline_set",
            None,
        )
        .await;
    assert_eq!(kept["status"], "committed", "{kept}");
    let path = "baseline/nodeA/oldproj.json";
    assert!(f.remote_file(path).is_some());

    let (Json(out), _) = in_asking_session(
        "homelab_compose_baseline_remove",
        &[],
        f.server.homelab_compose_baseline_remove(args(json!({
            "service": "oldproj", "node": "nodeA", "reason": "project torn down"}))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(out.0["removed"], true);
    assert_eq!(out.0["history"]["status"], "removed", "{}", out.0);
    assert_eq!(out.0["history"]["path"], path);
    assert!(f.remote_file(path).is_none());
    let msg = f.last_message();
    assert!(
        msg.starts_with("baseline(nodeA/oldproj): record removed"),
        "{msg}"
    );
    assert!(msg.contains("reason: project torn down\n"), "{msg}");
    assert!(
        msg.contains("tool: homelab_compose_baseline_remove\n"),
        "{msg}"
    );
}

/// The project `web` exists on `nodeA` and `myapp` has a service named `web`:
/// the locator `web` is ambiguous as a fuzzy name, but the item-less remove
/// takes the project label, so it refuses naming the project `web` (not an
/// ambiguity, not `myapp`).
#[tokio::test]
async fn an_itemless_remove_of_an_existing_project_named_like_a_service_names_the_project() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_inventory(
        dir.path(),
        &format!("nodes:\n{}", zfs_node_yaml("nodeA", "nodea-host")),
    );
    let h = compose_helper(vec![compose_row("myapp", "web"), compose_row("web", "api")]);
    h.with_baseline_forget();
    let server = test_server(dir.path(), Arc::new(h.clone()));
    let (Json(out), asked) = in_asking_session(
        "homelab_compose_baseline_remove",
        &[],
        server.homelab_compose_baseline_remove(args(json!({
            "service": "web", "node": "nodeA"}))),
    )
    .await;
    assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
    let message = out.0["message"].as_str().unwrap_or_default();
    assert!(message.contains("project web exists on nodeA"), "{message}");
    assert!(asked.is_empty(), "{asked:?}");
    assert!(h.calls_of(Method::ComposeBaselineForget).is_empty());
}

/// An OAuth operator restricted by `principals` is refused by its rules
/// before the node is asked: no helper call is made, whether the rules list
/// the op on another node or the client is no longer listed.
#[tokio::test]
async fn a_restricted_operator_is_refused_before_the_node_is_asked() {
    let (_d, server, h) = compose_server_fixture();
    only_myapp_exists(&h);
    h.with_baseline_forget();
    let operator = Principal::Operator {
        credential: principal::OperatorCredential::OAuth,
        sub: Some("me".into()),
        client_id: Some("dbm".into()),
    };
    let elsewhere: grants::GrantSpec = serde_json::from_value(json!({"allow": [{
        "ops": ["compose.baseline"],
        "target": {"type": "project", "node": "nodeZ", "project": "myapp"}}]}))
    .unwrap();
    let limits = [
        principal::ClientLimit::Rules(Arc::new(elsewhere)),
        principal::ClientLimit::Nothing,
    ];
    for limit in limits {
        let before = h.calls().len();
        let Json(out) = principal::scope_client_limit(
            Some(limit),
            principal::scope(
                operator.clone(),
                server.homelab_compose_baseline_remove(args(json!({
                    "service": "oldproj", "node": "nodeA"}))),
            ),
        )
        .await;
        assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
        assert_eq!(h.calls().len(), before, "the node was asked");
    }
    assert!(h.calls_of(Method::ComposeBaselineForget).is_empty());
}
