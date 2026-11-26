//! The history writer against a local bare repo as the state remote and the
//! canned helper as the node.

use std::sync::{Arc, Mutex};

use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::HelperError;
use hlctrl_priv::proto::docker_ops::{
    BaselineItemView, BaselineOrigin, BaselineServiceView, ComposeBaseline, ComposeDiscover,
    DiscoverResult, DiscoveredProject, ProjectSource,
};
use hlctrl_priv::proto::fs_ops::SecretScrubResult;
use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};
use hlctrl_priv::proto::{ErrorKind, method::Method};

use super::*;
use crate::priv_client::testing::FakeHelper;
use crate::test_nodes::Nodes;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn run_git(dir: &std::path::Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .status()
        .expect("git spawns");
    assert!(status.success(), "git {args:?} failed");
}

fn git_out(dir: &std::path::Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git spawns");
    assert!(out.status.success(), "git {args:?} failed");
    String::from_utf8(out.stdout).expect("utf-8")
}

const INVENTORY: &str = r#"
nodes:
    box4:
        ssh_host: box4.host
        ssh_user: alice
        docker_root: /data/docker
        enabled: true
    box5:
        ssh_host: box5.host
        ssh_user: bob
        docker_root: /srv/docker
        enabled: true
    off:
        ssh_host: off.host
        ssh_user: bob
        docker_root: /srv/docker
        enabled: false
"#;

/// A bare remote with `inventory/nodes.yaml` and a `server.yaml` on `master`,
/// the clone the tools commit through, and a second clone standing for the
/// human admin's working copy.
struct State {
    _tmp: tempfile::TempDir,
    bare: std::path::PathBuf,
    clone: std::path::PathBuf,
    admin: std::path::PathBuf,
    guard: RwLock<()>,
}

impl State {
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
        std::fs::create_dir_all(admin.join("inventory")).unwrap();
        std::fs::write(admin.join("inventory/nodes.yaml"), INVENTORY).unwrap();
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
            admin,
            guard: RwLock::new(()),
        }
    }

    fn git(&self) -> GitRepo {
        GitRepo::new(&self.clone)
    }

    fn store<'a>(&'a self, git: &'a GitRepo) -> HistoryStore<'a> {
        HistoryStore {
            git,
            branch: "master",
            guard: &self.guard,
        }
    }

    /// The text of `path` on the remote's `master`.
    fn remote_file(&self, path: &str) -> Option<String> {
        let out = std::process::Command::new("git")
            .args(["show", &format!("master:{path}")])
            .current_dir(&self.bare)
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap())
    }

    fn commits(&self) -> usize {
        git_out(&self.bare, &["rev-list", "--count", "master"])
            .trim()
            .parse()
            .unwrap()
    }

    /// The full message of the newest commit on the remote.
    fn last_message(&self) -> String {
        git_out(&self.bare, &["log", "-1", "--format=%B", "master"])
    }

    fn config(&self) -> Config {
        Config::with_state_root(&self.clone)
    }
}

fn cap(name: &str) -> Item {
    Item::Cap { name: name.into() }
}

/// A record with `items` under service `web`.
fn view_of(items: Vec<Item>) -> BaselineView {
    BaselineView {
        exists: true,
        origin: BaselineOrigin::AdminRun,
        updated: Some("2026-11-07T00:00:00Z".into()),
        project_items: vec![],
        services: [(
            "web".to_string(),
            BaselineServiceView {
                definition_digest: None,
                built: false,
                items: items
                    .into_iter()
                    .map(|item| BaselineItemView {
                        elevated: matches!(item, Item::Privileged),
                        item,
                    })
                    .collect(),
            },
        )]
        .into(),
    }
}

fn none() -> BaselineView {
    BaselineView {
        exists: false,
        origin: BaselineOrigin::Seed,
        updated: None,
        project_items: vec![],
        services: Default::default(),
    }
}

/// What a node's helper holds: each project's record, the secrets its scrub
/// replaces, and whether the scrub works.
#[derive(Clone, Default)]
struct NodeState {
    records: Arc<Mutex<std::collections::BTreeMap<String, BaselineView>>>,
    secrets: Arc<Mutex<Vec<String>>>,
    scrub_incomplete: Arc<Mutex<bool>>,
    scrub_fails: Arc<Mutex<bool>>,
}

impl NodeState {
    fn set(&self, project: &str, view: BaselineView) {
        self.records.lock().unwrap().insert(project.into(), view);
    }

    /// The canned helper over this state: `compose.baseline` (a project it
    /// does not define is `not_found`), `compose.discover` (the projects
    /// with a record or an empty one) and `secret.scrub`.
    fn helper(&self) -> FakeHelper {
        let h = FakeHelper::new();
        let records = self.records.clone();
        h.on::<ComposeBaseline, _>(move |p| {
            records
                .lock()
                .unwrap()
                .get(p.project.as_str())
                .cloned()
                .ok_or_else(|| HelperError::new(ErrorKind::NotFound, "no such project"))
        });
        let records = self.records.clone();
        h.on::<ComposeDiscover, _>(move |_| {
            Ok(DiscoverResult {
                projects: records
                    .lock()
                    .unwrap()
                    .keys()
                    .map(|name| DiscoveredProject {
                        project: ProjectName::parse(name).unwrap(),
                        root: RootName::parse("apps").unwrap(),
                        dir: PathRef {
                            root: RootName::parse("apps").unwrap(),
                            rel: RelPath::parse(name).unwrap(),
                        },
                        files: vec![RelPath::parse("compose.yaml").unwrap()],
                        from: ProjectSource::Probe,
                    })
                    .collect(),
                skipped: vec![],
            })
        });
        let (secrets, incomplete, fails) = (
            self.secrets.clone(),
            self.scrub_incomplete.clone(),
            self.scrub_fails.clone(),
        );
        h.on::<SecretScrub, _>(move |p| {
            if *fails.lock().unwrap() {
                return Err(HelperError::new(ErrorKind::Internal, "scrub down"));
            }
            let secrets = secrets.lock().unwrap();
            let mut redactions = 0;
            let lines = p
                .lines
                .into_iter()
                .map(|mut l| {
                    for s in secrets.iter() {
                        if l.contains(s.as_str()) {
                            redactions += 1;
                            l = l.replace(s.as_str(), "<redacted>");
                        }
                    }
                    l
                })
                .collect();
            Ok(SecretScrubResult {
                lines,
                redactions,
                scrub_incomplete: *incomplete.lock().unwrap(),
            })
        });
        h
    }
}

fn node<'a>(runner: &'a dyn SshRunner, name: &'a str) -> HistoryNode<'a> {
    HistoryNode {
        runner,
        node: name,
        host: "box4.host",
        user: "hlctrl",
    }
}

fn myapp() -> ProjectName {
    ProjectName::parse("myapp").unwrap()
}

fn tool<'a>(reason: Option<&'a str>) -> Cause<'a> {
    Cause::Tool {
        tool: "homelab_compose_baseline_set",
        reason,
    }
}

const RECORD: &str = "baseline/box4/myapp.json";

// ---------------------------------------------------------------------------
// The rendered record
// ---------------------------------------------------------------------------

/// The text is the same for the same record, keys are sorted at every level,
/// it ends in one line ending, and it omits what changes without the record
/// changing (`exists`, `updated`).
#[test]
fn the_rendering_is_stable_sorted_and_free_of_timestamps() {
    let mut v = view_of(vec![cap("NET_RAW"), Item::Privileged]);
    let a = render("box4", "myapp", &v).unwrap();
    v.updated = Some("2030-01-01T00:00:00Z".into());
    let b = render("box4", "myapp", &v).unwrap();
    assert_eq!(a.text, b.text, "a timestamp is not part of the record");
    assert!(a.text.ends_with("}\n") && !a.text.ends_with("\n\n"));
    assert!(!a.text.contains("updated") && !a.text.contains("exists"));
    let value: Value = serde_json::from_str(&a.text).unwrap();
    assert_eq!(value["node"], "box4");
    assert_eq!(value["project"], "myapp");
    let top: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut want = top.clone();
    want.sort_unstable();
    assert_eq!(top, want, "keys are in sorted order");
    assert_eq!(a.text, serde_json::to_string_pretty(&value).unwrap() + "\n");
}

// ---------------------------------------------------------------------------
// The writer
// ---------------------------------------------------------------------------

/// A changed record is committed with the summary line, the items, the reason
/// and the tool; the same record again commits nothing; a new item commits
/// once more.
#[tokio::test]
async fn a_changed_record_is_committed_and_an_unchanged_one_is_not() {
    let s = State::new();
    let ns = NodeState::default();
    ns.set("myapp", view_of(vec![cap("NET_RAW")]));
    let h = ns.helper();
    let (git, before) = (s.git(), s.commits());

    let first = record(
        &s.store(&git),
        &node(&h, "box4"),
        &myapp(),
        &tool(Some("re-pin after the env change")),
    )
    .await;
    assert_eq!(
        first,
        History::Committed {
            path: RECORD.into(),
            redacted: 0
        }
    );
    assert_eq!(s.commits(), before + 1);
    let text = s.remote_file(RECORD).expect("the record is in git");
    assert_eq!(
        text,
        render("box4", "myapp", &view_of(vec![cap("NET_RAW")]))
            .unwrap()
            .text
    );
    let msg = s.last_message();
    assert!(
        msg.starts_with("baseline(box4/myapp): record created (1 items)\n"),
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
    assert!(
        msg.contains("+ web: {\"kind\":\"cap\",\"name\":\"NET_RAW\"}"),
        "{msg}"
    );

    // Nothing changed: no commit, not even an empty one.
    let again = record(
        &s.store(&git),
        &node(&h, "box4"),
        &myapp(),
        &tool(Some("x")),
    )
    .await;
    assert_eq!(again, History::Unchanged);
    assert_eq!(s.commits(), before + 1);

    // A new item and a dropped one.
    ns.set("myapp", view_of(vec![cap("SYS_NICE")]));
    let third = record(&s.store(&git), &node(&h, "box4"), &myapp(), &tool(None)).await;
    assert!(matches!(third, History::Committed { .. }), "{third:?}");
    assert_eq!(s.commits(), before + 2);
    let msg = s.last_message();
    assert!(
        msg.starts_with("baseline(box4/myapp): +1 -1 items\n"),
        "{msg}"
    );
    assert!(
        msg.contains("- web: {\"kind\":\"cap\",\"name\":\"NET_RAW\"}"),
        "{msg}"
    );
    assert!(msg.contains("reason: (none given)\n"), "{msg}");
    assert_eq!(
        h.calls_of(Method::ComposeBaseline)[0].params["role"],
        "admin"
    );
}

/// A node that reports no record never removes the file through `record`
/// (the change it follows must have left one); a reconcile does.
#[tokio::test]
async fn a_project_the_node_no_longer_has_is_removed_in_a_reconcile_only() {
    let s = State::new();
    let ns = NodeState::default();
    ns.set("myapp", view_of(vec![cap("NET_RAW")]));
    let nodes = Nodes::new().up("box4.host", ns.helper());
    let git = s.git();
    let history = record(&s.store(&git), &node(&nodes, "box4"), &myapp(), &tool(None)).await;
    assert!(matches!(history, History::Committed { .. }));

    ns.set("myapp", none());
    let h = record(&s.store(&git), &node(&nodes, "box4"), &myapp(), &tool(None)).await;
    match h {
        History::Pending { kind, .. } => assert_eq!(kind, "no_record"),
        other => panic!("expected pending, got {other:?}"),
    }
    assert!(s.remote_file(RECORD).is_some(), "record() never removes");

    let inv = Inventory::from_str(INVENTORY).unwrap();
    let cfg = s.config();
    let env = ReconcileEnv {
        runner: &nodes,
        inv: &inv,
        cfg: &cfg,
        store: s.store(&git),
    };
    let report = reconcile(&env, &["box4".to_string()], "test")
        .await
        .unwrap();
    let NodeOutcome::Done { projects } = &report.nodes[0].outcome else {
        panic!("{report:?}");
    };
    assert_eq!(
        projects[0].history,
        History::Removed {
            path: RECORD.into()
        }
    );
    assert!(s.remote_file(RECORD).is_none());
    let msg = s.last_message();
    assert!(
        msg.starts_with("baseline(box4/myapp): record removed\n"),
        "{msg}"
    );
    assert!(msg.contains("reason: reconcile\norigin: test\n"), "{msg}");

    // Reconciling again changes nothing.
    let commits = s.commits();
    let report = reconcile(&env, &["box4".to_string()], "test")
        .await
        .unwrap();
    assert_eq!(report.counts(), (0, 0, 1, 0, 0), "{report:?}");
    assert_eq!(s.commits(), commits);
}

/// `remove` (a teardown's, or the orphan form of `compose-baseline-remove`)
/// deletes git's copy without reading anything from the node: the commit says
/// `record removed` with the call's reason and tool, a repeat finds nothing to
/// remove, and a reconcile of a project the node no longer defines keeps what
/// is left.
#[tokio::test]
async fn a_forgotten_record_is_removed_from_git_without_asking_the_node() {
    let s = State::new();
    let ns = NodeState::default();
    ns.set("myapp", view_of(vec![cap("NET_RAW")]));
    let h = ns.helper();
    let git = s.git();
    let first = record(&s.store(&git), &node(&h, "box4"), &myapp(), &tool(None)).await;
    assert!(matches!(first, History::Committed { .. }), "{first:?}");
    let calls = h.calls().len();
    let commits = s.commits();

    let removed = remove(
        &s.store(&git),
        "box4",
        &myapp(),
        &tool(Some("project torn down")),
    )
    .await;
    assert_eq!(
        removed,
        History::Removed {
            path: RECORD.into()
        }
    );
    assert!(s.remote_file(RECORD).is_none());
    assert_eq!(s.commits(), commits + 1);
    let msg = s.last_message();
    assert!(
        msg.starts_with("baseline(box4/myapp): record removed\n"),
        "{msg}"
    );
    assert!(msg.contains("reason: project torn down\n"), "{msg}");
    assert!(
        msg.contains("tool: homelab_compose_baseline_set\n"),
        "{msg}"
    );
    assert_eq!(h.calls().len(), calls, "the node was not asked");

    // Nothing left to remove: no commit.
    let again = remove(&s.store(&git), "box4", &myapp(), &tool(None)).await;
    assert_eq!(again, History::Unchanged);
    assert_eq!(s.commits(), commits + 1);

    // A name that is no plain path component writes nothing.
    let bad = remove(&s.store(&git), "../box4", &myapp(), &tool(None)).await;
    assert!(
        matches!(&bad, History::Pending { kind, .. } if kind == "invalid_input"),
        "{bad:?}"
    );
}

/// An admin's commit pushed since the clone last pulled is kept: the history
/// commit is built on the remote tip.
#[tokio::test]
async fn the_commit_is_built_on_an_admins_newer_commit() {
    let s = State::new();
    let ns = NodeState::default();
    ns.set("myapp", view_of(vec![cap("NET_RAW")]));
    let h = ns.helper();
    let git = s.git();

    // The admin pushes a config edit the tools' clone has not pulled.
    std::fs::write(s.admin.join("server.yaml"), "approval: {gate: none}\n").unwrap();
    run_git(&s.admin, &["commit", "-q", "-am", "admin edit"]);
    run_git(&s.admin, &["push", "-q", "origin", "master"]);

    let result = record(&s.store(&git), &node(&h, "box4"), &myapp(), &tool(None)).await;
    assert!(matches!(result, History::Committed { .. }), "{result:?}");
    assert_eq!(
        s.remote_file("server.yaml").unwrap(),
        "approval: {gate: none}\n",
        "the admin's edit is the new commit's parent, kept"
    );
    assert!(s.remote_file(RECORD).is_some());
    let log = git_out(&s.bare, &["log", "--format=%s", "master"]);
    assert!(log.lines().any(|l| l == "admin edit"), "{log}");
}

/// The path is built from a node and a project that are plain components of
/// `baseline/`, or the write is refused before anything is read or pushed.
#[tokio::test]
async fn a_name_that_is_not_a_plain_component_writes_nothing() {
    let s = State::new();
    let ns = NodeState::default();
    ns.set("myapp", view_of(vec![cap("NET_RAW")]));
    let h = ns.helper();
    let git = s.git();
    let before = s.commits();
    for bad in ["..", "a/b", ".git", "", ".hidden", "x y", "../changes"] {
        let r = record(&s.store(&git), &node(&h, bad), &myapp(), &tool(None)).await;
        match r {
            History::Pending { kind, .. } => assert_eq!(kind, "invalid_input", "{bad:?}"),
            other => panic!("{bad:?}: {other:?}"),
        }
    }
    assert_eq!(s.commits(), before);
    assert!(
        h.calls_of(Method::ComposeBaseline).is_empty(),
        "nothing was read"
    );
    assert_eq!(file_path("box4", "myapp").unwrap(), RECORD);
    assert!(file_path("box4", "my/app").is_err());

    // Even a commit that reaches the guard with another path is refused:
    // the history's allowance is `baseline/` alone.
    let scratch = tempfile::tempdir().unwrap();
    let f = scratch.path().join("b");
    std::fs::write(&f, "x\n").unwrap();
    let blob = git.hash_object(&f).await.unwrap();
    let err = git
        .land_tool_commit("master", &[ToolArea::Baseline], "m", 1, None, |_| {
            Ok((
                vec![StagedChange::Put {
                    path: "server.yaml".into(),
                    blob: blob.clone(),
                }],
                (),
            ))
        })
        .await
        .unwrap_err();
    assert!(matches!(err, HlError::WriteRefused(_)), "{err:?}");
}

/// A push the remote refuses leaves the baseline operation untouched: the
/// answer is `pending` with the failure's code, and the next reconcile
/// commits what was missed.
#[tokio::test]
async fn a_failing_push_is_pending_and_the_next_reconcile_commits() {
    let s = State::new();
    let ns = NodeState::default();
    ns.set("myapp", view_of(vec![cap("NET_RAW")]));
    let nodes = Nodes::new().up("box4.host", ns.helper());
    let git = s.git();

    let hook = s.bare.join("hooks/pre-receive");
    // A global `core.hooksPath` would shadow the repo's own hooks.
    run_git(
        &s.bare,
        &[
            "config",
            "core.hooksPath",
            s.bare.join("hooks").to_str().unwrap(),
        ],
    );
    std::fs::write(&hook, "#!/bin/sh\necho 'no baseline today' >&2\nexit 1\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let before = s.commits();
    let r = record(
        &s.store(&git),
        &node(&nodes, "box4"),
        &myapp(),
        &tool(Some("why")),
    )
    .await;
    match &r {
        History::Pending { kind, reason } => {
            assert_eq!(kind, "schema", "the hook's refusal is permanent: {r:?}");
            assert!(
                reason.chars().count() <= PENDING_REASON_MAX_CHARS + 1,
                "{reason}"
            );
        }
        other => panic!("expected pending, got {other:?}"),
    }
    assert_eq!(s.commits(), before);
    let json = r.to_value();
    assert_eq!(json["status"], "pending");
    assert!(
        json["reason"].is_string() && json["kind"] == "schema",
        "{json}"
    );

    // The hook is lifted; the reconcile commits the missed record.
    std::fs::remove_file(&hook).unwrap();
    let inv = Inventory::from_str(INVENTORY).unwrap();
    let cfg = s.config();
    let env = ReconcileEnv {
        runner: &nodes,
        inv: &inv,
        cfg: &cfg,
        store: s.store(&git),
    };
    let report = reconcile(&env, &["box4".to_string()], "startup")
        .await
        .unwrap();
    assert_eq!(report.counts().0, 1, "{report:?}");
    assert_eq!(s.commits(), before + 1);
    assert!(s.remote_file(RECORD).is_some());
    assert!(
        s.last_message()
            .contains("reason: reconcile\norigin: startup\n")
    );
}

// ---------------------------------------------------------------------------
// Reconcile
// ---------------------------------------------------------------------------

/// Several nodes and projects are handled; an unreachable node, a disabled
/// one and a project git holds that the node does not define are skipped
/// without stopping the rest.
#[tokio::test]
async fn a_reconcile_skips_an_unreachable_node_and_handles_the_rest() {
    let s = State::new();
    let a = NodeState::default();
    a.set("myapp", view_of(vec![cap("NET_RAW")]));
    a.set("other", view_of(vec![Item::Privileged]));
    let b = NodeState::default();
    b.set("web", view_of(vec![cap("SYS_NICE")]));
    let nodes = Nodes::new()
        .up("box4.host", a.helper())
        .up("box5.host", b.helper());
    let inv = Inventory::from_str(INVENTORY).unwrap();
    let cfg = s.config();
    let git = s.git();
    let env = ReconcileEnv {
        runner: &nodes,
        inv: &inv,
        cfg: &cfg,
        store: s.store(&git),
    };

    let report = reconcile(&env, &[], "startup").await.unwrap();
    let names: Vec<&str> = report.nodes.iter().map(|n| n.node.as_str()).collect();
    assert_eq!(names, ["box4", "box5"], "the disabled node is not asked");
    assert_eq!(report.counts(), (3, 0, 0, 0, 0), "{report:?}");
    assert!(s.remote_file("baseline/box4/myapp.json").is_some());
    assert!(s.remote_file("baseline/box4/other.json").is_some());
    assert!(s.remote_file("baseline/box5/web.json").is_some());
    let at_rest = s.commits();

    // Now box4 is down and box5 changed: box5 is still committed.
    b.set("web", view_of(vec![cap("SYS_NICE"), cap("NET_RAW")]));
    let nodes = Nodes::new()
        .down("box4.host", "no route", "no route to host")
        .up("box5.host", b.helper());
    let env = ReconcileEnv {
        runner: &nodes,
        ..env
    };
    let report = reconcile(&env, &[], "startup").await.unwrap();
    match &report.nodes[0].outcome {
        NodeOutcome::Skipped { kind, .. } => assert_eq!(kind, "unreachable"),
        other => panic!("{other:?}"),
    }
    assert_eq!(report.counts(), (1, 0, 0, 0, 1), "{report:?}");
    assert_eq!(s.commits(), at_rest + 1);
    assert!(
        s.remote_file("baseline/box4/myapp.json").is_some(),
        "box4 history is kept"
    );

    // A project git holds that the node no longer defines is kept.
    a.records.lock().unwrap().remove("other");
    let nodes = Nodes::new()
        .up("box4.host", a.helper())
        .up("box5.host", b.helper());
    let env = ReconcileEnv {
        runner: &nodes,
        ..env
    };
    let report = reconcile(&env, &["box4".to_string()], "x").await.unwrap();
    let NodeOutcome::Done { projects } = &report.nodes[0].outcome else {
        panic!("{report:?}");
    };
    let other = projects.iter().find(|p| p.project == "other").unwrap();
    assert!(matches!(other.history, History::Kept { .. }), "{other:?}");
    assert!(s.remote_file("baseline/box4/other.json").is_some());

    // A node the inventory lacks is refused before anything is done.
    let before = s.commits();
    let err = reconcile(&env, &["nope".to_string()], "x")
        .await
        .unwrap_err();
    assert!(matches!(err, HlError::UnknownNode { .. }), "{err:?}");
    assert_eq!(s.commits(), before);
}

/// A reconcile of a fleet at rest takes no write lock of the clone and does
/// not stall a reader of it: one fetch, every project compared with that tip,
/// and the write side is taken only for a project that differs (here, the
/// readers hold the clone throughout and a reconcile of unchanged projects
/// still completes).
#[tokio::test]
async fn a_reconcile_of_unchanged_projects_takes_no_write_lock() {
    let s = State::new();
    let ns = NodeState::default();
    for p in ["a", "b", "c", "d", "e"] {
        ns.set(p, view_of(vec![cap("NET_RAW")]));
    }
    let nodes = Nodes::new().up("box4.host", ns.helper());
    let inv = Inventory::from_str(INVENTORY).unwrap();
    let cfg = s.config();
    let git = s.git();
    let env = ReconcileEnv {
        runner: &nodes,
        inv: &inv,
        cfg: &cfg,
        store: s.store(&git),
    };
    let report = reconcile(&env, &["box4".to_string()], "startup")
        .await
        .unwrap();
    assert_eq!(report.counts(), (5, 0, 0, 0, 0), "{report:?}");
    let at_rest = s.commits();

    // A tool reading the clone holds its read side for the whole run.
    let _reader = s.guard.read().await;
    let report = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        reconcile(&env, &["box4".to_string()], "startup"),
    )
    .await
    .expect("a reconcile of unchanged projects waited for the write lock")
    .unwrap();
    assert_eq!(report.counts(), (0, 0, 5, 0, 0), "{report:?}");
    assert_eq!(s.commits(), at_rest, "nothing was committed");
}

/// The projects a reconcile commits are the ones that differ from the one
/// tip it fetched, new and changed and removed alike, and the rest stay as
/// they are.
#[tokio::test]
async fn a_reconcile_commits_only_the_projects_that_differ_from_git() {
    let s = State::new();
    let ns = NodeState::default();
    for p in ["a", "b", "c"] {
        ns.set(p, view_of(vec![cap("NET_RAW")]));
    }
    let nodes = Nodes::new().up("box4.host", ns.helper());
    let inv = Inventory::from_str(INVENTORY).unwrap();
    let cfg = s.config();
    let git = s.git();
    let env = ReconcileEnv {
        runner: &nodes,
        inv: &inv,
        cfg: &cfg,
        store: s.store(&git),
    };
    let box4 = ["box4".to_string()];
    assert_eq!(
        reconcile(&env, &box4, "x").await.unwrap().counts(),
        (3, 0, 0, 0, 0)
    );
    let at_rest = s.commits();

    ns.set("b", view_of(vec![cap("NET_RAW"), cap("SYS_NICE")]));
    ns.set("d", view_of(vec![cap("NET_RAW")]));
    ns.records.lock().unwrap().remove("c");
    ns.set("c", none());
    let report = reconcile(&env, &box4, "x").await.unwrap();
    // b changed, d is new, c lost its record (removed), a is unchanged.
    assert_eq!(report.counts(), (2, 1, 1, 0, 0), "{report:?}");
    assert_eq!(s.commits(), at_rest + 3);
    assert!(s.remote_file("baseline/box4/c.json").is_none());
    assert!(
        s.remote_file("baseline/box4/b.json")
            .unwrap()
            .contains("SYS_NICE")
    );
    assert!(s.remote_file("baseline/box4/d.json").is_some());
    assert_eq!(
        reconcile(&env, &box4, "x").await.unwrap().counts(),
        (0, 0, 4, 0, 0)
    );
}

/// Reconciles and records racing in one process commit one after another:
/// every record lands and the history is one straight line.
#[tokio::test]
async fn concurrent_writes_are_serialised_behind_one_lock() {
    let s = State::new();
    let ns = NodeState::default();
    for p in ["a", "b", "c", "d"] {
        ns.set(p, view_of(vec![cap("NET_RAW")]));
    }
    let h = ns.helper();
    let git = s.git();
    let store = s.store(&git);
    let hn = node(&h, "box4");
    let projects: Vec<ProjectName> = ["a", "b", "c", "d"]
        .iter()
        .map(|p| ProjectName::parse(p).unwrap())
        .collect();
    let results = futures::future::join_all(
        projects
            .iter()
            .map(|p| async { record(&store, &hn, p, &tool(Some("race"))).await }),
    )
    .await;
    assert!(
        results
            .iter()
            .all(|r| matches!(r, History::Committed { .. })),
        "{results:?}"
    );
    let merges = git_out(&s.bare, &["rev-list", "--merges", "--count", "master"]);
    assert_eq!(merges.trim(), "0");
    for p in ["a", "b", "c", "d"] {
        assert!(s.remote_file(&format!("baseline/box4/{p}.json")).is_some());
    }
}

// ---------------------------------------------------------------------------
// No secret in git
// ---------------------------------------------------------------------------

/// A known secret value in a record never reaches git: the node's scrub
/// (here the canned one) replaces it, and the controller masks the values of
/// secret-named keys and credential-shaped values itself. The commit says how
/// many were masked.
#[tokio::test]
async fn a_secret_value_in_a_record_is_not_committed() {
    let s = State::new();
    let ns = NodeState::default();
    ns.secrets.lock().unwrap().push("hunter2-known".into());
    let mut v = view_of(vec![cap("NET_RAW")]);
    v.project_items = vec![
        // Held by the node's secret set: the exact-match scrub catches it.
        Item::TopLevel {
            path: "x_notes".into(),
            value: "\"hunter2-known\"".into(),
        },
        // Named like a secret: the controller's rules catch it.
        Item::UnknownKey {
            path: "db_password".into(),
            value: "\"plain-text-pw\"".into(),
        },
        Item::NetworkDef {
            name: "net".into(),
            driver: Some("macvlan".into()),
            opts: [("api_token".to_string(), "t0ken-value".to_string())].into(),
        },
        // Not a secret: kept as it is.
        Item::UnknownKey {
            path: "shm_size".into(),
            value: "\"64m\"".into(),
        },
    ];
    ns.set("myapp", v);
    let h = ns.helper();
    let git = s.git();
    let r = record(
        &s.store(&git),
        &node(&h, "box4"),
        &myapp(),
        &tool(Some("pin")),
    )
    .await;
    let History::Committed { redacted, .. } = r else {
        panic!("{r:?}");
    };
    assert_eq!(redacted, 3, "scrub 1 + unknown key 1 + network option 1");
    let text = s.remote_file(RECORD).unwrap();
    for secret in ["hunter2-known", "plain-text-pw", "t0ken-value"] {
        assert!(!text.contains(secret), "{secret} reached git:\n{text}");
    }
    assert!(text.contains("<redacted>"), "{text}");
    assert!(text.contains("64m") && text.contains("NET_RAW"), "{text}");
    let commit = git_out(&s.bare, &["log", "-p", "master"]);
    assert!(!commit.contains("hunter2-known") && !commit.contains("plain-text-pw"));
    assert!(serde_json::from_str::<Value>(&text).is_ok());
}

/// A scrub that fails, or that cannot establish the whole secret set, commits
/// nothing: the answer is `pending`.
#[tokio::test]
async fn a_scrub_that_cannot_run_commits_nothing() {
    for incomplete in [false, true] {
        let s = State::new();
        let ns = NodeState::default();
        ns.set("myapp", view_of(vec![cap("NET_RAW")]));
        if incomplete {
            *ns.scrub_incomplete.lock().unwrap() = true;
        } else {
            *ns.scrub_fails.lock().unwrap() = true;
        }
        let h = ns.helper();
        let git = s.git();
        let before = s.commits();
        let r = record(&s.store(&git), &node(&h, "box4"), &myapp(), &tool(None)).await;
        match r {
            History::Pending { kind, .. } => {
                assert!(
                    kind == "scrub" || kind == "internal" || kind == "helper",
                    "{kind}"
                )
            }
            other => panic!("incomplete={incomplete}: {other:?}"),
        }
        assert_eq!(s.commits(), before);
        assert!(s.remote_file(RECORD).is_none());
    }
}
