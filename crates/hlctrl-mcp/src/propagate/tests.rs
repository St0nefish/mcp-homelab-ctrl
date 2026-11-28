#![allow(clippy::unwrap_used)]

use super::*;

use std::path::Path;
use std::process::Command;

use hlctrl_core::priv_client::testing::FakeHelper;
use hlctrl_priv::proto::method::Method;
use hlctrl_priv::proto::ops::{NoParams, PolicySync, PolicySyncResult};
use hlctrl_priv::proto::{ErrorKind, HelperError};

use crate::audit::{AuditQuery, PrincipalKind};
use crate::store::Store;

// ---------------------------------------------------------------------------
// route
// ---------------------------------------------------------------------------

#[test]
fn route_table() {
    let sync = |h: &str| Action::SyncNode(h.to_string());
    let cases: &[(&[&str], Vec<Action>)] = &[
        (&[], vec![]),
        (&["changes/2026-10-14-x.md"], vec![]),
        (&["changes/a.md", "changes/b.md"], vec![]),
        (&["README.md", "docs/x.md"], vec![]),
        // The server config and the inventory are checked after every pull,
        // not routed.
        (&["server.yaml", "inventory/nodes.yaml"], vec![]),
        // Only `server.yaml` is the server config; none of these is routed.
        (&["server.yaml", "server.toml", "server.toml.bak"], vec![]),
        (&["server.yaml.bak", "other.toml"], vec![]),
        (&["nodes/box4/policy.yaml"], vec![sync("box4")]),
        (&["nodes/box4/policy.toml"], vec![sync("box4")]),
        // Any file under a node directory is one sync for the node.
        (
            &["nodes/box4/policy.toml", "nodes/box4/policy.yaml"],
            vec![sync("box4")],
        ),
        (
            &["nodesx/box4/policy.toml", "x/nodes/box4/policy.toml"],
            vec![],
        ),
        (&["nodes/box4/extra/file"], vec![sync("box4")]),
        // A file directly under `nodes/` names no host directory.
        (&["nodes/box4", "nodes//x"], vec![]),
        (&["nodesx/box4/policy.yaml"], vec![]),
        (
            &[
                "nodes/vega/policy.yaml",
                "changes/c.md",
                "nodes/box4/policy.yaml",
                "server.yaml",
                "nodes/box4/other.toml",
                "inventory/nodes.yaml",
            ],
            vec![sync("box4"), sync("vega")],
        ),
        // A host name keeps every byte: no trimming.
        (&["nodes/ box4 /policy.yaml"], vec![sync(" box4 ")]),
        // Paths outside `nodes/` name nothing: there is no `config/`
        // directory in the state repo.
        (
            &["config/nodes/box4/policy.yaml", "config/server.yaml"],
            vec![],
        ),
        (&["x/nodes/box4/policy.yaml"], vec![]),
    ];
    for (paths, want) in cases {
        assert_eq!(&route(paths), want, "{paths:?}");
    }
}

// ---------------------------------------------------------------------------
// The state repo: an origin and the server's clone
// ---------------------------------------------------------------------------

fn git(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .expect("git runs");
    assert!(st.success(), "git {args:?} failed");
}

const BOX4_POLICY: &str = "version: 1\n# box4\n";
const SERVER_YAML: &str = "default:\n  require_reason: false\n";
const INVENTORY: &str = "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n  \
                         vega:\n    ssh_host: vega-host\n    ssh_user: admin\n  \
                         fw:\n    ssh_host: fw-host\n    ssh_user: admin\n    helper: false\n";

/// The fleet of the inventory-push tests: one helper node the admin has
/// disabled, its policy already committed. Enabling it changes nothing but
/// `inventory/nodes.yaml`.
const DISABLED_FLEET: &str = "nodes:\n  naseby:\n    ssh_host: naseby-host\n    ssh_user: admin\n    \
                              enabled: false\n";
/// [`DISABLED_FLEET`] with `naseby` enabled.
const ENABLED_FLEET: &str = "nodes:\n  naseby:\n    ssh_host: naseby-host\n    ssh_user: admin\n";

/// The state repo (`origin`, the server's `clone`), with the
/// configuration and a changelog entry. `write` and `commit` act on the
/// origin.
struct Repo {
    _tmp: tempfile::TempDir,
    origin: std::path::PathBuf,
    clone: std::path::PathBuf,
}

/// A non-bare origin on `master` at `dir`.
fn init_origin(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "-b", "master"]);
    // The clone pulls into a checked-out branch of a non-bare origin.
    git(dir, &["config", "receive.denyCurrentBranch", "ignore"]);
}

fn write_in(origin: &Path, rel: &str, text: &str) {
    let p = origin.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn commit_in(origin: &Path, message: &str) {
    git(origin, &["add", "-A"]);
    git(origin, &["commit", "-q", "-m", message]);
}

impl Repo {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let r = Self {
            origin: tmp.path().join("state-origin"),
            clone: tmp.path().join("state"),
            _tmp: tmp,
        };
        init_origin(&r.origin);
        r.write("inventory/nodes.yaml", INVENTORY);
        r.write("server.yaml", SERVER_YAML);
        r.write("nodes/box4/policy.yaml", BOX4_POLICY);
        r.write("changes/first.md", "entry\n");
        r.commit("base");
        git(
            r._tmp.path(),
            &[
                "clone",
                "-q",
                r.origin.to_str().unwrap(),
                r.clone.to_str().unwrap(),
            ],
        );
        r
    }

    fn write(&self, rel: &str, text: &str) {
        write_in(&self.origin, rel, text);
    }

    fn commit(&self, message: &str) {
        commit_in(&self.origin, message);
    }

    fn config(&self) -> Config {
        Config::with_state_root(&self.clone)
    }

    fn pull_clone(&self) -> ReadOnlyClone {
        ReadOnlyClone::new(&self.clone, None)
    }
}

/// A helper answering `policy.sync` with `digest` on every host; after a
/// sync, `meta.hello` reports that digest, as a node's does once the new
/// file loads.
fn helper_syncing_to(digest: &str) -> FakeHelper {
    let h = FakeHelper::new();
    let d = digest.to_string();
    let node = h.clone();
    h.on::<PolicySync, _>(move |NoParams {}| {
        node.with_policy(policy_with_digest(&d));
        Ok(PolicySyncResult { digest: d.clone() })
    });
    h
}

/// A `meta.policy_get` answer whose digest is `digest`.
fn policy_with_digest(digest: &str) -> hlctrl_priv::proto::ops::PolicyGetResult {
    let mut p = hlctrl_core::priv_client::testing::policy(&[], Default::default());
    p.digest = digest.to_string();
    p
}

fn propagator(repo: &Repo, h: &FakeHelper, audit: Option<AuditLog>) -> Propagator {
    Propagator::new(
        Arc::new(repo.config()),
        Arc::new(h.clone()),
        SharedPolicy::load(&repo.clone.join(SERVER_CONFIG_PATH), None).unwrap(),
        Arc::new(tokio::sync::RwLock::new(())),
        repo.pull_clone(),
        audit,
    )
}

fn hosts_synced(h: &FakeHelper) -> Vec<String> {
    let mut hosts: Vec<String> = h
        .calls_of(Method::PolicySync)
        .into_iter()
        .map(|c| c.host)
        .collect();
    hosts.sort();
    hosts
}

fn step<'a>(steps: &'a [StepReport], action: &str, target: Option<&str>) -> &'a StepReport {
    steps
        .iter()
        .find(|s| s.action == action && s.target.as_deref() == target)
        .unwrap_or_else(|| panic!("no {action} {target:?} step in {steps:#?}"))
}

// ---------------------------------------------------------------------------
// apply
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_config_push_touching_no_node_pulls_and_contacts_no_node() {
    let repo = Repo::new();
    let h = helper_syncing_to(&file_digest(BOX4_POLICY.as_bytes()));
    let p = propagator(&repo, &h, None);

    repo.write("notes/second.md", "entry two\n");
    repo.write("docs/other.md", "not a node path\n");
    repo.commit("changelog");
    let report = p.apply("d-1").await;
    assert!(
        h.calls().is_empty() && h.sessions().is_empty(),
        "no node was contacted"
    );

    assert_eq!(report.actions.len(), 1, "{:#?}", report.actions);
    assert_eq!(report.actions[0].action, "pull");
    assert_eq!(report.actions[0].outcome, Outcome::Ok);
    assert_ne!(report.old_head, report.new_head);
    assert!(repo.clone.join("notes/second.md").exists(), "pulled");
    assert!(hosts_synced(&h).is_empty(), "no node was synced");
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert_eq!(p.last_apply().get(), Some(report));
}

// ---------------------------------------------------------------------------
// A push of tool-owned paths only is pulled, never applied
// ---------------------------------------------------------------------------

/// A push that changed only `changes/`, `baseline/` and `proposals/` (a
/// tool's commit) is pulled and nothing else: no server policy reload, no
/// inventory check, no node, no retry; it is kept as the last state pull,
/// not the last apply.
#[tokio::test]
async fn a_tool_only_push_is_pulled_and_applies_nothing() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);

    repo.write("changes/second.md", "entry two\n");
    repo.write("baseline/box4/app.json", "{}\n");
    repo.write("proposals/7.md", "---\nid: 7\n---\n");
    repo.commit("changelog");

    let report = p.apply("d-s1").await;
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert_eq!(report.actions.len(), 1, "{:#?}", report.actions);
    assert_eq!(report.actions[0].action, "pull");
    assert_ne!(report.old_head, report.new_head);
    assert!(repo.clone.join("changes/second.md").is_file(), "pulled");
    assert!(repo.clone.join("proposals/7.md").is_file(), "pulled");
    assert!(
        h.calls().is_empty() && h.sessions().is_empty(),
        "no node was contacted"
    );
    assert_eq!(p.last_state_pull().get(), Some(report.clone()));
    assert!(
        p.last_apply().get().is_none(),
        "a tool-only pull is not an apply"
    );

    // A push of the proposal index alone is pulled the same way.
    repo.write("proposals/8.md", "---\nid: 8\n---\n");
    repo.commit("proposal(8): done");
    let report = p.apply("d-s2").await;
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert_eq!(report.actions.len(), 1, "{:#?}", report.actions);
    assert_eq!(report.actions[0].action, "pull");
    assert!(h.calls().is_empty(), "no node was contacted");
    assert!(p.last_apply().get().is_none());
}

/// The server's own baseline-history commit (`hlctrl_core::baseline_history`,
/// pushed through the write guard) reaches the webhook as a push of
/// `baseline/` alone: it is pulled and nothing is applied, no node is
/// contacted and the server commits nothing in answer, so a push cannot
/// start a loop.
#[tokio::test]
async fn the_servers_own_baseline_commit_is_pulled_and_neither_applied_nor_repeated() {
    use hlctrl_core::baseline_history::{Cause, History, HistoryNode, HistoryStore, record};
    use hlctrl_core::git::GitRepo;
    use hlctrl_priv::baseline::item::Item;
    use hlctrl_priv::proto::docker_ops::{
        BaselineItemView, BaselineOrigin, BaselineServiceView, BaselineView, ComposeBaseline,
    };
    use hlctrl_priv::proto::fs_ops::{SecretScrub, SecretScrubResult};
    use hlctrl_priv::proto::types::ProjectName;

    let repo = Repo::new();
    git(&repo.clone, &["config", "user.name", "tools"]);
    git(&repo.clone, &["config", "user.email", "tools@t"]);
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);

    // The node: one project with one item in its record.
    let node = FakeHelper::new();
    node.on::<ComposeBaseline, _>(|_| {
        Ok(BaselineView {
            exists: true,
            origin: BaselineOrigin::AdminRun,
            updated: None,
            project_items: vec![],
            services: [(
                "web".to_string(),
                BaselineServiceView {
                    definition_digest: None,
                    built: false,
                    items: vec![BaselineItemView {
                        item: Item::Cap {
                            name: "NET_RAW".into(),
                        },
                        elevated: false,
                    }],
                },
            )]
            .into(),
        })
    });
    node.on::<SecretScrub, _>(|p| {
        Ok(SecretScrubResult {
            lines: p.lines,
            redactions: 0,
            scrub_incomplete: false,
        })
    });
    let git_repo = GitRepo::new(&repo.clone);
    let guard = tokio::sync::RwLock::new(());
    let store = HistoryStore {
        git: &git_repo,
        branch: "master",
        guard: &guard,
    };
    let project = ProjectName::parse("app").unwrap();
    let hn = HistoryNode {
        runner: &node,
        node: "box4",
        host: "box4-host",
        user: "hlctrl",
    };
    let cause = Cause::Tool {
        tool: "homelab_compose_baseline_set",
        reason: Some("pin"),
    };
    let landed = record(&store, &hn, &project, &cause).await;
    assert!(matches!(landed, History::Committed { .. }), "{landed:?}");
    let commits = |dir: &Path| {
        let out = Command::new("git")
            .args(["-C"])
            .arg(dir)
            .args(["rev-list", "--count", "master"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let at_push = commits(&repo.origin);

    // The webhook delivers that push.
    let report = p.apply("d-bl1").await;
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert_eq!(report.actions.len(), 1, "{:#?}", report.actions);
    assert_eq!(report.actions[0].action, "pull");
    assert!(
        repo.clone.join("baseline/box4/app.json").is_file(),
        "pulled"
    );
    assert!(
        h.calls().is_empty() && h.sessions().is_empty(),
        "no node policy was synced or contacted"
    );
    assert_eq!(p.last_state_pull().get(), Some(report));
    assert!(p.last_apply().get().is_none(), "not an apply");

    // Nothing answered the push: the origin has no further commit, and the
    // same record is already in git, so a second write would commit nothing.
    assert_eq!(commits(&repo.origin), at_push);
    assert_eq!(
        record(&store, &hn, &project, &cause).await,
        History::Unchanged
    );
    assert_eq!(commits(&repo.origin), at_push);
}

/// A push that changed tool-owned paths and anything else is applied.
#[tokio::test]
async fn a_push_mixing_tool_and_config_paths_is_applied() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    repo.write("changes/second.md", "entry two\n");
    repo.write("server.yaml", "default:\n  require_reason: true\n");
    repo.commit("both");
    let report = p.apply("d-c1").await;
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert_eq!(
        step(&report.actions, "server_config", None).outcome,
        Outcome::Ok
    );
    assert!(p.policy.current().for_op("file.read", None).require_reason);
    assert!(p.last_state_pull().get().is_none());
    assert_eq!(p.last_apply().get(), Some(report));
}

/// A push that sets a project's `changelog` puts it in force for that
/// project's calls, and leaves the other projects on the built-in default.
#[tokio::test]
async fn a_pushed_changelog_setting_is_in_force_after_the_apply() {
    use hlctrl_core::changelog::ChangelogPolicy;
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    repo.write(
        "server.yaml",
        "projects:\n  scratch:\n    default:\n      changelog: never\n",
    );
    repo.commit("quiet the scratch project");
    let report = p.apply("d-c1").await;
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    let policy = p.policy.current();
    assert_eq!(
        policy.for_op("docker.exec", Some("scratch")).changelog,
        Some(ChangelogPolicy::Never)
    );
    assert_eq!(policy.for_op("docker.exec", Some("other")).changelog, None);
}

/// A push that changed nothing since the last pull (an earlier delivery
/// pulled it already) is applied as before: checked and the retry set run,
/// no node synced for a diff that is empty.
#[tokio::test]
async fn a_push_already_pulled_is_applied_with_nothing_to_route() {
    let repo = Repo::new();
    let h = helper_syncing_to(&file_digest(b"version: 1\n# two\n"));
    let p = propagator(&repo, &h, None);
    repo.write("nodes/box4/policy.yaml", "version: 1\n# two\n");
    repo.commit("box4");
    p.apply("d-1").await;
    let synced = hosts_synced(&h);
    let report = p.apply("d-2").await;
    assert_eq!(report.old_head, report.new_head);
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert_eq!(hosts_synced(&h), synced, "no node synced twice");
    assert_eq!(p.last_apply().get().unwrap().delivery, "d-2");
    assert!(p.last_state_pull().get().is_none());
}

/// No clone at all: the apply fails at its
/// pull, keeps the policy in force and contacts no node; the reconcile
/// reports the inventory it cannot read and contacts no node either.
#[tokio::test]
async fn without_a_clone_nothing_is_applied() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    repo.write("server.yaml", "default:\n  require_reason: true\n");
    repo.commit("server");
    let policy = SharedPolicy::load(&repo.clone.join(SERVER_CONFIG_PATH), None).unwrap();
    std::fs::remove_dir_all(&repo.clone).unwrap();
    let p = Propagator::new(
        Arc::new(repo.config()),
        Arc::new(h.clone()),
        policy,
        Arc::new(tokio::sync::RwLock::new(())),
        repo.pull_clone(),
        None,
    );

    let report = p.apply("d-absent").await;
    assert_eq!(report.outcome, Outcome::Failed);
    assert_eq!(report.actions.len(), 1, "{:#?}", report.actions);
    assert_eq!(report.actions[0].action, "pull");
    assert_eq!(report.actions[0].outcome, Outcome::Failed);
    assert!(!p.policy.current().for_op("file.read", None).require_reason);

    let report = p.reconcile().await;
    assert_eq!(report.outcome, Outcome::Failed);
    assert!(report.actions.iter().any(|s| s.action == "inventory"));
    assert!(h.calls().is_empty() && h.sessions().is_empty());
}

/// A tool-only pull is audited as `state/pull`, kind `state`.
#[tokio::test]
async fn a_state_pull_is_audited_as_state_pull() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).await.unwrap());
    let log = AuditLog::new(store);
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, Some(log.clone()));
    repo.write("changes/second.md", "entry two\n");
    repo.commit("changelog");
    p.apply("d-s2").await;

    let rows = log
        .list(AuditQuery {
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .entries;
    assert!(!rows.is_empty());
    assert!(
        rows.iter().all(|r| r.record.tool == STATE_PULL_TOOL),
        "{rows:#?}"
    );
    assert_eq!(rows[0].record.target.as_ref().unwrap()["type"], "state");
}

#[tokio::test]
async fn a_server_config_push_swaps_the_policy_and_an_invalid_one_keeps_it() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    let policy = p.policy.clone();
    assert!(!policy.current().for_op("file.read", None).require_reason);

    repo.write(
        "server.yaml",
        "ops:\n  file.read:\n    require_reason: true\n",
    );
    repo.commit("require a reason to read");
    let report = p.apply("d-1").await;
    assert_eq!(
        step(&report.actions, "server_config", None).outcome,
        Outcome::Ok
    );
    assert!(policy.current().for_op("file.read", None).require_reason);

    repo.write("server.yaml", "ops: [\n");
    repo.commit("broken");
    let report = p.apply("d-2").await;
    let s = step(&report.actions, "server_config", None);
    assert_eq!(s.outcome, Outcome::Failed);
    assert_eq!(s.error.as_deref(), Some("parse"));
    assert_eq!(report.outcome, Outcome::Failed);
    assert!(
        policy.current().for_op("file.read", None).require_reason,
        "the previous policy stays in force"
    );

    // A harmless push does not hide the broken file: it fails again.
    repo.write("notes/x.md", "x\n");
    repo.commit("changelog only");
    let report = p.apply("d-3").await;
    let s = step(&report.actions, "server_config", None);
    assert_eq!(s.outcome, Outcome::Failed);
    assert_eq!(s.error.as_deref(), Some("parse"));
    assert_eq!(p.last_apply().get().unwrap().outcome, Outcome::Failed);

    // Fixed: reloaded once, then the unchanged digest is not reloaded.
    repo.write(
        "server.yaml",
        "ops:\n  file.read:\n    require_reason: false\n",
    );
    repo.commit("fixed");
    let report = p.apply("d-4").await;
    assert_eq!(
        step(&report.actions, "server_config", None).outcome,
        Outcome::Ok
    );
    assert!(!policy.current().for_op("file.read", None).require_reason);
    repo.write("notes/y.md", "y\n");
    repo.commit("changelog again");
    let report = p.apply("d-5").await;
    assert!(
        report.actions.iter().all(|s| s.action != "server_config"),
        "unchanged digest: no reload, no step: {:#?}",
        report.actions
    );
    assert_eq!(report.outcome, Outcome::Ok);
}

/// Deleting the file does not relax the policy it set: the previous policy
/// stays in force and every later push reports `absent` until a file is
/// back.
#[tokio::test]
async fn a_missing_server_config_keeps_the_previous_policy() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);

    repo.write("server.yaml", "default:\n  require_reason: true\n");
    repo.commit("strict");
    assert_eq!(p.apply("d-1").await.outcome, Outcome::Ok);
    assert!(p.policy.current().for_op("file.read", None).require_reason);

    std::fs::remove_file(repo.origin.join(SERVER_CONFIG_PATH)).unwrap();
    repo.commit("drop server.yaml");
    for delivery in ["d-2", "d-3"] {
        let report = p.apply(delivery).await;
        let s = step(&report.actions, "server_config", None);
        assert_eq!(s.outcome, Outcome::Failed);
        assert_eq!(s.error.as_deref(), Some("absent"));
        assert_eq!(report.outcome, Outcome::Failed);
        assert!(
            p.policy.current().for_op("file.read", None).require_reason,
            "the previous policy stays in force"
        );
        repo.write("notes/x.md", delivery);
        repo.commit("changelog");
    }
}

/// A deployment that never had the file runs on the defaults, and a push
/// does not report the absence as a failure.
#[tokio::test]
async fn no_server_config_ever_is_the_defaults_not_a_failure() {
    let repo = Repo::new();
    std::fs::remove_file(repo.origin.join(SERVER_CONFIG_PATH)).unwrap();
    repo.commit("no server.yaml");
    git(&repo.clone, &["pull", "-q", "--ff-only"]);
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    assert_eq!(p.policy.source(), crate::policy::PolicySource::Defaults);

    repo.write("notes/x.md", "x\n");
    repo.commit("changelog");
    let report = p.apply("d-1").await;
    assert!(
        report.actions.iter().all(|s| s.action != "server_config"),
        "{:#?}",
        report.actions
    );
    assert_eq!(report.outcome, Outcome::Ok);
}

#[tokio::test]
async fn a_node_push_syncs_that_node_only() {
    let repo = Repo::new();
    let new_policy = "version: 1\n# box4, changed\n";
    let h = helper_syncing_to(&file_digest(new_policy.as_bytes()));
    let p = propagator(&repo, &h, None);

    repo.write("nodes/box4/policy.yaml", new_policy);
    repo.commit("box4 policy");
    let report = p.apply("d-1").await;

    let s = step(&report.actions, "policy_sync", Some("box4"));
    assert_eq!(s.outcome, Outcome::Ok, "{s:?}");
    assert_eq!(
        s.digest.as_deref(),
        Some(file_digest(new_policy.as_bytes()).as_str())
    );
    // The sync itself (on box4-host, the inventory's ssh_host); no other
    // node is contacted.
    assert_eq!(hosts_synced(&h), ["box4-host"]);
    assert!(h.sessions().iter().all(|s| s.host == "box4-host"));
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert!(p.retry_set().is_empty());
}

/// A node whose sync failed is contacted by the next apply even when that
/// push does not touch it; once it succeeds it is not contacted again.
#[tokio::test]
async fn a_node_that_failed_is_retried_by_the_next_apply_only() {
    let repo = Repo::new();
    let digest = file_digest(BOX4_POLICY.as_bytes());
    let h = FakeHelper::new();
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (f, d) = (fail.clone(), digest.clone());
    h.on::<PolicySync, _>(move |NoParams {}| {
        if f.load(std::sync::atomic::Ordering::SeqCst) {
            Err(HelperError::new(ErrorKind::ValidationFailed, "bad"))
        } else {
            Ok(PolicySyncResult { digest: d.clone() })
        }
    });
    let p = propagator(&repo, &h, None);

    repo.write("nodes/box4/policy.yaml", "version: 1\n# new\n");
    repo.commit("box4");
    let report = p.apply("d-1").await;
    assert_eq!(report.outcome, Outcome::Failed);
    assert_eq!(hosts_synced(&h), ["box4-host"]);

    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    repo.write("notes/x.md", "x\n");
    repo.commit("changelog");
    let report = p.apply("d-2").await;
    assert_eq!(
        step(&report.actions, "policy_sync", Some("box4")).outcome,
        Outcome::Ok
    );
    assert_eq!(hosts_synced(&h).len(), 2, "retried once");

    repo.write("notes/y.md", "y\n");
    repo.commit("changelog again");
    p.apply("d-3").await;
    assert_eq!(hosts_synced(&h).len(), 2, "not contacted again");
}

#[tokio::test]
async fn an_unknown_or_helperless_node_is_reported_not_contacted() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);

    repo.write("nodes/ghost/policy.yaml", "version: 1\n");
    repo.write("nodes/fw/policy.yaml", "version: 1\n");
    repo.commit("nodes the server cannot sync");
    let report = p.apply("d-1").await;

    let ghost = step(&report.actions, "policy_sync", Some("ghost"));
    assert_eq!(ghost.outcome, Outcome::Failed);
    assert_eq!(ghost.error.as_deref(), Some("unknown_node"));
    let fw = step(&report.actions, "policy_sync", Some("fw"));
    assert_eq!(fw.outcome, Outcome::Skipped);
    assert_eq!(fw.error.as_deref(), Some("no_helper"));
    assert!(
        !hosts_synced(&h).contains(&"fw-host".to_string()),
        "a helper-less node is never contacted"
    );

    // Reported once: an unknown node is not retried, so the next push that
    // does not name it is clean.
    assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
    repo.write("notes/x.md", "x\n");
    repo.commit("changelog");
    let report = p.apply("d-2").await;
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert!(report.actions.iter().all(|s| s.action != "policy_sync"));
}

/// A node decommissioned in one push (its inventory entry and its directory
/// both removed) is a skipped `node_removed`, not a failure; a node that
/// was waiting to be retried and has since left the inventory is dropped
/// the same way.
#[tokio::test]
async fn a_removed_node_is_skipped_and_leaves_the_retry_set() {
    let repo = Repo::new();
    let vega_policy = "version: 1\n# vega\n";
    repo.write("nodes/vega/policy.yaml", vega_policy);
    repo.commit("vega");
    git(&repo.clone, &["pull", "-q", "--ff-only"]);
    let h = FakeHelper::new();
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let p = unreachable_propagator(&repo, &h, "vega-host", down.clone());
    // The sync lands on the repo's box4 policy: the push that decommissions
    // vega also compares box4, and a node that converges is not a failure.
    let box4_digest = file_digest(BOX4_POLICY.as_bytes());
    h.on::<PolicySync, _>(move |NoParams {}| {
        Ok(PolicySyncResult {
            digest: box4_digest.clone(),
        })
    });

    // vega is down when its policy changes: it waits in the retry set.
    repo.write("nodes/vega/policy.yaml", "version: 1\n# vega 2\n");
    repo.commit("vega 2");
    let report = p.apply("d-1").await;
    assert_eq!(
        step(&report.actions, "policy_sync", Some("vega")).outcome,
        Outcome::Unreachable
    );
    assert_eq!(p.retry_set(), BTreeSet::from(["vega".to_string()]));

    // Then it is decommissioned: inventory entry and directory removed.
    repo.write(
        "inventory/nodes.yaml",
        "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n",
    );
    std::fs::remove_dir_all(repo.origin.join("nodes/vega")).unwrap();
    repo.commit("decommission vega");
    let report = p.apply("d-2").await;
    let vega = step(&report.actions, "policy_sync", Some("vega"));
    assert_eq!(vega.outcome, Outcome::Skipped);
    assert_eq!(vega.error.as_deref(), Some("node_removed"));
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert!(p.retry_set().is_empty());

    repo.write("notes/x.md", "x\n");
    repo.commit("changelog");
    let report = p.apply("d-3").await;
    assert!(report.actions.iter().all(|s| s.action != "policy_sync"));
    assert_eq!(report.outcome, Outcome::Ok);
}

#[tokio::test]
async fn an_inventory_push_is_validated() {
    let repo = Repo::new();
    // The helper converges on the repo's box4 policy: the push that fixes the
    // inventory also compares every helper node, and box4 must end in sync.
    let h = helper_syncing_to(&file_digest(BOX4_POLICY.as_bytes()));
    let p = propagator(&repo, &h, None);

    repo.write("inventory/nodes.yaml", "nodes: [not, a, map]\n");
    repo.commit("broken inventory");
    let report = p.apply("d-1").await;
    let s = step(&report.actions, "inventory", None);
    assert_eq!(s.outcome, Outcome::Failed);
    assert_eq!(s.error.as_deref(), Some("config"));
    assert_eq!(report.outcome, Outcome::Failed);

    repo.write("inventory/nodes.yaml", INVENTORY);
    repo.commit("fixed");
    let report = p.apply("d-2").await;
    assert!(
        report.actions.iter().all(|s| s.action != "inventory"),
        "{:#?}",
        report.actions
    );
    assert_eq!(report.outcome, Outcome::Ok);
}

/// A node enabled by a push that touches nothing but `inventory/nodes.yaml`
/// gets the policy the repo already holds for it: the diff names no node
/// directory, so the apply compares the helper nodes it did not already sync
/// and finds the newly enabled one holding a stale one.
#[tokio::test]
async fn an_inventory_push_that_enables_a_node_syncs_its_policy() {
    let repo = Repo::new();
    let policy = "version: 1\n# naseby\n";
    let digest = file_digest(policy.as_bytes());
    repo.write("inventory/nodes.yaml", DISABLED_FLEET);
    repo.write("nodes/naseby/policy.yaml", policy);
    repo.commit("naseby, disabled");
    // The clone up to date first: the push under test then diffs to the
    // inventory alone, with no node directory in it.
    git(&repo.clone, &["pull", "-q", "--ff-only"]);

    let h = helper_syncing_to(&digest);
    h.with_policy(policy_with_digest("sha256:stale"));
    let p = propagator(&repo, &h, None);

    repo.write("inventory/nodes.yaml", ENABLED_FLEET);
    repo.commit("enable naseby");
    let report = p.apply("d-1").await;

    let s = step(&report.actions, "policy_sync", Some("naseby"));
    assert_eq!(s.outcome, Outcome::Ok, "{s:?}");
    assert_eq!(s.digest.as_deref(), Some(digest.as_str()));
    assert!(
        hosts_synced(&h).contains(&"naseby-host".to_string()),
        "{:?}",
        hosts_synced(&h)
    );
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
}

/// The same push with the node left disabled: it is not a helper node, so the
/// compare finds nothing to do and no node is contacted.
#[tokio::test]
async fn an_inventory_push_that_enables_nothing_contacts_no_node() {
    let repo = Repo::new();
    let policy = "version: 1\n# naseby\n";
    repo.write("inventory/nodes.yaml", DISABLED_FLEET);
    repo.write("nodes/naseby/policy.yaml", policy);
    repo.commit("naseby, disabled");
    // The clone up to date first: the push under test then diffs to the
    // inventory alone, with no node directory in it.
    git(&repo.clone, &["pull", "-q", "--ff-only"]);

    let h = helper_syncing_to(&file_digest(policy.as_bytes()));
    let p = propagator(&repo, &h, None);

    repo.write(
        "inventory/nodes.yaml",
        &format!("{DISABLED_FLEET}# still disabled\n"),
    );
    repo.commit("inventory comment");
    let report = p.apply("d-1").await;

    assert!(
        h.calls().is_empty() && h.sessions().is_empty(),
        "no node was contacted"
    );
    assert!(
        report.actions.iter().all(|s| s.action != "policy_sync"),
        "{:#?}",
        report.actions
    );
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
}

/// The compare an inventory push runs asks no node that already holds the
/// repo's policy for anything: the step is skipped and no `policy.sync` is
/// sent.
#[tokio::test]
async fn an_inventory_push_leaves_a_node_already_in_sync_alone() {
    let repo = Repo::new();
    let policy = "version: 1\n# naseby\n";
    let digest = file_digest(policy.as_bytes());
    repo.write("inventory/nodes.yaml", DISABLED_FLEET);
    repo.write("nodes/naseby/policy.yaml", policy);
    repo.commit("naseby, disabled");
    // The clone up to date first: the push under test then diffs to the
    // inventory alone, with no node directory in it.
    git(&repo.clone, &["pull", "-q", "--ff-only"]);

    let h = helper_syncing_to(&digest);
    // The node already holds the file the repo holds for it.
    h.with_policy(policy_with_digest(&digest));
    let p = propagator(&repo, &h, None);

    repo.write("inventory/nodes.yaml", ENABLED_FLEET);
    repo.commit("enable naseby");
    let report = p.apply("d-1").await;

    let s = step(&report.actions, "policy_sync", Some("naseby"));
    assert_eq!(s.outcome, Outcome::Skipped, "{s:?}");
    assert_eq!(s.error, None, "in sync");
    assert_eq!(s.digest.as_deref(), Some(digest.as_str()));
    assert!(hosts_synced(&h).is_empty(), "no policy.sync was sent");
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
}

/// A helper node the state repo has no policy file for is in its normal state,
/// so the compare an inventory push runs skips it rather than failing the
/// apply; the node that is in sync stays skipped too.
#[tokio::test]
async fn an_inventory_push_skips_a_node_with_no_policy_file() {
    let repo = Repo::new();
    let digest = file_digest(BOX4_POLICY.as_bytes());
    let h = helper_syncing_to(&digest);
    h.with_policy(policy_with_digest(&digest));
    let p = propagator(&repo, &h, None);

    repo.write(
        "inventory/nodes.yaml",
        &format!("{INVENTORY}# the same fleet\n"),
    );
    repo.commit("inventory comment");
    let report = p.apply("d-1").await;

    let vega = step(&report.actions, "policy_sync", Some("vega"));
    assert_eq!(vega.outcome, Outcome::Skipped, "{vega:?}");
    assert_eq!(vega.error.as_deref(), Some("no_policy_file"));
    assert_eq!(
        step(&report.actions, "policy_sync", Some("box4")).outcome,
        Outcome::Skipped
    );
    // A helper-less node is not even listed.
    assert!(
        report
            .actions
            .iter()
            .all(|s| s.target.as_deref() != Some("fw")),
        "{:#?}",
        report.actions
    );
    assert!(hosts_synced(&h).is_empty(), "no policy.sync was sent");
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
}

/// A real failure in that compare is still a failure, and is retried: only a
/// node with no policy file is let through.
#[tokio::test]
async fn an_inventory_push_reports_a_node_it_cannot_sync() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:other");
    let p = propagator(&repo, &h, None);

    repo.write(
        "inventory/nodes.yaml",
        &format!("{INVENTORY}# the same fleet\n"),
    );
    repo.commit("inventory comment");
    let report = p.apply("d-1").await;

    let box4 = step(&report.actions, "policy_sync", Some("box4"));
    assert_eq!(box4.outcome, Outcome::Failed, "{box4:?}");
    assert_eq!(box4.error.as_deref(), Some("digest_mismatch"));
    assert_eq!(report.outcome, Outcome::Failed, "{report:#?}");
    assert_eq!(p.retry_set(), BTreeSet::from(["box4".to_string()]));
}

/// A failed diff does not drop the work: every helper node is compared with
/// the clone and synced where it differs.
#[tokio::test]
async fn a_failed_diff_reconciles_every_node() {
    let repo = Repo::new();
    let h = helper_syncing_to(&file_digest(BOX4_POLICY.as_bytes()));
    h.with_policy(policy_with_digest("sha256:stale"));
    let p = propagator(&repo, &h, None);

    // After the pull moves HEAD, delete the old root tree: the pull itself
    // succeeds, the diff against it cannot.
    let hook = repo.clone.join(".git/hooks/post-merge");
    // Not `std::fs::write`: see `test_stub` (ETXTBSY under parallel tests).
    hlctrl_core::resolver::test_stub::write_executable(
        &hook,
        "#!/bin/sh\nt=$(git rev-parse 'HEAD~1^{tree}')\n\
         rm -f \"$(git rev-parse --git-dir)/objects/${t%${t#??}}/${t#??}\"\n",
    );
    // A global `core.hooksPath` would hide the clone's own hooks.
    git(
        &repo.clone,
        &[
            "config",
            "core.hooksPath",
            hook.parent().unwrap().to_str().unwrap(),
        ],
    );

    repo.write("notes/x.md", "x\n");
    repo.commit("changelog only");
    let report = p.apply("d-1").await;

    assert_eq!(step(&report.actions, "pull", None).outcome, Outcome::Ok);
    let diff = step(&report.actions, "diff", None);
    assert_eq!(diff.outcome, Outcome::Failed);
    assert_eq!(diff.error.as_deref(), Some("git"));
    assert_eq!(
        step(&report.actions, "policy_sync", Some("box4")).outcome,
        Outcome::Ok
    );
    assert_eq!(
        step(&report.actions, "policy_sync", Some("vega"))
            .error
            .as_deref(),
        Some("no_policy_file")
    );
    assert_eq!(hosts_synced(&h), ["box4-host"]);
    assert_eq!(report.outcome, Outcome::Failed);
}

/// A pull that fails never reaches the nodes: the nodes to retry are kept
/// for the next apply.
#[tokio::test]
async fn the_retry_set_survives_a_failed_pull() {
    let repo = Repo::new();
    let digest = file_digest(BOX4_POLICY.as_bytes());
    let h = FakeHelper::new();
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (f, d) = (fail.clone(), digest.clone());
    h.on::<PolicySync, _>(move |NoParams {}| {
        if f.load(std::sync::atomic::Ordering::SeqCst) {
            Err(HelperError::new(ErrorKind::ValidationFailed, "bad"))
        } else {
            Ok(PolicySyncResult { digest: d.clone() })
        }
    });
    let p = propagator(&repo, &h, None);

    repo.write("nodes/box4/policy.yaml", "version: 1\n# new\n");
    repo.commit("box4");
    p.apply("d-1").await;
    assert_eq!(hosts_synced(&h).len(), 1);

    // The remote is gone for one apply.
    let origin = repo.origin.to_str().unwrap();
    git(
        &repo.clone,
        &["remote", "set-url", "origin", "/nonexistent"],
    );
    let report = p.apply("d-2").await;
    assert_eq!(report.actions[0].action, "pull");
    assert_eq!(report.actions[0].outcome, Outcome::Failed);
    assert_eq!(hosts_synced(&h).len(), 1, "no node phase");

    git(&repo.clone, &["remote", "set-url", "origin", origin]);
    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    repo.write("notes/x.md", "x\n");
    repo.commit("changelog");
    let report = p.apply("d-3").await;
    assert_eq!(
        step(&report.actions, "policy_sync", Some("box4")).outcome,
        Outcome::Ok
    );
    assert_eq!(hosts_synced(&h).len(), 2, "retried after the failed pull");
}

#[tokio::test]
async fn a_failed_pull_is_reported_and_changes_nothing() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    std::fs::remove_dir_all(&repo.origin).unwrap();

    let report = p.apply("d-1").await;
    let s = step(&report.actions, "pull", None);
    assert_eq!(s.outcome, Outcome::Failed);
    assert!(report.old_head.is_some());
    assert_eq!(report.new_head, None);
    assert_eq!(report.outcome, Outcome::Failed);
}

/// An unreachable node is recorded as such and does not stop the others.
#[tokio::test]
async fn an_unreachable_node_does_not_fail_the_batch() {
    let repo = Repo::new();
    let vega_policy = "version: 1\n# vega\n";
    let h = FakeHelper::new();
    let vega_digest = file_digest(vega_policy.as_bytes());
    h.on::<PolicySync, _>(move |NoParams {}| {
        Ok(PolicySyncResult {
            digest: vega_digest.clone(),
        })
    });
    // box4 cannot be reached: its runner answers with the transport error.
    let p = unreachable_propagator(
        &repo,
        &h,
        "box4-host",
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
    );

    repo.write("nodes/box4/policy.yaml", "version: 1\n# new\n");
    repo.write("nodes/vega/policy.yaml", vega_policy);
    repo.commit("both");
    let report = p.apply("d-1").await;

    assert_eq!(
        step(&report.actions, "policy_sync", Some("box4")).outcome,
        Outcome::Unreachable
    );
    assert_eq!(
        step(&report.actions, "policy_sync", Some("vega")).outcome,
        Outcome::Ok
    );
    assert_eq!(report.outcome, Outcome::Failed);
    assert_eq!(p.retry_set(), BTreeSet::from(["box4".to_string()]));
}

/// A propagator whose runner cannot reach `down` while `is_down` is set;
/// every other host is `h`'s.
fn unreachable_propagator(
    repo: &Repo,
    h: &FakeHelper,
    down: &'static str,
    is_down: Arc<std::sync::atomic::AtomicBool>,
) -> Propagator {
    Propagator::new(
        Arc::new(repo.config()),
        Arc::new(Unreachable {
            inner: h.clone(),
            down,
            is_down,
        }),
        SharedPolicy::load(&repo.clone.join(SERVER_CONFIG_PATH), None).unwrap(),
        Arc::new(tokio::sync::RwLock::new(())),
        repo.pull_clone(),
        None,
    )
}

/// A runner whose `down` host cannot be reached while `is_down` is set;
/// every other host is `inner`'s.
struct Unreachable {
    inner: FakeHelper,
    down: &'static str,
    is_down: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl SshRunner for Unreachable {
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &hlctrl_core::remote_cmd::RemoteCmd,
    ) -> Result<hlctrl_core::ssh::SshOutput, hlctrl_core::SshError> {
        self.inner.run_remote(host, user, command).await
    }

    async fn run_remote_streaming(
        &self,
        host: &str,
        user: &str,
        command: &hlctrl_core::remote_cmd::RemoteCmd,
        tx: tokio::sync::mpsc::Sender<hlctrl_core::ssh::SshLine>,
    ) -> Result<hlctrl_core::ssh::SshOutput, hlctrl_core::SshError> {
        self.inner
            .run_remote_streaming(host, user, command, tx)
            .await
    }

    async fn run_remote_with_stdin(
        &self,
        host: &str,
        user: &str,
        command: &hlctrl_core::remote_cmd::RemoteCmd,
        stdin: &[u8],
    ) -> Result<hlctrl_core::ssh::SshOutput, hlctrl_core::SshError> {
        self.inner
            .run_remote_with_stdin(host, user, command, stdin)
            .await
    }

    fn priv_client(&self, host: &str, user: &str) -> PrivClient {
        if host == self.down && self.is_down.load(std::sync::atomic::Ordering::SeqCst) {
            PrivClient::new(host, Arc::new(Down(host.to_string())))
        } else {
            self.inner.priv_client(host, user)
        }
    }
}

/// A transport to a node that is down.
struct Down(String);

#[async_trait::async_trait]
impl hlctrl_core::priv_client::PrivTransport for Down {
    async fn connect(&self) -> Result<hlctrl_core::priv_client::HelperConn, HlError> {
        Err(hlctrl_core::SshError::Timeout {
            node: self.0.clone(),
        }
        .into())
    }

    async fn hello_cache(&self) -> Result<Arc<hlctrl_core::priv_client::HelloCell>, HlError> {
        Ok(Arc::default())
    }

    async fn policy_cache(&self) -> Result<Arc<hlctrl_core::priv_client::PolicyCell>, HlError> {
        Ok(Arc::default())
    }
}

// ---------------------------------------------------------------------------
// reconcile
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reconcile_syncs_a_mismatched_node_and_leaves_a_matching_one() {
    let repo = Repo::new();
    let h = helper_syncing_to(&file_digest(BOX4_POLICY.as_bytes()));
    let p = propagator(&repo, &h, None);

    // box4 reports another digest: synced.
    h.with_policy(policy_with_digest("sha256:stale"));
    let steps = p.reconcile().await.actions;
    let box4 = step(&steps, "policy_sync", Some("box4"));
    assert_eq!(box4.outcome, Outcome::Ok, "{box4:?}");
    assert_eq!(hosts_synced(&h), ["box4-host"]);

    // box4 now reports the repo's digest (the sync loaded it): nothing to
    // do.
    let steps = p.reconcile().await.actions;
    let box4 = step(&steps, "policy_sync", Some("box4"));
    assert_eq!(box4.outcome, Outcome::Skipped);
    assert_eq!(box4.error, None, "in sync");
    assert_eq!(hosts_synced(&h).len(), 1, "no second sync");
    // vega has no file: a failure; fw has no helper and is not even listed.
    let vega = step(&steps, "policy_sync", Some("vega"));
    assert_eq!(vega.outcome, Outcome::Failed);
    assert_eq!(vega.error.as_deref(), Some("no_policy_file"));
    assert!(steps.iter().all(|s| s.target.as_deref() != Some("fw")));
    // A missing policy file is for a push to fix, not a retry.
    assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
}

/// A push made while the server was down is pulled before the reconcile
/// compares: the server's policy and a node that missed the push both
/// converge at startup, and the reconcile is kept as the last apply.
#[tokio::test]
async fn reconcile_pulls_a_push_missed_while_down_first() {
    let repo = Repo::new();
    let new_policy = "version: 1\n# box4, changed while down\n";
    let new_digest = file_digest(new_policy.as_bytes());
    let h = helper_syncing_to(&new_digest);
    // box4 holds what the stale clone holds: a compare against the clone
    // without a pull would call it in sync.
    h.with_policy(policy_with_digest(&file_digest(BOX4_POLICY.as_bytes())));
    let p = propagator(&repo, &h, None);

    repo.write("nodes/box4/policy.yaml", new_policy);
    repo.write("server.yaml", "default:\n  require_reason: true\n");
    repo.commit("pushed while the server was down");

    let report = p.reconcile().await;
    assert_eq!(report.delivery, STARTUP_DELIVERY);
    assert_eq!(step(&report.actions, "pull", None).outcome, Outcome::Ok);
    assert_ne!(report.old_head, report.new_head);
    assert_eq!(
        step(&report.actions, "server_config", None).outcome,
        Outcome::Ok
    );
    assert!(p.policy.current().for_op("file.read", None).require_reason);
    let box4 = step(&report.actions, "policy_sync", Some("box4"));
    assert_eq!(box4.outcome, Outcome::Ok, "{box4:?}");
    assert_eq!(box4.digest.as_deref(), Some(new_digest.as_str()));
    assert!(report.actions.iter().all(|s| s.action != "diff"));
    assert_eq!(p.last_apply().get(), Some(report));
}

/// A node unreachable during the startup reconcile enters the retry set: the
/// next apply contacts it even though that push does not touch it.
#[tokio::test]
async fn a_node_unreachable_at_startup_is_retried_by_the_next_apply() {
    let repo = Repo::new();
    let digest = file_digest(BOX4_POLICY.as_bytes());
    let h = helper_syncing_to(&digest);
    h.with_policy(policy_with_digest("sha256:stale"));
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let p = unreachable_propagator(&repo, &h, "box4-host", down.clone());

    let report = p.reconcile().await;
    assert_eq!(
        step(&report.actions, "policy_sync", Some("box4")).outcome,
        Outcome::Unreachable
    );
    assert_eq!(p.retry_set(), BTreeSet::from(["box4".to_string()]));
    assert!(hosts_synced(&h).is_empty());

    down.store(false, std::sync::atomic::Ordering::SeqCst);
    repo.write("notes/x.md", "x\n");
    repo.commit("changelog only");
    let report = p.apply("d-1").await;
    assert_eq!(
        step(&report.actions, "policy_sync", Some("box4")).outcome,
        Outcome::Ok
    );
    assert_eq!(hosts_synced(&h), ["box4-host"]);
    assert!(p.retry_set().is_empty());
}

/// A failed startup pull still reconciles, against the clone as it is.
#[tokio::test]
async fn reconcile_after_a_failed_pull_compares_the_clone_it_has() {
    let repo = Repo::new();
    let h = helper_syncing_to(&file_digest(BOX4_POLICY.as_bytes()));
    h.with_policy(policy_with_digest("sha256:stale"));
    let p = propagator(&repo, &h, None);
    std::fs::remove_dir_all(&repo.origin).unwrap();

    let report = p.reconcile().await;
    let pull = step(&report.actions, "pull", None);
    assert_eq!(pull.outcome, Outcome::Failed);
    assert_eq!(pull.error.as_deref(), Some("git"));
    assert_eq!(
        step(&report.actions, "policy_sync", Some("box4")).outcome,
        Outcome::Ok
    );
    assert_eq!(report.outcome, Outcome::Failed);
}

/// An inventory that does not load is one `inventory` step, under that
/// action, whether the pull reported it or only the reconcile did.
#[tokio::test]
async fn reconcile_reports_a_broken_inventory_once_as_inventory() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    repo.write("inventory/nodes.yaml", "nodes: [not, a, map]\n");
    repo.commit("broken inventory");

    let report = p.reconcile().await;
    let inventory: Vec<_> = report
        .actions
        .iter()
        .filter(|s| s.action == "inventory")
        .collect();
    assert_eq!(inventory.len(), 1, "{:#?}", report.actions);
    assert_eq!(inventory[0].error.as_deref(), Some("config"));
    assert!(
        report
            .actions
            .iter()
            .all(|s| s.action != "policy_sync" || s.target.is_some())
    );

    // The pull fails too: the reconcile's own inventory step is the one.
    std::fs::remove_dir_all(&repo.origin).unwrap();
    let report = p.reconcile().await;
    assert_eq!(
        step(&report.actions, "inventory", None).error.as_deref(),
        Some("config")
    );
}

/// A pull blocked by a left-behind git lock file is reported as `locked`,
/// classified from git's own error rather than its message text.
#[tokio::test]
async fn a_pull_blocked_by_a_git_lock_is_locked() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    std::fs::write(repo.clone.join(".git/index.lock"), "").unwrap();
    repo.write("notes/x.md", "x\n");
    repo.commit("changelog");

    let report = p.apply("d-1").await;
    let pull = step(&report.actions, "pull", None);
    assert_eq!(pull.outcome, Outcome::Failed);
    assert_eq!(pull.error.as_deref(), Some("locked"), "{pull:?}");
}

/// A node task that panics is reported against its node (so the retry set
/// can hold it), and the other tasks' reports are kept.
#[tokio::test]
async fn a_panicked_node_task_is_attributed_to_its_node() {
    let mut tasks = NodeTasks::new("policy_sync");
    tasks.spawn("vega", async { panic!("a node task panics") });
    tasks.spawn("box4", async {
        StepReport::new("policy_sync", Some("box4"), Outcome::Ok)
    });
    let mut out = tasks.joined().await;
    out.sort_by(|a, b| a.target.cmp(&b.target));
    assert_eq!(out.len(), 2, "{out:#?}");
    assert_eq!(out[0].target.as_deref(), Some("box4"));
    assert_eq!(out[0].outcome, Outcome::Ok);
    let vega = &out[1];
    assert_eq!(vega.target.as_deref(), Some("vega"));
    assert_eq!(vega.outcome, Outcome::Failed);
    assert_eq!(vega.error.as_deref(), Some("internal"));
    assert!(retried(vega), "a panic is retried");
}

/// Two applies at once never run `policy.sync` on the same node
/// concurrently: the node phase is serialized.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_applies_serialize_their_node_syncs() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let repo = Repo::new();
    let h = FakeHelper::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (f, m) = (in_flight.clone(), most.clone());
    // box4's sync always fails (retryably): every apply retries it.
    h.on::<PolicySync, _>(move |NoParams {}| {
        let now = f.fetch_add(1, Ordering::SeqCst) + 1;
        m.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(150));
        f.fetch_sub(1, Ordering::SeqCst);
        Err(HelperError::new(ErrorKind::ValidationFailed, "bad"))
    });
    let p = propagator(&repo, &h, None);

    repo.write("nodes/box4/policy.yaml", "version: 1\n# a\n");
    repo.commit("box4");
    p.apply("d-0").await;
    assert_eq!(p.retry_set(), BTreeSet::from(["box4".to_string()]));

    repo.write("notes/x.md", "x\n");
    repo.commit("changelog");
    let (a, b) = tokio::join!(
        tokio::spawn({
            let p = p.clone();
            async move { p.apply("d-1").await }
        }),
        tokio::spawn({
            let p = p.clone();
            async move { p.apply("d-2").await }
        }),
    );
    for r in [a.unwrap(), b.unwrap()] {
        assert_eq!(
            step(&r.actions, "policy_sync", Some("box4")).outcome,
            Outcome::Failed
        );
    }
    assert_eq!(hosts_synced(&h).len(), 3);
    assert_eq!(most.load(Ordering::SeqCst), 1, "one sync at a time");
    assert_eq!(p.retry_set(), BTreeSet::from(["box4".to_string()]));
}

/// The retry set merges: a step list that reaches only some nodes leaves
/// the others waiting (a concurrent earlier apply may have added them after
/// this apply took its snapshot).
#[tokio::test]
async fn remembering_failures_keeps_nodes_this_apply_did_not_reach() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    let failed = |host: &str| {
        StepReport::new("policy_sync", Some(host), Outcome::Unreachable).because("unreachable", "x")
    };

    p.remember_failures(&[failed("vega")]);
    p.remember_failures(&[StepReport::new("policy_sync", Some("box4"), Outcome::Ok)]);
    assert_eq!(p.retry_set(), BTreeSet::from(["vega".to_string()]));

    p.remember_failures(&[
        StepReport::new("policy_sync", Some("vega"), Outcome::Ok),
        failed("box4"),
        StepReport::new("policy_sync", Some("ghost"), Outcome::Failed).because("unknown_node", "x"),
    ]);
    assert_eq!(p.retry_set(), BTreeSet::from(["box4".to_string()]));
}

/// A node whose policy does not load reports an empty digest and serves
/// only `meta.hello` and `policy.sync`: the reconcile repairs it.
#[tokio::test]
async fn reconcile_repairs_a_node_whose_policy_does_not_load() {
    let repo = Repo::new();
    let h = FakeHelper::new();
    let digest = file_digest(BOX4_POLICY.as_bytes());
    let fixer = h.clone();
    let d = digest.clone();
    h.on::<PolicySync, _>(move |NoParams {}| {
        fixer.with_broken_policy("box4-host", false);
        Ok(PolicySyncResult { digest: d.clone() })
    });
    let mut good = hlctrl_core::priv_client::testing::policy(&[], Default::default());
    good.digest = digest;
    h.with_policy(good);
    h.with_broken_policy("box4-host", true);
    let p = propagator(&repo, &h, None);

    let steps = p.reconcile().await.actions;
    assert_eq!(
        step(&steps, "policy_sync", Some("box4")).outcome,
        Outcome::Ok
    );
    assert!(h.calls_of(Method::MetaPolicyGet).is_empty(), "never needed");
}

#[tokio::test]
async fn a_refused_sync_is_reported_with_its_error_code() {
    let repo = Repo::new();
    let h = FakeHelper::new();
    h.on::<PolicySync, _>(|NoParams {}| {
        Err(HelperError::new(ErrorKind::ValidationFailed, "bad policy").with("reason", "policy"))
    });
    let p = propagator(&repo, &h, None);
    let steps = p.reconcile().await.actions;
    let box4 = step(&steps, "policy_sync", Some("box4"));
    assert_eq!(box4.outcome, Outcome::Failed);
    assert_eq!(box4.error.as_deref(), Some("validation_failed"));
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_apply_is_audited_under_the_system_principal() {
    let repo = Repo::new();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).await.unwrap());
    let log = AuditLog::new(store);
    let h = helper_syncing_to("sha256:other");
    let p = propagator(&repo, &h, Some(log.clone()));

    repo.write("server.yaml", "default:\n  require_reason: true\n");
    repo.commit("server");
    p.apply("d-1").await;

    let rows = log
        .list(AuditQuery {
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .entries;
    assert!(
        rows.iter()
            .all(|r| r.record.principal_kind == PrincipalKind::System)
    );
    let ops: Vec<(&str, &str)> = rows
        .iter()
        .map(|r| (r.record.tool.as_str(), r.record.op.as_deref().unwrap()))
        .collect();
    assert!(ops.contains(&(CONFIG_APPLY_TOOL, "pull")), "{ops:?}");
    assert!(
        ops.contains(&(CONFIG_APPLY_TOOL, "server_config")),
        "{ops:?}"
    );
    // No node directory changed: no node row.
    assert!(rows.iter().all(|r| r.record.tool == CONFIG_APPLY_TOOL));
}

/// The startup reconcile audits a node that fails.
#[tokio::test]
async fn the_startup_reconcile_audits_a_failed_node() {
    let repo = Repo::new();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).await.unwrap());
    let log = AuditLog::new(store);
    let h = helper_syncing_to("sha256:other");
    let p = propagator(&repo, &h, Some(log.clone()));
    p.reconcile().await;

    let rows = log
        .list(AuditQuery {
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .entries;
    let box4 = rows
        .iter()
        .find(|r| {
            r.record.tool == CONFIG_RECONCILE_TOOL
                && r.record.target.as_ref().unwrap()["node"] == "box4"
        })
        .expect("an box4 reconcile row");
    assert_eq!(box4.record.decision, crate::audit::AuditDecision::Deny);
    assert!(
        box4.record
            .reason
            .as_deref()
            .unwrap()
            .contains("sha256:other")
    );
}

// ---------------------------------------------------------------------------
// webhook: 200 first, then the apply
// ---------------------------------------------------------------------------

/// The webhook's repository, with its secret.
fn hook() -> crate::webhook::RepoHook {
    crate::webhook::RepoHook {
        full_name: "example-org/homelab-state".into(),
        branch: "master".into(),
        secret: b"state-s3cret".to_vec(),
    }
}

/// A signed push delivery of `repo`'s `master`.
fn delivery(secret: &[u8], repo: &str, id: &str) -> (axum::http::HeaderMap, axum::body::Bytes) {
    use hmac::{Hmac, KeyInit, Mac};
    let body = format!(r#"{{"ref":"refs/heads/master","repository":{{"full_name":"{repo}"}}}}"#)
        .into_bytes();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
    mac.update(&body);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "x-gitea-signature",
        hex::encode(mac.finalize().into_bytes()).parse().unwrap(),
    );
    headers.insert("x-gitea-event", "push".parse().unwrap());
    headers.insert("x-gitea-delivery", id.parse().unwrap());
    (headers, body.into())
}

#[tokio::test]
async fn the_webhook_answers_200_and_applies_in_the_background() {
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    let state = crate::webhook::WebhookState::new(Some(hook()), p.clone());
    repo.write("server.yaml", "default:\n  require_reason: true\n");
    repo.commit("server");

    // Hold the write guard: the apply cannot pull, yet the handler answers.
    let guard = p.state_guard.clone();
    let held = guard.write().await;

    let (headers, body) = delivery(b"state-s3cret", "example-org/homelab-state", "d-42");
    let resp = crate::webhook::handle(State(state.clone()), headers, body)
        .await
        .into_response();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(p.last_apply().get().is_none(), "not applied yet");

    drop(held);
    let task = state
        .spawned
        .lock()
        .unwrap()
        .pop()
        .expect("an apply was spawned");
    let report = task.await.unwrap();
    assert_eq!(report.delivery, "d-42");
    assert_eq!(
        step(&report.actions, "server_config", None).outcome,
        Outcome::Ok
    );
    assert!(p.policy.current().for_op("file.read", None).require_reason);
}

/// A delivery signed with another secret, or for another repository, spawns
/// nothing; a tool-only push is pulled and not applied.
#[tokio::test]
async fn the_webhook_refuses_other_deliveries_and_only_pulls_a_tool_push() {
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    let state = crate::webhook::WebhookState::new(Some(hook()), p.clone());
    repo.write("changes/second.md", "entry two\n");
    repo.commit("changelog");

    let send = |secret: &'static [u8], name: &'static str, id: &'static str| {
        let state = state.clone();
        async move {
            let (headers, body) = delivery(secret, name, id);
            crate::webhook::handle(State(state), headers, body)
                .await
                .into_response()
                .status()
        }
    };

    assert_eq!(
        send(b"config-s3cret", "example-org/homelab-state", "w-1").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(b"state-s3cret", "example-org/homelab-ctrl-config", "w-2").await,
        StatusCode::FORBIDDEN
    );
    assert!(state.spawned.lock().unwrap().is_empty());

    assert_eq!(
        send(b"state-s3cret", "example-org/homelab-state", "w-3").await,
        StatusCode::OK
    );
    let task = state.spawned.lock().unwrap().pop().expect("a pull");
    let report = task.await.unwrap();
    assert_eq!(report.delivery, "w-3");
    assert_eq!(p.last_state_pull().get(), Some(report));
    assert!(repo.clone.join("changes/second.md").is_file());
    assert!(p.last_apply().get().is_none(), "no apply ran");
    assert!(h.calls().is_empty());
}

/// Without a secret the webhook answers 503 and spawns nothing.
#[tokio::test]
async fn the_webhook_without_a_secret_is_unavailable() {
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    let state = crate::webhook::WebhookState::new(None, p);
    let (headers, body) = delivery(b"state-s3cret", "example-org/homelab-state", "n-1");
    let status = crate::webhook::handle(State(state.clone()), headers, body)
        .await
        .into_response()
        .status();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(state.spawned.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Only the YAML names are read
// ---------------------------------------------------------------------------

/// A node directory holding only a `policy.toml` has no policy: the
/// reconcile reads `policy.yaml` alone, so the step fails with
/// `no_policy_file` and the helper is never asked to sync.
#[tokio::test]
async fn a_policy_toml_is_never_read_as_the_node_policy() {
    let repo = Repo::new();
    std::fs::remove_file(repo.origin.join("nodes/box4/policy.yaml")).unwrap();
    repo.write("nodes/box4/policy.toml", "version = 1\n");
    repo.commit("a toml file");
    git(&repo.clone, &["pull", "-q", "--ff-only"]);
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);

    let report = p.reconcile().await;

    let s = step(&report.actions, "policy_sync", Some("box4"));
    assert_eq!(s.outcome, Outcome::Failed, "{s:?}");
    assert_eq!(s.error.as_deref(), Some("no_policy_file"), "{s:?}");
    assert!(hosts_synced(&h).is_empty());
}

/// A `server.toml` in the clone is never read: with no `server.yaml`
/// the policy stays at its defaults.
#[tokio::test]
async fn a_server_toml_is_never_read_as_the_server_config() {
    let repo = Repo::new();
    std::fs::remove_file(repo.origin.join("server.yaml")).unwrap();
    repo.write("server.toml", "[default]\nrequire_reason = true\n");
    repo.commit("a toml file");
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);

    repo.write("notes/x.md", "x\n");
    repo.commit("changelog");
    let _ = p.apply("d-1").await;

    assert!(!p.policy.current().for_op("file.read", None).require_reason);
}

// ---------------------------------------------------------------------------
// update_helpers: the startup helper update
// ---------------------------------------------------------------------------

mod helper_update {
    use super::*;
    use hlctrl_priv::proto::ops::{
        HelperUpdate, HelperUpdateResult, HelperUpdateStatus, HelperUpdateStatusResult, Platform,
        UpdateAction, UpdateState,
    };
    use std::time::Duration;

    fn quick() -> UpdateOpts {
        UpdateOpts {
            poll_interval: Duration::from_millis(10),
            timeout: Duration::from_secs(5),
        }
    }

    fn updating(repo: &Repo, h: &FakeHelper) -> Propagator {
        propagator(repo, h, None)
            .with_helper_update(HelperVersion::parse("0.2.0").unwrap(), quick())
    }

    fn installed(platform: Platform, action: UpdateAction) -> HelperUpdateResult {
        HelperUpdateResult {
            platform,
            action,
            from: "0.1.0".into(),
            to: "0.2.0".into(),
        }
    }

    fn update_hosts(h: &FakeHelper) -> Vec<String> {
        let mut hosts: Vec<String> = h
            .calls_of(Method::HelperUpdate)
            .into_iter()
            .map(|c| c.host)
            .collect();
        hosts.sort();
        hosts
    }

    #[tokio::test]
    async fn a_helper_behind_is_updated_and_the_report_joins_the_startup_one() {
        let repo = Repo::new();
        let h = helper_syncing_to(&file_digest(BOX4_POLICY.as_bytes()));
        h.with_helper_version("0.1.0");
        let (calls, flip) = (Arc::new(std::sync::atomic::AtomicUsize::new(0)), h.clone());
        h.on::<HelperUpdate, _>(move |_| {
            // Both nodes share this fake: the installed binary reports the
            // target only once both have been asked, so neither node's plan
            // check sees it early.
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            for _ in 0..400 {
                if calls.load(std::sync::atomic::Ordering::SeqCst) >= 2 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            flip.with_helper_version("0.2.0");
            Ok(installed(Platform::Debian, UpdateAction::Installed))
        });
        let p = updating(&repo, &h);

        let startup = p.reconcile().await;
        let report = p.update_helpers().await;

        let steps: Vec<_> = report
            .actions
            .iter()
            .map(|s| (s.action, s.target.clone().unwrap(), s.outcome))
            .collect();
        assert_eq!(
            steps,
            [
                ("helper_update", "box4".to_string(), Outcome::Ok),
                ("helper_update", "vega".to_string(), Outcome::Ok),
                // Each updated node is reconciled again: box4 is in sync,
                // vega still has no policy file.
                ("policy_sync", "box4".to_string(), Outcome::Skipped),
                ("policy_sync", "vega".to_string(), Outcome::Failed),
            ],
            "the helper-less node is not contacted"
        );
        assert_eq!(update_hosts(&h), ["box4-host", "vega-host"]);
        assert!(!p.retry_set().contains("box4"));

        // The startup report: the reconcile's policy_sync steps replaced by
        // the ones after the update, one per node.
        let last = p.last_apply().get().unwrap();
        assert_eq!(last.delivery, STARTUP_DELIVERY);
        assert_eq!(
            last.actions.len(),
            startup.actions.len() + report.actions.len() - 2
        );
        for host in ["box4", "vega"] {
            let syncs = last
                .actions
                .iter()
                .filter(|s| s.action == "policy_sync" && s.target.as_deref() == Some(host))
                .count();
            assert_eq!(syncs, 1, "{host}: {:#?}", last.actions);
        }
    }

    /// The digests of a helper released before this build: `policy.sync`'s
    /// result and a role-carrying op's params differ, as an older release's do, while
    /// `meta.hello`, `helper.update` and `helper.update_status` match.
    fn old_digests() -> std::collections::BTreeMap<String, hlctrl_priv::proto::digest::OpDigest> {
        let mut d = hlctrl_priv::proto::digest::op_digests().clone();
        d.get_mut(Method::PolicySync.as_str()).unwrap().result = "0".repeat(64);
        d.get_mut(Method::ComposeRun.as_str()).unwrap().params = "0".repeat(64);
        d
    }

    /// An old helper (old digests) whose policy differs from the repo's: the
    /// startup reconcile's `policy.sync` is refused before it is sent, the
    /// update still runs, and the sync follows on the updated helper in the
    /// same startup.
    #[tokio::test]
    async fn an_old_helper_refused_the_sync_is_updated_then_synced() {
        let repo = Repo::new();
        let want = file_digest(BOX4_POLICY.as_bytes());
        let h = helper_syncing_to(&want);
        h.with_policy(policy_with_digest("sha256:stale"));
        h.with_helper_version("0.1.0");
        h.with_op_digests(old_digests());
        let flip = h.clone();
        h.on::<HelperUpdate, _>(move |_| {
            // The new binary: the target version and this build's digests.
            flip.with_helper_version("0.2.0");
            flip.with_op_digests(hlctrl_priv::proto::digest::op_digests().clone());
            Ok(installed(Platform::Debian, UpdateAction::Installed))
        });
        let p = updating(&repo, &h);

        let startup = p.reconcile().await;
        let refused = step(&startup.actions, "policy_sync", Some("box4"));
        assert_eq!(refused.outcome, Outcome::Failed, "{refused:?}");
        assert_eq!(refused.error.as_deref(), Some("helper_schema_mismatch"));
        assert!(h.calls_of(Method::PolicySync).is_empty(), "refused unsent");
        assert!(p.retry_set().contains("box4"));

        let report = p.update_helpers().await;
        let update = step(&report.actions, "helper_update", Some("box4"));
        assert_eq!(update.outcome, Outcome::Ok, "{update:?}");
        let sync = step(&report.actions, "policy_sync", Some("box4"));
        assert_eq!(sync.outcome, Outcome::Ok, "{sync:?}");
        assert_eq!(sync.digest.as_deref(), Some(want.as_str()));
        assert_eq!(hosts_synced(&h), ["box4-host"]);
        // The sync came after the update.
        let order: Vec<Method> = h
            .calls()
            .into_iter()
            .filter(|c| c.host == "box4-host")
            .map(|c| c.method)
            .filter(|m| matches!(m, Method::HelperUpdate | Method::PolicySync))
            .collect();
        assert_eq!(order, [Method::HelperUpdate, Method::PolicySync]);
        assert!(!p.retry_set().contains("box4"), "{:?}", p.retry_set());

        let last = p.last_apply().get().unwrap();
        let box4 = step(&last.actions, "policy_sync", Some("box4"));
        assert_eq!(box4.outcome, Outcome::Ok, "the refused step is replaced");
    }

    #[tokio::test]
    async fn a_helper_at_or_past_the_version_is_left_alone() {
        for version in ["0.2.0", "0.3.0"] {
            let repo = Repo::new();
            let h = FakeHelper::new();
            h.with_helper_version(version);
            h.on::<HelperUpdate, _>(|_| panic!("a current helper must not be updated"));
            let report = updating(&repo, &h).update_helpers().await;
            assert!(
                report
                    .actions
                    .iter()
                    .all(|s| s.outcome == Outcome::Skipped && s.error.is_none()),
                "{version}: {:#?}",
                report.actions
            );
            assert_eq!(report.outcome, Outcome::Ok);
            assert!(h.calls_of(Method::HelperUpdate).is_empty());
        }
    }

    #[tokio::test]
    async fn a_helper_with_a_dev_version_is_skipped_with_a_detail() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0-dev.3");
        let p = updating(&repo, &h);
        let report = p.update_helpers().await;
        let s = step(&report.actions, "helper_update", Some("box4"));
        assert_eq!(s.outcome, Outcome::Skipped);
        assert_eq!(s.error.as_deref(), Some("unparseable_version"));
        assert!(s.detail.as_deref().unwrap().contains("0.1.0-dev.3"));
        assert!(h.calls_of(Method::HelperUpdate).is_empty());
        assert!(p.retry_set().is_empty());
    }

    /// A node whose policy has no `update` section has not opted in: skipped
    /// without an error, so the startup report stays `ok` and no audit row
    /// is written each start.
    #[tokio::test]
    async fn a_node_that_did_not_opt_in_is_skipped_and_not_retried() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        h.on::<HelperUpdate, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Unavailable, "no update section")
                    .with("feature", "update")
                    .with("reason", "not_configured"),
            )
        });
        let p = updating(&repo, &h);
        let report = p.update_helpers().await;
        let s = step(&report.actions, "helper_update", Some("box4"));
        assert_eq!(s.outcome, Outcome::Skipped);
        assert!(s.error.is_none(), "{s:?}");
        assert!(s.detail.as_deref().unwrap().contains("no update section"));
        assert_eq!(report.outcome, Outcome::Ok);
        assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
    }

    /// A helper that does not serve `helper.update` (an older helper) cannot
    /// update itself: skipped without an error, not retried.
    #[tokio::test]
    async fn a_helper_that_predates_helper_update_is_skipped_and_not_retried() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        h.on::<HelperUpdate, _>(|_| Err(HelperError::unsupported_operation("helper.update")));
        let p = updating(&repo, &h);
        let report = p.update_helpers().await;
        let s = step(&report.actions, "helper_update", Some("box4"));
        assert_eq!(s.outcome, Outcome::Skipped);
        assert!(s.error.is_none(), "{s:?}");
        assert!(
            s.detail
                .as_deref()
                .unwrap()
                .contains("predates helper.update")
        );
        assert_eq!(report.outcome, Outcome::Ok);
        assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
    }

    /// An opted-in node whose update cannot run (no upgrade unit, an
    /// unsupported host) is a real fault: failed.
    #[tokio::test]
    async fn a_node_that_opted_in_but_cannot_update_is_failed() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        h.on::<HelperUpdate, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Unavailable, "no nixos-upgrade.service")
                    .with("feature", "nixos_upgrade_unit"),
            )
        });
        let p = updating(&repo, &h);
        let report = p.update_helpers().await;
        let s = step(&report.actions, "helper_update", Some("box4"));
        assert_eq!(s.outcome, Outcome::Failed);
        assert_eq!(s.error.as_deref(), Some("unavailable"));
        assert_eq!(report.outcome, Outcome::Failed);
    }

    #[tokio::test]
    async fn an_install_that_does_not_answer_as_the_target_is_failed_unverified() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        // Installed, but the helper still reports the old version.
        h.on::<HelperUpdate, _>(|_| Ok(installed(Platform::Debian, UpdateAction::Installed)));
        let p = updating(&repo, &h);
        let report = p.update_helpers().await;
        let s = step(&report.actions, "helper_update", Some("box4"));
        assert_eq!(s.outcome, Outcome::Failed);
        assert_eq!(s.error.as_deref(), Some("unverified"));
        assert!(
            s.detail.as_deref().unwrap().contains("reports 0.1.0"),
            "{s:?}"
        );
    }

    #[tokio::test]
    async fn a_refused_release_and_a_failed_download_are_not_retried() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        h.on::<HelperUpdate, _>(|_| {
            Err(HelperError::new(ErrorKind::ValidationFailed, "downgrade")
                .with("reason", "downgrade"))
        });
        let p = updating(&repo, &h);
        let report = p.update_helpers().await;
        let s = step(&report.actions, "helper_update", Some("box4"));
        assert_eq!(s.error.as_deref(), Some("validation_failed"));
        h.on::<HelperUpdate, _>(|_| {
            Err(HelperError::new(ErrorKind::CommandFailed, "404").with("reason", "download"))
        });
        let report = p.update_helpers().await;
        let s = step(&report.actions, "helper_update", Some("box4"));
        assert_eq!(s.error.as_deref(), Some("command_failed"));
        assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
    }

    #[tokio::test]
    async fn an_unreachable_node_is_not_retried_and_does_not_hold_up_the_others() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        let flip = h.clone();
        h.on::<HelperUpdate, _>(move |_| {
            // The installed binary reports the target on the next hello.
            flip.with_helper_version("0.2.0");
            Ok(installed(Platform::Debian, UpdateAction::Installed))
        });
        let p = unreachable_propagator(
            &repo,
            &h,
            "box4-host",
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        )
        .with_helper_update(HelperVersion::parse("0.2.0").unwrap(), quick());
        let report = p.update_helpers().await;
        assert_eq!(
            step(&report.actions, "helper_update", Some("box4")).outcome,
            Outcome::Unreachable
        );
        assert_eq!(
            step(&report.actions, "helper_update", Some("vega")).outcome,
            Outcome::Ok
        );
        assert!(p.retry_set().is_empty(), "{:?}", p.retry_set());
    }

    #[tokio::test]
    async fn a_started_nixos_upgrade_is_polled_to_the_version() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_platform(Platform::Nixos);
        h.with_helper_version("0.1.0");
        h.on::<HelperUpdate, _>(|_| Ok(installed(Platform::Nixos, UpdateAction::Started)));
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (n, flip) = (polls.clone(), h.clone());
        h.on::<HelperUpdateStatus, _>(move |_| {
            let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if i >= 2 {
                flip.with_helper_version("0.2.0");
            }
            Ok(HelperUpdateStatusResult {
                platform: Platform::Nixos,
                // The unit finishes one poll after the helper switched.
                state: if i >= 3 {
                    UpdateState::Idle
                } else {
                    UpdateState::Running
                },
                installed_version: "0.1.0".into(),
                detail: None,
            })
        });
        let p = updating(&repo, &h);
        let report = p.update_helpers().await;
        // The update steps; the reconcile after them is tested on its own.
        assert!(
            report
                .actions
                .iter()
                .filter(|s| s.action == "helper_update")
                .all(|s| s.outcome == Outcome::Ok),
            "{:#?}",
            report.actions
        );
        assert_eq!(
            step(&report.actions, "helper_update", Some("box4")).outcome,
            Outcome::Ok
        );
        assert!(polls.load(std::sync::atomic::Ordering::SeqCst) >= 3);
    }

    #[tokio::test]
    async fn an_upgrade_that_runs_out_of_time_is_a_timeout_and_not_retried() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        h.on::<HelperUpdate, _>(|_| Ok(installed(Platform::Nixos, UpdateAction::Started)));
        h.on::<HelperUpdateStatus, _>(|_| {
            Ok(HelperUpdateStatusResult {
                platform: Platform::Nixos,
                state: UpdateState::Running,
                installed_version: "0.1.0".into(),
                detail: None,
            })
        });
        let p = propagator(&repo, &h, None).with_helper_update(
            HelperVersion::parse("0.2.0").unwrap(),
            UpdateOpts {
                poll_interval: Duration::from_millis(10),
                timeout: Duration::from_millis(100),
            },
        );
        let report = p.update_helpers().await;
        let s = step(&report.actions, "helper_update", Some("box4"));
        assert_eq!(s.outcome, Outcome::Failed);
        assert_eq!(s.error.as_deref(), Some("timeout"));
        assert!(p.retry_set().is_empty());
    }

    #[tokio::test]
    async fn the_updates_are_audited_under_the_helper_update_tool() {
        let repo = Repo::new();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        h.on::<HelperUpdate, _>(|_| Ok(installed(Platform::Debian, UpdateAction::Installed)));
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).await.unwrap());
        let audit = AuditLog::new(store);
        let p = propagator(&repo, &h, Some(audit.clone()))
            .with_helper_update(HelperVersion::parse("0.2.0").unwrap(), quick());
        let _ = p.update_helpers().await;
        let rows = audit
            .list(AuditQuery {
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .entries;
        assert_eq!(rows.len(), 2, "{rows:#?}");
        assert!(rows.iter().all(|r| {
            r.record.tool == HELPER_UPDATE_TOOL
                && r.record.principal_kind == PrincipalKind::System
                && r.record.target.as_ref().unwrap()["type"] == "helper"
        }));
    }
}
