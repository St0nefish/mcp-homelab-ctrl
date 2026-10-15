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
        (&["config/server.toml", "inventory/nodes.yaml"], vec![]),
        (&["config/server.toml.bak", "config/other.toml"], vec![]),
        (&["config/nodes/charlie/policy.toml"], vec![sync("charlie")]),
        (&["config/nodes/charlie/extra/file"], vec![sync("charlie")]),
        // A file directly under `nodes/` names no host directory.
        (&["config/nodes/charlie", "config/nodes//x"], vec![]),
        (&["config/nodesx/charlie/policy.toml"], vec![]),
        (
            &[
                "config/nodes/vega/policy.toml",
                "changes/c.md",
                "config/nodes/charlie/policy.toml",
                "config/server.toml",
                "config/nodes/charlie/other.toml",
                "inventory/nodes.yaml",
            ],
            vec![sync("charlie"), sync("vega")],
        ),
        // A host name keeps every byte: no trimming.
        (&["config/nodes/ charlie /policy.toml"], vec![sync(" charlie ")]),
    ];
    for (paths, want) in cases {
        assert_eq!(&route(paths), want, "{paths:?}");
    }
}

// ---------------------------------------------------------------------------
// A state repo: an origin and the server's clone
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

const CHARLIE_POLICY: &str = "version = 1\n# charlie\n";
const SERVER_TOML: &str = "[default]\nrequire_reason = false\n";
const INVENTORY: &str = "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n  \
                         vega:\n    ssh_host: vega-host\n    ssh_user: admin\n  \
                         fw:\n    ssh_host: fw-host\n    ssh_user: admin\n    helper: false\n";

struct Repo {
    _tmp: tempfile::TempDir,
    origin: std::path::PathBuf,
    clone: std::path::PathBuf,
}

impl Repo {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "-q", "-b", "master"]);
        // The clone pulls into a checked-out branch of a non-bare origin.
        git(&origin, &["config", "receive.denyCurrentBranch", "ignore"]);
        let r = Self {
            clone: tmp.path().join("clone"),
            origin,
            _tmp: tmp,
        };
        r.write("inventory/nodes.yaml", INVENTORY);
        r.write("config/server.toml", SERVER_TOML);
        r.write("config/nodes/charlie/policy.toml", CHARLIE_POLICY);
        r.write("changes/first.md", "entry\n");
        r.commit("base");
        git(
            r._tmp.path(),
            &["clone", "-q", r.origin.to_str().unwrap(), "clone"],
        );
        r
    }

    fn write(&self, rel: &str, text: &str) {
        let p = self.origin.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn commit(&self, message: &str) {
        git(&self.origin, &["add", "-A"]);
        git(&self.origin, &["commit", "-q", "-m", message]);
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
        Arc::new(Config::with_state_root(&repo.clone)),
        Arc::new(h.clone()),
        SharedPolicy::load(&repo.clone.join(SERVER_CONFIG_PATH), None).unwrap(),
        Arc::new(tokio::sync::RwLock::new(())),
        GitRepo::new(&repo.clone),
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
async fn a_changelog_only_push_pulls_and_does_nothing_else() {
    let repo = Repo::new();
    let h = helper_syncing_to(&file_digest(CHARLIE_POLICY.as_bytes()));
    let p = propagator(&repo, &h, None);

    repo.write("changes/second.md", "entry two\n");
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
    assert!(repo.clone.join("changes/second.md").exists(), "pulled");
    assert!(hosts_synced(&h).is_empty(), "no node was synced");
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert_eq!(p.last_apply().get(), Some(report));
}

#[tokio::test]
async fn a_server_config_push_swaps_the_policy_and_an_invalid_one_keeps_it() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    let policy = p.policy.clone();
    assert!(!policy.current().for_op("file.read", None).require_reason);

    repo.write(
        "config/server.toml",
        "[ops.\"file.read\"]\nrequire_reason = true\n",
    );
    repo.commit("require a reason to read");
    let report = p.apply("d-1").await;
    assert_eq!(
        step(&report.actions, "server_config", None).outcome,
        Outcome::Ok
    );
    assert!(policy.current().for_op("file.read", None).require_reason);

    repo.write(
        "config/server.toml",
        "[ops.\"file.read\"\nrequire_reason = false\n",
    );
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
    repo.write("changes/x.md", "x\n");
    repo.commit("changelog only");
    let report = p.apply("d-3").await;
    let s = step(&report.actions, "server_config", None);
    assert_eq!(s.outcome, Outcome::Failed);
    assert_eq!(s.error.as_deref(), Some("parse"));
    assert_eq!(p.last_apply().get().unwrap().outcome, Outcome::Failed);

    // Fixed: reloaded once, then the unchanged digest is not reloaded.
    repo.write(
        "config/server.toml",
        "[ops.\"file.read\"]\nrequire_reason = false\n",
    );
    repo.commit("fixed");
    let report = p.apply("d-4").await;
    assert_eq!(
        step(&report.actions, "server_config", None).outcome,
        Outcome::Ok
    );
    assert!(!policy.current().for_op("file.read", None).require_reason);
    repo.write("changes/y.md", "y\n");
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

    repo.write("config/server.toml", "[default]\nrequire_reason = true\n");
    repo.commit("strict");
    assert_eq!(p.apply("d-1").await.outcome, Outcome::Ok);
    assert!(p.policy.current().for_op("file.read", None).require_reason);

    std::fs::remove_file(repo.origin.join(SERVER_CONFIG_PATH)).unwrap();
    repo.commit("drop server.toml");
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
        repo.write("changes/x.md", delivery);
        repo.commit("changelog");
    }
}

/// A deployment that never had the file runs on the defaults, and a push
/// does not report the absence as a failure.
#[tokio::test]
async fn no_server_config_ever_is_the_defaults_not_a_failure() {
    let repo = Repo::new();
    std::fs::remove_file(repo.origin.join(SERVER_CONFIG_PATH)).unwrap();
    repo.commit("no server.toml");
    git(&repo.clone, &["pull", "-q", "--ff-only"]);
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    assert_eq!(p.policy.source(), crate::policy::PolicySource::Defaults);

    repo.write("changes/x.md", "x\n");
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
    let new_policy = "version = 1\n# charlie, changed\n";
    let h = helper_syncing_to(&file_digest(new_policy.as_bytes()));
    let p = propagator(&repo, &h, None);

    repo.write("config/nodes/charlie/policy.toml", new_policy);
    repo.commit("charlie policy");
    let report = p.apply("d-1").await;

    let s = step(&report.actions, "policy_sync", Some("charlie"));
    assert_eq!(s.outcome, Outcome::Ok, "{s:?}");
    assert_eq!(
        s.digest.as_deref(),
        Some(file_digest(new_policy.as_bytes()).as_str())
    );
    // The sync itself (on charlie-host, the inventory's ssh_host); no other
    // node is contacted.
    assert_eq!(hosts_synced(&h), ["charlie-host"]);
    assert!(h.sessions().iter().all(|s| s.host == "charlie-host"));
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert!(p.retry_set().is_empty());
}

/// A node whose sync failed is contacted by the next apply even when that
/// push does not touch it; once it succeeds it is not contacted again.
#[tokio::test]
async fn a_node_that_failed_is_retried_by_the_next_apply_only() {
    let repo = Repo::new();
    let digest = file_digest(CHARLIE_POLICY.as_bytes());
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

    repo.write("config/nodes/charlie/policy.toml", "version = 1\n# new\n");
    repo.commit("charlie");
    let report = p.apply("d-1").await;
    assert_eq!(report.outcome, Outcome::Failed);
    assert_eq!(hosts_synced(&h), ["charlie-host"]);

    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    repo.write("changes/x.md", "x\n");
    repo.commit("changelog");
    let report = p.apply("d-2").await;
    assert_eq!(
        step(&report.actions, "policy_sync", Some("charlie")).outcome,
        Outcome::Ok
    );
    assert_eq!(hosts_synced(&h).len(), 2, "retried once");

    repo.write("changes/y.md", "y\n");
    repo.commit("changelog again");
    p.apply("d-3").await;
    assert_eq!(hosts_synced(&h).len(), 2, "not contacted again");
}

#[tokio::test]
async fn an_unknown_or_helperless_node_is_reported_not_contacted() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);

    repo.write("config/nodes/ghost/policy.toml", "version = 1\n");
    repo.write("config/nodes/fw/policy.toml", "version = 1\n");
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
    repo.write("changes/x.md", "x\n");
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
    let vega_policy = "version = 1\n# vega\n";
    repo.write("config/nodes/vega/policy.toml", vega_policy);
    repo.commit("vega");
    git(&repo.clone, &["pull", "-q", "--ff-only"]);
    let h = FakeHelper::new();
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let p = unreachable_propagator(&repo, &h, "vega-host", down.clone());
    h.on::<PolicySync, _>(|NoParams {}| {
        Ok(PolicySyncResult {
            digest: "sha256:x".into(),
        })
    });

    // vega is down when its policy changes: it waits in the retry set.
    repo.write("config/nodes/vega/policy.toml", "version = 1\n# vega 2\n");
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
        "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n",
    );
    std::fs::remove_dir_all(repo.origin.join("config/nodes/vega")).unwrap();
    repo.commit("decommission vega");
    let report = p.apply("d-2").await;
    let vega = step(&report.actions, "policy_sync", Some("vega"));
    assert_eq!(vega.outcome, Outcome::Skipped);
    assert_eq!(vega.error.as_deref(), Some("node_removed"));
    assert_eq!(report.outcome, Outcome::Ok, "{report:#?}");
    assert!(p.retry_set().is_empty());

    repo.write("changes/x.md", "x\n");
    repo.commit("changelog");
    let report = p.apply("d-3").await;
    assert!(report.actions.iter().all(|s| s.action != "policy_sync"));
    assert_eq!(report.outcome, Outcome::Ok);
}

#[tokio::test]
async fn an_inventory_push_is_validated() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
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

/// A failed diff does not drop the work: every helper node is compared with
/// the clone and synced where it differs.
#[tokio::test]
async fn a_failed_diff_reconciles_every_node() {
    use std::os::unix::fs::PermissionsExt;

    let repo = Repo::new();
    let h = helper_syncing_to(&file_digest(CHARLIE_POLICY.as_bytes()));
    h.with_policy(policy_with_digest("sha256:stale"));
    let p = propagator(&repo, &h, None);

    // After the pull moves HEAD, delete the old root tree: the pull itself
    // succeeds, the diff against it cannot.
    let hook = repo.clone.join(".git/hooks/post-merge");
    std::fs::write(
        &hook,
        "#!/bin/sh\nt=$(git rev-parse 'HEAD~1^{tree}')\n\
         rm -f \"$(git rev-parse --git-dir)/objects/${t%${t#??}}/${t#??}\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A global `core.hooksPath` would hide the clone's own hooks.
    git(
        &repo.clone,
        &[
            "config",
            "core.hooksPath",
            hook.parent().unwrap().to_str().unwrap(),
        ],
    );

    repo.write("changes/x.md", "x\n");
    repo.commit("changelog only");
    let report = p.apply("d-1").await;

    assert_eq!(step(&report.actions, "pull", None).outcome, Outcome::Ok);
    let diff = step(&report.actions, "diff", None);
    assert_eq!(diff.outcome, Outcome::Failed);
    assert_eq!(diff.error.as_deref(), Some("git"));
    assert_eq!(
        step(&report.actions, "policy_sync", Some("charlie")).outcome,
        Outcome::Ok
    );
    assert_eq!(
        step(&report.actions, "policy_sync", Some("vega"))
            .error
            .as_deref(),
        Some("no_policy_file")
    );
    assert_eq!(hosts_synced(&h), ["charlie-host"]);
    assert_eq!(report.outcome, Outcome::Failed);
}

/// A pull that fails never reaches the nodes: the nodes to retry are kept
/// for the next apply.
#[tokio::test]
async fn the_retry_set_survives_a_failed_pull() {
    let repo = Repo::new();
    let digest = file_digest(CHARLIE_POLICY.as_bytes());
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

    repo.write("config/nodes/charlie/policy.toml", "version = 1\n# new\n");
    repo.commit("charlie");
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
    repo.write("changes/x.md", "x\n");
    repo.commit("changelog");
    let report = p.apply("d-3").await;
    assert_eq!(
        step(&report.actions, "policy_sync", Some("charlie")).outcome,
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
    let vega_policy = "version = 1\n# vega\n";
    let h = FakeHelper::new();
    let vega_digest = file_digest(vega_policy.as_bytes());
    h.on::<PolicySync, _>(move |NoParams {}| {
        Ok(PolicySyncResult {
            digest: vega_digest.clone(),
        })
    });
    // charlie cannot be reached: its runner answers with the transport error.
    let p = unreachable_propagator(
        &repo,
        &h,
        "charlie-host",
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
    );

    repo.write("config/nodes/charlie/policy.toml", "version = 1\n# new\n");
    repo.write("config/nodes/vega/policy.toml", vega_policy);
    repo.commit("both");
    let report = p.apply("d-1").await;

    assert_eq!(
        step(&report.actions, "policy_sync", Some("charlie")).outcome,
        Outcome::Unreachable
    );
    assert_eq!(
        step(&report.actions, "policy_sync", Some("vega")).outcome,
        Outcome::Ok
    );
    assert_eq!(report.outcome, Outcome::Failed);
    assert_eq!(p.retry_set(), BTreeSet::from(["charlie".to_string()]));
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
        Arc::new(Config::with_state_root(&repo.clone)),
        Arc::new(Unreachable {
            inner: h.clone(),
            down,
            is_down,
        }),
        SharedPolicy::load(&repo.clone.join(SERVER_CONFIG_PATH), None).unwrap(),
        Arc::new(tokio::sync::RwLock::new(())),
        GitRepo::new(&repo.clone),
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
    let h = helper_syncing_to(&file_digest(CHARLIE_POLICY.as_bytes()));
    let p = propagator(&repo, &h, None);

    // charlie reports another digest: synced.
    h.with_policy(policy_with_digest("sha256:stale"));
    let steps = p.reconcile().await.actions;
    let charlie = step(&steps, "policy_sync", Some("charlie"));
    assert_eq!(charlie.outcome, Outcome::Ok, "{charlie:?}");
    assert_eq!(hosts_synced(&h), ["charlie-host"]);

    // charlie now reports the repo's digest (the sync loaded it): nothing to
    // do.
    let steps = p.reconcile().await.actions;
    let charlie = step(&steps, "policy_sync", Some("charlie"));
    assert_eq!(charlie.outcome, Outcome::Skipped);
    assert_eq!(charlie.error, None, "in sync");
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
    let new_policy = "version = 1\n# charlie, changed while down\n";
    let new_digest = file_digest(new_policy.as_bytes());
    let h = helper_syncing_to(&new_digest);
    // charlie holds what the stale clone holds: a compare against the clone
    // without a pull would call it in sync.
    h.with_policy(policy_with_digest(&file_digest(CHARLIE_POLICY.as_bytes())));
    let p = propagator(&repo, &h, None);

    repo.write("config/nodes/charlie/policy.toml", new_policy);
    repo.write("config/server.toml", "[default]\nrequire_reason = true\n");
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
    let charlie = step(&report.actions, "policy_sync", Some("charlie"));
    assert_eq!(charlie.outcome, Outcome::Ok, "{charlie:?}");
    assert_eq!(charlie.digest.as_deref(), Some(new_digest.as_str()));
    assert!(report.actions.iter().all(|s| s.action != "diff"));
    assert_eq!(p.last_apply().get(), Some(report));
}

/// A node unreachable during the startup reconcile enters the retry set: the
/// next apply contacts it even though that push does not touch it.
#[tokio::test]
async fn a_node_unreachable_at_startup_is_retried_by_the_next_apply() {
    let repo = Repo::new();
    let digest = file_digest(CHARLIE_POLICY.as_bytes());
    let h = helper_syncing_to(&digest);
    h.with_policy(policy_with_digest("sha256:stale"));
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let p = unreachable_propagator(&repo, &h, "charlie-host", down.clone());

    let report = p.reconcile().await;
    assert_eq!(
        step(&report.actions, "policy_sync", Some("charlie")).outcome,
        Outcome::Unreachable
    );
    assert_eq!(p.retry_set(), BTreeSet::from(["charlie".to_string()]));
    assert!(hosts_synced(&h).is_empty());

    down.store(false, std::sync::atomic::Ordering::SeqCst);
    repo.write("changes/x.md", "x\n");
    repo.commit("changelog only");
    let report = p.apply("d-1").await;
    assert_eq!(
        step(&report.actions, "policy_sync", Some("charlie")).outcome,
        Outcome::Ok
    );
    assert_eq!(hosts_synced(&h), ["charlie-host"]);
    assert!(p.retry_set().is_empty());
}

/// A failed startup pull still reconciles, against the clone as it is.
#[tokio::test]
async fn reconcile_after_a_failed_pull_compares_the_clone_it_has() {
    let repo = Repo::new();
    let h = helper_syncing_to(&file_digest(CHARLIE_POLICY.as_bytes()));
    h.with_policy(policy_with_digest("sha256:stale"));
    let p = propagator(&repo, &h, None);
    std::fs::remove_dir_all(&repo.origin).unwrap();

    let report = p.reconcile().await;
    let pull = step(&report.actions, "pull", None);
    assert_eq!(pull.outcome, Outcome::Failed);
    assert_eq!(pull.error.as_deref(), Some("git"));
    assert_eq!(
        step(&report.actions, "policy_sync", Some("charlie")).outcome,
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
    repo.write("changes/x.md", "x\n");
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
    let mut tasks = NodeTasks::new();
    tasks.spawn("vega", async { panic!("a node task panics") });
    tasks.spawn("charlie", async {
        StepReport::new("policy_sync", Some("charlie"), Outcome::Ok)
    });
    let mut out = tasks.joined().await;
    out.sort_by(|a, b| a.target.cmp(&b.target));
    assert_eq!(out.len(), 2, "{out:#?}");
    assert_eq!(out[0].target.as_deref(), Some("charlie"));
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
    // charlie's sync always fails (retryably): every apply retries it.
    h.on::<PolicySync, _>(move |NoParams {}| {
        let now = f.fetch_add(1, Ordering::SeqCst) + 1;
        m.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(150));
        f.fetch_sub(1, Ordering::SeqCst);
        Err(HelperError::new(ErrorKind::ValidationFailed, "bad"))
    });
    let p = propagator(&repo, &h, None);

    repo.write("config/nodes/charlie/policy.toml", "version = 1\n# a\n");
    repo.commit("charlie");
    p.apply("d-0").await;
    assert_eq!(p.retry_set(), BTreeSet::from(["charlie".to_string()]));

    repo.write("changes/x.md", "x\n");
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
            step(&r.actions, "policy_sync", Some("charlie")).outcome,
            Outcome::Failed
        );
    }
    assert_eq!(hosts_synced(&h).len(), 3);
    assert_eq!(most.load(Ordering::SeqCst), 1, "one sync at a time");
    assert_eq!(p.retry_set(), BTreeSet::from(["charlie".to_string()]));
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
    p.remember_failures(&[StepReport::new("policy_sync", Some("charlie"), Outcome::Ok)]);
    assert_eq!(p.retry_set(), BTreeSet::from(["vega".to_string()]));

    p.remember_failures(&[
        StepReport::new("policy_sync", Some("vega"), Outcome::Ok),
        failed("charlie"),
        StepReport::new("policy_sync", Some("ghost"), Outcome::Failed).because("unknown_node", "x"),
    ]);
    assert_eq!(p.retry_set(), BTreeSet::from(["charlie".to_string()]));
}

/// A node whose policy does not load reports an empty digest and serves
/// only `meta.hello` and `policy.sync`: the reconcile repairs it.
#[tokio::test]
async fn reconcile_repairs_a_node_whose_policy_does_not_load() {
    let repo = Repo::new();
    let h = FakeHelper::new();
    let digest = file_digest(CHARLIE_POLICY.as_bytes());
    let fixer = h.clone();
    let d = digest.clone();
    h.on::<PolicySync, _>(move |NoParams {}| {
        fixer.with_broken_policy("charlie-host", false);
        Ok(PolicySyncResult { digest: d.clone() })
    });
    let mut good = hlctrl_core::priv_client::testing::policy(&[], Default::default());
    good.digest = digest;
    h.with_policy(good);
    h.with_broken_policy("charlie-host", true);
    let p = propagator(&repo, &h, None);

    let steps = p.reconcile().await.actions;
    assert_eq!(
        step(&steps, "policy_sync", Some("charlie")).outcome,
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
    let charlie = step(&steps, "policy_sync", Some("charlie"));
    assert_eq!(charlie.outcome, Outcome::Failed);
    assert_eq!(charlie.error.as_deref(), Some("validation_failed"));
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

    repo.write("config/server.toml", "[default]\nrequire_reason = true\n");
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
    assert!(ops.contains(&(STATE_APPLY_TOOL, "pull")), "{ops:?}");
    assert!(
        ops.contains(&(STATE_APPLY_TOOL, "server_config")),
        "{ops:?}"
    );
    // No node directory changed: no node row.
    assert!(rows.iter().all(|r| r.record.tool == STATE_APPLY_TOOL));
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
    let charlie = rows
        .iter()
        .find(|r| {
            r.record.tool == STATE_RECONCILE_TOOL
                && r.record.target.as_ref().unwrap()["node"] == "charlie"
        })
        .expect("an charlie reconcile row");
    assert_eq!(charlie.record.decision, crate::audit::AuditDecision::Deny);
    assert!(
        charlie
            .record
            .reason
            .as_deref()
            .unwrap()
            .contains("sha256:other")
    );
}

// ---------------------------------------------------------------------------
// webhook: 200 first, then the apply
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_webhook_answers_200_and_applies_in_the_background() {
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use hmac::{Hmac, Mac};

    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);
    let state = crate::webhook::WebhookState::new(
        Some(b"s3cret".to_vec()),
        "master".to_string(),
        p.clone(),
    );
    repo.write("config/server.toml", "[default]\nrequire_reason = true\n");
    repo.commit("server");

    // Hold the write guard: the apply cannot pull, yet the handler answers.
    let guard = p.state_guard.clone();
    let held = guard.write().await;

    let body = br#"{"ref":"refs/heads/master"}"#.to_vec();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"s3cret").unwrap();
    mac.update(&body);
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-gitea-signature",
        hex::encode(mac.finalize().into_bytes()).parse().unwrap(),
    );
    headers.insert("x-gitea-event", "push".parse().unwrap());
    headers.insert("x-gitea-delivery", "d-42".parse().unwrap());

    let resp = crate::webhook::handle(State(state.clone()), headers, body.into())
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
