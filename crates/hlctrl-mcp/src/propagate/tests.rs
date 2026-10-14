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

/// A helper answering `policy.sync` with `digest` on every host.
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
        SharedPolicy::load(&repo.clone.join(SERVER_CONFIG_PATH)).unwrap(),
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

#[tokio::test]
async fn a_missing_server_config_fails_the_step() {
    let repo = Repo::new();
    let h = helper_syncing_to("sha256:x");
    let p = propagator(&repo, &h, None);

    repo.write("changes/x.md", "x\n");
    std::fs::remove_file(repo.origin.join(SERVER_CONFIG_PATH)).unwrap();
    repo.commit("drop server.toml");
    let report = p.apply("d-1").await;
    let s = step(&report.actions, "server_config", None);
    assert_eq!(s.outcome, Outcome::Failed);
    assert_eq!(s.error.as_deref(), Some("io"));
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
    assert!(s.error.is_some());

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
    assert!(diff.error.is_some());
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
    let p = Propagator::new(
        Arc::new(Config::with_state_root(&repo.clone)),
        Arc::new(Unreachable {
            inner: h.clone(),
            down: "charlie-host",
        }),
        SharedPolicy::load(&repo.clone.join(SERVER_CONFIG_PATH)).unwrap(),
        Arc::new(tokio::sync::RwLock::new(())),
        GitRepo::new(&repo.clone),
        None,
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
}

/// A runner whose `down` host cannot be reached; every other host is
/// `inner`'s.
struct Unreachable {
    inner: FakeHelper,
    down: &'static str,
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
        if host == self.down {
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
    let steps = p.reconcile().await;
    let charlie = step(&steps, "policy_sync", Some("charlie"));
    assert_eq!(charlie.outcome, Outcome::Ok, "{charlie:?}");
    assert_eq!(hosts_synced(&h), ["charlie-host"]);

    // charlie now reports the repo's digest (the sync loaded it): nothing to
    // do.
    let steps = p.reconcile().await;
    let charlie = step(&steps, "policy_sync", Some("charlie"));
    assert_eq!(charlie.outcome, Outcome::Skipped);
    assert_eq!(charlie.error, None, "in sync");
    assert_eq!(hosts_synced(&h).len(), 1, "no second sync");
    // vega has no file: a failure; fw has no helper and is not even listed.
    let vega = step(&steps, "policy_sync", Some("vega"));
    assert_eq!(vega.outcome, Outcome::Failed);
    assert_eq!(vega.error.as_deref(), Some("no_policy_file"));
    assert!(steps.iter().all(|s| s.target.as_deref() != Some("fw")));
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

    let steps = p.reconcile().await;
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
    let steps = p.reconcile().await;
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
