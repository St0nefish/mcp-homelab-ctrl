//! What the state repo missed while it was unreachable, caught up by the
//! server's retry loop (`state_retry`): a queued changelog entry is pushed
//! when the remote answers, across a restart, and a pending baseline history
//! keeps the loop owing a reconcile until one finishes.

use hlctrl_core::changelog::outbox::Outbox;
use hlctrl_core::changelog::{ChangelogAddParams, changelog_add};

use super::*;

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

fn inventory() -> String {
    format!("nodes:\n{}", zfs_node_yaml("box4", "box4.local"))
}

/// A bare remote and the clone the server runs on, with the one-node
/// inventory the entries are validated against.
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
        let clone = tmp.path().join("tools");
        run_git(
            tmp.path(),
            &["clone", "-q", bare.to_str().unwrap(), "tools"],
        );
        run_git(&clone, &["config", "user.email", "tools@example.com"]);
        run_git(&clone, &["config", "user.name", "Tools"]);
        run_git(&clone, &["checkout", "-q", "-b", "master"]);
        write_inventory(&clone, &inventory());
        std::fs::write(clone.join("README.md"), "state").unwrap();
        run_git(&clone, &["add", "-A"]);
        run_git(&clone, &["commit", "-q", "-m", "init"]);
        run_git(&clone, &["push", "-q", "-u", "origin", "master"]);
        Self {
            _tmp: tmp,
            bare,
            clone,
        }
    }

    fn away(&self) -> std::path::PathBuf {
        let away = self.bare.with_extension("away");
        std::fs::rename(&self.bare, &away).unwrap();
        away
    }

    fn back(&self, away: &std::path::Path) {
        std::fs::rename(away, &self.bare).unwrap();
    }

    /// The text of every entry on the remote's `changes/`.
    fn landed(&self) -> Vec<String> {
        let out = std::process::Command::new("git")
            .args(["ls-tree", "--name-only", "master", "--", "changes/"])
            .current_dir(&self.bare)
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|p| {
                let shown = std::process::Command::new("git")
                    .args(["show", &format!("master:{p}")])
                    .current_dir(&self.bare)
                    .output()
                    .unwrap();
                String::from_utf8(shown.stdout).unwrap()
            })
            .collect()
    }
}

fn params(summary: &str) -> ChangelogAddParams {
    ChangelogAddParams {
        summary: summary.to_string(),
        nodes: vec!["box4".to_string()],
        tags: vec![],
        issues: vec![],
        body: None,
        date: None,
    }
}

#[tokio::test]
async fn a_round_pushes_a_queued_entry_once_the_remote_is_back() {
    let remote = Remote::new();
    let server = test_server(&remote.clone, Arc::new(MockSshRunner::new(vec![])));
    let inv = Inventory::load(&server.cfg.inventory_path()).unwrap();

    let away = remote.away();
    let queued = changelog_add(&server.cfg, &inv, &server.state_git(), params("queued"))
        .await
        .unwrap();
    assert!(queued.queued);

    // Still down: the round owes the entry and says so (the loop backs off).
    assert!(server.state_retry_round("test").await);
    assert_eq!(Outbox::for_clone(&remote.clone).unwrap().queued().len(), 1);

    remote.back(&away);
    assert!(!server.state_retry_round("test").await, "nothing is owed");
    assert!(Outbox::for_clone(&remote.clone).unwrap().is_empty());
    let landed = remote.landed();
    assert_eq!(landed.len(), 1);
    assert!(landed[0].contains("queued"), "{landed:?}");
}

/// A server that starts with entries an earlier run queued pushes them in
/// its startup tasks, before the baseline history reconcile.
#[tokio::test]
async fn the_startup_tasks_flush_what_an_earlier_run_queued() {
    let remote = Remote::new();
    let first_run = test_server(&remote.clone, Arc::new(MockSshRunner::new(vec![])));
    let inv = Inventory::load(&first_run.cfg.inventory_path()).unwrap();
    let away = remote.away();
    changelog_add(
        &first_run.cfg,
        &inv,
        &first_run.state_git(),
        params("from the last run"),
    )
    .await
    .unwrap();
    remote.back(&away);
    drop(first_run);

    let restarted = test_server(&remote.clone, Arc::new(MockSshRunner::new(vec![])));
    super::spawn_startup_tasks(restarted, async {})
        .await
        .unwrap();

    assert_eq!(remote.landed().len(), 1);
    assert!(Outbox::for_clone(&remote.clone).unwrap().is_empty());
}

/// A `pending` history keeps the loop owing a reconcile until one finishes:
/// here the inventory cannot be read, so the reconcile does not run and the
/// flag stays set.
#[tokio::test]
async fn a_pending_history_stays_owed_until_a_reconcile_finishes() {
    let dir = tempfile::tempdir().unwrap();
    write_inventory(dir.path(), &inventory());
    let server = test_server(dir.path(), Arc::new(MockSshRunner::new(vec![])));

    assert!(
        !server.state_retry_round("test").await,
        "nothing pending, nothing owed"
    );

    server.state_retry.history_pending();
    std::fs::remove_file(dir.path().join("inventory/nodes.yaml")).unwrap();
    assert!(
        server.state_retry_round("test").await,
        "the reconcile could not run"
    );
    assert!(
        server.state_retry_round("test").await,
        "and is still owed the next time"
    );
}
