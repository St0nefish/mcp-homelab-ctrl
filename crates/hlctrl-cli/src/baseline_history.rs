//! The CLI's side of the baseline history in git
//! (`hlctrl_core::baseline_history`): the best-effort copy after a baseline
//! change, and `hlctrl state sync-baselines`. Both write through the CLI's own
//! state clone, with the same functions the server uses; the CLI runs no
//! concurrent pull, so it holds a guard of its own.

use hlctrl_core::baseline_history::{
    Cause, History, HistoryNode, HistoryStore, NodeOutcome, ReconcileEnv, Reconciled, record,
};
use hlctrl_core::config::Config;
use hlctrl_core::display_escape::escape_line;
use hlctrl_core::git::GitRepo;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::ssh::SshRunner;
use hlctrl_priv::proto::types::ProjectName;
use serde_json::Value;

/// Copy `project`'s record on `node` (reached at `host`) to the history in
/// git after a change made by `tool` (an `hlctrl` command) with `reason`:
/// the `history` value of the command's result. Best effort, as for the
/// server: a failure is `pending`, never an error.
pub async fn history_of(
    cfg: &Config,
    runner: &dyn SshRunner,
    node: &str,
    host: &str,
    project: &ProjectName,
    tool: &str,
    reason: Option<&str>,
) -> Value {
    let git = GitRepo::new(&cfg.state_root);
    let guard = tokio::sync::RwLock::new(());
    record(
        &HistoryStore {
            git: &git,
            branch: &cfg.changelog_branch,
            guard: &guard,
        },
        &HistoryNode {
            runner,
            node,
            host,
            user: &cfg.deploy_user,
        },
        project,
        &Cause::Tool { tool, reason },
    )
    .await
    .to_value()
}

/// Remove `project`'s copy on `node` from the history in git after its record
/// was forgotten with the project, for a change made by `tool` (an `hlctrl`
/// command) with `reason`: the `history` value of the command's result
/// (`removed`, `unchanged` or `pending`). Best effort, as [`history_of`].
pub async fn removed_of(
    cfg: &Config,
    node: &str,
    project: &ProjectName,
    tool: &str,
    reason: Option<&str>,
) -> Value {
    let git = GitRepo::new(&cfg.state_root);
    let guard = tokio::sync::RwLock::new(());
    hlctrl_core::baseline_history::remove(
        &HistoryStore {
            git: &git,
            branch: &cfg.changelog_branch,
            guard: &guard,
        },
        node,
        project,
        &Cause::Tool { tool, reason },
    )
    .await
    .to_value()
}

/// A command's `history` value as a line of its table output.
pub fn history_line(h: &Value) -> String {
    let field = |k: &str| h.get(k).and_then(Value::as_str).unwrap_or("");
    match field("status") {
        "committed" => format!("history: committed to {}", field("path")),
        "unchanged" => "history: already in git".to_string(),
        "removed" => format!("history: removed {}", field("path")),
        "pending" => format!(
            "history: PENDING ({}): {}; `hlctrl state sync-baselines` commits it",
            field("kind"),
            field("reason")
        ),
        other => format!("history: {other}"),
    }
}

/// The `history` value of a removal ([`removed_of`]) as a line of a command's
/// table output, for the project `project` on `node`. A removal reads
/// differently from a change: `unchanged` means the state repo held no file
/// (not that it already holds the record), and a `pending` one is not
/// finished by `hlctrl state sync-baselines` (a reconcile keeps the file of a
/// project the node does not define) but by repeating the forget, which the
/// line words as applying once the project no longer exists on the node (for
/// a project that still exists the same command refuses without an item).
pub fn removal_history_line(h: &Value, project: &str, node: &str) -> String {
    let field = |k: &str| h.get(k).and_then(Value::as_str).unwrap_or("");
    match field("status") {
        "removed" => format!("history: removed {}", field("path")),
        "unchanged" => "history: no baseline file in the state repo".to_string(),
        "pending" => format!(
            "history: PENDING ({}): {}; once the project is gone from the node, `hlctrl \
             compose-baseline-remove {project} --node {node}` finishes the removal",
            field("kind"),
            field("reason")
        ),
        _ => history_line(h),
    }
}

/// `hlctrl state sync-baselines`: [`hlctrl_core::baseline_history::reconcile`]
/// for `nodes` (every enabled node with a helper when empty), written through
/// the CLI's state clone.
///
/// # Errors
///
/// [`hlctrl_core::HlError::UnknownNode`] for a node the inventory lacks.
pub async fn sync_baselines(
    cfg: &Config,
    inv: &Inventory,
    runner: &dyn SshRunner,
    nodes: &[String],
) -> hlctrl_core::Result<Reconciled> {
    let git = GitRepo::new(&cfg.state_root);
    let guard = tokio::sync::RwLock::new(());
    let env = ReconcileEnv {
        runner,
        inv,
        cfg,
        store: HistoryStore {
            git: &git,
            branch: &cfg.changelog_branch,
            guard: &guard,
        },
    };
    hlctrl_core::baseline_history::reconcile(&env, nodes, "hlctrl state sync-baselines").await
}

/// The report of [`sync_baselines`] for a terminal: one line per node, then
/// one per project that was not already in git. Node, project and reason text
/// came from a node or a remote, so it is escaped.
pub fn render_reconciled(r: &Reconciled) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for n in &r.nodes {
        let node = escape_line(&n.node);
        match &n.outcome {
            NodeOutcome::Skipped { reason, kind } => {
                let _ = writeln!(
                    out,
                    "{node}: SKIPPED ({}): {}",
                    escape_line(kind),
                    escape_line(reason)
                );
            }
            NodeOutcome::Done { projects } => {
                let _ = writeln!(out, "{node}: {} project(s)", projects.len());
                for p in projects {
                    let name = escape_line(&p.project);
                    match &p.history {
                        History::Unchanged => {}
                        History::Committed { path, redacted } => {
                            let masked = if *redacted > 0 {
                                format!(" ({redacted} value(s) masked)")
                            } else {
                                String::new()
                            };
                            let _ =
                                writeln!(out, "  {name}: committed {}{masked}", escape_line(path));
                        }
                        History::Removed { path } => {
                            let _ = writeln!(out, "  {name}: removed {}", escape_line(path));
                        }
                        History::Kept { reason } => {
                            let _ = writeln!(out, "  {name}: kept ({})", escape_line(reason));
                        }
                        History::Pending { reason, kind } => {
                            let _ = writeln!(
                                out,
                                "  {name}: PENDING ({}): {}",
                                escape_line(kind),
                                escape_line(reason)
                            );
                        }
                    }
                }
            }
        }
    }
    let (committed, removed, unchanged, pending, skipped) = r.counts();
    let _ = writeln!(
        out,
        "baseline history: {committed} committed, {removed} removed, {unchanged} already in git, \
         {pending} pending, {skipped} node(s) skipped"
    );
    out
}

/// Whether the report leaves anything to do: a project pending or a node
/// skipped.
pub fn incomplete(r: &Reconciled) -> bool {
    let (_, _, _, pending, skipped) = r.counts();
    pending + skipped > 0
}

/// A state repo and a canned node for the CLI's tests: a bare remote, the
/// clone the CLI commits through, and a helper that serves one record.
#[cfg(test)]
pub(crate) mod testing {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use hlctrl_core::config::Config;
    use hlctrl_core::priv_client::testing::FakeHelper;
    use hlctrl_priv::baseline::item::Item;
    use hlctrl_priv::proto::docker_ops::{
        BaselineItemView, BaselineOrigin, BaselineServiceView, BaselineView, ComposeBaseline,
        ComposeDiscover, DiscoverResult, DiscoveredProject, ProjectSource,
    };
    use hlctrl_priv::proto::fs_ops::{SecretScrub, SecretScrubResult};
    use hlctrl_priv::proto::types::{PathRef, ProjectName, RelPath, RootName};

    pub fn run_git(dir: &Path, args: &[&str]) {
        let st = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .expect("git runs");
        assert!(st.success(), "git {args:?} failed");
    }

    /// A bare remote `state.git` on `master` (one commit), and a clone of it
    /// at `clone` that commits as the CLI does.
    pub struct State {
        pub _tmp: tempfile::TempDir,
        pub bare: PathBuf,
        pub clone: PathBuf,
    }

    impl State {
        pub fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let bare = tmp.path().join("state.git");
            std::fs::create_dir_all(&bare).unwrap();
            run_git(&bare, &["init", "--bare", "-q", "-b", "master"]);
            // A global `core.hooksPath` would shadow the bare repo's hooks.
            run_git(
                &bare,
                &[
                    "config",
                    "core.hooksPath",
                    bare.join("hooks").to_str().unwrap(),
                ],
            );
            let seed = tmp.path().join("seed");
            run_git(tmp.path(), &["clone", "-q", bare.to_str().unwrap(), "seed"]);
            run_git(&seed, &["checkout", "-q", "-b", "master"]);
            std::fs::write(seed.join("README.md"), "state\n").unwrap();
            run_git(&seed, &["add", "-A"]);
            run_git(&seed, &["commit", "-q", "-m", "init"]);
            run_git(&seed, &["push", "-q", "-u", "origin", "master"]);
            let clone = tmp.path().join("clone");
            run_git(
                tmp.path(),
                &["clone", "-q", bare.to_str().unwrap(), "clone"],
            );
            run_git(&clone, &["config", "user.name", "cli"]);
            run_git(&clone, &["config", "user.email", "cli@t"]);
            Self {
                _tmp: tmp,
                bare,
                clone,
            }
        }

        pub fn cfg(&self) -> Config {
            Config::with_state_root(&self.clone)
        }

        /// The text of `path` on the remote's `master`.
        pub fn remote_file(&self, path: &str) -> Option<String> {
            let out = std::process::Command::new("git")
                .args(["show", &format!("master:{path}")])
                .current_dir(&self.bare)
                .output()
                .unwrap();
            out.status
                .success()
                .then(|| String::from_utf8(out.stdout).unwrap())
        }

        /// The newest commit's message on the remote's `master`.
        pub fn last_message(&self) -> String {
            let out = std::process::Command::new("git")
                .args(["log", "-1", "--format=%B", "master"])
                .current_dir(&self.bare)
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        }

        /// Refuse every push, as the remote's pre-receive hook does.
        pub fn refuse_pushes(&self) {
            use std::os::unix::fs::PermissionsExt;
            let hook = self.bare.join("hooks/pre-receive");
            std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// A record with `caps` under service `web`.
    pub fn record_with(caps: &[&str]) -> BaselineView {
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
                    items: caps
                        .iter()
                        .map(|c| BaselineItemView {
                            item: Item::Cap {
                                name: (*c).to_string(),
                            },
                            elevated: false,
                        })
                        .collect(),
                },
            )]
            .into(),
        }
    }

    /// Make `h` serve `record` for `compose.baseline`, `myapp` for
    /// `compose.discover` and an identity `secret.scrub`.
    pub fn serve_record(h: &FakeHelper, record: &Arc<Mutex<BaselineView>>) {
        let r = record.clone();
        h.on::<ComposeBaseline, _>(move |_| Ok(r.lock().unwrap().clone()));
        h.on::<ComposeDiscover, _>(|_| {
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
        h.on::<SecretScrub, _>(|p| {
            Ok(SecretScrubResult {
                lines: p.lines,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use hlctrl_core::priv_client::testing::FakeHelper;
    use hlctrl_core::test_nodes::Nodes;

    use super::testing::{State, record_with, serve_record};
    use super::*;

    const INVENTORY: &str = "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n    \
                             docker_root: /srv/apps\n    enabled: true\n  \
                             box5:\n    ssh_host: box5-host\n    ssh_user: admin\n    \
                             docker_root: /srv/apps\n    enabled: true\n";

    /// `history_of` commits a changed record and says so, is `unchanged` for
    /// the same record, and is `pending` (the change stands) when the remote
    /// refuses; the line a table prints says each.
    #[tokio::test]
    async fn history_of_commits_is_unchanged_or_pending() {
        let s = State::new();
        let cfg = s.cfg();
        let h = FakeHelper::new();
        let record = Arc::new(Mutex::new(record_with(&["NET_RAW"])));
        serve_record(&h, &record);
        let project = ProjectName::parse("myapp").unwrap();
        let tool = "hlctrl compose-baseline-set";

        let first = history_of(
            &cfg,
            &h,
            "box4",
            "box4-host",
            &project,
            tool,
            Some("re-pin"),
        )
        .await;
        assert_eq!(first["status"], "committed", "{first}");
        assert_eq!(first["path"], "baseline/box4/myapp.json");
        assert_eq!(
            history_line(&first),
            "history: committed to baseline/box4/myapp.json"
        );
        let msg = s.last_message();
        assert!(
            msg.contains("reason: re-pin\ntool: hlctrl compose-baseline-set\n"),
            "{msg}"
        );
        assert!(
            s.remote_file("baseline/box4/myapp.json")
                .unwrap()
                .contains("NET_RAW")
        );

        let again = history_of(&cfg, &h, "box4", "box4-host", &project, tool, None).await;
        assert_eq!(again["status"], "unchanged", "{again}");
        assert_eq!(history_line(&again), "history: already in git");

        *record.lock().unwrap() = record_with(&["NET_RAW", "SYS_NICE"]);
        s.refuse_pushes();
        let refused = history_of(&cfg, &h, "box4", "box4-host", &project, tool, None).await;
        assert_eq!(refused["status"], "pending", "{refused}");
        let line = history_line(&refused);
        assert!(line.starts_with("history: PENDING (schema): "), "{line}");
        assert!(line.contains("hlctrl state sync-baselines"), "{line}");
        assert!(
            !s.remote_file("baseline/box4/myapp.json")
                .unwrap()
                .contains("SYS_NICE")
        );
    }

    /// A removal's history reads as one: `unchanged` is no file, and a
    /// `pending` one is finished by repeating the forget, not by a reconcile.
    #[test]
    fn a_removals_history_line_says_what_finishes_it() {
        use serde_json::json;
        let line = |h: Value| removal_history_line(&h, "oldproj", "box4");
        assert_eq!(
            line(json!({"status": "removed", "path": "baseline/box4/oldproj.json"})),
            "history: removed baseline/box4/oldproj.json"
        );
        assert_eq!(
            line(json!({"status": "unchanged"})),
            "history: no baseline file in the state repo"
        );
        let pending = line(json!({"status": "pending", "kind": "git", "reason": "push failed"}));
        assert!(
            pending.starts_with("history: PENDING (git): push failed; "),
            "{pending}"
        );
        assert!(
            pending.contains(
                "once the project is gone from the node, `hlctrl compose-baseline-remove \
                 oldproj --node box4`"
            ),
            "{pending}"
        );
        assert!(!pending.contains("sync-baselines"), "{pending}");
    }

    /// `state sync-baselines`: every node's records are committed, an
    /// unreachable node is skipped with the others carried on and the report
    /// says so (and is `incomplete`), `--node` limits it, and an unknown node
    /// is refused.
    #[tokio::test]
    async fn sync_baselines_commits_every_node_and_skips_the_unreachable() {
        let s = State::new();
        let cfg = s.cfg();
        let inv = Inventory::from_str(INVENTORY).unwrap();
        let a = FakeHelper::new();
        serve_record(&a, &Arc::new(Mutex::new(record_with(&["NET_RAW"]))));
        let b = FakeHelper::new();
        serve_record(&b, &Arc::new(Mutex::new(record_with(&["SYS_NICE"]))));

        let nodes = Nodes::new().up("box4-host", a.clone()).down(
            "box5-host",
            "no route",
            "no route to host",
        );
        let report = sync_baselines(&cfg, &inv, &nodes, &[]).await.unwrap();
        assert!(incomplete(&report), "{report:?}");
        let text = render_reconciled(&report);
        assert!(
            text.contains("box4: 1 project(s)\n  myapp: committed baseline/box4/myapp.json\n"),
            "{text}"
        );
        assert!(text.contains("box5: SKIPPED (unreachable): "), "{text}");
        assert!(
            text.contains("1 committed, 0 removed, 0 already in git, 0 pending, 1 node(s) skipped"),
            "{text}"
        );
        assert!(s.remote_file("baseline/box4/myapp.json").is_some());
        assert!(s.remote_file("baseline/box5/myapp.json").is_none());
        assert!(
            s.last_message()
                .contains("reason: reconcile\norigin: hlctrl state sync-baselines\n")
        );

        // box5 is back; only it is asked, and nothing else changes.
        let nodes = Nodes::new().up("box4-host", a).up("box5-host", b);
        let report = sync_baselines(&cfg, &inv, &nodes, &["box5".to_string()])
            .await
            .unwrap();
        assert!(!incomplete(&report), "{report:?}");
        assert_eq!(report.nodes.len(), 1);
        assert!(
            s.remote_file("baseline/box5/myapp.json")
                .unwrap()
                .contains("SYS_NICE")
        );
        let again = sync_baselines(&cfg, &inv, &nodes, &[]).await.unwrap();
        assert_eq!(again.counts(), (0, 0, 2, 0, 0), "{again:?}");
        assert!(render_reconciled(&again).ends_with(
            "baseline history: 0 committed, 0 removed, 2 already in git, 0 pending, 0 node(s) skipped\n"
        ));

        let e = sync_baselines(&cfg, &inv, &nodes, &["nope".to_string()])
            .await
            .unwrap_err();
        assert!(
            matches!(e, hlctrl_core::HlError::UnknownNode { .. }),
            "{e:?}"
        );
    }

    /// The text a node or remote supplied is escaped in the report.
    #[tokio::test]
    async fn the_report_escapes_what_a_node_or_remote_said() {
        let r = Reconciled {
            nodes: vec![hlctrl_core::baseline_history::NodeReport {
                node: "box4".into(),
                outcome: NodeOutcome::Skipped {
                    reason: "boom\u{1b}[2J".into(),
                    kind: "unreachable".into(),
                },
            }],
        };
        let text = render_reconciled(&r);
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("\\u{1b}"), "{text}");
    }
}
