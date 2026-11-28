//! The proposal index writer against a local bare repo as the state remote.

use super::*;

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

/// A bare remote holding configuration, and the clone the tools commit
/// through.
struct State {
    _tmp: tempfile::TempDir,
    bare: std::path::PathBuf,
    clone: std::path::PathBuf,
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
            guard: RwLock::new(()),
        }
    }

    fn git(&self) -> GitRepo {
        GitRepo::new(&self.clone)
    }

    fn store<'a>(&'a self, git: &'a GitRepo) -> IndexStore<'a> {
        IndexStore {
            git,
            branch: "master",
            guard: &self.guard,
        }
    }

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
}

fn ts(s: &str) -> jiff::Timestamp {
    s.parse().unwrap()
}

fn doc() -> ProposalDoc {
    ProposalDoc {
        id: 42,
        source: "alerts".into(),
        dedupe_key: Some("box4/plex/unhealthy".into()),
        grant: "grt_00000000000000aa".into(),
        proposer: "grant:triage".into(),
        nodes: vec!["box4".into()],
        projects: vec!["plex".into()],
        services: vec!["plex".into(), "plex".into()],
        state: "done".into(),
        rationale: "plex stopped answering;\nrestart it".into(),
        evidence: Some(r#"{"alert":"PlexDown"}"#.into()),
        steps: vec![DocStep {
            tool: "homelab_compose".into(),
            args: r#"{"operation":"restart","service":"plex"}"#.into(),
        }],
        decision: DocDecision {
            by: Some("owner".into()),
            at: Some(ts("2026-11-28T10:05:00Z")),
            deny_reason: None,
        },
        result: Some(r#"{"steps":1}"#.into()),
        created: ts("2026-11-28T10:00:00Z"),
        updated: ts("2026-11-28T10:06:00Z"),
    }
}

const GOLDEN: &str = r#"---
date: "2026-11-28"
summary: "plex stopped answering; restart it"
nodes: ["box4"]
tags: ["proposal","done"]
id: 42
source: "alerts"
state: "done"
dedupe_key: "box4/plex/unhealthy"
grant: "grt_00000000000000aa"
proposer: "grant:triage"
projects: ["plex"]
services: ["plex"]
decided_by: "owner"
decided_at: "2026-11-28T10:05:00Z"
created_at: "2026-11-28T10:00:00Z"
updated_at: "2026-11-28T10:06:00Z"
---

# Proposal 42

Outcome: done, from source alerts.

Rationale: plex stopped answering; restart it

Steps:

- Step 1: homelab_compose {"operation":"restart","service":"plex"}

Evidence: {"alert":"PlexDown"}

Decision: decided by owner at 2026-11-28T10:05:00Z.

Result: {"steps":1}
"#;

#[test]
fn the_rendering_is_the_golden_document() {
    assert_eq!(render(&doc()), GOLDEN);
    // Deterministic.
    assert_eq!(render(&doc()), render(&doc()));
}

/// The frontmatter is the changelog's: the changelog parser reads its date,
/// summary, nodes and tags (and ignores the proposal's own keys).
#[test]
fn the_frontmatter_parses_as_the_changelogs() {
    let entry = crate::changelog::frontmatter::parse(GOLDEN).unwrap();
    assert_eq!(entry.date, "2026-11-28");
    assert_eq!(entry.summary, "plex stopped answering; restart it");
    assert_eq!(entry.nodes, vec!["box4"]);
    assert_eq!(entry.tags, vec!["proposal", "done"]);
    // And the whole block is one YAML mapping with the proposal's keys.
    let block = GOLDEN.split("---\n").nth(1).unwrap();
    let v: serde_json::Value =
        hlctrl_priv::yaml::from_str(block, hlctrl_priv::yaml::Profile::Document).unwrap();
    assert_eq!(v["id"], 42);
    assert_eq!(v["state"], "done");
    assert_eq!(v["dedupe_key"], "box4/plex/unhealthy");
    assert_eq!(v["decided_at"], "2026-11-28T10:05:00Z");
}

/// Hostile text cannot leave its line: no control, invisible or line-break
/// character reaches the document, a fence or heading in the text stays
/// inside its labelled line, a quote cannot end its scalar, and every value
/// is bounded.
#[test]
fn agent_text_is_inert_and_bounded() {
    let mut d = doc();
    d.rationale = "ok\"\n---\nstate: \"approved\"\n# Heading\n```\u{202e}evil\u{200b}\u{0}".into();
    d.source = "src\nnodes: [\"x\"]".into();
    d.evidence = Some("e".repeat(FIELD_CHARS * 3));
    d.steps[0].args = format!("{{\"a\":\"{}\"}}", "x".repeat(STEP_ARGS_CHARS * 2));
    d.decision.deny_reason = Some("no\r\nreally".into());
    let out = render(&d);
    for bad in ['\u{202e}', '\u{200b}', '\0', '\r'] {
        assert!(!out.contains(bad), "{bad:?} in {out}");
    }
    // Exactly the two fences of the frontmatter start a line with `---`.
    assert_eq!(out.lines().filter(|l| l.starts_with("---")).count(), 2);
    // The only heading is the fixed one; no line opens a fence.
    assert_eq!(out.lines().filter(|l| l.starts_with('#')).count(), 1);
    assert!(!out.lines().any(|l| l.starts_with("```")));
    // Every body line starts with a fixed label.
    let body = out.split("---\n").nth(2).unwrap();
    for line in body.lines().filter(|l| !l.is_empty()) {
        assert!(
            [
                "# Proposal ",
                "Outcome: ",
                "Rationale: ",
                "Steps:",
                "- Step",
                "Evidence: ",
                "Decision: ",
                "Deny reason: ",
                "Result: "
            ]
            .iter()
            .any(|p| line.starts_with(p)),
            "unlabelled line {line:?}"
        );
    }
    // The frontmatter still parses, with the hostile text as values.
    let block = out.split("---\n").nth(1).unwrap();
    let v: serde_json::Value =
        hlctrl_priv::yaml::from_str(block, hlctrl_priv::yaml::Profile::Document).unwrap();
    assert_eq!(v["state"], "done");
    assert!(v["source"].as_str().unwrap().starts_with("src nodes:"));
    assert_eq!(v["nodes"], serde_json::json!(["box4"]));
    let evidence = body.lines().find(|l| l.starts_with("Evidence: ")).unwrap();
    assert!(evidence.chars().count() <= "Evidence: ".len() + FIELD_CHARS);
    assert!(evidence.ends_with('…'));
}

#[test]
fn clean_text_collapses_and_cuts() {
    assert_eq!(clean_text("  a\t\nb\u{200b}c  ", 100), "a b c");
    assert_eq!(clean_text("abcdef", 4), "abc…");
    assert_eq!(clean_text("", 4), "");
}

#[test]
fn parse_id_accepts_exactly_a_proposal_document() {
    assert_eq!(parse_id("proposals/42.md"), Some(42));
    assert_eq!(parse_id("/proposals/7.md"), Some(7));
    for bad in [
        "proposals/042.md",
        "proposals/0.md",
        "proposals/-1.md",
        "proposals/4 2.md",
        "proposals/42.md.bak",
        "proposals/42",
        "proposals/a/42.md",
        "proposals/.md",
        "changes/42.md",
        "42.md",
        "proposals/99999999999999999999.md",
        "proposals/+4.md",
    ] {
        assert_eq!(parse_id(bad), None, "{bad}");
    }
    assert_eq!(parse_id(&file_path(1234)), Some(1234));
}

/// A new document is committed under `proposals/`; the same again commits
/// nothing; a changed one commits again. The message carries no agent text.
#[tokio::test]
async fn a_document_is_committed_once_and_then_unchanged() {
    let s = State::new();
    let git = s.git();
    let before = s.commits();
    let r = record(&s.store(&git), &doc()).await;
    assert_eq!(
        r,
        Indexed::Committed {
            path: "proposals/42.md".into()
        }
    );
    assert_eq!(s.commits(), before + 1);
    assert_eq!(s.remote_file("proposals/42.md").as_deref(), Some(GOLDEN));
    let msg = git_out(&s.bare, &["log", "-1", "--format=%B", "master"]);
    assert!(msg.starts_with("proposal(42): done\n"), "{msg}");
    assert!(!msg.contains("plex"), "{msg}");
    assert_eq!(
        serde_json::to_value(&r).unwrap(),
        serde_json::json!({"status": "committed", "path": "proposals/42.md"})
    );

    let r = record(&s.store(&git), &doc()).await;
    assert_eq!(
        r,
        Indexed::Unchanged {
            path: "proposals/42.md".into()
        }
    );
    assert!(r.is_landed());
    assert_eq!(s.commits(), before + 1);

    let mut later = doc();
    later.state = "failed".into();
    assert!(matches!(
        record(&s.store(&git), &later).await,
        Indexed::Committed { .. }
    ));
    assert_eq!(s.commits(), before + 2);
    // Configuration is untouched.
    assert_eq!(
        s.remote_file("server.yaml").as_deref(),
        Some("approval: {}\n")
    );
}

/// A remote that cannot be reached is `pending` (an outage), never an error,
/// and the next attempt once it is back commits.
#[tokio::test]
async fn an_unreachable_remote_is_pending_and_a_later_attempt_lands() {
    let s = State::new();
    let git = s.git();
    let moved = s.bare.with_extension("moved");
    std::fs::rename(&s.bare, &moved).unwrap();
    let r = record(&s.store(&git), &doc()).await;
    match &r {
        Indexed::Pending {
            outage,
            kind,
            reason,
        } => {
            assert!(*outage, "{r:?}");
            assert!(!kind.is_empty());
            assert!(reason.chars().count() <= PENDING_REASON_MAX_CHARS);
        }
        other => panic!("expected pending, got {other:?}"),
    }
    assert!(!r.is_landed());
    assert_eq!(serde_json::to_value(&r).unwrap()["status"], "pending");
    std::fs::rename(&moved, &s.bare).unwrap();
    assert!(matches!(
        record(&s.store(&git), &doc()).await,
        Indexed::Committed { .. }
    ));
}

/// The remote's pre-receive hook refusing the push is this write's failure,
/// not an outage.
#[tokio::test]
async fn a_hook_refusal_is_pending_but_not_an_outage() {
    let s = State::new();
    let git = s.git();
    run_git(
        &s.bare,
        &[
            "config",
            "core.hooksPath",
            s.bare.join("hooks").to_str().unwrap(),
        ],
    );
    let hook = s.bare.join("hooks/pre-receive");
    std::fs::write(&hook, "#!/bin/sh\necho 'no proposals' >&2\nexit 1\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    match record(&s.store(&git), &doc()).await {
        Indexed::Pending { outage, kind, .. } => {
            assert!(!outage);
            assert_eq!(kind, "schema");
        }
        other => panic!("expected pending, got {other:?}"),
    }
    assert!(s.remote_file("proposals/42.md").is_none());
}

/// A local failure inside the commit (here git refusing an empty committer
/// name) is this document's, not an outage: the queue defers the one row
/// instead of stopping every later one behind it.
#[tokio::test]
async fn a_local_commit_failure_is_pending_but_not_an_outage() {
    let s = State::new();
    let git = s.git();
    run_git(&s.clone, &["config", "user.name", ""]);
    match record(&s.store(&git), &doc()).await {
        Indexed::Pending { outage, kind, .. } => {
            assert!(!outage);
            assert_eq!(kind, "git");
        }
        other => panic!("expected pending, got {other:?}"),
    }
    assert!(s.remote_file("proposals/42.md").is_none());
}

/// Only a transport failure of the commit is an outage.
#[test]
fn only_a_transport_failure_of_the_commit_is_an_outage() {
    for outage in [
        "git [\"push\", \"origin\", \"x\"] failed: fatal: unable to access \
         'https://git.example.org/o/s.git/': Could not resolve host: git.example.org",
        "git [\"fetch\", \"origin\", \"master\"] failed: ssh: connect to host x port 22: \
         Connection refused",
        "git [\"push\"] failed: fatal: the remote end hung up unexpectedly",
    ] {
        assert!(
            commit_failure_is_outage(&HlError::Git(outage.into())),
            "{outage}"
        );
    }
    for own in [
        HlError::Git("git [\"commit-tree\"] failed: fatal: empty ident name not allowed".into()),
        HlError::Git(
            "git [\"push\"] failed: remote: error: denied by policy\n\
             error: failed to push some refs"
                .into(),
        ),
        HlError::Git("git [\"push\"] failed: ! [rejected] x -> master (fetch first)".into()),
        HlError::Schema {
            field: "pre-receive".into(),
            message: "hook".into(),
        },
    ] {
        assert!(!commit_failure_is_outage(&own), "{own:?}");
    }
}
