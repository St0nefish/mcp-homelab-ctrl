use std::path::{Path, PathBuf};

use super::*;
use crate::changelog::{AUTO_OPS, ROUTINE_OPS};

fn entry(date: &str, summary: &str, tags: &[&str], body: Option<&str>) -> ChangelogEntry {
    ChangelogEntry {
        date: date.to_string(),
        summary: summary.to_string(),
        nodes: vec!["box4".to_string()],
        tags: tags.iter().map(|t| t.to_string()).collect(),
        issues: vec![],
        body: body.map(str::to_string),
    }
}

fn sel(args: SelectorArgs) -> Selectors {
    Selectors::new(&args).expect("valid selectors")
}

fn exec(summary: &str, body: Option<&str>) -> ChangelogEntry {
    entry("2026-11-01", summary, &["docker", "exec"], body)
}

/// Manual entries, as the owner's corpus has them.
fn manual_entries() -> Vec<ChangelogEntry> {
    let mut with_issue = exec("closed by the fix", Some("`c: sh`"));
    with_issue.issues = vec![369];
    vec![
        entry(
            "2020-01-01",
            "zfs hardening",
            &["zfs", "security"],
            Some("x"),
        ),
        entry("2020-01-01", "closed issues", &["issue-closure"], None),
        entry("2020-01-01", "a docker note", &["docker"], None),
        entry("2020-01-01", "three tags", &["docker", "exec", "x"], None),
        entry("2020-01-01", "docker and tdarr", &["docker", "tdarr"], None),
        entry("2020-01-01", "no tags", &[], None),
        entry(
            "2020-01-01",
            "create x on box4: done",
            &["project", "create"],
            Some("Run"),
        ),
        with_issue,
    ]
}

// ── eligibility ─────────────────────────────────────────────────────────────

#[test]
fn every_auto_op_is_eligible_and_routine_ops_are_auto_ops() {
    for &(area, op) in AUTO_OPS {
        assert_eq!(
            auto_tags(&entry("2026-01-01", "s", &[area, op], None)),
            Some((area, op))
        );
    }
    for &(area, op) in ROUTINE_OPS {
        assert!(is_auto_op(area, op), "{area}.{op} is routine but not auto");
    }
}

#[test]
fn the_writers_own_tag_pairs_are_eligible() {
    // The writers' own tests in this crate check the producers that live
    // elsewhere (`node_ops`, `zfs_mutate`, the CLI's compose verbs); these are
    // the pairs this module's writers' tests land.
    for (area, op) in [
        ("files", "file.edit"),
        ("docker", "exec"),
        ("docker", "up"),
        ("docker", "restart"),
    ] {
        assert!(is_auto_op(area, op), "{area}.{op}");
    }
}

#[test]
fn manual_entries_are_never_selected_whatever_the_selectors() {
    let all = sel(SelectorArgs {
        ops: AUTO_OPS.iter().map(|(a, o)| format!("{a}.{o}")).collect(),
        routine_ops: true,
        title_matches: Some(".*".into()),
        body_matches: Some("(?s).*".into()),
        before: Some("9999-12-31".into()),
        ..Default::default()
    });
    for e in manual_entries() {
        assert_eq!(auto_tags(&e), None, "{:?}", e.tags);
        assert_eq!(all.decide(&e), Verdict::Ineligible, "{:?}", e.tags);
    }
}

// ── selectors ───────────────────────────────────────────────────────────────

#[test]
fn op_selects_that_op_only() {
    let s = sel(SelectorArgs {
        ops: vec!["docker.exec".into(), "zfs.snapshot.create".into()],
        ..Default::default()
    });
    assert_eq!(s.decide(&exec("e", None)), Verdict::Selected);
    let snap = entry("2026-01-01", "s", &["zfs", "snapshot.create"], None);
    assert_eq!(s.decide(&snap), Verdict::Selected);
    let up = entry("2026-01-01", "s", &["docker", "up"], None);
    assert_eq!(s.decide(&up), Verdict::Kept);
}

#[test]
fn routine_ops_selects_the_routine_set() {
    let s = sel(SelectorArgs {
        routine_ops: true,
        ..Default::default()
    });
    for &(area, op) in ROUTINE_OPS {
        let e = entry("2026-01-01", "s", &[area, op], None);
        assert_eq!(s.decide(&e), Verdict::Selected, "{area}.{op}");
    }
    for tags in [["docker", "up"], ["files", "file.edit"], ["docker", "kill"]] {
        let e = entry("2026-01-01", "s", &tags, None);
        assert_eq!(s.decide(&e), Verdict::Kept, "{tags:?}");
    }
}

#[test]
fn title_and_body_patterns_match_as_written() {
    let s = sel(SelectorArgs {
        title_matches: Some("^poll ".into()),
        ..Default::default()
    });
    assert_eq!(s.decide(&exec("poll status", None)), Verdict::Selected);
    assert_eq!(s.decide(&exec(" poll status", None)), Verdict::Kept);

    let s = sel(SelectorArgs {
        body_matches: Some("test$".into()),
        ..Default::default()
    });
    assert_eq!(
        s.decide(&exec("x", Some("`sonarr-test`: sh\n\nin test"))),
        Verdict::Selected
    );
    // A trailing space is the body's own byte: nothing trims it away.
    assert_eq!(s.decide(&exec("x", Some("in test "))), Verdict::Kept);
    // No body matches no body pattern, even one that matches empty text.
    let s = sel(SelectorArgs {
        body_matches: Some("^$".into()),
        ..Default::default()
    });
    assert_eq!(s.decide(&exec("x", None)), Verdict::Kept);
}

#[test]
fn before_is_strictly_before() {
    let s = sel(SelectorArgs {
        before: Some("2026-11-01".into()),
        ..Default::default()
    });
    let at = |d| entry(d, "s", &["docker", "up"], None);
    assert_eq!(s.decide(&at("2026-10-31")), Verdict::Selected);
    assert_eq!(s.decide(&at("2026-11-01")), Verdict::Kept);
    assert_eq!(s.decide(&at("2026-11-02")), Verdict::Kept);
    assert_eq!(s.decide(&at("not a date")), Verdict::Kept);
}

#[test]
fn keep_patterns_rescue_a_selected_entry() {
    let s = sel(SelectorArgs {
        routine_ops: true,
        keep_title: Some("rotate".into()),
        keep_body: Some("prod-db".into()),
        ..Default::default()
    });
    assert_eq!(s.decide(&exec("rotate the key", None)), Verdict::Rescued);
    assert_eq!(
        s.decide(&exec("look", Some("`prod-db`: psql"))),
        Verdict::Rescued
    );
    assert_eq!(s.decide(&exec("look", Some("`x`: sh"))), Verdict::Selected);
    // A keep pattern never selects: an unselected entry stays kept.
    let up = entry("2026-01-01", "rotate", &["docker", "up"], None);
    assert_eq!(s.decide(&up), Verdict::Kept);
}

#[test]
fn bad_selectors_are_refused_naming_the_flag() {
    for (flag, args) in [
        (
            "--title-matches",
            SelectorArgs {
                title_matches: Some("(".into()),
                ..Default::default()
            },
        ),
        (
            "--body-matches",
            SelectorArgs {
                body_matches: Some("[".into()),
                ..Default::default()
            },
        ),
        (
            "--keep-title",
            SelectorArgs {
                routine_ops: true,
                keep_title: Some("(".into()),
                ..Default::default()
            },
        ),
        (
            "--keep-body",
            SelectorArgs {
                routine_ops: true,
                keep_body: Some("(".into()),
                ..Default::default()
            },
        ),
    ] {
        match Selectors::new(&args) {
            Err(PruneError::BadPattern { flag: f, .. }) => assert_eq!(f, flag),
            other => panic!("{flag}: {other:?}"),
        }
    }
    for value in [
        "docker",
        "docker.check",
        "issue-closure.x",
        "project.create",
    ] {
        let args = SelectorArgs {
            ops: vec![value.into()],
            ..Default::default()
        };
        assert!(
            matches!(Selectors::new(&args), Err(PruneError::UnknownOp { value: v }) if v == value),
            "{value}"
        );
    }
    let args = SelectorArgs {
        before: Some("01/11/2026".into()),
        ..Default::default()
    };
    assert!(matches!(
        Selectors::new(&args),
        Err(PruneError::BadDate { .. })
    ));
    for args in [
        SelectorArgs::default(),
        SelectorArgs {
            keep_title: Some("x".into()),
            keep_body: Some("y".into()),
            ..Default::default()
        },
    ] {
        assert!(matches!(Selectors::new(&args), Err(PruneError::NoSelector)));
    }
}

// ── plan ────────────────────────────────────────────────────────────────────

fn write(changes: &Path, name: &str, e: &ChangelogEntry) {
    std::fs::create_dir_all(changes).unwrap();
    std::fs::write(changes.join(name), frontmatter::render(e)).unwrap();
}

/// A `changes/` of three execs, an up, a kept-by-pattern exec and the manual
/// entries, plus `README.md` and a file that does not parse.
fn fixture(root: &Path) {
    let changes = root.join("changes");
    write(
        &changes,
        "2026-11-01-a.md",
        &exec("poll a", Some("`a-test`: sh")),
    );
    write(
        &changes,
        "2026-11-01-b.md",
        &exec("poll b", Some("`b-test`: sh")),
    );
    write(
        &changes,
        "2026-11-01-c.md",
        &exec("rotate c", Some("`c`: sh")),
    );
    write(
        &changes,
        "2026-11-02-up.md",
        &entry("2026-11-02", "deploy", &["docker", "up"], Some("x")),
    );
    for (i, e) in manual_entries().iter().enumerate() {
        write(&changes, &format!("2020-01-01-manual-{i}.md"), e);
    }
    std::fs::write(changes.join("README.md"), "readme").unwrap();
    std::fs::write(changes.join("2020-01-02-broken.md"), "no frontmatter\n").unwrap();
}

fn routine_keep_rotate() -> Selectors {
    sel(SelectorArgs {
        routine_ops: true,
        keep_title: Some("^rotate".into()),
        ..Default::default()
    })
}

#[test]
fn plan_counts_every_entry_and_bounds_the_sample() {
    let t = tempfile::tempdir().unwrap();
    fixture(t.path());
    let cfg = Config::with_state_root(t.path());
    let r = plan(&cfg, &routine_keep_rotate()).unwrap();
    let manual = manual_entries().len();
    assert!(r.dry_run);
    assert_eq!(r.scanned, 4 + manual + 1);
    assert_eq!(r.unparseable, 1);
    assert_eq!(r.ineligible, manual + 1);
    assert_eq!(r.selected, 2);
    assert_eq!(r.kept, 2);
    assert_eq!(r.rescued, 1);
    assert_eq!(
        r.selected_by_op,
        BTreeMap::from([("docker.exec".to_string(), 2)])
    );
    assert_eq!(
        r.kept_by_op,
        BTreeMap::from([("docker.exec".to_string(), 1), ("docker.up".to_string(), 1)])
    );
    assert_eq!(
        r.selected_paths,
        vec!["changes/2026-11-01-a.md", "changes/2026-11-01-b.md"]
    );
    assert_eq!(r.sample[0].summary, "poll a");
    assert_eq!(r.sample[0].op, "docker.exec");
    assert!(r.applied.is_none());

    // The sample stops at SAMPLE_LEN; the path list does not.
    let changes = t.path().join("changes");
    for i in 0..SAMPLE_LEN + 5 {
        write(
            &changes,
            &format!("2026-11-03-{i:02}.md"),
            &exec("poll", None),
        );
    }
    let r = plan(&cfg, &routine_keep_rotate()).unwrap();
    assert_eq!(r.sample.len(), SAMPLE_LEN);
    assert_eq!(r.selected_paths.len(), 2 + SAMPLE_LEN + 5);

    // JSON never carries the path list.
    let v = serde_json::to_value(&r).unwrap();
    assert!(v.get("selected_paths").is_none());
    assert_eq!(v["selected"], 2 + SAMPLE_LEN + 5);
    assert_eq!(v["dry_run"], true);
}

#[test]
fn plan_removals_keeps_new_names_and_skips_vanished_ones() {
    let selected: HashSet<&str> = ["a.md", "gone.md"].into_iter().collect();
    let listing = vec!["a.md".to_string(), "new.md".to_string(), "README.md".into()];
    assert_eq!(
        plan_removals(&selected, &listing),
        vec![StagedChange::Remove {
            path: "changes/a.md".into()
        }]
    );
    assert!(plan_removals(&selected, &[]).is_empty());
}

// ── landing, against a local bare origin ────────────────────────────────────

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// A bare origin and a work clone holding [`fixture`], pushed.
fn repo(t: &Path) -> (PathBuf, PathBuf) {
    let bare = t.join("bare.git");
    std::fs::create_dir_all(&bare).unwrap();
    git_ok(&bare, &["init", "-q", "--bare", "-b", "master"]);
    git_ok(t, &["clone", "-q", bare.to_str().unwrap(), "work"]);
    let work = t.join("work");
    git_ok(&work, &["symbolic-ref", "HEAD", "refs/heads/master"]);
    // The landing under test commits through the clone's own config, so give
    // the clone an identity (CI has none).
    git_ok(&work, &["config", "user.email", "test@example.com"]);
    git_ok(&work, &["config", "user.name", "Test User"]);
    fixture(&work);
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-q", "-m", "base"]);
    git_ok(&work, &["push", "-q", "-u", "origin", "master"]);
    (bare, work)
}

fn tip(bare: &Path) -> String {
    git_ok(bare, &["rev-parse", "master"])
}

/// Push a new auto entry, one the selectors would pick, from a second clone.
fn push_concurrent(t: &Path, bare: &Path) {
    let other = t.join("other");
    if !other.exists() {
        git_ok(t, &["clone", "-q", bare.to_str().unwrap(), "other"]);
    }
    git_ok(&other, &["pull", "-q", "origin", "master"]);
    write(
        &other.join("changes"),
        "2026-11-09-late.md",
        &exec("poll late", None),
    );
    git_ok(&other, &["add", "."]);
    git_ok(&other, &["commit", "-q", "-m", "changelog: late"]);
    git_ok(&other, &["push", "-q", "origin", "master"]);
}

#[tokio::test]
async fn a_dry_run_writes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let (bare, work) = repo(t.path());
    let before = tip(&bare);
    let status = git_ok(&work, &["status", "--porcelain"]);
    let r = plan(&Config::with_state_root(&work), &routine_keep_rotate()).unwrap();
    assert_eq!(r.selected, 2);
    assert_eq!(tip(&bare), before);
    assert_eq!(git_ok(&work, &["status", "--porcelain"]), status);
}

#[tokio::test]
async fn apply_lands_one_commit_removing_only_the_selected_files() {
    let t = tempfile::tempdir().unwrap();
    let (bare, work) = repo(t.path());
    let before = tip(&bare);
    let mut r = plan(&Config::with_state_root(&work), &routine_keep_rotate()).unwrap();
    land(&GitRepo::new(&work), "master", &mut r).await.unwrap();

    let after = tip(&bare);
    let applied = r.applied.clone().expect("applied");
    assert!(!r.dry_run);
    assert_eq!(applied.removed, 2);
    assert_eq!(applied.skipped, 0);
    assert_eq!(applied.commit.as_deref(), Some(after.trim_end()));
    assert_eq!(git_ok(&bare, &["rev-parse", "master^"]), before);
    assert_eq!(
        git_ok(&bare, &["log", "-1", "--format=%s", "master"]).trim_end(),
        "changelog: prune 2 auto entries"
    );
    assert_eq!(
        git_ok(&bare, &["diff", "--name-status", "master^", "master"]),
        "D\tchanges/2026-11-01-a.md\nD\tchanges/2026-11-01-b.md\n"
    );
    // The working tree of the clone is not touched.
    assert!(work.join("changes/2026-11-01-a.md").exists());
}

#[tokio::test]
async fn an_entry_landed_during_the_prune_survives_the_retry() {
    let t = tempfile::tempdir().unwrap();
    let (bare, work) = repo(t.path());
    let mut r = plan(&Config::with_state_root(&work), &routine_keep_rotate()).unwrap();
    let mut attempts = 0;
    let root = t.path().to_path_buf();
    // The first attempt's plan runs on the fetched tip; a concurrent push
    // then makes its own push non-fast-forward, and the retry rebuilds.
    land_with(&GitRepo::new(&work), "master", &mut r, 3, || {
        attempts += 1;
        if attempts == 1 {
            push_concurrent(&root, &bare);
        }
    })
    .await
    .unwrap();
    assert_eq!(attempts, 2, "the non-fast-forward must have been retried");
    assert_eq!(r.applied.as_ref().unwrap().removed, 2);
    let names = git_ok(
        &bare,
        &["ls-tree", "--name-only", "master", "--", "changes/"],
    );
    assert!(names.contains("changes/2026-11-09-late.md"), "{names}");
    assert!(!names.contains("changes/2026-11-01-a.md"));
    assert!(names.contains("changes/2026-11-01-c.md"));
    assert_eq!(
        git_ok(&bare, &["log", "-1", "--format=%s", "master^"]).trim_end(),
        "changelog: late"
    );
}

#[tokio::test]
async fn nothing_selected_lands_nothing() {
    let t = tempfile::tempdir().unwrap();
    let (bare, work) = repo(t.path());
    let before = tip(&bare);
    let s = sel(SelectorArgs {
        title_matches: Some("^no such title$".into()),
        ..Default::default()
    });
    let mut r = plan(&Config::with_state_root(&work), &s).unwrap();
    assert_eq!(r.selected, 0);
    land(&GitRepo::new(&work), "master", &mut r).await.unwrap();
    assert!(r.applied.is_none());
    assert!(!r.dry_run);
    assert_eq!(tip(&bare), before);
}

#[tokio::test]
async fn selected_files_already_gone_from_the_tip_are_skipped() {
    let t = tempfile::tempdir().unwrap();
    let (bare, work) = repo(t.path());
    let mut r = plan(&Config::with_state_root(&work), &routine_keep_rotate()).unwrap();
    // Someone removed both selected entries first.
    git_ok(t.path(), &["clone", "-q", bare.to_str().unwrap(), "rm"]);
    let rm = t.path().join("rm");
    git_ok(
        &rm,
        &[
            "rm",
            "-q",
            "changes/2026-11-01-a.md",
            "changes/2026-11-01-b.md",
        ],
    );
    git_ok(&rm, &["commit", "-q", "-m", "gone"]);
    git_ok(&rm, &["push", "-q", "origin", "master"]);
    let before = tip(&bare);
    land(&GitRepo::new(&work), "master", &mut r).await.unwrap();
    assert_eq!(
        r.applied,
        Some(PruneApplied {
            removed: 0,
            skipped: 2,
            commit: None
        })
    );
    assert_eq!(tip(&bare), before, "no empty commit lands");
}
