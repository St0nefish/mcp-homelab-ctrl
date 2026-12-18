//! Op classes (`@read`) and deny rules: parsing, resolution at check time,
//! deny precedence over allow for every target kind, validation, patching,
//! the diff, the description and the effective view, and that a spec without
//! either keeps its stored form.

use super::*;
use serde_json::json;

fn spec(v: serde_json::Value) -> GrantSpec {
    serde_json::from_value(v).unwrap()
}

fn refusal(v: serde_json::Value) -> SpecRefusal {
    GrantSpec::parse(v).unwrap_err()
}

const COURIER: &str = "/fast/docker/data/courier";

/// `@read` on node `charlie`, with a deny on the Courier data directory.
fn read_all_but_courier() -> GrantSpec {
    spec(json!({
        "allow": [{"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}],
        "deny": [{"target": {"type": "path", "node": "charlie", "path": COURIER}}],
    }))
}

fn path(node: &str, project: Option<&str>, p: &str) -> OpTarget {
    OpTarget::Path {
        node: node.into(),
        project: project.map(str::to_string),
        path: p.into(),
        root: None,
        rel_in_root: None,
    }
}

fn project(node: &str, name: &str) -> OpTarget {
    OpTarget::Project {
        node: node.into(),
        project: name.into(),
        root: None,
    }
}

fn container(node: &str, project: &str, name: &str) -> OpTarget {
    OpTarget::Container {
        node: node.into(),
        project: project.into(),
        container: name.into(),
        root: None,
    }
}

fn dataset(node: &str, name: &str) -> OpTarget {
    OpTarget::Dataset {
        node: node.into(),
        dataset: name.into(),
    }
}

// ---- classes ---------------------------------------------------------------

/// A class is spelled `@name`, round-trips as written, and an unknown or
/// wildcarded one is refused.
#[test]
fn a_class_roundtrips_and_an_unknown_one_is_refused() {
    let v = json!({"allow": [
        {"ops": ["@read", "compose.restart"], "target": {"type": "node", "node": "charlie"}}
    ]});
    let s = spec(v.clone());
    assert_eq!(serde_json::to_value(&s).unwrap(), v);
    assert_eq!(
        OpSel::parse("@read").unwrap(),
        OpSel::Class(OpClass::Read),
        "a class parses to the class"
    );
    for bad in [
        "@write", "@", "@read ", "@re*d", "read", "@@read", "@read.x",
    ] {
        assert!(OpSel::parse(bad).is_err(), "{bad:?} is no op or class");
    }
    assert!(matches!(
        OpSel::parse("@nope"),
        Err(InvalidGrant::UnknownOpClass { .. })
    ));
    let e = refusal(json!({"allow": [
        {"ops": ["@nope"], "target": {"type": "node", "node": "charlie"}}
    ]}));
    assert_eq!(e.code(), MALFORMED_SPEC);
    assert!(e.to_string().contains("@read"), "names the classes: {e}");
}

/// A class lets through its members on the targets its rule covers, and
/// nothing else: not an op outside it, not an ungrantable one.
#[test]
fn a_class_allows_its_members_only() {
    let s = spec(json!({"allow": [
        {"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}
    ]}));
    let on_path = path("charlie", Some("web"), "/tank/web/a");
    for op in ["file.read", "file.list", "logs.read", "service.status"] {
        assert!(s.allows(op, &on_path) || s.has_op(op), "{op}");
    }
    assert!(s.allows("file.read", &on_path));
    assert!(s.allows("file.list", &on_path));
    for op in [
        "file.write",
        "file.edit",
        "compose.up",
        "docker.exec",
        "secret.list",
        "secret.set",
        "dir.remove_tree",
        "grant.create",
        "describe.dataset",
    ] {
        assert!(!s.allows(op, &on_path), "{op} is not in @read");
        assert!(!s.has_op(op), "{op} is not in @read");
    }
    // Another node is not covered.
    assert!(!s.allows("file.read", &path("box4", None, "/tank/a")));
}

/// A class is resolved from the op table at each check: every member of the
/// class is reached by a grant that lists the class, whatever it is, so an
/// op added to the class reaches grants written before it.
#[test]
fn a_class_reaches_every_member_without_listing_it() {
    let s = spec(json!({"allow": [
        {"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}
    ]}));
    let members: Vec<&str> = OpClass::Read.members().collect();
    assert!(members.len() > 10);
    for op in members {
        assert!(s.has_op(op), "{op} is a member but the grant lacks it");
        let stored = serde_json::to_string(&s).unwrap();
        assert!(!stored.contains(op), "the spec lists no op by name: {op}");
    }
}

/// A class on a rule whose target a member cannot act on takes effect for
/// the others: `@read` on a container reaches the container reads only.
#[test]
fn a_class_takes_effect_for_the_members_a_target_can_act_on() {
    let s = spec(json!({"allow": [
        {"ops": ["@read"],
         "target": {"type": "container", "node": "charlie", "container": "web"}}
    ]}));
    let web = container("charlie", "web", "web");
    assert!(s.allows("logs.read", &web));
    assert!(s.allows("container.inspect", &web));
    assert!(!s.allows("file.read", &path("charlie", Some("web"), "/tank/web")));
    assert!(!s.allows("logs.read", &container("charlie", "web", "other")));
}

// ---- deny ------------------------------------------------------------------

/// The acceptance case: `@read` on a node and a deny on one path reads every
/// other path (projects created later included) and refuses the subtree and
/// everything beneath it.
#[test]
fn a_path_deny_refuses_the_subtree_and_nothing_else() {
    let s = read_all_but_courier();
    for p in [
        COURIER.to_string(),
        format!("{COURIER}/.env"),
        format!("{COURIER}/profiles/a/.env"),
    ] {
        let t = path("charlie", None, &p);
        assert_eq!(s.decide("file.read", &t), Decision::Denied, "{p}");
        assert!(!s.allows("file.read", &t));
        assert_eq!(s.decide("file.list", &t), Decision::Denied, "{p}");
    }
    for p in [
        "/fast/docker/data/courier2",
        "/fast/docker/data/courier-old/x",
        "/fast/docker/data",
        "/fast/docker/data/jellyfin/config.xml",
    ] {
        let t = path("charlie", Some("jellyfin"), p);
        assert_eq!(s.decide("file.read", &t), Decision::Allowed, "{p}");
    }
    // A project created after the grant is covered like any other.
    assert!(s.allows(
        "file.read",
        &path(
            "charlie",
            Some("brand-new"),
            "/fast/docker/apps/brand-new/compose.yaml"
        ),
    ));
    assert!(s.allows("logs.read", &container("charlie", "brand-new", "brand-new")));
    // The same path on another node is not the denied one.
    assert!(
        !s.allows("file.read", &path("box4", None, COURIER)),
        "no rule on box4"
    );
    // An op outside the class has no allow rule: not a deny.
    assert_eq!(
        s.decide("file.write", &path("charlie", None, COURIER)),
        Decision::NoRule
    );
}

/// A deny wins over every allow rule that covers the target, however many.
#[test]
fn a_deny_wins_over_every_allow_rule() {
    let s = spec(json!({
        "allow": [
            {"ops": ["@read"], "target": {"type": "node", "node": "charlie"}},
            {"ops": ["file.read"], "target": {"type": "path", "node": "charlie", "path": COURIER}},
            {"ops": ["file.read", "file.list"],
             "target": {"type": "project", "node": "charlie", "project": "courier"}},
        ],
        "deny": [{"target": {"type": "path", "node": "charlie", "path": COURIER}}],
    }));
    let t = path("charlie", Some("courier"), &format!("{COURIER}/.env"));
    assert_eq!(s.decide("file.read", &t), Decision::Denied);
    // Beside the denied path, the project's own rule still reads.
    let t = path(
        "charlie",
        Some("courier"),
        "/fast/docker/apps/courier/compose.yaml",
    );
    assert_eq!(s.decide("file.read", &t), Decision::Allowed);
}

/// A project deny refuses the project, its containers and its paths, and
/// only that project.
#[test]
fn a_project_deny_refuses_its_containers_files_and_logs() {
    let s = spec(json!({
        "allow": [{"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}],
        "deny": [{"target": {"type": "project", "node": "charlie", "project": "courier"}}],
    }));
    assert_eq!(
        s.decide("service.list", &project("charlie", "courier")),
        Decision::Denied
    );
    assert_eq!(
        s.decide(
            "logs.read",
            &container("charlie", "courier", "courier-gateway")
        ),
        Decision::Denied
    );
    assert_eq!(
        s.decide(
            "file.read",
            &path("charlie", Some("courier"), "/x/courier/a")
        ),
        Decision::Denied
    );
    assert_eq!(
        s.decide("service.list", &project("charlie", "sonarr")),
        Decision::Allowed
    );
    assert_eq!(
        s.decide("logs.read", &container("charlie", "sonarr", "sonarr")),
        Decision::Allowed
    );
    // The same project name on another node is another project.
    assert_eq!(
        s.decide("service.list", &project("box4", "courier")),
        Decision::NoRule,
        "no rule on box4"
    );
}

/// A container deny refuses that container and not its project or a sibling.
#[test]
fn a_container_deny_refuses_that_container_only() {
    let s = spec(json!({
        "allow": [{"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}],
        "deny": [{"target": {"type": "container", "node": "charlie", "container": "db"}}],
    }));
    assert_eq!(
        s.decide("logs.read", &container("charlie", "app", "db")),
        Decision::Denied
    );
    assert_eq!(
        s.decide("container.inspect", &container("charlie", "app", "db")),
        Decision::Denied
    );
    assert_eq!(
        s.decide("logs.read", &container("charlie", "app", "web")),
        Decision::Allowed
    );
    assert_eq!(
        s.decide("service.list", &project("charlie", "app")),
        Decision::Allowed
    );
}

/// A node deny refuses everything on the node, the node itself included; a
/// dataset deny a dataset prefix and its descendants.
#[test]
fn node_and_dataset_denies() {
    let s = spec(json!({
        "allow": [
            {"ops": ["@read"], "target": {"type": "node", "node": "charlie"}},
            {"ops": ["@read"], "target": {"type": "node", "node": "box4"}},
        ],
        "deny": [
            {"target": {"type": "node", "node": "box4"}},
            {"ops": ["dataset.list", "snapshot.list"],
             "target": {"type": "dataset", "node": "charlie", "prefix": "fast/docker/data/courier"}},
        ],
    }));
    assert_eq!(
        s.decide(
            "node.list",
            &OpTarget::Node {
                node: "box4".into()
            }
        ),
        Decision::Denied
    );
    assert_eq!(
        s.decide("file.read", &path("box4", None, "/a")),
        Decision::Denied
    );
    assert_eq!(
        s.decide(
            "dataset.list",
            &dataset("charlie", "fast/docker/data/courier/profiles")
        ),
        Decision::Denied
    );
    assert_eq!(
        s.decide(
            "dataset.list",
            &dataset("charlie", "fast/docker/data/courier")
        ),
        Decision::Denied
    );
    assert_eq!(
        s.decide(
            "dataset.list",
            &dataset("charlie", "fast/docker/data/courier2")
        ),
        Decision::Allowed
    );
    assert_eq!(
        s.decide(
            "dataset.diff",
            &dataset("charlie", "fast/docker/data/courier")
        ),
        Decision::Allowed,
        "the deny names two ops, not every op"
    );
}

/// A deny listing ops refuses those ops, and a class there refuses its
/// members; the allow rules' other ops are untouched.
#[test]
fn a_deny_lists_ops_or_classes_or_none_for_every_op() {
    let node = json!({"type": "node", "node": "charlie"});
    let p = path("charlie", Some("a"), "/tank/a/x");
    let allow = json!([{"ops": ["@read", "file.edit"], "target": node}]);

    let by_op = spec(json!({"allow": allow, "deny": [
        {"ops": ["file.read"], "target": {"type": "path", "node": "charlie", "path": "/tank/a"}}]}));
    assert_eq!(by_op.decide("file.read", &p), Decision::Denied);
    assert_eq!(by_op.decide("file.list", &p), Decision::Allowed);
    assert_eq!(by_op.decide("file.edit", &p), Decision::Allowed);

    let by_class = spec(json!({"allow": allow, "deny": [
        {"ops": ["@read"], "target": {"type": "path", "node": "charlie", "path": "/tank/a"}}]}));
    assert_eq!(by_class.decide("file.read", &p), Decision::Denied);
    assert_eq!(by_class.decide("file.list", &p), Decision::Denied);
    assert_eq!(
        by_class.decide("file.edit", &p),
        Decision::Allowed,
        "a write is not in @read"
    );

    let every = spec(json!({"allow": allow, "deny": [
        {"ops": [], "target": {"type": "path", "node": "charlie", "path": "/tank/a"}}]}));
    assert_eq!(every.decide("file.read", &p), Decision::Denied);
    assert_eq!(every.decide("file.edit", &p), Decision::Denied);
}

/// A listing cannot treat a node rule as covering a node that carries a deny.
#[test]
fn name_level_queries_see_the_deny_only_where_it_narrows() {
    let s = read_all_but_courier();
    assert!(s.denies_on_node("file.list", "charlie"));
    assert!(!s.denies_on_node("file.list", "box4"));
    assert!(
        s.denies_on_node("file.write", "charlie"),
        "a deny with no ops refuses every op"
    );
    let one_op = spec(json!({
        "allow": [{"ops": ["@read", "file.edit"], "target": {"type": "node", "node": "charlie"}}],
        "deny": [{"ops": ["file.read"], "target": {"type": "path", "node": "charlie", "path": "/a"}}],
    }));
    assert!(one_op.denies_on_node("file.read", "charlie"));
    assert!(
        !one_op.denies_on_node("file.edit", "charlie"),
        "not an op the deny lists"
    );
    // The upper bounds stay as the allow rules make them: a deny only narrows.
    assert!(s.has_op("file.read"));
    assert!(s.nodes_for("file.read").contains("charlie"));
    assert!(s.may_reach_project_paths("file.read", "charlie", "anything"));
    assert!(s.covers_node("dataset.list", "charlie"));
    // A path deny names no project or root.
    assert!(!s.denies_project_scope_on_node("file.read", "charlie"));
    let by_project = spec(json!({
        "allow": [{"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}],
        "deny": [{"target": {"type": "project", "node": "charlie", "project": "courier"}}],
    }));
    assert!(by_project.denies_project_scope_on_node("file.read", "charlie"));
    assert!(!by_project.denies_project_scope_on_node("file.read", "box4"));
    let by_root = spec(json!({
        "allow": [{"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}],
        "deny": [{"target": {"type": "root", "node": "charlie", "root": "docker"}}],
    }));
    assert!(by_root.denies_project_scope_on_node("file.list", "charlie"));
    // A path deny inside a project is tied to it: a path whose project is
    // unknown might fall under it.
    let tied = spec(json!({
        "allow": [{"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}],
        "deny": [{"target": {"type": "path", "node": "charlie", "project": "courier",
                             "path": "/tank/courier/secrets"}}],
    }));
    assert!(tied.denies_project_scope_on_node("file.read", "charlie"));
    assert!(!tied.denies_on_node("dataset.list", "charlie"));
    // Only a dataset or an untied path deny can cover a dataset row.
    let other = spec(json!({
        "allow": [{"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}],
        "deny": [
            {"target": {"type": "container", "node": "charlie", "container": "db"}},
            {"target": {"type": "project", "node": "charlie", "project": "courier"}},
        ],
    }));
    assert!(!other.denies_on_node("dataset.list", "charlie"));
    let by_dataset = spec(json!({
        "allow": [{"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}],
        "deny": [{"target": {"type": "dataset", "node": "charlie", "prefix": "tank/courier"}}],
    }));
    assert!(by_dataset.denies_on_node("dataset.list", "charlie"));
    assert!(by_root.root_rule_nodes("file.read").contains("charlie"));
    assert!(
        read_all_but_courier()
            .root_rule_nodes("file.read")
            .is_empty()
    );
}

/// A deny never makes a call allowed, and one with no allow rule behind it
/// changes nothing.
#[test]
fn a_deny_alone_allows_nothing() {
    let s = spec(json!({
        "allow": [{"ops": ["compose.up"], "target": {"type": "project", "node": "charlie", "project": "a"}}],
        "deny": [{"target": {"type": "path", "node": "charlie", "path": "/x"}}],
    }));
    assert!(!s.allows("file.read", &path("charlie", None, "/y")));
    assert_eq!(
        s.decide("file.read", &path("charlie", None, "/y")),
        Decision::NoRule
    );
    assert!(s.allows("compose.up", &project("charlie", "a")));
}

// ---- validation ------------------------------------------------------------

/// A deny names no global target and no op that no tool performs; it may name
/// what does not exist, and an unknown field or class is refused.
#[test]
fn deny_rules_are_validated() {
    let allow = json!([{"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}]);
    let e = refusal(json!({"allow": allow, "deny": [{"target": {"type": "global"}}]}));
    assert_eq!(e.code(), "deny_target_global");
    assert_eq!(e.index(), Some(0));
    let e = refusal(json!({"allow": allow, "deny": [
        {"target": {"type": "node", "node": "charlie"}},
        {"ops": ["no_such.op"], "target": {"type": "node", "node": "charlie"}},
    ]}));
    assert_eq!(e.code(), "deny_unknown_op");
    assert_eq!(e.index(), Some(1));
    for bad in [
        json!({"allow": allow, "deny": [{"ops": ["@nope"], "target": {"type": "node", "node": "charlie"}}]}),
        json!({"allow": allow, "deny": [{"ops": ["file.*"], "target": {"type": "node", "node": "charlie"}}]}),
        json!({"allow": allow, "deny": [{"ops": ["secret.set"], "target": {"type": "node", "node": "charlie"}}]}),
        json!({"allow": allow, "deny": [{"target": {"type": "path", "node": "charlie", "path": "/a/*"}}]}),
        json!({"allow": allow, "deny": [{"target": {"type": "node", "node": "charlie"}, "extra": 1}]}),
        json!({"allow": allow, "deny": [{"ops": ["file.read"]}]}),
        json!({"allow": allow, "deny": {"target": {"type": "node", "node": "charlie"}}}),
    ] {
        assert!(GrantSpec::parse(bad.clone()).is_err(), "{bad}");
    }
    // What does not exist is no reason to refuse a deny.
    GrantSpec::parse(json!({"allow": allow, "deny": [
        {"target": {"type": "project", "node": "not-a-node", "project": "not-a-project"}},
        {"target": {"type": "path", "node": "charlie", "path": "/does/not/exist"}},
    ]}))
    .unwrap();
}

/// A spec with no deny is stored as it always was, and a deny round-trips.
#[test]
fn a_spec_without_a_deny_keeps_its_text_and_a_deny_roundtrips() {
    let allow = json!([{"ops": ["file.read"], "target": {"type": "node", "node": "charlie"}}]);
    let plain = spec(json!({"allow": allow}));
    assert_eq!(
        spec_text(&plain),
        r#"{"allow":[{"ops":["file.read"],"target":{"type":"node","node":"charlie"}}]}"#
    );
    let empty = spec(json!({"allow": allow, "deny": []}));
    assert_eq!(spec_text(&empty), spec_text(&plain));
    assert_eq!(empty.hash(), plain.hash());

    let v = json!({"allow": allow, "deny": [
        {"ops": ["file.read"], "target": {"type": "path", "node": "charlie", "path": "/a"}},
        {"target": {"type": "project", "node": "charlie", "project": "p"}},
    ]});
    let s = spec(v.clone());
    assert_eq!(serde_json::to_value(&s).unwrap(), v);
    assert_eq!(GrantSpec::from_stored(&spec_text(&s)).unwrap(), s);
    assert_ne!(s.hash(), plain.hash());
}

/// A stored deny keeps loading even when a later build no longer knows an op
/// in it (a deny only narrows), and a stored class keeps loading.
#[test]
fn a_stored_deny_or_class_keeps_loading() {
    let stored = r#"{"allow":[{"ops":["@read"],"target":{"type":"node","node":"charlie"}}],"deny":[{"ops":["gone.op"],"target":{"type":"global"}}]}"#;
    let s = GrantSpec::from_stored(stored).expect("loads");
    assert_eq!(spec_text(&s), stored);
}

// ---- patch, diff, describe, effective --------------------------------------

#[test]
fn a_patch_adds_and_removes_deny_rules() {
    let base = spec(json!({"allow": [
        {"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}]}));
    let courier = json!({"target": {"type": "path", "node": "charlie", "path": COURIER}});
    let patch = |v: serde_json::Value| GrantPatch::parse(v).unwrap();

    let added = base.patched(patch(json!({"add_deny": [courier]}))).unwrap();
    assert_eq!(added.deny.len(), 1);
    // Adding it again changes nothing.
    let twice = added
        .patched(patch(json!({"add_deny": [courier]})))
        .unwrap();
    assert_eq!(twice, added);

    let removed = added
        .patched(patch(json!({"remove_deny": [courier["target"]]})))
        .unwrap();
    assert!(removed.deny.is_empty());
    assert_eq!(
        removed.hash(),
        base.hash(),
        "back to the stored form it began as"
    );

    let e = base
        .patched(patch(json!({"remove_deny": [courier["target"]]})))
        .unwrap_err();
    assert_eq!(e.code(), "patch_deny_not_found");
    assert!(e.is_patch_refusal());
    assert_eq!(e.index(), Some(0));

    // Removal comes first, so a replacement is one patch.
    let replaced = added
        .patched(patch(json!({
            "remove_deny": [courier["target"]],
            "add_deny": [{"ops": ["file.read"], "target": courier["target"]}],
        })))
        .unwrap();
    assert_eq!(replaced.deny.len(), 1);
    assert_eq!(replaced.deny[0].ops.len(), 1);

    // A deny alone is a change; the empty patch is still refused.
    assert_eq!(
        base.patched(patch(json!({}))).unwrap_err().code(),
        "patch_empty"
    );
    // The patched spec is checked as a whole one.
    let e = base
        .patched(patch(json!({"add_deny": [{"target": {"type": "global"}}]})))
        .unwrap_err();
    assert_eq!(e.code(), "deny_target_global");
}

#[test]
fn the_diff_and_the_description_show_classes_and_denies() {
    let before = spec(json!({"allow": [
        {"ops": ["@read"], "target": {"type": "node", "node": "charlie"}}]}));
    let after = read_all_but_courier();
    let diff = diff_specs(Some(&before), &after);
    assert!(diff.added.is_empty() && diff.removed.is_empty());
    assert_eq!(diff.deny_added.len(), 1);
    assert!(diff.deny_removed.is_empty());
    let back = diff_specs(Some(&after), &before);
    assert_eq!(back.deny_removed.len(), 1);
    // A create adds everything, the class as written.
    let create = diff_specs(None, &after);
    assert_eq!(create.added[0].ops, [OpSel::Class(OpClass::Read)]);
    assert_eq!(create.deny_added.len(), 1);
    // No deny field is written when there is none.
    let json = serde_json::to_value(diff_specs(Some(&before), &before)).unwrap();
    assert!(json.get("deny_added").is_none() && json.get("deny_removed").is_none());

    let text = describe(&after);
    assert!(text.contains("class `@read`"), "{text}");
    assert!(text.contains("an op added to it later"), "{text}");
    assert!(text.contains("`file.read`"), "{text}");
    assert!(text.contains("Deny 1: refuses every op"), "{text}");
    assert!(text.contains(COURIER), "{text}");
}

/// The effective view expands a class to the members the rule's target can
/// act on, and shows a deny with `null` for every op.
#[test]
fn the_effective_view_expands_classes() {
    let s = spec(json!({
        "allow": [
            {"ops": ["@read", "compose.restart"], "target": {"type": "container", "node": "charlie", "container": "web"}},
            {"ops": ["@read"], "target": {"type": "global"}},
        ],
        "deny": [
            {"target": {"type": "path", "node": "charlie", "path": COURIER}},
            {"ops": ["@read", "file.read"], "target": {"type": "node", "node": "box4"}},
        ],
    }));
    let e = s.effective();
    let ops = |i: usize| -> Vec<String> {
        e["allow"][i]["ops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap().to_string())
            .collect()
    };
    let container_ops = ops(0);
    assert!(container_ops.contains(&"logs.read".to_string()));
    assert!(container_ops.contains(&"compose.restart".to_string()));
    assert!(
        !container_ops.contains(&"file.read".to_string()),
        "a container rule cannot read files"
    );
    assert!(ops(1).contains(&"changelog.list".to_string()));
    assert!(!ops(1).contains(&"logs.read".to_string()));
    assert!(e["deny"][0]["ops"].is_null());
    assert_eq!(e["deny"][0]["target"]["path"], COURIER);
    let denied: Vec<&str> = e["deny"][1]["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o.as_str().unwrap())
        .collect();
    assert!(denied.contains(&"file.read") && denied.contains(&"logs.read"));
    assert_eq!(
        denied.iter().filter(|o| **o == "file.read").count(),
        1,
        "each op once"
    );
}

/// The schema names the classes with their members and the deny shape.
#[test]
fn the_schema_documents_classes_and_deny() {
    let doc = schema(|_| false, 60);
    assert_eq!(doc["op_classes"][0]["class"], "@read");
    assert!(
        doc["spec"]["deny"]
            .as_str()
            .unwrap()
            .contains("always wins")
    );
    assert!(doc["patch"]["add_deny"].is_string() && doc["patch"]["remove_deny"].is_string());
    for code in [
        "unknown_op_class",
        "deny_target_global",
        "patch_deny_not_found",
    ] {
        assert!(
            doc["constraints"]["refusal_codes"]
                .as_array()
                .unwrap()
                .contains(&json!(code)),
            "{code}"
        );
    }
}
