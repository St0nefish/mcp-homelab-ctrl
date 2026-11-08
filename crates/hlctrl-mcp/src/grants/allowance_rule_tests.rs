//! Rule allowances (`compose`, `exec_privileged`) and the project target's
//! `root`: validation, coverage, patching, the diff and description, the
//! schema, and stored grants written before them.

use super::*;
use serde_json::json;

fn spec(v: serde_json::Value) -> GrantSpec {
    serde_json::from_value(v).unwrap()
}

fn refusal(v: serde_json::Value) -> SpecRefusal {
    GrantSpec::parse(v).unwrap_err()
}

fn project(name: &str) -> serde_json::Value {
    json!({"type": "project", "node": "box4", "project": name})
}

fn rule(target: serde_json::Value, extra: serde_json::Value) -> serde_json::Value {
    let mut r = json!({"ops": ["compose.up"], "target": target});
    for (k, v) in extra.as_object().unwrap() {
        r[k] = v.clone();
    }
    json!({"allow": [r]})
}

/// A spec with allowances, `exec_privileged` and a project root survives
/// the round trip, in the shape it was written.
#[test]
fn a_spec_with_allowances_roundtrips() {
    let v = json!({"allow": [
        {"ops": ["compose.up", "docker.exec"],
         "target": {"type": "project", "node": "box4", "project": "app", "root": "docker"},
         "compose": {"services": ["web"], "networks": ["net-traefik"],
                     "binds": [{"source": "/mnt/media", "mode": "ro"}]},
         "exec_privileged": true},
        {"ops": ["logs.read"], "target": {"type": "node", "node": "box4"},
         "compose": {"log_drivers": ["local"]}},
    ]});
    let s = spec(v.clone());
    assert_eq!(serde_json::to_value(&s).unwrap(), v);
    let text = serde_json::to_string(&s).unwrap();
    assert_eq!(serde_json::from_str::<GrantSpec>(&text).unwrap(), s);
}

/// Every allowance value goes through the helper's newtypes: a wildcard
/// or `ALL` is refused in every list, and an unknown key too.
#[test]
fn allowance_values_are_validated() {
    for compose in [
        json!({"networks": ["net-*"]}),
        json!({"volumes": [{"name": "v?", "mode": "ro"}]}),
        json!({"binds": [{"source": "/srv/[ab]", "mode": "ro"}]}),
        json!({"devices": ["/dev/video*"]}),
        json!({"group_add": ["vid*"]}),
        json!({"security_opt": ["label=*"]}),
        json!({"device_cgroup_rules": ["c *:* rwm"]}),
        json!({"log_drivers": ["j*"]}),
        json!({"image": "ghcr.io/*"}),
        json!({"services": ["we*"], "oom": true}),
    ] {
        let e = refusal(rule(project("app"), json!({"compose": compose.clone()})));
        assert_eq!(e.code(), MALFORMED_SPEC, "{compose}");
        assert!(e.to_string().contains("wildcard"), "{compose}: {e}");
    }
    for compose in [
        json!({"cap_add": ["ALL"]}),
        json!({"cap_add": ["CAP_NET_ADMIN"]}),
        json!({"binds": [{"source": "/srv/../etc", "mode": "ro"}]}),
        json!({"binds": [{"source": "/srv", "mode": "rwx"}]}),
        json!({"socket_proxy": "root"}),
        json!({"networks": "net-a"}),
        json!({"extra": true}),
        json!({"services": ["web", "web"], "oom": true}),
        json!([]),
    ] {
        let e = refusal(rule(project("app"), json!({"compose": compose.clone()})));
        assert_eq!(e.code(), MALFORMED_SPEC, "{compose}: {e}");
    }
}

#[test]
fn allowances_only_where_they_mean_something() {
    let path = json!({"type": "path", "node": "box4", "path": "/srv"});
    let dataset = json!({"type": "dataset", "node": "box4", "prefix": "tank/x"});
    for (ops, target) in [
        (json!(["file.read"]), path),
        (json!(["dataset.list"]), dataset),
        (json!(["changelog.list"]), json!({"type": "global"})),
    ] {
        let e = refusal(json!({"allow": [{"ops": ops, "target": target,
            "compose": {"networks": ["net-a"]}}]}));
        assert_eq!(e.code(), "allowance_target_mismatch", "{e}");
        assert_eq!(e.index(), Some(0));
    }
    let container = json!({"type": "container", "node": "box4", "container": "app-web-1"});
    let e = refusal(
        json!({"allow": [{"ops": ["logs.read"], "target": container.clone(),
        "compose": {"services": ["web"], "networks": ["net-a"]}}]}),
    );
    assert_eq!(e.code(), "allowance_services_on_container", "{e}");
    spec(json!({"allow": [{"ops": ["logs.read"], "target": container,
        "compose": {"networks": ["net-a"]}}]}));
    let e = refusal(rule(project("app"), json!({"compose": {}})));
    assert_eq!(e.code(), "allowance_empty", "{e}");
    let e = refusal(rule(
        project("app"),
        json!({"compose": {"services": ["web"]}}),
    ));
    assert_eq!(e.code(), "allowance_empty", "{e}");
    let e = refusal(rule(project("app"), json!({"exec_privileged": true})));
    assert_eq!(e.code(), "exec_privileged_unused", "{e}");
    let e = refusal(rule(project("app"), json!({"exec_privileged": "yes"})));
    assert_eq!(e.code(), MALFORMED_SPEC, "{e}");
    for code in [
        "allowance_target_mismatch",
        "allowance_services_on_container",
        "allowance_empty",
        "allowance_image_conflict",
        "exec_privileged_unused",
        "secret_mounts_required",
        "patch_allowance_image_conflict",
    ] {
        assert!(REFUSAL_CODES.contains(&code), "{code}");
    }
}

/// A project target with a root covers that root's project only, and the
/// root's paths under the project's directory name, a project there or
/// not yet.
#[test]
fn a_project_rule_with_a_root_covers_its_root_only() {
    let t: Target = serde_json::from_value(
        json!({"type": "project", "node": "box4", "project": "app", "root": "docker"}),
    )
    .unwrap();
    let in_root = |root: Option<&str>| OpTarget::Project {
        node: "box4".into(),
        project: "app".into(),
        root: root.map(str::to_string),
    };
    assert!(t.covers(&in_root(Some("docker"))));
    assert!(!t.covers(&in_root(Some("apps"))));
    assert!(!t.covers(&in_root(None)));
    let container = OpTarget::Container {
        node: "box4".into(),
        project: "app".into(),
        container: "app-web-1".into(),
        root: Some("docker".into()),
    };
    assert!(t.covers(&container));
    let path = |project: Option<&str>, root: &str, rel: &str| OpTarget::Path {
        node: "box4".into(),
        project: project.map(str::to_string),
        path: format!("/tank/{root}/{rel}"),
        root: Some(root.into()),
        rel_in_root: Some(rel.into()),
    };
    assert!(t.covers(&path(Some("app"), "docker", "app/compose.yaml")));
    assert!(t.covers(&path(None, "docker", "app/compose.yaml")));
    assert!(t.covers(&path(None, "docker", "app")));
    assert!(!t.covers(&path(None, "docker", "application/compose.yaml")));
    assert!(!t.covers(&path(None, "docker", "other/app")));
    assert!(!t.covers(&path(None, "apps", "app/compose.yaml")));
    assert!(!t.covers(&path(Some("app"), "apps", "app/compose.yaml")));
    // Without a root a project rule never covers a path in no project.
    let plain: Target = serde_json::from_value(project("app")).unwrap();
    assert!(!plain.covers(&path(None, "docker", "app/compose.yaml")));
    assert!(plain.covers(&in_root(Some("apps"))));

    // Its root is looked up where it lists the op, and the root form of a
    // path reaches it.
    let s = spec(json!({"allow": [{"ops": ["file.write"],
        "target": {"type": "project", "node": "box4", "project": "app", "root": "docker"}}]}));
    assert_eq!(
        s.root_rule_nodes("file.write")
            .into_iter()
            .collect::<Vec<_>>(),
        ["box4"]
    );
    let docker = RootName::parse("docker").unwrap();
    assert!(s.may_reach_root_paths("file.write", "box4", &docker));
    assert!(!s.may_reach_root_paths("file.write", "box4", &RootName::parse("apps").unwrap()));
    // A root rule carrying an allowance needs its root known for any op.
    let s = spec(json!({"allow": [{"ops": ["file.read"],
        "target": {"type": "root", "node": "box4", "root": "docker"},
        "compose": {"networks": ["net-a"]}}]}));
    assert_eq!(
        s.root_rule_nodes("compose.up")
            .into_iter()
            .collect::<Vec<_>>(),
        ["box4"]
    );
}

#[test]
fn patching_unions_allowances() {
    let base = spec(
        json!({"allow": [{"ops": ["compose.up"], "target": project("app"),
        "compose": {"networks": ["net-a"], "image": "nginx"}}]}),
    );
    let p = |v: serde_json::Value| base.patched(GrantPatch::parse(v).unwrap());
    let out = p(
        json!({"add_rules": [{"ops": ["compose.restart", "docker.exec"],
        "target": project("app"), "compose": {"networks": ["net-a", "net-b"], "oom": true},
        "exec_privileged": true}]}),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        json!({"allow": [{"ops": ["compose.up", "compose.restart", "docker.exec"],
            "target": project("app"),
            "compose": {"networks": ["net-a", "net-b"], "oom": true, "image": "nginx"},
            "exec_privileged": true}]})
    );
    // Other services: a rule of its own.
    let out = p(
        json!({"add_rules": [{"ops": ["compose.up"], "target": project("app"),
        "compose": {"services": ["web"], "gpu": true}}]}),
    )
    .unwrap();
    assert_eq!(out.rules().len(), 2);
    // A second image cannot be merged in.
    let e = p(
        json!({"add_rules": [{"ops": ["compose.up"], "target": project("app"),
        "compose": {"image": "httpd"}}]}),
    )
    .unwrap_err();
    assert_eq!(e.code(), "patch_allowance_image_conflict");
    assert!(e.is_patch_refusal());
    assert_eq!(e.index(), Some(0));
}

#[test]
fn the_description_and_the_diff_show_allowances() {
    let before = spec(json!({"allow": [{"ops": ["compose.up"], "target": project("app")}]}));
    let after = spec(json!({"allow": [{"ops": ["compose.up", "compose.oneshot"],
        "target": project("app"),
        "compose": {"services": ["web"], "networks": ["traefik"],
                    "binds": [{"source": "/mnt/media", "mode": "ro"}]},
        "exec_privileged": true}]}));
    let d = describe(&after);
    assert!(
        d.contains("Rule 1: + compose: networks [traefik]; binds [/mnt/media:ro] (services web)"),
        "{d}"
    );
    assert!(
        d.contains("Rule 1: + exec into privileged containers"),
        "{d}"
    );
    assert!(!describe(&before).contains("compose:"));
    let diff = diff_specs(Some(&before), &after);
    assert_eq!(
        serde_json::to_value(&diff.allowance_changes).unwrap(),
        json!([{"target": project("app"), "before": {},
                "after": {"compose": [{"services": ["web"], "networks": ["traefik"],
                                       "binds": [{"source": "/mnt/media", "mode": "ro"}]}],
                          "exec_privileged": true}}])
    );
    assert!(
        diff_specs(Some(&after), &after)
            .allowance_changes
            .is_empty()
    );
    assert!(
        serde_json::to_value(diff_specs(Some(&before), &before))
            .unwrap()
            .get("allowance_changes")
            .is_none()
    );
}

/// The schema names every allowance field the helper's type has, and the
/// new fields of a rule and of a project target.
#[test]
fn the_schema_covers_the_allowance() {
    let doc = schema(|_| false, 60);
    let keys: std::collections::BTreeSet<String> = doc["compose_fields"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let serde_json::Value::Object(every) =
        serde_json::to_value(allowance::tests::every_field()).unwrap()
    else {
        panic!()
    };
    assert_eq!(keys, every.keys().cloned().collect());
    assert!(doc["spec"]["compose"].is_string());
    assert!(doc["spec"]["exec_privileged"].is_string());
    assert!(doc["target_types"]["project"]["fields"]["root"].is_object());
    for (t, admits) in [
        ("project", true),
        ("root", true),
        ("container", true),
        ("node", true),
        ("path", false),
        ("dataset", false),
        ("global", false),
    ] {
        assert_eq!(
            doc["target_types"][t]["allowance"]
                .as_bool()
                .unwrap_or(false),
            admits,
            "{t}"
        );
    }
}

/// A grant stored before rules had allowances loads unchanged: its text
/// re-serializes byte for byte, so the `spec_hash` an update is checked
/// against does not move, and nothing is allowed beyond its ops.
#[tokio::test]
async fn a_stored_grant_from_before_loads_unchanged() {
    let stored = r#"{"allow":[{"ops":["compose.restart","file.read"],"target":{"type":"project","node":"box4","project":"jellyfin"}},{"ops":["file.edit"],"target":{"type":"path","node":"box4","path":"/tank/docker/jellyfin"}},{"ops":["logs.read"],"target":{"type":"container","node":"box4","container":"jellyfin"},"approval":{"logs.read":"required"}},{"ops":["dataset.list"],"target":{"type":"node","node":"box4"}},{"ops":["docker.exec"],"target":{"type":"root","node":"box4","root":"docker"}},{"ops":["changelog.list"],"target":{"type":"global"}}],"approval":{"homelab_compose":"not_required"}}"#;
    let spec = GrantSpec::from_stored(stored).expect("an old spec loads");
    assert_eq!(spec_text(&spec), stored);
    assert_eq!(spec.hash(), spec_sha256(stored));
    assert_eq!(
        spec.hash(),
        "7f4a86884ad0baa40a84c0197bf049d0c2782966a5f294f57d572d1d9e6d8cb8"
    );
    assert!(
        spec.rules()
            .iter()
            .all(|r| r.compose.is_none() && !r.exec_privileged)
    );

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).await.unwrap());
    let grants = GrantStore::new(Arc::clone(&store));
    store
        .call(move |c| {
            c.execute(
                "INSERT INTO grants (id, label, token_sha256, spec, created_at, created_by) \
                 VALUES ('grt_00000000000000aa', 'l', 'x', ?1, 0, 'op')",
                params![stored],
            )?;
            Ok::<_, GrantError>(())
        })
        .await
        .unwrap();
    let g = grants
        .show(&GrantId::parse("grt_00000000000000aa").unwrap())
        .await
        .unwrap();
    assert_eq!(g.spec_hash, spec_sha256(stored));
    assert_eq!(g.spec.hash(), g.spec_hash);
    // Its exec rule now needs `exec_privileged` to reach a privileged
    // container: said once at startup.
    assert_eq!(grants.warn_exec_privileged().await.unwrap(), 1);
}

/// Two rules naming different images that can apply to one service are
/// refused when the spec is written; rules that cannot meet keep their
/// own images; a stored spec with such a pair still loads.
#[test]
fn conflicting_image_pins_are_refused() {
    let r = |target: serde_json::Value, compose: serde_json::Value| json!({"ops": ["compose.up"], "target": target, "compose": compose});
    let node = json!({"type": "node", "node": "box4"});
    let other_node = json!({"type": "project", "node": "box5", "project": "app"});
    let root = |r: &str| json!({"type": "root", "node": "box4", "root": r});
    let in_root =
        |p: &str, r: &str| json!({"type": "project", "node": "box4", "project": p, "root": r});
    let ctr = |c: &str| json!({"type": "container", "node": "box4", "container": c});
    let nginx = json!({"image": "nginx"});
    let httpd = json!({"image": "httpd"});
    let web = |img: &str| json!({"services": ["web"], "image": img});
    let db = |img: &str| json!({"services": ["db"], "image": img});

    for (a, b) in [
        (
            r(project("app"), nginx.clone()),
            r(project("app"), httpd.clone()),
        ),
        (
            r(node.clone(), nginx.clone()),
            r(project("app"), httpd.clone()),
        ),
        (
            r(root("docker"), nginx.clone()),
            r(project("app"), httpd.clone()),
        ),
        (
            r(root("docker"), nginx.clone()),
            r(in_root("app", "docker"), httpd.clone()),
        ),
        (
            r(project("app"), web("nginx")),
            r(project("app"), web("httpd")),
        ),
        (
            r(ctr("app-web-1"), nginx.clone()),
            r(project("app"), web("httpd")),
        ),
        (
            r(ctr("app-web-1"), nginx.clone()),
            r(ctr("app-web-1"), httpd.clone()),
        ),
        (
            r(ctr("app-web-1"), nginx.clone()),
            r(ctr("app-web-2"), httpd.clone()),
        ),
    ] {
        let e = refusal(json!({"allow": [a.clone(), b.clone()]}));
        assert_eq!(e.code(), "allowance_image_conflict", "{a} {b}: {e}");
        assert_eq!(e.index(), Some(1), "{a} {b}");
    }
    for (a, b) in [
        (
            r(project("app"), nginx.clone()),
            r(project("api"), httpd.clone()),
        ),
        (
            r(project("app"), nginx.clone()),
            r(other_node.clone(), httpd.clone()),
        ),
        (
            r(root("docker"), nginx.clone()),
            r(root("media"), httpd.clone()),
        ),
        (
            r(root("docker"), nginx.clone()),
            r(in_root("app", "media"), httpd.clone()),
        ),
        (
            r(in_root("app", "docker"), nginx.clone()),
            r(in_root("app", "media"), httpd.clone()),
        ),
        (
            r(project("app"), web("nginx")),
            r(project("app"), db("httpd")),
        ),
        (
            r(project("app"), nginx.clone()),
            r(project("app"), web("httpd")),
        ),
        (
            r(ctr("app-web-1"), nginx.clone()),
            r(project("app"), httpd.clone()),
        ),
        (
            r(project("app"), nginx.clone()),
            r(project("app"), nginx.clone()),
        ),
    ] {
        spec(json!({"allow": [a, b]}));
    }

    // A patch that appends a conflicting rule is refused by the same check.
    let base = spec(json!({"allow": [r(project("app"), web("nginx"))]}));
    let e = base
        .patched(GrantPatch::parse(json!({"add_rules": [r(node.clone(), web("httpd"))]})).unwrap())
        .unwrap_err();
    assert_eq!(e.code(), "allowance_image_conflict");
    assert!(!e.is_patch_refusal());

    // Stored before the check: it still loads.
    let stored = json!({"allow": [r(project("app"), nginx), r(project("app"), httpd)]});
    GrantSpec::from_stored(&stored.to_string()).unwrap();
}
