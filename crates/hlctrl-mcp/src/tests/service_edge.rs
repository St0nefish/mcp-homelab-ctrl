//! `homelab_service_create`, `homelab_service_list`,
//! `homelab_service_update` and
//! `homelab_service_remove` at the MCP edge,
//! over a lab node (`hlctrl_core::lifecycle::lab`): the operator's create
//! runs unasked and is logged, new risky compose content asks (and a
//! decline writes nothing), a grant creates inside its project only, its
//! dataset data needs a `dataset.create` rule, and the list reads back. The
//! update is tested the same way: the operator's change runs unasked, the
//! preflight writes nothing and its digest is checked, risky content asks
//! (including a change that only edits the file, which is asked the same way),
//! a grant changes only its own project, a tenant is refused a project whose
//! render holds a standards error, and `apply: false` runs no compose verb.

use approval::elicit::Answer;
use hlctrl_core::lifecycle::lab::Lab;
use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{ItemStatus, RenderItem};

use super::*;

fn lab_server(lab: &Lab, tmp: &std::path::Path) -> HomelabServer {
    let state = lab.state_repo(tmp);
    let mut server = test_server(&state, Arc::new(lab.h.clone()));
    server.policy =
        policy::SharedPolicy::new(policy::PolicyConfig::from_yaml(Lab::STANDARDS_YAML).unwrap());
    server
}

fn args<T: serde::de::DeserializeOwned>(v: Value) -> Parameters<T> {
    Parameters(serde_json::from_value(v).expect("tool arguments"))
}

fn statuses(out: &Value) -> Vec<(String, String)> {
    out["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            (
                s["id"].as_str().unwrap_or_default().to_string(),
                s["status"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

fn create_args(extra: Value) -> Value {
    let mut v = json!({
        "node": "box4", "project": "media", "reason": "add the api",
        "service": {"name": "api", "image": "nginx:latest", "healthcheck": "true"},
    });
    if let (Value::Object(m), Value::Object(e)) = (&mut v, extra) {
        m.extend(e);
    }
    v
}

fn compose_text(lab: &Lab) -> String {
    std::fs::read_to_string(lab.apps().join("media/compose.yaml")).unwrap()
}

#[tokio::test]
async fn the_operators_create_runs_unasked_and_is_logged() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let (Json(out), asked) = in_asking_session(
        "homelab_service_create",
        &[],
        server.homelab_service_create(args(create_args(json!({
            "start": true,
            "data": [{"name": "config", "mount": "/config"}],
        })))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert!(asked.is_empty(), "{asked:?}");
    let st = statuses(&out);
    assert!(st.iter().all(|(_, s)| s == "done"), "{out}");
    assert!(st.iter().any(|(id, _)| id == "up"), "{out}");
    assert!(lab.apps().join("media/config").is_dir());
    assert!(compose_text(&lab).contains("  api:\n"));
    assert_eq!(out["changelog"]["logged"], true, "{out}");
    assert_eq!(Lab::landed(tmp.path()).len(), 1);
}

#[tokio::test]
async fn the_preflight_writes_nothing_and_logs_nothing() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let before = compose_text(&lab);
    let Json(out) = server
        .homelab_service_create(args(create_args(json!({"preflight": true}))))
        .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert!(statuses(&out).iter().all(|(_, s)| s == "not_run"), "{out}");
    assert!(
        out["plan_digest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:")),
        "{out}"
    );
    assert_eq!(compose_text(&lab), before);
    assert!(Lab::landed(tmp.path()).is_empty());
}

#[tokio::test]
async fn new_risky_content_asks_and_a_decline_writes_nothing() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().candidate_items = vec![RenderItem {
        service: Some("api".into()),
        item: Item::Privileged,
        elevated: true,
        rule: "privileged".into(),
        status: ItemStatus::New,
    }];
    let before = compose_text(&lab);
    let (Json(out), asked) = in_asking_session(
        "homelab_service_create",
        &[Answer::Declined],
        server.homelab_service_create(args(create_args(json!({})))),
    )
    .await;
    assert_eq!(out.0["error"], "approval_declined", "{}", out.0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(asked[0].contains("privileged"), "{}", asked[0]);
    assert_eq!(compose_text(&lab), before);
    assert!(Lab::landed(tmp.path()).is_empty());
    // Approved, it runs.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_create",
        &[Answer::Approved],
        server.homelab_service_create(args(create_args(json!({})))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(asked.len(), 1);
    assert!(compose_text(&lab).contains("  api:\n"));
}

#[tokio::test]
async fn a_grant_creates_in_its_project_only_and_its_dataset_data_needs_a_rule() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    // A project the owner made the normal way, which meets the standards
    // (a tenant is refused a write that leaves an error finding).
    let Json(out) = server
        .homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r",
            "scaffold": {"services": [{"name": "web", "image": "nginx:latest",
                                       "healthcheck": "true"}]}})))
        .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    let photos = || std::fs::read_to_string(lab.apps().join("photos/compose.yaml")).unwrap();
    let media = json!({"ops": ["service.create", "service.list"],
        "target": {"type": "project", "node": "box4", "project": "photos"}});
    let tenant = grant_with(json!({"allow": [media.clone()]}));
    // Outside its project.
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_service_create(args(create_args(json!({"project": "media"})))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    // Dataset data with no dataset.create rule.
    let creates = lab.h.calls_of(Method::ZfsCreate).len();
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_service_create(args(create_args(json!({
            "project": "photos",
            "data": [{"name": "db", "storage": "dataset", "mount": "/db"}],
        })))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert_eq!(lab.h.calls_of(Method::ZfsCreate).len(), creates);
    assert!(!photos().contains("  api:\n"));
    assert!(!compose_text(&lab).contains("  api:\n"));
    // Inside it, a directory: created, never asked.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_create",
        &[],
        principal::scope(
            tenant.clone(),
            server.homelab_service_create(args(create_args(json!({
                "project": "photos",
                "data": [{"name": "config", "mount": "/config"}],
            })))),
        ),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    assert!(photos().contains("  api:\n"));
    // With a dataset.create rule, its dataset data is made.
    let with_ds = grant_with(json!({"allow": [media, {"ops": ["dataset.create"],
        "target": {"type": "node", "node": "box4"}}]}));
    let mut second = create_args(json!({
        "project": "photos",
        "data": [{"name": "db", "storage": "dataset", "mount": "/db"}],
    }));
    second["service"]["name"] = json!("worker");
    let Json(out) = principal::scope(with_ds, server.homelab_service_create(args(second))).await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(lab.st().datasets.contains_key("tank/apps/photos/db"));
    // It lists its own project's services.
    let Json(out) = principal::scope(
        tenant,
        server.homelab_service_list(args(json!({"node": "box4", "project": "photos"}))),
    )
    .await;
    let names: Vec<&str> = out.0["services"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(names.contains(&"api"), "{}", out.0);
    assert!(names.contains(&"worker"), "{}", out.0);
}

#[tokio::test]
async fn the_list_reports_temporary_and_data() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let mut a = create_args(json!({
        "data": [{"name": "db", "storage": "dataset", "mount": "/db"}],
    }));
    a["service"]["temporary"] = json!(true);
    let Json(out) = server.homelab_service_create(args(a)).await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    let Json(out) = server
        .homelab_service_list(args(json!({"node": "box4", "project": "media"})))
        .await;
    let out = out.0;
    let api = out["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "api")
        .unwrap_or_else(|| panic!("{out}"));
    assert_eq!(api["temporary"], true, "{out}");
    assert_eq!(api["data"][0]["storage"], "dataset", "{out}");
}

// ---------------------------------------------------------------------------
// homelab_service_remove
// ---------------------------------------------------------------------------

/// `media` with a second service `api`, its data directory `config`,
/// started, made the normal way.
async fn with_api(server: &HomelabServer, lab: &Lab) {
    let Json(out) = server
        .homelab_service_create(args(create_args(json!({
            "start": true,
            "data": [{"name": "config", "mount": "/config",
                      "files": [{"path": "app.yaml", "content": "a: 1\n"}]}],
        }))))
        .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(lab.apps().join("media/config/app.yaml").is_file());
}

fn remove_args(extra: Value) -> Value {
    let mut v = json!({"node": "box4", "project": "media", "service": "api",
                       "reason": "drop the api"});
    if let (Value::Object(m), Value::Object(e)) = (&mut v, extra) {
        m.extend(e);
    }
    v
}

#[tokio::test]
async fn the_remove_preflight_returns_the_plan_and_its_digest() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    with_api(&server, &lab).await;
    let landed = Lab::landed(tmp.path()).len();
    let before = compose_text(&lab);
    let Json(out) = server
        .homelab_service_remove(args(remove_args(json!({"preflight": true}))))
        .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["lifecycle"], "service_remove");
    assert!(statuses(&out).iter().all(|(_, s)| s == "not_run"), "{out}");
    assert!(
        out["plan_digest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:")),
        "{out}"
    );
    assert!(
        out["removed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["kind"] == "bind_dir" && i["name"] == "config"),
        "{out}"
    );
    assert_eq!(compose_text(&lab), before);
    assert_eq!(
        Lab::landed(tmp.path()).len(),
        landed,
        "a preflight logs nothing"
    );
    // A digest that is not the plan's is refused before anything is asked.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_remove",
        &[],
        server.homelab_service_remove(args(remove_args(
            json!({"plan_digest": format!("sha256:{}", "0".repeat(64))}),
        ))),
    )
    .await;
    assert_eq!(out.0["rule"], "lifecycle:plan_changed", "{}", out.0);
    assert!(asked.is_empty());
    assert_eq!(compose_text(&lab), before);
}

/// The apply always asks, listing every step with the irreversible ones
/// flagged; a decline removes nothing; approved, it runs and is logged.
#[tokio::test]
async fn the_remove_asks_and_a_decline_removes_nothing() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    with_api(&server, &lab).await;
    let landed = Lab::landed(tmp.path()).len();
    let Json(pre) = server
        .homelab_service_remove(args(remove_args(json!({"preflight": true}))))
        .await;
    let digest = pre.0["plan_digest"].clone();
    let before = compose_text(&lab);
    let (Json(out), asked) = in_asking_session(
        "homelab_service_remove",
        &[Answer::Declined],
        server.homelab_service_remove(args(remove_args(json!({"plan_digest": digest})))),
    )
    .await;
    assert_eq!(out.0["error"], "approval_declined", "{}", out.0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(
        asked[0].contains("Remove service api from project media"),
        "{}",
        asked[0]
    );
    assert!(asked[0].contains("compose stop media api"), "{}", asked[0]);
    assert_eq!(compose_text(&lab), before);
    assert!(lab.apps().join("media/config").is_dir());
    assert_eq!(Lab::landed(tmp.path()).len(), landed);
    let (Json(out), asked) = in_asking_session(
        "homelab_service_remove",
        &[Answer::Approved],
        server.homelab_service_remove(args(remove_args(json!({"plan_digest": digest})))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(asked.len(), 1);
    assert!(!compose_text(&lab).contains("  api:"));
    assert!(!lab.apps().join("media/config").exists());
    assert!(!lab.st().containers.iter().any(|c| c.name == "media-api"));
    assert_eq!(out["post_state"]["service_exists"], false, "{out}");
    assert_eq!(out["changelog"]["logged"], true, "{out}");
    assert_eq!(Lab::landed(tmp.path()).len(), landed + 1);
}

/// A grant removes a service of its own project, never asked; one of
/// another project is forbidden.
#[tokio::test]
async fn a_grant_removes_in_its_project_only() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let Json(out) = server
        .homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r",
            "scaffold": {"services": [{"name": "web", "image": "nginx:latest",
                                       "healthcheck": "true"}]}})))
        .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    let Json(out) = server
        .homelab_service_create(args(create_args(json!({"project": "photos"}))))
        .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    with_api(&server, &lab).await;
    let photos = || std::fs::read_to_string(lab.apps().join("photos/compose.yaml")).unwrap();
    let tenant = grant_with(
        json!({"allow": [{"ops": ["service.remove", "service.remove_preflight"],
        "target": {"type": "project", "node": "box4", "project": "photos"}}]}),
    );
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_service_remove(args(remove_args(json!({})))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert!(compose_text(&lab).contains("  api:"));
    let (Json(out), asked) = in_asking_session(
        "homelab_service_remove",
        &[],
        principal::scope(
            tenant,
            server.homelab_service_remove(args(remove_args(json!({"project": "photos"})))),
        ),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    assert!(!photos().contains("  api:"), "{}", photos());
    assert!(photos().contains("  web:"));
}

/// A container whose service the compose file no longer defines (an orphan)
/// is removed by this tool: the operator is asked as for any removal, and a
/// grant does it inside its own project and is refused outside it.
#[tokio::test]
async fn an_orphan_is_removed_on_both_sides_of_the_grant_line() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let orphan = |project: &str, name: &str| {
        let mut st = lab.st();
        st.containers.push(hlctrl_core::lifecycle::lab::Ctr {
            name: name.into(),
            project: project.into(),
            service: "old".into(),
            running: false,
            labels: Default::default(),
        });
    };
    orphan("media", "media-old");
    // A volume only that orphan mounts.
    let volume = |project: &str| {
        lab.st()
            .volumes
            .push(hlctrl_core::lifecycle::lab::LabVolume {
                name: format!("{project}_old"),
                project: project.into(),
                users: vec![format!("{project}-old")],
            });
    };
    volume("media");
    let landed = Lab::landed(tmp.path()).len();
    let before = compose_text(&lab);
    let Json(pre) = server
        .homelab_service_remove(args(remove_args(
            json!({"preflight": true, "service": "old"}),
        )))
        .await;
    assert!(pre.0.get("error").is_none(), "{}", pre.0);
    assert_eq!(
        statuses(&pre.0),
        vec![
            ("orphan_rm:media-old".to_string(), "not_run".to_string()),
            ("volume:media_old".to_string(), "not_run".to_string()),
            ("verify".to_string(), "not_run".to_string())
        ]
    );
    assert!(
        pre.0["removed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["kind"] == "orphan_container" && i["name"] == "media-old"),
        "{}",
        pre.0
    );
    assert_eq!(compose_text(&lab), before);
    assert_eq!(Lab::landed(tmp.path()).len(), landed);
    // Declined: the container stays.
    let digest = pre.0["plan_digest"].clone();
    let (Json(out), asked) = in_asking_session(
        "homelab_service_remove",
        &[Answer::Declined],
        server.homelab_service_remove(args(remove_args(
            json!({"service": "old", "plan_digest": digest}),
        ))),
    )
    .await;
    assert_eq!(out.0["error"], "approval_declined", "{}", out.0);
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0].contains("orphan container media-old"),
        "{}",
        asked[0]
    );
    assert!(lab.st().containers.iter().any(|c| c.name == "media-old"));
    // Approved: it is gone, the file is untouched, and the call is logged.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_remove",
        &[Answer::Approved],
        server.homelab_service_remove(args(remove_args(
            json!({"service": "old", "plan_digest": digest}),
        ))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(asked.len(), 1);
    assert!(!lab.st().containers.iter().any(|c| c.name == "media-old"));
    assert!(lab.st().volumes.is_empty());
    assert_eq!(compose_text(&lab), before);
    assert_eq!(out.0["post_state"]["ok"], true, "{}", out.0);
    assert_eq!(out.0["changelog"]["logged"], true, "{}", out.0);
    assert_eq!(Lab::landed(tmp.path()).len(), landed + 1);

    // A grant: its own project only, never asked.
    let Json(out) = server
        .homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r",
            "scaffold": {"services": [{"name": "web", "image": "nginx:latest",
                                       "healthcheck": "true"}]}})))
        .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    orphan("photos", "photos-old");
    orphan("media", "media-old");
    volume("photos");
    let tenant = grant_with(
        json!({"allow": [{"ops": ["service.remove", "service.remove_preflight"],
        "target": {"type": "project", "node": "box4", "project": "photos"}}]}),
    );
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_service_remove(args(remove_args(json!({"service": "old"})))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert!(lab.st().containers.iter().any(|c| c.name == "media-old"));
    let (Json(out), asked) = in_asking_session(
        "homelab_service_remove",
        &[],
        principal::scope(
            tenant,
            server.homelab_service_remove(args(remove_args(
                json!({"project": "photos", "service": "old"}),
            ))),
        ),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    assert!(!lab.st().containers.iter().any(|c| c.name == "photos-old"));
    assert!(lab.st().containers.iter().any(|c| c.name == "media-old"));
    // The volume is the operator's to remove.
    assert!(lab.st().volumes.iter().any(|v| v.name == "photos_old"));
    assert!(
        out.0["left_for_you"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["what"].as_str().unwrap().contains("photos_old")),
        "{}",
        out.0
    );
}

/// `fragment: true` at the tool edge: the service lands in its own fragment
/// and the project's compose file only gains the `include:` entry — for the
/// operator, and for a grant inside its own project. Outside its project the
/// grant is refused as ever, and nothing is written.
#[tokio::test]
async fn a_fragment_create_writes_the_fragment_on_both_edges() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    // A project the owner made the normal way, which meets the standards.
    let Json(out) = server
        .homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r",
            "scaffold": {"services": [{"name": "web", "image": "nginx:latest",
                                       "healthcheck": "true"}]}})))
        .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    let photos = || std::fs::read_to_string(lab.apps().join("photos/compose.yaml")).unwrap();
    // The operator's call.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_create",
        &[],
        server.homelab_service_create(args(create_args(json!({"fragment": true})))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert!(asked.is_empty(), "{asked:?}");
    assert!(statuses(&out).iter().all(|(_, s)| s == "done"), "{out}");
    assert!(
        statuses(&out).iter().any(|(id, _)| id == "fragment"),
        "{out}"
    );
    let frag = std::fs::read_to_string(lab.apps().join("media/api.compose.yaml")).unwrap();
    assert!(frag.contains("services:\n  api:\n"), "{frag}");
    assert!(frag.contains("  net-media:\n"), "{frag}");
    let main = compose_text(&lab);
    let abs = lab.apps().join("media/api.compose.yaml");
    assert!(
        main.contains(&format!("include:\n  - {}\n", abs.display())),
        "{main}"
    );
    assert!(!main.contains("  api:\n"), "{main}");
    // A grant, in its own project.
    let media = json!({"ops": ["service.create"],
        "target": {"type": "project", "node": "box4", "project": "photos"}});
    let tenant = grant_with(json!({"allow": [media]}));
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_service_create(args(create_args(json!({
            "project": "photos",
            "fragment": true,
        })))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(
        std::fs::read_to_string(lab.apps().join("photos/api.compose.yaml"))
            .unwrap()
            .contains("services:\n  api:\n")
    );
    let abs = lab.apps().join("photos/api.compose.yaml");
    assert!(photos().contains(&format!("include:\n  - {}\n", abs.display())));
    // Outside its project: refused, and no fragment appears.
    let Json(out) = principal::scope(
        tenant,
        server.homelab_service_create(args(create_args(json!({
            "project": "media",
            "fragment": true,
        })))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert_eq!(compose_text(&lab), main);
}

// ---------------------------------------------------------------------------
// homelab_service_update
// ---------------------------------------------------------------------------

/// `media`'s one service `web`, whose image the tests move.
fn update_args(extra: Value) -> Value {
    let mut v = json!({
        "node": "box4", "project": "media", "service": "web",
        "reason": "retune the web", "restart": "always",
    });
    if let (Value::Object(m), Value::Object(e)) = (&mut v, extra) {
        m.extend(e);
    }
    v
}

/// A clean project made the normal way (`web` with its healthcheck), so a
/// grant's write is not refused by a finding the owner left.
async fn with_photos(server: &HomelabServer, lab: &Lab) {
    let Json(out) = server
        .homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r",
            "scaffold": {"services": [{"name": "web", "image": "nginx:latest",
                                       "healthcheck": "true"}]}})))
        .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(lab.apps().join("photos/compose.yaml").is_file());
}

fn photos_text(lab: &Lab) -> String {
    std::fs::read_to_string(lab.apps().join("photos/compose.yaml")).unwrap()
}

/// The operator's change runs unasked: the file is edited in place (the
/// service's own keys, nothing else moved), the service is brought up to it,
/// and the call is logged.
#[tokio::test]
async fn an_update_runs_unasked_and_is_logged() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[],
        server.homelab_service_update(args(update_args(json!({
            "environment": {"TZ": "UTC"},
        })))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert!(asked.is_empty(), "{asked:?}");
    let st = statuses(&out);
    assert!(st.iter().all(|(_, s)| s == "done"), "{out}");
    assert!(st.iter().any(|(id, _)| id == "up"), "{out}");
    let text = compose_text(&lab);
    assert!(text.contains("    restart: always\n"), "{text}");
    assert!(text.contains("TZ: \"UTC\""), "{text}");
    assert!(text.contains("  web:\n    image: nginx:latest\n"), "{text}");
    assert_eq!(out["post_state"]["rendered"], true, "{out}");
    assert_eq!(out["changelog"]["logged"], true, "{out}");
    assert_eq!(Lab::landed(tmp.path()).len(), 1);
}

/// The preflight prints the plan and its digest, writes nothing and logs
/// nothing; a digest that is not the plan's is refused before anything is
/// asked, and the same call with the right digest runs.
#[tokio::test]
async fn the_update_preflight_writes_nothing_and_its_digest_is_checked() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let before = compose_text(&lab);
    let Json(out) = server
        .homelab_service_update(args(update_args(json!({"preflight": true}))))
        .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["lifecycle"], "service_update", "{out}");
    assert_eq!(out["outcome"], "planned", "{out}");
    assert!(statuses(&out).iter().all(|(_, s)| s == "not_run"), "{out}");
    let digest = out["plan_digest"]
        .as_str()
        .filter(|d| d.starts_with("sha256:"))
        .unwrap_or_else(|| panic!("{out}"))
        .to_string();
    assert_eq!(compose_text(&lab), before);
    assert!(Lab::landed(tmp.path()).is_empty());
    // A stale digest is refused, unasked and unwritten.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[],
        server.homelab_service_update(args(update_args(json!({
            "plan_digest": format!("sha256:{}", "0".repeat(64)),
        })))),
    )
    .await;
    assert_eq!(out.0["rule"], "lifecycle:plan_changed", "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(compose_text(&lab), before);
    // The plan's own digest applies it.
    let Json(out) = server
        .homelab_service_update(args(update_args(json!({"plan_digest": digest}))))
        .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(compose_text(&lab).contains("    restart: always\n"));
}

/// A change that adds compose content no baseline holds asks once, listing
/// every step; a decline writes nothing, and approved it runs and the items
/// join the project's baseline.
#[tokio::test]
async fn an_update_that_adds_risky_content_asks_and_a_decline_writes_nothing() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().candidate_items = vec![RenderItem {
        service: Some("web".into()),
        item: Item::Privileged,
        elevated: true,
        rule: "privileged".into(),
        status: ItemStatus::New,
    }];
    let before = compose_text(&lab);
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Declined],
        server.homelab_service_update(args(update_args(json!({})))),
    )
    .await;
    assert_eq!(out.0["error"], "approval_declined", "{}", out.0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(asked[0].contains("privileged"), "{}", asked[0]);
    assert!(asked[0].contains("Change service web"), "{}", asked[0]);
    assert_eq!(compose_text(&lab), before);
    assert!(Lab::landed(tmp.path()).is_empty());
    // Approved, it runs.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Approved],
        server.homelab_service_update(args(update_args(json!({})))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(compose_text(&lab).contains("    restart: always\n"));
}

/// A grant changes a service of its own project and is never asked; another
/// project is `forbidden_by_grant`, and nothing of it is written.
#[tokio::test]
async fn a_grant_updates_in_its_project_only() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    with_photos(&server, &lab).await;
    let ops = json!({"ops": ["service.update", "service.update_preflight"],
        "target": {"type": "project", "node": "box4", "project": "photos"}});
    let tenant = grant_with(json!({"allow": [ops]}));
    // Outside its project.
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_service_update(args(update_args(json!({})))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert!(!compose_text(&lab).contains("    restart: always\n"));
    // Inside it: applied, never asked. The pinned image exercises the
    // standards at this edge: a tenant is refused a write whose `image:` line
    // has no comment, so the update must write one.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[],
        principal::scope(
            tenant,
            server.homelab_service_update(args(update_args(json!({
                "project": "photos",
                "image": "nginx:alpine",
                "pin_reason": "the site needs the alpine build",
                "environment": {"TZ": "UTC"},
            })))),
        ),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    let text = photos_text(&lab);
    assert!(text.contains("    restart: always\n"), "{text}");
    assert!(
        text.contains("    image: nginx:alpine  # the site needs the alpine build\n"),
        "{text}"
    );
    assert!(text.contains("TZ: \"UTC\""), "{text}");
}

/// A tenant is refused a change to a project whose render holds a standards
/// error, and the file is not touched. The same change by the operator is
/// warned of, not refused.
#[tokio::test]
async fn a_tenant_is_refused_a_project_with_a_standards_error() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    // `media`'s `web` has no healthcheck: an error finding of the standards.
    let tenant = grant_with(json!({"allow": [{"ops": ["service.update"],
        "target": {"type": "project", "node": "box4", "project": "media"}}]}));
    let before = compose_text(&lab);
    let Json(out) = principal::scope(
        tenant,
        server.homelab_service_update(args(update_args(json!({})))),
    )
    .await;
    assert_eq!(out.0["error"], "denied", "{}", out.0);
    assert_eq!(out.0["rule"], "standards", "{}", out.0);
    assert_eq!(compose_text(&lab), before);
    // The same change by the operator is not refused: the finding is the
    // owner's, and the change is made.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[],
        server.homelab_service_update(args(update_args(json!({})))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    assert!(compose_text(&lab).contains("    restart: always\n"));
}

/// `apply: false` edits the file and runs no compose verb, and a change with
/// nothing risky in it is not asked; a call that asks for nothing the file
/// already says writes nothing and skips every step.
#[tokio::test]
async fn an_update_can_edit_the_file_without_touching_the_containers() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[],
        server.homelab_service_update(args(update_args(json!({"apply": false})))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert!(asked.is_empty(), "a plain change is not asked: {asked:?}");
    let st = statuses(&out);
    assert!(
        st.iter().any(|(id, s)| id == "compose" && s == "done"),
        "{out}"
    );
    assert!(
        st.iter().any(|(id, s)| id == "verify" && s == "done"),
        "{out}"
    );
    assert!(!st.iter().any(|(id, _)| id == "up"), "{out}");
    assert!(compose_text(&lab).contains("    restart: always\n"));
    assert!(lab.st().compose.is_empty(), "no compose verb ran");
    // The same change again: the file already says it, so nothing is written.
    let landed = Lab::landed(tmp.path()).len();
    let Json(out) = server
        .homelab_service_update(args(update_args(json!({"apply": false}))))
        .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert!(statuses(&out).iter().all(|(_, s)| s == "skipped"), "{out}");
    assert_eq!(Lab::landed(tmp.path()).len(), landed + 1);
}

/// A service the owner keeps in its own include fragment is edited there:
/// the fragment is written, the project's compose file is not, and a grant's
/// write is judged on the render with the fragment in place.
#[tokio::test]
async fn an_update_edits_the_fragment_a_service_lives_in() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    with_photos(&server, &lab).await;
    let Json(out) = server
        .homelab_service_create(args(create_args(json!({
            "project": "photos",
            "fragment": true,
        }))))
        .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    let frag = lab.apps().join("photos/api.compose.yaml");
    let before = std::fs::read_to_string(&frag).unwrap();
    let main = photos_text(&lab);
    let tenant = grant_with(json!({"allow": [{"ops": ["service.update"],
        "target": {"type": "project", "node": "box4", "project": "photos"}}]}));
    let Json(out) = principal::scope(
        tenant,
        server.homelab_service_update(args(update_args(json!({
            "project": "photos",
            "service": "api",
        })))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    let after = std::fs::read_to_string(&frag).unwrap();
    assert!(after.contains("    restart: always\n"), "{after}");
    assert_ne!(before, after);
    // The project's own compose file is untouched: only the fragment moved.
    assert_eq!(photos_text(&lab), main);
}

/// `apply: false` is the same change to the compose file, so the ask applies to
/// it too: this server's own project asks the owner even though nothing is
/// started, and a grant is refused the project outright.
#[tokio::test]
async fn an_apply_false_change_asks_what_an_applied_one_asks() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let mut server = lab_server(&lab, tmp.path());
    server.self_identity = Some(SelfIdentity {
        project: "media".into(),
        node: "box4".into(),
        service: None,
    });
    let before = compose_text(&lab);
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Declined],
        server.homelab_service_update(args(update_args(json!({"apply": false})))),
    )
    .await;
    assert_eq!(out.0["error"], "approval_declined", "{}", out.0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(asked[0].contains("own compose project"), "{}", asked[0]);
    assert_eq!(compose_text(&lab), before, "a decline writes nothing");
    assert!(Lab::landed(tmp.path()).is_empty(), "nothing ran");
    // Approved: the file changes, and no container is touched.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Approved],
        server.homelab_service_update(args(update_args(json!({"apply": false})))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(compose_text(&lab).contains("    restart: always\n"));
    assert!(lab.st().compose.is_empty(), "apply is false");
    // A grant is contained here rather than asked: it may not change what this
    // server runs with, whatever the call would have written.
    let tenant = grant_with(json!({"allow": [{"ops": ["service.update"],
        "target": {"type": "project", "node": "box4", "project": "media"}}]}));
    let Json(out) = principal::scope(
        tenant,
        server.homelab_service_update(args(update_args(json!({"apply": false})))),
    )
    .await;
    assert_eq!(out.0["error"], "self_target", "{}", out.0);
}

/// A change that adds compose content no baseline holds asks even when it only
/// edits the file: the item is in the file this call writes, and a decline
/// leaves the file as it was.
#[tokio::test]
async fn an_apply_false_change_that_adds_risky_content_asks() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().candidate_items = vec![RenderItem {
        service: Some("web".into()),
        item: Item::Privileged,
        elevated: true,
        rule: "privileged".into(),
        status: ItemStatus::New,
    }];
    let before = compose_text(&lab);
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Declined],
        server.homelab_service_update(args(update_args(json!({"apply": false})))),
    )
    .await;
    assert_eq!(out.0["error"], "approval_declined", "{}", out.0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(asked[0].contains("privileged"), "{}", asked[0]);
    assert_eq!(compose_text(&lab), before, "a decline writes nothing");
    assert!(Lab::landed(tmp.path()).is_empty());
    // Approved, the file is written and still no container is touched.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Approved],
        server.homelab_service_update(args(update_args(json!({"apply": false})))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(compose_text(&lab).contains("    restart: always\n"));
    assert!(lab.st().compose.is_empty(), "apply is false");
}

/// A call that changes nothing and applies nothing is asked nothing, even on
/// this server's own project: it writes no file and runs no `up`, so there is
/// no change for the owner to weigh. An edit to the own project is still asked
/// (`self_target`), and so is a no-op that applies, because the `up` runs. A
/// harmless edit somewhere else is asked nothing at all.
#[tokio::test]
async fn a_service_update_asks_only_when_it_changes_something() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let mut server = lab_server(&lab, tmp.path());
    server.self_identity = Some(SelfIdentity {
        project: "media".into(),
        node: "box4".into(),
        service: None,
    });
    with_photos(&server, &lab).await;
    // A harmless edit that is not applied, on a project that is not this
    // server's own: no trigger, so nothing is asked.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[],
        server.homelab_service_update(args(json!({
            "node": "box4", "project": "photos", "service": "web",
            "reason": "a restart policy", "restart": "always", "apply": false,
        }))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    assert!(photos_text(&lab).contains("    restart: always\n"));
    // The own project, and the file already says it: no edit, no `up`, and no
    // ask. Every step skips and the journal is complete.
    let media = compose_text(&lab);
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Approved],
        server.homelab_service_update(args(json!({
            "node": "box4", "project": "media", "service": "web",
            "reason": "nothing to change", "image": "nginx:latest", "apply": false,
        }))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert!(
        asked.is_empty(),
        "a call that writes and runs nothing is not asked: {asked:?}"
    );
    assert_eq!(compose_text(&lab), media, "nothing was written");
    assert!(statuses(&out).iter().all(|(_, s)| s == "skipped"), "{out}");
    // An edit to the own project, unapplied: the file that decides what this
    // server runs with changes, so the owner is asked.
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Approved],
        server.homelab_service_update(args(update_args(json!({"apply": false})))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(asked[0].contains("own compose project"), "{}", asked[0]);
    assert!(compose_text(&lab).contains("    restart: always\n"));
    // The same call again, now that the file says it, and applied: the write is
    // nothing, but `up` runs, so it is asked. (The lab's fake docker cannot
    // answer this server's own-network guard, so the step fails after the ask;
    // what is under test here is that the ask came first and the plan went on
    // to the `up`.)
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Approved],
        server.homelab_service_update(args(update_args(json!({"apply": true})))),
    )
    .await;
    assert_eq!(
        asked.len(),
        1,
        "the up is a change to a running service: {asked:?}"
    );
    assert!(asked[0].contains("own compose project"), "{}", asked[0]);
    let out = out.0;
    // The ask came before the step ran, and the plan went on to the `up`; the
    // step itself fails here only because the fake docker cannot answer the
    // own-network guard.
    assert_eq!(out["error"].as_str(), Some("lifecycle_incomplete"), "{out}");
    assert!(
        out["data"]["steps"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|s| s["id"] == "up" && s["status"] == "failed"),
        "the plan reached the `up`: {out}"
    );
}

/// An argument the tool does not take is refused when the call is decoded,
/// never dropped beside a change that is.
#[test]
fn update_params_refuse_unknown_fields() {
    let ok = update_args(json!({"environment": {"TZ": "UTC"}}));
    assert!(serde_json::from_value::<ServiceUpdateParams>(ok.clone()).is_ok());
    for (k, v) in [
        ("mem_limt", json!("512m")),
        ("cpu", json!("1.5")),
        ("restart_policy", json!("always")),
        ("no_healthchek", json!("a one-shot")),
    ] {
        let mut p = ok.clone();
        p[k] = v;
        let e = serde_json::from_value::<ServiceUpdateParams>(p).unwrap_err();
        assert!(e.to_string().contains("unknown field"), "{k}: {e}");
    }
}

/// A create or update that starts the project looks first whether k3s runs
/// it: the owner is asked, a grant is refused, and nothing is written. One
/// that only edits the file is not held up.
#[tokio::test]
async fn a_service_change_does_not_start_what_k3s_runs() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let state = lab.state_repo(tmp.path());
    let nodes = state.join("inventory/nodes.yaml");
    let yaml = std::fs::read_to_string(&nodes).unwrap();
    let k3s = yaml.replacen("    box4:\n", "    box4:\n        kubernetes: true\n", 1);
    assert_ne!(yaml, k3s, "{yaml}");
    std::fs::write(&nodes, k3s).unwrap();
    super::kube_write_edge::cluster(&lab.h, super::kube_write_edge::plan(), false);
    let server = test_server(&state, Arc::new(lab.h.clone()));
    let before = compose_text(&lab);
    let grant = || {
        grant_with(
            json!({"allow": [{"ops": ["service.create", "service.update"],
            "target": {"type": "project", "node": "box4", "project": "media"}}]}),
        )
    };
    for (start, held) in [(true, true), (false, false)] {
        let Json(out) = principal::scope(
            grant(),
            server.homelab_service_create(args(create_args(json!({"start": start})))),
        )
        .await;
        assert_eq!(out.0["data"]["rule"] == "runs_on_k3s", held, "{}", out.0);
        assert_eq!(compose_text(&lab) == before, held);
    }
    let after = compose_text(&lab);
    let Json(out) = principal::scope(
        grant(),
        server.homelab_service_update(args(update_args(json!({})))),
    )
    .await;
    assert_eq!(out.0["data"]["rule"], "runs_on_k3s", "{}", out.0);
    let (Json(out), asked) = in_asking_session(
        "homelab_service_update",
        &[Answer::Declined],
        server.homelab_service_update(args(update_args(json!({})))),
    )
    .await;
    assert_eq!(asked.len(), 1, "{}", out.0);
    assert_eq!(compose_text(&lab), after);
}
