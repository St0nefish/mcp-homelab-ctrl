//! `homelab_service_create`, `homelab_service_list` and
//! `homelab_service_remove` at the MCP edge,
//! over a lab node (`hlctrl_core::lifecycle::lab`): the operator's create
//! runs unasked and is logged, new risky compose content asks (and a
//! decline writes nothing), a grant creates inside its project only, its
//! dataset data needs a `dataset.create` rule, and the list reads back.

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
