//! `homelab_which` with `detail` and path queries, and `homelab_describe`,
//! at the MCP edge over a lab node (`hlctrl_core::lifecycle::lab`): the
//! detail default, a grant confined to its projects (a path outside them is
//! `none`, never named), the `next` calls a grant is shown, and no secret in
//! any result.

use hlctrl_core::lifecycle::lab::Lab;

use super::*;

const ENV_SECRET: &str = "hunter2-literal-pw";

/// A server over `lab`, its state clone under `tmp`, with the lab's
/// standards section as its policy; `media` binds `./data` and has a
/// literal password in its environment.
fn lab_server(lab: &Lab, tmp: &std::path::Path) -> HomelabServer {
    let apps = lab.apps();
    std::fs::write(
        apps.join("media/compose.yaml"),
        format!(
            "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    \
             environment:\n      DB_PASSWORD: {ENV_SECRET}\n    \
             volumes:\n      - ./data:/data\n    \
             networks:\n      net-media: {{}}\n\n\
             networks:\n  net-media:\n    name: net-media\n    internal: true\n"
        ),
    )
    .unwrap();
    std::fs::create_dir_all(apps.join("media/data")).unwrap();
    let state = lab.state_repo(tmp);
    let mut server = test_server(&state, Arc::new(lab.h.clone()));
    server.policy =
        policy::SharedPolicy::new(policy::PolicyConfig::from_yaml(Lab::STANDARDS_YAML).unwrap());
    server
}

fn args<T: serde::de::DeserializeOwned>(v: Value) -> Parameters<T> {
    Parameters(serde_json::from_value(v).expect("tool arguments"))
}

fn media_grant(ops: &[&str]) -> Principal {
    grant_with(json!({"allow": [{
        "ops": ops,
        "target": {"type": "project", "node": "box4", "project": "media"}}]}))
}

fn next_tools(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(Value::Array(calls)) = m.get("next") {
                    out.extend(
                        calls
                            .iter()
                            .filter_map(|c| c["tool"].as_str().map(str::to_string)),
                    );
                }
                m.values().for_each(|x| walk(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    walk(v, &mut out);
    out
}

#[tokio::test]
async fn which_details_a_project_query_by_default_and_a_broad_one_on_request() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let Json(out) = server
        .homelab_which(args(json!({"service": "media"})))
        .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    // The container rows stay as they were.
    assert_eq!(out["matches"][0]["container"], "media-web", "{out}");
    assert_eq!(out["detail"], true);
    let p = &out["projects"][0];
    assert_eq!(p["kind"], "project");
    assert_eq!(p["storage"], "dataset");
    assert_eq!(p["dataset"]["name"], "tank/apps/media");
    assert_eq!(p["services"][0]["mounts"][0]["type"], "bind", "{p}");
    assert!(next_tools(&out).contains(&"homelab_compose".to_string()));
    assert!(!out.to_string().contains(ENV_SECRET), "{out}");

    let Json(out) = server
        .homelab_which(args(json!({"service": "media", "detail": false})))
        .await;
    assert_eq!(out.0["detail"], false);
    assert!(out.0.get("projects").is_none(), "{}", out.0);
}

#[tokio::test]
async fn which_says_so_when_the_storage_lookup_fails() {
    use hlctrl_priv::proto::error::HelperError;
    use hlctrl_priv::proto::storage_ops::StorageIdentify;
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    // A helper that predates `storage.identify`: the update is named.
    lab.h
        .on::<StorageIdentify, _>(|_| Err(HelperError::unsupported_operation("storage.identify")));
    let Json(out) = server
        .homelab_which(args(json!({"service": "media"})))
        .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    let p = &out["projects"][0];
    // Unknown, not a plain directory; the rest of the detail is there.
    assert_eq!(p["storage"], Value::Null, "{p}");
    assert_eq!(p["dataset"], Value::Null, "{p}");
    assert!(
        p["storage_error"]
            .as_str()
            .is_some_and(|e| e.contains("hlctrl privileges --update")),
        "{p}"
    );
    assert!(p["project_dir"].is_string(), "{p}");
    assert!(!p.to_string().contains("\"directory\""), "{p}");
}

#[tokio::test]
async fn which_classifies_a_path_for_the_operator() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let apps = lab.apps().display().to_string();
    let Json(out) = server
        .homelab_which(args(
            json!({"service": format!("{apps}/media/data"), "node": "box4"}),
        ))
        .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    let p = &out["paths"][0];
    assert_eq!(p["kind"], "service_dir", "{out}");
    assert_eq!(p["project"], "media");
    assert_eq!(p["bindings"][0]["service"], "web");
    assert_eq!(p["dataset"]["name"], "tank/apps/media");
    // Every node asked when none is named.
    let Json(out) = server
        .homelab_which(args(json!({"service": format!("{apps}/traefik")})))
        .await;
    assert_eq!(out.0["paths"][0]["kind"], "project", "{}", out.0);
    let Json(out) = server
        .homelab_which(args(json!({"service": format!("{apps}/../etc")})))
        .await;
    assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
}

#[tokio::test]
async fn a_grant_classifies_only_paths_of_its_own_projects() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let apps = lab.apps().display().to_string();
    let tenant = media_grant(&["service.which"]);
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_which(args(json!({"service": format!("{apps}/traefik")}))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["paths"][0]["kind"], "none", "{out}");
    let text = out["paths"].to_string();
    assert!(!text.contains("tank/apps"), "no dataset is named: {text}");
    assert!(out["paths"][0]["project"].is_null());
    // Its own project's directory is classified; the next calls are only
    // those of tools it may call.
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_which(args(json!({"service": format!("{apps}/media/data")}))),
    )
    .await;
    let out = out.0;
    assert_eq!(out["paths"][0]["kind"], "service_dir", "{out}");
    for t in next_tools(&out) {
        assert_eq!(t, "homelab_which", "{out}");
    }
    // Its project in detail, with next calls filtered too.
    let Json(out) = principal::scope(
        tenant,
        server.homelab_which(args(json!({"service": "media"}))),
    )
    .await;
    let out = out.0;
    assert_eq!(out["projects"][0]["project"], "media", "{out}");
    assert!(
        next_tools(&out).iter().all(|t| t == "homelab_which"),
        "{out}"
    );
    // A grant without the op is refused.
    let other = media_grant(&["logs.read"]);
    let Json(out) = principal::scope(
        other,
        server.homelab_which(args(json!({"service": format!("{apps}/media")}))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
}

/// A grant's path query whose projects cannot be enumerated fails: it is
/// never answered `none` ("outside every project this caller may see").
#[tokio::test]
async fn a_grant_path_query_whose_projects_cannot_be_read_fails() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hlctrl_priv::proto::docker_ops::{ComposeDiscover, DiscoverResult};
    use hlctrl_priv::proto::error::HelperError;
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let apps = lab.apps().display().to_string();
    // The grant's enumeration fails; a later read would find nothing, so an
    // enumeration failure read as "no projects" would answer `none`.
    let calls = AtomicUsize::new(0);
    lab.h.on::<ComposeDiscover, _>(move |_| {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Err(HelperError::internal("discover failed (test)"))
        } else {
            Ok(DiscoverResult {
                projects: Vec::new(),
                skipped: Vec::new(),
            })
        }
    });
    let Json(out) = principal::scope(
        media_grant(&["service.which"]),
        server.homelab_which(args(
            json!({"service": format!("{apps}/media/data"), "node": "box4"}),
        )),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_some(), "{out}");
    assert!(out.to_string().contains("discover failed"), "{out}");
    assert!(out.get("paths").is_none(), "{out}");
}

/// An operator's path query whose storage lookup fails is the error, never
/// a kind guessed without it.
#[tokio::test]
async fn an_operator_path_query_whose_storage_lookup_fails_is_an_error() {
    use hlctrl_priv::proto::error::{ErrorKind, HelperError};
    use hlctrl_priv::proto::storage_ops::StorageIdentify;
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let apps = lab.apps().display().to_string();
    lab.h.on::<StorageIdentify, _>(|_| {
        Err(HelperError::new(
            ErrorKind::Internal,
            "identify failed (test)",
        ))
    });
    let Json(out) = server
        .homelab_which(args(
            json!({"service": format!("{apps}/media/data"), "node": "box4"}),
        ))
        .await;
    let out = out.0;
    assert!(out.get("error").is_some(), "{out}");
    assert!(!out.to_string().contains("\"directory\""), "{out}");
}

#[tokio::test]
async fn describe_serves_each_kind_to_the_operator_without_secrets() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let Json(out) = server
        .homelab_describe(args(
            json!({"kind": "service", "name": "web", "project": "media"}),
        ))
        .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["kind"], "service");
    assert_eq!(out["env_keys"], json!(["DB_PASSWORD"]));
    assert!(!out.to_string().contains(ENV_SECRET), "{out}");
    assert!(out["references"].is_object(), "{out}");
    assert_eq!(out["temporary"], false, "{out}");
    // A service by its name alone.
    let Json(out) = server
        .homelab_describe(args(json!({"kind": "service", "name": "web"})))
        .await;
    assert_eq!(out.0["project"], "media", "{}", out.0);
    let Json(out) = server
        .homelab_describe(args(json!({"kind": "project", "name": "media"})))
        .await;
    assert_eq!(out.0["env_keys"], json!(["PROJECT_BASE_PATH"]), "{}", out.0);
    let Json(out) = server
        .homelab_describe(args(json!({"kind": "network", "name": "net-media"})))
        .await;
    assert_eq!(out.0["project"], "media", "{}", out.0);
    let Json(out) = server
        .homelab_describe(args(json!({"kind": "dataset", "name": "tank/apps/media"})))
        .await;
    assert_eq!(out.0["projects"][0]["project"], "media", "{}", out.0);
    let Json(out) = server
        .homelab_describe(args(json!({"kind": "network", "name": "net-*"})))
        .await;
    assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
}

#[tokio::test]
async fn a_grant_describes_its_own_project_only() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let tenant = media_grant(&["describe.read"]);
    let call = |v: Value| {
        let server = &server;
        let tenant = tenant.clone();
        async move {
            let Json(out) = principal::scope(tenant, server.homelab_describe(args(v))).await;
            out.0
        }
    };
    let out = call(json!({"kind": "service", "name": "web", "project": "media"})).await;
    assert!(out.get("error").is_none(), "{out}");
    assert!(!out.to_string().contains(ENV_SECRET), "{out}");
    assert!(
        next_tools(&out).iter().all(|t| t == "homelab_describe"),
        "{out}"
    );
    let out = call(json!({"kind": "network", "name": "net-media", "project": "media"})).await;
    assert_eq!(out["live"], false, "{out}");
    // Another project, a network named without its project, a dataset.
    for v in [
        json!({"kind": "project", "name": "traefik"}),
        json!({"kind": "network", "name": "net-traefik", "project": "traefik"}),
        json!({"kind": "network", "name": "net-media", "node": "box4"}),
        json!({"kind": "dataset", "name": "tank/apps/media", "node": "box4"}),
    ] {
        let out = call(v.clone()).await;
        assert_eq!(out["error"], "forbidden_by_grant", "{v}: {out}");
    }
    // A network of its project that the project does not use is concealed.
    let out = call(json!({"kind": "network", "name": "net-traefik", "project": "media"})).await;
    assert_eq!(out["error"], "forbidden_by_grant", "{out}");
}

#[tokio::test]
async fn a_grant_describes_its_own_service_with_the_new_fields_and_no_others() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let apps = lab.apps().display().to_string();
    let tenant = media_grant(&["describe.read"]);
    let call = |v: Value| {
        let server = &server;
        let tenant = tenant.clone();
        async move {
            let Json(out) = principal::scope(tenant, server.homelab_describe(args(v))).await;
            out.0
        }
    };
    // Its own project's service, with the new fields.
    let out = call(json!({"kind": "service", "name": "web", "project": "media"})).await;
    assert!(out.get("error").is_none(), "{out}");
    assert!(out["references"].is_object(), "{out}");
    let data = out["data"].as_array().unwrap();
    assert_eq!(data[0]["source"], format!("{apps}/media/data"), "{out}");
    assert_eq!(data[0]["relative_path"], "data", "{out}");
    assert_eq!(out["temporary"], false, "{out}");
    // The lab serves no baseline: said so, not an error.
    assert!(out["baseline"].is_null(), "{out}");
    assert!(out["baseline_error"].is_string(), "{out}");
    assert!(!out.to_string().contains(ENV_SECRET), "{out}");
    // Another project's service is refused.
    let out = call(json!({"kind": "service", "name": "proxy", "project": "traefik"})).await;
    assert_eq!(out["error"], "forbidden_by_grant", "{out}");
}
