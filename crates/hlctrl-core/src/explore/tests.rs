#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hlctrl_priv::proto::Method;
use hlctrl_priv::proto::docker_ops::ComposeLocate;
use hlctrl_priv::proto::docker_ops::{
    BaselineOrigin, BaselineServiceView, BaselineView, ComposeBaseline, VolumeDetail, VolumeUser,
};
use hlctrl_priv::proto::error::{ErrorKind, HelperError};
use hlctrl_priv::proto::storage_ops::ZfsIdentity;
use hlctrl_priv::proto::zfs_ops::Dataset;
use serde_json::{Value, json};

use super::*;
use crate::caller::{CallerRole, TenantAllowance};
use crate::config::Config;
use crate::inventory::Inventory;
use crate::lifecycle::lab::{Filesystem, Lab, NODE};

/// A value only a secret file holds, low in entropy so only the helper's
/// `secret.scrub` can catch it.
const FILE_SECRET: &str = "aaaabbbbccccdddd";
/// A literal password in the compose file's `environment`.
const ENV_SECRET: &str = "hunter2-literal-pw";

/// `media` with a bind inside its directory, one outside it, a named
/// volume, a healthcheck, an environment with a secret, a label and a
/// command that carry secrets.
fn media_compose(apps: &str) -> String {
    format!(
        "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    \
         environment:\n      DB_PASSWORD: {ENV_SECRET}\n      PLAIN: x\n    \
         labels:\n      app.note: \"{FILE_SECRET}\"\n      app.token: tok\n    \
         command: [\"--api-key=Zx9fQ2LpW8vR4tYbN3kM\", \"--verbose\"]\n    \
         healthcheck:\n      test: [\"CMD\", \"true\"]\n    \
         secrets:\n      - db\n    \
         volumes:\n      - ./data:/data\n      - {apps}/shared:/shared:ro\n      - cache:/cache\n    \
         networks:\n      net-media: {{}}\n      net-rp-media: {{}}\n  \
         worker:\n    image: busybox:latest\n    volumes:\n      - cache:/cache\n    \
         networks:\n      - net-media\n\n\
         volumes:\n  cache:\n    name: media-cache\n\n\
         secrets:\n  db:\n    file: ./secrets/db.env\n\n\
         networks:\n  net-media:\n    name: net-media\n    internal: true\n  net-rp-media:\n    \
         name: net-rp-media\n    external: true\n"
    )
}

struct T {
    lab: Lab,
    inv: Inventory,
    cfg: Config,
}

impl T {
    fn new() -> Option<Self> {
        Self::on(Filesystem::Zfs)
    }

    fn on(fs: Filesystem) -> Option<Self> {
        Self::with_lab(Lab::with(fs)?)
    }

    fn with_lab(lab: Lab) -> Option<Self> {
        let apps = lab.apps();
        std::fs::write(
            apps.join("media/compose.yaml"),
            media_compose(&apps.display().to_string()),
        )
        .unwrap();
        std::fs::create_dir_all(apps.join("media/data")).unwrap();
        std::fs::create_dir_all(apps.join("media/misc")).unwrap();
        std::fs::create_dir_all(apps.join("shared")).unwrap();
        std::fs::write(
            apps.join("media/secrets/db.env"),
            format!("DB_PASSWORD={FILE_SECRET}\n"),
        )
        .unwrap();
        Some(Self {
            inv: lab.inventory(),
            cfg: Config::with_state_root("/nonexistent"),
            lab,
        })
    }

    fn ex(&self, caller: CallerRole) -> Explore<'_> {
        Explore {
            runner: Arc::new(self.lab.h.clone()),
            inv: &self.inv,
            cfg: &self.cfg,
            caller,
            kubernetes: crate::kube::Scope::Admin,
        }
    }

    fn apps(&self) -> String {
        self.lab.apps().display().to_string()
    }
}

fn tenant() -> CallerRole {
    CallerRole::Tenant(TenantAllowance::none())
}

fn media_only() -> BTreeSet<String> {
    ["media".to_string()].into()
}

#[tokio::test]
async fn project_detail_names_storage_services_and_next_calls() {
    let Some(t) = T::new() else { return };
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    let apps = t.apps();
    assert_eq!(d.kind, "project");
    assert_eq!(
        d.project_dir.as_deref(),
        Some(format!("{apps}/media").as_str())
    );
    assert_eq!(d.compose_files, [format!("{apps}/media/compose.yaml")]);
    assert_eq!(d.env_file, Some(format!("{apps}/media/.env")));
    assert_eq!(d.storage, Some(StorageKind::Dataset));
    assert_eq!(d.dataset.as_ref().unwrap().name, "tank/apps/media");
    assert!(d.render_error.is_none(), "{d:?}");
    let web = d.services.iter().find(|s| s.name == "web").unwrap();
    assert_eq!(web.state, "running");
    assert_eq!(web.containers, ["media-web"]);
    assert_eq!(web.image.as_deref(), Some("nginx:latest"));
    assert_eq!(web.networks, ["net-media", "net-rp-media"]);
    assert_eq!(web.healthcheck, Some(true));
    assert_eq!(web.drift.as_deref(), Some("current"));
    let binds: Vec<(&str, &str, bool)> = web
        .mounts
        .iter()
        .map(|m| (m.kind.as_str(), m.source.as_deref().unwrap(), m.read_only))
        .collect();
    assert_eq!(
        binds,
        [
            ("bind", format!("{apps}/media/data").as_str(), false),
            ("bind", format!("{apps}/shared").as_str(), true),
            ("volume", "media-cache", false),
        ]
    );
    let worker = d.services.iter().find(|s| s.name == "worker").unwrap();
    assert_eq!(worker.state, "absent");
    assert_eq!(worker.healthcheck, Some(false));
    assert_eq!(d.volumes[0].name, "media-cache");
    assert!(
        d.networks
            .iter()
            .any(|n| n.name == "net-rp-media" && n.external)
    );
    let tools: Vec<&str> = d.next.iter().map(|n| n.tool.as_str()).collect();
    for tool in [
        "homelab_compose",
        "homelab_describe",
        "homelab_logs",
        "homelab_file_read",
    ] {
        assert!(tools.contains(&tool), "{tools:?}");
    }
    // No value of the environment, of a label or of a secret.
    let text = serde_json::to_string(&d).unwrap();
    assert!(
        !text.contains(ENV_SECRET) && !text.contains(FILE_SECRET),
        "{text}"
    );
}

#[tokio::test]
async fn a_plain_directory_project_lives_in_its_parent_dataset() {
    let Some(t) = T::new() else { return };
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "traefik")
        .await
        .unwrap();
    assert_eq!(d.storage, Some(StorageKind::Directory));
    let ds = d.dataset.unwrap();
    assert_eq!((ds.name.as_str(), ds.is_root), ("tank/apps", false));
    assert_eq!(ds.relative_path.as_deref(), Some("traefik"));
}

#[tokio::test]
async fn off_zfs_a_project_has_no_dataset() {
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    assert_eq!(d.storage, Some(StorageKind::Subvolume));
    assert!(d.dataset.is_none());
    let Some(t) = T::on(Filesystem::Directory) else {
        return;
    };
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    assert_eq!(d.storage, Some(StorageKind::Directory));
}

#[tokio::test]
async fn an_unknown_project_is_not_found() {
    let Some(t) = T::new() else { return };
    let e = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "nope")
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
}

#[tokio::test]
async fn which_detail_groups_matches_by_project() {
    let Some(t) = T::new() else { return };
    let ex = t.ex(CallerRole::Admin);
    let found = crate::discovery::which(&t.lab.h, &t.inv, &t.cfg, "media", None)
        .await
        .unwrap();
    assert!(detail_default(&found.matches));
    let d = ex.which_detail(&found.matches).await;
    assert!(d.detail);
    assert_eq!(d.projects.len(), 1);
    assert_eq!(d.projects[0].project, "media");
    // A broad search over two projects is not detailed by default.
    let all = crate::discovery::which(&t.lab.h, &t.inv, &t.cfg, "-", None).await;
    assert!(all.is_err(), "a name starting with - is refused");
    let mut two = found.matches.clone();
    two.extend(
        crate::discovery::which(&t.lab.h, &t.inv, &t.cfg, "traefik", None)
            .await
            .unwrap()
            .matches,
    );
    assert!(!detail_default(&two));
}

#[tokio::test]
async fn paths_are_classified_with_their_owners() {
    let Some(t) = T::new() else { return };
    let ex = t.ex(CallerRole::Admin);
    let apps = t.apps();
    let ask = |p: String| {
        let ex = &ex;
        async move { ex.classify_path(NODE, &p, None).await.unwrap() }
    };

    let p = ask(format!("{apps}/media")).await;
    assert_eq!(p.kind, PathKind::Project);
    assert_eq!(p.project.as_deref(), Some("media"));
    assert_eq!(p.relative_path.as_deref(), Some(""));
    let ds = p.dataset.as_ref().unwrap();
    assert_eq!((ds.name.as_str(), ds.is_root), ("tank/apps/media", true));
    assert!(
        p.bindings
            .iter()
            .any(|b| b.relation == Relation::Contains && b.service == "web"),
        "{p:?}"
    );

    let p = ask(format!("{apps}/media/data/")).await;
    assert_eq!(p.kind, PathKind::ServiceDir);
    assert_eq!(p.relative_path.as_deref(), Some("data"));
    assert_eq!(p.bindings.len(), 1, "{p:?}");
    assert_eq!(p.bindings[0].relation, Relation::Same);
    assert_eq!(p.bindings[0].target, "/data");
    assert!(p.next.iter().any(|n| n.tool == "homelab_file_read"
        && n.args["path"] == "data/"
        && n.args["service"] == "media"));

    let p = ask(format!("{apps}/media/compose.yaml")).await;
    assert_eq!(p.kind, PathKind::File);
    assert_eq!(p.project.as_deref(), Some("media"));

    let p = ask(format!("{apps}/media/misc")).await;
    assert_eq!(p.kind, PathKind::Directory);
    assert!(p.bindings.is_empty());

    // A bind source outside every project directory.
    let p = ask(format!("{apps}/shared")).await;
    assert_eq!(p.kind, PathKind::ServiceDir);
    assert!(p.project.is_none());
    assert!(p.bindings[0].read_only);

    // The projects root is the mountpoint of tank/apps.
    let p = ask(apps.clone()).await;
    assert_eq!(p.kind, PathKind::Dataset);
    assert!(p.dataset.as_ref().unwrap().is_root);

    let p = ask(format!("{apps}/media/nothing-here")).await;
    assert_eq!(p.kind, PathKind::None);
    assert_eq!(p.exists, Some(false));
    assert_eq!(p.project.as_deref(), Some("media"));
}

#[tokio::test]
async fn a_bad_path_is_invalid_input() {
    let Some(t) = T::new() else { return };
    let ex = t.ex(CallerRole::Admin);
    for bad in ["relative/x", "/a/../b", "/a/*"] {
        let e = ex.classify_path(NODE, bad, None).await.unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{bad}: {e:?}");
    }
}

#[tokio::test]
async fn a_tenant_sees_nothing_outside_its_projects() {
    let Some(t) = T::new() else { return };
    let ex = t.ex(tenant());
    let apps = t.apps();
    let scope = media_only();
    let before = t.lab.h.calls_of(Method::ComposeConfig).len();
    let p = ex
        .classify_path(NODE, &format!("{apps}/traefik"), Some(&scope))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::None);
    assert!(p.project.is_none() && p.bindings.is_empty() && p.dataset.is_none());
    assert_eq!(p.exists, None);
    // traefik was never rendered for it.
    let rendered: Vec<String> = t.lab.h.calls_of(Method::ComposeConfig)[before..]
        .iter()
        .map(|c| c.params["project"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(!rendered.contains(&"traefik".to_string()), "{rendered:?}");
    // Its own project's directory is classified.
    let p = ex
        .classify_path(NODE, &format!("{apps}/media/data"), Some(&scope))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::ServiceDir, "{p:?}");
}

#[tokio::test]
async fn a_service_definition_never_carries_a_secret() {
    let Some(t) = T::new() else { return };
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Service,
            node: NODE.into(),
            project: Some("media".into()),
            name: Some("web".into()),
        })
        .await
        .unwrap();
    let text = v.to_string();
    assert!(!text.contains(ENV_SECRET), "{text}");
    assert!(!text.contains(FILE_SECRET), "{text}");
    assert!(!text.contains("Zx9fQ2LpW8vR4tYbN3kM"), "{text}");
    assert_eq!(v["env_keys"], serde_json::json!(["DB_PASSWORD", "PLAIN"]));
    let def = &v["definition"];
    assert!(def.is_object(), "{v}");
    assert!(def.get("environment").is_none());
    assert_eq!(def["labels"]["app.token"], REDACTED);
    assert_eq!(def["command"][1], "--verbose");
    assert_eq!(v["secrets"][0]["name"], "db");
    assert_eq!(
        v["secrets"][0]["file"],
        format!("{}/media/secrets/db.env", t.apps())
    );
    // The cache volume is shared with worker; net-media too.
    let cache = v["mounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["source"] == "media-cache")
        .unwrap();
    assert_eq!(cache["shared_with"], serde_json::json!(["worker"]));
    let net = v["networks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "net-media")
        .unwrap();
    assert_eq!(net["shared_with"], serde_json::json!(["worker"]));
    assert_eq!(v["dataset"]["name"], "tank/apps/media");
}

#[tokio::test]
async fn describe_service_carries_references_data_and_baseline() {
    let Some(t) = T::new() else { return };
    let apps = t.apps();
    // The named volume in the long form a render has it.
    std::fs::write(
        t.lab.apps().join("media/compose.yaml"),
        "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    \
         secrets:\n      - db\n    volumes:\n      - type: bind\n        source: ./data\n        \
         target: /data\n      - type: volume\n        source: cache\n        target: /cache\n    \
         networks:\n      net-media: {}\n  worker:\n    image: busybox:latest\n    \
         volumes:\n      - type: volume\n        source: cache\n        target: /cache\n    \
         networks:\n      - net-media\n\n\
         volumes:\n  cache:\n    name: media-cache\n\n\
         secrets:\n  db:\n    file: ./secrets/db.env\n\n\
         networks:\n  net-media:\n    name: net-media\n    internal: true\n",
    )
    .unwrap();
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Service,
            node: NODE.into(),
            project: Some("media".into()),
            name: Some("web".into()),
        })
        .await
        .unwrap();
    // `references`: the same items as `mounts` and `networks`, each with
    // the other services that reference it too.
    let refs = &v["references"];
    assert!(refs.is_object(), "{v}");
    let cache = refs["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "cache")
        .unwrap();
    assert_eq!(cache["shared_with"], json!(["worker"]));
    let net = refs["networks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "net-media")
        .unwrap();
    assert_eq!(net["shared_with"], json!(["worker"]));
    let bind = refs["binds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["target"] == "/data")
        .unwrap();
    assert_eq!(bind["source"], format!("{apps}/media/data"));
    assert_eq!(bind["in_project"], "data");
    assert_eq!(bind["shared_with"], json!([]));
    // The secret's file, resolved against the project directory.
    assert_eq!(refs["secrets"][0]["name"], "db");
    assert_eq!(
        refs["secrets"][0]["detail"],
        format!("{apps}/media/secrets/db.env")
    );
    // `data`: the binds beneath the project directory, with how they are
    // kept (the bind outside it is not one).
    let data = v["data"].as_array().unwrap();
    assert_eq!(data.len(), 1, "{v}");
    assert_eq!(data[0]["source"], format!("{apps}/media/data"));
    assert_eq!(data[0]["relative_path"], "data");
    assert_eq!(data[0]["target"], "/data");
    assert_eq!(data[0]["storage"], "directory");
    // Not a temporary service, and no secret value anywhere.
    assert_eq!(v["temporary"], false);
    assert!(!v.to_string().contains(ENV_SECRET), "{v}");
    // The lab serves no baseline: said so, not an error.
    assert!(v["baseline"].is_null(), "{v}");
    assert!(v["baseline_error"].is_string(), "{v}");
}

#[tokio::test]
async fn a_temporary_service_is_marked_temporary_in_describe_and_list() {
    let Some(t) = T::new() else { return };
    std::fs::write(
        t.lab.apps().join("media/compose.yaml"),
        "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    \
         volumes:\n      - ./data:/data\n  \
         tmp:\n    image: busybox:latest\n    \
         labels:\n      hlctrl.temporary: \"true\"\n",
    )
    .unwrap();
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Service,
            node: NODE.into(),
            project: Some("media".into()),
            name: Some("tmp".into()),
        })
        .await
        .unwrap();
    assert_eq!(v["temporary"], true, "{v}");
    assert!(v["data"].as_array().unwrap().is_empty(), "{v}");
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Service,
            node: NODE.into(),
            project: Some("media".into()),
            name: Some("web".into()),
        })
        .await
        .unwrap();
    assert_eq!(v["temporary"], false, "{v}");
    // `service_list` marks the same way, from the same helper.
    let list = t
        .ex(CallerRole::Admin)
        .service_list(NODE, "media")
        .await
        .unwrap();
    let tmp = list
        .services
        .iter()
        .find(|s| s.summary.name == "tmp")
        .unwrap();
    assert!(tmp.temporary, "{list:?}");
    assert!(
        !list
            .services
            .iter()
            .find(|s| s.summary.name == "web")
            .unwrap()
            .temporary,
        "{list:?}"
    );
}

#[tokio::test]
async fn a_service_of_an_unrendered_project_has_no_references() {
    let Some(t) = T::new() else { return };
    t.lab.unrenderable("media");
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Service,
            node: NODE.into(),
            project: Some("media".into()),
            name: Some("web".into()),
        })
        .await
        .unwrap();
    // The container still stands: the service is found, but nothing the
    // render would say is reported.
    assert!(v["references"].is_null(), "{v}");
    assert!(v["definition"].is_null(), "{v}");
    assert!(v["definition_withheld"].as_str().is_some(), "{v}");
    assert!(v["render_error"].as_str().is_some(), "{v}");
    assert!(v["data"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(v["temporary"], false);
}

#[tokio::test]
async fn a_service_baseline_entry_is_null_without_a_record_entry() {
    let Some(t) = T::new() else { return };
    t.lab.h.on::<ComposeBaseline, _>(|_p| {
        Ok(BaselineView {
            exists: true,
            origin: BaselineOrigin::AdminRun,
            updated: None,
            project_items: Vec::new(),
            services: BTreeMap::from([(
                "web".to_string(),
                BaselineServiceView {
                    definition_digest: None,
                    built: false,
                    items: Vec::new(),
                },
            )]),
        })
    });
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Service,
            node: NODE.into(),
            project: Some("media".into()),
            name: Some("web".into()),
        })
        .await
        .unwrap();
    assert_eq!(v["baseline"]["exists"], true, "{v}");
    assert!(v["baseline"]["entry"].is_object(), "{v}");
    assert!(v.get("baseline_error").is_none(), "{v}");
    // A service the record does not name: `entry` is null.
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Service,
            node: NODE.into(),
            project: Some("media".into()),
            name: Some("worker".into()),
        })
        .await
        .unwrap();
    assert_eq!(v["baseline"]["exists"], true, "{v}");
    assert!(v["baseline"]["entry"].is_null(), "{v}");
}

#[tokio::test]
async fn a_failed_scrub_withholds_the_definition() {
    let Some(t) = T::new() else { return };
    t.lab
        .h
        .on::<hlctrl_priv::proto::fs_ops::SecretScrub, _>(|_| {
            Err(hlctrl_priv::proto::HelperError::new(
                hlctrl_priv::proto::ErrorKind::Internal,
                "scrub failed (test)",
            ))
        });
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Service,
            node: NODE.into(),
            project: Some("media".into()),
            name: Some("web".into()),
        })
        .await
        .unwrap();
    assert!(v["definition"].is_null(), "{v}");
    assert!(v["definition_withheld"].as_str().unwrap().contains("scrub"));
    assert!(!v.to_string().contains(FILE_SECRET));
}

#[tokio::test]
async fn a_project_description_lists_env_keys_without_values() {
    let Some(t) = T::new() else { return };
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Project,
            node: NODE.into(),
            project: Some("media".into()),
            name: None,
        })
        .await
        .unwrap();
    assert_eq!(v["kind"], "project");
    assert_eq!(v["env_keys"], serde_json::json!(["PROJECT_BASE_PATH"]));
    assert!(!v.to_string().contains(&format!("={}", t.apps())), "{v}");
    // The lab serves no baseline: said so, not an error.
    assert!(v.get("baseline").is_some());
}

#[tokio::test]
async fn networks_are_described_live_for_the_admin_and_from_compose_for_a_tenant() {
    let Some(t) = T::new() else { return };
    let req = |project: Option<&str>| DescribeReq {
        kind: DescribeKind::Network,
        node: NODE.into(),
        project: project.map(str::to_string),
        name: Some("net-media".into()),
    };
    let v = t.ex(CallerRole::Admin).describe(&req(None)).await.unwrap();
    assert_eq!(v["live"], true);
    assert_eq!(v["project"], "media");
    assert_eq!(v["containers"][0]["container"], "media-web");
    let v = t.ex(tenant()).describe(&req(Some("media"))).await.unwrap();
    assert_eq!(v["live"], false);
    assert_eq!(v["services"], serde_json::json!(["web", "worker"]));
    // A tenant must name its project, and a network outside it is not found.
    let e = t.ex(tenant()).describe(&req(None)).await.unwrap_err();
    assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    let mut other = req(Some("media"));
    other.name = Some("net-traefik".into());
    let e = t.ex(tenant()).describe(&other).await.unwrap_err();
    assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    let e = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            name: Some("net-*".into()),
            ..req(None)
        })
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
}

#[tokio::test]
async fn volumes_are_described_with_their_containers() {
    let Some(t) = T::new() else { return };
    t.lab.h.with_volume_store(vec![VolumeDetail {
        name: "media-cache".into(),
        driver: "local".into(),
        project: Some("media".into()),
        compose_volume: Some("cache".into()),
        containers: vec![VolumeUser {
            container: "media-web".into(),
            running: true,
        }],
        ..VolumeDetail::default()
    }]);
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Volume,
            node: NODE.into(),
            project: None,
            name: Some("media-cache".into()),
        })
        .await
        .unwrap();
    assert_eq!(v["project"], "media");
    assert_eq!(v["orphan"], false);
    assert_eq!(v["containers"][0]["container"], "media-web");
    let e = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Volume,
            node: NODE.into(),
            project: None,
            name: Some("nope".into()),
        })
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
}

#[tokio::test]
async fn a_dataset_is_described_with_its_projects() {
    let Some(t) = T::new() else { return };
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Dataset,
            node: NODE.into(),
            project: None,
            name: Some("tank/apps/media".into()),
        })
        .await
        .unwrap();
    assert_eq!(v["mountpoint"], format!("{}/media", t.apps()));
    assert_eq!(v["properties"]["type"]["value"], "filesystem");
    assert_eq!(v["snapshots"], 1);
    assert_eq!(v["projects"][0]["project"], "media");
}

#[test]
fn redaction_keeps_structure_and_drops_secrets() {
    let mut v: Value = serde_json::json!({
        "image": "ghcr.io/linuxserver/jellyfin-long-name:latest",
        "labels": {"a": "plain", "b.password": "x", "c": "k9Qz7LpW2vR8tYbN3mXc"},
        "command": ["--token=abc", "--mode=fast"],
        "volumes": [{"source": "/data", "target": "/data"}],
        "x-api_key": 42,
    });
    redact(&mut v, false, false);
    assert_eq!(v["image"], "ghcr.io/linuxserver/jellyfin-long-name:latest");
    assert_eq!(v["labels"]["a"], "plain");
    assert_eq!(v["labels"]["b.password"], REDACTED);
    assert_eq!(v["labels"]["c"], REDACTED);
    assert_eq!(v["command"][0], REDACTED);
    assert_eq!(v["command"][1], "--mode=fast");
    assert_eq!(v["volumes"][0]["source"], "/data");
    assert_eq!(v["x-api_key"], REDACTED);
}

#[test]
fn env_keys_never_keep_values() {
    assert_eq!(
        env_keys("# c\nA=1\nexport B=two\n\nA=again\nnot a pair\n"),
        ["A", "B"]
    );
}

// ── YAML characterization: the raw compose text the service view reads ──────

/// The service view of `web` in a `media` project whose compose file is
/// `compose`; `None` when the lab cannot run here.
async fn web_view(compose: &str) -> Option<Value> {
    let t = T::new()?;
    std::fs::write(t.lab.apps().join("media/compose.yaml"), compose).unwrap();
    let v = t
        .ex(CallerRole::Admin)
        .describe(&DescribeReq {
            kind: DescribeKind::Service,
            node: NODE.into(),
            project: Some("media".into()),
            name: Some("web".into()),
        })
        .await
        .unwrap();
    Some(v)
}

#[tokio::test]
async fn env_keys_of_a_mapping_environment_are_the_string_keys() {
    let compose = "name: media\nservices:\n  web:\n    image: x\n    environment:\n      B: 1\n      A: true\n      C:\n      D: [x]\n      1: skipped\n      true: skipped-too\n";
    let Some(v) = web_view(compose).await else {
        return;
    };
    // characterized: keys are sorted; integer and boolean keys are not names.
    assert_eq!(v["env_keys"], json!(["A", "B", "C", "D"]));
}

#[tokio::test]
async fn env_keys_of_a_list_environment_are_the_names_before_the_equals_sign() {
    let compose = "name: media\nservices:\n  web:\n    image: x\n    environment:\n      - B=1\n      - A\n      - 5\n      - true\n      - C=x=y\n      - 'D=quoted'\n";
    let Some(v) = web_view(compose).await else {
        return;
    };
    // characterized: a non-string list item is skipped.
    assert_eq!(v["env_keys"], json!(["A", "B", "C", "D"]));
}

#[tokio::test]
async fn env_keys_through_an_alias_and_a_merge_key() {
    let compose =
        "name: media\nx-env: &e\n  A: 1\nservices:\n  web:\n    image: x\n    environment: *e\n";
    let Some(v) = web_view(compose).await else {
        return;
    };
    assert_eq!(v["env_keys"], json!(["A"]));
    let compose = "name: media\nx-env: &e\n  A: 1\nservices:\n  web:\n    image: x\n    environment:\n      <<: *e\n      B: 2\n";
    let Some(v) = web_view(compose).await else {
        return;
    };
    // characterized: the raw text is not merge-expanded, so the `<<` key itself
    // is listed beside the real ones.
    assert_eq!(v["env_keys"], json!(["<<", "B"]));
}

#[tokio::test]
async fn env_keys_of_a_tagged_environment_are_read() {
    let compose =
        "name: media\nservices:\n  web:\n    image: x\n    environment: !override\n      A: 1\n";
    let Some(v) = web_view(compose).await else {
        return;
    };
    // characterized: a tag is dropped on read, so compose's `!override` mapping is
    // read as the mapping it is.
    assert_eq!(v["env_keys"], json!(["A"]));
}

#[tokio::test]
async fn env_keys_of_an_empty_or_null_environment_are_none() {
    for env in [
        "    environment:\n",
        "    environment: ~\n",
        "    environment: {}\n",
        "    environment: []\n",
    ] {
        let compose = format!("name: media\nservices:\n  web:\n    image: x\n{env}");
        let Some(v) = web_view(&compose).await else {
            return;
        };
        assert_eq!(v["env_keys"], json!([]), "{env:?}");
    }
}

#[tokio::test]
async fn service_secrets_are_the_names_of_a_list_in_either_form() {
    let compose = "name: media\nservices:\n  web:\n    image: x\n    secrets:\n      - db\n      - source: other\n        target: t\n      - 5\n      - target: no-source\nsecrets:\n  db:\n    file: ./secrets/db.env\n  other:\n    file: /abs/other\n";
    let Some(v) = web_view(compose).await else {
        return;
    };
    let apps = v["project_dir"].as_str().unwrap().to_string();
    let secrets = v["secrets"].as_array().unwrap();
    let names: Vec<&str> = secrets
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    // characterized: a string item or a mapping's `source` names a secret; other
    // items are skipped.
    assert_eq!(names, ["db", "other"]);
    assert_eq!(secrets[0]["file"], format!("{apps}/secrets/db.env"));
    assert_eq!(secrets[1]["file"], "/abs/other");
}

#[tokio::test]
async fn service_secrets_given_as_a_mapping_or_a_scalar_are_not_listed() {
    // characterized: a tagged list (`secrets: !override [db]`) is the list it
    // holds, so it is listed like any other.
    let compose = "name: media\nservices:\n  web:\n    image: x\n    secrets: !override\n      - db\nsecrets:\n  db:\n    file: ./secrets/db.env\n";
    let Some(v) = web_view(compose).await else {
        return;
    };
    assert_eq!(v["secrets"][0]["name"], "db");
    for secrets in ["    secrets:\n      db: {}\n", "    secrets: db\n"] {
        let compose = format!(
            "name: media\nservices:\n  web:\n    image: x\n{secrets}secrets:\n  db:\n    file: ./secrets/db.env\n"
        );
        let Some(v) = web_view(&compose).await else {
            return;
        };
        assert_eq!(v["secrets"], json!([]), "{secrets:?}");
    }
}

#[tokio::test]
async fn a_secret_file_that_is_not_a_string_is_not_placed() {
    let compose = "name: media\nservices:\n  web:\n    image: x\n    secrets: [db]\nsecrets:\n  db:\n    file: 5\n";
    let Some(v) = web_view(compose).await else {
        return;
    };
    assert_eq!(v["secrets"][0]["name"], "db");
    assert_eq!(v["secrets"][0]["file"], Value::Null);
}

#[tokio::test]
async fn an_unparsable_raw_compose_text_lists_no_keys() {
    // characterized: the raw text that does not parse (a repeated key) is
    // skipped by the key and secret readers; the describe call still answers.
    let compose =
        "name: media\nservices:\n  web:\n    image: x\n    environment:\n      A: 1\n      A: 2\n";
    let Some(v) = web_view(compose).await else {
        return;
    };
    assert_eq!(v["env_keys"], json!([]));
}

#[test]
fn relative_to_is_component_wise() {
    assert_eq!(relative_to("/a/b", "/a/b").as_deref(), Some(""));
    assert_eq!(relative_to("/a/b", "/a/b/c/d").as_deref(), Some("c/d"));
    assert_eq!(relative_to("/a/b", "/a/bc"), None);
    assert_eq!(relative_to("/", "/x").as_deref(), Some("x"));
}

/// Make every `storage.identify` fail with `kind`.
fn fail_identity(t: &T, kind: ErrorKind) {
    t.lab
        .h
        .on::<StorageIdentify, _>(move |_| Err(HelperError::new(kind, "identify failed (test)")));
}

/// Answer `storage.identify` as the lab does, but with `edit` applied to
/// the answer for `path`.
fn edit_identity(t: &T, path: String, edit: impl Fn(&mut StorageIdentity) + Send + Sync + 'static) {
    let (state, fs) = (t.lab.state.clone(), t.lab.fs);
    t.lab.h.on::<StorageIdentify, _>(move |p| {
        let abs = p.path.to_string();
        let mut id = crate::lifecycle::lab::identity_of(&state, fs, &abs);
        if abs == path {
            edit(&mut id);
        }
        Ok(id)
    });
}

/// The `meta.policy_get` calls made so far: a read that consults no node
/// policy makes none.
fn policy_fetches(t: &T) -> usize {
    // The runtime serves `meta.policy_get`, so it is in the server's log,
    // not among the canned calls.
    t.lab
        .h
        .logged()
        .iter()
        .filter(|c| c.op == Method::MetaPolicyGet.as_str())
        .count()
}

#[tokio::test]
async fn a_failed_identity_leaves_storage_unknown_and_says_why() {
    let Some(t) = T::new() else { return };
    fail_identity(&t, ErrorKind::Internal);
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    assert_eq!(d.storage, None, "{d:?}");
    assert!(d.dataset.is_none(), "{d:?}");
    let e = d.storage_error.as_deref().expect("storage_error");
    assert!(e.contains("identify failed"), "{e}");
    let v = serde_json::to_value(&d).unwrap();
    assert_eq!(v["storage"], Value::Null);
    assert!(v["storage_error"].as_str().is_some(), "{v}");
    assert!(!v.to_string().contains("\"directory\""), "{v}");
    // The terminal rendering says it too.
    let text = render_project(&d);
    assert!(text.contains("storage error:"), "{text}");
    assert!(
        text.lines()
            .any(|l| l.starts_with("  dir: ") && l.ends_with(" (unknown)")),
        "{text}"
    );
}

#[tokio::test]
async fn a_dataset_lookup_that_worked_carries_no_storage_error() {
    let Some(t) = T::new() else { return };
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    assert!(d.storage_error.is_none());
    assert!(
        serde_json::to_value(&d)
            .unwrap()
            .get("storage_error")
            .is_none()
    );
}

/// An admin's identity lookup that fails is the error of the path query,
/// never a kind guessed without it.
#[tokio::test]
async fn a_failed_identity_fails_an_admin_path_query() {
    let Some(t) = T::new() else { return };
    fail_identity(&t, ErrorKind::Internal);
    let e = t
        .ex(CallerRole::Admin)
        .classify_path(NODE, &format!("{}/media/misc", t.apps()), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("identify failed"), "{e}");
}

/// A tenant's refused identity lookup leaves what the path is unknown and
/// says why: a directory is kind `none` with `exists: null`, never
/// `directory`; a project directory stays `project` (which says nothing
/// about storage). Any other failure is the tenant's error too.
#[tokio::test]
async fn a_denied_identity_is_noted_on_a_tenant_path() {
    let Some(t) = T::new() else { return };
    fail_identity(&t, ErrorKind::Denied);
    let ex = t.ex(tenant());
    let scope = media_only();
    let noted = |p: &PathInfo| {
        p.notes
            .iter()
            .any(|n| n.starts_with("the path could not be read:") && n.contains("identify failed"))
    };
    let p = ex
        .classify_path(NODE, &format!("{}/media/misc", t.apps()), Some(&scope))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::None, "{p:?}");
    assert_eq!(p.exists, None, "{p:?}");
    assert!(p.dataset.is_none() && noted(&p), "{p:?}");
    let p = ex
        .classify_path(NODE, &format!("{}/media", t.apps()), Some(&scope))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Project, "{p:?}");
    assert!(p.dataset.is_none() && noted(&p), "{p:?}");
    fail_identity(&t, ErrorKind::Internal);
    assert!(
        ex.classify_path(NODE, &format!("{}/media/misc", t.apps()), Some(&scope))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_failed_identity_leaves_data_dir_storage_unknown() {
    let Some(t) = T::new() else { return };
    fail_identity(&t, ErrorKind::Internal);
    let l = t
        .ex(CallerRole::Admin)
        .service_list(NODE, "media")
        .await
        .unwrap();
    assert_eq!(l.storage, None, "{l:?}");
    let e = l.storage_error.as_deref().expect("storage_error");
    assert!(e.contains("identify failed"), "{e}");
    let web = l.services.iter().find(|s| s.summary.name == "web").unwrap();
    assert!(!web.data.is_empty());
    assert!(web.data.iter().all(|d| d.storage.is_none()), "{web:?}");
    let v = serde_json::to_value(&l).unwrap();
    assert!(!v.to_string().contains("\"directory\""), "{v}");
}

#[tokio::test]
async fn a_service_list_whose_lookup_worked_carries_no_storage_error() {
    let Some(t) = T::new() else { return };
    let l = t
        .ex(CallerRole::Admin)
        .service_list(NODE, "media")
        .await
        .unwrap();
    assert_eq!(l.storage, Some(StorageKind::Dataset));
    assert!(
        serde_json::to_value(&l)
            .unwrap()
            .get("storage_error")
            .is_none()
    );
    let web = l.services.iter().find(|s| s.summary.name == "web").unwrap();
    let data = web.data.iter().find(|d| d.relative_path == "data").unwrap();
    assert_eq!(data.storage, Some(StorageKind::Directory), "{web:?}");
}

/// A dataset mounted only through a bind of a sub-directory has no mount
/// point of its own: the helper says the path is not its root, and that is
/// an answer, not an error: a directory inside the dataset, the dataset
/// named with `mountpoint: null`.
#[tokio::test]
async fn a_dataset_without_a_mount_point_is_a_directory_inside_it() {
    let Some(t) = T::new() else { return };
    let apps = t.apps();
    for p in [format!("{apps}/media"), format!("{apps}/media/misc")] {
        let path = p.clone();
        edit_identity(&t, path, |id| {
            id.zfs = Some(ZfsIdentity {
                dataset: Dataset::parse("tank/apps/media").unwrap(),
                snapshot: None,
                mountpoint: None,
                is_dataset_root: false,
            });
        });
        let ex = t.ex(CallerRole::Admin);
        if p.ends_with("/media") {
            let d = ex.project_detail(NODE, "media").await.unwrap();
            assert_eq!(d.storage, Some(StorageKind::Directory), "{d:?}");
            assert!(d.storage_error.is_none(), "{d:?}");
            let ds = d.dataset.as_ref().unwrap();
            assert_eq!(ds.name, "tank/apps/media");
            assert!(!ds.is_root && ds.mountpoint.is_none(), "{ds:?}");
        } else {
            let i = ex.classify_path(NODE, &p, None).await.unwrap();
            assert_eq!(i.kind, PathKind::Directory, "{i:?}");
            let ds = i.dataset.as_ref().unwrap();
            assert_eq!(
                (ds.name.as_str(), ds.is_root, ds.mountpoint.as_deref()),
                ("tank/apps/media", false, None)
            );
        }
    }
}

/// `is_dataset_root` is the helper's: a path whose mountpoint string matches
/// but that the helper says is not the dataset's root is a directory.
#[tokio::test]
async fn is_root_is_the_helpers_judgement_not_a_string_comparison() {
    let Some(t) = T::new() else { return };
    let path = format!("{}/media/misc", t.apps());
    let mp = path.clone();
    edit_identity(&t, path.clone(), move |id| {
        id.zfs = Some(ZfsIdentity {
            dataset: Dataset::parse("tank/apps/media").unwrap(),
            snapshot: None,
            mountpoint: Some(mp.clone()),
            is_dataset_root: false,
        });
    });
    let p = t
        .ex(CallerRole::Admin)
        .classify_path(NODE, &path, None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Directory, "{p:?}");
    assert!(!p.dataset.as_ref().unwrap().is_root, "{p:?}");
}

/// A node whose helper predates `storage.identify` is answered per part:
/// storage `None` with a `storage_error` naming the update, everything else
/// in the detail still read; the path query notes it and keeps the node in
/// a multi-node answer. The old policy-bound lookups are never called.
#[tokio::test]
async fn an_old_helper_without_identify_is_told_to_update() {
    let Some(t) = T::new() else { return };
    t.lab
        .h
        .on::<StorageIdentify, _>(|_| Err(HelperError::unsupported_operation("storage.identify")));
    let ex = t.ex(CallerRole::Admin);
    let old_ops = |t: &T| {
        [
            Method::ZfsResolvePath,
            Method::BtrfsSubvolumeShow,
            Method::PathStat,
        ]
        .iter()
        .map(|m| {
            t.lab
                .h
                .logged()
                .iter()
                .filter(|c| c.op == m.as_str())
                .count()
        })
        .sum::<usize>()
    };
    let before = old_ops(&t);
    let d = ex.project_detail(NODE, "media").await.unwrap();
    assert_eq!(d.storage, None, "{d:?}");
    assert!(d.dataset.is_none());
    let e = d.storage_error.as_deref().unwrap();
    assert!(
        e.contains("does not serve storage.identify")
            && e.contains("hlctrl privileges --update --node box4"),
        "{e}"
    );
    // The rest is answered.
    assert!(d.project_dir.is_some() && !d.compose_files.is_empty());
    assert!(d.render_error.is_none(), "{d:?}");
    assert!(d.services.iter().any(|s| s.name == "web"));
    let l = ex.service_list(NODE, "media").await.unwrap();
    assert!(l.storage_error.is_some());
    let web = l.services.iter().find(|s| s.summary.name == "web").unwrap();
    assert!(web.data.iter().all(|d| d.storage.is_none()), "{web:?}");
    // Whether there is a `.env` is not known: its keys are `null` with the
    // reason, never an empty list.
    let v = ex
        .describe(&DescribeReq {
            kind: DescribeKind::Project,
            node: NODE.to_string(),
            project: Some("media".into()),
            name: None,
        })
        .await
        .unwrap();
    assert_eq!(v["env_keys"], Value::Null, "{v}");
    assert!(
        v["env_keys_error"]
            .as_str()
            .is_some_and(|e| e.contains("does not serve storage.identify")),
        "{v}"
    );
    // A path query: a project directory stays one; another path is `none`
    // with `exists: null` and the note, kept on a multi-node query.
    let apps = t.apps();
    let p = ex
        .classify_path(NODE, &format!("{apps}/media"), None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Project, "{p:?}");
    assert_eq!(p.exists, None);
    let r = ex
        .which_path(
            &format!("{apps}/media/misc/x"),
            &[(NODE.to_string(), None), (NODE.to_string(), None)],
        )
        .await
        .unwrap();
    let p = &r.detail.paths[0];
    assert_eq!(p.kind, PathKind::None, "{p:?}");
    assert_eq!(p.exists, None, "{p:?}");
    assert!(
        p.notes
            .iter()
            .any(|n| n.contains("does not serve storage.identify")),
        "{p:?}"
    );
    assert_eq!(old_ops(&t), before, "no fallback to the policy-bound ops");
}

/// [`lacks_identify`] reads the typed errors, never the text.
#[test]
fn lacks_identify_matches_the_typed_refusals_only() {
    assert!(lacks_identify(&HlError::UnsupportedOperation {
        node: "n".into(),
        op: "storage.identify".into(),
    }));
    assert!(lacks_identify(&HlError::HelperSchemaMismatch {
        node: "n".into(),
        op: Method::StorageIdentify,
        helper_version: "0".into(),
        client_version: "1".into(),
        params: true,
        result: false,
    }));
    assert!(!lacks_identify(&HlError::UnsupportedOperation {
        node: "n".into(),
        op: "zfs.pools".into(),
    }));
    assert!(!lacks_identify(&HlError::Helper {
        node: "n".into(),
        error: Box::new(HelperError::internal("storage.identify does not serve")),
    }));
}

/// On a btrfs node a subvolume is reported as one: its own kind, or a note
/// when the path is also a project directory.
#[tokio::test]
async fn a_btrfs_subvolume_is_classified_as_one() {
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    let apps = t.apps();
    t.lab
        .st()
        .subvolumes
        .insert(format!("{apps}/media/misc"), (300, "uuid-test".into()));
    let ex = t.ex(CallerRole::Admin);
    let p = ex
        .classify_path(NODE, &format!("{apps}/media/misc"), None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Subvolume, "{p:?}");
    assert_eq!(serde_json::to_value(p.kind).unwrap(), "subvolume");
    let p = ex
        .classify_path(NODE, &format!("{apps}/media"), None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Project, "{p:?}");
    assert!(
        p.notes.iter().any(|n| n == "the path is a btrfs subvolume"),
        "{p:?}"
    );
    // A directory the helper says is not a subvolume is a directory.
    std::fs::create_dir_all(t.lab.apps().join("media/plain")).unwrap();
    let p = ex
        .classify_path(NODE, &format!("{apps}/media/plain"), None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Directory, "{p:?}");
}

/// A btrfs identity lookup that fails leaves the storage unknown, with the
/// reason, and fails an admin's path query: never `directory`.
#[tokio::test]
async fn a_failed_subvolume_lookup_is_never_a_directory() {
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    fail_identity(&t, ErrorKind::Internal);
    let ex = t.ex(CallerRole::Admin);
    let d = ex.project_detail(NODE, "media").await.unwrap();
    assert_eq!(d.storage, None, "{d:?}");
    assert!(
        d.storage_error
            .as_deref()
            .unwrap()
            .contains("identify failed"),
        "{d:?}"
    );
    let l = ex.service_list(NODE, "media").await.unwrap();
    assert_eq!(l.storage, None);
    assert!(l.storage_error.is_some());
    let web = l.services.iter().find(|s| s.summary.name == "web").unwrap();
    assert!(!web.data.is_empty());
    assert!(web.data.iter().all(|d| d.storage.is_none()), "{web:?}");
    let path = format!("{}/media/misc", t.apps());
    let e = ex.classify_path(NODE, &path, None).await.unwrap_err();
    assert!(e.to_string().contains("identify failed"), "{e}");
}

/// A plain directory on a filesystem that is neither ZFS nor btrfs is a
/// directory, definitively, with no dataset.
#[tokio::test]
async fn a_plain_directory_on_another_filesystem_is_a_directory() {
    let Some(t) = T::on(Filesystem::Directory) else {
        return;
    };
    let p = t
        .ex(CallerRole::Admin)
        .classify_path(NODE, &format!("{}/media/misc", t.apps()), None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Directory, "{p:?}");
    assert!(p.dataset.is_none());
    assert_eq!(p.exists, Some(true));
}

/// A directory beneath none of the node's policy roots is identified as any
/// other: here the tempdir above the projects root, which is the mountpoint
/// of dataset `tank`, and a directory inside it.
#[tokio::test]
async fn an_admin_directory_outside_every_root_resolves_its_dataset() {
    let Some(t) = T::new() else { return };
    let outside = t.lab.apps().parent().unwrap().display().to_string();
    std::fs::create_dir_all(format!("{outside}/elsewhere")).unwrap();
    t.lab.st().datasets.get_mut("tank").unwrap().mountpoint = Some(outside.clone());
    let ex = t.ex(CallerRole::Admin);
    let r = ex
        .which_path(&outside, &[(NODE.to_string(), None)])
        .await
        .unwrap();
    let p = &r.detail.paths[0];
    assert_eq!(p.exists, Some(true), "{p:?}");
    assert_eq!(p.kind, PathKind::Dataset, "{p:?}");
    let ds = p.dataset.as_ref().unwrap();
    assert_eq!((ds.name.as_str(), ds.is_root), ("tank", true));
    assert!(!p.notes.iter().any(|n| n.contains("policy root")), "{p:?}");
    let p = ex
        .classify_path(NODE, &format!("{outside}/elsewhere"), None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Directory, "{p:?}");
    let ds = p.dataset.as_ref().unwrap();
    assert_eq!(
        (ds.name.as_str(), ds.is_root, ds.relative_path.as_deref()),
        ("tank", false, Some("elsewhere"))
    );
    assert!(
        p.next.iter().any(|n| n.tool == "homelab_file_read"),
        "{p:?}"
    );
}

/// A nonexistent path is `none` with `exists: false`, inside a project or
/// outside every root alike.
#[tokio::test]
async fn a_nonexistent_path_is_none() {
    let Some(t) = T::new() else { return };
    let ex = t.ex(CallerRole::Admin);
    for path in [
        format!("{}/media/nothing", t.apps()),
        "/nonexistent-hlctrl-test/x".to_string(),
    ] {
        let p = ex.classify_path(NODE, &path, None).await.unwrap();
        assert_eq!(p.kind, PathKind::None, "{p:?}");
        assert_eq!(p.exists, Some(false), "{p:?}");
        assert!(p.notes.iter().any(|n| n == "nothing exists at the path"));
    }
}

/// Block entries in the node policy do not touch the storage answer: the
/// policy would refuse the dataset and the directory, and which, the
/// detail and the service list still say what they are, without fetching
/// the policy at all.
#[tokio::test]
async fn block_entries_are_never_consulted_for_storage() {
    use crate::fs::guard::{Operation, Target};
    use crate::fs::path::DatasetName;
    let Some(lab) = Lab::with_blocks(Filesystem::Zfs, &["media/misc"], &["tank/apps/media"]) else {
        return;
    };
    let Some(t) = T::with_lab(lab) else { return };
    let apps = t.apps();
    let ex = t.ex(CallerRole::Admin);
    let before = policy_fetches(&t);
    let p = ex
        .classify_path(NODE, &format!("{apps}/media/misc"), None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Directory, "{p:?}");
    assert_eq!(p.dataset.as_ref().unwrap().name, "tank/apps/media");
    let d = ex.project_detail(NODE, "media").await.unwrap();
    assert_eq!(d.storage, Some(StorageKind::Dataset), "{d:?}");
    assert!(d.storage_error.is_none(), "{d:?}");
    let l = ex.service_list(NODE, "media").await.unwrap();
    assert_eq!(l.storage, Some(StorageKind::Dataset));
    assert_eq!(policy_fetches(&t), before, "the policy was fetched");
    // The policy refuses both, so an answer that consulted it would differ.
    let pol = t.lab.h.priv_client(NODE, "hlctrl").policy().await.unwrap();
    assert!(policy_fetches(&t) > before, "the count sees a fetch");
    let misc = crate::fs::path::NormPath::parse(&format!("{apps}/media/misc")).unwrap();
    assert!(
        !pol.guard()
            .evaluate(Target::Path(&misc), Operation::Read)
            .is_allowed()
    );
    let ds = DatasetName::parse("tank/apps/media").unwrap();
    assert!(
        !pol.guard()
            .evaluate(Target::Dataset(&ds), Operation::Read)
            .is_allowed()
    );
}

/// The admin's project directory comes from its containers' compose labels,
/// which need no node policy: a project the helper cannot place (here the
/// node policy does not name its root) is still described in full.
#[tokio::test]
async fn the_admins_project_directory_comes_from_the_labels() {
    use hlctrl_priv::proto::docker_ops::{LocateResult, ProjectSource};
    use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};
    let Some(t) = T::new() else { return };
    t.lab.h.on::<ComposeLocate, _>(|p| {
        Ok(LocateResult {
            dir: PathRef {
                root: RootName::parse("elsewhere").unwrap(),
                rel: RelPath::parse(p.project.as_str()).unwrap(),
            },
            files: vec![RelPath::parse("compose.yaml").unwrap()],
            from: ProjectSource::Probe,
        })
    });
    let apps = t.apps();
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    assert_eq!(
        d.project_dir.as_deref(),
        Some(format!("{apps}/media").as_str())
    );
    assert_eq!(d.compose_files, [format!("{apps}/media/compose.yaml")]);
    assert!(d.project_dir_error.is_none(), "{d:?}");
    assert_eq!(d.storage, Some(StorageKind::Dataset));
    // A tenant's directory is the helper's (the containment of its
    // projects), and its root is unknown here: the directory is `None`,
    // `project_dir_error` says why, and the rest is still answered.
    let d = t.ex(tenant()).project_detail(NODE, "media").await.unwrap();
    assert!(d.project_dir.is_none(), "{d:?}");
    let e = d.project_dir_error.as_deref().unwrap();
    assert!(e.contains("names no root elsewhere"), "{e}");
    assert!(d.services.iter().any(|s| s.name == "web"), "{d:?}");
    assert_eq!(d.storage, None);
}

/// A project with no container whose located directory cannot be named
/// (the node policy does not name its root) is still found, its directory
/// `None` with `project_dir_error`: never "not found".
#[tokio::test]
async fn a_project_without_containers_whose_dir_cannot_be_named_is_still_found() {
    use hlctrl_priv::proto::docker_ops::{LocateResult, ProjectSource};
    use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};
    let Some(t) = T::new() else { return };
    t.lab.st().containers.retain(|c| c.project != "media");
    t.lab.h.on::<ComposeLocate, _>(|p| {
        Ok(LocateResult {
            dir: PathRef {
                root: RootName::parse("elsewhere").unwrap(),
                rel: RelPath::parse(p.project.as_str()).unwrap(),
            },
            files: vec![RelPath::parse("compose.yaml").unwrap()],
            from: ProjectSource::Probe,
        })
    });
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    assert!(d.project_dir.is_none(), "{d:?}");
    assert!(
        d.project_dir_error
            .as_deref()
            .is_some_and(|e| e.contains("names no root elsewhere")),
        "{d:?}"
    );
    let v = serde_json::to_value(&d).unwrap();
    assert!(v["project_dir_error"].is_string(), "{v}");
    let text = render_project(&d);
    assert!(text.contains("  dir error: "), "{text}");
}

/// A tenant's path that only holds one of its binds is not identified
/// (`storage.identify` takes no role, so the controller contains it): kind
/// `none`, `exists: null`, the binds shown.
#[tokio::test]
async fn a_tenant_path_that_only_holds_a_bind_is_not_identified() {
    let Some(t) = T::new() else { return };
    let apps = t.apps();
    let before = t.lab.h.calls_of(Method::StorageIdentify).len();
    let p = t
        .ex(tenant())
        .classify_path(NODE, &apps, Some(&media_only()))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::None, "{p:?}");
    assert_eq!(p.exists, None);
    assert!(p.dataset.is_none());
    assert!(
        p.bindings.iter().any(|b| b.relation == Relation::Contains),
        "{p:?}"
    );
    let asked: Vec<String> = t.lab.h.calls_of(Method::StorageIdentify)[before..]
        .iter()
        .map(|c| c.params["path"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(!asked.contains(&apps), "{asked:?}");
}

/// A project in scope that cannot be read is skipped with a note when the
/// path is not in its directory (its binds are not shown; the storage
/// answer is unchanged), and is the error when its directory holds the
/// path. Here traefik has no container, so its locate failure fails its
/// read.
#[tokio::test]
async fn an_unreadable_project_is_noted_unless_it_owns_the_path() {
    use hlctrl_priv::proto::docker_ops::{LocateResult, ProjectSource};
    use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};
    let Some(t) = T::new() else { return };
    t.lab.st().containers.retain(|c| c.project != "traefik");
    let apps = t.lab.apps();
    t.lab.h.on::<ComposeLocate, _>(move |p| {
        let name = p.project.as_str();
        if name == "traefik" {
            return Err(HelperError::internal("locate failed (test)"));
        }
        let dir = apps.join(name);
        if !dir.is_dir() {
            return Err(HelperError::new(ErrorKind::NotFound, name));
        }
        Ok(LocateResult {
            dir: PathRef {
                root: RootName::parse("apps").unwrap(),
                rel: RelPath::parse(name).unwrap(),
            },
            files: ["compose.yaml"]
                .iter()
                .filter(|f| dir.join(f).is_file())
                .map(|f| RelPath::parse(f).unwrap())
                .collect(),
            from: ProjectSource::Probe,
        })
    });
    let ex = t.ex(CallerRole::Admin);
    let p = ex
        .classify_path(NODE, &format!("{}/media/data", t.apps()), None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::ServiceDir, "{p:?}");
    assert_eq!(
        p.dataset.as_ref().map(|d| d.name.as_str()),
        Some("tank/apps/media")
    );
    assert!(
        p.notes.iter().any(|n| n
            .starts_with("project traefik could not be read: its bindings are not shown:")
            && n.contains("locate failed")),
        "{p:?}"
    );
    let e = ex
        .classify_path(NODE, &format!("{}/traefik", t.apps()), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("locate failed"), "{e}");
}

/// A project the helper does not locate (outside its policy roots) but
/// whose containers name its directory: the directory is known, and the
/// render error says why it is not rendered, never that no directory is
/// known.
#[tokio::test]
async fn an_unlocated_project_with_containers_says_why_it_is_not_rendered() {
    let Some(t) = T::new() else { return };
    t.lab.h.on::<ComposeLocate, _>(|p| {
        Err(HelperError::new(
            ErrorKind::NotFound,
            p.project.as_str().to_string(),
        ))
    });
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    let dir = format!("{}/media", t.apps());
    assert_eq!(d.project_dir.as_deref(), Some(dir.as_str()));
    let e = d.render_error.as_deref().unwrap();
    assert!(
        e.contains("renders only projects beneath its policy roots") && e.contains(&dir),
        "{e}"
    );
    assert!(!e.contains("knows no directory"), "{e}");
}

/// A tenant's symlink inside its project that leads out of it (to another
/// project, existing or not) is not identified: kind `none`, `exists: null`,
/// one generic note, and nothing names the target. A symlink that stays
/// inside works, and the admin is told where each leads.
#[tokio::test]
async fn a_tenant_symlink_out_of_its_project_is_not_identified() {
    let Some(t) = T::new() else { return };
    let apps = t.apps();
    let media = t.lab.apps().join("media");
    std::os::unix::fs::symlink(format!("{apps}/traefik"), media.join("escape")).unwrap();
    std::os::unix::fs::symlink(format!("{apps}/traefik/nothing"), media.join("dangle")).unwrap();
    std::os::unix::fs::symlink(format!("{apps}/media/misc"), media.join("inner")).unwrap();
    let ex = t.ex(tenant());
    let scope = media_only();
    let mut seen = Vec::new();
    for name in ["escape", "dangle"] {
        let p = ex
            .classify_path(NODE, &format!("{apps}/media/{name}"), Some(&scope))
            .await
            .unwrap();
        assert_eq!(p.kind, PathKind::None, "{p:?}");
        assert_eq!(p.exists, None, "{p:?}");
        assert!(p.dataset.is_none(), "{p:?}");
        let text = serde_json::to_string(&p).unwrap();
        assert!(!text.contains("traefik"), "{text}");
        seen.push(p.notes.clone());
    }
    // The two read alike: whether the target exists is not told either.
    assert_eq!(seen[0], seen[1]);
    let p = ex
        .classify_path(NODE, &format!("{apps}/media/inner"), Some(&scope))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Directory, "{p:?}");
    assert_eq!(p.exists, Some(true));
    assert!(!p.notes.iter().any(|n| n.contains("resolves to")), "{p:?}");
    // The admin sees where it leads.
    let p = t
        .ex(CallerRole::Admin)
        .classify_path(NODE, &format!("{apps}/media/escape"), None)
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Directory, "{p:?}");
    assert!(
        p.notes
            .iter()
            .any(|n| n == &format!("the path resolves to {apps}/traefik (a symlink is followed)")),
        "{p:?}"
    );
}

/// A tenant's bind directory and `.env` that are symlinks out of its
/// project are not identified either: the data directory's storage is
/// `null` and the `.env` is not shown, while the admin sees both.
#[tokio::test]
async fn a_tenant_bind_or_env_symlinked_out_of_its_project_is_not_identified() {
    let Some(t) = T::new() else { return };
    let apps = t.apps();
    let media = t.lab.apps().join("media");
    std::fs::remove_dir_all(media.join("data")).unwrap();
    std::os::unix::fs::symlink(format!("{apps}/traefik"), media.join("data")).unwrap();
    std::fs::remove_file(media.join(".env")).unwrap();
    std::os::unix::fs::symlink(format!("{apps}/traefik/compose.yaml"), media.join(".env")).unwrap();
    let data_storage = |l: &ServiceList| {
        l.services
            .iter()
            .find(|s| s.summary.name == "web")
            .and_then(|s| s.data.iter().find(|d| d.relative_path == "data"))
            .map(|d| d.storage)
    };
    let l = t.ex(tenant()).service_list(NODE, "media").await.unwrap();
    assert_eq!(data_storage(&l), Some(None), "{l:?}");
    let d = t.ex(tenant()).project_detail(NODE, "media").await.unwrap();
    assert!(d.env_file.is_none(), "{d:?}");
    let l = t
        .ex(CallerRole::Admin)
        .service_list(NODE, "media")
        .await
        .unwrap();
    assert_eq!(
        data_storage(&l),
        Some(Some(StorageKind::Directory)),
        "{l:?}"
    );
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    assert_eq!(d.env_file, Some(format!("{apps}/media/.env")));
}
