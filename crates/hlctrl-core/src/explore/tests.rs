#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hlctrl_priv::proto::Method;
use hlctrl_priv::proto::btrfs_ops::{BtrfsSubvolumeInfo, BtrfsSubvolumeShow};
use hlctrl_priv::proto::docker_ops::ComposeLocate;
use hlctrl_priv::proto::docker_ops::{
    BaselineOrigin, BaselineServiceView, BaselineView, ComposeBaseline, VolumeDetail, VolumeUser,
};
use hlctrl_priv::proto::error::{ErrorKind, HelperError};
use hlctrl_priv::proto::fs_ops::PathStat;
use hlctrl_priv::proto::zfs_ops::{Dataset, ZfsResolvePath, ZfsResolvePathResult};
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
        let lab = Lab::with(fs)?;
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

/// Make the helper refuse every `zfs.resolve_path`, as a block entry in the
/// node policy does.
fn deny_dataset_lookups(t: &T) {
    t.lab.h.on::<ZfsResolvePath, _>(|_| {
        Err(HelperError::new(
            ErrorKind::Denied,
            "the path is on a block entry (test)",
        ))
    });
}

#[tokio::test]
async fn a_denied_dataset_lookup_leaves_storage_unknown_and_says_why() {
    let Some(t) = T::new() else { return };
    deny_dataset_lookups(&t);
    let d = t
        .ex(CallerRole::Admin)
        .project_detail(NODE, "media")
        .await
        .unwrap();
    assert_eq!(d.storage, None, "{d:?}");
    assert!(d.dataset.is_none(), "{d:?}");
    let e = d.storage_error.as_deref().expect("storage_error");
    assert!(e.contains("block entry"), "{e}");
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

/// An admin's dataset lookup that fails is the error of the path query,
/// never a kind read off the stat alone.
#[tokio::test]
async fn a_failed_dataset_lookup_fails_an_admin_path_query() {
    let Some(t) = T::new() else { return };
    deny_dataset_lookups(&t);
    let e = t
        .ex(CallerRole::Admin)
        .classify_path(NODE, &format!("{}/media/misc", t.apps()), None)
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::Denied { .. }), "{e:?}");
}

/// A tenant's refused dataset lookup leaves the path's storage unknown and
/// says why: a directory is kind `none`, never `directory`; a project
/// directory stays `project` (which says nothing about storage).
#[tokio::test]
async fn a_denied_dataset_lookup_is_noted_on_a_tenant_path() {
    let Some(t) = T::new() else { return };
    deny_dataset_lookups(&t);
    let ex = t.ex(tenant());
    let scope = media_only();
    let noted = |p: &PathInfo| {
        p.notes
            .iter()
            .any(|n| n.starts_with("the dataset could not be resolved:") && n.contains("block"))
    };
    let p = ex
        .classify_path(NODE, &format!("{}/media/misc", t.apps()), Some(&scope))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::None, "{p:?}");
    assert_eq!(p.exists, Some(true), "{p:?}");
    assert!(p.dataset.is_none() && noted(&p), "{p:?}");
    let p = ex
        .classify_path(NODE, &format!("{}/media", t.apps()), Some(&scope))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::Project, "{p:?}");
    assert!(p.dataset.is_none() && noted(&p), "{p:?}");
}

#[tokio::test]
async fn a_denied_dataset_lookup_leaves_data_dir_storage_unknown() {
    let Some(t) = T::new() else { return };
    deny_dataset_lookups(&t);
    let l = t
        .ex(CallerRole::Admin)
        .service_list(NODE, "media")
        .await
        .unwrap();
    assert_eq!(l.storage, None, "{l:?}");
    let e = l.storage_error.as_deref().expect("storage_error");
    assert!(e.contains("block entry"), "{e}");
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
}

/// A reply that names the dataset but not its mount point cannot say
/// whether the directory is the dataset: storage is unknown, with the
/// reason, and an admin's path query fails.
#[tokio::test]
async fn a_dataset_without_a_mount_point_is_unknown_storage() {
    let Some(t) = T::new() else { return };
    t.lab.h.on::<ZfsResolvePath, _>(|_| {
        Ok(ZfsResolvePathResult {
            dataset: Some(Dataset::parse("tank/apps/media").unwrap()),
            snapshot: None,
            mountpoint: None,
        })
    });
    let ex = t.ex(CallerRole::Admin);
    let d = ex.project_detail(NODE, "media").await.unwrap();
    assert_eq!(d.storage, None, "{d:?}");
    let e = d.storage_error.as_deref().expect("storage_error");
    assert!(e.contains("mount point of dataset tank/apps/media"), "{e}");
    assert_eq!(d.dataset.as_ref().unwrap().name, "tank/apps/media");
    let l = ex.service_list(NODE, "media").await.unwrap();
    let web = l.services.iter().find(|s| s.summary.name == "web").unwrap();
    assert!(web.data.iter().all(|d| d.storage.is_none()), "{web:?}");
    let e = ex
        .classify_path(NODE, &format!("{}/media/misc", t.apps()), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("mount point"), "{e}");
}

/// An admin's stat that fails (other than "nothing there") is the error,
/// never kind `none`.
#[tokio::test]
async fn a_failed_stat_fails_an_admin_path_query() {
    let Some(t) = T::new() else { return };
    t.lab
        .h
        .on::<PathStat, _>(|_| Err(HelperError::internal("stat failed (test)")));
    let e = t
        .ex(CallerRole::Admin)
        .classify_path(NODE, &format!("{}/media/misc", t.apps()), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("stat failed"), "{e}");
}

/// A tenant's refused stat is "nothing the caller may see", with a note;
/// any other failure is the tenant's error too.
#[tokio::test]
async fn a_denied_stat_is_noted_for_a_tenant() {
    let Some(t) = T::new() else { return };
    let path = format!("{}/media/misc", t.apps());
    let scope = media_only();
    t.lab
        .h
        .on::<PathStat, _>(|_| Err(HelperError::new(ErrorKind::Denied, "refused (test)")));
    let p = t
        .ex(tenant())
        .classify_path(NODE, &path, Some(&scope))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::None);
    assert_eq!(p.exists, None);
    assert!(
        p.notes
            .iter()
            .any(|n| n.starts_with("the path could not be read:")),
        "{p:?}"
    );
    t.lab
        .h
        .on::<PathStat, _>(|_| Err(HelperError::internal("stat failed (test)")));
    assert!(
        t.ex(tenant())
            .classify_path(NODE, &path, Some(&scope))
            .await
            .is_err()
    );
}

fn subvolume_info() -> BtrfsSubvolumeInfo {
    BtrfsSubvolumeInfo {
        uuid: "uuid-test".into(),
        name: None,
        parent_uuid: None,
        received_uuid: None,
        creation_time: None,
        subvolume_id: Some(300),
        generation: None,
        parent_id: None,
        top_level_id: None,
        flags: None,
    }
}

/// On a btrfs node a subvolume is reported as one: its own kind, or a note
/// when the path is also a project directory.
#[tokio::test]
async fn a_btrfs_subvolume_is_classified_as_one() {
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    t.lab.h.on::<BtrfsSubvolumeShow, _>(|p| {
        let rel = p.path.rel.to_string();
        Ok((rel == "media" || rel == "media/misc").then(subvolume_info))
    });
    let ex = t.ex(CallerRole::Admin);
    let apps = t.apps();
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

/// A btrfs subvolume lookup that fails leaves the storage unknown, with the
/// reason, and fails an admin's path query: never `directory`.
#[tokio::test]
async fn a_failed_subvolume_lookup_is_never_a_directory() {
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    t.lab.h.on::<BtrfsSubvolumeShow, _>(|_| {
        Err(HelperError::new(ErrorKind::Denied, "refused (test)"))
    });
    let ex = t.ex(CallerRole::Admin);
    let d = ex.project_detail(NODE, "media").await.unwrap();
    assert_eq!(d.storage, None, "{d:?}");
    assert!(
        d.storage_error.as_deref().unwrap().contains("refused"),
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
    assert!(matches!(e, HlError::Denied { .. }), "{e:?}");
    // A tenant gets kind `none` and the note.
    let p = t
        .ex(tenant())
        .classify_path(NODE, &path, Some(&media_only()))
        .await
        .unwrap();
    assert_eq!(p.kind, PathKind::None, "{p:?}");
    assert!(
        p.notes
            .iter()
            .any(|n| n.starts_with("whether the path is a btrfs subvolume could not be read:")),
        "{p:?}"
    );
}

/// A directory beneath none of the node's policy roots cannot have its
/// dataset looked up: on a ZFS node it is kind `none`, there, and noted,
/// never `directory`.
#[tokio::test]
async fn an_admin_directory_outside_every_root_is_not_called_a_directory() {
    let Some(t) = T::new() else { return };
    let outside = t.lab.apps().parent().unwrap().display().to_string();
    let r = t
        .ex(CallerRole::Admin)
        .which_path(&outside, &[(NODE.to_string(), None)])
        .await
        .unwrap();
    let p = &r.detail.paths[0];
    assert_eq!(p.exists, Some(true), "{p:?}");
    assert_eq!(p.kind, PathKind::Unknown, "{p:?}");
    assert_eq!(serde_json::to_value(p.kind).unwrap(), "unknown");
    assert!(render_path(p).contains(": unknown\n"), "{}", render_path(p));
    assert!(p.dataset.is_none(), "{p:?}");
    assert!(
        p.notes
            .iter()
            .any(|n| n.starts_with("whether the path is a dataset's mountpoint")),
        "{p:?}"
    );
    // It is still there to read by its absolute path.
    assert!(
        p.next.iter().any(|n| n.tool == "homelab_file_read"),
        "{p:?}"
    );
}

/// A project in scope that cannot be read is skipped with a note when the
/// path is not in its directory (its binds are not shown; the storage
/// answer is unchanged), and is the error when its directory holds the
/// path.
#[tokio::test]
async fn an_unreadable_project_is_noted_unless_it_owns_the_path() {
    use hlctrl_priv::proto::docker_ops::{LocateResult, ProjectSource};
    use hlctrl_priv::proto::types::{RelPath, RootName};
    let Some(t) = T::new() else { return };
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
