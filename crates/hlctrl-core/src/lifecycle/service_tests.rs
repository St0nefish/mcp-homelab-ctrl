//! `service::create` end to end over a [`Lab`] node: the steps against the
//! node's state on every filesystem, the refusals before anything runs, a
//! run that stops part-way and its re-run, and the approval it asks.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{ComposeVerb, ItemStatus, RenderItem};
use hlctrl_priv::proto::ops::HolderTool;

use super::ctx::LifecycleCtx;
use super::lab::{AskingJudge, Filesystem, Lab, LabCompose};
use super::scaffold::{HealthcheckTest, ScaffoldService};
use super::service::{self, DataSpec, DataStorage, NetworkDef, SeedFile, ServiceCreateReq};
use super::{Journal, Outcome, StepStatus};
use crate::caller::{CallerRole, TenantAllowance};
use crate::config::Config;
use crate::error::HlError;
use crate::inventory::Inventory;
use crate::standards::StandardsConfig;

struct T {
    lab: Lab,
    inv: Inventory,
    cfg: Config,
    standards: StandardsConfig,
    compose: LabCompose,
    judge: AskingJudge,
}

impl T {
    fn on(fs: Filesystem) -> Option<Self> {
        let lab = Lab::with(fs)?;
        Some(Self {
            inv: lab.inventory(),
            cfg: Config::with_state_root("/nonexistent"),
            standards: Lab::standards(),
            compose: lab.compose(),
            judge: AskingJudge::default(),
            lab,
        })
    }

    fn new() -> Option<Self> {
        Self::on(Filesystem::Zfs)
    }

    fn ctx_as(&self, caller: CallerRole) -> LifecycleCtx<'_> {
        LifecycleCtx {
            runner: Arc::new(self.lab.h.clone()),
            inv: &self.inv,
            cfg: &self.cfg,
            caller,
            standards: Some(&self.standards),
            file_rules: None,
            tool: HolderTool::Cli,
            reason: None,
            compose: &self.compose,
            judge: &self.judge,
        }
    }

    fn ctx(&self) -> LifecycleCtx<'_> {
        self.ctx_as(CallerRole::Admin)
    }

    fn compose_text(&self, project: &str) -> String {
        std::fs::read_to_string(self.lab.apps().join(project).join("compose.yaml")).unwrap()
    }

    /// A clean project made the normal way: `project_create` with one
    /// scaffolded service.
    async fn scaffolded(&self, project: &str) {
        let req = super::create::CreateReq {
            node: "box4".into(),
            project: project.into(),
            scaffold: Some(vec![svc("web")]),
            ..Default::default()
        };
        super::create::create(&self.ctx(), req).await.unwrap();
    }
}

fn svc(name: &str) -> ScaffoldService {
    ScaffoldService {
        name: name.into(),
        image: "nginx:latest".into(),
        healthcheck: Some(HealthcheckTest::Shell("true".into())),
        ..ScaffoldService::default()
    }
}

fn req(project: &str, service: ScaffoldService) -> ServiceCreateReq {
    ServiceCreateReq {
        node: "box4".into(),
        project: project.into(),
        service,
        ..Default::default()
    }
}

fn data(name: &str, storage: DataStorage, mount: &str) -> DataSpec {
    DataSpec {
        name: name.into(),
        storage,
        mount: mount.into(),
        read_only: false,
        props: Default::default(),
        owner: None,
        group: None,
        mode: None,
        files: Vec::new(),
    }
}

fn statuses(j: &Journal) -> Vec<(String, StepStatus)> {
    j.steps.iter().map(|s| (s.id.clone(), s.status)).collect()
}

fn ids(v: &[(&str, StepStatus)]) -> Vec<(String, StepStatus)> {
    v.iter().map(|(i, s)| ((*i).to_string(), *s)).collect()
}

/// A parsed YAML snippet, for comparing one declaration against another.
fn m_of(text: &str) -> hlctrl_priv::yaml::Value {
    hlctrl_priv::yaml::value(text).unwrap()
}

fn rule(e: &HlError) -> Option<String> {
    crate::error::envelope(e)["rule"]
        .as_str()
        .map(str::to_string)
}

use StepStatus::{Done, Failed, NotRun, Skipped};

/// The full call on ZFS: a seeded directory and a child dataset, the
/// service written with its binds, started, verified; the file keeps its
/// comments and the other service.
#[tokio::test]
async fn a_create_makes_the_data_writes_the_service_and_starts_it() {
    let Some(t) = T::new() else { return };
    let mut r = req("media", svc("api"));
    r.start = true;
    r.service.temporary = true;
    let mut config = data("config", DataStorage::Dir, "/config");
    config.files = vec![SeedFile {
        path: "app.yaml".into(),
        content: "a: 1\n".into(),
    }];
    config.read_only = true;
    r.data = vec![config, data("db", DataStorage::Dataset, "/var/lib/db")];
    r.service.networks = vec!["net-media".into()];
    let j = service::create(&t.ctx(), r).await.unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[
            ("data:config", Done),
            ("seed:config", Done),
            ("data:db", Done),
            ("sanoid:db", Done),
            ("compose", Done),
            ("up", Done),
            ("verify", Done),
        ]),
        "{}",
        j.render()
    );
    assert_eq!(j.lifecycle, super::Lifecycle::ServiceCreate);
    let apps = t.lab.apps();
    assert_eq!(
        std::fs::read_to_string(apps.join("media/config/app.yaml")).unwrap(),
        "a: 1\n"
    );
    assert!(t.lab.st().datasets.contains_key("tank/apps/media/db"));
    assert!(t.lab.st().sanoid.contains_key("tank/apps/media/db"));
    let text = t.compose_text("media");
    let y: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&text).unwrap();
    assert!(y["services"]["web"].is_mapping(), "{text}");
    let api = &y["services"]["api"];
    assert_eq!(api["image"].as_str(), Some("nginx:latest"));
    let vols = api["volumes"].as_sequence().unwrap();
    assert_eq!(
        vols[0]["source"].as_str(),
        Some("${PROJECT_BASE_PATH}/config"),
        "{text}"
    );
    assert_eq!(vols[0]["read_only"].as_bool(), Some(true));
    assert_eq!(vols[1]["target"].as_str(), Some("/var/lib/db"));
    assert_eq!(api["labels"]["hlctrl.temporary"].as_str(), Some("true"));
    assert!(api["networks"]["net-media"].is_mapping(), "{text}");
    // Started, and read back.
    assert!(
        t.lab
            .st()
            .compose
            .iter()
            .any(|(p, v, s)| p == "media" && *v == ComposeVerb::Up && s == &["api"])
    );
    assert_eq!(j.post_state["containers"][0]["name"], "media-api", "{j:?}");
    assert_eq!(j.post_state["containers"][0]["state"], "running");
    assert_eq!(j.post_state["data"][1]["storage"], "dataset");
    // The plan asked once, with every step.
    let asked = t.judge.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].op, "service.create");
    assert!(
        asked[0]
            .steps
            .iter()
            .any(|s| s.contains("tank/apps/media/db"))
    );
    assert!(asked[0].unlisted_datasets.is_empty());
}

#[tokio::test]
async fn the_preflight_changes_nothing_and_digests_the_plan() {
    let Some(t) = T::new() else { return };
    let before = t.compose_text("media");
    let mk = || {
        let mut r = req("media", svc("api"));
        r.data = vec![data("db", DataStorage::Dataset, "/db")];
        r
    };
    let a = service::preflight(&t.ctx(), mk()).await.unwrap();
    let b = service::preflight(&t.ctx(), mk()).await.unwrap();
    assert_eq!(a.outcome, Outcome::Planned);
    assert!(a.steps.iter().all(|s| s.status == NotRun));
    assert!(a.plan_digest.as_deref().unwrap().starts_with("sha256:"));
    assert_eq!(
        a.plan_digest, b.plan_digest,
        "the same plan digests the same"
    );
    let mut other = mk();
    other.service.image = "httpd:latest".into();
    let c = service::preflight(&t.ctx(), other).await.unwrap();
    assert_ne!(a.plan_digest, c.plan_digest);
    assert_eq!(t.compose_text("media"), before);
    assert!(!t.lab.apps().join("media/db").exists());
    assert!(t.lab.st().compose.is_empty());
    assert!(t.judge.asked().is_empty(), "a preflight asks nothing");
}

/// A run that stops at `up` keeps what it made; the same call again skips
/// it all and finishes.
#[tokio::test]
async fn a_failed_up_stops_the_create_and_a_rerun_finishes_it() {
    let Some(t) = T::new() else { return };
    let mk = || {
        let mut r = req("media", svc("api"));
        r.start = true;
        let mut d = data("config", DataStorage::Dir, "/config");
        d.files = vec![SeedFile {
            path: "conf/app.ini".into(),
            content: "x = 1\n".into(),
        }];
        r.data = vec![d, data("db", DataStorage::Dataset, "/db")];
        r
    };
    t.lab.st().fail_compose.push(ComposeVerb::Up);
    let e = service::create(&t.ctx(), mk()).await.unwrap_err();
    let HlError::Lifecycle(l) = e else {
        panic!("{e:?}")
    };
    assert_eq!(
        statuses(&l.journal),
        ids(&[
            ("data:config", Done),
            ("seed:config", Done),
            ("data:db", Done),
            ("sanoid:db", Done),
            ("compose", Done),
            ("up", Failed),
            ("verify", NotRun),
        ])
    );
    t.lab.st().fail_compose.clear();
    let j = service::create(&t.ctx(), mk()).await.unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[
            ("data:config", Skipped),
            ("seed:config", Skipped),
            ("data:db", Skipped),
            ("sanoid:db", Skipped),
            ("compose", Skipped),
            ("up", Done),
            ("verify", Done),
        ]),
        "{}",
        j.render()
    );
    assert_eq!(
        std::fs::read_to_string(t.lab.apps().join("media/config/conf/app.ini")).unwrap(),
        "x = 1\n"
    );
}

#[tokio::test]
async fn a_dataset_entry_is_a_subvolume_on_btrfs_and_a_directory_on_a_directory_node() {
    for fs in [Filesystem::Btrfs, Filesystem::Directory] {
        let Some(t) = T::on(fs) else { return };
        let mut r = req("media", svc("api"));
        r.data = vec![data("db", DataStorage::Dataset, "/db")];
        let j = service::create(&t.ctx(), r).await.unwrap();
        assert_eq!(
            statuses(&j),
            ids(&[("data:db", Done), ("compose", Done), ("verify", Done)]),
            "{fs:?}: {}",
            j.render()
        );
        let abs = t.lab.apps().join("media/db");
        assert!(abs.is_dir(), "{fs:?}");
        let sub = t
            .lab
            .st()
            .subvolumes
            .contains_key(&abs.display().to_string());
        match fs {
            Filesystem::Btrfs => {
                assert!(sub, "a subvolume on btrfs");
                assert!(j.steps[0].action.contains("btrfs subvolume"));
                assert_eq!(j.post_state["data"][0]["storage"], "subvolume");
            }
            _ => {
                assert!(!sub);
                assert!(j.steps[0].action.contains("create directory"));
                assert!(
                    j.warnings.iter().any(|w| w.contains("plain directory")),
                    "{:?}",
                    j.warnings
                );
                assert_eq!(j.post_state["data"][0]["storage"], "dir");
            }
        }
    }
}

#[tokio::test]
async fn refusals_come_before_anything_runs() {
    let Some(t) = T::new() else { return };
    let before = t.compose_text("media");
    // The name is taken.
    let e = service::create(&t.ctx(), req("media", svc("web")))
        .await
        .unwrap_err();
    assert_eq!(
        rule(&e).as_deref(),
        Some("lifecycle:service_exists"),
        "{e:?}"
    );
    // A network nothing declares.
    let mut s = svc("api");
    s.networks = vec!["net-nowhere".into()];
    let e = service::create(&t.ctx(), req("media", s))
        .await
        .unwrap_err();
    assert_eq!(
        rule(&e).as_deref(),
        Some("lifecycle:unknown_network"),
        "{e:?}"
    );
    // An external network docker does not have.
    let mut r = req("media", svc("api"));
    r.networks = vec![NetworkDef {
        name: "net-gone".into(),
        internal: false,
        external: true,
    }];
    let e = service::create(&t.ctx(), r).await.unwrap_err();
    assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    // Bad data names, a relative mount, a seeded file that escapes.
    for (name, mount, file) in [
        ("../x", "/x", None),
        ("a/b", "/x", None),
        ("secrets", "/x", None),
        ("ok", "rel", None),
        ("ok", "/x", Some("../up")),
    ] {
        let mut r = req("media", svc("api"));
        let mut d = data(name, DataStorage::Dir, mount);
        if let Some(f) = file {
            d.files = vec![SeedFile {
                path: f.into(),
                content: "x".into(),
            }];
        }
        r.data = vec![d];
        let e = service::create(&t.ctx(), r).await.unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{name}: {e:?}");
    }
    // A data directory with someone else's files.
    std::fs::create_dir_all(t.lab.apps().join("media/cache")).unwrap();
    std::fs::write(t.lab.apps().join("media/cache/keep"), "x").unwrap();
    let mut r = req("media", svc("api"));
    r.data = vec![data("cache", DataStorage::Dir, "/cache")];
    let e = service::create(&t.ctx(), r).await.unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:data_exists"), "{e:?}");
    // A healthcheck is required here as in a scaffold.
    let mut s = svc("api");
    s.healthcheck = None;
    let e = service::create(&t.ctx(), req("media", s))
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:healthcheck_required"));
    assert_eq!(t.compose_text("media"), before);
    assert!(t.lab.st().compose.is_empty());
    assert!(t.judge.asked().is_empty());
}

#[tokio::test]
async fn a_flow_style_compose_file_is_edited_by_hand() {
    let Some(t) = T::new() else { return };
    let flow = "name: media\nservices: {web: {image: nginx:latest}}\n";
    std::fs::write(t.lab.apps().join("media/compose.yaml"), flow).unwrap();
    let e = service::create(&t.ctx(), req("media", svc("api")))
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:edit_by_hand"), "{e:?}");
    let env = crate::error::envelope(&e);
    assert_eq!(env["hints"][0]["usage_section"], "lifecycle", "{env}");
    assert_eq!(t.compose_text("media"), flow);
}

/// The compose standards: an error finding the new service brings refuses
/// a tenant and is a warning for the admin.
#[tokio::test]
async fn a_standards_error_refuses_a_tenant_and_warns_the_admin() {
    let Some(t) = T::new() else { return };
    t.scaffolded("photos").await;
    let mk = || {
        let mut r = req("photos", svc("api"));
        r.networks = vec![NetworkDef {
            name: "backend".into(),
            internal: true,
            external: false,
        }];
        r.service.networks = vec!["backend".into()];
        r
    };
    let tenant = CallerRole::Tenant(TenantAllowance::none());
    let before = t.compose_text("photos");
    let e = service::create(&t.ctx_as(tenant.clone()), mk())
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("standards"), "{e:?}");
    assert_eq!(t.compose_text("photos"), before);
    // The same service without the bad network: the tenant adds it.
    let j = service::create(&t.ctx_as(tenant), req("photos", svc("api")))
        .await
        .unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    // The admin is warned, and the service is written.
    let mut r = mk();
    r.service.name = "worker".into();
    let j = service::create(&t.ctx(), r).await.unwrap();
    assert!(
        j.warnings
            .iter()
            .any(|w| w.contains("standards:network_name")),
        "{:?}",
        j.warnings
    );
    assert!(t.compose_text("photos").contains("  backend:\n"));
}

/// What the candidate render reports that no baseline holds is in the ask
/// (the admin's triggers decide); a tenant's refusals refuse the call.
#[tokio::test]
async fn new_items_are_asked_about_and_a_tenants_refusal_refuses() {
    let Some(t) = T::new() else { return };
    t.scaffolded("photos").await;
    let item = RenderItem {
        service: Some("api".into()),
        item: Item::Bind {
            source: "/srv/media".into(),
            rw: false,
        },
        elevated: false,
        rule: "bind:not_allowed".into(),
        status: ItemStatus::New,
    };
    t.lab.st().candidate_items = vec![item.clone()];
    let mut s = svc("api");
    s.mounts = vec![super::scaffold::MountSpec {
        source: "/srv/media".into(),
        target: "/media".into(),
        read_only: true,
    }];
    let j = service::preflight(&t.ctx(), req("photos", s.clone()))
        .await
        .unwrap();
    assert_eq!(j.outcome, Outcome::Planned);
    let p = service::plan(&t.ctx(), req("photos", s.clone()))
        .await
        .unwrap();
    assert_eq!(p.ask.new_items, vec![item]);
    assert_eq!(
        p.ask.project_dir.as_deref(),
        Some(t.lab.apps().join("photos").display().to_string().as_str())
    );
    // A tenant whose render refuses the bind.
    t.lab.st().candidate_refusals = vec![hlctrl_priv::proto::docker_ops::BindViolation {
        service: Some("api".into()),
        kind: hlctrl_priv::proto::docker_ops::HostPathKind::VolumeBind,
        path: "/srv/media".into(),
        rule: "not_allowed".into(),
        item: None,
        written: None,
        detail: None,
        lift: None,
    }];
    let e = service::create(
        &t.ctx_as(CallerRole::Tenant(TenantAllowance::none())),
        req("photos", s),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&e, HlError::Helper { error, .. }
            if error.kind == hlctrl_priv::proto::ErrorKind::BindDenied),
        "{e:?}"
    );
    assert!(!t.compose_text("photos").contains("api:"));
}

/// The list reads back what a create made: the service's state, its
/// temporary marker and each data directory with how it is kept.
#[tokio::test]
async fn the_service_list_shows_state_temporary_and_data() {
    let Some(t) = T::new() else { return };
    let mut r = req("media", svc("api"));
    r.start = true;
    r.service.temporary = true;
    r.data = vec![
        data("config", DataStorage::Dir, "/config"),
        data("db", DataStorage::Dataset, "/db"),
    ];
    service::create(&t.ctx(), r).await.unwrap();
    let ex = crate::explore::Explore {
        runner: Arc::new(t.lab.h.clone()),
        inv: &t.inv,
        cfg: &t.cfg,
        caller: CallerRole::Admin,
        kubernetes: crate::kube::Scope::Admin,
    };
    let list = ex.service_list("box4", "media").await.unwrap();
    let names: Vec<&str> = list
        .services
        .iter()
        .map(|s| s.summary.name.as_str())
        .collect();
    assert_eq!(names, ["api", "web"]);
    let api = &list.services[0];
    assert!(api.temporary);
    assert_eq!(api.summary.state, "running");
    assert_eq!(api.summary.containers, ["media-api"]);
    let kinds: Vec<(&str, Option<crate::explore::StorageKind>, Option<&str>)> = api
        .data
        .iter()
        .map(|d| (d.relative_path.as_str(), d.storage, d.dataset.as_deref()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("config", Some(crate::explore::StorageKind::Directory), None),
            (
                "db",
                Some(crate::explore::StorageKind::Dataset),
                Some("tank/apps/media/db")
            ),
        ]
    );
    assert!(!list.services[1].temporary);
    assert!(list.services[1].data.is_empty());
    assert!(
        list.next
            .iter()
            .any(|n| n.tool == crate::explore::SERVICE_CREATE_TOOL)
    );
}

// ---------------------------------------------------------------------------
// service::remove
// ---------------------------------------------------------------------------

use super::lab::LabVolume;
use super::service::ServiceRemoveReq;

/// `media` with a second service `api` that shares `net-media` and a bind
/// with `web`, and alone uses the network `backend`, the volume `cache`,
/// the directory `config`, `API_TOKEN` from `.env`, the external network
/// `net-internet` and a bind outside the project. `api` runs.
fn two_services(t: &T) {
    let apps = t.lab.apps();
    let dir = apps.join("media").display().to_string();
    let compose = format!(
        "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    networks:\n      \
         net-media: {{}}\n      net-rp-media: {{}}\n    volumes:\n      - type: bind\n        \
         source: {dir}/shared\n        target: /shared\n    environment:\n      \
         S: ${{SHARED_KEY}}\n  # the api\n  api:\n    image: nginx:latest\n    networks:\n      \
         net-media: {{}}\n      backend: {{}}\n      net-internet: {{}}\n    volumes:\n      \
         - type: bind\n        source: {dir}/config\n        target: /config\n      \
         - type: bind\n        source: {dir}/shared\n        target: /shared\n      \
         - type: volume\n        source: cache\n        target: /cache\n      \
         - type: bind\n        source: /srv/outside\n        target: /outside\n    \
         environment:\n      TOKEN: ${{API_TOKEN}}\n      S: ${{SHARED_KEY}}\n      \
         B: ${{PROJECT_BASE_PATH}}\n\nnetworks:\n  net-media:\n    name: net-media\n    \
         internal: true\n  net-rp-media:\n    name: net-rp-media\n    external: true\n  \
         backend:\n    name: media-backend\n    internal: true\n  net-internet:\n    \
         name: net-internet\n    external: true\n\nvolumes:\n  cache: {{}}\n"
    );
    std::fs::write(apps.join("media/compose.yaml"), compose).unwrap();
    std::fs::write(
        apps.join("media/.env"),
        format!("PROJECT_BASE_PATH={dir}\nAPI_TOKEN=abc\nSHARED_KEY=x\n"),
    )
    .unwrap();
    std::fs::create_dir_all(apps.join("media/config/sub")).unwrap();
    std::fs::write(apps.join("media/config/sub/app.ini"), "a=1\n").unwrap();
    std::fs::create_dir_all(apps.join("media/shared")).unwrap();
    let mut st = t.lab.st();
    st.containers.push(super::lab::Ctr {
        name: "media-api".into(),
        project: "media".into(),
        service: "api".into(),
        running: true,
        labels: Default::default(),
    });
    st.networks.push(super::lab::network(
        "media-backend",
        "media",
        true,
        &["media-api"],
    ));
    st.volumes.push(LabVolume {
        name: "media_cache".into(),
        project: "media".into(),
        users: vec!["media-api".into()],
    });
}

fn rm(project: &str, service: &str) -> ServiceRemoveReq {
    ServiceRemoveReq {
        node: "box4".into(),
        project: project.into(),
        service: service.into(),
        ..Default::default()
    }
}

fn names(items: &[super::RemovalItem], kind: &str) -> Vec<String> {
    items
        .iter()
        .filter(|i| i.kind == kind)
        .map(|i| i.name.clone())
        .collect()
}

/// The full removal: what only `api` used goes, what it shares stays,
/// what lies outside the project is left for the owner; the file keeps its
/// comments and the other service; the run is read back.
#[tokio::test]
async fn a_removal_takes_what_only_the_service_used_and_keeps_the_rest() {
    let Some(t) = T::new() else { return };
    two_services(&t);
    let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
        .await
        .unwrap();
    assert_eq!(pre.outcome, Outcome::Planned);
    assert_eq!(pre.lifecycle, super::Lifecycle::ServiceRemove);
    assert_eq!(
        names(&pre.removed, "network"),
        ["backend"],
        "{}",
        pre.render()
    );
    assert_eq!(names(&pre.removed, "volume"), ["cache"]);
    assert_eq!(names(&pre.removed, "bind_dir"), ["config"]);
    assert_eq!(names(&pre.removed, "env_key"), ["API_TOKEN"]);
    assert_eq!(names(&pre.kept, "network"), ["net-media"]);
    let shared = pre.kept.iter().find(|k| k.kind == "bind").unwrap();
    assert_eq!(shared.shared_with, ["web"]);
    let mut kept_keys = names(&pre.kept, "env_key");
    kept_keys.sort();
    assert_eq!(kept_keys, ["PROJECT_BASE_PATH", "SHARED_KEY"]);
    let left: Vec<&str> = pre.left_for_you.iter().map(|l| l.what.as_str()).collect();
    assert!(left.iter().any(|w| w.contains("/srv/outside")), "{left:?}");
    assert!(left.iter().any(|w| w.contains("net-internet")), "{left:?}");
    assert!(
        pre.removed
            .iter()
            .find(|i| i.kind == "volume")
            .unwrap()
            .irreversible
    );
    assert_eq!(
        statuses(&pre),
        ids(&[
            ("stop", NotRun),
            ("rm", NotRun),
            ("path:config", NotRun),
            ("volume:media_cache", NotRun),
            ("network:media-backend", NotRun),
            ("compose", NotRun),
            ("env", NotRun),
            ("verify", NotRun),
        ])
    );
    assert!(t.judge.asked().is_empty(), "a preflight asks nothing");
    let mut req = rm("media", "api");
    req.plan_digest = pre.plan_digest.clone();
    let j = service::remove(&t.ctx(), req).await.unwrap();
    assert!(j.steps.iter().all(|s| s.status == Done), "{}", j.render());
    let text = t.compose_text("media");
    let y: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&text).unwrap();
    assert!(y["services"]["api"].is_null(), "{text}");
    assert!(y["services"]["web"].is_mapping(), "{text}");
    assert!(y["networks"]["backend"].is_null(), "{text}");
    assert!(y["networks"]["net-media"].is_mapping(), "{text}");
    assert!(
        y["networks"]["net-internet"].is_mapping(),
        "external: untouched"
    );
    assert!(y.get("volumes").is_none(), "{text}");
    assert!(text.contains("# the api"), "the comment above stays");
    assert!(j.warnings.iter().any(|w| w.contains("comment above")));
    let env = std::fs::read_to_string(t.lab.apps().join("media/.env")).unwrap();
    assert!(!env.contains("API_TOKEN"), "{env}");
    assert!(env.contains("SHARED_KEY=x\n") && env.contains("PROJECT_BASE_PATH="));
    assert!(!t.lab.apps().join("media/config").exists());
    assert!(t.lab.apps().join("media/shared").is_dir());
    let st = t.lab.st();
    assert!(st.volumes.is_empty());
    assert!(!st.networks.iter().any(|n| n.name == "media-backend"));
    assert!(st.networks.iter().any(|n| n.name == "net-media"));
    assert!(!st.containers.iter().any(|c| c.name == "media-api"));
    assert!(st.containers.iter().any(|c| c.name == "media-web"));
    drop(st);
    assert_eq!(j.post_state["service_exists"], false, "{:?}", j.post_state);
    assert_eq!(j.post_state["ok"], true);
    assert_eq!(j.post_state["residual"], serde_json::json!([]));
    let asked = t.judge.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].op, "service.remove");
    assert!(asked[0].destructive);
    assert!(asked[0].steps.iter().any(|s| s.contains("IRREVERSIBLE")));
}

/// A `*` or `&` that is data (a cron line, a `groups[*]` expression, `&&`, a
/// comment) is no anchor or alias: the removal plans and runs over a file
/// that holds them.
#[tokio::test]
async fn stars_and_ampersands_in_env_lines_and_comments_do_not_block_a_removal() {
    let Some(t) = T::new() else { return };
    two_services(&t);
    let path = t.lab.apps().join("media/compose.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let cron = "      - SPEEDTEST_SCHEDULE=0 */6 * * *\n";
    let role = "      - GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH=contains(groups[*], 'admins') && 'Admin' || 'Viewer'\n";
    let web = text.replace(
        "    environment:\n      S: ${SHARED_KEY}\n  # the api\n",
        &format!(
            "    environment:\n      - S=${{SHARED_KEY}}\n{cron}{role}  # the api *arr & co\n"
        ),
    );
    let both = web.replace(
        "    environment:\n      TOKEN: ${API_TOKEN}\n      S: ${SHARED_KEY}\n      B: ${PROJECT_BASE_PATH}\n",
        &format!(
            "    environment:\n      - TOKEN=${{API_TOKEN}}\n      - S=${{SHARED_KEY}}\n      - B=${{PROJECT_BASE_PATH}}\n{cron}{role}"
        ),
    );
    assert_ne!(both, text);
    std::fs::write(&path, format!("# the *arr stack\n{both}")).unwrap();
    let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
        .await
        .unwrap();
    assert_eq!(pre.outcome, Outcome::Planned, "{}", pre.render());
    let mut req = rm("media", "api");
    req.plan_digest = pre.plan_digest.clone();
    let j = service::remove(&t.ctx(), req).await.unwrap();
    assert!(j.steps.iter().all(|s| s.status == Done), "{}", j.render());
    let after = t.compose_text("media");
    assert!(after.contains("SPEEDTEST_SCHEDULE=0 */6 * * *"), "{after}");
    assert!(after.contains("groups[*]"), "{after}");
    assert!(after.contains("# the *arr stack"), "{after}");
    let y: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&after).unwrap();
    assert!(y["services"]["api"].is_null(), "{after}");
    assert!(y["services"]["web"].is_mapping(), "{after}");
}

/// A plan that changed since its preflight is refused, nothing done.
#[tokio::test]
async fn an_apply_with_a_stale_digest_is_plan_changed() {
    let Some(t) = T::new() else { return };
    two_services(&t);
    let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
        .await
        .unwrap();
    let again = service::remove_preflight(&t.ctx(), rm("media", "api"))
        .await
        .unwrap();
    assert_eq!(
        pre.plan_digest, again.plan_digest,
        "the same plan digests the same"
    );
    std::fs::remove_dir_all(t.lab.apps().join("media/config")).unwrap();
    let before = t.compose_text("media");
    let mut req = rm("media", "api");
    req.plan_digest = pre.plan_digest;
    let e = service::remove(&t.ctx(), req).await.unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:plan_changed"), "{e:?}");
    assert_eq!(t.compose_text("media"), before);
    assert!(t.lab.st().compose.is_empty());
    assert!(t.judge.asked().is_empty());
}

#[tokio::test]
async fn dependents_and_the_last_service_are_refused() {
    let Some(t) = T::new() else { return };
    let e = service::remove(&t.ctx(), rm("media", "web"))
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:last_service"), "{e:?}");
    let env = crate::error::envelope(&e);
    assert_eq!(env["hints"][0]["usage_section"], "lifecycle", "{env}");
    two_services(&t);
    let text = t.compose_text("media").replacen(
        "    image: nginx:latest\n",
        "    image: nginx:latest\n    depends_on: [api]\n",
        1,
    );
    std::fs::write(t.lab.apps().join("media/compose.yaml"), &text).unwrap();
    let e = service::remove(&t.ctx(), rm("media", "api"))
        .await
        .unwrap_err();
    assert_eq!(
        rule(&e).as_deref(),
        Some("lifecycle:service_has_dependents"),
        "{e:?}"
    );
    assert_eq!(crate::error::envelope(&e)["data"]["dependents"][0], "web");
    let e = service::remove(&t.ctx(), rm("media", "nope"))
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    assert_eq!(t.compose_text("media"), text);
    assert!(t.judge.asked().is_empty());
}

/// `remove_data: false`: the directory and the volume stay (and the
/// volume's declaration), the rest goes.
#[tokio::test]
async fn keep_data_keeps_directories_and_volumes() {
    let Some(t) = T::new() else { return };
    two_services(&t);
    let mut req = rm("media", "api");
    req.remove_data = false;
    let j = service::remove(&t.ctx(), req).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    assert!(t.lab.apps().join("media/config/sub/app.ini").is_file());
    assert_eq!(t.lab.st().volumes.len(), 1);
    let kept: Vec<_> = j
        .kept
        .iter()
        .filter(|k| k.why.as_deref().is_some_and(|w| w.contains("remove_data")))
        .map(|k| k.kind.as_str())
        .collect();
    assert_eq!(kept, ["volume", "bind_dir"], "{}", j.render());
    let text = t.compose_text("media");
    assert!(text.contains("volumes:\n  cache: {}"), "{text}");
    assert!(!text.contains("  api:"), "{text}");
    assert!(
        !t.lab
            .st()
            .networks
            .iter()
            .any(|n| n.name == "media-backend")
    );
}

/// A service in an included fragment: the fragment it empties is deleted
/// with its include entry, and the project still renders; a flow-style
/// include is edited by hand.
#[tokio::test]
async fn an_emptied_fragment_goes_with_its_include_entry() {
    let Some(t) = T::new() else { return };
    let apps = t.lab.apps();
    std::fs::create_dir_all(apps.join("media/extra")).unwrap();
    std::fs::write(
        apps.join("media/extra/api.yaml"),
        "services:\n  api:\n    image: nginx:latest\n    networks:\n      net-media: {}\n",
    )
    .unwrap();
    let main = super::lab::MEDIA_COMPOSE.replace(
        "name: media\n",
        "name: media\ninclude:\n  - extra/api.yaml\n",
    );
    // Flow style first: refused, nothing changed.
    let flow = main.replace(
        "include:\n  - extra/api.yaml\n",
        "include: [extra/api.yaml]\n",
    );
    std::fs::write(apps.join("media/compose.yaml"), &flow).unwrap();
    let e = service::remove(&t.ctx(), rm("media", "api"))
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:edit_by_hand"), "{e:?}");
    assert!(apps.join("media/extra/api.yaml").is_file());
    std::fs::write(apps.join("media/compose.yaml"), &main).unwrap();
    let j = service::remove(&t.ctx(), rm("media", "api")).await.unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[
            ("stop", Skipped),
            ("rm", Skipped),
            ("compose", Done),
            ("verify", Done),
        ]),
        "{}",
        j.render()
    );
    assert!(!apps.join("media/extra/api.yaml").exists());
    assert_eq!(t.compose_text("media"), super::lab::MEDIA_COMPOSE);
    assert!(names(&j.removed, "fragment")[0].ends_with("extra/api.yaml"));
}

/// A child dataset the service's data is kept in is destroyed with its
/// sanoid section; on btrfs a subvolume is deleted; on a directory node the
/// directory is removed with no undo.
#[tokio::test]
async fn a_services_dataset_is_destroyed_with_it() {
    for fs in [Filesystem::Zfs, Filesystem::Btrfs, Filesystem::Directory] {
        let Some(t) = T::on(fs) else { return };
        let mut r = req("media", svc("api"));
        r.start = true;
        r.data = vec![data("db", DataStorage::Dataset, "/db")];
        service::create(&t.ctx(), r).await.unwrap();
        let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
            .await
            .unwrap();
        let j = service::remove(&t.ctx(), rm("media", "api")).await.unwrap();
        assert_eq!(j.outcome, Outcome::Complete, "{fs:?}: {}", j.render());
        assert!(!t.lab.apps().join("media/db").exists(), "{fs:?}");
        match fs {
            Filesystem::Zfs => {
                assert!(!t.lab.st().datasets.contains_key("tank/apps/media/db"));
                assert!(!t.lab.st().sanoid.contains_key("tank/apps/media/db"));
                assert!(t.lab.st().datasets.contains_key("tank/apps/media"));
                let step = pre
                    .steps
                    .iter()
                    .find(|s| s.id == "dataset:tank/apps/media/db")
                    .unwrap_or_else(|| panic!("{}", pre.render()));
                assert!(step.action.contains("no undo"), "{}", step.action);
                assert_eq!(names(&pre.removed, "dataset"), ["db"]);
            }
            Filesystem::Btrfs => {
                assert_eq!(names(&pre.removed, "subvolume"), ["db"], "{}", pre.render());
            }
            _ => {
                let i = pre.removed.iter().find(|i| i.kind == "bind_dir").unwrap();
                assert!(i.irreversible);
                assert!(pre.steps.iter().any(|s| s.action.contains("no undo")));
            }
        }
    }
}

/// A run that stops part-way (a volume another container still mounts)
/// keeps what it did; the same call again, once that is cleared, finishes.
#[tokio::test]
async fn a_partial_removal_is_finished_by_a_rerun() {
    let Some(t) = T::new() else { return };
    two_services(&t);
    t.lab.st().volumes[0].users.push("traefik-proxy".into());
    let e = service::remove(&t.ctx(), rm("media", "api"))
        .await
        .unwrap_err();
    let HlError::Lifecycle(l) = e else {
        panic!("{e:?}")
    };
    assert_eq!(
        statuses(&l.journal),
        ids(&[
            ("stop", Done),
            ("rm", Done),
            ("path:config", Done),
            ("volume:media_cache", Failed),
            ("network:media-backend", NotRun),
            ("compose", NotRun),
            ("env", NotRun),
            ("verify", NotRun),
        ])
    );
    assert!(t.compose_text("media").contains("  api:"));
    t.lab.st().volumes[0].users.clear();
    let j = service::remove(&t.ctx(), rm("media", "api")).await.unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[
            ("stop", Skipped),
            ("rm", Skipped),
            ("volume:media_cache", Done),
            ("network:media-backend", Done),
            ("compose", Done),
            ("env", Done),
            ("verify", Done),
        ]),
        "{}",
        j.render()
    );
}

/// What the node still has after its step ended is the residual: reported,
/// and left for the owner.
#[tokio::test]
async fn a_residual_is_reported() {
    let Some(t) = T::new() else { return };
    two_services(&t);
    t.lab.st().sticky_volumes = true;
    let j = service::remove(&t.ctx(), rm("media", "api")).await.unwrap();
    assert_eq!(j.post_state["ok"], false, "{:?}", j.post_state);
    assert_eq!(j.post_state["residual"], serde_json::json!(["media_cache"]));
    assert!(j.left_for_you.iter().any(|l| l.kind == "residual"));
}

/// A compose step that finds no container of the named service
/// (`no_matching_containers`) is skipped here: the call knows the service
/// from its compose file.
#[tokio::test]
async fn no_matching_containers_is_a_skipped_step() {
    struct NoMatch(LabCompose, Arc<std::sync::Mutex<super::lab::LabState>>);
    #[async_trait::async_trait]
    impl super::compose_step::ComposeStep for NoMatch {
        async fn run(
            &self,
            node: &str,
            project: &hlctrl_priv::proto::types::ProjectName,
            verb: ComposeVerb,
            services: &[hlctrl_priv::proto::types::ServiceName],
        ) -> crate::error::Result<serde_json::Value> {
            if matches!(verb, ComposeVerb::Stop | ComposeVerb::Rm) {
                // The container went away between the read and the run.
                let mut st = self.1.lock().unwrap();
                st.containers.retain(|c| c.name != "media-api");
                for n in &mut st.networks {
                    n.members.retain(|m| m.container != "media-api");
                }
                drop(st);
                return Err(HlError::NoMatchingContainers {
                    services: services.iter().map(ToString::to_string).collect(),
                });
            }
            self.0.run(node, project, verb, services).await
        }
    }
    let Some(t) = T::new() else { return };
    two_services(&t);
    let compose = NoMatch(t.lab.compose(), t.lab.state.clone());
    let mut ctx = t.ctx();
    ctx.compose = &compose;
    let j = service::remove(&ctx, rm("media", "api")).await.unwrap();
    assert_eq!(j.steps[0].status, Skipped, "{}", j.render());
    assert_eq!(j.steps[1].status, Skipped);
    assert_eq!(j.outcome, Outcome::Complete);
}

/// A tenant removes what the file tools let it: the compose entry and its
/// declarations, files and empty directories; a volume and a non-empty
/// directory are left for the owner. Its project meets the standards (a
/// tenant's compose write is refused an error finding).
#[tokio::test]
async fn a_tenant_leaves_volumes_and_trees_for_the_owner() {
    let Some(t) = T::new() else { return };
    t.scaffolded("photos").await;
    let mut r = req("photos", svc("api"));
    r.start = true;
    r.volumes = vec![service::VolumeDef {
        name: "cache".into(),
        external: false,
    }];
    r.service.mounts = vec![super::scaffold::MountSpec {
        source: "cache".into(),
        target: "/cache".into(),
        read_only: false,
    }];
    let mut config = data("config", DataStorage::Dir, "/config");
    config.files = vec![SeedFile {
        path: "app.yaml".into(),
        content: "a: 1\n".into(),
    }];
    r.data = vec![config, data("empty", DataStorage::Dir, "/empty")];
    service::create(&t.ctx(), r).await.unwrap();
    t.lab.st().volumes.push(LabVolume {
        name: "photos_cache".into(),
        project: "photos".into(),
        users: vec!["photos-api".into()],
    });
    let tenant = CallerRole::Tenant(TenantAllowance::none());
    let j = service::remove(&t.ctx_as(tenant), rm("photos", "api"))
        .await
        .unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    let left: Vec<&str> = j.left_for_you.iter().map(|l| l.kind.as_str()).collect();
    assert!(left.contains(&"volume"), "{left:?}");
    assert!(left.contains(&"bind_dir"), "{left:?}");
    let apps = t.lab.apps();
    assert!(apps.join("photos/config/app.yaml").is_file());
    assert!(
        !apps.join("photos/empty").exists(),
        "an empty directory goes"
    );
    assert_eq!(t.lab.st().volumes.len(), 1);
    let text = t.compose_text("photos");
    assert!(!text.contains("  api:"), "{text}");
    assert!(
        text.contains("  cache: {}"),
        "the kept volume keeps its declaration: {text}"
    );
}

// ---------------------------------------------------------------------------
// service::remove of an orphan: the render no longer defines the service
// ---------------------------------------------------------------------------

/// A container of `media` whose service its compose file no longer defines.
/// `oneoff` gives it the label docker gives a compose one-off (a job).
fn orphan(t: &T, name: &str, service: &str, running: bool, oneoff: bool) {
    let mut st = t.lab.st();
    st.containers.push(super::lab::Ctr {
        name: name.into(),
        project: "media".into(),
        service: service.into(),
        running,
        labels: if oneoff {
            [("com.docker.compose.oneoff".to_string(), "True".to_string())].into()
        } else {
            Default::default()
        },
    });
}

/// A service the compose file no longer defines, whose containers still
/// carry its labels: the plan is those containers and nothing else, the run
/// removes them, and the compose file is not touched.
#[tokio::test]
async fn an_orphan_removal_takes_the_containers_and_nothing_else() {
    let Some(t) = T::new() else { return };
    orphan(&t, "media-old", "old", false, false);
    let before = t.compose_text("media");
    let pre = service::remove_preflight(&t.ctx(), rm("media", "old"))
        .await
        .unwrap();
    assert_eq!(pre.outcome, Outcome::Planned);
    assert_eq!(
        statuses(&pre),
        ids(&[("orphan_rm:media-old", NotRun), ("verify", NotRun)])
    );
    assert_eq!(names(&pre.removed, "orphan_container"), ["media-old"]);
    assert_eq!(
        pre.removed[0].detail.as_deref(),
        Some("exited"),
        "{:?}",
        pre.removed
    );
    assert!(
        pre.kept.is_empty() && pre.removed.len() == 1,
        "nothing else is traced: {}",
        pre.render()
    );
    let left: Vec<&str> = pre.left_for_you.iter().map(|l| l.kind.as_str()).collect();
    assert!(left.contains(&"anonymous_volume"), "{left:?}");
    assert!(left.contains(&"data"), "{left:?}");
    assert!(
        pre.left_for_you
            .iter()
            .any(|l| l.what.contains("anonymous volumes") && l.why.contains("without -v")),
        "{:?}",
        pre.left_for_you
    );
    assert!(
        pre.left_for_you
            .iter()
            .any(|l| l.why.contains("no service definition remains")),
        "{:?}",
        pre.left_for_you
    );
    assert!(
        pre.warnings.iter().any(|w| w.contains("remove_data")),
        "{:?}",
        pre.warnings
    );
    assert!(t.judge.asked().is_empty(), "a preflight asks nothing");
    assert_eq!(
        t.compose_text("media"),
        before,
        "a preflight writes nothing"
    );

    let mut req = rm("media", "old");
    req.plan_digest = pre.plan_digest.clone();
    let j = service::remove(&t.ctx(), req).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    assert_eq!(
        statuses(&j),
        ids(&[("orphan_rm:media-old", Done), ("verify", Done)])
    );
    assert_eq!(
        t.compose_text("media"),
        before,
        "the file holds no such service"
    );
    {
        let st = t.lab.st();
        assert!(!st.containers.iter().any(|c| c.name == "media-old"));
        assert!(st.containers.iter().any(|c| c.name == "media-web"));
    }
    assert_eq!(j.post_state["service_exists"], false, "{:?}", j.post_state);
    assert_eq!(j.post_state["ok"], true);
    let asked = t.judge.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].op, "service.remove");
    assert!(asked[0].destructive);
    assert!(
        asked[0]
            .steps
            .iter()
            .any(|s| s.contains("orphan container media-old")),
        "{:?}",
        asked[0].steps
    );
    // The same call again: no container carries the label, so there is
    // nothing to remove.
    let e = service::remove(&t.ctx(), rm("media", "old"))
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
}

/// A running orphan is stopped first: the plan says so in its step and its
/// item, and the node's helper refuses a running container without `stop`,
/// so a run that completes proves the plan asked for it.
#[tokio::test]
async fn a_running_orphan_is_stopped_and_then_removed() {
    let Some(t) = T::new() else { return };
    orphan(&t, "media-old", "old", true, false);
    let pre = service::remove_preflight(&t.ctx(), rm("media", "old"))
        .await
        .unwrap();
    assert_eq!(
        pre.removed[0].detail.as_deref(),
        Some("running: stopped first, then removed"),
        "{:?}",
        pre.removed
    );
    let step = pre
        .steps
        .iter()
        .find(|s| s.id == "orphan_rm:media-old")
        .unwrap();
    assert!(
        step.action
            .starts_with("stop and remove orphan container media-old")
            && step
                .action
                .contains("it is running, so it is stopped first"),
        "{}",
        step.action
    );
    let j = service::remove(&t.ctx(), rm("media", "old")).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    assert!(!t.lab.st().containers.iter().any(|c| c.name == "media-old"));
}

/// A compose one-off of the same service label is left for the job tools:
/// it is not in the plan, it is warned of, and it is still there after.
#[tokio::test]
async fn job_containers_are_left_out_and_warned_of() {
    let Some(t) = T::new() else { return };
    orphan(&t, "media-old", "old", false, false);
    orphan(&t, "media-old-job-0123456789abcdef", "old", false, true);
    let pre = service::remove_preflight(&t.ctx(), rm("media", "old"))
        .await
        .unwrap();
    assert_eq!(names(&pre.removed, "orphan_container"), ["media-old"]);
    assert!(
        pre.warnings
            .iter()
            .any(|w| w.contains("job container") && w.contains("media-old-job-0123456789abcdef")),
        "{:?}",
        pre.warnings
    );
    let j = service::remove(&t.ctx(), rm("media", "old")).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    let st = t.lab.st();
    assert!(
        st.containers
            .iter()
            .any(|c| c.name == "media-old-job-0123456789abcdef"),
        "the job container stays"
    );
    assert!(!st.containers.iter().any(|c| c.name == "media-old"));
    drop(st);
    assert_eq!(
        j.post_state["job_containers"],
        serde_json::json!(["media-old-job-0123456789abcdef"]),
        "{:?}",
        j.post_state
    );
    assert_eq!(j.post_state["ok"], true);
}

/// A name the render does not define and no container carries is the same
/// `not_found` it always was; a name only job containers carry is too.
#[tokio::test]
async fn a_name_nothing_carries_is_not_found() {
    let Some(t) = T::new() else { return };
    let e = service::remove_preflight(&t.ctx(), rm("media", "ghost"))
        .await
        .unwrap_err();
    let m = match e {
        HlError::NotFound { message, .. } => message,
        e => panic!("not a not_found: {e:?}"),
    };
    assert!(
        m.contains("renders no service ghost") && m.contains("no container"),
        "{m}"
    );
    orphan(&t, "media-old-job-0123456789abcdef", "old", false, true);
    let e = service::remove_preflight(&t.ctx(), rm("media", "old"))
        .await
        .unwrap_err();
    let m = match e {
        HlError::NotFound { message, .. } => message,
        e => panic!("not a not_found: {e:?}"),
    };
    assert!(m.contains("job containers"), "{m}");
}

/// The container set is part of the plan: a container that appeared since
/// the preflight is a different plan, refused before anything runs.
#[tokio::test]
async fn an_orphan_plan_that_changed_is_plan_changed() {
    let Some(t) = T::new() else { return };
    orphan(&t, "media-old", "old", false, false);
    let pre = service::remove_preflight(&t.ctx(), rm("media", "old"))
        .await
        .unwrap();
    orphan(&t, "media-old-2", "old", false, false);
    let mut req = rm("media", "old");
    req.plan_digest = pre.plan_digest.clone();
    let e = service::remove(&t.ctx(), req).await.unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:plan_changed"));
    assert!(t.lab.st().containers.iter().any(|c| c.name == "media-old"));
    // The new plan takes both.
    let j = service::remove(&t.ctx(), rm("media", "old")).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    assert_eq!(
        statuses(&j),
        ids(&[
            ("orphan_rm:media-old", Done),
            ("orphan_rm:media-old-2", Done),
            ("verify", Done),
        ])
    );
}

/// A run whose containers went away between the plan and the run skips
/// every step and is complete, not an error.
#[tokio::test]
async fn an_orphan_run_with_nothing_left_skips_every_step() {
    let Some(t) = T::new() else { return };
    orphan(&t, "media-old", "old", false, false);
    let plan = service::plan_remove(&t.ctx(), rm("media", "old"))
        .await
        .unwrap();
    t.lab.st().containers.retain(|c| c.service != "old");
    let j = service::run_remove(&t.ctx(), plan).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    assert_eq!(
        statuses(&j),
        ids(&[("orphan_rm:media-old", Skipped), ("verify", Done)])
    );
    assert_eq!(j.post_state["ok"], true);
}

/// A grant removes the orphan containers of a project it works on: the
/// helper takes the call for its own project. (Whether the caller is asked
/// is the server's decision, not this one.)
#[tokio::test]
async fn a_tenant_removes_the_orphans_of_its_own_project() {
    let Some(t) = T::new() else { return };
    orphan(&t, "media-old", "old", true, false);
    let tenant = CallerRole::Tenant(TenantAllowance::none());
    let j = service::remove(&t.ctx_as(tenant), rm("media", "old"))
        .await
        .unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    assert!(!t.lab.st().containers.iter().any(|c| c.name == "media-old"));
}

/// `owner`, `group` and `mode` of a `data` entry reach what is made: the
/// mode of a plain directory, the owner and mode of a child dataset; a bad
/// mode is refused before anything runs.
#[tokio::test]
async fn data_entries_take_owner_group_and_mode() {
    use std::os::unix::fs::PermissionsExt;
    let Some(t) = T::new() else { return };
    let mut r = req("media", svc("api"));
    let mut config = data("config", DataStorage::Dir, "/config");
    config.mode = Some("0750".into());
    let mut db = data("db", DataStorage::Dataset, "/db");
    db.owner = Some("1234".into());
    db.group = Some("1234".into());
    db.mode = Some("0700".into());
    r.data = vec![config, db];
    let j = service::create(&t.ctx(), r).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    let mode = std::fs::metadata(t.lab.apps().join("media/config"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o750, "{mode:o}");
    let created = t.lab.st().datasets["tank/apps/media/db"]
        .created_with
        .clone()
        .unwrap();
    assert_eq!(created["mode"], 0o700, "{created}");
    assert!(!created["owner"].is_null(), "{created}");

    let mut r = req("media", svc("other"));
    let mut bad = data("bad", DataStorage::Dir, "/bad");
    bad.mode = Some("9999".into());
    r.data = vec![bad];
    let e = service::create(&t.ctx(), r).await.unwrap_err();
    assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    assert!(!t.lab.apps().join("media/bad").exists());
}

const ADMIN: hlctrl_priv::proto::role::Role = hlctrl_priv::proto::role::Role::Admin;

/// A subvolume read on a node that cannot be reached is the error, not "not
/// a subvolume".
#[tokio::test]
async fn an_unreachable_node_is_not_read_as_no_subvolume() {
    use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    let at = PathRef {
        root: RootName::parse("apps").unwrap(),
        rel: RelPath::parse("media").unwrap(),
    };
    assert!(
        super::storage::is_subvolume(&t.ctx(), "box4", &at, ADMIN)
            .await
            .unwrap()
    );
    t.lab.h.lose_node(true);
    let e = super::storage::is_subvolume(&t.ctx(), "box4", &at, ADMIN)
        .await
        .unwrap_err();
    t.lab.h.lose_node(false);
    assert!(matches!(e, HlError::Unreachable { .. }), "{e:?}");
}

/// A subvolume read the helper refuses or fails is the error, not "not a
/// subvolume"; only "nothing there" is `false`.
#[tokio::test]
async fn a_failed_subvolume_read_is_not_read_as_no_subvolume() {
    use hlctrl_priv::proto::btrfs_ops::BtrfsSubvolumeShow;
    use hlctrl_priv::proto::error::{ErrorKind, HelperError};
    use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    let at = PathRef {
        root: RootName::parse("apps").unwrap(),
        rel: RelPath::parse("media").unwrap(),
    };
    for kind in [ErrorKind::Denied, ErrorKind::Internal] {
        t.lab
            .h
            .on::<BtrfsSubvolumeShow, _>(move |_| Err(HelperError::new(kind, "refused (test)")));
        let e = super::storage::is_subvolume(&t.ctx(), "box4", &at, ADMIN)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("refused (test)"), "{e:?}");
    }
    t.lab
        .h
        .on::<BtrfsSubvolumeShow, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "gone")));
    assert!(
        !super::storage::is_subvolume(&t.ctx(), "box4", &at, ADMIN)
            .await
            .unwrap()
    );
}

/// `zfs.resolve_path` over the lab's datasets, answering `fail` for the
/// paths `fail_at` picks (it sees the lab state and the path's `rel`), and
/// `mountpoint: None` for every dataset when `no_mountpoint`.
fn resolve_with(
    t: &T,
    no_mountpoint: bool,
    fail_at: impl Fn(&super::lab::LabState, &str) -> bool + Send + Sync + 'static,
) {
    use hlctrl_priv::proto::error::HelperError;
    use hlctrl_priv::proto::zfs_ops::{Dataset, ZfsResolvePath, ZfsResolvePathResult};
    let state = t.lab.state.clone();
    let root = t.lab.apps();
    t.lab.h.on::<ZfsResolvePath, _>(move |p| {
        let rel = p.path.rel.to_string();
        let st = state.lock().unwrap();
        if fail_at(&st, &rel) {
            return Err(HelperError::internal("resolve failed (test)"));
        }
        let abs = if rel == "." {
            root.display().to_string()
        } else {
            root.join(&rel).display().to_string()
        };
        let owner = st
            .datasets
            .iter()
            .filter(|(_, d)| {
                d.mountpoint
                    .as_deref()
                    .is_some_and(|m| abs == m || abs.starts_with(&format!("{m}/")))
            })
            .max_by_key(|(_, d)| d.mountpoint.as_ref().map_or(0, String::len));
        Ok(match owner {
            Some((name, d)) => ZfsResolvePathResult {
                dataset: Some(Dataset::parse(name).unwrap()),
                snapshot: None,
                mountpoint: if no_mountpoint {
                    None
                } else {
                    d.mountpoint.clone()
                },
            },
            None => ZfsResolvePathResult::default(),
        })
    });
}

/// A failed or incomplete lookup of the project's dataset fails the
/// service-create plan: it is never "no dataset", which would plan a
/// `storage: dataset` data entry as a plain directory.
#[tokio::test]
async fn a_failed_project_dataset_lookup_fails_the_create_plan() {
    for no_mountpoint in [false, true] {
        let Some(t) = T::new() else { return };
        resolve_with(&t, no_mountpoint, move |_, rel| {
            !no_mountpoint && rel == "media"
        });
        let mut r = req("media", svc("api"));
        r.data = vec![data("db", DataStorage::Dataset, "/db")];
        let e = service::create(&t.ctx(), r).await.unwrap_err();
        let text = e.to_string();
        assert!(
            text.contains(if no_mountpoint {
                "mount point of dataset tank/apps/media"
            } else {
                "resolve failed (test)"
            }),
            "{e:?}"
        );
        assert!(!t.lab.apps().join("media/db").exists());
        assert!(!t.lab.st().datasets.contains_key("tank/apps/media/db"));
    }
}

/// An existing `storage: dataset` data directory whose dataset lookup fails
/// fails the plan with that error: it is never "not the dataset"
/// (`lifecycle:data_exists`).
#[tokio::test]
async fn a_failed_lookup_of_existing_dataset_data_fails_the_create_plan() {
    let Some(t) = T::new() else { return };
    std::fs::create_dir_all(t.lab.apps().join("media/db")).unwrap();
    resolve_with(&t, false, |_, rel| rel == "media/db");
    let mut r = req("media", svc("api"));
    r.data = vec![data("db", DataStorage::Dataset, "/db")];
    let e = service::create(&t.ctx(), r).await.unwrap_err();
    assert!(e.to_string().contains("resolve failed (test)"), "{e:?}");
    assert_ne!(rule(&e).as_deref(), Some("lifecycle:data_exists"), "{e:?}");
}

/// A tenant's subvolume lookups in a removal plan are asked as the tenant
/// confined to the project, not as a tenant of no project.
#[tokio::test]
async fn a_tenants_subvolume_lookup_is_asked_for_its_project() {
    use hlctrl_priv::proto::Method;
    use hlctrl_priv::proto::types::ProjectName;
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    let mut r = req("media", svc("api"));
    r.data = vec![data("db", DataStorage::Dataset, "/db")];
    service::create(&t.ctx(), r).await.unwrap();
    let tenant = CallerRole::Tenant(TenantAllowance::none());
    let before = t.lab.h.calls_of(Method::BtrfsSubvolumeShow).len();
    let _ = service::remove_preflight(&t.ctx_as(tenant.clone()), rm("media", "api")).await;
    let media = ProjectName::parse("media").unwrap();
    let want = serde_json::to_value(tenant.role_for([&media])).unwrap();
    let calls = t.lab.h.calls_of(Method::BtrfsSubvolumeShow);
    let db: Vec<_> = calls[before..]
        .iter()
        .filter(|c| c.params["path"]["rel"] == "media/db")
        .collect();
    assert!(!db.is_empty(), "the bind directory was looked up");
    for c in db {
        assert_eq!(c.params["role"], want, "{:?}", c.params);
    }
}

/// Locating a project for a teardown or rename fails when its dataset
/// lookup fails or names no mount point: it never says the directory is not
/// its own dataset's mountpoint on a guess.
#[tokio::test]
async fn a_failed_dataset_lookup_fails_locating_a_project() {
    let Some(t) = T::new() else { return };
    let at = super::teardown::locate(&t.ctx(), "box4", "media")
        .await
        .unwrap();
    assert_eq!(
        at.dataset.as_ref().map(ToString::to_string).as_deref(),
        Some("tank/apps/media")
    );
    let located_err = async || match super::teardown::locate(&t.ctx(), "box4", "media").await {
        Ok(_) => panic!("a failed or incomplete lookup is the error"),
        Err(e) => e,
    };
    resolve_with(&t, false, |_, rel| rel == "media");
    let e = located_err().await;
    assert!(e.to_string().contains("resolve failed (test)"), "{e:?}");
    resolve_with(&t, true, |_, _| false);
    let e = located_err().await;
    assert!(e.to_string().contains("mount point"), "{e:?}");
}

/// A bind directory whose dataset lookup fails fails the removal plan: it
/// is never planned as a plain directory (a tree removal of a dataset).
#[tokio::test]
async fn a_failed_bind_dir_dataset_lookup_fails_the_removal_plan() {
    let Some(t) = T::new() else { return };
    let mut r = req("media", svc("api"));
    r.data = vec![data("db", DataStorage::Dataset, "/db")];
    service::create(&t.ctx(), r).await.unwrap();
    resolve_with(&t, false, |_, rel| rel == "media/db");
    let e = service::remove_preflight(&t.ctx(), rm("media", "api"))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("resolve failed (test)"), "{e:?}");
    assert!(t.lab.st().datasets.contains_key("tank/apps/media/db"));
}

/// The removal's verification of a destroyed dataset whose directory is
/// still there fails when its lookup fails: the run is unverified, never
/// `ok` as though the dataset were gone.
#[tokio::test]
async fn a_failed_lookup_leaves_a_dataset_removal_unverified() {
    use hlctrl_priv::proto::zfs_ops::{ZfsDestroy, ZfsDestroyResult};
    let Some(t) = T::new() else { return };
    let mut r = req("media", svc("api"));
    r.data = vec![data("db", DataStorage::Dataset, "/db")];
    service::create(&t.ctx(), r).await.unwrap();
    // The destroy drops the dataset but leaves its directory; after it, the
    // directory's lookup fails.
    let state = t.lab.state.clone();
    t.lab.h.on::<ZfsDestroy, _>(move |p| {
        let name = p.dataset.to_string();
        if p.dry_run {
            return Ok(ZfsDestroyResult {
                would_destroy: Some(vec![name]),
                reclaim: Some("4M".into()),
                hidden: Some(0),
            });
        }
        state.lock().unwrap().datasets.remove(&name);
        Ok(ZfsDestroyResult::default())
    });
    resolve_with(&t, false, |st, rel| {
        rel == "media/db" && !st.datasets.contains_key("tank/apps/media/db")
    });
    let e = service::remove(&t.ctx(), rm("media", "api"))
        .await
        .unwrap_err();
    let HlError::Lifecycle(l) = e else {
        panic!("{e:?}")
    };
    let verify = l.journal.steps.iter().find(|s| s.id == "verify").unwrap();
    assert_eq!(verify.status, Failed, "{}", l.journal.render());
    assert!(
        l.journal.render().contains("resolve failed (test)"),
        "{}",
        l.journal.render()
    );
    assert_ne!(l.journal.post_state["ok"], true, "{}", l.journal.render());
}

/// `.env` keys stay when another service reads the file whole
/// (`env_file: .env`), and a `COMPOSE_`/`DOCKER_` key always stays.
#[tokio::test]
async fn env_keys_another_service_or_compose_reads_stay() {
    let Some(t) = T::new() else { return };
    two_services(&t);
    let apps = t.lab.apps();
    let text = t.compose_text("media").replacen(
        "      TOKEN: ${API_TOKEN}\n",
        "      TOKEN: ${API_TOKEN}\n      D: ${DOCKER_X}\n",
        1,
    );
    std::fs::write(apps.join("media/compose.yaml"), &text).unwrap();
    let env = std::fs::read_to_string(apps.join("media/.env")).unwrap();
    std::fs::write(apps.join("media/.env"), format!("{env}DOCKER_X=1\n")).unwrap();
    let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
        .await
        .unwrap();
    assert_eq!(
        names(&pre.removed, "env_key"),
        ["API_TOKEN"],
        "{}",
        pre.render()
    );
    let docker = pre
        .kept
        .iter()
        .find(|k| k.kind == "env_key" && k.name == "DOCKER_X")
        .unwrap();
    assert_eq!(docker.why.as_deref(), Some("compose reads it"));

    let text = text.replacen(
        "    image: nginx:latest\n",
        "    image: nginx:latest\n    env_file: .env\n",
        1,
    );
    std::fs::write(apps.join("media/compose.yaml"), &text).unwrap();
    let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
        .await
        .unwrap();
    assert!(
        names(&pre.removed, "env_key").is_empty(),
        "{}",
        pre.render()
    );
    let token = pre
        .kept
        .iter()
        .find(|k| k.kind == "env_key" && k.name == "API_TOKEN")
        .unwrap();
    assert_eq!(
        token.why.as_deref(),
        Some("service web reads .env via env_file")
    );
    assert!(pre.steps.iter().all(|s| s.id != "env"), "no .env edit");
}

/// `remove_data: false` keeps a bound data file too; with `true` it goes.
/// An anonymous volume is left for the owner, named by its container path.
#[tokio::test]
async fn keep_data_keeps_a_bound_file_and_anonymous_volumes_are_left() {
    let Some(t) = T::new() else { return };
    two_services(&t);
    let apps = t.lab.apps();
    let dir = apps.join("media").display().to_string();
    let text = t.compose_text("media").replacen(
        "        target: /config\n",
        &format!(
            "        target: /config\n      - type: bind\n        source: {dir}/api.conf\n        \
             target: /etc/api.conf\n      - type: volume\n        target: /anon\n"
        ),
        1,
    );
    std::fs::write(apps.join("media/compose.yaml"), &text).unwrap();
    std::fs::write(apps.join("media/api.conf"), "x=1\n").unwrap();
    let mut keep = rm("media", "api");
    keep.remove_data = false;
    let pre = service::remove_preflight(&t.ctx(), keep).await.unwrap();
    assert!(
        names(&pre.removed, "bind_file").is_empty(),
        "{}",
        pre.render()
    );
    let kept = pre.kept.iter().find(|k| k.kind == "bind_file").unwrap();
    assert!(kept.name.ends_with("/api.conf"), "{kept:?}");
    assert!(kept.why.as_deref().unwrap().contains("remove_data"));
    let anon: Vec<&str> = pre
        .left_for_you
        .iter()
        .filter(|l| l.kind == "anonymous_volume")
        .map(|l| l.what.as_str())
        .collect();
    assert_eq!(anon.len(), 1, "{anon:?}");
    assert!(anon[0].contains("/anon"), "{anon:?}");
    assert!(
        pre.left_for_you
            .iter()
            .any(|l| l.why.contains("homelab_docker_volumes"))
    );

    let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
        .await
        .unwrap();
    assert_eq!(
        names(&pre.removed, "bind_file"),
        ["api.conf"],
        "{}",
        pre.render()
    );
}

/// Every spelling of a service reading the project's `.env` whole is found.
#[tokio::test]
async fn every_env_file_spelling_of_the_project_env_is_a_reader() {
    for spelling in [
        "env_file: ./.env\n",
        "env_file: [.env]\n",
        "env_file:\n      - path: ./.env\n",
        "env_file: ../media/.env\n",
        "env_file: ./sub/../.env\n",
    ] {
        let Some(t) = T::new() else { return };
        two_services(&t);
        let apps = t.lab.apps();
        let text = t.compose_text("media").replacen(
            "    image: nginx:latest\n",
            &format!("    image: nginx:latest\n    {spelling}"),
            1,
        );
        std::fs::write(apps.join("media/compose.yaml"), &text).unwrap();
        let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
            .await
            .unwrap();
        let token = pre
            .kept
            .iter()
            .find(|k| k.kind == "env_key" && k.name == "API_TOKEN")
            .unwrap_or_else(|| panic!("{spelling:?}: {}", pre.render()));
        assert_eq!(
            token.why.as_deref(),
            Some("service web reads .env via env_file"),
            "{spelling:?}"
        );
    }
}

/// A data owner the account rules refuse is refused at plan, before any
/// step runs.
#[tokio::test]
async fn a_bad_data_owner_is_refused_at_plan_with_nothing_created() {
    let Some(t) = T::new() else { return };
    let before = t.compose_text("media");
    let mut r = req("media", svc("api"));
    let mut d = data("cache", DataStorage::Dir, "/cache");
    d.owner = Some("bad:owner".into());
    r.data = vec![d];
    let e = service::create(&t.ctx(), r).await.unwrap_err();
    assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    assert!(!t.lab.apps().join("media/cache").exists());
    assert_eq!(t.compose_text("media"), before);
}

/// `fragment: true`: the service goes into its own include fragment, with the
/// declarations it needs, and the project's main compose file only gains the
/// `include:` entry. Both callers are planned the same way.
#[tokio::test]
async fn a_fragment_create_writes_the_service_into_its_own_file() {
    let Some(t) = T::new() else { return };
    let before = t.compose_text("media");
    let mut r = req("media", svc("api"));
    r.start = true;
    r.fragment = true;
    r.networks = vec![NetworkDef {
        name: "net-api".into(),
        internal: true,
        external: false,
    }];
    r.service.networks = vec!["net-api".into()];
    let j = service::create(&t.ctx(), r).await.unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[
            ("fragment", Done),
            ("compose", Done),
            ("up", Done),
            ("verify", Done),
        ]),
        "{}",
        j.render()
    );
    let frag_path = t.lab.apps().join("media/api.compose.yaml");
    let frag = std::fs::read_to_string(&frag_path).unwrap();
    let y: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&frag).unwrap();
    assert_eq!(
        y["services"]["api"]["image"].as_str(),
        Some("nginx:latest"),
        "{frag}"
    );
    assert!(y["services"].get("web").is_none(), "{frag}");
    assert_eq!(
        y["networks"]["net-api"]["internal"].as_bool(),
        Some(true),
        "{frag}"
    );
    assert_eq!(
        y["networks"]["net-api"]["name"].as_str(),
        Some("net-api"),
        "{frag}"
    );
    // The project network the service joins is copied in as the main file
    // declares it, so the fragment renders on its own.
    assert_eq!(
        y["networks"]["net-media"],
        m_of("name: net-media\ninternal: true\n"),
        "{frag}"
    );
    // The main file gains the include entry and nothing else; its comments
    // and the other service are untouched.
    let main = t.compose_text("media");
    let m: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&main).unwrap();
    assert_eq!(
        m["include"].as_sequence().unwrap()[0],
        frag_path.to_str().unwrap(),
        "{main}"
    );
    assert!(m["services"].get("api").is_none(), "{main}");
    assert!(m["services"]["web"].is_mapping(), "{main}");
    assert!(m["networks"].get("net-api").is_none(), "{main}");
    assert_ne!(main, before);
    // The network is created and the service started, as any create.
    assert!(
        t.lab
            .st()
            .networks
            .iter()
            .any(|n| n.name == "net-api" && n.internal)
    );
    assert!(
        t.lab
            .st()
            .compose
            .iter()
            .any(|(p, v, s)| p == "media" && *v == ComposeVerb::Up && s == &["api"])
    );
    assert_eq!(j.post_state["containers"][0]["name"], "media-api", "{j:?}");
    // The approval asked once, and it named the fragment it was about to write.
    let asked = t.judge.asked();
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0]
            .steps
            .iter()
            .any(|s| s.contains("api.compose.yaml")),
        "{:?}",
        asked[0].steps
    );
}

/// A fragment create that is only planned writes no file and adds no include.
#[tokio::test]
async fn a_fragment_preflight_writes_nothing() {
    let Some(t) = T::new() else { return };
    let before = t.compose_text("media");
    let mk = |image: &str| {
        let mut r = req("media", svc("api"));
        r.fragment = true;
        r.service.image = image.into();
        r
    };
    let a = service::preflight(&t.ctx(), mk("nginx:latest"))
        .await
        .unwrap();
    assert_eq!(a.outcome, Outcome::Planned);
    assert!(
        !t.lab.apps().join("media/api.compose.yaml").exists(),
        "a preflight writes nothing"
    );
    assert_eq!(t.compose_text("media"), before);
    assert!(a.plan_digest.as_deref().unwrap().starts_with("sha256:"));
    // The fragment's content is part of what the plan digests.
    let b = service::preflight(&t.ctx(), mk("httpd:latest"))
        .await
        .unwrap();
    assert_ne!(a.plan_digest, b.plan_digest);
}

/// The same fragment create again: both writes are already there, so both
/// steps skip and nothing on disk moves.
#[tokio::test]
async fn a_repeated_fragment_create_skips_both_writes() {
    let Some(t) = T::new() else { return };
    let mut r = req("media", svc("api"));
    r.fragment = true;
    service::create(&t.ctx(), r.clone()).await.unwrap();
    let main = t.compose_text("media");
    let frag = std::fs::read_to_string(t.lab.apps().join("media/api.compose.yaml")).unwrap();
    let j = service::create(&t.ctx(), r).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    let st = statuses(&j);
    assert!(st.contains(&("fragment".to_string(), Skipped)), "{:?}", st);
    assert!(st.contains(&("compose".to_string(), Skipped)), "{:?}", st);
    assert_eq!(t.compose_text("media"), main);
    assert_eq!(
        std::fs::read_to_string(t.lab.apps().join("media/api.compose.yaml")).unwrap(),
        frag
    );
}

/// A fragment file that is already there with different content is refused
/// rather than overwritten.
#[tokio::test]
async fn a_fragment_that_differs_from_what_is_there_is_refused() {
    let Some(t) = T::new() else { return };
    let mut r = req("media", svc("api"));
    r.fragment = true;
    let before = t.compose_text("media");
    std::fs::write(
        t.lab.apps().join("media/api.compose.yaml"),
        "services:\n  api:\n    image: httpd:latest\n",
    )
    .unwrap();
    let e = service::create(&t.ctx(), r).await.unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:file_differs"), "{e:?}");
    assert_eq!(t.compose_text("media"), before);
    assert_eq!(
        std::fs::read_to_string(t.lab.apps().join("media/api.compose.yaml")).unwrap(),
        "services:\n  api:\n    image: httpd:latest\n"
    );
}

/// A fragment file that already holds exactly what the run would write is
/// left alone: its step skips and the run carries on.
#[tokio::test]
async fn a_fragment_that_already_holds_the_service_is_left_alone() {
    let Some(t) = T::new() else { return };
    let mut r = req("media", svc("api"));
    r.fragment = true;
    service::create(&t.ctx(), r.clone()).await.unwrap();
    let frag = std::fs::read_to_string(t.lab.apps().join("media/api.compose.yaml")).unwrap();
    // The include entry goes, so the service is gone from the render again
    // and the create is live; the fragment file stays as it was written.
    let main = t.compose_text("media");
    let main = main
        .lines()
        .filter(|l| l.trim() != "include:" && !l.trim().ends_with("/api.compose.yaml"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(t.lab.apps().join("media/compose.yaml"), &main).unwrap();
    let j = service::create(&t.ctx(), r).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    assert!(
        statuses(&j).contains(&("fragment".to_string(), Skipped)),
        "{}",
        j.render()
    );
    assert_eq!(
        std::fs::read_to_string(t.lab.apps().join("media/api.compose.yaml")).unwrap(),
        frag
    );
    assert!(
        t.compose_text("media").contains(&format!(
            "include:\n  - {}",
            t.lab.apps().join("media/api.compose.yaml").display()
        )),
        "{}",
        t.compose_text("media")
    );
}

/// A service the main compose file already defines is not moved into a
/// fragment by a fragment create: it is the ordinary refusal.
#[tokio::test]
async fn a_fragment_create_leaves_a_service_in_the_main_file_alone() {
    let Some(t) = T::new() else { return };
    let before = t.compose_text("media");
    let mut r = req("media", svc("web"));
    r.fragment = true;
    let e = service::create(&t.ctx(), r).await.unwrap_err();
    assert_eq!(
        rule(&e).as_deref(),
        Some("lifecycle:service_exists"),
        "{e:?}"
    );
    assert_eq!(t.compose_text("media"), before);
    assert!(!t.lab.apps().join("media/web.compose.yaml").exists());
}

/// A service that joins a network the project already declares: the fragment
/// carries that declaration as the main file holds it, so the fragment
/// stands on its own and the merge changes nothing.
#[tokio::test]
async fn a_fragment_declares_the_project_network_it_joins() {
    let Some(t) = T::new() else { return };
    let mut r = req("media", svc("api"));
    r.fragment = true;
    r.service.networks = vec!["net-media".into()];
    service::create(&t.ctx(), r).await.unwrap();
    let frag = std::fs::read_to_string(t.lab.apps().join("media/api.compose.yaml")).unwrap();
    let y: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&frag).unwrap();
    assert_eq!(
        y["networks"]["net-media"]["external"].as_bool(),
        None,
        "{frag}"
    );
    assert_eq!(
        y["networks"]["net-media"]["name"].as_str(),
        Some("net-media"),
        "{frag}"
    );
    assert_eq!(
        y["networks"]["net-media"]["internal"].as_bool(),
        Some(true),
        "{frag}"
    );
    assert!(
        y["services"]["api"]["networks"]["net-media"].is_mapping(),
        "{frag}"
    );
}

/// A main file whose `include:` is flow style cannot be edited safely: the
/// whole edit is left to the admin, same as the removal path.
#[tokio::test]
async fn a_flow_style_include_is_left_to_the_admin() {
    let Some(t) = T::new() else { return };
    let main = super::lab::MEDIA_COMPOSE.replace(
        "name: media\n",
        "name: media\ninclude: [extra/blank.yaml]\n",
    );
    std::fs::create_dir_all(t.lab.apps().join("media/extra")).unwrap();
    std::fs::write(
        t.lab.apps().join("media/extra/blank.yaml"),
        "# nothing here\n",
    )
    .unwrap();
    std::fs::write(t.lab.apps().join("media/compose.yaml"), &main).unwrap();
    let mut r = req("media", svc("api"));
    r.fragment = true;
    let e = service::create(&t.ctx(), r).await.unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:edit_by_hand"), "{e:?}");
    assert_eq!(t.compose_text("media"), main);
    assert!(!t.lab.apps().join("media/api.compose.yaml").exists());
}

/// The round trip: a fragment create and its removal leave no fragment file,
/// no `include:` entry and no container behind.
#[tokio::test]
async fn a_fragment_service_and_its_file_go_together() {
    let Some(t) = T::new() else { return };
    let before = t.compose_text("media");
    let mut r = req("media", svc("api"));
    r.start = true;
    r.fragment = true;
    r.networks = vec![NetworkDef {
        name: "net-api".into(),
        internal: true,
        external: false,
    }];
    r.service.networks = vec!["net-api".into()];
    service::create(&t.ctx(), r).await.unwrap();
    assert!(t.lab.apps().join("media/api.compose.yaml").is_file());
    let j = service::remove(&t.ctx(), rm("media", "api")).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    assert!(
        !t.lab.apps().join("media/api.compose.yaml").exists(),
        "the fragment goes with the service"
    );
    assert_eq!(
        t.compose_text("media"),
        before,
        "the include entry goes too"
    );
    assert!(
        !t.lab.st().containers.iter().any(|c| c.name == "media-api"),
        "{:?}",
        t.lab.st().containers
    );
    assert!(
        !t.lab.st().networks.iter().any(|n| n.name == "net-api"),
        "{:?}",
        t.lab.st().networks
    );
}

// ---------------------------------------------------------------------------
// service::remove of an orphan: its volumes and networks
// ---------------------------------------------------------------------------

/// `media` as [`leftovers`] writes it: anchors, which the editor refuses.
const ANCHORED: &str = "name: media\n\nx-common: &common\n  restart: unless-stopped\n\n\
     services:\n  web:\n    <<: *common\n    image: nginx:latest\n    networks:\n      \
     net-media: {}\n      net-rp-media: {}\n\nnetworks:\n  net-media:\n    name: net-media\n    \
     internal: true\n  net-rp-media:\n    name: net-rp-media\n    external: true\n  \
     declared-net:\n    name: media-declared\n\nvolumes:\n  declared: {}\n";

/// An orphan `media-old` with the volumes `old` (its own), `shared` (also
/// `media-web`'s) and `declared`, and the networks `media_old` (its own),
/// `net-media` (shared), `media-declared` (declared, unused by any service)
/// and `media_stopped` (a stopped container of `traefik` needs it too).
fn leftovers(t: &T) {
    std::fs::write(t.lab.apps().join("media/compose.yaml"), ANCHORED).unwrap();
    orphan(t, "media-old", "old", false, false);
    let mut st = t.lab.st();
    st.containers.push(super::lab::Ctr {
        name: "other-stopped".into(),
        project: "traefik".into(),
        service: "gone".into(),
        running: false,
        labels: std::collections::BTreeMap::new(),
    });
    st.stopped_networks
        .push(("other-stopped".into(), "media_stopped".into()));
    for n in [
        "media_old",
        "net-media",
        "media-declared",
        "media_stopped",
        "bridge",
    ] {
        st.stopped_networks.push(("media-old".into(), n.into()));
    }
    for n in ["media_old", "media-declared", "media_stopped"] {
        st.networks
            .push(super::lab::network(n, "media", false, &[]));
    }
    for (name, users) in [
        ("media_old", vec!["media-old"]),
        ("media_shared", vec!["media-old", "media-web"]),
        ("media_declared", vec!["media-old"]),
    ] {
        st.volumes.push(LabVolume {
            name: name.into(),
            project: "media".into(),
            users: users.into_iter().map(str::to_string).collect(),
        });
    }
}

fn volume_names(t: &T) -> Vec<String> {
    t.lab.st().volumes.iter().map(|v| v.name.clone()).collect()
}

fn network_names(t: &T) -> Vec<String> {
    t.lab.st().networks.iter().map(|n| n.name.clone()).collect()
}

/// An anchored compose file is no bar to an orphan's removal, which takes
/// what only the orphan used and nothing else.
#[tokio::test]
async fn an_orphan_takes_the_volumes_and_networks_only_it_used() {
    let Some(t) = T::new() else { return };
    leftovers(&t);
    let before = std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap();

    let pre = service::remove_preflight(&t.ctx(), rm("media", "old"))
        .await
        .unwrap();
    assert_eq!(
        statuses(&pre),
        ids(&[
            ("orphan_rm:media-old", NotRun),
            ("volume:media_old", NotRun),
            ("network:media_old", NotRun),
            ("verify", NotRun),
        ])
    );
    assert!(
        pre.steps
            .iter()
            .any(|s| s.id == "volume:media_old" && s.action.contains("IRREVERSIBLE"))
    );
    assert!(
        pre.removed
            .iter()
            .any(|i| i.kind == "volume" && i.irreversible)
    );
    let mut kept = names(&pre.kept, "volume");
    kept.sort();
    assert_eq!(kept, ["declared", "shared"]);
    let mut kept = names(&pre.kept, "network");
    kept.sort();
    assert_eq!(kept, ["media-declared", "media_stopped", "net-media"]);
    assert!(
        pre.kept
            .iter()
            .any(|i| i.name == "media_stopped"
                && i.why.as_deref().unwrap().contains("other-stopped"))
    );

    let mut req = rm("media", "old");
    req.plan_digest = pre.plan_digest.clone();
    let j = service::remove(&t.ctx(), req).await.unwrap();
    assert_eq!(j.outcome, Outcome::Complete);
    assert!(j.post_state["ok"].as_bool().unwrap());
    assert_eq!(volume_names(&t), ["media_shared", "media_declared"]);
    let left = network_names(&t);
    assert!(!left.contains(&"media_old".to_string()), "{left:?}");
    for n in ["net-media", "media-declared", "media_stopped"] {
        assert!(left.contains(&n.to_string()), "{left:?}");
    }
    assert_eq!(
        std::fs::read_to_string(t.lab.apps().join("media/compose.yaml")).unwrap(),
        before
    );
}

/// `remove_data: false` keeps the volumes, not the networks, and is a
/// different plan.
#[tokio::test]
async fn keep_data_keeps_an_orphans_volumes() {
    let Some(t) = T::new() else { return };
    leftovers(&t);
    let with_data = service::remove_preflight(&t.ctx(), rm("media", "old"))
        .await
        .unwrap();
    let mut req = rm("media", "old");
    req.remove_data = false;
    let pre = service::remove_preflight(&t.ctx(), req.clone())
        .await
        .unwrap();
    assert_ne!(pre.plan_digest, with_data.plan_digest);
    assert!(names(&pre.removed, "volume").is_empty());
    assert_eq!(names(&pre.removed, "network"), ["media_old"]);
    service::remove(&t.ctx(), req).await.unwrap();
    assert_eq!(volume_names(&t).len(), 3);
    assert!(!network_names(&t).contains(&"media_old".to_string()));
}

/// An included file that was not read may declare anything: nothing goes.
#[tokio::test]
async fn an_unread_include_leaves_an_orphans_resources() {
    let Some(t) = T::new() else { return };
    leftovers(&t);
    // Outside the project directory, so the render's sources do not hold it.
    std::fs::write(t.lab.apps().join("shared.yaml"), "services: {}\n").unwrap();
    std::fs::write(
        t.lab.apps().join("media/compose.yaml"),
        format!("include:\n  - ../shared.yaml\n{ANCHORED}"),
    )
    .unwrap();
    let pre = service::remove_preflight(&t.ctx(), rm("media", "old"))
        .await
        .unwrap();
    assert!(names(&pre.removed, "volume").is_empty());
    assert!(names(&pre.removed, "network").is_empty());
    assert!(
        pre.left_for_you
            .iter()
            .any(|l| l.what.contains("media_old") && l.why.contains("not read"))
    );
}

/// `kept` and `left_for_you` of the orphan's own volume and network, `(why,
/// why)` each, with neither planned for removal and no step for them.
fn spared(j: &super::Journal) -> (Vec<String>, Vec<String>) {
    assert!(names(&j.removed, "volume").is_empty(), "{}", j.render());
    assert!(names(&j.removed, "network").is_empty(), "{}", j.render());
    assert_eq!(
        statuses(j),
        ids(&[("orphan_rm:media-old", NotRun), ("verify", NotRun)])
    );
    (
        j.kept
            .iter()
            .filter(|i| i.detail.as_deref() == Some("media_old"))
            .filter_map(|i| i.why.clone())
            .collect(),
        j.left_for_you
            .iter()
            .filter(|l| l.what.ends_with(" media_old"))
            .map(|l| l.why.clone())
            .collect(),
    )
}

/// A project of the node with no container, `other`, whose compose file is
/// `text`.
fn idle_project(t: &T, text: &str) {
    let dir = t.lab.apps().join("other");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("compose.yaml"), text).unwrap();
}

/// A volume or network another project declares stays, though that project
/// has no container to show it, however the declaration spells the name.
#[tokio::test]
async fn an_orphan_keeps_what_an_idle_project_declares() {
    let svc = "name: other\n\nservices:\n  app:\n    image: nginx:latest\n";
    for decl in [
        "  x:\n    name: media_old\n    external: true\n",
        "  media_old:\n    external: true\n",
        "  x:\n    external:\n      name: media_old\n",
        // Not external: compose uses the one that exists all the same.
        "  x:\n    name: media_old\n",
    ] {
        let Some(t) = T::new() else { return };
        leftovers(&t);
        idle_project(&t, &format!("{svc}\nvolumes:\n{decl}\nnetworks:\n{decl}"));
        let pre = service::remove_preflight(&t.ctx(), rm("media", "old"))
            .await
            .unwrap();
        let (kept, left) = spared(&pre);
        assert_eq!(kept.len(), 2, "{decl}: {kept:?} {left:?}");
        assert!(
            kept.iter()
                .all(|w| w.ends_with("project declares it: other"))
        );
        service::remove(&t.ctx(), rm("media", "old")).await.unwrap();
        assert!(volume_names(&t).contains(&"media_old".to_string()));
        assert!(network_names(&t).contains(&"media_old".to_string()));
    }

    // One section says nothing of the other, and another name is no claim.
    let Some(t) = T::new() else { return };
    leftovers(&t);
    idle_project(
        &t,
        &format!("{svc}\nvolumes:\n  media_old:\n    external: true\n"),
    );
    let pre = service::remove_preflight(&t.ctx(), rm("media", "old"))
        .await
        .unwrap();
    assert!(names(&pre.removed, "volume").is_empty());
    assert_eq!(names(&pre.removed, "network"), ["media_old"]);
}

/// Another project that cannot be rendered, or whose declarations cannot all
/// be read, leaves both to the owner, naming the project.
#[tokio::test]
async fn an_orphan_leaves_what_another_project_might_declare() {
    let svc = "name: other\n\nservices:\n  app:\n    image: nginx:latest\n";
    for (text, why) in [
        (svc.to_string(), "could not be rendered"),
        (
            format!("include:\n  - ../shared.yaml\n{svc}"),
            "includes a file that was not read",
        ),
    ] {
        let Some(t) = T::new() else { return };
        leftovers(&t);
        std::fs::write(t.lab.apps().join("shared.yaml"), "services: {}\n").unwrap();
        idle_project(&t, &text);
        if why == "could not be rendered" {
            t.lab.unrenderable("other");
        }
        let pre = service::remove_preflight(&t.ctx(), rm("media", "old"))
            .await
            .unwrap();
        let (kept, left) = spared(&pre);
        assert!(kept.is_empty(), "{kept:?}");
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(
            left.iter()
                .all(|w| w.contains("project other: ") && w.contains(why)),
            "{left:?}"
        );
    }
}

/// With anchors: no definition and no container is `not_found`; a defined
/// service's removal is still edited by hand.
#[tokio::test]
async fn an_anchored_file_refuses_only_the_removal_that_edits_it() {
    let Some(t) = T::new() else { return };
    std::fs::write(t.lab.apps().join("media/compose.yaml"), ANCHORED).unwrap();
    let e = service::remove(&t.ctx(), rm("media", "old"))
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    let e = service::remove(&t.ctx(), rm("media", "web"))
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:edit_by_hand"));
}

/// A grant cannot read who else uses a volume or a network: its orphan
/// removal takes the containers and leaves both.
#[tokio::test]
async fn a_tenant_leaves_an_orphans_volumes_and_networks() {
    let Some(t) = T::new() else { return };
    leftovers(&t);
    let tenant = CallerRole::Tenant(TenantAllowance::none());
    let j = service::remove(&t.ctx_as(tenant), rm("media", "old"))
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("orphan_rm:media-old", Done), ("verify", Done)])
    );
    for name in ["docker volume media_old", "docker network media_old"] {
        assert!(
            j.left_for_you.iter().any(|l| l.what.contains(name)),
            "{name}: {:?}",
            j.left_for_you
        );
    }
    assert_eq!(volume_names(&t).len(), 3);
    assert!(network_names(&t).contains(&"media_old".to_string()));
}

// ---------------------------------------------------------------------------
// service::remove and the containers that are not running
// ---------------------------------------------------------------------------

/// A defined service's network stays while a stopped container needs it,
/// named; removing that container frees it. The removed service's own
/// stopped container is no user of it, and neither is a job container, which
/// the removal leaves and nothing starts again, whichever service it is of.
#[tokio::test]
async fn a_removal_keeps_a_network_a_stopped_container_needs() {
    let job = format!("media-api-job-{}", "0a".repeat(8));
    for (name, project) in [("other-idle", "traefik"), ("media-idle", "media")] {
        let Some(t) = T::new() else { return };
        two_services(&t);
        // The service's own, stopped: it goes with the service.
        t.lab.stopped_user("media-api-2", "media", "media-backend");
        t.lab.stopped_user(name, project, "media-backend");
        t.lab.stopped_user(&job, "media", "media-backend");
        t.lab
            .stopped_user("other-run-1", "traefik", "media-backend");
        for c in &mut t.lab.st().containers {
            if c.name == "media-api-2" || c.name == job {
                c.service = "api".into();
            }
            if c.name == "other-run-1" || c.name == job {
                c.labels
                    .insert("com.docker.compose.oneoff".into(), "True".into());
            }
        }
        let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
            .await
            .unwrap();
        assert!(names(&pre.removed, "network").is_empty(), "{name}");
        let kept = pre.kept.iter().find(|k| k.name == "backend").unwrap();
        let why = kept.why.as_deref().unwrap();
        assert_eq!(why, format!("stopped container {name} needs it"));
        assert!(!pre.steps.iter().any(|s| s.id.starts_with("network:")));

        t.lab.st().containers.retain(|c| c.name != name);
        let pre = service::remove_preflight(&t.ctx(), rm("media", "api"))
            .await
            .unwrap();
        assert_eq!(names(&pre.removed, "network"), ["backend"], "{name}");
    }
}

/// A container that cannot be inspected might need the network: it is left
/// to the owner, saying which.
#[tokio::test]
async fn a_removal_leaves_a_network_an_unreadable_container_might_need() {
    let Some(t) = T::new() else { return };
    two_services(&t);
    t.lab.stopped_user("not a name", "traefik", "elsewhere");
    let j = service::remove(&t.ctx(), rm("media", "api")).await.unwrap();
    assert!(names(&j.removed, "network").is_empty());
    let left = j
        .left_for_you
        .iter()
        .find(|l| l.what.contains("media-backend"))
        .unwrap();
    assert!(left.why.contains("not a name could not be inspected"));
    assert!(network_names(&t).contains(&"media-backend".to_string()));
}

/// A tenant reads its own project's stopped containers and no other's: one
/// of its own keeps the network; with none, the removal goes on and says
/// what it did not check.
#[tokio::test]
async fn a_tenants_removal_checks_its_own_stopped_containers_and_says_so() {
    use hlctrl_priv::proto::docker_ops::PsFilter;
    let tenant = || CallerRole::Tenant(TenantAllowance::none());
    let Some(t) = T::new() else { return };
    two_services(&t);
    t.lab.stopped_user("media-idle", "media", "media-backend");
    let pre = service::remove_preflight(&t.ctx_as(tenant()), rm("media", "api"))
        .await
        .unwrap();
    assert!(names(&pre.removed, "network").is_empty());
    assert!(names(&pre.kept, "network").contains(&"backend".to_string()));

    let Some(t) = T::new() else { return };
    two_services(&t);
    t.lab.stopped_user("other-idle", "traefik", "media-backend");
    // The fixture is no standards-clean project, which a tenant's compose
    // write would be refused for.
    let mut ctx = t.ctx_as(tenant());
    ctx.standards = None;
    let j = service::remove(&ctx, rm("media", "api")).await.unwrap();
    assert_eq!(names(&j.removed, "network"), ["backend"], "{}", j.render());
    assert!(!network_names(&t).contains(&"media-backend".to_string()));
    let said = j
        .warnings
        .iter()
        .find(|w| w.contains("media-backend"))
        .unwrap();
    assert!(said.contains("another project") && !said.contains("other-idle"));
    // Nothing beyond its project was asked for.
    for c in t.lab.h.calls_of(hlctrl_priv::proto::Method::DockerPs) {
        let p: hlctrl_priv::proto::docker_ops::DockerPsParams =
            serde_json::from_value(c.params.clone()).unwrap();
        assert!(!matches!(p.filter, PsFilter::All), "{c:?}");
    }
}
