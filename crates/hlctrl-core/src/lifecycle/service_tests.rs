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
        files: Vec::new(),
    }
}

fn statuses(j: &Journal) -> Vec<(String, StepStatus)> {
    j.steps.iter().map(|s| (s.id.clone(), s.status)).collect()
}

fn ids(v: &[(&str, StepStatus)]) -> Vec<(String, StepStatus)> {
    v.iter().map(|(i, s)| ((*i).to_string(), *s)).collect()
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
    let y: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text).unwrap();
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
