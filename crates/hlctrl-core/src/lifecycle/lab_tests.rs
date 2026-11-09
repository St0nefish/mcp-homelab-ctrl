//! The lifecycles end to end over a [`Lab`] node: each call's steps in
//! order against the node's state, its approval, its refusals before
//! anything runs, and a run that stops part-way.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use hlctrl_priv::proto::ErrorKind;
use hlctrl_priv::proto::HelperError;
use hlctrl_priv::proto::docker_ops::ComposeVerb;
use hlctrl_priv::proto::fs_ops::SecretDirEnsure;
use hlctrl_priv::proto::ops::HolderTool;
use serde_json::{Value, json};

use super::ctx::LifecycleCtx;
use super::lab::{AskingJudge, Lab, LabCompose, REPLICA_PREFIX};
use super::{Journal, StepStatus};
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
    fn new() -> Option<Self> {
        Self::with(AskingJudge::default())
    }

    fn with(judge: AskingJudge) -> Option<Self> {
        let lab = Lab::new()?;
        Some(Self {
            inv: lab.inventory(),
            cfg: Config::with_state_root("/nonexistent"),
            standards: Lab::standards(),
            compose: lab.compose(),
            judge,
            lab,
        })
    }

    fn ctx(&self) -> LifecycleCtx<'_> {
        self.ctx_as(CallerRole::Admin)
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

    fn datasets(&self) -> Vec<String> {
        self.lab.st().datasets.keys().cloned().collect()
    }

    fn compose_runs(&self) -> Vec<(String, ComposeVerb, Vec<String>)> {
        self.lab.st().compose.clone()
    }
}

fn tenant() -> CallerRole {
    CallerRole::Tenant(TenantAllowance::none())
}

/// `(id, status)` of every step, in order.
fn statuses(j: &Journal) -> Vec<(String, StepStatus)> {
    j.steps.iter().map(|s| (s.id.clone(), s.status)).collect()
}

fn ids(v: &[(&str, StepStatus)]) -> Vec<(String, StepStatus)> {
    v.iter().map(|(i, s)| ((*i).to_string(), *s)).collect()
}

fn partial(e: HlError) -> (Journal, HlError) {
    match e {
        HlError::Lifecycle(l) => (l.journal, l.source),
        e => panic!("expected lifecycle_incomplete, got {e:?}"),
    }
}

fn rule(e: &HlError) -> Option<String> {
    crate::error::envelope(e)["rule"]
        .as_str()
        .map(str::to_string)
}

use StepStatus::{Compensated, Done, Failed, NotRun, Skipped};

// ---------------------------------------------------------------- teardown

fn teardown_req() -> super::teardown::TeardownReq {
    super::teardown::TeardownReq {
        node: "box4".into(),
        project: "media".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_teardown_runs_every_step_in_order_and_leaves_the_rest_listed() {
    let Some(t) = T::new() else { return };
    let media = t.lab.apps().join("media").display().to_string();
    t.lab.unit_naming("media-sync.service", &media);
    let j = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[
            ("compose_down", Done),
            ("own_networks", Skipped),
            ("edit", Done),
            ("self_network", Done),
            ("up", Done),
            ("network_remove", Done),
            ("destroy", Done),
            ("sanoid", Done),
            ("destroy_replica", Done),
        ]),
        "{}",
        j.render()
    );
    assert_eq!(j.outcome, super::Outcome::Complete);
    // The node after it.
    let ds = t.datasets();
    assert!(!ds.contains(&"tank/apps/media".to_string()), "{ds:?}");
    assert!(
        !ds.contains(&format!("{REPLICA_PREFIX}/tank/apps/media")),
        "{ds:?}"
    );
    assert!(!t.lab.apps().join("media").exists());
    assert!(
        t.lab.st().sanoid.is_empty(),
        "the section went through sanoid.get/remove"
    );
    let nets: Vec<String> = t.lab.st().networks.iter().map(|n| n.name.clone()).collect();
    assert_eq!(nets, vec!["net-traefik".to_string()]);
    let traefik = std::fs::read_to_string(t.lab.apps().join("traefik/compose.yaml")).unwrap();
    assert!(!traefik.contains("net-rp-media"), "{traefik}");
    // Compose: down of the project, then up of traefik's service.
    assert_eq!(
        t.compose_runs(),
        vec![
            ("media".into(), ComposeVerb::Down, vec![]),
            ("traefik".into(), ComposeVerb::Up, vec!["proxy".into()]),
        ]
    );
    // One approval, every step listed, marked destructive.
    let asked = t.judge.asked();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].destructive);
    assert_eq!(asked[0].steps.len(), j.steps.len());
    assert_eq!(asked[0].rp_change, Some(("net-rp-media".into(), false)));
    // The sanoid section was a dependent, found through sanoid.get.
    let kinds: Vec<&str> = j.dependents.iter().map(|d| d.kind.as_str()).collect();
    assert!(kinds.contains(&"sanoid_section"), "{kinds:?}");
    assert!(kinds.contains(&"host_reference"), "{kinds:?}");
    assert!(
        t.lab
            .h
            .methods()
            .contains(&hlctrl_priv::proto::method::Method::SanoidGet)
    );
    let left: Vec<&str> = j.left_for_you.iter().map(|l| l.kind.as_str()).collect();
    assert!(left.contains(&"host_reference"), "{left:?}");
    assert!(left.contains(&"named_volume"), "{left:?}");
}

#[tokio::test]
async fn a_declined_teardown_changes_nothing() {
    let Some(t) = T::with(AskingJudge::declining()) else {
        return;
    };
    let before = t.datasets();
    let e = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::ApprovalDeclined { .. }), "{e:?}");
    assert_eq!(t.judge.asked().len(), 1);
    assert_eq!(t.datasets(), before);
    assert!(t.compose_runs().is_empty());
    assert!(t.lab.apps().join("media/compose.yaml").exists());
    assert_eq!(t.lab.st().sanoid.len(), 1);
}

#[tokio::test]
async fn a_hold_on_the_dataset_refuses_the_teardown_for_the_admin_until_released() {
    let Some(t) = T::new() else { return };
    t.lab.hold("tank/apps/media@daily", "keep");
    let e = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap_err();
    assert_eq!(
        rule(&e).as_deref(),
        Some("lifecycle:destroy_blocked"),
        "{e:?}"
    );
    let env = crate::error::envelope(&e);
    assert!(
        env["data"]["blockers"].to_string().contains("keep"),
        "the blocker is named: {env}"
    );
    assert!(
        t.judge.asked().is_empty(),
        "refused before anything is asked"
    );
    assert!(t.compose_runs().is_empty());
    assert!(t.datasets().contains(&"tank/apps/media".to_string()));

    // Named in release_holds, it no longer blocks.
    let mut req = teardown_req();
    req.release_holds = vec![crate::fs::destroy::HoldRef {
        snapshot: "tank/apps/media@daily".into(),
        tag: "keep".into(),
    }];
    let j = super::teardown::preflight(&t.ctx(), req).await.unwrap();
    assert_eq!(j.outcome, super::Outcome::Planned);
}

#[tokio::test]
async fn a_failed_destroy_stops_the_teardown_and_keeps_the_sanoid_section() {
    let Some(t) = T::new() else { return };
    t.lab.fail_destroys();
    let e = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap_err();
    let (j, cause) = partial(e);
    assert_eq!(
        statuses(&j),
        ids(&[
            ("compose_down", Done),
            ("own_networks", Skipped),
            ("edit", Done),
            ("self_network", Done),
            ("up", Done),
            ("network_remove", Done),
            ("destroy", Failed),
            ("sanoid", NotRun),
            ("destroy_replica", NotRun),
        ]),
        "{}",
        j.render()
    );
    assert_eq!(j.outcome, super::Outcome::Partial);
    assert!(cause.to_string().contains("zfs destroy failed"), "{cause}");
    // What did not run did not happen.
    assert_eq!(t.lab.st().sanoid.len(), 1);
    assert!(
        t.datasets()
            .contains(&format!("{REPLICA_PREFIX}/tank/apps/media"))
    );
}

#[tokio::test]
async fn the_teardown_preflight_reports_and_changes_nothing() {
    let Some(t) = T::new() else { return };
    let before = t.datasets();
    let j = super::teardown::preflight(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert_eq!(j.outcome, super::Outcome::Planned);
    assert!(j.steps.iter().all(|s| s.status == NotRun));
    assert!(t.judge.asked().is_empty());
    assert_eq!(t.datasets(), before);
    assert!(t.compose_runs().is_empty());
}

/// A project compose does not render still has its reverse-proxy route
/// removed: its network is read from the compose files as written, and the
/// journal says the render failed.
#[tokio::test]
async fn an_unrenderable_teardown_reads_its_route_from_the_files_as_written() {
    let Some(t) = T::new() else { return };
    t.lab.unrenderable("media");
    // Not attached now: only the file names the network.
    for n in &mut t.lab.st().networks {
        n.members.retain(|m| m.container != "media-web");
    }
    let j = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap();
    let route: Vec<(String, StepStatus)> = statuses(&j)
        .into_iter()
        .filter(|(id, _)| matches!(id.as_str(), "edit" | "up" | "network_remove"))
        .collect();
    assert_eq!(
        route,
        ids(&[("edit", Done), ("up", Done), ("network_remove", Done)]),
        "{}",
        j.render()
    );
    let traefik = std::fs::read_to_string(t.lab.apps().join("traefik/compose.yaml")).unwrap();
    assert!(!traefik.contains("net-rp-media"), "{traefik}");
    assert!(
        j.warnings
            .iter()
            .any(|w| w.contains("compose could not render media") && w.contains("MEDIA_TAG")),
        "{:?}",
        j.warnings
    );
    assert!(!j.left_for_you.iter().any(|l| l.kind == "rp_network"));
}

/// When the files cannot be read either, the network its containers are
/// attached to is still found; one they are not is left for the owner,
/// with a warning naming what was not checked.
#[tokio::test]
async fn an_unreadable_teardown_finds_the_attached_route_and_leaves_the_rest() {
    let Some(t) = T::new() else { return };
    t.lab.unrenderable("media");
    std::fs::write(t.lab.apps().join("media/compose.yaml"), "services: [\n").unwrap();
    let j = super::teardown::preflight(&t.ctx(), teardown_req())
        .await
        .unwrap();
    let ids_: Vec<&str> = j.steps.iter().map(|s| s.id.as_str()).collect();
    assert!(ids_.contains(&"network_remove"), "{ids_:?}");
    assert!(
        j.warnings
            .iter()
            .any(|w| w.contains("could not be read") && w.contains("could not be checked")),
        "{:?}",
        j.warnings
    );
    assert!(j.left_for_you.iter().any(|l| l.kind == "rp_network"));
    // Attached to nothing: no route is planned, and the owner is told.
    for n in &mut t.lab.st().networks {
        n.members.retain(|m| m.container != "media-web");
    }
    let j = super::teardown::preflight(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert!(!j.steps.iter().any(|s| s.id == "network_remove"));
    assert!(j.left_for_you.iter().any(|l| l.kind == "rp_network"));
}

#[tokio::test]
async fn the_traefik_project_is_not_torn_down() {
    let Some(t) = T::new() else { return };
    let mut req = teardown_req();
    req.project = "traefik".into();
    let e = super::teardown::teardown(&t.ctx(), req).await.unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:traefik_project"));
    let hints = crate::error::envelope(&e)["hints"].clone();
    assert!(hints.to_string().contains("lifecycle"), "{hints}");
    assert!(t.judge.asked().is_empty());
}

// ---------------------------------------------------------------- rename

fn rename_req() -> super::rename::RenameReq {
    super::rename::RenameReq {
        node: "box4".into(),
        project: "media".into(),
        to: "films".into(),
    }
}

#[tokio::test]
async fn a_rename_moves_dataset_replica_env_and_sanoid_and_lists_what_it_left() {
    let Some(t) = T::new() else { return };
    let old_dir = t.lab.apps().join("media").display().to_string();
    t.lab.unit_naming("media-sync.service", &old_dir);
    let j = super::rename::rename(&t.ctx(), rename_req()).await.unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[
            ("stop", Done),
            ("rename_source", Done),
            ("rename_replica", Done),
            ("verify_common", Done),
            ("env", Done),
            ("sanoid", Done),
            ("start", Done),
            ("rescan", Done),
        ]),
        "{}",
        j.render()
    );
    let ds = t.datasets();
    assert!(ds.contains(&"tank/apps/films".to_string()), "{ds:?}");
    assert!(!ds.contains(&"tank/apps/media".to_string()), "{ds:?}");
    assert!(
        ds.contains(&format!("{REPLICA_PREFIX}/tank/apps/films")),
        "{ds:?}"
    );
    let new_dir = t.lab.apps().join("films");
    let env = std::fs::read_to_string(new_dir.join(".env")).unwrap();
    assert_eq!(env, format!("PROJECT_BASE_PATH={}\n", new_dir.display()));
    let sanoid: Vec<String> = t.lab.st().sanoid.keys().cloned().collect();
    assert_eq!(sanoid, vec!["tank/apps/films".to_string()]);
    assert_eq!(j.journal_detail("verify_common")["guid"], json!(101));
    // The services that ran are up again, under the compose name.
    let runs = t.compose_runs();
    assert_eq!(
        runs.iter().map(|r| r.1).collect::<Vec<_>>(),
        vec![ComposeVerb::Stop, ComposeVerb::Rm, ComposeVerb::Up]
    );
    assert_eq!(
        runs[2],
        ("media".into(), ComposeVerb::Up, vec!["web".into()])
    );
    // What still names the old path is the owner's.
    let left: Vec<(&str, &str)> = j
        .left_for_you
        .iter()
        .map(|l| (l.kind.as_str(), l.where_.as_str()))
        .collect();
    assert!(
        left.contains(&("host_reference", "/etc/systemd/system/media-sync.service:3")),
        "{left:?}"
    );
    let dependents: Vec<&str> = j.dependents.iter().map(|d| d.kind.as_str()).collect();
    assert!(dependents.contains(&"host_reference"), "{dependents:?}");
    let asked = t.judge.asked();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].destructive);
}

/// The `env` step rewrites `PROJECT_BASE_PATH` in every form compose reads
/// (here `export`), and adds the line to a `.env` that has none, so `start`
/// never binds the old path.
#[tokio::test]
async fn the_env_step_rewrites_an_export_line_and_adds_a_missing_one() {
    for (before, after) in [
        (
            "export PROJECT_BASE_PATH={old}\n",
            "export PROJECT_BASE_PATH={new}\n",
        ),
        ("TZ=UTC\n", "TZ=UTC\nPROJECT_BASE_PATH={new}\n"),
    ] {
        let Some(t) = T::new() else { return };
        let old = t.lab.apps().join("media").display().to_string();
        let new = t.lab.apps().join("films").display().to_string();
        let fill = |s: &str| s.replace("{old}", &old).replace("{new}", &new);
        std::fs::write(t.lab.apps().join("media/.env"), fill(before)).unwrap();
        let j = super::rename::rename(&t.ctx(), rename_req()).await.unwrap();
        assert_eq!(
            j.step("env").map(|s| s.status),
            Some(Done),
            "{before}: {}",
            j.render()
        );
        let env = std::fs::read_to_string(t.lab.apps().join("films/.env")).unwrap();
        assert_eq!(env, fill(after), "{before}");
    }
}

/// The sanoid move sets the new section before it removes the old one: a
/// set that fails fails the step with the old section intact and says the
/// new name has no snapshots configured.
#[tokio::test]
async fn a_failed_sanoid_set_keeps_the_old_section() {
    let Some(t) = T::new() else { return };
    t.lab
        .h
        .on::<hlctrl_priv::proto::sanoid_ops::SanoidSet, _>(|_| {
            Err(HelperError::new(
                ErrorKind::Internal,
                "sanoid.conf is read-only (test)",
            ))
        });
    let e = super::rename::rename(&t.ctx(), rename_req())
        .await
        .unwrap_err();
    let (j, _) = partial(e);
    assert_eq!(
        j.step("sanoid").map(|s| s.status),
        Some(Failed),
        "{}",
        j.render()
    );
    let sanoid: Vec<String> = t.lab.st().sanoid.keys().cloned().collect();
    assert_eq!(sanoid, vec!["tank/apps/media".to_string()]);
    assert!(
        j.left_for_you
            .iter()
            .any(|l| l.kind == "sanoid_section"
                && l.what.contains("not configured for tank/apps/films")),
        "{:?}",
        j.left_for_you
    );
}

/// A remove that fails after the set leaves both sections, the step done
/// (the new name is snapshotted), and the old section listed for removal.
#[tokio::test]
async fn a_failed_sanoid_remove_after_the_set_is_left_for_the_owner() {
    let Some(t) = T::new() else { return };
    t.lab
        .h
        .on::<hlctrl_priv::proto::sanoid_ops::SanoidRemove, _>(|_| {
            Err(HelperError::new(
                ErrorKind::Internal,
                "sanoid.conf is busy (test)",
            ))
        });
    let j = super::rename::rename(&t.ctx(), rename_req()).await.unwrap();
    assert_eq!(
        j.step("sanoid").map(|s| s.status),
        Some(Done),
        "{}",
        j.render()
    );
    let sanoid: Vec<String> = t.lab.st().sanoid.keys().cloned().collect();
    assert_eq!(
        sanoid,
        vec!["tank/apps/films".to_string(), "tank/apps/media".to_string()]
    );
    assert!(
        j.left_for_you
            .iter()
            .any(|l| l.kind == "sanoid_section" && l.what.starts_with("remove [tank/apps/media]")),
        "{:?}",
        j.left_for_you
    );
}

/// A project compose does not render keeps the `name:` its file sets: the
/// rename reads it from the file as written, starts the services under it,
/// and says the render failed.
#[tokio::test]
async fn an_unrenderable_rename_keeps_the_compose_name_its_file_sets() {
    let Some(t) = T::new() else { return };
    t.lab.unrenderable("media");
    let p = super::rename::plan(&t.ctx(), rename_req()).await.unwrap();
    assert_eq!(p.named, Some(true));
    assert_eq!(p.new_project.as_str(), "media");
    assert!(
        p.warnings
            .iter()
            .any(|w| w.contains("compose could not render media")),
        "{:?}",
        p.warnings
    );
    // Unreadable too: not known, and the owner is told.
    std::fs::write(t.lab.apps().join("media/compose.yaml"), "services: [\n").unwrap();
    let p = super::rename::plan(&t.ctx(), rename_req()).await.unwrap();
    assert_eq!(p.named, None);
    assert!(
        p.warnings
            .iter()
            .any(|w| w.contains("could not be checked")),
        "{:?}",
        p.warnings
    );
}

#[tokio::test]
async fn a_declined_rename_changes_nothing() {
    let Some(t) = T::with(AskingJudge::declining()) else {
        return;
    };
    let before = t.datasets();
    let e = super::rename::rename(&t.ctx(), rename_req())
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::ApprovalDeclined { .. }), "{e:?}");
    assert_eq!(t.datasets(), before);
    assert!(t.compose_runs().is_empty());
    assert!(t.lab.apps().join("media").exists());
}

#[tokio::test]
async fn a_failed_source_rename_puts_the_services_back() {
    let Some(t) = T::new() else { return };
    t.lab
        .h
        .on::<hlctrl_priv::proto::zfs_ops::ZfsRename, _>(|_| {
            Err(HelperError::new(
                ErrorKind::Internal,
                "dataset is busy (test)",
            ))
        });
    let e = super::rename::rename(&t.ctx(), rename_req())
        .await
        .unwrap_err();
    let (j, cause) = partial(e);
    assert_eq!(
        statuses(&j),
        ids(&[
            ("stop", Compensated),
            ("rename_source", Failed),
            ("rename_replica", NotRun),
            ("verify_common", NotRun),
            ("env", NotRun),
            ("sanoid", NotRun),
            ("start", NotRun),
            ("rescan", NotRun),
        ]),
        "{}",
        j.render()
    );
    assert!(cause.to_string().contains("busy"), "{cause}");
    // Stopped, removed, then up again: the compensation.
    let verbs: Vec<ComposeVerb> = t.compose_runs().iter().map(|r| r.1).collect();
    assert_eq!(
        verbs,
        vec![ComposeVerb::Stop, ComposeVerb::Rm, ComposeVerb::Up]
    );
    assert!(t.datasets().contains(&"tank/apps/media".to_string()));
    assert_eq!(t.lab.st().sanoid.keys().next().unwrap(), "tank/apps/media");
    assert!(j.left_for_you.iter().any(|l| l.kind == "nfs"));
}

#[tokio::test]
async fn a_replica_without_a_common_snapshot_refuses_the_rename() {
    let Some(t) = T::new() else { return };
    t.lab
        .st()
        .datasets
        .get_mut(&format!("{REPLICA_PREFIX}/tank/apps/media"))
        .unwrap()
        .snapshots = vec![("old".into(), 7)];
    let e = super::rename::rename(&t.ctx(), rename_req())
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:no_common_snapshot"));
    assert!(t.judge.asked().is_empty());
    assert!(t.compose_runs().is_empty());
}

// ---------------------------------------------------------------- create

fn create_req(project: &str) -> super::create::CreateReq {
    super::create::CreateReq {
        node: "box4".into(),
        project: project.into(),
        ..Default::default()
    }
}

fn scaffold() -> Vec<super::scaffold::ScaffoldService> {
    serde_json::from_value(json!([
        {"name": "web", "image": "nginx:latest", "routed": true, "port": 80,
         "healthcheck": "wget -qO- http://127.0.0.1/ || exit 1"}
    ]))
    .unwrap()
}

#[tokio::test]
async fn a_create_with_route_and_scaffold_runs_every_step_and_reruns_clean() {
    let Some(t) = T::new() else { return };
    let mut req = create_req("photos");
    req.route = Some(String::new());
    req.scaffold = Some(scaffold());
    let j = super::create::create(&t.ctx(), req.clone()).await.unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[
            ("dataset", Done),
            ("sanoid", Done),
            ("env", Done),
            ("secrets_dir", Done),
            ("edit", Done),
            ("self_network", Done),
            ("up", Done),
            ("confirm", Done),
            ("scaffold", Done),
        ]),
        "{}",
        j.render()
    );
    let dir = t.lab.apps().join("photos");
    assert!(dir.join("secrets").is_dir());
    assert_eq!(
        std::fs::read_to_string(dir.join(".env")).unwrap(),
        format!("PROJECT_BASE_PATH={}\n", dir.display())
    );
    let compose = std::fs::read_to_string(dir.join("compose.yaml")).unwrap();
    assert!(
        compose.contains("traefik.docker.network: net-rp-photos"),
        "{compose}"
    );
    {
        let st = t.lab.st();
        let created = st.datasets["tank/apps/photos"]
            .created_with
            .clone()
            .unwrap();
        assert_eq!(created["props"]["compression"], "lz4", "{created}");
        assert_eq!(
            st.sanoid["tank/apps/photos"],
            vec![("use_template".into(), "docker".into())]
        );
        let rp = st
            .networks
            .iter()
            .find(|n| n.name == "net-rp-photos")
            .unwrap();
        assert!(rp.internal);
    }
    let asked = t.judge.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].rp_change, Some(("net-rp-photos".into(), true)));
    assert!(!asked[0].destructive);
    assert!(j.left_for_you.iter().any(|l| l.kind == "follow_up"));

    // The same call again finds everything in place.
    let again = super::create::create(&t.ctx(), req).await.unwrap();
    let st: Vec<(String, StepStatus)> = statuses(&again);
    assert!(
        st.iter()
            .all(|(id, s)| *s == Skipped || id == "self_network" || id == "confirm"),
        "{}",
        again.render()
    );
}

#[tokio::test]
async fn a_tenant_create_with_a_route_is_refused_before_anything_runs() {
    let Some(t) = T::new() else { return };
    let mut req = create_req("photos");
    req.route = Some(String::new());
    let e = super::create::create(&t.ctx_as(tenant()), req)
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::ForbiddenByGrant { .. }), "{e:?}");
    assert!(!t.datasets().contains(&"tank/apps/photos".to_string()));
    assert!(t.judge.asked().is_empty());
}

#[tokio::test]
async fn a_create_over_a_foreign_directory_is_refused() {
    let Some(t) = T::new() else { return };
    // traefik is a plain directory, not its own dataset.
    let e = super::create::create(&t.ctx(), create_req("traefik"))
        .await
        .unwrap_err();
    assert_eq!(
        rule(&e).as_deref(),
        Some("lifecycle:project_exists"),
        "{e:?}"
    );
    assert!(crate::error::envelope(&e)["hints"].is_array());
    assert!(t.judge.asked().is_empty());
}

#[tokio::test]
async fn a_create_on_a_node_without_zfs_is_unsupported_with_a_hint() {
    let Some(mut t) = T::new() else { return };
    t.inv = Inventory::from_str(
        &t.lab
            .inventory_yaml()
            .replace("filesystem: zfs", "filesystem: directory"),
    )
    .unwrap();
    let e = super::create::create(&t.ctx(), create_req("photos"))
        .await
        .unwrap_err();
    let env = crate::error::envelope(&e);
    assert_eq!(env["error"], "unsupported", "{env}");
    assert!(env["hints"].is_array(), "{env}");
    assert!(t.lab.h.calls().is_empty(), "nothing reached the node");
}

#[tokio::test]
async fn a_failed_step_stops_the_create_where_it_failed() {
    let Some(t) = T::new() else { return };
    t.lab.h.on::<SecretDirEnsure, _>(|_| {
        Err(HelperError::new(ErrorKind::Internal, "mkdir failed (test)"))
    });
    let mut req = create_req("photos");
    req.scaffold = Some(
        scaffold()
            .into_iter()
            .map(|mut s| {
                s.routed = false;
                s.port = None;
                s
            })
            .collect(),
    );
    let e = super::create::create(&t.ctx(), req).await.unwrap_err();
    let (j, _) = partial(e);
    assert_eq!(
        statuses(&j),
        ids(&[
            ("dataset", Done),
            ("sanoid", Done),
            ("env", Done),
            ("secrets_dir", Failed),
            ("scaffold", NotRun),
        ]),
        "{}",
        j.render()
    );
    assert!(!t.lab.apps().join("photos/compose.yaml").exists());
    assert!(!j.left_for_you.iter().any(|l| l.kind == "follow_up"));
}

#[tokio::test]
async fn a_declined_create_creates_nothing() {
    let Some(t) = T::with(AskingJudge::declining()) else {
        return;
    };
    let mut req = create_req("photos");
    req.route = Some(String::new());
    let e = super::create::create(&t.ctx(), req).await.unwrap_err();
    assert!(matches!(e, HlError::ApprovalDeclined { .. }), "{e:?}");
    assert!(!t.lab.apps().join("photos").exists());
    assert!(!t.datasets().contains(&"tank/apps/photos".to_string()));
    let traefik = std::fs::read_to_string(t.lab.apps().join("traefik/compose.yaml")).unwrap();
    assert_eq!(traefik, super::lab::TRAEFIK_COMPOSE);
}

// ---------------------------------------------------------------- route

fn route_req(slug: &str, action: super::route::RouteAction) -> super::route::RouteRequest {
    super::route::RouteRequest {
        node: "box4".into(),
        slug: slug.into(),
        action,
        project: None,
    }
}

#[tokio::test]
async fn a_route_add_edits_traefik_brings_it_up_and_confirms_the_network() {
    use super::route::RouteAction;
    let Some(t) = T::new() else { return };
    let j = super::route::route(&t.ctx(), route_req("books", RouteAction::Add))
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[
            ("edit", Done),
            ("self_network", Done),
            ("up", Done),
            ("confirm", Done),
        ])
    );
    let traefik = std::fs::read_to_string(t.lab.apps().join("traefik/compose.yaml")).unwrap();
    assert!(traefik.contains("net-rp-books"), "{traefik}");
    assert_eq!(
        t.compose_runs(),
        vec![("traefik".into(), ComposeVerb::Up, vec!["proxy".into()])]
    );
    assert_eq!(
        t.judge.asked()[0].rp_change,
        Some(("net-rp-books".into(), true))
    );
}

#[tokio::test]
async fn a_route_whose_up_fails_stops_before_the_confirm() {
    use super::route::RouteAction;
    let Some(t) = T::new() else { return };
    t.lab.st().fail_compose.push(ComposeVerb::Up);
    let e = super::route::route(&t.ctx(), route_req("books", RouteAction::Add))
        .await
        .unwrap_err();
    let (j, _) = partial(e);
    assert_eq!(
        statuses(&j),
        ids(&[
            ("edit", Done),
            ("self_network", Done),
            ("up", Failed),
            ("confirm", NotRun),
        ])
    );
}

#[tokio::test]
async fn a_slug_another_project_joins_is_taken() {
    use super::route::RouteAction;
    let Some(t) = T::new() else { return };
    // `media` joins net-rp-media; a route for another project may not take it.
    let mut req = route_req("media", RouteAction::Add);
    req.project = Some(hlctrl_priv::proto::types::ProjectName::parse("other").unwrap());
    let before = std::fs::read_to_string(t.lab.apps().join("traefik/compose.yaml")).unwrap();
    let r = super::route::route(&t.ctx(), req).await;
    let after = std::fs::read_to_string(t.lab.apps().join("traefik/compose.yaml")).unwrap();
    assert_eq!(before, after);
    let e = r.unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:slug_taken"), "{e:?}");
    assert!(t.compose_runs().is_empty());
}

// ---------------------------------------------------------------- drift

#[tokio::test]
async fn a_tenants_drift_reads_only_its_projects_and_skips_the_node_wide_checks() {
    let Some(t) = T::new() else { return };
    t.lab.st().stale = ["media-web".to_string(), "traefik-proxy".to_string()].into();
    let v = super::drift::drift(
        &t.ctx_as(tenant()),
        super::drift::DriftReq {
            nodes: vec!["box4".into()],
            checks: vec![],
            projects: Some(["media".to_string()].into()),
        },
    )
    .await
    .unwrap();
    let node = &v["nodes"][0];
    let text = node.to_string();
    assert!(!text.contains("traefik-proxy"), "{text}");
    let skipped: Vec<&str> = node["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["check"].as_str())
        .collect();
    for c in [
        "policy_paths",
        "orphan_networks",
        "rp_networks",
        "routed_labels",
    ] {
        assert!(skipped.contains(&c), "{c} not skipped: {text}");
    }
    let projects: Vec<&str> = node["checks"]["container_config"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["project"].as_str())
        .collect();
    assert_eq!(projects, vec!["media"], "{text}");
    assert!(text.contains("media-web"), "{text}");
    // The admin's reads both.
    let all = super::drift::drift(
        &t.ctx(),
        super::drift::DriftReq {
            nodes: vec!["box4".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        all["nodes"][0]["skipped"].as_array().unwrap().is_empty(),
        "{all}"
    );
    let _: Value = all;
}

impl Journal {
    fn journal_detail(&self, id: &str) -> Value {
        self.step(id).map(|s| s.detail.clone()).unwrap_or_default()
    }
}
