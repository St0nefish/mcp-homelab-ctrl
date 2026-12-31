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
use super::lab::{AskingJudge, Filesystem, Lab, LabCompose, REPLICA_PREFIX};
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
        Self::built(Lab::new()?, judge)
    }

    /// The lab node on `fs`.
    fn on(fs: Filesystem) -> Option<Self> {
        Self::built(Lab::with(fs)?, AskingJudge::default())
    }

    fn built(lab: Lab, judge: AskingJudge) -> Option<Self> {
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
            file_rules: None,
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
            ("baseline", Done),
        ]),
        "{}",
        j.render()
    );
    assert_eq!(j.outcome, super::Outcome::Complete);
    // The baseline record is forgotten under the project's directory name.
    assert_eq!(
        t.lab.st().baseline_forgotten,
        vec![("media".to_string(), Some("media".to_string()))]
    );
    assert!(super::teardown::baseline_forgotten(&j));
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
            ("media".into(), ComposeVerb::Rmi, vec![]),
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

/// What an earlier `down` of media leaves: no container, no network of its
/// own and nothing of it attached to another's.
fn taken_down(t: &T) {
    let mut st = t.lab.st();
    st.containers.retain(|c| c.project != "media");
    st.networks.retain(|n| n.compose_project() != Some("media"));
    for n in &mut st.networks {
        n.members.retain(|m| !m.container.starts_with("media-"));
    }
}

/// The approval says the images go, and a teardown repeated after its
/// containers are gone still runs the image removal; a project compose
/// cannot render, with nothing running, has no image it could name.
#[tokio::test]
async fn a_teardown_removes_images_even_with_nothing_running() {
    let Some(t) = T::new() else { return };
    taken_down(&t);
    let j = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert_eq!(j.steps[0].id, "compose_down");
    assert_eq!(j.steps[0].status, Done, "{}", j.render());
    assert_eq!(t.compose_runs()[0].1, ComposeVerb::Rmi);
    let step = &t.judge.asked()[0].steps[0];
    assert!(step.contains("--rmi all"), "{step}");
    assert!(step.contains("another project uses is kept"), "{step}");

    let Some(t) = T::new() else { return };
    taken_down(&t);
    t.lab.unrenderable("media");
    let j = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert_eq!(j.steps[0].status, Skipped, "{}", j.render());
    assert!(!t.compose_runs().iter().any(|r| r.1 == ComposeVerb::Rmi));
}

/// A process no scan can inspect refuses the teardown, named, before
/// anything is asked; `accept_uninspected` clears it for the source and the
/// replica, and the approval names it on both steps.
#[tokio::test]
async fn an_uninspected_process_refuses_the_teardown_until_accepted() {
    let Some(t) = T::new() else { return };
    t.lab.uninspected(4242, "fuse-overlayfs");
    let e = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:destroy_blocked"));
    let env = crate::error::envelope(&e);
    assert_eq!(env["data"]["blockers"][0]["kind"], "uninspected_process");
    assert_eq!(env["data"]["blockers"][0]["pid"], 4242);
    assert!(t.judge.asked().is_empty());
    assert!(t.compose_runs().is_empty());

    let mut req = teardown_req();
    req.accept_uninspected = true;
    let j = super::teardown::preflight(&t.ctx(), req.clone())
        .await
        .unwrap();
    assert_eq!(j.outcome, super::Outcome::Planned);
    let j = super::teardown::teardown(&t.ctx(), req).await.unwrap();
    assert_eq!(j.outcome, super::Outcome::Complete, "{}", j.render());
    let ds = t.datasets();
    assert!(!ds.contains(&"tank/apps/media".to_string()), "{ds:?}");
    assert!(
        !ds.contains(&format!("{REPLICA_PREFIX}/tank/apps/media")),
        "{ds:?}"
    );
    let asked = t.judge.asked();
    let of = |what: &str| {
        asked[0]
            .steps
            .iter()
            .find(|s| s.starts_with(what))
            .unwrap()
            .clone()
    };
    let source = of("destroy dataset");
    assert!(source.contains("process 4242 (fuse-overlayfs)"), "{source}");
    let replica = of("destroy replica");
    assert!(replica.contains("cannot be inspected"), "{replica}");
}

/// Accepting is the owner's alone, at every point: a tenant's teardown with
/// it is `denied` before anything is read.
#[tokio::test]
async fn a_tenant_teardown_cannot_accept_an_uninspected_process() {
    let Some(t) = T::new() else { return };
    let mut req = teardown_req();
    req.accept_uninspected = true;
    let before = t.lab.h.methods().len();
    let e = super::teardown::preflight(&t.ctx_as(tenant()), req)
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("admin_only"), "{e:?}");
    assert_eq!(t.lab.h.methods().len(), before);
}

/// On btrfs the acceptance clears the plan, and a process still there after
/// the project is down stops the destroy step with nothing removed: the
/// node would refuse the delete after the compose files were gone. Once it
/// is gone the same call finishes.
#[tokio::test]
async fn accepting_on_btrfs_covers_the_plan_and_never_strands_the_subvolume() {
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    t.lab.uninspected(4242, "fuse-overlayfs");
    let e = super::teardown::preflight(&t.ctx(), teardown_req())
        .await
        .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:destroy_blocked"));
    let mut req = teardown_req();
    req.accept_uninspected = true;
    let e = super::teardown::teardown(&t.ctx(), req.clone())
        .await
        .unwrap_err();
    let (j, cause) = partial(e);
    let destroy = j.steps.iter().find(|s| s.id == "destroy").unwrap();
    assert_eq!(destroy.status, Failed, "{}", j.render());
    // The rule whose hint is to stop the process, not to accept it, and no
    // claim that nothing changed: the project is down by now.
    assert_eq!(
        rule(&cause).as_deref(),
        Some(crate::fs::btrfs_mutate::UNINSPECTED_RULE)
    );
    let env = crate::error::envelope(&cause);
    assert_eq!(env["data"]["blockers"][0]["pid"], 4242, "{env}");
    let text = cause.to_string();
    assert!(!text.contains("nothing was changed"), "{text}");
    assert!(
        text.contains("nothing of its storage was removed")
            && text.contains("steps before this one stand"),
        "{text}"
    );
    assert!(t.lab.apps().join("media/compose.yaml").is_file());
    t.lab.st().uninspected.clear();
    let j = super::teardown::teardown(&t.ctx(), req).await.unwrap();
    assert_eq!(j.outcome, super::Outcome::Complete, "{}", j.render());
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
            ("baseline", NotRun),
        ]),
        "{}",
        j.render()
    );
    assert_eq!(j.outcome, super::Outcome::Partial);
    assert!(cause.to_string().contains("zfs destroy failed"), "{cause}");
    // What did not run did not happen.
    assert_eq!(t.lab.st().sanoid.len(), 1);
    assert!(t.lab.st().baseline_forgotten.is_empty());
    assert!(!super::teardown::baseline_forgotten(&j));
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

/// The baseline record is the admin's to drop: a tenant's teardown plans no
/// `baseline` step and names the record in `left_for_you`; the admin's plan
/// has the step and no such item. (No grant reaches the teardown tools: the
/// core keeps the rule for any tenant caller.)
#[tokio::test]
async fn a_tenant_teardown_leaves_the_baseline_record_and_says_so() {
    let Some(t) = T::new() else { return };
    let plan = super::teardown::preflight(&t.ctx_as(tenant()), teardown_req())
        .await
        .unwrap();
    assert!(plan.step("baseline").is_none(), "{}", plan.render());
    assert!(
        plan.left_for_you.iter().any(|l| l.kind == "baseline"),
        "{}",
        plan.render()
    );
    let admin = super::teardown::preflight(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert!(admin.step("baseline").is_some());
    assert!(admin.left_for_you.iter().all(|l| l.kind != "baseline"));
    assert!(
        t.lab
            .h
            .calls_of(hlctrl_priv::proto::method::Method::ComposeBaselineForget)
            .is_empty()
    );
}

/// A baseline that cannot be forgotten does not fail a teardown whose
/// project is already gone (a re-run would find no project): the step is
/// skipped with the cause and the record is left for the owner.
#[tokio::test]
async fn a_baseline_that_cannot_be_forgotten_is_left_for_the_owner() {
    let Some(t) = T::new() else { return };
    t.lab.st().fail_baseline_forget = true;
    let j = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert_eq!(j.outcome, super::Outcome::Complete, "{}", j.render());
    let step = j.step("baseline").unwrap();
    assert_eq!(step.status, Skipped, "{}", j.render());
    assert!(
        step.detail["why"]
            .as_str()
            .is_some_and(|w| w.contains("not removed")),
        "{:?}",
        step.detail
    );
    assert!(!super::teardown::baseline_forgotten(&j));
    assert!(j.left_for_you.iter().any(|l| l.kind == "baseline"));
    assert!(!t.datasets().contains(&"tank/apps/media".to_string()));
}

/// A step after `destroy` that fails leaves the project unfindable, so a
/// re-run cannot reach `baseline`: the record is named in `left_for_you`.
#[tokio::test]
async fn a_teardown_that_stops_after_destroy_leaves_the_baseline_record_named() {
    let Some(t) = T::new() else { return };
    t.lab.st().fail_sanoid_remove = true;
    let e = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap_err();
    let (j, _) = partial(e);
    assert_eq!(j.step("destroy").unwrap().status, Done, "{}", j.render());
    assert_eq!(j.step("sanoid").unwrap().status, Failed, "{}", j.render());
    assert_eq!(j.step("baseline").unwrap().status, NotRun, "{}", j.render());
    assert!(t.lab.st().baseline_forgotten.is_empty());
    let left = j
        .left_for_you
        .iter()
        .find(|l| l.kind == "baseline")
        .unwrap_or_else(|| panic!("{}", j.render()));
    // The item carries the structured error of the step that stopped the run.
    let stopped_by = j.step("sanoid").unwrap().error.clone();
    assert!(stopped_by.is_some(), "{}", j.render());
    assert_eq!(left.error, stopped_by, "{}", j.render());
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
        ..Default::default()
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

/// The step `id` of a journal: its text and its detail's note.
fn said<'a>(j: &'a super::Journal, id: &str) -> (&'a str, &'a str) {
    let s = j.steps.iter().find(|s| s.id == id).unwrap();
    (&s.action, s.detail["note"].as_str().unwrap_or_default())
}

/// A reverse-proxy network goes whatever stopped container needs it: the
/// approval and the step's detail name the container. Traefik's own, which
/// the removal's `up` recreates, is not named.
#[tokio::test]
async fn a_route_remove_names_the_stopped_container_that_needs_the_network() {
    use super::route::RouteAction;
    let Some(t) = T::new() else { return };
    super::route::route(&t.ctx(), route_req("books", RouteAction::Add))
        .await
        .unwrap();
    t.lab.stopped_user("other-idle", "other", "net-rp-books");
    t.lab.stopped_user("traefik-old", "traefik", "net-rp-books");
    for c in &mut t.lab.st().containers {
        if c.name == "traefik-old" {
            c.service = "proxy".into();
        }
    }
    let j = super::route::route(&t.ctx(), route_req("books", RouteAction::Remove))
        .await
        .unwrap();
    assert_eq!(j.outcome, super::Outcome::Complete, "{}", j.render());
    assert!(!t.lab.st().networks.iter().any(|n| n.name == "net-rp-books"));
    let (action, note) = said(&j, "network_remove");
    assert!(
        action.contains("other-idle") && !action.contains("traefik-old"),
        "{action}"
    );
    assert!(note.contains("other-idle"), "{note}");
    let asked = t.judge.asked();
    assert!(asked.last().unwrap().steps.iter().any(|s| s == action));
}

/// A stopped container of another project that needs one of the project's
/// networks, or its reverse-proxy one, keeps neither: the approval and the
/// journal name it, and it is a dependent. The project's own stopped
/// containers and jobs are not named.
#[tokio::test]
async fn a_teardown_names_another_projects_stopped_container() {
    let Some(t) = T::new() else { return };
    t.lab.stopped_user("media-old", "media", "net-media");
    t.lab.stopped_user("other-run", "other", "net-media");
    t.lab.stopped_user("other-idle", "other", "net-media");
    t.lab.stopped_user("other-web", "other", "net-rp-media");
    {
        let mut st = t.lab.st();
        st.stopped_networks
            .push(("media-old".into(), "net-rp-media".into()));
        let run = st.containers.iter_mut().find(|c| c.name == "other-run");
        run.unwrap()
            .labels
            .insert("com.docker.compose.oneoff".into(), "True".into());
    }
    let pre = super::teardown::preflight(&t.ctx(), teardown_req())
        .await
        .unwrap();
    let found: Vec<&str> = pre
        .dependents
        .iter()
        .filter(|d| d.kind == "foreign_attachment")
        .map(|d| d.text.as_str())
        .collect();
    assert_eq!(found, ["stopped container other-idle (project other)"]);

    let j = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert_eq!(j.outcome, super::Outcome::Complete, "{}", j.render());
    let left = &t.lab.st().networks;
    assert!(
        !left
            .iter()
            .any(|n| n.name == "net-media" || n.name == "net-rp-media"),
        "{left:?}"
    );
    let asked = t.judge.asked().pop().unwrap();
    for (id, name) in [
        ("compose_down", "other-idle"),
        ("network_remove", "other-web"),
    ] {
        let (action, note) = said(&j, id);
        assert!(action.contains(name) && note.contains(name), "{id}");
        assert!(asked.steps.iter().any(|s| s == action), "{asked:?}");
        for own in ["media-old", "other-run"] {
            assert!(!action.contains(own) && !note.contains(own), "{action}");
        }
    }
}

/// What the down was about to take a network from is said when it fails too.
#[tokio::test]
async fn a_teardown_whose_down_fails_keeps_the_note_as_a_warning() {
    let Some(t) = T::new() else { return };
    t.lab.stopped_user("other-idle", "other", "net-media");
    t.lab.st().fail_compose.push(ComposeVerb::Rmi);
    let e = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap_err();
    let (j, _) = partial(e);
    assert!(
        j.warnings.iter().any(|w| w.contains("other-idle")),
        "{:?}",
        j.warnings
    );
}

/// A container that is not running but still attached (paused, restarting) is
/// one dependent, not two.
#[tokio::test]
async fn an_attached_container_that_is_not_running_is_listed_once() {
    let Some(t) = T::new() else { return };
    t.lab.stopped_user("other-paused", "other", "net-media");
    {
        let mut st = t.lab.st();
        let net = st.networks.iter_mut().find(|n| n.name == "net-media");
        net.unwrap()
            .members
            .push(hlctrl_priv::proto::docker_ops::NetworkMember {
                container: "other-paused".into(),
                ipv4: None,
            });
    }
    let pre = super::teardown::preflight(&t.ctx(), teardown_req())
        .await
        .unwrap();
    let found: Vec<&str> = pre
        .dependents
        .iter()
        .filter(|d| d.text.contains("other-paused"))
        .map(|d| d.text.as_str())
        .collect();
    assert_eq!(found, ["container other-paused (project other)"]);
    // Nor does the approval call it stopped: docker refuses its network.
    assert!(!pre.steps.iter().any(|s| s.action.contains("other-paused")));
}

/// A stopped container that cannot be read is said in the approval and the
/// journal, and stops neither a teardown nor a route removal.
#[tokio::test]
async fn an_unreadable_stopped_container_is_said_and_stops_no_removal() {
    use super::route::RouteAction;
    let Some(t) = T::new() else { return };
    super::route::route(&t.ctx(), route_req("books", RouteAction::Add))
        .await
        .unwrap();
    t.lab.stopped_user("not a name", "other", "elsewhere");
    let j = super::route::route(&t.ctx(), route_req("books", RouteAction::Remove))
        .await
        .unwrap();
    assert_eq!(j.outcome, super::Outcome::Complete, "{}", j.render());
    let (action, note) = said(&j, "network_remove");
    assert!(action.contains("not a name") && note.contains("not a name"));

    let j = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert_eq!(j.outcome, super::Outcome::Complete, "{}", j.render());
    let (action, note) = said(&j, "compose_down");
    assert!(action.contains("not a name") && note.contains("not a name"));
}

/// `own_networks` says what it finds too: a network the down left goes, and
/// the detail names the stopped container that needed it.
#[tokio::test]
async fn own_networks_names_a_stopped_container_that_needs_one() {
    let Some(t) = T::new() else { return };
    t.lab
        .st()
        .networks
        .push(super::lab::network("media_left", "media", false, &[]));
    t.lab.st().down_keeps.push("media_left".into());
    t.lab.stopped_user("other-idle", "other", "media_left");
    let j = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap();
    assert_eq!(j.outcome, super::Outcome::Complete, "{}", j.render());
    assert!(!t.lab.st().networks.iter().any(|n| n.name == "media_left"));
    assert!(said(&j, "own_networks").1.contains("other-idle"));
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
            projects: Some([("box4".to_string(), "media".to_string())].into()),
            callers: Default::default(),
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

#[tokio::test]
async fn a_tenants_drift_scope_is_keyed_by_node_and_project() {
    let Some(t) = T::new() else { return };
    t.lab.st().stale = ["media-web".to_string()].into();
    let read = |node: &'static str| {
        let ctx = t.ctx_as(tenant());
        async move {
            super::drift::drift(
                &ctx,
                super::drift::DriftReq {
                    nodes: vec!["box4".into()],
                    checks: vec![super::drift::DriftCheck::ContainerConfig],
                    projects: Some([(node.to_string(), "media".to_string())].into()),
                    callers: Default::default(),
                },
            )
            .await
            .unwrap()
            .to_string()
        }
    };
    // A rule for a same-named project on another node reads nothing here.
    let elsewhere = read("elsewhere").await;
    assert!(!elsewhere.contains("media-web"), "{elsewhere}");
    // A rule for this node's project reads it.
    let here = read("box4").await;
    assert!(here.contains("media-web"), "{here}");
}

fn ctr(name: &str, project: &str, service: &str, running: bool) -> super::lab::Ctr {
    super::lab::Ctr {
        name: name.into(),
        project: project.into(),
        service: service.into(),
        running,
        labels: Default::default(),
    }
}

async fn orphan_check(t: &T) -> Value {
    let v = super::drift::drift(
        &t.ctx(),
        super::drift::DriftReq {
            nodes: vec!["box4".into()],
            checks: vec![super::drift::DriftCheck::OrphanContainers],
            projects: None,
            callers: Default::default(),
        },
    )
    .await
    .unwrap();
    assert!(
        v["nodes"][0]["skipped"].as_array().unwrap().is_empty(),
        "{v}"
    );
    v["nodes"][0]["checks"]["orphan_containers"].clone()
}

#[tokio::test]
async fn a_container_of_a_removed_service_is_an_orphan_running_or_stopped() {
    let Some(t) = T::new() else { return };
    {
        let mut st = t.lab.st();
        st.containers.push(ctr("media-old-1", "media", "old", true));
        st.containers
            .push(ctr("media-gone-1", "media", "gone", false));
    }
    let got = orphan_check(&t).await;
    let mut orphans: Vec<(String, String, String)> = got["orphans"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            assert_eq!(o["node"], "box4");
            assert_eq!(o["project"], "media");
            assert_eq!(o["image"], "img:latest");
            (
                o["service"].as_str().unwrap().into(),
                o["container"].as_str().unwrap().into(),
                o["state"].as_str().unwrap().into(),
            )
        })
        .collect();
    orphans.sort();
    assert_eq!(
        orphans,
        [
            ("gone".into(), "media-gone-1".into(), "exited".into()),
            ("old".into(), "media-old-1".into(), "running".into()),
        ],
        "{got}"
    );
    assert!(got["unverifiable"].as_array().unwrap().is_empty(), "{got}");
}

#[tokio::test]
async fn a_container_of_a_current_service_is_no_orphan() {
    let Some(t) = T::new() else { return };
    let got = orphan_check(&t).await;
    assert!(got["orphans"].as_array().unwrap().is_empty(), "{got}");
    assert!(got["unverifiable"].as_array().unwrap().is_empty(), "{got}");
}

#[tokio::test]
async fn an_unrenderable_project_is_unverifiable_not_orphan() {
    let Some(t) = T::new() else { return };
    t.lab.unrenderable("media");
    t.lab
        .st()
        .containers
        .push(ctr("media-old-1", "media", "old", true));
    let got = orphan_check(&t).await;
    assert!(got["orphans"].as_array().unwrap().is_empty(), "{got}");
    let un = got["unverifiable"].as_array().unwrap();
    assert_eq!(un.len(), 1, "{got}");
    assert_eq!(un[0]["project"], "media");
    assert!(
        un[0]["error"].as_str().unwrap().contains("MEDIA_TAG"),
        "{got}"
    );
}

#[tokio::test]
async fn a_container_without_compose_labels_is_ignored() {
    let Some(t) = T::new() else { return };
    t.lab.st().containers.push(ctr("plain", "", "", true));
    let got = orphan_check(&t).await;
    assert!(got["orphans"].as_array().unwrap().is_empty(), "{got}");
    assert!(got["unverifiable"].as_array().unwrap().is_empty(), "{got}");
}

#[tokio::test]
async fn a_tenant_does_not_get_the_orphan_containers_check() {
    let Some(t) = T::new() else { return };
    let v = super::drift::drift(
        &t.ctx_as(tenant()),
        super::drift::DriftReq {
            nodes: vec!["box4".into()],
            checks: vec![super::drift::DriftCheck::OrphanContainers],
            projects: Some([("box4".to_string(), "media".to_string())].into()),
            callers: Default::default(),
        },
    )
    .await
    .unwrap();
    assert_eq!(v["nodes"][0]["skipped"][0]["why"], "tenant_scope", "{v}");
}

impl Journal {
    fn journal_detail(&self, id: &str) -> Value {
        self.step(id).map(|s| s.detail.clone()).unwrap_or_default()
    }
}

// ------------------------------------------------- btrfs and directory nodes

const NON_ZFS: [Filesystem; 2] = [Filesystem::Btrfs, Filesystem::Directory];

fn storage_step(fs: Filesystem) -> &'static str {
    match fs {
        Filesystem::Zfs => "dataset",
        Filesystem::Btrfs => "subvolume",
        Filesystem::Directory => "directory",
    }
}

/// A create on a btrfs or directory node makes the subvolume or directory,
/// writes the same files as on ZFS, configures no sanoid (and says so), and
/// a second run finds everything in place.
#[tokio::test]
async fn a_create_on_btrfs_and_directory_makes_the_storage_and_reruns_clean() {
    for fs in NON_ZFS {
        let Some(t) = T::on(fs) else { return };
        let mut req = create_req("photos");
        req.route = Some(String::new());
        req.scaffold = Some(scaffold());
        req.mode = Some("0750".into());
        let j = super::create::create(&t.ctx(), req.clone()).await.unwrap();
        assert_eq!(
            statuses(&j),
            ids(&[
                (storage_step(fs), Done),
                ("env", Done),
                ("secrets_dir", Done),
                ("edit", Done),
                ("self_network", Done),
                ("up", Done),
                ("confirm", Done),
                ("scaffold", Done),
            ]),
            "{fs:?}: {}",
            j.render()
        );
        let dir = t.lab.apps().join("photos");
        assert_eq!(
            std::fs::read_to_string(dir.join(".env")).unwrap(),
            format!("PROJECT_BASE_PATH={}\n", dir.display())
        );
        assert!(dir.join("compose.yaml").is_file());
        assert!(j.warnings.iter().any(|w| w.contains("retention")), "{fs:?}");
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o750, "{fs:?}");
        }
        {
            let st = t.lab.st();
            if fs == Filesystem::Btrfs {
                let key = dir.display().to_string();
                assert!(st.subvolumes.contains_key(&key), "{fs:?}");
                assert!(
                    st.btrfs_snapshots.iter().any(|s| s.starts_with(&key)),
                    "the file writes took pre- snapshots of the new subvolume"
                );
            }
            assert!(st.datasets.is_empty() && st.sanoid.is_empty());
        }
        let again = super::create::create(&t.ctx(), req).await.unwrap();
        assert!(
            again
                .steps
                .iter()
                .all(|s| s.status == Skipped || s.id == "self_network" || s.id == "confirm"),
            "{fs:?}: {}",
            again.render()
        );
    }
}

/// ZFS properties mean nothing on btrfs or a plain directory: refused
/// before anything runs.
#[tokio::test]
async fn a_create_with_zfs_props_on_btrfs_or_directory_is_refused() {
    for fs in NON_ZFS {
        let Some(t) = T::on(fs) else { return };
        let mut req = create_req("photos");
        req.props.insert("recordsize".into(), "16K".into());
        let e = super::create::create(&t.ctx(), req).await.unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{fs:?}: {e:?}");
        assert!(!t.lab.apps().join("photos").exists());
        assert!(t.judge.asked().is_empty());
    }
}

/// A teardown on btrfs deletes the subvolume (its `pre-` snapshots, then
/// its compose files, then itself) and on a directory node removes the
/// tree; neither has sanoid or a replica step, and the one prompt says
/// nothing can be restored.
#[tokio::test]
async fn a_teardown_on_btrfs_and_directory_removes_the_storage() {
    for fs in NON_ZFS {
        let Some(t) = T::on(fs) else { return };
        let media = t.lab.apps().join("media");
        std::fs::create_dir_all(media.join("data/deep")).unwrap();
        std::fs::write(media.join("data/deep/x"), b"x").unwrap();
        if fs == Filesystem::Btrfs {
            let snap = media.join(".snapshots/pre-old-1");
            std::fs::create_dir(&snap).unwrap();
            t.lab
                .st()
                .btrfs_snapshots
                .insert(snap.display().to_string());
        }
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
                ("baseline", Done),
            ]),
            "{fs:?}: {}",
            j.render()
        );
        assert!(!media.exists(), "{fs:?}");
        assert_eq!(
            t.lab.st().baseline_forgotten,
            vec![("media".to_string(), Some("media".to_string()))],
            "{fs:?}"
        );
        let asked = t.judge.asked();
        assert_eq!(asked.len(), 1);
        assert!(asked[0].destructive);
        let destroy = asked[0]
            .steps
            .iter()
            .find(|s| s.contains(&media.display().to_string()))
            .unwrap();
        assert!(destroy.contains("nothing can be restored"), "{destroy}");
        if fs == Filesystem::Btrfs {
            let st = t.lab.st();
            let under = format!("{}/", media.display());
            assert!(!st.btrfs_snapshots.iter().any(|s| s.starts_with(&under)));
            assert!(!st.subvolumes.contains_key(&media.display().to_string()));
        }
    }
}

/// A holder outside the project (btrfs: a container of another project
/// with the subvolume open; directory: a symlink the file tools do not
/// remove) refuses the teardown for every caller before anything runs.
#[tokio::test]
async fn a_teardown_blocker_on_btrfs_or_directory_refuses_before_anything_runs() {
    for fs in NON_ZFS {
        let Some(t) = T::on(fs) else { return };
        let media = t.lab.apps().join("media");
        match fs {
            Filesystem::Btrfs => t.lab.btrfs_holder(
                "media",
                hlctrl_priv::proto::btrfs_ops::BtrfsBlocker::OpenReference {
                    pid: 4242,
                    comm: "sh".into(),
                    container: Some("other-app-1".into()),
                },
            ),
            _ => std::os::unix::fs::symlink("/etc", media.join("etc-link")).unwrap(),
        }
        let e = super::teardown::teardown(&t.ctx(), teardown_req())
            .await
            .unwrap_err();
        assert_eq!(
            rule(&e).as_deref(),
            Some("lifecycle:destroy_blocked"),
            "{fs:?}: {e:?}"
        );
        assert!(media.join("compose.yaml").is_file(), "nothing removed");
        assert!(t.compose_runs().is_empty(), "nothing ran");
        assert!(t.judge.asked().is_empty());
    }
}

/// What appears on a btrfs subvolume after the plan's preflight (a holder
/// outside the project, or a snapshot that is not a `pre-` one) fails the
/// teardown's destroy step with **nothing removed**: the `pre-` snapshots and
/// the compose files are still there, the subvolume is intact, and the
/// journal has no partial-removal warning. Once the blocker is gone, the
/// same call finishes.
#[tokio::test]
async fn a_blocker_that_appears_after_the_plan_removes_nothing_on_btrfs() {
    use hlctrl_priv::proto::btrfs_ops::BtrfsBlocker;
    for late in ["holder", "snapshot"] {
        let Some(t) = T::on(Filesystem::Btrfs) else {
            return;
        };
        let media = t.lab.apps().join("media");
        for n in ["pre-old-1", "pre-old-2"] {
            let snap = media.join(".snapshots").join(n);
            std::fs::create_dir(&snap).unwrap();
            t.lab
                .st()
                .btrfs_snapshots
                .insert(snap.display().to_string());
        }
        match late {
            "holder" => t.lab.btrfs_late_holder(
                "media",
                BtrfsBlocker::OpenReference {
                    pid: 4242,
                    comm: "sh".into(),
                    container: Some("other-app-1".into()),
                },
            ),
            _ => t.lab.btrfs_late_snapshot("media", "manual-1"),
        }
        let e = super::teardown::teardown(&t.ctx(), teardown_req())
            .await
            .unwrap_err();
        let (j, cause) = partial(e);
        let destroy = j.steps.iter().find(|s| s.id == "destroy").unwrap();
        assert_eq!(destroy.status, Failed, "{late}: {}", j.render());
        assert_eq!(
            rule(&cause).as_deref(),
            Some("lifecycle:destroy_blocked"),
            "{late}: {cause:?}"
        );
        assert!(
            !cause.to_string().contains("nothing was changed"),
            "{late}: {cause}"
        );
        {
            let st = t.lab.st();
            let under = format!("{}/.snapshots/pre-", media.display());
            assert_eq!(
                st.btrfs_snapshots
                    .iter()
                    .filter(|s| s.starts_with(&under))
                    .count(),
                2,
                "{late}: the pre- snapshots are kept"
            );
            assert!(st.subvolumes.contains_key(&media.display().to_string()));
        }
        assert!(media.join("compose.yaml").is_file(), "{late}: files kept");
        assert!(
            j.warnings.iter().all(|w| !w.contains("part-way")),
            "{late}: {:?}",
            j.warnings
        );

        // The blocker goes: the same call finishes the teardown.
        {
            let mut st = t.lab.st();
            st.btrfs_holders.clear();
            let manual = media.join(".snapshots/manual-1");
            if manual.exists() {
                st.btrfs_snapshots.remove(&manual.display().to_string());
                std::fs::remove_dir_all(&manual).unwrap();
            }
        }
        let j = super::teardown::teardown(&t.ctx(), teardown_req())
            .await
            .unwrap();
        assert_eq!(
            j.outcome,
            super::Outcome::Complete,
            "{late}: {}",
            j.render()
        );
        assert!(!media.exists(), "{late}");
    }
}

/// A destroy that fails after the preflight (here the helper refuses the
/// last delete) leaves the subvolume with the compose files and the
/// `pre-` snapshots already removed, and the journal says exactly which.
#[tokio::test]
async fn a_btrfs_destroy_that_stops_part_way_names_what_is_gone() {
    let Some(t) = T::on(Filesystem::Btrfs) else {
        return;
    };
    let media = t.lab.apps().join("media");
    for n in ["pre-old-1", "pre-old-2"] {
        let snap = media.join(".snapshots").join(n);
        std::fs::create_dir(&snap).unwrap();
        t.lab
            .st()
            .btrfs_snapshots
            .insert(snap.display().to_string());
    }
    t.lab.fail_subvolume_delete();
    let e = super::teardown::teardown(&t.ctx(), teardown_req())
        .await
        .unwrap_err();
    let (j, _) = partial(e);
    let destroy = j.steps.iter().find(|s| s.id == "destroy").unwrap();
    assert_eq!(destroy.status, Failed, "{}", j.render());
    let warning = j
        .warnings
        .iter()
        .find(|w| w.contains("part-way"))
        .unwrap_or_else(|| panic!("{:?}", j.warnings));
    assert!(warning.contains("compose.yaml"), "{warning}");
    assert!(warning.contains("pre-old-1, pre-old-2"), "{warning}");
    assert!(
        t.lab
            .st()
            .subvolumes
            .contains_key(&media.display().to_string()),
        "the subvolume is kept"
    );
    assert!(warning.contains("homelab_dataset_destroy"), "{warning}");
    assert!(!media.join("compose.yaml").exists());
}

/// A teardown that fails part-way on btrfs or a directory node stops there,
/// keeps the storage, and says so in a journal that re-running finishes.
#[tokio::test]
async fn a_failed_down_stops_the_teardown_on_every_backend() {
    for fs in [Filesystem::Zfs, Filesystem::Btrfs, Filesystem::Directory] {
        let Some(t) = T::on(fs) else { return };
        t.lab.st().fail_compose.push(ComposeVerb::Rmi);
        let e = super::teardown::teardown(&t.ctx(), teardown_req())
            .await
            .unwrap_err();
        let (j, _) = partial(e);
        assert_eq!(j.steps[0].status, Failed, "{fs:?}");
        assert!(j.steps[1..].iter().all(|s| s.status == NotRun), "{fs:?}");
        assert!(t.lab.apps().join("media/compose.yaml").is_file());
        t.lab.st().fail_compose.clear();
        let j = super::teardown::teardown(&t.ctx(), teardown_req())
            .await
            .unwrap();
        assert_eq!(
            j.outcome,
            super::Outcome::Complete,
            "{fs:?}: {}",
            j.render()
        );
        assert!(super::teardown::baseline_forgotten(&j), "{fs:?}");
        assert_eq!(t.lab.st().baseline_forgotten.len(), 1, "{fs:?}");
    }
}

/// A rename on btrfs or a directory node is one `dir.rename` (btrfs: the
/// same subvolume, its UUID checked after); `.env` follows, no sanoid or
/// replica step, and the services come back.
#[tokio::test]
async fn a_rename_on_btrfs_and_directory_moves_the_directory() {
    for fs in NON_ZFS {
        let Some(t) = T::on(fs) else { return };
        let j = super::rename::rename(&t.ctx(), rename_req()).await.unwrap();
        let mut want = vec![("stop", Done), ("rename_source", Done)];
        if fs == Filesystem::Btrfs {
            want.push(("verify_uuid", Done));
        }
        want.extend([("env", Done), ("start", Done), ("rescan", Done)]);
        assert_eq!(statuses(&j), ids(&want), "{fs:?}: {}", j.render());
        let new_dir = t.lab.apps().join("films");
        assert!(!t.lab.apps().join("media").exists());
        assert_eq!(
            std::fs::read_to_string(new_dir.join(".env")).unwrap(),
            format!("PROJECT_BASE_PATH={}\n", new_dir.display())
        );
        if fs == Filesystem::Btrfs {
            assert_eq!(j.journal_detail("verify_uuid")["uuid"], "uuid-media");
            assert!(
                t.lab
                    .st()
                    .subvolumes
                    .contains_key(&new_dir.display().to_string())
            );
        }
        assert_eq!(
            t.compose_runs().iter().map(|r| r.1).collect::<Vec<_>>(),
            vec![ComposeVerb::Stop, ComposeVerb::Rm, ComposeVerb::Up]
        );
        // Undone by hand: nothing else to put back.
        assert!(!t.judge.asked().is_empty());
    }
}

/// A rename onto a name that exists is refused before anything runs.
#[tokio::test]
async fn a_rename_onto_an_existing_directory_is_refused() {
    for fs in NON_ZFS {
        let Some(t) = T::on(fs) else { return };
        std::fs::create_dir(t.lab.apps().join("films")).unwrap();
        let e = super::rename::rename(&t.ctx(), rename_req())
            .await
            .unwrap_err();
        assert_eq!(
            rule(&e).as_deref(),
            Some("lifecycle:exists"),
            "{fs:?}: {e:?}"
        );
        assert!(t.compose_runs().is_empty());
    }
}

/// `fix_references` rewrites the old path in another project's compose
/// file and `.env` and in the project's own compose file, through the file
/// tools, on every backend; a host file outside every root stays the
/// owner's, and the other project is left an `up`.
#[tokio::test]
async fn fix_references_rewrites_compose_and_env_files_and_leaves_host_files() {
    for fs in [Filesystem::Zfs, Filesystem::Btrfs, Filesystem::Directory] {
        let Some(t) = T::on(fs) else { return };
        let apps = t.lab.apps();
        let old = apps.join("media").display().to_string();
        let new = apps.join("films").display().to_string();
        let photos = apps.join("photos");
        std::fs::create_dir_all(&photos).unwrap();
        if fs == Filesystem::Btrfs {
            std::fs::create_dir_all(photos.join(".snapshots")).unwrap();
            t.lab
                .st()
                .subvolumes
                .insert(photos.display().to_string(), (400, "uuid-photos".into()));
        }
        std::fs::write(
            photos.join("compose.yaml"),
            format!(
                "name: photos\n\nservices:\n  app:\n    image: nginx:latest\n    volumes:\n      \
                 - {old}/data:/media:ro\n      - {old}-tools:/tools:ro\n"
            ),
        )
        .unwrap();
        std::fs::write(photos.join(".env"), format!("TZ=UTC\nMEDIA={old}/data\n")).unwrap();
        let own = std::fs::read_to_string(apps.join("media/compose.yaml")).unwrap();
        std::fs::write(
            apps.join("media/compose.yaml"),
            own.replace(
                "    networks:\n      net-media: {}",
                &format!(
                    "    volumes:\n      - {old}/conf:/conf\n    networks:\n      net-media: {{}}"
                ),
            ),
        )
        .unwrap();
        t.lab.unit_naming("media-sync.service", &old);
        let pre = super::rename::preflight(&t.ctx(), rename_req())
            .await
            .unwrap();
        let fixable: Vec<(&str, &str)> = pre
            .dependents
            .iter()
            .filter(|d| d.fixable)
            .map(|d| (d.kind.as_str(), d.where_.as_str()))
            .collect();
        assert!(
            fixable.iter().any(|(k, _)| *k == "env_reference"),
            "{fs:?}: {fixable:?}"
        );
        assert_eq!(
            fixable
                .iter()
                .filter(|(k, _)| *k == "compose_reference")
                .count(),
            2,
            "{fs:?}: {fixable:?}"
        );
        let env_dep = pre
            .dependents
            .iter()
            .find(|d| d.kind == "env_reference")
            .unwrap();
        assert!(
            !env_dep.text.contains('/'),
            "an .env line shows its key only: {}",
            env_dep.text
        );
        let j = super::rename::rename(&t.ctx(), rename_req()).await.unwrap();
        assert_eq!(
            j.step("fix_references").unwrap().status,
            Done,
            "{fs:?}: {}",
            j.render()
        );
        let compose = std::fs::read_to_string(photos.join("compose.yaml")).unwrap();
        assert!(
            compose.contains(&format!("- {new}/data:/media:ro")),
            "{compose}"
        );
        assert!(
            compose.contains(&format!("- {old}-tools:/tools:ro")),
            "{compose}"
        );
        assert_eq!(
            std::fs::read_to_string(photos.join(".env")).unwrap(),
            format!("TZ=UTC\nMEDIA={new}/data\n")
        );
        let mine = std::fs::read_to_string(apps.join("films/compose.yaml")).unwrap();
        assert!(mine.contains(&format!("- {new}/conf:/conf")), "{mine}");
        let left: Vec<(&str, &str)> = j
            .left_for_you
            .iter()
            .map(|l| (l.kind.as_str(), l.where_.as_str()))
            .collect();
        let photos_compose = photos.join("compose.yaml").display().to_string();
        assert!(
            left.contains(&("compose_up", photos_compose.as_str())),
            "{left:?}"
        );
        assert!(
            left.iter()
                .any(|(k, w)| *k == "host_reference" && w.contains("media-sync.service")),
            "{left:?}"
        );
        assert!(
            !left
                .iter()
                .any(|(k, _)| *k == "compose_reference" || *k == "env_reference")
        );

        // `none` rewrites nothing and leaves each one listed.
        let Some(t2) = T::on(fs) else { return };
        let photos2 = t2.lab.apps().join("photos");
        std::fs::create_dir_all(&photos2).unwrap();
        let old2 = t2.lab.apps().join("media").display().to_string();
        std::fs::write(photos2.join(".env"), format!("MEDIA={old2}\n")).unwrap();
        std::fs::write(photos2.join("compose.yaml"), "name: photos\nservices: {}\n").unwrap();
        if fs == Filesystem::Btrfs {
            std::fs::create_dir_all(photos2.join(".snapshots")).unwrap();
            t2.lab
                .st()
                .subvolumes
                .insert(photos2.display().to_string(), (401, "uuid-p2".into()));
        }
        let mut req = rename_req();
        req.fix_references = super::rename::FixReferences::None;
        let j = super::rename::rename(&t2.ctx(), req).await.unwrap();
        assert!(j.step("fix_references").is_none());
        assert_eq!(
            std::fs::read_to_string(photos2.join(".env")).unwrap(),
            format!("MEDIA={old2}\n")
        );
        assert!(j.left_for_you.iter().any(|l| l.kind == "env_reference"));
    }
}

/// A teardown takes every reverse-proxy network of the project out of
/// traefik in one edit and one `up`, then removes each.
#[tokio::test]
async fn a_teardown_removes_every_reverse_proxy_network_of_the_project() {
    for fs in [Filesystem::Zfs, Filesystem::Directory] {
        let Some(t) = T::on(fs) else { return };
        let apps = t.lab.apps();
        let traefik = std::fs::read_to_string(apps.join("traefik/compose.yaml")).unwrap();
        std::fs::write(
            apps.join("traefik/compose.yaml"),
            traefik
                .replace(
                    "      - net-rp-media\n",
                    "      - net-rp-media\n      - net-rp-mediaapi\n",
                )
                .replace(
                    "  net-rp-media:\n    name: net-rp-media\n    internal: true\n",
                    "  net-rp-media:\n    name: net-rp-media\n    internal: true\n  \
                     net-rp-mediaapi:\n    name: net-rp-mediaapi\n    internal: true\n",
                ),
        )
        .unwrap();
        let media = std::fs::read_to_string(apps.join("media/compose.yaml")).unwrap();
        std::fs::write(
            apps.join("media/compose.yaml"),
            media
                .replace(
                    "      net-rp-media: {}\n",
                    "      net-rp-media: {}\n      net-rp-mediaapi: {}\n",
                )
                .replace(
                    "  net-rp-media:\n    name: net-rp-media\n    external: true\n",
                    "  net-rp-media:\n    name: net-rp-media\n    external: true\n  \
                     net-rp-mediaapi:\n    name: net-rp-mediaapi\n    external: true\n",
                ),
        )
        .unwrap();
        t.lab.st().networks.push(super::lab::network(
            "net-rp-mediaapi",
            "traefik",
            true,
            &["traefik-proxy", "media-web"],
        ));
        let j = super::teardown::teardown(&t.ctx(), teardown_req())
            .await
            .unwrap();
        let st = statuses(&j);
        for id in [
            "edit",
            "up",
            "network_remove",
            "network_remove:net-rp-mediaapi",
        ] {
            assert!(
                st.contains(&(id.to_string(), Done)),
                "{fs:?} {id}: {}",
                j.render()
            );
        }
        assert_eq!(st.iter().filter(|(i, _)| i == "up").count(), 1);
        let after = std::fs::read_to_string(apps.join("traefik/compose.yaml")).unwrap();
        assert!(!after.contains("net-rp-media"), "{after}");
        assert!(after.contains("net-traefik"), "{after}");
        assert!(
            !t.lab
                .st()
                .networks
                .iter()
                .any(|n| n.name.starts_with("net-rp-"))
        );
        let asked = t.judge.asked();
        assert_eq!(
            asked[0].rp_change,
            Some(("net-rp-media, net-rp-mediaapi".into(), false))
        );
    }
}

// ── YAML characterization of the lab's own reader ────────────────────────

/// `project_dir` finds a project by its directory, else by the `name:` its
/// compose file sets.
#[test]
fn project_dir_reads_the_name_the_compose_file_sets() {
    use crate::lifecycle::lab::project_dir;
    let root = tempfile::tempdir().unwrap();
    let write = |dir: &str, text: &str| {
        let d = root.path().join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("compose.yaml"), text).unwrap();
    };
    write("plain", "services: {}\n");
    write("named", "name: other\nservices: {}\n");
    write("quoted", "name: 'quoted-name'\n");
    write("tagged", "name: !custom tagged-name\n");
    write("numeric", "name: 123\n");
    write("null-name", "name: ~\n");
    write("broken", "name: [\n");
    write("dup", "name: a\nname: b\n");
    write("empty", "");
    // A directory named for the project wins without reading the file.
    assert_eq!(
        project_dir(root.path(), "plain"),
        Some(root.path().join("plain"))
    );
    assert_eq!(
        project_dir(root.path(), "other"),
        Some(root.path().join("named"))
    );
    assert_eq!(
        project_dir(root.path(), "quoted-name"),
        Some(root.path().join("quoted"))
    );
    // characterized: the string accessor looks through a custom tag.
    assert_eq!(
        project_dir(root.path(), "tagged-name"),
        Some(root.path().join("tagged"))
    );
    // A bare number is not a string name, so it names nothing.
    assert_eq!(project_dir(root.path(), "123"), None);
    assert_eq!(project_dir(root.path(), "~"), None);
    assert_eq!(project_dir(root.path(), "a"), None);
    assert_eq!(project_dir(root.path(), "b"), None);
    assert_eq!(project_dir(root.path(), "absent"), None);
}

// ------------------------------------------------------- file_rules drift

#[tokio::test]
async fn the_file_rules_check_lists_files_that_break_a_rule() {
    use std::os::unix::fs::PermissionsExt;
    let Some(t) = T::new() else { return };
    let media = t.lab.apps().join("media");
    std::fs::create_dir_all(media.join("conf/ok")).unwrap();
    let write = |rel: &str, mode: u32| {
        let p = media.join(rel);
        std::fs::write(&p, "x = 1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    write("conf/.kbackup.toml", 0o644);
    write("conf/ok/.kbackup.toml", 0o600);
    write("conf/other.toml", 0o644);
    let rules = crate::file_rules::FileRules::from_server_yaml(
        "file_rules:\n  - {match: \"/**/.kbackup.toml\", mode: \"0600\", enforce: true}\n  \
         - {match: \"/**/other.toml\", mode: \"0640\", enforce: false}\n  \
         - {match: \"/**/*.toml\", nodes: [elsewhere], mode: \"0400\", enforce: true}\n",
    )
    .unwrap()
    .unwrap();
    let mut ctx = t.ctx();
    ctx.file_rules = Some(&rules);
    let v = super::drift::drift(
        &ctx,
        super::drift::DriftReq {
            nodes: vec!["box4".into()],
            checks: vec![super::drift::DriftCheck::FileRules],
            projects: None,
            callers: Default::default(),
        },
    )
    .await
    .unwrap();
    let node = &v["nodes"][0];
    assert!(node["skipped"].as_array().unwrap().is_empty(), "{v}");
    let found = &node["checks"]["file_rules"];
    let mut got: Vec<(String, bool, String)> = found["violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["path"]
                    .as_str()
                    .unwrap()
                    .rsplit('/')
                    .next()
                    .unwrap()
                    .to_string(),
                x["enforce"].as_bool().unwrap(),
                x["actual"]["mode"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            (".kbackup.toml".to_string(), true, "0644".to_string()),
            ("other.toml".to_string(), false, "0644".to_string()),
        ],
        "{v}"
    );
    assert!(found["truncated"].as_array().unwrap().is_empty());

    // A tenant is not given the node-wide check.
    let mut tctx = t.ctx_as(tenant());
    tctx.file_rules = Some(&rules);
    let v = super::drift::drift(
        &tctx,
        super::drift::DriftReq {
            nodes: vec!["box4".into()],
            checks: vec![super::drift::DriftCheck::FileRules],
            projects: Some([("box4".to_string(), "media".to_string())].into()),
            callers: Default::default(),
        },
    )
    .await
    .unwrap();
    assert_eq!(v["nodes"][0]["skipped"][0]["why"], "tenant_scope", "{v}");
}
