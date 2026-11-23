//! `service_update` over a [`Lab`] node: every key lands on its own line and
//! the file's comments stay, what is refused before anything runs, the no-op
//! that writes nothing, a run that stops at `up` and its re-run, and how the
//! candidate render judges the call for each caller.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use hlctrl_priv::proto::docker_ops::{ComposeVerb, ItemStatus, RenderItem};
use hlctrl_priv::proto::ops::HolderTool;

use super::ctx::LifecycleCtx;
use super::lab::{AskingJudge, Filesystem, Lab, LabCompose};
use super::scaffold::{CommandSpec, HealthcheckTest, Restart, ScaffoldService, TEMPORARY_LABEL};
use super::service_update::{self, ServiceChanges, ServiceUpdateReq};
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

    /// `media` with one service that has a commented line to keep, and no
    /// healthcheck (so a healthcheck the call adds is a new finding).
    fn web(&self) {
        std::fs::write(
            self.lab.apps().join("media/compose.yaml"),
            "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    # kept on \
             purpose\n    restart: unless-stopped\n    networks:\n      net-media: {}\n      \
             net-rp-media: {}\n\nnetworks:\n  net-media:\n    name: net-media\n    internal: \
             true\n  net-rp-media:\n    name: net-rp-media\n    external: true\n",
        )
        .unwrap();
    }

    /// A clean project made the normal way: `project_create` with one
    /// scaffolded service, healthcheck and all.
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

fn req(project: &str, service: &str, changes: ServiceChanges) -> ServiceUpdateReq {
    ServiceUpdateReq {
        node: "box4".into(),
        project: project.into(),
        service: service.into(),
        changes,
        apply: false,
        plan_digest: None,
    }
}

/// The same request, and it starts the service.
fn apply(mut r: ServiceUpdateReq) -> ServiceUpdateReq {
    r.apply = true;
    r
}

fn rule(e: &HlError) -> Option<String> {
    crate::error::envelope(e)["rule"]
        .as_str()
        .map(str::to_string)
}

fn statuses(j: &Journal) -> Vec<(String, StepStatus)> {
    j.steps.iter().map(|s| (s.id.clone(), s.status)).collect()
}

fn ids(v: &[(&str, StepStatus)]) -> Vec<(String, StepStatus)> {
    v.iter().map(|(i, s)| ((*i).to_string(), *s)).collect()
}

fn web_def(t: &T) -> hlctrl_priv::yaml::Value {
    let text = t.compose_text("media");
    let y: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&text).unwrap();
    y["services"]["web"].clone()
}

use StepStatus::{Done, Failed, NotRun, Skipped};

/// Every key of the request, one call each: the value lands on the service's
/// own line, the comment above it stays, and nothing else moves.
#[tokio::test]
async fn each_key_lands_on_its_own_line_and_the_comments_stay() {
    let Some(t) = T::new() else { return };
    t.web();
    let change = |c: ServiceChanges| {
        let ctx = t.ctx();
        let r = req("media", "web", c);
        async move { service_update::update(&ctx, r).await.unwrap() }
    };
    let j = change(ServiceChanges {
        restart: Some(Restart::OnFailure),
        ..Default::default()
    })
    .await;
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
    assert_eq!(j.lifecycle, super::Lifecycle::ServiceUpdate);
    let text = t.compose_text("media");
    assert!(
        text.contains("    # kept on purpose\n    restart: on-failure\n"),
        "{text}"
    );
    // A command the file never had goes at the end of the service's block.
    change(ServiceChanges {
        command: Some(CommandSpec::Shell("sleep 100".into())),
        ..Default::default()
    })
    .await;
    assert_eq!(web_def(&t)["command"].as_str(), Some("sleep 100"));
    // The same key, replaced in place: an argv array, as a create writes it.
    change(ServiceChanges {
        command: Some(CommandSpec::Exec(vec!["sleep".into(), "60".into()])),
        ..Default::default()
    })
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("    command: [\"sleep\", \"60\"]\n"),
        "{text}"
    );
    assert!(
        !text.contains("sleep 100"),
        "the old command is gone: {text}"
    );
    // And taken away again.
    change(ServiceChanges {
        clear_command: true,
        ..Default::default()
    })
    .await;
    assert!(web_def(&t).get("command").is_none(), "{:?}", web_def(&t));
    // The temporary marker: a labels block, then none.
    change(ServiceChanges {
        temporary: Some(true),
        ..Default::default()
    })
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("    labels:\n      hlctrl.temporary: \"true\"\n"),
        "{text}"
    );
    change(ServiceChanges {
        temporary: Some(false),
        ..Default::default()
    })
    .await;
    let text = t.compose_text("media");
    assert!(
        !text.contains("labels:"),
        "the empty block goes too: {text}"
    );
    // The limits, and a healthcheck in both forms.
    change(ServiceChanges {
        cpus: Some("1.5".into()),
        mem_limit: Some("512m".into()),
        ..Default::default()
    })
    .await;
    let web = web_def(&t);
    assert_eq!(web["cpus"].as_str(), Some("1.5"));
    assert_eq!(web["mem_limit"].as_str(), Some("512m"));
    change(ServiceChanges {
        healthcheck: Some(HealthcheckTest::Shell("wget -qO- http://127.0.0.1/".into())),
        ..Default::default()
    })
    .await;
    let web = web_def(&t);
    assert_eq!(web["healthcheck"]["test"][0].as_str(), Some("CMD-SHELL"));
    assert_eq!(web["healthcheck"]["interval"].as_str(), Some("30s"));
    change(ServiceChanges {
        no_healthcheck: Some("a one-shot: nothing listens".into()),
        ..Default::default()
    })
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("    healthcheck: {disable: true}  # a one-shot: nothing listens\n"),
        "{text}"
    );
    // The file is still the file it was: the comment, the other keys, the order.
    assert!(
        text.contains("    # kept on purpose\n    restart: on-failure\n"),
        "{text}"
    );
    assert!(text.contains("      net-rp-media: {}\n"), "{text}");
    assert!(
        text.contains("  net-media:\n    name: net-media\n"),
        "{text}"
    );
    assert_eq!(
        t.judge.asked().len(),
        9,
        "one ask per run, whatever it writes"
    );
}

/// The image policy is a create's: a tag other than `latest` needs its
/// reason, which becomes the comment on the line, and a digest is refused.
#[tokio::test]
async fn an_image_is_latest_or_a_tag_with_its_reason() {
    let Some(t) = T::new() else { return };
    t.web();
    let before = t.compose_text("media");
    let e = service_update::update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                image: Some("postgres:16".into()),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(e, HlError::InvalidInput { .. }),
        "a pinned tag needs its reason: {e:?}"
    );
    let e = service_update::update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                image: Some("nginx@sha256:aaaa".into()),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, HlError::InvalidInput { .. }), "a digest: {e:?}");
    // pin_reason on its own asks for a comment on a line it does not write.
    let e = service_update::update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                pin_reason: Some("nothing".into()),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    assert_eq!(t.compose_text("media"), before, "a refusal writes nothing");
    // With the reason, the line carries it as a comment.
    service_update::update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                image: Some("postgres:16".into()),
                pin_reason: Some("the data directory is a major version".into()),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    let text = t.compose_text("media");
    assert!(
        text.contains("    image: postgres:16  # the data directory is a major version\n"),
        "{text}"
    );
}

/// `apply` is what starts the service; without it the file changes and the
/// node does not.
#[tokio::test]
async fn an_image_change_starts_the_service_only_when_it_applies() {
    let Some(t) = T::new() else { return };
    t.web();
    let image = || ServiceChanges {
        image: Some("httpd:latest".into()),
        ..Default::default()
    };
    let ctx = t.ctx();
    let j = service_update::update(&ctx, req("media", "web", image()))
        .await
        .unwrap();
    assert_eq!(statuses(&j), ids(&[("compose", Done), ("verify", Done)]));
    assert!(t.lab.st().compose.is_empty(), "apply is false");
    assert_eq!(j.post_state["containers"][0]["name"], "media-web");
    assert_eq!(j.post_state["changed"][0], "image: httpd:latest");
    let ctx = t.ctx();
    let j = service_update::update(
        &ctx,
        apply(req(
            "media",
            "web",
            ServiceChanges {
                image: Some("busybox:latest".into()),
                ..Default::default()
            },
        )),
    )
    .await
    .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Done), ("up", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
    assert!(
        t.lab
            .st()
            .compose
            .iter()
            .any(|(p, v, s)| p == "media" && *v == ComposeVerb::Up && s == &["web".to_string()])
    );
    let asked = t.judge.asked();
    assert_eq!(asked.len(), 2, "one approval per run, apply or not");
    assert!(asked.iter().all(|a| a.op == "service.update"));
    assert_eq!(asked[1].service.as_deref(), Some("web"));
    assert!(asked[1].steps.iter().any(|s| s.starts_with("compose up")));
}

/// The file already says exactly this: nothing is written and nothing is
/// snapshotted. Without `apply` no step runs at all; with it the `up` still
/// runs, because a container of the service may be stopped, created, or the
/// one an earlier call left behind.
#[tokio::test]
async fn a_no_op_writes_nothing_and_apply_still_runs_the_up() {
    let Some(t) = T::new() else { return };
    t.web();
    let before = t.compose_text("media");
    let same = || ServiceChanges {
        restart: Some(Restart::UnlessStopped),
        ..Default::default()
    };
    let ctx = t.ctx();
    let j = service_update::update(&ctx, req("media", "web", same()))
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("verify", Skipped)]),
        "{}",
        j.render()
    );
    assert_eq!(j.outcome, Outcome::Complete);
    assert_eq!(t.compose_text("media"), before);
    assert!(t.lab.st().compose.is_empty(), "apply is false");
    assert!(
        !t.lab.st().datasets["tank/apps/media"]
            .snapshots
            .iter()
            .any(|(n, _)| n.starts_with("pre-")),
        "nothing was snapshotted"
    );
    assert!(j.post_state.is_null(), "nothing to read back");
    // With `apply` the write is still nothing, and the `up` still runs: compose
    // brings an unchanged service up, and only the run knows whether the
    // container it finds is the one this file describes.
    let ctx = t.ctx();
    let j = service_update::update(&ctx, apply(req("media", "web", same())))
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("up", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
    assert_eq!(j.outcome, Outcome::Complete);
    assert_eq!(t.compose_text("media"), before);
    assert!(
        t.lab
            .st()
            .compose
            .iter()
            .any(|(p, v, s)| p == "media" && *v == ComposeVerb::Up && s == &["web".to_string()]),
        "the up ran: {:?}",
        t.lab.st().compose
    );
    assert!(
        !t.lab.st().datasets["tank/apps/media"]
            .snapshots
            .iter()
            .any(|(n, _)| n.starts_with("pre-")),
        "nothing was snapshotted"
    );
    // Every key asked for at once, all already there, is still no write.
    let ctx = t.ctx();
    let j = service_update::update(
        &ctx,
        req(
            "media",
            "web",
            ServiceChanges {
                restart: Some(Restart::UnlessStopped),
                image: Some("nginx:latest".into()),
                temporary: Some(false),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    assert!(
        j.steps.iter().all(|s| s.status == Skipped),
        "{}",
        j.render()
    );
    assert_eq!(t.compose_text("media"), before);
}

/// Only a call that does something is asked. A no-op without `apply` writes
/// nothing and runs nothing, so there is no change for the owner to weigh and
/// every step skips; a no-op with `apply` runs the `up`, and an edit changes
/// the compose file, so both are asked exactly as before.
#[tokio::test]
async fn only_a_call_that_does_something_is_asked() {
    let Some(t) = T::new() else { return };
    t.web();
    let same = || ServiceChanges {
        restart: Some(Restart::UnlessStopped),
        ..Default::default()
    };
    // No edit and no `up`: asked nothing, and every step skips.
    let ctx = t.ctx();
    let j = service_update::update(&ctx, req("media", "web", same()))
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("verify", Skipped)]),
        "{}",
        j.render()
    );
    assert_eq!(j.outcome, Outcome::Complete);
    assert!(
        t.judge.asked().is_empty(),
        "a call that writes and runs nothing is not asked"
    );
    // The same no-op with `apply`: the `up` runs, which changes what is
    // running, so it is asked.
    let ctx = t.ctx();
    let j = service_update::update(&ctx, apply(req("media", "web", same())))
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("up", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
    assert_eq!(t.judge.asked().len(), 1, "the up is asked for");
    // An edit with `apply: false`: the file changes, so it is asked the same
    // way it always was.
    let ctx = t.ctx();
    service_update::update(
        &ctx,
        req(
            "media",
            "web",
            ServiceChanges {
                restart: Some(Restart::OnFailure),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        t.judge.asked().len(),
        2,
        "an edit is asked even when it is not applied"
    );
}

/// A change applied with `apply: false` has to reach the container sometime:
/// the call that applies the same change runs the `up` even though the file
/// needs no write and a container of the service is already there.
#[tokio::test]
async fn a_change_applied_without_apply_is_brought_up_by_the_next_call() {
    let Some(t) = T::new() else { return };
    t.web();
    let image = || ServiceChanges {
        image: Some("httpd:latest".into()),
        ..Default::default()
    };
    let j = service_update::update(&t.ctx(), req("media", "web", image()))
        .await
        .unwrap();
    assert_eq!(statuses(&j), ids(&[("compose", Done), ("verify", Done)]));
    assert!(t.lab.st().compose.is_empty(), "apply is false");
    // The file says it, a container of the service runs, and the call applies:
    // the service is not up to the file, and nothing here can tell that from
    // the file alone.
    let j = service_update::update(&t.ctx(), apply(req("media", "web", image())))
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("up", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
    assert!(t.compose_text("media").contains("image: httpd:latest"));
}

/// A container that exists is not a service that is up to the file: an exited
/// one is started by the call that changes nothing else.
#[tokio::test]
async fn a_no_edit_call_on_an_exited_service_runs_the_up() {
    let Some(t) = T::new() else { return };
    t.web();
    let restart = || ServiceChanges {
        restart: Some(Restart::Always),
        ..Default::default()
    };
    service_update::update(&t.ctx(), req("media", "web", restart()))
        .await
        .unwrap();
    // The container is there and stopped.
    t.lab
        .st()
        .containers
        .iter_mut()
        .find(|c| c.name == "media-web")
        .expect("media-web")
        .running = false;
    let j = service_update::update(&t.ctx(), apply(req("media", "web", restart())))
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("up", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
    assert_eq!(j.post_state["containers"][0]["state"], "running");
}

/// A run that failed at `up` left the container it had, running the old file.
/// The same call again runs the `up` again: it does not read "a container is
/// running" as "the service is up to the file".
#[tokio::test]
async fn a_rerun_after_a_failed_up_runs_the_up_again() {
    let Some(t) = T::new() else { return };
    t.web();
    let mk = || {
        apply(req(
            "media",
            "web",
            ServiceChanges {
                restart: Some(Restart::Always),
                ..Default::default()
            },
        ))
    };
    t.lab.st().fail_compose.push(ComposeVerb::Up);
    let e = service_update::update(&t.ctx(), mk()).await.unwrap_err();
    let HlError::Lifecycle(l) = e else {
        panic!("{e:?}")
    };
    assert_eq!(
        statuses(&l.journal),
        ids(&[("compose", Done), ("up", Failed), ("verify", NotRun)])
    );
    assert!(t.compose_text("media").contains("restart: always"));
    t.lab.st().fail_compose.clear();
    let j = service_update::update(&t.ctx(), mk()).await.unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("up", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
}

/// `healthcheck: {disable: true}` with its reason is what this tool writes, so
/// the call again has nothing to drop: it plans no edits, and a different
/// reason is no more a refusal than the same one.
#[tokio::test]
async fn a_healthcheck_this_tool_disabled_is_not_edited_by_hand() {
    let Some(t) = T::new() else { return };
    t.web();
    let disable = |reason: &str| ServiceChanges {
        no_healthcheck: Some(reason.into()),
        ..Default::default()
    };
    service_update::update(&t.ctx(), req("media", "web", disable("a one-shot")))
        .await
        .unwrap();
    let text = t.compose_text("media");
    assert!(
        text.contains("    healthcheck: {disable: true}  # a one-shot\n"),
        "{text}"
    );
    // The same call again: the healthcheck holds only what this tool wrote, so
    // there is nothing to write.
    let j = service_update::update(&t.ctx(), req("media", "web", disable("a one-shot")))
        .await
        .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("verify", Skipped)]),
        "{}",
        j.render()
    );
    assert_eq!(t.compose_text("media"), text);
    // A different reason is not a healthcheck this cannot edit either. The
    // value is the one the file holds, so the line is left where it is.
    let j = service_update::update(
        &t.ctx(),
        apply(req("media", "web", disable("nothing listens"))),
    )
    .await
    .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("up", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
    assert!(
        t.compose_text("media")
            .contains("    healthcheck: {disable: true}"),
        "{}",
        t.compose_text("media")
    );
}

/// The temporary marker is read and written in whichever spelling the file
/// uses for `labels`: a `- hlctrl.temporary=true` item is the marker, so
/// `temporary: false` takes it out of the list instead of reporting a change
/// the file already says, and `temporary: true` adds an item, not a key.
#[tokio::test]
async fn the_temporary_marker_is_read_and_written_in_both_spellings() {
    let Some(t) = T::new() else { return };
    // The list spelling.
    web_block(
        &t,
        "    labels:\n      - app=media\n      - hlctrl.temporary=true\n",
    );
    let j = update(
        &t,
        ServiceChanges {
            temporary: Some(true),
            ..Default::default()
        },
    )
    .await;
    assert!(
        j.steps.iter().all(|s| s.status == Skipped),
        "{}",
        j.render()
    );
    update(
        &t,
        ServiceChanges {
            temporary: Some(false),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(text.contains("    labels:\n      - app=media\n"), "{text}");
    assert!(!text.contains("hlctrl.temporary"), "{text}");
    // Back on, as an item of the list the file uses.
    update(
        &t,
        ServiceChanges {
            temporary: Some(true),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("      - app=media\n      - \"hlctrl.temporary=true\"\n"),
        "{text}"
    );
    // The mapping spelling, which is what the marker wrote before.
    web_block(&t, "    labels:\n      app: \"media\"\n");
    update(
        &t,
        ServiceChanges {
            temporary: Some(true),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("      app: \"media\"\n      hlctrl.temporary: \"true\"\n"),
        "{text}"
    );
    update(
        &t,
        ServiceChanges {
            temporary: Some(false),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(!text.contains("hlctrl.temporary"), "{text}");
    assert!(text.contains("      app: \"media\"\n"), "{text}");
    // A marker with no value of its own is the marker too.
    web_block(&t, "    labels:\n      - hlctrl.temporary\n");
    update(
        &t,
        ServiceChanges {
            temporary: Some(true),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("      - \"hlctrl.temporary=true\"\n"),
        "{text}"
    );
}

/// A preflight changes nothing, and its digest is what an apply must name.
#[tokio::test]
async fn the_preflight_writes_nothing_and_digests_the_plan() {
    let Some(t) = T::new() else { return };
    t.web();
    let before = t.compose_text("media");
    let mk = || {
        req(
            "media",
            "web",
            ServiceChanges {
                image: Some("httpd:latest".into()),
                ..Default::default()
            },
        )
    };
    let a = service_update::update_preflight(&t.ctx(), mk())
        .await
        .unwrap();
    let b = service_update::update_preflight(&t.ctx(), mk())
        .await
        .unwrap();
    assert_eq!(a.outcome, Outcome::Planned);
    assert!(a.steps.iter().all(|s| s.status == NotRun));
    assert!(a.plan_digest.as_deref().unwrap().starts_with("sha256:"));
    assert_eq!(
        a.plan_digest, b.plan_digest,
        "the same plan digests the same"
    );
    let other = service_update::update_preflight(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                image: Some("busybox:latest".into()),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    assert_ne!(a.plan_digest, other.plan_digest);
    assert_eq!(t.compose_text("media"), before);
    assert!(t.lab.st().compose.is_empty());
    assert!(t.judge.asked().is_empty(), "a preflight asks nothing");
    // The plan it names is the plan that runs.
    let mut r = mk();
    r.plan_digest = a.plan_digest;
    service_update::update(&t.ctx(), r).await.unwrap();
    assert_ne!(t.compose_text("media"), before);
}

#[tokio::test]
async fn an_apply_with_a_stale_digest_is_plan_changed() {
    let Some(t) = T::new() else { return };
    t.web();
    let pre = service_update::update_preflight(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                restart: Some(Restart::No),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    std::fs::write(
        t.lab.apps().join("media/compose.yaml"),
        t.compose_text("media").replace("unless-stopped", "always"),
    )
    .unwrap();
    let before = t.compose_text("media");
    let mut r = req(
        "media",
        "web",
        ServiceChanges {
            restart: Some(Restart::No),
            ..Default::default()
        },
    );
    r.plan_digest = pre.plan_digest;
    let e = service_update::update(&t.ctx(), r).await.unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:plan_changed"), "{e:?}");
    assert_eq!(t.compose_text("media"), before);
    assert!(t.lab.st().compose.is_empty());
    assert!(t.judge.asked().is_empty());
}

/// The service lives in one include fragment: that file is the one edited,
/// and the project's own file is left alone.
#[tokio::test]
async fn a_service_in_a_fragment_is_edited_in_that_file() {
    let Some(t) = T::new() else { return };
    let dir = t.lab.apps().join("media");
    std::fs::write(
        dir.join("api.compose.yaml"),
        "services:\n  api:\n    image: alpine:latest\n    # the command it ships with\n    \
         restart: unless-stopped\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("compose.yaml"),
        format!(
            "name: media\n\ninclude:\n  - {}\n\nservices:\n  web:\n    image: nginx:latest\n    \
             networks:\n      net-media: {{}}\n      net-rp-media: {{}}\n\nnetworks:\n  \
             net-media:\n    name: net-media\n    internal: true\n  net-rp-media:\n    \
             name: net-rp-media\n    external: true\n",
            dir.join("api.compose.yaml").display()
        ),
    )
    .unwrap();
    let main = t.compose_text("media");
    let ctx = t.ctx();
    let j = service_update::update(
        &ctx,
        req(
            "media",
            "api",
            ServiceChanges {
                restart: Some(Restart::Always),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    assert_eq!(statuses(&j), ids(&[("compose", Done), ("verify", Done)]));
    assert_eq!(
        t.compose_text("media"),
        main,
        "the main file is not touched"
    );
    let frag = std::fs::read_to_string(dir.join("api.compose.yaml")).unwrap();
    assert!(
        frag.contains("    # the command it ships with\n    restart: always\n"),
        "{frag}"
    );
}

/// A service two of the project's files define is left to the admin: which
/// one to edit is not the tool's to guess.
#[tokio::test]
async fn a_service_two_files_define_is_edited_by_hand() {
    let Some(t) = T::new() else { return };
    let dir = t.lab.apps().join("media");
    std::fs::write(
        dir.join("web.compose.yaml"),
        "services:\n  web:\n    image: nginx:latest\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("compose.yaml"),
        format!(
            "name: media\n\ninclude:\n  - {}\n\nservices:\n  web:\n    image: nginx:latest\n    \
             networks:\n      net-media: {{}}\n      net-rp-media: {{}}\n\nnetworks:\n  \
             net-media:\n    name: net-media\n    internal: true\n  net-rp-media:\n    \
             name: net-rp-media\n    external: true\n",
            dir.join("web.compose.yaml").display()
        ),
    )
    .unwrap();
    let before = t.compose_text("media");
    let e = service_update::update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                restart: Some(Restart::No),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:edit_by_hand"), "{e:?}");
    assert!(format!("{e}").contains("web.compose.yaml"), "{e}");
    assert_eq!(t.compose_text("media"), before);
    assert!(t.judge.asked().is_empty());
}

/// A flow-style file, a service that is not there, and a request that names
/// nothing: all refused before anything runs.
#[tokio::test]
async fn refusals_come_before_anything_runs() {
    let Some(t) = T::new() else { return };
    // No such service: the project's services are named.
    let e = service_update::update(
        &t.ctx(),
        req(
            "media",
            "db",
            ServiceChanges {
                restart: Some(Restart::No),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    assert!(
        format!("{e}").contains("web"),
        "the services are named: {e}"
    );
    // Nothing asked for.
    let e = service_update::update(&t.ctx(), req("media", "web", ServiceChanges::default()))
        .await
        .unwrap_err();
    assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    // A limit that is not a limit.
    for bad in [
        ServiceChanges {
            cpus: Some("many".into()),
            ..Default::default()
        },
        ServiceChanges {
            cpus: Some("0".into()),
            ..Default::default()
        },
        ServiceChanges {
            mem_limit: Some("lots".into()),
            ..Default::default()
        },
        ServiceChanges {
            mem_limit: Some("512t".into()),
            ..Default::default()
        },
        ServiceChanges {
            command: Some(CommandSpec::Shell("x".into())),
            clear_command: true,
            ..Default::default()
        },
        ServiceChanges {
            healthcheck: Some(HealthcheckTest::Shell("true".into())),
            no_healthcheck: Some("both".into()),
            ..Default::default()
        },
    ] {
        let e = service_update::update(&t.ctx(), req("media", "web", bad))
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    }
    // A flow-style file the editor does not touch.
    let flow = "name: media\nservices: {web: {image: nginx:latest}}\n";
    std::fs::write(t.lab.apps().join("media/compose.yaml"), flow).unwrap();
    let e = service_update::update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                restart: Some(Restart::No),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:edit_by_hand"), "{e:?}");
    assert_eq!(t.compose_text("media"), flow);
    assert!(t.lab.st().compose.is_empty());
    assert!(t.judge.asked().is_empty());
}

/// A healthcheck the file already carries beyond the two keys this tool
/// writes is left to `homelab_file_edit`: replacing the block would drop it.
#[tokio::test]
async fn a_healthcheck_with_more_in_it_is_edited_by_hand() {
    let Some(t) = T::new() else { return };
    std::fs::write(
        t.lab.apps().join("media/compose.yaml"),
        "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    healthcheck:\n      \
         test: [\"CMD-SHELL\", \"true\"]\n      interval: 30s\n      retries: 5\n    \
         networks:\n      net-media: {}\n      net-rp-media: {}\n\nnetworks:\n  net-media:\n    \
         name: net-media\n    internal: true\n  net-rp-media:\n    name: net-rp-media\n    \
         external: true\n",
    )
    .unwrap();
    let before = t.compose_text("media");
    let e = service_update::update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                no_healthcheck: Some("a one-shot".into()),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(rule(&e).as_deref(), Some("lifecycle:edit_by_hand"), "{e:?}");
    assert!(format!("{e}").contains("retries"), "{e}");
    assert_eq!(t.compose_text("media"), before);
}

/// A run that stops at `up` keeps the file it wrote; the same call again
/// skips the write and finishes the start.
#[tokio::test]
async fn a_failed_up_is_finished_by_a_rerun() {
    let Some(t) = T::new() else { return };
    let dir = t.lab.apps().join("media");
    std::fs::write(
        dir.join("compose.yaml"),
        "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    networks:\n      \
         net-media: {}\n  api:\n    image: alpine:latest\n    networks:\n      net-media: {}\n\n\
         networks:\n  net-media:\n    name: net-media\n    internal: true\n",
    )
    .unwrap();
    // `api` is defined and has never been started.
    t.lab.st().fail_compose.push(ComposeVerb::Up);
    let mk = || {
        apply(req(
            "media",
            "api",
            ServiceChanges {
                image: Some("busybox:latest".into()),
                pin_reason: None,
                ..Default::default()
            },
        ))
    };
    let e = service_update::update(&t.ctx(), mk()).await.unwrap_err();
    let HlError::Lifecycle(l) = e else {
        panic!("{e:?}")
    };
    assert_eq!(
        statuses(&l.journal),
        ids(&[("compose", Done), ("up", Failed), ("verify", NotRun)])
    );
    assert!(t.compose_text("media").contains("image: busybox:latest"));
    t.lab.st().fail_compose.clear();
    let j = service_update::update(&t.ctx(), mk()).await.unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("up", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
    assert_eq!(j.post_state["containers"][0]["name"], "media-api");
    assert_eq!(j.post_state["containers"][0]["state"], "running");
}

/// A standards finding the call adds is a warning for the admin and nothing
/// a tenant is refused, while a render that refuses the tenant's bind stops
/// the call for it alone.
#[tokio::test]
async fn the_candidate_render_judges_each_caller() {
    let Some(t) = T::new() else { return };
    t.scaffolded("photos").await;
    let disable = || {
        req(
            "photos",
            "web",
            ServiceChanges {
                no_healthcheck: Some("a throwaway endpoint".into()),
                ..Default::default()
            },
        )
    };
    // The admin is warned of what the call adds.
    let j = service_update::update(&t.ctx(), disable()).await.unwrap();
    assert!(
        j.warnings
            .iter()
            .any(|w| w.contains("standards:healthcheck_disabled")),
        "{:?}",
        j.warnings
    );
    assert!(
        t.compose_text("photos")
            .contains("healthcheck: {disable: true}")
    );
    // A tenant is refused what its own render refuses, and nothing is written.
    t.lab
        .st()
        .candidate_refusals
        .push(hlctrl_priv::proto::docker_ops::BindViolation {
            service: Some("web".into()),
            kind: hlctrl_priv::proto::docker_ops::HostPathKind::VolumeBind,
            path: "/srv/media".into(),
            rule: "not_allowed".into(),
            item: None,
            written: None,
            detail: None,
            lift: None,
        });
    let before = t.compose_text("photos");
    let e = service_update::update(
        &t.ctx_as(CallerRole::Tenant(TenantAllowance::none())),
        req(
            "photos",
            "web",
            ServiceChanges {
                restart: Some(Restart::Always),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&e, HlError::Helper { error, .. }
            if error.kind == hlctrl_priv::proto::ErrorKind::BindDenied),
        "{e:?}"
    );
    assert_eq!(t.compose_text("photos"), before);
    // The same call as the admin goes through: the render refuses a tenant
    // alone.
    let j = service_update::update(
        &t.ctx(),
        req(
            "photos",
            "web",
            ServiceChanges {
                restart: Some(Restart::Always),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    assert_eq!(j.outcome, Outcome::Complete, "{}", j.render());
    assert!(t.compose_text("photos").contains("restart: always"));
}

/// What no baseline holds in the candidate goes in the ask, so the server can
/// ask the admin about it before the write.
#[tokio::test]
async fn new_items_of_the_candidate_are_in_the_ask() {
    let Some(t) = T::new() else { return };
    t.web();
    let item = RenderItem {
        service: Some("web".into()),
        item: hlctrl_priv::baseline::item::Item::Bind {
            source: "/srv/media".into(),
            rw: false,
        },
        elevated: false,
        rule: "bind:not_allowed".into(),
        status: ItemStatus::New,
    };
    t.lab.st().candidate_items = vec![item.clone()];
    let p = service_update::plan_update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                restart: Some(Restart::No),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    assert_eq!(p.ask.new_items, vec![item]);
    assert_eq!(p.ask.op, "service.update");
    assert_eq!(p.ask.service.as_deref(), Some("web"));
    assert!(!p.ask.destructive);
}

/// `media`'s compose file with `block` as the web service's extra lines,
/// already indented to the service's own keys.
fn web_block(t: &T, block: &str) {
    std::fs::write(
        t.lab.apps().join("media/compose.yaml"),
        format!("name: media\n\nservices:\n  web:\n    image: nginx:latest\n{block}    networks:\n      net-media: {{}}\n      net-rp-media: {{}}\n\nnetworks:\n  net-media:\n    name: net-media\n    internal: true\n  net-rp-media:\n    name: net-rp-media\n    external: true\n"),
    )
    .unwrap();
}

/// The map a call changes: each name set (`Some`) or removed (`None`).
fn entries(items: &[(&str, Option<&str>)]) -> Option<BTreeMap<String, Option<String>>> {
    Some(
        items
            .iter()
            .map(|(k, v)| (k.to_string(), v.map(str::to_string)))
            .collect(),
    )
}

/// One call on `media`'s `web`, and the journal it must have.
async fn update(t: &T, changes: ServiceChanges) -> Journal {
    let ctx = t.ctx();
    service_update::update(&ctx, req("media", "web", changes))
        .await
        .unwrap()
}

/// What compose hands the container for a value the file holds: nothing
/// interpolates, and its `$$` comes back as one `$`.
fn compose_reads(raw: &str) -> String {
    assert!(
        crate::lifecycle::service::interpolated_vars(raw).is_empty(),
        "{raw:?} interpolates"
    );
    raw.replace("$$", "$")
}

/// The two maps in each of the two spellings a compose file uses: an existing
/// entry is rewritten on its own line, a new one joins the form the file
/// already uses, and a removal takes exactly its own entry out.
#[tokio::test]
async fn the_maps_are_edited_in_place_in_both_spellings() {
    let Some(t) = T::new() else { return };
    // The mapping spelling.
    web_block(
        &t,
        "    environment:\n      TZ: \"UTC\"\n      LANG: \"en_US.UTF-8\"\n",
    );
    update(
        &t,
        ServiceChanges {
            environment: entries(&[("TZ", Some("Europe/Riga"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("    environment:\n      TZ: \"Europe/Riga\"\n      LANG: \"en_US.UTF-8\"\n"),
        "{text}"
    );
    update(
        &t,
        ServiceChanges {
            environment: entries(&[("LANG", None)]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("    environment:\n      TZ: \"Europe/Riga\"\n"),
        "{text}"
    );
    assert!(!text.contains("LANG"), "{text}");
    // A new entry joins the mapping the file already uses.
    update(
        &t,
        ServiceChanges {
            environment: entries(&[("API_TOKEN", Some("s3cret"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("      TZ: \"Europe/Riga\"\n      API_TOKEN: \"s3cret\"\n    networks:"),
        "{text}"
    );
    // The list spelling.
    web_block(
        &t,
        "    environment:\n      - TZ=UTC\n      - LANG=en_US.UTF-8\n",
    );
    update(
        &t,
        ServiceChanges {
            environment: entries(&[("TZ", Some("Europe/Riga"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("    environment:\n      - \"TZ=Europe/Riga\"\n      - LANG=en_US.UTF-8\n"),
        "{text}"
    );
    update(
        &t,
        ServiceChanges {
            environment: entries(&[("LANG", None), ("API_TOKEN", Some("s3cret"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("      - \"TZ=Europe/Riga\"\n      - \"API_TOKEN=s3cret\"\n    networks:"),
        "{text}"
    );
    assert!(!text.contains("LANG"), "{text}");
    // The same for labels, in the list spelling.
    web_block(&t, "    labels:\n      - app=old\n");
    update(
        &t,
        ServiceChanges {
            labels: entries(&[("app", Some("media")), ("tier", Some("web"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("    labels:\n      - \"app=media\"\n      - \"tier=web\"\n"),
        "{text}"
    );
}

/// A service with no `environment` gets one, in the mapping spelling, and
/// loses the key line again when its last entry goes.
#[tokio::test]
async fn a_section_is_created_in_mapping_form_and_dropped_when_it_empties() {
    let Some(t) = T::new() else { return };
    t.web();
    let set = ServiceChanges {
        environment: entries(&[("TZ", Some("UTC"))]),
        ..Default::default()
    };
    let j = update(&t, set).await;
    assert_eq!(j.post_state["changed"][0], "environment: TZ");
    let text = t.compose_text("media");
    assert!(
        text.contains("    environment:\n      TZ: \"UTC\"\n"),
        "{text}"
    );
    // The same value again is nothing to write.
    let set = ServiceChanges {
        environment: entries(&[("TZ", Some("UTC"))]),
        ..Default::default()
    };
    let j = update(&t, set).await;
    assert!(
        j.steps.iter().all(|s| s.status == Skipped),
        "{}",
        j.render()
    );
    assert_eq!(t.compose_text("media"), text);
    // The last entry goes, and the empty section goes with it.
    update(
        &t,
        ServiceChanges {
            environment: entries(&[("TZ", None)]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(!text.contains("environment"), "{text}");
    assert!(text.contains("    image: nginx:latest\n"), "{text}");
    // A service whose variables come from an `env_file` gets its own section
    // beside it: this edits the `environment:` one and leaves the file alone.
    web_block(&t, "    env_file: /srv/media/web.env\n");
    update(
        &t,
        ServiceChanges {
            environment: entries(&[("TZ", Some("UTC"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("    env_file: /srv/media/web.env\n"),
        "{text}"
    );
    assert!(
        text.contains("    environment:\n      TZ: \"UTC\"\n"),
        "{text}"
    );
    // The list spelling empties its section the same way.
    web_block(&t, "    environment:\n      - TZ=UTC\n");
    update(
        &t,
        ServiceChanges {
            environment: entries(&[("TZ", None)]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(!text.contains("environment"), "{text}");
    assert!(text.contains("    image: nginx:latest\n"), "{text}");
}

/// A comment by an entry stays where it was: above an entry the call rewrites,
/// and above one it takes out. A set and a removal in one call is one write.
#[tokio::test]
async fn a_comment_by_an_entry_stays() {
    let Some(t) = T::new() else { return };
    web_block(
        &t,
        "    environment:\n      # the zone the logs are in\n      TZ: \"UTC\"\n      # until \
         the image sets it\n      LANG: \"C\"\n",
    );
    let j = update(
        &t,
        ServiceChanges {
            environment: entries(&[("LANG", None), ("TZ", Some("Europe/Riga"))]),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(j.post_state["changed"][0], "environment: TZ, LANG removed");
    let text = t.compose_text("media");
    assert!(
        text.contains("      # the zone the logs are in\n      TZ: \"Europe/Riga\"\n"),
        "{text}"
    );
    assert!(text.contains("# until the image sets it"), "{text}");
    assert!(!text.contains("LANG"), "{text}");
}

/// Every `$` reaches the container as given: the file holds it doubled, so
/// compose interpolates nothing in it and `$$` gives back one `$`. Both
/// spellings, and a label as well.
#[tokio::test]
async fn a_dollar_in_a_map_value_is_literal_to_compose() {
    let Some(t) = T::new() else { return };
    let names = ["PW", "APR", "VAR"];
    let values = ["pa$$word", "$apr1$hash", "${X}"];
    let mut items: Vec<(&str, Option<&str>)> = Vec::new();
    for (i, v) in values.iter().enumerate() {
        items.push((names[i], Some(*v)));
    }
    web_block(&t, "    environment:\n      OLD: \"x\"\n");
    update(
        &t,
        ServiceChanges {
            environment: entries(&items),
            labels: entries(&[("x.pw", Some("pa$$word"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(text.contains("      PW: \"pa$$$$word\"\n"), "{text}");
    let web = web_def(&t);
    for (i, v) in values.iter().enumerate() {
        assert_eq!(
            compose_reads(web["environment"][names[i]].as_str().unwrap()),
            *v,
            "{text}"
        );
    }
    assert_eq!(
        compose_reads(web["labels"]["x.pw"].as_str().unwrap()),
        "pa$$word",
        "{text}"
    );
    // The list spelling holds the same text, and compose reads it the same.
    web_block(&t, "    environment:\n      - OLD=x\n");
    update(
        &t,
        ServiceChanges {
            environment: entries(&items),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(text.contains("      - \"PW=pa$$$$word\"\n"), "{text}");
    let seq = web_def(&t)["environment"].as_sequence().unwrap().clone();
    for (i, v) in values.iter().enumerate() {
        let held = seq
            .iter()
            .find_map(|item| {
                item.as_str()
                    .unwrap()
                    .strip_prefix(&format!("{}=", names[i]))
            })
            .unwrap_or_else(|| panic!("{} is not in the list: {text}", names[i]));
        assert_eq!(compose_reads(held), *v, "{text}");
    }
}

/// A section this cannot read back entry by entry is left to
/// `homelab_file_edit`: the section or an entry written in one line, a value
/// that is a block of text, and an anchor anywhere in the file.
#[tokio::test]
async fn a_map_this_cannot_read_entry_by_entry_is_edited_by_hand() {
    let Some(t) = T::new() else { return };
    let env = || {
        req(
            "media",
            "web",
            ServiceChanges {
                environment: entries(&[("TZ", Some("Europe/Riga"))]),
                ..Default::default()
            },
        )
    };
    for block in [
        // The whole section in one line.
        "    environment: {TZ: UTC}\n",
        // One entry in one line.
        "    environment:\n      TZ: {a: b}\n",
        // A value that is a block of text.
        "    environment:\n      KEY: |\n        one\n        two\n",
        // A folded value.
        "    environment:\n      TZ: UTC\n      KEY: >-\n        folded\n",
        // An entry that is not a `KEY: value` line.
        "    environment:\n      TZ: UTC\n      - x\n",
        // An anchor: the file is not this tool's to edit at all.
        "    environment: &env\n      TZ: UTC\n",
    ] {
        web_block(&t, block);
        let before = t.compose_text("media");
        let e = service_update::update(&t.ctx(), env()).await.unwrap_err();
        assert_eq!(
            rule(&e).as_deref(),
            Some("lifecycle:edit_by_hand"),
            "{block}: {e:?}"
        );
        assert_eq!(t.compose_text("media"), before, "a refusal writes nothing");
    }
    // The same for labels.
    for block in [
        "    labels: [app=x]\n",
        "    labels:\n      app: {a: b}\n",
        "    labels:\n      app: |\n        one\n",
    ] {
        web_block(&t, block);
        let before = t.compose_text("media");
        let e = service_update::update(
            &t.ctx(),
            req(
                "media",
                "web",
                ServiceChanges {
                    labels: entries(&[("app", Some("y"))]),
                    ..Default::default()
                },
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(
            rule(&e).as_deref(),
            Some("lifecycle:edit_by_hand"),
            "{block}: {e:?}"
        );
        assert_eq!(t.compose_text("media"), before, "a refusal writes nothing");
    }
    assert!(t.lab.st().compose.is_empty());
}

/// Taking out a key the service does not have is nothing to do, and so is
/// setting one to what the file already says: nothing is written or
/// snapshotted, and with `apply` the service is still brought up to the file.
#[tokio::test]
async fn a_map_change_the_file_already_says_writes_nothing() {
    let Some(t) = T::new() else { return };
    t.web();
    let before = t.compose_text("media");
    let ctx = t.ctx();
    let j = service_update::update(
        &ctx,
        apply(req(
            "media",
            "web",
            ServiceChanges {
                environment: entries(&[("NOPE", None)]),
                labels: entries(&[("nope", None)]),
                ..Default::default()
            },
        )),
    )
    .await
    .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("up", Done), ("verify", Done)]),
        "{}",
        j.render()
    );
    assert_eq!(t.compose_text("media"), before);
    assert!(
        t.lab
            .st()
            .compose
            .iter()
            .all(|(_, v, _)| *v == ComposeVerb::Up),
        "only the up ran: {:?}",
        t.lab.st().compose
    );
    assert!(
        !t.lab.st().datasets["tank/apps/media"]
            .snapshots
            .iter()
            .any(|(n, _)| n.starts_with("pre-")),
        "nothing was snapshotted"
    );
    // Without `apply` even the `up` is left out.
    let ctx = t.ctx();
    let j = service_update::update(
        &ctx,
        req(
            "media",
            "web",
            ServiceChanges {
                environment: entries(&[("NOPE", None)]),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    assert!(
        j.steps.iter().all(|s| s.status == Skipped),
        "{}",
        j.render()
    );
    // The same value, in the list spelling, is nothing to write either.
    web_block(&t, "    environment:\n      - TZ=UTC\n");
    let before = t.compose_text("media");
    let j = update(
        &t,
        ServiceChanges {
            environment: entries(&[("TZ", Some("UTC"))]),
            ..Default::default()
        },
    )
    .await;
    assert!(
        j.steps.iter().all(|s| s.status == Skipped),
        "{}",
        j.render()
    );
    assert_eq!(t.compose_text("media"), before);
}

/// The name and value rules are a create's: a name it would not write and a
/// value it would not write are refused here too, before anything runs.
#[tokio::test]
async fn a_name_or_value_the_create_rules_refuse_is_refused() {
    let Some(t) = T::new() else { return };
    web_block(&t, "    environment:\n      TZ: \"UTC\"\n");
    let before = t.compose_text("media");
    let long = "x".repeat(4097);
    for changes in [
        ServiceChanges {
            environment: entries(&[("1BAD", Some("x"))]),
            ..Default::default()
        },
        ServiceChanges {
            environment: entries(&[("BAD NAME", Some("x"))]),
            ..Default::default()
        },
        ServiceChanges {
            environment: entries(&[("1BAD", None)]),
            ..Default::default()
        },
        ServiceChanges {
            environment: entries(&[("TZ", Some("two\nlines"))]),
            ..Default::default()
        },
        ServiceChanges {
            environment: entries(&[("TZ", Some(long.as_str()))]),
            ..Default::default()
        },
        ServiceChanges {
            labels: entries(&[("bad label!", Some("x"))]),
            ..Default::default()
        },
    ] {
        let e = service_update::update(&t.ctx(), req("media", "web", changes))
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    }
    assert_eq!(t.compose_text("media"), before, "a refusal writes nothing");
    assert!(t.judge.asked().is_empty());
}

/// The temporary marker and a `labels` change write one section, so they are
/// one edit. Naming the marker both ways is one question with two answers.
#[tokio::test]
async fn a_label_change_and_the_temporary_marker_are_one_edit() {
    let Some(t) = T::new() else { return };
    t.web();
    let before = t.compose_text("media");
    let e = service_update::update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                temporary: Some(true),
                labels: entries(&[(TEMPORARY_LABEL, Some("true"))]),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    assert_eq!(t.compose_text("media"), before, "a refusal writes nothing");
    // Both at once: one `labels` block holds the caller's label and the marker.
    update(
        &t,
        ServiceChanges {
            temporary: Some(true),
            labels: entries(&[("app", Some("media"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("    labels:\n      app: \"media\"\n      hlctrl.temporary: \"true\"\n"),
        "{text}"
    );
    // Clearing the marker with a label change takes the marker alone.
    update(
        &t,
        ServiceChanges {
            temporary: Some(false),
            labels: entries(&[("tier", Some("web"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("      app: \"media\"\n      tier: \"web\"\n"),
        "{text}"
    );
    assert!(!text.contains("hlctrl.temporary"), "{text}");
    // The marker on its own in `labels` is the caller's to write, as it is
    // with a create that does not mark the service temporary.
    update(
        &t,
        ServiceChanges {
            labels: entries(&[(TEMPORARY_LABEL, Some("true"))]),
            ..Default::default()
        },
    )
    .await;
    let text = t.compose_text("media");
    assert!(
        text.contains("      hlctrl.temporary: \"true\"\n"),
        "{text}"
    );
}

/// An empty map asks for nothing: on its own the call is refused, and with
/// another change it adds no edit.
#[tokio::test]
async fn an_empty_map_asks_for_nothing() {
    let Some(t) = T::new() else { return };
    t.web();
    let e = service_update::update(
        &t.ctx(),
        req(
            "media",
            "web",
            ServiceChanges {
                environment: Some(BTreeMap::new()),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    let j = update(
        &t,
        ServiceChanges {
            restart: Some(Restart::Always),
            environment: Some(BTreeMap::new()),
            labels: Some(BTreeMap::new()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(statuses(&j), ids(&[("compose", Done), ("verify", Done)]));
    let text = t.compose_text("media");
    assert!(text.contains("    restart: always\n"), "{text}");
    assert!(!text.contains("environment"), "{text}");
    assert!(!text.contains("labels"), "{text}");
}
