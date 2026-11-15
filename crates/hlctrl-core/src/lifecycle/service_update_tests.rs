//! `service_update` over a [`Lab`] node: every key lands on its own line and
//! the file's comments stay, what is refused before anything runs, the no-op
//! that writes nothing, a run that stops at `up` and its re-run, and how the
//! candidate render judges the call for each caller.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use hlctrl_priv::proto::docker_ops::{ComposeVerb, ItemStatus, RenderItem};
use hlctrl_priv::proto::ops::HolderTool;

use super::ctx::LifecycleCtx;
use super::lab::{AskingJudge, Filesystem, Lab, LabCompose};
use super::scaffold::{CommandSpec, HealthcheckTest, Restart, ScaffoldService};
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

fn web_def(t: &T) -> serde_yaml_ng::Value {
    let text = t.compose_text("media");
    let y: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text).unwrap();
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
    assert!(t.judge.asked().is_empty(), "an update asks once per run");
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
    assert_eq!(asked.len(), 1, "one approval, for the run");
    assert_eq!(asked[0].op, "service.update");
    assert_eq!(asked[0].service.as_deref(), Some("web"));
    assert!(asked[0].steps.iter().any(|s| s.starts_with("compose up")));
}

/// The file already says exactly this: nothing is written, nothing is
/// snapshotted, nothing is started, and the run is complete.
#[tokio::test]
async fn a_no_op_skips_every_step() {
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
                restart: Some(Restart::UnlessStopped),
                ..Default::default()
            },
        )),
    )
    .await
    .unwrap();
    assert_eq!(
        statuses(&j),
        ids(&[("compose", Skipped), ("up", Skipped), ("verify", Skipped)]),
        "{}",
        j.render()
    );
    assert_eq!(j.outcome, Outcome::Complete);
    assert_eq!(t.compose_text("media"), before);
    assert!(t.lab.st().compose.is_empty(), "nothing was applied");
    assert!(
        !t.lab.st().datasets["tank/apps/media"]
            .snapshots
            .iter()
            .any(|(n, _)| n.starts_with("pre-")),
        "nothing was snapshotted"
    );
    assert!(j.post_state.is_null(), "nothing to read back");
    // Every key asked for at once, all already there, is still a no-op.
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
