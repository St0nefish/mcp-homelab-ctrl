//! `hlctrl k3s ...`: the CLI twins of the `homelab_k3s_*` tools, over the
//! same [`hlctrl_core::kube::write`]. The CLI is the admin, so it is asked
//! nothing: `k3s diff` is how to look before an apply, and `k3s remove
//! --preflight` before a removal.

use clap::{Subcommand, ValueEnum};
use hlctrl_core::error::{HlError, Result};
use hlctrl_core::git::GitRepo;
use hlctrl_core::kube::Scope;
use hlctrl_core::kube::write::{
    self, Change, Cluster, ObjectRef, Recorder, ScaleAction, WorkloadKind,
};
use serde_json::{Value, json};

use crate::node_cmds::{ChangelogFlags, Env};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum KindArg {
    Deployment,
    Statefulset,
    Daemonset,
}

impl From<KindArg> for WorkloadKind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Deployment => Self::Deployment,
            KindArg::Statefulset => Self::StatefulSet,
            KindArg::Daemonset => Self::DaemonSet,
        }
    }
}

/// Why, and whether it is recorded: what every changing command takes.
#[derive(Debug, clap::Args)]
pub struct Record {
    /// Why; recorded in the changelog when given.
    #[arg(long)]
    reason: Option<String>,
    #[command(flatten)]
    log: ChangelogFlags,
}

/// What the CLI is told in place of the question the MCP tool asks.
#[derive(Debug, Clone, Copy, clap::Args)]
pub struct GoOn {
    /// Go on although a compose project of the name runs on the node.
    #[arg(long)]
    beside_compose: bool,
    /// Go on although a StatefulSet deletes claims, with their data.
    #[arg(long)]
    delete_claims: bool,
}

#[derive(Debug, clap::Args)]
pub struct WorkloadArgs {
    /// The workload: `<namespace>/<name>`, exactly.
    workload: String,
    /// Needed only when workloads of two kinds have the name.
    #[arg(long, value_enum, ignore_case = true)]
    kind: Option<KindArg>,
    /// Needed only when several nodes run k3s.
    #[arg(long)]
    node: Option<String>,
}

/// k3s applications, workloads and jobs (the `homelab_k3s_*` tools).
///
/// An application is a directory of a node's manifests directory that holds a
/// kustomization. Reading what runs is `which`, `status`, `logs` and
/// `inspect`, as for docker.
#[derive(Debug, Subcommand)]
pub enum K3sCmd {
    /// What applying an application would change. Changes nothing.
    Diff {
        app: String,
        #[arg(long)]
        node: Option<String>,
        /// Also delete what the manifests no longer hold.
        #[arg(long)]
        prune: bool,
    },
    /// Apply an application and wait for its pods.
    Apply {
        app: String,
        #[command(flatten)]
        go_on: GoOn,
        #[arg(long)]
        node: Option<String>,
        /// Also delete what an earlier apply made and the manifests no longer
        /// hold; never a PersistentVolumeClaim.
        #[arg(long)]
        prune: bool,
        /// Seconds to wait for the pods, 0 to 300 [default: 60].
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Delete an application's objects from the cluster. Its
    /// PersistentVolumeClaims and its manifests stay.
    Remove {
        app: String,
        #[arg(long)]
        node: Option<String>,
        /// Say what would be deleted, and delete nothing.
        #[arg(long)]
        preflight: bool,
        #[command(flatten)]
        record: Record,
    },
    /// Replace a workload's pods, as its update strategy does.
    Restart {
        #[command(flatten)]
        target: WorkloadArgs,
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Scale a workload to no pods, remembering how many it had.
    Stop {
        #[command(flatten)]
        target: WorkloadArgs,
        #[command(flatten)]
        go_on: GoOn,
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Bring back as many pods as before the stop.
    Start {
        #[command(flatten)]
        target: WorkloadArgs,
        #[command(flatten)]
        go_on: GoOn,
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Scale a workload to `--replicas` pods.
    Scale {
        #[command(flatten)]
        target: WorkloadArgs,
        #[command(flatten)]
        go_on: GoOn,
        /// 0 to 100.
        #[arg(long)]
        replicas: u32,
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Run a command in a running pod, as the container's own user.
    Exec {
        /// `<namespace>/<pod or workload>[/<container>]`, exactly.
        pod: String,
        #[arg(long)]
        node: Option<String>,
        /// Stop reading after this many seconds, 1 to 3600 [default: 60].
        #[arg(long)]
        timeout_secs: Option<u32>,
        /// Stop reading past this many bytes of output [default: 1048576].
        #[arg(long)]
        max_output_bytes: Option<u32>,
        #[command(flatten)]
        record: Record,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "ARGV")]
        argv: Vec<String>,
    },
    /// Run a command in a new pod made like a workload's, and leave it.
    JobStart {
        #[command(flatten)]
        target: WorkloadArgs,
        /// Go on although a compose project of the name runs on the node.
        #[arg(long)]
        beside_compose: bool,
        /// The container to run as; needed only when there are several.
        #[arg(long)]
        container: Option<String>,
        #[command(flatten)]
        record: Record,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "ARGV")]
        argv: Vec<String>,
    },
    /// The jobs `job-start` made.
    JobStatus {
        /// One job, `<namespace>/<name>`; without it, all of them.
        job: Option<String>,
        #[arg(long)]
        node: Option<String>,
    },
    /// Delete a job with its pod and log. NOT undoable.
    JobRemove {
        /// `<namespace>/<name>`, as `job-start` printed.
        job: String,
        #[arg(long)]
        node: Option<String>,
        #[command(flatten)]
        record: Record,
    },
}

/// Run `cmd`; its result, as the MCP tool gives it.
///
/// # Errors
///
/// As the operation in [`write`].
pub async fn execute(cmd: K3sCmd, env: &Env<'_>) -> Result<Value> {
    let scope = Scope::Admin;
    let c = Cluster {
        runner: env.runner.as_ref(),
        inv: env.inv,
        cfg: env.cfg,
        scope: &scope,
    };
    let git = GitRepo::new(&env.cfg.state_root);
    let guard = tokio::sync::RwLock::new(());
    let recorder = |r: Record| (r.reason, r.log.mode());
    macro_rules! record {
        ($r:expr, $op:literal, $node:expr, $subject:expr, $run:expr) => {{
            let (reason, mode) = recorder($r);
            let rec = Recorder {
                cfg: env.cfg,
                git: &git,
                guard: &guard,
                reason: reason.as_deref(),
                mode,
            };
            let subject: String = $subject;
            let change = Change {
                op: $op,
                node: $node,
                subject: &subject,
            };
            rec.run(change, $run).await?
        }};
    }
    match cmd {
        K3sCmd::Diff { app, node, prune } => {
            let app = write::app(&app)?;
            let node = c.node(node.as_deref())?;
            let plan = c.diff(&node, &app, prune).await?;
            Ok(write::plan_body(&node, &app, &plan))
        }
        K3sCmd::Apply {
            app,
            go_on,
            node,
            prune,
            wait_seconds,
            record,
        } => {
            let app = write::app(&app)?;
            let wait = write::wait(wait_seconds)?;
            let node = c.node(node.as_deref())?;
            let plan = c.diff(&node, &app, prune).await?;
            refuse_claims(go_on, &plan.claims)?;
            beside_compose(
                &c,
                &node,
                &write::compose_names(&app, &plan),
                go_on.beside_compose,
            )
            .await?;
            let (done, changelog) = record!(
                record,
                "apply",
                &node,
                format!("application {} applied", app.as_str()),
                c.apply(&node, &app, prune, plan.digest.clone())
            );
            let mut body = write::plan_body(&node, &app, &done.plan);
            body["pruned"] = json!(done.pruned);
            body["changelog"] = changelog;
            c.outcome(&node, &done.plan.workloads, wait)
                .await
                .attach(&mut body);
            Ok(body)
        }
        K3sCmd::Remove {
            app,
            node,
            preflight,
            record,
        } => {
            let app = write::app(&app)?;
            let node = c.node(node.as_deref())?;
            let found = c.remove(&node, &app, None).await?;
            if preflight {
                return Ok(write::removed_body(&node, &app, &found));
            }
            let (done, changelog) = record!(
                record,
                "remove",
                &node,
                format!("application {} removed", app.as_str()),
                c.remove(&node, &app, Some(found.digest.clone()))
            );
            let mut body = write::removed_body(&node, &app, &done);
            body["changelog"] = changelog;
            Ok(body)
        }
        K3sCmd::Restart {
            target,
            wait_seconds,
            record,
        } => {
            // It neither starts a stopped workload nor deletes a claim.
            let go_on = GoOn {
                beside_compose: false,
                delete_claims: false,
            };
            let action = ScaleAction::Restart;
            scale(&c, env, target, action, go_on, wait_seconds, record).await
        }
        K3sCmd::Stop {
            target,
            go_on,
            wait_seconds,
            record,
        } => {
            let action = ScaleAction::Stop;
            scale(&c, env, target, action, go_on, wait_seconds, record).await
        }
        K3sCmd::Start {
            target,
            go_on,
            wait_seconds,
            record,
        } => {
            let action = ScaleAction::Start;
            scale(&c, env, target, action, go_on, wait_seconds, record).await
        }
        K3sCmd::Scale {
            target,
            go_on,
            replicas,
            wait_seconds,
            record,
        } => {
            let to = ScaleAction::To(replicas);
            scale(&c, env, target, to, go_on, wait_seconds, record).await
        }
        K3sCmd::Exec {
            pod,
            node,
            timeout_secs,
            max_output_bytes,
            record,
            argv,
        } => {
            let req = hlctrl_core::node_ops::exec_request(
                &argv,
                None,
                None,
                timeout_secs,
                max_output_bytes,
            )?;
            let k = c.container(&pod, node.as_deref()).await?;
            let (out, changelog) = record!(
                record,
                "exec",
                &k.node,
                write::command_subject(&k.qualified(), &argv),
                c.exec(&k, req)
            );
            Ok(write::exec_body(&k, &out, changelog))
        }
        K3sCmd::JobStart {
            target,
            beside_compose: go_on,
            container,
            record,
            argv,
        } => {
            let args = write::job_argv(&argv)?;
            let w = resolve(&c, &target).await?;
            let called = [w.workload.name.clone()].into();
            beside_compose(&c, &w.node, &called, go_on).await?;
            let (job, changelog) = record!(
                record,
                "job",
                &w.node,
                write::command_subject(&format!("job of {}", w.label()), &argv),
                c.job_start(&w, container.as_deref(), args)
            );
            Ok(write::job_body(&w.node, &job, changelog))
        }
        K3sCmd::JobStatus { job, node } => {
            let node = c.node(node.as_deref())?;
            let jobs = match job {
                Some(j) => vec![c.job(&node, &j).await?],
                None => c.jobs(&node).await?,
            };
            Ok(json!({"node": node, "jobs": jobs}))
        }
        K3sCmd::JobRemove { job, node, record } => {
            let node = c.node(node.as_deref())?;
            let found = c.job(&node, &job).await?;
            let (gone, changelog) = record!(
                record,
                "job_remove",
                &node,
                format!("job {job} removed"),
                c.job_remove(&node, &found)
            );
            Ok(json!({"node": node, "removed": gone, "changelog": changelog}))
        }
    }
}

/// # Errors
///
/// [`HlError::InvalidInput`] when claims go and the caller did not say so.
fn refuse_claims(go_on: GoOn, claims: &[ObjectRef]) -> Result<()> {
    if go_on.delete_claims || claims.is_empty() {
        return Ok(());
    }
    Err(claims_error(claims))
}

fn claims_error(claims: &[ObjectRef]) -> HlError {
    let what: Vec<String> = claims.iter().map(ToString::to_string).collect();
    HlError::InvalidInput {
        message: format!(
            "this deletes {} with their data: pass --delete-claims to go on",
            what.join(", ")
        ),
    }
}

/// Before k3s starts what is called one of `names`: refuse when compose on
/// the node runs it, unless the caller said to go on. Docker that cannot be
/// asked is a warning on stderr.
///
/// # Errors
///
/// [`HlError::Denied`], rule `runs_in_compose`.
async fn beside_compose(
    c: &Cluster<'_>,
    node: &str,
    names: &std::collections::BTreeSet<String>,
    go_on: bool,
) -> Result<()> {
    if go_on {
        return Ok(());
    }
    match c.compose_running(node, names).await {
        Ok(p) if p.is_empty() => Ok(()),
        Ok(p) => {
            let mut e = write::runs_in_compose(node, &p);
            if let HlError::Denied { message, .. } = &mut e {
                message.push_str(" (--beside-compose goes on)");
            }
            Err(e)
        }
        Err(e) => {
            eprintln!(
                "warning: docker on {node} could not be asked whether compose runs it too: {}",
                hlctrl_core::display_escape::escape_line(&hlctrl_core::error::error_chain(&e))
            );
            Ok(())
        }
    }
}

async fn resolve(c: &Cluster<'_>, t: &WorkloadArgs) -> Result<write::Workload> {
    c.workload(&t.workload, t.kind.map(Into::into), t.node.as_deref())
        .await
}

async fn scale(
    c: &Cluster<'_>,
    env: &Env<'_>,
    target: WorkloadArgs,
    action: ScaleAction,
    go_on: GoOn,
    wait_seconds: Option<u32>,
    record: Record,
) -> Result<Value> {
    let wait = write::wait(wait_seconds)?;
    let w = resolve(c, &target).await?;
    if write::starts(action) {
        let called = [w.workload.name.clone()].into();
        beside_compose(c, &w.node, &called, go_on.beside_compose).await?;
    }
    let git = GitRepo::new(&env.cfg.state_root);
    let guard = tokio::sync::RwLock::new(());
    let mode = record.log.mode();
    let rec = Recorder {
        cfg: env.cfg,
        git: &git,
        guard: &guard,
        reason: record.reason.as_deref(),
        mode,
    };
    let subject = format!("{}: {}", w.label(), write::action_word(action));
    let change = Change {
        op: "scale",
        node: &w.node,
        subject: &subject,
    };
    let (done, changelog) = rec
        .run(change, c.scale(&w, action, go_on.delete_claims))
        .await
        .map_err(|e| match write::claims_of(&e) {
            Some(c) => claims_error(&c),
            None => e,
        })?;
    let mut body = write::scale_body(&w, action, &done, changelog);
    let objects: [ObjectRef; 1] = [w.object()];
    c.outcome(&w.node, &objects, wait).await.attach(&mut body);
    Ok(body)
}

/// Before compose starts `projects` (node, project): refuse one that k3s on
/// its node runs already, unless the caller said to go on. A k3s that cannot
/// be asked is a warning on stderr.
///
/// # Errors
///
/// [`HlError::Denied`], rule `runs_on_k3s`, for the first that is.
pub async fn refuse_beside_k3s(
    runner: &dyn hlctrl_core::ssh::SshRunner,
    inv: &hlctrl_core::inventory::Inventory,
    cfg: &hlctrl_core::config::Config,
    projects: &[(String, String)],
) -> std::result::Result<Vec<String>, HlError> {
    let scope = Scope::Admin;
    let c = Cluster {
        runner,
        inv,
        cfg,
        scope: &scope,
    };
    let mut warnings = Vec::new();
    for (node, project) in projects {
        if !inv.get(node).is_some_and(|e| e.kubernetes) {
            continue;
        }
        match c.running_as(node, project).await {
            Ok(on) if on.is_empty() => {}
            Ok(on) => return Err(write::runs_on_k3s(node, project, &on)),
            Err(e) => warnings.push(format!(
                "{node} runs k3s, which could not be asked whether it runs {project} too: {}",
                hlctrl_core::error::error_chain(&e)
            )),
        }
    }
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use clap::Parser;
    use hlctrl_core::config::Config;
    use hlctrl_core::inventory::Inventory;
    use hlctrl_core::priv_client::proto::kube_ops::{KubeList, KubeListResult, WorkloadRow};
    use hlctrl_core::priv_client::proto::kube_write::{
        KubeApplied, KubeApply, KubeDiff, KubeJob, KubeJobList, KubeJobListResult, KubeJobRemove,
        KubePlan, KubeRemove, KubeRemoved, KubeRole, KubeScale, KubeScaled,
    };
    use hlctrl_core::priv_client::proto::method::Method;
    use hlctrl_core::priv_client::proto::stream::Sha256Hex;
    use hlctrl_core::priv_client::testing::FakeHelper;

    use super::*;

    #[derive(Debug, Parser)]
    struct Harness {
        #[command(subcommand)]
        cmd: K3sCmd,
    }

    fn inventory() -> Inventory {
        Inventory::from_str(
            "nodes:\n  box4:\n    ssh_host: box4\n    ssh_user: admin\n    kubernetes: true\n  \
             box5:\n    ssh_host: box5\n    ssh_user: admin\n",
        )
        .unwrap()
    }

    fn lab() -> FakeHelper {
        let digest = || Sha256Hex::parse(&"a".repeat(64)).unwrap();
        let plan = move || KubePlan {
            digest: digest(),
            changes: vec![],
            unchanged: 2,
            items: vec![],
            unmanaged: vec![],
            orphans: vec![],
            claims: vec![],
            namespaces: vec!["media".into()],
            workloads: vec![],
        };
        let job = || KubeJob {
            namespace: "media".into(),
            name: "web-job-1".into(),
            workload: "Deployment web".into(),
            state: "succeeded".into(),
            started_at: String::new(),
            finished_at: String::new(),
        };
        let h = FakeHelper::new();
        h.on::<KubeList, _>(|p| {
            assert_eq!(p.role, KubeRole::Admin);
            Ok(KubeListResult {
                workloads: vec![WorkloadRow {
                    namespace: "media".into(),
                    kind: "Deployment".into(),
                    name: "web".into(),
                    uid: "u-1".into(),
                    desired: 1,
                    ready: 1,
                    settled: true,
                    privileged: false,
                    host_paths: vec![],
                }],
                pods: vec![],
                truncated: false,
            })
        });
        h.on::<KubeDiff, _>(move |_| Ok(plan()));
        h.on::<KubeApply, _>(move |p| {
            assert_eq!(p.expected_digest, Some(digest()));
            Ok(KubeApplied {
                plan: plan(),
                pruned: vec![],
            })
        });
        h.on::<KubeRemove, _>(move |p| {
            assert_eq!(p.dry_run, p.expected_digest.is_none());
            Ok(KubeRemoved {
                digest: digest(),
                namespaces: vec!["media".into()],
                objects: vec![],
                claims: vec![],
                kept: vec![],
                unmanaged: vec![],
            })
        });
        h.on::<KubeScale, _>(|_| {
            Ok(KubeScaled {
                changed: true,
                replicas: Some(3),
            })
        });
        h.on::<KubeJobList, _>(move |_| Ok(KubeJobListResult { jobs: vec![job()] }));
        h.on::<KubeJobRemove, _>(move |_| Ok(job()));
        h
    }

    async fn run(h: &FakeHelper, args: &[&str]) -> Result<Value> {
        let argv = std::iter::once("k3s").chain(args.iter().copied());
        let cmd = Harness::try_parse_from(argv).expect("arguments").cmd;
        let (inv, cfg) = (inventory(), Config::with_state_root("/nonexistent"));
        let env = Env {
            inv: &inv,
            cfg: &cfg,
            runner: Arc::new(h.clone()),
            op_resolver: None,
            infra_issues: None,
            infra_missing: Vec::new(),
        };
        execute(cmd, &env).await
    }

    #[tokio::test]
    async fn an_apply_is_of_the_plan_that_was_made() {
        let h = lab();
        let out = run(&h, &["diff", "web"]).await.unwrap();
        assert_eq!(out["node"], "box4");
        assert!(h.calls_of(Method::KubeApply).is_empty());
        let out = run(&h, &["apply", "web"]).await.unwrap();
        assert_eq!(out["unchanged"], 2);
        assert_eq!(out["changelog"]["logged"], false);
        assert_eq!(h.calls_of(Method::KubeApply).len(), 1);
    }

    #[tokio::test]
    async fn a_preflight_deletes_nothing() {
        let h = lab();
        run(&h, &["remove", "web", "--preflight"]).await.unwrap();
        assert_eq!(h.calls_of(Method::KubeRemove).len(), 1);
        run(&h, &["remove", "web"]).await.unwrap();
        let calls = h.calls_of(Method::KubeRemove);
        assert_eq!(calls.len(), 3);
        assert!(calls[2].params.get("dry_run").is_none());
    }

    #[tokio::test]
    async fn lifecycle_and_jobs() {
        let h = lab();
        let out = run(&h, &["scale", "media/web", "--replicas", "3"])
            .await
            .unwrap();
        assert_eq!(out["action"], "scale to 3");
        assert_eq!(out["settled"], true);
        for verb in ["restart", "stop", "start"] {
            let out = run(&h, &[verb, "media/web"]).await.unwrap();
            assert_eq!(out["action"], verb);
        }
        assert!(matches!(
            run(&h, &["stop", "web"]).await,
            Err(HlError::InvalidInput { .. })
        ));
        let out = run(&h, &["job-status"]).await.unwrap();
        assert_eq!(out["jobs"][0]["state"], "succeeded");
        assert!(matches!(
            run(&h, &["job-remove", "media/other"]).await,
            Err(HlError::NotFound { .. })
        ));
        run(&h, &["job-remove", "media/web-job-1"]).await.unwrap();
        assert_eq!(h.calls_of(Method::KubeJobRemove).len(), 1);
    }

    /// What compose runs already is not started in k3s, nor a claim lost,
    /// unless the flag says so.
    #[tokio::test]
    async fn what_the_owner_is_to_say() {
        use hlctrl_core::priv_client::proto::docker_ops::DockerPs;
        use hlctrl_core::priv_client::proto::{ErrorKind, HelperError};
        let h = lab();
        h.on::<DockerPs, _>(|_| {
            Ok(vec![
                serde_json::from_value(json!({"id": "0".repeat(64), "name": "web",
                    "state": "running", "status": "Up", "image": "web:latest",
                    "project": "web", "service": "web", "working_dir": "/srv/web",
                    "config_files": ["/srv/web/compose.yaml"], "ports": []}))
                .unwrap(),
            ])
        });
        for args in [
            &["start", "media/web"][..],
            &["scale", "media/web", "--replicas", "1"],
            &["job-start", "media/web", "--", "id"],
        ] {
            let e = run(&h, args).await.unwrap_err();
            assert!(e.to_string().contains("--beside-compose"), "{e}");
        }
        assert!(h.calls_of(Method::KubeScale).is_empty());
        run(&h, &["start", "media/web", "--beside-compose"])
            .await
            .unwrap();
        h.on::<KubeScale, _>(|p| {
            if p.delete_claims {
                return Ok(KubeScaled {
                    changed: true,
                    replicas: Some(0),
                });
            }
            Err(HelperError::new(ErrorKind::Conflict, "claims go")
                .with("reason", "deletes_claims")
                .with(
                    "claims",
                    json!([{"kind": "PersistentVolumeClaim", "namespace": "media",
                            "name": "d-web-0"}]),
                ))
        });
        let e = run(&h, &["stop", "media/web"]).await.unwrap_err();
        assert!(e.to_string().contains("media/d-web-0"), "{e}");
        run(&h, &["stop", "media/web", "--delete-claims"])
            .await
            .unwrap();
    }

    /// A project k3s runs is refused, one it does not or a node without k3s
    /// is not, and a k3s that cannot be asked is a warning.
    #[tokio::test]
    async fn compose_beside_k3s() {
        let (h, inv) = (lab(), inventory());
        let cfg = Config::with_state_root("/nonexistent");
        let of = |node: &str, project: &str| vec![(node.to_string(), project.to_string())];
        let e = refuse_beside_k3s(&h, &inv, &cfg, &of("box4", "web"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("Deployment media/web"), "{e}");
        for ok in [of("box4", "other"), of("box5", "web")] {
            let w = refuse_beside_k3s(&h, &inv, &cfg, &ok).await.unwrap();
            assert!(w.is_empty(), "{w:?}");
        }
        h.on::<KubeList, _>(|_| {
            Err(hlctrl_core::priv_client::proto::HelperError::new(
                hlctrl_core::priv_client::proto::ErrorKind::Unavailable,
                "k3s is down",
            ))
        });
        let w = refuse_beside_k3s(&h, &inv, &cfg, &of("box4", "web"))
            .await
            .unwrap();
        assert!(w[0].contains("k3s is down"), "{w:?}");
    }
}
