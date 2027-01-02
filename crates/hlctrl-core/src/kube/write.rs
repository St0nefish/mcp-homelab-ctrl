//! The k3s operations that change something: an application applied or
//! removed, a workload restarted or scaled, a command run in a pod or in a
//! job. Shared by the MCP tools and the CLI.
//!
//! A change names its object in full: `<namespace>/<name>`, plus the kind
//! when two kinds share the name. Where a read takes the nearest match, a
//! change takes one object or none, and it carries the object's id, so one
//! that was replaced between the look and the act is not acted on.

use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};

use hlctrl_priv::proto::docker_ops::{ExecArg, ImageInspect, ImageInspectParams, ImageRef};
pub use hlctrl_priv::proto::kube_ops::WorkloadKind;
use hlctrl_priv::proto::kube_ops::{Namespace, WorkloadName};
pub use hlctrl_priv::proto::kube_write::{
    KubeApp, KubeApplied, KubeImagesResult, KubeJob, KubePlan, KubeRemoved, KubeScaled, ObjectRef,
    ScaleAction,
};
use hlctrl_priv::proto::kube_write::{
    KubeApply, KubeApplyParams, KubeCopyFile, KubeCopyIn, KubeCopyInParams, KubeDiff,
    KubeDiffParams, KubeExec, KubeExecParams, KubeImage, KubeImageLoad, KubeImageLoadParams,
    KubeJobList, KubeJobListParams, KubeJobRemove, KubeJobRemoveParams, KubeJobStart,
    KubeJobStartParams, KubePull, KubePullParams, KubeRemove, KubeRemoveParams, KubeScale,
    KubeScaleParams,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::stream::Sha256Hex;
use hlctrl_priv::proto::types::ProjectName;

use super::{
    Engine, KubeContainer, KubeMatch, KubeWorkload, Scope, bad_name, client_of, exact, grouped,
    invalid, names, nodes, read_target, role_on, search,
};
use crate::changelog::{ChangeRecord, EntryMode};
use crate::config::Config;
use crate::error::{HlError, Result, error_chain};
use crate::git::GitRepo;
use crate::inventory::Inventory;
use crate::node_ops::{
    CommandResult, CopyInOutcome, CopyInRequest, ExecRequest, exec_may_have_run,
};
use crate::priv_client::StreamBuffers;
use crate::ssh::SshRunner;
use crate::standards::StandardsReport;

/// What every operation here needs.
#[derive(Clone, Copy)]
pub struct Cluster<'a> {
    pub runner: &'a dyn SshRunner,
    pub inv: &'a Inventory,
    pub cfg: &'a Config,
    pub scope: &'a Scope,
}

/// A workload as [`Cluster::workload`] resolved it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workload {
    pub node: String,
    pub kind: WorkloadKind,
    pub workload: KubeWorkload,
}

impl Workload {
    /// `Deployment media/web`.
    pub fn label(&self) -> String {
        format!("{} {}", self.kind.as_str(), self.workload.qualified())
    }

    pub fn object(&self) -> ObjectRef {
        ObjectRef {
            kind: self.kind.as_str().to_string(),
            namespace: self.workload.namespace.clone(),
            name: self.workload.name.clone(),
        }
    }
}

/// How long after a change the pods are watched, unless the caller says.
pub const WAIT_DEFAULT_SECS: u32 = 60;
pub const WAIT_MAX_SECS: u32 = 300;
const POLL: Duration = Duration::from_secs(2);

/// The wait the caller asked for.
///
/// # Errors
///
/// [`HlError::InvalidInput`] past [`WAIT_MAX_SECS`].
pub fn wait(seconds: Option<u32>) -> Result<Duration> {
    let s = seconds.unwrap_or(WAIT_DEFAULT_SECS);
    if s > WAIT_MAX_SECS {
        return Err(invalid(format!(
            "wait_seconds must be at most {WAIT_MAX_SECS}"
        )));
    }
    Ok(Duration::from_secs(s.into()))
}

/// An application's name.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn app(name: &str) -> Result<KubeApp> {
    KubeApp::parse(name).map_err(bad_name)
}

/// The argv of a job.
///
/// # Errors
///
/// As [`crate::node_ops::exec_request`].
pub fn job_argv(argv: &[String]) -> Result<Vec<ExecArg>> {
    Ok(crate::node_ops::exec_request(argv, None, None, None, None)?.argv)
}

/// `<namespace>/<name>`, and a third part when `deep`.
fn qualified(name: &str, deep: bool) -> Result<()> {
    let parts = name.split('/').count();
    if name.split('/').all(|p| !p.is_empty()) && (parts == 2 || (deep && parts == 3)) {
        return Ok(());
    }
    Err(invalid(format!(
        "'{name}' must be <namespace>/<name>{}: a change never guesses the namespace",
        if deep { "[/<container>]" } else { "" }
    )))
}

impl<'a> Cluster<'a> {
    pub(super) fn client(&self, node: &str) -> Result<crate::priv_client::PrivClient> {
        client_of(self.runner, self.inv, self.cfg, node)
    }

    /// Whether `node`, or with none any node, is a k3s node in scope.
    pub fn has_node(&self, node: Option<&str>) -> bool {
        !nodes(self.inv, self.scope, node).is_empty()
    }

    /// The node an application is on: `node`, or the one k3s node in scope.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for none or several.
    pub fn node(&self, node: Option<&str>) -> Result<String> {
        let found: Vec<&str> = nodes(self.inv, self.scope, node)
            .into_iter()
            .map(|(n, _, _)| n)
            .collect();
        match found.as_slice() {
            [one] => Ok((*one).to_string()),
            [] => Err(invalid(match node {
                Some(n) => format!("node {n} is no enabled k3s node this caller may use"),
                None => "no enabled k3s node this caller may use".to_string(),
            })),
            many => Err(invalid(format!(
                "several nodes run k3s, name one: {}",
                many.join(", ")
            ))),
        }
    }

    /// The one workload `<namespace>/<name>` (of `kind`, when given).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a name without a namespace;
    /// [`HlError::Ambiguous`] for two kinds or nodes; [`HlError::NotFound`];
    /// a node's failure when nothing was found.
    pub async fn workload(
        &self,
        name: &str,
        kind: Option<WorkloadKind>,
        node: Option<&str>,
    ) -> Result<Workload> {
        qualified(name, false)?;
        if nodes(self.inv, self.scope, node).is_empty() {
            self.node(node)?;
        }
        let found = search(self.runner, self.inv, self.cfg, self.scope, node).await;
        let (ns, wanted) = name.split_once('/').unwrap_or_default();
        let mut hits: Vec<Workload> = found
            .all
            .into_iter()
            .filter(|m| m.workload.namespace == ns && m.workload.name == wanted)
            .filter_map(|m| {
                Some(Workload {
                    kind: WorkloadKind::parse(&m.workload.kind)
                        .filter(|k| kind.is_none_or(|want| want == *k))?,
                    node: m.node,
                    workload: m.workload,
                })
            })
            .collect();
        match hits.len() {
            1 => Ok(hits.remove(0)),
            0 => Err(found.first.unwrap_or_else(|| HlError::NotFound {
                data: Default::default(),
                message: format!(
                    "no Deployment, StatefulSet or DaemonSet is named '{name}'{}",
                    kind.map(|k| format!(" of kind {}", k.as_str()))
                        .unwrap_or_default()
                ),
            })),
            _ => Err(HlError::Ambiguous {
                message: format!("'{name}' is several workloads: pass kind, or node"),
                candidates: hits
                    .iter()
                    .map(|w| json!({"node": w.node, "workload": name, "kind": w.kind.as_str()}))
                    .collect(),
            }),
        }
    }

    /// The one running container `<namespace>/<pod or workload>[/<container>]`.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a name without a namespace; as
    /// [`read_target`].
    pub async fn container(&self, name: &str, node: Option<&str>) -> Result<KubeContainer> {
        qualified(name, true)?;
        let engine = Some(Engine::Kubernetes);
        read_target(
            self.runner,
            self.inv,
            self.cfg,
            self.scope,
            name,
            node,
            engine,
        )
        .await?
        .pod
        .ok_or_else(|| HlError::NotFound {
            data: Default::default(),
            message: format!("'{name}' matches no pod"),
        })
    }

    /// What applying `app` would change (`kube.diff`).
    ///
    /// # Errors
    ///
    /// The helper's.
    pub async fn diff(&self, node: &str, app: &KubeApp, prune: bool) -> Result<KubePlan> {
        self.client(node)?
            .call::<KubeDiff>(&KubeDiffParams {
                role: role_on(self.scope, node)?,
                app: app.clone(),
                prune,
            })
            .await
    }

    /// Apply `app` as `decided` (a [`KubePlan::digest`]) describes it.
    ///
    /// # Errors
    ///
    /// The helper's: `conflict` (`changed`) when it is not that any more.
    pub async fn apply(
        &self,
        node: &str,
        app: &KubeApp,
        prune: bool,
        decided: Sha256Hex,
    ) -> Result<KubeApplied> {
        self.client(node)?
            .call::<KubeApply>(&KubeApplyParams {
                role: role_on(self.scope, node)?,
                app: app.clone(),
                prune,
                expected_digest: Some(decided),
            })
            .await
    }

    /// What removing `app` would delete, or, with `decided`, remove it.
    ///
    /// # Errors
    ///
    /// As [`apply`](Self::apply).
    pub async fn remove(
        &self,
        node: &str,
        app: &KubeApp,
        decided: Option<Sha256Hex>,
    ) -> Result<KubeRemoved> {
        self.client(node)?
            .call::<KubeRemove>(&KubeRemoveParams {
                role: role_on(self.scope, node)?,
                app: app.clone(),
                dry_run: decided.is_none(),
                expected_digest: decided,
            })
            .await
    }

    /// Restart, stop, start or scale `w`.
    ///
    /// # Errors
    ///
    /// The helper's: `conflict` when the workload changed or was replaced.
    /// `conflict` (`deletes_claims`) when claims go with the pods and not
    /// `delete_claims`; see [`claims_of`].
    pub async fn scale(
        &self,
        w: &Workload,
        action: ScaleAction,
        delete_claims: bool,
    ) -> Result<KubeScaled> {
        self.client(&w.node)?
            .call::<KubeScale>(&KubeScaleParams {
                role: role_on(self.scope, &w.node)?,
                namespace: hlctrl_priv::proto::kube_ops::Namespace::parse(&w.workload.namespace)
                    .map_err(bad_name)?,
                kind: w.kind,
                name: WorkloadName::parse(&w.workload.name).map_err(bad_name)?,
                uid: w.workload.uid.clone(),
                action,
                delete_claims,
            })
            .await
    }

    /// Run `req` in the container `k`. A user and a directory are not for a
    /// pod: the API runs a command as the container's own.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for either; the helper's.
    pub async fn exec(&self, k: &KubeContainer, req: ExecRequest) -> Result<CommandResult> {
        if req.user.is_some() || req.workdir.is_some() {
            return Err(invalid(
                "a command in a pod runs as the container's own user and in its directory",
            ));
        }
        let (namespace, pod, container) = names(k)?;
        let params = KubeExecParams {
            role: role_on(self.scope, &k.node)?,
            namespace,
            pod,
            uid: k.uid.clone(),
            container,
            argv: req.argv,
            stdin: false,
            timeout_secs: req.timeout_secs,
            max_output_bytes: req.max_output_bytes,
        };
        let mut out = StreamBuffers::default();
        let started = Instant::now();
        let r = self
            .client(&k.node)?
            .call_streaming::<KubeExec>(&params, None, &mut out)
            .await?;
        Ok(CommandResult {
            exit_code: r.exit_code,
            stdout: out.out,
            stderr: out.err,
            timed_out: r.timed_out,
            truncated: r.truncated,
            redactions: r.redactions,
            scrub_incomplete: r.scrub_incomplete,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            container_left: false,
        })
    }

    /// Write the file `req` declares, `bytes`, into a container.
    ///
    /// # Errors
    ///
    /// The helper's; [`HlError::VerifyFailed`] when the container did not
    /// give the file back.
    pub async fn copy_in(
        &self,
        k: &KubeContainer,
        req: CopyInRequest,
        bytes: &[u8],
    ) -> Result<CopyInOutcome> {
        let (namespace, pod, container) = names(k)?;
        let (sha256, size) = (req.sha256.as_str().to_string(), req.size.get());
        let params = KubeCopyInParams {
            role: role_on(self.scope, &k.node)?,
            namespace,
            pod,
            uid: k.uid.clone(),
            container,
            file: KubeCopyFile {
                path: req.path,
                size: req.size,
                sha256: req.sha256,
                mode: req.mode,
                uid: req.uid,
                gid: req.gid,
                overwrite: req.overwrite,
            },
        };
        let mut input = bytes;
        let r = self
            .client(&k.node)?
            .call_streaming::<KubeCopyIn>(&params, Some(&mut input), &mut StreamBuffers::default())
            .await?;
        crate::node_ops::copied(&k.node, &k.qualified(), &sha256, size, r)
    }

    /// The image a tag names in k3s's store on `node`.
    ///
    /// # Errors
    ///
    /// The helper's: `not_found` when it has none.
    pub async fn image(&self, node: &str, image: &ImageRef) -> Result<ImageInspect> {
        let image = image.clone();
        self.client(node)?
            .call::<KubeImage>(&ImageInspectParams { image })
            .await
    }

    /// Pull the images of `w`. Its pods keep running what they run.
    ///
    /// # Errors
    ///
    /// The helper's.
    pub async fn pull(&self, w: &Workload) -> Result<KubeImagesResult> {
        self.client(&w.node)?
            .call::<KubePull>(&KubePullParams {
                role: role_on(self.scope, &w.node)?,
                namespace: Namespace::parse(&w.workload.namespace).map_err(bad_name)?,
                kind: w.kind,
                name: WorkloadName::parse(&w.workload.name).map_err(bad_name)?,
                uid: w.workload.uid.clone(),
            })
            .await
    }

    /// Give k3s the images of `w` that docker built for `project`, where the
    /// caller is `project_role`.
    ///
    /// # Errors
    ///
    /// The helper's: `not_found` when it built none of them.
    pub async fn load_images(
        &self,
        w: &Workload,
        project: ProjectName,
        project_role: Role,
    ) -> Result<KubeImagesResult> {
        self.client(&w.node)?
            .call::<KubeImageLoad>(&KubeImageLoadParams {
                role: role_on(self.scope, &w.node)?,
                namespace: Namespace::parse(&w.workload.namespace).map_err(bad_name)?,
                kind: w.kind,
                name: WorkloadName::parse(&w.workload.name).map_err(bad_name)?,
                uid: w.workload.uid.clone(),
                project,
                project_role,
            })
            .await
    }

    /// Run `argv` in a job made from `w` and leave it.
    ///
    /// # Errors
    ///
    /// The helper's.
    pub async fn job_start(
        &self,
        w: &Workload,
        container: Option<&str>,
        argv: Vec<ExecArg>,
    ) -> Result<KubeJob> {
        use hlctrl_priv::proto::kube_ops::KubeContainerName;
        self.client(&w.node)?
            .call::<KubeJobStart>(&KubeJobStartParams {
                role: role_on(self.scope, &w.node)?,
                namespace: Namespace::parse(&w.workload.namespace).map_err(bad_name)?,
                kind: w.kind,
                name: WorkloadName::parse(&w.workload.name).map_err(bad_name)?,
                uid: w.workload.uid.clone(),
                container: container
                    .map(KubeContainerName::parse)
                    .transpose()
                    .map_err(bad_name)?,
                argv,
            })
            .await
    }

    /// The jobs of `node`.
    ///
    /// # Errors
    ///
    /// The helper's.
    pub async fn jobs(&self, node: &str) -> Result<Vec<KubeJob>> {
        let role = role_on(self.scope, node)?;
        let r = self
            .client(node)?
            .call::<KubeJobList>(&KubeJobListParams { role })
            .await?;
        Ok(r.jobs)
    }

    /// The job `<namespace>/<name>` of `node`, looked up among its jobs.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`]; [`HlError::NotFound`]; the helper's.
    pub async fn job(&self, node: &str, name: &str) -> Result<KubeJob> {
        qualified(name, false)?;
        self.jobs(node)
            .await?
            .into_iter()
            .find(|j| format!("{}/{}", j.namespace, j.name) == name)
            .ok_or_else(|| HlError::NotFound {
                data: Default::default(),
                message: format!("no job '{name}' on {node}"),
            })
    }

    /// Delete `job` (from [`job`](Self::job)) and its pod.
    ///
    /// # Errors
    ///
    /// The helper's.
    pub async fn job_remove(&self, node: &str, job: &KubeJob) -> Result<KubeJob> {
        use hlctrl_priv::proto::kube_ops::Namespace;
        self.client(node)?
            .call::<KubeJobRemove>(&KubeJobRemoveParams {
                role: role_on(self.scope, node)?,
                namespace: Namespace::parse(&job.namespace).map_err(bad_name)?,
                name: WorkloadName::parse(&job.name).map_err(bad_name)?,
            })
            .await
    }

    /// Watch `workloads` of `node` until each has its pods running as its
    /// template says, for `wait` at most; then say how each is. A failure to
    /// look is told as such: what was changed stays changed.
    pub async fn outcome(&self, node: &str, workloads: &[ObjectRef], wait: Duration) -> Outcome {
        let wanted: Vec<&ObjectRef> = workloads
            .iter()
            .filter(|o| WorkloadKind::parse(&o.kind).is_some())
            .collect();
        if wanted.is_empty() {
            return Outcome::default();
        }
        let until = Instant::now() + wait;
        loop {
            let out = self.look(node, &wanted).await;
            if out.settled || Instant::now() + POLL > until {
                return out;
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn look(&self, node: &str, wanted: &[&ObjectRef]) -> Outcome {
        use hlctrl_priv::proto::kube_ops::{KubeList, KubeParams};
        let listed = async {
            let role = role_on(self.scope, node)?;
            self.client(node)?
                .call::<KubeList>(&KubeParams { role })
                .await
        };
        let all = match listed.await {
            Ok(l) => grouped(l),
            Err(e) => {
                return Outcome {
                    settled: false,
                    error: Some(format!(
                        "the pods could not be looked at: {}",
                        error_chain(&e)
                    )),
                    workloads: Vec::new(),
                };
            }
        };
        let workloads: Vec<KubeWorkload> = wanted
            .iter()
            .filter_map(|o| {
                all.iter()
                    .find(|w| w.kind == o.kind && w.namespace == o.namespace && w.name == o.name)
                    .cloned()
            })
            .collect();
        Outcome {
            settled: workloads.len() == wanted.len() && workloads.iter().all(is_settled),
            error: None,
            workloads,
        }
    }

    /// The compose projects on `node` that run under one of `names`: what a
    /// workload of that name would run beside. A node without docker has none.
    ///
    /// # Errors
    ///
    /// Docker's, when it could not be asked.
    pub async fn compose_running(
        &self,
        node: &str,
        names: &std::collections::BTreeSet<String>,
    ) -> Result<Vec<String>> {
        use crate::discovery::{NameMatch, which_with};
        let mut out = Vec::new();
        for name in names {
            let found = which_with(
                self.runner,
                self.inv,
                self.cfg,
                name,
                Some(node),
                NameMatch::Exact,
            )
            .await;
            let found = match found {
                Ok(f) => f,
                Err(HlError::NotFound { .. } | HlError::InvalidInput { .. }) => continue,
                Err(HlError::Helper { error, .. })
                    if error.data_str("feature") == Some("docker") =>
                {
                    return Ok(Vec::new());
                }
                Err(e) => return Err(e),
            };
            if let Some(s) = found.skipped.first() {
                return Err(HlError::Unreachable {
                    node: s.node.clone(),
                    message: s.error.clone(),
                    outcome_unknown: false,
                });
            }
            if found
                .matches
                .iter()
                .any(|m| m.project == *name && m.state == "running")
            {
                out.push(name.clone());
            }
        }
        Ok(out)
    }

    /// What of k3s on `node` a compose project named `project` would run
    /// beside: the workloads with pods that are of its name, or in a
    /// namespace of its name, as `<Kind> <namespace>/<name>`.
    ///
    /// # Errors
    ///
    /// The helper's, when k3s could not be asked.
    pub async fn running_as(&self, node: &str, project: &str) -> Result<Vec<String>> {
        let mut found = search(self.runner, self.inv, self.cfg, self.scope, Some(node)).await;
        if let Some(e) = found.first.take() {
            return Err(e);
        }
        Ok(exact(&found.all, project)
            .into_iter()
            .filter(|m: &KubeMatch| m.workload.desired.is_some_and(|d| d > 0))
            .map(|m| format!("{} {}", m.workload.kind, m.workload.qualified()))
            .collect())
    }
}

/// What a plan or a removal deletes of the workloads' data: [`KubePlan::claims`]
/// of a scale that was refused for it (`conflict`, `deletes_claims`).
pub fn claims_of(e: &HlError) -> Option<Vec<ObjectRef>> {
    let HlError::Helper { error, .. } = e else {
        return None;
    };
    if error.data_str("reason") != Some("deletes_claims") {
        return None;
    }
    serde_json::from_value(error.data.get("claims")?.clone()).ok()
}

/// Whether a workload is as its template says. One scaled to zero has its pods
/// gone too, not only told to go: until then they hold what they mount.
fn is_settled(w: &KubeWorkload) -> bool {
    w.settled == Some(true) && (w.desired != Some(0) || w.pods.is_empty())
}

/// How the workloads of a change are after it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Outcome {
    /// Every one has its pods ready and of its current template, and one
    /// scaled to zero has none left.
    pub settled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub workloads: Vec<KubeWorkload>,
}

impl Outcome {
    /// Add it to a result: nothing when no workload was concerned.
    pub fn attach(self, body: &mut Value) {
        if self == Outcome::default() {
            return;
        }
        body["settled"] = json!(self.settled);
        body["workloads"] = json!(self.workloads);
        if let Some(e) = self.error {
            body["workloads_error"] = json!(e);
        }
    }
}

// ---------------------------------------------------------------------------
// the changelog
// ---------------------------------------------------------------------------

/// What a change is called in the changelog (area `k3s`).
#[derive(Debug, Clone, Copy)]
pub struct Change<'a> {
    pub op: &'static str,
    pub node: &'a str,
    pub subject: &'a str,
}

/// Where and how a change is recorded.
#[derive(Clone, Copy)]
pub struct Recorder<'a> {
    pub cfg: &'a Config,
    pub git: &'a GitRepo,
    pub guard: &'a tokio::sync::RwLock<()>,
    pub reason: Option<&'a str>,
    pub mode: EntryMode,
}

impl Recorder<'_> {
    /// Run a change and record it: the result with the entry. One that
    /// failed after it may have begun is recorded with its outcome unknown.
    ///
    /// # Errors
    ///
    /// The change's own.
    pub async fn run<T>(
        &self,
        change: Change<'_>,
        run: impl std::future::Future<Output = Result<T>>,
    ) -> Result<(T, Value)> {
        let record = |subject: String| async move {
            let entry = ChangeRecord {
                area: "k3s",
                op: change.op,
                node: change.node,
                subject: &subject,
            };
            crate::changelog::log_change(
                self.cfg,
                self.git,
                self.guard,
                entry,
                self.reason,
                self.mode,
            )
            .await
        };
        match run.await {
            Ok(v) => Ok((v, record(change.subject.to_string()).await)),
            Err(e) => {
                if exec_may_have_run(&e) {
                    record(format!(
                        "{} (outcome unknown: the call failed)",
                        change.subject
                    ))
                    .await;
                }
                Err(e)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the results, as both edges give them
// ---------------------------------------------------------------------------

/// A plan as `homelab_k3s_diff` returns it.
pub fn plan_body(
    node: &str,
    app: &KubeApp,
    plan: &KubePlan,
    standards: Option<&StandardsReport>,
) -> Value {
    let mut v = json!(plan);
    // What the check read is not for the caller; what it found is.
    if let Some(m) = v.as_object_mut() {
        m.remove("standards");
    }
    if let Some(r) = standards {
        v["standards"] = r.to_value();
    }
    v["node"] = json!(node);
    v["app"] = json!(app);
    v
}

/// A removal as `homelab_k3s_remove` returns it.
pub fn removed_body(node: &str, app: &KubeApp, removed: &KubeRemoved) -> Value {
    let mut v = json!(removed);
    v["node"] = json!(node);
    v["app"] = json!(app);
    v
}

/// What an exec in a pod printed, in the shape of a container's.
pub fn exec_body(k: &KubeContainer, out: &CommandResult, changelog: Value) -> Value {
    let mut v = json!({
        "node": k.node,
        "service": k.qualified(),
        "exit_code": out.exit_code,
        "stdout": String::from_utf8_lossy(&out.stdout),
        "stderr": String::from_utf8_lossy(&out.stderr),
        "timed_out": out.timed_out,
        "truncated": out.truncated,
        "redactions": out.redactions,
        "duration_ms": out.duration_ms,
        "changelog": changelog,
    });
    if out.scrub_incomplete {
        v["scrub_incomplete"] = json!(true);
    }
    if out.timed_out || out.truncated {
        v["note"] =
            json!("the helper stopped reading; the command may still be running in the container");
    }
    v
}

/// The subject of a command's entry: where, and the program alone.
pub fn command_subject(site: &str, argv: &[String]) -> String {
    format!("{site}: {}", crate::node_ops::exec_changelog_program(argv))
}

/// The calls a started job is followed with.
pub fn job_body(node: &str, job: &KubeJob, changelog: Value) -> Value {
    let name = format!("{}/{}", job.namespace, job.name);
    json!({
        "node": node,
        "job": job,
        "name": name,
        "changelog": changelog,
        "next": [
            {"tool": "homelab_k3s_job_status", "args": {"node": node, "job": name}},
            {"tool": "homelab_logs", "args": {"node": node, "service": name}},
            {"tool": "homelab_k3s_job_remove", "args": {"node": node, "job": name}},
        ],
    })
}

/// A pull as both edges give it.
pub fn pull_body(w: &Workload, done: &KubeImagesResult, changelog: Value) -> Value {
    let mut v = json!({"node": w.node, "workload": w.workload.qualified(), "changelog": changelog});
    add_images(&mut v, w, done);
    v
}

/// Add to `v` what k3s now holds for `w`, and the restart that runs it.
pub fn add_images(v: &mut Value, w: &Workload, done: &KubeImagesResult) {
    v["images"] = json!(done.images);
    if !done.left.is_empty() {
        v["left"] = json!(done.left);
    }
    if done.images.iter().any(|i| i.changed) {
        v["next"] = json!([{
            "tool": "homelab_k3s_scale",
            "args": {"node": w.node, "workload": w.workload.qualified(),
                     "kind": w.kind.as_str(), "action": "restart"},
            "why": "the pods run the old image until they are made anew",
        }]);
    }
}

/// The subject of a pull's or a build's entry.
pub fn images_subject(w: &Workload, done: &KubeImagesResult) -> String {
    let names: Vec<&str> = done.images.iter().map(|i| i.image.as_str()).collect();
    format!("{}: {}", w.label(), names.join(", "))
}

/// What a scale did, as both edges give it.
pub fn scale_body(w: &Workload, action: ScaleAction, done: &KubeScaled, changelog: Value) -> Value {
    json!({
        "node": w.node,
        "workload": w.workload.qualified(),
        "kind": w.kind.as_str(),
        "action": action_word(action),
        "changed": done.changed,
        "replicas": done.replicas,
        "changelog": changelog,
    })
}

pub fn action_word(action: ScaleAction) -> String {
    match action {
        ScaleAction::Restart => "restart".to_string(),
        ScaleAction::Stop => "stop".to_string(),
        ScaleAction::Start => "start".to_string(),
        ScaleAction::To(n) => format!("scale to {n}"),
    }
}

/// The names a compose project would have that is what `app` is, with the
/// workloads an apply starts: none when it starts none.
pub fn compose_names(app: &KubeApp, plan: &KubePlan) -> std::collections::BTreeSet<String> {
    let mut out: std::collections::BTreeSet<String> =
        plan.workloads.iter().map(|o| o.name.clone()).collect();
    if !out.is_empty() {
        out.insert(app.as_str().to_string());
    }
    out
}

/// Whether the action starts pods where there may be none.
pub fn starts(action: ScaleAction) -> bool {
    matches!(action, ScaleAction::Start | ScaleAction::To(1..))
}

/// The refusal to start in k3s what compose runs already.
pub fn runs_in_compose(node: &str, projects: &[String]) -> HlError {
    let what = projects.join(", ");
    let mut e = HlError::denied_by(
        "runs_in_compose",
        format!("compose on {node} already runs {what}: k3s would run it twice"),
    );
    if let HlError::Denied { data, .. } = &mut e {
        data.insert("target".into(), json!(what));
        data.insert("node".into(), json!(node));
    }
    e
}

/// The refusal of a compose start of what k3s runs already.
pub fn runs_on_k3s(node: &str, project: &str, workloads: &[String]) -> HlError {
    let which = if workloads.is_empty() {
        String::new()
    } else {
        format!(" ({})", workloads.join(", "))
    };
    let mut e = HlError::denied_by(
        "runs_on_k3s",
        format!(
            "k3s on {node} already runs {project}{which}: starting the compose project too \
             would run it twice"
        ),
    );
    if let HlError::Denied { data, .. } = &mut e {
        data.insert("target".into(), json!(project));
        data.insert("node".into(), json!(node));
    }
    e
}
