//! `kube.scale`, `kube.exec`, `kube.copy_in` and the `kube.job_*` ops: one workload or pod.
//!
//! Each names the object by namespace, kind and name together with the `uid`
//! the caller resolved, so an object that was replaced meanwhile is a
//! `conflict` (`changed`), not acted on. A scale writes the whole object back
//! at the version it read, which the API refuses when anything changed it.

use std::sync::Arc;

use serde_json::{Value, json};

use super::{KubeEnv, apply, bound, in_scope, pod_specs, require_namespace, scrub_for};
use crate::compose::hostfs::RealHostFs;
use crate::docker::args::tar_parts;
use crate::docker::argv_err;
use crate::docker::tar;
use crate::exec::{CaptureLimits, Cmd, RunOptions};
use crate::kube::{Api, ApiPath, JOB_LABEL, judge, kinds, parse};
use crate::lock::now_rfc3339;
use crate::ops::denied;
use crate::ops::docker::{CopyTarget, Existing, copy_name, copy_stream, existing_at};
use crate::proto::docker_ops::{CopyInResult, EXEC_ARGV_MAX, ExecArg, ExecResult};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::frame::limits;
use crate::proto::kube_ops::{KubeContainerName, Namespace, PodName, WorkloadKind};
use crate::proto::kube_write::{
    KUBE_JOBS_MAX, KUBE_REPLICAS_MAX, KubeCopyIn, KubeCopyInParams, KubeExec, KubeExecParams,
    KubeJob, KubeJobList, KubeJobListResult, KubeJobRemove, KubeJobRemoveParams, KubeJobStart,
    KubeJobStartParams, KubeRole, KubeScale, KubeScaleParams, KubeScaled, ObjectRef, ScaleAction,
};
use crate::proto::stream::Sha256Hex;
use crate::server::{CallContext, Dispatcher};

pub(super) fn register(d: &mut Dispatcher, env: &Arc<KubeEnv>) {
    let e = env.clone();
    d.register::<KubeScale, _>(move |_ctx, p| {
        require_namespace(&p.role, &p.namespace)?;
        scale(&e.open(&e.deploy)?, &p)
    });
    let e = env.clone();
    d.register::<KubeExec, _>(move |ctx, p| {
        require_namespace(&p.role, &p.namespace)?;
        exec(&e, ctx, &p)
    });
    let e = env.clone();
    d.register::<KubeCopyIn, _>(move |ctx, p| copy_in(&e, ctx, &p));
    let e = env.clone();
    d.register::<KubeJobStart, _>(move |_ctx, p| {
        require_namespace(&p.role, &p.namespace)?;
        job_start(&e, &p)
    });
    let e = env.clone();
    d.register::<KubeJobList, _>(move |_ctx, p| {
        let got = e.open(&e.read)?.get(&ApiPath::Jobs)?;
        Ok(KubeJobListResult {
            jobs: parse::items(&got)
                .0
                .iter()
                .map(parse::job)
                .filter(|j| in_scope(&p.role, &j.namespace))
                .collect(),
        })
    });
    let e = env.clone();
    d.register::<KubeJobRemove, _>(move |_ctx, p| {
        require_namespace(&p.role, &p.namespace)?;
        job_remove(&e.open(&e.deploy)?, &p)
    });
}

/// Remembers how many pods a stopped workload had.
const REPLICAS: &str = "hlctrl.io/replicas";
/// What `kubectl rollout restart` writes: a changed template is rolled out.
const RESTARTED: &str = "kubectl.kubernetes.io/restartedAt";
/// The workload a job was made from.
const WORKLOAD: &str = "hlctrl.io/workload";

fn text<'v>(v: &'v Value, pointer: &str) -> &'v str {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The object `o` with the id `uid`, and its API path.
pub(super) fn fetch(
    api: &Api<'_>,
    o: &ObjectRef,
    uid: &str,
) -> Result<(String, Value), HelperError> {
    let path = kinds::api_path(o)
        .ok_or_else(|| HelperError::internal(format!("{o} is of no managed kind")))?;
    let v = api.get(&ApiPath::Object(&path))?;
    same(&v, uid, &o.to_string())?;
    Ok((path, v))
}

fn same(v: &Value, uid: &str, what: &str) -> Result<(), HelperError> {
    if text(v, "/metadata/uid") == uid {
        return Ok(());
    }
    Err(HelperError::new(
        ErrorKind::Conflict,
        format!("{what} is not the one that was resolved: it was replaced meanwhile"),
    )
    .with("reason", "changed"))
}

/// Set the annotation `key` in the metadata at `metadata`.
fn annotate(v: &mut Value, metadata: &str, key: &str, value: Option<String>) {
    let Some(m) = v.pointer_mut(metadata).and_then(Value::as_object_mut) else {
        return;
    };
    let a = m.entry("annotations").or_insert_with(|| json!({}));
    if !a.is_object() {
        *a = json!({});
    }
    if let Some(a) = a.as_object_mut() {
        match value {
            Some(v) => a.insert(key.to_string(), json!(v)),
            None => a.remove(key),
        };
    }
}

fn scale(api: &Api<'_>, p: &KubeScaleParams) -> Result<KubeScaled, HelperError> {
    let o = ObjectRef {
        kind: p.kind.as_str().to_string(),
        namespace: p.namespace.to_string(),
        name: p.name.to_string(),
    };
    let (path, v) = fetch(api, &o, &p.uid)?;
    let now = replicas_of(p.kind, &v);
    let Some((next, replicas)) = scaled(p.kind, &v, p.action, &now_rfc3339())? else {
        return Ok(KubeScaled {
            changed: false,
            replicas: replicas_of(p.kind, &v),
        });
    };
    // A pod that is made anew mounts what its links lead to by now.
    if replicas != Some(0) {
        apply::require_links(&o, &judge::judge(&v, &RealHostFs))?;
    }
    let claims = judge::claims_lost(&v, replicas.or(now).map(u64::from));
    apply::require_claims(&p.role, &claims)?;
    if !claims.is_empty() && !p.delete_claims {
        return Err(HelperError::new(
            ErrorKind::Conflict,
            format!("{o} deletes the claims of the pods it loses, with their data"),
        )
        .with("reason", "deletes_claims")
        .with("claims", serde_json::to_value(&claims).unwrap_or_default()));
    }
    api.replace(&path, &next)?;
    Ok(KubeScaled {
        changed: true,
        replicas,
    })
}

fn replicas_of(kind: WorkloadKind, v: &Value) -> Option<u32> {
    (kind != WorkloadKind::DaemonSet).then(|| {
        v.pointer("/spec/replicas")
            .and_then(Value::as_u64)
            .map_or(1, |n| u32::try_from(n).unwrap_or(u32::MAX))
    })
}

/// `v` after `action`, with its replicas; `None` when it is so already.
fn scaled(
    kind: WorkloadKind,
    v: &Value,
    action: ScaleAction,
    now: &str,
) -> Result<Option<(Value, Option<u32>)>, HelperError> {
    let mut next = v.clone();
    let current = replicas_of(kind, v);
    if action == ScaleAction::Restart {
        if current == Some(0) {
            return Err(HelperError::new(
                ErrorKind::Conflict,
                "the workload is stopped: start it instead",
            )
            .with("reason", "stopped"));
        }
        // A template without metadata gets one.
        if let Some(t) = next
            .pointer_mut("/spec/template")
            .and_then(Value::as_object_mut)
        {
            t.entry("metadata").or_insert_with(|| json!({}));
        }
        annotate(
            &mut next,
            "/spec/template/metadata",
            RESTARTED,
            Some(now.to_string()),
        );
        return Ok(Some((next, current)));
    }
    let Some(current) = current else {
        return Err(HelperError::schema(
            "action",
            "a DaemonSet runs one pod on each node: it can only be restarted",
        ));
    };
    let want = match action {
        ScaleAction::Restart => current,
        ScaleAction::Stop => 0,
        ScaleAction::Start if current > 0 => current,
        ScaleAction::Start => v
            .pointer("/metadata/annotations")
            .and_then(|a| a.get(REPLICAS))
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .filter(|n| (1..=KUBE_REPLICAS_MAX).contains(n))
            .unwrap_or(1),
        ScaleAction::To(n) if n <= KUBE_REPLICAS_MAX => n,
        ScaleAction::To(_) => {
            return Err(HelperError::schema(
                "action",
                format!("at most {KUBE_REPLICAS_MAX} pods"),
            ));
        }
    };
    if want == current {
        return Ok(None);
    }
    next["spec"]["replicas"] = json!(want);
    annotate(
        &mut next,
        "/metadata",
        REPLICAS,
        (want == 0).then(|| current.to_string()),
    );
    Ok(Some((next, Some(want))))
}

/// # Errors
///
/// `denied` (`exec_into_privileged`) for a tenant without `exec_privileged`
/// and a pod whose commands reach past its namespace.
fn require_contained(
    env: &KubeEnv,
    role: &KubeRole,
    namespace: &str,
    spec: &Value,
    what: &str,
) -> Result<(), HelperError> {
    let KubeRole::Tenant(t) = role else {
        return Ok(());
    };
    let roots = crate::ops::compose::host_roots(&env.rt);
    if t.exec_privileged {
        return Ok(());
    }
    let api = env.open(&env.read)?;
    let bound = bound(&api);
    let specs = pod_specs(&api)?;
    let mounted = judge::Mounted::of(specs.iter().map(|(_, s)| s), &RealHostFs);
    if !judge::reaches_out(spec, namespace, &bound, &RealHostFs, &roots, Some(&mounted)) {
        return Ok(());
    }
    Err(denied(
        "exec_into_privileged",
        what,
        format!(
            "{what} reaches the host or has an identity in the cluster, and the grant has no \
             exec_privileged"
        ),
    ))
}

fn require_argv(argv: &[ExecArg]) -> Result<(), HelperError> {
    if argv.is_empty() || argv.len() > EXEC_ARGV_MAX {
        return Err(HelperError::schema(
            "argv",
            format!("argv must have 1 to {EXEC_ARGV_MAX} elements"),
        ));
    }
    Ok(())
}

/// The pod `at` (namespace, name, uid), which has `container` and may be
/// reached into by `role`.
fn site(
    env: &KubeEnv,
    api: &Api<'_>,
    role: &KubeRole,
    at: (&Namespace, &PodName, &str),
    container: &KubeContainerName,
) -> Result<Value, HelperError> {
    let (namespace, pod, uid) = at;
    let v = api.get(&ApiPath::Pod(namespace, pod))?;
    let what = format!("pod {namespace}/{pod}");
    same(&v, uid, &what)?;
    let row = parse::pod(&v)?;
    if !row.containers.iter().any(|c| c.name == container.as_str()) {
        return Err(HelperError::new(
            ErrorKind::NotFound,
            format!("{what} has no container {container}"),
        )
        .with("target", container.as_str()));
    }
    require_contained(env, role, namespace.as_str(), &v["spec"], &what)?;
    Ok(v)
}

/// `tar` in the container `p` names, on one file's directory.
struct Tar<'a> {
    api: &'a Api<'a>,
    p: &'a KubeCopyInParams,
}

impl Tar<'_> {
    fn cmd(&self, stdin: bool, flags: &'static str) -> Result<Cmd<'_>, HelperError> {
        let (dir, _) = tar_parts(&self.p.file.path);
        let mut c = self.api.kubectl()?.lit("exec");
        if stdin {
            c = c.lit("-i");
        }
        c.opt("-n", &self.p.namespace)
            .and_then(|c| c.opt("-c", &self.p.container))
            .and_then(|c| c.arg(&self.p.pod))
            .and_then(|c| {
                c.end_of_options()
                    .lits(&["tar", flags, "-", "-C"])
                    .arg(&dir)
            })
            .map_err(argv_err)
    }

    /// The file as a one-entry archive on stdout. A link is its own entry,
    /// not what it leads to.
    fn read(&self) -> Result<Cmd<'_>, HelperError> {
        let (_, name) = tar_parts(&self.p.file.path);
        self.cmd(false, "-cf")?
            .lit("--")
            .arg(&name)
            .map_err(argv_err)
    }

    /// What is at the path now.
    fn probe(&self) -> Result<Existing, HelperError> {
        let limits = CaptureLimits {
            stdout_max: limits::STREAM_CHUNK + tar::BLOCK,
            ..CaptureLimits::default()
        };
        let out = self.read()?.capture_head(&limits, tar::BLOCK)?;
        let head = out.stdout_bytes();
        if head.iter().any(|b| *b != 0) {
            return existing_at(head, "tar in the container");
        }
        // An archive of nothing: what tar said of it says why.
        let out = self.read()?.capture(&CaptureLimits::default())?;
        let said = &out.stderr().text;
        let (_, name) = tar_parts(&self.p.file.path);
        let absent = said.lines().any(|l| {
            l.strip_prefix("tar: ")
                .and_then(|l| l.strip_prefix(name.as_str()))
                .is_some_and(|l| l.starts_with(':') && l.ends_with("No such file or directory"))
        });
        if absent {
            return Ok(Existing::Absent);
        }
        let (dir, _) = tar_parts(&self.p.file.path);
        let dir = dir.as_str();
        if dir != "/"
            && said
                .lines()
                .any(|l| l.contains(dir) && l.ends_with("No such file or directory"))
        {
            return Err(HelperError::new(
                ErrorKind::NotFound,
                format!("{} has no directory {dir}", self.p.container),
            )
            .with("target", dir));
        }
        if said.contains("executable file not found") || said.contains("\"tar\": stat tar") {
            return Err(HelperError::new(
                ErrorKind::Conflict,
                format!(
                    "the image of {} has no tar, which writes the file",
                    self.p.container
                ),
            )
            .with("reason", "no_tar")
            .with("target", self.p.container.as_str()));
        }
        out.success()?;
        Err(
            HelperError::internal("tar read nothing in the container and did not say why")
                .with("reason", "probe_failed"),
        )
    }

    /// The digest and size of the file as the container holds it now.
    fn read_back(&self, size: usize) -> Option<(Sha256Hex, u64)> {
        let limits = CaptureLimits {
            stdout_max: tar::archive_len(size) + TAR_RECORD,
            ..CaptureLimits::default()
        };
        let out = self.read().ok()?.capture(&limits).ok()?.success().ok()?;
        let entry = tar::read_one(out.stdout_bytes()).ok()?;
        Some((Sha256Hex::of(&entry.data), entry.size))
    }
}

/// What GNU tar pads an archive to.
const TAR_RECORD: usize = 20 * tar::BLOCK;

/// The stream is taken before anything else: a refusal that answered first
/// would leave the connection in the middle of it.
fn copy_in(
    env: &KubeEnv,
    ctx: &mut CallContext<'_>,
    p: &KubeCopyInParams,
) -> Result<CopyInResult, HelperError> {
    let f = &p.file;
    let data = copy_stream(ctx, f.size.get(), &f.sha256)?;
    require_namespace(&p.role, &p.namespace)?;
    let base = copy_name(&f.path)?;
    let api = env.open(&env.deploy)?;
    site(
        env,
        &api,
        &p.role,
        (&p.namespace, &p.pod, &p.uid),
        &p.container,
    )?;
    let t = Tar { api: &api, p };
    let found = t.probe()?;
    let target = CopyTarget {
        path: &f.path,
        mode: f.mode,
        uid: f.uid,
        gid: f.gid,
    };
    let place = format!("{}/{}/{}", p.namespace, p.pod, p.container);
    let replaced = target.replaces(found, f.overwrite, &place)?;
    let archive = target.archive(base, &data, found)?;
    // A new file nobody named an owner for is the container's own user's.
    let owned = replaced || f.uid.is_some() || f.gid.is_some();
    t.cmd(true, if owned { "-xpf" } else { "-xopf" })?
        .capture_stdin(&CaptureLimits::default(), &archive)?
        .success()?;
    // As `docker.copy_in`: without a read-back the result repeats what was
    // declared, unverified.
    let (sha256, size, verified) = match t.read_back(data.len()) {
        Some((digest, size)) => {
            let same = digest == f.sha256 && size == f.size.get();
            (digest, size, same)
        }
        None => (f.sha256.clone(), f.size.get(), false),
    };
    Ok(CopyInResult {
        path: f.path.clone(),
        size,
        sha256,
        verified,
        replaced,
    })
}

fn exec(
    env: &KubeEnv,
    ctx: &mut CallContext<'_>,
    p: &KubeExecParams,
) -> Result<ExecResult, HelperError> {
    require_argv(&p.argv)?;
    let api = env.open(&env.deploy)?;
    let v = site(
        env,
        &api,
        &p.role,
        (&p.namespace, &p.pod, &p.uid),
        &p.container,
    )?;
    let scrub = scrub_for(&env.rt, &p.role, &v)?;
    let mut c = api.kubectl()?.lit("exec");
    if p.stdin {
        c = c.lit("-i");
    }
    let c = c
        .opt("-n", &p.namespace)
        .and_then(|c| c.opt("-c", &p.container))
        .and_then(|c| c.arg(&p.pod))
        .and_then(|c| c.end_of_options().args(p.argv.iter()))
        .map_err(argv_err)?;
    let opts = RunOptions {
        timeout: Some(p.timeout()),
        output_max: Some(p.output_max()),
        scrub: (!scrub.set.is_empty()).then(|| scrub.set.clone()),
        ..RunOptions::default()
    };
    let run = if p.stdin {
        c.interactive(ctx, &opts, limits::STREAM_IN_EXEC)
    } else {
        c.stream(ctx, &opts)
    };
    let mut r = crate::ops::docker::exec_result(run, scrub.set.redactions())?;
    r.scrub_incomplete = scrub.incomplete;
    Ok(r)
}

fn job_start(env: &KubeEnv, p: &KubeJobStartParams) -> Result<KubeJob, HelperError> {
    require_argv(&p.argv)?;
    let api = env.open(&env.deploy)?;
    let o = ObjectRef {
        kind: p.kind.as_str().to_string(),
        namespace: p.namespace.to_string(),
        name: p.name.to_string(),
    };
    let (_, v) = fetch(&api, &o, &p.uid)?;
    let held = env.open(&env.read)?.get(&ApiPath::Jobs).map(|v| {
        parse::items(&v)
            .0
            .iter()
            .filter(|j| text(j, "/metadata/namespace") == p.namespace.as_str())
            .count()
    })?;
    if held >= KUBE_JOBS_MAX {
        return Err(HelperError::limit_exceeded(
            "jobs of the namespace",
            KUBE_JOBS_MAX as u64,
            held as u64 + 1,
        ));
    }
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| HelperError::internal(format!("getrandom: {e}")))?;
    let id: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let container = p.container.as_ref().map(|c| c.as_str());
    let argv: Vec<&str> = p.argv.iter().map(ExecArg::as_str).collect();
    apply::require_links(&o, &judge::judge(&v, &RealHostFs))?;
    let body = job(&o, &v, container, &argv, &id)?;
    require_contained(
        env,
        &p.role,
        p.namespace.as_str(),
        &body["spec"]["template"]["spec"],
        &o.to_string(),
    )?;
    let path = format!("/apis/batch/v1/namespaces/{}/jobs", p.namespace);
    Ok(parse::job(&api.create(&path, &body)?))
}

/// The Job that runs `argv` in a pod made as those of the workload `v` are:
/// its init containers, then the one container, with its image, environment,
/// volumes and limits.
///
/// The pod keeps the workload's labels, so the network policies that hold for
/// the workload hold for it; a readiness gate nothing ever passes keeps it
/// from being ready, so no Service sends it traffic.
fn job(
    o: &ObjectRef,
    v: &Value,
    container: Option<&str>,
    argv: &[&str],
    id: &str,
) -> Result<Value, HelperError> {
    let mut spec = v
        .pointer("/spec/template/spec")
        .cloned()
        .ok_or_else(|| HelperError::internal(format!("{o} has no pod template")))?;
    let all = spec["containers"].as_array().cloned().unwrap_or_default();
    let names: Vec<&str> = all.iter().map(|c| text(c, "/name")).collect();
    let mut c = match (container, all.as_slice()) {
        (None, [one]) => one.clone(),
        (None, _) => {
            return Err(HelperError::schema(
                "container",
                format!(
                    "{o} has several containers: name one of {}",
                    names.join(", ")
                ),
            ));
        }
        (Some(n), _) => all
            .iter()
            .find(|c| text(c, "/name") == n)
            .cloned()
            .ok_or_else(|| {
                HelperError::new(
                    ErrorKind::NotFound,
                    format!("{o} has no container {n}, only {}", names.join(", ")),
                )
                .with("target", n)
            })?,
    };
    if let Some(c) = c.as_object_mut() {
        // What judges or exposes a server, and would only end a command.
        for k in [
            "args",
            "lifecycle",
            "livenessProbe",
            "ports",
            "readinessProbe",
            "startupProbe",
        ] {
            c.remove(k);
        }
        c.insert("command".to_string(), json!(argv));
    }
    spec["containers"] = json!([c]);
    spec["restartPolicy"] = json!("Never");
    spec["readinessGates"] = json!([{"conditionType": JOB_LABEL}]);
    // A StatefulSet's claims are not in its template: the first pod's.
    for claim in v
        .pointer("/spec/volumeClaimTemplates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = text(claim, "/metadata/name");
        let volume = json!({"name": name,
            "persistentVolumeClaim": {"claimName": format!("{name}-{}-0", o.name)}});
        match spec.get_mut("volumes").and_then(Value::as_array_mut) {
            Some(vs) => vs.push(volume),
            None => spec["volumes"] = json!([volume]),
        }
    }
    let mut labels = v
        .pointer("/spec/template/metadata/labels")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    labels.insert(JOB_LABEL.to_string(), json!("true"));
    // A Job's name is a label of its pods, at most 63 characters.
    let stem: String = o.name.replace('.', "-").chars().take(40).collect();
    Ok(json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": format!("{}-job-{id}", stem.trim_end_matches('-')),
            "namespace": o.namespace,
            "labels": {JOB_LABEL: "true"},
            "annotations": {WORKLOAD: format!("{}/{}", o.kind, o.name)},
        },
        "spec": {
            "backoffLimit": 0,
            "template": {"metadata": {"labels": labels}, "spec": spec},
        },
    }))
}

fn job_remove(api: &Api<'_>, p: &KubeJobRemoveParams) -> Result<KubeJob, HelperError> {
    let o = ObjectRef {
        kind: "Job".to_string(),
        namespace: p.namespace.to_string(),
        name: p.name.to_string(),
    };
    let path = kinds::api_path(&o)
        .ok_or_else(|| HelperError::internal("a job's name makes no API path"))?;
    let v = api.get(&ApiPath::Object(&path))?;
    let made_here = v
        .pointer("/metadata/labels")
        .and_then(|l| l.get(JOB_LABEL))
        .is_some();
    if !made_here {
        return Err(HelperError::new(
            ErrorKind::NotFound,
            format!("{o} is not a job this helper started"),
        )
        .with("target", o.name));
    }
    api.delete(&o, Some(text(&v, "/metadata/uid")))?;
    Ok(parse::job(&v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment(replicas: u64) -> Value {
        json!({"metadata": {"name": "web", "namespace": "media", "uid": "u1",
                "resourceVersion": "7"},
            "spec": {"replicas": replicas, "template": {
                "metadata": {"labels": {"app": "web"}},
                "spec": {"initContainers": [{"name": "init"}],
                    "containers": [{"name": "web", "image": "web", "args": ["serve"],
                        "ports": [{"containerPort": 80, "hostPort": 80}],
                        "readinessProbe": {}, "env": [{"name": "A", "value": "b"}]}]}}}})
    }

    fn to(v: &Value, a: ScaleAction) -> Option<(Value, Option<u32>)> {
        scaled(WorkloadKind::Deployment, v, a, "now").unwrap()
    }

    #[test]
    fn a_stop_remembers_what_a_start_brings_back() {
        let (stopped, n) = to(&deployment(3), ScaleAction::Stop).unwrap();
        assert_eq!(n, Some(0));
        assert_eq!(stopped["metadata"]["annotations"][REPLICAS], "3");
        assert_eq!(stopped["metadata"]["resourceVersion"], "7");
        assert!(to(&stopped, ScaleAction::Stop).is_none());
        let (started, n) = to(&stopped, ScaleAction::Start).unwrap();
        assert_eq!(n, Some(3));
        assert_eq!(started["metadata"]["annotations"], json!({}));
        assert!(to(&started, ScaleAction::Start).is_none());
        // Stopped by something else: one pod.
        assert_eq!(to(&deployment(0), ScaleAction::Start).unwrap().1, Some(1));
        assert_eq!(to(&deployment(1), ScaleAction::To(4)).unwrap().1, Some(4));
        let e = scaled(
            WorkloadKind::Deployment,
            &deployment(1),
            ScaleAction::To(KUBE_REPLICAS_MAX + 1),
            "now",
        );
        assert_eq!(e.unwrap_err().kind, ErrorKind::Schema);
    }

    #[test]
    fn a_restart_changes_the_template_alone() {
        let (v, n) = to(&deployment(2), ScaleAction::Restart).unwrap();
        assert_eq!(n, Some(2));
        assert_eq!(
            v["spec"]["template"]["metadata"]["annotations"][RESTARTED],
            "now"
        );
        let e = scaled(
            WorkloadKind::Deployment,
            &deployment(0),
            ScaleAction::Restart,
            "now",
        );
        assert_eq!(e.unwrap_err().data["reason"], "stopped");
        let ds = |a| scaled(WorkloadKind::DaemonSet, &deployment(0), a, "now");
        assert_eq!(ds(ScaleAction::Restart).unwrap().unwrap().1, None);
        assert_eq!(ds(ScaleAction::Stop).unwrap_err().kind, ErrorKind::Schema);
    }

    fn web(kind: &str) -> ObjectRef {
        ObjectRef {
            kind: kind.into(),
            namespace: "media".into(),
            name: "web".into(),
        }
    }

    #[test]
    fn a_job_is_the_workloads_pod_without_its_server() {
        let j = job(
            &web("Deployment"),
            &deployment(1),
            None,
            &["ls", "-l"],
            "ab",
        )
        .unwrap();
        assert_eq!(j["metadata"]["name"], "web-job-ab");
        let pod = &j["spec"]["template"];
        assert_eq!(
            pod["metadata"]["labels"],
            json!({"app": "web", JOB_LABEL: "true"})
        );
        assert_eq!(
            pod["spec"]["containers"],
            json!([{"name": "web", "image": "web", "command": ["ls", "-l"],
                    "env": [{"name": "A", "value": "b"}]}])
        );
        assert_eq!(pod["spec"]["initContainers"][0]["name"], "init");
        assert_eq!(pod["spec"]["readinessGates"][0]["conditionType"], JOB_LABEL);
        assert_eq!(pod["spec"]["restartPolicy"], "Never");

        let mut v = deployment(1);
        v["spec"]["volumeClaimTemplates"] = json!([{"metadata": {"name": "data"}}]);
        let j = job(&web("StatefulSet"), &v, Some("web"), &["ls"], "ab").unwrap();
        assert_eq!(
            j["spec"]["template"]["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"],
            "data-web-0"
        );
        let e = job(&web("Deployment"), &v, Some("db"), &["ls"], "ab").unwrap_err();
        assert_eq!(e.kind, ErrorKind::NotFound);
        v["spec"]["template"]["spec"]["containers"] = json!([{"name": "a"}, {"name": "b"}]);
        let e = job(&web("Deployment"), &v, None, &["ls"], "ab").unwrap_err();
        assert!(e.message.contains("a, b"), "{e:?}");
    }
}
