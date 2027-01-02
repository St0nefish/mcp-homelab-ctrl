//! The `kube.*` ops (§11.15): the node's k3s.
//!
//! - this module: the reads, and what every `kube.*` op shares;
//! - [`apply`]: an application's manifests, diffed, applied and removed;
//! - [`run`]: one workload or pod: scale, exec, and one-off jobs;
//! - [`images`]: what k3s's containerd holds: looked at, pulled, loaded;
//! - [`secrets`]: the files in an application's `secrets/`.
//!
//! The node opts in with the policy's `kubernetes` section; without it every
//! op is `unavailable`. A tenant reaches its own namespaces alone: a listing
//! leaves the others out, and an op on one is `denied` (`tenant_scope`)
//! before anything is asked of the cluster.
//!
//! What leaves is scrubbed (§8.2) with the node-wide secret set and the
//! `secrets/` trees of the manifests directory, where kustomize's secret
//! generators read from. The credential cannot read a Kubernetes Secret, so a
//! value that is only in the cluster is not known here and not scrubbed: the
//! result of a pod that uses a Secret no scanned file produces
//! ([`crate::kube::generated`]) says `scrub_incomplete`.

use std::collections::BTreeSet;
use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::fs::OFlags;
use serde_json::Value;

use super::caller::TENANT_SCOPE;
use super::scrub::Secrets;
use super::secret::{NonUtf8, read_dir_names};
use super::{Runtime, denied};
use crate::compose::hostfs::RealHostFs;
use crate::exec::scrub::SecretSet;
use crate::exec::{ExecError, RunOptions};
use crate::fsops::edit::read_bounded;
use crate::fsops::fixed::reopen;
use crate::fsops::resolve::{RootFd, open_path};
use crate::fsops::stat::kind_of;
use crate::kube::generated::{self, Generated};
use crate::kube::record::Records;
use crate::kube::{Access, Api, ApiPath, judge, kinds, parse};
use crate::path::NormPath;
use crate::proto::docker_ops::LogsResult;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::kube_ops::{
    KUBE_LIST_MAX, KubeList, KubeListResult, KubeLogs, KubeLogsParams, KubePod, KubePodParams,
    KubeStats, KubeStatsResult, Namespace, PodDetail, PodRow, WorkloadKind, WorkloadRow,
};
use crate::proto::kube_write::{KubeRole, ObjectRef};
use crate::proto::types::{Kind, RelPath};
use crate::server::{CallContext, Dispatcher};

mod apply;
mod create;
mod images;
mod run;
mod secrets;

#[cfg(test)]
mod tests;

/// What the handlers share: the two credentials, and the record of what was
/// applied.
pub(crate) struct KubeEnv {
    rt: Arc<Runtime>,
    read: Access,
    deploy: Access,
    records: Records,
}

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    register_with(
        d,
        KubeEnv {
            rt: rt.clone(),
            read: Access::read(),
            deploy: Access::deploy(),
            records: Records::new(super::integrity::STATE_DIR),
        },
    );
}

fn register_with(d: &mut Dispatcher, env: KubeEnv) {
    let env = Arc::new(env);
    let e = env.clone();
    d.register::<KubeList, _>(move |_ctx, p| list(&e, &p.role));
    let e = env.clone();
    d.register::<KubePod, _>(move |_ctx, p| {
        require_namespace(&p.role, &p.namespace)?;
        pod(&e.rt, &e.open(&e.read)?, &p)
    });
    let e = env.clone();
    d.register::<KubeLogs, _>(move |ctx, p| {
        require_namespace(&p.role, &p.namespace)?;
        logs(&e.rt, ctx, &e.open(&e.read)?, &p)
    });
    let e = env.clone();
    d.register::<KubeStats, _>(move |_ctx, p| {
        let mut containers = parse::stats(&e.open(&e.read)?.get(&ApiPath::PodMetrics)?);
        containers.retain(|c| in_scope(&p.role, &c.namespace));
        Ok(KubeStatsResult { containers })
    });
    apply::register(d, &env);
    run::register(d, &env);
    images::register(d, &env);
    secrets::register(d, &env);
    create::register(d, &env);
}

/// Whether `role` may see or touch the namespace.
fn in_scope(role: &KubeRole, namespace: &str) -> bool {
    match role {
        KubeRole::Admin => true,
        KubeRole::Tenant(t) => t.namespaces.iter().any(|n| n.as_str() == namespace),
    }
}

/// # Errors
///
/// `denied` (`tenant_scope`) for a namespace that is not the tenant's.
fn require_namespace(role: &KubeRole, namespace: &Namespace) -> Result<(), HelperError> {
    if in_scope(role, namespace.as_str()) {
        return Ok(());
    }
    Err(denied(
        TENANT_SCOPE,
        namespace.as_str(),
        format!("namespace {namespace} is outside this caller's namespaces"),
    ))
}

impl KubeEnv {
    /// The manifests directory of a node that opted in.
    fn manifests(&self) -> Result<&NormPath, HelperError> {
        self.rt
            .policy
            .kubernetes()
            .map(|k| k.manifests())
            .ok_or_else(|| {
                HelperError::new(
                    ErrorKind::Unavailable,
                    "the node policy has no `kubernetes` section",
                )
                .with("feature", "kubernetes")
            })
    }

    /// The API with the credential `access`.
    fn open(&self, access: &Access) -> Result<Api<'_>, HelperError> {
        self.manifests()?;
        Api::open(&self.rt.programs, access)
    }
}

/// Which service accounts have rights in the cluster. When the API does not
/// say, each is taken to have some.
fn bound(api: &Api<'_>) -> judge::Bound {
    let all = [ApiPath::RoleBindings, ApiPath::ClusterRoleBindings]
        .map(|p| api.get(&p).ok().filter(|v| !parse::items(v).1));
    match all {
        [Some(a), Some(b)] => judge::Bound::of(parse::items(&a).0.iter().chain(parse::items(&b).0)),
        _ => judge::Bound::unknown(),
    }
}

/// Where pods come from, with where each object keeps its pod spec.
const POD_SOURCES: [(ApiPath<'_>, &str); 5] = [
    (ApiPath::Pods, "/spec"),
    (ApiPath::CronJobs, "/spec/jobTemplate/spec/template/spec"),
    (
        ApiPath::Workloads(WorkloadKind::Deployment),
        "/spec/template/spec",
    ),
    (
        ApiPath::Workloads(WorkloadKind::StatefulSet),
        "/spec/template/spec",
    ),
    (
        ApiPath::Workloads(WorkloadKind::DaemonSet),
        "/spec/template/spec",
    ),
];

/// Every pod spec of the cluster: of what runs, and of what makes pods. For
/// a judgement, so a list that is cut short is an error.
fn pod_specs(api: &Api<'_>) -> Result<Vec<(ObjectRef, Value)>, HelperError> {
    // Each read starts a kubectl, so they run side by side.
    let got = std::thread::scope(|s| {
        POD_SOURCES
            .map(|(path, spec)| (spec, s.spawn(move || api.get(&path))))
            .map(|(spec, h)| {
                let got = h
                    .join()
                    .unwrap_or_else(|_| Err(HelperError::internal("a Kubernetes read panicked")));
                (spec, got)
            })
    });
    let mut out = Vec::new();
    for (spec, got) in got {
        let got = got?;
        let (items, more) = parse::items(&got);
        if more {
            return Err(HelperError::limit_exceeded(
                "objects of the cluster",
                KUBE_LIST_MAX as u64,
                KUBE_LIST_MAX as u64 + 1,
            ));
        }
        out.extend(
            items
                .iter()
                .filter_map(|v| Some((kinds::object_ref(v), v.pointer(spec)?.clone()))),
        );
    }
    Ok(out)
}

fn list(env: &KubeEnv, role: &KubeRole) -> Result<KubeListResult, HelperError> {
    let api = &env.open(&env.read)?;
    let roots = super::compose::host_roots(&env.rt);
    let bound = &bound(api);
    let reaches = |v: &Value, spec: Option<&Value>| {
        let ns = v
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or_default();
        spec.is_some_and(|s| judge::reaches_out(s, ns, bound, &RealHostFs, &roots, None))
    };
    // Each read starts a kubectl, so they run side by side.
    let (pods, workloads) = std::thread::scope(|s| {
        let workloads =
            WorkloadKind::ALL.map(|k| (k, s.spawn(move || api.get(&ApiPath::Workloads(k)))));
        let pods = api.get(&ApiPath::Pods);
        let workloads = workloads.map(|(k, h)| {
            let got = h
                .join()
                .unwrap_or_else(|_| Err(HelperError::internal("a Kubernetes read panicked")));
            (k, got)
        });
        (pods, workloads)
    });
    let mut out = KubeListResult::default();
    for (kind, got) in workloads {
        let got = got?;
        let (items, more) = parse::items(&got);
        out.truncated |= more;
        for w in items {
            out.workloads.push(WorkloadRow {
                privileged: reaches(w, w.pointer("/spec/template/spec")),
                ..parse::workload(kind, w)?
            });
        }
    }
    let pods = pods?;
    let (items, more) = parse::items(&pods);
    out.truncated |= more;
    for p in items {
        out.pods.push(PodRow {
            privileged: reaches(p, p.get("spec")),
            ..parse::pod(p)?
        });
    }
    out.workloads.retain(|w| in_scope(role, &w.namespace));
    out.pods.retain(|p| in_scope(role, &p.namespace));
    Ok(out)
}

/// The scrub of what the pod `v` shows.
struct Scrub {
    set: Arc<SecretSet>,
    /// The env names its files assign; `None` when they are not all known.
    names: Option<BTreeSet<String>>,
    /// A value the pod holds may not be in `set`.
    incomplete: bool,
}

/// What the pod `v` may show of the secrets the helper knows: for the admin
/// every project's and every application's; for a tenant those of the
/// applications that make a Secret in one of its namespaces.
fn scrub_for(rt: &Runtime, role: &KubeRole, v: &Value) -> Result<Scrub, HelperError> {
    let known = rt
        .policy
        .kubernetes()
        .map(|k| generated(rt, k.manifests()))
        .unwrap_or_default();
    let apps: BTreeSet<String> = known
        .iter()
        .filter(|(_, g)| in_scope(role, g.namespace()))
        .map(|(app, _)| app.clone())
        .collect();
    let s = secrets(rt, role, &apps);
    let namespace = v
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let unknown = parse::secret_refs(v)
        .iter()
        .any(|name| !known.iter().any(|(_, g)| g.produces(namespace, name)));
    Ok(Scrub {
        set: s.set()?,
        incomplete: unknown || s.is_incomplete(),
        names: s.names,
    })
}

/// The values to scrub for `role`; a tenant's are those of `apps`.
fn secrets(rt: &Runtime, role: &KubeRole, apps: &BTreeSet<String>) -> Secrets {
    let (mut s, only) = match role {
        KubeRole::Admin => (Secrets::node(rt), None),
        KubeRole::Tenant(_) => (Secrets::empty(), Some(apps)),
    };
    if let Some(k) = rt.policy.kubernetes() {
        s.merge_lenient(Secrets::manifests(rt, k.manifests(), only));
    }
    s
}

/// The largest kustomization read.
const KUSTOMIZATION_MAX: u64 = 1024 * 1024;

/// The kustomization `file`; `None` for one that is not there or not readable.
fn kustomization(host: &RootFd, file: &RelPath) -> Option<String> {
    let (fd, st) = open_path(host, file).ok()?;
    if kind_of(st.st_mode) != Kind::File {
        return None;
    }
    let fd = reopen(&fd, OFlags::RDONLY).ok()?;
    let text = read_bounded(fd.as_fd(), "kustomization", KUSTOMIZATION_MAX).ok()?;
    String::from_utf8(text).ok()
}

/// The Secrets that the kustomizations in the manifests directory `dir`, and
/// in each directory in it, produce from their own `secrets/`, each with the
/// name of its directory (empty for the manifests directory itself). A file that
/// cannot be read or parsed produces none, so its Secrets count as unknown.
fn generated(rt: &Runtime, dir: &NormPath) -> Vec<(String, Generated)> {
    let Ok(host) = rt.roots.host() else {
        return Vec::new();
    };
    let Ok(top) = RelPath::parse(dir.to_string().trim_start_matches('/')) else {
        return Vec::new();
    };
    let apps = read_dir_names(host, &top, "manifests", "manifests", NonUtf8::Skip)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|n| top.join(&n).ok().map(|d| (n, d)));
    std::iter::once((String::new(), top.clone()))
        .chain(apps)
        .flat_map(|(app, d)| {
            generated::FILES
                .iter()
                .filter_map(move |f| Some((app.clone(), d.join(f).ok()?)))
        })
        .filter_map(|(app, file)| Some((app, kustomization(host, &file)?)))
        .flat_map(|(app, text)| {
            generated::parse(&text)
                .into_iter()
                .map(move |g| (app.clone(), g))
        })
        .collect()
}

fn pod(rt: &Runtime, api: &Api<'_>, p: &KubePodParams) -> Result<PodDetail, HelperError> {
    let v = api.get(&ApiPath::Pod(&p.namespace, &p.pod))?;
    let mut d = parse::pod_detail(&v)?;
    match api.get(&ApiPath::PodEvents(&p.namespace, &p.pod)) {
        Ok(v) => d.events = parse::events(&v),
        Err(e) => d.events_error = Some(e.message),
    }
    let Scrub {
        set,
        names,
        incomplete,
    } = scrub_for(rt, &p.role, &v)?;
    for c in &mut d.containers {
        for e in &mut c.env {
            // Named by a file under a `secrets/`: withheld whatever it holds.
            if names.as_ref().is_some_and(|n| n.contains(&e.name)) {
                e.value.clear();
                e.withheld = true;
            } else {
                set.scrub_in_place(&mut e.value);
            }
        }
    }
    for c in &mut d.conditions {
        set.scrub_in_place(&mut c.message);
    }
    for e in &mut d.events {
        set.scrub_in_place(&mut e.message);
    }
    d.redactions = set.redactions();
    d.scrub_incomplete = incomplete;
    Ok(d)
}

fn logs(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    api: &Api<'_>,
    p: &KubeLogsParams,
) -> Result<LogsResult, HelperError> {
    // A missing pod is `not_found` here: the stream below carries what
    // kubectl says of it as output, not as a typed error.
    let v = api.get(&ApiPath::Pod(&p.namespace, &p.pod))?;
    let row = parse::pod(&v)?;
    if !row
        .containers
        .iter()
        .any(|c| c.name == p.container.as_str())
    {
        return Err(HelperError::new(
            ErrorKind::NotFound,
            format!(
                "pod {}/{} has no container {}",
                p.namespace, p.pod, p.container
            ),
        )
        .with("target", p.container.as_str()));
    }
    let Scrub {
        set, incomplete, ..
    } = scrub_for(rt, &p.role, &v)?;
    let c = api.cmd(&ApiPath::Log(p))?;
    let opts = RunOptions {
        scrub: (!set.is_empty()).then(|| set.clone()),
        ..super::docker::logs_options()
    };
    let run: Result<_, ExecError> = c.stream(ctx, &opts);
    let mut r = super::docker::logs_result(&c, run)?;
    r.redactions = set.redactions();
    r.scrub_incomplete = incomplete;
    Ok(r)
}
