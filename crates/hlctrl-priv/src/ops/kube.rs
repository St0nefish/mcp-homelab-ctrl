//! The `kube.*` ops (§11.15): reads of the node's k3s.
//!
//! The node opts in with the policy's `kubernetes` section; without it every
//! op is `unavailable`. Each op is the admin's alone: no rule maps a grant
//! to a namespace, so a tenant is `denied` (`tenant_scope`) before the
//! credential is opened.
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

use super::caller::{Caller, TENANT_SCOPE};
use super::scrub::Secrets;
use super::secret::{NonUtf8, read_dir_names};
use super::{Runtime, denied};
use crate::exec::scrub::SecretSet;
use crate::exec::{ExecError, RunOptions};
use crate::fsops::edit::read_bounded;
use crate::fsops::fixed::reopen;
use crate::fsops::resolve::open_path;
use crate::fsops::stat::kind_of;
use crate::kube::generated::{self, Generated};
use crate::kube::{Access, Api, ApiPath, WorkloadKind, parse};
use crate::path::NormPath;
use crate::proto::docker_ops::LogsResult;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::kube_ops::{
    KubeList, KubeListResult, KubeLogs, KubeLogsParams, KubePod, KubePodParams, KubeStats,
    KubeStatsResult, PodDetail,
};
use crate::proto::types::{Kind, RelPath};
use crate::server::{CallContext, Dispatcher};

#[cfg(test)]
mod tests;

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    register_with(d, rt, &Access::system());
}

fn register_with(d: &mut Dispatcher, rt: &Arc<Runtime>, access: &Access) {
    let (r, a) = (rt.clone(), access.clone());
    d.register::<KubeList, _>(move |_ctx, p| list(&open(&r, &Caller::of(&p.role), &a)?));
    let (r, a) = (rt.clone(), access.clone());
    d.register::<KubePod, _>(move |_ctx, p| {
        let caller = Caller::of(&p.role);
        pod(&r, &caller, &open(&r, &caller, &a)?, &p)
    });
    let (r, a) = (rt.clone(), access.clone());
    d.register::<KubeLogs, _>(move |ctx, p| {
        let caller = Caller::of(&p.role);
        logs(&r, ctx, &caller, &open(&r, &caller, &a)?, &p)
    });
    let (r, a) = (rt.clone(), access.clone());
    d.register::<KubeStats, _>(move |_ctx, p| {
        let api = open(&r, &Caller::of(&p.role), &a)?;
        Ok(KubeStatsResult {
            containers: parse::stats(&api.get(&ApiPath::PodMetrics)?),
        })
    });
}

/// The API, for a caller that may read it on a node that opted in.
fn open<'r>(rt: &'r Runtime, caller: &Caller, access: &Access) -> Result<Api<'r>, HelperError> {
    if matches!(caller, Caller::Tenant(_)) {
        return Err(denied(
            TENANT_SCOPE,
            "kubernetes",
            "k3s namespaces are in no grant's scope: only the admin reads them",
        ));
    }
    if rt.policy.kubernetes().is_none() {
        return Err(HelperError::new(
            ErrorKind::Unavailable,
            "the node policy has no `kubernetes` section",
        )
        .with("feature", "kubernetes"));
    }
    Api::open(&rt.programs, access)
}

fn list(api: &Api<'_>) -> Result<KubeListResult, HelperError> {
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
            out.workloads.push(parse::workload(kind, w)?);
        }
    }
    let pods = pods?;
    let (items, more) = parse::items(&pods);
    out.truncated |= more;
    for p in items {
        out.pods.push(parse::pod(p)?);
    }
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

fn scrub_for(rt: &Runtime, caller: &Caller, v: &Value) -> Result<Scrub, HelperError> {
    let mut s = Secrets::node_for(rt, caller, "kubernetes")?;
    let mut known = Vec::new();
    if let Some(k) = rt.policy.kubernetes() {
        s.merge_lenient(Secrets::manifests(rt, k.manifests()));
        known = generated(rt, k.manifests());
    }
    let namespace = v
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let unknown = parse::secret_refs(v)
        .iter()
        .any(|name| !known.iter().any(|g| g.produces(namespace, name)));
    Ok(Scrub {
        set: s.set()?,
        incomplete: unknown || s.is_incomplete(),
        names: s.names,
    })
}

/// The largest kustomization read.
const KUSTOMIZATION_MAX: u64 = 1024 * 1024;

/// The Secrets that the kustomizations in the manifests directory `dir`, and
/// in each directory in it, produce from their own `secrets/`. A file that
/// cannot be read or parsed produces none, so its Secrets count as unknown.
fn generated(rt: &Runtime, dir: &NormPath) -> Vec<Generated> {
    let Ok(host) = rt.roots.host() else {
        return Vec::new();
    };
    let Ok(top) = RelPath::parse(dir.to_string().trim_start_matches('/')) else {
        return Vec::new();
    };
    let apps = read_dir_names(host, &top, "manifests", "manifests", NonUtf8::Skip)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|n| top.join(&n).ok());
    std::iter::once(top.clone())
        .chain(apps)
        .flat_map(|d| generated::FILES.iter().filter_map(move |f| d.join(f).ok()))
        .filter_map(|file| {
            let (fd, st) = open_path(host, &file).ok()?;
            if kind_of(st.st_mode) != Kind::File {
                return None;
            }
            let fd = reopen(&fd, OFlags::RDONLY).ok()?;
            let text = read_bounded(fd.as_fd(), "kustomization", KUSTOMIZATION_MAX).ok()?;
            String::from_utf8(text).ok()
        })
        .flat_map(|text| generated::parse(&text))
        .collect()
}

fn pod(
    rt: &Runtime,
    caller: &Caller,
    api: &Api<'_>,
    p: &KubePodParams,
) -> Result<PodDetail, HelperError> {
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
    } = scrub_for(rt, caller, &v)?;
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
    caller: &Caller,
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
    } = scrub_for(rt, caller, &v)?;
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
