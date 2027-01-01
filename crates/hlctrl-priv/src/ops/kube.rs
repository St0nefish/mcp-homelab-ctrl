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
//! value that is only in the cluster is not known here and not scrubbed.

use std::sync::Arc;

use super::caller::{Caller, TENANT_SCOPE};
use super::scrub::Secrets;
use super::{Runtime, denied};
use crate::exec::scrub::SecretSet;
use crate::exec::{ExecError, RunOptions};
use crate::kube::{Access, Api, ApiPath, WorkloadKind, parse};
use crate::proto::docker_ops::LogsResult;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::kube_ops::{
    KubeList, KubeListResult, KubeLogs, KubeLogsParams, KubePod, KubePodParams, KubeStats,
    KubeStatsResult, PodDetail,
};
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

/// The scrub of an op's output, and whether part of it could not be read.
fn secrets(rt: &Runtime, caller: &Caller) -> Result<(Arc<SecretSet>, Secrets), HelperError> {
    let mut s = Secrets::node_for(rt, caller, "kubernetes")?;
    if let Some(k) = rt.policy.kubernetes() {
        s.merge_lenient(Secrets::manifests(rt, k.manifests()));
    }
    Ok((s.set()?, s))
}

fn pod(
    rt: &Runtime,
    caller: &Caller,
    api: &Api<'_>,
    p: &KubePodParams,
) -> Result<PodDetail, HelperError> {
    let mut d = parse::pod_detail(&api.get(&ApiPath::Pod(&p.namespace, &p.pod))?)?;
    match api.get(&ApiPath::PodEvents(&p.namespace, &p.pod)) {
        Ok(v) => d.events = parse::events(&v),
        Err(e) => d.events_error = Some(e.message),
    }
    let (set, s) = secrets(rt, caller)?;
    for c in &mut d.containers {
        for e in &mut c.env {
            // Named by a file under a `secrets/`: withheld whatever it holds.
            if s.names.as_ref().is_some_and(|n| n.contains(&e.name)) {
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
    d.scrub_incomplete = s.is_incomplete();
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
    let row = parse::pod(&api.get(&ApiPath::Pod(&p.namespace, &p.pod))?)?;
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
    let (set, s) = secrets(rt, caller)?;
    let c = api.cmd(&ApiPath::Log(p))?;
    let opts = RunOptions {
        scrub: (!set.is_empty()).then(|| set.clone()),
        ..super::docker::logs_options()
    };
    let run: Result<_, ExecError> = c.stream(ctx, &opts);
    let mut r = super::docker::logs_result(&c, run)?;
    r.redactions = set.redactions();
    r.scrub_incomplete = s.is_incomplete();
    Ok(r)
}
