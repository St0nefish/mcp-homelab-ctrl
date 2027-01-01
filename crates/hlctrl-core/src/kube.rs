//! The k3s side of the read tools: `which`, `status`, `logs`, `inspect` and
//! node stats on a node whose inventory entry says `kubernetes: true`.
//!
//! A node may run Docker and k3s side by side. What k3s runs is never turned
//! into a [`ServiceMatch`]: it travels in its own types and its own result
//! fields, so every operation that resolves a Docker target (compose, exec,
//! files, removals) cannot be handed a pod.
//!
//! A k3s name is matched as a namespace, then a workload, then a pod, then a
//! container. `<namespace>/<workload or pod>[/<container>]` names one
//! exactly, and is never a Docker name.
//!
//! Every function here runs as the admin: no grant maps to a namespace, and
//! the edges do not call them for one.
//!
//! [`ServiceMatch`]: crate::types::ServiceMatch

use std::time::{SystemTime, UNIX_EPOCH};

use futures::future::join_all;
use serde::{Deserialize, Serialize};

use hlctrl_priv::proto::docker_ops::LogTail;
use hlctrl_priv::proto::kube_ops::{
    KubeContainerName, KubeContainerStats, KubeList, KubeListResult, KubeLogs, KubeLogsParams,
    KubeNameError, KubeParams, KubePod, KubePodParams, KubeStats, Namespace, PodDetail, PodName,
    PodRow, SinceSeconds,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::system_ops::SystemStatsResult;

use crate::caller::CallerRole;
use crate::config::Config;
use crate::discovery::{NameMatch, which_with};
use crate::error::{HlError, Result, error_chain};
use crate::files::redact::{REDACTION_TOKEN, RedactSpec, mask_env, mask_text};
use crate::inventory::{Inventory, NodeEntry};
use crate::logs::{ContainerLogs, DOCKER_LOGS_MAX_BYTES, LogsPlan, LogsRequest};
use crate::loki::{Loki, LokiTime};
use crate::ssh::SshRunner;
use crate::stream_lines::LineSink;
use crate::types::{LogsResult, LogsSource, SkippedNode, StatusResult, WhichResult};

/// Which container engine of a node a read is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Docker,
    Kubernetes,
}

/// A workload and its pods. A pod nothing controls is a workload of kind
/// `Pod`, and one of a controller the helper does not list (a Job, a CI
/// runner) carries that controller's kind, without counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeWorkload {
    pub namespace: String,
    pub kind: String,
    pub name: String,
    /// How many pods it asks for; 0 is scaled down.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<u32>,
    pub pods: Vec<PodRow>,
}

/// What a `which` found on a k3s node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeMatch {
    pub node: String,
    #[serde(flatten)]
    pub workload: KubeWorkload,
}

/// One container of one pod, as discovery resolved it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubeContainer {
    pub node: String,
    pub namespace: String,
    pub pod: String,
    pub container: String,
}

impl KubeContainer {
    /// `<namespace>/<pod>/<container>`: the name that finds it again.
    pub fn qualified(&self) -> String {
        format!("{}/{}/{}", self.namespace, self.pod, self.container)
    }
}

/// `homelab_inspect`'s answer for a k3s container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeInspectResult {
    /// `<namespace>/<pod>/<container>`.
    pub service: String,
    pub node: String,
    pub engine: Engine,
    #[serde(flatten)]
    pub detail: PodDetail,
    /// How many env values were masked.
    pub env_masked: usize,
}

/// A node's measurements, with what its k3s containers use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeStats {
    #[serde(flatten)]
    pub system: SystemStatsResult,
    /// Omitted on a node without k3s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<Vec<KubeContainerStats>>,
    /// Why `kubernetes` is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes_error: Option<String>,
}

impl NodeStats {
    /// The measurements alone: what a caller that may not look at k3s gets.
    pub fn docker_only(system: SystemStatsResult) -> Self {
        Self {
            system,
            kubernetes: None,
            kubernetes_error: None,
        }
    }
}

fn invalid(message: impl Into<String>) -> HlError {
    HlError::InvalidInput {
        message: message.into(),
    }
}

fn bad_name(e: KubeNameError) -> HlError {
    invalid(e.to_string())
}

fn admin() -> KubeParams {
    KubeParams { role: Role::Admin }
}

/// The enabled k3s nodes, or `node` alone when it is one.
fn nodes<'i>(inv: &'i Inventory, node: Option<&str>) -> Vec<(&'i str, &'i NodeEntry)> {
    inv.helper_nodes()
        .filter(|(name, e)| e.kubernetes && node.is_none_or(|n| n == *name))
        .collect()
}

/// A listing with each pod under its workload, in name order.
fn grouped(list: KubeListResult) -> Vec<KubeWorkload> {
    let mut out: Vec<KubeWorkload> = list
        .workloads
        .into_iter()
        .map(|w| KubeWorkload {
            namespace: w.namespace,
            kind: w.kind,
            name: w.name,
            desired: Some(w.desired),
            ready: Some(w.ready),
            pods: Vec::new(),
        })
        .collect();
    for pod in list.pods {
        let (kind, name) = match &pod.workload {
            Some(w) => (w.kind.clone(), w.name.clone()),
            None => ("Pod".to_string(), pod.name.clone()),
        };
        let held = out
            .iter_mut()
            .find(|w| w.namespace == pod.namespace && w.kind == kind && w.name == name);
        match held {
            Some(w) => w.pods.push(pod),
            None => out.push(KubeWorkload {
                namespace: pod.namespace.clone(),
                kind,
                name,
                desired: None,
                ready: None,
                pods: vec![pod],
            }),
        }
    }
    out.sort_by(|a, b| (&a.namespace, &a.name, &a.kind).cmp(&(&b.namespace, &b.name, &b.kind)));
    out
}

const TRUNCATED: &str = "the Kubernetes API held more objects than one listing returns: some \
                         workloads or pods are missing";

/// Every workload of each of `targets`, with its node.
async fn list_all<'i>(
    runner: &dyn SshRunner,
    cfg: &Config,
    targets: Vec<(&'i str, &'i NodeEntry)>,
) -> Vec<(&'i str, Result<(Vec<KubeWorkload>, bool)>)> {
    join_all(targets.into_iter().map(|(name, entry)| {
        let client = runner.priv_client(&entry.ssh_host, &cfg.deploy_user);
        async move {
            let got = client.call::<KubeList>(&admin()).await;
            (
                name,
                got.map(|l| {
                    let truncated = l.truncated;
                    (grouped(l), truncated)
                }),
            )
        }
    }))
    .await
}

// ---------------------------------------------------------------------------
// which
// ---------------------------------------------------------------------------

/// What one search of the k3s nodes found.
#[derive(Default)]
struct Found {
    /// Every workload of every node that answered.
    all: Vec<KubeMatch>,
    skipped: Vec<SkippedNode>,
    notes: Vec<String>,
    /// The first node's failure: the search's error when nothing is found.
    first: Option<HlError>,
}

async fn search(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: Option<&str>,
) -> Found {
    let mut out = Found::default();
    for (node, got) in list_all(runner, cfg, nodes(inv, node)).await {
        match got {
            Ok((workloads, truncated)) => {
                out.all
                    .extend(workloads.into_iter().map(|workload| KubeMatch {
                        node: node.to_string(),
                        workload,
                    }));
                if truncated {
                    out.notes.push(format!("{node}: {TRUNCATED}"));
                }
            }
            Err(e) => {
                if matches!(e, HlError::Unreachable { .. }) {
                    out.skipped.push(SkippedNode {
                        node: node.to_string(),
                        error: error_chain(&e),
                    });
                } else {
                    out.notes
                        .push(format!("{node}: k3s was not searched: {}", error_chain(&e)));
                }
                out.first.get_or_insert(e);
            }
        }
    }
    out
}

/// `m` with only the pods `keep` keeps; `None` when it keeps none.
fn with_pods(m: &KubeMatch, keep: impl Fn(&PodRow) -> bool) -> Option<KubeMatch> {
    let mut m = m.clone();
    m.workload.pods.retain(keep);
    (!m.workload.pods.is_empty()).then_some(m)
}

/// The workloads `query` names exactly: the first of namespace, workload,
/// pod and container that matches anything. A qualified name's container
/// part only has to exist here; [`resolve`] picks it.
fn exact(all: &[KubeMatch], query: &str) -> Vec<KubeMatch> {
    if let Some((ns, rest)) = query.split_once('/') {
        let (name, container) = match rest.split_once('/') {
            Some((name, c)) => (name, Some(c)),
            None => (rest, None),
        };
        let has = |p: &PodRow| container.is_none_or(|c| p.containers.iter().any(|x| x.name == c));
        let inside: Vec<&KubeMatch> = all.iter().filter(|m| m.workload.namespace == ns).collect();
        let named: Vec<KubeMatch> = inside
            .iter()
            .filter(|m| m.workload.name == name)
            .filter_map(|m| match container {
                // A workload scaled to zero is still found by its name.
                None => Some((*m).clone()),
                Some(_) => with_pods(m, has),
            })
            .collect();
        if !named.is_empty() {
            return named;
        }
        return inside
            .iter()
            .filter_map(|m| with_pods(m, |p| p.name == name && has(p)))
            .collect();
    }
    let whole = |f: &dyn Fn(&KubeWorkload) -> bool| -> Vec<KubeMatch> {
        all.iter().filter(|m| f(&m.workload)).cloned().collect()
    };
    let pods = |f: &dyn Fn(&PodRow) -> bool| -> Vec<KubeMatch> {
        all.iter().filter_map(|m| with_pods(m, f)).collect()
    };
    let by_namespace = whole(&|w| w.namespace == query);
    if !by_namespace.is_empty() {
        return by_namespace;
    }
    let by_workload = whole(&|w| w.name == query);
    if !by_workload.is_empty() {
        return by_workload;
    }
    let by_pod = pods(&|p| p.name == query);
    if !by_pod.is_empty() {
        return by_pod;
    }
    pods(&|p| p.containers.iter().any(|c| c.name == query))
}

/// The workloads with `query` in their name, a pod's name or an image.
fn fuzzy(all: &[KubeMatch], query: &str) -> Vec<KubeMatch> {
    let q = query.to_lowercase();
    all.iter()
        .filter(|m| {
            m.workload.name.contains(&q)
                || m.workload.pods.iter().any(|p| {
                    p.name.contains(&q)
                        || p.containers
                            .iter()
                            .any(|c| c.image.to_lowercase().contains(&q))
                })
        })
        .cloned()
        .collect()
}

/// `homelab_which` over both engines, for the admin: an exact name on either
/// one wins over a substring match on the other. Without a k3s node in the
/// search it is [`which_with`] with [`NameMatch::Fuzzy`].
///
/// # Errors
///
/// As [`which_with`]; when nothing was found, a k3s node's failure to answer.
pub async fn which(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    query: &str,
    node: Option<&str>,
) -> Result<WhichResult> {
    if nodes(inv, node).is_empty() {
        return which_with(runner, inv, cfg, query, node, NameMatch::Fuzzy).await;
    }
    if query.contains('/') {
        let found = search(runner, inv, cfg, node).await;
        let kubernetes = exact(&found.all, query);
        return finish(query, None, kubernetes, found);
    }
    let (docker, found) = futures::join!(
        which_with(runner, inv, cfg, query, node, NameMatch::Exact),
        search(runner, inv, cfg, node)
    );
    let kubernetes = exact(&found.all, query);
    if !kubernetes.is_empty() || docker.as_ref().is_ok_and(|d| !d.matches.is_empty()) {
        return finish(query, Some(docker), kubernetes, found);
    }
    // A refused name or a helper failure: asking again changes nothing.
    if let Err(e) = docker
        && !matches!(e, HlError::Unreachable { .. })
    {
        return Err(e);
    }
    let docker = which_with(runner, inv, cfg, query, node, NameMatch::Fuzzy).await;
    let kubernetes = fuzzy(&found.all, query);
    finish(query, Some(docker), kubernetes, found)
}

fn finish(
    query: &str,
    docker: Option<Result<WhichResult>>,
    kubernetes: Vec<KubeMatch>,
    found: Found,
) -> Result<WhichResult> {
    let mut out = WhichResult {
        query: query.to_string(),
        matches: Vec::new(),
        kubernetes,
        skipped: Vec::new(),
        notes: Vec::new(),
    };
    match docker {
        Some(Ok(d)) => {
            out.matches = d.matches;
            out.skipped = d.skipped;
            out.notes = d.notes;
        }
        Some(Err(e)) if out.kubernetes.is_empty() => return Err(e),
        Some(Err(e)) => out
            .notes
            .push(format!("the Docker search failed: {}", error_chain(&e))),
        None => {}
    }
    if out.matches.is_empty()
        && out.kubernetes.is_empty()
        && let Some(e) = found.first
    {
        return Err(e);
    }
    for s in found.skipped {
        if !out.skipped.iter().any(|x| x.node == s.node) {
            out.skipped.push(s);
        }
    }
    out.notes.extend(found.notes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

/// Add what k3s runs to a `status` result: each k3s node's entry gets its
/// workloads, or why they are missing. As for Docker, `match_name` is a
/// substring of a pod's or a workload's name, and without `all` what is not
/// meant to run is left out: a workload scaled to zero, a pod that
/// succeeded. A pod that should run and does not is always shown.
pub async fn add_status(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: Option<&str>,
    match_name: Option<&str>,
    all: bool,
    status: &mut StatusResult,
) {
    for (name, got) in list_all(runner, cfg, nodes(inv, node)).await {
        let Some(entry) = status.nodes.iter_mut().find(|n| n.node == name) else {
            continue;
        };
        let (mut workloads, truncated) = match got {
            Ok(w) => w,
            Err(e) => {
                entry.kubernetes_error = Some(error_chain(&e));
                continue;
            }
        };
        for w in &mut workloads {
            let named = match_name.is_none_or(|m| w.name.contains(m));
            w.pods.retain(|p| {
                (all || p.phase != "Succeeded")
                    && (named || match_name.is_some_and(|m| p.name.contains(m)))
            });
        }
        workloads.retain(|w| {
            let idle = w.desired.is_none_or(|d| d == 0);
            !w.pods.is_empty()
                || ((all || !idle)
                    && w.desired.is_some()
                    && match_name.is_none_or(|m| w.name.contains(m)))
        });
        entry.kubernetes = Some(workloads);
        if truncated {
            entry.kubernetes_error = Some(TRUNCATED.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// logs and inspect
// ---------------------------------------------------------------------------

/// The one container `query` names among `matches`: the only one; else the
/// one a qualified name's container part names; else the only one of a
/// workload, then of a container, called `query`. Init containers count only
/// when named.
fn resolve(matches: &[KubeMatch], query: &str) -> Result<KubeContainer> {
    let mut all: Vec<(&str, KubeContainer, bool)> = Vec::new();
    for m in matches {
        for p in &m.workload.pods {
            for c in &p.containers {
                all.push((
                    &m.workload.name,
                    KubeContainer {
                        node: m.node.clone(),
                        namespace: p.namespace.clone(),
                        pod: p.name.clone(),
                        container: c.name.clone(),
                    },
                    c.init,
                ));
            }
        }
    }
    let wanted = query.split('/').nth(2);
    if let Some(c) = wanted {
        all.retain(|(_, k, _)| k.container == c);
    } else if all.iter().any(|(_, _, init)| !init) {
        all.retain(|(_, k, init)| !init || k.container == query);
    }
    if all.is_empty() {
        return Err(HlError::NotFound {
            data: Default::default(),
            message: format!("'{query}' matches no pod"),
        });
    }
    type Named<'q> = Box<dyn Fn(&(&str, KubeContainer, bool)) -> bool + 'q>;
    let narrow: [Named<'_>; 3] = [
        Box::new(|_| true),
        Box::new(|(w, _, _)| *w == query),
        Box::new(|(_, k, _)| k.container == query),
    ];
    for keep in narrow {
        let mut left = all.iter().filter(|c| keep(c));
        if let (Some(one), None) = (left.next(), left.next()) {
            return Ok(one.1.clone());
        }
    }
    Err(HlError::Ambiguous {
        message: format!(
            "'{query}' matched {} k3s containers; name one as <namespace>/<pod>/<container>",
            all.len()
        ),
        candidates: all
            .iter()
            .map(|(_, k, _)| {
                serde_json::json!({
                    "engine": Engine::Kubernetes,
                    "node": k.node,
                    "service": k.qualified(),
                })
            })
            .collect(),
    })
}

/// The k3s container a `logs` or `inspect` of `service` means, or `None`
/// when it means a Docker one (or nothing), which the caller then resolves as
/// it always did. Names match exactly.
///
/// A name both engines have is ambiguous: `engine` chooses. A k3s node that
/// does not answer is an error only when Docker has no such container
/// either, so "not found" is never said of a node that was not asked.
///
/// # Errors
///
/// [`HlError::Ambiguous`]; [`HlError::NotFound`] when `engine` or a
/// qualified name asks for k3s and it has no such pod; the node's failure.
pub async fn read_target(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    engine: Option<Engine>,
) -> Result<Option<KubeContainer>> {
    let only_kube = engine == Some(Engine::Kubernetes) || service.contains('/');
    if engine == Some(Engine::Docker) {
        return Ok(None);
    }
    if nodes(inv, node).is_empty() {
        return if only_kube {
            Err(invalid(format!(
                "'{service}' asks for a k3s container, and {} (`kubernetes: true` in the inventory)",
                match node {
                    Some(n) => format!("node {n} is no enabled k3s node"),
                    None => "no enabled node runs k3s".to_string(),
                }
            )))
        } else {
            Ok(None)
        };
    }
    let found = search(runner, inv, cfg, node).await;
    let matches = exact(&found.all, service);
    if only_kube {
        return match (matches.is_empty(), found.first) {
            (true, Some(e)) => Err(e),
            _ => resolve(&matches, service).map(Some),
        };
    }
    if matches.is_empty() && found.first.is_none() {
        return Ok(None);
    }
    let docker = match which_with(runner, inv, cfg, service, node, NameMatch::Exact).await {
        Ok(w) => w
            .matches
            .into_iter()
            .filter(|m| !m.container.is_empty())
            .collect(),
        // Another node being down does not hide the pod that was found.
        Err(HlError::Unreachable { .. }) if !matches.is_empty() => Vec::new(),
        Err(e) => return Err(e),
    };
    match (matches.is_empty(), docker.is_empty(), found.first) {
        (true, false, _) => Ok(None),
        (true, true, Some(e)) => Err(e),
        (true, true, None) => Ok(None),
        (false, true, _) => resolve(&matches, service).map(Some),
        (false, false, _) => {
            let mut candidates: Vec<serde_json::Value> = docker
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "engine": Engine::Docker,
                        "node": m.node,
                        "service": m.service,
                        "container": m.container,
                    })
                })
                .collect();
            candidates.extend(matches.iter().map(|m| {
                serde_json::json!({
                    "engine": Engine::Kubernetes,
                    "node": m.node,
                    "service": format!("{}/{}", m.workload.namespace, m.workload.name),
                })
            }));
            Err(HlError::Ambiguous {
                message: format!(
                    "'{service}' runs in Docker and in k3s; pass engine=docker or \
                     engine=kubernetes"
                ),
                candidates,
            })
        }
    }
}

/// [`crate::logs::logs`] over both engines, for the admin.
///
/// # Errors
///
/// As [`crate::logs::logs`], [`read_target`] and [`logs_of`].
pub async fn logs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    loki: Option<&Loki>,
    req: &LogsRequest<'_>,
    engine: Option<Engine>,
) -> Result<LogsResult> {
    if let LogsPlan::Container(plan) = LogsPlan::parse(cfg, inv, req, loki.is_some())?
        && let Some(k) = read_target(runner, inv, cfg, plan.service(), plan.node(), engine).await?
    {
        return logs_of(runner, inv, cfg, &k, &plan).await;
    }
    crate::logs::logs(runner, inv, cfg, caller, loki, req).await
}

/// [`crate::inspect::inspect`] over both engines, for the admin: an
/// `InspectResult` or a [`KubeInspectResult`], as JSON.
///
/// # Errors
///
/// As [`crate::inspect::inspect`], [`read_target`] and [`inspect_of`].
pub async fn inspect(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    service: &str,
    node: Option<&str>,
    engine: Option<Engine>,
) -> Result<serde_json::Value> {
    if let Some(k) = read_target(runner, inv, cfg, service, node, engine).await? {
        return Ok(serde_json::json!(inspect_of(runner, inv, cfg, &k).await?));
    }
    let found = crate::inspect::inspect(runner, inv, cfg, caller, service, node).await?;
    Ok(serde_json::json!(found))
}

fn names(k: &KubeContainer) -> Result<(Namespace, PodName, KubeContainerName)> {
    Ok((
        Namespace::parse(&k.namespace).map_err(bad_name)?,
        PodName::parse(&k.pod).map_err(bad_name)?,
        KubeContainerName::parse(&k.container).map_err(bad_name)?,
    ))
}

fn client_of(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
) -> Result<crate::priv_client::PrivClient> {
    crate::node_ops::node_client(runner, inv, &cfg.deploy_user, node)
}

/// How far back `since` goes from `now`, in whole seconds, rounded up.
fn since_seconds(since: LokiTime, now: SystemTime) -> Result<SinceSeconds> {
    let now_ns = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX));
    let ago = now_ns.saturating_sub(since.at(now_ns));
    let seconds = u64::try_from(ago / 1_000_000_000 + i128::from(ago % 1_000_000_000 > 0))
        .map_err(|_| invalid("since is in the future"))?;
    SinceSeconds::new(seconds.max(1)).map_err(invalid)
}

/// Read the log of `k` (from [`read_target`]) as `plan` asks.
///
/// # Errors
///
/// [`HlError::InvalidInput`] when the plan reads Loki, which holds no k3s
/// logs; the helper's.
pub async fn logs_of(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    k: &KubeContainer,
    plan: &ContainerLogs,
) -> Result<LogsResult> {
    let Some((tail, since)) = plan.node_read() else {
        return Err(invalid(format!(
            "{} runs in k3s, whose logs are read from the node only: pass tail and since (a \
             duration without days, a unix timestamp or a date), and none of until, grep, level, \
             stream or source=loki",
            k.qualified()
        )));
    };
    let since_seconds = since
        .map(|s| LokiTime::parse("since", s))
        .transpose()?
        .map(|s| since_seconds(s, SystemTime::now()))
        .transpose()?;
    let (namespace, pod, container) = names(k)?;
    let params = KubeLogsParams {
        role: Role::Admin,
        namespace,
        pod,
        container,
        tail: LogTail::parse(tail).map_err(|e| invalid(e.to_string()))?,
        since_seconds,
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut sink = LineSink::new(tx).with_total_budget(DOCKER_LOGS_MAX_BYTES);
    let read = client_of(runner, inv, cfg, &k.node)?
        .call_streaming::<KubeLogs>(&params, None, &mut sink)
        .await?;
    sink.finish();
    let truncated = sink.truncated();
    drop(sink);
    let mut lines = Vec::new();
    while let Ok(l) = rx.try_recv() {
        lines.push(l.line);
    }
    Ok(LogsResult {
        service: Some(k.qualified()),
        node: k.node.clone(),
        unit: None,
        source: LogsSource::Kubernetes,
        lines,
        timestamps: Vec::new(),
        truncated: truncated || read.truncated || read.timed_out,
        redactions: read.redactions,
        scrub_incomplete: read.scrub_incomplete,
    })
}

/// Inspect the pod of `k` (from [`read_target`]), every container of it,
/// with env values, conditions and events masked as `homelab_inspect` masks a
/// Docker container's.
///
/// # Errors
///
/// The helper's.
pub async fn inspect_of(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    k: &KubeContainer,
) -> Result<KubeInspectResult> {
    let (namespace, pod, _) = names(k)?;
    let mut detail = client_of(runner, inv, cfg, &k.node)?
        .call::<KubePod>(&KubePodParams {
            role: Role::Admin,
            namespace,
            pod,
        })
        .await?;
    // No node-policy rule covers a manifest's env: the built-in tests alone.
    let spec = RedactSpec::default();
    let mut env_masked = 0;
    for var in detail.containers.iter_mut().flat_map(|c| &mut c.env) {
        let shown = if var.withheld {
            String::new()
        } else if var.truncated {
            REDACTION_TOKEN.to_string()
        } else {
            mask_env(&var.name, &var.value, &spec)
        };
        if var.withheld || shown != var.value {
            env_masked += 1;
            var.value = shown;
        }
    }
    let texts = detail
        .conditions
        .iter_mut()
        .map(|c| &mut c.message)
        .chain(detail.events.iter_mut().map(|e| &mut e.message));
    for text in texts {
        let (masked, n) = mask_text(text, &spec);
        *text = masked;
        detail.redactions = detail.redactions.saturating_add(n);
    }
    Ok(KubeInspectResult {
        service: k.qualified(),
        node: k.node.clone(),
        engine: Engine::Kubernetes,
        detail,
        env_masked,
    })
}

// ---------------------------------------------------------------------------
// node stats
// ---------------------------------------------------------------------------

/// `system` with what the k3s containers of `node` use, when it runs k3s.
/// Their failure is a field, never the call's.
pub async fn with_stats(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
    system: SystemStatsResult,
) -> NodeStats {
    let mut out = NodeStats::docker_only(system);
    for (_, entry) in nodes(inv, Some(node)) {
        match runner
            .priv_client(&entry.ssh_host, &cfg.deploy_user)
            .call::<KubeStats>(&admin())
            .await
        {
            Ok(mut s) => {
                s.containers
                    .sort_by_key(|c| std::cmp::Reverse(c.memory_bytes));
                out.kubernetes = Some(s.containers);
            }
            Err(e) => out.kubernetes_error = Some(error_chain(&e)),
        }
    }
    out
}

#[cfg(test)]
mod tests;
