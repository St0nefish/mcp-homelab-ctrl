//! The k3s side of the read tools: `which`, `status`, `logs`, `inspect` and
//! node stats on a node whose inventory entry says `kubernetes: true`.
//!
//! A node may run Docker and k3s side by side. What k3s runs is never turned
//! into a [`ServiceMatch`]: it travels in its own types and its own result
//! fields, so every operation that resolves a Docker target (compose, exec,
//! files, removals) cannot be handed a pod.
//!
//! A k3s name is matched as a namespace or a workload, then a pod, then a
//! container; a read of one container takes the workload before the namespace
//! of the same name. `<namespace>/<workload or pod>[/<container>]` names one
//! exactly, and is never a Docker name.
//!
//! Who a read is for is its [`Scope`]: the admin, or a tenant with the
//! namespaces its grant names on each node. A node outside the scope is not
//! asked, and the helper answers for the tenant's namespaces alone.
//!
//! [`write`] holds the operations that change a cluster.
//!
//! [`ServiceMatch`]: crate::types::ServiceMatch

pub mod scaffold;
pub mod secrets;
pub mod write;

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use hlctrl_priv::proto::ErrorKind;
use hlctrl_priv::proto::docker_ops::LogTail;
use hlctrl_priv::proto::kube_ops::{
    KubeContainerName, KubeContainerStats, KubeList, KubeListResult, KubeLogs, KubeLogsParams,
    KubeNameError, KubeParams, KubePod, KubePodParams, KubeStats, Namespace, PodDetail, PodName,
    PodRow, SinceSeconds,
};
use hlctrl_priv::proto::kube_write::{KubeRole, KubeTenant};
use hlctrl_priv::proto::system_ops::SystemStatsResult;

use crate::caller::CallerRole;
use crate::config::Config;
use crate::discovery::{NameMatch, which_with};
use crate::error::{HlError, Result, error_chain};
use crate::explore::Relation;
use crate::files::redact::{REDACTION_TOKEN, RedactSpec, mask_env, mask_text};
use crate::inventory::{Inventory, NodeEntry};
use crate::logs::{ContainerLogs, DOCKER_LOGS_MAX_BYTES, LogsPlan, LogsRequest};
use crate::loki::{Loki, LokiTime, Selector};
use crate::ssh::SshRunner;
use crate::stream_lines::{LineSink, StreamLine};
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
    /// Its own id; empty for what the helper does not list itself.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uid: String,
    /// Every pod it asks for is ready and made from its current template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled: Option<bool>,
    /// As [`PodRow::privileged`], of the pods it would make.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub privileged: bool,
    pub pods: Vec<PodRow>,
}

impl KubeWorkload {
    /// `<namespace>/<name>`.
    pub fn qualified(&self) -> String {
        format!("{}/{}", self.namespace, self.name)
    }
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
    /// The workload the pod belongs to, as [`KubeWorkload`] names it.
    pub kind: String,
    pub workload: String,
    pub pod: String,
    pub container: String,
    /// The pod's own id.
    pub uid: String,
    /// A command in it reaches past its namespace.
    pub privileged: bool,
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

/// Who a k3s operation runs for, on each node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    Admin,
    /// What a grant names: a node it leaves out is not looked at.
    Tenant(BTreeMap<String, KubeTenant>),
}

impl Scope {
    /// The role on `node`, `None` when it is out of scope.
    pub fn role(&self, node: &str) -> Option<KubeRole> {
        match self {
            Scope::Admin => Some(KubeRole::Admin),
            Scope::Tenant(nodes) => nodes.get(node).cloned().map(KubeRole::Tenant),
        }
    }

    /// Whether it reaches no node at all.
    pub fn is_empty(&self) -> bool {
        matches!(self, Scope::Tenant(nodes) if nodes.is_empty())
    }
}

/// The enabled k3s nodes in `scope`, or `node` alone when it is one, each with
/// the role on it.
fn nodes<'i>(
    inv: &'i Inventory,
    scope: &Scope,
    node: Option<&str>,
) -> Vec<(&'i str, &'i NodeEntry, KubeRole)> {
    inv.helper_nodes()
        .filter(|(name, e)| e.kubernetes && node.is_none_or(|n| n == *name))
        .filter_map(|(name, e)| Some((name, e, scope.role(name)?)))
        .collect()
}

/// The kind and name of the workload `pod` is shown under.
fn owner_of(pod: &PodRow) -> (String, String) {
    match &pod.workload {
        Some(w) => (w.kind.clone(), w.name.clone()),
        None => ("Pod".to_string(), pod.name.clone()),
    }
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
            uid: w.uid,
            settled: Some(w.settled),
            privileged: w.privileged,
            pods: Vec::new(),
        })
        .collect();
    for pod in list.pods {
        let (kind, name) = owner_of(&pod);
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
                uid: String::new(),
                settled: None,
                privileged: pod.privileged,
                pods: vec![pod],
            }),
        }
    }
    out.sort_by(|a, b| (&a.namespace, &a.name, &a.kind).cmp(&(&b.namespace, &b.name, &b.kind)));
    out
}

pub(crate) const TRUNCATED: &str = "the Kubernetes API held more objects than one listing returns: some \
                         workloads or pods are missing";

/// Every workload of each of `targets`, with its node.
async fn list_all<'i>(
    runner: &dyn SshRunner,
    cfg: &Config,
    targets: Vec<(&'i str, &'i NodeEntry, KubeRole)>,
) -> Vec<(&'i str, Result<(Vec<KubeWorkload>, bool)>)> {
    join_all(targets.into_iter().map(|(name, entry, role)| {
        let client = runner.priv_client(&entry.ssh_host, &cfg.deploy_user);
        async move {
            let got = client.call::<KubeList>(&KubeParams { role }).await;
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
    scope: &Scope,
    node: Option<&str>,
) -> Found {
    let mut out = Found::default();
    for (node, got) in list_all(runner, cfg, nodes(inv, scope, node)).await {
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

/// The workloads `query` names exactly: those of the namespace and those of
/// the name, else by a pod, else by a container. A qualified name's container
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
    let named = whole(&|w| w.namespace == query || w.name == query);
    if !named.is_empty() {
        return named;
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

/// `homelab_which` over both engines: an exact name on either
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
    scope: &Scope,
    query: &str,
    node: Option<&str>,
) -> Result<WhichResult> {
    if nodes(inv, scope, node).is_empty() {
        return which_with(runner, inv, cfg, query, node, NameMatch::Fuzzy).await;
    }
    if query.contains('/') {
        let found = search(runner, inv, cfg, scope, node).await;
        let kubernetes = exact(&found.all, query);
        return finish(query, None, kubernetes, found);
    }
    let (docker, found) = futures::join!(
        which_with(runner, inv, cfg, query, node, NameMatch::Exact),
        search(runner, inv, cfg, scope, node)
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

/// Add what `scope` may see of k3s to a `which` that searched Docker alone.
pub async fn add_which(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    scope: &Scope,
    query: &str,
    node: Option<&str>,
    out: &mut WhichResult,
) {
    if nodes(inv, scope, node).is_empty() {
        return;
    }
    let found = search(runner, inv, cfg, scope, node).await;
    out.kubernetes = exact(&found.all, query);
    if out.kubernetes.is_empty() && out.matches.is_empty() {
        out.kubernetes = fuzzy(&found.all, query);
    }
    for s in found.skipped {
        if !out.skipped.iter().any(|x| x.node == s.node) {
            out.skipped.push(s);
        }
    }
    out.notes.extend(found.notes);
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
#[allow(clippy::too_many_arguments)] // the context of every read here, and the query
pub async fn add_status(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    scope: &Scope,
    node: Option<&str>,
    match_name: Option<&str>,
    all: bool,
    status: &mut StatusResult,
) {
    for (name, got) in list_all(runner, cfg, nodes(inv, scope, node)).await {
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

/// The workloads an unqualified or qualified `query` may mean as the target
/// of one read: [`exact`], except that a namespace never hides the workload
/// the name is. `arm` is the workload `arm` of the namespace `arm`, whatever
/// else runs there and whether or not it has a pod.
fn candidates(all: &[KubeMatch], query: &str) -> Vec<KubeMatch> {
    let own: Vec<KubeMatch> = all
        .iter()
        .filter(|m| m.workload.name == query && m.workload.namespace == query)
        .cloned()
        .collect();
    if own.is_empty() {
        exact(all, query)
    } else {
        own
    }
}

/// The pods of a workload a read may mean: those that run or are about to,
/// when there are any (an evicted or a finished pod stays listed beside its
/// replacement), else the newest.
fn current(pods: &[PodRow]) -> Vec<&PodRow> {
    let over = |p: &&PodRow| {
        matches!(p.phase.as_str(), "Failed" | "Succeeded") || p.status == "Terminating"
    };
    let live: Vec<&PodRow> = pods.iter().filter(|p| !over(p)).collect();
    if live.is_empty() {
        // RFC 3339 in UTC sorts as text.
        pods.iter()
            .max_by(|a, b| a.created_at.cmp(&b.created_at))
            .into_iter()
            .collect()
    } else {
        live
    }
}

/// The one container `query` names among `matches` ([`candidates`]). Several
/// workloads are ambiguous even when only one of them has a pod: what has
/// none may be the one that was meant. Of the workload's pods it is the
/// current one ([`current`]), and of the pod's containers the one a
/// qualified name's last part names, else the only one, else the one named as
/// `query` or the workload. Init containers count only when named.
fn resolve(matches: &[KubeMatch], query: &str) -> Result<KubeContainer> {
    let not_found = |message: String| HlError::NotFound {
        data: Default::default(),
        message,
    };
    let ambiguous = |of: Vec<(&KubeMatch, String)>| HlError::Ambiguous {
        message: format!(
            "'{query}' matches {} things in k3s; name one as <namespace>/<workload or \
             pod>[/<container>]",
            of.len()
        ),
        candidates: of
            .iter()
            .map(|(m, name)| {
                serde_json::json!({
                    "engine": Engine::Kubernetes,
                    "node": m.node,
                    "service": name,
                })
            })
            .collect(),
    };
    let m = match matches {
        [] => return Err(not_found(format!("'{query}' matches no pod"))),
        [one] => one,
        many => {
            return Err(ambiguous(
                many.iter().map(|m| (m, m.workload.qualified())).collect(),
            ));
        }
    };
    let w = &m.workload;
    let pods = current(&w.pods);
    let wanted = query.split('/').nth(2);
    let mut found: Vec<KubeContainer> = Vec::new();
    for p in &pods {
        let named = |n: &str| p.containers.iter().find(|c| c.name == n);
        let app: Vec<_> = p.containers.iter().filter(|c| !c.init).collect();
        let picked = if let Some(c) = wanted {
            named(c).into_iter().collect()
        } else if let Some(c) = named(query) {
            vec![c]
        } else if app.len() == 1 {
            app
        } else if let Some(c) = named(&w.name) {
            vec![c]
        } else {
            app
        };
        found.extend(picked.into_iter().map(|c| KubeContainer {
            node: m.node.clone(),
            namespace: p.namespace.clone(),
            kind: w.kind.clone(),
            workload: w.name.clone(),
            pod: p.name.clone(),
            container: c.name.clone(),
            uid: p.uid.clone(),
            privileged: p.privileged,
        }));
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 if pods.is_empty() => Err(not_found(format!(
            "{} {} on {} has no pod{}",
            w.kind,
            w.qualified(),
            m.node,
            if w.desired == Some(0) {
                ": it is scaled to zero"
            } else {
                ""
            }
        ))),
        0 => Err(not_found(format!("'{query}' matches no container"))),
        _ => Err(ambiguous(
            found.iter().map(|c| (m, c.qualified())).collect(),
        )),
    }
}

/// What a `logs` or `inspect` of a name means ([`read_target`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadTarget {
    /// The k3s container; `None` when the name is Docker's (or nobody's).
    pub pod: Option<KubeContainer>,
    /// What the answer may be missing: a k3s node that could not be asked,
    /// or listed only part of what it runs. For the result's `notes`.
    pub notes: Vec<String>,
}

/// The k3s container a `logs` or `inspect` of `service` means, or `None`
/// when it means a Docker one (or nothing), which the caller then resolves as
/// it always did. Names match exactly.
///
/// A name both engines have is ambiguous: `engine` chooses. A k3s node that
/// does not answer is an error only when Docker has no such container
/// either, so "not found" is never said of a node that was not asked; when
/// Docker has one, the answer is Docker's with a note that k3s may have one
/// too.
///
/// # Errors
///
/// [`HlError::Ambiguous`]; [`HlError::NotFound`] when `engine` or a
/// qualified name asks for k3s and it has no such pod; the node's failure.
pub async fn read_target(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    scope: &Scope,
    service: &str,
    node: Option<&str>,
    engine: Option<Engine>,
) -> Result<ReadTarget> {
    let only_kube = engine == Some(Engine::Kubernetes) || service.contains('/');
    if engine == Some(Engine::Docker) {
        return Ok(ReadTarget::default());
    }
    if nodes(inv, scope, node).is_empty() {
        return if only_kube {
            Err(invalid(format!(
                "'{service}' asks for a k3s container, and {} (`kubernetes: true` in the inventory)",
                match node {
                    Some(n) => format!("node {n} is no enabled k3s node"),
                    None => "no enabled node runs k3s".to_string(),
                }
            )))
        } else {
            Ok(ReadTarget::default())
        };
    }
    let mut found = search(runner, inv, cfg, scope, node).await;
    let matches = candidates(&found.all, service);
    let mut notes = std::mem::take(&mut found.notes);
    notes.extend(
        found
            .skipped
            .iter()
            .map(|s| format!("{}: k3s was not searched: {}", s.node, s.error)),
    );
    let in_kube = |notes| {
        Ok(ReadTarget {
            pod: Some(resolve(&matches, service)?),
            notes,
        })
    };
    if only_kube {
        return match (matches.is_empty(), found.first) {
            (true, Some(e)) => Err(e),
            _ => in_kube(notes),
        };
    }
    if matches.is_empty() && found.first.is_none() {
        return Ok(ReadTarget { pod: None, notes });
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
        (true, true, Some(e)) => Err(e),
        (true, _, _) => Ok(ReadTarget { pod: None, notes }),
        (false, true, _) => in_kube(notes),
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
                    "service": m.workload.qualified(),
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

/// [`crate::logs::logs`] over both engines.
///
/// # Errors
///
/// As [`crate::logs::logs`], [`read_target`] and [`logs_of`].
#[allow(clippy::too_many_arguments)] // the context of every read here, and the query
pub async fn logs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    scope: &Scope,
    caller: CallerRole,
    loki: Option<&Loki>,
    req: &LogsRequest<'_>,
    engine: Option<Engine>,
) -> Result<LogsResult> {
    let mut notes = Vec::new();
    if let LogsPlan::Container(plan) = LogsPlan::parse(cfg, inv, req, loki.is_some())? {
        let t = read_target(runner, inv, cfg, scope, plan.service(), plan.node(), engine).await?;
        notes = t.notes;
        if let Some(k) = t.pod {
            let mut r = logs_of(runner, inv, cfg, scope, loki, &k, &plan).await?;
            r.notes.extend(notes);
            return Ok(r);
        }
    }
    let mut r = crate::logs::logs(runner, inv, cfg, caller, loki, req).await?;
    r.notes.extend(notes);
    Ok(r)
}

/// [`crate::inspect::inspect`] over both engines: an
/// `InspectResult` or a [`KubeInspectResult`], as JSON ([`with_notes`]).
///
/// # Errors
///
/// As [`crate::inspect::inspect`], [`read_target`] and [`inspect_of`].
#[allow(clippy::too_many_arguments)] // the context of every read here, and the query
pub async fn inspect(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    scope: &Scope,
    caller: CallerRole,
    service: &str,
    node: Option<&str>,
    engine: Option<Engine>,
) -> Result<serde_json::Value> {
    let t = read_target(runner, inv, cfg, scope, service, node, engine).await?;
    if let Some(k) = t.pod {
        return Ok(with_notes(
            &inspect_of(runner, inv, cfg, scope, &k).await?,
            t.notes,
        ));
    }
    let found = crate::inspect::inspect(runner, inv, cfg, caller, service, node).await?;
    Ok(with_notes(&found, t.notes))
}

/// An inspect result as JSON, with what its resolution could not see as
/// `notes` (omitted when empty).
pub fn with_notes(result: &impl Serialize, notes: Vec<String>) -> serde_json::Value {
    let mut v = serde_json::json!(result);
    if !notes.is_empty() {
        v["notes"] = notes.into();
    }
    v
}

fn names(k: &KubeContainer) -> Result<(Namespace, PodName, KubeContainerName)> {
    Ok((
        Namespace::parse(&k.namespace).map_err(bad_name)?,
        PodName::parse(&k.pod).map_err(bad_name)?,
        KubeContainerName::parse(&k.container).map_err(bad_name)?,
    ))
}

/// The role on a node that is in scope: what resolved a target there.
fn role_on(scope: &Scope, node: &str) -> Result<KubeRole> {
    scope.role(node).ok_or_else(|| HlError::NotFound {
        data: Default::default(),
        message: format!("node {node} is not in this caller's k3s scope"),
    })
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

/// What a Loki read of a pod's container covers: the collector keeps no pod
/// name, since a pod's is used once.
const LOKI_WORKLOAD: &str = "Loki holds the lines of every pod the workload had, not of one pod";
const LOKI_NAMESPACE: &str = "Loki holds the lines of every container of this name in the \
                              namespace, not of one pod";

/// Read the log of `k` (from [`read_target`]) as `plan` asks: from its node,
/// or from Loki for what only Loki serves. kubectl's own words for a read
/// that failed are in the error.
///
/// # Errors
///
/// The helper's; Loki's ([`crate::logs::read_pod_logs`]).
pub async fn logs_of(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    scope: &Scope,
    loki: Option<&Loki>,
    k: &KubeContainer,
    plan: &ContainerLogs,
) -> Result<LogsResult> {
    let Some((tail, since)) = plan.node_read() else {
        let workload = (k.kind == "Deployment").then(|| k.workload.clone());
        let note = if workload.is_some() {
            LOKI_WORKLOAD
        } else {
            LOKI_NAMESPACE
        };
        let selector = Selector::Pod {
            node: k.node.clone(),
            namespace: k.namespace.clone(),
            workload,
            container: k.container.clone(),
        };
        let mut r = crate::logs::read_pod_logs(cfg, loki, plan, &selector).await?;
        r.service = Some(k.qualified());
        r.node.clone_from(&k.node);
        r.notes.push(note.to_string());
        return Ok(r);
    };
    let since_seconds = since
        .map(|s| LokiTime::parse("since", s))
        .transpose()?
        .map(|s| since_seconds(s, SystemTime::now()))
        .transpose()?;
    let (namespace, pod, container) = names(k)?;
    let params = KubeLogsParams {
        role: role_on(scope, &k.node)?,
        namespace,
        pod,
        container,
        tail: LogTail::parse(tail).map_err(|e| invalid(e.to_string()))?,
        since_seconds,
        previous: plan.previous(),
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut sink = LineSink::new(tx).with_total_budget(DOCKER_LOGS_MAX_BYTES);
    let read = client_of(runner, inv, cfg, &k.node)?
        .call_streaming::<KubeLogs>(&params, None, &mut sink)
        .await;
    sink.finish();
    let truncated = sink.truncated();
    drop(sink);
    let mut lines = Vec::new();
    while let Ok(l) = rx.try_recv() {
        lines.push(l);
    }
    let read = read.map_err(|e| said(e, &lines))?;
    Ok(LogsResult {
        service: Some(k.qualified()),
        node: k.node.clone(),
        unit: None,
        source: LogsSource::Kubernetes,
        lines: lines.into_iter().map(|l| l.line).collect(),
        timestamps: Vec::new(),
        truncated: truncated || read.truncated || read.timed_out,
        redactions: read.redactions,
        scrub_incomplete: read.scrub_incomplete,
        notes: Vec::new(),
    })
}

/// `e` with what the failed command printed on stderr: the helper streamed it
/// as output, so its error says only that the command failed.
fn said(e: HlError, lines: &[StreamLine]) -> HlError {
    const KEEP: usize = 5;
    let stderr: Vec<&str> = lines
        .iter()
        .filter(|l| l.is_stderr)
        .map(|l| l.line.as_str())
        .collect();
    match e {
        HlError::Helper { node, mut error }
            if error.kind == ErrorKind::CommandFailed && !stderr.is_empty() =>
        {
            let last = stderr[stderr.len().saturating_sub(KEEP)..].join("\n");
            error.message = format!("{}: {last}", error.message);
            HlError::Helper { node, error }
        }
        e => e,
    }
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
    scope: &Scope,
    k: &KubeContainer,
) -> Result<KubeInspectResult> {
    let (namespace, pod, _) = names(k)?;
    let mut detail = client_of(runner, inv, cfg, &k.node)?
        .call::<KubePod>(&KubePodParams {
            role: role_on(scope, &k.node)?,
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
// path users
// ---------------------------------------------------------------------------

/// A workload whose pods mount a host path that touches a path asked about.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KubeBinding {
    pub namespace: String,
    pub kind: String,
    pub workload: String,
    /// The `hostPath`, as the spec writes it.
    pub source: String,
    pub read_only: bool,
    pub relation: Relation,
}

/// The workloads of `node` whose `hostPath` volumes touch one of `paths`
/// (several spellings of one path), one scaled to zero included; and whether
/// the listing was cut short. A persistent volume, and the template of a
/// CronJob that is not running, are not looked at.
///
/// # Errors
///
/// The helper's.
pub async fn path_users(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    scope: &Scope,
    node: &str,
    paths: &[&str],
) -> Result<(Vec<KubeBinding>, bool)> {
    let list = client_of(runner, inv, cfg, node)?
        .call::<KubeList>(&KubeParams {
            role: role_on(scope, node)?,
        })
        .await?;
    let truncated = list.truncated;
    let of_workloads = list
        .workloads
        .into_iter()
        .map(|w| (w.namespace, w.kind, w.name, w.host_paths));
    let of_pods = list.pods.into_iter().map(|p| {
        let (kind, name) = owner_of(&p);
        (p.namespace, kind, name, p.host_paths)
    });
    let mut out = std::collections::BTreeSet::new();
    for (namespace, kind, workload, mounts) in of_workloads.chain(of_pods) {
        for m in mounts {
            let source = m.path.trim_end_matches('/');
            let source = if source.is_empty() { "/" } else { source };
            let Some(relation) = paths.iter().find_map(|p| Relation::of(source, p)) else {
                continue;
            };
            out.insert(KubeBinding {
                namespace: namespace.clone(),
                kind: kind.clone(),
                workload: workload.clone(),
                source: m.path.clone(),
                read_only: m.read_only,
                relation,
            });
        }
    }
    Ok((out.into_iter().collect(), truncated))
}

/// What a removal's preflight adds on a node that runs k3s: `kubernetes`,
/// the workloads that mount what would go ([`path_users`]), one without a pod
/// included, which no mount on the node shows; and `kubernetes_note` when
/// they could not be looked at, or not all of them. Information, never a
/// blocker.
pub async fn note_path_users(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    scope: &Scope,
    node: &str,
    paths: &[&str],
    body: &mut Value,
) {
    if paths.is_empty() || nodes(inv, scope, Some(node)).is_empty() {
        return;
    }
    let note = match path_users(runner, inv, cfg, scope, node, paths).await {
        Ok((users, truncated)) => {
            if !users.is_empty() {
                body["kubernetes"] = json!(users);
            }
            truncated.then(|| "k3s lists more workloads than were looked at".to_string())
        }
        Err(e) => Some(format!("k3s was not checked: {}", error_chain(&e))),
    };
    if let Some(note) = note {
        body["kubernetes_note"] = json!(note);
    }
}

/// [`note_path_users`] of a ZFS dataset's mountpoint, where the node runs k3s.
pub async fn note_dataset_users(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    scope: &Scope,
    node: &str,
    dataset: &hlctrl_priv::proto::zfs_ops::Dataset,
    body: &mut Value,
) {
    use hlctrl_priv::proto::zfs_ops::{ListDepth, ListView, ZfsDepthN, ZfsList, ZfsListParams};
    if nodes(inv, scope, Some(node)).is_empty() {
        return;
    }
    let listed = async {
        client_of(runner, inv, cfg, node)?
            .call::<ZfsList>(&ZfsListParams {
                root: dataset.clone(),
                depth: ListDepth::Exact(ZfsDepthN::ZERO),
                view: ListView::Mountpoints,
            })
            .await
    };
    match listed.await {
        Ok(l) => {
            let at: Vec<&str> = l
                .rows
                .iter()
                .filter_map(|r| r.mountpoint.as_deref())
                .filter(|m| m.starts_with('/'))
                .collect();
            note_path_users(runner, inv, cfg, scope, node, &at, body).await;
        }
        Err(e) => {
            body["kubernetes_note"] = json!(format!("k3s was not checked: {}", error_chain(&e)));
        }
    }
}

/// [`note_path_users`]' answer in lines, for a terminal.
pub fn path_users_lines(body: &Value) -> Vec<String> {
    let text = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
    let mut out: Vec<String> = body["kubernetes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|u| {
            format!(
                "k3s {} {}/{} mounts {}",
                text(u, "kind"),
                text(u, "namespace"),
                text(u, "workload"),
                text(u, "source")
            )
        })
        .collect();
    if let Some(n) = body["kubernetes_note"].as_str() {
        out.push(n.to_string());
    }
    out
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
    scope: &Scope,
    node: &str,
    system: SystemStatsResult,
) -> NodeStats {
    let mut out = NodeStats::docker_only(system);
    for (_, entry, role) in nodes(inv, scope, Some(node)) {
        match runner
            .priv_client(&entry.ssh_host, &cfg.deploy_user)
            .call::<KubeStats>(&KubeParams { role })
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
