//! Service discovery: `which` and `status`, through each node's helper.
//!
//! Every node is asked with the helper op `docker.ps` (§11.9 of
//! `docs/node-privileged-helper.md`): the helper runs `docker ps`
//! with a fixed template that renders every field through `{{json …}}`, so no
//! container name or label value can forge a column, and returns typed rows.
//! The fuzzy fallback (a substring of an image or a container name) stays on
//! the controller, and a caller that must not get it (a grant principal)
//! asks with [`NameMatch::Exact`].

use std::collections::{BTreeMap, BTreeSet};

use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use hlctrl_priv::proto::ErrorKind;
use hlctrl_priv::proto::docker_ops::{
    ComposeDiscover, ComposeLocate, ContainerName, ContainerRow, DiscoverParams, DockerPs,
    DockerPsParams, ProjectParams, PsFilter,
};
use hlctrl_priv::proto::types::{PathRef, ProjectName, RelPath, ServiceName};

use crate::caller::CallerRole;
use crate::config::Config;
use crate::error::{HlError, Result, SshError, envelope, error_chain};
use crate::inventory::Inventory;
use crate::lifecycle::network_users::{self, NetworkNeeds};
use crate::remote_cmd::validate_identifier;
use crate::ssh::SshRunner;
use crate::types::{
    ContainerInfo, NodeStatus, ServiceMatch, SkippedNode, StatusResult, WhichResult,
};

// ---------------------------------------------------------------------------
// Row helpers
// ---------------------------------------------------------------------------

/// Dedup key: `<node>|<container name>`.
///
/// Container names are unique per host, so this only suppresses a genuinely
/// duplicated row.  It deliberately does NOT key on
/// `com.docker.compose.project.working_dir`: that label is identical for
/// every container in a compose project, so keying on it would discard every
/// service but the first one `docker ps` happened to list — which, since
/// `docker ps` orders most-recently-started first, would change the answer
/// whenever a container restarted.
fn dedup_key(row: &ContainerRow, node: &str) -> String {
    format!("{}|{}", node, row.name)
}

/// The `compose_path` of a match: the `config_files` label as docker wrote
/// it (comma-joined, in label order), else one derived from the node's
/// `docker_root`.
fn compose_path(row: &ContainerRow, docker_root: Option<&str>, queried_service: &str) -> String {
    if let Some(files) = row.config_files.as_ref().filter(|f| !f.is_empty()) {
        return files.join(",");
    }
    let root = match docker_root {
        Some(r) if !r.is_empty() => r,
        _ => return String::new(),
    };
    let dir = row.project.as_deref().unwrap_or(queried_service);
    format!("{root}/{dir}/compose.yaml")
}

/// The service name to surface: compose-service label → project label →
/// container name.
fn resolved_service(row: &ContainerRow) -> String {
    row.service
        .clone()
        .or_else(|| row.project.clone())
        .unwrap_or_else(|| row.name.clone())
}

/// The compose project to surface: project label → resolved service.
///
/// The fallback covers containers that were not started by compose and so
/// carry no project label; for those, project and service collapse to the
/// same name rather than reporting an empty project.
pub fn resolved_project(row: &ContainerRow) -> String {
    row.project.clone().unwrap_or_else(|| resolved_service(row))
}

fn service_match(
    row: &ContainerRow,
    node: &str,
    docker_root: Option<&str>,
    queried: &str,
) -> ServiceMatch {
    ServiceMatch {
        project: resolved_project(row),
        service: resolved_service(row),
        node: node.to_string(),
        container: row.name.clone(),
        state: row.state.clone(),
        status: row.status.clone(),
        image: row.image.clone(),
        compose_path: compose_path(row, docker_root, queried),
        ports: row.ports.clone(),
        root: None,
    }
}

// ---------------------------------------------------------------------------
// docker.ps
// ---------------------------------------------------------------------------

/// List one node's containers through its helper (`docker.ps`).
///
/// A node whose helper reports docker as absent (`unavailable`) has no
/// containers: an empty list, as a `docker ps` that found nothing was before.
/// Every other failure — the node unreachable, the helper unavailable, a
/// helper error — is returned as it is.
pub async fn ps_on_node(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    filter: PsFilter,
    include_stopped: bool,
) -> Result<Vec<ContainerRow>> {
    let params = DockerPsParams {
        filter,
        include_stopped,
    };
    match runner
        .priv_client(host, user)
        .call::<DockerPs>(&params)
        .await
    {
        Ok(rows) => Ok(rows),
        Err(HlError::Helper { error, .. }) if error.kind == ErrorKind::Unavailable => {
            Ok(Vec::new())
        }
        Err(e) => Err(e),
    }
}

/// The exact filters `which` tries, in order: the project label, the service
/// label, the container name. A value one grammar refuses (a project name is
/// lowercase) simply skips that strategy: it cannot match anything there.
fn exact_filters(service: &str) -> Vec<PsFilter> {
    let mut filters = Vec::new();
    if let Ok(p) = ProjectName::parse(service) {
        filters.push(PsFilter::Project(p));
    }
    if let Ok(s) = ServiceName::parse(service) {
        filters.push(PsFilter::Service(s));
    }
    if let Ok(n) = ContainerName::parse(service) {
        filters.push(PsFilter::Name(n));
    }
    filters
}

// ---------------------------------------------------------------------------
// which
// ---------------------------------------------------------------------------

/// How a caller's name is matched against what the nodes report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameMatch {
    /// Exact project label, service label or container name first; failing
    /// all three, a substring of an image or a container name. For a status
    /// filter, a substring of the container name.
    Fuzzy,
    /// Exact project label, service label or container name only; for a
    /// status filter, the whole container name. A name that matches nothing
    /// exactly matches nothing.
    Exact,
}

/// Discover where a service runs, with [`NameMatch::Fuzzy`] matching.
///
/// Fans out across all target nodes, tries three exact filter strategies in
/// order, then falls back to fuzzy substring matching on image/container name.
/// Returns the matches from the nodes that answered, plus `skipped` for the
/// nodes that were unreachable; ambiguity is NOT an error here. Callers that
/// resolve to one target ([`resolve_target`]) use `matches` only.
pub async fn which(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
) -> Result<WhichResult> {
    which_with(runner, inv, cfg, service, node, NameMatch::Fuzzy).await
}

/// [`which`] with the matching mode chosen by the caller. With
/// [`NameMatch::Exact`] the substring fallback is never tried.
pub async fn which_with(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    mode: NameMatch,
) -> Result<WhichResult> {
    which_scoped(runner, inv, cfg, service, node, mode, &|_| true).await
}

/// [`which_with`] asking only the nodes `scope` admits (by inventory name):
/// a node it refuses is never contacted, as if it were not in the inventory's
/// helper nodes. `node`, when given, is still looked up in the inventory
/// first, so a caller that must not learn whether a node exists checks it
/// against its own scope before calling. The result is as [`which`]'s: the
/// matches from the reachable nodes plus `skipped`; callers that resolve to
/// one target use `matches` only.
pub async fn which_scoped(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    mode: NameMatch,
    scope: &(dyn Fn(&str) -> bool + Sync),
) -> Result<WhichResult> {
    // CE-4: reject service names that start with '-' or contain characters
    // outside [A-Za-z0-9._-] before they reach any node.
    // A bad name is the caller's input, not a transport failure: it is
    // `invalid_input`, not `ssh`.
    validate_identifier("service", service).map_err(|e| match e {
        SshError::Quote(message) => HlError::InvalidInput { message },
        other => HlError::from(other),
    })?;

    // Determine target nodes: the enabled nodes with a helper. A node marked
    // `helper: false` (a firewall) has no containers and no helper, so it is
    // never contacted. A missing `docker_root` does not exclude a node.
    let mut targets: Vec<(&str, _)> = match node {
        Some(name) => match inv.get(name) {
            Some(entry) if entry.enabled && entry.has_helper() => vec![(name, entry)],
            Some(_) => vec![], // disabled or helper-less — treat as empty
            None => {
                return Err(HlError::UnknownNode {
                    node: name.to_string(),
                });
            }
        },
        None => inv.helper_nodes().collect(),
    };
    targets.retain(|(name, _)| scope(name));

    let user = cfg.deploy_user.as_str();
    let mut skips = Skips::default();

    for filter in exact_filters(service) {
        let futs: Vec<_> = targets
            .iter()
            .map(|(name, entry)| {
                let host = entry.ssh_host.as_str();
                let filter = filter.clone();
                async move {
                    let rows = ps_on_node(runner, host, user, filter, true).await;
                    (*name, entry, rows)
                }
            })
            .collect();

        let mut seen_keys: Vec<String> = Vec::new();
        let mut matches: Vec<ServiceMatch> = Vec::new();
        for (node_name, entry, rows) in join_all(futs).await {
            let rows = match rows {
                Ok(rows) => rows,
                Err(e) => {
                    skips.absorb(node_name, e)?;
                    continue;
                }
            };
            for row in &rows {
                let key = dedup_key(row, node_name);
                if seen_keys.contains(&key) {
                    continue;
                }
                seen_keys.push(key);
                matches.push(service_match(
                    row,
                    node_name,
                    entry.docker_root.as_deref(),
                    service,
                ));
            }
        }
        targets.retain(|(name, _)| !skips.has(name));

        if !matches.is_empty() {
            return skips.finish(service, matches);
        }
    }

    // No container carries the name. A project defined on disk but never
    // started has none, yet the helper knows it: ask it, exactly by name.
    let defined = defined_projects(runner, &targets, user, service).await?;
    let mut defined_matches = Vec::new();
    for (node_name, outcome) in defined {
        match outcome {
            Ok(Defined::Yes(m, note)) => {
                defined_matches.push(*m);
                skips.notes.extend(note);
            }
            Ok(Defined::No) => {}
            Ok(Defined::Unknown(note, e)) => {
                skips.notes.push(note);
                skips.lookup_failed.get_or_insert(e);
            }
            Err(e) => skips.absorb(node_name, e)?,
        }
    }
    targets.retain(|(name, _)| !skips.has(name));
    if !defined_matches.is_empty() {
        return skips.finish(service, defined_matches);
    }

    if mode == NameMatch::Exact {
        return skips.finish(service, Vec::new());
    }

    // Fuzzy fallback: every container, substring match on image or name.
    let q = service.to_lowercase();
    let futs: Vec<_> = targets
        .iter()
        .map(|(name, entry)| {
            let host = entry.ssh_host.as_str();
            async move {
                let rows = ps_on_node(runner, host, user, PsFilter::All, true).await;
                (*name, entry, rows)
            }
        })
        .collect();

    let mut seen_keys: Vec<String> = Vec::new();
    let mut matches: Vec<ServiceMatch> = Vec::new();
    for (node_name, entry, rows) in join_all(futs).await {
        let rows = match rows {
            Ok(rows) => rows,
            Err(e) => {
                skips.absorb(node_name, e)?;
                continue;
            }
        };
        for row in &rows {
            if !row.image.to_lowercase().contains(&q) && !row.name.to_lowercase().contains(&q) {
                continue;
            }
            let key = dedup_key(row, node_name);
            if seen_keys.contains(&key) {
                continue;
            }
            seen_keys.push(key);
            matches.push(service_match(
                row,
                node_name,
                entry.docker_root.as_deref(),
                service,
            ));
        }
    }

    skips.finish(service, matches)
}

/// The unreachable nodes a [`which_scoped`] search stepped over, and the
/// first transport error, which is the search's error when nothing was found.
/// Only [`HlError::Unreachable`] is absorbed; every other error propagates, so
/// a helper failure is never read as "no such service".
#[derive(Default)]
struct Skips {
    skipped: Vec<SkippedNode>,
    first: Option<HlError>,
    /// What a reachable node could not answer ([`WhichResult::notes`]).
    /// Such a node is not skipped: it stays a target of the later passes.
    notes: Vec<String>,
    /// The first helper failure behind a note: the search's error when
    /// nothing was found, so no caller reads it as "no such service".
    lookup_failed: Option<HlError>,
}

impl Skips {
    /// Record `e` as `node`'s outcome: skipped when it is `Unreachable`,
    /// returned otherwise.
    fn absorb(&mut self, node: &str, e: HlError) -> Result<()> {
        if !matches!(e, HlError::Unreachable { .. }) {
            return Err(e);
        }
        if !self.has(node) {
            self.skipped.push(SkippedNode {
                node: node.to_string(),
                error: error_chain(&e),
            });
        }
        self.first.get_or_insert(e);
        Ok(())
    }

    fn has(&self, node: &str) -> bool {
        self.skipped.iter().any(|s| s.node == node)
    }

    /// The search's result. A search that found nothing while a node could not
    /// be asked fails with that node's error (a named node, or every node,
    /// being down is an error, never "not found"), and so does one that found
    /// nothing while a node's helper failed to say whether it defines the
    /// project (its typed error); otherwise the matches carry the skipped
    /// nodes and the notes.
    fn finish(self, service: &str, matches: Vec<ServiceMatch>) -> Result<WhichResult> {
        match self.first.or(self.lookup_failed) {
            Some(e) if matches.is_empty() => Err(e),
            _ => Ok(WhichResult {
                query: service.to_string(),
                matches,
                kubernetes: Vec::new(),
                skipped: self.skipped,
                notes: self.notes,
            }),
        }
    }
}

/// The `state` of a [`ServiceMatch`] for a project the helper knows from its
/// directory but that has no container.
pub const STATE_ABSENT: &str = "absent";

/// What [`defined_projects`] learnt of one reachable node.
#[derive(Debug)]
enum Defined {
    /// The node defines the project: one container-less match, and a note
    /// when its compose path stayed root-relative.
    Yes(Box<ServiceMatch>, Option<String>),
    /// The node's helper says it does not (`not_found`, or no docker).
    No,
    /// The helper failed to say (a refusal, an internal failure): not
    /// counted as defining it, and said so (the note); the failure is kept
    /// whole for a search that finds nothing.
    Unknown(String, HlError),
}

/// The nodes among `targets` whose helper defines compose project `service`
/// (`compose.locate`), as one container-less match each. Exact name only: a
/// name outside the project grammar matches nothing, and a node whose helper
/// answers `not_found` (or has no docker) does not define it. A transport
/// failure is returned with its node, so an unreachable node is not read as
/// "no such project"; any other failure of the helper is [`Defined::Unknown`],
/// so one node's refusal does not fail the whole search. The match's compose
/// path is made absolute with the node policy's root path (the helper names
/// it beneath a root); when the policy cannot be read it stays root-relative,
/// with a note.
async fn defined_projects<'a>(
    runner: &dyn SshRunner,
    targets: &[(&'a str, &crate::inventory::NodeEntry)],
    user: &str,
    service: &str,
) -> Result<Vec<(&'a str, Result<Defined>)>> {
    let Ok(project) = ProjectName::parse(service) else {
        return Ok(Vec::new());
    };
    let futs = targets.iter().map(|(name, entry)| {
        let client = runner.priv_client(entry.ssh_host.as_str(), user);
        let params = ProjectParams {
            project: project.clone(),
        };
        let project_name = project.as_str().to_string();
        async move {
            let outcome: Result<Defined> = async {
                let located = match client.call::<ComposeLocate>(&params).await {
                    Ok(l) => l,
                    Err(HlError::NotFound { .. }) => return Ok(Defined::No),
                    Err(HlError::Helper { error, .. }) if error.kind == ErrorKind::Unavailable => {
                        return Ok(Defined::No);
                    }
                    Err(e @ HlError::Unreachable { .. }) => return Err(e),
                    Err(e) => {
                        let note = format!(
                            "{name}: whether it defines project {project_name} could not be \
                             read, so it is not listed: {e}"
                        );
                        return Ok(Defined::Unknown(note, e));
                    }
                };
                let (policy, note) = match client.policy().await {
                    Ok(p) => (Some(p), None),
                    Err(e @ HlError::Unreachable { .. }) => return Err(e),
                    Err(e) => (
                        None,
                        Some(format!(
                            "{name}: the compose path of project {project_name} is root-relative: \
                             the node policy that gives the root's path could not be read: {e}"
                        )),
                    ),
                };
                let mut paths = Vec::with_capacity(located.files.len());
                for f in &located.files {
                    let rel =
                        RelPath::parse(&format!("{}/{}", located.dir.rel, f)).map_err(|e| {
                            HlError::InvalidInput {
                                message: e.to_string(),
                            }
                        })?;
                    let r = PathRef {
                        root: located.dir.root.clone(),
                        rel,
                    };
                    paths.push(
                        policy
                            .as_ref()
                            .and_then(|p| p.abs_path(&r))
                            .unwrap_or_else(|| r.to_string()),
                    );
                }
                let m = ServiceMatch {
                    project: project_name.clone(),
                    service: project_name,
                    node: (*name).to_string(),
                    container: String::new(),
                    state: STATE_ABSENT.to_string(),
                    status: String::new(),
                    image: String::new(),
                    compose_path: paths.join(","),
                    ports: Vec::new(),
                    root: Some(located.dir.root.to_string()),
                };
                Ok(Defined::Yes(Box::new(m), note))
            }
            .await;
            (*name, outcome)
        }
    });
    Ok(join_all(futs).await)
}

/// Every container of compose project `project` on `node`, stopped ones
/// included, by its project label (`docker.ps`'s exact project filter): one
/// match each, whose `service` is its compose service. A node with docker
/// absent has none.
pub async fn project_containers(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
    project: &str,
) -> Result<Vec<ServiceMatch>> {
    let entry = inv.get(node).ok_or_else(|| HlError::UnknownNode {
        node: node.to_string(),
    })?;
    let name = ProjectName::parse(project).map_err(|e| HlError::InvalidInput {
        message: format!("project '{project}': {e}"),
    })?;
    let rows = ps_on_node(
        runner,
        &entry.ssh_host,
        &cfg.deploy_user,
        PsFilter::Project(name),
        true,
    )
    .await?;
    Ok(rows
        .iter()
        .filter(|row| row.project.as_deref() == Some(project))
        .map(|row| service_match(row, node, entry.docker_root.as_deref(), project))
        .collect())
}

/// The policy root of every compose project on `node`, as its helper
/// enumerates them (`compose.discover`: the probes of its `projects` roots
/// and its containers' labels), keyed by project name. A name the helper
/// finds in more than one root is left out: which one it denotes is not
/// known, so it is in none. A node that is disabled or has no helper is not
/// asked and has none, as a scan skips it; a node with docker absent
/// (`unavailable`) has none; every other failure is returned as it is.
pub async fn project_roots(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
) -> Result<BTreeMap<String, String>> {
    let entry = inv.get(node).ok_or_else(|| HlError::UnknownNode {
        node: node.to_string(),
    })?;
    if !(entry.enabled && entry.has_helper()) {
        return Ok(BTreeMap::new());
    }
    let found = match runner
        .priv_client(&entry.ssh_host, &cfg.deploy_user)
        .call::<ComposeDiscover>(&DiscoverParams { root: None })
        .await
    {
        Ok(found) => found,
        Err(HlError::Helper { error, .. }) if error.kind == ErrorKind::Unavailable => {
            return Ok(BTreeMap::new());
        }
        Err(e) => return Err(e),
    };
    let mut roots: BTreeMap<String, Option<String>> = BTreeMap::new();
    for p in found.projects {
        let root = p.root.to_string();
        roots
            .entry(p.project.to_string())
            .and_modify(|held| {
                if held.as_deref() != Some(root.as_str()) {
                    *held = None;
                }
            })
            .or_insert(Some(root));
    }
    Ok(roots
        .into_iter()
        .filter_map(|(project, root)| root.map(|r| (project, r)))
        .collect())
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

/// Query container status across nodes.
///
/// Returns `Err(HlError::UnknownNode)` when `node` names a node that is not
/// present (or not enabled) in the inventory — mirrors the `which()` contract.
/// Unreachable *known* nodes produce a `NodeStatus { reachable: false, error: Some(...) }`
/// entry rather than failing at the top level.
///
/// Only nodes with a helper are asked: a node marked `helper: false` is never
/// contacted and has no entry (a `node` naming one yields no entries).
pub async fn status(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: Option<&str>,
    match_name: Option<&str>,
    include_all: bool,
) -> Result<StatusResult> {
    status_with(
        runner,
        inv,
        cfg,
        node,
        match_name,
        include_all,
        StatusScope {
            mode: NameMatch::Fuzzy,
            node: &|_| true,
            container: &|_, _| true,
        },
    )
    .await
}

/// Which nodes and containers a [`status_with`] call reports, and how
/// `match_name` is matched.
pub struct StatusScope<'a> {
    /// [`NameMatch::Fuzzy`]: `match_name` is a substring of the container
    /// name. [`NameMatch::Exact`]: it is the whole name.
    pub mode: NameMatch,
    /// Whether a node (by inventory name) is asked at all. A node it refuses
    /// is never contacted and has no entry.
    pub node: &'a (dyn Fn(&str) -> bool + Sync),
    /// Whether a container row of a node (by inventory name) is reported.
    pub container: &'a (dyn Fn(&str, &ContainerRow) -> bool + Sync),
}

/// [`status`] restricted to a [`StatusScope`].
pub async fn status_with(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: Option<&str>,
    match_name: Option<&str>,
    include_all: bool,
    scope: StatusScope<'_>,
) -> Result<StatusResult> {
    let user = cfg.deploy_user.as_str();
    let name_matches = |name: &str| match (match_name, scope.mode) {
        (None, _) => true,
        (Some(m), NameMatch::Fuzzy) => name.contains(m),
        (Some(m), NameMatch::Exact) => name == m,
    };

    let mut targets: Vec<(&str, _)> = match node {
        // CD-7: an unknown or disabled node is an explicit error, not a
        // silent empty result that the operator reads as "success". This
        // differs from `which_scoped`, which treats a disabled node as
        // contributing no matches: only status raises for a disabled node.
        Some(name) => match inv.get(name) {
            Some(entry) if entry.enabled && entry.has_helper() => vec![(name, entry)],
            Some(entry) if entry.enabled => vec![], // helper-less: nothing to ask
            _ => {
                return Err(HlError::UnknownNode {
                    node: name.to_string(),
                });
            }
        },
        None => inv.helper_nodes().collect(),
    };
    targets.retain(|(name, _)| (scope.node)(name));

    let name_matches = &name_matches;
    let keep = scope.container;
    let futs: Vec<_> = targets
        .iter()
        .map(|(node_name, entry)| {
            let host = entry.ssh_host.as_str();
            async move {
                match ps_on_node(runner, host, user, PsFilter::All, include_all).await {
                    Ok(rows) => {
                        let containers: Vec<ContainerInfo> = rows
                            .into_iter()
                            .filter(|row| name_matches(&row.name) && keep(node_name, row))
                            .map(|row| ContainerInfo {
                                name: row.name,
                                image: row.image,
                                state: row.state,
                                status: row.status,
                                ports: row.ports,
                            })
                            .collect();
                        NodeStatus {
                            node: node_name.to_string(),
                            reachable: true,
                            containers: Some(containers),
                            error: None,
                            kubernetes: None,
                            kubernetes_error: None,
                        }
                    }
                    Err(e) => NodeStatus {
                        node: node_name.to_string(),
                        reachable: false,
                        containers: None,
                        // The edge for a per-node failure: a down node's
                        // `Display` alone omits why (resolution, refusal, key
                        // rejection).
                        error: Some(error_chain(&e)),
                        kubernetes: None,
                        kubernetes_error: None,
                    },
                }
            }
        })
        .collect();

    let nodes = join_all(futs).await;
    Ok(StatusResult { nodes })
}

// ---------------------------------------------------------------------------
// resolve_target
// ---------------------------------------------------------------------------

/// Resolve a list of `which` matches to exactly one **location**.
///
/// A location is a `(node, compose_path)` pair — i.e. one compose project on
/// one node.  Every container in a multi-service project shares a location, so
/// they collapse to a single target rather than reading as ambiguous: the
/// callers of this function (`compose_read`, the `file_*` and `secret_*`
/// resolvers, the CLI's single-service compose path) consume only `node`,
/// `project` and `compose_path`, which are identical across those containers.
/// Forcing a disambiguation there would not change the answer.
///
/// Callers needing one specific *container* must use [`resolve_container`]
/// instead: the match returned here is one representative of its location, so
/// its `service`, `container`, `state`, `status`, `image` and `ports` describe
/// that representative alone.
///
/// - Optionally filter by node name first.
/// - 0 matches → `Err(HlError::NotFound)`
/// - all matches in one location → `Ok(representative)`
/// - 2+ distinct locations → `Err(HlError::Ambiguous)`
pub fn resolve_target(matches: Vec<ServiceMatch>, node: Option<&str>) -> Result<ServiceMatch> {
    let filtered: Vec<ServiceMatch> = match node {
        Some(n) => matches.into_iter().filter(|m| m.node == n).collect(),
        None => matches,
    };

    if filtered.is_empty() {
        return Err(HlError::NotFound {
            data: Default::default(),
            message: "no matching service found".to_string(),
        });
    }

    // Group into locations, preserving first-seen order so the error lists
    // candidates deterministically.
    //
    // An empty `compose_path` means the location is UNKNOWN — the container
    // carries no `config_files` label and the node has no `docker_root` to
    // derive one from.  Two unknowns are not the same place, so they must never
    // group: doing so would silently collapse unrelated containers into one
    // target, which is the failure this whole resolver exists to prevent.  Give
    // each such match its own location, keyed by its container name.
    let mut locations: Vec<(String, String, Vec<ServiceMatch>)> = Vec::new();
    for m in filtered {
        let groupable = !m.compose_path.is_empty();
        match locations
            .iter_mut()
            .find(|(n, p, _)| groupable && *n == m.node && *p == m.compose_path)
        {
            Some((_, _, group)) => group.push(m),
            None => locations.push((m.node.clone(), m.compose_path.clone(), vec![m])),
        }
    }

    if locations.len() > 1 {
        let candidates: Vec<serde_json::Value> = locations
            .iter()
            .map(|(node, compose_path, group)| {
                serde_json::json!({
                    "node": node,
                    "project": group[0].project,
                    "compose_path": compose_path,
                })
            })
            .collect();
        return Err(HlError::Ambiguous {
            message: format!("service matched {} locations", locations.len()),
            candidates,
        });
    }

    let (_, _, group) = locations.into_iter().next().expect("non-empty above");
    Ok(pick_representative(group))
}

/// Choose one match to stand for a whole location.
///
/// Deterministic by construction — never positional.  `docker ps` returns
/// most-recently-started first, so picking by position would change the answer
/// when a container restarted.  Prefers the container whose service name equals
/// its project (the "main" service of a project, e.g. `traefik` in project
/// `traefik`), and otherwise takes the lexicographically smallest service name.
fn pick_representative(group: Vec<ServiceMatch>) -> ServiceMatch {
    group
        .into_iter()
        .min_by(|a, b| {
            let a_main = a.service != a.project;
            let b_main = b.service != b.project;
            a_main
                .cmp(&b_main)
                .then_with(|| a.service.cmp(&b.service))
                .then_with(|| a.container.cmp(&b.container))
        })
        .expect("group is never empty")
}

// ---------------------------------------------------------------------------
// how a name matched
// ---------------------------------------------------------------------------

/// How a caller's name matched the location [`resolve_target`] resolved it to.
///
/// A compose verb that can act on one service has to know whether the caller
/// named the project or one thing inside it: `rm web` of project `myapp` means
/// `web`, and running it on the whole project instead silently widens what was
/// asked. This is that distinction, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchedAs {
    /// The name was the compose project's own label.
    Project,
    /// The name was one service's compose label.
    Service,
    /// The name was a container's name.
    Container,
}

/// How a compose call's name matched, and what the call was narrowed to: the
/// `target` object of a `homelab_compose_remove` answer, and the CLI's echo of
/// the same. Both ingress paths render this one value, so they cannot drift.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetMatch {
    /// The compose project the call resolved to.
    pub project: String,
    /// How the caller's name matched it.
    pub matched_as: MatchedAs,
    /// The services the call ran on because the name narrowed it. Absent when
    /// it ran on the whole project, or on the services the caller named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub narrowed_to: Option<Vec<String>>,
}

impl TargetMatch {
    /// The echo of a call named `query` that resolved to `m` and ran on
    /// `narrowed_to` (`None`: the whole project, or the caller's own list).
    pub fn new(query: &str, m: &ServiceMatch, narrowed_to: Option<Vec<String>>) -> Self {
        Self {
            project: m.project.clone(),
            matched_as: matched_as(query, m),
            narrowed_to,
        }
    }
}

/// How `query` matched `m`, the location its matches resolved to.
///
/// [`which`] tries the project label, then the service label, then the
/// container name, so a name that equals the project label matched as the
/// project even when the project also holds a service of that name. A name
/// that equals none of the three reached `m` through the fuzzy fallback (a
/// substring of an image or a container name): it named something inside the
/// project rather than the project, so it is read as naming that service and a
/// verb that can narrow never widens a fuzzy alias to the whole project.
pub fn matched_as(query: &str, m: &ServiceMatch) -> MatchedAs {
    if query == m.project {
        MatchedAs::Project
    } else if query == m.container {
        MatchedAs::Container
    } else {
        MatchedAs::Service
    }
}

/// The compose services a `rm` must be narrowed to, or `None` when it runs on
/// the whole project.
///
/// `Some` only when the caller named one service or one container rather than
/// the project and named no `services` of its own: `docker compose rm -f` then
/// gets exactly that service, so `hlctrl compose rm web` and
/// `homelab_compose_remove` `rm` of `web` remove `web`'s stopped containers
/// and not the whole project's. A caller's own `services` list always wins,
/// and a name that is the project's own leaves the run on the whole project.
///
/// Call it for `rm` only: `down` and `rmi` act on the whole project and refuse
/// `services`, and a lifecycle verb of `homelab_compose` is unchanged.
pub fn narrow_rm_services(
    query: &str,
    m: &ServiceMatch,
    caller_services: &[String],
) -> Option<Vec<String>> {
    if !caller_services.is_empty() {
        return None;
    }
    match matched_as(query, m) {
        MatchedAs::Project => None,
        MatchedAs::Service | MatchedAs::Container => Some(vec![m.service.clone()]),
    }
}

// ---------------------------------------------------------------------------
// what a compose removal would do
// ---------------------------------------------------------------------------

/// A compose removal verb a preflight can report on. The three verbs differ in
/// what they take, so the report is built from which of these it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOp {
    /// `docker compose down`: the project's containers and its networks.
    Down,
    /// `docker compose rm -f`: the project's stopped containers only.
    Rm,
    /// `docker compose down --rmi all`: its containers, networks and images.
    Rmi,
}

impl RemoveOp {
    /// The verb's name, as the tools and the CLI name it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Down => "down",
            Self::Rm => "rm",
            Self::Rmi => "rmi",
        }
    }

    /// Whether the verb takes running containers (`down`, `rmi`) rather than
    /// leaving them where they are (`rm`).
    fn stops_running(self) -> bool {
        !matches!(self, Self::Rm)
    }

    /// Whether the verb removes the project's own networks.
    fn removes_networks(self) -> bool {
        !matches!(self, Self::Rm)
    }

    /// Whether the verb removes images of the project's services.
    fn removes_images(self) -> bool {
        matches!(self, Self::Rmi)
    }

    /// Whether the verb is refused when none of the services it names has a
    /// container: `docker compose rm` of services with nothing to remove
    /// acted on nothing, so the run is not a success. A whole-project verb
    /// never is: an empty project is a clean success.
    fn needs_matching_containers(self) -> bool {
        matches!(self, Self::Rm)
    }
}

/// What a removal would do to one of the project's containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Would {
    /// The removal takes it as it stands: a stopped container of an `rm`, or
    /// any container of a `down` or `rmi` that is already stopped.
    Remove,
    /// `rm` leaves it alone: it removes stopped containers, and this one runs.
    KeepRunning,
    /// `down` or `rmi` stops it first and then removes it.
    StopAndRemove,
}

/// One of the project's containers, and what the removal would do to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainerWould {
    /// The container's name, as the node lists it.
    pub name: String,
    /// Its compose service label.
    pub service: String,
    /// Its state, as the node reports it (`running`, `exited`, …).
    pub state: String,
    /// What the removal would do to it.
    pub would: Would,
}

/// What a compose removal would do, from the reads it does first.
///
/// A preflight changes nothing: it takes no project lock, runs no compose
/// command, asks the admin nothing and writes no changelog entry. It resolves
/// the target exactly as the removal does and then reads the project's
/// containers (`docker.ps`, stopped ones included) and, for a verb that
/// removes networks and an admin, the project's own networks and the node's
/// stopped containers that need one ([`network_users`]).
///
/// A refusal the removal would answer with is in
/// [`would_refuse`](Self::would_refuse), and the preflight itself is not an
/// error: a preflight reports, it does not fail for the thing it is checking.
/// A failure of the reading, or a refusal of the *call* (a malformed request,
/// an op outside a grant, a node that is down, a name that resolves to no
/// project), is still an error.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RemovePreflight {
    /// The node the target resolved to. Absent only when the target did not
    /// resolve at all, which is what `would_refuse` says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// The project the removal would act on; the caller's own `service` when
    /// the target did not resolve.
    pub project: String,
    /// The verb: `down`, `rm` or `rmi`.
    pub operation: String,
    /// How the caller's name matched, and what `rm` narrowed to — the same
    /// echo the removal itself carries. Absent only when the target did not
    /// resolve.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<TargetMatch>,
    /// The project's containers the verb would act on, as the node lists them.
    pub containers: Vec<ContainerWould>,
    /// The images `rmi` would remove, as the node names them on those
    /// containers. Present for `rmi` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub images: Option<Vec<String>>,
    /// The project's own networks `down` or `rmi` would remove. The admin
    /// sees them; a tenant does not, and [`networks_omitted`](Self::networks_omitted)
    /// says so. Absent when the verb removes no networks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub networks: Option<Vec<String>>,
    /// Why [`networks`](Self::networks) is not there: `admin only` for a
    /// tenant, or that the node could not render the project's networks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub networks_omitted: Option<String>,
    /// The stopped containers that need one of those networks and cannot
    /// start once it is gone. A report, never a refusal. The admin's names
    /// them; a tenant's says that other projects' were not checked. Absent
    /// when the verb removes no networks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_users: Option<NetworkNeeds>,
    /// Named and anonymous volumes are kept by all three verbs, always: none
    /// of them passes docker's `-v`. The answer says it rather than leaving it
    /// to be inferred.
    pub volumes: &'static str,
    /// The refusal the real call would answer with, in that refusal's own
    /// envelope. A refusal means nothing would be removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_refuse: Option<Value>,
}

impl RemovePreflight {
    /// The preflight of a target that was refused before anything of it could
    /// be read: it names what the caller asked for and carries the refusal.
    pub fn refused(node: Option<&str>, project: &str, operation: RemoveOp, e: &HlError) -> Self {
        Self {
            node: node.map(str::to_string),
            project: project.to_string(),
            operation: operation.as_str().to_string(),
            target: None,
            containers: Vec::new(),
            images: None,
            networks: None,
            networks_omitted: None,
            stopped_users: None,
            volumes: VOLUMES_KEPT,
            would_refuse: Some(envelope(e)),
        }
    }
}

/// What every compose removal says about volumes: none of the three verbs
/// passes docker's `-v`, so a volume outlives all of them.
pub const VOLUMES_KEPT: &str = "kept";

/// The refusals a preflight reports rather than fails on: the protections the
/// real call raises against the target itself — this server's own project
/// (`self_target`) and a network this server is attached to (`self_network`).
/// Anything else is the preflight's own failure: a name that resolves to no
/// project is `not_found` for the real call too, and stays an error here.
pub fn remove_refusal(e: &HlError) -> Option<Value> {
    match e {
        HlError::SelfTarget { .. } | HlError::SelfNetwork { .. } => Some(envelope(e)),
        _ => None,
    }
}

/// Whether the node's `docker ps` state means the container is up: docker
/// reports a live container as `running`, and a `docker compose rm` leaves
/// anything it did not stop, so `restarting` and `paused` count as up too.
fn container_is_up(state: &str) -> bool {
    matches!(state, "running" | "restarting" | "paused")
}

/// What removing `project` on `node` would do, as `operation` and `services`
/// decide the call: the same reads the removal does first, and nothing else.
/// No lock is taken, no compose command runs, nothing is asked and nothing is
/// logged.
///
/// `services` is the list the run would name — the caller's own, or the one
/// service `rm` narrowed to — and is empty for a whole-project verb. `with`
/// names the other projects on the node the same run removes (none for the
/// tool, which takes one project): their containers go too.
///
/// # Errors
///
/// What the reads fail with, when that failure is not a refusal the removal
/// would itself make: a node that is down, a project name the helper refuses.
/// A refusal the removal would make is in the result's `would_refuse`, and
/// the call is `Ok`.
#[allow(clippy::too_many_arguments)]
pub async fn remove_preflight(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
    project: &str,
    caller: &CallerRole,
    operation: RemoveOp,
    services: &[String],
    target: Option<TargetMatch>,
    with: &BTreeSet<String>,
) -> Result<RemovePreflight> {
    use crate::self_network;

    let entry = inv.get(node).ok_or_else(|| HlError::UnknownNode {
        node: node.to_string(),
    })?;
    let name = ProjectName::parse(project).map_err(|e| HlError::InvalidInput {
        message: format!("project '{project}': {e}"),
    })?;
    // The same listing the run's own no-matching-containers check makes:
    // stopped containers included, because `rm` acts on exactly those.
    let rows = ps_on_node(
        runner,
        &entry.ssh_host,
        &cfg.deploy_user,
        PsFilter::Project(name),
        true,
    )
    .await?;
    let narrows = operation == RemoveOp::Rm && !services.is_empty();
    let targeted: Vec<&ContainerRow> = rows
        .iter()
        .filter(|r| {
            !narrows
                || r.service
                    .as_deref()
                    .is_some_and(|s| services.iter().any(|n| n == s))
        })
        .collect();

    let containers: Vec<ContainerWould> = targeted
        .iter()
        .map(|r| ContainerWould {
            name: r.name.clone(),
            service: r.service.clone().unwrap_or_default(),
            state: r.state.clone(),
            would: match (operation.stops_running(), container_is_up(&r.state)) {
                (true, true) => Would::StopAndRemove,
                (true, false) => Would::Remove,
                (false, true) => Would::KeepRunning,
                (false, false) => Would::Remove,
            },
        })
        .collect();

    let images = operation.removes_images().then(|| {
        let mut seen: Vec<String> = Vec::new();
        for r in &targeted {
            if !seen.contains(&r.image) {
                seen.push(r.image.clone());
            }
        }
        seen
    });

    // A tenant never sees the network list of a project beyond what the
    // container rows give it; the admin sees what `down` would take away.
    let (networks, networks_omitted, stopped_users) = if operation.removes_networks() {
        // The render failed: the preflight cannot say what would go, and says
        // that instead of guessing at an empty list.
        let (own, omitted) = if *caller == CallerRole::Admin {
            let report = self_network::project_networks(runner, inv, cfg, node, project).await;
            let own = network_users::own_networks(report.map_err(|e| error_chain(&e)));
            (own, network_users::NOT_RENDERED)
        } else {
            (Err(String::new()), "admin only")
        };
        let needs = network_users::project_needs(
            runner,
            inv,
            cfg,
            caller,
            node,
            project,
            own.clone(),
            with,
        )
        .await;
        (
            own.as_ref().ok().cloned(),
            own.is_err().then(|| omitted.to_string()),
            Some(needs),
        )
    } else {
        (None, None, None)
    };

    // `rm` of services none of which has a container acted on nothing, and the
    // real run answers `no_matching_containers`; the preflight reports that
    // refusal beside the empty container list it read.
    let would_refuse = if operation.needs_matching_containers() && narrows && containers.is_empty()
    {
        Some(envelope(&HlError::NoMatchingContainers {
            services: services.to_vec(),
        }))
    } else {
        None
    };

    Ok(RemovePreflight {
        node: Some(node.to_string()),
        project: project.to_string(),
        operation: operation.as_str().to_string(),
        target,
        containers,
        images,
        networks,
        networks_omitted,
        stopped_users,
        volumes: VOLUMES_KEPT,
        would_refuse,
    })
}

/// Resolve a list of `which` matches to exactly one **container**.
///
/// For operations that act on a single container rather than on a project —
/// `docker logs` being the motivating case.  Where [`resolve_target`] collapses
/// a project's containers into one target, this one must tell them apart.
///
/// - Optionally filter by node name first.
/// - 0 matches → `Err(HlError::NotFound)`
/// - 1 match → `Ok(match)`
/// - 2+ matches → the single container whose service name equals `query`, if
///   there is exactly one; otherwise `Err(HlError::Ambiguous)`
pub fn resolve_container(
    matches: Vec<ServiceMatch>,
    node: Option<&str>,
    query: &str,
) -> Result<ServiceMatch> {
    // A project the helper defines but that never ran has no container to act on.
    let filtered: Vec<ServiceMatch> = matches
        .into_iter()
        .filter(|m| !m.container.is_empty() && node.is_none_or(|n| m.node == n))
        .collect();

    if filtered.is_empty() {
        return Err(HlError::NotFound {
            data: Default::default(),
            message: "no matching service found".to_string(),
        });
    }
    if filtered.len() == 1 {
        return Ok(filtered.into_iter().next().unwrap());
    }

    // The query named a project holding several services; prefer the service
    // that shares its name, which is the one the caller almost certainly meant.
    let mut named: Vec<ServiceMatch> = filtered
        .iter()
        .filter(|m| m.service == query)
        .cloned()
        .collect();
    if named.len() == 1 {
        return Ok(named.remove(0));
    }

    let candidates: Vec<serde_json::Value> = filtered
        .iter()
        .map(|m| {
            serde_json::json!({
                "node": m.node,
                "service": m.service,
                "container": m.container,
            })
        })
        .collect();
    Err(HlError::Ambiguous {
        message: format!(
            "'{}' matched {} containers; specify one by its service name",
            query,
            filtered.len()
        ),
        candidates,
    })
}

/// The `state` docker reports for a running container.
pub const STATE_RUNNING: &str = "running";

/// Resolve [`NameMatch::Exact`] `which` matches to the one **running**
/// container a `docker exec` runs in.
///
/// The name is resolved to one compose service first, stopped containers
/// included, and only then to that service's running container, so a
/// stopped container is never exchanged for a running sibling of another
/// service:
///
/// - Matches on another node than `node` (when given), and container-less
///   ones (a project that never ran), are dropped.
/// - The candidates are the matches whose service label or container name
///   equals `query`; when there are none (the query named only a project),
///   every match.
/// - Candidates of more than one service (by node, project and service) →
///   `Err(HlError::Ambiguous)`, whether or not they run.
/// - Of that one service's candidates, only those whose `state` is
///   [`STATE_RUNNING`] count: none → `Err(HlError::NotFound)`; more than one
///   (a scaled service) → `Err(HlError::Ambiguous)`. A stopped container of
///   the same service, such as a stale replica, is never a reason for either.
///
/// Every not-found answer, whether nothing matched or what matched is
/// stopped, reads `'<query>' matches no running container`.
pub fn resolve_exec_container(
    matches: Vec<ServiceMatch>,
    node: Option<&str>,
    query: &str,
) -> Result<ServiceMatch> {
    let not_running = || HlError::NotFound {
        data: Default::default(),
        message: format!("'{query}' matches no running container"),
    };
    let present: Vec<ServiceMatch> = matches
        .into_iter()
        .filter(|m| !m.container.is_empty() && node.is_none_or(|n| m.node == n))
        .collect();
    let named = |m: &ServiceMatch| m.service == query || m.container == query;
    let candidates: Vec<ServiceMatch> = if present.iter().any(named) {
        present.into_iter().filter(named).collect()
    } else {
        present
    };
    let Some(first) = candidates.first() else {
        return Err(not_running());
    };
    let same_service = |a: &ServiceMatch, b: &ServiceMatch| {
        (&a.node, &a.project, &a.service) == (&b.node, &b.project, &b.service)
    };
    if !candidates.iter().all(|m| same_service(m, first)) {
        let message = format!(
            "'{query}' names containers of more than one service; specify one by its service \
             or container name, and its node"
        );
        return Err(ambiguous_exec(message, &candidates));
    }
    let mut running: Vec<ServiceMatch> = candidates
        .into_iter()
        .filter(|m| m.state == STATE_RUNNING)
        .collect();
    match running.len() {
        0 => Err(not_running()),
        1 => Ok(running.remove(0)),
        n => {
            let message = format!(
                "'{query}' matched {n} running containers of one service; specify one by its \
                 container name"
            );
            Err(ambiguous_exec(message, &running))
        }
    }
}

fn ambiguous_exec(message: String, matches: &[ServiceMatch]) -> HlError {
    HlError::Ambiguous {
        message,
        candidates: matches
            .iter()
            .map(|m| {
                serde_json::json!({
                    "node": m.node,
                    "service": m.service,
                    "container": m.container,
                    "state": m.state,
                })
            })
            .collect(),
    }
}

/// The one running container `service` names (on `node`) for a `docker
/// exec`: [`NameMatch::Exact`] discovery whoever calls, then
/// [`resolve_exec_container`]. The CLI's path; the MCP server discovers
/// within a grant's scope, also exactly, and resolves the same way.
///
/// # Errors
///
/// As [`which_with`] and [`resolve_exec_container`].
pub async fn exec_container(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
) -> Result<ServiceMatch> {
    let w = which_with(runner, inv, cfg, service, node, NameMatch::Exact).await?;
    resolve_exec_container(w.matches, node, service)
}

/// Whether the compose project named exactly `project` exists on `node`:
/// the project's location when it does, `None` when it is gone.
///
/// For the "is the project gone" probe of a baseline removal. The name is
/// matched as a project label only ([`NameMatch::Exact`], then the match's
/// `project` must equal the name): another project's service, container or
/// image that carries the name does not make a gone project exist, and
/// never makes it ambiguous. `node` is asked alone.
///
/// # Errors
///
/// [`HlError::Unreachable`] when `node` could not be asked (a node that was
/// skipped is never read as "the project is gone"), [`HlError::UnknownNode`],
/// [`HlError::InvalidInput`] for a name that is no identifier,
/// [`HlError::Ambiguous`] for a project at two locations, and any other
/// failure of the search as it came.
pub async fn locate_project_exact(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    project: &str,
    node: &str,
) -> Result<Option<ServiceMatch>> {
    let found = which_with(runner, inv, cfg, project, Some(node), NameMatch::Exact).await?;
    if let Some(s) = found.skipped.iter().find(|s| s.node == node) {
        return Err(HlError::Unreachable {
            node: node.to_string(),
            message: s.error.clone(),
            outcome_unknown: false,
        });
    }
    let own: Vec<ServiceMatch> = found
        .matches
        .into_iter()
        .filter(|m| m.project == project)
        .collect();
    match resolve_target(own, Some(node)) {
        Ok(m) => Ok(Some(m)),
        Err(HlError::NotFound { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Inventory;
    use crate::priv_client::testing::FakeHelper;
    use crate::test_nodes::Nodes;
    use hlctrl_priv::proto::HelperError;
    use hlctrl_priv::proto::docker_ops::{
        ComposeNetworks, DockerNetworks, LocateResult, NetworkMember, NetworkRow, NetworkSpec,
        NetworksReport, NetworksResult, ProjectNetwork, ProjectSource,
    };
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::types::RootName;

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// Two-node inventory: "nodeA" (ssh: nodea.host, docker_root: /data/docker)
    /// and "nodeB" (ssh: nodeb.host, docker_root: /srv/docker), both enabled.
    const INV_YAML: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        enabled: true
    nodeB:
        ssh_host: nodeb.host
        ssh_user: bob
        docker_root: /srv/docker
        enabled: true
"#;

    fn test_inv() -> Inventory {
        Inventory::from_str(INV_YAML).expect("fixture must parse")
    }

    fn test_cfg() -> Config {
        Config::with_state_root("/data/homelab-state")
    }

    /// One `docker.ps` row. Empty strings are absent labels.
    fn row(
        name: &str,
        image: &str,
        config_files: &str,
        project: &str,
        service: &str,
        ports: &[&str],
    ) -> ContainerRow {
        let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
        ContainerRow {
            id: format!("{:0>64}", name.len()),
            name: name.to_string(),
            state: "running".to_string(),
            status: "Up 1 day".to_string(),
            image: image.to_string(),
            project: opt(project),
            service: opt(service),
            working_dir: None,
            config_files: opt(config_files).map(|f| f.split(',').map(str::to_string).collect()),
            ports: ports.iter().map(|p| (*p).to_string()).collect(),
        }
    }

    /// A helper whose `docker.ps` answers with `rows_for(filter)`.
    fn ps_helper(
        rows_for: impl Fn(&PsFilter) -> Vec<ContainerRow> + Send + Sync + 'static,
    ) -> FakeHelper {
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(move |p| Ok(rows_for(&p.filter)));
        h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no project")));
        h
    }

    fn is_project(f: &PsFilter, name: &str) -> bool {
        matches!(f, PsFilter::Project(p) if p.as_str() == name)
    }

    fn empty() -> FakeHelper {
        ps_helper(|_| Vec::new())
    }

    /// A project's containers, by its label, each with its compose service;
    /// a node outside the inventory is `unknown_node`.
    #[tokio::test]
    async fn project_containers_lists_every_service_of_the_project() {
        let a = ps_helper(|f| {
            if is_project(f, "authelia") {
                vec![
                    row(
                        "authelia",
                        "a",
                        "/d/authelia/c.yaml",
                        "authelia",
                        "authelia",
                        &[],
                    ),
                    row(
                        "authelia-whoami",
                        "w",
                        "/d/authelia/c.yaml",
                        "authelia",
                        "whoami",
                        &[],
                    ),
                ]
            } else {
                vec![]
            }
        });
        let runner = Nodes::new().up("nodea.host", a.clone());
        let found = project_containers(&runner, &test_inv(), &test_cfg(), "nodeA", "authelia")
            .await
            .unwrap();
        let pairs: Vec<(&str, &str)> = found
            .iter()
            .map(|m| (m.service.as_str(), m.container.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [("authelia", "authelia"), ("whoami", "authelia-whoami")]
        );
        assert!(
            found
                .iter()
                .all(|m| m.project == "authelia" && m.node == "nodeA")
        );
        let err = project_containers(&runner, &test_inv(), &test_cfg(), "nodeZ", "authelia")
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::UnknownNode { .. }), "{err:?}");
    }

    // -----------------------------------------------------------------------
    // locate_project_exact
    // -----------------------------------------------------------------------

    /// A gone project whose name another project's service (and container)
    /// carries is gone: only the project label counts. A project that exists
    /// is found.
    #[tokio::test]
    async fn locate_project_exact_reads_the_project_label_only() {
        let a = ps_helper(|f| match f {
            PsFilter::Service(s) if s.as_str() == "web" => vec![row(
                "myapp-web-1",
                "nginx",
                "/data/docker/myapp/c.yaml",
                "myapp",
                "web",
                &[],
            )],
            PsFilter::Project(p) if p.as_str() == "myapp" => vec![row(
                "myapp-web-1",
                "nginx",
                "/data/docker/myapp/c.yaml",
                "myapp",
                "web",
                &[],
            )],
            _ => vec![],
        });
        let runner = Nodes::new().up("nodea.host", a);
        let (inv, cfg) = (test_inv(), test_cfg());
        let gone = locate_project_exact(&runner, &inv, &cfg, "web", "nodeA")
            .await
            .unwrap();
        assert!(gone.is_none(), "{gone:?}");
        let here = locate_project_exact(&runner, &inv, &cfg, "myapp", "nodeA")
            .await
            .unwrap()
            .expect("myapp exists");
        assert_eq!(
            (here.project.as_str(), here.node.as_str()),
            ("myapp", "nodeA")
        );
    }

    /// The named node being down is its error, never "the project is gone".
    #[tokio::test]
    async fn locate_project_exact_on_an_unreachable_node_is_unreachable() {
        let runner = Nodes::new()
            .up("nodea.host", empty())
            .down("nodeb.host", "refused", "cause");
        let r = locate_project_exact(&runner, &test_inv(), &test_cfg(), "web", "nodeB").await;
        match r {
            Err(HlError::Unreachable { node, .. }) => assert!(node.contains("nodeb"), "{node}"),
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // which tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn which_exact_project_match_one_node() {
        let a = ps_helper(|f| {
            if is_project(f, "jellyfin") {
                vec![row(
                    "jellyfin",
                    "jellyfin/jellyfin:10.9.6",
                    "/data/docker/jellyfin/docker-compose.yaml",
                    "jellyfin",
                    "jellyfin",
                    &["8096/tcp"],
                )]
            } else {
                vec![]
            }
        });
        let runner = Nodes::new()
            .up("nodea.host", a.clone())
            .up("nodeb.host", empty());

        let result = which(&runner, &test_inv(), &test_cfg(), "jellyfin", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.query, "jellyfin");
        assert_eq!(result.matches.len(), 1, "expected exactly 1 match");
        let m = &result.matches[0];
        assert_eq!(m.node, "nodeA");
        assert_eq!(m.container, "jellyfin");
        assert_eq!(m.state, "running");
        assert_eq!(m.ports, ["8096/tcp"]);
        // The first strategy is the project label, all containers included.
        let call = &a.calls_of(Method::DockerPs)[0];
        assert_eq!(call.params["filter"]["project"], "jellyfin");
        assert_eq!(call.params["include_stopped"], true);
    }

    /// A helper that defines project `traefik` (a compose file in
    /// `/data/docker/traefik`) and runs no container.
    fn defining_helper() -> FakeHelper {
        let h = empty();
        h.on::<ComposeLocate, _>(|p| {
            assert_eq!(p.project.as_str(), "traefik");
            Ok(LocateResult {
                dir: PathRef {
                    root: RootName::parse("docker").unwrap(),
                    rel: RelPath::parse("traefik").unwrap(),
                },
                files: vec![RelPath::parse("docker-compose.yml").unwrap()],
                from: ProjectSource::Probe,
            })
        });
        h.with_policy(crate::priv_client::testing::policy(
            &[("docker", "/data/docker", true)],
            Default::default(),
        ));
        h
    }

    /// A project defined on disk but never started has no container; the
    /// helper's `compose.locate` finds it, exactly, in either mode.
    #[tokio::test]
    async fn which_finds_a_project_with_no_container_through_the_helper() {
        for mode in [NameMatch::Fuzzy, NameMatch::Exact] {
            let runner = Nodes::new()
                .up("nodea.host", defining_helper())
                .up("nodeb.host", empty());
            let result = which_with(&runner, &test_inv(), &test_cfg(), "traefik", None, mode)
                .await
                .unwrap();
            assert_eq!(result.matches.len(), 1, "{mode:?}");
            let m = &result.matches[0];
            assert_eq!(m.node, "nodeA");
            assert_eq!(m.project, "traefik");
            assert_eq!(m.service, "traefik");
            assert_eq!(m.state, STATE_ABSENT);
            assert!(m.container.is_empty());
            assert_eq!(m.compose_path, "/data/docker/traefik/docker-compose.yml");
            assert_eq!(m.root.as_deref(), Some("docker"));
        }
    }

    /// `project_roots` maps each project to the root the helper found it
    /// in, leaves out a name found in two roots, and reads docker being
    /// absent as no projects.
    #[tokio::test]
    async fn project_roots_maps_each_project_to_its_one_root() {
        use hlctrl_priv::proto::docker_ops::{DiscoverResult, DiscoveredProject as HelperProject};
        let project = |name: &str, root: &str| HelperProject {
            project: ProjectName::parse(name).unwrap(),
            root: RootName::parse(root).unwrap(),
            dir: PathRef {
                root: RootName::parse(root).unwrap(),
                rel: RelPath::parse(name).unwrap(),
            },
            files: vec![],
            from: ProjectSource::Probe,
        };
        let a = empty();
        a.on::<ComposeDiscover, _>(move |p| {
            assert_eq!(p.root, None);
            Ok(DiscoverResult {
                projects: vec![
                    project("web", "docker"),
                    project("db", "apps"),
                    project("twice", "docker"),
                    project("twice", "apps"),
                ],
                skipped: vec![],
            })
        });
        let b = empty();
        b.on::<ComposeDiscover, _>(|_| {
            Err(HelperError::new(ErrorKind::Unavailable, "docker absent"))
        });
        let runner = Nodes::new().up("nodea.host", a).up("nodeb.host", b);
        let roots = project_roots(&runner, &test_inv(), &test_cfg(), "nodeA")
            .await
            .unwrap();
        assert_eq!(
            roots,
            BTreeMap::from([
                ("db".to_string(), "apps".to_string()),
                ("web".to_string(), "docker".to_string()),
            ])
        );
        let none = project_roots(&runner, &test_inv(), &test_cfg(), "nodeB")
            .await
            .unwrap();
        assert!(none.is_empty());
        let unknown = project_roots(&runner, &test_inv(), &test_cfg(), "nodeZ").await;
        assert!(matches!(unknown, Err(HlError::UnknownNode { .. })));
    }

    /// A node that is disabled, or has no helper, is never asked for its
    /// project roots: it has none.
    #[tokio::test]
    async fn project_roots_never_asks_a_disabled_or_helperless_node() {
        let inv = Inventory::from_str(
            r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        enabled: false
    nodeB:
        ssh_host: nodeb.host
        ssh_user: bob
        docker_root: /srv/docker
        enabled: true
        helper: false
"#,
        )
        .expect("fixture must parse");
        let runner = Nodes::new()
            .up("nodea.host", empty())
            .up("nodeb.host", empty());
        for node in ["nodeA", "nodeB"] {
            let roots = project_roots(&runner, &inv, &test_cfg(), node)
                .await
                .unwrap();
            assert!(roots.is_empty(), "{node}");
        }
        for host in ["nodea.host", "nodeb.host"] {
            let h = runner.helper(host).expect("helper");
            assert!(h.calls_of(Method::ComposeDiscover).is_empty(), "{host}");
        }
    }

    /// A container-less project resolves as a target, never as a container.
    #[tokio::test]
    async fn a_container_less_project_is_a_target_but_not_a_container() {
        let runner = Nodes::new()
            .up("nodea.host", defining_helper())
            .up("nodeb.host", empty());
        let result = which(&runner, &test_inv(), &test_cfg(), "traefik", None)
            .await
            .unwrap();
        let target = resolve_target(result.matches.clone(), None).unwrap();
        assert_eq!(target.project, "traefik");
        let err = resolve_container(result.matches, None, "traefik").unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
    }

    /// A container-backed match wins: the helper is never asked for the
    /// project's directory.
    #[tokio::test]
    async fn which_prefers_containers_over_a_defined_project() {
        let a = ps_helper(|f| {
            if is_project(f, "traefik") {
                vec![row(
                    "traefik",
                    "traefik:v3",
                    "/data/docker/traefik/compose.yaml",
                    "traefik",
                    "traefik",
                    &[],
                )]
            } else {
                vec![]
            }
        });
        a.on::<ComposeLocate, _>(|_| panic!("compose.locate must not be asked"));
        let runner = Nodes::new().up("nodea.host", a).up("nodeb.host", empty());
        let result = which(&runner, &test_inv(), &test_cfg(), "traefik", None)
            .await
            .unwrap();
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].container, "traefik");
    }

    /// Two nodes defining the project are two matches, so the caller must
    /// name a node (`resolve_target` is ambiguous).
    #[tokio::test]
    async fn a_project_defined_on_two_nodes_is_ambiguous() {
        let runner = Nodes::new()
            .up("nodea.host", defining_helper())
            .up("nodeb.host", defining_helper());
        let result = which(&runner, &test_inv(), &test_cfg(), "traefik", None)
            .await
            .unwrap();
        assert_eq!(result.matches.len(), 2);
        let err = resolve_target(result.matches, None).unwrap_err();
        assert!(matches!(err, HlError::Ambiguous { .. }), "{err:?}");
    }

    /// A name outside the project grammar matches no directory, and no
    /// helper is asked.
    #[tokio::test]
    async fn which_asks_no_helper_for_a_name_outside_the_project_grammar() {
        let a = empty();
        a.on::<ComposeLocate, _>(|_| panic!("compose.locate must not be asked"));
        let runner = Nodes::new().up("nodea.host", a).up("nodeb.host", empty());
        let result = which_with(
            &runner,
            &test_inv(),
            &test_cfg(),
            "Traefik",
            Some("nodeA"),
            NameMatch::Exact,
        )
        .await
        .unwrap();
        assert!(result.matches.is_empty());
    }

    /// A node the scope refuses is not asked for its projects either.
    #[tokio::test]
    async fn which_scoped_does_not_ask_an_out_of_scope_node_for_projects() {
        let b = defining_helper();
        b.on::<ComposeLocate, _>(|_| panic!("compose.locate must not be asked"));
        let runner = Nodes::new().up("nodea.host", empty()).up("nodeb.host", b);
        let result = which_scoped(
            &runner,
            &test_inv(),
            &test_cfg(),
            "traefik",
            None,
            NameMatch::Exact,
            &|n| n == "nodeA",
        )
        .await
        .unwrap();
        assert!(result.matches.is_empty());
    }

    /// A non-transport `compose.locate` failure is never "no such project":
    /// when nothing else matches (the fuzzy pass included), the search fails
    /// with the helper's typed error, so every resolver built on `which`
    /// reports it instead of `not_found`.
    #[tokio::test]
    async fn which_does_not_read_a_failed_locate_as_no_project() {
        let a = empty();
        a.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::Internal, "boom")));
        let runner = Nodes::new().up("nodea.host", a).up("nodeb.host", empty());
        let err = which(&runner, &test_inv(), &test_cfg(), "traefik", None)
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::Helper { .. }), "{err:?}");
    }

    /// A name that only a substring matches: found fuzzily, never exactly,
    /// and the exact mode never lists every container to look.
    #[tokio::test]
    async fn which_exact_never_falls_back_to_substrings() {
        let mk = || {
            ps_helper(|f| match f {
                PsFilter::All => vec![row(
                    "jellyfin",
                    "jellyfin/jellyfin:10.9.6",
                    "/data/docker/jellyfin/compose.yaml",
                    "jellyfin",
                    "jellyfin",
                    &[],
                )],
                _ => vec![],
            })
        };
        let (a, b) = (mk(), mk());
        let runner = Nodes::new()
            .up("nodea.host", a.clone())
            .up("nodeb.host", b.clone());

        let fuzzy = which(&runner, &test_inv(), &test_cfg(), "jelly", Some("nodeA"))
            .await
            .unwrap();
        assert_eq!(fuzzy.matches.len(), 1);

        let a = mk();
        let runner = Nodes::new().up("nodea.host", a.clone()).up("nodeb.host", b);
        let exact = which_with(
            &runner,
            &test_inv(),
            &test_cfg(),
            "jelly",
            Some("nodeA"),
            NameMatch::Exact,
        )
        .await
        .unwrap();
        assert!(exact.matches.is_empty(), "{:?}", exact.matches);
        assert!(
            a.calls_of(Method::DockerPs)
                .iter()
                .all(|c| c.params["filter"] != serde_json::json!("all")),
            "{:?}",
            a.calls_of(Method::DockerPs)
        );
    }

    /// The status filter is a substring fuzzily and the whole name exactly;
    /// the scope drops nodes before they are asked and rows before they are
    /// reported.
    #[tokio::test]
    async fn status_with_scope_and_exact_names() {
        let rows = || {
            vec![
                row("jellyfin", "img", "", "jellyfin", "jellyfin", &[]),
                row("jellyfin2", "img", "", "jellyfin2", "jellyfin2", &[]),
            ]
        };
        let a = ps_helper(move |_| rows());
        let b = empty();
        let runner = Nodes::new()
            .up("nodea.host", a.clone())
            .up("nodeb.host", b.clone());
        let names = |r: &StatusResult| -> Vec<String> {
            r.nodes
                .iter()
                .flat_map(|n| n.containers.iter().flatten().map(|c| c.name.clone()))
                .collect()
        };

        let fuzzy = status(
            &runner,
            &test_inv(),
            &test_cfg(),
            None,
            Some("jellyfin"),
            true,
        )
        .await
        .unwrap();
        assert_eq!(names(&fuzzy), ["jellyfin", "jellyfin2"]);

        let exact = status_with(
            &runner,
            &test_inv(),
            &test_cfg(),
            None,
            Some("jellyfin"),
            true,
            StatusScope {
                mode: NameMatch::Exact,
                node: &|n| n == "nodeA",
                container: &|_, row| row.project.as_deref() != Some("other"),
            },
        )
        .await
        .unwrap();
        assert_eq!(names(&exact), ["jellyfin"]);
        assert_eq!(exact.nodes.len(), 1, "nodeB is out of scope");
        assert_eq!(b.calls_of(Method::DockerPs).len(), 1, "only the fuzzy call");

        let scoped = status_with(
            &runner,
            &test_inv(),
            &test_cfg(),
            Some("nodeA"),
            None,
            true,
            StatusScope {
                mode: NameMatch::Exact,
                node: &|_| true,
                container: &|_, row| row.name == "jellyfin2",
            },
        )
        .await
        .unwrap();
        assert_eq!(names(&scoped), ["jellyfin2"]);
    }

    /// A query no project name can be (uppercase) skips the project strategy
    /// and is still found by the service label.
    #[tokio::test]
    async fn which_uppercase_query_uses_the_service_and_name_filters() {
        let a = ps_helper(|f| match f {
            PsFilter::Service(s) if s.as_str() == "Web" => {
                vec![row("app-web-1", "nginx", "", "app", "Web", &[])]
            }
            _ => vec![],
        });
        let runner = Nodes::new()
            .up("nodea.host", a.clone())
            .up("nodeb.host", empty());
        let result = which(&runner, &test_inv(), &test_cfg(), "Web", Some("nodeA"))
            .await
            .unwrap();
        assert_eq!(result.matches.len(), 1);
        assert!(
            a.calls_of(Method::DockerPs)
                .iter()
                .all(|c| c.params["filter"].get("project").is_none())
        );
    }

    #[tokio::test]
    async fn which_same_service_on_two_nodes_returns_both() {
        let mk = || {
            ps_helper(|f| {
                if is_project(f, "myapp") {
                    vec![row("myapp", "myapp:latest", "", "myapp", "myapp", &[])]
                } else {
                    vec![]
                }
            })
        };
        let runner = Nodes::new().up("nodea.host", mk()).up("nodeb.host", mk());

        let result = which(&runner, &test_inv(), &test_cfg(), "myapp", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.matches.len(), 2, "both nodes should match");
        let nodes: Vec<&str> = result.matches.iter().map(|m| m.node.as_str()).collect();
        assert!(nodes.contains(&"nodeA"));
        assert!(nodes.contains(&"nodeB"));
        // Without a config_files label the path comes from each docker_root.
        let paths: Vec<&str> = result
            .matches
            .iter()
            .map(|m| m.compose_path.as_str())
            .collect();
        assert!(
            paths.contains(&"/data/docker/myapp/compose.yaml"),
            "{paths:?}"
        );
        assert!(
            paths.contains(&"/srv/docker/myapp/compose.yaml"),
            "{paths:?}"
        );
    }

    #[tokio::test]
    async fn which_fuzzy_fallback_by_image_substring() {
        // Exact strategies all return empty; fuzzy matches by image substring.
        let a = ps_helper(|f| match f {
            PsFilter::All => vec![row(
                "jellystat-db",
                "postgres:15",
                "",
                "jellystat",
                "db",
                &[],
            )],
            _ => vec![],
        });
        let runner = Nodes::new().up("nodea.host", a).up("nodeb.host", empty());

        let result = which(&runner, &test_inv(), &test_cfg(), "postgres", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].container, "jellystat-db");
    }

    #[tokio::test]
    async fn which_returns_all_services_in_project() {
        // Two containers of one compose project — both must be returned, not
        // collapsed to one.
        let a = ps_helper(|f| {
            if is_project(f, "myapp") {
                vec![
                    row("myapp-web", "myapp:latest", "", "myapp", "web", &["80/tcp"]),
                    row("myapp-db", "postgres:15", "", "myapp", "db", &["5432/tcp"]),
                ]
            } else {
                vec![]
            }
        });
        let runner = Nodes::new().up("nodea.host", a).up("nodeb.host", empty());

        let result = which(&runner, &test_inv(), &test_cfg(), "myapp", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.matches.len(), 2, "{:?}", result.matches);
        assert!(result.matches.iter().all(|m| m.project == "myapp"));
        let services: std::collections::HashSet<&str> =
            result.matches.iter().map(|m| m.service.as_str()).collect();
        assert_eq!(services, std::collections::HashSet::from(["web", "db"]));
    }

    fn traefik_rows(image_prefix: &str) -> Vec<ContainerRow> {
        let cf = "/data/docker/traefik/docker-compose.yaml";
        vec![
            row(
                "whoami",
                &format!("{image_prefix}a:1"),
                cf,
                "traefik",
                "whoami",
                &[],
            ),
            row(
                "traefik",
                &format!("{image_prefix}b:1"),
                cf,
                "traefik",
                "traefik",
                &["80/tcp", "443/tcp"],
            ),
            row(
                "socket-proxy",
                &format!("{image_prefix}c:1"),
                cf,
                "traefik",
                "socket-proxy",
                &[],
            ),
        ]
    }

    /// Issue #54's exact shape: a differently-named service (`whoami`) sorts
    /// ahead of the service sharing the project's own name (`traefik`).
    #[tokio::test]
    async fn which_project_name_matching_a_service() {
        let a = ps_helper(|f| {
            if is_project(f, "traefik") {
                traefik_rows("traefik/")
            } else {
                vec![]
            }
        });
        let runner = Nodes::new().up("nodea.host", a).up("nodeb.host", empty());

        let result = which(&runner, &test_inv(), &test_cfg(), "traefik", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.matches.len(), 3);
        assert!(result.matches.iter().all(|m| m.project == "traefik"));
        let paths: std::collections::HashSet<&str> = result
            .matches
            .iter()
            .map(|m| m.compose_path.as_str())
            .collect();
        assert_eq!(
            paths.into_iter().collect::<Vec<_>>(),
            ["/data/docker/traefik/docker-compose.yaml"]
        );
    }

    /// The fuzzy fallback path has its own dedup and its own `ServiceMatch`
    /// construction: three containers of one project whose images share a
    /// substring that names neither the project nor any service.
    #[tokio::test]
    async fn which_fuzzy_fallback_returns_all_services_in_project() {
        let a = ps_helper(|f| match f {
            PsFilter::All => traefik_rows("registry/proxy-img-"),
            _ => vec![],
        });
        let runner = Nodes::new()
            .up("nodea.host", a.clone())
            .up("nodeb.host", empty());

        let result = which(&runner, &test_inv(), &test_cfg(), "proxy-img", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.matches.len(), 3, "{:?}", result.matches);
        assert!(result.matches.iter().all(|m| m.project == "traefik"));
        let services: std::collections::HashSet<&str> =
            result.matches.iter().map(|m| m.service.as_str()).collect();
        assert_eq!(
            services,
            std::collections::HashSet::from(["whoami", "traefik", "socket-proxy"])
        );
        // Three exact strategies, then the unfiltered listing.
        assert_eq!(a.calls_of(Method::DockerPs).len(), 4);
    }

    /// A container with no compose labels falls back to its name for both
    /// service and project.
    #[tokio::test]
    async fn which_container_without_project_label_falls_back_to_service() {
        let a = ps_helper(|f| match f {
            PsFilter::Name(n) if n.as_str() == "plain-nginx" => {
                vec![row("plain-nginx", "nginx:latest", "", "", "", &[])]
            }
            _ => vec![],
        });
        let runner = Nodes::new().up("nodea.host", a).up("nodeb.host", empty());

        let result = which(&runner, &test_inv(), &test_cfg(), "plain-nginx", None)
            .await
            .expect("which must succeed");

        assert_eq!(result.matches.len(), 1);
        let m = &result.matches[0];
        assert_eq!(m.project, "plain-nginx");
        assert_eq!(m.project, m.service);
    }

    /// A node that cannot be reached is skipped and reported; the other
    /// nodes' matches are returned.
    #[tokio::test]
    async fn which_skips_an_unreachable_node_and_reports_it() {
        let a = ps_helper(|f| {
            if is_project(f, "traefik") {
                traefik_rows("traefik/")
            } else {
                vec![]
            }
        });
        let runner = Nodes::new().up("nodea.host", a).down(
            "nodeb.host",
            "simulated connection failure",
            "simulated ssh cause",
        );

        let found = which(&runner, &test_inv(), &test_cfg(), "traefik", None)
            .await
            .expect("one node is up");
        assert!(!found.matches.is_empty());
        assert!(found.matches.iter().all(|m| m.node == "nodeA"));
        assert_eq!(found.skipped.len(), 1, "{:?}", found.skipped);
        assert_eq!(found.skipped[0].node, "nodeB");
        assert!(
            found.skipped[0].error.contains("simulated"),
            "{}",
            found.skipped[0].error
        );
    }

    /// Nothing matched while a node was skipped: the service may be on that
    /// node, so the call fails `unreachable` rather than reporting not found.
    #[tokio::test]
    async fn which_with_no_match_and_a_skipped_node_is_unreachable() {
        let runner = Nodes::new()
            .up("nodea.host", empty())
            .down("nodeb.host", "refused", "cause");
        for mode in [NameMatch::Exact, NameMatch::Fuzzy] {
            let r = which_with(&runner, &test_inv(), &test_cfg(), "traefik", None, mode).await;
            match r {
                Err(HlError::Unreachable { node, .. }) => {
                    assert!(node.contains("nodeb"), "{node}")
                }
                other => panic!("expected HlError::Unreachable; got: {other:?}"),
            }
        }
    }

    /// A named node that is down is the call's error.
    #[tokio::test]
    async fn which_named_unreachable_node_is_unreachable() {
        let a = ps_helper(|_| vec![]);
        let runner = Nodes::new()
            .up("nodea.host", a)
            .down("nodeb.host", "refused", "cause");
        match which(&runner, &test_inv(), &test_cfg(), "traefik", Some("nodeB")).await {
            Err(HlError::Unreachable { node, .. }) => assert!(node.contains("nodeb"), "{node}"),
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
    }

    /// A node that goes down only for the fuzzy pass is skipped there too;
    /// fuzzy matches on the other node are kept.
    #[tokio::test]
    async fn which_skips_an_unreachable_node_in_the_fuzzy_fallback() {
        let a = ps_helper(|f| match f {
            PsFilter::All => vec![row(
                "jellyfin",
                "jellyfin/jellyfin:10.9.6",
                "/data/docker/jellyfin/compose.yaml",
                "jellyfin",
                "jellyfin",
                &[],
            )],
            _ => vec![],
        });
        let runner = Nodes::new()
            .up("nodea.host", a)
            .down("nodeb.host", "refused", "cause");
        let found = which(&runner, &test_inv(), &test_cfg(), "jelly", None)
            .await
            .expect("nodeA answers");
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.skipped.len(), 1, "a node is listed once");
        assert_eq!(found.skipped[0].node, "nodeB");
    }

    /// `defined_projects` returns an unreachable node's error with its node
    /// instead of aborting the others.
    #[tokio::test]
    async fn defined_projects_reports_an_unreachable_node_per_node() {
        let inv = test_inv();
        let cfg = test_cfg();
        let runner =
            Nodes::new()
                .up("nodea.host", defining_helper())
                .down("nodeb.host", "refused", "cause");
        let targets: Vec<_> = inv.helper_nodes().collect();
        let out = defined_projects(&runner, &targets, cfg.deploy_user.as_str(), "traefik")
            .await
            .unwrap();
        assert_eq!(out.len(), 2);
        assert!(matches!(&out[0].1, Ok(Defined::Yes(m, None)) if m.node == "nodeA"));
        assert_eq!(out[1].0, "nodeB");
        assert!(matches!(&out[1].1, Err(HlError::Unreachable { .. })));
    }

    /// A reachable node whose helper fails to say whether it defines the
    /// project (here an internal failure of `compose.locate`) does not fail
    /// a `which` another node answers: it is not counted as defining it, a
    /// note says so, and it is not `skipped` (it is not unreachable). When
    /// no node defines it, that failure is the search's typed error, never
    /// an empty result.
    #[tokio::test]
    async fn a_failed_locate_on_one_node_is_a_note_not_the_search_error() {
        let failing = empty();
        failing.on::<ComposeLocate, _>(|_| Err(HelperError::internal("locate failed (test)")));
        let search = |a: FakeHelper| {
            let runner = Nodes::new()
                .up("nodea.host", a)
                .up("nodeb.host", failing.clone());
            async move {
                which_with(
                    &runner,
                    &test_inv(),
                    &test_cfg(),
                    "traefik",
                    None,
                    NameMatch::Exact,
                )
                .await
            }
        };
        let r = search(defining_helper())
            .await
            .expect("one node's helper failure is not the search's");
        assert_eq!(r.matches.len(), 1, "{r:?}");
        assert!(r.skipped.is_empty(), "{r:?}");
        assert_eq!(r.notes.len(), 1, "{r:?}");
        assert!(
            r.notes[0].starts_with("nodeB: whether it defines project traefik")
                && r.notes[0].contains("locate failed"),
            "{r:?}"
        );
        let v = serde_json::to_value(&r).unwrap();
        assert!(v["notes"].is_array(), "{v}");
        let err = search(empty()).await.unwrap_err();
        assert!(
            matches!(&err, HlError::Helper { .. }) && err.to_string().contains("locate failed"),
            "{err:?}"
        );
    }

    /// A project the helper located whose compose path cannot be made
    /// absolute (the node policy that gives the root's path does not load)
    /// is still a match, with its root-relative path and a note.
    #[tokio::test]
    async fn a_located_project_without_a_policy_is_a_match_with_a_note() {
        let h = empty();
        h.on::<ComposeLocate, _>(|_| {
            Ok(LocateResult {
                dir: PathRef {
                    root: RootName::parse("docker").unwrap(),
                    rel: RelPath::parse("traefik").unwrap(),
                },
                files: vec![RelPath::parse("docker-compose.yml").unwrap()],
                from: ProjectSource::Probe,
            })
        });
        let runner = Nodes::new().up("nodea.host", h).up("nodeb.host", empty());
        let r = which_with(
            &runner,
            &test_inv(),
            &test_cfg(),
            "traefik",
            None,
            NameMatch::Exact,
        )
        .await
        .unwrap();
        assert_eq!(r.matches.len(), 1, "{r:?}");
        assert!(
            !r.matches[0].compose_path.starts_with('/'),
            "{}",
            r.matches[0].compose_path
        );
        assert!(
            r.notes
                .iter()
                .any(|n| n
                    .starts_with("nodeA: the compose path of project traefik is root-relative")),
            "{r:?}"
        );
    }

    /// Skipping absorbs only `Unreachable`.
    #[test]
    fn skips_absorb_only_unreachable() {
        let mut skips = Skips::default();
        let e = HlError::Helper {
            node: "n".into(),
            error: Box::new(HelperError::new(ErrorKind::Internal, "boom")),
        };
        assert!(skips.absorb("nodeA", e).is_err());
        assert!(skips.skipped.is_empty());
    }

    /// A node outside the scope is never contacted: the unreachable nodeB
    /// that fails the unscoped search is not asked, and nodeA answers.
    #[tokio::test]
    async fn which_scoped_never_contacts_a_node_outside_the_scope() {
        let a = ps_helper(|f| {
            if is_project(f, "traefik") {
                traefik_rows("traefik/")
            } else {
                vec![]
            }
        });
        let runner = Nodes::new().up("nodea.host", a).down(
            "nodeb.host",
            "simulated connection failure",
            "simulated ssh cause",
        );
        let found = which_scoped(
            &runner,
            &test_inv(),
            &test_cfg(),
            "traefik",
            None,
            NameMatch::Exact,
            &|n| n == "nodeA",
        )
        .await
        .expect("nodeB is never asked");
        assert!(found.skipped.is_empty(), "{:?}", found.skipped);
        assert!(!found.matches.is_empty());
        assert!(found.matches.iter().all(|m| m.node == "nodeA"));
    }

    /// A node whose helper reports docker absent has no containers: an empty
    /// answer, not an error.
    #[tokio::test]
    async fn which_docker_unavailable_is_no_containers() {
        let mk = || {
            let h = FakeHelper::new();
            h.on::<DockerPs, _>(|_p| {
                Err(
                    HelperError::new(ErrorKind::Unavailable, "docker is not installed")
                        .with("feature", "docker"),
                )
            });
            h.on::<ComposeLocate, _>(|_| {
                Err(
                    HelperError::new(ErrorKind::Unavailable, "docker is not installed")
                        .with("feature", "docker"),
                )
            });
            h
        };
        let runner = Nodes::new().up("nodea.host", mk()).up("nodeb.host", mk());
        let result = which(&runner, &test_inv(), &test_cfg(), "nonexistent", None)
            .await
            .expect("an absent docker must yield Ok(empty), not an error");
        assert!(result.matches.is_empty());
    }

    /// Any other helper failure (here: the helper is not installed) is an
    /// error, never "no such service".
    #[tokio::test]
    async fn which_helper_failure_propagates() {
        // No helper behind either host: `helper_unavailable`.
        let runner = Nodes::new();
        match which(&runner, &test_inv(), &test_cfg(), "jellyfin", None).await {
            Err(HlError::Helper { error, .. }) => {
                assert_eq!(error.kind, ErrorKind::HelperUnavailable)
            }
            other => panic!("expected a helper error; got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn which_connection_error_propagates() {
        let runner = Nodes::new().down("nodea.host", "refused", "cause").down(
            "nodeb.host",
            "refused",
            "cause",
        );
        match which(&runner, &test_inv(), &test_cfg(), "jellyfin", None).await {
            Err(HlError::Unreachable { node, .. }) => assert!(!node.is_empty()),
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // helper-less and unreachable nodes
    // -----------------------------------------------------------------------

    /// [`INV_YAML`] plus an enabled firewall marked `helper: false`, the shape
    /// of the real `firewall` entry.
    fn inv_with_firewall() -> Inventory {
        let yaml = format!(
            "{INV_YAML}    firewall:\n        ssh_host: fw.host\n        ssh_user: carol\n        \
             context: null\n        docker_root: null\n        helper: false\n        enabled: true\n"
        );
        Inventory::from_str(&yaml).expect("fixture must parse")
    }

    /// The firewall refuses the login. Contacting it at all would fail the
    /// call with `unreachable`.
    fn firewall_refuses(nodes: Nodes) -> Nodes {
        nodes.down(
            "fw.host",
            "hlctrl@fw.host: Permission denied (publickey)",
            "no hlctrl account",
        )
    }

    /// An enabled node marked `helper: false` is never contacted: `which`
    /// answers from the docker nodes alone.
    #[tokio::test]
    async fn which_never_contacts_a_helper_less_node() {
        let a = ps_helper(|f| {
            if is_project(f, "authelia") {
                vec![row(
                    "authelia",
                    "authelia/authelia",
                    "",
                    "authelia",
                    "authelia",
                    &[],
                )]
            } else {
                vec![]
            }
        });
        let runner = firewall_refuses(Nodes::new().up("nodea.host", a).up("nodeb.host", empty()));

        let result = which(&runner, &inv_with_firewall(), &test_cfg(), "authelia", None)
            .await
            .expect("a helper-less node must not fail which");
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].node, "nodeA");

        // The fuzzy fallback (every container on every node) skips it too.
        let result = which(&runner, &inv_with_firewall(), &test_cfg(), "nothing", None)
            .await
            .expect("the fallback must not contact the helper-less node");
        assert!(result.matches.is_empty());

        // Named explicitly, it has no containers: empty, not an error.
        let result = which(
            &runner,
            &inv_with_firewall(),
            &test_cfg(),
            "authelia",
            Some("firewall"),
        )
        .await
        .expect("a named helper-less node is empty");
        assert!(result.matches.is_empty());
    }

    /// A docker node with no `docker_root` (and no `context`) is asked like
    /// any other: `docker_root` only feeds the compose-path fallback, so its
    /// containers are found, with an empty `compose_path`.
    #[tokio::test]
    async fn which_finds_containers_on_a_node_without_docker_root() {
        let inv = Inventory::from_str(
            "nodes:\n    plain:\n        ssh_host: plain.host\n        ssh_user: dave\n        \
             enabled: true\n",
        )
        .expect("fixture must parse");
        let h = ps_helper(|f| match f {
            PsFilter::Name(n) if n.as_str() == "orphan" => {
                vec![row("orphan", "nginx:latest", "", "", "", &[])]
            }
            _ => vec![],
        });
        let runner = Nodes::new().up("plain.host", h);
        let result = which(&runner, &inv, &test_cfg(), "orphan", None)
            .await
            .expect("which succeeds");
        assert_eq!(result.matches.len(), 1, "{:?}", result.matches);
        assert_eq!(result.matches[0].node, "plain");
        assert_eq!(result.matches[0].compose_path, "");

        let named = status(&runner, &inv, &test_cfg(), Some("plain"), None, true)
            .await
            .expect("status succeeds");
        assert_eq!(named.nodes.len(), 1);
        assert!(named.nodes[0].reachable);
    }

    /// A docker node that is down is reported in `skipped` with a
    /// helper-less node in the inventory; the helper-less node is neither
    /// contacted nor listed.
    #[tokio::test]
    async fn which_with_a_helper_less_node_reports_an_unreachable_docker_node() {
        let a = ps_helper(|f| {
            if is_project(f, "authelia") {
                vec![row(
                    "authelia",
                    "authelia/authelia",
                    "",
                    "authelia",
                    "authelia",
                    &[],
                )]
            } else {
                vec![]
            }
        });
        let runner = firewall_refuses(Nodes::new().up("nodea.host", a).down(
            "nodeb.host",
            "connection refused",
            "cause",
        ));
        let found = which(&runner, &inv_with_firewall(), &test_cfg(), "authelia", None)
            .await
            .expect("nodeA answers");
        assert_eq!(found.matches.len(), 1);
        let skipped: Vec<_> = found.skipped.iter().map(|s| s.node.as_str()).collect();
        assert_eq!(skipped, ["nodeB"]);
    }

    /// `status` lists the docker nodes only: a down docker node is reported
    /// `reachable: false`, the helper-less node has no entry at all.
    #[tokio::test]
    async fn status_skips_a_helper_less_node_and_reports_an_unreachable_one() {
        let runner = firewall_refuses(Nodes::new().up("nodea.host", empty()).down(
            "nodeb.host",
            "connection refused",
            "cause",
        ));
        let result = status(
            &runner,
            &inv_with_firewall(),
            &test_cfg(),
            None,
            None,
            false,
        )
        .await
        .expect("status succeeds");
        let nodes: Vec<(&str, bool)> = result
            .nodes
            .iter()
            .map(|n| (n.node.as_str(), n.reachable))
            .collect();
        assert_eq!(nodes, [("nodeA", true), ("nodeB", false)]);

        let named = status(
            &runner,
            &inv_with_firewall(),
            &test_cfg(),
            Some("firewall"),
            None,
            false,
        )
        .await
        .expect("a named helper-less node is not an error");
        assert!(named.nodes.is_empty());
    }

    // -----------------------------------------------------------------------
    // status tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn status_reachable_and_unreachable() {
        let a = ps_helper(|_| {
            vec![row(
                "jellyfin",
                "jellyfin/jellyfin:10.9.6",
                "",
                "jellyfin",
                "jellyfin",
                &["8096/tcp"],
            )]
        });
        let runner = Nodes::new().up("nodea.host", a.clone()).down(
            "nodeb.host",
            "simulated connection failure",
            "simulated ssh cause",
        );

        let result = status(&runner, &test_inv(), &test_cfg(), None, None, false)
            .await
            .expect("status with valid node must succeed");

        assert_eq!(result.nodes.len(), 2);
        let node_a = result.nodes.iter().find(|n| n.node == "nodeA").unwrap();
        assert!(node_a.reachable);
        let containers = node_a.containers.as_ref().unwrap();
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0].ports, ["8096/tcp"]);
        assert!(node_a.error.is_none());
        // Without `all`, stopped containers are not asked for.
        let call = &a.calls_of(Method::DockerPs)[0];
        assert_eq!(call.params["filter"], "all");
        assert_eq!(call.params["include_stopped"], false);

        let node_b = result.nodes.iter().find(|n| n.node == "nodeB").unwrap();
        assert!(!node_b.reachable);
        assert!(node_b.containers.is_none());
        let shown = node_b
            .error
            .as_deref()
            .expect("an unreachable node has an error");
        assert!(shown.contains("simulated connection failure"), "{shown}");
        assert!(shown.contains("simulated ssh cause"), "{shown}");
    }

    #[tokio::test]
    async fn status_match_filters_by_container_name() {
        let a = ps_helper(|_| {
            vec![
                row("web-1", "nginx", "", "web", "web", &[]),
                row("db-1", "postgres", "", "db", "db", &[]),
            ]
        });
        let runner = Nodes::new().up("nodea.host", a);
        let result = status(
            &runner,
            &test_inv(),
            &test_cfg(),
            Some("nodeA"),
            Some("web"),
            true,
        )
        .await
        .unwrap();
        let names: Vec<&str> = result.nodes[0]
            .containers
            .as_ref()
            .unwrap()
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names, ["web-1"]);
    }

    // -----------------------------------------------------------------------
    // resolve_target tests
    // -----------------------------------------------------------------------

    fn make_match(node: &str, service: &str, container: &str) -> ServiceMatch {
        make_match_full(node, service, service, container, "")
    }

    fn make_match_full(
        node: &str,
        project: &str,
        service: &str,
        container: &str,
        compose_path: &str,
    ) -> ServiceMatch {
        ServiceMatch {
            project: project.to_string(),
            service: service.to_string(),
            node: node.to_string(),
            container: container.to_string(),
            state: "running".to_string(),
            status: "Up 1 day".to_string(),
            image: "img:latest".to_string(),
            compose_path: compose_path.to_string(),
            ports: vec![],
            root: None,
        }
    }

    #[test]
    fn resolve_target_one_ok() {
        let result = resolve_target(vec![make_match("nodeA", "svc", "svc-web")], None);
        assert_eq!(result.unwrap().node, "nodeA");
    }

    #[test]
    fn resolve_target_zero_not_found() {
        let result = resolve_target(vec![], None);
        assert!(matches!(result, Err(HlError::NotFound { .. })));
    }

    #[test]
    fn resolve_target_two_ambiguous() {
        let matches = vec![
            make_match("nodeA", "svc", "svc-web"),
            make_match("nodeB", "svc", "svc-web"),
        ];
        assert!(matches!(
            resolve_target(matches, None),
            Err(HlError::Ambiguous { .. })
        ));
    }

    #[test]
    fn resolve_target_node_filter_narrows_two_to_one() {
        let matches = vec![
            make_match("nodeA", "svc", "svc-web"),
            make_match("nodeB", "svc", "svc-web"),
        ];
        assert_eq!(
            resolve_target(matches, Some("nodeA")).unwrap().node,
            "nodeA"
        );
    }

    fn traefik_matches() -> Vec<ServiceMatch> {
        let path = "/data/docker/traefik/docker-compose.yaml";
        vec![
            make_match_full("nodeA", "traefik", "whoami", "whoami", path),
            make_match_full("nodeA", "traefik", "traefik", "traefik", path),
            make_match_full("nodeA", "traefik", "socket-proxy", "socket-proxy", path),
        ]
    }

    #[test]
    fn resolve_target_collapses_one_location() {
        let m = resolve_target(traefik_matches(), None).expect("one location must resolve");
        assert_eq!(m.project, "traefik");
    }

    #[test]
    fn resolve_target_ambiguous_across_locations() {
        let path_a = "/data/docker/traefik/docker-compose.yaml";
        let path_b = "/srv/docker/traefik/docker-compose.yaml";
        let matches = vec![
            make_match_full("nodeA", "traefik", "traefik", "traefik", path_a),
            make_match_full("nodeA", "traefik", "whoami", "whoami", path_a),
            make_match_full("nodeB", "traefik", "traefik", "traefik", path_b),
        ];
        match resolve_target(matches, None) {
            Err(HlError::Ambiguous { candidates, .. }) => assert_eq!(candidates.len(), 2),
            other => panic!("expected HlError::Ambiguous; got: {other:?}"),
        }
    }

    /// An empty `compose_path` means "unknown location": two such matches on
    /// one node must never be collapsed into one location.
    #[test]
    fn resolve_target_empty_compose_path_never_groups() {
        let matches = vec![
            make_match_full("nodeA", "unknown", "svc1", "container1", ""),
            make_match_full("nodeA", "unknown", "svc2", "container2", ""),
        ];
        match resolve_target(matches, None) {
            Err(HlError::Ambiguous { candidates, .. }) => assert_eq!(candidates.len(), 2),
            other => panic!("expected HlError::Ambiguous; got: {other:?}"),
        }
    }

    #[test]
    fn resolve_target_shared_nonempty_compose_path_collapses() {
        let path = "/data/docker/myapp/docker-compose.yaml";
        let matches = vec![
            make_match_full("nodeA", "myapp", "web", "myapp-web", path),
            make_match_full("nodeA", "myapp", "db", "myapp-db", path),
        ];
        assert_eq!(resolve_target(matches, None).unwrap().project, "myapp");
    }

    #[test]
    fn resolve_target_representative_is_deterministic() {
        let base = traefik_matches();
        let orderings: Vec<Vec<ServiceMatch>> = vec![
            vec![base[0].clone(), base[1].clone(), base[2].clone()],
            vec![base[2].clone(), base[0].clone(), base[1].clone()],
            vec![base[1].clone(), base[2].clone(), base[0].clone()],
            vec![base[2].clone(), base[1].clone(), base[0].clone()],
        ];
        let mut containers: std::collections::HashSet<String> = std::collections::HashSet::new();
        for ordering in orderings {
            containers.insert(resolve_target(ordering, None).unwrap().container);
        }
        assert_eq!(containers.len(), 1, "{containers:?}");
        assert_eq!(containers.into_iter().next().unwrap(), "traefik");
    }

    /// A project with three services, resolved to the `traefik` one.
    fn one_location() -> ServiceMatch {
        resolve_target(traefik_matches(), None).unwrap()
    }

    /// The name decides how the target matched: the project's own label is the
    /// project, a container's name is that container, a service label is that
    /// service — and a name that is none of the three (the fuzzy fallback) is
    /// read as the service it reached, never as the whole project.
    #[test]
    fn matched_as_names_the_project_the_container_or_the_service() {
        let m = one_location();
        assert_eq!(m.project, "traefik");
        assert_eq!(m.service, "traefik");
        assert_eq!(matched_as("traefik", &m), MatchedAs::Project);
        assert_eq!(matched_as("socket-proxy", &m), MatchedAs::Service);
        assert_eq!(matched_as("whoami", &m), MatchedAs::Service);
        // A container name that is not its service's name.
        let container = make_match_full("nodeA", "myapp", "web", "myapp-web-1", "/p");
        assert_eq!(matched_as("myapp-web-1", &container), MatchedAs::Container);
        assert_eq!(matched_as("myapp", &container), MatchedAs::Project);
        assert_eq!(matched_as("web", &container), MatchedAs::Service);
        // Neither label, nor name: a fuzzy alias names something inside.
        assert_eq!(matched_as("nginx", &container), MatchedAs::Service);
    }

    /// `rm` narrows to the one service the name denoted, and stays on the whole
    /// project when the name was the project's own or the caller named its own
    /// services. A container match narrows to that container's service.
    #[test]
    fn narrow_rm_services_narrows_a_service_or_a_container_only() {
        let m = make_match_full("nodeA", "myapp", "web", "myapp-web", "/p");
        assert_eq!(
            narrow_rm_services("web", &m, &[]).as_deref(),
            Some(&["web".to_string()][..])
        );
        assert_eq!(
            narrow_rm_services("myapp-web", &m, &[]).as_deref(),
            Some(&["web".to_string()][..])
        );
        assert_eq!(narrow_rm_services("myapp", &m, &[]), None);
        // The caller's own list wins, whatever the name matched as.
        assert_eq!(narrow_rm_services("web", &m, &["db".to_string()]), None);
        assert_eq!(
            narrow_rm_services("myapp-web", &m, &["db".to_string()]),
            None
        );
        // A fuzzy alias narrows to what it reached rather than widening.
        assert_eq!(
            narrow_rm_services("nginx", &m, &[]).as_deref(),
            Some(&["web".to_string()][..])
        );
    }

    /// The echo carries the project, how the name matched, and the narrowing
    /// only where there was one.
    #[test]
    fn target_match_echoes_the_project_the_match_and_the_narrowing() {
        let m = make_match_full("nodeA", "myapp", "web", "myapp-web", "/p");
        let narrowed = TargetMatch::new("web", &m, narrow_rm_services("web", &m, &[]));
        assert_eq!(
            serde_json::to_value(&narrowed).unwrap(),
            serde_json::json!({"project": "myapp", "matched_as": "service",
                               "narrowed_to": ["web"]})
        );
        let whole = TargetMatch::new("myapp", &m, narrow_rm_services("myapp", &m, &[]));
        assert_eq!(
            serde_json::to_value(&whole).unwrap(),
            serde_json::json!({"project": "myapp", "matched_as": "project"})
        );
    }

    #[test]
    fn resolve_container_prefers_service_matching_query() {
        let m = resolve_container(traefik_matches(), None, "traefik").unwrap();
        assert_eq!(m.service, "traefik");
        assert_eq!(m.container, "traefik");
    }

    #[test]
    fn resolve_container_ambiguous_without_name_match() {
        let path = "/data/docker/monitoring/docker-compose.yaml";
        let matches = vec![
            make_match_full("nodeA", "monitoring", "alloy", "alloy", path),
            make_match_full("nodeA", "monitoring", "grafana", "grafana", path),
            make_match_full("nodeA", "monitoring", "loki", "loki", path),
        ];
        match resolve_container(matches, None, "monitoring") {
            Err(HlError::Ambiguous { candidates, .. }) => assert_eq!(candidates.len(), 3),
            other => panic!("expected HlError::Ambiguous; got: {other:?}"),
        }
    }

    /// A stopped sibling is no candidate: it neither makes the name
    /// ambiguous nor is chosen; with no running match the name is not found,
    /// and a never-started project is no container at all.
    #[test]
    fn resolve_exec_container_keeps_running_containers_only() {
        let path = "/data/docker/app/compose.yaml";
        let stopped = |mut m: ServiceMatch| {
            m.state = "exited".to_string();
            m
        };
        let up = make_match_full("nodeA", "app", "app", "app-1", path);
        let down = stopped(make_match_full("nodeA", "app", "app", "app-old", path));
        let m = resolve_exec_container(vec![down.clone(), up.clone()], None, "app").unwrap();
        assert_eq!(m.container, "app-1");
        // Without the running filter the same matches are ambiguous.
        assert!(matches!(
            resolve_container(vec![down.clone(), up], None, "app"),
            Err(HlError::Ambiguous { .. })
        ));

        let mut absent = make_match_full("nodeA", "app", "app", "", path);
        absent.state = STATE_ABSENT.to_string();
        for matches in [vec![down.clone()], vec![absent], vec![]] {
            match resolve_exec_container(matches, None, "app") {
                Err(HlError::NotFound { message, .. }) => {
                    assert!(
                        message.contains("matches no running container"),
                        "{message}"
                    )
                }
                other => panic!("expected not_found; got {other:?}"),
            }
        }
        // A node filter applies before the running filter decides.
        let other = make_match_full("nodeB", "app", "app", "app-b", path);
        assert!(matches!(
            resolve_exec_container(vec![other], Some("nodeA"), "app"),
            Err(HlError::NotFound { .. })
        ));
    }

    /// The name picks the service before the running filter picks the
    /// container: a stopped service is not found, never swapped for a
    /// running sibling; a project's name with services of more than one kind
    /// is ambiguous whatever runs; a scaled service's running replicas are
    /// ambiguous until one is named by its container.
    #[test]
    fn resolve_exec_container_never_swaps_a_stopped_service_for_a_sibling() {
        let path = "/data/docker/app/compose.yaml";
        let stopped = |mut m: ServiceMatch| {
            m.state = "exited".to_string();
            m
        };
        let app = stopped(make_match_full("nodeA", "app", "app", "app-app-1", path));
        let db = make_match_full("nodeA", "app", "db", "app-db-1", path);
        let both = vec![app.clone(), db.clone()];

        // The project label matched both; `app` names the stopped service.
        match resolve_exec_container(both.clone(), None, "app") {
            Err(HlError::NotFound { message, .. }) => {
                assert!(
                    message.contains("matches no running container"),
                    "{message}"
                )
            }
            other => panic!("expected not_found; got {other:?}"),
        }
        // `db` names the running one.
        assert_eq!(
            resolve_exec_container(both, None, "db").unwrap().container,
            "app-db-1"
        );

        // A project query naming no service: one service up and one down is
        // still two services.
        let web = stopped(make_match_full(
            "nodeA",
            "stack",
            "web",
            "stack-web-1",
            path,
        ));
        let cache = make_match_full("nodeA", "stack", "cache", "stack-cache-1", path);
        assert!(matches!(
            resolve_exec_container(vec![web, cache.clone()], None, "stack"),
            Err(HlError::Ambiguous { .. })
        ));
        // A project query whose containers are all of one service resolves
        // to its running container, past a stale stopped one.
        let stale = stopped(make_match_full(
            "nodeA",
            "stack",
            "cache",
            "stack-cache-0",
            path,
        ));
        assert_eq!(
            resolve_exec_container(vec![stale, cache], None, "stack")
                .unwrap()
                .container,
            "stack-cache-1"
        );

        // A stale stopped container of the named service does not make the
        // running one ambiguous, in either order.
        let up = make_match_full("nodeA", "app", "app", "app-app-2", path);
        for m in [vec![app.clone(), up.clone()], vec![up.clone(), app.clone()]] {
            assert_eq!(
                resolve_exec_container(m, None, "app").unwrap().container,
                "app-app-2"
            );
        }

        // Two running replicas: ambiguous by the service, resolved by the
        // container's own name.
        let up3 = make_match_full("nodeA", "app", "app", "app-app-3", path);
        let replicas = vec![up.clone(), up3];
        assert!(matches!(
            resolve_exec_container(replicas.clone(), None, "app"),
            Err(HlError::Ambiguous { .. })
        ));
        assert_eq!(
            resolve_exec_container(replicas, None, "app-app-3")
                .unwrap()
                .container,
            "app-app-3"
        );

        // The same service on two nodes, one stopped: ambiguous until the
        // node is given.
        let other = stopped(make_match_full("nodeB", "app", "app", "app-app-1", path));
        assert!(matches!(
            resolve_exec_container(vec![up.clone(), other.clone()], None, "app"),
            Err(HlError::Ambiguous { .. })
        ));
        assert!(matches!(
            resolve_exec_container(vec![up, other], Some("nodeB"), "app"),
            Err(HlError::NotFound { .. })
        ));
    }

    /// Running containers of two services are ambiguous.
    #[test]
    fn resolve_exec_container_two_running_are_ambiguous() {
        let path = "/data/docker/monitoring/compose.yaml";
        let matches = vec![
            make_match_full("nodeA", "monitoring", "loki", "loki-1", path),
            make_match_full("nodeA", "monitoring", "grafana", "grafana", path),
        ];
        assert!(matches!(
            resolve_exec_container(matches, None, "monitoring"),
            Err(HlError::Ambiguous { .. })
        ));
    }

    /// `exec_container` matches exactly, whoever calls: a substring of a
    /// running container's name finds nothing, and no `all` listing is asked.
    #[tokio::test]
    async fn exec_container_never_matches_substrings() {
        let a = ps_helper(|f| match f {
            PsFilter::All => vec![row("jellyfin", "img", "", "jellyfin", "jellyfin", &[])],
            _ => vec![],
        });
        let runner = Nodes::new()
            .up("nodea.host", a.clone())
            .up("nodeb.host", empty());
        let err = exec_container(&runner, &test_inv(), &test_cfg(), "jelly", None)
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
        assert!(
            a.calls_of(Method::DockerPs)
                .iter()
                .all(|c| c.params["filter"] != serde_json::json!("all")),
        );
    }

    #[test]
    fn which_returns_all_matches_not_ambiguity_error() {
        let m1 = make_match("nodeA", "svc", "c1");
        let m2 = make_match("nodeB", "svc", "c2");
        assert!(resolve_target(vec![m1.clone(), m2.clone()], None).is_err());
        let wr = WhichResult {
            query: "svc".to_string(),
            matches: vec![m1, m2],
            skipped: Vec::new(),
            notes: Vec::new(),
            kubernetes: vec![],
        };
        assert_eq!(wr.matches.len(), 2);
    }

    // -----------------------------------------------------------------------
    // CD-7 regression: status() unknown node
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn status_unknown_node_returns_err() {
        let result = status(
            &Nodes::new(),
            &test_inv(),
            &test_cfg(),
            Some("does-not-exist"),
            None,
            false,
        )
        .await;
        match result {
            Err(HlError::UnknownNode { node }) => assert_eq!(node, "does-not-exist"),
            other => panic!("CD-7: expected UnknownNode, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn status_known_node_succeeds() {
        let a = ps_helper(|_| {
            vec![row(
                "jellyfin",
                "jellyfin/jellyfin:latest",
                "",
                "jellyfin",
                "jellyfin",
                &[],
            )]
        });
        let runner = Nodes::new().up("nodea.host", a);
        let sr = status(
            &runner,
            &test_inv(),
            &test_cfg(),
            Some("nodeA"),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(sr.nodes.len(), 1);
        assert_eq!(sr.nodes[0].node, "nodeA");
    }

    // -----------------------------------------------------------------------
    // CE-4 regression: which() rejects invalid service names at entry
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn which_rejects_leading_dash_service_name() {
        let result = which(&Nodes::new(), &test_inv(), &test_cfg(), "--no-deps", None).await;
        assert!(
            matches!(result, Err(HlError::InvalidInput { .. })),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn which_rejects_empty_and_overlong_service_names_as_invalid_input() {
        for bad in [String::new(), "a".repeat(65)] {
            let result = which(&Nodes::new(), &test_inv(), &test_cfg(), &bad, None).await;
            assert!(
                matches!(result, Err(HlError::InvalidInput { .. })),
                "{bad:?}: {result:?}"
            );
        }
        // 64 characters is the longest accepted name.
        let ok = "a".repeat(64);
        let runner = Nodes::new()
            .up("nodea.host", empty())
            .up("nodeb.host", empty());
        let result = which(&runner, &test_inv(), &test_cfg(), &ok, None).await;
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn which_rejects_shell_metachar_service_name() {
        let result = which(
            &Nodes::new(),
            &test_inv(),
            &test_cfg(),
            "svc;rm -rf /",
            None,
        )
        .await;
        assert!(
            matches!(result, Err(HlError::InvalidInput { .. })),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn which_accepts_valid_service_name() {
        let runner = Nodes::new()
            .up("nodea.host", empty())
            .up("nodeb.host", empty());
        let result = which(&runner, &test_inv(), &test_cfg(), "my-app_1", None).await;
        assert!(result.is_ok(), "{result:?}");
    }

    // ---- the removal preflight -------------------------------------------

    /// A `docker.ps` row of `project`/`service` in `state`, on `image`.
    fn pre_row(project: &str, service: &str, state: &str, image: &str) -> ContainerRow {
        ContainerRow {
            id: format!("{:0>64}", service.len()),
            name: format!("{project}-{service}"),
            state: state.to_string(),
            status: state.to_string(),
            image: image.to_string(),
            project: Some(project.to_string()),
            service: Some(service.to_string()),
            working_dir: None,
            config_files: None,
            ports: vec![],
        }
    }

    /// A helper that lists `rows` for project `myapp` and renders two of its
    /// networks: one compose owns, one external.
    fn pre_helper(rows: Vec<ContainerRow>) -> FakeHelper {
        let h = ps_helper(move |f| {
            if is_project(f, "myapp") {
                rows.clone()
            } else {
                vec![]
            }
        });
        h.on::<ComposeNetworks, _>(|_| {
            Ok(NetworksReport {
                ok: true,
                error: None,
                networks: vec![
                    ProjectNetwork {
                        key: "default".into(),
                        name: "myapp_default".into(),
                        external: false,
                        rendered: NetworkSpec::default(),
                        live: None,
                    },
                    ProjectNetwork {
                        key: "ext".into(),
                        name: "net-shared".into(),
                        external: true,
                        rendered: NetworkSpec::default(),
                        live: None,
                    },
                ],
                redactions: 0,
            })
        });
        h
    }

    fn pre_runner(rows: Vec<ContainerRow>) -> Nodes {
        Nodes::new().up("nodea.host", pre_helper(rows))
    }

    fn web() -> String {
        "web".to_string()
    }

    /// `rm` removes stopped containers only: the running one is kept, the
    /// stopped one goes, and only the narrowed service's rows are named.
    #[tokio::test]
    async fn remove_preflight_rm_keeps_a_running_container_and_removes_a_stopped_one() {
        let runner = pre_runner(vec![
            pre_row("myapp", "web", "running", "web:latest"),
            pre_row("myapp", "web", "exited", "web:latest"),
            pre_row("myapp", "db", "exited", "db:latest"),
        ]);
        let pre = remove_preflight(
            &runner,
            &test_inv(),
            &test_cfg(),
            "nodeA",
            "myapp",
            &CallerRole::Admin,
            RemoveOp::Rm,
            &[web()],
            None,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(pre.operation, "rm");
        assert_eq!(pre.volumes, "kept");
        assert!(pre.would_refuse.is_none(), "{pre:?}");
        // `db` is not what the run would name, so it is not in the answer.
        let got: Vec<(&str, &str, &str)> = pre
            .containers
            .iter()
            .map(|c| {
                (
                    c.name.as_str(),
                    c.state.as_str(),
                    match c.would {
                        Would::Remove => "remove",
                        Would::KeepRunning => "keep_running",
                        Would::StopAndRemove => "stop_and_remove",
                    },
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("myapp-web", "running", "keep_running"),
                ("myapp-web", "exited", "remove"),
            ]
        );
        // `rm` removes no networks and no images, so neither is reported.
        assert!(
            pre.networks.is_none() && pre.networks_omitted.is_none(),
            "{pre:?}"
        );
        assert!(pre.images.is_none(), "{pre:?}");
    }

    /// `down` stops and removes every container of the project, and names the
    /// networks it takes — the non-external ones only.
    #[tokio::test]
    async fn remove_preflight_down_stops_everything_and_names_the_networks() {
        let runner = pre_runner(vec![
            pre_row("myapp", "web", "running", "web:latest"),
            pre_row("myapp", "db", "exited", "db:latest"),
        ]);
        let pre = remove_preflight(
            &runner,
            &test_inv(),
            &test_cfg(),
            "nodeA",
            "myapp",
            &CallerRole::Admin,
            RemoveOp::Down,
            &[],
            None,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        let would: Vec<&str> = pre
            .containers
            .iter()
            .map(|c| match c.would {
                Would::Remove => "remove",
                Would::KeepRunning => "keep_running",
                Would::StopAndRemove => "stop_and_remove",
            })
            .collect();
        assert_eq!(would, ["stop_and_remove", "remove"]);
        assert_eq!(
            pre.networks.as_deref().unwrap_or_default().join(","),
            "myapp_default"
        );
        assert!(pre.networks_omitted.is_none(), "{pre:?}");
        assert!(pre.images.is_none(), "{pre:?}");
    }
    /// A tenant never sees the project's network list: the field is left out
    /// and the answer says why.
    #[tokio::test]
    async fn remove_preflight_down_omits_the_networks_for_a_tenant() {
        let runner = pre_runner(vec![pre_row("myapp", "web", "running", "web:latest")]);
        let pre = remove_preflight(
            &runner,
            &test_inv(),
            &test_cfg(),
            "nodeA",
            "myapp",
            &CallerRole::Tenant(crate::caller::TenantAllowance::none()),
            RemoveOp::Down,
            &[],
            None,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert!(pre.networks.is_none(), "{pre:?}");
        assert_eq!(pre.networks_omitted.as_deref(), Some("admin only"));
    }

    /// `rmi` reports the images of the containers it would take, once each,
    /// and the same container outcomes as `down`.
    #[tokio::test]
    async fn remove_preflight_rmi_reports_the_images() {
        let runner = pre_runner(vec![
            pre_row("myapp", "web", "running", "web:latest"),
            pre_row("myapp", "api", "running", "web:latest"),
            pre_row("myapp", "db", "exited", "db:latest"),
        ]);
        let pre = remove_preflight(
            &runner,
            &test_inv(),
            &test_cfg(),
            "nodeA",
            "myapp",
            &CallerRole::Admin,
            RemoveOp::Rmi,
            &[],
            None,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            pre.images.as_deref().unwrap_or_default().join(","),
            "web:latest,db:latest"
        );
        assert_eq!(
            pre.networks.as_deref().unwrap_or_default().join(","),
            "myapp_default"
        );
        assert_eq!(pre.containers.len(), 3);
    }

    /// `rm` narrowed to a service with no container acted on nothing, and the
    /// real run answers `no_matching_containers`: the preflight reports that
    /// refusal in an ok result, beside the empty list it read.
    #[tokio::test]
    async fn remove_preflight_rm_of_a_service_with_no_container_reports_the_refusal() {
        let runner = pre_runner(vec![pre_row("myapp", "db", "exited", "db:latest")]);
        let pre = remove_preflight(
            &runner,
            &test_inv(),
            &test_cfg(),
            "nodeA",
            "myapp",
            &CallerRole::Admin,
            RemoveOp::Rm,
            &[web()],
            None,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert!(pre.containers.is_empty(), "{pre:?}");
        let body = pre.would_refuse.expect("the refusal is reported");
        assert_eq!(body["error"], "no_matching_containers", "{body}");
        assert_eq!(body["services"], serde_json::json!(["web"]), "{body}");
    }

    /// A whole-project `rm` of a project with no containers is not that
    /// refusal: compose would succeed and remove nothing.
    #[tokio::test]
    async fn remove_preflight_whole_project_rm_of_an_empty_project_is_not_a_refusal() {
        let runner = pre_runner(vec![]);
        let pre = remove_preflight(
            &runner,
            &test_inv(),
            &test_cfg(),
            "nodeA",
            "myapp",
            &CallerRole::Admin,
            RemoveOp::Rm,
            &[],
            None,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert!(pre.containers.is_empty(), "{pre:?}");
        assert!(pre.would_refuse.is_none(), "{pre:?}");
    }

    /// The preflight asks the node for the project's containers and, for a
    /// verb that removes networks, its networks and who else needs one — and
    /// nothing else: no `compose.run`, no lock.
    #[tokio::test]
    async fn remove_preflight_asks_only_for_the_reads() {
        let h = pre_helper(vec![pre_row("myapp", "web", "running", "web:latest")]);
        h.with_networks(vec![live_net("myapp_default", "myapp", &["myapp-web"])]);
        let runner = Nodes::new().up("nodea.host", h.clone());
        remove_preflight(
            &runner,
            &test_inv(),
            &test_cfg(),
            "nodeA",
            "myapp",
            &CallerRole::Admin,
            RemoveOp::Down,
            &[],
            None,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        let methods: BTreeSet<&str> = h.methods().iter().map(|m| m.as_str()).collect();
        assert_eq!(
            methods,
            BTreeSet::from(["compose.networks", "docker.networks", "docker.ps"])
        );
        assert!(h.sessions().is_empty(), "a preflight takes no lock");
    }

    // ---- the stopped containers a removal leaves without a network -------

    /// A live network `name` of project `project`, with `members` attached.
    fn live_net(name: &str, project: &str, members: &[&str]) -> NetworkRow {
        NetworkRow {
            name: name.into(),
            labels: BTreeMap::from([("com.docker.compose.project".into(), project.into())]),
            members: members
                .iter()
                .map(|m| NetworkMember {
                    container: m.to_string(),
                    ipv4: None,
                })
                .collect(),
            ..NetworkRow::default()
        }
    }

    /// A node with `myapp` (one container up, one stopped, networks
    /// `myapp_default` and the external `net-shared`) and project `other`'s
    /// containers `others` (name, state).
    fn needs_helper(others: &[(&str, &str)]) -> FakeHelper {
        let mut rows = vec![
            pre_row("myapp", "web", "running", "web:latest"),
            pre_row("myapp", "old", "exited", "web:latest"),
        ];
        rows.extend(others.iter().map(|(name, state)| ContainerRow {
            name: name.to_string(),
            ..pre_row("other", "x", state, "x:latest")
        }));
        let h = pre_helper(vec![]);
        h.on::<DockerPs, _>(move |p| {
            let mut rows = rows.clone();
            if let PsFilter::Project(p) = &p.filter {
                rows.retain(|r| r.project.as_deref() == Some(p.as_str()));
            }
            Ok(rows)
        });
        h.with_networks(vec![
            live_net("myapp_default", "myapp", &["myapp-web"]),
            live_net("net-shared", "infra", &[]),
        ]);
        h
    }

    async fn pre_of(h: &FakeHelper, caller: CallerRole, op: RemoveOp) -> RemovePreflight {
        pre_with(h, caller, op, &BTreeSet::new()).await
    }

    async fn pre_with(
        h: &FakeHelper,
        caller: CallerRole,
        op: RemoveOp,
        with: &BTreeSet<String>,
    ) -> RemovePreflight {
        let runner = Nodes::new().up("nodea.host", h.clone());
        let (inv, cfg) = (test_inv(), test_cfg());
        remove_preflight(
            &runner,
            &inv,
            &cfg,
            "nodeA",
            "myapp",
            &caller,
            op,
            &[],
            None,
            with,
        )
        .await
        .unwrap()
    }

    fn needs_json(pre: &RemovePreflight) -> Value {
        serde_json::to_value(pre.stopped_users.as_ref().expect("a report")).unwrap()
    }

    /// The admin's `down` and `rmi` name the stopped containers that need a
    /// network the project owns: not its own, not a job, not one on another
    /// network only (an external one is not removed).
    #[tokio::test]
    async fn remove_preflight_names_the_stopped_containers_that_need_a_network() {
        for op in [RemoveOp::Down, RemoveOp::Rmi] {
            let h = needs_helper(&[
                ("other-idle", "exited"),
                ("other-new", "created"),
                ("other-job", "exited"),
                ("other-ext", "exited"),
                ("other-up", "running"),
            ]);
            h.with_stopped_containers(&[
                ("myapp-old", &["myapp_default"], false),
                ("other-idle", &["myapp_default", "net-shared"], false),
                ("other-new", &["myapp_default"], false),
                ("other-job", &["myapp_default"], true),
                ("other-ext", &["net-shared"], false),
            ]);
            let pre = pre_of(&h, CallerRole::Admin, op).await;
            assert_eq!(
                needs_json(&pre),
                serde_json::json!({
                    "needs": [{"network": "myapp_default",
                               "containers": ["other-idle", "other-new"]}],
                    "not_checked": [],
                })
            );
            assert!(pre.would_refuse.is_none(), "a report refuses nothing");
        }
    }

    /// Nobody needs one: the report says so, with nothing left unchecked.
    #[tokio::test]
    async fn remove_preflight_reports_no_stopped_container() {
        let h = needs_helper(&[("other-ext", "exited")]);
        h.with_stopped_containers(&[("other-ext", &["net-shared"], false)]);
        let pre = pre_of(&h, CallerRole::Admin, RemoveOp::Down).await;
        assert_eq!(
            needs_json(&pre),
            serde_json::json!({"needs": [], "not_checked": []})
        );
        assert!(pre.stopped_users.unwrap().lines().is_empty());
    }

    /// Docker keeps a network something else is attached to, compose removes
    /// none that carries another project's label, and one that does not exist
    /// is not removed: no stopped container loses it, and none is inspected.
    #[tokio::test]
    async fn a_network_the_removal_leaves_is_not_reported() {
        for live in [
            vec![live_net("myapp_default", "myapp", &["other-up"])],
            vec![live_net("myapp_default", "infra", &[])],
            vec![],
        ] {
            let h = needs_helper(&[("other-idle", "exited"), ("other-up", "running")]);
            h.with_stopped_containers(&[("other-idle", &["myapp_default"], false)]);
            h.with_networks(live);
            let pre = pre_of(&h, CallerRole::Admin, RemoveOp::Down).await;
            assert_eq!(pre.stopped_users, Some(NetworkNeeds::default()));
            assert!(!h.methods().contains(&Method::DockerContainerDetail));
        }
    }

    /// A container the same run removes with its own project loses nothing.
    #[tokio::test]
    async fn a_container_the_same_run_removes_is_not_reported() {
        let h = needs_helper(&[("other-idle", "exited")]);
        h.with_stopped_containers(&[("other-idle", &["myapp_default"], false)]);
        let with = BTreeSet::from(["other".to_string()]);
        let pre = pre_with(&h, CallerRole::Admin, RemoveOp::Down, &with).await;
        assert_eq!(pre.stopped_users, Some(NetworkNeeds::default()));
    }

    /// What cannot be read is said, and what can is still named: one failed
    /// inspect, no container list, no render, no network list.
    #[tokio::test]
    async fn an_unreadable_part_of_the_report_is_not_checked() {
        let fail = || HelperError::new(ErrorKind::Internal, "broken");
        let others = [("other-bad", "exited"), ("other-idle", "exited")];
        let stopped: &[(&str, &[&str], bool)] = &[("other-idle", &["myapp_default"], false)];
        let named = serde_json::json!([{"network": "myapp_default", "containers": ["other-idle"]}]);

        // `other-bad` has no canned detail: its inspect fails.
        let h = needs_helper(&others);
        h.with_stopped_containers(stopped);
        let v = needs_json(&pre_of(&h, CallerRole::Admin, RemoveOp::Down).await);
        assert_eq!(v["needs"], named, "{v}");
        let why = v["not_checked"][0].as_str().unwrap();
        assert!(why.contains("other-bad could not be inspected"), "{why}");

        // The project's own list still answers; the node's does not.
        let h = needs_helper(&others);
        h.on::<DockerPs, _>(move |p| match p.filter {
            PsFilter::All => Err(fail()),
            _ => Ok(vec![pre_row("myapp", "web", "running", "web:latest")]),
        });
        let pre = pre_of(&h, CallerRole::Admin, RemoveOp::Down).await;
        let v = needs_json(&pre);
        assert_eq!(v["needs"], serde_json::json!([]), "{v}");
        let why = v["not_checked"][0].as_str().unwrap();
        assert!(why.contains("containers could not be listed"), "{why}");
        assert_eq!(pre.networks.unwrap(), ["myapp_default"]);

        let h = needs_helper(&others);
        h.on::<ComposeNetworks, _>(move |_| Err(fail()));
        let v = needs_json(&pre_of(&h, CallerRole::Admin, RemoveOp::Down).await);
        let why = v["not_checked"][0].as_str().unwrap();
        assert!(
            why.contains("could not be rendered (") && why.contains("broken"),
            "{why}"
        );

        // No network list, a cut one, or a cut member list: the network counts,
        // that docker may keep it is said, and what is only paused (docker
        // keeps its network) is not called stopped.
        let cut = |networks: Vec<NetworkRow>| NetworksResult {
            networks,
            truncated: true,
        };
        let members_cut = NetworkRow {
            members_truncated: true,
            ..live_net("myapp_default", "myapp", &["myapp-web"])
        };
        for (live, cause) in [
            (None, "broken"),
            (Some(cut(vec![])), "network list is truncated"),
            (
                Some(cut(vec![members_cut])),
                "attached containers is truncated",
            ),
        ] {
            let h = needs_helper(&[
                ("other-idle", "exited"),
                ("other-paused", "paused"),
                ("other-again", "restarting"),
            ]);
            h.with_stopped_containers(&[
                ("other-idle", &["myapp_default"], false),
                ("other-paused", &["myapp_default"], false),
                ("other-again", &["myapp_default"], false),
            ]);
            h.on::<DockerNetworks, _>(move |_| live.clone().ok_or_else(fail));
            let v = needs_json(&pre_of(&h, CallerRole::Admin, RemoveOp::Down).await);
            assert_eq!(v["needs"], named, "{v}");
            assert_eq!(v["not_checked"].as_array().unwrap().len(), 1, "{v}");
            let why = v["not_checked"][0].as_str().unwrap();
            assert!(
                why.starts_with("whether docker would keep network myapp_default could not")
                    && why.contains(cause),
                "{why}"
            );
        }
    }

    /// A tenant is told other projects' containers were not checked: no
    /// network and no container is named, and the node is asked for its own
    /// project's containers only.
    #[tokio::test]
    async fn a_tenants_report_names_nothing_and_reads_its_own_project_only() {
        let h = needs_helper(&[("other-idle", "exited")]);
        h.with_stopped_containers(&[("other-idle", &["myapp_default"], false)]);
        let tenant = CallerRole::Tenant(crate::caller::TenantAllowance::none());
        let pre = pre_of(&h, tenant, RemoveOp::Down).await;
        let v = needs_json(&pre);
        assert_eq!(v["needs"], serde_json::json!([]));
        assert_eq!(
            v["not_checked"],
            serde_json::json!([
                "other projects' stopped containers: a grant reads its own projects' \
                 containers only"
            ])
        );
        let whole = serde_json::to_string(&pre).unwrap();
        assert!(!whole.contains("other-idle") && !whole.contains("myapp_default"));
        assert_eq!(h.methods(), [Method::DockerPs]);
        assert!(h.calls()[0].params["filter"].to_string().contains("myapp"));
    }

    /// `rm` takes no network: it reads the project's containers and no more.
    #[tokio::test]
    async fn remove_preflight_rm_reads_no_stopped_users() {
        let h = needs_helper(&[("other-idle", "exited")]);
        let pre = pre_of(&h, CallerRole::Admin, RemoveOp::Rm).await;
        assert!(pre.stopped_users.is_none());
        assert_eq!(h.methods(), [Method::DockerPs]);
    }

    /// Several projects in one run cost one container list and one network
    /// list, and each gets its own report.
    #[tokio::test]
    async fn removal_needs_reads_the_node_once_for_every_project() {
        let h = needs_helper(&[("other-idle", "exited")]);
        h.with_stopped_containers(&[("other-idle", &["myapp_default"], false)]);
        let runner = Nodes::new().up("nodea.host", h.clone());
        let projects = BTreeSet::from(["myapp".to_string(), "second".to_string()]);
        let found = network_users::removal_needs(
            &runner,
            &test_inv(),
            &test_cfg(),
            &CallerRole::Admin,
            "nodeA",
            &projects,
        )
        .await;
        assert_eq!(found["myapp"].needs[0].containers, ["other-idle"]);
        assert_eq!(found["second"], NetworkNeeds::default());
        assert_eq!(h.calls_of(Method::DockerPs).len(), 1);
        assert_eq!(h.calls_of(Method::DockerNetworks).len(), 1);
    }
}
