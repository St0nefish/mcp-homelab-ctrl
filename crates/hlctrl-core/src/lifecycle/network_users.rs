//! Which containers that are not running still need a docker network.
//!
//! `docker network inspect`, and so `docker.networks`, lists running members
//! only, and docker removes a network a stopped container is configured on:
//! that container can then not start.
//!
//! The planned network removals of [`super::service`] and [`super::orphan`]
//! keep a network a stopped container needs ([`StoppedUsers::of`]). A project
//! teardown and a route removal name such containers in the step the owner
//! approves and in its detail, and go ahead ([`StoppedUsers::note`]).
//!
//! The compose removals (`homelab_compose_remove`, `hlctrl compose`), whose
//! `down` and `rmi` take the project's own networks, report them the same way
//! ([`removal_needs`], [`NetworkNeeds`]): in the preflight, in an admin's
//! approval and in the result. It is a report, for both callers: it refuses
//! nothing, asks nothing of its own, and what it could not read it says
//! ([`NetworkNeeds::not_checked`]). The admin's reads the whole node. A
//! tenant's reads nothing: its removal takes its own project's containers,
//! and another project's are not its to see.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use hlctrl_priv::proto::docker_ops::{
    ContainerParams, ContainerRef, ContainerRow, DETAIL_LIST_MAX, DockerContainerDetail,
    NetworksReport, NetworksResult, PsFilter,
};
use hlctrl_priv::proto::role::{CallerKind, Role};
use hlctrl_priv::proto::types::ProjectName;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::Instant;

use super::ctx::LifecycleCtx;
use crate::caller::CallerRole;
use crate::config::Config;
use crate::discovery::{STATE_RUNNING, ps_on_node};
use crate::error::{HlError, Result, error_chain};
use crate::inventory::Inventory;
use crate::node_ops::{ONEOFF_LABEL, ONEOFF_TRUE};
use crate::priv_client::PrivClient;
use crate::ssh::SshRunner;

/// At most this many containers are inspected at once.
const INSPECT_PARALLEL: usize = 4;

/// What the containers that are not running need, of the networks asked
/// about.
#[derive(Debug, Default)]
pub(super) struct StoppedUsers {
    by: BTreeMap<String, Vec<String>>,
    unknown: Vec<String>,
}

/// Whether a stopped container needs one network.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Need {
    None,
    /// These do.
    By(Vec<String>),
    /// None is seen to, and why that is not known for all of them.
    Unknown(String),
}

impl StoppedUsers {
    /// [`stopped_users`] for a removal that goes ahead whatever it finds: a
    /// container list that cannot be read is one more thing not known. One
    /// attached to a network now (paused, restarting) is left out: docker
    /// refuses the removal for it.
    pub(super) async fn read(
        ctx: &LifecycleCtx<'_>,
        node: &str,
        project: &ProjectName,
        networks: &BTreeSet<String>,
        leaving: &BTreeSet<String>,
    ) -> Self {
        let mut leaving = leaving.clone();
        if let Ok(client) = ctx.client(node)
            && let Ok(live) = client.docker_networks(&Role::Admin).await
        {
            let rows = live.networks.into_iter();
            let asked = rows.filter(|n| networks.contains(&n.name));
            leaving.extend(asked.flat_map(|n| n.members).map(|m| m.container));
        }
        stopped_users(ctx, node, project, networks, &leaving)
            .await
            .unwrap_or_else(|e| Self {
                unknown: vec![format!("the containers could not be listed ({e})")],
                ..Self::default()
            })
    }

    pub(super) fn of(&self, network: &str) -> Need {
        match self.by.get(network) {
            Some(by) => Need::By(by.clone()),
            None if self.unknown.is_empty() => Need::None,
            None => Need::Unknown(self.unknown.join("; ")),
        }
    }

    /// Which stopped containers need which of `networks`, and what could not
    /// be read, in words for a step's text or detail. `None`: nothing to say.
    pub(super) fn note<'a>(
        &self,
        networks: impl IntoIterator<Item = &'a String>,
    ) -> Option<String> {
        let mut said: Vec<String> = networks
            .into_iter()
            .filter_map(|n| Some((n, self.by.get(n)?)))
            .map(|(n, by)| need_text(n, by))
            .collect();
        if !self.unknown.is_empty() {
            said.push(format!(
                "some stopped containers could not be checked: {}",
                self.unknown.join("; ")
            ));
        }
        (!said.is_empty()).then(|| said.join("; "))
    }

    /// What was found of `networks`, as a compose removal reports it.
    fn report(&self, networks: &BTreeSet<String>) -> NetworkNeeds {
        NetworkNeeds {
            needs: networks
                .iter()
                .filter_map(|n| {
                    Some(NetworkNeed {
                        network: n.clone(),
                        containers: self.by.get(n)?.clone(),
                    })
                })
                .collect(),
            not_checked: self.unknown.clone(),
        }
    }
}

/// `by` need `network`, in words.
fn need_text(network: &str, by: &[String]) -> String {
    format!(
        "stopped containers need network {network} and cannot start without it: {}",
        by.join(", ")
    )
}

/// The containers on `node` that are not running and need one of
/// `networks`, less those in `leaving` (which the caller removes too).
///
/// For the admin that is every container of the node. A tenant reads its own
/// `project`'s only: another project's stopped container is not looked at,
/// and a caller with a tenant says so ([`UNCHECKED_FOR_TENANT`]).
///
/// A compose one-off (a job, a `docker compose run`) is no user: nothing
/// starts it again.
///
/// # Errors
///
/// The container list. A container that cannot be inspected is not an error:
/// what it needs is unknown.
pub(super) async fn stopped_users(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    project: &ProjectName,
    networks: &BTreeSet<String>,
    leaving: &BTreeSet<String>,
) -> Result<StoppedUsers> {
    if networks.is_empty() {
        return Ok(StoppedUsers::default());
    }
    let (filter, role) = match ctx.caller.kind() {
        CallerKind::Admin => (PsFilter::All, Role::Admin),
        CallerKind::Tenant => (PsFilter::Project(project.clone()), ctx.role_for(project)),
    };
    let host = &ctx.entry(node)?.ssh_host;
    let user = &ctx.cfg.deploy_user;
    let mut listed = ps_on_node(ctx.runner.as_ref(), host, user, filter, true).await?;
    listed.retain(|c| !leaving.contains(&c.name));
    Ok(inspect(&ctx.client(node)?, &role, listed, networks, None).await)
}

/// Which of the containers `listed` that are not running need which of
/// `networks`, by inspecting each. One not answered by `deadline` is unknown,
/// and costs the others nothing.
async fn inspect(
    client: &PrivClient,
    role: &Role,
    listed: Vec<ContainerRow>,
    networks: &BTreeSet<String>,
    deadline: Option<Instant>,
) -> StoppedUsers {
    let mut out = StoppedUsers::default();
    let mut found: Vec<_> = stream::iter(listed.into_iter().filter(|c| c.state != STATE_RUNNING))
        .map(|c| async move {
            let detail = match ContainerRef::parse(&c.name) {
                Ok(container) => {
                    let params = ContainerParams {
                        container,
                        role: role.clone(),
                    };
                    let read = client.call::<DockerContainerDetail>(&params);
                    match deadline {
                        Some(at) => tokio::time::timeout_at(at, read).await.ok(),
                        None => Some(read.await),
                    }
                }
                Err(e) => Some(Err(HlError::InvalidInput {
                    message: e.to_string(),
                })),
            };
            (c.name, detail)
        })
        .buffer_unordered(INSPECT_PARALLEL)
        .collect()
        .await;
    found.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, detail) in found {
        match detail {
            Some(Ok(d)) if d.labels.get(ONEOFF_LABEL).map(String::as_str) == Some(ONEOFF_TRUE) => {}
            Some(Ok(d)) => {
                if d.networks.len() >= DETAIL_LIST_MAX {
                    out.unknown
                        .push(format!("the network list of {name} is truncated"));
                }
                let needed: BTreeSet<String> = d.networks.into_iter().map(|n| n.name).collect();
                for n in needed.intersection(networks) {
                    out.by.entry(n.clone()).or_default().push(name.clone());
                }
            }
            // Gone since the list.
            Some(Err(HlError::NotFound { .. })) => {}
            None => out
                .unknown
                .push(format!("{name} could not be inspected ({LATE})")),
            Some(Err(e)) => out
                .unknown
                .push(format!("{name} could not be inspected ({e})")),
        }
    }
    out
}

/// The longest a compose removal waits for its report. The first half is for
/// the lists and the projects' renders, the rest for the inspects, so neither
/// can use up the other's time. What is late is not known, and the removal
/// goes on.
const REPORT_BOUND: Duration = Duration::from_secs(10);

/// Why a read that missed its deadline is not known.
const LATE: &str = "no answer in time";

/// `read`, or in words why it is not known: its error, or that it was late.
async fn by<T>(
    deadline: Instant,
    read: impl Future<Output = Result<T>>,
) -> std::result::Result<T, String> {
    match tokio::time::timeout_at(deadline, read).await {
        Ok(r) => r.map_err(|e| error_chain(&e)),
        Err(_) => Err(LATE.to_string()),
    }
}

/// What a compose removal says when the project does not render.
pub(crate) const NOT_RENDERED: &str = "the project's networks could not be rendered";

/// What a tenant's compose removal did not check.
const UNCHECKED_BY_TENANT: &str = "other projects' stopped containers: a grant reads its own \
     projects' containers only";

/// The stopped containers that need a network a compose `down` or `rmi`
/// takes away.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NetworkNeeds {
    /// Each network a stopped container needs, by name. The admin's: a
    /// tenant's is empty.
    pub needs: Vec<NetworkNeed>,
    /// What could not be read, or is not the caller's to read, in words.
    /// Empty: everything was checked.
    pub not_checked: Vec<String>,
}

/// One network, and the stopped containers that cannot start without it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkNeed {
    pub network: String,
    pub containers: Vec<String>,
}

impl NetworkNeeds {
    fn unchecked(why: impl Into<String>) -> Self {
        Self {
            needs: Vec::new(),
            not_checked: vec![why.into()],
        }
    }

    /// The report in words, a line per network and per thing not checked:
    /// none when there is nothing to say. Names and errors are the node's
    /// text, not escaped.
    pub fn lines(&self) -> Vec<String> {
        let needs = self.needs.iter();
        needs
            .map(|n| need_text(&n.network, &n.containers))
            .chain(self.not_checked.iter().map(|w| format!("not checked: {w}")))
            .collect()
    }
}

/// The networks of a project's render that compose makes and removes, by
/// their docker names; [`NOT_RENDERED`] with the cause when there is no
/// render (the admin's to see).
pub(crate) fn own_networks(
    report: std::result::Result<NetworksReport, String>,
) -> std::result::Result<Vec<String>, String> {
    let why = match report {
        Ok(r) if r.ok => {
            let own = r.networks.into_iter().filter(|n| !n.external);
            return Ok(own.map(|n| n.name).collect());
        }
        Ok(r) => r.error.unwrap_or_else(|| "no reason given".to_string()),
        Err(why) => why,
    };
    Err(format!("{NOT_RENDERED} ({})", why.trim()))
}

/// For each of `projects` on `node`, which one run takes `down` (or `rmi`):
/// the stopped containers that need one of its networks. Read it before the
/// removal, which takes the networks. It never fails and is bounded in time:
/// what could not be read is in [`NetworkNeeds::not_checked`], and the rest
/// is reported.
pub async fn removal_needs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: &CallerRole,
    node: &str,
    projects: &BTreeSet<String>,
) -> BTreeMap<String, NetworkNeeds> {
    if caller.kind() == CallerKind::Tenant {
        let none = || NetworkNeeds::unchecked(UNCHECKED_BY_TENANT);
        return projects.iter().map(|p| (p.clone(), none())).collect();
    }
    removal_needs_within(REPORT_BOUND, runner, inv, cfg, node, projects).await
}

/// The admin's [`removal_needs`], within `bound`.
async fn removal_needs_within(
    bound: Duration,
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
    projects: &BTreeSet<String>,
) -> BTreeMap<String, NetworkNeeds> {
    if inv.get(node).is_none() {
        let none = || NetworkNeeds::unchecked(format!("node {node} is not in the inventory"));
        return projects.iter().map(|p| (p.clone(), none())).collect();
    }
    let lists = Instant::now() + bound / 2;
    let own = stream::iter(projects.iter().cloned())
        .map(|p| async move {
            let read = crate::self_network::project_networks(runner, inv, cfg, node, &p);
            let own = own_networks(by(lists, read).await);
            (p, own)
        })
        .buffer_unordered(INSPECT_PARALLEL)
        .collect();
    let (own, live) = tokio::join!(own, NodeLists::read(lists, runner, inv, cfg, node));
    live.needs(own, projects, lists + bound / 2).await
}

/// [`removal_needs`] of one project whose networks are `own`, in a run that
/// also takes the projects `with` on the node.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn project_needs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: &CallerRole,
    node: &str,
    project: &str,
    own: std::result::Result<Vec<String>, String>,
    with: &BTreeSet<String>,
) -> NetworkNeeds {
    if caller.kind() == CallerKind::Tenant {
        return NetworkNeeds::unchecked(UNCHECKED_BY_TENANT);
    }
    // Nothing to look for: the node is not asked.
    match &own {
        Ok(own) if own.is_empty() => return NetworkNeeds::default(),
        Err(why) => return NetworkNeeds::unchecked(why.clone()),
        Ok(_) => {}
    }
    let lists = Instant::now() + REPORT_BOUND / 2;
    let mut taken = with.clone();
    taken.insert(project.to_string());
    let mut found = NodeLists::read(lists, runner, inv, cfg, node)
        .await
        .needs(
            BTreeMap::from([(project.to_string(), own)]),
            &taken,
            lists + REPORT_BOUND / 2,
        )
        .await;
    found.remove(project).unwrap_or_default()
}

/// Whether docker's `state` is one a container needs a start from. A paused
/// or restarting one is not stopped: docker keeps the network it is on.
fn is_stopped(state: &str) -> bool {
    matches!(state, "created" | "exited" | "dead")
}

/// The admin's one container list and one network list of a node, or why
/// there is none.
struct NodeLists {
    client: PrivClient,
    containers: std::result::Result<Vec<ContainerRow>, String>,
    networks: std::result::Result<NetworksResult, String>,
}

impl NodeLists {
    async fn read(
        deadline: Instant,
        runner: &dyn SshRunner,
        inv: &Inventory,
        cfg: &Config,
        node: &str,
    ) -> Self {
        // The callers looked the node up.
        let host = inv.get(node).map_or(node, |e| e.ssh_host.as_str());
        let user = &cfg.deploy_user;
        let client = runner.priv_client(host, user);
        let (containers, networks) = tokio::join!(
            by(
                deadline,
                ps_on_node(runner, host, user, PsFilter::All, true)
            ),
            by(deadline, client.docker_networks(&Role::Admin)),
        );
        Self {
            client,
            containers,
            networks,
        }
    }

    /// Whether `project`'s down removes its network `name`: it exists, it
    /// carries the project's label (compose removes no other), and nothing
    /// but the containers `leaving` is attached to it. `Err`: not known, and
    /// why.
    fn goes(
        &self,
        project: &str,
        name: &str,
        leaving: &BTreeSet<&str>,
    ) -> std::result::Result<bool, String> {
        let live = self.networks.as_ref().map_err(Clone::clone)?;
        let Some(row) = live.networks.iter().find(|r| r.name == name) else {
            return if live.truncated {
                Err("the node's network list is truncated".to_string())
            } else {
                Ok(false)
            };
        };
        let mut members = row.members.iter();
        if row.compose_project() != Some(project)
            || !members.all(|m| leaving.contains(m.container.as_str()))
        {
            return Ok(false);
        }
        if row.members_truncated {
            return Err("its list of attached containers is truncated".to_string());
        }
        Ok(true)
    }

    /// The report of each project of `own` (its networks, or why they are not
    /// known), for a removal that takes the projects `taken`: one inspect per
    /// container, however many projects.
    ///
    /// A network whose fate is not known ([`Self::goes`]) counts, and is said
    /// to be unknown; only containers that are plainly stopped are named for
    /// it, since docker keeps the network of a paused one.
    async fn needs(
        self,
        own: BTreeMap<String, std::result::Result<Vec<String>, String>>,
        taken: &BTreeSet<String>,
        deadline: Instant,
    ) -> BTreeMap<String, NetworkNeeds> {
        let mut out: BTreeMap<String, NetworkNeeds> = BTreeMap::new();
        let taken_row = |c: &ContainerRow| c.project.as_ref().is_some_and(|p| taken.contains(p));
        let rows = self.containers.as_deref().unwrap_or_default();
        let leaving: BTreeSet<&str> = rows
            .iter()
            .filter(|c| taken_row(c))
            .map(|c| c.name.as_str())
            .collect();
        let mut nets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut unsure: BTreeSet<String> = BTreeSet::new();
        for (project, own) in own {
            let report = out.entry(project.clone()).or_default();
            let own = match own {
                Ok(own) if own.is_empty() => continue,
                Ok(own) => own,
                Err(why) => {
                    *report = NetworkNeeds::unchecked(why);
                    continue;
                }
            };
            if let Err(why) = &self.containers {
                *report =
                    NetworkNeeds::unchecked(format!("the containers could not be listed ({why})"));
                continue;
            }
            let mut unknown: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let names = nets.entry(project.clone()).or_default();
            for n in own {
                match self.goes(&project, &n, &leaving) {
                    Ok(false) => continue,
                    Ok(true) => {}
                    Err(why) => {
                        unknown.entry(why).or_default().push(n.clone());
                        unsure.insert(n.clone());
                    }
                }
                names.insert(n);
            }
            report.not_checked = unknown
                .into_iter()
                .map(|(why, n)| {
                    let n = n.join(", ");
                    format!("whether docker would keep network {n} could not be read ({why})")
                })
                .collect();
        }
        let asked: BTreeSet<String> = nets.values().flatten().cloned().collect();
        if asked.is_empty() {
            return out;
        }
        let up: BTreeSet<String> = rows
            .iter()
            .filter(|c| !is_stopped(&c.state))
            .map(|c| c.name.clone())
            .collect();
        let others = rows.iter().filter(|c| !taken_row(c)).cloned().collect();
        let mut found = inspect(&self.client, &Role::Admin, others, &asked, Some(deadline)).await;
        for n in &unsure {
            if let Some(by) = found.by.get_mut(n) {
                by.retain(|c| !up.contains(c));
            }
        }
        found.by.retain(|_, by| !by.is_empty());
        for (project, names) in nets.into_iter().filter(|(_, n)| !n.is_empty()) {
            let NetworkNeeds { needs, not_checked } = found.report(&names);
            let report = out.entry(project).or_default();
            report.needs = needs;
            report.not_checked.extend(not_checked);
        }
        out
    }
}

/// What a tenant's removal of a network says it did not check.
pub(super) const UNCHECKED_FOR_TENANT: &str = "whether a stopped container of another project \
     needs it was not checked: a grant reads its own projects' containers only";

/// The [`StoppedUsers::note`] of all of `networks`, read now.
pub(super) async fn stopped_note(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    project: &ProjectName,
    networks: &BTreeSet<String>,
    leaving: &BTreeSet<String>,
) -> Option<String> {
    StoppedUsers::read(ctx, node, project, networks, leaving)
        .await
        .note(networks)
}

/// Add `note` to a step detail's `note`, after what it already says.
pub(super) fn add_note(detail: &mut Value, note: Option<String>) {
    let Some(note) = note else { return };
    if !detail.is_object() {
        *detail = json!({});
    }
    detail["note"] = match detail["note"].as_str() {
        Some(had) => format!("{had}; {note}").into(),
        None => note.into(),
    };
}

#[cfg(test)]
mod tests {
    use hlctrl_priv::proto::docker_ops::{
        ComposeNetworks, DockerPs, NetworkRow, NetworkSpec, ProjectNetwork,
    };

    use super::*;
    use crate::priv_client::testing::FakeHelper;
    use crate::test_nodes::Nodes;

    /// The bound the slow tests run with; a slow read answers just past the
    /// half it had.
    const BOUND: Duration = Duration::from_secs(2);

    /// Hold a helper thread until `at`.
    fn hold_until(at: std::time::Instant) {
        std::thread::sleep(at.saturating_duration_since(std::time::Instant::now()));
    }

    /// Projects `fast` and `slow`, each with its network `<project>_default`,
    /// and the stopped containers `others` of project `other`, all on
    /// `fast_default`.
    fn node(others: &[&str]) -> FakeHelper {
        let h = FakeHelper::new();
        let rows: Vec<ContainerRow> = others
            .iter()
            .map(|n| ContainerRow {
                id: "0".repeat(64),
                name: n.to_string(),
                state: "exited".into(),
                status: "Exited".into(),
                image: "x:latest".into(),
                project: Some("other".into()),
                service: Some("x".into()),
                working_dir: None,
                config_files: None,
                ports: vec![],
            })
            .collect();
        h.on::<DockerPs, _>(move |_| Ok(rows.clone()));
        h.with_networks(
            ["fast", "slow"]
                .map(|p| NetworkRow {
                    name: format!("{p}_default"),
                    labels: [("com.docker.compose.project".into(), p.into())].into(),
                    ..Default::default()
                })
                .to_vec(),
        );
        h.on::<ComposeNetworks, _>(|p| Ok(render(p.project.as_str())));
        let detail: Vec<(&str, &[&str], bool)> = others
            .iter()
            .map(|n| (*n, &["fast_default"] as &[&str], false))
            .collect();
        h.with_stopped_containers(&detail);
        h
    }

    fn render(project: &str) -> NetworksReport {
        NetworksReport {
            ok: true,
            networks: vec![ProjectNetwork {
                key: "default".into(),
                name: format!("{project}_default"),
                external: false,
                rendered: NetworkSpec::default(),
                live: None,
            }],
            ..Default::default()
        }
    }

    async fn needs_of(h: &FakeHelper) -> BTreeMap<String, NetworkNeeds> {
        let runner = Nodes::new().up("n1.host", h.clone());
        let inv = Inventory::from_str("nodes:\n    n1:\n        ssh_host: n1.host\n        ssh_user: u\n        enabled: true\n").unwrap();
        let cfg = Config::with_state_root("/x");
        let projects = BTreeSet::from(["fast".to_string(), "slow".to_string()]);
        removal_needs_within(BOUND, &runner, &inv, &cfg, "n1", &projects).await
    }

    fn named(containers: &[&str]) -> Vec<NetworkNeed> {
        vec![NetworkNeed {
            network: "fast_default".into(),
            containers: containers.iter().map(ToString::to_string).collect(),
        }]
    }

    /// A project whose render is late is not known; the one beside it is
    /// reported whole.
    #[tokio::test]
    async fn a_slow_render_costs_the_other_projects_nothing() {
        let h = node(&["other-idle"]);
        let late = std::time::Instant::now() + BOUND / 2 + Duration::from_millis(200);
        h.on::<ComposeNetworks, _>(move |p| {
            if p.project.as_str() == "slow" {
                hold_until(late);
            }
            Ok(render(p.project.as_str()))
        });
        let found = needs_of(&h).await;
        assert_eq!(found["fast"].needs, named(&["other-idle"]), "{found:?}");
        assert!(found["fast"].not_checked.is_empty(), "{found:?}");
        assert_eq!(
            found["slow"].not_checked,
            ["the project's networks could not be rendered (no answer in time)"]
        );
    }

    /// A container whose inspect is late is named as not checked; the others
    /// are reported.
    #[tokio::test]
    async fn a_slow_inspect_costs_the_other_containers_nothing() {
        let h = node(&["other-idle", "other-slow"]);
        let late = std::time::Instant::now() + BOUND + Duration::from_millis(200);
        h.hold_container_detail("other-slow", late);
        let found = needs_of(&h).await;
        assert_eq!(found["fast"].needs, named(&["other-idle"]), "{found:?}");
        assert_eq!(
            found["fast"].not_checked,
            ["other-slow could not be inspected (no answer in time)"]
        );
    }

    /// A render that fails says why: the helper's error, or compose's.
    #[test]
    fn a_failed_render_carries_its_cause() {
        let refused = NetworksReport {
            error: Some("invalid compose file\n".into()),
            ..Default::default()
        };
        assert_eq!(
            own_networks(Ok(refused)).unwrap_err(),
            "the project's networks could not be rendered (invalid compose file)"
        );
        assert_eq!(
            own_networks(Err("locked".into())).unwrap_err(),
            "the project's networks could not be rendered (locked)"
        );
    }
}
