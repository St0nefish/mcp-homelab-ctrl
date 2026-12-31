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
    NetworksReport, PsFilter,
};
use hlctrl_priv::proto::role::{CallerKind, Role};
use hlctrl_priv::proto::types::ProjectName;
use serde::Serialize;
use serde_json::{Value, json};

use super::ctx::LifecycleCtx;
use crate::caller::CallerRole;
use crate::config::Config;
use crate::discovery::{STATE_RUNNING, ps_on_node};
use crate::error::{HlError, Result};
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
    Ok(inspect(&ctx.client(node)?, &role, listed, networks).await)
}

/// Which of the containers `listed` that are not running need which of
/// `networks`, by inspecting each.
async fn inspect(
    client: &PrivClient,
    role: &Role,
    listed: Vec<ContainerRow>,
    networks: &BTreeSet<String>,
) -> StoppedUsers {
    let mut out = StoppedUsers::default();
    let mut found: Vec<_> = stream::iter(listed.into_iter().filter(|c| c.state != STATE_RUNNING))
        .map(|c| async move {
            let detail = match ContainerRef::parse(&c.name) {
                Ok(container) => {
                    client
                        .call::<DockerContainerDetail>(&ContainerParams {
                            container,
                            role: role.clone(),
                        })
                        .await
                }
                Err(e) => Err(HlError::InvalidInput {
                    message: e.to_string(),
                }),
            };
            (c.name, detail)
        })
        .buffer_unordered(INSPECT_PARALLEL)
        .collect()
        .await;
    found.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, detail) in found {
        match detail {
            Ok(d) if d.labels.get(ONEOFF_LABEL).map(String::as_str) == Some(ONEOFF_TRUE) => {}
            Ok(d) => {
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
            Err(HlError::NotFound { .. }) => {}
            Err(e) => out
                .unknown
                .push(format!("{name} could not be inspected ({e})")),
        }
    }
    out
}

/// The longest a compose removal waits for its report: past it nothing is
/// known, and the removal goes on.
const REPORT_BOUND: Duration = Duration::from_secs(10);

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
/// their docker names; [`NOT_RENDERED`] when there is no render.
pub(crate) fn own_networks(
    report: Result<NetworksReport>,
) -> std::result::Result<Vec<String>, &'static str> {
    match report {
        Ok(r) if r.ok => Ok(r
            .networks
            .into_iter()
            .filter(|n| !n.external)
            .map(|n| n.name)
            .collect()),
        _ => Err(NOT_RENDERED),
    }
}

/// For each of `projects` on `node`, which one run takes `down` (or `rmi`):
/// the stopped containers that need one of its networks. Read it before the
/// removal, which takes the networks. It never fails and is bounded in time:
/// what could not be read is in [`NetworkNeeds::not_checked`].
pub async fn removal_needs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: &CallerRole,
    node: &str,
    projects: &BTreeSet<String>,
) -> BTreeMap<String, NetworkNeeds> {
    if caller.kind() == CallerKind::Tenant {
        return all(projects, UNCHECKED_BY_TENANT);
    }
    let read = async {
        let own = stream::iter(projects.iter().cloned())
            .map(|p| async move {
                let r = crate::self_network::project_networks(runner, inv, cfg, node, &p).await;
                (p, own_networks(r))
            })
            .buffer_unordered(INSPECT_PARALLEL)
            .collect()
            .await;
        read_needs(runner, inv, cfg, node, own, projects).await
    };
    bounded(REPORT_BOUND, projects, read).await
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
    own: std::result::Result<Vec<String>, &'static str>,
    with: &BTreeSet<String>,
) -> NetworkNeeds {
    if caller.kind() == CallerKind::Tenant {
        return NetworkNeeds::unchecked(UNCHECKED_BY_TENANT);
    }
    let one = BTreeSet::from([project.to_string()]);
    let taken = with | &one;
    let own = BTreeMap::from([(project.to_string(), own)]);
    let mut found = bounded(
        REPORT_BOUND,
        &one,
        read_needs(runner, inv, cfg, node, own, &taken),
    )
    .await;
    found.remove(project).unwrap_or_default()
}

/// Nothing checked of `projects`, for the one reason `why`.
fn all(projects: &BTreeSet<String>, why: &str) -> BTreeMap<String, NetworkNeeds> {
    projects
        .iter()
        .map(|p| (p.clone(), NetworkNeeds::unchecked(why)))
        .collect()
}

/// `read`, or, past `bound`, that nothing of `projects` is known.
async fn bounded(
    bound: Duration,
    projects: &BTreeSet<String>,
    read: impl Future<Output = BTreeMap<String, NetworkNeeds>>,
) -> BTreeMap<String, NetworkNeeds> {
    match tokio::time::timeout(bound, read).await {
        Ok(found) => found,
        Err(_) => {
            let s = bound.as_secs();
            all(
                projects,
                &format!("stopped containers: the reads took longer than {s} s"),
            )
        }
    }
}

/// The admin's report of each project of `own` (its networks, or why they are
/// not known), for a removal that takes the projects `taken`. One container
/// list, one network list and one inspect per container, however many
/// projects.
///
/// A network counts when docker would let it go: it exists, it carries the
/// project's label (compose removes no other), and nothing outside `taken` is
/// attached to it. Where the networks cannot be listed, every one counts.
async fn read_needs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
    own: BTreeMap<String, std::result::Result<Vec<String>, &'static str>>,
    taken: &BTreeSet<String>,
) -> BTreeMap<String, NetworkNeeds> {
    let mut out = BTreeMap::new();
    let mut nets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (project, own) in own {
        match own {
            Ok(own) if own.is_empty() => {
                out.insert(project, NetworkNeeds::default());
            }
            Ok(own) => {
                nets.insert(project, own.into_iter().collect());
            }
            Err(why) => {
                out.insert(project, NetworkNeeds::unchecked(why));
            }
        }
    }
    let Some(entry) = inv.get(node).filter(|_| !nets.is_empty()) else {
        return out;
    };
    let (host, user) = (&entry.ssh_host, &cfg.deploy_user);
    let client = runner.priv_client(host, user);
    let (listed, live) = tokio::join!(
        ps_on_node(runner, host, user, PsFilter::All, true),
        client.docker_networks(&Role::Admin),
    );
    let mut listed = match listed {
        Ok(rows) => rows,
        Err(e) => {
            let why = format!("the containers could not be listed ({e})");
            out.extend(
                nets.into_keys()
                    .map(|p| (p, NetworkNeeds::unchecked(why.clone()))),
            );
            return out;
        }
    };
    let goes = |c: &ContainerRow| c.project.as_ref().is_some_and(|p| taken.contains(p));
    if let Ok(live) = live {
        let leaving: BTreeSet<&str> = listed
            .iter()
            .filter(|c| goes(c))
            .map(|c| c.name.as_str())
            .collect();
        for (project, names) in &mut nets {
            names.retain(|n| match live.networks.iter().find(|r| r.name == *n) {
                Some(r) => {
                    r.compose_project() == Some(project.as_str())
                        && r.members
                            .iter()
                            .all(|m| leaving.contains(m.container.as_str()))
                }
                None => live.truncated,
            });
        }
    }
    let asked: BTreeSet<String> = nets.values().flatten().cloned().collect();
    listed.retain(|c| !goes(c));
    let found = if asked.is_empty() {
        StoppedUsers::default()
    } else {
        inspect(&client, &Role::Admin, listed, &asked).await
    };
    for (project, names) in nets {
        let report = if names.is_empty() {
            NetworkNeeds::default()
        } else {
            found.report(&names)
        };
        out.insert(project, report);
    }
    out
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
    use super::*;

    /// A node that does not answer holds a removal up for the bound at most.
    #[tokio::test]
    async fn a_report_past_its_bound_is_not_checked() {
        let projects = BTreeSet::from(["myapp".to_string()]);
        let found = bounded(Duration::ZERO, &projects, std::future::pending()).await;
        assert!(found["myapp"].needs.is_empty());
        assert!(
            found["myapp"].not_checked[0].contains("took longer than 0 s"),
            "{found:?}"
        );
    }
}
