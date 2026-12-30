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
//! `homelab_compose_remove` and `hlctrl compose` `down` and `rmi` do not ask.

use std::collections::{BTreeMap, BTreeSet};

use futures::stream::{self, StreamExt};
use hlctrl_priv::proto::docker_ops::{
    ContainerParams, ContainerRef, DETAIL_LIST_MAX, DockerContainerDetail, PsFilter,
};
use hlctrl_priv::proto::role::{CallerKind, Role};
use hlctrl_priv::proto::types::ProjectName;
use serde_json::{Value, json};

use super::ctx::LifecycleCtx;
use crate::error::{HlError, Result};
use crate::node_ops::{ONEOFF_LABEL, ONEOFF_TRUE};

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
            .map(|(n, by)| {
                let by = by.join(", ");
                format!("stopped containers need network {n} and cannot start without it: {by}")
            })
            .collect();
        if !self.unknown.is_empty() {
            said.push(format!(
                "some stopped containers could not be checked: {}",
                self.unknown.join("; ")
            ));
        }
        (!said.is_empty()).then(|| said.join("; "))
    }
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
    let mut out = StoppedUsers::default();
    if networks.is_empty() {
        return Ok(out);
    }
    let (filter, role) = match ctx.caller.kind() {
        CallerKind::Admin => (PsFilter::All, Role::Admin),
        CallerKind::Tenant => (PsFilter::Project(project.clone()), ctx.role_for(project)),
    };
    let host = &ctx.entry(node)?.ssh_host;
    let listed = crate::discovery::ps_on_node(
        ctx.runner.as_ref(),
        host,
        &ctx.cfg.deploy_user,
        filter,
        true,
    )
    .await?;
    let client = &ctx.client(node)?;
    let role = &role;
    let mut found: Vec<_> = stream::iter(
        listed
            .into_iter()
            .filter(|c| c.state != crate::discovery::STATE_RUNNING && !leaving.contains(&c.name)),
    )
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
    Ok(out)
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
