//! Which containers that are not running still need a docker network.
//!
//! `docker network inspect`, and so `docker.networks`, lists running members
//! only, and docker removes a network a stopped container is configured on:
//! that container can then not start. Every path that removes a network asks
//! here first ([`stopped_users`], or [`refuse_needed`] for the refusal).

use std::collections::{BTreeMap, BTreeSet};

use futures::stream::{self, StreamExt};
use hlctrl_priv::proto::docker_ops::{
    ContainerParams, ContainerRef, DETAIL_LIST_MAX, DockerContainerDetail, PsFilter,
};
use hlctrl_priv::proto::role::{CallerKind, Role};
use hlctrl_priv::proto::types::ProjectName;
use hlctrl_priv::proto::{ErrorKind, HelperError};

use super::ctx::LifecycleCtx;
use crate::error::{HlError, Result};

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
    pub(super) fn of(&self, network: &str) -> Need {
        match self.by.get(network) {
            Some(by) => Need::By(by.clone()),
            None if self.unknown.is_empty() => Need::None,
            None => Need::Unknown(self.unknown.join("; ")),
        }
    }
}

/// The containers on `node` that are not running and need one of
/// `networks`, less those in `leaving` (which the caller removes too).
///
/// For the admin that is every container of the node. A tenant reads its own
/// `project`'s only: another project's stopped container is not looked at,
/// and a caller with a tenant says so ([`UNCHECKED_FOR_TENANT`]).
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

/// Refuse to remove any of `networks` while a stopped container needs it, in
/// the shape of the helper's own refusal of a network with containers
/// attached: `conflict`, reason `in_use`, `data.target` and
/// `data.containers`. It clears once the named containers are removed.
///
/// A container that could not be read refuses nothing: one unreadable
/// container anywhere on the node would otherwise stop every teardown, and
/// the most it can lose is a network its project's `up` makes again. Why it is
/// not known is returned, for the caller to say.
///
/// # Errors
///
/// As described; [`stopped_users`]'s.
pub(super) async fn refuse_needed(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    project: &ProjectName,
    networks: &BTreeSet<String>,
    leaving: &BTreeSet<String>,
) -> Result<Option<String>> {
    let users = stopped_users(ctx, node, project, networks, leaving).await?;
    let mut unchecked = None;
    for n in networks {
        let containers = match users.of(n) {
            Need::None => continue,
            Need::Unknown(why) => {
                unchecked = Some(why);
                continue;
            }
            Need::By(containers) => containers,
        };
        let error = HelperError::new(
            ErrorKind::Conflict,
            format!(
                "network {n} is needed by stopped containers ({}), which could not start \
                     without it; remove them first",
                containers.join(", ")
            ),
        )
        .with("reason", "in_use")
        .with("containers", containers);
        return Err(HlError::Helper {
            node: node.to_string(),
            error: Box::new(error.with("target", n.as_str())),
        });
    }
    Ok(unchecked)
}
