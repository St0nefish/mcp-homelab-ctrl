//! The MCP server's self-network guard: a compose operation that would
//! remove or recreate a network the server's own container is attached to.
//!
//! The server reaches its own node (and, through the `hlctrl` key's
//! `from=` pin, sometimes the node at all) from its address on those
//! networks. A `docker compose down` of the project that owns one removes
//! it, and an `up` or `rebuild` whose rendered definition of it differs
//! from the live network makes compose recreate it; either way the server
//! loses the connection mid-operation, and the helper then kills compose
//! half-way. So the server refuses those operations for every caller
//! (`down`, `rmi` and `rm`; `up` and `rebuild`).
//!
//! What is read, all through the node's helper:
//!
//! - [`own_networks`]: the networks of the server's own containers
//!   (`docker.container_detail`, the existing container inspect), found as
//!   the containers of its own compose project (`HLCTRL_MCP_SELF_PROJECT`
//!   on `HLCTRL_MCP_SELF_NODE`), and of its own service when
//!   `HLCTRL_MCP_SELF_SERVICE` is set;
//! - [`project_networks`]: the target project's top-level networks as
//!   compose renders them, each beside the live network of its name
//!   (`compose.networks`).
//!
//! [`collisions`] decides. Its limits: a definition is compared field by
//! field ([`differences`]), on what the render sets, which approximates
//! compose's own `com.docker.compose.config-hash` comparison rather than
//! reproducing it; an option or label the render drops, and a field the
//! render leaves to the daemon's default, are not seen as a change.

use std::collections::BTreeSet;

use hlctrl_priv::proto::docker_ops::{
    ComposeNetworks, ContainerParams, ContainerRef, DockerContainerDetail, IpamPool, NetworkSpec,
    NetworksParams, NetworksReport,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::ProjectName;

use crate::config::Config;
use crate::discovery;
use crate::error::{HlError, Result};
use crate::inventory::Inventory;
use crate::ssh::SshRunner;

/// What a compose operation does to the project's own networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// `down` and `rmi` (`down --rmi all`): every network the project
    /// declares non-external is removed. `rm` is guarded alike.
    Removes,
    /// `up`, `rebuild`: a network the project declares non-external whose
    /// rendered definition differs from the live one is recreated.
    Recreates,
}

impl Effect {
    /// The effect of compose op `op` (`compose.down`, ...), or `None` for an
    /// op that never removes or recreates a network.
    pub fn of_op(op: &str) -> Option<Self> {
        match op {
            "compose.down" | "compose.rmi" | "compose.rm" => Some(Effect::Removes),
            "compose.up" | "compose.rebuild" => Some(Effect::Recreates),
            _ => None,
        }
    }
}

/// One network of the server's own the operation would take away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collision {
    /// The docker name of the network.
    pub network: String,
    /// Its key in the project's compose file.
    pub key: String,
    pub effect: Effect,
    /// For [`Effect::Recreates`], the fields whose rendered value differs
    /// from the live network's ([`differences`]).
    pub differs: Vec<&'static str>,
}

/// The networks of `report` that operation `effect` would remove or
/// recreate and that are among `own`, the server's own networks.
///
/// - an external network is never touched by compose;
/// - [`Effect::Removes`]: every other network the project declares;
/// - [`Effect::Recreates`]: one that exists, was created by `project`
///   (compose recreates only its own; for another project's it fails
///   instead), and whose rendered definition [`differences`] finds changed.
///
/// A report that did not render (`ok: false`) collides with nothing:
/// compose cannot run the operation either.
pub fn collisions(
    effect: Effect,
    project: &str,
    own: &BTreeSet<String>,
    report: &NetworksReport,
) -> Vec<Collision> {
    if !report.ok {
        return Vec::new();
    }
    let mut out = Vec::new();
    for n in &report.networks {
        if n.external || !own.contains(&n.name) {
            continue;
        }
        match effect {
            Effect::Removes => out.push(Collision {
                network: n.name.clone(),
                key: n.key.clone(),
                effect,
                differs: Vec::new(),
            }),
            Effect::Recreates => {
                let Some(live) = &n.live else { continue };
                if live.project.as_deref() != Some(project) {
                    continue;
                }
                let differs = differences(&n.rendered, &live.spec);
                if !differs.is_empty() {
                    out.push(Collision {
                        network: n.name.clone(),
                        key: n.key.clone(),
                        effect,
                        differs,
                    });
                }
            }
        }
    }
    out
}

/// The fields whose rendered value differs from the live network's, judged
/// on what the render sets:
///
/// - `driver` (absent: `bridge`), `internal` and `attachable` (absent:
///   `false`), which compose always passes;
/// - `enable_ipv6` and `ipam.driver`, when the render sets them;
/// - `driver_opts`: each rendered option against the live one;
/// - `ipam.config`, when the render sets it: as many pools, each rendered
///   subnet live, with the gateway and range it sets;
/// - `labels` (compose's own `com.docker.compose.*` set apart): equal.
pub fn differences(rendered: &NetworkSpec, live: &NetworkSpec) -> Vec<&'static str> {
    let mut out = Vec::new();
    let driver = |s: &NetworkSpec| s.driver.clone().unwrap_or_else(|| "bridge".to_string());
    if driver(rendered) != driver(live) {
        out.push("driver");
    }
    if rendered.internal.unwrap_or(false) != live.internal.unwrap_or(false) {
        out.push("internal");
    }
    if rendered.attachable.unwrap_or(false) != live.attachable.unwrap_or(false) {
        out.push("attachable");
    }
    if rendered
        .enable_ipv6
        .is_some_and(|v| Some(v) != live.enable_ipv6)
    {
        out.push("enable_ipv6");
    }
    if rendered
        .options
        .iter()
        .any(|(k, v)| live.options.get(k) != Some(v))
    {
        out.push("driver_opts");
    }
    if rendered
        .ipam_driver
        .as_ref()
        .is_some_and(|d| live.ipam_driver.as_ref().unwrap_or(&"default".to_string()) != d)
    {
        out.push("ipam.driver");
    }
    if !rendered.ipam.is_empty() && !pools_match(&rendered.ipam, &live.ipam) {
        out.push("ipam.config");
    }
    if rendered.labels != live.labels {
        out.push("labels");
    }
    out
}

fn pools_match(rendered: &[IpamPool], live: &[IpamPool]) -> bool {
    rendered.len() == live.len()
        && rendered.iter().all(|r| {
            live.iter().any(|l| {
                r.subnet
                    .as_ref()
                    .is_none_or(|s| l.subnet.as_ref() == Some(s))
                    && r.gateway
                        .as_ref()
                        .is_none_or(|g| l.gateway.as_ref() == Some(g))
                    && r.ip_range
                        .as_ref()
                        .is_none_or(|x| l.ip_range.as_ref() == Some(x))
            })
        })
}

/// The networks the server's own containers are attached to: those of
/// `service` of compose project `project` on `node`, or of every service of
/// it without one. Read as the admin: this is the server's own check.
///
/// # Errors
///
/// `not_found` when no such container runs (the self variables name
/// nothing); the helper's error for a container it cannot read.
pub async fn own_networks(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
    project: &str,
    service: Option<&str>,
) -> Result<BTreeSet<String>> {
    let entry = inv.get(node).ok_or_else(|| HlError::UnknownNode {
        node: node.to_string(),
    })?;
    let mine: Vec<_> = discovery::project_containers(runner, inv, cfg, node, project)
        .await?
        .into_iter()
        .filter(|m| service.is_none_or(|s| m.service == s))
        .collect();
    if mine.is_empty() {
        return Err(HlError::NotFound {
            data: Default::default(),
            message: format!(
                "no container of this server's own project '{project}'{} runs on {node}",
                service.map_or(String::new(), |s| format!(" (service '{s}')"))
            ),
        });
    }
    let client = runner.priv_client(&entry.ssh_host, &cfg.deploy_user);
    let mut out = BTreeSet::new();
    for m in mine {
        let container = ContainerRef::parse(&m.container).map_err(|e| HlError::InvalidInput {
            message: e.to_string(),
        })?;
        let detail = client
            .call::<DockerContainerDetail>(&ContainerParams {
                container,
                role: Role::Admin,
            })
            .await?;
        out.extend(detail.networks.into_iter().map(|n| n.name));
    }
    Ok(out)
}

/// `project`'s top-level networks on `node`, rendered and live
/// (`compose.networks`, asked as the admin: this is the server's own check).
///
/// # Errors
///
/// `invalid_input` for a project name the helper would refuse; the helper's
/// error otherwise (an older helper without the op among them).
pub async fn project_networks(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
    project: &str,
) -> Result<NetworksReport> {
    let entry = inv.get(node).ok_or_else(|| HlError::UnknownNode {
        node: node.to_string(),
    })?;
    let name = ProjectName::parse(project).map_err(|e| HlError::InvalidInput {
        message: format!("project '{project}': {e}"),
    })?;
    runner
        .priv_client(&entry.ssh_host, &cfg.deploy_user)
        .call::<ComposeNetworks>(&NetworksParams {
            project: name,
            role: Role::Admin,
        })
        .await
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use hlctrl_priv::proto::docker_ops::{LiveNetwork, ProjectNetwork};

    use super::*;

    fn spec() -> NetworkSpec {
        NetworkSpec {
            driver: Some("bridge".into()),
            internal: Some(false),
            attachable: Some(false),
            enable_ipv6: Some(false),
            options: BTreeMap::from([(
                "com.docker.network.bridge.enable_icc".to_string(),
                "false".to_string(),
            )]),
            ipam_driver: Some("default".into()),
            ipam: vec![IpamPool {
                subnet: Some("198.19.129.0/24".into()),
                gateway: Some("198.19.129.1".into()),
                ip_range: None,
            }],
            labels: BTreeMap::new(),
        }
    }

    fn rendered() -> NetworkSpec {
        NetworkSpec {
            driver: None,
            internal: None,
            attachable: None,
            enable_ipv6: None,
            options: spec().options,
            ipam_driver: None,
            ipam: vec![IpamPool {
                subnet: Some("198.19.129.0/24".into()),
                gateway: None,
                ip_range: None,
            }],
            labels: BTreeMap::new(),
        }
    }

    fn report(name: &str, external: bool, rendered: NetworkSpec, owner: &str) -> NetworksReport {
        NetworksReport {
            ok: true,
            error: None,
            networks: vec![ProjectNetwork {
                key: name.into(),
                name: name.into(),
                external,
                rendered,
                live: Some(LiveNetwork {
                    spec: spec(),
                    project: Some(owner.into()),
                }),
            }],
            redactions: 0,
        }
    }

    fn own() -> BTreeSet<String> {
        BTreeSet::from(["net-internet".to_string()])
    }

    #[test]
    fn the_effect_of_each_compose_op() {
        assert_eq!(Effect::of_op("compose.down"), Some(Effect::Removes));
        assert_eq!(Effect::of_op("compose.rm"), Some(Effect::Removes));
        assert_eq!(Effect::of_op("compose.rmi"), Some(Effect::Removes));
        assert_eq!(Effect::of_op("compose.up"), Some(Effect::Recreates));
        assert_eq!(Effect::of_op("compose.rebuild"), Some(Effect::Recreates));
        for op in [
            "compose.pull",
            "compose.start",
            "compose.restart",
            "compose.stop",
        ] {
            assert_eq!(Effect::of_op(op), None, "{op}");
        }
    }

    #[test]
    fn a_down_of_the_owning_project_removes_the_servers_network() {
        let r = report("net-internet", false, rendered(), "traefik");
        let c = collisions(Effect::Removes, "traefik", &own(), &r);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].network, "net-internet");
        // Declared external, it is never removed; another network is not ours.
        let r = report("net-internet", true, rendered(), "traefik");
        assert!(collisions(Effect::Removes, "app", &own(), &r).is_empty());
        let r = report("net-other", false, rendered(), "traefik");
        assert!(collisions(Effect::Removes, "traefik", &own(), &r).is_empty());
    }

    #[test]
    fn an_up_recreates_only_a_changed_definition_of_its_own_network() {
        // As live: nothing to recreate.
        let r = report("net-internet", false, rendered(), "traefik");
        assert!(collisions(Effect::Recreates, "traefik", &own(), &r).is_empty());
        // A changed subnet.
        let mut changed = rendered();
        changed.ipam[0].subnet = Some("198.19.130.0/24".into());
        let r = report("net-internet", false, changed.clone(), "traefik");
        let c = collisions(Effect::Recreates, "traefik", &own(), &r);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].differs, vec!["ipam.config"]);
        // Another project's network is not recreated by this one.
        let r = report("net-internet", false, changed, "other");
        assert!(collisions(Effect::Recreates, "traefik", &own(), &r).is_empty());
        // A render compose refused acts on nothing.
        let mut r = report("net-internet", false, rendered(), "traefik");
        r.ok = false;
        assert!(collisions(Effect::Removes, "traefik", &own(), &r).is_empty());
    }

    #[test]
    fn differences_judge_what_the_render_sets() {
        assert!(differences(&rendered(), &spec()).is_empty());
        let mut r = rendered();
        r.internal = Some(true);
        r.labels.insert("tier".into(), "edge".into());
        r.options
            .insert("com.docker.network.driver.mtu".into(), "1400".into());
        assert_eq!(
            differences(&r, &spec()),
            vec!["internal", "driver_opts", "labels"]
        );
        let mut r = rendered();
        r.driver = Some("macvlan".into());
        r.enable_ipv6 = Some(true);
        r.ipam.push(IpamPool::default());
        assert_eq!(
            differences(&r, &spec()),
            vec!["driver", "enable_ipv6", "ipam.config"]
        );
    }
}
