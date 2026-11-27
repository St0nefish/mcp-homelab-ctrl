//! What the standards read from the node beyond a project's render:
//!
//! - [`gw_priority_drift`]: running containers whose live endpoint
//!   `GwPriority` differs from what their network expects
//!   ([`super::gw::expected_gw_priority`]), as `drift` findings. Shared:
//!   the standards report reads it, and a drift tool can.
//! - [`complete_networks`]: the declaration of a network a project joins as
//!   external that does not exist yet, read from its owner project's render.
//! - [`gw_table`]: every live network of a node and what attachments to it
//!   must carry, for the usage text.

use hlctrl_priv::proto::docker_ops::{
    ContainerDetail, ContainerParams, ContainerRef, ContainerRow, DockerContainerDetail,
    NamedNetwork, NetworkRow, NetworkSpec, PsFilter,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::ProjectName;
use serde_json::Value;

use super::gw::{self, GwPolicy, GwRow};
use super::{
    Finding, FindingKind, GwDetail, NET_SOCKET_PROXY, NET_TRAEFIK, RP_PREFIX, Rule, StandardsConfig,
};
use crate::error::HlError;
use crate::files::validate::RenderCheck;
use crate::ssh::SshRunner;

/// Every live network of the node at `host` (`docker.networks`, the
/// server's own read as the admin, whoever calls: the helper refuses it a
/// tenant role), each as its definition.
///
/// # Errors
///
/// The helper's error (`unsupported_operation` from a helper that predates
/// the op), or a transport failure.
pub async fn node_networks(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
) -> Result<Vec<NamedNetwork>, HlError> {
    let r = runner
        .priv_client(host, user)
        .docker_networks(&Role::Admin)
        .await?;
    Ok(r.networks.iter().map(named).collect())
}

/// A `docker.networks` row as a network definition.
pub fn named(n: &NetworkRow) -> NamedNetwork {
    let mut labels = n.labels.clone();
    labels.retain(|k, _| !k.starts_with("com.docker.compose."));
    NamedNetwork {
        name: n.name.clone(),
        spec: NetworkSpec {
            driver: Some(n.driver.clone()),
            internal: Some(n.internal),
            labels,
            ..NetworkSpec::default()
        },
        live: true,
    }
}

/// The node's networks as the usage table shows them, sorted by name.
///
/// # Errors
///
/// As [`node_networks`].
pub async fn gw_table(
    runner: &dyn SshRunner,
    cfg: &StandardsConfig,
    host: &str,
    user: &str,
) -> Result<Vec<GwRow>, HlError> {
    let mut nets = node_networks(runner, host, user).await?;
    nets.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(nets
        .iter()
        .map(|n| gw::row(cfg.gw_priority_label.as_deref(), &n.name, &n.spec))
        .collect())
}

/// Every helper node's [`gw_table`], by node name: its rows, or why they
/// could not be read. With `checked_only`, only the networks that expect a
/// `gw_priority` (what a tenant is shown: the shared networks it may
/// attach to, not every project's internal ones).
pub async fn gw_tables(
    runner: &dyn SshRunner,
    inv: &crate::inventory::Inventory,
    user: &str,
    cfg: &StandardsConfig,
    checked_only: bool,
) -> std::collections::BTreeMap<String, Result<Vec<GwRow>, String>> {
    let mut out = std::collections::BTreeMap::new();
    for (node, entry) in inv.helper_nodes() {
        let rows = gw_table(runner, cfg, &entry.ssh_host, user)
            .await
            .map(|rows| {
                rows.into_iter()
                    .filter(|r| {
                        !checked_only
                            || r.expected.is_some()
                            || r.note.as_deref().is_some_and(|n| n != gw::NOT_CHECKED)
                    })
                    .collect()
            })
            .map_err(|e| e.to_string());
        out.insert(node.to_string(), rows);
    }
    out
}

/// Every running container of `project` on the node at `host` whose live
/// endpoint `GwPriority` on a network differs from what that network
/// expects: one `drift` finding per container and network. `networks` are
/// the definitions the expectation is read from (the project's dry run's
/// [`StandardsSources::networks`](hlctrl_priv::proto::docker_ops::StandardsSources)):
/// a network outside them is not judged. Read for `role`
/// (`docker.container_detail` confines a tenant to its project). An engine
/// older than 28 reports no `GwPriority`, and such an endpoint is not
/// judged.
///
/// # Errors
///
/// The helper's errors, or a transport failure.
pub async fn gw_priority_drift(
    runner: &dyn SshRunner,
    cfg: &StandardsConfig,
    networks: &[NamedNetwork],
    host: &str,
    user: &str,
    project: &ProjectName,
    role: Role,
) -> Result<Vec<Finding>, HlError> {
    let running = running_details(runner, host, user, project, role).await?;
    Ok(gw_findings(cfg, networks, &running))
}

/// Every running container of `project` on the node at `host` and its
/// detail (`docker.container_detail`, read for `role`).
async fn running_details(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    project: &ProjectName,
    role: Role,
) -> Result<Vec<(ContainerRow, ContainerDetail)>, HlError> {
    let rows = crate::discovery::ps_on_node(
        runner,
        host,
        user,
        PsFilter::Project(project.clone()),
        false,
    )
    .await?;
    let client = runner.priv_client(host, user);
    let mut out = Vec::new();
    for row in rows
        .into_iter()
        .filter(|r| r.project.as_deref() == Some(project.as_str()))
    {
        let Ok(container) = ContainerRef::parse(&row.name) else {
            continue;
        };
        let detail = client
            .call::<DockerContainerDetail>(&ContainerParams {
                container,
                role: role.clone(),
            })
            .await?;
        out.push((row, detail));
    }
    Ok(out)
}

fn gw_findings(
    cfg: &StandardsConfig,
    networks: &[NamedNetwork],
    running: &[(ContainerRow, ContainerDetail)],
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (row, detail) in running {
        for n in &detail.networks {
            let Some(live) = n.gw_priority else { continue };
            let Some(spec) = networks.iter().find(|x| x.name == n.name).map(|x| &x.spec) else {
                continue;
            };
            let GwPolicy::Expect { value, source } =
                gw::expected_gw_priority(cfg.gw_priority_label.as_deref(), spec)
            else {
                continue;
            };
            if live == value {
                continue;
            }
            out.push(Finding {
                rule: Rule::GwPriority,
                severity: Rule::GwPriority.severity(),
                service: row.service.clone(),
                file: None,
                line: None,
                quote: None,
                message: format!(
                    "container {} runs on {} with gw_priority {live}; expected {value} ({})",
                    row.name,
                    n.name,
                    source.as_str()
                ),
                fix: format!(
                    "set gw_priority: {value} on the service's {} attachment, then recreate \
                     it (up)",
                    n.name
                ),
                excepted: None,
                kind: FindingKind::Drift,
                gw: Some(GwDetail {
                    network: n.name.clone(),
                    expected: Some(value),
                    source: Some(source),
                    actual: Some(live),
                    container: Some(row.name.clone()),
                    yaml: None,
                }),
                suggestion: None,
            });
        }
    }
    out
}

/// Running containers whose health is `unhealthy`, and those that report
/// no health at all unless their service is in `opted_out` (a commented
/// `disable: true`): one `drift` finding each (rule `healthcheck`). A
/// container still `starting` is not judged.
pub fn health_findings(
    running: &[(ContainerRow, ContainerDetail)],
    opted_out: &std::collections::BTreeSet<String>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (row, detail) in running {
        let (message, fix) = match &detail.health {
            Some(h) if h.status == "unhealthy" => (
                format!(
                    "container {} is unhealthy ({} failing probe(s) in a row)",
                    row.name, h.failing_streak
                ),
                "read its health log (homelab_inspect) and fix the service or its check"
                    .to_string(),
            ),
            Some(_) => continue,
            None if row.service.as_ref().is_some_and(|s| opted_out.contains(s)) => {
                continue;
            }
            None => (
                format!("container {} runs with no healthcheck", row.name),
                "give the service a healthcheck in its compose file, then recreate it (up)"
                    .to_string(),
            ),
        };
        out.push(Finding {
            rule: Rule::Healthcheck,
            severity: Rule::Healthcheck.severity(),
            service: row.service.clone(),
            file: None,
            line: None,
            quote: None,
            message,
            fix,
            excepted: None,
            kind: FindingKind::Drift,
            gw: None,
            suggestion: None,
        });
    }
    out
}

/// The drift of `project`'s running containers, read once: endpoints
/// whose `gw_priority` differs ([`gw_priority_drift`]) and health
/// ([`health_findings`]; `opted_out` the services with a commented
/// `disable: true`).
///
/// # Errors
///
/// The helper's errors, or a transport failure.
#[allow(clippy::too_many_arguments)]
pub async fn container_drift(
    runner: &dyn SshRunner,
    cfg: &StandardsConfig,
    networks: &[NamedNetwork],
    opted_out: &std::collections::BTreeSet<String>,
    host: &str,
    user: &str,
    project: &ProjectName,
    role: Role,
) -> Result<Vec<Finding>, HlError> {
    let running = running_details(runner, host, user, project, role).await?;
    let mut out = gw_findings(cfg, networks, &running);
    out.extend(health_findings(&running, opted_out));
    Ok(out)
}

/// The project that declares network `name` on `node`: its egress owner,
/// or the traefik project for the reverse-proxy, socket-proxy and legacy
/// traefik networks.
pub fn owner_of<'a>(cfg: &'a StandardsConfig, node: &str, name: &str) -> Option<&'a str> {
    if let Some(o) = cfg.nodes.get(node).and_then(|n| n.egress.get(name)) {
        return Some(o);
    }
    (name.starts_with(RP_PREFIX) || name == NET_SOCKET_PROXY || name == NET_TRAEFIK)
        .then(|| cfg.traefik_project_for(node))
}

/// Add to `check`'s sources the declaration of each network its render
/// joins as external that does not exist on the node, read from the
/// render of the project that owns it ([`owner_of`]) as the admin: the
/// server's own read, whoever calls, which takes only that network's
/// driver, `internal` and labels. A network with no known owner, an owner
/// that does not render or does not declare it, is left out (its
/// attachments are not judged for `gw_priority`; compose refuses to start
/// a service on a missing external network anyway).
pub async fn complete_networks(
    runner: &dyn SshRunner,
    cfg: &StandardsConfig,
    node: &str,
    host: &str,
    user: &str,
    project: &str,
    check: &mut RenderCheck,
) {
    let Some(sources) = check.standards.as_mut() else {
        return;
    };
    let wanted: Vec<String> = sources
        .render
        .get("networks")
        .and_then(Value::as_object)
        .map(|nets| {
            nets.iter()
                .filter(|(_, d)| d.get("external").and_then(Value::as_bool) == Some(true))
                .map(|(k, d)| {
                    d.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or(k)
                        .to_string()
                })
                .filter(|n| !sources.networks.iter().any(|x| &x.name == n))
                .collect()
        })
        .unwrap_or_default();
    for name in wanted {
        let Some(owner) = owner_of(cfg, node, &name).filter(|o| *o != project) else {
            continue;
        };
        let Ok(owner) = ProjectName::parse(owner) else {
            continue;
        };
        let Ok(theirs) =
            crate::files::validate::dry_run(runner, host, user, &owner, Role::Admin, None).await
        else {
            continue;
        };
        let def = theirs
            .standards
            .as_ref()
            .and_then(|s| s.render.get("networks"))
            .and_then(Value::as_object)
            .and_then(|nets| {
                nets.iter().find(|(k, d)| {
                    d.get("external").and_then(Value::as_bool) != Some(true)
                        && d.get("name").and_then(Value::as_str).unwrap_or(k) == name
                })
            })
            .map(|(_, d)| d.clone());
        if let Some(def) = def {
            sources.networks.push(NamedNetwork {
                name,
                spec: gw::spec_from_render(&def),
                live: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::priv_client::testing::FakeHelper;
    use hlctrl_priv::proto::Method;
    use hlctrl_priv::proto::docker_ops::{
        ContainerDetail, ContainerRow, DetailNetwork, DetailState, DockerPs,
    };

    fn cfg() -> StandardsConfig {
        StandardsConfig::from_server_yaml(
            "standards: {enabled: true, traefik_project: traefik, \
             gw_priority_label: com.example.gw-priority}\n",
        )
        .unwrap()
        .unwrap()
    }

    fn net(name: &str, internal: bool, label: Option<&str>) -> NamedNetwork {
        NamedNetwork {
            name: name.into(),
            spec: NetworkSpec {
                driver: Some("bridge".into()),
                internal: Some(internal),
                labels: label
                    .map(|v| [("com.example.gw-priority".to_string(), v.to_string())].into())
                    .unwrap_or_default(),
                ..NetworkSpec::default()
            },
            live: true,
        }
    }

    fn row(name: &str, service: &str) -> ContainerRow {
        ContainerRow {
            id: "0".repeat(64),
            name: name.into(),
            state: "running".into(),
            status: "Up".into(),
            image: "x".into(),
            project: Some("web".into()),
            service: Some(service.into()),
            working_dir: None,
            config_files: None,
            ports: vec![],
        }
    }

    fn detail(name: &str, nets: &[(&str, Option<i64>)]) -> ContainerDetail {
        ContainerDetail {
            id: "0".repeat(64),
            name: name.into(),
            image_ref: "x".into(),
            state: DetailState {
                status: "running".into(),
                exit_code: 0,
                restart_count: 0,
                started_at: String::new(),
                finished_at: String::new(),
                oom_killed: false,
                error: String::new(),
            },
            health: None,
            env: vec![],
            env_withheld: 0,
            mounts: vec![],
            networks: nets
                .iter()
                .map(|(n, p)| DetailNetwork {
                    name: (*n).into(),
                    ip: String::new(),
                    aliases: vec![],
                    gw_priority: *p,
                })
                .collect(),
            labels: Default::default(),
            restart_policy: String::new(),
            truncated: false,
            redactions: 0,
            scrub_incomplete: false,
        }
    }

    /// A running container whose live endpoint differs is drift, with its
    /// source; a matching one, an internal network, and an engine that
    /// reports none are not.
    #[tokio::test]
    async fn live_endpoints_that_differ_are_drift() {
        let h = FakeHelper::new();
        let networks = vec![
            net("net-internet", false, Some("-1")),
            net("net-old", false, None),
            net("net-web", true, None),
        ];
        h.on::<DockerPs, _>(|_| Ok(vec![row("web-app-1", "app"), row("web-db-1", "db")]));
        h.on::<DockerContainerDetail, _>(|p| {
            Ok(match p.container.as_str() {
                "web-app-1" => detail(
                    "web-app-1",
                    &[
                        ("net-internet", Some(0)),
                        ("net-old", Some(-1)),
                        ("net-web", Some(0)),
                    ],
                ),
                _ => detail("web-db-1", &[("net-internet", None)]),
            })
        });
        let project = ProjectName::parse("web").unwrap();
        let got = gw_priority_drift(&h, &cfg(), &networks, "h", "u", &project, Role::Admin)
            .await
            .unwrap();
        assert_eq!(got.len(), 1, "{got:#?}");
        let f = &got[0];
        assert_eq!(f.kind, FindingKind::Drift);
        assert_eq!(f.rule, Rule::GwPriority);
        assert_eq!(f.service.as_deref(), Some("app"));
        let g = f.gw.as_ref().unwrap();
        assert_eq!(
            (g.network.as_str(), g.expected, g.actual, g.source),
            ("net-internet", Some(-1), Some(0), Some(gw::GwSource::Label))
        );
        assert_eq!(g.container.as_deref(), Some("web-app-1"));
        let v = serde_json::to_value(f).unwrap();
        assert_eq!(v["kind"], "drift");
        assert_eq!(v["source"], "label");
        assert_eq!(
            h.calls_of(Method::DockerContainerDetail)[0].params["role"],
            "admin"
        );
    }

    /// An unhealthy container is drift, and so is one with no health
    /// status unless its service opted out with a comment; one still
    /// starting is not judged.
    #[tokio::test]
    async fn unhealthy_and_unchecked_containers_are_drift() {
        use hlctrl_priv::proto::docker_ops::DetailHealth;
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(|_| {
            Ok(vec![
                row("web-app-1", "app"),
                row("web-db-1", "db"),
                row("web-whoami-1", "whoami"),
                row("web-cache-1", "cache"),
                row("web-job-1", "job"),
            ])
        });
        h.on::<DockerContainerDetail, _>(|p| {
            let mut d = detail(p.container.as_str(), &[]);
            let status = match p.container.as_str() {
                "web-app-1" => Some("unhealthy"),
                "web-db-1" => Some("healthy"),
                "web-cache-1" => Some("starting"),
                _ => None,
            };
            d.health = status.map(|s| DetailHealth {
                status: s.into(),
                failing_streak: 3,
                log: vec![],
            });
            Ok(d)
        });
        let project = ProjectName::parse("web").unwrap();
        let opted: std::collections::BTreeSet<String> = ["whoami".to_string()].into();
        let got = container_drift(&h, &cfg(), &[], &opted, "h", "u", &project, Role::Admin)
            .await
            .unwrap();
        let what: Vec<(Option<&str>, &str)> = got
            .iter()
            .map(|f| (f.service.as_deref(), f.message.as_str()))
            .collect();
        assert_eq!(
            what,
            [
                (
                    Some("app"),
                    "container web-app-1 is unhealthy (3 failing probe(s) in a row)"
                ),
                (Some("job"), "container web-job-1 runs with no healthcheck"),
            ]
        );
        assert!(
            got.iter()
                .all(|f| f.kind == FindingKind::Drift && f.rule == Rule::Healthcheck)
        );
        // One read per container serves both kinds of drift.
        assert_eq!(h.calls_of(Method::DockerContainerDetail).len(), 5);
    }

    #[tokio::test]
    async fn the_usage_table_lists_every_live_network() {
        let h = FakeHelper::new();
        let row = |name: &str, internal: bool, label: Option<&str>| NetworkRow {
            name: name.into(),
            driver: "bridge".into(),
            internal,
            labels: label
                .map(|v| [("com.example.gw-priority".to_string(), v.to_string())].into())
                .unwrap_or_default(),
            ..NetworkRow::default()
        };
        h.with_networks(vec![
            row("net-web", true, None),
            row("net-internet", false, Some("-1")),
        ]);
        let rows = gw_table(&h, &cfg(), "h", "u").await.unwrap();
        assert_eq!(
            h.calls_of(Method::DockerNetworks)[0].params["role"],
            "admin"
        );
        assert_eq!(rows[0].network, "net-internet");
        assert_eq!(rows[0].expected, Some(-1));
        assert_eq!(rows[0].source, Some(gw::GwSource::Label));
        assert_eq!(rows[1].expected, None);
    }

    #[test]
    fn owners_come_from_the_egress_map_and_the_traefik_project() {
        let c = StandardsConfig::from_server_yaml(
            "standards: {enabled: true, traefik_project: traefik, \
             nodes: {charlie: {egress: {net-vpn: media-tools}}}}\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(owner_of(&c, "charlie", "net-vpn"), Some("media-tools"));
        assert_eq!(owner_of(&c, "charlie", "net-rp-web"), Some("traefik"));
        assert_eq!(owner_of(&c, "charlie", "net-llm"), None);
    }
}
