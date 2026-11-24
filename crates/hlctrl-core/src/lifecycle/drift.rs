//! `homelab_drift` / `hlctrl drift`: what on a node no longer matches what
//! it should be. Read-only.
//!
//! Checks ([`DriftCheck`]): `policy_paths` (policy roots and path entries
//! that do not exist), `orphan_networks` (networks a compose project
//! created that no discovered project and no container has),
//! `orphan_containers` (containers, stopped ones too, whose compose service
//! label is not a service of the project's render), `rp_networks`
//! (a `net-rp-*` only the traefik project's containers are on),
//! `routed_labels` (a `traefik.enable=true` container without a
//! `traefik.docker.network`, or naming a network it is not on),
//! `container_config` (`compose.drift`: containers created from another
//! config than the files render) and `standards` (every project's compose
//! standards findings, from each of [`STANDARDS_SOURCES`]). The node-wide
//! checks are the admin's; a tenant gets `container_config` and
//! `standards` for its own projects. An unreachable node is `skipped`, not
//! a failure.

use std::collections::{BTreeMap, BTreeSet};

use hlctrl_priv::proto::docker_ops::{DriftStatus, LabelKeys, WellKnownLabel};
use hlctrl_priv::proto::ops::{MetaPolicyGet, NoParams};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::ProjectName;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::ctx::LifecycleCtx;
use crate::caller::CallerRole;
use crate::error::{HlError, Result};
use crate::standards::{RP_PREFIX, Target};
use hlctrl_priv::proto::role::CallerKind;

/// One drift check.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DriftCheck {
    PolicyPaths,
    OrphanNetworks,
    OrphanContainers,
    RpNetworks,
    RoutedLabels,
    ContainerConfig,
    Standards,
    FileRules,
}

impl DriftCheck {
    pub const ALL: &'static [DriftCheck] = &[
        DriftCheck::PolicyPaths,
        DriftCheck::OrphanNetworks,
        DriftCheck::OrphanContainers,
        DriftCheck::RpNetworks,
        DriftCheck::RoutedLabels,
        DriftCheck::ContainerConfig,
        DriftCheck::Standards,
        DriftCheck::FileRules,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            DriftCheck::PolicyPaths => "policy_paths",
            DriftCheck::OrphanNetworks => "orphan_networks",
            DriftCheck::OrphanContainers => "orphan_containers",
            DriftCheck::RpNetworks => "rp_networks",
            DriftCheck::RoutedLabels => "routed_labels",
            DriftCheck::ContainerConfig => "container_config",
            DriftCheck::Standards => "standards",
            DriftCheck::FileRules => "file_rules",
        }
    }

    /// A check over the whole node, the admin's alone.
    pub const fn node_wide(self) -> bool {
        !matches!(self, DriftCheck::ContainerConfig | DriftCheck::Standards)
    }
}

/// Where the `standards` check reads findings from: the compose standards
/// report of each project's render, and the live drift of its running
/// containers (`standards::drift::container_drift`: `gw_priority` and
/// health, each container read once), as `homelab_compose_standards`
/// reads them. A further source joins this list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardsSource {
    /// `standards::report` of the project's dry run.
    Report,
    /// `standards::drift::container_drift`: endpoints whose `GwPriority`
    /// differs from what their network expects, and containers unhealthy or
    /// with no health that are no commented opt-out.
    ContainerDrift,
}

/// The standards drift sources, in order.
pub const STANDARDS_SOURCES: &[StandardsSource] =
    &[StandardsSource::Report, StandardsSource::ContainerDrift];

/// A drift call.
#[derive(Debug, Clone, Default)]
pub struct DriftReq {
    /// Empty: every enabled helper node.
    pub nodes: Vec<String>,
    /// Empty: every check.
    pub checks: Vec<DriftCheck>,
    /// A tenant's projects, each as `(node, project)`: only these are read (a
    /// project of the same name on another node is not), and the node-wide
    /// checks are skipped. `None` for the admin.
    pub projects: Option<BTreeSet<(String, String)>>,
    /// The caller each project is read for, keyed by node and project: a
    /// tenant's allowance is the one its grant gives that project, never
    /// another project's. A project not listed is read for `ctx.caller`.
    pub callers: BTreeMap<(String, String), CallerRole>,
}

/// The role the helper is sent for a read of `project` on `node`: its
/// entry in `callers`, else the context's caller.
fn role_of(
    ctx: &LifecycleCtx<'_>,
    callers: &BTreeMap<(String, String), CallerRole>,
    node: &str,
    project: &ProjectName,
) -> Role {
    callers
        .get(&(node.to_string(), project.to_string()))
        .map_or_else(|| ctx.role_for(project), |c| c.role_for([project]))
}

/// `{nodes: [{node, checks: {...}, skipped: [{check, why}]}]}`.
///
/// # Errors
///
/// [`HlError::UnknownNode`] for a node the inventory does not have.
pub async fn drift(ctx: &LifecycleCtx<'_>, req: DriftReq) -> Result<Value> {
    let nodes: Vec<String> = if req.nodes.is_empty() {
        ctx.inv.helper_nodes().map(|(n, _)| n.to_string()).collect()
    } else {
        for n in &req.nodes {
            ctx.entry(n)?;
        }
        req.nodes.clone()
    };
    let checks: Vec<DriftCheck> = if req.checks.is_empty() {
        DriftCheck::ALL.to_vec()
    } else {
        req.checks.clone()
    };
    let mut out = Vec::new();
    for node in nodes {
        out.push(node_drift(ctx, &node, &checks, req.projects.as_ref(), &req.callers).await);
    }
    Ok(json!({ "nodes": out }))
}

fn unreachable_or(e: &HlError) -> String {
    match e {
        HlError::Unreachable { .. } => "unreachable".to_string(),
        e => format!("error: {e}"),
    }
}

async fn node_drift(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    checks: &[DriftCheck],
    scope: Option<&BTreeSet<(String, String)>>,
    callers: &BTreeMap<(String, String), CallerRole>,
) -> Value {
    let mut found = serde_json::Map::new();
    let mut skipped = Vec::new();
    let tenant = ctx.caller.kind() == CallerKind::Tenant || scope.is_some();
    let roots =
        match crate::discovery::project_roots(ctx.runner.as_ref(), ctx.inv, ctx.cfg, node).await {
            Ok(r) => r,
            Err(e) => {
                for c in checks {
                    skipped.push(json!({"check": c.as_str(), "why": unreachable_or(&e)}));
                }
                return json!({"node": node, "checks": found, "skipped": skipped});
            }
        };
    let projects: Vec<ProjectName> = roots
        .keys()
        .filter(|p| scope.is_none_or(|s| s.contains(&(node.to_string(), (*p).clone()))))
        .filter_map(|p| ProjectName::parse(p).ok())
        .collect();
    for &c in checks {
        if tenant && c.node_wide() {
            skipped.push(json!({"check": c.as_str(), "why": "tenant_scope"}));
            continue;
        }
        let got = match c {
            DriftCheck::PolicyPaths => policy_paths(ctx, node).await,
            DriftCheck::OrphanNetworks | DriftCheck::RpNetworks | DriftCheck::RoutedLabels => {
                networks_drift(ctx, node, c, &roots).await
            }
            DriftCheck::OrphanContainers => orphan_containers(ctx, node).await,
            DriftCheck::ContainerConfig => container_config(ctx, node, &projects, callers).await,
            DriftCheck::Standards => standards(ctx, node, &projects, callers).await,
            DriftCheck::FileRules => file_rules(ctx, node).await,
        };
        match got {
            Ok(v) => {
                found.insert(c.as_str().to_string(), v);
            }
            Err(e) => skipped.push(json!({"check": c.as_str(), "why": unreachable_or(&e)})),
        }
    }
    json!({"node": node, "checks": found, "skipped": skipped})
}

/// The path entries of the node's policy that do not exist.
async fn policy_paths(ctx: &LifecycleCtx<'_>, node: &str) -> Result<Value> {
    let client = ctx.client(node)?;
    let pol = client.call::<MetaPolicyGet>(&NoParams {}).await?;
    let mut entries: Vec<(String, String)> = pol
        .roots
        .iter()
        .map(|(n, r)| (format!("roots.{n}.path"), r.path.clone()))
        .collect();
    for (key, list) in [
        ("fs.allow_paths", &pol.fs.allow_paths),
        ("fs.block_paths", &pol.fs.block_paths),
    ] {
        for e in list {
            let base = e.trim_end_matches("/**").trim_end_matches('/');
            if !base.contains(['*', '?', '[']) {
                entries.push((key.to_string(), base.to_string()));
            }
        }
    }
    let policy = client.policy().await?;
    let mut missing = Vec::new();
    for (entry, path) in entries {
        let Ok(r) = policy.path_ref_str(&path) else {
            continue;
        };
        let st = client
            .call::<hlctrl_priv::proto::fs_ops::PathStat>(
                &hlctrl_priv::proto::fs_ops::PathStatParams {
                    role: Role::Admin,
                    path: r.into(),
                },
            )
            .await;
        if matches!(st, Err(HlError::NotFound { .. })) {
            missing.push(json!({"entry": entry, "path": path, "exists": false}));
        }
    }
    Ok(Value::Array(missing))
}

/// Containers whose `com.docker.compose.service` label names a service the
/// project's render no longer has (running and stopped, read from
/// `docker.ps`). `{orphans: [{node, project, service, container, state,
/// image}], unverifiable: [{project, error}]}`: a project whose render
/// fails (or that has no compose files left) is `unverifiable`, never
/// reported as orphans. A container without a compose project or service
/// label is not looked at. Compose cannot name an orphan to
/// `homelab_compose_remove`; `super::service` removes one's containers.
async fn orphan_containers(ctx: &LifecycleCtx<'_>, node: &str) -> Result<Value> {
    use hlctrl_priv::proto::docker_ops::{
        ComposeConfig, ConfigParams, ContainerRow, DockerPs, DockerPsParams, PsFilter,
    };
    let client = ctx.client(node)?;
    let rows = client
        .call::<DockerPs>(&DockerPsParams {
            filter: PsFilter::All,
            include_stopped: true,
        })
        .await?;
    let mut by_project: BTreeMap<String, Vec<(String, &ContainerRow)>> = BTreeMap::new();
    for r in &rows {
        let label = |v: &Option<String>| v.as_deref().filter(|s| !s.is_empty()).map(str::to_owned);
        if let (Some(p), Some(s)) = (label(&r.project), label(&r.service)) {
            by_project.entry(p).or_default().push((s, r));
        }
    }
    let mut orphans = Vec::new();
    let mut unverifiable = Vec::new();
    for (name, members) in by_project {
        let Ok(project) = ProjectName::parse(&name) else {
            unverifiable.push(json!({"project": name, "error": "not a valid project name"}));
            continue;
        };
        let report = client
            .call::<ComposeConfig>(&ConfigParams {
                project,
                candidate: None,
                role: Role::Admin,
                report_shared: None,
            })
            .await;
        let services: BTreeSet<String> = match report {
            Ok(r) if r.ok => r.services.into_iter().collect(),
            Ok(r) => {
                unverifiable.push(json!({"project": name, "error": r.error}));
                continue;
            }
            Err(e @ HlError::Unreachable { .. }) => return Err(e),
            Err(e) => {
                unverifiable.push(json!({"project": name, "error": crate::error::envelope(&e)}));
                continue;
            }
        };
        for (service, r) in members {
            if !services.contains(&service) {
                orphans.push(json!({
                    "node": node,
                    "project": name,
                    "service": service,
                    "container": r.name,
                    "state": r.state,
                    "image": r.image,
                }));
            }
        }
    }
    Ok(json!({"orphans": orphans, "unverifiable": unverifiable}))
}

/// The network checks, over one listing.
async fn networks_drift(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    check: DriftCheck,
    roots: &BTreeMap<String, String>,
) -> Result<Value> {
    let client = ctx.client(node)?;
    let nets = client.docker_networks(&Role::Admin).await?.networks;
    let keys = LabelKeys::new(vec![
        WellKnownLabel::ComposeProject,
        WellKnownLabel::TraefikEnable,
        WellKnownLabel::TraefikDockerNetwork,
    ])
    .map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let labels = client
        .docker_container_labels(keys, None, true, &Role::Admin)
        .await?
        .containers;
    let project_of: BTreeMap<&str, &str> = labels
        .iter()
        .map(|c| {
            (
                c.container.as_str(),
                c.values
                    .get(WellKnownLabel::ComposeProject.as_str())
                    .map_or("", String::as_str),
            )
        })
        .collect();
    let mut on: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for n in &nets {
        for m in &n.members {
            on.entry(m.container.as_str())
                .or_default()
                .insert(n.name.as_str());
        }
    }
    let out: Vec<Value> = match check {
        DriftCheck::OrphanNetworks => nets
            .iter()
            .filter_map(|n| {
                let p = n.compose_project()?;
                let claimed = roots.contains_key(p) || project_of.values().any(|q| *q == p);
                (!claimed && n.members.is_empty()).then(|| json!({"network": n.name, "project": p}))
            })
            .collect(),
        DriftCheck::RpNetworks => {
            let traefik = ctx.traefik(node).map(|t| t.0).unwrap_or_default();
            nets.iter()
                .filter(|n| n.name.starts_with(RP_PREFIX))
                .filter(|n| {
                    n.members
                        .iter()
                        .all(|m| project_of.get(m.container.as_str()) == Some(&traefik.as_str()))
                })
                .map(|n| json!({"network": n.name, "members": n.members.len()}))
                .collect()
        }
        _ => labels
            .iter()
            .filter(|c| {
                c.values
                    .get(WellKnownLabel::TraefikEnable.as_str())
                    .map(String::as_str)
                    == Some("true")
            })
            .filter_map(|c| {
                let net = c.values.get(WellKnownLabel::TraefikDockerNetwork.as_str());
                let attached = on.get(c.container.as_str());
                match net {
                    None => Some(
                        json!({"container": c.container, "problem": "no traefik.docker.network"}),
                    ),
                    Some(n) if !attached.is_some_and(|a| a.contains(n.as_str())) => Some(json!({
                        "container": c.container,
                        "problem": format!("traefik.docker.network {n} is not one of its networks"),
                    })),
                    Some(_) => None,
                }
            })
            .collect(),
    };
    Ok(Value::Array(out))
}

/// The files under each project directory of `node` that a `file_rules` rule
/// covers and that do not have the rule's owner, group or mode (a rule with
/// `enforce: false` is reported the same, with `enforce: false`).
/// `{violations: [{project, path, rule, enforce, expected, actual,
/// differs}], truncated: [project], unreadable: [{project, error}]}`.
///
/// Only a project's directory is walked (`dir.list`, eight levels deep): a
/// covered file outside every project directory is not seen, and a project
/// with more files than one listing holds is named in `truncated`. An entry
/// the helper reports without its owner (a read-floored one) is not judged.
/// No section, or no rule naming `node`: nothing is listed.
async fn file_rules(ctx: &LifecycleCtx<'_>, node: &str) -> Result<Value> {
    use hlctrl_priv::proto::ErrorKind;
    use hlctrl_priv::proto::docker_ops::{ComposeDiscover, DiscoverParams};
    use hlctrl_priv::proto::fs_ops::{DirList, DirListParams, ListDepth, ListOnly};
    use hlctrl_priv::proto::types::Kind;

    let none = json!({"violations": [], "truncated": [], "unreadable": []});
    let Some(rules) = ctx.file_rules else {
        return Ok(none);
    };
    if !rules
        .rules()
        .iter()
        .any(|r| r.nodes().is_none_or(|n| n.contains(node)))
    {
        return Ok(none);
    }
    let client = ctx.client(node)?;
    let policy = client.policy().await?;
    let mut violations = Vec::new();
    let mut truncated = Vec::new();
    let mut unreadable = Vec::new();
    // Each project's own directory, as the helper discovered it (a directory
    // may be named other than its project).
    let found = match client
        .call::<ComposeDiscover>(&DiscoverParams { root: None })
        .await
    {
        Ok(f) => f,
        Err(HlError::Helper { error, .. }) if error.kind == ErrorKind::Unavailable => {
            return Ok(none);
        }
        Err(e) => return Err(e),
    };
    for p in found.projects {
        let project = p.project.to_string();
        let r = p.dir;
        let Some(root) = policy.abs_path(&r) else {
            unreadable.push(json!({
                "project": project,
                "error": format!("{r} is in no root of the node's policy"),
            }));
            continue;
        };
        let listed = client
            .call::<DirList>(&DirListParams {
                path: r.into(),
                depth: ListDepth::parse(ListDepth::MAX).unwrap_or_default(),
                only: ListOnly::Files,
                role: Role::Admin,
            })
            .await;
        let listed = match listed {
            Ok(l) => l,
            Err(e @ HlError::Unreachable { .. }) => return Err(e),
            Err(e) => {
                unreadable.push(json!({"project": project, "error": crate::error::envelope(&e)}));
                continue;
            }
        };
        if listed.truncated {
            truncated.push(project.clone());
        }
        for e in listed.entries.iter().filter(|e| e.kind == Kind::File) {
            let path = format!("{}/{}", root.trim_end_matches('/'), e.rel);
            let Some(rule) = rules.matching(node, &path) else {
                continue;
            };
            let (Some(uid), Some(gid), Some(mode)) = (e.uid, e.gid, e.mode) else {
                continue;
            };
            let mode = mode & 0o7777;
            let mut differs = Vec::new();
            if rule
                .attrs
                .owner
                .as_ref()
                .is_some_and(|o| !o.matches(e.owner.as_deref(), uid))
            {
                differs.push("owner");
            }
            if rule
                .attrs
                .group
                .as_ref()
                .is_some_and(|g| !g.matches(e.group.as_deref(), gid))
            {
                differs.push("group");
            }
            if rule.attrs.mode.is_some_and(|m| u32::from(m.bits()) != mode) {
                differs.push("mode");
            }
            if differs.is_empty() {
                continue;
            }
            violations.push(json!({
                "project": project,
                "path": path,
                "rule": rule.source,
                "enforce": rule.enforce,
                "expected": {
                    "owner": rule.attrs.owner.as_ref().map(ToString::to_string),
                    "group": rule.attrs.group.as_ref().map(ToString::to_string),
                    "mode": rule.attrs.mode.map(|m| m.as_octal()),
                },
                "actual": {
                    "owner": e.owner.clone().unwrap_or_else(|| uid.to_string()),
                    "group": e.group.clone().unwrap_or_else(|| gid.to_string()),
                    "mode": format!("{mode:04o}"),
                },
                "differs": differs,
            }));
        }
    }
    Ok(json!({
        "violations": violations,
        "truncated": truncated,
        "unreadable": unreadable,
    }))
}

/// `compose.drift` of every project: the containers that are not current.
async fn container_config(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    projects: &[ProjectName],
    callers: &BTreeMap<(String, String), CallerRole>,
) -> Result<Value> {
    let client = ctx.client(node)?;
    let mut out = Vec::new();
    for p in projects {
        match client
            .compose_drift(p, &role_of(ctx, callers, node, p))
            .await
        {
            Ok(d) => {
                let off: Vec<Value> = d
                    .containers
                    .iter()
                    .filter(|c| c.status != DriftStatus::Current)
                    .map(|c| json!({"service": c.service, "container": c.container, "status": c.status}))
                    .collect();
                if !off.is_empty() || !d.not_created.is_empty() {
                    out.push(
                        json!({"project": p, "containers": off, "not_created": d.not_created}),
                    );
                }
            }
            Err(e) => out.push(json!({"project": p, "error": crate::error::envelope(&e)})),
        }
    }
    Ok(Value::Array(out))
}

/// Each project's standards findings, from every [`STANDARDS_SOURCES`].
async fn standards(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    projects: &[ProjectName],
    callers: &BTreeMap<(String, String), CallerRole>,
) -> Result<Value> {
    let Some(cfg) = ctx.standards.filter(|c| c.enabled) else {
        return Ok(json!({"enabled": false}));
    };
    let entry = ctx.entry(node)?;
    let mut out = Vec::new();
    for p in projects {
        let role = role_of(ctx, callers, node, p);
        let mut check = match crate::files::validate::dry_run(
            ctx.runner.as_ref(),
            &entry.ssh_host,
            &ctx.cfg.deploy_user,
            p,
            role.clone(),
            None,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                out.push(json!({"project": p, "error": crate::error::envelope(&e)}));
                continue;
            }
        };
        // The live docker networks the render names, as the standards
        // report of homelab_compose_standards completes them.
        crate::standards::drift::complete_networks(
            ctx.runner.as_ref(),
            cfg,
            node,
            &entry.ssh_host,
            &ctx.cfg.deploy_user,
            p.as_str(),
            &mut check,
        )
        .await;
        let target = Target {
            node,
            project: p.as_str(),
            lan_ip: entry.lan_ip,
        };
        let mut findings: Vec<crate::standards::Finding> = Vec::new();
        let mut drift_error = None;
        for src in STANDARDS_SOURCES {
            match src {
                StandardsSource::Report => {
                    if let Some(r) = crate::standards::report(Some(cfg), target, &check) {
                        findings.extend(r.findings);
                    }
                }
                StandardsSource::ContainerDrift => {
                    let nets = check
                        .standards
                        .as_ref()
                        .map(|s| s.networks.clone())
                        .unwrap_or_default();
                    // A commented opt-out runs with no health by design.
                    let opted_out: BTreeSet<String> = findings
                        .iter()
                        .filter(|f| f.rule == crate::standards::Rule::HealthcheckDisabled)
                        .filter_map(|f| f.service.clone())
                        .collect();
                    match crate::standards::drift::container_drift(
                        ctx.runner.as_ref(),
                        cfg,
                        &nets,
                        &opted_out,
                        &entry.ssh_host,
                        &ctx.cfg.deploy_user,
                        p,
                        role.clone(),
                    )
                    .await
                    {
                        Ok(f) => findings.extend(f),
                        Err(e) => drift_error = Some(e.to_string()),
                    }
                }
            }
        }
        if let Some(e) = drift_error {
            out.push(json!({"project": p, "drift_error": e}));
        }
        if !findings.is_empty() {
            out.push(json!({
                "project": p,
                "summary": crate::standards::summary(&findings),
                "findings": findings,
            }));
        }
    }
    Ok(Value::Array(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tenant_gets_only_the_project_checks() {
        let tenant: Vec<&str> = DriftCheck::ALL
            .iter()
            .filter(|c| !c.node_wide())
            .map(|c| c.as_str())
            .collect();
        assert_eq!(tenant, ["container_config", "standards"]);
        assert_eq!(
            STANDARDS_SOURCES,
            [StandardsSource::Report, StandardsSource::ContainerDrift]
        );
    }
}
