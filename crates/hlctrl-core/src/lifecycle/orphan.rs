//! What an orphaned service's containers leave behind: the named volumes and
//! networks only they used ([`resources`]), for the orphan-only removal of
//! [`super::service`].
//!
//! No definition of the service remains, so everything is read from the node
//! and from the compose files as written (the render drops a declaration no
//! service uses). One is removed only when all of these hold: it carries the
//! project's compose label, no container outside the ones being removed uses
//! it (stopped ones included), and no compose or included file declares it.
//! What cannot be shown is left, and said so.
//!
//! `docker.volume_ls` and `docker.networks` are the admin's: a tenant is told
//! what its orphans used, and nothing of it is removed.

use std::collections::{BTreeMap, BTreeSet};

use hlctrl_priv::proto::docker_ops::{
    BUILTIN_NETWORKS, ContainerDetail, ContainerParams, ContainerRef, ContainerRow,
    DETAIL_LIST_MAX, DockerContainerDetail, PsFilter,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::yaml::Value as Yaml;
use serde_json::Value;

use super::ctx::LifecycleCtx;
use super::service::ProjectCompose;
use super::{LeftItem, RemovalItem};
use crate::error::{HlError, Result};
use hlctrl_priv::proto::role::CallerKind;

/// The label compose gives a network it creates: the key it is declared under.
const NETWORK_KEY_LABEL: &str = "com.docker.compose.network";

/// What the orphan containers' volumes and networks come to.
#[derive(Debug, Default)]
pub(super) struct Resources {
    /// Docker names to remove.
    pub volumes: Vec<String>,
    pub networks: Vec<String>,
    pub removed: Vec<RemovalItem>,
    pub kept: Vec<RemovalItem>,
    pub left: Vec<LeftItem>,
}

/// What the project's compose files declare in one top-level section.
#[derive(Debug, Default)]
struct Declared {
    keys: BTreeSet<String>,
    /// Docker names.
    names: BTreeSet<String>,
    /// Why the declarations are not all known.
    unknown: Option<String>,
}

impl Declared {
    fn holds(&self, key: Option<&str>, name: &str) -> bool {
        self.names.contains(name) || key.is_some_and(|k| self.keys.contains(k))
    }
}

/// Why the files `p` carries are not every file compose reads: one omitted
/// for size, or an `include` of one the render's sources do not hold
/// (outside the project directory, remote, interpolated, unreadable).
fn files_unknown(p: &ProjectCompose, parsed: &[(String, Yaml)]) -> Option<String> {
    let omitted = p.check.standards.as_ref().map(|s| &s.omitted);
    if let Some(f) = omitted.and_then(|o| o.first()) {
        return Some(format!("{f} was too large to be read"));
    }
    for (path, y) in parsed {
        let Some(include) = y.get("include").filter(|v| !v.is_null()) else {
            continue;
        };
        let Some(items) = include.as_sequence() else {
            return Some(format!("the `include` of {path} is not a list"));
        };
        for item in items {
            let written = match item {
                Yaml::Mapping(m) => m.get("path"),
                other => Some(other),
            };
            let targets: Vec<&Yaml> = match written {
                Some(Yaml::Sequence(s)) => s.iter().collect(),
                Some(v) => vec![v],
                None => Vec::new(),
            };
            let read = !targets.is_empty()
                && targets.iter().all(|t| {
                    t.as_str().is_some_and(|raw| {
                        !raw.contains('$')
                            && super::service::include_path(path, t)
                                .is_some_and(|abs| parsed.iter().any(|(f, _)| *f == abs))
                    })
                });
            if !read {
                return Some(format!("{path} includes a file that was not read"));
            }
        }
    }
    None
}

/// The `section` (`volumes` or `networks`) declarations of the project, from
/// the files' own content and the render's.
fn declared(p: &ProjectCompose, section: &str) -> Declared {
    let mut d = Declared::default();
    let rendered = p.rendered.render.get(section).and_then(Value::as_object);
    for (key, def) in rendered.into_iter().flatten() {
        d.keys.insert(key.clone());
        if let Some(name) = def.get("name").and_then(Value::as_str) {
            d.names.insert(name.to_string());
        }
    }
    let mut parsed = Vec::new();
    for (path, text, _) in &p.rendered.files {
        match hlctrl_priv::yaml::value_merged(text) {
            Ok(y) => parsed.push((path.clone(), y)),
            Err(e) => d.unknown = Some(format!("{path} could not be parsed ({e})")),
        }
    }
    if let Some(why) = files_unknown(p, &parsed) {
        d.unknown = Some(why);
    }
    for (path, y) in &parsed {
        let Some(map) = y.get(section).filter(|v| !v.is_null()) else {
            continue;
        };
        let Some(map) = map.as_mapping() else {
            d.unknown = Some(format!("the `{section}` of {path} is not a mapping"));
            continue;
        };
        for (key, def) in map {
            let Some(key) = key.as_str() else {
                d.unknown = Some(format!("a `{section}` key of {path} is not a string"));
                continue;
            };
            d.keys.insert(key.to_string());
            let external = def.get("external");
            let written = def
                .get("name")
                .or_else(|| external.and_then(|e| e.get("name")))
                .and_then(Yaml::as_str);
            match written {
                // The render holds the resolved name of a declaration a
                // service uses; of one no service uses nothing does.
                Some(n) if n.contains('$') => {
                    if rendered.is_none_or(|r| !r.contains_key(key)) {
                        d.unknown = Some(format!(
                            "{path} declares {section} {key} under an interpolated name"
                        ));
                    }
                }
                Some(n) => {
                    d.names.insert(n.to_string());
                }
                None if external.is_some_and(|e| !e.is_null() && e.as_bool() != Some(false)) => {
                    d.names.insert(key.to_string());
                }
                None => {
                    d.names.insert(format!("{}_{key}", p.project));
                }
            }
        }
    }
    d
}

async fn detail(
    ctx: &LifecycleCtx<'_>,
    p: &ProjectCompose,
    name: &str,
    role: Role,
) -> Result<ContainerDetail> {
    let container = ContainerRef::parse(name).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    ctx.client(&p.node)?
        .call::<DockerContainerDetail>(&ContainerParams { container, role })
        .await
}

/// The named volumes and networks `orphans` used, read before anything is
/// removed, and which of them go.
///
/// # Errors
///
/// The admin's `docker.volume_ls`, `docker.networks` and container list. A
/// container that cannot be inspected is not an error: what it might use is
/// left.
pub(super) async fn resources(
    ctx: &LifecycleCtx<'_>,
    p: &ProjectCompose,
    remove_data: bool,
    orphans: &[ContainerRow],
) -> Result<Resources> {
    let mut out = Resources::default();
    let node = p.node.as_str();
    let project = p.project.as_str();
    let own: BTreeSet<&str> = orphans.iter().map(|c| c.name.as_str()).collect();
    let tenant = ctx.caller.kind() == CallerKind::Tenant;

    // What the orphans themselves report: the networks they join and, for a
    // tenant, the volumes they mount.
    let mut joined: BTreeSet<String> = BTreeSet::new();
    let mut mounted: BTreeSet<String> = BTreeSet::new();
    for c in orphans {
        match detail(ctx, p, &c.name, ctx.role_for(&p.project)).await {
            Ok(d) => {
                joined.extend(d.networks.into_iter().map(|n| n.name));
                // A named volume's source is `…/volumes/<name>/_data`.
                mounted.extend(
                    d.mounts
                        .iter()
                        .filter(|m| m.kind == "volume")
                        .filter_map(|m| m.source.strip_suffix("/_data"))
                        .filter_map(|s| s.rsplit_once('/'))
                        .map(|(_, name)| name.to_string()),
                );
            }
            Err(e) => out.left.push(LeftItem::new(
                "network",
                node,
                format!("the volumes and networks of {}", c.name),
                &format!("the container could not be inspected ({e}), so they are not known"),
            )),
        }
    }
    joined.retain(|n| !BUILTIN_NETWORKS.contains(&n.as_str()));

    let volume_decls = declared(p, "volumes");
    let network_decls = declared(p, "networks");
    if tenant {
        let why = "what else uses it is the operator's to read: the operator removes it \
                   (homelab_docker_volume_remove, homelab_docker_network_remove) if nothing \
                   needs it";
        for (kind, decls, names) in [
            ("volume", &volume_decls, &mounted),
            ("network", &network_decls, &joined),
        ] {
            for name in names {
                // An anonymous volume has its own entry.
                if kind == "volume" && is_anonymous(name) {
                    continue;
                }
                if decls.holds(None, name) {
                    out.kept.push(
                        RemovalItem::new(kind, name)
                            .why("a compose file of the project declares it"),
                    );
                } else {
                    out.left.push(LeftItem::new(
                        kind,
                        node,
                        format!("docker {kind} {name}, which the orphan containers used"),
                        why,
                    ));
                }
            }
        }
        return Ok(out);
    }

    volumes(ctx, p, remove_data, &own, &volume_decls, &mut out).await?;
    if joined.is_empty() {
        return Ok(out);
    }
    let listed = ctx.client(node)?.docker_networks(&Role::Admin).await?;
    let mut candidates = BTreeMap::new();
    for name in &joined {
        let Some(row) = listed.networks.iter().find(|r| r.name == *name) else {
            if listed.truncated {
                out.left.push(LeftItem::new(
                    "network",
                    node,
                    format!("network {name}"),
                    "the node's network list is truncated, so who uses it is not known",
                ));
            }
            continue;
        };
        let key = row.labels.get(NETWORK_KEY_LABEL).map(String::as_str);
        let item = RemovalItem::new("network", key.unwrap_or(name)).detail(name.clone());
        let others: Vec<&str> = row
            .members
            .iter()
            .map(|m| m.container.as_str())
            .filter(|c| !own.contains(c))
            .collect();
        if row.compose_project() != Some(project) {
            out.kept
                .push(item.why("docker does not label it with this project"));
        } else if !others.is_empty() {
            out.kept.push(item.why(format!(
                "other containers are attached to it: {}",
                others.join(", ")
            )));
        } else if network_decls.holds(key, name) {
            out.kept
                .push(item.why("a compose file of the project declares it"));
        } else if row.members_truncated {
            out.left.push(LeftItem::new(
                "network",
                node,
                format!("network {name}"),
                "its member list is truncated, so who uses it is not known",
            ));
        } else if let Some(why) = &network_decls.unknown {
            out.left.push(LeftItem::new(
                "network",
                node,
                format!("network {name}"),
                &format!("whether a compose file declares it is not known: {why}"),
            ));
        } else {
            candidates.insert(name.clone(), item);
        }
    }
    if candidates.is_empty() {
        return Ok(out);
    }

    // `docker network inspect` lists no stopped container, and docker removes
    // a network one still needs, which then cannot start: ask each of them.
    let entry = ctx.entry(node)?;
    let all = crate::discovery::ps_on_node(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        PsFilter::All,
        true,
    )
    .await?;
    let mut unread = None;
    for c in all
        .iter()
        .filter(|c| c.state != crate::discovery::STATE_RUNNING && !own.contains(c.name.as_str()))
    {
        match detail(ctx, p, &c.name, Role::Admin).await {
            Ok(d) => {
                if d.networks.len() >= DETAIL_LIST_MAX {
                    unread = Some(format!("the network list of {} is truncated", c.name));
                }
                for n in d.networks {
                    if let Some(item) = candidates.remove(&n.name) {
                        out.kept
                            .push(item.why(format!("stopped container {} needs it", c.name)));
                    }
                }
            }
            Err(HlError::NotFound { .. }) => {}
            Err(e) => unread = Some(format!("{} could not be inspected ({e})", c.name)),
        }
    }
    for (name, item) in candidates {
        match &unread {
            Some(why) => out.left.push(LeftItem::new(
                "network",
                node,
                format!("network {name}"),
                &format!("whether a stopped container needs it is not known: {why}"),
            )),
            None => {
                out.removed.push(item);
                out.networks.push(name);
            }
        }
    }
    Ok(out)
}

/// Docker names an anonymous volume by 64 hex characters.
fn is_anonymous(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The admin's volumes: the project's that an orphan mounts.
async fn volumes(
    ctx: &LifecycleCtx<'_>,
    p: &ProjectCompose,
    remove_data: bool,
    own: &BTreeSet<&str>,
    decls: &Declared,
    out: &mut Resources,
) -> Result<()> {
    let node = p.node.as_str();
    let listed = ctx
        .client(node)?
        .docker_volume_ls(false, &Role::Admin)
        .await?;
    if listed.truncated {
        out.left.push(LeftItem::new(
            "volume",
            node,
            "volumes past the end of the node's volume list",
            "the list is truncated: see homelab_docker_volumes",
        ));
    }
    for v in &listed.volumes {
        if !v
            .containers
            .iter()
            .any(|u| own.contains(u.container.as_str()))
        {
            continue;
        }
        // An anonymous volume stays; it has its own entry.
        if is_anonymous(&v.name) {
            continue;
        }
        let key = v.compose_volume.as_deref();
        let item = RemovalItem::new("volume", key.unwrap_or(&v.name)).detail(v.name.clone());
        let others: Vec<&str> = v
            .containers
            .iter()
            .map(|u| u.container.as_str())
            .filter(|c| !own.contains(c))
            .collect();
        let left =
            |why: &str| LeftItem::new("volume", node, format!("docker volume {}", v.name), why);
        if v.project.as_deref() != Some(p.project.as_str()) || key.is_none() {
            out.left.push(left(
                "docker does not label it as this project's: remove it with \
                 homelab_docker_volume_remove if nothing else needs it",
            ));
        } else if !others.is_empty() {
            out.kept
                .push(item.why(format!("other containers mount it: {}", others.join(", "))));
        } else if decls.holds(key, &v.name) {
            out.kept
                .push(item.why("a compose file of the project declares it"));
        } else if v.containers_truncated {
            out.left.push(left(
                "its container list is truncated, so who uses it is not known",
            ));
        } else if let Some(why) = &decls.unknown {
            out.left.push(left(&format!(
                "whether a compose file declares it is not known: {why}"
            )));
        } else if !remove_data {
            out.kept
                .push(item.why("remove_data is false: the service's data stays"));
        } else {
            out.removed.push(item.irreversible(true));
            out.volumes.push(v.name.clone());
        }
    }
    Ok(())
}
