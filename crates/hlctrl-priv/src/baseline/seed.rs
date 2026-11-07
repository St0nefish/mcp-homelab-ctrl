//! Seeding a project's baseline from its containers, for the first tenant
//! run of a project that has no record: whatever the owner set up (by an
//! admin run, or by hand over ssh) is the status quo the tenant starts from,
//! for every item that is not elevated. [`super::seed_record`] drops the
//! elevated ones: what a container shows does not say which definition it
//! was started from, so a tenant could otherwise re-pin the owner's
//! privileged service to a definition of its own. An elevated item reaches a
//! baseline only by an admin run or `compose.baseline_add`.
//!
//! Each running container labelled `com.docker.compose.project=<project>`
//! (one-off `docker compose run` containers excepted; a stopped container
//! is no status quo) is inspected
//! ([`crate::docker::parse::BASELINE_FORMAT`]) and its items grouped by its
//! `com.docker.compose.service` label:
//!
//! - its bind mounts ([`Item::Bind`], the source canonicalized as the bind
//!   check resolves it, and `RW`), volume mounts ([`Item::Volume`]) and the
//!   networks it is attached to ([`Item::Network`]);
//! - `CapAdd`, `Privileged`, a `NetworkMode` of `host` or `container:`, and a
//!   `PidMode`, `IpcMode`, `UTSMode`, `CgroupnsMode` or `UsernsMode` of `host`
//!   or `container:` (a container named by its id is named by its name, as a
//!   compose file names it);
//! - `SecurityOpt` but the confining entries, `Devices` (the host path,
//!   canonicalized), `DeviceCgroupRules`, the `LogConfig` driver when it is
//!   not a local one and its option keys, and `GroupAdd`.
//!
//! What a container does not show is not seeded (R7): no project item
//! (network and volume definitions, top-level keys, include files) and no
//! unknown key. An admin run records those. A seeded item matters only
//! where the render names the same item: the intersection that follows
//! drops the rest.

use std::collections::{BTreeMap, BTreeSet};

use crate::compose::extract::{CONFINING_SECURITY_OPTS, LOCAL_LOG_DRIVERS};
use crate::compose::hostfs::HostFs;
use crate::docker;
use crate::docker::parse::ContainerBaseline;
use crate::exec::Programs;
use crate::path::NormPath;
use crate::proto::error::HelperError;
use crate::proto::role::NamespaceKind;
use crate::proto::types::ProjectName;

use super::item::Item;

/// The items of each service of `project`, from `containers`. `names` maps
/// a container id to its name, for a namespace shared with another
/// container; `fs` canonicalizes host paths.
pub fn seed(
    project: &str,
    containers: &[ContainerBaseline],
    names: &BTreeMap<String, String>,
    fs: &dyn HostFs,
) -> BTreeMap<String, BTreeSet<Item>> {
    let mut out: BTreeMap<String, BTreeSet<Item>> = BTreeMap::new();
    for c in containers {
        if c.oneoff || !c.running || c.project.as_deref() != Some(project) {
            continue;
        }
        let Some(service) = c.service.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        out.entry(service.to_string())
            .or_default()
            .extend(items(c, names, fs));
    }
    out
}

/// The real path of a host path, as written when it does not resolve.
fn real(path: &str, fs: &dyn HostFs) -> String {
    NormPath::parse(path)
        .ok()
        .and_then(|p| fs.canonicalize(&p).ok())
        .map_or_else(|| path.to_string(), |c| c.real.to_string())
}

/// A mode value that shares a namespace (`host`, `container:<x>`), as a
/// compose file spells it; `None` for any other.
fn shared(value: &str, names: &BTreeMap<String, String>) -> Option<String> {
    if value == "host" {
        return Some(value.to_string());
    }
    let other = value.strip_prefix("container:")?;
    let name = names.get(other).map_or(other, String::as_str);
    Some(format!("container:{name}"))
}

/// One container's items.
fn items(c: &ContainerBaseline, names: &BTreeMap<String, String>, fs: &dyn HostFs) -> Vec<Item> {
    let mut out = Vec::new();
    for m in &c.mounts {
        match m.kind.as_str() {
            "bind" if !m.source.is_empty() => out.push(Item::Bind {
                source: real(&m.source, fs),
                rw: m.rw,
            }),
            "volume" if !m.name.is_empty() => out.push(Item::Volume {
                name: m.name.clone(),
                rw: m.rw,
            }),
            _ => {}
        }
    }
    out.extend(c.networks.iter().map(|n| Item::Network { name: n.clone() }));
    if c.privileged {
        out.push(Item::Privileged);
    }
    out.extend(c.cap_add.iter().map(|n| Item::Cap { name: n.clone() }));
    if let Some(mode) = shared(&c.network_mode, names) {
        out.push(Item::HostNetwork { mode });
    }
    for (namespace, value) in [
        (NamespaceKind::Pid, &c.pid_mode),
        (NamespaceKind::Ipc, &c.ipc_mode),
        (NamespaceKind::Uts, &c.uts_mode),
        (NamespaceKind::Cgroup, &c.cgroupns_mode),
        (NamespaceKind::Userns, &c.userns_mode),
    ] {
        if let Some(target) = shared(value, names) {
            out.push(Item::Namespace { namespace, target });
        }
    }
    out.extend(
        c.security_opt
            .iter()
            .filter(|o| !CONFINING_SECURITY_OPTS.contains(&o.as_str()))
            .map(|o| Item::SecurityOpt { opt: o.clone() }),
    );
    out.extend(c.devices.iter().map(|d| Item::Device { name: real(d, fs) }));
    out.extend(
        c.device_cgroup_rules
            .iter()
            .map(|r| Item::DeviceCgroupRule { rule: r.clone() }),
    );
    if !c.log_driver.is_empty() && !LOCAL_LOG_DRIVERS.contains(&c.log_driver.as_str()) {
        out.push(Item::LogDriver {
            driver: Some(c.log_driver.clone()),
            options: Vec::new(),
        });
    }
    out.extend(c.log_options.iter().map(|k| Item::LogDriver {
        driver: None,
        options: vec![k.clone()],
    }));
    out.extend(
        c.group_add
            .iter()
            .map(|g| Item::GroupAdd { group: g.clone() }),
    );
    out
}

/// [`seed`] from the node: `docker ps -a` (every container: the project's
/// running ones are those its label names, and the others name the
/// containers a namespace is shared with), then `docker inspect` of each
/// running container of `project`, whose label and state are checked
/// again.
///
/// # Errors
///
/// docker's.
pub fn from_docker(
    programs: &Programs,
    project: &ProjectName,
    fs: &dyn HostFs,
) -> Result<BTreeMap<String, BTreeSet<Item>>, HelperError> {
    let rows = docker::ps(programs, None, true)?;
    let names: BTreeMap<String, String> = rows
        .iter()
        .map(|r| (r.id.as_str().to_string(), r.row.name.clone()))
        .collect();
    let mut containers = Vec::new();
    for r in rows
        .iter()
        .filter(|r| r.row.project.as_deref() == Some(project.as_str()) && r.row.state == "running")
    {
        if let Some(c) = docker::inspect_baseline(programs, &r.id)? {
            containers.push(c);
        }
    }
    Ok(seed(project.as_str(), &containers, &names, fs))
}

#[cfg(test)]
mod tests;
