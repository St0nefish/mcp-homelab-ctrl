//! The compose content check (§10.10): the container capabilities a
//! rendered service sets, against the node's `compose.grants`.
//!
//! [`check`] runs beside the bind check in [`super::full_check`], so
//! `compose.run` (`up`, `rebuild`, `start`, `restart`) refuses on any violation (`bind_denied`)
//! and `compose.config` reports every verdict, both from the same reports.
//! Each capability is one [`HostPathReport`] of kind
//! [`HostPathKind::Capability`], its `path` naming the capability:
//!
//! | Service sets | `path` | Granted by | Refused as |
//! |---|---|---|---|
//! | `privileged: true` | `privileged` | `privileged` | `capability:privileged` |
//! | a `post_start`/`pre_stop` hook with `privileged: true` | `<hook>[<i>].privileged` | `privileged` | `capability:privileged` |
//! | a `cap_add` entry | `cap_add:<entry>` | that name in `cap_add` | `capability:cap_add` |
//! | `network_mode: host`, `container:<name>`, or `service:<name>` whose chain ends at either; an attachment to a network whose docker name is `host` | `network_mode:<value>` | `host_network` | `capability:host_network` |
//! | `network_mode: service:<name>` naming no service of the project, or a chain that loops | `network_mode:<value>` | nothing | `capability:host_network` |
//! | `pid`/`ipc`/`uts`/`cgroup`/`userns_mode: host`, `container:<name>` or `service:<name>` | `<key>:<value>` | `host_pid`/`host_ipc`/`host_uts`/`host_cgroup`/`host_userns` | `capability:host_namespace` |
//! | a `security_opt` entry other than [`super::extract::CONFINING_SECURITY_OPTS`] | `security_opt:<entry>` | `unconfined` | `capability:unconfined` |
//! | a `device_cgroup_rules` entry | `device_cgroup_rules:<entry>` | `device_cgroup_rules` | `capability:device_cgroup_rules` |
//! | a `gpus` or `deploy.resources.reservations.devices` entry naming its devices ([`named_devices`]) | `<field>:<name>`, per device | `gpu`, or that name in `devices` | `capability:devices` |
//! | any other entry of those (any device) | the field | `gpu` | `capability:gpu` |
//! | a `devices` entry that is a CDI name | `devices:<name>` | `gpu`, or that name in `devices` | `capability:devices` |
//! | a `runtime` other than `runc` | `runtime:<value>` | `gpu` | `capability:gpu` |
//! | a `group_add` entry | `group_add:<entry>` | that entry in `group_add` | `capability:group_add` |
//! | an `annotations` key | `annotations:<key>` | `annotations` | `capability:annotations` |
//! | a `logging` driver other than [`super::extract::LOCAL_LOG_DRIVERS`], or an option outside its driver's harmless ones | `logging.driver:<d>`, `logging.options.<key>` | `logging` | `capability:logging` |
//! | a negative `oom_score_adj`, `oom_kill_disable: true` | `oom_score_adj:<n>`, `oom_kill_disable` | `oom` | `capability:oom` |
//!
//! A capability is allowed (`compose_grant`) only by the grant keyed on
//! exactly this `project/service`; there is no project-wide or global grant.
//! A `cap_add` entry matches a granted name as docker reads it (any case,
//! with or without `CAP_`); `ALL` matches none. Sharing another container's
//! namespace (`container:<name>`, any container on the node) needs the same
//! grant as sharing the host's, since that container may itself share the
//! host's. `network_mode: service:<name>` is followed through the rendered
//! project's `service:` chain: ending at a service with a network of its
//! own, it is no capability and gets no report; ending at a `host` or
//! `container:` network, it needs the sharing service's own `host_network`
//! grant, as if it had set that value itself (a grant on the service it
//! names admits only that service). A chain that names a service the
//! project does not have, or loops, is refused whatever the grant. Any
//! `service:` value of the other keys is judged like `host`: it needs the
//! sharing service's own matching grant. A grant that pins `image`
//! admits nothing unless the rendered `image` equals the pin and the service
//! has no `build` section: each capability it would admit is then
//! `capability:image_mismatch`; and nothing unless the image qualifies
//! ([`super::image`]: no service of the project builds an image of its
//! repository, and the helper pinned the run to the digest the registry
//! served for the pinned name), since a tag is a name any local build or tag
//! can take: each is then `capability:image_unverified`. A service that sets
//! none of these gets no report.
//!
//! [`volumes`] judges, under the same grant, the named volumes a service
//! mounts that are not its project's own; [`networks`] the existing networks
//! it attaches to that are not its project's own or not a plain bridge,
//! which the node-level `compose.networks` list also admits, for every
//! service on the node.

use std::collections::{BTreeMap, BTreeSet};

use crate::policy::Compose;
use crate::policy::caps;
use crate::policy::schema::CapGrant;
use crate::proto::docker_ops::{FixedBindRule as Fixed, HostPathKind, HostPathReport};
use crate::proto::types::{ProjectName, ServiceName};

use super::extract::{DeviceCount, DeviceRequest, Reservation, ServiceFacts};
use super::image::qualifies;

/// The allow rule of a granted capability.
pub const GRANTED: &str = "compose_grant";

/// The allow rule of an existing network the node-level `compose.networks`
/// list admits.
pub const NODE_NETWORK: &str = "compose_network";

/// One capability a service sets: its `path`, whether the grant covers it,
/// and the rule that refuses it otherwise.
struct Item {
    path: String,
    covered: bool,
    refusal: Fixed,
}

/// Where a `network_mode: service:<target>` share ends, following the
/// `service:` chain through the rendered project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetworkEnd {
    /// A service with a network of its own: no capability.
    Ordinary,
    /// A service that shares the host's network or a container's.
    Shared,
    /// A target the project does not have, or a chain that loops.
    Unresolved,
}

/// Follow `network_mode: service:` from `target` to the service that owns
/// the network the chain shares.
fn network_end(facts: &BTreeMap<String, ServiceFacts>, target: &str) -> NetworkEnd {
    let mut seen = BTreeSet::new();
    let mut cur = target;
    loop {
        if !seen.insert(cur) {
            return NetworkEnd::Unresolved;
        }
        let Some(f) = facts.get(cur) else {
            return NetworkEnd::Unresolved;
        };
        let mode = f
            .host_modes
            .iter()
            .find(|(k, _)| *k == "network_mode")
            .map(|(_, v)| v.as_str());
        match mode {
            None => return NetworkEnd::Ordinary,
            Some(v) => match v.strip_prefix("service:") {
                Some(next) => cur = next,
                None => return NetworkEnd::Shared,
            },
        }
    }
}

/// The CDI names of the devices a request names, or `None` when it asks
/// for any device: a `count` other than `0`, no `device_ids`, `options`, a
/// driver other than `cdi` and `nvidia`, or a shape not read. Driver `cdi`
/// names each device by its id; driver `nvidia`, or none (docker picks the
/// `nvidia` driver for the `gpu` capability), names `nvidia.com/gpu=<id>`.
fn named_devices(r: &Reservation) -> Option<Vec<String>> {
    if r.unreadable
        || r.options
        || r.device_ids.is_empty()
        || r.count.as_ref().is_some_and(|c| *c != DeviceCount::N(0))
    {
        return None;
    }
    match r.driver.as_deref() {
        Some("cdi") => Some(r.device_ids.clone()),
        None | Some("nvidia") => Some(
            r.device_ids
                .iter()
                .map(|id| format!("nvidia.com/gpu={id}"))
                .collect(),
        ),
        Some(_) => None,
    }
}

/// `net_end` says where a `network_mode: service:<target>` share ends.
fn items(f: &ServiceFacts, g: &CapGrant, net_end: impl Fn(&str) -> NetworkEnd) -> Vec<Item> {
    let mut out = Vec::new();
    let mut push = |path: String, covered: bool, refusal: Fixed| {
        out.push(Item {
            path,
            covered,
            refusal,
        });
    };
    if f.privileged {
        push("privileged".into(), g.privileged, Fixed::CapPrivileged);
    }
    for hook in &f.privileged_hooks {
        push(
            format!("{hook}.privileged"),
            g.privileged,
            Fixed::CapPrivileged,
        );
    }
    for c in &f.cap_add {
        let bare = caps::bare(c);
        push(
            format!("cap_add:{c}"),
            g.cap_add.contains(&bare),
            Fixed::CapAdd,
        );
    }
    for (key, value) in &f.host_modes {
        let (covered, refusal) = match *key {
            "network_mode" => (g.host_network, Fixed::CapHostNetwork),
            "pid" => (g.host_pid, Fixed::CapHostNamespace),
            "ipc" => (g.host_ipc, Fixed::CapHostNamespace),
            "uts" => (g.host_uts, Fixed::CapHostNamespace),
            "cgroup" => (g.host_cgroup, Fixed::CapHostNamespace),
            "userns_mode" => (g.host_userns, Fixed::CapHostNamespace),
            _ => (false, Fixed::CapHostNamespace),
        };
        // A network share of a service with a network of its own is no
        // capability; one whose chain ends at the host's or a container's
        // network needs this service's own grant, and one that names no
        // service of the project or loops is refused whatever the grant.
        // Any other key's `service:` share is judged like `host`.
        let covered = match value.strip_prefix("service:") {
            Some(target) if *key == "network_mode" => match net_end(target) {
                NetworkEnd::Ordinary => continue,
                NetworkEnd::Shared => covered,
                NetworkEnd::Unresolved => false,
            },
            _ => covered,
        };
        push(format!("{key}:{value}"), covered, refusal);
    }
    for o in &f.unconfined_opts {
        push(
            format!("security_opt:{o}"),
            g.unconfined,
            Fixed::CapUnconfined,
        );
    }
    for r in &f.device_cgroup_rules {
        push(
            format!("device_cgroup_rules:{r}"),
            g.device_cgroup_rules,
            Fixed::CapDeviceCgroupRules,
        );
    }
    for d in &f.device_requests {
        match d {
            DeviceRequest::Reserved { field, entry } => match named_devices(entry) {
                Some(names) => {
                    for name in names {
                        let covered = g.gpu || g.devices.contains(&name);
                        push(format!("{field}:{name}"), covered, Fixed::CapDevices);
                    }
                }
                None => push((*field).to_string(), g.gpu, Fixed::CapGpu),
            },
            DeviceRequest::Cdi(name) => push(
                format!("devices:{name}"),
                g.gpu || g.devices.contains(name),
                Fixed::CapDevices,
            ),
            DeviceRequest::Runtime(r) => push(format!("runtime:{r}"), g.gpu, Fixed::CapGpu),
        }
    }
    for grp in &f.group_add {
        push(
            format!("group_add:{grp}"),
            g.group_add.contains(grp),
            Fixed::CapGroupAdd,
        );
    }
    for a in &f.annotations {
        let path = if a == "annotations" {
            a.clone()
        } else {
            format!("annotations:{a}")
        };
        push(path, g.annotations, Fixed::CapAnnotations);
    }
    for l in &f.logging {
        push(l.clone(), g.logging, Fixed::CapLogging);
    }
    for o in &f.oom {
        push(o.clone(), g.oom, Fixed::CapOom);
    }
    out
}

/// Judge every service's capabilities (§10.10). Reports are in service
/// order, then in the table's order.
pub fn check(
    project: &ProjectName,
    compose: &Compose,
    facts: &BTreeMap<String, ServiceFacts>,
) -> Vec<HostPathReport> {
    let none = CapGrant::default();
    let mut out = Vec::new();
    for (svc, f) in facts {
        let grant = grant_of(project, compose, svc);
        let gate = image_gate(grant, f);
        for item in items(f, grant.unwrap_or(&none), |t| network_end(facts, t)) {
            let (allowed, rule) = verdict(item.covered, gate, item.refusal);
            out.push(HostPathReport {
                service: Some(svc.clone()),
                kind: HostPathKind::Capability,
                path: item.path,
                read_only: false,
                allowed,
                rule,
            });
        }
    }
    out
}

fn grant_of<'c>(project: &ProjectName, compose: &'c Compose, svc: &str) -> Option<&'c CapGrant> {
    ServiceName::parse(svc)
        .ok()
        .and_then(|s| compose.grant(project, &s))
}

/// Whether a grant's `image` pin lets it admit anything for this service:
/// no pin; or the image the project names equals the pin (the name the
/// helper pinned from, when it pinned the service), the service builds
/// nothing, and the image qualifies ([`qualifies`]), since a tag is a name
/// any local build or tag can take. `Err` is the refusal of every item the
/// grant would admit.
fn image_gate(grant: Option<&CapGrant>, f: &ServiceFacts) -> Result<(), Fixed> {
    let Some(pin) = grant.and_then(|g| g.image.as_deref()) else {
        return Ok(());
    };
    let named = f.image_pinned.as_deref().or(f.image.as_deref());
    if f.build || named != Some(pin) {
        return Err(Fixed::CapImageMismatch);
    }
    if qualifies(f) {
        Ok(())
    } else {
        Err(Fixed::CapImageUnverified)
    }
}

fn verdict(covered: bool, gate: Result<(), Fixed>, refusal: Fixed) -> (bool, String) {
    match (covered, gate) {
        (true, Ok(())) => (true, GRANTED.to_string()),
        (true, Err(r)) => (false, r.id().to_string()),
        (false, _) => (false, refusal.id().to_string()),
    }
}

/// A named volume a service mounts that is not this project's own (§10.3
/// "Volumes of other projects"): it exists labelled with another compose
/// project (`other_project_volume`), or it is external or exists with no
/// compose project label (`unowned_volume`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignVolume {
    pub service: String,
    /// The volume's docker name.
    pub name: String,
    pub read_only: bool,
    pub refusal: Fixed,
}

/// Judge every [`ForeignVolume`] against the service's grant: admitted
/// (`compose_grant`) only when the grant's `volumes` names it, under the
/// grant's `image` pin like any capability. Kind `volume_existing`, `path`
/// the volume's name.
pub fn volumes(
    project: &ProjectName,
    compose: &Compose,
    facts: &BTreeMap<String, ServiceFacts>,
    foreign: &[ForeignVolume],
) -> Vec<HostPathReport> {
    let none = ServiceFacts::default();
    foreign
        .iter()
        .map(|v| {
            let grant = grant_of(project, compose, &v.service);
            let f = facts.get(&v.service).unwrap_or(&none);
            let covered = grant.is_some_and(|g| g.volumes.contains(&v.name));
            let (allowed, rule) = verdict(covered, image_gate(grant, f), v.refusal);
            HostPathReport {
                service: Some(v.service.clone()),
                kind: HostPathKind::VolumeExisting,
                path: v.name.clone(),
                read_only: v.read_only,
                allowed,
                rule,
            }
        })
        .collect()
}

/// An existing network a service attaches to that is not plainly its
/// project's own bridge (§10.3 "Networks of other projects"): its driver or
/// options are not a plain bridge's (`network_driver`), it is labelled with
/// another compose project (`other_project_network`), or it is external or
/// exists with no compose project label (`unowned_network`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignNetwork {
    pub service: String,
    /// The network's docker name.
    pub name: String,
    /// What a `network_driver` refusal is about (`driver=<d>`,
    /// `driver_opts`); empty otherwise.
    pub what: String,
    pub refusal: Fixed,
}

/// Judge every [`ForeignNetwork`]: admitted (`compose_network`) when the
/// node-level `compose.networks` list names it, for every service on the
/// node whatever its grant; else (`compose_grant`) when the service's
/// grant's `networks` names it, under the grant's `image` pin like any
/// capability. Either waives the same refusals (`network_driver`,
/// `other_project_network`, `unowned_network`); neither reaches host
/// networking, which is never a [`ForeignNetwork`]. Kind `capability`,
/// `path` `network:<name>` (with `:<what>` for a driver refusal).
pub fn networks(
    project: &ProjectName,
    compose: &Compose,
    facts: &BTreeMap<String, ServiceFacts>,
    foreign: &[ForeignNetwork],
) -> Vec<HostPathReport> {
    let none = ServiceFacts::default();
    foreign
        .iter()
        .map(|n| {
            let grant = grant_of(project, compose, &n.service);
            let f = facts.get(&n.service).unwrap_or(&none);
            let (allowed, rule) = if compose.networks().contains(&n.name) {
                (true, NODE_NETWORK.to_string())
            } else {
                let covered = grant.is_some_and(|g| g.networks.contains(&n.name));
                verdict(covered, image_gate(grant, f), n.refusal)
            };
            let path = if n.what.is_empty() {
                format!("network:{}", n.name)
            } else {
                format!("network:{}:{}", n.name, n.what)
            };
            HostPathReport {
                service: Some(n.service.clone()),
                kind: HostPathKind::Capability,
                path,
                read_only: false,
                allowed,
                rule,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
