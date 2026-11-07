//! The compose content check (§10.10): the container capabilities a
//! rendered service sets, judged with no node policy and no caller.
//!
//! [`check`] runs beside the bind check in [`super::full_check`] and names
//! each capability as one [`Judged`] entry of kind
//! [`HostPathKind::Capability`] ([`super::judge`]): `OutOfScope`, with the
//! [`Item`] it is, or `Keep` for a `network_mode: service:` chain that
//! names no service or loops. A decider ([`super::legacy::LegacyDecider`])
//! then gives each its verdict against the node's `compose.grants`, so
//! `compose.run` (`up`, `rebuild`, `start`, `restart`) refuses on any
//! violation (`bind_denied`) and `compose.config` reports every verdict,
//! both from the same reports. Each capability's `path` names it:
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
//! [`volumes`] names the named volumes a service mounts that are not its
//! project's own, judged under the same grant; [`networks`] the existing
//! networks it attaches to that are not its project's own or not a plain
//! bridge, which the node-level `compose.networks` list also admits, for
//! every service on the node.

use std::collections::{BTreeMap, BTreeSet};

use crate::baseline::item::Item;
use crate::proto::docker_ops::{FixedBindRule as Fixed, HostPathKind};
use crate::proto::role::NamespaceKind;

use super::extract::{DeviceCount, DeviceRequest, Reservation, ServiceFacts};
use super::judge::{Class, Judged, Origin};

/// The allow rule of a granted capability.
pub const GRANTED: &str = "compose_grant";

/// The allow rule of an existing network the node-level `compose.networks`
/// list admits.
pub const NODE_NETWORK: &str = "compose_network";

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

/// The namespace a [`super::extract::HOST_MODE_KEYS`] key other than
/// `network_mode` shares.
fn namespace(key: &str) -> Option<NamespaceKind> {
    match key {
        "pid" => Some(NamespaceKind::Pid),
        "ipc" => Some(NamespaceKind::Ipc),
        "uts" => Some(NamespaceKind::Uts),
        "cgroup" => Some(NamespaceKind::Cgroup),
        "userns_mode" => Some(NamespaceKind::Userns),
        _ => None,
    }
}

/// The item a `logging` entry ([`ServiceFacts::logging`]) is.
fn log_item(entry: &str) -> Item {
    if let Some(d) = entry.strip_prefix("logging.driver:") {
        Item::LogDriver {
            driver: Some(d.to_string()),
            options: Vec::new(),
        }
    } else if let Some(k) = entry.strip_prefix("logging.options.") {
        Item::LogDriver {
            driver: None,
            options: vec![k.to_string()],
        }
    } else {
        Item::LogDriver {
            driver: None,
            options: Vec::new(),
        }
    }
}

/// The item an `oom` entry ([`ServiceFacts::oom`]) is.
fn oom_item(entry: &str) -> Item {
    match entry.split_once(':') {
        Some((key, value)) => Item::Oom {
            key: key.to_string(),
            value: Some(value.to_string()),
        },
        None => Item::Oom {
            key: entry.to_string(),
            value: None,
        },
    }
}

/// Every capability `f` sets: its `path` and its finding. `net_end` says
/// where a `network_mode: service:<target>` share ends.
fn items(f: &ServiceFacts, net_end: impl Fn(&str) -> NetworkEnd) -> Vec<(String, Class)> {
    fn push(out: &mut Vec<(String, Class)>, path: String, rule: Fixed, item: Item) {
        out.push((path, Class::of(rule, item)));
    }
    let mut out: Vec<(String, Class)> = Vec::new();
    if f.privileged {
        push(
            &mut out,
            "privileged".into(),
            Fixed::CapPrivileged,
            Item::Privileged,
        );
    }
    for hook in &f.privileged_hooks {
        push(
            &mut out,
            format!("{hook}.privileged"),
            Fixed::CapPrivileged,
            Item::Privileged,
        );
    }
    for c in &f.cap_add {
        push(
            &mut out,
            format!("cap_add:{c}"),
            Fixed::CapAdd,
            Item::Cap { name: c.clone() },
        );
    }
    for (key, value) in &f.host_modes {
        let path = format!("{key}:{value}");
        if *key == "network_mode" {
            // A network share of a service with a network of its own is no
            // capability; one whose chain ends at the host's or a
            // container's network is this service's own, and one that names
            // no service of the project or loops is refused whatever is
            // admitted.
            if let Some(target) = value.strip_prefix("service:") {
                match net_end(target) {
                    NetworkEnd::Ordinary => continue,
                    NetworkEnd::Shared => {}
                    NetworkEnd::Unresolved => {
                        out.push((path, Class::Keep(Fixed::CapHostNetwork.into())));
                        continue;
                    }
                }
            }
            push(
                &mut out,
                path,
                Fixed::CapHostNetwork,
                Item::HostNetwork {
                    mode: value.clone(),
                },
            );
            continue;
        }
        // Any other key's `service:` share is judged like `host`.
        match namespace(key) {
            Some(namespace) => push(
                &mut out,
                path,
                Fixed::CapHostNamespace,
                Item::Namespace {
                    namespace,
                    target: value.clone(),
                },
            ),
            None => out.push((path, Class::Keep(Fixed::CapHostNamespace.into()))),
        }
    }
    for o in &f.unconfined_opts {
        push(
            &mut out,
            format!("security_opt:{o}"),
            Fixed::CapUnconfined,
            Item::SecurityOpt { opt: o.clone() },
        );
    }
    for r in &f.device_cgroup_rules {
        push(
            &mut out,
            format!("device_cgroup_rules:{r}"),
            Fixed::CapDeviceCgroupRules,
            Item::DeviceCgroupRule { rule: r.clone() },
        );
    }
    for d in &f.device_requests {
        match d {
            DeviceRequest::Reserved { field, entry } => match named_devices(entry) {
                Some(names) => {
                    for name in names {
                        push(
                            &mut out,
                            format!("{field}:{name}"),
                            Fixed::CapDevices,
                            Item::Device { name },
                        );
                    }
                }
                None => push(
                    &mut out,
                    (*field).to_string(),
                    Fixed::CapGpu,
                    Item::Gpu { runtime: None },
                ),
            },
            DeviceRequest::Cdi(name) => push(
                &mut out,
                format!("devices:{name}"),
                Fixed::CapDevices,
                Item::Device { name: name.clone() },
            ),
            DeviceRequest::Runtime(r) => push(
                &mut out,
                format!("runtime:{r}"),
                Fixed::CapGpu,
                Item::Gpu {
                    runtime: Some(r.clone()),
                },
            ),
        }
    }
    for grp in &f.group_add {
        push(
            &mut out,
            format!("group_add:{grp}"),
            Fixed::CapGroupAdd,
            Item::GroupAdd { group: grp.clone() },
        );
    }
    for a in &f.annotations {
        let path = if a == "annotations" {
            a.clone()
        } else {
            format!("annotations:{a}")
        };
        push(
            &mut out,
            path,
            Fixed::CapAnnotations,
            Item::Annotation { key: a.clone() },
        );
    }
    for l in &f.logging {
        push(&mut out, l.clone(), Fixed::CapLogging, log_item(l));
    }
    for o in &f.oom {
        push(&mut out, o.clone(), Fixed::CapOom, oom_item(o));
    }
    out
}

/// Judge every service's capabilities (§10.10). Entries are in service
/// order, then in the table's order.
pub fn check(facts: &BTreeMap<String, ServiceFacts>) -> Vec<Judged> {
    let mut out = Vec::new();
    for (svc, f) in facts {
        for (path, class) in items(f, |t| network_end(facts, t)) {
            out.push(Judged::one(
                Some(svc.clone()),
                HostPathKind::Capability,
                path,
                false,
                class,
                Origin::Content,
            ));
        }
    }
    out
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

/// Every [`ForeignVolume`], `OutOfScope` as an [`Item::Volume`]: kind
/// `volume_existing`, `path` the volume's name. The node policy admits one
/// (`compose_grant`) only when the service's grant's `volumes` names it,
/// under the grant's `image` pin like any capability.
pub fn volumes(foreign: &[ForeignVolume]) -> Vec<Judged> {
    foreign
        .iter()
        .map(|v| {
            Judged::one(
                Some(v.service.clone()),
                HostPathKind::VolumeExisting,
                v.name.clone(),
                v.read_only,
                Class::of(
                    v.refusal,
                    Item::Volume {
                        name: v.name.clone(),
                        rw: !v.read_only,
                    },
                ),
                Origin::Content,
            )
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

/// Every [`ForeignNetwork`], `OutOfScope` as an [`Item::Network`]: kind
/// `capability`, `path` `network:<name>` (with `:<what>` for a driver
/// refusal). The node policy admits one (`compose_network`) when the
/// node-level `compose.networks` list names it, for every service on the
/// node whatever its grant; else (`compose_grant`) when the service's
/// grant's `networks` names it, under the grant's `image` pin like any
/// capability. Either waives the same refusals (`network_driver`,
/// `other_project_network`, `unowned_network`); neither reaches host
/// networking, which is never a [`ForeignNetwork`].
pub fn networks(foreign: &[ForeignNetwork]) -> Vec<Judged> {
    foreign
        .iter()
        .map(|n| {
            let path = if n.what.is_empty() {
                format!("network:{}", n.name)
            } else {
                format!("network:{}:{}", n.name, n.what)
            };
            Judged::one(
                Some(n.service.clone()),
                HostPathKind::Capability,
                path,
                false,
                Class::of(
                    n.refusal,
                    Item::Network {
                        name: n.name.clone(),
                    },
                ),
                Origin::Content,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests;
