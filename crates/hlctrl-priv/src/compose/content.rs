//! The compose content check (§10.10): the container capabilities a
//! rendered service sets, against the node's `compose.grants`.
//!
//! [`check`] runs beside the bind check in [`super::full_check`], so
//! `compose.run` (`up`, `rebuild`) refuses on any violation (`bind_denied`)
//! and `compose.config` reports every verdict, both from the same reports.
//! Each capability is one [`HostPathReport`] of kind
//! [`HostPathKind::Capability`], its `path` naming the capability:
//!
//! | Service sets | `path` | Granted by | Refused as |
//! |---|---|---|---|
//! | `privileged: true` | `privileged` | `privileged` | `capability:privileged` |
//! | a `cap_add` entry | `cap_add:<entry>` | that name in `cap_add` | `capability:cap_add` |
//! | `network_mode: host`, `container:<name>` or `service:<name>` | `network_mode:<value>` | `host_network` | `capability:host_network` |
//! | `pid`/`ipc`/`uts`/`cgroup`/`userns_mode: host`, `container:<name>` or `service:<name>` | `<key>:<value>` | `host_pid`/`host_ipc`/`host_uts`/`host_cgroup`/`host_userns` | `capability:host_namespace` |
//! | an unconfining `security_opt` | `security_opt:<entry>` | `unconfined` | `capability:unconfined` |
//! | a `device_cgroup_rules` entry | `device_cgroup_rules:<entry>` | `device_cgroup_rules` | `capability:device_cgroup_rules` |
//! | `gpus`, `deploy.resources.reservations.devices` | the field | `gpu` | `capability:gpu` |
//! | a `runtime` other than `runc` | `runtime:<value>` | `gpu` | `capability:gpu` |
//! | a `group_add` entry | `group_add:<entry>` | that entry in `group_add` | `capability:group_add` |
//!
//! A capability is allowed (`compose_grant`) only by the grant keyed on
//! exactly this `project/service`; there is no project-wide or global grant.
//! A `cap_add` entry matches a granted name as docker reads it (any case,
//! with or without `CAP_`); `ALL` matches none. Sharing another container's
//! or service's namespace (`container:`, `service:`) needs the same grant as
//! sharing the host's, since that container may itself share the host's. A grant that pins `image`
//! admits nothing unless the rendered `image` equals the pin and the service
//! has no `build` section: each capability it would admit is then
//! `capability:image_mismatch`. A service that sets none of these gets no
//! report.

use std::collections::BTreeMap;

use crate::policy::Compose;
use crate::policy::caps;
use crate::policy::schema::CapGrant;
use crate::proto::docker_ops::{FixedBindRule as Fixed, HostPathKind, HostPathReport};
use crate::proto::types::{ProjectName, ServiceName};

use super::extract::ServiceFacts;

/// The allow rule of a granted capability.
pub const GRANTED: &str = "compose_grant";

/// One capability a service sets: its `path`, whether the grant covers it,
/// and the rule that refuses it otherwise.
struct Item {
    path: String,
    covered: bool,
    refusal: Fixed,
}

fn items(f: &ServiceFacts, g: &CapGrant) -> Vec<Item> {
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
        push(d.clone(), g.gpu, Fixed::CapGpu);
    }
    for grp in &f.group_add {
        push(
            format!("group_add:{grp}"),
            g.group_add.contains(grp),
            Fixed::CapGroupAdd,
        );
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
        let grant = ServiceName::parse(svc)
            .ok()
            .and_then(|s| compose.grant(project, &s));
        let image_ok = grant
            .and_then(|g| g.image.as_deref())
            .is_none_or(|pin| !f.build && f.image.as_deref() == Some(pin));
        for item in items(f, grant.unwrap_or(&none)) {
            let (allowed, rule) = match (item.covered, image_ok) {
                (true, true) => (true, GRANTED.to_string()),
                (true, false) => (false, Fixed::CapImageMismatch.id().to_string()),
                (false, _) => (false, item.refusal.id().to_string()),
            };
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

#[cfg(test)]
mod tests;
