//! A rule's compose allowance (`compose`): what a tenant holding the grant
//! may use outside its projects in the compose content of a project the
//! rule covers, optionally narrowed to some of its compose services.
//!
//! The fields are the helper's own [`AllowanceFields`]
//! (`hlctrl_priv::proto::role`), so a grant is validated by the same
//! newtypes the helper decodes the wire role with: no wildcard, bounded
//! lists, `ALL` refused in `cap_add`, unknown keys refused. `services` sits
//! beside the fields in the written shape:
//!
//! ```json
//! {"services": ["web"], "networks": ["net-traefik"],
//!  "binds": [{"source": "/mnt/media", "mode": "ro"}]}
//! ```
//!
//! The allowance applies to the project's content whatever ops the rule
//! lists; `crate::role` resolves the allowance of a call from every rule
//! covering its project.

use std::collections::BTreeSet;

use hlctrl_priv::proto::role::{AllowanceFields, ROLE_LIST_MAX};
use serde::{Serialize, Serializer};
use serde_json::Value;

use super::ServiceName;

/// Allowance keys that were removed, and why each is refused: a spec that
/// names one is refused by name, not as an unknown key.
///
/// - `image` held an entry's items to one image (CLAUDE.md, "Image Tags: The
///   Owner's Policy").
/// - `socket_proxy` admitted the docker socket to a tenant by allowance. The
///   socket is root on the node, and the allowance path had no pin on the
///   service's definition, so a service running any image with the socket
///   mounted was admitted: it reaches a tenant only through the baseline an
///   admin set (`homelab_compose_baseline_set` or an approved `up`), which is
///   pinned to the definition.
pub const REMOVED_KEYS: &[(&str, &str)] = &[
    (
        "image",
        "compose.image: the field `image` was removed: an allowance applies to its services \
         whatever image they run, and no image is pinned; drop the field",
    ),
    (
        "socket_proxy",
        "compose.socket_proxy: the field `socket_proxy` was removed: no allowance admits the \
         docker socket (root on the node); a tenant gets it only from the baseline an admin \
         set for the project (homelab_compose_baseline_set, or an approved `up`), pinned to \
         the service's definition; drop the field",
    ),
];

/// A rule's `compose` allowance: the fields, for every service of a
/// covered project (`services` empty) or only for the services named.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComposeAllowance {
    /// The compose services the fields apply to; empty: every service.
    pub services: Vec<ServiceName>,
    pub fields: AllowanceFields,
}

impl ComposeAllowance {
    /// Read a rule's `compose` object: `services` split out, the rest
    /// deserialized as [`AllowanceFields`]. The message is serde's or the
    /// newtype's, as for every other value of a spec.
    pub(crate) fn from_value(value: Value) -> Result<Self, String> {
        let Value::Object(mut map) = value else {
            return Err("a rule's `compose` must be an object".to_string());
        };
        let services = match map.remove("services") {
            None => Vec::new(),
            Some(v) => {
                let names: Vec<ServiceName> =
                    serde_json::from_value(v).map_err(|e| format!("compose.services: {e}"))?;
                if names.len() > ROLE_LIST_MAX {
                    return Err(format!("compose.services: at most {ROLE_LIST_MAX} entries"));
                }
                let mut seen = BTreeSet::new();
                for n in &names {
                    // The helper's own grammar for a compose service name,
                    // so every name resolves to a key of the wire role.
                    hlctrl_priv::proto::types::ServiceName::parse(n.as_str())
                        .map_err(|e| format!("compose.services: {e}"))?;
                    if !seen.insert(n.as_str()) {
                        return Err(format!("compose.services: {n} is listed twice"));
                    }
                }
                names
            }
        };
        if let Some((_, why)) = REMOVED_KEYS.iter().find(|(k, _)| map.contains_key(*k)) {
            return Err((*why).to_string());
        }
        let fields: AllowanceFields =
            serde_json::from_value(Value::Object(map)).map_err(|e| format!("compose: {e}"))?;
        Ok(Self { services, fields })
    }
}

impl Serialize for ComposeAllowance {
    /// `services` (when any) beside the flat fields: the shape it is
    /// written in.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = serde_json::Map::new();
        if !self.services.is_empty() {
            out.insert(
                "services".to_string(),
                serde_json::to_value(&self.services).map_err(serde::ser::Error::custom)?,
            );
        }
        if let Value::Object(fields) =
            serde_json::to_value(&self.fields).map_err(serde::ser::Error::custom)?
        {
            out.extend(fields);
        }
        Value::Object(out).serialize(s)
    }
}

/// Push each entry of `from` not already in `into`.
fn extend_unique<T: Clone + PartialEq>(into: &mut Vec<T>, from: &[T]) {
    for x in from {
        if !into.contains(x) {
            into.push(x.clone());
        }
    }
}

/// `into` ∪ `other`, field by field: lists keep each entry once, flags are
/// OR-ed.
pub fn union_fields(into: &mut AllowanceFields, other: &AllowanceFields) {
    extend_unique(&mut into.networks, &other.networks);
    extend_unique(&mut into.volumes, &other.volumes);
    extend_unique(&mut into.binds, &other.binds);
    extend_unique(&mut into.bind_classes, &other.bind_classes);
    extend_unique(&mut into.devices, &other.devices);
    into.gpu |= other.gpu;
    extend_unique(&mut into.cap_add, &other.cap_add);
    extend_unique(&mut into.group_add, &other.group_add);
    into.privileged |= other.privileged;
    into.host_network |= other.host_network;
    extend_unique(&mut into.host_namespaces, &other.host_namespaces);
    extend_unique(&mut into.security_opt, &other.security_opt);
    extend_unique(&mut into.device_cgroup_rules, &other.device_cgroup_rules);
    extend_unique(&mut into.log_drivers, &other.log_drivers);
    extend_unique(&mut into.volume_drivers, &other.volume_drivers);
    extend_unique(&mut into.network_drivers, &other.network_drivers);
    into.annotations |= other.annotations;
    into.oom |= other.oom;
    into.secret_mounts |= other.secret_mounts;
}

/// Every key of [`AllowanceFields`] and what it admits: the grant schema's
/// `compose` fields. A test checks the key set against the type.
pub const FIELD_DOCS: &[(&str, &str)] = &[
    (
        "networks",
        "array of docker network names a service may attach to",
    ),
    (
        "volumes",
        "array of {name, mode: ro|rw}: named volumes outside the project a service may mount",
    ),
    (
        "binds",
        "array of {source, mode: ro|rw}: absolute host paths (and what is beneath) a service \
         may bind-mount; a source at or above a projects root needs secret_mounts",
    ),
    (
        "bind_classes",
        "array of gpu | host_metrics | host_logs | docker_state: compiled-in bind classes",
    ),
    ("devices", "array of /dev paths or CDI names"),
    ("gpu", "bool: GPU device requests"),
    (
        "cap_add",
        "array of capabilities in their bare spelling (NET_ADMIN); ALL is refused",
    ),
    ("group_add", "array of supplementary groups, by name or id"),
    ("privileged", "bool: privileged: true"),
    ("host_network", "bool: network_mode: host"),
    (
        "host_namespaces",
        "array of pid | ipc | uts | cgroup | userns: host namespaces",
    ),
    ("security_opt", "array of security_opt entries"),
    (
        "device_cgroup_rules",
        "array of `<a|b|c> <major>:<minor> <rwm>` with numeric ids",
    ),
    ("log_drivers", "array of logging driver names"),
    ("volume_drivers", "array of nfs | cifs"),
    ("network_drivers", "array of macvlan | ipvlan"),
    ("annotations", "bool: annotations"),
    ("oom", "bool: oom_kill_disable and oom_score_adj"),
    (
        "secret_mounts",
        "bool: a bind this allowance admits may hold secrets (the helper's secret checks are \
         lifted for it)",
    ),
];

/// One line of what `fields` admits, in the fields' order, `; ` between
/// fields: `networks [net-traefik]; binds [/mnt/media:ro]; gpu`.
pub fn describe_fields(fields: &AllowanceFields) -> String {
    let Ok(Value::Object(map)) = serde_json::to_value(fields) else {
        return String::new();
    };
    let item = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Object(o) => {
            let what = o
                .get("source")
                .or_else(|| o.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            match o.get("mode").and_then(Value::as_str) {
                Some(mode) => format!("{what}:{mode}"),
                None => what.to_string(),
            }
        }
        other => other.to_string(),
    };
    map.iter()
        .map(|(key, v)| match v {
            Value::Bool(true) => key.clone(),
            Value::Array(a) => format!(
                "{key} [{}]",
                a.iter().map(item).collect::<Vec<_>>().join(", ")
            ),
            other => format!("{key} {}", item(other)),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hlctrl_priv::proto::role::{
        AbsPath, BindClassName, BindGrant, CapName, CgroupRule, DeviceName, GroupName,
        LogDriverName, Mode, NamespaceKind, NetworkDriverKind, NetworkName, SecurityOpt,
        VolumeDriverKind, VolumeGrant, VolumeName,
    };
    use serde_json::json;

    /// An [`AllowanceFields`] with every field set.
    pub(crate) fn every_field() -> AllowanceFields {
        AllowanceFields {
            networks: vec![NetworkName::parse("net-traefik").unwrap()],
            volumes: vec![VolumeGrant {
                name: VolumeName::parse("media").unwrap(),
                mode: Mode::Ro,
            }],
            binds: vec![BindGrant {
                source: AbsPath::parse("/mnt/media").unwrap(),
                mode: Mode::Ro,
            }],
            bind_classes: vec![BindClassName::Gpu],
            devices: vec![DeviceName::parse("/dev/dri/renderD128").unwrap()],
            gpu: true,
            cap_add: vec![CapName::parse("NET_ADMIN").unwrap()],
            group_add: vec![GroupName::parse("video").unwrap()],
            privileged: true,
            host_network: true,
            host_namespaces: vec![NamespaceKind::Pid],
            security_opt: vec![SecurityOpt::parse("apparmor=unconfined").unwrap()],
            device_cgroup_rules: vec![CgroupRule::parse("c 189:0 rwm").unwrap()],
            log_drivers: vec![LogDriverName::parse("local").unwrap()],
            volume_drivers: vec![VolumeDriverKind::Nfs],
            network_drivers: vec![NetworkDriverKind::Macvlan],
            annotations: true,
            oom: true,
            secret_mounts: true,
        }
    }

    #[test]
    fn the_field_docs_name_every_field() {
        let Value::Object(map) = serde_json::to_value(every_field()).unwrap() else {
            panic!()
        };
        let keys: BTreeSet<&str> = map.keys().map(String::as_str).collect();
        let docs: BTreeSet<&str> = FIELD_DOCS.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, docs);
    }

    #[test]
    fn services_sit_beside_the_fields() {
        let v = json!({"services": ["web"], "networks": ["net-traefik"],
                       "binds": [{"source": "/mnt/media", "mode": "ro"}]});
        let a = ComposeAllowance::from_value(v.clone()).unwrap();
        assert_eq!(a.services.len(), 1);
        assert_eq!(a.fields.networks.len(), 1);
        assert_eq!(serde_json::to_value(&a).unwrap(), v);
        let plain = ComposeAllowance::from_value(json!({"oom": true})).unwrap();
        assert_eq!(serde_json::to_value(&plain).unwrap(), json!({"oom": true}));
    }

    #[test]
    fn bad_values_are_refused() {
        for v in [
            json!([]),
            json!({"services": ["web", "web"]}),
            json!({"services": ["we*"]}),
            json!({"services": "web"}),
            json!({"networks": ["net-*"]}),
            json!({"cap_add": ["ALL"]}),
            json!({"binds": [{"source": "/srv/../etc", "mode": "ro"}]}),
            json!({"unknown": 1}),
        ] {
            assert!(ComposeAllowance::from_value(v.clone()).is_err(), "{v}");
        }
        let e = ComposeAllowance::from_value(json!({"networks": ["a?"]})).unwrap_err();
        assert!(e.contains("wildcard"), "{e}");
    }

    #[test]
    fn union_is_field_wise() {
        let mut a = AllowanceFields {
            networks: vec![NetworkName::parse("a").unwrap()],
            ..Default::default()
        };
        let b = AllowanceFields {
            networks: vec![
                NetworkName::parse("a").unwrap(),
                NetworkName::parse("b").unwrap(),
            ],
            oom: true,
            ..Default::default()
        };
        union_fields(&mut a, &b);
        assert_eq!(a.networks.len(), 2);
        assert!(a.oom);
    }

    /// `image` is refused as a removed field, by name: an allowance applies
    /// to its services whatever image they run.
    #[test]
    fn an_image_is_refused_as_removed() {
        for v in [
            json!({"image": "nginx"}),
            json!({"services": ["web"], "networks": ["net-a"], "image": "nginx:1"}),
            json!({"image": null}),
        ] {
            let e = ComposeAllowance::from_value(v.clone()).unwrap_err();
            assert!(e.contains("`image`") && e.contains("removed"), "{v}: {e}");
        }
    }

    /// `socket_proxy` is refused as a removed field, by name: no allowance
    /// admits the docker socket, whatever the tier or the image.
    #[test]
    fn a_socket_proxy_is_refused_as_removed() {
        for v in [
            json!({"socket_proxy": "read"}),
            json!({"services": ["proxy"], "socket_proxy": "write"}),
            json!({"networks": ["net-a"], "socket_proxy": "none"}),
        ] {
            let e = ComposeAllowance::from_value(v.clone()).unwrap_err();
            assert!(
                e.contains("`socket_proxy`") && e.contains("removed") && e.contains("baseline"),
                "{v}: {e}"
            );
        }
    }

    #[test]
    fn fields_describe_on_one_line() {
        let f = ComposeAllowance::from_value(json!({
            "networks": ["traefik"], "binds": [{"source": "/mnt/media", "mode": "ro"}],
            "gpu": true, "oom": true}))
        .unwrap()
        .fields;
        assert_eq!(
            describe_fields(&f),
            "networks [traefik]; binds [/mnt/media:ro]; gpu; oom"
        );
    }
}
