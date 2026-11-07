//! The items of a compose project that reach outside its scope.
//!
//! The compose judge ([`crate::compose::judge`]) names one [`Item`] for every
//! finding of class `OutOfScope`: what the project would get beyond its own
//! directory, networks and volumes. Most items belong to one service (a
//! bind, a capability, a network attachment); [`Item::Include`],
//! [`Item::NetworkDef`], [`Item::VolumeDef`] and [`Item::TopLevel`] belong to
//! the project.
//!
//! [`elevated`] is the one compiled-in definition of which items are root
//! equivalent on the host.
//!
//! Serialized tagged by `kind`; paths are the real (canonical) host paths
//! the judge resolved, an [`Item::UnknownKey`]'s `value` canonical JSON
//! ([`crate::proto::digest::canonical_json`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::floor::FloorRule;
use crate::path::NormPath;
use crate::policy::caps;
use crate::proto::role::{NamespaceKind, ProxyTier};

/// One out-of-scope item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Item {
    /// A host path mounted (or read by compose) outside the project: its
    /// real path, and whether the container may write it.
    Bind { source: String, rw: bool },
    /// `volumes_from: container:<name>`: another container's mounts.
    ContainerRef { name: String },
    /// A build context outside the project, or the project directory while
    /// it holds `secrets/`.
    BuildContext { path: String },
    /// A file delivered into a container from a `secrets/` directory other
    /// than the project's own.
    ForeignSecret { path: String },
    /// A named volume that is not the project's own.
    Volume { name: String, rw: bool },
    /// An existing network that is not plainly the project's own bridge.
    Network { name: String },
    /// `privileged: true`, on the service or a lifecycle hook.
    Privileged,
    /// A `cap_add` entry, as rendered.
    Cap { name: String },
    /// A `group_add` entry, as rendered.
    GroupAdd { group: String },
    /// `network_mode` sharing the host's or a container's network: its value.
    HostNetwork { mode: String },
    /// A namespace shared with the host or another container: which, and
    /// the value (`host`, `container:<name>`, `service:<name>`). The field is
    /// `namespace`, since `kind` is the tag.
    Namespace {
        namespace: NamespaceKind,
        target: String,
    },
    /// A `security_opt` entry that disables confinement.
    SecurityOpt { opt: String },
    /// A `device_cgroup_rules` entry.
    DeviceCgroupRule { rule: String },
    /// A device request for any device: a `gpus` or reservation entry that
    /// names none, or a `runtime` other than `runc` (`runtime` set).
    Gpu {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime: Option<String>,
    },
    /// A named device: a CDI name, or a host device node's real path.
    Device { name: String },
    /// An `annotations` key (`annotations` alone for a value not read).
    Annotation { key: String },
    /// A `logging` setting beyond a local log: a driver, or options outside
    /// the driver's harmless ones (neither for a value not read).
    LogDriver {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        options: Vec<String>,
    },
    /// What spares the container from the OOM killer: `oom_score_adj` (with
    /// its value) or `oom_kill_disable`.
    Oom {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
    },
    /// The docker socket mounted by a recognized socket proxy that forwards
    /// writes (or whose tier cannot be read).
    SocketProxy { repo: String, tier: ProxyTier },
    /// A rendered service key the judge does not know: its path (with the
    /// refused value after a `:`, as reported), and its value.
    UnknownKey { path: String, value: String },
    /// An `include` or `extends` file outside the project directory.
    Include { path: String },
    /// A network definition with a driver or options of its own.
    NetworkDef {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        opts: BTreeMap<String, String>,
    },
    /// A volume whose driver or options are not judged: its driver and its
    /// `driver_opts.type`.
    VolumeDef {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
        fs_type: Option<String>,
    },
    /// A top-level key the judge does not know: its path and its value.
    TopLevel { path: String, value: String },
}

/// The docker socket, by the paths it is reached at.
const DOCKER_SOCKETS: &[&str] = &["/var/run/docker.sock", "/run/docker.sock"];

/// `cap_add` entries that are root on the host, bare ([`caps::bare`]).
const ELEVATED_CAPS: &[&str] = &["ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO"];

/// `driver_opts.type` values of the `local` driver that mount no block
/// device and no overlay: a bind, a `tmpfs`, or a network filesystem.
const PLAIN_VOLUME_TYPES: &[&str] = &["none", "bind", "tmpfs", "nfs", "nfs4", "cifs", "smb3"];

/// Whether an item is root equivalent on the host: the one definition.
///
/// - `privileged` (on the service or a hook);
/// - a `cap_add` of `ALL`, `SYS_ADMIN`, `SYS_MODULE` or `SYS_RAWIO`;
/// - `pid: host`;
/// - an unconfining `security_opt`;
/// - a writable bind of the docker socket or of anything under
///   `docker/system`;
/// - a volume that mounts a block device or an overlay (a `driver_opts.type`
///   other than a bind, `tmpfs` or a network filesystem);
/// - the docker socket mounted by a socket proxy that forwards writes (tier
///   `write`): writes to the docker API are root on the host;
/// - the unknown keys `use_api_socket` and `build.privileged`, bind
///   propagation `shared`/`rshared`, and bind `recursive: writable`.
pub fn elevated(item: &Item) -> bool {
    match item {
        Item::Privileged | Item::SecurityOpt { .. } => true,
        Item::Cap { name } => ELEVATED_CAPS.contains(&caps::bare(name).as_str()),
        Item::Namespace { namespace, target } => {
            *namespace == NamespaceKind::Pid && target == "host"
        }
        Item::Bind { source, rw } => {
            *rw && (DOCKER_SOCKETS.contains(&source.as_str())
                || NormPath::parse(source).is_ok_and(|p| {
                    crate::floor::refusing_rules(&p).contains(&FloorRule::DockerSystem)
                }))
        }
        Item::SocketProxy { tier, .. } => *tier == ProxyTier::Write,
        Item::VolumeDef { fs_type, .. } => fs_type
            .as_deref()
            .is_some_and(|t| !PLAIN_VOLUME_TYPES.contains(&t)),
        Item::UnknownKey { path, .. } => {
            path == "use_api_socket"
                || path == "build.privileged"
                || path.ends_with(".bind.propagation:shared")
                || path.ends_with(".bind.propagation:rshared")
                || path.ends_with(".bind.recursive:writable")
        }
        Item::ContainerRef { .. }
        | Item::BuildContext { .. }
        | Item::ForeignSecret { .. }
        | Item::Volume { .. }
        | Item::Network { .. }
        | Item::GroupAdd { .. }
        | Item::HostNetwork { .. }
        | Item::DeviceCgroupRule { .. }
        | Item::Gpu { .. }
        | Item::Device { .. }
        | Item::Annotation { .. }
        | Item::LogDriver { .. }
        | Item::Oom { .. }
        | Item::Include { .. }
        | Item::NetworkDef { .. }
        | Item::TopLevel { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> String {
        v.to_string()
    }

    /// `elevated`, per item: every variant, both sides where it has two.
    #[test]
    fn elevated_per_item() {
        let ns = |namespace, target: &str| Item::Namespace {
            namespace,
            target: s(target),
        };
        let bind = |source: &str, rw| Item::Bind {
            source: s(source),
            rw,
        };
        let vol = |t: Option<&str>| Item::VolumeDef {
            name: s("v"),
            driver: Some(s("local")),
            fs_type: t.map(s),
        };
        let key = |path: &str| Item::UnknownKey {
            path: s(path),
            value: s("true"),
        };
        let table: Vec<(Item, bool)> = vec![
            (Item::Privileged, true),
            (
                Item::SecurityOpt {
                    opt: s("seccomp=unconfined"),
                },
                true,
            ),
            (Item::Cap { name: s("ALL") }, true),
            (
                Item::Cap {
                    name: s("cap_sys_admin"),
                },
                true,
            ),
            (
                Item::Cap {
                    name: s("SYS_MODULE"),
                },
                true,
            ),
            (
                Item::Cap {
                    name: s("SYS_RAWIO"),
                },
                true,
            ),
            (
                Item::Cap {
                    name: s("NET_ADMIN"),
                },
                false,
            ),
            (ns(NamespaceKind::Pid, "host"), true),
            (ns(NamespaceKind::Pid, "service:db"), false),
            (ns(NamespaceKind::Ipc, "host"), false),
            (bind("/run/docker.sock", true), true),
            (bind("/var/run/docker.sock", true), true),
            (bind("/run/docker.sock", false), false),
            (bind("/var/lib/docker/system/image", true), true),
            (bind("/var/lib/docker/system/image", false), false),
            (bind("/srv/data", true), false),
            (vol(Some("ext4")), true),
            (vol(Some("overlay")), true),
            (vol(Some("nfs")), false),
            (vol(Some("none")), false),
            (vol(None), false),
            (key("use_api_socket"), true),
            (key("build.privileged"), true),
            (key("volumes[0].bind.propagation:shared"), true),
            (key("volumes[1].bind.propagation:rshared"), true),
            (key("volumes[0].bind.recursive:writable"), true),
            (key("volumes[0].bind.propagation:slave2"), false),
            (key("provider"), false),
            (Item::ContainerRef { name: s("c") }, false),
            (Item::BuildContext { path: s("/srv") }, false),
            (
                Item::ForeignSecret {
                    path: s("/p/db/secrets/x"),
                },
                false,
            ),
            (
                Item::Volume {
                    name: s("v"),
                    rw: true,
                },
                false,
            ),
            (Item::Network { name: s("n") }, false),
            (Item::GroupAdd { group: s("docker") }, false),
            (Item::HostNetwork { mode: s("host") }, false),
            (
                Item::DeviceCgroupRule {
                    rule: s("c 1:3 rwm"),
                },
                false,
            ),
            (Item::Gpu { runtime: None }, false),
            (
                Item::Device {
                    name: s("nvidia.com/gpu=0"),
                },
                false,
            ),
            (Item::Annotation { key: s("a") }, false),
            (
                Item::LogDriver {
                    driver: Some(s("syslog")),
                    options: Vec::new(),
                },
                false,
            ),
            (
                Item::Oom {
                    key: s("oom_kill_disable"),
                    value: None,
                },
                false,
            ),
            (
                Item::SocketProxy {
                    repo: s("tecnativa/docker-socket-proxy"),
                    tier: ProxyTier::Write,
                },
                true,
            ),
            (
                Item::SocketProxy {
                    repo: s("tecnativa/docker-socket-proxy"),
                    tier: ProxyTier::Read,
                },
                false,
            ),
            (
                Item::Include {
                    path: s("/srv/x.yml"),
                },
                false,
            ),
            (
                Item::NetworkDef {
                    name: s("lan"),
                    driver: Some(s("macvlan")),
                    opts: BTreeMap::new(),
                },
                false,
            ),
            (
                Item::TopLevel {
                    path: s("x"),
                    value: s("1"),
                },
                false,
            ),
        ];
        for (item, want) in table {
            assert_eq!(elevated(&item), want, "{item:?}");
        }
    }

    /// Items serialize tagged by `kind`, and read back.
    #[test]
    fn items_are_tagged_by_kind() {
        let item = Item::VolumeDef {
            name: s("v"),
            driver: None,
            fs_type: Some(s("ext4")),
        };
        let v = serde_json::to_value(&item).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"kind": "volume_def", "name": "v", "type": "ext4"})
        );
        assert_eq!(serde_json::from_value::<Item>(v).unwrap(), item);
        assert_eq!(
            serde_json::to_value(Item::Privileged).unwrap(),
            serde_json::json!({"kind": "privileged"})
        );
    }
}
