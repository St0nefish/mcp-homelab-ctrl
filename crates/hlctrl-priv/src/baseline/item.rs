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

use std::collections::{BTreeMap, BTreeSet};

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

impl Item {
    /// Call `f` on every text value the item carries (paths, names, values
    /// as rendered), never on its tag or a closed enum: what a report's
    /// secret scrub rewrites. Exhaustive, so a new variant decides.
    pub fn for_each_text(&mut self, mut f: impl FnMut(&mut String)) {
        let opt = |o: &mut Option<String>, f: &mut dyn FnMut(&mut String)| {
            if let Some(s) = o {
                f(s);
            }
        };
        match self {
            Item::Bind { source, .. } => f(source),
            Item::ContainerRef { name }
            | Item::Volume { name, .. }
            | Item::Network { name }
            | Item::Cap { name }
            | Item::Device { name } => f(name),
            Item::BuildContext { path } | Item::ForeignSecret { path } | Item::Include { path } => {
                f(path)
            }
            Item::GroupAdd { group } => f(group),
            Item::HostNetwork { mode } => f(mode),
            Item::Namespace { target, .. } => f(target),
            Item::SecurityOpt { opt: o } => f(o),
            Item::DeviceCgroupRule { rule } => f(rule),
            Item::Gpu { runtime } => opt(runtime, &mut f),
            Item::Annotation { key } => f(key),
            Item::LogDriver { driver, options } => {
                opt(driver, &mut f);
                options.iter_mut().for_each(&mut f);
            }
            Item::Oom { key, value } => {
                f(key);
                opt(value, &mut f);
            }
            Item::SocketProxy { repo, .. } => f(repo),
            Item::UnknownKey { path, value } | Item::TopLevel { path, value } => {
                f(path);
                f(value);
            }
            Item::NetworkDef { name, driver, opts } => {
                f(name);
                opt(driver, &mut f);
                opts.values_mut().for_each(&mut f);
            }
            Item::VolumeDef {
                name,
                driver,
                fs_type,
            } => {
                f(name);
                opt(driver, &mut f);
                opt(fs_type, &mut f);
            }
            Item::Privileged => {}
        }
    }
}

/// The docker socket, by the paths it is reached at.
const DOCKER_SOCKETS: &[&str] = &["/var/run/docker.sock", "/run/docker.sock"];

/// The added capabilities that are root equivalent or reach the host
/// wherever the container's network lies, bare ([`caps::bare`]). Each is a
/// known way out of the container or past the host's own protections:
///
/// - `ALL`: every one below;
/// - `SYS_ADMIN`: mounts, namespaces and most of the kernel's admin
///   interfaces, the classic escape;
/// - `SYS_MODULE`: loads kernel code;
/// - `SYS_RAWIO`: raw I/O ports and device memory;
/// - `SYS_PTRACE`: traces and injects into processes it can see;
/// - `SYS_BOOT`: reboots the host or loads a new kernel;
/// - `SYS_TIME`: sets the host's clock, which is not namespaced;
/// - `DAC_READ_SEARCH`: opens any host file by handle
///   (`open_by_handle_at`, the "shocker" escape);
/// - `DAC_OVERRIDE`: ignores file permissions on everything mounted;
/// - `BPF`, `PERFMON`: kernel BPF programs and performance monitoring,
///   which read kernel memory and other processes;
/// - `MAC_ADMIN`, `MAC_OVERRIDE`: reconfigure or bypass AppArmor and
///   SELinux, the confinement around the container;
/// - `SYSLOG`: the kernel log and its addresses;
/// - `MKNOD`: device nodes, a way to a host disk past the device cgroup's
///   intent;
/// - `LINUX_IMMUTABLE`: clears immutable and append-only flags on mounted
///   files (logs, audit trails);
/// - `SYS_RESOURCE`: overrides the host's resource limits and quotas.
///
/// `DAC_OVERRIDE` and `MKNOD` are in docker's default set, so their
/// `cap_add` usually adds nothing; it still says the definition depends on
/// them (after a `cap_drop: ALL` it restores them), and a tenant changing
/// what runs with them changes what reaches the mounts.
const ELEVATED_CAPS: &[&str] = &[
    "ALL",
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_PTRACE",
    "SYS_BOOT",
    "SYS_TIME",
    "DAC_READ_SEARCH",
    "DAC_OVERRIDE",
    "BPF",
    "PERFMON",
    "MAC_ADMIN",
    "MAC_OVERRIDE",
    "SYSLOG",
    "MKNOD",
    "LINUX_IMMUTABLE",
    "SYS_RESOURCE",
];

/// The capabilities that reconfigure the network namespace the container
/// runs in, bare: elevated only when that namespace may be the host's
/// ([`shares_network`]). In the container's own namespace they are
/// contained: a WireGuard, Tailscale or VPN client sets up its own
/// interfaces, routes and firewall, and the host's are untouched. In the
/// host's they rewrite the host's firewall and routing, and sniff its
/// traffic.
const NETWORK_CAPS: &[&str] = &["NET_ADMIN", "NET_RAW"];

/// Host paths whose read-only bind (the path or anything beneath it) is no
/// reach into the host, though they lie outside the policy roots. Each holds
/// public, non-secret data a container reads to agree with its host, and
/// read-only it can change nothing there. A writable bind of any of them is
/// elevated like any other host path.
///
/// - `/etc/localtime`, `/etc/timezone`, `/usr/share/zoneinfo`: the host's
///   time zone and the public tz database, so timestamps match. The judge
///   names a bind by its real path, and `/etc/localtime` is usually a
///   symlink into `/usr/share/zoneinfo`, which is why both are here.
/// - `/etc/ssl/certs`, `/etc/ca-certificates`, `/etc/pki/ca-trust`: the
///   host's CA trust store, so TLS verifies against the same roots. Public
///   certificates only (private keys live elsewhere, `/etc/ssl/private`),
///   and read-only the container cannot add a root the host trusts.
/// - `/etc/hostname`, `/etc/machine-id`: the names a metrics or log agent
///   labels its output with; neither is a credential.
const BENIGN_READ_ONLY: &[&str] = &[
    "/etc/localtime",
    "/etc/timezone",
    "/usr/share/zoneinfo",
    "/etc/ssl/certs",
    "/etc/ca-certificates",
    "/etc/pki/ca-trust",
    "/etc/hostname",
    "/etc/machine-id",
];

/// Host directories a bind of which, in any mode, reaches the host itself:
/// its root, configuration, boot files and binaries, root's home, docker's
/// state, the runtime sockets and the kernel's interfaces. A bind source
/// equal to one is elevated wherever the policy roots lie.
const HOST_DIRS: &[&str] = &[
    "/",
    "/etc",
    "/root",
    "/boot",
    "/usr",
    "/var/lib/docker",
    "/run",
    "/proc",
    "/sys",
    "/dev",
];

/// `driver_opts.type` values of the `local` driver that mount no block
/// device and no overlay: a bind, a `tmpfs`, or a network filesystem.
const PLAIN_VOLUME_TYPES: &[&str] = &["none", "bind", "tmpfs", "nfs", "nfs4", "cifs", "smb3"];

/// The node's policy roots (the data roots of its policy), as [`elevated`]
/// reads them: a bind outside every one of them reaches the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostRoots(Vec<NormPath>);

impl HostRoots {
    /// The roots at these paths.
    pub fn new(paths: impl IntoIterator<Item = NormPath>) -> Self {
        Self(paths.into_iter().collect())
    }

    /// Roots that hold every path: a bind is then judged only by what is
    /// elevated wherever the policy roots lie (the docker socket, the host
    /// directories, docker's state, the benign read-only paths). For a judge
    /// that does not know the node's roots ([`elevated_allowance`]).
    pub fn anywhere() -> Self {
        Self(vec![NormPath::parse("/").expect("/ is a path")])
    }

    /// Whether `path` lies at or beneath one of the roots.
    pub fn contain(&self, path: &NormPath) -> bool {
        self.0
            .iter()
            .any(|r| path.components().starts_with(r.components()))
    }
}

/// Whether a service's items (`service`) put it in a network namespace that
/// may be the host's: a `network_mode` of `host`, of another container, or
/// of a project service whose chain ends at one of those (the judge names
/// all three [`Item::HostNetwork`]; a share of a sibling with a network of
/// its own is no item). A container's namespace is not judged here, so it
/// counts as possibly the host's.
pub fn shares_network(service: &BTreeSet<Item>) -> bool {
    service
        .iter()
        .any(|i| matches!(i, Item::HostNetwork { .. }))
}

/// Whether an item is root equivalent on the host, or reaches the host
/// outside the node's policy roots (`roots`): the one definition. `service`
/// is every out-of-scope item of the item's service (empty for a project
/// item), which decides the network capabilities ([`shares_network`]).
///
/// Elevated is what makes an admin's approval ask when the item is new and
/// what a tenant loses when the service's definition changes (R2), so it
/// covers exactly what is root equivalent or reaches the host, and no more:
///
/// - `privileged` (on the service or a hook);
/// - a `cap_add` of [`ELEVATED_CAPS`], and of `NET_ADMIN` or `NET_RAW` in a
///   network namespace that may be the host's. Any other capability is
///   not elevated, though it is still an out-of-scope item a tenant needs
///   an allowance or a baseline for, and an admin's approval asks for it
///   through `triggers.other`;
/// - every namespace that may be the host's: `pid`, `ipc`, `uts`, `userns`
///   or `cgroup` of `host` or of another container (`container:<x>`, not
///   judged), a `service:` chain the content check followed to one of
///   those included (its item names the chain's end); and a network namespace that may be the host's, as
///   [`shares_network`] reads it: `network_mode: host`, another
///   container's (`container:<x>`, not judged, so possibly the host's), or a
///   `service:` chain the content check followed to one of those (it names
///   no item for a chain ending at a service with a network of its own);
/// - an unconfining `security_opt`;
/// - a host device (`devices`, a host path or a CDI name) and a
///   `device_cgroup_rules` entry;
/// - a bind, in any mode, of the docker socket, of one of `/`, `/etc`,
///   `/root`, `/boot`, `/usr`, `/var/lib/docker`, `/run`, `/proc`, `/sys`
///   or `/dev`, or of any source outside the policy roots but a read-only
///   one of [`BENIGN_READ_ONLY`] (a writable one is elevated wherever the
///   roots lie); and a writable bind of anything under
///   `docker/system`. The roots are every root of the node's policy, so a
///   bind inside `fs.allow_paths` (whose entries all lie beneath a root) is
///   inside them;
/// - a volume that mounts a block device or an overlay (a `driver_opts.type`
///   other than a bind, `tmpfs` or a network filesystem);
/// - the docker socket mounted by a socket proxy that forwards writes (tier
///   `write`): writes to the docker API are root on the host;
/// - the unknown keys `use_api_socket` and `build.privileged`, bind
///   propagation `shared`/`rshared`, and bind `recursive: writable`.
pub fn elevated(item: &Item, service: &BTreeSet<Item>, roots: &HostRoots) -> bool {
    match item {
        Item::Privileged
        | Item::SecurityOpt { .. }
        | Item::Device { .. }
        | Item::DeviceCgroupRule { .. } => true,
        Item::Cap { name } => {
            let bare = caps::bare(name);
            ELEVATED_CAPS.contains(&bare.as_str())
                || (NETWORK_CAPS.contains(&bare.as_str()) && shares_network(service))
        }
        // A `service:` chain to the host's or a container's namespace
        // carries that end's value (the content check resolves it).
        Item::Namespace { target, .. } => target == "host" || target.starts_with("container:"),
        // The content check names this item only for a namespace that may
        // be the host's, a `service:` chain resolved to its end included.
        Item::HostNetwork { .. } => true,
        Item::Bind { source, rw } => {
            let Ok(p) = NormPath::parse(source) else {
                // A source the judge did not spell as a path: nothing
                // vouches for where it reaches.
                return true;
            };
            if DOCKER_SOCKETS.contains(&source.as_str()) || HOST_DIRS.contains(&source.as_str()) {
                return true;
            }
            // A benign path is judged by its mode alone, wherever the roots
            // lie: read-only it reaches nothing, writable it is the host's.
            if benign_read_only(&p) {
                return *rw;
            }
            !roots.contain(&p)
                || (*rw && crate::floor::refusing_rules(&p).contains(&FloorRule::DockerSystem))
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
        | Item::Gpu { .. }
        | Item::Annotation { .. }
        | Item::LogDriver { .. }
        | Item::Oom { .. }
        | Item::Include { .. }
        | Item::NetworkDef { .. }
        | Item::TopLevel { .. } => false,
    }
}

/// Whether `path` is at or beneath one of [`BENIGN_READ_ONLY`].
fn benign_read_only(path: &NormPath) -> bool {
    BENIGN_READ_ONLY.iter().any(|b| {
        let b = NormPath::parse(b).expect("BENIGN_READ_ONLY are paths");
        path.components().starts_with(b.components())
    })
}

/// The first elevated key of an allowance (as `<key>` or `<key> <value>`),
/// judged by [`elevated`] on the items each key admits: what the server's
/// `shared` section, which widens every tenant at once, refuses. The server
/// does not know a node's roots, so a bind grant is judged with
/// [`HostRoots::anywhere`]; the network capabilities with the allowance's
/// own `host_network`. Two keys are refused though they admit no item of
/// their own: `secret_mounts`, which lifts the secret checks off the binds
/// it is granted with, and `image`, which pins one image for every service
/// it applies to. `None`: none.
pub fn elevated_allowance(f: &crate::proto::role::AllowanceFields) -> Option<String> {
    use crate::policy::classes::BindClass;
    use crate::proto::role::BindClassName;
    if f.secret_mounts {
        return Some("secret_mounts".into());
    }
    if f.image.is_some() {
        return Some("image".into());
    }
    let mut items: Vec<(String, Item)> = Vec::new();
    if f.privileged {
        items.push(("privileged".into(), Item::Privileged));
    }
    if f.host_network {
        items.push((
            "host_network".into(),
            Item::HostNetwork {
                mode: "host".into(),
            },
        ));
    }
    for n in &f.host_namespaces {
        items.push((
            "host_namespaces".into(),
            Item::Namespace {
                namespace: *n,
                target: "host".into(),
            },
        ));
    }
    for o in &f.security_opt {
        items.push((
            "security_opt".into(),
            Item::SecurityOpt {
                opt: o.as_str().into(),
            },
        ));
    }
    for r in &f.device_cgroup_rules {
        items.push((
            "device_cgroup_rules".into(),
            Item::DeviceCgroupRule {
                rule: r.as_str().into(),
            },
        ));
    }
    for d in &f.devices {
        items.push((
            format!("devices {}", d.as_str()),
            Item::Device {
                name: d.as_str().into(),
            },
        ));
    }
    for c in &f.cap_add {
        items.push((
            format!("cap_add {}", c.as_str()),
            Item::Cap {
                name: c.as_str().into(),
            },
        ));
    }
    if f.socket_proxy != ProxyTier::None {
        items.push((
            format!(
                "socket_proxy: {}",
                if f.socket_proxy == ProxyTier::Write {
                    "write"
                } else {
                    "read"
                }
            ),
            Item::SocketProxy {
                repo: String::new(),
                tier: f.socket_proxy,
            },
        ));
    }
    for b in &f.binds {
        items.push((
            format!("binds {}", b.source.as_str()),
            Item::Bind {
                source: b.source.as_str().into(),
                rw: b.mode == crate::proto::role::Mode::Rw,
            },
        ));
    }
    for c in &f.bind_classes {
        let class = match c {
            BindClassName::Gpu => BindClass::Gpu,
            BindClassName::HostMetrics => BindClass::HostMetrics,
            BindClassName::HostLogs => BindClass::HostLogs,
            BindClassName::DockerState => BindClass::DockerState,
        };
        let at = format!("bind_classes {class}");
        if class.is_device() {
            for (p, _) in class.fixed_paths() {
                items.push((at.clone(), Item::Device { name: p.into() }));
            }
        } else if class == BindClass::DockerState {
            items.push((
                at,
                Item::Bind {
                    source: "/var/lib/docker".into(),
                    rw: false,
                },
            ));
        } else {
            for (p, _) in class.fixed_paths() {
                items.push((
                    at.clone(),
                    Item::Bind {
                        source: p.into(),
                        rw: false,
                    },
                ));
            }
        }
    }
    let service: BTreeSet<Item> = items.iter().map(|(_, i)| i.clone()).collect();
    let roots = HostRoots::anywhere();
    items
        .into_iter()
        .find(|(_, i)| elevated(i, &service, &roots))
        .map(|(k, _)| k)
}

/// The longest string an item may hold.
pub const ITEM_STRING_MAX: usize = 4096;

/// The most entries an item's list or map may hold.
pub const ITEM_LIST_MAX: usize = 256;

/// Whether an item belongs to the project rather than to one service.
pub fn is_project_item(item: &Item) -> bool {
    matches!(
        item,
        Item::Include { .. }
            | Item::NetworkDef { .. }
            | Item::VolumeDef { .. }
            | Item::TopLevel { .. }
    )
}

/// Check an item a caller supplies (`compose.baseline_add`) before it is
/// recorded: a project item has no service and a service item has one;
/// every string is 1 to [`ITEM_STRING_MAX`] bytes without a control
/// character; a path is absolute and normal, spelled as the judge spells a
/// real path ([`NormPath`]); a device is a normal `/dev` path or a name
/// without `/` at its start; an unknown or top-level key's value is
/// canonical JSON ([`crate::proto::digest::canonical_json`]); a list or map
/// holds at most [`ITEM_LIST_MAX`] entries. Fails closed with the reason;
/// nothing is rewritten.
///
/// # Errors
///
/// Why the item is refused.
pub fn validate(service: Option<&str>, item: &Item) -> Result<(), String> {
    match (service.is_some(), is_project_item(item)) {
        (true, true) => return Err("a project item takes no service".into()),
        (false, false) => return Err("a service item needs its service".into()),
        _ => {}
    }
    let text = |what: &str, v: &str| -> Result<(), String> {
        if v.is_empty() || v.len() > ITEM_STRING_MAX {
            return Err(format!("{what} must be 1 to {ITEM_STRING_MAX} bytes"));
        }
        if v.chars().any(char::is_control) {
            return Err(format!("{what} holds a control character"));
        }
        Ok(())
    };
    let path = |what: &str, v: &str| -> Result<(), String> {
        text(what, v)?;
        match NormPath::parse(v) {
            Ok(p) if p.to_string() == v => Ok(()),
            Ok(_) => Err(format!("{what} {v:?} is not in normal form")),
            Err(e) => Err(format!("{what} {v:?}: {e}")),
        }
    };
    let json = |what: &str, v: &str| -> Result<(), String> {
        let parsed: serde_json::Value =
            serde_json::from_str(v).map_err(|e| format!("{what} is not JSON: {e}"))?;
        if crate::proto::digest::canonical_json(&parsed) == v {
            Ok(())
        } else {
            Err(format!("{what} is not canonical JSON"))
        }
    };
    let opt = |what: &str, v: &Option<String>| v.as_deref().map_or(Ok(()), |v| text(what, v));
    match item {
        Item::Privileged => Ok(()),
        Item::Bind { source, .. } => path("source", source),
        Item::BuildContext { path: p }
        | Item::ForeignSecret { path: p }
        | Item::Include { path: p } => path("path", p),
        Item::Device { name } if name.starts_with('/') => path("name", name),
        Item::ContainerRef { name }
        | Item::Volume { name, .. }
        | Item::Network { name }
        | Item::Cap { name }
        | Item::Device { name } => text("name", name),
        Item::GroupAdd { group } => text("group", group),
        Item::HostNetwork { mode } => text("mode", mode),
        Item::Namespace { target, .. } => text("target", target),
        Item::SecurityOpt { opt: o } => text("opt", o),
        Item::DeviceCgroupRule { rule } => text("rule", rule),
        Item::Gpu { runtime } => opt("runtime", runtime),
        Item::Annotation { key } => text("key", key),
        Item::LogDriver { driver, options } => {
            opt("driver", driver)?;
            if options.len() > ITEM_LIST_MAX {
                return Err(format!("options: at most {ITEM_LIST_MAX} entries"));
            }
            options.iter().try_for_each(|o| text("option", o))
        }
        Item::Oom { key, value } => {
            text("key", key)?;
            opt("value", value)
        }
        Item::SocketProxy { repo, .. } => text("repo", repo),
        Item::UnknownKey { path: p, value } | Item::TopLevel { path: p, value } => {
            text("path", p)?;
            text("value", value)?;
            json("value", value)
        }
        Item::NetworkDef { name, driver, opts } => {
            text("name", name)?;
            opt("driver", driver)?;
            if opts.len() > ITEM_LIST_MAX {
                return Err(format!("opts: at most {ITEM_LIST_MAX} entries"));
            }
            opts.iter().try_for_each(|(k, v)| {
                text("opt key", k)?;
                // An option may be set to the empty string.
                if v.is_empty() {
                    Ok(())
                } else {
                    text("opt value", v)
                }
            })
        }
        Item::VolumeDef {
            name,
            driver,
            fs_type,
        } => {
            text("name", name)?;
            opt("driver", driver)?;
            opt("type", fs_type)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> String {
        v.to_string()
    }

    /// `elevated`, per item: every variant, both sides where it has two;
    /// the policy root is `/srv`.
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
            (
                Item::Cap {
                    name: s("DAC_READ_SEARCH"),
                },
                true,
            ),
            (Item::Cap { name: s("mknod") }, true),
            (
                Item::Cap {
                    name: s("SYS_NICE"),
                },
                false,
            ),
            (
                Item::Cap {
                    name: s("IPC_LOCK"),
                },
                false,
            ),
            (Item::Cap { name: s("chown") }, false),
            (
                Item::Cap {
                    name: s("CAP_NET_BIND_SERVICE"),
                },
                false,
            ),
            (ns(NamespaceKind::Pid, "host"), true),
            (ns(NamespaceKind::Ipc, "host"), true),
            (ns(NamespaceKind::Uts, "host"), true),
            (ns(NamespaceKind::Userns, "host"), true),
            (ns(NamespaceKind::Cgroup, "host"), true),
            // A `service:` chain the content check did not resolve to the
            // host's or a container's namespace keeps its value.
            (ns(NamespaceKind::Pid, "service:db"), false),
            (ns(NamespaceKind::Ipc, "container:x"), true),
            (ns(NamespaceKind::Pid, "container:x"), true),
            (Item::HostNetwork { mode: s("host") }, true),
            // Another container's network, or a `service:` chain the content
            // check resolved to the host's or a container's: possibly the
            // host's, as `network_mode: host` is (MED-2).
            (
                Item::HostNetwork {
                    mode: s("container:vpn"),
                },
                true,
            ),
            (
                Item::HostNetwork {
                    mode: s("service:vpn"),
                },
                true,
            ),
            (bind("/run/docker.sock", true), true),
            (bind("/var/run/docker.sock", true), true),
            (bind("/run/docker.sock", false), true),
            (bind("/var/lib/docker/system/image", true), true),
            (bind("/srv/data", true), false),
            (bind("/srv/data", false), false),
            (bind("/srv", false), false),
            (bind("/mnt/media", false), true),
            (bind("/etc/localtime", false), false),
            (bind("/etc/localtime", true), true),
            (bind("/usr/share/zoneinfo/Etc/UTC", false), false),
            (bind("/etc/ssl/certs", false), false),
            (bind("/etc/ssl/certs", true), true),
            (bind("/etc/machine-id", false), false),
            (bind("/etc/ssl/private", false), true),
            (bind("/etc/shadow", false), true),
            (bind("/", false), true),
            (bind("/etc", false), true),
            (bind("/root", false), true),
            (bind("/boot", false), true),
            (bind("/usr", false), true),
            (bind("/var/lib/docker", false), true),
            (bind("/run", false), true),
            (bind("/proc", false), true),
            (bind("/sys", false), true),
            (bind("/dev", false), true),
            (
                Item::DeviceCgroupRule {
                    rule: s("a *:* rwm"),
                },
                true,
            ),
            (
                Item::Device {
                    name: s("/dev/sda"),
                },
                true,
            ),
            (
                Item::Device {
                    name: s("nvidia.com/gpu=0"),
                },
                true,
            ),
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
            (Item::Gpu { runtime: None }, false),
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
        let roots = HostRoots::new([NormPath::parse("/srv").unwrap()]);
        for (item, want) in table {
            let service = BTreeSet::from([item.clone()]);
            assert_eq!(elevated(&item, &service, &roots), want, "{item:?}");
        }
    }

    /// The network capabilities are elevated only in a network namespace
    /// that may be the host's: `host`, another container's, or a chain to
    /// one; in the container's own (a VPN client) they are not.
    #[test]
    fn network_caps_are_elevated_with_host_network_only() {
        let roots = HostRoots::new([NormPath::parse("/srv").unwrap()]);
        for cap in ["NET_ADMIN", "cap_net_raw"] {
            let item = Item::Cap { name: s(cap) };
            let own = BTreeSet::from([item.clone(), Item::Network { name: s("vpn") }]);
            assert!(!elevated(&item, &own, &roots), "{cap}");
            for mode in ["host", "container:gw", "service:gw"] {
                let shared = BTreeSet::from([item.clone(), Item::HostNetwork { mode: s(mode) }]);
                assert!(elevated(&item, &shared, &roots), "{cap} {mode}");
            }
        }
        // Another capability does not care where the network is.
        let nice = Item::Cap {
            name: s("SYS_NICE"),
        };
        let host = BTreeSet::from([Item::HostNetwork { mode: s("host") }]);
        assert!(!elevated(&nice, &host, &roots));
    }

    /// The benign read-only binds are exempt only read-only; a bind inside
    /// a data root (where `fs.allow_paths` lies) is not elevated, and one
    /// outside every root is.
    #[test]
    fn benign_binds_and_data_roots() {
        let roots = HostRoots::new([
            NormPath::parse("/srv/apps").unwrap(),
            NormPath::parse("/mnt/data").unwrap(),
        ]);
        let none = BTreeSet::new();
        let bind = |source: &str, rw| Item::Bind {
            source: s(source),
            rw,
        };
        for b in BENIGN_READ_ONLY {
            assert!(!elevated(&bind(b, false), &none, &roots), "{b} ro");
            assert!(elevated(&bind(b, true), &none, &roots), "{b} rw");
        }
        assert!(!elevated(&bind("/mnt/data/media", true), &none, &roots));
        assert!(!elevated(&bind("/mnt/data/media", false), &none, &roots));
        assert!(elevated(&bind("/mnt/other", false), &none, &roots));
        // The exemption never covers the socket or a host directory.
        assert!(elevated(&bind("/run/docker.sock", false), &none, &roots));
        assert!(elevated(&bind("/etc", false), &none, &roots));
    }

    /// `elevated_allowance` judges each key by the items it admits.
    #[test]
    fn elevated_allowance_reads_the_one_definition() {
        let f = |v: serde_json::Value| -> crate::proto::role::AllowanceFields {
            serde_json::from_value(v).unwrap()
        };
        for (v, want) in [
            (serde_json::json!({"networks": ["a"]}), None),
            (
                serde_json::json!({"cap_add": ["NET_ADMIN", "SYS_NICE"]}),
                None,
            ),
            (
                serde_json::json!({"binds": [{"source": "/etc/localtime", "mode": "ro"}]}),
                None,
            ),
            (serde_json::json!({"socket_proxy": "read"}), None),
            (serde_json::json!({"bind_classes": ["host_logs"]}), None),
            (
                serde_json::json!({"cap_add": ["MKNOD"]}),
                Some("cap_add MKNOD"),
            ),
            (
                serde_json::json!({"cap_add": ["NET_ADMIN"], "host_network": true}),
                Some("host_network"),
            ),
            (
                serde_json::json!({"binds": [{"source": "/etc/localtime", "mode": "rw"}]}),
                Some("binds /etc/localtime"),
            ),
            (
                serde_json::json!({"devices": ["/dev/dri/renderD128"]}),
                Some("devices /dev/dri/renderD128"),
            ),
            (
                serde_json::json!({"bind_classes": ["host_metrics"]}),
                Some("bind_classes host-metrics"),
            ),
            (
                serde_json::json!({"socket_proxy": "write"}),
                Some("socket_proxy: write"),
            ),
            (
                serde_json::json!({"secret_mounts": true}),
                Some("secret_mounts"),
            ),
        ] {
            assert_eq!(elevated_allowance(&f(v.clone())).as_deref(), want, "{v}");
        }
    }

    /// `validate` fails closed on what a caller could smuggle into a record,
    /// and passes what the judge itself names.
    #[test]
    fn validate_refuses_malformed_items() {
        let ok: &[(Option<&str>, Item)] = &[
            (Some("web"), Item::Privileged),
            (
                Some("web"),
                Item::Bind {
                    source: s("/etc"),
                    rw: true,
                },
            ),
            (
                Some("web"),
                Item::Device {
                    name: s("nvidia.com/gpu=0"),
                },
            ),
            (
                None,
                Item::TopLevel {
                    path: s("x-y"),
                    value: crate::proto::digest::canonical_json(
                        &serde_json::json!({"b": 1, "a": [2]}),
                    ),
                },
            ),
        ];
        for (svc, item) in ok {
            assert_eq!(validate(*svc, item), Ok(()), "{item:?}");
        }
        let bad: &[(Option<&str>, Item)] = &[
            (None, Item::Privileged),
            (
                Some("web"),
                Item::Include {
                    path: s("/srv/x.yml"),
                },
            ),
            (
                Some("web"),
                Item::Bind {
                    source: s("relative"),
                    rw: false,
                },
            ),
            (
                Some("web"),
                Item::Bind {
                    source: s("/etc/../root"),
                    rw: false,
                },
            ),
            (
                Some("web"),
                Item::Device {
                    name: s("/dev//sda"),
                },
            ),
            (Some("web"), Item::Cap { name: s("") }),
            (Some("web"), Item::Cap { name: s("A\nB") }),
            (
                Some("web"),
                Item::Cap {
                    name: "x".repeat(ITEM_STRING_MAX + 1),
                },
            ),
            (
                Some("web"),
                Item::UnknownKey {
                    path: s("k"),
                    value: s("{ \"a\": 1 }"),
                },
            ),
            (
                Some("web"),
                Item::LogDriver {
                    driver: None,
                    options: vec![s("o"); ITEM_LIST_MAX + 1],
                },
            ),
        ];
        for (svc, item) in bad {
            assert!(validate(*svc, item).is_err(), "{svc:?} {item:?}");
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
