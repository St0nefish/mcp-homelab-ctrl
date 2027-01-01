//! The privileged judgement (§10.6): whether a container, or a compose
//! service's container-to-be, is root-equivalent on the host. One predicate
//! ([`PrivilegeFacts::is_privileged`]) serves every caller: the helper's
//! `docker.container_inspect` (`privileged`, which an admin's `docker.exec`
//! approval reads), the helper's one-shot refusal for a tenant, and the
//! controller's one-shot approval, which feeds it a service's rendered items
//! ([`PrivilegeFacts::of_items`]). A pure module: no I/O, no feature gate.

use crate::baseline::item::Item;
use crate::policy::caps::is_privileged_cap;
use crate::proto::role::NamespaceKind;

/// The daemon sockets whose bind makes a container privileged (§10.6):
/// docker's, and containerd's, which starts containers as docker does (the
/// system's own, and the one k3s runs).
/// `DOCKER_HOST` is never set for the helper's children (§6.5), so the
/// daemon's socket is the default one.
pub const DOCKER_SOCKETS: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/containerd/containerd.sock",
    "/run/containerd/containerd.sock",
    "/var/run/k3s/containerd/containerd.sock",
    "/run/k3s/containerd/containerd.sock",
];

/// Host directories a writable bind at, beneath or above which makes a
/// container privileged (§10.6): the host's configuration and boot files
/// (`/etc`, `/boot`, `/usr`), root's home, the runtime sockets (`/var/run`,
/// `/run`), the kernel's interfaces (`/proc`, `/sys`, `/dev`) and the state
/// of what runs containers: the docker daemon's (`/var/lib/docker`), k3s's
/// with its cluster-admin credential (`/var/lib/rancher`) and the kubelet's
/// with every pod's Secrets (`/var/lib/kubelet`). A writable bind of a directory
/// above one (`/`, `/var`) reaches it too. [`covers_host_dir`] adds users'
/// `.ssh` directories.
pub const PRIVILEGED_HOST_DIRS: &[&str] = &[
    "/etc",
    "/root",
    "/var/run",
    "/run",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/usr",
    "/var/lib/docker",
    "/var/lib/rancher",
    "/var/lib/kubelet",
];

/// The directory whose children are users' home directories: a writable
/// bind of it, or of one home directory, reaches that user's `.ssh`.
const HOME_DIR: &str = "/home";

/// Whether a writable bind of `source`, as written, reaches a sensitive host
/// directory: `source` is one of [`PRIVILEGED_HOST_DIRS`], beneath one or
/// above one; or a path component of it is `.ssh`; or it is `/home` or one
/// home directory directly beneath it (each holds a `.ssh`), or above
/// `/home`. A source beneath a home directory that is not in a `.ssh`
/// (`/home/u/media`) does not count. An unparsable source counts.
pub fn covers_host_dir(source: &str) -> bool {
    use crate::path::NormPath;
    use crate::policy::is_at_or_beneath;
    let Ok(src) = NormPath::parse(source) else {
        return true;
    };
    let related = |d: &str| {
        NormPath::parse(d)
            .is_ok_and(|dir| is_at_or_beneath(&dir, &src) || is_at_or_beneath(&src, &dir))
    };
    if PRIVILEGED_HOST_DIRS.iter().any(|d| related(d)) {
        return true;
    }
    if src.components().iter().any(|c| c == ".ssh") {
        return true;
    }
    NormPath::parse(HOME_DIR).is_ok_and(|home| {
        is_at_or_beneath(&home, &src)
            || (is_at_or_beneath(&src, &home) && src.depth() <= home.depth() + 1)
    })
}

/// Whether a mount source reaches a daemon socket on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketReach {
    No,
    Yes,
    /// The host walk could not tell (an untrusted symlink, an I/O error).
    Unjudged,
}

/// Whether a bind source is a daemon socket or a directory holding one
/// (`/var/run`, `/run`, `/var`, `/`), as written. An unparsable source
/// counts.
pub fn covers_socket(source: &str) -> bool {
    let Ok(src) = crate::path::NormPath::parse(source) else {
        return true;
    };
    DOCKER_SOCKETS.iter().any(|s| {
        crate::path::NormPath::parse(s)
            .is_ok_and(|sock| crate::policy::is_at_or_beneath(&sock, &src))
    })
}

/// One mount, as the privileged judgement (§10.6) sees it: its host source,
/// and whether it is a writable bind (only those are judged by the
/// host-directory rule).
#[derive(Debug, Clone, Copy)]
pub struct MountFact<'a> {
    pub source: &'a str,
    pub writable_bind: bool,
}

/// What a container's mounts contribute to the privileged judgement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountJudgement {
    /// A mount is a daemon socket or a directory holding one.
    pub socket: bool,
    /// A writable bind reaches a privileged host directory.
    pub host_dir: bool,
    /// The sources whose reach to a daemon socket could not be judged.
    pub unjudged: Vec<String>,
}

/// Judge `mounts` as `docker::parse::container_inspect_with` does: a mount, writable or
/// not, that is a daemon socket or holds one ([`covers_socket`], or
/// `exposes` says [`SocketReach::Yes`]); a writable bind reaching a
/// privileged host directory ([`covers_host_dir`]); and the sources
/// `exposes` could not judge. A mount with an empty source is skipped.
pub fn judge_mounts<'a>(
    mounts: impl IntoIterator<Item = MountFact<'a>>,
    exposes: &dyn Fn(&str) -> SocketReach,
) -> MountJudgement {
    let mut j = MountJudgement::default();
    for m in mounts.into_iter().filter(|m| !m.source.is_empty()) {
        if m.writable_bind && covers_host_dir(m.source) {
            j.host_dir = true;
        }
        if covers_socket(m.source) {
            j.socket = true;
            continue;
        }
        match exposes(m.source) {
            SocketReach::Yes => j.socket = true,
            SocketReach::Unjudged => j.unjudged.push(m.source.to_string()),
            SocketReach::No => {}
        }
    }
    j
}

/// The non-mount facts of the privileged judgement (§10.6), however they
/// were learnt: from `docker inspect` of a container, or from a compose
/// service's rendered definition before its container exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrivilegeFacts {
    pub privileged: bool,
    pub host_pid: bool,
    pub host_network: bool,
    /// A capability added is one of [`PRIVILEGED_CAPS`].
    pub privileged_cap: bool,
    /// A host device is mapped into the container. A CDI device request is
    /// not a mapping. A compose service's facts also set this for a device
    /// cgroup rule; `docker inspect` of a container does not report one, so
    /// the one-shot judgement is the stricter of the two there.
    pub devices: bool,
}

impl PrivilegeFacts {
    /// Whether these facts and `mounts` make the container privileged.
    pub fn is_privileged(&self, mounts: &MountJudgement) -> bool {
        self.privileged
            || self.host_pid
            || self.host_network
            || self.privileged_cap
            || self.devices
            || mounts.socket
            || mounts.host_dir
    }
}

impl PrivilegeFacts {
    /// The facts, and the mount judgement, of a service whose rendered
    /// items are `items` (one service's, from a compose content check): the
    /// controller's view of a container that does not yet exist, judged by
    /// the same [`is_privileged`](Self::is_privileged) as an inspected one.
    ///
    /// `privileged` (on the service or a hook), a `pid` namespace or
    /// network mode shared with the host, a privileged capability, a host
    /// device node or a device cgroup rule, a socket proxy (it mounts the
    /// daemon socket) and every bind are read; a bind is judged as written
    /// (no host walk: [`SocketReach::No`]), which the helper's own one-shot
    /// check refines.
    pub fn of_items<'a>(items: impl IntoIterator<Item = &'a Item>) -> (Self, MountJudgement) {
        let mut facts = Self::default();
        let mut binds: Vec<(&str, bool)> = Vec::new();
        let mut proxy = false;
        for item in items {
            match item {
                Item::Privileged => facts.privileged = true,
                Item::Namespace { namespace, target } => {
                    if *namespace == NamespaceKind::Pid && target == "host" {
                        facts.host_pid = true;
                    }
                }
                Item::HostNetwork { mode } => facts.host_network |= mode == "host",
                Item::Cap { name } => facts.privileged_cap |= is_privileged_cap(name),
                Item::Device { name } => facts.devices |= name.starts_with('/'),
                Item::DeviceCgroupRule { .. } => facts.devices = true,
                Item::SocketProxy { .. } => proxy = true,
                Item::Bind { source, rw } => binds.push((source, *rw)),
                Item::ContainerRef { .. }
                | Item::BuildContext { .. }
                | Item::ForeignSecret { .. }
                | Item::Volume { .. }
                | Item::Network { .. }
                | Item::GroupAdd { .. }
                | Item::SecurityOpt { .. }
                | Item::Gpu { .. }
                | Item::Annotation { .. }
                | Item::LogDriver { .. }
                | Item::Oom { .. }
                | Item::UnknownKey { .. }
                | Item::Include { .. }
                | Item::NetworkDef { .. }
                | Item::VolumeDef { .. }
                | Item::TopLevel { .. } => {}
            }
        }
        let mut mounts = judge_mounts(
            binds.into_iter().map(|(source, rw)| MountFact {
                source,
                writable_bind: rw,
            }),
            &|_| SocketReach::No,
        );
        mounts.socket |= proxy;
        (facts, mounts)
    }
}

/// Whether a service whose rendered items are `items` is privileged
/// ([`PrivilegeFacts::of_items`], then [`PrivilegeFacts::is_privileged`]).
pub fn items_privileged<'a>(items: impl IntoIterator<Item = &'a Item>) -> bool {
    let (facts, mounts) = PrivilegeFacts::of_items(items);
    facts.is_privileged(&mounts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bind(source: &str, rw: bool) -> Item {
        Item::Bind {
            source: source.into(),
            rw,
        }
    }

    /// Every root-equivalent item makes a service privileged, as the
    /// inspect judgement would make its container.
    #[test]
    fn root_equivalent_items_are_privileged() {
        for item in [
            Item::Privileged,
            Item::Namespace {
                namespace: NamespaceKind::Pid,
                target: "host".into(),
            },
            Item::HostNetwork {
                mode: "host".into(),
            },
            Item::Cap {
                name: "SYS_ADMIN".into(),
            },
            Item::Cap {
                name: "cap_sys_module".into(),
            },
            Item::Device {
                name: "/dev/sda".into(),
            },
            Item::DeviceCgroupRule {
                rule: "a *:* rwm".into(),
            },
            bind("/var/run/docker.sock", false),
            bind("/run", false),
            bind("/etc", true),
            bind("/home/u/.ssh", true),
        ] {
            assert!(items_privileged([&item]), "{item:?}");
        }
    }

    #[test]
    fn ordinary_items_are_not_privileged() {
        for item in [
            Item::Cap {
                name: "NET_ADMIN".into(),
            },
            Item::Device {
                name: "nvidia.com/gpu=all".into(),
            },
            Item::Namespace {
                namespace: NamespaceKind::Pid,
                target: "container:x".into(),
            },
            Item::HostNetwork {
                mode: "container:x".into(),
            },
            bind("/etc", false),
            bind("/srv/media", true),
            Item::Network { name: "web".into() },
        ] {
            assert!(!items_privileged([&item]), "{item:?}");
        }
        assert!(!items_privileged(std::iter::empty()));
    }
}
