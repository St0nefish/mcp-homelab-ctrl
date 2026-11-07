//! Bind classes (§10.3): compiled-in sets of host paths a tenant's grant
//! allowance names (`bind_classes`), so a grant can admit "the GPU devices"
//! or "the host metrics paths" without listing each one. An admin needs no
//! class: the admin's binds are admitted anyway. Node policy names none.
//!
//! A class is a closed list of host paths, matched component by component in
//! code. There is no wildcard grammar here: the one pattern beyond an exact
//! path or a `/**` subtree, `/dev/nvidia<digits>`, is a match arm. No class
//! names a raw block device (`/dev/sd*`, `/dev/nvme*`, `/dev/disk/**`, ...),
//! and none names the docker socket.
//!
//! | Class | Kind | Paths | Mount |
//! |---|---|---|---|
//! | `gpu` | `device` | `/dev/dri/**`, `/dev/kfd`, `/dev/nvidiactl`, `/dev/nvidia-uvm`, `/dev/nvidia-uvm-tools`, `/dev/nvidia-modeset`, `/dev/nvidia<digits>`, `/dev/nvidia-caps/**` | read-write |
//! | `host-metrics` | non-device mounts | `/proc`, `/sys`, `/sys/fs/cgroup`, `/run/udev`, `/etc/os-release`, `/etc/machine-id`, `/var/lib/node_exporter/textfile` (exact) | read-only |
//! | `host-logs` | non-device mounts | `/var/log/journal` (exact) | read-only |
//! | `docker-state` | non-device mounts | docker's image and container state ([`super::is_docker_state_path`]) | read-only |
//!
//! `docker-state` is the one way a tenant mounts anything under
//! `docker/system` (a log shipper reading container logs): its paths match
//! only when both the lexical and the real path are docker state.

use std::fmt;

use crate::path::NormPath;

/// A compiled-in bind class. Ordered by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindClass {
    DockerState,
    Gpu,
    HostLogs,
    HostMetrics,
}

/// The exact paths `host-metrics` admits.
const HOST_METRICS: &[&str] = &[
    "/proc",
    "/sys",
    "/sys/fs/cgroup",
    "/run/udev",
    "/etc/os-release",
    "/etc/machine-id",
    "/var/lib/node_exporter/textfile",
];

/// The exact paths `host-logs` admits.
const HOST_LOGS: &[&str] = &["/var/log/journal"];

/// The exact nvidia device nodes `gpu` admits (besides `nvidia<digits>`).
const NVIDIA_EXACT: &[&str] = &[
    "nvidiactl",
    "nvidia-uvm",
    "nvidia-uvm-tools",
    "nvidia-modeset",
];

impl BindClass {
    /// Every class, in name order.
    pub const ALL: [BindClass; 4] = [
        BindClass::DockerState,
        BindClass::Gpu,
        BindClass::HostLogs,
        BindClass::HostMetrics,
    ];

    /// The class's name.
    pub const fn name(self) -> &'static str {
        match self {
            BindClass::DockerState => "docker-state",
            BindClass::Gpu => "gpu",
            BindClass::HostMetrics => "host-metrics",
            BindClass::HostLogs => "host-logs",
        }
    }

    /// The class named `s`, if any. Exact, case-sensitive.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == s)
    }

    /// Whether the class admits device nodes (`devices:`) rather than
    /// mounts of the other kinds.
    pub const fn is_device(self) -> bool {
        matches!(self, BindClass::Gpu)
    }

    /// Whether a mount it admits must be read-only.
    pub const fn read_only(self) -> bool {
        !self.is_device()
    }

    /// Whether `path` is one of the class's paths, component by component.
    /// The caller decides which spellings of a path (as written, real) to
    /// ask about.
    pub fn matches(self, path: &NormPath) -> bool {
        let c: Vec<&str> = path.components().iter().map(String::as_str).collect();
        match self {
            BindClass::Gpu => match c.as_slice() {
                ["dev", "dri", ..] | ["dev", "kfd"] => true,
                ["dev", "nvidia-caps", ..] => true,
                ["dev", node] => NVIDIA_EXACT.contains(node) || nvidia_index(node),
                _ => false,
            },
            BindClass::HostMetrics => exact(HOST_METRICS, path),
            BindClass::HostLogs => exact(HOST_LOGS, path),
            BindClass::DockerState => super::is_docker_state_path(path),
        }
    }

    /// The fixed paths the class names (for the docs and for resolving each
    /// one's own real path), as `(path, subtree)`. `/dev/nvidia<digits>` is a
    /// pattern, not a fixed path, and is not listed.
    pub fn fixed_paths(self) -> Vec<(&'static str, bool)> {
        match self {
            BindClass::Gpu => vec![
                ("/dev/dri", true),
                ("/dev/kfd", false),
                ("/dev/nvidiactl", false),
                ("/dev/nvidia-uvm", false),
                ("/dev/nvidia-uvm-tools", false),
                ("/dev/nvidia-modeset", false),
                ("/dev/nvidia-caps", true),
            ],
            BindClass::HostMetrics => HOST_METRICS.iter().map(|p| (*p, false)).collect(),
            BindClass::HostLogs => HOST_LOGS.iter().map(|p| (*p, false)).collect(),
            BindClass::DockerState => Vec::new(),
        }
    }
}

impl fmt::Display for BindClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// `nvidia` followed by one or more ASCII digits, and nothing else.
fn nvidia_index(node: &str) -> bool {
    node.strip_prefix("nvidia")
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

fn exact(list: &[&str], path: &NormPath) -> bool {
    let s = path.to_string();
    list.contains(&s.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> NormPath {
        NormPath::parse(s).unwrap()
    }

    #[test]
    fn names_round_trip() {
        for c in BindClass::ALL {
            assert_eq!(BindClass::parse(c.name()), Some(c));
        }
        for bad in ["", "GPU", "gpu ", "host_metrics", "docker"] {
            assert_eq!(BindClass::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn gpu_admits_render_and_nvidia_nodes_only() {
        for ok in [
            "/dev/dri",
            "/dev/dri/renderD128",
            "/dev/dri/by-path/pci-0000:00:02.0-card",
            "/dev/kfd",
            "/dev/nvidiactl",
            "/dev/nvidia-uvm",
            "/dev/nvidia-uvm-tools",
            "/dev/nvidia-modeset",
            "/dev/nvidia0",
            "/dev/nvidia12",
            "/dev/nvidia-caps",
            "/dev/nvidia-caps/nvidia-cap1",
        ] {
            assert!(BindClass::Gpu.matches(&p(ok)), "{ok}");
        }
        for no in [
            "/dev",
            "/dev/nvidia",
            "/dev/nvidiax",
            "/dev/nvidia0a",
            "/dev/nvidia-uvm/x",
            "/dev/kfd/x",
            "/dev/dri2",
            "/dev/mem",
            "/dri",
            "/x/dev/dri",
        ] {
            assert!(!BindClass::Gpu.matches(&p(no)), "{no}");
        }
    }

    /// No class ever names a raw block device or the docker socket.
    #[test]
    fn no_class_admits_raw_disks_or_the_docker_socket() {
        for no in [
            "/dev/sda",
            "/dev/sda1",
            "/dev/sdb",
            "/dev/nvme0",
            "/dev/nvme0n1",
            "/dev/nvme0n1p1",
            "/dev/disk",
            "/dev/disk/by-id/ata-x",
            "/dev/vda",
            "/dev/dm-0",
            "/dev/mapper/vg-lv",
            "/dev/md0",
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/var/run",
            "/run",
        ] {
            for c in BindClass::ALL {
                assert!(!c.matches(&p(no)), "{c} admits {no}");
            }
        }
    }

    #[test]
    fn metric_and_log_classes_are_exact() {
        for ok in HOST_METRICS {
            assert!(BindClass::HostMetrics.matches(&p(ok)), "{ok}");
        }
        for no in ["/proc/1", "/sys/class", "/etc", "/etc/shadow", "/", "/run"] {
            assert!(!BindClass::HostMetrics.matches(&p(no)), "{no}");
        }
        assert!(BindClass::HostLogs.matches(&p("/var/log/journal")));
        for no in ["/var/log", "/var/log/journal/x", "/var/log/syslog"] {
            assert!(!BindClass::HostLogs.matches(&p(no)), "{no}");
        }
        assert!(BindClass::HostMetrics.read_only() && BindClass::HostLogs.read_only());
        assert!(!BindClass::Gpu.read_only());
    }
}
