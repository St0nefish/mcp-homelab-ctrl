//! The `kube.*` reads: what a k3s node runs, from its Kubernetes API.
//! The helper asks the API with a credential of its
//! own that may only get and list (`packaging/k3s/hlctrl-read.yaml`), never
//! with the cluster-admin one k3s keeps, and the credential cannot read a
//! Kubernetes Secret or a ConfigMap.
//!
//! A tenant is shown its namespaces alone: what it lists leaves out the
//! others, and a pod outside them is `denied` (`tenant_scope`).

use std::fmt;

use serde::{Deserialize, Serialize};

use super::docker_ops::{EnvVar, LogTail, LogsResult};
use super::kube_write::KubeRole;
use super::method::Method;
use super::ops::Op;

/// The most pods or workloads of one kind a listing holds; more is reported
/// as `truncated`.
pub const KUBE_LIST_MAX: usize = 500;
/// The most events a pod's detail holds, the newest.
pub const KUBE_EVENTS_MAX: usize = 25;
/// The longest `since_seconds`: ten years.
pub const KUBE_SINCE_MAX: u64 = 10 * 366 * 24 * 3600;

/// A name the Kubernetes grammar refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what} {got:?} is not valid: {rule}")]
pub struct KubeNameError {
    pub what: &'static str,
    pub got: String,
    pub rule: &'static str,
}

/// An RFC 1123 label: lowercase letters, digits and inner `-`.
fn is_label(s: &str) -> bool {
    let b = s.as_bytes();
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&b.len())
        && b.iter().all(|&c| alnum(c) || c == b'-')
        && alnum(b[0])
        && alnum(b[b.len() - 1])
}

macro_rules! kube_name {
    ($(#[$meta:meta])* $name:ident, $what:literal, $rule:literal, $check:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(test, derive(schemars::JsonSchema))]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// # Errors
            ///
            /// [`KubeNameError`] for a name outside the grammar.
            pub fn parse(s: &str) -> Result<Self, KubeNameError> {
                let check: fn(&str) -> bool = $check;
                if check(s) {
                    Ok(Self(s.to_string()))
                } else {
                    Err(KubeNameError { what: $what, got: s.to_string(), rule: $rule })
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = KubeNameError;
            fn try_from(s: String) -> Result<Self, KubeNameError> {
                Self::parse(&s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

kube_name!(
    /// A namespace.
    Namespace,
    "namespace",
    "1 to 63 lowercase letters, digits and inner `-`",
    is_label
);
kube_name!(
    /// A container of a pod.
    KubeContainerName,
    "container",
    "1 to 63 lowercase letters, digits and inner `-`",
    is_label
);
kube_name!(
    /// A pod: an RFC 1123 subdomain. No character of it means anything in a
    /// URL path, and no part between dots is empty, so it is always exactly
    /// one path segment that is neither `.` nor `..`.
    PodName,
    "pod",
    "up to 253 characters: labels of lowercase letters, digits and inner `-`, joined by `.`",
    |s| s.len() <= 253
        && s.split('.').all(|l| {
            let b = l.as_bytes();
            let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
            !b.is_empty()
                && b.iter().all(|&c| alnum(c) || c == b'-')
                && alnum(b[0])
                && alnum(b[b.len() - 1])
        })
);

kube_name!(
    /// A Deployment, StatefulSet, DaemonSet or Job: an RFC 1123 subdomain, as
    /// [`PodName`] is.
    WorkloadName,
    "workload",
    "up to 253 characters: labels of lowercase letters, digits and inner `-`, joined by `.`",
    |s| PodName::parse(s).is_ok()
);

/// A workload kind the helper lists and acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub enum WorkloadKind {
    Deployment,
    StatefulSet,
    DaemonSet,
}

impl WorkloadKind {
    pub const ALL: [WorkloadKind; 3] = [Self::Deployment, Self::StatefulSet, Self::DaemonSet];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "Deployment",
            Self::StatefulSet => "StatefulSet",
            Self::DaemonSet => "DaemonSet",
        }
    }

    /// The kind a listing names, `None` for one no op acts on.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// How far back a log read goes: 1 to [`KUBE_SINCE_MAX`] seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "u64", into = "u64")]
pub struct SinceSeconds(u64);

impl SinceSeconds {
    /// # Errors
    ///
    /// A message naming the range.
    pub fn new(v: u64) -> Result<Self, String> {
        if (1..=KUBE_SINCE_MAX).contains(&v) {
            Ok(Self(v))
        } else {
            Err(format!("since_seconds must be in 1..={KUBE_SINCE_MAX}"))
        }
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<u64> for SinceSeconds {
    type Error = String;
    fn try_from(v: u64) -> Result<Self, String> {
        Self::new(v)
    }
}

impl From<SinceSeconds> for u64 {
    fn from(v: SinceSeconds) -> u64 {
        v.0
    }
}

macro_rules! kube_op {
    ($(#[$meta:meta])* $name:ident, $params:ty, $result:ty) => {
        $(#[$meta])*
        pub struct $name;
        impl Op for $name {
            const METHOD: Method = Method::$name;
            type Params = $params;
            type Result = $result;
        }
    };
}

pub(super) use kube_op as op;

op!(
    /// `kube.list`: the workloads and pods of every namespace.
    KubeList,
    KubeParams,
    KubeListResult
);
op!(
    /// `kube.pod`: one pod in detail, with its newest events.
    KubePod,
    KubePodParams,
    PodDetail
);
op!(
    /// `kube.logs`: one container's log, streamed as `docker.logs` is.
    KubeLogs,
    KubeLogsParams,
    LogsResult
);
op!(
    /// `kube.stats`: the CPU and memory use of every container, as the
    /// cluster's metrics API last sampled them.
    KubeStats,
    KubeParams,
    KubeStatsResult
);

/// The params of an op on the whole node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeParams {
    pub role: KubeRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubePodParams {
    pub role: KubeRole,
    pub namespace: Namespace,
    pub pod: PodName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeLogsParams {
    pub role: KubeRole,
    pub namespace: Namespace,
    pub pod: PodName,
    pub container: KubeContainerName,
    pub tail: LogTail,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_seconds: Option<SinceSeconds>,
    /// The log of the container's previous run, before its last restart.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub previous: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeListResult {
    /// Deployments, StatefulSets and DaemonSets, one with no pod included.
    pub workloads: Vec<WorkloadRow>,
    pub pods: Vec<PodRow>,
    /// A kind had more than [`KUBE_LIST_MAX`] objects. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct WorkloadRow {
    pub namespace: String,
    /// `Deployment`, `StatefulSet` or `DaemonSet`.
    pub kind: String,
    pub name: String,
    /// How many pods it asks for; 0 is scaled down.
    pub desired: u32,
    pub ready: u32,
    /// The object's own id: another workload made under the name has another.
    pub uid: String,
    /// Every pod it asks for is ready and made from its current template.
    pub settled: bool,
    /// A command run in its pods reaches past the namespace: a privileged container,
    /// a host path outside the policy roots, a host namespace, or an identity
    /// of its own in the cluster.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub privileged: bool,
    /// What its pods mount from the host, so a path's users are known while
    /// none runs. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_paths: Vec<KubeHostPath>,
}

/// A `hostPath` volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeHostPath {
    /// As the spec writes it: a symlink in it is not followed.
    pub path: String,
    /// Every container that mounts it does so read-only.
    pub read_only: bool,
}

/// The controller a pod belongs to. A Deployment's pod names the Deployment,
/// not the ReplicaSet between them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct WorkloadRef {
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PodRow {
    pub namespace: String,
    pub name: String,
    /// The object's own id.
    pub uid: String,
    /// A command run in the pod reaches past the namespace: a privileged container,
    /// a host path outside the policy roots, a host namespace, or an identity
    /// of its own in the cluster.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub privileged: bool,
    /// Absent for a pod nothing controls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadRef>,
    /// `Pending`, `Running`, `Succeeded`, `Failed` or `Unknown`.
    pub phase: String,
    /// What is wrong, when something is (`CrashLoopBackOff`,
    /// `ImagePullBackOff`, `Terminating`, ...), else the phase.
    pub status: String,
    /// Every container is ready.
    pub ready: bool,
    /// RFC 3339.
    pub created_at: String,
    pub containers: Vec<PodContainer>,
    /// Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_paths: Vec<KubeHostPath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PodContainer {
    pub name: String,
    pub image: String,
    /// What the tag was when the container started: `<repository>@<digest>`,
    /// or an image id. Omitted before it has.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image_id: String,
    /// An init container. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub init: bool,
    /// `running`, `waiting`, `terminated`, or `unknown` before the node
    /// reports it.
    pub state: String,
    /// Why it waits or ended. Omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub ready: bool,
    pub restarts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PodDetail {
    pub pod: PodRow,
    pub service_account: String,
    pub restart_policy: String,
    pub host_network: bool,
    /// Empty before the pod has one.
    pub pod_ip: String,
    pub conditions: Vec<PodCondition>,
    pub containers: Vec<ContainerSpec>,
    pub volumes: Vec<PodVolume>,
    /// The newest [`KUBE_EVENTS_MAX`], oldest first.
    pub events: Vec<PodEvent>,
    /// Why the events are missing. Omitted when they were read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_error: Option<String>,
    /// How many secret values were replaced by `<redacted>`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
    /// The scrub does not know every value: a `secrets/` file could not be
    /// read, or the pod uses a Kubernetes Secret that no scanned file
    /// produces. A secret value may be shown in clear. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scrub_incomplete: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref, reason = "serde's signature")]
fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PodCondition {
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// What the pod's spec says of one container, and how its last run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ContainerSpec {
    pub name: String,
    pub privileged: bool,
    pub added_capabilities: Vec<String>,
    /// The variables written in the spec. One taken from elsewhere is in
    /// [`env_refs`](Self::env_refs).
    pub env: Vec<EnvVar>,
    /// Where other variables come from: `NAME=secret/<name>/<key>`,
    /// `*=secret/<name>` for a whole one. Never a value.
    pub env_refs: Vec<String>,
    /// `<volume>:<path in the container>`, with `:ro` when read-only.
    pub mounts: Vec<String>,
    /// `cpu=50m`, as the spec writes them.
    pub requests: Vec<String>,
    pub limits: Vec<String>,
    /// How the previous run ended; absent when there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit: Option<LastExit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct LastExit {
    pub exit_code: i64,
    /// `OOMKilled`, `Error`, `Completed`, ...
    pub reason: String,
    pub finished_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PodVolume {
    pub name: String,
    /// The source's key in the spec: `hostPath`, `emptyDir`, `secret`, ...
    #[serde(rename = "type")]
    pub kind: String,
    /// The host path, claim, secret or config map it names; empty for a
    /// source that names nothing.
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PodEvent {
    /// `Normal` or `Warning`.
    #[serde(rename = "type")]
    pub kind: String,
    pub reason: String,
    pub message: String,
    pub count: u32,
    pub last_seen: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeStatsResult {
    pub containers: Vec<KubeContainerStats>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeContainerStats {
    pub namespace: String,
    pub pod: String,
    pub container: String,
    /// Thousandths of a CPU, rounded up. `null` when it could not be read.
    pub cpu_millicores: Option<u64>,
    /// `null` when it could not be read.
    pub memory_bytes: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_one_harmless_url_segment() {
        for ok in ["a", "arm-59796db945-98gtk", "a.b-c.d", "0"] {
            assert!(PodName::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", ".", "..", "a..b", "a/b", "a?b", "a%2fb", "a#b", "A", "-a", "a-", "a b", "a\n",
        ] {
            assert!(PodName::parse(bad).is_err(), "{bad:?}");
            assert!(Namespace::parse(bad).is_err(), "{bad:?}");
            assert!(KubeContainerName::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Namespace::parse("a.b").is_err());
        assert!(Namespace::parse(&"a".repeat(64)).is_err());
        assert!(PodName::parse(&"a".repeat(254)).is_err());
    }

    #[test]
    fn since_is_bounded() {
        assert!(SinceSeconds::new(0).is_err());
        assert!(SinceSeconds::new(KUBE_SINCE_MAX).is_ok());
        assert!(SinceSeconds::new(KUBE_SINCE_MAX + 1).is_err());
    }
}
