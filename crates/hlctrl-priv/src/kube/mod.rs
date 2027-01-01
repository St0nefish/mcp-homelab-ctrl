//! The Kubernetes API of the node's k3s, as the helper reads it (§11.15).
//!
//! - [`ApiPath`] — every API path the helper can ask for, as one argv value.
//! - [`generated`] — which Secrets the manifests' `secrets/` files produce.
//! - [`parse`] — pure parsers over the API's JSON.
//! - [`Api`] — runs `k3s kubectl get --raw <path>` with the helper's own
//!   read-only kubeconfig. `get --raw` sends one GET and nothing else: it
//!   does no discovery, writes no cache and takes no verb, so the verb is
//!   fixed in the argv as well as by the credential's role.

pub mod generated;
pub mod parse;

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use serde_json::Value;

use crate::docker::argv_err;
use crate::exec::cmd::sealed::Sealed;
use crate::exec::{ArgValue, CaptureLimits, Cmd, Program, Programs, ResolvedProgram};
use crate::ops::policy::{SecretFileError, check_secret_file};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::frame::limits;
use crate::proto::kube_ops::{KUBE_LIST_MAX, KubeLogsParams, Namespace, PodName};

/// The credential the helper reads the API with: the kubeconfig of the
/// `hlctrl-read` service account (`packaging/k3s/hlctrl-read.yaml`).
/// Root-owned, no group or other permission; a symlink to such a file is
/// accepted. Nothing falls back to k3s's own cluster-admin kubeconfig.
pub const READ_KUBECONFIG_PATH: &str = "/root/.config/hlctrl/k3s-read.kubeconfig";

/// How long one read may take before its child is killed.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// A workload kind the helper lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

    const fn plural(self) -> &'static str {
        match self {
            Self::Deployment => "deployments",
            Self::StatefulSet => "statefulsets",
            Self::DaemonSet => "daemonsets",
        }
    }
}

/// An API path the helper asks for. Each name in it is a validated newtype
/// none of whose characters means anything in a URL.
#[derive(Debug, Clone, Copy)]
pub enum ApiPath<'a> {
    Pods,
    Workloads(WorkloadKind),
    Pod(&'a Namespace, &'a PodName),
    PodEvents(&'a Namespace, &'a PodName),
    Log(&'a KubeLogsParams),
    PodMetrics,
}

impl ApiPath<'_> {
    fn path(&self) -> String {
        match self {
            Self::Pods => format!("/api/v1/pods?limit={KUBE_LIST_MAX}"),
            Self::Workloads(k) => {
                format!("/apis/apps/v1/{}?limit={KUBE_LIST_MAX}", k.plural())
            }
            Self::Pod(ns, pod) => format!("/api/v1/namespaces/{ns}/pods/{pod}"),
            Self::PodEvents(ns, pod) => format!(
                "/api/v1/namespaces/{ns}/events?limit={KUBE_LIST_MAX}\
                 &fieldSelector=involvedObject.kind%3DPod%2CinvolvedObject.name%3D{pod}"
            ),
            Self::Log(p) => {
                let mut s = format!(
                    "/api/v1/namespaces/{}/pods/{}/log?container={}&tailLines={}",
                    p.namespace,
                    p.pod,
                    p.container,
                    p.tail.get()
                );
                if let Some(since) = p.since_seconds {
                    s.push_str(&format!("&sinceSeconds={}", since.get()));
                }
                if p.previous {
                    s.push_str("&previous=true");
                }
                s
            }
            Self::PodMetrics => "/apis/metrics.k8s.io/v1beta1/pods".to_string(),
        }
    }
}

impl Sealed for ApiPath<'_> {}
impl ArgValue for ApiPath<'_> {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Owned(OsString::from(self.path()))
    }
}

/// Where the credential is, and who must own it: [`Access::system`] in
/// production, a fixture in tests.
#[derive(Debug, Clone)]
pub struct Access {
    pub kubeconfig: String,
    pub owner: u32,
    pub anchor: String,
}

impl Access {
    pub fn system() -> Self {
        Self {
            kubeconfig: READ_KUBECONFIG_PATH.to_string(),
            owner: 0,
            anchor: "/".to_string(),
        }
    }
}

/// The API, with the credential opened and checked.
pub struct Api<'p> {
    k3s: &'p ResolvedProgram,
    kubeconfig: OwnedFd,
}

impl<'p> Api<'p> {
    /// # Errors
    ///
    /// `unavailable` (feature `kubernetes`) when the node has no k3s or the
    /// credential is missing or not root's alone.
    pub fn open(programs: &'p Programs, access: &Access) -> Result<Self, HelperError> {
        let k3s = programs.get(Program::K3s).map_err(HelperError::from)?;
        let (_, kubeconfig) =
            check_secret_file(&access.kubeconfig, access.owner, &access.anchor)
                .map_err(|e: SecretFileError| unavailable(format!("the k3s credential: {e}")))?;
        Ok(Self { k3s, kubeconfig })
    }

    /// `k3s kubectl --kubeconfig <fd> --request-timeout=0 get --raw <path>`.
    /// The child's own run is what is bounded.
    ///
    /// # Errors
    ///
    /// The argv's.
    pub fn cmd(&self, path: &ApiPath<'_>) -> Result<Cmd<'_>, HelperError> {
        Cmd::new(self.k3s)
            .lits(&["kubectl", "--kubeconfig"])
            .fd_path(self.kubeconfig.as_fd())
            .map_err(argv_err)?
            .lits(&["--request-timeout=0", "get", "--raw"])
            .arg(path)
            .map_err(argv_err)
    }

    /// GET `path` as JSON.
    ///
    /// # Errors
    ///
    /// `not_found` for an object that is not there; `unavailable` when the
    /// API is not served or refuses the credential; else the child's.
    pub fn get(&self, path: &ApiPath<'_>) -> Result<Value, HelperError> {
        let out = self
            .cmd(path)?
            .capture(&CaptureLimits {
                stdout_max: limits::RESPONSE_LINE,
                timeout: READ_TIMEOUT,
                ..CaptureLimits::default()
            })
            .map_err(HelperError::from)?;
        if !out.status().success()
            && let Some(e) = api_error(&out.stderr().text)
        {
            return Err(e);
        }
        let out = out.success().map_err(HelperError::from)?;
        serde_json::from_slice(out.stdout_bytes()).map_err(|e| bad_output(&e))
    }
}

pub fn bad_output(e: &serde_json::Error) -> HelperError {
    HelperError::internal(format!("the Kubernetes API's answer does not parse: {e}"))
        .with("reason", "unparsable_output")
        .with("program", "k3s")
}

fn unavailable(message: impl Into<String>) -> HelperError {
    HelperError::new(ErrorKind::Unavailable, message).with("feature", "kubernetes")
}

/// How kubectl says the API did not answer.
const NO_ANSWER: [&str; 2] = ["The connection to ", "Unable to connect to the server"];
/// What kubectl prints in place of `Error from server (Unauthorized)`.
const NOT_LOGGED_IN: &str = "error: You must be logged in to the server";

/// What kubectl's stderr says the API answered: `Error from server
/// (<Reason>): <message>`, that it took no such token, or that it did not
/// answer. `None` for anything else, which stays the child's failure.
pub fn api_error(stderr: &str) -> Option<HelperError> {
    // kubectl and k3s may print warnings first.
    let line = stderr.lines().find(|l| {
        l.starts_with("Error from server")
            || l.starts_with(NOT_LOGGED_IN)
            || NO_ANSWER.iter().any(|p| l.starts_with(p))
    })?;
    if line.starts_with(NOT_LOGGED_IN) {
        return Some(unavailable(format!(
            "k3s does not accept the credential: it is revoked, or expired because nothing \
             renews it (packaging/README.md, k3s nodes): {line}"
        )));
    }
    let reason = line
        .strip_prefix("Error from server (")
        .and_then(|r| r.split_once(')'))
        .map(|(reason, _)| reason);
    match reason {
        Some("NotFound") => Some(HelperError::new(ErrorKind::NotFound, line)),
        Some("Forbidden" | "Unauthorized") => Some(unavailable(format!(
            "the k3s credential may not read this (packaging/k3s/hlctrl-read.yaml): {line}"
        ))),
        Some("ServiceUnavailable") => Some(unavailable(line)),
        None if NO_ANSWER.iter().any(|p| line.starts_with(p)) => Some(unavailable(line)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn paths_are_fixed_but_for_the_names() {
        let p: KubeLogsParams = serde_json::from_value(json!({
            "role": "admin", "namespace": "arm", "pod": "arm-5-x", "container": "arm",
            "tail": 50, "since_seconds": 600,
        }))
        .unwrap();
        assert_eq!(
            ApiPath::Log(&p).path(),
            "/api/v1/namespaces/arm/pods/arm-5-x/log?container=arm&tailLines=50&sinceSeconds=600"
        );
        let previous = KubeLogsParams {
            since_seconds: None,
            previous: true,
            ..p.clone()
        };
        assert_eq!(
            ApiPath::Log(&previous).path(),
            "/api/v1/namespaces/arm/pods/arm-5-x/log?container=arm&tailLines=50&previous=true"
        );
        assert_eq!(
            ApiPath::PodEvents(&p.namespace, &p.pod).path(),
            "/api/v1/namespaces/arm/events?limit=500&fieldSelector=\
             involvedObject.kind%3DPod%2CinvolvedObject.name%3Darm-5-x"
        );
        assert_eq!(
            ApiPath::Workloads(WorkloadKind::DaemonSet).path(),
            "/apis/apps/v1/daemonsets?limit=500"
        );
    }

    #[test]
    fn api_errors_are_told_apart() {
        let kind = |s: &str| api_error(s).map(|e| e.kind);
        assert_eq!(
            kind("W0101 warning\nError from server (NotFound): pods \"x\" not found"),
            Some(ErrorKind::NotFound)
        );
        for s in [
            "Error from server (Forbidden): pods is forbidden",
            "Error from server (Unauthorized): Unauthorized",
            "error: You must be logged in to the server (the server has asked for the client to \
             provide credentials)",
            "Unable to connect to the server: dial tcp 127.0.0.1:6443: i/o timeout",
            "Error from server (ServiceUnavailable): the server is currently unable",
            "The connection to the server 127.0.0.1:6443 was refused - did you specify",
        ] {
            assert_eq!(kind(s), Some(ErrorKind::Unavailable), "{s}");
        }
        assert_eq!(kind("Error from server (InternalError): boom"), None);
        assert_eq!(kind("something else (NotFound)"), None);
    }
}
