//! Parsers over the Kubernetes API's JSON.
//!
//! The API omits a field that holds its zero value, so a missing field reads
//! as empty; an object without a name is refused, since nothing could address
//! it.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::proto::docker_ops::{DETAIL_VALUE_MAX, EnvVar};
use crate::proto::error::HelperError;
use crate::proto::kube_ops::{
    ContainerSpec, KUBE_EVENTS_MAX, KubeContainerStats, KubeHostPath, LastExit, PodCondition,
    PodContainer, PodDetail, PodEvent, PodRow, PodVolume, WorkloadKind, WorkloadRef, WorkloadRow,
};
use crate::proto::kube_write::KubeJob;

/// The label a Deployment puts on its ReplicaSets and their pods.
const TEMPLATE_HASH: &str = "/metadata/labels/pod-template-hash";

fn text(v: &Value, pointer: &str) -> String {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn number(v: &Value, pointer: &str) -> u32 {
    v.pointer(pointer)
        .and_then(Value::as_u64)
        .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX))
}

fn flag(v: &Value, pointer: &str) -> bool {
    v.pointer(pointer).and_then(Value::as_bool) == Some(true)
}

fn list<'v>(v: &'v Value, pointer: &str) -> &'v [Value] {
    v.pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn name(v: &Value) -> Result<String, HelperError> {
    let n = text(v, "/metadata/name");
    if n.is_empty() {
        return Err(
            HelperError::internal("the Kubernetes API listed an object without a name")
                .with("reason", "unparsable_output")
                .with("program", "k3s"),
        );
    }
    Ok(n)
}

/// The items of a list, and whether the API held more than it returned.
pub fn items(v: &Value) -> (&[Value], bool) {
    (list(v, "/items"), !text(v, "/metadata/continue").is_empty())
}

pub fn workload(kind: WorkloadKind, v: &Value) -> Result<WorkloadRow, HelperError> {
    let (desired, ready) = match kind {
        WorkloadKind::Deployment | WorkloadKind::StatefulSet => {
            ("/spec/replicas", "/status/readyReplicas")
        }
        WorkloadKind::DaemonSet => ("/status/desiredNumberScheduled", "/status/numberReady"),
    };
    // A template the controller has not looked at yet, or has not rolled out.
    let observed = number(v, "/status/observedGeneration") >= number(v, "/metadata/generation");
    let (updated, total) = match kind {
        WorkloadKind::DaemonSet => (
            "/status/updatedNumberScheduled",
            "/status/currentNumberScheduled",
        ),
        _ => ("/status/updatedReplicas", "/status/replicas"),
    };
    // Every pod is ready and of the current template, and no other is left.
    let wanted = number(v, desired);
    let settled = observed
        && [updated, total, ready]
            .into_iter()
            .all(|p| number(v, p) == wanted);
    Ok(WorkloadRow {
        uid: text(v, "/metadata/uid"),
        settled,
        privileged: false,
        namespace: text(v, "/metadata/namespace"),
        kind: kind.as_str().to_string(),
        name: name(v)?,
        desired: number(v, desired),
        ready: number(v, ready),
        host_paths: v
            .pointer("/spec/template/spec")
            .map(host_paths)
            .unwrap_or_default(),
    })
}

/// The containers of a pod spec, the ones that run first included.
fn all_containers(spec: &Value) -> impl Iterator<Item = &Value> {
    ["/initContainers", "/containers", "/ephemeralContainers"]
        .into_iter()
        .flat_map(|p| list(spec, p))
}

/// The `hostPath` volumes of a pod spec.
fn host_paths(spec: &Value) -> Vec<KubeHostPath> {
    list(spec, "/volumes")
        .iter()
        .filter_map(|v| {
            let path = v.pointer("/hostPath/path")?.as_str()?.to_string();
            let volume = text(v, "/name");
            let read_only = all_containers(spec)
                .flat_map(|c| list(c, "/volumeMounts"))
                .filter(|m| text(m, "/name") == volume)
                .all(|m| flag(m, "/readOnly"));
            Some(KubeHostPath { path, read_only })
        })
        .collect()
}

/// The names of the Secrets whose values a pod's containers hold: from the
/// environment, and from `secret` and `projected` volumes.
pub fn secret_refs(pod: &Value) -> BTreeSet<String> {
    let Some(spec) = pod.pointer("/spec") else {
        return BTreeSet::new();
    };
    let env = all_containers(spec).flat_map(|c| {
        let whole = list(c, "/envFrom")
            .iter()
            .map(|s| text(s, "/secretRef/name"));
        let one = list(c, "/env")
            .iter()
            .map(|e| text(e, "/valueFrom/secretKeyRef/name"));
        whole.chain(one)
    });
    let volumes = list(spec, "/volumes").iter().flat_map(|v| {
        let projected = list(v, "/projected/sources")
            .iter()
            .map(|s| text(s, "/secret/name"));
        std::iter::once(text(v, "/secret/secretName")).chain(projected)
    });
    env.chain(volumes).filter(|n| !n.is_empty()).collect()
}

/// A job the helper made.
pub fn job(v: &Value) -> KubeJob {
    let done = |t: &str| {
        list(v, "/status/conditions")
            .iter()
            .any(|c| text(c, "/type") == t && text(c, "/status") == "True")
    };
    let state = if done("Complete") {
        "succeeded"
    } else if done("Failed") {
        "failed"
    } else {
        "running"
    };
    let workload = v
        .pointer("/metadata/annotations")
        .and_then(|a| a.get("hlctrl.io/workload"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let finished = match text(v, "/status/completionTime") {
        t if t.is_empty() => list(v, "/status/conditions")
            .iter()
            .find(|c| text(c, "/type") == "Failed")
            .map(|c| text(c, "/lastTransitionTime"))
            .unwrap_or_default(),
        t => t,
    };
    KubeJob {
        namespace: text(v, "/metadata/namespace"),
        name: text(v, "/metadata/name"),
        workload: workload.to_string(),
        state: state.to_string(),
        started_at: text(v, "/status/startTime"),
        finished_at: finished,
    }
}

fn owner(v: &Value) -> Option<WorkloadRef> {
    let o = list(v, "/metadata/ownerReferences")
        .iter()
        .find(|o| flag(o, "/controller"))?;
    let (kind, name) = (text(o, "/kind"), text(o, "/name"));
    // A Deployment names its ReplicaSet `<deployment>-<template hash>`.
    if kind == "ReplicaSet"
        && let Some(deployment) = name
            .strip_suffix(&text(v, TEMPLATE_HASH))
            .and_then(|n| n.strip_suffix('-'))
    {
        return Some(WorkloadRef {
            kind: "Deployment".to_string(),
            name: deployment.to_string(),
        });
    }
    Some(WorkloadRef { kind, name })
}

fn containers(v: &Value, init: bool) -> Vec<PodContainer> {
    let (specs, statuses) = if init {
        ("/spec/initContainers", "/status/initContainerStatuses")
    } else {
        ("/spec/containers", "/status/containerStatuses")
    };
    let statuses = list(v, statuses);
    list(v, specs)
        .iter()
        .map(|c| {
            let name = text(c, "/name");
            let status = statuses
                .iter()
                .find(|s| text(s, "/name") == name)
                .unwrap_or(&Value::Null);
            let state = ["running", "waiting", "terminated"]
                .into_iter()
                .find(|s| status.pointer(&format!("/state/{s}")).is_some());
            PodContainer {
                name,
                image: text(c, "/image"),
                image_id: text(status, "/imageID"),
                init,
                state: state.unwrap_or("unknown").to_string(),
                reason: state
                    .map(|s| text(status, &format!("/state/{s}/reason")))
                    .unwrap_or_default(),
                ready: flag(status, "/ready"),
                restarts: number(status, "/restartCount"),
            }
        })
        .collect()
}

pub fn pod(v: &Value) -> Result<PodRow, HelperError> {
    let mut all = containers(v, true);
    all.extend(containers(v, false));
    let phase = text(v, "/status/phase");
    let pod_reason = text(v, "/status/reason");
    // `Completed` is how a container that did its work ends.
    let trouble = all
        .iter()
        .find(|c| c.state != "running" && !c.reason.is_empty() && c.reason != "Completed");
    let status = if v.pointer("/metadata/deletionTimestamp").is_some() {
        "Terminating".to_string()
    } else if !pod_reason.is_empty() {
        pod_reason
    } else if let Some(c) = trouble {
        c.reason.clone()
    } else {
        phase.clone()
    };
    let mut app = all.iter().filter(|c| !c.init).peekable();
    Ok(PodRow {
        uid: text(v, "/metadata/uid"),
        privileged: false,
        namespace: text(v, "/metadata/namespace"),
        name: name(v)?,
        workload: owner(v),
        ready: app.peek().is_some() && app.all(|c| c.ready),
        phase,
        status,
        created_at: text(v, "/metadata/creationTimestamp"),
        containers: all,
        host_paths: v.pointer("/spec").map(host_paths).unwrap_or_default(),
    })
}

/// `<path>` and the end of a string cut at [`DETAIL_VALUE_MAX`].
fn cut(mut s: String) -> (String, bool) {
    if s.len() <= DETAIL_VALUE_MAX {
        return (s, false);
    }
    let mut end = DETAIL_VALUE_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    (s, true)
}

fn env(c: &Value) -> (Vec<EnvVar>, Vec<String>) {
    let (mut vars, mut refs) = (Vec::new(), Vec::new());
    for source in list(c, "/envFrom") {
        for (key, kind) in [("secretRef", "secret"), ("configMapRef", "configmap")] {
            if let Some(r) = source.get(key) {
                refs.push(format!(
                    "{}*={kind}/{}",
                    text(source, "/prefix"),
                    text(r, "/name")
                ));
            }
        }
    }
    for e in list(c, "/env") {
        let name = text(e, "/name");
        let Some(from) = e.get("valueFrom") else {
            let (value, truncated) = cut(text(e, "/value"));
            vars.push(EnvVar {
                name,
                value,
                truncated,
                withheld: false,
            });
            continue;
        };
        refs.push(if let Some(r) = from.get("secretKeyRef") {
            format!("{name}=secret/{}/{}", text(r, "/name"), text(r, "/key"))
        } else if let Some(r) = from.get("configMapKeyRef") {
            format!("{name}=configmap/{}/{}", text(r, "/name"), text(r, "/key"))
        } else if let Some(r) = from.get("fieldRef") {
            format!("{name}=field/{}", text(r, "/fieldPath"))
        } else if let Some(r) = from.get("resourceFieldRef") {
            format!("{name}=resource/{}", text(r, "/resource"))
        } else {
            format!("{name}=other")
        });
    }
    (vars, refs)
}

fn quantities(c: &Value, pointer: &str) -> Vec<String> {
    c.pointer(pointer)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| v.as_str().map(|v| format!("{k}={v}")))
        .collect()
}

fn spec(c: &Value, statuses: &[Value]) -> ContainerSpec {
    let name = text(c, "/name");
    let last = statuses
        .iter()
        .find(|s| text(s, "/name") == name)
        .and_then(|s| s.pointer("/lastState/terminated"));
    let (env, env_refs) = env(c);
    ContainerSpec {
        privileged: flag(c, "/securityContext/privileged"),
        added_capabilities: list(c, "/securityContext/capabilities/add")
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        env,
        env_refs,
        mounts: list(c, "/volumeMounts")
            .iter()
            .map(|m| {
                let ro = if flag(m, "/readOnly") { ":ro" } else { "" };
                format!("{}:{}{ro}", text(m, "/name"), text(m, "/mountPath"))
            })
            .collect(),
        requests: quantities(c, "/resources/requests"),
        limits: quantities(c, "/resources/limits"),
        last_exit: last.map(|t| LastExit {
            exit_code: t
                .pointer("/exitCode")
                .and_then(Value::as_i64)
                .unwrap_or_default(),
            reason: text(t, "/reason"),
            finished_at: text(t, "/finishedAt"),
        }),
        name,
    }
}

fn volume(v: &Value) -> PodVolume {
    let source = v
        .as_object()
        .and_then(|o| o.iter().find(|(k, _)| *k != "name"));
    let (kind, source) = source.map_or((String::new(), String::new()), |(kind, s)| {
        let named = ["/path", "/claimName", "/secretName", "/name"]
            .into_iter()
            .map(|p| text(s, p))
            .find(|t| !t.is_empty());
        (kind.clone(), named.unwrap_or_default())
    });
    PodVolume {
        name: text(v, "/name"),
        kind,
        source,
    }
}

/// A pod in detail, without its events.
pub fn pod_detail(v: &Value) -> Result<PodDetail, HelperError> {
    let row = pod(v)?;
    let specs = |key: &str, statuses: &str| -> Vec<ContainerSpec> {
        list(v, key)
            .iter()
            .map(|c| spec(c, list(v, statuses)))
            .collect()
    };
    let mut containers = specs("/spec/initContainers", "/status/initContainerStatuses");
    containers.extend(specs("/spec/containers", "/status/containerStatuses"));
    Ok(PodDetail {
        pod: row,
        service_account: text(v, "/spec/serviceAccountName"),
        restart_policy: text(v, "/spec/restartPolicy"),
        host_network: flag(v, "/spec/hostNetwork"),
        pod_ip: text(v, "/status/podIP"),
        conditions: list(v, "/status/conditions")
            .iter()
            .map(|c| PodCondition {
                kind: text(c, "/type"),
                status: text(c, "/status"),
                reason: text(c, "/reason"),
                message: text(c, "/message"),
            })
            .collect(),
        containers,
        volumes: list(v, "/spec/volumes").iter().map(volume).collect(),
        events: Vec::new(),
        events_error: None,
        redactions: 0,
        scrub_incomplete: false,
    })
}

/// The newest [`KUBE_EVENTS_MAX`] events, oldest first.
pub fn events(v: &Value) -> Vec<PodEvent> {
    let (items, _) = items(v);
    let mut all: Vec<PodEvent> = items
        .iter()
        .map(|e| {
            let seen = [
                "/lastTimestamp",
                "/eventTime",
                "/metadata/creationTimestamp",
            ]
            .into_iter()
            .map(|p| text(e, p))
            .find(|t| !t.is_empty());
            PodEvent {
                kind: text(e, "/type"),
                reason: text(e, "/reason"),
                message: text(e, "/message"),
                count: number(e, "/count").max(1),
                last_seen: seen.unwrap_or_default(),
            }
        })
        .collect();
    // RFC 3339 in UTC sorts as text.
    all.sort_by(|a, b| a.last_seen.cmp(&b.last_seen));
    let skip = all.len().saturating_sub(KUBE_EVENTS_MAX);
    all.split_off(skip)
}

/// A CPU quantity (`250m`, `41808n`, `2`) in thousandths of a CPU, rounded up.
fn millicores(q: &str) -> Option<u64> {
    let (digits, per_milli) = match q.as_bytes().last()? {
        b'n' => (&q[..q.len() - 1], 1_000_000),
        b'u' => (&q[..q.len() - 1], 1_000),
        b'm' => (&q[..q.len() - 1], 1),
        _ => return q.parse::<u64>().ok()?.checked_mul(1000),
    };
    Some(digits.parse::<u64>().ok()?.div_ceil(per_milli))
}

/// A memory quantity (`120556Ki`, `5M`, `1024`) in bytes.
fn bytes(q: &str) -> Option<u64> {
    const UNITS: [(&str, u64); 8] = [
        ("Ki", 1 << 10),
        ("Mi", 1 << 20),
        ("Gi", 1 << 30),
        ("Ti", 1 << 40),
        ("k", 1_000),
        ("M", 1_000_000),
        ("G", 1_000_000_000),
        ("T", 1_000_000_000_000),
    ];
    let (digits, unit) = UNITS
        .iter()
        .find_map(|(s, n)| q.strip_suffix(s).map(|d| (d, *n)))
        .unwrap_or((q, 1));
    digits.parse::<u64>().ok()?.checked_mul(unit)
}

pub fn stats(v: &Value) -> Vec<KubeContainerStats> {
    let (items, _) = items(v);
    let mut out = Vec::new();
    for p in items {
        for c in list(p, "/containers") {
            out.push(KubeContainerStats {
                namespace: text(p, "/metadata/namespace"),
                pod: text(p, "/metadata/name"),
                container: text(c, "/name"),
                cpu_millicores: millicores(&text(c, "/usage/cpu")),
                memory_bytes: bytes(&text(c, "/usage/memory")),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn arm() -> Value {
        json!({
            "metadata": {"namespace": "arm", "name": "arm-59796db945-98gtk",
                "creationTimestamp": "2027-01-01T14:50:00Z",
                "labels": {"app": "arm", "pod-template-hash": "59796db945"},
                "ownerReferences": [{"kind": "ReplicaSet", "name": "arm-59796db945", "controller": true}]},
            "spec": {
                "serviceAccountName": "default", "restartPolicy": "Always",
                "initContainers": [{"name": "setup", "image": "busybox"}],
                "containers": [{"name": "arm", "image": "arm:latest",
                    "env": [{"name": "TZ", "value": "UTC"},
                            {"name": "EMPTY"},
                            {"name": "KEY", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}],
                    "envFrom": [{"secretRef": {"name": "app-keys"}}],
                    "resources": {"limits": {"memory": "2Gi"}},
                    "securityContext": {"privileged": true, "capabilities": {"add": ["SYS_ADMIN"]}},
                    "volumeMounts": [{"name": "home", "mountPath": "/home/arm", "readOnly": true}]}],
                "volumes": [{"name": "home", "hostPath": {"path": "/srv/arm", "type": "Directory"}},
                            {"name": "tmp", "emptyDir": {}},
                            {"name": "cf", "secret": {"secretName": "proxy-token", "defaultMode": 256}}]},
            "status": {"phase": "Running", "podIP": "10.0.0.1",
                "initContainerStatuses": [{"name": "setup", "ready": true, "restartCount": 0,
                    "state": {"terminated": {"reason": "Completed", "exitCode": 0}}}],
                "containerStatuses": [{"name": "arm", "ready": true, "restartCount": 2,
                    "state": {"running": {}},
                    "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled",
                        "finishedAt": "2027-01-01T15:00:00Z"}}}]}
        })
    }

    #[test]
    fn a_running_pod_names_its_deployment() {
        let p = pod(&arm()).unwrap();
        assert_eq!(
            p.workload,
            Some(WorkloadRef {
                kind: "Deployment".into(),
                name: "arm".into()
            })
        );
        assert_eq!((p.status.as_str(), p.ready), ("Running", true));
        assert!(p.containers[0].init);
        assert_eq!(p.containers[1].restarts, 2);
    }

    /// A ReplicaSet no Deployment made has no hash to strip, and another
    /// controller is named as it is.
    #[test]
    fn other_owners_are_kept_and_a_bare_pod_has_none() {
        let mut v = arm();
        v["metadata"]["labels"] = json!({});
        assert_eq!(pod(&v).unwrap().workload.unwrap().kind, "ReplicaSet");
        v["metadata"]["ownerReferences"] =
            json!([{"kind": "EphemeralRunner", "name": "ci-x", "controller": true}]);
        assert_eq!(pod(&v).unwrap().workload.unwrap().kind, "EphemeralRunner");
        v["metadata"]["ownerReferences"] = json!([]);
        assert_eq!(pod(&v).unwrap().workload, None);
    }

    #[test]
    fn status_says_what_is_wrong() {
        let mut v = arm();
        v["status"]["containerStatuses"][0]["ready"] = json!(false);
        v["status"]["containerStatuses"][0]["state"] =
            json!({"waiting": {"reason": "CrashLoopBackOff"}});
        let p = pod(&v).unwrap();
        assert_eq!((p.status.as_str(), p.ready), ("CrashLoopBackOff", false));
        v["metadata"]["deletionTimestamp"] = json!("2027-01-01T15:00:00Z");
        assert_eq!(pod(&v).unwrap().status, "Terminating");
        // Not reported by the node yet.
        v["metadata"]["deletionTimestamp"].take();
        v["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("deletionTimestamp");
        v["status"] = json!({"phase": "Pending"});
        let p = pod(&v).unwrap();
        assert_eq!((p.status.as_str(), p.ready), ("Pending", false));
        assert_eq!(p.containers[1].state, "unknown");
    }

    #[test]
    fn detail_shows_references_never_values() {
        let d = pod_detail(&arm()).unwrap();
        let c = &d.containers[1];
        assert!(c.privileged);
        assert_eq!(c.env.len(), 2);
        assert_eq!(c.env_refs, ["*=secret/app-keys", "KEY=secret/s/k"]);
        assert_eq!(c.mounts, ["home:/home/arm:ro"]);
        assert_eq!(c.limits, ["memory=2Gi"]);
        assert_eq!(c.last_exit.as_ref().unwrap().reason, "OOMKilled");
        let vols: Vec<_> = d
            .volumes
            .iter()
            .map(|v| (v.kind.as_str(), v.source.as_str()))
            .collect();
        assert_eq!(
            vols,
            [
                ("hostPath", "/srv/arm"),
                ("emptyDir", ""),
                ("secret", "proxy-token")
            ]
        );
    }

    #[test]
    fn a_workload_scaled_to_zero_is_a_row() {
        let v = json!({"metadata": {"namespace": "arm", "name": "arm"}, "spec": {"replicas": 0},
                       "status": {}});
        let w = workload(WorkloadKind::Deployment, &v).unwrap();
        assert_eq!((w.desired, w.ready), (0, 0));
        assert!(workload(WorkloadKind::Deployment, &json!({})).is_err());
    }

    #[test]
    fn events_keep_the_newest_oldest_first() {
        let list: Vec<Value> = (0..40)
            .rev()
            .map(|i| json!({"reason": format!("r{i}"), "lastTimestamp": format!("2027-01-01T00:00:{i:02}Z")}))
            .collect();
        let e = events(&json!({"items": list}));
        assert_eq!(e.len(), KUBE_EVENTS_MAX);
        assert_eq!(e.last().unwrap().reason, "r39");
        assert_eq!(e[0].reason, "r15");
    }

    #[test]
    fn quantities_convert() {
        assert_eq!(millicores("41808n"), Some(1));
        assert_eq!(millicores("250m"), Some(250));
        assert_eq!(millicores("1500u"), Some(2));
        assert_eq!(millicores("2"), Some(2000));
        assert_eq!(millicores("0"), Some(0));
        assert_eq!(millicores(""), None);
        assert_eq!(bytes("120556Ki"), Some(120_556 * 1024));
        assert_eq!(bytes("5M"), Some(5_000_000));
        assert_eq!(bytes("1024"), Some(1024));
        assert_eq!(bytes("lots"), None);
    }
}
