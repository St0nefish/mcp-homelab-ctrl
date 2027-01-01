//! The object kinds the helper applies and deletes, and how the API names
//! them.
//!
//! Everything else in an application's manifests is the cluster admin's: a
//! namespace, a role or a binding would let the helper widen its own reach,
//! and a custom resource (a `HelmChart`) makes another controller act with
//! rights of its own.

use serde_json::Value;

use crate::proto::kube_ops::{Namespace, PodName};
use crate::proto::kube_write::ObjectRef;

/// A kind the helper manages. In the order its objects are applied: what a
/// workload reads before the workload, and what exposes it last.
#[derive(Debug, PartialEq, Eq)]
pub struct Managed {
    pub kind: &'static str,
    pub api_version: &'static str,
    plural: &'static str,
    /// Where the pod spec is, for a kind that makes pods.
    pub pod_spec: Option<&'static str>,
}

const TEMPLATE: Option<&str> = Some("/spec/template/spec");

const fn kind(
    kind: &'static str,
    api_version: &'static str,
    plural: &'static str,
    pod_spec: Option<&'static str>,
) -> Managed {
    Managed {
        kind,
        api_version,
        plural,
        pod_spec,
    }
}

pub const MANAGED: &[Managed] = &[
    kind("ServiceAccount", "v1", "serviceaccounts", None),
    kind("ConfigMap", "v1", "configmaps", None),
    kind("Secret", "v1", "secrets", None),
    kind(
        "PersistentVolumeClaim",
        "v1",
        "persistentvolumeclaims",
        None,
    ),
    kind(
        "NetworkPolicy",
        "networking.k8s.io/v1",
        "networkpolicies",
        None,
    ),
    kind("Deployment", "apps/v1", "deployments", TEMPLATE),
    kind("StatefulSet", "apps/v1", "statefulsets", TEMPLATE),
    kind("DaemonSet", "apps/v1", "daemonsets", TEMPLATE),
    kind("Job", "batch/v1", "jobs", TEMPLATE),
    kind(
        "CronJob",
        "batch/v1",
        "cronjobs",
        Some("/spec/jobTemplate/spec/template/spec"),
    ),
    kind(
        "PodDisruptionBudget",
        "policy/v1",
        "poddisruptionbudgets",
        None,
    ),
    kind("Service", "v1", "services", None),
    kind("Ingress", "networking.k8s.io/v1", "ingresses", None),
];

/// The managed kind of that name.
pub fn by_name(kind: &str) -> Option<&'static Managed> {
    MANAGED.iter().find(|m| m.kind == kind)
}

/// The managed kind of an object: both its `kind` and its `apiVersion`.
pub fn of(v: &Value) -> Option<&'static Managed> {
    let field = |k: &str| v.get(k).and_then(Value::as_str);
    by_name(field("kind")?).filter(|m| field("apiVersion") == Some(m.api_version))
}

/// What an object is called; one without a namespace is in `default`, as
/// kubectl has it, when it is of a managed kind (each has one).
pub fn object_ref(v: &Value) -> ObjectRef {
    let text = |p: &str| {
        v.pointer(p)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let mut namespace = text("/metadata/namespace");
    if namespace.is_empty() && of(v).is_some() {
        namespace = "default".to_string();
    }
    ObjectRef {
        kind: text("/kind"),
        namespace,
        name: text("/metadata/name"),
    }
}

/// The API path of a managed object, `None` for another kind or a name the
/// API would refuse: no character of an accepted one means anything in a URL.
pub fn api_path(o: &ObjectRef) -> Option<String> {
    let m = by_name(&o.kind)?;
    Namespace::parse(&o.namespace).ok()?;
    PodName::parse(&o.name).ok()?;
    let base = if m.api_version == "v1" {
        "/api"
    } else {
        "/apis"
    };
    Some(format!(
        "{base}/{}/namespaces/{}/{}/{}",
        m.api_version, o.namespace, m.plural, o.name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_object_is_managed_by_its_kind_and_api() {
        let v = |kind: &str, api: &str| json!({"kind": kind, "apiVersion": api, "metadata": {"name": "a"}});
        assert!(of(&v("Deployment", "apps/v1")).is_some());
        for (kind, api) in [
            ("Deployment", "example.org/v1"),
            ("Namespace", "v1"),
            ("RoleBinding", "rbac.authorization.k8s.io/v1"),
            ("HelmChart", "helm.cattle.io/v1"),
            ("Pod", "v1"),
        ] {
            assert!(of(&v(kind, api)).is_none(), "{kind}");
        }
        assert_eq!(object_ref(&v("Deployment", "apps/v1")).namespace, "default");
        assert_eq!(object_ref(&v("Namespace", "v1")).namespace, "");
    }

    #[test]
    fn a_path_is_made_of_valid_names_only() {
        let o = |kind: &str, namespace: &str, name: &str| ObjectRef {
            kind: kind.into(),
            namespace: namespace.into(),
            name: name.into(),
        };
        assert_eq!(
            api_path(&o("Service", "media", "web")).unwrap(),
            "/api/v1/namespaces/media/services/web"
        );
        assert_eq!(
            api_path(&o("Ingress", "media", "web")).unwrap(),
            "/apis/networking.k8s.io/v1/namespaces/media/ingresses/web"
        );
        for bad in [
            o("Service", "", "web"),
            o("Service", "media", "../secrets/x"),
            o("Service", "media", "web?x=y"),
            o("Node", "media", "web"),
        ] {
            assert_eq!(api_path(&bad), None, "{bad:?}");
        }
    }
}
