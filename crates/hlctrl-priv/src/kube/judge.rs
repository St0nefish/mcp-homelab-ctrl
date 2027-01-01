//! What an object reaches outside its own namespace, as the items the
//! compose judge names too ([`Item`]), and the host paths no pod may mount.
//!
//! An object is judged against the live object it replaces: an item that is
//! running already is the status quo, a [`ItemStatus::New`] one is what the
//! admin is asked about and a tenant is refused. What is not in a list of
//! known fields counts as an item, so a field Kubernetes adds later is asked
//! about, never waved through.

use std::collections::BTreeSet;

use serde_json::Value;

use super::kinds;
use crate::baseline::item::{HostRoots, Item, elevated};
use crate::compose::hostfs::{HostFs, HostFsError};
use crate::path::NormPath;
use crate::policy::is_at_or_beneath;
use crate::proto::docker_ops::{ItemStatus, RenderItem};
use crate::proto::kube_write::{ObjectRef, canonical};
use crate::proto::role::NamespaceKind;

/// Host paths no pod may mount, for any caller: the kernel's interfaces, the
/// state and credentials of what runs containers, and the helper's own files
/// (the same floor the file and compose ops keep). Mounting one, something in
/// it or a directory above it is refused. `/var/run/docker.sock` is not among
/// them, but `/var/run` is above k3s's sockets.
///
/// The cluster refuses the same list to whoever applies a pod
/// (`packaging/k3s/hlctrl-host-paths.yaml`); a test holds the two together.
pub const HOST_PATH_FLOOR: &[&str] = &[
    "/proc",
    "/sys",
    "/boot",
    "/root",
    "/etc/hlctrl",
    "/etc/rancher",
    "/etc/ssh",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/run/hlctrl-priv",
    "/run/k3s",
    "/run/secrets",
    "/var/lib/docker",
    "/var/lib/hlctrl-config",
    "/var/lib/hlctrl-priv",
    "/var/lib/kubelet",
    "/var/lib/rancher",
    "/dev",
];

/// The entry of [`HOST_PATH_FLOOR`] that mounting `path` reaches. `/var/run`
/// is `/run`. A device beneath `/dev` is mounted by GPU and USB workloads, so
/// only the directory itself, or one above it, is refused there.
pub fn host_path_floor(path: &NormPath) -> Option<&'static str> {
    let text = path.to_string();
    let path = match text.strip_prefix("/var/run") {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            NormPath::parse(&format!("/run{rest}")).ok()?
        }
        _ => path.clone(),
    };
    HOST_PATH_FLOOR.iter().copied().find(|f| {
        NormPath::parse(f).is_ok_and(|floor| {
            is_at_or_beneath(&floor, &path) || (*f != "/dev" && is_at_or_beneath(&path, &floor))
        })
    })
}

/// The rule of an item that gives the pods an identity in the cluster.
const SERVICE_ACCOUNT: &str = "kube:service_account";

/// What one object reaches, and the floor paths it mounts.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Judged {
    /// Each item with the rule id a refusal of it carries.
    pub items: BTreeSet<(Item, String)>,
    /// A host path under [`HOST_PATH_FLOOR`], as written, and the entry.
    pub floor: Vec<(String, &'static str)>,
    /// A host path through a symlink that others than root can change, and
    /// where the link is: what the path reaches is theirs to choose.
    pub links: Vec<(String, String)>,
}

impl Judged {
    fn add(&mut self, rule: &str, item: Item) {
        self.items.insert((item, format!("kube:{rule}")));
    }

    fn other(&mut self, rule: &str, path: impl Into<String>, value: &Value) {
        self.add(
            rule,
            Item::UnknownKey {
                path: path.into(),
                value: canonical(value),
            },
        );
    }
}

fn text<'v>(v: &'v Value, pointer: &str) -> &'v str {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn flag(v: &Value, pointer: &str) -> bool {
    v.pointer(pointer).and_then(Value::as_bool) == Some(true)
}

fn list<'v>(v: &'v Value, pointer: &str) -> &'v [Value] {
    v.pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Pod spec fields that reach nothing by themselves, or that [`pod`] reads.
const POD_FIELDS: &[&str] = &[
    "activeDeadlineSeconds",
    "affinity",
    "automountServiceAccountToken",
    "containers",
    "dnsConfig",
    "dnsPolicy",
    "enableServiceLinks",
    "ephemeralContainers",
    "hostAliases",
    "hostIPC",
    "hostNetwork",
    "hostPID",
    "hostname",
    "imagePullSecrets",
    "initContainers",
    "nodeSelector",
    "os",
    "preemptionPolicy",
    "readinessGates",
    "resources",
    "restartPolicy",
    "runtimeClassName",
    "schedulerName",
    "securityContext",
    "serviceAccount",
    "serviceAccountName",
    "setHostnameAsFQDN",
    "shareProcessNamespace",
    "subdomain",
    "terminationGracePeriodSeconds",
    "tolerations",
    "topologySpreadConstraints",
    "volumes",
];

const CONTAINER_FIELDS: &[&str] = &[
    "args",
    "command",
    "env",
    "envFrom",
    "image",
    "imagePullPolicy",
    "lifecycle",
    "livenessProbe",
    "name",
    "ports",
    "readinessProbe",
    "resizePolicy",
    "resources",
    "restartPolicy",
    "securityContext",
    "startupProbe",
    "stdin",
    "stdinOnce",
    "terminationMessagePath",
    "terminationMessagePolicy",
    "tty",
    "volumeMounts",
    "workingDir",
];

const SECURITY_FIELDS: &[&str] = &[
    "allowPrivilegeEscalation",
    "appArmorProfile",
    "capabilities",
    "fsGroup",
    "fsGroupChangePolicy",
    "privileged",
    "procMount",
    "readOnlyRootFilesystem",
    "runAsGroup",
    "runAsNonRoot",
    "runAsUser",
    "seccompProfile",
    "supplementalGroups",
    "supplementalGroupsPolicy",
];

/// Volumes that hold nothing of the host or of another namespace.
const OWN_VOLUMES: &[&str] = &[
    "configMap",
    "downwardAPI",
    "emptyDir",
    "persistentVolumeClaim",
    "secret",
];

/// The fields of `v` outside `known`.
fn unknown(j: &mut Judged, v: &Value, known: &[&str], at: &str) {
    for (k, v) in v.as_object().into_iter().flatten() {
        // `false`, `""` and `[]` are how a field is left unset.
        let unset = match v {
            Value::Null => true,
            Value::Bool(b) => !b,
            Value::String(s) => s.is_empty(),
            Value::Array(a) => a.is_empty(),
            Value::Object(o) => o.is_empty(),
            Value::Number(_) => false,
        };
        if !known.contains(&k.as_str()) && !unset {
            j.other("field", format!("{at}.{k}"), v);
        }
    }
}

/// The confinement a `securityContext` (a pod's or a container's) takes off.
fn security(j: &mut Judged, c: &Value, at: &str) {
    for (k, pointer) in [
        ("seccomp", "/seccompProfile/type"),
        ("apparmor", "/appArmorProfile/type"),
    ] {
        if text(c, pointer) == "Unconfined" {
            j.add(
                "security_context",
                Item::SecurityOpt {
                    opt: format!("{k}=unconfined"),
                },
            );
        }
    }
    let mount = text(c, "/procMount");
    if !mount.is_empty() && mount != "Default" {
        j.add(
            "security_context",
            Item::SecurityOpt {
                opt: format!("procMount={mount}"),
            },
        );
    }
    if flag(c, "/privileged") {
        j.add("privileged", Item::Privileged);
    }
    for cap in list(c, "/capabilities/add") {
        j.add(
            "capability",
            Item::Cap {
                name: cap.as_str().unwrap_or_default().to_string(),
            },
        );
    }
    unknown(j, c, SECURITY_FIELDS, &format!("{at}securityContext"));
}

/// Whether some container mounts the volume `name` writable.
fn writable(spec: &Value, name: &str) -> bool {
    ["/initContainers", "/containers", "/ephemeralContainers"]
        .into_iter()
        .flat_map(|p| list(spec, p))
        .flat_map(|c| list(c, "/volumeMounts"))
        .any(|m| text(m, "/name") == name && !flag(m, "/readOnly"))
}

fn host_path(j: &mut Judged, written: &str, rw: bool, host: &dyn HostFs) {
    let lexical = NormPath::parse(written).ok();
    // What the kubelet mounts is where the links lead.
    let real = match lexical.as_ref().map(|p| host.canonicalize(p)) {
        Some(Ok(c)) => Some(c.real),
        Some(Err(HostFsError::Symlink { at })) => {
            j.links.push((written.to_string(), at));
            None
        }
        _ => None,
    };
    for p in [&lexical, &real].into_iter().flatten() {
        if let Some(floor) = host_path_floor(p) {
            j.floor.push((written.to_string(), floor));
            break;
        }
    }
    let source = match (&lexical, real) {
        (Some(_), Some(real)) => real.to_string(),
        _ => written.to_string(),
    };
    j.add("host_path", Item::Bind { source, rw });
}

fn pod(j: &mut Judged, spec: &Value, host: &dyn HostFs) {
    if flag(spec, "/hostNetwork") {
        j.add(
            "host_network",
            Item::HostNetwork {
                mode: "host".to_string(),
            },
        );
    }
    for (pointer, namespace) in [
        ("/hostPID", NamespaceKind::Pid),
        ("/hostIPC", NamespaceKind::Ipc),
    ] {
        if flag(spec, pointer) {
            j.add(
                "host_namespace",
                Item::Namespace {
                    namespace,
                    target: "host".to_string(),
                },
            );
        }
    }
    let class = text(spec, "/runtimeClassName");
    if !class.is_empty() {
        j.add(
            "runtime_class",
            Item::Gpu {
                runtime: Some(class.to_string()),
            },
        );
    }
    let account = text(spec, "/serviceAccountName");
    if !account.is_empty() && account != "default" {
        j.other(
            "service_account",
            "serviceAccountName",
            &Value::String(account.to_string()),
        );
    }
    unknown(j, spec, POD_FIELDS, "pod");
    if let Some(c) = spec.get("securityContext") {
        security(j, c, "pod.");
    }
    for v in list(spec, "/volumes") {
        let name = text(v, "/name");
        for (kind, source) in v.as_object().into_iter().flatten() {
            match kind.as_str() {
                "name" => {}
                "hostPath" => {
                    host_path(j, text(source, "/path"), writable(spec, name), host);
                }
                "projected" => {
                    for s in list(source, "/sources") {
                        for (k, s) in s.as_object().into_iter().flatten() {
                            if !["configMap", "downwardAPI", "secret"].contains(&k.as_str()) {
                                j.other("volume", format!("volumes.projected.{k}"), s);
                            }
                        }
                    }
                }
                k if OWN_VOLUMES.contains(&k) => {}
                k => j.other("volume", format!("volumes.{k}"), source),
            }
        }
    }
    for (key, pointer) in [
        ("initContainers", "/initContainers"),
        ("containers", "/containers"),
        ("ephemeralContainers", "/ephemeralContainers"),
    ] {
        for c in list(spec, pointer) {
            unknown(j, c, CONTAINER_FIELDS, key);
            if let Some(s) = c.get("securityContext") {
                security(j, s, "");
            }
            for p in list(c, "/ports") {
                if let Some(port) = p.get("hostPort").filter(|p| p.as_u64() != Some(0)) {
                    j.other("host_port", "hostPort", port);
                }
            }
            for m in list(c, "/volumeMounts") {
                let mode = text(m, "/mountPropagation");
                if !mode.is_empty() && mode != "None" {
                    j.other(
                        "volume",
                        format!("mountPropagation.{mode}"),
                        &m["mountPath"],
                    );
                }
            }
            for section in ["/resources/limits", "/resources/requests"] {
                for k in c
                    .pointer(section)
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                    .map(|(k, _)| k)
                {
                    let plain = ["cpu", "memory", "ephemeral-storage"].contains(&k.as_str())
                        || k.starts_with("hugepages-");
                    if !plain {
                        j.add("device", Item::Device { name: k.clone() });
                    }
                }
            }
        }
    }
}

/// What a claim's spec says of which volume it takes. Without any of it the
/// claim gets a new volume of the cluster's default class; with it, a volume
/// that is there already, the host directory another one is made of included.
fn claim(j: &mut Judged, spec: &Value) {
    for k in [
        "volumeName",
        "selector",
        "storageClassName",
        "dataSource",
        "dataSourceRef",
        "volumeAttributesClassName",
    ] {
        if let Some(x) = spec.get(k).filter(|x| !x.is_null()) {
            j.other("volume", format!("claim.{k}"), x);
        }
    }
}

/// `then`, what the API would leave of the manifest `v`, without what the API
/// chose by itself: a claim's default class, and a port of the node it drew,
/// which is another one each time it is asked.
pub fn chosen(v: &Value, then: &Value) -> Value {
    let mut out = then.clone();
    let kind = kinds::of(v).map(|k| k.kind);
    if kind == Some("PersistentVolumeClaim")
        && v.pointer("/spec/storageClassName").is_none()
        && let Some(s) = out.pointer_mut("/spec").and_then(Value::as_object_mut)
    {
        s.remove("storageClassName");
    }
    if kind == Some("Service") {
        let same = |a: &Value, b: &Value| {
            let proto = |p: &Value| match text(p, "/protocol") {
                "" => "TCP".to_string(),
                t => t.to_string(),
            };
            a["port"] == b["port"] && proto(a) == proto(b)
        };
        let written = list(v, "/spec/ports");
        for p in out
            .pointer_mut("/spec/ports")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            let named = written
                .iter()
                .any(|w| same(w, p) && w.get("nodePort").is_some());
            if let Some(p) = p.as_object_mut().filter(|_| !named) {
                p.remove("nodePort");
            }
        }
    }
    out
}

/// The claims a StatefulSet's controller deletes when `v`, as it runs, goes
/// to `to` pods, or away (`None`).
pub fn claims_lost(v: &Value, to: Option<u64>) -> Vec<ObjectRef> {
    let when = if to.is_some() {
        "whenScaled"
    } else {
        "whenDeleted"
    };
    if kinds::of(v).map(|k| k.kind) != Some("StatefulSet")
        || text(
            v,
            &format!("/spec/persistentVolumeClaimRetentionPolicy/{when}"),
        ) != "Delete"
    {
        return Vec::new();
    }
    let o = kinds::object_ref(v);
    let first = v
        .pointer("/spec/ordinals/start")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let pods = v
        .pointer("/spec/replicas")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    (to.unwrap_or(0)..pods)
        .flat_map(|i| {
            list(v, "/spec/volumeClaimTemplates").iter().map({
                let o = &o;
                move |c| ObjectRef {
                    kind: "PersistentVolumeClaim".to_string(),
                    namespace: o.namespace.clone(),
                    name: format!("{}-{}-{}", text(c, "/metadata/name"), o.name, first + i),
                }
            })
        })
        .collect()
}

/// The ConfigMaps and Secrets the pods of `spec` read, as (kind, name).
pub fn reads(spec: &Value) -> BTreeSet<(&'static str, String)> {
    fn add(out: &mut BTreeSet<(&'static str, String)>, kind: &'static str, name: &Value) {
        if let Some(n) = name.as_str() {
            out.insert((kind, n.to_string()));
        }
    }
    let (map, secret) = ("ConfigMap", "Secret");
    let mut out = BTreeSet::new();
    for v in list(spec, "/volumes") {
        add(&mut out, map, &v["configMap"]["name"]);
        add(&mut out, secret, &v["secret"]["secretName"]);
        for s in list(v, "/projected/sources") {
            add(&mut out, map, &s["configMap"]["name"]);
            add(&mut out, secret, &s["secret"]["name"]);
        }
    }
    for c in ["/initContainers", "/containers", "/ephemeralContainers"]
        .into_iter()
        .flat_map(|p| list(spec, p))
    {
        for e in list(c, "/envFrom") {
            add(&mut out, map, &e["configMapRef"]["name"]);
            add(&mut out, secret, &e["secretRef"]["name"]);
        }
        for e in list(c, "/env") {
            add(&mut out, map, &e["valueFrom"]["configMapKeyRef"]["name"]);
            add(&mut out, secret, &e["valueFrom"]["secretKeyRef"]["name"]);
        }
    }
    out
}

/// What `v`, an object of a managed kind, reaches outside its namespace.
pub fn judge(v: &Value, host: &dyn HostFs) -> Judged {
    let mut j = Judged::default();
    let Some(kind) = kinds::of(v) else {
        return j;
    };
    if let Some(spec) = kind.pod_spec.and_then(|p| v.pointer(p)) {
        pod(&mut j, spec, host);
        let template = kind
            .pod_spec
            .and_then(|p| p.strip_suffix("/spec"))
            .and_then(|p| v.pointer(&format!("{p}/metadata/annotations")));
        for (k, v) in template.and_then(Value::as_object).into_iter().flatten() {
            if k.starts_with("container.apparmor.security.beta.kubernetes.io/")
                && v.as_str() != Some("runtime/default")
            {
                j.add(
                    "security_context",
                    Item::SecurityOpt {
                        opt: format!("apparmor={}", v.as_str().unwrap_or_default()),
                    },
                );
            }
        }
    }
    match kind.kind {
        "Secret" => {
            let t = text(v, "/type");
            if t.starts_with("kubernetes.io/service-account-token") {
                j.other("service_account", "secret.type", &v["type"]);
            }
        }
        "Service" => {
            let t = text(v, "/spec/type");
            if !t.is_empty() && t != "ClusterIP" {
                j.other("service_exposed", "service.type", &v["spec"]["type"]);
                // Each port is one of the node's.
                for p in list(v, "/spec/ports") {
                    let proto = match text(p, "/protocol") {
                        "" => "TCP",
                        t => t,
                    };
                    let port = Value::String(format!("{}/{proto}", canonical(&p["port"])));
                    j.other("service_exposed", "service.port", &port);
                    if let Some(n) = p.get("nodePort").filter(|n| n.as_u64() != Some(0)) {
                        j.other("service_exposed", "service.nodePort", n);
                    }
                }
                // Taking a limit away is an item too.
                let from = match v.pointer("/spec/loadBalancerSourceRanges") {
                    Some(r) if !list(v, "/spec/loadBalancerSourceRanges").is_empty() => r.clone(),
                    _ => Value::String("any".to_string()),
                };
                j.other("service_exposed", "service.from", &from);
            }
            for (k, p) in [
                ("externalIPs", "/spec/externalIPs"),
                ("externalName", "/spec/externalName"),
            ] {
                if let Some(x) = v.pointer(p) {
                    j.other("service_exposed", format!("service.{k}"), x);
                }
            }
        }
        "Ingress" => {
            let rules = list(v, "/spec/rules");
            for r in rules {
                let host = match text(r, "/host") {
                    "" => "*",
                    h => h,
                };
                j.other("ingress", "ingress.host", &Value::String(host.to_string()));
            }
            if let Some(b) = v.pointer("/spec/defaultBackend") {
                j.other("ingress", "ingress.defaultBackend", b);
            }
            for (k, a) in v
                .pointer("/metadata/annotations")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                // kubectl's own; any other steers the ingress controller.
                if !k.starts_with("kubectl.kubernetes.io/") {
                    j.other("ingress", format!("ingress.annotations.{k}"), a);
                }
            }
        }
        // What may reach the pods, whole: any change of it is a new item.
        "NetworkPolicy" => j.other("network_policy", "networkPolicy", &v["spec"]),
        "PersistentVolumeClaim" => claim(&mut j, &v["spec"]),
        "StatefulSet" => {
            for c in list(v, "/spec/volumeClaimTemplates") {
                claim(&mut j, &c["spec"]);
            }
            // The claims, and the data in them, go with the pods.
            for when in ["whenDeleted", "whenScaled"] {
                let p = format!("/spec/persistentVolumeClaimRetentionPolicy/{when}");
                if text(v, &p) == "Delete" {
                    j.other(
                        "claim_deletion",
                        format!("claims.{when}"),
                        &Value::String("Delete".to_string()),
                    );
                }
            }
        }
        _ => {}
    }
    j
}

/// The items of `new` as a diff reports them: [`ItemStatus::InBaseline`] when
/// `live`, the object it replaces, has them, else [`ItemStatus::New`]. A path
/// mounted writable covers the same one read-only.
///
/// With `pinned`, a live item that is root-equivalent, or an identity in the
/// cluster, does not count as the status quo: for a tenant that changes the pods of a workload holding one, who
/// would otherwise run a command of its choosing with that reach.
pub fn items(
    label: &str,
    new: &Judged,
    live: Option<&Judged>,
    roots: &HostRoots,
    pinned: bool,
) -> Vec<RenderItem> {
    let all: BTreeSet<Item> = new.items.iter().map(|(i, _)| i.clone()).collect();
    let held = |i: &Item| {
        live.is_some_and(|l| {
            l.items.iter().any(|(x, _)| {
                x == i
                    || matches!((x, i), (Item::Bind { source: a, rw: true },
                                         Item::Bind { source: b, .. }) if a == b)
            })
        })
    };
    new.items
        .iter()
        .map(|(item, rule)| {
            let elevated = elevated(item, &all, roots);
            let reach = elevated || rule == SERVICE_ACCOUNT;
            RenderItem {
                service: Some(label.to_string()),
                status: if held(item) && !(pinned && reach) {
                    ItemStatus::InBaseline
                } else {
                    ItemStatus::New
                },
                item: item.clone(),
                elevated,
                rule: rule.clone(),
            }
        })
        .collect()
}

/// Who the cluster's role bindings give rights to, of the service accounts.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bound {
    /// (namespace, account).
    accounts: BTreeSet<(String, String)>,
    /// Every account of these namespaces.
    namespaces: BTreeSet<String>,
    /// Every account there is, or it is not known which.
    all: bool,
}

/// The cluster roles that Kubernetes gives every account, which tell it about
/// itself and the API alone.
const EVERYBODYS_ROLES: &[&str] = &[
    "system:basic-user",
    "system:discovery",
    "system:public-info-viewer",
    "system:service-account-issuer-discovery",
];

impl Bound {
    /// When the bindings could not be read: nobody is known to have no rights.
    pub fn unknown() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    /// From the items of the RoleBindings and ClusterRoleBindings.
    pub fn of<'v>(bindings: impl Iterator<Item = &'v Value>) -> Self {
        let mut out = Self::default();
        for b in bindings {
            if EVERYBODYS_ROLES.contains(&text(b, "/roleRef/name")) {
                continue;
            }
            for s in list(b, "/subjects") {
                let name = text(s, "/name");
                match text(s, "/kind") {
                    "ServiceAccount" => {
                        out.accounts
                            .insert((text(s, "/namespace").to_string(), name.to_string()));
                    }
                    "Group"
                        if matches!(name, "system:serviceaccounts" | "system:authenticated") =>
                    {
                        out.all = true;
                    }
                    "Group" => {
                        if let Some(ns) = name.strip_prefix("system:serviceaccounts:") {
                            out.namespaces.insert(ns.to_string());
                        }
                    }
                    "User" => {
                        if let Some((ns, a)) = name
                            .strip_prefix("system:serviceaccount:")
                            .and_then(|r| r.split_once(':'))
                        {
                            out.accounts.insert((ns.to_string(), a.to_string()));
                        }
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// Whether the pods of `spec` get the token of their namespace's
    /// `default` account, and it has rights. Another account is an item
    /// whatever it may do.
    fn default_account(&self, namespace: &str, spec: &Value) -> bool {
        let none = spec.pointer("/automountServiceAccountToken") == Some(&Value::Bool(false));
        let account = text(spec, "/serviceAccountName");
        !none
            && matches!(account, "" | "default")
            && (self.all
                || self.namespaces.contains(namespace)
                || self
                    .accounts
                    .contains(&(namespace.to_string(), "default".to_string())))
    }
}

/// [`judge`], with the identity the pods of `v` get without naming one.
pub fn judge_bound(v: &Value, host: &dyn HostFs, bound: &Bound) -> Judged {
    let mut j = judge(v, host);
    let spec = kinds::of(v)
        .and_then(|k| k.pod_spec)
        .and_then(|p| v.pointer(p));
    if spec.is_some_and(|s| bound.default_account(&kinds::object_ref(v).namespace, s)) {
        j.other(
            "service_account",
            "serviceAccountName",
            &Value::String("default".to_string()),
        );
    }
    j
}

/// The host paths that pods mount, each as it is written and where it leads.
#[derive(Debug, Default)]
pub struct Mounted(Vec<NormPath>);

/// The host paths of the pod spec `spec`, and whether each is mounted writable.
fn host_paths(spec: &Value, host: &dyn HostFs) -> Vec<(NormPath, bool)> {
    let mut out = Vec::new();
    for v in list(spec, "/volumes") {
        let Ok(written) = NormPath::parse(text(v, "/hostPath/path")) else {
            continue;
        };
        let rw = writable(spec, text(v, "/name"));
        if let Ok(c) = host.canonicalize(&written)
            && c.real != written
        {
            out.push((c.real, rw));
        }
        out.push((written, rw));
    }
    out
}

impl Mounted {
    /// Of the pod specs `specs`.
    pub fn of<'v>(specs: impl Iterator<Item = &'v Value>, host: &dyn HostFs) -> Self {
        Self(
            specs
                .flat_map(|s| host_paths(s, host))
                .map(|(p, _)| p)
                .collect(),
        )
    }

    /// The writable host path of `spec` that a path of these lies strictly
    /// beneath. The kubelet looks a path up again whenever it starts a
    /// container, one of a pod that is there already included, so a command in
    /// such a pod could put a link in its place and choose what is mounted.
    pub fn written_above(&self, spec: &Value, host: &dyn HostFs) -> Option<NormPath> {
        host_paths(spec, host)
            .into_iter()
            .filter(|(_, rw)| *rw)
            .map(|(q, _)| q)
            .find(|q| {
                self.0
                    .iter()
                    .any(|p| p.depth() > q.depth() && p.components().starts_with(q.components()))
            })
    }
}

/// Whether a command run in a pod of this spec, in `namespace`, reaches past
/// it: a root-equivalent item, a path of the floor, one through a link others
/// can change, a writable one above what a pod mounts (`mounted`, when it is
/// known), or an identity in the cluster.
pub fn reaches_out(
    spec: &Value,
    namespace: &str,
    bound: &Bound,
    host: &dyn HostFs,
    roots: &HostRoots,
    mounted: Option<&Mounted>,
) -> bool {
    let mut j = Judged::default();
    pod(&mut j, spec, host);
    let all: BTreeSet<Item> = j.items.iter().map(|(i, _)| i.clone()).collect();
    !j.floor.is_empty()
        || !j.links.is_empty()
        || bound.default_account(namespace, spec)
        || mounted.is_some_and(|m| m.written_above(spec, host).is_some())
        || j.items
            .iter()
            .any(|(i, rule)| rule == SERVICE_ACCOUNT || elevated(i, &all, roots))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the cluster refuses of itself is what the helper refuses.
    #[test]
    fn the_admission_policy_has_the_same_floor() {
        let policy = include_str!("../../../../packaging/k3s/hlctrl-host-paths.yaml");
        let list = policy
            .split_once("- name: floor")
            .and_then(|(_, r)| r.split_once('['))
            .and_then(|(_, r)| r.split_once(']'))
            .expect("the floor variable")
            .0;
        let mut cluster: Vec<&str> = list
            .split(',')
            .map(|f| f.trim().trim_matches('\'').trim_end_matches('/'))
            .collect();
        cluster.sort_unstable();
        let mut helper = HOST_PATH_FLOOR.to_vec();
        helper.sort_unstable();
        assert_eq!(cluster, helper);
    }
    use crate::compose::hostfs::RealHostFs;
    use serde_json::json;

    fn deployment(spec: Value) -> Value {
        json!({"apiVersion": "apps/v1", "kind": "Deployment",
               "metadata": {"name": "web", "namespace": "media"},
               "spec": {"template": {"spec": spec}}})
    }

    fn rules(v: &Value) -> Vec<String> {
        judge(v, &RealHostFs)
            .items
            .into_iter()
            .map(|(_, r)| r)
            .collect()
    }

    #[test]
    fn a_plain_workload_reaches_nothing() {
        let v = deployment(json!({
            "containers": [{"name": "web", "image": "web", "ports": [{"containerPort": 80}],
                "resources": {"limits": {"memory": "1Gi", "cpu": "1"}},
                "securityContext": {"runAsUser": 1000, "capabilities": {"drop": ["ALL"]}},
                "volumeMounts": [{"name": "c", "mountPath": "/c"}]}],
            "volumes": [{"name": "c", "configMap": {"name": "c"}}, {"name": "t", "emptyDir": {}}],
            "automountServiceAccountToken": false, "serviceAccountName": "default",
            "hostNetwork": false}));
        assert_eq!(rules(&v), Vec::<String>::new());
    }

    /// Each way out of a pod is an item, a field not known here included.
    #[test]
    fn each_way_out_is_an_item() {
        let c = |extra: Value| {
            let mut c = json!({"name": "web", "image": "web"});
            for (k, v) in extra.as_object().unwrap() {
                c[k] = v.clone();
            }
            json!({"containers": [c]})
        };
        for (spec, rule) in [
            (json!({"hostNetwork": true}), "kube:host_network"),
            (json!({"hostPID": true}), "kube:host_namespace"),
            (json!({"hostIPC": true}), "kube:host_namespace"),
            (json!({"runtimeClassName": "nvidia"}), "kube:runtime_class"),
            (json!({"serviceAccountName": "ops"}), "kube:service_account"),
            (json!({"nodeName": "box4"}), "kube:field"),
            (json!({"someNewField": {"a": 1}}), "kube:field"),
            (
                json!({"volumes": [{"name": "v", "nfs": {"path": "/x"}}]}),
                "kube:volume",
            ),
            (
                json!({"volumes": [{"name": "v", "projected": {"sources": [
                    {"serviceAccountToken": {"path": "t"}}]}}]}),
                "kube:volume",
            ),
            (
                json!({"volumes": [{"name": "v", "hostPath": {"path": "/srv/x"}}]}),
                "kube:host_path",
            ),
            (
                c(json!({"securityContext": {"privileged": true}})),
                "kube:privileged",
            ),
            (
                c(json!({"securityContext": {"capabilities": {"add": ["NET_ADMIN"]}}})),
                "kube:capability",
            ),
            (
                c(json!({"securityContext": {"seccompProfile": {"type": "Unconfined"}}})),
                "kube:security_context",
            ),
            (
                c(json!({"securityContext": {"procMount": "Unmasked"}})),
                "kube:security_context",
            ),
            (
                c(json!({"securityContext": {"windowsOptions": {"a": 1}}})),
                "kube:field",
            ),
            (c(json!({"ports": [{"hostPort": 80}]})), "kube:host_port"),
            (c(json!({"volumeDevices": [{"name": "d"}]})), "kube:field"),
            (
                c(json!({"resources": {"limits": {"example.org/gpu": 1}}})),
                "kube:device",
            ),
            (
                c(json!({"volumeMounts": [{"name": "v", "mountPath": "/v",
                    "mountPropagation": "Bidirectional"}]})),
                "kube:volume",
            ),
        ] {
            assert_eq!(rules(&deployment(spec.clone())), [rule], "{spec}");
        }
    }

    #[test]
    fn what_exposes_or_guards_the_pods_is_an_item() {
        let o = |kind: &str, api: &str, rest: Value| {
            let mut v = json!({"kind": kind, "apiVersion": api, "metadata": {"name": "a"}});
            for (k, x) in rest.as_object().unwrap() {
                v[k] = x.clone();
            }
            v
        };
        let net = "networking.k8s.io/v1";
        for (v, rule) in [
            (
                o(
                    "Service",
                    "v1",
                    json!({"spec": {"externalIPs": ["192.0.2.1"]}}),
                ),
                "kube:service_exposed",
            ),
            (
                o(
                    "Ingress",
                    net,
                    json!({"spec": {"rules": [{"host": "a.b"}]}}),
                ),
                "kube:ingress",
            ),
            (
                o("Ingress", net, json!({"spec": {"rules": [{}]}})),
                "kube:ingress",
            ),
            (
                o("NetworkPolicy", net, json!({"spec": {"podSelector": {}}})),
                "kube:network_policy",
            ),
            (
                o(
                    "Secret",
                    "v1",
                    json!({"type": "kubernetes.io/service-account-token"}),
                ),
                "kube:service_account",
            ),
        ] {
            assert_eq!(rules(&v), [rule], "{v}");
        }
        assert!(rules(&o("Service", "v1", json!({"spec": {"type": "ClusterIP"}}))).is_empty());
        assert!(rules(&o("Secret", "v1", json!({"type": "Opaque"}))).is_empty());
    }

    #[test]
    fn the_host_path_floor() {
        let hit = |p: &str| host_path_floor(&NormPath::parse(p).unwrap());
        for p in [
            "/",
            "/etc",
            "/var",
            "/var/lib",
            "/run",
            "/var/run",
            "/proc",
            "/proc/1",
            "/sys/fs",
            "/dev",
            "/root/x",
            "/var/lib/rancher/k3s/server",
            "/var/lib/docker/volumes/x",
            "/run/k3s/containerd/containerd.sock",
            "/var/run/k3s/x",
            "/etc/ssh/keys",
            "/boot",
        ] {
            assert!(hit(p).is_some(), "{p}");
        }
        for p in [
            "/srv/data",
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/dev/dri",
            "/etc/localtime",
            "/home/u",
            "/mnt/media",
            "/var/log",
            "/rootfs",
            "/devices",
            "/var/running",
        ] {
            assert_eq!(hit(p), None, "{p}");
        }
    }

    /// Which volume a claim takes is an item, in a StatefulSet's template too,
    /// unless the API chose it.
    #[test]
    fn a_claim_on_a_certain_volume_is_an_item() {
        let claim = |spec: Value| {
            json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
                                         "metadata": {"name": "a"}, "spec": spec})
        };
        let set = |spec: Value| {
            json!({"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": {"name": "a"},
                   "spec": {"volumeClaimTemplates": [{"metadata": {"name": "d"}, "spec": spec}]}})
        };
        for spec in [
            json!({"volumeName": "pv1"}),
            json!({"selector": {"matchLabels": {"a": "b"}}}),
            json!({"storageClassName": ""}),
            json!({"dataSource": {"kind": "PersistentVolumeClaim", "name": "b"}}),
            json!({"dataSourceRef": {"kind": "X", "name": "b"}}),
        ] {
            assert_eq!(rules(&claim(spec.clone())), ["kube:volume"], "{spec}");
            assert_eq!(rules(&set(spec.clone())), ["kube:volume"], "{spec}");
        }
        let plain = json!({"accessModes": ["ReadWriteOnce"]});
        assert!(rules(&claim(plain.clone())).is_empty());
        let then = claim(json!({"accessModes": ["ReadWriteOnce"], "storageClassName": "local"}));
        assert!(rules(&chosen(&claim(plain), &then)).is_empty());
        assert_eq!(rules(&chosen(&then, &then)), ["kube:volume"]);
    }

    #[test]
    fn a_new_port_of_the_node_is_an_item_and_a_drawn_one_is_not() {
        let svc = |ports: Value| {
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "a"},
                   "spec": {"type": "LoadBalancer", "ports": ports}})
        };
        let roots = HostRoots::new([]);
        let new = |v: &Value, live: &Value| -> Vec<String> {
            let j = |v| judge(v, &RealHostFs);
            items("x", &j(v), Some(&j(live)), &roots, false)
                .into_iter()
                .filter(|i| i.status == ItemStatus::New)
                .map(|i| format!("{:?}", i.item))
                .collect()
        };
        let one = svc(json!([{"port": 80}]));
        assert!(new(&one, &one).is_empty());
        let two = svc(json!([{"port": 80}, {"port": 443}]));
        assert_eq!(new(&two, &one).len(), 1);
        let drawn = svc(json!([{"port": 80, "protocol": "TCP", "nodePort": 30123}]));
        assert!(new(&chosen(&one, &drawn), &one).is_empty());
        assert_eq!(new(&chosen(&drawn, &drawn), &one).len(), 1);
        let mut limited = one.clone();
        limited["spec"]["loadBalancerSourceRanges"] = json!(["192.0.2.0/24"]);
        assert_eq!(new(&one, &limited).len(), 1);
    }

    #[test]
    fn claims_go_with_a_statefulset_that_says_so() {
        let mut v = json!({"apiVersion": "apps/v1", "kind": "StatefulSet",
            "metadata": {"name": "db", "namespace": "media"},
            "spec": {"replicas": 3, "volumeClaimTemplates": [{"metadata": {"name": "d"}}]}});
        assert!(claims_lost(&v, Some(0)).is_empty() && claims_lost(&v, None).is_empty());
        v["spec"]["persistentVolumeClaimRetentionPolicy"] =
            json!({"whenScaled": "Delete", "whenDeleted": "Retain"});
        assert_eq!(rules(&v), ["kube:claim_deletion"]);
        let lost: Vec<String> = claims_lost(&v, Some(1))
            .into_iter()
            .map(|o| o.name)
            .collect();
        assert_eq!(lost, ["d-db-1", "d-db-2"]);
        assert!(claims_lost(&v, None).is_empty() && claims_lost(&v, Some(3)).is_empty());
    }

    /// A link somebody else can change is not followed, and is said.
    #[test]
    fn a_link_that_others_can_change_is_told() {
        struct Linked;
        impl HostFs for Linked {
            fn canonicalize(
                &self,
                _: &NormPath,
            ) -> Result<crate::compose::hostfs::Canonical, HostFsError> {
                Err(HostFsError::Symlink {
                    at: "/srv/x".to_string(),
                })
            }
            fn has_secrets_dir(&self, _: &NormPath) -> Result<bool, HostFsError> {
                Ok(false)
            }
            fn scan_secrets_dirs(
                &self,
                _: &NormPath,
                _: &[NormPath],
            ) -> Result<crate::compose::hostfs::Scan, HostFsError> {
                Ok(crate::compose::hostfs::Scan::Clean)
            }
        }
        let v = deployment(json!({"volumes": [{"name": "v", "hostPath": {"path": "/srv/x/y"}}]}));
        assert_eq!(
            judge(&v, &Linked).links,
            [("/srv/x/y".to_string(), "/srv/x".to_string())]
        );
    }

    /// A writable mount above another one, in whichever pod that is.
    #[test]
    fn a_mount_above_another_is_found() {
        let at = |path: &str, read_only: bool| {
            json!({"volumes": [{"name": "v", "hostPath": {"path": path}}],
                   "containers": [{"volumeMounts": [{"name": "v", "readOnly": read_only}]}]})
        };
        let inner = at("/srv/none/a/b", true);
        let mounted = Mounted::of([&inner].into_iter(), &RealHostFs);
        for (spec, above) in [
            (at("/srv/none/a", false), true),
            (at("/srv/none/a", true), false),
            (at("/srv/none/a/b", false), false),
            (at("/srv/none/a/bc", false), false),
            (at("/srv/none/a/b/c", false), false),
            (json!({}), false),
        ] {
            let got = mounted.written_above(&spec, &RealHostFs);
            assert_eq!(got.is_some(), above, "{spec}");
            let roots = HostRoots::new([NormPath::parse("/srv").unwrap()]);
            let b = Bound::default();
            let out = |m| reaches_out(&spec, "media", &b, &RealHostFs, &roots, m);
            assert_eq!((out(Some(&mounted)), out(None)), (above, false), "{spec}");
        }
    }

    /// The namespace's own account counts when something gives it rights.
    #[test]
    fn a_default_account_with_rights_is_an_identity() {
        let roots = HostRoots::new([]);
        let to = |role: &str, s: Value| json!({"roleRef": {"name": role}, "subjects": [s]});
        let out =
            |b: &Bound, spec: Value| reaches_out(&spec, "media", b, &RealHostFs, &roots, None);
        let group = |n: &str| json!({"kind": "Group", "name": n});
        for s in [
            json!({"kind": "ServiceAccount", "namespace": "media", "name": "default"}),
            json!({"kind": "User", "name": "system:serviceaccount:media:default"}),
            group("system:serviceaccounts:media"),
            group("system:serviceaccounts"),
            group("system:authenticated"),
        ] {
            let b = Bound::of([to("edit", s.clone())].iter());
            assert!(out(&b, json!({})), "{s}");
            assert!(!out(&b, json!({"automountServiceAccountToken": false})));
            let v = deployment(json!({}));
            assert_eq!(judge_bound(&v, &RealHostFs, &b).items.len(), 1);
        }
        for b in [
            to("system:discovery", group("system:authenticated")),
            to("edit", group("system:serviceaccounts:other")),
            to(
                "edit",
                json!({"kind": "ServiceAccount", "namespace": "media", "name": "ops"}),
            ),
        ] {
            assert!(!out(&Bound::of([b.clone()].iter()), json!({})), "{b}");
        }
        assert!(out(&Bound::unknown(), json!({})));
    }

    #[test]
    fn what_a_pod_reads_is_found_wherever_it_is_named() {
        let got = reads(&json!({
            "volumes": [{"configMap": {"name": "a"}}, {"secret": {"secretName": "b"}},
                {"projected": {"sources": [{"configMap": {"name": "c"}},
                                           {"secret": {"name": "d"}}]}}],
            "initContainers": [{"envFrom": [{"configMapRef": {"name": "e"}},
                                            {"secretRef": {"name": "f"}}]}],
            "containers": [{"env": [{"name": "X", "value": "1"},
                {"name": "Y", "valueFrom": {"configMapKeyRef": {"name": "g"}}},
                {"name": "Z", "valueFrom": {"secretKeyRef": {"name": "h"}}}]}]}));
        let names: Vec<&str> = got.iter().map(|(_, n)| n.as_str()).collect();
        assert_eq!(names, ["a", "c", "e", "g", "b", "d", "f", "h"]);
    }

    /// What runs already is the status quo, for a tenant too, unless it
    /// changes what runs with that reach.
    #[test]
    fn live_items_are_the_status_quo() {
        let roots = HostRoots::new([NormPath::parse("/srv").unwrap()]);
        let with = |path: &str, read_only: bool| {
            judge(
                &deployment(json!({
                    "containers": [{"name": "a", "volumeMounts":
                        [{"name": "v", "mountPath": "/v", "readOnly": read_only}]}],
                    "volumes": [{"name": "v", "hostPath": {"path": path}}]})),
                &RealHostFs,
            )
        };
        let status = |new: &Judged, live: &Judged, pinned| {
            items("x", new, Some(live), &roots, pinned)[0].status
        };
        let (rw, ro) = (with("/srv/a", false), with("/srv/a", true));
        assert_eq!(status(&ro, &rw, true), ItemStatus::InBaseline);
        assert_eq!(status(&rw, &ro, false), ItemStatus::New);
        assert_eq!(
            items("x", &rw, None, &roots, false)[0].status,
            ItemStatus::New
        );
        let sock = with("/var/run/docker.sock", false);
        assert_eq!(status(&sock, &sock, false), ItemStatus::InBaseline);
        assert_eq!(status(&sock, &sock, true), ItemStatus::New);
    }
}
