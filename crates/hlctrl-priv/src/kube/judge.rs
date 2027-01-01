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
use crate::compose::hostfs::HostFs;
use crate::path::NormPath;
use crate::policy::is_at_or_beneath;
use crate::proto::docker_ops::{ItemStatus, RenderItem};
use crate::proto::kube_write::canonical;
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
    // What the kubelet mounts is where the links lead. One the helper does
    // not trust enough to follow is judged as written, and is an item of its
    // own whatever it is compared with.
    let real = lexical
        .as_ref()
        .and_then(|p| host.canonicalize(p).ok())
        .map(|c| c.real);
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
        "PersistentVolumeClaim" => {
            if let Some(n) = v.pointer("/spec/volumeName") {
                j.other("volume", "claim.volumeName", n);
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

/// Whether a command run in a pod of this spec reaches past its namespace: a
/// root-equivalent item, a path of the floor or an identity of its own in the
/// cluster.
pub fn reaches_out(spec: &Value, host: &dyn HostFs, roots: &HostRoots) -> bool {
    let mut j = Judged::default();
    pod(&mut j, spec, host);
    let all: BTreeSet<Item> = j.items.iter().map(|(i, _)| i.clone()).collect();
    !j.floor.is_empty()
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
                o("Service", "v1", json!({"spec": {"type": "NodePort"}})),
                "kube:service_exposed",
            ),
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
