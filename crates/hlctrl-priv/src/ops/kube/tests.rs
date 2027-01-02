//! The `kube.*` ops through the real server, against a fake `k3s` that logs
//! its argv, proves it can read the credential it was given, and answers by
//! API path.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use serde_json::{Value, json};

use super::{KubeEnv, Records, register_with};
use crate::compose::project::ComposeProjectResolver;
use crate::exec::{Program, Programs};
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::Roots;
use crate::kube::Access;
use crate::lock::{LockDirs, Locker};
use crate::ops::{Runtime, RuntimePolicySource};
use crate::policy::load::parse_policy;
use crate::proto::ops::{Features, Platform};
use crate::proto::stream::{STREAM_IN, Sha256Hex, StreamIn, data_notifications, end_notification};
use crate::proto::wire::Request;
use crate::server::{Dispatcher, NoLog, Server, StaticHost, peer_cred};

const SCRIPT: &str = r#"#!/bin/sh
T='@T@'
printf '%s\n' "$*" >> "$T/argv.log"
# crictl and ctr: one image, whose id is in the file
have() { printf '{"status":{"id":"%s","repoDigests":["web@sha256:d"]},"info":{"imageSpec":{"os":"linux","architecture":"amd64"}}}' "$(cat "$T/image-id")"; }
case "$1 $2" in
"crictl inspecti") [ -e "$T/image-id" ] || { echo 'FATA[0000] no such image "x" present' >&2; exit 1; }; have; exit ;;
"crictl pull") printf pulled > "$T/image-id"; exit ;;
"ctr --namespace") cp "$6" "$T/image-id"; exit ;;
esac
# kubectl kustomize ., on the copy of an application
[ "$2" = kustomize ] && { [ -f kustomization.yaml ] || exit 1; cat render.yaml; exit; }
# kubectl --kubeconfig <fd> --request-timeout=0 get --raw <path>
[ "$(cat "$3")" = "the credential" ] || { echo 'no credential' >&2; exit 1; }
[ -e "$T/revoked" ] && { echo 'error: You must be logged in to the server (the server has asked for the client to provide credentials)' >&2; exit 1; }
# kubectl --kubeconfig <fd> --cache-dir=<none> <verb> ...
case "$4 $5" in
--cache-dir=*" get") cat > /dev/null; cat "$T/live.json"; exit ;;
--cache-dir=*" apply")
    case "$*" in
    *hlctrl-look*) cat > /dev/null; cat "$T/secrets.json" 2>/dev/null || printf '{"items":[]}' ;;
    *--dry-run=server*) cat ;;
    *) [ -e "$T/apply-fails" ] && { echo 'error: it broke: hunter22' >&2; exit 1; }
       cat > "$T/applied.json"; cat "$T/applied.json" ;;
    esac; exit ;;
--cache-dir=*" exec")
    # exec ... -- tar <flags> - -C <dir> [-- <name>], in the container's files
    case "$*" in
    *" -- tar "*)
        while [ "$1" != -- ]; do shift; done
        [ -e "$T/no-tar" ] && { echo 'OCI runtime exec failed: exec: "tar": executable file not found in $PATH: unknown' >&2; exit 126; }
        flags=$3; dir=$6; shift 6
        [ -e "$T/lossy" ] && [ "$flags" != -cf ] && { cat > /dev/null; echo other > "$T/ctr$dir/app.conf"; exit; }
        exec tar "$flags" - -C "$T/ctr$dir" "$@" ;;
    esac
    echo "ran $*: hunter22"; exit 3 ;;
--cache-dir=*) cat > "$T/$5.json"; cat "$T/$5.json"; exit ;;
esac
case "$7" in
*/jobs\?*) cat "$T/jobs.json" ;;
*/deployments/arm) cat "$T/deployment.json" ;;
*/services/old) cat "$T/old.json" 2>/dev/null || printf '{"metadata":{"uid":"s1","managedFields":[{"manager":"hlctrl","operation":"Apply"}]}}' ;;
*/persistentvolumeclaims/data) printf '{"metadata":{"uid":"c1","managedFields":[{"manager":"hlctrl","operation":"Apply"}]}}' ;;
*/statefulsets/db) cat "$T/statefulset.json" ;;
*/cronjobs\?*|/apis/rbac*) printf '{"items":[]}' ;;
*/jobs/arm-job-1) cat "$T/job.json" ;;
*/log\?*) cat "$T/log.out" ;;
/api/v1/pods\?*) cat "$T/pods.json" ;;
*/deployments\?*) cat "$T/deployments.json" ;;
/apis/apps/*) printf '{"items":[]}' ;;
*/events\?*) cat "$T/events.json" 2>/dev/null || { echo 'Error from server (Forbidden): events is forbidden' >&2; exit 1; } ;;
*/pods/arm-1) cat "$T/pod.json" ;;
/apis/metrics*) printf '{"items":[{"metadata":{"namespace":"arm","name":"arm-1"},"containers":[{"name":"arm","usage":{"cpu":"2m","memory":"1Ki"}}]}]}' ;;
*) echo 'Error from server (NotFound): pods "x" not found' >&2; exit 1 ;;
esac
"#;

/// docker, whose images `docker-project` gives the id and project of.
const DOCKER: &str = r#"#!/bin/sh
case "$*" in
*inspect*web*) cat '@T@/docker-project' ;;
*inspect*) echo 'Error response from daemon: No such image: x' >&2; exit 1 ;;
"image save --output "*) printf built > "$4"
    [ ! -e '@T@/swapped' ] || echo 'sha256:x web' > '@T@/docker-project' ;;
esac
"#;

struct Fx {
    _t: tempfile::TempDir,
    _locks: tempfile::TempDir,
    root: PathBuf,
    rt: Arc<Runtime>,
    access: Access,
}

fn pod() -> Value {
    json!({
        "metadata": {"namespace": "arm", "name": "arm-1"},
        "spec": {"containers": [{"name": "arm", "image": "arm", "env": [
            {"name": "TZ", "value": "UTC"},
            {"name": "API_KEY", "value": "short"},
            {"name": "URL", "value": "http://u:hunter22@db"}]}]},
        "status": {"phase": "Running",
            "containerStatuses": [{"name": "arm", "ready": true, "state": {"running": {}}}]}
    })
}

impl Fx {
    fn new(opted_in: bool) -> Option<Fx> {
        let (a, _b) = UnixStream::pair().unwrap();
        let uid = peer_cred(&a).unwrap().uid;
        if uid == 0 {
            crate::test_require::skip(
                "peer_uid must not be 0: run the test as an unprivileged uid",
            );
            return None;
        }
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let r = root.display().to_string();
        for d in ["apps", "state", "manifests/arm/secrets", "manifests/whoami"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let put = |p: &str, body: &str| std::fs::write(root.join(p), body).unwrap();
        put("manifests/arm/secrets/arr.env", "API_KEY=hunter22\n");
        put("manifests/README", "not an application");
        put("kubeconfig", "the credential");
        std::fs::set_permissions(
            root.join("kubeconfig"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        put("pods.json", &json!({"items": [pod()]}).to_string());
        put("pod.json", &pod().to_string());
        put(
            "deployments.json",
            &json!({"metadata": {"continue": "more"}, "items": [
                {"metadata": {"namespace": "arm", "name": "arm"}, "spec": {"replicas": 1}}]})
            .to_string(),
        );
        put(
            "events.json",
            &json!({"items": [{"type": "Warning", "reason": "Failed", "message": "key hunter22"}]})
                .to_string(),
        );
        put("log.out", "start\nkey=hunter22\n");
        let script = root.join("k3s");
        crate::exec::testing::write_script(&script, &SCRIPT.replace("@T@", &r));
        let docker = root.join("docker");
        crate::exec::testing::write_script(&docker, &DOCKER.replace("@T@", &r));
        let section = if opted_in {
            format!("kubernetes:\n  manifests: \"{r}/manifests\"\n")
        } else {
            String::new()
        };
        let policy = parse_policy(&format!(
            "version: 1\npeer_uid: {uid}\nroots:\n  apps:\n    path: \"{r}/apps\"\n    \
             projects: true\n  k3s:\n    path: \"{r}/manifests\"\nfs:\n  allow_paths: \
             [\"{r}/manifests/**\"]\n  block_paths: \
             [\"{r}/manifests/halfway/kustomization.yaml\"]\n{section}"
        ))
        .unwrap();
        let roots = match Roots::open(&policy) {
            Ok(r) => r,
            Err((name, e)) => {
                crate::test_require::skip(format!("root {name} did not open ({e})"));
                return None;
            }
        };
        let locks = crate::test_tmpfs::tmpfs_tempdir();
        // What scratch directories are made in is the helper's alone.
        std::fs::set_permissions(locks.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        for d in ["locks", "holders"] {
            std::fs::create_dir(locks.path().join(d)).unwrap();
        }
        let programs = Arc::new(Programs::for_tests(
            Platform::Debian,
            &[
                (Program::K3s, script.to_str().unwrap()),
                (Program::Docker, docker.to_str().unwrap()),
            ],
        ));
        let rt = Arc::new(Runtime {
            policy,
            digest: "sha256:00".into(),
            policy_path: "/etc/hlctrl/policy.yaml".into(),
            roots,
            accounts: AccountDb::system(),
            projects: Box::new(ComposeProjectResolver::new(programs.clone())),
            locker: Locker::new(LockDirs::new(
                locks.path().join("locks"),
                locks.path().join("holders"),
            )),
            programs,
            baseline: crate::baseline::store::BaselineStore::at(root.join("baseline")).unwrap(),
        });
        let access = Access {
            kubeconfig: format!("{r}/kubeconfig"),
            owner: uid,
            anchor: r,
            hint: "hint",
        };
        Some(Fx {
            _t: t,
            _locks: locks,
            root,
            rt,
            access,
        })
    }

    /// The output stream and the response of one call.
    fn call(&self, method: &str, params: Value) -> (String, Value) {
        self.call_with(method, params, None)
    }

    /// [`call`](Self::call), with what it reads from its input stream.
    fn call_with(&self, method: &str, params: Value, input: Option<&[u8]>) -> (String, Value) {
        let mut d = Dispatcher::new();
        register_with(
            &mut d,
            KubeEnv {
                rt: self.rt.clone(),
                read: self.access.clone(),
                deploy: self.access.clone(),
                records: Records::new(self.root.join("state").display().to_string()),
            },
        );
        let server = Server::new(
            Box::new(RuntimePolicySource(self.rt.clone())),
            Box::new(StaticHost {
                platform: Platform::Debian,
                features: Features::default(),
            }),
            d,
        )
        .with_log(Box::new(NoLog));
        let (mut client, srv) = UnixStream::pair().unwrap();
        let h = std::thread::spawn(move || {
            let w = srv.try_clone().unwrap();
            server.serve(srv, w);
        });
        let line = Request {
            id: 1,
            method: method.into(),
            params: params.as_object().cloned(),
        }
        .to_line();
        client.write_all(&line).unwrap();
        if let Some(bytes) = input {
            for l in data_notifications(1, STREAM_IN, bytes) {
                client.write_all(&l.to_line()).unwrap();
            }
            client
                .write_all(&end_notification(1, STREAM_IN).to_line())
                .unwrap();
        }
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let mut out = Vec::new();
        let resp = loop {
            let mut l = String::new();
            assert!(reader.read_line(&mut l).unwrap() > 0, "connection closed");
            let v: Value = serde_json::from_str(&l).unwrap();
            if v.get("id").is_some() {
                break v;
            }
            if let Some(data) = v["params"]["data"].as_str() {
                out.extend(
                    base64::engine::general_purpose::STANDARD
                        .decode(data)
                        .unwrap(),
                );
            }
        };
        drop((reader, client));
        h.join().unwrap();
        (String::from_utf8(out).unwrap(), resp)
    }

    fn argv(&self) -> String {
        std::fs::read_to_string(self.root.join("argv.log")).unwrap_or_default()
    }
}

fn kind(v: &Value) -> &str {
    v["error"]["data"]["kind"].as_str().unwrap_or("<none>")
}

#[test]
fn a_listing_holds_workloads_and_pods() {
    let Some(fx) = Fx::new(true) else { return };
    let (_, r) = fx.call("kube.list", json!({"role": "admin"}));
    let r = &r["result"];
    assert_eq!(r["workloads"][0]["name"], "arm", "{r}");
    assert_eq!(r["workloads"][0]["ready"], 0);
    assert_eq!(r["pods"][0]["status"], "Running");
    assert_eq!(r["truncated"], true);
    // Every run is a plain GET with the helper's own credential.
    let argv = fx.argv();
    assert_eq!(argv.lines().count(), 6, "{argv}");
    for l in argv.lines() {
        assert!(l.starts_with("kubectl --kubeconfig /proc/self/fd/"), "{l}");
        assert!(l.contains(" --request-timeout=0 get --raw /api"), "{l}");
    }
}

#[test]
fn a_tenant_sees_its_namespaces_alone() {
    let Some(fx) = Fx::new(true) else { return };
    let role = |ns: &str| json!({"tenant": {"namespaces": [ns]}});
    let (_, r) = fx.call("kube.list", json!({"role": role("arm")}));
    assert_eq!(r["result"]["pods"].as_array().unwrap().len(), 1, "{r}");
    let (_, r) = fx.call("kube.list", json!({"role": role("media")}));
    assert_eq!(r["result"]["pods"], json!([]), "{r}");
    assert_eq!(r["result"]["workloads"], json!([]));
    let (_, r) = fx.call("kube.stats", json!({"role": role("media")}));
    assert_eq!(r["result"]["containers"], json!([]), "{r}");
    std::fs::remove_file(fx.root.join("argv.log")).unwrap();
    for (m, mut p) in [
        ("kube.pod", json!({"namespace": "arm", "pod": "arm-1"})),
        (
            "kube.logs",
            json!({"namespace": "arm", "pod": "arm-1", "container": "arm", "tail": 5}),
        ),
        (
            "kube.exec",
            json!({"namespace": "arm", "pod": "arm-1", "uid": "p1", "container": "arm",
                   "argv": ["id"]}),
        ),
        (
            "kube.scale",
            json!({"namespace": "arm", "kind": "Deployment", "name": "arm", "uid": "d1",
                   "action": "stop"}),
        ),
        (
            "kube.job_start",
            json!({"namespace": "arm", "kind": "Deployment", "name": "arm", "uid": "d1",
                   "argv": ["id"]}),
        ),
        (
            "kube.job_remove",
            json!({"namespace": "arm", "name": "arm-job-1"}),
        ),
    ] {
        p["role"] = role("media");
        let (_, r) = fx.call(m, p);
        assert_eq!(kind(&r), "denied", "{m}: {r}");
        assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
    }
    assert_eq!(fx.argv(), "");
}

#[test]
fn a_node_must_opt_in_and_hold_a_private_credential() {
    let Some(fx) = Fx::new(false) else { return };
    let (_, r) = fx.call("kube.list", json!({"role": "admin"}));
    assert_eq!(kind(&r), "unavailable", "{r}");

    let fx = Fx::new(true).unwrap();
    let cred = fx.root.join("kubeconfig");
    std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o640)).unwrap();
    let (_, r) = fx.call("kube.list", json!({"role": "admin"}));
    assert_eq!(kind(&r), "unavailable", "{r}");
    std::fs::remove_file(&cred).unwrap();
    let (_, r) = fx.call("kube.list", json!({"role": "admin"}));
    assert_eq!(kind(&r), "unavailable", "{r}");
    assert_eq!(r["error"]["data"]["feature"], "kubernetes");
    assert_eq!(fx.argv(), "");
}

/// kubectl has its own words for a 401, which the fake prints as k3s does.
#[test]
fn a_refused_token_is_said() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::write(fx.root.join("revoked"), "").unwrap();
    let (_, r) = fx.call("kube.list", json!({"role": "admin"}));
    assert_eq!(kind(&r), "unavailable", "{r}");
    let message = r["error"]["message"].as_str().unwrap();
    assert!(message.contains("does not accept the credential"), "{r}");
}

#[test]
fn a_pods_detail_is_scrubbed_with_the_manifests_secrets() {
    let Some(fx) = Fx::new(true) else { return };
    let p = json!({"role": "admin", "namespace": "arm", "pod": "arm-1"});
    let (_, r) = fx.call("kube.pod", p.clone());
    let d = &r["result"];
    let env = &d["containers"][0]["env"];
    assert_eq!(env[0]["value"], "UTC", "{r}");
    assert_eq!(
        env[1],
        json!({"name": "API_KEY", "value": "", "withheld": true})
    );
    assert_eq!(env[2]["value"], "http://u:<redacted>@db");
    assert_eq!(d["events"][0]["message"], "key <redacted>");
    assert_eq!(d["redactions"], 2);
    assert_eq!(d.get("scrub_incomplete"), None);

    // The pod is still shown without its events.
    std::fs::remove_file(fx.root.join("events.json")).unwrap();
    let (_, r) = fx.call("kube.pod", p);
    assert!(
        r["result"]["events_error"]
            .as_str()
            .unwrap()
            .contains("Forbidden"),
        "{r}"
    );
}

#[test]
fn logs_stream_scrubbed_and_name_a_real_container() {
    let Some(fx) = Fx::new(true) else { return };
    let p = |pod: &str, container: &str| {
        json!({"role": "admin", "namespace": "arm", "pod": pod, "container": container,
               "tail": 5, "since_seconds": 60})
    };
    let (out, r) = fx.call("kube.logs", p("arm-1", "arm"));
    assert_eq!(out, "start\nkey=<redacted>\n");
    assert_eq!(r["result"]["redactions"], 1, "{r}");
    assert!(fx.argv().contains(
        "/api/v1/namespaces/arm/pods/arm-1/log?container=arm&tailLines=5&sinceSeconds=60"
    ));
    assert_eq!(
        kind(&fx.call("kube.logs", p("arm-1", "nope")).1),
        "not_found"
    );
    assert_eq!(kind(&fx.call("kube.logs", p("gone", "arm")).1), "not_found");
    let (_, r) = fx.call("kube.logs", p("../../../secrets", "arm"));
    assert!(r.get("error").is_some(), "{r}");
}

#[test]
fn an_unreadable_manifests_directory_is_said() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::remove_dir_all(fx.root.join("manifests")).unwrap();
    let (_, r) = fx.call(
        "kube.pod",
        json!({"role": "admin", "namespace": "arm", "pod": "arm-1"}),
    );
    assert_eq!(r["result"]["scrub_incomplete"], true, "{r}");
}

#[test]
fn stats_come_from_the_metrics_api() {
    let Some(fx) = Fx::new(true) else { return };
    let (_, r) = fx.call("kube.stats", json!({"role": "admin"}));
    assert_eq!(
        r["result"]["containers"][0],
        json!({"namespace": "arm", "pod": "arm-1", "container": "arm",
               "cpu_millicores": 2, "memory_bytes": 1024})
    );
}

/// A Secret the manifests' `secrets/` produce is scrubbed; any other one
/// makes the scrub incomplete, and the result says so.
#[test]
fn a_secret_no_scanned_file_produces_is_said() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::write(
        fx.root.join("manifests/arm/kustomization.yaml"),
        "secretGenerator:\n- name: arr\n  namespace: arm\n  envs: [secrets/arr.env]\n",
    )
    .unwrap();
    let uses = |field: &str, secret: &str| {
        let mut p = pod();
        let c = &mut p["spec"]["containers"][0];
        match field {
            "envFrom" => c["envFrom"] = json!([{"secretRef": {"name": secret}}]),
            "env" => {
                c["env"] = json!([{"name": "K",
                    "valueFrom": {"secretKeyRef": {"name": secret, "key": "k"}}}]);
            }
            "volume" => {
                p["spec"]["volumes"] = json!([{"name": "v", "secret": {"secretName": secret}}]);
            }
            _ => {
                p["spec"]["volumes"] = json!([{"name": "v",
                    "projected": {"sources": [{"secret": {"name": secret}}]}}]);
            }
        }
        std::fs::write(fx.root.join("pod.json"), p.to_string()).unwrap();
        let logs = json!({"role": "admin", "namespace": "arm", "pod": "arm-1",
                          "container": "arm", "tail": 5});
        let read = json!({"role": "admin", "namespace": "arm", "pod": "arm-1"});
        [("kube.logs", logs), ("kube.pod", read)]
            .map(|(m, p)| fx.call(m, p).1["result"]["scrub_incomplete"] == true)
    };
    for field in ["envFrom", "env", "volume", "projected"] {
        assert_eq!(uses(field, "arr-5f6kt2h9m8"), [false, false], "{field}");
        assert_eq!(uses(field, "made-in-the-cluster"), [true, true], "{field}");
    }
}

#[test]
fn a_path_s_users_are_listed_while_none_runs() {
    let Some(fx) = Fx::new(true) else { return };
    let spec = json!({
        "containers": [
            {"name": "a", "volumeMounts": [{"name": "data", "mountPath": "/d"},
                {"name": "conf", "mountPath": "/c", "readOnly": true}]}],
        "volumes": [
            {"name": "data", "hostPath": {"path": "/srv/data"}},
            {"name": "conf", "hostPath": {"path": "/srv/conf"}},
            {"name": "tmp", "emptyDir": {}}],
    });
    std::fs::write(
        fx.root.join("deployments.json"),
        json!({"items": [{"metadata": {"namespace": "arm", "name": "arm"},
            "spec": {"replicas": 0, "template": {"spec": spec}}}]})
        .to_string(),
    )
    .unwrap();
    let (_, r) = fx.call("kube.list", json!({"role": "admin"}));
    assert_eq!(
        r["result"]["workloads"][0]["host_paths"],
        json!([{"path": "/srv/data", "read_only": false},
               {"path": "/srv/conf", "read_only": true}]),
        "{r}"
    );
}

fn deployment(spec: Value) -> Value {
    json!({"apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "arm", "namespace": "arm", "uid": "d1", "resourceVersion": "7"},
        "spec": {"replicas": 2, "template": {"spec": spec}}})
}

fn plain(image: &str) -> Value {
    json!({"containers": [{"name": "arm", "image": image}]})
}

impl Fx {
    fn put(&self, name: &str, body: &str) {
        std::fs::write(self.root.join(name), body).unwrap();
    }

    /// The application `arm`: what it renders to and what runs.
    fn app(&self, render: &[Value], live: &[Value]) {
        self.put(
            "manifests/arm/kustomization.yaml",
            "resources: [render.yaml]\n",
        );
        let docs: Vec<String> = render.iter().map(Value::to_string).collect();
        self.put("manifests/arm/render.yaml", &docs.join("\n---\n"));
        self.put(
            "live.json",
            &json!({"kind": "List", "items": live}).to_string(),
        );
    }

    fn applied(&self) -> Option<Value> {
        let text = std::fs::read_to_string(self.root.join("applied.json")).ok()?;
        Some(serde_json::from_str(&text).unwrap())
    }

    fn kube(&self, method: &str, role: &Value, more: Value) -> Value {
        let mut p = more;
        p["role"] = role.clone();
        self.call(method, p).1
    }
}

fn arm(more: Value) -> Value {
    let mut p = json!({"app": "arm"});
    p.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    p
}

fn tenant() -> Value {
    json!({"tenant": {"namespaces": ["arm"]}})
}

const ADMIN: &str = "admin";

#[test]
fn a_diff_says_what_changes_and_an_apply_does_what_was_decided() {
    let Some(fx) = Fx::new(true) else { return };
    let map = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "c", "namespace": "arm"}, "data": {"k": "has hunter22 in it"}});
    let secret = json!({"apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": "s", "namespace": "arm"}, "data": {"k": "aHVudGVyMjI="}});
    let role = json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
        "metadata": {"name": "all"}});
    let mut old = map.clone();
    old["data"]["k"] = json!("old");
    fx.app(
        &[deployment(plain("arm:2")), map, secret, role],
        &[deployment(plain("arm:1")), old],
    );
    let held = json!({"kind": "Secret", "metadata": {"name": "s", "namespace": "arm",
        "managedFields": [{"manager": "kubectl", "operation": "Update"}]},
        "data": {"k": "b2xk"}});
    fx.put("secrets.json", &held.to_string());
    let (admin, t) = (json!(ADMIN), tenant());
    let d = fx.kube("kube.diff", &admin, arm(json!({})));
    let plan = &d["result"];
    assert_eq!(
        plan["changes"],
        json!([
            {"kind": "ConfigMap", "namespace": "arm", "name": "c", "action": "update",
             "fields": [{"path": "data.k", "before": "\"old\"",
                         "after": "\"has <redacted> in it\""}]},
            {"kind": "Secret", "namespace": "arm", "name": "s", "action": "update",
             "fields": [{"path": "data.k"}]},
            {"kind": "Deployment", "namespace": "arm", "name": "arm", "action": "update",
             "fields": [{"path": "spec.template.spec.containers[arm].image",
                         "before": "\"arm:1\"", "after": "\"arm:2\""}]},
        ]),
        "{d}"
    );
    assert_eq!(
        plan["unmanaged"],
        json!([{"kind": "ClusterRole", "name": "all"}])
    );
    assert_eq!(plan["items"], json!([]));
    for value in ["aHVudGVyMjI", "b2xk"] {
        assert!(!d.to_string().contains(value), "{d}");
    }
    assert_eq!(fx.applied(), None);

    // What was decided on is what is applied, or nothing is.
    let digest = plan["digest"].clone();
    let stale = arm(json!({"expected_digest": digest}));
    fx.app(&[deployment(plain("arm:3"))], &[deployment(plain("arm:1"))]);
    let r = fx.kube("kube.apply", &t, stale);
    assert_eq!(r["error"]["data"]["reason"], "changed", "{r}");
    assert_eq!(fx.applied(), None);
    let digest = fx.kube("kube.diff", &t, arm(json!({})))["result"]["digest"].clone();
    let r = fx.kube("kube.apply", &t, arm(json!({"expected_digest": digest})));
    assert_eq!(r["result"]["plan"]["digest"], digest, "{r}");
    assert_eq!(
        fx.applied().unwrap()["items"][0]["spec"]["template"]["spec"],
        plain("arm:3")
    );
    // A Secret is looked at by a write that is never carried out.
    let argv = fx.argv();
    assert!(!argv.contains("secrets"), "{argv}");
    for l in argv.lines().filter(|l| l.contains("hlctrl-look")) {
        assert!(l.contains("--dry-run=server"), "{l}");
    }
    assert!(argv.contains("--server-side --field-manager=hlctrl --force-conflicts"));
}

#[test]
fn a_new_way_out_is_the_admins_and_the_floor_is_nobodys() {
    let Some(fx) = Fx::new(true) else { return };
    let mut reaching = plain("arm");
    reaching["hostNetwork"] = json!(true);
    fx.app(&[deployment(reaching.clone())], &[deployment(plain("arm"))]);
    let d = fx.kube("kube.diff", &tenant(), arm(json!({})));
    assert_eq!(d["result"]["items"][0]["rule"], "kube:host_network", "{d}");
    assert_eq!(d["result"]["items"][0]["status"], "new");
    let r = fx.kube("kube.apply", &tenant(), arm(json!({})));
    assert_eq!(r["error"]["data"]["rule"], "kube:host_network", "{r}");
    assert_eq!(fx.applied(), None);
    let r = fx.kube("kube.apply", &json!(ADMIN), arm(json!({})));
    assert!(r.get("result").is_some(), "{r}");

    // Running already, it is the status quo; with new pods, not a tenant's.
    fx.app(
        &[deployment(reaching.clone())],
        &[deployment(reaching.clone())],
    );
    let d = fx.kube("kube.diff", &tenant(), arm(json!({})));
    assert_eq!(d["result"]["items"], json!([]), "{d}");
    let mut other = reaching.clone();
    other["containers"][0]["image"] = json!("other");
    fx.app(&[deployment(other)], &[deployment(reaching)]);
    let r = fx.kube("kube.apply", &tenant(), arm(json!({})));
    assert_eq!(r["error"]["data"]["rule"], "kube:host_network", "{r}");

    let mut floor = plain("arm");
    floor["volumes"] = json!([{"name": "v", "hostPath": {"path": "/var/lib/rancher"}}]);
    fx.app(&[deployment(floor)], &[]);
    for role in [json!(ADMIN), tenant()] {
        let r = fx.kube("kube.apply", &role, arm(json!({})));
        assert_eq!(r["error"]["data"]["rule"], "floor:host_path", "{r}");
    }
}

#[test]
fn a_tenants_application_lies_in_its_namespaces() {
    let Some(fx) = Fx::new(true) else { return };
    let mut elsewhere = deployment(plain("arm"));
    elsewhere["metadata"]["namespace"] = json!("media");
    fx.app(&[deployment(plain("arm")), elsewhere], &[]);
    for m in ["kube.diff", "kube.apply", "kube.remove"] {
        let r = fx.kube(m, &tenant(), arm(json!({})));
        assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{m}: {r}");
    }
    // What is wrong with another's files is not for a tenant to hear, nor
    // whether there are any; of its own it is told.
    let broken = "resources: [render.yaml]\ngenerators: [x]\n";
    for (more, want) in [("", "denied"), ("namespace: arm\n", "conflict")] {
        fx.put(
            "manifests/arm/kustomization.yaml",
            &format!("{broken}{more}"),
        );
        let r = fx.kube("kube.diff", &tenant(), arm(json!({})));
        assert_eq!(kind(&r), want, "{r}");
    }
    let r = fx.kube("kube.diff", &tenant(), json!({"app": "gone"}));
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{r}");
    let r = fx.kube("kube.diff", &json!(ADMIN), json!({"app": "gone"}));
    assert_eq!(kind(&r), "not_found", "{r}");
    let r = fx.kube("kube.diff", &tenant(), json!({"app": "../arm"}));
    assert_eq!(kind(&r), "schema", "{r}");
    std::os::unix::fs::symlink("/etc/passwd", fx.root.join("manifests/arm/x")).unwrap();
    let r = fx.kube("kube.diff", &json!(ADMIN), arm(json!({})));
    assert_eq!(r["error"]["data"]["reason"], "symlink", "{r}");
}

fn service(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Service",
           "metadata": {"name": name, "namespace": "arm"}, "spec": {}})
}

#[test]
fn what_left_the_manifests_is_deleted_when_asked() {
    let Some(fx) = Fx::new(true) else { return };
    let admin = json!(ADMIN);
    let claim = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "data", "namespace": "arm"}, "spec": {}});
    fx.app(&[deployment(plain("arm")), service("old"), claim], &[]);
    let r = fx.kube("kube.apply", &admin, arm(json!({})));
    assert!(r.get("result").is_some(), "{r}");

    fx.app(&[deployment(plain("arm"))], &[]);
    let d = fx.kube("kube.diff", &admin, arm(json!({})));
    let orphans = d["result"]["orphans"].clone();
    assert_eq!(orphans.as_array().unwrap().len(), 2, "{d}");
    // An apply alone leaves them, and they are still known.
    let r = fx.kube("kube.apply", &admin, arm(json!({})));
    assert_eq!(r["result"]["plan"]["orphans"], orphans, "{r}");
    assert!(!fx.root.join("delete.json").exists());
    let r = fx.kube("kube.apply", &admin, arm(json!({"prune": true})));
    assert_eq!(
        r["result"]["pruned"],
        json!([{"kind": "Service", "namespace": "arm", "name": "old"}]),
        "{r}"
    );
    assert!(
        fx.argv()
            .contains("delete --raw /api/v1/namespaces/arm/services/old")
    );
    // A claim holds data: it is never deleted here.
    let d = fx.kube("kube.diff", &admin, arm(json!({})));
    assert_eq!(d["result"]["orphans"][0]["name"], "data", "{d}");
    assert_eq!(d["result"]["orphans"].as_array().unwrap().len(), 1);
}

/// A failed apply records what it was about to make: an object of that name
/// that the helper never applied is another's.
#[test]
fn what_the_helper_never_applied_is_no_orphan() {
    let Some(fx) = Fx::new(true) else { return };
    fx.app(&[service("old")], &[]);
    fx.put("apply-fails", "");
    fx.kube("kube.apply", &json!(ADMIN), arm(json!({})));
    fx.put(
        "old.json",
        r#"{"metadata":{"uid":"s1","managedFields":[{"manager":"kubectl","operation":"Update"}]}}"#,
    );
    fx.app(&[deployment(plain("arm"))], &[]);
    let d = fx.kube("kube.diff", &json!(ADMIN), arm(json!({"prune": true})));
    assert!(d["result"]["orphans"].is_null(), "{d}");
}

/// Whoever writes what a privileged pod reads runs as that pod.
#[test]
fn a_tenant_leaves_alone_what_a_privileged_pod_reads() {
    let Some(fx) = Fx::new(true) else { return };
    let map = |v: &str| {
        json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "run", "namespace": "arm"}, "data": {"k": v}})
    };
    let reader = |spec: Value| {
        let mut p = pod();
        p["spec"] = json!({"volumes": [{"name": "c", "configMap": {"name": "run"}}]});
        p["spec"]
            .as_object_mut()
            .unwrap()
            .extend(spec.as_object().unwrap().clone());
        fx.put("pods.json", &json!({"items": [p]}).to_string());
    };
    fx.put("deployments.json", r#"{"items":[]}"#);
    fx.app(&[map("new")], &[map("old")]);
    reader(json!({"hostPID": true}));
    let r = fx.kube("kube.apply", &tenant(), arm(json!({})));
    assert_eq!(r["error"]["data"]["rule"], "kube:read_by_privileged", "{r}");
    assert_eq!(fx.applied(), None);
    fx.app(&[map("old")], &[map("old")]);
    let r = fx.kube("kube.apply", &tenant(), arm(json!({})));
    assert!(r.get("result").is_some(), "unchanged: {r}");
    fx.app(&[map("new")], &[map("old")]);
    let r = fx.kube("kube.apply", &json!(ADMIN), arm(json!({})));
    assert!(r.get("result").is_some(), "{r}");
    reader(json!({}));
    let r = fx.kube("kube.apply", &tenant(), arm(json!({})));
    assert!(r.get("result").is_some(), "{r}");
}

/// Claims that a StatefulSet deletes with its pods are said first, and are
/// not a tenant's to lose.
#[test]
fn claims_are_not_lost_unsaid() {
    let Some(fx) = Fx::new(true) else { return };
    let set = json!({"apiVersion": "apps/v1", "kind": "StatefulSet",
        "metadata": {"name": "db", "namespace": "arm", "uid": "d1"},
        "spec": {"replicas": 2, "template": {"spec": plain("db")},
            "persistentVolumeClaimRetentionPolicy":
                {"whenDeleted": "Delete", "whenScaled": "Delete"},
            "volumeClaimTemplates": [{"metadata": {"name": "data"}}]}});
    fx.put("statefulset.json", &set.to_string());
    let p = |more: Value| {
        let mut p = json!({"namespace": "arm", "kind": "StatefulSet", "name": "db", "uid": "d1",
                           "action": "stop"});
        p.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        p
    };
    let admin = json!(ADMIN);
    let r = fx.kube("kube.scale", &admin, p(json!({})));
    assert_eq!(r["error"]["data"]["reason"], "deletes_claims", "{r}");
    assert_eq!(r["error"]["data"]["claims"][1]["name"], "data-db-1");
    let yes = json!({"delete_claims": true});
    let r = fx.kube("kube.scale", &tenant(), p(yes.clone()));
    assert_eq!(r["error"]["data"]["rule"], "kube:claim_deletion", "{r}");
    assert!(!fx.root.join("replace.json").exists());
    let r = fx.kube("kube.scale", &admin, p(json!({"action": "restart"})));
    assert!(r.get("result").is_some(), "{r}");
    let r = fx.kube("kube.scale", &admin, p(yes));
    assert_eq!(r["result"]["replicas"], 0, "{r}");

    fx.app(&[set], &[]);
    let r = fx.kube("kube.remove", &admin, arm(json!({"dry_run": true})));
    assert_eq!(r["result"]["claims"][0]["name"], "data-db-0", "{r}");
    let r = fx.kube("kube.remove", &tenant(), arm(json!({"dry_run": true})));
    assert_eq!(r["error"]["data"]["rule"], "kube:claim_deletion", "{r}");
}

/// A link somebody else can change is not followed for a new pod.
#[test]
fn a_mount_through_a_strangers_link_is_refused() {
    let Some(fx) = Fx::new(true) else { return };
    let link = fx.root.join("apps/link");
    std::os::unix::fs::symlink("/etc", &link).unwrap();
    let mut spec = plain("arm");
    spec["volumes"] = json!([{"name": "v", "hostPath": {"path": link.display().to_string()}}]);
    let d = deployment(spec);
    fx.put("deployment.json", &d.to_string());
    fx.app(std::slice::from_ref(&d), std::slice::from_ref(&d));
    fx.put("jobs.json", r#"{"items":[]}"#);
    let at = json!({"namespace": "arm", "kind": "Deployment", "name": "arm", "uid": "d1"});
    let with = |k: &str, v: Value| {
        let mut p = at.clone();
        p[k] = v;
        p
    };
    let admin = json!(ADMIN);
    for r in [
        fx.kube("kube.apply", &admin, arm(json!({}))),
        fx.kube("kube.scale", &admin, with("action", json!("restart"))),
        fx.kube("kube.job_start", &admin, with("argv", json!(["id"]))),
    ] {
        assert_eq!(r["error"]["data"]["rule"], "floor:host_path_link", "{r}");
    }
    let r = fx.kube("kube.scale", &admin, with("action", json!("stop")));
    assert!(r.get("result").is_some(), "{r}");
}

#[test]
fn a_failed_apply_is_accounted_for_and_scrubbed() {
    let Some(fx) = Fx::new(true) else { return };
    fx.app(&[service("old")], &[]);
    fx.put("apply-fails", "");
    let r = fx.kube("kube.apply", &json!(ADMIN), arm(json!({})));
    assert!(r.get("error").is_some(), "{r}");
    assert!(!r.to_string().contains("hunter22"), "{r}");
    fx.app(&[deployment(plain("arm"))], &[]);
    let d = fx.kube("kube.diff", &json!(ADMIN), arm(json!({})));
    assert_eq!(d["result"]["orphans"][0]["name"], "old", "{d}");
}

#[test]
fn a_removal_lists_first_and_keeps_claims() {
    let Some(fx) = Fx::new(true) else { return };
    fx.put("deployment.json", &deployment(plain("arm")).to_string());
    let claim = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "data", "namespace": "arm"}, "spec": {}});
    // `missing` is in the manifests and not in the cluster.
    fx.app(
        &[
            deployment(plain("arm")),
            service("old"),
            service("missing"),
            claim,
        ],
        &[],
    );
    let r = fx.kube("kube.remove", &tenant(), arm(json!({"dry_run": true})));
    let d = &r["result"];
    let names: Vec<&str> = d["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["arm", "old"], "{r}");
    assert_eq!(d["kept"][0]["name"], "data");
    assert!(!fx.root.join("delete.json").exists());
    let other = "0".repeat(64);
    let r = fx.kube(
        "kube.remove",
        &tenant(),
        arm(json!({"expected_digest": other})),
    );
    assert!(r.get("error").is_some(), "{r}");
    let r = fx.kube(
        "kube.remove",
        &tenant(),
        arm(json!({"expected_digest": d["digest"]})),
    );
    assert_eq!(r["result"]["objects"].as_array().unwrap().len(), 2, "{r}");
    assert!(fx.root.join("delete.json").exists());
}

#[test]
fn a_scale_writes_the_object_that_was_resolved() {
    let Some(fx) = Fx::new(true) else { return };
    fx.put("deployment.json", &deployment(plain("arm")).to_string());
    let p = |uid: &str, action: Value| {
        json!({"namespace": "arm", "kind": "Deployment", "name": "arm", "uid": uid,
               "action": action})
    };
    let r = fx.kube("kube.scale", &tenant(), p("another", json!("stop")));
    assert_eq!(r["error"]["data"]["reason"], "changed", "{r}");
    let r = fx.kube("kube.scale", &tenant(), p("d1", json!("stop")));
    assert_eq!(r["result"], json!({"changed": true, "replicas": 0}), "{r}");
    let sent: Value =
        serde_json::from_str(&std::fs::read_to_string(fx.root.join("replace.json")).unwrap())
            .unwrap();
    assert_eq!(sent["metadata"]["resourceVersion"], "7");
    assert_eq!(sent["spec"]["replicas"], 0);
    let r = fx.kube("kube.scale", &tenant(), p("d1", json!({"to": 2})));
    assert_eq!(r["result"], json!({"changed": false, "replicas": 2}), "{r}");
}

#[test]
fn an_exec_is_in_the_pod_that_was_resolved_and_scrubbed() {
    let Some(fx) = Fx::new(true) else { return };
    fx.put("deployments.json", r#"{"items":[]}"#);
    let run = |role: &Value, uid: &str, spec: Value| {
        let mut v = pod();
        v["metadata"]["uid"] = json!("p1");
        v["spec"]
            .as_object_mut()
            .unwrap()
            .extend(spec.as_object().unwrap().clone());
        fx.put("pod.json", &v.to_string());
        fx.call(
            "kube.exec",
            json!({"role": role, "namespace": "arm", "pod": "arm-1", "uid": uid,
                   "container": "arm", "argv": ["sh", "-c", "--x"]}),
        )
    };
    // The application whose `secrets/` are the tenant's.
    fx.put(
        "manifests/arm/kustomization.yaml",
        "secretGenerator:\n- {name: arr, namespace: arm, envs: [secrets/arr.env]}\n",
    );
    let (out, r) = run(&tenant(), "p1", json!({}));
    assert!(
        out.contains("exec -n arm -c arm arm-1 -- sh -c --x: <redacted>"),
        "{out}"
    );
    assert_eq!(r["result"]["exit_code"], 3, "{r}");
    let (_, r) = run(&tenant(), "another", json!({}));
    assert_eq!(r["error"]["data"]["reason"], "changed", "{r}");
    for spec in [
        json!({"hostPID": true}),
        json!({"serviceAccountName": "ops"}),
    ] {
        let (_, r) = run(&tenant(), "p1", spec.clone());
        assert_eq!(r["error"]["data"]["rule"], "exec_into_privileged", "{r}");
        let (_, r) = run(&json!(ADMIN), "p1", spec);
        assert_eq!(r["result"]["exit_code"], 3, "{r}");
    }
}

/// The kubelet looks a path up again when it restarts a container, so who can
/// write above a mount could choose what is mounted there.
#[test]
fn a_tenant_has_no_command_in_a_pod_that_writes_above_a_mount() {
    let Some(fx) = Fx::new(true) else { return };
    fx.put("deployments.json", r#"{"items":[]}"#);
    let apps = fx.root.join("apps").display().to_string();
    let with = |path: &str, image: &str| {
        let path = format!("{apps}/{path}");
        let mut s = plain(image);
        s["volumes"] = json!([{"name": "v", "hostPath": {"path": path}}]);
        s["containers"][0]["volumeMounts"] = json!([{"name": "v", "mountPath": "/v"}]);
        s
    };
    fx.app(
        &[deployment(with("a", "arm:2"))],
        &[deployment(with("a", "arm:1"))],
    );
    let exec = json!({"namespace": "arm", "pod": "arm-1", "uid": "p1", "container": "arm",
                      "argv": ["id"]});
    let mut v = pod();
    v["metadata"]["uid"] = json!("p1");
    v["spec"] = with("a", "arm:1");
    fx.put("pod.json", &v.to_string());
    for (other, above) in [("a/b", true), ("b", false)] {
        v["spec"] = with(other, "arm:1");
        fx.put("pods.json", &json!({"items": [v.clone()]}).to_string());
        let rule = |r: &Value| r["error"]["data"]["rule"].clone();
        let r = fx.kube("kube.exec", &tenant(), exec.clone());
        let want = |rule: &str| if above { json!(rule) } else { json!(null) };
        assert_eq!(rule(&r), want("exec_into_privileged"), "{r}");
        let r = fx.kube("kube.apply", &tenant(), arm(json!({})));
        assert_eq!(rule(&r), want("kube:writable_contains_mount"), "{r}");
        let r = fx.kube("kube.exec", &json!(ADMIN), exec.clone());
        assert!(r.get("result").is_some(), "{r}");
    }
}

#[test]
fn a_file_is_copied_into_a_pod_and_read_back() {
    let Some(fx) = Fx::new(true) else { return };
    fx.put("deployments.json", r#"{"items":[]}"#);
    std::fs::create_dir_all(fx.root.join("ctr/etc")).unwrap();
    let put_pod = |spec: Value| {
        let mut v = pod();
        v["metadata"]["uid"] = json!("p1");
        v["spec"]
            .as_object_mut()
            .unwrap()
            .extend(spec.as_object().unwrap().clone());
        fx.put("pod.json", &v.to_string());
    };
    put_pod(json!({}));
    let copy = |role: &Value, path: &str, more: Value, bytes: &[u8]| {
        let mut file = json!({"path": path, "size": bytes.len(),
                              "sha256": Sha256Hex::of(bytes).as_str()});
        file.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let p = json!({"role": role, "namespace": "arm", "pod": "arm-1", "uid": "p1",
                       "container": "arm", "file": file});
        fx.call_with("kube.copy_in", p, Some(bytes)).1
    };
    let file = fx.root.join("ctr/etc/app.conf");
    let mode = || std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(&file).unwrap()) & 0o7777;
    let r = copy(&tenant(), "/etc/app.conf", json!({"mode": 0o600}), b"one\n");
    assert_eq!(r["result"]["verified"], true, "{r}");
    assert_eq!(r["result"]["replaced"], false, "{r}");
    assert_eq!(std::fs::read(&file).unwrap(), b"one\n");
    let r = copy(&tenant(), "/etc/app.conf", json!({}), b"two");
    assert_eq!(r["error"]["data"]["reason"], "exists", "{r}");
    let r = copy(
        &tenant(),
        "/etc/app.conf",
        json!({"overwrite": true}),
        b"two",
    );
    assert_eq!(r["result"]["replaced"], true, "{r}");
    assert_eq!(std::fs::read(&file).unwrap(), b"two");
    assert_eq!(mode(), 0o600);
    // A name that looks like a flag is a name.
    let r = copy(&json!(ADMIN), "/etc/--checkpoint=1", json!({}), b"x");
    assert_eq!(r["result"]["verified"], true, "{r}");

    std::os::unix::fs::symlink("app.conf", fx.root.join("ctr/etc/link")).unwrap();
    for path in ["/etc/link", "/etc"] {
        let r = copy(&json!(ADMIN), path, json!({"overwrite": true}), b"x");
        assert_eq!(r["error"]["data"]["reason"], "not_a_file", "{r}");
    }
    let r = copy(&json!(ADMIN), "/none/app.conf", json!({}), b"x");
    assert_eq!(r["error"]["data"]["kind"], "not_found", "{r}");
    put_pod(json!({"hostPID": true}));
    let r = copy(&tenant(), "/etc/new", json!({}), b"x");
    assert_eq!(r["error"]["data"]["rule"], "exec_into_privileged", "{r}");
    put_pod(json!({}));
    fx.put("lossy", "");
    let r = copy(
        &json!(ADMIN),
        "/etc/app.conf",
        json!({"overwrite": true}),
        b"x",
    );
    assert_eq!(r["result"]["verified"], false, "{r}");
    fx.put("no-tar", "");
    let r = copy(&json!(ADMIN), "/etc/new", json!({}), b"x");
    assert_eq!(r["error"]["data"]["reason"], "no_tar", "{r}");
}

#[test]
fn a_workloads_images_are_pulled_and_loaded() {
    let Some(fx) = Fx::new(true) else { return };
    let mut spec = plain("web:latest");
    spec["initContainers"] = json!([{"name": "setup", "image": "web:latest"}]);
    fx.put("deployment.json", &deployment(spec).to_string());
    fx.put("docker-project", "sha256:w web\n");
    fx.put("deployments.json", r#"{"items":[]}"#);
    let at = |role: &Value, more: Value| {
        let mut p = json!({"role": role, "namespace": "arm", "kind": "Deployment",
                           "name": "arm", "uid": "d1"});
        p.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        p
    };
    let (_, r) = fx.call("kube.image", json!({"image": "web:latest"}));
    assert_eq!(r["error"]["data"]["kind"], "not_found", "{r}");
    let (_, r) = fx.call("kube.pull", at(&tenant(), json!({})));
    let image = &r["result"]["images"][0];
    assert_eq!(image["changed"], true, "{r}");
    assert!(image.get("before").is_none(), "{r}");
    assert_eq!(r["result"]["images"].as_array().unwrap().len(), 1, "{r}");
    let (_, r) = fx.call("kube.pull", at(&tenant(), json!({})));
    assert_eq!(r["result"]["images"][0]["changed"], false, "{r}");
    let (_, r) = fx.call("kube.image", json!({"image": "web:latest"}));
    assert_eq!(r["result"]["id"], "pulled", "{r}");
    assert_eq!(r["result"]["repo_digests"], json!(["web@sha256:d"]), "{r}");

    let mine = json!({"tenant": {"projects": ["web"]}});
    let load = |role: &Value, project: &str, as_: &Value| {
        let more = json!({"project": project, "project_role": as_});
        fx.call("kube.image_load", at(role, more)).1
    };
    let used = |namespace: &str, mut spec: Value, more: Value| {
        spec.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        fx.put(
            "deployments.json",
            &json!({"items": [{"kind": "Deployment", "metadata": {"namespace": namespace,
                "name": "x"}, "spec": {"template": {"spec": spec}}}]})
            .to_string(),
        );
    };
    let rule = |r: &Value| r["error"]["data"]["rule"].clone();
    // A name that somebody else may mean, now or later, is the owner's to load.
    let r = load(&tenant(), "web", &mine);
    assert_eq!(rule(&r), "kube:image_name", "{r}");
    let r = load(&json!(ADMIN), "web", &json!(ADMIN));
    assert_eq!(r["result"]["images"][0]["id"], "built", "{r}");

    let own = || plain("localhost/web/app");
    fx.put("deployment.json", &deployment(own()).to_string());
    used("other", own(), json!({}));
    let r = load(&tenant(), "web", &mine);
    assert_eq!(rule(&r), "kube:image_shared", "{r}");
    used("arm", own(), json!({"hostPID": true}));
    let r = load(&tenant(), "web", &mine);
    assert_eq!(rule(&r), "kube:image_privileged", "{r}");
    let may = json!({"tenant": {"namespaces": ["arm"], "exec_privileged": true}});
    let r = load(&may, "web", &mine);
    assert!(r.get("result").is_some(), "{r}");
    used("arm", own(), json!({}));
    let r = load(&tenant(), "web", &mine);
    assert_eq!(r["result"]["images"][0]["id"], "built", "{r}");
    assert!(!fx.root.join("state/kube/image.tar").exists());
    // Another build took the tag while it was saved.
    fx.put("swapped", "");
    let r = load(&tenant(), "web", &mine);
    assert_eq!(r["error"]["data"]["reason"], "changed", "{r}");
    assert!(!fx.root.join("state/kube/image.tar").exists());
    let r = load(&json!(ADMIN), "other", &json!(ADMIN));
    assert_eq!(r["error"]["data"]["kind"], "not_found", "{r}");
    let r = load(&tenant(), "other", &mine);
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{r}");
}

#[test]
fn jobs_are_made_counted_and_removed() {
    let Some(fx) = Fx::new(true) else { return };
    fx.put("deployments.json", r#"{"items":[]}"#);
    fx.put("deployment.json", &deployment(plain("arm")).to_string());
    let made = |name: &str, label: &str| {
        json!({"apiVersion": "batch/v1", "kind": "Job", "metadata": {"namespace": "arm",
            "name": name, "uid": "j1", "labels": {label: "true"},
            "annotations": {"hlctrl.io/workload": "Deployment/arm"}},
            "status": {"conditions": [{"type": "Complete", "status": "True"}]}})
    };
    let jobs = |n: usize| {
        let all: Vec<Value> = (0..n).map(|_| made("arm-job-1", "hlctrl.io/job")).collect();
        fx.put("jobs.json", &json!({"items": all}).to_string());
    };
    let start = json!({"namespace": "arm", "kind": "Deployment", "name": "arm", "uid": "d1",
                       "argv": ["id"]});
    jobs(1);
    let r = fx.kube("kube.job_start", &tenant(), start.clone());
    assert_eq!(r["result"]["workload"], "Deployment/arm", "{r}");
    assert_eq!(r["result"]["state"], "running");
    assert!(
        fx.argv()
            .contains("create --raw /apis/batch/v1/namespaces/arm/jobs -f -")
    );
    let r = fx.kube("kube.job_list", &tenant(), json!({}));
    assert_eq!(r["result"]["jobs"][0]["state"], "succeeded", "{r}");
    jobs(16);
    let r = fx.kube("kube.job_start", &tenant(), start);
    assert_eq!(kind(&r), "limit_exceeded", "{r}");

    let remove = json!({"namespace": "arm", "name": "arm-job-1"});
    fx.put("job.json", &made("arm-job-1", "app").to_string());
    let r = fx.kube("kube.job_remove", &tenant(), remove.clone());
    assert_eq!(kind(&r), "not_found", "{r}");
    fx.put("job.json", &made("arm-job-1", "hlctrl.io/job").to_string());
    let r = fx.kube("kube.job_remove", &tenant(), remove);
    assert_eq!(r["result"]["name"], "arm-job-1", "{r}");
    let sent = std::fs::read_to_string(fx.root.join("delete.json")).unwrap();
    assert!(sent.contains(r#""uid":"j1""#), "{sent}");
}

fn secret_call(fx: &Fx, method: &str, mut p: Value, tenant: Option<&str>) -> Value {
    p["role"] = match tenant {
        Some(ns) => json!({"tenant": {"namespaces": [ns]}}),
        None => json!("admin"),
    };
    fx.call(method, p).1
}

/// A new directory with a kustomization of the namespace that was asked for,
/// and only where nothing was.
#[test]
fn an_application_is_made_once() {
    let Some(fx) = Fx::new(true) else { return };
    let made = json!({"kind": "ConfigMap", "metadata": {"name": "c"}}).to_string();
    let create = |app: &str, ns: &str, role: &Value| {
        let p = json!({"app": app, "namespace": ns, "manifests": made});
        fx.kube("kube.create", role, p)
    };
    let r = create("blog", "other", &tenant());
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{r}");
    assert!(!fx.root.join("manifests/blog").exists());

    let r = create("blog", "arm", &tenant());
    assert!(
        r["result"]["dir"].as_str().unwrap().ends_with("/blog"),
        "{r}"
    );
    let read = |f: &str| std::fs::read_to_string(fx.root.join("manifests/blog").join(f)).unwrap();
    assert_eq!(read("app.yaml"), made);
    assert_eq!(
        read("kustomization.yaml"),
        "namespace: arm\nresources:\n- app.yaml\n"
    );
    // A tenant is not told whose the one that is there is.
    let r = create("blog", "arm", &tenant());
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{r}");
    let r = create("blog", "arm", &json!(ADMIN));
    assert_eq!(r["error"]["data"]["reason"], "exists", "{r}");

    // A name that YAML reads as something else stays a name.
    for ns in ["123", "null", "no", "1e3", "0x1f"] {
        let r = create(&format!("app-{ns}"), ns, &json!(ADMIN));
        let text = r["result"]["kustomization"].as_str().unwrap();
        assert_eq!(
            crate::kube::render::namespace(text).as_deref(),
            Some(ns),
            "{text}"
        );
        assert!(text.contains(&format!("namespace: \"{ns}\"")), "{text}");
    }

    // One that could not be finished is not in the way of the next try.
    let r = create("halfway", "arm", &json!(ADMIN));
    assert_eq!(kind(&r), "denied", "{r}");
    assert!(!fx.root.join("manifests/halfway").exists());

    for bad in ["", "a: [", "# nothing"] {
        let p = json!({"app": "x", "namespace": "arm", "manifests": bad});
        let r = fx.kube("kube.create", &json!(ADMIN), p);
        assert!(r["error"].is_object(), "{bad:?}: {r}");
        assert!(!fx.root.join("manifests/x").exists());
    }
}

/// What the standards look at: the containers as rendered, and the lines a
/// comment may explain, none of them from `secrets/`.
#[test]
fn a_diff_says_what_the_standards_look_at() {
    let Some(fx) = Fx::new(true) else { return };
    fx.app(&[deployment(plain("arm:2"))], &[]);
    fx.put(
        "manifests/arm/more.yaml",
        "# why hunter22\nimage: arm:2\nx: y\n- image: b # c\n",
    );
    fx.put("manifests/arm/secrets/x.yaml", "image: hidden\n");
    let d = fx.kube("kube.diff", &json!(ADMIN), arm(json!({})));
    let s = &d["result"]["standards"];
    assert_eq!(s["containers"][0]["image"], "arm:2", "{d}");
    let lines: Vec<&Value> = s["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["file"] == "more.yaml")
        .collect();
    assert_eq!(lines.len(), 2, "{d}");
    assert_eq!(lines[0]["above"], "# why <redacted>", "{d}");
    assert_eq!(lines[1]["line"], 4, "{d}");
    assert!(!s.to_string().contains("hidden"), "{d}");
}

/// What the secret ops write is what kustomize reads, and no answer holds a
/// value.
#[test]
fn an_applications_secrets() {
    let Some(fx) = Fx::new(true) else { return };
    let read = |f: &str| std::fs::read_to_string(fx.root.join("manifests").join(f)).unwrap();
    let set = |name: &str, key: Option<&str>, value: &str| {
        let mut to = json!({"app": "arm", "name": name});
        if let Some(k) = key {
            to["key"] = json!(k);
        }
        let p = json!({"role": "admin", "to": to, "value": StreamIn::for_bytes(value.as_bytes())});
        fx.call_with("kube.secret_set", p, Some(value.as_bytes())).1
    };
    let r = set("arr.env", Some("URL"), "it's #1 $x");
    assert_eq!(r["result"]["created"], false, "{r}");
    assert_eq!(
        read("arm/secrets/arr.env"),
        "API_KEY=hunter22\nURL=it's #1 $x\n"
    );
    let r = set("arr.env", Some("API_KEY"), "hunter33");
    assert_eq!(r["result"]["replaced"], true, "{r}");
    let r = set("arr.env", Some("URL"), " edge ");
    assert_eq!(kind(&r), "invalid_input", "{r}");
    assert!(!r.to_string().contains("edge "), "{r}");
    let r = set("token", None, "a\nb\n");
    assert_eq!(r["result"]["created"], true, "{r}");
    assert_eq!(read("arm/secrets/token"), "a\nb\n");

    let generate = |app: &str, name: &str, replace: bool| {
        let to = json!({"app": app, "name": name, "key": "K"});
        secret_call(
            &fx,
            "kube.secret_generate",
            json!({"to": to, "replace": replace}),
            None,
        )
    };
    assert_eq!(
        generate("whoami", "a.env", false)["result"]["created"],
        true
    );
    let first = read("whoami/secrets/a.env");
    assert!(
        first.starts_with("K=") && first.len() == 2 + 64 + 1,
        "{first}"
    );
    assert_eq!(
        generate("whoami", "a.env", false)["error"]["data"]["reason"],
        "exists"
    );
    assert_eq!(
        generate("whoami", "a.env", true)["result"]["replaced"],
        true
    );
    assert_ne!(read("whoami/secrets/a.env"), first);
    assert_eq!(kind(&generate("nothing", "a.env", false)), "not_found");

    // Across applications, and out of a compose project.
    std::fs::create_dir_all(fx.root.join("apps/web/secrets")).unwrap();
    std::fs::write(fx.root.join("apps/web/compose.yaml"), "services: {}\n").unwrap();
    std::fs::write(fx.root.join("apps/web/secrets/w.env"), "PW='p w'\n").unwrap();
    let to = json!({"app": "arm", "name": "arr.env", "key": "PW"});
    for from in [
        json!({"project": {"project": "web", "name": "w.env", "key": "PW"}}),
        json!({"app": {"app": "arm", "name": "arr.env", "key": "API_KEY"}}),
    ] {
        let p = json!({"from": from, "to": to, "replace": true});
        let r = secret_call(&fx, "kube.secret_copy", p, None);
        assert!(r["result"].is_object(), "{r}");
    }
    assert_eq!(
        read("arm/secrets/arr.env"),
        "API_KEY=hunter33\nURL=it's #1 $x\nPW=hunter33\n"
    );

    let r = secret_call(&fx, "kube.secret_list", json!({"app": "arm"}), None);
    let names: Vec<&str> = r["result"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["arr.env", "token"], "{r}");
    assert!(!r.to_string().contains("hunter"), "{r}");

    let delete = |p: Value| secret_call(&fx, "kube.secret_delete", p, None);
    let r = delete(json!({"app": "arm", "name": "arr.env", "key": "URL"}));
    assert!(r["result"]["after"].is_object(), "{r}");
    assert_eq!(
        read("arm/secrets/arr.env"),
        "API_KEY=hunter33\nPW=hunter33\n"
    );
    let r = delete(json!({"app": "arm", "name": "token"}));
    assert!(r["result"]["before"].is_object(), "{r}");
    assert!(!fx.root.join("manifests/arm/secrets/token").exists());
}

/// The `secrets/` of an application are floored as a project's are: no file op
/// reads, hashes or writes one, for the admin either, by any form of its path.
#[test]
fn an_applications_secrets_are_no_files() {
    use crate::floor::FloorRule;
    use crate::guard::Operation;
    use crate::ops::caller::Caller;

    let Some(fx) = Fx::new(true) else { return };
    let role = serde_json::from_value(json!({"tenant": {"projects": []}})).unwrap();
    let floor = |path: Value, caller: &Caller, op| {
        let path = serde_json::from_value(path).unwrap();
        crate::ops::check_fs(&fx.rt, &path, op, caller)
            .unwrap()
            .floor
    };
    for caller in [Caller::Admin, Caller::of(&role)] {
        for op in [Operation::Read, Operation::Mutate] {
            for (rel, want) in [
                ("arm/secrets/a.env", Some(FloorRule::SecretDir)),
                ("arm/base/SECRETS/a", Some(FloorRule::SecretDir)),
                ("secrets/a.env", Some(FloorRule::SecretDir)),
                ("arm/app.yaml", None),
            ] {
                let got = floor(json!({"root": "k3s", "rel": rel}), &caller, op);
                assert_eq!(got, want, "{rel} {op}");
            }
        }
    }
    let abs = fx.root.join("manifests/arm/secrets/a.env");
    let abs = crate::proto::types::FsAbsPath::parse(abs.to_str().unwrap()).unwrap();
    let abs = crate::proto::types::FsPathRef::Abs(abs);
    let got = crate::ops::check_fs(&fx.rt, &abs, Operation::Read, &Caller::Admin);
    assert_eq!(got.unwrap().floor, Some(FloorRule::SecretDir));
}

/// A tenant that may read an application's manifests is shown them without
/// the values of that application's `secrets/`.
#[test]
fn an_applications_files_are_scrubbed_with_its_own_secrets() {
    use crate::ops::caller::Caller;
    use crate::ops::scrub::Secrets;
    use crate::proto::error::HelperError;
    use crate::proto::role::Role;

    let Some(fx) = Fx::new(true) else { return };
    fx.put("manifests/arm/app.yaml", "x: hunter22\n");
    std::fs::create_dir_all(fx.root.join("manifests/other/secrets")).unwrap();
    fx.put("manifests/other/secrets/b.env", "K=correct-horse\n");
    let role: Role = serde_json::from_value(json!({"tenant": {"projects": []}})).unwrap();
    let scrubbed = |path: &str| {
        let path = serde_json::from_value(json!({"root": "k3s", "rel": path})).unwrap();
        let caller = Caller::of(&role);
        let c = crate::ops::check_fs(&fx.rt, &path, crate::guard::Operation::Read, &caller)?;
        let set = Secrets::path(&fx.rt, &caller, &c)?.set()?;
        Ok::<_, HelperError>(set.scrub_str("hunter22 correct-horse"))
    };
    assert_eq!(
        scrubbed("arm/app.yaml").unwrap(),
        "<redacted> correct-horse"
    );
    // In no application there is no set of its own.
    assert_eq!(scrubbed("README").unwrap_err().data["rule"], "tenant_scope");
}

/// A tenant reaches the secrets of an application that lies in its
/// namespaces, and is told nothing of any other.
#[test]
fn a_tenant_reaches_the_secrets_of_its_applications_alone() {
    let Some(fx) = Fx::new(true) else { return };
    let calls = || {
        let to = json!({"app": "arm", "name": "arr.env", "key": "K"});
        let own = json!({"app": {"app": "arm", "name": "arr.env", "key": "API_KEY"}});
        [
            ("kube.secret_list", json!({"app": "arm"})),
            ("kube.secret_generate", json!({"to": to, "replace": true})),
            (
                "kube.secret_copy",
                json!({"from": own, "to": to, "replace": true}),
            ),
            (
                "kube.secret_delete",
                json!({"app": "arm", "name": "arr.env", "key": "K"}),
            ),
        ]
    };
    let refused = |ns: &str| {
        for (m, p) in calls() {
            let r = secret_call(&fx, m, p, Some(ns));
            assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{m}: {r}");
        }
    };
    let kustomization = fx.root.join("manifests/arm/kustomization.yaml");
    // It names no namespace.
    std::fs::write(&kustomization, "resources: []\n").unwrap();
    refused("arm");
    std::fs::write(&kustomization, "namespace: arm\n").unwrap();
    refused("media");
    for (m, p) in calls() {
        let r = secret_call(&fx, m, p, Some("arm"));
        assert!(r["result"].is_object(), "{m}: {r}");
    }
    // One that is not there reads the same as another's.
    let r = secret_call(&fx, "kube.secret_list", json!({"app": "nope"}), Some("arm"));
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{r}");
    // A compose project is no namespace.
    let p = json!({"from": {"project": {"project": "web", "name": "a", "key": null}},
                   "to": {"app": "arm", "name": "b"}});
    let r = secret_call(&fx, "kube.secret_copy", p, Some("arm"));
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{r}");
    // What was applied of it lies elsewhere too.
    std::fs::create_dir_all(fx.root.join("state/kube")).unwrap();
    let app = crate::proto::kube_write::KubeApp::parse("arm").unwrap();
    let elsewhere = crate::proto::kube_write::ObjectRef {
        kind: "ConfigMap".into(),
        namespace: "media".into(),
        name: "x".into(),
    };
    Records::new(fx.root.join("state").display().to_string())
        .write(&app, &[elsewhere].into())
        .unwrap();
    refused("arm");
}
