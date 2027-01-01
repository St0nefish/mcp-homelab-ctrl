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

use super::register_with;
use crate::compose::project::ComposeProjectResolver;
use crate::exec::{Program, Programs};
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::Roots;
use crate::kube::Access;
use crate::lock::{LockDirs, Locker};
use crate::ops::{Runtime, RuntimePolicySource};
use crate::policy::load::parse_policy;
use crate::proto::ops::{Features, Platform};
use crate::proto::wire::Request;
use crate::server::{Dispatcher, NoLog, Server, StaticHost, peer_cred};

const SCRIPT: &str = r#"#!/bin/sh
T='@T@'
printf '%s\n' "$*" >> "$T/argv.log"
# kubectl --kubeconfig <fd> --request-timeout=0 get --raw <path>
[ "$(cat "$3")" = "the credential" ] || { echo 'no credential' >&2; exit 1; }
[ -e "$T/revoked" ] && { echo 'error: You must be logged in to the server (the server has asked for the client to provide credentials)' >&2; exit 1; }
case "$7" in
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
        for d in ["apps", "manifests/arm/secrets", "manifests/whoami"] {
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
        let section = if opted_in {
            format!("kubernetes:\n  manifests: \"{r}/manifests\"\n")
        } else {
            String::new()
        };
        let policy = parse_policy(&format!(
            "version: 1\npeer_uid: {uid}\nroots:\n  apps:\n    path: \"{r}/apps\"\n    \
             projects: true\n{section}"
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
        let programs = Arc::new(Programs::for_tests(
            Platform::Debian,
            &[(Program::K3s, script.to_str().unwrap())],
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
        let mut d = Dispatcher::new();
        register_with(&mut d, &self.rt, &self.access);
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
    assert_eq!(argv.lines().count(), 4, "{argv}");
    for l in argv.lines() {
        assert!(l.starts_with("kubectl --kubeconfig /proc/self/fd/"), "{l}");
        assert!(l.contains(" --request-timeout=0 get --raw /api"), "{l}");
    }
}

#[test]
fn a_tenant_is_refused_before_anything_runs() {
    let Some(fx) = Fx::new(true) else { return };
    let role = json!({"tenant": {"projects": ["arm"]}});
    for (m, mut p) in [
        ("kube.list", json!({})),
        ("kube.stats", json!({})),
        ("kube.pod", json!({"namespace": "arm", "pod": "arm-1"})),
        (
            "kube.logs",
            json!({"namespace": "arm", "pod": "arm-1", "container": "arm", "tail": 5}),
        ),
    ] {
        p["role"] = role.clone();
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
