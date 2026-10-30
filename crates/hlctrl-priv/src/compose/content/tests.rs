//! The compose content check, from rendered configs.

use serde_json::json;

use super::*;
use crate::compose::extract::rendered;
use crate::policy::load::parse_policy;

fn policy() -> Compose {
    let yaml = r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /fast/docker
    projects: true
compose:
  grants:
    media-curator/whisper:
      image: ghcr.io/example/whisper:1.2@sha256:abcd
      gpu: true
      group_add: [video]
    net/vpn:
      cap_add: [NET_ADMIN, NET_RAW]
      host_network: true
      device_cgroup_rules: true
    mon/agent:
      privileged: true
      host_pid: true
      unconfined: true
    ns/side:
      host_network: true
      host_pid: true
      host_ipc: true
      gpu: true
"#;
    parse_policy(yaml)
        .expect("fixture policy")
        .compose()
        .clone()
}

/// The `(service, path, rule)` of every report for `project` rendering
/// `services`.
fn verdicts(project: &str, services: serde_json::Value) -> Vec<(String, String, String)> {
    let cfg = json!({ "services": services });
    let r = rendered(cfg.to_string().as_bytes(), project).unwrap();
    let project = ProjectName::parse(project).unwrap();
    check(&project, &policy(), &r.facts)
        .into_iter()
        .map(|r| {
            assert_eq!(r.kind, HostPathKind::Capability);
            assert_eq!(r.allowed, r.rule == GRANTED, "{r:?}");
            (r.service.unwrap(), r.path, r.rule)
        })
        .collect()
}

fn v(s: &str, p: &str, r: &str) -> (String, String, String) {
    (s.into(), p.into(), r.into())
}

#[test]
fn every_capability_is_refused_by_default() {
    let got = verdicts(
        "web",
        json!({"app": {
            "image": "nginx",
            "privileged": true,
            "cap_add": ["NET_ADMIN", "cap_sys_admin"],
            "network_mode": "host",
            "pid": "host",
            "ipc": "host",
            "uts": "host",
            "cgroup": "host",
            "userns_mode": "host",
            "security_opt": ["apparmor=unconfined", "no-new-privileges:true"],
            "device_cgroup_rules": ["c 189:* rmw"],
            "group_add": ["video"],
            "gpus": "all",
            "deploy": {"resources": {"reservations": {"devices": [{"capabilities": ["gpu"]}]}}}
        }}),
    );
    assert_eq!(
        got,
        [
            v("app", "privileged", "capability:privileged"),
            v("app", "cap_add:NET_ADMIN", "capability:cap_add"),
            v("app", "cap_add:cap_sys_admin", "capability:cap_add"),
            v("app", "pid:host", "capability:host_namespace"),
            v("app", "network_mode:host", "capability:host_network"),
            v("app", "ipc:host", "capability:host_namespace"),
            v("app", "userns_mode:host", "capability:host_namespace"),
            v("app", "uts:host", "capability:host_namespace"),
            v("app", "cgroup:host", "capability:host_namespace"),
            v(
                "app",
                "security_opt:apparmor=unconfined",
                "capability:unconfined"
            ),
            v(
                "app",
                "device_cgroup_rules:c 189:* rmw",
                "capability:device_cgroup_rules"
            ),
            v("app", "gpus", "capability:gpu"),
            v(
                "app",
                "deploy.resources.reservations.devices",
                "capability:gpu"
            ),
            v("app", "group_add:video", "capability:group_add"),
        ]
    );
}

#[test]
fn an_ordinary_service_gets_no_report() {
    let got = verdicts(
        "web",
        json!({"app": {
            "image": "nginx",
            "cap_add": [],
            "network_mode": "bridge",
            "runtime": "runc",
            "security_opt": ["no-new-privileges:true"],
            "devices": ["/dev/dri:/dev/dri"]
        }}),
    );
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn a_grant_admits_exactly_its_allowances() {
    let got = verdicts(
        "net",
        json!({"vpn": {
            "image": "wireguard",
            "cap_add": ["CAP_NET_ADMIN", "net_raw", "SYS_MODULE", "ALL"],
            "network_mode": "host",
            "pid": "host",
            "device_cgroup_rules": ["c 10:200 rwm"],
            "privileged": true
        }}),
    );
    assert_eq!(
        got,
        [
            v("vpn", "privileged", "capability:privileged"),
            v("vpn", "cap_add:CAP_NET_ADMIN", GRANTED),
            v("vpn", "cap_add:net_raw", GRANTED),
            // One granted capability does not cover another.
            v("vpn", "cap_add:SYS_MODULE", "capability:cap_add"),
            v("vpn", "cap_add:ALL", "capability:cap_add"),
            v("vpn", "pid:host", "capability:host_namespace"),
            v("vpn", "network_mode:host", GRANTED),
            v("vpn", "device_cgroup_rules:c 10:200 rwm", GRANTED),
        ]
    );
    let got = verdicts(
        "mon",
        json!({"agent": {
            "image": "x",
            "privileged": true,
            "pid": "host",
            "ipc": "host",
            "security_opt": ["seccomp=unconfined", "label=disable"]
        }}),
    );
    assert_eq!(
        got,
        [
            v("agent", "privileged", GRANTED),
            v("agent", "pid:host", GRANTED),
            v("agent", "ipc:host", "capability:host_namespace"),
            v("agent", "security_opt:seccomp=unconfined", GRANTED),
            v("agent", "security_opt:label=disable", GRANTED),
        ]
    );
}

#[test]
fn a_grant_covers_only_its_own_project_and_service() {
    let gpu = json!({
        "image": "ghcr.io/example/whisper:1.2@sha256:abcd",
        "deploy": {"resources": {"reservations": {"devices": [{"capabilities": ["gpu"]}]}}},
        "group_add": ["video", "render"]
    });
    let got = verdicts(
        "media-curator",
        json!({"whisper": gpu.clone(), "api": gpu.clone()}),
    );
    assert_eq!(
        got,
        [
            v(
                "api",
                "deploy.resources.reservations.devices",
                "capability:gpu"
            ),
            v("api", "group_add:video", "capability:group_add"),
            v("api", "group_add:render", "capability:group_add"),
            v("whisper", "deploy.resources.reservations.devices", GRANTED),
            v("whisper", "group_add:video", GRANTED),
            v("whisper", "group_add:render", "capability:group_add"),
        ]
    );
    // The same service name in another project has no grant.
    let got = verdicts("other", json!({"whisper": gpu}));
    assert!(got.iter().all(|(_, _, r)| r != GRANTED), "{got:?}");
}

#[test]
fn a_pinned_image_must_match_and_not_be_built() {
    let svc = |extra: serde_json::Value| {
        let mut s = json!({"gpus": "all", "group_add": ["video", "render"]});
        s.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({ "whisper": s })
    };
    let want = |rule: &str| {
        vec![
            v("whisper", "gpus", rule),
            v("whisper", "group_add:video", rule),
            // Not granted at all: its own rule, whatever the image.
            v("whisper", "group_add:render", "capability:group_add"),
        ]
    };
    let pinned = "ghcr.io/example/whisper:1.2@sha256:abcd";
    assert_eq!(
        verdicts("media-curator", svc(json!({"image": pinned}))),
        want(GRANTED)
    );
    for extra in [
        json!({"image": "ghcr.io/example/whisper:1.2"}),
        json!({"image": "ghcr.io/evil/whisper:1.2@sha256:abcd"}),
        json!({}),
        json!({"image": pinned, "build": {"context": "."}}),
    ] {
        assert_eq!(
            verdicts("media-curator", svc(extra.clone())),
            want("capability:image_mismatch"),
            "{extra}"
        );
    }
}

#[test]
fn sharing_another_containers_namespace_needs_the_host_grant() {
    let side = json!({
        "image": "x",
        "network_mode": "container:vpn",
        "ipc": "container:db"
    });
    let want = |rule: &str, net: &str| {
        vec![
            v("side", "network_mode:container:vpn", net),
            v("side", "ipc:container:db", rule),
        ]
    };
    // Refused without a grant, by the same rule as `host`.
    assert_eq!(
        verdicts("web", json!({"side": side.clone()})),
        want("capability:host_namespace", "capability:host_network")
    );
    // Allowed by the grant that admits `host` for the same key.
    assert_eq!(
        verdicts("ns", json!({"side": side.clone()})),
        want(GRANTED, GRANTED)
    );
}

#[test]
fn sharing_a_service_of_the_same_project_is_no_capability() {
    let got = verdicts(
        "web",
        json!({
            "vpn": {"image": "x"},
            "db": {"image": "x"},
            "side": {
                "image": "x",
                "network_mode": "service:vpn",
                "pid": "service:db",
                "ipc": "service:db",
                "uts": "service:db",
                "cgroup": "service:db",
                "userns_mode": "service:db"
            }
        }),
    );
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn sharing_a_service_the_project_does_not_have_is_refused_whatever_the_grant() {
    let side = json!({
        "image": "x",
        "network_mode": "service:vpn",
        "pid": "service:db"
    });
    let want = vec![
        v("side", "pid:service:db", "capability:host_namespace"),
        v(
            "side",
            "network_mode:service:vpn",
            "capability:host_network",
        ),
    ];
    assert_eq!(verdicts("web", json!({"side": side.clone()})), want);
    // `ns/side` grants host_network and host_pid: still refused.
    assert_eq!(verdicts("ns", json!({"side": side})), want);
}

#[test]
fn a_service_share_chain_is_judged_at_its_host_namespaced_end() {
    // side -> service:relay -> service:vpn, and vpn shares the host's
    // network: only vpn is reported, and refused without its own grant.
    let services = |vpn_mode: &str| {
        json!({
            "vpn": {"image": "x", "network_mode": vpn_mode},
            "relay": {"image": "x", "network_mode": "service:vpn"},
            "side": {"image": "x", "network_mode": "service:relay"}
        })
    };
    assert_eq!(
        verdicts("web", services("host")),
        [v("vpn", "network_mode:host", "capability:host_network")]
    );
    assert_eq!(
        verdicts("web", services("container:other")),
        [v(
            "vpn",
            "network_mode:container:other",
            "capability:host_network"
        )]
    );
    // The consumers add nothing when the end is not host-namespaced.
    assert!(verdicts("web", services("bridge")).is_empty());
    // Granting the end (`net/vpn` has host_network) admits the chain.
    assert_eq!(
        verdicts("net", services("host")),
        [v("vpn", "network_mode:host", GRANTED)]
    );
}

#[test]
fn a_runtime_other_than_runc_is_a_gpu_request() {
    let svc = json!({"side": {"image": "x", "runtime": "nvidia"}});
    assert_eq!(
        verdicts("web", svc.clone()),
        [v("side", "runtime:nvidia", "capability:gpu")]
    );
    assert_eq!(verdicts("ns", svc), [v("side", "runtime:nvidia", GRANTED)]);
    for runtime in [json!("runc"), json!(""), json!(null)] {
        let got = verdicts("web", json!({"side": {"image": "x", "runtime": runtime}}));
        assert!(got.is_empty(), "{runtime}: {got:?}");
    }
}
