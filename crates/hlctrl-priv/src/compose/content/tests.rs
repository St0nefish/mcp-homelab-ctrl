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
    net/side:
      host_network: true
    net/pinned:
      image: ghcr.io/example/relay:1
      host_network: true
    ns/side:
      host_network: true
      host_pid: true
      host_ipc: true
      host_uts: true
      host_cgroup: true
      host_userns: true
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
fn sharing_the_network_of_a_service_with_its_own_is_no_capability() {
    let got = verdicts(
        "web",
        json!({
            "vpn": {"image": "x"},
            "side": {"image": "x", "network_mode": "service:vpn"}
        }),
    );
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn any_other_service_namespace_share_needs_the_sharers_own_grant() {
    let services = json!({
        "db": {"image": "x"},
        "side": {
            "image": "x",
            "pid": "service:db",
            "ipc": "service:db",
            "userns_mode": "service:db",
            "uts": "service:db",
            "cgroup": "service:db"
        }
    });
    let want = |rule: &str| {
        vec![
            v("side", "pid:service:db", rule),
            v("side", "ipc:service:db", rule),
            v("side", "userns_mode:service:db", rule),
            v("side", "uts:service:db", rule),
            v("side", "cgroup:service:db", rule),
        ]
    };
    // An ordinary target does not make the share ordinary.
    assert_eq!(
        verdicts("web", services.clone()),
        want("capability:host_namespace")
    );
    // `ns/side` grants every host_* namespace.
    assert_eq!(verdicts("ns", services), want(GRANTED));
    // One grant does not cover another key: `mon/agent` grants only host_pid.
    assert_eq!(
        verdicts(
            "mon",
            json!({
                "db": {"image": "x"},
                "agent": {"image": "x", "pid": "service:db", "ipc": "service:db"}
            })
        ),
        [
            v("agent", "pid:service:db", GRANTED),
            v("agent", "ipc:service:db", "capability:host_namespace"),
        ]
    );
}

#[test]
fn sharing_a_service_the_project_does_not_have() {
    let side = json!({
        "image": "x",
        "network_mode": "service:vpn",
        "pid": "service:db"
    });
    assert_eq!(
        verdicts("web", json!({"side": side.clone()})),
        [
            v("side", "pid:service:db", "capability:host_namespace"),
            v(
                "side",
                "network_mode:service:vpn",
                "capability:host_network"
            ),
        ]
    );
    // `ns/side` grants host_network and host_pid: the network share is
    // still refused, the pid share is judged like `host`.
    assert_eq!(
        verdicts("ns", json!({"side": side})),
        [
            v("side", "pid:service:db", GRANTED),
            v(
                "side",
                "network_mode:service:vpn",
                "capability:host_network"
            ),
        ]
    );
}

#[test]
fn a_network_share_chain_that_loops_is_refused_whatever_the_grant() {
    let got = verdicts(
        "ns",
        json!({
            "side": {"image": "x", "network_mode": "service:relay"},
            "relay": {"image": "x", "network_mode": "service:side"}
        }),
    );
    assert_eq!(
        got,
        [
            v(
                "relay",
                "network_mode:service:side",
                "capability:host_network"
            ),
            v(
                "side",
                "network_mode:service:relay",
                "capability:host_network"
            ),
        ]
    );
    let got = verdicts(
        "ns",
        json!({"side": {"image": "x", "network_mode": "service:side"}}),
    );
    assert_eq!(
        got,
        [v(
            "side",
            "network_mode:service:side",
            "capability:host_network"
        )]
    );
}

#[test]
fn a_sibling_of_a_granted_host_network_service_needs_its_own_grant() {
    let services = |sharer: &str| {
        json!({
            "vpn": {"image": "x", "network_mode": "host"},
            sharer: {"image": "x", "network_mode": "service:vpn"}
        })
    };
    // `net/vpn` is granted host_network; `net/evil` has no grant.
    assert_eq!(
        verdicts("net", services("evil")),
        [
            v(
                "evil",
                "network_mode:service:vpn",
                "capability:host_network"
            ),
            v("vpn", "network_mode:host", GRANTED),
        ]
    );
    // `net/side` has its own host_network grant.
    assert_eq!(
        verdicts("net", services("side")),
        [
            v("side", "network_mode:service:vpn", GRANTED),
            v("vpn", "network_mode:host", GRANTED),
        ]
    );
}

#[test]
fn the_sharers_own_image_pin_is_enforced() {
    let services = |image: &str| {
        json!({
            "vpn": {"image": "x", "network_mode": "host"},
            "pinned": {"image": image, "network_mode": "service:vpn"}
        })
    };
    assert_eq!(
        verdicts("net", services("ghcr.io/example/relay:1")),
        [
            v("pinned", "network_mode:service:vpn", GRANTED),
            v("vpn", "network_mode:host", GRANTED),
        ]
    );
    assert_eq!(
        verdicts("net", services("ghcr.io/evil/relay:1")),
        [
            v(
                "pinned",
                "network_mode:service:vpn",
                "capability:image_mismatch"
            ),
            v("vpn", "network_mode:host", GRANTED),
        ]
    );
}

#[test]
fn a_service_share_chain_is_judged_at_its_host_namespaced_end() {
    // side -> service:relay -> service:vpn: every link is judged as if it
    // had set vpn's network_mode itself.
    let services = |vpn_mode: &str| {
        json!({
            "vpn": {"image": "x", "network_mode": vpn_mode},
            "relay": {"image": "x", "network_mode": "service:vpn"},
            "side": {"image": "x", "network_mode": "service:relay"}
        })
    };
    for end in ["host", "container:other"] {
        assert_eq!(
            verdicts("web", services(end)),
            [
                v(
                    "relay",
                    "network_mode:service:vpn",
                    "capability:host_network"
                ),
                v(
                    "side",
                    "network_mode:service:relay",
                    "capability:host_network"
                ),
                v(
                    "vpn",
                    &format!("network_mode:{end}"),
                    "capability:host_network"
                ),
            ],
            "{end}"
        );
    }
    // Granting the end (`net/vpn` has host_network) admits only the end;
    // `net/side` has its own grant, `net/relay` has none.
    assert_eq!(
        verdicts("net", services("host")),
        [
            v(
                "relay",
                "network_mode:service:vpn",
                "capability:host_network"
            ),
            v("side", "network_mode:service:relay", GRANTED),
            v("vpn", "network_mode:host", GRANTED),
        ]
    );
    // A chain that ends at a network of its own needs no grant.
    assert!(verdicts("web", services("bridge")).is_empty());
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
