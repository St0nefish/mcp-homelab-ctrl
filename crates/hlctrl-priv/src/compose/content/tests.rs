//! The compose content check, from rendered configs.

use serde_json::json;

use super::*;
use crate::compose::extract::Rendered;
use crate::compose::legacy::{content_check as check, content_volumes as volumes};
use crate::policy::Compose;
use crate::policy::load::parse_policy;
use crate::proto::types::ProjectName;

/// The rendered config, every image in it as if the helper pinned it (what
/// `full_check` finds for a service whose image a run pinned).
fn rendered(
    bytes: &[u8],
    project: &str,
) -> Result<Rendered, crate::compose::extract::ExtractError> {
    let mut r = crate::compose::extract::rendered(bytes, project)?;
    for f in r.facts.values_mut() {
        f.image_pinned = f.image.clone();
    }
    Ok(r)
}

fn policy() -> Compose {
    let yaml = r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /pool1/docker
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
    box/infer:
      image: ghcr.io/example/infer:2
      devices: [nvidia.com/gpu=0, nvidia.com/gpu=GPU-abc, vendor.com/npu=1]
      group_add: ["44"]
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
    // Listing devices does not admit a runtime.
    assert_eq!(
        verdicts("box", json!({"infer": infer(json!({"runtime": "nvidia"}))})),
        [v("infer", "runtime:nvidia", "capability:gpu")]
    );
}

/// `box/infer` lists exact devices; `ns/side` has the broad `gpu`.
fn infer(extra: serde_json::Value) -> serde_json::Value {
    let mut s = json!({"image": "ghcr.io/example/infer:2"});
    s.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    s
}

fn reservations(devices: serde_json::Value) -> serde_json::Value {
    json!({"deploy": {"resources": {"reservations": {"devices": devices}}}})
}

const RES: &str = "deploy.resources.reservations.devices";

#[test]
fn a_reservation_naming_devices_needs_each_one_listed() {
    let svc = |devices| json!({"infer": infer(reservations(devices))});
    // Listed ids, by the nvidia driver (named or implied) and by cdi.
    assert_eq!(
        verdicts(
            "box",
            svc(json!([
                {"driver": "nvidia", "device_ids": ["0", "GPU-abc"], "capabilities": ["gpu"]},
                {"device_ids": ["0"], "capabilities": ["gpu"]},
                {"driver": "cdi", "device_ids": ["vendor.com/npu=1"]}
            ]))
        ),
        [
            v("infer", &format!("{RES}:nvidia.com/gpu=0"), GRANTED),
            v("infer", &format!("{RES}:nvidia.com/gpu=GPU-abc"), GRANTED),
            v("infer", &format!("{RES}:nvidia.com/gpu=0"), GRANTED),
            v("infer", &format!("{RES}:vendor.com/npu=1"), GRANTED),
        ]
    );
    // One unlisted id refuses that id, not its listed sibling.
    assert_eq!(
        verdicts(
            "box",
            svc(json!([{"device_ids": ["0", "1"], "capabilities": ["gpu"]}]))
        ),
        [
            v("infer", &format!("{RES}:nvidia.com/gpu=0"), GRANTED),
            v(
                "infer",
                &format!("{RES}:nvidia.com/gpu=1"),
                "capability:devices"
            ),
        ]
    );
    // A cdi id is matched as written: the nvidia name is not the cdi one.
    assert_eq!(
        verdicts(
            "box",
            svc(json!([{"driver": "cdi", "device_ids": ["0", "vendor.com/npu=2"]}]))
        ),
        [
            v("infer", &format!("{RES}:0"), "capability:devices"),
            v(
                "infer",
                &format!("{RES}:vendor.com/npu=2"),
                "capability:devices"
            ),
        ]
    );
}

#[test]
fn a_request_for_any_device_needs_gpu() {
    // Each of these asks for any device: listing devices does not cover it.
    let any = [
        json!({"capabilities": ["gpu"]}),
        json!({"driver": "nvidia", "count": "all", "capabilities": ["gpu"]}),
        json!({"count": -1}),
        json!({"count": 1, "capabilities": ["gpu"]}),
        json!({"count": 1, "device_ids": ["0"]}),
        json!({"driver": "amd", "device_ids": ["0"]}),
        json!({"device_ids": ["0"], "options": {"visible": "all"}}),
        json!({"device_ids": [0]}),
        json!("gpu"),
    ];
    for entry in any {
        let services = |s: &str| json!({ s: infer(reservations(json!([entry.clone()]))) });
        assert_eq!(
            verdicts("box", services("infer")),
            [v("infer", RES, "capability:gpu")],
            "{entry}"
        );
        assert_eq!(
            verdicts("ns", services("side")),
            [v("side", RES, GRANTED)],
            "{entry}"
        );
    }
    // `gpu` covers named devices as well.
    assert_eq!(
        verdicts(
            "ns",
            json!({"side": reservations(json!([{"device_ids": ["7"]}]))})
        ),
        [v("side", &format!("{RES}:nvidia.com/gpu=7"), GRANTED)]
    );
}

#[test]
fn gpus_is_judged_like_a_reservation() {
    for (gpus, want) in [
        (json!("all"), vec![v("infer", "gpus", "capability:gpu")]),
        (
            json!([{"count": -1}]),
            vec![v("infer", "gpus", "capability:gpu")],
        ),
        (
            json!([{"driver": "nvidia", "device_ids": ["GPU-abc"]}]),
            vec![v("infer", "gpus:nvidia.com/gpu=GPU-abc", GRANTED)],
        ),
        (
            json!([{"device_ids": ["3"]}]),
            vec![v("infer", "gpus:nvidia.com/gpu=3", "capability:devices")],
        ),
        (json!([]), vec![]),
    ] {
        assert_eq!(
            verdicts("box", json!({"infer": infer(json!({"gpus": gpus}))})),
            want,
            "{gpus}"
        );
    }
    assert_eq!(
        verdicts("ns", json!({"side": {"image": "x", "gpus": "all"}})),
        [v("side", "gpus", GRANTED)]
    );
}

#[test]
fn a_cdi_name_in_devices_needs_listing() {
    let svc = |name: &str| json!({"infer": infer(json!({"devices": [name, "/dev/dri/renderD128:/dev/dri/renderD128"]}))});
    assert_eq!(
        verdicts("box", svc("nvidia.com/gpu=0")),
        [v("infer", "devices:nvidia.com/gpu=0", GRANTED)]
    );
    for name in [
        "nvidia.com/gpu=all",
        "nvidia.com/gpu=1",
        "cdi:nvidia.com/gpu=0",
    ] {
        assert_eq!(
            verdicts("box", svc(name)),
            [v("infer", &format!("devices:{name}"), "capability:devices")],
            "{name}"
        );
    }
    // No grant: refused; the broad `gpu` admits any.
    assert_eq!(
        verdicts(
            "web",
            json!({"app": {"image": "x", "devices": ["nvidia.com/gpu=0"]}})
        ),
        [v("app", "devices:nvidia.com/gpu=0", "capability:devices")]
    );
    assert_eq!(
        verdicts(
            "ns",
            json!({"side": {"image": "x", "devices": [{"source": "nvidia.com/gpu=all"}]}})
        ),
        [v("side", "devices:nvidia.com/gpu=all", GRANTED)]
    );
}

#[test]
fn listed_devices_are_scoped_to_the_service_and_its_image() {
    let s = infer(json!({
        "devices": ["nvidia.com/gpu=0"],
        "gpus": [{"device_ids": ["0"]}],
        "group_add": [44]
    }));
    // The sibling service and the same name in another project get nothing.
    for (project, svc) in [("box", "other"), ("web", "infer")] {
        let got = verdicts(project, json!({ svc: s.clone() }));
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(got.iter().all(|(_, _, r)| r != GRANTED), "{got:?}");
    }
    let want = |rule: &str| {
        vec![
            v("infer", "gpus:nvidia.com/gpu=0", rule),
            v("infer", "devices:nvidia.com/gpu=0", rule),
            v("infer", "group_add:44", rule),
        ]
    };
    assert_eq!(verdicts("box", json!({"infer": s.clone()})), want(GRANTED));
    let mut wrong = s;
    wrong["image"] = json!("ghcr.io/example/infer:3");
    assert_eq!(
        verdicts("box", json!({"infer": wrong})),
        want("capability:image_mismatch")
    );
}

/// A grant's pin admits nothing unless the image qualifies: the helper
/// pinned the run to its registry digest, and the project builds no image of
/// its repository. An unpinned service, or a build of its repository
/// anywhere in the project, is `capability:image_unverified`; a service the
/// helper pinned is matched by the name it pinned from.
#[test]
fn a_pin_admits_only_an_image_the_helper_pinned() {
    let yaml = r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /pool1/docker
    projects: true
compose:
  grants:
    net/vpn:
      image: ghcr.io/example/relay:1
      host_network: true
"#;
    let compose = parse_policy(yaml).unwrap().compose().clone();
    let got = |cfg: serde_json::Value, pinned: Option<&str>| -> Vec<(String, bool, String)> {
        let mut r = crate::compose::extract::rendered(cfg.to_string().as_bytes(), "net").unwrap();
        for f in r.facts.values_mut() {
            f.image_pinned = pinned.map(str::to_string);
        }
        check(&ProjectName::parse("net").unwrap(), &compose, &r.facts)
            .into_iter()
            .filter(|r| r.service.as_deref() == Some("vpn"))
            .map(|r| (r.path, r.allowed, r.rule))
            .collect()
    };
    let vpn = json!({"image": "ghcr.io/example/relay:1", "network_mode": "host"});
    let alone = json!({"services": {"vpn": vpn}});
    let one = |allowed: bool, rule: &str| {
        vec![("network_mode:host".to_string(), allowed, rule.to_string())]
    };
    let pin = Some("ghcr.io/example/relay:1");
    assert_eq!(got(alone.clone(), pin), one(true, GRANTED));
    assert_eq!(
        got(alone.clone(), None),
        one(false, "capability:image_unverified")
    );
    // The render shows the digest the helper pinned; the grant is matched
    // by the name it was pinned from.
    let digest = format!("ghcr.io/example/relay@sha256:{}", "a".repeat(64));
    let pinned = json!({"services": {"vpn": {"image": digest, "network_mode": "host"}}});
    assert_eq!(got(pinned.clone(), pin), one(true, GRANTED));
    assert_eq!(
        got(pinned.clone(), None),
        one(false, "capability:image_mismatch")
    );
    assert_eq!(
        got(pinned, Some("ghcr.io/example/relay:2")),
        one(false, "capability:image_mismatch")
    );
    // Another service builds an image of the pinned repository.
    let built = json!({"services": {"vpn": vpn, "b": {"image": "x:1",
        "build": {"context": ".", "tags": ["ghcr.io/example/relay:dev"]}}}});
    assert_eq!(got(built, pin), one(false, "capability:image_unverified"));
}

/// A privileged lifecycle hook needs the service's `privileged` grant.
#[test]
fn a_privileged_hook_needs_the_privileged_grant() {
    let svc = json!({"image": "x", "post_start": [{"command": ["x"], "privileged": true}],
                     "pre_stop": [{"command": ["y"]}]});
    assert_eq!(
        verdicts("web", json!({"app": svc.clone()})),
        [v(
            "app",
            "post_start[0].privileged",
            "capability:privileged"
        )]
    );
    assert_eq!(
        verdicts("mon", json!({"agent": svc})),
        [v("agent", "post_start[0].privileged", GRANTED)]
    );
}

/// An attachment to the `host` network is judged as `network_mode: host`.
#[test]
fn a_host_network_attachment_needs_the_host_network_grant() {
    let cfg = |svc: &str| {
        json!({
            "services": {svc: {"image": "x", "networks": {"hostnet": null}}},
            "networks": {"hostnet": {"name": "host", "external": true}}
        })
    };
    for (project, svc, rule) in [
        ("web", "app", "capability:host_network"),
        ("net", "side", GRANTED),
    ] {
        let r = rendered(cfg(svc).to_string().as_bytes(), project).unwrap();
        let got: Vec<(String, String)> =
            check(&ProjectName::parse(project).unwrap(), &policy(), &r.facts)
                .into_iter()
                .map(|r| (r.path, r.rule))
                .collect();
        assert_eq!(got, [("network_mode:host".to_string(), rule.to_string())]);
    }
}

/// A volume that is not the project's own is admitted only by the
/// service's grant naming it, under the grant's image pin.
#[test]
fn a_foreign_volume_needs_a_grant_naming_it() {
    let yaml = r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /pool1/docker
    projects: true
compose:
  grants:
    media/app:
      volumes: [library]
    media/pinned:
      image: ghcr.io/example/x:1
      volumes: [library]
"#;
    let compose = parse_policy(yaml).unwrap().compose().clone();
    let cfg = json!({"services": {"app": {"image": "x"}, "pinned": {"image": "ghcr.io/example/x:1"},
                                   "other": {"image": "x"}}});
    let r = rendered(cfg.to_string().as_bytes(), "media").unwrap();
    let foreign = |service: &str, name: &str, refusal| ForeignVolume {
        service: service.into(),
        name: name.into(),
        read_only: false,
        refusal,
    };
    let got: Vec<(String, String, String)> = volumes(
        &ProjectName::parse("media").unwrap(),
        &compose,
        &r.facts,
        &[
            foreign("app", "library", Fixed::UnownedVolume),
            foreign("app", "db_data", Fixed::OtherProjectVolume),
            foreign("other", "library", Fixed::UnownedVolume),
            foreign("pinned", "library", Fixed::OtherProjectVolume),
        ],
    )
    .into_iter()
    .map(|r| {
        assert_eq!(r.kind, HostPathKind::VolumeExisting);
        (r.service.unwrap(), r.path, r.rule)
    })
    .collect();
    assert_eq!(
        got,
        [
            v("app", "library", GRANTED),
            v("app", "db_data", "other_project_volume"),
            v("other", "library", "unowned_volume"),
            v("pinned", "library", GRANTED),
        ]
    );
}

/// `annotations`, a logging driver or option that leaves the node, and an
/// OOM exemption are each refused unless the service's grant sets the
/// matching flag; a local log with harmless options and a non-negative
/// `oom_score_adj` are no capability.
#[test]
fn annotations_logging_and_oom_need_a_grant() {
    let yaml = r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /pool1/docker
    projects: true
compose:
  grants:
    web/granted:
      annotations: true
      logging: true
      oom: true
"#;
    let compose = parse_policy(yaml).unwrap().compose().clone();
    let svc = json!({
        "image": "x",
        "annotations": {"cdi.k8s.io/x": "nvidia.com/gpu=0"},
        "logging": {"driver": "syslog", "options": {"syslog-address": "unix:///run/x"}},
        "oom_score_adj": -1000,
        "oom_kill_disable": true
    });
    let local = json!({
        "image": "x",
        "logging": {"driver": "json-file", "options": {"max-size": "10m", "mode": "non-blocking",
                                                       "fluentd-address": "x:1"}},
        "oom_score_adj": 500
    });
    let journal = json!({"image": "x", "annotations": ["a.b=c"],
                         "logging": {"options": {"tag": "x", "gelf-address": "udp://x"}}});
    let cfg =
        json!({"services": {"plain": svc, "granted": svc, "local": local, "journal": journal}});
    let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
    let got: Vec<(String, String, String)> =
        check(&ProjectName::parse("web").unwrap(), &compose, &r.facts)
            .into_iter()
            .map(|r| (r.service.unwrap(), r.path, r.rule))
            .collect();
    let refused = |s: &str| {
        vec![
            v(s, "annotations:cdi.k8s.io/x", "capability:annotations"),
            v(s, "logging.driver:syslog", "capability:logging"),
            v(s, "oom_score_adj:-1000", "capability:oom"),
            v(s, "oom_kill_disable", "capability:oom"),
        ]
    };
    let mut want = Vec::new();
    want.extend(
        refused("granted")
            .into_iter()
            .map(|(s, p, _)| (s, p, GRANTED.to_string())),
    );
    want.extend([
        v("journal", "annotations:a.b", "capability:annotations"),
        v(
            "journal",
            "logging.options.gelf-address",
            "capability:logging",
        ),
        v(
            "local",
            "logging.options.fluentd-address",
            "capability:logging",
        ),
    ]);
    want.extend(refused("plain"));
    assert_eq!(got, want);
}
