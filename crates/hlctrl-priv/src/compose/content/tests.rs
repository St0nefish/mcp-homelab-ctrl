//! The compose content check, from rendered configs, decided for each
//! caller.
//!
//! Every case is judged once ([`check`]) and decided three times
//! ([`decide`]), a matrix of callers:
//!
//! - **admin**: every capability is admitted (`ok:admin`); only a `Keep`
//!   finding (a `network_mode: service:` chain that names no service or
//!   loops) is refused.
//! - **bare**: a tenant with an empty allowance: refused every capability
//!   with the rule the judge named.
//! - **granted**: a tenant holding the allowance the test builds: a
//!   capability the allowance names is admitted as `ok:allowance:<field>`,
//!   the rest is refused as for bare.
//!
//! A verdict is written `ok:<rule>` when admitted, the refusal's rule when
//! not.

use serde_json::json;

use super::*;
use crate::baseline::Baseline;
use crate::compose::decide::decide;
use crate::compose::extract::Rendered;
use crate::compose::hostfs::RealHostFs;
use crate::compose::judge::{Findings, ImageFacts};
use crate::ops::caller::Caller;
use crate::proto::docker_ops::HostPathReport;
use crate::proto::role::{
    Allowance, AllowanceFields, CapName, CgroupRule, DeviceName, GroupName, ImageRef,
    LogDriverName, Mode, NamespaceKind, NetworkName, ProjectSet, Role, SecurityOpt, TenantRole,
    VolumeGrant, VolumeName,
};
use crate::proto::types::{ProjectName, ServiceName};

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

// ---------------------------------------------------------------------------
// Allowances
// ---------------------------------------------------------------------------

fn tenant(allowance: Allowance) -> Caller {
    Caller::of(&Role::Tenant(Box::new(TenantRole::new(
        ProjectSet::one(ProjectName::parse("web").unwrap()),
        allowance,
    ))))
}

/// An allowance for the services named: each service's own entry.
fn services(entries: Vec<(&str, AllowanceFields)>) -> Allowance {
    Allowance {
        services: entries
            .into_iter()
            .map(|(s, f)| (ServiceName::parse(s).unwrap(), f))
            .collect(),
        ..Allowance::default()
    }
}

/// An allowance whose `all` entry is `fields`.
fn all(fields: AllowanceFields) -> Allowance {
    Allowance {
        all: fields,
        ..Allowance::default()
    }
}

fn none() -> Allowance {
    Allowance::default()
}

fn pin(image: &str) -> Option<ImageRef> {
    Some(ImageRef::parse(image).unwrap())
}

fn caps(names: &[&str]) -> Vec<CapName> {
    names.iter().map(|n| CapName::parse(n).unwrap()).collect()
}

fn groups(names: &[&str]) -> Vec<GroupName> {
    names.iter().map(|n| GroupName::parse(n).unwrap()).collect()
}

fn opts(names: &[&str]) -> Vec<SecurityOpt> {
    names
        .iter()
        .map(|n| SecurityOpt::parse(n).unwrap())
        .collect()
}

fn cgroup_rules(names: &[&str]) -> Vec<CgroupRule> {
    names
        .iter()
        .map(|n| CgroupRule::parse(n).unwrap())
        .collect()
}

fn devices(names: &[&str]) -> Vec<DeviceName> {
    names
        .iter()
        .map(|n| DeviceName::parse(n).unwrap())
        .collect()
}

fn every_namespace() -> Vec<NamespaceKind> {
    vec![
        NamespaceKind::Pid,
        NamespaceKind::Ipc,
        NamespaceKind::Uts,
        NamespaceKind::Cgroup,
        NamespaceKind::Userns,
    ]
}

fn host_network() -> AllowanceFields {
    AllowanceFields {
        host_network: true,
        ..AllowanceFields::default()
    }
}

fn gpu() -> AllowanceFields {
    AllowanceFields {
        gpu: true,
        ..AllowanceFields::default()
    }
}

// ---------------------------------------------------------------------------
// The matrix
// ---------------------------------------------------------------------------

const ADMIN: &str = "ok:admin";

/// The verdicts for `[admin, bare, granted]`.
type Verdicts = [String; 3];

/// `(service, path, verdicts)` of one report.
type Row = (String, String, Verdicts);

/// Admitted for an admin; a bare tenant is refused with `rule`; the granted
/// tenant's allowance field `field` admits it.
fn by(rule: &str, field: &str) -> Verdicts {
    [ADMIN.into(), rule.into(), format!("ok:allowance:{field}")]
}

/// Admitted for an admin; refused with `rule` for a tenant whatever it holds.
fn refused(rule: &str) -> Verdicts {
    [ADMIN.into(), rule.into(), rule.into()]
}

/// Refused with `rule` for every caller, admin included (a `Keep`).
fn keep(rule: &str) -> Verdicts {
    [rule.into(), rule.into(), rule.into()]
}

fn row(service: &str, path: &str, v: Verdicts) -> Row {
    (service.into(), path.into(), v)
}

fn verdict(r: &HostPathReport) -> String {
    if r.allowed {
        format!("ok:{}", r.rule)
    } else {
        r.rule.clone()
    }
}

/// `findings` decided for the admin, a bare tenant and a tenant holding
/// `granted`, one row per report.
fn rows_of(findings: &Findings, granted: &Allowance) -> Vec<Row> {
    let run = |c: &Caller| decide(findings, c, &Baseline::empty(), &RealHostFs).reports;
    let (a, b, g) = (
        run(&Caller::of(&Role::Admin)),
        run(&tenant(none())),
        run(&tenant(granted.clone())),
    );
    assert_eq!(a.len(), b.len());
    assert_eq!(a.len(), g.len());
    a.iter()
        .zip(&b)
        .zip(&g)
        .map(|((a, b), g)| {
            assert_eq!((&a.service, &a.path), (&b.service, &b.path));
            assert_eq!((&a.service, &a.path), (&g.service, &g.path));
            (
                a.service.clone().unwrap(),
                a.path.clone(),
                [verdict(a), verdict(b), verdict(g)],
            )
        })
        .collect()
}

/// The rows for `project` rendering `services`, decided against `granted`.
fn verdicts(services: serde_json::Value, granted: &Allowance) -> Vec<Row> {
    let cfg = json!({ "services": services });
    let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
    let findings = Findings::new(check(&r.facts)).with_images(ImageFacts::all(&r.facts));
    let rows = rows_of(&findings, granted);
    for j in findings.ordered() {
        assert_eq!(j.kind, HostPathKind::Capability);
    }
    rows
}

#[test]
fn every_capability_is_admitted_by_the_field_that_names_it() {
    let full = all(AllowanceFields {
        privileged: true,
        cap_add: caps(&["NET_ADMIN", "SYS_ADMIN"]),
        host_network: true,
        host_namespaces: every_namespace(),
        security_opt: opts(&["apparmor=unconfined"]),
        gpu: true,
        group_add: groups(&["video"]),
        ..AllowanceFields::default()
    });
    let got = verdicts(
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
        &full,
    );
    let ns = |path| {
        row(
            "app",
            path,
            by("capability:host_namespace", "host_namespaces"),
        )
    };
    assert_eq!(
        got,
        [
            row(
                "app",
                "privileged",
                by("capability:privileged", "privileged")
            ),
            row(
                "app",
                "cap_add:NET_ADMIN",
                by("capability:cap_add", "cap_add")
            ),
            row(
                "app",
                "cap_add:cap_sys_admin",
                by("capability:cap_add", "cap_add")
            ),
            ns("pid:host"),
            row(
                "app",
                "network_mode:host",
                by("capability:host_network", "host_network")
            ),
            ns("ipc:host"),
            ns("userns_mode:host"),
            ns("uts:host"),
            ns("cgroup:host"),
            row(
                "app",
                "security_opt:apparmor=unconfined",
                by("capability:unconfined", "security_opt")
            ),
            // An allowance cannot name a wildcard rule.
            row(
                "app",
                "device_cgroup_rules:c 189:* rmw",
                refused("capability:device_cgroup_rules")
            ),
            row("app", "gpus", by("capability:gpu", "gpu")),
            row(
                "app",
                "deploy.resources.reservations.devices",
                by("capability:gpu", "gpu")
            ),
            row(
                "app",
                "group_add:video",
                by("capability:group_add", "group_add")
            ),
        ]
    );
}

#[test]
fn an_ordinary_service_gets_no_report() {
    let got = verdicts(
        json!({"app": {
            "image": "nginx",
            "cap_add": [],
            "network_mode": "bridge",
            "runtime": "runc",
            "security_opt": ["no-new-privileges:true"],
            "devices": ["/dev/dri:/dev/dri"]
        }}),
        &none(),
    );
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn an_allowance_admits_exactly_what_it_names() {
    let got = verdicts(
        json!({"vpn": {
            "image": "wireguard",
            "cap_add": ["CAP_NET_ADMIN", "net_raw", "SYS_MODULE", "ALL"],
            "network_mode": "host",
            "pid": "host",
            "device_cgroup_rules": ["c 10:200 rwm"],
            "privileged": true
        }}),
        &services(vec![(
            "vpn",
            AllowanceFields {
                cap_add: caps(&["NET_ADMIN", "NET_RAW"]),
                host_network: true,
                device_cgroup_rules: cgroup_rules(&["c 10:200 rwm"]),
                ..AllowanceFields::default()
            },
        )]),
    );
    assert_eq!(
        got,
        [
            row("vpn", "privileged", refused("capability:privileged")),
            row(
                "vpn",
                "cap_add:CAP_NET_ADMIN",
                by("capability:cap_add", "cap_add")
            ),
            row(
                "vpn",
                "cap_add:net_raw",
                by("capability:cap_add", "cap_add")
            ),
            // One granted capability does not cover another.
            row("vpn", "cap_add:SYS_MODULE", refused("capability:cap_add")),
            row("vpn", "cap_add:ALL", refused("capability:cap_add")),
            row("vpn", "pid:host", refused("capability:host_namespace")),
            row(
                "vpn",
                "network_mode:host",
                by("capability:host_network", "host_network")
            ),
            row(
                "vpn",
                "device_cgroup_rules:c 10:200 rwm",
                by("capability:device_cgroup_rules", "device_cgroup_rules")
            ),
        ]
    );
    let got = verdicts(
        json!({"agent": {
            "image": "x",
            "privileged": true,
            "pid": "host",
            "ipc": "host",
            "security_opt": ["seccomp=unconfined", "label=disable"]
        }}),
        &services(vec![(
            "agent",
            AllowanceFields {
                privileged: true,
                host_namespaces: vec![NamespaceKind::Pid],
                security_opt: opts(&["seccomp=unconfined", "label=disable"]),
                ..AllowanceFields::default()
            },
        )]),
    );
    let sec = |p| row("agent", p, by("capability:unconfined", "security_opt"));
    assert_eq!(
        got,
        [
            row(
                "agent",
                "privileged",
                by("capability:privileged", "privileged")
            ),
            row(
                "agent",
                "pid:host",
                by("capability:host_namespace", "host_namespaces")
            ),
            row("agent", "ipc:host", refused("capability:host_namespace")),
            sec("security_opt:seccomp=unconfined"),
            sec("security_opt:label=disable"),
        ]
    );
}

#[test]
fn a_service_entry_covers_only_its_service_and_all_covers_every_one() {
    let gpu_svc = json!({
        "image": "ghcr.io/example/whisper:1.2@sha256:abcd",
        "deploy": {"resources": {"reservations": {"devices": [{"capabilities": ["gpu"]}]}}},
        "group_add": ["video", "render"]
    });
    let both = json!({"whisper": gpu_svc.clone(), "api": gpu_svc});
    const RES: &str = "deploy.resources.reservations.devices";
    let got = verdicts(
        both.clone(),
        &services(vec![(
            "whisper",
            AllowanceFields {
                gpu: true,
                group_add: groups(&["video"]),
                ..AllowanceFields::default()
            },
        )]),
    );
    assert_eq!(
        got,
        [
            row("api", RES, refused("capability:gpu")),
            row("api", "group_add:video", refused("capability:group_add")),
            row("api", "group_add:render", refused("capability:group_add")),
            row("whisper", RES, by("capability:gpu", "gpu")),
            row(
                "whisper",
                "group_add:video",
                by("capability:group_add", "group_add")
            ),
            row(
                "whisper",
                "group_add:render",
                refused("capability:group_add")
            ),
        ]
    );
    // `all` applies to every service of the project, and adds to a service's
    // own entry.
    let a = Allowance {
        all: gpu(),
        ..services(vec![(
            "whisper",
            AllowanceFields {
                group_add: groups(&["video"]),
                ..AllowanceFields::default()
            },
        )])
    };
    let got = verdicts(both, &a);
    assert_eq!(got[0], row("api", RES, by("capability:gpu", "gpu")));
    assert_eq!(
        got[1],
        row("api", "group_add:video", refused("capability:group_add"))
    );
    assert_eq!(got[3], row("whisper", RES, by("capability:gpu", "gpu")));
    assert_eq!(
        got[4],
        row(
            "whisper",
            "group_add:video",
            by("capability:group_add", "group_add")
        )
    );
}

#[test]
fn a_pinned_image_must_match_and_not_be_built() {
    let a = services(vec![(
        "whisper",
        AllowanceFields {
            gpu: true,
            group_add: groups(&["video"]),
            image: pin("ghcr.io/example/whisper:1.2@sha256:abcd"),
            ..AllowanceFields::default()
        },
    )]);
    let svc = |extra: serde_json::Value| {
        let mut s = json!({"gpus": "all", "group_add": ["video", "render"]});
        s.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({ "whisper": s })
    };
    // `gpu` and `group_add: video` are the allowance's; `render` is not.
    let want = |gpu: &str, group: &str| {
        vec![
            row(
                "whisper",
                "gpus",
                [ADMIN.into(), "capability:gpu".into(), gpu.into()],
            ),
            row(
                "whisper",
                "group_add:video",
                [ADMIN.into(), "capability:group_add".into(), group.into()],
            ),
            // Not named at all: its own rule, whatever the image.
            row(
                "whisper",
                "group_add:render",
                refused("capability:group_add"),
            ),
        ]
    };
    let pinned = "ghcr.io/example/whisper:1.2@sha256:abcd";
    assert_eq!(
        verdicts(svc(json!({"image": pinned})), &a),
        want("ok:allowance:gpu", "ok:allowance:group_add")
    );
    for extra in [
        json!({"image": "ghcr.io/example/whisper:1.2"}),
        json!({"image": "ghcr.io/evil/whisper:1.2@sha256:abcd"}),
        json!({}),
        json!({"image": pinned, "build": {"context": "."}}),
    ] {
        assert_eq!(
            verdicts(svc(extra.clone()), &a),
            want("capability:image_mismatch", "capability:image_mismatch"),
            "{extra}"
        );
    }
}

#[test]
fn sharing_another_containers_namespace_needs_the_host_field() {
    let side = json!({
        "image": "x",
        "network_mode": "container:vpn",
        "ipc": "container:db"
    });
    let a = services(vec![(
        "side",
        AllowanceFields {
            host_network: true,
            host_namespaces: vec![NamespaceKind::Ipc],
            ..AllowanceFields::default()
        },
    )]);
    // Refused without an allowance, by the same rule as `host`; admitted by
    // the allowance that admits `host` for the same key.
    assert_eq!(
        verdicts(json!({"side": side}), &a),
        [
            row(
                "side",
                "network_mode:container:vpn",
                by("capability:host_network", "host_network")
            ),
            row(
                "side",
                "ipc:container:db",
                by("capability:host_namespace", "host_namespaces")
            ),
        ]
    );
}

#[test]
fn sharing_the_network_of_a_service_with_its_own_is_no_capability() {
    let got = verdicts(
        json!({
            "vpn": {"image": "x"},
            "side": {"image": "x", "network_mode": "service:vpn"}
        }),
        &none(),
    );
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn any_other_service_namespace_share_needs_the_sharers_own_field() {
    let svcs = json!({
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
    let ns = by("capability:host_namespace", "host_namespaces");
    let want = |v: &Verdicts| {
        vec![
            row("side", "pid:service:db", v.clone()),
            row("side", "ipc:service:db", v.clone()),
            row("side", "userns_mode:service:db", v.clone()),
            row("side", "uts:service:db", v.clone()),
            row("side", "cgroup:service:db", v.clone()),
        ]
    };
    // An ordinary target does not make the share ordinary; every namespace
    // the allowance names admits its key's share.
    assert_eq!(
        verdicts(
            svcs.clone(),
            &services(vec![(
                "side",
                AllowanceFields {
                    host_namespaces: every_namespace(),
                    ..AllowanceFields::default()
                },
            )])
        ),
        want(&ns)
    );
    assert_eq!(
        verdicts(svcs, &none()),
        want(&refused("capability:host_namespace"))
    );
    // One namespace does not cover another key.
    assert_eq!(
        verdicts(
            json!({
                "db": {"image": "x"},
                "agent": {"image": "x", "pid": "service:db", "ipc": "service:db"}
            }),
            &services(vec![(
                "agent",
                AllowanceFields {
                    host_namespaces: vec![NamespaceKind::Pid],
                    ..AllowanceFields::default()
                },
            )])
        ),
        [
            row("agent", "pid:service:db", ns.clone()),
            row(
                "agent",
                "ipc:service:db",
                refused("capability:host_namespace")
            ),
        ]
    );
}

#[test]
fn sharing_a_service_the_project_does_not_have_is_refused_for_every_caller() {
    let side = json!({
        "image": "x",
        "network_mode": "service:vpn",
        "pid": "service:db"
    });
    // The pid share is judged like `host`; the network share names no
    // service of the project: refused whatever is admitted, admin included.
    assert_eq!(
        verdicts(
            json!({"side": side}),
            &all(AllowanceFields {
                host_network: true,
                host_namespaces: vec![NamespaceKind::Pid],
                ..AllowanceFields::default()
            })
        ),
        [
            row(
                "side",
                "pid:service:db",
                by("capability:host_namespace", "host_namespaces")
            ),
            row(
                "side",
                "network_mode:service:vpn",
                keep("capability:host_network")
            ),
        ]
    );
}

#[test]
fn a_network_share_chain_that_loops_is_refused_for_every_caller() {
    let a = all(host_network());
    let got = verdicts(
        json!({
            "side": {"image": "x", "network_mode": "service:relay"},
            "relay": {"image": "x", "network_mode": "service:side"}
        }),
        &a,
    );
    assert_eq!(
        got,
        [
            row(
                "relay",
                "network_mode:service:side",
                keep("capability:host_network")
            ),
            row(
                "side",
                "network_mode:service:relay",
                keep("capability:host_network")
            ),
        ]
    );
    let got = verdicts(
        json!({"side": {"image": "x", "network_mode": "service:side"}}),
        &a,
    );
    assert_eq!(
        got,
        [row(
            "side",
            "network_mode:service:side",
            keep("capability:host_network")
        )]
    );
}

#[test]
fn a_sibling_of_a_granted_host_network_service_needs_its_own_field() {
    let svcs = |sharer: &str| {
        json!({
            "vpn": {"image": "x", "network_mode": "host"},
            sharer: {"image": "x", "network_mode": "service:vpn"}
        })
    };
    // Only `vpn` holds host_network; `evil` holds nothing.
    let a = services(vec![("vpn", host_network())]);
    assert_eq!(
        verdicts(svcs("evil"), &a),
        [
            row(
                "evil",
                "network_mode:service:vpn",
                refused("capability:host_network")
            ),
            row(
                "vpn",
                "network_mode:host",
                by("capability:host_network", "host_network")
            ),
        ]
    );
    // `side` has its own host_network.
    let a = services(vec![("vpn", host_network()), ("side", host_network())]);
    assert_eq!(
        verdicts(svcs("side"), &a),
        [
            row(
                "side",
                "network_mode:service:vpn",
                by("capability:host_network", "host_network")
            ),
            row(
                "vpn",
                "network_mode:host",
                by("capability:host_network", "host_network")
            ),
        ]
    );
}

#[test]
fn the_sharers_own_image_pin_is_enforced() {
    let a = services(vec![
        ("vpn", host_network()),
        (
            "pinned",
            AllowanceFields {
                host_network: true,
                image: pin("ghcr.io/example/relay:1"),
                ..AllowanceFields::default()
            },
        ),
    ]);
    let svcs = |image: &str| {
        json!({
            "vpn": {"image": "x", "network_mode": "host"},
            "pinned": {"image": image, "network_mode": "service:vpn"}
        })
    };
    let net = by("capability:host_network", "host_network");
    assert_eq!(
        verdicts(svcs("ghcr.io/example/relay:1"), &a),
        [
            row("pinned", "network_mode:service:vpn", net.clone()),
            row("vpn", "network_mode:host", net.clone()),
        ]
    );
    assert_eq!(
        verdicts(svcs("ghcr.io/evil/relay:1"), &a),
        [
            row(
                "pinned",
                "network_mode:service:vpn",
                [
                    ADMIN.into(),
                    "capability:host_network".into(),
                    "capability:image_mismatch".into()
                ]
            ),
            row("vpn", "network_mode:host", net),
        ]
    );
}

#[test]
fn a_service_share_chain_is_judged_at_its_host_namespaced_end() {
    // side -> service:relay -> service:vpn: every link is judged as if it
    // had set vpn's network_mode itself.
    let svcs = |vpn_mode: &str| {
        json!({
            "vpn": {"image": "x", "network_mode": vpn_mode},
            "relay": {"image": "x", "network_mode": "service:vpn"},
            "side": {"image": "x", "network_mode": "service:relay"}
        })
    };
    let net = by("capability:host_network", "host_network");
    let bare = refused("capability:host_network");
    for end in ["host", "container:other"] {
        // Granting the end admits only the end.
        assert_eq!(
            verdicts(svcs(end), &services(vec![("vpn", host_network())])),
            [
                row("relay", "network_mode:service:vpn", bare.clone()),
                row("side", "network_mode:service:relay", bare.clone()),
                row("vpn", &format!("network_mode:{end}"), net.clone()),
            ],
            "{end}"
        );
        // Granting a sharer admits that link.
        assert_eq!(
            verdicts(svcs(end), &services(vec![("side", host_network())])),
            [
                row("relay", "network_mode:service:vpn", bare.clone()),
                row("side", "network_mode:service:relay", net.clone()),
                row("vpn", &format!("network_mode:{end}"), bare.clone()),
            ],
            "{end}"
        );
        // And nothing, no link.
        assert_eq!(
            verdicts(svcs(end), &none()),
            [
                row("relay", "network_mode:service:vpn", bare.clone()),
                row("side", "network_mode:service:relay", bare.clone()),
                row("vpn", &format!("network_mode:{end}"), bare.clone()),
            ],
            "{end}"
        );
    }
    // A chain that ends at a network of its own needs no allowance.
    assert!(verdicts(svcs("bridge"), &none()).is_empty());
}

/// `infer` lists exact devices; `side` has the broad `gpu`.
fn infer(extra: serde_json::Value) -> serde_json::Value {
    let mut s = json!({"image": "ghcr.io/example/infer:2"});
    s.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    s
}

/// The allowance of `infer`: exact devices and a group, under an image pin;
/// of `side`: the broad `gpu`.
fn gpu_allowance() -> Allowance {
    services(vec![
        (
            "infer",
            AllowanceFields {
                devices: devices(&[
                    "nvidia.com/gpu=0",
                    "nvidia.com/gpu=GPU-abc",
                    "vendor.com/npu=1",
                ]),
                group_add: groups(&["44"]),
                image: pin("ghcr.io/example/infer:2"),
                ..AllowanceFields::default()
            },
        ),
        ("side", gpu()),
    ])
}

fn devs() -> Verdicts {
    by("capability:devices", "devices")
}

fn broad() -> Verdicts {
    by("capability:gpu", "gpu")
}

#[test]
fn a_runtime_other_than_runc_is_a_gpu_request() {
    let svc = json!({"side": {"image": "x", "runtime": "nvidia"}});
    assert_eq!(
        verdicts(svc, &gpu_allowance()),
        [row("side", "runtime:nvidia", broad())]
    );
    for runtime in [json!("runc"), json!(""), json!(null)] {
        let got = verdicts(
            json!({"side": {"image": "x", "runtime": runtime}}),
            &gpu_allowance(),
        );
        assert!(got.is_empty(), "{runtime}: {got:?}");
    }
    // Listing devices does not admit a runtime.
    assert_eq!(
        verdicts(
            json!({"infer": infer(json!({"runtime": "nvidia"}))}),
            &gpu_allowance()
        ),
        [row("infer", "runtime:nvidia", refused("capability:gpu"))]
    );
}

fn reservations(devices: serde_json::Value) -> serde_json::Value {
    json!({"deploy": {"resources": {"reservations": {"devices": devices}}}})
}

const RES: &str = "deploy.resources.reservations.devices";

#[test]
fn a_reservation_naming_devices_needs_each_one_listed() {
    let svc = |devices| json!({"infer": infer(reservations(devices))});
    let a = gpu_allowance();
    // Listed ids, by the nvidia driver (named or implied) and by cdi; the
    // same device named twice is reported once.
    assert_eq!(
        verdicts(
            svc(json!([
                {"driver": "nvidia", "device_ids": ["0", "GPU-abc"], "capabilities": ["gpu"]},
                {"device_ids": ["0"], "capabilities": ["gpu"]},
                {"driver": "cdi", "device_ids": ["vendor.com/npu=1"]}
            ])),
            &a
        ),
        [
            row("infer", &format!("{RES}:nvidia.com/gpu=0"), devs()),
            row("infer", &format!("{RES}:nvidia.com/gpu=GPU-abc"), devs()),
            row("infer", &format!("{RES}:vendor.com/npu=1"), devs()),
        ]
    );
    // One unlisted id refuses that id, not its listed sibling.
    assert_eq!(
        verdicts(
            svc(json!([{"device_ids": ["0", "1"], "capabilities": ["gpu"]}])),
            &a
        ),
        [
            row("infer", &format!("{RES}:nvidia.com/gpu=0"), devs()),
            row(
                "infer",
                &format!("{RES}:nvidia.com/gpu=1"),
                refused("capability:devices")
            ),
        ]
    );
    // A cdi id is matched as written: the nvidia name is not the cdi one.
    assert_eq!(
        verdicts(
            svc(json!([{"driver": "cdi", "device_ids": ["0", "vendor.com/npu=2"]}])),
            &a
        ),
        [
            row("infer", &format!("{RES}:0"), refused("capability:devices")),
            row(
                "infer",
                &format!("{RES}:vendor.com/npu=2"),
                refused("capability:devices")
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
        let one = |s: &str| json!({ s: infer(reservations(json!([entry.clone()]))) });
        assert_eq!(
            verdicts(one("infer"), &gpu_allowance()),
            [row("infer", RES, refused("capability:gpu"))],
            "{entry}"
        );
        assert_eq!(
            verdicts(one("side"), &gpu_allowance()),
            [row("side", RES, broad())],
            "{entry}"
        );
    }
    // `gpu` covers named devices as well.
    assert_eq!(
        verdicts(
            json!({"side": reservations(json!([{"device_ids": ["7"]}]))}),
            &gpu_allowance()
        ),
        [row(
            "side",
            &format!("{RES}:nvidia.com/gpu=7"),
            by("capability:devices", "gpu")
        )]
    );
}

#[test]
fn gpus_is_judged_like_a_reservation() {
    for (gpus, want) in [
        (
            json!("all"),
            vec![row("infer", "gpus", refused("capability:gpu"))],
        ),
        (
            json!([{"count": -1}]),
            vec![row("infer", "gpus", refused("capability:gpu"))],
        ),
        (
            json!([{"driver": "nvidia", "device_ids": ["GPU-abc"]}]),
            vec![row("infer", "gpus:nvidia.com/gpu=GPU-abc", devs())],
        ),
        (
            json!([{"device_ids": ["3"]}]),
            vec![row(
                "infer",
                "gpus:nvidia.com/gpu=3",
                refused("capability:devices"),
            )],
        ),
        (json!([]), vec![]),
    ] {
        assert_eq!(
            verdicts(
                json!({"infer": infer(json!({"gpus": gpus}))}),
                &gpu_allowance()
            ),
            want,
            "{gpus}"
        );
    }
    assert_eq!(
        verdicts(
            json!({"side": {"image": "x", "gpus": "all"}}),
            &gpu_allowance()
        ),
        [row("side", "gpus", broad())]
    );
}

#[test]
fn a_cdi_name_in_devices_needs_listing() {
    let svc = |name: &str| json!({"infer": infer(json!({"devices": [name, "/dev/dri/renderD128:/dev/dri/renderD128"]}))});
    let a = gpu_allowance();
    assert_eq!(
        verdicts(svc("nvidia.com/gpu=0"), &a),
        [row("infer", "devices:nvidia.com/gpu=0", devs())]
    );
    for name in [
        "nvidia.com/gpu=all",
        "nvidia.com/gpu=1",
        "cdi:nvidia.com/gpu=0",
    ] {
        assert_eq!(
            verdicts(svc(name), &a),
            [row(
                "infer",
                &format!("devices:{name}"),
                refused("capability:devices")
            )],
            "{name}"
        );
    }
    // The broad `gpu` admits any.
    assert_eq!(
        verdicts(
            json!({"side": {"image": "x", "devices": [{"source": "nvidia.com/gpu=all"}]}}),
            &a
        ),
        [row(
            "side",
            "devices:nvidia.com/gpu=all",
            by("capability:devices", "gpu")
        )]
    );
}

#[test]
fn listed_devices_are_scoped_to_the_service_and_its_image() {
    let s = infer(json!({
        "devices": ["nvidia.com/gpu=0"],
        "gpus": [{"device_ids": ["0"]}],
        "group_add": [44]
    }));
    let a = gpu_allowance();
    // The sibling service gets nothing.
    let got = verdicts(json!({ "other": s.clone() }), &a);
    assert_eq!(got.len(), 3, "{got:?}");
    assert!(got.iter().all(|(_, _, v)| v[2] == v[1]), "{got:?}");
    let want = |granted: Option<&str>| {
        let v = |rule: &str, field: &str| match granted {
            Some(g) => [ADMIN.into(), rule.into(), g.to_string()],
            None => by(rule, field),
        };
        vec![
            row(
                "infer",
                "gpus:nvidia.com/gpu=0",
                v("capability:devices", "devices"),
            ),
            row(
                "infer",
                "devices:nvidia.com/gpu=0",
                v("capability:devices", "devices"),
            ),
            row(
                "infer",
                "group_add:44",
                v("capability:group_add", "group_add"),
            ),
        ]
    };
    assert_eq!(verdicts(json!({"infer": s.clone()}), &a), want(None));
    let mut wrong = s;
    wrong["image"] = json!("ghcr.io/example/infer:3");
    assert_eq!(
        verdicts(json!({"infer": wrong}), &a),
        want(Some("capability:image_mismatch"))
    );
}

/// An allowance's pin admits nothing unless the image qualifies: the helper
/// pinned the run to its registry digest, and the project builds no image of
/// its repository. An unpinned service, or a build of its repository
/// anywhere in the project, is `capability:image_unverified`; a service the
/// helper pinned is matched by the name it pinned from.
#[test]
fn a_pin_admits_only_an_image_the_helper_pinned() {
    let a = services(vec![(
        "vpn",
        AllowanceFields {
            host_network: true,
            image: pin("ghcr.io/example/relay:1"),
            ..AllowanceFields::default()
        },
    )]);
    let got = |cfg: serde_json::Value, pinned: Option<&str>| -> Vec<Row> {
        let mut r = crate::compose::extract::rendered(cfg.to_string().as_bytes(), "net").unwrap();
        for f in r.facts.values_mut() {
            f.image_pinned = pinned.map(str::to_string);
        }
        let findings = Findings::new(check(&r.facts)).with_images(ImageFacts::all(&r.facts));
        rows_of(&findings, &a)
            .into_iter()
            .filter(|(s, _, _)| s == "vpn")
            .collect()
    };
    let vpn = json!({"image": "ghcr.io/example/relay:1", "network_mode": "host"});
    let alone = json!({"services": {"vpn": vpn}});
    let one = |granted: &str| {
        vec![row(
            "vpn",
            "network_mode:host",
            [
                ADMIN.into(),
                "capability:host_network".into(),
                granted.into(),
            ],
        )]
    };
    let pin = Some("ghcr.io/example/relay:1");
    assert_eq!(got(alone.clone(), pin), one("ok:allowance:host_network"));
    assert_eq!(got(alone, None), one("capability:image_unverified"));
    // The render shows the digest the helper pinned; the allowance is matched
    // by the name it was pinned from.
    let digest = format!("ghcr.io/example/relay@sha256:{}", "a".repeat(64));
    let pinned = json!({"services": {"vpn": {"image": digest, "network_mode": "host"}}});
    assert_eq!(got(pinned.clone(), pin), one("ok:allowance:host_network"));
    assert_eq!(got(pinned.clone(), None), one("capability:image_mismatch"));
    assert_eq!(
        got(pinned, Some("ghcr.io/example/relay:2")),
        one("capability:image_mismatch")
    );
    // Another service builds an image of the pinned repository.
    let built = json!({"services": {"vpn": vpn, "b": {"image": "x:1",
        "build": {"context": ".", "tags": ["ghcr.io/example/relay:dev"]}}}});
    assert_eq!(got(built, pin), one("capability:image_unverified"));
}

/// A privileged lifecycle hook needs the service's `privileged` field.
#[test]
fn a_privileged_hook_needs_the_privileged_field() {
    let svc = json!({"image": "x", "post_start": [{"command": ["x"], "privileged": true}],
                     "pre_stop": [{"command": ["y"]}]});
    let a = services(vec![(
        "agent",
        AllowanceFields {
            privileged: true,
            ..AllowanceFields::default()
        },
    )]);
    assert_eq!(
        verdicts(json!({"app": svc.clone(), "agent": svc}), &a),
        [
            row(
                "agent",
                "post_start[0].privileged",
                by("capability:privileged", "privileged")
            ),
            row(
                "app",
                "post_start[0].privileged",
                refused("capability:privileged")
            ),
        ]
    );
}

/// An attachment to the `host` network is judged as `network_mode: host`.
#[test]
fn a_host_network_attachment_needs_the_host_network_field() {
    let cfg = |svc: &str| {
        json!({
            "services": {svc: {"image": "x", "networks": {"hostnet": null}}},
            "networks": {"hostnet": {"name": "host", "external": true}}
        })
    };
    for (svc, want) in [
        ("app", refused("capability:host_network")),
        ("side", by("capability:host_network", "host_network")),
    ] {
        let r = rendered(cfg(svc).to_string().as_bytes(), "net").unwrap();
        let findings = Findings::new(check(&r.facts));
        let got = rows_of(&findings, &services(vec![("side", host_network())]));
        assert_eq!(got, [row(svc, "network_mode:host", want)]);
    }
}

/// A volume that is not the project's own is admitted only by an allowance
/// naming it (with `rw` subsuming `ro`), under the allowance's image pin.
#[test]
fn a_foreign_volume_needs_an_allowance_naming_it() {
    let a = services(vec![
        (
            "app",
            AllowanceFields {
                volumes: vec![VolumeGrant {
                    name: VolumeName::parse("library").unwrap(),
                    mode: Mode::Rw,
                }],
                ..AllowanceFields::default()
            },
        ),
        (
            "pinned",
            AllowanceFields {
                volumes: vec![VolumeGrant {
                    name: VolumeName::parse("library").unwrap(),
                    mode: Mode::Ro,
                }],
                image: pin("ghcr.io/example/x:1"),
                ..AllowanceFields::default()
            },
        ),
    ]);
    let cfg = json!({"services": {"app": {"image": "x"}, "pinned": {"image": "ghcr.io/example/x:1"},
                                   "other": {"image": "x"}}});
    let r = rendered(cfg.to_string().as_bytes(), "media").unwrap();
    let foreign = |service: &str, name: &str, read_only, refusal| ForeignVolume {
        service: service.into(),
        name: name.into(),
        read_only,
        refusal,
    };
    let findings = Findings::new(volumes(&[
        foreign("app", "library", false, Fixed::UnownedVolume),
        foreign("app", "db_data", false, Fixed::OtherProjectVolume),
        foreign("other", "library", false, Fixed::UnownedVolume),
        foreign("pinned", "library", true, Fixed::OtherProjectVolume),
        // `ro` does not admit a writable mount; `rw` admits a read-only one.
        foreign("pinned", "writable", false, Fixed::UnownedVolume),
    ]))
    .with_images(ImageFacts::all(&r.facts));
    for j in findings.ordered() {
        assert_eq!(j.kind, HostPathKind::VolumeExisting);
    }
    assert_eq!(
        rows_of(&findings, &a),
        [
            row("app", "library", by("unowned_volume", "volumes")),
            row("app", "db_data", refused("other_project_volume")),
            row("other", "library", refused("unowned_volume")),
            row("pinned", "library", by("other_project_volume", "volumes")),
            row("pinned", "writable", refused("unowned_volume")),
        ]
    );
    let ro_mount = Findings::new(volumes(&[foreign(
        "app",
        "library",
        true,
        Fixed::UnownedVolume,
    )]));
    assert_eq!(
        rows_of(&ro_mount, &a),
        [row("app", "library", by("unowned_volume", "volumes"))]
    );
}

/// An existing network that is not the project's own is admitted by the
/// allowance's `networks`, which waives the driver, other-project and
/// unowned refusals alike.
#[test]
fn a_foreign_network_needs_an_allowance_naming_it() {
    let net = |service: &str, name: &str, what: &str, refusal| ForeignNetwork {
        service: service.into(),
        name: name.into(),
        what: what.into(),
        refusal,
    };
    let findings = Findings::new(networks(&[
        net("app", "lan", "", Fixed::UnownedNetwork),
        net("app", "lan", "driver=macvlan", Fixed::NetworkDriver),
        net("app", "other", "", Fixed::OtherProjectNetwork),
        net("db", "lan", "", Fixed::UnownedNetwork),
    ]));
    for j in findings.ordered() {
        assert_eq!(j.kind, HostPathKind::Capability);
    }
    let a = Allowance {
        all: AllowanceFields {
            networks: vec![NetworkName::parse("lan").unwrap()],
            ..AllowanceFields::default()
        },
        ..Allowance::default()
    };
    assert_eq!(
        rows_of(&findings, &a),
        [
            row("app", "network:lan", by("unowned_network", "networks")),
            row(
                "app",
                "network:lan:driver=macvlan",
                by("network_driver", "networks")
            ),
            row("app", "network:other", refused("other_project_network")),
            row("db", "network:lan", by("unowned_network", "networks")),
        ]
    );
    // A service's own entry admits it for that service only.
    let a = services(vec![(
        "db",
        AllowanceFields {
            networks: vec![NetworkName::parse("lan").unwrap()],
            ..AllowanceFields::default()
        },
    )]);
    let rows = rows_of(&findings, &a);
    assert_eq!(rows[0].2[2], "unowned_network");
    assert_eq!(rows[3].2[2], "ok:allowance:networks");
}

/// A volume or network definition with a driver of its own is admitted by
/// the allowance's `volume_drivers` / `network_drivers`.
#[test]
fn a_driver_of_its_own_needs_the_matching_field() {
    use crate::proto::role::{NetworkDriverKind, VolumeDriverKind};
    let entry = |path: &str, item: Item, rule: Fixed| {
        Judged::one(
            Some("app".into()),
            HostPathKind::Capability,
            path.into(),
            false,
            Class::of(rule, item),
            Origin::Content,
        )
    };
    let findings = Findings::new(vec![
        entry(
            "volume:nas",
            Item::VolumeDef {
                name: "nas".into(),
                driver: None,
                fs_type: Some("nfs".into()),
            },
            Fixed::VolumeDriver,
        ),
        entry(
            "volume:share",
            Item::VolumeDef {
                name: "share".into(),
                driver: Some("local".into()),
                fs_type: Some("cifs".into()),
            },
            Fixed::VolumeDriver,
        ),
        entry(
            "volume:plugin",
            Item::VolumeDef {
                name: "plugin".into(),
                driver: Some("rexray".into()),
                fs_type: None,
            },
            Fixed::VolumeDriver,
        ),
        entry(
            "network:vlan",
            Item::NetworkDef {
                name: "vlan".into(),
                driver: Some("macvlan".into()),
                opts: Default::default(),
            },
            Fixed::NetworkDriver,
        ),
        entry(
            "network:ip",
            Item::NetworkDef {
                name: "ip".into(),
                driver: Some("ipvlan".into()),
                opts: Default::default(),
            },
            Fixed::NetworkDriver,
        ),
    ]);
    let a = all(AllowanceFields {
        volume_drivers: vec![VolumeDriverKind::Nfs],
        network_drivers: vec![NetworkDriverKind::Macvlan],
        ..AllowanceFields::default()
    });
    assert_eq!(
        rows_of(&findings, &a),
        [
            row("app", "volume:nas", by("volume_driver", "volume_drivers")),
            row("app", "volume:share", refused("volume_driver")),
            row("app", "volume:plugin", refused("volume_driver")),
            row(
                "app",
                "network:vlan",
                by("network_driver", "network_drivers")
            ),
            row("app", "network:ip", refused("network_driver")),
        ]
    );
}

/// `annotations`, a logging driver or option that leaves the node, and an
/// OOM exemption are each refused unless the service's allowance names the
/// matching field; a local log with harmless options and a non-negative
/// `oom_score_adj` are no capability.
#[test]
fn annotations_logging_and_oom_need_their_fields() {
    let a = services(vec![
        (
            "granted",
            AllowanceFields {
                annotations: true,
                log_drivers: vec![LogDriverName::parse("syslog").unwrap()],
                oom: true,
                ..AllowanceFields::default()
            },
        ),
        // Another driver named: it admits the options of the default driver,
        // not `syslog`.
        (
            "journal",
            AllowanceFields {
                log_drivers: vec![LogDriverName::parse("json-file").unwrap()],
                ..AllowanceFields::default()
            },
        ),
    ]);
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
    let got = verdicts(
        json!({"plain": svc, "granted": svc, "local": local, "journal": journal}),
        &a,
    );
    let granted = |s: &str| {
        vec![
            row(
                s,
                "annotations:cdi.k8s.io/x",
                by("capability:annotations", "annotations"),
            ),
            row(
                s,
                "logging.driver:syslog",
                by("capability:logging", "log_drivers"),
            ),
            row(s, "oom_score_adj:-1000", by("capability:oom", "oom")),
            row(s, "oom_kill_disable", by("capability:oom", "oom")),
        ]
    };
    let plain = |s: &str| {
        vec![
            row(
                s,
                "annotations:cdi.k8s.io/x",
                refused("capability:annotations"),
            ),
            row(s, "logging.driver:syslog", refused("capability:logging")),
            row(s, "oom_score_adj:-1000", refused("capability:oom")),
            row(s, "oom_kill_disable", refused("capability:oom")),
        ]
    };
    let mut want = granted("granted");
    want.extend([
        row(
            "journal",
            "annotations:a.b",
            refused("capability:annotations"),
        ),
        row(
            "journal",
            "logging.options.gelf-address",
            by("capability:logging", "log_drivers"),
        ),
        row(
            "local",
            "logging.options.fluentd-address",
            refused("capability:logging"),
        ),
    ]);
    want.extend(plain("plain"));
    assert_eq!(got, want);
    // The driver itself is admitted only when named.
    let got = verdicts(
        json!({"journal": {"image": "x", "logging": {"driver": "syslog"}}}),
        &a,
    );
    assert_eq!(
        got,
        [row(
            "journal",
            "logging.driver:syslog",
            refused("capability:logging")
        )]
    );
}

/// A `pid` or `ipc` share of a service is elevated when its chain ends at
/// the host's namespace or a container's, as a network share is: the item
/// names that end. A chain ending at a service with a namespace of its own
/// keeps its value and is not elevated.
#[test]
fn a_namespace_share_chain_to_the_host_is_elevated() {
    use crate::baseline::item::{HostRoots, elevated};
    let item_of = |services: serde_json::Value, svc: &str, path: &str| {
        let cfg = json!({ "services": services });
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        let j = check(&r.facts)
            .into_iter()
            .find(|j| j.service.as_deref() == Some(svc) && j.path == path)
            .unwrap_or_else(|| panic!("{svc} {path}"));
        match j.trail().last() {
            Some(Class::OutOfScope { item, .. }) => item.clone(),
            other => panic!("{other:?}"),
        }
    };
    let roots = HostRoots::anywhere();
    for key in ["pid", "ipc"] {
        for (end, want) in [
            ("host", Some("host")),
            ("container:other", Some("container:other")),
            ("private", None),
        ] {
            let mut db = json!({"image": "x"});
            if end != "private" {
                db[key] = json!(end);
            }
            let svcs = json!({
                "db": db,
                "relay": {"image": "x", key: "service:db"},
                "side": {"image": "x", key: "service:relay"}
            });
            let item = item_of(svcs, "side", &format!("{key}:service:relay"));
            let Item::Namespace { target, .. } = &item else {
                panic!("{item:?}");
            };
            assert_eq!(target, want.unwrap_or("service:relay"), "{key} {end}");
            assert_eq!(
                elevated(&item, &BTreeSet::from([item.clone()]), &roots),
                want.is_some(),
                "{key} {end}"
            );
        }
        // Another container's namespace, named directly, is elevated too.
        let item = item_of(
            json!({"side": {"image": "x", key: "container:other"}}),
            "side",
            &format!("{key}:container:other"),
        );
        assert!(elevated(&item, &BTreeSet::from([item.clone()]), &roots));
    }
}
